// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Process Camouflage
 *
 * Masks the comm field of kasumi-related processes so they appear as
 * kernel worker threads (e.g. [kworker/0:2]) in /proc/<pid>/comm,
 * /proc/<pid>/status, and ps output. Ported from ZeroMount's process
 * camouflage approach with kasumi's policy scoping.
 *
 * Hooks:
 *   - /proc/<pid>/comm seq_file output (kasumi_proc_seq integration)
 *   - get_task_comm via kprobe
 *   - /proc/<pid>/status Name: field
 *
 * Author: tr1ckyv2 (kasumi-next integration)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/errno.h>
#include <linux/uaccess.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>

#include "kasumi_runtime.h"
#include "kasumi_path_policy.h"
#include "kasumi_process_camo.h"

/*
 * Kretprobe register access. kasumi_vfs_hooks.c defines these privately for
 * five architectures; the header does not publish them, so mirror the same
 * forms here instead of reaching across translation units.
 */
#ifndef KASUMI_REG0
#if defined(__aarch64__)
#define KASUMI_REG0(regs) ((regs)->regs[0])
#elif defined(__x86_64__)
#define KASUMI_REG0(regs) ((regs)->di)
#elif defined(__i386__)
#define KASUMI_REG0(regs) ((regs)->ax)
#elif defined(__arm__)
#define KASUMI_REG0(regs) ((regs)->uregs[0])
#else
#define KASUMI_REG0(regs) (0)
#endif
#endif

#ifndef KASUMI_REG1
#if defined(__aarch64__)
#define KASUMI_REG1(regs) ((regs)->regs[1])
#elif defined(__x86_64__)
#define KASUMI_REG1(regs) ((regs)->si)
#elif defined(__i386__)
#define KASUMI_REG1(regs) ((regs)->dx)
#elif defined(__arm__)
#define KASUMI_REG1(regs) ((regs)->uregs[1])
#else
#define KASUMI_REG0(regs) (0)
#endif
#endif



#define KSM_CAMO_DEFAULT_COMM "kworker/0:2"
#define KSM_CAMO_HASH_BITS    6
#define KSM_CAMO_MAX_ENTRIES  64

/* ======================================================================
 * Rule storage
 * ====================================================================== */

struct kasumi_camo_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	uid_t target_uid;       /* -1 = all non-root */
	char original_comm[16]; /* empty = match any */
	char masked_comm[16];
	u32 flags;
};

static DEFINE_HASHTABLE(kasumi_camo_table, KSM_CAMO_HASH_BITS);
static DEFINE_SPINLOCK(kasumi_camo_lock);
static int kasumi_camo_count;
static bool kasumi_camo_enabled;

/* Default camouflage: kasumi's own binary name */
static const char *kasumi_camo_self_names[] = {
	"kasumi",
	"ksm",
	"kasumi_lkm",
	"kasumictl",
	NULL
};

/* ======================================================================
 * Lookup: does this task need comm masking?
 * ====================================================================== */

static struct kasumi_camo_entry *
kasumi_camo_find_match(const char *comm, uid_t uid)
{
	struct kasumi_camo_entry *entry;
	u32 hash = jhash(comm, strnlen(comm, TASK_COMM_LEN), 0);

	hash_for_each_possible_rcu(kasumi_camo_table, entry, node, hash) {
		/* UID filter */
		if (entry->target_uid != (uid_t)-1 && entry->target_uid != uid)
			continue;
		/* Comm filter: empty original_comm matches anything */
		if (entry->original_comm[0] != '\0' &&
		    strncmp(entry->original_comm, comm, TASK_COMM_LEN) != 0)
			continue;
		return entry;
	}
	return NULL;
}

/*
 * Check if the current task's comm should be masked for the reader.
 * Returns the masked comm string or NULL if no camouflage applies.
 */
const char *kasumi_camo_get_masked_comm(struct task_struct *task)
{
	struct kasumi_camo_entry *entry;
	const struct cred *cred;
	uid_t uid;
	char comm[TASK_COMM_LEN];

	if (!READ_ONCE(kasumi_camo_enabled))
		return NULL;

	if (!task)
		return NULL;

	get_task_comm(comm, task);
	cred = get_task_cred(task);
	if (!cred)
		return NULL;
	uid = from_kuid(&init_user_ns, cred->uid);
	put_cred(cred);

	rcu_read_lock();
	entry = kasumi_camo_find_match(comm, uid);
	if (entry) {
		const char *result = entry->masked_comm;
		rcu_read_unlock();
		return result;
	}
	rcu_read_unlock();
	return NULL;
}

/*
 * Check if a comm string matches kasumi's own process names.
 * Used for self-hiding without explicit rules.
 */
bool kasumi_camo_is_self_process(const char *comm)
{
	int i;

	if (!READ_ONCE(kasumi_camo_enabled))
		return false;

	for (i = 0; kasumi_camo_self_names[i]; i++) {
		if (strncmp(comm, kasumi_camo_self_names[i],
			    TASK_COMM_LEN) == 0)
			return true;
	}
	return false;
}

/* ======================================================================
 * /proc/<pid>/comm output override
 *
 * Integration point: kasumi_proc_seq.c should call this when
 * formatting /proc/<pid>/comm content. If non-NULL is returned,
 * the seq_file output should be replaced.
 * ====================================================================== */

int kasumi_camo_filter_comm(struct task_struct *task,
			    char *buf, size_t buflen)
{
	const char *masked;
	const char *self_mask = KSM_CAMO_DEFAULT_COMM;

	if (!task || !buf || buflen < 2)
		return 0;

	/* Check explicit rules first */
	masked = kasumi_camo_get_masked_comm(task);
	if (masked) {
		strscpy(buf, masked, buflen);
		return 1;
	}

	/* Check self-process camouflage */
	if (kasumi_camo_is_self_process(task->comm)) {
		strscpy(buf, self_mask, buflen);
		return 1;
	}

	return 0;
}

/*
 * Filter /proc/<pid>/status "Name:" line.
 * Returns 1 if the name was replaced, 0 otherwise.
 */
int kasumi_camo_filter_status_name(struct task_struct *task,
				    char *line, size_t linelen)
{
	char *name_start;
	const char *masked;

	if (!task || !line)
		return 0;

	/* Find "Name:\t" in the line */
	if (strncmp(line, "Name:", 5) != 0)
		return 0;

	name_start = line + 5;
	while (*name_start == '\t' || *name_start == ' ')
		name_start++;

	masked = kasumi_camo_get_masked_comm(task);
	if (!masked && !kasumi_camo_is_self_process(task->comm))
		return 0;

	if (!masked)
		masked = KSM_CAMO_DEFAULT_COMM;

	/* Rebuild the line */
	{
		int ret = snprintf(line, linelen, "Name:\t%s\n", masked);
		if (ret > 0 && (size_t)ret < linelen)
			return 1;
	}
	return 0;
}

/* ======================================================================
 * get_task_comm kretprobe hook
 *
 * For kernels that inline get_task_comm, we hook the return to
 * overwrite the comm buffer when policy allows.
 * ====================================================================== */

static int kasumi_camo_krp_get_task_comm_ret(struct kretprobe_instance *ri,
					     struct pt_regs *regs)
{
	char *buf;
	struct task_struct *task;
	const char *masked;

	(void)ri;

	buf = (char *)regs_return_value(regs);
	if (IS_ERR_OR_NULL(buf))
		return 0;

	task = (struct task_struct *)KASUMI_REG0(regs);
	if (!task)
		return 0;

	masked = kasumi_camo_get_masked_comm(task);
	if (masked) {
		strscpy(buf, masked, TASK_COMM_LEN);
		return 0;
	}

	if (kasumi_camo_is_self_process(task->comm)) {
		strscpy(buf, KSM_CAMO_DEFAULT_COMM, TASK_COMM_LEN);
		return 0;
	}

	return 0;
}

static struct kretprobe kasumi_camo_krp_gtc = {
	.handler = kasumi_camo_krp_get_task_comm_ret,
	.maxactive = 64,
};
static bool kasumi_camo_gtc_registered;

/* ======================================================================
 * Rule management (ioctl handlers)
 * ====================================================================== */

int kasumi_camo_add_rule(struct kasumi_camo_rule *arg)
{
	struct kasumi_camo_entry *entry;
	u32 hash;

	if (!arg)
		return -EINVAL;

	if (kasumi_camo_count >= KSM_CAMO_MAX_ENTRIES)
		return -ENOSPC;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	entry->target_uid = arg->target_uid;
	entry->flags = arg->flags;
	strscpy(entry->original_comm, arg->original_comm, TASK_COMM_LEN);
	strscpy(entry->masked_comm, arg->masked_comm, TASK_COMM_LEN);

	/* If masked_comm is empty, use the default */
	if (entry->masked_comm[0] == '\0')
		strscpy(entry->masked_comm, KSM_CAMO_DEFAULT_COMM,
			TASK_COMM_LEN);

	hash = jhash(entry->original_comm,
		     strnlen(entry->original_comm, TASK_COMM_LEN), 0);

	spin_lock(&kasumi_camo_lock);
	hash_add_rcu(kasumi_camo_table, &entry->node, hash);
	kasumi_camo_count++;
	WRITE_ONCE(kasumi_camo_enabled, true);
	spin_unlock(&kasumi_camo_lock);

	return 0;
}

int kasumi_camo_del_rule(struct kasumi_camo_rule *arg)
{
	struct kasumi_camo_entry *entry;
	struct hlist_node *tmp;
	int bkt;
	int found = 0;

	if (!arg)
		return -EINVAL;

	spin_lock(&kasumi_camo_lock);
	hash_for_each_safe(kasumi_camo_table, bkt, tmp, entry, node) {
		if (entry->target_uid == arg->target_uid &&
		    strncmp(entry->original_comm, arg->original_comm,
			    TASK_COMM_LEN) == 0) {
			hash_del_rcu(&entry->node);
			kasumi_camo_count--;
			found = 1;
			break;
		}
	}
	if (kasumi_camo_count == 0)
		WRITE_ONCE(kasumi_camo_enabled, false);
	spin_unlock(&kasumi_camo_lock);

	if (!found)
		return -ENOENT;

	synchronize_rcu();
	kfree(entry);
	return 0;
}

/* ======================================================================
 * Init / Exit
 * ====================================================================== */

int kasumi_process_camo_init(void)
{
	unsigned long addr;
	int ret;

	hash_init(kasumi_camo_table);
	kasumi_camo_count = 0;

	/* Enable self-hiding by default */
	WRITE_ONCE(kasumi_camo_enabled, true);

	/*
	 * get_task_comm may be a static inline on some kernels, in which case no
	 * symbol resolves and the probe is skipped. The seq_file and status
	 * filters keep working either way, so a miss is not fatal.
	 */
	addr = kasumi_lookup_name_quiet("get_task_comm");
	if (addr) {
		kasumi_camo_krp_gtc.kp.addr = (kprobe_opcode_t *)addr;
		ret = register_kretprobe(&kasumi_camo_krp_gtc);
		if (!ret) {
			kasumi_camo_gtc_registered = true;
			pr_info("Kasumi: camo get_task_comm hook installed\n");
		} else {
			pr_warn("Kasumi: camo get_task_comm hook failed: %d\n", ret);
		}
	} else {
		pr_info("Kasumi: get_task_comm not resolvable, camo probe skipped\n");
	}

	pr_info("Kasumi: process camouflage initialized (self-hide=on)\n");
	return 0;
}

void kasumi_process_camo_exit(void)
{
	struct kasumi_camo_entry *entry;
	struct hlist_node *tmp;
	int bkt;

	WRITE_ONCE(kasumi_camo_enabled, false);

	if (kasumi_camo_gtc_registered) {
		unregister_kretprobe(&kasumi_camo_krp_gtc);
		kasumi_camo_gtc_registered = false;
	}

	spin_lock(&kasumi_camo_lock);
	hash_for_each_safe(kasumi_camo_table, bkt, tmp, entry, node) {
		hash_del_rcu(&entry->node);
		kfree(entry);
	}
	kasumi_camo_count = 0;
	spin_unlock(&kasumi_camo_lock);

	synchronize_rcu();
	pr_info("Kasumi: process camouflage exited\n");
}
