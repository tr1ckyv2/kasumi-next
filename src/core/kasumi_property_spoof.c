// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Property & Uname Spoofing
 *
 * Spoofs Android system properties and uname/cmdline output for
 * selected processes, preventing detection via:
 *   - ro.debuggable, ro.secure, ro.build.type
 *   - ro.build.fingerprint, ro.vendor.build.fingerprint
 *   - Kernel release string, version string
 *   - /proc/cmdline content
 *
 * Uname spoofing hooks the newuname syscall's output buffer.
 * Cmdline spoofing exposes an override for /proc/cmdline seq_file.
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
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/version.h>

#include "kasumi_runtime.h"
#include "kasumi_path_policy.h"
#include "kasumi_property_spoof.h"

/*
 * Kretprobe register access. kasumi_vfs_hooks.c defines these privately for
 * five architectures; the header does not publish them, so mirror the same
 * forms here instead of reaching across translation units.
 */
#ifndef KASUMI_REG0
#if defined(__aarch64__)
#define KASUMI_REG0(p) ((p)->regs[0])
#elif defined(__x86_64__)
#define KASUMI_REG0(p) ((p)->di)
#elif defined(__i386__)
#define KASUMI_REG0(p) ((p)->ax)
#elif defined(__arm__)
#define KASUMI_REG0(p) ((p)->uregs[0])
#else
#define KASUMI_REG0(p) (0)
#endif
#endif

#ifndef KASUMI_REG1
#if defined(__aarch64__)
#define KASUMI_REG1(p) ((p)->regs[1])
#elif defined(__x86_64__)
#define KASUMI_REG1(p) ((p)->si)
#elif defined(__i386__)
#define KASUMI_REG1(p) ((p)->dx)
#elif defined(__arm__)
#define KASUMI_REG1(p) ((p)->uregs[1])
#else
#define KASUMI_REG1(p) (0)
#endif
#endif



/* ======================================================================
 * Property rule storage
 * ====================================================================== */

#define KSM_PROP_HASH_BITS 6
#define KSM_PROP_MAX_RULES 128

struct kasumi_prop_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	char name[KSM_PROP_NAME_MAX];
	char value[KSM_PROP_VALUE_MAX];
	u32 flags;
};

static DEFINE_HASHTABLE(kasumi_prop_table, KSM_PROP_HASH_BITS);
static DEFINE_SPINLOCK(kasumi_prop_lock);
static int kasumi_prop_count;
static bool kasumi_prop_enabled;

/* ======================================================================
 * Uname override storage
 * ====================================================================== */

static struct kasumi_uname_override kasumi_uname_config;
static DEFINE_SPINLOCK(kasumi_uname_lock);
static bool kasumi_uname_enabled;

/* ======================================================================
 * Cmdline override storage
 * ====================================================================== */

static char *kasumi_cmdline_value;
static size_t kasumi_cmdline_len;
static DEFINE_SPINLOCK(kasumi_cmdline_lock);
static bool kasumi_cmdline_enabled;

/* ======================================================================
 * Property lookup
 * ====================================================================== */

static u32 kasumi_prop_hash_name(const char *name)
{
	return jhash(name, strnlen(name, KSM_PROP_NAME_MAX), 0);
}

static struct kasumi_prop_entry *
kasumi_prop_find(const char *name)
{
	struct kasumi_prop_entry *entry;
	u32 hash = kasumi_prop_hash_name(name);

	hash_for_each_possible_rcu(kasumi_prop_table, entry, node, hash) {
		if (strncmp(entry->name, name, KSM_PROP_NAME_MAX) == 0)
			return entry;
	}
	return NULL;
}

/*
 * Look up a property name and return its spoofed value, or NULL.
 * Caller must be in RCU read-side critical section.
 */
const char *kasumi_prop_get_spoofed(const char *name)
{
	struct kasumi_prop_entry *entry;

	if (!kasumi_feature_active(KSM_FEATURE_PROPERTY_SPOOF) ||
	    !READ_ONCE(kasumi_prop_enabled) || !name)
		return NULL;

	entry = kasumi_prop_find(name);
	return entry ? entry->value : NULL;
}

int kasumi_prop_get_prefix_match(const char *name, char *out,
				 size_t outlen)
{
	struct kasumi_prop_entry *entry;
	u32 hash;

	if (!kasumi_feature_active(KSM_FEATURE_PROPERTY_SPOOF) ||
	    !READ_ONCE(kasumi_prop_enabled) || !name || !out)
		return 0;

	hash = kasumi_prop_hash_name(name);
	hash_for_each_possible_rcu(kasumi_prop_table, entry, node, hash) {
		if (!(entry->flags & KSM_PROP_FLAG_PREFIX))
			continue;
		if (strncmp(entry->name, name,
			    strnlen(entry->name, KSM_PROP_NAME_MAX)) == 0) {
			strscpy(out, entry->value, outlen);
			return 1;
		}
	}
	return 0;
}

/* ======================================================================
 * Uname override
 * ====================================================================== */

/*
 * Apply uname overrides to a struct new_utsname buffer.
 * Called after the real newuname syscall fills the buffer.
 * Returns 1 if any field was modified, 0 otherwise.
 */
int kasumi_uname_apply_override(struct new_utsname *name)
{
	int modified = 0;
	struct kasumi_uname_override cfg;

	/*
	 * Uname spoof is an independent optional subsystem. It is gated only by
	 * its own switch and does not depend on the VFS feature mask or global
	 * kasumi_enabled state.
	 */
	if (!READ_ONCE(kasumi_uname_enabled) || !name)
		return 0;

	spin_lock(&kasumi_uname_lock);
	memcpy(&cfg, &kasumi_uname_config, sizeof(cfg));
	spin_unlock(&kasumi_uname_lock);

	if (cfg.flags & KSM_UTS_SYSNAME) {
		strscpy(name->sysname, cfg.sysname, sizeof(name->sysname));
		modified = 1;
	}
	if (cfg.flags & KSM_UTS_NODENAME) {
		strscpy(name->nodename, cfg.nodename, sizeof(name->nodename));
		modified = 1;
	}
	if (cfg.flags & KSM_UTS_RELEASE) {
		strscpy(name->release, cfg.release, sizeof(name->release));
		modified = 1;
	}
	if (cfg.flags & KSM_UTS_VERSION) {
		strscpy(name->version, cfg.version, sizeof(name->version));
		modified = 1;
	}
	if (cfg.flags & KSM_UTS_MACHINE) {
		strscpy(name->machine, cfg.machine, sizeof(name->machine));
		modified = 1;
	}

	return modified;
}

struct kasumi_uname_kretprobe_data {
	struct new_utsname __user *buf;
};

static bool kasumi_uname_wrapper;

/*
 * Capture the user output buffer while its argument is still intact. On arm64
 * __arm64_sys_newuname receives a pointer to pt_regs in x0, and the syscall
 * argument lives in that saved pt_regs. A direct sys_newuname receives the
 * output buffer in its first argument.
 */
static int kasumi_uname_krp_entry(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct kasumi_uname_kretprobe_data *data = (void *)ri->data;

	if (kasumi_uname_wrapper) {
		struct pt_regs *saved = (struct pt_regs *)KASUMI_REG0(regs);

		data->buf = saved ?
			(struct new_utsname __user *)KASUMI_REG0(saved) :
			NULL;
	} else {
		data->buf = (struct new_utsname __user *)KASUMI_REG0(regs);
	}
	return 0;
}

/*
 * Hook: newuname / __arm64_sys_newuname return probe.
 * Modifies the output buffer after the real syscall.
 */
static int kasumi_uname_krp_ret(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct kasumi_uname_kretprobe_data *data = (void *)ri->data;
	struct new_utsname __user *uname_buf = data->buf;
	struct new_utsname kname;
	long ret;

	if (!READ_ONCE(kasumi_uname_enabled))
		return 0;

	ret = regs_return_value(regs);
	if (ret != 0)
		return 0;

	if (!uname_buf)
		return 0;

	if (copy_from_user(&kname, uname_buf, sizeof(kname)))
		return 0;

	if (kasumi_uname_apply_override(&kname)) {
		if (copy_to_user(uname_buf, &kname, sizeof(kname)))
			return 0;
	}

	return 0;
}

static struct kretprobe kasumi_uname_krp = {
	.handler = kasumi_uname_krp_ret,
	.entry_handler = kasumi_uname_krp_entry,
	.data_size = sizeof(struct kasumi_uname_kretprobe_data),
	.maxactive = 64,
};

static bool kasumi_uname_krp_registered;

/* ======================================================================
 * Cmdline override
 * ====================================================================== */

/*
 * Returns the spoofed cmdline string, or NULL if no override is set.
 */
const char *kasumi_cmdline_get_override(size_t *len)
{
	const char *result;

	if (!kasumi_feature_active(KSM_FEATURE_CMDLINE_SPOOF) ||
	    !READ_ONCE(kasumi_cmdline_enabled))
		return NULL;

	result = READ_ONCE(kasumi_cmdline_value);
	if (len)
		*len = READ_ONCE(kasumi_cmdline_len);

	return result;
}

/* ======================================================================
 * Rule management (ioctl handlers)
 * ====================================================================== */

int kasumi_prop_add_rule(const char *name, const char *value, u32 flags)
{
	struct kasumi_prop_entry *entry;
	struct kasumi_prop_entry *old;
	u32 hash;

	if (!name || !value)
		return -EINVAL;

	if (kasumi_prop_count >= KSM_PROP_MAX_RULES)
		return -ENOSPC;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	strscpy(entry->name, name, KSM_PROP_NAME_MAX);
	strscpy(entry->value, value, KSM_PROP_VALUE_MAX);
	entry->flags = flags;

	hash = kasumi_prop_hash_name(name);

	spin_lock(&kasumi_prop_lock);
	/* Remove existing rule for the same name */
	hash_for_each_possible(kasumi_prop_table, old, node, hash) {
		if (strncmp(old->name, name, KSM_PROP_NAME_MAX) == 0) {
			hash_del_rcu(&old->node);
			kasumi_prop_count--;
			kfree_rcu(old, rcu);
			break;
		}
	}
	hash_add_rcu(kasumi_prop_table, &entry->node, hash);
	kasumi_prop_count++;
	WRITE_ONCE(kasumi_prop_enabled, true);
	spin_unlock(&kasumi_prop_lock);

	return 0;
}

int kasumi_prop_del_rule(const char *name)
{
	struct kasumi_prop_entry *entry;
	u32 hash;
	int found = 0;

	if (!name)
		return -EINVAL;

	hash = kasumi_prop_hash_name(name);

	spin_lock(&kasumi_prop_lock);
	hash_for_each_possible(kasumi_prop_table, entry, node, hash) {
		if (strncmp(entry->name, name, KSM_PROP_NAME_MAX) == 0) {
			hash_del_rcu(&entry->node);
			kasumi_prop_count--;
			found = 1;
			break;
		}
	}
	if (kasumi_prop_count == 0)
		WRITE_ONCE(kasumi_prop_enabled, false);
	spin_unlock(&kasumi_prop_lock);

	if (!found)
		return -ENOENT;

	synchronize_rcu();
	kfree(entry);
	return 0;
}

int kasumi_uname_set_override(struct kasumi_uname_override *arg)
{
	const u32 allowed = KSM_UTS_SYSNAME | KSM_UTS_NODENAME |
			    KSM_UTS_RELEASE | KSM_UTS_VERSION | KSM_UTS_MACHINE;
	struct kasumi_uname_override copy;

	if (!arg || (arg->flags & ~allowed))
		return -EINVAL;

	copy = *arg;
	copy.sysname[KSM_UTS_FIELD_MAX - 1] = '\0';
	copy.nodename[KSM_UTS_FIELD_MAX - 1] = '\0';
	copy.release[KSM_UTS_FIELD_MAX - 1] = '\0';
	copy.version[KSM_UTS_FIELD_MAX - 1] = '\0';
	copy.machine[KSM_UTS_FIELD_MAX - 1] = '\0';

	spin_lock(&kasumi_uname_lock);
	memcpy(&kasumi_uname_config, &copy, sizeof(kasumi_uname_config));
	spin_unlock(&kasumi_uname_lock);

	return 0;
}

int kasumi_uname_set_enabled(bool enabled)
{
	if (enabled && !READ_ONCE(kasumi_uname_krp_registered))
		return -EOPNOTSUPP;
	WRITE_ONCE(kasumi_uname_enabled, enabled);
	return 0;
}

int kasumi_cmdline_set_override(const char *value, u32 flags)
{
	char *new_val;
	size_t len;

	(void)flags;

	if (!value) {
		spin_lock(&kasumi_cmdline_lock);
		kfree(kasumi_cmdline_value);
		kasumi_cmdline_value = NULL;
		kasumi_cmdline_len = 0;
		WRITE_ONCE(kasumi_cmdline_enabled, false);
		spin_unlock(&kasumi_cmdline_lock);
		return 0;
	}

	len = strnlen(value, KSM_CMDLINE_MAX);
	new_val = kmemdup(value, len + 1, GFP_KERNEL);
	if (!new_val)
		return -ENOMEM;
	new_val[len] = '\0';

	spin_lock(&kasumi_cmdline_lock);
	kfree(kasumi_cmdline_value);
	kasumi_cmdline_value = new_val;
	kasumi_cmdline_len = len;
	WRITE_ONCE(kasumi_cmdline_enabled, true);
	spin_unlock(&kasumi_cmdline_lock);

	return 0;
}

void kasumi_property_spoof_get_status(struct kasumi_property_spoof_status *status)
{
	if (!status)
		return;
	status->property_rules = READ_ONCE(kasumi_prop_count);
	status->property_enabled = READ_ONCE(kasumi_prop_enabled);
	status->uname_enabled = READ_ONCE(kasumi_uname_enabled);
	status->cmdline_enabled = READ_ONCE(kasumi_cmdline_enabled);
	status->uname_hook = READ_ONCE(kasumi_uname_krp_registered);
}

/* ======================================================================
 * Init / Exit
 * ====================================================================== */

int kasumi_property_spoof_init(void)
{
	unsigned long addr;
	int ret;

	hash_init(kasumi_prop_table);
	WRITE_ONCE(kasumi_prop_enabled, false);
	kasumi_prop_count = 0;

	WRITE_ONCE(kasumi_uname_enabled, false);
	memset(&kasumi_uname_config, 0, sizeof(kasumi_uname_config));

	WRITE_ONCE(kasumi_cmdline_enabled, false);
	kasumi_cmdline_value = NULL;
	kasumi_cmdline_len = 0;

	/* Install uname hook */
	addr = kasumi_lookup_name_quiet("__arm64_sys_newuname");
	if (addr) {
		kasumi_uname_wrapper = true;
	} else {
		addr = kasumi_lookup_name_quiet("sys_newuname");
		kasumi_uname_wrapper = false;
	}
	if (addr) {
		kasumi_uname_krp.kp.addr = (kprobe_opcode_t *)addr;
		ret = register_kretprobe(&kasumi_uname_krp);
		if (!ret) {
			kasumi_uname_krp_registered = true;
			pr_info("Kasumi Next: uname hook installed\n");
		} else {
			pr_warn("Kasumi Next: uname hook failed: %d\n", ret);
		}
	}

	pr_info("Kasumi Next: property spoof initialized\n");
	return 0;
}

void kasumi_property_spoof_exit(void)
{
	struct kasumi_prop_entry *entry;
	struct hlist_node *tmp;
	int bkt;

	/* Cleanup uname hook */
	if (kasumi_uname_krp_registered) {
		unregister_kretprobe(&kasumi_uname_krp);
		kasumi_uname_krp_registered = false;
	}

	/* Cleanup property rules */
	WRITE_ONCE(kasumi_prop_enabled, false);
	spin_lock(&kasumi_prop_lock);
	hash_for_each_safe(kasumi_prop_table, bkt, tmp, entry, node) {
		hash_del_rcu(&entry->node);
		kfree(entry);
	}
	kasumi_prop_count = 0;
	spin_unlock(&kasumi_prop_lock);
	synchronize_rcu();

	/* Cleanup cmdline */
	spin_lock(&kasumi_cmdline_lock);
	kfree(kasumi_cmdline_value);
	kasumi_cmdline_value = NULL;
	kasumi_cmdline_len = 0;
	WRITE_ONCE(kasumi_cmdline_enabled, false);
	spin_unlock(&kasumi_cmdline_lock);

	pr_info("Kasumi Next: property spoof exited\n");
}
