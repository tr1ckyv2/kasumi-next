// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - statx() Override Hook
 *
 * Defeats reconciliation-based mount detection by clearing
 * STATX_ATTR_MOUNT_ROOT on kasumi-managed paths (JingMatrix/Demo
 * recon.cpp approach).
 *
 * Author: tr1ckyv2 (kasumi-next integration)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ftrace.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/stat.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <asm/unistd.h>

#include "kasumi_runtime.h"
#include "kasumi_path_policy.h"
#include "kasumi_overlay.h"
#include "kasumi_store.h"
#include "kasumi_statx_hook.h"

/*
 * Kretprobe register access. kasumi_vfs_hooks.c defines these privately for
 * five architectures; the header does not publish them, so mirror the same
 * forms here instead of reaching across translation units.
 */
#ifndef KASUMI_REG0
#if defined(__aarch64__)
#define KASUMI_REG0(regs) ((regs)->regs[0])
#define KASUMI_REG1(regs) ((regs)->regs[1])
#define KASUMI_REG2(regs) ((regs)->regs[2])
#define KASUMI_REG3(regs) ((regs)->regs[3])
#define KASUMI_REG4(regs) ((regs)->regs[4])
#elif defined(__x86_64__)
#define KASUMI_REG0(regs) ((regs)->di)
#define KASUMI_REG1(regs) ((regs)->si)
#define KASUMI_REG2(regs) ((regs)->dx)
#define KASUMI_REG3(regs) ((regs)->cx)
#define KASUMI_REG4(regs) ((regs)->r8)
#elif defined(__arm__)
#define KASUMI_REG0(regs) ((regs)->uregs[0])
#define KASUMI_REG1(regs) ((regs)->uregs[1])
#define KASUMI_REG2(regs) ((regs)->uregs[2])
#define KASUMI_REG3(regs) ((regs)->uregs[3])
#define KASUMI_REG4(regs) ((regs)->uregs[4])
#else
#define KASUMI_REG0(regs) (0)
#define KASUMI_REG1(regs) (0)
#define KASUMI_REG2(regs) (0)
#define KASUMI_REG3(regs) (0)
#define KASUMI_REG4(regs) (0)
#endif
#endif



#ifndef STATX_ATTR_MOUNT_ROOT
#define STATX_ATTR_MOUNT_ROOT 0x00008000U
#endif
#ifndef STATX_ATTR_MOUNT_POINT
#define STATX_ATTR_MOUNT_POINT 0x00010000U
#endif

static u32 kasumi_statx_clear_mask;

/* ======================================================================
 * Path resolution: check if a user path is kasumi-managed
 * ====================================================================== */

static bool kasumi_statx_path_is_managed(int dfd, const char __user *filename)
{
	struct path path;
	char *kbuf;
	int ret;

	if (!filename)
		return false;

	kbuf = kmalloc(KSM_MAX_LEN_PATHNAME, GFP_KERNEL);
	if (!kbuf)
		return false;

	ret = strncpy_from_user(kbuf, filename, KSM_MAX_LEN_PATHNAME - 1);
	if (ret < 0) {
		kfree(kbuf);
		return false;
	}
	kbuf[ret] = '\0';

	rcu_read_lock();
	ret = kern_path(kbuf, LOOKUP_FOLLOW, &path);
	rcu_read_unlock();

	kfree(kbuf);

	if (ret)
		return false;

	{
		char visible[KSM_MAX_LEN_PATHNAME];
		bool managed = false;

		/*
		 * A managed path has a visible form that differs from the source
		 * path. kasumi_rule_get_visible_path() owns the rule lookup and
		 * returns false when no rule decides this path.
		 */
		if (kasumi_rule_get_visible_path(&path, visible, sizeof(visible))
		    && strcmp(visible, kbuf) != 0)
			managed = true;

		path_put(&path);
		return managed;
	}
}

/* ======================================================================
 * statx buffer modification
 * ====================================================================== */

static int kasumi_statx_clear_attrs(struct statx __user *buffer)
{
	struct statx kstat;

	if (!buffer)
		return -EFAULT;

	if (copy_from_user(&kstat, buffer, sizeof(kstat)))
		return -EFAULT;

	if (kasumi_statx_clear_mask & STATX_ATTR_MOUNT_ROOT)
		kstat.stx_attributes &= ~STATX_ATTR_MOUNT_ROOT;
	if (kasumi_statx_clear_mask & STATX_ATTR_MOUNT_POINT)
		kstat.stx_attributes &= ~STATX_ATTR_MOUNT_POINT;
	kstat.stx_attributes_mask &= ~kasumi_statx_clear_mask;

	if (copy_to_user(buffer, &kstat, sizeof(kstat)))
		return -EFAULT;

	return 0;
}

/* ======================================================================
 * kretprobe on the statx syscall entry
 * ====================================================================== */

static int kasumi_statx_sys_krp_ret(struct kretprobe_instance *ri,
				    struct pt_regs *regs)
{
	long ret;
	int dfd;
	const char __user *filename;
	unsigned int mask;
	struct statx __user *buffer;

	(void)ri;

	if (!kasumi_feature_active(KSM_FEATURE_STATX_OVERRIDE) ||
	    !READ_ONCE(kasumi_statx_clear_mask))
		return 0;

	ret = regs_return_value(regs);
	if (ret != 0)
		return 0;

	/*
	 * On arm64 the syscall args map to x0-x4:
	 *   x0=dfd, x1=filename, x2=flags, x3=mask, x4=buffer
	 */
	dfd = (int)KASUMI_REG0(regs);
	filename = (const char __user *)KASUMI_REG1(regs);
	mask = (unsigned int)KASUMI_REG3(regs);
	buffer = (struct statx __user *)KASUMI_REG4(regs);

	if (!(mask & (STATX_ATTR_MOUNT_ROOT | STATX_ATTR_MOUNT_POINT)))
		return 0;

	if (!kasumi_statx_path_is_managed(dfd, filename))
		return 0;

	kasumi_statx_clear_attrs(buffer);

	return 0;
}

static struct kretprobe kasumi_statx_sys_krp = {
	.handler = kasumi_statx_sys_krp_ret,
	.maxactive = 128,
};

static bool kasumi_statx_sys_registered;
static DEFINE_MUTEX(kasumi_statx_hook_lock);

/* Keep the syscall kretprobe out of the hot path until the feature is
 * enabled. A kretprobe on arm64 traps every statx() call through the
 * kprobe BRK handler even when its handler has nothing to do. */
void kasumi_statx_hook_sync(void)
{
	bool want;

	if (!kasumi_statx_sys_krp.kp.addr)
		return;
	mutex_lock(&kasumi_statx_hook_lock);
	want = kasumi_feature_active(KSM_FEATURE_STATX_OVERRIDE) &&
	       READ_ONCE(kasumi_statx_clear_mask) != 0;
	if (want && !kasumi_statx_sys_registered) {
		if (!register_kretprobe(&kasumi_statx_sys_krp)) {
			kasumi_statx_sys_registered = true;
			pr_info("Kasumi Next: statx hook registered\n");
		}
	} else if (!want && kasumi_statx_sys_registered) {
		unregister_kretprobe(&kasumi_statx_sys_krp);
		kasumi_statx_sys_registered = false;
		pr_info("Kasumi Next: statx hook unregistered\n");
	}
	mutex_unlock(&kasumi_statx_hook_lock);
}

/* ======================================================================
 * Policy configuration
 * ====================================================================== */

int kasumi_statx_set_policy(u32 clear_mask)
{
	clear_mask &= (STATX_ATTR_MOUNT_ROOT | STATX_ATTR_MOUNT_POINT);
	WRITE_ONCE(kasumi_statx_clear_mask, clear_mask);

	kasumi_statx_hook_sync();
	pr_info("Kasumi Next: statx override policy set: clear_mask=0x%08x\n",
		clear_mask);
	return 0;
}

u32 kasumi_statx_get_policy(void)
{
	return READ_ONCE(kasumi_statx_clear_mask);
}

bool kasumi_statx_hook_ready(void)
{
	return READ_ONCE(kasumi_statx_sys_registered);
}

/* ======================================================================
 * Init / Exit
 * ====================================================================== */

int kasumi_statx_hook_init(void)
{
	unsigned long addr;

	/* Default policy: clear STATX_ATTR_MOUNT_ROOT */
	kasumi_statx_clear_mask = STATX_ATTR_MOUNT_ROOT;

	addr = kasumi_lookup_name_quiet("__arm64_sys_statx");
	if (!addr)
		addr = kasumi_lookup_name_quiet("do_statx");
	if (!addr)
		addr = kasumi_lookup_name_quiet("vfs_statx");

	if (addr) {
		kasumi_statx_sys_krp.kp.addr = (kprobe_opcode_t *)addr;
		pr_info("Kasumi Next: statx hook prepared (registered on demand)\n");
		return 0;
	}

	pr_warn("Kasumi Next: statx hook not installed (no target symbol found)\n");
	return -ENOENT;
}

void kasumi_statx_hook_exit(void)
{
	if (kasumi_statx_sys_registered) {
		unregister_kretprobe(&kasumi_statx_sys_krp);
		kasumi_statx_sys_registered = false;
	}

	WRITE_ONCE(kasumi_statx_clear_mask, 0);
	pr_info("Kasumi Next: statx hook exited\n");
}
