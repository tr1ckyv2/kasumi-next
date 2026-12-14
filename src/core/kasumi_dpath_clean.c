// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - d_path & /proc/PID/fd Symlink Cleanup
 *
 * Ensures that /proc/<pid>/maps pathnames, /proc/<pid>/fd/*
 * symlink targets, and d_path() output for kasumi-managed files
 * always show the visible path rather than the source path.
 *
 * Author: tr1ckyv2 (kasumi-next integration)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/sched.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>

#include "kasumi_runtime.h"
#include "kasumi_path_policy.h"
#include "kasumi_overlay.h"
#include "kasumi_store.h"
#include "kasumi_dpath_clean.h"

static bool kasumi_dpath_clean_enabled;

/* ======================================================================
 * Path rewrite core
 * ====================================================================== */

int kasumi_dpath_rewrite_visible(const struct path *path,
				 char *buf, size_t buflen)
{
	struct kasumi_live_rule *rule;
	const char *visible;

	if (!READ_ONCE(kasumi_dpath_clean_enabled) || !path || !buf)
		return 0;

	/*
	 * Check if this path's dentry/mount has a kasumi rule.
	 * kasumi_find_rule_by_source_path checks the live rule store.
	 */
	rule = kasumi_find_rule_by_source_path(path);
	if (!rule)
		return 0;

	/* Get the visible path string from the rule. */
	visible = kasumi_rule_get_visible_path(rule);
	if (!visible || visible[0] != '/')
		return 0;

	/* Overwrite the buffer with the visible path. */
	{
		size_t vlen = strlen(visible);
		if (vlen >= buflen)
			return 0;
		memcpy(buf + buflen - vlen - 1, visible, vlen);
		buf[buflen - 1] = '\0';
		return 1;
	}
}

/* ======================================================================
 * /proc/<pid>/fd/<N> readlink override
 * ====================================================================== */

int kasumi_dpath_filter_fd_readlink(struct file *file,
				    char *buf, size_t buflen)
{
	const struct path *path;

	if (!READ_ONCE(kasumi_dpath_clean_enabled) || !file)
		return 0;

	path = &file->f_path;
	return kasumi_dpath_rewrite_visible(path, buf, buflen);
}

/* ======================================================================
 * /proc/<pid>/maps pathname column cleanup
 * ====================================================================== */

int kasumi_dpath_filter_maps_pathname(const struct file *file,
				      const char *original_path,
				      char *out_buf, size_t out_buflen)
{
	struct kasumi_live_rule *rule;
	const char *visible;

	if (!READ_ONCE(kasumi_dpath_clean_enabled))
		return 0;

	if (!file || !original_path)
		return 0;

	(rule = kasumi_find_rule_by_source_path(&file->f_path));
	if (!rule)
		return 0;

	visible = kasumi_rule_get_visible_path(rule);
	if (!visible)
		return 0;

	strscpy(out_buf, visible, out_buflen);
	return 1;
}

/* ======================================================================
 * d_path() post-processing
 * ====================================================================== */

int kasumi_dpath_postprocess(const struct path *path,
			     char *buf, char *dpath_result)
{
	struct kasumi_live_rule *rule;
	const char *visible;
	size_t vlen, olen;

	if (!READ_ONCE(kasumi_dpath_clean_enabled) || !path || !buf)
		return 0;

	rule = kasumi_find_rule_by_source_path(path);
	if (!rule)
		return 0;

	visible = kasumi_rule_get_visible_path(rule);
	if (!visible)
		return 0;

	olen = strlen(dpath_result);
	vlen = strlen(visible);

	if (vlen > olen) {
		memmove(dpath_result - (vlen - olen), visible, vlen + 1);
		return 1;
	} else if (vlen < olen) {
		memmove(dpath_result + (olen - vlen), visible, vlen + 1);
		return 1;
	} else {
		memcpy(dpath_result, visible, vlen + 1);
		return 1;
	}
}

/* ======================================================================
 * /proc/<pid>/map_files/ADDR-ADDR readlink
 * ====================================================================== */

int kasumi_dpath_filter_map_files(struct vm_area_struct *vma,
				  char *buf, size_t buflen)
{
	struct file *file;

	if (!READ_ONCE(kasumi_dpath_clean_enabled))
		return 0;

	if (!vma || !vma->vm_file)
		return 0;

	file = vma->vm_file;
	return kasumi_dpath_rewrite_visible(&file->f_path, buf, buflen);
}

/* ======================================================================
 * Policy & Lifecycle
 * ====================================================================== */

int kasumi_dpath_set_enabled(bool enabled)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, enabled);
	pr_info("Kasumi: d_path cleanup %s\n",
		enabled ? "enabled" : "disabled");
	return 0;
}

bool kasumi_dpath_is_enabled(void)
{
	return READ_ONCE(kasumi_dpath_clean_enabled);
}

int kasumi_dpath_clean_init(void)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, true);
	pr_info("Kasumi: d_path cleanup initialized (enabled)\n");
	return 0;
}

void kasumi_dpath_clean_exit(void)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, false);
	pr_info("Kasumi: d_path cleanup exited\n");
}
