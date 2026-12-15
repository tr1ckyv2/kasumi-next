// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - d_path & /proc/PID/fd Symlink Cleanup
 *
 * Ensures that /proc/<pid>/maps pathnames, /proc/<pid>/fd/\*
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

static bool kasumi_dpath_clean_active(void)
{
	return READ_ONCE(kasumi_dpath_clean_enabled) &&
	       kasumi_feature_active(KSM_FEATURE_DPATH_CLEAN);
}

/*
 * Resolves the visible form of a kasumi-managed source path.
 * kasumi_rule_get_visible_path() owns rule lookup, generation checks and
 * path composition; this helper only supplies the scratch buffer.
 * Returns true when the caller's buffer now holds a usable absolute path.
 */
static bool kasumi_dpath_resolve(const struct path *source,
				 char *buf, size_t buflen)
{
	if (!source || !buf || buflen < 2)
		return false;

	buf[0] = '\0';
	if (!kasumi_rule_get_visible_path(source, buf, buflen))
		return false;

	/* A visible path is always absolute; anything else is not usable. */
	return buf[0] == '/';
}

/* ======================================================================
 * Path rewrite core
 * ====================================================================== */

int kasumi_dpath_rewrite_visible(const struct path *path,
				 char *buf, size_t buflen)
{
	if (!kasumi_dpath_clean_active() || !path || !buf)
		return 0;

	if (!kasumi_dpath_resolve(path, buf, buflen))
		return 0;

	return 1;
}

/* ======================================================================
 * /proc/<pid>/fd/<N> readlink override
 * ====================================================================== */

int kasumi_dpath_filter_fd_readlink(struct file *file,
				    char *buf, size_t buflen)
{
	if (!kasumi_dpath_clean_active() || !file)
		return 0;

	return kasumi_dpath_rewrite_visible(&file->f_path, buf, buflen);
}

/* ======================================================================
 * /proc/<pid>/maps pathname column cleanup
 * ====================================================================== */

int kasumi_dpath_filter_maps_pathname(const struct file *file,
				      const char *original_path,
				      char *out_buf, size_t out_buflen)
{
	char visible[KSM_MAX_LEN_PATHNAME];

	if (!kasumi_dpath_clean_active())
		return 0;

	if (!file || !out_buf || out_buflen < 2)
		return 0;

	if (!kasumi_dpath_resolve(&file->f_path, visible, sizeof(visible)))
		return 0;

	/* The original pathname is context only; the visible path wins. */
	(void)original_path;
	strscpy(out_buf, visible, out_buflen);
	return 1;
}

/* ======================================================================
 * d_path() post-processing
 *
 * `buf` is the caller's scratch space; `dpath_result` points at the
 * string d_path() already produced. d_path() returns a pointer into the
 * end of its buffer, so the visible path must keep the same tail
 * alignment: shorter results advance the start, longer ones must refuse
 * to run past the beginning of the scratch buffer.
 * ====================================================================== */

int kasumi_dpath_postprocess(const struct path *path,
			     char *buf, char *dpath_result)
{
	char visible[KSM_MAX_LEN_PATHNAME];
	size_t vlen, olen;

	if (!kasumi_dpath_clean_active() || !path)
		return 0;

	if (!buf || !dpath_result)
		return 0;

	if (!kasumi_dpath_resolve(path, visible, sizeof(visible)))
		return 0;

	olen = strlen(dpath_result);
	vlen = strlen(visible);

	if (vlen == olen) {
		memcpy(dpath_result, visible, vlen + 1);
		return 1;
	}

	if (vlen < olen) {
		/* Same tail, earlier start: only move within the result. */
		memmove(dpath_result + (olen - vlen), visible, vlen + 1);
		return 1;
	}

	/* A longer visible path needs room before the current start. */
	if ((size_t)(dpath_result - buf) < vlen - olen)
		return 0;

	memmove(dpath_result - (vlen - olen), visible, vlen + 1);
	return 1;
}

/* ======================================================================
 * /proc/<pid>/map_files/ADDR-ADDR readlink
 * ====================================================================== */

int kasumi_dpath_filter_map_files(struct vm_area_struct *vma,
				  char *buf, size_t buflen)
{
	if (!kasumi_dpath_clean_active())
		return 0;

	if (!vma || !vma->vm_file)
		return 0;

	return kasumi_dpath_rewrite_visible(&vma->vm_file->f_path, buf, buflen);
}

/* ======================================================================
 * Policy & Lifecycle
 * ====================================================================== */

int kasumi_dpath_set_enabled(bool enabled)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, enabled);
	pr_info("Kasumi Next: d_path cleanup %s\n",
		enabled ? "enabled" : "disabled");
	return 0;
}

bool kasumi_dpath_is_enabled(void)
{
	return kasumi_dpath_clean_active();
}

int kasumi_dpath_clean_init(void)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, true);
	pr_info("Kasumi Next: d_path cleanup initialized (enabled)\n");
	return 0;
}

void kasumi_dpath_clean_exit(void)
{
	WRITE_ONCE(kasumi_dpath_clean_enabled, false);
	pr_info("Kasumi Next: d_path cleanup exited\n");
}
