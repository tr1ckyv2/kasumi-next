/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_DPATH_CLEAN_H
#define _KASUMI_DPATH_CLEAN_H

#include <linux/fs.h>
#include <linux/mm.h>

/* Rewrite a kasumi-managed path to its visible form. */
int kasumi_dpath_rewrite_visible(const struct path *path,
				 char *buf, size_t buflen);

/* Filter /proc/<pid>/fd/<N> readlink. Returns 1 if rewritten. */
int kasumi_dpath_filter_fd_readlink(struct file *file,
				    char *buf, size_t buflen);

/* Filter /proc/<pid>/maps pathname. Returns 1 if rewritten. */
int kasumi_dpath_filter_maps_pathname(const struct file *file,
				      const char *original_path,
				      char *out_buf, size_t out_buflen);

/* Post-process d_path() output. Returns 1 if rewritten. */
int kasumi_dpath_postprocess(const struct path *path,
			     char *buf, char *dpath_result);

/* Filter /proc/<pid>/map_files readlink. Returns 1 if rewritten. */
int kasumi_dpath_filter_map_files(struct vm_area_struct *vma,
				  char *buf, size_t buflen);

/* Policy control */
int kasumi_dpath_set_enabled(bool enabled);
bool kasumi_dpath_is_enabled(void);

/* Lifecycle */
int kasumi_dpath_clean_init(void);
void kasumi_dpath_clean_exit(void);

#endif /* _KASUMI_DPATH_CLEAN_H */
