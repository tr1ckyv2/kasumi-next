/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_WHITEOUT_H
#define _KASUMI_WHITEOUT_H

#include <linux/types.h>

/* Check if a path has a whiteout rule. Returns 1 if whited out. */
int kasumi_whiteout_check(const char *path);

/* Should VFS skip kasumi processing for this path? */
bool kasumi_whiteout_should_skip(const char *visible_path);

/* Rule management */
int kasumi_whiteout_add(const char *path, u32 flags);
int kasumi_whiteout_del(const char *path);
int kasumi_whiteout_list(char *buf, size_t buflen, int offset, int *total);
int kasumi_whiteout_rule_count(void);

/* Lifecycle */
int kasumi_whiteout_init(void);
void kasumi_whiteout_exit(void);

#endif /* _KASUMI_WHITEOUT_H */
