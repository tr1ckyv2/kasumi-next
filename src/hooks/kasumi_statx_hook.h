/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_STATX_HOOK_H
#define _KASUMI_STATX_HOOK_H

#include <linux/types.h>

/* Set which statx attribute bits to clear for kasumi-managed paths.
 * Supported: STATX_ATTR_MOUNT_ROOT (0x8000), STATX_ATTR_MOUNT_POINT (0x10000) */
int kasumi_statx_set_policy(u32 clear_mask);
u32 kasumi_statx_get_policy(void);
bool kasumi_statx_hook_ready(void);

int kasumi_statx_hook_init(void);
void kasumi_statx_hook_sync(void);
void kasumi_statx_hook_exit(void);

#endif /* _KASUMI_STATX_HOOK_H */
