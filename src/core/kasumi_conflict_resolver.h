/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_CONFLICT_RESOLVER_H
#define _KASUMI_CONFLICT_RESOLVER_H

#include <linux/types.h>

#ifndef KSM_CONFLICT_OVERLAPPING_RULE
#define KSM_CONFLICT_OVERLAPPING_RULE 4
#endif

struct kasumi_conflict_info {
	int kind;
	char visible_path[256];
	char existing_source[256];
	char new_source[256];
	u32 existing_type;
	u32 new_type;
};

int kasumi_conflict_check(const char *visible_path,
			  const char *new_source_path,
			  u32 new_rule_type,
			  struct kasumi_conflict_info *out_info);

int kasumi_conflict_shadow_save(const char *visible_path,
				const char *source_path,
				u32 rule_type, u32 flags,
				u32 module_id);
int kasumi_conflict_shadow_restore(const char *visible_path);

int kasumi_conflict_resolve_and_add(const char *visible_path,
				    const char *source_path,
				    u32 rule_type, u32 flags,
				    u32 module_id);

void kasumi_conflict_on_rule_removed(const char *visible_path);

int kasumi_conflict_resolver_init(void);
void kasumi_conflict_resolver_exit(void);

#endif /* _KASUMI_CONFLICT_RESOLVER_H */
