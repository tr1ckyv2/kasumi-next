/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_CONFLICT_RESOLVER_H
#define _KASUMI_CONFLICT_RESOLVER_H

#include <linux/types.h>

#ifndef KSM_CONFLICT_OVERLAPPING_RULE
#define KSM_CONFLICT_OVERLAPPING_RULE 4
#endif

/* Internal rule types tracked by the conflict resolver. These are not part of
 * the userspace ABI. Zero is accepted on input for legacy hide callers. */
#define KASUMI_CONFLICT_RULE_HIDE 0x1001U
#define KASUMI_CONFLICT_RULE_REDIRECT 0x1002U
#define KASUMI_CONFLICT_RULE_MERGE 0x1003U
#define KASUMI_CONFLICT_RULE_WHITEOUT 0x1004U

struct kasumi_conflict_info {
	int kind;
	char visible_path[256];
	char existing_source[256];
	char new_source[256];
	u32 existing_type;
	u32 new_type;
	u32 existing_flags;
	u32 existing_module_id;
};

struct kasumi_rule_meta {
	u32 rule_type;
	u32 flags;
	u32 module_id;
	char source_path[256];
};

struct kasumi_conflict_pending {
	bool active;
	char visible_path[256];
	struct kasumi_rule_meta old_rule;
	struct kasumi_rule_meta new_rule;
};

#define KASUMI_CONFLICT_MAX_PATH_RULES 8

int kasumi_conflict_check(const char *visible_path,
			  const char *new_source_path,
			  u32 new_rule_type,
			  struct kasumi_conflict_info *out_info);

bool kasumi_rule_get_winner_meta(const char *visible_path,
				 struct kasumi_rule_meta *out);
int kasumi_rule_get_path_metas(const char *visible_path,
			       struct kasumi_rule_meta *out, int max);

void kasumi_conflict_prepare_add(const char *visible_path,
				 const char *source_path,
				 u32 rule_type, u32 flags, u32 module_id,
				 struct kasumi_conflict_pending *pending);
void kasumi_conflict_commit_add(struct kasumi_conflict_pending *pending);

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
void kasumi_conflict_on_rule_removed_meta(const char *visible_path,
					  const struct kasumi_rule_meta *removed);

int kasumi_conflict_resolver_init(void);
void kasumi_conflict_resolver_reset(void);
void kasumi_conflict_resolver_exit(void);

#endif /* _KASUMI_CONFLICT_RESOLVER_H */
