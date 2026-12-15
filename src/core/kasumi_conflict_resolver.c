// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Conflict Resolution for Overlapping Rules
 *
 * When two modules redirect the same visible path, the rule store keeps the
 * newer one. This module records the superseded mapping so a later removal can
 * put the previous rule back.
 *
 * Author: tr1ckyv2 (kasumi-next integration)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/jhash.h>
#include <linux/ktime.h>

#include "kasumi_runtime.h"
#include "kasumi_store.h"
#include "kasumi_path_policy.h"
#include "kasumi_conflict_resolver.h"

#define KSM_CONFLICT_HASH_BITS 8
#define KSM_CONFLICT_MAX_SHADOW 256

struct kasumi_shadow_rule {
	struct hlist_node node;
	struct rcu_head rcu;
	char visible_path[KSM_MAX_LEN_PATHNAME];
	char source_path[KSM_MAX_LEN_PATHNAME];
	u32 rule_type;
	u32 flags;
	u64 timestamp_ns;
	u32 module_id;
};

static DEFINE_HASHTABLE(kasumi_shadow_table, KSM_CONFLICT_HASH_BITS);
static DEFINE_SPINLOCK(kasumi_shadow_lock);
static int kasumi_shadow_count;

static u32 kasumi_shadow_hash(const char *path)
{
	return jhash(path, strnlen(path, KSM_MAX_LEN_PATHNAME), 0x53484457);
}

/*
 * Reads the source path of the rule that currently decides @visible_path.
 * kasumi_rule_get_source() resolves by pathname and fills a caller-owned
 * snapshot; the path reference it captures must be released.
 */
static bool kasumi_conflict_existing_source(const char *visible_path,
					    char *out, size_t outlen)
{
	struct kasumi_rule_source source;
	bool found;

	memset(&source, 0, sizeof(source));
	if (!kasumi_rule_get_source(visible_path, &source))
		return false;

	found = source.path.dentry != NULL;
	if (found) {
		char *resolved = kasumi_resolve_target(visible_path);

		if (resolved) {
			strscpy(out, resolved, outlen);
			kfree(resolved);
		} else {
			found = false;
		}
	}

	kasumi_rule_source_put(&source);
	return found;
}

/* ======================================================================
 * Conflict detection
 * ====================================================================== */

int kasumi_conflict_check(const char *visible_path,
			  const char *new_source_path,
			  u32 new_rule_type,
			  struct kasumi_conflict_info *out_info)
{
	char existing_source[KSM_MAX_LEN_PATHNAME];

	if (!visible_path || !new_source_path)
		return 0;

	if (!kasumi_rule_vpath_visible(visible_path))
		return 0;

	if (!kasumi_conflict_existing_source(visible_path, existing_source,
					     sizeof(existing_source)))
		return 0;

	/* Same source = update, not a conflict */
	if (strcmp(existing_source, new_source_path) == 0)
		return 0;

	if (out_info) {
		out_info->kind = KSM_CONFLICT_OVERLAPPING_RULE;
		strscpy(out_info->visible_path, visible_path,
			KSM_MAX_LEN_PATHNAME);
		strscpy(out_info->existing_source, existing_source,
			KSM_MAX_LEN_PATHNAME);
		strscpy(out_info->new_source, new_source_path,
			KSM_MAX_LEN_PATHNAME);
		out_info->existing_type = 0;
		out_info->new_type = new_rule_type;
	}

	return KSM_CONFLICT_OVERLAPPING_RULE;
}

/* ======================================================================
 * Shadow rule management
 * ====================================================================== */

int kasumi_conflict_shadow_save(const char *visible_path,
				const char *source_path,
				u32 rule_type, u32 flags,
				u32 module_id)
{
	struct kasumi_shadow_rule *shadow, *old;
	u32 hash;

	if (!visible_path || !source_path)
		return -EINVAL;

	if (kasumi_shadow_count >= KSM_CONFLICT_MAX_SHADOW)
		return -ENOSPC;

	shadow = kzalloc(sizeof(*shadow), GFP_KERNEL);
	if (!shadow)
		return -ENOMEM;

	strscpy(shadow->visible_path, visible_path, KSM_MAX_LEN_PATHNAME);
	strscpy(shadow->source_path, source_path, KSM_MAX_LEN_PATHNAME);
	shadow->rule_type = rule_type;
	shadow->flags = flags;
	shadow->module_id = module_id;
	shadow->timestamp_ns = ktime_get_ns();

	hash = kasumi_shadow_hash(visible_path);

	spin_lock(&kasumi_shadow_lock);
	hash_for_each_possible(kasumi_shadow_table, old, node, hash) {
		if (strcmp(old->visible_path, visible_path) == 0 &&
		    strcmp(old->source_path, source_path) == 0) {
			hash_del_rcu(&old->node);
			kasumi_shadow_count--;
			kfree_rcu(old, rcu);
			break;
		}
	}

	hash_add_rcu(kasumi_shadow_table, &shadow->node, hash);
	kasumi_shadow_count++;

	spin_unlock(&kasumi_shadow_lock);

	pr_info("Kasumi: shadow saved for %s (was: %s)\n",
		visible_path, source_path);
	return 0;
}

/*
 * Re-applies one shadow entry through the public hide-rule path. The rule
 * store owns the actual mapping; this only restores what it displaced.
 */
static int kasumi_conflict_restore_entry(struct kasumi_shadow_rule *shadow)
{
	int ret;

	ret = kasumi_add_hide_rule(shadow->source_path, shadow->flags);
	if (ret)
		return ret;

	return 0;
}

int kasumi_conflict_shadow_restore(const char *visible_path)
{
	struct kasumi_shadow_rule *shadow;
	struct hlist_node *tmp;
	u32 hash;
	int bkt;
	int restored = 0;

	if (!visible_path)
		return 0;

	hash = kasumi_shadow_hash(visible_path);

	spin_lock(&kasumi_shadow_lock);
	hash_for_each_safe(kasumi_shadow_table, bkt, tmp, shadow, node) {
		if (strcmp(shadow->visible_path, visible_path) != 0)
			continue;

		if (kasumi_conflict_restore_entry(shadow) == 0) {
			restored++;
			hash_del_rcu(&shadow->node);
			kasumi_shadow_count--;
			kfree_rcu(shadow, rcu);
		}
	}
	spin_unlock(&kasumi_shadow_lock);

	if (restored > 0)
		pr_info("Kasumi: restored %d shadow rule(s) for %s\n",
			restored, visible_path);

	return restored;
}

/* ======================================================================
 * High-level: resolve and add
 * ====================================================================== */

int kasumi_conflict_resolve_and_add(const char *visible_path,
				    const char *source_path,
				    u32 rule_type, u32 flags,
				    u32 module_id)
{
	struct kasumi_conflict_info info = {0};
	int conflict;

	(void)rule_type;

	conflict = kasumi_conflict_check(visible_path, source_path,
					 rule_type, &info);

	if (conflict == KSM_CONFLICT_OVERLAPPING_RULE) {
		kasumi_conflict_shadow_save(visible_path,
					    info.existing_source,
					    0, flags, module_id);
		pr_info("Kasumi: overlapping rule for %s: %s replaced by %s\n",
			visible_path, info.existing_source, source_path);
	}

	return kasumi_add_hide_rule(source_path, flags);
}

void kasumi_conflict_on_rule_removed(const char *visible_path)
{
	if (!visible_path)
		return;

	kasumi_conflict_shadow_restore(visible_path);
}

/* ======================================================================
 * Lifecycle
 * ====================================================================== */

int kasumi_conflict_resolver_init(void)
{
	hash_init(kasumi_shadow_table);
	kasumi_shadow_count = 0;
	pr_info("Kasumi: conflict resolver initialized\n");
	return 0;
}

void kasumi_conflict_resolver_exit(void)
{
	struct kasumi_shadow_rule *shadow;
	struct hlist_node *tmp;
	int bkt;

	spin_lock(&kasumi_shadow_lock);
	hash_for_each_safe(kasumi_shadow_table, bkt, tmp, shadow, node) {
		hash_del_rcu(&shadow->node);
		kfree(shadow);
	}
	kasumi_shadow_count = 0;
	spin_unlock(&kasumi_shadow_lock);

	synchronize_rcu();
	pr_info("Kasumi: conflict resolver exited\n");
}
