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
#include "kasumi_transaction.h"
#include "kasumi_whiteout.h"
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
	u32 refcount;
	char replacement_source[KSM_MAX_LEN_PATHNAME];
	u32 replacement_type;
	u32 replacement_module_id;
};

static DEFINE_HASHTABLE(kasumi_shadow_table, KSM_CONFLICT_HASH_BITS);
static DEFINE_SPINLOCK(kasumi_shadow_lock);
static int kasumi_shadow_count;

static u32 kasumi_shadow_hash(const char *path)
{
	return jhash(path, strnlen(path, KSM_MAX_LEN_PATHNAME), 0x53484457);
}

static u32 kasumi_conflict_normalize_type(u32 rule_type)
{
	if (rule_type == 0)
		return KASUMI_CONFLICT_RULE_HIDE;
	if (rule_type == KSM_RULE_TYPE_WHITEOUT)
		return KASUMI_CONFLICT_RULE_WHITEOUT;
	return rule_type;
}

/* ======================================================================
 * Winner metadata
 * ====================================================================== */

bool kasumi_rule_get_winner_meta(const char *visible_path,
				 struct kasumi_rule_meta *out)
{
	struct kasumi_entry *entry;
	struct kasumi_hide_entry *hide;
	struct kasumi_merge_entry *merge;
	u64 generation;
	u32 hash;

	if (!visible_path || !out)
		return false;

	memset(out, 0, sizeof(*out));
	hash = full_name_hash(NULL, visible_path, strlen(visible_path));
	generation = kasumi_rules_generation();

	rcu_read_lock();
	hash_for_each_possible_rcu(kasumi_paths, entry, node, hash) {
		if (!kasumi_rule_visible(&entry->life, generation) ||
		    entry->src_hash != hash || !entry->src ||
		    strcmp(entry->src, visible_path))
			continue;
		out->rule_type = entry->rule_type ?
					 entry->rule_type :
					 KASUMI_CONFLICT_RULE_REDIRECT;
		out->flags = entry->rule_flags;
		out->module_id = entry->module_id;
		if (entry->target)
			strscpy(out->source_path, entry->target,
				sizeof(out->source_path));
		rcu_read_unlock();
		return true;
	}
	hash_for_each_possible_rcu(kasumi_hide_paths, hide, node, hash) {
		if (!kasumi_rule_visible(&hide->life, generation) ||
		    hide->path_hash != hash || strcmp(hide->path, visible_path))
			continue;
		out->rule_type = hide->rule_type ?
					 hide->rule_type :
					 KASUMI_CONFLICT_RULE_HIDE;
		out->flags = hide->rule_flags;
		out->module_id = hide->module_id;
		rcu_read_unlock();
		return true;
	}
	hash_for_each_possible_rcu(kasumi_merge_dirs, merge, node, hash) {
		if (!kasumi_rule_visible(&merge->life, generation) ||
		    strcmp(merge->src, visible_path))
			continue;
		out->rule_type = merge->rule_type ?
					 merge->rule_type :
					 KASUMI_CONFLICT_RULE_MERGE;
		out->flags = merge->rule_flags;
		out->module_id = merge->module_id;
		if (merge->target)
			strscpy(out->source_path, merge->target,
				sizeof(out->source_path));
		rcu_read_unlock();
		return true;
	}
	rcu_read_unlock();

	if (kasumi_whiteout_check(visible_path)) {
		out->rule_type = KASUMI_CONFLICT_RULE_WHITEOUT;
		out->flags = KSM_RULE_TYPE_WHITEOUT;
		out->module_id = 0;
		return true;
	}

	return false;
}

int kasumi_rule_get_path_metas(const char *visible_path,
			       struct kasumi_rule_meta *out, int max)
{
	struct kasumi_entry *entry;
	struct kasumi_hide_entry *hide;
	struct kasumi_merge_entry *merge;
	u64 generation;
	u32 hash;
	int count = 0;

	if (!visible_path || !out || max <= 0)
		return 0;

	hash = full_name_hash(NULL, visible_path, strlen(visible_path));
	generation = kasumi_rules_generation();

	rcu_read_lock();
	hash_for_each_possible_rcu(kasumi_paths, entry, node, hash) {
		if (count >= max)
			break;
		if (!kasumi_rule_visible(&entry->life, generation) ||
		    entry->src_hash != hash || !entry->src ||
		    strcmp(entry->src, visible_path))
			continue;
		out[count].rule_type = entry->rule_type ?
					       entry->rule_type :
					       KASUMI_CONFLICT_RULE_REDIRECT;
		out[count].flags = entry->rule_flags;
		out[count].module_id = entry->module_id;
		if (entry->target)
			strscpy(out[count].source_path, entry->target,
				sizeof(out[count].source_path));
		count++;
	}
	hash_for_each_possible_rcu(kasumi_hide_paths, hide, node, hash) {
		if (count >= max)
			break;
		if (!kasumi_rule_visible(&hide->life, generation) ||
		    hide->path_hash != hash || strcmp(hide->path, visible_path))
			continue;
		out[count].rule_type = hide->rule_type ?
					      hide->rule_type :
					      KASUMI_CONFLICT_RULE_HIDE;
		out[count].flags = hide->rule_flags;
		out[count].module_id = hide->module_id;
		count++;
	}
	hash_for_each_possible_rcu(kasumi_merge_dirs, merge, node, hash) {
		if (count >= max)
			break;
		if (!kasumi_rule_visible(&merge->life, generation) ||
		    strcmp(merge->src, visible_path))
			continue;
		out[count].rule_type = merge->rule_type ?
					      merge->rule_type :
					      KASUMI_CONFLICT_RULE_MERGE;
		out[count].flags = merge->rule_flags;
		out[count].module_id = merge->module_id;
		if (merge->target)
			strscpy(out[count].source_path, merge->target,
				sizeof(out[count].source_path));
		count++;
	}
	rcu_read_unlock();

	/* Whiteouts are deleted through KSM_IOC_DEL_WHITEOUT, not DEL_RULE. */
	return count;
}

/* ======================================================================
 * Conflict detection
 * ====================================================================== */

int kasumi_conflict_check(const char *visible_path,
			  const char *new_source_path,
			  u32 new_rule_type,
			  struct kasumi_conflict_info *out_info)
{
	struct kasumi_rule_meta existing;
	const char *new_source = new_source_path ? new_source_path : "";
	u32 new_type = kasumi_conflict_normalize_type(new_rule_type);

	if (!visible_path)
		return 0;

	if (!kasumi_rule_get_winner_meta(visible_path, &existing))
		return 0;

	if (existing.rule_type == new_type) {
		/* hide/whiteout key only on the visible path: a repeat is an
		 * update, not an overlap. */
		if (new_type == KASUMI_CONFLICT_RULE_HIDE ||
		    new_type == KASUMI_CONFLICT_RULE_WHITEOUT)
			return 0;
		if (strcmp(existing.source_path, new_source) == 0)
			return 0;
	}

	if (out_info) {
		out_info->kind = KSM_CONFLICT_OVERLAPPING_RULE;
		strscpy(out_info->visible_path, visible_path,
			sizeof(out_info->visible_path));
		strscpy(out_info->existing_source, existing.source_path,
			sizeof(out_info->existing_source));
		strscpy(out_info->new_source, new_source,
			sizeof(out_info->new_source));
		out_info->existing_type = existing.rule_type;
		out_info->new_type = new_type;
		out_info->existing_flags = existing.flags;
		out_info->existing_module_id = existing.module_id;
	}

	return KSM_CONFLICT_OVERLAPPING_RULE;
}

/* ======================================================================
 * Shadow rule management
 * ====================================================================== */

static int kasumi_shadow_record(const char *visible_path,
				const struct kasumi_rule_meta *old_rule,
				const struct kasumi_rule_meta *new_rule)
{
	struct kasumi_shadow_rule *shadow, *existing;
	u32 hash;
	u32 refs;

	if (!visible_path || !old_rule)
		return -EINVAL;

	shadow = kzalloc(sizeof(*shadow), GFP_KERNEL);
	if (!shadow)
		return -ENOMEM;

	strscpy(shadow->visible_path, visible_path,
		sizeof(shadow->visible_path));
	strscpy(shadow->source_path, old_rule->source_path,
		sizeof(shadow->source_path));
	shadow->rule_type = kasumi_conflict_normalize_type(old_rule->rule_type);
	shadow->flags = old_rule->flags;
	shadow->module_id = old_rule->module_id;
	shadow->refcount = 1;
	shadow->timestamp_ns = ktime_get_ns();
	if (new_rule) {
		strscpy(shadow->replacement_source, new_rule->source_path,
			sizeof(shadow->replacement_source));
		shadow->replacement_type =
			kasumi_conflict_normalize_type(new_rule->rule_type);
		shadow->replacement_module_id = new_rule->module_id;
	}

	hash = kasumi_shadow_hash(visible_path);

	spin_lock(&kasumi_shadow_lock);
	hash_for_each_possible(kasumi_shadow_table, existing, node, hash) {
		if (strcmp(existing->visible_path, visible_path) == 0 &&
		    strcmp(existing->source_path, shadow->source_path) == 0 &&
		    existing->rule_type == shadow->rule_type &&
		    existing->flags == shadow->flags &&
		    existing->module_id == shadow->module_id) {
			existing->refcount++;
			existing->timestamp_ns = shadow->timestamp_ns;
			strscpy(existing->replacement_source,
				shadow->replacement_source,
				sizeof(existing->replacement_source));
			existing->replacement_type = shadow->replacement_type;
			existing->replacement_module_id =
				shadow->replacement_module_id;
			refs = existing->refcount;
			spin_unlock(&kasumi_shadow_lock);
			kfree(shadow);
			pr_info("Kasumi Next: shadow stacked for %s (was: %s, refs=%u)\n",
				visible_path, old_rule->source_path, refs);
			return 0;
		}
	}

	if (kasumi_shadow_count >= KSM_CONFLICT_MAX_SHADOW) {
		spin_unlock(&kasumi_shadow_lock);
		kfree(shadow);
		return -ENOSPC;
	}

	hash_add_rcu(kasumi_shadow_table, &shadow->node, hash);
	kasumi_shadow_count++;
	spin_unlock(&kasumi_shadow_lock);

	pr_info("Kasumi Next: shadow saved for %s (was: %s)\n",
		visible_path, old_rule->source_path);
	return 0;
}

int kasumi_conflict_shadow_save(const char *visible_path,
				const char *source_path,
				u32 rule_type, u32 flags,
				u32 module_id)
{
	struct kasumi_rule_meta old_rule = {0};

	if (!visible_path || !source_path)
		return -EINVAL;

	strscpy(old_rule.source_path, source_path,
		sizeof(old_rule.source_path));
	old_rule.rule_type = kasumi_conflict_normalize_type(rule_type);
	old_rule.flags = flags;
	old_rule.module_id = module_id;
	return kasumi_shadow_record(visible_path, &old_rule, NULL);
}

/*
 * Re-applies one rule through the public add path for its recorded type.
 * Runs without kasumi_shadow_lock held because the add paths may sleep.
 */
static int kasumi_conflict_apply_rule(const char *visible_path,
				      u32 rule_type, const char *source_path,
				      u32 flags)
{
	switch (kasumi_conflict_normalize_type(rule_type)) {
	case KASUMI_CONFLICT_RULE_HIDE:
		return kasumi_add_hide_rule(visible_path, flags);
	case KASUMI_CONFLICT_RULE_REDIRECT:
		if (!source_path || !source_path[0])
			return -EINVAL;
		return kasumi_apply_path_rule(KSM_IOC_ADD_RULE, visible_path,
					      source_path, flags);
	case KASUMI_CONFLICT_RULE_MERGE:
		if (!source_path || !source_path[0])
			return -EINVAL;
		return kasumi_apply_path_rule(KSM_IOC_ADD_MERGE_RULE,
					      visible_path, source_path, flags);
	case KASUMI_CONFLICT_RULE_WHITEOUT:
		return kasumi_whiteout_add(visible_path, KSM_RULE_TYPE_WHITEOUT);
	default:
		return -EOPNOTSUPP;
	}
}

int kasumi_conflict_shadow_restore(const char *visible_path)
{
	struct kasumi_shadow_rule *shadow, *copy;
	u32 hash;
	int restored = 0;

	if (!visible_path)
		return 0;

	hash = kasumi_shadow_hash(visible_path);

	for (;;) {
		copy = kmalloc(sizeof(*copy), GFP_KERNEL);
		if (!copy)
			break;

		spin_lock(&kasumi_shadow_lock);
		shadow = NULL;
		hash_for_each_possible(kasumi_shadow_table, shadow, node, hash) {
			if (strcmp(shadow->visible_path, visible_path) == 0)
				break;
		}
		if (!shadow) {
			spin_unlock(&kasumi_shadow_lock);
			kfree(copy);
			break;
		}
		*copy = *shadow;
		hash_del_rcu(&shadow->node);
		kasumi_shadow_count--;
		spin_unlock(&kasumi_shadow_lock);

		if (kasumi_conflict_apply_rule(copy->visible_path,
					       copy->rule_type, copy->source_path,
					       copy->flags) == 0) {
			restored++;
			kfree_rcu(shadow, rcu);
			kfree(copy);
		} else {
			spin_lock(&kasumi_shadow_lock);
			hash_add_rcu(kasumi_shadow_table, &shadow->node, hash);
			kasumi_shadow_count++;
			spin_unlock(&kasumi_shadow_lock);
			kfree(copy);
			break;
		}
	}

	if (restored > 0)
		pr_info("Kasumi Next: restored %d shadow rule(s) for %s\n",
			restored, visible_path);

	return restored;
}

/* ======================================================================
 * High-level: resolve and add
 * ====================================================================== */

void kasumi_conflict_prepare_add(const char *visible_path,
				 const char *source_path,
				 u32 rule_type, u32 flags, u32 module_id,
				 struct kasumi_conflict_pending *pending)
{
	struct kasumi_conflict_info info = {0};
	u32 new_type = kasumi_conflict_normalize_type(rule_type);

	if (!pending)
		return;
	memset(pending, 0, sizeof(*pending));
	if (!kasumi_feature_active(KSM_FEATURE_SAFE_RULE_RETIRE) || !visible_path)
		return;

	strscpy(pending->visible_path, visible_path,
		sizeof(pending->visible_path));
	pending->new_rule.rule_type = new_type;
	pending->new_rule.flags = flags;
	pending->new_rule.module_id = module_id;
	if (source_path)
		strscpy(pending->new_rule.source_path, source_path,
			sizeof(pending->new_rule.source_path));

	if (kasumi_conflict_check(visible_path, source_path, new_type, &info) !=
	    KSM_CONFLICT_OVERLAPPING_RULE)
		return;

	pending->active = true;
	pending->old_rule.rule_type = info.existing_type;
	pending->old_rule.flags = info.existing_flags;
	pending->old_rule.module_id = info.existing_module_id;
	strscpy(pending->old_rule.source_path, info.existing_source,
		sizeof(pending->old_rule.source_path));
}

void kasumi_conflict_commit_add(struct kasumi_conflict_pending *pending)
{
	if (!pending || !pending->active)
		return;
	if (!kasumi_feature_active(KSM_FEATURE_SAFE_RULE_RETIRE)) {
		pending->active = false;
		return;
	}
	if (kasumi_shadow_record(pending->visible_path, &pending->old_rule,
				 &pending->new_rule))
		pr_warn("Kasumi Next: failed to save shadow for %s\n",
			pending->visible_path);
	else
		pr_info("Kasumi Next: overlapping rule for %s: %s replaced by %s\n",
			pending->visible_path,
			pending->old_rule.source_path,
			pending->new_rule.source_path);
	pending->active = false;
}

int kasumi_conflict_resolve_and_add(const char *visible_path,
				    const char *source_path,
				    u32 rule_type, u32 flags,
				    u32 module_id)
{
	struct kasumi_conflict_pending pending;
	int ret;

	if (!visible_path)
		return -EINVAL;

	kasumi_conflict_prepare_add(visible_path, source_path, rule_type, flags,
				    module_id, &pending);
	ret = kasumi_conflict_apply_rule(visible_path, rule_type, source_path,
					 flags);
	if (!ret)
		kasumi_conflict_commit_add(&pending);
	return ret;
}

static bool kasumi_conflict_replacement_matches(
	const struct kasumi_shadow_rule *shadow,
	const struct kasumi_rule_meta *removed)
{
	u32 removed_type =
		kasumi_conflict_normalize_type(removed->rule_type);

	if (kasumi_conflict_normalize_type(shadow->replacement_type) !=
	    removed_type)
		return false;
	if (shadow->replacement_module_id != removed->module_id)
		return false;
	if (removed_type == KASUMI_CONFLICT_RULE_REDIRECT ||
	    removed_type == KASUMI_CONFLICT_RULE_MERGE)
		return strcmp(shadow->replacement_source,
			      removed->source_path) == 0;
	return true;
}

void kasumi_conflict_on_rule_removed_meta(const char *visible_path,
					  const struct kasumi_rule_meta *removed)
{
	struct kasumi_shadow_rule *shadow, *copy;
	u32 hash;

	if (!kasumi_feature_active(KSM_FEATURE_SAFE_RULE_RETIRE) ||
	    !visible_path || !removed)
		return;

	hash = kasumi_shadow_hash(visible_path);

	for (;;) {
		copy = kmalloc(sizeof(*copy), GFP_KERNEL);
		if (!copy)
			return;

		spin_lock(&kasumi_shadow_lock);
		shadow = NULL;
		hash_for_each_possible(kasumi_shadow_table, shadow, node, hash) {
			if (strcmp(shadow->visible_path, visible_path) == 0 &&
			    kasumi_conflict_replacement_matches(shadow, removed))
				break;
		}
		if (!shadow) {
			spin_unlock(&kasumi_shadow_lock);
			kfree(copy);
			return;
		}
		if (shadow->refcount > 1) {
			shadow->refcount--;
			spin_unlock(&kasumi_shadow_lock);
			kfree(copy);
			return;
		}
		*copy = *shadow;
		hash_del_rcu(&shadow->node);
		kasumi_shadow_count--;
		spin_unlock(&kasumi_shadow_lock);

		if (kasumi_conflict_apply_rule(copy->visible_path,
					       copy->rule_type, copy->source_path,
					       copy->flags) == 0) {
			kfree_rcu(shadow, rcu);
			kfree(copy);
			pr_info("Kasumi Next: restored shadow rule for %s\n",
				visible_path);
			return;
		}

		spin_lock(&kasumi_shadow_lock);
		hash_add_rcu(kasumi_shadow_table, &shadow->node, hash);
		kasumi_shadow_count++;
		spin_unlock(&kasumi_shadow_lock);
		kfree(copy);
		return;
	}
}

void kasumi_conflict_on_rule_removed(const char *visible_path)
{
	struct kasumi_rule_meta winner;

	if (!kasumi_feature_active(KSM_FEATURE_SAFE_RULE_RETIRE) || !visible_path)
		return;

	/* Without removal metadata, only restore when nothing owns the path
	 * anymore. */
	if (kasumi_rule_get_winner_meta(visible_path, &winner))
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
	pr_info("Kasumi Next: conflict resolver initialized\n");
	return 0;
}

static void kasumi_conflict_clear_shadows(void)
{
	struct kasumi_shadow_rule *shadow;
	struct hlist_node *tmp;
	int bkt;

	spin_lock(&kasumi_shadow_lock);
	hash_for_each_safe(kasumi_shadow_table, bkt, tmp, shadow, node) {
		hash_del_rcu(&shadow->node);
		kfree_rcu(shadow, rcu);
	}
	kasumi_shadow_count = 0;
	spin_unlock(&kasumi_shadow_lock);

	synchronize_rcu();
}

void kasumi_conflict_resolver_reset(void)
{
	kasumi_conflict_clear_shadows();
}

void kasumi_conflict_resolver_exit(void)
{
	kasumi_conflict_clear_shadows();
	pr_info("Kasumi Next: conflict resolver exited\n");
}
