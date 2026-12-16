// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Whiteout Rule System
 *
 * A whiteout rule makes a visible path return the original stock
 * content even when a module file exists at that path. The module
 * file is physically present but kernel-ignored.
 *
 * Ported from NoMount Suite's `nomount whiteout add <path>`.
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

#include "kasumi_runtime.h"
#include "kasumi_store.h"
#include "kasumi_whiteout.h"

#define KSM_WHITEOUT_HASH_BITS  8
#define KSM_WHITEOUT_MAX        1024

struct kasumi_whiteout_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	char path[KSM_MAX_LEN_PATHNAME];
	u32 path_len;
	u32 flags;
};

static DEFINE_HASHTABLE(kasumi_whiteout_table, KSM_WHITEOUT_HASH_BITS);
static DEFINE_SPINLOCK(kasumi_whiteout_lock);
static int kasumi_whiteout_count;

static u32 kasumi_whiteout_hash(const char *path, u32 len)
{
	return jhash(path, len, 0x57484F54); /* "WHOT" */
}

/*
 * Check if a given path has a whiteout rule.
 * Caller must be in RCU read-side critical section.
 */
static struct kasumi_whiteout_entry *kasumi_whiteout_find(const char *path)
{
	struct kasumi_whiteout_entry *entry;
	u32 len = strnlen(path, KSM_MAX_LEN_PATHNAME);
	u32 hash = kasumi_whiteout_hash(path, len);

	hash_for_each_possible_rcu(kasumi_whiteout_table, entry, node, hash) {
		if (entry->path_len == len &&
		    memcmp(entry->path, path, len) == 0)
			return entry;
	}
	return NULL;
}

int kasumi_whiteout_check(const char *path)
{
	struct kasumi_whiteout_entry *entry;
	int found = 0;

	if (!kasumi_feature_active(KSM_FEATURE_WHITEOUT))
		return 0;
	if (!path || !READ_ONCE(kasumi_whiteout_count))
		return 0;

	rcu_read_lock();
	entry = kasumi_whiteout_find(path);
	if (entry)
		found = 1;
	rcu_read_unlock();

	return found;
}

bool kasumi_whiteout_should_skip(const char *visible_path)
{
	return kasumi_whiteout_check(visible_path) == 1;
}

/* ======================================================================
 * Rule management
 * ====================================================================== */

int kasumi_whiteout_add(const char *path, u32 flags)
{
	struct kasumi_whiteout_entry *entry, *old;
	u32 len;
	u32 hash;

	if (!path)
		return -EINVAL;

	len = strnlen(path, KSM_MAX_LEN_PATHNAME - 1);
	if (len == 0)
		return -EINVAL;

	if (kasumi_whiteout_count >= KSM_WHITEOUT_MAX)
		return -ENOSPC;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	memcpy(entry->path, path, len);
	entry->path[len] = '\0';
	entry->path_len = len;
	entry->flags = flags;

	hash = kasumi_whiteout_hash(entry->path, len);

	spin_lock(&kasumi_whiteout_lock);

	/* Remove existing entry for the same path */
	hash_for_each_possible(kasumi_whiteout_table, old, node, hash) {
		if (old->path_len == len &&
		    memcmp(old->path, entry->path, len) == 0) {
			hash_del_rcu(&old->node);
			kasumi_whiteout_count--;
			kfree_rcu(old, rcu);
			break;
		}
	}

	hash_add_rcu(kasumi_whiteout_table, &entry->node, hash);
	kasumi_whiteout_count++;

	spin_unlock(&kasumi_whiteout_lock);

	pr_info("Kasumi Next: whiteout added: %s\n", path);
	return 0;
}

int kasumi_whiteout_del(const char *path)
{
	struct kasumi_whiteout_entry *entry;
	u32 len;
	u32 hash;
	int found = 0;

	if (!path)
		return -EINVAL;

	len = strnlen(path, KSM_MAX_LEN_PATHNAME - 1);
	hash = kasumi_whiteout_hash(path, len);

	spin_lock(&kasumi_whiteout_lock);
	hash_for_each_possible(kasumi_whiteout_table, entry, node, hash) {
		if (entry->path_len == len &&
		    memcmp(entry->path, path, len) == 0) {
			hash_del_rcu(&entry->node);
			kasumi_whiteout_count--;
			found = 1;
			break;
		}
	}
	spin_unlock(&kasumi_whiteout_lock);

	if (!found)
		return -ENOENT;

	synchronize_rcu();
	kfree(entry);

	pr_info("Kasumi Next: whiteout removed: %s\n", path);
	return 0;
}

int kasumi_whiteout_list(char *buf, size_t buflen, int offset, int *total)
{
	struct kasumi_whiteout_entry *entry;
	int bkt;
	int count = 0;
	int written = 0;
	int pos = 0;

	*total = kasumi_whiteout_count;

	rcu_read_lock();
	hash_for_each_rcu(kasumi_whiteout_table, bkt, entry, node) {
		if (pos >= offset && written < (int)buflen - 1) {
			int ret = snprintf(buf + written,
					   buflen - written,
					   "%s\n", entry->path);
			if (ret > 0)
				written += ret;
			count++;
		}
		pos++;
	}
	rcu_read_unlock();

	return count;
}

int kasumi_whiteout_rule_count(void)
{
	return READ_ONCE(kasumi_whiteout_count);
}

/* ======================================================================
 * Lifecycle
 * ====================================================================== */

int kasumi_whiteout_init(void)
{
	hash_init(kasumi_whiteout_table);
	kasumi_whiteout_count = 0;
	pr_info("Kasumi Next: whiteout system initialized\n");
	return 0;
}

void kasumi_whiteout_exit(void)
{
	struct kasumi_whiteout_entry *entry;
	struct hlist_node *tmp;
	int bkt;

	spin_lock(&kasumi_whiteout_lock);
	hash_for_each_safe(kasumi_whiteout_table, bkt, tmp, entry, node) {
		hash_del_rcu(&entry->node);
		kfree(entry);
	}
	kasumi_whiteout_count = 0;
	spin_unlock(&kasumi_whiteout_lock);

	synchronize_rcu();
	pr_info("Kasumi Next: whiteout system exited\n");
}
