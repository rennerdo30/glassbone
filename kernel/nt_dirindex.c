// SPDX-License-Identifier: GPL-2.0-only
/*
 * Windows does not care about upper and lower case in names, Linux does. To find a name that is spelled in
 * another way, or to know that there is none, all names of the folder have to be looked at. Programs ask for
 * missing files all the time (every search for a DLL does), and System32 has thousands of names.
 *
 * So the names of a folder are kept, sorted by a hash that is the same for both cases, for as long as Linux says
 * that the folder has not changed.
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/stat.h>
#include <linux/string.h>

#include "nt_dirindex.h"
#include "nt_nls.h"

#define INDEX_HASH_BITS  8
#define INDEX_MOST       1024U                /* folders */
#define INDEX_MOST_BYTES (32UL << 20)         /* of all of them */
#define INDEX_ONE_BYTES  (8UL << 20)          /* of one; a larger one is read every time */
#define INDEX_SETTLED_NS (100 * NSEC_PER_MSEC) /* a later change has a later time for sure */
#define INDEX_FIRST_ROOM 64U

struct index_entry {
	u32 hash, at;
	u16 length;
};

struct dir_index {
	refcount_t refs;
	struct hlist_node node;
	struct list_head recent;
	dev_t device;
	u64 inode;
	struct timespec64 modified, changed;
	struct index_entry *entries;
	char *names;
	u32 count, room, bytes, names_room;
};

struct index_reader {
	struct dir_context ctx;
	struct dir_index *index;
	bool saw_any, failed;
};

static DEFINE_MUTEX(index_lock); /* everything below */
static DEFINE_HASHTABLE(index_table, INDEX_HASH_BITS);
static LIST_HEAD(index_recent); /* the last used first */
static u32 index_count;
static size_t index_bytes;

static size_t index_size(const struct dir_index *index)
{
	return sizeof(*index) + index->room * sizeof(*index->entries) + index->names_room;
}

static void index_put(struct dir_index *index)
{
	if (!index || !refcount_dec_and_test(&index->refs))
		return;
	kvfree(index->entries);
	kvfree(index->names);
	kfree(index);
}

static void index_drop(struct dir_index *index)
{
	lockdep_assert_held(&index_lock);
	hash_del(&index->node);
	list_del(&index->recent);
	index_count--;
	index_bytes -= index_size(index);
	index_put(index);
}

/* The index of a folder, if there is one from a time after the last change; referenced */
static struct dir_index *index_get(const struct kstat *stat)
{
	struct dir_index *index, *found = NULL;

	mutex_lock(&index_lock);
	hash_for_each_possible(index_table, index, node, stat->ino)
		if (index->inode == stat->ino && index->device == stat->dev) {
			found = index;
			break;
		}
	if (found && (!timespec64_equal(&found->modified, &stat->mtime) || !timespec64_equal(&found->changed, &stat->ctime))) {
		index_drop(found);
		found = NULL;
	}
	if (found) {
		list_move(&found->recent, &index_recent);
		refcount_inc(&found->refs);
	}
	mutex_unlock(&index_lock);
	return found;
}

/* Keeps an index. Someone else may have been faster. */
static void index_keep(struct dir_index *index)
{
	struct dir_index *other;

	if (index_size(index) > INDEX_ONE_BYTES)
		return;
	mutex_lock(&index_lock);
	hash_for_each_possible(index_table, other, node, index->inode)
		if (other->inode == index->inode && other->device == index->device) {
			index_drop(other);
			break;
		}
	refcount_inc(&index->refs);
	hash_add(index_table, &index->node, index->inode);
	list_add(&index->recent, &index_recent);
	index_count++;
	index_bytes += index_size(index);
	while (index_count > INDEX_MOST || index_bytes > INDEX_MOST_BYTES)
		index_drop(list_last_entry(&index_recent, struct dir_index, recent));
	mutex_unlock(&index_lock);
}

/* Makes room for one more element. The folder is locked meanwhile: the file system must not be entered. */
static bool index_grow(void **array, u32 *room, u32 needed, size_t each)
{
	const u32 more = max(needed, max(*room * 2, INDEX_FIRST_ROOM));
	void *larger;

	if (needed <= *room)
		return true;
	larger = kvmalloc_array(more, each, GFP_NOFS);
	if (!larger)
		return false;
	if (*array)
		memcpy(larger, *array, *room * each);
	kvfree(*array);
	*array = larger;
	*room = more;
	return true;
}

static bool index_add(struct dir_context *ctx, const char *name, int length, loff_t offset, u64 inode, unsigned int type)
{
	struct index_reader *reader = container_of(ctx, struct index_reader, ctx);
	struct dir_index *index = reader->index;

	reader->saw_any = true;
	if (!index_grow((void **)&index->entries, &index->room, index->count + 1, sizeof(*index->entries)) ||
	    !index_grow((void **)&index->names, &index->names_room, index->bytes + length, 1)) {
		reader->failed = true;
		return false;
	}
	index->entries[index->count++] = (struct index_entry){ gb_name_hash(name, length), index->bytes, length };
	memcpy(index->names + index->bytes, name, length);
	index->bytes += length;
	return true;
}

static int index_compare(const void *left, const void *right)
{
	const struct index_entry *a = left, *b = right;

	if (a->hash != b->hash)
		return a->hash < b->hash ? -1 : 1;
	return a->at < b->at ? -1 : a->at > b->at;
}

static struct dir_index *index_read(const struct path *dir, const struct kstat *stat)
{
	struct index_reader reader = { .ctx.actor = index_add };
	struct file *file;

	reader.index = kzalloc(sizeof(*reader.index), GFP_KERNEL);
	if (!reader.index)
		return NULL;
	refcount_set(&reader.index->refs, 1);
	reader.index->device = stat->dev;
	reader.index->inode = stat->ino;
	reader.index->modified = stat->mtime;
	reader.index->changed = stat->ctime;
	file = dentry_open(dir, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(file)) {
		index_put(reader.index);
		return NULL;
	}
	do {
		reader.saw_any = false;
		if (iterate_dir(file, &reader.ctx) < 0)
			reader.failed = true;
	} while (reader.saw_any && !reader.failed);
	filp_close(file, NULL);
	if (reader.failed) {
		index_put(reader.index);
		return NULL;
	}
	sort(reader.index->entries, reader.index->count, sizeof(*reader.index->entries), index_compare, NULL);
	return reader.index;
}

/* Whether nothing can change any more without the times of the folder being others */
static bool index_is_settled(const struct kstat *stat)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	return timespec64_to_ns(&now) - timespec64_to_ns(&stat->mtime) > INDEX_SETTLED_NS &&
	       timespec64_to_ns(&now) - timespec64_to_ns(&stat->ctime) > INDEX_SETTLED_NS;
}

static bool is_lower(const char *name, size_t len)
{
	while (len && !(*name >= 'A' && *name <= 'Z')) {
		name++;
		len--;
	}
	return !len;
}

static enum gb_dirindex_answer index_look(const struct dir_index *index, const char *name, size_t len, char *match, size_t room)
{
	const u32 hash = gb_name_hash(name, len);
	const struct index_entry *best = NULL;
	u32 low = 0, high = index->count;

	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if (index->entries[middle].hash < hash)
			low = middle + 1;
		else
			high = middle;
	}
	for (; low < index->count && index->entries[low].hash == hash; low++) {
		const struct index_entry *e = &index->entries[low];
		const char *found = index->names + e->at;

		if (e->length == len && !memcmp(found, name, len)) {
			best = e;
			break;
		}
		if (gb_name_equal(found, e->length, name, len) &&
		    (!best || (is_lower(found, e->length) && !is_lower(index->names + best->at, best->length))))
			best = e;
	}
	if (!best || best->length >= room)
		return GB_DIRINDEX_MISSING;
	memcpy(match, index->names + best->at, best->length);
	match[best->length] = '\0';
	return GB_DIRINDEX_FOUND;
}

enum gb_dirindex_answer gb_dirindex_find(const struct path *dir, const char *name, size_t len, char *match, size_t room,
					 bool read)
{
	enum gb_dirindex_answer answer;
	struct dir_index *index;
	struct kstat stat;

	if (vfs_getattr(dir, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT) || !S_ISDIR(stat.mode))
		return GB_DIRINDEX_UNKNOWN;
	index = index_get(&stat);
	if (!index && read) {
		const bool settled = index_is_settled(&stat);

		index = index_read(dir, &stat);
		if (index && settled)
			index_keep(index);
	}
	if (!index)
		return GB_DIRINDEX_UNKNOWN;
	answer = index_look(index, name, len, match, room);
	index_put(index);
	return answer;
}

void gb_dirindex_forget(void)
{
	mutex_lock(&index_lock);
	while (!list_empty(&index_recent))
		index_drop(list_first_entry(&index_recent, struct dir_index, recent));
	mutex_unlock(&index_lock);
}
