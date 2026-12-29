// SPDX-License-Identifier: GPL-2.0-only
/*
 * Windows does not care about upper and lower case in names, Linux does. To find a name that is spelled in
 * another way, or to know that there is none, all names of the folder have to be looked at. Programs ask for
 * missing files all the time (every search for a DLL does), and System32 has thousands of names.
 *
 * So the names of a folder are kept, sorted by a hash that is the same for both cases. Linux tells about every change of a
 * folder in time, and the index follows: an installer puts thousands of files into one folder. Only the folders of a file system
 * that others change too (a network drive) are compared by their times, and read again after each change.
 */
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/fsnotify_backend.h>
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/version.h>

#include "nt_dirindex.h"
#include "nt_nls.h"

#define INDEX_HASH_BITS  8
#define INDEX_MOST       1024U                /* folders */
#define INDEX_MOST_BYTES (32UL << 20)         /* of all of them */
#define INDEX_ONE_BYTES  (8UL << 20)          /* of one; a larger one is read every time */
#define INDEX_SETTLED_NS (100 * NSEC_PER_MSEC) /* a later change has a later time for sure */
#define INDEX_FIRST_ROOM 64U
#define INDEX_WASTE      16384U               /* bytes of names that are gone; then it is read again */
#define INDEX_EVENTS     (FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO)

struct index_entry {
	u32 hash, at;
	u16 length;
};

struct dir_index {
	refcount_t refs; /* the table, everyone who looks, and Linux while it tells about changes */
	struct hlist_node node;
	struct list_head recent;
	const struct inode *folder; /* the mark holds it. Without one it only says where to look. */
	dev_t device;
	u64 inode;
	struct timespec64 modified, changed;
	size_t counted; /* of index_bytes */
	struct fsnotify_mark mark;
	bool follows;   /* Linux tells about changes */
	bool marked;    /* index_stop_following() is still to come */
	struct rw_semaphore lock; /* everything below */
	bool complete, stale;
	struct index_entry *entries;
	char *names;
	u32 count, room, bytes, names_room, wasted;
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
static struct fsnotify_group *index_group;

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

/* Out of the table; the caller lets go of it with index_end() after the lock */
static void index_take_out(struct dir_index *index, struct list_head *gone)
{
	lockdep_assert_held(&index_lock);
	hash_del(&index->node);
	list_move(&index->recent, gone);
	index_count--;
	index_bytes -= index->counted;
}

static void index_stop_following(struct dir_index *index)
{
	if (!index->marked)
		return;
	index->marked = false;
	fsnotify_destroy_mark(&index->mark, index_group);
	fsnotify_put_mark(&index->mark); /* index_mark_ended() follows when nobody uses it */
}

static void index_end(struct list_head *gone)
{
	struct dir_index *index, *next;

	list_for_each_entry_safe(index, next, gone, recent) {
		list_del_init(&index->recent);
		index_stop_following(index);
		index_put(index);
	}
}

static bool index_is_valid(const struct dir_index *index, const struct kstat *stat)
{
	if (index->follows)
		return !READ_ONCE(index->stale);
	return stat && index->inode == stat->ino && index->device == stat->dev &&
	       timespec64_equal(&index->modified, &stat->mtime) && timespec64_equal(&index->changed, &stat->ctime);
}

/* The index of a folder, if there is one that is right; referenced. @stat only when nobody tells about changes */
static struct dir_index *index_get(const struct inode *folder, const struct kstat *stat)
{
	struct dir_index *index, *found = NULL;
	LIST_HEAD(gone);

	mutex_lock(&index_lock);
	hash_for_each_possible(index_table, index, node, (unsigned long)folder)
		if (index->folder == folder) {
			found = index;
			break;
		}
	if (found && !index_is_valid(found, stat)) {
		index_take_out(found, &gone);
		found = NULL;
	}
	if (found) {
		list_move(&found->recent, &index_recent);
		refcount_inc(&found->refs);
	}
	mutex_unlock(&index_lock);
	index_end(&gone);
	return found;
}

/* Keeps an index. Someone else may have been faster. */
static void index_keep(struct dir_index *index)
{
	struct dir_index *other;
	LIST_HEAD(gone);

	down_read(&index->lock);
	index->counted = index_size(index);
	up_read(&index->lock);
	if (index->counted > INDEX_ONE_BYTES) {
		index_stop_following(index);
		return;
	}
	mutex_lock(&index_lock);
	hash_for_each_possible(index_table, other, node, (unsigned long)index->folder)
		if (other->folder == index->folder) {
			index_take_out(other, &gone);
			break;
		}
	refcount_inc(&index->refs);
	hash_add(index_table, &index->node, (unsigned long)index->folder);
	list_add(&index->recent, &index_recent);
	index_count++;
	index_bytes += index->counted;
	while (index_count > INDEX_MOST || index_bytes > INDEX_MOST_BYTES)
		index_take_out(list_last_entry(&index_recent, struct dir_index, recent), &gone);
	mutex_unlock(&index_lock);
	index_end(&gone);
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

/* The first entry with this hash or a larger one */
static u32 index_place(const struct dir_index *index, u32 hash)
{
	u32 low = 0, high = index->count;

	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if (index->entries[middle].hash < hash)
			low = middle + 1;
		else
			high = middle;
	}
	return low;
}

/* The entry of exactly this name; index->count if there is none. @behind: the place behind all with its hash */
static u32 index_exactly(const struct dir_index *index, u32 hash, const char *name, size_t len, u32 *behind)
{
	u32 at = index_place(index, hash), found = index->count;

	for (; at < index->count && index->entries[at].hash == hash; at++)
		if (index->entries[at].length == len && !memcmp(index->names + index->entries[at].at, name, len))
			found = at;
	*behind = at;
	return found;
}

/* ---- Changes that Linux tells about ---- */

static bool index_follow_new(struct dir_index *index, const char *name, u32 len)
{
	const u32 hash = gb_name_hash(name, len);
	u32 behind;

	if (index_exactly(index, hash, name, len, &behind) < index->count)
		return true; /* a file took the place of another one */
	if (!index_grow((void **)&index->entries, &index->room, index->count + 1, sizeof(*index->entries)) ||
	    !index_grow((void **)&index->names, &index->names_room, index->bytes + len, 1))
		return false;
	memmove(index->entries + behind + 1, index->entries + behind, (index->count - behind) * sizeof(*index->entries));
	index->entries[behind] = (struct index_entry){ hash, index->bytes, len };
	memcpy(index->names + index->bytes, name, len);
	index->bytes += len;
	index->count++;
	/* What has grown a lot is read again, and counted with its new size. */
	return index_size(index) <= 2 * index->counted + PAGE_SIZE;
}

static bool index_follow_gone(struct dir_index *index, const char *name, u32 len)
{
	u32 behind;
	const u32 at = index_exactly(index, gb_name_hash(name, len), name, len, &behind);

	if (at == index->count)
		return true;
	memmove(index->entries + at, index->entries + at + 1, (index->count - at - 1) * sizeof(*index->entries));
	index->count--;
	index->wasted += len;
	return index->wasted <= INDEX_WASTE || index->wasted <= index->bytes / 2;
}

/* The folder is locked by who changes it. */
static int index_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *dir, const struct qstr *name,
		       u32 cookie)
{
	struct dir_index *index = container_of(mark, struct dir_index, mark);

	if (!name || !(mask & INDEX_EVENTS) || (dir && dir != index->folder))
		return 0;
	down_write(&index->lock);
	if (!index->complete || index->stale) /* being read: nobody knows whether this one was seen */
		index->stale = true;
	else if (!(mask & (FS_DELETE | FS_MOVED_FROM) ? index_follow_gone(index, name->name, name->len) :
							index_follow_new(index, name->name, name->len)))
		index->stale = true;
	up_write(&index->lock);
	return 0;
}

/* The folder is gone, or its file system is, or the index is not kept any more. */
static void index_unmarked(struct fsnotify_mark *mark, struct fsnotify_group *group)
{
	WRITE_ONCE(container_of(mark, struct dir_index, mark)->stale, true);
}

static void index_mark_ended(struct fsnotify_mark *mark)
{
	index_put(container_of(mark, struct dir_index, mark));
}

static const struct fsnotify_ops index_ops = {
	.handle_inode_event = index_event,
	.freeing_mark = index_unmarked,
	.free_mark = index_mark_ended,
};

/* Nobody else changes the folders of a file system that Linux need not ask again. */
static bool index_can_follow(const struct dentry *folder)
{
	return !(folder->d_flags & DCACHE_OP_REVALIDATE);
}

static struct fsnotify_group *index_get_group(void)
{
	struct fsnotify_group *group = READ_ONCE(index_group);

	if (group)
		return group;
	mutex_lock(&index_lock);
	if (!index_group) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		group = fsnotify_alloc_group(&index_ops, 0);
#else
		group = fsnotify_alloc_group(&index_ops);
#endif
		if (!IS_ERR(group))
			WRITE_ONCE(index_group, group);
	}
	group = index_group;
	mutex_unlock(&index_lock);
	return group;
}

static void index_follow(struct dir_index *index, struct inode *folder)
{
	struct fsnotify_group *group = index_get_group();

	if (!group)
		return;
	fsnotify_init_mark(&index->mark, group);
	index->mark.mask = INDEX_EVENTS;
	refcount_inc(&index->refs); /* until index_mark_ended() */
	if (fsnotify_add_inode_mark(&index->mark, folder, 0)) /* someone else does this now */
		fsnotify_put_mark(&index->mark);
	else
		index->follows = index->marked = true;
}

/* ---- Reading ---- */

/* The names of a folder. @stat: as it is now, when nobody tells about changes */
static struct dir_index *index_read(const struct path *dir, const struct kstat *stat)
{
	struct index_reader reader = { .ctx.actor = index_add };
	struct dir_index *index = kzalloc(sizeof(*index), GFP_KERNEL);
	struct file *file;

	if (!index)
		return NULL;
	reader.index = index;
	refcount_set(&index->refs, 1);
	init_rwsem(&index->lock);
	INIT_LIST_HEAD(&index->recent);
	index->folder = d_inode(dir->dentry);
	if (stat) {
		index->device = stat->dev;
		index->inode = stat->ino;
		index->modified = stat->mtime;
		index->changed = stat->ctime;
	} else {
		index_follow(index, d_inode(dir->dentry));
	}
	file = dentry_open(dir, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(file))
		goto fail;
	do {
		reader.saw_any = false;
		if (iterate_dir(file, &reader.ctx) < 0)
			reader.failed = true;
	} while (reader.saw_any && !reader.failed);
	filp_close(file, NULL);
	if (reader.failed)
		goto fail;
	down_write(&index->lock);
	sort(index->entries, index->count, sizeof(*index->entries), index_compare, NULL);
	index->complete = true;
	index->counted = index_size(index);
	up_write(&index->lock);
	return index;
fail:
	index_stop_following(index);
	index_put(index);
	return NULL;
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
	u32 low = index_place(index, hash);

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
	const bool follow = index_can_follow(dir->dentry);
	const struct inode *folder = d_inode(dir->dentry);
	enum gb_dirindex_answer answer;
	struct dir_index *index;
	struct kstat stat;

	if (!folder || !S_ISDIR(folder->i_mode))
		return GB_DIRINDEX_UNKNOWN;
	if (!follow && vfs_getattr(dir, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT))
		return GB_DIRINDEX_UNKNOWN;
	index = index_get(folder, follow ? NULL : &stat);
	if (!index && read) {
		const bool settled = follow || index_is_settled(&stat);

		index = index_read(dir, follow ? NULL : &stat);
		if (index && settled && (!follow || index->follows))
			index_keep(index);
	}
	if (!index)
		return GB_DIRINDEX_UNKNOWN;
	down_read(&index->lock);
	answer = index_look(index, name, len, match, room);
	up_read(&index->lock);
	index_put(index);
	return answer;
}

void gb_dirindex_forget(void)
{
	LIST_HEAD(gone);

	mutex_lock(&index_lock);
	while (!list_empty(&index_recent))
		index_take_out(list_first_entry(&index_recent, struct dir_index, recent), &gone);
	mutex_unlock(&index_lock);
	index_end(&gone);
}

void gb_dirindex_exit(void)
{
	gb_dirindex_forget();
	if (index_group)
		fsnotify_put_group(index_group);
	index_group = NULL;
}
