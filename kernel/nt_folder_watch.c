// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtNotifyChangeDirectoryFile: programs that wait for changes in a folder, with or without the folders below it.
 *
 * Linux tells about the changes, so those that Linux programs make are seen as well. As measured on Windows 11
 * (samples/folder_watch):
 *   - The first question of a handle decides what the watch is about, and how much is kept between two questions.
 *   - A waiting question is answered by the first change. What happens until the next question is kept and told at once.
 *     If that is more than there is room for, all of it is forgotten, and the answer is STATUS_NOTIFY_ENUM_DIR.
 *   - A new name in the same folder is told as a pair, old and new, in one answer. Into another folder it is told as
 *     removed there and added here.
 *   - The end of the handle ends the wait with STATUS_NOTIFY_CLEANUP, the end of the folder with STATUS_DELETE_PENDING.
 *
 * Linux tells every write. A program hears of the first one, and of the rest when the file is closed, much as with NTFS,
 * which tells when it updates the entry of the file in the folder. That the time of a folder changes because of what
 * happens inside is not told; NTFS does it at some later time.
 *
 * Locks: gb_folder_watches_lock, then a watch's lock.
 */
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/fsnotify_backend.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/nls.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "nt_exports.h"
#include "nt_folder_watch.h"
#include "nt_ps.h"

#define STATUS_NOTIFY_CLEANUP   ((NTSTATUS)0x0000010BL)
#define STATUS_NOTIFY_ENUM_DIR  ((NTSTATUS)0x0000010CL)

/* FILE_ACTION_* */
enum gb_change_action { GB_ADDED = 1, GB_REMOVED, GB_MODIFIED, GB_OLD_NAME, GB_NEW_NAME };

#define FILES_BEING_WRITTEN 16U /* that a watch remembers; for more of them it tells some changes twice */
#define ON_WRITING (GB_CHANGE_SIZE | GB_CHANGE_WRITTEN | GB_CHANGE_ACCESSED)
#define ON_ATTRIBUTES (GB_CHANGE_ATTRIBUTES | GB_CHANGE_WRITTEN | GB_CHANGE_ACCESSED | GB_CHANGE_CREATED | GB_CHANGE_EA | \
		       GB_CHANGE_SECURITY)

/* FILE_NOTIFY_INFORMATION */
struct name_record {
	__le32 next, action, name_bytes;
	u8 name[];
} __packed;

/* FILE_NOTIFY_EXTENDED_INFORMATION; FILE_NOTIFY_FULL_INFORMATION has a 16-bit size of the name, with zeros behind it */
struct long_record {
	__le32 next, action;
	__le64 created, written, changed, accessed;
	__le64 allocated, size;
	__le32 attributes, tag;
	__le64 id, folder_id;
	__le32 name_bytes;
	u8 name[];
} __packed;

struct change {
	struct list_head node;
	enum gb_change_action action;
	struct gb_change_details details;
	u32 name_bytes;
	WCHAR name[];
};

struct gb_folder_watch {
	struct list_head all; /* gb_folder_watches */
	struct fsnotify_group *group;
	struct fsnotify_mark mark;
	struct path root;
	u32 filter;
	bool below, detailed;
	struct work_struct answers;

	struct mutex lock;
	struct list_head waiting, ready; /* requests: without a change, and with everything they need */
	struct gb_folder_request *half;  /* has an old name, and waits for the new one */
	struct list_head kept;           /* changes nobody asked for yet */
	enum gb_change_form form;
	u32 room, used;
	bool too_many, closed;
	u32 rename_cookie;
	struct {
		u64 file;
		u32 kinds; /* what happened since it was told */
	} written[FILES_BEING_WRITTEN];
	unsigned int next_written;
};

static LIST_HEAD(gb_folder_watches);
static DEFINE_MUTEX(gb_folder_watches_lock);

static LIST_HEAD(gb_folder_meanings);
static DEFINE_SPINLOCK(gb_folder_meanings_lock);

/* ---- The answers ---- */

static u32 record_size(enum gb_change_form form, const struct change *c)
{
	return (form == GB_CHANGE_FORM_NAME ? sizeof(struct name_record) : sizeof(struct long_record)) + c->name_bytes;
}

static u32 record_align(enum gb_change_form form)
{
	return form == GB_CHANGE_FORM_NAME ? sizeof(u32) : sizeof(u64);
}

static void write_record(u8 *at, enum gb_change_form form, const struct change *c, u32 next)
{
	const struct gb_change_details *d = &c->details;
	struct name_record *n = (struct name_record *)at;
	struct long_record *l = (struct long_record *)at;

	if (form == GB_CHANGE_FORM_NAME) {
		n->next = cpu_to_le32(next);
		n->action = cpu_to_le32(c->action);
		n->name_bytes = cpu_to_le32(c->name_bytes);
		memcpy(n->name, c->name, c->name_bytes);
		return;
	}
	*l = (struct long_record){
		.next = cpu_to_le32(next),
		.action = cpu_to_le32(c->action),
		.created = cpu_to_le64(d->created),
		.written = cpu_to_le64(d->written),
		.changed = cpu_to_le64(d->changed),
		.accessed = cpu_to_le64(d->accessed),
		.allocated = cpu_to_le64(d->allocated),
		.size = cpu_to_le64(d->size),
		.attributes = cpu_to_le32(d->attributes),
		.tag = cpu_to_le32(d->tag),
		.id = cpu_to_le64(d->id),
		.folder_id = cpu_to_le64(d->folder_id),
		.name_bytes = cpu_to_le32(c->name_bytes),
	};
	memcpy(l->name, c->name, c->name_bytes);
}

static void forget_changes(struct list_head *changes)
{
	struct change *c, *next;

	list_for_each_entry_safe(c, next, changes, node) {
		list_del(&c->node);
		kfree(c);
	}
}

static u32 used_with(u32 used, enum gb_change_form form, const struct change *c)
{
	return ALIGN(used, record_align(form)) + record_size(form, c);
}

/* Writes the changes of a request into its program, and ends it. */
static void answer(struct gb_folder_request *r)
{
	NTSTATUS st = r->status;
	u32 at = 0, info = 0;
	struct change *c;
	u8 *image;

	if (!st && !list_empty(&r->changes)) {
		image = kvzalloc(r->used, GFP_KERNEL);
		list_for_each_entry(c, &r->changes, node) {
			const u32 size = record_size(r->form, c);
			const bool last = list_is_last(&c->node, &r->changes);

			if (!image)
				break;
			write_record(image + at, r->form, c, last ? 0 : ALIGN(size, record_align(r->form)));
			at += last ? size : ALIGN(size, record_align(r->form));
		}
		if (image && gb_ps_write_memory(r->mm, r->buffer, image, at))
			info = at;
		else
			st = STATUS_NOTIFY_ENUM_DIR;
		kvfree(image);
	}
	forget_changes(&r->changes);
	r->done(r, st, info);
}

static void answers_work(struct work_struct *work)
{
	struct gb_folder_watch *w = container_of(work, struct gb_folder_watch, answers);
	struct gb_folder_request *r;

	for (;;) {
		mutex_lock(&w->lock);
		r = list_first_entry_or_null(&w->ready, struct gb_folder_request, node);
		if (r)
			list_del_init(&r->node);
		mutex_unlock(&w->lock);
		if (!r)
			return;
		answer(r);
	}
}

/* Caller holds the watch's lock. */
static void request_is_ready(struct gb_folder_watch *w, struct gb_folder_request *r, NTSTATUS st)
{
	r->status = st;
	list_move_tail(&r->node, &w->ready);
	if (w->half == r)
		w->half = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &w->answers);
#else
	queue_work(system_unbound_wq, &w->answers);
#endif
}

/* ---- The changes ---- */

static bool add_to_request(struct gb_folder_request *r, struct change *c)
{
	const u32 used = used_with(r->used, r->form, c);

	if (used > r->room)
		return false;
	r->used = used;
	list_add_tail(&c->node, &r->changes);
	return true;
}

/* The next one that waits. Windows ends the requests of a thread with the thread. */
static struct gb_folder_request *next_waiting(struct gb_folder_watch *w)
{
	struct gb_folder_request *r, *next;

	list_for_each_entry_safe(r, next, &w->waiting, node) {
		if (!(READ_ONCE(r->task->flags) & PF_EXITING))
			return r;
		request_is_ready(w, r, STATUS_CANCELLED);
	}
	return NULL;
}

/* Caller holds the watch's lock. The change is taken over. */
static void take_change(struct gb_folder_watch *w, struct change *c)
{
	const struct change *last = list_empty(&w->kept) ? NULL : list_last_entry(&w->kept, struct change, node);
	struct gb_folder_request *r = w->half;

	if (r && c->action == GB_NEW_NAME) {
		request_is_ready(w, r, add_to_request(r, c) ? STATUS_SUCCESS : STATUS_NOTIFY_ENUM_DIR);
		if (r->status)
			kfree(c);
		return;
	}
	r = !r && !last && !w->too_many ? next_waiting(w) : NULL;
	if (r) {
		if (!add_to_request(r, c)) {
			request_is_ready(w, r, STATUS_NOTIFY_ENUM_DIR);
			kfree(c);
		} else if (c->action == GB_OLD_NAME) {
			w->half = r;
		} else {
			request_is_ready(w, r, STATUS_SUCCESS);
		}
		return;
	}
	if (w->too_many ||
	    (last && c->action == GB_MODIFIED && last->action == GB_MODIFIED && last->name_bytes == c->name_bytes &&
	     !memcmp(last->name, c->name, c->name_bytes))) {
		kfree(c);
		return;
	}
	if (used_with(w->used, w->form, c) > w->room) {
		forget_changes(&w->kept);
		w->used = 0;
		w->too_many = true;
		kfree(c);
		return;
	}
	w->used = used_with(w->used, w->form, c);
	list_add_tail(&c->node, &w->kept);
}

static bool in_watch(const struct gb_folder_watch *w, struct dentry *folder)
{
	return d_inode(folder) == d_inode(w->root.dentry) || (w->below && is_subdir(folder, w->root.dentry));
}

/* The name of an entry of `folder` as the watch tells it */
static char *name_in_watch(const struct gb_folder_watch *w, struct dentry *folder, const char *name, size_t length,
			   char **memory)
{
	char *path, *root, *inside;
	size_t skip;

	*memory = NULL;
	if (d_inode(folder) == d_inode(w->root.dentry)) {
		*memory = kstrndup(name, length, GFP_KERNEL);
		return *memory;
	}
	*memory = kmalloc(2 * PATH_MAX + NAME_MAX + 2, GFP_KERNEL);
	if (!*memory)
		return NULL;
	root = dentry_path_raw(w->root.dentry, *memory, PATH_MAX);
	path = dentry_path_raw(folder, *memory + PATH_MAX, PATH_MAX);
	if (IS_ERR(root) || IS_ERR(path))
		return NULL;
	skip = strlen(root);
	if (skip == 1) /* the whole file system */
		skip = 0;
	else if (strncmp(path, root, skip) || path[skip] != '/')
		return NULL; /* moved in between */
	inside = path + skip + 1;
	/* The path ends where its half of the memory does; the name goes behind it. */
	snprintf(*memory + 2 * PATH_MAX - 1, NAME_MAX + 3, "/%.*s", (int)length, name);
	return inside;
}

static struct change *make_change(const struct gb_folder_watch *w, enum gb_change_action action, struct dentry *folder,
				  const char *name, size_t length, struct dentry *entry)
{
	char *memory, *text = name_in_watch(w, folder, name, length, &memory);
	struct change *c = NULL;
	size_t bytes, i;
	int chars;

	if (!text)
		goto out;
	bytes = strlen(text);
	c = kzalloc(struct_size(c, name, bytes), GFP_KERNEL);
	if (!c)
		goto out;
	for (i = 0; i < bytes; i++)
		if (text[i] == '/')
			text[i] = '\\';
	chars = utf8s_to_utf16s(text, bytes, UTF16_LITTLE_ENDIAN, (wchar_t *)c->name, bytes);
	if (chars <= 0) {
		kfree(c);
		c = NULL;
		goto out;
	}
	c->action = action;
	c->name_bytes = (u32)chars * sizeof(WCHAR);
	if (w->detailed && entry) {
		const struct path file = { .mnt = w->root.mnt, .dentry = entry };

		gb_file_change_details(&file, &c->details);
		c->details.folder_id = d_inode(folder)->i_ino;
	}
out:
	kfree(memory);
	return c;
}

static void report(struct gb_folder_watch *w, enum gb_change_action action, struct dentry *folder, const char *name,
		   size_t length, struct dentry *entry)
{
	struct change *c = make_change(w, action, folder, name, length, entry);

	if (!c)
		return;
	mutex_lock(&w->lock);
	if (w->closed)
		kfree(c);
	else
		take_change(w, c);
	mutex_unlock(&w->lock);
}

/*
 * Whether a write is to be told now. The first one of a file is, the following ones together when the file is closed.
 * `kinds` becomes what is to be told.
 */
static bool tell_write_now(struct gb_folder_watch *w, u64 file, u32 *kinds, bool closing)
{
	unsigned int i;
	bool now = false;

	mutex_lock(&w->lock);
	for (i = 0; i < FILES_BEING_WRITTEN && w->written[i].file != file; i++)
		;
	if (closing) {
		if (i < FILES_BEING_WRITTEN) {
			*kinds = w->written[i].kinds;
			now = *kinds != 0;
			w->written[i].file = 0;
			w->written[i].kinds = 0;
		}
	} else if (i < FILES_BEING_WRITTEN) {
		w->written[i].kinds |= *kinds;
	} else {
		i = w->next_written++ % FILES_BEING_WRITTEN;
		w->written[i].file = file;
		now = (*kinds & w->filter) != 0;
		w->written[i].kinds = now ? 0 : *kinds;
	}
	mutex_unlock(&w->lock);
	return now;
}

/* ---- What Linux tells ---- */

static bool own_meaning(u32 *means)
{
	const struct gb_folder_meaning *m;
	bool found = false;

	if (list_empty_careful(&gb_folder_meanings))
		return false;
	spin_lock(&gb_folder_meanings_lock);
	list_for_each_entry(m, &gb_folder_meanings, node) {
		if (m->task == current) {
			*means = m->means;
			found = true;
			break;
		}
	}
	spin_unlock(&gb_folder_meanings_lock);
	return found;
}

void gb_folder_meaning_begin(struct gb_folder_meaning *m, u32 means)
{
	m->task = current;
	m->means = means;
	spin_lock(&gb_folder_meanings_lock);
	list_add(&m->node, &gb_folder_meanings);
	spin_unlock(&gb_folder_meanings_lock);
}

void gb_folder_meaning_end(struct gb_folder_meaning *m)
{
	spin_lock(&gb_folder_meanings_lock);
	list_del(&m->node);
	spin_unlock(&gb_folder_meanings_lock);
}

/* A new name in the same folder is a rename, else the file left or came. */
static enum gb_change_action moved_from(struct gb_folder_watch *w, struct inode *file, const struct inode *folder, u32 cookie)
{
	struct dentry *entry = file ? d_find_any_alias(file) : NULL, *now;
	bool same = false;

	if (entry) {
		now = dget_parent(entry); /* it is already there */
		same = d_inode(now) == folder;
		dput(now);
		dput(entry);
	}
	WRITE_ONCE(w->rename_cookie, same ? cookie : 0);
	return same ? GB_OLD_NAME : GB_REMOVED;
}

static int folder_event(struct fsnotify_group *group, u32 mask, const void *data, int data_type, struct inode *dir,
			const struct qstr *file_name, u32 cookie, struct fsnotify_iter_info *iter_info)
{
	const bool about_name = (mask & (FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO)) != 0;
	struct gb_folder_watch *w = group->private;
	struct inode *inode = fsnotify_data_inode(data, data_type);
	struct dentry *entry = NULL, *folder;
	enum gb_change_action action = GB_MODIFIED;
	u32 kinds, means = GB_CHANGE_ALL;
	struct name_snapshot snapshot;
	const struct qstr *name = file_name;

	(void)iter_info;
	if (own_meaning(&means) && !means)
		return 0;
	if (dir && file_name) {
		if (!w->below && dir != d_inode(w->root.dentry))
			return 0;
		folder = d_find_any_alias(dir);
	} else if (inode && !about_name) {
		/* Of folders Linux does not say where they are. */
		entry = d_find_any_alias(inode);
		if (!entry)
			return 0;
		folder = dget_parent(entry);
		take_dentry_name_snapshot(&snapshot, entry);
		name = &snapshot.name;
	} else {
		return 0;
	}
	if (!folder || (entry && IS_ROOT(entry)) || !in_watch(w, folder))
		goto out;

	if (about_name) {
		kinds = mask & FS_ISDIR ? GB_CHANGE_FOLDER_NAME : GB_CHANGE_FILE_NAME;
	} else if (mask & (FS_MODIFY | FS_CLOSE_WRITE)) {
		kinds = ON_WRITING & means;
		if (!inode || !tell_write_now(w, inode->i_ino, &kinds, mask & FS_CLOSE_WRITE))
			goto out;
	} else {
		if (inode && !inode->i_nlink) /* its last name is being removed */
			goto out;
		kinds = ON_ATTRIBUTES & means;
	}
	if (!(kinds & w->filter))
		goto out;
	if (mask & FS_CREATE)
		action = GB_ADDED;
	else if (mask & FS_DELETE)
		action = GB_REMOVED;
	else if (mask & FS_MOVED_FROM)
		action = moved_from(w, inode, dir, cookie);
	else if (mask & FS_MOVED_TO)
		action = cookie && READ_ONCE(w->rename_cookie) == cookie ? GB_NEW_NAME : GB_ADDED;
	if (!entry && w->detailed && inode)
		entry = d_find_any_alias(inode);
	report(w, action, folder, name->name, name->len, entry);
out:
	if (name == &snapshot.name)
		release_dentry_name_snapshot(&snapshot);
	dput(entry);
	dput(folder);
	return 0;
}

/* Nobody is telling the watch anything any more. */
static void free_watch(struct fsnotify_mark *mark)
{
	struct gb_folder_watch *w = container_of(mark, struct gb_folder_watch, mark);

	path_put(&w->root);
	kfree(w);
}

static const struct fsnotify_ops folder_ops = {
	.handle_event = folder_event,
	.free_mark = free_watch,
};

/* ---- What we know better ---- */

void gb_folder_file_changed(const struct path *file, u32 kinds)
{
	struct gb_folder_watch *w;
	struct name_snapshot name;
	struct dentry *folder;

	if (list_empty_careful(&gb_folder_watches) || IS_ROOT(file->dentry))
		return;
	folder = dget_parent(file->dentry);
	take_dentry_name_snapshot(&name, file->dentry);
	mutex_lock(&gb_folder_watches_lock);
	list_for_each_entry(w, &gb_folder_watches, all)
		if ((w->filter & kinds) && in_watch(w, folder))
			report(w, GB_MODIFIED, folder, name.name.name, name.name.len, file->dentry);
	mutex_unlock(&gb_folder_watches_lock);
	release_dentry_name_snapshot(&name);
	dput(folder);
}

void gb_folder_file_replaced(struct dentry *folder, struct dentry *victim)
{
	struct gb_folder_watch *w;
	struct name_snapshot name;

	if (list_empty_careful(&gb_folder_watches) || !d_is_positive(victim) || d_is_dir(victim))
		return;
	take_dentry_name_snapshot(&name, victim);
	mutex_lock(&gb_folder_watches_lock);
	list_for_each_entry(w, &gb_folder_watches, all)
		if ((w->filter & GB_CHANGE_FILE_NAME) && in_watch(w, folder))
			report(w, GB_REMOVED, folder, name.name.name, name.name.len, victim);
	mutex_unlock(&gb_folder_watches_lock);
	release_dentry_name_snapshot(&name);
}

void gb_folder_removed(struct inode *folder)
{
	struct gb_folder_watch *w;
	struct gb_folder_request *r, *next;

	if (list_empty_careful(&gb_folder_watches))
		return;
	mutex_lock(&gb_folder_watches_lock);
	list_for_each_entry(w, &gb_folder_watches, all) {
		if (d_inode(w->root.dentry) != folder)
			continue;
		mutex_lock(&w->lock);
		list_for_each_entry_safe(r, next, &w->waiting, node)
			request_is_ready(w, r, STATUS_DELETE_PENDING);
		mutex_unlock(&w->lock);
	}
	mutex_unlock(&gb_folder_watches_lock);
}

/* ---- The watch ---- */

static int add_mark(struct gb_folder_watch *w)
{
	struct super_block *sb = w->root.dentry->d_sb;

	if (!w->below)
		return fsnotify_add_inode_mark(&w->mark, d_inode(w->root.dentry), 0);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	return fsnotify_add_mark(&w->mark, sb, FSNOTIFY_OBJ_TYPE_SB, 0);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
	return fsnotify_add_mark(&w->mark, &sb->s_fsnotify_marks, FSNOTIFY_OBJ_TYPE_SB, 0);
#else
	return fsnotify_add_mark(&w->mark, &sb->s_fsnotify_marks, FSNOTIFY_OBJ_TYPE_SB, 0, NULL);
#endif
}

static struct gb_folder_watch *make_watch(const struct path *folder, u32 filter, bool below, const struct gb_folder_request *r)
{
	struct gb_folder_watch *w = kzalloc(sizeof(*w), GFP_KERNEL);
	u32 mask = FS_EVENT_ON_CHILD;

	if (!w)
		return NULL;
	INIT_LIST_HEAD(&w->all);
	INIT_LIST_HEAD(&w->waiting);
	INIT_LIST_HEAD(&w->ready);
	INIT_LIST_HEAD(&w->kept);
	INIT_WORK(&w->answers, answers_work);
	mutex_init(&w->lock);
	w->filter = filter;
	w->below = below;
	w->form = r->form;
	w->detailed = r->form != GB_CHANGE_FORM_NAME;
	w->room = r->room;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
	w->group = fsnotify_alloc_group(&folder_ops, 0);
#else
	w->group = fsnotify_alloc_group(&folder_ops);
#endif
	if (IS_ERR(w->group)) {
		kfree(w);
		return NULL;
	}
	w->group->private = w;
	w->root = *folder;
	path_get(&w->root);
	fsnotify_init_mark(&w->mark, w->group);
	if (filter & (GB_CHANGE_FILE_NAME | GB_CHANGE_FOLDER_NAME))
		mask |= FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO;
	if (filter & ON_WRITING)
		mask |= FS_MODIFY | FS_CLOSE_WRITE;
	if (filter & ON_ATTRIBUTES)
		mask |= FS_ATTRIB;
	w->mark.mask = mask;
	if (add_mark(w)) {
		struct fsnotify_group *group = w->group;

		fsnotify_put_mark(&w->mark); /* frees the watch */
		fsnotify_put_group(group);
		return NULL;
	}
	mutex_lock(&gb_folder_watches_lock);
	list_add(&w->all, &gb_folder_watches);
	mutex_unlock(&gb_folder_watches_lock);
	return w;
}

NTSTATUS gb_folder_watch_ask(struct gb_folder_watch **watch, const struct path *folder, u32 filter, bool below,
			     struct gb_folder_request *r)
{
	struct gb_folder_watch *w = READ_ONCE(*watch), *other;
	NTSTATUS st = STATUS_PENDING;

	INIT_LIST_HEAD(&r->node);
	INIT_LIST_HEAD(&r->changes);
	r->used = 0;
	r->status = STATUS_SUCCESS;
	if (IS_DEADDIR(d_inode(w ? w->root.dentry : folder->dentry)))
		return STATUS_DELETE_PENDING;
	if (!w) {
		w = make_watch(folder, filter, below, r);
		if (!w)
			return STATUS_INSUFFICIENT_RESOURCES;
		other = cmpxchg(watch, NULL, w);
		if (other) { /* two threads asked the first question */
			gb_folder_watch_close(w);
			w = other;
		}
	}
	mutex_lock(&w->lock);
	if (w->too_many || !list_empty(&w->kept)) {
		const bool fits = !w->too_many && w->used <= r->room;

		if (fits) {
			list_splice_init(&w->kept, &r->changes);
			r->used = w->used;
			r->form = w->form;
		}
		forget_changes(&w->kept);
		w->used = 0;
		w->too_many = false;
		request_is_ready(w, r, fits ? STATUS_SUCCESS : STATUS_NOTIFY_ENUM_DIR);
	} else {
		r->form = w->form;
		list_add_tail(&r->node, &w->waiting);
	}
	mutex_unlock(&w->lock);
	return st;
}

unsigned int gb_folder_watch_cancel(struct gb_folder_watch *w, bool (*match)(struct gb_folder_request *r, void *arg), void *arg)
{
	struct gb_folder_request *r, *next;
	unsigned int count = 0;

	if (!w)
		return 0;
	mutex_lock(&w->lock);
	list_for_each_entry_safe(r, next, &w->waiting, node) {
		if (!match(r, arg))
			continue;
		forget_changes(&r->changes);
		request_is_ready(w, r, STATUS_CANCELLED);
		count++;
	}
	mutex_unlock(&w->lock);
	return count;
}

void gb_folder_watch_close(struct gb_folder_watch *w)
{
	struct gb_folder_request *r, *next;
	struct fsnotify_group *group;

	if (!w)
		return;
	mutex_lock(&gb_folder_watches_lock);
	list_del_init(&w->all);
	mutex_unlock(&gb_folder_watches_lock);
	mutex_lock(&w->lock);
	w->closed = true;
	list_for_each_entry_safe(r, next, &w->waiting, node) {
		forget_changes(&r->changes);
		request_is_ready(w, r, STATUS_NOTIFY_CLEANUP);
	}
	forget_changes(&w->kept);
	mutex_unlock(&w->lock);
	flush_work(&w->answers);
	group = w->group;
	fsnotify_destroy_mark(&w->mark, group);
	fsnotify_put_mark(&w->mark); /* free_watch follows when nobody uses it */
	fsnotify_put_group(group);
}

/* Every handle is closed; what is left are watches whose memory waits for a grace period. */
void gb_folder_watch_exit(void)
{
	fsnotify_wait_marks_destroyed();
}
