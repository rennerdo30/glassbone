// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows keeps with a file and Linux does not know: DOS attributes, a time of creation that can be set, the data of reparse
 * points and the extended attributes of programs. It is in extended attributes next to the file, so it moves with the file and is gone with it.
 */
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kernel.h>
#include <linux/mount.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/version.h>
#include <linux/xattr.h>

#include "nt_file.h"
#include "nt_file_attrs.h"
#include "nt_folder_watch.h"
#include "nt_links.h"
#include "nt_lookup.h"

#define DOS_XATTR     "user.glassbone.attrs"
#define REPARSE_XATTR "user.glassbone.reparse"  /* laid out as REPARSE_DATA_BUFFER */
#define EA_XATTR      "user.glassbone.ea"       /* laid out as FILE_FULL_EA_INFORMATION */
#define MARK_XATTR    "user.glassbone.unusual"  /* of a folder; gbctl sets it when it imports an image of Windows */
#define ID_XATTR      "user.glassbone.id"       /* the number of a file or folder, where overlayfs would change it */

#define MARK_HASH_BITS 9
#define MARKS_MOST     8192U

/* ---- Folders with files that are different ---- */

struct mark {
	struct hlist_node node;
	const struct inode *folder; /* only compared, together with its number */
	unsigned long number;
	bool marked;
};

static DEFINE_SPINLOCK(marks_lock);
static DEFINE_HASHTABLE(marks, MARK_HASH_BITS);
static unsigned int marks_count;

static struct mark *find_mark(const struct inode *folder)
{
	struct mark *m;

	hash_for_each_possible(marks, m, node, (unsigned long)folder)
		if (m->folder == folder && m->number == folder->i_ino)
			return m;
	return NULL;
}

void gb_file_attrs_forget(void)
{
	struct hlist_node *next;
	struct mark *m;
	int bucket;

	spin_lock(&marks_lock);
	hash_for_each_safe(marks, bucket, next, m, node) {
		hash_del(&m->node);
		kfree(m);
	}
	marks_count = 0;
	spin_unlock(&marks_lock);
}

static void remember(const struct inode *folder, bool marked)
{
	struct mark *fresh = kmalloc(sizeof(*fresh), GFP_KERNEL), *m;

	if (READ_ONCE(marks_count) >= MARKS_MOST)
		gb_file_attrs_forget();
	spin_lock(&marks_lock);
	m = find_mark(folder);
	if (m) {
		m->marked |= marked; /* nobody takes a mark away */
	} else if (fresh) {
		*fresh = (struct mark){ .folder = folder, .number = folder->i_ino, .marked = marked };
		hash_add(marks, &fresh->node, (unsigned long)folder);
		marks_count++;
		fresh = NULL;
	}
	spin_unlock(&marks_lock);
	kfree(fresh);
}

static bool has_mark(const struct path *folder)
{
	const struct inode *inode = d_inode(folder->dentry);
	const struct mark *m;
	bool known, marked = false;

	spin_lock(&marks_lock);
	m = find_mark(inode);
	known = m;
	if (m)
		marked = m->marked;
	spin_unlock(&marks_lock);
	if (known)
		return marked;
	marked = vfs_getxattr(mnt_idmap(folder->mnt), folder->dentry, MARK_XATTR, NULL, 0) > 0;
	remember(inode, marked);
	return marked;
}

bool gb_folder_has_unusual(const struct path *folder)
{
	return has_mark(folder);
}

/*
 * Something of ours about a folder or file, not of the program's: who may change a file need not be allowed to change its folder,
 * and nobody who watches hears of it.
 */
static int note(const struct path *file, const char *name, const void *data, size_t len)
{
	struct gb_folder_meaning nothing;
	const struct cred *before;
	struct cred *cred;
	int err;

	cred = prepare_kernel_cred(&init_task);
	if (!cred)
		return -ENOMEM;
	err = mnt_want_write(file->mnt);
	if (!err) {
		before = override_creds(cred);
		gb_folder_meaning_begin(&nothing, 0);
		err = vfs_setxattr(mnt_idmap(file->mnt), file->dentry, name, data, len, 0);
		gb_folder_meaning_end(&nothing);
		revert_creds(before);
		mnt_drop_write(file->mnt);
	}
	put_cred(cred);
	return err;
}

static int set_mark(const struct path *folder)
{
	static const u8 yes = 1;
	int err;

	if (has_mark(folder))
		return 0;
	err = note(folder, MARK_XATTR, &yes, sizeof(yes));
	if (!err)
		remember(d_inode(folder->dentry), true);
	return err;
}

static struct path folder_of(const struct path *file)
{
	return (struct path){ .mnt = file->mnt, .dentry = dget_parent(file->dentry) };
}

static bool may_be_unusual(const struct path *file)
{
	const struct path folder = folder_of(file);
	const bool may = has_mark(&folder);

	dput(folder.dentry);
	return may;
}

int gb_folder_expect(const struct path *folder, const struct path *file)
{
	return may_be_unusual(file) ? set_mark(folder) : 0;
}

int gb_folder_expect_link(const struct path *folder, const struct path *file)
{
	const struct path now = folder_of(file);
	const int err = set_mark(&now);

	dput(now.dentry);
	return err ? err : set_mark(folder);
}

u64 gb_file_id(const struct path *file)
{
	__le64 id;

	if (!d_is_dir(file->dentry) && !may_be_unusual(file))
		return 0;
	if (vfs_getxattr(mnt_idmap(file->mnt), file->dentry, ID_XATTR, &id, sizeof(id)) != sizeof(id))
		return 0;
	return le64_to_cpu(id);
}

int gb_file_set_id(const struct path *file, u64 id)
{
	const struct path folder = folder_of(file);
	const __le64 kept = cpu_to_le64(id);
	const int err = d_is_dir(file->dentry) ? 0 : set_mark(&folder);

	dput(folder.dentry);
	return err ? err : note(file, ID_XATTR, &kept, sizeof(kept));
}

/* Stores something with a file that makes it different. @len 0: takes it away */
static int keep(const struct path *file, const char *name, const void *data, size_t len)
{
	const struct path folder = folder_of(file);
	int err = len ? set_mark(&folder) : 0;

	dput(folder.dentry);
	if (!err)
		err = mnt_want_write(file->mnt);
	if (err)
		return err;
	gb_on_drive_of(file)
		err = len ? vfs_setxattr(mnt_idmap(file->mnt), file->dentry, name, data, len, 0) :
			    vfs_removexattr(mnt_idmap(file->mnt), file->dentry, name);
	mnt_drop_write(file->mnt);
	return err;
}

/* ---- Attributes ---- */

bool gb_file_dos_read(const struct path *p, struct gb_file_dos *dos)
{
	memset(dos, 0, sizeof(*dos));
	if (may_be_unusual(p) && vfs_getxattr(mnt_idmap(p->mnt), p->dentry, DOS_XATTR, dos, sizeof(*dos)) == sizeof(*dos))
		return true;
	memset(dos, 0, sizeof(*dos));
	return false;
}

int gb_file_dos_write(const struct path *p, const struct gb_file_dos *dos)
{
	return keep(p, DOS_XATTR, dos, sizeof(*dos));
}

struct gb_reparse_header *gb_reparse_read(const struct path *p, u32 *out_len)
{
	struct mnt_idmap *idmap = mnt_idmap(p->mnt);
	struct gb_reparse_header *data;
	ssize_t len;

	if (!may_be_unusual(p))
		return NULL;
	len = vfs_getxattr(idmap, p->dentry, REPARSE_XATTR, NULL, 0);
	if (len < (ssize_t)sizeof(*data) || len > (ssize_t)GB_REPARSE_MAX)
		return NULL;
	data = kmalloc(len, GFP_KERNEL);
	if (data && vfs_getxattr(idmap, p->dentry, REPARSE_XATTR, data, len) != len) {
		kfree(data);
		data = NULL;
	}
	if (data && out_len)
		*out_len = (u32)len;
	return data;
}

int gb_reparse_write(const struct path *p, const struct gb_reparse_header *data, u32 len)
{
	return keep(p, REPARSE_XATTR, data, len);
}

u32 gb_file_ea_size(const struct path *p)
{
	const ssize_t len = may_be_unusual(p) ? vfs_getxattr(mnt_idmap(p->mnt), p->dentry, EA_XATTR, NULL, 0) : 0;

	return len > 0 && len <= (ssize_t)GB_FILE_EA_MOST ? (u32)len : 0;
}

u8 *gb_file_ea_read(const struct path *p, u32 *bytes)
{
	const u32 len = gb_file_ea_size(p);
	u8 *list = len ? kvmalloc(len, GFP_KERNEL) : NULL;

	if (list && vfs_getxattr(mnt_idmap(p->mnt), p->dentry, EA_XATTR, list, len) != (ssize_t)len) {
		kvfree(list);
		list = NULL;
	}
	*bytes = list ? len : 0;
	return list;
}

int gb_file_ea_write(const struct path *p, const u8 *list, u32 bytes)
{
	return keep(p, EA_XATTR, list, bytes);
}

static u32 with_reparse_point(u32 attrs, u32 tag)
{
	if (!tag)
		return attrs;
	return (attrs & ~GB_FILE_ATTR_NORMAL) | GB_FILE_ATTR_REPARSE_POINT |
	       (attrs & GB_FILE_ATTR_DIRECTORY ? 0U : GB_FILE_ATTR_ARCHIVE);
}

static void linux_times(struct inode *inode, struct gb_file_view *v)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	v->changed = gb_ts_to_filetime(inode_get_ctime(inode));
	v->accessed = gb_ts_to_filetime(inode_get_atime(inode));
	v->written = gb_ts_to_filetime(inode_get_mtime(inode));
#else
	v->changed = gb_ts_to_filetime(inode->i_ctime);
	v->accessed = gb_ts_to_filetime(inode->i_atime);
	v->written = gb_ts_to_filetime(inode->i_mtime);
#endif
}

void gb_file_look(const struct path *p, struct gb_file_view *v)
{
	struct inode *inode = d_inode(p->dentry);
	struct gb_file_dos dos = { 0 };
	struct kstat stat;

	linux_times(inode, v);
	v->tag = 0U;
	if (may_be_unusual(p)) {
		struct gb_reparse_header *data = gb_reparse_read(p, NULL);

		if (data)
			v->tag = data->tag;
		kfree(data);
		(void)gb_file_dos_read(p, &dos);
	}
	if (dos.created)
		v->created = dos.created;
	else if (!vfs_getattr(p, &stat, STATX_BTIME, AT_STATX_DONT_SYNC) && (stat.result_mask & STATX_BTIME))
		v->created = gb_ts_to_filetime(stat.btime);
	else
		v->created = min(v->changed, v->written);
	if (S_ISDIR(inode->i_mode))
		v->attrs = (dos.attrs & ~GB_FILE_ATTR_NORMAL) | GB_FILE_ATTR_DIRECTORY;
	else
		v->attrs = dos.attrs ? dos.attrs : GB_FILE_ATTR_ARCHIVE;
	v->attrs = with_reparse_point(v->attrs, v->tag);
}
