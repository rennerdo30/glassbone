// SPDX-License-Identifier: GPL-2.0-only
/*
 * Another name for a file or folder, on the side of Linux. What Windows lets programs do is in nt_file.c.
 *
 * Linux 6.19 has helpers that lock both folders and look the new name up. Before that a module does it itself, and the
 * description of a rename changed in 6.17 and 6.18.
 */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/string.h>
#include <linux/version.h>

#include "nt_folder_watch.h"
#include "nt_lookup.h"
#include "nt_rename.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)

static int rename_dentry(struct dentry *from, const struct path *folder, const char *name, bool replace)
{
	struct qstr last = QSTR_INIT(name, strlen(name));
	struct renamedata rd = {
		.mnt_idmap = mnt_idmap(folder->mnt),
		.new_parent = folder->dentry,
		.flags = replace ? 0 : RENAME_NOREPLACE,
	};
	int err = start_renaming_dentry(&rd, 0, from, &last);

	if (err)
		return err;
	rd.flags = 0; /* nothing is there, and both folders are locked; not every file system knows the flag */
	gb_folder_file_replaced(folder->dentry, rd.new_dentry);
	err = vfs_rename(&rd);
	end_renaming(&rd);
	return err;
}

#else

static struct dentry *look_up(const struct path *folder, const char *name)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr last = QSTR_INIT(name, strlen(name));

	return lookup_one(mnt_idmap(folder->mnt), &last, folder->dentry);
#else
	return lookup_one(mnt_idmap(folder->mnt), name, folder->dentry, strlen(name));
#endif
}

static int rename_dentry(struct dentry *from, const struct path *folder, const char *name, bool replace)
{
	struct dentry *trap = lock_rename_child(from, folder->dentry);
	struct renamedata rd = { .old_dentry = from };
	struct dentry *parent, *target;
	int err;

	if (IS_ERR(trap))
		return PTR_ERR(trap);
	parent = from->d_parent; /* stays while it is locked */
	target = look_up(folder, name);
	err = PTR_ERR_OR_ZERO(target);
	if (err)
		goto unlock;
	if (d_unhashed(from))
		err = -ENOENT;
	else if (from == trap)
		err = -EINVAL;
	else if (target == trap)
		err = -ENOTEMPTY;
	else if (d_is_positive(target) && !replace)
		err = -EEXIST;
	if (err)
		goto put;
	rd.new_dentry = target;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	rd.mnt_idmap = mnt_idmap(folder->mnt);
#else
	rd.old_mnt_idmap = mnt_idmap(folder->mnt);
	rd.new_mnt_idmap = mnt_idmap(folder->mnt);
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
	rd.old_parent = parent;
	rd.new_parent = folder->dentry;
#else
	rd.old_dir = d_inode(parent);
	rd.new_dir = d_inode(folder->dentry);
#endif
	gb_folder_file_replaced(folder->dentry, target);
	err = vfs_rename(&rd);
put:
	dput(target);
unlock:
	unlock_rename(parent, folder->dentry);
	return err;
}

#endif

int gb_vfs_rename(const struct path *from, const struct path *folder, const char *name, bool replace)
{
	int err;

	if (from->mnt != folder->mnt)
		return -EXDEV;
	err = mnt_want_write(folder->mnt);
	if (err)
		return err;
	gb_on_drive_of(folder)
		err = rename_dentry(from->dentry, folder, name, replace);
	mnt_drop_write(folder->mnt);
	return err;
}

static int link_file(const struct path *from, const struct path *folder, const char *name)
{
	struct mnt_idmap *idmap = mnt_idmap(folder->mnt);
	struct dentry *entry;
	int err;

	if (from->mnt != folder->mnt)
		return -EXDEV;
	err = mnt_want_write(folder->mnt);
	if (err)
		return err;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	entry = start_creating(idmap, folder->dentry, &(struct qstr)QSTR_INIT(name, strlen(name)));
	if (IS_ERR(entry)) {
		err = PTR_ERR(entry);
	} else {
		err = d_is_positive(entry) ? -EEXIST : vfs_link(from->dentry, idmap, d_inode(folder->dentry), entry, NULL);
		end_creating(entry);
	}
#else
	inode_lock_nested(d_inode(folder->dentry), I_MUTEX_PARENT);
	entry = look_up(folder, name);
	if (IS_ERR(entry)) {
		err = PTR_ERR(entry);
	} else {
		err = d_is_positive(entry) ? -EEXIST : vfs_link(from->dentry, idmap, d_inode(folder->dentry), entry, NULL);
		dput(entry);
	}
	inode_unlock(d_inode(folder->dentry));
#endif
	mnt_drop_write(folder->mnt);
	return err;
}

int gb_vfs_link(const struct path *from, const struct path *folder, const char *name)
{
	int err = 0;

	gb_on_drive_of(folder)
		err = link_file(from, folder, name);
	return err;
}
