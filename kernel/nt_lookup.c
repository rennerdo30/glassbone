// SPDX-License-Identifier: GPL-2.0-only
/*
 * From the name of a file in Windows to the file in Linux, and back.
 *
 * The lookup goes from folder to folder, never from the top of Linux again. The index of names (nt_dirindex.c) knows how a name
 * is spelled, and that there is none, which is what programs ask for most of the time.
 */
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/random.h>
#include <linux/siphash.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/version.h>

#include "nt_dirindex.h"
#include "nt_file_attrs.h"
#include "nt_links.h"
#include "nt_lookup.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_root.h"
#include "nt_se.h"

#define STATUS_REPARSE                      ((NTSTATUS)0x00000104L)
#define STATUS_FILE_IS_A_DIRECTORY          ((NTSTATUS)0xC00000BAL)
#define STATUS_NOT_A_DIRECTORY              ((NTSTATUS)0xC0000103L)
#define STATUS_IO_REPARSE_TAG_NOT_HANDLED   ((NTSTATUS)0xC0000279L)
#define STATUS_REPARSE_POINT_NOT_RESOLVED   ((NTSTATUS)0xC0000280L)

/* The top of C:. Set once at boot, before any program runs, and taken away with the module. */
static struct path drive_c;
static struct dentry *windows_folder; /* there */
static char *drive_c_below; /* the name of that folder in its file system, "" when it is the top there */
static const struct cred *drive_c_user;

int gb_drives_open(const char *windows)
{
	struct path here, top;
	char *buf, *name;
	int rc;

	rc = kern_path(windows, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &here);
	if (rc)
		return rc;
	if (IS_ROOT(here.dentry)) { /* a file system of its own: nothing is around it */
		path_put(&here);
		return -EINVAL;
	}
	top.mnt = mntget(here.mnt);
	top.dentry = dget_parent(here.dentry);
	mntput(here.mnt);
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	name = buf ? dentry_path_raw(top.dentry, buf, PATH_MAX) : ERR_PTR(-ENOMEM);
	if (!IS_ERR(name))
		name = kstrdup(strcmp(name, "/") ? name : "", GFP_KERNEL) ?: ERR_PTR(-ENOMEM);
	kfree(buf);
	if (IS_ERR(name)) {
		dput(here.dentry);
		path_put(&top);
		return PTR_ERR(name);
	}
	gb_drives_close();
	drive_c_below = name;
	windows_folder = here.dentry;
	drive_c_user = get_current_cred();
	drive_c = top;
	return 0;
}

const struct cred *gb_drive_enter(const struct path *file)
{
	if (!drive_c.dentry || file->dentry->d_sb != drive_c.dentry->d_sb || uid_eq(current_fsuid(), drive_c_user->fsuid) ||
	    !gb_se_caller_is_known())
		return NULL;
	return override_creds(drive_c_user);
}

void gb_drive_leave(const struct cred *before)
{
	if (before)
		revert_creds(before);
}

void gb_drives_close(void)
{
	struct path before = drive_c;

	memset(&drive_c, 0, sizeof(drive_c));
	dput(windows_folder);
	windows_folder = NULL;
	if (before.dentry)
		path_put(&before);
	kfree(drive_c_below);
	drive_c_below = NULL;
	put_cred(drive_c_user);
	drive_c_user = NULL;
}

bool gb_path_is_in_windows(const struct path *file)
{
	return windows_folder && file->dentry->d_sb == windows_folder->d_sb && is_subdir(file->dentry, windows_folder);
}

/* The top of a volume, referenced. Z: is what the caller sees of Linux. */
static NTSTATUS volume_top(const struct gb_volume *volume, struct path *top)
{
	if (volume->letter == 'Z')
		return kern_path("/", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, top) ? STATUS_OBJECT_PATH_NOT_FOUND : STATUS_SUCCESS;
	if (!drive_c.dentry)
		return STATUS_OBJECT_PATH_NOT_FOUND;
	*top = drive_c;
	path_get(top);
	return STATUS_SUCCESS;
}

/* ---- One name in one folder ---- */

/* A symbolic link of Linux: where it leads can depend on the top of everything, which only a whole path has. */
static int follow_linux_link(const struct path *folder, const char *name, struct path *out)
{
	char *buf = kmalloc(PATH_MAX, GFP_KERNEL), *full = NULL;
	int rc = -ENOMEM;

	gb_with_real_root() {
		const char *at = buf ? d_path(folder, buf, PATH_MAX) : ERR_PTR(-ENOMEM);

		if (!IS_ERR(at))
			full = kasprintf(GFP_KERNEL, "%s/%s", at, name);
		if (full)
			rc = kern_path(full, LOOKUP_FOLLOW, out);
	}
	kfree(full);
	kfree(buf);
	return rc;
}

/* Asks Linux for exactly this name. */
int gb_look_up_child(const struct path *folder, const char *name, struct path *out)
{
	int rc = vfs_path_lookup(folder->dentry, folder->mnt, name, 0, out);

	if (rc || !d_is_symlink(out->dentry))
		return rc;
	path_put(out);
	return follow_linux_link(folder, name, out);
}

/*
 * The file in @folder that Windows finds under a name; @spelled is how the disk has it. Linux is asked first, except for a folder
 * whose names are known: most questions are for files that are not there. -ENOENT: there is none.
 */
static int look_up_name(const struct path *folder, const char *name, size_t len, char *spelled, struct path *out)
{
	enum gb_dirindex_answer answer;
	int rc;

	if (len > NAME_MAX)
		return -ENAMETOOLONG;
	answer = gb_dirindex_find(folder, name, len, spelled, NAME_MAX + 1, false);
	if (answer == GB_DIRINDEX_UNKNOWN) {
		memcpy(spelled, name, len);
		spelled[len] = '\0';
		rc = gb_look_up_child(folder, spelled, out);
		if (rc != -ENOENT)
			return rc;
		answer = gb_dirindex_find(folder, name, len, spelled, NAME_MAX + 1, true);
	}
	return answer == GB_DIRINDEX_FOUND ? gb_look_up_child(folder, spelled, out) : -ENOENT;
}

/* Whether NTFS can have this as the name of a file or of a stream of one */
static bool name_is_possible(const char *name, size_t len)
{
	size_t i;

	if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.') || name[len - 1] == ':')
		return false;
	for (i = 0; i < len; i++)
		if ((u8)name[i] < ' ' || strchr("/*?<>\"|", name[i]))
			return false;
	return true;
}

/* ---- The whole way ---- */

struct way {
	char *full;       /* the name as it is now, from the device on */
	size_t at;        /* so much of it is behind us */
	unsigned int links;
};

static void put_path(struct path *p)
{
	if (p->dentry)
		path_put(p);
	memset(p, 0, sizeof(*p));
}

void gb_place_put(struct gb_place *p)
{
	put_path(&p->folder);
	put_path(&p->file);
}

/*
 * The name from the device on: links of the object namespace are replaced, like letters of drives and "\SystemRoot". When it leads
 * to no volume, the status says what is wrong with it; STATUS_NOT_SUPPORTED: it is that of another device.
 */
static NTSTATUS full_name(const char *name, char *out, size_t cap, const struct gb_volume **volume, size_t *at)
{
	const char *rest;
	NTSTATUS st;

	*volume = gb_volume_of_path(name, &rest);
	if (!*volume) {
		st = gb_ob_device_name(name, out, cap);
		if (st)
			return st;
		*volume = gb_volume_of_path(out, &rest);
		if (!*volume)
			return STATUS_NOT_SUPPORTED;
		*at = rest - out;
	} else {
		const int head = snprintf(out, cap, GB_VOLUME_PREFIX "%u", (*volume)->number);

		if (strscpy(out + head, rest, cap - head) < 0)
			return STATUS_NAME_TOO_LONG;
		*at = head;
	}
	if (out[*at] == '/') /* that is no volume: "C:/x" */
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return STATUS_SUCCESS;
}

/* The link ends at @end of the name; what it leads to takes its place. */
static NTSTATUS follow_link(struct way *w, size_t end, const struct gb_reparse_header *data, u32 size)
{
	bool relative = false;
	char *next, *target;
	const WCHAR *wide;
	u32 chars = 0;
	NTSTATUS st;

	if (++w->links > GB_LINKS_MOST)
		return STATUS_REPARSE_POINT_NOT_RESOLVED;
	wide = gb_link_name(data, size, &chars, &relative);
	if (!wide)
		return STATUS_OBJECT_NAME_INVALID;
	next = kmalloc(PATH_MAX, GFP_KERNEL);
	target = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!next || !target)
		st = STATUS_NO_MEMORY;
	else if (gb_name_from_wide(wide, chars, target, PATH_MAX) < 0)
		st = STATUS_OBJECT_NAME_INVALID;
	else
		st = gb_link_follow(w->full, end, target, relative, next, PATH_MAX);
	if (NT_SUCCESS(st))
		swap(w->full, next);
	kfree(next);
	kfree(target);
	return st;
}

/* The last name is that of a link: is it of the kind that was asked for? What it leads to has to be like it. */
static NTSTATUS check_link(struct gb_place *p)
{
	const bool is_dir = d_is_dir(p->file.dentry);

	if (p->kind == GB_PLACE_FOLDER && !is_dir)
		return STATUS_NOT_A_DIRECTORY;
	if (p->kind == GB_PLACE_FILE && is_dir)
		return STATUS_FILE_IS_A_DIRECTORY;
	p->kind = is_dir ? GB_PLACE_FOLDER : GB_PLACE_FILE;
	return STATUS_SUCCESS;
}

/*
 * From @p->file, which is a folder or what the name says, to the end of the name. STATUS_REPARSE: a link was in the way, and it goes
 * on at the top of a volume.
 */
static NTSTATUS walk(struct way *w, struct gb_place *p)
{
	for (;;) {
		const char *name = w->full + w->at;
		struct gb_reparse_header *data;
		size_t len, behind;
		struct path next;
		u32 size = 0;
		NTSTATUS st;
		bool last;
		int rc;

		p->as_folder = *name == '\\';
		name += strspn(name, "\\");
		len = strcspn(name, "\\");
		if (!len)
			return STATUS_SUCCESS;
		p->as_folder = false;
		behind = name - w->full + len;
		last = !w->full[behind + strspn(w->full + behind, "\\")];
		if (!name_is_possible(name, len))
			return STATUS_OBJECT_NAME_INVALID;
		if (!d_is_dir(p->file.dentry))
			return STATUS_OBJECT_PATH_NOT_FOUND;
		put_path(&p->folder);
		p->folder = p->file;
		memset(&p->file, 0, sizeof(p->file));
		rc = look_up_name(&p->folder, name, len, p->name, &next);
		w->at = behind;
		if (rc) {
			if (rc != -ENOENT)
				return rc == -EACCES ? STATUS_ACCESS_DENIED :
				       rc == -ENOMEM ? STATUS_NO_MEMORY :
				       rc == -ENAMETOOLONG ? STATUS_OBJECT_NAME_INVALID : STATUS_OBJECT_PATH_NOT_FOUND;
			if (!last)
				return STATUS_OBJECT_PATH_NOT_FOUND;
			memcpy(p->name, name, len);
			p->name[len] = '\0';
			p->as_folder = w->full[behind];
			return STATUS_SUCCESS;
		}
		p->file = next;
		if (last && p->kind == GB_PLACE_LINK_ITSELF)
			continue;
		data = gb_folder_has_unusual(&p->folder) ? gb_reparse_read(&p->file, &size) : NULL;
		if (!data)
			continue;
		st = STATUS_SUCCESS;
		if (gb_link_is_tag(data->tag)) {
			if (last)
				st = check_link(p);
			if (NT_SUCCESS(st))
				st = follow_link(w, behind, data, size);
			if (NT_SUCCESS(st))
				st = STATUS_REPARSE;
		} else if (last) {
			p->tag = data->tag;
			st = STATUS_IO_REPARSE_TAG_NOT_HANDLED;
		}
		kfree(data);
		if (st)
			return st;
	}
}

/* An open folder can be a link itself. Nothing is in it, and it leads nowhere from there. */
static bool is_link(const struct path *folder)
{
	struct gb_reparse_header *data = gb_reparse_read(folder, NULL);
	const bool link = data && gb_link_is_tag(data->tag);

	kfree(data);
	return link;
}

NTSTATUS gb_place_find(const struct gb_place_start *start, const char *name, enum gb_place_kind kind, struct gb_place *out)
{
	struct way w = { .full = kmalloc(PATH_MAX, GFP_KERNEL) };
	NTSTATUS st = STATUS_NO_MEMORY;

	memset(out, 0, sizeof(*out));
	out->kind = kind;
	if (!w.full)
		return st;
	if (start) {
		const char *rest;

		out->volume = gb_volume_of_path(start->nt_name, &rest);
		w.at = strlen(start->nt_name);
		if (!out->volume || snprintf(w.full, PATH_MAX, "%s\\%s", start->nt_name, name) >= PATH_MAX) {
			st = out->volume ? STATUS_NAME_TOO_LONG : STATUS_NOT_SUPPORTED;
			goto out;
		}
		if ((name[0] || kind != GB_PLACE_LINK_ITSELF) && is_link(start->folder)) {
			st = STATUS_REPARSE_POINT_NOT_RESOLVED;
			goto out;
		}
		out->file = *start->folder;
		path_get(&out->file);
		st = STATUS_SUCCESS;
	} else {
		st = full_name(name, w.full, PATH_MAX, &out->volume, &w.at);
		if (NT_SUCCESS(st))
			st = volume_top(out->volume, &out->file);
	}
	while (NT_SUCCESS(st)) {
		if (!out->folder.dentry) {
			out->folder = out->file;
			path_get(&out->folder);
			out->name[0] = '\0';
		}
		st = walk(&w, out);
		if (st != STATUS_REPARSE)
			break;
		gb_place_put(out);
		{
			char *next = kmalloc(PATH_MAX, GFP_KERNEL);

			st = next ? full_name(w.full, next, PATH_MAX, &out->volume, &w.at) : STATUS_NO_MEMORY;
			if (NT_SUCCESS(st))
				swap(w.full, next);
			kfree(next);
		}
		if (NT_SUCCESS(st))
			st = volume_top(out->volume, &out->file);
	}
out:
	kfree(w.full);
	if (!NT_SUCCESS(st))
		gb_place_put(out);
	return st;
}

/* ---- What to do with a place ---- */

struct file *gb_place_open(const struct gb_place *p, int flags, umode_t mode)
{
	/* An empty name opens the path itself, which need not be a folder. */
	const struct path *from = p->file.dentry ? &p->file : &p->folder;
	struct file *file = NULL;

	gb_on_drive_of(from)
		file = file_open_root(from, p->file.dentry ? "" : p->name, flags | O_LARGEFILE, mode);
	return file;
}

static bool is_on_overlay(const struct path *file)
{
	return file->dentry->d_sb->s_magic == OVERLAYFS_SUPER_MAGIC;
}

static int make_folder(struct gb_place *p)
{
	struct mnt_idmap *idmap = mnt_idmap(p->folder.mnt);
	struct dentry *child;
	int err = mnt_want_write(p->folder.mnt);

	if (err)
		return err;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	{
		struct qstr last = QSTR_INIT(p->name, strlen(p->name));

		child = start_creating(idmap, p->folder.dentry, &last);
		if (IS_ERR(child)) {
			err = PTR_ERR(child);
		} else if (d_is_positive(child)) {
			err = -EEXIST;
			end_creating(child);
		} else {
			child = vfs_mkdir(idmap, d_inode(p->folder.dentry), child, 0755, NULL);
			err = PTR_ERR_OR_ZERO(child);
			end_creating(child);
		}
	}
#else
	inode_lock_nested(d_inode(p->folder.dentry), I_MUTEX_PARENT);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	child = lookup_one(idmap, &QSTR(p->name), p->folder.dentry);
#else
	child = lookup_one(idmap, p->name, p->folder.dentry, strlen(p->name));
#endif
	if (IS_ERR(child)) {
		err = PTR_ERR(child);
	} else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		if (d_is_positive(child)) {
			err = -EEXIST;
		} else {
			child = vfs_mkdir(idmap, d_inode(p->folder.dentry), child, 0755);
			err = PTR_ERR_OR_ZERO(child);
		}
		if (!IS_ERR(child))
			dput(child);
#else
		err = d_is_positive(child) ? -EEXIST : vfs_mkdir(idmap, d_inode(p->folder.dentry), child, 0755);
		dput(child);
#endif
	}
	inode_unlock(d_inode(p->folder.dentry));
#endif
	mnt_drop_write(p->folder.mnt);
	if (!err)
		err = gb_look_up_child(&p->folder, p->name, &p->file);
	if (!err && is_on_overlay(&p->file)) /* one with the same name may have been here before, and gone elsewhere */
		(void)gb_file_set_id(&p->file, get_random_u64() | 1);
	return err;
}

int gb_place_make_folder(struct gb_place *p)
{
	int err = 0;

	gb_on_drive_of(&p->folder)
		err = make_folder(p);
	return err;
}

/* ---- Back to the name ---- */

char *gb_volume_file_name(const struct gb_volume *volume, const struct path *file, char *buf, size_t cap)
{
	const bool on_c = volume->letter != 'Z';
	size_t skip = 0, i;
	char *name;

	if (on_c && file->dentry->d_sb == drive_c.dentry->d_sb) {
		name = dentry_path_raw(file->dentry, buf, cap);
		skip = strlen(drive_c_below);
		if (!IS_ERR(name) && strncmp(name, drive_c_below, skip))
			return NULL;
	} else {
		name = ERR_PTR(-ENOENT);
		gb_with_real_root()
			name = d_path(file, buf, cap);
	}
	if (IS_ERR(name) || name[0] != '/')
		return NULL;
	name += skip;
	for (i = 0; name[i]; i++)
		if (name[i] == '/')
			name[i] = '\\';
	if (!name[0]) { /* the top itself, and the buffer ends behind it */
		name--;
		name[0] = '\\';
	}
	return name;
}

const struct gb_volume *gb_volume_of_file(const struct path *file)
{
	const bool on_c = drive_c.dentry && file->dentry->d_sb == drive_c.dentry->d_sb && is_subdir(file->dentry, drive_c.dentry);

	return &gb_volumes[on_c ? 0 : 1];
}

/*
 * A folder on overlayfs: a program made or renamed it, then it keeps its number itself; else the number comes from its name below
 * the next folder that has one, or below the top.
 */
static u64 folder_number(const struct path *folder)
{
	char *memory = kmalloc(2 * PATH_MAX, GFP_KERNEL);
	const char *name = memory ? dentry_path_raw(folder->dentry, memory, PATH_MAX) : NULL;
	struct path at = *folder;
	siphash_key_t key = { { 0, 0x662d6e756d626572ULL } };
	u64 number = d_inode(folder->dentry)->i_ino;

	if (IS_ERR_OR_NULL(name))
		goto out;
	path_get(&at);
	for (;;) {
		struct dentry *above;

		key.key[0] = gb_file_id(&at);
		if (key.key[0] || IS_ROOT(at.dentry))
			break;
		above = dget_parent(at.dentry);
		dput(at.dentry);
		at.dentry = above;
	}
	if (key.key[0] && at.dentry == folder->dentry) {
		number = key.key[0];
	} else {
		const char *top = dentry_path_raw(at.dentry, memory + PATH_MAX, PATH_MAX);

		if (!IS_ERR(top))
			name += min(strlen(name), strlen(top));
		number = siphash(name, strlen(name), &key);
	}
	path_put(&at);
out:
	kfree(memory);
	return number;
}

/*
 * On overlayfs a folder has no number that lasts, and a file with several names gets another one with its first change: it is a
 * copy then, and the other names stay with the old file.
 */
int gb_file_keep_number(const struct path *file)
{
	struct kstat stat;

	if (!is_on_overlay(file) || gb_file_id(file))
		return 0;
	/* The inode of overlayfs itself does not know of the other names, only the file below it does. */
	if (!d_is_dir(file->dentry) && (vfs_getattr(file, &stat, STATX_NLINK, AT_STATX_DONT_SYNC) || stat.nlink < 2))
		return 0;
	return gb_file_set_id(file, gb_file_number(gb_volume_of_file(file), file));
}

/* Linux numbers the files of each file system for itself, and Z: has many of them. */
u64 gb_file_number(const struct gb_volume *volume, const struct path *file)
{
	struct kstat stat;

	if (is_on_overlay(file)) {
		const u64 number = d_is_dir(file->dentry) ? folder_number(file) : gb_file_id(file);

		if (number)
			return number;
	}
	if (vfs_getattr(file, &stat, STATX_INO, AT_STATX_DONT_SYNC))
		return d_inode(file->dentry)->i_ino;
	return volume->letter == 'Z' ? stat.ino ^ ((u64)new_encode_dev(stat.dev) << 40) : stat.ino;
}
