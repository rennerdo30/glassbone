/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * From the name of a file in Windows to the file in Linux (nt_lookup.c), and back.
 *
 * Drive C: is the folder around the Windows folder that the kernel was booted with, drive Z: is all of Linux. That C: consists
 * of the read-only image of Windows and of what has changed since is the business of Linux' overlayfs (gbctl mounts it).
 */
#ifndef _GLASSBONE_NT_LOOKUP_H
#define _GLASSBONE_NT_LOOKUP_H

#include <linux/limits.h>
#include <linux/path.h>
#include "nt_abi.h"
#include "nt_volume.h"

struct cred;
struct file;

/* What the last name has to be. A link there is followed, and then what it leads to has to be of the same kind as the link. */
enum gb_place_kind {
	GB_PLACE_ANY,
	GB_PLACE_FOLDER,
	GB_PLACE_FILE,
	GB_PLACE_LINK_ITSELF, /* whatever is there, and a link is not followed */
};

/* Where a name leads */
struct gb_place {
	const struct gb_volume *volume;
	struct path folder;      /* that has the name; for the top of a volume the top itself */
	struct path file;        /* what is there; .dentry is NULL when nothing is */
	char name[NAME_MAX + 1]; /* as it is on the disk, or as it was asked for when nothing is there. Empty: the top */
	bool as_folder;          /* a backslash at the end */
	enum gb_place_kind kind; /* what it has to be: as it was asked for, or as the link says that led there */
	u32 tag;                 /* with STATUS_IO_REPARSE_TAG_NOT_HANDLED */
};

/* The folder that a name begins at, when it does not begin at the top of a volume */
struct gb_place_start {
	const struct path *folder;
	const char *nt_name; /* of this folder, from the device on: links can lead away from there */
};

/* At boot: @windows is the Linux path of the Windows folder. */
int gb_drives_open(const char *windows);
void gb_drives_close(void);
/*
 * Drive C: belongs to Windows. Linux sees one user there, the one who started the kernel, and what a program may do is for the rules
 * of Windows. On Z: a program is the user of Linux that started it. Whatever changes files is in a block of
 *
 *	gb_on_drive_of(&path)
 *		err = vfs_truncate(&path, size);
 *
 * without return, break or goto out of it.
 */
const struct cred *gb_drive_enter(const struct path *file);
void gb_drive_leave(const struct cred *before);
#define gb_on_drive_of(file) \
	for (struct { const struct cred *before; bool is_done; } _who = { gb_drive_enter(file), false }; !_who.is_done; \
	     gb_drive_leave(_who.before), _who.is_done = true)

/* Whether a file belongs to Windows, by where it is */
bool gb_path_is_in_windows(const struct path *file);

/*
 * Looks for @name, the full name of a file or one in the folder of @start. Upper and lower case do not matter, and links on the
 * way are followed. STATUS_SUCCESS: there is a folder for the name, but there may be no file yet, and it is for the caller to
 * compare it with @out->kind. Without success nothing has to be put.
 */
NTSTATUS gb_place_find(const struct gb_place_start *start, const char *name, enum gb_place_kind kind, struct gb_place *out);
void gb_place_put(struct gb_place *p);

/* Exactly this name in a folder; an error of Linux */
int gb_look_up_child(const struct path *folder, const char *name, struct path *out);

/* Opens what is there, or with O_CREAT and O_EXCL makes it. An error as a pointer */
struct file *gb_place_open(const struct gb_place *p, int flags, umode_t mode);
/* Makes a folder there, and looks it up. An error of Linux */
int gb_place_make_folder(struct gb_place *p);
/* Before a file or folder is changed or gets another name: its number stays the same. An error of Linux */
int gb_file_keep_number(const struct path *file);

/* The name of a file on its volume, like "\Windows\win.ini"; the top is "\". NULL when it has none any more. @buf: PATH_MAX */
char *gb_volume_file_name(const struct gb_volume *volume, const struct path *file, char *buf, size_t cap);
/* The volume a Linux file is on */
const struct gb_volume *gb_volume_of_file(const struct path *file);

/* What a program may take for the same file: the number of its volume and its own there */
u64 gb_file_number(const struct gb_volume *volume, const struct path *file);

#endif /* _GLASSBONE_NT_LOOKUP_H */
