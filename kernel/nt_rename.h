/* SPDX-License-Identifier: GPL-2.0-only */
/* Another name for a file or folder, on the side of Linux (nt_rename.c) */
#ifndef _GLASSBONE_NT_RENAME_H
#define _GLASSBONE_NT_RENAME_H

#include <linux/path.h>
#include <linux/types.h>

/*
 * Gives the file or folder @from the name @name in the folder @folder. It stays the same one, with all it has and for
 * all who have it open. With @replace a file or an empty folder of that name goes in the same step; without it the
 * answer is -EEXIST. -EXDEV: that folder is on another file system.
 */
int gb_vfs_rename(const struct path *from, const struct path *folder, const char *name, bool replace);

/* Gives the file @from one more name. -EEXIST: something has it already. */
int gb_vfs_link(const struct path *from, const struct path *folder, const char *name);

#endif
