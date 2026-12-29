/* SPDX-License-Identifier: GPL-2.0-only */
/* Names of a folder, found whatever their case (nt_dirindex.c) */
#ifndef _GLASSBONE_NT_DIRINDEX_H
#define _GLASSBONE_NT_DIRINDEX_H

#include <linux/path.h>
#include <linux/types.h>

enum gb_dirindex_answer { GB_DIRINDEX_UNKNOWN, GB_DIRINDEX_MISSING, GB_DIRINDEX_FOUND };

/*
 * How a name is spelled in a folder: as it is, else in lower case, else as the first one that Windows takes for
 * the same. With @read the folder is read if necessary; without it the answer can be GB_DIRINDEX_UNKNOWN.
 */
enum gb_dirindex_answer gb_dirindex_find(const struct path *dir, const char *name, size_t len, char *match, size_t room,
					 bool read);

/* Forgets everything: the table of upper and lower case has changed. */
void gb_dirindex_forget(void);
/* The module goes away. fsnotify_wait_marks_destroyed() comes after it. */
void gb_dirindex_exit(void);

#endif
