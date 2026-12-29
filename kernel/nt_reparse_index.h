/* SPDX-License-Identifier: GPL-2.0-only */
/* The list of all links and other reparse points of a volume (nt_reparse_index.c) */
#ifndef _GLASSBONE_NT_REPARSE_INDEX_H
#define _GLASSBONE_NT_REPARSE_INDEX_H

#include "nt_abi.h"

/* FILE_REPARSE_POINT_INFORMATION */
struct gb_reparse_entry {
	u64 number; /* of the file */
	u32 tag;
	u32 pad;
};

/* What NTFS calls the list, from the top of the volume */
#define GB_REPARSE_INDEX_NAME "$Extend\\$Reparse:$R:$INDEX_ALLOCATION"

/* Goes through the whole of drive C:, sorted by tag and number. The caller frees the list with kvfree. */
NTSTATUS gb_reparse_index_make(struct gb_reparse_entry **list, u32 *count);

/*
 * The full name of a file that such a list has named, by its number, for FILE_OPEN_BY_FILE_ID. NULL: that number was in no list.
 * The caller frees it.
 */
char *gb_reparse_index_name(u64 number);
void gb_reparse_index_forget(void);

#endif
