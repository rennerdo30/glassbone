/* SPDX-License-Identifier: GPL-2.0-only */
/* Extended attributes of files (nt_file_ea.c) */
#ifndef _GLASSBONE_NT_FILE_EA_H
#define _GLASSBONE_NT_FILE_EA_H

#include "nt_abi.h"

struct path;

#define GB_STATUS_EA_LIST_INCONSISTENT ((NTSTATUS)0x80000014L)

/* A list of FILE_FULL_EA_INFORMATION that came with a call */
struct gb_ea_list {
	u8  *data; /* NULL: none */
	u32 bytes;
	bool bad_names;
};

/* STATUS_SUCCESS with an empty list for no list. Whether the names can be used only says bad_names. */
NTSTATUS gb_ea_from_user(u64 user, u32 bytes, struct gb_ea_list *list);
void     gb_ea_free(struct gb_ea_list *list);

/* A file that a call has made or emptied has these attributes and no others. */
NTSTATUS gb_ea_replace(const struct path *file, const struct gb_ea_list *list);
/* FileEaInformation */
u32      gb_ea_bytes(const struct path *file);
/* One of them is marked as important: nobody opens the file who says he does not know extended attributes. */
bool     gb_ea_has_needed(const struct path *file);

NTSTATUS gb_svc_NtQueryEaFile(const u64 *a);
NTSTATUS gb_svc_NtSetEaFile(const u64 *a);

#endif
