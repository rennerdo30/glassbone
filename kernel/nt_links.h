/* SPDX-License-Identifier: GPL-2.0-only */
/* Junctions and symbolic links: what their data says, and where a path through them leads (nt_links.c) */
#ifndef _GLASSBONE_NT_LINKS_H
#define _GLASSBONE_NT_LINKS_H

#include "nt_abi.h"

/* REPARSE_DATA_BUFFER: this, a GUID if the tag is not Microsoft's, and the data */
struct gb_reparse_header {
	u32 tag;
	u16 length; /* of the data behind the header */
	u16 reserved;
};

#define GB_REPARSE_TAG_MOUNT   0xA0000003U
#define GB_REPARSE_TAG_SYMLINK 0xA000000CU

#define GB_LINKS_MOST 63 /* that Windows follows for one file */

static inline bool gb_link_is_tag(u32 tag)
{
	return tag == GB_REPARSE_TAG_MOUNT || tag == GB_REPARSE_TAG_SYMLINK;
}

/* The name that a link leads to, in its data; NULL if the data is not that of a link. */
const WCHAR *gb_link_name(const struct gb_reparse_header *data, u32 size, u32 *chars, bool *relative);

/*
 * The NT path that takes the place of @path, whose first @end characters name the link. @target is the link's name for
 * where it leads. STATUS_OBJECT_NAME_INVALID: nobody can follow it.
 */
NTSTATUS gb_link_follow(const char *path, size_t end, const char *target, bool relative, char *out, size_t cap);

#endif
