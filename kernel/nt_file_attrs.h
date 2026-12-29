/* SPDX-License-Identifier: GPL-2.0-only */
/* What Windows keeps with a file and Linux does not know: attributes, the time of creation, reparse points (nt_file_attrs.c) */
#ifndef _GLASSBONE_NT_FILE_ATTRS_H
#define _GLASSBONE_NT_FILE_ATTRS_H

#include <linux/types.h>

struct inode;
struct path;
struct gb_reparse_header;

#define GB_FILE_ATTR_READONLY         0x00000001U
#define GB_FILE_ATTR_HIDDEN           0x00000002U
#define GB_FILE_ATTR_SYSTEM           0x00000004U
#define GB_FILE_ATTR_DIRECTORY        0x00000010U
#define GB_FILE_ATTR_ARCHIVE          0x00000020U
#define GB_FILE_ATTR_NORMAL           0x00000080U
#define GB_FILE_ATTR_TEMPORARY        0x00000100U
#define GB_FILE_ATTR_REPARSE_POINT    0x00000400U
/* What NTFS keeps of a request: also offline, not indexed, no scrub, pinned and unpinned */
#define GB_FILE_ATTRS_KEPT            0x001A3127U
#define GB_FILE_ATTRS_AT_CREATE       0x00001127U

/* 100ns ticks between 1601-01-01 and 1970-01-01 */
#define GB_EPOCH_DIFF_100NS           116444736000000000ULL

#define GB_REPARSE_MAX                0x4000U /* MAXIMUM_REPARSE_DATA_BUFFER_SIZE */

/* What a folder says about a file besides name and size; the times as FILETIME */
struct gb_file_view {
	u64 created;
	u64 accessed;
	u64 written;
	u64 changed;
	u32 attrs;
	u32 tag; /* of a reparse point */
};

struct gb_file_dos {
	u32 attrs;   /* 0: the usual ones; a file without any has GB_FILE_ATTR_NORMAL */
	u32 pad;
	u64 created; /* FILETIME, 0: when the Linux file was made */
};

void gb_file_look(const struct path *p, struct gb_file_view *v);

/* False: the file has the usual attributes, and @dos is empty. */
bool gb_file_dos_read(const struct path *p, struct gb_file_dos *dos);
int  gb_file_dos_write(const struct path *p, const struct gb_file_dos *dos);

/* The reparse data of a file, for the caller to free. NULL: it is no reparse point. */
struct gb_reparse_header *gb_reparse_read(const struct path *p, u32 *out_len);
/* An error of Linux. @len 0: it is no reparse point any more. */
int gb_reparse_write(const struct path *p, const struct gb_reparse_header *data, u32 len);

/* The list of extended attributes (nt_file_ea.c), for the caller to free with kvfree. NULL: it has none. @bytes 0: takes it away */
#define GB_FILE_EA_MOST 0x10000U
u8  *gb_file_ea_read(const struct path *p, u32 *bytes);
u32  gb_file_ea_size(const struct path *p);
int  gb_file_ea_write(const struct path *p, const u8 *list, u32 bytes);

/*
 * Nearly all files have the usual attributes and are no reparse points. So the folder knows whether any file in it is different, and
 * most files are never asked. Whatever makes a file different marks its folder first.
 */
bool gb_folder_has_unusual(const struct path *folder);
/* The folder gets @file, which may be different. An error of Linux */
int  gb_folder_expect(const struct path *folder, const struct path *file);
/* The same when it gets one more name for @file, which stays where it is: what makes it different later comes in by either name. */
int  gb_folder_expect_link(const struct path *folder, const struct path *file);

/* A number that a file or folder keeps wherever it goes and whatever happens to it; 0: it has none */
u64 gb_file_id(const struct path *file);
int gb_file_set_id(const struct path *file, u64 id);

void gb_file_attrs_forget(void);

#endif /* _GLASSBONE_NT_FILE_ATTRS_H */
