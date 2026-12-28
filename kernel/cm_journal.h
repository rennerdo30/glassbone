/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The files with the registry's changes: the journal of the boot hives and the logs of those that are loaded later. This is
 * their form and how they are read and written. What the records mean is in cm_overlay.c.
 *
 * "GBREG001", then records {u32 key_len, u32 name_len, u32 type, u32 data_len, key, name, data} with key and value names in
 * UTF-8. A group is a record without names whose data are records: they count together, or not at all.
 */
#ifndef _GLASSBONE_CM_JOURNAL_H
#define _GLASSBONE_CM_JOURNAL_H

#include <linux/types.h>
#include "nt_abi.h"

struct file;

#define GB_CMJ_HEADER 16U          /* bytes of a record in front of its names */
#define GB_CMJ_GROUP  0xFFFFFFFAU  /* the type of a group */

struct gb_cmj_record {
	u32       type;
	u32       key_len, name_len, data_len;
	const u8 *key, *name, *data; /* until the next one is read */
};

struct gb_cmj_reader {
	struct file *file;
	loff_t       size;
	loff_t       next;  /* where the next record begins: everything before it is complete */
	loff_t       at;    /* of what is in the buffer */
	u8          *buf;
	size_t       have, room;
};

/* 0, -ENODATA: there is nothing in the file, or the machine stopped before anything was, -EINVAL: it is something else */
int  gb_cmj_begin(struct gb_cmj_reader *r, struct file *file);
bool gb_cmj_is_empty(struct file *file);
/* 1: a record, 0: there are no more complete ones, else an error */
int  gb_cmj_read(struct gb_cmj_reader *r, struct gb_cmj_record *rec);
void gb_cmj_end(struct gb_cmj_reader *r);

/* The names of a record in UTF-8 */
struct gb_cmj_names {
	u8    *key, *name;
	size_t key_len, name_len;
};

int    gb_cmj_take_names(struct gb_cmj_names *n, const WCHAR *key, size_t key_chars, const WCHAR *name, size_t name_chars);
void   gb_cmj_free_names(struct gb_cmj_names *n);
size_t gb_cmj_length(const struct gb_cmj_names *n, u32 data_len);
void   gb_cmj_fill(u8 *record, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len);

/* Many records for an empty file, or without one: how long would it be? */
struct gb_cmj_writer {
	struct file *file;
	u8          *buf;
	size_t       len;
	loff_t       size;
	int          rc;    /* the first error */
};

void gb_cmj_start(struct gb_cmj_writer *w, struct file *file);
void gb_cmj_put(struct gb_cmj_writer *w, const WCHAR *key, size_t key_chars, const WCHAR *name, size_t name_chars, u32 type,
		const void *data, u32 data_len);
/* Everything is on the disk, if the answer is 0. */
int  gb_cmj_finish(struct gb_cmj_writer *w);

/* The file @from takes the place of @to, in one step. Nobody may have them open. */
int  gb_cmj_replace(const char *from, const char *to);

#endif
