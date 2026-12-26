/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Builds registry hive files (docs/KERNEL.md, K5). Keys are written before
 * their values and subkeys. Errors stay in the writer: after the first one every
 * call does nothing, and gb_hive_writer_finish() reports it.
 */
#ifndef _GLASSBONE_CM_HIVE_WRITE_H
#define _GLASSBONE_CM_HIVE_WRITE_H

#include <linux/types.h>
#include "nt_abi.h"

struct file;
struct gb_hive_writer;

struct gb_hive_new_key {
	const WCHAR *name;
	size_t       name_chars;
	const u8    *class_data;
	u16          class_len;
	u64          last_write; /* FILETIME */
	const u8    *sd;         /* self-relative security descriptor */
	u32          sd_len;
	bool         is_link;
};

/* An entry of a subkey list, as it is in the file */
struct gb_hive_child {
	u32 cell;
	u32 hint;
};

/* `latest`: version 1.5 with hashed lists and big data, otherwise 1.3 */
struct gb_hive_writer *gb_hive_writer_new(bool latest, u64 now);
void gb_hive_writer_free(struct gb_hive_writer *w);
int  gb_hive_writer_error(const struct gb_hive_writer *w);

/* A key; the first one, without a parent (GB_HCELL_NIL), is the root */
u32  gb_hive_write_key(struct gb_hive_writer *w, u32 parent, const struct gb_hive_new_key *key);
u32  gb_hive_write_value(struct gb_hive_writer *w, const WCHAR *name, size_t chars, u32 type,
			 const u8 *data, u32 len);
/* Lengths of the longest name and data in bytes, names counted as UTF-16 */
void gb_hive_write_values(struct gb_hive_writer *w, u32 key, const u32 *values, u32 count,
			  u32 max_name, u32 max_data);
/* The subkeys, sorted as gb_cm_name_cmp() sorts; `hinted`: every one of them has a hint */
void gb_hive_write_children(struct gb_hive_writer *w, u32 key,
			    const struct gb_hive_child *children, u32 count, bool hinted,
			    u32 max_name, u32 max_class);
bool gb_hive_name_hint(const struct gb_hive_writer *w, const WCHAR *name, size_t chars, u32 *hint);

/* Writes the whole file; the old content is gone afterwards */
int  gb_hive_writer_finish(struct gb_hive_writer *w, struct file *f);

#endif /* _GLASSBONE_CM_HIVE_WRITE_H */
