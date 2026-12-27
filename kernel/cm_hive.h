/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Registry hive files (regf) of the configuration manager (docs/KERNEL.md, K5).
 */
#ifndef _GLASSBONE_CM_HIVE_H
#define _GLASSBONE_CM_HIVE_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_HCELL_NIL         0xFFFFFFFFU
#define GB_HIVE_KEY_SYM_LINK 0x0010U /* nk cell flag: KEY_SYM_LINK */

#define GB_HIVE_FOUND_BITS 12
struct gb_hive {
	u8    *data;     /* the whole file; it never changes */
	size_t len;
	u32    root;     /* root key cell */
	u32   *found;    /* subkeys that were found before, by parent and name; only a hint; may be NULL */
};

/* A value of a key */
struct gb_hive_value {
	const u8 *name;        /* raw name bytes */
	u16       name_len;    /* bytes */
	bool      name_ascii;  /* 8-bit name, else UTF-16LE */
	u32       type;
	u32       data_len;
	const u8 *data;        /* contiguous data in the hive; NULL when inline or big data */
	u32       data_cell;   /* big data ("db") cell, GB_HCELL_NIL otherwise */
	bool      is_inline;   /* the data sits in inline_data (copies of this struct keep it) */
	u8        inline_data[4];
};

/* A key's facts */
struct gb_hive_key {
	u16 flags;
	u64 last_write;        /* FILETIME */
	u32 subkeys;
	u32 values;
	u32 max_name;          /* bytes, longest subkey name (UTF-16) */
	u32 max_class;
	u32 max_value_name;
	u32 max_value_data;
	u32 class_cell;
	u16 class_len;
};

struct file;
int  gb_hive_load(const char *path, struct gb_hive **out);
/* -EINVAL when the file is no registry file */
int  gb_hive_load_file(struct file *f, struct gb_hive **out);
void gb_hive_free(struct gb_hive *hive);

bool gb_hive_key_info(const struct gb_hive *h, u32 nk, struct gb_hive_key *out);
static inline bool gb_hive_key_is_link(const struct gb_hive *h, u32 nk)
{
	struct gb_hive_key info;

	return gb_hive_key_info(h, nk, &info) && (info.flags & GB_HIVE_KEY_SYM_LINK);
}
/* The key's name as UTF-16 into buf (at most cap characters); returns characters */
size_t gb_hive_key_name(const struct gb_hive *h, u32 nk, WCHAR *buf, size_t cap);

/* The order of subkeys in a hive and in NtEnumerateKey: upcased name, shorter first. */
static inline int gb_cm_name_cmp(const WCHAR *a, size_t an, const WCHAR *b, size_t bn)
{
	size_t i;

	for (i = 0; i < an && i < bn; i++) {
		WCHAR x = a[i] >= 'a' && a[i] <= 'z' ? a[i] - ('a' - 'A') : a[i];
		WCHAR y = b[i] >= 'a' && b[i] <= 'z' ? b[i] - ('a' - 'A') : b[i];

		if (x != y)
			return x < y ? -1 : 1;
	}
	return an == bn ? 0 : an < bn ? -1 : 1;
}
/* A subkey by name (case-insensitive) or index; GB_HCELL_NIL when absent */
u32 gb_hive_find_subkey(const struct gb_hive *h, u32 nk, const WCHAR *name, size_t chars);
u32 gb_hive_subkey_at(const struct gb_hive *h, u32 nk, u32 index);
u32 gb_hive_subkey_count(const struct gb_hive *h, u32 nk);
/* Visits the subkeys in order until `visit` returns true; returns that subkey or GB_HCELL_NIL */
u32 gb_hive_walk_subkeys(const struct gb_hive *h, u32 nk,
			 bool (*visit)(const struct gb_hive *h, u32 sub, u32 index, void *ctx),
			 void *ctx);
/* A value by name (case-insensitive) or index */
bool gb_hive_find_value(const struct gb_hive *h, u32 nk, const WCHAR *name, size_t chars,
			struct gb_hive_value *out);
bool gb_hive_value_at(const struct gb_hive *h, u32 nk, u32 index, struct gb_hive_value *out);
/* Copies up to `cap` bytes of a value's data; returns bytes copied */
u32 gb_hive_value_data(const struct gb_hive *h, const struct gb_hive_value *v, u8 *dst, u32 cap);
/* The class name bytes of a key (UTF-16LE), NULL when none */
const u8 *gb_hive_key_class(const struct gb_hive *h, u32 nk, u16 *len);

/* The key's security descriptor, NULL when none */
const u8 *gb_hive_key_security(const struct gb_hive *h, u32 nk, u32 *len);

#endif /* _GLASSBONE_CM_HIVE_H */
