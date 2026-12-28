/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Upper and lower case as Windows sees it, and names between UTF-16 and the bytes of a Linux file name.
 */
#ifndef _GLASSBONE_NT_NLS_H
#define _GLASSBONE_NT_NLS_H

#include <linux/types.h>
#include "nt_abi.h"

/* Load the case table of the Windows installation; without one only A to Z have two cases. */
void gb_nls_load(const char *windows_dir);
void gb_nls_exit(void);

WCHAR gb_upcase_other(WCHAR c); /* one that is not ASCII */
WCHAR gb_downcase_wchar(WCHAR c);

static inline WCHAR gb_upcase_wchar(WCHAR c)
{
	if (likely(c < 0x80U))
		return c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c;
	return gb_upcase_other(c);
}

/* The bytes that a name of @chars units needs at most, with the NUL */
#define GB_NAME_BYTES(chars) ((size_t)(chars) * 3U + 1U)

/*
 * UTF-16 as UTF-8, with a NUL. Half a surrogate pair is allowed in Windows names; it is written like
 * any other character. U+DC80 to U+DCFF alone stand for the bytes of a Linux name that is no UTF-8.
 * Returns the length, or -ENAMETOOLONG, or -EINVAL for a NUL in the name and for halves that would
 * not come back as they were.
 */
int gb_name_from_wide(const WCHAR *wide, size_t chars, char *name, size_t cap);

/* The way back. Returns the units that the whole name has, and writes those that fit into @cap. */
size_t gb_name_to_wide(const char *name, size_t len, WCHAR *wide, size_t cap);

/* The order of names in a folder; 0 is the same name for Windows, whatever the case. */
int gb_name_compare(const char *a, size_t a_len, const char *b, size_t b_len);

/* The same for all spellings of a name */
u32 gb_name_hash(const char *name, size_t len);

static inline bool gb_name_equal(const char *a, size_t a_len, const char *b, size_t b_len)
{
	return !gb_name_compare(a, a_len, b, b_len);
}

/* Whether a name fits a pattern with *, ?, and the DOS forms < > " */
bool gb_name_fits_pattern(const WCHAR *pattern, size_t pattern_chars, const WCHAR *name, size_t name_chars);

#endif
