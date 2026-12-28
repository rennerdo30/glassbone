// SPDX-License-Identifier: GPL-2.0-only
/*
 * Upper and lower case as Windows sees it, and names between UTF-16 and the bytes of a Linux file name.
 *
 * Windows compares names character by character after RtlUpcaseUnicodeChar. Its table is in
 * l_intl.nls, which every installation has: the length of the table for upper case in words, that
 * table, then the one for lower case. A table is walked in three steps of 8, 4 and 4 bits and ends
 * with the difference to the other case. Checked against RtlUpcaseUnicodeChar and
 * RtlDowncaseUnicodeChar of Windows 11 for all 65536 characters.
 */
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_dirindex.h"
#include "nt_nls.h"

#define NLS_FILE        "System32/l_intl.nls"
#define NLS_MIN_BYTES   (2U * 258U)
#define NLS_MAX_BYTES   (64U * 1024U)
#define NLS_UPPER       2U /* the first word of the first table; its length is in the word before */
#define NLS_CHARS       0x10000U
#define NLS_PAGE        256U

#define RAW_BYTE        0xDC00U /* a byte that is no UTF-8 is shown as this plus the byte */

/* One table for each direction, filled once: the other case of every character */
struct gb_nls_table {
	WCHAR upper[NLS_CHARS];
	WCHAR lower[NLS_CHARS];
};

static const struct gb_nls_table *nls;
static DEFINE_MUTEX(nls_lock);

static bool nls_expand(const u16 *words, size_t count, size_t start, WCHAR *out)
{
	u32 c;

	for (c = 0; c < NLS_CHARS; c++) {
		size_t at = start + (c >> 8);

		if (at >= count)
			return false;
		at = start + words[at] + ((c >> 4) & 15U);
		if (at >= count)
			return false;
		at = start + words[at] + (c & 15U);
		if (at >= count)
			return false;
		out[c] = (WCHAR)(c + words[at]);
	}
	return true;
}

/* A wrong file would change what every name means. */
static bool nls_plausible(const struct gb_nls_table *t)
{
	u32 c;

	for (c = 0; c < 0x80U; c++) {
		if (t->upper[c] != (c >= 'a' && c <= 'z' ? c - 32U : c) ||
		    t->lower[c] != (c >= 'A' && c <= 'Z' ? c + 32U : c))
			return false;
	}
	return t->upper[0xE4] == 0xC4 && t->lower[0xC4] == 0xE4;
}

void gb_nls_load(const char *windows_dir)
{
	struct gb_nls_table *t = NULL;
	struct file *f = NULL;
	u16 *words = NULL;
	char *path;
	loff_t size, pos = 0;
	bool ok = false;

	mutex_lock(&nls_lock);
	if (nls)
		goto out;
	path = kasprintf(GFP_KERNEL, "%s/" NLS_FILE, windows_dir);
	f = path ? filp_open(path, O_RDONLY | O_LARGEFILE, 0) : ERR_PTR(-ENOMEM);
	kfree(path);
	if (IS_ERR(f)) {
		pr_warn("glassbone[nls]: no case table in %s (%ld), only A to Z have two cases\n",
			windows_dir, PTR_ERR(f));
		goto out;
	}
	size = i_size_read(file_inode(f));
	if (size >= NLS_MIN_BYTES && size <= NLS_MAX_BYTES) {
		words = kvmalloc(size, GFP_KERNEL);
		t = kvzalloc(sizeof(*t), GFP_KERNEL);
	}
	if (words && t && kernel_read(f, words, size, &pos) == size) {
		size_t count = size / sizeof(*words);

		ok = nls_expand(words, count, NLS_UPPER, t->upper) &&
		     nls_expand(words, count, NLS_UPPER + words[1], t->lower) && nls_plausible(t);
	}
	filp_close(f, NULL);
	kvfree(words);
	if (ok) {
		smp_store_release(&nls, t);
		gb_dirindex_forget(); /* its hashes are those of the old table */
	} else {
		pr_warn("glassbone[nls]: %s/" NLS_FILE " is no case table\n", windows_dir);
		kvfree(t);
	}
out:
	mutex_unlock(&nls_lock);
}

void gb_nls_exit(void)
{
	kvfree(nls);
	nls = NULL;
}

WCHAR gb_upcase_wchar(WCHAR c)
{
	const struct gb_nls_table *t;

	if (c < 0x80U)
		return c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c;
	t = smp_load_acquire(&nls);
	return t ? t->upper[c] : c;
}

WCHAR gb_downcase_wchar(WCHAR c)
{
	const struct gb_nls_table *t;

	if (c < 0x80U)
		return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
	t = smp_load_acquire(&nls);
	return t ? t->lower[c] : c;
}

static bool is_high(u32 c) { return (c & 0xFC00U) == 0xD800U; }
static bool is_low(u32 c) { return (c & 0xFC00U) == 0xDC00U; }

/* The character at @p, or 0 if the bytes are no UTF-8. Half a surrogate pair passes as one. */
static u32 decode_char(const u8 *p, size_t left, size_t *used)
{
	static const u32 least[] = { 0, 0, 0x80U, 0x800U, 0x10000U };
	u32 c = p[0];
	size_t bytes = c < 0x80U ? 1 : (c & 0xE0U) == 0xC0U ? 2 : (c & 0xF0U) == 0xE0U ? 3 :
		       (c & 0xF8U) == 0xF0U ? 4 : 0, i;

	if (!bytes || bytes > left)
		return 0;
	*used = bytes;
	if (bytes == 1)
		return c;
	c &= 0x7FU >> bytes;
	for (i = 1; i < bytes; i++) {
		if ((p[i] & 0xC0U) != 0x80U)
			return 0;
		c = (c << 6) | (p[i] & 0x3FU);
	}
	return c < least[bytes] || c > 0x10FFFFU ? 0 : c;
}

/*
 * One character from the bytes; what is no UTF-8 comes byte by byte. So does half a pair that
 * gb_name_from_wide() would write in another way: U+DC80 to U+DCFF, and a first half in front of
 * anything but a whole character, with which it could become a pair.
 */
static u32 take_char(const u8 *p, size_t left, size_t *used)
{
	u32 c = decode_char(p, left, used);

	if (is_high(c) && left > *used) {
		size_t more;
		u32 next = decode_char(p + *used, left - *used, &more);

		if (!next || is_high(next) || is_low(next))
			c = 0;
	}
	if (!c || (c >= RAW_BYTE + 0x80U && c <= RAW_BYTE + 0xFFU)) {
		*used = 1;
		return RAW_BYTE + p[0];
	}
	return c;
}

/* The next unit of a name; the second half of a pair waits in @half. */
static bool next_unit(const u8 **p, size_t *left, WCHAR *half, WCHAR *unit)
{
	size_t used;
	u32 c;

	if (*half) {
		*unit = *half;
		*half = 0;
		return true;
	}
	if (!*left)
		return false;
	c = take_char(*p, *left, &used);
	*p += used;
	*left -= used;
	if (c >= 0x10000U) {
		*half = (WCHAR)(0xDC00U + ((c - 0x10000U) & 0x3FFU));
		c = 0xD800U + ((c - 0x10000U) >> 10);
	}
	*unit = (WCHAR)c;
	return true;
}

size_t gb_name_to_wide(const char *name, size_t len, WCHAR *wide, size_t cap)
{
	const u8 *p = (const u8 *)name;
	WCHAR half = 0, unit;
	size_t n = 0;

	while (next_unit(&p, &len, &half, &unit)) {
		if (n < cap)
			wide[n] = unit;
		n++;
	}
	return n;
}

int gb_name_compare(const char *a, size_t a_len, const char *b, size_t b_len)
{
	const u8 *pa = (const u8 *)a, *pb = (const u8 *)b;
	WCHAR half_a = 0, half_b = 0, ua = 0, ub = 0;

	for (;;) {
		bool more = next_unit(&pa, &a_len, &half_a, &ua);

		if (more != next_unit(&pb, &b_len, &half_b, &ub))
			return more ? 1 : -1;
		if (!more)
			return 0;
		if (ua != ub && gb_upcase_wchar(ua) != gb_upcase_wchar(ub))
			return gb_upcase_wchar(ua) < gb_upcase_wchar(ub) ? -1 : 1;
	}
}

#define FNV_START 2166136261U
#define FNV_PRIME 16777619U

u32 gb_name_hash(const char *name, size_t len)
{
	const u8 *p = (const u8 *)name;
	WCHAR half = 0, unit;
	u32 hash = FNV_START;

	while (next_unit(&p, &len, &half, &unit))
		hash = (hash ^ gb_upcase_wchar(unit)) * FNV_PRIME;
	return hash;
}

static bool name_is(const char *name, size_t len, const WCHAR *wide, size_t chars)
{
	const u8 *p = (const u8 *)name;
	WCHAR half = 0, unit;
	size_t i;

	for (i = 0; next_unit(&p, &len, &half, &unit); i++)
		if (i >= chars || wide[i] != unit)
			return false;
	return i == chars;
}

int gb_name_from_wide(const WCHAR *wide, size_t chars, char *name, size_t cap)
{
	size_t i, n = 0;
	bool halves = false;

	for (i = 0; i < chars; i++) {
		u32 c = wide[i], bytes;

		if (!c)
			return -EINVAL;
		if (is_high(c) && i + 1 < chars && is_low(wide[i + 1]))
			c = 0x10000U + ((c - 0xD800U) << 10) + (wide[++i] - 0xDC00U);
		else if (is_high(c) || is_low(c))
			halves = true;
		if (c >= RAW_BYTE + 0x80U && c <= RAW_BYTE + 0xFFU)
			c = 0;
		bytes = !c || c < 0x80U ? 1U : c < 0x800U ? 2U : c < 0x10000U ? 3U : 4U;
		if (n + bytes >= cap)
			return -ENAMETOOLONG;
		switch (bytes) {
		case 1:
			name[n++] = (char)(c ? c : wide[i] - RAW_BYTE);
			break;
		case 2:
			name[n++] = (char)(0xC0U | (c >> 6));
			name[n++] = (char)(0x80U | (c & 0x3FU));
			break;
		case 3:
			name[n++] = (char)(0xE0U | (c >> 12));
			name[n++] = (char)(0x80U | ((c >> 6) & 0x3FU));
			name[n++] = (char)(0x80U | (c & 0x3FU));
			break;
		default:
			name[n++] = (char)(0xF0U | (c >> 18));
			name[n++] = (char)(0x80U | ((c >> 12) & 0x3FU));
			name[n++] = (char)(0x80U | ((c >> 6) & 0x3FU));
			name[n++] = (char)(0x80U | (c & 0x3FU));
		}
	}
	if (n >= cap)
		return -ENAMETOOLONG;
	name[n] = '\0';
	/* Halves next to each other can look like something else: such a name would be another file. */
	if (halves && !name_is(name, n, wide, chars))
		return -EINVAL;
	return n > INT_MAX ? -ENAMETOOLONG : (int)n;
}

/*
 * The rules of FsRtlIsNameInExpression: * any characters, ? one character, < any characters, up to
 * the last dot if there is one, > one character or nothing before a dot or the end, " a dot or nothing
 * at the end.
 * Compared with RtlIsNameInExpression of Windows 11 for twenty million random patterns and names.
 * The set of places in the pattern that the name so far can have reached is walked along with the name.
 */
bool gb_name_fits_pattern(const WCHAR *pattern, size_t pattern_chars, const WCHAR *name, size_t name_chars)
{
	DECLARE_BITMAP(small, 257);
	unsigned long *at = small, *grown = NULL;
	size_t i, k, last_dot = SIZE_MAX, places = pattern_chars + 1;
	bool result;

	if (!pattern_chars || (pattern_chars == 1 && pattern[0] == '*'))
		return true;
	if (places > 257) {
		grown = bitmap_zalloc(places, GFP_KERNEL);
		if (!grown)
			return false;
		at = grown;
	} else {
		bitmap_zero(small, 257);
	}
	for (i = 0; i < name_chars; i++)
		if (name[i] == '.')
			last_dot = i;

	__set_bit(0, at);
	for (i = 0; i <= name_chars; i++) {
		const bool end = i == name_chars;
		const WCHAR c = end ? 0 : name[i];
		bool carry = false, over = false;

		/* Places that are reached without a character of the name */
		for (k = 0; k < pattern_chars; k++) {
			const WCHAR p = pattern[k];

			if (test_bit(k, at) &&
			    (p == '*' || p == '<' || (p == '>' && (end || c == '.')) || (p == '"' && end))) {
				__set_bit(k + 1, at);
				over = k + 1 == pattern_chars;
			}
		}
		if (end)
			break;
		/* Then the character; from the back, because every place moves on by one at most */
		__clear_bit(pattern_chars, at);
		for (k = 0; k < pattern_chars; k++) {
			const WCHAR p = pattern[k];
			const bool here = test_bit(k, at);
			bool stay = false, go = false;

			if (here && (p == '*' || (p == '<' && i != last_dot)))
				stay = true;
			else if (here)
				go = p == '<' || p == '?' || (p == '>' && c != '.') || (p == '"' && c == '.') ||
				     gb_upcase_wchar(p) == gb_upcase_wchar(c);
			__assign_bit(k, at, stay || carry);
			carry = go;
		}
		/* A pattern that is over without the character has it nevertheless: "a>" fits "a." */
		__assign_bit(pattern_chars, at, carry || over);
	}
	result = test_bit(pattern_chars, at);
	bitmap_free(grown);
	return result;
}
