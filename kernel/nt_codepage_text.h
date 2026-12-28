/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * From text of 8 bits to 16 and back, for nt_codepage.c. Plain C, tests/test_text_and_errors.c compares it with Windows. Who
 * includes it has gb_upcase_wchar() and the types.
 */
#ifndef _GLASSBONE_NT_CODEPAGE_TEXT_H
#define _GLASSBONE_NT_CODEPAGE_TEXT_H

#define STATUS_SOME_NOT_MAPPED ((NTSTATUS)0x00000107L)
#define REPLACEMENT            0xFFFDU
#define UNKNOWN                '?'

struct codepage {
	u16       *words;     /* the file, or NULL: only ASCII is certain then */
	const u16 *to_wide;   /* BYTES of them */
	const u16 *lead;      /* two bytes: for each first byte the place of its table from here, 0: it stands alone */
	const u8  *to_byte;   /* CHARACTERS of them, or: */
	const u16 *to_bytes;
	bool       is_utf8;
};

/* ---- Conversions. Each returns what the whole text needs or, with a place for it, what was written there. ---- */

/*
 * One character of UTF-8. What is none becomes one replacement: for the bytes up to the first that cannot go on, or for the first two
 * when the second is out of the range that the first allows (too long a form, half of a pair, more than Unicode has).
 */
static u32 next_utf8(const u8 **at, const u8 *end, bool *is_wrong)
{
	const u8 *p = *at;
	const u8 first = *p++;
	const u8 lowest = first == 0xE0 ? 0xA0 : first == 0xF0 ? 0x90 : 0x80, highest = first == 0xED ? 0x9F : first == 0xF4 ? 0x8F : 0xBF;
	u32 more, c, i;

	*at = p;
	if (first < 0x80)
		return first;
	if (first < 0xC2 || first > 0xF4) {
		*is_wrong = true;
		return REPLACEMENT;
	}
	more = first < 0xE0 ? 1 : first < 0xF0 ? 2 : 3;
	c = first & (0x3F >> more);
	for (i = 0; i < more; i++, p++) {
		if (p >= end || (*p & 0xC0) != 0x80)
			break;
		if (!i && (*p < lowest || *p > highest)) {
			p++;
			break;
		}
		c = c << 6 | (*p & 0x3F);
	}
	*at = p;
	if (i == more)
		return c;
	*is_wrong = true;
	return REPLACEMENT;
}

/* False: there is no more room */
static bool put_wide(WCHAR *to, size_t room, size_t *n, u32 c)
{
	/* Of a pair the first half is written even when the second has no room. */
	if (c > 0xFFFF && !put_wide(to, room, n, 0xD800 + ((c - 0x10000) >> 10)))
		return false;
	if (to && *n >= room)
		return false;
	if (to)
		to[*n] = c > 0xFFFF ? 0xDC00 + ((c - 0x10000) & 0x3FF) : c;
	*n += 1;
	return true;
}

static size_t to_wide(const struct codepage *cp, WCHAR *to, size_t room, const u8 *from, size_t bytes, NTSTATUS *st)
{
	const u8 *end = from + bytes;
	bool is_wrong = false;
	size_t n = 0;
	u32 c;

	*st = STATUS_SUCCESS;
	while (from < end) {
		if (cp->is_utf8) {
			c = next_utf8(&from, end, &is_wrong);
		} else if (cp->lead && cp->lead[*from]) {
			c = from + 1 < end ? cp->lead[cp->lead[*from] + from[1]] : 0;
			from += 2;
		} else {
			c = cp->to_wide ? cp->to_wide[*from] : *from;
			from++;
		}
		if (!put_wide(to, room, &n, c)) {
			*st = STATUS_BUFFER_TOO_SMALL;
			return n;
		}
	}
	if (is_wrong)
		*st = STATUS_SOME_NOT_MAPPED;
	return n;
}

static size_t one_to_bytes(const struct codepage *cp, u32 c, u8 *out)
{
	if (cp->is_utf8) {
		if (c < 0x80) {
			out[0] = c;
			return 1;
		}
		if (c < 0x800) {
			out[0] = 0xC0 | c >> 6;
			out[1] = 0x80 | (c & 0x3F);
			return 2;
		}
		if (c < 0x10000) {
			out[0] = 0xE0 | c >> 12;
			out[1] = 0x80 | (c >> 6 & 0x3F);
			out[2] = 0x80 | (c & 0x3F);
			return 3;
		}
		out[0] = 0xF0 | c >> 18;
		out[1] = 0x80 | (c >> 12 & 0x3F);
		out[2] = 0x80 | (c >> 6 & 0x3F);
		out[3] = 0x80 | (c & 0x3F);
		return 4;
	}
	if (cp->to_bytes) {
		const u16 both = cp->to_bytes[c];

		out[0] = both >> 8 ?: both;
		out[1] = both;
		return both >> 8 ? 2 : 1;
	}
	out[0] = cp->to_byte ? cp->to_byte[c] : c < 0x80 ? c : UNKNOWN;
	return 1;
}

static size_t to_bytes(const struct codepage *cp, u8 *to, size_t room, const WCHAR *from, size_t chars, bool in_capitals, NTSTATUS *st)
{
	bool is_wrong = false;
	size_t n = 0, i, len;
	u8 one[4];
	u32 c;

	*st = STATUS_SUCCESS;
	for (i = 0; i < chars; i++) {
		c = in_capitals ? gb_upcase_wchar(from[i]) : from[i];
		if (cp->is_utf8 && c >= 0xD800 && c < 0xE000) {
			if (c < 0xDC00 && i + 1 < chars && from[i + 1] >= 0xDC00 && from[i + 1] < 0xE000) {
				c = 0x10000 + ((c - 0xD800) << 10) + from[++i] - 0xDC00;
			} else {
				c = REPLACEMENT;
				is_wrong = true;
			}
		}
		len = one_to_bytes(cp, c, one);
		if (to && n + len > room) {
			*st = STATUS_BUFFER_TOO_SMALL;
			return n;
		}
		if (to)
			memcpy(to + n, one, len);
		n += len;
	}
	if (is_wrong)
		*st = STATUS_SOME_NOT_MAPPED;
	return n;
}

#endif
