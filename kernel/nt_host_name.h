/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * International host names (RtlIdnToUnicode, RtlIdnToNameprepUnicode) as Windows 11 reads them: tests/test_host_names.c.
 * The decoding is that of RFC 3492.
 *
 * Not done: preparing names with characters beyond ASCII, which takes a table of the whole of Unicode.
 */
#ifndef _GLASSBONE_NT_HOST_NAME_H
#define _GLASSBONE_NT_HOST_NAME_H

#define GB_NAME_GOOD         0
#define GB_NAME_WRONG_CALL   ((int)0xC000000D) /* STATUS_INVALID_PARAMETER */
#define GB_NAME_NO_ROOM      ((int)0xC0000023) /* STATUS_BUFFER_TOO_SMALL */
#define GB_NAME_BAD          ((int)0xC0000716) /* STATUS_INVALID_IDN_NORMALIZATION */

#define GB_NAME_UNASSIGNED   1U /* characters that Unicode does not have yet are welcome */
#define GB_NAME_ONLY_LETTERS 2U /* letters, digits and hyphens */
#define GB_NAME_FLAGS        7U
#define GB_NAME_FLAGS_DECODE 15U

#define GB_NAME_MOST         255 /* characters */
#define GB_NAME_LABEL_MOST   63
#define GB_NAME_PREFIX       4   /* xn-- */

static inline bool gb_name_is_letter_or_digit(u16 c)
{
	return (c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z' && c < 0x80);
}

/* Is it made of labels of 1 to 63 plain characters? There may be a point at the end. */
static inline bool gb_name_is_good(const u16 *text, int length, u32 flags)
{
	int i, label = 0;

	if (!length || length > GB_NAME_MOST)
		return false;
	for (i = 0; i < length; i++) {
		const u16 c = text[i];

		if (c == '.') {
			if (!label || ((flags & GB_NAME_ONLY_LETTERS) && text[i - 1] == '-'))
				return false;
			label = 0;
			continue;
		}
		if (c < 0x20 || c >= 0x7f || ++label > GB_NAME_LABEL_MOST)
			return false;
		if ((flags & GB_NAME_ONLY_LETTERS) && !gb_name_is_letter_or_digit(c) && (c != '-' || label == 1 || i == length - 1))
			return false;
	}
	return true;
}

static inline u32 gb_punycode_adapt(u32 delta, u32 count, bool first)
{
	u32 k = 0;

	delta = first ? delta / 700 : delta / 2;
	delta += delta / count;
	while (delta > 455) {
		delta /= 35;
		k += 36;
	}
	return k + 36 * delta / (delta + 38);
}

/* The label behind xn--. Returns how many characters it has, 0 when it is wrong. */
static inline int gb_punycode_decode(const u16 *in, int length, u32 *out)
{
	u32 n = 0x80, i = 0, bias = 72;
	int at, last = -1, count = 0;

	for (at = 0; at < length; at++)
		if (in[at] == '-')
			last = at;
	for (at = 0; at < last; at++)
		out[count++] = in[at] >= 'A' && in[at] <= 'Z' ? in[at] | 0x20U : in[at];
	if (last + 1 == length)
		return 0;
	for (at = last + 1; at < length;) {
		const u32 before = i;
		u32 weight = 1, k, digit, limit;
		int j;

		for (k = 36;; k += 36) {
			if (at == length || !gb_name_is_letter_or_digit(in[at]))
				return 0;
			digit = in[at] <= '9' ? in[at] - '0' + 26U : (in[at] | 0x20U) - 'a';
			at++;
			if (digit > (0x7fffffffU - i) / weight)
				return 0;
			i += digit * weight;
			limit = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
			if (digit < limit)
				break;
			if (weight > 0x7fffffffU / (36 - limit))
				return 0;
			weight *= 36 - limit;
		}
		bias = gb_punycode_adapt(i - before, count + 1, !before);
		n += i / (count + 1);
		i %= count + 1;
		if (n < 0xa0 || n > 0x10ffff || (n >= 0xd800 && n < 0xe000) || count == GB_NAME_LABEL_MOST)
			return 0;
		for (j = count; j > (int)i; j--)
			out[j] = out[j - 1];
		out[i++] = n;
		count++;
	}
	return count;
}

static inline bool gb_name_has_prefix(const u16 *label, int length)
{
	return length >= GB_NAME_PREFIX && (label[0] | 0x20) == 'x' && (label[1] | 0x20) == 'n' && label[2] == '-' && label[3] == '-';
}

/* Puts characters behind each other; without room it only counts them. */
struct gb_name_out {
	u16 *text;
	int room, used;
};

static inline void gb_name_put(struct gb_name_out *out, u32 c)
{
	if (out->room > out->used)
		out->text[out->used] = (u16)c;
	out->used++;
}

/* The length without the final 0. If the caller counts that, or asks to look for it with -1, it is part of the result. */
static inline int gb_name_length(const u16 *text, int length, bool *with_end)
{
	int i = 0;

	*with_end = length == -1 || (length > 0 && !text[length - 1]);
	if (length != -1)
		return length - *with_end;
	while (i <= GB_NAME_MOST && text[i])
		i++;
	return i;
}

static inline int gb_name_to_unicode(u32 flags, const u16 *text, int length, u16 *out, int *out_length)
{
	struct gb_name_out to = { .text = out, .room = *out_length };
	u32 label[GB_NAME_LABEL_MOST + 1];
	int end, begin, at, i, count;
	bool with_end;

	if ((flags & ~GB_NAME_FLAGS_DECODE) || length < -1 || to.room < 0)
		return GB_NAME_WRONG_CALL;
	end = gb_name_length(text, length, &with_end);
	if (!gb_name_is_good(text, end, flags))
		return GB_NAME_BAD;
	for (begin = 0; begin < end; begin = at + 1) {
		for (at = begin; at < end && text[at] != '.'; at++)
			;
		if (gb_name_has_prefix(text + begin, at - begin)) {
			count = gb_punycode_decode(text + begin + GB_NAME_PREFIX, at - begin - GB_NAME_PREFIX, label);
			if (!count)
				return GB_NAME_BAD;
			for (i = 0; i < count; i++) {
				if (label[i] >= 0x10000)
					gb_name_put(&to, 0xd7c0 + (label[i] >> 10));
				gb_name_put(&to, label[i] >= 0x10000 ? 0xdc00 | (label[i] & 0x3ff) : label[i]);
			}
		} else {
			for (i = begin; i < at; i++)
				gb_name_put(&to, text[i]);
		}
		if (at < end)
			gb_name_put(&to, '.');
	}
	if (with_end)
		gb_name_put(&to, 0);
	if (to.room && to.used > to.room)
		return GB_NAME_NO_ROOM;
	*out_length = to.used;
	return GB_NAME_GOOD;
}

static inline int gb_name_prepare(u32 flags, const u16 *text, int length, u16 *out, int *out_length)
{
	const int room = *out_length;
	int end, needed, i;
	bool with_end;

	if ((flags & ~GB_NAME_FLAGS) || length < -1 || room < 0)
		return GB_NAME_WRONG_CALL;
	end = gb_name_length(text, length, &with_end);
	needed = end + with_end;
	*out_length = 0;
	if (!gb_name_is_good(text, end, flags))
		return GB_NAME_BAD;
	if (room && needed > room)
		return GB_NAME_NO_ROOM;
	for (i = 0; room && i < needed; i++)
		out[i] = i < end ? text[i] : 0;
	*out_length = needed;
	return GB_NAME_GOOD;
}

#endif
