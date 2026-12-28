/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Network addresses as text (ip2string.h), with everything that Windows 11 accepts and refuses. The rules, also the odd
 * ones, come from comparing with ntdll.dll: tests/test_address_text.c. A port is in network byte order.
 */
#ifndef _GLASSBONE_NT_ADDRESS_TEXT_H
#define _GLASSBONE_NT_ADDRESS_TEXT_H

#define GB_TEXT_GOOD        0
#define GB_TEXT_BAD         ((int)0xC000000D) /* STATUS_INVALID_PARAMETER */
#define GB_V4_PARTS         4
#define GB_V6_GROUPS        8
#define GB_V6_BYTES         16
#define GB_V6_GROUP_DIGITS  4
#define GB_V6_V4_DIGITS     3
#define GB_BYTE_MAX         255U
#define GB_PORT_MAX         65535U

/* The value of a digit, @base or more if it is none */
static inline unsigned int gb_text_digit(u16 c, unsigned int base)
{
	unsigned int v = base;

	if (c >= '0' && c <= '9')
		v = c - '0';
	else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f' && c < 0x80)
		v = (c | 0x20) - 'a' + 10;
	return v < base ? v : base;
}

/* 0x is before a hexadecimal number and 0 before an octal one. A lone 0 is a digit. */
static inline unsigned int gb_text_base(const u16 **at)
{
	const u16 *s = *at;

	if (s[0] != '0')
		return 10;
	if (s[1] == 'x' || s[1] == 'X') {
		*at += 2;
		return 16;
	}
	if (gb_text_digit(s[1], 10) == 10)
		return 10;
	*at += 1;
	return 8;
}

/* Reads digits up to the first that does not fit into @most. Returns false if there is not even one. */
static inline bool gb_text_number(const u16 **at, unsigned int base, u32 most, u32 *value, bool *too_big)
{
	const u16 *begin = *at;
	unsigned int digit;
	u64 v = 0;

	*too_big = false;
	while ((digit = gb_text_digit(**at, base)) < base) {
		if (v * base + digit > most) {
			*too_big = true;
			break;
		}
		v = v * base + digit;
		(*at)++;
	}
	*value = (u32)v;
	return *at != begin;
}

/* a.b.c.d, and without @strict also a, a.b, a.b.c, and octal and hexadecimal numbers. @end is set in any case. */
static inline int gb_text_to_v4(const u16 *text, bool strict, const u16 **end, u8 *address)
{
	u32 parts[GB_V4_PARTS], value;
	unsigned int base, count = 0, i;
	bool any, too_big;

	*end = text;
	for (;;) {
		base = gb_text_base(end);
		if (strict && base != 10)
			return GB_TEXT_BAD;
		any = gb_text_number(end, base, 0xffffffffU, &value, &too_big);
		if (too_big)
			return GB_TEXT_BAD;
		if (**end == '.') {
			if (count == GB_V4_PARTS - 1)
				return GB_TEXT_BAD;
			(*end)++;
		} else {
			break;
		}
		if (!any)
			return GB_TEXT_BAD;
		parts[count++] = value;
	}
	if (!any || (strict && count != GB_V4_PARTS - 1))
		return GB_TEXT_BAD;
	/* The last number fills what is left. */
	if (value > 0xffffffffU >> (8 * count))
		return GB_TEXT_BAD;
	for (i = 0; i < count; i++) {
		if (parts[i] > GB_BYTE_MAX)
			return GB_TEXT_BAD;
		value |= parts[i] << (8 * (GB_V4_PARTS - 1 - i));
	}
	for (i = 0; i < GB_V4_PARTS; i++)
		address[i] = (u8)(value >> (8 * (GB_V4_PARTS - 1 - i)));
	return GB_TEXT_GOOD;
}

static inline u16 gb_text_port(u32 value)
{
	return (u16)(value << 8 | value >> 8);
}

/* An address, and maybe :port */
static inline int gb_text_to_v4_port(const u16 *text, bool strict, u8 *address, u16 *port)
{
	unsigned int base;
	const u16 *at;
	u32 value = 0;
	bool too_big;

	if (gb_text_to_v4(text, strict, &at, address))
		return GB_TEXT_BAD;
	if (*at == ':') {
		at++;
		if (at[0] == '0' && !at[1]) /* 00 is a port, 0 is none */
			return GB_TEXT_BAD;
		base = gb_text_base(&at);
		if (!gb_text_number(&at, base, GB_PORT_MAX, &value, &too_big))
			return GB_TEXT_BAD;
	}
	if (*at)
		return GB_TEXT_BAD;
	*port = gb_text_port(value);
	return GB_TEXT_GOOD;
}

static inline void gb_text_put_group(u8 *address, unsigned int at, u32 value)
{
	address[at] = (u8)(value >> 8);
	address[at + 1] = (u8)value;
}

/*
 * What is read goes into @address at once, also when the end turns out to be wrong; the last number does not. @end stays as
 * it was when a number in the middle is too long or too big.
 */
static inline int gb_text_to_v6(const u16 *text, const u16 **end, u8 *address)
{
	const u16 *at = text, *begin;
	unsigned int used = 0;   /* bytes of @address */
	unsigned int gap = 0;    /* where the zeros for :: belong */
	unsigned int groups = 0; /* read so far, and one for :: */
	unsigned int parts = 0;  /* of an IPv4 address at the end */
	unsigned int i, moved, base = 16;
	bool has_gap = false, too_big, bad;
	u32 value = 0;

	if (at[0] == ':') { /* as if there was a 0 */
		if (at[1] != ':') {
			*end = at;
			return GB_TEXT_BAD;
		}
		gb_text_put_group(address, 0, 0);
		used = 2;
		gap = 2;
		groups = 1;
		has_gap = true;
		at += 2;
	}
	for (;;) {
		begin = at;
		if (!parts) {
			/* Followed by a point the number belongs to an IPv4 address, if there is still room for one. */
			while (gb_text_digit(*at, 10) < 10)
				at++;
			base = at != begin && *at == '.' && groups <= GB_V6_GROUPS - 2 ? 10 : 16;
			at = begin;
		}
		value = 0;
		while ((i = gb_text_digit(*at, base)) < base) {
			value = value * base + i;
			at++;
		}
		if (at == begin) { /* no number: that is right after :: only */
			*end = at;
			if (parts || !has_gap || gap != used)
				return GB_TEXT_BAD;
			goto good;
		}
		if (base == 10) {
			bad = at - begin > GB_V6_V4_DIGITS || value > GB_BYTE_MAX;
			if (*at != '.' || parts == GB_V4_PARTS - 1) {
				*end = at;
				if (bad || parts != GB_V4_PARTS - 1 || (!has_gap && groups != GB_V6_GROUPS - 2))
					return GB_TEXT_BAD;
				address[used++] = (u8)value;
				goto good;
			}
			if (bad)
				return GB_TEXT_BAD;
			address[used++] = (u8)value;
			parts++;
			at++;
			continue;
		}
		bad = at - begin > GB_V6_GROUP_DIGITS;
		if (*at != ':' || groups == GB_V6_GROUPS - 1)
			break;
		if (bad)
			return GB_TEXT_BAD;
		if (at[1] == ':' && has_gap) /* only one :: is possible */
			break;
		gb_text_put_group(address, used, value);
		used += 2;
		groups++;
		at++;
		if (*at == ':') {
			at++;
			gap = used;
			groups++;
			has_gap = true;
			if (groups == GB_V6_GROUPS) {
				*end = at;
				goto good;
			}
		}
	}
	*end = at;
	if (bad || (!has_gap && groups != GB_V6_GROUPS - 1))
		return GB_TEXT_BAD;
	if (at == begin + 1 && *begin == '0' && (*at | 0x20) == 'x') { /* 0x1 counts as 1, though the end is at the x */
		at++;
		gb_text_number(&at, 16, 0xffffffffU, &value, &too_big);
	}
	gb_text_put_group(address, used, value);
	used += 2;
good:
	if (used < GB_V6_BYTES) {
		moved = used - gap;
		for (i = 1; i <= moved; i++)
			address[GB_V6_BYTES - i] = address[used - i];
		for (i = gap; i < GB_V6_BYTES - moved; i++)
			address[i] = 0;
	}
	return GB_TEXT_GOOD;
}

/* An address, maybe with %scope; with [] around it maybe with :port, too */
static inline int gb_text_to_v6_port(const u16 *text, u8 *address, u32 *scope, u16 *port)
{
	const bool in_brackets = *text == '[';
	u32 found_scope = 0, found_port = 0;
	const u16 *at = text;
	unsigned int base;
	bool too_big;

	if (gb_text_to_v6(text + in_brackets, &at, address))
		return GB_TEXT_BAD;
	if (*at == '%') {
		at++;
		if (!gb_text_number(&at, 10, 0xffffffffU, &found_scope, &too_big))
			return GB_TEXT_BAD;
	}
	if (in_brackets) {
		if (*at++ != ']')
			return GB_TEXT_BAD;
		if (*at == ':') {
			at++;
			base = gb_text_base(&at);
			(void)gb_text_number(&at, base, GB_PORT_MAX, &found_port, &too_big);
		}
	}
	if (*at)
		return GB_TEXT_BAD;
	*scope = found_scope;
	*port = gb_text_port(found_port);
	return GB_TEXT_GOOD;
}

#endif
