/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Text for drivers: _vsnprintf, _vsnwprintf and their family, as the C library in ntoskrnl.exe writes it, which is an old
 * one with its own habits. The rules come from comparing with ntdll.dll: tests/test_format.c.
 *
 * Not done: floating point numbers and %n, which nobody uses in the kernel.
 */
#ifndef _GLASSBONE_NT_FORMAT_H
#define _GLASSBONE_NT_FORMAT_H

#define GB_FORMAT_TRUNCATE   ((size_t)-1) /* _TRUNCATE: whatever fits */
#define GB_FORMAT_UNLIMITED  ((size_t)0x7fffffff) /* sprintf: the caller promises that there is enough room */
#define GB_FORMAT_DIGITS     24           /* of the longest number: 64 bits in base 8 */
#define GB_FORMAT_POINTER    16           /* digits of a pointer */

/* Where the text goes. What does not fit is only counted. */
struct gb_format_out {
	void *text;
	bool wide;
	bool failed; /* a character that cannot be converted ends it all */
	size_t room, used;
};

/* What is between % and the letter */
struct gb_format_spec {
	bool left, plus, space, prefix, zero;
	bool is_short, is_long, is_64, is_wide;
	int width, precision; /* -1: none */
};

struct gb_format_counted { /* ANSI_STRING, UNICODE_STRING */
	u16 length, room;
	const void *text;
};

static inline void gb_format_put(struct gb_format_out *o, u16 c)
{
	if (o->used < o->room) {
		if (o->wide)
			((u16 *)o->text)[o->used] = c;
		else
			((char *)o->text)[o->used] = (char)c;
	}
	o->used++;
}

static inline void gb_format_fill(struct gb_format_out *o, u16 c, int count)
{
	while (count-- > 0)
		gb_format_put(o, c);
}

static inline u16 gb_format_at(const void *text, bool wide, size_t i)
{
	return wide ? ((const u16 *)text)[i] : ((const u8 *)text)[i];
}

static inline bool gb_format_is_digit(u16 c)
{
	return c >= '0' && c <= '9';
}

/* A width or a precision: digits, or * for the next argument */
static inline int gb_format_count(const void *format, bool wide, size_t *at, __builtin_ms_va_list *ap)
{
	int n = 0;

	if (gb_format_at(format, wide, *at) == '*') {
		(*at)++;
		return __builtin_va_arg(*ap, int);
	}
	for (; gb_format_is_digit(gb_format_at(format, wide, *at)); (*at)++)
		n = (int)((u32)n * 10 + gb_format_at(format, wide, *at) - '0');
	return n;
}

/* I64, I32, or I in front of the letter of a number. Anything else is no size at all. */
static inline bool gb_format_size_i(struct gb_format_spec *s, const void *format, bool wide, size_t *at)
{
	const u16 a = gb_format_at(format, wide, *at + 1), b = a ? gb_format_at(format, wide, *at + 2) : 0;

	if ((a == '6' && b == '4') || (a == '3' && b == '2')) {
		s->is_64 = a == '6';
		*at += 3;
		return true;
	}
	if (a != 'd' && a != 'i' && a != 'o' && a != 'u' && a != 'x' && a != 'X')
		return false;
	s->is_64 = true;
	*at += 1;
	return true;
}

static inline void gb_format_sizes(struct gb_format_spec *s, const void *format, bool wide, size_t *at)
{
	for (;; (*at)++) {
		switch (gb_format_at(format, wide, *at)) {
		case 'h':
			s->is_short = true;
			break;
		case 'l':
			s->is_64 = s->is_long;
			s->is_long = true;
			break;
		case 'w':
			s->is_wide = true;
			break;
		case 'L':
			break;
		case 'j':
		case 't':
		case 'z':
			s->is_64 = true;
			break;
		case 'I':
			gb_format_size_i(s, format, wide, at);
			return;
		default:
			return;
		}
	}
}

static inline void gb_format_read(struct gb_format_spec *s, const void *format, bool wide, size_t *at, __builtin_ms_va_list *ap)
{
	bool more = true;

	*s = (struct gb_format_spec){ .precision = -1 };
	while (more) {
		switch (gb_format_at(format, wide, *at)) {
		case '-': s->left = true; break;
		case '+': s->plus = true; break;
		case ' ': s->space = true; break;
		case '#': s->prefix = true; break;
		case '0': s->zero = true; break;
		default: more = false; break;
		}
		*at += more;
	}
	s->width = gb_format_count(format, wide, at, ap);
	if (s->width < 0) {
		s->left = true;
		s->width = -s->width;
	}
	if (gb_format_at(format, wide, *at) == '.') {
		(*at)++;
		s->precision = gb_format_count(format, wide, at, ap);
		if (s->precision < 0)
			s->precision = -1;
	}
	gb_format_sizes(s, format, wide, at);
}

static inline void gb_format_number(struct gb_format_out *o, const struct gb_format_spec *s, u64 value, unsigned int base, bool upper,
				    char sign)
{
	const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	const bool hex_prefix = s->prefix && base == 16 && value;
	const int least = s->precision < 0 ? 1 : s->precision;
	char text[GB_FORMAT_DIGITS];
	int n = 0, zeros, all;

	for (; value; value /= base)
		text[n++] = digits[value % base];
	zeros = least > n ? least - n : 0;
	if (s->prefix && base == 8 && !zeros)
		zeros = 1;
	all = n + zeros + (sign ? 1 : 0) + (hex_prefix ? 2 : 0);
	if (s->zero && !s->left && s->precision < 0 && s->width > all) {
		zeros += s->width - all;
		all = s->width;
	}
	if (!s->left)
		gb_format_fill(o, ' ', s->width - all);
	if (sign)
		gb_format_put(o, sign);
	if (hex_prefix) {
		gb_format_put(o, '0');
		gb_format_put(o, upper ? 'X' : 'x');
	}
	gb_format_fill(o, '0', zeros);
	while (n)
		gb_format_put(o, text[--n]);
	if (s->left)
		gb_format_fill(o, ' ', s->width - all);
}

static inline void gb_format_signed(struct gb_format_out *o, const struct gb_format_spec *s, __builtin_ms_va_list *ap)
{
	s64 value = s->is_64 ? __builtin_va_arg(*ap, s64) : __builtin_va_arg(*ap, int);

	if (s->is_short && !s->is_64)
		value = (int16_t)value;
	gb_format_number(o, s, value < 0 ? -(u64)value : (u64)value, 10, false, value < 0 ? '-' : s->plus ? '+' : s->space ? ' ' : 0);
}

static inline void gb_format_unsigned(struct gb_format_out *o, const struct gb_format_spec *s, unsigned int base, bool upper,
				      __builtin_ms_va_list *ap)
{
	u64 value = s->is_64 ? __builtin_va_arg(*ap, u64) : __builtin_va_arg(*ap, u32);

	if (s->is_short && !s->is_64)
		value = (u16)value;
	gb_format_number(o, s, value, base, upper, 0);
}

static inline void gb_format_pointer(struct gb_format_out *o, struct gb_format_spec *s, __builtin_ms_va_list *ap)
{
	s->precision = GB_FORMAT_POINTER;
	gb_format_number(o, s, __builtin_va_arg(*ap, u64), 16, true, 0);
}

/* @count characters of a text of either width. What the narrow side does not have becomes a question mark. */
static inline void gb_format_text(struct gb_format_out *o, const struct gb_format_spec *s, const void *text, bool wide, int count)
{
	int i;
	u16 c;

	if (!s->left)
		gb_format_fill(o, s->zero ? '0' : ' ', s->width - count);
	for (i = 0; i < count; i++) {
		c = gb_format_at(text, wide, i);
		if (wide && !o->wide && c > 0xff)
			c = '?';
		gb_format_put(o, c);
	}
	if (s->left)
		gb_format_fill(o, ' ', s->width - count);
}

/* Is the argument of %s or %c wide? Without a size, the small letter means the width of the format and the big one the other. */
static inline bool gb_format_is_wide(const struct gb_format_out *o, const struct gb_format_spec *s, bool other)
{
	return s->is_short ? false : s->is_long || s->is_wide ? true : o->wide != other;
}

static inline void gb_format_string(struct gb_format_out *o, const struct gb_format_spec *s, bool other, __builtin_ms_va_list *ap)
{
	const void *text = __builtin_va_arg(*ap, const void *);
	bool wide = gb_format_is_wide(o, s, other);
	int n = 0;

	if (!text) {
		text = "(null)";
		wide = false;
	}
	while ((s->precision < 0 || n < s->precision) && gb_format_at(text, wide, n))
		n++;
	gb_format_text(o, s, text, wide, n);
}

static inline void gb_format_character(struct gb_format_out *o, const struct gb_format_spec *s, bool other, __builtin_ms_va_list *ap)
{
	const u16 c = (u16)__builtin_va_arg(*ap, int);
	const bool wide = gb_format_is_wide(o, s, other);
	const char narrow = (char)c;

	gb_format_text(o, s, wide ? (const void *)&c : &narrow, wide, 1);
}

/* %Z: a text with its length. A precision means nothing here, and only %wZ is a wide one. */
static inline void gb_format_counted(struct gb_format_out *o, const struct gb_format_spec *s, __builtin_ms_va_list *ap)
{
	const struct gb_format_counted *counted = __builtin_va_arg(*ap, const struct gb_format_counted *);
	int n, i;

	if (!counted || !counted->text) {
		gb_format_text(o, s, "(null)", false, 6);
		return;
	}
	n = s->is_wide ? counted->length / 2 : counted->length;
	for (i = 0; o->wide && !s->is_wide && i < n; i++)
		if (!((const char *)counted->text)[i]) { /* no character to convert */
			n = i;
			o->failed = true;
		}
	gb_format_text(o, s, counted->text, s->is_wide, n);
}

static inline void gb_format(struct gb_format_out *o, const void *format, __builtin_ms_va_list *ap)
{
	struct gb_format_spec s;
	size_t at = 0;
	u16 c;

	while (!o->failed && (c = gb_format_at(format, o->wide, at++))) {
		if (c != '%') {
			gb_format_put(o, c);
			continue;
		}
		gb_format_read(&s, format, o->wide, &at, ap);
		c = gb_format_at(format, o->wide, at);
		if (!c)
			break;
		at++;
		switch (c) {
		case 'd':
		case 'i': gb_format_signed(o, &s, ap); break;
		case 'u': gb_format_unsigned(o, &s, 10, false, ap); break;
		case 'o': gb_format_unsigned(o, &s, 8, false, ap); break;
		case 'x': gb_format_unsigned(o, &s, 16, false, ap); break;
		case 'X': gb_format_unsigned(o, &s, 16, true, ap); break;
		case 'p': gb_format_pointer(o, &s, ap); break;
		case 's':
		case 'S': gb_format_string(o, &s, c == 'S', ap); break;
		case 'c':
		case 'C': gb_format_character(o, &s, c == 'C', ap); break;
		case 'Z': gb_format_counted(o, &s, ap); break;
		default: gb_format_put(o, c); break; /* no such letter: it stands for itself */
		}
	}
}

/* The text ends with a 0 only if there is room for it. -1: it did not fit. Without a buffer the length is the answer. */
static inline int gb_format_into(void *text, bool wide, size_t room, const void *format, __builtin_ms_va_list *ap)
{
	struct gb_format_out o = { .text = text, .wide = wide, .room = room };

	if (!format || (!text && room))
		return -1;
	gb_format(&o, format, ap);
	if (!text)
		return o.failed ? -1 : (int)o.used;
	if (o.used < room) {
		const size_t end = o.used;

		gb_format_put(&o, 0);
		return o.failed ? -1 : (int)end;
	}
	return o.used > room || o.failed ? -1 : (int)o.used;
}

/*
 * With the size of the buffer, and always with a 0 at the end. @count: how many characters at most. A text that is longer than
 * the buffer although the caller did not ask to cut it is an error, and the buffer looks empty then.
 */
static inline int gb_format_checked(void *text, bool wide, size_t size, size_t count, const void *format, __builtin_ms_va_list *ap)
{
	struct gb_format_out end = { .text = text, .wide = wide, .room = size };
	const size_t most = count < size ? count : size ? size - 1 : 0;
	int n;

	if (!text || !size)
		return -1;
	n = gb_format_into(text, wide, most, format, ap);
	end.used = most;
	gb_format_put(&end, 0);
	if (n < 0 && count >= size && count != GB_FORMAT_TRUNCATE) {
		end.used = 0;
		gb_format_put(&end, 0);
	}
	return n;
}

static inline int gb_vsnprintf(char *text, size_t room, const char *format, __builtin_ms_va_list ap)
{
	__builtin_ms_va_list copy;
	int n;

	__builtin_ms_va_copy(copy, ap);
	n = gb_format_into(text, false, room, format, &copy);
	__builtin_ms_va_end(copy);
	return n;
}

static inline int gb_vsnwprintf(u16 *text, size_t room, const u16 *format, __builtin_ms_va_list ap)
{
	__builtin_ms_va_list copy;
	int n;

	__builtin_ms_va_copy(copy, ap);
	n = gb_format_into(text, true, room, format, &copy);
	__builtin_ms_va_end(copy);
	return n;
}

static inline int gb_vsnprintf_s(char *text, size_t size, size_t count, const char *format, __builtin_ms_va_list ap)
{
	__builtin_ms_va_list copy;
	int n;

	__builtin_ms_va_copy(copy, ap);
	n = gb_format_checked(text, false, size, count, format, &copy);
	__builtin_ms_va_end(copy);
	return n;
}

static inline int gb_vsnwprintf_s(u16 *text, size_t size, size_t count, const u16 *format, __builtin_ms_va_list ap)
{
	__builtin_ms_va_list copy;
	int n;

	__builtin_ms_va_copy(copy, ap);
	n = gb_format_checked(text, true, size, count, format, &copy);
	__builtin_ms_va_end(copy);
	return n;
}

static inline int gb_vsprintf_s(char *text, size_t size, const char *format, __builtin_ms_va_list ap)
{
	return gb_vsnprintf_s(text, size, size, format, ap);
}

static inline int gb_vswprintf_s(u16 *text, size_t size, const u16 *format, __builtin_ms_va_list ap)
{
	return gb_vsnwprintf_s(text, size, size, format, ap);
}

#endif
