// SPDX-License-Identifier: GPL-2.0-only
/*
 * How the kernel writes text for drivers: _vsnprintf, _vsnwprintf and those of their family that check the size
 * (kernel/nt_format.h). On Windows the same source asks ntdll.dll, which has the same functions as ntoskrnl.exe, and prints
 * test_format.expected.
 *
 * Windows: cl /O2 test_format.c, then test_format.exe > test_format.expected
 * Linux:   cc -O2 -Wall -Wextra -o test_format test_format.c && ./test_format test_format.expected
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ROOM     100
#define TRUNCATE ((size_t)-1)

#ifdef _WIN32
#include <windows.h>
#define ABI
typedef wchar_t wide_char;
typedef va_list list_of_arguments;
#define begin(ap, last) va_start(ap, last)
#define finish(ap)      va_end(ap)
typedef int(__cdecl *format_t)(char *, size_t, const char *, va_list);
typedef int(__cdecl *format_w_t)(wchar_t *, size_t, const wchar_t *, va_list);
typedef int(__cdecl *format_s_t)(char *, size_t, size_t, const char *, va_list);
typedef int(__cdecl *format_ws_t)(wchar_t *, size_t, size_t, const wchar_t *, va_list);

static void *function(const char *name)
{
	return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}
#define gb_vsnprintf    ((format_t)function("_vsnprintf"))
#define gb_vsnwprintf   ((format_w_t)function("_vsnwprintf"))
#define gb_vsnprintf_s  ((format_s_t)function("_vsnprintf_s"))
#define gb_vsnwprintf_s ((format_ws_t)function("_vsnwprintf_s"))
#define gb_vsprintf_s   ((format_t)function("vsprintf_s"))
#define gb_vswprintf_s  ((format_w_t)function("vswprintf_s"))
#else
#include <stdbool.h>
#define ABI __attribute__((ms_abi))
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef uint16_t wide_char;
typedef __builtin_ms_va_list list_of_arguments;
#define begin(ap, last) __builtin_ms_va_start(ap, last)
#define finish(ap)      __builtin_ms_va_end(ap)
#include "../kernel/nt_format.h"
#endif

struct counted { /* ANSI_STRING or UNICODE_STRING */
	uint16_t length, room;
	const void *text;
};

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[600], wanted[600];
	va_list ap;

	va_start(ap, format);
	vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (!g_expected) {
		printf("%s\n", line);
		return;
	}
	if (!fgets(wanted, sizeof(wanted), g_expected))
		snprintf(wanted, sizeof(wanted), "(no more lines)");
	wanted[strcspn(wanted, "\r\n")] = 0;
	if (!strcmp(line, wanted)) {
		g_same++;
		return;
	}
	g_different++;
	printf("FAIL got:     %s\n     Windows: %s\n", line, wanted);
}

/* The first characters of a buffer that was full of '~', up to the last one that is something else, and one more */
static const char *shown(const void *buffer, int wide, char *out)
{
	const wide_char *w = buffer;
	const char *n = buffer;
	char *at = out;
	int last = -1, i, c;

	for (i = 0; i < ROOM; i++)
		if ((wide ? w[i] : n[i]) != '~')
			last = i;
	for (i = 0; i <= last; i++) {
		c = wide ? w[i] : (uint8_t)n[i];
		at += sprintf(at, c >= ' ' && c < 0x7f ? "%c" : "<%x>", c);
	}
	*at = 0;
	return out;
}

static void fill(void *buffer, int wide)
{
	int i;

	for (i = 0; i < ROOM; i++)
		if (wide)
			((wide_char *)buffer)[i] = '~';
		else
			((char *)buffer)[i] = '~';
}

static const char *plain(const wide_char *text)
{
	static char out[ROOM];
	int i = 0;

	for (; text[i]; i++)
		out[i] = (char)text[i];
	out[i] = 0;
	return out;
}

static ABI void narrow(size_t room, const char *format, ...)
{
	char buffer[ROOM], text[500];
	list_of_arguments ap;
	int n;

	fill(buffer, 0);
	begin(ap, format);
	n = gb_vsnprintf(buffer, room, format, ap);
	finish(ap);
	say("\"%s\" in %d: %d \"%s\"", format, (int)room, n, shown(buffer, 0, text));
}

static ABI void wide(size_t room, const wide_char *format, ...)
{
	wide_char buffer[ROOM];
	list_of_arguments ap;
	char text[500];
	int n;

	fill(buffer, 1);
	begin(ap, format);
	n = gb_vsnwprintf(buffer, room, format, ap);
	finish(ap);
	say("wide \"%s\" in %d: %d \"%s\"", plain(format), (int)room, n, shown(buffer, 1, text));
}

static ABI void checked(size_t size, size_t count, const char *format, ...)
{
	char buffer[ROOM], text[500];
	list_of_arguments ap;
	int n;

	fill(buffer, 0);
	begin(ap, format);
	n = gb_vsnprintf_s(buffer, size, count, format, ap);
	finish(ap);
	say("\"%s\" in %d, at most %d: %d \"%s\"", format, (int)size, (int)count, n, shown(buffer, 0, text));
}

static ABI void checked_wide(size_t size, size_t count, const wide_char *format, ...)
{
	wide_char buffer[ROOM];
	list_of_arguments ap;
	char text[500];
	int n;

	fill(buffer, 1);
	begin(ap, format);
	n = gb_vsnwprintf_s(buffer, size, count, format, ap);
	finish(ap);
	say("wide \"%s\" in %d, at most %d: %d \"%s\"", plain(format), (int)size, (int)count, n, shown(buffer, 1, text));
}

/* vsprintf_s has no way to ask for as much as fits */
static ABI void whole(size_t size, const char *format, ...)
{
	char buffer[ROOM], text[500];
	list_of_arguments ap;
	int n;

	fill(buffer, 0);
	begin(ap, format);
	n = gb_vsprintf_s(buffer, size, format, ap);
	finish(ap);
	say("\"%s\" whole in %d: %d \"%s\"", format, (int)size, n, shown(buffer, 0, text));
}

static ABI void whole_wide(size_t size, const wide_char *format, ...)
{
	wide_char buffer[ROOM];
	list_of_arguments ap;
	char text[500];
	int n;

	fill(buffer, 1);
	begin(ap, format);
	n = gb_vswprintf_s(buffer, size, format, ap);
	finish(ap);
	say("wide \"%s\" whole in %d: %d \"%s\"", plain(format), (int)size, n, shown(buffer, 1, text));
}

/* Without a buffer there is only the length to learn */
static ABI void nowhere(const char *format, const wide_char *format_w, ...)
{
	list_of_arguments ap;
	int n, w;

	begin(ap, format_w);
	n = gb_vsnprintf(NULL, 0, format, ap);
	finish(ap);
	begin(ap, format_w);
	w = gb_vsnwprintf(NULL, 0, format_w, ap);
	finish(ap);
	say("\"%s\" without a buffer: %d, wide %d", format, n, w);
}

/* The same for both widths */
#define BOTH(format, ...)                       \
	do {                                    \
		narrow(ROOM, format, __VA_ARGS__); \
		wide(ROOM, WIDE(format), __VA_ARGS__); \
	} while (0)
#ifdef _WIN32
#define WIDE(text) L##text
#else
#define WIDE(text) u##text
#endif

static void numbers(void)
{
	BOTH("%d", -5);
	BOTH("%i", 12345);
	BOTH("%u", -5);
	BOTH("%5d|", -5);
	BOTH("%-5d|", -5);
	BOTH("%05d", -5);
	BOTH("%-05d|", 5);
	BOTH("%+d", 5);
	BOTH("%+d", -5);
	BOTH("% d", 5);
	BOTH("%+ d", 5);
	BOTH("%+5d", 5);
	BOTH("%+u", 5);
	BOTH("%.3d", 5);
	BOTH("%.3d", -5);
	BOTH("%.0d|", 0);
	BOTH("%.0d", 1);
	BOTH("%.d|", 0);
	BOTH("%6.3d", 5);
	BOTH("%06.3d", 5);
	BOTH("%-6.3d|", 5);
	BOTH("%x %X", 0xabcdef, 0xabcdef);
	BOTH("%#x %#X", 0xab, 0xab);
	BOTH("%#x", 0);
	BOTH("%08x", 0xab);
	BOTH("%#08x", 0xab);
	BOTH("%#8x", 0xab);
	BOTH("%#-8x|", 0xab);
	BOTH("%#.4x", 0xab);
	BOTH("%o %#o %#o", 8, 8, 0);
	BOTH("%d", 0x7fffffff);
	BOTH("%d", (int)0x80000000);
	BOTH("%hd %hu", 70000, 70000);
	BOTH("%hx", 0x12345);
	BOTH("%hhd", 300);
	BOTH("%hhx", 0x1234);
	BOTH("%ld %lu", -5, -5);
	BOTH("%lx", 0x89abcdef);
	BOTH("%lld", -1234567890123LL);
	BOTH("%llx", 0x123456789abcdefLL);
	BOTH("%I64d %I64u", -1234567890123LL, 18446744073709551615ULL);
	BOTH("%I64X", 0x123456789abcdefLL);
	BOTH("%016I64x", 0x123456789LL);
	BOTH("%I32d", -7);
	BOTH("%Id", -1234567890123LL);
	BOTH("%Ix", 0x123456789LL);
	BOTH("%zd|%d", 5LL, 6);
	BOTH("%jd|%d", 5LL, 6);
	BOTH("%td|%d", 5LL, 6);
	BOTH("%wd", 5);
	BOTH("%Ld", 5LL);
	BOTH("%*d|", 6, 3);
	BOTH("%-*d|", 6, 3);
	BOTH("%*d|", -6, 3);
	BOTH("%.*d", 4, 3);
	BOTH("%.*d", -4, 3);
	BOTH("%p", (void *)(uintptr_t)0x1234abcd);
	BOTH("%p", (void *)0);
	BOTH("%#p", (void *)(uintptr_t)0x12);
	BOTH("%20p|", (void *)(uintptr_t)0x12);
	BOTH("%-20p|", (void *)(uintptr_t)0x12);
	BOTH("%P", (void *)(uintptr_t)0x12);
	BOTH("%.4p", (void *)(uintptr_t)0x12);
	BOTH("%.60d", 1);
	BOTH("%60d", 1);
}

static void texts(void)
{
	static const wide_char two[] = WIDE("wide");
	static const struct counted ansi = { 3, 5, "ansi" }, uni = { 6, 10, WIDE("uni") }, nothing = { 0, 0, NULL };

	narrow(ROOM, "%s", "text");
	wide(ROOM, WIDE("%s"), two);
	narrow(ROOM, "%S", two);
	wide(ROOM, WIDE("%S"), "text");
	narrow(ROOM, "%ls", two);
	wide(ROOM, WIDE("%ls"), two);
	narrow(ROOM, "%ws", two);
	wide(ROOM, WIDE("%ws"), two);
	narrow(ROOM, "%hs", "text");
	wide(ROOM, WIDE("%hs"), "text");
	narrow(ROOM, "%hS", "text");
	wide(ROOM, WIDE("%hS"), "text");
	narrow(ROOM, "%lS", two);
	wide(ROOM, WIDE("%lS"), two);
	narrow(ROOM, "%6s|%-6s|%.2s|%.0s|%6.1s|%-6.1s|", "text", "text", "text", "text", "text", "text");
	wide(ROOM, WIDE("%6s|%-6s|%.2s|%.0s|%6.1s|%-6.1s|"), two, two, two, two, two, two);
	narrow(ROOM, "%06s|", "text");
	wide(ROOM, WIDE("%06s|"), two);
	narrow(ROOM, "%.*s|%.*s", 2, "text", -1, "text");
	wide(ROOM, WIDE("%.*s|%.*s"), 2, two, -1, two);
	narrow(ROOM, "%.s|", "text");
	narrow(ROOM, "%s", (void *)0);
	wide(ROOM, WIDE("%s"), (void *)0);
	narrow(ROOM, "%S", (void *)0);
	wide(ROOM, WIDE("%S"), (void *)0);
	narrow(ROOM, "%.3s", (void *)0);
	narrow(ROOM, "%10s", (void *)0);
	narrow(ROOM, "%Z", &ansi);
	wide(ROOM, WIDE("%Z"), &uni);
	wide(ROOM, WIDE("%hZ"), &ansi);
	narrow(ROOM, "%wZ", &uni);
	wide(ROOM, WIDE("%wZ"), &uni);
	narrow(ROOM, "%lZ", &uni);
	narrow(ROOM, "%5Z|", &ansi);
	narrow(ROOM, "%-5wZ|", &uni);
	narrow(ROOM, "%.1wZ|", &uni);
	narrow(ROOM, "%Z", (void *)0);
	narrow(ROOM, "%wZ", (void *)0);
	wide(ROOM, WIDE("%wZ"), (void *)0);
	narrow(ROOM, "%wZ|", &nothing);
	narrow(ROOM, "%Z|", &nothing);
	BOTH("%c", 'a');
	BOTH("%C", 'a');
	BOTH("%lc%hc%wc", 'a', 'b', 'c');
	BOTH("%5c|%-5c|%05c", 'a', 'a', 'a');
	BOTH("%.0c|", 'a');
	BOTH("%c|", 0);
	BOTH("%C|", 0);
	narrow(ROOM, "%lc|", 0x4e2d);
	narrow(ROOM, "%s", "\xe4");
	wide(ROOM, WIDE("%S"), "\xe4");
	narrow(ROOM, "%S|", WIDE("a\x4e2d"));
}

static void odd_formats(void)
{
	BOTH("plain%s", (void *)0);
	BOTH("%%|%5%|", 1);
	BOTH("%y %d", 1, 2);
	BOTH("%5y %d", 1, 2);
	BOTH("%k", 1);
	BOTH("abc%", 1);
	BOTH("abc%5", 1);
	BOTH("abc%l", 1);
	BOTH("abc%-", 1);
	BOTH("%5.3.2d", 7);
	BOTH("%-+ #05d|", 7);
	BOTH("%ll", 1);
	BOTH("%I", 1);
	BOTH("%I6d", 1);
	BOTH("%I3d", 1);
	BOTH("%hs%ld", "x", 1);
}

static void sizes(void)
{
	size_t i;

	for (i = 0; i < 6; i++) {
		narrow(i, "%s", "abcd");
		wide(i, WIDE("%d"), 1234);
	}
	narrow(3, "%d%d", 123, 456);
	narrow(4, "%6d", 1);
	for (i = 1; i < 7; i++) {
		checked(i, TRUNCATE, "%s", "abcd");
		checked_wide(i, TRUNCATE, WIDE("%d"), 1234);
	}
	for (i = 0; i < 6; i++) {
		checked(ROOM, i, "%s", "abcd");
		checked_wide(ROOM, i, WIDE("%d"), 1234);
	}
	for (i = 3; i < 7; i++) {
		checked(4, i, "%s", "abcd");
		checked_wide(4, i, WIDE("%d"), 1234);
		whole(i, "%s", "abcd");
		whole_wide(i, WIDE("%d"), 1234);
	}
	nowhere("%d", WIDE("%d"), 1234);
}

int main(int argc, char **argv)
{
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 2;
	}
	numbers();
	texts();
	odd_formats();
	sizes();
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("test_format: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
