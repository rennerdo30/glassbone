// SPDX-License-Identifier: GPL-2.0-only
/*
 * How the kernel reads international host names (kernel/nt_host_name.h). On Windows the same source asks ntdll.dll, which
 * has the same functions as ntoskrnl.exe, and prints test_host_names.expected.
 *
 * Windows: cl /O2 test_host_names.c, then test_host_names.exe > test_host_names.expected
 * Linux:   cc -O2 -Wall -Wextra -o test_host_names test_host_names.c && ./test_host_names test_host_names.expected
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ROOM  300
#define TO_0  (-1)

#ifdef _WIN32
#include <windows.h>

typedef LONG(NTAPI *idn_t)(ULONG, const uint16_t *, LONG, uint16_t *, LONG *);

static LONG gb_name_to_unicode(ULONG flags, const uint16_t *text, LONG length, uint16_t *out, LONG *out_length)
{
	return ((idn_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlIdnToUnicode"))(flags, text, length, out, out_length);
}

static LONG gb_name_prepare(ULONG flags, const uint16_t *text, LONG length, uint16_t *out, LONG *out_length)
{
	return ((idn_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlIdnToNameprepUnicode"))(flags, text, length, out, out_length);
}
typedef LONG count_t;
#else
#include <stdbool.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#include "../kernel/nt_host_name.h"
typedef int count_t;
#endif

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[900], wanted[900];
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

/* Anything but a visible character of ASCII as a number */
static const char *show(const uint16_t *text, int count, char *out)
{
	char *at = out;
	int i;

	*at = 0;
	for (i = 0; i < count; i++)
		at += sprintf(at, text[i] > 0x20 && text[i] < 0x7f ? "%c" : "<%x>", text[i]);
	return out;
}

static void one(const char *name, uint32_t flags, int length, int room)
{
	static uint16_t wide[ROOM], out[ROOM];
	char text[800];
	count_t n;
	int i, prepare;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	wide[i] = 0;
	for (prepare = 0; prepare < 2; prepare++) {
		uint32_t st;

		n = room;
		st = (uint32_t)(prepare ? gb_name_prepare : gb_name_to_unicode)(flags, wide, length, room ? out : NULL, &n);
		say("%s \"%s\" flags %x, length %d, room %d: %08x %d", prepare ? "prepare" : "decode", show(wide, i, text), flags, length,
		    room, st, (int)n);
		if (!st && room)
			say("  %s", show(out, n, text));
	}
}

int main(int argc, char **argv)
{
	static const char *const names[] = {
		"example.com", "EXAMPLE.Com", "a", "", ".", "a.", "a..b", ".a", "a..", "-a", "a-", "a--b", "ab--c", "a b", "a_b", "a/b", "*",
		"1.2.3.4", "::1", "a\tb", "a\x7f" "b", "~", "xn--mnchen-3ya.de", "XN--MNCHEN-3YA.de", "www.Xn--mnchen-3ya", "xn--mnchen-3yaa",
		"xn--", "xn--a", "xn--abc-", "xn---", "xn--fsq.x", "xn--n3h", "xn--e1afmkfd", "xn--e28h", "xn--mnchen-3y!", "xn--fiq228c", "xn-a",
		"xn--80ac.xn--4db",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	};
	static const char *const strict[] = { "a_b", "-a", "a-", "a-b", "a-.b", "a b", "*", "a.", "xn--mnchen-3ya" };
	size_t i;

	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 2;
	}
	for (i = 0; i < sizeof(names) / sizeof(*names); i++)
		one(names[i], 0, TO_0, ROOM);
	for (i = 0; i < sizeof(strict) / sizeof(*strict); i++)
		one(strict[i], 2, TO_0, ROOM);
	one("a", 8, TO_0, ROOM);
	one("a", 7, TO_0, ROOM);
	one("a", 15, TO_0, ROOM);
	one("a", 16, TO_0, ROOM);
	one("a", 0xffffffff, TO_0, ROOM);
	one("a", 0, 3, ROOM);
	one("example.com", 0, 7, ROOM);
	one("example.com", 0, 8, ROOM);
	one("example.com", 0, 0, ROOM);
	one("example.com", 0, -2, ROOM);
	one("example.com", 0, 12, ROOM);
	one("example.com", 0, TO_0, 0);
	one("example.com", 0, TO_0, 5);
	one("example.com", 0, TO_0, 11);
	one("example.com", 0, TO_0, 12);
	one("xn--mnchen-3ya.de", 0, TO_0, 0);
	one("xn--mnchen-3ya.de", 0, TO_0, 5);
	one("xn--mnchen-3ya.de", 0, 17, ROOM);
	one("xn--mnchen-3ya.de", 0, 17, 10);
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("test_host_names: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
