// SPDX-License-Identifier: GPL-2.0-only
/*
 * UTF-8 (kernel/nt_codepage_text.h) and the errors for statuses (kernel/nt_status_runs.h) as drivers get them. On Windows the same
 * source asks ntdll.dll, which has the same functions as ntoskrnl.exe, and prints test_text_and_errors.expected.
 *
 * Windows: cl /O2 test_text_and_errors.c, then test_text_and_errors.exe > test_text_and_errors.expected
 * Linux:   cc -O2 -Wall -Wextra -o test_text_and_errors test_text_and_errors.c && ./test_text_and_errors test_text_and_errors.expected
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define ROOM 64

#ifdef _WIN32
#include <windows.h>
typedef LONG(NTAPI *utf8_t)(void *, ULONG, ULONG *, const void *, ULONG);
typedef ULONG(NTAPI *error_t)(LONG);

static void *function(const char *name)
{
	return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static u32 widen(u16 *to, u32 room, u32 *bytes, const void *from, u32 n)
{
	ULONG written = 0;
	u32 st = ((utf8_t)function("RtlUTF8ToUnicodeN"))(to, room, &written, from, n);

	*bytes = written;
	return st;
}

static u32 narrow(u8 *to, u32 room, u32 *bytes, const u16 *from, u32 n)
{
	ULONG written = 0;
	u32 st = ((utf8_t)function("RtlUnicodeToUTF8N"))(to, room, &written, from, n);

	*bytes = written;
	return st;
}

static u32 error_of(u32 status)
{
	static error_t f;

	if (!f)
		f = (error_t)function("RtlNtStatusToDosErrorNoTeb");
	return f((LONG)status);
}
#else
#include <stdbool.h>
typedef u16 WCHAR;
typedef int32_t NTSTATUS;
#define STATUS_SUCCESS          0
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023U)
#define ARRAY_SIZE(a)           (sizeof(a) / sizeof((a)[0]))
#define gb_upcase_wchar(c)      (c)
#include "../kernel/nt_codepage_text.h"
#include "../kernel/nt_status_runs.h"

static const struct codepage utf8 = { .is_utf8 = true };

static u32 widen(u16 *to, u32 room, u32 *bytes, const void *from, u32 n)
{
	NTSTATUS st;

	*bytes = 2 * (u32)to_wide(&utf8, to, room / 2, from, n, &st);
	return st;
}

static u32 narrow(u8 *to, u32 room, u32 *bytes, const u16 *from, u32 n)
{
	NTSTATUS st;

	*bytes = (u32)to_bytes(&utf8, to, room, from, n / 2, false, &st);
	return st;
}

#define error_of(status) error_of_status(status)
#endif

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

static void show_wide(const char *what, const char *text, u32 n, u32 room)
{
	u16 out[ROOM] = { 0 };
	char line[400];
	u32 bytes, i, at = 0, st = widen(room ? out : NULL, room, &bytes, text, n);

	line[0] = 0;
	for (i = 0; room && i < bytes / 2 && i < 20; i++)
		at += snprintf(line + at, sizeof(line) - at, " %04x", out[i]);
	say("%s, room %u: %08x, %u bytes:%s", what, room, st, bytes, line);
}

static void show_narrow(const char *what, const u16 *text, u32 n, u32 room)
{
	u8 out[ROOM] = { 0 };
	char line[400];
	u32 bytes, i, at = 0, st = narrow(room ? out : NULL, room, &bytes, text, n * 2);

	line[0] = 0;
	for (i = 0; room && i < bytes && i < 20; i++)
		at += snprintf(line + at, sizeof(line) - at, " %02x", out[i]);
	say("%s, room %u: %08x, %u bytes:%s", what, room, st, bytes, line);
}

/* All of them would be too much to print. */
static u32 sum(u32 hash, u32 value)
{
	return (hash ^ value) * 0x01000193U;
}

static void characters(void)
{
	u32 c, hash = 0, bytes, st, i, part;
	u16 wide[2], back[4];
	u8 text[8];

	for (part = 0; part < 17; part++) {
		for (c = part << 16, hash = 0; c < (part + 1) << 16; c++) {
			const u32 n = c > 0xFFFF ? 2 : 1;

			wide[0] = (u16)(n == 2 ? 0xD800 + ((c - 0x10000) >> 10) : c);
			wide[1] = (u16)(0xDC00 + (c & 0x3FF));
			memset(text, 0, sizeof(text));
			st = narrow(text, sizeof(text), &bytes, wide, n * 2);
			hash = sum(sum(hash, st), bytes);
			for (i = 0; i < bytes; i++)
				hash = sum(hash, text[i]);
			memset(back, 0, sizeof(back));
			st = widen(back, sizeof(back), &bytes, text, bytes);
			hash = sum(sum(sum(hash, st), back[0]), back[1]);
		}
		say("characters from %x: %08x", part << 16, hash);
	}
}

/* Every pair and many triples of bytes, right or wrong */
static void wrong_bytes(void)
{
	static const u8 some[] = { 0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEE,
				   0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xF8, 0xFF };
	const u32 n = sizeof(some);
	u32 i, k, hash = 0, bytes, st, a;
	u16 out[8];
	u8 text[4];

	for (i = 0; i < n * n * n * n; i++) {
		text[0] = some[i % n];
		text[1] = some[i / n % n];
		text[2] = some[i / n / n % n];
		text[3] = some[i / n / n / n];
		memset(out, 0, sizeof(out));
		st = widen(out, sizeof(out), &bytes, text, 4);
		hash = sum(sum(hash, st), bytes);
		for (k = 0; k < 4; k++)
			hash = sum(hash, out[k]);
		if (i % (n * n * n) == n * n * n - 1) {
			a = i / n / n / n;
			say("four bytes, the last one %02x: %08x", some[a], hash);
			hash = 0;
		}
	}
}

static void errors(void)
{
	static const u32 severities[] = { 0x00000000, 0x40000000, 0x80000000, 0xC0000000, 0xD0000000, 0xE0000000 };
	static const u32 single[] = { 0, 0x102, 0x103, 0x80000005, 0xC0000001, 0xC0000005, 0xC0000008, 0xC000000D, 0xC0000022, 0xC0000034, 0xC0000035,
				      0xC000009A, 0xC0070005, 0x80070020, 0x40070005, 0xC00700FF, 0xD0000022, 0xE0001234, 0xC0FFFFFF };
	u32 s, facility, code, hash, i;

	for (i = 0; i < sizeof(single) / sizeof(single[0]); i++)
		say("status %08x: %u", single[i], error_of(single[i]));
	for (s = 0; s < sizeof(severities) / sizeof(severities[0]); s++) {
		hash = 0;
		for (facility = 0; facility < 0x100; facility++)
			for (code = 0; code < 0x800; code++)
				hash = sum(hash, error_of(severities[s] | facility << 16 | code));
		say("statuses from %08x: %08x", severities[s], hash);
	}
}

int main(int argc, char **argv)
{
	static const u16 mixed[] = { 'a', 0xE4, 0x20AC, 0xD83D, 0xDE00, 'z' }, half[] = { 'a', 0xD83D, 'b' }, other[] = { 0xDE00, 0xD83D };
	u32 room;

	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected) {
			perror(argv[1]);
			return 2;
		}
	}
	for (room = 0; room <= 14; room += 2)
		show_wide("a mixed text", "a\xC3\xA4\xE2\x82\xAC\xF0\x9F\x98\x80z", 11, room);
	show_wide("cut in a character", "a\xE2\x82", 3, 20);
	show_wide("a byte that nothing begins with", "a\x80" "b", 3, 20);
	show_wide("too long a form", "\xC0\xAF\xE0\x80\xAF", 5, 20);
	show_wide("nothing", "", 0, 20);
	for (room = 0; room <= 12; room++)
		show_narrow("a mixed text", mixed, 6, room);
	show_narrow("half a pair", half, 3, 20);
	show_narrow("the wrong way round", other, 2, 20);
	characters();
	wrong_bytes();
	errors();
	if (g_expected)
		printf("test_text_and_errors: %u passed, %u failed\n", g_same, g_different);
	return g_different != 0;
}
