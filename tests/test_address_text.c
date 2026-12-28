// SPDX-License-Identifier: GPL-2.0-only
/*
 * How the kernel reads network addresses (kernel/nt_address_text.h). On Windows the same source asks ntdll.dll, which has
 * the same functions as ntoskrnl.exe, and prints test_address_text.expected.
 *
 * Windows: cl /O2 test_address_text.c, then test_address_text.exe > test_address_text.expected
 * Linux:   cc -O2 -Wall -Wextra -o test_address_text test_address_text.c && ./test_address_text test_address_text.expected
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ROOM   64
#define FILLED 0xEE

#ifdef _WIN32
#include <windows.h>

typedef LONG(NTAPI *v4_t)(const uint16_t *, BOOLEAN, const uint16_t **, uint8_t *);
typedef LONG(NTAPI *v4_port_t)(const uint16_t *, BOOLEAN, uint8_t *, uint16_t *);
typedef LONG(NTAPI *v6_t)(const uint16_t *, const uint16_t **, uint8_t *);
typedef LONG(NTAPI *v6_port_t)(const uint16_t *, uint8_t *, uint32_t *, uint16_t *);

static void *function(const char *name)
{
	return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}
#define gb_text_to_v4      ((v4_t)function("RtlIpv4StringToAddressW"))
#define gb_text_to_v4_port ((v4_port_t)function("RtlIpv4StringToAddressExW"))
#define gb_text_to_v6      ((v6_t)function("RtlIpv6StringToAddressW"))
#define gb_text_to_v6_port ((v6_port_t)function("RtlIpv6StringToAddressExW"))
#else
#include <stdbool.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#include "../kernel/nt_address_text.h"
#endif

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[256], wanted[256];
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

static void widen(const char *text, uint16_t *wide)
{
	size_t i = 0;

	for (; text[i] && i + 1 < ROOM; i++)
		wide[i] = (uint8_t)text[i];
	wide[i] = 0;
}

static const char *hex(const uint8_t *bytes, unsigned int count, char *out)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		sprintf(out + 2 * i, "%02x", bytes[i]);
	return out;
}

int main(int argc, char **argv)
{
	static const char *const v4[] = {
		"1.2.3.4", "1.2.3.4x", "1.2.3", "1.2", "1", "0x10.1.2.3", "0X1f.1.2.3", "010.1.2.3", "256.1.1.1", "1.2.3.256",
		"1.2.65535", "1.2.65536", "1.16777215", "1.16777216", "4294967295", "4294967296", "", ".", "1.", "1.2.3.",
		"1.2.3.4.", "1.2.3.4.5", " 1.2.3.4", "1.2.3.4 ", "a.b.c.d", "0x", "0x.1.2.3", "0xg.1.2.3", "08.1.2.3", "1..2.3",
		"1.2.3.4:80", "0.0.0.0", "00.0.0.0", "01.2.3.4", "-1.2.3.4", "1.2.3.4/24", "0xffffffff", "0x100000000",
		"037777777777", "1.2.3.0x4", "1.2.3.04", "255.255.255.255", "1.2.3.1000", "0001.2.3.4", "x", "1.2.3.4.x", "1.2.3..", "1.2.3.4..",
	};
	static const char *const v4_port[] = {
		"1.2.3.4", "1.2.3.4:80", ":80", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65535", "1.2.3.4:65536", "1.2.3.4:0x50",
		"1.2.3.4:010", "1.2.3.4:08", "1.2.3.4:80x", "1.2.3.4 ", "1.2.3.4x", "1.2", "1.2:80", "1.2.3.4:80:", "", "1.2.3.4:0x",
		"1.2.3.4:00", "1.2.3.4:-1", "1.2.3.4: 80", "1.2.3.4:4294967376",
	};
	static const char *const v6[] = {
		"::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", "fe80::1%4", "::ffff:1.2.3.4",
		"::1.2.3.4", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "::1.2.3.256", "::1.2.3", "12345::", "g::", "1:::2", ":1",
		"1:", "", ":", "::1]", "::1/64", "ABCD:ef01::", "0001::", "00001::", "::01.2.3.4", "::1.2.3.04", "1:2:3:4:5:6:7::",
		"::2:3:4:5:6:7:8", "1:2:3:4::5:6:7:8", "1:2:3::4:5:6:7:8", "::1.2.3.4.5", "::1.2.3.4:5", " ::1", "::1 ", "1", "::g", "::1:",
		"1:2:3:4:5:6:7:", "::12345", "1.2.3.4", "::1.2.3.4x", "::1.", "::1.2.", "::a.2.3.4", "1::1.2.3.4", "::0x1",
		"::0x12345", "::00x1", "::0xg", "0x1::", "0x1", "::12345x", "12345x", "12345", "::12345:1", "1::2:", "1::2.",
		"::1.2.3.0004", "::1.2.3.00000000004", "::1000.2.3.4", "::1.2.1000.4", "::256.1.2.3", "::1.256.2.3", "::1.2.3.256x",
		"1:2:3:4:5:6:1.2.3", "1.2.3.4::", "::1..2", "1:2:3:4:5:6:7:8.", "1:2:3:4:5:6:7:12345", "1:2:3:4:5:6::",
		"1:2:3:4:5:6::1.2.3.4", "1:2:3:4:5::1.2.3.4", "1:2:3:4:5:6:7:8::", "::1.2.3.4.", "1::2:3.4.5.6", "1:12345", "::ffff:0:1",
	};
	static const char *const v6_port[] = {
		"::1", "[::1]", "[::1]:80", "[::1%4]:80", "::1%4", "fe80::1%0", "::1%4294967295", "::1%4294967296", "::1%x", "::1%0x4",
		"::1%010", "[::1]:", "[::1", "::1]", "[::1]:65535", "[::1]:65536", "[::1]:0x50", "[::1]:010", "[::1]:08", "[::1]x",
		"::1:80", "::1%", "[::1%4", "[::1]:0", "[::1]:80x", "::1 ", "::1%4 ", "[]", "[", "", "[::1.2.3.4]:80", "::1%4x", "::1%4%5", "[::1]%4", "[::1%4]",
		"[::1%]", "[::1]]", "::1%4]", "[::1]:0x", "[::1]:4294967376", "[::1]:-1", "::1:", "[[::1]]",
	};
	uint16_t wide[ROOM], port;
	const uint16_t *end;
	uint8_t address[16];
	uint32_t st, scope;
	char text[64];
	size_t i;
	int strict;

	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 2;
	}
	for (strict = 0; strict < 2; strict++)
		for (i = 0; i < sizeof(v4) / sizeof(*v4); i++) {
			widen(v4[i], wide);
			memset(address, FILLED, sizeof(address));
			end = NULL;
			st = (uint32_t)gb_text_to_v4(wide, strict, &end, address);
			say("4%s \"%s\": %08x %s, stopped at %d", strict ? " strict" : "", v4[i], st, hex(address, 4, text),
			    end ? (int)(end - wide) : -1);
		}
	for (strict = 0; strict < 2; strict++)
		for (i = 0; i < sizeof(v4_port) / sizeof(*v4_port); i++) {
			widen(v4_port[i], wide);
			memset(address, FILLED, sizeof(address));
			port = 0x1234;
			st = (uint32_t)gb_text_to_v4_port(wide, strict, address, &port);
			say("4 with port%s \"%s\": %08x %s %04x", strict ? " strict" : "", v4_port[i], st, hex(address, 4, text), port);
		}
	for (i = 0; i < sizeof(v6) / sizeof(*v6); i++) {
		widen(v6[i], wide);
		memset(address, FILLED, sizeof(address));
		end = NULL;
		st = (uint32_t)gb_text_to_v6(wide, &end, address);
		say("6 \"%s\": %08x %s, stopped at %d", v6[i], st, hex(address, 16, text), end ? (int)(end - wide) : -1);
	}
	for (i = 0; i < sizeof(v6_port) / sizeof(*v6_port); i++) {
		widen(v6_port[i], wide);
		memset(address, FILLED, sizeof(address));
		port = 0x1234;
		scope = 0x55555555;
		st = (uint32_t)gb_text_to_v6_port(wide, address, &scope, &port);
		say("6 with port \"%s\": %08x %s %08x %04x", v6_port[i], st, hex(address, 16, text), scope, port);
	}
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("test_address_text: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
