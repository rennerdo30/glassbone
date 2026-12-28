// SPDX-License-Identifier: GPL-2.0-only
/*
 * The rules of kernel/nt_fact_rules.h. On Windows the same source asks ntdll.dll and prints test_fact_rules.expected; with an
 * argument it shows there where our rules differ.
 *
 * Windows: cl /O2 test_fact_rules.c, then test_fact_rules.exe > test_fact_rules.expected
 * Linux:   cc -O2 -Wall -Wextra -o test_fact_rules test_fact_rules.c && ./test_fact_rules test_fact_rules.expected
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#undef STATUS_INVALID_PARAMETER
static inline unsigned long gb_first_bit(unsigned long v)
{
	unsigned long at = 0;

	_BitScanForward(&at, v);
	return at;
}
static inline unsigned long gb_bits_before(unsigned long v)
{
	unsigned long at = 0;

	_BitScanReverse(&at, v);
	return 31 - at;
}
#define __builtin_ctz(v) gb_first_bit(v)
#define __builtin_clz(v) gb_bits_before(v)
#else
typedef int32_t NTSTATUS;
#endif
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define STATUS_SUCCESS           0
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_REVISION_MISMATCH ((NTSTATUS)0xC0000059)
#include "../kernel/nt_fact_rules.h"

#define WINDOWS_MAJOR 10
#define WINDOWS_BUILD 26300 /* only compared with builds that are far away */
#define SUITE_TERMINAL_SINGLE_USER 0x110
#define PLATFORM_NT 2

static bool ours; /* on Windows: ask our rules, not ntdll.dll */

#ifdef _WIN32
static void *function(const char *name)
{
	return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static NTSTATUS ask_version(const struct gb_version *v, u32 kinds, u64 conditions)
{
	static LONG(NTAPI *verify)(OSVERSIONINFOEXW *, ULONG, ULONGLONG);
	OSVERSIONINFOEXW info = { sizeof(info), v->major, v->minor, v->build, v->platform };

	if (!verify)
		verify = (LONG(NTAPI *)(OSVERSIONINFOEXW *, ULONG, ULONGLONG))function("RtlVerifyVersionInfo");
	info.wServicePackMajor = v->sp_major;
	info.wServicePackMinor = v->sp_minor;
	info.wSuiteMask = v->suite;
	info.wProductType = v->product;
	return verify(&info, kinds, conditions);
}
#endif

static NTSTATUS version(const struct gb_version *v, u32 kinds, u64 conditions)
{
	static const struct gb_version now = { WINDOWS_MAJOR, 0, WINDOWS_BUILD, PLATFORM_NT, 0, 0, SUITE_TERMINAL_SINGLE_USER, 1 };

#ifdef _WIN32
	if (!ours)
		return ask_version(v, kinds, conditions);
#endif
	return gb_ver_check(&now, v, kinds, conditions);
}

static u32 sid_type(const u8 *sid)
{
#ifdef _WIN32
	if (!ours) {
		ULONG type = 99;

		((LONG(NTAPI *)(const void *, ULONG *))function("RtlGetAppContainerSidType"))(sid, &type);
		return type;
	}
#endif
	return gb_app_container_sid_type(sid);
}

static bool acl_ok(const u8 *acl)
{
#ifdef _WIN32
	if (!ours)
		return ((BOOLEAN(NTAPI *)(const void *))function("RtlValidAcl"))(acl);
#endif
	return gb_acl_is_valid(acl);
}

static bool sd_ok(const u8 *sd)
{
#ifdef _WIN32
	if (!ours)
		return ((BOOLEAN(NTAPI *)(const void *))function("RtlValidSecurityDescriptor"))(sd);
#endif
	return gb_sd_is_valid(sd);
}

/* ---- The answers as lines ---- */

static char lines[512][96];
static u32 count;

static void say(const char *format, ...)
{
	va_list args;

	va_start(args, format);
	vsnprintf(lines[count++], sizeof(lines[0]), format, args);
	va_end(args);
}

static u32 mix(u32 sum, u32 value)
{
	return (sum ^ value) * 0x01000193U;
}

static u64 with(u64 conditions, u32 kinds, u32 condition)
{
#ifdef _WIN32
	if (!ours)
		return ((ULONGLONG(NTAPI *)(ULONGLONG, ULONG, UCHAR))function("VerSetConditionMask"))(conditions, kinds, (UCHAR)condition);
#endif
	return gb_ver_set_condition(conditions, kinds, condition);
}

static void conditions(void)
{
	static const struct { u64 before; u32 kinds, condition; } cases[] = {
		{ 0, 0, 3 }, { 0, 1, 0 }, { 0, 1, 1 }, { 0, 1, 7 }, { 0, 1, 8 }, { 0, 1, 9 }, { 0, 2, 3 }, { 0, 3, 5 }, { 0, 0x80, 1 },
		{ 0, 0x81, 1 }, { 0, 0xff, 2 }, { 0, 0x100, 3 }, { 0, 0x300, 3 }, { 0, 0x80000, 3 }, { 0, 0x100000, 3 },
		{ 0, 0x200000, 3 }, { 0, 0x80000000U, 3 }, { 3, 1, 4 }, { 1ULL << 40, 1, 4 },
	};
	u32 i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		say("condition %u for %x in %llx: %llx", cases[i].condition, cases[i].kinds, (unsigned long long)cases[i].before,
		    (unsigned long long)with(cases[i].before, cases[i].kinds, cases[i].condition));
}

/* Every wish for a version against every choice of conditions. One line for each set of kinds. */
static void versions(void)
{
	static const u32 kinds[] = { GB_VER_MAJOR, GB_VER_MINOR, GB_VER_SP_MAJOR, GB_VER_SP_MINOR };
	u32 set, wish, how, i;

	for (set = 1; set < 16; set++) {
		u32 sum = 0x811c9dc5U, ok = 0;

		for (wish = 0; wish < 24; wish++) {
			const struct gb_version v = { 9 + wish / 8, wish >> 2 & 1, 0, 0, (u16)(wish >> 1 & 1), (u16)(wish & 1), 0, 0 };

			for (how = 0; how < 8 * 8 * 8 * 8; how++) {
				u64 conditions = 0;
				u32 mask = 0;
				NTSTATUS st;

				for (i = 0; i < 4; i++) {
					if (!(set >> i & 1))
						continue;
					mask |= kinds[i];
					conditions = with(conditions, kinds[i], how >> (3 * i) & 7);
				}
				st = version(&v, mask, conditions);
				sum = mix(sum, (u32)st);
				ok += st == STATUS_SUCCESS;
			}
		}
		say("versions, kinds %x: %u fit, %08x", set, ok, sum);
	}
}

static void other_kinds(void)
{
	static const struct { const char *what; u32 kind; struct gb_version v; } cases[] = {
		{ "build 1", GB_VER_BUILD, { 0, 0, 1, 0, 0, 0, 0, 0 } },
		{ "build 99999", GB_VER_BUILD, { 0, 0, 99999, 0, 0, 0, 0, 0 } },
		{ "platform 1", GB_VER_PLATFORM, { 0, 0, 0, 1, 0, 0, 0, 0 } },
		{ "platform 2", GB_VER_PLATFORM, { 0, 0, 0, 2, 0, 0, 0, 0 } },
		{ "platform 3", GB_VER_PLATFORM, { 0, 0, 0, 3, 0, 0, 0, 0 } },
		{ "product 0", GB_VER_PRODUCT, { 0, 0, 0, 0, 0, 0, 0, 0 } },
		{ "product 1", GB_VER_PRODUCT, { 0, 0, 0, 0, 0, 0, 0, 1 } },
		{ "product 3", GB_VER_PRODUCT, { 0, 0, 0, 0, 0, 0, 0, 3 } },
		{ "suite 0", GB_VER_SUITE, { 0, 0, 0, 0, 0, 0, 0, 0 } },
		{ "suite 100", GB_VER_SUITE, { 0, 0, 0, 0, 0, 0, 0x100, 0 } },
		{ "suite 200", GB_VER_SUITE, { 0, 0, 0, 0, 0, 0, 0x200, 0 } },
		{ "suite 300", GB_VER_SUITE, { 0, 0, 0, 0, 0, 0, 0x300, 0 } },
	};
	const struct gb_version none = { 0 }, old = { 6, 1, 1, 0, 0, 0, 0, 0 };
	u32 i, how;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		char text[96];
		int at = snprintf(text, sizeof(text), "%s:", cases[i].what);

		for (how = 0; how < 8; how++) {
			NTSTATUS st = version(&cases[i].v, cases[i].kind, with(0, cases[i].kind, how));

			at += snprintf(text + at, sizeof(text) - (size_t)at, " %s",
				       st == STATUS_SUCCESS ? "yes" : st == STATUS_REVISION_MISMATCH ? "no" :
				       st == STATUS_INVALID_PARAMETER ? "bad" : "?");
		}
		say("%s", text);
	}
	say("nothing to compare: %08x", (u32)version(&none, 0, 0));
	say("a kind that does not exist: %08x", (u32)version(&none, 0x100, 0));
	say("6.1 or later, build 1 or later: %08x",
	    (u32)version(&old, GB_VER_MAJOR | GB_VER_MINOR | GB_VER_BUILD,
			 with(with(with(0, GB_VER_MAJOR, 3), GB_VER_MINOR, 3), GB_VER_BUILD, 3)));
}

static void sids(void)
{
	static const struct { u8 authority, parts; u32 first; } cases[] = {
		{ 15, 0, 0 }, { 15, 1, 2 }, { 15, 2, 2 }, { 15, 2, 3 }, { 15, 7, 2 }, { 15, 8, 2 }, { 15, 8, 3 }, { 15, 9, 2 },
		{ 15, 11, 2 }, { 15, 12, 2 }, { 15, 12, 3 }, { 15, 13, 2 }, { 15, 15, 2 }, { 5, 8, 2 }, { 5, 1, 18 }, { 1, 1, 0 },
	};
	u32 i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		u32 sid[17] = { 0 };
		u8 *head = (u8 *)sid;

		head[0] = 1;
		head[1] = cases[i].parts;
		head[7] = cases[i].authority;
		sid[2] = cases[i].first;
		say("S-1-%u-%u with %u parts: type %u", cases[i].authority, cases[i].first, cases[i].parts, sid_type(head));
	}
}

static void lists(void)
{
	static const struct { u8 revision; u16 size, count, ace; u8 type; } cases[] = {
		{ 0, 8, 0, 0, 0 }, { 1, 8, 0, 0, 0 }, { 2, 8, 0, 0, 0 }, { 3, 8, 0, 0, 0 }, { 4, 8, 0, 0, 0 }, { 5, 8, 0, 0, 0 },
		{ 2, 0, 0, 0, 0 }, { 2, 4, 0, 0, 0 }, { 2, 7, 0, 0, 0 }, { 2, 9, 0, 0, 0 }, { 2, 10, 0, 0, 0 }, { 2, 12, 0, 0, 0 },
		{ 2, 8, 1, 4, 0 }, { 2, 10, 1, 4, 0 }, { 2, 12, 1, 0, 0 }, { 2, 12, 1, 2, 0 }, { 2, 12, 1, 4, 0 }, { 2, 12, 1, 8, 0 }, { 2, 16, 1, 5, 0 },
		{ 2, 16, 1, 6, 0 }, { 2, 16, 1, 8, 0 }, { 2, 16, 2, 4, 0 }, { 2, 16, 2, 8, 0 }, { 2, 28, 1, 20, 0 }, { 2, 24, 1, 20, 0 }, { 2, 28, 2, 20, 0 },
		{ 2, 16, 1, 0, 0x40 }, { 2, 16, 1, 3, 0x40 }, { 2, 16, 1, 4, 0x40 }, { 2, 16, 1, 5, 0x40 }, { 2, 16, 1, 6, 0x40 },
		{ 2, 16, 1, 7, 0x40 }, { 2, 16, 1, 8, 0x40 }, { 2, 16, 1, 12, 0x40 }, { 2, 16, 2, 4, 0x40 }, { 2, 14, 1, 6, 0x40 },
	};
	u32 i, k;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		u32 block[16] = { 0 };
		u8 *acl = (u8 *)block;

		acl[0] = cases[i].revision;
		memcpy(acl + 2, &cases[i].size, 2);
		memcpy(acl + 4, &cases[i].count, 2);
		for (k = 0; k < cases[i].count; k++) {
			u8 *ace = acl + GB_ACL_HEAD + k * cases[i].ace;

			ace[0] = cases[i].type;
			memcpy(ace + 2, &cases[i].ace, 2);
			if (cases[i].ace >= 20) { /* access allowed: rights and S-1-1-0 */
				ace[8] = 1;
				ace[9] = 1;
				ace[15] = 1;
			}
		}
		say("list revision %u, %u bytes, %u entries of %u, type %x: %d", cases[i].revision, cases[i].size, cases[i].count,
		    cases[i].ace, cases[i].type, acl_ok(acl));
	}
}

/* Entries of every type with a good SID, in several sizes: only some types are looked into. */
static void entries(void)
{
	static const u16 sizes[] = { 4, 8, 12, 16, 19, 20, 21, 22, 24, 25, 28, 32, 36, 40, 44, 56 };
	static const u8 offsets[] = { 8, 12, 28, 44 }; /* of the SID: usual entries, object entries with no, one and two GUIDs */
	u32 type, i, k;

	for (type = 0; type <= 0x18; type++) {
		for (k = 0; k < sizeof(offsets); k++) {
			char text[96];
			int at = snprintf(text, sizeof(text), "entry of type %02x, SID at %u:", type, offsets[k]);

			for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
				u32 block[24] = { 0 };
				u8 *acl = (u8 *)block, *ace = acl + GB_ACL_HEAD;
				u16 size = (u16)(GB_ACL_HEAD + sizes[i]), one = 1;

				acl[0] = 4;
				memcpy(acl + 2, &size, 2);
				memcpy(acl + 4, &one, 2);
				ace[0] = (u8)type;
				memcpy(ace + 2, &sizes[i], 2);
				if (offsets[k] > 12) /* which GUIDs are there */
					ace[8] = offsets[k] == 28 ? 1 : 3;
				ace[offsets[k]] = 1;
				ace[offsets[k] + 1] = 1;
				ace[offsets[k] + 7] = 1;
				at += snprintf(text + at, sizeof(text) - (size_t)at, " %d", acl_ok(acl));
			}
			say("%s", text);
		}
	}
}

static void descriptors(void)
{
	u64 absolute[5] = { 0 };
	u32 relative[16] = { 0 };
	u8 *sd = (u8 *)absolute, *rel = (u8 *)relative;
	u32 bad_list[2] = { 0x00080009, 0 }, good_list[2] = { 0x00080002, 0 }, bad_sid[3] = { 0x0102, 0, 0 };
	const u16 has_dacl = GB_SD_HAS_DACL, has_sacl = GB_SD_HAS_SACL, none = 0, self = GB_SD_SELF_RELATIVE;

	say("no descriptor: %d", sd_ok(NULL));
	sd[0] = 1;
	say("empty: %d", sd_ok(sd));
	sd[0] = 2;
	say("revision 2: %d", sd_ok(sd));
	sd[0] = 1;
	absolute[4] = (uintptr_t)bad_list;
	say("bad access list that is not there: %d", sd_ok(sd));
	memcpy(sd + 2, &has_dacl, 2);
	say("bad access list: %d", sd_ok(sd));
	absolute[4] = (uintptr_t)good_list;
	say("good access list: %d", sd_ok(sd));
	absolute[4] = 0;
	say("access list without address: %d", sd_ok(sd));
	memcpy(sd + 2, &has_sacl, 2);
	absolute[3] = (uintptr_t)bad_list;
	say("bad audit list: %d", sd_ok(sd));
	absolute[3] = 0;
	memcpy(sd + 2, &none, 2);
	absolute[1] = (uintptr_t)bad_sid;
	say("bad owner: %d", sd_ok(sd));
	absolute[1] = 0;
	absolute[2] = (uintptr_t)bad_sid;
	say("bad group: %d", sd_ok(sd));

	rel[0] = 1;
	memcpy(rel + 2, &self, 2);
	say("one block, empty: %d", sd_ok(rel));
	relative[1] = 20;
	rel[20] = 1;
	rel[21] = 16;
	say("one block, owner with 16 parts: %d", sd_ok(rel));
	rel[21] = 1;
	say("one block, owner: %d", sd_ok(rel));
}

static void ask_all(void)
{
	conditions();
	versions();
	other_kinds();
	sids();
	lists();
	entries();
	descriptors();
}

int main(int argc, char **argv)
{
	u32 i, wrong = 0;
#ifdef _WIN32
	static char theirs[512][96];

	ask_all();
	if (argc < 2) {
		for (i = 0; i < count; i++)
			puts(lines[i]);
		return 0;
	}
	(void)argv;
	memcpy(theirs, lines, sizeof(lines));
	count = 0;
	ours = true;
	ask_all();
	for (i = 0; i < count; i++) {
		if (strcmp(lines[i], theirs[i])) {
			printf("Windows: %s\nours:    %s\n", theirs[i], lines[i]);
			wrong++;
		}
	}
#else
	char line[96];
	FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;

	(void)ours;
	if (!f) {
		fprintf(stderr, "test_fact_rules: no file with the answers of Windows\n");
		return 2;
	}
	ask_all();
	for (i = 0; i < count; i++) {
		if (!fgets(line, sizeof(line), f))
			line[0] = 0;
		line[strcspn(line, "\r\n")] = 0;
		if (strcmp(line, lines[i])) {
			printf("Windows: %s\nours:    %s\n", line, lines[i]);
			wrong++;
		}
	}
	fclose(f);
#endif
	printf("test_fact_rules: %u of %u as on Windows\n", count - wrong, count);
	return wrong ? 1 : 0;
}
