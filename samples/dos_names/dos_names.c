// SPDX-License-Identifier: GPL-2.0-only
/*
 * \??, the folder with the drive letters of a user, and the drives of a process. The same source runs on Windows 11 (as a user
 * without administrator rights) and printed dos_names.expected; against glassbone.ko it has to print the same.
 *
 * Windows: cl /O2 dos_names.c, then dos_names.exe > dos_names.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o dos_names dos_names.c && ./dos_names dos_names.expected
 */
#include "../common/nt_compare.h"

#define THIS_PROCESS ((uint64_t)-1)
#define DEVICE_MAP   23U
#define LINK_ALL     0xF0001U
#define READ         1U
#define FILLED       0xCC
#define DRIVE_C      2

static uint64_t open_named(const char *service, const uint16_t *path, uint64_t root, uint32_t access, uint32_t *st)
{
	const size_t bytes = 2 * units(path);
	const struct nt_text text = { (uint16_t)bytes, (uint16_t)(bytes + 2), 0, PTR(path) };
	const struct nt_object_attributes attributes = { sizeof(attributes), 0, root, PTR(&text), 0x40, 0, 0, 0 };
	uint64_t h = 0;

	*st = CALL(service, PTR(&h), access, PTR(&attributes));
	return h;
}

/* Where a link leads to; the number of a volume is another one on each computer. */
static void link_of(const char *what, uint64_t root, const uint16_t *path)
{
	uint16_t room[300] = { 0 };
	struct nt_text target = { 0, sizeof(room) - 2, 0, PTR(room) };
	uint32_t st, i;
	char text[300];
	const uint64_t h = open_named("NtOpenSymbolicLinkObject", path, root, READ, &st);

	if (h) {
		CALL("NtQuerySymbolicLinkObject", h, PTR(&target), 0);
		CALL("NtClose", h);
	}
	for (i = 0; i < target.length / 2U; i++)
		text[i] = room[i] >= '0' && room[i] <= '9' ? '#' : (char)room[i];
	text[i] = 0;
	say("%s: %08x '%s'", what, st, text);
}

static uint64_t folder(const char *what, const uint16_t *path)
{
	uint8_t room[1024];
	const struct nt_text *name = (const struct nt_text *)room;
	const uint16_t *chars;
	uint32_t st, i;
	char text[100] = "";
	const uint64_t h = open_named("NtOpenDirectoryObject", path, 0, READ, &st);

	if (h && !CALL("NtQueryObject", h, 1, PTR(room), sizeof(room), 0)) {
		chars = (const uint16_t *)(uintptr_t)name->text;
		for (i = 0; i < name->length / 2U && i < 24; i++) /* before the number of the sign-in */
			text[i] = (char)chars[i];
		text[i] = 0;
	}
	say("%s: %08x '%s'", what, st, text);
	return h;
}

static uint64_t make_link(const char *what, const uint16_t *path, const uint16_t *target)
{
	const size_t bytes = 2 * units(path), target_bytes = 2 * units(target);
	const struct nt_text text = { (uint16_t)bytes, (uint16_t)(bytes + 2), 0, PTR(path) };
	const struct nt_text to = { (uint16_t)target_bytes, (uint16_t)(target_bytes + 2), 0, PTR(target) };
	const struct nt_object_attributes attributes = { sizeof(attributes), 0, 0, PTR(&text), 0x40, 0, 0, 0 };
	uint64_t h = 0;

	say("%s: %08x", what, CALL("NtCreateSymbolicLinkObject", PTR(&h), LINK_ALL, PTR(&attributes), PTR(&to)));
	return h;
}

static void drives(void)
{
	static const uint32_t sizes[] = { 0, 4, 35, 36, 37, 39, 40, 47, 48, 49, 64 };
	union {
		uint8_t bytes[64];
		uint32_t words[16];
	} map;
	uint32_t told, st, i, flags;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		memset(&map, FILLED, sizeof(map));
		map.words[10] = 0;
		told = 1;
		st = CALL("NtQueryInformationProcess", THIS_PROCESS, DEVICE_MAP, PTR(&map), sizes[i], PTR(&told));
		say("drives, %u bytes: %08x told %u, C: there %u type %u, behind it %08x", sizes[i], st, told, map.words[0] >> DRIVE_C & 1,
		    map.bytes[4 + DRIVE_C], map.words[9]);
	}
	for (flags = 0; flags < 4; flags++) {
		memset(&map, FILLED, sizeof(map));
		map.words[10] = flags;
		st = CALL("NtQueryInformationProcess", THIS_PROCESS, DEVICE_MAP, PTR(&map), 48, PTR(&told));
		say("drives, flags %u: %08x C: there %u", flags, st, map.words[0] >> DRIVE_C & 1);
	}
}

int main(int argc, char **argv)
{
	uint64_t h, own, hiding, reads;
	uint32_t st;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	link_of("\\?? as a link", 0, u"\\??");
	link_of("\\DosDevices", 0, u"\\DosDevices");
	link_of("the shared folder in itself", 0, u"\\GLOBAL??\\Global");
	link_of("the shared folder in the own one", 0, u"\\??\\Global");
	link_of("the root", 0, u"\\GLOBAL??\\GLOBALROOT");
	link_of("drive C", 0, u"\\??\\C:");
	link_of("drive C, shared", 0, u"\\??\\Global\\C:");
	link_of("no drive", 0, u"\\??\\C::");
	h = folder("the shared folder", u"\\GLOBAL??");
	CALL("NtClose", h);
	h = folder("through \\DosDevices", u"\\DosDevices");
	CALL("NtClose", h);
	h = folder("the own folder", u"\\??");
	link_of("drive C in it", h, u"C:");

	own = make_link("a link of one's own", u"\\??\\GlassboneTest", u"\\Device\\Null");
	say("for good: %08x, without a handle %08x", CALL("NtMakePermanentObject", own), CALL("NtMakePermanentObject", 0));
	say("not for good: %08x, without a handle %08x", CALL("NtMakeTemporaryObject", own), CALL("NtMakeTemporaryObject", 0));
	reads = open_named("NtOpenSymbolicLinkObject", u"\\??\\GlassboneTest", 0, READ, &st);
	say("not for good, who can only read: %08x", CALL("NtMakeTemporaryObject", reads));
	CALL("NtClose", reads);
	say("this process for good: %08x, not for good: %08x", CALL("NtMakePermanentObject", THIS_PROCESS),
	    CALL("NtMakeTemporaryObject", THIS_PROCESS));
	link_of("it", 0, u"\\??\\GlassboneTest");
	link_of("it in the folder", h, u"glassbonetest");
	link_of("it for others", 0, u"\\GLOBAL??\\GlassboneTest");
	hiding = make_link("one that hides a shared one", u"\\??\\GLOBALROOT", u"\\Device\\Null");
	link_of("the own one", 0, u"\\??\\GLOBALROOT");
	link_of("the shared one", 0, u"\\??\\Global\\GLOBALROOT");
	CALL("NtClose", hiding);
	link_of("after it is gone", 0, u"\\??\\GLOBALROOT");
	CALL("NtClose", own);
	link_of("the first one is gone", 0, u"\\??\\GlassboneTest");
	CALL("NtClose", h);
	h = open_named("NtOpenDirectoryObject", u"\\Sessions\\0\\DosDevices", 0, READ, &st);
	if (h)
		CALL("NtClose", h);
	drives();
	return end_test("dos_names");
}
