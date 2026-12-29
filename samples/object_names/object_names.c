// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtQueryObject for the name of an object, with buffers that are too small. A file answers differently from others: programs
 * ask for the size that way and count on it. Devices have names of their own, also those that the kernel serves itself: Cygwin
 * finds /dev/null by the error for opening \Device\Null as a link. The same source runs on Windows 11 and printed object_names.expected; against
 * glassbone.ko it has to print the same.
 *
 * Windows: cl /O2 object_names.c, then object_names.exe > object_names.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o object_names object_names.c && ./object_names object_names.expected
 */
#include "../common/nt_compare.h"

#define FILE_NAME  "gb_object_names"
#define OPENS      0x00100080U
#define DELETES    0x00110000U
#define SHARE_ALL  7U
#define OPEN_ONLY  1U
#define MAKE       5U
#define AS_FILE    0x40U
#define NAME       1U
#define DELETE_INFO 13U
#define HEADER     16U
#define FILLED     0xCC
#define ROOM       1024U

static void ask(const char *what, uint64_t h)
{
	static const int sizes[] = { 0, 1, 15, 16, 17, 18, 24, -4, -3, -2, -1, 0 };
	uint64_t memory[2][ROOM / 8];
	uint8_t *all = (uint8_t *)memory[0], *part = (uint8_t *)memory[1];
	const struct nt_text *whole = (const struct nt_text *)all, *got = (const struct nt_text *)part;
	uint32_t need = 0, told, st, size;
	size_t i;

	st = CALL("NtQueryObject", h, NAME, PTR(all), ROOM, PTR(&need));
	say("%s: %08x, a name %u, needs %d more than it", what, st, whole->length != 0, (int)need - (int)HEADER - whole->length);
	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		const int from_end = i > 6;

		size = (uint32_t)(from_end ? (int)need + sizes[i] : sizes[i]);
		memset(part, FILLED, ROOM);
		told = 0;
		st = CALL("NtQueryObject", h, NAME, PTR(part), size, PTR(&told));
		if (size < HEADER || got->length == (FILLED | FILLED << 8))
			say("  %s%d bytes: %08x, told %d, nothing written %u", from_end ? "needed " : "", sizes[i], st,
			    (int)told - (int)need, part[0] == FILLED);
		else
			say("  %s%d bytes: %08x, told %d, %d less of the name, room for %d more, the same %u, ends %u",
			    from_end ? "needed " : "", sizes[i], st, (int)told - (int)need, whole->length - got->length,
			    got->room - got->length, !memcmp(part + HEADER, all + HEADER, got->length),
			    !got->length || (!part[HEADER + got->length] && !part[HEADER + got->length + 1]));
	}
}

static void devices(void)
{
	static const uint16_t *const names[] = {
		u"\\Device\\Null", u"\\Device\\NamedPipe", u"\\Device\\Mailslot", u"\\Device\\Afd", u"\\Device\\Nsi",
		u"\\Device\\ConDrv", u"\\Device\\MountPointManager", u"\\Device\\DeviceApi", u"\\Device\\HarddiskVolume1",
		u"\\Device\\no such device", u"\\GLOBAL??\\C:",
	};
	size_t i, k;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		const size_t bytes = 2 * units(names[i]);
		const struct nt_text text = { (uint16_t)bytes, (uint16_t)(bytes + 2), 0, PTR(names[i]) };
		const struct nt_object_attributes attributes = { sizeof(attributes), 0, 0, PTR(&text), 0x40, 0, 0, 0 };
		uint64_t link = 0, folder = 0;
		const uint32_t as_link = CALL("NtOpenSymbolicLinkObject", PTR(&link), 1, PTR(&attributes));
		const uint32_t as_folder = CALL("NtOpenDirectoryObject", PTR(&folder), 1, PTR(&attributes));
		char shown[64];

		for (k = 0; k < bytes / 2 && k < sizeof(shown) - 1; k++)
			shown[k] = (char)names[i][k];
		shown[k] = 0;
		say("%s: as a link %08x, as a folder %08x", shown, as_link, as_folder);
		if (link)
			CALL("NtClose", link);
		if (folder)
			CALL("NtClose", folder);
	}
}

int main(int argc, char **argv)
{
	uint64_t file, event = 0;
	uint16_t path[300];
	struct nt_iosb io;
	uint8_t yes = 1;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	test_folder(path, 300, FILE_NAME);
	file = open_path(path, OPENS | DELETES, SHARE_ALL, MAKE, AS_FILE, NULL);
	ask("a file", file);
	CALL("NtSetInformationFile", file, PTR(&io), PTR(&yes), 1, DELETE_INFO);
	CALL("NtClose", file);
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	ask("an event without a name", event);
	CALL("NtClose", event);
	devices();
	return end_test("object_names");
}
