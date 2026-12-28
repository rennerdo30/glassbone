// SPDX-License-Identifier: GPL-2.0-only
/*
 * What programs get to know about the volume of a file (NtQueryVolumeInformationFile), of the drive with Windows. The same
 * source runs on Windows 11 and printed volume_info.expected; against glassbone.ko it has to print the same.
 *
 * Label, serial number and sizes differ from computer to computer. Only what has to fit together about them is printed.
 *
 * Windows: cl /O2 volume_info.c, then volume_info.exe > volume_info.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o volume_info volume_info.c && ./volume_info volume_info.expected
 */
#include "../common/nt_compare.h"

#define READ_ATTRIBUTES 0x00100080U
#define SHARE_ALL       7U
#define OPEN_ONLY       1U
#define LABEL           1U
#define SIZE_           3U
#define DEVICE          4U
#define ATTRIBUTES      5U
#define FULL_SIZE       7U
#define SECTORS         11U
#define CLASSES         16U
#define FILLED          0xEE
#define WORKS_HERE      0x0040048FU /* what the file system can do; Windows claims more, such as streams and quotas */

static uint8_t g_buffer[1024];

static uint32_t ask(uint64_t h, uint32_t kind, uint32_t length, struct nt_iosb *io)
{
	memset(g_buffer, FILLED, sizeof(g_buffer));
	*io = (struct nt_iosb){ 0x5555, 0x5555 };
	return CALL("NtQueryVolumeInformationFile", h, PTR(io), PTR(g_buffer), length, kind);
}

static uint32_t at32(uint32_t offset)
{
	uint32_t v;

	memcpy(&v, g_buffer + offset, sizeof(v));
	return v;
}

static uint64_t at64(uint32_t offset)
{
	uint64_t v;

	memcpy(&v, g_buffer + offset, sizeof(v));
	return v;
}

static void about(const char *what, uint64_t h)
{
	struct nt_iosb io;
	uint32_t st, i, label;

	say("%s", what);
	st = ask(h, LABEL, sizeof(g_buffer), &io);
	label = at32(12);
	say("  label: %08x, status %x, %u bytes and the label, time %s, serial number %s, objects %u, then %02x", st, (uint32_t)io.status,
	    (uint32_t)(io.info - label), at64(0) ? "yes" : "no", at32(8) ? "yes" : "no", g_buffer[16], g_buffer[17]);
	st = ask(h, SIZE_, sizeof(g_buffer), &io);
	say("  size: %08x, status %x, %u bytes, %u sectors of %u, some free: %s", st, (uint32_t)io.status, (uint32_t)io.info, at32(16), at32(20),
	    at64(8) && at64(8) < at64(0) ? "yes" : "no");
	st = ask(h, DEVICE, sizeof(g_buffer), &io);
	say("  device: %08x, status %x, %u bytes, type %x, flags %x", st, (uint32_t)io.status, (uint32_t)io.info, at32(0), at32(4));
	st = ask(h, ATTRIBUTES, sizeof(g_buffer), &io);
	say("  attributes: %08x, status %x, %u bytes, can do %08x, names of %u, %u: %c%c%c%c, then %02x", st, (uint32_t)io.status, (uint32_t)io.info,
	    at32(0) & WORKS_HERE, at32(4), at32(8), g_buffer[12], g_buffer[14], g_buffer[16], g_buffer[18], g_buffer[20]);
	st = ask(h, FULL_SIZE, sizeof(g_buffer), &io);
	say("  full size: %08x, status %x, %u bytes, %u sectors of %u, for the caller at most what is free: %s", st, (uint32_t)io.status,
	    (uint32_t)io.info, at32(24), at32(28), at64(8) && at64(8) <= at64(16) && at64(16) < at64(0) ? "yes" : "no");
	st = ask(h, SECTORS, sizeof(g_buffer), &io);
	say("  sectors: %08x, status %x, %u bytes, %u, physical a multiple: %s, flags %x, %x, %x", st, (uint32_t)io.status, (uint32_t)io.info,
	    at32(0), at32(0) && !(at32(4) % at32(0)) ? "yes" : "no", at32(16) & 3, at32(20), at32(24));
	for (i = 0; i < CLASSES; i++) {
		if (i == LABEL || i == SIZE_ || i == DEVICE || i == ATTRIBUTES || i == FULL_SIZE || i == SECTORS)
			continue;
		st = ask(h, i, sizeof(g_buffer), &io);
		say("  kind %u: %08x, status %x, %u bytes", i, st, (uint32_t)io.status, st ? 0 : (uint32_t)io.info);
	}
}

/* Too little room: some kinds say how much there would be, others refuse. */
static void little_room(uint64_t h)
{
	static const struct {
		uint32_t kind, length;
	} tries[] = { { LABEL, 0 }, { LABEL, 17 }, { LABEL, 18 }, { LABEL, 24 }, { SIZE_, 0 }, { SIZE_, 23 }, { SIZE_, 24 }, { DEVICE, 7 },
		      { DEVICE, 8 }, { ATTRIBUTES, 11 }, { ATTRIBUTES, 12 }, { ATTRIBUTES, 14 }, { ATTRIBUTES, 16 }, { ATTRIBUTES, 19 },
		      { ATTRIBUTES, 20 }, { FULL_SIZE, 31 }, { FULL_SIZE, 32 }, { SECTORS, 27 }, { SECTORS, 28 } };
	struct nt_iosb io;
	uint32_t st;
	size_t i;

	for (i = 0; i < sizeof(tries) / sizeof(*tries); i++) {
		st = ask(h, tries[i].kind, tries[i].length, &io);
		if (tries[i].kind == LABEL) /* depends on its length */
			say("  kind %u in %u bytes: %08x", tries[i].kind, tries[i].length, st == 0x80000005U ? 0 : st);
		else
			say("  kind %u in %u bytes: %08x, status %x, %u bytes, last %02x%02x%02x, next %02x", tries[i].kind, tries[i].length, st,
			    (uint32_t)io.status, (uint32_t)io.info, tries[i].kind == ATTRIBUTES ? g_buffer[12] : 0,
			    tries[i].kind == ATTRIBUTES ? g_buffer[14] : 0, tries[i].kind == ATTRIBUTES ? g_buffer[18] : 0,
			    g_buffer[tries[i].length]);
	}
}

int main(int argc, char **argv)
{
	uint64_t file, folder;
	uint32_t st;

	if (!begin_test(argc, argv))
		return 2;
	file = open_path(u"\\??\\C:\\Windows\\System32\\ntdll.dll", READ_ATTRIBUTES, SHARE_ALL, OPEN_ONLY, SYNC_NONALERT, &st);
	say("open: %08x", st);
	about("a file", file);
	folder = open_path(u"\\??\\C:\\Windows", READ_ATTRIBUTES, SHARE_ALL, OPEN_ONLY, SYNC_NONALERT, &st);
	say("open: %08x", st);
	about("a folder", folder);
	little_room(folder);
	CALL("NtClose", file);
	CALL("NtClose", folder);
	return end_test("volume_info");
}
