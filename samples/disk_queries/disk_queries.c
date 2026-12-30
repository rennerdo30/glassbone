// SPDX-License-Identifier: GPL-2.0-only
/*
 * What programs ask a disk and a volume, without rights to its data: how much room each answer needs, what comes when there is less, and
 * whether the answers agree with each other. Which disk it is differs from computer to computer and is not printed.
 */
#include "../common/nt_compare.h"

#define FOR_QUESTIONS 0x00100080U /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */
#define ROOM 65536U

static uint8_t g_out[ROOM], g_whole[ROOM];

static uint64_t open_device(const char *name)
{
	uint16_t wide[64];
	struct nt_text text = { .text = PTR(wide) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&text), .flags = 0x40 };
	uint64_t h = 0, io[2] = { 0 };
	uint32_t i, st;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	text.length = text.room = (uint16_t)(2 * i);
	st = CALL("NtCreateFile", PTR(&h), FOR_QUESTIONS, PTR(&oa), PTR(io), 0, 0, 7, 1, 0x20, 0, 0);
	say("open %s: %08x", name, st);
	return st ? 0 : h;
}

static uint32_t ask(uint64_t h, uint32_t code, const void *in, uint32_t in_bytes, void *out, uint32_t room, uint32_t *told)
{
	uint64_t io[2] = { 0, 0x7777 };
	uint32_t st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), code, PTR(in), in_bytes, PTR(out), room);

	*told = (uint32_t)io[1];
	return st;
}

static const char *relation(uint32_t st, uint32_t told, uint32_t whole)
{
	static char text[32];

	if (st >= 0xC0000000U)
		return "nothing"; /* what is in the status block then depends on the way through the drivers */
	if (whole > 64 && told == whole)
		return "whole";
	snprintf(text, sizeof(text), "%u", told);
	return text;
}

/* The same question with less and less room */
#define NAMES_DIFFER 48U /* from here on an answer can be longer or shorter on another computer */
static void question(uint64_t h, const char *what, uint32_t code, const void *in, uint32_t in_bytes)
{
	const int has_names = in_bytes && !*(const uint32_t *)in;
	static const uint32_t rooms[] = { 0, 1, 4, 8, 16, 24, 31, 32, 33, 40, 48, 56, 100 };
	uint32_t whole = 0, told, st, i, same;

	memset(g_whole, 0, ROOM);
	st = ask(h, code, in, in_bytes, g_whole, ROOM, &whole);
	if (st && st != 0x80000005U) {
		say("%s: %08x", what, st);
		return;
	}
	say("%s: %08x, %s", what, st, whole > 64 || has_names ? "much" : relation(st, whole, 0));
	for (i = 0; i < sizeof(rooms) / sizeof(rooms[0]); i++) {
		if (rooms[i] >= whole || (has_names && rooms[i] >= NAMES_DIFFER))
			break;
		memset(g_out, 0xee, 256);
		st = ask(h, code, in, in_bytes, g_out, rooms[i], &told);
		same = st < 0xC0000000U && told <= rooms[i] && !memcmp(g_out, g_whole, told < 8 ? told : 8);
		say("  room %u: %08x, told %s, begins the same %u", rooms[i], st, relation(st, told, whole), same);
	}
	if (whole > 41) {
		st = ask(h, code, in, in_bytes, g_out, whole - 1, &told);
		say("  one byte less: %08x, told %s", st, st < 0xC0000000U && told == whole - 1 ? "that" : relation(st, told, whole));
	}
	if (in_bytes) {
		st = ask(h, code, in, in_bytes - 1, g_out, ROOM, &told);
		say("  a shorter question: %08x", st);
	}
}

static uint32_t u32_at(const uint8_t *p, uint32_t at)
{
	uint32_t v;

	memcpy(&v, p + at, sizeof(v));
	return v;
}

static uint64_t u64_at(const uint8_t *p, uint32_t at)
{
	uint64_t v;

	memcpy(&v, p + at, sizeof(v));
	return v;
}

static void property(uint64_t h, uint32_t id)
{
	uint32_t query[3] = { id, 1, 0 }, told, st;
	char what[48];

	st = ask(h, 0x002D1400, query, sizeof(query), g_out, ROOM, &told);
	say("property %u exists: %08x, told %s", id, st, relation(st, told, 0));
	query[1] = 0;
	snprintf(what, sizeof(what), "property %u", id);
	question(h, what, 0x002D1400, query, sizeof(query));
	if (!ask(h, 0x002D1400, query, sizeof(query), g_out, ROOM, &told) && told >= 8)
		say("  version %u, says its size %u", u32_at(g_out, 0), u32_at(g_out, 4) == told);
}

static void device(const char *name, int is_volume)
{
	static const struct { uint32_t code; const char *what; } plain[] = {
		{ 0x00070000, "geometry" }, { 0x000700A0, "geometry, extended" }, { 0x00070048, "partition" }, { 0x00070050, "layout" },
		{ 0x00070020, "performance" }, { 0x00070024, "is writable" }, { 0x0007405C, "length" }, { 0x000700F0, "disk attributes" },
		{ 0x000700F8, "is on a cluster" }, { 0x00070140, "update what is known" }, { 0x002D1080, "device number" },
		{ 0x002D1084, "device number, extended" }, { 0x002D0C00, "media types, the old way" }, { 0x002D0C04, "media types" },
		{ 0x002D0800, "check, without a lock" }, { 0x002D4800, "check" }, { 0x002D0C14, "hotplug" }, { 0x002D5150, "predict failure" },
		{ 0x00560000, "extents" }, { 0x00560028, "is a partition" }, { 0x00560038, "gpt attributes" }, { 0x004D0008, "device name" },
		{ 0x004D0018, "stable name" }, { 0x004D0000, "unique id" }, { 0x00079999, "an unknown one" },
		{ 0x00560048, "is dynamic" }, { 0x00560060, "is shared by a cluster" }, { 0x00070214, "cluster" }, { 0x00041018, "scsi address" },
		{ 0x002D1480, "one that no driver knows" },
		{ 0x00560004, "can be off line" }, { 0x00560010, "is off line" }, { 0x00560014, "can be read and written" },
		{ 0x00560018, "disks that change together" }, { 0x0056001C, "number of the volume" }, { 0x00560030, "is on a cluster, the old way" },
	};
	uint64_t h = open_device(name), length = 0, start_at;
	uint32_t i, told, number[3] = { 9, 9, 9 };

	if (!h)
		return;
	for (i = 0; i < sizeof(plain) / sizeof(plain[0]); i++)
		question(h, plain[i].what, plain[i].code, NULL, 0);
	if (!is_volume)
		question(h, "the partition manager", 0x00700010, NULL, 0);
	/* 2, 3 and 5 are names that only some disks have */
	for (i = 0; i < 10; i++)
		if (i != 2 && i != 3 && i != 5)
			property(h, i);
	property(h, 55);
	property(h, 9999);
	/* Do the answers agree? */
	ask(h, 0x002D1080, NULL, 0, number, sizeof(number), &told);
	say("device type %u, partition %s", number[0], number[2] == 0 ? "none" : number[2] == UINT32_MAX ? "unknown" : "a number");
	if (!ask(h, 0x000700A0, NULL, 0, g_out, ROOM, &told)) {
		const uint64_t cylinders = u64_at(g_out, 0), size = u64_at(g_out, 24);
		const uint32_t tracks = u32_at(g_out, 12), sectors = u32_at(g_out, 16), bytes = u32_at(g_out, 20);

		length = size;
		say("geometry: media %u, %u tracks, %u sectors, whole cylinders %u, multiple of a sector %u", u32_at(g_out, 8), tracks, sectors,
		    cylinders == size / ((uint64_t)tracks * sectors * bytes), size % bytes == 0);
	}
	if (!ask(h, 0x00070050, NULL, 0, g_out, ROOM, &told)) {
		const uint32_t count = u32_at(g_out, 4);
		uint64_t before = 0;
		int in_order = 1, inside = 1, numbered = 1;

		for (i = 0; i < count; i++) {
			const uint8_t *p = g_out + 48 + 144 * i;

			in_order &= u64_at(p, 8) >= before;
			before = u64_at(p, 8) + u64_at(p, 16);
			inside &= !length || is_volume || before <= length;
			numbered &= u32_at(p, 24) == i + 1;
		}
		say("layout: style %u, size %u, in order %d, on the disk %d, numbered %d", u32_at(g_out, 0), told == 48 + 144 * count, in_order,
		    inside, numbered);
	}
	if (!ask(h, 0x00070048, NULL, 0, g_out, ROOM, &told)) {
		start_at = u64_at(g_out, 8);
		say("partition: style %u, starts at 0 %d, number %s, as the device number %d", u32_at(g_out, 0), start_at == 0,
		    u32_at(g_out, 24) ? "yes" : "0", u32_at(g_out, 24) == number[2]);
		if (!ask(h, 0x00560000, NULL, 0, g_whole, ROOM, &told))
			say("extents: %u, the same disk %d, the same start %d, the same length %d", u32_at(g_whole, 0), u32_at(g_whole, 8) == number[1],
			    u64_at(g_whole, 16) == start_at, u64_at(g_whole, 24) == u64_at(g_out, 16));
	}
	CALL("NtClose", h);
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv)) {
		perror("disk_queries");
		return 2;
	}
	device("\\??\\PhysicalDrive0", 0);
	device("\\??\\C:", 1);
	open_device("\\??\\PhysicalDrive77");
	open_device("\\Device\\Harddisk0\\Partition0");
	/* What the disk service asks before it shows any disk */
	question(open_device("\\??\\MountPointManager"), "letters by themselves", 0x006D003C, NULL, 0);
	question(open_device("\\Device\\VolMgrControl"), "the volume manager's abilities", 0x00760320, NULL, 0);
	return end_test("disk_queries");
}
