// SPDX-License-Identifier: GPL-2.0-only
/*
 * Which program files Windows accepts as an image (NtCreateSection with SEC_IMAGE). A small good file is changed in one or two places at
 * a time. The file is mapped to see its data, never run.
 *
 * Runs on Windows 11, where it prints the expected file, and against glassbone.ko (see nt_compare.h).
 * Windows: cl /W3 image_rules.c ntdll.lib    Linux: cc -O2 -Wall -Wextra -I../../include ...
 */
#include "../common/nt_compare.h"

#define FILE_BYTES 0x1000U
#define NT         0x80U
#define COFF       (NT + 4)
#define OPT        (NT + 24)
#define OPT_SIZE   240U
#define ROWS       (OPT + OPT_SIZE)
#define HEADERS    0x400U

#define FILE_ALL_  0x001F01FFU
#define DELETE_ON_CLOSE 0x1000U
#define IMAGE      0x01000000U

/* A section's row and the fields in it */
#define ROW(n)     (ROWS + (n) * 40)
#define VSIZE(n)   (ROW(n) + 8)
#define VA(n)      (ROW(n) + 12)
#define RAW_SIZE(n) (ROW(n) + 16)
#define RAW_AT(n)  (ROW(n) + 20)
#define FLAGS(n)   (ROW(n) + 36)

/* Fields of the headers */
#define MACHINE    COFF
#define SECTIONS   (COFF + 2)
#define OPT_BYTES  (COFF + 16)
#define COFF_FLAGS (COFF + 18)
#define ENTRY      (OPT + 16)
#define BASE_LOW   (OPT + 24)
#define SECTION_ALIGN (OPT + 32)
#define FILE_ALIGN (OPT + 36)
#define IMAGE_BYTES (OPT + 56)
#define HEADER_BYTES (OPT + 60)
#define DIRECTORIES (OPT + 108)
#define DIRECTORY(n) (OPT + 112 + (n) * 8)

struct change {
	uint32_t at, bytes, value;
};

struct variant {
	const char *what;
	struct change change[5];
	uint32_t file_bytes; /* 0: all */
};

static uint8_t g_good[FILE_BYTES], g_now[FILE_BYTES];
static uint16_t g_path[300];

static void put(uint8_t *file, uint32_t at, uint32_t bytes, uint32_t value)
{
	memcpy(file + at, &value, bytes);
}

static void row(uint32_t n, const char *name, uint32_t va, uint32_t vsize, uint32_t raw_at, uint32_t raw_size, uint32_t flags)
{
	memcpy(g_good + ROW(n), name, strlen(name));
	put(g_good, VSIZE(n), 4, vsize);
	put(g_good, VA(n), 4, va);
	put(g_good, RAW_AT(n), 4, raw_at);
	put(g_good, RAW_SIZE(n), 4, raw_size);
	put(g_good, FLAGS(n), 4, flags);
}

static void make_good(void)
{
	memset(g_good, 0xcc, sizeof(g_good));
	memset(g_good, 0, HEADERS);
	put(g_good, 0, 2, 0x5a4d);
	put(g_good, 0x3c, 4, NT);
	put(g_good, NT, 4, 0x4550);
	put(g_good, MACHINE, 2, 0x8664);
	put(g_good, SECTIONS, 2, 3);
	put(g_good, OPT_BYTES, 2, OPT_SIZE);
	put(g_good, COFF_FLAGS, 2, 0x22);
	put(g_good, OPT, 2, 0x20b);
	put(g_good, ENTRY, 4, 0x1000);
	put(g_good, BASE_LOW, 4, 0x40000000);
	put(g_good, BASE_LOW + 4, 4, 1);
	put(g_good, SECTION_ALIGN, 4, 0x1000);
	put(g_good, FILE_ALIGN, 4, 0x200);
	put(g_good, OPT + 40, 2, 6);  /* system 6.0 */
	put(g_good, OPT + 48, 2, 6);  /* subsystem 6.0 */
	put(g_good, IMAGE_BYTES, 4, 0x4000);
	put(g_good, HEADER_BYTES, 4, HEADERS);
	put(g_good, OPT + 68, 2, 3);  /* console */
	put(g_good, OPT + 72, 4, 0x100000);
	put(g_good, OPT + 80, 4, 0x1000);
	put(g_good, OPT + 88, 4, 0x100000);
	put(g_good, OPT + 96, 4, 0x1000);
	put(g_good, DIRECTORIES, 4, 16);
	row(0, ".text", 0x1000, 0x400, 0x400, 0x400, 0x60000020);
	row(1, ".data", 0x2000, 0x300, 0x800, 0x400, 0xc0000040);
	row(2, ".rdata", 0x3000, 0x200, 0xc00, 0x200, 0x40000040);
}

static const struct variant g_variants[] = {
	{ "as it should be", { { 0 } }, 0 },
	/* where the data of a section is */
	{ "length of the data is not aligned", { { RAW_SIZE(1), 4, 0x238 } }, 0 },
	{ "length of the last data is not aligned", { { RAW_SIZE(2), 4, 0x8c } }, 0 },
	{ "place of the data is not aligned", { { RAW_AT(1), 4, 0x810 } }, 0 },
	{ "data in another order", { { RAW_AT(0), 4, 0x800 }, { RAW_AT(1), 4, 0x400 } }, 0 },
	{ "two sections with the same data", { { RAW_AT(1), 4, 0x400 } }, 0 },
	{ "data in the headers", { { RAW_AT(1), 4, 0x200 }, { RAW_SIZE(1), 4, 0x200 } }, 0 },
	{ "data from the start of the file", { { RAW_AT(1), 4, 0 }, { RAW_SIZE(1), 4, 0x200 } }, 0 },
	{ "place of data without a length", { { RAW_AT(1), 4, 0x900 }, { RAW_SIZE(1), 4, 0 } }, 0 },
	{ "place outside of the file without a length", { { RAW_AT(1), 4, 0x90000 }, { RAW_SIZE(1), 4, 0 } }, 0 },
	{ "file ends in the last data", { { 0 } }, 0xd00 },
	{ "file ends where the unaligned data does", { { RAW_SIZE(2), 4, 0x8c } }, 0xc8c },
	{ "file ends in the middle data", { { 0 } }, 0xa00 },
	{ "file ends before the last data", { { 0 } }, 0xc00 },
	{ "data behind the file", { { RAW_AT(2), 4, 0x1000 } }, 0 },
	{ "more data than room", { { RAW_SIZE(1), 4, 0x400 }, { VSIZE(1), 4, 0x100 } }, 0 },
	/* where the sections are in memory */
	{ "no size in memory", { { VSIZE(1), 4, 0 } }, 0 },
	{ "no size at all", { { VSIZE(1), 4, 0 }, { RAW_SIZE(1), 4, 0 } }, 0 },
	{ "a gap between sections", { { VA(1), 4, 0x3000 }, { VA(2), 4, 0x4000 }, { IMAGE_BYTES, 4, 0x5000 } }, 0 },
	{ "sections overlap", { { VSIZE(0), 4, 0x1800 } }, 0 },
	{ "sections in another order", { { VA(1), 4, 0x3000 }, { VA(2), 4, 0x2000 } }, 0 },
	{ "section is not aligned", { { VA(2), 4, 0x3200 } }, 0 },
	{ "first section is not behind the headers", { { VA(0), 4, 0x2000 }, { VA(1), 4, 0x3000 }, { VA(2), 4, 0x4000 }, { IMAGE_BYTES, 4, 0x5000 } }, 0 },
	{ "last section ends behind the image", { { VSIZE(2), 4, 0x1200 } }, 0 },
	{ "image is larger than its sections", { { IMAGE_BYTES, 4, 0x6000 } }, 0 },
	{ "image is smaller than its sections", { { IMAGE_BYTES, 4, 0x3000 } }, 0 },
	{ "image is not aligned", { { IMAGE_BYTES, 4, 0x3200 } }, 0 },
	{ "no sections", { { SECTIONS, 2, 0 } }, 0 },
	{ "no sections, small image", { { SECTIONS, 2, 0 }, { IMAGE_BYTES, 4, 0x1000 }, { ENTRY, 4, 0 } }, 0 },
	/* where it begins */
	{ "begins nowhere", { { ENTRY, 4, 0 } }, 0 },
	{ "begins in the headers", { { ENTRY, 4, 0x200 } }, 0 },
	{ "begins in the data", { { ENTRY, 4, 0x2010 } }, 0 },
	{ "begins behind the data of its section", { { ENTRY, 4, 0x1800 } }, 0 },
	{ "begins at the end of the image", { { ENTRY, 4, 0x4000 } }, 0 },
	{ "begins far away", { { ENTRY, 4, 0x90000 } }, 0 },
	{ "nothing can be run", { { FLAGS(0), 4, 0x40000040 } }, 0 },
	/* alignment and headers */
	{ "file aligned to 0x1000", { { FILE_ALIGN, 4, 0x1000 } }, 0 },
	{ "file aligned to 0x10", { { FILE_ALIGN, 4, 0x10 } }, 0 },
	{ "file aligned to 0x300", { { FILE_ALIGN, 4, 0x300 } }, 0 },
	{ "file aligned to nothing", { { FILE_ALIGN, 4, 0 } }, 0 },
	{ "sections aligned to 0x2000", { { SECTION_ALIGN, 4, 0x2000 } }, 0 },
	{ "sections aligned to 0x800", { { SECTION_ALIGN, 4, 0x800 } }, 0 },
	{ "sections aligned to less than the file", { { SECTION_ALIGN, 4, 0x1000 }, { FILE_ALIGN, 4, 0x2000 } }, 0 },
	{ "headers are longer", { { HEADER_BYTES, 4, 0x600 } }, 0 },
	{ "headers are not aligned", { { HEADER_BYTES, 4, 0x410 } }, 0 },
	{ "headers are too short", { { HEADER_BYTES, 4, 0x100 } }, 0 },
	{ "headers of no length", { { HEADER_BYTES, 4, 0 } }, 0 },
	{ "headers as long as the image", { { HEADER_BYTES, 4, 0x4000 } }, 0 },
	{ "17 directories", { { DIRECTORIES, 4, 17 } }, 0 },
	{ "many directories", { { DIRECTORIES, 4, 0x10000 } }, 0 },
	{ "2 directories", { { DIRECTORIES, 4, 2 } }, 0 },
	{ "a directory outside of the image", { { DIRECTORY(3), 4, 0x90000 }, { DIRECTORY(3) + 4, 4, 0x100 } }, 0 },
	{ "a directory that is too long", { { DIRECTORY(1), 4, 0x3000 }, { DIRECTORY(1) + 4, 4, 0x90000 } }, 0 },
	{ "relocations outside of the image", { { DIRECTORY(5), 4, 0x90000 }, { DIRECTORY(5) + 4, 4, 0x100 } }, 0 },
	{ "certificates outside of the file", { { DIRECTORY(4), 4, 0x90000 }, { DIRECTORY(4) + 4, 4, 0x100 } }, 0 },
	{ "shorter optional header", { { OPT_BYTES, 2, 0xe0 } }, 0 },
	{ "base is not aligned", { { BASE_LOW, 4, 0x40001000 } }, 0 },
	{ "base is zero", { { BASE_LOW, 4, 0 }, { BASE_LOW + 4, 4, 0 } }, 0 },
	{ "base in the kernel", { { BASE_LOW + 4, 4, 0xffff8000 } }, 0 },
	{ "for 32-bit processors", { { MACHINE, 2, 0x14c } }, 0 },
	{ "for an unknown processor", { { MACHINE, 2, 0x1234 } }, 0 },
	{ "not marked as executable", { { COFF_FLAGS, 2, 0x20 } }, 0 },
	{ "unknown kind of optional header", { { OPT, 2, 0x107 } }, 0 },
	{ "a wrong mark", { { NT, 4, 0x4551 } }, 0 },
	{ "not a program at all", { { 0, 2, 0x1234 } }, 0 },
	{ "headers far away", { { 0x3c, 4, 0x90000 } }, 0 },
	{ "headers at the end of the file", { { 0x3c, 4, 0xff0 } }, 0 },
	{ "a very short file", { { 0 } }, 0x30 },
	{ "a file without its headers", { { 0 } }, 0xa0 },
	{ "for systems of the future", { { OPT + 40, 2, 99 }, { OPT + 48, 2, 99 } }, 0 },
	{ "for no subsystem", { { OPT + 68, 2, 0 } }, 0 },
};

/* A part of the image in memory, to see where its data came from */
static void show(uint64_t section, const char *what)
{
	uint64_t base = 0, size = 0;
	const uint32_t st = CALL("NtMapViewOfSection", section, UINT64_MAX, PTR(&base), 0, 0, 0, PTR(&size), 1, 0, 2);
	const uint8_t *view = (const uint8_t *)(uintptr_t)base;

	if (st >> 31) {
		say("  %s: map %08x", what, st);
		return;
	}
	say("  %s: %llx bytes, first section %02x%02x and %02x%02x, second %02x%02x, %02x%02x and %02x%02x, third %02x%02x and %02x%02x", what,
	    (unsigned long long)size, view[0x1000], view[0x1001], view[0x1200], view[0x1201], view[0x2000], view[0x2001], view[0x2200], view[0x2201], view[0x2240],
	    view[0x2241], view[0x3000], view[0x3001], view[0x3090], view[0x3091]);
	CALL("NtUnmapViewOfSection", UINT64_MAX, base);
}

int main(int argc, char **argv)
{
	uint32_t i, k, st;

	if (!begin_test(argc, argv))
		return 1;
	make_good();
	for (i = HEADERS; i < FILE_BYTES; i += 2) { /* each place says where in the file it is */
		g_good[i] = (uint8_t)(i >> 4);
		g_good[i + 1] = (uint8_t)(i & 0xff);
	}
	for (i = 0; i < sizeof(g_variants) / sizeof(*g_variants); i++) {
		const struct variant *v = &g_variants[i];
		const uint32_t bytes = v->file_bytes ? v->file_bytes : FILE_BYTES;
		struct nt_iosb io = { 0 };
		uint64_t file, section = 0;
		int64_t from = 0;
		char name[40];

		memcpy(g_now, g_good, sizeof(g_now));
		for (k = 0; k < 5 && v->change[k].bytes; k++)
			put(g_now, v->change[k].at, v->change[k].bytes, v->change[k].value);
		snprintf(name, sizeof(name), "gb-image-rules-%u.exe", i); /* the last one may still be in use */
		test_folder(g_path, sizeof(g_path) / 2, name);
		file = open_path(g_path, FILE_ALL_, 7, 5 /* overwrite or create */, SYNC_NONALERT | DELETE_ON_CLOSE, &st);
		CALL("NtWriteFile", file, 0, 0, 0, PTR(&io), PTR(g_now), bytes, PTR(&from), 0);
		if (st >> 31 || io.info != bytes) {
			printf("the file cannot be written: %08x\n", st);
			return 1;
		}
		st = CALL("NtCreateSection", PTR(&section), 0xF001F, 0, 0, 2, IMAGE, file);
		say("%s: %08x", v->what, st);
		if (section)
			show(section, "in memory");
		CALL("NtClose", section);
		CALL("NtClose", file);
	}
	return end_test("image_rules");
}
