// SPDX-License-Identifier: GPL-2.0-only
/*
 * What NtQueryVirtualMemory calls one region in a program file that is mapped, before and after pages were written or
 * their protection was changed and changed back. Start code of programs unlocks one region and writes all over it.
 *
 * Runs on Windows 11, where it prints the expected file, and as the same Windows program under gbexec: only it maps
 * program files as they run.
 */
#include <windows.h>

#include "../common/nt_compare.h"

#define PAGE       0x1000U
#define SELF       (~0ULL)
#define IMAGE_SECTION  0x01000000U

#define READONLY   0x02U
#define READWRITE  0x04U
#define WRITECOPY  0x08U
#define EXECUTE    0x10U
#define X_READ     0x20U
#define X_READWRITE 0x40U
#define X_WRITECOPY 0x80U

#define DELETE_ON_CLOSE 0x1000U

struct region {
	uint64_t base, allocation;
	uint32_t allocation_protect, partition;
	uint64_t size;
	uint32_t state, protect, type, pad;
};

static uint64_t g_base, g_pages;

static uint32_t ask(uint64_t at, struct region *r)
{
	uint64_t got = 0;

	memset(r, 0, sizeof(*r));
	return CALL("NtQueryVirtualMemory", SELF, at, 0, PTR(r), sizeof(*r), PTR(&got));
}

/* All regions of the allocation */
static void show(const char *what)
{
	uint64_t at = g_base, end = g_base + g_pages * PAGE;
	struct region r;

	say("%s", what);
	while (at < end) {
		uint32_t st = ask(at, &r);

		if (st || !r.size) {
			say("  page %u -> %08x", (uint32_t)((at - g_base) / PAGE), st);
			return;
		}
		say("  page %2u: %u pages, state %x, protection %02x, type %x, first protection %02x%s", (uint32_t)((at - g_base) / PAGE),
		    (uint32_t)(r.size / PAGE), r.state, r.protect, r.type, r.allocation_protect,
		    r.allocation == g_base ? "" : ", another allocation");
		at = r.base + r.size;
	}
}

static void show_at(uint32_t offset)
{
	struct region r;
	uint32_t st = ask(g_base + offset, &r);

	say("asked at %x -> %08x from %x, %u pages, protection %02x", offset, st, (uint32_t)(r.base - g_base), (uint32_t)(r.size / PAGE),
	    r.protect);
}

static void protect(uint32_t page, uint32_t count, uint32_t rights)
{
	uint64_t at = g_base + page * PAGE, size = (uint64_t)count * PAGE;
	uint32_t old = 0, st = CALL("NtProtectVirtualMemory", SELF, PTR(&at), PTR(&size), rights, PTR(&old));
	char what[100];

	snprintf(what, sizeof(what), "pages %u to %u get %02x -> %08x, had %02x", page, page + count - 1, rights, st, old);
	show(what);
}

static void write_to(uint32_t page)
{
	char what[40];

	((volatile uint8_t *)(uintptr_t)g_base)[page * PAGE + 8] = 7;
	snprintf(what, sizeof(what), "page %u written", page);
	show(what);
}

static void map_view(const char *what, uint64_t section, uint32_t rights)
{
	uint64_t size = 0;
	uint32_t st;

	g_base = 0;
	st = CALL("NtMapViewOfSection", section, SELF, PTR(&g_base), 0, 0, 0, PTR(&size), 1, 0, rights);
	g_pages = size / PAGE;
	say("== %s, view %02x -> %08x, %u pages", what, rights, st, (uint32_t)g_pages);
	if (!(st >> 31))
		show("new");
}

static void unmap_view(void)
{
	CALL("NtUnmapViewOfSection", SELF, g_base);
}

static uint64_t section_of(uint64_t file, uint32_t rights, uint32_t kind)
{
	uint64_t section = 0, size = file ? 0 : 12 * PAGE;
	uint32_t st = CALL("NtCreateSection", PTR(&section), 0xF001F, 0, file ? 0 : PTR(&size), rights, kind, file);

	if (st >> 31)
		say("section -> %08x", st);
	return section;
}

/* A program file: headers, code, two read-only sections, written data with and without bytes in the file, read-only data */
#define NT       0x80U
#define COFF     (NT + 4)
#define OPT      (NT + 24)
#define OPT_SIZE 240U
#define ROW(n)   (OPT + OPT_SIZE + (n) * 40)

static uint8_t g_image[15 * PAGE];

static void put(uint32_t at, uint32_t bytes, uint32_t value)
{
	memcpy(g_image + at, &value, bytes);
}

static void row(uint32_t n, const char *name, uint32_t first, uint32_t pages, uint32_t raw_pages, uint32_t flags)
{
	memcpy(g_image + ROW(n), name, strlen(name));
	put(ROW(n) + 8, 4, pages * PAGE);
	put(ROW(n) + 12, 4, first * PAGE);
	put(ROW(n) + 16, 4, raw_pages * PAGE);
	put(ROW(n) + 20, 4, raw_pages ? first * PAGE : 0);
	put(ROW(n) + 36, 4, flags);
}

static void make_image(void)
{
	put(0, 2, 0x5a4d);
	put(0x3c, 4, NT);
	put(NT, 4, 0x4550);
	put(COFF, 2, 0x8664);
	put(COFF + 2, 2, 7);
	put(COFF + 16, 2, OPT_SIZE);
	put(COFF + 18, 2, 0x22);
	put(OPT, 2, 0x20b);
	put(OPT + 16, 4, PAGE);
	put(OPT + 24, 4, 0x40000000);
	put(OPT + 28, 4, 3);
	put(OPT + 32, 4, PAGE);
	put(OPT + 36, 4, PAGE);
	put(OPT + 40, 2, 6);
	put(OPT + 48, 2, 6);
	put(OPT + 56, 4, 20 * PAGE);
	put(OPT + 60, 4, PAGE);
	put(OPT + 68, 2, 3);
	put(OPT + 72, 4, 0x100000);
	put(OPT + 80, 4, 0x1000);
	put(OPT + 88, 4, 0x100000);
	put(OPT + 96, 4, 0x1000);
	put(OPT + 108, 4, 16);
	row(0, ".text", 1, 3, 3, 0x60000020);
	row(1, ".rdata", 4, 4, 4, 0x40000040);
	row(2, ".more", 8, 2, 2, 0x40000040);
	row(3, ".data", 10, 4, 4, 0xc0000040);
	row(4, ".bss", 14, 3, 0, 0xc0000080);
	row(5, ".both", 17, 2, 0, 0xe0000020);
	row(6, ".last", 19, 1, 0, 0x40000040);
}

static void program_file(uint64_t file)
{
	uint64_t section = section_of(file, READONLY, IMAGE_SECTION);

	map_view("program file, section 02", section, READONLY);
	unmap_view();
	CALL("NtClose", section);

	section = section_of(file, EXECUTE, IMAGE_SECTION);
	map_view("program file, section 10", section, X_WRITECOPY);
	show_at(0x5010);
	write_to(11);
	write_to(15);
	write_to(17);
	protect(5, 1, READWRITE);
	write_to(5);
	protect(5, 1, READONLY);
	protect(4, 6, READWRITE);
	write_to(8);
	protect(4, 6, READONLY);
	protect(2, 1, X_READWRITE);
	write_to(2);
	protect(2, 1, X_READ);
	protect(10, 4, READONLY);
	protect(10, 4, READWRITE);
	protect(10, 4, WRITECOPY);
	unmap_view();
	CALL("NtClose", section);
}

int main(int argc, char **argv)
{
	uint16_t path[300];
	struct nt_iosb io = { 0 };
	uint64_t file, at = 0;

	if (!begin_test(argc, argv))
		return 1;
	make_image();
	test_folder(path, 300, "gb-image-regions.exe");
	file = open_path(path, 0x001F01FF, 7, 5, SYNC_NONALERT | DELETE_ON_CLOSE, NULL);
	CALL("NtWriteFile", file, 0, 0, 0, PTR(&io), PTR(g_image), 14 * PAGE, PTR(&at), 0);
	program_file(file);
	CALL("NtClose", file);
	return end_test("image_regions");
}
