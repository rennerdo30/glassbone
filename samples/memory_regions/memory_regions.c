// SPDX-License-Identifier: GPL-2.0-only
/*
 * What NtQueryVirtualMemory calls one region: how far it goes over the parts of private memory, of views of files and of
 * the page file, before and after pages were written or their protection was changed and changed back.
 *
 * Runs on Windows 11, where it prints the expected file, and against glassbone.ko (see nt_compare.h).
 */
#include "../common/nt_compare.h"

#define PAGE       0x1000U
#define SELF       (~0ULL)
#define COMMIT     0x1000U
#define RESERVE    0x2000U
#define RELEASE    0x8000U
#define COMMIT_SECTION 0x08000000U

#define NOACCESS   0x01U
#define READONLY   0x02U
#define READWRITE  0x04U
#define WRITECOPY  0x08U
#define X_READ     0x20U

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

static void allocate(uint32_t page, uint32_t count, uint32_t how, uint32_t rights)
{
	uint64_t at = g_base ? g_base + page * PAGE : 0, size = (uint64_t)count * PAGE;
	uint32_t st = CALL("NtAllocateVirtualMemory", SELF, PTR(&at), 0, PTR(&size), how, rights);
	char what[80];

	if (!g_base) {
		g_base = at;
		g_pages = count;
	}
	snprintf(what, sizeof(what), "%u pages at %u allocated, %x, %02x -> %08x", count, page, how, rights, st);
	show(what);
}

static void private_memory(void)
{
	uint64_t size;

	say("== private memory");
	g_base = 0;
	allocate(0, 16, RESERVE | COMMIT, READWRITE);
	protect(4, 2, READONLY);
	show_at(0x2123);
	show_at(0x5fff);
	write_to(9);
	protect(4, 2, READWRITE);
	protect(0, 16, X_READ);
	protect(7, 1, NOACCESS);
	protect(7, 1, X_READ);
	size = 0;
	CALL("NtFreeVirtualMemory", SELF, PTR(&g_base), PTR(&size), RELEASE);

	g_base = 0;
	allocate(0, 16, RESERVE, READWRITE);
	allocate(2, 4, COMMIT, READWRITE);
	allocate(8, 2, COMMIT, READWRITE);
	allocate(6, 2, COMMIT, READWRITE);
	allocate(10, 1, COMMIT, READONLY);
	size = 0;
	CALL("NtFreeVirtualMemory", SELF, PTR(&g_base), PTR(&size), RELEASE);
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

/* Which pages of the view have written to the section */
static void seen_elsewhere(uint64_t section)
{
	uint64_t other = 0, size = 0;
	uint32_t st = CALL("NtMapViewOfSection", section, SELF, PTR(&other), 0, 0, 0, PTR(&size), 1, 0, READONLY), i;

	say("another view -> %08x", st);
	for (i = 0; !(st >> 31) && i < size / PAGE; i++)
		if (((volatile uint8_t *)(uintptr_t)other)[i * PAGE + 8])
			say("  page %u is written there", i);
	CALL("NtUnmapViewOfSection", SELF, other);
}

static void views(const char *what, uint64_t section)
{
	map_view(what, section, READONLY);
	protect(4, 2, WRITECOPY);
	write_to(4);
	protect(4, 2, READONLY);
	protect(3, 5, WRITECOPY);
	unmap_view();

	map_view(what, section, WRITECOPY);
	write_to(3);
	write_to(4);
	protect(2, 6, READONLY);
	protect(2, 6, WRITECOPY);
	show_at(0x3010);
	unmap_view();

	map_view(what, section, READWRITE);
	write_to(3);
	protect(3, 1, READONLY);
	protect(3, 1, READWRITE);
	protect(6, 2, WRITECOPY);
	write_to(6);
	protect(6, 2, READWRITE);
	write_to(7);
	seen_elsewhere(section);
	unmap_view();
}

static uint8_t g_text[12 * PAGE];

int main(int argc, char **argv)
{
	uint16_t path[300];
	struct nt_iosb io = { 0 };
	uint64_t file, section, at = 0;

	if (!begin_test(argc, argv))
		return 1;

	private_memory();

	section = section_of(0, READWRITE, COMMIT_SECTION);
	views("page file", section);
	CALL("NtClose", section);

	test_folder(path, 300, "gb-memory-regions.bin");
	file = open_path(path, 0x001F01FF, 7, 5, SYNC_NONALERT | DELETE_ON_CLOSE, NULL);
	CALL("NtWriteFile", file, 0, 0, 0, PTR(&io), PTR(g_text), 12 * PAGE, PTR(&at), 0);
	section = section_of(file, READWRITE, COMMIT_SECTION);
	views("file", section);
	CALL("NtClose", section);
	CALL("NtClose", file);
	return end_test("memory_regions");
}
