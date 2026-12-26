// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtProtectVirtualMemory of the calling process: which rights a mapped view and ordinary memory
 * accept, and that PAGE_WRITECOPY gives a view its own copy of a page. The expected results were
 * measured on Windows 11.
 * cc -O2 -Wall -Wextra -I../../include -o view_protect view_protect.c
 */
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define SUCCESS              0x00000000U
#define INVALID_PARAMETER    0xC000000DU
#define CONFLICTING_ADDRESS  0xC0000018U
#define NOT_COMMITTED        0xC000002DU
#define INVALID_PAGE_PROTECT 0xC0000045U
#define SECTION_PROTECTION   0xC000004EU
#define INVALID_PARAMETER_4  0xC00000F2U

#define NOACCESS             0x01U
#define READONLY             0x02U
#define READWRITE            0x04U
#define WRITECOPY            0x08U
#define EXECUTE_READWRITE    0x40U
#define GUARD                0x100U

#define SECTION_ALL_ACCESS   0x000F001FU
#define SEC_COMMIT           0x08000000U
#define VIEW_UNMAP           2U
#define FILE_GENERIC_ALL     0x001F01FFU
#define FILE_SHARE_ALL       7U
#define FILE_OPEN_IF         3U
#define FILE_NON_DIRECTORY   0x40U
#define SELF                 UINT64_MAX

#define PAGE                 4096U
#define PAGES                16U
#define UNIT                 0x10000U
#define UNTOUCHED            0x77U
#define PTR(x)               ((uint64_t)(uintptr_t)(x))

struct ustr {
	uint16_t length, maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct obj_attr {
	uint32_t length, pad;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes, pad2;
	uint64_t security, quality;
};

struct basic_info {
	uint64_t base, allocation;
	uint32_t allocation_protect, partition;
	uint64_t size;
	uint32_t state, protect, type, pad;
};

static int g_fd, g_pass, g_fail;
static sigjmp_buf g_fault;

#define CHECK(cond, ...) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL: " __VA_ARGS__); \
		fputc('\n', stderr); \
	} \
} while (0)

#define CALL(name, ...) service((name), (uint64_t[GB_SERVICE_MAX_ARGS]){ __VA_ARGS__ })

static uint32_t service(const char *name, const uint64_t *args)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call call = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return UINT32_MAX;
	call.service = (uint32_t)lookup.service;
	memcpy(call.args, args, sizeof(call.args));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call) ? UINT32_MAX : (uint32_t)call.nt_status;
}

static void close_handle(uint64_t handle)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = handle };

	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static void on_fault(int signal)
{
	(void)signal;
	siglongjmp(g_fault, 1);
}

static int put_byte(volatile uint8_t *at, uint8_t value)
{
	if (sigsetjmp(g_fault, 1))
		return 0;
	*at = value;
	return 1;
}

static uint32_t protect(const void *at, uint64_t size, uint32_t wanted, uint32_t *old)
{
	uint64_t base = PTR(at);

	*old = UNTOUCHED;
	return CALL("NtProtectVirtualMemory", SELF, PTR(&base), PTR(&size), wanted, PTR(old));
}

static uint32_t reported(const void *at)
{
	struct basic_info info = { 0 };
	uint64_t got = 0;

	CALL("NtQueryVirtualMemory", SELF, PTR(at), 0, PTR(&info), sizeof(info), PTR(&got));
	return info.protect;
}

static uint64_t open_file(const char *path)
{
	uint16_t wide[128];
	struct ustr name = { .buffer = wide };
	struct obj_attr attributes = { .length = sizeof(attributes), .name = &name };
	uint64_t status[2] = { 0 }, handle = 0;
	size_t i;

	for (i = 0; path[i]; i++)
		wide[i] = (uint8_t)path[i];
	name.length = name.maximum_length = (uint16_t)(i * 2);
	return CALL("NtCreateFile", PTR(&handle), FILE_GENERIC_ALL, PTR(&attributes), PTR(status), 0, 0,
		    FILE_SHARE_ALL, FILE_OPEN_IF, FILE_NON_DIRECTORY) == SUCCESS ? handle : 0;
}

static void put_file(uint64_t file, int64_t offset, uint8_t value)
{
	uint64_t status[2] = { 0 };

	CALL("NtWriteFile", file, 0, 0, 0, PTR(status), PTR(&value), 1, PTR(&offset), 0);
}

static int get_file(uint64_t file, int64_t offset)
{
	uint64_t status[2] = { 0 };
	uint8_t value = 0;

	return CALL("NtReadFile", file, 0, 0, 0, PTR(status), PTR(&value), 1, PTR(&offset), 0) == SUCCESS ?
	       value : -1;
}

static uint8_t *map(uint64_t section, uint32_t rights)
{
	uint64_t base = 0, size = 0;

	return CALL("NtMapViewOfSection", section, SELF, PTR(&base), 0, 0, 0, PTR(&size), VIEW_UNMAP, 0,
		    rights) == SUCCESS ? (uint8_t *)(uintptr_t)base : NULL;
}

static uint64_t make_section(uint64_t file)
{
	uint64_t section = 0, size = PAGES * PAGE;

	return CALL("NtCreateSection", PTR(&section), SECTION_ALL_ACCESS, 0, PTR(&size), EXECUTE_READWRITE,
		    SEC_COMMIT, file) == SUCCESS ? section : 0;
}

/* Every kind of view against every protection */
static void test_rights_of_views(uint64_t file)
{
	static const uint32_t wanted[] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 };
	static const struct {
		uint32_t rights;
		const char *results; /* r: refused, n: not writable, s: shared write, c: write to a copy */
	} views[] = {
		{ 0x02, "nnrcrrrr" }, { 0x04, "nnscrrrr" }, { 0x08, "nnrcrrrr" },
		{ 0x20, "nnrcnnrc" }, { 0x40, "nnscnnsc" }, { 0x80, "nnrcnnrc" },
	};
	uint64_t section = make_section(file);
	size_t i, k;

	CHECK(section, "create a section");
	for (i = 0; i < sizeof(views) / sizeof(views[0]); i++) {
		for (k = 0; k < sizeof(wanted) / sizeof(wanted[0]); k++) {
			uint8_t *view = map(section, views[i].rights), *other = map(section, READWRITE);
			const char expected = views[i].results[k];
			uint32_t old = 0, st;
			int wrote;

			if (!view || !other) {
				CHECK(0, "map with 0x%x", views[i].rights);
				continue;
			}
			other[PAGE] = 'o';
			st = protect(view + PAGE, PAGE, wanted[k], &old);
			CHECK(st == (expected == 'r' ? SECTION_PROTECTION : SUCCESS) &&
			      old == (expected == 'r' ? NOACCESS : views[i].rights) &&
			      reported(view + PAGE) == (expected == 'r' ? views[i].rights : wanted[k]),
			      "%s view 0x%x to 0x%x: 0x%x, before 0x%x, now 0x%x", file ? "file" : "memory",
			      views[i].rights, wanted[k], st, old, reported(view + PAGE));
			if (expected != 'r') {
				wrote = put_byte(view + PAGE, 'w');
				CHECK(wrote == (expected != 'n') && (other[PAGE] == 'w') == (expected == 's'),
				      "%s view 0x%x to 0x%x: write %d, the other view has %c",
				      file ? "file" : "memory", views[i].rights, wanted[k], wrote, other[PAGE]);
			}
			CALL("NtUnmapViewOfSection", SELF, PTR(view));
			CALL("NtUnmapViewOfSection", SELF, PTR(other));
		}
	}
	close_handle(section);
}

/* What a database engine does: pages of a file view turned to copy-on-write one by one */
static void test_copies_of_a_file(uint64_t file, uint32_t rights)
{
	uint64_t section = make_section(file);
	uint8_t *view = map(section, rights), *other = map(section, rights);
	uint32_t old = 0, i;

	CHECK(view && other, "map the file twice with 0x%x", rights);
	if (!view || !other)
		return;
	for (i = 0; i < PAGES; i++)
		put_file(file, (int64_t)i * PAGE, 'f');
	CHECK(protect(view + 3 * PAGE, 2 * PAGE, WRITECOPY, &old) == SUCCESS && put_byte(view + 3 * PAGE, 'a'),
	      "change two pages, write one");
	CHECK(view[3 * PAGE] == 'a' && other[3 * PAGE] == 'f' && get_file(file, 3 * PAGE) == 'f',
	      "the write stays in this view: %c, other %c, file %c", view[3 * PAGE], other[3 * PAGE],
	      get_file(file, 3 * PAGE));
	CHECK(protect(view + 3 * PAGE, PAGE, READONLY, &old) == SUCCESS && !put_byte(view + 3 * PAGE, 'x') &&
	      view[3 * PAGE] == 'a', "read only again keeps the copy");
	for (i = 2; i < 6; i++)
		put_file(file, (int64_t)i * PAGE, 'n');
	CHECK(view[2 * PAGE] == 'n' && view[3 * PAGE] == 'a' && view[4 * PAGE] == 'n' && view[5 * PAGE] == 'n' &&
	      other[3 * PAGE] == 'n', "only the copied page misses a write to the file: %c%c%c%c, other %c",
	      view[2 * PAGE], view[3 * PAGE], view[4 * PAGE], view[5 * PAGE], other[3 * PAGE]);
	CHECK(protect(view + 3 * PAGE, PAGE, WRITECOPY, &old) == SUCCESS && old == READONLY &&
	      view[3 * PAGE] == 'a' && view[3 * PAGE + 1] == 0 && put_byte(view + 3 * PAGE + 1, 'b') &&
	      view[3 * PAGE] == 'a', "a second change goes on with the copy");
	CHECK(other[3 * PAGE + 1] == 0 && get_file(file, 3 * PAGE + 1) == 0, "and stays in this view too");
	CALL("NtUnmapViewOfSection", SELF, PTR(view));
	view = map(section, rights);
	CHECK(view && view[3 * PAGE] == 'n', "a new view starts with the file's content");
	CALL("NtUnmapViewOfSection", SELF, PTR(view));
	CALL("NtUnmapViewOfSection", SELF, PTR(other));
	close_handle(section);
}

static int note(uint32_t op, void *base, uint64_t size, uint32_t rights)
{
	struct gb_private_vm record = { .base = PTR(base), .size = size, .op = op, .protect = rights };

	return ioctl(g_fd, GLASSBONE_IOC_PRIVATE_VM, &record);
}

/* Memory as the loader hands it out: a Linux mapping and its private record */
static uint8_t *allocate(uint8_t *at, uint64_t size, int host, uint32_t op, uint32_t rights)
{
	uint8_t *base = mmap(at, size, host, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

	return base != MAP_FAILED && !note(op, base, size, rights) ? base : NULL;
}

static void test_ordinary_memory(void)
{
	static const struct {
		uint32_t wanted, status, old, now;
	} cases[] = {
		{ 0x000, INVALID_PAGE_PROTECT, UNTOUCHED, 0x04 }, { 0x01, SUCCESS, 0x04, 0x01 },
		{ 0x002, SUCCESS, 0x01, 0x02 }, { 0x04, SUCCESS, 0x02, 0x04 },
		{ 0x008, INVALID_PARAMETER_4, NOACCESS, 0x04 }, { 0x10, SUCCESS, 0x04, 0x10 },
		{ 0x020, SUCCESS, 0x10, 0x20 }, { 0x40, SUCCESS, 0x20, 0x40 },
		{ 0x080, INVALID_PARAMETER_4, NOACCESS, 0x40 }, { 0x104, SUCCESS, 0x40, 0x104 },
		{ 0x101, INVALID_PAGE_PROTECT, UNTOUCHED, 0x104 }, { 0x04, SUCCESS, 0x104, 0x04 },
		{ 0x108, INVALID_PARAMETER_4, NOACCESS, 0x04 }, { 0x06, INVALID_PAGE_PROTECT, UNTOUCHED, 0x04 },
		{ 0x204, SUCCESS, 0x04, 0x04 }, { 0x1000, INVALID_PAGE_PROTECT, UNTOUCHED, 0x04 },
	};
	uint8_t *area = mmap(NULL, 6 * UNIT, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *one, *two, *held;
	uint32_t old = 0, st;
	uint64_t base, size;
	size_t i;

	area = (uint8_t *)((PTR(area) + UNIT - 1) & ~(uint64_t)(UNIT - 1));
	munmap(area, 5 * UNIT);
	one = allocate(area, UNIT, PROT_READ | PROT_WRITE, GB_PRIVATE_ALLOCATE, READWRITE);
	two = allocate(area + UNIT, UNIT, PROT_READ | PROT_WRITE, GB_PRIVATE_ALLOCATE, READWRITE);
	held = allocate(area + 3 * UNIT, UNIT, PROT_NONE, GB_PRIVATE_RESERVE, READWRITE);
	CHECK(one && two && held, "allocate memory");
	if (!one || !two || !held)
		return;
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		st = protect(one, PAGE, cases[i].wanted, &old);
		CHECK(st == cases[i].status && old == cases[i].old && reported(one) == cases[i].now,
		      "memory to 0x%x: 0x%x, before 0x%x, now 0x%x", cases[i].wanted, st, old, reported(one));
	}
	CHECK(protect(one, 0, READONLY, &old) == INVALID_PARAMETER && old == UNTOUCHED, "no bytes");
	base = PTR(one) + PAGE - 96;
	size = 200;
	CHECK(CALL("NtProtectVirtualMemory", SELF, PTR(&base), PTR(&size), READONLY, PTR(&old)) == SUCCESS &&
	      base == PTR(one) && size == 2 * PAGE && old == READWRITE && !put_byte(one + PAGE, 1) &&
	      put_byte(one + 2 * PAGE, 1), "whole pages change: base 0x%llx size 0x%llx",
	      (unsigned long long)base, (unsigned long long)size);
	CHECK(protect(held, PAGE, READONLY, &old) == NOT_COMMITTED && old == NOACCESS, "reserved memory");
	CHECK(protect(one, 2 * UNIT, READONLY, &old) == CONFLICTING_ADDRESS && old == NOACCESS,
	      "over two allocations");
	CHECK(protect(two, 2 * UNIT, READONLY, &old) == CONFLICTING_ADDRESS && put_byte(two, 1),
	      "with free memory behind, nothing changes");
	CHECK(protect(area + 2 * UNIT, PAGE, READONLY, &old) == CONFLICTING_ADDRESS, "free memory");
	CHECK(protect((void *)0xffff800000000000ULL, PAGE, READONLY, &old) == INVALID_PARAMETER &&
	      old == UNTOUCHED, "kernel memory");
	note(GB_PRIVATE_RELEASE, one, UNIT, 0);
	note(GB_PRIVATE_RELEASE, two, UNIT, 0);
	note(GB_PRIVATE_RELEASE, held, UNIT, 0);
	munmap(area, 5 * UNIT);
}

int main(void)
{
	static const uint32_t rights[] = { READONLY, READWRITE, WRITECOPY };
	struct sigaction action = { .sa_handler = on_fault };
	uint64_t file;
	uint8_t zero[PAGE] = { 0 };
	uint64_t status[2];
	int64_t offset;
	size_t i;

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}
	sigaction(SIGSEGV, &action, NULL);
	sigaction(SIGBUS, &action, NULL);
	file = open_file("\\??\\C:\\Windows\\Temp\\gb-view-protect.bin");
	CHECK(file, "create the test file");
	for (offset = 0; offset < PAGES * PAGE; offset += PAGE)
		CALL("NtWriteFile", file, 0, 0, 0, PTR(status), PTR(zero), PAGE, PTR(&offset), 0);

	test_ordinary_memory();
	test_rights_of_views(0);
	if (file) {
		test_rights_of_views(file);
		for (i = 0; i < sizeof(rights) / sizeof(rights[0]); i++) {
			for (offset = 0; offset < PAGES * PAGE; offset += PAGE)
				CALL("NtWriteFile", file, 0, 0, 0, PTR(status), PTR(zero), PAGE, PTR(&offset), 0);
			test_copies_of_a_file(file, rights[i]);
		}
		close_handle(file);
	}
	close(g_fd);
	printf("view_protect: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
