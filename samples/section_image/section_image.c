// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/section_image/section_image.c -o section_image
 * Run against /dev/glassbone. Fixtures contain data markers only. Never execute a view.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d, %s (last NTSTATUS %08x)\n", \
					    __LINE__, #x, last); exit(1); } } while (0)
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define IMAGE 0x01000000U
#define RELOCATED 0x40000003U
#define BAD_IMAGE 0xc000007bU
#define DENIED 0xc0000022U
#define READONLY 2U
#define SHARING 0xc0000043U
#define CANNOT_DELETE 0xc0000121U
#define MAPPED 0xc0000243U
#define SUPERSEDE 0U
#define OPEN 1U
#define OVERWRITE 4U
#define OVERWRITE_IF 5U
#define DELETE_AT_END 0x1000U
#define FILE_READ 0x100001U /* these with the right to wait */
#define FILE_WRITE 0x100002U
#define FILE_APPEND 0x100004U
#define FILE_DELETE 0x110000U
#define FILE_AS_POSSIBLE 0x02100000U
#define IMAGE_SIZE 0x4000U
#define RAW_SIZE 0x600U

static int dev, fixture;
static uint32_t last;
static char path[] = "/var/tmp/gbimage-XXXXXX";

static void cleanup(void)
{
	unlink(path);
}

static uint32_t service(const char *name, struct gb_service_call request)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	CHECK(ioctl(dev, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) == 0 && lookup.service >= 0);
	request.service = (uint32_t)lookup.service;
	CHECK(ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &request) == 0);
	return last = (uint32_t)request.nt_status;
}

static void drop(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	CHECK(ioctl(dev, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0);
}

static uint32_t try_open(uint32_t access, uint32_t disposition, uint32_t options, uint64_t *h)
{
	char name[100];
	uint16_t wide[100];
	uint64_t iosb[2];
	struct { uint16_t len, max; uint32_t pad; uint16_t *data; } us = { .data = wide };
	uint64_t oa[6] = { sizeof(oa), 0, PTR(&us), 0x40, 0, 0 };
	int n = snprintf(name, sizeof(name), "\\??\\Z:%s", path);

	CHECK(n > 0 && n < (int)sizeof(name));
	for (int i = 0; i <= n; i++)
		wide[i] = name[i] == '/' ? '\\' : name[i];
	us.len = 2 * n;
	us.max = 2 * (n + 1);
	*h = 0;
	return CALL("NtCreateFile", PTR(h), access, PTR(oa), PTR(iosb), 0, 0, 7, disposition, 0x60 | options);
}

static uint64_t open_nt(uint32_t access)
{
	uint64_t h;

	CHECK(try_open(access, OPEN, 0, &h) == 0 && h);
	return h;
}

static void put16(uint8_t *p, uint16_t x) { memcpy(p, &x, 2); }
static void put32(uint8_t *p, uint32_t x) { memcpy(p, &x, 4); }
static void put64(uint8_t *p, uint64_t x) { memcpy(p, &x, 8); }
static uint16_t get16(const uint8_t *p) { uint16_t x; memcpy(&x, p, 2); return x; }
static uint32_t get32(const uint8_t *p) { uint32_t x; memcpy(&x, p, 4); return x; }
static uint64_t get64(const uint8_t *p) { uint64_t x; memcpy(&x, p, 8); return x; }

static uint64_t preferred(int pe32)
{
	return pe32 ? 0x400000 : 0x140000000ULL;
}

static void make_image(uint8_t *buf, int pe32)
{
	uint8_t *nt = buf + 0x80, *opt = nt + 24;
	uint16_t optional_size = pe32 ? 224 : 240;
	uint8_t *row = opt + optional_size;

	memset(buf, 0, RAW_SIZE);
	memcpy(buf, "MZ", 2);
	put32(buf + 0x3c, 0x80);
	memcpy(nt, "PE", 2);
	put16(nt + 4, pe32 ? 0x14c : 0x8664);
	put16(nt + 6, 2);
	put16(nt + 20, optional_size);
	put16(nt + 22, pe32 ? 0x102 : 0x22);
	put16(opt, pe32 ? 0x10b : 0x20b);
	put32(opt + 4, 0x200);
	put32(opt + 16, 0x1010);
	put32(opt + 20, 0x1000);
	if (pe32) {
		put32(opt + 24, 0x3000);
		put32(opt + 28, preferred(pe32));
		put32(opt + 72, 0x120000);
		put32(opt + 76, 0x2000);
	} else {
		put64(opt + 24, preferred(pe32));
		put64(opt + 72, 0x120000);
		put64(opt + 80, 0x2000);
	}
	put32(opt + 32, 0x1000);
	put32(opt + 36, 0x200);
	put16(opt + 40, 10);
	put16(opt + 42, 1);
	put16(opt + 48, 6);
	put16(opt + 50, 2);
	put32(opt + 56, IMAGE_SIZE);
	put32(opt + 60, 0x200);
	put32(opt + 64, 0xc0ffee);
	put16(opt + 68, 3);
	put16(opt + 70, 0x140);
	put32(opt + optional_size - 132, 16);
	memcpy(row, ".text", 5);
	put32(row + 8, 0x300);
	put32(row + 12, 0x1000);
	put32(row + 16, 0x200);
	put32(row + 20, 0x200);
	put32(row + 36, 0x60000020);
	row += 40;
	memcpy(row, ".data", 5);
	put32(row + 8, 0x40);
	put32(row + 12, 0x3000);
	put32(row + 16, 0x200);
	put32(row + 20, 0x400);
	put32(row + 36, 0xc0000040);
	memcpy(buf + 0x210, "ENTRY", 5);
	memset(buf + 0x400, 0x53, 0x200);
}

static void write_image(const uint8_t *buf, uint32_t size)
{
	CHECK(ftruncate(fixture, size) == 0);
	CHECK(pwrite(fixture, buf, size, 0) == (ssize_t)size);
}

static uint32_t create(uint64_t f, uint32_t access, uint32_t attributes, uint64_t *section)
{
	return CALL("NtCreateSection", PTR(section), access, 0, 0, READONLY, attributes, f);
}

static uint32_t map(uint64_t h, uint64_t *base, uint64_t *size, uint32_t prot)
{
	return CALL("NtMapViewOfSection", h, UINT64_MAX, PTR(base), 0, 0, 0, PTR(size), 2, 0, prot);
}

static void unmap(uint64_t base)
{
	CHECK(CALL("NtUnmapViewOfSection", UINT64_MAX, base) == 0);
}

/* What Windows 11 says to others while a file is mapped as an image. Nothing of it changes the file. */
static void others_while_it_runs(void)
{
	uint8_t gone = 1;
	uint32_t posix = 3;
	uint64_t h, iosb[2];

	CHECK(try_open(FILE_WRITE, OPEN, 0, &h) == SHARING && !h);
	CHECK(try_open(FILE_AS_POSSIBLE, OPEN, 0, &h) == SHARING && !h);
	CHECK(try_open(FILE_READ, OVERWRITE, 0, &h) == SHARING && !h);
	CHECK(try_open(FILE_READ, OVERWRITE_IF, 0, &h) == SHARING && !h);
	CHECK(try_open(FILE_READ, SUPERSEDE, 0, &h) == MAPPED && !h);
	CHECK(try_open(FILE_DELETE, OPEN, DELETE_AT_END, &h) == CANNOT_DELETE && !h);
	CHECK(try_open(FILE_APPEND, OPEN, 0, &h) == 0);
	drop(h);
	CHECK(try_open(FILE_DELETE, OPEN, 0, &h) == 0);
	CHECK(CALL("NtSetInformationFile", h, PTR(iosb), PTR(&gone), 1, 13) == CANNOT_DELETE);
	CHECK(CALL("NtSetInformationFile", h, PTR(iosb), PTR(&posix), 4, 64) == CANNOT_DELETE);
	drop(h);
}

/* smss.exe makes sections with a name of all known DLLs, and every program opens them. */
static void named_images(void)
{
	static const uint16_t name[] = { '\\', 'g', 'b', '-', 'i', 'm', 'a', 'g', 'e' };
	struct { uint16_t len, max; uint32_t pad; const uint16_t *data; } us = { sizeof(name), sizeof(name), 0, name };
	uint64_t oa[6] = { sizeof(oa), 0, PTR(&us), 0x40, 0, 0 };
	uint64_t file, section = 0, again = 0, base = 0, size = 0;
	uint8_t raw[RAW_SIZE];
	uint32_t status;

	make_image(raw, 0);
	write_image(raw, sizeof(raw));
	file = open_nt(0x120089);
	CHECK(CALL("NtCreateSection", PTR(&section), 0xf001f, PTR(oa), 0, READONLY, IMAGE, file) == 0 && section);
	CHECK(CALL("NtCreateSection", PTR(&again), 0xf001f, PTR(oa), 0, READONLY, IMAGE, file) == 0xc0000035U);
	CHECK(CALL("NtOpenSection", PTR(&again), 0xd, PTR(oa)) == 0 && again);
	drop(section);
	status = map(again, &base, &size, READONLY);
	CHECK((status == 0 || status == RELOCATED) && size == IMAGE_SIZE);
	unmap(base);
	drop(again);
	CHECK(CALL("NtOpenSection", PTR(&again), 0xd, PTR(oa)) == 0xc0000034U);
	drop(file);
	puts("PASS image sections with a name");
}

static void valid_image(int pe32)
{
	uint8_t raw[RAW_SIZE], info[65], mem[256];
	uint64_t file, image = 0, data = 0, limited = 0, actual = 0;
	uint64_t base = 0, size = 0, alt = 0, alt_size = 0, extra = 0x5000;
	const uint8_t *view;
	uint32_t status;

	make_image(raw, pe32);
	write_image(raw, sizeof(raw));
	file = open_nt(0x120089);
	CHECK(create(file, 0xf001f, IMAGE, &image) == 0 && image);
	CHECK(create(file, 5, 0x08000000, &data) == 0 && data);
	CHECK(create(file, 1, IMAGE, &limited) == 0 && limited);
	CHECK(map(limited, &base, &size, READONLY) == DENIED);
	drop(limited);
	/* What is asked for has to go with the rights of the handle, and changes nothing else. */
	CHECK(create(file, 5, IMAGE, &limited) == 0 && limited);
	CHECK(map(limited, &base, &size, 0) == 0xc0000045U);
	CHECK(map(limited, &base, &size, 4) == DENIED && map(limited, &base, &size, 0x10) == DENIED);
	CHECK(map(limited, &base, &size, 0x20) == DENIED && map(limited, &base, &size, 0x80) == DENIED);
	for (uint32_t protect = 1; protect <= 8; protect <<= 1) {
		if (protect == 4)
			continue;
		base = size = 0;
		status = map(limited, &base, &size, protect);
		CHECK((status == 0 || status == RELOCATED) && size == IMAGE_SIZE);
		unmap(base);
	}
	base = size = 0;
	drop(limited);
	CHECK(create(file, 4, IMAGE, &limited) == 0);
	CHECK(CALL("NtQuerySection", limited, 1, PTR(info), 64, 0) == DENIED);
	drop(limited);
	drop(file);
	CHECK(CALL("NtQuerySection", data, 1, PTR(info), 64, 0) == 0xc0000049U);
	CHECK(CALL("NtQuerySection", image, 0, PTR(info), 24, PTR(&actual)) == 0);
	CHECK(actual == 24 && get64(info + 16) == IMAGE_SIZE && (get32(info + 8) & IMAGE));
	CHECK(CALL("NtQuerySection", image, 3, PTR(info), 8, PTR(&actual)) == 0);
	CHECK(actual == 8 && get64(info) == preferred(pe32));
	memset(info, 0xaa, sizeof(info));
	CHECK(CALL("NtQuerySection", image, 1, PTR(info), 63, PTR(&actual)) == 0xc0000004U);
	CHECK(actual == 64 && info[0] == 0xaa);
	CHECK(CALL("NtQuerySection", image, 1, PTR(info), 64, PTR(&actual)) == 0);
	CHECK(actual == 64 && info[64] == 0xaa && get64(info) == preferred(pe32) + 0x1010);
	CHECK(get64(info + 16) == 0x120000 && get64(info + 24) == 0x2000);
	CHECK(get32(info + 32) == 3 && get16(info + 36) == 2 && get16(info + 38) == 6);
	CHECK(get16(info + 40) == 10 && get16(info + 42) == 1);
	CHECK(get16(info + 44) == (pe32 ? 0x102 : 0x22) && get16(info + 46) == 0x140);
	CHECK(get16(info + 48) == (pe32 ? 0x14c : 0x8664) && info[50] == 1);
	CHECK(get32(info + 56) == RAW_SIZE && get32(info + 60) == 0xc0ffee);
	CHECK(CALL("NtExtendSection", image, PTR(&extra)) == 0xc000004eU);
	CHECK(CALL("NtMapViewOfSection", image, UINT64_MAX, PTR(&base), 0, 0, PTR(&extra), PTR(&size),
		   2, 0, READONLY) == 0xc000001fU);
	CHECK(CALL("NtMapViewOfSectionEx", image, UINT64_MAX, PTR(&base), 0, PTR(&size),
		   0, READONLY, PTR(&extra), 1) == 0xc00000bbU);
	size = 0x1000;
	CHECK(map(image, &base, &size, READONLY) == 0xc000001fU);
	size = 0;
	others_while_it_runs();
	status = map(image, &base, &size, READONLY);
	CHECK((status == 0 || status == RELOCATED) && size == IMAGE_SIZE && base && !(base & 65535));
	CHECK((base == preferred(pe32)) == (status == 0) && (!pe32 || base + size <= (1ULL << 32)));
	view = (const uint8_t *)(uintptr_t)base;
	CHECK(!memcmp(view, raw, 512) && !memcmp(view + 0x1010, "ENTRY", 5));
	CHECK(!view[0x210] && !view[0x1200] && !view[0x2000] && !view[0x3fff]);
	CHECK(view[0x3000] == 0x53 && view[0x303f] == 0x53 && !view[0x3040]);
	CHECK(mprotect((void *)view, size, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
	CHECK(mprotect((void *)view, size, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
	CHECK(CALL("NtUnmapViewOfSectionEx", UINT64_MAX, base, 2) == 0xc00000bbU);
	/* a call leaves rubbish above the 32 bits of an argument; ZeroBits: where a 32-bit pointer reaches */
	alt = alt_size = 0;
	CHECK(CALL("NtMapViewOfSection", image, UINT64_MAX, PTR(&alt), 0x7ffeffff, 0, 0, PTR(&alt_size), 2,
		   0x7fb200000000ULL, 0x7fb200000000ULL | READONLY) == 0x40000003U);
	CHECK(alt && alt + alt_size <= 1ULL << 32);
	unmap(alt);
	alt = alt_size = 0;
	alt = base;
	CHECK(map(image, &alt, &alt_size, READONLY) == 0xc0000018U);
	CHECK(!memcmp(view + 0x1010, "ENTRY", 5));
	alt = 0;
	CHECK(CALL("NtMapViewOfSectionEx", image, UINT64_MAX, PTR(&alt), 0, PTR(&alt_size),
		   0, READONLY, 0, 0) == RELOCATED);
	CHECK(alt != base && !(alt & 65535) && alt_size == size && !memcmp((void *)(uintptr_t)alt, view, size));
	unmap(alt);
	drop(image);
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base, 0, PTR(mem), 48, PTR(&actual)) == 0);
	CHECK(actual == 48 && get64(mem + 8) == base && get32(mem + 40) == IMAGE && get32(mem + 36) == 2);
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base + 0x1010, 3, PTR(mem), 24, PTR(&actual)) == 0);
	CHECK(actual == 24 && get64(mem) == base && get32(mem + 12) == IMAGE && get64(mem + 16) == size);
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base + 0x1010, 7, PTR(mem), 32, PTR(&actual)) == 0);
	CHECK(actual == 32 && get64(mem) == base && get32(mem + 12) == 4 && !get64(mem + 24));
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base + 0x1010, 6, PTR(mem), 24, PTR(&actual)) == 0);
	CHECK(actual == 24 && get64(mem) == base && get64(mem + 8) == size && get32(mem + 16) == 2);
	memset(mem, 0x5a, sizeof(mem));
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base, 2, PTR(mem), 16, PTR(&actual)) == 0x80000005U);
	CHECK(actual > 16 && actual <= sizeof(mem) && mem[0] == 0x5a);
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, base, 2, PTR(mem), sizeof(mem), PTR(&actual)) == 0);
	CHECK(get64(mem + 8) == PTR(mem + 16) && get16(mem) > 0 && get16(mem) <= sizeof(mem) - 18);
	CHECK(get16(mem + get16(mem) + 16) == 0);
	alt = alt_size = 0;
	CHECK(map(data, &alt, &alt_size, READONLY) == 0 && alt);
	CHECK(!memcmp((const uint8_t *)(uintptr_t)alt + 0x210, "ENTRY", 5));
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, alt, 7, PTR(mem), 32, PTR(&actual)) == 0);
	CHECK(actual == 32 && get32(mem + 12) == 2);
	CHECK(!CALL("NtQueryVirtualMemory", UINT64_MAX, alt, 6, PTR(mem), 24, PTR(&actual)));
	CHECK(actual == 24 && !get64(mem) && !get64(mem + 8) && !get64(mem + 16));
	CHECK(CALL("NtQueryVirtualMemory", UINT64_MAX, alt, 14, PTR(mem), 24, 0) == 0xc0000141U);
	CHECK(CALL("NtAreMappedFilesTheSame", base, alt) == 0);
	unmap(alt);
	others_while_it_runs();
	unmap(base);
	drop(data);
	CHECK(try_open(FILE_WRITE, OPEN, 0, &file) == 0);
	drop(file);
	printf("PASS PE%s metadata, RVA layout, bounds, protection, collision, identity, lifetime\n",
	       pe32 ? "32" : "32+");
}

static void rejected_images(void)
{
	uint8_t raw[RAW_SIZE];
	uint64_t h = 0, f;

	make_image(raw, 0);
	write_image(raw, RAW_SIZE);
	f = open_nt(0x100080);
	CHECK(create(f, 5, IMAGE, &h) == DENIED && !h);
	drop(f);
	f = open_nt(0x100020);
	CHECK(create(f, 5, IMAGE, &h) == DENIED && !h);
	drop(f);
	f = open_nt(0x120089);
	for (int i = 0; i < 8; i++) {
		make_image(raw, 0);
		switch (i) {
		case 0: raw[0] = 0; break;
		case 1: put32(raw + 0x3c, 0xfffffff0U); break;
		case 2: put16(raw + 0x84, 0x14c); break;
		case 3: put32(raw + 0x98 + 240 + 40 + 12, 0x1000); break;
		case 4: put32(raw + 0x98 + 240 + 40 + 20, 0x200); break;
		case 5: put32(raw + 0x98 + 16, 0x3000); break;
		case 6: put32(raw + 0x98 + 60, 0x100); break;
		case 7: break; /* truncated final raw section */
		}
		write_image(raw, i == 7 ? RAW_SIZE - 1 : RAW_SIZE);
		CHECK(create(f, 5, IMAGE, &h) == BAD_IMAGE && !h);
	}
	drop(f);
	puts("PASS file access and 8 invalid PE layouts");
}

/* A real process handle still needs PROCESS_VM_OPERATION even when it
 * refers to the caller. A failed operation must leave the view untouched.
 */
static void process_targets(void)
{
	uint64_t cid[2] = { (uint64_t)getpid() << 2, 0 };
	uint64_t query = 0, vm = 0, section = 0, length = 4096;
	uint64_t base = 0, size = 0, conflict, other = 0;

	CHECK(CALL("NtOpenProcess", PTR(&query), 0x400, 0, PTR(cid)) == 0 && query);
	CHECK(CALL("NtOpenProcess", PTR(&vm), 8, 0, PTR(cid)) == 0 && vm);
	CHECK(CALL("NtCreateSection", PTR(&section), 0xf001f, 0, PTR(&length),
		   4, 0x8000000, 0) == 0 && section);
	CHECK(CALL("NtMapViewOfSection", section, query, PTR(&base), 0, 0, 0, PTR(&size),
		   2, 0, 4) == DENIED && !base && !size);
	CHECK(CALL("NtMapViewOfSection", section, 0, PTR(&base), 0, 0, 0, PTR(&size),
		   2, 0, 4) == 0xc0000008U && !base && !size);
	CHECK(CALL("NtMapViewOfSection", section, vm, PTR(&base), 0, 0, 0, PTR(&size),
		   2, 0, 4) == 0 && base && size == 4096);
	*(volatile uint32_t *)(uintptr_t)base = 0x11223344;
	conflict = base;
	CHECK(CALL("NtMapViewOfSection", section, vm, PTR(&conflict), 0, 0, 0, PTR(&other),
		   2, 0, READONLY) == 0xc0000018U && !other);
	CHECK(CALL("NtUnmapViewOfSection", query, base) == DENIED);
	CHECK(*(volatile uint32_t *)(uintptr_t)base == 0x11223344);
	CHECK(CALL("NtUnmapViewOfSection", vm, base) == 0);
	CHECK(CALL("NtUnmapViewOfSection", vm, base) == 0xc0000019U);
	drop(section);
	drop(vm);
	drop(query);
	puts("PASS process VM grants, invalid target, conflicting address and unmap lifetime");
}
int main(void)
{
	dev = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	CHECK(dev >= 0);
	fixture = mkstemp(path);
	CHECK(fixture >= 0 && atexit(cleanup) == 0);
	process_targets();
	valid_image(0);
	valid_image(1);
	named_images();
	rejected_images();
	close(fixture);
	close(dev);
	return 0;
}
