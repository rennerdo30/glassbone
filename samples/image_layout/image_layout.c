// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/image_layout/image_layout.c -o image_layout
 * The layouts that programs share: relocated once, the same for everybody, never writable.
 * The fixtures contain data markers only. No view is executed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define SELF UINT64_MAX
#define MEM_IMAGE 0x01000000U
#define BAD_IMAGE ((int32_t)0xc000007bU)

#define PREFERRED 0x180000000ULL
#define IMAGE_SIZE 0x5000U
#define RAW_SIZE 0x2600U
#define DATA_RVA 0x2000U
#define DATA_RAW 0x400U
#define RELOC_RVA 0x4000U
#define RELOC_RAW 0x2400U
#define WORD 0x2010U     /* a pointer inside of a page */
#define SPLIT 0x2ffcU    /* a pointer across two pages */
#define PLAIN 0x2020U    /* looks like a pointer, but no relocation names it */
#define DLL 0x2022U
#define EXE 0x0022U
#define DYNAMIC_BASE 0x40U
#define DIR64 10U
#define HIGHADJ 4U       /* a kind that x64 images do not have */

static int dev, passed, failed;
static char path[] = "/var/tmp/gblayout-XXXXXX";
static unsigned char peb[4096];

static void check(int ok, const char *what)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s (errno %d)\n", what, errno);
	}
}

static void put16(uint8_t *p, uint16_t x) { memcpy(p, &x, 2); }
static void put32(uint8_t *p, uint32_t x) { memcpy(p, &x, 4); }
static void put64(uint8_t *p, uint64_t x) { memcpy(p, &x, 8); }
static uint64_t get64(const uint8_t *p) { uint64_t x; memcpy(&x, p, 8); return x; }

static uint32_t service(const char *name, struct gb_service_call call)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return UINT32_MAX;
	call.service = lookup.service;
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &call))
		return UINT32_MAX;
	return call.nt_status;
}

static void section(uint8_t *row, const char *name, uint32_t rva, uint32_t size, uint32_t raw,
		    uint32_t raw_size, uint32_t flags)
{
	memcpy(row, name, strlen(name));
	put32(row + 8, size);
	put32(row + 12, rva);
	put32(row + 16, raw_size);
	put32(row + 20, raw);
	put32(row + 36, flags);
}

/* Writes the image file anew, so its time stamps and usually its inode change. */
static int make(uint16_t kind, uint16_t dll_flags, uint32_t reloc_type, uint8_t marker)
{
	static uint8_t file[RAW_SIZE];
	uint8_t *nt = file + 0x80, *opt = nt + 24, *rows = opt + 240, *reloc = file + RELOC_RAW;
	int fd;

	memset(file, 0, sizeof(file));
	memcpy(file, "MZ", 2);
	put32(file + 0x3c, 0x80);
	memcpy(nt, "PE", 2);
	put16(nt + 4, 0x8664);
	put16(nt + 6, 3);
	put16(nt + 20, 240);
	put16(nt + 22, kind);
	put16(opt, 0x20b);
	put32(opt + 16, 0x1000);
	put64(opt + 24, PREFERRED);
	put32(opt + 32, 0x1000);
	put32(opt + 36, 0x200);
	put16(opt + 48, 6);
	put32(opt + 56, IMAGE_SIZE);
	put32(opt + 60, 0x200);
	put16(opt + 68, 3);
	put16(opt + 70, dll_flags);
	put32(opt + 108, 16);
	put32(opt + 112 + 8 * 5, RELOC_RVA);
	put32(opt + 112 + 8 * 5 + 4, 12);
	section(rows, ".text", 0x1000, 0x10, 0x200, 0x200, 0x60000020);
	section(rows + 40, ".data", DATA_RVA, 0x2000, DATA_RAW, 0x2000, 0xc0000040);
	section(rows + 80, ".reloc", RELOC_RVA, 12, RELOC_RAW, 0x200, 0x42000040);
	file[0x200] = marker;
	put64(file + DATA_RAW + WORD - DATA_RVA, PREFERRED + 0x1000);
	put64(file + DATA_RAW + PLAIN - DATA_RVA, PREFERRED + 0x1000);
	put64(file + DATA_RAW + SPLIT - DATA_RVA, PREFERRED + 0x1008);
	put32(reloc, DATA_RVA);
	put32(reloc + 4, 12);
	put16(reloc + 8, reloc_type << 12 | (WORD - DATA_RVA));
	put16(reloc + 10, DIR64 << 12 | (SPLIT - DATA_RVA));

	unlink(path);
	fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, file, sizeof(file)) != (ssize_t)sizeof(file)) {
		perror(path);
		exit(1);
	}
	return fd;
}

static struct gb_image_layout layout_of(int file, uint32_t flags)
{
	struct gb_image_layout req = { .file_fd = file, .flags = flags, .fd = -1 };

	if (ioctl(dev, GLASSBONE_IOC_IMAGE_LAYOUT, &req))
		req.status = -1;
	return req;
}

static uint8_t *view(const struct gb_image_layout *layout, uint64_t at, int prot)
{
	return mmap((void *)(uintptr_t)at, IMAGE_SIZE, prot,
		    MAP_PRIVATE | (at ? MAP_FIXED_NOREPLACE : 0), layout->fd, 0);
}

static uint64_t inode(int fd)
{
	struct stat st;

	return fstat(fd, &st) ? 0 : st.st_ino;
}

static void test_movable(void)
{
	int file = make(DLL, DYNAMIC_BASE, DIR64, 1);
	struct gb_image_layout a = layout_of(file, 0), b = layout_of(file, 0), c;
	uint64_t delta = a.base - PREFERRED;
	uint8_t *p, *q;
	int fd;

	check(!a.status && a.fd >= 0 && a.size == IMAGE_SIZE && a.file_size == RAW_SIZE, "a DLL has a layout");
	check(a.base != PREFERRED && !(a.base & 0xffff), "at an address of its own");
	check(!b.status && b.base == a.base && inode(b.fd) == inode(a.fd), "which is the same for everybody");
	p = view(&a, a.base, PROT_READ);
	check(p != MAP_FAILED, "the address is free in a new program");
	q = view(&b, 0, PROT_READ | PROT_WRITE);
	check(q != MAP_FAILED, "a second view elsewhere can be written to");
	if (p == MAP_FAILED || q == MAP_FAILED)
		exit(1);
	check(get64(p + 0x80 + 24 + 24) == a.base, "the header names the address");
	check(get64(p + WORD) == PREFERRED + 0x1000 + delta, "a pointer is relocated");
	check(get64(p + SPLIT) == PREFERRED + 0x1008 + delta, "one across two pages, too");
	check(get64(p + PLAIN) == PREFERRED + 0x1000, "nothing else changes");
	check(p[0x1000] == 1 && !p[0x1200], "sections are where the header says, the rest is zero");

	q[0x1000] = 77;
	put64(q + WORD, 0);
	check(p[0x1000] == 1 && get64(p + WORD) == PREFERRED + 0x1000 + delta, "a change stays in its own view");
	check(write(a.fd, "x", 1) == -1 && errno == EPERM, "the layout cannot be written to");
	check(ftruncate(a.fd, 0) == -1 && errno == EPERM, "nor cut off");
	check(mmap(NULL, IMAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, a.fd, 0) == MAP_FAILED,
	      "nor mapped to write for everybody");
	{
		char self[40];

		snprintf(self, sizeof(self), "/proc/self/fd/%d", a.fd);
		fd = open(self, O_RDWR);
		check(fd < 0 || write(fd, "x", 1) == -1, "nor through a second descriptor");
		if (fd >= 0)
			close(fd);
	}

	c = layout_of(file, GB_IMAGE_LAYOUT_PREFERRED);
	check(!c.status && c.base == PREFERRED && inode(c.fd) != inode(a.fd), "it can also stay where the file wants it");
	close(c.fd);
	close(file);

	file = make(DLL, DYNAMIC_BASE, DIR64, 2);
	c = layout_of(file, 0);
	check(!c.status && c.base != a.base && inode(c.fd) != inode(a.fd), "a changed file has a layout of its own");
	check(p[0x1000] == 1, "what already runs keeps the old one");
	munmap(q, IMAGE_SIZE);
	q = view(&c, 0, PROT_READ);
	check(q != MAP_FAILED && q[0x1000] == 2, "and the new one has the new contents");
	munmap(p, IMAGE_SIZE);
	munmap(q, IMAGE_SIZE);
	close(a.fd);
	close(b.fd);
	close(c.fd);
	close(file);
}

static void test_fixed(void)
{
	int file = make(EXE, DYNAMIC_BASE, DIR64, 3);
	struct gb_image_layout a = layout_of(file, 0);

	check(!a.status && a.base == PREFERRED, "a program stays at the address it asks for");
	close(a.fd);
	close(file);
	file = make(DLL, 0, DIR64, 4);
	a = layout_of(file, 0);
	check(!a.status && a.base == PREFERRED, "so does a DLL that does not allow another one");
	close(a.fd);
	close(file);
	file = make(DLL, DYNAMIC_BASE, HIGHADJ, 5);
	a = layout_of(file, 0);
	check(a.status < 0, "an unknown kind of relocation is refused");
	check(a.fd == -1, "without a descriptor");
	close(file);
	file = open("/proc/self/exe", O_RDONLY);
	check(layout_of(file, 0).status == BAD_IMAGE, "a Linux program is not an image");
	close(file);
	check(layout_of(-1, 0).status < 0, "no file, no layout");
	check(layout_of(dev, 0).status < 0, "a device is not a file");
}

/* What the loader maps this way is an image to every program that asks. */
static void test_registration(void)
{
	int program = make(EXE, 0, DIR64, 6), file;
	struct gb_image_layout exe = layout_of(program, GB_IMAGE_LAYOUT_PREFERRED), dll;
	struct gb_register_process process = {
		.peb_addr = PTR(peb), .image_base = PREFERRED, .image_size = IMAGE_SIZE,
		.image_path = "\\Device\\HarddiskVolume1\\test\\main.exe",
	};
	struct gb_register_image image = { .image_size = IMAGE_SIZE, .image_path = "layout.dll" };
	struct { uint64_t base, allocation; uint32_t rest[8]; } basic = { 0 };
	uint8_t *main_view, *dll_view;

	file = make(DLL, DYNAMIC_BASE, DIR64, 7);
	dll = layout_of(file, 0);
	main_view = view(&exe, PREFERRED, PROT_READ);
	dll_view = view(&dll, dll.base, PROT_READ);
	if (main_view == MAP_FAILED || dll_view == MAP_FAILED) {
		check(0, "both images can be mapped");
		return;
	}
	mprotect(main_view + 0x1000, 0x1000, PROT_READ | PROT_EXEC);
	mprotect(dll_view + 0x1000, 0x1000, PROT_READ | PROT_EXEC);
	mprotect(dll_view + DATA_RVA, 0x2000, PROT_READ | PROT_WRITE);
	check(!ioctl(dev, GLASSBONE_IOC_REGISTER_PROCESS, &process), "a program can run from a layout");
	image.image_base = PTR(dll_view);
	check(!ioctl(dev, GLASSBONE_IOC_REGISTER_IMAGE, &image), "a DLL can be loaded from one");
	check(!CALL("NtQueryVirtualMemory", SELF, PTR(dll_view + DATA_RVA), 0, PTR(&basic), sizeof(basic), 0) &&
		      basic.allocation == PTR(dll_view) && basic.rest[6] == MEM_IMAGE,
	      "its memory is that of an image");
	dll_view[DATA_RVA] = 1;
	memset(&basic, 0, sizeof(basic));
	madvise(dll_view, 0x1000, MADV_DONTNEED);
	check(!CALL("NtQueryVirtualMemory", SELF, PTR(dll_view), 0, PTR(&basic), sizeof(basic), 0) &&
		      basic.rest[6] == MEM_IMAGE,
	      "also when its header is not in memory");
	munmap(dll_view, IMAGE_SIZE);
	close(dll.fd);
	close(exe.fd);
	close(program);
	close(file);
}

int main(void)
{
	dev = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	close(mkstemp(path));
	test_movable();
	test_fixed();
	test_registration();
	unlink(path);
	printf("image_layout: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
