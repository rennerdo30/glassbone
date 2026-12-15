// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/loader_images/loader_images.c -o loader_images
 * Run on an idle module. The anonymous PE fixtures contain no executable code.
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
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"
#include "../../kernel/pe_loader.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d, %s (errno %d)\n", \
					  __LINE__, #x, errno); exit(1); } } while (0)
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define PTR(p) ((uintptr_t)(p))
#define SPAN 0x3000U
#define ALLOC 0x10000U
#define MEM_IMAGE 0x01000000U
#define SELF UINT64_MAX

_Static_assert(sizeof(struct gb_register_image) == 528, "image registration layout");
static int fd;
static unsigned char peb[4096];

static uint32_t service(const char *name, struct gb_service_call call)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	CHECK(!ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) && lookup.service >= 0);
	call.service = lookup.service;
	CHECK(!ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call));
	return call.nt_status;
}

static uint8_t *fixture(uint8_t *at, int pe32)
{
	uint8_t *p = mmap(at, ALLOC, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS |
			  (at ? MAP_FIXED_NOREPLACE : pe32 ? MAP_32BIT : 0), -1, 0);
	struct pe_file_header *coff;
	struct pe_optional_header64 *opt;
	struct pe_section_header *text;
	uint32_t signature = PE_NT_SIGNATURE;

	CHECK(p != MAP_FAILED && (!at || at == p));
	((struct pe_dos_header *)p)->e_magic = PE_DOS_SIGNATURE;
	((struct pe_dos_header *)p)->e_lfanew = 0x80;
	memcpy(p + 0x80, &signature, sizeof(signature));
	coff = (void *)(p + 0x84);
	coff->Machine = pe32 ? 0x14c : PE_MACHINE_AMD64;
	coff->NumberOfSections = 1;
	coff->SizeOfOptionalHeader = pe32 ? 224 : 240;
	coff->Characteristics = 0x2002;
	opt = (void *)(coff + 1);
	opt->Magic = pe32 ? 0x10b : PE_OPT_MAGIC_PE32PLUS;
	opt->ImageBase = pe32 ? (0x400000ULL << 32) : 0x180000000ULL;
	opt->SectionAlignment = 4096;
	opt->FileAlignment = 512;
	opt->SizeOfImage = SPAN;
	opt->SizeOfHeaders = 512;
	opt->AddressOfEntryPoint = 4096;
	text = (void *)((uint8_t *)opt + coff->SizeOfOptionalHeader);
	text->VirtualAddress = 4096;
	text->VirtualSize = 8192;
	text->SizeOfRawData = text->PointerToRawData = 512;
	text->Characteristics = PE_SCN_MEM_READ | PE_SCN_MEM_EXECUTE;
	CHECK(!mprotect(p, 4096, PROT_READ));
	CHECK(!mprotect(p + 4096, 8192, PROT_READ | PROT_EXEC));
	return p;
}

static void register_process(uint8_t *base)
{
	struct gb_register_process req = {
		.peb_addr = PTR(peb), .image_base = PTR(base), .image_size = SPAN,
		.image_path = "\\Device\\HarddiskVolume1\\test\\main.exe",
	};

	CHECK(!ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &req));
}

static int add(uint8_t *base, const char *name, uint32_t size, uint32_t flags)
{
	struct gb_register_image req = { .image_base = PTR(base), .image_size = size, .flags = flags };

	snprintf(req.image_path, sizeof(req.image_path), "%s", name);
	return ioctl(fd, GLASSBONE_IOC_REGISTER_IMAGE, &req) ? errno : 0;
}

static void inspect(uint64_t handle, uint8_t *base, const char *name)
{
	struct { uint64_t base, size, flags; } info;
	struct { uint64_t base, allocation; uint32_t rest[8]; } basic;
	struct { uint16_t len, max; uint32_t pad; uint64_t ptr; uint16_t path[128]; } str;
	struct { uint32_t kind, flags; uint64_t rva, size; } ext = { 0, 0, 1, 2 };
	uint64_t actual;
	uint32_t st;

	st = CALL("NtQueryVirtualMemory", handle, PTR(base + 0x1008), 6, PTR(&info), sizeof(info), PTR(&actual));
	if (!name) {
		CHECK(!st && actual == sizeof(info) && !info.base && !info.size && !info.flags);
		CHECK(CALL("NtQueryVirtualMemory", handle, PTR(base), 14, PTR(&ext), sizeof(ext), 0) ==
			  0xc0000141U);
		CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base), 0, PTR(&basic), sizeof(basic), 0));
		CHECK(basic.rest[6] != MEM_IMAGE);
		return;
	}
	CHECK(!st && actual == sizeof(info) && info.base == PTR(base) && info.size == SPAN && !info.flags);
	/* A mapped image with no extension reports an empty relative range,
	 * distinct from the image's actual extent returned by class 6.
	 */
	actual = 0xaaaa;
	CHECK(CALL("NtQueryVirtualMemory", handle, PTR(base), 14, PTR(&ext), 16, PTR(&actual)) ==
		  0xc0000004U && actual == 0xaaaa && ext.rva == 1 && ext.size == 2);
	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base + 4096), 14, PTR(&ext), 24, PTR(&actual)));
	CHECK(actual == 24 && !ext.rva && !ext.size && !ext.kind && !ext.flags);
	ext.kind = 1;
	CHECK(CALL("NtQueryVirtualMemory", handle, PTR(base), 14, PTR(&ext), 24, 0) == 0xc00000bbU);
	ext.kind = 2;
	CHECK(CALL("NtQueryVirtualMemory", handle, PTR(base), 14, PTR(&ext), 24, 0) == 0xc000000dU);
	ext.kind = 0;
	ext.flags = 1;
	CHECK(CALL("NtQueryVirtualMemory", handle, PTR(base), 14, PTR(&ext), 24, 0) == 0xc000000dU);
	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base), 0, PTR(&basic), sizeof(basic), 0));
	CHECK(basic.allocation == PTR(base) && basic.rest[6] == MEM_IMAGE);
	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base + 4096), 2, PTR(&str), sizeof(str), 0));
	CHECK(str.ptr == PTR(str.path) && str.len == 2 * strlen(name));
	for (size_t i = 0; i <= strlen(name); i++)
		CHECK(str.path[i] == (unsigned char)name[i]);
	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base + SPAN), 6, PTR(&info), sizeof(info), 0));
	CHECK(!info.base && !info.size && !info.flags);
}

static void peer(uint8_t *main_pe, uint8_t *dll)
{
	int ready[2], done[2], status;
	char byte = 'x';
	uint64_t proc = 0, cid[2] = { 0 };
	struct gb_handle_op close_op = { .op = GB_HANDLE_OP_CLOSE };
	pid_t pid;

	CHECK(!pipe(ready) && !pipe(done));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		alarm(10);
		close(ready[0]);
		close(done[1]);
		close(fd);
		fd = open("/dev/glassbone", O_RDWR);
		CHECK(fd >= 0);
		CHECK(add(dll, "child.dll", SPAN, 0) == EPERM);
		register_process(main_pe);
		inspect(SELF, dll, NULL);
		CHECK(!add(dll, "child.dll", SPAN, 0));
		CHECK(write(ready[1], &byte, 1) == 1 && read(done[0], &byte, 1) == 1);
		CHECK(!munmap(dll, ALLOC));
		fixture(dll, 0);
		CHECK(write(ready[1], &byte, 1) == 1 && read(done[0], &byte, 1) == 1);
		close(fd);
		_exit(0);
	}
	close(ready[1]);
	close(done[0]);
	CHECK(read(ready[0], &byte, 1) == 1);
	cid[0] = (uint64_t)pid << 2;
	CHECK(!CALL("NtOpenProcess", PTR(&proc), 0x400, 0, PTR(cid)) && proc);
	inspect(proc, dll, "child.dll");
	CHECK(write(done[1], &byte, 1) == 1 && read(ready[0], &byte, 1) == 1);
	inspect(proc, dll, NULL);
	inspect(SELF, dll, "parent.dll");
	CHECK(write(done[1], &byte, 1) == 1);
	close(ready[0]);
	close(done[1]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
	close_op.handle = proc;
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &close_op) && !close_op.nt_status);
}

int main(void)
{
	uint8_t *main_pe = fixture(NULL, 0), *dll = fixture(NULL, 0), *small = fixture(NULL, 1);

	alarm(15);
	fd = open("/dev/glassbone", O_RDWR);
	CHECK(fd >= 0);
	CHECK(add(dll, "before.dll", SPAN, 0) == EPERM);
	register_process(main_pe);
	CHECK(add(main_pe, "replace.exe", SPAN, 0) == EEXIST);
	inspect(SELF, main_pe, "\\Device\\HarddiskVolume1\\test\\main.exe");
	CHECK(add(dll, "flags.dll", SPAN, 1) == EINVAL);
	CHECK(add(dll, "wrong-size.dll", ALLOC, 0) == ENOEXEC);
	CHECK(add(dll, "", SPAN, 0) == EINVAL);
	inspect(SELF, dll, NULL);
	CHECK(!add(dll, "parent.dll", SPAN, 0));
	CHECK(add(dll, "duplicate.dll", SPAN, 0) == EEXIST);
	CHECK(add(dll + 4096, "overlap.dll", SPAN, 0) == EEXIST);
	CHECK(!add(small, "x86.dll", SPAN, 0));
	inspect(SELF, dll, "parent.dll");
	inspect(SELF, small, "x86.dll");
	CHECK(!mprotect(small, 4096, PROT_READ | PROT_WRITE));
	small[0] = 0;
	inspect(SELF, small, NULL);
	CHECK(!munmap(small, ALLOC));
	peer(main_pe, dll);
	CHECK(!munmap(dll, ALLOC));
	dll = fixture(dll, 0);
	inspect(SELF, dll, NULL);
	CHECK(!add(dll, "new.dll", SPAN, 0));
	inspect(SELF, dll, "new.dll");
	CHECK(!munmap(dll, ALLOC) && !munmap(main_pe, ALLOC));
	close(fd);
	puts("PASS PE32/PE32+ registration, bounds, overlap, caller identity, peer queries and retirement");
	return 0;
}
