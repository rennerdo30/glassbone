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
_Static_assert(sizeof(struct gb_register_image_guarded) == 536, "guarded registration layout");
_Static_assert(sizeof(struct gb_release_image) == 32, "release layout");
_Static_assert(GLASSBONE_IOC_REGISTER_IMAGE_GUARDED == 0xc2184711U, "guarded register ioctl");
_Static_assert(GLASSBONE_IOC_RELEASE_IMAGE == 0x40204712U, "release ioctl");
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
	struct { uint64_t base; uint32_t protection, type; uint64_t size, commit; } region;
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
	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base + 4096), 3, PTR(&region), sizeof(region), 0));
	CHECK(region.type == MEM_IMAGE && region.size == SPAN && region.commit <= SPAN);
	uint64_t charge = region.commit;

	CHECK(!CALL("NtQueryVirtualMemory", handle, PTR(base), 7, PTR(&region), sizeof(region), 0));
	CHECK(region.base == PTR(base) && region.type == 4 && region.size == SPAN && region.commit == charge);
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

static uint64_t guarded(uint8_t *dll)
{
	struct gb_register_image_guarded req = {
		.image = { .image_base = PTR(dll), .image_size = SPAN, .image_path = "guarded.dll" },
	};

	CHECK(!ioctl(fd, GLASSBONE_IOC_REGISTER_IMAGE_GUARDED, &req) && req.cookie);
	return req.cookie;
}

static int drop_image(int owner, uint8_t *dll, unsigned int off, uint64_t cookie, uint32_t size)
{
	struct gb_release_image req = {
		.address = PTR(dll + off), .image_base = PTR(dll),
		.cookie = cookie, .image_size = size,
	};

	return ioctl(owner, GLASSBONE_IOC_RELEASE_IMAGE, &req) ? errno : 0;
}

static void guarded_lifetime(uint8_t *main_pe)
{
	uint8_t *dll = fixture(NULL, 0);
	struct gb_register_image_guarded *ro = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
						    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int unrelated = open("/dev/glassbone", O_RDWR), alias = dup(fd);
	uint64_t cookie, fresh;

	CHECK(unrelated >= 0 && alias >= 0 && ro != MAP_FAILED);
	ro->image.image_base = PTR(dll);
	ro->image.image_size = SPAN;
	strcpy(ro->image.image_path, "readonly.dll");
	CHECK(!mprotect(ro, 4096, PROT_READ));
	CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_IMAGE_GUARDED, ro) < 0 && errno == EFAULT);
	CHECK(!munmap(ro, 4096));
	inspect(SELF, dll, NULL);
	cookie = guarded(dll);
	CHECK(drop_image(unrelated, dll, 0, cookie, SPAN) == EPERM);
	CHECK(!close(unrelated));
	CHECK(drop_image(fd, main_pe, 0, cookie, SPAN) == EPERM);
	CHECK(drop_image(fd, dll, SPAN, cookie, SPAN) == EINVAL);
	CHECK(drop_image(fd, dll, 0, cookie, ALLOC) == ESTALE);
	CHECK(drop_image(fd, dll, 0, cookie + 1, SPAN) == ESTALE);
	inspect(SELF, dll, "guarded.dll");
	CHECK(!drop_image(alias, dll, SPAN - 1, cookie, SPAN) && !close(alias));
	CHECK(drop_image(fd, dll, 0, cookie, SPAN) == ENOENT);
	CHECK(dll[0] == 'M'); /* metadata only */
	inspect(SELF, dll, NULL);
	cookie = guarded(dll);
	CHECK(!munmap(dll, ALLOC));
	dll = fixture(dll, 0);
	CHECK(drop_image(fd, dll, 0, cookie, SPAN) == ESTALE);
	fresh = guarded(dll);
	CHECK(cookie != fresh && drop_image(fd, dll, 0, cookie, SPAN) == ESTALE);
	inspect(SELF, dll, "guarded.dll");
	CHECK(!drop_image(fd, dll, 0, fresh, SPAN));
	CHECK(!munmap(dll, ALLOC));
}

/* The child exits without closing its registering file description, which
 * survives in the parent. Its final release must leave our registration live.
 */
static void owner_exit(uint8_t *main_pe, uint8_t *dll)
{
	int shared = open("/dev/glassbone", O_RDWR), status;
	pid_t pid;

	CHECK(shared >= 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		alarm(10);
		close(fd);
		fd = shared;
		register_process(main_pe);
		CHECK(!add(dll, "exit.dll", SPAN, 0));
		inspect(SELF, dll, "exit.dll");
		_exit(0);
	}
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK(!close(shared));
	inspect(SELF, dll, "new.dll");
}

/* A forked child registers through its own file. It is also the last holder
 * of the parent's file, so release runs in the wrong task for that owner.
 */
static void inherited_close(uint8_t *main_pe, uint8_t *dll)
{
	int ready[2], done[2], status;
	char b = 'x';
	pid_t pid;

	CHECK(!pipe(ready) && !pipe(done));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		int inherited = fd;

		alarm(10);
		close(ready[0]);
		close(done[1]);
		fd = open("/dev/glassbone", O_RDWR);
		CHECK(fd >= 0);
		register_process(main_pe);
		CHECK(!add(dll, "child.dll", SPAN, 0));
		CHECK(write(ready[1], &b, 1) == 1 && read(done[0], &b, 1) == 1);
		CHECK(!close(inherited));
		inspect(SELF, dll, "child.dll");
		close(fd);
		_exit(0);
	}
	close(ready[1]);
	close(done[0]);
	CHECK(read(ready[0], &b, 1) == 1 && !close(fd));
	fd = open("/dev/glassbone", O_RDWR);
	CHECK(fd >= 0);
	inspect(SELF, dll, "new.dll");
	CHECK(write(done[1], &b, 1) == 1);
	close(ready[0]);
	close(done[1]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
	inspect(SELF, dll, NULL);
}

int main(void)
{
	uint8_t *main_pe = fixture(NULL, 0), *dll = fixture(NULL, 0), *small = fixture(NULL, 1);
	int extra;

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
	extra = open("/dev/glassbone", O_RDWR);
	CHECK(extra >= 0 && !close(extra));
	inspect(SELF, main_pe, "\\Device\\HarddiskVolume1\\test\\main.exe");
	inspect(SELF, dll, "parent.dll");
	guarded_lifetime(main_pe);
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
	owner_exit(main_pe, dll);
	inherited_close(main_pe, dll);
	CHECK(!munmap(dll, ALLOC) && !munmap(main_pe, ALLOC));
	close(fd);
	puts("PASS PE32/PE32+ registration, peer queries, owner lifetime, guarded release and retirement");
	return 0;
}
