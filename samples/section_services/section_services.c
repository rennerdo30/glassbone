// SPDX-License-Identifier: GPL-2.0-only
/*
 * Integration tests for Stage K7a kernel Section objects and mapped views.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../include/glassbone_uapi.h"

#define STATUS_SUCCESS                 0x00000000U
#define STATUS_INFO_LENGTH_MISMATCH    0xC0000004U
#define STATUS_ACCESS_VIOLATION        0xC0000005U
#define STATUS_ACCESS_DENIED           0xC0000022U
#define STATUS_OBJECT_TYPE_MISMATCH    0xC0000024U
#define STATUS_FILE_INVALID            0xC0000098U
#define STATUS_MAPPED_ALIGNMENT          0xC0000220U
#define STATUS_CONFLICTING_ADDRESSES   0xC0000018U
#define STATUS_OBJECT_NAME_EXISTS      0x40000000U
#define STATUS_NOT_MAPPED_VIEW         0xC0000019U
#define STATUS_OBJECT_NAME_NOT_FOUND   0xC0000034U
#define STATUS_OBJECT_NAME_COLLISION   0xC0000035U
#define STATUS_NOT_SAME_DEVICE         0xC00000D4U

#define PAGE_READONLY                  0x02U
#define PAGE_READWRITE                 0x04U
#define PAGE_WRITECOPY                 0x08U
#define SEC_COMMIT                     0x08000000U
#define SECTION_ALL_ACCESS             0x000F001FU
#define OBJ_CASE_INSENSITIVE           0x00000040U
#define OBJ_OPENIF                     0x00000080U
#define MEM_PRESERVE_PLACEHOLDER       0x00000002U
#define MEM_COMMIT                     0x1000U
#define MEM_RESERVE                    0x2000U
#define MEM_RELEASE                    0x8000U
#define MEM_FREE                       0x10000U
#define MEM_PRIVATE                    0x20000U
#define MEM_MAPPED                     0x40000U

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t _pad;
	const uint16_t *buffer;
};

struct obj_attr {
	uint32_t length;
	uint32_t _pad0;
	uint64_t root_dir;
	const struct ustr *object_name;
	uint32_t attributes;
	uint32_t _pad1;
	uint64_t sd;
	uint64_t qos;
};

struct sec_basic_info {
	uint64_t base_address;
	uint32_t alloc_attrs;
	uint32_t _pad;
	uint64_t max_size;
};

struct vm_basic {
	uint64_t base, allocation;
	uint32_t initial, pad;
	uint64_t size;
	uint32_t state, protect, type, pad2;
};

struct vm_region {
	uint64_t allocation;
	uint32_t initial, type;
	uint64_t size, commit, partition, node;
};

struct alpc_view_attr {
	uint32_t flags;
	uint32_t _pad;
	uint64_t section_handle;
	uint64_t view_base;
	uint64_t view_size;
};

static int g_fd = -1;
static int32_t g_query_vm;
static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		fprintf(stderr, "FAIL: %s\n", msg);
	}
}

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	strncpy(req.name, name, sizeof(req.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static uint32_t svc_call(int32_t id, const uint64_t args[11])
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	memcpy(req.args, args, 11 * sizeof(uint64_t));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return 0xC0000001U;
	return req.nt_status;
}

static uint32_t query_vm(uint64_t proc, uint64_t addr, uint32_t cls, void *out,
			 uint64_t len, uint64_t *actual)
{
	uint64_t a[11] = { proc, addr, cls, (uintptr_t)out, len, (uintptr_t)actual };

	return svc_call(g_query_vm, a);
}

/* The Linux kernel's own pages in this process are taken, but not memory that a program could read. */
static void query_kernel_pages(void)
{
	FILE *maps = fopen("/proc/self/maps", "r");
	uint64_t from = 0, to = 0, actual = 0;
	struct vm_basic basic;
	char line[512];
	int found = 0;

	while (maps && fgets(line, sizeof(line), maps)) {
		if (!strstr(line, "[vvar") || sscanf(line, "%lx-%lx", &from, &to) != 2)
			continue;
		found = 1;
		check(!query_vm(UINT64_MAX, from, 0, &basic, sizeof(basic), &actual) && basic.base == from &&
		      basic.size == to - from && basic.state == MEM_RESERVE && !basic.protect, "[vvar] is only reserved");
	}
	if (maps)
		fclose(maps);
	check(found, "there is a [vvar]");
}

static void query_section(uint64_t base, uint64_t size)
{
	struct vm_region region;
	struct vm_basic basic;
	uint64_t actual = 0;
	uint32_t st;

	st = query_vm(UINT64_MAX, base + 37, 0, &basic, sizeof(basic), &actual);
	check(!st && actual == sizeof(basic) && basic.base == base &&
	      basic.allocation == base && basic.size == size && basic.state == MEM_COMMIT &&
	      basic.protect == PAGE_READWRITE && basic.type == MEM_MAPPED,
	      "basic information rounds to page and reports the actual section");
	for (unsigned int len = 24; len <= 48; len += 8) {
		memset(&region, 0xa5, sizeof(region));
		st = query_vm(UINT64_MAX, base, 3, &region, len, &actual);
		check(!st && actual == len && region.allocation == base &&
		      region.initial == PAGE_READWRITE && region.type == 0x08000000U &&
		      region.size == size && (len == 48 || ((uint8_t *)&region)[len] == 0xa5),
		      "legacy region information respects x64 prefix and mapped pagefile type");
	}
	st = query_vm(UINT64_MAX, base, 7, &region, 32, &actual);
	check(!st && actual == 32 && region.type == 8 && region.size == size && !region.commit,
	      "extended region information identifies a mapped pagefile");
	memset(&region, 0xa5, sizeof(region));
	actual = 0xaaaa;
	check(query_vm(UINT64_MAX, base, 3, &region, 23, &actual) == STATUS_INFO_LENGTH_MISMATCH &&
		  query_vm(UINT64_MAX, base, 7, &region, 31, &actual) == STATUS_INFO_LENGTH_MISMATCH &&
		  actual == 0xaaaa &&
	      ((uint8_t *)&region)[0] == 0xa5, "reject short region buffers before writing");
	check(query_vm(UINT64_MAX, base, 2, &region, sizeof(region), NULL) == STATUS_FILE_INVALID,
	      "pagefile section has no NT mapped filename");
	check(query_vm(UINT64_MAX, base, 0, (void *)1, sizeof(basic), NULL) == STATUS_ACCESS_VIOLATION,
	      "reject inaccessible basic output");
}

static uint32_t close_handle(uint64_t h)
{
	struct gb_handle_op op;

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) < 0)
		return 0xC0000001U;
	return op.nt_status;
}

_Static_assert(sizeof(struct gb_private_vm) == 24, "private VM request layout");

static int private_update(uint64_t base, uint64_t len, uint32_t op, uint32_t protect)
{
	struct gb_private_vm req = { base, len, op, protect };

	return ioctl(g_fd, GLASSBONE_IOC_PRIVATE_VM, &req) ? errno : 0;
}

static int private_run(uint64_t handle, uint64_t base, uint64_t off, uint64_t len,
		       uint32_t protect)
{
	struct vm_basic basic;

	return !query_vm(handle, base + off + 19, 0, &basic, sizeof(basic), NULL) &&
		basic.allocation == base && basic.base == base + off && basic.size == len &&
		basic.type == MEM_PRIVATE && basic.initial == PAGE_READWRITE &&
		basic.state == (protect ? MEM_COMMIT : MEM_RESERVE) && basic.protect == protect;
}

static int private_region(uint64_t handle, uint64_t base, uint64_t len, uint64_t committed)
{
	struct vm_region info;

	for (unsigned int cls = 3; cls <= 7; cls += 4) {
		if (query_vm(handle, base + len - 1, cls, &info, 32, NULL) ||
		    info.type != (cls == 3 ? MEM_PRIVATE : 1) || info.initial != PAGE_READWRITE ||
		    info.allocation != base || info.size != len || info.commit != committed)
			return 0;
	}
	return 1;
}

static int private_layout(uint64_t h, uint64_t base)
{
	return private_run(h, base, 0, 4096, 0) &&
		private_run(h, base, 4096, 8192, PAGE_READWRITE) &&
		private_run(h, base, 12288, 4096, 0x102) &&
		private_run(h, base, 16384, 4096, 1) &&
		private_run(h, base, 20480, 8192, 0) &&
		private_region(h, base, 28672, 16384);
}

static uint64_t open_query_process(pid_t pid)
{
	uint64_t cid[2] = { (uint64_t)pid << 2, 0 }, handle = 0;
	uint64_t args[11] = { (uintptr_t)&handle, 0x408, 0, (uintptr_t)cid };

	return svc_call(svc_lookup("NtOpenProcess"), args) ? 0 : handle;
}

static void private_accounting(void)
{
	const unsigned int len = 7 * 4096;
	uint8_t *p = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t b = (uintptr_t)p, self = open_query_process(getpid());
	uint64_t bytes = 0, addr = b, release[11] = { self, (uintptr_t)&addr, (uintptr_t)&bytes, 0x8000 };
	struct vm_basic basic;
	int ready[2], done[2], status = 0;
	char ok = 0;
	pid_t pid;

	if (!self || p == MAP_FAILED) {
		check(0, "prepare real self handle and anonymous reservation");
		return;
	}
	check(private_update(b + 1, len, GB_PRIVATE_RESERVE, PAGE_READWRITE) == EINVAL &&
	      private_update(UINT64_MAX - 4095, 4096, GB_PRIVATE_RESERVE, PAGE_READWRITE) == EINVAL &&
	      private_update(b, len, GB_PRIVATE_ALLOCATE, PAGE_READWRITE) == ESTALE,
	      "reject unaligned, overflowing and mismatched private claims");
	check(!private_update(b, len, GB_PRIVATE_RESERVE, PAGE_READWRITE) &&
	      private_update(b, len, GB_PRIVATE_RESERVE, PAGE_READWRITE) == EEXIST &&
	      private_update(b, 4096, GB_PRIVATE_COMMIT, PAGE_READONLY) == ESTALE &&
	      private_region(self, b, len, 0), "a rejected commit preserves the reservation");
	check(svc_call(svc_lookup("NtFreeVirtualMemory"), release) == 0xc00000a0U &&
	      private_run(self, b, 0, len, 0), "a query record grants no kernel release rights");
	check(!mprotect(p + 4096, 8192, PROT_READ | PROT_WRITE) &&
	      !private_update(b + 4096, 8192, GB_PRIVATE_COMMIT, PAGE_READWRITE) &&
	      !private_update(b + 12288, 8192, GB_PRIVATE_COMMIT, 1) &&
	      !private_update(b + 12288, 4096, GB_PRIVATE_PROTECT, 0x102),
	      "commit and protect disjoint runs in one anonymous reservation");
	check(private_layout(UINT64_MAX, b) && private_layout(UINT32_MAX, b) &&
	      private_layout(self, b), "pseudo and real self handles agree on allocation, charge and guard");
	if (pipe(ready) || pipe(done) || (pid = fork()) < 0) {
		check(0, "create private query peer");
		goto out;
	}
	if (!pid) {
		close(ready[0]);
		close(done[1]);
		close(g_fd);
		g_fd = open("/dev/glassbone", O_RDWR);
		ok = g_fd >= 0 && !mprotect(p, len, PROT_NONE) &&
		     !private_update(b, len, GB_PRIVATE_RESERVE, PAGE_READWRITE) &&
		     !mprotect(p + 4096, 8192, PROT_READ | PROT_WRITE) &&
		     !private_update(b + 4096, 8192, GB_PRIVATE_COMMIT, PAGE_READWRITE) &&
		     !private_update(b + 12288, 4096, GB_PRIVATE_COMMIT, 0x102) &&
		     !private_update(b + 16384, 4096, GB_PRIVATE_COMMIT, 1) &&
		     private_layout(UINT64_MAX, b);
		if (write(ready[1], &ok, 1) != 1 || read(done[0], &ok, 1) != 1)
			_exit(1);
		_exit(0);
	}
	close(ready[1]);
	close(done[0]);
	check(read(ready[0], &ok, 1) == 1 && ok, "peer owns an independently registered layout");
	check(!mprotect(p + 4096, 8192, PROT_NONE) &&
	      !private_update(b + 4096, 8192, GB_PRIVATE_DECOMMIT, 0) &&
	      private_run(self, b, 0, 12288, 0) && private_region(self, b, len, 8192),
	      "decommit merges adjacent reserve runs without consuming a guard");
	{
		uint64_t child = open_query_process(pid);

		check(child && private_layout(child, b), "peer query reads the target's commit and guard runs");
		if (child)
			close_handle(child);
	}
	close(ready[0]);
	check(write(done[1], &ok, 1) == 1, "tell the peer to end");
	close(done[1]);
	check(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status),
	      "private query peer exited");
	check(!private_update(b + 8192, 4096, GB_PRIVATE_RELEASE, 0) && !munmap(p + 8192, 4096) &&
	      private_region(self, b, 8192, 0) && private_region(self, b + 12288, 16384, 8192) &&
	      private_run(self, b + 12288, 0, 4096, 0x102),
	      "middle release preserves both clipped allocations");
	check(!munmap(p + 12288, 16384) &&
	      mmap(p + 12288, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
		   -1, 0) == p + 12288 &&
	      !query_vm(self, b + 12288, 0, &basic, sizeof(basic), NULL) &&
	      basic.state == MEM_COMMIT && basic.protect == 1,
	      "independent same-address PROT_NONE replacement does not inherit a guard");
out:
	munmap(p, len);
	close_handle(self);
}

static void kernel_private_accounting(void)
{
	uint64_t base = 0, size = 3 * 4096;
	uint64_t alloc[11] = { UINT64_MAX, (uintptr_t)&base, 0, (uintptr_t)&size,
			       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE };
	uint64_t release[11] = { UINT64_MAX, (uintptr_t)&base, (uintptr_t)&size, 0x8000 };

	if (svc_call(svc_lookup("NtAllocateVirtualMemory"), alloc) || !base) {
		check(0, "allocate kernel-owned private region");
		return;
	}
	check(!mprotect((void *)(uintptr_t)(base + 4096), 4096, PROT_READ) &&
	      private_run(UINT64_MAX, base, 4096, 4096, PAGE_READONLY) &&
	      private_region(UINT64_MAX, base, size, size),
	      "kernel-created private allocations keep identity across VMA splits");
	check(!mprotect((void *)(uintptr_t)(base + 4096), 4096, PROT_NONE) &&
	      !private_update(base + 4096, 4096, GB_PRIVATE_PROTECT, 0x102) &&
	      private_run(UINT64_MAX, base, 4096, 4096, 0x102) &&
	      private_update(base, size, GB_PRIVATE_RELEASE, 0) == EEXIST,
	      "target can guard a kernel allocation without taking over release rights");
	size = 0;
	check(!svc_call(svc_lookup("NtFreeVirtualMemory"), release), "release kernel private region");
}

static void kernel_private_reserve_commit_decommit(void)
{
	int s_alloc = svc_lookup("NtAllocateVirtualMemory");
	int s_free = svc_lookup("NtFreeVirtualMemory");
	uint64_t base = 0, size = 4 * 1024 * 1024;
	static const uint32_t protections[] = { 0x01, 0x02, 0x04, 0x10, 0x20, 0x40, 0x08, 0x80, 0x03, 0x00 };
	const size_t allowed = 6; /* of these; not the two that copy on write, nor what is no protection */
	int ok = 1;
	size_t i;
	uint64_t alloc[11] = { UINT64_MAX, (uintptr_t)&base, 0, (uintptr_t)&size,
			       MEM_RESERVE, PAGE_READWRITE };
	uint64_t caddr, csize;
	const uint64_t m1 = 0x1122334455667788ULL, m2 = 0x99aabbccddeeff00ULL;

	for (i = 0; i < sizeof(protections) / sizeof(protections[0]); i++) {
		uint64_t at = 0, bytes = 4096, none = 0;
		uint64_t reserve[11] = { UINT64_MAX, (uintptr_t)&at, 0, (uintptr_t)&bytes, MEM_RESERVE, protections[i] };
		uint64_t release[11] = { UINT64_MAX, (uintptr_t)&at, (uintptr_t)&none, MEM_RELEASE };
		const uint32_t st = svc_call(s_alloc, reserve);

		ok &= st == (i < allowed ? 0 : 0xc0000045U) && !at == (i >= allowed);
		if (at)
			ok &= !svc_call(s_free, release);
	}
	check(ok, "the protections memory can be reserved with");
	if (svc_call(s_alloc, alloc) || !base) {
		check(0, "pure MEM_RESERVE 4 MiB succeeds");
		return;
	}
	check(!(base & 65535) && size == 4 * 1024 * 1024 &&
	      private_run(UINT64_MAX, base, 0, size, 0) &&
	      private_region(UINT64_MAX, base, size, 0),
	      "pure MEM_RESERVE 4 MiB is 64KB-aligned, reserved, and 0 commit");

	/* Partial MEM_COMMIT [base + 4K, base + 12K) */
	caddr = base + 4096;
	csize = 8192;
	{
		uint64_t ca[11] = { UINT64_MAX, (uintptr_t)&caddr, 0, (uintptr_t)&csize,
				    MEM_COMMIT, PAGE_READWRITE };
		check(!svc_call(s_alloc, ca) && caddr == base + 4096 && csize == 8192,
		      "partial MEM_COMMIT inside reserved region succeeds");
	}
	check(private_run(UINT64_MAX, base, 0, 4096, 0) &&
	      private_run(UINT64_MAX, base, 4096, 8192, PAGE_READWRITE) &&
	      private_region(UINT64_MAX, base, size, 8192),
	      "partial MEM_COMMIT updates query runs and commit charge");
	*(volatile uint64_t *)(uintptr_t)(base + 4096) = m1;
	*(volatile uint64_t *)(uintptr_t)(base + 8192) = m2;

	/* Overlapping MEM_COMMIT [base + 4K, base + 16K) preserves existing bytes & commits new page */
	caddr = base + 4096;
	csize = 12288;
	{
		uint64_t ca[11] = { UINT64_MAX, (uintptr_t)&caddr, 0, (uintptr_t)&csize,
				    MEM_COMMIT, PAGE_READWRITE };
		check(!svc_call(s_alloc, ca) && caddr == base + 4096 && csize == 12288 &&
		      *(volatile uint64_t *)(uintptr_t)(base + 4096) == m1 &&
		      *(volatile uint64_t *)(uintptr_t)(base + 8192) == m2 &&
		      *(volatile uint64_t *)(uintptr_t)(base + 12288) == 0 &&
		      private_region(UINT64_MAX, base, size, 12288),
		      "overlapping MEM_COMMIT preserves committed data and zeroes newly committed page");
	}

	/* Partial MEM_DECOMMIT [base + 4K, base + 8K) */
	caddr = base + 4096;
	csize = 4096;
	{
		uint64_t da[11] = { UINT64_MAX, (uintptr_t)&caddr, (uintptr_t)&csize, 0x4000 };
		check(!svc_call(s_free, da) && caddr == base + 4096 && csize == 4096 &&
		      private_run(UINT64_MAX, base, 0, 8192, 0) &&
		      private_region(UINT64_MAX, base, size, 8192) &&
		      *(volatile uint64_t *)(uintptr_t)(base + 8192) == m2,
		      "partial MEM_DECOMMIT coalesces reserve run without disturbing neighbor");
	}

	/* Re-commit [base + 4K, base + 8K) yields freshly zeroed page */
	caddr = base + 4096;
	csize = 4096;
	{
		uint64_t ca[11] = { UINT64_MAX, (uintptr_t)&caddr, 0, (uintptr_t)&csize,
				    MEM_COMMIT, PAGE_READWRITE };
		check(!svc_call(s_alloc, ca) &&
		      *(volatile uint64_t *)(uintptr_t)(base + 4096) == 0 &&
		      private_region(UINT64_MAX, base, size, 12288),
		      "re-commit after MEM_DECOMMIT returns fresh zero page");
	}

	/* Full MEM_DECOMMIT (size = 0) then MEM_RELEASE (size = 0) */
	caddr = base;
	csize = 0;
	{
		uint64_t da[11] = { UINT64_MAX, (uintptr_t)&caddr, (uintptr_t)&csize, 0x4000 };
		check(!svc_call(s_free, da) && caddr == base && csize == size &&
		      private_run(UINT64_MAX, base, 0, size, 0) &&
		      private_region(UINT64_MAX, base, size, 0),
		      "full MEM_DECOMMIT (size=0) drops commit charge to zero");
	}
	caddr = base;
	csize = 0;
	{
		uint64_t ra[11] = { UINT64_MAX, (uintptr_t)&caddr, (uintptr_t)&csize, 0x8000 };
		uint64_t ra2[11] = { UINT64_MAX, (uintptr_t)&base, (uintptr_t)&csize, 0x8000 };
		check(!svc_call(s_free, ra) && !caddr &&
		      svc_call(s_free, ra2) == 0xc00000a0U,
		      "MEM_RELEASE frees full reserved region and rejects duplicate release");
	}
}

static void make_ustr(struct ustr *us, uint16_t *buf, const char *ascii)
{
	size_t i = 0;

	while (ascii[i]) {
		buf[i] = (uint16_t)(unsigned char)ascii[i];
		i++;
	}
	buf[i] = 0;
	us->length = (uint16_t)(i * 2);
	us->maximum_length = (uint16_t)((i + 1) * 2);
	us->_pad = 0;
	us->buffer = buf;
}

/* Replace only a mapping this test allocated. An unrelated PROT_NONE
 * mapping at exactly the old address must never be treated as ours.
 */
static void stale_mapping(int32_t map, int32_t unmap_ex, uint64_t section,
			  int preserve_first)
{
	uint64_t base = 0, size = 4096;
	uint64_t args[11] = { section, (uint64_t)-1, (uintptr_t)&base, 0, 0, 0,
			      (uintptr_t)&size, 0, 0, PAGE_READONLY };
	uint64_t unmap_args[11] = { (uint64_t)-1, 0, MEM_PRESERVE_PLACEHOLDER };
	uint32_t st = svc_call(map, args);
	uint64_t *occupant;
	void *addr;

	if (st != STATUS_SUCCESS || !base || size != 4096) {
		check(0, "map owned view for stale identity test");
		return;
	}
	unmap_args[1] = base;
	if (preserve_first && svc_call(unmap_ex, unmap_args) != STATUS_SUCCESS) {
		check(0, "preserve owned view for stale identity test");
		return;
	}
	addr = (void *)(uintptr_t)base;
	if (munmap(addr, size)) {
		check(0, "remove owned test mapping");
		return;
	}
	occupant = mmap(addr, size, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (occupant != addr) {
		check(0, "install independent mapping at the old address");
		if (occupant != MAP_FAILED)
			munmap(occupant, size);
		return;
	}
	*occupant = 0x87654321ULL;
	{
		struct vm_basic basic;

		st = query_vm(UINT64_MAX, base, 0, &basic, sizeof(basic), NULL);
		check(!st && basic.type == MEM_PRIVATE && basic.protect == PAGE_READWRITE,
		      "query ignores stale view metadata after independent replacement");
	}
	if (mprotect(occupant, size, PROT_NONE)) {
		check(0, "protect the independent mapping");
	} else {
		st = preserve_first ? svc_call(map, args) : svc_call(unmap_ex, unmap_args);
		check(st == STATUS_CONFLICTING_ADDRESSES &&
		      !mprotect(occupant, 4096, PROT_READ) && *occupant == 0x87654321ULL,
		      preserve_first ? "remap cannot overwrite a stale placeholder's new occupant" :
				       "preserve cannot overwrite a stale data view's new occupant");
	}
	munmap(occupant, 4096);
}

int main(void)
{
	int32_t s_create, s_open, s_map, s_map_ex, s_unmap, s_unmap_ex;
	int32_t s_query, s_extend, s_same, s_qobj;
	int32_t s_alpc_create, s_alpc_psec, s_alpc_view, s_alpc_dview, s_alpc_dpsec;
	uint64_t args[11];

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create = svc_lookup("NtCreateSection");
	s_open = svc_lookup("NtOpenSection");
	s_map = svc_lookup("NtMapViewOfSection");
	s_map_ex = svc_lookup("NtMapViewOfSectionEx");
	s_unmap = svc_lookup("NtUnmapViewOfSection");
	s_unmap_ex = svc_lookup("NtUnmapViewOfSectionEx");
	s_query = svc_lookup("NtQuerySection");
	g_query_vm = svc_lookup("NtQueryVirtualMemory");
	s_extend = svc_lookup("NtExtendSection");
	s_same = svc_lookup("NtAreMappedFilesTheSame");
	s_qobj = svc_lookup("NtQueryObject");
	s_alpc_create = svc_lookup("NtAlpcCreatePort");
	s_alpc_psec = svc_lookup("NtAlpcCreatePortSection");
	s_alpc_view = svc_lookup("NtAlpcCreateSectionView");
	s_alpc_dview = svc_lookup("NtAlpcDeleteSectionView");
	s_alpc_dpsec = svc_lookup("NtAlpcDeletePortSection");

	check(s_create >= 0 && s_open >= 0 && s_map >= 0 && s_map_ex >= 0 &&
	      s_unmap >= 0 && s_unmap_ex >= 0 && s_query >= 0 && s_extend >= 0 &&
	      s_same >= 0 && g_query_vm >= 0, "all section services registered");

	query_kernel_pages();
	private_accounting();
	kernel_private_accounting();
	kernel_private_reserve_commit_decommit();

	/* 1. Anonymous pagefile section: create, 64KB-aligned map, query, shared views, COW, extend */
	{
		uint64_t h1 = 0, h2 = 0;
		uint64_t sz = 4096;
		uint64_t base1 = 0, vsz1 = 0, base2 = 0, vsz2 = 0, base3 = 0, vsz3 = 0;
		uint64_t base_other = 0, vsz_other = 0;
		struct sec_basic_info bi;
		uint64_t ret_len = 0;
		uint32_t st;

		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h1;
		args[1] = SECTION_ALL_ACCESS;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h1 != 0, "NtCreateSection anon succeeds");

		/* Query basic info */
		memset(&bi, 0, sizeof(bi));
		memset(args, 0, sizeof(args));
		args[0] = h1;
		args[1] = 0;
		args[2] = (uintptr_t)&bi;
		args[3] = sizeof(bi);
		args[4] = (uintptr_t)&ret_len;
		st = svc_call(s_query, args);
		check(st == STATUS_SUCCESS && ret_len == sizeof(bi) &&
		      bi.max_size == 4096 && bi.alloc_attrs == SEC_COMMIT,
		      "NtQuerySection(Basic) reports size & attrs");

		/* Query ObjectTypeInformation -> "Section" */
		{
			uint8_t tbuf[256];
			uint32_t tr = 0;

			memset(tbuf, 0, sizeof(tbuf));
			memset(args, 0, sizeof(args));
			args[0] = h1;
			args[1] = 2; /* ObjectTypeInformation */
			args[2] = (uintptr_t)tbuf;
			args[3] = sizeof(tbuf);
			args[4] = (uintptr_t)&tr;
			st = svc_call(s_qobj, args);
			check(st == STATUS_SUCCESS, "NtQueryObject(Type) on Section succeeds");
		}

		/* Map view 1 */
		memset(args, 0, sizeof(args));
		args[0] = h1;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base1;
		args[6] = (uintptr_t)&vsz1;
		args[9] = PAGE_READWRITE;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && base1 != 0 && (base1 & 0xFFFFULL) == 0 &&
		      vsz1 == 4096, "NtMapViewOfSection returns 64KB-aligned view");

		strcpy((char *)(uintptr_t)base1, "hello-k7a-section");
		query_section(base1, vsz1);

		/* Map view 2 (shared) via NtMapViewOfSectionEx */
		memset(args, 0, sizeof(args));
		args[0] = h1;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base2;
		args[4] = (uintptr_t)&vsz2;
		args[6] = PAGE_READWRITE;
		st = svc_call(s_map_ex, args);
		check(st == STATUS_SUCCESS && base2 != 0 && base2 != base1,
		      "NtMapViewOfSectionEx maps second shared view");
		check(strcmp((const char *)(uintptr_t)base2, "hello-k7a-section") == 0,
		      "second view sees writes from first view");

		/* NtAreMappedFilesTheSame on same section views */
		memset(args, 0, sizeof(args));
		args[0] = base1 + 16;
		args[1] = base2 + 32;
		st = svc_call(s_same, args);
		check(st == STATUS_SUCCESS, "NtAreMappedFilesTheSame matches same section");

		/* Map view 3 with PAGE_WRITECOPY */
		memset(args, 0, sizeof(args));
		args[0] = h1;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base3;
		args[6] = (uintptr_t)&vsz3;
		args[9] = PAGE_WRITECOPY;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && base3 != 0, "PAGE_WRITECOPY view maps");
		strcpy((char *)(uintptr_t)base3, "cow-only");
		check(strcmp((const char *)(uintptr_t)base1, "hello-k7a-section") == 0,
		      "PAGE_WRITECOPY isolates writes from shared view");
		{
			struct vm_region region;
			struct vm_basic basic;

			check(!query_vm(UINT64_MAX, base3, 0, &basic, sizeof(basic), NULL) &&
			      basic.protect == PAGE_READWRITE && basic.type == MEM_MAPPED &&
			      !query_vm(UINT64_MAX, base3, 7, &region, 32, NULL) &&
			      region.commit == vsz3 && region.type == 8,
			      "copy-on-write commit is charged without losing the mapped type");
		}

		/* Different section -> NtAreMappedFilesTheSame returns NOT_SAME_DEVICE */
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h2;
		args[1] = SECTION_ALL_ACCESS;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		svc_call(s_create, args);
		memset(args, 0, sizeof(args));
		args[0] = h2;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base_other;
		args[6] = (uintptr_t)&vsz_other;
		args[9] = PAGE_READWRITE;
		svc_call(s_map, args);
		memset(args, 0, sizeof(args));
		args[0] = base1;
		args[1] = base_other;
		st = svc_call(s_same, args);
		check(st == STATUS_NOT_SAME_DEVICE,
		      "NtAreMappedFilesTheSame rejects different sections");

		/* NtExtendSection: grow 4096 -> 16384 */
		{
			uint64_t new_sz = 16384;
			uint64_t ext_base = 0, ext_vsz = 0;

			memset(args, 0, sizeof(args));
			args[0] = h1;
			args[1] = (uintptr_t)&new_sz;
			st = svc_call(s_extend, args);
			check(st == STATUS_SUCCESS && new_sz == 16384,
			      "NtExtendSection grows section to 16KB");

			memset(args, 0, sizeof(args));
			args[0] = h1;
			args[1] = (uint64_t)-1;
			args[2] = (uintptr_t)&ext_base;
			args[6] = (uintptr_t)&ext_vsz;
			args[9] = PAGE_READWRITE;
			st = svc_call(s_map, args);
			check(st == STATUS_SUCCESS && ext_vsz == 16384,
			      "mapping extended section returns 16KB view");
			((char *)(uintptr_t)ext_base)[16000] = 'Z';
			check(((char *)(uintptr_t)ext_base)[16000] == 'Z',
			      "extended page is writable");
			{
				struct vm_basic basic;
				struct vm_region region;
				uint64_t split = ext_base + 4096;

				check(!mprotect((void *)(uintptr_t)split, 4096, PROT_READ) &&
				      !query_vm(UINT64_MAX, split + 23, 0, &basic, sizeof(basic), NULL) &&
				      basic.base == split && basic.allocation == ext_base &&
				      basic.size == 4096 && basic.initial == PAGE_READWRITE &&
				      basic.protect == PAGE_READONLY && basic.type == MEM_MAPPED,
				      "protection split changes the basic run while preserving allocation");
				check(!query_vm(UINT64_MAX, split, 7, &region, 32, NULL) &&
				      region.allocation == ext_base && region.size == ext_vsz &&
				      region.type == 8 && !region.commit,
				      "region summary spans all parts of a split shared view");
			}

			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = ext_base;
			st = svc_call(s_unmap, args);
			check(st == STATUS_SUCCESS, "NtUnmapViewOfSection unmaps extended view");
		}

		/* NtAlpcCreatePortSection over real kernel Section handle */
		if (s_alpc_create >= 0 && s_alpc_psec >= 0) {
			uint64_t ph = 0, psec = 0, actual = 0;
			struct alpc_view_attr va;

			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&ph;
			st = svc_call(s_alpc_create, args);
			check(st == STATUS_SUCCESS && ph != 0, "ALPC port for section test");

			memset(args, 0, sizeof(args));
			args[0] = ph;
			args[2] = h1;
			args[3] = 4096;
			args[4] = (uintptr_t)&psec;
			args[5] = (uintptr_t)&actual;
			st = svc_call(s_alpc_psec, args);
			check(st == STATUS_SUCCESS && psec != 0 && actual == 4096,
			      "NtAlpcCreatePortSection accepts real kernel Section handle");

			memset(&va, 0, sizeof(va));
			va.section_handle = psec;
			va.view_size = 4096;
			memset(args, 0, sizeof(args));
			args[0] = ph;
			args[2] = (uintptr_t)&va;
			st = svc_call(s_alpc_view, args);
			check(st == STATUS_SUCCESS && va.view_base != 0 &&
			      strcmp((const char *)(uintptr_t)va.view_base,
				     "hello-k7a-section") == 0,
			      "ALPC view over kernel Section shares backing pages");

			memset(args, 0, sizeof(args));
			args[0] = ph;
			args[2] = va.view_base;
			svc_call(s_alpc_dview, args);
			memset(args, 0, sizeof(args));
			args[0] = ph;
			args[2] = psec;
			svc_call(s_alpc_dpsec, args);
			close_handle(ph);
		}

		/* Unmap with MEM_PRESERVE_PLACEHOLDER and re-map at fixed base */
		{
			uint64_t remap_base = base2, remap_sz = 4096;
			uint64_t *ro_size;
			void *probe;

			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = base2 + 1;
			args[2] = MEM_PRESERVE_PLACEHOLDER;
			check(svc_call(s_unmap_ex, args) == STATUS_CONFLICTING_ADDRESSES,
			      "preserve requires the exact view base");
			args[1] = base2;
			st = svc_call(s_unmap_ex, args);
			check(st == STATUS_SUCCESS,
			      "NtUnmapViewOfSectionEx(MEM_PRESERVE_PLACEHOLDER) succeeds");
			check(svc_call(s_unmap, args) == STATUS_NOT_MAPPED_VIEW,
			      "a placeholder is not a mapped section");

			memset(args, 0, sizeof(args));
			args[0] = h1;
			args[1] = (uint64_t)-1;
			args[2] = (uintptr_t)&remap_base;
			args[6] = (uintptr_t)&remap_sz;
			args[9] = PAGE_READONLY;
			remap_base = base2 + 1;
			check(svc_call(s_map, args) == STATUS_MAPPED_ALIGNMENT &&
			      remap_base == base2 + 1 && remap_sz == 4096,
			      "reject unaligned view base before testing for a collision");
			remap_base = base2 + 4096;
			check(svc_call(s_map, args) == STATUS_MAPPED_ALIGNMENT &&
			      remap_base == base2 + 4096 && remap_sz == 4096,
			      "user mapping requires allocation granularity even on a free page");
			remap_base = base2;
			remap_sz = 8192;
			check(svc_call(s_map, args) == STATUS_CONFLICTING_ADDRESSES,
			      "remap cannot extend beyond the reservation");
			remap_sz = 1;
			check(svc_call(s_map, args) == STATUS_CONFLICTING_ADDRESSES,
			      "remap requires an exact reservation size");
			remap_sz = 4096;
			ro_size = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (ro_size != MAP_FAILED) {
				*ro_size = remap_sz;
				args[6] = (uintptr_t)ro_size;
				check(!mprotect(ro_size, 4096, PROT_READ) &&
				      svc_call(s_map, args) == STATUS_ACCESS_VIOLATION,
				      "remap rejects a read-only size output");
				args[6] = (uintptr_t)&remap_sz;
				munmap(ro_size, 4096);
			} else {
				check(0, "allocate read-only output test page");
			}
			probe = mmap((void *)(uintptr_t)base2, 4096, PROT_NONE,
				     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
			check(probe == MAP_FAILED && errno == EEXIST,
			      "failed remap output leaves the address reserved");
			if (probe != MAP_FAILED)
				munmap(probe, 4096);
			st = svc_call(s_map, args);
			check(st == STATUS_SUCCESS && remap_base == base2 &&
			      strcmp((const char *)(uintptr_t)remap_base,
				     "hello-k7a-section") == 0,
			      "fixed remap into preserved placeholder succeeds");

			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = remap_base;
			check(svc_call(s_unmap, args) == STATUS_SUCCESS,
			      "unmap the replacement view");
		}
		stale_mapping(s_map, s_unmap_ex, h2, 0);
		stale_mapping(s_map, s_unmap_ex, h2, 1);

		/* Unmap remaining views + verify double-unmap returns STATUS_NOT_MAPPED_VIEW */
		memset(args, 0, sizeof(args));
		args[0] = (uint64_t)-1;
		args[1] = base1 + 100; /* interior address */
		st = svc_call(s_unmap, args);
		check(st == STATUS_SUCCESS, "NtUnmapViewOfSection accepts interior address");
		st = svc_call(s_unmap, args);
		check(st == STATUS_NOT_MAPPED_VIEW, "double unmap returns STATUS_NOT_MAPPED_VIEW");

		args[1] = base3;
		svc_call(s_unmap, args);
		args[1] = base_other;
		svc_call(s_unmap, args);

		close_handle(h1);
		close_handle(h2);
	}

	/* 2. Named section: collision, OBJ_OPENIF, cross-process sharing, auto-unlink on last close */
	{
		char name_ascii[128];
		uint16_t name_w[128];
		struct ustr us;
		struct obj_attr oa;
		uint64_t h_srv = 0, h_dup = 0, sz = 8192;
		uint64_t base = 0, vsz = 0;
		uint32_t st;
		pid_t pid;

		snprintf(name_ascii, sizeof(name_ascii),
			 "\\BaseNamedObjects\\gb_k7a_test_%d", (int)getpid());
		make_ustr(&us, name_w, name_ascii);
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &us;

		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_srv;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h_srv != 0, "named NtCreateSection succeeds");

		/* Without OBJ_OPENIF -> collision */
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_COLLISION,
		      "named NtCreateSection without OBJ_OPENIF collides");

		/* With OBJ_OPENIF -> STATUS_OBJECT_NAME_EXISTS */
		oa.attributes = OBJ_OPENIF;
		args[0] = (uintptr_t)&h_dup;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_EXISTS && h_dup != 0,
		      "named NtCreateSection with OBJ_OPENIF returns EXISTS");
		close_handle(h_dup);

		/* Map in parent and write pattern */
		memset(args, 0, sizeof(args));
		args[0] = h_srv;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base;
		args[6] = (uintptr_t)&vsz;
		args[9] = PAGE_READWRITE;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && vsz == 8192, "named section maps in parent");
		strcpy((char *)(uintptr_t)base, "parent-payload");

		/* Cross-process NtOpenSection + write back from child */
		pid = fork();
		if (pid == 0) {
			uint64_t ch = 0, cbase = 0, cvsz = 0;
			int ok = 0;

			close(g_fd);
			g_fd = open("/dev/glassbone", O_RDWR);
			if (g_fd >= 0) {
				memset(args, 0, sizeof(args));
				args[0] = (uintptr_t)&ch;
				args[1] = SECTION_ALL_ACCESS;
				args[2] = (uintptr_t)&oa;
				if (svc_call(s_open, args) == STATUS_SUCCESS && ch != 0) {
					memset(args, 0, sizeof(args));
					args[0] = ch;
					args[1] = (uint64_t)-1;
					args[2] = (uintptr_t)&cbase;
					args[6] = (uintptr_t)&cvsz;
					args[9] = PAGE_READWRITE;
					if (svc_call(s_map, args) == STATUS_SUCCESS &&
					    strcmp((const char *)(uintptr_t)cbase,
						   "parent-payload") == 0) {
						strcpy((char *)(uintptr_t)cbase, "child-reply");
						ok = 1;
					}
					close_handle(ch);
				}
				close(g_fd);
			}
			_exit(ok ? 0 : 1);
		}
		{
			int wstatus = 0;

			waitpid(pid, &wstatus, 0);
			check(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
			      "child NtOpenSection saw parent payload");
			check(strcmp((const char *)(uintptr_t)base, "child-reply") == 0,
			      "parent saw child write in shared kernel section");
		}

		memset(args, 0, sizeof(args));
		args[0] = (uint64_t)-1;
		args[1] = base;
		svc_call(s_unmap, args);
		close_handle(h_srv);

		/* After last handle closes, NtOpenSection MUST return NOT_FOUND */
		h_dup = 0;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_dup;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND,
		      "named section auto-unlinks when last handle closes");
	}

	/* 2b. Cross-session Object Manager namespace & Global/Local symlink resolution */
	{
		int32_t s_opendir = svc_lookup("NtOpenDirectoryObject");
		uint16_t w_bno[64], w_s0[64], w_s1[64], w_rel[128], w_rel_up[128], w_loc[128];
		char ascii_rel[128], ascii_rel_up[128], ascii_loc[128], ascii_full[128];
		struct ustr u_bno, u_s0, u_s1, u_rel, u_rel_up, u_loc;
		struct obj_attr oa;
		uint64_t d_bno = 0, d_s0 = 0, d_s1 = 0;
		uint64_t h_s0 = 0, h_s1 = 0, h_ci = 0, h_openif = 0, h_loc = 0, h_bad = 0;
		uint64_t sz = 4096, base0 = 0, vsz0 = 0, base1 = 0, vsz1 = 0;
		uint32_t st;

		check(s_opendir >= 0, "NtOpenDirectoryObject registered for section namespace test");

		make_ustr(&u_bno, w_bno, "\\BaseNamedObjects");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &u_bno;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&d_bno;
		args[1] = 0x000F000FU;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_opendir, args);
		check(st == STATUS_SUCCESS && d_bno != 0, "open \\BaseNamedObjects directory");

		make_ustr(&u_s0, w_s0, "\\Sessions\\0\\BaseNamedObjects");
		oa.object_name = &u_s0;
		args[0] = (uintptr_t)&d_s0;
		st = svc_call(s_opendir, args);
		check(st == STATUS_SUCCESS && d_s0 != 0, "open \\Sessions\\0\\BaseNamedObjects");

		make_ustr(&u_s1, w_s1, "\\Sessions\\1\\BaseNamedObjects");
		oa.object_name = &u_s1;
		args[0] = (uintptr_t)&d_s1;
		st = svc_call(s_opendir, args);
		check(st == STATUS_SUCCESS && d_s1 != 0, "open \\Sessions\\1\\BaseNamedObjects");

		/* Create via RootDirectory=\BaseNamedObjects, Name="Global\\gb_xsec_<pid>" */
		snprintf(ascii_rel, sizeof(ascii_rel), "Global\\gb_xsec_%d", (int)getpid());
		snprintf(ascii_rel_up, sizeof(ascii_rel_up), "GB_XSEC_%d", (int)getpid());
		snprintf(ascii_full, sizeof(ascii_full), "\\BaseNamedObjects\\gb_xsec_%d",
			 (int)getpid());
		make_ustr(&u_rel, w_rel, ascii_rel);
		make_ustr(&u_rel_up, w_rel_up, ascii_rel_up);

		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.root_dir = d_bno;
		oa.object_name = &u_rel;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_s0;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h_s0 != 0,
		      "create named section via \\BaseNamedObjects + Global\\ symlink");

		/* NtQueryObject(ObjectNameInformation) reports canonical Ob path */
		{
			struct {
				struct ustr u;
				uint16_t chars[248];
			} nbuf;
			uint32_t nr = 0;
			size_t expect_len = strlen(ascii_full), k;
			int match = 0;

			memset(&nbuf, 0, sizeof(nbuf));
			memset(args, 0, sizeof(args));
			args[0] = h_s0;
			args[1] = 1; /* ObjectNameInformation */
			args[2] = (uintptr_t)&nbuf;
			args[3] = sizeof(nbuf);
			args[4] = (uintptr_t)&nr;
			st = svc_call(s_qobj, args);
			if (st == STATUS_SUCCESS && nbuf.u.buffer &&
			    nbuf.u.length == expect_len * 2) {
				match = 1;
				for (k = 0; k < expect_len; k++) {
					if (nbuf.u.buffer[k] !=
					    (uint16_t)(unsigned char)ascii_full[k]) {
						match = 0;
						break;
					}
				}
			}
			check(match, "ObjectNameInformation returns canonical \\BaseNamedObjects\\<name>");
		}

		/* Map in creator and write marker */
		memset(args, 0, sizeof(args));
		args[0] = h_s0;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base0;
		args[6] = (uintptr_t)&vsz0;
		args[9] = PAGE_READWRITE;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && base0 != 0, "map Global\\ section in Session 0");
		if (base0)
			strcpy((char *)(uintptr_t)base0, "session0-com-catalog");

		/* Open SAME section via Session 1 RootDirectory + "Global\\..." symlink */
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.root_dir = d_s1;
		oa.object_name = &u_rel;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_s1;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_SUCCESS && h_s1 != 0,
		      "Session 1 NtOpenSection(Root=\\Sessions\\1\\BaseNamedObjects, Global\\...) resolves symlink");

		memset(args, 0, sizeof(args));
		args[0] = h_s1;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&base1;
		args[6] = (uintptr_t)&vsz1;
		args[9] = PAGE_READONLY;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && base1 != 0 &&
		      strcmp((const char *)(uintptr_t)base1, "session0-com-catalog") == 0,
		      "Session 1 Global\\ view reads Session 0 section pages");

		/* Case-insensitive open via \Sessions\0\BaseNamedObjects */
		oa.root_dir = d_s0;
		oa.object_name = &u_rel_up;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		args[0] = (uintptr_t)&h_ci;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_SUCCESS && h_ci != 0,
		      "case-insensitive NtOpenSection via \\Sessions\\0\\BaseNamedObjects succeeds");

		/* OBJ_OPENIF via Session 1 Global\\ symlink returns STATUS_OBJECT_NAME_EXISTS */
		oa.root_dir = d_s1;
		oa.object_name = &u_rel;
		oa.attributes = OBJ_CASE_INSENSITIVE | OBJ_OPENIF;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_openif;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_EXISTS && h_openif != 0,
		      "Session 1 OBJ_OPENIF via Global\\ symlink returns STATUS_OBJECT_NAME_EXISTS");

		/* Session 1 Local\\ symlink isolates section to \\Sessions\\1\\BaseNamedObjects */
		snprintf(ascii_loc, sizeof(ascii_loc), "Local\\gb_s1_loc_%d", (int)getpid());
		make_ustr(&u_loc, w_loc, ascii_loc);
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.root_dir = d_s1;
		oa.object_name = &u_loc;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_loc;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h_loc != 0,
		      "create section via Session 1 Local\\ symlink succeeds");

		/* Must NOT exist in \\BaseNamedObjects (Session 0 global namespace) */
		snprintf(ascii_loc, sizeof(ascii_loc), "gb_s1_loc_%d", (int)getpid());
		make_ustr(&u_loc, w_loc, ascii_loc);
		oa.root_dir = d_bno;
		oa.object_name = &u_loc;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_bad;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && h_bad == 0,
		      "Session 1 Local\\ section is isolated from \\BaseNamedObjects");

		/* Opening a Directory via NtOpenSection returns STATUS_OBJECT_TYPE_MISMATCH */
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &u_bno;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		args[0] = (uintptr_t)&h_bad;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_OBJECT_TYPE_MISMATCH && h_bad == 0,
		      "NtOpenSection on Directory returns STATUS_OBJECT_TYPE_MISMATCH");

		if (base1) {
			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = base1;
			svc_call(s_unmap, args);
		}
		if (base0) {
			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = base0;
			svc_call(s_unmap, args);
		}
		if (h_loc)
			close_handle(h_loc);
		if (h_openif)
			close_handle(h_openif);
		if (h_ci)
			close_handle(h_ci);
		if (h_s1)
			close_handle(h_s1);
		if (h_s0)
			close_handle(h_s0);

		/* Verify auto-unlink across symlink after last close */
		oa.root_dir = d_s1;
		oa.object_name = &u_rel;
		oa.attributes = OBJ_CASE_INSENSITIVE;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_bad;
		args[1] = SECTION_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		st = svc_call(s_open, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && h_bad == 0,
		      "Global\\ section unlinks cleanly across symlinks on last close");

		if (d_s1)
			close_handle(d_s1);
		if (d_s0)
			close_handle(d_s0);
		if (d_bno)
			close_handle(d_bno);
	}

	/* 3. Cross-process NtMapViewOfSection / NtUnmapViewOfSection (used by csrss/sxssrv) */
	{
		int p2c[2], c2p[2];
		pid_t cpid;
		uint64_t h_sec = 0, sz = 4096, lbase = 0, lvsz = 0;
		struct vm_basic basic;
		struct vm_region region;
		void *private_page;
		uint32_t s_open_proc = svc_lookup("NtOpenProcess");
		uint32_t st;

		check(pipe(p2c) == 0 && pipe(c2p) == 0, "pipes for cross-process map test");
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_sec;
		args[1] = SECTION_ALL_ACCESS;
		args[3] = (uintptr_t)&sz;
		args[4] = PAGE_READWRITE;
		args[5] = SEC_COMMIT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h_sec != 0, "create section for remote map");

		memset(args, 0, sizeof(args));
		args[0] = h_sec;
		args[1] = (uint64_t)-1;
		args[2] = (uintptr_t)&lbase;
		args[6] = (uintptr_t)&lvsz;
		args[9] = PAGE_READWRITE;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && lbase != 0, "map section locally");
		strcpy((char *)(uintptr_t)lbase, "cross-proc-sxs");

		/* The child inherits the Linux VMA and its exact file identity,
		 * but the parent's reservation belongs to a different mm.
		 */
		uint64_t local_preserve[11] = { (uint64_t)-1, lbase, MEM_PRESERVE_PLACEHOLDER };
		check(svc_call(s_unmap_ex, local_preserve) == STATUS_SUCCESS,
		      "preserve a local placeholder before fork");
		private_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (private_page == MAP_FAILED)
			return 1;
		cpid = fork();
		if (cpid < 0)
			return 1;
		if (cpid == 0) {
			uint64_t rbase = 0;
			int ok = 0;

			close(p2c[1]);
			close(c2p[0]);
			if (read(p2c[0], &rbase, sizeof(rbase)) == sizeof(rbase) && rbase != 0) {
				if (strcmp((const char *)(uintptr_t)rbase, "cross-proc-sxs") == 0)
					ok = 1;
			}
			if (write(c2p[1], &ok, sizeof(ok)) != sizeof(ok))
				_exit(1);
			/* Wait for parent to unmap before exit; it may also just close the pipe. */
			if (read(p2c[0], &ok, sizeof(ok)) < 0)
				_exit(1);
			_exit(0);
		}
		close(p2c[0]);
		close(c2p[1]);

		struct { uint64_t pid; uint64_t tid; } cid = { (uint64_t)cpid << 2, 0 };
		uint64_t h_proc = 0, rbase = 0, rvsz = 0;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h_proc;
		args[1] = 0x001FFFFFU;
		args[3] = (uintptr_t)&cid;
		st = svc_call(s_open_proc, args);
		check(st == STATUS_SUCCESS && h_proc != 0, "NtOpenProcess(child) for remote map");
		/* Same virtual address, different protection in the two mm's. */
		check(!mprotect(private_page, 4096, PROT_READ) &&
		      !query_vm(UINT64_MAX, (uintptr_t)private_page, 0, &basic, sizeof(basic), NULL) &&
		      basic.protect == PAGE_READONLY && basic.type == MEM_PRIVATE,
		      "self query sees the caller's changed mapping");
		check(!query_vm(h_proc, (uintptr_t)private_page, 0, &basic, sizeof(basic), NULL) &&
		      basic.protect == PAGE_READWRITE && basic.type == MEM_PRIVATE &&
		      basic.state == MEM_COMMIT, "child query sees its own private protection");
		check(!query_vm(h_proc, (uintptr_t)private_page, 3, &region, 32, NULL) &&
		      region.type == MEM_PRIVATE && region.initial == PAGE_READWRITE &&
		      region.size >= 4096, "child region query uses the target allocation");
		{
			uint64_t limited = 0;

			args[0] = (uintptr_t)&limited;
			args[1] = 0x0008; /* PROCESS_VM_OPERATION without PROCESS_QUERY_INFORMATION */
			check(!svc_call(s_open_proc, args) && limited &&
			      query_vm(limited, (uintptr_t)private_page, 0, &basic,
				       sizeof(basic), NULL) == STATUS_ACCESS_DENIED,
			      "VM operation alone does not authorize a query");
			if (limited)
				close_handle(limited);
		}
		munmap(private_page, 4096);

		memset(args, 0, sizeof(args));
		args[0] = h_sec;
		args[1] = h_proc;
		args[2] = (uintptr_t)&rbase;
		args[6] = (uintptr_t)&rvsz;
		args[9] = PAGE_READONLY;
		rbase = lbase;
		rvsz = lvsz;
		check(svc_call(s_map, args) == STATUS_CONFLICTING_ADDRESSES,
		      "child cannot claim its parent's inherited placeholder");
		args[1] = (uint64_t)-1;
		rbase = lbase;
		rvsz = lvsz;
		check(svc_call(s_map, args) == STATUS_SUCCESS && rbase == lbase &&
		      !strcmp((const char *)(uintptr_t)lbase, "cross-proc-sxs"),
		      "parent can still replace its own placeholder after fork");
		args[1] = h_proc;
		rbase = rvsz = 0;
		st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && rbase != 0 && rvsz == 4096,
		      "NtMapViewOfSection maps section into remote process");

		uint64_t preserve_args[11] = { h_proc, rbase, MEM_PRESERVE_PLACEHOLDER };
		uint64_t original = rbase;
		st = svc_call(s_unmap_ex, preserve_args);
		check(st == STATUS_SUCCESS, "preserve the remote view in its own address space");
		check(!query_vm(h_proc, rbase, 0, &basic, sizeof(basic), NULL) &&
		      basic.state == MEM_RESERVE && basic.allocation == rbase && !basic.protect,
		      "remote placeholder reports reserved and inaccessible");
		check(!query_vm(h_proc, rbase, 7, &region, sizeof(region), NULL) &&
		      (region.type & 0x100) && !region.commit, "placeholder has no commit charge");
		if (st == STATUS_SUCCESS)
			st = svc_call(s_map, args);
		check(st == STATUS_SUCCESS && rbase == original && rvsz == 4096,
		      "replace the remote placeholder in its own address space");
		int child_ok = 0;
		uint64_t readable = st == STATUS_SUCCESS ? rbase : 0;
		check(write(p2c[1], &readable, sizeof(readable)) == sizeof(readable) &&
		      read(c2p[0], &child_ok, sizeof(child_ok)) == sizeof(child_ok) && child_ok == 1,
		      "remote process read exact payload from mapped view");

		memset(args, 0, sizeof(args));
		args[0] = h_proc;
		args[1] = rbase;
		st = svc_call(s_unmap, args);
		check(st == STATUS_SUCCESS, "NtUnmapViewOfSection unmaps remote process view");
		check(!query_vm(h_proc, rbase, 0, &basic, sizeof(basic), NULL) &&
		      basic.state == MEM_FREE && !basic.allocation && !basic.type &&
		      basic.base == rbase && basic.size >= 4096,
		      "remote unmap exposes a real free range in the child");

		check(write(p2c[1], &child_ok, sizeof(child_ok)) == sizeof(child_ok), "tell the child to end");
		close(p2c[1]);
		close(c2p[0]);
		waitpid(cpid, NULL, 0);
		close_handle(h_proc);

		memset(args, 0, sizeof(args));
		args[0] = (uint64_t)-1;
		args[1] = lbase;
		svc_call(s_unmap, args);
		close_handle(h_sec);
	}

	close(g_fd);
	printf("section_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
