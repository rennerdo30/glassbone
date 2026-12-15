// SPDX-License-Identifier: GPL-2.0-only
/*
 * Cross-process regression for named pagefile NT Section objects on /dev/glassbone:
 * preferred & SEC_BASED placement, handle grants, COW read-only grant, view-size
 * bounds/overflow checks, no growth past section, and non-destructive
 * MAP_FIXED_NOREPLACE collisions across independent processes (no inherited VMA).
 *
 * Build:
 *   cc -O2 -Wall -Wextra -Werror -pthread -Iinclude \
 *      samples/named_section/named_section.c -o named_section
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include "glassbone_uapi.h"
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define PTR(p)                       ((uint64_t)(uintptr_t)(p))
#define ARRAY_LEN(a)                 (sizeof(a) / sizeof((a)[0]))
#define PAGE_SZ                      4096ULL
#define GRAN_SZ                      0x10000ULL
#define COMMIT_SZ                    (2ULL * GRAN_SZ)
#define SPACER_SZ                    (16ULL * GRAN_SZ)
#define IO_TMO_MS                    5000
#define CHILD_TMO_MS                 10000
#define VIEW_UNMAP                   2ULL

#define STATUS_SUCCESS               0x00000000U
#define STATUS_UNSUCCESSFUL          0xC0000001U
#define STATUS_INVALID_PARAMETER     0xC000000DU
#define STATUS_CONFLICTING_ADDRESSES 0xC0000018U
#define STATUS_MAPPED_ALIGNMENT      0xC0000220U
#define STATUS_INVALID_VIEW_SIZE     0xC000001FU
#define STATUS_ACCESS_DENIED         0xC0000022U
#define STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034U
#define STATUS_INTEGER_OVERFLOW      0xC0000095U

#define SECTION_QUERY                0x00000001U
#define SECTION_MAP_WRITE            0x00000002U
#define SECTION_MAP_READ             0x00000004U
#define SECTION_MAP_EXECUTE          0x00000008U
#define SECTION_ALL_ACCESS           0x000F001FU
#define PAGE_READONLY                0x00000002U
#define PAGE_READWRITE               0x00000004U
#define PAGE_WRITECOPY               0x00000008U
#define SEC_BASED                    0x00200000U
#define SEC_RESERVE                  0x04000000U
#define SEC_COMMIT                   0x08000000U

#define COMMIT_MAGIC                 0x534543434F4D4D31ULL
#define RESERVE_MAGIC                0x5345435245535632ULL
#define BASED_MAGIC                  0x5345434241534533ULL
#define ITEM_MAGIC                   0xC0FFEE2233445566ULL
#define CLIENT_ACK_MAGIC             0xA1B2C3D4E5F60718ULL
#define BASED_ACK_MAGIC              0x1807F6E5D4C3B2A1ULL
#define INC_HEAD_MAGIC               0x1122334455667788ULL
#define INC_TAIL_MAGIC               0x8877665544332211ULL

enum { S_CREATE, S_OPEN, S_MAP, S_MAP_EX, S_UNMAP, S_QUERY, S_COUNT };

struct ustr { uint16_t len, max_len; uint32_t pad; uint64_t buf; };
struct obj_attr { uint32_t len, p0; uint64_t root, name; uint32_t attrs, p1; uint64_t sd, qos; };
struct sec_basic_info { uint64_t base_addr; uint32_t alloc_attrs, pad; uint64_t max_size; };
struct shared_payload {
	uint64_t magic, self_ptr, item_ptr, client_ack;
	char server_msg[64], client_msg[64];
	uint64_t items[4];
};
struct start_msg { char names[3][128]; uint64_t bases[3]; };
struct child_result { int pass, fail; };

_Static_assert(sizeof(struct ustr) == 16, "UNICODE_STRING x64 size");
_Static_assert(sizeof(struct obj_attr) == 48, "OBJECT_ATTRIBUTES x64 size");
_Static_assert(sizeof(struct sec_basic_info) == 24, "SECTION_BASIC_INFORMATION size");

static int g_fd = -1, g_pass, g_fail;
static int32_t g_svc[S_COUNT];

static void check_impl(int cond, uint32_t st, int show_st, const char *msg)
{
	if (cond) { g_pass++; return; }
	g_fail++;
	if (show_st) fprintf(stderr, "FAIL: %s (status=0x%08" PRIx32 ")\n", msg, st);
	else fprintf(stderr, "FAIL: %s\n", msg);
}
#define check(c, m)       check_impl((c), 0, 0, (m))
#define check_st(c, s, m) check_impl((c), (s), 1, (m))

static uint64_t now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int io_all_tmo(int fd, void *buf, size_t len, int is_write, int tmo_ms)
{
	uint8_t *p = (uint8_t *)buf;
	uint64_t deadline = now_ms() + (uint64_t)tmo_ms;
	size_t done = 0;

	while (done < len) {
		uint64_t cur = now_ms();
		struct pollfd pfd = { .fd = fd, .events = is_write ? POLLOUT : POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, cur < deadline ? (int)(deadline - cur) : 0);
		ssize_t n;

		if (pr < 0 && errno == EINTR) continue;
		if (pr <= 0) return -1;
		n = is_write ? write(fd, p + done, len - done) : read(fd, p + done, len - done);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		done += (size_t)n;
	}
	return 0;
}

static uint32_t svc_call(int id, const uint64_t args[11])
{
	struct gb_service_call req;
	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc[id];
	memcpy(req.args, args, 11 * sizeof(uint64_t));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0 ?
		STATUS_UNSUCCESSFUL : (uint32_t)req.nt_status;
}

static uint32_t close_handle(uint64_t h)
{
	struct gb_handle_op op;
	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) < 0 ?
		STATUS_UNSUCCESSFUL : (uint32_t)op.nt_status;
}

static uint32_t named_sec_op(int create, const char *name, uint32_t access, uint64_t max_sz,
			     uint32_t prot, uint32_t attrs, uint64_t *out_h)
{
	uint16_t wbuf[160];
	struct ustr us;
	struct obj_attr oa;
	uint64_t sz = max_sz, a[11] = { PTR(out_h), access, PTR(&oa), 0, 0, 0, 0, 0, 0, 0, 0 };
	size_t i = 0;

	*out_h = 0;
	while (name[i] && i + 1 < ARRAY_LEN(wbuf)) { wbuf[i] = (uint16_t)(unsigned char)name[i]; i++; }
	wbuf[i] = 0;
	memset(&us, 0, sizeof(us)); memset(&oa, 0, sizeof(oa));
	us.len = (uint16_t)(i * 2); us.max_len = (uint16_t)((i + 1) * 2); us.buf = PTR(wbuf);
	oa.len = sizeof(oa); oa.name = PTR(&us);
	if (create) { a[3] = PTR(&sz); a[4] = prot; a[5] = attrs; return svc_call(S_CREATE, a); }
	return svc_call(S_OPEN, a);
}

static uint32_t map_view(uint64_t sec, uint64_t *base, uint64_t *off,
			 uint64_t *vsz, uint32_t prot, int use_ex)
{
	uint64_t a[11] = { sec, (uint64_t)-1, PTR(base), 0, 0, 0, 0, 0, 0, 0, 0 };
	if (use_ex) { a[3] = off ? PTR(off) : 0; a[4] = PTR(vsz); a[6] = prot; return svc_call(S_MAP_EX, a); }
	a[5] = off ? PTR(off) : 0; a[6] = PTR(vsz); a[7] = VIEW_UNMAP; a[9] = prot;
	return svc_call(S_MAP, a);
}

static uint32_t unmap_view(uint64_t base)
{
	uint64_t a[11] = { (uint64_t)-1, base, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	return svc_call(S_UNMAP, a);
}

static uint32_t query_sec_basic(uint64_t sec, struct sec_basic_info *bi)
{
	uint64_t ret_len = 0, a[11] = { sec, 0, PTR(bi), sizeof(*bi), PTR(&ret_len), 0, 0, 0, 0, 0, 0 };
	memset(bi, 0, sizeof(*bi));
	return svc_call(S_QUERY, a);
}

static void populate_payload(uint64_t base, uint64_t magic, const char *msg)
{
	struct shared_payload *p = (struct shared_payload *)(uintptr_t)base;
	memset(p, 0, sizeof(*p));
	p->magic = magic; p->self_ptr = PTR(p->server_msg); p->item_ptr = PTR(&p->items[2]);
	snprintf(p->server_msg, sizeof(p->server_msg), "%s", msg);
	p->items[2] = ITEM_MAGIC;
}

static int payload_ptrs_valid(uint64_t base, uint64_t want, uint64_t magic, const char *msg)
{
	const struct shared_payload *p;
	if (!base || base != want) return 0;
	p = (const struct shared_payload *)(uintptr_t)base;
	if (p->magic != magic || p->self_ptr != PTR(p->server_msg) || p->item_ptr != PTR(&p->items[2]))
		return 0;
	return strcmp((const char *)(uintptr_t)p->self_ptr, msg) == 0 &&
	       *(const uint64_t *)(uintptr_t)p->item_ptr == ITEM_MAGIC;
}

static void expect_denied(uint64_t sec, uint32_t prot, int use_ex, const char *msg)
{
	uint64_t base = 0, vsz = 0;
	uint32_t st = map_view(sec, &base, NULL, &vsz, prot, use_ex);
	check_st(st == STATUS_ACCESS_DENIED && base == 0, st, msg);
	if (st == STATUS_SUCCESS && base != 0) unmap_view(base);
}

static void *reserve_incumbent(uint64_t addr, size_t len, uint64_t head, uint64_t tail)
{
	void *p = mmap((void *)(uintptr_t)addr, len, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	volatile uint64_t *vp;
	if (p == MAP_FAILED) return NULL;
	if (PTR(p) != addr) { munmap(p, len); return NULL; }
	vp = (volatile uint64_t *)p;
	vp[0] = head; vp[(len - PAGE_SZ) / sizeof(uint64_t)] = tail;
	return p;
}

static int incumbent_intact(void *p, size_t len, uint64_t head, uint64_t tail)
{
	volatile uint64_t *vp = (volatile uint64_t *)p;
	return vp[0] == head && vp[(len - PAGE_SZ) / sizeof(uint64_t)] == tail;
}

static void test_ordinary_collision(uint64_t sec, uint64_t pref, uint64_t len, uint64_t magic,
				    const char *msg, uint64_t salt, const char *tag)
{
	uint64_t alt = 0, vsz = 0, h = INC_HEAD_MAGIC ^ salt, t = INC_TAIL_MAGIC ^ salt;
	void *inc = reserve_incumbent(pref, (size_t)len, h, t);
	uint32_t st;

	check(inc != NULL, tag);
	if (!inc) return;
	st = map_view(sec, &alt, NULL, &vsz, PAGE_READONLY, 0);
	check_st(st == STATUS_SUCCESS && alt != 0 && (alt & (GRAN_SZ - 1ULL)) == 0 &&
		 vsz == len && (alt + vsz <= pref || pref + len <= alt),
		 st, "ordinary named section relocates on collision");
	check(incumbent_intact(inc, (size_t)len, h, t), "ordinary collision preserves incumbent");
	if (st == STATUS_SUCCESS && alt != 0) {
		const struct shared_payload *ap = (const struct shared_payload *)(uintptr_t)alt;
		check(ap->magic == magic && strcmp(ap->server_msg, msg) == 0, "relocated ordinary view reads shared bytes");
		unmap_view(alt);
	}
	munmap(inc, (size_t)len);
}

static void child_test_commit_grants_and_sizes(const struct start_msg *m)
{
	static const struct { uint32_t access; int all3; const char *label; } bad_grants[] = {
		{ SECTION_QUERY,       1, "SECTION_QUERY denies mapping" },
		{ SECTION_MAP_WRITE,   0, "SECTION_MAP_WRITE-only denies PAGE_READONLY" },
		{ SECTION_MAP_EXECUTE, 0, "SECTION_MAP_EXECUTE-only denies PAGE_READONLY" },
	};
	static const struct {
		int has_off, ovf; uint64_t off, vsz; uint32_t want; const char *label;
	} bad_sizes[] = {
		{ 0, 0, 0, COMMIT_SZ + 1, STATUS_INVALID_VIEW_SIZE, "reject ViewSize +1 past section" },
		{ 0, 0, 0, COMMIT_SZ + GRAN_SZ, STATUS_INVALID_VIEW_SIZE, "reject ViewSize +64KB past section" },
		{ 1, 0, GRAN_SZ, GRAN_SZ + PAGE_SZ, STATUS_INVALID_VIEW_SIZE, "reject offset+ViewSize past section" },
		{ 1, 0, COMMIT_SZ, PAGE_SZ, STATUS_INVALID_VIEW_SIZE, "reject offset at section end" },
		{ 1, 0, (uint64_t)(int64_t)-4096, PAGE_SZ, STATUS_INVALID_PARAMETER, "reject negative SectionOffset" },
		{ 0, 1, 0, UINT64_MAX, 0, "reject UINT64_MAX ViewSize overflow" },
		{ 0, 1, 0, UINT64_MAX - 4095ULL, 0, "reject PAGE_ALIGN-wrap ViewSize overflow" },
		{ 1, 0, PAGE_SZ, PAGE_SZ, STATUS_MAPPED_ALIGNMENT, "user mapping requires 64 KiB alignment" },
		{ 1, 0, PAGE_SZ, UINT64_MAX - 2048ULL, STATUS_MAPPED_ALIGNMENT, "check alignment before addition" },
		{ 1, 1, GRAN_SZ, UINT64_MAX - (GRAN_SZ - 1ULL), 0, "reject aligned offset+ViewSize overflow" },
	};
	uint64_t h_rw = 0, h_ro = 0, base = 0, vsz = 0;
	struct sec_basic_info bi;
	uint32_t st;
	size_t i;

	st = named_sec_op(0, m->names[0], SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY, 0, 0, 0, &h_rw);
	check_st(st == STATUS_SUCCESS && h_rw != 0, st, "child NtOpenSection(RW)");
	if (st != STATUS_SUCCESS || !h_rw) return;

	st = map_view(h_rw, &base, NULL, &vsz, PAGE_READWRITE, 0);
	check_st(st == STATUS_SUCCESS && base != 0 && (base & (GRAN_SZ - 1ULL)) == 0 &&
		 vsz == COMMIT_SZ, st, "child RW view maps 64KB-aligned full size");
	check(base == m->bases[0], "named SEC_COMMIT picks same aligned base when free");
	check(payload_ptrs_valid(base, m->bases[0], COMMIT_MAGIC, "parent-commit-payload"),
	      "pointer-containing payload readable directly in client");
	if (st == STATUS_SUCCESS && base != 0) {
		struct shared_payload *p = (struct shared_payload *)(uintptr_t)base;
		check(p->magic == COMMIT_MAGIC && strcmp(p->server_msg, "parent-commit-payload") == 0,
		      "client reads shared bytes from independent view");
		p->client_ack = CLIENT_ACK_MAGIC;
		snprintf(p->client_msg, sizeof(p->client_msg), "%s", "client-rw-reply");
		unmap_view(base);
	}

	st = named_sec_op(0, m->names[0], SECTION_MAP_READ, 0, 0, 0, &h_ro);
	check_st(st == STATUS_SUCCESS && h_ro != 0, st, "child NtOpenSection(MAP_READ)");
	if (st == STATUS_SUCCESS && h_ro != 0) {
		expect_denied(h_ro, PAGE_READWRITE, 0, "SECTION_MAP_READ denies shared PAGE_READWRITE");
		expect_denied(h_ro, PAGE_READWRITE, 1, "SECTION_MAP_READ denies MapViewEx PAGE_READWRITE");
		base = 0; vsz = 0;
		st = map_view(h_ro, &base, NULL, &vsz, PAGE_READONLY, 0);
		check_st(st == STATUS_SUCCESS && base == m->bases[0] && vsz == COMMIT_SZ,
			 st, "SECTION_MAP_READ maps PAGE_READONLY at preferred base");
		if (st == STATUS_SUCCESS && base != 0) unmap_view(base);
		base = 0; vsz = 0;
		st = map_view(h_ro, &base, NULL, &vsz, PAGE_WRITECOPY, 0);
		check_st(st == STATUS_SUCCESS && base != 0 && (base & (GRAN_SZ - 1ULL)) == 0 &&
			 vsz == COMMIT_SZ, st, "COW (PAGE_WRITECOPY) succeeds with SECTION_MAP_READ only");
		if (st == STATUS_SUCCESS && base != 0) {
			struct shared_payload *cp = (struct shared_payload *)(uintptr_t)base;
			check(cp->magic == COMMIT_MAGIC && strcmp(cp->server_msg, "parent-commit-payload") == 0,
			      "COW view reads initial shared bytes");
			snprintf(cp->server_msg, sizeof(cp->server_msg), "%s", "cow-local-only");
			cp->client_ack = 0xBAD0C0DEULL;
			check(strcmp(cp->server_msg, "cow-local-only") == 0, "COW accepts private write");
			unmap_view(base);
		}
		st = query_sec_basic(h_ro, &bi);
		check_st(st == STATUS_ACCESS_DENIED, st, "NtQuerySection denied without SECTION_QUERY");
		close_handle(h_ro);
	}

	for (i = 0; i < ARRAY_LEN(bad_grants); i++) {
		uint64_t h = 0;
		if (named_sec_op(0, m->names[0], bad_grants[i].access, 0, 0, 0, &h) == STATUS_SUCCESS && h) {
			expect_denied(h, PAGE_READONLY, 0, bad_grants[i].label);
			if (bad_grants[i].access == SECTION_MAP_WRITE) {
				uint64_t writable = 0, length = PAGE_SZ;

				expect_denied(h, PAGE_WRITECOPY, 0, "write-only grant denies copy-on-write");
				st = map_view(h, &writable, NULL, &length, PAGE_READWRITE, 0);
				check_st(!st && writable && length == PAGE_SZ, st, "write-only grant permits PAGE_READWRITE");
				if (!st && writable)
					check(!unmap_view(writable), "unmap writable grant");
			}
			if (bad_grants[i].all3) {
				expect_denied(h, PAGE_READWRITE, 0, bad_grants[i].label);
				expect_denied(h, PAGE_WRITECOPY, 0, bad_grants[i].label);
			}
			close_handle(h);
		} else check(0, bad_grants[i].label);
	}
	st = query_sec_basic(h_rw, &bi);
	check_st(st == STATUS_SUCCESS && bi.max_size == COMMIT_SZ, st, "initial section size exact");
	for (i = 0; i < ARRAY_LEN(bad_sizes); i++) {
		uint64_t b = 0, sz = bad_sizes[i].vsz, soff = bad_sizes[i].off;
		int ok;
		st = map_view(h_rw, &b, bad_sizes[i].has_off ? &soff : NULL, &sz, PAGE_READWRITE, 0);
		ok = bad_sizes[i].ovf ? (st == STATUS_INVALID_VIEW_SIZE || st == STATUS_INVALID_PARAMETER ||
					 st == STATUS_INTEGER_OVERFLOW) : (st == bad_sizes[i].want);
		check_st(ok && b == 0, st, bad_sizes[i].label);
		if (st == STATUS_SUCCESS && b != 0) unmap_view(b);
	}
	st = query_sec_basic(h_rw, &bi);
	check_st(st == STATUS_SUCCESS && bi.max_size == COMMIT_SZ, st, "oversized/overflow maps do not grow section");
	test_ordinary_collision(h_rw, m->bases[0], COMMIT_SZ, COMMIT_MAGIC, "parent-commit-payload",
				0ULL, "reserve SEC_COMMIT preferred range via MAP_FIXED_NOREPLACE");
	close_handle(h_rw);
}

static void child_test_reserve_and_based(const struct start_msg *m)
{
	uint64_t h_res = 0, h_based = 0, base = 0, vsz = 0;
	void *inc;
	uint32_t st;

	st = named_sec_op(0, m->names[1], SECTION_MAP_READ | SECTION_MAP_WRITE, 0, 0, 0, &h_res);
	check_st(st == STATUS_SUCCESS && h_res != 0, st, "child NtOpenSection(SEC_RESERVE)");
	if (st == STATUS_SUCCESS && h_res != 0) {
		st = map_view(h_res, &base, NULL, &vsz, PAGE_READONLY, 0);
		check_st(st == STATUS_SUCCESS && base == m->bases[1] && (base & (GRAN_SZ - 1ULL)) == 0 &&
			 vsz == GRAN_SZ, st, "named SEC_RESERVE maps at same aligned base when free");
		check(payload_ptrs_valid(base, m->bases[1], RESERVE_MAGIC, "parent-reserve-payload"),
		      "SEC_RESERVE pointer payload readable directly in client");
		if (st == STATUS_SUCCESS && base != 0) unmap_view(base);
		test_ordinary_collision(h_res, m->bases[1], GRAN_SZ, RESERVE_MAGIC, "parent-reserve-payload",
					1ULL, "reserve SEC_RESERVE preferred range via MAP_FIXED_NOREPLACE");
		close_handle(h_res);
	}
	st = named_sec_op(0, m->names[2], SECTION_MAP_READ | SECTION_MAP_WRITE, 0, 0, 0, &h_based);
	check_st(st == STATUS_SUCCESS && h_based != 0, st, "child NtOpenSection(SEC_BASED)");
	if (st == STATUS_SUCCESS && h_based != 0) {
		inc = reserve_incumbent(m->bases[2], GRAN_SZ, INC_HEAD_MAGIC ^ 2ULL, INC_TAIL_MAGIC ^ 2ULL);
		check(inc != NULL, "reserve SEC_BASED preferred range via MAP_FIXED_NOREPLACE");
		if (inc) {
			base = 0; vsz = 0;
			st = map_view(h_based, &base, NULL, &vsz, PAGE_READWRITE, 0);
			check_st(st == STATUS_CONFLICTING_ADDRESSES && base == 0, st,
				 "SEC_BASED collision returns STATUS_CONFLICTING_ADDRESSES");
			if (st == STATUS_SUCCESS && base != 0) unmap_view(base);
			check(incumbent_intact(inc, GRAN_SZ, INC_HEAD_MAGIC ^ 2ULL, INC_TAIL_MAGIC ^ 2ULL),
			      "SEC_BASED collision preserves incumbent mapping");
			munmap(inc, GRAN_SZ);
		}
		base = 0; vsz = 0;
		st = map_view(h_based, &base, NULL, &vsz, PAGE_READWRITE, 0);
		check_st(st == STATUS_SUCCESS && base == m->bases[2] && (base & (GRAN_SZ - 1ULL)) == 0 &&
			 vsz == GRAN_SZ, st, "SEC_BASED succeeds at exact base after incumbent release");
		check(payload_ptrs_valid(base, m->bases[2], BASED_MAGIC, "parent-based-payload"),
		      "SEC_BASED pointer payload readable directly after release");
		if (st == STATUS_SUCCESS && base != 0) {
			struct shared_payload *bp = (struct shared_payload *)(uintptr_t)base;
			bp->client_ack = BASED_ACK_MAGIC;
			snprintf(bp->client_msg, sizeof(bp->client_msg), "%s", "based-client-ok");
			unmap_view(base);
		}
		close_handle(h_based);
	}
}

static int reap_child_bounded(pid_t pid, int tmo_ms)
{
	uint64_t deadline = now_ms() + (uint64_t)tmo_ms;
	int wstatus = 0;

	for (;;) {
		pid_t r = waitpid(pid, &wstatus, WNOHANG);
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
		if (r == pid) return WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
		if (r < 0 && errno != EINTR) return -1;
		if (now_ms() >= deadline) { kill(pid, SIGKILL); (void)waitpid(pid, &wstatus, 0); return -1; }
		nanosleep(&ts, NULL);
	}
}

int main(void)
{
	static const char *const svc_names[S_COUNT] = {
		"NtCreateSection", "NtOpenSection", "NtMapViewOfSection",
		"NtMapViewOfSectionEx", "NtUnmapViewOfSection", "NtQuerySection",
	};
	static const struct {
		char tag; uint64_t sz, magic; uint32_t attrs; const char *msg;
	} specs[3] = {
		{ 'c', COMMIT_SZ, COMMIT_MAGIC,  SEC_COMMIT,             "parent-commit-payload" },
		{ 'r', GRAN_SZ,   RESERVE_MAGIC, SEC_RESERVE,            "parent-reserve-payload" },
		{ 'b', GRAN_SZ,   BASED_MAGIC,   SEC_BASED | SEC_COMMIT, "parent-based-payload" },
	};
	int p2c[2] = { -1, -1 }, c2p[2] = { -1, -1 }, setup_ok = 1;
	struct start_msg msg;
	struct child_result cres = { 0, 0 };
	uint64_t handles[3] = { 0, 0, 0 }, h_tmp = 0, nonce;
	void *spacer = MAP_FAILED;
	pid_t pid;
	uint32_t st;
	size_t i;

	alarm(20);
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) { perror("open /dev/glassbone"); return 1; }
	for (i = 0; i < ARRAY_LEN(svc_names); i++) {
		struct gb_service_lookup req;
		memset(&req, 0, sizeof(req));
		snprintf(req.name, sizeof(req.name), "%s", svc_names[i]);
		g_svc[i] = ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0 ? -1 : req.service;
		check(g_svc[i] >= 0, svc_names[i]);
	}
	if (g_fail || pipe(p2c) != 0 || pipe(c2p) != 0) {
		if (p2c[0] >= 0) close(p2c[0]);
		if (p2c[1] >= 0) close(p2c[1]);
		close(g_fd); return 1;
	}
	/* Fork BEFORE creating or mapping any view so child inherits zero test VMAs. */
	pid = fork();
	if (pid < 0) {
		perror("fork");
		close(p2c[0]); close(p2c[1]); close(c2p[0]); close(c2p[1]); close(g_fd); return 1;
	}
	if (pid == 0) {
		struct start_msg cmsg;
		struct child_result out;
		alarm(15);
		close(p2c[1]); close(c2p[0]); close(g_fd);
		g_pass = 0; g_fail = 0;
		g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
		if (g_fd < 0) check(0, "child open /dev/glassbone");
		else if (io_all_tmo(p2c[0], &cmsg, sizeof(cmsg), 0, IO_TMO_MS) != 0) check(0, "child recv timeout");
		else { child_test_commit_grants_and_sizes(&cmsg); child_test_reserve_and_based(&cmsg); }
		if (g_fd >= 0) close(g_fd);
		fflush(stderr);
		out.pass = g_pass; out.fail = g_fail;
		(void)io_all_tmo(c2p[1], &out, sizeof(out), 1, IO_TMO_MS);
		close(p2c[0]); close(c2p[1]);
		_exit(g_fail == 0 ? 0 : 1);
	}
	close(p2c[0]); close(c2p[1]);
	spacer = mmap(NULL, SPACER_SZ, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check(spacer != MAP_FAILED, "allocate parent VA spacer");
	memset(&msg, 0, sizeof(msg));
	nonce = now_ms();
	for (i = 0; i < ARRAY_LEN(specs); i++) {
		uint64_t vsz = 0;
		snprintf(msg.names[i], sizeof(msg.names[i]), "\\BaseNamedObjects\\gb_nsec_%ld_%" PRIu64 "_%c",
			 (long)getpid(), nonce, specs[i].tag);
		if (i == 0) {
			st = named_sec_op(1, msg.names[0], SECTION_ALL_ACCESS, (uint64_t)(int64_t)-4096,
					  PAGE_READWRITE, SEC_COMMIT, &h_tmp);
			check_st(st == STATUS_INVALID_PARAMETER && h_tmp == 0, st, "reject negative MaximumSize");
			if (h_tmp) close_handle(h_tmp);
		}
		st = named_sec_op(1, msg.names[i], SECTION_ALL_ACCESS, specs[i].sz,
				  PAGE_READWRITE, specs[i].attrs, &handles[i]);
		check_st(st == STATUS_SUCCESS && handles[i] != 0, st, "parent NtCreateSection");
		if (st != STATUS_SUCCESS || !handles[i]) { setup_ok = 0; continue; }
		st = map_view(handles[i], &msg.bases[i], NULL, &vsz, PAGE_READWRITE, 0);
		check_st(st == STATUS_SUCCESS && msg.bases[i] != 0 &&
			 (msg.bases[i] & (GRAN_SZ - 1ULL)) == 0 && vsz == specs[i].sz,
			 st, "parent maps 64KB-aligned section view");
		if (st == STATUS_SUCCESS && msg.bases[i] != 0) populate_payload(msg.bases[i], specs[i].magic, specs[i].msg);
		else setup_ok = 0;
	}
	if (setup_ok && io_all_tmo(p2c[1], &msg, sizeof(msg), 1, IO_TMO_MS) == 0 &&
	    io_all_tmo(c2p[0], &cres, sizeof(cres), 0, IO_TMO_MS) == 0) {
		g_pass += cres.pass; g_fail += cres.fail;
	} else {
		check(0, "parent-child setup and pipe exchange succeeded");
	}
	close(p2c[1]); close(c2p[0]);
	check(reap_child_bounded(pid, CHILD_TMO_MS) >= 0, "child exited cleanly within timeout");
	if (msg.bases[0]) {
		const struct shared_payload *p = (const struct shared_payload *)(uintptr_t)msg.bases[0];
		check(p->client_ack == CLIENT_ACK_MAGIC && strcmp(p->client_msg, "client-rw-reply") == 0,
		      "parent observes client RW writes in shared SEC_COMMIT view");
		check(strcmp(p->server_msg, "parent-commit-payload") == 0, "COW write did not mutate shared view");
	}
	if (msg.bases[2]) {
		const struct shared_payload *bp = (const struct shared_payload *)(uintptr_t)msg.bases[2];
		check(bp->client_ack == BASED_ACK_MAGIC && strcmp(bp->client_msg, "based-client-ok") == 0,
		      "parent observes client write in SEC_BASED view after release");
	}
	for (i = 0; i < ARRAY_LEN(specs); i++) {
		if (msg.bases[i]) unmap_view(msg.bases[i]);
		if (handles[i]) close_handle(handles[i]);
		st = named_sec_op(0, msg.names[i], SECTION_MAP_READ, 0, 0, 0, &h_tmp);
		check_st(st == STATUS_OBJECT_NAME_NOT_FOUND, st, "named section unlinks on last close");
		if (h_tmp) close_handle(h_tmp);
	}
	if (spacer != MAP_FAILED) munmap(spacer, SPACER_SZ);
	close(g_fd);
	printf("named_section: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
