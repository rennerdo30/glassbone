// SPDX-License-Identifier: GPL-2.0-only
/*
 * Standalone Linux contract tests for /dev/glassbone KUSER_SHARED_DATA mmap
 * (GB_MMAP_KUSER_SHARED_DATA at 0x7ffe0000, one read-only non-exec shared page).
 *
 * Build: cc -O2 -Wall -Wextra -Werror -I../../include -o shared_data shared_data.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

_Static_assert(GB_MMAP_KUSER_SHARED_DATA == 0x7ffe0000ULL,
	       "GB_MMAP_KUSER_SHARED_DATA byte offset");

/* Clean-room NT 10.0/11 x64 KUSER_SHARED_DATA offsets */
#define KSD_OFF_TICK_MULT        0x004U
#define KSD_OFF_INTERRUPT_TIME   0x008U
#define KSD_OFF_SYSTEM_TIME      0x014U
#define KSD_OFF_IMG_NUM_LOW      0x02CU
#define KSD_OFF_IMG_NUM_HIGH     0x02EU
#define KSD_OFF_NT_SYSTEM_ROOT   0x030U
#define KSD_OFF_LARGE_PAGE_MIN   0x244U
#define KSD_OFF_NT_BUILD_NUM     0x260U
#define KSD_OFF_NT_PRODUCT_TYPE  0x264U
#define KSD_OFF_PRODUCT_VALID    0x268U
#define KSD_OFF_NT_MAJOR_VER     0x26CU
#define KSD_OFF_NT_MINOR_VER     0x270U
#define KSD_OFF_PROC_FEATURES    0x274U
#define KSD_OFF_PHYS_PAGES       0x2E8U
#define KSD_OFF_QPC_FREQUENCY    0x300U
#define KSD_OFF_TICK_COUNT       0x320U
#define KSD_OFF_COOKIE           0x330U
#define KSD_OFF_ACTIVE_CPUS      0x3C0U

#define NT_EPOCH_100NS           116444736000000000ULL
#define NT_MIN_VALID_FILETIME    130000000000000000ULL /* after year 2012 */
#define HNS_PER_MS               10000ULL
#define HNS_PER_SEC              10000000ULL
#define JITTER_500MS_HNS         (500ULL * HNS_PER_MS)
#define JITTER_1000MS_HNS        (1000ULL * HNS_PER_MS)
#define DELAY_MS                 60U

struct shared_snapshot {
	uint32_t major;
	uint32_t minor;
	uint32_t build;
	uint32_t product_type;
	uint8_t  product_valid;
	uint16_t img_low;
	uint16_t img_high;
	uint32_t large_page_min;
	uint32_t tick_mult;
	uint32_t phys_pages;
	uint32_t active_cpus;
	uint32_t cookie;
	uint64_t qpc_freq;
	uint64_t sys_time;
	uint64_t intr_time;
	uint64_t tick_count;
	uint64_t sysroot_hash;
};

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL shared_data line %d: %s\n", __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

static uint64_t abs_diff_u64(uint64_t a, uint64_t b)
{
	return a >= b ? (a - b) : (b - a);
}

static uint64_t tick_to_ms(uint64_t ticks, uint32_t mult)
{
	uint64_t hi = ticks >> 32;
	uint64_t lo = ticks & 0xFFFFFFFFULL;

	return ((hi * (uint64_t)mult) << 8) + ((lo * (uint64_t)mult) >> 24);
}

static uint8_t ksd_u8(const volatile uint8_t *base, size_t off)
{
	return *(const volatile uint8_t *)(base + off);
}

static uint16_t ksd_u16(const volatile uint8_t *base, size_t off)
{
	return *(const volatile uint16_t *)(const volatile void *)(base + off);
}

static uint32_t ksd_u32(const volatile uint8_t *base, size_t off)
{
	return *(const volatile uint32_t *)(const volatile void *)(base + off);
}

static uint64_t ksd_u64(const volatile uint8_t *base, size_t off)
{
	return *(const volatile uint64_t *)(const volatile void *)(base + off);
}

static int read_ksystem_time(const volatile uint8_t *base, size_t off, uint64_t *out)
{
	const volatile uint32_t *lo_p =
		(const volatile uint32_t *)(const volatile void *)(base + off + 0U);
	const volatile uint32_t *hi1_p =
		(const volatile uint32_t *)(const volatile void *)(base + off + 4U);
	const volatile uint32_t *hi2_p =
		(const volatile uint32_t *)(const volatile void *)(base + off + 8U);

	for (unsigned i = 0; i < 64U; i++) {
		uint32_t hi1 = __atomic_load_n(hi1_p, __ATOMIC_ACQUIRE);
		uint32_t lo  = __atomic_load_n(lo_p,  __ATOMIC_ACQUIRE);
		uint32_t hi2 = __atomic_load_n(hi2_p, __ATOMIC_ACQUIRE);

		if (hi1 == hi2) {
			*out = ((uint64_t)hi1 << 32) | (uint64_t)lo;
			return 1;
		}
	}
	return 0;
}

static int hash_sysroot(const volatile uint8_t *base, uint64_t *out_hash)
{
	uint64_t h = 14695981039346656037ULL;
	uint16_t c0 = ksd_u16(base, KSD_OFF_NT_SYSTEM_ROOT + 0U);
	uint16_t c1 = ksd_u16(base, KSD_OFF_NT_SYSTEM_ROOT + 2U);
	uint16_t c2 = ksd_u16(base, KSD_OFF_NT_SYSTEM_ROOT + 4U);
	int saw_nul = 0;

	if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')) ||
	    c1 != ':' || c2 != '\\')
		return 0;

	for (size_t i = 0; i < 260U; i++) {
		uint16_t w = ksd_u16(base, KSD_OFF_NT_SYSTEM_ROOT + i * 2U);

		h ^= (uint64_t)(w & 0xFFU);
		h *= 1099511628211ULL;
		h ^= (uint64_t)(w >> 8);
		h *= 1099511628211ULL;
		if (w == 0) {
			saw_nul = (i >= 3U);
			break;
		}
	}
	if (!saw_nul)
		return 0;
	*out_hash = h;
	return 1;
}

static int capture_snapshot(const volatile uint8_t *base, struct shared_snapshot *snap)
{
	memset(snap, 0, sizeof(*snap));
	snap->major = ksd_u32(base, KSD_OFF_NT_MAJOR_VER);
	snap->minor = ksd_u32(base, KSD_OFF_NT_MINOR_VER);
	snap->build = ksd_u32(base, KSD_OFF_NT_BUILD_NUM);
	snap->product_type = ksd_u32(base, KSD_OFF_NT_PRODUCT_TYPE);
	snap->product_valid = ksd_u8(base, KSD_OFF_PRODUCT_VALID);
	snap->img_low = ksd_u16(base, KSD_OFF_IMG_NUM_LOW);
	snap->img_high = ksd_u16(base, KSD_OFF_IMG_NUM_HIGH);
	snap->large_page_min = ksd_u32(base, KSD_OFF_LARGE_PAGE_MIN);
	snap->tick_mult = ksd_u32(base, KSD_OFF_TICK_MULT);
	snap->phys_pages = ksd_u32(base, KSD_OFF_PHYS_PAGES);
	snap->active_cpus = ksd_u32(base, KSD_OFF_ACTIVE_CPUS);
	snap->cookie = ksd_u32(base, KSD_OFF_COOKIE);
	snap->qpc_freq = ksd_u64(base, KSD_OFF_QPC_FREQUENCY);

	if (!hash_sysroot(base, &snap->sysroot_hash))
		return 0;
	if (!read_ksystem_time(base, KSD_OFF_SYSTEM_TIME, &snap->sys_time))
		return 0;
	if (!read_ksystem_time(base, KSD_OFF_INTERRUPT_TIME, &snap->intr_time))
		return 0;
	if (!read_ksystem_time(base, KSD_OFF_TICK_COUNT, &snap->tick_count))
		return 0;
	return 1;
}

static int static_fields_equal(const struct shared_snapshot *a,
			       const struct shared_snapshot *b)
{
	return a->major == b->major &&
	       a->minor == b->minor &&
	       a->build == b->build &&
	       a->product_type == b->product_type &&
	       a->product_valid == b->product_valid &&
	       a->img_low == b->img_low &&
	       a->img_high == b->img_high &&
	       a->large_page_min == b->large_page_min &&
	       a->tick_mult == b->tick_mult &&
	       a->phys_pages == b->phys_pages &&
	       a->active_cpus == b->active_cpus &&
	       a->cookie == b->cookie &&
	       a->qpc_freq == b->qpc_freq &&
	       a->sysroot_hash == b->sysroot_hash;
}

static int clock_now_hns(clockid_t clk, uint64_t *out_hns)
{
	struct timespec ts;

	if (clock_gettime(clk, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0;
	*out_hns = (uint64_t)ts.tv_sec * HNS_PER_SEC + (uint64_t)ts.tv_nsec / 100ULL;
	return 1;
}

static void sleep_ms(unsigned ms)
{
	struct timespec req, rem;

	req.tv_sec = (time_t)(ms / 1000U);
	req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
	while (nanosleep(&req, &rem) == -1 && errno == EINTR)
		req = rem;
}

static int wait_child_status(pid_t pid, int *status_out)
{
	pid_t w;

	do {
		w = waitpid(pid, status_out, 0);
	} while (w == -1 && errno == EINTR);
	return w == pid;
}

static int write_full(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		if (n == 0)
			return 0;
		off += (size_t)n;
	}
	return 1;
}

static int read_full(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0;

	while (off < len) {
		ssize_t n = read(fd, p + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		if (n == 0)
			return 0;
		off += (size_t)n;
	}
	return 1;
}

static int verify_proc_maps_readonly_shared(uintptr_t addr, size_t page_sz)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	int ok = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long start = 0, end = 0;
		char perms[8];

		if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) == 3) {
			if (addr >= (uintptr_t)start && addr < (uintptr_t)end) {
				ok = ((uintptr_t)start == addr &&
				      (uintptr_t)end == addr + page_sz &&
				      perms[0] == 'r' && perms[1] == '-' &&
				      perms[2] == '-' && perms[3] == 's');
				break;
			}
		}
	}
	fclose(f);
	return ok;
}

static void test_rejected_mmaps(int fd, size_t page_sz)
{
	void *target = (void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA;
	off_t off = (off_t)GB_MMAP_KUSER_SHARED_DATA;
	void *p;

	/* Wrong size: 2 pages and 0 bytes */
	errno = 0;
	p = mmap(target, page_sz * 2U, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && errno == EINVAL,
	      "reject 2-page mapping size with EINVAL");
	if (p != MAP_FAILED)
		munmap(p, page_sz * 2U);

	errno = 0;
	p = mmap(target, 0, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && errno == EINVAL,
	      "reject zero-size mapping with EINVAL");

	/* Private mapping rejected */
	errno = 0;
	p = mmap(target, page_sz, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EINVAL || errno == EACCES || errno == EPERM),
	      "reject MAP_PRIVATE mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	/* Writable mappings rejected even on O_RDWR descriptor */
	errno = 0;
	p = mmap(target, page_sz, PROT_READ | PROT_WRITE,
		 MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "reject PROT_READ|PROT_WRITE mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	errno = 0;
	p = mmap(target, page_sz, PROT_WRITE, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "reject PROT_WRITE mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	/* Executable mappings rejected */
	errno = 0;
	p = mmap(target, page_sz, PROT_READ | PROT_EXEC,
		 MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "reject PROT_READ|PROT_EXEC mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	errno = 0;
	p = mmap(target, page_sz, PROT_EXEC, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "reject PROT_EXEC mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	errno = 0;
	p = mmap(target, page_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
		 MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "reject PROT_READ|PROT_WRITE|PROT_EXEC mapping");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	/* Wrong address (unfixed hint and shifted fixed address) */
	errno = 0;
	p = mmap(NULL, page_sz, PROT_READ, MAP_SHARED, fd, off);
	CHECK(p == MAP_FAILED && errno == EINVAL,
	      "reject unfixed NULL-hint mapping not at 0x7ffe0000");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	errno = 0;
	p = mmap((void *)(uintptr_t)(GB_MMAP_KUSER_SHARED_DATA - page_sz), page_sz,
		 PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, off);
	CHECK(p == MAP_FAILED,
	      "reject mapping at address other than 0x7ffe0000");
	if (p != MAP_FAILED)
		munmap(p, page_sz);

	/* Wrong offset */
	errno = 0;
	p = mmap(target, page_sz, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE,
		 fd, off + (off_t)page_sz);
	CHECK(p == MAP_FAILED && errno == EINVAL,
	      "reject wrong mmap offset");
	if (p != MAP_FAILED)
		munmap(p, page_sz);
}

static void test_mprotect_rejections(void *base, size_t page_sz, const char *phase)
{
	int rc;

	errno = 0;
	rc = mprotect(base, page_sz, PROT_READ | PROT_WRITE);
	CHECK(rc == -1 && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      phase);

	errno = 0;
	rc = mprotect(base, page_sz, PROT_WRITE);
	CHECK(rc == -1 && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "mprotect PROT_WRITE rejected");

	errno = 0;
	rc = mprotect(base, page_sz, PROT_READ | PROT_EXEC);
	CHECK(rc == -1 && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "mprotect PROT_READ|PROT_EXEC rejected");

	errno = 0;
	rc = mprotect(base, page_sz, PROT_EXEC);
	CHECK(rc == -1 && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "mprotect PROT_EXEC rejected");

	errno = 0;
	rc = mprotect(base, page_sz, PROT_READ | PROT_WRITE | PROT_EXEC);
	CHECK(rc == -1 && (errno == EACCES || errno == EPERM || errno == EINVAL),
	      "mprotect PROT_READ|PROT_WRITE|PROT_EXEC rejected");
}

static void test_fault_protection(void *base)
{
	const volatile uint8_t *ro = (const volatile uint8_t *)base;
	uint32_t major_before = ksd_u32(ro, KSD_OFF_NT_MAJOR_VER);
	pid_t pid;
	int st = 0;

	/* Write attempt in isolated child must fault with SIGSEGV */
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0, "fork for write-fault probe");
	if (pid == 0) {
		struct rlimit rl = { 0, 0 };

		setrlimit(RLIMIT_CORE, &rl);
		*(volatile uint32_t *)((uintptr_t)base + KSD_OFF_NT_MAJOR_VER) = 0x5A5A5A5AU;
		_exit(42);
	}
	if (pid > 0) {
		CHECK(wait_child_status(pid, &st) &&
		      WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
		      "write to shared page triggers SIGSEGV");
		CHECK(ksd_u32(ro, KSD_OFF_NT_MAJOR_VER) == major_before,
		      "shared page content intact after rejected write");
	}

	/* Execution attempt in isolated child must fault with SIGSEGV */
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0, "fork for exec-fault probe");
	if (pid == 0) {
		struct rlimit rl = { 0, 0 };
		void (*fn)(void);
		uintptr_t addr = (uintptr_t)base;

		setrlimit(RLIMIT_CORE, &rl);
		memcpy(&fn, &addr, sizeof(fn));
		fn();
		_exit(43);
	}
	if (pid > 0) {
		CHECK(wait_child_status(pid, &st) &&
		      WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
		      "instruction fetch from shared page triggers SIGSEGV");
	}
}

static void test_static_fields(const struct shared_snapshot *snap,
			       const volatile uint8_t *base)
{
	long host_ncpus = sysconf(_SC_NPROCESSORS_ONLN);
	long host_phys = sysconf(_SC_PHYS_PAGES);

	CHECK(snap->major == 10U && snap->minor == 0U,
	      "NtMajorVersion/NtMinorVersion == 10.0");
	CHECK((snap->build & 0xFFFFU) >= 19041U,
	      "NtBuildNumber is a valid Windows 10/11 build");
	CHECK(snap->product_type == 1U && snap->product_valid == 1U,
	      "NtProductType == NtProductWinNt and ProductTypeIsValid == 1");
	CHECK(snap->img_low == 0x8664U && snap->img_high == 0x8664U,
	      "ImageNumberLow/High == AMD64 (0x8664)");
	CHECK(snap->large_page_min == 0x00200000U,
	      "LargePageMinimum == 2 MiB");
	CHECK(snap->tick_mult > 0U,
	      "TickCountMultiplier is non-zero");
	CHECK(snap->qpc_freq > 0ULL && snap->qpc_freq <= 10000000000ULL,
	      "QpcFrequency (+0x300) is positive and bounded");
	CHECK(snap->cookie != 0U,
	      "Cookie (+0x330) is initialized and non-zero");
	CHECK(ksd_u8(base, KSD_OFF_PROC_FEATURES + 6U) == 1U &&
	      ksd_u8(base, KSD_OFF_PROC_FEATURES + 10U) == 1U,
	      "ProcessorFeatures advertises SSE and SSE2");

	if (host_ncpus > 0) {
		uint32_t expected_cpus = (uint32_t)host_ncpus;
		uint32_t capped_cpus = expected_cpus > 64U ? 64U : expected_cpus;

		CHECK(snap->active_cpus == expected_cpus ||
		      snap->active_cpus == capped_cpus,
		      "ActiveProcessorCount matches online Linux CPUs");
	}
	if (host_phys > 0 && (uint64_t)host_phys <= UINT32_MAX) {
		CHECK(snap->phys_pages == (uint32_t)host_phys,
		      "NumberOfPhysicalPages matches Linux physical pages");
	} else {
		CHECK(snap->phys_pages > 0U, "NumberOfPhysicalPages > 0");
	}
}

static void test_live_clocks(const volatile uint8_t *base, const char *label)
{
	uint64_t rt1 = 0, bt1 = 0, rt2 = 0, bt2 = 0;
	uint64_t sys1 = 0, intr1 = 0, tick1 = 0;
	uint64_t sys2 = 0, intr2 = 0, tick2 = 0;
	uint64_t tick_ms1, tick_ms2, bt_dt, intr_dt, sys_dt, tick_dt;
	uint32_t mult = ksd_u32(base, KSD_OFF_TICK_MULT);

	CHECK(clock_now_hns(CLOCK_REALTIME, &rt1) &&
	      clock_now_hns(CLOCK_BOOTTIME, &bt1),
	      "read host CLOCK_REALTIME/CLOCK_BOOTTIME before delay");
	CHECK(read_ksystem_time(base, KSD_OFF_SYSTEM_TIME, &sys1) &&
	      read_ksystem_time(base, KSD_OFF_INTERRUPT_TIME, &intr1) &&
	      read_ksystem_time(base, KSD_OFF_TICK_COUNT, &tick1),
	      "lock-free KSYSTEM_TIME sample 1 coherent");

	tick_ms1 = tick_to_ms(tick1, mult);
	CHECK(sys1 > NT_MIN_VALID_FILETIME, "SystemTime sample 1 is valid NT FILETIME");
	CHECK(abs_diff_u64(sys1, rt1 + NT_EPOCH_100NS) <= JITTER_500MS_HNS,
	      "SystemTime sample 1 agrees with CLOCK_REALTIME");
	CHECK(intr1 > 0ULL && abs_diff_u64(intr1, bt1) <= JITTER_500MS_HNS,
	      "InterruptTime sample 1 agrees with CLOCK_BOOTTIME");
	CHECK(abs_diff_u64(tick_ms1, intr1 / HNS_PER_MS) <= 500ULL,
	      "TickCount * TickCountMultiplier agrees with InterruptTime");

	sleep_ms(DELAY_MS);

	CHECK(read_ksystem_time(base, KSD_OFF_SYSTEM_TIME, &sys2) &&
	      read_ksystem_time(base, KSD_OFF_INTERRUPT_TIME, &intr2) &&
	      read_ksystem_time(base, KSD_OFF_TICK_COUNT, &tick2),
	      "lock-free KSYSTEM_TIME sample 2 coherent");
	CHECK(clock_now_hns(CLOCK_REALTIME, &rt2) &&
	      clock_now_hns(CLOCK_BOOTTIME, &bt2),
	      "read host CLOCK_REALTIME/CLOCK_BOOTTIME after delay");

	tick_ms2 = tick_to_ms(tick2, mult);
	CHECK(bt2 > bt1, "host CLOCK_BOOTTIME advanced");
	CHECK(sys2 > sys1, label);
	CHECK(intr2 > intr1, "InterruptTime strictly advanced across delay");
	CHECK(tick2 > tick1 && tick_ms2 > tick_ms1,
	      "TickCount strictly advanced across delay");

	bt_dt = bt2 - bt1;
	intr_dt = intr2 - intr1;
	sys_dt = sys2 - sys1;
	tick_dt = (tick_ms2 - tick_ms1) * HNS_PER_MS;

	CHECK(bt_dt >= (uint64_t)(DELAY_MS / 2U) * HNS_PER_MS && bt_dt <= 5ULL * HNS_PER_SEC,
	      "delay elapsed duration bounded");
	CHECK(abs_diff_u64(sys2, rt2 + NT_EPOCH_100NS) <= JITTER_500MS_HNS,
	      "SystemTime sample 2 agrees with CLOCK_REALTIME");
	CHECK(abs_diff_u64(intr2, bt2) <= JITTER_500MS_HNS,
	      "InterruptTime sample 2 agrees with CLOCK_BOOTTIME");
	CHECK(abs_diff_u64(intr_dt, bt_dt) <= JITTER_500MS_HNS,
	      "InterruptTime delta matches elapsed CLOCK_BOOTTIME");
	CHECK(abs_diff_u64(sys_dt, bt_dt) <= JITTER_1000MS_HNS,
	      "SystemTime delta matches elapsed CLOCK_BOOTTIME");
	CHECK(abs_diff_u64(tick_dt, intr_dt) <= JITTER_500MS_HNS,
	      "TickCount scaled delta matches InterruptTime delta");
}

static void test_cross_process_remap(int parent_fd, void *base, size_t page_sz,
				     const struct shared_snapshot *parent_snap)
{
	int pfd[2];
	pid_t pid;
	struct shared_snapshot child_snap;
	uint64_t parent_sys_after = 0, parent_intr_after = 0;
	int st = 0;

	if (pipe(pfd) != 0) {
		CHECK(0, "create pipe for cross-process remap test");
		return;
	}

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0, "fork for cross-process remap test");
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return;
	}

	if (pid == 0) {
		struct shared_snapshot inh, rem;
		void *p;
		int cfd;

		close(pfd[0]);
		if (!capture_snapshot((const volatile uint8_t *)base, &inh))
			_exit(10);
		if (munmap(base, page_sz) != 0)
			_exit(11);
		if (parent_fd >= 0)
			close(parent_fd);

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDONLY);
		if (cfd < 0)
			_exit(12);
		p = mmap((void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA, page_sz,
			 PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE,
			 cfd, (off_t)GB_MMAP_KUSER_SHARED_DATA);
		if (p != (void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA)
			_exit(13);
		close(cfd);

		if (mprotect(p, page_sz, PROT_READ | PROT_WRITE) != -1)
			_exit(14);
		if (mprotect(p, page_sz, PROT_READ | PROT_EXEC) != -1)
			_exit(15);

		if (!capture_snapshot((const volatile uint8_t *)p, &rem))
			_exit(16);
		if (!static_fields_equal(&inh, &rem))
			_exit(17);
		if (rem.sys_time < inh.sys_time || rem.intr_time < inh.intr_time ||
		    rem.tick_count < inh.tick_count)
			_exit(18);
		if (!write_full(pfd[1], &rem, sizeof(rem)))
			_exit(19);
		close(pfd[1]);
		munmap(p, page_sz);
		_exit(0);
	}

	close(pfd[1]);
	memset(&child_snap, 0, sizeof(child_snap));
	CHECK(read_full(pfd[0], &child_snap, sizeof(child_snap)),
	      "read child independent-remap snapshot");
	close(pfd[0]);

	CHECK(wait_child_status(pid, &st) && WIFEXITED(st) && WEXITSTATUS(st) == 0,
	      "child fork+unmap+independent-fd remap succeeded");
	if (WIFEXITED(st) && WEXITSTATUS(st))
		fprintf(stderr, "independent remap failed at child step %d\n", WEXITSTATUS(st));

	CHECK(read_ksystem_time((const volatile uint8_t *)base,
				KSD_OFF_SYSTEM_TIME, &parent_sys_after) &&
	      read_ksystem_time((const volatile uint8_t *)base,
				KSD_OFF_INTERRUPT_TIME, &parent_intr_after),
	      "parent reads shared page after child exits");

	CHECK(static_fields_equal(parent_snap, &child_snap),
	      "static fields and shared cookie identical across independent process mapping");
	CHECK(child_snap.sys_time + JITTER_500MS_HNS >= parent_snap->sys_time &&
	      child_snap.sys_time <= parent_sys_after + JITTER_500MS_HNS,
	      "child SystemTime coherent with parent readings");
	CHECK(child_snap.intr_time >= parent_snap->intr_time &&
	      child_snap.intr_time <= parent_intr_after + JITTER_500MS_HNS,
	      "child InterruptTime coherent with parent readings");
}

int main(void)
{
	long raw_page_sz = sysconf(_SC_PAGESIZE);
	size_t page_sz;
	int fd;
	void *base;
	void *dup;
	struct shared_snapshot snap;

	CHECK(raw_page_sz == 4096L, "Linux page size is 4096 bytes");
	if (raw_page_sz <= 0)
		return 1;
	page_sz = (size_t)raw_page_sz;

	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "FAIL shared_data: open %s failed (errno=%d)\n",
			GLASSBONE_DEVICE_PATH, errno);
		return 1;
	}

	test_rejected_mmaps(fd, page_sz);

	errno = 0;
	base = mmap((void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA, page_sz,
		    PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE,
		    fd, (off_t)GB_MMAP_KUSER_SHARED_DATA);
	CHECK(base == (void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA,
	      "valid MAP_SHARED|MAP_FIXED_NOREPLACE PROT_READ mapping at 0x7ffe0000");
	if (base == MAP_FAILED) {
		close(fd);
		printf("shared_data: %d passed, %d failed\n", g_pass, g_fail);
		return 1;
	}

	/* Duplicate MAP_FIXED_NOREPLACE while already mapped must fail with EEXIST */
	errno = 0;
	dup = mmap((void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA, page_sz,
		   PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE,
		   fd, (off_t)GB_MMAP_KUSER_SHARED_DATA);
	CHECK(dup == MAP_FAILED && errno == EEXIST,
	      "duplicate MAP_FIXED_NOREPLACE rejected with EEXIST");

	CHECK(verify_proc_maps_readonly_shared((uintptr_t)base, page_sz),
	      "/proc/self/maps reports single r--s page at 0x7ffe0000");

	test_mprotect_rejections(base, page_sz,
				 "mprotect PROT_READ|PROT_WRITE rejected while fd open");
	test_fault_protection(base);

	CHECK(capture_snapshot((const volatile uint8_t *)base, &snap),
	      "capture initial KUSER_SHARED_DATA snapshot");
	test_static_fields(&snap, (const volatile uint8_t *)base);
	test_live_clocks((const volatile uint8_t *)base,
			 "SystemTime strictly advanced across delay");
	test_cross_process_remap(fd, base, page_sz, &snap);

	/* Close descriptor and confirm mapping stays readable, protected, and live */
	CHECK(close(fd) == 0, "close /dev/glassbone descriptor");
	fd = -1;

	{
		struct shared_snapshot after_close;

		CHECK(capture_snapshot((const volatile uint8_t *)base, &after_close),
		      "capture snapshot after descriptor close");
		CHECK(static_fields_equal(&snap, &after_close),
		      "static fields unchanged after descriptor close");
	}
	test_mprotect_rejections(base, page_sz,
				 "mprotect PROT_READ|PROT_WRITE still rejected after fd close");
	test_live_clocks((const volatile uint8_t *)base,
			 "SystemTime still advances after descriptor close");

	CHECK(munmap(base, page_sz) == 0, "munmap shared page cleanly");

	printf("shared_data: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
