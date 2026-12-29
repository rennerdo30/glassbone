// SPDX-License-Identifier: GPL-2.0-only
/*
 * Focused ABI, bounds, and counter-coherence tests for NtQuerySystemInformation
 * classes 0 (SystemBasicInformation), 1 (SystemProcessorInformation),
 * 2 (SystemPerformanceInformation), and 8 (SystemProcessorPerformanceInformation)
 * via GLASSBONE_IOC_SERVICE_LOOKUP / GLASSBONE_IOC_SERVICE_CALL.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o system_info system_info.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define STATUS_SUCCESS              ((int32_t)0x00000000)
#define STATUS_INVALID_INFO_CLASS   ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION     ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE       ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER    ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED        ((int32_t)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL     ((int32_t)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)
#define STATUS_PRIVILEGE_NOT_HELD   ((int32_t)0xC0000061)
#define STATUS_INVALID_CPU_SET      ((int32_t)0xC00001AF)

#define CLS_BASIC                       0U
#define CLS_PROCESSOR                   1U
#define CLS_PERFORMANCE                 2U
#define CLS_PROCESSOR_PERFORMANCE       8U
#define CLS_PRIORITY_SEPARATION         0x27U
#define CLS_CODEINTEGRITY_POLICY        0xA4U
#define CLS_ALLOWED_CPU_SETS            0xA8U
#define CLS_CPU_SET                     0xAFU
#define CLS_WORKLOAD_ALLOWED_CPU_SETS   0xCCU
#define CLS_PROCESSOR_FEATURES_BITMAP   0xFAU

#define BASIC_SIZE                  0x40U
#define CI_POLICY_SIZE              0x20U
#define CPU_SET_ENTRY_SIZE          0x20U
#define PF_BITMAP_SIZE              0x10U
#define PROC_SIZE                   0x0CU
#define PERF_SIZE_V1                0x138U
#define PERF_SIZE_V2                0x148U
#define PERF_SIZE_V3                0x158U
#define CPU_PERF_ENTRY_SIZE         0x30U
#define MAX_GROUP_CPUS              64U

#define PTR(x)                      ((uint64_t)(uintptr_t)(x))
#define CANARY_BYTE                 0xA5U

/* Independent ABI layout structs (verified against public NT 10.0/11 x64 ABI) */
struct abi_basic {
	uint32_t reserved;
	uint32_t timer_resolution;
	uint32_t page_size;
	uint32_t phys_pages;
	uint32_t lowest_pfn;
	uint32_t highest_pfn;
	uint32_t alloc_granularity;
	uint32_t pad0;
	uint64_t min_user_addr;
	uint64_t max_user_addr;
	uint64_t active_mask;
	int8_t   num_processors;
	uint8_t  pad1[7];
};
_Static_assert(sizeof(struct abi_basic) == BASIC_SIZE, "SYSTEM_BASIC_INFORMATION x64 size");

struct abi_processor {
	uint16_t arch;
	uint16_t level;
	uint16_t revision;
	uint16_t max_processors;
	uint32_t feature_bits;
};
_Static_assert(sizeof(struct abi_processor) == PROC_SIZE, "SYSTEM_PROCESSOR_INFORMATION x64 size");

struct abi_cpu_perf {
	int64_t  idle_time;
	int64_t  kernel_time;
	int64_t  user_time;
	int64_t  dpc_time;
	int64_t  interrupt_time;
	uint32_t interrupt_count;
	uint32_t pad0;
};
_Static_assert(sizeof(struct abi_cpu_perf) == CPU_PERF_ENTRY_SIZE,
	       "SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION x64 size");

static int g_fd = -1;
static int32_t g_svc_qsi = -1;
static int32_t g_svc_qsi_ex = -1;
static int32_t g_svc_ssi = -1;
static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		g_fail++; \
	} \
} while (0)

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t qsi_raw(uint32_t cls, uint64_t buf_ptr, uint32_t len, uint64_t ret_ptr)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc_qsi;
	req.args[0] = cls;
	req.args[1] = buf_ptr;
	req.args[2] = len;
	req.args[3] = ret_ptr;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int32_t qsi(uint32_t cls, void *buf, uint32_t len, uint32_t *ret_len)
{
	return qsi_raw(cls, PTR(buf), len, PTR(ret_len));
}

static int32_t qsi_ex(uint32_t cls, const void *in_buf, uint32_t in_len,
		      void *out_buf, uint32_t out_len, uint32_t *ret_len)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc_qsi_ex;
	req.args[0] = cls;
	req.args[1] = PTR(in_buf);
	req.args[2] = in_len;
	req.args[3] = PTR(out_buf);
	req.args[4] = out_len;
	req.args[5] = PTR(ret_len);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int32_t ssi(uint32_t cls, const void *buf, uint32_t len)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc_ssi;
	req.args[0] = cls;
	req.args[1] = PTR(buf);
	req.args[2] = len;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int is_all_byte(const uint8_t *p, size_t n, uint8_t val)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i] != val)
			return 0;
	}
	return 1;
}

static uint32_t read_u32(const uint8_t *p, size_t off)
{
	uint32_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

static uint64_t read_u64(const uint8_t *p, size_t off)
{
	uint64_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

static int64_t read_i64(const uint8_t *p, size_t off)
{
	int64_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

#if defined(__x86_64__)
static int read_proc_cpuinfo_id(int *family, int *model, int *stepping)
{
	FILE *f = fopen("/proc/cpuinfo", "r");
	char line[256];
	int got_f = 0, got_m = 0, got_s = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		int val = 0;

		if (!got_f && sscanf(line, "cpu family : %d", &val) == 1) {
			*family = val;
			got_f = 1;
		} else if (!got_m && sscanf(line, "model : %d", &val) == 1) {
			*model = val;
			got_m = 1;
		} else if (!got_s && sscanf(line, "stepping : %d", &val) == 1) {
			*stepping = val;
			got_s = 1;
		}
		if (got_f && got_m && got_s)
			break;
	}
	fclose(f);
	return got_f && got_m && got_s;
}
#endif

static void test_unimplemented_classes(void)
{
	static const uint32_t bad_classes[] = { 0x4aU, 1000U, 0x7FFFU, 0xFFFFFFFFU };
	uint8_t buf[128];

	for (size_t i = 0; i < sizeof(bad_classes) / sizeof(bad_classes[0]); i++) {
		uint32_t ret_len = 0xDEADBEEFU;

		memset(buf, CANARY_BYTE, sizeof(buf));
		CHECK(qsi(bad_classes[i], buf, sizeof(buf), &ret_len) == STATUS_INVALID_INFO_CLASS,
		      "Unimplemented class returns STATUS_INVALID_INFO_CLASS");
		CHECK(ret_len == 0xDEADBEEFU,
		      "Unimplemented class does not clobber ReturnLength");
		CHECK(is_all_byte(buf, sizeof(buf), CANARY_BYTE),
		      "Unimplemented class does not modify output buffer");
	}
}

static void test_basic_info(struct abi_basic *out_basic)
{
	uint8_t buf[128];
	uint32_t ret_len = 0;
	long host_page_sz = sysconf(_SC_PAGESIZE);
	long host_ncpus = sysconf(_SC_NPROCESSORS_ONLN);
	long host_phys_pages = sysconf(_SC_PHYS_PAGES);
	uint32_t expected_cpus;

	/* Negative: size probe, undersize, oversize, faulting pointers */
	CHECK(qsi(CLS_BASIC, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == BASIC_SIZE, "Basic: len=0 probe reports 0x40");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_BASIC, buf, BASIC_SIZE - 1, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == BASIC_SIZE && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "Basic: len=0x3F fails without touching buffer");

	ret_len = 0;
	CHECK(qsi(CLS_BASIC, buf, BASIC_SIZE + 1, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == BASIC_SIZE && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "Basic: len=0x41 fails (exact size enforced)");

	ret_len = 0x12345678U;
	CHECK(qsi(CLS_BASIC, NULL, BASIC_SIZE, &ret_len) == STATUS_ACCESS_VIOLATION &&
	      ret_len == 0x12345678U, "Basic: NULL buffer with exact len faults cleanly");
	CHECK(qsi_raw(CLS_BASIC, 1ULL, BASIC_SIZE, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
	      "Basic: bad user buffer pointer returns STATUS_ACCESS_VIOLATION");
	CHECK(qsi_raw(CLS_BASIC, PTR(buf), BASIC_SIZE, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "Basic: bad ReturnLength pointer returns STATUS_ACCESS_VIOLATION");
	CHECK(qsi_raw(CLS_BASIC, 0ULL, 0, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "Basic: bad ReturnLength on mismatch returns STATUS_ACCESS_VIOLATION");

	/* Positive: exact size with and without ReturnLength */
	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_BASIC, buf, BASIC_SIZE, &ret_len) == STATUS_SUCCESS &&
	      ret_len == BASIC_SIZE, "Basic: exact size succeeds");
	CHECK(is_all_byte(buf + BASIC_SIZE, sizeof(buf) - BASIC_SIZE, CANARY_BYTE),
	      "Basic: bytes past 0x40 remain untouched");
	memcpy(out_basic, buf, sizeof(*out_basic));

	CHECK(qsi(CLS_BASIC, buf, BASIC_SIZE, NULL) == STATUS_SUCCESS,
	      "Basic: NULL ReturnLength succeeds");

	/* Field and Linux host coherence */
	CHECK(out_basic->reserved == 0, "Basic: Reserved is zero");
	CHECK(out_basic->pad0 == 0 && is_all_byte(out_basic->pad1, sizeof(out_basic->pad1), 0),
	      "Basic: reserved padding bytes are zeroed");
	CHECK(out_basic->timer_resolution > 0, "Basic: TimerResolution > 0");
	CHECK(host_page_sz > 0 && out_basic->page_size == (uint32_t)host_page_sz,
	      "Basic: PageSize matches sysconf(_SC_PAGESIZE)");
	CHECK(out_basic->phys_pages > 0, "Basic: NumberOfPhysicalPages > 0");
	if (host_phys_pages > 0 && (uint64_t)host_phys_pages <= UINT32_MAX) {
		CHECK(out_basic->phys_pages == (uint32_t)host_phys_pages,
		      "Basic: NumberOfPhysicalPages matches sysconf(_SC_PHYS_PAGES)");
	}
	CHECK(out_basic->lowest_pfn == 1U &&
	      out_basic->highest_pfn == out_basic->phys_pages,
	      "Basic: PFN bounds coherent with physical pages");
	CHECK(out_basic->alloc_granularity == 65536U, "Basic: AllocationGranularity == 64 KiB");
	CHECK(out_basic->min_user_addr == 0x10000ULL &&
	      out_basic->max_user_addr == 0x00007FFFFFFEFFFFULL,
	      "Basic: NT x64 user VA bounds match ABI");

	expected_cpus = (host_ncpus > 0) ?
		(uint32_t)(host_ncpus > (long)MAX_GROUP_CPUS ? (long)MAX_GROUP_CPUS : host_ncpus) : 1U;
	CHECK((uint32_t)(uint8_t)out_basic->num_processors == expected_cpus,
	      "Basic: NumberOfProcessors matches online CPUs (capped to 64)");
	CHECK(out_basic->active_mask != 0 &&
	      (uint32_t)__builtin_popcountll(out_basic->active_mask) ==
	      (uint32_t)(uint8_t)out_basic->num_processors,
	      "Basic: ActiveProcessorsAffinityMask popcount equals NumberOfProcessors");
}

static void test_processor_info(const struct abi_basic *basic)
{
	uint8_t buf[64];
	struct abi_processor proc;
	uint32_t ret_len = 0;

	/* Negative: size probe, undersize, faulting pointers */
	CHECK(qsi(CLS_PROCESSOR, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == PROC_SIZE, "Processor: len=0 probe reports 0x0C");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR, buf, PROC_SIZE - 1, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == PROC_SIZE && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "Processor: len=11 fails without touching buffer");

	CHECK(qsi(CLS_PROCESSOR, NULL, PROC_SIZE, &ret_len) == STATUS_ACCESS_VIOLATION,
	      "Processor: NULL buffer faults");
	CHECK(qsi_raw(CLS_PROCESSOR, 1ULL, PROC_SIZE, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
	      "Processor: bad user buffer faults");
	CHECK(qsi_raw(CLS_PROCESSOR, PTR(buf), PROC_SIZE, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "Processor: bad ReturnLength faults");

	/* Positive: exact size, oversized buffer, NULL ReturnLength */
	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR, buf, PROC_SIZE, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PROC_SIZE, "Processor: exact size succeeds");
	CHECK(is_all_byte(buf + PROC_SIZE, sizeof(buf) - PROC_SIZE, CANARY_BYTE),
	      "Processor: bytes past 0x0C untouched");
	memcpy(&proc, buf, sizeof(proc));

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR, buf, 24, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PROC_SIZE &&
	      is_all_byte(buf + PROC_SIZE, sizeof(buf) - PROC_SIZE, CANARY_BYTE),
	      "Processor: larger buffer writes exactly 0x0C bytes");
	CHECK(qsi(CLS_PROCESSOR, buf, PROC_SIZE, NULL) == STATUS_SUCCESS,
	      "Processor: NULL ReturnLength succeeds");

	/* Host CPU coherence */
	CHECK(proc.max_processors >= (uint16_t)(uint8_t)basic->num_processors &&
	      proc.max_processors <= MAX_GROUP_CPUS,
	      "Processor: MaximumProcessors >= NumberOfProcessors and <= 64");

#if defined(__x86_64__)
	{
		int fam = 0, mod = 0, step = 0;
		/* Mandatory x86_64 KF bits: RDTSC(1), CMPXCHG8B(7), FXSR(11), SSE(13), SSE2(16) */
		const uint32_t req_bits = (1U << 1) | (1U << 7) | (1U << 11) |
					  (1U << 13) | (1U << 16);

		CHECK(proc.arch == 9U, "Processor: x86_64 reports PROCESSOR_ARCHITECTURE_AMD64 (9)");
		CHECK(proc.level > 0, "Processor: x86_64 ProcessorLevel (family) > 0");
		CHECK((proc.feature_bits & req_bits) == req_bits,
		      "Processor: mandatory x86_64 KeFeatureBits set");
		if (read_proc_cpuinfo_id(&fam, &mod, &step)) {
			uint16_t exp_rev = (uint16_t)(((mod & 0xFF) << 8) | (step & 0xFF));

			CHECK(proc.level == (uint16_t)fam,
			      "Processor: ProcessorLevel matches /proc/cpuinfo cpu family");
			CHECK(proc.revision == exp_rev,
			      "Processor: ProcessorRevision matches /proc/cpuinfo model/stepping");
		}
	}
#endif
}

static void test_performance_info(const struct abi_basic *basic)
{
	uint8_t buf[0x180];
	uint32_t ret_len = 0;
	uint32_t avail1, commit1, limit1, peak1, faults1;
	uint32_t avail2, commit2, limit2, peak2, faults2;
	int64_t idle1, idle2, res_avail1;
	uint64_t shared1;

	/* Negative: probe, undersize (< 0x138), faulting pointers */
	CHECK(qsi(CLS_PERFORMANCE, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == PERF_SIZE_V3, "Perf: len=0 probe reports 0x158");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V1 - 1, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == PERF_SIZE_V3 && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "Perf: len=0x137 fails without touching buffer");

	CHECK(qsi(CLS_PERFORMANCE, NULL, PERF_SIZE_V3, &ret_len) == STATUS_ACCESS_VIOLATION,
	      "Perf: NULL buffer faults");
	CHECK(qsi_raw(CLS_PERFORMANCE, 1ULL, PERF_SIZE_V3, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
	      "Perf: bad user buffer faults");
	CHECK(qsi_raw(CLS_PERFORMANCE, PTR(buf), PERF_SIZE_V3, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "Perf: bad ReturnLength faults");

	/* Positive: versioned sizes V1 (0x138), mid (0x140 -> 0x138), V2 (0x148), V3 (0x158), >V3 */
	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V1, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V1 &&
	      is_all_byte(buf + PERF_SIZE_V1, sizeof(buf) - PERF_SIZE_V1, CANARY_BYTE),
	      "Perf: V1 (0x138) succeeds without overrunning");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V1 + 8, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V1 &&
	      is_all_byte(buf + PERF_SIZE_V1, sizeof(buf) - PERF_SIZE_V1, CANARY_BYTE),
	      "Perf: 0x140 snaps cleanly to V1 (0x138)");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V2, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V2 &&
	      is_all_byte(buf + PERF_SIZE_V2, sizeof(buf) - PERF_SIZE_V2, CANARY_BYTE),
	      "Perf: V2 (0x148) succeeds without overrunning");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, sizeof(buf), &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V3 &&
	      is_all_byte(buf + PERF_SIZE_V3, sizeof(buf) - PERF_SIZE_V3, CANARY_BYTE),
	      "Perf: oversized buffer returns V3 (0x158) cleanly");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V3, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V3, "Perf: V3 (0x158) succeeds");
	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V3, NULL) == STATUS_SUCCESS,
	      "Perf: NULL ReturnLength succeeds");

	/* Decode by exact ABI offsets (independent of kernel struct) */
	idle1 = read_i64(buf, 0x000);
	avail1 = read_u32(buf, 0x02C);
	commit1 = read_u32(buf, 0x030);
	limit1 = read_u32(buf, 0x034);
	peak1 = read_u32(buf, 0x038);
	faults1 = read_u32(buf, 0x03C);
	res_avail1 = read_i64(buf, 0x148);
	shared1 = read_u64(buf, 0x150);

	CHECK(idle1 >= 0, "Perf: IdleProcessTime >= 0");
	CHECK(avail1 > 0 && avail1 <= basic->phys_pages,
	      "Perf: AvailablePages in (0, NumberOfPhysicalPages]");
	CHECK(limit1 >= basic->phys_pages && limit1 >= commit1,
	      "Perf: CommitLimit >= NumberOfPhysicalPages and >= CommittedPages");
	CHECK(peak1 >= commit1, "Perf: PeakCommitment >= CommittedPages");
	CHECK(res_avail1 == (int64_t)avail1 || (avail1 == UINT32_MAX && res_avail1 >= (int64_t)avail1),
	      "Perf: ResidentAvailablePages coherent with AvailablePages");
	CHECK(shared1 <= (uint64_t)basic->phys_pages || basic->phys_pages == UINT32_MAX,
	      "Perf: SharedCommittedPages bounded by physical pages");

	usleep(5000);

	CHECK(qsi(CLS_PERFORMANCE, buf, PERF_SIZE_V3, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V3, "Perf: second sample succeeds");
	idle2 = read_i64(buf, 0x000);
	avail2 = read_u32(buf, 0x02C);
	commit2 = read_u32(buf, 0x030);
	limit2 = read_u32(buf, 0x034);
	peak2 = read_u32(buf, 0x038);
	faults2 = read_u32(buf, 0x03C);

	CHECK(idle2 >= idle1, "Perf: IdleProcessTime monotonic across samples");
	CHECK(peak2 >= peak1 && peak2 >= commit2,
	      "Perf: PeakCommitment monotonic and >= CommittedPages");
	CHECK(limit2 >= commit2 && avail2 <= basic->phys_pages,
	      "Perf: second sample memory bounds coherent");
	CHECK(faults2 >= faults1, "Perf: PageFaultCount non-decreasing");
}

static void test_processor_performance_info(const struct abi_basic *basic)
{
	uint32_t ncpus = (uint32_t)(uint8_t)basic->num_processors;
	uint32_t full_sz = ncpus * CPU_PERF_ENTRY_SIZE;
	uint8_t raw[MAX_GROUP_CPUS * CPU_PERF_ENTRY_SIZE + 64];
	uint8_t perf_buf[PERF_SIZE_V3];
	struct abi_cpu_perf s1[MAX_GROUP_CPUS], s2[MAX_GROUP_CPUS];
	uint32_t ret_len = 0;
	int64_t total_busy = 0, idle_before = 0, idle_after = 0, perf_idle = 0;

	/* Negative: probe, undersize, non-multiple, faulting pointers */
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == full_sz, "CpuPerf: len=0 probe reports ncpus * 0x30");

	memset(raw, CANARY_BYTE, sizeof(raw));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, raw, CPU_PERF_ENTRY_SIZE - 1, &ret_len) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret_len == full_sz &&
	      is_all_byte(raw, sizeof(raw), CANARY_BYTE),
	      "CpuPerf: len=47 fails without touching buffer");

	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, raw, CPU_PERF_ENTRY_SIZE + 1, &ret_len) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret_len == full_sz &&
	      is_all_byte(raw, sizeof(raw), CANARY_BYTE),
	      "CpuPerf: non-multiple len=49 fails without touching buffer");

	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, NULL, full_sz, &ret_len) == STATUS_ACCESS_VIOLATION,
	      "CpuPerf: NULL buffer faults");
	CHECK(qsi_raw(CLS_PROCESSOR_PERFORMANCE, 1ULL, full_sz, PTR(&ret_len)) ==
	      STATUS_ACCESS_VIOLATION, "CpuPerf: bad user buffer faults");
	CHECK(qsi_raw(CLS_PROCESSOR_PERFORMANCE, PTR(raw), full_sz, 1ULL) ==
	      STATUS_ACCESS_VIOLATION, "CpuPerf: bad ReturnLength faults");

	/* Positive: single-entry partial array, exact array, oversized 64-entry array */
	memset(raw, CANARY_BYTE, sizeof(raw));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, raw, CPU_PERF_ENTRY_SIZE, &ret_len) == STATUS_SUCCESS &&
	      ret_len == CPU_PERF_ENTRY_SIZE &&
	      is_all_byte(raw + CPU_PERF_ENTRY_SIZE, sizeof(raw) - CPU_PERF_ENTRY_SIZE, CANARY_BYTE),
	      "CpuPerf: single-entry multiple succeeds without overrunning");

	memset(raw, CANARY_BYTE, sizeof(raw));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, raw, MAX_GROUP_CPUS * CPU_PERF_ENTRY_SIZE, &ret_len) ==
	      STATUS_SUCCESS && ret_len == full_sz &&
	      is_all_byte(raw + full_sz, sizeof(raw) - full_sz, CANARY_BYTE),
	      "CpuPerf: 64-entry GetSystemTimes-style buffer returns ncpus * 0x30");

	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, raw, full_sz, NULL) == STATUS_SUCCESS,
	      "CpuPerf: NULL ReturnLength succeeds");

	/* Bracket SystemPerformanceInformation between two CpuPerf snapshots */
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, s1, full_sz, &ret_len) == STATUS_SUCCESS &&
	      ret_len == full_sz, "CpuPerf: first full snapshot succeeds");
	CHECK(qsi(CLS_PERFORMANCE, perf_buf, sizeof(perf_buf), &ret_len) == STATUS_SUCCESS &&
	      ret_len == PERF_SIZE_V3, "CpuPerf: bracketed Perf snapshot succeeds");
	usleep(5000);
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_PERFORMANCE, s2, full_sz, &ret_len) == STATUS_SUCCESS &&
	      ret_len == full_sz, "CpuPerf: second full snapshot succeeds");

	for (uint32_t i = 0; i < ncpus; i++) {
		int64_t active1 = s1[i].kernel_time - s1[i].idle_time;
		int64_t active2 = s2[i].kernel_time - s2[i].idle_time;

		CHECK(s1[i].idle_time >= 0 && s1[i].kernel_time >= 0 &&
		      s1[i].user_time >= 0 && s1[i].dpc_time >= 0 &&
		      s1[i].interrupt_time >= 0,
		      "CpuPerf: sample 1 times are non-negative");
		CHECK(s1[i].pad0 == 0 && s2[i].pad0 == 0,
		      "CpuPerf: trailing padding zeroed");
		CHECK(active1 >= 0 && active1 >= s1[i].dpc_time + s1[i].interrupt_time,
		      "CpuPerf: sample 1 KernelTime >= IdleTime + DpcTime + InterruptTime");
		CHECK(active2 >= 0 && active2 >= s2[i].dpc_time + s2[i].interrupt_time,
		      "CpuPerf: sample 2 KernelTime >= IdleTime + DpcTime + InterruptTime");
		CHECK(s2[i].idle_time >= s1[i].idle_time &&
		      s2[i].kernel_time >= s1[i].kernel_time &&
		      s2[i].user_time >= s1[i].user_time &&
		      s2[i].dpc_time >= s1[i].dpc_time &&
		      s2[i].interrupt_time >= s1[i].interrupt_time,
		      "CpuPerf: per-CPU times are monotonically non-decreasing");

		total_busy += s2[i].kernel_time + s2[i].user_time;
		idle_before += s1[i].idle_time;
		idle_after += s2[i].idle_time;
	}

	perf_idle = read_i64(perf_buf, 0x000);
	CHECK(total_busy > 0, "CpuPerf: aggregate CPU time across system > 0");
	CHECK(perf_idle >= idle_before && perf_idle <= idle_after,
	      "CpuPerf: SystemPerformanceInformation.IdleProcessTime brackets sum(CpuPerf.IdleTime)");
}

static void test_code_integrity_policy_info(void)
{
	uint8_t buf[64];
	uint32_t ret_len = 0;

	CHECK(qsi(CLS_CODEINTEGRITY_POLICY, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == CI_POLICY_SIZE, "CiPolicy(0xa4): len=0 probe reports 0x20");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_CODEINTEGRITY_POLICY, buf, CI_POLICY_SIZE - 1, &ret_len) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret_len == CI_POLICY_SIZE &&
	      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "CiPolicy(0xa4): undersize fails without modifying buffer");

	ret_len = 0;
	CHECK(qsi(CLS_CODEINTEGRITY_POLICY, buf, CI_POLICY_SIZE + 1, &ret_len) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret_len == CI_POLICY_SIZE &&
	      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "CiPolicy(0xa4): oversize fails (exact size enforced)");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_CODEINTEGRITY_POLICY, buf, CI_POLICY_SIZE, &ret_len) == STATUS_SUCCESS &&
	      ret_len == CI_POLICY_SIZE &&
	      is_all_byte(buf, CI_POLICY_SIZE, 0) &&
	      is_all_byte(buf + CI_POLICY_SIZE, sizeof(buf) - CI_POLICY_SIZE, CANARY_BYTE),
	      "CiPolicy(0xa4): exact 32-byte buffer succeeds with zeroed policy");

	/* The policies themselves: without an active one, ci.dll succeeds with length 0. */
	for (size_t i = 0; i < 3; i++) {
		static const uint32_t lists[] = { 0xacU, 0xbdU, 0xf1U };

		ret_len = 0xDEADBEEFU;
		CHECK(qsi(lists[i], NULL, 0, &ret_len) == STATUS_SUCCESS && ret_len == 0,
		      "CI policy list: a size query without policies succeeds with 0");
		memset(buf, CANARY_BYTE, sizeof(buf));
		ret_len = 0xDEADBEEFU;
		CHECK(qsi(lists[i], buf, sizeof(buf), &ret_len) == STATUS_SUCCESS && ret_len == 0 &&
		      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
		      "CI policy list: nothing is written without policies");
	}
}

static void test_processor_features_bitmap_info(void)
{
	uint8_t buf[32];
	uint32_t ret_len = 0;

	CHECK(qsi(CLS_PROCESSOR_FEATURES_BITMAP, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == PF_BITMAP_SIZE, "PfBitmap(0xfa): len=0 probe reports 0x10");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_FEATURES_BITMAP, buf, PF_BITMAP_SIZE - 1, &ret_len) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret_len == PF_BITMAP_SIZE &&
	      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "PfBitmap(0xfa): undersize fails without modifying buffer");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_FEATURES_BITMAP, buf, PF_BITMAP_SIZE, &ret_len) == STATUS_SUCCESS &&
	      ret_len == PF_BITMAP_SIZE &&
	      is_all_byte(buf, PF_BITMAP_SIZE, 0) &&
	      is_all_byte(buf + PF_BITMAP_SIZE, sizeof(buf) - PF_BITMAP_SIZE, CANARY_BYTE),
	      "PfBitmap(0xfa): exact 16-byte buffer succeeds");

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi(CLS_PROCESSOR_FEATURES_BITMAP, buf, sizeof(buf), &ret_len) == STATUS_SUCCESS &&
	      ret_len == PF_BITMAP_SIZE &&
	      is_all_byte(buf, PF_BITMAP_SIZE, 0) &&
	      is_all_byte(buf + PF_BITMAP_SIZE, sizeof(buf) - PF_BITMAP_SIZE, CANARY_BYTE),
	      "PfBitmap(0xfa): larger buffer succeeds and returns 16 bytes without touching tail");
}

static void test_cpu_set_info(const struct abi_basic *basic)
{
	uint64_t h_null = 0, h_self = UINT64_MAX, h_bad = 0x123456ULL;
	uint8_t buf[MAX_GROUP_CPUS * CPU_SET_ENTRY_SIZE + 64];
	uint32_t expected_cpus = (uint32_t)(uint8_t)basic->num_processors;
	uint32_t expected_bytes = expected_cpus * CPU_SET_ENTRY_SIZE;
	uint32_t ret_len = 0;

	CHECK(g_svc_qsi_ex >= 0, "Lookup NtQuerySystemInformationEx service");
	if (g_svc_qsi_ex < 0)
		return;

	/* Non-Ex NtQuerySystemInformation(0xAF) and Ex with invalid in_len -> INVALID_PARAMETER */
	CHECK(qsi(CLS_CPU_SET, buf, sizeof(buf), &ret_len) == STATUS_INVALID_PARAMETER,
	      "CpuSet(0xaf): non-Ex QSI returns STATUS_INVALID_PARAMETER");
	CHECK(qsi_ex(CLS_CPU_SET, NULL, 0, buf, sizeof(buf), &ret_len) == STATUS_INVALID_PARAMETER,
	      "CpuSet(0xaf): Ex with in_len=0 returns STATUS_INVALID_PARAMETER");
	CHECK(qsi_ex(CLS_CPU_SET, &h_null, 4, buf, sizeof(buf), &ret_len) == STATUS_INVALID_PARAMETER,
	      "CpuSet(0xaf): Ex with in_len=4 returns STATUS_INVALID_PARAMETER");
	CHECK(qsi_ex(CLS_CPU_SET, &h_bad, sizeof(h_bad), buf, sizeof(buf), &ret_len) ==
	      STATUS_INVALID_HANDLE,
	      "CpuSet(0xaf): Ex with invalid process handle returns STATUS_INVALID_HANDLE");

	/* Short-buffer probes return STATUS_BUFFER_TOO_SMALL and exact N*32 ReturnLength */
	ret_len = 0;
	CHECK(qsi_ex(CLS_CPU_SET, &h_null, sizeof(h_null), NULL, 0, &ret_len) ==
	      STATUS_BUFFER_TOO_SMALL && ret_len == expected_bytes,
	      "CpuSet(0xaf): len=0 probe with ProcessHandle=0 returns BUFFER_TOO_SMALL and N*32");
	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi_ex(CLS_CPU_SET, &h_self, sizeof(h_self), buf, expected_bytes - 1, &ret_len) ==
	      STATUS_BUFFER_TOO_SMALL && ret_len == expected_bytes &&
	      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "CpuSet(0xaf): short buffer with ProcessHandle=-1 leaves buffer untouched");

	/* Full query with ProcessHandle=0 and ProcessHandle=-1 */
	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0;
	CHECK(qsi_ex(CLS_CPU_SET, &h_null, sizeof(h_null), buf, sizeof(buf), &ret_len) ==
	      STATUS_SUCCESS && ret_len == expected_bytes &&
	      is_all_byte(buf + expected_bytes, sizeof(buf) - expected_bytes, CANARY_BYTE),
	      "CpuSet(0xaf): full query with ProcessHandle=0 succeeds");
	for (uint32_t i = 0; i < expected_cpus; i++) {
		const uint8_t *e = buf + i * CPU_SET_ENTRY_SIZE;

		CHECK(read_u32(e, 0x00) == CPU_SET_ENTRY_SIZE &&
		      read_u32(e, 0x04) == 0U &&
		      read_u32(e, 0x08) == 0x100U + i &&
		      e[0x0C] == 0U && e[0x0D] == 0U &&
		      e[0x0E] == (uint8_t)i && e[0x0F] == (uint8_t)i &&
		      read_u64(e, 0x18) == 0ULL,
		      "CpuSet(0xaf): entry layout and ID/indices match x64 ABI");
	}

	ret_len = 0;
	CHECK(qsi_ex(CLS_CPU_SET, &h_self, sizeof(h_self), buf, expected_bytes, &ret_len) ==
	      STATUS_SUCCESS && ret_len == expected_bytes,
	      "CpuSet(0xaf): exact-size query with ProcessHandle=-1 succeeds");
}

static void test_set_cpu_sets_info(void)
{
	int32_t s_adj_priv = svc_lookup("NtAdjustPrivilegesToken");
	uint64_t mask = 1ULL, bad_mask = 0x8000000000000000ULL;
	uint64_t wl_buf[2] = { 0ULL, 1ULL };
	uint32_t ret_len = 0;
	struct __attribute__((packed)) {
		uint32_t count;
		uint64_t luid;
		uint32_t attrs;
	} tp = { 1U, 14ULL /* SeIncreaseBasePriorityPrivilege */, 2U /* SE_PRIVILEGE_ENABLED */ };
	struct gb_service_call adj;

	CHECK(g_svc_ssi >= 0 && s_adj_priv >= 0, "Lookup NtSetSystemInformation & NtAdjustPrivilegesToken");
	if (g_svc_ssi < 0 || s_adj_priv < 0)
		return;

	/* Both 0xA8 and 0xCC are set-only */
	CHECK(qsi(CLS_ALLOWED_CPU_SETS, &mask, sizeof(mask), &ret_len) == STATUS_INVALID_INFO_CLASS,
	      "AllowedCpuSets(0xa8): QSI returns STATUS_INVALID_INFO_CLASS");
	CHECK(qsi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, sizeof(wl_buf), &ret_len) ==
	      STATUS_INVALID_INFO_CLASS,
	      "WorkloadAllowedCpuSets(0xcc): QSI returns STATUS_INVALID_INFO_CLASS");

	/* Length validation precedes privilege check */
	CHECK(ssi(CLS_ALLOWED_CPU_SETS, &mask, 4) == STATUS_INFO_LENGTH_MISMATCH,
	      "AllowedCpuSets(0xa8): 4-byte set returns INFO_LENGTH_MISMATCH");
	CHECK(ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, NULL, 0) == STATUS_INFO_LENGTH_MISMATCH &&
	      ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 4) == STATUS_INFO_LENGTH_MISMATCH,
	      "WorkloadAllowedCpuSets(0xcc): 0/4-byte set returns INFO_LENGTH_MISMATCH");

	/* Unprivileged callers denied */
	CHECK(ssi(CLS_ALLOWED_CPU_SETS, NULL, 0) == STATUS_ACCESS_DENIED &&
	      ssi(CLS_ALLOWED_CPU_SETS, &mask, 8) == STATUS_ACCESS_DENIED,
	      "AllowedCpuSets(0xa8): unprivileged caller returns STATUS_ACCESS_DENIED");
	CHECK(ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 8) == STATUS_ACCESS_DENIED,
	      "WorkloadAllowedCpuSets(0xcc): unprivileged caller returns STATUS_ACCESS_DENIED");

	/* Enable SeIncreaseBasePriorityPrivilege and verify privileged sets */
	memset(&adj, 0, sizeof(adj));
	adj.service = (uint32_t)s_adj_priv;
	adj.args[0] = (uint64_t)-4LL;
	adj.args[2] = PTR(&tp);
	adj.args[3] = sizeof(tp);
	CHECK(ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &adj) == 0 && adj.nt_status == STATUS_SUCCESS,
	      "Enable SeIncreaseBasePriorityPrivilege for NtSetSystemInformation");

	CHECK(ssi(CLS_ALLOWED_CPU_SETS, &mask, 8) == STATUS_SUCCESS &&
	      ssi(CLS_ALLOWED_CPU_SETS, &bad_mask, 8) == STATUS_INVALID_CPU_SET &&
	      ssi(CLS_ALLOWED_CPU_SETS, NULL, 0) == STATUS_SUCCESS,
	      "AllowedCpuSets(0xa8): set valid mask, reject offline bit, and clear via len=0");
	CHECK(ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 8) == STATUS_SUCCESS &&
	      ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 16) == STATUS_SUCCESS,
	      "WorkloadAllowedCpuSets(0xcc): 8-byte and 16-byte privileged sets succeed");
	wl_buf[1] = bad_mask;
	CHECK(ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 16) == STATUS_INVALID_CPU_SET,
	      "WorkloadAllowedCpuSets(0xcc): rejects offline CPU bit");
	wl_buf[0] = 0ULL;
	wl_buf[1] = 0ULL;
	CHECK(ssi(CLS_WORKLOAD_ALLOWED_CPU_SETS, wl_buf, 8) == STATUS_SUCCESS,
	      "WorkloadAllowedCpuSets(0xcc): resets cleanly");

	tp.attrs = 0U;
	(void)ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &adj);
}

static void test_set_priority_separation(void)
{
	uint32_t val = 2U;
	uint32_t buf4[4] = { 2U, 0U, 0U, 0U };
	uint32_t ret_len = 0;

	if (g_svc_ssi < 0)
		return;

	/* Class 0x27 (SystemPrioritySeparation) is set-only */
	CHECK(qsi(CLS_PRIORITY_SEPARATION, &val, sizeof(val), &ret_len) ==
	      STATUS_INVALID_INFO_CLASS,
	      "PrioritySeparation(0x27): QSI returns STATUS_INVALID_INFO_CLASS");

	/* Exact 4-byte length check precedes privilege check */
	CHECK(ssi(CLS_PRIORITY_SEPARATION, NULL, 0) == STATUS_INFO_LENGTH_MISMATCH &&
	      ssi(CLS_PRIORITY_SEPARATION, &val, 2) == STATUS_INFO_LENGTH_MISMATCH &&
	      ssi(CLS_PRIORITY_SEPARATION, buf4, 8) == STATUS_INFO_LENGTH_MISMATCH &&
	      ssi(CLS_PRIORITY_SEPARATION, buf4, 16) == STATUS_INFO_LENGTH_MISMATCH,
	      "PrioritySeparation(0x27): non-4-byte lengths return STATUS_INFO_LENGTH_MISMATCH");

	/* Unprivileged caller (lacking SeTcbPrivilege) returns STATUS_PRIVILEGE_NOT_HELD */
	CHECK(ssi(CLS_PRIORITY_SEPARATION, &val, sizeof(val)) == STATUS_PRIVILEGE_NOT_HELD &&
	      ssi(CLS_PRIORITY_SEPARATION, NULL, sizeof(val)) == STATUS_PRIVILEGE_NOT_HELD,
	      "PrioritySeparation(0x27): caller without SeTcbPrivilege returns STATUS_PRIVILEGE_NOT_HELD");
}

static void test_round10_sysinfo_classes(void)
{
	uint8_t buf[128];
	uint32_t ret_len = 0;

	/* 0x32 SystemRangeStartInformation: exact 8 bytes = 0xFFFF800000000000 */
	ret_len = 0;
	CHECK(qsi(0x32U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 8U &&
	      qsi(0x32U, buf, 16, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 8U,
	      "RangeStart(0x32): enforces exact 8-byte length");
	memset(buf, 0, sizeof(buf));
	CHECK(qsi(0x32U, buf, 8, &ret_len) == STATUS_SUCCESS && ret_len == 8U &&
	      *(uint64_t *)buf == 0xFFFF800000000000ULL,
	      "RangeStart(0x32): returns x64 kernel range start");

	/* 0xC0 SystemFlushInformation: 32 bytes with valid flush methods & cache line size */
	ret_len = 0;
	CHECK(qsi(0xC0U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 32U,
	      "FlushInfo(0xc0): len=0 probe reports 32");
	memset(buf, 0, sizeof(buf));
	CHECK(qsi(0xC0U, buf, 32, &ret_len) == STATUS_SUCCESS && ret_len == 32U &&
	      (*(uint32_t *)buf & 1U) == 1U && *(uint32_t *)(buf + 4) >= 32U,
	      "FlushInfo(0xc0): returns valid SupportedFlushMethods & ProcessorCacheFlushSize");

	/* 0xC5 SystemHypervisorSharedPageInformation: 8 bytes (0 when no Hyper-V page) */
	ret_len = 0;
	CHECK(qsi(0xC5U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 8U,
	      "HypervisorSharedPage(0xc5): len=0 probe reports 8");
	memset(buf, 0xAA, sizeof(buf));
	CHECK(qsi(0xC5U, buf, 8, &ret_len) == STATUS_SUCCESS && ret_len == 8U &&
	      *(uint64_t *)buf == 0ULL,
	      "HypervisorSharedPage(0xc5): returns NULL HypervisorSharedUserVa");

	/* 0x62 SystemPartition & 0xC8 FirmwarePartition: UNICODE_STRING "\Device\HarddiskVolume1" (64B) */
	for (uint32_t i = 0; i < 2; i++) {
		uint32_t cls = i == 0 ? 0x62U : 0xC8U;

		ret_len = 0;
		CHECK(qsi(cls, NULL, 0, &ret_len) == STATUS_BUFFER_TOO_SMALL && ret_len == 64U,
		      "Partition(0x62/0xc8): len=0 returns STATUS_BUFFER_TOO_SMALL (64)");
		memset(buf, 0, sizeof(buf));
		CHECK(qsi(cls, buf, sizeof(buf), &ret_len) == STATUS_SUCCESS && ret_len == 64U &&
		      *(uint16_t *)buf == 46U && *(uint16_t *)(buf + 2) == 48U &&
		      *(uint64_t *)(buf + 8) == (uint64_t)(uintptr_t)(buf + 16),
		      "Partition(0x62/0xc8): returns valid inline UNICODE_STRING");
	}

	/* 0x73 SystemErrorPortTimeouts (8B), 0x91 SystemSecureBoot (2B), 0xA5 IsolatedUserMode (16B) */
	memset(buf, 0, sizeof(buf));
	CHECK(qsi(0x73U, buf, 8, &ret_len) == STATUS_SUCCESS && ret_len == 8U &&
	      *(uint32_t *)buf == 15000U && *(uint32_t *)(buf + 4) == 10000U,
	      "ErrorPortTimeouts(0x73): returns 15000/10000 ms");
	CHECK(qsi(0x91U, buf, 2, &ret_len) == STATUS_SUCCESS && ret_len == 2U &&
	      buf[0] == 0 && buf[1] == 0,
	      "SecureBoot(0x91): returns {0, 0}");
	memset(buf, 0xee, sizeof(buf));
	CHECK(qsi(0x8FU, buf, 0x17, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 0x18U,
	      "SecureBootPolicy(0x8f): needs 24 bytes");
	CHECK(qsi(0x8FU, buf, 0x18, &ret_len) == (int32_t)0x80430006 && buf[0] == 0xee && buf[0x17] == 0xee,
	      "SecureBootPolicy(0x8f): there is none without Secure Boot");
	CHECK(qsi(0xA5U, buf, 32, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 16U &&
	      qsi(0xA5U, buf, 16, &ret_len) == STATUS_SUCCESS && ret_len == 16U,
	      "IsolatedUserMode(0xa5): enforces exact 16-byte length and succeeds");

	/* NtSetSystemInformation(0x22 SystemCrashDumpStateInformation) requires SeTcbPrivilege */
	if (g_svc_ssi >= 0) {
		uint32_t val = 0;

		CHECK(ssi(0x22U, &val, sizeof(val)) == STATUS_PRIVILEGE_NOT_HELD,
		      "CrashDumpState(0x22): unprivileged set returns STATUS_PRIVILEGE_NOT_HELD");
	}
}

static void test_round11_sysinfo_classes(void)
{
	uint8_t buf[128];
	uint32_t ret_len = 0;

	/* 0x46 SystemObjectSecurityMode: exact 4-byte ULONG == 1 */
	ret_len = 0;
	CHECK(qsi(0x46U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U &&
	      qsi(0x46U, buf, 8, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U,
	      "ObjectSecurityMode(0x46): enforces exact 4-byte length");
	memset(buf, 0, sizeof(buf));
	CHECK(qsi(0x46U, buf, 4, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 1U,
	      "ObjectSecurityMode(0x46): returns standard mode (1)");

	/* 0x4C SystemFirmwareTableInformation: 16B header, Enumerate/Get/unknown provider */
	ret_len = 0;
	CHECK(qsi(0x4CU, buf, 8, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 16U,
	      "FirmwareTable(0x4c): short buffer reports 16");
	memset(buf, 0, 32);
	CHECK(qsi(0x4CU, buf, 16, &ret_len) == (int32_t)0xC0000002 && ret_len == 0U,
	      "FirmwareTable(0x4c): unknown provider returns STATUS_NOT_IMPLEMENTED");
	{
		uint32_t hdr[4] = { 0x41435049U, 0U, 0U, 0U }; /* 'ACPI', Enumerate */

		CHECK(qsi(0x4CU, hdr, sizeof(hdr), &ret_len) == STATUS_SUCCESS &&
		      ret_len == 16U && hdr[3] == 0U,
		      "FirmwareTable(0x4c): ACPI Enumerate returns 0 tables cleanly");
		hdr[1] = 1U; /* Get */
		hdr[2] = 0x12345678U;
		CHECK(qsi(0x4CU, hdr, sizeof(hdr), &ret_len) == (int32_t)0xC0000225 &&
		      ret_len == 16U,
		      "FirmwareTable(0x4c): ACPI Get unknown table returns STATUS_NOT_FOUND");
		hdr[1] = 2U; /* Invalid action */
		CHECK(qsi(0x4CU, hdr, sizeof(hdr), &ret_len) == (int32_t)0xC00000EF,
		      "FirmwareTable(0x4c): invalid action returns STATUS_INVALID_PARAMETER_1");
	}

	/* 0x4F SystemSuperfetchInformation: 32B length check & privilege check */
	ret_len = 0x55U;
	CHECK(qsi(0x4FU, buf, 24, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 0U,
	      "Superfetch(0x4f): non-32-byte buffer returns STATUS_INFO_LENGTH_MISMATCH");
	memset(buf, 0, 32);
	CHECK(qsi(0x4FU, buf, 32, &ret_len) == STATUS_ACCESS_DENIED && ret_len == 0U,
	      "Superfetch(0x4f): unprivileged caller returns STATUS_ACCESS_DENIED");

	/* 0x71 SystemCpuQuotaInformation: STATUS_QUOTA_NOT_ENABLED (0xC00001A9) */
	ret_len = 0x55U;
	CHECK(qsi(0x71U, buf, sizeof(buf), &ret_len) == (int32_t)0xC00001A9 && ret_len == 0U,
	      "CpuQuota(0x71): returns STATUS_QUOTA_NOT_ENABLED");

	/* 0x85 SystemPlatformBinaryInformation: requires SeTcbPrivilege */
	ret_len = 0x55U;
	CHECK(qsi(0x85U, buf, 32, &ret_len) == STATUS_PRIVILEGE_NOT_HELD && ret_len == 0U,
	      "PlatformBinary(0x85): unprivileged caller returns STATUS_PRIVILEGE_NOT_HELD");

	/* 0x86 SystemPolicyInformation: exact 32B in/out struct */
	ret_len = 0;
	CHECK(qsi(0x86U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 32U &&
	      qsi(0x86U, buf, 64, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 32U,
	      "PolicyInfo(0x86): enforces exact 32-byte length");
	memset(buf, 0, 32);
	CHECK(qsi(0x86U, buf, 32, &ret_len) == STATUS_BUFFER_TOO_SMALL && ret_len == 32U,
	      "PolicyInfo(0x86): empty input returns STATUS_BUFFER_TOO_SMALL");
	{
		uint8_t dummy_in[16] = { 0 };
		uint8_t dummy_out[16] = { 0 };
		struct {
			uint64_t in_ptr, out_ptr;
			uint32_t in_sz, out_sz, ver, res;
		} pol = { PTR(dummy_in), PTR(dummy_out), sizeof(dummy_in), sizeof(dummy_out), 1U, 0U };

		/*
		 * Windows answers a malformed message with STATUS_DATA_ERROR. The messages are
		 * opaque here, so every one counts as a question that has no answer: the
		 * session manager then uses its defaults, while any other error makes it
		 * refuse every sign-in.
		 */
		CHECK(qsi(0x86U, &pol, sizeof(pol), &ret_len) == STATUS_OBJECT_NAME_NOT_FOUND &&
		      ret_len == 32U,
		      "PolicyInfo(0x86): an unknown policy is not found");
	}

	/* 0x8A SystemMemoryTopologyInformation: 48 bytes (16B header + 1 run) */
	ret_len = 0;
	CHECK(qsi(0x8AU, NULL, 0, &ret_len) == STATUS_BUFFER_TOO_SMALL && ret_len == 48U &&
	      qsi(0x8AU, buf, 32, &ret_len) == STATUS_BUFFER_TOO_SMALL && ret_len == 48U,
	      "MemoryTopology(0x8a): short buffer returns STATUS_BUFFER_TOO_SMALL (48)");
	memset(buf, 0, sizeof(buf));
	CHECK(qsi(0x8AU, buf, sizeof(buf), &ret_len) == STATUS_SUCCESS && ret_len == 48U &&
	      read_u64(buf, 0) == 1ULL && read_u32(buf, 8) == 1U && read_u32(buf, 12) == 1U &&
	      read_u64(buf, 32) > 0ULL,
	      "MemoryTopology(0x8a): returns valid 1-node 1-run topology");

	/* 0x9E SystemEnergyEstimationConfigInformation: 1-byte BOOLEAN */
	ret_len = 0;
	CHECK(qsi(0x9EU, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 1U,
	      "EnergyEstimation(0x9e): len=0 returns STATUS_INFO_LENGTH_MISMATCH (1)");
	buf[0] = 0xAA;
	CHECK(qsi(0x9EU, buf, 4, &ret_len) == STATUS_SUCCESS && ret_len == 1U && buf[0] == 0U,
	      "EnergyEstimation(0x9e): returns 1-byte BOOLEAN (0)");

	/* 0xA9 SystemVsmProtectionInformation: len<3 -> INVALID_PARAMETER_2; len=3 or >=4 -> OK */
	ret_len = 0x55U;
	CHECK(qsi(0xA9U, buf, 0, &ret_len) == (int32_t)0xC00000F0 && ret_len == 0x55U &&
	      qsi(0xA9U, buf, 2, &ret_len) == (int32_t)0xC00000F0,
	      "VsmProtection(0xa9): len<3 returns STATUS_INVALID_PARAMETER_2");
	memset(buf, 0xAA, 8);
	CHECK(qsi(0xA9U, buf, 3, &ret_len) == STATUS_SUCCESS && ret_len == 3U &&
	      buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0xAA,
	      "VsmProtection(0xa9): len=3 writes 3 bytes cleanly");
	CHECK(qsi(0xA9U, buf, 8, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      buf[3] == 0,
	      "VsmProtection(0xa9): len>=4 writes 4 bytes cleanly");

	/* 0xB8 SystemPhysicalMemoryInformation: exact 24 bytes */
	ret_len = 0;
	CHECK(qsi(0xB8U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 24U &&
	      qsi(0xB8U, buf, 32, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 24U,
	      "PhysicalMemory(0xb8): enforces exact 24-byte length");
	memset(buf, 0, 24);
	CHECK(qsi(0xB8U, buf, 24, &ret_len) == STATUS_SUCCESS && ret_len == 24U &&
	      read_u64(buf, 0) >= 4096ULL && read_u64(buf, 8) == 4096ULL &&
	      read_u64(buf, 16) > read_u64(buf, 8),
	      "PhysicalMemory(0xb8): returns consistent physical memory bounds");

	/* 0xDD SystemShadowStackInformation: exact 4-byte ULONG */
	ret_len = 0;
	CHECK(qsi(0xDDU, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U &&
	      qsi(0xDDU, buf, 8, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U,
	      "ShadowStack(0xdd): enforces exact 4-byte length");
	memset(buf, 0xAA, 4);
	CHECK(qsi(0xDDU, buf, 4, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 0U,
	      "ShadowStack(0xdd): returns 0 (CET inactive)");
}

static void test_round14_sysinfo_classes(void)
{
	uint8_t buf[64];
	uint32_t ret_len = 0;

	/* 0x3A SystemComPlusPackage: len<4 -> MISMATCH(4); len>=4 -> 0x40 (4B) */
	ret_len = 0;
	CHECK(qsi(0x3AU, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U &&
	      qsi(0x3AU, buf, 2, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U,
	      "ComPlusPackage(0x3a): len<4 returns STATUS_INFO_LENGTH_MISMATCH (4)");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0x3AU, buf, 4, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 0x40U && buf[4] == CANARY_BYTE,
	      "ComPlusPackage(0x3a): len=4 returns 0x40 (COMPLUS_ENABLE_64BIT)");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0x3AU, buf, 16, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 0x40U && is_all_byte(buf + 4, 12, CANARY_BYTE),
	      "ComPlusPackage(0x3a): len=16 writes only 4 bytes and preserves tail");

	/* 0x25 SystemRegistryQuotaInformation: len<16 -> MISMATCH(16); len>=16 -> 16B */
	ret_len = 0;
	CHECK(qsi(0x25U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 16U &&
	      qsi(0x25U, buf, 12, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 16U,
	      "RegistryQuota(0x25): len<16 returns STATUS_INFO_LENGTH_MISMATCH (16)");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0x25U, buf, 16, &ret_len) == STATUS_SUCCESS && ret_len == 16U &&
	      read_u32(buf, 0) == 0xFFFFFFFFU && read_u64(buf, 8) > 0ULL &&
	      buf[16] == CANARY_BYTE,
	      "RegistryQuota(0x25): returns valid 16-byte quota structure");

	/* 0xC4 SystemKernelVaShadowInformation: len<4 -> MISMATCH(4); len>=4 -> 4B */
	ret_len = 0;
	CHECK(qsi(0xC4U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 4U,
	      "KernelVaShadow(0xc4): len=0 returns STATUS_INFO_LENGTH_MISMATCH (4)");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0xC4U, buf, 8, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 0U && buf[4] == CANARY_BYTE,
	      "KernelVaShadow(0xc4): writes 4 bytes and preserves tail");

	/* 0xC9 SystemSpeculationControlInformation: len<4 -> MISMATCH(8); len=4 -> 4B; len>=8 -> 8B */
	ret_len = 0;
	CHECK(qsi(0xC9U, NULL, 0, &ret_len) == STATUS_INFO_LENGTH_MISMATCH && ret_len == 8U,
	      "SpeculationControl(0xc9): len=0 returns STATUS_INFO_LENGTH_MISMATCH (8)");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0xC9U, buf, 4, &ret_len) == STATUS_SUCCESS && ret_len == 4U &&
	      read_u32(buf, 0) == 0U && buf[4] == CANARY_BYTE,
	      "SpeculationControl(0xc9): len=4 writes 4 bytes cleanly");
	memset(buf, CANARY_BYTE, sizeof(buf));
	CHECK(qsi(0xC9U, buf, 16, &ret_len) == STATUS_SUCCESS && ret_len == 8U &&
	      read_u64(buf, 0) == 0ULL && buf[8] == CANARY_BYTE,
	      "SpeculationControl(0xc9): len>=8 writes 8 bytes and preserves tail");
}

/* Classes 28 (clock), 7 (devices), and some that Windows 11 refuses whatever the caller asks for */
static void test_clock_and_refusals(void)
{
	static const struct { uint32_t class; uint32_t status; } refused[] = {
		{ 4, 0xC0000002 }, { 13, 0xC0000002 }, { 6, 0xC00000BB }, { 95, 0xC00000BB }, { 72, 0xC000000D }, { 181, 0xC000000D },
	};
	uint32_t v[12], need = 0;
	int32_t st;

	memset(v, 0x55, sizeof(v));
	st = qsi(28, v, 12, &need);
	CHECK(st == STATUS_SUCCESS && need == 12 && v[0] == 156250 && v[1] == 156250 && (v[2] & 0xff) == 1, "the clock in ticks");
	memset(v, 0x55, sizeof(v));
	st = qsi(28, v, 24, &need);
	CHECK(st == STATUS_SUCCESS && need == 24 && v[0] == 10000000 && !v[1] && v[2] == 10000000 && !v[3] && (v[4] & 0xff) == 1,
	      "and exactly");
	CHECK(qsi(28, v, 40, &need) == STATUS_INFO_LENGTH_MISMATCH && need == 12, "no other size");
	CHECK(qsi(28, v, 0, &need) == STATUS_INFO_LENGTH_MISMATCH && need == 12, "nor none");
	st = qsi(7, v, 24, &need);
	CHECK(st == STATUS_SUCCESS && need == 24 && v[0] > 0, "there is a disk");
	for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		CHECK((uint32_t)qsi(refused[i].class, NULL, 0, &need) == refused[i].status, "refused without a buffer");
		CHECK((uint32_t)qsi(refused[i].class, v, sizeof(v), &need) == refused[i].status, "and with one");
	}
}

/* A thread that starts at `start`, asks for a policy and ends: how long the answer took, in ms */
static void *ask_policy(void *start)
{
	const uint64_t address = PTR(start);
	uint8_t message[16] = { 0 }, answer[16];
	struct {
		uint64_t in_ptr, out_ptr;
		uint32_t in_sz, out_sz, ver, res;
	} pol = { PTR(message), PTR(answer), sizeof(message), sizeof(answer), 1U, 0U };
	struct gb_service_call set = { .service = svc_lookup("NtSetInformationThread") };
	struct timespec a, b;

	set.args[0] = (uint64_t)-2;
	set.args[1] = 9; /* ThreadQuerySetWin32StartAddress */
	set.args[2] = PTR(&address);
	set.args[3] = sizeof(address);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &set) || set.nt_status)
		return (void *)-1;
	clock_gettime(CLOCK_MONOTONIC, &a);
	if (qsi(0x86U, &pol, sizeof(pol), NULL) != STATUS_OBJECT_NAME_NOT_FOUND)
		return (void *)-1;
	clock_gettime(CLOCK_MONOTONIC, &b);
	return (void *)((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000);
}

static long policy_thread(uintptr_t start)
{
	pthread_t thread;
	void *took = (void *)-1;

	if (!pthread_create(&thread, NULL, ask_policy, (void *)start))
		pthread_join(thread, &took);
	return (long)took;
}

static void test_policy_loop(void)
{
	enum { FREE_STARTS = 64, SOME_MORE = 4, LOOP = 0x10000, OTHER = 0x20000 };
	long longest = 0, took;

	for (int i = 0; i < FREE_STARTS; i++) {
		took = policy_thread(LOOP);
		longest = took < 0 || took > longest ? took : longest;
		if (took < 0)
			break;
	}
	CHECK(longest >= 0 && longest < 200, "PolicyInfo(0x86): the first threads get their answer at once");
	for (int i = 0; i < SOME_MORE && took >= 0 && took < 100; i++) /* the questions above count against them */
		took = policy_thread(LOOP);
	CHECK(took >= 100 && took < 3000, "PolicyInfo(0x86): a thread that is started over and over waits for it");
	took = policy_thread(OTHER);
	CHECK(took >= 0 && took < 200, "PolicyInfo(0x86): other threads of the program do not");
}

int main(void)
{
	struct abi_basic basic;

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}

	g_svc_qsi = svc_lookup("NtQuerySystemInformation");
	g_svc_qsi_ex = svc_lookup("NtQuerySystemInformationEx");
	g_svc_ssi = svc_lookup("NtSetSystemInformation");
	CHECK(g_svc_qsi >= 0, "Lookup NtQuerySystemInformation service");
	if (g_svc_qsi < 0) {
		close(g_fd);
		return 1;
	}

	memset(&basic, 0, sizeof(basic));
	test_unimplemented_classes();
	test_basic_info(&basic);
	test_processor_info(&basic);
	test_performance_info(&basic);
	test_processor_performance_info(&basic);
	test_code_integrity_policy_info();
	test_processor_features_bitmap_info();
	test_cpu_set_info(&basic);
	test_set_cpu_sets_info();
	test_set_priority_separation();
	test_round10_sysinfo_classes();
	test_round11_sysinfo_classes();
	test_round14_sysinfo_classes();
	test_clock_and_refusals();
	test_policy_loop();

	close(g_fd);
	printf("system_info: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
