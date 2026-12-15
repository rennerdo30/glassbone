// SPDX-License-Identifier: GPL-2.0-only
/*
 * Freestanding native-subsystem x64 PE probe for real Windows KUSER_SHARED_DATA
 * at 0x7FFE0000 (RO-78). Imports ntdll.dll only; no CRT or Win32 subsystem.
 *
 * Compares shared-page version, CPU, physical-page, QPC frequency, and live
 * clock/tick fields against real ntdll APIs:
 *   NtQuerySystemInformation, NtQuerySystemTime, NtQueryPerformanceCounter,
 *   RtlGetVersion, NtDelayExecution, and NtProtectVirtualMemory.
 */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t handle;
typedef uint32_t status;

struct string {
	uint16_t length, capacity;
	wchar_t *text;
};
struct params {
	uint8_t prefix[0x10];
	handle console;
	uint8_t console_flags_and_padding[8];
	handle input, out;
	uint8_t reserved[0x30];
	struct string image, command;
};
struct peb {
	uint8_t prefix[0x10];
	uint64_t base, loader;
	struct params *params;
};
struct basic_proc {
	status exit_status;
	uint32_t pad;
	uint64_t peb, affinity, priority, pid, parent;
};
struct sys_basic_info {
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
struct sys_proc_info {
	uint16_t arch;
	uint16_t level;
	uint16_t revision;
	uint16_t max_processors;
	uint32_t feature_bits;
};
struct sys_tod_info {
	int64_t  boot_time;
	int64_t  current_time;
	int64_t  time_zone_bias;
	uint32_t time_zone_id;
	uint32_t reserved;
	uint64_t boot_time_bias;
	uint64_t sleep_time_bias;
};
struct os_version_info_ex_w {
	uint32_t size;
	uint32_t major;
	uint32_t minor;
	uint32_t build;
	uint32_t platform_id;
	wchar_t  csd_version[128];
	uint16_t sp_major;
	uint16_t sp_minor;
	uint16_t suite_mask;
	uint8_t  product_type;
	uint8_t  reserved;
};

_Static_assert(offsetof(struct params, out) == 0x28 &&
	       offsetof(struct params, image) == 0x60 &&
	       sizeof(wchar_t) == 2, "PE64 params ABI");
_Static_assert(sizeof(struct basic_proc) == 48, "PROCESS_BASIC_INFORMATION ABI");
_Static_assert(sizeof(struct sys_basic_info) == 0x40, "SYSTEM_BASIC_INFORMATION ABI");
_Static_assert(sizeof(struct sys_proc_info) == 0x0C, "SYSTEM_PROCESSOR_INFORMATION ABI");
_Static_assert(sizeof(struct sys_tod_info) == 0x30, "SYSTEM_TIMEOFDAY_INFORMATION ABI");
_Static_assert(sizeof(struct os_version_info_ex_w) == 284, "RTL_OSVERSIONINFOEXW ABI");

#define IMPORT __declspec(dllimport)
#define SELF_PROCESS (~(handle)0)

#define STATUS_SUCCESS 0x00000000U
#define NT_ERROR(st) (((status)(st) & 0x80000000U) != 0U)

#define KUSER_SHARED_ADDR        0x7FFE0000ULL
#define KUSER_PAGE_SIZE          4096ULL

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
#define KSD_OFF_SUITE_MASK       0x2D0U
#define KSD_OFF_PHYS_PAGES       0x2E8U
#define KSD_OFF_QPC_FREQUENCY    0x300U
#define KSD_OFF_TICK_COUNT       0x320U
#define KSD_OFF_COOKIE           0x330U
#define KSD_OFF_ACTIVE_CPUS      0x3C0U

#define SYSINFO_BASIC            0U
#define SYSINFO_PROCESSOR        1U
#define SYSINFO_TIMEOFDAY        3U

#define PROC_ARCH_AMD64          9U
#define VER_PLATFORM_WIN32_NT    2U

#define KF_RDTSC                 (1U << 1)
#define KF_CMPXCHG8B             (1U << 7)
#define KF_XMMI                  (1U << 13)
#define KF_XMMI64                (1U << 16)

#define PF_CMPXCHG8B             2U
#define PF_XMMI                  6U
#define PF_RDTSC                 8U
#define PF_XMMI64                10U

#define PAGE_READWRITE           0x04U
#define PAGE_EXECUTE_READ        0x20U
#define PAGE_EXECUTE_READWRITE   0x40U

#define NT_MIN_VALID_FILETIME    130000000000000000ULL /* after year 2012 */
#define HNS_PER_MS               10000ULL
#define HNS_PER_SEC              10000000ULL
#define DELAY_HNS                (-600000LL)           /* 60 ms relative */
#define MIN_DELAY_HNS            (25ULL * HNS_PER_MS)
#define MAX_DELAY_HNS            (5ULL * HNS_PER_SEC)
#define JITTER_500MS_HNS         (500ULL * HNS_PER_MS)
#define JITTER_1000MS_HNS        (1000ULL * HNS_PER_MS)
#define JITTER_2000MS_HNS        (2000ULL * HNS_PER_MS)

IMPORT status NtQueryInformationProcess(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQuerySystemInformation(uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQuerySystemTime(int64_t *);
IMPORT status NtQueryPerformanceCounter(int64_t *, int64_t *);
IMPORT status NtDelayExecution(uint8_t, const int64_t *);
IMPORT status NtProtectVirtualMemory(handle, uint64_t *, uint64_t *, uint32_t, uint32_t *);
IMPORT status RtlGetVersion(void *);
IMPORT status NtWriteFile(handle, handle, void *, void *, void *, const void *, uint32_t,
			  void *, void *);
IMPORT status NtTerminateProcess(handle, status);

static handle output;

static void zero_bytes(void *dst, size_t n)
{
	volatile uint8_t *p = (volatile uint8_t *)dst;

	for (size_t i = 0; i < n; i++)
		p[i] = 0;
}

static void report(const char *message, uint32_t size)
{
	uint64_t iosb[2];

	if (!output || !size)
		return;
	NtWriteFile(output, 0, NULL, NULL, iosb, message, size, NULL, NULL);
}

__attribute__((noreturn)) static void finish(status code)
{
	NtTerminateProcess(SELF_PROCESS, code);
	__builtin_trap();
}

__attribute__((noreturn)) static void fail(unsigned line, status actual)
{
	static char message[] = "native_shared_data FAIL line=0000 status=0x00000000\n";
	unsigned i;

	for (i = 0; i < 4U; i++, line /= 10U)
		message[sizeof("native_shared_data FAIL line=") - 1U + 3U - i] =
			(char)('0' + (line % 10U));
	for (i = 0; i < 8U; i++, actual >>= 4)
		message[sizeof(message) - 3U - i] = "0123456789abcdef"[actual & 15U];
	report(message, (uint32_t)(sizeof(message) - 1U));
	finish(1U);
}

#define OK(expr) do { \
	status actual_ = (expr); \
	if (actual_ != STATUS_SUCCESS) \
		fail(__LINE__, actual_); \
} while (0)

#define CHECK(cond) do { \
	if (!(cond)) \
		fail(__LINE__, 0U); \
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

static uint64_t qpc_delta_to_hns(uint64_t delta, uint64_t freq)
{
	uint64_t whole = delta / freq;
	uint64_t rem = delta % freq;

	if (rem <= UINT64_MAX / HNS_PER_SEC)
		return whole * HNS_PER_SEC + (rem * HNS_PER_SEC) / freq;
	return whole * HNS_PER_SEC + (rem / (freq / HNS_PER_SEC));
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

static void check_identity(struct peb *peb)
{
	struct basic_proc proc;

	output = (peb && peb->params) ? peb->params->out : 0;
	CHECK(peb != NULL && peb->base != 0);
	zero_bytes(&proc, sizeof(proc));
	OK(NtQueryInformationProcess(SELF_PROCESS, 0U, &proc, sizeof(proc), NULL));
	CHECK(proc.pid != 0 && proc.peb == (uint64_t)(uintptr_t)peb);
}

static void check_version_and_static(const volatile uint8_t *ksd)
{
	struct os_version_info_ex_w ver;
	uint32_t k_major = ksd_u32(ksd, KSD_OFF_NT_MAJOR_VER);
	uint32_t k_minor = ksd_u32(ksd, KSD_OFF_NT_MINOR_VER);
	uint32_t k_build = ksd_u32(ksd, KSD_OFF_NT_BUILD_NUM);
	uint32_t k_prod = ksd_u32(ksd, KSD_OFF_NT_PRODUCT_TYPE);
	uint8_t  k_prod_valid = ksd_u8(ksd, KSD_OFF_PRODUCT_VALID);
	uint32_t k_suite = ksd_u32(ksd, KSD_OFF_SUITE_MASK);
	uint16_t root0 = ksd_u16(ksd, KSD_OFF_NT_SYSTEM_ROOT + 0U);
	uint16_t root1 = ksd_u16(ksd, KSD_OFF_NT_SYSTEM_ROOT + 2U);
	uint16_t root2 = ksd_u16(ksd, KSD_OFF_NT_SYSTEM_ROOT + 4U);
	int saw_nul = 0;

	CHECK(((root0 >= 'A' && root0 <= 'Z') || (root0 >= 'a' && root0 <= 'z')) &&
	      root1 == ':' && root2 == '\\');
	for (size_t i = 3U; i < 260U; i++) {
		if (ksd_u16(ksd, KSD_OFF_NT_SYSTEM_ROOT + i * 2U) == 0U) {
			saw_nul = 1;
			break;
		}
	}
	CHECK(saw_nul);
	CHECK(ksd_u32(ksd, KSD_OFF_LARGE_PAGE_MIN) == 0x00200000U);
	CHECK(ksd_u32(ksd, KSD_OFF_TICK_MULT) > 0U);
	CHECK(ksd_u32(ksd, KSD_OFF_COOKIE) != 0U);

	zero_bytes(&ver, sizeof(ver));
	ver.size = (uint32_t)sizeof(ver);
	OK(RtlGetVersion(&ver));

	CHECK(ver.platform_id == VER_PLATFORM_WIN32_NT);
	CHECK(ver.major == k_major && ver.minor == k_minor);
	CHECK(ver.build == (k_build & 0xFFFFU) && ver.build >= 19041U);
	CHECK(k_prod_valid != 0U && (uint32_t)ver.product_type == k_prod);
	CHECK((uint32_t)ver.suite_mask == (k_suite & 0xFFFFU));
}

static void check_system_and_cpu(const volatile uint8_t *ksd)
{
	struct sys_basic_info basic;
	struct sys_proc_info proc;
	uint32_t ret = 0;
	uint32_t basic_cpus, k_cpus, k_phys;

	zero_bytes(&basic, sizeof(basic));
	OK(NtQuerySystemInformation(SYSINFO_BASIC, &basic, sizeof(basic), &ret));
	CHECK(ret == sizeof(basic));
	CHECK(basic.page_size == 4096U && basic.phys_pages > 0U);

	basic_cpus = (uint32_t)(uint8_t)basic.num_processors;
	k_cpus = ksd_u32(ksd, KSD_OFF_ACTIVE_CPUS);
	k_phys = ksd_u32(ksd, KSD_OFF_PHYS_PAGES);

	CHECK(basic_cpus >= 1U && basic_cpus <= 64U);
	CHECK(k_cpus == basic_cpus || (basic_cpus == 64U && k_cpus >= 64U));
	CHECK(k_phys == basic.phys_pages);

	zero_bytes(&proc, sizeof(proc));
	ret = 0;
	OK(NtQuerySystemInformation(SYSINFO_PROCESSOR, &proc, sizeof(proc), &ret));
	CHECK(ret == sizeof(proc));
	CHECK(proc.arch == PROC_ARCH_AMD64 && proc.level > 0U &&
	      proc.max_processors >= basic_cpus);
	CHECK(ksd_u16(ksd, KSD_OFF_IMG_NUM_LOW) == 0x8664U &&
	      ksd_u16(ksd, KSD_OFF_IMG_NUM_HIGH) == 0x8664U);

	/* Cross-check mandatory x64 CPU features between KeFeatureBits and ProcessorFeatures[] */
	CHECK((proc.feature_bits & KF_XMMI) && ksd_u8(ksd, KSD_OFF_PROC_FEATURES + PF_XMMI) == 1U);
	CHECK((proc.feature_bits & KF_XMMI64) && ksd_u8(ksd, KSD_OFF_PROC_FEATURES + PF_XMMI64) == 1U);
	CHECK((proc.feature_bits & KF_RDTSC) && ksd_u8(ksd, KSD_OFF_PROC_FEATURES + PF_RDTSC) == 1U);
	CHECK((proc.feature_bits & KF_CMPXCHG8B) &&
	      ksd_u8(ksd, KSD_OFF_PROC_FEATURES + PF_CMPXCHG8B) == 1U);
}

static void check_clocks_and_delay(const volatile uint8_t *ksd)
{
	struct sys_tod_info tod1, tod2;
	int64_t qst1 = 0, qst2 = 0;
	int64_t qpc1 = 0, qpc2 = 0, freq1 = 0, freq2 = 0;
	uint64_t sys1 = 0, sys2 = 0, intr1 = 0, intr2 = 0;
	uint64_t tick1 = 0, tick2 = 0;
	uint64_t tick_ms1, tick_ms2, k_qpc_freq;
	uint64_t uptime_tod1, qpc_dt, qst_dt, sys_dt, intr_dt, tick_dt;
	uint32_t mult = ksd_u32(ksd, KSD_OFF_TICK_MULT);
	uint32_t ret = 0;
	int64_t delay = DELAY_HNS;

	k_qpc_freq = ksd_u64(ksd, KSD_OFF_QPC_FREQUENCY);

	/* Sample 1 */
	zero_bytes(&tod1, sizeof(tod1));
	OK(NtQuerySystemTime(&qst1));
	OK(NtQuerySystemInformation(SYSINFO_TIMEOFDAY, &tod1, sizeof(tod1), &ret));
	CHECK(ret >= 16U && ret <= sizeof(tod1));
	OK(NtQueryPerformanceCounter(&qpc1, &freq1));
	CHECK(read_ksystem_time(ksd, KSD_OFF_SYSTEM_TIME, &sys1));
	CHECK(read_ksystem_time(ksd, KSD_OFF_INTERRUPT_TIME, &intr1));
	CHECK(read_ksystem_time(ksd, KSD_OFF_TICK_COUNT, &tick1));

	CHECK(freq1 > 0 && k_qpc_freq == (uint64_t)freq1);
	CHECK((uint64_t)qst1 > NT_MIN_VALID_FILETIME &&
	      sys1 > NT_MIN_VALID_FILETIME &&
	      (uint64_t)tod1.current_time > NT_MIN_VALID_FILETIME);
	CHECK(tod1.boot_time > 0 && tod1.boot_time <= tod1.current_time);

	CHECK(abs_diff_u64(sys1, (uint64_t)qst1) <= JITTER_500MS_HNS);
	CHECK(abs_diff_u64(sys1, (uint64_t)tod1.current_time) <= JITTER_500MS_HNS);

	uptime_tod1 = (uint64_t)(tod1.current_time - tod1.boot_time);
	CHECK(intr1 > 0ULL && abs_diff_u64(intr1, uptime_tod1) <= JITTER_2000MS_HNS);

	tick_ms1 = tick_to_ms(tick1, mult);
	CHECK(abs_diff_u64(tick_ms1, intr1 / HNS_PER_MS) <= 500ULL);

	/* Short bounded relative delay */
	OK(NtDelayExecution(0U, &delay));

	/* Sample 2 */
	zero_bytes(&tod2, sizeof(tod2));
	ret = 0;
	OK(NtQueryPerformanceCounter(&qpc2, &freq2));
	OK(NtQuerySystemTime(&qst2));
	OK(NtQuerySystemInformation(SYSINFO_TIMEOFDAY, &tod2, sizeof(tod2), &ret));
	CHECK(ret >= 16U && ret <= sizeof(tod2));
	CHECK(read_ksystem_time(ksd, KSD_OFF_SYSTEM_TIME, &sys2));
	CHECK(read_ksystem_time(ksd, KSD_OFF_INTERRUPT_TIME, &intr2));
	CHECK(read_ksystem_time(ksd, KSD_OFF_TICK_COUNT, &tick2));

	CHECK(freq2 == freq1);
	CHECK(qpc2 > qpc1);
	CHECK(qst2 > qst1);
	CHECK(tod2.current_time > tod1.current_time);
	CHECK(sys2 > sys1);
	CHECK(intr2 > intr1);
	CHECK(tick2 > tick1);

	tick_ms2 = tick_to_ms(tick2, mult);
	CHECK(tick_ms2 > tick_ms1);

	qpc_dt = qpc_delta_to_hns((uint64_t)(qpc2 - qpc1), (uint64_t)freq1);
	qst_dt = (uint64_t)(qst2 - qst1);
	sys_dt = sys2 - sys1;
	intr_dt = intr2 - intr1;
	tick_dt = (tick_ms2 - tick_ms1) * HNS_PER_MS;

	CHECK(qpc_dt >= MIN_DELAY_HNS && qpc_dt <= MAX_DELAY_HNS);
	CHECK(abs_diff_u64(intr_dt, qpc_dt) <= JITTER_500MS_HNS);
	CHECK(abs_diff_u64(sys_dt, qpc_dt) <= JITTER_1000MS_HNS);
	CHECK(abs_diff_u64(qst_dt, qpc_dt) <= JITTER_1000MS_HNS);
	CHECK(abs_diff_u64(tick_dt, qpc_dt) <= JITTER_500MS_HNS);
	CHECK(abs_diff_u64(sys2, (uint64_t)qst2) <= JITTER_500MS_HNS);
	CHECK(abs_diff_u64(sys2, (uint64_t)tod2.current_time) <= JITTER_500MS_HNS);
	CHECK(abs_diff_u64(tick_ms2, intr2 / HNS_PER_MS) <= 500ULL);
}

static void check_protect_rejections(const volatile uint8_t *ksd)
{
	static const uint32_t forbidden[] = {
		PAGE_READWRITE,
		PAGE_EXECUTE_READ,
		PAGE_EXECUTE_READWRITE,
	};
	uint32_t major_before = ksd_u32(ksd, KSD_OFF_NT_MAJOR_VER);

	for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
		uint64_t addr = KUSER_SHARED_ADDR;
		uint64_t size = KUSER_PAGE_SIZE;
		uint32_t old_prot = 0;
		status st = NtProtectVirtualMemory(SELF_PROCESS, &addr, &size,
						   forbidden[i], &old_prot);

		CHECK(NT_ERROR(st));
	}

	/* Unaligned sub-page write upgrade inside the shared page must also fail */
	{
		uint64_t addr = KUSER_SHARED_ADDR + KSD_OFF_NT_MAJOR_VER;
		uint64_t size = 4ULL;
		uint32_t old_prot = 0;
		status st = NtProtectVirtualMemory(SELF_PROCESS, &addr, &size,
						   PAGE_READWRITE, &old_prot);

		CHECK(NT_ERROR(st));
	}

	/* Page must remain readable and unchanged after rejected protect requests */
	CHECK(ksd_u32(ksd, KSD_OFF_NT_MAJOR_VER) == major_before);
}

void NtProcessStartup(struct peb *peb)
{
	static const char pass_msg[] =
		"native_shared_data PASS version cpu clocks delay protect\n";
	const volatile uint8_t *ksd =
		(const volatile uint8_t *)(uintptr_t)KUSER_SHARED_ADDR;

	check_identity(peb);
	check_version_and_static(ksd);
	check_system_and_cpu(ksd);
	check_clocks_and_delay(ksd);
	check_protect_rejections(ksd);

	report(pass_msg, (uint32_t)(sizeof(pass_msg) - 1U));
	finish(0U);
}
