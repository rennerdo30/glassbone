// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room NT 10.0/11 x64 system information snapshot and query service.
 *
 * Implements:
 *   - SystemBasicInformation (0)
 *   - SystemProcessorInformation (1)
 *   - SystemPerformanceInformation (2)
 *   - SystemProcessorPerformanceInformation (8)
 *
 * Backed solely by real exported Linux kernel capabilities and accounting
 * (boot_cpu_data, si_meminfo, si_mem_available, vm_memory_committed,
 * vm_node_stat, all_vm_events, kernel_cpustat, kstat, get_cpu_idle_time_us,
 * get_cpu_iowait_time_us, cpus_read_lock). Unimplemented classes return
 * STATUS_INVALID_INFO_CLASS and untracked counters remain zero.
 */
#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/limits.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tick.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/vmstat.h>

#ifdef CONFIG_X86
#include <asm/cpufeature.h>
#include <asm/processor.h>
#endif

#include "nt_system_info.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"

#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD ((NTSTATUS)0xC0000061L)
#endif

/* Compile-time ABI layout verification against x64 NT 10.0/11 public layouts */
static_assert(sizeof(struct gb_sysinfo_basic) == 0x40);
static_assert(offsetof(struct gb_sysinfo_basic, TimerResolution) == 0x04);
static_assert(offsetof(struct gb_sysinfo_basic, PageSize) == 0x08);
static_assert(offsetof(struct gb_sysinfo_basic, NumberOfPhysicalPages) == 0x0C);
static_assert(offsetof(struct gb_sysinfo_basic, AllocationGranularity) == 0x18);
static_assert(offsetof(struct gb_sysinfo_basic, MinimumUserModeAddress) == 0x20);
static_assert(offsetof(struct gb_sysinfo_basic, MaximumUserModeAddress) == 0x28);
static_assert(offsetof(struct gb_sysinfo_basic, ActiveProcessorsAffinityMask) == 0x30);
static_assert(offsetof(struct gb_sysinfo_basic, NumberOfProcessors) == 0x38);

static_assert(sizeof(struct gb_sysinfo_processor) == 0x0C);
static_assert(offsetof(struct gb_sysinfo_processor, ProcessorArchitecture) == 0x00);
static_assert(offsetof(struct gb_sysinfo_processor, ProcessorLevel) == 0x02);
static_assert(offsetof(struct gb_sysinfo_processor, ProcessorRevision) == 0x04);
static_assert(offsetof(struct gb_sysinfo_processor, MaximumProcessors) == 0x06);
static_assert(offsetof(struct gb_sysinfo_processor, ProcessorFeatureBits) == 0x08);

static_assert(sizeof(struct gb_sysinfo_performance) == GB_SYSINFO_PERF_SIZE_V3);
static_assert(offsetof(struct gb_sysinfo_performance, IdleProcessTime) == 0x000);
static_assert(offsetof(struct gb_sysinfo_performance, IoOtherOperationCount) == 0x028);
static_assert(offsetof(struct gb_sysinfo_performance, AvailablePages) == 0x02C);
static_assert(offsetof(struct gb_sysinfo_performance, CommittedPages) == 0x030);
static_assert(offsetof(struct gb_sysinfo_performance, CommitLimit) == 0x034);
static_assert(offsetof(struct gb_sysinfo_performance, PeakCommitment) == 0x038);
static_assert(offsetof(struct gb_sysinfo_performance, PageFaultCount) == 0x03C);
static_assert(offsetof(struct gb_sysinfo_performance, PageReadCount) == 0x050);
static_assert(offsetof(struct gb_sysinfo_performance, PagedPoolPages) == 0x070);
static_assert(offsetof(struct gb_sysinfo_performance, FreeSystemPtes) == 0x088);
static_assert(offsetof(struct gb_sysinfo_performance, ResidentSystemCachePage) == 0x0A4);
static_assert(offsetof(struct gb_sysinfo_performance, CcLazyWriteIos) == 0x118);
static_assert(offsetof(struct gb_sysinfo_performance, ContextSwitches) == 0x128);
static_assert(offsetof(struct gb_sysinfo_performance, SystemCalls) == 0x134);
static_assert(offsetof(struct gb_sysinfo_performance, CcTotalDirtyPages) == GB_SYSINFO_PERF_SIZE_V1);
static_assert(offsetof(struct gb_sysinfo_performance, ResidentAvailablePages) == GB_SYSINFO_PERF_SIZE_V2);
static_assert(offsetof(struct gb_sysinfo_performance, SharedCommittedPages) == 0x150);

static_assert(sizeof(struct gb_sysinfo_processor_performance) == 0x30);
static_assert(offsetof(struct gb_sysinfo_processor_performance, IdleTime) == 0x00);
static_assert(offsetof(struct gb_sysinfo_processor_performance, KernelTime) == 0x08);
static_assert(offsetof(struct gb_sysinfo_processor_performance, UserTime) == 0x10);
static_assert(offsetof(struct gb_sysinfo_processor_performance, DpcTime) == 0x18);
static_assert(offsetof(struct gb_sysinfo_processor_performance, InterruptTime) == 0x20);
static_assert(offsetof(struct gb_sysinfo_processor_performance, InterruptCount) == 0x28);

static_assert(sizeof(struct gb_sysinfo_cpu_set) == 0x20);
static_assert(offsetof(struct gb_sysinfo_cpu_set, Id) == 0x08);
static_assert(offsetof(struct gb_sysinfo_cpu_set, Group) == 0x0C);
static_assert(offsetof(struct gb_sysinfo_cpu_set, LogicalProcessorIndex) == 0x0E);
static_assert(offsetof(struct gb_sysinfo_cpu_set, CoreIndex) == 0x0F);
static_assert(offsetof(struct gb_sysinfo_cpu_set, AllFlags) == 0x13);
static_assert(offsetof(struct gb_sysinfo_cpu_set, SchedulingClass) == 0x14);
static_assert(offsetof(struct gb_sysinfo_cpu_set, AllocationTag) == 0x18);

/* NT x64 architectural user-mode virtual address limits and granularity */
#define GB_NT_ALLOC_GRANULARITY 65536U
#define GB_NT_MIN_USER_ADDR     0x0000000000010000ULL
#define GB_NT_MAX_USER_ADDR     0x00007FFFFFFEFFFFULL

/* Verified low-32-bit Windows NT KeFeatureBits (KF_*) positions on x86/x64 */
#define GB_KF_V86_VIS           BIT(0)
#define GB_KF_RDTSC             BIT(1)
#define GB_KF_CR4               BIT(2)
#define GB_KF_CMOV              BIT(3)
#define GB_KF_GLOBAL_PAGE       BIT(4)
#define GB_KF_LARGE_PAGE        BIT(5)
#define GB_KF_MTRR              BIT(6)
#define GB_KF_CMPXCHG8B         BIT(7)
#define GB_KF_MMX               BIT(8)
#define GB_KF_PAT               BIT(10)
#define GB_KF_FXSR              BIT(11)
#define GB_KF_FAST_SYSCALL      BIT(12)
#define GB_KF_XMMI              BIT(13)
#define GB_KF_3DNOW             BIT(14)
#define GB_KF_XMMI64            BIT(16)
#define GB_KF_SSE3              BIT(19)
#define GB_KF_CMPXCHG16B        BIT(20)
#define GB_KF_XSTATE            BIT(23)
#define GB_KF_NOEXECUTE         BIT(29)

/* Observed kernel-wide peak committed page watermark (real monotonic max). */
static atomic64_t gb_sysinfo_peak_commit = ATOMIC64_INIT(0);
/* System-wide CPU set masks configured via NtSetSystemInformation (0xA8 / 0xCC). */
static atomic64_t gb_sysinfo_allowed_cpu_sets = ATOMIC64_INIT(0);
static atomic64_t gb_sysinfo_workload_decay = ATOMIC64_INIT(0);
static atomic64_t gb_sysinfo_workload_cpu_sets = ATOMIC64_INIT(0);
static atomic_t gb_sysinfo_priority_separation = ATOMIC_INIT(2);

struct gb_sysinfo_dst {
	bool         is_user;
	void __user *user_buf;
	u32 __user  *user_ret;
	void        *kern_buf;
	ULONG       *kern_ret;
};

static u32 gb_clamp_u32(u64 val)
{
	return val > U32_MAX ? U32_MAX : (u32)val;
}

/*
 * Verify a kernel destination range is in kernel address space and backed by
 * mapped pages before writing. Never dereferences NULL, user, or unmapped
 * pointers.
 */
static bool gb_sysinfo_kptr_valid(const void *ptr, size_t len)
{
	uintptr_t addr = (uintptr_t)ptr;
	size_t off;
	u8 probe;

	if (!ptr || len == 0 || addr + len < addr)
		return false;
	if (access_ok((const void __user *)ptr, len))
		return false;
	for (off = 0; off < len; off += PAGE_SIZE) {
		if (copy_from_kernel_nofault(&probe, (const u8 *)ptr + off, 1) != 0)
			return false;
		if (off > SIZE_MAX - PAGE_SIZE)
			break;
	}
	if (len > 1 &&
	    copy_from_kernel_nofault(&probe, (const u8 *)ptr + len - 1, 1) != 0)
		return false;
	return true;
}

static NTSTATUS gb_sysinfo_write_ret(const struct gb_sysinfo_dst *dst, u32 val)
{
	if (dst->is_user) {
		if (!dst->user_ret)
			return STATUS_SUCCESS;
		return put_user(val, dst->user_ret) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (!dst->kern_ret)
		return STATUS_SUCCESS;
	if (!gb_sysinfo_kptr_valid(dst->kern_ret, sizeof(*dst->kern_ret)))
		return STATUS_ACCESS_VIOLATION;
	*dst->kern_ret = val;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sysinfo_copy_out(const struct gb_sysinfo_dst *dst,
				    const void *src, u32 bytes)
{
	if (bytes == 0)
		return STATUS_SUCCESS;
	if (dst->is_user) {
		if (!dst->user_buf)
			return STATUS_ACCESS_VIOLATION;
		return copy_to_user(dst->user_buf, src, bytes) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (!gb_sysinfo_kptr_valid(dst->kern_buf, bytes))
		return STATUS_ACCESS_VIOLATION;
	memcpy(dst->kern_buf, src, bytes);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sysinfo_complete_mismatch(const struct gb_sysinfo_dst *dst,
					     u32 required_bytes)
{
	NTSTATUS st = gb_sysinfo_write_ret(dst, required_bytes);

	return NT_SUCCESS(st) ? STATUS_INFO_LENGTH_MISMATCH : st;
}

static NTSTATUS gb_sysinfo_complete_copy(const struct gb_sysinfo_dst *dst,
					 const void *src, u32 bytes)
{
	NTSTATUS st;

	if (!dst->is_user && dst->kern_ret &&
	    !gb_sysinfo_kptr_valid(dst->kern_ret, sizeof(*dst->kern_ret)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_sysinfo_copy_out(dst, src, bytes);
	if (!NT_SUCCESS(st))
		return st;
	return gb_sysinfo_write_ret(dst, bytes);
}

static u64 gb_sysinfo_update_peak_commit(u64 committed_pages)
{
	s64 cur = atomic64_read(&gb_sysinfo_peak_commit);
	s64 target = (s64)min_t(u64, committed_pages, (u64)S64_MAX);

	while (target > cur) {
		if (atomic64_try_cmpxchg(&gb_sysinfo_peak_commit, &cur, target))
			return (u64)target;
	}
	return (u64)max_t(s64, cur, target);
}

/*
 * Caller must hold cpus_read_lock(). Returns real idle + iowait time in
 * nanoseconds for an online CPU, using NO_HZ idle-sleeptime accounting when
 * active and falling back to kernel_cpustat otherwise.
 */
static u64 gb_sysinfo_cpu_idle_ns(unsigned int cpu)
{
	struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);
	u64 idle_us, iowait_us, idle_ns, iowait_ns;

	idle_us = get_cpu_idle_time_us((int)cpu, NULL);
	if (idle_us != (u64)-1)
		idle_ns = idle_us * NSEC_PER_USEC;
	else
		idle_ns = READ_ONCE(kcs->cpustat[CPUTIME_IDLE]);

	iowait_us = get_cpu_iowait_time_us((int)cpu, NULL);
	if (iowait_us != (u64)-1)
		iowait_ns = iowait_us * NSEC_PER_USEC;
	else
		iowait_ns = READ_ONCE(kcs->cpustat[CPUTIME_IOWAIT]);

	return idle_ns + iowait_ns;
}

/* Caller must hold cpus_read_lock(). */
static void gb_sysinfo_read_cpu_perf_locked(
	unsigned int cpu,
	struct gb_sysinfo_processor_performance *out)
{
	struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);
	u64 idle_100, sys_100, irq_100, dpc_100, user_100, kern_100;
	u64 user_ns, sys_ns, irq_ns, softirq_ns, idle_ns;

	memset(out, 0, sizeof(*out));

	idle_ns = gb_sysinfo_cpu_idle_ns(cpu);
	user_ns = READ_ONCE(kcs->cpustat[CPUTIME_USER]) +
		  READ_ONCE(kcs->cpustat[CPUTIME_NICE]);
	sys_ns = READ_ONCE(kcs->cpustat[CPUTIME_SYSTEM]);
	irq_ns = READ_ONCE(kcs->cpustat[CPUTIME_IRQ]);
	softirq_ns = READ_ONCE(kcs->cpustat[CPUTIME_SOFTIRQ]);

	idle_100 = div_u64(idle_ns, 100U);
	user_100 = div_u64(user_ns, 100U);
	sys_100 = div_u64(sys_ns, 100U);
	irq_100 = div_u64(irq_ns, 100U);
	dpc_100 = div_u64(softirq_ns, 100U);

	/*
	 * Per Windows NT ABI, KernelTime includes IdleTime as well as active
	 * kernel, DPC (softirq), and hardware interrupt time. Summing the
	 * converted 100ns components guarantees:
	 *   KernelTime >= IdleTime + DpcTime + InterruptTime.
	 */
	kern_100 = idle_100 + sys_100 + irq_100 + dpc_100;

	out->IdleTime.QuadPart = (LONGLONG)min_t(u64, idle_100, (u64)S64_MAX);
	out->KernelTime.QuadPart = (LONGLONG)min_t(u64, kern_100, (u64)S64_MAX);
	out->UserTime.QuadPart = (LONGLONG)min_t(u64, user_100, (u64)S64_MAX);
	out->DpcTime.QuadPart = (LONGLONG)min_t(u64, dpc_100, (u64)S64_MAX);
	out->InterruptTime.QuadPart = (LONGLONG)min_t(u64, irq_100, (u64)S64_MAX);
	out->InterruptCount = (ULONG)READ_ONCE(kstat_cpu(cpu).irqs_sum);
}

static u64 gb_sysinfo_online_cpu_mask_locked(u32 *out_count)
{
	/* NT group-local processor numbers are dense. Use the same online
	 * order as the processor performance array even after Linux hotplug. */
	u32 count = min_t(u32, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS);

	if (out_count)
		*out_count = count;
	return count == 64 ? U64_MAX : BIT_ULL(count) - 1;
}

bool gb_sysinfo_handles_class(u32 info_class)
{
	switch (info_class) {
	case GB_SYSINFO_BASIC:
	case GB_SYSINFO_TIME_OF_DAY:
	case GB_SYSINFO_EMULATION_BASIC:
	case GB_SYSINFO_CODEINTEGRITY_POLICY:
	case GB_SYSINFO_CPU_SET:
	case GB_SYSINFO_MEMORY_USAGE:
	case GB_SYSINFO_PROCESSOR_FEATURES_BITMAP:
	case GB_SYSINFO_PROCESSOR:
	case GB_SYSINFO_PERFORMANCE:
	case GB_SYSINFO_PROCESSOR_PERFORMANCE:
		return true;
	default:
		return false;
	}
}

u64 gb_sysinfo_online_cpu_mask(u32 *out_count)
{
	u64 mask;

	cpus_read_lock();
	mask = gb_sysinfo_online_cpu_mask_locked(out_count);
	cpus_read_unlock();
	return mask;
}

void gb_sysinfo_snapshot_basic(struct gb_sysinfo_basic *out)
{
	struct sysinfo si;
	u64 total_pages, timer_100ns;
	u32 ncpus = 0;
	u64 mask;

	memset(out, 0, sizeof(*out));
	si_meminfo(&si);
	total_pages = si.totalram ? (u64)si.totalram : (u64)totalram_pages();
	timer_100ns = DIV_ROUND_CLOSEST_ULL((u64)NSEC_PER_SEC, (u32)HZ * 100U);
	if (timer_100ns == 0)
		timer_100ns = 1ULL;

	mask = gb_sysinfo_online_cpu_mask(&ncpus);

	out->Reserved = 0;
	out->TimerResolution = gb_clamp_u32(timer_100ns);
	out->PageSize = (ULONG)PAGE_SIZE;
	out->NumberOfPhysicalPages = gb_clamp_u32(total_pages);
	out->LowestPhysicalPageNumber = total_pages ? 1U : 0U;
	out->HighestPhysicalPageNumber = out->NumberOfPhysicalPages;
	out->AllocationGranularity = GB_NT_ALLOC_GRANULARITY;
	out->MinimumUserModeAddress = GB_NT_MIN_USER_ADDR;
	out->MaximumUserModeAddress = GB_NT_MAX_USER_ADDR;
	out->ActiveProcessorsAffinityMask = (KAFFINITY)mask;
	out->NumberOfProcessors = (CCHAR)ncpus;
}

#ifdef CONFIG_X86
static u32 gb_sysinfo_x86_feature_bits(void)
{
	u32 bits = 0;

	if (boot_cpu_has(X86_FEATURE_VME))
		bits |= GB_KF_V86_VIS;
	if (boot_cpu_has(X86_FEATURE_TSC))
		bits |= GB_KF_RDTSC;
	if (boot_cpu_has(X86_FEATURE_PAE) || boot_cpu_has(X86_FEATURE_DE))
		bits |= GB_KF_CR4;
	if (boot_cpu_has(X86_FEATURE_CMOV))
		bits |= GB_KF_CMOV;
	if (boot_cpu_has(X86_FEATURE_PGE))
		bits |= GB_KF_GLOBAL_PAGE;
	if (boot_cpu_has(X86_FEATURE_PSE))
		bits |= GB_KF_LARGE_PAGE;
	if (boot_cpu_has(X86_FEATURE_MTRR))
		bits |= GB_KF_MTRR;
	if (boot_cpu_has(X86_FEATURE_CX8))
		bits |= GB_KF_CMPXCHG8B;
	if (boot_cpu_has(X86_FEATURE_MMX))
		bits |= GB_KF_MMX;
	if (boot_cpu_has(X86_FEATURE_PAT))
		bits |= GB_KF_PAT;
	if (boot_cpu_has(X86_FEATURE_FXSR))
		bits |= GB_KF_FXSR;
	if (boot_cpu_has(X86_FEATURE_SYSCALL) || boot_cpu_has(X86_FEATURE_SEP))
		bits |= GB_KF_FAST_SYSCALL;
	if (boot_cpu_has(X86_FEATURE_XMM))
		bits |= GB_KF_XMMI;
	if (boot_cpu_has(X86_FEATURE_3DNOW))
		bits |= GB_KF_3DNOW;
	if (boot_cpu_has(X86_FEATURE_XMM2))
		bits |= GB_KF_XMMI64;
	if (boot_cpu_has(X86_FEATURE_XMM3))
		bits |= GB_KF_SSE3;
	if (boot_cpu_has(X86_FEATURE_CX16))
		bits |= GB_KF_CMPXCHG16B;
	if (boot_cpu_has(X86_FEATURE_OSXSAVE))
		bits |= GB_KF_XSTATE;
	if (boot_cpu_has(X86_FEATURE_NX))
		bits |= GB_KF_NOEXECUTE;

	return bits;
}
#endif

void gb_sysinfo_snapshot_processor(struct gb_sysinfo_processor *out)
{
	unsigned int max_cpus = min_t(unsigned int, num_possible_cpus(),
				      GB_SYSINFO_MAX_GROUP_CPUS);

	memset(out, 0, sizeof(*out));
	out->MaximumProcessors = (USHORT)max_cpus;

#if defined(CONFIG_X86_64)
	out->ProcessorArchitecture = GB_PROC_ARCH_AMD64;
#elif defined(CONFIG_X86_32)
	out->ProcessorArchitecture = GB_PROC_ARCH_INTEL;
#elif defined(CONFIG_ARM64)
	out->ProcessorArchitecture = GB_PROC_ARCH_ARM64;
#else
	out->ProcessorArchitecture = GB_PROC_ARCH_UNKNOWN;
#endif

#ifdef CONFIG_X86
	/* Real CPUID family, model, stepping, and intersected capabilities. */
	out->ProcessorLevel = (USHORT)boot_cpu_data.x86;
	out->ProcessorRevision =
		(USHORT)(((u16)(boot_cpu_data.x86_model & 0xFFU) << 8) |
			 (u16)(boot_cpu_data.x86_stepping & 0xFFU));
	out->ProcessorFeatureBits = gb_sysinfo_x86_feature_bits();
#endif
}

struct gb_sysinfo_memory {
	u64 total, available, resident_available, committed, shared, limit, peak;
};

/* Linux does not expose vm_commit_limit to modules on all supported
 * kernels. Use physical capacity or, under overcommit, the actual charge
 * as the floor. Report peak sampled charge since this module was loaded. */
static void gb_sysinfo_memory_snapshot(struct gb_sysinfo_memory *out)
{
	u64 pages = totalram_pages(), committed = vm_memory_committed();
	long available = si_mem_available();

	out->total = pages << PAGE_SHIFT;
	out->available = min_t(u64, max(available, 0L), pages) << PAGE_SHIFT;
	out->resident_available = out->available;
	out->committed = committed << PAGE_SHIFT;
	out->shared = (u64)global_node_page_state(NR_SHMEM) << PAGE_SHIFT;
	out->limit = max(out->total, out->committed);
	out->peak = gb_sysinfo_update_peak_commit(committed) << PAGE_SHIFT;
}

void gb_sysinfo_snapshot_performance(struct gb_sysinfo_performance *out)
{
	struct gb_sysinfo_memory mem;
	u64 idle_100_sum = 0;
	u64 paged_slab_pages, nonpaged_slab_pages, file_pages, dirty_pages, shmem_pages;
	unsigned int cpu;
	u32 seen = 0;

	memset(out, 0, sizeof(*out));

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		if (seen >= GB_SYSINFO_MAX_GROUP_CPUS)
			break;
		idle_100_sum += div_u64(gb_sysinfo_cpu_idle_ns(cpu), 100U);
		seen++;
	}
	cpus_read_unlock();

	gb_sysinfo_memory_snapshot(&mem);
	paged_slab_pages = global_node_page_state(NR_SLAB_RECLAIMABLE_B);
	nonpaged_slab_pages = global_node_page_state(NR_SLAB_UNRECLAIMABLE_B);
	file_pages = (u64)global_node_page_state(NR_FILE_PAGES);
	dirty_pages = (u64)global_node_page_state(NR_FILE_DIRTY);
	shmem_pages = mem.shared >> PAGE_SHIFT;

	out->IdleProcessTime.QuadPart = (LONGLONG)min_t(u64, idle_100_sum, (u64)S64_MAX);
	out->AvailablePages = gb_clamp_u32(mem.available >> PAGE_SHIFT);
	out->CommittedPages = gb_clamp_u32(mem.committed >> PAGE_SHIFT);
	out->CommitLimit = gb_clamp_u32(mem.limit >> PAGE_SHIFT);
	out->PeakCommitment = gb_clamp_u32(mem.peak >> PAGE_SHIFT);
	out->PagedPoolPages = gb_clamp_u32(paged_slab_pages);
	out->NonPagedPoolPages = gb_clamp_u32(nonpaged_slab_pages);
	out->ResidentSystemCachePage = gb_clamp_u32(file_pages);
	out->ResidentPagedPoolPage = gb_clamp_u32(paged_slab_pages);
	out->CcTotalDirtyPages = dirty_pages;
	out->ResidentAvailablePages = (LONGLONG)(mem.resident_available >> PAGE_SHIFT);
	out->SharedCommittedPages = shmem_pages;

#ifdef CONFIG_VM_EVENT_COUNTERS
	{
		unsigned long *events = kcalloc(NR_VM_EVENT_ITEMS,
						sizeof(*events), GFP_KERNEL);

		if (events) {
			all_vm_events(events);
			out->PageFaultCount = gb_clamp_u32(events[PGFAULT]);
			out->PageReadIoCount = gb_clamp_u32(events[PGMAJFAULT]);
			kfree(events);
		}
	}
#endif
}

u32 gb_sysinfo_snapshot_processor_performance(
	struct gb_sysinfo_processor_performance *out,
	u32 max_entries,
	u32 *total_cpus)
{
	unsigned int cpu;
	u32 total = 0, filled = 0;

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		if (total >= GB_SYSINFO_MAX_GROUP_CPUS)
			break;
		if (out && filled < max_entries) {
			gb_sysinfo_read_cpu_perf_locked(cpu, &out[filled]);
			filled++;
		}
		total++;
	}
	cpus_read_unlock();

	if (total_cpus)
		*total_cpus = total;
	return filled;
}

static NTSTATUS gb_sysinfo_query_common(u32 info_class,
					const struct gb_sysinfo_dst *dst,
					u32 len)
{
	switch (info_class) {
	case GB_SYSINFO_TIME_OF_DAY: {
		struct {
			u64 boot_time, current_time, time_zone_bias;
			u32 time_zone_id, reserved;
			u64 boot_time_bias, sleep_time_bias;
		} info = { };
		u64 now = ktime_get_real_ns(), uptime = ktime_get_boottime_ns();

		if (len > sizeof(info))
			return gb_sysinfo_complete_mismatch(dst, sizeof(info));
		info.current_time = 116444736000000000ULL + div_u64(now, 100);
		info.boot_time = info.current_time - div_u64(uptime, 100);
		return gb_sysinfo_complete_copy(dst, &info, len);
	}
	case GB_SYSINFO_CODEINTEGRITY_POLICY: {
		/*
		 * SYSTEM_CODEINTEGRITYPOLICY_INFORMATION (32 bytes):
		 *   ULONG Options; ULONG HVCIOptions; ULONGLONG Version; GUID PolicyGuid;
		 * Code integrity / HVCI policy is not enforced (consistent with class 0x67).
		 */
		static const u8 ci_policy[32];

		if (len != sizeof(ci_policy))
			return gb_sysinfo_complete_mismatch(dst, sizeof(ci_policy));
		return gb_sysinfo_complete_copy(dst, ci_policy, sizeof(ci_policy));
	}
	case GB_SYSINFO_CPU_SET:
		/* SystemCpuSetInformation requires NtQuerySystemInformationEx with a HANDLE input. */
		return STATUS_INVALID_PARAMETER;
	case GB_SYSINFO_MEMORY_USAGE: {
		struct gb_sysinfo_memory mem;

		if (len < sizeof(mem))
			return gb_sysinfo_complete_mismatch(dst, sizeof(mem));
		gb_sysinfo_memory_snapshot(&mem);
		return gb_sysinfo_complete_copy(dst, &mem, sizeof(mem));
	}
	case GB_SYSINFO_PROCESSOR_FEATURES_BITMAP: {
		/*
		 * SystemProcessorFeaturesBitMapInformation (0xFA / 250):
		 * 128-bit bitmap (ULONG64[2]) for extended PF_* indices >= 64
		 * (bits 0..63 live in KUSER_SHARED_DATA.ProcessorFeatures).
		 */
		u64 bitmap[2] = { 0ULL, 0ULL };

		if (len < sizeof(bitmap))
			return gb_sysinfo_complete_mismatch(dst, sizeof(bitmap));
		return gb_sysinfo_complete_copy(dst, bitmap, sizeof(bitmap));
	}
	case GB_SYSINFO_EMULATION_BASIC:
	case GB_SYSINFO_BASIC: {
		struct gb_sysinfo_basic info;

		if (len != sizeof(info))
			return gb_sysinfo_complete_mismatch(dst, sizeof(info));
		gb_sysinfo_snapshot_basic(&info);
		return gb_sysinfo_complete_copy(dst, &info, sizeof(info));
	}
	case GB_SYSINFO_PROCESSOR: {
		struct gb_sysinfo_processor info;

		if (len < sizeof(info))
			return gb_sysinfo_complete_mismatch(dst, sizeof(info));
		gb_sysinfo_snapshot_processor(&info);
		return gb_sysinfo_complete_copy(dst, &info, sizeof(info));
	}
	case GB_SYSINFO_PERFORMANCE: {
		struct gb_sysinfo_performance info;
		u32 copy_len;

		if (len < GB_SYSINFO_PERF_SIZE_V1)
			return gb_sysinfo_complete_mismatch(dst, sizeof(info));
		if (len >= GB_SYSINFO_PERF_SIZE_V3)
			copy_len = GB_SYSINFO_PERF_SIZE_V3;
		else if (len >= GB_SYSINFO_PERF_SIZE_V2)
			copy_len = GB_SYSINFO_PERF_SIZE_V2;
		else
			copy_len = GB_SYSINFO_PERF_SIZE_V1;
		gb_sysinfo_snapshot_performance(&info);
		return gb_sysinfo_complete_copy(dst, &info, copy_len);
	}
	case GB_SYSINFO_PROCESSOR_PERFORMANCE: {
		const u32 entry_sz = sizeof(struct gb_sysinfo_processor_performance);
		struct gb_sysinfo_processor_performance *entries;
		u32 max_req, total = 0, filled, copy_len;
		NTSTATUS st;

		if (len < entry_sz || (len % entry_sz) != 0) {
			gb_sysinfo_online_cpu_mask(&total);
			return gb_sysinfo_complete_mismatch(dst, total * entry_sz);
		}
		max_req = min_t(u32, len / entry_sz, GB_SYSINFO_MAX_GROUP_CPUS);
		entries = kcalloc(max_req, entry_sz, GFP_KERNEL);
		if (!entries)
			return STATUS_INSUFFICIENT_RESOURCES;
		filled = gb_sysinfo_snapshot_processor_performance(entries, max_req,
								   &total);
		copy_len = filled * entry_sz;
		st = gb_sysinfo_complete_copy(dst, entries, copy_len);
		kfree(entries);
		return st;
	}
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
}

NTSTATUS gb_sysinfo_query_user(const u64 *a)
{
	struct gb_sysinfo_dst dst = {
		.is_user = true,
		.user_buf = (void __user *)(uintptr_t)a[1],
		.user_ret = (u32 __user *)(uintptr_t)a[3],
	};

	return gb_sysinfo_query_common((u32)a[0], &dst, (u32)a[2]);
}

/*
 * NtQuerySystemInformationEx(SystemCpuSetInformation = 0xAF,
 *                            InputBuffer = PHANDLE ProcessHandle, InputBufferLength = 8,
 *                            SystemInformation, SystemInformationLength, ReturnLength)
 */
NTSTATUS gb_sysinfo_query_cpu_set_ex(const u64 *a)
{
	struct gb_sysinfo_dst dst = {
		.is_user = true,
		.user_buf = (void __user *)(uintptr_t)a[3],
		.user_ret = (u32 __user *)(uintptr_t)a[5],
	};
	u64 in_ptr = a[1];
	u32 in_len = (u32)a[2];
	u32 out_len = (u32)a[4];
	HANDLE proc_h = NULL;
	struct gb_sysinfo_cpu_set *entries;
	u32 ncpus = 0, needed, i;
	NTSTATUS st;

	if (!in_ptr || in_len != sizeof(proc_h))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&proc_h, (const void __user *)(uintptr_t)in_ptr, sizeof(proc_h)))
		return STATUS_ACCESS_VIOLATION;
	if (proc_h != NULL && proc_h != (HANDLE)(uintptr_t)-1LL) {
		PVOID proc_obj = NULL;

		if (gb_ob_is_kernel_handle(proc_h))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_granted(proc_h, gb_ps_process_type, 0x1000U, &proc_obj);
		if (!NT_SUCCESS(st))
			return st;
		gb_ob_dereference(proc_obj);
	}

	gb_sysinfo_online_cpu_mask(&ncpus);
	if (!ncpus)
		ncpus = 1U;
	needed = ncpus * (u32)sizeof(*entries);
	if (out_len < needed) {
		st = gb_sysinfo_write_ret(&dst, needed);
		return NT_SUCCESS(st) ? STATUS_BUFFER_TOO_SMALL : st;
	}

	entries = kcalloc(ncpus, sizeof(*entries), GFP_KERNEL);
	if (!entries)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < ncpus; i++) {
		entries[i].Size = (ULONG)sizeof(*entries);
		entries[i].Type = 0U; /* CpuSetInformation */
		entries[i].Id = 0x100U + i;
		entries[i].Group = 0U;
		entries[i].LogicalProcessorIndex = (UCHAR)i;
		entries[i].CoreIndex = (UCHAR)i;
		entries[i].LastLevelCacheIndex = 0U;
		entries[i].NumaNodeIndex = 0U;
		entries[i].EfficiencyClass = 0U;
		entries[i].AllFlags = 0U;
		entries[i].SchedulingClass = 0U;
		entries[i].AllocationTag = 0ULL;
	}
	st = gb_sysinfo_complete_copy(&dst, entries, needed);
	kfree(entries);
	return st;
}

bool gb_sysinfo_handles_set_class(u32 info_class)
{
	return info_class == GB_SYSINFO_PRIORITY_SEPARATION ||
	       info_class == GB_SYSINFO_ALLOWED_CPU_SETS ||
	       info_class == GB_SYSINFO_WORKLOAD_ALLOWED_CPU_SETS;
}

/*
 * NtSetSystemInformation(SystemInformationClass, SystemInformation, Length)
 *   - 0x27 SystemPrioritySeparation: 4-byte ULONG quantum/boost separation (SeTcbPrivilege)
 *   - 0xA8 SystemAllowedCpuSetsInformation: 0 (clear) or 8-byte group-0 mask
 *   - 0xCC SystemWorkloadAllowedCpuSetsInformation: 8-byte decay + optional 8-byte mask
 */
NTSTATUS gb_sysinfo_set_user(const u64 *a)
{
	u32 info_class = (u32)a[0];
	u64 buf_ptr = a[1];
	u32 len = (u32)a[2];

	switch (info_class) {
	case GB_SYSINFO_PRIORITY_SEPARATION: {
		u32 val = 0;

		if (len != sizeof(val))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_se_single_privilege_check(7 /* SeTcbPrivilege */, UserMode))
			return STATUS_PRIVILEGE_NOT_HELD;
		if (!buf_ptr ||
		    copy_from_user(&val, (const void __user *)(uintptr_t)buf_ptr,
				   sizeof(val)))
			return STATUS_ACCESS_VIOLATION;
		atomic_set(&gb_sysinfo_priority_separation, (int)val);
		return STATUS_SUCCESS;
	}
	case GB_SYSINFO_ALLOWED_CPU_SETS: {
		u64 mask = 0;

		if (len & 7U)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_se_single_privilege_check(14 /* SeIncreaseBasePriorityPrivilege */,
						  UserMode))
			return STATUS_ACCESS_DENIED;
		if (len > sizeof(mask))
			return (NTSTATUS)0xC00001AFL;
		if (len == sizeof(mask)) {
			if (!buf_ptr ||
			    copy_from_user(&mask, (const void __user *)(uintptr_t)buf_ptr,
					   sizeof(mask)))
				return STATUS_ACCESS_VIOLATION;
			if (mask & ~gb_sysinfo_online_cpu_mask(NULL))
				return (NTSTATUS)0xC00001AFL;
		}
		atomic64_set(&gb_sysinfo_allowed_cpu_sets, (s64)mask);
		return STATUS_SUCCESS;
	}
	case GB_SYSINFO_WORKLOAD_ALLOWED_CPU_SETS: {
		u64 req[2] = { 0ULL, 0ULL };

		if (len < sizeof(u64) || (len & 7U))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_se_single_privilege_check(14 /* SeIncreaseBasePriorityPrivilege */,
						  UserMode))
			return STATUS_ACCESS_DENIED;
		if (len > sizeof(req))
			return (NTSTATUS)0xC00001AFL;
		if (!buf_ptr)
			return STATUS_ACCESS_VIOLATION;
		if (len == sizeof(u64)) {
			if (copy_from_user(&req[0], (const void __user *)(uintptr_t)buf_ptr,
					   sizeof(req[0])))
				return STATUS_ACCESS_VIOLATION;
		} else {
			if (copy_from_user(req, (const void __user *)(uintptr_t)buf_ptr,
					   sizeof(req)))
				return STATUS_ACCESS_VIOLATION;
			if (req[1] & ~gb_sysinfo_online_cpu_mask(NULL))
				return (NTSTATUS)0xC00001AFL;
		}
		atomic64_set(&gb_sysinfo_workload_decay, (s64)req[0]);
		atomic64_set(&gb_sysinfo_workload_cpu_sets, (s64)req[1]);
		return STATUS_SUCCESS;
	}
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
}

NTSTATUS gb_sysinfo_query_kernel(ULONG info_class, PVOID buf, ULONG len,
				 PULONG ret_len)
{
	struct gb_sysinfo_dst dst = {
		.is_user = false,
		.kern_buf = buf,
		.kern_ret = ret_len,
	};

	return gb_sysinfo_query_common(info_class, &dst, len);
}

/* Return the NT group-local number in the same dense order as class 8.
 * Driver calls can originate at DISPATCH_LEVEL, so do not take a
 * sleepable hotplug lock. A concurrent migration can change the answer
 * immediately after the snapshot, as for KeGetCurrentProcessorNumber. */
u32 gb_nt_current_processor(void)
{
	unsigned int here = raw_smp_processor_id(), cpu;
	u32 index = 0;

	for_each_online_cpu(cpu) {
		if (cpu >= here)
			break;
		index++;
	}
	return index % GB_SYSINFO_MAX_GROUP_CPUS;
}

NTSTATUS gb_svc_NtGetCurrentProcessorNumber(const u64 *a)
{
	return gb_nt_current_processor();
}

NTSTATUS gb_svc_NtGetCurrentProcessorNumberEx(const u64 *a)
{
	u32 cpu = gb_nt_current_processor();
	PROCESSOR_NUMBER number = { .Group = 0, .Number = cpu, .Reserved = 0 };

	if (a[0] && copy_to_user((void __user *)(uintptr_t)a[0], &number, sizeof(number)))
		return STATUS_ACCESS_VIOLATION;
	return cpu;
}

NTSTATUS gb_svc_NtQuerySystemTime(const u64 *a)
{
	u64 now = 116444736000000000ULL + div_u64(ktime_get_real_ns(), 100U);

	return put_user(now, (u64 __user *)(uintptr_t)a[0]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}
