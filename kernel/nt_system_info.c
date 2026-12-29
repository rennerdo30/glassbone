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
#include <linux/efi.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/limits.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/string.h>
#include <linux/tick.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>
#include <linux/vmstat.h>

#ifdef CONFIG_X86
#include <asm/cpufeature.h>
#include <asm/processor.h>
#endif

#include "driver_host.h"
#include "nt_machine.h"
#include "nt_system_info.h"
#include "nt_info_classes.h"
#include "nt_time_zone.h"
#include "nt_cm.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_pagefile.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_etw.h"
#include "nt_feature.h"
#include "nt_topology.h"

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
static atomic_t gb_sysinfo_crash_dump_state = ATOMIC_INIT(0);
static atomic_t gb_sysinfo_console_state = ATOMIC_INIT(0);

#define GB_STATUS_SECUREBOOT_NOT_ENABLED ((NTSTATUS)0x80430006L)
#define GB_SECURE_BOOT_POLICY_SIZE       0x18U /* publisher, version, options */

/* Additional clean-room SYSTEM_INFORMATION_CLASS numbers (Windows 10/11) */
#define GB_SYSINFO_HANDLES               0x10U
#define GB_SYSINFO_CRASH_DUMP_STATE      0x22U
#define GB_SYSINFO_REGISTRY_QUOTA        0x25U
#define GB_SYSINFO_RANGE_START           0x32U
#define GB_SYSINFO_COMPLUS_PACKAGE       0x3AU
#define GB_SYSINFO_HANDLES_EX            0x40U
#define GB_SYSINFO_OBJECT_SECURITY_MODE  0x46U
#define GB_SYSINFO_FIRMWARE_TABLE        0x4CU
#define GB_SYSINFO_SUPERFETCH            0x4FU
#define GB_SYSINFO_SYSTEM_PARTITION      0x62U
#define GB_SYSINFO_CPU_QUOTA             0x71U
#define GB_SYSINFO_ERROR_PORT_TIMEOUTS   0x73U
#define GB_SYSINFO_CONSOLE               0x84U
#define GB_SYSINFO_PLATFORM_BINARY       0x85U
#define GB_SYSINFO_POLICY                0x86U
#define GB_SYSINFO_MEMORY_TOPOLOGY       0x8AU
#define GB_SYSINFO_SECURE_BOOT_POLICY    0x8FU
#define GB_SYSINFO_SECURE_BOOT           0x91U
#define GB_SYSINFO_ENERGY_ESTIMATION     0x9EU
#define GB_SYSINFO_ISOLATED_USER_MODE    0xA5U
#define GB_SYSINFO_VSM_PROTECTION        0xA9U
#define GB_SYSINFO_PHYSICAL_MEMORY       0xB8U
#define GB_SYSINFO_FLUSH                 0xC0U
#define GB_SYSINFO_KERNEL_VA_SHADOW      0xC4U
#define GB_SYSINFO_HYPERVISOR_SHARED_PG  0xC5U
#define GB_SYSINFO_FIRMWARE_PARTITION    0xC8U
#define GB_SYSINFO_SPECULATION_CONTROL   0xC9U
#define GB_SYSINFO_SHADOW_STACK          0xDDU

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

static NTSTATUS gb_sysinfo_copy_in(const struct gb_sysinfo_dst *dst,
				   void *out, u32 bytes)
{
	if (bytes == 0)
		return STATUS_SUCCESS;
	if (dst->is_user) {
		if (!dst->user_buf)
			return STATUS_ACCESS_VIOLATION;
		return copy_from_user(out, dst->user_buf, bytes) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (!gb_sysinfo_kptr_valid(dst->kern_buf, bytes))
		return STATUS_ACCESS_VIOLATION;
	memcpy(out, dst->kern_buf, bytes);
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

#define GB_TICK_100NS 156250U    /* as KeQueryTimeIncrement */
#define GB_CLOCK_HZ   10000000U  /* of the performance counter */

/*
 * What Windows 11 answers whatever the caller asks for: classes that never were or are no more, and those that only
 * NtQuerySystemInformationEx takes. Without such an answer the class is not known here.
 */
static NTSTATUS gb_sysinfo_refusal(u32 info_class)
{
	switch (info_class) {
	case 4: case 10: case 13: case 14: case 15: case 19: case 25: case 29: case 96:
		return STATUS_NOT_IMPLEMENTED;
	case 6: case 69: case 95: case 232: case 236: case 237:
		return STATUS_NOT_SUPPORTED;
	case 72: case 160: case 178: case 181: case 230:
		return STATUS_INVALID_PARAMETER;
	default:
		return STATUS_SUCCESS;
	}
}

bool gb_sysinfo_handles_class(u32 info_class)
{
	if (gb_sysinfo_refusal(info_class))
		return true;
	switch (info_class) {
	case GB_SYSINFO_BASIC:
	case GB_SYSINFO_TIME_OF_DAY:
	case GB_SYSINFO_DEVICES:
	case GB_SYSINFO_MODULES:
	case GB_SYSINFO_MODULES_EX:
	case GB_SYSINFO_HANDLES:
	case GB_SYSINFO_HANDLES_EX:
	case GB_SYSINFO_TIME_ADJUSTMENT:
	case GB_SYSINFO_REGISTRY_QUOTA:
	case GB_SYSINFO_RANGE_START:
	case GB_SYSINFO_COMPLUS_PACKAGE:
	case GB_SYSINFO_OBJECT_SECURITY_MODE:
	case GB_SYSINFO_FIRMWARE_TABLE:
	case GB_SYSINFO_SUPERFETCH:
	case GB_SYSINFO_SYSTEM_PARTITION:
	case GB_SYSINFO_CPU_QUOTA:
	case GB_SYSINFO_ERROR_PORT_TIMEOUTS:
	case GB_SYSINFO_CONSOLE:
	case GB_SYSINFO_PLATFORM_BINARY:
	case GB_SYSINFO_POLICY:
	case GB_SYSINFO_MEMORY_TOPOLOGY:
	case GB_SYSINFO_SECURE_BOOT_POLICY:
	case GB_SYSINFO_SECURE_BOOT:
	case GB_SYSINFO_ENERGY_ESTIMATION:
	case GB_SYSINFO_ISOLATED_USER_MODE:
	case GB_SYSINFO_VSM_PROTECTION:
	case GB_SYSINFO_PHYSICAL_MEMORY:
	case GB_SYSINFO_TIME_ZONE:
	case GB_SYSINFO_DYNAMIC_TIME_ZONE:
	case GB_SYSINFO_EMULATION_BASIC:
	case GB_SYSINFO_EMULATION_PROCESSOR:
	case GB_SYSINFO_CODEINTEGRITY_POLICY:
	case GB_SYSINFO_CPU_SET:
	case GB_SYSINFO_FLUSH:
	case GB_SYSINFO_KERNEL_VA_SHADOW:
	case GB_SYSINFO_HYPERVISOR_SHARED_PG:
	case GB_SYSINFO_FIRMWARE_PARTITION:
	case GB_SYSINFO_SPECULATION_CONTROL:
	case GB_SYSINFO_SHADOW_STACK:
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

/*
 * Explorer has a thread that asks for a policy, ends when there is none, and is started again at
 * once: 1500 times a second, more than one processor's work. Such a thread waits before it gets the
 * answer, which stays the same. Every thread start with one start address costs a second, 64 are
 * free. Threads that start elsewhere never wait: they count against that address, so that it is the
 * one most threads start at.
 */
#define GB_POLICY_FREE_STARTS 64LL
#define GB_POLICY_PRICE_NS    ((s64)NSEC_PER_SEC)
#define GB_POLICY_LONGEST_NS  (5LL * NSEC_PER_SEC)

static void gb_sysinfo_refuse_policy(void)
{
	static DEFINE_SPINLOCK(lock);
	struct gb_ps_proc_attrs *process = gb_ps_process_attrs(gb_ps_current_process());
	struct gb_ps_thread_attrs *thread = gb_ps_thread_attrs(gb_ps_current_thread());
	const s64 now = ktime_get_ns(), free = now - GB_POLICY_FREE_STARTS * GB_POLICY_PRICE_NS;
	s64 wait = 0;
	u64 start;

	if (!process || !thread || thread->asked_policy)
		return;
	thread->asked_policy = true;
	start = READ_ONCE(*(u64 *)gb_ps_field(gb_ps_current_thread(), gb_ps_layout.ethread_win32_start_address));
	spin_lock(&lock);
	if (!process->policy_paid_until || process->policy_paid_until <= free) {
		process->policy_start = start;
		process->policy_paid_until = free;
	}
	if (process->policy_start == start) {
		wait = min(process->policy_paid_until + GB_POLICY_PRICE_NS - now, GB_POLICY_LONGEST_NS);
		process->policy_paid_until = now + wait;
	} else {
		process->policy_paid_until -= GB_POLICY_PRICE_NS;
	}
	spin_unlock(&lock);
	if (wait > 0)
		gb_ke_delay(UserMode, false, -(wait / GB_NS_PER_100NS));
}

u64 gb_sysinfo_online_cpu_mask(u32 *out_count)
{
	u64 mask;

	cpus_read_lock();
	mask = gb_sysinfo_online_cpu_mask_locked(out_count);
	cpus_read_unlock();
	return mask;
}

u32 gb_sysinfo_idle_times(u64 *out, u32 room)
{
	unsigned int cpu;
	u32 count = 0;

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		if (count == room)
			break;
		out[count++] = div_u64(gb_sysinfo_cpu_idle_ns(cpu), 100U);
	}
	cpus_read_unlock();
	return count;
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

/*
 * Windows lets programs commit what memory and page file hold, and makes the page file larger when that
 * runs out. Linux lets them have more than that and counts more: reservations of its own programs that
 * nobody will ever use. So the limit is what is committed now and what there is to back more, or memory and
 * free swap, whichever is larger. Programs warn of little memory when they come near the limit; that is then so.
 * The peak is that of the samples since the module was loaded.
 */
void gb_sysinfo_memory_snapshot(struct gb_sysinfo_memory *out)
{
	u64 pages = totalram_pages(), committed = vm_memory_committed();
	long available = si_mem_available();
	u64 swap = (u64)max(get_nr_swap_pages(), 0L) << PAGE_SHIFT;


	out->total = pages << PAGE_SHIFT;
	out->available = min_t(u64, max(available, 0L), pages) << PAGE_SHIFT;
	out->resident_available = out->available;
	out->committed = committed << PAGE_SHIFT;
	out->shared = (u64)global_node_page_state(NR_SHMEM) << PAGE_SHIFT;
	out->limit = max(out->total, out->committed + out->available) + swap;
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

/* The modules of the kernel. Where they are is only for those who may debug others. */
static NTSTATUS gb_sysinfo_modules(bool extended, const struct gb_sysinfo_dst *dst, u32 len)
{
	const bool show = !dst->is_user || gb_se_single_privilege_check(GB_SE_DEBUG_PRIVILEGE, gb_caller_mode());
	ULONG bytes = 0;
	void *list = NULL;
	NTSTATUS st;

	/* Others may load a driver meanwhile. */
	while ((st = extended ? gb_host_query_modules_ex(list, bytes, &bytes) : gb_host_query_modules(list, bytes, &bytes)) ==
	       STATUS_INFO_LENGTH_MISMATCH) {
		kvfree(list);
		list = len < bytes ? NULL : kvmalloc(bytes, GFP_KERNEL);
		if (!list)
			return len < bytes ? gb_sysinfo_complete_mismatch(dst, bytes) : STATUS_INSUFFICIENT_RESOURCES;
	}
	if (!st && !show)
		gb_host_hide_modules(list, extended);
	if (!st)
		st = gb_sysinfo_complete_copy(dst, list, bytes);
	kvfree(list);
	return st;
}

struct gb_short_handle_item { /* SYSTEM_HANDLE_TABLE_ENTRY_INFO: numbers above 65535 are cut */
	u16 process, trace;
	u8 type_index, attributes;
	u16 handle;
	u64 object;
	u32 access, pad;
};
static_assert(sizeof(struct gb_short_handle_item) == 24);
static_assert(sizeof(struct gb_handle_item) == 40);

/* The handles of all programs, then those of the kernel. Returns how many there are. */
static u32 gb_sysinfo_all_handles(struct gb_handle_item *items, u32 room)
{
	PEPROCESS process, next;
	u32 count = 0;

	for (process = gb_ps_next_process(NULL); process; process = next) {
		count += gb_ob_handle_items(process, items ? items + min(count, room) : NULL, room - min(count, room));
		next = gb_ps_next_process(process);
		gb_ps_dereference(process);
	}
	return count + gb_ob_handle_items(NULL, items ? items + min(count, room) : NULL, room - min(count, room));
}

/* Only a debugger sees addresses of the kernel. */
static NTSTATUS gb_sysinfo_handles(bool extended, const struct gb_sysinfo_dst *dst, u32 len)
{
	const u32 head = extended ? 2 * sizeof(u64) : sizeof(u64);
	const u32 each = extended ? sizeof(struct gb_handle_item) : sizeof(struct gb_short_handle_item);
	const bool show = !dst->is_user || gb_se_single_privilege_check(GB_SE_DEBUG_PRIVILEGE, gb_caller_mode());
	const u32 room = gb_sysinfo_all_handles(NULL, 0);
	struct gb_short_handle_item *shorts;
	struct gb_handle_item *items;
	u32 count, i;
	NTSTATUS st;
	u64 *all;

	if (len < head || (len - head) / each < room)
		return gb_sysinfo_complete_mismatch(dst, head + room * each);
	all = kvzalloc(2 * sizeof(u64) + (size_t)room * sizeof(*items), GFP_KERNEL);
	if (!all)
		return STATUS_INSUFFICIENT_RESOURCES;
	items = (struct gb_handle_item *)(all + 2);
	shorts = (struct gb_short_handle_item *)(all + 1);
	count = min(gb_sysinfo_all_handles(items, room), room);
	for (i = 0; i < count; i++) {
		const struct gb_handle_item h = items[i];

		if (!show)
			items[i].object = 0;
		if (!extended) /* never behind the one that it is made of */
			shorts[i] = (struct gb_short_handle_item){
				.process = (u16)h.process, .type_index = (u8)h.type_index, .attributes = (u8)h.attributes,
				.handle = (u16)h.handle, .object = show ? h.object : 0, .access = h.access,
			};
	}
	all[0] = count;
	st = gb_sysinfo_complete_copy(dst, all, head + count * each);
	kvfree(all);
	return st;
}

/* The question is at the start of the caller's memory, the answer behind it: a list of tables, or one of them. */
static NTSTATUS gb_sysinfo_firmware_table(const struct gb_sysinfo_dst *dst, ULONG len)
{
	struct gb_firmware_question q;
	const void *data;
	struct gb_sysinfo_dst behind = *dst;
	u32 bytes;
	NTSTATUS st, written;

	if (len < sizeof(q))
		return gb_sysinfo_complete_mismatch(dst, sizeof(q));
	st = gb_sysinfo_copy_in(dst, &q, sizeof(q));
	if (!NT_SUCCESS(st))
		return st;
	st = gb_machine_table(&q, &data, &bytes);
	if (!NT_SUCCESS(st)) {
		const bool nobody = !gb_machine_has_provider(q.provider);

		written = gb_sysinfo_write_ret(dst, nobody ? 0U : (u32)sizeof(q) + q.bytes);
		return NT_SUCCESS(written) ? st : written;
	}
	q.bytes = bytes;
	if (len - sizeof(q) >= bytes) {
		behind.user_buf += sizeof(q);
		behind.kern_buf += sizeof(q);
		st = gb_sysinfo_copy_out(&behind, data, bytes);
	} else {
		st = STATUS_BUFFER_TOO_SMALL;
	}
	written = gb_sysinfo_copy_out(dst, &q, sizeof(q));
	if (NT_SUCCESS(written))
		written = gb_sysinfo_write_ret(dst, (u32)sizeof(q) + bytes);
	return NT_SUCCESS(written) ? st : written;
}

static NTSTATUS gb_sysinfo_query_common(u32 info_class,
					const struct gb_sysinfo_dst *dst,
					u32 len)
{
	const NTSTATUS refusal = gb_sysinfo_refusal(info_class);

	if (refusal)
		return refusal;
	switch (info_class) {
	case GB_SYSINFO_MODULES:
	case GB_SYSINFO_MODULES_EX:
		return gb_sysinfo_modules(info_class == GB_SYSINFO_MODULES_EX, dst, len);
	case GB_SYSINFO_HANDLES:
	case GB_SYSINFO_HANDLES_EX:
		return gb_sysinfo_handles(info_class == GB_SYSINFO_HANDLES_EX, dst, len);
	case GB_SYSINFO_DEVICES: {
		const struct { u32 disks, floppies, cdroms, tapes, serial_ports, parallel_ports; } devices = { .disks = 1 };

		if (len != sizeof(devices))
			return gb_sysinfo_complete_mismatch(dst, sizeof(devices));
		return gb_sysinfo_complete_copy(dst, &devices, sizeof(devices));
	}
	case GB_SYSINFO_TIME_ADJUSTMENT: {
		/* Linux keeps the clock right, so it goes on by a whole tick with every tick. */
		const struct { u32 adjustment, increment, disabled; } ticks = { GB_TICK_100NS, GB_TICK_100NS, 1 };
		const struct { u64 adjustment, increment; u32 disabled, pad; } exact = { GB_CLOCK_HZ, GB_CLOCK_HZ, 1, 0 };

		if (len == sizeof(exact))
			return gb_sysinfo_complete_copy(dst, &exact, sizeof(exact));
		if (len != sizeof(ticks))
			return gb_sysinfo_complete_mismatch(dst, sizeof(ticks));
		return gb_sysinfo_complete_copy(dst, &ticks, sizeof(ticks));
	}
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
		info.time_zone_bias = (u64)gb_time_zone_now(&info.time_zone_id);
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
	case GB_SYSINFO_REGISTRY_QUOTA: {
		/*
		 * SystemRegistryQuotaInformation (0x25 / 37):
		 * SYSTEM_REGISTRY_QUOTA_INFORMATION (16B on x64):
		 *   ULONG RegistryQuotaAllowed; ULONG RegistryQuotaUsed; SIZE_T PagedPoolSize;
		 */
		struct {
			u32 quota_allowed;
			u32 quota_used;
			u64 paged_pool_size;
		} rq = { 0xFFFFFFFFU, 0x01000000U, 0x00100000ULL };

		if (len < sizeof(rq))
			return gb_sysinfo_complete_mismatch(dst, sizeof(rq));
		return gb_sysinfo_complete_copy(dst, &rq, sizeof(rq));
	}
	case GB_SYSINFO_RANGE_START: {
		/* SystemRangeStartInformation (0x32 / 50): x64 kernel-space start address. */
		const u64 range_start = 0xFFFF800000000000ULL;

		if (len != sizeof(range_start))
			return gb_sysinfo_complete_mismatch(dst, sizeof(range_start));
		return gb_sysinfo_complete_copy(dst, &range_start, sizeof(range_start));
	}
	case GB_SYSINFO_COMPLUS_PACKAGE: {
		/*
		 * SystemComPlusPackage (0x3A / 58):
		 * 4-byte ULONG flags (0x40 = COMPLUS_ENABLE_64BIT on x64 Windows 11).
		 */
		const u32 pkg = 0x40U;

		if (len < sizeof(pkg))
			return gb_sysinfo_complete_mismatch(dst, sizeof(pkg));
		return gb_sysinfo_complete_copy(dst, &pkg, sizeof(pkg));
	}
	case GB_SYSINFO_SYSTEM_PARTITION:
	case GB_SYSINFO_FIRMWARE_PARTITION: {
		/*
		 * SystemSystemPartitionInformation (0x62 / 98) and
		 * SystemFirmwarePartitionInformation (0xC8 / 200):
		 * UNICODE_STRING header (16B) followed by inline UTF-16LE
		 * "\Device\HarddiskVolume1" (46B + 2B NUL = 48B; total 64B).
		 */
		static const char part_path[] = "\\Device\\HarddiskVolume1";
		const u32 str_chars = sizeof(part_path) - 1;
		const u32 str_bytes = str_chars * sizeof(WCHAR);
		const u32 str_max = (str_chars + 1U) * sizeof(WCHAR);
		const u32 total = 16U + str_max;
		u8 buf[16U + sizeof(part_path) * sizeof(WCHAR)];
		u64 base_addr;
		u32 i;

		if (len < total) {
			NTSTATUS st = gb_sysinfo_write_ret(dst, total);

			return NT_SUCCESS(st) ? STATUS_BUFFER_TOO_SMALL : st;
		}
		memset(buf, 0, sizeof(buf));
		base_addr = dst->is_user ? (u64)(uintptr_t)dst->user_buf :
					   (u64)(uintptr_t)dst->kern_buf;
		*(u16 *)(buf + 0) = (u16)str_bytes;
		*(u16 *)(buf + 2) = (u16)str_max;
		*(u64 *)(buf + 8) = base_addr + 16U;
		for (i = 0; i < str_chars; i++)
			*(u16 *)(buf + 16U + i * 2U) = (u16)(unsigned char)part_path[i];
		return gb_sysinfo_complete_copy(dst, buf, total);
	}
	case GB_SYSINFO_ERROR_PORT_TIMEOUTS: {
		/* SystemErrorPortTimeouts (0x73 / 115): { StartTimeout, CommTimeout } ms. */
		const u32 timeouts[2] = { 15000U, 10000U };

		if (len < sizeof(timeouts))
			return gb_sysinfo_complete_mismatch(dst, sizeof(timeouts));
		return gb_sysinfo_complete_copy(dst, timeouts, sizeof(timeouts));
	}
	case GB_SYSINFO_SECURE_BOOT_POLICY: {
		/* A machine without Secure Boot has no policy. */
		NTSTATUS st;

		if (len < GB_SECURE_BOOT_POLICY_SIZE)
			return gb_sysinfo_complete_mismatch(dst, GB_SECURE_BOOT_POLICY_SIZE);
		st = gb_sysinfo_write_ret(dst, GB_SECURE_BOOT_POLICY_SIZE);
		return NT_SUCCESS(st) ? GB_STATUS_SECUREBOOT_NOT_ENABLED : st;
	}
	case GB_SYSINFO_SECURE_BOOT: {
		/* SystemSecureBootInformation (0x91 / 145): { Enabled, Capable }. */
		const u8 sb[2] = { 0, 0 };

		if (len < sizeof(sb))
			return gb_sysinfo_complete_mismatch(dst, sizeof(sb));
		return gb_sysinfo_complete_copy(dst, sb, sizeof(sb));
	}
	case GB_SYSINFO_ISOLATED_USER_MODE: {
		/* SystemIsolatedUserModeInformation (0xA5 / 165): 16B (VBS/IUM disabled). */
		static const u8 ium[16];

		if (len != sizeof(ium))
			return gb_sysinfo_complete_mismatch(dst, sizeof(ium));
		return gb_sysinfo_complete_copy(dst, ium, sizeof(ium));
	}
	case GB_SYSINFO_FLUSH: {
		/*
		 * SystemFlushInformation (0xC0 / 192): 32B SYSTEM_FLUSH_INFORMATION
		 * backed by real CPU cache flush capabilities from boot_cpu_data.
		 */
		struct {
			u32 supported_methods;
			u32 cache_flush_size;
			u64 capabilities;
			u64 reserved[2];
		} flush_info = { };

		if (len < sizeof(flush_info))
			return gb_sysinfo_complete_mismatch(dst, sizeof(flush_info));
		flush_info.supported_methods = 1U; /* MethodAlwaysPresent */
#ifdef CONFIG_X86
#ifdef X86_FEATURE_CLFLUSHOPT
		if (boot_cpu_has(X86_FEATURE_CLFLUSHOPT))
			flush_info.supported_methods |= 2U;
#endif
#ifdef X86_FEATURE_CLWB
		if (boot_cpu_has(X86_FEATURE_CLWB))
			flush_info.supported_methods |= 4U;
#endif
		flush_info.cache_flush_size = boot_cpu_data.x86_clflush_size ?
					      (u32)boot_cpu_data.x86_clflush_size : 64U;
#else
		flush_info.cache_flush_size = 64U;
#endif
		return gb_sysinfo_complete_copy(dst, &flush_info, sizeof(flush_info));
	}
	case GB_SYSINFO_HYPERVISOR_SHARED_PG: {
		/* SystemHypervisorSharedPageInformation (0xC5 / 197): NULL when no Hyper-V page. */
		const u64 shared_va = 0ULL;

		if (len < sizeof(shared_va))
			return gb_sysinfo_complete_mismatch(dst, sizeof(shared_va));
		return gb_sysinfo_complete_copy(dst, &shared_va, sizeof(shared_va));
	}
	case GB_SYSINFO_OBJECT_SECURITY_MODE: {
		/* SystemObjectSecurityMode (0x46 / 70): exact 4-byte ULONG (1 = standard). */
		const u32 mode = 1U;

		if (len != sizeof(mode))
			return gb_sysinfo_complete_mismatch(dst, sizeof(mode));
		return gb_sysinfo_complete_copy(dst, &mode, sizeof(mode));
	}
	case GB_SYSINFO_FIRMWARE_TABLE:
		return gb_sysinfo_firmware_table(dst, len);
	case GB_SYSINFO_SUPERFETCH: {
		/*
		 * SystemSuperfetchInformation (0x4F / 79):
		 * x64 SUPERFETCH_INFORMATION is 32 bytes and requires SeProfileSingleProcessPrivilege.
		 */
		struct {
			u32 version;
			u32 magic;
			u32 info_class;
			u32 pad0;
			u64 data;
			u32 length;
			u32 pad1;
		} sf = { };
		NTSTATUS st;

		if (len != sizeof(sf)) {
			st = gb_sysinfo_write_ret(dst, 0U);
			return NT_SUCCESS(st) ? STATUS_INFO_LENGTH_MISMATCH : st;
		}
		if (dst->is_user &&
		    !gb_se_single_privilege_check(13 /* SeProfileSingleProcessPrivilege */,
						  UserMode)) {
			st = gb_sysinfo_write_ret(dst, 0U);
			return NT_SUCCESS(st) ? STATUS_ACCESS_DENIED : st;
		}
		st = gb_sysinfo_copy_in(dst, &sf, sizeof(sf));
		if (!NT_SUCCESS(st))
			return st;
		if (sf.magic != 0x6B756843U) /* 'kuhC' */
			return STATUS_INVALID_PARAMETER;
		return (NTSTATUS)0xC00000BBL; /* STATUS_NOT_SUPPORTED */
	}
	case GB_SYSINFO_CPU_QUOTA: {
		/* SystemCpuQuotaInformation (0x71 / 113): STATUS_QUOTA_NOT_ENABLED when DFSS off. */
		NTSTATUS st = gb_sysinfo_write_ret(dst, 0U);

		return NT_SUCCESS(st) ? (NTSTATUS)0xC00001A9L : st;
	}
	case GB_SYSINFO_CONSOLE: {
		/* SystemConsoleInformation (0x84 / 132): 4-byte ULONG console host state. */
		const u32 val = (u32)atomic_read(&gb_sysinfo_console_state);

		if (len != sizeof(val))
			return gb_sysinfo_complete_mismatch(dst, sizeof(val));
		return gb_sysinfo_complete_copy(dst, &val, sizeof(val));
	}
	case GB_SYSINFO_PLATFORM_BINARY: {
		/*
		 * SystemPlatformBinaryInformation (0x85 / 133): WPBT ACPI table query.
		 * Requires SeTcbPrivilege; returns STATUS_NOT_FOUND when no WPBT table exists.
		 */
		if (dst->is_user &&
		    !gb_se_single_privilege_check(7 /* SeTcbPrivilege */, gb_caller_mode())) {
			NTSTATUS st = gb_sysinfo_write_ret(dst, 0U);

			return NT_SUCCESS(st) ? STATUS_PRIVILEGE_NOT_HELD : st;
		}
		if (len != 32U)
			return gb_sysinfo_complete_mismatch(dst, 32U);
		return (NTSTATUS)0xC0000225L; /* STATUS_NOT_FOUND */
	}
	case GB_SYSINFO_POLICY: {
		/*
		 * SystemPolicyInformation (0x86 / 134): 32-byte SYSTEM_POLICY_INFORMATION.
		 * Empty input returns STATUS_BUFFER_TOO_SMALL (ret=32). The request is an opaque
		 * message to the policy store of clipsp.sys, which does not run here: the store
		 * is empty, so no policy is found. Callers that got the same answer from
		 * NtQueryLicenseValue then use their default (LSM refuses every session on any
		 * other error).
		 */
		struct {
			u64 input_data;
			u64 output_data;
			u32 input_size;
			u32 output_size;
			u32 version;
			u32 result;
		} pol = { };
		NTSTATUS st;

		if (len != sizeof(pol))
			return gb_sysinfo_complete_mismatch(dst, sizeof(pol));
		st = gb_sysinfo_copy_in(dst, &pol, sizeof(pol));
		if (!NT_SUCCESS(st))
			return st;
		st = gb_sysinfo_write_ret(dst, sizeof(pol));
		if (!NT_SUCCESS(st))
			return st;
		if (!pol.input_data || !pol.input_size)
			return STATUS_BUFFER_TOO_SMALL;
		if (dst->is_user)
			gb_sysinfo_refuse_policy();
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	case GB_SYSINFO_MEMORY_TOPOLOGY: {
		/*
		 * SystemMemoryTopologyInformation (0x8A / 138):
		 * 16B header + 1 x 32B PHYSICAL_CHANNEL_RUN = 48 bytes.
		 */
		struct {
			u64 number_of_runs;
			u32 number_of_nodes;
			u32 number_of_channels;
			u32 node_number;
			u32 channel_number;
			u64 base_page;
			u64 page_count;
			u32 flags;
			u32 pad;
		} topo = { };
		struct sysinfo si;
		u64 total_pages;

		if (len < sizeof(topo)) {
			NTSTATUS st = gb_sysinfo_write_ret(dst, sizeof(topo));

			return NT_SUCCESS(st) ? STATUS_BUFFER_TOO_SMALL : st;
		}
		si_meminfo(&si);
		total_pages = si.totalram ? (u64)si.totalram : (u64)totalram_pages();
		topo.number_of_runs = 1ULL;
		topo.number_of_nodes = 1U;
		topo.number_of_channels = 1U;
		topo.node_number = 0U;
		topo.channel_number = 0U;
		topo.base_page = 1ULL;
		topo.page_count = total_pages;
		topo.flags = 0U;
		return gb_sysinfo_complete_copy(dst, &topo, sizeof(topo));
	}
	case GB_SYSINFO_ENERGY_ESTIMATION: {
		/* SystemEnergyEstimationConfigInformation (0x9E / 158): 1-byte BOOLEAN Enabled. */
		const u8 enabled = 0U;

		if (len < sizeof(enabled))
			return gb_sysinfo_complete_mismatch(dst, sizeof(enabled));
		return gb_sysinfo_complete_copy(dst, &enabled, sizeof(enabled));
	}
	case GB_SYSINFO_VSM_PROTECTION: {
		/*
		 * SystemVsmProtectionInformation (0xA9 / 169):
		 * 3-byte (pre-20H1) or 4-byte (20H1+) BOOLEAN tuple; len < 3 returns
		 * STATUS_INVALID_PARAMETER_2 without updating ReturnLength (exact Win11 ABI).
		 */
		static const u8 vsm[4];
		u32 copy_len;

		if (len < 3U)
			return (NTSTATUS)0xC00000F0L; /* STATUS_INVALID_PARAMETER_2 */
		copy_len = len >= sizeof(vsm) ? sizeof(vsm) : 3U;
		return gb_sysinfo_complete_copy(dst, vsm, copy_len);
	}
	case GB_SYSINFO_PHYSICAL_MEMORY: {
		/*
		 * SystemPhysicalMemoryInformation (0xB8 / 184):
		 * Exact 24-byte { TotalPhysicalBytes, LowestPhysicalAddress, HighestPhysicalAddress }.
		 */
		struct {
			u64 total_bytes;
			u64 lowest_addr;
			u64 highest_addr;
		} pm = { };
		struct sysinfo si;
		u64 total_pages, total_bytes;

		if (len != sizeof(pm))
			return gb_sysinfo_complete_mismatch(dst, sizeof(pm));
		si_meminfo(&si);
		total_pages = si.totalram ? (u64)si.totalram : (u64)totalram_pages();
		total_bytes = total_pages * (u64)(si.mem_unit ? si.mem_unit : PAGE_SIZE);
		pm.total_bytes = total_bytes;
		pm.lowest_addr = (u64)PAGE_SIZE;
		pm.highest_addr = total_bytes > (u64)PAGE_SIZE ?
				  total_bytes - 1ULL : (u64)PAGE_SIZE;
		return gb_sysinfo_complete_copy(dst, &pm, sizeof(pm));
	}
	case GB_SYSINFO_KERNEL_VA_SHADOW: {
		/* SystemKernelVaShadowInformation (0xC4 / 196): 4-byte ULONG KvaShadowFlags. */
		const u32 flags = 0U;

		if (len < sizeof(flags))
			return gb_sysinfo_complete_mismatch(dst, sizeof(flags));
		return gb_sysinfo_complete_copy(dst, &flags, sizeof(flags));
	}
	case GB_SYSINFO_SPECULATION_CONTROL: {
		/*
		 * SystemSpeculationControlInformation (0xC9 / 201):
		 * 4-byte (v1) or 8-byte (v2) speculation mitigation flags.
		 */
		const u32 flags[2] = { 0U, 0U };
		u32 copy_len;

		if (len < sizeof(u32))
			return gb_sysinfo_complete_mismatch(dst, sizeof(flags));
		copy_len = len >= sizeof(flags) ? sizeof(flags) : sizeof(u32);
		return gb_sysinfo_complete_copy(dst, flags, copy_len);
	}
	case GB_SYSINFO_SHADOW_STACK: {
		/* SystemShadowStackInformation (0xDD / 221): exact 4-byte ULONG Flags (0 = off). */
		const u32 flags = 0U;

		if (len != sizeof(flags))
			return gb_sysinfo_complete_mismatch(dst, sizeof(flags));
		return gb_sysinfo_complete_copy(dst, &flags, sizeof(flags));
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
	case GB_SYSINFO_TIME_ZONE:
	case GB_SYSINFO_DYNAMIC_TIME_ZONE: {
		const u32 size = info_class == GB_SYSINFO_TIME_ZONE ? GB_TZ_BASIC_SIZE :
				 sizeof(struct gb_time_zone);
		struct gb_time_zone *zone;
		NTSTATUS st;

		if (len < size)
			return gb_sysinfo_complete_mismatch(dst, size);
		zone = kmalloc(sizeof(*zone), GFP_KERNEL);
		if (!zone)
			return STATUS_INSUFFICIENT_RESOURCES;
		gb_time_zone_read(zone);
		st = gb_sysinfo_complete_copy(dst, zone, size);
		kfree(zone);
		return st;
	}
	case GB_SYSINFO_EMULATION_PROCESSOR:
	case GB_SYSINFO_PROCESSOR: {
		struct gb_sysinfo_processor info;

		if (len < sizeof(info))
			return gb_sysinfo_complete_mismatch(dst, sizeof(info));
		gb_sysinfo_snapshot_processor(&info);
		/* 32-bit GetSystemInfo fails as a whole without this class. */
		if (info_class == GB_SYSINFO_EMULATION_PROCESSOR)
			info.ProcessorArchitecture = 0; /* PROCESSOR_ARCHITECTURE_INTEL */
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

		if (gb_ob_is_out_of_reach(proc_h))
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
	return info_class == GB_SYSINFO_CRASH_DUMP_STATE ||
	       info_class == GB_SYSINFO_PRIORITY_SEPARATION ||
	       info_class == GB_SYSINFO_CONSOLE ||
	       info_class == GB_SYSINFO_TIME_ZONE ||
	       info_class == GB_SYSINFO_DYNAMIC_TIME_ZONE ||
	       info_class == GB_SYSINFO_TIME_SLIP_NOTIFICATION ||
	       info_class == GB_SYSINFO_ALLOWED_CPU_SETS ||
	       info_class == GB_SYSINFO_WORKLOAD_ALLOWED_CPU_SETS;
}

/*
 * NtSetSystemInformation(SystemInformationClass, SystemInformation, Length)
 *   - 0x22 SystemCrashDumpStateInformation: 4-byte crash dump config (SeTcbPrivilege)
 *   - 0x27 SystemPrioritySeparation: 4-byte ULONG quantum/boost separation (SeTcbPrivilege)
 *   - 0x84 SystemConsoleInformation: 4-byte ULONG console host configuration
 *   - 0xA8 SystemAllowedCpuSetsInformation: 0 (clear) or 8-byte group-0 mask
 *   - 0xCC SystemWorkloadAllowedCpuSetsInformation: 8-byte decay + optional 8-byte mask
 */
NTSTATUS gb_sysinfo_set_user(const u64 *a)
{
	u32 info_class = (u32)a[0];
	u64 buf_ptr = a[1];
	u32 len = (u32)a[2];

	switch (info_class) {
	case GB_SYSINFO_TIME_ZONE:
	case GB_SYSINFO_DYNAMIC_TIME_ZONE: {
		const u32 size = info_class == GB_SYSINFO_TIME_ZONE ? GB_TZ_BASIC_SIZE : sizeof(struct gb_time_zone);
		struct gb_time_zone *zone;
		NTSTATUS st;

		if (len != size)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_se_single_privilege_check(GB_SE_TIME_ZONE_PRIVILEGE, gb_caller_mode()))
			return STATUS_PRIVILEGE_NOT_HELD;
		zone = kzalloc(sizeof(*zone), GFP_KERNEL);
		if (!zone)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = copy_from_user(zone, (const void __user *)(uintptr_t)buf_ptr, size) ? STATUS_ACCESS_VIOLATION :
		     gb_time_zone_write(zone, size);
		kfree(zone);
		return st;
	}
	case GB_SYSINFO_TIME_SLIP_NOTIFICATION:
		return gb_time_slip_notify(buf_ptr, len);
	case GB_SYSINFO_CONSOLE: {
		u32 val = 0;

		if (len != sizeof(val))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!buf_ptr ||
		    copy_from_user(&val, (const void __user *)(uintptr_t)buf_ptr,
				   sizeof(val)))
			return STATUS_ACCESS_VIOLATION;
		atomic_set(&gb_sysinfo_console_state, (int)val);
		return STATUS_SUCCESS;
	}
	case GB_SYSINFO_CRASH_DUMP_STATE: {
		u32 val = 0;

		if (!gb_se_single_privilege_check(7 /* SeTcbPrivilege */, gb_caller_mode()))
			return STATUS_PRIVILEGE_NOT_HELD;
		if (len < sizeof(val))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!buf_ptr ||
		    copy_from_user(&val, (const void __user *)(uintptr_t)buf_ptr,
				   sizeof(val)))
			return STATUS_ACCESS_VIOLATION;
		atomic_set(&gb_sysinfo_crash_dump_state, (int)val);
		return STATUS_SUCCESS;
	}
	case GB_SYSINFO_PRIORITY_SEPARATION: {
		u32 val = 0;

		if (len != sizeof(val))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_se_single_privilege_check(7 /* SeTcbPrivilege */, gb_caller_mode()))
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

/* Never report data for a class that the kernel does not implement. */
NTSTATUS gb_svc_NtQuerySystemInformation(const u64 *a)
{
	u32 info_class = (u32)a[0], len = (u32)a[2], need;
	void __user *out = (void __user *)(uintptr_t)a[1];
	u32 __user *ret = (u32 __user *)(uintptr_t)a[3];
	u64 numa[3] = { 0 }; /* HighestNodeNumber and padding, group 0 mask or bytes, group and padding */
	const u32 global_flags = 0; /* Same as RtlGetNtGlobalFlags. */
	const u32 write_policy[2] = { 0, 0 };
	const u64 manufacturing[3] = { 0 }; /* options 0 and an empty UNICODE_STRING */
	const u8 debugger[2] = { 0, 1 };
	const u32 integrity[2] = { 8, 0 }; /* NT code integrity is not enforced. */
	struct gb_boot_environment boot;
	const void *data;

	if (info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO)
		return gb_topology_query(false, false, NULL, 0, (void *)(uintptr_t)a[1],
					 len, (u32 *)(uintptr_t)a[3]);
	if (gb_sysinfo_handles_class(info_class))
		return gb_sysinfo_query_user(a);
	if (info_class == GB_SYSINFO_PAGEFILE || info_class == GB_SYSINFO_PAGEFILE_EX)
		return gb_pagefile_query(a[1], len, a[3], info_class == GB_SYSINFO_PAGEFILE_EX);
	switch (info_class) {
	case 0x1f: /* SystemPerformanceTraceInformation */
		return gb_etw_query_information(a);
	case 5: /* SystemProcessInformation */
		return gb_ps_query_system_process_info(a, false);
	case 0x39: /* SystemExtendedProcessInformation */
		return gb_ps_query_system_process_info(a, true);
	case 0xfc: /* SystemBasicProcessInformation */
		return gb_ps_query_basic_processes(a);
	case 0x94: /* SystemFullProcessInformation: with tokens, for administrators. Nobody gets it here. */
		return STATUS_ACCESS_DENIED;
	case 9: /* SystemFlagsInformation */
		data = &global_flags;
		need = sizeof(global_flags);
		break;
	case 0x23: /* SystemKernelDebuggerInformation */
		data = debugger;
		need = sizeof(debugger);
		break;
	case 0x37: /* SystemNumaProcessorMap */
	case 0x3c: /* SystemNumaAvailableMemory */
		/* The executive exposes one processor group in a single NUMA node.
		 * A caller may request just the highest node number (four bytes).
		 */
		data = numa;
		need = sizeof(u32);
		if (info_class == 0x37 && len >= sizeof(numa)) {
			numa[1] = gb_sysinfo_online_cpu_mask(NULL);
			need = sizeof(numa);
		} else if (info_class == 0x3c && len >= 2 * sizeof(u64)) {
			numa[1] = (u64)si_mem_available() << PAGE_SHIFT;
			need = 2 * sizeof(u64);
		}
		break;
	case 0x58: /* SystemProcessIdInformation */
		return gb_ps_query_name_by_id(a);
	case 0x5a: /* SystemBootEnvironmentInformation */
		gb_boot_environment(&boot);
		data = &boot;
		need = sizeof(boot);
		break;
	case 0x9d: /* SystemManufacturingInformation: no factory profile */
		data = manufacturing;
		need = sizeof(manufacturing);
		break;
	case 0xc3: /* SystemWriteConstraintInformation: no write filter */
		data = write_policy;
		need = sizeof(write_policy);
		break;
	case 0x67: /* SystemCodeIntegrityInformation */
		data = integrity;
		need = sizeof(integrity);
		break;
	case 0xac: /* one code integrity policy */
	case 0xbd: /* all active code integrity policies */
	case 0xf1:
		/* None is active. ci.dll answers that with success and length 0, not
		 * with an empty list. The app package service asks before it registers
		 * a package and takes an error for a failed registration.
		 */
		data = integrity;
		need = 0;
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (ret && put_user(need, ret))
		return STATUS_ACCESS_VIOLATION;
	if (len < need)
		return STATUS_INFO_LENGTH_MISMATCH;
	return copy_to_user(out, data, need) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQuerySystemInformationEx(const u64 *a)
{
	const u64 basic[] = { a[0], a[3], a[4], a[5] };

	if (gb_topology_class_ex((u32)a[0]))
		return gb_topology_query_ex((u32)a[0], false, (const void *)(uintptr_t)a[1],
					    (u32)a[2], (void *)(uintptr_t)a[3], (u32)a[4],
					    (u32 *)(uintptr_t)a[5]);
	if ((u32)a[0] == GB_SYSINFO_CPU_SET)
		return gb_sysinfo_query_cpu_set_ex(a);
	if (gb_feat_has_class((u32)a[0]))
		return gb_feat_query_user(a);
	return gb_svc_NtQuerySystemInformation(basic);
}
