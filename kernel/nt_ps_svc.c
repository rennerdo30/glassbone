// SPDX-License-Identifier: GPL-2.0-only
/*
 * NT Process & Thread system services of the glassbone kernel
 * (docs/KERNEL.md, stage K3).
 *
 * Implements NtOpenProcess, NtOpenThread, NtTerminateProcess, NtTerminateThread,
 * NtQueryInformationProcess, NtSetInformationProcess,
 * NtQueryInformationThread, NtSetInformationThread,
 * NtGetNextProcess, NtGetNextThread, NtReadVirtualMemory, and
 * NtWriteVirtualMemory directly against kernel _EPROCESS / _ETHREAD objects
 * registered as first-class Object Manager types.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/cputime.h>
#include <linux/sched/task.h>
#include <linux/cpumask.h>
#include <linux/file.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/nls.h>
#include <linux/overflow.h>
#include <linux/ctype.h>
#include <linux/timex.h>
#include <linux/sched/signal.h>

#include "../include/glassbone_uapi.h"
#include "nt_file.h"
#include "nt_job.h"
#include "nt_info_classes.h"
#include "nt_ps.h"
#include "nt_pause.h"
#include "nt_ke.h"
#include "nt_iocp.h"
#include "nt_scheduler.h"
#include "nt_ob.h"
#include "nt_section.h"
#include "nt_alpc.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_thread.h"
#include "nt_system_info.h"
#include "nt_exports.h"
#include "nt_dos_names.h"
#include "nt_volume.h"
#include "nt_caller.h"


/* Process & thread access masks */
#define GB_PROCESS_TERMINATE      0x00000001U
#define GB_PROCESS_SET_INFORMATION 0x00000200U
#define GB_PROCESS_QUERY           0x00000400U
#define GB_PROCESS_SUSPEND_RESUME  0x00000800U
#define GB_PROCESS_QUERY_LIMITED   0x00001000U
#define GB_PROCESS_SET_LIMITED     0x00002000U
#define GB_SE_DEBUG_PRIVILEGE     20U
#define GB_PROCESS_CREATE_THREAD  0x00000002U
#define GB_PROCESS_VM_OPERATION   0x00000008U
#define GB_PROCESS_VM_READ        0x00000010U
#define GB_PROCESS_VM_WRITE       0x00000020U
#define GB_PROCESS_CREATE_PROCESS 0x00000080U
#define GB_PROCESS_ALL_ACCESS     0x001FFFFFU
#define GB_THREAD_ALL_ACCESS      0x001FFFFFU
#define GB_THREAD_TERMINATE       0x00000001U
#define GB_THREAD_SUSPEND_RESUME  0x00000002U
#define GB_THREAD_GET_CONTEXT     0x00000008U
#define GB_THREAD_SET_CONTEXT     0x00000010U
#define GB_THREAD_SET_INFO        0x00000020U
#define GB_THREAD_QUERY_INFO      0x00000040U
#define GB_THREAD_SET_LIMITED     0x00000400U
#define GB_THREAD_QUERY_LIMITED   0x00000800U
#define GB_THREAD_RESUME          0x00001000U
#define GB_MAXIMUM_ALLOWED        0x02000000U
#define GB_GENERIC_READ           0x80000000U
#define GB_GENERIC_WRITE          0x40000000U
#define GB_GENERIC_EXECUTE        0x20000000U
#define GB_GENERIC_ALL            0x10000000U

#define GB_OBJ_INHERIT            0x00000002U

/* ProcessInformationClass values */
#define GB_PROC_INFO_BASIC               0U
#define GB_PROC_INFO_QUOTA_LIMITS        1U
#define GB_PROC_INFO_IO_COUNTERS         2U
#define GB_PROC_INFO_VM_COUNTERS         3U
#define GB_PROC_INFO_TIMES               4U
#define GB_PROC_INFO_BASE_PRIORITY       5U
#define GB_PROC_INFO_DEBUG_PORT          7U
#define GB_PROC_INFO_EXCEPTION_PORT      8U
#define GB_PROC_INFO_ACCESS_TOKEN        9U
#define GB_PROC_INFO_DEFAULT_HARD_ERROR  12U
#define GB_PROC_INFO_PRIORITY_CLASS      18U
#define GB_PROC_INFO_WX86                19U
#define GB_PROC_INFO_HANDLE_COUNT        20U
#define GB_HANDLE_TABLE_MAX_BYTES        SZ_64M
#define GB_PROC_INFO_AFFINITY_MASK       21U
#define GB_PROC_INFO_PRIORITY_BOOST      22U
#define GB_PROC_INFO_DEVICE_MAP          23U
/* PROCESS_DEVICEMAP_INFORMATION_EX: the same with room for a handle, then flags */
#define GB_DEVICE_MAP_EX_SIZE            48U
#define GB_DEVICE_MAP_EX_FLAGS           40U
#define GB_DEVICE_MAP_OWN_ONLY           1U /* PROCESS_LUID_DOSDEVICES_ONLY */
#define GB_PROC_INFO_SESSION             24U
#define GB_PROC_INFO_FOREGROUND          25U
#define GB_PROC_INFO_WOW64               26U
#define GB_PROC_INFO_IMAGE_FILE_NAME     27U
#define GB_PROC_INFO_LUID_DEVICEMAPS     28U
#define GB_PROC_INFO_BREAK_ON_TERM       29U
#define GB_PROC_INFO_DEBUG_OBJECT_HANDLE 30U
#define GB_PROC_INFO_DEBUG_FLAGS         31U
#define GB_PROC_INFO_HANDLE_TRACING      32U
#define GB_PROC_INFO_IO_PRIORITY         33U
#define GB_PROC_INFO_EXECUTE_FLAGS       34U
#define GB_PROC_INFO_TLS                 35U
#define GB_PROC_INFO_COOKIE              36U
#define GB_PROC_INFO_IMAGE_INFO          37U
#define GB_PROC_INFO_CYCLE_TIME          38U
#define GB_PROC_INFO_PAGE_PRIORITY       39U
#define GB_PROC_INFO_INSTRUMENTATION_CB  40U
#define GB_PROC_INFO_IMAGE_FILE_NAME_W32 43U
#define GB_PROC_INFO_IMAGE_FILE_MAPPING  44U
#define GB_PROC_INFO_GROUP_INFORMATION   47U
#define GB_PROC_INFO_CONSOLE_HOST_PROCESS 49U
#define GB_PROC_INFO_MITIGATION_POLICY   52U
#define GB_PROC_INFO_DYNAMIC_FUNC_TABLE  53U
#define GB_PROC_INFO_HANDLE_CHECKING     54U
#define GB_PROC_INFO_HANDLE_TABLE        58U /* 0x3a */
#define GB_PROC_INFO_COMMAND_LINE        60U
#define GB_PROC_INFO_PROTECTION          61U
#define GB_PROC_INFO_FAULT_INFO          63U /* 0x3f */
#define GB_PROC_INFO_DEFAULT_CPU_SETS    66U /* 0x42 */
#define GB_PROC_INFO_ALLOWED_CPU_SETS    67U /* 0x43 */
#define GB_PROC_INFO_SUBSYSTEM_PROCESS   68U
#define GB_PROC_INFO_RAISE_UM_EXCEPTION  71U
#define GB_PROC_INFO_SUBSYSTEM           75U
#define GB_PROC_INFO_POWER_THROTTLING    77U /* 0x4d */
#define GB_PROC_INFO_LEAP_SECOND         82U /* 0x52 */
#define GB_PROC_INFO_ENCLAVE             86U /* 0x56 */
#define GB_PROC_INFO_SEQUENCE_NUMBER     92U
#define GB_PROC_INFO_PRIORITY_CLASS_EX       108U
#define GB_PROC_INFO_MEMBERSHIP              109U
#define GB_PROC_INFO_EFFECTIVE_IO_PRIORITY   110U
#define GB_PROC_INFO_EFFECTIVE_PAGE_PRIORITY 111U
#define GB_PROC_INFO_SCHEDULER_SHARED_DATA   112U

/* Verified IO_PRIORITY_HINT and MEMORY_PRIORITY_* bounds. */
#define GB_IO_PRIORITY_NORMAL                2U
#define GB_IO_PRIORITY_HIGH                  3U
#define GB_MEMORY_PRIORITY_VERY_LOW          1U
#define GB_MEMORY_PRIORITY_NORMAL            5U

/* ProcessExecuteFlags (MEM_EXECUTE_OPTION_*) bitmask. */
#define GB_MEM_EXECUTE_OPTION_DISABLE        0x01U
#define GB_MEM_EXECUTE_OPTION_ENABLE         0x02U
#define GB_MEM_EXECUTE_OPTION_PERMANENT      0x08U
#define GB_MEM_EXECUTE_OPTION_VALID_MASK     0x7FU
#define GB_STATUS_INVALID_CPU_SET            ((NTSTATUS)0xC00001AFL)

struct gb_process_priority_ex_u {
	u16 valid;
	u8 priority_class;
	u8 foreground;
};

static_assert(sizeof(struct gb_process_priority_ex_u) == 4);

/* ThreadInformationClass values */
#define GB_THRD_INFO_BASIC               0U
#define GB_THRD_INFO_TIMES               1U
#define GB_THRD_INFO_PRIORITY            2U
#define GB_THRD_INFO_BASE_PRIORITY       3U
#define GB_THRD_INFO_IMPERSONATION_TOKEN 5U
#define GB_THRD_INFO_WIN32_START_ADDR    9U
#define GB_THRD_INFO_AM_I_LAST_THREAD    12U
#define GB_THRD_INFO_IDEAL_PROCESSOR     13U
#define GB_ONLY_ASK_FOR_PROCESSOR        64U /* MAXIMUM_PROCESSORS */
#define GB_THRD_INFO_IS_IO_PENDING       16U
#define GB_THRD_INFO_HIDE_FROM_DEBUGGER  17U
#define GB_THRD_INFO_IS_TERMINATED       20U
#define GB_THRD_INFO_SUSPEND_COUNT       35U
#define GB_THRD_INFO_WOW64_CONTEXT       29U
#define GB_WOW64_CONTEXT_BYTES           0x2ccU
#define GB_THRD_INFO_NAME                38U
#define GB_THRD_INFO_SCHEDULER_SLOT      57U

#define GB_ETHREAD_CROSS_TERMINATED      BIT(0)
#define GB_ETHREAD_CROSS_HIDE_FROM_DBG   BIT(2)

#ifndef STATUS_PORT_NOT_SET
#define STATUS_PORT_NOT_SET ((NTSTATUS)0xC0000353L)
#endif

/* Exact x64 NT query structs */
struct gb_process_basic_info_u {
	s32 exit_status;
	u32 _pad0;
	u64 peb_base_address;
	u64 affinity_mask;
	s32 base_priority;
	u32 _pad1;
	u64 unique_process_id;
	u64 inherited_from_unique_process_id;
};

/* Exact x64 NT PROCESS_EXTENDED_BASIC_INFORMATION (64 bytes = 0x40) */
struct gb_process_extended_basic_info_u {
	u64 size;
	struct gb_process_basic_info_u basic_info;
	u32 flags;
	u32 _pad;
};

struct gb_thread_basic_info_u {
	s32 exit_status;
	u32 _pad0;
	u64 teb_base_address;
	u64 unique_process;
	u64 unique_thread;
	u64 affinity_mask;
	s32 priority;
	s32 base_priority;
};

struct gb_kernel_user_times_u {
	s64 create_time;
	s64 exit_time;
	s64 kernel_time;
	s64 user_time;
};

/* Exact x64 Windows NT SECTION_IMAGE_INFORMATION (64 bytes = 0x40) */
struct gb_section_image_info_u {
	u64 transfer_address;
	u32 zero_bits;
	u32 _pad0;
	u64 maximum_stack_size;
	u64 committed_stack_size;
	u32 subsystem_type;
	u16 subsystem_minor_version;
	u16 subsystem_major_version;
	u16 major_os_version;
	u16 minor_os_version;
	u16 image_characteristics;
	u16 dll_characteristics;
	u16 machine;
	u8 image_contains_code;
	u8 image_flags;
	u32 loader_flags;
	u32 image_file_size;
	u32 check_sum;
};

static u32 gb_ps_map_process_access(u32 desired)
{
	u32 m = desired;

	if (m & (GB_MAXIMUM_ALLOWED | GB_GENERIC_ALL))
		return GB_PROCESS_ALL_ACCESS;
	if (m & GB_GENERIC_READ)
		m = (m & ~GB_GENERIC_READ) | 0x00020410U;
	if (m & GB_GENERIC_WRITE)
		m = (m & ~GB_GENERIC_WRITE) | 0x00020BEAU;
	if (m & GB_GENERIC_EXECUTE)
		m = (m & ~GB_GENERIC_EXECUTE) | 0x00121001U;
	return m & GB_PROCESS_ALL_ACCESS;
}

static u32 gb_ps_map_thread_access(u32 desired)
{
	u32 m = desired;

	if (m & (GB_MAXIMUM_ALLOWED | GB_GENERIC_ALL))
		return GB_THREAD_ALL_ACCESS;
	if (m & GB_GENERIC_READ)
		m = (m & ~GB_GENERIC_READ) | 0x00020048U;
	if (m & GB_GENERIC_WRITE)
		m = (m & ~GB_GENERIC_WRITE) | 0x00020037U;
	if (m & GB_GENERIC_EXECUTE)
		m = (m & ~GB_GENERIC_EXECUTE) | 0x00121800U;
	return m & GB_THREAD_ALL_ACCESS;
}

static NTSTATUS gb_ps_write_handle_user(u64 out_ptr, HANDLE h)
{
	u64 v = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_ps_write_u32_user(u64 out_ptr, u32 v)
{
	if (!out_ptr)
		return STATUS_SUCCESS;
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* SystemProcessInformation uses a variable number of 0x50-byte thread
 * records after each 0x100-byte process record on x64. Resolve the name
 * pointer against the destination, never against the kernel staging area.
 */
static_assert(sizeof(SYSTEM_PROCESS_INFORMATION) == 0x100);
static_assert(sizeof(SYSTEM_THREAD_INFORMATION) == 0x50);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, ImageName) == 0x38);
static_assert(offsetof(SYSTEM_THREAD_INFORMATION, ClientId) == 0x28);

struct gb_ps_snapshot {
	u8 *data;
	u32 used, capacity, limit, last;
	uintptr_t base;
	bool extended; /* class 57 */
	bool open;     /* the caller may see addresses */
};

/* The threads of class 57 */
struct gb_ps_long_thread {
	SYSTEM_THREAD_INFORMATION thread;
	u64 stack_base, stack_limit, win32_start_address, teb;
	u64 reserved[3];
};
static_assert(sizeof(struct gb_ps_long_thread) == 0x88);

/*
 * What follows the threads of each entry, in class 5 too (measured on Windows 11). Task Manager shows no programs
 * without it. Only class 148 names the user and the package.
 */
struct gb_ps_extension {
	u64 disk_read_bytes, disk_written_bytes, disk_reads, disk_writes, disk_flushes;
	u64 context_switches;
	u32 flags, user_offset, package_offset, pad0;
	u64 cycles[8]; /* by quality of service, the second for ordinary programs */
	u64 energy[26];
	u32 app_id_offset, pad1;
	u64 shared_commit;
	u32 job, pad2;
	u64 sequence_number;
};
static_assert(sizeof(struct gb_ps_extension) == 0x170 && offsetof(struct gb_ps_extension, shared_commit) == 0x158);
#define GB_PROCESS_IS_SYSTEM   (1U << 1) /* the classification, from bit 1 */
#define GB_ORDINARY_CYCLES     2U

#define GB_THREAD_RUNNING      2U
#define GB_THREAD_WAITING      5U
#define GB_WAIT_EXECUTIVE      0U
#define GB_WAIT_SUSPENDED      5U
#define GB_WAIT_USER_REQUEST   6U
#define GB_PS_SPARE_THREADS    16U
#define GB_IDLE_PRIORITY       1

struct gb_ps_image_name {
	char utf8[GLASSBONE_MAX_WIN_PATH];
	WCHAR utf16[GLASSBONE_MAX_WIN_PATH];
};

/* Grow only for records actually seen. Once the caller runs out of room,
 * finish counting the same snapshot without allocating or writing more.
 */
static NTSTATUS gb_ps_append(struct gb_ps_snapshot *s, const void *data, u32 bytes)
{
	u32 end;

	if (check_add_overflow(s->used, ALIGN(bytes, 8U), &end))
		return STATUS_INTEGER_OVERFLOW;
	if (end <= s->limit) {
		if (end > s->capacity) {
			u32 cap = min_t(u64, s->limit, max_t(u64, PAGE_SIZE, (u64)end * 2));
			u8 *p = kvzalloc(cap, GFP_KERNEL_ACCOUNT);

			if (!p)
				return STATUS_NO_MEMORY;
			if (s->used)
				memcpy(p, s->data, s->used);
			kvfree(s->data);
			s->data = p;
			s->capacity = cap;
		}
		if (data)
			memcpy(s->data + s->used, data, bytes);
	}
	s->used = end;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_ps_append_row(struct gb_ps_snapshot *s, const struct gb_ps_long_thread *row)
{
	return gb_ps_append(s, row, s->extended ? sizeof(*row) : sizeof(row->thread));
}

static void gb_ps_fill_thread(SYSTEM_THREAD_INFORMATION *ti, PETHREAD thread, struct task_struct *t)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	u64 user_ns, kernel_ns;
	u32 paused;

	ti->ClientId.UniqueProcess = gb_ps_process_id(gb_ps_thread_process(thread));
	ti->ClientId.UniqueThread = gb_ps_thread_id(thread);
	ti->CreateTime.QuadPart = READ_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_create_time));
	ti->Priority = READ_ONCE(*(s8 *)gb_ps_field(thread, l->kthread_priority));
	ti->BasePriority = READ_ONCE(*(s8 *)gb_ps_field(thread, l->kthread_base_priority));
	task_cputime_adjusted(t, &user_ns, &kernel_ns);
	ti->UserTime.QuadPart = user_ns / GB_NS_PER_100NS;
	ti->KernelTime.QuadPart = kernel_ns / GB_NS_PER_100NS;
	ti->ContextSwitches = (u32)(READ_ONCE(t->nvcsw) + READ_ONCE(t->nivcsw));
	ti->ThreadState = task_is_running(t) ? GB_THREAD_RUNNING : GB_THREAD_WAITING;
	ti->WaitReason = task_is_running(t) ? GB_WAIT_EXECUTIVE : GB_WAIT_USER_REQUEST;
	if (NT_SUCCESS(gb_ps_suspend_count(thread, &paused)) && paused) {
		ti->ThreadState = GB_THREAD_WAITING;
		ti->WaitReason = GB_WAIT_SUSPENDED;
	}
}

bool gb_ps_describe_thread(PETHREAD thread, void *row)
{
	struct task_struct *t = gb_ps_get_task(thread);

	if (!t)
		return false;
	memset(row, 0, sizeof(SYSTEM_THREAD_INFORMATION));
	gb_ps_fill_thread(row, thread, t);
	put_task_struct(t);
	return true;
}

static NTSTATUS gb_ps_append_thread(struct gb_ps_snapshot *s, SYSTEM_PROCESS_INFORMATION *pi,
				    PETHREAD thread)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	struct gb_ps_long_thread row = { };
	SYSTEM_THREAD_INFORMATION *ti = &row.thread;
	struct task_struct *t;

	if (gb_ps_is_system_thread(thread) ||
	    (READ_ONCE(*(u32 *)gb_ps_field(thread, l->ethread_cross_thread_flags)) &
	     GB_ETHREAD_CROSS_TERMINATED))
		return STATUS_SUCCESS;
	t = gb_ps_get_task(thread);
	if (!t)
		return STATUS_SUCCESS;
	if (!READ_ONCE(t->mm) || (READ_ONCE(t->flags) & PF_EXITING) ||
	    gb_ps_encode_cid(task_tgid_vnr(t)) != pi->UniqueProcessId ||
	    gb_ps_encode_cid(task_pid_vnr(t)) != gb_ps_thread_id(thread)) {
		put_task_struct(t);
		return STATUS_SUCCESS;
	}
	gb_ps_fill_thread(ti, thread, t);
	put_task_struct(t);
	row.teb = READ_ONCE(*(u64 *)gb_ps_field(thread, l->kthread_teb));
	if (s->open)
		row.win32_start_address = READ_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_win32_start_address));
	pi->NumberOfThreads++;
	return gb_ps_append_row(s, &row);
}

/* The threads of the System process are the kernel's own: those of Linux. */
static NTSTATUS gb_ps_append_kernel_threads(struct gb_ps_snapshot *s, SYSTEM_PROCESS_INFORMATION *pi)
{
	struct gb_ps_long_thread *rows, *row;
	u32 room = GB_PS_SPARE_THREADS, count = 0, i;
	NTSTATUS st = STATUS_SUCCESS;
	struct task_struct *t;
	u64 run_ns = 0, user_ns, kernel_ns;

	rcu_read_lock();
	for_each_process(t)
		room += !!(READ_ONCE(t->flags) & PF_KTHREAD);
	rcu_read_unlock();
	rows = kvcalloc(room, sizeof(*rows), GFP_KERNEL);
	if (!rows)
		return STATUS_NO_MEMORY;
	rcu_read_lock();
	for_each_process(t) {
		if (!(READ_ONCE(t->flags) & PF_KTHREAD) || !task_pid_vnr(t))
			continue;
		if (count == room)
			break;
		row = &rows[count++];
		row->thread.ClientId.UniqueProcess = pi->UniqueProcessId;
		row->thread.ClientId.UniqueThread = gb_ps_encode_cid(task_pid_vnr(t));
		row->thread.CreateTime.QuadPart = gb_ps_task_start_time(t);
		task_cputime_adjusted(t, &user_ns, &kernel_ns);
		row->thread.KernelTime.QuadPart = (user_ns + kernel_ns) / GB_NS_PER_100NS;
		row->thread.Priority = pi->BasePriority;
		row->thread.BasePriority = pi->BasePriority;
		row->thread.ContextSwitches = (u32)(READ_ONCE(t->nvcsw) + READ_ONCE(t->nivcsw));
		row->thread.ThreadState = task_is_running(t) ? GB_THREAD_RUNNING : GB_THREAD_WAITING;
		pi->KernelTime.QuadPart += row->thread.KernelTime.QuadPart;
		run_ns += READ_ONCE(t->se.sum_exec_runtime);
	}
	rcu_read_unlock();
	pi->CycleTime = gb_ps_cycles(run_ns);
	pi->NumberOfThreads = count;
	pi->NumberOfThreadsHighWatermark = count;
	for (i = 0; i < count && NT_SUCCESS(st); i++)
		st = gb_ps_append_row(s, &rows[i]);
	kvfree(rows);
	return st;
}

/* The first entry is not a process: a thread for each processor, with the time that it had nothing to do */
static NTSTATUS gb_ps_append_idle(struct gb_ps_snapshot *s)
{
	SYSTEM_PROCESS_INFORMATION pi = { };
	struct gb_ps_long_thread row = { };
	struct gb_ps_extension more = { };
	u32 start = s->used, count, i;
	NTSTATUS st;
	u64 *idle;

	idle = kcalloc(GB_SYSINFO_MAX_GROUP_CPUS, sizeof(*idle), GFP_KERNEL);
	if (!idle)
		return STATUS_NO_MEMORY;
	count = gb_sysinfo_idle_times(idle, GB_SYSINFO_MAX_GROUP_CPUS);
	st = gb_ps_append(s, NULL, sizeof(pi));
	row.thread.Priority = GB_IDLE_PRIORITY;
	row.thread.ThreadState = GB_THREAD_RUNNING;
	for (i = 0; i < count && NT_SUCCESS(st); i++) {
		row.thread.KernelTime.QuadPart = idle[i];
		pi.KernelTime.QuadPart += idle[i];
		st = gb_ps_append_row(s, &row);
	}
	kfree(idle);
	if (NT_SUCCESS(st))
		st = gb_ps_append(s, &more, sizeof(more));
	pi.NumberOfThreads = count;
	pi.CycleTime = gb_ps_cycles(pi.KernelTime.QuadPart * GB_NS_PER_100NS);
	pi.CreateTime.QuadPart = READ_ONCE(*(u64 *)gb_ps_field(gb_ps_system_process(),
							       gb_ps_layout.eprocess_create_time));
	if (NT_SUCCESS(st) && s->used <= s->limit) {
		pi.NextEntryOffset = s->used - start;
		memcpy(s->data + start, &pi, sizeof(pi));
		s->last = start;
	}
	return st;
}

static void gb_ps_fill_usage(SYSTEM_PROCESS_INFORMATION *pi, struct gb_ps_extension *more, PEPROCESS proc)
{
	struct gb_ps_job_usage used;
	struct gb_ps_memory mem;

	gb_ps_usage(proc, &used);
	pi->UserTime.QuadPart = used.user_ns / GB_NS_PER_100NS;
	pi->KernelTime.QuadPart = used.kernel_ns / GB_NS_PER_100NS;
	pi->CycleTime = used.cycles;
	pi->PageFaultCount = (u32)used.page_faults;
	pi->HardFaultCount = (u32)used.hard_faults;
	pi->ReadOperationCount.QuadPart = used.reads;
	pi->WriteOperationCount.QuadPart = used.writes;
	pi->ReadTransferCount.QuadPart = used.read_bytes;
	pi->WriteTransferCount.QuadPart = used.written_bytes;
	more->disk_read_bytes = used.disk_read_bytes;
	more->disk_written_bytes = used.disk_written_bytes;
	more->context_switches = used.context_switches;
	more->cycles[GB_ORDINARY_CYCLES] = used.cycles;
	more->cycles[GB_ORDINARY_CYCLES + 1] = used.cycles;
	pi->NumberOfThreadsHighWatermark = max(gb_ps_most_threads(proc), pi->NumberOfThreads);
	gb_ps_memory(proc, &mem);
	pi->WorkingSetPrivateSize.QuadPart = mem.private_working_set;
	pi->WorkingSetSize = mem.working_set;
	pi->PeakWorkingSetSize = mem.peak_working_set;
	pi->VirtualSize = mem.virtual_size;
	pi->PeakVirtualSize = mem.peak_virtual;
	pi->PagefileUsage = mem.commit;
	pi->PeakPagefileUsage = mem.peak_commit;
	pi->PrivatePageCount = mem.commit;
	more->shared_commit = mem.shared_commit;
}

/* The name of a process that belongs in the lists, and how long it is; -1 for others */
static int gb_ps_listed_name(PEPROCESS proc, struct gb_ps_image_name *name)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	int chars;

	if (proc == gb_ps_system_process()) {
		gb_ps_copy_process_image_path(proc, name->utf8, sizeof(name->utf8));
	} else {
		struct task_struct *t;
		bool registered;

		if (!READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_peb)) ||
		    !READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_section_base_address)))
			return -1;
		t = gb_ps_get_task(proc);
		if (!t)
			return -1;
		registered = READ_ONCE(t->mm) && !(READ_ONCE(t->flags) & PF_EXITING) &&
			     gb_ps_encode_cid(task_tgid_vnr(t)) == gb_ps_process_id(proc) &&
			     gb_nt_registered_image(t, name->utf8, sizeof(name->utf8));
		put_task_struct(t);
		if (!registered || gb_ps_has_ended(proc))
			return -1;
	}

	chars = utf8s_to_utf16s(name->utf8, strlen(name->utf8), UTF16_LITTLE_ENDIAN,
				(wchar_t *)name->utf16, ARRAY_SIZE(name->utf16) - 1);
	/* Bad UTF-8 in one registration must not poison all other entries. */
	if (chars <= 0)
		chars = 0;
	name->utf16[chars] = 0;
	return chars;
}

static NTSTATUS gb_ps_append_process(struct gb_ps_snapshot *s, PEPROCESS proc,
				     struct gb_ps_image_name *name)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	SYSTEM_PROCESS_INFORMATION pi;
	struct gb_ps_extension more = { };
	bool system = proc == gb_ps_system_process();
	u32 start = s->used;
	PETHREAD thread;
	NTSTATUS st;
	int chars = gb_ps_listed_name(proc, name);

	if (chars < 0)
		return STATUS_SUCCESS;
	st = gb_ps_append(s, NULL, sizeof(pi));
	if (!NT_SUCCESS(st))
		return st;
	memset(&pi, 0, sizeof(pi));
	pi.UniqueProcessId = gb_ps_process_id(proc);
	pi.InheritedFromUniqueProcessId = (HANDLE)(uintptr_t)
		READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_inherited_from_unique_process_id));
	pi.CreateTime.QuadPart = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_create_time));
	pi.BasePriority = READ_ONCE(*(s8 *)gb_ps_field(proc, l->kprocess_base_priority));
	pi.SessionId = gb_ps_process_session_id(proc);
	pi.HandleCount = gb_ob_process_handle_count(proc);
	if (s->extended)
		pi.UniqueProcessKey = (uintptr_t)pi.UniqueProcessId;

	if (system) {
		st = gb_ps_append_kernel_threads(s, &pi);
		if (!NT_SUCCESS(st))
			return st;
	}
	/* A reference to the previous thread is held until next. */
	thread = system ? NULL : gb_ps_next_thread(proc, NULL);
	while (thread) {
		PETHREAD next;

		st = gb_ps_append_thread(s, &pi, thread);
		next = NT_SUCCESS(st) ? gb_ps_next_thread(proc, thread) : NULL;
		gb_ps_dereference(thread);
		if (!NT_SUCCESS(st))
			return st;
		thread = next;
	}
	if (!system && !pi.NumberOfThreads) {
		s->used = start;
		return STATUS_SUCCESS;
	}
	if (system)
		more.flags = GB_PROCESS_IS_SYSTEM;
	else
		gb_ps_fill_usage(&pi, &more, proc);
	more.sequence_number = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number));
	st = gb_ps_append(s, &more, sizeof(more));
	if (NT_SUCCESS(st) && chars) {
		pi.ImageName.Length = chars * sizeof(WCHAR);
		pi.ImageName.MaximumLength = pi.ImageName.Length + sizeof(WCHAR);
		pi.ImageName.Buffer = (WCHAR *)(s->base + s->used);
		st = gb_ps_append(s, name->utf16, pi.ImageName.MaximumLength);
	}
	if (NT_SUCCESS(st) && s->used <= s->limit) {
		pi.NextEntryOffset = s->used - start;
		memcpy(s->data + start, &pi, sizeof(pi));
		s->last = start;
	}
	return st;
}

/* The initial Linux launcher may have no Windows identity. Only retain
 * a parent if it is also an NT process and predates this child.
 */
static void gb_ps_filter_parents(struct gb_ps_snapshot *s)
{
	u32 i = 0;

	while (i < s->used) {
		SYSTEM_PROCESS_INFORMATION *pi = (void *)(s->data + i);
		HANDLE parent = pi->InheritedFromUniqueProcessId;
		u32 j = 0;

		pi->InheritedFromUniqueProcessId = NULL;
		while (parent && j < s->used) {
			SYSTEM_PROCESS_INFORMATION *p = (void *)(s->data + j);

			if (j != i && p->UniqueProcessId == parent &&
			    p->CreateTime.QuadPart <= pi->CreateTime.QuadPart) {
				pi->InheritedFromUniqueProcessId = parent;
				break;
			}
			j += p->NextEntryOffset;
		}
		i += pi->NextEntryOffset;
	}
}

/* Windows 11 tells where threads begin only to a caller that may debug everything. */
static bool gb_ps_may_see_addresses(void)
{
	return gb_se_single_privilege_check(GB_SE_DEBUG_PRIVILEGE, gb_caller_mode());
}

static NTSTATUS gb_ps_collect_processes(struct gb_ps_snapshot *s)
{
	struct gb_ps_image_name *name;
	PEPROCESS prev = NULL;
	NTSTATUS st;

	name = kmalloc(sizeof(*name), GFP_KERNEL);
	if (!name)
		return STATUS_NO_MEMORY;
	s->open = gb_ps_may_see_addresses();
	st = gb_ps_append_idle(s);
	if (NT_SUCCESS(st))
		st = gb_ps_append_process(s, gb_ps_system_process(), name);
	while (NT_SUCCESS(st)) {
		PEPROCESS proc;

		rcu_read_lock();
		proc = gb_ps_next_process(prev);
		rcu_read_unlock();
		if (prev)
			gb_ps_dereference(prev);
		if (!proc)
			break;
		st = gb_ps_append_process(s, proc, name);
		if (!NT_SUCCESS(st)) {
			gb_ps_dereference(proc);
			break;
		}
		prev = proc;
		cond_resched();
	}
	kfree(name);
	if (!NT_SUCCESS(st))
		return st;
	if (s->used > s->limit)
		return STATUS_INFO_LENGTH_MISMATCH;
	gb_ps_filter_parents(s);
	((SYSTEM_PROCESS_INFORMATION *)(s->data + s->last))->NextEntryOffset = 0;
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_query_system_process_info(const u64 *a, bool extended)
{
	struct gb_ps_snapshot s = { .base = a[1], .limit = (u32)a[2], .extended = extended };
	NTSTATUS st = gb_ps_collect_processes(&s);

	if (NT_SUCCESS(st) || st == STATUS_INFO_LENGTH_MISMATCH) {
		NTSTATUS ret = gb_ps_write_u32_user(a[3], s.used);

		if (!NT_SUCCESS(ret))
			st = ret;
	}
	if (NT_SUCCESS(st) && copy_to_user((void __user *)s.base, s.data, s.used))
		st = STATUS_ACCESS_VIOLATION;
	kvfree(s.data);
	return st;
}

NTSTATUS gb_ps_query_system_process_info_kernel(PVOID buf, ULONG len, PULONG ret_len, bool extended)
{
	struct gb_ps_snapshot s = {
		.base = (uintptr_t)buf, .limit = buf ? len : 0, .extended = extended,
	};
	NTSTATUS st = gb_ps_collect_processes(&s);

	if (ret_len && (NT_SUCCESS(st) || st == STATUS_INFO_LENGTH_MISMATCH))
		*ret_len = s.used;
	if (NT_SUCCESS(st))
		memcpy(buf, s.data, s.used);
	kvfree(s.data);
	return st;
}

/*
 * SystemBasicProcessInformation: who there is, and no more. EnumProcesses of Windows 11 uses it. An entry is as long as
 * its name needs, in steps of 8 bytes, and MaximumLength says so.
 */
struct gb_ps_basic {
	u32 next, pad;
	HANDLE id, parent;
	u64 sequence_number;
	UNICODE_STRING name;
};
static_assert(sizeof(struct gb_ps_basic) == 0x30);
#define GB_PS_NAME_STEP 8U

/* The process that this one says it comes from, if that is one of ours and older (see gb_ps_filter_parents) */
static HANDLE gb_ps_known_parent(PEPROCESS proc)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	HANDLE id = (HANDLE)(uintptr_t)READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_inherited_from_unique_process_id));
	PEPROCESS parent = id ? gb_ps_lookup_process(id) : NULL;
	bool known;

	if (!parent)
		return NULL;
	known = (parent == gb_ps_system_process() || READ_ONCE(*(u64 *)gb_ps_field(parent, l->eprocess_peb))) &&
		READ_ONCE(*(u64 *)gb_ps_field(parent, l->eprocess_create_time)) <=
			READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_create_time));
	gb_ps_dereference(parent);
	return known ? id : NULL;
}

static NTSTATUS gb_ps_append_basic(struct gb_ps_snapshot *s, PEPROCESS proc, struct gb_ps_image_name *name)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	const int chars = gb_ps_listed_name(proc, name);
	const u32 start = s->used;
	struct gb_ps_basic e = { };
	NTSTATUS st;

	if (chars < 0)
		return STATUS_SUCCESS;
	e.id = gb_ps_process_id(proc);
	e.parent = gb_ps_known_parent(proc);
	e.sequence_number = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number));
	e.name.Length = chars * sizeof(WCHAR);
	e.name.MaximumLength = ALIGN(e.name.Length + sizeof(WCHAR), GB_PS_NAME_STEP);
	e.name.Buffer = (WCHAR *)(s->base + start + sizeof(e));
	e.next = sizeof(e) + e.name.MaximumLength;
	memset(name->utf16 + chars, 0, min_t(size_t, sizeof(name->utf16), e.name.MaximumLength) - e.name.Length);
	st = gb_ps_append(s, &e, sizeof(e));
	if (NT_SUCCESS(st))
		st = gb_ps_append(s, name->utf16, e.name.MaximumLength);
	if (NT_SUCCESS(st) && s->used <= s->limit)
		s->last = start;
	return st;
}

NTSTATUS gb_ps_query_basic_processes(const u64 *a)
{
	struct gb_ps_snapshot s = { .base = a[1], .limit = (u32)a[2] };
	struct gb_ps_image_name *name = kmalloc(sizeof(*name), GFP_KERNEL);
	struct gb_ps_basic idle = { .next = sizeof(idle) };
	PEPROCESS proc = NULL, prev;
	NTSTATUS st, ret;

	if (!name)
		return STATUS_NO_MEMORY;
	st = gb_ps_append(&s, &idle, sizeof(idle));
	if (NT_SUCCESS(st))
		st = gb_ps_append_basic(&s, gb_ps_system_process(), name);
	while (NT_SUCCESS(st)) {
		prev = proc;
		rcu_read_lock();
		proc = gb_ps_next_process(prev);
		rcu_read_unlock();
		if (prev)
			gb_ps_dereference(prev);
		if (!proc)
			break;
		st = gb_ps_append_basic(&s, proc, name);
	}
	if (proc)
		gb_ps_dereference(proc);
	kfree(name);
	if (NT_SUCCESS(st)) {
		ret = gb_ps_write_u32_user(a[3], s.used);
		if (!NT_SUCCESS(ret))
			st = ret;
		else if (s.used > s.limit)
			st = STATUS_INFO_LENGTH_MISMATCH;
	}
	if (NT_SUCCESS(st)) {
		((struct gb_ps_basic *)(s.data + s.last))->next = 0;
		if (copy_to_user((void __user *)s.base, s.data, s.used))
			st = STATUS_ACCESS_VIOLATION;
	}
	kvfree(s.data);
	return st;
}

static NTSTATUS gb_ps_put_fixed_info(u64 buf_ptr, u32 buf_len, u64 ret_ptr,
				     const void *data, u32 data_len)
{
	/* Windows does not tell the right size. */
	if (buf_len != data_len)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!buf_ptr || copy_to_user((void __user *)(uintptr_t)buf_ptr, data, data_len))
		return STATUS_ACCESS_VIOLATION;
	return gb_ps_write_u32_user(ret_ptr, data_len);
}

static NTSTATUS gb_ps_resolve_process_handle(HANDLE h, PEPROCESS *out_proc,
					     ACCESS_MASK *out_access, bool *need_deref)
{
	PVOID obj = NULL;
	ACCESS_MASK granted = GB_PROCESS_ALL_ACCESS;
	NTSTATUS st;

	*need_deref = false;
	if (h == GB_CURRENT_PROCESS_HANDLE) {
		*out_proc = gb_ps_current_process();
		if (!*out_proc)
			return STATUS_INVALID_HANDLE;
		if (out_access)
			*out_access = GB_PROCESS_ALL_ACCESS;
		return STATUS_SUCCESS;
	}
	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_ps_process_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	*out_proc = obj;
	if (out_access)
		*out_access = gb_caller_is_kernel() ? GB_PROCESS_ALL_ACCESS : granted;
	*need_deref = true;
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_reference_parent(HANDLE parent, PEPROCESS *out)
{
	ACCESS_MASK granted;
	bool referenced;
	NTSTATUS st = gb_ps_resolve_process_handle(parent ?: GB_CURRENT_PROCESS_HANDLE, out, &granted, &referenced);

	if (!NT_SUCCESS(st))
		return st;
	if (!referenced && !gb_ps_reference(*out))
		return STATUS_PROCESS_IS_TERMINATING;
	if (!(granted & GB_PROCESS_CREATE_PROCESS))
		st = STATUS_ACCESS_DENIED;
	else if (gb_ps_has_ended(*out))
		st = STATUS_PROCESS_IS_TERMINATING;
	if (!NT_SUCCESS(st)) {
		gb_ps_dereference(*out);
		*out = NULL;
	}
	return st;
}

NTSTATUS gb_ps_resolve_thread_handle(HANDLE h, PETHREAD *out_thread, ACCESS_MASK *out_access, bool *need_deref)
{
	PVOID obj = NULL;
	ACCESS_MASK granted = GB_THREAD_ALL_ACCESS;
	NTSTATUS st;

	*need_deref = false;
	if (h == GB_CURRENT_THREAD_HANDLE) {
		*out_thread = gb_ps_current_thread();
		if (!*out_thread)
			return STATUS_INVALID_HANDLE;
		if (out_access)
			*out_access = GB_THREAD_ALL_ACCESS;
		return STATUS_SUCCESS;
	}
	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_ps_thread_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	*out_thread = obj;
	if (out_access)
		*out_access = gb_caller_is_kernel() ? GB_THREAD_ALL_ACCESS : granted;
	*need_deref = true;
	return STATUS_SUCCESS;
}

/* ---- Protected processes ---- */

#define GB_PS_PROTECTION_TYPE   0x07U /* 1: light, 2: full */
#define GB_PS_PROTECTION_AUDIT  0x08U
#define GB_PS_PROTECTION_FULL   2U
#define GB_PS_MAXIMUM_ALLOWED   0x02000000U

/*
 * What a signer is protected from (ntoskrnl!RtlProtectedAccess2 of Windows 11): the signers it
 * may open itself, one bit each, and the rights nobody below it gets, to the process and to its
 * threads.
 */
static const struct {
	u32 dominates;
	u32 process;
	u32 thread;
} gb_ps_protected_access[] = {
	{ 0x000, 0x00000, 0x00000 }, /* none */
	{ 0x002, 0xfc7fe, 0xfe3fd }, /* Authenticode */
	{ 0x004, 0xfc7fe, 0xfe3fd }, /* CodeGen */
	{ 0x108, 0xfc7ff, 0xfe3ff }, /* Antimalware */
	{ 0x110, 0xfc7ff, 0xfe3ff }, /* Lsa */
	{ 0x13e, 0xfc6fe, 0xfe3fd }, /* Windows */
	{ 0x17e, 0xfc7ff, 0xfe3ff }, /* WinTcb */
	{ 0x1fe, 0xfefff, 0xff7ff }, /* WinSystem */
	{ 0x000, 0xfc6fe, 0xfe3fd }, /* App */
};

bool gb_ps_valid_protection(u32 protection)
{
	const u32 type = protection & GB_PS_PROTECTION_TYPE, signer = protection >> 4;

	return type && type <= GB_PS_PROTECTION_FULL && !(protection & GB_PS_PROTECTION_AUDIT) &&
	       signer && signer < ARRAY_SIZE(gb_ps_protected_access);
}

void gb_ps_set_protection(PEPROCESS process, u8 protection)
{
	WRITE_ONCE(*(u8 *)gb_ps_field(process, gb_ps_layout.eprocess_protection), protection);
	gb_se_set_process_trust(process, protection);
}

/* The rights to the process or to its threads that its protection takes from the opener */
static u32 gb_ps_protected_rights(PEPROCESS opener, PEPROCESS target, bool thread)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	const u8 theirs = READ_ONCE(*(u8 *)gb_ps_field(target, l->eprocess_protection));
	const u8 own = READ_ONCE(*(u8 *)gb_ps_field(opener, l->eprocess_protection));
	const u32 signer = theirs >> 4;

	if (!(theirs & GB_PS_PROTECTION_TYPE) || opener == target ||
	    signer >= ARRAY_SIZE(gb_ps_protected_access))
		return 0;
	if ((own & GB_PS_PROTECTION_TYPE) >= (theirs & GB_PS_PROTECTION_TYPE) &&
	    own >> 4 < ARRAY_SIZE(gb_ps_protected_access) &&
	    gb_ps_protected_access[own >> 4].dominates & BIT(signer))
		return 0;
	return thread ? gb_ps_protected_access[signer].thread :
			gb_ps_protected_access[signer].process;
}

static bool gb_ps_is_maker(PEPROCESS opener, PEPROCESS target)
{
	const struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(target);

	return attrs && READ_ONCE(attrs->maker) == (u64)(uintptr_t)gb_ps_process_id(opener);
}

NTSTATUS gb_ps_check_protection(PEPROCESS opener, PEPROCESS target, ACCESS_MASK access, bool thread)
{
	u32 denied = gb_ps_protected_rights(opener, target, thread);

	if (!denied || gb_ps_is_maker(opener, target))
		return STATUS_SUCCESS;
	/* The process that started it may end it. */
	if (!thread && READ_ONCE(*(u64 *)gb_ps_field(target,
				 gb_ps_layout.eprocess_inherited_from_unique_process_id)) ==
		       (u64)(uintptr_t)gb_ps_process_id(opener))
		denied &= ~GB_PROCESS_TERMINATE;
	return access & (denied | GB_PS_MAXIMUM_ALLOWED) ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

/* ---- NtOpenProcess / NtOpenThread ---- */

#define GB_PS_NO_SUCH_RIGHTS 0x00E00000U /* standard rights that do not exist */

static NTSTATUS gb_ps_check_open(PEPROCESS target, ACCESS_MASK desired, ACCESS_MASK mapped, bool thread)
{
	if (!mapped || desired & GB_PS_NO_SUCH_RIGHTS)
		return STATUS_ACCESS_DENIED;
	return gb_ps_check_protection(gb_ps_current_process(), target, mapped, thread);
}

/* NtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES OA, PCLIENT_ID ClientId) */
NTSTATUS gb_svc_NtOpenProcess(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 cid_ptr = a[3];
	ULONG handle_attrs = 0;
	CLIENT_ID cid;
	PEPROCESS proc = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes & GB_OBJ_INHERIT;
	}
	if (!cid_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&cid, (const void __user *)(uintptr_t)cid_ptr, sizeof(cid)))
		return STATUS_ACCESS_VIOLATION;

	if (cid.UniqueProcess) {
		proc = gb_ps_lookup_process(cid.UniqueProcess);
	} else if (cid.UniqueThread) {
		PETHREAD thrd = gb_ps_lookup_thread(cid.UniqueThread);

		if (thrd) {
			proc = gb_ps_thread_process(thrd);
			if (proc && !gb_ps_reference(proc))
				proc = NULL;
			gb_ps_dereference(thrd);
		}
	}
	if (!proc)
		return STATUS_INVALID_CID;

	st = gb_ps_check_open(proc, desired, gb_ps_map_process_access(desired), false);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(proc, gb_ps_map_process_access(desired), handle_attrs, &h);
	gb_ps_dereference(proc);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ps_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/* NtOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES OA, PCLIENT_ID ClientId) */
NTSTATUS gb_svc_NtOpenThread(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 cid_ptr = a[3];
	ULONG handle_attrs = 0;
	CLIENT_ID cid;
	PETHREAD thrd = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes & GB_OBJ_INHERIT;
	}
	if (!cid_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&cid, (const void __user *)(uintptr_t)cid_ptr, sizeof(cid)))
		return STATUS_ACCESS_VIOLATION;
	if (!cid.UniqueThread)
		return STATUS_INVALID_CID;

	thrd = gb_ps_lookup_thread(cid.UniqueThread);
	if (!thrd)
		return STATUS_INVALID_CID;
	if (cid.UniqueProcess && gb_ps_thread_process_id(thrd) != cid.UniqueProcess) {
		gb_ps_dereference(thrd);
		return STATUS_INVALID_CID;
	}

	st = gb_ps_check_open(gb_ps_thread_process(thrd), desired, gb_ps_map_thread_access(desired), true);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(thrd, gb_ps_map_thread_access(desired), handle_attrs, &h);
	gb_ps_dereference(thrd);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ps_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/* ---- The end of NtCreateUserProcess ---- */

/*
 * The rights of the creator to its child. A protected process keeps its rights from the creator as from anybody else,
 * but who asks for as many as possible gets the others, and may always end the child and its thread. (Measured on
 * Windows 11 with sppsvc.exe and WerFaultSecure.exe.)
 */
static NTSTATUS gb_ps_creator_handle(PEPROCESS child, PVOID object, ACCESS_MASK desired, u64 oa_ptr, HANDLE *handle)
{
	const bool thread = object != child;
	const u32 denied = gb_ps_protected_rights(gb_ps_current_process(), child, thread) & ~GB_PROCESS_TERMINATE;
	u32 access = thread ? gb_ps_map_thread_access(desired) : gb_ps_map_process_access(desired);
	OBJECT_ATTRIBUTES oa = {};

	if (oa_ptr && copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	if (desired & GB_MAXIMUM_ALLOWED)
		access &= ~denied;
	else if (access & denied)
		return STATUS_ACCESS_DENIED;
	return gb_ob_create_handle(object, access, oa.Attributes & GB_OBJ_INHERIT, handle);
}

NTSTATUS gb_ps_finish_child(u32 pid, struct gb_child_handles *handles)
{
	HANDLE id = gb_ps_encode_cid(pid), process = NULL, thread = NULL;
	PEPROCESS child = gb_ps_lookup_process(id);
	PETHREAD first = gb_ps_lookup_thread(id);
	NTSTATUS st = STATUS_INVALID_CID;

	if (!child || !first)
		goto done;
	st = STATUS_ACCESS_DENIED;
	if (!gb_ps_is_maker(gb_ps_current_process(), child))
		goto done;
	st = gb_ps_creator_handle(child, child, handles->process_access, handles->process_attributes, &process);
	if (NT_SUCCESS(st))
		st = gb_ps_creator_handle(child, first, handles->thread_access, handles->thread_attributes, &thread);
	if (!NT_SUCCESS(st)) {
		if (process)
			gb_ob_close_handle(process);
		goto done;
	}
	WRITE_ONCE(gb_ps_process_attrs(child)->maker, 0);
	handles->process = (u64)(uintptr_t)process;
	handles->thread = (u64)(uintptr_t)thread;
done:
	if (first)
		gb_ps_dereference(first);
	if (child)
		gb_ps_dereference(child);
	return st;
}

/* ---- NtCreateThreadEx ---- */

#define GB_STATUS_INVALID_PARAMETER_7 ((NTSTATUS)0xC00000F5L)
#define GB_CREATE_SUSPENDED           0x00000001U
/* not attached to the DLLs, hidden from debuggers, loader worker, no loader start, not frozen with its process */
#define GB_THREAD_CREATE_FLAGS        0x0000007FU
#define GB_PS_ATTRIBUTE_CLIENT_ID     0x10003U
#define GB_PS_ATTRIBUTE_TEB_ADDRESS   0x10004U
#define GB_PS_ATTRIBUTES              32U

struct gb_ps_attribute {
	u64 id, size, value, used;
};

/* Tells the creator who the new thread is, if it asked. */
static NTSTATUS gb_ps_answer_thread_attributes(u64 list, PETHREAD thread)
{
	const CLIENT_ID cid = { .UniqueProcess = gb_ps_thread_process_id(thread), .UniqueThread = gb_ps_thread_id(thread) };
	const u64 teb = READ_ONCE(*(u64 *)gb_ps_field(thread, gb_ps_layout.kthread_teb));
	u64 total, count, i;

	if (!list)
		return STATUS_SUCCESS;
	if (get_user(total, (const u64 __user *)(uintptr_t)list))
		return STATUS_ACCESS_VIOLATION;
	count = total < sizeof(total) ? 0 : (total - sizeof(total)) / sizeof(struct gb_ps_attribute);
	for (i = 0; i < min_t(u64, count, GB_PS_ATTRIBUTES); i++) {
		struct gb_ps_attribute attribute;
		const void *from;
		u64 size;

		if (copy_from_user(&attribute, (const void __user *)(uintptr_t)(list + sizeof(total) + i * sizeof(attribute)),
				   sizeof(attribute)))
			return STATUS_ACCESS_VIOLATION;
		if (attribute.id == GB_PS_ATTRIBUTE_CLIENT_ID) {
			from = &cid;
			size = sizeof(cid);
		} else if (attribute.id == GB_PS_ATTRIBUTE_TEB_ADDRESS) {
			from = &teb;
			size = sizeof(teb);
		} else {
			continue;
		}
		if (attribute.size < size)
			return STATUS_INVALID_PARAMETER;
		if (copy_to_user((void __user *)(uintptr_t)attribute.value, from, size) ||
		    (attribute.used && put_user(size, (u64 __user *)(uintptr_t)attribute.used)))
			return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/*
 * NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE ProcessHandle, PVOID StartRoutine,
 *		    PVOID Argument, ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize,
 *		    PPS_ATTRIBUTE_LIST)
 * Answers for all; the loader itself creates the threads of its own process (STATUS_NOT_IMPLEMENTED).
 */
NTSTATUS gb_svc_NtCreateThreadEx(const u64 *a)
{
	const struct gb_thread_entry entry = { .routine = a[4], .argument = a[5], .stack_commit = a[8], .stack_reserve = a[9] };
	const u32 desired = gb_ps_map_thread_access((u32)a[1]), create = (u32)a[6];
	ULONG attributes = 0;
	PEPROCESS process;
	ACCESS_MASK granted;
	PETHREAD thread;
	HANDLE h = NULL;
	bool referenced;
	NTSTATUS st;

	if (create & ~GB_THREAD_CREATE_FLAGS)
		return GB_STATUS_INVALID_PARAMETER_7;
	if (a[2]) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)a[2], sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		attributes = oa.Attributes & GB_OBJ_INHERIT;
	}
	st = gb_ps_write_handle_user(a[0], NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ps_resolve_process_handle((HANDLE)(uintptr_t)a[3], &process, &granted, &referenced);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_PROCESS_CREATE_THREAD) || !desired)
		st = STATUS_ACCESS_DENIED;
	else if (process == gb_ps_current_process())
		st = STATUS_NOT_IMPLEMENTED;
	else
		st = gb_thread_start(process, &entry, &thread);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_ob_create_handle(thread, desired, attributes, &h);
	if (NT_SUCCESS(st)) {
		st = gb_ps_answer_thread_attributes(a[10], thread);
		if (NT_SUCCESS(st))
			st = gb_ps_write_handle_user(a[0], h);
		if (!NT_SUCCESS(st))
			gb_ob_close_handle(h);
	}
	if (!NT_SUCCESS(st))
		gb_ps_cancel_start(thread);
	else if (!(create & GB_CREATE_SUSPENDED))
		(void)gb_ps_adjust_suspend_count(thread, false, NULL);
	gb_ps_dereference(thread);
out:
	if (referenced)
		gb_ob_dereference(process);
	return st;
}

/* ---- NtTerminateProcess / NtTerminateThread ---- */

static NTSTATUS gb_ps_self_exit(u64 *a, enum gb_ps_exit_request request)
{
	NTSTATUS status = (NTSTATUS)(u32)a[1], st;
	u32 action = GB_TERMINATE_RETURN;

	st = gb_ps_terminate_self(request, &status, &action);
	if (NT_SUCCESS(st) && action == GB_TERMINATE_EXIT_THREAD)
		gb_file_thread_ends(gb_ps_current_thread());
	if (NT_SUCCESS(st)) {
		a[GB_TERMINATE_ACTION_INDEX] = action;
		a[GB_TERMINATE_STATUS_INDEX] = (u32)status;
	}
	return st;
}

/* NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) */
NTSTATUS gb_svc_NtTerminateProcess(u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	PEPROCESS proc;
	ACCESS_MASK granted;
	bool deref;
	NTSTATUS st;

	if (!proc_h)
		return gb_ps_self_exit(a, GB_PS_EXIT_PROCESS_IMPLICIT);
	if (proc_h == GB_CURRENT_PROCESS_HANDLE)
		return gb_ps_self_exit(a, GB_PS_EXIT_PROCESS);

	st = gb_ps_resolve_process_handle(proc_h, &proc, &granted, &deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_PROCESS_TERMINATE))
		st = STATUS_ACCESS_DENIED;
	else if (proc == gb_ps_thread_process(gb_ps_current_thread()))
		st = gb_ps_self_exit(a, GB_PS_EXIT_PROCESS);
	else
		st = gb_ps_terminate_process(proc, (NTSTATUS)(u32)a[1]);
	if (deref)
		gb_ps_dereference(proc);
	return st;
}

NTSTATUS gb_svc_NtTerminateThread(u64 *a)
{
	HANDLE thread_h = (HANDLE)(uintptr_t)a[0];
	PETHREAD thread;
	ACCESS_MASK granted;
	bool deref;
	NTSTATUS st;

	if (!thread_h)
		return gb_ps_self_exit(a, GB_PS_EXIT_THREAD_IMPLICIT);
	st = gb_ps_resolve_thread_handle(thread_h, &thread, &granted, &deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_THREAD_TERMINATE))
		st = STATUS_ACCESS_DENIED;
	else if (thread == gb_ps_current_thread())
		st = gb_ps_self_exit(a, GB_PS_EXIT_THREAD);
	else
		st = gb_ps_has_ended(thread) ? STATUS_THREAD_IS_TERMINATING : gb_pause_end(thread, (NTSTATUS)(u32)a[1]);
	if (deref)
		gb_ps_dereference(thread);
	return st;
}

/* ---- NtQueryInformationProcess / NtSetInformationProcess ---- */

#define GB_PS_PATH_CHARS 1024

/* The program file as UTF-16, as a path of the volume or of its drive. The caller frees it. */
WCHAR *gb_ps_image_path(PEPROCESS proc, bool win32_fmt, u32 *chars)
{
	char *raw = kmalloc(GB_PS_PATH_CHARS, GFP_KERNEL), *formatted = kmalloc(GB_PS_PATH_CHARS, GFP_KERNEL);
	WCHAR *wide = kcalloc(GB_PS_PATH_CHARS + 1, sizeof(WCHAR), GFP_KERNEL);
	size_t i;
	int n = 0;

	if (!raw || !formatted || !wide)
		goto out;
	(void)gb_ps_copy_process_image_path(proc, raw, GB_PS_PATH_CHARS);
	if (!(win32_fmt ? gb_volume_dos_path(raw, formatted, GB_PS_PATH_CHARS) :
			  gb_volume_device_path(raw, formatted, GB_PS_PATH_CHARS)))
		strscpy(formatted, raw, GB_PS_PATH_CHARS);
	for (i = 0; formatted[i]; i++)
		if (formatted[i] == '/')
			formatted[i] = '\\';
	n = utf8s_to_utf16s(formatted, i, UTF16_LITTLE_ENDIAN, (wchar_t *)wide, GB_PS_PATH_CHARS);
out:
	kfree(raw);
	kfree(formatted);
	if (n <= 0) {
		kfree(wide);
		return NULL;
	}
	*chars = n;
	return wide;
}

static NTSTATUS gb_ps_query_image_name(PEPROCESS proc, bool win32_fmt,
				       u64 buf_ptr, u32 buf_len, u64 ret_ptr)
{
	u32 chars, bytes, needed;
	UNICODE_STRING us;
	WCHAR *name;
	NTSTATUS st;

	name = gb_ps_image_path(proc, win32_fmt, &chars);
	if (!name)
		return STATUS_NOT_IMPLEMENTED;
	bytes = chars * sizeof(WCHAR);
	needed = sizeof(us) + bytes + sizeof(WCHAR);
	us.Length = (USHORT)bytes;
	us.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
	us.Buffer = (WCHAR *)(uintptr_t)(buf_ptr + sizeof(us));
	st = gb_ps_write_u32_user(ret_ptr, needed);
	if (NT_SUCCESS(st) && buf_len < needed)
		st = STATUS_INFO_LENGTH_MISMATCH;
	if (NT_SUCCESS(st) &&
	    (!buf_ptr || copy_to_user(u64_to_user_ptr(buf_ptr), &us, sizeof(us)) ||
	     copy_to_user(u64_to_user_ptr(buf_ptr + sizeof(us)), name, bytes + sizeof(WCHAR))))
		st = STATUS_ACCESS_VIOLATION;
	kfree(name);
	return st;
}

/*
 * SystemProcessIdInformation: the program file of a process by its number, without the right to open it. Task
 * Manager asks this way. The answers to wrong questions are those of Windows 11.
 */
NTSTATUS gb_ps_query_name_by_id(const u64 *a)
{
	struct {
		u64 process;
		UNICODE_STRING name;
	} ask;
	PEPROCESS proc;
	WCHAR *name = NULL;
	u32 chars = 0, bytes;
	NTSTATUS st;

	if ((u32)a[2] != sizeof(ask)) {
		st = gb_ps_write_u32_user(a[3], sizeof(ask));
		return NT_SUCCESS(st) ? STATUS_INFO_LENGTH_MISMATCH : st;
	}
	if (copy_from_user(&ask, u64_to_user_ptr(a[1]), sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.name.Length || ask.name.MaximumLength % sizeof(WCHAR))
		return STATUS_INVALID_PARAMETER;
	proc = gb_ps_lookup_process((HANDLE)(uintptr_t)(ask.process & ~3ULL));
	if (!proc)
		return STATUS_INVALID_CID;
	if (proc != gb_ps_system_process()) {
		if (READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_peb)))
			name = gb_ps_image_path(proc, false, &chars);
		if (!name) { /* a program of Linux */
			gb_ps_dereference(proc);
			return STATUS_INVALID_CID;
		}
	}
	gb_ps_dereference(proc);

	bytes = chars * sizeof(WCHAR);
	st = STATUS_SUCCESS;
	if (name && ask.name.MaximumLength < bytes + sizeof(WCHAR))
		st = STATUS_INFO_LENGTH_MISMATCH;
	else
		ask.name.Length = (USHORT)bytes;
	ask.name.MaximumLength = (USHORT)(name ? bytes + sizeof(WCHAR) : 0);
	if (copy_to_user(u64_to_user_ptr(a[1]), &ask, sizeof(ask)) || !NT_SUCCESS(gb_ps_write_u32_user(a[3], sizeof(ask))) ||
	    (NT_SUCCESS(st) && name && copy_to_user((void __user *)ask.name.Buffer, name, bytes + sizeof(WCHAR))))
		st = STATUS_ACCESS_VIOLATION;
	kfree(name);
	return st;
}

u64 gb_ps_entry_point(const void *image_info)
{
	return ((const struct gb_section_image_info_u *)image_info)->transfer_address;
}

/* Read once in the registering image's own mm. Use checked user copies
 * and the supplied mapping extent, never a remote PEB or a forced read.
 * Synthetic test registrations without PE data still have a process, but
 * do not acquire image metadata.
 */
bool gb_ps_capture_image_info(u64 image_base, u32 image_size, void *out_64)
{
	struct gb_section_image_info_u info = { };
	u8 dos[0x40], nthdr[0x88];
	u32 pe_off, entry_rva;
	u16 magic, subsys, optional;

	BUILD_BUG_ON(sizeof(info) != 0x40);
	if (!image_base || image_base >= TASK_SIZE_MAX || image_size > TASK_SIZE_MAX - image_base ||
	    image_size < sizeof(dos) + sizeof(nthdr) ||
	    copy_from_user(dos, (const void __user *)(uintptr_t)image_base, sizeof(dos)) ||
	    dos[0] != 'M' || dos[1] != 'Z')
		return false;
	memcpy(&pe_off, dos + 0x3c, sizeof(pe_off));
	if (pe_off < sizeof(dos) || pe_off > image_size - sizeof(nthdr) ||
	    copy_from_user(nthdr, (const void __user *)(uintptr_t)(image_base + pe_off), sizeof(nthdr)) ||
	    memcmp(nthdr, "PE\0\0", 4))
		return false;
	memcpy(&optional, nthdr + 0x14, sizeof(optional));
	if (optional < sizeof(nthdr) - 0x18 || optional > image_size - pe_off - 0x18)
		return false;
	memcpy(&info.machine, nthdr + 0x04, 2);
	memcpy(&info.image_characteristics, nthdr + 0x16, 2);
	memcpy(&magic, nthdr + 0x18, 2);
	memcpy(&entry_rva, nthdr + 0x18 + 0x10, 4);
	if (entry_rva >= image_size)
		return false;
	if (entry_rva)
		info.transfer_address = image_base + entry_rva;
	memcpy(&info.major_os_version, nthdr + 0x18 + 0x28, 2);
	memcpy(&info.minor_os_version, nthdr + 0x18 + 0x2a, 2);
	memcpy(&info.subsystem_major_version, nthdr + 0x18 + 0x30, 2);
	memcpy(&info.subsystem_minor_version, nthdr + 0x18 + 0x32, 2);
	memcpy(&info.image_file_size, nthdr + 0x18 + 0x38, 4);
	memcpy(&info.check_sum, nthdr + 0x18 + 0x40, 4);
	memcpy(&subsys, nthdr + 0x18 + 0x44, 2);
	info.subsystem_type = subsys;
	memcpy(&info.dll_characteristics, nthdr + 0x18 + 0x46, 2);
	info.image_contains_code = !!memchr_inv(nthdr + 0x1c, 0, 4);
	if (magic == 0x020bU) {
		memcpy(&info.maximum_stack_size,
		       nthdr + 0x18 + 0x48, 8);
		memcpy(&info.committed_stack_size,
		       nthdr + 0x18 + 0x50, 8);
		memcpy(&info.loader_flags,
		       nthdr + 0x18 + 0x68, 4);
	} else if (magic == 0x010bU) {
		u32 stk_res = 0, stk_com = 0;

		memcpy(&stk_res, nthdr + 0x18 + 0x48, 4);
		memcpy(&stk_com, nthdr + 0x18 + 0x4c, 4);
		info.maximum_stack_size = stk_res;
		info.committed_stack_size = stk_com;
		memcpy(&info.loader_flags,
		       nthdr + 0x18 + 0x58, 4);
	}
	if (!info.machine || (magic != 0x020b && magic != 0x010b) ||
	    !info.image_file_size || info.image_file_size > image_size)
		return false;
	memcpy(out_64, &info, sizeof(info));
	return true;
}

static NTSTATUS gb_ps_query_image_info(PEPROCESS proc, u64 buf_ptr, u32 buf_len, u64 ret_ptr)
{
	struct gb_section_image_info_u info;
	NTSTATUS st;

	st = gb_ps_fill_image_info(proc, &info);
	if (!NT_SUCCESS(st))
		return st;
	return gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &info, sizeof(info));
}

/* x64 PEB -> RTL_USER_PROCESS_PARAMETERS -> CommandLine ABI offsets. */
#define GB_PEB_PROCESS_PARAMETERS_OFF      0x20U
#define GB_PROC_PARAMS_FLAGS_OFF           0x08U
#define GB_PROC_PARAMS_COMMAND_LINE_OFF    0x70U
#define GB_PROC_PARAMS_HDR_SIZE            0x80U
#define GB_RTL_USER_PROC_PARAMS_NORMALIZED 0x00000001U

struct gb_unicode_string64_u {
	u16 length;
	u16 maximum_length;
	u32 _pad;
	u64 buffer;
};

static_assert(sizeof(struct gb_unicode_string64_u) == 16);
static_assert(sizeof(UNICODE_STRING) == 16);
static_assert(offsetof(UNICODE_STRING, Buffer) == 8);

/* Keep the 512-byte scratch name off the caller's stack frame. */
static noinline bool gb_ps_is_registered_target(struct task_struct *task)
{
	char image[GLASSBONE_MAX_WIN_PATH];

	return gb_nt_registered_image(task, image, sizeof(image));
}

/* Bounded chunked read from a pinned target process address space. */
static NTSTATUS gb_ps_read_remote_exact(struct gb_ps_vm_target *target,
					u64 remote_addr, void *dst, size_t len)
{
	size_t done = 0;

	if (!len)
		return STATUS_SUCCESS;
	if (!remote_addr || remote_addr >= TASK_SIZE_MAX || len > TASK_SIZE_MAX - remote_addr)
		return STATUS_PARTIAL_COPY;
	while (done < len) {
		size_t chunk = min_t(size_t, len - done, PAGE_SIZE);
		int n = gb_ps_access_vm_target(target, (unsigned long)(remote_addr + done),
					       (u8 *)dst + done, (int)chunk, false);

		if (n <= 0)
			return STATUS_PARTIAL_COPY;
		done += (size_t)n;
		if ((size_t)n < chunk)
			return STATUS_PARTIAL_COPY;
	}
	return STATUS_SUCCESS;
}

/* ProcessCommandLineInformation (class 60): read the live UTF-16LE counted
 * CommandLine from the registered NT target's PEB->ProcessParameters, never
 * from Linux /proc, host argv, or registration strings.
 */
NTSTATUS gb_ps_read_process(PEPROCESS process, u64 address, void *to, size_t size)
{
	struct gb_ps_vm_target target;
	NTSTATUS st = gb_ps_get_vm_target(process, &target);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_ps_is_registered_target(target.task) ? gb_ps_read_remote_exact(&target, address, to, size) :
						       STATUS_ACCESS_DENIED;
	gb_ps_put_vm_target(&target);
	return st;
}

static NTSTATUS gb_ps_query_command_line(PEPROCESS proc, ACCESS_MASK granted, bool need_deref,
					 u64 buf_ptr, u32 buf_len, u64 ret_ptr)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	struct gb_ps_vm_target target;
	struct gb_unicode_string64_u cmd;
	UNICODE_STRING us;
	u8 hdr[GB_PROC_PARAMS_HDR_SIZE];
	u8 *out = NULL;
	u64 peb, params_ptr_addr, params_addr = 0, cmd_addr = 0, user_end = 0;
	u32 params_flags, needed = 0;
	u16 out_max = 0;
	NTSTATUS st;

	if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED)) ||
	    (!need_deref && proc != gb_ps_thread_process(gb_ps_current_thread())))
		return STATUS_ACCESS_DENIED;
	if (gb_ps_has_ended(proc))
		return STATUS_PROCESS_IS_TERMINATING;

	st = gb_ps_get_vm_target(proc, &target);
	if (!NT_SUCCESS(st))
		return st;

	if (!gb_ps_is_registered_target(target.task)) {
		st = STATUS_ACCESS_DENIED;
		goto put_target;
	}
	peb = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_peb));
	if (!peb) {
		st = STATUS_ACCESS_DENIED;
		goto put_target;
	}
	if (check_add_overflow(peb, (u64)GB_PEB_PROCESS_PARAMETERS_OFF, &params_ptr_addr)) {
		st = STATUS_PARTIAL_COPY;
		goto put_target;
	}
	st = gb_ps_read_remote_exact(&target, params_ptr_addr,
				     &params_addr, sizeof(params_addr));
	if (!NT_SUCCESS(st)) {
		if (gb_ps_has_ended(proc))
			st = STATUS_PROCESS_IS_TERMINATING;
		goto put_target;
	}
	if (!params_addr) {
		st = STATUS_UNSUCCESSFUL;
		goto put_target;
	}
	st = gb_ps_read_remote_exact(&target, params_addr, hdr, sizeof(hdr));
	if (!NT_SUCCESS(st)) {
		if (gb_ps_has_ended(proc))
			st = STATUS_PROCESS_IS_TERMINATING;
		goto put_target;
	}

	memcpy(&params_flags, hdr + GB_PROC_PARAMS_FLAGS_OFF, sizeof(params_flags));
	memcpy(&cmd, hdr + GB_PROC_PARAMS_COMMAND_LINE_OFF, sizeof(cmd));
	if ((cmd.length & 1U) || cmd.length > cmd.maximum_length) {
		st = STATUS_UNSUCCESSFUL;
		goto put_target;
	}
	if (check_add_overflow(cmd.length, (u16)sizeof(WCHAR), &out_max) ||
	    check_add_overflow((u32)sizeof(UNICODE_STRING), (u32)out_max, &needed)) {
		st = STATUS_INTEGER_OVERFLOW;
		goto put_target;
	}
	if (cmd.length > 0) {
		if (!cmd.buffer) {
			st = STATUS_UNSUCCESSFUL;
			goto put_target;
		}
		if (params_flags & GB_RTL_USER_PROC_PARAMS_NORMALIZED) {
			cmd_addr = cmd.buffer;
		} else if (check_add_overflow(params_addr, cmd.buffer, &cmd_addr)) {
			st = STATUS_PARTIAL_COPY;
			goto put_target;
		}
	}

	out = kvmalloc(needed, GFP_KERNEL_ACCOUNT);
	if (!out) {
		st = STATUS_NO_MEMORY;
		goto put_target;
	}
	memset(out, 0, sizeof(UNICODE_STRING));
	if (cmd.length > 0) {
		st = gb_ps_read_remote_exact(&target, cmd_addr,
					     out + sizeof(UNICODE_STRING), cmd.length);
		if (!NT_SUCCESS(st)) {
			if (gb_ps_has_ended(proc))
				st = STATUS_PROCESS_IS_TERMINATING;
			goto put_target;
		}
	}
	memset(out + sizeof(UNICODE_STRING) + cmd.length, 0, sizeof(WCHAR));
	if (!gb_ps_is_registered_target(target.task)) {
		st = gb_ps_has_ended(proc) ? STATUS_PROCESS_IS_TERMINATING : STATUS_ACCESS_DENIED;
		goto put_target;
	}

	/* Drop target task/mm pins before touching caller output memory. */
	gb_ps_put_vm_target(&target);

	if (buf_len >= needed &&
	    (!buf_ptr || check_add_overflow(buf_ptr, (u64)buf_len - 1, &user_end) ||
	     !access_ok((void __user *)(uintptr_t)buf_ptr, buf_len))) {
		st = STATUS_ACCESS_VIOLATION;
		goto free_out;
	}
	st = gb_ps_write_u32_user(ret_ptr, needed);
	if (!NT_SUCCESS(st))
		goto free_out;
	if (buf_len < needed) {
		st = STATUS_INFO_LENGTH_MISMATCH;
		goto free_out;
	}

	memset(&us, 0, sizeof(us));
	us.Length = cmd.length;
	us.MaximumLength = out_max;
	us.Buffer = (WCHAR *)(uintptr_t)(buf_ptr + sizeof(UNICODE_STRING));
	memcpy(out, &us, sizeof(us));

	st = copy_to_user((void __user *)(uintptr_t)buf_ptr, out, needed) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	goto free_out;

put_target:
	gb_ps_put_vm_target(&target);
free_out:
	kvfree(out);
	return st;
}

#define GB_FILE_EXECUTE 0x00000020U

/*
 * ProcessImageFileMapping: a question, whether the process was started from the file whose handle the buffer
 * holds. Appinfo makes sure with it that the program it has started is the one that was allowed to.
 */
static NTSTATUS gb_ps_query_image_file(HANDLE proc_h, u64 buf_ptr, u32 buf_len, u64 ret_ptr)
{
	PVOID file = NULL;
	ACCESS_MASK granted;
	PEPROCESS proc;
	struct file *filp;
	bool need_deref;
	NTSTATUS st;
	u64 file_h;

	if (buf_len != sizeof(file_h))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&file_h, (const void __user *)(uintptr_t)buf_ptr, sizeof(file_h)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ps_resolve_process_handle(proc_h, &proc, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_PROCESS_QUERY)) { /* the limited right does not do */
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)file_h, gb_io_file_object_type, GB_FILE_EXECUTE, &file);
	if (!NT_SUCCESS(st))
		goto out;
	filp = gb_file_ref_object_filp(file, NULL);
	st = filp && gb_nt_process_runs_file(proc, filp) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	if (filp)
		fput(filp);
	gb_ob_dereference(file);
	if (NT_SUCCESS(st))
		st = gb_ps_write_u32_user(ret_ptr, 0);
out:
	if (need_deref)
		gb_ps_dereference(proc);
	return st;
}

/* NtQueryInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryInformationProcess(const u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	const struct gb_ps_layout *l = &gb_ps_layout;
	PEPROCESS proc = NULL;
	ACCESS_MASK granted;
	bool need_deref = false;
	NTSTATUS st;

	if (info_class == GB_PROC_INFO_IMAGE_FILE_MAPPING)
		return gb_ps_query_image_file(proc_h, buf_ptr, buf_len, ret_ptr);
	st = gb_ps_resolve_process_handle(proc_h, &proc, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;

	switch (info_class) {
	case GB_PROC_INFO_MITIGATION_POLICY: {
		u32 data[2];

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED)))
			st = STATUS_ACCESS_DENIED;
		else if (buf_len != sizeof(data))
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, data, sizeof(data));
		else if (get_user(data[0], (u32 __user *)(uintptr_t)buf_ptr))
			st = STATUS_ACCESS_VIOLATION;
		else {
			st = gb_ps_query_mitigation(proc, data[0], &data[1]);
			if (NT_SUCCESS(st))
				st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, data, sizeof(data));
		}
		break;
	}
	case GB_PROC_INFO_QUOTA_LIMITS: {
		/* QUOTA_LIMITS (48 bytes) and QUOTA_LIMITS_EX (88 bytes) on x64 */
		struct {
			u64 paged_pool_limit;
			u64 non_paged_pool_limit;
			u64 min_working_set;
			u64 max_working_set;
			u64 pagefile_limit;
			s64 time_limit;
			u64 working_set_limit;
			u64 reserved2;
			u64 reserved3;
			u64 reserved4;
			u32 flags;
			u32 cpu_rate_limit;
		} ql;

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len != 48U && buf_len != sizeof(ql)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&ql, 0, sizeof(ql));
		ql.paged_pool_limit = 0x10000000ULL;
		ql.non_paged_pool_limit = 0x08000000ULL;
		ql.min_working_set = 0x00032000ULL;
		ql.max_working_set = 0x00159000ULL;
		ql.pagefile_limit = ~0ULL;
		ql.time_limit = -1LL;
		ql.working_set_limit = ~0ULL;
		ql.flags = 0xAU; /* QUOTA_LIMITS_HARDWS_MIN_DISABLE | HARDWS_MAX_DISABLE */
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &ql, buf_len);
		break;
	}
	case GB_PROC_INFO_IO_COUNTERS: {
		/* IO_COUNTERS (48 bytes on x64) */
		struct {
			u64 read_ops;
			u64 write_ops;
			u64 other_ops;
			u64 read_bytes;
			u64 write_bytes;
			u64 other_bytes;
		} io;
		struct gb_ps_job_usage used;

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len != sizeof(io)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&io, 0, sizeof(io));
		gb_ps_usage(proc, &used);
		io.read_ops = used.reads;
		io.write_ops = used.writes;
		io.read_bytes = used.read_bytes;
		io.write_bytes = used.written_bytes;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &io, sizeof(io));
		break;
	}
	case GB_PROC_INFO_VM_COUNTERS: {
		/* VM_COUNTERS (88), VM_COUNTERS_EX (96), VM_COUNTERS_EX2 (112) on x64 */
		struct {
			u64 peak_virtual_size;
			u64 virtual_size;
			u32 page_fault_count;
			u32 _pad;
			u64 peak_working_set_size;
			u64 working_set_size;
			u64 quota_peak_paged_pool;
			u64 quota_paged_pool;
			u64 quota_peak_non_paged_pool;
			u64 quota_non_paged_pool;
			u64 pagefile_usage;
			u64 peak_pagefile_usage;
			u64 private_usage;             /* +0x58 (VM_COUNTERS_EX) */
			u64 private_working_set_size;  /* +0x60 (VM_COUNTERS_EX2) */
			u64 shared_commit_usage;       /* +0x68 (VM_COUNTERS_EX2) */
		} vm;
		struct gb_ps_job_usage used;
		struct gb_ps_memory mem;

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len != 88U && buf_len != 96U && buf_len != sizeof(vm)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&vm, 0, sizeof(vm));
		gb_ps_usage(proc, &used);
		gb_ps_memory(proc, &mem);
		vm.page_fault_count = (u32)used.page_faults;
		vm.working_set_size = mem.working_set;
		vm.peak_working_set_size = mem.peak_working_set;
		vm.virtual_size = mem.virtual_size;
		vm.peak_virtual_size = mem.peak_virtual;
		vm.pagefile_usage = mem.commit;
		vm.peak_pagefile_usage = mem.peak_commit;
		vm.private_usage = mem.commit;
		vm.private_working_set_size = mem.private_working_set;
		vm.shared_commit_usage = mem.shared_commit;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &vm, buf_len);
		break;
	}
	case GB_PROC_INFO_CYCLE_TIME: {
		/* PROCESS_CYCLE_TIME_INFORMATION (16 bytes) */
		struct {
			u64 accumulated_cycles;
			u64 current_cycle_count;
		} cyc;
		struct gb_ps_job_usage used;

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len != sizeof(cyc)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		gb_ps_usage(proc, &used);
		cyc.accumulated_cycles = used.cycles;
		cyc.current_cycle_count = get_cycles();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &cyc, sizeof(cyc));
		break;
	}
	case GB_PROC_INFO_GROUP_INFORMATION: {
		u16 group = 0;

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		st = gb_ps_write_u32_user(ret_ptr, sizeof(group));
		if (!NT_SUCCESS(st))
			break;
		if (buf_len % sizeof(group)) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (buf_len < sizeof(group)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (!buf_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = copy_to_user((void __user *)(uintptr_t)buf_ptr, &group, sizeof(group)) ?
		     STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		break;
	}
	case GB_PROC_INFO_BASIC: {
		struct gb_process_basic_info_u pbi;
		bool exited = gb_ps_has_ended(proc);

		memset(&pbi, 0, sizeof(pbi));
		pbi.exit_status = READ_ONCE(*(s32 *)gb_ps_field(proc, l->eprocess_exit_status));
		pbi.peb_base_address = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_peb));
		pbi.affinity_mask = gb_info_process_affinity(proc);
		pbi.base_priority = READ_ONCE(*(s8 *)gb_ps_field(proc, l->kprocess_base_priority));
		pbi.unique_process_id =
			READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_unique_process_id));
		pbi.inherited_from_unique_process_id =
			READ_ONCE(*(u64 *)gb_ps_field(proc,
				  l->eprocess_inherited_from_unique_process_id));
		if (buf_len == sizeof(struct gb_process_extended_basic_info_u)) {
			struct gb_process_extended_basic_info_u pebi;
			u8 prot = READ_ONCE(*(u8 *)gb_ps_field(proc, l->eprocess_protection));
			u64 wow64 = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_wow64_process));

			memset(&pebi, 0, sizeof(pebi));
			pebi.size = sizeof(pebi);
			pebi.basic_info = pbi;
			if ((prot & 0x07U) != 0)
				pebi.flags |= BIT(0); /* IsProtectedProcess */
			if (wow64 != 0)
				pebi.flags |= BIT(1); /* IsWow64Process */
			if (exited)
				pebi.flags |= BIT(2); /* IsProcessDeleting */
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &pebi, sizeof(pebi));
		} else {
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &pbi, sizeof(pbi));
		}
		break;
	}
	case GB_PROC_INFO_TIMES: {
		struct gb_kernel_user_times_u times;
		struct gb_ps_job_usage used;

		(void)gb_ps_has_ended(proc);
		memset(&times, 0, sizeof(times));
		times.create_time =
			(s64)READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_create_time));
		times.exit_time =
			(s64)READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_exit_time));
		gb_ps_usage(proc, &used);
		times.user_time = (s64)(used.user_ns / GB_NS_PER_100NS);
		times.kernel_time = (s64)(used.kernel_ns / GB_NS_PER_100NS);
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &times, sizeof(times));
		break;
	}
	case GB_PROC_INFO_DEBUG_PORT: {
		u64 port = 0;

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &port, sizeof(port));
		break;
	}
	case GB_PROC_INFO_HANDLE_COUNT: {
		u32 count;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		count = gb_ob_process_handle_count(proc);
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &count, sizeof(count));
		break;
	}
	case GB_PROC_INFO_HANDLE_TABLE: { /* ULONG HandleValues[] */
		u32 capacity = min_t(u32, buf_len, GB_HANDLE_TABLE_MAX_BYTES) / sizeof(u32), count;
		u32 *values;

		if (!(granted & GB_PROCESS_QUERY)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		values = capacity ? kvmalloc_array(capacity, sizeof(*values), GFP_KERNEL) : NULL;
		if (capacity && !values) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		count = gb_ob_process_handle_values(proc, values, capacity);
		count = min(count, capacity);
		st = capacity ? gb_ps_write_u32_user(ret_ptr, count * (u32)sizeof(*values)) : STATUS_SUCCESS;
		if (NT_SUCCESS(st) && !capacity)
			st = STATUS_INFO_LENGTH_MISMATCH;
		else if (NT_SUCCESS(st) && count &&
			 (!buf_ptr || copy_to_user((void __user *)(uintptr_t)buf_ptr, values,
						   count * sizeof(*values))))
			st = STATUS_ACCESS_VIOLATION;
		kvfree(values);
		break;
	}
	case GB_PROC_INFO_AFFINITY_MASK: {
		u64 mask;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		mask = gb_info_process_affinity(proc);
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &mask, sizeof(mask));
		break;
	}
	case GB_PROC_INFO_DEVICE_MAP: {
		struct gb_dos_drives drives;
		u32 which = 0;
		PVOID token;

		if (!(granted & GB_PROCESS_QUERY)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len != sizeof(drives) && buf_len != GB_DEVICE_MAP_EX_SIZE) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (buf_len == GB_DEVICE_MAP_EX_SIZE &&
		    get_user(which, (const u32 __user *)u64_to_user_ptr(buf_ptr + GB_DEVICE_MAP_EX_FLAGS))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (which & ~GB_DEVICE_MAP_OWN_ONLY) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		token = gb_se_reference_primary_token(proc);
		gb_dos_names_drives(token, which & GB_DEVICE_MAP_OWN_ONLY, &drives);
		if (token)
			gb_ob_dereference(token);
		if (copy_to_user(u64_to_user_ptr(buf_ptr), &drives, sizeof(drives)) ||
		    (ret_ptr && put_user(buf_len, (u32 __user *)u64_to_user_ptr(ret_ptr))))
			st = STATUS_ACCESS_VIOLATION;
		else
			st = STATUS_SUCCESS;
		break;
	}
	case GB_PROC_INFO_LUID_DEVICEMAPS: {
		u32 enabled = 1U;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &enabled, sizeof(enabled));
		break;
	}
	case GB_PROC_INFO_SESSION: {
		u32 sid = gb_ps_process_session_id(proc);

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &sid, sizeof(sid));
		break;
	}
	case GB_PROC_INFO_WOW64: {
		u64 wow64 = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_wow64_process));

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &wow64, sizeof(wow64));
		break;
	}
	case GB_PROC_INFO_IMAGE_FILE_NAME:
		st = gb_ps_query_image_name(proc, false, buf_ptr, buf_len, ret_ptr);
		break;
	case GB_PROC_INFO_IMAGE_FILE_NAME_W32:
		st = gb_ps_query_image_name(proc, true, buf_ptr, buf_len, ret_ptr);
		break;
	case GB_PROC_INFO_CONSOLE_HOST_PROCESS: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u64 owner;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		owner = (attrs && READ_ONCE(attrs->console_host_set)) ?
			READ_ONCE(attrs->console_host_process) :
			READ_ONCE(*(u64 *)gb_ps_field(proc,
				  l->eprocess_inherited_from_unique_process_id));
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &owner, sizeof(owner));
		break;
	}
	case GB_PROC_INFO_DEFAULT_HARD_ERROR: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 mode;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		mode = attrs ? READ_ONCE(attrs->default_hard_error_mode) : 0;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &mode, sizeof(mode));
		break;
	}
	case GB_PROC_INFO_PRIORITY_CLASS: {
		u8 pc[2] = { };

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		pc[1] = gb_ps_get_priority_info(proc, &pc[0]);
		st = pc[1] ? gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, pc, sizeof(pc)) :
			STATUS_INVALID_HANDLE;
		break;
	}
	case GB_PROC_INFO_PRIORITY_CLASS_EX: /* Set only. */
	case GB_PROC_INFO_SCHEDULER_SHARED_DATA: /* Set only (Win11 24H2). */
		st = STATUS_INVALID_INFO_CLASS;
		break;
	case GB_PROC_INFO_MEMBERSHIP: {
		u32 server_silo_id = 0;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr,
					  &server_silo_id, sizeof(server_silo_id));
		break;
	}
	case GB_PROC_INFO_WX86: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 wx;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		wx = attrs ? READ_ONCE(attrs->wx86_flags) : 0;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &wx, sizeof(wx));
		break;
	}
	case GB_PROC_INFO_PRIORITY_BOOST: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 boost;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		boost = attrs ? READ_ONCE(attrs->priority_boost_disabled) : 0;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &boost, sizeof(boost));
		break;
	}
	case GB_PROC_INFO_BREAK_ON_TERM: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 brk;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		brk = attrs ? READ_ONCE(attrs->break_on_termination) : 0;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &brk, sizeof(brk));
		break;
	}
	case GB_PROC_INFO_IO_PRIORITY:
	case GB_PROC_INFO_EFFECTIVE_IO_PRIORITY: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 iop;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		iop = attrs ? READ_ONCE(attrs->io_priority) : GB_IO_PRIORITY_NORMAL;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &iop, sizeof(iop));
		break;
	}
	case GB_PROC_INFO_EXECUTE_FLAGS: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 ex;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		ex = attrs ? READ_ONCE(attrs->execute_flags) : 0x32;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &ex, sizeof(ex));
		break;
	}
	case GB_PROC_INFO_PAGE_PRIORITY:
	case GB_PROC_INFO_EFFECTIVE_PAGE_PRIORITY: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 pp;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		pp = attrs ? READ_ONCE(attrs->page_priority) : GB_MEMORY_PRIORITY_NORMAL;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &pp, sizeof(pp));
		break;
	}
	case GB_PROC_INFO_DEBUG_OBJECT_HANDLE:
		st = buf_len == sizeof(HANDLE) ? STATUS_PORT_NOT_SET : STATUS_INFO_LENGTH_MISMATCH;
		break;
	case GB_PROC_INFO_HANDLE_CHECKING:
	case GB_PROC_INFO_RAISE_UM_EXCEPTION:
	case GB_PROC_INFO_DEBUG_FLAGS: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 required = info_class == GB_PROC_INFO_DEBUG_FLAGS ?
			GB_PROCESS_QUERY : GB_PROCESS_QUERY_LIMITED;
		u32 flags;

		if (!(granted & required)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (!attrs) {
			st = STATUS_PROCESS_IS_TERMINATING;
			break;
		}
		if (info_class == GB_PROC_INFO_DEBUG_FLAGS)
			flags = READ_ONCE(attrs->debug_flags);
		else if (info_class == GB_PROC_INFO_HANDLE_CHECKING)
			flags = READ_ONCE(attrs->handle_checking);
		else
			flags = READ_ONCE(attrs->raise_um_exception);
		/* Of two of them the size is not told. */
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, info_class == GB_PROC_INFO_DEBUG_FLAGS ? ret_ptr : 0,
					  &flags, sizeof(flags));
		break;
	}
	case GB_PROC_INFO_COOKIE: {
		u32 cookie = gb_ps_process_cookie(proc);

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &cookie, sizeof(cookie));
		break;
	}
	case GB_PROC_INFO_IMAGE_INFO:
		st = granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED) ?
			gb_ps_query_image_info(proc, buf_ptr, buf_len, ret_ptr) : STATUS_ACCESS_DENIED;
		break;
	case GB_PROC_INFO_COMMAND_LINE:
		st = gb_ps_query_command_line(proc, granted, need_deref,
					      buf_ptr, buf_len, ret_ptr);
		break;
	case GB_PROC_INFO_PROTECTION: {
		u8 prot;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		prot = READ_ONCE(*(u8 *)gb_ps_field(proc, l->eprocess_protection));
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &prot, sizeof(prot));
		break;
	}
	case GB_PROC_INFO_SUBSYSTEM: {
		u32 subsys = 0; /* SubsystemInformationTypeWin32 (0; 1 = WSL) */

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &subsys, sizeof(subsys));
		break;
	}
	case GB_PROC_INFO_POWER_THROTTLING: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 pt[3];

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		pt[0] = 1U; /* PROCESS_POWER_THROTTLING_CURRENT_VERSION */
		pt[1] = attrs ? READ_ONCE(attrs->power_throttling_control) : 0U;
		pt[2] = attrs ? READ_ONCE(attrs->power_throttling_state) : 0U;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, pt, sizeof(pt));
		break;
	}
	case GB_PROC_INFO_LEAP_SECOND: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u32 ls[2];

		if (!(granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		ls[0] = attrs ? READ_ONCE(attrs->leap_second_flags) : 0U;
		ls[1] = 0U;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, ls, sizeof(ls));
		break;
	}
	case GB_PROC_INFO_FAULT_INFO:
	case GB_PROC_INFO_ENCLAVE:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	case GB_PROC_INFO_DEFAULT_CPU_SETS:
	case GB_PROC_INFO_ALLOWED_CPU_SETS: {
		struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(proc);
		u64 mask;
		u32 out_len = sizeof(mask);

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (buf_len & 7U) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!attrs) {
			st = STATUS_PROCESS_IS_TERMINATING;
			break;
		}
		mask = (info_class == GB_PROC_INFO_DEFAULT_CPU_SETS)
		       ? READ_ONCE(attrs->default_cpu_sets)
		       : READ_ONCE(attrs->allowed_cpu_sets);
		if (buf_len >= sizeof(mask) &&
		    (!buf_ptr || copy_to_user((void __user *)(uintptr_t)buf_ptr,
					      &mask, sizeof(mask)))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (ret_ptr && put_user(out_len, (u32 __user *)(uintptr_t)ret_ptr)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = STATUS_SUCCESS;
		break;
	}
	case GB_PROC_INFO_SEQUENCE_NUMBER: {
		u64 seq;

		if (!(granted & GB_PROCESS_QUERY_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		seq = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number));
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &seq, sizeof(seq));
		break;
	}
	default:
		st = gb_info_query_process(proc, &(struct gb_info_call){ granted, info_class, buf_ptr, buf_len, ret_ptr });
		break;
	}

	if (need_deref)
		gb_ob_dereference(proc);
	return st;
}

#define GB_EXCEPTION_PORT_STATE_MASK  7U

/*
 * Both the original single HANDLE and PROCESS_EXCEPTION_PORT are in use. The long form reports the
 * state flags the process had and then replaces port and flags. That is how a csrss takes over a
 * process that another session created: the creator's csrss registered it first, the csrss of the
 * process's own session finds it at its first connection. The owner of the port that was replaced
 * is told, and forgets the process.
 */
static NTSTATUS gb_ps_set_exception_port(PEPROCESS proc, ACCESS_MASK granted,
										 u64 address, u32 length)
{
	struct {
		u64 port;
		u32 flags;
		u32 pad;
	} req = { 0 };
	PVOID port, old_port, had_port;
	u32 had_flags;
	HANDLE h;
	NTSTATUS st;

	if (length != sizeof(req.port) && length != sizeof(req))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&req, (const void __user *)(uintptr_t)address, length))
		return STATUS_ACCESS_VIOLATION;
	if (req.flags & ~GB_EXCEPTION_PORT_STATE_MASK)
		return STATUS_INVALID_PARAMETER;
	if (!gb_se_single_privilege_check(7, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	h = (HANDLE)(uintptr_t)req.port;
	if (!h || gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_alpc_port_type, &port, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_PROCESS_SUSPEND_RESUME)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	if (length == sizeof(req)) {
		had_port = gb_ps_reference_exception_port(proc, &had_flags);
		if (had_port)
			gb_ob_dereference(had_port);
		if (put_user(had_flags, (u32 __user *)(uintptr_t)(address + offsetof(typeof(req),
										 flags)))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out;
		}
	}
	st = gb_ps_exchange_exception_port(proc, port, req.flags, length != sizeof(req), &old_port);
	if (old_port) {
		gb_alpc_send_process_moved(old_port, proc);
		gb_ob_dereference(old_port);
	}
out:
	gb_ob_dereference(port);
	return st;
}

/* ProcessPriorityClass, ProcessForegroundInformation and the set-only Ex
 * variant operate on the same NT state. Ignore payload fields whose validity
 * bit is clear, including a realtime byte in a foreground-only request.
 */
static NTSTATUS gb_ps_set_priority_user(PEPROCESS proc, ACCESS_MASK granted,
					u32 info_class, u64 buf_ptr, u32 buf_len)
{
	struct gb_process_priority_ex_u change = { };
	const void __user *buf = (const void __user *)(uintptr_t)buf_ptr;
	u32 required = GB_PROCESS_SET_INFORMATION;
	u32 length = sizeof(change);

	if (info_class == GB_PROC_INFO_FOREGROUND) {
		required = GB_PROCESS_SET_LIMITED;
		length = 1;
	} else if (info_class == GB_PROC_INFO_PRIORITY_CLASS) {
		length = 2;
	}
	if (buf_len != length)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!(granted & required))
		return STATUS_ACCESS_DENIED;
	if (info_class == GB_PROC_INFO_PRIORITY_CLASS_EX) {
		if (copy_from_user(&change, buf, sizeof(change)))
			return STATUS_ACCESS_VIOLATION;
		if (!change.valid ||
		    (change.valid & ~(GB_PS_PRIORITY_CLASS_VALID | GB_PS_PRIORITY_FOREGROUND_VALID)))
			return STATUS_INVALID_PARAMETER;
	} else {
		u8 pc[2] = { };

		if (copy_from_user(pc, buf, length))
			return STATUS_ACCESS_VIOLATION;
		change.valid = GB_PS_PRIORITY_FOREGROUND_VALID;
		if (info_class == GB_PROC_INFO_PRIORITY_CLASS)
			change.valid |= GB_PS_PRIORITY_CLASS_VALID;
		change.foreground = pc[0];
		change.priority_class = pc[1];
		if (!pc[1]) /* no class: it stays as it is */
			change.valid &= ~GB_PS_PRIORITY_CLASS_VALID;
	}
	if ((change.valid & GB_PS_PRIORITY_CLASS_VALID) &&
	    change.priority_class == GB_PS_PRIORITY_REALTIME &&
	    !gb_se_single_privilege_check(GB_SE_INCREASE_BASE_PRIORITY, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (gb_ps_has_ended(proc))
		return STATUS_PROCESS_IS_TERMINATING;
	return gb_ps_set_priority_info(proc, change.valid, change.priority_class, change.foreground);
}

/* ProcessTlsInformation updates the loader's static TLS vector. This is
 * independent of the dynamic TlsSlots and the kernel PsTls* APIs.
 */
#define GB_TLS_REPLACE_INDEX  0U
#define GB_TLS_REPLACE_VECTOR 1U
#define GB_TLS_WOW64          1U
#define GB_TLS_MAX_COUNT      65536U
#define GB_TLS_PREFIX_BUDGET  (16U * 1024 * 1024)

struct gb_tls_header {
	u32 flags, op, count, index;
};

struct gb_tls_request {
	struct gb_tls_header *data;
	u64 address;
	u32 size, header, stride, word, width, index;
	bool separate_old;
};

struct gb_tls_pages {
	struct page **pages;
	u32 offset, count;
	bool dirty;
};

#define GB_TLS_ENTRY_ASSIGNED 2U

struct gb_tls_change {
	const struct gb_ps_tls_thread *thread;
	bool empty; /* the vector points to itself: ntdll's mark of a thread without modules */
	u64 field, vector, replacement;
	struct page *page;
	u32 offset;
	bool applied;
	struct gb_tls_pages destination;
	u8 *prefix;
};

static u64 gb_tls_read(const u8 *p, u32 bytes)
{
	u64 value = 0;

	memcpy(&value, p, bytes);
	return value;
}

static void gb_tls_write(u8 *p, u32 bytes, u64 value)
{
	memcpy(p, &value, bytes);
}

static u8 *gb_tls_entry(struct gb_tls_request *r, u32 i)
{
	return (u8 *)r->data + r->header + i * r->stride;
}

/* The compact loader request exchanges the data pointer in place. The
 * separate-field form has both PreviousCount and OldTlsData. Determine
 * record width by exact size, never by the value of a pointer.
 */
static NTSTATUS gb_tls_decode(struct gb_tls_request *r, bool wow64)
{
	struct gb_tls_header *h = r->data;
	u32 count = h->count;

	if (!count || count > GB_TLS_MAX_COUNT || h->op > GB_TLS_REPLACE_VECTOR ||
	    (h->flags & ~GB_TLS_WOW64) || (h->flags && !wow64))
		return STATUS_INVALID_PARAMETER;
	if (r->size == 16 + count * 24) {
		r->header = 16;
		r->word = 8;
	} else if (r->size == 24 + count * 32) {
		r->header = 24;
		r->word = 8;
		r->separate_old = true;
	} else if (wow64 && r->size == 16 + count * 12) {
		r->header = 16;
		r->word = 4;
	} else if (wow64 && r->size == 20 + count * 16) {
		r->header = 20;
		r->word = 4;
		r->separate_old = true;
	} else {
		return STATUS_INFO_LENGTH_MISMATCH;
	}
	r->stride = (r->size - r->header) / count;
	r->width = h->flags & GB_TLS_WOW64 ? 4 : r->word;
	r->index = h->index;
	if (r->separate_old && h->op == GB_TLS_REPLACE_VECTOR)
		r->index = gb_tls_read((u8 *)h + 16, 4);
	if (r->index >= GB_TLS_MAX_COUNT)
		return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;
}

static bool gb_tls_range(u64 addr, u32 bytes, u32 width)
{
	u64 last;

	return addr && bytes && !check_add_overflow(addr, (u64)bytes - 1, &last) &&
		(width == 8 || last <= U32_MAX) && access_ok(u64_to_user_ptr(addr), bytes);
}

static bool gb_tls_aliases_request(const struct gb_tls_request *r, u64 addr, u32 bytes)
{
	return addr < r->address + r->size && r->address < addr + bytes;
}

/* Preflight and retain every writable page before the first exchange.
 * A read-only result buffer must never leave ntdll owning the wrong vector.
 */
static NTSTATUS gb_tls_pin(struct gb_tls_pages *dst, u64 addr, u32 bytes)
{
	u32 nr;
	long n;

	dst->offset = offset_in_page(addr);
	nr = DIV_ROUND_UP(dst->offset + bytes, PAGE_SIZE);
	dst->pages = kvmalloc_array(nr, sizeof(*dst->pages), GFP_KERNEL_ACCOUNT);
	if (!dst->pages)
		return STATUS_NO_MEMORY;
	n = pin_user_pages_fast(addr & PAGE_MASK, nr, FOLL_WRITE, dst->pages);
	if (n > 0)
		dst->count = n;
	return n == nr ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static void gb_tls_unpin(struct gb_tls_pages *dst)
{
	if (dst->count)
		unpin_user_pages_dirty_lock(dst->pages, dst->count, dst->dirty);
	kvfree(dst->pages);
}

static void gb_tls_drop_change(struct gb_tls_change *c)
{
	if (c->page)
		unpin_user_pages_dirty_lock(&c->page, 1, c->applied);
	gb_tls_unpin(&c->destination);
	kvfree(c->prefix);
	memset(c, 0, sizeof(*c));
}

static void gb_tls_copy(struct gb_tls_pages *dst, const u8 *src, u32 bytes)
{
	u32 offset = dst->offset, i = 0;

	while (bytes) {
		u32 n = min_t(u32, bytes, PAGE_SIZE - offset);

		memcpy_to_page(dst->pages[i++], offset, src, n);
		src += n;
		bytes -= n;
		offset = 0;
	}
	dst->dirty = true;
}

static bool gb_tls_get_pointer(u64 addr, u32 width, u64 *value)
{
	*value = 0;
	return gb_tls_range(addr, width, width) &&
		!copy_from_user(value, u64_to_user_ptr(addr), width);
}

/* Use only the registered TEB64 and its paired WoW64 TEB. A worker may
 * still be between registration and installation of the 32-bit TEB.
 */
static NTSTATUS gb_tls_field(const struct gb_ps_tls_thread *t, u32 width, u64 *field)
{
	u64 base = t->teb;

	*field = 0;
	if (width == 4) {
		u32 delta, self;

		if (!gb_tls_range(base, 0x201c, 4) ||
		    get_user(delta, (u32 __user *)(uintptr_t)(base + 0x180c)))
			return STATUS_ACCESS_VIOLATION;
		if (!delta && t->thread != gb_ps_current_thread())
			return STATUS_SUCCESS;
		if (delta != 0x2000 ||
		    get_user(self, (u32 __user *)(uintptr_t)(base + delta + 0x18)) ||
		    self != base + delta)
			return STATUS_ACCESS_VIOLATION;
		base += delta;
	}
	if (check_add_overflow(base, width == 4 ? 0x2cULL : 0x58ULL, field) ||
	    !IS_ALIGNED(*field, width))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_tls_prepare(struct gb_tls_request *r, const struct gb_ps_tls_thread *t,
			       struct gb_tls_change *c, u32 i, size_t *budget)
{
	bool vector = r->data->op == GB_TLS_REPLACE_VECTOR;
	u32 width = r->width, bytes = r->index * width;
	struct page *page;
	u64 slot, old, value;
	NTSTATUS st;

	st = gb_tls_field(t, width, &c->field);
	if (!NT_SUCCESS(st) || !c->field)
		return st;
	if (!gb_tls_get_pointer(c->field, width, &old))
		return STATUS_ACCESS_VIOLATION;
	/* ntdll counts the threads that have set up their TLS and passes an entry for each. One that
	 * has not must never take such an entry, not even while there is no module yet: the thread
	 * that goes without keeps its mark, and the next module's slot is written over its TEB.
	 */
	if (!old)
		return STATUS_SUCCESS;
	c->empty = old == c->field;
	if (!IS_ALIGNED(old, width) || !gb_tls_range(old, width, width))
		return STATUS_ACCESS_VIOLATION;
	value = gb_tls_read(gb_tls_entry(r, i) + r->word, r->word);
	if (value && !gb_tls_range(value, 1, width))
		return STATUS_ACCESS_VIOLATION;
	if (vector) {
		u32 span = max(bytes, width);

		slot = c->field;
		if (!IS_ALIGNED(value, width) || !gb_tls_range(value, span, width))
			return STATUS_ACCESS_VIOLATION;
		if (gb_tls_aliases_request(r, value, span) ||
		    (value < slot + width && slot < value + span) ||
		    (!c->empty && value < old + span && old < value + span))
			return STATUS_INVALID_PARAMETER;
		if (*budget < span)
			return STATUS_INSUFFICIENT_RESOURCES;
		*budget -= span;
		st = gb_tls_pin(&c->destination, value, span);
		if (!NT_SUCCESS(st))
			return st;
		if (!c->empty && bytes) {
			if (!gb_tls_range(old, bytes, width))
				return STATUS_ACCESS_VIOLATION;
			c->prefix = kvmalloc(bytes, GFP_KERNEL_ACCOUNT);
			if (!c->prefix)
				return STATUS_NO_MEMORY;
			if (copy_from_user(c->prefix, u64_to_user_ptr(old), bytes))
				return STATUS_ACCESS_VIOLATION;
		}
	} else if (check_add_overflow(old, (u64)bytes, &slot)) {
		return STATUS_ACCESS_VIOLATION;
	}
	if (!gb_tls_range(slot, width, width) || gb_tls_aliases_request(r, slot, width))
		return STATUS_ACCESS_VIOLATION;
	if (pin_user_pages_fast(slot & PAGE_MASK, 1, FOLL_WRITE, &page) != 1)
		return STATUS_ACCESS_VIOLATION;
	c->page = page;
	c->offset = offset_in_page(slot);
	c->thread = t;
	c->vector = old;
	c->replacement = value;
	return STATUS_SUCCESS;
}

/* A compare/exchange protects a vector pointer changed concurrently by a
 * thread. For an index, atomically return the actual previous slot value.
 * No user pointer is touched while the Ps spinlock is held.
 */
static bool gb_tls_apply(struct gb_tls_request *r, struct gb_tls_change *c, u64 *old)
{
	bool vector = r->data->op == GB_TLS_REPLACE_VECTOR;
	u64 observed;
	void *map;

	if (!gb_tls_get_pointer(c->field, r->width, &observed) || observed != c->vector ||
	    !gb_ps_tls_thread_live(c->thread))
		return false;
	if (c->prefix) {
		gb_tls_copy(&c->destination, c->prefix, r->index * r->width);
		if (!gb_ps_tls_thread_live(c->thread))
			return false;
	}
	map = kmap_local_page(c->page);
	if (r->width == 4) {
		u32 *p = map + c->offset;

		*old = vector ? cmpxchg(p, (u32)c->vector, (u32)c->replacement) :
				xchg(p, (u32)c->replacement);
	} else {
		u64 *p = map + c->offset;

		*old = vector ? cmpxchg(p, c->vector, c->replacement) : xchg(p, c->replacement);
	}
	kunmap_local(map);
	c->applied = !vector || *old == c->vector;
	return c->applied;
}

static NTSTATUS gb_ps_set_tls(PEPROCESS process, ACCESS_MASK granted, u64 addr, u32 size)
{
	struct gb_tls_request r = { .address = addr, .size = size };
	struct gb_tls_pages output = { };
	struct gb_ps_tls_thread *threads = NULL;
	struct gb_tls_change *changes = NULL;
	size_t budget = GB_TLS_PREFIX_BUDGET;
	u32 nr = 0, cap = 0, used = 0, i;
	NTSTATUS st;
	bool wow64, vector;

	if (!(granted & GB_PROCESS_SET_INFORMATION) ||
	    process != gb_ps_thread_process(gb_ps_current_thread()))
		return STATUS_ACCESS_DENIED;
	if (size < sizeof(*r.data) || size > 24 + 32 * GB_TLS_MAX_COUNT)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!gb_tls_range(addr, size, 8))
		return STATUS_ACCESS_VIOLATION;
	r.data = kvmalloc(size, GFP_KERNEL_ACCOUNT);
	if (!r.data)
		return STATUS_NO_MEMORY;
	if (copy_from_user(r.data, u64_to_user_ptr(addr), size)) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	wow64 = !!READ_ONCE(*(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_wow64_process));
	st = gb_tls_decode(&r, wow64);
	if (!NT_SUCCESS(st))
		goto out;
	vector = r.data->op == GB_TLS_REPLACE_VECTOR;
	st = gb_tls_pin(&output, addr, size);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_ps_begin_tls_update(process, &threads, &nr);
	if (!NT_SUCCESS(st))
		goto out;
	cap = min(nr, r.data->count);
	changes = kvcalloc(cap, sizeof(*changes), GFP_KERNEL_ACCOUNT);
	if (!changes) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	for (i = 0; i < nr && used < cap; i++) {
		size_t before = budget;

		if (!gb_ps_tls_thread_live(&threads[i]))
			continue;
		st = gb_tls_prepare(&r, &threads[i], &changes[used], used, &budget);
		if (!NT_SUCCESS(st)) {
			/* The worker can leave while the caller faults in its TEB.
			 * Skip a vanished thread without consuming a loader entry.
			 */
			if (gb_ps_tls_thread_live(&threads[i]))
				goto out;
			gb_tls_drop_change(&changes[used]);
			budget = before;
			continue;
		}
		if (changes[used].thread)
			used++;
	}
	for (i = 0; i < r.data->count; i++) {
		u8 *ent = gb_tls_entry(&r, i);
		u8 *previous = ent + (r.separate_old ? 2 : 1) * r.word;
		u64 old = 0;
		bool applied = i < used && gb_tls_apply(&r, &changes[i], &old);

		/* A mark is not memory that the loader could free. */
		if (applied && vector && changes[i].empty)
			old = 0;
		gb_tls_write(ent, 4, applied ? GB_TLS_ENTRY_ASSIGNED : 0);
		if (applied || r.separate_old)
			gb_tls_write(previous, r.word, applied ? old : 0);
		if (applied && vector)
			gb_tls_write(previous + r.word, r.word, changes[i].thread->tid);
	}
	gb_tls_copy(&output, (const u8 *)r.data, size);
	st = STATUS_SUCCESS;
out:
	if (changes) {
		for (i = 0; i < cap; i++)
			gb_tls_drop_change(&changes[i]);
		kvfree(changes);
	}
	if (threads)
		gb_ps_end_tls_update(process, threads, nr);
	gb_tls_unpin(&output);
	kvfree(r.data);
	return st;
}

static NTSTATUS gb_ps_set_io_priority(PEPROCESS proc, struct gb_ps_proc_attrs *attrs,
				      ACCESS_MASK granted, u64 buf_ptr, u32 buf_len)
{
	u32 iop = 0;

	if (buf_len != sizeof(iop) && buf_len != 2 * sizeof(iop))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!(granted & GB_PROCESS_SET_INFORMATION))
		return STATUS_ACCESS_DENIED;
	if (!buf_ptr || copy_from_user(&iop, (const void __user *)(uintptr_t)buf_ptr, sizeof(iop)))
		return STATUS_ACCESS_VIOLATION;
	if (iop > GB_IO_PRIORITY_HIGH)
		return STATUS_INVALID_PARAMETER;
	if (iop == GB_IO_PRIORITY_HIGH &&
	    !gb_se_single_privilege_check(GB_SE_INCREASE_BASE_PRIORITY, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (!attrs || gb_ps_has_ended(proc))
		return STATUS_PROCESS_IS_TERMINATING;
	WRITE_ONCE(attrs->io_priority, iop);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_ps_set_page_priority(PEPROCESS proc, struct gb_ps_proc_attrs *attrs,
					ACCESS_MASK granted, u64 buf_ptr, u32 buf_len)
{
	u32 pp = 0;

	if (buf_len != sizeof(pp))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!(granted & GB_PROCESS_SET_INFORMATION))
		return STATUS_ACCESS_DENIED;
	if (!buf_ptr || copy_from_user(&pp, (const void __user *)(uintptr_t)buf_ptr, sizeof(pp)))
		return STATUS_ACCESS_VIOLATION;
	if (pp < GB_MEMORY_PRIORITY_VERY_LOW || pp > GB_MEMORY_PRIORITY_NORMAL)
		return STATUS_INVALID_PARAMETER;
	if (!attrs || gb_ps_has_ended(proc))
		return STATUS_PROCESS_IS_TERMINATING;
	WRITE_ONCE(attrs->page_priority, pp);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_ps_set_execute_flags(PEPROCESS proc, struct gb_ps_proc_attrs *attrs,
					ACCESS_MASK granted, u64 buf_ptr, u32 buf_len)
{
	u32 ex = 0;

	if (buf_len != sizeof(ex))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!(granted & GB_PROCESS_SET_INFORMATION) ||
	    proc != gb_ps_thread_process(gb_ps_current_thread()))
		return STATUS_ACCESS_DENIED;
	if (!buf_ptr || copy_from_user(&ex, (const void __user *)(uintptr_t)buf_ptr, sizeof(ex)))
		return STATUS_ACCESS_VIOLATION;
	if ((ex & ~GB_MEM_EXECUTE_OPTION_VALID_MASK) ||
	    ((ex & (GB_MEM_EXECUTE_OPTION_DISABLE | GB_MEM_EXECUTE_OPTION_ENABLE)) ==
	     (GB_MEM_EXECUTE_OPTION_DISABLE | GB_MEM_EXECUTE_OPTION_ENABLE)))
		return STATUS_INVALID_PARAMETER;
	if (!attrs || gb_ps_has_ended(proc))
		return STATUS_PROCESS_IS_TERMINATING;
	for (;;) {
		u32 cur = READ_ONCE(attrs->execute_flags);

		if (cur & GB_MEM_EXECUTE_OPTION_PERMANENT)
			return STATUS_ACCESS_DENIED;
		if (cmpxchg(&attrs->execute_flags, cur, ex) == cur)
			return STATUS_SUCCESS;
	}
}

/* NtSetInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG) */
NTSTATUS gb_svc_NtSetInformationProcess(const u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	PEPROCESS proc = NULL;
	struct gb_ps_proc_attrs *attrs;
	ACCESS_MASK granted = 0;
	bool need_deref = false;
	NTSTATUS st;

	st = gb_ps_resolve_process_handle(proc_h, &proc, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;

	attrs = gb_ps_process_attrs(proc);
	switch (info_class) {
	case GB_PROC_INFO_TLS:
		st = gb_ps_set_tls(proc, granted, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_MITIGATION_POLICY: {
		u32 policy[2];

		if (buf_len != sizeof(policy))
			st = STATUS_INFO_LENGTH_MISMATCH;
		else if (!(granted & GB_PROCESS_SET_INFORMATION))
			st = STATUS_ACCESS_DENIED;
		else if (copy_from_user(policy, (void __user *)(uintptr_t)buf_ptr, sizeof(policy)))
			st = STATUS_ACCESS_VIOLATION;
		else {
			st = gb_ps_set_mitigation(proc, policy[0], policy[1]);
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[session]: process policy pid=%d policy=%u flags=%x st=%08x\n",
						    task_tgid_vnr(current), policy[0], policy[1], (u32)st);
		}
		break;
	}
	case GB_PROC_INFO_DYNAMIC_FUNC_TABLE: {
		struct {
			u64 table;
			u8 remove;
			u8 pad[7];
		} dft;

		if (buf_len != sizeof(dft)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&dft, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(dft)) || !dft.table) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_EXCEPTION_PORT:
		st = gb_ps_set_exception_port(proc, granted, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_SUBSYSTEM_PROCESS:
		if (!(granted & 0x200U))
			st = STATUS_ACCESS_DENIED;
		else if (!gb_se_single_privilege_check(7, gb_caller_mode()))
			st = STATUS_PRIVILEGE_NOT_HELD;
		else if (!attrs)
			st = STATUS_PROCESS_IS_TERMINATING;
		else {
			WRITE_ONCE(attrs->subsystem_process, true);
			st = STATUS_SUCCESS;
		}
		break;
	case GB_PROC_INFO_ACCESS_TOKEN:
		st = granted & GB_PROCESS_SET_INFORMATION ?
			gb_se_set_process_access_token(proc, buf_ptr, buf_len) : STATUS_ACCESS_DENIED;
		break;
	case GB_PROC_INFO_BASE_PRIORITY: {
		s32 prio = 0;

		if (buf_len != sizeof(prio)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&prio, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(prio))) {
			st = STATUS_ACCESS_VIOLATION;
		} else {
			st = gb_ps_set_base_priority(proc, prio,
				gb_se_single_privilege_check(GB_SE_INCREASE_BASE_PRIORITY, gb_caller_mode()));
		}
		break;
	}
	case GB_PROC_INFO_DEFAULT_HARD_ERROR: {
		u32 mode = 0;

		if (buf_len != sizeof(mode)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&mode, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(mode))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->default_hard_error_mode, mode);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_PRIORITY_CLASS:
	case GB_PROC_INFO_PRIORITY_CLASS_EX:
	case GB_PROC_INFO_FOREGROUND:
		st = gb_ps_set_priority_user(proc, granted, info_class, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_WX86: {
		u32 wx = 0;

		if (buf_len != sizeof(wx)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&wx, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(wx))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->wx86_flags, wx);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_PRIORITY_BOOST: {
		u32 boost = 0;

		if (buf_len != sizeof(boost)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&boost, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(boost))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->priority_boost_disabled, boost ? 1U : 0U);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_BREAK_ON_TERM: {
		u32 brk = 0;

		if (buf_len != sizeof(brk)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!gb_se_single_privilege_check(GB_SE_DEBUG_PRIVILEGE, gb_caller_mode())) {
			st = STATUS_PRIVILEGE_NOT_HELD;
		} else if (!buf_ptr ||
			   copy_from_user(&brk, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(brk))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->break_on_termination, brk ? 1U : 0U);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_IO_PRIORITY:
		st = gb_ps_set_io_priority(proc, attrs, granted, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_EXECUTE_FLAGS:
		st = gb_ps_set_execute_flags(proc, attrs, granted, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_PAGE_PRIORITY:
		st = gb_ps_set_page_priority(proc, attrs, granted, buf_ptr, buf_len);
		break;
	case GB_PROC_INFO_CONSOLE_HOST_PROCESS: {
		u64 host = 0;

		if (buf_len != sizeof(host)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(&host, (const void __user *)(uintptr_t)buf_ptr,
					  sizeof(host))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!host) {
			st = STATUS_INVALID_PARAMETER;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->console_host_process, host);
			WRITE_ONCE(attrs->console_host_set, true);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_DEBUG_FLAGS:
	case GB_PROC_INFO_HANDLE_CHECKING:
	case GB_PROC_INFO_RAISE_UM_EXCEPTION: {
		u32 value;

		if (buf_len != sizeof(value)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (!buf_ptr || get_user(value, (u32 __user *)(uintptr_t)buf_ptr)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
			break;
		}
		if (value > 1 && info_class != GB_PROC_INFO_RAISE_UM_EXCEPTION) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (info_class == GB_PROC_INFO_DEBUG_FLAGS)
			WRITE_ONCE(attrs->debug_flags, value);
		else if (info_class == GB_PROC_INFO_HANDLE_CHECKING)
			WRITE_ONCE(attrs->handle_checking, value);
		else if (value <= 1)
			WRITE_ONCE(attrs->raise_um_exception, value);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_PROC_INFO_HANDLE_TRACING: {
		u32 flags = 0;

		if (buf_len != 0 && buf_len != 4 && buf_len != 8) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & GB_PROCESS_SET_INFORMATION)) {
			st = STATUS_ACCESS_DENIED;
		} else if (buf_len > 0 &&
			   (!buf_ptr || copy_from_user(&flags,
						       (const void __user *)(uintptr_t)buf_ptr,
						       sizeof(flags)))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->handle_tracing_flags, buf_len ? flags : 0U);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_DEFAULT_CPU_SETS:
	case GB_PROC_INFO_ALLOWED_CPU_SETS: {
		u64 mask = 0;

		if (buf_len & 7U) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!(granted & (GB_PROCESS_SET_LIMITED | GB_PROCESS_SET_INFORMATION))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (info_class == GB_PROC_INFO_ALLOWED_CPU_SETS &&
		    !gb_se_single_privilege_check(GB_SE_INCREASE_BASE_PRIORITY, gb_caller_mode())) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
			break;
		}
		if (buf_len > sizeof(mask)) {
			st = GB_STATUS_INVALID_CPU_SET;
			break;
		}
		if (buf_len == sizeof(mask)) {
			if (!buf_ptr ||
			    copy_from_user(&mask, (const void __user *)(uintptr_t)buf_ptr,
					   sizeof(mask))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			if (mask & ~gb_sysinfo_online_cpu_mask(NULL)) {
				st = GB_STATUS_INVALID_CPU_SET;
				break;
			}
		}
		if (info_class == GB_PROC_INFO_DEFAULT_CPU_SETS)
			WRITE_ONCE(attrs->default_cpu_sets, mask);
		else
			WRITE_ONCE(attrs->allowed_cpu_sets, mask);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_PROC_INFO_FAULT_INFO: {
		u32 fi[2];

		if (buf_len != sizeof(fi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & (GB_PROCESS_SET_INFORMATION | GB_PROCESS_SET_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(fi, (const void __user *)(uintptr_t)buf_ptr, sizeof(fi))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->fault_flags, fi[0]);
			WRITE_ONCE(attrs->fault_info, fi[1]);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_POWER_THROTTLING: {
		u32 pt[3];

		if (buf_len != sizeof(pt)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & (GB_PROCESS_SET_INFORMATION | GB_PROCESS_SET_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(pt, (const void __user *)(uintptr_t)buf_ptr, sizeof(pt))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (pt[0] != 1U || (pt[1] & ~0x07U) != 0U || (pt[2] & ~pt[1]) != 0U) {
			st = STATUS_INVALID_PARAMETER;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->power_throttling_control, pt[1]);
			WRITE_ONCE(attrs->power_throttling_state, pt[2]);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_LEAP_SECOND: {
		u32 ls[2];

		if (buf_len < sizeof(ls)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!(granted & (GB_PROCESS_SET_INFORMATION | GB_PROCESS_SET_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
		} else if (!buf_ptr ||
			   copy_from_user(ls, (const void __user *)(uintptr_t)buf_ptr, sizeof(ls))) {
			st = STATUS_ACCESS_VIOLATION;
		} else if (ls[0] > 1U || ls[1] != 0U) {
			st = STATUS_INVALID_PARAMETER;
		} else if (!attrs || gb_ps_has_ended(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
		} else {
			WRITE_ONCE(attrs->leap_second_flags, ls[0]);
			st = STATUS_SUCCESS;
		}
		break;
	}
	case GB_PROC_INFO_COMMAND_LINE:
	case GB_PROC_INFO_MEMBERSHIP:
	case GB_PROC_INFO_EFFECTIVE_IO_PRIORITY:
	case GB_PROC_INFO_EFFECTIVE_PAGE_PRIORITY:
		/* Query only. */
		st = STATUS_INVALID_INFO_CLASS;
		break;
	case GB_PROC_INFO_SCHEDULER_SHARED_DATA:
		if (buf_len != sizeof(HANDLE))
			st = STATUS_INFO_LENGTH_MISMATCH;
		else if (!(granted & GB_PROCESS_SET_INFORMATION))
			st = STATUS_ACCESS_DENIED;
		else if (!attrs || gb_ps_has_ended(proc))
			st = STATUS_PROCESS_IS_TERMINATING;
		else
			st = gb_scheduler_create(proc, buf_ptr);
		break;
	default:
		st = gb_info_set_process(proc, &(struct gb_info_call){ granted, info_class, buf_ptr, buf_len, 0 });
		break;
	}

	if (need_deref)
		gb_ob_dereference(proc);
	return st;
}

/* A duplicate or inherited handle controls exactly the same ETHREAD, with
 * its own granted mask. No operation targets a task by a fresh PID lookup.
 */
static NTSTATUS gb_ps_change_suspension(const u64 *a, bool suspend)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	PETHREAD thread;
	ACCESS_MASK granted, required = GB_THREAD_SUSPEND_RESUME;
	bool need_deref;
	NTSTATUS st;

	st = gb_ps_resolve_thread_handle(h, &thread, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!suspend)
		required |= GB_THREAD_RESUME;
	if (!(granted & required))
		st = STATUS_ACCESS_DENIED;
	else
		st = gb_ps_adjust_suspend_count(thread, suspend, (u32 __user *)(uintptr_t)a[1]);
	if (need_deref)
		gb_ob_dereference(thread);
	return st;
}

NTSTATUS gb_svc_NtSuspendThread(const u64 *a)
{
	return gb_ps_change_suspension(a, true);
}

NTSTATUS gb_svc_NtResumeThread(const u64 *a)
{
	return gb_ps_change_suspension(a, false);
}

/* ---- User APCs ---- */

/* NtQueueApcThreadEx: this in place of the handle of a reserve object */
#define GB_APC_OPTION_SPECIAL 1ULL
/* NtQueueApcThreadEx2: QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */
#define GB_APC_FLAG_SPECIAL   0x00000001U

/* `apc`: the routine and its three arguments */
static NTSTATUS gb_ps_queue_user_apc(u64 handle, const u64 *apc, bool special)
{
	PETHREAD thread;
	ACCESS_MASK granted;
	bool need_deref;
	NTSTATUS st;

	st = gb_ps_resolve_thread_handle((HANDLE)(uintptr_t)handle, &thread, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_THREAD_SET_CONTEXT))
		st = STATUS_ACCESS_DENIED;
	else if (apc[0])
		st = gb_ke_queue_user_apc(thread, apc[0], apc[1], apc[2], apc[3], special);
	if (need_deref)
		gb_ob_dereference(thread);
	return st;
}

/* NtQueueApcThread(HANDLE, PPS_APC_ROUTINE, PVOID, PVOID, PVOID) */
NTSTATUS gb_svc_NtQueueApcThread(const u64 *a)
{
	return gb_ps_queue_user_apc(a[0], &a[1], false);
}

/* NtQueueApcThreadEx(HANDLE, HANDLE ReserveOrOption, PPS_APC_ROUTINE, PVOID, PVOID, PVOID) */
NTSTATUS gb_svc_NtQueueApcThreadEx(const u64 *a)
{
	return gb_ps_queue_user_apc(a[0], &a[2], a[1] == GB_APC_OPTION_SPECIAL);
}

/* NtQueueApcThreadEx2(HANDLE, HANDLE Reserve, ULONG Flags, PPS_APC_ROUTINE, PVOID, PVOID, PVOID) */
NTSTATUS gb_svc_NtQueueApcThreadEx2(const u64 *a)
{
	u32 flags = (u32)a[2];

	/* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT is not implemented; callers check for it. */
	if (flags & ~GB_APC_FLAG_SPECIAL)
		return STATUS_INVALID_PARAMETER;
	return gb_ps_queue_user_apc(a[0], &a[3], flags & GB_APC_FLAG_SPECIAL);
}

/* NtTestAlert(): the queued APCs run when the call returns */
NTSTATUS gb_svc_NtTestAlert(const u64 *a)
{
	(void)a;
	gb_ke_test_alert();
	return STATUS_SUCCESS;
}

int gb_user_apc_ioctl(struct gb_user_apc *req)
{
	struct gb_ke_user_apc apc;

	if (req->op != GB_USER_APC_TAKE)
		return -EINVAL;
	req->nt_status = STATUS_SUCCESS;
	if (!gb_ke_take_user_apc(&apc))
		return 0;
	req->nt_status = STATUS_USER_APC;
	req->flags = apc.special ? 0 : GB_USER_APC_TEST_ALERT;
	req->routine = apc.routine;
	req->args[0] = apc.context;
	req->args[1] = apc.args[0];
	req->args[2] = apc.args[1];
	return 0;
}

/* ---- NtQueryInformationThread / NtSetInformationThread ---- */

/* NtQueryInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryInformationThread(const u64 *a)
{
	HANDLE thread_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	const struct gb_ps_layout *l = &gb_ps_layout;
	PETHREAD thread = NULL;
	ACCESS_MASK granted;
	bool need_deref = false;
	NTSTATUS st;

	st = gb_ps_resolve_thread_handle(thread_h, &thread, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;

	switch (info_class) {
	case GB_THRD_INFO_SCHEDULER_SLOT: {
		u64 address = 0;

		st = granted & GB_THREAD_QUERY_INFO ?
			gb_scheduler_query(thread, &address) : STATUS_ACCESS_DENIED;
		if (NT_SUCCESS(st))
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &address, sizeof(address));
		break;
	}
	case GB_THRD_INFO_WOW64_CONTEXT:
		st = buf_len != GB_WOW64_CONTEXT_BYTES ? STATUS_INFO_LENGTH_MISMATCH :
		     !(granted & GB_THREAD_GET_CONTEXT) ? STATUS_ACCESS_DENIED :
							  gb_pause_context32(thread, buf_ptr, false);
		if (NT_SUCCESS(st) && ret_ptr)
			st = gb_ps_write_u32_user(ret_ptr, buf_len);
		break;
	case GB_THRD_INFO_SUSPEND_COUNT: {
		u32 count;

		if (!(granted & (GB_THREAD_QUERY_INFO | GB_THREAD_QUERY_LIMITED))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		st = gb_ps_suspend_count(thread, &count);
		if (NT_SUCCESS(st))
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &count, sizeof(count));
		break;
	}
	case GB_THRD_INFO_BASIC: {
		struct gb_thread_basic_info_u tbi;
		const CLIENT_ID *cid = gb_ps_field(thread, l->ethread_cid);

		(void)gb_ps_has_ended(thread);
		memset(&tbi, 0, sizeof(tbi));
		/* As long as it can be waited for it is still active. */
		tbi.exit_status = gb_ke_read_state((DISPATCHER_HEADER *)thread) ?
				  READ_ONCE(*(s32 *)gb_ps_field(thread, l->ethread_exit_status)) : STATUS_PENDING;
		tbi.teb_base_address = READ_ONCE(*(u64 *)gb_ps_field(thread, l->kthread_teb));
		tbi.unique_process = (u64)(uintptr_t)cid->UniqueProcess;
		tbi.unique_thread = (u64)(uintptr_t)cid->UniqueThread;
		tbi.affinity_mask = gb_info_thread_affinity(thread);
		tbi.priority = (s32)(*(s8 *)gb_ps_field(thread, l->kthread_priority));
		tbi.base_priority = gb_ps_thread_priority_delta(thread);
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &tbi, sizeof(tbi));
		break;
	}
	case GB_THRD_INFO_TIMES: {
		struct gb_kernel_user_times_u times;
		u64 user_ns, kernel_ns;

		(void)gb_ps_has_ended(thread);
		memset(&times, 0, sizeof(times));
		times.create_time =
			(s64)READ_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_create_time));
		times.exit_time =
			(s64)READ_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_exit_time));
		gb_ps_thread_times(thread, &user_ns, &kernel_ns);
		times.user_time = (s64)(user_ns / GB_NS_PER_100NS);
		times.kernel_time = (s64)(kernel_ns / GB_NS_PER_100NS);
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &times, sizeof(times));
		break;
	}
	case GB_THRD_INFO_WIN32_START_ADDR: {
		u64 addr = READ_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_win32_start_address));

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &addr, sizeof(addr));
		break;
	}
	case GB_THRD_INFO_AM_I_LAST_THREAD:
	case GB_THRD_INFO_IS_IO_PENDING: {
		u32 val = info_class == GB_THRD_INFO_AM_I_LAST_THREAD && gb_ps_am_last_thread(thread);

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &val, sizeof(val));
		break;
	}
	case GB_THRD_INFO_IS_TERMINATED: {
		u32 terminated;

		(void)gb_ps_has_ended(thread);
		terminated = (READ_ONCE(*(u32 *)gb_ps_field(thread,
			      l->ethread_cross_thread_flags)) & GB_ETHREAD_CROSS_TERMINATED) ? 1U : 0U;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &terminated,
					  sizeof(terminated));
		break;
	}
	case GB_THRD_INFO_NAME: {
		u16 name_bytes = gb_ps_copy_thread_name(thread, NULL, 0);
		u32 needed = (u32)(sizeof(UNICODE_STRING) + name_bytes);
		UNICODE_STRING us;
		WCHAR *kbuf = NULL;

		st = gb_ps_write_u32_user(ret_ptr, needed);
		if (!NT_SUCCESS(st))
			break;
		if (buf_len < needed) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (!buf_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		memset(&us, 0, sizeof(us));
		if (name_bytes > 0) {
			kbuf = kmalloc(name_bytes, GFP_KERNEL);
			if (!kbuf) {
				st = STATUS_NO_MEMORY;
				break;
			}
			gb_ps_copy_thread_name(thread, kbuf, name_bytes);
			us.Length = name_bytes;
			us.MaximumLength = name_bytes;
			us.Buffer = (WCHAR *)(uintptr_t)(buf_ptr + sizeof(UNICODE_STRING));
		}
		if (copy_to_user((void __user *)(uintptr_t)buf_ptr, &us, sizeof(us)) ||
		    (kbuf && copy_to_user((void __user *)(uintptr_t)(buf_ptr + sizeof(UNICODE_STRING)),
					  kbuf, name_bytes)))
			st = STATUS_ACCESS_VIOLATION;
		else
			st = STATUS_SUCCESS;
		kfree(kbuf);
		break;
	}
	default:
		st = gb_info_query_thread(thread, &(struct gb_info_call){ granted, info_class, buf_ptr, buf_len, ret_ptr });
		break;
	}

	if (need_deref)
		gb_ob_dereference(thread);
	return st;
}

/* NtSetInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG) */
NTSTATUS gb_svc_NtSetInformationThread(const u64 *a)
{
	HANDLE thread_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 info_ptr = a[2];
	u32 len = (u32)a[3];
	const struct gb_ps_layout *l = &gb_ps_layout;
	PETHREAD thread = NULL;
	ACCESS_MASK granted;
	bool need_deref = false;
	NTSTATUS st;

	st = gb_ps_resolve_thread_handle(thread_h, &thread, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;

	switch (info_class) {
	case GB_THRD_INFO_SCHEDULER_SLOT:
		st = granted & GB_THREAD_SET_INFO ?
			gb_scheduler_set(thread, info_ptr, len) : STATUS_ACCESS_DENIED;
		break;
	case GB_THRD_INFO_WOW64_CONTEXT:
		st = len != GB_WOW64_CONTEXT_BYTES ? STATUS_INFO_LENGTH_MISMATCH :
		     !(granted & GB_THREAD_SET_CONTEXT) ? STATUS_ACCESS_DENIED :
							  gb_pause_context32(thread, info_ptr, true);
		break;
	case GB_THRD_INFO_IMPERSONATION_TOKEN:
		st = gb_se_set_thread_impersonation_token(thread, info_ptr, len);
		break;
	case GB_THRD_INFO_PRIORITY: {
		s32 prio = 0;

		if (!info_ptr || len != sizeof(prio)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&prio, (const void __user *)(uintptr_t)info_ptr, sizeof(prio))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (prio < 1 || prio > 31) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		gb_ps_set_priority(thread, -1, prio);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_THRD_INFO_BASE_PRIORITY: {
		s32 delta = 0;

		if (len != sizeof(delta)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!(granted & GB_THREAD_SET_LIMITED)) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
		if (copy_from_user(&delta, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(delta))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (abs(delta) > 2 && abs(delta) != 16) /* the ends of the range are 16 and -16 */
			st = STATUS_INVALID_PARAMETER;
		else
			st = gb_ps_set_thread_priority_delta(thread, delta, NULL);
		break;
	}
	case GB_THRD_INFO_WIN32_START_ADDR: {
		u64 addr = 0;

		if (!info_ptr || len != sizeof(addr)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&addr, (const void __user *)(uintptr_t)info_ptr, sizeof(addr))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		WRITE_ONCE(*(u64 *)gb_ps_field(thread, l->ethread_win32_start_address), addr);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_THRD_INFO_IDEAL_PROCESSOR: { /* the answer is the one before; 64 only asks */
		struct gb_ps_thread_attrs *own = gb_ps_thread_attrs(thread);
		u32 wanted;

		if (len != sizeof(wanted))
			st = STATUS_INFO_LENGTH_MISMATCH;
		else if (!info_ptr || get_user(wanted, (u32 __user *)(uintptr_t)info_ptr))
			st = STATUS_ACCESS_VIOLATION;
		else if (!(granted & GB_THREAD_SET_INFO))
			st = STATUS_ACCESS_DENIED;
		else if (wanted > GB_ONLY_ASK_FOR_PROCESSOR)
			st = STATUS_INVALID_PARAMETER;
		else {
			st = (NTSTATUS)READ_ONCE(own->ideal_processor);
			if (wanted < num_online_cpus())
				gb_ps_set_ideal_processor(thread, (u8)wanted);
		}
		break;
	}
	case GB_THRD_INFO_HIDE_FROM_DEBUGGER:
		if (len != 0) {
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else {
			u32 *cf = gb_ps_field(thread, l->ethread_cross_thread_flags);

			WRITE_ONCE(*cf, READ_ONCE(*cf) | GB_ETHREAD_CROSS_HIDE_FROM_DBG);
			st = STATUS_SUCCESS;
		}
		break;
	case GB_THRD_INFO_NAME: {
		UNICODE_STRING us;
		WCHAR *kbuf = NULL;

		if (!info_ptr || len != sizeof(us)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&us, (const void __user *)(uintptr_t)info_ptr, sizeof(us))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if ((us.Length & 1) || us.Length > 4096) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (us.Length > 0) {
			if (!us.Buffer) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			kbuf = kmalloc(us.Length, GFP_KERNEL);
			if (!kbuf) {
				st = STATUS_NO_MEMORY;
				break;
			}
			if (copy_from_user(kbuf, (const void __user *)us.Buffer, us.Length)) {
				kfree(kbuf);
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		st = gb_ps_set_thread_name(thread, kbuf, us.Length);
		kfree(kbuf);
		break;
	}
	default:
		st = gb_info_set_thread(thread, &(struct gb_info_call){ granted, info_class, info_ptr, len, 0 });
		break;
	}

	if (need_deref)
		gb_ob_dereference(thread);
	return st;
}

/* ---- NtGetNextProcess / NtGetNextThread ---- */

/* NtGetNextProcess(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttrs, ULONG Flags, PHANDLE NewHandle) */
NTSTATUS gb_svc_NtGetNextProcess(const u64 *a)
{
	HANDLE prev_h = (HANDLE)(uintptr_t)a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	ULONG handle_attrs = ((ULONG)a[2]) & GB_OBJ_INHERIT;
	u64 out_ptr = a[4];
	PVOID prev_obj = NULL;
	PEPROCESS next;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (prev_h) {
		st = gb_ob_reference_by_handle(prev_h, gb_ps_process_type, &prev_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}

	next = gb_ps_next_process(prev_obj);
	if (prev_obj)
		gb_ob_dereference(prev_obj);
	/* Processes the caller may not open are left out. */
	while (next && !NT_SUCCESS(gb_ps_check_protection(gb_ps_current_process(), next,
							  gb_ps_map_process_access(desired),
							  false))) {
		PEPROCESS skipped = next;

		next = gb_ps_next_process(skipped);
		gb_ps_dereference(skipped);
	}
	if (!next)
		return STATUS_NO_MORE_ENTRIES;

	st = gb_ob_create_handle(next, gb_ps_map_process_access(desired), handle_attrs, &h);
	gb_ps_dereference(next);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ps_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/* NtGetNextThread(HANDLE ProcessHandle, HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttrs, ULONG Flags, PHANDLE NewHandle) */
NTSTATUS gb_svc_NtGetNextThread(const u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	HANDLE prev_h = (HANDLE)(uintptr_t)a[1];
	ACCESS_MASK desired = (ACCESS_MASK)a[2];
	ULONG handle_attrs = ((ULONG)a[3]) & GB_OBJ_INHERIT;
	u64 out_ptr = a[5];
	PEPROCESS proc = NULL;
	bool proc_deref = false;
	PVOID prev_obj = NULL;
	PETHREAD next;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	st = gb_ps_resolve_process_handle(proc_h, &proc, NULL, &proc_deref);
	if (!NT_SUCCESS(st))
		return st;

	if (prev_h) {
		st = gb_ob_reference_by_handle(prev_h, gb_ps_thread_type, &prev_obj, NULL);
		if (!NT_SUCCESS(st)) {
			if (proc_deref)
				gb_ob_dereference(proc);
			return st;
		}
	}

	next = gb_ps_next_thread(proc, prev_obj);
	if (prev_obj)
		gb_ob_dereference(prev_obj);
	if (proc_deref)
		gb_ob_dereference(proc);
	if (!next)
		return STATUS_NO_MORE_ENTRIES;

	st = gb_ps_check_protection(gb_ps_current_process(), gb_ps_thread_process(next),
				    gb_ps_map_thread_access(desired), true);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(next, gb_ps_map_thread_access(desired), handle_attrs, &h);
	gb_ps_dereference(next);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ps_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/* NtAllocateVirtualMemory / NtFreeVirtualMemory for a specific process.
 * Keep the object referenced across probes, the target-mm operation, and
 * publication. A numeric PID never authorizes an allocation or a release.
 */
static NTSTATUS gb_ps_private_vm(const u64 *a, bool release)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u64 __user *base_out = (u64 __user *)(uintptr_t)a[1];
	u64 __user *size_out = (u64 __user *)(uintptr_t)a[release ? 2 : 3];
	ULONG type = (ULONG)a[release ? 3 : 4];
	ULONG prot = release ? 0 : (ULONG)a[5];
	ULONG_PTR zero = release ? 0 : a[2];
	PEPROCESS proc;
	ACCESS_MASK granted;
	bool deref;
	u64 requested, bytes;
	PVOID base;
	SIZE_T len;
	NTSTATUS st;

	if (h == (HANDLE)(uintptr_t)0xffffffffULL)
		h = GB_CURRENT_PROCESS_HANDLE;
	st = gb_ps_resolve_process_handle(h, &proc, &granted, &deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & GB_PROCESS_VM_OPERATION)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	if (!base_out || !size_out || get_user(requested, base_out) ||
		get_user(bytes, size_out) || put_user(requested, base_out) ||
		put_user(bytes, size_out)) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (base_out == size_out) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (!release && !requested && !zero &&
		READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process)))
		zero = 32;
	base = (PVOID)(uintptr_t)requested;
	len = bytes;
	st = gb_section_private_vm(proc, &base, zero, &len, type, prot, release);
	if (NT_SUCCESS(st) &&
		(put_user((u64)(uintptr_t)base, base_out) || put_user((u64)len, size_out))) {
		/* A failed copy must never free a region we merely recommitted. */
		if (!release && (!requested || (type & 0x2000U))) {
			len = 0;
			gb_section_private_vm(proc, &base, 0, &len, 0x8000U, 0, true);
		}
		st = STATUS_ACCESS_VIOLATION;
	}
out:
	if (deref)
		gb_ob_dereference(proc);
	return st;
}

NTSTATUS gb_svc_NtAllocateVirtualMemory(const u64 *a)
{
	return gb_ps_private_vm(a, false);
}

NTSTATUS gb_svc_NtFreeVirtualMemory(const u64 *a)
{
	return gb_ps_private_vm(a, true);
}

/* ---- NtReadVirtualMemory / NtWriteVirtualMemory ---- */

static NTSTATUS gb_ps_vm_rw(const u64 *a, bool write)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	unsigned long remote_addr = (unsigned long)a[1];
	u64 local_ptr = a[2];
	size_t count = (size_t)a[3];
	u64 done_ptr = a[4];
	PEPROCESS proc = NULL;
	ACCESS_MASK granted = 0;
	bool need_deref = false;
	struct gb_ps_vm_target target;
	u8 *kbuf = NULL;
	size_t done = 0;
	NTSTATUS st = STATUS_SUCCESS;

	st = gb_ps_resolve_process_handle(proc_h, &proc, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & (write ? GB_PROCESS_VM_WRITE : GB_PROCESS_VM_READ)) ||
	    (!need_deref && proc != gb_ps_thread_process(gb_ps_current_thread()))) {
		st = STATUS_ACCESS_DENIED;
		goto drop;
	}
	st = gb_ps_get_vm_target(proc, &target);
	if (!NT_SUCCESS(st)) {
		if (st == STATUS_PROCESS_IS_TERMINATING) {
			st = STATUS_PARTIAL_COPY;
			goto report;
		}
		goto drop;
	}
	if (!count)
		goto release;
	if (!local_ptr || !access_ok((void __user *)(uintptr_t)local_ptr, count)) {
		st = STATUS_ACCESS_VIOLATION;
		goto release;
	}
	if (remote_addr >= TASK_SIZE_MAX || count > TASK_SIZE_MAX - remote_addr) {
		st = STATUS_PARTIAL_COPY;
		goto release;
	}

	kbuf = kmalloc(min_t(size_t, count, PAGE_SIZE), GFP_KERNEL);
	if (!kbuf) {
		st = STATUS_NO_MEMORY;
		goto release;
	}

	while (done < count) {
		size_t chunk = min_t(size_t, count - done, PAGE_SIZE);
		int n;

		if (write && copy_from_user(kbuf, (const void __user *)(uintptr_t)(local_ptr + done),
					    chunk)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		n = gb_ps_access_vm_target(&target, remote_addr + done, kbuf, (int)chunk, write);
		if (n <= 0) {
			st = STATUS_PARTIAL_COPY;
			break;
		}
		if (!write && copy_to_user((void __user *)(uintptr_t)(local_ptr + done), kbuf,
					   (size_t)n)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		done += (size_t)n;
		if ((size_t)n < chunk) {
			st = STATUS_PARTIAL_COPY;
			break;
		}
	}

release:
	kfree(kbuf);
	gb_ps_put_vm_target(&target);
report:
	if (done_ptr && copy_to_user((void __user *)(uintptr_t)done_ptr, &done, sizeof(done)))
		st = STATUS_ACCESS_VIOLATION;
drop:
	if (need_deref)
		gb_ob_dereference(proc);
	return st;
}

NTSTATUS gb_svc_NtReadVirtualMemory(const u64 *a)
{
	return gb_ps_vm_rw(a, false);
}

NTSTATUS gb_svc_NtWriteVirtualMemory(const u64 *a)
{
	return gb_ps_vm_rw(a, true);
}

/* NtRegisterThreadTerminatePort(HANDLE PortHandle) */
NTSTATUS gb_svc_NtRegisterThreadTerminatePort(const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	PETHREAD thread;
	PVOID port = NULL;
	NTSTATUS st;

	if (!port_h || gb_ob_is_out_of_reach(port_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port, NULL);
	if (!NT_SUCCESS(st))
		return st;
	thread = gb_ps_current_thread();
	if (!thread) {
		gb_ob_dereference(port);
		return STATUS_NO_MEMORY;
	}
	st = gb_ps_register_thread_terminate_port(thread, port);
	gb_ob_dereference(port);
	return st;
}

/* ---- Thread / Process State Change objects (Windows 11) ---- */

static ACCESS_MASK gb_ps_map_state_change_access(ACCESS_MASK desired)
{
	ACCESS_MASK m = desired;

	if (m & (GB_MAXIMUM_ALLOWED | GB_GENERIC_ALL))
		return 0x001F0003U;
	if (m & GB_GENERIC_READ)
		m = (m & ~GB_GENERIC_READ) | 0x00020001U;
	if (m & GB_GENERIC_WRITE)
		m = (m & ~GB_GENERIC_WRITE) | 0x00020002U;
	if (m & GB_GENERIC_EXECUTE)
		m = (m & ~GB_GENERIC_EXECUTE) | 0x00120000U;
	return m & 0x001F0003U;
}

static NTSTATUS gb_ps_create_state_change(const u64 *a, bool is_process)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	HANDLE target_h = (HANDLE)(uintptr_t)a[3];
	u64 flags = a[4];
	ULONG handle_attrs = 0;
	PVOID target = NULL;
	ACCESS_MASK target_granted = 0;
	bool need_deref = false;
	PVOID sc_obj = NULL;
	struct gb_ps_state_change *sc;
	HANDLE out_h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (flags != 0)
		return STATUS_INVALID_PARAMETER;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes & GB_OBJ_INHERIT;
	}

	if (is_process) {
		PEPROCESS proc = NULL;

		st = gb_ps_resolve_process_handle(target_h, &proc, &target_granted, &need_deref);
		if (!NT_SUCCESS(st))
			return st;
		if (!(target_granted & GB_PROCESS_SUSPEND_RESUME)) {
			if (need_deref)
				gb_ob_dereference(proc);
			return STATUS_ACCESS_DENIED;
		}
		target = proc;
	} else {
		PETHREAD thread = NULL;

		st = gb_ps_resolve_thread_handle(target_h, &thread, &target_granted, &need_deref);
		if (!NT_SUCCESS(st))
			return st;
		if (!(target_granted & GB_THREAD_SUSPEND_RESUME)) {
			if (need_deref)
				gb_ob_dereference(thread);
			return STATUS_ACCESS_DENIED;
		}
		target = thread;
	}

	if (!gb_ps_reference(target)) {
		if (need_deref)
			gb_ob_dereference(target);
		return is_process ? STATUS_PROCESS_IS_TERMINATING : STATUS_THREAD_IS_TERMINATING;
	}
	if (need_deref)
		gb_ob_dereference(target);

	st = gb_ob_create_object(is_process ? gb_ps_process_state_change_type :
					      gb_ps_thread_state_change_type,
				 NULL, 0, NULL, sizeof(*sc), &sc_obj);
	if (!NT_SUCCESS(st)) {
		gb_ps_dereference(target);
		return st;
	}
	sc = sc_obj;
	mutex_init(&sc->lock);
	sc->target = target;
	sc->is_process = is_process;
	sc->suspended = false;
	sc->held_start_suspend = false;

	st = gb_ob_create_handle(sc_obj, gb_ps_map_state_change_access(desired),
				 handle_attrs, &out_h);
	gb_ob_dereference(sc_obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ps_write_handle_user(out_ptr, out_h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(out_h);
	return st;
}

static NTSTATUS gb_ps_change_state(const u64 *a, bool is_process)
{
	HANDLE sc_h = (HANDLE)(uintptr_t)a[0];
	HANDLE target_h = (HANDLE)(uintptr_t)a[1];
	u32 action = (u32)a[2];
	u64 flags = a[5];
	PVOID sc_obj = NULL;
	struct gb_ps_state_change *sc;
	PVOID target = NULL;
	bool need_deref = false;
	NTSTATUS st;

	if (flags != 0)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_is_out_of_reach(sc_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(sc_h,
				       is_process ? gb_ps_process_state_change_type :
						    gb_ps_thread_state_change_type,
				       &sc_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	sc = sc_obj;

	if (is_process) {
		PEPROCESS proc = NULL;

		st = gb_ps_resolve_process_handle(target_h, &proc, NULL, &need_deref);
		target = proc;
	} else {
		PETHREAD thread = NULL;

		st = gb_ps_resolve_thread_handle(target_h, &thread, NULL, &need_deref);
		target = thread;
	}
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(sc_obj);
		return st;
	}
	if (sc->target != target) {
		if (need_deref)
			gb_ob_dereference(target);
		gb_ob_dereference(sc_obj);
		return STATUS_INVALID_PARAMETER;
	}
	if (need_deref)
		gb_ob_dereference(target);

	if (action > 1U) {
		gb_ob_dereference(sc_obj);
		return STATUS_INVALID_INFO_CLASS;
	}

	mutex_lock(&sc->lock);
	if (action == 0U) { /* Suspend */
		if (!sc->suspended) {
			if (is_process) {
				gb_ps_adjust_freeze_count((PEPROCESS)sc->target, true);
			} else if ((PETHREAD)sc->target != gb_ps_current_thread()) {
				if (NT_SUCCESS(gb_ps_adjust_suspend_count((PETHREAD)sc->target,
									  true, NULL)))
					sc->held_start_suspend = true;
			}
			sc->suspended = true;
		}
		st = STATUS_SUCCESS;
	} else { /* Resume (action == 1) */
		if (sc->suspended) {
			if (is_process) {
				gb_ps_adjust_freeze_count((PEPROCESS)sc->target, false);
			} else if (sc->held_start_suspend) {
				(void)gb_ps_adjust_suspend_count((PETHREAD)sc->target,
								 false, NULL);
				sc->held_start_suspend = false;
			}
			sc->suspended = false;
		}
		st = STATUS_SUCCESS;
	}
	mutex_unlock(&sc->lock);
	gb_ob_dereference(sc_obj);
	return st;
}

NTSTATUS gb_svc_NtCreateThreadStateChange(const u64 *a);
NTSTATUS gb_svc_NtCreateThreadStateChange(const u64 *a)
{
	return gb_ps_create_state_change(a, false);
}

NTSTATUS gb_svc_NtChangeThreadState(const u64 *a);
NTSTATUS gb_svc_NtChangeThreadState(const u64 *a)
{
	return gb_ps_change_state(a, false);
}

NTSTATUS gb_svc_NtCreateProcessStateChange(const u64 *a);
NTSTATUS gb_svc_NtCreateProcessStateChange(const u64 *a)
{
	return gb_ps_create_state_change(a, true);
}

NTSTATUS gb_svc_NtChangeProcessState(const u64 *a);
NTSTATUS gb_svc_NtChangeProcessState(const u64 *a)
{
	return gb_ps_change_state(a, true);
}

/* ---- Kernel Job Object system services ---- */

#define GB_JOB_ASSIGN_PROCESS          0x00000001U
#define GB_JOB_SET_ATTRIBUTES          0x00000002U
#define GB_JOB_QUERY                   0x00000004U
#define GB_JOB_TERMINATE               0x00000008U
#define GB_JOB_SET_SECURITY_ATTRIBUTES 0x00000010U
#define GB_PROCESS_SET_QUOTA           0x00000100U

#define GB_JOB_INFO_BASIC_ACCOUNTING       1U
#define GB_JOB_INFO_BASIC_LIMIT            2U
#define GB_JOB_INFO_BASIC_PID_LIST         3U
#define GB_JOB_INFO_BASIC_UI_RESTRICTIONS  4U
#define GB_JOB_INFO_SECURITY_LIMIT         5U
#define GB_JOB_INFO_END_OF_JOB_TIME        6U
#define GB_JOB_INFO_ASSOCIATE_COMPLETION   7U
#define GB_JOB_INFO_BASIC_AND_IO_ACCT      8U
#define GB_JOB_INFO_EXTENDED_LIMIT         9U
#define GB_JOB_INFO_GROUP                  11U
#define GB_JOB_INFO_NOTIFICATION_LIMIT     12U
#define GB_JOB_INFO_LIMIT_VIOLATION        13U
#define GB_JOB_INFO_GROUP_EX               14U
#define GB_JOB_INFO_CPU_RATE_CONTROL       15U
#define GB_JOB_INFO_COMPLETION_FILTER      16U
#define GB_JOB_INFO_COMPLETION_COUNTER     17U
#define GB_JOB_INFO_NET_RATE_CONTROL       32U
#define GB_JOB_INFO_NOTIFICATION_LIMIT_2   33U
#define GB_JOB_INFO_LIMIT_VIOLATION_2      34U

#define GB_JOB_EXTENDED_LIMIT_2   152U /* the later version ends with one more word */
#define GB_JOB_PEAK_MEMORY_OFFSET 136U

/* NtCreateJobObject(PHANDLE JobHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes) */
NTSTATUS gb_svc_NtCreateJobObject(const u64 *a)
{
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ps_job_type,
				sizeof(struct gb_ps_job), gb_ps_job_init_body, NULL);
}

/* NtOpenJobObject(PHANDLE JobHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes) */
NTSTATUS gb_svc_NtOpenJobObject(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ps_job_type, 0);
}

/* NtAssignProcessToJobObject(HANDLE JobHandle, HANDLE ProcessHandle) */
NTSTATUS gb_svc_NtAssignProcessToJobObject(const u64 *a)
{
	HANDLE job_h = (HANDLE)(uintptr_t)a[0];
	HANDLE proc_h = (HANDLE)(uintptr_t)a[1];
	PVOID job_obj = NULL;
	PEPROCESS proc = NULL;
	ACCESS_MASK proc_granted = 0;
	bool need_deref = false;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(job_h, gb_ps_job_type, GB_JOB_ASSIGN_PROCESS, &job_obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ps_resolve_process_handle(proc_h, &proc, &proc_granted, &need_deref);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(job_obj);
		return st;
	}
	if ((proc_granted & (GB_PROCESS_SET_QUOTA | GB_PROCESS_TERMINATE)) !=
	    (GB_PROCESS_SET_QUOTA | GB_PROCESS_TERMINATE)) {
		st = STATUS_ACCESS_DENIED;
	} else {
		st = gb_ps_job_assign((struct gb_ps_job *)job_obj, proc);
	}
	if (need_deref)
		gb_ob_dereference(proc);
	gb_ob_dereference(job_obj);
	return st;
}

/* NtTerminateJobObject(HANDLE JobHandle, NTSTATUS ExitStatus) */
NTSTATUS gb_svc_NtTerminateJobObject(const u64 *a)
{
	HANDLE job_h = (HANDLE)(uintptr_t)a[0];
	NTSTATUS exit_st = (NTSTATUS)(u32)a[1];
	PVOID job_obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(job_h, gb_ps_job_type, GB_JOB_TERMINATE, &job_obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ps_job_terminate((struct gb_ps_job *)job_obj, exit_st);
	gb_ob_dereference(job_obj);
	return st;
}

/* NtIsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle) */
NTSTATUS gb_svc_NtIsProcessInJob(const u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	HANDLE job_h = (HANDLE)(uintptr_t)a[1];
	PEPROCESS proc = NULL;
	PVOID job_obj = NULL;
	ACCESS_MASK proc_granted = 0;
	bool need_deref = false;
	NTSTATUS st;

	st = gb_ps_resolve_process_handle(proc_h, &proc, &proc_granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(proc_granted & (GB_PROCESS_QUERY | GB_PROCESS_QUERY_LIMITED))) {
		if (need_deref)
			gb_ob_dereference(proc);
		return STATUS_ACCESS_DENIED;
	}
	if (job_h) {
		st = gb_ob_reference_user_granted(job_h, gb_ps_job_type, GB_JOB_QUERY, &job_obj);
		if (!NT_SUCCESS(st)) {
			if (need_deref)
				gb_ob_dereference(proc);
			return st;
		}
	}
	st = gb_ps_job_is_member(proc, (struct gb_ps_job *)job_obj);
	if (job_obj)
		gb_ob_dereference(job_obj);
	if (need_deref)
		gb_ob_dereference(proc);
	return st;
}

/* NtQueryInformationJobObject(HANDLE JobHandle, ULONG InfoClass, PVOID Info, ULONG Len, PULONG RetLen) */
NTSTATUS gb_svc_NtQueryInformationJobObject(const u64 *a)
{
	HANDLE job_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	PVOID job_obj = NULL;
	struct gb_ps_job *job;
	NTSTATUS st = STATUS_SUCCESS;
	bool fits;

	if (job_h) {
		st = gb_ob_reference_user_granted(job_h, gb_ps_job_type, GB_JOB_QUERY, &job_obj);
		if (!NT_SUCCESS(st))
			return st;
	} else {
		job_obj = gb_ps_job_reference_for_process(gb_ps_current_process());
		if (!job_obj)
			return STATUS_ACCESS_DENIED;
	}
	job = (struct gb_ps_job *)job_obj;
	st = gb_job_check(info_class, buf_len, false, &fits);
	if (!NT_SUCCESS(st)) {
		if (fits)
			(void)gb_ps_write_u32_user(ret_ptr, buf_len);
		gb_ob_dereference(job_obj);
		return st;
	}

	switch (info_class) {
	case GB_JOB_INFO_BASIC_ACCOUNTING:
	case GB_JOB_INFO_BASIC_AND_IO_ACCT: {
		struct {
			struct gb_job_accounting basic;
			u64 io[6]; /* operations and bytes: read, write, other */
		} acct = {};
		struct gb_ps_job_usage use;

		gb_job_accounting(job, &acct.basic, &use);
		acct.io[0] = use.reads;
		acct.io[1] = use.writes;
		acct.io[3] = use.read_bytes;
		acct.io[4] = use.written_bytes;
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &acct,
					  info_class == GB_JOB_INFO_BASIC_ACCOUNTING ?
					  sizeof(acct.basic) : sizeof(acct));
		break;
	}
	case GB_JOB_INFO_BASIC_LIMIT: {
		u8 basic[64];

		gb_ps_job_lock_acquire();
		memcpy(basic, job->extended_limits, sizeof(basic));
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, basic, sizeof(basic));
		break;
	}
	case GB_JOB_INFO_EXTENDED_LIMIT: {
		u8 ext[GB_JOB_EXTENDED_LIMIT_2] = {};
		struct gb_ps_job_usage use;

		gb_ps_job_usage(job, &use);
		gb_ps_job_lock_acquire();
		memcpy(ext, job->extended_limits, sizeof(job->extended_limits));
		gb_ps_job_lock_release();
		memcpy(ext + GB_JOB_PEAK_MEMORY_OFFSET, &use.peak_private_bytes, sizeof(u64));
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, ext, buf_len);
		break;
	}
	case GB_JOB_INFO_BASIC_PID_LIST: {
		u32 max_pids, total = 0, written = 0, out_bytes;
		u64 *pids = NULL;
		u32 hdr[2];

		if (buf_len < 8U) {
			(void)gb_ps_write_u32_user(ret_ptr, 8U);
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!buf_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		max_pids = (buf_len - 8U) / sizeof(u64);
		if (max_pids > 4096U)
			max_pids = 4096U;
		if (max_pids) {
			pids = kmalloc_array(max_pids, sizeof(*pids), GFP_KERNEL);
			if (!pids) {
				st = STATUS_INSUFFICIENT_RESOURCES;
				break;
			}
		}
		st = gb_ps_job_query_pids(job, pids, max_pids, &total, &written);
		hdr[0] = total;
		hdr[1] = written;
		out_bytes = 8U + written * (u32)sizeof(u64);
		if (copy_to_user((void __user *)(uintptr_t)buf_ptr, hdr, sizeof(hdr)) ||
		    (written && copy_to_user((void __user *)(uintptr_t)(buf_ptr + 8U),
					     pids, written * sizeof(u64)))) {
			st = STATUS_ACCESS_VIOLATION;
		} else {
			NTSTATUS rst = gb_ps_write_u32_user(ret_ptr, out_bytes);

			if (!NT_SUCCESS(rst))
				st = rst;
		}
		kfree(pids);
		break;
	}
	case GB_JOB_INFO_BASIC_UI_RESTRICTIONS: {
		u32 uir;

		gb_ps_job_lock_acquire();
		uir = job->ui_restrictions;
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &uir, sizeof(uir));
		break;
	}
	case GB_JOB_INFO_SECURITY_LIMIT: {
		u8 sec[40];

		memset(sec, 0, sizeof(sec));
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, sec, sizeof(sec));
		break;
	}
	case GB_JOB_INFO_END_OF_JOB_TIME: {
		u32 act;

		gb_ps_job_lock_acquire();
		act = job->end_of_job_action;
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &act, sizeof(act));
		break;
	}
	case GB_JOB_INFO_GROUP: {
		u16 grp = 0;

		if (buf_len < sizeof(grp)) {
			(void)gb_ps_write_u32_user(ret_ptr, sizeof(grp));
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!buf_ptr ||
			   copy_to_user((void __user *)(uintptr_t)buf_ptr, &grp, sizeof(grp))) {
			st = STATUS_ACCESS_VIOLATION;
		} else {
			st = gb_ps_write_u32_user(ret_ptr, sizeof(grp));
		}
		break;
	}
	case GB_JOB_INFO_GROUP_EX: {
		struct {
			u64 mask;
			u16 group;
			u16 reserved[3];
		} ga = { .mask = 0 };
		u32 ncpu = num_online_cpus();

		ga.mask = ncpu >= 64U ? ~0ULL : ((1ULL << ncpu) - 1ULL);
		if (buf_len < sizeof(ga)) {
			(void)gb_ps_write_u32_user(ret_ptr, sizeof(ga));
			st = STATUS_INFO_LENGTH_MISMATCH;
		} else if (!buf_ptr ||
			   copy_to_user((void __user *)(uintptr_t)buf_ptr, &ga, sizeof(ga))) {
			st = STATUS_ACCESS_VIOLATION;
		} else {
			st = gb_ps_write_u32_user(ret_ptr, sizeof(ga));
		}
		break;
	}
	case GB_JOB_INFO_NOTIFICATION_LIMIT:
	case GB_JOB_INFO_NOTIFICATION_LIMIT_2: {
		u8 notif[72];

		gb_ps_job_lock_acquire();
		memcpy(notif, job->notification_limit, sizeof(notif));
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, notif, buf_len);
		break;
	}
	case GB_JOB_INFO_LIMIT_VIOLATION:
	case GB_JOB_INFO_LIMIT_VIOLATION_2: {
		u8 viol[104] = {};

		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, viol, buf_len);
		break;
	}
	case GB_JOB_INFO_CPU_RATE_CONTROL: {
		u8 rate[sizeof(job->cpu_rate_control)];

		gb_ps_job_lock_acquire();
		memcpy(rate, job->cpu_rate_control, sizeof(rate));
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, rate, sizeof(rate));
		break;
	}
	case GB_JOB_INFO_COMPLETION_FILTER: {
		u32 flt;

		gb_ps_job_lock_acquire();
		flt = job->completion_filter;
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &flt, sizeof(flt));
		break;
	}
	case GB_JOB_INFO_COMPLETION_COUNTER: {
		u64 cnt;

		gb_ps_job_lock_acquire();
		cnt = job->messages;
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, &cnt, sizeof(cnt));
		break;
	}
	case GB_JOB_INFO_NET_RATE_CONTROL: {
		u8 net[sizeof(job->net_rate_control)];

		gb_ps_job_lock_acquire();
		memcpy(net, job->net_rate_control, sizeof(net));
		gb_ps_job_lock_release();
		st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, net, sizeof(net));
		break;
	}
	default: {
		union gb_job_answer *answer = kmalloc(sizeof(*answer), GFP_KERNEL);

		st = answer ? gb_job_query(job, info_class, answer) : STATUS_INSUFFICIENT_RESOURCES;
		if (NT_SUCCESS(st))
			st = gb_ps_put_fixed_info(buf_ptr, buf_len, ret_ptr, answer, buf_len);
		else
			(void)gb_ps_write_u32_user(ret_ptr, buf_len);
		kfree(answer);
		break;
	}
	}

	gb_ob_dereference(job_obj);
	return st;
}

/* JOBOBJECT_ASSOCIATE_COMPLETION_PORT: where the messages go, or nowhere */
static NTSTATUS gb_job_set_port(struct gb_ps_job *job, u64 buf_ptr)
{
	struct {
		u64 key;
		u64 port;
	} acp;
	PVOID iocp = NULL;
	NTSTATUS st;

	if (!buf_ptr || copy_from_user(&acp, (const void __user *)(uintptr_t)buf_ptr, sizeof(acp)))
		return STATUS_ACCESS_VIOLATION;
	if (acp.port) {
		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)acp.port, gb_io_completion_type,
						  GB_IOCP_MODIFY_STATE, &iocp);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = gb_ps_job_give_port(job, iocp, acp.key);
	if (!NT_SUCCESS(st) && iocp)
		gb_ob_dereference(iocp);
	return st;
}

/* NtSetInformationJobObject(HANDLE JobHandle, ULONG InfoClass, PVOID Info, ULONG Len) */
NTSTATUS gb_svc_NtSetInformationJobObject(const u64 *a)
{
	HANDLE job_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	ACCESS_MASK req = GB_JOB_SET_ATTRIBUTES;
	PVOID job_obj = NULL;
	struct gb_ps_job *job;
	NTSTATUS st = STATUS_SUCCESS;
	bool fits;

	if (info_class == GB_JOB_INFO_SECURITY_LIMIT)
		req = GB_JOB_SET_SECURITY_ATTRIBUTES;
	st = gb_ob_reference_user_granted(job_h, gb_ps_job_type, req, &job_obj);
	if (!NT_SUCCESS(st))
		return st;
	job = (struct gb_ps_job *)job_obj;
	st = gb_job_check(info_class, buf_len, true, &fits);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(job_obj);
		return st;
	}

	if (info_class == GB_JOB_INFO_ASSOCIATE_COMPLETION)
		st = gb_job_set_port(job, buf_ptr);
	else
		st = gb_job_set(job, info_class, buf_ptr, buf_len);
	gb_ob_dereference(job_obj);
	return st;
}
