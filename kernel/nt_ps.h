/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Layout-exact NT thread and process objects (_ETHREAD / _EPROCESS).
 *
 * Every Linux task that runs Windows kernel code gets an _ETHREAD, and every
 * thread group an _EPROCESS, laid out like the real ntoskrnl structures, so
 * Windows drivers that read fields directly (win32k, dxgkrnl) find them where
 * they expect them. Kernel threads belong to the System process.
 */
#ifndef _GLASSBONE_NT_PS_H
#define _GLASSBONE_NT_PS_H

#include <linux/types.h>
#include <linux/mutex.h>
#include "nt_abi.h"
#include "nt_services.h"

struct task_struct;
struct gb_child_session;

/*
 * Field offsets of the structures. The defaults are those of ntkrnlmp.pdb for
 * Windows 11 build 26300; the image set that is loaded must come from the
 * same build.
 */
struct gb_ps_layout {
	u32 kthread_size;
	u32 kthread_initial_stack;
	u32 kthread_stack_limit;
	u32 kthread_stack_base;
	u32 kthread_misc_flags;
	u32 kthread_apc_state;
	u32 kthread_teb;
	u32 kthread_state;
	u32 kthread_win32_thread;
	u32 kthread_process;
	u32 kthread_previous_mode;
	u32 kthread_base_priority;
	u32 kthread_priority;
	u32 kthread_kernel_apc_disable;
	u32 kthread_special_apc_disable;
	u32 ethread_size;
	u32 ethread_io_boost_count;
	u32 ethread_kernel_stack_reference;
	u32 ethread_win32k_priority_floor;
	u32 ethread_create_time;
	u32 ethread_exit_time;
	u32 ethread_start_address;
	u32 ethread_cid;
	u32 ethread_win32_start_address;
	u32 ethread_thread_list_entry;
	u32 ethread_cross_thread_flags;
	u32 ethread_exit_status;
	u32 kprocess_thread_list_head;
	u32 kprocess_flags;
	u32 kprocess_base_priority;
	u32 kprocess_freeze_count;
	u32 eprocess_size;
	u32 eprocess_unique_process_id;
	u32 eprocess_active_process_links;
	u32 eprocess_flags;
	u32 eprocess_create_time;
	u32 eprocess_token;
	u32 eprocess_win32_process;
	u32 eprocess_section_base_address;
	u32 eprocess_win32_window_station;
	u32 eprocess_inherited_from_unique_process_id;
	u32 eprocess_peb;
	u32 eprocess_object_table;
	u32 eprocess_image_file_name;
	u32 eprocess_thread_list_head;
	u32 eprocess_active_threads;
	u32 eprocess_exit_status;
	u32 eprocess_exit_time;
	u32 eprocess_sequence_number;
	u32 eprocess_dxg_process;
	u32 eprocess_machine;
	u32 eprocess_job;
	u32 eprocess_wow64_process;
	u32 eprocess_protection;
	u32 eprocess_flags3;
	u32 eprocess_win32k_filter_set;
	u32 eprocess_mitigation_flags;
	u32 ejob_ui_restrictions_class;
	u32 ejob_session_id;
	u32 ejob_root_job;
};

/* EPROCESS.Flags3.SystemProcess */
#define GB_EPROCESS_FLAGS3_SYSTEM_PROCESS BIT(12)

/* Session of the System process and of system processes */
#define GB_PS_SYSTEM_SESSION 0
/* Session of interactive processes until gbexec reports another */
#define GB_PS_INTERACTIVE_SESSION 1

extern const struct gb_ps_layout gb_ps_layout;

/* ImageFileName holds 15 characters plus the terminator */
#define GB_PS_IMAGE_FILE_NAME_LEN 15

/* The Windows System process has process id 4 */
#define GB_PS_SYSTEM_PROCESS_ID 4

/*
 * Authentic Windows PspCidTable IDs are 4-byte aligned (4, 8, 12, ...); user
 * and kernel components (notably basesrv.dll!BaseSrvCreateProcess) pack flag
 * bits into the low two bits and mask `id & ~3`. Map every Linux pid_t >= 2
 * bijectively to `(u64)(u32)pid << 2` (8, 12, 16, ...) while System keeps 4.
 */
static inline HANDLE gb_ps_encode_cid(pid_t nr)
{
	if (nr < 2)
		return NULL;
	return (HANDLE)(uintptr_t)((u64)(u32)nr << 2);
}

static inline bool gb_ps_decode_cid(HANDLE id, pid_t *out_nr)
{
	uintptr_t raw = (uintptr_t)id;

	if (raw < 8 || (raw & 3) != 0 || (raw >> 2) > (uintptr_t)INT_MAX)
		return false;
	*out_nr = (pid_t)(raw >> 2);
	return true;
}

/* Real Object Manager types for EPROCESS, ETHREAD, and Job (K3). */
extern POBJECT_TYPE gb_ps_process_type;
extern POBJECT_TYPE gb_ps_thread_type;
extern POBJECT_TYPE gb_ps_thread_state_change_type;
extern POBJECT_TYPE gb_ps_process_state_change_type;
extern POBJECT_TYPE gb_ps_job_type;

struct gb_ps_job_usage;

struct gb_property;

struct gb_ps_job {
	DISPATCHER_HEADER header;
	struct list_head  members;
	u32               total_processes;
	u32               active_processes;
	u32               total_terminated_processes;
	u8                extended_limits[144]; /* JOBOBJECT_EXTENDED_LIMIT_INFORMATION */
	u32               ui_restrictions;
	u32               end_of_job_action;
	u32               completion_filter;
	u8                cpu_rate_control[8];
	u8                notification_limit[72];
	u8                net_rate_control[16];
	bool              cpu_rate_used;
	PVOID             iocp;
	u64               iocp_key;
	u64               messages; /* sent to the port since it was given; see gb_ps_job_port_for */
	bool              terminated;
	/* nt_job.c; all under the job lock */
	bool              frozen;
	bool              swapped; /* told so while frozen */
	bool              background;
	bool              io_attribution;
	u32               wake_filter[2];
	u64               wake_channel; /* WNF state name, made for the first who asks */
	u32               job_id;
	u32               energy_tracking[2];
	u32               io_priority[2]; /* flags and value, as the two after it */
	u32               page_priority[2];
	u8                container_id[16];
	u8                telemetry_id[16];
	u64               peak_private_bytes;
	struct gb_ps_job_usage *gone; /* what ended members had used */
	struct gb_property *properties; /* nt_net_exports.c */
};

struct gb_ps_job_usage {
	u64 user_ns, kernel_ns, cycles;
	u64 page_faults, hard_faults, context_switches;
	u64 reads, writes, read_bytes, written_bytes;
	u64 disk_read_bytes, disk_written_bytes;
	u64 private_bytes, peak_private_bytes, shared_bytes; /* of the running members */
};

struct gb_ps_state_change {
	struct mutex lock;
	PVOID target; /* referenced PETHREAD or PEPROCESS */
	bool is_process;
	bool suspended;
	bool held_start_suspend;
};

int  gb_ps_init(void);
void gb_ps_exit(void);
int  gb_ps_types_init(void);
void gb_ps_types_exit(void);

/* The calling task's objects, created on first use. NULL only when out of memory. */
PETHREAD  gb_ps_current_thread(void);
/* The thread of a user handle, or the calling one for the pseudo handle. With @need_deref the caller releases it. */
NTSTATUS  gb_ps_resolve_thread_handle(HANDLE h, PETHREAD *out_thread, ACCESS_MASK *out_access, bool *need_deref);
PEPROCESS gb_ps_current_process(void);
PEPROCESS gb_ps_system_process(void);

/* The objects of another task, created on first use; not referenced. */
PETHREAD  gb_ps_thread_of_task(struct task_struct *task);
PEPROCESS gb_ps_process_of_task(struct task_struct *task);

/* Look up by NT id or task; the result carries a reference the caller drops. */
PETHREAD  gb_ps_lookup_thread(HANDLE thread_id);
PEPROCESS gb_ps_lookup_process(HANDLE process_id);
PETHREAD  gb_ps_reference_thread_of_task(struct task_struct *task);
PETHREAD  gb_ps_reference_thread_of_task_in_process(struct task_struct *task,
						    PEPROCESS owner_proc);
PEPROCESS gb_ps_reference_process_of_task(struct task_struct *task);

/* Classification of arbitrary pointers (only objects this module created). */
bool gb_ps_is_thread(const void *object);
bool gb_ps_is_process(const void *object);

/* Reference counting; false when the object is not a thread or process object. */
bool gb_ps_reference(PVOID object);
bool gb_ps_dereference(PVOID object);
u32  gb_ps_refcount(const void *object);

/* The Linux task behind an object (the group leader for a process), referenced. */
struct task_struct *gb_ps_get_task(PVOID object);

/* KTHREAD.Process: the process the thread belongs to */
PEPROCESS gb_ps_thread_process(PETHREAD thread);
/* KTHREAD.ApcState.Process: the process whose address space the thread is in */
PEPROCESS gb_ps_thread_apc_process(PETHREAD thread);
void      gb_ps_set_thread_apc_process(PETHREAD thread, PEPROCESS process);
HANDLE    gb_ps_thread_process_id(PETHREAD thread);
HANDLE    gb_ps_thread_id(PETHREAD thread);
HANDLE    gb_ps_process_id(PEPROCESS process);
pid_t     gb_ps_process_linux_tgid(PEPROCESS process);
bool      gb_ps_is_system_thread(PETHREAD thread);
KPROCESSOR_MODE gb_ps_get_previous_mode(void);
KPROCESSOR_MODE gb_ps_set_previous_mode(KPROCESSOR_MODE mode);
/* What a driver changes for a while on its thread, for the case that it cannot put it back */
struct gb_ps_irql_state {
	s16 apcs_disabled, special_apcs_disabled;
	u8 irql;
};
void gb_ps_save_irql(struct gb_ps_irql_state *state);
void gb_ps_restore_irql(const struct gb_ps_irql_state *state);
bool gb_ps_thread_shows_hard_errors(void);
bool gb_ps_thread_set_hard_errors(bool shown);

/* Field access by layout offset */
static inline void *gb_ps_field(PVOID object, u32 offset)
{
	return (u8 *)object + offset;
}

/* The Linux id behind a thread or process object, as long as the object is referenced */
struct pid *gb_ps_linux_pid(PVOID object);

/* Whether a thread or process object is signaled, i.e. has terminated. */
bool gb_ps_has_ended(PVOID object);

/* The memory of an ended thread's TEB, for a new thread of its process; 0 if there is none */
u64 gb_ps_take_teb(void);
/* Nobody needs the TEB of this ended thread any more. */
void gb_ps_retire_teb(PETHREAD thread);

/* Marks a thread as terminated: signals waiters and records the exit status. */
void gb_ps_thread_terminated(PETHREAD thread, NTSTATUS status);
/* win32k has nothing more of this ended thread: now those who wait for it hear about it. Any context */
void gb_ps_thread_windows_gone(PETHREAD thread);

/* Callers hold a thread reference through arm/wait and all count operations. */
NTSTATUS gb_ps_arm_start_suspended(PETHREAD thread);
NTSTATUS  gb_ps_await_start(HANDLE handle);
/* The same for a thread that another process created (nt_thread.c). */
NTSTATUS gb_ps_hold_start(PETHREAD thread);
/* A held thread never starts. */
void gb_ps_cancel_start(PETHREAD thread);
NTSTATUS gb_ps_wait_for_start(PETHREAD thread);
NTSTATUS gb_ps_suspend_count(PETHREAD thread, u32 *out);
/* For nt_pause.c. NULL when it is not a thread. */
struct gb_ps_pause *gb_ps_pause_of(PETHREAD thread);
/* Whether the thread still waits for its creator to let it begin */
bool gb_ps_waits_for_start(PETHREAD thread);
/* Ends a thread that is still held at its start. False when it is not. */
bool gb_ps_end_before_start(PETHREAD thread, NTSTATUS status);
/* Whether the threads of a process know GB_PAUSE_SIGNAL: others would die of it. */
void gb_ps_set_pausable(PEPROCESS process);
bool gb_ps_is_pausable(PEPROCESS process);
NTSTATUS gb_ps_adjust_suspend_count(PETHREAD thread, bool suspend, u32 __user *previous);

/* Fills in the Windows identity of the calling process after gbexec registered it. */
void gb_ps_set_current_process_image(u64 peb, u64 wow64_peb, u64 image_base, u32 image_size,
				     const char *image_name, const char *image_path);

/* Process metadata, termination, and enumeration (K3) */
enum gb_ps_exit_request {
	GB_PS_EXIT_PROCESS_IMPLICIT,
	GB_PS_EXIT_PROCESS,
	GB_PS_EXIT_THREAD_IMPLICIT,
	GB_PS_EXIT_THREAD,
};
NTSTATUS  gb_ps_register_user_thread(u64 teb);
NTSTATUS  gb_ps_wait_for_rundown(void);
NTSTATUS  gb_ps_terminate_self(enum gb_ps_exit_request request, NTSTATUS *status, u32 *action);
NTSTATUS  gb_ps_terminate_process(PEPROCESS process, NTSTATUS exit_status);

/* ProcessTlsInformation snapshots registered Windows threads in the caller's
 * address space. A successful begin must be paired with end on every path.
 */
struct gb_ps_tls_thread {
	PETHREAD thread;
	u64 teb;
	u64 tid;
};
NTSTATUS gb_ps_begin_tls_update(PEPROCESS process, struct gb_ps_tls_thread **threads, u32 *count);
bool gb_ps_tls_thread_live(const struct gb_ps_tls_thread *entry);
void gb_ps_end_tls_update(PEPROCESS process, struct gb_ps_tls_thread *threads, u32 count);

/* The caller keeps its process handle reference until the target is put.
 * Only the task and MM pins are retained across user buffer accesses.
 */
struct gb_ps_vm_target {
	struct gb_ps_object *owner; /* borrowed from the caller's reference */
	struct task_struct *task;
	struct mm_struct *mm;
};
NTSTATUS gb_ps_get_vm_target(PEPROCESS process, struct gb_ps_vm_target *target);
/*
 * Writes into the memory of a program, for a request that outlives the call and perhaps the thread that
 * made it. The caller holds the mm (mmgrab). False when the program or the memory has gone.
 */
/* @mm NULL: memory of the kernel, for a driver that waits for the answer to its own request */
bool gb_ps_write_memory(struct mm_struct *mm, u64 address, const void *from, size_t length);
int gb_ps_access_vm_target(struct gb_ps_vm_target *target,
			   unsigned long addr, void *buf, int bytes, bool write);
void gb_ps_put_vm_target(struct gb_ps_vm_target *target);
u32       gb_ps_process_cookie(PEPROCESS process);
size_t    gb_ps_copy_process_image_path(PEPROCESS process, char *buf, size_t cap);
bool      gb_ps_capture_image_info(u64 image_base, u32 image_size, void *out_64);
u64 gb_ps_entry_point(const void *image_info); /* as gb_ps_capture_image_info() fills it */
NTSTATUS  gb_ps_fill_image_info(PEPROCESS proc, void *out_64);
PEPROCESS gb_ps_next_process(PEPROCESS prev);
/* The environment that a program started with goes to @room bytes at @to in the caller. The bytes, 0 when there is none or no room */
u32       gb_ps_copy_environment(PEPROCESS process, u64 to, u32 room);
PETHREAD  gb_ps_next_thread(PEPROCESS process, PETHREAD prev);
PETHREAD  gb_ps_after_thread(PEPROCESS process, PETHREAD prev);
/* Each thread that has not ended. The loop holds a reference to it. Who leaves the loop early gives it back. */
#define gb_ps_for_each_thread(process, thread) \
	for ((thread) = gb_ps_next_thread(process, NULL); (thread); (thread) = gb_ps_after_thread(process, thread))
void      gb_ps_set_win32_thread(PETHREAD thread, PVOID win32_thread, PVOID prev);
int       gb_ps_window_threads(PEPROCESS process);
bool      gb_ps_is_window_thread(PETHREAD thread);
void      gb_ps_window_thread_ended(PETHREAD thread);
void      gb_ps_report_window_threads(PEPROCESS process);

/* PS_PROTECTION: the type in bits 0 to 2, the signer in bits 4 to 7 */
#define GB_PS_PROTECTED_WINTCB_LIGHT 0x61U /* smss, csrss, wininit and services */
bool      gb_ps_valid_protection(u32 protection);
void      gb_ps_set_protection(PEPROCESS process, u8 protection);
struct gb_child_handles;
NTSTATUS  gb_ps_finish_child(u32 pid, struct gb_child_handles *handles);
/* Whether `opener` may get this access to a process, or to a thread of it */
NTSTATUS  gb_ps_check_protection(PEPROCESS opener, PEPROCESS target, ACCESS_MASK access,
				 bool thread);
bool      gb_nt_registered_image(struct task_struct *task, char *dst, size_t cap);
bool      gb_nt_process_runs_file(PEPROCESS process, const struct file *filp);
NTSTATUS  gb_ps_query_system_process_info(const u64 *a, bool extended);
NTSTATUS  gb_ps_query_basic_processes(const u64 *a);
NTSTATUS  gb_ps_query_name_by_id(const u64 *a);
NTSTATUS  gb_ps_query_system_process_info_kernel(PVOID buf, ULONG len, PULONG ret_len, bool extended);

/* Thread name storage (ThreadNameInformation = 38) */
NTSTATUS gb_ps_set_thread_name(PETHREAD thread, const WCHAR *name, u16 bytes);
u16      gb_ps_copy_thread_name(PETHREAD thread, WCHAR *buf, u16 cap_bytes);

/* Per-thread I/O ETW activity ID pointer (Io{Get,Set,Clear}ActivityIdThread) */
const void *gb_ps_get_thread_activity_id(PETHREAD thread);
const void *gb_ps_set_thread_activity_id(PETHREAD thread, const void *activity_id);
/* IoGetTopLevelIrp */
PVOID gb_ps_top_level_irp(PETHREAD thread);
void gb_ps_set_top_level_irp(PETHREAD thread, PVOID irp);
void gb_ps_adjust_freeze_count(PEPROCESS process, bool freeze);

/* The PWIN32_CALLOUTS_FPNS win32k registered with PsEstablishWin32Callouts, or NULL */
PVOID gb_ps_get_win32_callouts(void);

/* The object manager's handle table of a process, created with `create` on first use */
void *gb_ps_process_handle_table(PEPROCESS process, void *(*create)(void));
void *gb_ob_get_kernel_table(void);
bool gb_ps_mark_wnf_active(PEPROCESS process);

/* The Windows session a process belongs to */
u32  gb_ps_process_session_id(PEPROCESS process);
/* Tells a process from all others, also from those before the last start */
u64  gb_ps_start_key(PEPROCESS process);
void gb_ps_set_process_session_id(PEPROCESS process, u32 session_id);
struct gb_child_session *gb_ps_get_child_session(PEPROCESS process);
/* The process that a new one is to belong to: @parent, or the caller for NULL. Referenced. */
NTSTATUS gb_ps_reference_parent(HANDLE parent, PEPROCESS *out);
/* What a new process takes from the one it belongs to, besides token, handles, jobs and session */
void gb_ps_inherit_attributes(PEPROCESS child, PEPROCESS parent);
void gb_ps_set_child_session(PEPROCESS process, struct gb_child_session *session);

/* Whether W32 ProcessCallout(create) has run for this process (independent of NtUserProcessConnect). */
bool gb_ps_process_w32_callout_done(PEPROCESS process);
void gb_ps_process_set_w32_callout_done(PEPROCESS process, bool done);

/* Per-process primary token and per-thread impersonation token (referenced Token objects). */
PVOID gb_ps_get_primary_token(PEPROCESS process);
bool  gb_ps_has_job(PEPROCESS process);
PVOID gb_ps_get_primary_token_session(PEPROCESS process, u32 *session_id);
PVOID gb_ps_reference_token_of(PVOID object);
void gb_ps_set_security(PVOID object, u8 *sd, u32 len); /* takes the descriptor over */
NTSTATUS gb_ps_get_security(PVOID object, u8 **sd, u32 *len);
NTSTATUS gb_ps_set_primary_token_session(PEPROCESS process, PVOID token, u32 session_id);
NTSTATUS gb_ps_exchange_exception_port(PEPROCESS process, PVOID port, u32 state_flags,
				       bool keep_state, PVOID *old_port);
PVOID gb_ps_reference_exception_port(PEPROCESS process, u32 *state_flags);
NTSTATUS gb_ps_register_thread_terminate_port(PETHREAD thread, PVOID port);
bool  gb_ps_install_primary_token_if_null(PEPROCESS process, PVOID token);
void  gb_ps_set_primary_token(PEPROCESS process, PVOID token);
PVOID gb_ps_get_impersonation_token(PETHREAD thread, BOOLEAN *copy_on_open,
				    BOOLEAN *effective_only, u32 *level);
void  gb_ps_set_impersonation_token(PETHREAD thread, PVOID token, BOOLEAN copy_on_open,
				    BOOLEAN effective_only, u32 level);

/* Where the queue of the program's ETW notifications is (nt_etw_notify.c), for a caller that holds the process. NULL: no process */
void **gb_ps_etw_queue(PEPROCESS process, bool narrow);

/* PsTls slots: indices GB_PS_TLS_FIRST_SLOT .. GB_PS_TLS_SLOTS - 1 */
#define GB_PS_TLS_FIRST_SLOT 1
#define GB_PS_TLS_SLOTS      0xf0
NTSTATUS gb_ps_tls_alloc(PVOID callback, ULONG *index);
NTSTATUS gb_ps_tls_free(ULONG index, void (*run)(PVOID callback, PVOID value));
NTSTATUS gb_ps_tls_get(ULONG index, PVOID *value);
NTSTATUS gb_ps_tls_set(ULONG index, PVOID value);

/* The calling task's FPU context for Windows code (win_fpu.c); NULL when out of memory. */
struct gb_wfpu_thread *gb_ps_current_wfpu(void);
/* Where the stacks are kept that win32k still has lists of this thread on. They go with the thread object. */
void **gb_ps_kept_stacks(PETHREAD thread);
/* The same for a W32 worker, NULL on any other thread. A pure lookup, safe in a fault handler. */
/* The same for a worker or an NT thread that is known already. Also a pure lookup. */
struct gb_wfpu_thread *gb_ps_known_wfpu(void);

/*
 * Temporary kthread identity alias: lets a W32 syscall worker kthread execute
 * win32k with the caller's PETHREAD/PEPROCESS identity while retaining its own
 * per-kthread FPU preempt-notifier context.
 */

/* The thread's dispatcher state (nt_ke.c). */
struct gb_ke_thread;
struct gb_ke_thread *gb_ps_thread_ke(PETHREAD thread);

#define GB_PS_SHOWS_HARD_ERRORS 1U /* in the hard error mode; SetErrorMode(SEM_FAILCRITICALERRORS) takes it away */

/* Per-process NT attributes queried/set via Nt{Query,Set}InformationProcess. */
struct gb_ps_proc_attrs {
	u32 default_hard_error_mode;
	u8  priority_class;
	u8  foreground;
	u16 _pad0;
	u32 wx86_flags;
	u32 priority_boost_disabled;
	u32 break_on_termination;
	u32 io_priority;
	u32 execute_flags;
	u32 page_priority;
	u64 console_host_process;
	bool console_host_set;
	bool subsystem_process;
	bool window_server; /* csrss: its NtUserInitialize set the session's windows up */
	bool threads_left; /* csrss: win32k still has threads of it for itself, see gb_w32_leave_system_thread() */
	u8 win32k_cleanup; /* enum gb_w32_cleanup, set with gb_w32_exit_lock held */
	u32 debug_flags;
	u32 handle_checking;
	u32 extension_points_disabled;
	u32 signature_policy;
	u32 image_load_policy;
	u32 raise_um_exception;
	u32 handle_tracing_flags;
	u64 default_cpu_sets;
	u64 allowed_cpu_sets;
	u32 fault_flags;
	u32 fault_info;
	u32 power_throttling_control;
	u32 power_throttling_state;
	u32 leap_second_flags;
	u32 timer_resolution; /* NtSetTimerResolution, 0: no wish */
	u64 policy_start; /* see gb_sysinfo_refuse_policy() */
	s64 policy_paid_until;
	u64 maker; /* process ID of the creator until NtCreateUserProcess is done, then 0 */
	u64 affinity; /* 0: every processor */
	bool affinity_used; /* also by one of its threads: a new thread does not keep that of its creator */
	u32 alt_prefetch;
	u32 resource_management;
	u32 sixty_seconds; /* PROCESS_LEAP_SECOND_INFO_FLAG_ENABLE_SIXTY_SECOND */
};

/* What NtSetInformationThread keeps (nt_info_classes.c) */
struct gb_ps_thread_attrs {
	u64 affinity; /* 0: that of the process */
	u64 cpu_sets;
	u32 io_priority, page_priority;
	bool io_priority_set, page_priority_set; /* else those of the process count */
	bool no_boost, critical, case_sensitive, reports_error, stronger_badge;
	bool asked_policy;
	u32 execution_state; /* NtSetThreadExecutionState */
	struct gb_service_memory service;
	u8 ideal_processor;
	u32 throttling_control, throttling_state;
	u32 network_scope; /* which networks its questions are about (nt_nsi.c) */
	struct gb_property *properties; /* nt_net_exports.c */
};

struct gb_ps_thread_attrs *gb_ps_thread_attrs(PETHREAD thread);
void gb_ps_set_ideal_processor(PETHREAD thread, u8 number);
struct gb_ps_proc_attrs *gb_ps_process_attrs(PEPROCESS process);
NTSTATUS gb_ps_query_mitigation(PEPROCESS process, u32 policy, u32 *flags);
NTSTATUS gb_ps_set_mitigation(PEPROCESS process, u32 policy, u32 flags);

/* NT priorities belong to the process and thread objects. The class and
 * foreground fields can be updated independently by ProcessPriorityClassEx.
 */
#define GB_PS_PRIORITY_FOREGROUND_VALID 0x1U
#define GB_PS_PRIORITY_CLASS_VALID      0x2U
#define GB_PS_PRIORITY_REALTIME         4U
u8 gb_ps_get_priority_info(PEPROCESS process, u8 *foreground);
NTSTATUS gb_ps_set_priority_info(PEPROCESS process, u16 valid, u8 priority_class, u8 foreground);
u8 gb_ps_get_priority_class(PEPROCESS process);
void gb_ps_set_priority_class(PEPROCESS process, u8 priority_class);
NTSTATUS gb_ps_set_base_priority(PEPROCESS process, s32 base, bool may_raise);
NTSTATUS gb_ps_set_thread_priority_delta(PETHREAD thread, s32 delta, s32 *previous);
s32 gb_ps_thread_priority_delta(PETHREAD thread);
/* What the priority is now, and what it is based on (left alone when negative). Any context */
void gb_ps_set_priority(PETHREAD thread, s32 base, s32 priority);

/* Drops the table references of objects whose tasks are gone. */
void gb_ps_reap(void);
void gb_ps_await_cleanups(void);
/* The unload waits for everything between these two. Any context */
void gb_ps_cleanup_begins(void);
void gb_ps_cleanup_is_over(void);
void gb_ps_flush_cleanups(void);

/* Kernel Job object operations (nt_ps.c / nt_ps_svc.c). */
void     gb_ps_job_init_body(PVOID body, const void *ctx);
void     gb_ps_job_lock_acquire(void);
NTSTATUS gb_ps_job_give_port(struct gb_ps_job *job, PVOID iocp, u64 key);
void     gb_ps_job_lock_release(void);
NTSTATUS gb_ps_job_assign(struct gb_ps_job *job, PEPROCESS process);
NTSTATUS gb_ps_job_check_breakaway(PEPROCESS parent);
NTSTATUS gb_ps_job_inherit(PEPROCESS parent, PEPROCESS child, bool breakaway);
NTSTATUS gb_ps_job_is_member(PEPROCESS process, struct gb_ps_job *job);
/* Stop all threads of the members, also of those that join later, or let them go on. */
NTSTATUS gb_ps_job_freeze(struct gb_ps_job *job, bool on);
void gb_ps_job_usage(struct gb_ps_job *job, struct gb_ps_job_usage *out);

/* What a program has used so far, or had used when it ended; ended threads included */
void gb_ps_usage(PEPROCESS process, struct gb_ps_job_usage *out);
void gb_ps_thread_times(PETHREAD thread, u64 *user_ns, u64 *kernel_ns);
u32  gb_ps_most_threads(PEPROCESS process);
bool gb_ps_am_last_thread(PETHREAD thread);
u32 gb_ps_active_threads(PEPROCESS process);
u64  gb_ps_cycles(u64 run_ns);
/* Windows system time at which a task started */
u64  gb_ps_task_start_time(struct task_struct *task);
u64  gb_ps_nt_time_now(void);

/* In bytes. Of an ended program only the peaks are left. */
struct gb_ps_memory {
	u64 virtual_size, peak_virtual;
	u64 working_set, peak_working_set, private_working_set;
	u64 commit, peak_commit, shared_commit;
};
void gb_ps_memory(PEPROCESS process, struct gb_ps_memory *out);
NTSTATUS gb_ps_job_terminate(struct gb_ps_job *job, NTSTATUS exit_status);
struct gb_ps_job *gb_ps_job_reference_for_process(PEPROCESS process);
NTSTATUS gb_ps_job_query_pids(struct gb_ps_job *job, u64 *out, u32 max_pids,
			      u32 *total_out, u32 *written_out);

#endif /* _GLASSBONE_NT_PS_H */
