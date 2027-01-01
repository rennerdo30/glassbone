// SPDX-License-Identifier: GPL-2.0-only
/*
 * Processes and threads for drivers: looking them up, attaching to them, threads of the system.
 */
#include "nt_exports_internal.h"

static PEPROCESS gb_ps_initial_system_process;

#define THREAD_ALL_ACCESS_MASK 0x001FFFFFU

/* Bookkeeping of a PsCreateSystemThread thread; drivers see its ETHREAD. */
struct gb_sys_thread {
	refcount_t               refcnt;
	struct list_head         list;
	struct gb_loaded_driver *owner;
	struct task_struct      *kthread;
	PETHREAD                 ethread; /* referenced */
	PKSTART_ROUTINE          start_routine;
	PVOID                    start_context;
	struct completion        done;
	NTSTATUS                 exit_status;
	bool                     exited;
	u64                      way_out[8]; /* of PsTerminateSystemThread */
};

static DEFINE_SPINLOCK(gb_sthread_lock);

static LIST_HEAD(gb_sthreads);

DEFINE_SPINLOCK(gb_attach_lock);

LIST_HEAD(gb_attach_frames);

static atomic64_t gb_attach_sequence = ATOMIC64_INIT(0);

static void gb_sthread_put(struct gb_sys_thread *st)
{
	if (!st)
		return;
	if (refcount_dec_and_test(&st->refcnt)) {
		if (st->ethread)
			gb_ps_dereference(st->ethread);
		if (st->kthread)
			put_task_struct(st->kthread);
		kfree(st);
	}
}

static int gb_sys_thread_trampoline(void *data);

/* The thread made by PsCreateSystemThread that this is, or NULL */
static struct gb_sys_thread *current_sys_thread(void)
{
	if (!(current->flags & PF_KTHREAD) || kthread_func(current) != gb_sys_thread_trampoline)
		return NULL;
	return kthread_data(current);
}

bool gb_in_system_thread(void)
{
	return current_sys_thread();
}

/*
 * A thread of win32k for a session that is over. What it waits for was thrown away with the session, so it sleeps until the module goes.
 * It must not be ended in such a wait: dxgkrnl keeps timers and links of its lists on the stacks of these threads.
 */
bool gb_serves_ended_session(void)
{
	const struct gb_sys_thread *st = current_sys_thread();

	return st && gb_w32_session_is_silent(gb_ps_process_session_id(gb_ps_thread_process(st->ethread)));
}

struct gb_loaded_driver *gb_nt_thread_driver(void)
{
	const struct gb_sys_thread *st = current_sys_thread();

	return st ? st->owner : NULL;
}

static PEPROCESS NTAPI nt_PsGetCurrentProcess(void)
{
	return gb_ps_current_process();
}

static HANDLE NTAPI nt_PsGetCurrentProcessId(void)
{
	return gb_ps_thread_process_id(gb_ps_current_thread());
}

static PETHREAD NTAPI nt_PsGetCurrentThread(void)
{
	return gb_ps_current_thread();
}

static HANDLE NTAPI nt_PsGetCurrentThreadId(void)
{
	return gb_ps_thread_id(gb_ps_current_thread());
}

static HANDLE NTAPI nt_PsGetProcessId(PEPROCESS process)
{
	return gb_ps_process_id(process);
}

static HANDLE NTAPI nt_PsGetThreadId(PETHREAD thread)
{
	return gb_ps_thread_id(thread);
}

static HANDLE NTAPI nt_PsGetThreadProcessId(PETHREAD thread)
{
	return gb_ps_thread_process_id(thread);
}

static PEPROCESS NTAPI nt_PsGetThreadProcess(PETHREAD thread)
{
	return gb_ps_thread_process(thread);
}

static const char *NTAPI nt_PsGetProcessImageFileName(PEPROCESS process)
{
	if (!process)
		return "";
	return gb_ps_field(process, gb_ps_layout.eprocess_image_file_name);
}

/* The Linux thread group id of a process object, for the gbexec registry */
static pid_t gb_process_tgid(PEPROCESS process)
{
	return gb_ps_process_linux_tgid(process);
}

/*
 * The referenced Linux task of a process object; NULL means the calling
 * process. Returns NULL for the System process, which has no user memory.
 */
struct task_struct *gb_process_task_get(PEPROCESS process)
{
	if (!process) {
		get_task_struct(current);
		return current;
	}
	return gb_ps_get_task(process);
}

PVOID NTAPI nt_PsGetProcessWow64Process(PEPROCESS process)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	u64 peb32 = 0;

	if (!process)
		return NULL;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(gb_process_tgid(process));
	if (wp)
		peb32 = wp->wow64_peb_addr;
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessWow64Process(pid=%d) -> %#llx\n",
			gb_process_tgid(process), (unsigned long long)peb32);
	return (PVOID)(uintptr_t)peb32;
}

static PVOID NTAPI nt_PsGetCurrentProcessWow64Process(void)
{
	return nt_PsGetProcessWow64Process(gb_ps_current_process());
}

static PVOID NTAPI nt_PsGetProcessPeb(PEPROCESS process)
{
	u64 peb;

	if (!process)
		return NULL;
	peb = *(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_peb);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessPeb(pid=%d) -> %#llx\n",
			gb_process_tgid(process), (unsigned long long)peb);
	return (PVOID)(uintptr_t)peb;
}

static PVOID NTAPI nt_PsGetProcessSectionBaseAddress(PEPROCESS process)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long base;

	if (!process)
		return NULL;

	base = *(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_section_base_address);
	if (!base) {
		/* Not registered by gbexec: the start of the Linux executable */
		task = gb_ps_get_task(process);
		mm = task ? get_task_mm(task) : NULL;
		if (task)
			put_task_struct(task);
		if (!mm)
			return NULL;
		base = mm->start_code;
		mmput(mm);
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessSectionBaseAddress(pid=%d) -> %#lx\n",
			gb_process_tgid(process), base);
	return (PVOID)base;
}

static NTSTATUS NTAPI nt_PsLookupProcessByProcessId(HANDLE process_id, PEPROCESS *out_proc)
{
	if (!out_proc)
		return STATUS_INVALID_PARAMETER;
	*out_proc = gb_ps_lookup_process(process_id);
	return *out_proc ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

static NTSTATUS NTAPI nt_PsLookupThreadByThreadId(HANDLE thread_id, PETHREAD *out_thread)
{
	if (!out_thread)
		return STATUS_INVALID_PARAMETER;
	*out_thread = gb_ps_lookup_thread(thread_id);
	return *out_thread ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

/* Marks a system thread as finished: its ETHREAD becomes signaled. */
static void gb_sys_thread_finish(struct gb_sys_thread *st, NTSTATUS exit_status)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_sthread_lock, flags);
	st->exit_status = exit_status;
	st->exited = true;
	list_del_init(&st->list);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	gb_ps_thread_terminated(st->ethread, exit_status);
	complete_all(&st->done);
}

static void gb_sys_thread_run(void *arg)
{
	struct gb_sys_thread *st = arg;
	struct gb_wfpu_frame frame;

	gb_wfpu_enter(&frame);
	gb_win64_call2_catch_raw(st->start_routine, (u64)(uintptr_t)st->start_context, 0, st->way_out);
	/* PsTerminateSystemThread comes back here and has cleaned that up. */
	if (!READ_ONCE(st->exited))
		gb_wfpu_leave(&frame);
}

static int gb_sys_thread_trampoline(void *data)
{
	struct gb_sys_thread *st = (struct gb_sys_thread *)data;
	struct gb_wfpu_thread *t = gb_ps_current_wfpu();

	if (t && gb_driver_stack_alloc(t)) {
		gb_on_stack(t, gb_sys_thread_run, st);
		gb_driver_stack_free(t);
	} else {
		gb_sys_thread_run(st);
	}
	if (!st->exited)
		gb_sys_thread_finish(st, STATUS_SUCCESS);
	gb_sthread_put(st);
	return 0;
}

static NTSTATUS NTAPI nt_PsCreateSystemThread(PHANDLE thread_handle,
					      ULONG desired_access,
					      POBJECT_ATTRIBUTES obj_attr,
					      HANDLE proc_handle,
					      PCLIENT_ID client_id,
					      PKSTART_ROUTINE start_routine,
					      PVOID start_context)
{
	struct gb_sys_thread *st;
	struct task_struct *kt;
	PEPROCESS owner_proc = NULL;
	unsigned long flags;

	if (!start_routine)
		return STATUS_INVALID_PARAMETER;

	/*
	 * When ProcessHandle is non-NULL (e.g. NtCurrentProcess() from a
	 * session driver such as cdd.dll creating its present worker in
	 * Session 1's csrss.exe), the new system thread belongs to that
	 * process and inherits its session context.
	 */
	if (proc_handle) {
		PVOID obj;

		if (!NT_SUCCESS(gb_ob_reference_by_handle(proc_handle, gb_ps_process_type, &obj, NULL)))
			return STATUS_INVALID_HANDLE;
		owner_proc = obj;
	}

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st) {
		if (owner_proc)
			gb_ps_dereference(owner_proc);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	refcount_set(&st->refcnt, 1); /* the kthread trampoline's */
	INIT_LIST_HEAD(&st->list);
	init_completion(&st->done);
	st->owner = gb_driver_of_routine(start_routine);
	st->start_routine = start_routine;
	st->start_context = start_context;

	kt = kthread_create(gb_sys_thread_trampoline, st, "gb_nt_sys");
	if (IS_ERR(kt)) {
		if (owner_proc)
			gb_ps_dereference(owner_proc);
		kfree(st);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	get_task_struct(kt);
	st->kthread = kt;
	st->ethread = gb_ps_reference_thread_of_task_in_process(kt, owner_proc);
	if (owner_proc)
		gb_ps_dereference(owner_proc);
	if (!st->ethread) {
		/* Never woken: the trampoline does not run */
		kthread_stop(kt);
		gb_sthread_put(st);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*(PVOID *)gb_ps_field(st->ethread, gb_ps_layout.ethread_start_address) = start_routine;
	*(PVOID *)gb_ps_field(st->ethread, gb_ps_layout.ethread_win32_start_address) =
		start_routine;
	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_add_tail(&st->list, &gb_sthreads);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsCreateSystemThread routine=%px ctx=%px tid=%d proc_h=%px sess=%u\n",
			start_routine, start_context, task_pid_vnr(kt), proc_handle,
			gb_ps_process_session_id(gb_ps_thread_process(st->ethread)));

	if (client_id) {
		client_id->UniqueProcess = gb_ps_thread_process_id(st->ethread);
		client_id->UniqueThread = gb_ps_thread_id(st->ethread);
	}

	if (thread_handle) {
		*thread_handle = NULL;
		if (!NT_SUCCESS(gb_ob_create_handle(st->ethread, desired_access ? desired_access : THREAD_ALL_ACCESS_MASK,
						    obj_attr ? obj_attr->Attributes : 0, thread_handle)))
			pr_warn("glassbone: no memory for the handle of a driver's thread\n");
	}

	wake_up_process(kt);
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI __noreturn nt_PsTerminateSystemThread(NTSTATUS exit_status)
{
	struct gb_sys_thread *st = current_sys_thread();

	gb_wfpu_unwind_current();
	if (st) {
		gb_sys_thread_finish(st, exit_status);
		gb_win64_bugcheck_unwind_raw(st->way_out, 0); /* to gb_sys_thread_run(), off the driver's stack */
	}
	kthread_complete_and_exit(NULL, (long)exit_status);
}

static NTSTATUS NTAPI nt_ZwOpenProcess(PHANDLE proc_handle, ACCESS_MASK desired_access, POBJECT_ATTRIBUTES obj_attr,
				       PCLIENT_ID client_id)
{
	PEPROCESS process;
	NTSTATUS st;

	if (!proc_handle || !client_id)
		return STATUS_INVALID_PARAMETER;
	*proc_handle = NULL;
	process = gb_ps_lookup_process(client_id->UniqueProcess);
	if (!process)
		return STATUS_INVALID_CID;
	st = gb_ob_create_handle(process, desired_access, obj_attr ? obj_attr->Attributes : 0, proc_handle);
	gb_ps_dereference(process);
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryInformationProcess(HANDLE proc_handle,
						   ULONG info_class,
						   PVOID proc_info,
						   ULONG proc_info_len,
						   PULONG ret_len)
{
	PEPROCESS proc = NULL;
	const char *reason = "target";
	NTSTATUS st = gb_vm_reference_process(proc_handle, &proc);

	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session && info_class != 37))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess(h=%px class=%u) -> 0x%08x\n",
					    proc_handle, info_class, (u32)st);
		goto out;
	}
	switch (info_class) {
	case 0: /* ProcessBasicInformation */
		st = gb_vm_process_basic(proc, proc_info, proc_info_len, ret_len);
		break;
	case 4: { /* ProcessTimes (KERNEL_USER_TIMES, 32B) */
		struct {
			LONGLONG create_time;
			LONGLONG exit_time;
			LONGLONG kernel_time;
			LONGLONG user_time;
		} times = { };
		const struct gb_ps_layout *l = &gb_ps_layout;

		times.create_time = READ_ONCE(*(LONGLONG *)gb_ps_field(proc, l->eprocess_create_time));
		times.exit_time = READ_ONCE(*(LONGLONG *)gb_ps_field(proc, l->eprocess_exit_time));
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &times, sizeof(times));
		break;
	}
	case 7: { /* ProcessDebugPort */
		ULONG_PTR port = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &port, sizeof(port));
		break;
	}
	case 23: { /* ProcessDeviceMap */
		u8 dmap[40] = { };
		u32 out_sz = (proc_info_len >= 40) ? 40U : 36U;

		*(u32 *)(dmap + 0) = 0x00000004U; /* C: drive bit */
		dmap[4 + 2] = 3; /* DRIVE_FIXED */
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, dmap, out_sz);
		break;
	}
	case 24: { /* ProcessSessionInformation */
		ULONG sid = gb_ps_process_session_id(proc);

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &sid, sizeof(sid));
		break;
	}
	case 26: { /* ProcessWow64Information */
		ULONG_PTR wow64 = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &wow64, sizeof(wow64));
		break;
	}
	case 27: /* ProcessImageFileName */
	case 43: /* ProcessImageFileNameWin32 */
		st = gb_vm_process_filename(proc, info_class == 43, proc_info, proc_info_len, ret_len);
		break;
	case 29: { /* ProcessBreakOnTermination */
		ULONG val = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &val, sizeof(val));
		break;
	}
	case 34: { /* ProcessExecuteFlags */
		ULONG flags = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &flags, sizeof(flags));
		break;
	}
	case 36: { /* ProcessCookie */
		ULONG cookie = (ULONG)(uintptr_t)gb_ps_process_id(proc) ^ 0x5A3C96A5U;

		if (!cookie)
			cookie = 1U;
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &cookie, sizeof(cookie));
		break;
	}
	case 49: { /* ProcessGroupInformation */
		u16 group = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &group, sizeof(group));
		break;
	}
	case 57: { /* ProcessConsoleHostProcess */
		ULONG_PTR host = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &host, sizeof(host));
		break;
	}
	case 37: { /* ProcessImageInformation */
		u8 info[0x40] = { };

		reason = "output";
		st = gb_vm_process_length(proc_info, proc_info_len, ret_len, sizeof(info));
		if (!NT_SUCCESS(st))
			break;
		reason = "image";
		st = gb_ps_fill_image_info(proc, info);
		if (NT_SUCCESS(st)) {
			reason = "output";
			st = gb_vm_store(proc_info, info, sizeof(info));
		}
		break;
	}
	case 52: { /* ProcessMitigationPolicy */
		u32 result[2];

		st = gb_vm_process_length(proc_info, proc_info_len, ret_len, sizeof(result));
		if (!NT_SUCCESS(st))
			break;
		if (proc_info_len != sizeof(result)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (gb_is_kernel_va((unsigned long)proc_info)) {
			if (copy_from_kernel_nofault(result, proc_info, sizeof(result[0]))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		} else {
			bool failed = !current->mm ||
				copy_from_user(result, (void __user *)proc_info, sizeof(result[0]));

			gb_uac_restore_if_active();
			if (failed) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		st = gb_ps_query_mitigation(proc, result[0], &result[1]);
		if (NT_SUCCESS(st))
			st = gb_vm_store(proc_info, result, sizeof(result));
		else if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess policy=%u pid=%d -> %08x\n",
					    result[0], gb_ps_process_linux_tgid(proc), (u32)st);
		break;
	}
	case 61: { /* ProcessProtectionInformation */
		u8 prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &prot, sizeof(prot));
		break;
	}
	case 64: { /* ProcessTelemetryIdInformation */
		u8 tel[0x60] = { };
		const struct gb_ps_layout *l = &gb_ps_layout;
		u64 seq = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number));
		u64 ctime = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_create_time));

		*(u32 *)(tel + 0x00) = sizeof(tel); /* HeaderSize = 0x60 on Win11 */
		*(u32 *)(tel + 0x04) = (u32)(uintptr_t)gb_ps_process_id(proc);
		*(u64 *)(tel + 0x08) = seq; /* ProcessStartKey */
		*(u64 *)(tel + 0x10) = ctime; /* CreateTime */
		*(u64 *)(tel + 0x28) = seq; /* ProcessSequenceNumber */
		*(u32 *)(tel + 0x38) = gb_ps_process_session_id(proc);
		*(u32 *)(tel + 0x3C) = 1U; /* BootId */
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, tel, sizeof(tel));
		break;
	}
	case 75: { /* ProcessSubsystemInformation */
		u32 subsys = 0U; /* SubsystemInformationTypeWin32 (0; 1 = WSL) */

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &subsys, sizeof(subsys));
		break;
	}
	case 87: { /* ProcessSecurityDomainInformation (8B) */
		u64 domain = 0ULL;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &domain, sizeof(domain));
		break;
	}
	case 92: { /* ProcessSequenceNumber (8B) */
		u64 seq = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_sequence_number));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &seq, sizeof(seq));
		break;
	}
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess unimpl class=%u pid=%d len=%u\n",
					    info_class, gb_ps_process_linux_tgid(proc),
					    proc_info_len);
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
out:
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) &&
		     proc_handle != (HANDLE)(LONG_PTR)-1))
		pr_info("glassbone[se]: kZwQueryInfoProc h=%px pid=%d cls=%u len=%u -> 0x%08x\n",
			proc_handle, proc ? gb_ps_process_linux_tgid(proc) : 0,
			info_class, proc_info_len, (u32)st);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ZwQueryInformationProcess(pid=%d, class=%u, len=%u) -> st=0x%08x\n",
			gb_ps_process_linux_tgid(proc), info_class, proc_info_len, (u32)st);
	if (proc)
		gb_ps_dereference(proc);
	return st;
}

static ULONG NTAPI nt_PsGetVersion(PULONG major, PULONG minor,
				     PULONG build, PUNICODE_STRING csd)
{
	if (major)
		*major = 10;
	if (minor)
		*minor = 0;
	if (build)
		*build = READ_ONCE(gb_nt_build_number) & 0xffff;
	if (csd)
		csd->Length = 0;
	return 0; /* FALSE = free/retail build */
}

static KPRIORITY NTAPI nt_KeSetPriorityThread(PETHREAD thread, KPRIORITY priority)
{
	s8 *prio_p;
	KPRIORITY old;

	if (!thread)
		return 8;
	prio_p = (s8 *)gb_ps_field(thread, gb_ps_layout.kthread_priority);
	old = (KPRIORITY)READ_ONCE(*prio_p);
	if (priority < 0)
		priority = 0;
	else if (priority > 31)
		priority = 31;
	gb_ps_set_priority(thread, -1, priority);
	return old;
}

KPROCESSOR_MODE NTAPI nt_ExGetPreviousMode(void)
{
	return gb_ps_get_previous_mode();
}

/*
 * Attaching switches the thread's ApcState.Process (what PsGetCurrentProcess
 * reports) and, for kernel threads, the Linux address space. The caller's
 * KAPC_STATE keeps the previous process, as Windows saves the old state there.
 */
bool gb_ke_attach_uac_active(void)
{
	struct gb_attach_frame *af;
	unsigned long flags;
	bool active = false;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_for_each_entry(af, &gb_attach_frames, list) {
		if (af->caller == current && af->target_mm) {
			active = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_attach_lock, flags);
	return active;
}

void gb_ke_attach_common(PEPROCESS process, PKAPC_STATE apc_state)
{
	PETHREAD thread = gb_ps_current_thread();
	PEPROCESS prev_proc = gb_ps_thread_apc_process(thread);
	struct task_struct *target = NULL;
	struct gb_attach_frame *af;
	struct mm_struct *mm = NULL;
	unsigned long flags;

	if (apc_state) {
		memset(apc_state, 0, sizeof(*apc_state));
		apc_state->Process = prev_proc;
	}
	if (!thread || !process || !gb_ps_reference(process))
		return;
	af = kzalloc(sizeof(*af), GFP_KERNEL);
	if (!af) {
		gb_ps_dereference(process);
		return;
	}
	gb_ps_set_thread_apc_process(thread, process);

	/* NULL for the System process: kernel memory only, nothing to switch */
	target = gb_ps_get_task(process);
	if (target) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: KeStackAttachProcess(caller=%d kthread=%d -> target=%d '%s')\n",
				task_pid_vnr(current), !!(current->flags & PF_KTHREAD),
				task_tgid_vnr(target), target->comm);

		mm = get_task_mm(target);
		if ((current->flags & PF_KTHREAD) && mm && mm != current->mm) {
			af->prev_mm = current->mm;
			if (af->prev_mm)
				kthread_unuse_mm(af->prev_mm);
			kthread_use_mm(mm);
			af->used_kthread_mm = true;
		}
	}

	af->caller = current;
	af->target = target;
	af->process = process;
	af->sequence = atomic64_inc_return(&gb_attach_sequence);
	af->target_mm = mm;
	af->prev_process = prev_proc;
	af->apc_state = apc_state;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_add(&af->list, &gb_attach_frames);
	spin_unlock_irqrestore(&gb_attach_lock, flags);

	if (af->target_mm)
		gb_uac_rearm();
}

u64 gb_ke_attachment_mark(void)
{
	return atomic64_read(&gb_attach_sequence);
}

void gb_ke_detach_common(PKAPC_STATE apc_state)
{
	if (gb_ke_pop_attachment(apc_state, false, 0) && apc_state)
		apc_state->Process = NULL;
	gb_uac_restore_if_active();
}

static void NTAPI nt_KeStackAttachProcess(PEPROCESS process, PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	gb_ke_attach_common(process, apc_state);
}

static void NTAPI nt_KeUnstackDetachProcess(PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	gb_ke_detach_common(apc_state);
}

/* Extended Ps* Process & Thread Manager APIs */
static HANDLE NTAPI nt_PsGetProcessInheritedFromUniqueProcessId(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return NULL;
	return *(HANDLE *)gb_ps_field(proc,
				      gb_ps_layout.eprocess_inherited_from_unique_process_id);
}

static NTSTATUS NTAPI nt_PsGetProcessExitStatus(PEPROCESS proc)
{
	if (!proc)
		return STATUS_INVALID_PARAMETER;
	gb_ps_has_ended(proc);
	return *(NTSTATUS *)gb_ps_field(proc, gb_ps_layout.eprocess_exit_status);
}

static ULONG NTAPI nt_PsGetProcessSessionId(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	return gb_ps_process_session_id(proc);
}

static ULONG NTAPI nt_PsGetCurrentProcessSessionId(void)
{
	return gb_ps_process_session_id(gb_ps_current_process());
}

static LONGLONG NTAPI nt_PsGetProcessCreateTimeQuadPart(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return 0;
	return *(LONGLONG *)gb_ps_field(proc, gb_ps_layout.eprocess_create_time);
}

/*
 * Return LOGICAL (ULONG, 32-bit zero-extended in RAX) rather than 8-bit BOOLEAN:
 * ntoskrnl's PsIsProtectedProcess* / PsIsSystemThread / PsIsThreadTerminating
 * are called by Windows kernel modules (e.g. win32kfull!NtUserLoadUserApiHook)
 * that test full 32-bit EAX, whereas GCC returning 8-bit BOOLEAN can leave
 * caller garbage in bits 8..31 of EAX.
 */
static ULONG NTAPI nt_PsIsProtectedProcess(PEPROCESS proc)
{
	u8 prot;

	if (!proc)
		return 0U;
	prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));
	return (prot & 0x7U) != 0U ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsProtectedProcessLight(PEPROCESS proc)
{
	u8 prot;

	if (!proc)
		return 0U;
	prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));
	return (prot & 0x7U) == 1U ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsSystemThread(PETHREAD thread)
{
	if (!thread)
		thread = gb_ps_current_thread();
	return gb_ps_is_system_thread(thread) ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsThreadTerminating(PETHREAD thread)
{
	if (!thread)
		thread = gb_ps_current_thread();
	if (!thread)
		return 0U;
	if (thread == gb_ps_current_thread())
		return ((current->flags & PF_EXITING) || fatal_signal_pending(current) ||
			gb_call_thread_is_gone()) ? 1U : 0U;
	return gb_ps_has_ended(thread) ? 1U : 0U;
}

static PVOID NTAPI nt_PsGetThreadTeb(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PVOID *)gb_ps_field(thread, gb_ps_layout.kthread_teb);
}

static PVOID NTAPI nt_PsGetCurrentThreadTeb(void)
{
	return nt_PsGetThreadTeb(gb_ps_current_thread());
}

static PVOID NTAPI nt_PsGetProcessDebugPort(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static void NTAPI nt_PsReleaseProcessExitSynchronization(PEPROCESS proc)
{
	(void)proc;
}

static PVOID NTAPI nt_PsReferencePrimaryToken(PEPROCESS proc)
{
	return gb_se_reference_primary_token(proc);
}

static void NTAPI nt_PsDereferencePrimaryToken(PVOID token)
{
	gb_se_dereference_token(token);
}

static NTSTATUS NTAPI nt_PsQueryFullProcessImageName(PEPROCESS proc, PUNICODE_STRING *out_name)
{
	PUNICODE_STRING ustr;
	WCHAR *buf;
	char *path_a, *raw;
	const size_t path_cap = GLASSBONE_MAX_WIN_PATH + sizeof(GB_VOLUME_PREFIX "1");
	int n;

	if (!out_name)
		return STATUS_INVALID_PARAMETER;
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return STATUS_INVALID_PARAMETER;
	path_a = kzalloc(path_cap + GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	if (!path_a)
		return STATUS_INSUFFICIENT_RESOURCES;
	raw = path_a + path_cap;
	if (gb_ps_copy_process_image_path(proc, raw, GLASSBONE_MAX_WIN_PATH)) {
		strreplace(raw, '/', '\\');
		if (!gb_volume_device_path(raw, path_a, path_cap))
			strscpy(path_a, raw, path_cap);
	} else {
		snprintf(path_a, path_cap, "\\Device\\HarddiskVolume1\\Windows\\System32\\%s",
			 nt_PsGetProcessImageFileName(proc));
	}
	n = (int)strlen(path_a);
	ustr = gb_pool_alloc_common(sizeof(UNICODE_STRING) + (size_t)(n + 1) * sizeof(WCHAR),
				    0x6D497350U, true);
	if (!ustr) {
		kfree(path_a);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	buf = (WCHAR *)(ustr + 1);
	n = gb_ascii_to_utf16(path_a, buf, (size_t)n + 1);
	kfree(path_a);
	if (n < 0)
		n = 0;
	buf[n] = 0;
	ustr->Buffer = buf;
	ustr->Length = (USHORT)(n * sizeof(WCHAR));
	ustr->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	*out_name = ustr;
	return STATUS_SUCCESS;
}

static struct {
	u32 tag;
} gb_ps_partition_type_obj = { 0x74726150U };

static PVOID gb_ps_partition_type = &gb_ps_partition_type_obj;

static ULONG NTAPI nt_PsIsProcessCommitRelinquished(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

/* Extended Ke* & Ex* Synchronization, Processor & APC APIs */
static void NTAPI nt_KeAttachProcess(PEPROCESS proc)
{
	gb_ke_attach_common(proc, NULL);
}

static void NTAPI nt_KeDetachProcess(void)
{
	gb_ke_detach_common(NULL);
}

static ULONG NTAPI nt_KeAlertThread(PETHREAD thread, KPROCESSOR_MODE mode)
{
	(void)thread;
	(void)mode;
	return 0;
}

static ULONG NTAPI nt_KeTestAlertThread(KPROCESSOR_MODE mode)
{
	(void)mode;
	return 0;
}

static NTSTATUS NTAPI nt_ZwOpenProcessTokenEx(HANDLE proc_h, ACCESS_MASK access, ULONG handle_attrs, PHANDLE token_h)
{
	PEPROCESS proc;
	NTSTATUS st;

	if (!token_h)
		return STATUS_INVALID_PARAMETER;
	*token_h = NULL;
	st = gb_vm_reference_process(proc_h, &proc);
	if (NT_SUCCESS(st)) {
		st = gb_se_open_process_token_kernel(proc, access, handle_attrs, token_h);
		gb_ps_dereference(proc);
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info("glassbone[se]: ZwOpenProcessTokenEx(proc_h=%px access=0x%x) -> 0x%08x\n", proc_h, (u32)access, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenProcessToken(HANDLE proc_h, ACCESS_MASK access, PHANDLE token_h)
{
	return nt_ZwOpenProcessTokenEx(proc_h, access, 0, token_h);
}

static NTSTATUS NTAPI nt_SeLocateProcessImageName(PEPROCESS proc, PUNICODE_STRING *out_name)
{
	return nt_PsQueryFullProcessImageName(proc, out_name);
}

static PVOID NTAPI nt_PsGetCurrentThreadStackLimit(void)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return (PVOID)low;
}

static PVOID NTAPI nt_PsGetCurrentThreadStackBase(void)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return (PVOID)high;
}

static NTSTATUS NTAPI nt_PsGetThreadExitStatus(PETHREAD thread)
{
	if (!thread)
		return STATUS_INVALID_PARAMETER;
	gb_ps_has_ended(thread);
	return *(NTSTATUS *)gb_ps_field(thread, gb_ps_layout.ethread_exit_status);
}

static LONGLONG NTAPI nt_PsGetThreadCreateTime(PETHREAD thread)
{
	if (!thread)
		return 0;
	return *(LONGLONG *)gb_ps_field(thread, gb_ps_layout.ethread_create_time);
}

static PVOID NTAPI nt_PsGetThreadWin32Thread(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PVOID *)gb_ps_field(thread, gb_ps_layout.kthread_win32_thread);
}

static NTSTATUS NTAPI nt_PsLookupProcessThreadByCid(PCLIENT_ID cid, PEPROCESS *proc, PETHREAD *th)
{
	NTSTATUS st;

	if (!cid)
		return STATUS_INVALID_PARAMETER;
	if (proc) {
		st = nt_PsLookupProcessByProcessId(cid->UniqueProcess, proc);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (th) {
		st = nt_PsLookupThreadByThreadId(cid->UniqueThread, th);
		if (!NT_SUCCESS(st)) {
			if (proc && *proc) {
				nt_ObfDereferenceObject(*proc);
				*proc = NULL;
			}
			return st;
		}
	}
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_PsReferenceImpersonationToken(PETHREAD thread, PBOOLEAN copy_on_open,
						    PBOOLEAN effective_only, PULONG level)
{
	u32 imp_level = 0;
	PVOID tok = gb_se_reference_impersonation_token(thread, copy_on_open, effective_only,
							&imp_level);

	if (level)
		*level = tok ? imp_level : 0;
	return tok;
}

static void NTAPI nt_PsRevertToSelf(void)
{
	gb_se_revert_to_self(NULL);
}

static void NTAPI nt_PsRevertThreadToSelf(PETHREAD thread)
{
	gb_se_revert_to_self(thread);
}

static LONG NTAPI nt_KeQueryPriorityThread(PETHREAD thread)
{
	if (!thread)
		return 8;
	return (LONG)READ_ONCE(*(s8 *)gb_ps_field(thread, gb_ps_layout.kthread_priority));
}

static LONG NTAPI nt_KeSetBasePriorityThread(PETHREAD thread, LONG inc)
{
	s32 old = 0;

	gb_ps_set_thread_priority_delta(thread, inc, &old);
	return old;
}

static LIST_ENTRY gb_ps_loaded_module_list = {
	&gb_ps_loaded_module_list, &gb_ps_loaded_module_list
};

static LIST_ENTRY gb_ps_active_process_head = {
	&gb_ps_active_process_head, &gb_ps_active_process_head
};

static PVOID NTAPI nt_PsGetProcessWin32Process(PEPROCESS proc)
{
	if (!proc)
		return NULL;
	return *(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process);
}

static ULONG NTAPI nt_PsIsProcessBeingDebugged(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static NTSTATUS NTAPI nt_PsSuspendProcess(PEPROCESS proc)
{
	return gb_pause_process(proc, true);
}

static NTSTATUS NTAPI nt_PsResumeProcess(PEPROCESS proc)
{
	return gb_pause_process(proc, false);
}

static ULONG NTAPI nt_KeQueryRuntimeThread(PETHREAD th, PULONG user_time)
{
	(void)th;
	if (user_time)
		*user_time = 0;
	return 0;
}

static NTSTATUS NTAPI nt_PsReferenceProcessFilePointer(PEPROCESS proc, PVOID *out_file)
{
	(void)proc;
	if (out_file)
		*out_file = NULL;
	return STATUS_NOT_SUPPORTED;
}

static UCHAR NTAPI nt_PsGetProcessPriorityClass(PEPROCESS proc)
{
	return gb_ps_get_priority_class(proc);
}

static void NTAPI nt_PsSetProcessPriorityClass(PEPROCESS proc, UCHAR prio)
{
	gb_ps_set_priority_class(proc, prio);
}

static PVOID NTAPI nt_PsGetProcessSecurityPort(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static NTSTATUS NTAPI nt_PsChargeProcessPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amt)
{
	(void)proc;
	(void)pool_type;
	(void)amt;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PsReturnProcessPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amt)
{
	(void)proc;
	(void)pool_type;
	(void)amt;
}

static NTSTATUS NTAPI nt_ZwCreateThreadEx(PHANDLE th_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					  HANDLE proc_h, PVOID start_r, PVOID arg, ULONG flags,
					  SIZE_T zero_bits, SIZE_T stk_sz, SIZE_T max_stk, PVOID attr)
{
	(void)access;
	(void)oa;
	(void)proc_h;
	(void)start_r;
	(void)arg;
	(void)flags;
	(void)zero_bits;
	(void)stk_sz;
	(void)max_stk;
	(void)attr;
	if (th_h)
		*th_h = NULL;
	return STATUS_NOT_SUPPORTED;
}

static ULONG NTAPI nt_PsGetProcessExitProcessCalled(PEPROCESS proc)
{
	return (proc && gb_ps_has_ended(proc)) ? 1 : 0;
}

static void NTAPI nt_PsReturnPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amount)
{
	(void)proc;
	(void)pool_type;
	(void)amount;
}

/* Ends threads of the system that a driver started, and waits for them */
void gb_sys_threads_stop(struct gb_loaded_driver *drv)
{
	struct gb_sys_thread *t, *found;
	unsigned long flags;

	do {
		found = NULL;
		spin_lock_irqsave(&gb_sthread_lock, flags);
		list_for_each_entry(t, &gb_sthreads, list) {
			if ((drv && t->owner != drv) || t->exited || !t->kthread || t->kthread == current)
				continue;
			refcount_inc(&t->refcnt);
			list_del_init(&t->list);
			found = t;
			break;
		}
		spin_unlock_irqrestore(&gb_sthread_lock, flags);
		if (found) {
			kthread_stop(found->kthread);
			gb_sthread_put(found);
		}
	} while (found);
}

/* PsInitialSystemProcess. Its token has to be there before the first driver. */
int gb_ps_init_driver_data(void)
{
	PVOID token;

	gb_ps_initial_system_process = gb_ps_system_process();
	token = gb_se_reference_primary_token(gb_ps_initial_system_process);
	if (token)
		gb_se_dereference_token(token);
	return 0;
}

void gb_ps_exit_driver_data(void)
{
	gb_ps_initial_system_process = NULL;
}

static const struct nt_export_entry exports[] = {
	{ "PsProcessType", (void *)&gb_ps_process_type },
	{ "PsThreadType", (void *)&gb_ps_thread_type },
	{ "PsGetCurrentProcess", (void *)nt_PsGetCurrentProcess },
	{ "PsGetCurrentProcessId", (void *)nt_PsGetCurrentProcessId },
	{ "PsGetCurrentThread", (void *)nt_PsGetCurrentThread },
	{ "PsGetCurrentThreadId", (void *)nt_PsGetCurrentThreadId },
	{ "PsGetProcessId", (void *)nt_PsGetProcessId },
	{ "PsGetThreadId", (void *)nt_PsGetThreadId },
	{ "PsGetThreadProcessId", (void *)nt_PsGetThreadProcessId },
	{ "PsGetThreadProcess", (void *)nt_PsGetThreadProcess },
	{ "IoThreadToProcess", (void *)nt_PsGetThreadProcess },
	{ "PsGetProcessImageFileName", (void *)nt_PsGetProcessImageFileName },
	{ "PsGetProcessWow64Process", (void *)nt_PsGetProcessWow64Process },
	{ "PsGetProcessPeb", (void *)nt_PsGetProcessPeb },
	{ "PsGetProcessSectionBaseAddress", (void *)nt_PsGetProcessSectionBaseAddress },
	{ "PsLookupProcessByProcessId", (void *)nt_PsLookupProcessByProcessId },
	{ "PsLookupThreadByThreadId", (void *)nt_PsLookupThreadByThreadId },
	{ "PsCreateSystemThread", (void *)nt_PsCreateSystemThread },
	{ "PsTerminateSystemThread", (void *)nt_PsTerminateSystemThread },
	{ "ZwOpenProcess", (void *)nt_ZwOpenProcess },
	{ "ZwQueryInformationProcess", (void *)nt_ZwQueryInformationProcess },
	{ "NtBuildNumber", (void *)&gb_nt_build_number },
	{ "PsInitialSystemProcess", (void *)&gb_ps_initial_system_process },
	{ "PsGetVersion", (void *)nt_PsGetVersion },
	{ "KeSetPriorityThread", (void *)nt_KeSetPriorityThread },
	{ "ExGetPreviousMode", (void *)nt_ExGetPreviousMode },
	{ "KeStackAttachProcess", (void *)nt_KeStackAttachProcess },
	{ "KeUnstackDetachProcess", (void *)nt_KeUnstackDetachProcess },
	{ "PsGetProcessInheritedFromUniqueProcessId", (void *)nt_PsGetProcessInheritedFromUniqueProcessId },
	{ "PsGetProcessExitStatus", (void *)nt_PsGetProcessExitStatus },
	{ "PsGetProcessSessionId", (void *)nt_PsGetProcessSessionId },
	{ "PsGetProcessSessionIdEx", (void *)nt_PsGetProcessSessionId },
	{ "PsGetProcessCreateTimeQuadPart", (void *)nt_PsGetProcessCreateTimeQuadPart },
	{ "PsIsProtectedProcess", (void *)nt_PsIsProtectedProcess },
	{ "PsIsProtectedProcessLight", (void *)nt_PsIsProtectedProcessLight },
	{ "PsIsSystemThread", (void *)nt_PsIsSystemThread },
	{ "PsIsThreadTerminating", (void *)nt_PsIsThreadTerminating },
	{ "PsGetThreadTeb", (void *)nt_PsGetThreadTeb },
	{ "PsReferencePrimaryToken", (void *)nt_PsReferencePrimaryToken },
	{ "PsDereferencePrimaryToken", (void *)nt_PsDereferencePrimaryToken },
	{ "PsQueryFullProcessImageName", (void *)nt_PsQueryFullProcessImageName },
	{ "PsGetProcessDebugPort", (void *)nt_PsGetProcessDebugPort },
	{ "PsGetCurrentProcessSessionId", (void *)nt_PsGetCurrentProcessSessionId },
	{ "PsGetCurrentProcessWow64Process", (void *)nt_PsGetCurrentProcessWow64Process },
	{ "PsReleaseProcessExitSynchronization", (void *)nt_PsReleaseProcessExitSynchronization },
	{ "PsPartitionType", (void *)&gb_ps_partition_type },
	{ "PsIsProcessCommitRelinquished", (void *)nt_PsIsProcessCommitRelinquished },
	{ "KeAttachProcess", (void *)nt_KeAttachProcess },
	{ "KeDetachProcess", (void *)nt_KeDetachProcess },
	{ "KeAlertThread", (void *)nt_KeAlertThread },
	{ "KeTestAlertThread", (void *)nt_KeTestAlertThread },
	{ "NtQueryInformationProcess", (void *)nt_ZwQueryInformationProcess },
	{ "NtOpenProcess", (void *)nt_ZwOpenProcess },
	{ "ZwOpenProcessToken", (void *)nt_ZwOpenProcessToken },
	{ "ZwOpenProcessTokenEx", (void *)nt_ZwOpenProcessTokenEx },
	{ "SeLocateProcessImageName", (void *)nt_SeLocateProcessImageName },
	{ "PsGetCurrentThreadProcess", (void *)nt_PsGetCurrentProcess },
	{ "PsGetCurrentThreadProcessId", (void *)nt_PsGetCurrentProcessId },
	{ "PsGetCurrentThreadTeb", (void *)nt_PsGetCurrentThreadTeb },
	{ "PsGetCurrentThreadStackLimit", (void *)nt_PsGetCurrentThreadStackLimit },
	{ "PsGetCurrentThreadStackBase", (void *)nt_PsGetCurrentThreadStackBase },
	{ "PsGetThreadExitStatus", (void *)nt_PsGetThreadExitStatus },
	{ "PsGetThreadCreateTime", (void *)nt_PsGetThreadCreateTime },
	{ "PsGetThreadWin32Thread", (void *)nt_PsGetThreadWin32Thread },
	{ "PsLookupProcessThreadByCid", (void *)nt_PsLookupProcessThreadByCid },
	{ "PsReferenceImpersonationToken", (void *)nt_PsReferenceImpersonationToken },
	{ "PsDereferenceImpersonationToken", (void *)nt_PsDereferencePrimaryToken },
	{ "PsRevertToSelf", (void *)nt_PsRevertToSelf },
	{ "PsRevertThreadToSelf", (void *)nt_PsRevertThreadToSelf },
	{ "NtOpenProcessToken", (void *)nt_ZwOpenProcessToken },
	{ "NtOpenProcessTokenEx", (void *)nt_ZwOpenProcessTokenEx },
	{ "KeQueryPriorityThread", (void *)nt_KeQueryPriorityThread },
	{ "KeSetBasePriorityThread", (void *)nt_KeSetBasePriorityThread },
	{ "PsLoadedModuleList", (void *)&gb_ps_loaded_module_list },
	{ "PsActiveProcessHead", (void *)&gb_ps_active_process_head },
	{ "PsGetProcessWin32Process", (void *)nt_PsGetProcessWin32Process },
	{ "PsIsProcessBeingDebugged", (void *)nt_PsIsProcessBeingDebugged },
	{ "PsSuspendProcess", (void *)nt_PsSuspendProcess },
	{ "PsResumeProcess", (void *)nt_PsResumeProcess },
	{ "KeQueryRuntimeThread", (void *)nt_KeQueryRuntimeThread },
	{ "PsReferenceProcessFilePointer", (void *)nt_PsReferenceProcessFilePointer },
	{ "PsGetProcessPriorityClass", (void *)nt_PsGetProcessPriorityClass },
	{ "PsSetProcessPriorityClass", (void *)nt_PsSetProcessPriorityClass },
	{ "PsGetProcessSecurityPort", (void *)nt_PsGetProcessSecurityPort },
	{ "PsChargeProcessPoolQuota", (void *)nt_PsChargeProcessPoolQuota },
	{ "PsReturnProcessPoolQuota", (void *)nt_PsReturnProcessPoolQuota },
	{ "ZwCreateThreadEx", (void *)nt_ZwCreateThreadEx },
	{ "NtCreateThreadEx", (void *)nt_ZwCreateThreadEx },
	{ "PsGetProcessExitProcessCalled", (void *)nt_PsGetProcessExitProcessCalled },
	{ "PsReturnPoolQuota", (void *)nt_PsReturnPoolQuota },
};

const struct gb_export_table gb_ps_driver_export_table = GB_EXPORT_TABLE(exports);
