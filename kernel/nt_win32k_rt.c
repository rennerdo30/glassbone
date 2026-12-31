// SPDX-License-Identifier: GPL-2.0-only
/*
 * Core Ring-0 runtime subsystems required by Microsoft's win32k.sys,
 * win32kbase.sys, win32kfull.sys, dxgkrnl.sys, cng.sys, and msrpc.sys
 * (docs/WIN32K.md, Milestone 2):
 *
 *   - Real Object Manager types (WindowStation, Desktop, Composition,
 *     CoreMessaging, ActivationObject, RawInputManager, Timer)
 *   - W32 system service table registration (KeAddSystemServiceTable)
 *   - Kernel extension host/client binding (ExRegisterExtension)
 *   - Server/Host Silo context slots & monitors (Ps*Silo*)
 *   - Kernel Atom Tables (Rtl*Atom*), Kernel Heaps (Rtl*Heap*),
 *     AVL trees (RtlAvl*), RunOnce (RtlRunOnce*)
 *   - MmLoadSystemImage lookup and PE .rsrc walker (LdrResFindResource*)
 */
#include <linux/kernel.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/atomic.h>
#include <linux/refcount.h>
#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/pid.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/preempt.h>
#include <linux/kdebug.h>
#include <linux/notifier.h>
#include <asm/msr.h>
#include <asm/processor.h>

#include "../include/glassbone_uapi.h"
#include "nt_win32k_exports.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_ke.h"
#include "nt_iocp.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_section.h"
#include "nt_services.h"
#include "driver_host.h"
#include "nt_ex_lock.h"
#include "nt_worker.h"
#include "win_fpu.h"

#define STATUS_MESSAGE_NOT_FOUND ((NTSTATUS)0xC0000109L)
#ifndef STATUS_RESOURCE_DATA_NOT_FOUND
#define STATUS_RESOURCE_DATA_NOT_FOUND ((NTSTATUS)0xC0000089L)
#endif
#ifndef STATUS_RESOURCE_TYPE_NOT_FOUND
#define STATUS_RESOURCE_TYPE_NOT_FOUND ((NTSTATUS)0xC000008AL)
#endif
#ifndef STATUS_RESOURCE_NAME_NOT_FOUND
#define STATUS_RESOURCE_NAME_NOT_FOUND ((NTSTATUS)0xC000008BL)
#endif
#ifndef STATUS_INVALID_SYSTEM_SERVICE
#define STATUS_INVALID_SYSTEM_SERVICE ((NTSTATUS)0xC000001CL)
#endif

POBJECT_TYPE gb_ex_window_station_type;
POBJECT_TYPE gb_ex_desktop_type;
POBJECT_TYPE gb_ex_composition_type;
POBJECT_TYPE gb_ex_core_messaging_type;
POBJECT_TYPE gb_ex_activation_type;
POBJECT_TYPE gb_ex_raw_input_manager_type;

struct gb_w32_service_table gb_w32_ssdt[4];

static DEFINE_MUTEX(gb_w32rt_lock);

/* ---- 1. W32 SSDT & User-Mode Callbacks ---- */

/* A loaded PE alone is insufficient. DriverEntry must have installed both
 * the shadow service descriptor and the process/thread callouts.
 */
bool gb_w32_table_ready(void)
{
	struct gb_w32_service_table table;
	PVOID base;
	u32 size;

	if (!gb_host_find_loaded_image("win32k.sys", &base, &size, NULL) ||
		!gb_ps_get_win32_callouts())
		return false;
	mutex_lock(&gb_w32rt_lock);
	table = gb_w32_ssdt[1];
	mutex_unlock(&gb_w32rt_lock);
	return table.registered && table.image_base == base && table.limit &&
		   (unsigned long)table.base >= (unsigned long)base &&
		   (unsigned long)table.base - (unsigned long)base < size &&
		   table.limit <= (size - ((unsigned long)table.base - (unsigned long)base)) / sizeof(u32);
}

static ULONG NTAPI rt_KeAddSystemServiceTable(PVOID base, PVOID count, ULONG limit,
						UCHAR *number, ULONG index)
{
	PVOID img_base;

	if (index >= ARRAY_SIZE(gb_w32_ssdt))
		return 0;
	img_base = gb_host_find_image_base_for_ptr(base);
	mutex_lock(&gb_w32rt_lock);
	gb_w32_ssdt[index].base = base;
	gb_w32_ssdt[index].image_base = img_base;
	gb_w32_ssdt[index].count = count;
	gb_w32_ssdt[index].limit = limit;
	gb_w32_ssdt[index].number = number;
	gb_w32_ssdt[index].registered = (base != NULL);
	mutex_unlock(&gb_w32rt_lock);
	pr_info("glassbone: KeAddSystemServiceTable(index=%u, base=%px, img=%px, limit=%u)\n",
		index, base, img_base, limit);
	return 1;
}

/*
 * What a window call answers when its thread cannot become a window thread, for example while the user signs out. Every call
 * says failure in its own way, so win32k has one byte for each of them right behind the table of its services: 0 and -1 are the
 * answer, 1 stands for a status. gdi32.dll does not load then, and the program ends before it has begun.
 */
static u64 gb_w32_refusal(u32 ssn)
{
	struct gb_w32_service_table table;
	const s8 *answers;
	const u32 index = ssn - 0x1000U;

	mutex_lock(&gb_w32rt_lock);
	table = gb_w32_ssdt[1];
	mutex_unlock(&gb_w32rt_lock);
	answers = (const s8 *)table.base + (size_t)table.limit * sizeof(u32);
	if (!table.registered || index >= table.limit || gb_host_find_image_base_for_ptr((PVOID)(answers + index)) != table.image_base ||
	    answers[index] > 0)
		return (u32)STATUS_INVALID_SYSTEM_SERVICE;
	return (u64)(s64)answers[index];
}

/*
 * Windows 11 unified W32CalloutDispatch parameter block passed to the
 * win32k.sys callback registered via PsEstablishWin32Callouts.
 *   +0x00 state:  2 = current session
 *   +0x10 object: PEPROCESS (callout 0) or PETHREAD (callout 1)
 *   +0x18 flags:  callout 0: 1=create (2=signed by Windows), 0=exit; callout 1: 0=init, 1=exit
 */
#define GB_W32_CALLOUT_PROCESS        0U
#define GB_W32_CALLOUT_THREAD         1U
#define GB_W32_PROCESS_EXIT           0U
#define GB_W32_PROCESS_CREATE         1U
#define GB_W32_PROCESS_WINDOWS_SIGNED 2U
#define GB_W32_THREAD_EXIT            1U

struct gb_w32_callout_params {
	u32  state;
	u32  pad0;
	u64  session_ptr;
	PVOID object;
	u32  flags;
	u32  pad1;
	u64  extra[8];
};

static DEFINE_MUTEX(gb_w32_gui_conv_lock);
static DEFINE_SPINLOCK(gb_w32_thr_init_lock);
static PETHREAD gb_w32_thr_in_init[64];

static bool gb_w32_thr_init_enter(PETHREAD thr)
{
	unsigned long flags;
	int i, empty = -1;

	spin_lock_irqsave(&gb_w32_thr_init_lock, flags);
	for (i = 0; i < (int)ARRAY_SIZE(gb_w32_thr_in_init); i++) {
		if (gb_w32_thr_in_init[i] == thr) {
			spin_unlock_irqrestore(&gb_w32_thr_init_lock, flags);
			return false; /* already inside ThreadCallout(init) on this thread */
		}
		if (empty < 0 && !gb_w32_thr_in_init[i])
			empty = i;
	}
	if (empty >= 0)
		gb_w32_thr_in_init[empty] = thr;
	spin_unlock_irqrestore(&gb_w32_thr_init_lock, flags);
	return true;
}

static void gb_w32_thr_init_leave(PETHREAD thr)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&gb_w32_thr_init_lock, flags);
	for (i = 0; i < (int)ARRAY_SIZE(gb_w32_thr_in_init); i++) {
		if (gb_w32_thr_in_init[i] == thr) {
			gb_w32_thr_in_init[i] = NULL;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_w32_thr_init_lock, flags);
}

static void gb_w32_sync_current_teb(PETHREAD thr)
{
	u32 lo = 0, hi = 0;
	u64 gs;

	if (!thr || (current->flags & PF_KTHREAD))
		return;
	preempt_disable();
	rdmsr(MSR_KERNEL_GS_BASE, lo, hi);
	preempt_enable();
	gs = ((u64)hi << 32) | (u64)lo;
	if (gs >= 0x10000ULL && gs < TASK_SIZE_MAX)
		WRITE_ONCE(*(u64 *)gb_ps_field(thr, gb_ps_layout.kthread_teb), gs);
}

static PVOID *gb_w32_thread_slot(PETHREAD thread)
{
	return (PVOID *)gb_ps_field(thread, gb_ps_layout.kthread_win32_thread);
}

static NTSTATUS gb_w32_invoke_callout(u32 callout_id, PVOID object, u32 flags)
{
	PVOID callout_fn = gb_ps_get_win32_callouts();
	struct gb_w32_callout_params params;
	u64 cargs[3];

	if (!callout_fn)
		return STATUS_NOT_SUPPORTED;
	memset(&params, 0, sizeof(params));
	params.state = 0; /* current session (1=explicit session, 2=broadcast all sessions) */
	params.object = object;
	params.flags = flags;
	cargs[0] = 0;
	cargs[1] = (u64)callout_id;
	cargs[2] = (u64)(uintptr_t)&params;
	return (NTSTATUS)gb_win64_call_uac_on_worker(callout_fn, cargs, 3);
}

/*
 * Invokes win32kbase!W32CalloutDispatch callout 0x0F (ParseWindowStation) for
 * ObOpenObjectByName paths rooted at a WindowStation object (e.g. CreateDesktopW
 * opening "Default" under WinSta0).
 */
struct gb_w32_parse_params {
	u64             state;
	u64             _pad0;
	PVOID           parse_object;    /* +0x10 */
	PVOID           object_type;     /* +0x18 */
	PVOID           access_state;    /* +0x20 */
	u8              access_mode;     /* +0x28 */
	u8              _pad1[3];
	u32             attributes;      /* +0x2c */
	PUNICODE_STRING complete_name;   /* +0x30 */
	PUNICODE_STRING remaining_name;  /* +0x38 */
	PVOID           context;         /* +0x40 */
	PVOID           security_qos;    /* +0x48 */
	PVOID          *object_out;      /* +0x50 */
};

static DECLARE_WAIT_QUEUE_HEAD(gb_w32_winsta_wq);
static DECLARE_WAIT_QUEUE_HEAD(gb_w32_user_init_wq);
static unsigned long gb_w32_desktop_ready_mask;
static unsigned long gb_w32_user_init_done_mask;
static unsigned long gb_w32_ended_sessions; /* their csrss.exe is gone */
static unsigned long gb_w32_silent_sessions; /* and win32k has cleaned up after it, so its threads answer nobody any more */

bool gb_w32_session_is_silent(u32 session)
{
	return session < BITS_PER_LONG && test_bit(session, &gb_w32_silent_sessions);
}
static PEPROCESS gb_w32_user_init_owner[BITS_PER_LONG];
static atomic_t gb_w32_user_init_in_progress = ATOMIC_INIT(0);
static PEPROCESS gb_w32_user_init_proc;

#define GB_W32_SSN_NT_USER_INITIALIZE 0x14a9U
#define GB_W32_SSN_NT_USER_CREATE_SYSTEM_THREADS 0x13daU

NTSTATUS gb_w32_parse_window_station(PVOID parse_obj, PVOID obj_type, PVOID access_state, ACCESS_MASK desired, u64 sd_ptr,
				     KPROCESSOR_MODE access_mode, ULONG attrs,
				     PUNICODE_STRING complete_name,
				     PUNICODE_STRING remaining_name,
				     PVOID parse_ctx, PVOID security_qos, PVOID *out_obj)
{
	PVOID callout_fn = gb_ps_get_win32_callouts();
	struct gb_w32_parse_params params;
	struct gb_access_state own;
	u64 cargs[3];
	NTSTATUS st;

	if (!out_obj)
		return STATUS_INVALID_PARAMETER;
	*out_obj = NULL;
	if (!callout_fn)
		return STATUS_NOT_SUPPORTED;
	memset(&params, 0, sizeof(params));
	if (!access_state) {
		st = gb_se_begin_access(&own, desired, sd_ptr);
		if (!NT_SUCCESS(st))
			return st;
	}
	params.state = 0; /* current session */
	params.parse_object = parse_obj;
	params.object_type = obj_type;
	params.access_state = access_state ? access_state : (PVOID)&own;
	params.access_mode = (u8)access_mode;
	params.attributes = attrs;
	params.complete_name = complete_name;
	params.remaining_name = remaining_name;
	params.context = parse_ctx;
	params.security_qos = security_qos;
	params.object_out = out_obj;
	cargs[0] = 0;
	cargs[1] = 0x0FU; /* W32CalloutDispatch: ParseWindowStation */
	cargs[2] = (u64)(uintptr_t)&params;
	st = (NTSTATUS)gb_win64_call_uac_on_worker(callout_fn, cargs, 3);
	gb_uac_restore_if_active();
	if (NT_SUCCESS(st) && *out_obj && gb_ex_desktop_type &&
	    gb_ob_type_of(*out_obj) == gb_ex_desktop_type) {
		PEPROCESS cproc = gb_ps_current_process();
		u32 sid = cproc ? gb_ps_process_session_id(cproc) : 0;

		if (sid < BITS_PER_LONG) {
			set_bit(sid, &gb_w32_desktop_ready_mask);
			wake_up_all(&gb_w32_winsta_wq);
		}
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ParseWindowStation(winsta=%px type=%px) -> 0x%08x obj=%px\n",
			parse_obj, obj_type, (u32)st, *out_obj);
	if (!access_state)
		gb_se_end_access(&own);
	return st;
}

static bool gb_w32_ob_exists(const UNICODE_STRING *path, POBJECT_TYPE type)
{
	PVOID obj = NULL;

	if (!NT_SUCCESS(gb_ob_reference_by_name(path, GB_OBJ_CASE_INSENSITIVE, type, &obj)))
		return false;
	if (obj)
		gb_ob_dereference(obj);
	return true;
}

/*
 * Interactive clients in session > 0 specify RTL_USER_PROCESS_PARAMETERS.DesktopInfo
 * (e.g. "WinSta0\\Default"). If such a client enters win32k ThreadCallout(init)
 * before the session's logon process has created its WindowStation/Desktop,
 * win32kbase!xxxCreateThreadInfo sees grpWinStaList == NULL, skips desktop
 * resolution/mapping, and leaves pti->rpdesk = NULL and pti->ulClientDelta = 0
 * permanently for that thread (causing subsequent CreateWindowExW callbacks to
 * pass unsubtracted kernel pool addresses in TEB+0x848). Wait killably while
 * the session's WindowStations directory already exists and the requested
 * WindowStation is still being initialized.
 */
static void gb_w32_wait_session_winsta(PEPROCESS proc)
{
	u32 sid = gb_ps_process_session_id(proc);
	u64 peb, params_ptr = 0, desk_buf = 0;
	u16 desk_len = 0;
	WCHAR desk_w[65];
	WCHAR dir_w[64];
	WCHAR ws_w[128];
	char dir_a[64];
	size_t desk_chars, ws_chars = 0, dir_len, i;
	bool has_desktop = false;
	UNICODE_STRING dir_us, ws_us;
	unsigned long deadline, ws_seen_at = 0;

	if (sid == 0 || !gb_ex_window_station_type || !gb_ob_directory_type || !current->mm)
		return;
	peb = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_peb));
	if (peb < 0x10000ULL || peb + 0x28ULL >= TASK_SIZE_MAX)
		return;
	if (get_user(params_ptr, (u64 __user *)(uintptr_t)(peb + 0x20ULL)) != 0)
		return;
	if (params_ptr < 0x10000ULL || params_ptr + 0xD0ULL >= TASK_SIZE_MAX)
		return;
	if (get_user(desk_len, (u16 __user *)(uintptr_t)(params_ptr + 0xC0ULL)) != 0 ||
	    get_user(desk_buf, (u64 __user *)(uintptr_t)(params_ptr + 0xC8ULL)) != 0)
		return;
	if (desk_len < sizeof(WCHAR) || desk_len > 256U ||
	    desk_buf < 0x10000ULL || desk_buf + desk_len >= TASK_SIZE_MAX)
		return;

	desk_chars = min_t(size_t, desk_len / sizeof(WCHAR), 64U);
	if (copy_from_user(desk_w, (const void __user *)(uintptr_t)desk_buf,
			   desk_chars * sizeof(WCHAR)) != 0)
		return;
	desk_w[desk_chars] = 0;
	while (ws_chars < desk_chars && desk_w[ws_chars] != 0 && desk_w[ws_chars] != (WCHAR)'\\')
		ws_chars++;
	if (ws_chars == 0 || ws_chars > 48U)
		return;
	if (ws_chars + 1 < desk_chars && desk_w[ws_chars] == (WCHAR)'\\' &&
	    desk_w[ws_chars + 1] != 0)
		has_desktop = true;

	dir_len = (size_t)snprintf(dir_a, sizeof(dir_a), "\\Sessions\\%u\\Windows\\WindowStations", sid);
	if (dir_len == 0 || dir_len >= ARRAY_SIZE(dir_w) ||
	    dir_len + 1 + ws_chars >= ARRAY_SIZE(ws_w))
		return;
	for (i = 0; i < dir_len; i++) {
		dir_w[i] = (WCHAR)(unsigned char)dir_a[i];
		ws_w[i] = dir_w[i];
	}
	dir_w[dir_len] = 0;
	ws_w[dir_len] = (WCHAR)'\\';
	for (i = 0; i < ws_chars; i++)
		ws_w[dir_len + 1 + i] = desk_w[i];
	ws_w[dir_len + 1 + ws_chars] = 0;

	dir_us.Buffer = dir_w;
	dir_us.Length = (USHORT)(dir_len * sizeof(WCHAR));
	dir_us.MaximumLength = (USHORT)((dir_len + 1) * sizeof(WCHAR));
	ws_us.Buffer = ws_w;
	ws_us.Length = (USHORT)((dir_len + 1 + ws_chars) * sizeof(WCHAR));
	ws_us.MaximumLength = (USHORT)((dir_len + 2 + ws_chars) * sizeof(WCHAR));

	/* Fast path: requested WindowStation & desktop are already live. */
	if (gb_w32_ob_exists(&ws_us, gb_ex_window_station_type) &&
	    (!has_desktop || (sid < BITS_PER_LONG && test_bit(sid, &gb_w32_desktop_ready_mask))))
		return;

	/* Only wait if CSRSS has created the session's WindowStations directory. */
	if (!gb_w32_ob_exists(&dir_us, gb_ob_directory_type))
		return;
	/* Clear stale readiness bit from a prior session lifetime if WinSta isn't up yet. */
	if (!gb_w32_ob_exists(&ws_us, gb_ex_window_station_type) && sid < BITS_PER_LONG)
		clear_bit(sid, &gb_w32_desktop_ready_mask);

	deadline = jiffies + msecs_to_jiffies(5000);
	while (time_before(jiffies, deadline)) {
		bool ws_up;

		if (fatal_signal_pending(current) || gb_call_user_wait_is_over() ||
		    gb_ke_is_unloading())
			break;
		ws_up = gb_w32_ob_exists(&ws_us, gb_ex_window_station_type);
		if (ws_up) {
			if (!has_desktop ||
			    (sid < BITS_PER_LONG && test_bit(sid, &gb_w32_desktop_ready_mask)))
				break;
			if (!ws_seen_at)
				ws_seen_at = jiffies;
			else if (time_after(jiffies, ws_seen_at + msecs_to_jiffies(200)))
				break;
		}
		wait_event_interruptible_timeout(gb_w32_winsta_wq,
			fatal_signal_pending(current) || gb_call_user_wait_is_over() ||
			gb_ke_is_unloading() ||
			(sid < BITS_PER_LONG && test_bit(sid, &gb_w32_desktop_ready_mask)),
			msecs_to_jiffies(25));
	}
}

/*
 * The first GUI conversion writes through the Windows thread and process
 * environment blocks directly. A child launch can have just made these
 * mappings copy-on-write. Resolve the write faults before entering the
 * driver and hold the pages across conversion, including nested callbacks.
 * FOLL_WRITE respects read-only mappings. No byte is cleared to probe it.
 */
struct gb_w32_environment {
	struct page *pages[3];
	unsigned int count;
	bool teb_ok;
};

static void gb_w32_unpin_environment(struct gb_w32_environment *env, bool dirty)
{
	if (env->count) {
		unpin_user_pages_dirty_lock(env->pages, env->count, dirty);
		env->count = 0;
	}
	env->teb_ok = false;
}

/*
 * Pin TEB (2 pages, covering GdiTebBatch + GdiBatchCount at +0x1740 and
 * Win32ClientInfo) and PEB (1 page) with FOLL_WRITE across every W32 syscall
 * and GdiFlushUserBatch callout so a prior or concurrent fork() COW cannot
 * leave TEB/PEB PTEs read-only when win32k writes directly through them.
 */
static void gb_w32_pin_teb_peb(PETHREAD thr, PEPROCESS proc,
			       struct gb_w32_environment *env)
{
	unsigned long teb, peb;
	int n;

	memset(env, 0, sizeof(*env));
	if (!thr || !proc || !current->mm || proc != gb_ps_thread_process(thr))
		return;
	teb = READ_ONCE(*(unsigned long *)gb_ps_field(thr, gb_ps_layout.kthread_teb));
	peb = READ_ONCE(*(unsigned long *)gb_ps_field(proc, gb_ps_layout.eprocess_peb));
	if (teb >= 0x10000UL && PAGE_ALIGNED(teb) &&
	    access_ok((void __user *)teb, 2 * PAGE_SIZE)) {
		n = pin_user_pages_fast(teb, 2, FOLL_WRITE, env->pages);
		if (n > 0)
			env->count = (unsigned int)n;
		if (n == 2)
			env->teb_ok = true;
	}
	if (peb >= 0x10000UL && PAGE_ALIGNED(peb) &&
	    access_ok((void __user *)peb, PAGE_SIZE) &&
	    env->count < ARRAY_SIZE(env->pages)) {
		n = pin_user_pages_fast(peb, 1, FOLL_WRITE, env->pages + env->count);
		if (n == 1)
			env->count++;
	}
}

static NTSTATUS gb_w32_pin_environment(PETHREAD thr, PEPROCESS proc,
					   struct gb_w32_environment *env)
{
	unsigned long teb = READ_ONCE(*(unsigned long *)gb_ps_field(thr, gb_ps_layout.kthread_teb));
	unsigned long peb = READ_ONCE(*(unsigned long *)gb_ps_field(proc, gb_ps_layout.eprocess_peb));
	int n;

	if (!current->mm || proc != gb_ps_thread_process(thr) ||
		!PAGE_ALIGNED(teb) || !PAGE_ALIGNED(peb) || teb < 0x10000 || peb < 0x10000 ||
		!access_ok((void __user *)teb, 2 * PAGE_SIZE) ||
		!access_ok((void __user *)peb, PAGE_SIZE))
		return STATUS_ACCESS_VIOLATION;
	n = pin_user_pages_fast(teb, 2, FOLL_WRITE, env->pages);
	if (n > 0)
		env->count = n;
	if (n != 2)
		return STATUS_ACCESS_VIOLATION;
	n = pin_user_pages_fast(peb, 1, FOLL_WRITE, env->pages + 2);
	if (n != 1)
		return STATUS_ACCESS_VIOLATION;
	env->count++;
	return STATUS_SUCCESS;
}

/*
 * Windows tells win32k whether the main program is signed as a part of Windows
 * (PsConvertToGuiThread). A shell program (with an .imrsiv section) may then use the window bands
 * above normal windows; the taskbar needs that. As with protected processes the signature itself
 * is not checked yet: a program inside the Windows installation counts.
 */
static bool gb_w32_is_windows_program(PEPROCESS process)
{
	static const char * const windows[] = {
		"\\Device\\HarddiskVolume1\\Windows\\", "C:\\Windows\\"
	};
	char *path = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	bool found = false;
	u32 i;

	if (!path)
		return false;
	if (gb_ps_copy_process_image_path(process, path, GLASSBONE_MAX_WIN_PATH)) {
		strreplace(path, '/', '\\');
		for (i = 0; i < ARRAY_SIZE(windows); i++)
			found |= !strncasecmp(path, windows[i], strlen(windows[i]));
	}
	kfree(path);
	return found;
}

static NTSTATUS gb_w32_convert_thread(PETHREAD thr, PEPROCESS proc)
{
	NTSTATUS st = STATUS_SUCCESS;
	PVOID w32p, w32t;

	if (!gb_ps_process_w32_callout_done(proc)) {
		st = gb_host_ensure_win32k_session(gb_ps_process_session_id(proc));
		if (!NT_SUCCESS(st))
			return st;
		mutex_lock(&gb_w32_gui_conv_lock);
		if (!gb_ps_process_w32_callout_done(proc)) {
			w32p = READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process));
			w32t = READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread));
			if (unlikely(gb_trace_session))
				gb_w32_trace_active_frames("pre-ProcessCallout",
							   gb_ps_process_session_id(proc));
			st = gb_w32_invoke_callout(GB_W32_CALLOUT_PROCESS, proc,
						   GB_W32_PROCESS_CREATE |
						   (gb_w32_is_windows_program(proc) ?
						    GB_W32_PROCESS_WINDOWS_SIGNED : 0U));
			if (unlikely(gb_trace_nt) || !NT_SUCCESS(st))
				pr_info("glassbone: W32 ProcessCallout(create, pid=%u) -> 0x%08x (w32p=%px)\n",
					(u32)(uintptr_t)gb_ps_process_id(proc), (u32)st,
					READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process)));
			if (!NT_SUCCESS(st)) {
				/* CSRSS can have connected the client before its first syscall. */
				if (!w32t)
					gb_ps_set_win32_thread(thr, NULL, READ_ONCE(*gb_w32_thread_slot(thr)));
				if (!w32p)
					WRITE_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process), NULL);
				mutex_unlock(&gb_w32_gui_conv_lock);
				return st;
			}
			gb_ps_process_set_w32_callout_done(proc, true);
		}
		mutex_unlock(&gb_w32_gui_conv_lock);
	}

	w32t = READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread));
	if (!w32t) {
		/*
		 * ThreadCallout(init) may invoke KeUserModeCallback(__ClientThreadSetup),
		 * which in turn makes nested W32 syscalls on this same thread before
		 * ThreadCallout returns. Never hold a global mutex across it and allow
		 * nested W32 calls on the initializing thread to proceed directly.
		 */
		if (!gb_w32_thr_init_enter(thr))
			return STATUS_SUCCESS;
		st = gb_w32_invoke_callout(1, thr, 0); /* ThreadCallout Initialize */
		gb_w32_thr_init_leave(thr);
		if (unlikely(gb_trace_nt) || !NT_SUCCESS(st))
			pr_info("glassbone: W32 ThreadCallout(init, tid=%u) -> 0x%08x (w32t=%px)\n",
				(u32)(uintptr_t)gb_ps_thread_id(thr), (u32)st,
				READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread)));
		if (NT_SUCCESS(st)) {
			u64 teb = READ_ONCE(*(u64 *)gb_ps_field(thr, gb_ps_layout.kthread_teb));
			u64 pdesk = 0, client_base = 0;
			u32 sid = gb_ps_process_session_id(proc);

			if (teb >= 0x10000ULL && teb + 0x830ULL < TASK_SIZE_MAX) {
				(void)get_user(pdesk, (u64 __user *)(uintptr_t)(teb + 0x820ULL));
				(void)get_user(client_base, (u64 __user *)(uintptr_t)(teb + 0x828ULL));
			}
			if (client_base && sid < BITS_PER_LONG) {
				set_bit(sid, &gb_w32_desktop_ready_mask);
				wake_up_all(&gb_w32_winsta_wq);
			}
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[session]: ThreadCallout sid=%u pid=%u tid=%u pDeskInfo=%#llx ulClientBase=%#llx\n",
						    sid,
						    (u32)(uintptr_t)gb_ps_process_id(proc),
						    (u32)(uintptr_t)gb_ps_thread_id(thr),
						    (unsigned long long)pdesk,
						    (unsigned long long)client_base);
		}
		if (!NT_SUCCESS(st))
			gb_ps_set_win32_thread(thr, NULL, READ_ONCE(*gb_w32_thread_slot(thr)));
	}
	return st;
}

static bool gb_w32_smss_boot_active(void)
{
	static const WCHAR w_smapi[] = {
		'\\','S','m','A','p','i','P','o','r','t',0
	};
	static const WCHAR w_win[] = {
		'\\','W','i','n','d','o','w','s',0
	};
	static const WCHAR w_s0win[] = {
		'\\','S','e','s','s','i','o','n','s','\\','0','\\','W','i','n','d','o','w','s',0
	};
	UNICODE_STRING us;

	us.Buffer = (WCHAR *)w_win;
	us.Length = (USHORT)((ARRAY_SIZE(w_win) - 1) * sizeof(WCHAR));
	us.MaximumLength = (USHORT)(ARRAY_SIZE(w_win) * sizeof(WCHAR));
	if (gb_ob_directory_type && gb_w32_ob_exists(&us, gb_ob_directory_type))
		return true;

	us.Buffer = (WCHAR *)w_s0win;
	us.Length = (USHORT)((ARRAY_SIZE(w_s0win) - 1) * sizeof(WCHAR));
	us.MaximumLength = (USHORT)(ARRAY_SIZE(w_s0win) * sizeof(WCHAR));
	if (gb_ob_directory_type && gb_w32_ob_exists(&us, gb_ob_directory_type))
		return true;

	us.Buffer = (WCHAR *)w_smapi;
	us.Length = (USHORT)((ARRAY_SIZE(w_smapi) - 1) * sizeof(WCHAR));
	us.MaximumLength = (USHORT)(ARRAY_SIZE(w_smapi) * sizeof(WCHAR));
	return gb_w32_ob_exists(&us, NULL);
}

/* Upper bound for boot device enumeration to settle before NtUserInitialize. */
#define GB_W32_PNP_SETTLE_TIMEOUT_MS 5000U

/*
 * On NT, IoInitSystem finishes enumerating the boot device tree before smss
 * starts csrss.exe, so NtUserInitialize never meets a display adapter whose
 * child relations are still being queried. Our PnP enumeration is
 * asynchronous; drain it first. Called with no NT locks held. On timeout we
 * proceed (logged) rather than stall session startup.
 */
static void gb_w32_settle_pnp_before_user_init(PEPROCESS proc)
{
	if (gb_host_pnp_wait_idle(GB_W32_PNP_SETTLE_TIMEOUT_MS))
		return;
	pr_warn("glassbone[session]: NtUserInitialize sid=%u: PnP enumeration still busy after %u ms\n",
		proc ? gb_ps_process_session_id(proc) : 0U, GB_W32_PNP_SETTLE_TIMEOUT_MS);
}

static void gb_w32_user_init_enter(PEPROCESS proc)
{
	if (proc) {
		u32 sid = gb_ps_process_session_id(proc);

		if (sid < BITS_PER_LONG)
			WRITE_ONCE(gb_w32_user_init_owner[sid], proc);
	}
	WRITE_ONCE(gb_w32_user_init_proc, proc);
	smp_wmb();
	atomic_inc(&gb_w32_user_init_in_progress);
}

/* The csrss of a session, see gb_w32_wait_turn(). */
static bool gb_w32_is_window_server(PEPROCESS process)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);

	return attrs && READ_ONCE(attrs->window_server);
}


static void gb_w32_user_init_leave(PEPROCESS proc, NTSTATUS st)
{
	if (proc && NT_SUCCESS(st)) {
		u32 sid = gb_ps_process_session_id(proc);

		if (sid < BITS_PER_LONG) {
			clear_bit(sid, &gb_w32_ended_sessions);
			clear_bit(sid, &gb_w32_silent_sessions);
			set_bit(sid, &gb_w32_user_init_done_mask);
		}
		WRITE_ONCE(gb_ps_process_attrs(proc)->window_server, true);
	}
	if (atomic_dec_and_test(&gb_w32_user_init_in_progress))
		WRITE_ONCE(gb_w32_user_init_proc, NULL);
	wake_up_all(&gb_w32_user_init_wq);
}

/*
 * Serialize GUI thread/process conversion in every session behind that
 * session's csrss.exe NtUserInitialize (and serialize Session > 0 behind
 * Session 0 NtUserInitialize as well as any active NtUserInitialize).
 * Prevents Session 1 processes such as winlogon.exe from racing into
 * win32kbase ProcessCallout/ThreadCallout before Session 1 csrss.exe finishes
 * NtUserInitialize (NULL+0x18 under fast/concurrent session startup).
 */
static bool gb_w32_is_native_subsystem(PEPROCESS proc)
{
	u64 peb;
	u32 subsys = 0;

	if (!proc || !current->mm)
		return false;
	peb = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_peb));
	if (peb < 0x10000ULL || peb + 0x12CULL >= TASK_SIZE_MAX)
		return false;
	if (get_user(subsys, (u32 __user *)(uintptr_t)(peb + 0x128ULL)) != 0)
		return false;
	return subsys == 1U; /* IMAGE_SUBSYSTEM_NATIVE (e.g. csrss.exe) */
}

static NTSTATUS gb_w32_wait_session_init(PEPROCESS proc, bool is_user_init)
{
	struct gb_ps_proc_attrs *attrs;
	u32 sid;
	bool smss_active;
	bool is_subsys;
	bool need_s0;
	bool need_sid;
	bool need_inprog;
	unsigned long deadline;

	if (!proc)
		return STATUS_SUCCESS;
	attrs = gb_ps_process_attrs(proc);
	is_subsys = (attrs && READ_ONCE(attrs->subsystem_process)) ||
		    gb_w32_is_native_subsystem(proc);
	sid = gb_ps_process_session_id(proc);
	smss_active = gb_w32_smss_boot_active();
	need_inprog = atomic_read(&gb_w32_user_init_in_progress) > 0 &&
		      READ_ONCE(gb_w32_user_init_proc) != proc;
	need_s0 = sid > 0 && !test_bit(0, &gb_w32_user_init_done_mask) &&
		  smss_active;
	need_sid = !is_user_init && !is_subsys && sid < BITS_PER_LONG &&
		   !test_bit(sid, &gb_w32_user_init_done_mask) &&
		   READ_ONCE(gb_w32_user_init_owner[sid]) != proc &&
		   smss_active;
	if (!need_inprog && !need_s0 && !need_sid) {
		if ((is_user_init || is_subsys) && sid < BITS_PER_LONG)
			WRITE_ONCE(gb_w32_user_init_owner[sid], proc);
		return STATUS_SUCCESS;
	}

	deadline = jiffies + msecs_to_jiffies(8000);
	while (time_before(jiffies, deadline)) {
		if (fatal_signal_pending(current) || gb_call_user_wait_is_over() ||
		    gb_ke_is_unloading())
			return STATUS_PROCESS_IS_TERMINATING;
		need_inprog = atomic_read(&gb_w32_user_init_in_progress) > 0 &&
			      READ_ONCE(gb_w32_user_init_proc) != proc;
		if (!need_inprog &&
		    (!need_s0 || test_bit(0, &gb_w32_user_init_done_mask)) &&
		    (!need_sid || (sid < BITS_PER_LONG &&
				   (test_bit(sid, &gb_w32_user_init_done_mask) ||
				    READ_ONCE(gb_w32_user_init_owner[sid]) == proc))))
			break;
		wait_event_interruptible_timeout(gb_w32_user_init_wq,
			fatal_signal_pending(current) || gb_call_user_wait_is_over() ||
			gb_ke_is_unloading() ||
			((atomic_read(&gb_w32_user_init_in_progress) == 0 ||
			  READ_ONCE(gb_w32_user_init_proc) == proc) &&
			 (!need_s0 || test_bit(0, &gb_w32_user_init_done_mask)) &&
			 (!need_sid || (sid < BITS_PER_LONG &&
					(test_bit(sid, &gb_w32_user_init_done_mask) ||
					 READ_ONCE(gb_w32_user_init_owner[sid]) == proc)))),
			msecs_to_jiffies(50));
	}
	if ((is_user_init || is_subsys) && sid < BITS_PER_LONG)
		WRITE_ONCE(gb_w32_user_init_owner[sid], proc);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: waited NtUserInitialize sid=%u pid=%u s0_done=%u sid_done=%u inprog=%d\n",
				    sid, (u32)(uintptr_t)gb_ps_process_id(proc),
				    test_bit(0, &gb_w32_user_init_done_mask) ? 1U : 0U,
				    (sid < BITS_PER_LONG && test_bit(sid, &gb_w32_user_init_done_mask)) ? 1U : 0U,
				    atomic_read(&gb_w32_user_init_in_progress));
	return STATUS_SUCCESS;
}

static NTSTATUS gb_w32_ensure_gui_thread(bool is_user_init)
{
	struct gb_w32_environment env = {};
	PETHREAD thr = gb_ps_current_thread();
	PEPROCESS proc = gb_ps_current_process();
	NTSTATUS st;

	if (!thr || !proc)
		return STATUS_NO_MEMORY;
	gb_w32_sync_current_teb(thr);
	if (READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process)) &&
		READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread)) &&
		gb_ps_process_w32_callout_done(proc))
		return STATUS_SUCCESS;

	if (!gb_ps_process_w32_callout_done(proc)) {
		st = gb_w32_wait_session_init(proc, is_user_init);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (!READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread)))
		gb_w32_wait_session_winsta(proc);

	st = gb_w32_pin_environment(thr, proc, &env);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: GUI conversion pid=%u tid=%u pages=%u st=%08x\n",
					(u32)(uintptr_t)gb_ps_process_id(proc),
					(u32)(uintptr_t)gb_ps_thread_id(thr), env.count, (u32)st);
	if (NT_SUCCESS(st))
		st = gb_w32_convert_thread(thr, proc);
	if (env.count)
		unpin_user_pages_dirty_lock(env.pages, env.count, env.count == 3);
	return st;
}

/*
 * A window call. It may stop in the middle, when win32k calls a function of the program (KeUserModeCallback ->
 * ntdll!KiUserCallbackDispatcher -> NtCallbackReturn). The driver's stack waits on its worker until the answer comes.
 */
struct gb_w32_frame {
	struct gb_call call;
	struct list_head susp_node;
	refcount_t refs;
	u64 token;
	pid_t caller_tgid;
	void *fn;
	u32 ssn;
	u32 nargs;
	u64 args[GB_SERVICE_MAX_ARGS];
	u64 ret;
	u64 cb_buf_ptr;
	u32 cb_buf_cap;
	u32 cb_state;
	u32 cb_api_num;
	u32 cb_count;
	u32 cb_in_len;
	u64 cb_out_buf_ptr;
	u32 cb_out_len;
	NTSTATUS cb_status;
	bool in_callback; /* the driver waits for the caller's user mode code */
	struct completion caller_wait;
	struct completion worker_resume;
	struct completion worker_done;
};

static DEFINE_SPINLOCK(gb_w32_suspended_lock);
static LIST_HEAD(gb_w32_suspended_frames);
static atomic64_t gb_w32_next_token = ATOMIC64_INIT(1);
static atomic_t gb_w32_live_frames = ATOMIC_INIT(0);

static void gb_w32_run_frame(struct gb_call *call);
static void gb_w32_frame_over(struct gb_call *call);

/* The caller has a reference to the thread, which the frame takes. It starts with two: the caller's and the worker's. */
static struct gb_w32_frame *gb_w32_new_frame(PETHREAD thread, struct mm_struct *mm)
{
	struct gb_w32_frame *frame = kzalloc(sizeof(*frame), GFP_KERNEL | __GFP_NOFAIL);

	frame->call.run = gb_w32_run_frame;
	frame->call.over = gb_w32_frame_over;
	frame->call.thread = thread;
	mmget(mm);
	frame->call.mm = mm;
	INIT_LIST_HEAD(&frame->susp_node);
	refcount_set(&frame->refs, 2);
	init_completion(&frame->caller_wait);
	frame->call.caller = &frame->caller_wait;
	init_completion(&frame->worker_resume);
	init_completion(&frame->worker_done);
	atomic_inc(&gb_w32_live_frames);
	return frame;
}

static void gb_w32_frame_put(struct gb_w32_frame *frame)
{
	if (!frame || !refcount_dec_and_test(&frame->refs))
		return;
	mmput(frame->call.mm);
	atomic_dec(&gb_w32_live_frames);
	gb_ps_dereference(frame->call.thread);
	kfree(frame);
}

static struct gb_w32_frame *gb_w32_frame_of(struct gb_call *call)
{
	return call && call->run == gb_w32_run_frame ? container_of(call, struct gb_w32_frame, call) : NULL;
}

/* The window calls in flight. The caller holds gb_calls_lock. */
#define gb_w32_for_each_frame(c, f)            \
	list_for_each_entry(c, &gb_calls, node) \
		if (((f) = gb_w32_frame_of(c)))

static struct gb_w32_frame *gb_w32_current_frame(void)
{
	return gb_w32_frame_of(gb_call_current());
}

/* Called from a driver fault with arbitrary locks held. The current worker
 * owns the frame and its ETHREAD. Do not walk userspace or take pool locks.
 */
#define GB_W32_FRAME_FMT \
	"glassbone[session]: %s W32 frame worker=%d state=%u pid=%d cid=%u tid=%u sid=%u ssn=%#x cb_state=%u cb=%u api=%u aborted=%u\n"

static void gb_w32_print_frame(const char *why, bool fault, struct task_struct *wt,
			       struct gb_w32_frame *f)
{
	PEPROCESS p = gb_ps_thread_process(f->call.thread);
	u32 sid = p ? gb_ps_process_session_id(p) : U32_MAX;

	if (fault)
		pr_err(GB_W32_FRAME_FMT, why, task_pid_nr(wt), task_state_index(wt),
		       f->caller_tgid, p ? (u32)(uintptr_t)gb_ps_process_id(p) : 0U,
		       (u32)(uintptr_t)gb_ps_thread_id(f->call.thread), sid, f->ssn,
		       READ_ONCE(f->cb_state), READ_ONCE(f->cb_count),
		       READ_ONCE(f->cb_api_num), READ_ONCE(f->call.aborted));
	else
		pr_info(GB_W32_FRAME_FMT, why, task_pid_nr(wt), task_state_index(wt),
			f->caller_tgid, p ? (u32)(uintptr_t)gb_ps_process_id(p) : 0U,
			(u32)(uintptr_t)gb_ps_thread_id(f->call.thread), sid, f->ssn,
			READ_ONCE(f->cb_state), READ_ONCE(f->cb_count),
			READ_ONCE(f->cb_api_num), READ_ONCE(f->call.aborted));
}

static void gb_w32_dump_frames_locked(const char *why, bool fault, struct gb_w32_frame *self)
{
	struct gb_w32_frame *f;
	struct gb_call *c;

	gb_w32_for_each_frame(c, f)
		if (f != self)
			gb_w32_print_frame(why, fault, c->worker, f);
}

void gb_w32_trace_active_frames(const char *why, u32 session_id)
{
	unsigned long flags;
	unsigned int age_ms = 0;
	unsigned long inited = gb_host_win32k_session_state(session_id, &age_ms);

	pr_info("glassbone[session]: %s sid=%u inited=%#lx user_init_done=%#lx desktop_ready=%#lx inprog=%d console=%u live_frames=%d\n",
		why, session_id, inited, READ_ONCE(gb_w32_user_init_done_mask),
		READ_ONCE(gb_w32_desktop_ready_mask),
		atomic_read(&gb_w32_user_init_in_progress),
		gb_kuser_read_u32(GB_KUSD_ACTIVE_CONSOLE_ID),
		atomic_read(&gb_w32_live_frames));
	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_dump_frames_locked(why, false, NULL);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
}

/* A WoW64 caller can hand Win32k a 32-bit truncation of a 64-bit pointer.
 * Name the high mapping whose low 32 bits match, if one exists.
 */
static void gb_w32_report_ptr_alias(struct mm_struct *mm, unsigned long low)
{
	struct vm_area_struct *vma;
	unsigned long start = 1UL << 32;
	int hits = 0, n = 0;

	if (!mm || !low || low >= (1UL << 32) || !mmap_read_trylock(mm))
		return;
	while (n++ < 4096 && hits < 4 && (vma = find_vma(mm, start))) {
		unsigned long hi;

		for (hi = vma->vm_start & ~0xffffffffUL;
		     hi < vma->vm_end && hits < 4; hi += 1UL << 32) {
			unsigned long cand = hi | low;

			if (cand >= vma->vm_start && cand < vma->vm_end) {
				pr_err("glassbone: GUI fault alias %#lx -> %#lx vma=[%#lx-%#lx) flags=%#lx %s\n",
				       low, cand, vma->vm_start, vma->vm_end,
				       (unsigned long)vma->vm_flags,
				       vma->vm_file ? "file" : "anon");
				hits++;
			}
		}
		start = vma->vm_end;
	}
	mmap_read_unlock(mm);
}

static void gb_w32_report_args(struct gb_w32_frame *f)
{
	u64 teb = READ_ONCE(*(u64 *)gb_ps_field(f->call.thread, gb_ps_layout.kthread_teb));
	u64 stk[2] = { 0, 0 }, bridge = 0;
	unsigned long cr2 = read_cr2();
	u32 i, n = min_t(u32, f->nargs, 8U);

	if (current->mm == f->call.mm && teb >= 0x10000ULL &&
	    teb + 0x2000ULL < TASK_SIZE_MAX) {
		if (copy_from_user_nofault(stk, (const void __user *)(uintptr_t)(teb + 0x08),
					   sizeof(stk)))
			stk[0] = stk[1] = 0;
		if (copy_from_user_nofault(&bridge,
					   (const void __user *)(uintptr_t)(teb + 0x1F90),
					   sizeof(bridge)))
			bridge = 0;
	}
	pr_err("glassbone: GUI fault args n=%u [%llx %llx %llx %llx %llx %llx %llx %llx] cr2=%#lx teb=%#llx stack=[%#llx-%#llx) bridge_rsp=%#llx\n",
	       f->nargs, n > 0 ? f->args[0] : 0, n > 1 ? f->args[1] : 0,
	       n > 2 ? f->args[2] : 0, n > 3 ? f->args[3] : 0,
	       n > 4 ? f->args[4] : 0, n > 5 ? f->args[5] : 0,
	       n > 6 ? f->args[6] : 0, n > 7 ? f->args[7] : 0,
	       cr2, teb, stk[1], stk[0], bridge);
	if (current->mm != f->call.mm)
		return;
	gb_w32_report_ptr_alias(f->call.mm, cr2 < (1UL << 32) ? cr2 : 0);
	for (i = 0; i < n; i++)
		if (f->args[i] >= 0x10000ULL && f->args[i] < (1ULL << 32) &&
		    (f->args[i] >> 12) != (cr2 >> 12))
			gb_w32_report_ptr_alias(f->call.mm, (unsigned long)f->args[i]);
}

void gb_w32_report_current_call(void)
{
	struct gb_w32_frame *f = gb_w32_current_frame();
	PEPROCESS p;
	PEPROCESS init_proc;
	unsigned long flags;
	unsigned int age_ms = 0;
	unsigned long inited;
	u32 sid;

	if (!f)
		return;
	pr_err("glassbone: GUI fault pid=%d tid=%u ssn=%#x callbacks=%u last_api=%u aborted=%u caller_mm=%u\n",
		   f->caller_tgid, (u32)(uintptr_t)gb_ps_thread_id(f->call.thread),
		   f->ssn, f->cb_count, f->cb_api_num, READ_ONCE(f->call.aborted),
		   current->mm == f->call.mm);
	gb_w32_report_args(f);

	/* Session state the faulting call ran against, and every other Win32k
	 * call in flight at that moment (the overlap that made it fault).
	 */
	p = gb_ps_thread_process(f->call.thread);
	sid = p ? gb_ps_process_session_id(p) : U32_MAX;
	inited = gb_host_win32k_session_state(sid, &age_ms);
	init_proc = READ_ONCE(gb_w32_user_init_proc);
	pr_err("glassbone: GUI fault session sid=%u cid=%u apc_cid=%u callout_done=%u w32p=%u w32t=%u inited=%#lx sid_init_age_ms=%u user_init_done=%#lx desktop_ready=%#lx inprog=%d init_cid=%u console=%u live_frames=%d\n",
	       sid, p ? (u32)(uintptr_t)gb_ps_process_id(p) : 0U,
	       gb_ps_current_process() ?
			(u32)(uintptr_t)gb_ps_process_id(gb_ps_current_process()) : 0U,
	       p ? gb_ps_process_w32_callout_done(p) : 0U,
	       p ? !!READ_ONCE(*(PVOID *)gb_ps_field(p, gb_ps_layout.eprocess_win32_process)) : 0U,
	       !!READ_ONCE(*(PVOID *)gb_ps_field(f->call.thread,
						gb_ps_layout.kthread_win32_thread)),
	       inited, age_ms, READ_ONCE(gb_w32_user_init_done_mask),
	       READ_ONCE(gb_w32_desktop_ready_mask),
	       atomic_read(&gb_w32_user_init_in_progress),
	       init_proc ? (u32)(uintptr_t)gb_ps_process_id(init_proc) : 0U,
	       gb_kuser_read_u32(GB_KUSD_ACTIVE_CONSOLE_ID),
	       atomic_read(&gb_w32_live_frames));
	/* The fault can interrupt a holder of the table lock: never spin on it. */
	if (!spin_trylock_irqsave(&gb_calls_lock, flags)) {
		pr_err("glassbone: GUI fault frame table busy\n");
		return;
	}
	gb_w32_dump_frames_locked("fault-overlap", true, f);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
}

#define GB_FAULT_STACK_ENTRIES 60U

/* When a driver reads a bad address, Linux reports a crash and knows nothing of drivers: say which one, and what called it. */
static int gb_w32_die_notify(struct notifier_block *nb, unsigned long val, void *data)
{
	const struct die_args *args = data;
	unsigned long rva = 0;
	char image[64];

	(void)nb;
	if (val == DIE_OOPS && (current->flags & PF_KTHREAD)) {
		gb_w32_report_current_call();
		if (args && args->regs) {
			if (gb_host_describe_ptr((PVOID)args->regs->ip, image, sizeof(image), &rva))
				pr_err("glassbone: the crash is at %s+0x%lx\n", image, rva);
			gb_host_print_win_stack("fault", args->regs->sp, GB_FAULT_STACK_ENTRIES);
		}
	}
	return NOTIFY_DONE;
}

static struct notifier_block gb_w32_die_nb = {
	.notifier_call = gb_w32_die_notify,
};
static bool gb_w32_die_nb_registered;

static void gb_w32_maybe_flush_gdi_batch(void)
{
	PETHREAD thr = gb_ps_current_thread();
	u64 teb;
	u32 batch_cnt = 0;

	if (!thr)
		return;
	if (!READ_ONCE(*(PVOID *)gb_ps_field(thr, gb_ps_layout.kthread_win32_thread)))
		return;
	teb = READ_ONCE(*(u64 *)gb_ps_field(thr, gb_ps_layout.kthread_teb));
	if (teb < 0x10000ULL || teb + 0x1744ULL >= TASK_SIZE_MAX)
		return;
	/*
	 * Matches ntoskrnl!KiSystemCall64: on every Win32k syscall entry, if
	 * TEB->GdiBatchCount (TEB+0x1740) is non-zero, flush the queued
	 * user-mode GDI batch via W32CalloutDispatch(7) (GdiFlushUserBatch)
	 * before dispatching the syscall itself.
	 */
	if (get_user(batch_cnt, (u32 __user *)(uintptr_t)(teb + 0x1740ULL)) == 0 &&
	    batch_cnt != 0U)
		(void)gb_w32_invoke_callout(7, NULL, 0);
}


static void gb_w32_prefault_one_rw(struct mm_struct *mm, unsigned long page_addr)
{
	struct vm_area_struct *vma;
	struct page *pg = NULL;
	int locked = 1;
	long got;

	mmap_read_lock(mm);
	vma = find_vma(mm, page_addr);
	if (!vma || page_addr < vma->vm_start || !(vma->vm_flags & VM_WRITE)) {
		mmap_read_unlock(mm);
		return;
	}
	got = get_user_pages_remote(mm, page_addr, 1, FOLL_WRITE, &pg,
				    &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (got == 1 && pg)
		put_page(pg);
}

static void gb_w32_prefault_rw_args(struct mm_struct *mm, const u64 *args, u32 nargs)
{
	u32 i, n = min_t(u32, nargs, 8U);

	if (!mm || !args)
		return;
	for (i = 0; i < n; i++) {
		unsigned long addr = (unsigned long)args[i];
		unsigned long page_addr;

		if (addr < 0x10000UL || addr >= TASK_SIZE_MAX ||
		    !access_ok((void __user *)addr, 1))
			continue;
		page_addr = addr & PAGE_MASK;
		gb_w32_prefault_one_rw(mm, page_addr);
		if ((addr & ~PAGE_MASK) > (PAGE_SIZE - 64U) &&
		    access_ok((void __user *)(page_addr + PAGE_SIZE), 1))
			gb_w32_prefault_one_rw(mm, page_addr + PAGE_SIZE);
	}
}

static void gb_w32_run_frame(struct gb_call *call)
{
	struct gb_w32_frame *frame = container_of(call, struct gb_w32_frame, call);
	PEPROCESS process = gb_ps_thread_process(call->thread);
	const bool is_user_init = !call->cleanup && frame->ssn == GB_W32_SSN_NT_USER_INITIALIZE;
	struct gb_w32_environment env = {};
	NTSTATUS st = STATUS_SUCCESS;

	if (READ_ONCE(call->aborted))
		st = STATUS_PROCESS_IS_TERMINATING;
	else if (!call->cleanup)
		st = gb_w32_ensure_gui_thread(is_user_init);
	frame->ret = NT_SUCCESS(st) || call->cleanup ? (u32)st : gb_w32_refusal(frame->ssn);
	if (NT_SUCCESS(st)) {
		gb_w32_pin_teb_peb(call->thread, process, &env);
		if (call->cleanup) {
			frame->ret = (u32)gb_w32_invoke_callout(frame->ssn, (PVOID)(uintptr_t)frame->args[0],
								(u32)frame->args[1]);
		} else {
			if (env.teb_ok)
				gb_w32_maybe_flush_gdi_batch();
			if (is_user_init) {
				gb_w32_settle_pnp_before_user_init(process);
				gb_w32_user_init_enter(process);
			}
			gb_w32_prefault_rw_args(call->mm, frame->args, frame->nargs);
			frame->ret = gb_win64_call_varargs_uac(frame->fn, frame->args, frame->nargs);
			if (is_user_init)
				gb_w32_user_init_leave(process, (NTSTATUS)(u32)frame->ret);
		}
	}
	gb_w32_unpin_environment(&env, true);
	frame->cb_state = GB_W32_STATUS_DONE;
}

static void gb_w32_frame_over(struct gb_call *call)
{
	struct gb_w32_frame *frame = container_of(call, struct gb_w32_frame, call);

	complete_all(&frame->worker_done);
	complete(&frame->caller_wait);
	gb_w32_frame_put(frame);
}

static void gb_w32_wake_aborted_frame(struct gb_w32_frame *frame)
{
	if (frame)
		WRITE_ONCE(frame->call.aborted, true);
	smp_mb();
	wake_up_all(&gb_w32_winsta_wq);
	wake_up_all(&gb_w32_user_init_wq);
	gb_iocp_quiesce();
	if (frame) {
		complete(&frame->worker_resume);
		if (frame->call.worker)
			wake_up_process(frame->call.worker);
	}
}

/* The caller reference follows the frame from the suspended list to
 * exactly one consumer. Detach the entire chain under the spinlock and
 * unwind innermost first. Exiting tasks can arrive in atomic context.
 */
static void gb_w32_cancel_detached(struct list_head *frames)
{
	struct gb_w32_frame *f, *next;

	list_for_each_entry_safe(f, next, frames, susp_node) {
		int tries;

		list_del_init(&f->susp_node);
		for (tries = 0; tries < 20; tries++) {
			gb_w32_wake_aborted_frame(f);
			if (wait_for_completion_timeout(&f->worker_done, msecs_to_jiffies(100)))
				break;
		}
		if (!completion_done(&f->worker_done)) {
			pr_warn_ratelimited("glassbone: GUI detached worker still draining pid=%d worker=%d ssn=%#x state=%u cb=%u api=%u\n",
					    f->caller_tgid,
					    f->call.worker ? task_pid_vnr(f->call.worker) : 0,
					    f->ssn,
					    f->call.worker ? task_state_index(f->call.worker) : 0U,
					    READ_ONCE(f->cb_state),
					    READ_ONCE(f->cb_api_num));
			while (!wait_for_completion_timeout(&f->worker_done, msecs_to_jiffies(200)))
				gb_w32_wake_aborted_frame(f);
		}
		gb_w32_frame_put(f);
	}
}

static void gb_w32_rewake_aborted_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(gb_w32_rewake_work, gb_w32_rewake_aborted_fn);

static void gb_w32_schedule_rewake(void)
{
	if (gb_ke_is_unloading())
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_delayed_work(system_dfl_wq, &gb_w32_rewake_work, msecs_to_jiffies(200));
#else
	queue_delayed_work(system_unbound_wq, &gb_w32_rewake_work, msecs_to_jiffies(200));
#endif
}

/* Tells all calls that were thrown away. False when there are none. */
static bool gb_w32_wake_aborted(void)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool any = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f) {
		if (READ_ONCE(c->aborted)) {
			any = true;
			complete(&f->worker_resume);
			wake_up_process(c->worker);
		}
	}
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return any;
}

static void gb_w32_rewake_aborted_fn(struct work_struct *work)
{
	if (gb_w32_wake_aborted()) {
		gb_w32_wake_aborted_frame(NULL);
		gb_w32_schedule_rewake();
	}
}

/* The caller is being killed. Its driver call goes on without it, see struct gb_w32_exit. */
static void gb_w32_leave_frame(struct gb_w32_frame *frame)
{
	gb_call_thread_ended(&frame->call);
	gb_w32_frame_put(frame);
}

/*
 * Windows never takes a thread out of the middle of a driver call. When a thread ends:
 *   1. Its user mode waits end with STATUS_USER_APC, and the driver returns by itself. Locks and
 *      kernel mode waits are never cut short, so win32k's structures stay whole.
 *   2. A callback into its user mode code does not return. The kernel stack stays as it is,
 *      because win32k's lists of locked windows live on it.
 *   3. win32k cleans the thread up, and after the last thread the process.
 *   4. Only then the stack is used again, and the handles of the process are closed.
 */
struct gb_w32_exit {
	struct list_head node;
	struct work_struct work;
	PETHREAD thread;        /* NULL when the last task of the process was no NT thread */
	PEPROCESS process;
	struct mm_struct *mm;   /* the cleanup reads and writes the TEB */
	bool process_dead;
	bool done;              /* the thread's part */
	bool gave_up;           /* the last window thread of the process brings it back */
	bool session_ends;      /* a thread of a csrss that ends as a whole */
	bool windows_left;      /* nobody has heard about the thread's end yet: gb_w32_exit_tell() */
};

#define GB_W32_EXIT_STEP_MS     50U
#define GB_W32_EXIT_PATIENCE_MS 10000U /* then a call that does not return is thrown away */
#define GB_W32_EXIT_LIMIT_MS    15000U
/*
 * The input thread of win32k and its like only leave their loop when Windows ends. When their program is gone they ask for the next
 * event again and again. A call that returns has far fewer waits left.
 */
#define GB_W32_ENDED_WAITS      1000U
#define GB_W32_GONE_SESSION_MS  3000U  /* for a cleanup when nobody is left who could answer it */

static LIST_HEAD(gb_w32_exits);
static DEFINE_SPINLOCK(gb_w32_exit_lock);
static struct workqueue_struct *gb_w32_exit_queue;

static PVOID *gb_w32_process_slot(PEPROCESS process)
{
	return (PVOID *)gb_ps_field(process, gb_ps_layout.eprocess_win32_process);
}

/* Calls of the thread in flight. Those that wait in a callback are parked, not running. */
static bool gb_w32_thread_has_calls(PETHREAD thread, bool running_only)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f)
		found |= c->thread == thread && !c->cleanup && !(running_only && READ_ONCE(f->in_callback));
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return found;
}

/* A thread that ended during its first window call gets its window data while it is already gone. */
static bool gb_w32_process_has_calls(PEPROCESS process)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f)
		found |= !c->cleanup && gb_ps_thread_process(c->thread) == process;
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return found;
}

/* Tells the thread's calls that it is gone. With abort, throws their driver stacks away. */
static bool gb_w32_end_calls(PETHREAD thread, bool abort)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f) {
		if (c->thread != thread || c->cleanup)
			continue;
		found = true;
		WRITE_ONCE(c->gone, true);
		if (abort) {
			WRITE_ONCE(c->aborted, true);
			smp_wmb(); /* before the worker resumes */
			complete(&f->worker_resume);
		}
		wake_up_process(c->worker);
	}
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	if (found && abort)
		gb_w32_wake_aborted_frame(NULL);
	return found;
}

/* The thread ends as soon as it is back in its program: the waits of its window calls are over. */
void gb_w32_end_waits(PETHREAD thread)
{
	gb_w32_end_calls(thread, false);
}

/*
 * Whether win32k uses the thread for itself: csrss.exe gave it away with NtUserCreateSystemThreads, which only returns when Windows
 * ends. The input thread is one of them.
 */
static bool gb_w32_thread_is_given_away(PETHREAD thread)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool given = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f)
		given |= c->thread == thread && !c->cleanup && f->ssn == GB_W32_SSN_NT_USER_CREATE_SYSTEM_THREADS;
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return given;
}

/* Whether a call of the thread was told that it is over and goes in circles */
static bool gb_w32_thread_circles(PETHREAD thread)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool circles = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f)
		circles |= c->thread == thread && !c->cleanup && READ_ONCE(c->ended_waits) > GB_W32_ENDED_WAITS;
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return circles;
}

static bool gb_w32_session_is_gone(PETHREAD thread)
{
	const u32 sid = gb_ps_process_session_id(gb_ps_thread_process(thread));

	return sid < BITS_PER_LONG && test_bit(sid, &gb_w32_ended_sessions);
}

/* Step 1: until every call of the thread has returned or is parked. @never_returns: nobody has to wait to find that out */
static void gb_w32_settle_thread(PETHREAD thread, bool never_returns)
{
	u32 waited = 0;

	while (gb_w32_thread_has_calls(thread, true) && !gb_ke_is_unloading() &&
	       waited < GB_W32_EXIT_LIMIT_MS) {
		/* A call that waits for a font from fontdrvhost.exe does not get it when the session was killed. */
		const u32 patience = gb_w32_session_is_gone(thread) ? GB_W32_GONE_SESSION_MS : GB_W32_EXIT_PATIENCE_MS;
		const bool abort = never_returns || waited >= patience || gb_w32_thread_circles(thread);

		if (waited == GB_W32_EXIT_PATIENCE_MS)
			pr_warn("glassbone: a window call of the ended thread %u does not return\n",
				(u32)(uintptr_t)gb_ps_thread_id(thread));
		/* Again and again: a wake-up right before the worker sleeps is lost. */
		gb_w32_end_calls(thread, abort);
		wait_event_timeout(gb_call_ended, !gb_w32_thread_has_calls(thread, true),
				   msecs_to_jiffies(GB_W32_EXIT_STEP_MS));
		waited += GB_W32_EXIT_STEP_MS;
	}
}

/* Step 4: win32k has let go of everything on the parked stacks */
static void gb_w32_release_parked(PETHREAD thread)
{
	struct gb_w32_frame *f, *tmp;
	unsigned long flags;
	LIST_HEAD(gone);
	u32 waited;

	for (waited = 0; gb_w32_thread_has_calls(thread, false) && waited < GB_W32_EXIT_LIMIT_MS;
	     waited += GB_W32_EXIT_STEP_MS) {
		gb_w32_end_calls(thread, true);
		wait_event_timeout(gb_call_ended, !gb_w32_thread_has_calls(thread, false),
				   msecs_to_jiffies(GB_W32_EXIT_STEP_MS));
	}
	/* The reference of the caller that never came back */
	spin_lock_irqsave(&gb_w32_suspended_lock, flags);
	list_for_each_entry_safe(f, tmp, &gb_w32_suspended_frames, susp_node)
		if (f->call.thread == thread)
			list_move(&f->susp_node, &gone);
	spin_unlock_irqrestore(&gb_w32_suspended_lock, flags);
	list_for_each_entry_safe(f, tmp, &gone, susp_node) {
		list_del_init(&f->susp_node);
		gb_w32_frame_put(f);
	}
}

/*
 * Waits for a cleanup as long as it takes. But to clean a thread up win32k can want something from another program,
 * for example a font from fontdrvhost.exe, which winlogon.exe starts again if it is not there. When the whole session
 * was killed, nobody does that. On a PC this is a blue screen.
 */
static void gb_w32_await_cleanup(struct gb_w32_frame *frame, PETHREAD thread)
{
	u32 waited = 0;

	while (!wait_for_completion_timeout(&frame->worker_done, msecs_to_jiffies(GB_W32_GONE_SESSION_MS))) {
		waited += GB_W32_GONE_SESSION_MS;
		if (gb_w32_session_is_gone(thread)) {
			pr_warn_ratelimited("glassbone: win32k's cleanup (%u) of thread %u waits for a program that is gone\n",
					    frame->ssn, (u32)(uintptr_t)gb_ps_thread_id(thread));
			gb_w32_wake_aborted_frame(frame);
		} else if (!(waited % GB_W32_EXIT_LIMIT_MS)) {
			pr_warn_ratelimited("glassbone: win32k's cleanup (%u) of thread %u is still running\n",
					    frame->ssn, (u32)(uintptr_t)gb_ps_thread_id(thread));
		}
	}
}

/* Step 3: a callout of win32k in the name of a thread that is gone */
static void gb_w32_exit_callout(PETHREAD thread, struct mm_struct *mm, u32 callout, PVOID object,
				u32 flags)
{
	struct gb_w32_frame *frame;

	if (!thread || !mm || gb_ke_is_unloading() || !gb_w32_ssdt[1].registered ||
	    !gb_ps_get_win32_callouts() || !gb_ps_reference(thread))
		return;
	frame = gb_w32_new_frame(thread, mm);
	frame->call.cleanup = true;
	frame->ssn = callout;
	frame->args[0] = (u64)(uintptr_t)object;
	frame->args[1] = flags;
	gb_call_start(&frame->call);
	gb_w32_await_cleanup(frame, thread);
	if (!NT_SUCCESS((NTSTATUS)(u32)frame->ret) || unlikely(gb_trace_session))
		pr_info("glassbone: win32k's cleanup (%u) of thread %u -> 0x%08x\n", callout,
			(u32)(uintptr_t)gb_ps_thread_id(thread), (u32)frame->ret);
	gb_w32_frame_put(frame);
}

/* The thread's windows are gone. */
static void gb_w32_exit_tell(struct gb_w32_exit *x)
{
	if (!x->windows_left)
		return;
	x->windows_left = false;
	gb_ps_thread_windows_gone(x->thread);
}

static void gb_w32_exit_free(struct gb_w32_exit *x)
{
	gb_w32_exit_tell(x);
	if (x->mm)
		mmput(x->mm);
	if (x->thread)
		gb_ps_dereference(x->thread);
	gb_ps_dereference(x->process);
	kfree(x);
}

/* win32k's callout for the end of a process: it comes once. */
enum gb_w32_cleanup {
	GB_W32_CLEANUP_TO_COME,
	GB_W32_CLEANUP_RUNS,
	GB_W32_CLEANUP_DONE,
};

enum gb_w32_exit_state {
	GB_W32_EXIT_LATER, /* another exit of the process comes, or cleans up already */
	GB_W32_EXIT_CALLS, /* all of them are done, but a call of a dead thread still runs */
	GB_W32_EXIT_LAST,  /* the finished exits are the caller's: it cleans up the process */
};

/*
 * When no other thread of the process is still ending, moves the finished exits to the list and
 * says whether the process is gone, too. While it lives, one exit stays: the last task of a process
 * need not be an NT thread, but the callout needs one. All of them stay while a window thread is
 * left: Linux can report the end of a program's last task before that of another one, and win32k
 * needs its process data for every thread.
 *
 * x is done and may be gone, because another exit can finish it. Then that one also cleans up the
 * process, and this one must not touch the window data.
 *
 * The process can be gone while the end of one of its threads is still to be reported. Such a late
 * exit finds nobody else on the list, but the cleanup has been given away: a second one at the same
 * time broke dxgkrnl's list of processes.
 */
static enum gb_w32_exit_state gb_w32_exit_finish(const struct gb_w32_exit *x, PEPROCESS process,
						 struct list_head *finished)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	bool dead = false, pending = false, listed = false, window_left;
	enum gb_w32_exit_state state = GB_W32_EXIT_LATER;
	struct gb_w32_exit *y, *tmp;
	unsigned long flags;

	/*
	 * Cleaning up the process during a call would take away what win32k gives to that thread: it
	 * broke a list of dxgkrnl.
	 */
	window_left = gb_w32_process_has_calls(process) || gb_ps_window_threads(process) > 0;
	/* Its end may have been reported before this entry was on the list. */
	dead = gb_ps_has_ended(process);

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(y, &gb_w32_exits, node) {
		if (y->process == process) {
			dead |= y->process_dead;
			pending |= !y->done;
			listed = true;
		}
	}
	if (dead && listed && !pending) {
		if (window_left) {
			state = GB_W32_EXIT_CALLS;
		} else if (attrs->win32k_cleanup == GB_W32_CLEANUP_TO_COME) {
			state = GB_W32_EXIT_LAST;
			WRITE_ONCE(attrs->win32k_cleanup, GB_W32_CLEANUP_RUNS);
		}
	}
	if (!pending && state != GB_W32_EXIT_CALLS)
		list_for_each_entry_safe(y, tmp, &gb_w32_exits, node)
			if (y->process == process && (dead || y != x))
				list_move_tail(&y->node, finished);
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	return state;
}

static void gb_w32_report_calls(PEPROCESS process)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f)
		if (!c->cleanup && gb_ps_thread_process(c->thread) == process)
			pr_warn("glassbone:   thread %u is still in call %#x (worker %d, in a callback: %d)\n",
				(u32)(uintptr_t)gb_ps_thread_id(c->thread), f->ssn,
				task_pid_nr(c->worker), READ_ONCE(f->in_callback));
	spin_unlock_irqrestore(&gb_calls_lock, flags);
}

/* The last thread of the process that win32k had data of: a clean-up that has given up goes on. */
void gb_w32_window_threads_gone(PEPROCESS process)
{
	struct gb_w32_exit *x;
	unsigned long flags;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(x, &gb_w32_exits, node) {
		if (x->process != process || !x->gave_up || !gb_w32_exit_queue)
			continue;
		x->gave_up = false;
		x->done = false; /* nobody else may finish it now */
		queue_work(gb_w32_exit_queue, &x->work);
		break;
	}
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
}

/* The caller's own entry may be gone already: another one of the process does as well. */
static void gb_w32_exit_give_up(PEPROCESS process)
{
	struct gb_w32_exit *x;
	unsigned long flags;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(x, &gb_w32_exits, node) {
		if (x->process == process && x->done) {
			x->gave_up = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	if (!gb_ps_window_threads(process)) /* gone meanwhile */
		gb_w32_window_threads_gone(process);
}

/* The calls of dead threads end by themselves or were thrown away: wait for them. */
static bool gb_w32_exit_is_last(struct gb_w32_exit *x, PEPROCESS process, struct list_head *finished)
{
	enum gb_w32_exit_state state;
	unsigned long flags;
	u32 waited = 0;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	x->done = true;
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	while ((state = gb_w32_exit_finish(x, process, finished)) == GB_W32_EXIT_CALLS &&
	       waited < 2U * GB_W32_EXIT_LIMIT_MS && !gb_ke_is_unloading()) {
		wait_event_timeout(gb_call_ended, !gb_w32_process_has_calls(process),
				   msecs_to_jiffies(GB_W32_EXIT_STEP_MS));
		waited += GB_W32_EXIT_STEP_MS;
	}
	if (state == GB_W32_EXIT_CALLS && !gb_ke_is_unloading()) {
		pr_warn("glassbone: win32k keeps the data of process %u: %d window threads left\n",
			(u32)(uintptr_t)gb_ps_process_id(process), gb_ps_window_threads(process));
		gb_ps_report_window_threads(process);
		gb_w32_report_calls(process);
		gb_w32_exit_give_up(process);
	}
	return state == GB_W32_EXIT_LAST;
}

/* For a process that ends its use of windows itself: false when somebody else cleans up. */
static bool gb_w32_begin_cleanup(PEPROCESS process)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	unsigned long flags;
	bool first;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	first = attrs && attrs->win32k_cleanup == GB_W32_CLEANUP_TO_COME;
	if (first)
		WRITE_ONCE(attrs->win32k_cleanup, GB_W32_CLEANUP_RUNS);
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	return first;
}

static void gb_w32_end_cleanup(PEPROCESS process)
{
	WRITE_ONCE(*gb_w32_process_slot(process), NULL);
	smp_store_release(&gb_ps_process_attrs(process)->win32k_cleanup, GB_W32_CLEANUP_DONE);
	wake_up_all(&gb_call_ended);
}

static bool gb_w32_cleans_up(PEPROCESS process)
{
	const struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);

	return attrs && smp_load_acquire(&attrs->win32k_cleanup) == GB_W32_CLEANUP_RUNS;
}

/*
 * Whether win32k has data of the process or still cleans up. The process data alone does not say it:
 * win32k takes the pointer away first and has GDI and dxgkrnl clean up after that.
 */
static bool gb_w32_has_process(PEPROCESS process)
{
	/* The cleanup begins while the pointer is still there, so look at the pointer first. */
	return smp_load_acquire(gb_w32_process_slot(process)) || gb_w32_cleans_up(process);
}

/* Whether another process of the session still has window data, or its clean-up still to come */
static bool gb_w32_session_has_others(PEPROCESS server)
{
	const u32 session = gb_ps_process_session_id(server);
	struct gb_w32_exit *y;
	unsigned long flags;
	PEPROCESS p, next;
	bool found = false;

	/* Linux may have removed a program already while its clean-up waits here. */
	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(y, &gb_w32_exits, node)
		found |= y->process != server && gb_ps_process_session_id(y->process) == session;
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	if (found)
		return true;
	for (p = gb_ps_next_process(NULL); p; p = next) {
		found = p != server && gb_ps_process_session_id(p) == session && gb_w32_has_process(p);
		next = found ? NULL : gb_ps_next_process(p);
		gb_ps_dereference(p);
	}
	return found;
}

/*
 * When a program leaves something behind that is in use, a cursor for example, win32k gives it to
 * the input thread of csrss and reads that thread's data for it. In Windows csrss outlives every
 * other program of its session. When all of them are ended at once, the order is made here: csrss
 * waits for the others.
 */
static void gb_w32_wait_turn(const struct gb_w32_exit *x)
{
	u32 waited;

	for (waited = 0; waited < 2U * GB_W32_EXIT_LIMIT_MS && !gb_ke_is_unloading();
	     waited += GB_W32_EXIT_STEP_MS) {
		if (!gb_w32_session_has_others(x->process))
			return;
		wait_event_timeout(gb_call_ended, gb_ke_is_unloading(),
				   msecs_to_jiffies(GB_W32_EXIT_STEP_MS));
	}
	pr_warn("glassbone: csrss (%u) ended before the other programs of its session\n",
		(u32)(uintptr_t)gb_ps_process_id(x->process));
}

/*
 * The threads that win32k runs its input and its desktops on belong to csrss, but win32k knows them by heart: when csrss
 * is cleaned up it still looks at an input thread. It has two in session 0, and which one is chance, so there is no order
 * in which they can go. When a session dies, Windows does not take it apart like a program either: the memory of the
 * session is thrown away as a whole. So the data of these threads and of their csrss stays, until the drivers are gone.
 */
static void gb_w32_leave_system_thread(PETHREAD thread, PEPROCESS process)
{
	WRITE_ONCE(gb_ps_process_attrs(process)->threads_left, true);
	gb_ps_reference(thread);
	gb_ps_reference(process);
}

static void gb_w32_exit_fn(struct work_struct *work)
{
	struct gb_w32_exit *x = container_of(work, struct gb_w32_exit, work), *y, *tmp;
	PEPROCESS process = x->process;
	LIST_HEAD(finished);

	if (!gb_ps_reference(process))
		return;
	if (x->thread) {
		const bool given_away = x->session_ends && gb_w32_thread_is_given_away(x->thread);

		/* While others of the session are cleaned up, win32k still works with its own threads. */
		if (given_away)
			gb_w32_wait_turn(x);
		gb_w32_settle_thread(x->thread, given_away);
		if (x->session_ends && !given_away)
			gb_w32_wait_turn(x);
		if (gb_ps_is_window_thread(x->thread)) {
			if (given_away)
				gb_w32_leave_system_thread(x->thread, process);
			else
				gb_w32_exit_callout(x->thread, x->mm, GB_W32_CALLOUT_THREAD, x->thread, GB_W32_THREAD_EXIT);
			gb_ps_window_thread_ended(x->thread);
		}
		gb_w32_release_parked(x->thread);
		if (!x->process_dead)
			gb_ps_retire_teb(x->thread);
		/* What win32k keeps of its own threads is only over with the rest of csrss. */
		if (!given_away)
			gb_w32_exit_tell(x);
	}
	if (gb_w32_exit_is_last(x, process, &finished)) {
		PETHREAD thread = NULL;
		struct mm_struct *mm = NULL;

		list_for_each_entry(y, &finished, node) {
			thread = y->thread ? y->thread : thread;
			mm = y->mm ? y->mm : mm;
		}
		if (READ_ONCE(*gb_w32_process_slot(process)) && !READ_ONCE(gb_ps_process_attrs(process)->threads_left))
			gb_w32_exit_callout(thread, mm, GB_W32_CALLOUT_PROCESS, process,
					    GB_W32_PROCESS_EXIT);
		list_for_each_entry(y, &finished, node)
			gb_w32_exit_tell(y);
		gb_w32_end_cleanup(process);
		if (gb_w32_is_window_server(process) && gb_ps_process_session_id(process) < BITS_PER_LONG) {
			set_bit(gb_ps_process_session_id(process), &gb_w32_silent_sessions);
			gb_ke_look_again();
		}
	}
	list_for_each_entry_safe(y, tmp, &finished, node) {
		list_del(&y->node);
		gb_w32_exit_free(y);
	}
	gb_ps_dereference(process);
}

static bool gb_w32_exit_is_listed(PEPROCESS process)
{
	const struct gb_w32_exit *x;
	unsigned long flags;
	bool listed = false;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(x, &gb_w32_exits, node)
		listed |= x->process == process;
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	return listed;
}

/*
 * Called for every NT thread that ends, and for the last task of a process, from do_exit() before
 * the task gives up its memory (Linux 6.16 and later). Must not sleep. gb_ps_thread_windows_gone() is
 * called for the thread, here or when a worker has cleaned up. Returns whether that worker also takes care of its TEB.
 */
bool gb_w32_thread_exit(PETHREAD thread, PEPROCESS process, struct mm_struct *mm, bool process_dead)
{
	struct gb_w32_exit *x;
	unsigned long flags;
	bool found, windows;

	found = thread && gb_w32_end_calls(thread, false);
	windows = found || (thread && gb_ps_is_window_thread(thread));
	if (thread && !windows)
		gb_ps_thread_windows_gone(thread);
	if (unlikely(gb_trace_session))
		pr_info("glassbone[session]: thread %u (task %d of %d) of process %u ended: window thread %d, calls %d, process %s\n",
			thread ? (u32)(uintptr_t)gb_ps_thread_id(thread) : 0U,
			task_pid_nr(current), task_tgid_nr(current),
			process ? (u32)(uintptr_t)gb_ps_process_id(process) : 0U,
			thread && READ_ONCE(*gb_w32_thread_slot(thread)), found,
			process_dead ? "gone" : "lives");
	if (!process) {
		if (windows)
			gb_ps_thread_windows_gone(thread);
		return false;
	}
	/*
	 * A program that ended during its first window call has a thread to clean up and no process
	 * data. The other threads and the process report their end all the same: an entry waits for it.
	 */
	if (!windows && !READ_ONCE(*gb_w32_process_slot(process)) && !gb_w32_exit_is_listed(process))
		return false;
	x = kzalloc(sizeof(*x), GFP_ATOMIC);
	if (!x || !gb_ps_reference(process)) {
		pr_warn_once("glassbone: win32k cannot clean up an ended thread\n");
		kfree(x);
		if (windows)
			gb_ps_thread_windows_gone(thread);
		return false;
	}
	x->process = process;
	x->process_dead = process_dead;
	/* A helper that csrss forked ends its own thread group, not the session. */
	x->session_ends = gb_w32_is_window_server(process) &&
			  (process_dead ||
			   ((READ_ONCE(current->signal->flags) & SIGNAL_GROUP_EXIT) &&
			    gb_ps_process_id(process) == gb_ps_encode_cid(task_tgid_nr(current))));
	if (x->session_ends && gb_ps_process_session_id(process) < BITS_PER_LONG)
		set_bit(gb_ps_process_session_id(process), &gb_w32_ended_sessions);
	if (thread && gb_ps_reference(thread)) {
		x->thread = thread;
		x->windows_left = windows;
	}
	if (mm) {
		mmget(mm);
		x->mm = mm;
	}
	INIT_WORK(&x->work, gb_w32_exit_fn);
	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_add_tail(&x->node, &gb_w32_exits);
	if (gb_w32_exit_queue)
		queue_work(gb_w32_exit_queue, &x->work);
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	return thread != NULL;
}

/*
 * The handles of a process are closed after win32k's cleanup, which still uses them, and the exit
 * callbacks of the drivers run after it. A cleanup that has begun has all the time it needs.
 */
void gb_w32_wait_process_exit(PEPROCESS process)
{
	/* csrss may first have to wait for the other programs of its session. */
	const u32 limit = (gb_w32_is_window_server(process) ? 4U : 2U) * GB_W32_EXIT_LIMIT_MS;
	u32 waited = 0;

	while (gb_w32_has_process(process) && !gb_ke_is_unloading() &&
	       (waited < limit || gb_w32_cleans_up(process))) {
		wait_event_timeout(gb_call_ended, !gb_w32_has_process(process),
				   msecs_to_jiffies(GB_W32_EXIT_STEP_MS));
		waited += GB_W32_EXIT_STEP_MS;
	}
}

static int gb_w32_exits_init(void)
{
	gb_w32_exit_queue = alloc_workqueue("gb_w32_exit", WQ_UNBOUND, 0);
	return gb_w32_exit_queue ? 0 : -ENOMEM;
}

/* The module goes away: every driver stack has been thrown away, so the exits end quickly. */
static void gb_w32_exits_shutdown(void)
{
	struct workqueue_struct *queue;
	struct gb_w32_exit *x, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	queue = gb_w32_exit_queue;
	gb_w32_exit_queue = NULL;
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);
	if (queue)
		destroy_workqueue(queue);
	list_for_each_entry_safe(x, tmp, &gb_w32_exits, node) {
		list_del(&x->node);
		gb_w32_exit_free(x);
	}
}

static bool gb_w32_frame_matches(const struct gb_w32_frame *f, pid_t tgid,
				 PEPROCESS proc, bool all)
{
	if (all)
		return true;
	if (proc && f->call.thread &&
	    gb_ps_thread_process(f->call.thread) == proc)
		return true;
	/* Note: during do_exit()->exit_files()->gb_dev_release(), exit_mm() has
	 * already cleared current->mm to NULL, so only compare caller_mm when
	 * current->mm is still live. */
	return f->caller_tgid == tgid &&
	       (!current->mm || f->call.mm == current->mm);
}

#define GB_W32_ABORT_STEP_MS  50U
#define GB_W32_ABORT_LIMIT_MS 2000U

/* Throws the matching calls away that run. False when there are none. */
static bool gb_w32_abort_running(pid_t tgid, PEPROCESS proc, bool all)
{
	struct gb_w32_frame *f;
	struct gb_call *c;
	unsigned long flags;
	bool any = false;

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f) {
		if (gb_w32_frame_matches(f, tgid, proc, all)) {
			any = true;
			WRITE_ONCE(c->aborted, true);
		}
	}
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	return any && gb_w32_wake_aborted();
}

static void gb_w32_abort_frames_for_tgid(pid_t tgid, bool all)
{
	PEPROCESS proc = all ? NULL : gb_ps_current_process();
	struct gb_w32_frame *f, *tmp;
	LIST_HEAD(victims);
	u32 waited;

	/* First those that run, so that gb_w32_publish_frame() sees it. */
	if (gb_w32_abort_running(tgid, proc, all))
		gb_w32_wake_aborted_frame(NULL);
	spin_lock_irq(&gb_w32_suspended_lock);
	list_for_each_entry_safe(f, tmp, &gb_w32_suspended_frames, susp_node) {
		if (gb_w32_frame_matches(f, tgid, proc, all) || READ_ONCE(f->call.aborted)) {
			WRITE_ONCE(f->call.aborted, true);
			complete(&f->worker_resume);
			list_move(&f->susp_node, &victims);
		}
	}
	spin_unlock_irq(&gb_w32_suspended_lock);
	gb_w32_cancel_detached(&victims);

	for (waited = 0; gb_w32_abort_running(tgid, proc, all); waited += GB_W32_ABORT_STEP_MS) {
		if (waited >= GB_W32_ABORT_LIMIT_MS) {
			pr_warn_ratelimited("glassbone: window calls of process %d do not end\n", tgid);
			gb_w32_schedule_rewake();
			break;
		}
		gb_w32_wake_aborted_frame(NULL);
		wait_event_timeout(gb_call_ended, !gb_w32_abort_running(tgid, proc, all),
				   msecs_to_jiffies(GB_W32_ABORT_STEP_MS));
	}
}

void gb_w32_callback_undelivered(u64 token)
{
	PETHREAD caller = gb_ps_current_thread();
	struct gb_w32_frame *f;
	LIST_HEAD(victims);

	if (!token || !caller)
		return;
	spin_lock_irq(&gb_w32_suspended_lock);
	list_for_each_entry_reverse(f, &gb_w32_suspended_frames, susp_node) {
		if (f->token == token && f->call.thread == caller &&
		    f->call.mm == current->mm) {
			WRITE_ONCE(f->call.aborted, true);
			list_move(&f->susp_node, &victims);
			break;
		}
	}
	spin_unlock_irq(&gb_w32_suspended_lock);
	gb_w32_cancel_detached(&victims);
}

static bool gb_w32_publish_frame(struct gb_w32_frame *frame)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_w32_suspended_lock, flags);
	if (READ_ONCE(frame->call.aborted) || fatal_signal_pending(current)) {
		spin_unlock_irqrestore(&gb_w32_suspended_lock, flags);
		return false;
	}
	list_add_tail(&frame->susp_node, &gb_w32_suspended_frames);
	spin_unlock_irqrestore(&gb_w32_suspended_lock, flags);
	return true;
}

static int gb_w32_frame_stats_get(char *buf, const struct kernel_param *kp)
{
	struct {
		pid_t pid;
		pid_t worker;
		u32 ssn;
		u32 state;
		u32 aborted;
		u32 cb;
		u32 api;
	} snap[16];
	struct gb_w32_frame *f;
	struct gb_call *c;
	struct gb_w32_exit *x;
	unsigned long flags;
	u32 susp = 0, exiting = 0, active = 0, snap_cnt = 0;
	int i, len;

	(void)kp;
	spin_lock_irqsave(&gb_w32_suspended_lock, flags);
	list_for_each_entry(f, &gb_w32_suspended_frames, susp_node)
		susp++;
	spin_unlock_irqrestore(&gb_w32_suspended_lock, flags);
	spin_lock_irqsave(&gb_w32_exit_lock, flags);
	list_for_each_entry(x, &gb_w32_exits, node)
		exiting += !x->done;
	spin_unlock_irqrestore(&gb_w32_exit_lock, flags);

	spin_lock_irqsave(&gb_calls_lock, flags);
	gb_w32_for_each_frame(c, f) {
		active++;
		if (snap_cnt < ARRAY_SIZE(snap)) {
			snap[snap_cnt].pid = f->caller_tgid;
			snap[snap_cnt].worker = task_pid_vnr(c->worker);
			snap[snap_cnt].ssn = f->ssn;
			snap[snap_cnt].state = task_state_index(c->worker);
			snap[snap_cnt].aborted = READ_ONCE(f->call.aborted) ? 1U : 0U;
			snap[snap_cnt].cb = READ_ONCE(f->cb_state);
			snap[snap_cnt].api = READ_ONCE(f->cb_api_num);
			snap_cnt++;
		}
	}
	spin_unlock_irqrestore(&gb_calls_lock, flags);

	len = scnprintf(buf, PAGE_SIZE, "live=%d susp=%u exit=%u active=%u\n",
			atomic_read(&gb_w32_live_frames), susp, exiting, active);
	for (i = 0; i < (int)snap_cnt && len < (int)PAGE_SIZE - 1; i++)
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "active[%d]: pid=%d worker=%d ssn=0x%x state=%u aborted=%u cb=%u api=%u\n",
				 i, snap[i].pid, snap[i].worker, snap[i].ssn,
				 snap[i].state, snap[i].aborted, snap[i].cb, snap[i].api);
	return len;
}

static const struct kernel_param_ops gb_w32_frame_stats_ops = {
	.get = gb_w32_frame_stats_get,
};
module_param_cb(w32_frame_stats, &gb_w32_frame_stats_ops, NULL, 0444);

void gb_w32_workers_shutdown(void)
{
	gb_w32_abort_frames_for_tgid(0, true);
	cancel_delayed_work_sync(&gb_w32_rewake_work);
	gb_w32_exits_shutdown();
	gb_w32_wake_aborted_frame(NULL);
	gb_workers_shutdown();
	cancel_delayed_work_sync(&gb_w32_rewake_work);
}

void gb_w32_teardown_current_process(void)
{
	PETHREAD thr;
	PEPROCESS proc;

	gb_w32_abort_frames_for_tgid(task_tgid_vnr(current), false);

	proc = gb_ps_current_process();
	if (proc) {
		u32 sid = gb_ps_process_session_id(proc);

		if (sid < BITS_PER_LONG &&
		    READ_ONCE(gb_w32_user_init_owner[sid]) == proc) {
			WRITE_ONCE(gb_w32_user_init_owner[sid], NULL);
			clear_bit(sid, &gb_w32_user_init_done_mask);
			clear_bit(sid, &gb_w32_desktop_ready_mask);
			wake_up_all(&gb_w32_user_init_wq);
			wake_up_all(&gb_w32_winsta_wq);
		}
	}

	if (!gb_w32_ssdt[1].registered || !gb_ps_get_win32_callouts())
		return;
	thr = gb_ps_current_thread();
	if (!thr || !proc || gb_w32_is_window_server(proc))
		return;

	if (!mutex_trylock(&gb_w32_gui_conv_lock))
		return;
	if (gb_ps_is_window_thread(thr)) {
		(void)gb_w32_invoke_callout(1, thr, 1); /* ThreadCallout Exit */
		gb_ps_window_thread_ended(thr);
	}
	/* Other threads may still have windows. The process ends after the last of them. */
	if (!gb_ps_window_threads(proc) &&
	    READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process)) &&
	    gb_w32_begin_cleanup(proc)) {
		(void)gb_w32_invoke_callout(0, proc, 0); /* ProcessCallout Exit */
		gb_w32_end_cleanup(proc);
	}
	mutex_unlock(&gb_w32_gui_conv_lock);
}

/* A child exit notification is not cancellation. Use a killable wait so a
 * normal SIGCHLD cannot strand a live Windows syscall. The worker holds its
 * own references to the address space and the thread, so a killed caller
 * leaves at once.
 */
static int gb_w32_await_request(struct gb_w32_frame *frame)
{
	long ready;

again:
	if (unlikely(gb_trace_session)) {
		ready = wait_for_completion_killable_timeout(&frame->caller_wait, msecs_to_jiffies(2000));
		if (!ready)
			pr_info_ratelimited("glassbone: GUI waiting pid=%d tid=%u worker=%d ssn=%#x callbacks=%u last_api=%u\n",
						frame->caller_tgid, (u32)(uintptr_t)gb_ps_thread_id(frame->call.thread),
						task_pid_vnr(frame->call.worker), frame->ssn,
						READ_ONCE(frame->cb_count), READ_ONCE(frame->cb_api_num));
	} else {
		ready = 0;
	}
	if (!ready)
		ready = wait_for_completion_state(&frame->caller_wait, TASK_KILLABLE | TASK_NOLOAD);
	if (ready >= 0) {
		if (gb_call_did_errand(&frame->call))
			goto again;
		return 0;
	}

	gb_w32_leave_frame(frame);
	return -EINTR;
}

static atomic_t gb_d3dkmt_qai_logs = ATOMIC_INIT(0);

static noinline void gb_w32_trace_d3dkmt_qai(const struct gb_w32_syscall *req)
{
	struct {
		u32 h_adapter;
		u32 type;
		u64 data_ptr;
		u32 data_size;
	} __packed qai;
	u32 st32 = (u32)req->ret;
	u32 d0 = 0;
	bool interesting;

	if (req->ssn < 0x1200U || !current->mm)
		return;
	if (req->args[0] < 0x10000ULL || req->args[0] >= TASK_SIZE_MAX ||
	    (req->args[0] & 3ULL) != 0ULL)
		return;
	if (copy_from_user(&qai, (const void __user *)(uintptr_t)req->args[0],
			   sizeof(qai)) != 0)
		return;
	if ((qai.h_adapter & 0xC0000000U) != 0x40000000U ||
	    qai.type > 120U ||
	    qai.data_ptr < 0x10000ULL || qai.data_ptr >= TASK_SIZE_MAX ||
	    qai.data_size == 0U || qai.data_size > 65536U)
		return;

	interesting = (st32 >= 0xC0000000U && st32 <= 0xC000FFFFU) ||
		      !strcmp(current->comm, "dwm.exe") ||
		      (st32 == 0U && (qai.type == 1U || qai.type == 8U ||
				      qai.type == 13U || qai.type == 15U ||
				      qai.type == 17U || qai.type == 18U ||
				      qai.type == 57U));
	if (!interesting)
		return;
	if (atomic_inc_return(&gb_d3dkmt_qai_logs) > 200)
		return;
	if (qai.data_size >= sizeof(u32))
		(void)get_user(d0, (const u32 __user *)(uintptr_t)qai.data_ptr);

	if (st32 == 0U && qai.type == 1U && qai.data_size >= 16U) {
		WCHAR wbuf[64];
		char ascii[65];
		u32 c = min_t(u32, (qai.data_size - 4U) / (u32)sizeof(WCHAR), 64U);
		u32 i;

		ascii[0] = '\0';
		if (c > 0 &&
		    copy_from_user(wbuf, (const void __user *)(uintptr_t)(qai.data_ptr + 4ULL),
				   c * sizeof(WCHAR)) == 0) {
			for (i = 0; i < c && wbuf[i] != 0; i++)
				ascii[i] = (wbuf[i] >= 0x20U && wbuf[i] < 0x7fU)
					   ? (char)wbuf[i] : '.';
			ascii[i] = '\0';
		}
		pr_info("glassbone[d3dkmt]: QAI pid=%d ssn=0x%04x hAdp=0x%x kmt_type=1(UMD) sz=%u ver=%u umd=\"%s\" -> 0x0\n",
			task_tgid_vnr(current), req->ssn, qai.h_adapter,
			qai.data_size, d0, ascii);
		return;
	}
	pr_info("glassbone[d3dkmt]: QAI pid=%d ssn=0x%04x hAdp=0x%x kmt_type=%u sz=%u d0=0x%x -> 0x%08x\n",
		task_tgid_vnr(current), req->ssn, qai.h_adapter, qai.type,
		qai.data_size, d0, st32);
}

int gb_w32_syscall_ioctl(struct gb_w32_syscall *req)
{
	struct gb_w32_service_table tbl;
	u32 idx, nargs, min_args;
	u32 rva;
	void *fn;
	struct gb_w32_frame *frame;
	PETHREAD thread;
	int err;

	req->cb_state = GB_W32_STATUS_DONE;
	req->cb_token = 0;
	req->cb_api_num = 0;
	req->cb_in_len = 0;

	mutex_lock(&gb_w32rt_lock);
	tbl = gb_w32_ssdt[1];
	mutex_unlock(&gb_w32rt_lock);

	if (!tbl.registered || !tbl.base || !tbl.image_base)
		return -ENOSYS;

	if (req->ssn < 0x1000U) {
		req->ret = (u64)(u32)STATUS_INVALID_SYSTEM_SERVICE;
		return 0;
	}
	idx = req->ssn - 0x1000U;
	if (idx >= tbl.limit) {
		req->ret = (u64)(u32)STATUS_INVALID_SYSTEM_SERVICE;
		return 0;
	}

	rva = ((const u32 *)tbl.base)[idx];
	fn = (u8 *)tbl.image_base + rva;
	nargs = req->nargs;
	if (tbl.number) {
		min_args = 4U + (u32)(tbl.number[idx] / 4U);
		if (nargs < min_args)
			nargs = min_args;
	}
	if (nargs > GB_SERVICE_MAX_ARGS)
		nargs = GB_SERVICE_MAX_ARGS;

	if (unlikely(gb_trace_session)) {
		PEPROCESS proc = gb_ps_current_process();

		if (proc && !gb_ps_process_w32_callout_done(proc))
			pr_info_ratelimited("glassbone[session]: GUI entry pid=%d cid=%u sid=%u ssn=0x%x w32p=%u\n",
				task_tgid_vnr(current), (u32)(uintptr_t)gb_ps_process_id(proc),
				gb_ps_process_session_id(proc), req->ssn,
				!!READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process)));
		if (req->ssn == 0x1033U && (req->args[3] & 0x10U) == 0U &&
		    req->args[5] >= 0x10000ULL && req->args[5] < TASK_SIZE_MAX &&
		    req->args[6] > 0 && req->args[6] <= 128U) {
			u32 c = min_t(u32, (u32)req->args[6], 120U);
			WCHAR wbuf[120];
			char ascii[121];
			u32 i;

			if (copy_from_user(wbuf, (const void __user *)(uintptr_t)req->args[5],
					   c * sizeof(WCHAR)) == 0) {
				for (i = 0; i < c; i++)
					ascii[i] = (wbuf[i] >= 0x20U && wbuf[i] < 0x7fU)
						   ? (char)wbuf[i] : '.';
				ascii[c] = '\0';
				pr_info_ratelimited("glassbone[w32text]: pid=%d text=\"%s\"\n",
						    task_tgid_vnr(current), ascii);
			}
		}
		if (req->ssn == 0x106fU &&
		    req->args[3] >= 0x10000ULL && req->args[3] < TASK_SIZE_MAX) {
			struct {
				u32 length;
				u32 max_len_and_ansi;
				u64 buffer;
			} lstr;

			if (copy_from_user(&lstr, (const void __user *)(uintptr_t)req->args[3],
					   sizeof(lstr)) == 0 &&
			    lstr.length > 0 && lstr.length <= 512U &&
			    lstr.buffer >= 0x10000ULL && lstr.buffer < TASK_SIZE_MAX) {
				char ascii[121];
				u32 c = 0, i;

				if (!(lstr.max_len_and_ansi & 0x80000000U)) {
					WCHAR wbuf[120];

					c = min_t(u32, lstr.length / (u32)sizeof(WCHAR), 120U);
					if (c > 0 &&
					    copy_from_user(wbuf,
							   (const void __user *)(uintptr_t)lstr.buffer,
							   c * sizeof(WCHAR)) == 0) {
						for (i = 0; i < c; i++)
							ascii[i] = (wbuf[i] >= 0x20U &&
								    wbuf[i] < 0x7fU)
								   ? (char)wbuf[i] : '.';
						ascii[c] = '\0';
						pr_info("glassbone[w32win]: pid=%d style=0x%x text=\"%s\"\n",
							task_tgid_vnr(current),
							(u32)req->args[4], ascii);
					}
				} else {
					u8 abuf[120];

					c = min_t(u32, lstr.length, 120U);
					if (c > 0 &&
					    copy_from_user(abuf,
							   (const void __user *)(uintptr_t)lstr.buffer,
							   c) == 0) {
						for (i = 0; i < c; i++)
							ascii[i] = (abuf[i] >= 0x20U &&
								    abuf[i] < 0x7fU)
								   ? (char)abuf[i] : '.';
						ascii[c] = '\0';
						pr_info("glassbone[w32win]: pid=%d style=0x%x text=\"%s\"\n",
							task_tgid_vnr(current),
							(u32)req->args[4], ascii);
					}
				}
			}
		}
	}
	thread = gb_ps_current_thread();
	if (!thread || !current->mm) {
		req->ret = (u64)(u32)STATUS_NO_MEMORY;
		return 0;
	}
	gb_w32_sync_current_teb(thread);
	if (!gb_ps_reference(thread)) {
		req->ret = (u64)(u32)STATUS_PROCESS_IS_TERMINATING;
		return 0;
	}
	frame = gb_w32_new_frame(thread, current->mm);
	frame->token = (u64)atomic64_inc_return(&gb_w32_next_token);
	frame->caller_tgid = task_tgid_vnr(current);
	frame->fn = fn;
	frame->ssn = req->ssn;
	frame->nargs = nargs;
	memcpy(frame->args, req->args, sizeof(frame->args));
	frame->cb_buf_ptr = req->cb_buf_ptr;
	frame->cb_buf_cap = req->cb_buf_cap;
	migrate_disable();
	gb_call_start(&frame->call);
	err = gb_w32_await_request(frame);
	migrate_enable();
	if (err)
		return err;

	if (READ_ONCE(frame->cb_state) == GB_W32_STATUS_CALLBACK) {
		req->cb_state = GB_W32_STATUS_CALLBACK;
		req->cb_token = frame->token;
		req->cb_api_num = frame->cb_api_num;
		req->cb_in_len = frame->cb_in_len;
		if (!gb_w32_publish_frame(frame)) {
			gb_w32_leave_frame(frame);
			return -EINTR;
		}
		return 0;
	}
	req->ret = frame->ret;
	gb_w32_frame_put(frame);

	if (unlikely(gb_trace_session)) {
		if (req->ssn == 0x14a9U || req->ssn == 0x151fU) {
			PEPROCESS proc = gb_ps_current_process();

			pr_info("glassbone[session]: w32 ssn=0x%04x pid=%d sid=%u -> 0x%llx\n",
				req->ssn, task_tgid_vnr(current),
				proc ? gb_ps_process_session_id(proc) : 0U,
				(unsigned long long)req->ret);
		}
		gb_w32_trace_d3dkmt_qai(req);
	}

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[w32]: ssn=0x%04x fn=%px nargs=%u a=(0x%llx,0x%llx,0x%llx,0x%llx) -> 0x%llx\n",
			req->ssn, fn, nargs,
			(unsigned long long)req->args[0],
			(unsigned long long)req->args[1],
			(unsigned long long)req->args[2],
			(unsigned long long)req->args[3],
			(unsigned long long)req->ret);
	return 0;
}

int gb_w32_callback_return_ioctl(struct gb_w32_callback_return *req)
{
	struct gb_w32_frame *f, *frame = NULL;
	PETHREAD caller = gb_ps_current_thread();
	int err;

	req->cb_state = GB_W32_STATUS_DONE;
	req->ret = 0;
	req->cb_api_num = 0;
	req->cb_in_len = 0;

	spin_lock_irq(&gb_w32_suspended_lock);
	/* Callback returns unwind this thread's innermost frame only. */
	list_for_each_entry_reverse(f, &gb_w32_suspended_frames, susp_node) {
		if (f->call.thread == caller && f->call.mm == current->mm) {
			if (req->cb_token && f->token != req->cb_token)
				break;
			list_del_init(&f->susp_node);
			frame = f;
			break;
		}
	}
	spin_unlock_irq(&gb_w32_suspended_lock);

	if (!frame)
		return -ENOENT;

	frame->cb_out_buf_ptr = req->out_buf_ptr;
	frame->cb_out_len = req->out_len;
	frame->cb_status = req->cb_status;
	if (req->cb_buf_ptr && req->cb_buf_cap > 0) {
		frame->cb_buf_ptr = req->cb_buf_ptr;
		frame->cb_buf_cap = req->cb_buf_cap;
	}
	frame->cb_state = GB_W32_STATUS_DONE;
	WRITE_ONCE(frame->in_callback, false);
	migrate_disable();
	gb_call_follow(&frame->call);
	complete(&frame->worker_resume);
	err = gb_w32_await_request(frame);
	migrate_enable();
	if (err)
		return err;

	if (READ_ONCE(frame->cb_state) == GB_W32_STATUS_CALLBACK) {
		req->cb_state = GB_W32_STATUS_CALLBACK;
		req->cb_token = frame->token;
		req->cb_api_num = frame->cb_api_num;
		req->cb_in_len = frame->cb_in_len;
		if (!gb_w32_publish_frame(frame)) {
			gb_w32_leave_frame(frame);
			return -EINTR;
		}
		return 0;
	}

	req->ret = frame->ret;
	gb_w32_frame_put(frame);
	return 0;
}

/*
 * Kernel callback table passed to win32k.sys!Win32kKernelExportsSet (v1.5, 8
 * entries) by ntoskrnl during win32k initialization:
 *   [0] KfIsProcessDeepFrozen
 *   [1] KfGetProcessEffectiveUILimits
 *   [2] KfGetJobIdentity
 *   [3] KfGetJobProvidingUILimit
 *   [4] KfSetJobUILimits
 *   [5] KfReportLearningModeViolation
 *   [6] KfGetProcessAntiTamperIdentity
 *   [7] KfGetProcessAntiTamperUIPolicy
 */
static ULONG NTAPI rt_KfIsProcessDeepFrozen(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static ULONG NTAPI rt_KfGetProcessEffectiveUILimits(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static u64 NTAPI rt_KfGetJobIdentity(PVOID job)
{
	(void)job;
	return 0;
}

static PVOID NTAPI rt_KfGetJobProvidingUILimit(PEPROCESS proc, ULONG limit)
{
	(void)proc;
	(void)limit;
	return NULL;
}

static NTSTATUS NTAPI rt_KfSetJobUILimits(PVOID job, ULONG limits)
{
	(void)job;
	(void)limits;
	return STATUS_SUCCESS;
}

static void NTAPI rt_KfReportLearningModeViolation(u64 a, u64 b, u64 c, u64 d)
{
	(void)a;
	(void)b;
	(void)c;
	(void)d;
}

static u64 NTAPI rt_KfGetProcessAntiTamperIdentity(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static ULONG NTAPI rt_KfGetProcessAntiTamperUIPolicy(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

void gb_w32_register_kernel_exports(void *set_fn)
{
	struct {
		u32 major;
		u32 minor;
	} ver = { 1, 5 };
	static PVOID const kf_table[8] = {
		(PVOID)rt_KfIsProcessDeepFrozen,
		(PVOID)rt_KfGetProcessEffectiveUILimits,
		(PVOID)rt_KfGetJobIdentity,
		(PVOID)rt_KfGetJobProvidingUILimit,
		(PVOID)rt_KfSetJobUILimits,
		(PVOID)rt_KfReportLearningModeViolation,
		(PVOID)rt_KfGetProcessAntiTamperIdentity,
		(PVOID)rt_KfGetProcessAntiTamperUIPolicy,
	};
	u64 args[3];
	NTSTATUS st;

	if (!set_fn)
		return;
	args[0] = (u64)(uintptr_t)&ver;
	args[1] = (u64)(uintptr_t)kf_table;
	args[2] = ARRAY_SIZE(kf_table);
	st = (NTSTATUS)gb_win64_call_varargs_uac(set_fn, args, 3);
	pr_info("glassbone: Win32kKernelExportsSet(v%u.%u, %zu) -> 0x%08x\n",
		ver.major, ver.minor, ARRAY_SIZE(kf_table), (u32)st);
}

static NTSTATUS NTAPI rt_KeUserModeCallback(ULONG api_num, PVOID in_buf, ULONG in_len,
					    PVOID *out_buf, PULONG out_len)
{
	struct gb_w32_frame *frame = gb_w32_current_frame();
	NTSTATUS st;

	if (out_buf)
		*out_buf = NULL;
	if (out_len)
		*out_len = 0;

	if (!frame || !frame->cb_buf_ptr) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: KeUserModeCallback(api=%u) -> NOT_SUPPORTED\n",
				api_num);
		return STATUS_NOT_SUPPORTED;
	}
	if (READ_ONCE(frame->call.aborted)) {
		/* A dead caller can never supply the output required by the driver.
		 * Unwind to the same guarded dispatch boundary as a cancelled wait.
		 */
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
		return STATUS_PROCESS_IS_TERMINATING;
	}
	/* Never copy callback data into a driver-attached foreign address space. */
	if (current->mm != frame->call.mm ||
		gb_ps_current_process() != gb_ps_thread_process(frame->call.thread))
		return STATUS_ACCESS_DENIED;
	if (in_len > frame->cb_buf_cap)
		return STATUS_BUFFER_OVERFLOW;
	if (in_len > 0 && in_buf) {
		if (copy_to_user((void __user *)(uintptr_t)frame->cb_buf_ptr, in_buf, in_len)) {
			gb_uac_restore_if_active();
			return STATUS_ACCESS_VIOLATION;
		}
	}

	WRITE_ONCE(frame->cb_count, frame->cb_count + 1);
	WRITE_ONCE(frame->cb_api_num, api_num);
	frame->cb_in_len = in_len;
	frame->cb_state = GB_W32_STATUS_CALLBACK;
	/* Each resume consumes one completion. Resetting it here would lose a
	 * concurrent cancellation between the initial check and publication.
	 */

	/* Stop borrowing the address space while the caller runs. */
	frame->call.mm_used = false;
	kthread_unuse_mm(frame->call.mm);
	WRITE_ONCE(frame->in_callback, true);
	complete(&frame->caller_wait);
	wake_up_all(&gb_call_ended);

	/* When the thread ends in its callback, this stack stays parked here until win32k has
	 * cleaned the thread up (struct gb_w32_exit).
	 */
	do
		wait_for_completion_state(&frame->worker_resume, TASK_IDLE);
	while (READ_ONCE(frame->in_callback) && !READ_ONCE(frame->call.aborted));
	if (READ_ONCE(frame->call.aborted)) {
		/* A dead caller can never supply the output required by the driver.
		 * Unwind without re-borrowing the dying mm.
		 */
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
		return STATUS_PROCESS_IS_TERMINATING;
	}
	kthread_use_mm(frame->call.mm);
	frame->call.mm_used = true;
	gb_uac_restore_if_active();
	if (out_buf)
		*out_buf = (PVOID)(uintptr_t)frame->cb_out_buf_ptr;
	if (out_len)
		*out_len = frame->cb_out_len;
	st = frame->cb_status;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: KeUserModeCallback(api=%u, in=%u) -> st=0x%08x out=%px(%u)\n",
			api_num, in_len, (u32)st,
			(void *)(uintptr_t)frame->cb_out_buf_ptr, frame->cb_out_len);
	return st;
}

static ULONG NTAPI rt_KeIsAttachedProcess(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (!t)
		return 0;
	return gb_ps_thread_apc_process(t) != gb_ps_thread_process(t) ? 1 : 0;
}

/* mmcss.sys raises the threads of sound and video this way. The answer is the priority before. */
static LONG NTAPI rt_KeSetActualBasePriorityThread(PETHREAD thread, LONG prio)
{
	const LONG before = *(s8 *)gb_ps_field(thread, gb_ps_layout.kthread_base_priority);

	if (prio > 0 && prio < 32)
		gb_ps_set_priority(thread, prio, prio);
	return before;
}

static ULONG NTAPI rt_KeSetKernelStackSwapEnable(BOOLEAN enable)
{
	return enable;
}

static NTSTATUS NTAPI rt_KeInitializeTriageDumpDataArray(PVOID arr, ULONG size)
{
	if (arr && size)
		memset(arr, 0, size);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_KeAddTriageDumpDataBlock(PVOID arr, PVOID addr, SIZE_T size)
{
	(void)arr;
	(void)addr;
	(void)size;
	return STATUS_SUCCESS;
}

/* ---- 2. Kernel Extension Host / Client (ExRegisterExtension) ---- */

struct gb_ext_reg_win {
	u16 ext_id;
	u16 ext_version;
	u16 unknown;
	u16 func_count;
	PVOID ext_table;
	PVOID host_table;
	PVOID callback_fn;
	PVOID callback_ctx;
};

struct gb_ext_host {
	struct list_head node;
	u16 ext_id;
	u16 ext_version;
	u16 func_count;
	PVOID ext_table;
	PVOID host_table;
};

static LIST_HEAD(gb_ext_hosts);

static NTSTATUS NTAPI rt_ExRegisterExtension(PVOID *out_ext, ULONG flags, PVOID reg_info)
{
	struct gb_ext_reg_win *ri = reg_info;
	struct gb_ext_host *eh;

	(void)flags;
	if (!out_ext || !ri)
		return STATUS_INVALID_PARAMETER;

	eh = kzalloc(sizeof(*eh), GFP_KERNEL);
	if (!eh)
		return STATUS_NO_MEMORY;
	eh->ext_id = ri->ext_id;
	eh->ext_version = ri->ext_version;
	eh->func_count = ri->func_count;
	eh->ext_table = ri->ext_table;
	eh->host_table = ri->host_table;

	mutex_lock(&gb_w32rt_lock);
	list_add_tail(&eh->node, &gb_ext_hosts);
	mutex_unlock(&gb_w32rt_lock);

	/* No host table is supplied: an extension that calls through one
	 * would fault at a small offset from NULL.
	 */
	if (unlikely(gb_trace_session))
		pr_info("glassbone[session]: ExRegisterExtension id=%u ver=%u funcs=%u host_table=%px pid=%d\n",
			ri->ext_id, ri->ext_version, ri->func_count, ri->host_table,
			task_tgid_vnr(current));
	*out_ext = eh;
	return STATUS_SUCCESS;
}

/* The functions that a loaded driver offers under a number, at least @count of them. Drivers stay loaded. */
PVOID *gb_ext_table(u16 id, u16 version, u16 count)
{
	struct gb_ext_host *eh;
	PVOID *table = NULL;

	mutex_lock(&gb_w32rt_lock);
	list_for_each_entry(eh, &gb_ext_hosts, node)
		if (eh->ext_id == id && eh->ext_version == version && eh->func_count >= count)
			table = eh->ext_table;
	mutex_unlock(&gb_w32rt_lock);
	return table;
}

static void NTAPI rt_ExUnregisterExtension(PVOID ext)
{
	struct gb_ext_host *eh, *tmp;

	if (!ext)
		return;
	mutex_lock(&gb_w32rt_lock);
	list_for_each_entry_safe(eh, tmp, &gb_ext_hosts, node) {
		if (eh == ext) {
			list_del(&eh->node);
			kfree(eh);
			break;
		}
	}
	mutex_unlock(&gb_w32rt_lock);
}

/* ---- 4. Server / Host Silos (Ps*Silo*) ---- */

#define GB_SILO_MAX_SLOTS 64

struct gb_silo_ctx {
	refcount_t refs;
	PVOID cleanup_cb;
	u8 body[];
};

struct gb_silo_monitor {
	struct list_head node;
	u32 slot;
	bool monitor_host;
	PVOID create_cb;
	PVOID term_cb;
	bool started;
};

static bool gb_silo_slot_used[GB_SILO_MAX_SLOTS];
static struct gb_silo_ctx *gb_host_silo_slots[GB_SILO_MAX_SLOTS];
static LIST_HEAD(gb_silo_monitors);

/* Silo context slots are host-global, shared by every session (the win32k
 * images are too). Trace who allocates and fills them per session.
 */
static void gb_silo_trace(const char *what, u32 slot, NTSTATUS st)
{
	PEPROCESS proc;

	if (likely(!gb_trace_session))
		return;
	proc = gb_ps_current_process();
	pr_info_ratelimited("glassbone[session]: silo %s slot=%u pid=%d sid=%u st=%08x\n",
			    what, slot, task_tgid_vnr(current),
			    proc ? gb_ps_process_session_id(proc) : U32_MAX, (u32)st);
}

static PVOID NTAPI rt_PsGetHostSilo(void)
{
	return NULL; /* Windows Host Silo is NULL */
}

static ULONG NTAPI rt_PsIsHostSilo(PVOID silo)
{
	return silo == NULL ? 1 : 0;
}

static PVOID NTAPI rt_PsGetCurrentServerSilo(void)
{
	return NULL;
}

static PVOID NTAPI rt_PsGetProcessServerSilo(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static ULONG NTAPI rt_PsIsCurrentThreadInServerSilo(void)
{
	return 0;
}

static ULONG NTAPI rt_PsGetServerSiloServiceSessionId(PVOID silo)
{
	(void)silo;
	return 0;
}

static u64 NTAPI rt_PsGetSiloIdentifier(PVOID silo)
{
	return (u64)(uintptr_t)silo;
}

static NTSTATUS NTAPI rt_PsGetSiloContainerId(PVOID silo, PVOID guid_out)
{
	(void)silo;
	if (guid_out)
		memset(guid_out, 0, 16);
	return STATUS_SUCCESS;
}

static PVOID NTAPI rt_PsAttachSiloToCurrentThread(PVOID silo)
{
	(void)silo;
	return NULL;
}

static void NTAPI rt_PsDetachSiloFromCurrentThread(PVOID prev_silo)
{
	(void)prev_silo;
}

static NTSTATUS NTAPI rt_PsAllocSiloContextSlot(u64 reserved, PULONG out_slot)
{
	u32 i;

	(void)reserved;
	if (!out_slot)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_w32rt_lock);
	for (i = 0; i < GB_SILO_MAX_SLOTS; i++) {
		if (!gb_silo_slot_used[i]) {
			gb_silo_slot_used[i] = true;
			gb_host_silo_slots[i] = NULL;
			*out_slot = i;
			mutex_unlock(&gb_w32rt_lock);
			gb_silo_trace("alloc slot", i, STATUS_SUCCESS);
			return STATUS_SUCCESS;
		}
	}
	mutex_unlock(&gb_w32rt_lock);
	return STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS NTAPI rt_PsFreeSiloContextSlot(ULONG slot)
{
	struct gb_silo_ctx *old = NULL;

	if (slot >= GB_SILO_MAX_SLOTS)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_w32rt_lock);
	old = gb_host_silo_slots[slot];
	gb_host_silo_slots[slot] = NULL;
	gb_silo_slot_used[slot] = false;
	mutex_unlock(&gb_w32rt_lock);
	if (old && refcount_dec_and_test(&old->refs))
		kfree(old);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_PsCreateSiloContext(PVOID silo, ULONG size, ULONG pool_type,
					     PVOID cleanup_cb, PVOID *out_ctx)
{
	struct gb_silo_ctx *c;

	(void)silo;
	(void)pool_type;
	if (!out_ctx)
		return STATUS_INVALID_PARAMETER;
	c = kzalloc(sizeof(*c) + size, GFP_KERNEL);
	if (!c)
		return STATUS_NO_MEMORY;
	refcount_set(&c->refs, 1);
	c->cleanup_cb = cleanup_cb;
	*out_ctx = c->body;
	return STATUS_SUCCESS;
}

static void NTAPI rt_PsReferenceSiloContext(PVOID ctx_body)
{
	if (ctx_body)
		refcount_inc(&container_of(ctx_body, struct gb_silo_ctx, body[0])->refs);
}

static void NTAPI rt_PsDereferenceSiloContext(PVOID ctx_body)
{
	struct gb_silo_ctx *c;

	if (!ctx_body)
		return;
	c = container_of(ctx_body, struct gb_silo_ctx, body[0]);
	if (refcount_dec_and_test(&c->refs)) {
		if (c->cleanup_cb)
			gb_win64_call1(c->cleanup_cb, (u64)(uintptr_t)c->body);
		kfree(c);
	}
}

static NTSTATUS NTAPI rt_PsInsertPermanentSiloContext(PVOID silo, ULONG slot, PVOID ctx_body)
{
	struct gb_silo_ctx *c;

	(void)silo;
	if (slot >= GB_SILO_MAX_SLOTS || !ctx_body)
		return STATUS_INVALID_PARAMETER;
	c = container_of(ctx_body, struct gb_silo_ctx, body[0]);
	mutex_lock(&gb_w32rt_lock);
	if (gb_host_silo_slots[slot]) {
		mutex_unlock(&gb_w32rt_lock);
		gb_silo_trace("insert collision", slot, STATUS_OBJECT_NAME_COLLISION);
		return STATUS_OBJECT_NAME_COLLISION;
	}
	refcount_inc(&c->refs);
	gb_host_silo_slots[slot] = c;
	mutex_unlock(&gb_w32rt_lock);
	gb_silo_trace("insert", slot, STATUS_SUCCESS);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_PsGetPermanentSiloContext(PVOID silo, ULONG slot, PVOID *out_ctx)
{
	struct gb_silo_ctx *c;

	(void)silo;
	if (slot >= GB_SILO_MAX_SLOTS || !out_ctx)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_w32rt_lock);
	c = gb_host_silo_slots[slot];
	mutex_unlock(&gb_w32rt_lock);
	if (!c) {
		*out_ctx = NULL;
		gb_silo_trace("get miss", slot, STATUS_NOT_FOUND);
		return STATUS_NOT_FOUND;
	}
	*out_ctx = c->body;
	return STATUS_SUCCESS;
}

/* The same for a context that can be removed: whoever asks for it gets a reference. */
static NTSTATUS NTAPI rt_PsGetSiloContext(PVOID silo, ULONG slot, PVOID *out_ctx)
{
	struct gb_silo_ctx *c;

	(void)silo;
	*out_ctx = NULL;
	if (slot >= GB_SILO_MAX_SLOTS)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_w32rt_lock);
	c = gb_host_silo_slots[slot];
	if (c) {
		refcount_inc(&c->refs);
		*out_ctx = c->body;
	}
	mutex_unlock(&gb_w32rt_lock);
	return c ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI rt_PsRemoveSiloContext(PVOID silo, ULONG slot, PVOID *removed)
{
	struct gb_silo_ctx *c;

	(void)silo;
	if (removed)
		*removed = NULL;
	if (slot >= GB_SILO_MAX_SLOTS)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_w32rt_lock);
	c = gb_host_silo_slots[slot];
	gb_host_silo_slots[slot] = NULL;
	mutex_unlock(&gb_w32rt_lock);
	if (!c)
		return STATUS_NOT_FOUND;
	if (removed) /* with the reference */
		*removed = c->body;
	else
		rt_PsDereferenceSiloContext(c->body);
	return STATUS_SUCCESS;
}

/* WDK x64 SILO_MONITOR_REGISTRATION:
 * +0x00 Version(u8), +0x01 MonitorHost(u8), +0x02 MonitorExistingSilos(u8),
 * +0x08 DriverObjectName(PUNICODE_STRING), +0x10 CreateCallback, +0x18 TerminateCallback */
static NTSTATUS NTAPI rt_PsRegisterSiloMonitor(PVOID reg_ptr, PVOID *out_mon)
{
	struct gb_silo_monitor *m;
	u32 slot = 0;
	NTSTATUS st;

	if (!reg_ptr || !out_mon)
		return STATUS_INVALID_PARAMETER;
	st = rt_PsAllocSiloContextSlot(0, &slot);
	if (!NT_SUCCESS(st))
		return st;
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m) {
		rt_PsFreeSiloContextSlot(slot);
		return STATUS_NO_MEMORY;
	}
	m->slot = slot;
	m->monitor_host = (*(u8 *)((u8 *)reg_ptr + 1)) != 0;
	m->create_cb = *(PVOID *)((u8 *)reg_ptr + 16);
	m->term_cb = *(PVOID *)((u8 *)reg_ptr + 24);
	mutex_lock(&gb_w32rt_lock);
	list_add_tail(&m->node, &gb_silo_monitors);
	mutex_unlock(&gb_w32rt_lock);
	*out_mon = m;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_PsStartSiloMonitor(PVOID mon_ptr)
{
	struct gb_silo_monitor *m = mon_ptr;

	if (!m)
		return STATUS_INVALID_PARAMETER;
	m->started = true;
	if (m->monitor_host && m->create_cb) {
		NTSTATUS st = (NTSTATUS)gb_win64_call1(m->create_cb, 0 /* Host Silo */);

		if (!NT_SUCCESS(st))
			return st;
	}
	return STATUS_SUCCESS;
}

static void NTAPI rt_PsUnregisterSiloMonitor(PVOID mon_ptr)
{
	struct gb_silo_monitor *m, *tmp;

	if (!mon_ptr)
		return;
	mutex_lock(&gb_w32rt_lock);
	list_for_each_entry_safe(m, tmp, &gb_silo_monitors, node) {
		if (m == mon_ptr) {
			list_del(&m->node);
			mutex_unlock(&gb_w32rt_lock);
			rt_PsFreeSiloContextSlot(m->slot);
			kfree(m);
			return;
		}
	}
	mutex_unlock(&gb_w32rt_lock);
}

static ULONG NTAPI rt_PsGetSiloMonitorContextSlot(PVOID mon_ptr)
{
	struct gb_silo_monitor *m = mon_ptr;

	return m ? m->slot : 0;
}

/* ---- 5. RTL Atom Tables (Rtl*Atom*) ---- */

#define GB_ATOM_BASE  0xC000U
#define GB_ATOM_MAX   0x3FFFU
#define GB_ATOM_PINNED 1U /* RTL_ATOM_PINNED */

struct gb_atom_entry {
	bool used;
	bool pinned;
	u16 refcount;
	u16 flags;
	u16 name_chars;
	WCHAR *name;
};

struct gb_atom_table {
	struct mutex lock;
	struct gb_atom_entry *entries;
	u32 cap;
};

static bool gb_wstr_eq_ci(const WCHAR *a, const WCHAR *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		WCHAR ca = (a[i] >= 'A' && a[i] <= 'Z') ? (a[i] + 32) : a[i];
		WCHAR cb = (b[i] >= 'A' && b[i] <= 'Z') ? (b[i] + 32) : b[i];

		if (ca != cb)
			return false;
	}
	return true;
}

static size_t gb_wstr_len(const WCHAR *s)
{
	size_t n = 0;

	if (!s)
		return 0;
	while (s[n])
		n++;
	return n;
}

/* An integer atom, by its number or as "#number". Numbers that are none give atom 0. */
static ULONG NTAPI rt_RtlGetIntegerAtom(const WCHAR *name, u16 *out_atom)
{
	const WCHAR *p;
	u64 val = 0;

	if (((uintptr_t)name >> 16) == 0) {
		val = (uintptr_t)name;
	} else {
		if (name[0] != '#' || !name[1])
			return 0;
		for (p = name + 1; *p; p++) {
			if (*p < '0' || *p > '9')
				return 0;
			val = min_t(u64, val * 10 + (u64)(*p - '0'), GB_ATOM_BASE);
		}
	}
	if (out_atom)
		*out_atom = val < GB_ATOM_BASE ? (u16)val : 0;
	return 1;
}

static NTSTATUS NTAPI rt_RtlCreateAtomTableEx(ULONG num_buckets, ULONG tag, PVOID *out_tbl)
{
	struct gb_atom_table *t;

	(void)num_buckets;
	(void)tag;
	if (!out_tbl)
		return STATUS_INVALID_PARAMETER;
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return STATUS_NO_MEMORY;
	mutex_init(&t->lock);
	t->cap = 256;
	t->entries = kcalloc(t->cap, sizeof(*t->entries), GFP_KERNEL);
	if (!t->entries) {
		kfree(t);
		return STATUS_NO_MEMORY;
	}
	*out_tbl = t;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlCreateAtomTable(ULONG num_buckets, PVOID *out_tbl)
{
	return rt_RtlCreateAtomTableEx(num_buckets, 0, out_tbl);
}

static NTSTATUS NTAPI rt_RtlDestroyAtomTable(PVOID tbl_ptr)
{
	struct gb_atom_table *t = tbl_ptr;
	u32 i;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < t->cap; i++)
		kfree(t->entries[i].name);
	kfree(t->entries);
	kfree(t);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlAddAtomToAtomTableEx(PVOID tbl_ptr, const WCHAR *name,
						 u16 *out_atom, ULONG flags)
{
	struct gb_atom_table *t = tbl_ptr;
	u16 int_atom = 0;
	size_t nchars;
	u32 i, free_idx = U32_MAX;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	if (rt_RtlGetIntegerAtom(name, &int_atom)) {
		if (!int_atom)
			return STATUS_INVALID_PARAMETER;
		if (out_atom)
			*out_atom = int_atom;
		return STATUS_SUCCESS;
	}
	nchars = gb_wstr_len(name);
	if (nchars == 0 || nchars > 255)
		return STATUS_OBJECT_NAME_INVALID;

	mutex_lock(&t->lock);
	for (i = 0; i < t->cap; i++) {
		if (t->entries[i].used) {
			if (t->entries[i].name_chars == nchars &&
			    gb_wstr_eq_ci(t->entries[i].name, name, nchars)) {
				t->entries[i].refcount++;
				if (out_atom)
					*out_atom = (u16)(GB_ATOM_BASE + i);
				mutex_unlock(&t->lock);
				return STATUS_SUCCESS;
			}
		} else if (free_idx == U32_MAX) {
			free_idx = i;
		}
	}
	if (free_idx == U32_MAX) {
		u32 ncap = min_t(u32, t->cap * 2, GB_ATOM_MAX);
		struct gb_atom_entry *grown;

		if (ncap <= t->cap) {
			mutex_unlock(&t->lock);
			return STATUS_NO_MEMORY;
		}
		grown = kcalloc(ncap, sizeof(*grown), GFP_KERNEL);
		if (!grown) {
			mutex_unlock(&t->lock);
			return STATUS_NO_MEMORY;
		}
		memcpy(grown, t->entries, t->cap * sizeof(*grown));
		kfree(t->entries);
		free_idx = t->cap;
		t->entries = grown;
		t->cap = ncap;
	}
	t->entries[free_idx].name = kmemdup(name, (nchars + 1) * sizeof(WCHAR), GFP_KERNEL);
	if (!t->entries[free_idx].name) {
		mutex_unlock(&t->lock);
		return STATUS_NO_MEMORY;
	}
	t->entries[free_idx].used = true;
	t->entries[free_idx].pinned = false;
	t->entries[free_idx].refcount = 1;
	t->entries[free_idx].flags = (u16)flags;
	t->entries[free_idx].name_chars = (u16)nchars;
	if (out_atom)
		*out_atom = (u16)(GB_ATOM_BASE + free_idx);
	mutex_unlock(&t->lock);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlAddAtomToAtomTable(PVOID tbl_ptr, const WCHAR *name, u16 *out_atom)
{
	return rt_RtlAddAtomToAtomTableEx(tbl_ptr, name, out_atom, 0);
}

static NTSTATUS NTAPI rt_RtlLookupAtomInAtomTable(PVOID tbl_ptr, const WCHAR *name, u16 *out_atom)
{
	struct gb_atom_table *t = tbl_ptr;
	u16 int_atom = 0;
	size_t nchars;
	u32 i;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	if (rt_RtlGetIntegerAtom(name, &int_atom)) {
		if (!int_atom)
			return STATUS_INVALID_PARAMETER;
		if (out_atom)
			*out_atom = int_atom;
		return STATUS_SUCCESS;
	}
	nchars = gb_wstr_len(name);
	if (nchars == 0 || nchars > 255)
		return STATUS_OBJECT_NAME_INVALID;

	mutex_lock(&t->lock);
	for (i = 0; i < t->cap; i++) {
		if (t->entries[i].used && t->entries[i].name_chars == nchars &&
		    gb_wstr_eq_ci(t->entries[i].name, name, nchars)) {
			if (out_atom)
				*out_atom = (u16)(GB_ATOM_BASE + i);
			mutex_unlock(&t->lock);
			return STATUS_SUCCESS;
		}
	}
	mutex_unlock(&t->lock);
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI rt_RtlDeleteAtomFromAtomTable(PVOID tbl_ptr, u16 atom)
{
	struct gb_atom_table *t = tbl_ptr;
	u32 idx;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	if (atom < GB_ATOM_BASE)
		return STATUS_SUCCESS;
	idx = atom - GB_ATOM_BASE;
	mutex_lock(&t->lock);
	if (idx >= t->cap || !t->entries[idx].used) {
		mutex_unlock(&t->lock);
		return STATUS_INVALID_HANDLE;
	}
	if (!t->entries[idx].pinned && --t->entries[idx].refcount == 0) {
		kfree(t->entries[idx].name);
		memset(&t->entries[idx], 0, sizeof(t->entries[idx]));
	}
	mutex_unlock(&t->lock);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlPinAtomInAtomTable(PVOID tbl_ptr, u16 atom)
{
	struct gb_atom_table *t = tbl_ptr;
	u32 idx;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	if (atom < GB_ATOM_BASE)
		return STATUS_SUCCESS;
	idx = atom - GB_ATOM_BASE;
	mutex_lock(&t->lock);
	if (idx < t->cap && t->entries[idx].used)
		t->entries[idx].pinned = true;
	mutex_unlock(&t->lock);
	return STATUS_SUCCESS;
}

/* The name with its end, or as much of it as fits; `room` and the result are in bytes. */
static NTSTATUS gb_atom_copy_name(const WCHAR *name, u32 chars, WCHAR *out, PULONG room)
{
	u32 bytes = chars * sizeof(WCHAR);

	if (!room)
		return STATUS_SUCCESS;
	if (out) {
		if (*room < 2 * sizeof(WCHAR))
			return STATUS_BUFFER_TOO_SMALL;
		bytes = min_t(u32, bytes, (*room & ~1U) - sizeof(WCHAR));
		memcpy(out, name, bytes);
		out[bytes / sizeof(WCHAR)] = 0;
	}
	*room = bytes;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlQueryAtomInAtomTable(PVOID tbl_ptr, u16 atom, PULONG out_ref,
						 PULONG out_flags, WCHAR *out_name, PULONG name_len)
{
	struct gb_atom_table *t = tbl_ptr;
	const struct gb_atom_entry *e;
	NTSTATUS st;
	u32 idx;

	if (!t || !atom)
		return STATUS_INVALID_PARAMETER;
	if (atom < GB_ATOM_BASE) {
		char digits[8];
		WCHAR wide[8];
		int i, n = snprintf(digits, sizeof(digits), "#%u", (u32)atom);

		for (i = 0; i < n; i++)
			wide[i] = (WCHAR)digits[i];
		if (out_ref)
			*out_ref = 1;
		if (out_flags)
			*out_flags = GB_ATOM_PINNED;
		return gb_atom_copy_name(wide, (u32)n, out_name, name_len);
	}
	idx = atom - GB_ATOM_BASE;
	mutex_lock(&t->lock);
	e = idx < t->cap ? &t->entries[idx] : NULL;
	if (!e || !e->used) {
		mutex_unlock(&t->lock);
		return STATUS_INVALID_HANDLE;
	}
	if (out_ref)
		*out_ref = e->refcount;
	if (out_flags)
		*out_flags = e->flags | (e->pinned ? GB_ATOM_PINNED : 0);
	st = gb_atom_copy_name(e->name, e->name_chars, out_name, name_len);
	mutex_unlock(&t->lock);
	return st;
}

/* ---- Global atoms: NtAddAtom and its relatives ---- */

#define GB_W32_CALLOUT_ATOM_TABLE 2U
#define GB_ATOM_MAX_NAME_BYTES    0x1FEU
#define GB_ATOM_VALID_FLAGS       2U /* RTL_ATOM_GLOBAL_FLAG */
#define GB_ATOM_INFO_BASIC        0U
#define GB_ATOM_INFO_TABLE        1U

struct gb_atom_basic_info {
	u16 count, flags, name_bytes;
	WCHAR name[];
};

/* win32k owns the table: programs share the one of their window station. */
static struct gb_atom_table *gb_atom_global_table(void)
{
	PVOID callout_fn = gb_ps_get_win32_callouts();
	struct gb_w32_callout_params params = { };
	u64 args[3] = { 0, GB_W32_CALLOUT_ATOM_TABLE, (u64)(uintptr_t)&params };

	if (!callout_fn)
		return NULL;
	gb_win64_call_uac_on_worker(callout_fn, args, ARRAY_SIZE(args));
	gb_uac_restore_if_active();
	return params.object;
}

/* `name` has room for the longest name and its end. */
static NTSTATUS gb_atom_read_name(u64 user, u32 bytes, WCHAR *name)
{
	if (bytes > GB_ATOM_MAX_NAME_BYTES)
		return STATUS_INVALID_PARAMETER;
	memset(name, 0, GB_ATOM_MAX_NAME_BYTES + 2);
	if (bytes && (user & 1))
		return (NTSTATUS)0x80000002L; /* STATUS_DATATYPE_MISALIGNMENT */
	return copy_from_user(name, (const void __user *)(uintptr_t)user, bytes & ~1U) ?
	       STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_atom_by_name(const u64 *a, bool add, u32 flags)
{
	struct gb_atom_table *t = gb_atom_global_table();
	WCHAR name[GB_ATOM_MAX_NAME_BYTES / 2 + 1];
	const WCHAR *given = a[0] ? name : NULL;
	u16 atom = 0;
	NTSTATUS st;

	if (!t)
		return STATUS_ACCESS_DENIED;
	st = gb_atom_read_name(a[0], a[0] || (u32)a[1] > GB_ATOM_MAX_NAME_BYTES ? (u32)a[1] : 0, name);
	if (!NT_SUCCESS(st))
		return st;
	st = add ? rt_RtlAddAtomToAtomTableEx(t, given, &atom, flags) :
		   rt_RtlLookupAtomInAtomTable(t, given, &atom);
	if (NT_SUCCESS(st) && a[2] && put_user(atom, (u16 __user *)(uintptr_t)a[2]))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

/* NtAddAtom(PCWSTR Name, ULONG Bytes, PRTL_ATOM Atom) */
NTSTATUS gb_svc_NtAddAtom(const u64 *a)
{
	return gb_atom_by_name(a, true, 0);
}

/* NtAddAtomEx(PCWSTR Name, ULONG Bytes, PRTL_ATOM Atom, ULONG Flags) */
NTSTATUS gb_svc_NtAddAtomEx(const u64 *a)
{
	if ((u32)a[3] & ~GB_ATOM_VALID_FLAGS)
		return STATUS_INVALID_PARAMETER;
	return gb_atom_by_name(a, true, (u32)a[3]);
}

/* NtFindAtom(PCWSTR Name, ULONG Bytes, PRTL_ATOM Atom) */
NTSTATUS gb_svc_NtFindAtom(const u64 *a)
{
	return gb_atom_by_name(a, false, 0);
}

/* NtDeleteAtom(RTL_ATOM Atom) */
NTSTATUS gb_svc_NtDeleteAtom(const u64 *a)
{
	struct gb_atom_table *t = gb_atom_global_table();

	return t ? rt_RtlDeleteAtomFromAtomTable(t, (u16)a[0]) : STATUS_ACCESS_DENIED;
}

/* AtomTableInformation: how many atoms there are, then each of them */
static NTSTATUS gb_atom_list(struct gb_atom_table *t, u64 out, u32 len, u32 *need)
{
	u32 i, count = 0, room;
	NTSTATUS st = STATUS_SUCCESS;

	*need = sizeof(u32);
	if (len < sizeof(u32))
		return STATUS_INFO_LENGTH_MISMATCH;
	room = (len - sizeof(u32)) / sizeof(u16);
	mutex_lock(&t->lock);
	for (i = 0; i < t->cap; i++) {
		if (!t->entries[i].used)
			continue;
		if (count < room && put_user((u16)(GB_ATOM_BASE + i),
					     (u16 __user *)(uintptr_t)(out + sizeof(u32)) + count))
			st = STATUS_ACCESS_VIOLATION;
		count++;
	}
	mutex_unlock(&t->lock);
	if (put_user(count, (u32 __user *)(uintptr_t)out))
		return STATUS_ACCESS_VIOLATION;
	if (count > room)
		return STATUS_INFO_LENGTH_MISMATCH;
	*need += count * sizeof(u16);
	return st;
}

/* NtQueryInformationAtom(RTL_ATOM Atom, ATOM_INFORMATION_CLASS, PVOID Buffer, ULONG Length, PULONG Needed) */
NTSTATUS gb_svc_NtQueryInformationAtom(const u64 *a)
{
	const u32 head = sizeof(struct gb_atom_basic_info);
	struct gb_atom_table *t = gb_atom_global_table();
	u32 len = (u32)a[3], need = 0, count = 0, flags = 0, bytes;
	struct gb_atom_basic_info *info;
	NTSTATUS st;

	if (!t)
		return STATUS_ACCESS_DENIED;
	if ((u32)a[1] == GB_ATOM_INFO_TABLE) {
		if (len < sizeof(u32))
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_atom_list(t, a[2], len, &need);
	} else if ((u32)a[1] == GB_ATOM_INFO_BASIC) {
		if (len < head)
			return STATUS_INFO_LENGTH_MISMATCH;
		bytes = min_t(u32, len - head, GB_ATOM_MAX_NAME_BYTES + sizeof(WCHAR));
		info = kzalloc(head + bytes + sizeof(WCHAR), GFP_KERNEL);
		if (!info)
			return STATUS_INSUFFICIENT_RESOURCES;
		need = head;
		st = rt_RtlQueryAtomInAtomTable(t, (u16)a[0], &count, &flags, info->name, &bytes);
		if (NT_SUCCESS(st)) {
			info->count = (u16)count;
			info->flags = (u16)flags;
			info->name_bytes = (u16)bytes;
			need += bytes + sizeof(WCHAR);
			if (copy_to_user((void __user *)(uintptr_t)a[2], info, need))
				st = STATUS_ACCESS_VIOLATION;
		}
		kfree(info);
	} else {
		st = STATUS_INVALID_INFO_CLASS;
	}
	if (a[4] && put_user(need, (u32 __user *)(uintptr_t)a[4]))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

/* ---- 6. Kernel Heaps (RtlCreateHeap / RtlAllocateHeap / RtlFreeHeap / RtlDestroyHeap) ---- */

struct gb_kheap_block {
	struct list_head node;
	size_t off;
	size_t size;
	bool used;
};

struct gb_kheap {
	struct list_head node;
	u32 magic;
	u32 flags;
	PVOID handle;     /* heap_base if in-place, else this struct */
	u8 *base;         /* non-NULL for section-backed in-place heaps */
	size_t capacity;
	struct mutex lock;
	struct list_head blocks;
};

#define GB_KHEAP_MAGIC 0x48454150U

static LIST_HEAD(gb_kheaps);
static DEFINE_MUTEX(gb_kheap_list_lock);

static struct gb_kheap *gb_kheap_find_locked(PVOID handle)
{
	struct gb_kheap *h;

	if (!handle)
		return NULL;
	list_for_each_entry(h, &gb_kheaps, node) {
		if (h->handle == handle)
			return h;
	}
	return NULL;
}

static struct gb_kheap *gb_kheap_find_by_ptr_locked(PVOID ptr)
{
	struct gb_kheap *h;
	uintptr_t addr = (uintptr_t)ptr;

	if (!ptr)
		return NULL;
	list_for_each_entry(h, &gb_kheaps, node) {
		if (h->base) {
			uintptr_t lo = (uintptr_t)h->base;

			if (addr >= lo && addr < lo + h->capacity)
				return h;
		}
	}
	return NULL;
}

struct gb_kheap_fallback {
	struct list_head node;
	void *ptr;
};

static LIST_HEAD(gb_kheap_fallbacks);

static void gb_kheap_free_meta(struct gb_kheap *h)
{
	struct gb_kheap_block *b, *tmp;

	list_for_each_entry_safe(b, tmp, &h->blocks, node) {
		list_del(&b->node);
		kfree(b);
	}
	kfree(h);
}

static PVOID NTAPI rt_RtlCreateHeap(ULONG flags, PVOID heap_base, SIZE_T reserve,
				    SIZE_T commit, PVOID lock, PVOID params)
{
	struct gb_kheap *h;

	(void)lock;
	(void)params;
	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return NULL;
	h->magic = GB_KHEAP_MAGIC;
	h->flags = flags;
	mutex_init(&h->lock);
	INIT_LIST_HEAD(&h->blocks);

	if (heap_base) {
		struct gb_kheap_block *init_blk;
		size_t cap = reserve ? (size_t)reserve : (commit ? (size_t)commit : 0x10000);
		size_t hdr_off = (cap > 0x200) ? 0x100 : 0x40;

		if (cap <= hdr_off + 32) {
			kfree(h);
			return NULL;
		}
		init_blk = kzalloc(sizeof(*init_blk), GFP_KERNEL);
		if (!init_blk) {
			kfree(h);
			return NULL;
		}
		/* Reserve header bytes at start of section heap so offsets are non-zero. */
		memset(heap_base, 0, hdr_off);
		init_blk->off = hdr_off;
		init_blk->size = cap - hdr_off;
		init_blk->used = false;
		list_add_tail(&init_blk->node, &h->blocks);

		h->base = (u8 *)heap_base;
		h->capacity = cap;
		h->handle = heap_base;
	} else {
		h->base = NULL;
		h->capacity = 0;
		h->handle = h;
	}

	mutex_lock(&gb_kheap_list_lock);
	list_add_tail(&h->node, &gb_kheaps);
	mutex_unlock(&gb_kheap_list_lock);

	return h->handle;
}

static PVOID NTAPI rt_RtlDestroyHeap(PVOID heap)
{
	struct gb_kheap *h;

	if (!heap)
		return NULL;
	mutex_lock(&gb_kheap_list_lock);
	h = gb_kheap_find_locked(heap);
	if (h)
		list_del(&h->node);
	mutex_unlock(&gb_kheap_list_lock);
	if (h)
		gb_kheap_free_meta(h);
	return NULL;
}

static PVOID NTAPI rt_RtlAllocateHeap(PVOID heap, ULONG flags, SIZE_T size)
{
	struct gb_kheap *h;
	size_t need = ALIGN(size ? (size_t)size : 16, 16);

	(void)flags;
	mutex_lock(&gb_kheap_list_lock);
	h = gb_kheap_find_locked(heap);
	if (h && h->base) {
		struct gb_kheap_block *b;
		PVOID res = NULL;

		mutex_lock(&h->lock);
		list_for_each_entry(b, &h->blocks, node) {
			if (!b->used && b->size >= need) {
				if (b->size >= need + 32) {
					struct gb_kheap_block *rem = kzalloc(sizeof(*rem), GFP_KERNEL);

					if (rem) {
						rem->off = b->off + need;
						rem->size = b->size - need;
						rem->used = false;
						b->size = need;
						list_add(&rem->node, &b->node);
					}
				}
				b->used = true;
				res = h->base + b->off;
				memset(res, 0, need);
				break;
			}
		}
		mutex_unlock(&h->lock);
		mutex_unlock(&gb_kheap_list_lock);
		if (!res)
			pr_warn_ratelimited("glassbone: RtlAllocateHeap(base=%px, cap=0x%zx, need=0x%zx) OOM\n",
					    h->base, h->capacity, need);
		return res;
	}
	mutex_unlock(&gb_kheap_list_lock);
	{
		void *p = kvzalloc(size ? size : 16, GFP_KERNEL);
		struct gb_kheap_fallback *fb;

		if (!p)
			return NULL;
		gb_trace_vmalloc_event("RtlAllocateHeap", p, (u64)(size ? size : 16), 0,
				       __builtin_return_address(0));
		fb = kmalloc(sizeof(*fb), GFP_KERNEL);
		if (fb) {
			fb->ptr = p;
			mutex_lock(&gb_kheap_list_lock);
			list_add_tail(&fb->node, &gb_kheap_fallbacks);
			mutex_unlock(&gb_kheap_list_lock);
		}
		return p;
	}
}

static ULONG NTAPI rt_RtlFreeHeap(PVOID heap, ULONG flags, PVOID ptr)
{
	struct gb_kheap *h;
	struct gb_kheap_fallback *fb, *fbtmp;
	bool is_fallback = false;

	(void)flags;
	if (!ptr)
		return 1;

	mutex_lock(&gb_kheap_list_lock);
	h = gb_kheap_find_locked(heap);
	if (!h || !h->base)
		h = gb_kheap_find_by_ptr_locked(ptr);
	if (h && h->base) {
		struct gb_kheap_block *b;
		size_t off = (size_t)((u8 *)ptr - h->base);

		mutex_lock(&h->lock);
		list_for_each_entry(b, &h->blocks, node) {
			if (b->off == off && b->used) {
				b->used = false;
				/* Coalesce with next free block */
				if (b->node.next != &h->blocks) {
					struct gb_kheap_block *nxt =
						list_next_entry(b, node);
					if (!nxt->used && b->off + b->size == nxt->off) {
						b->size += nxt->size;
						list_del(&nxt->node);
						kfree(nxt);
					}
				}
				/* Coalesce with previous free block */
				if (b->node.prev != &h->blocks) {
					struct gb_kheap_block *prv =
						list_prev_entry(b, node);
					if (!prv->used && prv->off + prv->size == b->off) {
						prv->size += b->size;
						list_del(&b->node);
						kfree(b);
					}
				}
				break;
			}
		}
		mutex_unlock(&h->lock);
		mutex_unlock(&gb_kheap_list_lock);
		return 1;
	}
	list_for_each_entry_safe(fb, fbtmp, &gb_kheap_fallbacks, node) {
		if (fb->ptr == ptr) {
			list_del(&fb->node);
			kfree(fb);
			is_fallback = true;
			break;
		}
	}
	mutex_unlock(&gb_kheap_list_lock);
	if (is_fallback)
		kvfree(ptr);
	return 1;
}

/* ---- 7. RTL Balanced AVL Trees & RunOnce ---- */

struct gb_rtl_bal_node {
	struct gb_rtl_bal_node *children[2];
	u64 parent_value; /* ptr | balance bits in low 2 bits */
};

static inline struct gb_rtl_bal_node *gb_avl_parent(struct gb_rtl_bal_node *n)
{
	return (struct gb_rtl_bal_node *)(uintptr_t)(n->parent_value & ~3ULL);
}

static inline void gb_avl_set_parent(struct gb_rtl_bal_node *n, struct gb_rtl_bal_node *p)
{
	n->parent_value = (u64)(uintptr_t)p | (n->parent_value & 3ULL);
}

static void NTAPI rt_RtlAvlInsertNodeEx(struct gb_rtl_bal_node **root,
					struct gb_rtl_bal_node *parent,
					BOOLEAN right, struct gb_rtl_bal_node *node)
{
	if (!root || !node)
		return;
	node->children[0] = NULL;
	node->children[1] = NULL;
	node->parent_value = (u64)(uintptr_t)parent;
	if (!parent) {
		*root = node;
	} else {
		parent->children[right ? 1 : 0] = node;
	}
}

static void NTAPI rt_RtlAvlRemoveNode(struct gb_rtl_bal_node **root,
				      struct gb_rtl_bal_node *node)
{
	struct gb_rtl_bal_node *parent, *repl;

	if (!root || !node)
		return;
	parent = gb_avl_parent(node);
	if (!node->children[0] || !node->children[1]) {
		repl = node->children[0] ? node->children[0] : node->children[1];
		if (repl)
			gb_avl_set_parent(repl, parent);
		if (!parent)
			*root = repl;
		else if (parent->children[0] == node)
			parent->children[0] = repl;
		else
			parent->children[1] = repl;
	} else {
		struct gb_rtl_bal_node *succ = node->children[1];
		struct gb_rtl_bal_node *succ_parent;

		while (succ->children[0])
			succ = succ->children[0];
		succ_parent = gb_avl_parent(succ);
		if (succ_parent != node) {
			succ_parent->children[0] = succ->children[1];
			if (succ->children[1])
				gb_avl_set_parent(succ->children[1], succ_parent);
			succ->children[1] = node->children[1];
			gb_avl_set_parent(succ->children[1], succ);
		}
		succ->children[0] = node->children[0];
		gb_avl_set_parent(succ->children[0], succ);
		gb_avl_set_parent(succ, parent);
		if (!parent)
			*root = succ;
		else if (parent->children[0] == node)
			parent->children[0] = succ;
		else
			parent->children[1] = succ;
	}
	node->children[0] = NULL;
	node->children[1] = NULL;
	node->parent_value = 0;
}

static NTSTATUS NTAPI rt_RtlRunOnceBeginInitialize(u64 *run_once, ULONG flags, PVOID *ctx)
{
	u64 cur;

	if (!run_once)
		return STATUS_INVALID_PARAMETER;
	for (;;) {
		cur = READ_ONCE(*run_once);
		if ((cur & 3ULL) == 2ULL) {
			if (ctx)
				*ctx = (PVOID)(uintptr_t)(cur & ~3ULL);
			return STATUS_SUCCESS;
		}
		if (flags & 1U) /* RTL_RUN_ONCE_CHECK_ONLY */
			return STATUS_UNSUCCESSFUL;
		if (flags & 2U) /* RTL_RUN_ONCE_ASYNC */
			return STATUS_PENDING;
		if (cur == 0ULL) {
			if (cmpxchg(run_once, 0ULL, 1ULL) == 0ULL)
				return STATUS_PENDING;
			continue;
		}
		gb_wait_for_word(run_once, cur);
	}
}

static NTSTATUS NTAPI rt_RtlRunOnceComplete(u64 *run_once, ULONG flags, PVOID ctx)
{
	if (!run_once)
		return STATUS_INVALID_PARAMETER;
	if (flags & 4U) { /* RTL_RUN_ONCE_INIT_FAILED */
		(void)xchg(run_once, 0);
		wake_up_var(run_once);
		return STATUS_SUCCESS;
	}
	(void)xchg(run_once, ((u64)(uintptr_t)ctx & ~3ULL) | 2ULL);
	wake_up_var(run_once);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_RtlRunOnceExecuteOnce(u64 *run_once, PVOID init_fn,
					       PVOID param, PVOID *ctx)
{
	PVOID local_ctx = NULL;
	NTSTATUS st;

	if (!run_once || !init_fn)
		return STATUS_INVALID_PARAMETER;
	st = rt_RtlRunOnceBeginInitialize(run_once, 0, &local_ctx);
	if (st == STATUS_SUCCESS) {
		if (ctx)
			*ctx = local_ctx;
		return STATUS_SUCCESS;
	}
	if (st != STATUS_PENDING)
		return st;
	if ((ULONG)gb_win64_call3(init_fn, (u64)(uintptr_t)run_once,
				  (u64)(uintptr_t)param, (u64)(uintptr_t)&local_ctx)) {
		rt_RtlRunOnceComplete(run_once, 0, local_ctx);
		if (ctx)
			*ctx = local_ctx;
		return STATUS_SUCCESS;
	}
	rt_RtlRunOnceComplete(run_once, 4U, NULL);
	return STATUS_UNSUCCESSFUL;
}

/* ---- 8. MmLoadSystemImage & LdrResFindResource ---- */

static NTSTATUS NTAPI rt_MmLoadSystemImage(PUNICODE_STRING img_name, PUNICODE_STRING name_pfx,
					   PUNICODE_STRING loaded_name, ULONG flags,
					   PVOID *sec_out, PVOID *base_out)
{
	char ascii[256];
	PVOID base = NULL;
	u32 sz = 0;
	PEPROCESS proc = gb_ps_current_process();

	(void)loaded_name;
	if (!img_name || gb_utf16_to_ascii(img_name, ascii, sizeof(ascii)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (gb_host_find_loaded_image(ascii, &base, &sz, NULL)) {
		/* The image is shared by every session: one copy of its data. */
		pr_info("glassbone: MmLoadSystemImage('%s' flags=%#x prefix=%u pid=%d sid=%u) -> %px\n",
			ascii, flags, name_pfx ? 1U : 0U, task_tgid_vnr(current),
			proc ? gb_ps_process_session_id(proc) : U32_MAX, base);
		if (base_out)
			*base_out = base;
		if (sec_out)
			*sec_out = base;
		return STATUS_SUCCESS;
	}
	pr_info("glassbone: MmLoadSystemImage('%s') -> NOT FOUND\n", ascii);
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI rt_MmUnloadSystemImage(PVOID sec)
{
	(void)sec;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_MmMapViewInSessionSpaceEx(PVOID sec, PVOID *base, PSIZE_T sz,
						   PLARGE_INTEGER off, ULONG_PTR flags)
{
	NTSTATUS st;

	st = gb_section_map_system_ex(sec, base, sz, off);
	if (unlikely(gb_trace_session && (flags || !NT_SUCCESS(st))))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSessionSpaceEx flags=0x%lx sz=%zu off=%lld -> 0x%08x\n",
				    (unsigned long)flags, sz ? (size_t)*sz : 0UL,
				    off ? (long long)off->QuadPart : 0LL, (u32)st);
	if (NT_SUCCESS(st) && base && sz)
		gb_trace_vmalloc_event("MmMapViewInSessionSpaceEx", *base, (u64)*sz, 0,
				       __builtin_return_address(0));
	return st;
}

static NTSTATUS NTAPI rt_MmMapViewInSystemSpaceEx(PVOID sec, PVOID *base, PSIZE_T sz,
						  PLARGE_INTEGER off, ULONG_PTR flags)
{
	NTSTATUS st;

	st = gb_section_map_system_ex(sec, base, sz, off);
	if (unlikely(gb_trace_session && (flags || !NT_SUCCESS(st))))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSystemSpaceEx flags=0x%lx sz=%zu off=%lld -> 0x%08x\n",
				    (unsigned long)flags, sz ? (size_t)*sz : 0UL,
				    off ? (long long)off->QuadPart : 0LL, (u32)st);
	if (NT_SUCCESS(st) && base && sz)
		gb_trace_vmalloc_event("MmMapViewInSystemSpaceEx", *base, (u64)*sz, 0,
				       __builtin_return_address(0));
	return st;
}

static NTSTATUS NTAPI rt_MmCommitSessionMappedView(PVOID base, SIZE_T sz)
{
	(void)base;
	(void)sz;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_MmPrefetchVirtualAddresses(ULONG count, PVOID ranges, ULONG flags)
{
	(void)count;
	(void)ranges;
	(void)flags;
	return STATUS_SUCCESS;
}

/* Minimal PE .rsrc walker for LdrResFindResource / LdrResFindResourceDirectory */
struct gb_res_dir {
	u32 characteristics;
	u32 timestamp;
	u16 major_ver;
	u16 minor_ver;
	u16 num_named;
	u16 num_id;
};

struct gb_res_entry {
	u32 name_or_id;
	u32 offset_to_data;
};

struct gb_res_data_entry {
	u32 data_rva;
	u32 size;
	u32 codepage;
	u32 reserved;
};

static int gb_rsrc_safe_read(const void *src, void *dst, size_t n)
{
	unsigned long addr = (unsigned long)src;

	if (!src || !n || addr + n < addr)
		return -EFAULT;
	if (addr < TASK_SIZE) {
		int rc;

		if (!current->mm)
			return -EFAULT;
		rc = copy_from_user(dst, (const void __user *)src, n) ? -EFAULT : 0;
		gb_uac_restore_if_active();
		return rc;
	}
	return copy_from_kernel_nofault(dst, src, n);
}

static const u8 *gb_pe_rsrc_base(PVOID img_base, u32 *out_rsrc_sz, u32 *out_img_sz)
{
	const u8 *b = (const u8 *)((unsigned long)img_base & ~3UL);
	u8 mz[2];
	u32 lfanew = 0, rsrc_rva = 0, rsrc_sz = 0, img_sz = 0;
	u16 magic = 0;

	if (!b)
		return NULL;
	if (gb_rsrc_safe_read(b, mz, 2) != 0 || mz[0] != 'M' || mz[1] != 'Z')
		return NULL;
	if (gb_rsrc_safe_read(b + 0x3C, &lfanew, 4) != 0)
		return NULL;
	if (lfanew < 0x40 || lfanew > 0x1000)
		return NULL;
	if (gb_rsrc_safe_read(b + lfanew + 24, &magic, 2) != 0 || magic != 0x20B)
		return NULL;
	if (gb_rsrc_safe_read(b + lfanew + 24 + 56, &img_sz, 4) != 0 || img_sz < 0x1000)
		return NULL;
	/* DataDirectory[2] = Resource table: opt_hdr + 112 + 2*8 = +128 */
	if (gb_rsrc_safe_read(b + lfanew + 24 + 128, &rsrc_rva, 4) != 0 ||
	    gb_rsrc_safe_read(b + lfanew + 24 + 132, &rsrc_sz, 4) != 0)
		return NULL;
	if (!rsrc_rva || !rsrc_sz || rsrc_rva >= img_sz)
		return NULL;
	if (rsrc_sz > img_sz - rsrc_rva)
		rsrc_sz = img_sz - rsrc_rva;
	*out_rsrc_sz = rsrc_sz;
	if (out_img_sz)
		*out_img_sz = img_sz;
	return b + rsrc_rva;
}

static bool gb_rsrc_find_entry(const u8 *rsrc, u32 rsrc_sz, u32 dir_off, u64 id_or_name,
			       struct gb_res_entry *out_ent)
{
	struct gb_res_dir dir;
	struct gb_res_entry ent;
	u32 total, i;
	u64 ent_off;

	if (dir_off > rsrc_sz || rsrc_sz - dir_off < sizeof(dir))
		return false;
	if (gb_rsrc_safe_read(rsrc + dir_off, &dir, sizeof(dir)) != 0)
		return false;
	total = (u32)dir.num_named + (u32)dir.num_id;
	if ((id_or_name >> 16) == 0) {
		for (i = dir.num_named; i < total; i++) {
			ent_off = (u64)dir_off + sizeof(dir) + (u64)i * sizeof(ent);
			if (ent_off + sizeof(ent) > rsrc_sz)
				break;
			if (gb_rsrc_safe_read(rsrc + ent_off, &ent, sizeof(ent)) != 0)
				return false;
			if (ent.name_or_id == (u32)id_or_name) {
				*out_ent = ent;
				return true;
			}
		}
		/* Wildcard language id == 0 matches first entry */
		if (id_or_name == 0 && dir.num_id > 0) {
			ent_off = (u64)dir_off + sizeof(dir) + (u64)dir.num_named * sizeof(ent);
			if (ent_off + sizeof(ent) <= rsrc_sz &&
			    gb_rsrc_safe_read(rsrc + ent_off, &ent, sizeof(ent)) == 0) {
				*out_ent = ent;
				return true;
			}
		}
	}
	return false;
}

#define GB_RES_LEVELS   3U       /* type, name, language */
#define GB_RES_AS_FILE  0x200U   /* mapped as a plain file, not as an image */

/* ids: one for each level. For a plain file the caller maps an image after this answer. */
static NTSTATUS NTAPI rt_LdrResFindResource(PVOID dll_handle, u64 type, u64 name, u64 lang,
					    PVOID *out_addr, PSIZE_T out_sz, PVOID msg_buf,
					    PSIZE_T msg_len, ULONG flags);
static NTSTATUS NTAPI rt_LdrResSearchResource(PVOID dll_handle, const u64 *ids, ULONG count, ULONG flags,
					      PVOID *out_addr, PSIZE_T out_sz, PVOID found_lang,
					      PSIZE_T found_len)
{
	(void)found_lang;
	(void)found_len;
	if (!ids || count != GB_RES_LEVELS)
		return STATUS_INVALID_PARAMETER;
	if (flags & GB_RES_AS_FILE)
		return STATUS_INVALID_IMAGE_FORMAT;
	return rt_LdrResFindResource(dll_handle, ids[0], ids[1], ids[2], out_addr, out_sz, NULL, NULL, flags);
}

static NTSTATUS NTAPI rt_LdrResFindResource(PVOID dll_handle, u64 type, u64 name, u64 lang,
					    PVOID *out_addr, PSIZE_T out_sz, PVOID msg_buf,
					    PSIZE_T msg_len, ULONG flags)
{
	u32 rsrc_sz = 0, img_sz = 0;
	const u8 *base = (const u8 *)((unsigned long)dll_handle & ~3UL);
	const u8 *rsrc = gb_pe_rsrc_base(dll_handle, &rsrc_sz, &img_sz);
	struct gb_res_entry e1, e2, e3;
	struct gb_res_data_entry de;

	(void)msg_buf;
	(void)msg_len;
	(void)flags;
	if (!rsrc)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if (!gb_rsrc_find_entry(rsrc, rsrc_sz, 0, type, &e1) ||
	    !(e1.offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_TYPE_NOT_FOUND;
	if (!gb_rsrc_find_entry(rsrc, rsrc_sz, e1.offset_to_data & 0x7FFFFFFFU, name, &e2) ||
	    !(e2.offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_NAME_NOT_FOUND;
	if (!gb_rsrc_find_entry(rsrc, rsrc_sz, e2.offset_to_data & 0x7FFFFFFFU, lang, &e3) &&
	    !gb_rsrc_find_entry(rsrc, rsrc_sz, e2.offset_to_data & 0x7FFFFFFFU, 0, &e3))
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if ((e3.offset_to_data & 0x80000000U) ||
	    e3.offset_to_data > rsrc_sz || rsrc_sz - e3.offset_to_data < sizeof(de))
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if (gb_rsrc_safe_read(rsrc + e3.offset_to_data, &de, sizeof(de)) != 0)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if (de.data_rva >= img_sz || de.size > img_sz - de.data_rva)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if (out_addr)
		*out_addr = (PVOID)(base + de.data_rva);
	if (out_sz)
		*out_sz = de.size;
	return STATUS_SUCCESS;
}

/* A message table: blocks of messages with consecutive numbers. The offsets are from its beginning. */
struct gb_message_block {
	u32 first, last;
	u32 offset;
};

struct gb_message {
	u16 bytes; /* with these two */
	u16 is_wide;
	u8  text[];
};

#define GB_MESSAGE_TABLE_NAME 1U

/* win32k has the names of the user's settings in the registry in such a table. */
static NTSTATUS NTAPI rt_RtlFindMessage(PVOID image, ULONG type, ULONG lang, ULONG id, PVOID *entry)
{
	struct gb_message_block block;
	struct gb_message message;
	PVOID table = NULL;
	u32 count, i, at;
	SIZE_T size = 0;
	NTSTATUS st;

	if (!entry)
		return STATUS_INVALID_PARAMETER;
	*entry = NULL;
	st = rt_LdrResFindResource(image, type, GB_MESSAGE_TABLE_NAME, lang, &table, &size, NULL, NULL, 0);
	if (st)
		return st;
	if (size < sizeof(count) || gb_rsrc_safe_read(table, &count, sizeof(count)))
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	count = min_t(size_t, count, (size - sizeof(count)) / sizeof(block));
	for (i = 0; i < count; i++) {
		if (gb_rsrc_safe_read((u8 *)table + sizeof(count) + i * sizeof(block), &block, sizeof(block)))
			return STATUS_RESOURCE_DATA_NOT_FOUND;
		if (id >= block.first && id <= block.last)
			break;
	}
	if (i == count)
		return STATUS_MESSAGE_NOT_FOUND;
	at = block.offset;
	for (i = block.first; ; i++) {
		if (at > size || size - at < sizeof(message) || gb_rsrc_safe_read((u8 *)table + at, &message, sizeof(message)) ||
		    message.bytes < sizeof(message) || message.bytes > size - at)
			return STATUS_RESOURCE_DATA_NOT_FOUND;
		if (i == id)
			break;
		at += message.bytes;
	}
	*entry = (u8 *)table + at;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_LdrResFindResourceDirectory(PVOID dll_handle, u64 type, u64 name,
						     PVOID *out_dir, PVOID msg_buf,
						     PSIZE_T msg_len, ULONG flags)
{
	u32 rsrc_sz = 0, img_sz = 0;
	const u8 *rsrc = gb_pe_rsrc_base(dll_handle, &rsrc_sz, &img_sz);
	struct gb_res_entry e1, e2;

	(void)msg_buf;
	(void)msg_len;
	(void)flags;
	if (!rsrc)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	if (!gb_rsrc_find_entry(rsrc, rsrc_sz, 0, type, &e1) ||
	    !(e1.offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_TYPE_NOT_FOUND;
	if (name == 0) {
		u32 off = e1.offset_to_data & 0x7FFFFFFFU;
		if (off >= rsrc_sz)
			return STATUS_RESOURCE_DATA_NOT_FOUND;
		if (out_dir)
			*out_dir = (PVOID)(rsrc + off);
		return STATUS_SUCCESS;
	}
	if (!gb_rsrc_find_entry(rsrc, rsrc_sz, e1.offset_to_data & 0x7FFFFFFFU, name, &e2) ||
	    !(e2.offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_NAME_NOT_FOUND;
	{
		u32 off = e2.offset_to_data & 0x7FFFFFFFU;
		if (off >= rsrc_sz)
			return STATUS_RESOURCE_DATA_NOT_FOUND;
		if (out_dir)
			*out_dir = (PVOID)(rsrc + off);
	}
	return STATUS_SUCCESS;
}

/* ---- Module init / exit for real Win32k Object Manager types ---- */

static int gb_create_w32_type_ex(const WCHAR *name, u32 gr, u32 gw, u32 ge, u32 ga,
				 u32 valid_access, POBJECT_TYPE *out)
{
	struct gb_object_type_initializer init;
	NTSTATUS st;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_SECURITY_REQUIRED | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = gr;
	init.GenericMapping[1] = gw;
	init.GenericMapping[2] = ge;
	init.GenericMapping[3] = ga;
	init.ValidAccessMask = valid_access;
	st = gb_ob_create_type(name, &init, NULL, out);
	return NT_SUCCESS(st) ? 0 : -ENOMEM;
}

#ifdef GB_TEST_GUARD_UNWIND
#include "guard_unwind_test.h"
#endif

int gb_win32k_exports_init(void)
{
	static const WCHAR n_winsta[] = { 'W','i','n','d','o','w','S','t','a','t','i','o','n',0 };
	static const WCHAR n_desk[]   = { 'D','e','s','k','t','o','p',0 };
	static const WCHAR n_comp[]   = { 'C','o','m','p','o','s','i','t','i','o','n',0 };
	static const WCHAR n_core[]   = { 'C','o','r','e','M','e','s','s','a','g','i','n','g',0 };
	static const WCHAR n_act[]    = { 'A','c','t','i','v','a','t','i','o','n','O','b','j','e','c','t',0 };
	static const WCHAR n_raw[]    = { 'R','a','w','I','n','p','u','t','M','a','n','a','g','e','r',0 };

	memset(gb_w32_ssdt, 0, sizeof(gb_w32_ssdt));
	memset(gb_silo_slot_used, 0, sizeof(gb_silo_slot_used));
	memset(gb_host_silo_slots, 0, sizeof(gb_host_silo_slots));
	gb_w32_desktop_ready_mask = 0;
	gb_w32_user_init_done_mask = 0;
	gb_w32_ended_sessions = 0;
	gb_w32_silent_sessions = 0;
	memset(gb_w32_user_init_owner, 0, sizeof(gb_w32_user_init_owner));
	atomic_set(&gb_w32_user_init_in_progress, 0);
	gb_w32_user_init_proc = NULL;

	if (gb_create_w32_type_ex(n_winsta, 0x00020303U, 0x0002001CU, 0x00020060U, 0x000F037FU,
				  0x000F037FU, &gb_ex_window_station_type) ||
	    gb_create_w32_type_ex(n_desk, 0x00020041U, 0x000200BEU, 0x00020100U, 0x000F01FFU,
				  0x000F01FFU, &gb_ex_desktop_type) ||
	    /* Windows 11 ObjectTypesInformation: GenericMapping & ValidAccessMask */
	    gb_create_w32_type_ex(n_comp, 0x00020001U, 0x00020002U, 0x00020000U, 0x000F0003U,
				  0x000F0003U, &gb_ex_composition_type) ||
	    gb_create_w32_type_ex(n_core, 0x00020000U, 0x00020000U, 0x00020000U, 0x000F0000U,
				  0x000F0000U, &gb_ex_core_messaging_type) ||
	    gb_create_w32_type_ex(n_act, 0x00020001U, 0x00020002U, 0x00020000U, 0x000F0003U,
				  0x000F0003U, &gb_ex_activation_type) ||
	    gb_create_w32_type_ex(n_raw, 0x00020001U, 0x00020002U, 0x00020000U, 0x000F0003U,
				  0x000F0003U, &gb_ex_raw_input_manager_type))
		return -ENOMEM;
	if (gb_w32_exits_init())
		return -ENOMEM;
	gb_w32_die_nb_registered = register_die_notifier(&gb_w32_die_nb) == 0;
#ifdef GB_TEST_GUARD_UNWIND
	{
		int rc = gb_guard_unwind_test();

		if (rc && gb_w32_die_nb_registered) {
			unregister_die_notifier(&gb_w32_die_nb);
			gb_w32_die_nb_registered = false;
		}
		return rc;
	}
#else
	return 0;
#endif
}

void gb_win32k_exports_exit(void)
{
	struct gb_ext_host *eh, *ehtmp;
	struct gb_silo_monitor *m, *mtmp;
	u32 i;

	if (gb_w32_die_nb_registered) {
		unregister_die_notifier(&gb_w32_die_nb);
		gb_w32_die_nb_registered = false;
	}
	gb_w32_workers_shutdown();

	mutex_lock(&gb_w32rt_lock);
	list_for_each_entry_safe(eh, ehtmp, &gb_ext_hosts, node) {
		list_del(&eh->node);
		kfree(eh);
	}
	list_for_each_entry_safe(m, mtmp, &gb_silo_monitors, node) {
		list_del(&m->node);
		kfree(m);
	}
	for (i = 0; i < GB_SILO_MAX_SLOTS; i++) {
		if (gb_host_silo_slots[i]) {
			kfree(gb_host_silo_slots[i]);
			gb_host_silo_slots[i] = NULL;
		}
		gb_silo_slot_used[i] = false;
	}
	mutex_unlock(&gb_w32rt_lock);

	{
		struct gb_kheap *kh, *khtmp;
		struct gb_kheap_fallback *fb, *fbtmp;

		mutex_lock(&gb_kheap_list_lock);
		list_for_each_entry_safe(kh, khtmp, &gb_kheaps, node) {
			list_del(&kh->node);
			gb_kheap_free_meta(kh);
		}
		list_for_each_entry_safe(fb, fbtmp, &gb_kheap_fallbacks, node) {
			list_del(&fb->node);
			kvfree(fb->ptr);
			kfree(fb);
		}
		mutex_unlock(&gb_kheap_list_lock);
	}

	gb_win32k_kwnf_exit();
	gb_w32_desktop_ready_mask = 0;
	gb_w32_user_init_done_mask = 0;
	gb_w32_ended_sessions = 0;
	gb_w32_silent_sessions = 0;
	memset(gb_w32_user_init_owner, 0, sizeof(gb_w32_user_init_owner));
	atomic_set(&gb_w32_user_init_in_progress, 0);
	gb_w32_user_init_proc = NULL;
	gb_ex_window_station_type = NULL;
	gb_ex_desktop_type = NULL;
	gb_ex_composition_type = NULL;
	gb_ex_core_messaging_type = NULL;
	gb_ex_activation_type = NULL;
	gb_ex_raw_input_manager_type = NULL;
}

static const struct nt_export_entry gb_win32k_rt_exports[] = {
	/* Real Object Manager types (data exports: POBJECT_TYPE*) */
	{ "ExTimerObjectType",                         &gb_ke_timer_type },
	{ "ExWindowStationObjectType",                 &gb_ex_window_station_type },
	{ "ExDesktopObjectType",                       &gb_ex_desktop_type },
	{ "ExCompositionObjectType",                   &gb_ex_composition_type },
	{ "ExCoreMessagingObjectType",                 &gb_ex_core_messaging_type },
	{ "ExActivationObjectType",                    &gb_ex_activation_type },
	{ "ExRawInputManagerObjectType",               &gb_ex_raw_input_manager_type },

	/* W32 SSDT & Ke* */
	{ "KeAddSystemServiceTable",                   (void *)rt_KeAddSystemServiceTable },
	{ "KeUserModeCallback",                        (void *)rt_KeUserModeCallback },
	{ "KeIsAttachedProcess",                       (void *)rt_KeIsAttachedProcess },
	{ "KeSetActualBasePriorityThread",             (void *)rt_KeSetActualBasePriorityThread },
	{ "KeSetKernelStackSwapEnable",                (void *)rt_KeSetKernelStackSwapEnable },
	{ "KeInitializeTriageDumpDataArray",           (void *)rt_KeInitializeTriageDumpDataArray },
	{ "KeAddTriageDumpDataBlock",                  (void *)rt_KeAddTriageDumpDataBlock },

	/* Kernel Extensions */
	{ "ExRegisterExtension",                       (void *)rt_ExRegisterExtension },
	{ "ExUnregisterExtension",                     (void *)rt_ExUnregisterExtension },

	/* PushLocks, FastResources, Lookaside, Interlocked Lists */

	/* Server / Host Silos */
	{ "PsGetHostSilo",                             (void *)rt_PsGetHostSilo },
	{ "PsIsHostSilo",                              (void *)rt_PsIsHostSilo },
	{ "PsGetCurrentServerSilo",                    (void *)rt_PsGetCurrentServerSilo },
	{ "PsGetEffectiveServerSilo",                  (void *)rt_PsGetCurrentServerSilo },
	{ "PsGetProcessServerSilo",                    (void *)rt_PsGetProcessServerSilo },
	{ "PsIsCurrentThreadInServerSilo",             (void *)rt_PsIsCurrentThreadInServerSilo },
	{ "PsGetServerSiloServiceSessionId",           (void *)rt_PsGetServerSiloServiceSessionId },
	{ "PsGetSiloIdentifier",                       (void *)rt_PsGetSiloIdentifier },
	{ "PsGetSiloContainerId",                      (void *)rt_PsGetSiloContainerId },
	{ "PsAttachSiloToCurrentThread",               (void *)rt_PsAttachSiloToCurrentThread },
	{ "PsDetachSiloFromCurrentThread",             (void *)rt_PsDetachSiloFromCurrentThread },
	{ "PsAllocSiloContextSlot",                    (void *)rt_PsAllocSiloContextSlot },
	{ "PsFreeSiloContextSlot",                     (void *)rt_PsFreeSiloContextSlot },
	{ "PsCreateSiloContext",                       (void *)rt_PsCreateSiloContext },
	{ "PsDereferenceSiloContext",                  (void *)rt_PsDereferenceSiloContext },
	{ "PsInsertPermanentSiloContext",              (void *)rt_PsInsertPermanentSiloContext },
	{ "PsGetPermanentSiloContext",                 (void *)rt_PsGetPermanentSiloContext },
	{ "PsReferenceSiloContext",                    (void *)rt_PsReferenceSiloContext },
	{ "PsInsertSiloContext",                       (void *)rt_PsInsertPermanentSiloContext },
	{ "PsGetSiloContext",                          (void *)rt_PsGetSiloContext },
	{ "PsRemoveSiloContext",                       (void *)rt_PsRemoveSiloContext },
	{ "PsRegisterSiloMonitor",                     (void *)rt_PsRegisterSiloMonitor },
	{ "PsStartSiloMonitor",                        (void *)rt_PsStartSiloMonitor },
	{ "PsUnregisterSiloMonitor",                   (void *)rt_PsUnregisterSiloMonitor },
	{ "PsGetSiloMonitorContextSlot",               (void *)rt_PsGetSiloMonitorContextSlot },

	/* RTL Atom Tables */
	{ "RtlCreateAtomTable",                        (void *)rt_RtlCreateAtomTable },
	{ "RtlCreateAtomTableEx",                      (void *)rt_RtlCreateAtomTableEx },
	{ "RtlDestroyAtomTable",                       (void *)rt_RtlDestroyAtomTable },
	{ "RtlAddAtomToAtomTable",                     (void *)rt_RtlAddAtomToAtomTable },
	{ "RtlAddAtomToAtomTableEx",                   (void *)rt_RtlAddAtomToAtomTableEx },
	{ "RtlLookupAtomInAtomTable",                  (void *)rt_RtlLookupAtomInAtomTable },
	{ "RtlDeleteAtomFromAtomTable",                (void *)rt_RtlDeleteAtomFromAtomTable },
	{ "RtlPinAtomInAtomTable",                     (void *)rt_RtlPinAtomInAtomTable },
	{ "RtlQueryAtomInAtomTable",                   (void *)rt_RtlQueryAtomInAtomTable },
	{ "RtlGetIntegerAtom",                         (void *)rt_RtlGetIntegerAtom },

	/* RTL Heaps, AVL Trees, RunOnce */
	{ "RtlCreateHeap",                             (void *)rt_RtlCreateHeap },
	{ "RtlDestroyHeap",                            (void *)rt_RtlDestroyHeap },
	{ "RtlAllocateHeap",                           (void *)rt_RtlAllocateHeap },
	{ "RtlFreeHeap",                               (void *)rt_RtlFreeHeap },
	{ "RtlAvlInsertNodeEx",                        (void *)rt_RtlAvlInsertNodeEx },
	{ "RtlAvlRemoveNode",                          (void *)rt_RtlAvlRemoveNode },
	{ "RtlRunOnceBeginInitialize",                 (void *)rt_RtlRunOnceBeginInitialize },
	{ "RtlRunOnceComplete",                        (void *)rt_RtlRunOnceComplete },
	{ "RtlRunOnceExecuteOnce",                     (void *)rt_RtlRunOnceExecuteOnce },

	/* Mm* System Images / Session Views & LdrRes* */
	{ "MmLoadSystemImage",                         (void *)rt_MmLoadSystemImage },
	{ "MmUnloadSystemImage",                       (void *)rt_MmUnloadSystemImage },
	{ "MmMapViewInSessionSpaceEx",                 (void *)rt_MmMapViewInSessionSpaceEx },
	{ "MmMapViewInSystemSpaceEx",                  (void *)rt_MmMapViewInSystemSpaceEx },
	{ "MmCommitSessionMappedView",                 (void *)rt_MmCommitSessionMappedView },
	{ "MmPrefetchVirtualAddresses",                (void *)rt_MmPrefetchVirtualAddresses },
	{ "RtlFindMessage",                            (void *)rt_RtlFindMessage },
	{ "LdrResFindResource",                        (void *)rt_LdrResFindResource },
	{ "LdrResSearchResource",                      (void *)rt_LdrResSearchResource },
	{ "LdrResFindResourceDirectory",               (void *)rt_LdrResFindResourceDirectory },
};

const struct gb_export_table gb_win32k_rt_export_table = GB_EXPORT_TABLE(gb_win32k_rt_exports);
