// SPDX-License-Identifier: GPL-2.0-only
/*
 * Layout-exact NT thread and process objects (_ETHREAD / _EPROCESS).
 *
 * Objects are allocated with a zeroed 0x30-byte object header in front of the
 * body, as the Windows object manager does. The body pointer is the PETHREAD
 * or PEPROCESS handed to drivers.
 *
 * Lifetime: a table reference keeps an object alive while its Linux task (or
 * thread group) exists; drivers add references through ObReferenceObject and
 * the PsLookup* routines. gb_ps_reap() drops the table reference of objects
 * whose tasks are gone. Readers find objects under RCU without locking.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/cputime.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/sched/mm.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/cred.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/delay.h>
#include <linux/workqueue.h>
#include <linux/tracepoint.h>
#include <linux/random.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "../include/glassbone_uapi.h"
#include "nt_net_exports.h"
#include "nt_peb.h"
#include "nt_ps.h"
#include "nt_etw_notify.h"
#include "nt_pause.h"
#include "nt_thread.h"
#include "nt_scheduler.h"
#include "nt_child.h"
#include "nt_info_classes.h"
#include "nt_ke.h"
#include "win_fpu.h"
#include "nt_locale.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_lock.h"
#include "nt_section.h"
#include "nt_wnf.h"
#include "nt_power_settings.h"
#include "nt_power_request.h"
#include "nt_alpc.h"
#include "nt_iocp.h"
#include "nt_job.h"
#include "nt_win32k_exports.h"
#include "nt_exports.h"
#include "driver_host.h"
#include "nt_worker.h"
#include "nt_ke_dpc.h"

/* ntkrnlmp.pdb, Windows 11 build 26300 */
const struct gb_ps_layout gb_ps_layout = {
	.kthread_size                              = 0x4c0,
	.kthread_initial_stack                     = 0x028,
	.kthread_stack_limit                       = 0x030,
	.kthread_stack_base                        = 0x038,
	.kthread_misc_flags                        = 0x074,
	.kthread_apc_state                         = 0x098,
	.kthread_teb                               = 0x0f0,
	.kthread_state                             = 0x184,
	.kthread_win32_thread                      = 0x1c8,
	.kthread_process                           = 0x220,
	.kthread_previous_mode                     = 0x232,
	.kthread_base_priority                     = 0x233,
	.kthread_priority                          = 0x0c3,
	.kthread_kernel_apc_disable                = 0x1e4,
	.kthread_special_apc_disable               = 0x1e6,
	.ethread_size                              = 0x798,
	.ethread_io_boost_count                    = 0x5e0,
	.ethread_kernel_stack_reference            = 0x5ec,
	.ethread_win32k_priority_floor             = 0x723,
	.ethread_create_time                       = 0x4c0,
	.ethread_exit_time                         = 0x4c8,
	.ethread_start_address                     = 0x4e0,
	.ethread_cid                               = 0x508,
	.ethread_win32_start_address               = 0x560,
	.ethread_thread_list_entry                 = 0x578,
	.ethread_cross_thread_flags                = 0x5a0,
	.ethread_exit_status                       = 0x5d8,
	.kprocess_thread_list_head                 = 0x030,
	.kprocess_flags                            = 0x088,
	.kprocess_base_priority                    = 0x090,
	.kprocess_freeze_count                     = 0x150,
	.eprocess_size                             = 0x840,
	.eprocess_unique_process_id                = 0x1d0,
	.eprocess_active_process_links             = 0x1d8,
	.eprocess_flags                            = 0x1f4,
	.eprocess_create_time                      = 0x1f8,
	.eprocess_token                            = 0x248,
	.eprocess_win32_process                    = 0x298,
	.eprocess_section_base_address             = 0x2b0,
	.eprocess_win32_window_station             = 0x2c8,
	.eprocess_inherited_from_unique_process_id = 0x2d0,
	.eprocess_peb                              = 0x2e0,
	.eprocess_object_table                     = 0x300,
	.eprocess_image_file_name                  = 0x338,
	.eprocess_thread_list_head                 = 0x370,
	.eprocess_active_threads                   = 0x380,
	.eprocess_exit_status                      = 0x554,
	.eprocess_exit_time                        = 0x5c0,
	.eprocess_sequence_number                  = 0x678,
	.eprocess_dxg_process                      = 0x6e0,
	.eprocess_machine                          = 0x6ec,
	.eprocess_job                              = 0x2a0,
	.eprocess_wow64_process                    = 0x310,
	.eprocess_protection                       = 0x5fa,
	.eprocess_flags3                           = 0x5fc,
	.eprocess_win32k_filter_set                = 0x6e8,
	.eprocess_mitigation_flags                 = 0x750,
	.ejob_ui_restrictions_class                = 0x220,
	.ejob_session_id                           = 0x240,
	.ejob_root_job                             = 0x520,
};

#define L gb_ps_layout

/* The Windows object header in front of every object body */
#define GB_OBJECT_HEADER_SIZE 0x30

/* KTHREAD.ApcState: ApcListHead[2] (two LIST_ENTRYs), then Process */
#define GB_APC_STATE_LIST_COUNT 2
#define GB_APC_STATE_PROCESS    0x20

/* KTHREAD.MiscFlags and ETHREAD.CrossThreadFlags bits */
#define GB_KTHREAD_MISC_SYSTEM_THREAD      BIT(10)
#define GB_KTHREAD_MISC_APC_QUEUEABLE      BIT(14)
#define GB_ETHREAD_CROSS_TERMINATED        BIT(0)
#define GB_ETHREAD_CROSS_INSERTED          BIT(1)
#define GB_ETHREAD_CROSS_IMPERSONATING     BIT(3)
#define GB_ETHREAD_CROSS_NO_HARD_ERRORS    BIT(4)

/* EPROCESS.Flags bits */
#define GB_EPROCESS_FLAG_EXITING BIT(2)

/* KTHREAD_STATE Running */
#define GB_KTHREAD_STATE_RUNNING 2

/* Normal thread and process priority */
#define GB_PS_NORMAL_PRIORITY 8

/* IMAGE_FILE_MACHINE_AMD64 */
#define GB_PS_MACHINE_AMD64 0x8664

/* Seconds between 1601-01-01 and 1970-01-01, in 100 ns units */
#define GB_PS_NT_EPOCH_BIAS_100NS 116444736000000000ULL
#define GB_PS_NS_PER_100NS        100ULL

/* Sweep dead tasks after this many object creations */
#define GB_PS_REAP_INTERVAL 64

#define GB_PS_HASH_BITS 9

/* One shot per ETHREAD. Positive counts hold the creation barrier.
 * Zero is a completed start and cannot transition back to suspended.
 */
#define GB_START_UNARMED (-1)
#define GB_START_TERMINATED (-2)
#define GB_PS_UNKNOWN_EXIT  (-1) /* gb_ps_object.linux_exit */
#define GB_MAXIMUM_SUSPEND_COUNT 127
#define GB_STATUS_SUSPEND_COUNT_EXCEEDED ((NTSTATUS)0xC000004AU)

enum gb_ps_termination {
	GB_PS_RUNNING,
	GB_PS_USER_RUNDOWN,
	GB_PS_SENDING_TERMINATION,
	GB_PS_TERMINATION_ACCEPTED,
};

struct gb_ps_term_port {
	struct gb_ps_term_port *next;
	PVOID port; /* referenced ALPC port object */
};

struct gb_ps_object {
	struct hlist_node    by_body;  /* until the object is freed */
	struct hlist_node    by_pid;   /* while its task exists */
	struct rcu_head      rcu;
	refcount_t           refs;
	struct pid          *pid;      /* NULL for the System process */
	struct gb_ps_object *process;  /* threads: the owning process, referenced */
	struct gb_ps_object *reap_next;
	bool                 is_process;
	bool                 counted;     /* in its object type */
	bool                 pid_hashed;
	enum gb_ps_termination termination;
	struct gb_ps_object *exit_next; /* held peers or exits deferred during signal submission */
	struct mm_struct    *user_mm; /* identity only, valid with the same group and exec_id */
	u32                  registered_threads; /* Windows tasks, until actual exit */
	struct mutex         user_tls_lock; /* processes: serialize loader TLS exchanges */
	struct list_head     retired_tebs;  /* processes: struct gb_ps_teb, for new threads */
	u64                  sequence;    /* threads: a later one has a higher number */
	int                  linux_exit;  /* what Linux knows about the end, as for waitpid() */
	atomic_t             end_steps;   /* threads: what is left until it is signaled, see gb_ps_thread_end_step() */
	bool                 windows_left; /* threads: win32k may still have something of it */
	bool                 torn_down;   /* processes: nothing is left but the object */
	bool                 user_thread;
	bool                 rundown_owner;
	bool                 thread_exit_pending;
	NTSTATUS             thread_exit_status;
	u64                  exec_id; /* process image generation at Ps creation */
	bool                 w32_callout_done; /* processes: W32 ProcessCallout(create) ran */
	atomic_t             window_threads; /* processes: threads that win32k has yet to clean up */
	bool                 window_counted; /* threads: is one of them */
	s8                   priority_delta; /* threads: requested offset before class clamping */
	u32                  session_id; /* processes */
	struct gb_child_session *child_session;
	union {
		wait_queue_head_t start_wait;    /* threads */
		wait_queue_head_t rundown_wait;  /* processes */
	};
	atomic_t             start_count;
	struct gb_ps_pause   pause;      /* threads */
	bool                 pausable;   /* processes */
	u32                  cookie;     /* processes: ProcessCookie */
	u8                   image_info[64]; /* SECTION_IMAGE_INFORMATION at registration */
	bool                 image_info_valid;
	char                *image_path; /* processes: full NT image path */
	WCHAR               *thread_name; /* threads: ThreadNameInformation */
	u16                  thread_name_bytes;
	const void          *activity_id; /* threads: Io{Get,Set,Clear}ActivityIdThread */
	PVOID top_level_irp; /* what its work in file systems began with */
	PVOID                primary_token; /* processes: referenced Token object, or NULL */
	PVOID                impersonation_token; /* threads: referenced Token object, or NULL */
	u32                  impersonation_level; /* threads: SECURITY_IMPERSONATION_LEVEL */
	bool                 imp_copy_on_open; /* threads */
	bool                 imp_effective_only; /* threads */
	PVOID               *tls;      /* threads: PsTls values, GB_PS_TLS_SLOTS entries */
	void                *handle_table; /* processes: the object manager's table */
	bool                 wnf_active; /* WNF names/subscriptions are not handles */
	bool                 has_job; /* processes: assigned to at least one Job object */
	bool                 ended_with_job; /* processes: a job of theirs was terminated */
	struct list_head     job_links; /* processes: links into gb_ps_job.members */
	u32                  frozen_by; /* processes: how many of these jobs are frozen */
	void                *etw_queue[2]; /* processes: struct gb_etw_queue, [1]: of the 32-bit part */
	u32                  most_threads; /* processes: at one time */
	struct gb_ps_job_usage used; /* once it has ended; threads: the times only. Before: the times that were told last */
	u64                  most_resident, most_committed; /* processes: once it has ended */
	struct work_struct   teardown; /* processes: closes the handles once the task is gone */
	struct gb_wfpu_thread wfpu;    /* threads: FPU context of Windows code */
	void                *kept_stacks; /* threads: see gb_ps_kept_stacks() */
	struct gb_ke_thread  ke;       /* threads: dispatcher state (mutants, active wait, APC) */
	PVOID                exception_port;
	u32                  exception_port_flags;
	struct gb_ps_term_port *term_ports; /* threads: NtRegisterThreadTerminatePort */
	struct gb_ps_proc_attrs attrs; /* processes: Nt{Query,Set}InformationProcess state */
	struct gb_ps_thread_attrs thread_attrs; /* threads: the same for them */
	u32                  dep_policy;
	u32                  aslr_policy;
	u32                  dynamic_code_policy;
	u32                  strict_handle_policy;
	u32                  syscall_disable_policy;
	u32                  cfg_policy;
	u32                  image_load_policy_10;
	u32                  syscall_filter_policy;
	u32                  payload_restriction_policy;
	u32                  child_process_policy;
	u32                  side_channel_policy;
	u32                  user_shadow_stack_policy;
	u32                  redirection_trust_policy;
	u32                  sehop_policy;
	u8                  *sd; /* what somebody has set as its security */
	u32                  sd_len;
	u8                   header[GB_OBJECT_HEADER_SIZE] __aligned(16);
	u8                   body[] __aligned(16);
};

static DEFINE_SPINLOCK(gb_ps_lock);
static DEFINE_HASHTABLE(gb_ps_by_body, GB_PS_HASH_BITS);
static DEFINE_HASHTABLE(gb_ps_by_tid, GB_PS_HASH_BITS);
static DEFINE_HASHTABLE(gb_ps_by_tgid, GB_PS_HASH_BITS);
static struct gb_ps_object *gb_ps_system;
static atomic_t gb_ps_created = ATOMIC_INIT(0);
static atomic64_t gb_ps_sequence = ATOMIC64_INIT(0);

POBJECT_TYPE gb_ps_process_type;
POBJECT_TYPE gb_ps_thread_type;
POBJECT_TYPE gb_ps_thread_state_change_type;
POBJECT_TYPE gb_ps_process_state_change_type;
POBJECT_TYPE gb_ps_job_type;

static DEFINE_MUTEX(gb_ps_job_lock);

struct gb_ps_job_link {
	struct list_head     job_node;
	struct list_head     proc_node;
	struct gb_ps_job    *job;
	struct gb_ps_object *proc;
};

#define GB_JOB_LIMIT_BREAKAWAY_OK        0x00000800U
#define GB_JOB_LIMIT_SILENT_BREAKAWAY_OK 0x00001000U
#define GB_JOB_LIMIT_KILL_ON_JOB_CLOSE   0x00002000U
#define GB_JOB_LIMIT_FLAGS_OFFSET        0x10
#define GB_JOB_SCHEDULING_CLASS_OFFSET   0x3C
#define GB_JOB_SCHEDULING_CLASS_DEFAULT  5U
#define GB_JOB_FILTER_DEFAULT            0x3FFEU /* a bit for each message */
#define GB_JOB_MSG_ACTIVE_PROCESS_ZERO 4ULL
#define GB_JOB_MSG_NEW_PROCESS         6ULL
#define GB_JOB_MSG_EXIT_PROCESS        7ULL
#define GB_JOB_MSG_ABNORMAL_EXIT       8ULL

static void gb_ps_job_on_process_exit(struct gb_ps_object *proc_obj);

static gfp_t gb_ps_gfp(void)
{
	return (in_atomic() || irqs_disabled()) ? GFP_ATOMIC : GFP_KERNEL;
}

static void *gb_ps_at(struct gb_ps_object *obj, u32 offset)
{
	return obj->body + offset;
}

static inline void gb_ps_write_body_token(struct gb_ps_object *obj, PVOID token)
{
	/* _EX_FAST_REF at _EPROCESS.Token: 16-byte aligned pointer, low 4 bits = fast-ref count */
	WRITE_ONCE(*(u64 *)gb_ps_at(obj, L.eprocess_token),
		   (u64)(uintptr_t)token & ~0xFULL);
}

static void gb_ps_init_list(struct gb_ps_object *obj, u32 offset)
{
	LIST_ENTRY *head = gb_ps_at(obj, offset);

	head->Flink = head;
	head->Blink = head;
}

static void gb_ps_list_insert_tail(LIST_ENTRY *head, LIST_ENTRY *entry)
{
	LIST_ENTRY *last = head->Blink;

	entry->Flink = head;
	entry->Blink = last;
	last->Flink = entry;
	head->Blink = entry;
}

static void gb_ps_list_remove(LIST_ENTRY *entry)
{
	entry->Blink->Flink = entry->Flink;
	entry->Flink->Blink = entry->Blink;
	entry->Flink = entry;
	entry->Blink = entry;
}

u64 gb_ps_nt_time_now(void)
{
	return ktime_get_real_ns() / GB_PS_NS_PER_100NS + GB_PS_NT_EPOCH_BIAS_100NS;
}

u64 gb_ps_task_start_time(struct task_struct *task)
{
	u64 age_ns = ktime_get_boottime_ns() - task->start_boottime;

	return gb_ps_nt_time_now() - age_ns / GB_PS_NS_PER_100NS;
}

static struct gb_ps_object *gb_ps_from_body(const void *body)
{
	struct gb_ps_object *obj;

	if (!body)
		return NULL;
	hash_for_each_possible_rcu(gb_ps_by_body, obj, by_body, (unsigned long)body) {
		if (obj->body == body)
			return obj;
	}
	return NULL;
}

static struct gb_ps_object *gb_ps_find_pid(bool process, struct pid *pid)
{
	struct gb_ps_object *obj;

	if (process) {
		hash_for_each_possible_rcu(gb_ps_by_tgid, obj, by_pid, (unsigned long)pid) {
			if (obj->pid == pid && READ_ONCE(obj->pid_hashed))
				return obj;
		}
	} else {
		hash_for_each_possible_rcu(gb_ps_by_tid, obj, by_pid, (unsigned long)pid) {
			if (obj->pid == pid && READ_ONCE(obj->pid_hashed))
				return obj;
		}
	}
	return NULL;
}

static void gb_ps_free_term_ports(struct gb_ps_term_port *head)
{
	while (head) {
		struct gb_ps_term_port *next = head->next;

		if (head->port)
			gb_ob_dereference(head->port);
		kfree(head);
		head = next;
	}
}

struct gb_ps_teb {
	struct list_head node;
	u64 address;
};

static void gb_ps_free_rcu(struct rcu_head *head)
{
	struct gb_ps_object *obj = container_of(head, struct gb_ps_object, rcu);
	struct gb_ps_teb *teb, *next;

	if (obj->is_process)
		list_for_each_entry_safe(teb, next, &obj->retired_tebs, node)
			kfree(teb);
	if (obj->child_session)
		gb_child_session_put(obj->child_session);
	if (obj->exception_port)
		gb_ob_dereference(obj->exception_port);
	if (obj->term_ports) {
		gb_ps_free_term_ports(obj->term_ports);
		obj->term_ports = NULL;
	}
	if (obj->primary_token)
		gb_ob_dereference(obj->primary_token);
	if (obj->impersonation_token)
		gb_ob_dereference(obj->impersonation_token);
	gb_free_properties(obj->thread_attrs.properties);
	put_pid(obj->pid);
	kfree(obj->image_path);
	kfree(obj->thread_name);
	kfree(obj->sd);
	gb_pause_free(&obj->pause);
	gb_etw_queue_put(obj->etw_queue[0]);
	gb_etw_queue_put(obj->etw_queue[1]);
	kfree(obj->tls);
	/* Process exit closed the handles (only module unload leaves entries) */
	gb_ob_free_handle_table_memory(obj->handle_table);
	gb_driver_stacks_free(obj->kept_stacks);
	kfree(obj);
}

/* From now on it is found by its address. */
static void gb_ps_publish(struct gb_ps_object *obj)
{
	hash_add_rcu(gb_ps_by_body, &obj->by_body, (unsigned long)obj->body);
	obj->counted = gb_ob_count_ps(obj->is_process ? gb_ps_process_type : gb_ps_thread_type, 1);
}

static void gb_ps_put(struct gb_ps_object *obj)
{
	struct gb_ps_object *process;
	unsigned long flags;

	if (!refcount_dec_and_test(&obj->refs))
		return;

	spin_lock_irqsave(&gb_ps_lock, flags);
	hash_del_rcu(&obj->by_body);
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	if (obj->counted)
		gb_ob_count_ps(obj->is_process ? gb_ps_process_type : gb_ps_thread_type, -1);
	process = obj->process;
	call_rcu(&obj->rcu, gb_ps_free_rcu);
	if (process)
		gb_ps_put(process);
}

static struct gb_ps_object *gb_ps_alloc(bool process)
{
	u32 body_size = process ? L.eprocess_size : L.ethread_size;
	struct gb_ps_object *obj;

	obj = kzalloc(sizeof(*obj) + body_size, gb_ps_gfp());
	if (!obj)
		return NULL;
	refcount_set(&obj->refs, 1);
	obj->is_process = process;
	obj->linux_exit = GB_PS_UNKNOWN_EXIT;
	if (process) {
		init_waitqueue_head(&obj->rundown_wait);
		mutex_init(&obj->user_tls_lock);
		INIT_LIST_HEAD(&obj->retired_tebs);
		INIT_LIST_HEAD(&obj->job_links);
		obj->cookie = get_random_u32() | 1U;
		obj->attrs.debug_flags = 1;
		obj->attrs.priority_class = 2; /* PROCESS_PRIORITY_CLASS_NORMAL */
		obj->attrs.io_priority = 2;    /* IoPriorityNormal */
		obj->attrs.execute_flags = 0x32;
		obj->attrs.page_priority = 5;
	} else {
		init_waitqueue_head(&obj->start_wait);
		gb_pause_init(&obj->pause);
		atomic_set(&obj->start_count, GB_START_UNARMED);
		atomic_set(&obj->end_steps, 1);
		gb_ke_thread_init(&obj->ke);
	}
	return obj;
}

static void gb_ps_set_image_file_name(struct gb_ps_object *proc, const char *name)
{
	char *dst = gb_ps_at(proc, L.eprocess_image_file_name);

	memset(dst, 0, GB_PS_IMAGE_FILE_NAME_LEN + 1);
	strscpy(dst, name, GB_PS_IMAGE_FILE_NAME_LEN + 1);
}

static void gb_ps_init_process_body(struct gb_ps_object *proc, u64 process_id,
				    u64 parent_id, u64 create_time, const char *name)
{
	DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)proc->body;

	hdr->Type = ProcessObject;
	gb_ps_init_list(proc, offsetof(DISPATCHER_HEADER, WaitListHead));
	gb_ps_init_list(proc, L.kprocess_thread_list_head);
	*(s8 *)gb_ps_at(proc, L.kprocess_base_priority) = GB_PS_NORMAL_PRIORITY;

	*(u64 *)gb_ps_at(proc, L.eprocess_unique_process_id) = process_id;
	gb_ps_init_list(proc, L.eprocess_active_process_links);
	*(u64 *)gb_ps_at(proc, L.eprocess_create_time) = create_time;
	*(u64 *)gb_ps_at(proc, L.eprocess_inherited_from_unique_process_id) = parent_id;
	gb_ps_set_image_file_name(proc, name);
	gb_ps_init_list(proc, L.eprocess_thread_list_head);
	*(s32 *)gb_ps_at(proc, L.eprocess_exit_status) = STATUS_PENDING;
	*(u64 *)gb_ps_at(proc, L.eprocess_sequence_number) =
		(u64)atomic64_inc_return(&gb_ps_sequence);
	*(u16 *)gb_ps_at(proc, L.eprocess_machine) = GB_PS_MACHINE_AMD64;
	proc->dep_policy = 0x01U;  /* x64 DEP permanently enabled */
	proc->aslr_policy = 0x05U; /* BottomUp + HighEntropy */
}

/*
 * What a program ended with that has not told: it crashed in a way that no handler saw, somebody killed it, or it is a program of
 * Linux.
 */
static NTSTATUS gb_ps_status_of_linux(int code)
{
	if (code == GB_PS_UNKNOWN_EXIT)
		return STATUS_UNSUCCESSFUL;
	switch (code & 0x7F) {
	case 0:
		return (code >> 8) & 0xFF;
	case SIGSEGV:
	case SIGSYS:
		return STATUS_ACCESS_VIOLATION;
	case SIGBUS:
		return (NTSTATUS)0xC0000006; /* STATUS_IN_PAGE_ERROR */
	case SIGILL:
		return (NTSTATUS)0xC000001D; /* STATUS_ILLEGAL_INSTRUCTION */
	case SIGFPE:
		return (NTSTATUS)0xC0000094; /* STATUS_INTEGER_DIVIDE_BY_ZERO */
	case SIGTRAP:
		return (NTSTATUS)0x80000003; /* STATUS_BREAKPOINT */
	case SIGABRT:
		return (NTSTATUS)0xC0000409; /* STATUS_STACK_BUFFER_OVERRUN, which abort() ends with */
	case SIGHUP:
	case SIGINT:
	case SIGTERM:
		return (NTSTATUS)0xC000013A; /* STATUS_CONTROL_C_EXIT */
	default:
		return 1; /* as when somebody ends it in the task manager */
	}
}

/* The last act: whoever waits for the process finds its files closed. */
static void gb_ps_signal_process(struct gb_ps_object *proc)
{
	unsigned long flags;
	bool settled;

	spin_lock_irqsave(&gb_ps_lock, flags);
	proc->torn_down = true;
	settled = proc->termination != GB_PS_SENDING_TERMINATION; /* else gb_ps_terminate_process() does it */
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (settled)
		gb_ke_signal_object((DISPATCHER_HEADER *)proc->body);
}

static void gb_ps_mark_process_exited(struct gb_ps_object *proc)
{
	s32 *status = gb_ps_at(proc, L.eprocess_exit_status);

	*(u32 *)gb_ps_at(proc, L.eprocess_flags) |= GB_EPROCESS_FLAG_EXITING;
	*(u64 *)gb_ps_at(proc, L.eprocess_exit_time) = gb_ps_nt_time_now();
	if (proc->termination == GB_PS_RUNNING && READ_ONCE(*status) == STATUS_PENDING)
		WRITE_ONCE(*status, gb_ps_status_of_linux(proc->linux_exit));
}

/*
 * A thread is signaled when its exit status is known and win32k has cleaned up after it, in whichever order that happens.
 * In Windows the thread does the second itself on its way out. Whoever waits for it relies on that: its windows are gone
 * then, and drivers that watch it have been told about its end. cdd.dll stopped the kernel when it was the other way round.
 */
static void gb_ps_thread_end_step(struct gb_ps_object *thread)
{
	if (!atomic_dec_and_test(&thread->end_steps))
		return;
	gb_ke_abandon_mutants((PETHREAD)thread->body);
	gb_ke_signal_object((DISPATCHER_HEADER *)thread->body);
}

static void gb_ps_mark_thread_exited(struct gb_ps_object *thread, NTSTATUS status)
{
	if (atomic_xchg(&thread->start_count, GB_START_TERMINATED) != GB_START_TERMINATED)
		wake_up_all(&thread->start_wait);
	*(s32 *)gb_ps_at(thread, L.ethread_exit_status) = status;
	*(u64 *)gb_ps_at(thread, L.ethread_exit_time) = gb_ps_nt_time_now();
	*(u32 *)gb_ps_at(thread, L.ethread_cross_thread_flags) |= GB_ETHREAD_CROSS_TERMINATED;
	gb_power_thread_wants(xchg(&thread->thread_attrs.execution_state, 0), 0);
	gb_ke_thread_exited((PETHREAD)thread->body);
	gb_ps_thread_end_step(thread);
}

static void gb_ps_maybe_reap(void)
{
	if (atomic_inc_return(&gb_ps_created) % GB_PS_REAP_INTERVAL == 0 &&
	    !in_atomic() && !irqs_disabled())
		gb_ps_reap();
}

/* Find an object by pid and take a reference, under RCU. */
static struct gb_ps_object *gb_ps_find_pid_get(bool process, struct pid *pid)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_find_pid(process, pid);
	if (obj && !refcount_inc_not_zero(&obj->refs))
		obj = NULL;
	rcu_read_unlock();
	return obj;
}

/*
 * Whether the object still stands for the program that the process runs.
 *
 * Others may know a process before it runs its program: the one that creates it opens it as soon as exec() has closed a pipe, and
 * Linux counts the exec() only after that. Until a thread has become one of Windows, the object goes along with the program.
 * After that, another program has nothing to do with it, whoever has a handle. Any context
 */
static bool gb_ps_runs_same_program(struct gb_ps_object *proc, struct task_struct *task)
{
	const u64 known = READ_ONCE(proc->exec_id), now = READ_ONCE(task->self_exec_id);

	if (likely(known == now))
		return true;
	smp_rmb(); /* a thread that becomes one of Windows after this is of that program, or of a later one */
	if (READ_ONCE(proc->user_mm))
		return false;
	return cmpxchg64(&proc->exec_id, known, now) == known;
}

/* The process object of a user thread group, created on first use; referenced. */
static struct gb_ps_object *gb_ps_user_process_get(struct task_struct *task)
{
	struct pid *tgid = task_tgid(task);
	struct pid *parent_tgid = NULL;
	struct gb_ps_object *proc, *existing, *parent_obj;
	PVOID inherited_tok = NULL;
	unsigned long flags;
	u64 parent_id;

	/* The thread-group leader can be a zombie while CSRSS workers are live.
	 * Only the last task's exit ends the process. A zombie still waiting for
	 * its Linux parent must never acquire a new, empty EPROCESS by PID.
	 */
	if (!tgid || !task->signal || !atomic_read(&task->signal->live))
		return NULL;
	proc = gb_ps_find_pid_get(true, tgid);
	if (proc) {
		gb_ps_runs_same_program(proc, task);
		return proc;
	}

	proc = gb_ps_alloc(true);
	if (!proc)
		return NULL;
	/* One reference for the table, one for the caller */
	refcount_set(&proc->refs, 2);
	proc->pid = get_pid(tgid);
	proc->exec_id = READ_ONCE(task->self_exec_id);

	rcu_read_lock();
	{
		struct task_struct *parent = rcu_dereference(task->real_parent);

		parent_id = (parent && (parent->flags & PF_KTHREAD)) ?
			    GB_PS_SYSTEM_PROCESS_ID :
			    (parent ? (u64)(uintptr_t)gb_ps_encode_cid(task_tgid_vnr(parent)) : 0);
		if (parent)
			parent_tgid = get_pid(task_tgid(parent));
	}
	rcu_read_unlock();
	gb_ps_init_process_body(proc, (u64)(uintptr_t)gb_ps_encode_cid(pid_vnr(tgid)), parent_id,
				gb_ps_task_start_time(task->group_leader), task->group_leader->comm);
	proc->session_id = GB_PS_INTERACTIVE_SESSION;
	proc->attrs.default_hard_error_mode = GB_PS_SHOWS_HARD_ERRORS;

	spin_lock_irqsave(&gb_ps_lock, flags);
	existing = gb_ps_find_pid(true, tgid);
	if (!atomic_read(&task->signal->live)) {
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		put_pid(parent_tgid);
		put_pid(proc->pid);
		kfree(proc);
		return NULL;
	}
	if (existing) {
		/* Hashed under the lock, so the table still holds its reference */
		refcount_inc(&existing->refs);
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		put_pid(parent_tgid);
		put_pid(proc->pid);
		kfree(proc);
		return existing;
	}
	if (parent_tgid) {
		parent_obj = gb_ps_find_pid(true, parent_tgid);
		/* A Unix launcher is not an NT parent. In particular, PID 1
		 * must not become the reserved System CID just by shifting.
		 */
		if (!parent_obj && parent_id != GB_PS_SYSTEM_PROCESS_ID)
			*(u64 *)gb_ps_at(proc, L.eprocess_inherited_from_unique_process_id) = 0;
		if (parent_obj)
			proc->attrs.default_hard_error_mode = READ_ONCE(parent_obj->attrs.default_hard_error_mode);
		if (parent_obj && parent_obj->primary_token) {
			inherited_tok = parent_obj->primary_token;
			gb_ob_reference(inherited_tok);
			proc->primary_token = inherited_tok;
			gb_ps_write_body_token(proc, inherited_tok);
			proc->session_id = parent_obj->session_id;
		}
	}
	proc->pid_hashed = true;
	hash_add_rcu(gb_ps_by_tgid, &proc->by_pid, (unsigned long)tgid);
	gb_ps_publish(proc);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	put_pid(parent_tgid);

	gb_ps_maybe_reap();
	return proc;
}

static void gb_ps_init_thread_body(struct gb_ps_object *thread, struct task_struct *task,
				   struct gb_ps_object *proc)
{
	DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)thread->body;
	bool system = task->flags & PF_KTHREAD;
	u64 stack_limit = (u64)(uintptr_t)task_stack_page(task);
	u64 stack_base = stack_limit + THREAD_SIZE;
	u32 misc = GB_KTHREAD_MISC_APC_QUEUEABLE;
	CLIENT_ID *cid = gb_ps_at(thread, L.ethread_cid);
	int i;

	hdr->Type = ThreadObject;
	gb_ps_init_list(thread, offsetof(DISPATCHER_HEADER, WaitListHead));
	*(u64 *)gb_ps_at(thread, L.kthread_initial_stack) = stack_base;
	*(u64 *)gb_ps_at(thread, L.kthread_stack_limit) = stack_limit;
	*(u64 *)gb_ps_at(thread, L.kthread_stack_base) = stack_base;
	if (system)
		misc |= GB_KTHREAD_MISC_SYSTEM_THREAD;
	*(u32 *)gb_ps_at(thread, L.kthread_misc_flags) = misc;
	for (i = 0; i < GB_APC_STATE_LIST_COUNT; i++)
		gb_ps_init_list(thread, L.kthread_apc_state + i * sizeof(LIST_ENTRY));
	*(void **)gb_ps_at(thread, L.kthread_apc_state + GB_APC_STATE_PROCESS) = proc->body;
	*(u8 *)gb_ps_at(thread, L.kthread_state) = GB_KTHREAD_STATE_RUNNING;
	*(void **)gb_ps_at(thread, L.kthread_process) = proc->body;
	*(s8 *)gb_ps_at(thread, L.kthread_previous_mode) = system ? KernelMode : UserMode;

	*(u64 *)gb_ps_at(thread, L.ethread_create_time) = gb_ps_task_start_time(task);
	cid->UniqueProcess = (HANDLE)(uintptr_t)
		*(u64 *)gb_ps_at(proc, L.eprocess_unique_process_id);
	cid->UniqueThread = gb_ps_encode_cid(pid_vnr(thread->pid));
	gb_ps_init_list(thread, L.ethread_thread_list_entry);
	*(u32 *)gb_ps_at(thread, L.ethread_cross_thread_flags) = GB_ETHREAD_CROSS_INSERTED;
	*(s32 *)gb_ps_at(thread, L.ethread_exit_status) = STATUS_PENDING;
}

/* The thread object of a task, created on first use; referenced. */
static struct gb_ps_object *gb_ps_thread_get_in_proc(struct task_struct *task,
						     PEPROCESS owner_proc)
{
	static u64 last_sequence;
	struct pid *tid = task_pid(task);
	struct gb_ps_object *thread, *proc, *existing;
	unsigned long flags;

	if (!tid || (READ_ONCE(task->flags) & PF_EXITING))
		return NULL;
	thread = gb_ps_find_pid_get(false, tid);
	if (thread) {
		if (!(task->flags & PF_KTHREAD))
			gb_ps_runs_same_program(thread->process, task);
		return thread;
	}

	if (owner_proc) {
		rcu_read_lock();
		proc = gb_ps_from_body(owner_proc);
		if (proc && (!proc->is_process || !refcount_inc_not_zero(&proc->refs)))
			proc = NULL;
		rcu_read_unlock();
		if (!proc)
			return NULL;
	} else if (task->flags & PF_KTHREAD) {
		proc = READ_ONCE(gb_ps_system);
		if (!proc || !refcount_inc_not_zero(&proc->refs))
			return NULL;
	} else {
		proc = gb_ps_user_process_get(task);
		if (!proc)
			return NULL;
	}
	thread = gb_ps_alloc(false);
	if (!thread) {
		gb_ps_put(proc);
		return NULL;
	}
	/* One reference for the table, one for the caller */
	refcount_set(&thread->refs, 2);
	thread->pid = get_pid(tid);
	gb_ps_init_thread_body(thread, task, proc);

	spin_lock_irqsave(&gb_ps_lock, flags);
	existing = gb_ps_find_pid(false, tid);
	if (existing || (READ_ONCE(task->flags) & PF_EXITING)) {
		if (existing)
			refcount_inc(&existing->refs);
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		put_pid(thread->pid);
		kfree(thread);
		gb_ps_put(proc);
		return existing;
	}
	/* The thread keeps the caller's process reference */
	thread->process = proc;
	/* Inherit at insertion under gb_ps_lock so a simultaneous class change
	 * either includes this thread or has already changed its default.
	 */
	*(s8 *)gb_ps_at(thread, L.kthread_base_priority) =
		*(s8 *)gb_ps_at(proc, L.kprocess_base_priority);
	*(s8 *)gb_ps_at(thread, L.kthread_priority) =
		*(s8 *)gb_ps_at(proc, L.kprocess_base_priority);
	gb_ps_list_insert_tail(gb_ps_at(proc, L.eprocess_thread_list_head),
			       gb_ps_at(thread, L.ethread_thread_list_entry));
	proc->most_threads = max(proc->most_threads, ++*(u32 *)gb_ps_at(proc, L.eprocess_active_threads));
	thread->sequence = ++last_sequence;
	thread->pid_hashed = true;
	hash_add_rcu(gb_ps_by_tid, &thread->by_pid, (unsigned long)tid);
	gb_ps_publish(thread);
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	gb_ps_maybe_reap();
	return thread;
}

static struct gb_ps_object *gb_ps_thread_get(struct task_struct *task)
{
	return gb_ps_thread_get_in_proc(task, NULL);
}

PETHREAD gb_ps_reference_thread_of_task(struct task_struct *task)
{
	struct gb_ps_object *thread = task ? gb_ps_thread_get(task) : NULL;

	return thread ? (PETHREAD)thread->body : NULL;
}

PETHREAD gb_ps_reference_thread_of_task_in_process(struct task_struct *task,
						   PEPROCESS owner_proc)
{
	struct gb_ps_object *thread =
		task ? gb_ps_thread_get_in_proc(task, owner_proc) : NULL;

	return thread ? (PETHREAD)thread->body : NULL;
}

PEPROCESS gb_ps_reference_process_of_task(struct task_struct *task)
{
	struct gb_ps_object *proc;

	if (!task)
		return NULL;
	if (task->flags & PF_KTHREAD) {
		proc = READ_ONCE(gb_ps_system);
		if (!proc || !refcount_inc_not_zero(&proc->refs))
			return NULL;
		return (PEPROCESS)proc->body;
	}
	proc = gb_ps_user_process_get(task);
	return proc ? (PEPROCESS)proc->body : NULL;
}

/*
 * The unreferenced variants: the table keeps the objects alive as long as the
 * task exists, which always holds for the calling task.
 */
PETHREAD gb_ps_thread_of_task(struct task_struct *task)
{
	PETHREAD thread = gb_ps_reference_thread_of_task(task);

	if (thread)
		gb_ps_dereference(thread);
	return thread;
}

PEPROCESS gb_ps_process_of_task(struct task_struct *task)
{
	PEPROCESS process = gb_ps_reference_process_of_task(task);

	if (process)
		gb_ps_dereference(process);
	return process;
}

/* The thread that a worker stands for, see nt_worker.h */
static PETHREAD gb_ps_stands_for(void)
{
	const struct gb_call *call = gb_call_current();

	return call ? call->thread : NULL;
}

PETHREAD gb_ps_current_thread(void)
{
	struct gb_ps_object *thread;

	if (unlikely(current->flags & PF_KTHREAD)) {
		PETHREAD aliased = gb_ps_stands_for();

		if (aliased)
			return aliased;
	}

	/* Fast path: the calling task's object exists and cannot go away under it */
	rcu_read_lock();
	thread = gb_ps_find_pid(false, task_pid(current));
	rcu_read_unlock();
	if (likely(thread)) {
		if (likely(!(current->flags & PF_KTHREAD)))
			gb_ps_runs_same_program(thread->process, current);
		return (PETHREAD)thread->body;
	}
	return gb_ps_thread_of_task(current);
}

void gb_ps_save_irql(struct gb_ps_irql_state *state)
{
	PETHREAD thread = gb_ps_current_thread();

	*state = (struct gb_ps_irql_state){ .irql = gb_irql() };
	if (thread) {
		state->apcs_disabled = READ_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_kernel_apc_disable));
		state->special_apcs_disabled = READ_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_special_apc_disable));
	}
}

void gb_ps_restore_irql(const struct gb_ps_irql_state *state)
{
	PETHREAD thread = gb_ps_current_thread();

	nt_KeLowerIrql(state->irql);
	if (thread) {
		WRITE_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_kernel_apc_disable), state->apcs_disabled);
		WRITE_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_special_apc_disable), state->special_apcs_disabled);
	}
}

struct gb_wfpu_thread *gb_ps_known_wfpu(void)
{
	struct gb_wfpu_thread *own = gb_worker_wfpu() ?: gb_dpc_wfpu();
	struct gb_ps_object *thread;

	if (own)
		return own;
	/* The object of the running thread stays until the thread ends. */
	rcu_read_lock();
	thread = gb_ps_find_pid(false, task_pid(current));
	rcu_read_unlock();
	return thread ? &thread->wfpu : NULL;
}

struct gb_wfpu_thread *gb_ps_current_wfpu(void)
{
	PETHREAD thread;

	if (unlikely(current->flags & PF_KTHREAD)) {
		struct gb_wfpu_thread *w = gb_worker_wfpu() ?: gb_dpc_wfpu();

		if (w)
			return w;
	}
	thread = gb_ps_current_thread();
	if (!thread)
		return NULL;
	return &container_of((u8 *)thread, struct gb_ps_object, body[0])->wfpu;
}

void **gb_ps_kept_stacks(PETHREAD thread)
{
	return &container_of((u8 *)thread, struct gb_ps_object, body[0])->kept_stacks;
}

struct gb_ke_thread *gb_ps_thread_ke(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return &container_of((u8 *)thread, struct gb_ps_object, body[0])->ke;
}

/* Like PsGetCurrentProcess: the process the thread is attached to */
PEPROCESS gb_ps_current_process(void)
{
	PETHREAD thread = gb_ps_current_thread();

	return thread ? gb_ps_thread_apc_process(thread) : NULL;
}

PEPROCESS gb_ps_system_process(void)
{
	return (PEPROCESS)gb_ps_system->body;
}

PETHREAD gb_ps_lookup_thread(HANDLE thread_id)
{
	pid_t nr;
	struct task_struct *task;
	struct gb_ps_object *thread;
	struct pid *pid;

	if (!gb_ps_decode_cid(thread_id, &nr))
		return NULL;
	pid = find_get_pid(nr);
	if (!pid)
		return NULL;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!task)
		return NULL;
	thread = gb_ps_thread_get(task);
	put_task_struct(task);
	return thread ? (PETHREAD)thread->body : NULL;
}

PEPROCESS gb_ps_lookup_process(HANDLE process_id)
{
	pid_t nr;
	struct task_struct *task;
	struct gb_ps_object *proc = NULL;
	struct pid *pid;

	if ((uintptr_t)process_id == GB_PS_SYSTEM_PROCESS_ID) {
		refcount_inc(&gb_ps_system->refs);
		return (PEPROCESS)gb_ps_system->body;
	}
	if (!gb_ps_decode_cid(process_id, &nr))
		return NULL;
	pid = find_get_pid(nr);
	if (!pid)
		return NULL;
	task = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (!task)
		return NULL;
	/* Linux kernel threads are part of the System process, not processes of their own */
	if (!(task->flags & PF_KTHREAD))
		proc = gb_ps_user_process_get(task);
	put_task_struct(task);
	return proc ? (PEPROCESS)proc->body : NULL;
}

bool gb_ps_is_thread(const void *object)
{
	struct gb_ps_object *obj;
	bool res;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	res = obj && !obj->is_process;
	rcu_read_unlock();
	return res;
}

bool gb_ps_is_process(const void *object)
{
	struct gb_ps_object *obj;
	bool res;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	res = obj && obj->is_process;
	rcu_read_unlock();
	return res;
}

bool gb_ps_reference(PVOID object)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	if (obj && !refcount_inc_not_zero(&obj->refs))
		obj = NULL;
	rcu_read_unlock();
	return obj != NULL;
}

bool gb_ps_dereference(PVOID object)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	rcu_read_unlock();
	if (!obj)
		return false;
	/* The caller's reference keeps the object alive until this put */
	gb_ps_put(obj);
	return true;
}

u32 gb_ps_refcount(const void *object)
{
	struct gb_ps_object *obj;
	u32 count = 0;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	if (obj)
		count = refcount_read(&obj->refs);
	rcu_read_unlock();
	return count;
}

struct task_struct *gb_ps_get_task(PVOID object)
{
	struct gb_ps_object *obj;
	struct task_struct *task = NULL;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	if (obj && obj->pid) {
		/* Prefer the caller's live mm over a dying sibling for local
		 * process operations. Never substitute a task for a thread handle. */
		if (obj->is_process && task_tgid(current) == obj->pid &&
		    READ_ONCE(current->self_exec_id) == obj->exec_id && current->mm &&
		    !(current->flags & PF_EXITING)) {
			task = current;
			get_task_struct(task);
		} else {
			task = get_pid_task(obj->pid, obj->is_process ? PIDTYPE_TGID : PIDTYPE_PID);
		}
		if (task && obj->is_process &&
		    (!READ_ONCE(task->mm) || (READ_ONCE(task->flags) & PF_EXITING))) {
			/*
			 * Multi-threaded Windows processes such as csrss.exe terminate
			 * their initial thread while worker threads stay alive; Linux
			 * keeps the leader as a zombie with mm == NULL.  Pick a live
			 * sibling thread in the same thread group that still owns mm.
			 */
			struct task_struct *t;

			for_each_thread(task, t) {
				if (task_tgid(t) == obj->pid && READ_ONCE(t->self_exec_id) == obj->exec_id &&
				    READ_ONCE(t->mm) && !(READ_ONCE(t->flags) & PF_EXITING) &&
				    refcount_inc_not_zero(&t->usage)) {
					put_task_struct(task);
					task = t;
					break;
				}
			}
		}
	}
	rcu_read_unlock();
	return task;
}

PEPROCESS gb_ps_thread_process(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PEPROCESS *)gb_ps_field(thread, L.kthread_process);
}

PEPROCESS gb_ps_thread_apc_process(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PEPROCESS *)gb_ps_field(thread, L.kthread_apc_state + GB_APC_STATE_PROCESS);
}

void gb_ps_set_thread_apc_process(PETHREAD thread, PEPROCESS process)
{
	if (thread)
		WRITE_ONCE(*(PEPROCESS *)gb_ps_field(thread, L.kthread_apc_state +
						      GB_APC_STATE_PROCESS), process);
}

HANDLE gb_ps_thread_process_id(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return ((CLIENT_ID *)gb_ps_field(thread, L.ethread_cid))->UniqueProcess;
}

HANDLE gb_ps_thread_id(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return ((CLIENT_ID *)gb_ps_field(thread, L.ethread_cid))->UniqueThread;
}

HANDLE gb_ps_process_id(PEPROCESS process)
{
	if (!process)
		return NULL;
	return (HANDLE)(uintptr_t)*(u64 *)gb_ps_field(process, L.eprocess_unique_process_id);
}

pid_t gb_ps_process_linux_tgid(PEPROCESS process)
{
	pid_t nr;

	if (!process)
		return 0;
	return gb_ps_decode_cid(gb_ps_process_id(process), &nr) ? nr : 0;
}

bool gb_ps_is_system_thread(PETHREAD thread)
{
	return thread &&
	       (*(u32 *)gb_ps_field(thread, L.kthread_misc_flags) & GB_KTHREAD_MISC_SYSTEM_THREAD);
}

KPROCESSOR_MODE gb_ps_get_previous_mode(void)
{
	PETHREAD t = gb_ps_current_thread();

	return t ? (KPROCESSOR_MODE)READ_ONCE(*(s8 *)gb_ps_field(t, L.kthread_previous_mode))
		 : KernelMode;
}

KPROCESSOR_MODE gb_ps_set_previous_mode(KPROCESSOR_MODE mode)
{
	PETHREAD t = gb_ps_current_thread();
	s8 *slot;
	KPROCESSOR_MODE prev;

	if (!t)
		return KernelMode;
	slot = (s8 *)gb_ps_field(t, L.kthread_previous_mode);
	prev = (KPROCESSOR_MODE)READ_ONCE(*slot);
	WRITE_ONCE(*slot, (s8)mode);
	return prev;
}

struct pid *gb_ps_linux_pid(PVOID object)
{
	struct gb_ps_object *obj;
	struct pid *pid;

	rcu_read_lock();
	obj = gb_ps_from_body(object);
	pid = obj ? obj->pid : NULL;
	rcu_read_unlock();
	return pid;
}

/* Whether a thread or a process has ended. A process is signaled later than that, when everything of it is gone. */
bool gb_ps_has_ended(PVOID object)
{
	DISPATCHER_HEADER *hdr = object;
	struct gb_ps_object *obj;
	bool gone = false, ended = false;

	if (!object)
		return false;
	if (READ_ONCE(hdr->SignalState) > 0)
		return true;
	rcu_read_lock();
	obj = gb_ps_from_body(object);
	if (obj && obj->pid) {
		ended = !READ_ONCE(obj->pid_hashed);
		gone = !pid_task(obj->pid, obj->is_process ? PIDTYPE_TGID : PIDTYPE_PID);
	}
	rcu_read_unlock();
	if (ended || !gone)
		return ended;
	gb_ps_reap(); /* marks its objects */
	return true;
}

void gb_ps_thread_terminated(PETHREAD thread, NTSTATUS status)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process)
		gb_ps_mark_thread_exited(obj, status);
	rcu_read_unlock();
}

/* A thread reference (or the current task) pins this object after RCU
 * lookup. Never wait or touch a user's buffer inside the read section.
 */
static struct gb_ps_object *gb_ps_start_object(PETHREAD thread)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(thread);
	if (obj && obj->is_process)
		obj = NULL;
	rcu_read_unlock();
	return obj;
}

NTSTATUS gb_ps_arm_start_suspended(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);
	char image[GLASSBONE_MAX_WIN_PATH];
	int old;

	if (!obj || obj->pid != task_pid(current) || current != current->group_leader ||
	    obj->process->pid != task_tgid(current) ||
	    !gb_nt_registered_image(current, image, sizeof(image)))
		return STATUS_INVALID_PARAMETER;
	/* Publish the image, session and token before the creator can observe
	 * a positive ThreadSuspendCount through an independently opened handle.
	 */
	old = atomic_cmpxchg(&obj->start_count, GB_START_UNARMED, 1);
	if (old == GB_START_TERMINATED)
		return STATUS_THREAD_IS_TERMINATING;
	if (old != GB_START_UNARMED)
		return STATUS_ALREADY_REGISTERED;
	wake_up_all(&obj->start_wait); /* gb_ps_await_start() */
	return STATUS_SUCCESS;
}

#define STATUS_IO_TIMEOUT ((NTSTATUS)0xC00000B5L)
#define GB_PS_START_LIMIT (300 * HZ) /* a busy machine can need well over 15 seconds to load a program */

/* For the creator of a program: until the first thread is held at its start, or has ended */
NTSTATUS gb_ps_await_start(HANDLE handle)
{
	struct gb_ps_object *obj;
	PVOID thread;
	NTSTATUS st = gb_ob_reference_by_handle(handle, gb_ps_thread_type, &thread, NULL);
	long left;

	if (!NT_SUCCESS(st))
		return st;
	obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	left = wait_event_killable_timeout(obj->start_wait, atomic_read_acquire(&obj->start_count) != GB_START_UNARMED, GB_PS_START_LIMIT);
	if (left <= 0)
		st = left ? STATUS_THREAD_IS_TERMINATING : STATUS_IO_TIMEOUT;
	else if (atomic_read(&obj->start_count) == GB_START_TERMINATED)
		st = STATUS_THREAD_IS_TERMINATING;
	gb_ob_dereference(thread);
	return st;
}

NTSTATUS gb_ps_hold_start(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);

	if (!obj || obj->pid != task_pid(current))
		return STATUS_INVALID_PARAMETER;
	return atomic_cmpxchg(&obj->start_count, GB_START_UNARMED, 1) == GB_START_UNARMED ?
		STATUS_SUCCESS : STATUS_THREAD_IS_TERMINATING;
}

void gb_ps_cancel_start(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);

	if (obj && atomic_xchg(&obj->start_count, GB_START_TERMINATED) > 0)
		wake_up_all(&obj->start_wait);
}

NTSTATUS gb_ps_wait_for_start(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);
	int rc;

	if (!obj || obj->pid != task_pid(current) ||
	    atomic_read(&obj->start_count) == GB_START_UNARMED)
		return STATUS_INVALID_PARAMETER;
	/* A resume between arm and wait is durable. No signal is consumed by
	 * the Windows thread and ordinary host signals cannot open the gate.
	 */
	rc = wait_event_killable(obj->start_wait, atomic_read_acquire(&obj->start_count) <= 0);
	if (rc || fatal_signal_pending(current)) {
		atomic_xchg(&obj->start_count, GB_START_TERMINATED);
		return STATUS_THREAD_IS_TERMINATING;
	}
	return atomic_read_acquire(&obj->start_count) == 0 ?
		STATUS_SUCCESS : STATUS_THREAD_IS_TERMINATING;
}

struct gb_ps_pause *gb_ps_pause_of(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);

	return obj ? &obj->pause : NULL;
}

bool gb_ps_waits_for_start(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);

	return obj && atomic_read(&obj->start_count) > 0;
}

bool gb_ps_end_before_start(PETHREAD thread, NTSTATUS status)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);
	unsigned long flags;

	if (!obj || atomic_read(&obj->start_count) <= 0)
		return false;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj->thread_exit_status = status;
	obj->thread_exit_pending = true;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	gb_ps_cancel_start(thread);
	return true;
}

void gb_ps_set_pausable(PEPROCESS process)
{
	WRITE_ONCE(container_of((u8 *)process, struct gb_ps_object, body[0])->pausable, true);
}

bool gb_ps_is_pausable(PEPROCESS process)
{
	return READ_ONCE(container_of((u8 *)process, struct gb_ps_object, body[0])->pausable);
}

NTSTATUS gb_ps_suspend_count(PETHREAD thread, u32 *out)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);
	int count;

	if (!obj)
		return STATUS_INVALID_HANDLE;
	if (gb_ps_has_ended(thread))
		return STATUS_THREAD_IS_TERMINATING;
	count = atomic_read_acquire(&obj->start_count);
	if (count == GB_START_TERMINATED)
		return STATUS_THREAD_IS_TERMINATING;
	*out = count > 0 ? count : gb_pause_count(thread);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_adjust_suspend_count(PETHREAD thread, bool suspend, u32 __user *previous)
{
	struct gb_ps_object *obj = gb_ps_start_object(thread);
	int old, next;

	if (!obj)
		return STATUS_INVALID_HANDLE;
	for (;;) {
		old = atomic_read_acquire(&obj->start_count);
		/* Resuming an ended thread does nothing, and says so. */
		if (old == GB_START_TERMINATED || gb_ps_has_ended(thread))
			return suspend ? STATUS_THREAD_IS_TERMINATING :
			       previous && put_user(0U, previous) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		if (old <= 0) /* it runs */
			return gb_pause_change(thread, suspend, previous);
		if (suspend && old == GB_MAXIMUM_SUSPEND_COUNT)
			return GB_STATUS_SUSPEND_COUNT_EXCEEDED;
		/* Write before committing: a bad output pointer must not start
		 * the child. Retry with the winning count if another handle raced.
		 */
		if (previous && put_user((u32)old, previous))
			return STATUS_ACCESS_VIOLATION;
		next = suspend ? old + 1 : old - 1;
		if (atomic_cmpxchg(&obj->start_count, old, next) == old)
			break;
	}
	if (!next)
		wake_up_all(&obj->start_wait);
	return STATUS_SUCCESS;
}

void gb_ps_set_current_process_image(u64 peb, u64 wow64_peb, u64 image_base, u32 image_size,
				     const char *image_name, const char *image_path)
{
	PEPROCESS process = gb_ps_current_process();
	char *dup_path = NULL;
	char *old_path = NULL;
	unsigned long flags;
	u8 info[64];
	bool valid;

	if (!process || process == gb_ps_system_process())
		return;
	valid = gb_ps_capture_image_info(image_base, image_size, info);
	*(u64 *)gb_ps_field(process, L.eprocess_peb) = peb;
	if (wow64_peb)
		*(u64 *)gb_ps_field(process, L.eprocess_wow64_process) = wow64_peb;
	*(u64 *)gb_ps_field(process, L.eprocess_section_base_address) = image_base;
	if (valid && thread_group_leader(current))
		WRITE_ONCE(*(u64 *)gb_ps_field(gb_ps_current_thread(), L.ethread_win32_start_address), gb_ps_entry_point(info));
	if (image_path && image_path[0])
		dup_path = kstrdup(image_path, GFP_KERNEL);

	spin_lock_irqsave(&gb_ps_lock, flags);
	{
		struct gb_ps_object *proc = gb_ps_from_body(process);

		if (proc) {
			proc->image_info_valid = valid;
			if (valid)
				memcpy(proc->image_info, info, sizeof(info));
			if (image_name && image_name[0])
				gb_ps_set_image_file_name(proc, image_name);
			if (dup_path) {
				old_path = proc->image_path;
				proc->image_path = dup_path;
				dup_path = NULL;
			}
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(dup_path);
	kfree(old_path);
}

/* Class 37 belongs to the process object. A retained handle remains
 * queryable after address-space teardown and never rereads another task.
 */
NTSTATUS gb_ps_fill_image_info(PEPROCESS process, void *out_64)
{
	struct gb_ps_object *proc;
	unsigned long flags;
	NTSTATUS st = STATUS_INVALID_HANDLE;

	if (!process || !out_64)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_ps_lock, flags);
	proc = gb_ps_from_body(process);
	if (proc && proc->is_process) {
		if (proc->image_info_valid) {
			memcpy(out_64, proc->image_info, sizeof(proc->image_info));
			st = STATUS_SUCCESS;
		} else {
			st = (NTSTATUS)0xc000007bU; /* STATUS_INVALID_IMAGE_FORMAT */
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

/* Windows threads explicitly join before entering ntdll. A Ps lookup can
 * also create an ETHREAD for a Linux helper, which must never count towards
 * last-thread exit or receive a rundown notification.
 */
static struct gb_ps_object *gb_ps_user_caller_locked(void)
{
	struct gb_ps_object *thread = gb_ps_find_pid(false, task_pid(current));
	struct gb_ps_object *proc;

	if (!thread || !current->mm || (current->flags & (PF_EXITING | PF_KTHREAD)))
		return NULL;
	proc = thread->process;
	if (!proc || !proc->pid_hashed || proc->pid != task_tgid(current) ||
	    proc->exec_id != READ_ONCE(current->self_exec_id) ||
	    (proc->user_mm && proc->user_mm != current->mm))
		return NULL;
	return thread;
}

/*
 * Linux shares the processor by weight, Windows by rank: in Windows a thread of a lower rank waits as long as one of a higher rank
 * wants to run. Here it gets a small part then. The search indexer and the updates (4) stay in the background, and the threads of
 * the audio engine (up to 26) are heard on a busy computer. The ranks from 16 up are not made real-time threads of Linux: one of
 * them in an endless loop would stop the computer. Any context
 */
static void gb_ps_apply_priority(struct gb_ps_object *thread)
{
	static const s8 nice[32] = {
		19, 19, 17, 15, 12, 8,  5,  2,  0,   -1,  -2,  -4,  -5,  -7,  -8,  -10,
		-11, -11, -12, -12, -13, -13, -14, -14, -15, -15, -16, -16, -17, -18, -19, -20,
	};
	struct task_struct *task;

	rcu_read_lock();
	task = thread->pid ? pid_task(thread->pid, PIDTYPE_PID) : NULL;
	/* Not for a program of Linux that only asks something */
	if (task && (thread->user_thread || (task->flags & PF_KTHREAD)))
		set_user_nice(task, nice[*(u8 *)gb_ps_at(thread, L.kthread_priority) & 31]);
	rcu_read_unlock();
}

/*
 * The fields of a TEB that Windows' kernel fills in and that no part of the loader knows about (measured on Windows 11). A
 * function for 8-bit texts turns its argument into UTF-16 in the static string: without the buffer it fails.
 */
#define GB_TEB_VERSION           0x20U
#define GB_TEB_CLIENT_ID         0x40U
#define GB_TEB_CURRENT_LOCALE    0x108U
#define GB_TEB_TXFS_CONTEXT      0x2E8U
#define GB_TEB_REAL_CLIENT_ID    0x7D8U
#define GB_TEB_STATIC_STRING     0x1258U
#define GB_TEB_STATIC_BUFFER     0x1268U
#define GB_TEB_IDEAL_PROCESSOR   0x1744U /* PROCESSOR_NUMBER: group, number, 0 */
#define GB_TEB_STATIC_CHARS      261U
#define GB_TIB_VERSION           (30U << 8)
#define GB_TXF_DEFAULT_VIEW      0xFFFEU

static NTSTATUS gb_ps_fill_teb(u64 teb, PETHREAD thread)
{
	u8 __user *to = u64_to_user_ptr(teb);
	const struct { u16 length, size; u32 pad; u64 buffer; } string = {
		.size = GB_TEB_STATIC_CHARS * sizeof(u16), .buffer = teb + GB_TEB_STATIC_BUFFER,
	};
	const u32 ideal = (u32)READ_ONCE(gb_ps_thread_attrs(thread)->ideal_processor) << 16;
	u64 id[2];

	if (copy_from_user(id, to + GB_TEB_CLIENT_ID, sizeof(id)) || copy_to_user(to + GB_TEB_REAL_CLIENT_ID, id, sizeof(id)) ||
	    copy_to_user(to + GB_TEB_STATIC_STRING, &string, sizeof(string)) ||
	    put_user(GB_TIB_VERSION, (u32 __user *)(to + GB_TEB_VERSION)) ||
	    put_user(gb_locale_user(), (u32 __user *)(to + GB_TEB_CURRENT_LOCALE)) ||
	    put_user(GB_TXF_DEFAULT_VIEW, (u32 __user *)(to + GB_TEB_TXFS_CONTEXT)) ||
	    put_user(ideal, (u32 __user *)(to + GB_TEB_IDEAL_PROCESSOR)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* The TEB shows it to threads of the same process: nobody else can write there from here. */
void gb_ps_set_ideal_processor(PETHREAD thread, u8 number)
{
	const u64 teb = READ_ONCE(*(u64 *)gb_ps_field(thread, L.kthread_teb));

	WRITE_ONCE(gb_ps_thread_attrs(thread)->ideal_processor, number);
	if (teb && gb_ps_thread_process(thread) == gb_ps_current_process())
		(void)!put_user((u32)number << 16, (u32 __user *)u64_to_user_ptr(teb + GB_TEB_IDEAL_PROCESSOR));
}

NTSTATUS gb_ps_register_user_thread(u64 teb)
{
	struct gb_ps_object *thread, *proc;
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;
	bool is_new = false;
	u8 probe;

	if (!teb || copy_from_user(&probe, (void __user *)(uintptr_t)teb, sizeof(probe)))
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ps_current_thread())
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_user_caller_locked();
	if (!thread) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	proc = thread->process;
	if (proc->termination != GB_PS_RUNNING)
		st = STATUS_PROCESS_IS_TERMINATING;
	else if (thread->thread_exit_pending)
		st = STATUS_THREAD_IS_TERMINATING;
	else if (thread->user_thread) {
		if (READ_ONCE(*(u64 *)gb_ps_at(thread, L.kthread_teb)) != teb)
			st = STATUS_INVALID_PARAMETER;
	} else {
		proc->user_mm = current->mm;
		thread->user_thread = true;
		gb_ps_apply_priority(thread); /* Linux gave it that of its creator */
		WRITE_ONCE(*(u64 *)gb_ps_at(thread, L.kthread_teb), teb);
		WRITE_ONCE(proc->registered_threads, proc->registered_threads + 1);
		is_new = true;
	}
out:
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (is_new) {
		gb_info_new_thread(gb_ps_current_thread());
		st = gb_ps_fill_teb(teb, gb_ps_current_thread());
	}
	return st;
}

/* The first thread's TEB lies among other memory of the loader and is not given out. */
void gb_ps_retire_teb(PETHREAD body)
{
	struct gb_ps_teb *teb = kzalloc(sizeof(*teb), GFP_ATOMIC);
	struct gb_ps_object *thread;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_from_body(body);
	if (teb && thread && thread->user_thread && thread->pid != thread->process->pid) {
		u64 *field = gb_ps_at(thread, L.kthread_teb);

		teb->address = READ_ONCE(*field);
		WRITE_ONCE(*field, 0);
		if (teb->address) {
			list_add_tail(&teb->node, &thread->process->retired_tebs);
			teb = NULL;
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(teb);
}

u64 gb_ps_take_teb(void)
{
	struct gb_ps_object *thread;
	struct gb_ps_teb *teb = NULL;
	unsigned long flags;
	u64 address = 0;

	if (!gb_ps_current_thread())
		return 0;
	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_find_pid(false, task_pid(current));
	if (thread && thread->process->user_mm == current->mm) {
		teb = list_first_entry_or_null(&thread->process->retired_tebs, struct gb_ps_teb, node);
		if (teb) {
			list_del(&teb->node);
			address = teb->address;
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(teb);
	return address;
}

/* No task number is resolved from the caller's ThreadData array. The held
 * ETHREAD owns the pid object and its process. A newly reused TID or an
 * exec cannot rebind an entry to a different task or address space.
 */
static bool gb_ps_tls_live_locked(struct gb_ps_object *t)
{
	struct gb_ps_object *proc = t->process;
	struct task_struct *task;

	if (!t->user_thread || !t->pid_hashed || t->thread_exit_pending ||
	    proc->termination != GB_PS_RUNNING || !proc->pid_hashed ||
	    proc->user_mm != current->mm || proc->pid != task_tgid(current) ||
	    (*(u32 *)gb_ps_at(t, L.ethread_cross_thread_flags) & GB_ETHREAD_CROSS_TERMINATED))
		return false;
	task = pid_task(t->pid, PIDTYPE_PID);
	return task && same_thread_group(task, current) &&
		!(READ_ONCE(task->flags) & (PF_KTHREAD | PF_EXITING)) &&
		READ_ONCE(task->mm) == current->mm && READ_ONCE(task->self_exec_id) == proc->exec_id;
}

static void gb_ps_tls_capture_locked(struct gb_ps_tls_thread *entry, struct gb_ps_object *t)
{
	refcount_inc(&t->refs);
	entry->thread = (PETHREAD)t->body;
	entry->tid = (uintptr_t)gb_ps_thread_id(entry->thread);
	entry->teb = READ_ONCE(*(u64 *)gb_ps_at(t, L.kthread_teb));
}

NTSTATUS gb_ps_begin_tls_update(PEPROCESS process, struct gb_ps_tls_thread **threads, u32 *count)
{
	struct gb_ps_object *proc, *caller;
	struct gb_ps_tls_thread *entries;
	unsigned long flags;
	LIST_ENTRY *head, *link;
	u32 cap, used = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (!process || process != gb_ps_thread_process(gb_ps_current_thread()) ||
	    process == gb_ps_system_process())
		return STATUS_ACCESS_DENIED;
	proc = container_of((u8 *)process, struct gb_ps_object, body[0]);
	if (mutex_lock_killable(&proc->user_tls_lock))
		return STATUS_UNSUCCESSFUL;
	cap = READ_ONCE(proc->registered_threads);
	if (!cap || cap > 65536) {
		st = !cap ? STATUS_ACCESS_DENIED : STATUS_INSUFFICIENT_RESOURCES;
		goto unlock;
	}
	entries = kvmalloc_array(cap, sizeof(*entries), GFP_KERNEL_ACCOUNT);
	if (!entries) {
		st = STATUS_NO_MEMORY;
		goto unlock;
	}
	rcu_read_lock();
	spin_lock_irqsave(&gb_ps_lock, flags);
	caller = gb_ps_user_caller_locked();
	if (!caller || !caller->user_thread || caller->process != proc)
		st = STATUS_ACCESS_DENIED;
	else if (!gb_ps_tls_live_locked(caller))
		st = proc->termination == GB_PS_RUNNING ?
			STATUS_THREAD_IS_TERMINATING : STATUS_PROCESS_IS_TERMINATING;
	else {
		/* The calling loader is already initialized. Newly registered
		 * workers may still be waiting to run their TLS initialization.
		 */
		gb_ps_tls_capture_locked(&entries[used++], caller);
		head = gb_ps_at(proc, L.eprocess_thread_list_head);
		for (link = head->Flink; link != head && used < cap; link = link->Flink) {
			u8 *body = (u8 *)link - L.ethread_thread_list_entry;
			struct gb_ps_object *t = container_of(body, struct gb_ps_object, body[0]);

			if (t != caller && gb_ps_tls_live_locked(t))
				gb_ps_tls_capture_locked(&entries[used++], t);
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	rcu_read_unlock();
	if (!NT_SUCCESS(st)) {
		kvfree(entries);
		goto unlock;
	}
	*threads = entries;
	*count = used;
	return STATUS_SUCCESS;
unlock:
	mutex_unlock(&proc->user_tls_lock);
	return st;
}

bool gb_ps_tls_thread_live(const struct gb_ps_tls_thread *entry)
{
	struct gb_ps_object *t = container_of((u8 *)entry->thread, struct gb_ps_object, body[0]);
	unsigned long flags;
	bool live;

	rcu_read_lock();
	spin_lock_irqsave(&gb_ps_lock, flags);
	live = gb_ps_tls_live_locked(t) &&
		READ_ONCE(*(u64 *)gb_ps_at(t, L.kthread_teb)) == entry->teb;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	rcu_read_unlock();
	return live;
}

void gb_ps_end_tls_update(PEPROCESS process, struct gb_ps_tls_thread *threads, u32 count)
{
	struct gb_ps_object *proc = container_of((u8 *)process, struct gb_ps_object, body[0]);

	mutex_unlock(&proc->user_tls_lock);
	while (count)
		gb_ps_dereference(threads[--count].thread);
	kvfree(threads);
}

/* Caller holds gb_ps_lock. When taking a snapshot for rundown the gate
 * is closed under this same lock. No allocation or signal delivery here.
 */
static bool gb_ps_other_users_locked(struct gb_ps_object *caller,
				     struct gb_ps_object **peers)
{
	LIST_ENTRY *head = gb_ps_at(caller->process, L.eprocess_thread_list_head);
	LIST_ENTRY *entry;

	for (entry = head->Flink; entry != head; entry = entry->Flink) {
		u8 *body = (u8 *)entry - L.ethread_thread_list_entry;
		struct gb_ps_object *t = container_of(body, struct gb_ps_object, body[0]);

		if (t == caller || !t->user_thread || t->thread_exit_pending)
			continue;
		if (!peers)
			return true;
		refcount_inc(&t->refs);
		t->exit_next = *peers;
		*peers = t;
	}
	return peers && *peers;
}

/* Tells the peers that they end now, with the status of the process. Each does it itself, as soon as it is out of the loader. */
static void gb_ps_end_peers(struct gb_ps_object *peers, NTSTATUS status)
{
	while (peers) {
		struct gb_ps_object *t = peers;

		peers = t->exit_next;
		t->exit_next = NULL;
		gb_pause_end((PETHREAD)t->body, status);
		gb_ps_put(t);
	}
}

#define GB_PS_RUNDOWN_STEP_MS  50U
#define GB_PS_RUNDOWN_LIMIT_MS 10000U /* Windows waits for ever, for example for a driver */

static struct gb_ps_object *gb_ps_collect_peers(struct gb_ps_object *caller)
{
	struct gb_ps_object *peers = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	gb_ps_other_users_locked(caller, &peers);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return peers;
}

static void gb_ps_report_peers(struct gb_ps_object *peers)
{
	while (peers) {
		struct gb_ps_object *t = peers;

		peers = t->exit_next;
		t->exit_next = NULL;
		pr_warn("glassbone: thread %u of %s does not end with its process\n", (u32)(uintptr_t)gb_ps_thread_id((PETHREAD)t->body),
			current->comm);
		gb_ps_put(t);
	}
}

NTSTATUS gb_ps_wait_for_rundown(void)
{
	struct gb_ps_object *thread, *proc;
	unsigned long flags;
	u32 waited;
	long rc;

	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_user_caller_locked();
	if (!thread || !thread->rundown_owner ||
	    thread->process->termination != GB_PS_USER_RUNDOWN) {
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		return STATUS_ACCESS_DENIED;
	}
	proc = thread->process;
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	/* The current ETHREAD pins its process. Wait without any Ps or exec locks. */
	for (waited = 0; waited < GB_PS_RUNDOWN_LIMIT_MS; waited += GB_PS_RUNDOWN_STEP_MS) {
		rc = wait_event_killable_timeout(proc->rundown_wait, READ_ONCE(proc->registered_threads) <= 1,
						 msecs_to_jiffies(GB_PS_RUNDOWN_STEP_MS));
		if (rc < 0)
			return STATUS_UNSUCCESSFUL;
		if (rc)
			return STATUS_SUCCESS;
		/* Again: a wake-up right before a thread sleeps is lost. */
		gb_ps_end_peers(gb_ps_collect_peers(thread), READ_ONCE(*(s32 *)gb_ps_at(proc, L.eprocess_exit_status)));
	}
	gb_ps_reap();
	if (READ_ONCE(proc->registered_threads) <= 1)
		return STATUS_SUCCESS;
	gb_ps_report_peers(gb_ps_collect_peers(thread));
	return STATUS_TIMEOUT;
}

#define GB_STATUS_CANT_TERMINATE_SELF ((NTSTATUS)0xc00000dbU)

NTSTATUS gb_ps_terminate_self(enum gb_ps_exit_request request, NTSTATUS *status, u32 *action)
{
	struct gb_ps_object *thread, *proc, *peers = NULL;
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;
	s32 *process_status;

	if (!current->mm || (current->flags & PF_KTHREAD))
		return STATUS_ACCESS_DENIED;
	if (down_read_killable(&current->signal->exec_update_lock))
		return STATUS_UNSUCCESSFUL;
	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_user_caller_locked();
	if (!thread || !thread->user_thread) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	proc = thread->process;
	process_status = gb_ps_at(proc, L.eprocess_exit_status);
	if (thread->thread_exit_pending) {
		st = STATUS_THREAD_IS_TERMINATING;
		goto out;
	}
	if (proc->termination != GB_PS_RUNNING &&
	    !(proc->termination == GB_PS_USER_RUNDOWN && thread->rundown_owner)) {
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	if (request == GB_PS_EXIT_THREAD || request == GB_PS_EXIT_THREAD_IMPLICIT) {
		/* Excluding already committed threads also serializes two
		 * simultaneous last-thread exit requests.
		 */
		if (proc->termination == GB_PS_RUNNING && gb_ps_other_users_locked(thread, NULL)) {
			thread->thread_exit_status = *status;
			thread->thread_exit_pending = true;
			*action = GB_TERMINATE_EXIT_THREAD;
			goto out;
		}
		if (request == GB_PS_EXIT_THREAD_IMPLICIT) {
			st = GB_STATUS_CANT_TERMINATE_SELF;
			goto out;
		}
	}

	/* The first accepted request owns the full NTSTATUS, including 0x103,
	 * unless the process then ends itself by its handle.
	 * Only the initial NULL process call returns for user DLL shutdown.
	 * The dispatcher object stays unsignaled until actual group exit.
	 */
	if (proc->termination == GB_PS_USER_RUNDOWN && request != GB_PS_EXIT_PROCESS) {
		*status = READ_ONCE(*process_status);
	} else {
		WRITE_ONCE(*process_status, *status);
		if (request == GB_PS_EXIT_PROCESS_IMPLICIT) {
			WRITE_ONCE(proc->termination, GB_PS_USER_RUNDOWN);
			thread->rundown_owner = true;
			gb_ps_other_users_locked(thread, &peers);
			*action = GB_TERMINATE_DRAIN_PEERS;
			goto out;
		}
	}
	WRITE_ONCE(proc->termination, GB_PS_TERMINATION_ACCEPTED);
	*action = GB_TERMINATE_EXIT_GROUP;
out:
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	up_read(&current->signal->exec_update_lock);
	gb_ps_end_peers(peers, *status);
	return st;
}

/*
 * A process that has ended its other threads (NtTerminateProcess without a handle) goes on: its last thread cleans up, with all the calls
 * it had before, and others can read its memory or end it.
 */
static bool gb_ps_still_works(const struct gb_ps_object *process)
{
	const enum gb_ps_termination state = READ_ONCE(process->termination);

	return state == GB_PS_RUNNING || state == GB_PS_USER_RUNDOWN;
}

/* Ps lookups can materialize Linux tasks for enumeration. A handle to one
 * of those objects alone cannot authorize access to the host process. Hold
 * exec_update_lock while checking the image and while using the target.
 */
static NTSTATUS gb_ps_check_target(struct gb_ps_vm_target *target)
{
	struct task_struct *task = target->task;
	struct gb_ps_object *obj = target->owner;

	if (!READ_ONCE(obj->pid_hashed) || !gb_ps_still_works(obj) ||
	    (READ_ONCE(task->flags) & PF_EXITING) || READ_ONCE(task->mm) != target->mm ||
	    task_tgid(task) != obj->pid)
		return STATUS_PROCESS_IS_TERMINATING;
	return gb_ps_runs_same_program(obj, task) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

/* A driver may end every program of Windows, and nothing else that runs in Linux. */
static NTSTATUS gb_ps_validate_for_driver(struct gb_ps_vm_target *target)
{
	char image[GLASSBONE_MAX_WIN_PATH];
	NTSTATUS st = gb_ps_check_target(target);

	if (NT_SUCCESS(st) && !gb_nt_registered_image(target->task, image, sizeof(image)))
		st = STATUS_ACCESS_DENIED;
	return st;
}

static NTSTATUS gb_ps_validate_user_target(struct gb_ps_vm_target *target, bool allow_self)
{
	struct task_struct *task = target->task, *parent;
	struct gb_ps_object *obj = target->owner;
	char image[GLASSBONE_MAX_WIN_PATH];
	const struct cred *cred;
	bool compatible, direct, everybody;
	NTSTATUS st = gb_ps_check_target(target);

	if (!NT_SUCCESS(st))
		return st;
	if (same_thread_group(task, current) || target->mm == current->mm)
		return allow_self && target->mm == current->mm && same_thread_group(task, current) &&
		       (PEPROCESS)obj->body == gb_ps_thread_process(gb_ps_current_thread()) ?
			STATUS_SUCCESS : STATUS_ACCESS_DENIED;

	rcu_read_lock();
	cred = __task_cred(task);
	compatible = cred->user_ns == current_user_ns() && uid_eq(cred->uid, current_uid()) &&
		     uid_eq(cred->euid, current_euid()) && uid_eq(cred->suid, current_suid()) &&
		     gid_eq(cred->gid, current_gid()) && gid_eq(cred->egid, current_egid()) &&
		     gid_eq(cred->sgid, current_sgid());
	/* The services of Windows are root's. They look after the programs of every user. */
	everybody = ns_capable_noaudit(cred->user_ns, CAP_SYS_PTRACE);
	parent = rcu_dereference(task->real_parent);
	direct = parent && same_thread_group(parent, current) &&
		 READ_ONCE(task->parent_exec_id) == READ_ONCE(current->self_exec_id) &&
		 obj->exec_id == READ_ONCE(current->self_exec_id);
	rcu_read_unlock();
	return (compatible || everybody) && (direct || gb_nt_registered_image(task, image, sizeof(image))) ?
		STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

void gb_ps_put_vm_target(struct gb_ps_vm_target *target)
{
	if (target->mm)
		mmput(target->mm);
	if (target->task)
		put_task_struct(target->task);
}

/* @to_end: for the end of the process, which drivers can ask for as well. They run on threads of the kernel. */
static NTSTATUS gb_ps_lock_user_target(PEPROCESS process, struct gb_ps_vm_target *target, bool to_end)
{
	const bool is_kernel = current->flags & PF_KTHREAD;
	struct task_struct *task;
	NTSTATUS st;

	if (!process || process == gb_ps_system_process() || (is_kernel ? !to_end : !current->mm))
		return STATUS_ACCESS_DENIED;
	rcu_read_lock();
	target->owner = gb_ps_from_body(process);
	rcu_read_unlock();
	if (!target->owner || !target->owner->is_process || !target->owner->pid)
		return STATUS_INVALID_HANDLE;
	task = gb_ps_get_task(process);
	if (!task)
		return STATUS_PROCESS_IS_TERMINATING;
	if (down_read_killable(&task->signal->exec_update_lock)) {
		put_task_struct(task);
		return STATUS_UNSUCCESSFUL;
	}
	target->task = task;
	target->mm = get_task_mm(task);
	if (!target->mm)
		st = STATUS_PROCESS_IS_TERMINATING;
	else
		st = is_kernel ? gb_ps_validate_for_driver(target) : gb_ps_validate_user_target(target, !to_end);
	if (!NT_SUCCESS(st)) {
		up_read(&task->signal->exec_update_lock);
		gb_ps_put_vm_target(target);
	}
	return st;
}

NTSTATUS gb_ps_get_vm_target(PEPROCESS process, struct gb_ps_vm_target *target)
{
	NTSTATUS st = gb_ps_lock_user_target(process, target, false);

	if (NT_SUCCESS(st))
		up_read(&target->task->signal->exec_update_lock);
	return st;
}

int gb_ps_access_vm_target(struct gb_ps_vm_target *target,
			   unsigned long addr, void *buf, int bytes, bool write)
{
	struct task_struct *task = target->task;
	int copied = 0;

	/* access_process_vm resolves task->mm internally. Prevent a concurrent
	 * exec from switching it between the identity check and that lookup.
	 * No locks span a caller-side copy or another iteration of the loop.
	 */
	if (down_read_killable(&task->signal->exec_update_lock))
		return 0;
	if (NT_SUCCESS(gb_ps_validate_user_target(target, true)))
		copied = access_process_vm(task, addr, buf, bytes, write ? FOLL_WRITE : 0);
	up_read(&task->signal->exec_update_lock);
	return copied;
}

bool gb_ps_write_memory(struct mm_struct *mm, u64 address, const void *from, size_t length)
{
	if (!mm) {
		memcpy((void *)(uintptr_t)address, from, length);
		return true;
	}
	if (current->mm == mm)
		return !copy_to_user(u64_to_user_ptr(address), from, length);
	if (!mmget_not_zero(mm))
		return false;
	while (length) {
		const size_t at = offset_in_page(address), part = min_t(size_t, length, PAGE_SIZE - at);
		struct page *page = NULL;
		int locked = 1;
		long got;

		mmap_read_lock(mm);
		got = get_user_pages_remote(mm, address - at, 1, FOLL_WRITE, &page,
					    &locked);
		if (locked)
			mmap_read_unlock(mm);
		if (got != 1)
			break;
		memcpy_to_page(page, at, from, part);
		set_page_dirty_lock(page);
		put_page(page);
		address += part;
		from += part;
		length -= part;
	}
	mmput(mm);
	return !length;
}

NTSTATUS gb_ps_terminate_process(PEPROCESS process, NTSTATUS exit_status)
{
	struct gb_ps_vm_target target;
	struct gb_ps_object *obj, *deferred, *t;
	enum gb_ps_termination before;
	unsigned long flags;
	bool torn_down;
	NTSTATUS st;
	int rc;

	st = gb_ps_lock_user_target(process, &target, true);
	if (!NT_SUCCESS(st))
		return st;
	obj = target.owner;
	/* Exit notification can run before kill_pid returns. Reserve the
	 * request without exposing an unaccepted exit status to queries.
	 */
	spin_lock_irqsave(&gb_ps_lock, flags);
	before = obj->termination;
	if (!obj->pid_hashed || !gb_ps_still_works(obj)) {
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	WRITE_ONCE(obj->termination, GB_PS_SENDING_TERMINATION);
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	/* Retained struct pid, ordinary Linux signal permissions for programs. */
	rc = kill_pid(obj->pid, SIGKILL, (current->flags & PF_KTHREAD) ? 1 : 0);
	spin_lock_irqsave(&gb_ps_lock, flags);
	if (rc) {
		WRITE_ONCE(obj->termination, before);
		st = rc == -ESRCH ? STATUS_PROCESS_IS_TERMINATING : STATUS_ACCESS_DENIED;
	} else {
		WRITE_ONCE(*(s32 *)gb_ps_at(obj, L.eprocess_exit_status), exit_status);
		WRITE_ONCE(obj->termination, GB_PS_TERMINATION_ACCEPTED);
	}
	/* An exit probe may have run while Linux was accepting the request.
	 * Complete those thread exits before publishing the process result.
	 */
	deferred = obj->exit_next;
	obj->exit_next = NULL;
	for (t = deferred; t; t = t->exit_next)
		gb_ps_mark_thread_exited(t, rc ? gb_ps_status_of_linux(t->linux_exit) : exit_status);
	if (rc && !obj->pid_hashed)
		WRITE_ONCE(*(s32 *)gb_ps_at(obj, L.eprocess_exit_status), gb_ps_status_of_linux(obj->linux_exit));
	torn_down = obj->torn_down;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (torn_down)
		gb_ke_signal_object((DISPATCHER_HEADER *)obj->body);
	while (deferred) {
		t = deferred;
		deferred = t->exit_next;
		gb_ps_put(t);
	}
out:
	up_read(&target.task->signal->exec_update_lock);
	gb_ps_put_vm_target(&target);
	return st;
}

u32 gb_ps_process_cookie(PEPROCESS process)
{
	struct gb_ps_object *obj;
	u32 cookie = 1;

	rcu_read_lock();
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process)
		cookie = obj->cookie;
	rcu_read_unlock();
	return cookie;
}

/* Preserve relative thread priorities across class changes, including deltas
 * clipped by the old class. Explicit current-priority overrides stay intact.
 */
static void gb_ps_rebase_thread_locked(struct gb_ps_object *thread, int base, bool reset)
{
	s8 *old = gb_ps_at(thread, L.kthread_base_priority);
	s8 *priority = gb_ps_at(thread, L.kthread_priority);
	int next = base + thread->priority_delta;

	next = base >= 16 ? clamp(next, 16, 31) : clamp(next, 1, 15);
	if (reset || READ_ONCE(*priority) == READ_ONCE(*old))
		WRITE_ONCE(*priority, (s8)next);
	WRITE_ONCE(*old, (s8)next);
	gb_ps_apply_priority(thread);
}

void gb_ps_set_priority(PETHREAD thread, s32 base, s32 priority)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);

	if (base >= 0)
		WRITE_ONCE(*(s8 *)gb_ps_at(obj, L.kthread_base_priority), (s8)base);
	WRITE_ONCE(*(s8 *)gb_ps_at(obj, L.kthread_priority), (s8)priority);
	gb_ps_apply_priority(obj);
}

static void gb_ps_rebase_process_locked(struct gb_ps_object *proc, s8 base)
{
	LIST_ENTRY *head = gb_ps_at(proc, L.eprocess_thread_list_head);
	LIST_ENTRY *entry;
	s8 *old = gb_ps_at(proc, L.kprocess_base_priority);

	if (*old == base)
		return;
	WRITE_ONCE(*old, base);
	for (entry = head->Flink; entry != head; entry = entry->Flink) {
		u8 *body = (u8 *)entry - L.ethread_thread_list_entry;
		struct gb_ps_object *thread = container_of(body, struct gb_ps_object, body[0]);

		gb_ps_rebase_thread_locked(thread, base, false);
	}
}

NTSTATUS gb_ps_set_thread_priority_delta(PETHREAD thread, s32 delta, s32 *previous)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	NTSTATUS st = STATUS_THREAD_IS_TERMINATING;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process && obj->pid_hashed && obj->process) {
		int base = *(s8 *)gb_ps_at(obj->process, L.kprocess_base_priority);

		if (previous) {
			int old = *(s8 *)gb_ps_at(obj, L.kthread_base_priority);

			*previous = abs(obj->priority_delta) == 16 ? obj->priority_delta : old - base;
		}
		obj->priority_delta = clamp_t(s32, delta, -16, 16);
		gb_ps_rebase_thread_locked(obj, base, true);
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

/* By how much a thread is above or below its process. 16 and -16 stand for the end of the range. */
s32 gb_ps_thread_priority_delta(PETHREAD thread)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	unsigned long flags;
	s32 delta;

	spin_lock_irqsave(&gb_ps_lock, flags);
	delta = obj->priority_delta;
	if (abs(delta) != 16)
		delta = *(s8 *)gb_ps_at(obj, L.kthread_base_priority) - *(s8 *)gb_ps_at(obj->process, L.kprocess_base_priority);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return delta;
}

u8 gb_ps_get_priority_info(PEPROCESS process, u8 *foreground)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	u8 priority_class = 0;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process) {
		priority_class = obj->attrs.priority_class;
		if (foreground)
			*foreground = obj->attrs.foreground;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return priority_class;
}

u8 gb_ps_get_priority_class(PEPROCESS process)
{
	return gb_ps_get_priority_info(process, NULL);
}

static bool gb_ps_priority_target_live(struct gb_ps_object *obj)
{
	return obj && obj->is_process && (obj->pid_hashed || obj == gb_ps_system) &&
	       !READ_ONCE(((DISPATCHER_HEADER *)obj->body)->SignalState);
}

NTSTATUS gb_ps_set_priority_info(PEPROCESS process, u16 valid, u8 priority_class, u8 foreground)
{
	/* NT class indices: unknown, idle, normal, high, realtime, below/above normal. */
	static const s8 bases[] = { 0, 4, 8, 13, 24, 6, 10 };
	struct gb_ps_object *obj;
	unsigned long flags;
	NTSTATUS st = STATUS_PROCESS_IS_TERMINATING;

	if (!valid || (valid & ~(GB_PS_PRIORITY_CLASS_VALID | GB_PS_PRIORITY_FOREGROUND_VALID)))
		return STATUS_INVALID_PARAMETER;
	if ((valid & GB_PS_PRIORITY_CLASS_VALID) &&
	    (!priority_class || priority_class >= ARRAY_SIZE(bases)))
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (gb_ps_priority_target_live(obj)) {
		if (valid & GB_PS_PRIORITY_CLASS_VALID) {
			obj->attrs.priority_class = priority_class;
			gb_ps_rebase_process_locked(obj, bases[priority_class]);
		}
		if (valid & GB_PS_PRIORITY_FOREGROUND_VALID)
			obj->attrs.foreground = !!foreground;
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

void gb_ps_set_priority_class(PEPROCESS process, u8 priority_class)
{
	gb_ps_set_priority_info(process, GB_PS_PRIORITY_CLASS_VALID, priority_class, 0);
}

NTSTATUS gb_ps_set_base_priority(PEPROCESS process, s32 base, bool may_raise)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	NTSTATUS st = STATUS_PROCESS_IS_TERMINATING;

	if (base < 0) /* ProcessBasePriority also encodes a memory priority request. */
		return STATUS_NOT_SUPPORTED;
	if (base < 1 || base > 31)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (gb_ps_priority_target_live(obj)) {
		if (!may_raise && base > *(s8 *)gb_ps_at(obj, L.kprocess_base_priority)) {
			st = STATUS_PRIVILEGE_NOT_HELD;
		} else {
			gb_ps_rebase_process_locked(obj, (s8)base);
			st = STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

struct gb_ps_thread_attrs *gb_ps_thread_attrs(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_from_body(thread);

	return obj && !obj->is_process ? &obj->thread_attrs : NULL;
}

struct gb_ps_proc_attrs *gb_ps_process_attrs(PEPROCESS process)
{
	struct gb_ps_object *obj;

	if (!process)
		return NULL;
	obj = gb_ps_from_body(process);
	if (!obj || !obj->is_process)
		return NULL;
	return &obj->attrs;
}

/* Windows processes query and tighten these process mitigation policies with
 * ProcessMitigationPolicy (52). Both Nt and driver Zw queries read the same
 * per-process state. Enabled restriction bits are monotonic and cannot be
 * cleared once set.
 */
#define GB_DEP_POLICY                     0U
#define GB_ASLR_POLICY                    1U
#define GB_DYNAMIC_CODE_POLICY            2U
#define GB_STRICT_HANDLE_POLICY           3U
#define GB_SYSCALL_DISABLE_POLICY         4U
#define GB_EXTENSION_POINT_DISABLE_POLICY 6U
#define GB_CFG_POLICY                     7U
#define GB_SIGNATURE_POLICY               8U
#define GB_IMAGE_LOAD_POLICY              9U
#define GB_IMAGE_LOAD_POLICY_10           10U
#define GB_SYSCALL_FILTER_POLICY          11U
#define GB_PAYLOAD_RESTRICTION_POLICY     12U
#define GB_CHILD_PROCESS_POLICY           13U
#define GB_SIDE_CHANNEL_POLICY            14U
#define GB_USER_SHADOW_STACK_POLICY       15U
#define GB_REDIRECTION_TRUST_POLICY       16U
#define GB_SEHOP_POLICY                   18U

#define GB_DEP_VALID_MASK                 0x03U
#define GB_ASLR_VALID_MASK                0x0FU
#define GB_DYNAMIC_CODE_VALID_MASK        0x0FU
#define GB_STRICT_HANDLE_VALID_MASK       0x03U
#define GB_SYSCALL_DISABLE_VALID_MASK     0x0FU
#define GB_EXTENSION_POINT_VALID_MASK     0x01U
#define GB_CFG_VALID_MASK                 0x0FU
#define GB_SIGNATURE_POLICY_VALID_MASK    0x1FU
#define GB_IMAGE_LOAD_POLICY_VALID_MASK   0x1FU
#define GB_SYSCALL_FILTER_VALID_MASK      0x0FU
#define GB_PAYLOAD_RESTRICTION_VALID_MASK 0xFFFU
#define GB_CHILD_PROCESS_VALID_MASK       0x07U
#define GB_SIDE_CHANNEL_VALID_MASK        0x3FU
#define GB_USER_SHADOW_STACK_VALID_MASK   0x3FFU
#define GB_REDIRECTION_TRUST_VALID_MASK   0x03U
#define GB_SEHOP_VALID_MASK               0x01U

static u32 *gb_ps_mitigation_slot(struct gb_ps_object *obj, u32 policy,
				  u32 *valid_mask)
{
	switch (policy) {
	case GB_DEP_POLICY:
		if (valid_mask)
			*valid_mask = GB_DEP_VALID_MASK;
		return &obj->dep_policy;
	case GB_ASLR_POLICY:
		if (valid_mask)
			*valid_mask = GB_ASLR_VALID_MASK;
		return &obj->aslr_policy;
	case GB_DYNAMIC_CODE_POLICY:
		if (valid_mask)
			*valid_mask = GB_DYNAMIC_CODE_VALID_MASK;
		return &obj->dynamic_code_policy;
	case GB_STRICT_HANDLE_POLICY:
		if (valid_mask)
			*valid_mask = GB_STRICT_HANDLE_VALID_MASK;
		return &obj->strict_handle_policy;
	case GB_SYSCALL_DISABLE_POLICY:
		if (valid_mask)
			*valid_mask = GB_SYSCALL_DISABLE_VALID_MASK;
		return &obj->syscall_disable_policy;
	case GB_EXTENSION_POINT_DISABLE_POLICY:
		if (valid_mask)
			*valid_mask = GB_EXTENSION_POINT_VALID_MASK;
		return &obj->attrs.extension_points_disabled;
	case GB_CFG_POLICY:
		if (valid_mask)
			*valid_mask = GB_CFG_VALID_MASK;
		return &obj->cfg_policy;
	case GB_SIGNATURE_POLICY:
		if (valid_mask)
			*valid_mask = GB_SIGNATURE_POLICY_VALID_MASK;
		return &obj->attrs.signature_policy;
	case GB_IMAGE_LOAD_POLICY:
		if (valid_mask)
			*valid_mask = GB_IMAGE_LOAD_POLICY_VALID_MASK;
		return &obj->attrs.image_load_policy;
	case GB_IMAGE_LOAD_POLICY_10:
		if (valid_mask)
			*valid_mask = GB_IMAGE_LOAD_POLICY_VALID_MASK;
		return &obj->image_load_policy_10;
	case GB_SYSCALL_FILTER_POLICY:
		if (valid_mask)
			*valid_mask = GB_SYSCALL_FILTER_VALID_MASK;
		return &obj->syscall_filter_policy;
	case GB_PAYLOAD_RESTRICTION_POLICY:
		if (valid_mask)
			*valid_mask = GB_PAYLOAD_RESTRICTION_VALID_MASK;
		return &obj->payload_restriction_policy;
	case GB_CHILD_PROCESS_POLICY:
		if (valid_mask)
			*valid_mask = GB_CHILD_PROCESS_VALID_MASK;
		return &obj->child_process_policy;
	case GB_SIDE_CHANNEL_POLICY:
		if (valid_mask)
			*valid_mask = GB_SIDE_CHANNEL_VALID_MASK;
		return &obj->side_channel_policy;
	case GB_USER_SHADOW_STACK_POLICY:
		if (valid_mask)
			*valid_mask = GB_USER_SHADOW_STACK_VALID_MASK;
		return &obj->user_shadow_stack_policy;
	case GB_REDIRECTION_TRUST_POLICY:
		if (valid_mask)
			*valid_mask = GB_REDIRECTION_TRUST_VALID_MASK;
		return &obj->redirection_trust_policy;
	case GB_SEHOP_POLICY:
		if (valid_mask)
			*valid_mask = GB_SEHOP_VALID_MASK;
		return &obj->sehop_policy;
	default:
		return NULL;
	}
}

NTSTATUS gb_ps_query_mitigation(PEPROCESS process, u32 policy, u32 *flags)
{
	struct gb_ps_object *obj = gb_ps_from_body(process);
	u32 *slot;

	if (!obj || !obj->is_process || !flags)
		return STATUS_INVALID_PARAMETER;
	slot = gb_ps_mitigation_slot(obj, policy, NULL);
	if (!slot)
		return STATUS_NOT_SUPPORTED;
	*flags = READ_ONCE(*slot);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_set_mitigation(PEPROCESS process, u32 policy, u32 flags)
{
	struct gb_ps_object *obj = gb_ps_from_body(process);
	unsigned long irq_flags;
	u32 valid_mask = 0;
	u32 *slot, old;
	NTSTATUS st = STATUS_SUCCESS;

	if (!obj || !obj->is_process || process != gb_ps_thread_process(gb_ps_current_thread()) ||
	    process == gb_ps_system_process())
		return STATUS_ACCESS_DENIED;
	slot = gb_ps_mitigation_slot(obj, policy, &valid_mask);
	if (!slot)
		return STATUS_NOT_SUPPORTED;
	if (flags & ~valid_mask)
		return STATUS_INVALID_PARAMETER;
	if ((policy == GB_SIGNATURE_POLICY || policy == GB_IMAGE_LOAD_POLICY) &&
	    (((flags & 0x09U) == 0x09U) || ((flags & 0x12U) == 0x12U)))
		return STATUS_INVALID_PARAMETER;
	if (policy == GB_CHILD_PROCESS_POLICY && (flags & 0x05U) == 0x04U)
		return STATUS_INVALID_PARAMETER;
	/* Enforce supersedes Audit on DynamicCode, ImageLoad(10), ChildProcess(13), RedirectionTrust(16). */
	if (policy == GB_DYNAMIC_CODE_POLICY && (flags & 0x01U))
		flags &= ~0x08U;
	else if (policy == GB_IMAGE_LOAD_POLICY_10) {
		if (flags & 0x01U)
			flags &= ~0x08U;
		if (flags & 0x02U)
			flags &= ~0x10U;
	} else if ((policy == GB_CHILD_PROCESS_POLICY || policy == GB_REDIRECTION_TRUST_POLICY) &&
		   (flags & 0x01U)) {
		flags &= ~0x02U;
	}

	spin_lock_irqsave(&gb_ps_lock, irq_flags);
	old = *slot;
	if (policy == GB_DYNAMIC_CODE_POLICY) {
		if (((old & 0x01U) && (!(flags & 0x01U) || (flags & ~old & 0x06U))) ||
		    ((old & 0x08U) && !(flags & 0x09U)))
			st = STATUS_ACCESS_DENIED;
		else
			WRITE_ONCE(*slot, flags);
	} else if (policy == GB_IMAGE_LOAD_POLICY_10) {
		if (((old & 0x07U) & ~flags) ||
		    ((old & 0x08U) && !(flags & 0x09U)) ||
		    ((old & 0x10U) && !(flags & 0x12U)))
			st = STATUS_ACCESS_DENIED;
		else
			WRITE_ONCE(*slot, flags);
	} else if (policy == GB_CHILD_PROCESS_POLICY) {
		if (((old & 0x01U) && (!(flags & 0x01U) || (flags & ~old & 0x04U))) ||
		    ((old & 0x02U) && !(flags & 0x03U)))
			st = STATUS_ACCESS_DENIED;
		else
			WRITE_ONCE(*slot, flags);
	} else if (policy == GB_REDIRECTION_TRUST_POLICY) {
		if (((old & 0x01U) && !(flags & 0x01U)) ||
		    ((old & 0x02U) && !(flags & 0x03U)))
			st = STATUS_ACCESS_DENIED;
		else
			WRITE_ONCE(*slot, flags);
	} else if (old & ~flags) {
		st = STATUS_ACCESS_DENIED;
	} else {
		WRITE_ONCE(*slot, flags);
	}
	spin_unlock_irqrestore(&gb_ps_lock, irq_flags);
	return st;
}

size_t gb_ps_copy_process_image_path(PEPROCESS process, char *buf, size_t cap)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	size_t n = 0;

	if (!process || !buf || cap == 0)
		return 0;
	buf[0] = '\0';
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process) {
		const char *src = obj->image_path ? obj->image_path :
				  (const char *)gb_ps_at(obj, L.eprocess_image_file_name);

		n = strscpy(buf, src, cap);
		if ((ssize_t)n < 0)
			n = cap - 1;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return n;
}

u32 gb_ps_copy_environment(PEPROCESS process, u64 to, u32 room)
{
	/* PEB.ProcessParameters, and Environment and EnvironmentSize there */
	const u32 parameters_at = 0x20, environment_at = 0x80, size_at = 0x3f0;
	const u64 peb = *(u64 *)gb_ps_field(process, L.eprocess_peb);
	struct task_struct *task = peb ? gb_ps_get_task(process) : NULL;
	u64 parameters = 0, environment = 0, size = 0;
	u32 done = 0;
	void *copy = NULL;

	if (!task)
		return 0;
	if (access_process_vm(task, peb + parameters_at, &parameters, 8, 0) == 8 && parameters &&
	    access_process_vm(task, parameters + environment_at, &environment, 8, 0) == 8 && environment &&
	    access_process_vm(task, parameters + size_at, &size, 8, 0) == 8 && size && size <= room)
		copy = kvmalloc(size, GFP_KERNEL);
	if (copy && access_process_vm(task, environment, copy, (int)size, 0) == size && !copy_to_user(u64_to_user_ptr(to), copy, size))
		done = (u32)size;
	kvfree(copy);
	put_task_struct(task);
	return done;
}

PEPROCESS gb_ps_next_process(PEPROCESS prev)
{
	struct gb_ps_object *obj, *best = NULL;
	u64 prev_seq = 0, best_seq = U64_MAX;
	unsigned long flags;
	int bkt;

	if (prev)
		prev_seq = *(u64 *)gb_ps_field(prev, L.eprocess_sequence_number);

	spin_lock_irqsave(&gb_ps_lock, flags);
	hash_for_each(gb_ps_by_tgid, bkt, obj, by_pid) {
		u64 seq;

		if (!READ_ONCE(obj->pid_hashed))
			continue;
		if (!pid_task(obj->pid, PIDTYPE_TGID))
			continue;
		seq = *(u64 *)gb_ps_at(obj, L.eprocess_sequence_number);
		if (seq > prev_seq && seq < best_seq) {
			best_seq = seq;
			best = obj;
		}
	}
	if (best && !refcount_inc_not_zero(&best->refs))
		best = NULL;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return best ? (PEPROCESS)best->body : NULL;
}

/*
 * The thread that was made after @prev, whose reference goes over to the caller: see gb_ps_for_each_thread(). @prev may have ended
 * meanwhile.
 */
PETHREAD gb_ps_next_thread(PEPROCESS process, PETHREAD prev)
{
	struct gb_ps_object *proc = container_of((u8 *)process, struct gb_ps_object, body[0]);
	struct gb_ps_object *last = prev ? container_of((u8 *)prev, struct gb_ps_object, body[0]) : NULL;
	struct gb_ps_object *thread, *found = NULL;
	LIST_ENTRY *head = gb_ps_at(proc, L.eprocess_thread_list_head), *cur;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	cur = last && last->pid_hashed ? ((LIST_ENTRY *)gb_ps_at(last, L.ethread_thread_list_entry))->Flink : head->Flink;
	for (; cur != head; cur = cur->Flink) {
		thread = container_of((u8 *)cur - L.ethread_thread_list_entry, struct gb_ps_object, body[0]);
		if ((last && thread->sequence <= last->sequence) || !refcount_inc_not_zero(&thread->refs))
			continue;
		found = thread;
		break;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return found ? (PETHREAD)found->body : NULL;
}

PETHREAD gb_ps_after_thread(PEPROCESS process, PETHREAD prev)
{
	PETHREAD next = gb_ps_next_thread(process, prev);

	gb_ps_dereference(prev);
	return next;
}

/* Sets or clears a thread's window data; clearing only succeeds while it still is `prev`. The process
 * counts its threads with window data, because win32k's process cleanup has to come after theirs.
 *
 * The data can outlive that cleanup: another thread may still hold a reference, and win32k deletes the
 * data with the last one. It finds them through the ended thread then, so nobody else may clear them.
 */
void gb_ps_set_win32_thread(PETHREAD thread, PVOID win32_thread, PVOID prev)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	PVOID *slot = (PVOID *)gb_ps_at(obj, L.kthread_win32_thread);

	if (win32_thread) {
		if (!xchg(slot, win32_thread) && !xchg(&obj->window_counted, true))
			atomic_inc(&obj->process->window_threads);
	} else if (prev && cmpxchg(slot, prev, NULL) == prev) {
		gb_ps_window_thread_ended(thread);
	}
}

/* Whether win32k still has to clean up after the thread */
bool gb_ps_is_window_thread(PETHREAD thread)
{
	return READ_ONCE(container_of((u8 *)thread, struct gb_ps_object, body[0])->window_counted);
}

void gb_ps_window_thread_ended(PETHREAD thread)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);

	if (xchg(&obj->window_counted, false) && atomic_dec_and_test(&obj->process->window_threads))
		gb_w32_window_threads_gone((PEPROCESS)obj->process->body);
}

/* For the kernel log: the threads that win32k has yet to clean up, and whether they still run */
void gb_ps_report_window_threads(PEPROCESS process)
{
	const struct gb_ps_object *obj;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&gb_ps_lock, flags);
	hash_for_each(gb_ps_by_body, bkt, obj, by_body)
		if (!obj->is_process && obj->process && (PEPROCESS)obj->process->body == process && READ_ONCE(obj->window_counted))
			pr_warn("glassbone:   window thread %u %s\n", (u32)(uintptr_t)gb_ps_thread_id((PETHREAD)obj->body),
				obj->pid_hashed ? "still runs" : "has ended");
	spin_unlock_irqrestore(&gb_ps_lock, flags);
}

int gb_ps_window_threads(PEPROCESS process)
{
	return atomic_read(&container_of((u8 *)process, struct gb_ps_object, body[0])->window_threads);
}

NTSTATUS gb_ps_set_thread_name(PETHREAD thread, const WCHAR *name, u16 bytes)
{
	WCHAR *copy = NULL, *old = NULL;
	struct gb_ps_object *obj;
	unsigned long flags;

	if (!thread)
		return STATUS_INVALID_HANDLE;
	if (bytes > 0) {
		copy = kmemdup(name, bytes, GFP_KERNEL);
		if (!copy)
			return STATUS_NO_MEMORY;
	}
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process) {
		old = obj->thread_name;
		obj->thread_name = copy;
		obj->thread_name_bytes = bytes;
		copy = NULL;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(copy);
	kfree(old);
	return STATUS_SUCCESS;
}

u16 gb_ps_copy_thread_name(PETHREAD thread, WCHAR *buf, u16 cap_bytes)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	u16 bytes = 0;

	if (!thread)
		return 0;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process && obj->thread_name && obj->thread_name_bytes > 0) {
		bytes = obj->thread_name_bytes;
		if (buf && cap_bytes >= bytes)
			memcpy(buf, obj->thread_name, bytes);
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return bytes;
}

/* Unhash one object whose task is gone; called with gb_ps_lock held. */
/* Clean-ups of ended processes and threads that are not done. They call drivers. */
static atomic_t gb_ps_cleanups = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(gb_ps_cleanups_done);

void gb_ps_cleanup_begins(void)
{
	atomic_inc(&gb_ps_cleanups);
}

void gb_ps_cleanup_is_over(void)
{
	if (atomic_dec_and_test(&gb_ps_cleanups))
		wake_up_all(&gb_ps_cleanups_done);
}

static void gb_ps_cleanup_over(struct gb_ps_object *obj)
{
	gb_ps_put(obj);
	gb_ps_cleanup_is_over();
}

static void gb_ps_teardown_handles(struct work_struct *work)
{
	struct gb_ps_object *obj = container_of(work, struct gb_ps_object, teardown);

	/* The table stays until the object is freed: other processes may still hold it */
	{
		pid_t linux_tgid = gb_ps_process_linux_tgid((PEPROCESS)obj->body);

		if (linux_tgid > 0)
			WRITE_ONCE(obj->most_committed, gb_section_on_process_exit((u32)linux_tgid));
	}
	/* A process handle may outlive the process. Detach the port at
	 * teardown, not at the last close of that process handle.
	 */
	{
		unsigned long flags;
		PVOID port;

		spin_lock_irqsave(&gb_ps_lock, flags);
		port = obj->exception_port;
		obj->exception_port = NULL;
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		if (port)
			gb_ob_dereference(port);
	}
	gb_w32_wait_process_exit((PEPROCESS)obj->body);
	if (READ_ONCE(obj->handle_table))
		gb_ob_destroy_handle_table(obj->body, READ_ONCE(obj->handle_table));
	/* A file object that another process shares stays open, but not with these locks. */
	gb_unlock_all(NULL, (PEPROCESS)obj->body);
	gb_etw_queue_end(READ_ONCE(obj->etw_queue[0]));
	gb_etw_queue_end(READ_ONCE(obj->etw_queue[1]));
	if (READ_ONCE(obj->has_job))
		gb_ps_job_on_process_exit(obj);
	gb_alpc_process_exit(obj->pid, obj->exec_id);
	gb_power_process_exit(obj->pid, obj->exec_id);
	if (READ_ONCE(obj->wnf_active))
		gb_wnf_process_exit(obj->pid, obj->exec_id);
	gb_ps_signal_process(obj);
	gb_ps_cleanup_over(obj);
}

/* Caller holds the WNF mutex through publication. Serialize this mark with
 * unhash so either the name is rejected or process teardown will drain it. */
bool gb_ps_mark_wnf_active(PEPROCESS process)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	bool live;

	rcu_read_lock();
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	live = obj && obj->is_process && obj->pid_hashed && obj->pid == task_tgid(current) &&
	       obj->exec_id == READ_ONCE(current->self_exec_id) &&
	       obj->termination == GB_PS_RUNNING && !(current->flags & PF_EXITING);
	if (live)
		obj->wnf_active = true;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	rcu_read_unlock();
	return live;
}

void *gb_ps_process_handle_table(PEPROCESS process, void *(*create)(void))
{
	struct gb_ps_object *obj;
	void *table, *fresh;
	unsigned long flags;
	bool installed;

	rcu_read_lock();
	obj = gb_ps_from_body(process);
	rcu_read_unlock();
	if (!obj || !obj->is_process)
		return NULL;
	table = READ_ONCE(obj->handle_table);
	if (table || !create)
		return table;
	fresh = create();
	if (!fresh)
		return NULL;
	/*
	 * Under the lock the exit path unhashes with: a process that exited
	 * without a table gets none, its teardown would never close it.
	 */
	spin_lock_irqsave(&gb_ps_lock, flags);
	table = READ_ONCE(obj->pid_hashed) ? cmpxchg(&obj->handle_table, NULL, fresh) :
					     READ_ONCE(obj->handle_table);
	installed = READ_ONCE(obj->handle_table) == fresh;
	if (installed)
		WRITE_ONCE(*(PVOID *)gb_ps_at(obj, L.eprocess_object_table), fresh);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (!installed)
		gb_ob_free_handle_table_memory(fresh);
	return installed ? fresh : table;
}

static void gb_ps_finish_thread_locked(struct gb_ps_object *thread)
{
	struct gb_ps_object *proc = thread->process;

	/* STATUS_PENDING is also a legal final status. The explicit completed
	 * flag protects kernel threads that have already signaled themselves.
	 */
	if (!(*(u32 *)gb_ps_at(thread, L.ethread_cross_thread_flags) &
	      GB_ETHREAD_CROSS_TERMINATED)) {
		if (thread->thread_exit_pending) {
			gb_ps_mark_thread_exited(thread, thread->thread_exit_status);
		} else if (proc->termination == GB_PS_SENDING_TERMINATION) {
			refcount_inc(&thread->refs);
			thread->exit_next = proc->exit_next;
			proc->exit_next = thread;
		} else if (proc->termination == GB_PS_TERMINATION_ACCEPTED ||
			   proc->termination == GB_PS_USER_RUNDOWN) {
			gb_ps_mark_thread_exited(thread,
				READ_ONCE(*(s32 *)gb_ps_at(proc, L.eprocess_exit_status)));
		} else {
			gb_ps_mark_thread_exited(thread, gb_ps_status_of_linux(thread->linux_exit));
		}
	}
	if (thread->user_thread) {
		WRITE_ONCE(proc->registered_threads, proc->registered_threads - 1);
		if (proc->termination == GB_PS_USER_RUNDOWN && proc->registered_threads <= 1)
			wake_up_all(&proc->rundown_wait);
	}
}

static void gb_ps_teardown_thread_ports(struct work_struct *work)
{
	struct gb_ps_object *obj = container_of(work, struct gb_ps_object, teardown);
	struct gb_ps_term_port *ports, *at;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	ports = obj->term_ports;
	obj->term_ports = NULL;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	for (at = ports; at; at = at->next)
		gb_alpc_send_client_died(at->port, (PETHREAD)obj->body);
	gb_ps_free_term_ports(ports);
	gb_ps_cleanup_over(obj);
}

/* A thread that nobody has registered for is reported to the exception port of its process. */
static void gb_ps_report_to_exception_port_locked(struct gb_ps_object *thread)
{
	PVOID port = thread->process->exception_port;
	struct gb_ps_term_port *tp = port && !thread->term_ports ? kmalloc(sizeof(*tp), GFP_ATOMIC) : NULL;

	if (!tp)
		return;
	gb_ob_reference(port);
	*tp = (struct gb_ps_term_port){ .port = port };
	thread->term_ports = tp;
}

static struct workqueue_struct *gb_ps_wq;

static void gb_ps_clean_up_locked(struct gb_ps_object *obj, work_func_t how)
{
	refcount_inc(&obj->refs);
	gb_ps_cleanup_begins();
	INIT_WORK(&obj->teardown, how);
	queue_work(gb_ps_wq ? gb_ps_wq : system_wq, &obj->teardown);
}

static void gb_ps_tell_ports_locked(struct gb_ps_object *thread)
{
	gb_ps_report_to_exception_port_locked(thread);
	if (thread->term_ports)
		gb_ps_clean_up_locked(thread, gb_ps_teardown_thread_ports);
}

void gb_ps_thread_windows_gone(PETHREAD thread)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	unsigned long flags;
	bool left;

	spin_lock_irqsave(&gb_ps_lock, flags);
	left = obj->windows_left;
	obj->windows_left = false;
	if (left)
		gb_ps_tell_ports_locked(obj);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (left)
		gb_ps_thread_end_step(obj);
}

static void gb_ps_unhash_locked(struct gb_ps_object *obj, struct gb_ps_object **victims)
{
	WRITE_ONCE(obj->pid_hashed, false);
	hash_del_rcu(&obj->by_pid);
	if (obj->is_process) {
		gb_ps_mark_process_exited(obj);
		/* Closing handles runs type procedures: in a worker, holding the object */
		gb_ps_clean_up_locked(obj, gb_ps_teardown_handles);
	} else {
		gb_scheduler_thread_exit((PETHREAD)obj->body);
		gb_ps_finish_thread_locked(obj);
		gb_ps_list_remove(gb_ps_at(obj, L.ethread_thread_list_entry));
		(*(u32 *)gb_ps_at(obj->process, L.eprocess_active_threads))--;
		if (!obj->windows_left)
			gb_ps_tell_ports_locked(obj);
	}
	obj->reap_next = *victims;
	*victims = obj;
}

void gb_ps_reap(void)
{
	struct gb_ps_object *obj, *victims = NULL;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&gb_ps_lock, flags);
	rcu_read_lock();
	hash_for_each_safe(gb_ps_by_tid, bkt, tmp, obj, by_pid) {
		if (!pid_task(obj->pid, PIDTYPE_PID))
			gb_ps_unhash_locked(obj, &victims);
	}
	hash_for_each_safe(gb_ps_by_tgid, bkt, tmp, obj, by_pid) {
		if (!pid_task(obj->pid, PIDTYPE_TGID))
			gb_ps_unhash_locked(obj, &victims);
	}
	rcu_read_unlock();
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	while (victims) {
		obj = victims;
		victims = obj->reap_next;
		gb_ps_put(obj);
	}
}

void **gb_ps_etw_queue(PEPROCESS process, bool narrow)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(process);
	rcu_read_unlock();
	return obj && obj->is_process ? &obj->etw_queue[narrow] : NULL;
}

u32 gb_ps_process_session_id(PEPROCESS process)
{
	struct gb_ps_object *obj;
	u32 session = GB_PS_SYSTEM_SESSION;

	rcu_read_lock();
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process)
		session = READ_ONCE(obj->session_id);
	rcu_read_unlock();
	return session;
}

void gb_ps_set_process_session_id(PEPROCESS process, u32 session_id)
{
	struct gb_ps_object *obj;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process)
		WRITE_ONCE(obj->session_id, session_id);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
}

void gb_ps_inherit_attributes(PEPROCESS child, PEPROCESS parent)
{
	const u8 idle = 1, normal = 2, below_normal = 5; /* PROCESS_PRIORITY_CLASS_* */
	struct gb_ps_object *to, *from;
	unsigned long flags;
	u8 class = normal;

	spin_lock_irqsave(&gb_ps_lock, flags);
	to = gb_ps_from_body(child);
	from = gb_ps_from_body(parent);
	if (to && from && to->is_process && from->is_process) {
		u64 *belongs_to = gb_ps_at(to, L.eprocess_inherited_from_unique_process_id);

		/* Until the console host is known this is the creator; csrss takes the process from nobody else. */
		to->attrs.console_host_process = *belongs_to;
		to->attrs.console_host_set = true;
		*belongs_to = *(u64 *)gb_ps_at(from, L.eprocess_unique_process_id);
		to->attrs.default_hard_error_mode = READ_ONCE(from->attrs.default_hard_error_mode);
		/* Only what is slower than normal goes on to the children. */
		if (from->attrs.priority_class == idle || from->attrs.priority_class == below_normal)
			class = from->attrs.priority_class;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	gb_ps_set_priority_class(child, class);
}

struct gb_child_session *gb_ps_get_child_session(PEPROCESS process)
{
	struct gb_child_session *session = NULL;
	struct gb_ps_object *obj;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process && obj->child_session) {
		session = obj->child_session;
		gb_child_session_get(session);
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return session;
}

void gb_ps_set_child_session(PEPROCESS process, struct gb_child_session *session)
{
	struct gb_child_session *old = NULL;
	struct gb_ps_object *obj;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process) {
		if (session)
			gb_child_session_get(session);
		old = obj->child_session;
		obj->child_session = session;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (old)
		gb_child_session_put(old);
}

/*
 * Makes `port` the process's exception port. A port that was there before is replaced and comes
 * back in `old_port`, with the reference the process held. With `keep_state` the call is refused
 * while the process has state flags, so that a caller who does not know them cannot drop them.
 */
NTSTATUS gb_ps_exchange_exception_port(PEPROCESS process, PVOID port, u32 state_flags,
				       bool keep_state, PVOID *old_port)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	NTSTATUS st = STATUS_PROCESS_IS_TERMINATING;

	*old_port = NULL;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process && obj->pid_hashed) {
		if (keep_state && obj->exception_port_flags) {
			st = STATUS_INVALID_PARAMETER;
		} else {
			gb_ob_reference(port);
			*old_port = obj->exception_port;
			obj->exception_port = port;
			obj->exception_port_flags = state_flags;
			st = STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

PVOID gb_ps_reference_exception_port(PEPROCESS process, u32 *state_flags)
{
	struct gb_ps_object *obj;
	PVOID port = NULL;
	unsigned long flags;

	if (state_flags)
		*state_flags = 0;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process && obj->pid_hashed && obj->exception_port) {
		port = obj->exception_port;
		gb_ob_reference(port);
		if (state_flags)
			*state_flags = obj->exception_port_flags;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return port;
}

NTSTATUS gb_ps_register_thread_terminate_port(PETHREAD thread, PVOID port)
{
	struct gb_ps_object *obj;
	struct gb_ps_term_port *tp;
	unsigned long flags;
	NTSTATUS st = (NTSTATUS)0xC000004BL; /* STATUS_THREAD_IS_TERMINATING */

	if (!thread || !port)
		return STATUS_INVALID_PARAMETER;
	tp = kmalloc(sizeof(*tp), GFP_KERNEL);
	if (!tp)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process && obj->pid_hashed) {
		gb_ob_reference(port);
		tp->port = port;
		tp->next = obj->term_ports;
		obj->term_ports = tp;
		tp = NULL;
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(tp);
	return st;
}

PVOID gb_ps_get_primary_token(PEPROCESS process)
{
	return gb_ps_get_primary_token_session(process, NULL);
}

PVOID gb_ps_get_primary_token_session(PEPROCESS process, u32 *session_id)
{
	struct gb_ps_object *obj;
	PVOID tok = NULL;
	unsigned long flags;

	if (session_id)
		*session_id = 0;
	if (!process)
		return NULL;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process) {
		tok = obj->primary_token;
		if (tok)
			gb_ob_reference(tok);
		if (session_id)
			*session_id = obj->session_id;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return tok;
}

/* The primary token of a process or of the process of a thread, referenced, or NULL */
PVOID gb_ps_reference_token_of(PVOID object)
{
	struct gb_ps_object *obj;
	PVOID token = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(object);
	if (obj && !obj->is_process)
		obj = obj->process;
	if (obj && obj->primary_token) {
		token = obj->primary_token;
		gb_ob_reference(token);
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return token;
}

/* The security that somebody has set for a process or thread. Without that it is the usual one. */
void gb_ps_set_security(PVOID object, u8 *sd, u32 len)
{
	struct gb_ps_object *obj;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(object);
	if (obj) {
		swap(obj->sd, sd);
		obj->sd_len = len;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	kfree(sd);
}

NTSTATUS gb_ps_get_security(PVOID object, u8 **sd, u32 *len)
{
	NTSTATUS st = STATUS_SUCCESS;
	struct gb_ps_object *obj;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(object);
	if (obj && obj->sd) {
		*sd = kmemdup(obj->sd, obj->sd_len, GFP_ATOMIC);
		*len = obj->sd_len;
		if (!*sd)
			st = STATUS_NO_MEMORY;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return st;
}

/* Publish the prepared primary token and its session in the same critical
 * section used for inheritance. The caller retains its own token reference.
 */
NTSTATUS gb_ps_set_primary_token_session(PEPROCESS process, PVOID token, u32 session_id)
{
	struct gb_ps_object *obj;
	struct task_struct *task;
	PVOID old = NULL;
	unsigned long flags;
	NTSTATUS st = STATUS_PROCESS_IS_TERMINATING;

	if (!process || !token)
		return STATUS_INVALID_PARAMETER;
	/* A process handle can survive exit, and its group leader can exit
	 * before the last live worker. Pin an actual member of this process.
	 */
	task = gb_ps_get_task(process);
	if (!task)
		return STATUS_PROCESS_IS_TERMINATING;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process && obj->pid_hashed &&
	    READ_ONCE(task->mm) && !(READ_ONCE(task->flags) & PF_EXITING) &&
	    !(READ_ONCE(*(u32 *)gb_ps_at(obj, L.eprocess_flags)) & GB_EPROCESS_FLAG_EXITING)) {
		gb_ob_reference(token);
		old = obj->primary_token;
		obj->primary_token = token;
		gb_ps_write_body_token(obj, token);
		WRITE_ONCE(obj->session_id, session_id);
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	put_task_struct(task);
	if (old)
		gb_ob_dereference(old);
	if (NT_SUCCESS(st))
		(void)gb_ob_ensure_session_object(session_id);
	return st;
}

bool gb_ps_install_primary_token_if_null(PEPROCESS process, PVOID token)
{
	struct gb_ps_object *obj;
	bool installed = false;
	unsigned long flags;

	if (!process || !token)
		return false;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process && !obj->primary_token) {
		gb_ob_reference(token);
		obj->primary_token = token;
		gb_ps_write_body_token(obj, token);
		installed = true;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return installed;
}

void gb_ps_set_primary_token(PEPROCESS process, PVOID token)
{
	struct gb_ps_object *obj;
	PVOID old = NULL;
	unsigned long flags;

	if (!process)
		return;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process) {
		old = obj->primary_token;
		if (token)
			gb_ob_reference(token);
		obj->primary_token = token;
		gb_ps_write_body_token(obj, token);
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (old)
		gb_ob_dereference(old);
}

bool gb_ps_process_w32_callout_done(PEPROCESS process)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	bool done = false;

	if (!process)
		return false;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process)
		done = obj->w32_callout_done;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return done;
}

void gb_ps_process_set_w32_callout_done(PEPROCESS process, bool done)
{
	struct gb_ps_object *obj;
	unsigned long flags;

	if (!process)
		return;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(process);
	if (obj && obj->is_process)
		obj->w32_callout_done = done;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
}

PVOID gb_ps_get_impersonation_token(PETHREAD thread, BOOLEAN *copy_on_open,
				    BOOLEAN *effective_only, u32 *level)
{
	struct gb_ps_object *obj;
	PVOID tok = NULL;
	unsigned long flags;

	if (!thread)
		return NULL;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process && obj->impersonation_token) {
		tok = obj->impersonation_token;
		gb_ob_reference(tok);
		if (copy_on_open)
			*copy_on_open = obj->imp_copy_on_open ? 1 : 0;
		if (effective_only)
			*effective_only = obj->imp_effective_only ? 1 : 0;
		if (level)
			*level = obj->impersonation_level;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return tok;
}

#define GB_TEB_IS_IMPERSONATING 0x179CU

/*
 * Programs look at TEB.IsImpersonating before they ask for a token: the app package service takes a
 * caller for unknown when it is 0. As measured on Windows 11, every token sets it to 1, and giving
 * up a token clears it. A thread of another process is not reached from here.
 */
static void gb_ps_write_impersonating(PETHREAD thread, u32 value)
{
	u64 teb = READ_ONCE(*(u64 *)gb_ps_field(thread, gb_ps_layout.kthread_teb));
	u32 __user *field = (u32 __user *)(uintptr_t)(teb + GB_TEB_IS_IMPERSONATING);

	if (!teb || !current->mm || in_atomic() || irqs_disabled() ||
	    gb_ps_thread_process(thread) != gb_ps_current_process())
		return;
	(void)put_user(value, field);
	gb_uac_restore_if_active();
}

void gb_ps_set_impersonation_token(PETHREAD thread, PVOID token, BOOLEAN copy_on_open,
				   BOOLEAN effective_only, u32 level)
{
	struct gb_ps_object *obj;
	PVOID old = NULL;
	unsigned long flags;

	if (!thread)
		return;
	spin_lock_irqsave(&gb_ps_lock, flags);
	obj = gb_ps_from_body(thread);
	if (obj && !obj->is_process) {
		old = obj->impersonation_token;
		if (token) {
			gb_ob_reference(token);
			obj->impersonation_token = token;
			obj->imp_copy_on_open = copy_on_open != 0;
			obj->imp_effective_only = effective_only != 0;
			obj->impersonation_level = level;
			*(u32 *)gb_ps_at(obj, L.ethread_cross_thread_flags) |=
				GB_ETHREAD_CROSS_IMPERSONATING;
		} else {
			obj->impersonation_token = NULL;
			obj->imp_copy_on_open = false;
			obj->imp_effective_only = false;
			obj->impersonation_level = 0;
			*(u32 *)gb_ps_at(obj, L.ethread_cross_thread_flags) &=
				~GB_ETHREAD_CROSS_IMPERSONATING;
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (token || old)
		gb_ps_write_impersonating(thread, token ? 1U : 0U);
	if (old)
		gb_ob_dereference(old);
}

/* ---- PsTls: kernel thread-local storage slots ---- */

static DECLARE_BITMAP(gb_ps_tls_used, GB_PS_TLS_SLOTS);
static PVOID gb_ps_tls_callbacks[GB_PS_TLS_SLOTS];

static bool gb_ps_tls_index_valid(ULONG index)
{
	return index >= GB_PS_TLS_FIRST_SLOT && index < GB_PS_TLS_SLOTS;
}

NTSTATUS gb_ps_tls_alloc(PVOID callback, ULONG *index)
{
	unsigned long flags;
	unsigned long slot;

	spin_lock_irqsave(&gb_ps_lock, flags);
	slot = find_next_zero_bit(gb_ps_tls_used, GB_PS_TLS_SLOTS, GB_PS_TLS_FIRST_SLOT);
	if (slot < GB_PS_TLS_SLOTS) {
		__set_bit(slot, gb_ps_tls_used);
		gb_ps_tls_callbacks[slot] = callback;
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (slot >= GB_PS_TLS_SLOTS)
		return STATUS_NO_MEMORY;
	*index = (ULONG)slot;
	return STATUS_SUCCESS;
}

/*
 * Frees a slot. Like RtlpFlsFree, the slot's callback runs for every thread's
 * non-NULL value; `run` calls it (it is Windows code).
 */
NTSTATUS gb_ps_tls_free(ULONG index, void (*run)(PVOID callback, PVOID value))
{
	struct gb_ps_object *obj;
	PVOID callback, *values = NULL;
	size_t n = 0, cap = 0, i;
	unsigned long flags;
	int bkt;

	if (!gb_ps_tls_index_valid(index))
		return STATUS_INVALID_PARAMETER;
	for (;;) {
		spin_lock_irqsave(&gb_ps_lock, flags);
		n = 0;
		hash_for_each(gb_ps_by_body, bkt, obj, by_body) {
			if (obj->is_process || !obj->tls || !obj->tls[index])
				continue;
			if (n < cap)
				values[n] = obj->tls[index];
			n++;
		}
		if (n <= cap)
			break;
		spin_unlock_irqrestore(&gb_ps_lock, flags);
		kfree(values);
		cap = n;
		values = kcalloc(cap, sizeof(*values), GFP_KERNEL);
		if (!values)
			return STATUS_NO_MEMORY;
	}
	hash_for_each(gb_ps_by_body, bkt, obj, by_body) {
		if (!obj->is_process && obj->tls)
			obj->tls[index] = NULL;
	}
	callback = gb_ps_tls_callbacks[index];
	gb_ps_tls_callbacks[index] = NULL;
	__clear_bit(index, gb_ps_tls_used);
	spin_unlock_irqrestore(&gb_ps_lock, flags);

	for (i = 0; callback && i < n; i++)
		run(callback, values[i]);
	kfree(values);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_tls_get(ULONG index, PVOID *value)
{
	struct gb_ps_object *obj;
	PETHREAD thread = gb_ps_current_thread();

	if (!gb_ps_tls_index_valid(index) || !value)
		return STATUS_INVALID_PARAMETER;
	*value = NULL;
	if (!thread)
		return STATUS_SUCCESS;
	obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	if (obj->tls)
		*value = READ_ONCE(obj->tls[index]);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ps_tls_set(ULONG index, PVOID value)
{
	struct gb_ps_object *obj;
	PETHREAD thread = gb_ps_current_thread();
	PVOID *tls;

	if (!gb_ps_tls_index_valid(index))
		return STATUS_INVALID_PARAMETER;
	if (!thread)
		return STATUS_NO_MEMORY;
	obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	if (!obj->tls) {
		tls = kcalloc(GB_PS_TLS_SLOTS, sizeof(*tls), gb_ps_gfp());
		if (!tls)
			return STATUS_NO_MEMORY;
		/* Only the thread itself installs its array */
		obj->tls = tls;
	}
	WRITE_ONCE(obj->tls[index], value);
	return STATUS_SUCCESS;
}

u64 gb_ps_cycles(u64 run_ns)
{
	return mul_u64_u64_div_u64(run_ns, tsc_khz, USEC_PER_SEC);
}

/* All threads of a Linux program, with those that have ended. Any context */
static void gb_ps_measure_group(struct task_struct *task, struct gb_ps_job_usage *u)
{
	struct task_struct *t;
	u64 run_ns, ticks;

	memset(u, 0, sizeof(*u));
	rcu_read_lock();
	u->user_ns = READ_ONCE(task->signal->utime);
	u->kernel_ns = READ_ONCE(task->signal->stime);
	u->hard_faults = READ_ONCE(task->signal->maj_flt);
	u->page_faults = READ_ONCE(task->signal->min_flt);
	u->context_switches = READ_ONCE(task->signal->nvcsw) + READ_ONCE(task->signal->nivcsw);
	run_ns = READ_ONCE(task->signal->sum_sched_runtime);
#ifdef CONFIG_TASK_XACCT
	u->reads = READ_ONCE(task->signal->ioac.syscr);
	u->writes = READ_ONCE(task->signal->ioac.syscw);
	u->read_bytes = READ_ONCE(task->signal->ioac.rchar);
	u->written_bytes = READ_ONCE(task->signal->ioac.wchar);
#endif
#ifdef CONFIG_TASK_IO_ACCOUNTING
	u->disk_read_bytes = READ_ONCE(task->signal->ioac.read_bytes);
	u->disk_written_bytes = READ_ONCE(task->signal->ioac.write_bytes);
#endif
	for_each_thread(task, t) {
		u->user_ns += READ_ONCE(t->utime);
		u->kernel_ns += READ_ONCE(t->stime);
		u->hard_faults += READ_ONCE(t->maj_flt);
		u->page_faults += READ_ONCE(t->min_flt);
		u->context_switches += READ_ONCE(t->nvcsw) + READ_ONCE(t->nivcsw);
		run_ns += READ_ONCE(t->se.sum_exec_runtime);
#ifdef CONFIG_TASK_XACCT
		u->reads += READ_ONCE(t->ioac.syscr);
		u->writes += READ_ONCE(t->ioac.syscw);
		u->read_bytes += READ_ONCE(t->ioac.rchar);
		u->written_bytes += READ_ONCE(t->ioac.wchar);
#endif
#ifdef CONFIG_TASK_IO_ACCOUNTING
		u->disk_read_bytes += READ_ONCE(t->ioac.read_bytes);
		u->disk_written_bytes += READ_ONCE(t->ioac.write_bytes);
#endif
	}
	rcu_read_unlock();
	u->page_faults += u->hard_faults;
	u->cycles = gb_ps_cycles(run_ns);
	/* Linux counts ticks of the clock for the two kinds of time, and a busy virtual machine loses some. The whole time is exact. */
	ticks = u->user_ns + u->kernel_ns;
	u->kernel_ns = ticks ? mul_u64_u64_div_u64(run_ns, u->kernel_ns, ticks) : 0;
	u->user_ns = run_ns - u->kernel_ns;
}

/* The share of a kind of time can become smaller, the time that programs are told must not. gb_ps_lock held */
static void gb_ps_keep_times_locked(struct gb_ps_object *proc, struct gb_ps_job_usage *u)
{
	struct gb_ps_job_usage *told = &proc->used;
	u64 all = max(u->user_ns + u->kernel_ns, told->user_ns + told->kernel_ns);

	u->kernel_ns = clamp(u->kernel_ns, told->kernel_ns, all - told->user_ns);
	u->user_ns = all - u->kernel_ns;
	told->kernel_ns = u->kernel_ns;
	told->user_ns = u->user_ns;
}

static struct tracepoint *gb_ps_exit_tp;

static void gb_ps_find_exit_tp(struct tracepoint *tp, void *priv)
{
	struct tracepoint **out = priv;

	if (!strcmp(tp->name, "sched_process_exit"))
		*out = tp;
}

/*
 * Runs in do_exit() for every exiting Linux task. When the task has an NT
 * thread or process object, unhash it right away so waiters on the thread or
 * process wake immediately and mutants owned by the thread are abandoned.
 */
static void gb_ps_exit_probe(void *data, struct task_struct *p)
{
	struct gb_ps_object *thread, *proc = NULL, *victims = NULL, *obj;
	struct pid *tid = task_pid(p);
	struct pid *tgid = task_tgid(p);
	bool group_dead = !p->signal || atomic_read(&p->signal->live) == 0;
	const int linux_exit = p->signal && (p->signal->flags & SIGNAL_GROUP_EXIT) ? p->signal->group_exit_code : p->exit_code;
	struct gb_ps_job_usage used;
	unsigned long flags;

	(void)data;

	gb_iocp_worker_exit(p);
	if (group_dead && p->signal)
		gb_ps_measure_group(p, &used);

	/* Serialize with the last liveness check before first publication.
	 * A lockless negative lookup could miss an in-flight insertion.
	 */
	spin_lock_irqsave(&gb_ps_lock, flags);
	thread = gb_ps_find_pid(false, tid);
	if (thread) {
		thread->linux_exit = linux_exit;
		task_cputime_adjusted(p, &thread->used.user_ns, &thread->used.kernel_ns);
		if (!(*(u32 *)gb_ps_at(thread, L.ethread_cross_thread_flags) & GB_ETHREAD_CROSS_TERMINATED)) {
			thread->windows_left = true; /* until gb_w32_thread_exit() or its worker says otherwise */
			atomic_inc(&thread->end_steps);
		}
		gb_ps_unhash_locked(thread, &victims);
	}
	if (group_dead) {
		proc = gb_ps_find_pid(true, tgid);
		if (proc) {
			proc->linux_exit = linux_exit;
			if (p->signal) {
				gb_ps_keep_times_locked(proc, &used);
				proc->used = used;
				proc->most_resident = (u64)p->signal->maxrss << PAGE_SHIFT;
			}
			gb_ps_unhash_locked(proc, &victims);
		}
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (proc)
		gb_thread_start_process_ended((PEPROCESS)proc->body);

	/* A suspended callback can outlive its task on a shared descriptor.
	 * Its pinned ETHREAD is the identity, including across TID reuse.
	 */
	/* A helper forked by a program can be a thread of that program's process. When its own thread
	 * group ends, the process does not: only the process object of this group says so.
	 */
	if ((thread || proc) &&
	    !gb_w32_thread_exit(thread ? (PETHREAD)thread->body : NULL,
				(PEPROCESS)(proc ? proc->body : thread->process->body), p->mm, proc != NULL) &&
	    thread && !proc)
		gb_ps_retire_teb((PETHREAD)thread->body);
	while (victims) {
		obj = victims;
		victims = obj->reap_next;
		gb_ps_put(obj);
	}
}

void gb_ps_adjust_freeze_count(PEPROCESS process, bool freeze)
{
	struct gb_ps_object *p = gb_ps_from_body(process);
	unsigned long flags;
	u32 *fc;

	if (!p || !p->is_process)
		return;
	fc = (u32 *)gb_ps_at(p, L.kprocess_freeze_count);
	spin_lock_irqsave(&gb_ps_lock, flags);
	if (freeze)
		(*fc)++;
	else if (*fc > 0)
		(*fc)--;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
}

static void gb_ps_state_change_delete(PVOID object)
{
	struct gb_ps_state_change *sc = object;

	if (!sc || !sc->target)
		return;
	if (sc->suspended) {
		if (sc->is_process) {
			gb_ps_adjust_freeze_count((PEPROCESS)sc->target, false);
		} else if (sc->held_start_suspend) {
			(void)gb_ps_adjust_suspend_count((PETHREAD)sc->target, false, NULL);
			sc->held_start_suspend = false;
		}
		sc->suspended = false;
	}
	gb_ps_dereference(sc->target);
	sc->target = NULL;
}

static const struct gb_ob_native_procs gb_ps_state_change_procs = {
	.delete_proc = gb_ps_state_change_delete,
};

/* ---- Kernel Job objects ---- */

void gb_ps_job_init_body(PVOID body, const void *ctx)
{
	struct gb_ps_job *job = body;

	(void)ctx;
	job->header.Type = NotificationEvent;
	job->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	job->header.SignalState = 0;
	job->header.WaitListHead.Flink = &job->header.WaitListHead;
	job->header.WaitListHead.Blink = &job->header.WaitListHead;
	INIT_LIST_HEAD(&job->members);
	job->completion_filter = GB_JOB_FILTER_DEFAULT;
	job->extended_limits[GB_JOB_SCHEDULING_CLASS_OFFSET] = GB_JOB_SCHEDULING_CLASS_DEFAULT;
	gb_job_init(job);
}

void gb_ps_job_lock_acquire(void)
{
	mutex_lock(&gb_ps_job_lock);
}

void gb_ps_job_lock_release(void)
{
	mutex_unlock(&gb_ps_job_lock);
}

/*
 * gb_ps_job_lock held. A frozen program stands still completely: no thread runs, and none notices. The
 * signals are those of job control, which a program cannot catch, and ending it still works. Unlike
 * NtSuspendThread this does not show in the threads' suspend counts, as on Windows.
 */
static void gb_ps_job_freeze_member(struct gb_ps_object *proc, bool on)
{
	if (on ? proc->frozen_by++ : --proc->frozen_by)
		return;
	kill_pid(proc->pid, on ? SIGSTOP : SIGCONT, 1);
}

NTSTATUS gb_ps_job_freeze(struct gb_ps_job *job, bool on)
{
	struct gb_ps_job_link *cur;
	NTSTATUS st = STATUS_SUCCESS;

	mutex_lock(&gb_ps_job_lock);
	if (job->frozen == on) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		job->frozen = on;
		job->swapped = false;
		list_for_each_entry(cur, &job->members, job_node)
			gb_ps_job_freeze_member(cur->proc, on);
	}
	mutex_unlock(&gb_ps_job_lock);
	return st;
}

/* Exact: the quick way misses up to some hundred pages for each processor. */
static u64 gb_ps_mm_bytes(struct mm_struct *mm, int member)
{
	return (u64)percpu_counter_sum_positive(&mm->rss_stat[member]) << PAGE_SHIFT;
}

/* What a program has used so far, or had used at its end */
static void gb_ps_measure(struct gb_ps_object *proc, struct gb_ps_job_usage *u)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long flags;
	bool runs;

	spin_lock_irqsave(&gb_ps_lock, flags);
	runs = proc->pid_hashed;
	*u = proc->used;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	task = runs ? gb_ps_get_task((PEPROCESS)proc->body) : NULL;
	if (!task)
		return;
	gb_ps_measure_group(task, u);
	spin_lock_irqsave(&gb_ps_lock, flags);
	if (proc->pid_hashed)
		gb_ps_keep_times_locked(proc, u);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	mm = get_task_mm(task);
	if (mm) {
		u->private_bytes = gb_ps_mm_bytes(mm, MM_ANONPAGES) + gb_ps_mm_bytes(mm, MM_SWAPENTS);
		u->shared_bytes = gb_ps_mm_bytes(mm, MM_SHMEMPAGES);
		mmput(mm);
	}
	put_task_struct(task);
}

void gb_ps_usage(PEPROCESS process, struct gb_ps_job_usage *out)
{
	gb_ps_measure(container_of((u8 *)process, struct gb_ps_object, body[0]), out);
}

void gb_ps_memory(PEPROCESS process, struct gb_ps_memory *out)
{
	struct gb_ps_object *proc = container_of((u8 *)process, struct gb_ps_object, body[0]);
	struct task_struct *task = gb_ps_get_task(process);
	struct mm_struct *mm = task ? get_task_mm(task) : NULL;
	struct gb_section_usage mapped;
	u64 other;

	memset(out, 0, sizeof(*out));
	if (mm) {
		out->virtual_size = (u64)READ_ONCE(mm->total_vm) << PAGE_SHIFT;
		out->peak_virtual = (u64)get_mm_hiwater_vm(mm) << PAGE_SHIFT;
		out->private_working_set = gb_ps_mm_bytes(mm, MM_ANONPAGES);
		out->working_set = out->private_working_set + gb_ps_mm_bytes(mm, MM_FILEPAGES) +
				   gb_ps_mm_bytes(mm, MM_SHMEMPAGES);
		out->peak_working_set = max(out->working_set, (u64)READ_ONCE(mm->hiwater_rss) << PAGE_SHIFT);
		gb_section_usage(mm, task_tgid_vnr(task), &mapped);
		/* Windows counts the page tables too */
		other = gb_nt_image_commit(task, mm) + mm_pgtables_bytes(mm);
		out->commit = mapped.commit + other;
		out->peak_commit = mapped.peak_commit + other;
		out->shared_commit = mapped.shared_commit;
		mmput(mm);
	} else if (process != gb_ps_system_process()) {
		out->peak_working_set = proc->most_resident;
		out->peak_commit = READ_ONCE(proc->most_committed);
	}
	if (task)
		put_task_struct(task);
}

void gb_ps_thread_times(PETHREAD thread, u64 *user_ns, u64 *kernel_ns)
{
	struct gb_ps_object *obj = container_of((u8 *)thread, struct gb_ps_object, body[0]);
	struct task_struct *task;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_lock, flags);
	task = obj->pid_hashed ? get_pid_task(obj->pid, PIDTYPE_PID) : NULL;
	*user_ns = obj->used.user_ns;
	*kernel_ns = obj->used.kernel_ns;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (!task)
		return;
	task_cputime_adjusted(task, user_ns, kernel_ns);
	put_task_struct(task);
}

u32 gb_ps_most_threads(PEPROCESS process)
{
	return READ_ONCE(container_of((u8 *)process, struct gb_ps_object, body[0])->most_threads);
}

u32 gb_ps_active_threads(PEPROCESS process)
{
	return READ_ONCE(*(u32 *)gb_ps_field(process, L.eprocess_active_threads));
}

bool gb_ps_am_last_thread(PETHREAD thread)
{
	PEPROCESS process = gb_ps_thread_process(thread);

	return process && gb_ps_active_threads(process) == 1;
}

static void gb_ps_job_add_usage(struct gb_ps_job_usage *sum, const struct gb_ps_job_usage *u)
{
	sum->user_ns += u->user_ns;
	sum->kernel_ns += u->kernel_ns;
	sum->cycles += u->cycles;
	sum->page_faults += u->page_faults;
	sum->hard_faults += u->hard_faults;
	sum->context_switches += u->context_switches;
	sum->reads += u->reads;
	sum->writes += u->writes;
	sum->read_bytes += u->read_bytes;
	sum->written_bytes += u->written_bytes;
	sum->disk_read_bytes += u->disk_read_bytes;
	sum->disk_written_bytes += u->disk_written_bytes;
}

void gb_ps_job_usage(struct gb_ps_job *job, struct gb_ps_job_usage *out)
{
	struct gb_ps_job_link *cur;
	struct gb_ps_job_usage u;

	memset(out, 0, sizeof(*out));
	mutex_lock(&gb_ps_job_lock);
	if (job->gone)
		gb_ps_job_add_usage(out, job->gone);
	list_for_each_entry(cur, &job->members, job_node) {
		gb_ps_measure(cur->proc, &u);
		gb_ps_job_add_usage(out, &u);
		out->private_bytes += u.private_bytes;
		out->shared_bytes += u.shared_bytes;
	}
	job->peak_private_bytes = max(job->peak_private_bytes, out->private_bytes);
	out->peak_private_bytes = job->peak_private_bytes;
	mutex_unlock(&gb_ps_job_lock);
}

/* gb_ps_job_lock held. What an ended member had used stays with the job. */
static void gb_ps_job_keep_usage(struct gb_ps_job_link *link)
{
	struct gb_ps_job *job = link->job;
	struct gb_ps_job_usage used;

	if (!job->gone)
		job->gone = kzalloc(sizeof(*job->gone), GFP_KERNEL);
	if (!job->gone)
		return;
	gb_ps_measure(link->proc, &used);
	gb_ps_job_add_usage(job->gone, &used);
}

/*
 * gb_ps_job_lock held. The port for a message that the job's filter lets through, referenced; the caller
 * sends it. The message is counted here. The thread pool of ntdll takes the port away from a job, asks for
 * the number, and frees its memory after as many messages. With a number that is too small the next message
 * runs into freed memory.
 */
static PVOID gb_ps_job_port_for(struct gb_ps_job *job, u64 message)
{
	if (!job->iocp || !(job->completion_filter & BIT(message)))
		return NULL;
	job->messages++;
	gb_ob_reference(job->iocp);
	return job->iocp;
}

/*
 * Gives a job the port for its messages, whose reference it takes over on success, or none. A job has one
 * port at a time. The programs it has already are told to a new one.
 */
NTSTATUS gb_ps_job_give_port(struct gb_ps_job *job, PVOID iocp, u64 key)
{
	struct gb_ps_job_link *cur;
	PVOID to;

	mutex_lock(&gb_ps_job_lock);
	if (iocp && job->iocp) {
		mutex_unlock(&gb_ps_job_lock);
		return STATUS_INVALID_PARAMETER;
	}
	swap(job->iocp, iocp);
	if (job->iocp) {
		job->iocp_key = key;
		job->messages = 0;
		list_for_each_entry(cur, &job->members, job_node) {
			to = gb_ps_job_port_for(job, GB_JOB_MSG_NEW_PROCESS);
			if (!to)
				break;
			gb_iocp_post(to, key, (u64)(uintptr_t)gb_ps_process_id((PEPROCESS)cur->proc->body),
				     STATUS_SUCCESS, GB_JOB_MSG_NEW_PROCESS);
			gb_ob_dereference(to);
		}
	}
	mutex_unlock(&gb_ps_job_lock);
	if (iocp)
		gb_ob_dereference(iocp);
	return STATUS_SUCCESS;
}

/* The exit codes for which a job tells of an abnormal end: exceptions and Ctrl+C, but not all of them */
static bool gb_ps_job_calls_abnormal(u32 status)
{
	switch (status) {
	case 0x80000001U ... 0x80000004U: /* guard page, misaligned data, breakpoint, single step */
	case 0xC0000005U ... 0xC0000006U: /* access violation, in-page error */
	case 0xC000001DU:                 /* illegal instruction */
	case 0xC0000025U ... 0xC0000026U: /* noncontinuable, invalid disposition */
	case 0xC000008CU ... 0xC0000096U: /* array bounds, float, integer, privileged instruction */
	case 0xC00000FDU:                 /* stack overflow */
	case 0xC000013AU:                 /* Ctrl+C */
		return true;
	}
	return false;
}

NTSTATUS gb_ps_job_assign(struct gb_ps_job *job, PEPROCESS process)
{
	struct gb_ps_object *proc_obj;
	struct gb_ps_job_link *link, *cur;
	PVOID iocp = NULL;
	u64 key = 0, pid_val;
	unsigned long flags;
	bool live;

	rcu_read_lock();
	proc_obj = gb_ps_from_body(process);
	rcu_read_unlock();
	if (!proc_obj || !proc_obj->is_process || proc_obj == gb_ps_system)
		return STATUS_INVALID_PARAMETER;

	link = kzalloc(sizeof(*link), GFP_KERNEL);
	if (!link)
		return STATUS_INSUFFICIENT_RESOURCES;

	mutex_lock(&gb_ps_job_lock);
	if (job->terminated) {
		mutex_unlock(&gb_ps_job_lock);
		kfree(link);
		return STATUS_ACCESS_DENIED;
	}
	list_for_each_entry(cur, &proc_obj->job_links, proc_node) {
		if (cur->job == job) {
			mutex_unlock(&gb_ps_job_lock);
			kfree(link);
			return STATUS_SUCCESS;
		}
	}
	spin_lock_irqsave(&gb_ps_lock, flags);
	live = READ_ONCE(proc_obj->pid_hashed);
	if (live)
		WRITE_ONCE(proc_obj->has_job, true);
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	if (!live) {
		mutex_unlock(&gb_ps_job_lock);
		kfree(link);
		return STATUS_PROCESS_IS_TERMINATING;
	}

	link->job = job;
	link->proc = proc_obj;
	gb_ob_reference(job);
	list_add_tail(&link->job_node, &job->members);
	list_add_tail(&link->proc_node, &proc_obj->job_links);
	job->total_processes++;
	job->active_processes++;
	if (job->frozen)
		gb_ps_job_freeze_member(proc_obj, true);
	iocp = gb_ps_job_port_for(job, GB_JOB_MSG_NEW_PROCESS);
	key = job->iocp_key;
	mutex_unlock(&gb_ps_job_lock);
	gb_peb_in_job(process);

	if (iocp) {
		pid_val = (u64)(uintptr_t)gb_ps_process_id(process);
		gb_iocp_post(iocp, key, pid_val, STATUS_SUCCESS, GB_JOB_MSG_NEW_PROCESS);
		gb_ob_dereference(iocp);
	}
	return STATUS_SUCCESS;
}

/* gb_ps_job_lock held. */
static u32 gb_ps_job_limit_flags(const struct gb_ps_job *job)
{
	u32 flags;

	memcpy(&flags, job->extended_limits + GB_JOB_LIMIT_FLAGS_OFFSET, sizeof(flags));
	return flags;
}

static struct gb_ps_object *gb_ps_job_process(PEPROCESS process)
{
	struct gb_ps_object *obj;

	rcu_read_lock();
	obj = gb_ps_from_body(process);
	rcu_read_unlock();
	return obj && obj->is_process ? obj : NULL;
}

/* An explicit breakaway needs the permission of every job of the parent. */
NTSTATUS gb_ps_job_check_breakaway(PEPROCESS parent)
{
	struct gb_ps_object *obj = gb_ps_job_process(parent);
	struct gb_ps_job_link *cur;
	NTSTATUS st = STATUS_SUCCESS;

	if (!obj)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&gb_ps_job_lock);
	list_for_each_entry(cur, &obj->job_links, proc_node) {
		if (!(gb_ps_job_limit_flags(cur->job) &
		      (GB_JOB_LIMIT_BREAKAWAY_OK | GB_JOB_LIMIT_SILENT_BREAKAWAY_OK))) {
			st = STATUS_ACCESS_DENIED;
			break;
		}
	}
	mutex_unlock(&gb_ps_job_lock);
	return st;
}

/* A new process joins the jobs of its parent before it runs any code. */
bool gb_ps_has_job(PEPROCESS process)
{
	const struct gb_ps_object *obj = gb_ps_job_process(process);

	return obj && READ_ONCE(obj->has_job);
}

NTSTATUS gb_ps_job_inherit(PEPROCESS parent, PEPROCESS child, bool breakaway)
{
	struct gb_ps_object *obj = gb_ps_job_process(parent);
	struct gb_ps_job_link *cur;
	struct gb_ps_job **jobs = NULL;
	size_t cap = 0, n = 0, i;
	NTSTATUS st = STATUS_SUCCESS;

	if (!obj)
		return STATUS_INVALID_PARAMETER;
	if (!READ_ONCE(obj->has_job))
		return STATUS_SUCCESS;
	mutex_lock(&gb_ps_job_lock);
	list_for_each_entry(cur, &obj->job_links, proc_node)
		cap++;
	if (cap) {
		jobs = kmalloc_array(cap, sizeof(*jobs), GFP_KERNEL);
		if (!jobs)
			st = STATUS_INSUFFICIENT_RESOURCES;
	}
	if (jobs) {
		list_for_each_entry(cur, &obj->job_links, proc_node) {
			u32 flags = gb_ps_job_limit_flags(cur->job);

			if ((flags & GB_JOB_LIMIT_SILENT_BREAKAWAY_OK) ||
			    (breakaway && (flags & GB_JOB_LIMIT_BREAKAWAY_OK)))
				continue;
			gb_ob_reference(cur->job);
			jobs[n++] = cur->job;
		}
	}
	mutex_unlock(&gb_ps_job_lock);
	for (i = 0; i < n; i++) {
		if (NT_SUCCESS(st))
			st = gb_ps_job_assign(jobs[i], child);
		gb_ob_dereference(jobs[i]);
	}
	kfree(jobs);
	return st;
}

NTSTATUS gb_ps_job_is_member(PEPROCESS process, struct gb_ps_job *job)
{
	struct gb_ps_object *proc_obj;
	struct gb_ps_job_link *cur;
	bool found = false;

	rcu_read_lock();
	proc_obj = gb_ps_from_body(process);
	rcu_read_unlock();
	if (!proc_obj || !proc_obj->is_process)
		return 0x00000123; /* STATUS_PROCESS_NOT_IN_JOB */

	mutex_lock(&gb_ps_job_lock);
	if (!job) {
		found = !list_empty(&proc_obj->job_links);
	} else {
		list_for_each_entry(cur, &proc_obj->job_links, proc_node) {
			if (cur->job == job) {
				found = true;
				break;
			}
		}
	}
	mutex_unlock(&gb_ps_job_lock);
	return found ? 0x00000124 : 0x00000123; /* STATUS_PROCESS_IN_JOB / NOT_IN_JOB */
}

struct gb_ps_job *gb_ps_job_reference_for_process(PEPROCESS process)
{
	struct gb_ps_object *proc_obj;
	struct gb_ps_job *job = NULL;

	rcu_read_lock();
	proc_obj = gb_ps_from_body(process);
	rcu_read_unlock();
	if (!proc_obj || !proc_obj->is_process)
		return NULL;

	mutex_lock(&gb_ps_job_lock);
	if (!list_empty(&proc_obj->job_links)) {
		struct gb_ps_job_link *first =
			list_first_entry(&proc_obj->job_links, struct gb_ps_job_link, proc_node);

		job = first->job;
		gb_ob_reference(job);
	}
	mutex_unlock(&gb_ps_job_lock);
	return job;
}

NTSTATUS gb_ps_job_query_pids(struct gb_ps_job *job, u64 *out, u32 max_pids,
			      u32 *total_out, u32 *written_out)
{
	struct gb_ps_job_link *cur;
	u32 total = 0, written = 0;

	mutex_lock(&gb_ps_job_lock);
	list_for_each_entry(cur, &job->members, job_node) {
		total++;
		if (written < max_pids)
			out[written++] = (u64)(uintptr_t)gb_ps_process_id((PEPROCESS)cur->proc->body);
	}
	mutex_unlock(&gb_ps_job_lock);
	*total_out = total;
	*written_out = written;
	return total > written ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

NTSTATUS gb_ps_job_terminate(struct gb_ps_job *job, NTSTATUS exit_status)
{
	struct gb_ps_job_link *cur;
	PEPROCESS *victims = NULL;
	size_t count = 0, cap = 0, i;

	mutex_lock(&gb_ps_job_lock);
	job->terminated = true;
	list_for_each_entry(cur, &job->members, job_node)
		cap++;
	if (cap) {
		victims = kmalloc_array(cap, sizeof(*victims), GFP_KERNEL);
		if (victims) {
			list_for_each_entry(cur, &job->members, job_node) {
				if (count >= cap || !gb_ps_reference((PEPROCESS)cur->proc->body))
					continue;
				victims[count++] = (PEPROCESS)cur->proc->body;
				cur->proc->ended_with_job = true;
			}
			job->total_terminated_processes += (u32)count;
		}
	}
	mutex_unlock(&gb_ps_job_lock);

	for (i = 0; i < count; i++) {
		gb_ps_terminate_process(victims[i], exit_status);
		gb_ps_dereference(victims[i]);
	}
	kfree(victims);
	gb_ke_signal_object(&job->header);
	return STATUS_SUCCESS;
}

struct gb_ps_job_note {
	PVOID job;
	PVOID iocp;
	PVOID zero_iocp; /* for the message that no program is left */
	u64   key;
	u64   msg;
};

static void gb_ps_job_on_process_exit(struct gb_ps_object *proc_obj)
{
	struct gb_ps_job_link *cur, *tmp;
	struct gb_ps_job_note *notes = NULL;
	size_t n = 0, cap = 0, i;
	s32 exit_st;
	u64 pid_val;

	exit_st = READ_ONCE(*(s32 *)gb_ps_at(proc_obj, L.eprocess_exit_status));
	pid_val = (u64)(uintptr_t)gb_ps_process_id((PEPROCESS)proc_obj->body);

	mutex_lock(&gb_ps_job_lock);
	list_for_each_entry(cur, &proc_obj->job_links, proc_node)
		cap++;
	if (cap)
		notes = kmalloc_array(cap, sizeof(*notes), GFP_KERNEL);
	if (!notes) {
		while (!list_empty(&proc_obj->job_links)) {
			struct gb_ps_job_link *link = list_first_entry(&proc_obj->job_links,
								       struct gb_ps_job_link,
								       proc_node);
			struct gb_ps_job *job = link->job;

			gb_ps_job_keep_usage(link);
			list_del(&link->job_node);
			list_del(&link->proc_node);
			if (job->active_processes > 0)
				job->active_processes--;
			kfree(link);
			mutex_unlock(&gb_ps_job_lock);
			gb_ob_dereference(job);
			mutex_lock(&gb_ps_job_lock);
		}
		mutex_unlock(&gb_ps_job_lock);
		return;
	}
	list_for_each_entry_safe(cur, tmp, &proc_obj->job_links, proc_node) {
		struct gb_ps_job *job = cur->job;

		gb_ps_job_keep_usage(cur);
		list_del(&cur->job_node);
		list_del(&cur->proc_node);
		if (job->active_processes > 0)
			job->active_processes--;
		if (notes && n < cap) {
			notes[n].job = job;
			notes[n].key = job->iocp_key;
			notes[n].msg = gb_ps_job_calls_abnormal((u32)exit_st) ? GB_JOB_MSG_ABNORMAL_EXIT :
										GB_JOB_MSG_EXIT_PROCESS;
			/* Who terminates a job is not told about each of its programs. */
			notes[n].iocp = proc_obj->ended_with_job ? NULL :
						gb_ps_job_port_for(job, notes[n].msg);
			notes[n].zero_iocp = job->active_processes ? NULL :
					     gb_ps_job_port_for(job, GB_JOB_MSG_ACTIVE_PROCESS_ZERO);
			n++;
		}
		kfree(cur);
	}
	mutex_unlock(&gb_ps_job_lock);

	for (i = 0; i < n; i++) {
		if (notes[i].iocp) {
			gb_iocp_post(notes[i].iocp, notes[i].key, pid_val, STATUS_SUCCESS,
				     notes[i].msg);
			gb_ob_dereference(notes[i].iocp);
		}
		if (notes[i].zero_iocp) {
			gb_iocp_post(notes[i].zero_iocp, notes[i].key, 0, STATUS_SUCCESS,
				     GB_JOB_MSG_ACTIVE_PROCESS_ZERO);
			gb_ob_dereference(notes[i].zero_iocp);
		}
		gb_ob_dereference(notes[i].job);
	}
	kfree(notes);
}

static void gb_ps_job_close(PEPROCESS process, PVOID object, ULONG handle_count)
{
	struct gb_ps_job *job = object;
	u32 limit_flags;

	(void)process;
	if (handle_count != 1U)
		return;
	mutex_lock(&gb_ps_job_lock);
	limit_flags = gb_ps_job_limit_flags(job);
	mutex_unlock(&gb_ps_job_lock);
	if (limit_flags & GB_JOB_LIMIT_KILL_ON_JOB_CLOSE) {
		gb_ps_job_give_port(job, NULL, 0); /* nobody hears of this end */
		gb_ps_job_terminate(job, STATUS_SUCCESS);
	}
}

static void gb_ps_job_delete(PVOID object)
{
	struct gb_ps_job *job = object;
	struct gb_ps_job_link *cur, *tmp;
	PVOID iocp;

	mutex_lock(&gb_ps_job_lock);
	list_for_each_entry_safe(cur, tmp, &job->members, job_node) {
		list_del(&cur->job_node);
		list_del(&cur->proc_node);
		kfree(cur);
	}
	iocp = job->iocp;
	job->iocp = NULL;
	mutex_unlock(&gb_ps_job_lock);
	if (iocp)
		gb_ob_dereference(iocp);
	kfree(job->gone);
	gb_job_exit(job);
}

static const struct gb_ob_native_procs gb_ps_job_procs = {
	.close_proc = gb_ps_job_close,
	.delete_proc = gb_ps_job_delete,
};

const void *gb_ps_get_thread_activity_id(PETHREAD thread)
{
	struct gb_ps_object *obj = gb_ps_from_body(thread);

	if (!obj || obj->is_process)
		return NULL;
	return READ_ONCE(obj->activity_id);
}

PVOID gb_ps_top_level_irp(PETHREAD thread)
{
	const struct gb_ps_object *obj = gb_ps_from_body(thread);

	return obj && !obj->is_process ? READ_ONCE(obj->top_level_irp) : NULL;
}

void gb_ps_set_top_level_irp(PETHREAD thread, PVOID irp)
{
	struct gb_ps_object *obj = gb_ps_from_body(thread);

	if (obj && !obj->is_process)
		WRITE_ONCE(obj->top_level_irp, irp);
}

const void *gb_ps_set_thread_activity_id(PETHREAD thread, const void *activity_id)
{
	struct gb_ps_object *obj = gb_ps_from_body(thread);
	const void *prev;

	if (!obj || obj->is_process)
		return NULL;
	prev = READ_ONCE(obj->activity_id);
	WRITE_ONCE(obj->activity_id, activity_id);
	return prev;
}

int gb_ps_types_init(void)
{
	static const WCHAR proc_name[] = { 'P', 'r', 'o', 'c', 'e', 's', 's', 0 };
	static const WCHAR thrd_name[] = { 'T', 'h', 'r', 'e', 'a', 'd', 0 };
	static const WCHAR tsc_name[] = {
		'T', 'h', 'r', 'e', 'a', 'd', 'S', 't', 'a', 't', 'e', 'C', 'h', 'a', 'n', 'g', 'e', 0
	};
	static const WCHAR psc_name[] = {
		'P', 'r', 'o', 'c', 'e', 's', 's', 'S', 't', 'a', 't', 'e', 'C', 'h', 'a', 'n', 'g', 'e', 0
	};
	static const WCHAR job_name[] = { 'J', 'o', 'b', 0 };
	struct gb_object_type_initializer init;
	NTSTATUS st;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020410U; /* STANDARD_RIGHTS_READ | VM_READ | QUERY_INFO */
	init.GenericMapping[1] = 0x00020BEAU; /* STANDARD_RIGHTS_WRITE | CREATE/VM_WRITE/SET_INFO */
	init.GenericMapping[2] = 0x00121001U; /* STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | QUERY_LIMITED | TERMINATE */
	init.GenericMapping[3] = 0x001FFFFFU; /* PROCESS_ALL_ACCESS */
	init.ValidAccessMask = 0x001FFFFFU;
	init.DefaultNonPagedPoolCharge = L.eprocess_size;
	st = gb_ob_create_type(proc_name, &init, NULL, &gb_ps_process_type);
	if (!NT_SUCCESS(st))
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020048U; /* STANDARD_RIGHTS_READ | GET_CONTEXT | QUERY_INFO */
	init.GenericMapping[1] = 0x00020037U; /* STANDARD_RIGHTS_WRITE | TERMINATE/SUSPEND/SET */
	init.GenericMapping[2] = 0x00121800U; /* STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE | QUERY_LIMITED | RESUME */
	init.GenericMapping[3] = 0x001FFFFFU; /* THREAD_ALL_ACCESS */
	init.ValidAccessMask = 0x001FFFFFU;
	init.DefaultNonPagedPoolCharge = L.ethread_size;
	st = gb_ob_create_type(thrd_name, &init, NULL, &gb_ps_thread_type);
	if (!NT_SUCCESS(st)) {
		gb_ps_process_type = NULL;
		return -ENOMEM;
	}

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00020002U;
	init.GenericMapping[2] = 0x00120000U;
	init.GenericMapping[3] = 0x001F0003U;
	init.ValidAccessMask = 0x001F0003U;
	init.DefaultNonPagedPoolCharge = sizeof(struct gb_ps_state_change);
	st = gb_ob_create_type(tsc_name, &init, &gb_ps_state_change_procs,
			       &gb_ps_thread_state_change_type);
	if (!NT_SUCCESS(st)) {
		gb_ps_thread_type = NULL;
		gb_ps_process_type = NULL;
		return -ENOMEM;
	}
	st = gb_ob_create_type(psc_name, &init, &gb_ps_state_change_procs,
			       &gb_ps_process_state_change_type);
	if (!NT_SUCCESS(st)) {
		gb_ps_thread_state_change_type = NULL;
		gb_ps_thread_type = NULL;
		gb_ps_process_type = NULL;
		return -ENOMEM;
	}

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE | GB_OBTYPE_SECURITY_REQUIRED | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020004U; /* STANDARD_RIGHTS_READ | JOB_OBJECT_QUERY */
	init.GenericMapping[1] = 0x0002001BU; /* STANDARD_RIGHTS_WRITE | ASSIGN/SET/TERMINATE/SEC */
	init.GenericMapping[2] = 0x00120000U; /* STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE */
	init.GenericMapping[3] = 0x001F003FU; /* JOB_OBJECT_ALL_ACCESS */
	init.ValidAccessMask = 0x001F003FU;
	init.DefaultNonPagedPoolCharge = sizeof(struct gb_ps_job);
	st = gb_ob_create_type(job_name, &init, &gb_ps_job_procs, &gb_ps_job_type);
	if (!NT_SUCCESS(st)) {
		gb_ps_process_state_change_type = NULL;
		gb_ps_thread_state_change_type = NULL;
		gb_ps_thread_type = NULL;
		gb_ps_process_type = NULL;
		return -ENOMEM;
	}

	if (gb_scheduler_init()) {
		gb_ps_job_type = NULL;
		gb_ps_process_state_change_type = NULL;
		gb_ps_thread_state_change_type = NULL;
		gb_ps_thread_type = NULL;
		gb_ps_process_type = NULL;
		return -ENOMEM;
	}
	return 0;
}

void gb_ps_types_exit(void)
{
	gb_scheduler_exit();
	gb_ps_job_type = NULL;
	gb_ps_process_state_change_type = NULL;
	gb_ps_thread_state_change_type = NULL;
	gb_ps_thread_type = NULL;
	gb_ps_process_type = NULL;
}

int gb_ps_init(void)
{
	gb_ps_wq = alloc_workqueue("glassbone_ps", WQ_UNBOUND, 0);
	if (!gb_ps_wq)
		return -ENOMEM;
	gb_ps_system = gb_ps_alloc(true);
	if (!gb_ps_system) {
		destroy_workqueue(gb_ps_wq);
		gb_ps_wq = NULL;
		return -ENOMEM;
	}
	gb_ps_init_process_body(gb_ps_system, GB_PS_SYSTEM_PROCESS_ID, 0,
				gb_ps_task_start_time(&init_task), "System");
	*(u8 *)gb_ps_at(gb_ps_system, L.eprocess_protection) = 0x72U; /* PsProtectedSignerWinSystem-Protected */
	*(u32 *)gb_ps_at(gb_ps_system, L.eprocess_flags3) |= GB_EPROCESS_FLAGS3_SYSTEM_PROCESS;
	*(PVOID *)gb_ps_at(gb_ps_system, L.eprocess_object_table) = gb_ob_get_kernel_table();
	gb_ps_system->session_id = GB_PS_SYSTEM_SESSION;
	gb_ps_publish(gb_ps_system);

	gb_ps_exit_tp = NULL;
	for_each_kernel_tracepoint(gb_ps_find_exit_tp, &gb_ps_exit_tp);
	if (gb_ps_exit_tp &&
	    tracepoint_probe_register(gb_ps_exit_tp, (void *)gb_ps_exit_probe, NULL))
		gb_ps_exit_tp = NULL;
	return 0;
}

static bool gb_ps_tasks_remain(void)
{
	struct gb_ps_object *obj;
	unsigned long flags;
	bool found = false;
	int bkt;

	gb_ps_reap();
	spin_lock_irqsave(&gb_ps_lock, flags);
	hash_for_each(gb_ps_by_tgid, bkt, obj, by_pid) {
		struct task_struct *task;

		rcu_read_lock();
		task = pid_task(obj->pid, PIDTYPE_TGID);
		found = found || (task && !(task->flags & PF_KTHREAD) && !same_thread_group(task, current));
		rcu_read_unlock();
	}
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	return found;
}

/*
 * The module is about to go: nobody has the device open. A program closes it before it is reported as
 * ended, and its handles are closed after that. Until then the drivers must stay.
 */
void gb_ps_await_cleanups(void)
{
	enum { TASKS_MS = 1000, CLEANUPS_MS = 30000 };

	for (int waited = 0; waited < TASKS_MS && gb_ps_tasks_remain(); waited++)
		msleep(1);
	if (!wait_event_timeout(gb_ps_cleanups_done, !atomic_read(&gb_ps_cleanups), msecs_to_jiffies(CLEANUPS_MS)))
		pr_warn("glassbone: %d ended programs and threads are not cleaned up yet\n", atomic_read(&gb_ps_cleanups));
}

/* With their waits ended, those that were late */
void gb_ps_flush_cleanups(void)
{
	if (gb_ps_wq)
		flush_workqueue(gb_ps_wq);
}

void gb_ps_exit(void)
{
	struct gb_ps_object *obj;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	if (gb_ps_exit_tp) {
		tracepoint_probe_unregister(gb_ps_exit_tp, (void *)gb_ps_exit_probe, NULL);
		tracepoint_synchronize_unregister();
		gb_ps_exit_tp = NULL;
	}
	if (gb_ps_wq) {
		destroy_workqueue(gb_ps_wq);
		gb_ps_wq = NULL;
	}

	/* All drivers are gone: free every object regardless of outstanding references. */
	spin_lock_irqsave(&gb_ps_lock, flags);
	hash_for_each_safe(gb_ps_by_body, bkt, tmp, obj, by_body) {
		hash_del_rcu(&obj->by_body);
		if (obj->pid_hashed)
			hash_del_rcu(&obj->by_pid);
		call_rcu(&obj->rcu, gb_ps_free_rcu);
	}
	gb_ps_system = NULL;
	spin_unlock_irqrestore(&gb_ps_lock, flags);
	rcu_barrier();
}

/* Whether the current thread shows messages for hard errors (IoGetThreadHardErrorMode) */
bool gb_ps_thread_shows_hard_errors(void)
{
	PETHREAD thread = gb_ps_current_thread();

	return !thread || !(READ_ONCE(*(u32 *)gb_ps_at(thread, L.ethread_cross_thread_flags)) & GB_ETHREAD_CROSS_NO_HARD_ERRORS);
}

/* Returns what was valid before */
bool gb_ps_thread_set_hard_errors(bool shown)
{
	PETHREAD thread = gb_ps_current_thread();
	atomic_t *flags;
	int before;

	if (!thread)
		return true;
	flags = (atomic_t *)gb_ps_at(thread, L.ethread_cross_thread_flags);
	before = shown ? atomic_fetch_andnot(GB_ETHREAD_CROSS_NO_HARD_ERRORS, flags) : atomic_fetch_or(GB_ETHREAD_CROSS_NO_HARD_ERRORS, flags);
	return !(before & GB_ETHREAD_CROSS_NO_HARD_ERRORS);
}
