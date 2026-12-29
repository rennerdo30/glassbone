// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel I/O Completion Ports, Wait Completion Packets, and Worker Factories
 * (docs/KERNEL.md, stage K6b).
 *
 * Implements three first-class Object Manager types:
 *   - IoCompletion (DISPATCHER_HEADER at offset 0, SignalState == queue depth)
 *   - WaitCompletionPacket (fires natively from nt_ke.c on any kernel Event,
 *     Timer, Process, Thread, Mutant, or Semaphore without IRQ allocation)
 *   - TpWorkerFactory (bound to a kernel IoCompletion object; drives ntdll's
 *     TppWorkerThread pool directly in Ring 0)
 */
#include <linux/kernel.h>
#include <linux/hash.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/wait.h>
#include <linux/kthread.h>
#include <linux/sched/signal.h>
#include <linux/ktime.h>
#include <linux/uaccess.h>

#include <linux/sched/mm.h>
#include "../include/glassbone_uapi.h"
#include "driver_host.h"
#include "nt_se.h"
#include "nt_exports.h"
#include "nt_iocp.h"
#include "nt_alpc.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"
#include "nt_thread.h"
#include "nt_win32k_exports.h"
#include "nt_wmi.h"
#include "nt_caller.h"
#include "nt_worker.h"

#define GB_IOCP_ALL_ACCESS        0x001F0003U
#define GB_WAIT_PKT_SET_STATE     0x0001U
#define GB_WAIT_PKT_ALL_ACCESS    0x000F0001U
#define GB_WF_RELEASE_WORKER      0x0001U
#define GB_WF_WAIT                0x0002U
#define GB_WF_SET_INFORMATION     0x0004U
#define GB_WF_QUERY_INFORMATION   0x0008U
#define GB_WF_READY_WORKER        0x0010U
#define GB_WF_SHUTDOWN            0x0020U
#define GB_WF_ALL_ACCESS          0x001F00FFU
#define GB_OBJ_INHERIT            0x00000002U

#define GB_STATUS_KERNEL_APC      ((NTSTATUS)0x00000100L)

#define GB_WF_INFO_IDLE_TIMEOUT   2U
#define GB_WF_INFO_BINDING_COUNT  3U
#define GB_WF_INFO_THREAD_MAX     5U
#define GB_WF_INFO_THREAD_MIN     4U
#define GB_WF_INFO_PAUSED         6U
#define GB_WF_INFO_BASIC          7U
#define GB_WF_INFO_THREAD_GOAL    8U
#define GB_WF_INFO_CALLBACK_TYPE  9U
#define GB_WF_INFO_STACK          10U
#define GB_WF_INFO_PRIORITY       11U
#define GB_WF_INFO_TIMEOUT_WAITERS 12U
#define GB_WF_INFO_FLAGS          13U
#define GB_WF_INFO_THREAD_SOFTMAX 14U
#define GB_WF_INFO_CPU_SETS       15U
#define GB_STATUS_CPU_SET_INVALID ((NTSTATUS)0xC00001AFL)
#define GB_WF_CALLBACK_LONG       1U /* a callback that takes long; every thread may say so */
#define GB_WF_CALLBACK_TYPES      4U
/* How long a thread waits for work: 1 second to 10 minutes, at first 67 seconds, in units of 100 ns */
#define GB_WF_IDLE_SHORTEST       (-10000000LL)
#define GB_WF_IDLE_LONGEST        (-6000000000LL)
#define GB_WF_IDLE_DEFAULT        (-670000000LL)

POBJECT_TYPE gb_io_completion_type;
POBJECT_TYPE gb_wait_pkt_type;
POBJECT_TYPE gb_wf_type;

/* Exact x64 FILE_IO_COMPLETION_INFORMATION (32 bytes) */
struct gb_iocp_entry_u {
	u64 key_context;
	u64 apc_context;
	s32 io_status;
	u32 _pad;
	u64 io_info;
};

/* Exact x64 WORKER_FACTORY_BASIC_INFORMATION (120 bytes) */
struct gb_wf_basic_info_u {
	s64 timeout;
	s64 retry_timeout;
	s64 idle_timeout;
	u8  paused;
	u8  timer_set;
	u8  queued_to_ex_worker;
	u8  may_create;
	u8  create_in_progress;
	u8  inserted_into_queue;
	u8  shutdown;
	u8  _pad0;
	u32 binding_count;
	u32 thread_minimum;
	u32 thread_maximum;
	u32 pending_worker_count;
	u32 waiting_worker_count;
	u32 total_worker_count;
	u32 release_count;
	s64 infinite_wait_goal;
	u64 start_routine;
	u64 start_parameter;
	u64 process_id;
	u64 stack_reserve;
	u64 stack_commit;
	s32 last_thread_creation_status;
	u32 _pad1;
};

struct gb_iocp_packet {
	struct list_head node;
	u64 key_ctx;
	u64 apc_ctx;
	s32 status;
	u64 info;
	bool is_inline; /* embedded inside gb_wait_pkt_obj or gb_driver_packet; do not kfree */
	struct gb_wait_pkt_obj *owner_wait_pkt;
	bool of_driver; /* in a gb_driver_packet */
};

/* The packet as drivers know it. pcw.sys fills in the context here itself, after it has the packet. */
struct gb_mini_packet {
	LIST_ENTRY entry;
	ULONG type;
	PVOID key, apc;
	NTSTATUS status;
	ULONG_PTR info;
	PVOID routine, context;
	BOOLEAN allocated;
};
static_assert(offsetof(struct gb_mini_packet, context) == 0x40);

struct gb_driver_packet {
	struct gb_mini_packet seen;
	struct gb_iocp_packet packet;
};

struct gb_iocp_obj {
	DISPATCHER_HEADER header; /* offset 0: Type=QueueObject(4), SignalState=depth */
	struct list_head all_node;
	spinlock_t lock;
	wait_queue_head_t wq;
	struct list_head packets;
	u32 depth;
	u32 max_concurrency;
	struct gb_wf_group *starters; /* who starts threads for the factories of this port */
	bool many_starters;           /* its factories belong to several programs */
	atomic_t idle_workers;        /* threads of those factories that wait for a packet */
};

struct gb_wait_pkt_obj {
	struct hlist_node global_node; /* in gb_wait_pkts while armed */
	bool armed;                   /* waiting for target_obj to signal */
	bool in_iocp_queue;           /* inline_pkt currently sits in iocp->packets */
	PVOID target_obj;             /* referenced waitable object */
	PVOID signal;                 /* what is signaled for it: the object, or the event in a file */
	PVOID iocp_obj;               /* referenced gb_iocp_obj */
	struct gb_iocp_packet inline_pkt;
};

struct gb_wf_obj {
	spinlock_t lock;
	struct list_head node, workers;
	struct pid *owner;
	struct mm_struct *mm;
	u64 ticket;
	u32 starting;
	u32 bindings;
	u32 soft_max;
	u32 creation_flags;
	PVOID iocp_obj; /* referenced gb_iocp_obj */
	u64 start_routine;
	u64 start_param;
	u64 stack_reserve;
	u64 stack_commit;
	u64 process_id;
	s64 idle_timeout;
	s32 priority;  /* added to that of its threads */
	u32 min_threads;
	u32 max_threads;
	u32 waiting_workers;
	u32 total_workers;
	u32 pending_releases;
	bool shutdown;
};

/* Global list of armed WaitCompletionPackets (IRQ-safe spinlock, never held across sleep). */
static DEFINE_SPINLOCK(gb_wait_pkt_lock);
/* Armed packets, by the object they wait for */
#define GB_WAIT_PKT_HASH_BITS 9
static struct hlist_head gb_wait_pkts[1 << GB_WAIT_PKT_HASH_BITS];

static struct hlist_head *gb_wait_pkts_of(const void *object)
{
	return &gb_wait_pkts[hash_ptr(object, GB_WAIT_PKT_HASH_BITS)];
}
static DEFINE_SPINLOCK(gb_iocp_all_lock);
static LIST_HEAD(gb_iocp_all_list);

static inline bool gb_iocp_kthread_stopping(void)
{
	return (current->flags & PF_KTHREAD) &&
	       (kthread_should_stop() || gb_ke_is_unloading() ||
		gb_call_user_wait_is_over());
}

/* ---- Object Manager Delete Procedures ---- */

/* Without locks: tells drivers that these packets have left the port. They may use them again at once. */
static void gb_iocp_give_back(struct list_head *packets)
{
	while (!list_empty(packets)) {
		struct gb_driver_packet *p = list_first_entry(packets, struct gb_driver_packet, packet.node);

		list_del_init(&p->packet.node);
		if (p->seen.routine)
			gb_win64_call_on_worker(p->seen.routine, (const u64[]){ (u64)(uintptr_t)p, (u64)(uintptr_t)p->seen.context }, 2);
	}
}

static void gb_iocp_delete(PVOID obj)
{
	struct gb_iocp_obj *iocp = obj;
	struct gb_iocp_packet *pkt, *tmp;
	unsigned long flags;
	LIST_HEAD(drivers);

	spin_lock_irqsave(&gb_iocp_all_lock, flags);
	list_del_init(&iocp->all_node);
	spin_unlock_irqrestore(&gb_iocp_all_lock, flags);

	spin_lock_irqsave(&iocp->lock, flags);
	list_for_each_entry_safe(pkt, tmp, &iocp->packets, node) {
		list_del_init(&pkt->node);
		if (pkt->is_inline && pkt->owner_wait_pkt)
			pkt->owner_wait_pkt->in_iocp_queue = false;
		else if (pkt->of_driver)
			list_add_tail(&pkt->node, &drivers);
		else if (!pkt->is_inline)
			kfree(pkt);
	}
	iocp->depth = 0;
	spin_unlock_irqrestore(&iocp->lock, flags);
	gb_iocp_give_back(&drivers);
}

/*
 * Ends the association of a packet. A packet that already fired and still sits in its queue is
 * only taken out with take_queued; otherwise nothing changes and the answer is "pending".
 */
static NTSTATUS gb_wait_pkt_cancel(struct gb_wait_pkt_obj *wp, bool take_queued)
{
	PVOID old_target, old_iocp;
	NTSTATUS st = STATUS_CANCELLED; /* never associated, or already delivered */
	unsigned long flags;

	spin_lock_irqsave(&gb_wait_pkt_lock, flags);
	if (wp->armed) {
		hlist_del_init(&wp->global_node);
		wp->armed = false;
		st = STATUS_SUCCESS;
	} else if (wp->iocp_obj) {
		struct gb_iocp_obj *iocp = wp->iocp_obj;

		spin_lock(&iocp->lock);
		if (wp->in_iocp_queue && !take_queued) {
			st = STATUS_PENDING;
		} else if (wp->in_iocp_queue) {
			list_del_init(&wp->inline_pkt.node);
			wp->in_iocp_queue = false;
			if (iocp->depth > 0)
				iocp->depth--;
			gb_ke_update_signal_state(&iocp->header, (LONG)iocp->depth);
			st = STATUS_SUCCESS;
		}
		spin_unlock(&iocp->lock);
	}
	if (st == STATUS_PENDING) {
		spin_unlock_irqrestore(&gb_wait_pkt_lock, flags);
		return st;
	}
	old_target = wp->target_obj;
	old_iocp = wp->iocp_obj;
	wp->target_obj = NULL;
	wp->iocp_obj = NULL;
	spin_unlock_irqrestore(&gb_wait_pkt_lock, flags);

	if (old_target)
		gb_ob_dereference(old_target);
	if (old_iocp)
		gb_ob_dereference(old_iocp);
	return st;
}

static void gb_wait_pkt_delete(PVOID obj)
{
	gb_wait_pkt_cancel(obj, true);
}

/* No callback can run in the task which happened to queue the packet.
 * The launcher blocks here and only creates the Linux thread. The factory
 * chooses its entry point, accounts for starts and owns all dispatch policy.
 * Group lock -> factory lock. No port lock or user access under either.
 *
 * Every program has a thread that waits here to start others. With one list and one queue for all,
 * every packet on any port woke the threads of all programs, and each one looked through the
 * factories of all: with 150 programs that was nearly the whole time of eight processors. */
#define GB_WF_GROUP_BITS 8

struct gb_wf_group {
	spinlock_t lock;
	struct list_head factories;
	wait_queue_head_t wq;
};

static struct gb_wf_group gb_wf_groups[1 << GB_WF_GROUP_BITS];
static atomic64_t gb_next_worker = ATOMIC64_INIT(0);
static atomic_t gb_joined_workers = ATOMIC_INIT(0);

struct gb_factory_worker {
	struct list_head node;
	struct pid *tid;
	bool starting;
};

static struct gb_wf_group *gb_wf_group_of(const struct pid *program)
{
	return &gb_wf_groups[hash_ptr(program, GB_WF_GROUP_BITS)];
}

static bool gb_wf_ours(const struct gb_wf_obj *wf)
{
	return wf->owner == task_tgid(current) && wf->mm == current->mm;
}

/* Hold at most one outstanding start per factory, even with multiple
 * waiters. Never submit another start for data an idle thread can consume.
 * The caller holds the factory's lock. */
static bool gb_wf_needs_thread(const struct gb_wf_obj *wf)
{
	const struct gb_iocp_obj *port = wf->iocp_obj;
	u32 limit = wf->max_threads;

	if (wf->soft_max)
		limit = min(limit, max(wf->soft_max, wf->min_threads));
	return !wf->shutdown && !wf->ticket && !wf->starting && wf->total_workers < limit &&
	       (wf->total_workers < wf->min_threads ||
		max(READ_ONCE(port->depth), wf->pending_releases) > wf->waiting_workers);
}

/* After a change of a factory, without its lock */
static void gb_wf_wake_starter(const struct gb_wf_obj *wf)
{
	gb_iocp_wake_starter(wf->owner);
}

/* Programs share these queues. The start may be for another one than the first that wakes. */
void gb_iocp_wake_starter(const struct pid *program)
{
	wake_up_interruptible_all(&gb_wf_group_of(program)->wq);
}

static bool gb_wf_take(struct gb_worker_start *req)
{
	struct gb_wf_group *group = gb_wf_group_of(task_tgid(current));
	struct gb_wf_obj *wf;
	unsigned long flags;

	if (gb_thread_start_take(req, atomic64_inc_return(&gb_next_worker)))
		return true;
	spin_lock_irqsave(&group->lock, flags);
	list_for_each_entry(wf, &group->factories, node) {
		if (!gb_wf_ours(wf))
			continue;
		spin_lock(&wf->lock);
		if (gb_wf_needs_thread(wf)) {
			wf->ticket = atomic64_inc_return(&gb_next_worker);
			req->ticket = wf->ticket;
			req->flags = wf->creation_flags;
			req->start_routine = wf->start_routine;
			req->start_parameter = wf->start_param;
			req->stack_commit = wf->stack_commit;
			req->stack_reserve = wf->stack_reserve;
			spin_unlock(&wf->lock);
			break;
		}
		spin_unlock(&wf->lock);
	}
	spin_unlock_irqrestore(&group->lock, flags);
	return req->ticket != 0;
}

static int gb_wf_finish(u64 ticket, bool join)
{
	struct gb_wf_group *group = gb_wf_group_of(task_tgid(current));
	struct gb_factory_worker *worker = NULL;
	struct gb_wf_obj *wf;
	unsigned long flags;
	s32 priority = 0;
	u64 start = 0;
	int rc = -ENOENT;

	if (join) {
		worker = kzalloc(sizeof(*worker), GFP_KERNEL);
		if (!worker)
			return -ENOMEM;
	}
	spin_lock_irqsave(&group->lock, flags);
	list_for_each_entry(wf, &group->factories, node) {
		if (!gb_wf_ours(wf))
			continue;
		spin_lock(&wf->lock);
		if (wf->ticket != ticket) {
			spin_unlock(&wf->lock);
			continue;
		}
		wf->ticket = 0;
		rc = 0;
		if (join) {
			struct gb_factory_worker *iter;

			if (wf->shutdown || wf->total_workers >= wf->max_threads)
				rc = -ECANCELED;
			list_for_each_entry(iter, &wf->workers, node)
				if (iter->tid == task_pid(current))
					rc = -EALREADY;
			if (!rc) {
				worker->tid = get_pid(task_pid(current));
				worker->starting = true;
				list_add_tail(&worker->node, &wf->workers);
				worker = NULL;
				wf->starting++;
				wf->total_workers++;
				atomic_inc(&gb_joined_workers);
				priority = wf->priority;
				start = wf->start_routine;
			}
		}
		spin_unlock(&wf->lock);
		break;
	}
	spin_unlock_irqrestore(&group->lock, flags);
	kfree(worker);
	if (start)
		WRITE_ONCE(*(u64 *)gb_ps_field(gb_ps_current_thread(), gb_ps_layout.ethread_win32_start_address), start);
	if (priority)
		gb_ps_set_thread_priority_delta(gb_ps_current_thread(), priority, NULL);
	if (!join || rc)
		wake_up_interruptible(&group->wq);
	return rc;
}

int gb_iocp_worker_start(unsigned long arg)
{
	struct gb_worker_start req;
	void __user *p = (void __user *)arg;
	int rc;

	if (copy_from_user(&req, p, sizeof(req)))
		return -EFAULT;
	if (req.flags || req.start_routine || req.start_parameter || req.stack_commit || req.stack_reserve)
		return -EINVAL;
	switch (req.op) {
	case GB_WORKER_WAIT:
	case GB_WORKER_TRY:
		if (req.ticket)
			return -EINVAL;
		if (req.op == GB_WORKER_TRY) {
			if (!gb_wf_take(&req))
				return -EAGAIN;
		} else {
			rc = wait_event_interruptible(gb_wf_group_of(task_tgid(current))->wq,
						      gb_wf_take(&req));
			if (rc)
				return rc;
		}
		if (copy_to_user(p, &req, sizeof(req))) {
			gb_wf_finish(req.ticket, false);
			return -EFAULT;
		}
		return 0;
	case GB_WORKER_JOIN:
	case GB_WORKER_DROP:
		if (!req.ticket)
			return -EINVAL;
		rc = gb_thread_start_finish(req.ticket, req.op == GB_WORKER_JOIN);
		if (rc == -ENOENT)
			return gb_wf_finish(req.ticket, req.op == GB_WORKER_JOIN);
		if (rc || req.op == GB_WORKER_DROP)
			return rc;
		req.flags = GB_WORKER_HELD;
		return copy_to_user(p, &req, sizeof(req)) ? -EFAULT : 0;
	case GB_WORKER_ARM:
		return NT_SUCCESS(gb_ps_hold_start(gb_ps_current_thread())) ? 0 : -ECANCELED;
	case GB_WORKER_HOLD:
		return NT_SUCCESS(gb_ps_wait_for_start(gb_ps_current_thread())) ? 0 : -ECANCELED;
	default:
		return -EINVAL;
	}
}

static void gb_wf_forget(struct gb_wf_obj *wf, struct gb_factory_worker *worker)
{
	if (worker->starting)
		wf->starting--;
	wf->total_workers--;
	atomic_dec(&gb_joined_workers);
	list_del(&worker->node);
	put_pid(worker->tid);
	kfree(worker);
}

void gb_iocp_worker_exit(struct task_struct *task)
{
	struct gb_wf_group *group = gb_wf_group_of(task_tgid(task));
	struct gb_factory_worker *worker, *next;
	struct gb_wf_obj *wf;
	unsigned long flags;
	bool changed = false;

	if (!atomic_read(&gb_joined_workers))
		return;
	spin_lock_irqsave(&group->lock, flags);
	list_for_each_entry(wf, &group->factories, node) {
		if (wf->owner != task_tgid(task))
			continue;
		spin_lock(&wf->lock);
		list_for_each_entry_safe(worker, next, &wf->workers, node) {
			if (worker->tid != task_pid(task))
				continue;
			gb_wf_forget(wf, worker);
			changed = true;
		}
		spin_unlock(&wf->lock);
	}
	spin_unlock_irqrestore(&group->lock, flags);
	if (changed)
		wake_up_interruptible(&group->wq);
}

static void gb_wf_close(PEPROCESS process, PVOID obj, ULONG count)
{
	struct gb_wf_obj *wf = obj;
	struct gb_iocp_obj *port = wf->iocp_obj;
	unsigned long flags;

	if (count != 1)
		return;
	spin_lock_irqsave(&wf->lock, flags);
	wf->shutdown = true;
	wf->ticket = 0;
	spin_unlock_irqrestore(&wf->lock, flags);
	wake_up_interruptible_all(&port->wq);
}

static void gb_wf_delete(PVOID obj)
{
	struct gb_wf_obj *wf = obj;
	struct gb_wf_group *group = gb_wf_group_of(wf->owner);
	struct gb_factory_worker *worker, *next;
	unsigned long flags;

	spin_lock_irqsave(&group->lock, flags);
	list_del_init(&wf->node);
	list_for_each_entry_safe(worker, next, &wf->workers, node)
		gb_wf_forget(wf, worker);
	spin_unlock_irqrestore(&group->lock, flags);
	put_pid(wf->owner);
	mmdrop(wf->mm);
	if (wf->iocp_obj) {
		gb_ob_dereference(wf->iocp_obj);
		wf->iocp_obj = NULL;
	}
}

static const struct gb_ob_native_procs gb_iocp_procs = {
	.delete_proc = gb_iocp_delete,
};

static const struct gb_ob_native_procs gb_wait_pkt_procs = {
	.delete_proc = gb_wait_pkt_delete,
};

static const struct gb_ob_native_procs gb_wf_procs = {
	.close_proc = gb_wf_close,
	.delete_proc = gb_wf_delete,
};

/* ---- Core Queue Helpers ---- */

static void gb_iocp_enqueue_locked(struct gb_iocp_obj *iocp, struct gb_iocp_packet *pkt)
{
	size_t i;

	list_add_tail(&pkt->node, &iocp->packets);
	iocp->depth++;
	gb_ke_update_signal_state(&iocp->header, (LONG)iocp->depth);
	wake_up_interruptible(&iocp->wq);
	if (!iocp->starters)
		return;
	/*
	 * An idle thread takes this packet. One that stops waiting instead looks again whether another
	 * thread is needed: it sees the packet, or this sees one idle thread less.
	 */
	smp_mb();
	if (iocp->depth <= (u32)atomic_read(&iocp->idle_workers))
		return;
	if (likely(!iocp->many_starters)) {
		wake_up_interruptible(&iocp->starters->wq);
		return;
	}
	for (i = 0; i < ARRAY_SIZE(gb_wf_groups); i++)
		wake_up_interruptible(&gb_wf_groups[i].wq);
}

NTSTATUS gb_iocp_post(PVOID iocp_obj, u64 key_ctx, u64 apc_ctx,
		      NTSTATUS status, u64 info)
{
	struct gb_iocp_obj *iocp = iocp_obj;
	struct gb_iocp_packet *pkt;
	unsigned long flags;

	if (!iocp)
		return STATUS_INVALID_HANDLE;

	pkt = kzalloc(sizeof(*pkt), in_atomic() || irqs_disabled() ? GFP_ATOMIC : GFP_KERNEL);
	if (!pkt)
		return STATUS_NO_MEMORY;
	INIT_LIST_HEAD(&pkt->node);
	pkt->key_ctx = key_ctx;
	pkt->apc_ctx = apc_ctx;
	pkt->status = status;
	pkt->info = info;
	pkt->is_inline = false;
	pkt->owner_wait_pkt = NULL;

	spin_lock_irqsave(&iocp->lock, flags);
	gb_iocp_enqueue_locked(iocp, pkt);
	spin_unlock_irqrestore(&iocp->lock, flags);
	return STATUS_SUCCESS;
}

PVOID NTAPI gb_IoAllocateMiniCompletionPacket(PVOID routine, PVOID context)
{
	struct gb_driver_packet *p = kzalloc(sizeof(*p), GFP_KERNEL);

	if (p) {
		INIT_LIST_HEAD(&p->packet.node);
		p->packet.is_inline = true;
		p->packet.of_driver = true;
		p->seen.routine = routine;
		p->seen.context = context;
		p->seen.allocated = true;
	}
	return p;
}

void NTAPI gb_IoFreeMiniCompletionPacket(PVOID packet)
{
	kfree(packet);
}

NTSTATUS gb_iocp_post_driver_packet(PVOID iocp_obj, u64 key_ctx, u64 apc_ctx, NTSTATUS status, u64 info, PVOID packet)
{
	struct gb_iocp_obj *iocp = iocp_obj;
	struct gb_driver_packet *p = packet;
	unsigned long flags;

	spin_lock_irqsave(&iocp->lock, flags);
	p->packet.key_ctx = key_ctx;
	p->packet.apc_ctx = apc_ctx;
	p->packet.status = status;
	p->packet.info = info;
	gb_iocp_enqueue_locked(iocp, &p->packet);
	spin_unlock_irqrestore(&iocp->lock, flags);
	return STATUS_SUCCESS;
}

static u32 gb_iocp_pop_batch(struct gb_iocp_obj *iocp, struct gb_iocp_entry_u *out, u32 max_cnt)
{
	u32 n = 0;
	unsigned long flags;
	LIST_HEAD(drivers);

	spin_lock_irqsave(&iocp->lock, flags);
	while (n < max_cnt && !list_empty(&iocp->packets)) {
		struct gb_iocp_packet *pkt = list_first_entry(&iocp->packets,
							      struct gb_iocp_packet, node);

		list_del_init(&pkt->node);
		if (iocp->depth > 0)
			iocp->depth--;
		out[n].key_context = pkt->key_ctx;
		out[n].apc_context = pkt->apc_ctx;
		out[n].io_status = pkt->status;
		out[n]._pad = 0;
		out[n].io_info = pkt->info;
		if (pkt->is_inline && pkt->owner_wait_pkt)
			pkt->owner_wait_pkt->in_iocp_queue = false;
		else if (pkt->of_driver)
			list_add_tail(&pkt->node, &drivers);
		else if (!pkt->is_inline)
			kfree(pkt);
		n++;
	}
	gb_ke_update_signal_state(&iocp->header, (LONG)iocp->depth);
	spin_unlock_irqrestore(&iocp->lock, flags);
	gb_iocp_give_back(&drivers);
	return n;
}

/*
 * Invoked by nt_ke.c outside gb_ke_lock whenever a dispatcher object transitions
 * to signaled. Fires any armed WaitCompletionPackets targeting `hdr` using their
 * pre-allocated inline packet (zero allocation, IRQ-safe).
 */
void gb_iocp_on_object_signaled(DISPATCHER_HEADER *hdr)
{
	struct gb_wait_pkt_obj *wp;
	struct hlist_node *tmp;
	struct hlist_head *waiting;
	unsigned long flags;

	if (!hdr)
		return;

	/* Every object that is signaled comes here, and nearly none has a packet waiting: gb_wait_pkt_associate() */
	smp_mb();
	waiting = gb_wait_pkts_of(hdr);
	if (hlist_empty(waiting))
		return;
	spin_lock_irqsave(&gb_wait_pkt_lock, flags);
	hlist_for_each_entry_safe(wp, tmp, waiting, global_node) {
		struct gb_iocp_obj *iocp;

		if (wp->signal != (PVOID)hdr)
			continue;
		if (!gb_ke_try_consume(hdr))
			break;

		hlist_del_init(&wp->global_node);
		wp->armed = false;
		iocp = wp->iocp_obj;
		if (iocp && !wp->in_iocp_queue) {
			spin_lock(&iocp->lock);
			wp->in_iocp_queue = true;
			gb_iocp_enqueue_locked(iocp, &wp->inline_pkt);
			spin_unlock(&iocp->lock);
		}
	}
	spin_unlock_irqrestore(&gb_wait_pkt_lock, flags);
}

/* What the service answers for its first and its third argument */
#define GB_STATUS_WAIT_PACKET_IN_USE  ((NTSTATUS)0xC00000EFL) /* STATUS_INVALID_PARAMETER_1 */
#define GB_STATUS_NO_PACKET_FOR_TYPE  ((NTSTATUS)0xC00000F1L) /* STATUS_INVALID_PARAMETER_3 */

/* Mutexes and completion ports can be waited for, but not with a packet. */
static bool gb_iocp_is_waitable_target(PVOID obj)
{
	POBJECT_TYPE t = gb_ob_type_of(obj);

	return t == gb_ke_event_type || t == gb_ke_semaphore_type || t == gb_ke_timer_type ||
	       t == gb_ps_process_type || t == gb_ps_thread_type || t == gb_alpc_port_type || gb_file_event(obj) ||
	       gb_wmi_is_event(obj);
}

/* Lets the packet wait for the target. Takes over the references to iocp and target on success. */
static NTSTATUS gb_wait_pkt_associate(struct gb_wait_pkt_obj *wp, struct gb_iocp_obj *iocp,
				      PVOID target, const struct gb_iocp_entry_u *entry, bool *fired)
{
	struct hlist_node *before, *last = NULL;
	PVOID old_target, old_iocp, signal;
	unsigned long flags;

	if (!gb_iocp_is_waitable_target(target))
		return GB_STATUS_NO_PACKET_FOR_TYPE;
	signal = gb_file_event(target) ?: target;

	spin_lock_irqsave(&gb_wait_pkt_lock, flags);
	/* Armed, or fired and not yet taken out of the queue */
	if (wp->armed || READ_ONCE(wp->in_iocp_queue)) {
		spin_unlock_irqrestore(&gb_wait_pkt_lock, flags);
		return GB_STATUS_WAIT_PACKET_IN_USE;
	}
	/* A delivered packet still holds its last objects. */
	old_target = wp->target_obj;
	old_iocp = wp->iocp_obj;
	wp->target_obj = target;
	wp->signal = signal;
	wp->iocp_obj = iocp;
	wp->inline_pkt.key_ctx = entry->key_context;
	wp->inline_pkt.apc_ctx = entry->apc_context;
	wp->inline_pkt.status = entry->io_status;
	wp->inline_pkt.info = entry->io_info;

	hlist_for_each(before, gb_wait_pkts_of(signal)) /* the first one that waits is the first one served */
		last = before;
	if (last)
		hlist_add_behind(&wp->global_node, last);
	else
		hlist_add_head(&wp->global_node, gb_wait_pkts_of(signal));
	smp_mb(); /* an object that is signaled from now on finds the packet, one from before is seen here */
	*fired = gb_ke_try_consume((DISPATCHER_HEADER *)signal);
	if (*fired) {
		hlist_del_init(&wp->global_node);
		spin_lock(&iocp->lock);
		wp->in_iocp_queue = true;
		gb_iocp_enqueue_locked(iocp, &wp->inline_pkt);
		spin_unlock(&iocp->lock);
	} else {
		wp->armed = true;
	}
	spin_unlock_irqrestore(&gb_wait_pkt_lock, flags);

	if (old_target)
		gb_ob_dereference(old_target);
	if (old_iocp)
		gb_ob_dereference(old_iocp);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_iocp_write_handle_user(u64 out_ptr, HANDLE h)
{
	u64 v = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* Whether a worker of a factory has something to return to its program for. */
static bool gb_wf_has_work(struct gb_wf_obj *wf, struct gb_iocp_obj *iocp)
{
	return READ_ONCE(wf->shutdown) || READ_ONCE(iocp->depth) > 0 ||
	       READ_ONCE(wf->pending_releases) > 0 || gb_iocp_kthread_stopping();
}

/* Whether a wait on the port has something to return to its caller for. */
static bool gb_iocp_wait_over(struct gb_iocp_obj *iocp, PETHREAD cur, bool alertable)
{
	return READ_ONCE(iocp->depth) > 0 || gb_ke_has_kernel_apcs(cur) ||
	       (alertable && gb_ke_has_user_apcs(cur)) || gb_iocp_kthread_stopping();
}

/*
 * A thread that waits at a port. Only one is woken for a packet, the one that came last: its memory is still in
 * the caches, and the others can time out. It is asked in gb_iocp_wake() whether there is something for it, so
 * that no wake-up goes to a thread that cannot use it.
 */
struct gb_iocp_waiter {
	struct wait_queue_entry entry;
	struct gb_iocp_obj *iocp;
	struct gb_wf_obj *wf; /* a worker of this factory, or NULL: a thread that removes packets itself */
	PETHREAD thread;
	bool alertable;
};

static bool gb_iocp_waiter_is_done(const struct gb_iocp_waiter *w)
{
	return w->wf ? gb_wf_has_work(w->wf, w->iocp) : gb_iocp_wait_over(w->iocp, w->thread, w->alertable);
}

static int gb_iocp_wake(struct wait_queue_entry *entry, unsigned int mode, int sync, void *key)
{
	struct gb_iocp_waiter *w = container_of(entry, struct gb_iocp_waiter, entry);

	return gb_iocp_waiter_is_done(w) ? autoremove_wake_function(entry, mode, sync, key) : 0;
}

/* 0: look again; -ETIME: @deadline is over; -ERESTARTSYS: a signal */
static int gb_iocp_sleep(struct gb_iocp_waiter *w, const ktime_t *deadline)
{
	struct wait_queue_head *queue = &w->iocp->wq;
	bool over = false, done;
	unsigned long flags;
	int rc = 0;

	init_wait(&w->entry);
	w->entry.func = gb_iocp_wake;
	for (;;) {
		spin_lock_irqsave(&queue->lock, flags);
		set_current_state(TASK_INTERRUPTIBLE);
		done = gb_iocp_waiter_is_done(w);
		if (!done && !over && !signal_pending(current) && list_empty(&w->entry.entry))
			__add_wait_queue_exclusive(queue, &w->entry); /* in front of the others */
		spin_unlock_irqrestore(&queue->lock, flags);
		if (done || over || signal_pending(current))
			break;
		if (deadline)
			over = !schedule_hrtimeout((ktime_t *)deadline, HRTIMER_MODE_ABS);
		else
			schedule();
		if (list_empty_careful(&w->entry.entry))
			break; /* chosen for something, which has to be looked for in any case */
	}
	__set_current_state(TASK_RUNNING);
	spin_lock_irqsave(&queue->lock, flags);
	if (!list_empty(&w->entry.entry)) {
		list_del_init(&w->entry.entry);
		if (!done)
			rc = over ? -ETIME : -ERESTARTSYS;
	} else if (!done && signal_pending(current) && !gb_iocp_waiter_is_done(w)) {
		rc = -ERESTARTSYS;
	}
	spin_unlock_irqrestore(&queue->lock, flags);
	return rc;
}

/* A thread that leaves without having taken anything may have been the one that was woken for a packet. */
static void gb_iocp_pass_on(struct gb_iocp_obj *iocp)
{
	if (READ_ONCE(iocp->depth) > 0)
		wake_up_interruptible(&iocp->wq);
}

static int gb_iocp_wait_for_data(struct gb_iocp_obj *iocp, const s64 *nt_timeout, bool alertable)
{
	PETHREAD cur = gb_ps_current_thread();
	struct gb_iocp_waiter w = { .iocp = iocp, .thread = cur, .alertable = alertable };
	ktime_t deadline = 0;
	int rc;

	if (gb_iocp_kthread_stopping())
		return -EINTR;
	if (nt_timeout && !gb_ke_compute_deadline(*nt_timeout, &deadline))
		return -ETIMEDOUT;
	if (nt_timeout && !gb_iocp_wait_over(iocp, cur, alertable) && ktime_compare(ktime_get(), deadline) >= 0)
		return -ETIMEDOUT;
	gb_ke_set_iocp_wait_task(cur, current);
	rc = gb_iocp_sleep(&w, nt_timeout ? &deadline : NULL);
	gb_ke_set_iocp_wait_task(cur, NULL);
	if (rc)
		gb_iocp_pass_on(iocp);
	if (gb_iocp_kthread_stopping())
		return -EINTR;
	return rc == -ETIME ? -ETIMEDOUT : rc;
}

NTSTATUS gb_iocp_create_kernel(PHANDLE out_h, ACCESS_MASK desired,
			       ULONG attrs, ULONG concurrency)
{
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	attrs &= (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE);
	st = gb_ob_create_object(gb_io_completion_type, NULL, attrs, NULL,
				 sizeof(*iocp), &obj);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;
	iocp->header.Type = QueueObject;
	iocp->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	iocp->header.SignalState = 0;
	iocp->header.WaitListHead.Flink = &iocp->header.WaitListHead;
	iocp->header.WaitListHead.Blink = &iocp->header.WaitListHead;
	spin_lock_init(&iocp->lock);
	init_waitqueue_head(&iocp->wq);
	INIT_LIST_HEAD(&iocp->packets);
	iocp->depth = 0;
	iocp->max_concurrency = concurrency;
	{
		unsigned long flags;

		spin_lock_irqsave(&gb_iocp_all_lock, flags);
		list_add_tail(&iocp->all_node, &gb_iocp_all_list);
		spin_unlock_irqrestore(&gb_iocp_all_lock, flags);
	}

	st = gb_ob_create_handle(obj, desired ? desired : GB_IOCP_ALL_ACCESS, attrs, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return STATUS_SUCCESS;
}

NTSTATUS gb_iocp_remove_ex_kernel(HANDLE iocp_h, PVOID entries_out, ULONG count,
				  PULONG removed_out, const s64 *timeout, bool alertable)
{
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
	struct gb_iocp_entry_u *entries = (struct gb_iocp_entry_u *)entries_out;
	u32 n = 0;
	NTSTATUS st;

	if (count == 0 || !entries_out || !removed_out)
		return STATUS_INVALID_PARAMETER;
	if (count > 4096)
		count = 4096;

	st = gb_ob_reference_by_handle(iocp_h, gb_io_completion_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;

	for (;;) {
		int rc;

		if (gb_iocp_kthread_stopping()) {
			gb_ob_dereference(obj);
			*removed_out = 0;
			return STATUS_ALERTED;
		}
		if (gb_ke_run_kernel_apcs()) {
			n = gb_iocp_pop_batch(iocp, entries, count);
			if (n > 0)
				break;
		}
		n = gb_iocp_pop_batch(iocp, entries, count);
		if (n > 0)
			break;
		rc = gb_iocp_wait_for_data(iocp, timeout, false);
		if (gb_iocp_kthread_stopping()) {
			gb_ob_dereference(obj);
			*removed_out = 0;
			return STATUS_ALERTED;
		}
		if (gb_ke_run_kernel_apcs())
			continue;
		if (rc == -ETIMEDOUT) {
			gb_ob_dereference(obj);
			*removed_out = 0;
			return STATUS_TIMEOUT;
		}
		if (rc < 0) {
			gb_ob_dereference(obj);
			*removed_out = 0;
			if (gb_iocp_kthread_stopping())
				return STATUS_ALERTED;
			if (fatal_signal_pending(current))
				return STATUS_THREAD_IS_TERMINATING;
			return alertable ? STATUS_USER_APC : GB_STATUS_KERNEL_APC;
		}
	}
	gb_ob_dereference(obj);
	*removed_out = n;
	return STATUS_SUCCESS;
}

NTSTATUS gb_wait_pkt_create_kernel(PHANDLE out_h, ACCESS_MASK desired, ULONG attrs)
{
	PVOID obj = NULL;
	struct gb_wait_pkt_obj *wp;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	attrs &= (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE);
	st = gb_ob_create_object(gb_wait_pkt_type, NULL, attrs, NULL, sizeof(*wp), &obj);
	if (!NT_SUCCESS(st))
		return st;
	wp = obj;
	INIT_HLIST_NODE(&wp->global_node);
	INIT_LIST_HEAD(&wp->inline_pkt.node);
	wp->inline_pkt.is_inline = true;
	wp->inline_pkt.owner_wait_pkt = wp;

	st = gb_ob_create_handle(obj, desired ? desired : GB_WAIT_PKT_ALL_ACCESS, attrs, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return STATUS_SUCCESS;
}

NTSTATUS gb_wait_pkt_associate_kernel(HANDLE pkt_h, HANDLE iocp_h, HANDLE target_h,
				      u64 key_ctx, u64 apc_ctx, NTSTATUS io_st,
				      u64 io_info, BOOLEAN *already_sig)
{
	const struct gb_iocp_entry_u entry = {
		.key_context = key_ctx, .apc_context = apc_ctx, .io_status = io_st, .io_info = io_info,
	};
	PVOID wp = NULL, iocp = NULL, target = NULL;
	bool fired = false;
	NTSTATUS st;

	st = gb_ob_reference_by_handle(pkt_h, gb_wait_pkt_type, &wp, NULL);
	if (NT_SUCCESS(st))
		st = gb_ob_reference_by_handle(iocp_h, gb_io_completion_type, &iocp, NULL);
	if (NT_SUCCESS(st))
		st = gb_ob_reference_by_handle(target_h, NULL, &target, NULL);
	if (NT_SUCCESS(st))
		st = gb_wait_pkt_associate(wp, iocp, target, &entry, &fired);
	if (!NT_SUCCESS(st)) {
		if (target)
			gb_ob_dereference(target);
		if (iocp)
			gb_ob_dereference(iocp);
	} else if (already_sig) {
		*already_sig = fired;
	}
	if (wp)
		gb_ob_dereference(wp);
	return st;
}

NTSTATUS gb_wait_pkt_cancel_kernel(HANDLE pkt_h, bool remove_sig)
{
	PVOID wp = NULL;
	NTSTATUS st;

	st = gb_ob_reference_by_handle(pkt_h, gb_wait_pkt_type, &wp, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_wait_pkt_cancel(wp, remove_sig);
	gb_ob_dereference(wp);
	return st;
}

/* ---- IoCompletion System Services ---- */

/* NtCreateIoCompletion(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG NumberOfConcurrentThreads) */
NTSTATUS gb_svc_NtCreateIoCompletion(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u32 max_conc = (u32)a[3];
	ULONG handle_attrs = 0;
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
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

	st = gb_ob_create_object(gb_io_completion_type, NULL, handle_attrs, NULL,
				 sizeof(*iocp), &obj);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;
	iocp->header.Type = QueueObject;
	iocp->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	iocp->header.SignalState = 0;
	iocp->header.WaitListHead.Flink = &iocp->header.WaitListHead;
	iocp->header.WaitListHead.Blink = &iocp->header.WaitListHead;
	spin_lock_init(&iocp->lock);
	init_waitqueue_head(&iocp->wq);
	INIT_LIST_HEAD(&iocp->packets);
	iocp->depth = 0;
	iocp->max_concurrency = max_conc;
	{
		unsigned long flags;

		spin_lock_irqsave(&gb_iocp_all_lock, flags);
		list_add_tail(&iocp->all_node, &gb_iocp_all_list);
		spin_unlock_irqrestore(&gb_iocp_all_lock, flags);
	}

	st = gb_se_set_creator_sd(obj, oa_ptr);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(obj, desired, handle_attrs, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_iocp_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/* NtSetIoCompletion(HANDLE, PVOID KeyContext, PVOID ApcContext, NTSTATUS IoStatus, ULONG_PTR Info) */
NTSTATUS gb_svc_NtSetIoCompletion(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(h, gb_io_completion_type, GB_IOCP_MODIFY_STATE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_iocp_post(obj, a[1], a[2], (NTSTATUS)(u32)a[3], a[4]);
	gb_ob_dereference(obj);
	return st;
}

/* NtSetIoCompletionEx(HANDLE, HANDLE PacketReserve, PVOID Key, PVOID Apc, NTSTATUS Status, ULONG_PTR Info) */
NTSTATUS gb_svc_NtSetIoCompletionEx(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(h, gb_io_completion_type, GB_IOCP_MODIFY_STATE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_iocp_post(obj, a[2], a[3], (NTSTATUS)(u32)a[4], a[5]);
	gb_ob_dereference(obj);
	return st;
}

/* NtRemoveIoCompletion(HANDLE, PVOID *Key, PVOID *Apc, PIO_STATUS_BLOCK Iosb, PLARGE_INTEGER Timeout) */
NTSTATUS gb_svc_NtRemoveIoCompletion(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u64 key_ptr = a[1];
	u64 apc_ptr = a[2];
	u64 iosb_ptr = a[3];
	u64 to_ptr = a[4];
	s64 to_val = 0;
	const s64 *timeout = NULL;
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
	struct gb_iocp_entry_u entry;
	NTSTATUS st;

	if (to_ptr) {
		if (copy_from_user(&to_val, (const void __user *)(uintptr_t)to_ptr, sizeof(to_val)))
			return STATUS_ACCESS_VIOLATION;
		gb_service_time_left(&to_val);
		timeout = &to_val;
	}

	st = gb_ob_reference_user_granted(h, gb_io_completion_type, GB_IOCP_MODIFY_STATE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;

	for (;;) {
		int rc;

		if (gb_iocp_pop_batch(iocp, &entry, 1) == 1)
			break;
		rc = gb_iocp_wait_for_data(iocp, timeout, false);
		if (rc == -ETIMEDOUT) {
			gb_ob_dereference(obj);
			return STATUS_TIMEOUT;
		}
		if (rc < 0) {
			gb_ob_dereference(obj);
			return gb_iocp_kthread_stopping() ? STATUS_ALERTED : GB_STATUS_KERNEL_APC;
		}
	}
	gb_ob_dereference(obj);

	if (key_ptr &&
	    copy_to_user((void __user *)(uintptr_t)key_ptr, &entry.key_context, sizeof(u64)))
		return STATUS_ACCESS_VIOLATION;
	if (apc_ptr &&
	    copy_to_user((void __user *)(uintptr_t)apc_ptr, &entry.apc_context, sizeof(u64)))
		return STATUS_ACCESS_VIOLATION;
	if (iosb_ptr) {
		IO_STATUS_BLOCK iosb;

		memset(&iosb, 0, sizeof(iosb));
		iosb.Status = entry.io_status;
		iosb.Information = entry.io_info;
		if (copy_to_user((void __user *)(uintptr_t)iosb_ptr, &iosb, sizeof(iosb)))
			return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* NtRemoveIoCompletionEx(HANDLE, PFILE_IO_COMPLETION_INFO, ULONG Count, PULONG Removed, PLARGE_INTEGER Timeout, BOOLEAN Alertable) */
NTSTATUS gb_svc_NtRemoveIoCompletionEx(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u64 out_ptr = a[1];
	u32 count = (u32)a[2];
	u64 num_ptr = a[3];
	u64 to_ptr = a[4];
	bool alertable = (a[5] & 0xFF) != 0;
	s64 to_val = 0;
	const s64 *timeout = NULL;
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
	struct gb_iocp_entry_u stack_entries[16];
	struct gb_iocp_entry_u *entries = stack_entries;
	u32 n = 0;
	NTSTATUS st;

	if (count == 0 || !out_ptr || !num_ptr)
		return STATUS_INVALID_PARAMETER;
	if (count > 4096)
		count = 4096;
	if (to_ptr) {
		if (copy_from_user(&to_val, (const void __user *)(uintptr_t)to_ptr, sizeof(to_val)))
			return STATUS_ACCESS_VIOLATION;
		gb_service_time_left(&to_val);
		timeout = &to_val;
	}

	st = gb_ob_reference_user_granted(h, gb_io_completion_type, GB_IOCP_MODIFY_STATE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;

	if (count > ARRAY_SIZE(stack_entries)) {
		entries = kmalloc_array(count, sizeof(*entries), GFP_KERNEL);
		if (!entries) {
			gb_ob_dereference(obj);
			return STATUS_NO_MEMORY;
		}
	}

	for (;;) {
		int rc;

		/* A user APC goes before the packets that are there. */
		if (alertable && gb_ke_test_alert()) {
			if (entries != stack_entries)
				kfree(entries);
			gb_iocp_pass_on(iocp);
			gb_ob_dereference(obj);
			return STATUS_USER_APC;
		}
		if (gb_ke_run_kernel_apcs()) {
			n = gb_iocp_pop_batch(iocp, entries, count);
			if (n > 0)
				break;
		}
		n = gb_iocp_pop_batch(iocp, entries, count);
		if (n > 0)
			break;
		rc = gb_iocp_wait_for_data(iocp, timeout, alertable);
		if (gb_ke_run_kernel_apcs())
			continue;
		if (rc == -ETIMEDOUT) {
			u32 zero = 0;

			if (entries != stack_entries)
				kfree(entries);
			gb_ob_dereference(obj);
			if (copy_to_user((void __user *)(uintptr_t)num_ptr, &zero, sizeof(zero)))
				return STATUS_ACCESS_VIOLATION;
			return STATUS_TIMEOUT;
		}
		if (rc < 0) {
			if (entries != stack_entries)
				kfree(entries);
			gb_ob_dereference(obj);
			return gb_iocp_kthread_stopping() ? STATUS_ALERTED : GB_STATUS_KERNEL_APC;
		}
	}
	gb_ob_dereference(obj);

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, entries, n * sizeof(*entries)) ||
	    copy_to_user((void __user *)(uintptr_t)num_ptr, &n, sizeof(n)))
		st = STATUS_ACCESS_VIOLATION;
	else
		st = STATUS_SUCCESS;

	if (entries != stack_entries)
		kfree(entries);
	return st;
}

/* NtQueryIoCompletion(HANDLE, IO_COMPLETION_INFO_CLASS, PVOID Buffer, ULONG Length, PULONG ReturnLength) */
NTSTATUS gb_svc_NtQueryIoCompletion(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	PVOID obj = NULL;
	struct gb_iocp_obj *iocp;
	u32 depth;
	u32 need = sizeof(u32);
	NTSTATUS st;

	if (info_class != 0)
		return STATUS_INVALID_INFO_CLASS;
	st = gb_ob_reference_user_granted(h, gb_io_completion_type, GB_IOCP_QUERY_STATE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	iocp = obj;
	depth = READ_ONCE(iocp->depth);
	gb_ob_dereference(obj);

	if (ret_ptr && copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need)))
		return STATUS_ACCESS_VIOLATION;
	if (buf_len != sizeof(u32))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!buf_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)buf_ptr, &depth, sizeof(depth)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- WaitCompletionPacket System Services ---- */

/* NtCreateWaitCompletionPacket(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtCreateWaitCompletionPacket(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	ULONG handle_attrs = 0;
	PVOID obj = NULL;
	struct gb_wait_pkt_obj *wp;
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

	st = gb_ob_create_object(gb_wait_pkt_type, NULL, handle_attrs, NULL, sizeof(*wp), &obj);
	if (!NT_SUCCESS(st))
		return st;
	wp = obj;
	INIT_HLIST_NODE(&wp->global_node);
	INIT_LIST_HEAD(&wp->inline_pkt.node);
	wp->inline_pkt.is_inline = true;
	wp->inline_pkt.owner_wait_pkt = wp;

	st = gb_ob_create_handle(obj, desired, handle_attrs, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_iocp_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

/*
 * NtAssociateWaitCompletionPacket(HANDLE WaitPacket, HANDLE IoCompletion,
 *                                 HANDLE TargetObject, PVOID KeyContext,
 *                                 PVOID ApcContext, NTSTATUS IoStatus,
 *                                 ULONG_PTR IoStatusInfo, PBOOLEAN AlreadySignaled)
 */
NTSTATUS gb_svc_NtAssociateWaitCompletionPacket(const u64 *a)
{
	const struct gb_iocp_entry_u entry = {
		.key_context = a[3], .apc_context = a[4], .io_status = (s32)(u32)a[5], .io_info = a[6],
	};
	PVOID wp = NULL, iocp = NULL, target = NULL;
	bool fired = false;
	NTSTATUS st;

	st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[0], gb_wait_pkt_type,
					  GB_WAIT_PKT_SET_STATE, &wp);
	if (NT_SUCCESS(st))
		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[1], gb_io_completion_type,
						  GB_IOCP_MODIFY_STATE, &iocp);
	if (NT_SUCCESS(st))
		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[2], NULL,
						  0x00100000U /* SYNCHRONIZE */, &target);
	if (NT_SUCCESS(st))
		st = gb_wait_pkt_associate(wp, iocp, target, &entry, &fired);
	if (!NT_SUCCESS(st)) {
		if (target)
			gb_ob_dereference(target);
		if (iocp)
			gb_ob_dereference(iocp);
	} else if (a[7] && put_user((u8)fired, (u8 __user *)(uintptr_t)a[7])) {
		st = STATUS_ACCESS_VIOLATION;
	}
	if (wp)
		gb_ob_dereference(wp);
	return st;
}

/* NtCancelWaitCompletionPacket(HANDLE WaitPacket, BOOLEAN RemoveSignaledPacket) */
NTSTATUS gb_svc_NtCancelWaitCompletionPacket(const u64 *a)
{
	PVOID wp = NULL;
	NTSTATUS st;

	st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[0], gb_wait_pkt_type,
					  GB_WAIT_PKT_SET_STATE, &wp);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_wait_pkt_cancel(wp, (a[1] & 0xFF) != 0);
	gb_ob_dereference(wp);
	return st;
}

/* ---- WorkerFactory System Services ---- */

/*
 * NtCreateWorkerFactory(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE IoCompletion,
 *                       HANDLE WorkerProcess, PVOID StartRoutine, PVOID StartParameter,
 *                       ULONG MaxThreadCount, SIZE_T StackReserve, SIZE_T StackCommit)
 */
NTSTATUS gb_svc_NtCreateWorkerFactory(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	HANDLE iocp_h = (HANDLE)(uintptr_t)a[3];
	u64 start_routine = a[5];
	u64 start_param = a[6];
	u32 max_threads = (u32)a[7];
	u64 stack_reserve = a[8];
	u64 stack_commit = a[9];
	ULONG handle_attrs = 0;
	PVOID iocp_obj = NULL, wf_obj = NULL;
	struct gb_wf_obj *wf;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (!start_routine || !current->mm)
		return STATUS_INVALID_PARAMETER;
	if (a[4] != U64_MAX && a[4] != U32_MAX) {
		PVOID process = NULL;

		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[4], gb_ps_process_type,
					     2U /* PROCESS_CREATE_THREAD */, &process);
		if (!NT_SUCCESS(st))
			return st;
		if (process != gb_ps_current_process())
			st = STATUS_NOT_SUPPORTED;
		gb_ob_dereference(process);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes & GB_OBJ_INHERIT;
	}

	st = gb_ob_reference_user_granted(iocp_h, gb_io_completion_type, GB_IOCP_MODIFY_STATE, &iocp_obj);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ob_create_object(gb_wf_type, NULL, handle_attrs, NULL, sizeof(*wf), &wf_obj);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(iocp_obj);
		return st;
	}
	wf = wf_obj;
	spin_lock_init(&wf->lock);
	INIT_LIST_HEAD(&wf->node);
	INIT_LIST_HEAD(&wf->workers);
	wf->owner = get_pid(task_tgid(current));
	wf->mm = current->mm;
	mmgrab(wf->mm);
	wf->iocp_obj = iocp_obj; /* ref transferred */
	wf->start_routine = start_routine;
	wf->start_param = start_param;
	wf->stack_reserve = stack_reserve;
	wf->stack_commit = stack_commit;
	wf->process_id = (u64)(uintptr_t)gb_ps_process_id(gb_ps_current_process());
	wf->max_threads = max_threads ? max_threads : 4U;
	wf->idle_timeout = GB_WF_IDLE_DEFAULT;

	st = gb_ob_create_handle(wf_obj, desired, handle_attrs, &h);
	if (NT_SUCCESS(st)) {
		st = gb_iocp_write_handle_user(out_ptr, h);
		if (!NT_SUCCESS(st)) {
			gb_ob_close_handle(h);
		} else {
			unsigned long flags;

			struct gb_wf_group *group = gb_wf_group_of(wf->owner);
			struct gb_iocp_obj *port = wf->iocp_obj;

			spin_lock_irqsave(&port->lock, flags);
			port->many_starters |= port->starters && port->starters != group;
			port->starters = group;
			spin_unlock_irqrestore(&port->lock, flags);
			spin_lock_irqsave(&group->lock, flags);
			list_add_tail(&wf->node, &group->factories);
			spin_unlock_irqrestore(&group->lock, flags);
			wake_up_interruptible(&group->wq);
		}
	}
	gb_ob_dereference(wf_obj);
	return st;
}

/* NtReleaseWorkerFactoryWorker(HANDLE WorkerFactory) */
NTSTATUS gb_svc_NtReleaseWorkerFactoryWorker(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	struct gb_wf_obj *wf;
	struct gb_iocp_obj *iocp;
	unsigned long flags;
	bool needs_thread;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_RELEASE_WORKER, &obj);
	if (!NT_SUCCESS(st))
		return st;
	wf = obj;
	iocp = wf->iocp_obj;

	spin_lock_irqsave(&wf->lock, flags);
	wf->pending_releases++;
	needs_thread = gb_wf_needs_thread(wf);
	spin_unlock_irqrestore(&wf->lock, flags);

	if (iocp)
		wake_up_interruptible(&iocp->wq);
	if (needs_thread)
		gb_wf_wake_starter(wf);
	gb_ob_dereference(obj);
	return STATUS_SUCCESS;
}

/* NtShutdownWorkerFactory(HANDLE WorkerFactory, PLONG PendingWorkerCount) */
NTSTATUS gb_svc_NtShutdownWorkerFactory(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	u64 pending_ptr = a[1];
	PVOID obj = NULL;
	struct gb_wf_obj *wf;
	struct gb_iocp_obj *iocp;
	s32 pending = 0;
	unsigned long flags;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_SHUTDOWN, &obj);
	if (!NT_SUCCESS(st))
		return st;
	wf = obj;
	iocp = wf->iocp_obj;

	spin_lock_irqsave(&wf->lock, flags);
	wf->shutdown = true;
	wf->ticket = 0;
	spin_unlock_irqrestore(&wf->lock, flags);

	if (iocp)
		wake_up_interruptible_all(&iocp->wq);
	gb_ob_dereference(obj);

	if (pending_ptr &&
	    copy_to_user((void __user *)(uintptr_t)pending_ptr, &pending, sizeof(pending)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* NtQueryInformationWorkerFactory(HANDLE, WORKERFACTORYINFOCLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryInformationWorkerFactory(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	PVOID obj = NULL;
	struct gb_wf_obj *wf;
	struct gb_wf_basic_info_u info;
	u32 need = sizeof(info);
	unsigned long flags;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_QUERY_INFORMATION, &obj);
	if (!NT_SUCCESS(st))
		return st;
	wf = obj;

	if (info_class != GB_WF_INFO_BASIC) {
		gb_ob_dereference(obj);
		return STATUS_INVALID_INFO_CLASS;
	}

	memset(&info, 0, sizeof(info));
	spin_lock_irqsave(&wf->lock, flags);
	info.idle_timeout = wf->idle_timeout;
	info.may_create = wf->shutdown ? 0 : 1;
	info.shutdown = wf->shutdown ? 1 : 0;
	info.binding_count = wf->bindings;
	info.create_in_progress = !!wf->ticket;
	info.pending_worker_count = (wf->ticket ? 1U : 0U) + wf->starting;
	info.thread_minimum = wf->min_threads;
	info.thread_maximum = wf->max_threads;
	info.waiting_worker_count = wf->waiting_workers;
	info.total_worker_count = max(wf->total_workers, wf->waiting_workers);
	info.release_count = wf->pending_releases;
	info.start_routine = wf->start_routine;
	info.start_parameter = wf->start_param;
	info.process_id = wf->process_id;
	info.stack_reserve = wf->stack_reserve;
	info.stack_commit = wf->stack_commit;
	spin_unlock_irqrestore(&wf->lock, flags);
	gb_ob_dereference(obj);

	if (ret_ptr && copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need)))
		return STATUS_ACCESS_VIOLATION;
	if (buf_len < sizeof(info))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!buf_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)buf_ptr, &info, sizeof(info)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* How large the data of a setting is; an error for settings that do not exist (any more) */
static NTSTATUS gb_wf_setting_size(u32 info_class, u32 len)
{
	u32 want = sizeof(u32);

	switch (info_class) {
	case GB_WF_INFO_IDLE_TIMEOUT:
		want = sizeof(s64);
		break;
	case GB_WF_INFO_STACK:
		want = 2 * sizeof(u64);
		break;
	case GB_WF_INFO_CPU_SETS:
		if (len % sizeof(u64))
			return STATUS_INFO_LENGTH_MISMATCH;
		return len > sizeof(u64) ? GB_STATUS_CPU_SET_INVALID : STATUS_SUCCESS; /* one group */
	case GB_WF_INFO_PAUSED:
		return STATUS_NOT_IMPLEMENTED; /* on Windows, too */
	case GB_WF_INFO_BINDING_COUNT:
	case GB_WF_INFO_THREAD_MIN:
	case GB_WF_INFO_THREAD_MAX:
	case GB_WF_INFO_THREAD_GOAL:
	case GB_WF_INFO_CALLBACK_TYPE:
	case GB_WF_INFO_PRIORITY:
	case GB_WF_INFO_TIMEOUT_WAITERS:
	case GB_WF_INFO_FLAGS:
	case GB_WF_INFO_THREAD_SOFTMAX:
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	return len == want ? STATUS_SUCCESS : STATUS_INFO_LENGTH_MISMATCH;
}

/* What a callback is like is about the thread that says so. The caller holds the factory's lock. */
static NTSTATUS gb_wf_check_callback_type(const struct gb_wf_obj *wf, u32 type)
{
	const struct gb_factory_worker *worker;

	if (type >= GB_WF_CALLBACK_TYPES)
		return STATUS_INVALID_PARAMETER;
	if (type == GB_WF_CALLBACK_LONG)
		return STATUS_SUCCESS;
	list_for_each_entry(worker, &wf->workers, node)
		if (worker->tid == task_pid(current))
			return STATUS_SUCCESS;
	return STATUS_UNSUCCESSFUL;
}

/* NtSetInformationWorkerFactory(HANDLE, WORKERFACTORYINFOCLASS, PVOID, ULONG) */
NTSTATUS gb_svc_NtSetInformationWorkerFactory(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u32 len = (u32)a[3];
	u64 data[2] = { };
	u32 v;
	PVOID obj = NULL;
	struct gb_wf_obj *wf;
	unsigned long flags;
	NTSTATUS st;

	st = gb_wf_setting_size(info_class, len);
	if (!NT_SUCCESS(st))
		return st;
	if (copy_from_user(data, (const void __user *)(uintptr_t)a[2], len))
		return STATUS_ACCESS_VIOLATION;
	v = (u32)data[0];
	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_SET_INFORMATION, &obj);
	if (!NT_SUCCESS(st))
		return st;
	wf = obj;

	spin_lock_irqsave(&wf->lock, flags);
	if (wf->shutdown) {
		st = STATUS_ABANDONED_WAIT_0;
		goto unlock;
	}
	switch (info_class) {
	case GB_WF_INFO_IDLE_TIMEOUT:
		if ((s64)data[0] >= 0)
			st = STATUS_INVALID_PARAMETER;
		else
			wf->idle_timeout = clamp_t(s64, data[0], GB_WF_IDLE_LONGEST, GB_WF_IDLE_SHORTEST);
		break;
	case GB_WF_INFO_BINDING_COUNT: /* a difference */
		wf->bindings += v;
		break;
	case GB_WF_INFO_THREAD_MIN:
		wf->min_threads = v;
		wf->max_threads = max(wf->max_threads, v);
		break;
	case GB_WF_INFO_THREAD_MAX:
		wf->max_threads = v;
		wf->min_threads = min(wf->min_threads, v);
		break;
	case GB_WF_INFO_CALLBACK_TYPE:
		st = gb_wf_check_callback_type(wf, v);
		break;
	case GB_WF_INFO_STACK: /* taken as it is; a thread that cannot get it does not start */
		wf->stack_reserve = data[0];
		wf->stack_commit = data[1];
		break;
	case GB_WF_INFO_PRIORITY:
		wf->priority = (s32)v;
		break;
	case GB_WF_INFO_FLAGS:
		/* The startup handoff carries the factory metadata. It
		 * never changes the process token or handle access.
		 */
		if (wf->ticket || wf->total_workers)
			st = STATUS_INVALID_PARAMETER;
		else
			wf->creation_flags = v;
		break;
	case GB_WF_INFO_THREAD_SOFTMAX:
		wf->soft_max = v;
		break;
	default:
		/* Hints that nothing here depends on: the thread goal, waits without a time, processors */
		break;
	}
unlock:
	spin_unlock_irqrestore(&wf->lock, flags);
	if (NT_SUCCESS(st))
		gb_wf_wake_starter(wf);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_svc_NtWorkerFactoryWorkerReady(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_READY_WORKER, &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ob_dereference(obj);
	return STATUS_SUCCESS;
}

/* x64 WORKER_FACTORY_DEFERRED_WORK. The caller still owns both the
 * descriptor and the message. Capture with the same user-mode checks as
 * NtAlpcSendWaitReceivePort, after acquiring the factory wait grant.
 */
struct gb_wf_deferred_work {
	u64 message;
	u64 port;
	u32 send_flags;
	u32 flags;
};

static_assert(sizeof(struct gb_wf_deferred_work) == 24);

static NTSTATUS gb_wf_defer(u64 address)
{
	struct gb_wf_deferred_work work;
	u64 send[11] = {};
	NTSTATUS st;

	if (!address)
		return STATUS_SUCCESS;
	if (copy_from_user(&work, (void __user *)(uintptr_t)address, sizeof(work)))
		return STATUS_ACCESS_VIOLATION;
	if (!(work.flags & 1U))
		return STATUS_SUCCESS;
	/* A deferred send cannot start a synchronous request/reply wait. */
	if (!work.message || (work.send_flags & 0x00020000U))
		return STATUS_INVALID_PARAMETER;
	send[0] = work.port;
	send[1] = work.send_flags;
	send[2] = work.message;
	st = gb_svc_NtAlpcSendWaitReceivePort(send);
	/* A departing client can disconnect or retract its request while
	 * a callback runs. The worker can still service the next packet.
	 */
	if ((u32)st == 0xc0000037U || (u32)st == 0xc000021fU)
		return STATUS_SUCCESS;
	return st;
}

/*
 * NtWaitForWorkViaWorkerFactory(HANDLE WorkerFactory, PFILE_IO_COMPLETION_INFO MiniPackets,
 *                               ULONG Count, PULONG PacketsReturned, PVOID DeferredWork)
 */
NTSTATUS gb_svc_NtWaitForWorkViaWorkerFactory(const u64 *a)
{
	HANDLE wf_h = (HANDLE)(uintptr_t)a[0];
	u64 out_ptr = a[1];
	u32 count = (u32)a[2];
	u64 ret_ptr = a[3];
	PVOID obj = NULL;
	struct gb_wf_obj *wf;
	struct gb_iocp_obj *iocp;
	struct gb_iocp_entry_u stack_entries[16];
	struct gb_iocp_entry_u *entries = stack_entries;
	unsigned long flags;
	bool needs_thread;
	u32 n = 0;
	NTSTATUS st;

	if (count == 0)
		count = 1;
	if (count > 256)
		count = 256;

	st = gb_ob_reference_user_granted(wf_h, gb_wf_type, GB_WF_WAIT, &obj);
	if (!NT_SUCCESS(st))
		return st;
	wf = obj;
	iocp = wf->iocp_obj;
	if (!iocp) {
		gb_ob_dereference(obj);
		return STATUS_INVALID_HANDLE;
	}

	if (count > ARRAY_SIZE(stack_entries)) {
		entries = kmalloc_array(count, sizeof(*entries), GFP_KERNEL);
		if (!entries) {
			gb_ob_dereference(obj);
			return STATUS_NO_MEMORY;
		}
	}

	st = gb_service_step_is_over() ? STATUS_SUCCESS : gb_wf_defer(a[4]);
	if (st != STATUS_SUCCESS)
		goto out;
	gb_service_step_over();

	spin_lock_irqsave(&wf->lock, flags);
	wf->waiting_workers++;
	atomic_inc(&iocp->idle_workers);
	if (wf->starting) {
		struct gb_factory_worker *worker;

		list_for_each_entry(worker, &wf->workers, node) {
			if (worker->starting && worker->tid == task_pid(current)) {
				worker->starting = false;
				wf->starting--;
				break;
			}
		}
	}
	needs_thread = gb_wf_needs_thread(wf);
	spin_unlock_irqrestore(&wf->lock, flags);
	if (needs_thread)
		gb_wf_wake_starter(wf);

	for (;;) {
		int rc;

		if (READ_ONCE(wf->shutdown)) {
			u32 zero = 0;

			st = STATUS_TIMEOUT;
			if (ret_ptr &&
			    copy_to_user((void __user *)(uintptr_t)ret_ptr, &zero, sizeof(zero)))
				st = STATUS_ACCESS_VIOLATION;
			break;
		}

		n = gb_iocp_pop_batch(iocp, entries, count);
		if (n > 0) {
			st = STATUS_SUCCESS;
			break;
		}

		spin_lock_irqsave(&wf->lock, flags);
		if (wf->pending_releases > 0) {
			wf->pending_releases--;
			spin_unlock_irqrestore(&wf->lock, flags);
			memset(&entries[0], 0, sizeof(entries[0]));
			n = 1;
			st = STATUS_SUCCESS;
			break;
		}
		spin_unlock_irqrestore(&wf->lock, flags);

		rc = gb_iocp_sleep(&(struct gb_iocp_waiter){ .iocp = iocp, .wf = wf }, NULL);
		if (rc)
			gb_iocp_pass_on(iocp);
		if (gb_iocp_kthread_stopping()) {
			st = STATUS_ALERTED;
			break;
		}
		if (rc < 0) {
			st = GB_STATUS_KERNEL_APC;
			break;
		}
	}

	spin_lock_irqsave(&wf->lock, flags);
	if (wf->waiting_workers > 0)
		wf->waiting_workers--;
	atomic_dec(&iocp->idle_workers);
	smp_mb__after_atomic(); /* see gb_iocp_enqueue_locked() */
	needs_thread = gb_wf_needs_thread(wf);
	spin_unlock_irqrestore(&wf->lock, flags);
	if (needs_thread)
		gb_wf_wake_starter(wf);

	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[wf]: wait flags=%u count=%u got=%u key=%u apc=%u info=%u status=%08x\n",
					READ_ONCE(wf->creation_flags), count, n, n && entries[0].key_context != 0,
					n && entries[0].apc_context != 0, n && entries[0].io_info != 0, (u32)st);
	if (st == STATUS_SUCCESS && n > 0) {
		if ((out_ptr && copy_to_user((void __user *)(uintptr_t)out_ptr, entries,
					     n * sizeof(*entries))) ||
		    (ret_ptr && copy_to_user((void __user *)(uintptr_t)ret_ptr, &n, sizeof(n))))
			st = STATUS_ACCESS_VIOLATION;
	}

out:
	if (entries != stack_entries)
		kfree(entries);
	gb_ob_dereference(obj);
	return st;
}

/* ---- Module init / exit ---- */

int gb_iocp_init(void)
{
	static const WCHAR iocp_name[] = {
		'I', 'o', 'C', 'o', 'm', 'p', 'l', 'e', 't', 'i', 'o', 'n', 0
	};
	static const WCHAR wp_name[] = {
		'W', 'a', 'i', 't', 'C', 'o', 'm', 'p', 'l', 'e', 't', 'i', 'o', 'n',
		'P', 'a', 'c', 'k', 'e', 't', 0
	};
	static const WCHAR wf_name[] = {
		'T', 'p', 'W', 'o', 'r', 'k', 'e', 'r', 'F', 'a', 'c', 't', 'o', 'r', 'y', 0
	};
	struct gb_object_type_initializer init;
	NTSTATUS st;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(gb_wf_groups); i++) {
		spin_lock_init(&gb_wf_groups[i].lock);
		INIT_LIST_HEAD(&gb_wf_groups[i].factories);
		init_waitqueue_head(&gb_wf_groups[i].wq);
	}

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00020002U;
	init.GenericMapping[2] = 0x00120000U;
	init.GenericMapping[3] = GB_IOCP_ALL_ACCESS;
	init.ValidAccessMask = GB_IOCP_ALL_ACCESS;
	st = gb_ob_create_type(iocp_name, &init, &gb_iocp_procs, &gb_io_completion_type);
	if (!NT_SUCCESS(st))
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00020001U;
	init.GenericMapping[2] = 0x00020000U;
	init.GenericMapping[3] = GB_WAIT_PKT_ALL_ACCESS;
	init.ValidAccessMask = GB_WAIT_PKT_ALL_ACCESS;
	st = gb_ob_create_type(wp_name, &init, &gb_wait_pkt_procs, &gb_wait_pkt_type);
	if (!NT_SUCCESS(st)) {
		gb_io_completion_type = NULL;
		return -ENOMEM;
	}

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020000U | GB_WF_QUERY_INFORMATION;
	init.GenericMapping[1] = 0x00020000U | GB_WF_SET_INFORMATION;
	init.GenericMapping[2] = 0x00120000U;
	init.GenericMapping[3] = GB_WF_ALL_ACCESS;
	init.ValidAccessMask = GB_WF_ALL_ACCESS;
	st = gb_ob_create_type(wf_name, &init, &gb_wf_procs, &gb_wf_type);
	if (!NT_SUCCESS(st)) {
		gb_wait_pkt_type = NULL;
		gb_io_completion_type = NULL;
		return -ENOMEM;
	}
	return 0;
}

void gb_iocp_quiesce(void)
{
	struct gb_iocp_obj *iocp;
	unsigned long flags;

	spin_lock_irqsave(&gb_iocp_all_lock, flags);
	list_for_each_entry(iocp, &gb_iocp_all_list, all_node)
		wake_up_all(&iocp->wq);
	spin_unlock_irqrestore(&gb_iocp_all_lock, flags);
}

void gb_iocp_exit(void)
{
	gb_wf_type = NULL;
	gb_wait_pkt_type = NULL;
	gb_io_completion_type = NULL;
}
