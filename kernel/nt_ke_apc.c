// SPDX-License-Identifier: GPL-2.0-only
/*
 * Asynchronous procedure calls (APCs): functions that run on a particular thread.
 *
 * - A user APC runs in the program, when that waits for one or asks for one. If a driver has queued it, its kernel routine comes first.
 * - A kernel APC is a function of a driver. It runs as soon as the thread can: in the middle of a wait, which goes on after that, when a
 *   driver lowers the IRQL or leaves a critical region, or when the program is interrupted for it. A special one, which has no normal
 *   routine, runs in a critical region too.
 *
 * The end of a driver's own request (ZwReadFile with an APC routine) is a kernel APC with a normal routine.
 */
#include "nt_exports_internal.h"
#include "nt_pause.h"

#define APC_OBJECT 18 /* KAPC.Type */

/* Queued on any thread. With none, nobody has to look. */
atomic_t gb_ke_kernel_apcs = ATOMIC_INIT(0);

/* The end of a request of a driver */
struct io_apc {
	KAPC apc;
	struct gb_driver_activity *activity;
};

/* Only marks such a KAPC. */
static void NTAPI io_is_done(PKAPC apc, PKNORMAL_ROUTINE *normal, PVOID *context, PVOID *arg1, PVOID *arg2)
{
}

static struct io_apc *io_apc_of(KAPC *apc)
{
	return apc->KernelRoutine == io_is_done ? container_of(apc, struct io_apc, apc) : NULL;
}

/* ---- The queue of kernel APCs: KAPCs, the special ones first. With gb_ke_lock held ---- */

static KAPC *apc_at(LIST_ENTRY *entry)
{
	return container_of(entry, KAPC, ApcListEntry);
}

static void link_before(LIST_ENTRY *next, LIST_ENTRY *entry)
{
	entry->Flink = next;
	entry->Blink = next->Blink;
	next->Blink->Flink = entry;
	next->Blink = entry;
}

static void unlink(KAPC *apc)
{
	apc->ApcListEntry.Blink->Flink = apc->ApcListEntry.Flink;
	apc->ApcListEntry.Flink->Blink = apc->ApcListEntry.Blink;
	apc->Inserted = 0;
	atomic_dec(&gb_ke_kernel_apcs);
}

static bool may_run(const struct gb_ke_thread *kt, PETHREAD thread, const KAPC *apc)
{
	if (READ_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_special_apc_disable)))
		return false;
	return !apc->NormalRoutine || (!kt->normal_apc && !READ_ONCE(*(s16 *)gb_ps_field(thread, gb_ps_layout.kthread_kernel_apc_disable)));
}

bool gb_ke_kernel_apc_ready_locked(struct gb_ke_thread *kt, PETHREAD thread)
{
	LIST_ENTRY *first = kt->kernel_apcs.Flink;

	return first != &kt->kernel_apcs && may_run(kt, thread, apc_at(first));
}

bool gb_ke_has_kernel_apcs(PETHREAD thread)
{
	struct gb_ke_thread *kt = thread && atomic_read(&gb_ke_kernel_apcs) ? gb_ps_thread_ke(thread) : NULL;
	unsigned long flags;
	bool has;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	has = gb_ke_kernel_apc_ready_locked(kt, thread);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return has;
}

static bool insert_kernel_apc(PETHREAD thread, KAPC *apc)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	LIST_ENTRY *next;
	unsigned long flags;
	bool queued, woken = false;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	queued = !kt->apcs_closed && !apc->Inserted;
	if (queued) {
		next = apc->NormalRoutine ? &kt->kernel_apcs : kt->kernel_apcs.Flink;
		while (next != &kt->kernel_apcs && !apc_at(next)->NormalRoutine)
			next = next->Flink;
		link_before(next, &apc->ApcListEntry);
		apc->Inserted = 1;
		atomic_inc(&gb_ke_kernel_apcs);
		woken = gb_ke_wake_for_apc_locked(kt, false);
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	if (!queued)
		return false;
	if (thread == gb_ps_current_thread())
		gb_ke_run_kernel_apcs();
	else if (!woken)
		gb_pause_interrupt(thread);
	return true;
}

/* ---- Running them ---- */

static void call_driver(void *fn, const u64 *args, u32 count, struct gb_driver_activity *activity)
{
	struct gb_driver_scope scope;

	if (activity ? !gb_driver_activity_enter(&scope, activity) : !gb_driver_callback_enter(&scope, fn))
		return;
	/* It may use the memory of the thread's program. */
	gb_win64_call_varargs_uac(fn, args, count);
	gb_driver_scope_leave(&scope);
}

/* What the driver wants to be called with. Its kernel routine may change that, and free the KAPC. */
struct normal_call {
	PKNORMAL_ROUTINE routine;
	PVOID context, arg1, arg2;
};

static void call_kernel_routine(KAPC *apc, struct normal_call *n)
{
	const u64 args[] = { (uintptr_t)apc, (uintptr_t)&n->routine, (uintptr_t)&n->context, (uintptr_t)&n->arg1, (uintptr_t)&n->arg2 };
	const KIRQL old = nt_KfRaiseIrql(APC_LEVEL);

	call_driver(apc->KernelRoutine, args, ARRAY_SIZE(args), NULL);
	nt_KeLowerIrql(old);
}

static void run_kernel_apc(KAPC *apc)
{
	struct normal_call n = { apc->NormalRoutine, apc->NormalContext, apc->SystemArgument1, apc->SystemArgument2 };
	struct io_apc *io = io_apc_of(apc);
	struct gb_driver_activity *activity = io ? io->activity : NULL;

	if (io)
		kfree(io);
	else
		call_kernel_routine(apc, &n);
	if (n.routine)
		call_driver(n.routine, (const u64[]){ (uintptr_t)n.context, (uintptr_t)n.arg1, (uintptr_t)n.arg2 }, 3, activity);
}

/* Those that are there now. One that queues itself again has to wait, or the thread would never go on. */
static void run_queue(void *arg)
{
	PETHREAD thread = gb_ps_current_thread();
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	bool *ran = arg, normal;
	LIST_ENTRY *at;
	unsigned long flags;
	u32 count = 0;
	KAPC *apc;

	spin_lock_irqsave(&gb_ke_lock, flags);
	for (at = kt->kernel_apcs.Flink; at != &kt->kernel_apcs; at = at->Flink)
		count++;
	while (count-- && gb_ke_kernel_apc_ready_locked(kt, thread)) {
		apc = apc_at(kt->kernel_apcs.Flink);
		unlink(apc);
		normal = apc->NormalRoutine;
		if (normal)
			kt->normal_apc = true;
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		run_kernel_apc(apc);
		*ran = true;
		spin_lock_irqsave(&gb_ke_lock, flags);
		if (normal)
			kt->normal_apc = false;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

bool gb_ke_run_kernel_apcs(void)
{
	bool ran = false;

	if (!atomic_read(&gb_ke_kernel_apcs) || in_atomic() || irqs_disabled() || gb_irql() >= APC_LEVEL)
		return false;
	if (gb_ke_has_kernel_apcs(gb_ps_current_thread()))
		gb_on_worker(run_queue, &ran);
	return ran;
}

void gb_ke_queue_io_apc(PETHREAD thread, PVOID routine, PVOID context, PIO_STATUS_BLOCK iosb, struct gb_driver_activity *activity)
{
	struct io_apc *io = thread && routine ? kzalloc(sizeof(*io), GFP_ATOMIC) : NULL;

	if (!io)
		return;
	io->apc.KernelRoutine = io_is_done;
	io->apc.NormalRoutine = routine;
	io->apc.NormalContext = context;
	io->apc.SystemArgument1 = iosb;
	io->activity = activity;
	gb_driver_activity_reference(activity);
	if (insert_kernel_apc(thread, &io->apc))
		return;
	gb_driver_activity_put(activity);
	kfree(io);
}

/* ---- User APCs ---- */

bool gb_ke_insert_user_apc(PETHREAD thread, struct gb_ke_user_apc *apc, u64 arg1, u64 arg2)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	unsigned long flags;
	bool queued = false;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	if (!kt->apcs_closed && list_empty(&apc->node)) {
		struct list_head *before = &kt->user_apcs;

		if (apc->special) {
			struct gb_ke_user_apc *other;

			list_for_each_entry(other, &kt->user_apcs, node) {
				if (!other->special) {
					before = &other->node;
					break;
				}
			}
		}
		apc->args[0] = arg1;
		apc->args[1] = arg2;
		list_add_tail(&apc->node, before);
		gb_ke_wake_for_apc_locked(kt, true);
		queued = true;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return queued;
}

void gb_ke_remove_user_apc(struct gb_ke_user_apc *apc)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_ke_lock, flags);
	list_del_init(&apc->node);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

NTSTATUS gb_ke_queue_user_apc(PETHREAD thread, u64 routine, u64 context, u64 arg1, u64 arg2, bool special)
{
	struct gb_ke_user_apc *apc = kzalloc(sizeof(*apc), GFP_ATOMIC);

	if (!apc)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_LIST_HEAD(&apc->node);
	apc->routine = routine;
	apc->context = context;
	apc->special = special;
	apc->owned = true;
	if (!gb_ke_insert_user_apc(thread, apc, arg1, arg2)) {
		kfree(apc);
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

bool gb_ke_has_user_apcs(PETHREAD thread)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	unsigned long flags;
	bool has;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	has = !list_empty(&kt->user_apcs);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return has;
}

static bool user_apc_due_locked(const struct gb_ke_thread *kt)
{
	return !list_empty(&kt->user_apcs) &&
	       (kt->user_apc_pending || list_first_entry(&kt->user_apcs, struct gb_ke_user_apc, node)->special);
}

bool gb_ke_user_apc_due(void)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(gb_ps_current_thread());
	unsigned long flags;
	bool due;

	/* Only this thread takes its APCs, so an empty list needs no lock. */
	if (!kt || list_empty_careful(&kt->user_apcs))
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	due = user_apc_due_locked(kt);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return due;
}

struct question {
	struct gb_ke_user_apc *apc;
	struct normal_call call;
};

static void ask_kernel_routine(void *arg)
{
	struct question *q = arg;

	call_kernel_routine(q->apc->kapc, &q->call);
}

/* The kernel routine of a driver's APC runs before the program gets it, and may take it away. */
static bool driver_agrees(struct gb_ke_user_apc *apc)
{
	struct question q = {
		.apc = apc,
		.call = { (PKNORMAL_ROUTINE)(uintptr_t)apc->routine, (PVOID)(uintptr_t)apc->context, (PVOID)(uintptr_t)apc->args[0],
			  (PVOID)(uintptr_t)apc->args[1] },
	};

	gb_on_worker(ask_kernel_routine, &q);
	apc->routine = (uintptr_t)q.call.routine;
	apc->context = (uintptr_t)q.call.context;
	apc->args[0] = (uintptr_t)q.call.arg1;
	apc->args[1] = (uintptr_t)q.call.arg2;
	return apc->routine;
}

static bool take_first(struct gb_ke_thread *kt, struct gb_ke_user_apc *out)
{
	struct gb_ke_user_apc *apc = NULL;
	unsigned long flags;
	bool due;

	spin_lock_irqsave(&gb_ke_lock, flags);
	due = user_apc_due_locked(kt);
	if (due) {
		apc = list_first_entry(&kt->user_apcs, struct gb_ke_user_apc, node);
		list_del_init(&apc->node);
		*out = *apc;
		if (apc->kapc)
			apc->kapc->Inserted = 0;
		if (!apc->owned)
			apc = NULL;
	}
	if (!due || !out->special)
		kt->user_apc_pending = false;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	kfree(apc);
	return due;
}

bool gb_ke_take_user_apc(struct gb_ke_user_apc *out)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(gb_ps_current_thread());

	while (kt && take_first(kt, out)) {
		if (!out->kapc || driver_agrees(out))
			return true;
		gb_ke_test_alert(); /* the next one is due instead */
	}
	return false;
}

/* ---- The end of a thread ---- */

/* What the driver wants to know about: its KAPCs that never ran */
static LIST_ENTRY left_over = { &left_over, &left_over };

static void run_down_all(void *arg)
{
	unsigned long flags;
	KAPC *apc;

	for (;;) {
		spin_lock_irqsave(&gb_ke_lock, flags);
		apc = left_over.Flink == &left_over ? NULL : apc_at(left_over.Flink);
		if (apc) {
			apc->ApcListEntry.Flink->Blink = &left_over;
			left_over.Flink = apc->ApcListEntry.Flink;
		}
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		if (!apc)
			return;
		if (apc->RundownRoutine)
			call_driver(apc->RundownRoutine, (const u64[]){ (uintptr_t)apc }, 1, NULL);
		else
			nt_ExFreePool(apc);
	}
}

static void run_down(struct work_struct *work)
{
	gb_on_system_worker(run_down_all, NULL);
}

static DECLARE_WORK(run_down_work, run_down);

/* No driver can be called here: locks are held. */
void gb_ke_close_apcs(struct gb_ke_thread *kt)
{
	struct gb_ke_user_apc *user, *next;
	LIST_HEAD(user_apcs);
	LIST_HEAD(done);
	unsigned long flags;
	bool left;
	KAPC *apc;

	spin_lock_irqsave(&gb_ke_lock, flags);
	kt->apcs_closed = true;
	kt->user_apc_pending = false;
	while (kt->kernel_apcs.Flink != &kt->kernel_apcs) {
		struct io_apc *io;

		apc = apc_at(kt->kernel_apcs.Flink);
		unlink(apc);
		io = io_apc_of(apc);
		if (io) {
			gb_driver_activity_put(io->activity);
			kfree(io);
		} else {
			link_before(&left_over, &apc->ApcListEntry);
		}
	}
	list_for_each_entry_safe(user, next, &kt->user_apcs, node) {
		list_del_init(&user->node);
		if (user->kapc) {
			user->kapc->Inserted = 0;
			link_before(&left_over, &user->kapc->ApcListEntry);
		}
		if (user->owned)
			kfree(user);
	}
	left = left_over.Flink != &left_over;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	if (left && gb_work_wq)
		queue_work(gb_work_wq, &run_down_work);
}

/* ---- For drivers ---- */

static void NTAPI nt_KeInitializeApc(PKAPC apc, PETHREAD thread, ULONG environment, PKKERNEL_ROUTINE kernel, PKRUNDOWN_ROUTINE rundown,
				     PKNORMAL_ROUTINE normal, KPROCESSOR_MODE mode, PVOID context)
{
	*apc = (KAPC){
		.Type = APC_OBJECT,
		.Size = sizeof(*apc),
		.Thread = thread,
		.KernelRoutine = kernel,
		.RundownRoutine = rundown,
		.NormalRoutine = normal,
		.NormalContext = normal ? context : NULL,
		.ApcStateIndex = (CCHAR)environment,
		.ApcMode = normal ? mode : KernelMode,
	};
}

static bool insert_for_program(PKAPC apc)
{
	struct gb_ke_user_apc *user;

	if (apc->Inserted)
		return false;
	user = kzalloc(sizeof(*user), GFP_ATOMIC);
	if (!user)
		return false;
	INIT_LIST_HEAD(&user->node);
	user->routine = (uintptr_t)apc->NormalRoutine;
	user->context = (uintptr_t)apc->NormalContext;
	user->kapc = apc;
	user->owned = true;
	apc->Inserted = 1;
	if (gb_ke_insert_user_apc(apc->Thread, user, (uintptr_t)apc->SystemArgument1, (uintptr_t)apc->SystemArgument2))
		return true;
	apc->Inserted = 0;
	kfree(user);
	return false;
}

static BOOLEAN NTAPI nt_KeInsertQueueApc(PKAPC apc, PVOID arg1, PVOID arg2, LONG increment)
{
	if (apc->Inserted)
		return 0;
	apc->SystemArgument1 = arg1;
	apc->SystemArgument2 = arg2;
	return apc->ApcMode == UserMode ? insert_for_program(apc) : insert_kernel_apc(apc->Thread, apc);
}

static BOOLEAN NTAPI nt_KeRemoveQueueApc(PKAPC apc)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(apc->Thread);
	struct gb_ke_user_apc *user, *found = NULL;
	unsigned long flags;
	bool removed;

	if (!kt)
		return 0;
	spin_lock_irqsave(&gb_ke_lock, flags);
	removed = apc->Inserted;
	if (removed && apc->ApcMode == KernelMode) {
		unlink(apc);
	} else if (removed) {
		list_for_each_entry(user, &kt->user_apcs, node)
			if (user->kapc == apc)
				found = user;
		removed = found;
		if (found)
			list_del(&found->node);
		apc->Inserted = 0;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	kfree(found);
	return removed;
}

static const struct nt_export_entry exports[] = {
	{ "KeInitializeApc", (void *)nt_KeInitializeApc },
	{ "KeInsertQueueApc", (void *)nt_KeInsertQueueApc },
	{ "KeRemoveQueueApc", (void *)nt_KeRemoveQueueApc },
};

const struct gb_export_table gb_ke_apc_export_table = GB_EXPORT_TABLE(exports);
