/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Test builds only: compile the module with KCFLAGS=-DGB_TEST_GUARD_UNWIND. It then checks when it is loaded that a call whose
 * stack is thrown away gives back its locks, its attachments, its IRQL and the registers of the caller. The loading task has the
 * locks that the call waits for, and lends its memory.
 */
#include "nt_ke_dpc.h"

struct gb_guard_probe {
	struct gb_call call;
	struct completion ready, done;
	PEPROCESS process;
	struct mm_struct *mm;
	ERESOURCE blocked, shared;
	u8 fast[104] __aligned(8), blocked_fast[104] __aligned(8);
	u8 readers[2][40] __aligned(8);
	int round, failure;
	void (NTAPI *attach)(PEPROCESS, PKAPC_STATE);
	void (NTAPI *detach)(PKAPC_STATE);
	NTSTATUS (NTAPI *init)(void *);
	NTSTATUS (NTAPI *destroy)(void *);
	ULONG (NTAPI *writer)(void *, BOOLEAN);
	ULONG (NTAPI *reader)(void *, BOOLEAN);
	void (NTAPI *release)(void *);
	ULONG (NTAPI *writer_waiters)(void *);
	ULONG (NTAPI *reader_waiters)(void *);
	NTSTATUS (NTAPI *fast_destroy)(void *);
	ULONG (NTAPI *fast_writer)(void *, void *, BOOLEAN);
	ULONG (NTAPI *fast_reader)(void *, void *, BOOLEAN);
	void (NTAPI *fast_release)(void *, void *);
	ULONG (NTAPI *fast_contended)(void *);
	KIRQL (NTAPI *raise)(KIRQL);
};

#define GB_PROBE_ROUNDS   3
#define GB_PROBE_LIMIT_MS 1500U
#define GB_PROBE_MARKER   0x54a38d9b17625ea3ULL
#define GB_PROBE_CHECK(p, expr) do { if (!(expr)) cmpxchg(&(p)->failure, 0, __LINE__); } while (0)

static u64 NTAPI gb_guard_probe_wait(struct gb_guard_probe *p, u64 unused)
{
	KAPC_STATE first, second;

	p->attach(p->process, &first);
	GB_PROBE_CHECK(p, current->mm == p->mm && gb_ps_current_process() == p->process);
	p->attach(gb_ps_system_process(), &second);
	GB_PROBE_CHECK(p, gb_ps_current_process() == gb_ps_system_process());
	GB_PROBE_CHECK(p, p->reader(&p->shared, false));
	GB_PROBE_CHECK(p, p->reader(&p->shared, false));
	GB_PROBE_CHECK(p, p->fast_reader(p->fast, p->readers[0], false));
	GB_PROBE_CHECK(p, p->fast_reader(p->fast, p->readers[1], false));
	p->raise(APC_LEVEL);
	asm volatile("pxor %%xmm7, %%xmm7" ::: "memory");
	complete(&p->ready);
	switch (p->round) {
	case 0:
		p->writer(&p->blocked, true);
		break;
	case 1:
		p->reader(&p->blocked, true);
		break;
	default:
		p->fast_writer(p->blocked_fast, NULL, true);
		break;
	}
	/* It must go back to the inner guard, without this function and what is on its stack. */
	GB_PROBE_CHECK(p, false);
	return (u32)STATUS_UNSUCCESSFUL;
}

static u64 NTAPI gb_guard_probe_inner(struct gb_guard_probe *p, u64 unused)
{
	/* Skips an ordinary entry as well as the guarded one. */
	return gb_win64_call2(gb_guard_probe_wait, (u64)(uintptr_t)p, 0);
}

static u64 NTAPI gb_guard_probe_outer(struct gb_guard_probe *p, u64 unused)
{
	struct gb_wfpu_thread *fp = gb_ps_current_wfpu();
	struct gb_bc_trap *guard = fp->guard;
	const u64 args[] = { (u64)(uintptr_t)p, 0 };
	const u64 marker = GB_PROBE_MARKER;
	u8 saved[16];
	u64 observed;
	KAPC_STATE outer;
	NTSTATUS st;

	p->attach(gb_ps_system_process(), &outer);
	GB_PROBE_CHECK(p, outer.Process && !current->mm);
	asm volatile("movdqu %%xmm7, %0" : "=m"(saved));
	asm volatile("movq %0, %%xmm7" :: "r"(marker) : "memory");
	st = (NTSTATUS)gb_win64_call_varargs_uac(gb_guard_probe_inner, args, ARRAY_SIZE(args));
	asm volatile("movq %%xmm7, %0" : "=r"(observed));
	asm volatile("movdqu %0, %%xmm7" :: "m"(saved));
	GB_PROBE_CHECK(p, st == STATUS_PROCESS_IS_TERMINATING);
	GB_PROBE_CHECK(p, observed == marker && fp->depth == 1 && fp->guard == guard);
	GB_PROBE_CHECK(p, !fp->locks && gb_irql() == PASSIVE_LEVEL);
	GB_PROBE_CHECK(p, !current->mm && gb_ps_current_process() == gb_ps_system_process());
	GB_PROBE_CHECK(p, !gb_ke_attach_uac_active());
	p->detach(&outer);
	GB_PROBE_CHECK(p, !outer.Process);
	return STATUS_SUCCESS;
}

static void gb_guard_probe_run(struct gb_call *call)
{
	struct gb_guard_probe *p = container_of(call, struct gb_guard_probe, call);
	struct gb_wfpu_thread *fp = gb_ps_current_wfpu();
	NTSTATUS st = (NTSTATUS)gb_win64_call2_catch(gb_guard_probe_outer, (u64)(uintptr_t)p, 0);

	GB_PROBE_CHECK(p, st == STATUS_SUCCESS && !fp->guard && !fp->depth);
	GB_PROBE_CHECK(p, p->shared.ActiveCount == 1); /* the loading task's */
	GB_PROBE_CHECK(p, !p->writer_waiters(&p->blocked) && !p->reader_waiters(&p->blocked) && !p->fast_contended(p->blocked_fast));
	if (p->fast_writer(p->fast, NULL, false))
		p->fast_release(p->fast, NULL);
	else
		GB_PROBE_CHECK(p, false);
}

static void gb_guard_probe_over(struct gb_call *call)
{
	complete(&container_of(call, struct gb_guard_probe, call)->done);
}

/* False when the call does not end: then its memory has to stay. */
static bool gb_guard_probe_round(struct gb_guard_probe *p)
{
	unsigned long flags;

	p->call = (struct gb_call){ .run = gb_guard_probe_run, .over = gb_guard_probe_over };
	init_completion(&p->ready);
	init_completion(&p->done);
	gb_call_start(&p->call);
	GB_PROBE_CHECK(p, wait_for_completion_timeout(&p->ready, msecs_to_jiffies(GB_PROBE_LIMIT_MS)));
	WRITE_ONCE(p->call.aborted, true);
	smp_mb(); /* before the worker looks again */
	spin_lock_irqsave(&gb_calls_lock, flags);
	if (!list_empty(&p->call.node))
		wake_up_process(p->call.worker);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	if (wait_for_completion_timeout(&p->done, msecs_to_jiffies(GB_PROBE_LIMIT_MS)))
		return true;
	GB_PROBE_CHECK(p, false);
	return false;
}

static int gb_guard_unwind_test(void)
{
	struct gb_guard_probe *p = kzalloc(sizeof(*p), GFP_KERNEL);
	bool ended = true;
	u32 refs;

	if (!p)
		return -ENOMEM;
#define GB_PROBE_BIND(field, name) do { \
	p->field = gb_lookup_nt_export("ntoskrnl.exe", name); \
	if (!p->field) { \
		pr_err("glassbone: guard unwind test: no %s\n", name); \
		kfree(p); \
		return -EINVAL; \
	} \
} while (0)
	GB_PROBE_BIND(attach, "KeStackAttachProcess");
	GB_PROBE_BIND(detach, "KeUnstackDetachProcess");
	GB_PROBE_BIND(init, "ExInitializeResourceLite");
	GB_PROBE_BIND(destroy, "ExDeleteResourceLite");
	GB_PROBE_BIND(writer, "ExAcquireResourceExclusiveLite");
	GB_PROBE_BIND(reader, "ExAcquireResourceSharedLite");
	GB_PROBE_BIND(release, "ExReleaseResourceLite");
	GB_PROBE_BIND(writer_waiters, "ExGetExclusiveWaiterCount");
	GB_PROBE_BIND(reader_waiters, "ExGetSharedWaiterCount");
	GB_PROBE_BIND(fast_destroy, "ExDeleteFastResource");
	GB_PROBE_BIND(fast_writer, "ExAcquireFastResourceExclusive");
	GB_PROBE_BIND(fast_reader, "ExAcquireFastResourceShared");
	GB_PROBE_BIND(fast_release, "ExReleaseFastResource");
	GB_PROBE_BIND(fast_contended, "ExIsFastResourceContended");
	GB_PROBE_BIND(raise, "KfRaiseIrql");
#undef GB_PROBE_BIND
	p->process = gb_ps_current_process();
	p->mm = current->mm;
	refs = gb_ps_refcount(p->process);
	p->init(&p->blocked);
	p->init(&p->shared);
	p->init(p->fast); /* both kinds begin alike */
	p->init(p->blocked_fast);
	GB_PROBE_CHECK(p, p->writer(&p->blocked, false) && p->reader(&p->shared, false));
	GB_PROBE_CHECK(p, p->fast_reader(p->blocked_fast, NULL, false));
	for (p->round = 0; p->round < GB_PROBE_ROUNDS && !READ_ONCE(p->failure) && ended; p->round++)
		ended = gb_guard_probe_round(p);
	GB_PROBE_CHECK(p, gb_ps_refcount(p->process) == refs);
	GB_PROBE_CHECK(p, p->blocked.ActiveCount == 1 && p->shared.ActiveCount == 1);
	p->fast_release(p->blocked_fast, NULL);
	p->release(&p->shared);
	p->release(&p->blocked);
	if (p->failure) {
		pr_err("glassbone: guard unwind test failed round=%d line=%d\n", p->round, p->failure);
		if (ended)
			kfree(p);
		return -EINVAL;
	}
	GB_PROBE_CHECK(p, NT_SUCCESS(p->fast_destroy(p->fast)) && NT_SUCCESS(p->fast_destroy(p->blocked_fast)));
	p->destroy(&p->shared);
	p->destroy(&p->blocked);
	pr_info("glassbone: guard unwind test passed (%d calls thrown away)\n", GB_PROBE_ROUNDS);
	kfree(p);
	return 0;
}
