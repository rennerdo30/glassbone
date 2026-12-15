/* SPDX-License-Identifier: GPL-2.0-only */
/* Test builds only. Compile the module with KCFLAGS=-DGB_TEST_GUARD_UNWIND.
 * The loading task holds the contended resources and lends its mm. No
 * Windows image, device or extra export is needed for this test.
 */
struct gb_guard_probe {
	struct gb_w32_frame frame;
	struct completion ready, done;
	PEPROCESS process;
	struct mm_struct *mm;
	ERESOURCE blocked, shared;
	u8 fast[104] __aligned(8);
	u8 blocked_fast[104] __aligned(8);
	u8 readers[2][40] __aligned(8);
	int round, failure;
	void (NTAPI *attach)(PEPROCESS, PKAPC_STATE);
	void (NTAPI *detach)(PKAPC_STATE);
	NTSTATUS (NTAPI *init)(PERESOURCE);
	NTSTATUS (NTAPI *destroy)(PERESOURCE);
	BOOLEAN (NTAPI *writer)(PERESOURCE, BOOLEAN);
	BOOLEAN (NTAPI *reader)(PERESOURCE, BOOLEAN);
	void (NTAPI *release)(PERESOURCE);
	ULONG (NTAPI *writer_waiters)(PERESOURCE);
	ULONG (NTAPI *reader_waiters)(PERESOURCE);
};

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
	GB_PROBE_CHECK(p, rt_ExAcquireFastResourceShared(p->fast, p->readers[0], false));
	GB_PROBE_CHECK(p, rt_ExAcquireFastResourceShared(p->fast, p->readers[1], false));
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
		rt_ExAcquireFastResourceExclusive(p->blocked_fast, NULL, true);
		break;
	}
	/* Cancellation must return to the inner guard without touching the
	 * driver's abandoned KAPC_STATEs or this continuation.
	 */
	GB_PROBE_CHECK(p, false);
	return (u32)STATUS_UNSUCCESSFUL;
}

static u64 NTAPI gb_guard_probe_inner(struct gb_guard_probe *p, u64 unused)
{
	/* Skip one ordinary FPU entry as well as the guarded entry. */
	return gb_win64_call2(gb_guard_probe_wait, (u64)(uintptr_t)p, 0);
}

static u64 NTAPI gb_guard_probe_outer(struct gb_guard_probe *p, u64 unused)
{
	struct gb_wfpu_thread *fp = gb_ps_current_wfpu();
	struct gb_bc_trap *guard = fp->guard;
	u64 args[] = { (u64)(uintptr_t)p, 0 };
	const u64 marker = 0x54a38d9b17625ea3ULL;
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
	GB_PROBE_CHECK(p, !current->mm && gb_ps_current_process() == gb_ps_system_process());
	GB_PROBE_CHECK(p, !gb_ke_attach_uac_active());
	p->detach(&outer);
	GB_PROBE_CHECK(p, !outer.Process);
	return STATUS_SUCCESS;
}

static int gb_guard_probe_worker(void *data)
{
	struct gb_guard_probe *p = data;
	struct gb_wfpu_thread *fp = gb_ps_current_wfpu();
	bool registered = gb_w32_register_active(current, &p->frame);

	GB_PROBE_CHECK(p, registered && fp);
	for (p->round = 0; p->round < 3 && !READ_ONCE(p->failure); p->round++) {
		NTSTATUS st;

		WRITE_ONCE(p->frame.aborted, false);
		st = (NTSTATUS)gb_win64_call2_catch(gb_guard_probe_outer, (u64)(uintptr_t)p, 0);
		GB_PROBE_CHECK(p, st == STATUS_SUCCESS && !fp->guard && !fp->depth);
		gb_ke_unwind_attachments(0);
		gb_eres_abandon_current();
		gb_fast_res_release_for_task(current);
		GB_PROBE_CHECK(p, p->shared.ActiveCount == 1);
		GB_PROBE_CHECK(p, !p->writer_waiters(&p->blocked) && !p->reader_waiters(&p->blocked));
		GB_PROBE_CHECK(p, !rt_ExIsFastResourceContended(p->blocked_fast));
		if (rt_ExAcquireFastResourceExclusive(p->fast, NULL, false))
			rt_ExReleaseFastResource(p->fast, NULL);
		else
			GB_PROBE_CHECK(p, false);
	}
	if (registered)
		gb_w32_unregister_active(current);
	complete(&p->done);
	return 0;
}

static int gb_guard_unwind_test(void)
{
	struct gb_guard_probe *p;
	struct task_struct *task;
	int i, rc = -EINVAL;
	u32 refs;
	bool timed_out = false;

	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
#define GB_PROBE_BIND(field, name) do { \
	p->field = gb_lookup_nt_export("ntoskrnl.exe", name); \
	if (!p->field) \
		goto out; \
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
#undef GB_PROBE_BIND
	p->process = gb_ps_current_process();
	p->mm = current->mm;
	if (!p->process || !p->mm)
		goto out;
	refs = gb_ps_refcount(p->process);
	init_completion(&p->ready);
	init_completion(&p->done);
	if (!NT_SUCCESS(p->init(&p->blocked)) || !NT_SUCCESS(p->init(&p->shared)) ||
	    !NT_SUCCESS(rt_ExInitializeFastResource(p->fast)) ||
	    !NT_SUCCESS(rt_ExInitializeFastResource(p->blocked_fast)))
		goto destroy;
	if (!p->writer(&p->blocked, false))
		goto destroy;
	if (!p->reader(&p->shared, false))
		goto release_blocked;
	if (!rt_ExAcquireFastResourceShared(p->blocked_fast, NULL, false))
		goto release_shared;
	task = kthread_create(gb_guard_probe_worker, p, "gb_guard_test");
	if (IS_ERR(task))
		goto release_fast;
	get_task_struct(task);
	wake_up_process(task);
	for (i = 0; i < 3; i++) {
		if (!wait_for_completion_timeout(&p->ready, msecs_to_jiffies(1500))) {
			GB_PROBE_CHECK(p, false);
			break;
		}
		WRITE_ONCE(p->frame.aborted, true);
		gb_eres_wake_waiters();
		gb_fast_res_wake_all();
	}
	timed_out = !wait_for_completion_timeout(&p->done, msecs_to_jiffies(1500));
	if (timed_out) {
		/* Never join a failed waiter while holding the locks it needs. */
		GB_PROBE_CHECK(p, false);
		WRITE_ONCE(p->frame.aborted, true);
		rt_ExReleaseFastResource(p->blocked_fast, NULL);
		p->release(&p->blocked);
		gb_eres_wake_waiters();
		gb_fast_res_wake_all();
	}
	kthread_stop(task);
	put_task_struct(task);
	if (timed_out)
		goto release_shared;
	GB_PROBE_CHECK(p, p->round == 3 && gb_ps_refcount(p->process) == refs);
	GB_PROBE_CHECK(p, p->blocked.ActiveCount == 1 && p->shared.ActiveCount == 1);
	rc = p->failure ? -EINVAL : 0;
release_fast:
	rt_ExReleaseFastResource(p->blocked_fast, NULL);
release_shared:
	p->release(&p->shared);
release_blocked:
	if (!timed_out)
		p->release(&p->blocked);
destroy:
	GB_PROBE_CHECK(p, NT_SUCCESS(rt_ExDeleteFastResource(p->fast)));
	GB_PROBE_CHECK(p, NT_SUCCESS(rt_ExDeleteFastResource(p->blocked_fast)));
	p->destroy(&p->shared);
	p->destroy(&p->blocked);
out:
	if (rc || p->failure) {
		pr_err("glassbone: guard unwind test failed round=%d line=%d\n", p->round, p->failure);
		rc = -EINVAL;
	} else {
		pr_info("glassbone: guard unwind test passed (3 cancellations)\n");
	}
	kfree(p);
	return rc;
}
#undef GB_PROBE_CHECK
