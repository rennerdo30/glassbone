// SPDX-License-Identifier: GPL-2.0-only
/*
 * helper.sys: uses timers, DPCs, processors, APCs, memory descriptions and requests to another driver, and checks what comes of it.
 * driver_services.c asks for the tests and prints the lines here that failed.
 */
#include <stddef.h>
#include <stdint.h>

#include "../../kernel/nt_abi.h"
#include "helper.h"

#define IMPORT __declspec(dllimport)

IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING to, const WCHAR *from);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT driver, ULONG extension, PUNICODE_STRING name, ULONG type, ULONG flags,
				     BOOLEAN exclusive, PDEVICE_OBJECT *device);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT device);
IMPORT void NTAPI IofCompleteRequest(PIRP irp, CCHAR boost);
IMPORT NTSTATUS NTAPI IofCallDriver(PDEVICE_OBJECT device, PIRP irp);
IMPORT PIRP NTAPI IoBuildDeviceIoControlRequest(ULONG code, PDEVICE_OBJECT device, PVOID in, ULONG in_len, PVOID out, ULONG out_len,
						BOOLEAN internal, PKEVENT event, PIO_STATUS_BLOCK iosb);
IMPORT PIRP NTAPI IoBuildAsynchronousFsdRequest(ULONG major, PDEVICE_OBJECT device, PVOID buffer, ULONG length, PLARGE_INTEGER offset,
						PIO_STATUS_BLOCK iosb);
IMPORT void NTAPI IoFreeIrp(PIRP irp);

IMPORT PVOID NTAPI ExAllocatePoolWithTag(ULONG type, SIZE_T bytes, ULONG tag);
IMPORT void NTAPI ExFreePoolWithTag(PVOID at, ULONG tag);
IMPORT void NTAPI KeQuerySystemTimePrecise(PLARGE_INTEGER now);
IMPORT ULONGLONG NTAPI KeQueryInterruptTimePrecise(ULONG64 *counter);
IMPORT void NTAPI KeStallExecutionProcessor(ULONG us);
IMPORT NTSTATUS NTAPI KeDelayExecutionThread(KPROCESSOR_MODE mode, BOOLEAN alertable, PLARGE_INTEGER time);
IMPORT void NTAPI KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state);
IMPORT LONG NTAPI KeSetEvent(PKEVENT event, LONG boost, BOOLEAN wait);
IMPORT void NTAPI KeClearEvent(PKEVENT event);
IMPORT NTSTATUS NTAPI KeWaitForSingleObject(void *object, ULONG reason, KPROCESSOR_MODE mode, BOOLEAN alertable, PLARGE_INTEGER timeout);

IMPORT void NTAPI KeInitializeTimerEx(PKTIMER timer, ULONG type);
IMPORT BOOLEAN NTAPI KeSetTimer(PKTIMER timer, LARGE_INTEGER due, PKDPC dpc);
IMPORT BOOLEAN NTAPI KeSetTimerEx(PKTIMER timer, LARGE_INTEGER due, LONG period, PKDPC dpc);
IMPORT BOOLEAN NTAPI KeCancelTimer(PKTIMER timer);
IMPORT BOOLEAN NTAPI KeReadStateTimer(PKTIMER timer);
IMPORT PVOID NTAPI ExAllocateTimer(PEXT_CALLBACK callback, PVOID context, ULONG attributes);
IMPORT BOOLEAN NTAPI ExSetTimer(PVOID timer, LONGLONG due, LONGLONG period, PVOID parameters);
IMPORT BOOLEAN NTAPI ExCancelTimer(PVOID timer, PVOID parameters);
IMPORT BOOLEAN NTAPI ExDeleteTimer(PVOID timer, BOOLEAN cancel, BOOLEAN wait, PEXT_DELETE_PARAMETERS parameters);

IMPORT KIRQL NTAPI KeGetCurrentIrql(void);
IMPORT KIRQL NTAPI KfRaiseIrql(KIRQL irql);
IMPORT void NTAPI KeLowerIrql(KIRQL irql);
IMPORT void NTAPI KeInitializeDpc(PKDPC dpc, PKDEFERRED_ROUTINE routine, PVOID context);
IMPORT BOOLEAN NTAPI KeInsertQueueDpc(PKDPC dpc, PVOID arg1, PVOID arg2);
IMPORT BOOLEAN NTAPI KeRemoveQueueDpc(PKDPC dpc);
IMPORT void NTAPI KeSetImportanceDpc(PKDPC dpc, ULONG importance);
IMPORT NTSTATUS NTAPI KeSetTargetProcessorDpcEx(PKDPC dpc, PPROCESSOR_NUMBER number);
IMPORT void NTAPI KeFlushQueuedDpcs(void);
IMPORT BOOLEAN NTAPI KeIsExecutingDpc(void);
IMPORT void NTAPI KeGenericCallDpc(PKDEFERRED_ROUTINE routine, PVOID context);
IMPORT void NTAPI KeSignalCallDpcDone(PVOID arg1);
IMPORT BOOLEAN NTAPI KeSignalCallDpcSynchronize(PVOID arg2);
IMPORT ULONG NTAPI KeQueryActiveProcessorCountEx(USHORT group);
IMPORT ULONG NTAPI KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER number);
IMPORT void NTAPI KeSetSystemGroupAffinityThread(PGROUP_AFFINITY affinity, PGROUP_AFFINITY previous);
IMPORT void NTAPI KeRevertToUserGroupAffinityThread(PGROUP_AFFINITY previous);
IMPORT ULONG_PTR NTAPI KeSetSystemAffinityThreadEx(ULONG_PTR affinity);
IMPORT void NTAPI KeRevertToUserAffinityThreadEx(ULONG_PTR affinity);

IMPORT PETHREAD NTAPI PsGetCurrentThread(void);
IMPORT void NTAPI KeEnterCriticalRegion(void);
IMPORT void NTAPI KeLeaveCriticalRegion(void);
IMPORT void NTAPI KeInitializeApc(PKAPC apc, PETHREAD thread, ULONG environment, PKKERNEL_ROUTINE kernel, PKRUNDOWN_ROUTINE rundown,
				  PKNORMAL_ROUTINE normal, KPROCESSOR_MODE mode, PVOID context);
IMPORT BOOLEAN NTAPI KeInsertQueueApc(PKAPC apc, PVOID arg1, PVOID arg2, LONG boost);
IMPORT BOOLEAN NTAPI KeRemoveQueueApc(PKAPC apc);

IMPORT PMDL NTAPI IoAllocateMdl(PVOID at, ULONG bytes, BOOLEAN secondary, BOOLEAN quota, PIRP irp);
IMPORT void NTAPI IoFreeMdl(PMDL mdl);
IMPORT void NTAPI IoBuildPartialMdl(PMDL source, PMDL part, PVOID at, ULONG bytes);
IMPORT void NTAPI MmBuildMdlForNonPagedPool(PMDL mdl);
IMPORT void NTAPI MmProbeAndLockPages(PMDL mdl, KPROCESSOR_MODE mode, ULONG operation);
IMPORT void NTAPI MmUnlockPages(PMDL mdl);
IMPORT PVOID NTAPI MmMapLockedPagesSpecifyCache(PMDL mdl, KPROCESSOR_MODE mode, ULONG cache, PVOID wanted, ULONG bug_check, ULONG priority);
IMPORT void NTAPI MmUnmapLockedPages(PVOID at, PMDL mdl);
IMPORT PMDL NTAPI MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low, PHYSICAL_ADDRESS high, PHYSICAL_ADDRESS skip, SIZE_T bytes, ULONG cache,
					  ULONG flags);
IMPORT void NTAPI MmFreePagesFromMdl(PMDL mdl);

#define FILE_DEVICE_UNKNOWN 0x22U
#define TAG                 0x706C6548U /* Help */
#define MS                  10000LL     /* of 100 ns */
#define DELAY               20LL        /* ms */
#define LATE                60LL        /* that a timer may be, on a busy machine */
#define PERIOD              5LL
#define MANY                400U
#define MANY_SPREAD         50U
#define MAX_PROCESSORS      64U
#define HIGH_IMPORTANCE     2U
#define SYNCHRONIZATION     1U
#define NOTIFICATION        0U
#define CACHED              1U
#define NORMAL_PRIORITY     16U
#define WRITE_ACCESS        1U
#define OVERFLOW            ((NTSTATUS)0x80000005)
#define DISK_FULL           ((NTSTATUS)0xC000007F)
#define SL_INVOKE_ALWAYS    0xE0U
#define PART_AT             5000U
#define PART_BYTES          300U

/* What the lower device does with a request, by its control code or the place of a write */
#define LOWER_NOW      0x00222000U
#define LOWER_LATER    0x00222004U
#define LOWER_OVERFLOW 0x00222008U
#define LOWER_FAIL     0x0022200CU
#define LOWER_OFFSET   0x123456789LL

static struct helper_report report;
static PDEVICE_OBJECT upper, lower;

static int check(int good, uint32_t line, uint64_t value)
{
	if (good) {
		report.passed++;
		return 1;
	}
	if (report.failed < HELPER_MOST_MISTAKES) {
		report.mistake[report.failed].line = line;
		report.mistake[report.failed].value = value;
	}
	report.failed++;
	return 0;
}

#define CHECK(good, value) check(!!(good), __LINE__, (uint64_t)(value))

static LARGE_INTEGER in_ms(int64_t ms)
{
	return (LARGE_INTEGER){ .QuadPart = -ms * MS };
}

static int64_t now(void)
{
	return (int64_t)KeQueryInterruptTimePrecise(NULL);
}

static void nap(int64_t ms)
{
	LARGE_INTEGER time = in_ms(ms);

	KeDelayExecutionThread(KernelMode, 0, &time);
}

/* False when it does not happen within a second */
static int wait_for(void *object)
{
	LARGE_INTEGER patience = in_ms(1000);

	return KeWaitForSingleObject(object, 0, KernelMode, 0, &patience) == STATUS_SUCCESS;
}

static uint32_t processor(void)
{
	return KeGetCurrentProcessorNumberEx(NULL);
}

/* ---- Timers ---- */

struct seen {
	volatile LONG count;
	volatile LONG irql, in_dpc, processor;
	volatile int64_t first_time;
	KEVENT event;
};

static void NTAPI note_dpc(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	struct seen *s = context;

	(void)dpc, (void)arg1, (void)arg2;
	if (__sync_fetch_and_add(&s->count, 1) == 0)
		s->first_time = now();
	s->irql = KeGetCurrentIrql();
	s->in_dpc = KeIsExecutingDpc();
	s->processor = (LONG)processor();
	KeSetEvent(&s->event, 0, 0);
}

static void clear_seen(struct seen *s)
{
	s->count = 0;
	s->irql = s->in_dpc = s->processor = -1;
	s->first_time = 0;
	KeInitializeEvent(&s->event, SYNCHRONIZATION, 0);
}

static void test_timers(void)
{
	static struct seen s;
	static KTIMER timer;
	static KDPC dpc;
	LARGE_INTEGER due;
	int64_t start, took;

	clear_seen(&s);
	KeInitializeDpc(&dpc, note_dpc, &s);
	KeInitializeTimerEx(&timer, NOTIFICATION);
	CHECK(!KeReadStateTimer(&timer), 0);
	CHECK(!KeCancelTimer(&timer), 0);
	start = now();
	CHECK(!KeSetTimer(&timer, in_ms(DELAY), &dpc), 0);
	CHECK(wait_for(&timer), 0);
	took = now() - start;
	CHECK(took >= DELAY * MS && took < (DELAY + LATE) * MS, took);
	CHECK(KeReadStateTimer(&timer), 0);
	KeFlushQueuedDpcs();
	CHECK(s.count == 1, s.count);
	CHECK(s.irql == DISPATCH_LEVEL && s.in_dpc, s.irql);
	CHECK(!KeCancelTimer(&timer), 0);

	/* Set again before the end, and taken back */
	CHECK(!KeSetTimer(&timer, in_ms(DELAY), &dpc), 0);
	CHECK(!KeReadStateTimer(&timer), 0);
	CHECK(KeSetTimer(&timer, in_ms(DELAY), &dpc), 0);
	CHECK(KeCancelTimer(&timer), 0);
	nap(2 * DELAY);
	CHECK(s.count == 1 && !KeReadStateTimer(&timer), s.count);

	/* A time that is over, and one of the clock on the wall */
	CHECK(!KeSetTimer(&timer, in_ms(0), &dpc), 0);
	CHECK(KeReadStateTimer(&timer), 0);
	KeFlushQueuedDpcs();
	CHECK(s.count == 2, s.count);
	KeQuerySystemTimePrecise(&due);
	due.QuadPart += DELAY * MS;
	start = now();
	KeSetTimer(&timer, due, NULL);
	CHECK(!KeReadStateTimer(&timer) && wait_for(&timer), 0);
	took = now() - start;
	CHECK(took >= (DELAY - 1) * MS && took < (DELAY + LATE) * MS, took);

	/* With a period: one ring wakes one wait. */
	clear_seen(&s);
	KeInitializeTimerEx(&timer, SYNCHRONIZATION);
	start = now();
	KeSetTimerEx(&timer, in_ms(PERIOD), (LONG)PERIOD, &dpc);
	CHECK(wait_for(&timer) && wait_for(&timer) && wait_for(&timer), 0);
	took = now() - start;
	CHECK(took >= 3 * PERIOD * MS, took);
	nap(20 * PERIOD);
	CHECK(KeCancelTimer(&timer), 0);
	took = now() - start;
	KeFlushQueuedDpcs();
	CHECK(s.count >= 10 && s.count <= took / (PERIOD * MS), s.count);
	CHECK(wait_for(&timer) && !KeReadStateTimer(&timer), 0);
	start = s.count;
	nap(4 * PERIOD);
	CHECK(s.count == start, s.count);
}

/* A timer with its DPC in memory that the DPC frees */
struct one_of_many {
	KTIMER timer;
	KDPC dpc;
	int64_t due;
};

static volatile LONG many_left, many_early, many_late;
static KEVENT many_done;

static void NTAPI end_of_one(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	struct one_of_many *one = context;
	const int64_t late = now() - one->due;

	(void)dpc, (void)arg1, (void)arg2;
	if (late < 0)
		__sync_fetch_and_add(&many_early, 1);
	if (late > LATE * MS)
		__sync_fetch_and_add(&many_late, 1);
	ExFreePoolWithTag(one, TAG);
	if (!__sync_sub_and_fetch(&many_left, 1))
		KeSetEvent(&many_done, 0, 0);
}

static void test_many_timers(void)
{
	uint32_t i, ms, seed = 1;

	many_left = MANY;
	many_early = many_late = 0;
	KeInitializeEvent(&many_done, NOTIFICATION, 0);
	for (i = 0; i < MANY; i++) {
		struct one_of_many *one = ExAllocatePoolWithTag(0, sizeof(*one), TAG);

		if (!CHECK(one, i)) {
			if (!__sync_sub_and_fetch(&many_left, 1))
				KeSetEvent(&many_done, 0, 0);
			continue;
		}
		seed = seed * 1103515245U + 12345U;
		ms = seed / 65536U % MANY_SPREAD;
		KeInitializeTimerEx(&one->timer, NOTIFICATION);
		KeInitializeDpc(&one->dpc, end_of_one, one);
		one->due = now() + ms * MS;
		KeSetTimer(&one->timer, in_ms(ms), &one->dpc);
	}
	CHECK(wait_for(&many_done), many_left);
	CHECK(!many_early, many_early);
	CHECK(!many_late, many_late);
}

static volatile LONG deleted, rang_at;

static void NTAPI timer_deleted(PVOID context)
{
	__sync_fetch_and_add(&deleted, (LONG)(uintptr_t)context);
}

static void NTAPI ex_timer_rings(PVOID timer, PVOID context)
{
	struct seen *s = context;

	(void)timer;
	rang_at = KeGetCurrentIrql();
	__sync_fetch_and_add(&s->count, 1);
}

static void NTAPI ex_timer_deletes_itself(PVOID timer, PVOID context)
{
	EXT_DELETE_PARAMETERS parameters = { .DeleteCallback = timer_deleted, .DeleteContext = (PVOID)10 };

	(void)context;
	ExDeleteTimer(timer, 1, 0, &parameters);
}

static void test_ex_timers(void)
{
	EXT_DELETE_PARAMETERS parameters = { .DeleteCallback = timer_deleted, .DeleteContext = (PVOID)1 };
	static struct seen s;
	int64_t start, took;
	PVOID timer;
	LONG count;

	deleted = 0;
	clear_seen(&s);
	timer = ExAllocateTimer(ex_timer_rings, &s, 0);
	if (!CHECK(timer, 0))
		return;
	CHECK(!ExCancelTimer(timer, NULL), 0);
	start = now();
	CHECK(!ExSetTimer(timer, -DELAY * MS, 0, NULL), 0);
	CHECK(wait_for(timer), 0);
	took = now() - start;
	CHECK(took >= DELAY * MS && took < (DELAY + LATE) * MS, took);
	KeFlushQueuedDpcs();
	CHECK(s.count == 1 && rang_at == DISPATCH_LEVEL, s.count);
	ExSetTimer(timer, -MS, MS / 2, NULL);
	nap(DELAY);
	CHECK(ExSetTimer(timer, -1000 * MS, 0, NULL), 0);
	KeFlushQueuedDpcs();
	count = s.count;
	CHECK(count > 10 && count < 200, count);
	CHECK(ExDeleteTimer(timer, 1, 1, &parameters), 0);
	CHECK(deleted == 1, deleted);
	CHECK(s.count == count, s.count);

	/* One that is let run out */
	timer = ExAllocateTimer(ex_timer_rings, &s, 0);
	if (!CHECK(timer, 0))
		return;
	ExSetTimer(timer, -DELAY * MS, 0, NULL);
	CHECK(!ExDeleteTimer(timer, 0, 0, &parameters), 0);
	CHECK(deleted == 1, deleted);
	nap(DELAY + 5);
	KeFlushQueuedDpcs();
	CHECK(deleted == 2 && s.count == count + 1, deleted);

	timer = ExAllocateTimer(ex_timer_deletes_itself, NULL, 0);
	if (!CHECK(timer, 0))
		return;
	ExSetTimer(timer, -MS, MS, NULL);
	nap(DELAY);
	KeFlushQueuedDpcs();
	CHECK(deleted == 12, deleted);
}

/* ---- DPCs ---- */

static char order[8];
static volatile LONG order_at;

static void NTAPI note_order(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	(void)dpc, (void)arg1, (void)arg2;
	order[__sync_fetch_and_add(&order_at, 1) % sizeof(order)] = (char)(uintptr_t)context;
}

static volatile LONG visits[MAX_PROCESSORS], chosen, wrong_level;

static void NTAPI everywhere(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	(void)dpc;
	if (KeGetCurrentIrql() != DISPATCH_LEVEL || context != visits)
		__sync_fetch_and_add(&wrong_level, 1);
	__sync_fetch_and_add(&visits[processor() % MAX_PROCESSORS], 1);
	if (KeSignalCallDpcSynchronize(arg2))
		__sync_fetch_and_add(&chosen, 1);
	KeSignalCallDpcSynchronize(arg2);
	KeSignalCallDpcDone(arg1);
}

static void test_dpcs(void)
{
	const uint32_t count = KeQueryActiveProcessorCountEx(0);
	static struct seen s;
	static KDPC dpc, more[3];
	uint32_t i;
	KIRQL old;

	clear_seen(&s);
	KeInitializeDpc(&dpc, note_dpc, &s);
	/* At DISPATCH_LEVEL no DPC runs on this processor. */
	old = KfRaiseIrql(DISPATCH_LEVEL);
	CHECK(old == PASSIVE_LEVEL && KeGetCurrentIrql() == DISPATCH_LEVEL, old);
	CHECK(KeInsertQueueDpc(&dpc, NULL, NULL), 0);
	CHECK(!KeInsertQueueDpc(&dpc, NULL, NULL), 0);
	KeStallExecutionProcessor(2000);
	CHECK(!s.count, s.count);
	CHECK(KeRemoveQueueDpc(&dpc), 0);
	CHECK(!KeRemoveQueueDpc(&dpc), 0);
	KeLowerIrql(old);
	KeFlushQueuedDpcs();
	CHECK(!s.count, s.count);

	/* Which one is first */
	order_at = 0;
	for (i = 0; i < 3; i++)
		KeInitializeDpc(&more[i], note_order, (PVOID)(uintptr_t)('a' + i));
	KeSetImportanceDpc(&more[2], HIGH_IMPORTANCE);
	old = KfRaiseIrql(DISPATCH_LEVEL);
	for (i = 0; i < 3; i++)
		KeInsertQueueDpc(&more[i], NULL, NULL);
	KeLowerIrql(old);
	KeFlushQueuedDpcs();
	CHECK(order_at == 3 && order[0] == 'c' && order[1] == 'a' && order[2] == 'b', order[0]);

	for (i = 0; i < count; i++) {
		PROCESSOR_NUMBER number = { .Number = (UCHAR)i };

		clear_seen(&s);
		KeInitializeDpc(&dpc, note_dpc, &s);
		CHECK(KeSetTargetProcessorDpcEx(&dpc, &number) == STATUS_SUCCESS, i);
		KeInsertQueueDpc(&dpc, NULL, NULL);
		KeFlushQueuedDpcs();
		CHECK(s.count == 1 && s.processor == (LONG)i, s.processor);
		CHECK(s.irql == DISPATCH_LEVEL && s.in_dpc, s.irql);
	}
	CHECK(KeSetTargetProcessorDpcEx(&dpc, &(PROCESSOR_NUMBER){ .Number = (UCHAR)count }) == STATUS_INVALID_PARAMETER, count);
	CHECK(!KeIsExecutingDpc(), 0);

	for (i = 0; i < MAX_PROCESSORS; i++)
		visits[i] = 0;
	chosen = wrong_level = 0;
	KeGenericCallDpc(everywhere, (PVOID)visits);
	for (i = 0; i < MAX_PROCESSORS; i++)
		CHECK(visits[i] == (i < count), i);
	CHECK(chosen == 1, chosen);
	CHECK(!wrong_level, wrong_level);
}

/* Whoever is at DISPATCH_LEVEL has the processor for itself: threads and DPCs. */
static struct {
	volatile int inside;
	volatile uint64_t rounds;
	KDPC dpc;
} own[MAX_PROCESSORS];

static volatile LONG level_mistakes, level_rounds;

static void use_processor(void)
{
	const uint32_t here = processor() % MAX_PROCESSORS;

	if (own[here].inside)
		__sync_fetch_and_add(&level_mistakes, 1);
	own[here].inside = 1;
	own[here].rounds++; /* without a lock */
	KeStallExecutionProcessor(2);
	if (processor() != here)
		__sync_fetch_and_add(&level_mistakes, 1);
	own[here].inside = 0;
	__sync_fetch_and_add(&level_rounds, 1);
}

static void NTAPI use_in_dpc(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	(void)dpc, (void)context, (void)arg1, (void)arg2;
	use_processor();
}

static uint64_t run_at_level(uint32_t rounds)
{
	uint64_t sum = 0;
	uint32_t i;

	for (i = 0; i < rounds; i++) {
		const KIRQL old = KfRaiseIrql(DISPATCH_LEVEL);

		use_processor();
		if (i % 4 == 0)
			KeInsertQueueDpc(&own[processor() % MAX_PROCESSORS].dpc, NULL, NULL);
		KeLowerIrql(old);
	}
	KeFlushQueuedDpcs();
	if (rounds)
		return (uint64_t)level_mistakes;
	for (i = 0; i < MAX_PROCESSORS; i++)
		sum += own[i].rounds;
	return sum == (uint64_t)level_rounds ? 0 : sum;
}

/* ---- Processors ---- */

static void test_affinity(void)
{
	const uint32_t count = KeQueryActiveProcessorCountEx(0);
	GROUP_AFFINITY before, between;
	uint32_t i, there;
	KIRQL old;

	for (i = 0; i < 3 * count; i++) {
		const uint32_t to = i * 5 % count;

		KeSetSystemGroupAffinityThread(&(GROUP_AFFINITY){ .Mask = 1ULL << to }, &before);
		CHECK(processor() == to, processor());
		CHECK(!before.Mask && !before.Group, before.Mask);
		KeSetSystemGroupAffinityThread(&(GROUP_AFFINITY){ .Mask = 1ULL << (to + 1) % count }, &between);
		CHECK(processor() == (to + 1) % count, processor());
		CHECK(between.Mask == 1ULL << to, between.Mask);
		KeRevertToUserGroupAffinityThread(&between);
		CHECK(processor() == to, processor());
		KeRevertToUserGroupAffinityThread(&before);
	}
	CHECK(!KeSetSystemAffinityThreadEx(1), 0);
	CHECK(KeSetSystemAffinityThreadEx(1ULL << (count - 1)) == 1, 0);
	CHECK(processor() == count - 1, processor());
	if (count < MAX_PROCESSORS) /* one that is not there */
		CHECK(KeSetSystemAffinityThreadEx(1ULL << count) == 1ULL << (count - 1), 0);
	CHECK(processor() == count - 1, processor());

	/* At DISPATCH_LEVEL the thread stays where it is, until it is below again. */
	old = KfRaiseIrql(DISPATCH_LEVEL);
	KeSetSystemAffinityThreadEx(1);
	there = processor();
	KeLowerIrql(old);
	CHECK(there == count - 1, there);
	CHECK(processor() == 0, processor());
	KeRevertToUserAffinityThreadEx(0);
	CHECK(!KeSetSystemAffinityThreadEx(1), 0);
	KeRevertToUserAffinityThreadEx(0);
}

/* ---- APCs ---- */

static struct helper_counts counts;
static volatile LONG apc_irql, normal_irql;
static volatile uintptr_t normal_args[3];
static PETHREAD volatile sleeper;
static KEVENT wake;

static void NTAPI special_routine(PKAPC apc, PKNORMAL_ROUTINE *normal, PVOID *context, PVOID *arg1, PVOID *arg2)
{
	(void)normal, (void)context, (void)arg1, (void)arg2;
	apc_irql = KeGetCurrentIrql();
	ExFreePoolWithTag(apc, TAG);
	__sync_fetch_and_add(&counts.special, 1);
}

static void NTAPI before_normal(PKAPC apc, PKNORMAL_ROUTINE *normal, PVOID *context, PVOID *arg1, PVOID *arg2)
{
	(void)normal, (void)arg1;
	apc_irql = KeGetCurrentIrql();
	*context = (PVOID)((uintptr_t)*context + 1);
	*arg2 = (PVOID)((uintptr_t)*arg2 * 2);
	ExFreePoolWithTag(apc, TAG);
}

static void NTAPI normal_routine(PVOID context, PVOID arg1, PVOID arg2)
{
	normal_irql = KeGetCurrentIrql();
	normal_args[0] = (uintptr_t)context;
	normal_args[1] = (uintptr_t)arg1;
	normal_args[2] = (uintptr_t)arg2;
	__sync_fetch_and_add(&counts.normal, 1);
}

static void NTAPI never_ran(PKAPC apc)
{
	ExFreePoolWithTag(apc, TAG);
	__sync_fetch_and_add(&counts.rundown, 1);
}

static PKAPC new_apc(PETHREAD thread, enum helper_apc kind)
{
	PKAPC apc = ExAllocatePoolWithTag(0, sizeof(*apc), TAG);

	if (!apc)
		return NULL;
	if (kind == HELPER_NORMAL_APC)
		KeInitializeApc(apc, thread, 0, before_normal, never_ran, normal_routine, KernelMode, (PVOID)100);
	else
		KeInitializeApc(apc, thread, 0, special_routine, never_ran, NULL, KernelMode, NULL);
	return apc;
}

static void test_apcs(void)
{
	const PETHREAD me = PsGetCurrentThread();
	const uint32_t special = counts.special, normal = counts.normal;
	PKAPC apc;
	KIRQL old;

	/* A special one runs at once, in a critical region as well, but not at a raised IRQL. */
	apc = new_apc(me, HELPER_SPECIAL_APC);
	if (!CHECK(apc, 0))
		return;
	CHECK(KeInsertQueueApc(apc, NULL, NULL, 0), 0);
	CHECK(counts.special == special + 1 && apc_irql == APC_LEVEL, counts.special);
	apc = new_apc(me, HELPER_SPECIAL_APC);
	if (!CHECK(apc, 0))
		return;
	KeEnterCriticalRegion();
	KeInsertQueueApc(apc, NULL, NULL, 0);
	KeLeaveCriticalRegion();
	CHECK(counts.special == special + 2, counts.special);
	apc = new_apc(me, HELPER_SPECIAL_APC);
	if (!CHECK(apc, 0))
		return;
	old = KfRaiseIrql(APC_LEVEL);
	CHECK(KeInsertQueueApc(apc, NULL, NULL, 0), 0);
	CHECK(!KeInsertQueueApc(apc, NULL, NULL, 0), 0);
	CHECK(counts.special == special + 2, counts.special);
	KeLowerIrql(old);
	CHECK(counts.special == special + 3, counts.special);

	/* One with a normal routine waits for the end of the critical region. */
	apc = new_apc(me, HELPER_NORMAL_APC);
	if (!CHECK(apc, 0))
		return;
	KeEnterCriticalRegion();
	KeInsertQueueApc(apc, (PVOID)7, (PVOID)21, 0);
	CHECK(counts.normal == normal, counts.normal);
	KeLeaveCriticalRegion();
	CHECK(counts.normal == normal + 1, counts.normal);
	CHECK(apc_irql == APC_LEVEL && normal_irql == PASSIVE_LEVEL, normal_irql);
	CHECK(normal_args[0] == 101 && normal_args[1] == 7 && normal_args[2] == 42, normal_args[0]);

	apc = new_apc(me, HELPER_NORMAL_APC);
	if (!CHECK(apc, 0))
		return;
	KeEnterCriticalRegion();
	KeInsertQueueApc(apc, NULL, NULL, 0);
	CHECK(KeRemoveQueueApc(apc), 0);
	CHECK(!KeRemoveQueueApc(apc), 0);
	KeLeaveCriticalRegion();
	CHECK(counts.normal == normal + 1, counts.normal);
	ExFreePoolWithTag(apc, TAG);
}

static void NTAPI before_program(PKAPC apc, PKNORMAL_ROUTINE *normal, PVOID *context, PVOID *arg1, PVOID *arg2)
{
	(void)arg1, (void)arg2;
	if (*context)
		*context = (PVOID)((uintptr_t)*context + 1);
	else
		*normal = NULL;
	ExFreePoolWithTag(apc, TAG);
	__sync_fetch_and_add(&counts.user, 1);
}

static NTSTATUS queue_for_program(const struct helper_user_apc *wanted)
{
	PKAPC apc = ExAllocatePoolWithTag(0, sizeof(*apc), TAG);

	if (!apc)
		return STATUS_INSUFFICIENT_RESOURCES;
	KeInitializeApc(apc, PsGetCurrentThread(), 0, before_program, never_ran, (PKNORMAL_ROUTINE)(uintptr_t)wanted->routine, UserMode,
			(PVOID)(uintptr_t)wanted->context);
	return KeInsertQueueApc(apc, (PVOID)(uintptr_t)wanted->arg1, (PVOID)(uintptr_t)wanted->arg2, 0) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* ---- Memory ---- */

static void test_mdls(void)
{
	uint8_t *memory = ExAllocatePoolWithTag(0, 3 * HELPER_PAGE, TAG), *seen;
	PMDL whole, part;
	uint32_t i;

	if (!CHECK(memory, 0))
		return;
	for (i = 0; i < 3 * HELPER_PAGE; i++)
		memory[i] = (uint8_t)(i * 7);
	whole = IoAllocateMdl(memory, 3 * HELPER_PAGE, 0, 0, NULL);
	part = IoAllocateMdl(memory + PART_AT, PART_BYTES, 0, 0, NULL);
	if (CHECK(whole && part, 0)) {
		CHECK(whole->ByteCount == 3 * HELPER_PAGE, whole->ByteCount);
		MmBuildMdlForNonPagedPool(whole);
		CHECK(whole->MappedSystemVa == memory, 0);
		IoBuildPartialMdl(whole, part, memory + PART_AT, PART_BYTES);
		seen = MmMapLockedPagesSpecifyCache(part, KernelMode, CACHED, NULL, 0, NORMAL_PRIORITY);
		CHECK(seen && seen[0] == memory[PART_AT] && seen[PART_BYTES - 1] == memory[PART_AT + PART_BYTES - 1], 0);
		if (seen) {
			seen[1] = 0xAA;
			CHECK(memory[PART_AT + 1] == 0xAA, memory[PART_AT + 1]);
		}
	}
	if (part)
		IoFreeMdl(part);
	if (whole)
		IoFreeMdl(whole);
	ExFreePoolWithTag(memory, TAG);
}

static NTSTATUS invert(PVOID at, uint32_t bytes)
{
	PMDL mdl = IoAllocateMdl(at, bytes, 0, 0, NULL);
	uint8_t *seen;
	uint32_t i;

	if (!mdl)
		return STATUS_INSUFFICIENT_RESOURCES;
	MmProbeAndLockPages(mdl, UserMode, WRITE_ACCESS); /* ends this call when the program may not use the address */
	seen = MmMapLockedPagesSpecifyCache(mdl, KernelMode, CACHED, NULL, 0, NORMAL_PRIORITY);
	for (i = 0; seen && i < bytes; i++)
		seen[i] = (uint8_t)~seen[i];
	MmUnlockPages(mdl);
	IoFreeMdl(mdl);
	return seen ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static PMDL shown;
static PVOID shown_at;

static NTSTATUS show(uint64_t *address)
{
	const PHYSICAL_ADDRESS zero = { .QuadPart = 0 }, all = { .QuadPart = -1 };

	if (shown)
		return STATUS_UNSUCCESSFUL;
	shown = MmAllocatePagesForMdlEx(zero, all, zero, HELPER_PAGES * HELPER_PAGE, CACHED, 0);
	if (!shown || shown->ByteCount != HELPER_PAGES * HELPER_PAGE)
		return STATUS_INSUFFICIENT_RESOURCES;
	shown_at = MmMapLockedPagesSpecifyCache(shown, UserMode, CACHED, NULL, 0, NORMAL_PRIORITY);
	*address = (uintptr_t)shown_at;
	return shown_at ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static uint64_t sum_of_shown(void)
{
	const uint8_t *seen = MmMapLockedPagesSpecifyCache(shown, KernelMode, CACHED, NULL, 0, NORMAL_PRIORITY);
	uint64_t sum = 0;
	uint32_t i;

	for (i = 0; seen && i < HELPER_PAGES * HELPER_PAGE; i++)
		sum += seen[i];
	if (seen)
		MmUnmapLockedPages((PVOID)seen, shown);
	return sum;
}

static void hide(void)
{
	MmUnmapLockedPages(shown_at, shown);
	MmFreePagesFromMdl(shown);
	ExFreePoolWithTag(shown, 0);
	shown = NULL;
}

/* ---- Requests ---- */

static struct {
	KTIMER timer;
	KDPC dpc;
	PIRP irp;
} later;

static NTSTATUS over(PIRP irp, NTSTATUS st, ULONG_PTR info)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = info;
	IofCompleteRequest(irp, 0);
	return st;
}

static void NTAPI answer_later(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	(void)dpc, (void)context, (void)arg1, (void)arg2;
	*(uint32_t *)later.irp->AssociatedIrp.SystemBuffer += 2;
	over(later.irp, STATUS_SUCCESS, sizeof(uint32_t));
}

static NTSTATUS lower_control(PIRP irp, PIO_STACK_LOCATION place)
{
	uint32_t *data = irp->AssociatedIrp.SystemBuffer;

	switch (place->Parameters.DeviceIoControl.IoControlCode) {
	case LOWER_NOW:
		*data += 1;
		return over(irp, STATUS_SUCCESS, sizeof(*data));
	case LOWER_LATER:
		place->Control |= 1; /* SL_PENDING_RETURNED, as IoMarkIrpPending */
		later.irp = irp;
		KeInitializeTimerEx(&later.timer, NOTIFICATION);
		KeInitializeDpc(&later.dpc, answer_later, NULL);
		KeSetTimer(&later.timer, in_ms(PERIOD), &later.dpc);
		return STATUS_PENDING;
	case LOWER_OVERFLOW:
		*data += 3;
		return over(irp, OVERFLOW, sizeof(*data));
	default:
		*data += 4;
		return over(irp, DISK_FULL, 0);
	}
}

static NTSTATUS ask_lower(uint32_t code, uint32_t *data, IO_STATUS_BLOCK *iosb)
{
	KEVENT done;
	PIRP irp;
	NTSTATUS st;

	iosb->Status = STATUS_PENDING;
	iosb->Information = 99;
	KeInitializeEvent(&done, NOTIFICATION, 0);
	irp = IoBuildDeviceIoControlRequest(code, lower, data, sizeof(*data), data, sizeof(*data), 0, &done, iosb);
	if (!CHECK(irp, code))
		return STATUS_INSUFFICIENT_RESOURCES;
	st = IofCallDriver(lower, irp);
	if (st == STATUS_PENDING)
		CHECK(wait_for(&done), code);
	return st;
}

static volatile LONG completions;
static volatile int64_t wrote_at;

static NTSTATUS NTAPI write_is_done(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	(void)device;
	*(IO_STATUS_BLOCK *)context = irp->IoStatus;
	__sync_fetch_and_add(&completions, 1);
	IoFreeIrp(irp);
	return (NTSTATUS)0xC0000016; /* STATUS_MORE_PROCESSING_REQUIRED */
}

static void test_requests(void)
{
	LARGE_INTEGER offset = { .QuadPart = LOWER_OFFSET };
	PIO_STACK_LOCATION next;
	IO_STATUS_BLOCK iosb;
	uint32_t data = 100;
	NTSTATUS st;
	PIRP irp;

	st = ask_lower(LOWER_NOW, &data, &iosb);
	CHECK(st == STATUS_SUCCESS && iosb.Status == st && iosb.Information == sizeof(data), (uint32_t)iosb.Status);
	CHECK(data == 101, data);
	st = ask_lower(LOWER_LATER, &data, &iosb);
	CHECK(st == STATUS_PENDING && iosb.Status == STATUS_SUCCESS, (uint32_t)iosb.Status);
	CHECK(data == 103, data);
	st = ask_lower(LOWER_OVERFLOW, &data, &iosb);
	CHECK(st == OVERFLOW && iosb.Status == st, (uint32_t)iosb.Status);
	CHECK(data == 106, data);
	st = ask_lower(LOWER_FAIL, &data, &iosb);
	CHECK(st == DISK_FULL, (uint32_t)st);
	CHECK(data == 106, data);

	completions = 0;
	wrote_at = 0;
	irp = IoBuildAsynchronousFsdRequest(IRP_MJ_WRITE, lower, &data, sizeof(data), &offset, NULL);
	if (!CHECK(irp, 0))
		return;
	next = irp->Tail.CurrentStackLocation - 1;
	next->CompletionRoutine = (PVOID)write_is_done;
	next->Context = &iosb;
	next->Control = SL_INVOKE_ALWAYS;
	st = IofCallDriver(lower, irp);
	CHECK(st == STATUS_SUCCESS && completions == 1, (uint32_t)st);
	CHECK(wrote_at == LOWER_OFFSET, wrote_at);
	CHECK(iosb.Information == sizeof(data), iosb.Information);
}

/* ---- The driver ---- */

static void (*const tests[HELPER_TESTS])(void) = {
	[HELPER_TIMERS] = test_timers,
	[HELPER_MANY_TIMERS] = test_many_timers,
	[HELPER_EX_TIMERS] = test_ex_timers,
	[HELPER_DPCS] = test_dpcs,
	[HELPER_AFFINITY] = test_affinity,
	[HELPER_APCS] = test_apcs,
	[HELPER_MDLS] = test_mdls,
	[HELPER_REQUESTS] = test_requests,
};

static NTSTATUS sleep_here(struct helper_counts *at_end)
{
	NTSTATUS st;

	KeClearEvent(&wake);
	sleeper = PsGetCurrentThread();
	st = KeWaitForSingleObject(&wake, 0, KernelMode, 0, NULL);
	sleeper = NULL;
	*at_end = counts;
	return st;
}

static NTSTATUS nudge(uint32_t kind)
{
	PKAPC apc = sleeper ? new_apc(sleeper, kind) : NULL;

	if (!apc)
		return STATUS_UNSUCCESSFUL;
	return KeInsertQueueApc(apc, NULL, NULL, 0) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS NTAPI open_or_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return over(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI write(PDEVICE_OBJECT device, PIRP irp)
{
	const PIO_STACK_LOCATION place = irp->Tail.CurrentStackLocation;

	(void)device;
	wrote_at = place->Parameters.ReadWrite.ByteOffset;
	return over(irp, STATUS_SUCCESS, place->Parameters.ReadWrite.Length);
}

static NTSTATUS NTAPI control(PDEVICE_OBJECT device, PIRP irp)
{
	const PIO_STACK_LOCATION place = irp->Tail.CurrentStackLocation;
	const ULONG in = place->Parameters.DeviceIoControl.InputBufferLength, out = place->Parameters.DeviceIoControl.OutputBufferLength;
	union {
		uint32_t number;
		uint64_t value;
		struct helper_report report;
		struct helper_user_apc apc;
		struct helper_counts counts;
	} *data = irp->AssociatedIrp.SystemBuffer;
	NTSTATUS st;

	if (device == lower)
		return lower_control(irp, place);
	switch (place->Parameters.DeviceIoControl.IoControlCode) {
	case HELPER_TEST:
		if (in < sizeof(data->number) || out < sizeof(data->report) || data->number >= HELPER_TESTS)
			break;
		report = (struct helper_report){ 0 };
		tests[data->number]();
		data->report = report;
		return over(irp, STATUS_SUCCESS, sizeof(report));
	case HELPER_LEVEL:
		if (in < sizeof(data->number) || out < sizeof(data->value))
			break;
		data->value = run_at_level(data->number);
		return over(irp, STATUS_SUCCESS, sizeof(data->value));
	case HELPER_INVERT:
		return over(irp, invert(place->Parameters.DeviceIoControl.Type3InputBuffer, in), 0);
	case HELPER_SHOW:
		if (out < sizeof(data->value))
			break;
		st = show(&data->value);
		return over(irp, st, sizeof(data->value));
	case HELPER_SEEN:
		if (out < sizeof(data->value) || !shown)
			break;
		data->value = sum_of_shown();
		return over(irp, STATUS_SUCCESS, sizeof(data->value));
	case HELPER_HIDE:
		if (!shown)
			break;
		hide();
		return over(irp, STATUS_SUCCESS, 0);
	case HELPER_SLEEP:
		if (out < sizeof(data->counts))
			break;
		st = sleep_here(&data->counts);
		return over(irp, st, sizeof(data->counts));
	case HELPER_REMEMBER:
		sleeper = PsGetCurrentThread();
		return over(irp, STATUS_SUCCESS, 0);
	case HELPER_NUDGE:
		if (in < sizeof(data->number))
			break;
		return over(irp, nudge(data->number), 0);
	case HELPER_WAKE:
		KeSetEvent(&wake, 0, 0);
		return over(irp, STATUS_SUCCESS, 0);
	case HELPER_QUEUE:
		if (in < sizeof(data->apc))
			break;
		return over(irp, queue_for_program(&data->apc), 0);
	case HELPER_COUNTS:
		if (out < sizeof(data->counts))
			break;
		data->counts = counts;
		return over(irp, STATUS_SUCCESS, sizeof(data->counts));
	}
	return over(irp, STATUS_INVALID_PARAMETER, 0);
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	(void)driver;
	KeFlushQueuedDpcs();
	IoDeleteDevice(upper);
	IoDeleteDevice(lower);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path)
{
	UNICODE_STRING name;
	NTSTATUS st;
	ULONG i;

	(void)path;
	KeInitializeEvent(&wake, NOTIFICATION, 0);
	for (i = 0; i < MAX_PROCESSORS; i++)
		KeInitializeDpc(&own[i].dpc, use_in_dpc, NULL);
	driver->MajorFunction[IRP_MJ_CREATE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLOSE] = open_or_close;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control;
	driver->MajorFunction[IRP_MJ_WRITE] = write;
	driver->DriverUnload = unload;
	st = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_UNKNOWN, 0, 0, &lower);
	if (!NT_SUCCESS(st))
		return st;
	RtlInitUnicodeString(&name, L"\\Device\\GlassboneHelper");
	st = IoCreateDevice(driver, 0, &name, FILE_DEVICE_UNKNOWN, 0, 0, &upper);
	if (!NT_SUCCESS(st))
		IoDeleteDevice(lower);
	return st;
}
