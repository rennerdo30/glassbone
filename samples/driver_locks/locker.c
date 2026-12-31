// SPDX-License-Identifier: GPL-2.0-only
/*
 * locker.sys: a driver that takes locks, waits, looks into another program and needs a deep stack, on behalf of driver_locks.c.
 */
#include <stddef.h>
#include <stdint.h>

#include "../../kernel/nt_abi.h"
#include "locker.h"

#define IMPORT __declspec(dllimport)

IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING to, const WCHAR *from);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT driver, ULONG extension, PUNICODE_STRING name, ULONG type, ULONG flags,
				     BOOLEAN exclusive, PDEVICE_OBJECT *device);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT device);
IMPORT void NTAPI IoCompleteRequest(PIRP irp, CCHAR boost);
IMPORT void NTAPI IoGetStackLimits(ULONG_PTR *low, ULONG_PTR *high);

IMPORT void NTAPI KeInitializeSpinLock(KSPIN_LOCK *lock);
IMPORT KIRQL NTAPI KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock);
IMPORT void NTAPI KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL irql);
IMPORT KIRQL NTAPI ExAcquireSpinLockExclusive(EX_SPIN_LOCK *lock);
IMPORT void NTAPI ExReleaseSpinLockExclusive(EX_SPIN_LOCK *lock, KIRQL irql);
IMPORT KIRQL NTAPI ExAcquireSpinLockShared(EX_SPIN_LOCK *lock);
IMPORT void NTAPI ExReleaseSpinLockShared(EX_SPIN_LOCK *lock, KIRQL irql);
IMPORT void NTAPI ExAcquireFastMutex(PFAST_MUTEX mutex);
IMPORT void NTAPI ExReleaseFastMutex(PFAST_MUTEX mutex);
IMPORT void NTAPI KeInitializeGuardedMutex(PFAST_MUTEX mutex);
IMPORT void NTAPI KeAcquireGuardedMutex(PFAST_MUTEX mutex);
IMPORT void NTAPI KeReleaseGuardedMutex(PFAST_MUTEX mutex);
IMPORT void NTAPI KeEnterCriticalRegion(void);
IMPORT void NTAPI KeLeaveCriticalRegion(void);
IMPORT void NTAPI ExInitializePushLock(EX_PUSH_LOCK *lock);
IMPORT void NTAPI ExAcquirePushLockExclusiveEx(EX_PUSH_LOCK *lock, ULONG flags);
IMPORT void NTAPI ExReleasePushLockExclusiveEx(EX_PUSH_LOCK *lock, ULONG flags);
IMPORT void NTAPI ExAcquirePushLockSharedEx(EX_PUSH_LOCK *lock, ULONG flags);
IMPORT void NTAPI ExReleasePushLockSharedEx(EX_PUSH_LOCK *lock, ULONG flags);
IMPORT NTSTATUS NTAPI ExInitializeResourceLite(void *resource);
IMPORT NTSTATUS NTAPI ExDeleteResourceLite(void *resource);
IMPORT BOOLEAN NTAPI ExAcquireResourceExclusiveLite(void *resource, BOOLEAN wait);
IMPORT BOOLEAN NTAPI ExAcquireResourceSharedLite(void *resource, BOOLEAN wait);
IMPORT void NTAPI ExReleaseResourceLite(void *resource);
IMPORT NTSTATUS NTAPI ExInitializeFastResource(void *resource);
IMPORT NTSTATUS NTAPI ExDeleteFastResource(void *resource);
IMPORT void NTAPI ExInitializeFastOwnerEntry(void *entry);
IMPORT BOOLEAN NTAPI ExAcquireFastResourceExclusive(void *resource, void *entry, BOOLEAN wait);
IMPORT BOOLEAN NTAPI ExAcquireFastResourceShared(void *resource, void *entry, BOOLEAN wait);
IMPORT void NTAPI ExReleaseFastResource(void *resource, void *entry);
IMPORT void NTAPI KeInitializeMutex(PKMUTEX mutex, ULONG level);
IMPORT LONG NTAPI KeReleaseMutex(PKMUTEX mutex, BOOLEAN wait);
IMPORT void NTAPI KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state);
IMPORT LONG NTAPI KeSetEvent(PKEVENT event, LONG boost, BOOLEAN wait);
IMPORT NTSTATUS NTAPI KeWaitForSingleObject(void *object, ULONG reason, KPROCESSOR_MODE mode, BOOLEAN alertable, PLARGE_INTEGER timeout);
IMPORT uint64_t NTAPI KeQueryInterruptTimePrecise(uint64_t *counter);
IMPORT NTSTATUS NTAPI KeDelayExecutionThread(KPROCESSOR_MODE mode, BOOLEAN alertable, PLARGE_INTEGER time);
IMPORT PLIST_ENTRY NTAPI ExInterlockedInsertTailList(PLIST_ENTRY head, PLIST_ENTRY entry, KSPIN_LOCK *lock);
IMPORT PLIST_ENTRY NTAPI ExInterlockedRemoveHeadList(PLIST_ENTRY head, KSPIN_LOCK *lock);
IMPORT void NTAPI ExInitializeRundownProtection(PEX_RUNDOWN_REF ref);
IMPORT void NTAPI ExReInitializeRundownProtection(PEX_RUNDOWN_REF ref);
IMPORT BOOLEAN NTAPI ExAcquireRundownProtection(PEX_RUNDOWN_REF ref);
IMPORT void NTAPI ExReleaseRundownProtection(PEX_RUNDOWN_REF ref);
IMPORT void NTAPI ExWaitForRundownProtectionRelease(PEX_RUNDOWN_REF ref);
IMPORT NTSTATUS NTAPI PsLookupProcessByProcessId(HANDLE id, PEPROCESS *process);
IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID object);
IMPORT void NTAPI KeStackAttachProcess(PEPROCESS process, PKAPC_STATE state);
IMPORT void NTAPI KeUnstackDetachProcess(PKAPC_STATE state);

#define FILE_DEVICE_UNKNOWN 0x22U
#define RESOURCE_BYTES      0x68U /* of an ERESOURCE and of a fast one */
#define OWNER_ENTRY_BYTES   40U
#define SHARED_ROUNDS       4U    /* one of so many changes the number, where a lock can be shared */
#define NAP                 (-1000LL) /* 0.1 ms */
#define LIST_ITEMS          8U
#define MAX_STACK           0xC000U
#define PAGE                0x1000U

static const WCHAR device_name[] = L"\\Device\\GlassboneLocker";

/* What the lock of this kind protects */
static struct protected {
	volatile LONG inside, sharing;
	volatile int64_t number, done, mistakes;
} things[LOCKER_KINDS];

static KSPIN_LOCK spin, list_lock;
static EX_SPIN_LOCK ex_spin;
static FAST_MUTEX fast_mutex, guarded_mutex;
static EX_PUSH_LOCK push;
static uint64_t resource[RESOURCE_BYTES / 8], fast_resource[RESOURCE_BYTES / 8];
static KMUTEX mutex;
static LIST_ENTRY list;
static LIST_ENTRY items[LIST_ITEMS];
static EX_RUNDOWN_REF rundown;
static FAST_MUTEX rundown_turn;

static struct waiter {
	struct waiter *next;
	KEVENT event;
} *waiters;
static KSPIN_LOCK waiters_lock;
static volatile LONG waiting, ended, cut_short, last_status;

struct ticket {
	KIRQL irql;
	uint64_t entry[OWNER_ENTRY_BYTES / 8];
};

static int can_share(uint32_t kind)
{
	return kind == LOCKER_EX_SPIN || kind == LOCKER_PUSH || kind == LOCKER_RESOURCE || kind == LOCKER_FAST_RESOURCE;
}

static int may_sleep(uint32_t kind)
{
	return kind != LOCKER_SPIN && kind != LOCKER_EX_SPIN && kind != LOCKER_LIST;
}

static void take(uint32_t kind, int share, struct ticket *t)
{
	switch (kind) {
	case LOCKER_SPIN:
		t->irql = KeAcquireSpinLockRaiseToDpc(&spin);
		break;
	case LOCKER_EX_SPIN:
		t->irql = share ? ExAcquireSpinLockShared(&ex_spin) : ExAcquireSpinLockExclusive(&ex_spin);
		break;
	case LOCKER_FAST_MUTEX:
		ExAcquireFastMutex(&fast_mutex);
		break;
	case LOCKER_GUARDED_MUTEX:
		KeAcquireGuardedMutex(&guarded_mutex);
		break;
	case LOCKER_PUSH:
		KeEnterCriticalRegion();
		if (share)
			ExAcquirePushLockSharedEx(&push, 0);
		else
			ExAcquirePushLockExclusiveEx(&push, 0);
		break;
	case LOCKER_RESOURCE:
		KeEnterCriticalRegion();
		if (share)
			ExAcquireResourceSharedLite(resource, 1);
		else
			ExAcquireResourceExclusiveLite(resource, 1);
		/* The owner can take it again, and then has to give it back twice. */
		ExAcquireResourceSharedLite(resource, 1);
		break;
	case LOCKER_FAST_RESOURCE:
		KeEnterCriticalRegion();
		ExInitializeFastOwnerEntry(t->entry);
		if (share)
			ExAcquireFastResourceShared(fast_resource, t->entry, 1);
		else
			ExAcquireFastResourceExclusive(fast_resource, t->entry, 1);
		break;
	case LOCKER_MUTEX:
		KeWaitForSingleObject(&mutex, 0, KernelMode, 0, NULL);
		break;
	}
}

static void give_back(uint32_t kind, int share, struct ticket *t)
{
	switch (kind) {
	case LOCKER_SPIN:
		KeReleaseSpinLock(&spin, t->irql);
		break;
	case LOCKER_EX_SPIN:
		if (share)
			ExReleaseSpinLockShared(&ex_spin, t->irql);
		else
			ExReleaseSpinLockExclusive(&ex_spin, t->irql);
		break;
	case LOCKER_FAST_MUTEX:
		ExReleaseFastMutex(&fast_mutex);
		break;
	case LOCKER_GUARDED_MUTEX:
		KeReleaseGuardedMutex(&guarded_mutex);
		break;
	case LOCKER_PUSH:
		if (share)
			ExReleasePushLockSharedEx(&push, 0);
		else
			ExReleasePushLockExclusiveEx(&push, 0);
		KeLeaveCriticalRegion();
		break;
	case LOCKER_RESOURCE:
		ExReleaseResourceLite(resource);
		ExReleaseResourceLite(resource);
		KeLeaveCriticalRegion();
		break;
	case LOCKER_FAST_RESOURCE:
		ExReleaseFastResource(fast_resource, t->entry);
		KeLeaveCriticalRegion();
		break;
	case LOCKER_MUTEX:
		KeReleaseMutex(&mutex, 0);
		break;
	}
}

static void nap(void)
{
	LARGE_INTEGER time;

	time.QuadPart = NAP;
	KeDelayExecutionThread(KernelMode, 0, &time);
}

static void one_round(const struct locker_job *job, uint32_t round)
{
	struct protected *thing = &things[job->kind];
	const int share = can_share(job->kind) && round % SHARED_ROUNDS;
	const int sleeps = job->naps && !(round % job->naps) && may_sleep(job->kind);
	struct ticket ticket;
	int64_t number;
	int i;

	take(job->kind, share, &ticket);
	if (share) {
		__sync_fetch_and_add(&thing->sharing, 1);
		if (thing->inside)
			__sync_fetch_and_add(&thing->mistakes, 1);
		if (sleeps)
			nap();
		__sync_fetch_and_sub(&thing->sharing, 1);
	} else {
		if (__sync_fetch_and_add(&thing->inside, 1) || thing->sharing)
			__sync_fetch_and_add(&thing->mistakes, 1);
		number = thing->number;
		if (sleeps)
			nap();
		else
			for (i = 0; i < 50; i++)
				__asm__ volatile("pause");
		thing->number = number + 1; /* loses the work of others if they are here, too */
		if (__sync_fetch_and_sub(&thing->inside, 1) != 1 || thing->sharing)
			__sync_fetch_and_add(&thing->mistakes, 1);
	}
	give_back(job->kind, share, &ticket);
	if (!share)
		__sync_fetch_and_add(&thing->done, 1);
}

/* Takes an item from the list with one function and puts it back by hand, or the other way round. */
static void one_list_round(uint32_t round)
{
	struct protected *thing = &things[LOCKER_LIST];
	PLIST_ENTRY item;
	KIRQL irql;

	if (round & 1) {
		item = ExInterlockedRemoveHeadList(&list, &list_lock);
	} else {
		irql = KeAcquireSpinLockRaiseToDpc(&list_lock);
		item = list.Flink;
		if (item == &list) {
			item = NULL;
		} else {
			list.Flink = item->Flink;
			item->Flink->Blink = &list;
		}
		KeReleaseSpinLock(&list_lock, irql);
	}
	if (!item)
		return;
	if (round & 2) {
		ExInterlockedInsertTailList(&list, item, &list_lock);
	} else {
		irql = KeAcquireSpinLockRaiseToDpc(&list_lock);
		item->Flink = &list;
		item->Blink = list.Blink;
		list.Blink->Flink = item;
		list.Blink = item;
		KeReleaseSpinLock(&list_lock, irql);
	}
	__sync_fetch_and_add(&thing->done, 1);
	__sync_fetch_and_add(&thing->number, 1);
}

static void check_list(void)
{
	const KIRQL irql = KeAcquireSpinLockRaiseToDpc(&list_lock);
	PLIST_ENTRY at;
	ULONG count = 0;

	for (at = list.Flink; at != &list && count <= LIST_ITEMS; at = at->Flink) {
		count++;
		if (at->Flink->Blink != at)
			things[LOCKER_LIST].mistakes++;
	}
	KeReleaseSpinLock(&list_lock, irql);
	if (count != LIST_ITEMS)
		things[LOCKER_LIST].mistakes++;
}

/* Every hundredth round waits until all users are gone, and nobody may be there after that. */
static void one_rundown_round(uint32_t round)
{
	struct protected *thing = &things[LOCKER_RUNDOWN];

	if (round % 100) {
		if (!ExAcquireRundownProtection(&rundown))
			return;
		__sync_fetch_and_add(&thing->sharing, 1);
		__asm__ volatile("pause");
		__sync_fetch_and_sub(&thing->sharing, 1);
		ExReleaseRundownProtection(&rundown);
		return;
	}
	ExAcquireFastMutex(&rundown_turn);
	ExWaitForRundownProtectionRelease(&rundown);
	if (thing->sharing)
		__sync_fetch_and_add(&thing->mistakes, 1);
	thing->number++;
	ExReInitializeRundownProtection(&rundown);
	ExReleaseFastMutex(&rundown_turn);
	__sync_fetch_and_add(&thing->done, 1);
}

static void run(const struct locker_job *job)
{
	uint64_t counter;
	const uint64_t end = KeQueryInterruptTimePrecise(&counter) + (uint64_t)job->most_ms * 10000;
	uint32_t i;

	for (i = 0; i < job->rounds && KeQueryInterruptTimePrecise(&counter) < end; i++) {
		if (job->kind == LOCKER_LIST)
			one_list_round(i);
		else if (job->kind == LOCKER_RUNDOWN)
			one_rundown_round(i);
		else
			one_round(job, i);
	}
}

/* The event is on the stack of this function: if it returned too early, LOCKER_SET would write into whatever is there then. */
static NTSTATUS wait_here(uint32_t user_mode)
{
	struct waiter me, **at;
	NTSTATUS st;
	KIRQL irql;
	int found = 0;

	KeInitializeEvent(&me.event, 1, 0);
	irql = KeAcquireSpinLockRaiseToDpc(&waiters_lock);
	me.next = waiters;
	waiters = &me;
	KeReleaseSpinLock(&waiters_lock, irql);
	__sync_fetch_and_add(&waiting, 1);
	st = KeWaitForSingleObject(&me.event, 0, user_mode ? UserMode : KernelMode, 0, NULL);
	irql = KeAcquireSpinLockRaiseToDpc(&waiters_lock);
	for (at = &waiters; *at; at = &(*at)->next) {
		if (*at == &me) {
			*at = me.next;
			found = 1;
			break;
		}
	}
	KeReleaseSpinLock(&waiters_lock, irql);
	__sync_fetch_and_add(found ? &cut_short : &ended, 1);
	last_status = st;
	__sync_fetch_and_sub(&waiting, 1);
	return st;
}

static void set_one(void)
{
	const KIRQL irql = KeAcquireSpinLockRaiseToDpc(&waiters_lock);
	struct waiter *first = waiters;

	if (first) {
		waiters = first->next;
		KeSetEvent(&first->event, 0, 0);
	}
	KeReleaseSpinLock(&waiters_lock, irql);
}

static NTSTATUS peek(const struct locker_peek *p, uint64_t *value)
{
	PEPROCESS process;
	KAPC_STATE state;
	NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(uintptr_t)p->process, &process);

	if (!NT_SUCCESS(st))
		return st;
	KeStackAttachProcess(process, &state);
	*value = *(volatile uint64_t *)(uintptr_t)p->address;
	KeUnstackDetachProcess(&state);
	ObfDereferenceObject(process);
	return STATUS_SUCCESS;
}

/* Writes to every page, one function deeper each time */
static __attribute__((noinline)) uint32_t dig(uint32_t bytes)
{
	volatile uint8_t here[PAGE / 2];
	uint32_t deeper = 0;

	here[0] = (uint8_t)bytes;
	here[sizeof(here) - 1] = (uint8_t)bytes;
	if (bytes > sizeof(here))
		deeper = dig(bytes - (uint32_t)sizeof(here));
	return here[0] == (uint8_t)bytes && here[sizeof(here) - 1] == (uint8_t)bytes ? deeper + (uint32_t)sizeof(here) : 0;
}

static NTSTATUS over(PIRP irp, NTSTATUS st, ULONG_PTR info)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = NT_SUCCESS(st) ? info : 0;
	IoCompleteRequest(irp, 0);
	return st;
}

static NTSTATUS NTAPI open_or_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return over(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI control(PDEVICE_OBJECT device, PIRP irp)
{
	const PIO_STACK_LOCATION place = irp->Tail.CurrentStackLocation;
	const ULONG in = place->Parameters.DeviceIoControl.InputBufferLength, out = place->Parameters.DeviceIoControl.OutputBufferLength;
	union {
		uint32_t number;
		struct locker_job job;
		struct locker_result result;
		struct locker_wait wait;
		struct locker_waits waits;
		struct locker_peek peek;
		uint64_t value;
	} *data = irp->AssociatedIrp.SystemBuffer;
	ULONG_PTR low, high;
	uint64_t value = 0;
	NTSTATUS st;

	(void)device;
	switch (place->Parameters.DeviceIoControl.IoControlCode) {
	case LOCKER_RUN:
		if (in < sizeof(data->job) || data->job.kind >= LOCKER_KINDS)
			break;
		run(&data->job);
		return over(irp, STATUS_SUCCESS, 0);
	case LOCKER_RESULT: {
		struct protected *thing;

		if (in < sizeof(data->number) || out < sizeof(data->result) || data->number >= LOCKER_KINDS)
			break;
		if (data->number == LOCKER_LIST)
			check_list();
		thing = &things[data->number];
		data->result.done = (uint64_t)thing->done;
		data->result.number = (uint64_t)thing->number;
		data->result.mistakes = (uint64_t)thing->mistakes;
		return over(irp, STATUS_SUCCESS, sizeof(data->result));
	}
	case LOCKER_WAIT:
		if (in < sizeof(data->wait))
			break;
		return over(irp, wait_here(data->wait.user_mode), 0);
	case LOCKER_SET:
		set_one();
		return over(irp, STATUS_SUCCESS, 0);
	case LOCKER_WAITS:
		if (out < sizeof(data->waits))
			break;
		data->waits.waiting = (uint32_t)waiting;
		data->waits.ended = (uint32_t)ended;
		data->waits.cut_short = (uint32_t)cut_short;
		data->waits.last_status = (uint32_t)last_status;
		return over(irp, STATUS_SUCCESS, sizeof(data->waits));
	case LOCKER_PEEK:
		if (in < sizeof(data->peek) || out < sizeof(value))
			break;
		st = peek(&data->peek, &value);
		data->value = value;
		return over(irp, st, sizeof(value));
	case LOCKER_STACK:
		if (in < sizeof(data->number) || out < sizeof(value) || data->number > MAX_STACK)
			break;
		IoGetStackLimits(&low, &high);
		value = (uintptr_t)__builtin_frame_address(0) - low;
		if (value < data->number + PAGE) { /* better an answer than a crash */
			data->value = value;
			return over(irp, STATUS_SUCCESS, sizeof(value));
		}
		data->value = dig(data->number) >= data->number ? value : 0;
		return over(irp, STATUS_SUCCESS, sizeof(value));
	}
	return over(irp, STATUS_INVALID_PARAMETER, 0);
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	ExDeleteResourceLite(resource);
	ExDeleteFastResource(fast_resource);
	IoDeleteDevice(driver->DeviceObject);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path)
{
	PDEVICE_OBJECT device;
	UNICODE_STRING name;
	NTSTATUS st;
	ULONG i;

	(void)path;
	KeInitializeSpinLock(&spin);
	KeInitializeSpinLock(&list_lock);
	KeInitializeSpinLock(&waiters_lock);
	KeInitializeGuardedMutex(&fast_mutex); /* ExInitializeFastMutex is a macro on Windows and does the same */
	KeInitializeGuardedMutex(&guarded_mutex);
	KeInitializeGuardedMutex(&rundown_turn);
	ExInitializePushLock(&push);
	ExInitializeResourceLite(resource);
	ExInitializeFastResource(fast_resource);
	KeInitializeMutex(&mutex, 0);
	ExInitializeRundownProtection(&rundown);
	list.Flink = list.Blink = &list;
	for (i = 0; i < LIST_ITEMS; i++)
		ExInterlockedInsertTailList(&list, &items[i], &list_lock);
	RtlInitUnicodeString(&name, device_name);
	st = IoCreateDevice(driver, 0, &name, FILE_DEVICE_UNKNOWN, 0, 0, &device);
	if (!NT_SUCCESS(st))
		return st;
	device->Flags |= DO_BUFFERED_IO;
	driver->MajorFunction[IRP_MJ_CREATE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLOSE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLEANUP] = open_or_close;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control;
	driver->DriverUnload = unload;
	return STATUS_SUCCESS;
}
