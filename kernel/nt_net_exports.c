// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel functions that Windows' own network drivers need: NDIS.SYS, NETIO.SYS, fwpkclnt.sys and mpsdrv.sys. The
 * network itself is Linux' (nt_afd.c, nt_netinfo.c). These drivers bring the engine that filters it.
 *
 * What concerns network cards has nothing to do here, because NDIS never gets one: such a function says so.
 */
#include <linux/inet.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/prefetch.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_net_exports.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"

#define STATUS_NAME_TAKEN      ((NTSTATUS)0xC0000035L) /* STATUS_OBJECT_NAME_COLLISION */
#define STATUS_NOTHING_THERE   ((NTSTATUS)0xC0000225L) /* STATUS_NOT_FOUND */
#define STATUS_PARAMETER_1     ((NTSTATUS)0xC00000EFL)
#define STATUS_PARAMETER_3     ((NTSTATUS)0xC00000F1L)
#define STATUS_PARAMETER_4     ((NTSTATUS)0xC00000F2L)
#define NS_PER_CLOCK_TICK      15625000U /* 64 times a second */
#define PERCENT                100U
#define NT_EPOCH               116444736000000000ULL /* 1970 in the time of Windows */

/* ---- Properties: objects that drivers attach to a thread or a job, by a key of their own ---- */

struct gb_property {
	struct gb_property *next;
	u64 key;
	PVOID object; /* referenced */
};

static DEFINE_RAW_SPINLOCK(property_lock); /* they are asked for at any level */

static struct gb_property **find_property(struct gb_property **at, u64 key)
{
	while (*at && (*at)->key != key)
		at = &(*at)->next;
	return at;
}

static PVOID get_property(struct gb_property **set, u64 key)
{
	struct gb_property *p;
	PVOID object = NULL;
	unsigned long flags;

	raw_spin_lock_irqsave(&property_lock, flags);
	p = *find_property(set, key);
	if (p) {
		object = p->object;
		gb_ob_reference(object);
	}
	raw_spin_unlock_irqrestore(&property_lock, flags);
	return object;
}

/* A property is never replaced. Without an @object it is removed, whether it was there or not. */
static NTSTATUS set_property(struct gb_property **set, u64 key, PVOID object)
{
	struct gb_property *fresh = NULL, *old = NULL, **at;
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;

	if (object) {
		fresh = kmalloc(sizeof(*fresh), GFP_ATOMIC);
		if (!fresh)
			return STATUS_NO_MEMORY;
		*fresh = (struct gb_property){ .key = key, .object = object };
		gb_ob_reference(object);
	}
	raw_spin_lock_irqsave(&property_lock, flags);
	at = find_property(set, key);
	if (!object) {
		old = *at;
		if (old)
			*at = old->next;
	} else if (*at) {
		old = fresh;
		st = STATUS_NAME_TAKEN;
	} else {
		*at = fresh;
	}
	raw_spin_unlock_irqrestore(&property_lock, flags);
	if (old) {
		gb_ob_dereference(old->object);
		kfree(old);
	}
	return st;
}

void gb_free_properties(struct gb_property *set)
{
	while (set) {
		struct gb_property *next = set->next;

		gb_ob_dereference(set->object);
		kfree(set);
		set = next;
	}
}

#define PROPERTY_OF_THREAD_ONLY 1U /* else the jobs of the thread are searched as well */

/* The properties of a job are only found through the job: no thread is in one that a driver has marked. */
static PVOID NTAPI net_PsGetThreadProperty(PETHREAD thread, u64 key, ULONG flags)
{
	struct gb_ps_thread_attrs *a = thread ? gb_ps_thread_attrs(thread) : NULL;

	return a && !(flags & ~PROPERTY_OF_THREAD_ONLY) ? get_property(&a->properties, key) : NULL;
}

static NTSTATUS NTAPI net_PsSetThreadProperty(PETHREAD thread, u64 key, PVOID object)
{
	struct gb_ps_thread_attrs *a = thread ? gb_ps_thread_attrs(thread) : NULL;

	return a ? set_property(&a->properties, key, object) : STATUS_INVALID_PARAMETER;
}

static PVOID NTAPI net_PsGetJobProperty(struct gb_ps_job *job, u64 key)
{
	return job && gb_ob_type_of(job) == gb_ps_job_type ? get_property(&job->properties, key) : NULL;
}

static NTSTATUS NTAPI net_PsSetJobProperty(struct gb_ps_job *job, u64 key, PVOID object)
{
	return job && gb_ob_type_of(job) == gb_ps_job_type ? set_property(&job->properties, key, object) : STATUS_INVALID_PARAMETER;
}

/* There are no containers: every job belongs to the host. */
static NTSTATUS NTAPI net_PsGetJobServerSilo(PVOID job, PVOID *silo)
{
	*silo = NULL;
	return job ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* ---- Privileges that a check has used ---- */

struct used_privileges {
	ULONG count, control;
	struct {
		ULONG luid[2], attributes;
	} row[];
};

#define INITIAL_PRIVILEGES 3U /* there is room for so many in an access state */

static NTSTATUS NTAPI net_SeAppendPrivileges(struct gb_access_state *state, const struct used_privileges *more)
{
	struct used_privileges *have = (struct used_privileges *)state->privileges;

	if (have->count + more->count > INITIAL_PRIVILEGES)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(&have->row[have->count], more->row, more->count * sizeof(more->row[0]));
	have->count += more->count;
	return STATUS_SUCCESS;
}

static void NTAPI net_SeFreePrivileges(PVOID privileges)
{
	gb_nt_pool_free(privileges);
}

/* ---- Processor use ---- */

static void ticks_of_this_processor(u32 *idle, u32 *busy)
{
	const int cpu = raw_smp_processor_id();
	const u64 *times = kcpustat_cpu(cpu).cpustat;
	const u64 spare = times[CPUTIME_IDLE] + times[CPUTIME_IOWAIT];

	/* Everything since the start of the system. Linux only counts the idle time of a sleeping processor later. */
	*idle = (u32)div_u64(spare, NS_PER_CLOCK_TICK);
	*busy = (u32)div_u64(ktime_get_ns() - min_t(u64, spare, ktime_get_ns()), NS_PER_CLOCK_TICK);
}

static void NTAPI net_ExGetCurrentProcessorCounts(PULONG idle, PULONG all, PULONG number)
{
	u32 spare, busy;

	ticks_of_this_processor(&spare, &busy);
	*idle = spare;
	*all = spare + busy;
	*number = raw_smp_processor_id();
}

static void NTAPI net_ExGetCurrentProcessorCpuUsage(PULONG usage)
{
	u32 spare, busy;

	ticks_of_this_processor(&spare, &busy);
	*usage = spare + busy ? PERCENT - (u32)div_u64((u64)spare * PERCENT, spare + busy) : 0;
}

static u64 NTAPI net_KeQueryTotalCycleTimeThread(PETHREAD thread, u64 *stamp)
{
	struct task_struct *task = gb_ps_get_task(thread);
	const u64 ran = task ? READ_ONCE(task->se.sum_exec_runtime) : 0;

	if (task)
		put_task_struct(task);
	if (stamp)
		*stamp = rdtsc();
	return gb_ps_cycles(ran);
}

/* ---- Rundown protection: the lowest bit says that it ends, the others count. Also of the kind with a count per processor ---- */

#define RUNDOWN_ENDS 1ULL
#define RUNDOWN_ONE  2ULL

static BOOLEAN NTAPI net_ExAcquireRundownProtectionEx(u64 *ref, ULONG count)
{
	u64 now = READ_ONCE(*ref);

	do {
		if (now & RUNDOWN_ENDS)
			return 0;
	} while (!try_cmpxchg(ref, &now, now + count * RUNDOWN_ONE));
	return 1;
}

static void NTAPI net_ExReleaseRundownProtectionEx(u64 *ref, ULONG count)
{
	(void)xadd(ref, -(count * RUNDOWN_ONE));
}

static PVOID NTAPI net_ExAllocateCacheAwareRundownProtection(ULONG pool_type, ULONG tag)
{
	(void)pool_type;
	return gb_nt_pool_alloc(sizeof(u64), tag, true);
}

static void NTAPI net_ExFreeCacheAwareRundownProtection(PVOID ref)
{
	gb_nt_pool_free(ref);
}

static void NTAPI net_ExReInitializeRundownProtectionCacheAware(u64 *ref)
{
	WRITE_ONCE(*ref, 0);
}

/* ---- Lists and numbers under the caller's lock ---- */

struct single_entry {
	struct single_entry *next;
};

static struct single_entry *NTAPI net_ExInterlockedPopEntryList(struct single_entry *head, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	struct single_entry *first = head->next;

	if (first)
		head->next = first->next;
	gb_nt_unlock(lock, old);
	return first;
}

static struct single_entry *NTAPI net_ExInterlockedPushEntryList(struct single_entry *head, struct single_entry *entry,
								 KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	struct single_entry *first = head->next;

	entry->next = first;
	head->next = entry;
	gb_nt_unlock(lock, old);
	return first;
}

static s64 NTAPI net_ExInterlockedAddLargeInteger(s64 *at, s64 more, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	const s64 was = *at;

	*at = was + more;
	gb_nt_unlock(lock, old);
	return was;
}

static ULONG NTAPI net_ExInterlockedAddUlong(PULONG at, ULONG more, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	const ULONG was = *at;

	*at = was + more;
	gb_nt_unlock(lock, old);
	return was;
}

static UCHAR NTAPI net_ExAccessByte(const UCHAR *at)
{
	return READ_ONCE(*at);
}

/* ---- Rtl ---- */

struct bitmap_ex {
	u64 bits;
	u64 *words;
};

static BOOLEAN NTAPI net_RtlTestBitEx(const struct bitmap_ex *map, u64 bit)
{
	return !!(READ_ONCE(map->words[bit / 64]) & BIT_ULL(bit % 64));
}

static u64 free_run(const struct bitmap_ex *map, u64 from, u64 to, u64 count)
{
	u64 at, run = 0;

	for (at = from; at < to; at++) {
		run = net_RtlTestBitEx(map, at) ? 0 : run + 1;
		if (run == count)
			return at + 1 - count;
	}
	return U64_MAX;
}

/* From the hint to the end, then from the start */
static u64 NTAPI net_RtlFindClearBitsAndSetEx(struct bitmap_ex *map, u64 count, u64 hint)
{
	u64 at, i;

	if (!count || count > map->bits)
		return count ? U64_MAX : 0;
	if (hint >= map->bits)
		hint = 0;
	at = free_run(map, hint, map->bits, count);
	if (at == U64_MAX && hint)
		at = free_run(map, 0, min(map->bits, hint + count - 1), count);
	for (i = 0; at != U64_MAX && i < count; i++)
		map->words[(at + i) / 64] |= BIT_ULL((at + i) % 64);
	return at;
}

static void NTAPI net_RtlRunOnceInitialize(PVOID *once)
{
	*once = NULL;
}

static void NTAPI net_RtlPrefetchMemoryNonTemporal(const void *at, SIZE_T bytes)
{
	prefetch_range((void *)at, bytes);
}

#define IPV6_TEXT 46

static NTSTATUS NTAPI net_RtlIpv6StringToAddressW(const WCHAR *text, const WCHAR **end, u8 *address)
{
	char narrow[IPV6_TEXT + 1];
	const char *stop;
	u8 found[16];
	int n = 0;

	while (n < IPV6_TEXT && text[n] && text[n] < 0x80 && (isxdigit(text[n]) || text[n] == ':' || text[n] == '.')) {
		narrow[n] = (char)text[n];
		n++;
	}
	narrow[n] = 0;
	if (!in6_pton(narrow, n, found, -1, &stop))
		return STATUS_INVALID_PARAMETER;
	memcpy(address, found, sizeof(found));
	*end = text + (stop - narrow);
	return STATUS_SUCCESS;
}

/* ---- Requests ---- */

struct sync_call {
	KEVENT done;
};

static NTSTATUS NTAPI net_sync_done(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	struct sync_call *call = context;

	(void)device;
	if (irp->PendingReturned)
		gb_ke_set_event(&call->done);
	return (NTSTATUS)0xC0000016L; /* STATUS_MORE_PROCESSING_REQUIRED: the request stays the caller's */
}

static NTSTATUS NTAPI net_IoSynchronousCallDriver(PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION next = irp->Tail.CurrentStackLocation - 1;
	struct sync_call call;
	void *objects[] = { &call.done };
	NTSTATUS st;

	gb_ke_initialize_event(&call.done, NotificationEvent, false);
	next->CompletionRoutine = (PVOID)net_sync_done;
	next->Context = &call;
	next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	st = gb_nt_call_driver(device, irp);
	if (st == STATUS_PENDING) {
		gb_ke_wait(1, objects, WaitAny, KernelMode, false, NULL);
		st = irp->IoStatus.Status;
	}
	return st;
}

/* Only one memory node is shown to drivers. */
static NTSTATUS NTAPI net_IoGetDeviceNumaNode(PDEVICE_OBJECT device, USHORT *node)
{
	(void)device;
	*node = 0;
	return STATUS_SUCCESS;
}

/* ---- What a driver wants to have called when it and those loaded with it have started ---- */

struct late_start {
	struct list_head node;
	PVOID routine;
	u64 arguments[3];
};

static LIST_HEAD(late_starts);
static DEFINE_MUTEX(late_lock);

static NTSTATUS add_late_start(PVOID routine, u64 a1, u64 a2, u64 a3)
{
	struct late_start *l = kzalloc(sizeof(*l), GFP_KERNEL);

	if (!l)
		return STATUS_INSUFFICIENT_RESOURCES;
	*l = (struct late_start){ .routine = routine, .arguments = { a1, a2, a3 } };
	mutex_lock(&late_lock);
	list_add_tail(&l->node, &late_starts);
	mutex_unlock(&late_lock);
	return STATUS_SUCCESS;
}

void gb_run_late_starts(void)
{
	struct late_start *l;

	for (;;) {
		mutex_lock(&late_lock);
		l = list_first_entry_or_null(&late_starts, struct late_start, node);
		if (l)
			list_del(&l->node);
		mutex_unlock(&late_lock);
		if (!l)
			return;
		gb_win64_call3(l->routine, l->arguments[0], l->arguments[1], l->arguments[2]);
		kfree(l);
	}
}

static void NTAPI net_IoRegisterDriverReinitialization(PDRIVER_OBJECT driver, PVOID routine, PVOID context)
{
	(void)add_late_start(routine, (u64)(uintptr_t)driver, (u64)(uintptr_t)context, 1);
}

/* The registry is complete before the first driver starts, so the notice is due at once. */
static NTSTATUS NTAPI net_CmRegisterMachineHiveLoadedNotification(PVOID routine, PVOID context, PUNICODE_STRING hive,
								  PVOID *cookie)
{
	if (!routine)
		return STATUS_PARAMETER_1;
	if (!hive)
		return STATUS_PARAMETER_3;
	if (!cookie)
		return STATUS_PARAMETER_4;
	*cookie = NULL;
	return add_late_start(routine, (u64)(uintptr_t)context, 0, 0);
}

/* ---- Stacks for deep calls: a call-out runs on the thread's own stack here ---- */

struct callout_stack {
	bool large;
};

static PVOID NTAPI net_KeAllocateCalloutStack(BOOLEAN large)
{
	struct callout_stack *s = kzalloc(sizeof(*s), GFP_KERNEL);

	if (s)
		s->large = large;
	return s;
}

static void NTAPI net_KeFreeCalloutStack(PVOID stack)
{
	kfree(stack);
}

/* ---- Clocks ---- */

#define CLOCK_COUNTER     1U
#define CLOCK_SYSTEM_TIME 2U
#define CLOCK_PROCESSOR   3U

/* The clock of a trace session's time stamps. Sessions use the counter here (nt_etw.c). */
static u64 NTAPI net_WmiGetClock(ULONG kind, PVOID session)
{
	(void)session;
	switch (kind) {
	case 0:
	case CLOCK_COUNTER:
		return ktime_get_ns() / 100;
	case CLOCK_SYSTEM_TIME:
		return ktime_get_real_ns() / 100 + NT_EPOCH;
	case CLOCK_PROCESSOR:
		return rdtsc();
	default:
		return 0;
	}
}

/* ---- Network cards, and what else is not there ---- */

/* No power request is supervised. */
static BOOLEAN NTAPI net_PoQueryWatchdogTime(PDEVICE_OBJECT device, PULONG seconds)
{
	(void)device;
	(void)seconds;
	return 0;
}

static NTSTATUS NTAPI net_PoFxEnableDStateReporting(PDEVICE_OBJECT device, PVOID *handle)
{
	(void)device;
	(void)handle;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI net_IoGetAffinityInterrupt(PVOID interrupt, PVOID affinity)
{
	(void)interrupt;
	memset(affinity, 0, 16);
	return STATUS_NOT_SUPPORTED;
}

/* The compatibility engine for drivers is not there: it has no shims, and knows no devices with quirks. */
static NTSTATUS NTAPI net_KseRegisterShim(PVOID shim, PVOID reserved, ULONG flags)
{
	(void)shim;
	(void)reserved;
	(void)flags;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI net_KseQueryDeviceFlags(const WCHAR *device, const WCHAR *key, u64 *flags)
{
	(void)device;
	(void)key;
	*flags = 0;
	return STATUS_NOTHING_THERE;
}

static NTSTATUS NTAPI net_DbgkWerCaptureLiveKernelDump2(PVOID request)
{
	(void)request;
	return STATUS_NOT_SUPPORTED;
}

/* All messages of drivers go to the kernel log; none can be switched off. */
static NTSTATUS NTAPI net_DbgSetDebugFilterState(ULONG component, ULONG level, BOOLEAN on)
{
	(void)component;
	(void)level;
	return on ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

static ULONG NTAPI net_KeDeregisterBugCheckCallback(PVOID record)
{
	(void)record;
	return 1;
}

static NTSTATUS NTAPI hal_not_there(void)
{
	return STATUS_NOT_SUPPORTED;
}

#define HAL_PRIVATE_VERSION 57U
#define HAL_PRIVATE_SLOTS   160

/* The version, then functions. A driver asks for those of its interrupts. */
static PVOID hal_private[HAL_PRIVATE_SLOTS] = {
	[0] = (PVOID)(uintptr_t)HAL_PRIVATE_VERSION,
	[1 ... HAL_PRIVATE_SLOTS - 1] = (PVOID)hal_not_there,
};

static const struct nt_export_entry net_exports[] = {
	{ "PsGetThreadProperty",                  (void *)net_PsGetThreadProperty },
	{ "PsSetThreadProperty",                  (void *)net_PsSetThreadProperty },
	{ "PsGetJobProperty",                     (void *)net_PsGetJobProperty },
	{ "PsSetJobProperty",                     (void *)net_PsSetJobProperty },
	{ "PsGetJobServerSilo",                   (void *)net_PsGetJobServerSilo },
	{ "SeAppendPrivileges",                   (void *)net_SeAppendPrivileges },
	{ "SeFreePrivileges",                     (void *)net_SeFreePrivileges },
	{ "SeAccessCheckFromState",               (void *)gb_se_check_info },
	{ "SeAccessCheckFromStateEx",             (void *)gb_se_check_tokens },
	{ "SeTokenFromAccessInformation",         (void *)gb_se_token_from_info },
	{ "ExGetCurrentProcessorCounts",          (void *)net_ExGetCurrentProcessorCounts },
	{ "ExGetCurrentProcessorCpuUsage",        (void *)net_ExGetCurrentProcessorCpuUsage },
	{ "KeQueryTotalCycleTimeThread",          (void *)net_KeQueryTotalCycleTimeThread },
	{ "ExAcquireRundownProtectionEx",         (void *)net_ExAcquireRundownProtectionEx },
	{ "ExReleaseRundownProtectionEx",         (void *)net_ExReleaseRundownProtectionEx },
	{ "ExfAcquireRundownProtectionEx",        (void *)net_ExAcquireRundownProtectionEx },
	{ "ExfReleaseRundownProtectionEx",        (void *)net_ExReleaseRundownProtectionEx },
	{ "ExAcquireRundownProtectionCacheAwareEx", (void *)net_ExAcquireRundownProtectionEx },
	{ "ExReleaseRundownProtectionCacheAwareEx", (void *)net_ExReleaseRundownProtectionEx },
	{ "ExAllocateCacheAwareRundownProtection", (void *)net_ExAllocateCacheAwareRundownProtection },
	{ "ExFreeCacheAwareRundownProtection",    (void *)net_ExFreeCacheAwareRundownProtection },
	{ "ExReInitializeRundownProtectionCacheAware", (void *)net_ExReInitializeRundownProtectionCacheAware },
	{ "ExInterlockedPopEntryList",            (void *)net_ExInterlockedPopEntryList },
	{ "ExInterlockedPushEntryList",           (void *)net_ExInterlockedPushEntryList },
	{ "ExInterlockedAddLargeInteger",         (void *)net_ExInterlockedAddLargeInteger },
	{ "ExInterlockedAddUlong",                (void *)net_ExInterlockedAddUlong },
	{ "ExAccessByte",                         (void *)net_ExAccessByte },
	{ "RtlTestBitEx",                         (void *)net_RtlTestBitEx },
	{ "RtlFindClearBitsAndSetEx",             (void *)net_RtlFindClearBitsAndSetEx },
	{ "RtlRunOnceInitialize",                 (void *)net_RtlRunOnceInitialize },
	{ "RtlPrefetchMemoryNonTemporal",         (void *)net_RtlPrefetchMemoryNonTemporal },
	{ "RtlIpv6StringToAddressW",              (void *)net_RtlIpv6StringToAddressW },
	{ "IoSynchronousCallDriver",              (void *)net_IoSynchronousCallDriver },
	{ "IoGetDeviceNumaNode",                  (void *)net_IoGetDeviceNumaNode },
	{ "IoRegisterDriverReinitialization",     (void *)net_IoRegisterDriverReinitialization },
	{ "IoRegisterBootDriverReinitialization", (void *)net_IoRegisterDriverReinitialization },
	{ "CmRegisterMachineHiveLoadedNotification", (void *)net_CmRegisterMachineHiveLoadedNotification },
	{ "KeAllocateCalloutStack",               (void *)net_KeAllocateCalloutStack },
	{ "KeFreeCalloutStack",                   (void *)net_KeFreeCalloutStack },
	{ "WmiGetClock",                          (void *)net_WmiGetClock },
	{ "PoQueryWatchdogTime",                  (void *)net_PoQueryWatchdogTime },
	{ "PoFxEnableDStateReporting",            (void *)net_PoFxEnableDStateReporting },
	{ "IoGetAffinityInterrupt",               (void *)net_IoGetAffinityInterrupt },
	{ "KseRegisterShim",                      (void *)net_KseRegisterShim },
	{ "KseQueryDeviceFlags",                  (void *)net_KseQueryDeviceFlags },
	{ "DbgkWerCaptureLiveKernelDump2",        (void *)net_DbgkWerCaptureLiveKernelDump2 },
	{ "DbgSetDebugFilterState",               (void *)net_DbgSetDebugFilterState },
	{ "KeDeregisterBugCheckCallback",         (void *)net_KeDeregisterBugCheckCallback },
	{ "HalPrivateDispatchTable",              (void *)hal_private },
};

const struct gb_export_table gb_net_export_table = GB_EXPORT_TABLE(net_exports);
