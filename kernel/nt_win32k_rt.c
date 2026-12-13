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
 *   - PushLocks, FastResources, Lookaside lists, Interlocked lists
 *   - MmLoadSystemImage lookup and PE .rsrc walker (LdrResFindResource*)
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/rwsem.h>
#include <linux/list.h>
#include <linux/atomic.h>
#include <linux/refcount.h>
#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/sched.h>

#include "nt_win32k_exports.h"
#include "nt_ob.h"
#include "nt_ke.h"
#include "nt_ps.h"
#include "nt_section.h"
#include "driver_host.h"
#include "win_fpu.h"

#ifndef STATUS_RESOURCE_DATA_NOT_FOUND
#define STATUS_RESOURCE_DATA_NOT_FOUND ((NTSTATUS)0xC0000089L)
#endif
#ifndef STATUS_RESOURCE_TYPE_NOT_FOUND
#define STATUS_RESOURCE_TYPE_NOT_FOUND ((NTSTATUS)0xC000008AL)
#endif
#ifndef STATUS_RESOURCE_NAME_NOT_FOUND
#define STATUS_RESOURCE_NAME_NOT_FOUND ((NTSTATUS)0xC000008BL)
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

static BOOLEAN NTAPI rt_KeAddSystemServiceTable(PVOID base, PVOID count, ULONG limit,
						UCHAR *number, ULONG index)
{
	if (index >= ARRAY_SIZE(gb_w32_ssdt))
		return 0;
	mutex_lock(&gb_w32rt_lock);
	gb_w32_ssdt[index].base = base;
	gb_w32_ssdt[index].count = count;
	gb_w32_ssdt[index].limit = limit;
	gb_w32_ssdt[index].number = number;
	gb_w32_ssdt[index].registered = (base != NULL);
	mutex_unlock(&gb_w32rt_lock);
	pr_info("glassbone: KeAddSystemServiceTable(index=%u, base=%px, limit=%u)\n",
		index, base, limit);
	return 1;
}

static NTSTATUS NTAPI rt_KeUserModeCallback(ULONG api_num, PVOID in_buf, ULONG in_len,
					    PVOID *out_buf, PULONG out_len)
{
	(void)in_buf;
	(void)in_len;
	if (out_buf)
		*out_buf = NULL;
	if (out_len)
		*out_len = 0;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: KeUserModeCallback(api=%u) -> NOT_SUPPORTED\n",
			api_num);
	return STATUS_NOT_SUPPORTED;
}

static BOOLEAN NTAPI rt_KeIsAttachedProcess(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (!t)
		return 0;
	return gb_ps_thread_apc_process(t) != gb_ps_thread_process(t) ? 1 : 0;
}

static LONG NTAPI rt_KeSetActualBasePriorityThread(PETHREAD thread, LONG prio)
{
	(void)thread;
	return prio;
}

static BOOLEAN NTAPI rt_KeSetKernelStackSwapEnable(BOOLEAN enable)
{
	return enable;
}

static BOOLEAN NTAPI rt_KeSynchronizeExecution(PVOID interrupt, PVOID sync_routine, PVOID ctx)
{
	(void)interrupt;
	if (!sync_routine)
		return 0;
	return (BOOLEAN)gb_win64_call1(sync_routine, (u64)(uintptr_t)ctx);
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
	u16 func_count;
	u16 flags;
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

	*out_ext = eh;
	return STATUS_SUCCESS;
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

/* ---- 3. Push Locks, Fast Resources, Lookaside Lists, Interlocked Lists ---- */

static void NTAPI rt_ExReleasePushLockEx(u64 *lock, ULONG flags)
{
	(void)flags;
	if (lock)
		WRITE_ONCE(*lock, 0);
}

static BOOLEAN NTAPI rt_ExTryAcquirePushLockSharedEx(u64 *lock, ULONG flags)
{
	(void)flags;
	if (!lock)
		return 0;
	if (READ_ONCE(*lock) & 1ULL)
		return 0;
	WRITE_ONCE(*lock, (READ_ONCE(*lock) + 0x10ULL) | 1ULL);
	return 1;
}

static BOOLEAN NTAPI rt_ExTryConvertPushLockSharedToExclusiveEx(u64 *lock, ULONG flags)
{
	(void)flags;
	if (!lock)
		return 0;
	WRITE_ONCE(*lock, 1ULL);
	return 1;
}

struct gb_fast_res_entry {
	struct list_head node;
	PVOID res;
	struct rw_semaphore rw;
};

static LIST_HEAD(gb_fast_resources);
static DEFINE_SPINLOCK(gb_fast_res_spin);

static struct gb_fast_res_entry *gb_fast_res_find_or_add(PVOID res)
{
	struct gb_fast_res_entry *e;
	unsigned long flags;

	spin_lock_irqsave(&gb_fast_res_spin, flags);
	list_for_each_entry(e, &gb_fast_resources, node) {
		if (e->res == res) {
			spin_unlock_irqrestore(&gb_fast_res_spin, flags);
			return e;
		}
	}
	spin_unlock_irqrestore(&gb_fast_res_spin, flags);

	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (!e)
		return NULL;
	e->res = res;
	init_rwsem(&e->rw);
	spin_lock_irqsave(&gb_fast_res_spin, flags);
	list_add_tail(&e->node, &gb_fast_resources);
	spin_unlock_irqrestore(&gb_fast_res_spin, flags);
	return e;
}

static NTSTATUS NTAPI rt_ExInitializeFastResource(PVOID res)
{
	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, 104); /* sizeof(ERESOURCE) */
	return gb_fast_res_find_or_add(res) ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}

static NTSTATUS NTAPI rt_ExDeleteFastResource(PVOID res)
{
	struct gb_fast_res_entry *e, *tmp;
	unsigned long flags;

	if (!res)
		return STATUS_SUCCESS;
	spin_lock_irqsave(&gb_fast_res_spin, flags);
	list_for_each_entry_safe(e, tmp, &gb_fast_resources, node) {
		if (e->res == res) {
			list_del(&e->node);
			kfree(e);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_fast_res_spin, flags);
	return STATUS_SUCCESS;
}

static void NTAPI rt_ExInitializeFastOwnerEntry(PVOID owner_entry)
{
	if (owner_entry)
		memset(owner_entry, 0, 48);
}

static BOOLEAN NTAPI rt_ExAcquireFastResourceExclusive(PVOID res, PVOID owner_entry,
						       BOOLEAN wait)
{
	struct gb_fast_res_entry *e = gb_fast_res_find_or_add(res);

	if (owner_entry)
		*(u8 *)owner_entry = 1; /* exclusive flag */
	if (!e)
		return 1;
	if (wait) {
		down_write(&e->rw);
		return 1;
	}
	return down_write_trylock(&e->rw) ? 1 : 0;
}

static BOOLEAN NTAPI rt_ExAcquireFastResourceShared(PVOID res, PVOID owner_entry,
						    BOOLEAN wait)
{
	struct gb_fast_res_entry *e = gb_fast_res_find_or_add(res);

	if (owner_entry)
		*(u8 *)owner_entry = 0; /* shared flag */
	if (!e)
		return 1;
	if (wait) {
		down_read(&e->rw);
		return 1;
	}
	return down_read_trylock(&e->rw) ? 1 : 0;
}

static void NTAPI rt_ExReleaseFastResource(PVOID res, PVOID owner_entry)
{
	struct gb_fast_res_entry *e = gb_fast_res_find_or_add(res);
	bool excl = owner_entry && (*(u8 *)owner_entry != 0);

	if (!e)
		return;
	if (excl)
		up_write(&e->rw);
	else
		up_read(&e->rw);
}

static BOOLEAN NTAPI rt_ExIsFastResourceContended(PVOID res)
{
	(void)res;
	return 0;
}

static void NTAPI rt_ExEnterCriticalRegionAndAcquireFastMutexUnsafe(PVOID fm)
{
	(void)fm;
}

static void NTAPI rt_ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(PVOID fm)
{
	(void)fm;
}

static PVOID NTAPI rt_ExEnterPriorityRegionAndAcquireResourceShared(PVOID res)
{
	struct gb_fast_res_entry *e = gb_fast_res_find_or_add(res);

	if (e)
		down_read(&e->rw);
	return gb_ps_current_thread();
}

/* PAGED_LOOKASIDE_LIST x64: offset 0x20 = Size (ULONG), 0x30 = Allocate, 0x38 = Free */
static PVOID NTAPI rt_ExAllocateFromPagedLookasideList(PVOID lookaside)
{
	u32 sz = 256;

	if (lookaside) {
		u32 ls = *(u32 *)((u8 *)lookaside + 0x20);

		if (ls > 0 && ls <= (16U * 1024U * 1024U))
			sz = ls;
	}
	return kzalloc(sz, GFP_KERNEL);
}

static void NTAPI rt_ExFreeToPagedLookasideList(PVOID lookaside, PVOID entry)
{
	(void)lookaside;
	kfree(entry);
}

static DEFINE_SPINLOCK(gb_interlocked_list_spin);

static PLIST_ENTRY NTAPI rt_ExInterlockedInsertHeadList(PLIST_ENTRY head, PLIST_ENTRY entry,
							u64 *spin_lock)
{
	PLIST_ENTRY old_flink;
	unsigned long flags;

	(void)spin_lock;
	if (!head || !entry)
		return NULL;
	spin_lock_irqsave(&gb_interlocked_list_spin, flags);
	old_flink = head->Flink;
	entry->Flink = old_flink;
	entry->Blink = head;
	old_flink->Blink = entry;
	head->Flink = entry;
	spin_unlock_irqrestore(&gb_interlocked_list_spin, flags);
	return (old_flink == head) ? NULL : old_flink;
}

static PLIST_ENTRY NTAPI rt_ExInterlockedInsertTailList(PLIST_ENTRY head, PLIST_ENTRY entry,
							u64 *spin_lock)
{
	PLIST_ENTRY old_blink;
	unsigned long flags;

	(void)spin_lock;
	if (!head || !entry)
		return NULL;
	spin_lock_irqsave(&gb_interlocked_list_spin, flags);
	old_blink = head->Blink;
	entry->Flink = head;
	entry->Blink = old_blink;
	old_blink->Flink = entry;
	head->Blink = entry;
	spin_unlock_irqrestore(&gb_interlocked_list_spin, flags);
	return (old_blink == head) ? NULL : old_blink;
}

static PLIST_ENTRY NTAPI rt_ExInterlockedRemoveHeadList(PLIST_ENTRY head, u64 *spin_lock)
{
	PLIST_ENTRY entry = NULL;
	unsigned long flags;

	(void)spin_lock;
	if (!head)
		return NULL;
	spin_lock_irqsave(&gb_interlocked_list_spin, flags);
	if (head->Flink != head) {
		entry = head->Flink;
		head->Flink = entry->Flink;
		entry->Flink->Blink = head;
		entry->Flink = entry;
		entry->Blink = entry;
	}
	spin_unlock_irqrestore(&gb_interlocked_list_spin, flags);
	return entry;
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
	PVOID create_cb;
	PVOID term_cb;
	bool started;
};

static bool gb_silo_slot_used[GB_SILO_MAX_SLOTS];
static struct gb_silo_ctx *gb_host_silo_slots[GB_SILO_MAX_SLOTS];
static LIST_HEAD(gb_silo_monitors);

static PVOID NTAPI rt_PsGetHostSilo(void)
{
	return NULL; /* Windows Host Silo is NULL */
}

static BOOLEAN NTAPI rt_PsIsHostSilo(PVOID silo)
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

static BOOLEAN NTAPI rt_PsIsCurrentThreadInServerSilo(void)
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
		return STATUS_OBJECT_NAME_COLLISION;
	}
	refcount_inc(&c->refs);
	gb_host_silo_slots[slot] = c;
	mutex_unlock(&gb_w32rt_lock);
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
		return STATUS_NOT_FOUND;
	}
	*out_ctx = c->body;
	return STATUS_SUCCESS;
}

/* SILO_MONITOR_REGISTRATION: +0 Version(u8), +1 MonitorHost(u8), +2 MonitorExistingSilos(u8),
 * +8 DriverObject, +16 DriverName, +24 CreateCallback, +32 TerminateCallback */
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
	m->create_cb = *(PVOID *)((u8 *)reg_ptr + 24);
	m->term_cb = *(PVOID *)((u8 *)reg_ptr + 32);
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
	if (m->create_cb) {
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

static BOOLEAN NTAPI rt_RtlGetIntegerAtom(const WCHAR *name, u16 *out_atom)
{
	u64 val = 0;
	const WCHAR *p;

	if (!name)
		return 0;
	if (((uintptr_t)name >> 16) == 0) {
		u16 v = (u16)(uintptr_t)name;

		if (v == 0 || v >= GB_ATOM_BASE)
			return 0;
		if (out_atom)
			*out_atom = v;
		return 1;
	}
	if (name[0] != '#')
		return 0;
	p = name + 1;
	if (*p < '0' || *p > '9')
		return 0;
	while (*p >= '0' && *p <= '9') {
		val = val * 10 + (u64)(*p - '0');
		if (val >= GB_ATOM_BASE)
			return 0;
		p++;
	}
	if (*p != 0 || val == 0)
		return 0;
	if (out_atom)
		*out_atom = (u16)val;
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

	if (!t || !name)
		return STATUS_INVALID_PARAMETER;
	if (rt_RtlGetIntegerAtom(name, &int_atom)) {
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

	if (!t || !name)
		return STATUS_INVALID_PARAMETER;
	if (rt_RtlGetIntegerAtom(name, &int_atom)) {
		if (out_atom)
			*out_atom = int_atom;
		return STATUS_SUCCESS;
	}
	nchars = gb_wstr_len(name);
	if (nchars == 0 || nchars > 255)
		return STATUS_OBJECT_NAME_NOT_FOUND;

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

static NTSTATUS NTAPI rt_RtlQueryAtomInAtomTable(PVOID tbl_ptr, u16 atom, PULONG out_ref,
						 PULONG out_pin, WCHAR *out_name, PULONG name_len)
{
	struct gb_atom_table *t = tbl_ptr;
	u32 idx;

	if (!t)
		return STATUS_INVALID_PARAMETER;
	if (atom < GB_ATOM_BASE) {
		char tmp[16];
		int n = snprintf(tmp, sizeof(tmp), "#%u", (u32)atom);
		u32 bytes = (u32)(n * 2);

		if (out_ref)
			*out_ref = 1;
		if (out_pin)
			*out_pin = 1;
		if (name_len) {
			u32 cap = *name_len;

			*name_len = bytes;
			if (out_name && cap >= bytes + 2) {
				int j;

				for (j = 0; j < n; j++)
					out_name[j] = (WCHAR)(unsigned char)tmp[j];
				out_name[n] = 0;
			}
		}
		return STATUS_SUCCESS;
	}
	idx = atom - GB_ATOM_BASE;
	mutex_lock(&t->lock);
	if (idx >= t->cap || !t->entries[idx].used) {
		mutex_unlock(&t->lock);
		return STATUS_INVALID_HANDLE;
	}
	if (out_ref)
		*out_ref = t->entries[idx].refcount;
	if (out_pin)
		*out_pin = t->entries[idx].pinned ? 1 : 0;
	if (name_len) {
		u32 bytes = (u32)t->entries[idx].name_chars * 2;
		u32 cap = *name_len;

		*name_len = bytes;
		if (out_name && cap >= 2) {
			u32 copy_chars = min_t(u32, t->entries[idx].name_chars, (cap / 2) - 1);

			memcpy(out_name, t->entries[idx].name, copy_chars * 2);
			out_name[copy_chars] = 0;
		}
	}
	mutex_unlock(&t->lock);
	return STATUS_SUCCESS;
}

/* ---- 6. Kernel Heaps (RtlCreateHeap / RtlAllocateHeap / RtlFreeHeap / RtlDestroyHeap) ---- */

struct gb_kheap {
	u32 magic;
	u32 flags;
};

#define GB_KHEAP_MAGIC 0x48454150U

static PVOID NTAPI rt_RtlCreateHeap(ULONG flags, PVOID heap_base, SIZE_T reserve,
				    SIZE_T commit, PVOID lock, PVOID params)
{
	struct gb_kheap *h;

	(void)heap_base;
	(void)reserve;
	(void)commit;
	(void)lock;
	(void)params;
	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return NULL;
	h->magic = GB_KHEAP_MAGIC;
	h->flags = flags;
	return h;
}

static PVOID NTAPI rt_RtlDestroyHeap(PVOID heap)
{
	kfree(heap);
	return NULL;
}

static PVOID NTAPI rt_RtlAllocateHeap(PVOID heap, ULONG flags, SIZE_T size)
{
	(void)heap;
	(void)flags;
	return kvzalloc(size ? size : 16, GFP_KERNEL);
}

static BOOLEAN NTAPI rt_RtlFreeHeap(PVOID heap, ULONG flags, PVOID ptr)
{
	(void)heap;
	(void)flags;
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
	cur = READ_ONCE(*run_once);
	if ((cur & 3ULL) == 2ULL) {
		if (ctx)
			*ctx = (PVOID)(uintptr_t)(cur & ~3ULL);
		return STATUS_SUCCESS;
	}
	if (flags & 1U) /* RTL_RUN_ONCE_CHECK_ONLY */
		return STATUS_UNSUCCESSFUL;
	if (cmpxchg(run_once, 0ULL, 1ULL) == 0ULL)
		return STATUS_PENDING;
	cur = READ_ONCE(*run_once);
	if ((cur & 3ULL) == 2ULL) {
		if (ctx)
			*ctx = (PVOID)(uintptr_t)(cur & ~3ULL);
		return STATUS_SUCCESS;
	}
	return STATUS_PENDING;
}

static NTSTATUS NTAPI rt_RtlRunOnceComplete(u64 *run_once, ULONG flags, PVOID ctx)
{
	if (!run_once)
		return STATUS_INVALID_PARAMETER;
	if (flags & 4U) { /* RTL_RUN_ONCE_INIT_FAILED */
		WRITE_ONCE(*run_once, 0ULL);
		return STATUS_SUCCESS;
	}
	WRITE_ONCE(*run_once, ((u64)(uintptr_t)ctx & ~3ULL) | 2ULL);
	return STATUS_SUCCESS;
}

/* ---- 8. MmLoadSystemImage & LdrResFindResource ---- */

static NTSTATUS NTAPI rt_MmLoadSystemImage(PUNICODE_STRING img_name, PUNICODE_STRING name_pfx,
					   PUNICODE_STRING loaded_name, ULONG flags,
					   PVOID *sec_out, PVOID *base_out)
{
	char ascii[256];
	PVOID base = NULL;
	u32 sz = 0;

	(void)name_pfx;
	(void)loaded_name;
	(void)flags;
	if (!img_name || gb_utf16_to_ascii(img_name, ascii, sizeof(ascii)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (gb_host_find_loaded_image(ascii, &base, &sz, NULL)) {
		pr_info("glassbone: MmLoadSystemImage('%s') -> %px\n", ascii, base);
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
						   PLARGE_INTEGER off, u64 *flags)
{
	(void)off;
	(void)flags;
	return gb_section_map_system(sec, base, sz);
}

static NTSTATUS NTAPI rt_MmMapViewInSystemSpaceEx(PVOID sec, PVOID *base, PSIZE_T sz,
						  PLARGE_INTEGER off, u64 *flags)
{
	(void)off;
	(void)flags;
	return gb_section_map_system(sec, base, sz);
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

static NTSTATUS NTAPI rt_MmRotatePhysicalView(PVOID addr, PSIZE_T num_bytes, PMDL mdl,
					      ULONG dir, PVOID cb, PVOID ctx)
{
	(void)addr;
	(void)num_bytes;
	(void)mdl;
	(void)dir;
	(void)cb;
	(void)ctx;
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

static const u8 *gb_pe_rsrc_base(PVOID img_base, u32 *out_rsrc_sz)
{
	const u8 *b = img_base;
	u32 lfanew, rsrc_rva, rsrc_sz;
	u16 magic;

	if (!b || b[0] != 'M' || b[1] != 'Z')
		return NULL;
	memcpy(&lfanew, b + 0x3C, 4);
	if (lfanew < 0x40 || lfanew > 0x1000)
		return NULL;
	memcpy(&magic, b + lfanew + 24, 2);
	if (magic != 0x20B)
		return NULL;
	/* DataDirectory[2] = Resource table: opt_hdr + 112 + 2*8 = +128 */
	memcpy(&rsrc_rva, b + lfanew + 24 + 128, 4);
	memcpy(&rsrc_sz, b + lfanew + 24 + 132, 4);
	if (!rsrc_rva || !rsrc_sz)
		return NULL;
	*out_rsrc_sz = rsrc_sz;
	return b + rsrc_rva;
}

static const struct gb_res_entry *gb_rsrc_find_entry(const u8 *rsrc, u32 dir_off, u64 id_or_name)
{
	const struct gb_res_dir *dir = (const struct gb_res_dir *)(rsrc + dir_off);
	const struct gb_res_entry *ents = (const struct gb_res_entry *)(dir + 1);
	u32 i;

	if ((id_or_name >> 16) == 0) {
		for (i = dir->num_named; i < (u32)dir->num_named + dir->num_id; i++) {
			if (ents[i].name_or_id == (u32)id_or_name)
				return &ents[i];
		}
		/* Wildcard language id == 0 matches first entry */
		if (id_or_name == 0 && dir->num_id > 0)
			return &ents[dir->num_named];
	}
	return NULL;
}

static NTSTATUS NTAPI rt_LdrResFindResource(PVOID dll_handle, u64 type, u64 name, u64 lang,
					    PVOID *out_addr, PSIZE_T out_sz, PVOID msg_buf,
					    PSIZE_T msg_len, ULONG flags)
{
	u32 rsrc_sz = 0;
	const u8 *rsrc = gb_pe_rsrc_base(dll_handle, &rsrc_sz);
	const struct gb_res_entry *e1, *e2, *e3;
	const struct gb_res_data_entry *de;

	(void)msg_buf;
	(void)msg_len;
	(void)flags;
	if (!rsrc)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	e1 = gb_rsrc_find_entry(rsrc, 0, type);
	if (!e1 || !(e1->offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_TYPE_NOT_FOUND;
	e2 = gb_rsrc_find_entry(rsrc, e1->offset_to_data & 0x7FFFFFFFU, name);
	if (!e2 || !(e2->offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_NAME_NOT_FOUND;
	e3 = gb_rsrc_find_entry(rsrc, e2->offset_to_data & 0x7FFFFFFFU, lang);
	if (!e3)
		e3 = gb_rsrc_find_entry(rsrc, e2->offset_to_data & 0x7FFFFFFFU, 0);
	if (!e3 || (e3->offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	de = (const struct gb_res_data_entry *)(rsrc + e3->offset_to_data);
	if (out_addr)
		*out_addr = (u8 *)dll_handle + de->data_rva;
	if (out_sz)
		*out_sz = de->size;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI rt_LdrResFindResourceDirectory(PVOID dll_handle, u64 type, u64 name,
						     PVOID *out_dir, PVOID msg_buf,
						     PSIZE_T msg_len, ULONG flags)
{
	u32 rsrc_sz = 0;
	const u8 *rsrc = gb_pe_rsrc_base(dll_handle, &rsrc_sz);
	const struct gb_res_entry *e1, *e2;

	(void)msg_buf;
	(void)msg_len;
	(void)flags;
	if (!rsrc)
		return STATUS_RESOURCE_DATA_NOT_FOUND;
	e1 = gb_rsrc_find_entry(rsrc, 0, type);
	if (!e1 || !(e1->offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_TYPE_NOT_FOUND;
	if (name == 0) {
		if (out_dir)
			*out_dir = (PVOID)(rsrc + (e1->offset_to_data & 0x7FFFFFFFU));
		return STATUS_SUCCESS;
	}
	e2 = gb_rsrc_find_entry(rsrc, e1->offset_to_data & 0x7FFFFFFFU, name);
	if (!e2 || !(e2->offset_to_data & 0x80000000U))
		return STATUS_RESOURCE_NAME_NOT_FOUND;
	if (out_dir)
		*out_dir = (PVOID)(rsrc + (e2->offset_to_data & 0x7FFFFFFFU));
	return STATUS_SUCCESS;
}

/* ---- Module init / exit for real Win32k Object Manager types ---- */

static int gb_create_w32_type(const WCHAR *name, POBJECT_TYPE *out)
{
	struct gb_object_type_initializer init;
	NTSTATUS st;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00020002U;
	init.GenericMapping[2] = 0x00020004U;
	init.GenericMapping[3] = 0x001F000FU;
	init.ValidAccessMask = 0x001F000FU;
	st = gb_ob_create_type(name, &init, NULL, out);
	return NT_SUCCESS(st) ? 0 : -ENOMEM;
}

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

	if (gb_create_w32_type(n_winsta, &gb_ex_window_station_type) ||
	    gb_create_w32_type(n_desk, &gb_ex_desktop_type) ||
	    gb_create_w32_type(n_comp, &gb_ex_composition_type) ||
	    gb_create_w32_type(n_core, &gb_ex_core_messaging_type) ||
	    gb_create_w32_type(n_act, &gb_ex_activation_type) ||
	    gb_create_w32_type(n_raw, &gb_ex_raw_input_manager_type))
		return -ENOMEM;
	return 0;
}

void gb_win32k_exports_exit(void)
{
	struct gb_ext_host *eh, *ehtmp;
	struct gb_silo_monitor *m, *mtmp;
	struct gb_fast_res_entry *fe, *fetmp;
	unsigned long flags;
	u32 i;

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

	spin_lock_irqsave(&gb_fast_res_spin, flags);
	list_for_each_entry_safe(fe, fetmp, &gb_fast_resources, node) {
		list_del(&fe->node);
		kfree(fe);
	}
	spin_unlock_irqrestore(&gb_fast_res_spin, flags);

	gb_win32k_kwnf_exit();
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
	{ "KeSynchronizeExecution",                    (void *)rt_KeSynchronizeExecution },
	{ "KeInitializeTriageDumpDataArray",           (void *)rt_KeInitializeTriageDumpDataArray },
	{ "KeAddTriageDumpDataBlock",                  (void *)rt_KeAddTriageDumpDataBlock },

	/* Kernel Extensions */
	{ "ExRegisterExtension",                       (void *)rt_ExRegisterExtension },
	{ "ExUnregisterExtension",                     (void *)rt_ExUnregisterExtension },

	/* PushLocks, FastResources, Lookaside, Interlocked Lists */
	{ "ExReleasePushLockEx",                       (void *)rt_ExReleasePushLockEx },
	{ "ExTryAcquirePushLockSharedEx",              (void *)rt_ExTryAcquirePushLockSharedEx },
	{ "ExTryConvertPushLockSharedToExclusiveEx",   (void *)rt_ExTryConvertPushLockSharedToExclusiveEx },
	{ "ExInitializeFastResource",                  (void *)rt_ExInitializeFastResource },
	{ "ExDeleteFastResource",                      (void *)rt_ExDeleteFastResource },
	{ "ExInitializeFastOwnerEntry",                (void *)rt_ExInitializeFastOwnerEntry },
	{ "ExAcquireFastResourceExclusive",            (void *)rt_ExAcquireFastResourceExclusive },
	{ "ExAcquireFastResourceShared",               (void *)rt_ExAcquireFastResourceShared },
	{ "ExReleaseFastResource",                     (void *)rt_ExReleaseFastResource },
	{ "ExIsFastResourceContended",                 (void *)rt_ExIsFastResourceContended },
	{ "ExEnterCriticalRegionAndAcquireFastMutexUnsafe",
	  (void *)rt_ExEnterCriticalRegionAndAcquireFastMutexUnsafe },
	{ "ExReleaseFastMutexUnsafeAndLeaveCriticalRegion",
	  (void *)rt_ExReleaseFastMutexUnsafeAndLeaveCriticalRegion },
	{ "ExEnterPriorityRegionAndAcquireResourceShared",
	  (void *)rt_ExEnterPriorityRegionAndAcquireResourceShared },
	{ "ExAllocateFromPagedLookasideList",          (void *)rt_ExAllocateFromPagedLookasideList },
	{ "ExFreeToPagedLookasideList",                (void *)rt_ExFreeToPagedLookasideList },
	{ "ExInterlockedInsertHeadList",               (void *)rt_ExInterlockedInsertHeadList },
	{ "ExInterlockedInsertTailList",               (void *)rt_ExInterlockedInsertTailList },
	{ "ExInterlockedRemoveHeadList",               (void *)rt_ExInterlockedRemoveHeadList },

	/* Server / Host Silos */
	{ "PsGetHostSilo",                             (void *)rt_PsGetHostSilo },
	{ "PsIsHostSilo",                              (void *)rt_PsIsHostSilo },
	{ "PsGetCurrentServerSilo",                    (void *)rt_PsGetCurrentServerSilo },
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

	/* Mm* System Images / Session Views & LdrRes* */
	{ "MmLoadSystemImage",                         (void *)rt_MmLoadSystemImage },
	{ "MmUnloadSystemImage",                       (void *)rt_MmUnloadSystemImage },
	{ "MmMapViewInSessionSpaceEx",                 (void *)rt_MmMapViewInSessionSpaceEx },
	{ "MmMapViewInSystemSpaceEx",                  (void *)rt_MmMapViewInSystemSpaceEx },
	{ "MmCommitSessionMappedView",                 (void *)rt_MmCommitSessionMappedView },
	{ "MmPrefetchVirtualAddresses",                (void *)rt_MmPrefetchVirtualAddresses },
	{ "MmRotatePhysicalView",                      (void *)rt_MmRotatePhysicalView },
	{ "LdrResFindResource",                        (void *)rt_LdrResFindResource },
	{ "LdrResFindResourceDirectory",               (void *)rt_LdrResFindResourceDirectory },
};

const struct gb_export_table gb_win32k_rt_export_table = GB_EXPORT_TABLE(gb_win32k_rt_exports);
