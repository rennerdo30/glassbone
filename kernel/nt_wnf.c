// SPDX-License-Identifier: GPL-2.0-only
/*
 * Windows Notification Facility (WNF) kernel state store and subscriptions
 * (docs/KERNEL.md, stage K6a).
 *
 * Maintains system-wide and per-process WNF state names, versioned state data
 * (with monotonic ChangeStamp and optional MatchingChangeStamp CAS),
 * subscriptions, and process notification events across all Linux processes.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/uaccess.h>

#include "nt_wnf.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"

#define GB_WNF_STATE_KEY          0x41C64E6DA3BC0074ULL
#define GB_WNF_VERSION            1ULL
#define GB_WNF_LIFETIME_MASK      0x3ULL
#define GB_WNF_SCOPE_MASK         0xFULL

#define GB_WNF_LIFETIME_WELLKNOWN 0U
#define GB_WNF_LIFETIME_PERMANENT 1U
#define GB_WNF_LIFETIME_VOLATILE  2U
#define GB_WNF_LIFETIME_TEMPORARY 3U

#define GB_WNF_SCOPE_SYSTEM       0U
#define GB_WNF_SCOPE_SESSION      1U
#define GB_WNF_SCOPE_USER         2U
#define GB_WNF_SCOPE_PROCESS      4U
#define GB_WNF_SCOPE_MACHINE      5U

#define GB_WNF_INFO_EXIST         0U
#define GB_WNF_INFO_SUBSCRIBERS   1U
#define GB_WNF_INFO_QUIESCENT     2U

#define GB_WNF_MAX_DATA_SIZE      65536U
#define GB_WNF_HASH_BITS          8

/* Exact x64 WNF_DELIVERY_DESCRIPTOR (40 bytes) */
struct gb_wnf_delivery_desc_u {
	u64 subscription_id;
	u64 state_name;
	u32 change_stamp;
	u32 state_data_size;
	u32 event_mask;
	u8  type_id[16];
	u32 state_data_offset;
};

struct gb_wnf_sub {
	struct list_head entry_node; /* in gb_wnf_entry.subs */
	struct list_head proc_node;  /* in gb_wnf_proc.subs */
	struct gb_wnf_entry *owner_entry;
	struct gb_wnf_proc *proc;
	u64 subscription_id;
	u32 event_mask;
	u32 last_delivered_stamp;
	bool dirty;
};

struct gb_wnf_entry {
	struct hlist_node hnode;
	u64 state_name;
	u64 scope_key;
	u32 change_stamp;
	u32 data_len;
	u32 max_size;
	u8  type_id[16];
	u8 *data;
	bool has_data;
	bool has_type_id;
	struct list_head subs;
};

struct gb_wnf_proc {
	struct list_head node;
	u32 tgid;
	PVOID notify_event; /* referenced kernel Event object, or NULL */
	struct list_head subs;
};

static DEFINE_MUTEX(gb_wnf_lock);
static DEFINE_HASHTABLE(gb_wnf_table, GB_WNF_HASH_BITS);
static LIST_HEAD(gb_wnf_procs);
static atomic64_t gb_wnf_seq = ATOMIC64_INIT(1);
static atomic64_t gb_wnf_sub_id = ATOMIC64_INIT(1);

static u32 gb_wnf_decode_lifetime(u64 state_name)
{
	u64 raw = state_name ^ GB_WNF_STATE_KEY;

	return (u32)((raw >> 4) & GB_WNF_LIFETIME_MASK);
}

static u32 gb_wnf_decode_scope(u64 state_name)
{
	u64 raw = state_name ^ GB_WNF_STATE_KEY;

	return (u32)((raw >> 6) & GB_WNF_SCOPE_MASK);
}

static u64 gb_wnf_encode_name(u32 lifetime, u32 scope, bool persist, u64 seq)
{
	u64 raw = GB_WNF_VERSION;

	raw |= ((u64)lifetime & GB_WNF_LIFETIME_MASK) * 16ULL;
	raw |= ((u64)scope & GB_WNF_SCOPE_MASK) * 64ULL;
	if (persist)
		raw |= 1024ULL;
	raw |= seq * 2048ULL;
	return raw ^ GB_WNF_STATE_KEY;
}

static u64 gb_wnf_scope_key(u64 state_name, u64 explicit_scope)
{
	u32 scope = gb_wnf_decode_scope(state_name);

	if (scope == GB_WNF_SCOPE_PROCESS) {
		PEPROCESS proc;

		if (explicit_scope)
			return explicit_scope;
		proc = gb_ps_current_process();
		return (u64)(uintptr_t)(proc ? gb_ps_process_id(proc) :
					       gb_ps_encode_cid(task_tgid_vnr(current)));
	}
	if (scope == GB_WNF_SCOPE_SESSION) {
		PEPROCESS proc = gb_ps_current_process();

		return proc ? (u64)gb_ps_process_session_id(proc) : 0ULL;
	}
	return 0ULL;
}

static u32 gb_wnf_hash_key(u64 state_name, u64 scope_key)
{
	return (u32)(state_name ^ (state_name >> 32) ^ (scope_key * 2654435761ULL));
}

static struct gb_wnf_entry *gb_wnf_find_locked(u64 state_name, u64 scope_key)
{
	struct gb_wnf_entry *e;
	u32 h = gb_wnf_hash_key(state_name, scope_key);

	hash_for_each_possible(gb_wnf_table, e, hnode, h) {
		if (e->state_name == state_name && e->scope_key == scope_key)
			return e;
	}
	return NULL;
}

static struct gb_wnf_entry *gb_wnf_get_or_create_locked(u64 state_name, u64 scope_key,
							u32 max_size)
{
	struct gb_wnf_entry *e = gb_wnf_find_locked(state_name, scope_key);

	if (e)
		return e;
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return NULL;
	e->state_name = state_name;
	e->scope_key = scope_key;
	e->max_size = max_size ? max_size : GB_WNF_MAX_DATA_SIZE;
	INIT_LIST_HEAD(&e->subs);
	hash_add(gb_wnf_table, &e->hnode, gb_wnf_hash_key(state_name, scope_key));
	return e;
}

static struct gb_wnf_proc *gb_wnf_proc_get_locked(u32 tgid, bool create)
{
	struct gb_wnf_proc *p;

	list_for_each_entry(p, &gb_wnf_procs, node) {
		if (p->tgid == tgid)
			return p;
	}
	if (!create)
		return NULL;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return NULL;
	p->tgid = tgid;
	INIT_LIST_HEAD(&p->subs);
	list_add_tail(&p->node, &gb_wnf_procs);
	return p;
}

static void gb_wnf_signal_proc_locked(struct gb_wnf_proc *p)
{
	if (p && p->notify_event)
		gb_ke_signal_object((DISPATCHER_HEADER *)p->notify_event);
}

static void gb_wnf_notify_entry_locked(struct gb_wnf_entry *e)
{
	struct gb_wnf_sub *sub;

	list_for_each_entry(sub, &e->subs, entry_node) {
		sub->dirty = true;
		gb_wnf_signal_proc_locked(sub->proc);
	}
}

static void gb_wnf_free_sub_locked(struct gb_wnf_sub *sub)
{
	list_del(&sub->entry_node);
	list_del(&sub->proc_node);
	kfree(sub);
}

/* ---- NT WNF System Services ---- */

/*
 * NtCreateWnfStateName(PULONG64 StateName, WNF_STATE_NAME_LIFETIME Lifetime,
 *                      WNF_DATA_SCOPE Scope, BOOLEAN PersistData,
 *                      PCWNF_TYPE_ID TypeId, ULONG MaxStateSize,
 *                      PSECURITY_DESCRIPTOR SD)
 */
NTSTATUS gb_svc_NtCreateWnfStateName(const u64 *a)
{
	u64 out_ptr = a[0];
	u32 lifetime = (u32)a[1];
	u32 scope = (u32)a[2];
	bool persist = (a[3] & 0xFF) != 0;
	u64 type_id_ptr = a[4];
	u32 max_size = (u32)a[5];
	u64 seq, encoded, scope_key;
	u8 type_id[16];
	bool has_type = false;
	struct gb_wnf_entry *e;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	if (lifetime > GB_WNF_LIFETIME_TEMPORARY || scope > GB_WNF_SCOPE_MACHINE)
		return STATUS_INVALID_PARAMETER;
	if (max_size > GB_WNF_MAX_DATA_SIZE)
		max_size = GB_WNF_MAX_DATA_SIZE;

	if (type_id_ptr) {
		if (copy_from_user(type_id, (const void __user *)(uintptr_t)type_id_ptr,
				   sizeof(type_id)))
			return STATUS_ACCESS_VIOLATION;
		has_type = true;
	}

	seq = (u64)atomic64_inc_return(&gb_wnf_seq);
	encoded = gb_wnf_encode_name(lifetime, scope, persist, seq);
	scope_key = gb_wnf_scope_key(encoded, 0);

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_get_or_create_locked(encoded, scope_key, max_size);
	if (e && has_type) {
		memcpy(e->type_id, type_id, sizeof(type_id));
		e->has_type_id = true;
	}
	mutex_unlock(&gb_wnf_lock);
	if (!e)
		return STATUS_NO_MEMORY;

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, &encoded, sizeof(encoded)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* NtDeleteWnfStateName(PCWNF_STATE_NAME StateName) */
NTSTATUS gb_svc_NtDeleteWnfStateName(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 state_name = 0, scope_key;
	struct gb_wnf_entry *e;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	scope_key = gb_wnf_scope_key(state_name, 0);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(state_name, scope_key);
	if (e) {
		struct gb_wnf_sub *sub, *tmp;

		list_for_each_entry_safe(sub, tmp, &e->subs, entry_node)
			gb_wnf_free_sub_locked(sub);
		hash_del(&e->hnode);
		kfree(e->data);
		kfree(e);
	}
	mutex_unlock(&gb_wnf_lock);
	return STATUS_SUCCESS;
}

/*
 * NtQueryWnfStateData(PCWNF_STATE_NAME StateName, PCWNF_TYPE_ID TypeId,
 *                     PVOID ExplicitScope, PWNF_CHANGE_STAMP ChangeStamp,
 *                     PVOID Buffer, PULONG BufferSize)
 */
NTSTATUS gb_svc_NtQueryWnfStateData(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 explicit_scope = a[2];
	u64 stamp_ptr = a[3];
	u64 buf_ptr = a[4];
	u64 sz_ptr = a[5];
	u64 state_name = 0, scope_key;
	u32 caller_cap = 0, out_stamp = 0, out_len = 0;
	u8 *kcopy = NULL;
	struct gb_wnf_entry *e;
	NTSTATUS st = STATUS_SUCCESS;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;
	if (sz_ptr) {
		if (copy_from_user(&caller_cap, (const void __user *)(uintptr_t)sz_ptr,
				   sizeof(caller_cap)))
			return STATUS_ACCESS_VIOLATION;
	}

	scope_key = gb_wnf_scope_key(state_name, explicit_scope);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(state_name, scope_key);
	if (e && e->has_data) {
		out_stamp = e->change_stamp;
		out_len = e->data_len;
		if (buf_ptr && caller_cap >= out_len && out_len > 0) {
			kcopy = kmemdup(e->data, out_len, GFP_KERNEL);
			if (!kcopy)
				st = STATUS_NO_MEMORY;
		} else if (out_len > 0 && (!buf_ptr || caller_cap < out_len)) {
			st = STATUS_BUFFER_TOO_SMALL;
		}
	}
	mutex_unlock(&gb_wnf_lock);

	if (st == STATUS_NO_MEMORY)
		return st;
	if (stamp_ptr &&
	    copy_to_user((void __user *)(uintptr_t)stamp_ptr, &out_stamp, sizeof(out_stamp))) {
		kfree(kcopy);
		return STATUS_ACCESS_VIOLATION;
	}
	if (sz_ptr &&
	    copy_to_user((void __user *)(uintptr_t)sz_ptr, &out_len, sizeof(out_len))) {
		kfree(kcopy);
		return STATUS_ACCESS_VIOLATION;
	}
	if (st == STATUS_SUCCESS && kcopy) {
		if (copy_to_user((void __user *)(uintptr_t)buf_ptr, kcopy, out_len))
			st = STATUS_ACCESS_VIOLATION;
	}
	kfree(kcopy);
	return st;
}

/* Kernel-mode ZwQueryWnfStateData helper (kernel pointers, no copy_from/to_user) */
NTSTATUS gb_wnf_query_kernel(const u64 *state_name, u64 explicit_scope,
			     u32 *change_stamp, void *buf, u32 *buf_size)
{
	u64 name, scope_key;
	u32 caller_cap = buf_size ? *buf_size : 0;
	u32 out_stamp = 0, out_len = 0;
	struct gb_wnf_entry *e;
	NTSTATUS st = STATUS_SUCCESS;

	if (!state_name)
		return STATUS_INVALID_PARAMETER;
	name = *state_name;
	scope_key = gb_wnf_scope_key(name, explicit_scope);

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(name, scope_key);
	if (e && e->has_data) {
		out_stamp = e->change_stamp;
		out_len = e->data_len;
		if (buf && caller_cap >= out_len && out_len > 0)
			memcpy(buf, e->data, out_len);
		else if (out_len > 0 && (!buf || caller_cap < out_len))
			st = STATUS_BUFFER_TOO_SMALL;
	}
	mutex_unlock(&gb_wnf_lock);

	if (change_stamp)
		*change_stamp = out_stamp;
	if (buf_size)
		*buf_size = out_len;
	return st;
}

/*
 * NtUpdateWnfStateData(PCWNF_STATE_NAME StateName, PVOID Buffer, ULONG Length,
 *                      PCWNF_TYPE_ID TypeId, PVOID ExplicitScope,
 *                      WNF_CHANGE_STAMP MatchingChangeStamp, LOGICAL CheckStamp)
 */
NTSTATUS gb_svc_NtUpdateWnfStateData(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 buf_ptr = a[1];
	u32 len = (u32)a[2];
	u64 explicit_scope = a[4];
	u32 match_stamp = (u32)a[5];
	bool check_stamp = (u32)a[6] != 0;
	u64 state_name = 0, scope_key;
	u8 *kbuf = NULL;
	struct gb_wnf_entry *e;
	NTSTATUS st = STATUS_SUCCESS;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;
	if (len > GB_WNF_MAX_DATA_SIZE)
		return STATUS_BUFFER_OVERFLOW;
	if (len > 0) {
		if (!buf_ptr)
			return STATUS_ACCESS_VIOLATION;
		kbuf = kmalloc(len, GFP_KERNEL);
		if (!kbuf)
			return STATUS_NO_MEMORY;
		if (copy_from_user(kbuf, (const void __user *)(uintptr_t)buf_ptr, len)) {
			kfree(kbuf);
			return STATUS_ACCESS_VIOLATION;
		}
	}

	scope_key = gb_wnf_scope_key(state_name, explicit_scope);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_get_or_create_locked(state_name, scope_key, GB_WNF_MAX_DATA_SIZE);
	if (!e) {
		st = STATUS_NO_MEMORY;
	} else if (check_stamp && e->change_stamp != match_stamp) {
		st = STATUS_UNSUCCESSFUL;
	} else {
		kfree(e->data);
		e->data = kbuf;
		kbuf = NULL;
		e->data_len = len;
		e->has_data = true;
		e->change_stamp++;
		if (e->change_stamp == 0)
			e->change_stamp = 1;
		gb_wnf_notify_entry_locked(e);
	}
	mutex_unlock(&gb_wnf_lock);
	kfree(kbuf);
	return st;
}

/* NtDeleteWnfStateData(PCWNF_STATE_NAME StateName, PVOID ExplicitScope) */
NTSTATUS gb_svc_NtDeleteWnfStateData(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 explicit_scope = a[1];
	u64 state_name = 0, scope_key;
	struct gb_wnf_entry *e;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	scope_key = gb_wnf_scope_key(state_name, explicit_scope);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(state_name, scope_key);
	if (e) {
		/* Match ExpWnfDeleteStateData: clear payload and stamp without notifying. */
		kfree(e->data);
		e->data = NULL;
		e->data_len = 0;
		e->has_data = false;
		e->change_stamp = 0;
	}
	mutex_unlock(&gb_wnf_lock);
	return STATUS_SUCCESS;
}

/*
 * NtQueryWnfStateNameInformation(PCWNF_STATE_NAME StateName,
 *                                WNF_STATE_NAME_INFORMATION InfoClass,
 *                                PVOID ExplicitScope, PVOID InfoBuffer,
 *                                ULONG InfoBufferSize)
 */
NTSTATUS gb_svc_NtQueryWnfStateNameInformation(const u64 *a)
{
	u64 name_ptr = a[0];
	u32 info_class = (u32)a[1];
	u64 explicit_scope = a[2];
	u64 buf_ptr = a[3];
	u32 buf_len = (u32)a[4];
	u64 state_name = 0, scope_key;
	u32 result = 0;
	struct gb_wnf_entry *e;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;
	if (buf_len < sizeof(u32))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!buf_ptr)
		return STATUS_ACCESS_VIOLATION;

	scope_key = gb_wnf_scope_key(state_name, explicit_scope);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(state_name, scope_key);
	switch (info_class) {
	case GB_WNF_INFO_EXIST:
		result = (e != NULL || gb_wnf_decode_lifetime(state_name) == GB_WNF_LIFETIME_WELLKNOWN)
			 ? 1U : 0U;
		break;
	case GB_WNF_INFO_SUBSCRIBERS:
		result = (e && !list_empty(&e->subs)) ? 1U : 0U;
		break;
	case GB_WNF_INFO_QUIESCENT:
		result = 1U;
		break;
	default:
		mutex_unlock(&gb_wnf_lock);
		return STATUS_INVALID_INFO_CLASS;
	}
	mutex_unlock(&gb_wnf_lock);

	return copy_to_user((void __user *)(uintptr_t)buf_ptr, &result, sizeof(result)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/*
 * NtSubscribeWnfStateChange(PCWNF_STATE_NAME StateName, WNF_CHANGE_STAMP ChangeStamp,
 *                           ULONG EventMask, PULONG64 SubscriptionId)
 */
NTSTATUS gb_svc_NtSubscribeWnfStateChange(const u64 *a)
{
	u64 name_ptr = a[0];
	u32 caller_stamp = (u32)a[1];
	u32 event_mask = (u32)a[2];
	u64 out_sub_ptr = a[3];
	u64 state_name = 0, scope_key, sub_id = 0;
	u32 tgid = (u32)task_tgid_vnr(current);
	struct gb_wnf_entry *e;
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	scope_key = gb_wnf_scope_key(state_name, 0);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_get_or_create_locked(state_name, scope_key, GB_WNF_MAX_DATA_SIZE);
	p = gb_wnf_proc_get_locked(tgid, true);
	if (!e || !p) {
		mutex_unlock(&gb_wnf_lock);
		return STATUS_NO_MEMORY;
	}

	/* Update existing subscription for this (process, state_name) if present. */
	list_for_each_entry(sub, &e->subs, entry_node) {
		if (sub->proc == p) {
			sub->event_mask = event_mask;
			sub_id = sub->subscription_id;
			if (e->has_data && e->change_stamp != caller_stamp) {
				sub->dirty = true;
				gb_wnf_signal_proc_locked(p);
			}
			mutex_unlock(&gb_wnf_lock);
			if (out_sub_ptr &&
			    copy_to_user((void __user *)(uintptr_t)out_sub_ptr, &sub_id,
					 sizeof(sub_id)))
				return STATUS_ACCESS_VIOLATION;
			return STATUS_SUCCESS;
		}
	}

	sub = kzalloc(sizeof(*sub), GFP_KERNEL);
	if (!sub) {
		mutex_unlock(&gb_wnf_lock);
		return STATUS_NO_MEMORY;
	}
	sub->owner_entry = e;
	sub->proc = p;
	sub->subscription_id = (u64)atomic64_inc_return(&gb_wnf_sub_id);
	sub->event_mask = event_mask;
	sub->last_delivered_stamp = caller_stamp;
	sub_id = sub->subscription_id;
	list_add_tail(&sub->entry_node, &e->subs);
	list_add_tail(&sub->proc_node, &p->subs);
	if (e->has_data && e->change_stamp != caller_stamp) {
		sub->dirty = true;
		gb_wnf_signal_proc_locked(p);
	}
	mutex_unlock(&gb_wnf_lock);

	if (out_sub_ptr &&
	    copy_to_user((void __user *)(uintptr_t)out_sub_ptr, &sub_id, sizeof(sub_id)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* NtUnsubscribeWnfStateChange(PCWNF_STATE_NAME StateName) */
NTSTATUS gb_svc_NtUnsubscribeWnfStateChange(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 state_name = 0, scope_key;
	u32 tgid = (u32)task_tgid_vnr(current);
	struct gb_wnf_entry *e;
	struct gb_wnf_sub *sub, *tmp;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	scope_key = gb_wnf_scope_key(state_name, 0);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(state_name, scope_key);
	if (e) {
		list_for_each_entry_safe(sub, tmp, &e->subs, entry_node) {
			if (sub->proc && sub->proc->tgid == tgid)
				gb_wnf_free_sub_locked(sub);
		}
	}
	mutex_unlock(&gb_wnf_lock);
	return STATUS_SUCCESS;
}

/* NtSetWnfProcessNotificationEvent(HANDLE NotificationEvent) */
NTSTATUS gb_svc_NtSetWnfProcessNotificationEvent(const u64 *a)
{
	HANDLE ev_h = (HANDLE)(uintptr_t)a[0];
	PVOID ev_obj = NULL, old_ev = NULL;
	u32 tgid = (u32)task_tgid_vnr(current);
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;
	bool any_dirty = false;
	NTSTATUS st;

	if (ev_h) {
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &ev_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}

	mutex_lock(&gb_wnf_lock);
	p = gb_wnf_proc_get_locked(tgid, ev_obj != NULL);
	if (p) {
		old_ev = p->notify_event;
		p->notify_event = ev_obj;
		ev_obj = NULL;
		if (p->notify_event) {
			list_for_each_entry(sub, &p->subs, proc_node) {
				if (sub->dirty) {
					any_dirty = true;
					break;
				}
			}
			if (any_dirty)
				gb_wnf_signal_proc_locked(p);
		}
	}
	mutex_unlock(&gb_wnf_lock);

	if (ev_obj)
		gb_ob_dereference(ev_obj);
	if (old_ev)
		gb_ob_dereference(old_ev);
	return STATUS_SUCCESS;
}

/*
 * NtGetCompleteWnfStateSubscription(PCWNF_STATE_NAME OldStateName,
 *                                   PULONG64 OldSubId, ULONG OldMask, ULONG OldStatus,
 *                                   PWNF_DELIVERY_DESCRIPTOR NewDesc, ULONG DescSize)
 */
NTSTATUS gb_svc_NtGetCompleteWnfStateSubscription(const u64 *a)
{
	u64 desc_ptr = a[4];
	u32 desc_size = (u32)a[5];
	u32 tgid = (u32)task_tgid_vnr(current);
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;
	struct gb_wnf_delivery_desc_u desc;
	u8 *payload = NULL;
	u32 payload_len = 0;
	bool found = false, too_small = false;
	NTSTATUS st = STATUS_SUCCESS;

	if (!desc_ptr || desc_size < sizeof(desc))
		return STATUS_BUFFER_TOO_SMALL;

	memset(&desc, 0, sizeof(desc));
	mutex_lock(&gb_wnf_lock);
	p = gb_wnf_proc_get_locked(tgid, false);
	if (p) {
		list_for_each_entry(sub, &p->subs, proc_node) {
			if (sub->dirty && sub->owner_entry) {
				struct gb_wnf_entry *e = sub->owner_entry;
				u32 needed = (u32)sizeof(desc) + e->data_len;

				desc.subscription_id = sub->subscription_id;
				desc.state_name = e->state_name;
				desc.change_stamp = e->change_stamp;
				desc.state_data_size = e->data_len;
				desc.event_mask = 1U; /* WNF_STATE_DATA_CHANGED */
				if (e->has_type_id)
					memcpy(desc.type_id, e->type_id, sizeof(desc.type_id));
				desc.state_data_offset = (u32)sizeof(desc);
				found = true;

				if (desc_size < needed) {
					too_small = true;
				} else {
					if (e->data_len > 0 && e->data) {
						payload = kmemdup(e->data, e->data_len, GFP_KERNEL);
						if (!payload) {
							st = STATUS_NO_MEMORY;
							break;
						}
						payload_len = e->data_len;
					}
					sub->dirty = false;
					sub->last_delivered_stamp = e->change_stamp;
				}
				break;
			}
		}
	}
	mutex_unlock(&gb_wnf_lock);

	if (st == STATUS_NO_MEMORY)
		return st;
	if (!found)
		return STATUS_NO_MORE_ENTRIES;
	if (copy_to_user((void __user *)(uintptr_t)desc_ptr, &desc, sizeof(desc))) {
		kfree(payload);
		return STATUS_ACCESS_VIOLATION;
	}
	if (too_small)
		return STATUS_BUFFER_TOO_SMALL;
	if (payload && payload_len > 0) {
		if (copy_to_user((void __user *)(uintptr_t)(desc_ptr + sizeof(desc)),
				 payload, payload_len))
			st = STATUS_ACCESS_VIOLATION;
	}
	kfree(payload);
	return st;
}

/* ---- Module init / exit ---- */

int gb_wnf_init(void)
{
	return 0;
}

void gb_wnf_exit(void)
{
	struct gb_wnf_entry *e;
	struct hlist_node *tmp;
	struct gb_wnf_proc *p, *ptmp;
	struct gb_wnf_sub *sub, *stmp;
	int bkt;

	mutex_lock(&gb_wnf_lock);
	hash_for_each_safe(gb_wnf_table, bkt, tmp, e, hnode) {
		list_for_each_entry_safe(sub, stmp, &e->subs, entry_node)
			gb_wnf_free_sub_locked(sub);
		hash_del(&e->hnode);
		kfree(e->data);
		kfree(e);
	}
	list_for_each_entry_safe(p, ptmp, &gb_wnf_procs, node) {
		list_del(&p->node);
		if (p->notify_event)
			gb_ob_dereference(p->notify_event);
		kfree(p);
	}
	mutex_unlock(&gb_wnf_lock);
}
