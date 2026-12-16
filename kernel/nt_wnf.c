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
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/atomic.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/uaccess.h>

#include "nt_wnf.h"
#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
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
#define GB_WNF_SCOPE_PROCESS      3U
#define GB_WNF_SCOPE_MACHINE      4U
#define GB_WNF_SCOPE_PHYSICAL     5U

#define GB_WNF_INFO_EXIST         0U
#define GB_WNF_INFO_SUBSCRIBERS   1U
#define GB_WNF_INFO_QUIESCENT     2U

#define GB_WNF_MAX_DATA_SIZE      4096U
#define GB_WNF_HASH_BITS          8
#define GB_WNF_QUERY              1U
#define GB_WNF_UPDATE             2U
#define GB_WNF_DELETE             0x10000U
#define GB_SE_CREATE_PERMANENT_PRIVILEGE 16ULL

static const struct gb_generic_mapping gb_wnf_access_map = {
	.generic_read = GB_WNF_QUERY,
	.generic_write = GB_WNF_UPDATE,
	.generic_all = GB_WNF_QUERY | GB_WNF_UPDATE | GB_WNF_DELETE,
};

/* https://ntdoc.m417z.com/wnf_delivery_descriptor */
struct gb_wnf_delivery_desc_u {
	u64 subscription_id;
	u64 state_name;
	u32 change_stamp;
	u32 state_data_size;
	u32 event_mask;
	u8  type_id[16];
	u32 state_data_offset;
};
static_assert(sizeof(struct gb_wnf_delivery_desc_u) == 48);

struct gb_wnf_sub {
	struct list_head entry_node; /* in gb_wnf_entry.subs */
	struct list_head proc_node;  /* in gb_wnf_proc.subs */
	struct gb_wnf_entry *owner_entry;
	struct gb_wnf_proc *proc;
	u64 subscription_id;
	u32 event_mask;
	u32 pending_stamp;
	bool dirty;
};

struct gb_wnf_sd_ref {
	refcount_t refs;
	struct gb_se_captured_sd *sd;
};

static struct gb_wnf_sd_ref *gb_wnf_sd_ref_new(struct gb_se_captured_sd *sd)
{
	struct gb_wnf_sd_ref *r = kmalloc(sizeof(*r), GFP_KERNEL_ACCOUNT);

	if (!r)
		return NULL;
	refcount_set(&r->refs, 1);
	r->sd = sd;
	return r;
}

static struct gb_wnf_sd_ref *gb_wnf_sd_ref_get(struct gb_wnf_sd_ref *r)
{
	if (r)
		refcount_inc(&r->refs);
	return r;
}

static void gb_wnf_sd_ref_put(struct gb_wnf_sd_ref *r)
{
	if (r && refcount_dec_and_test(&r->refs)) {
		gb_se_release_state_sd(r->sd);
		kfree(r);
	}
}

struct gb_wnf_scope_target {
	u64 key;
	u8 user_sid[68];
	u8 user_sid_len;
	struct pid *proc_owner;
	u64 proc_exec_id;
	PEPROCESS proc_obj;
	bool has_proc_target;
};

struct gb_wnf_entry {
	struct hlist_node hnode;
	struct gb_wnf_sd_ref *security;
	struct gb_wnf_proc *creator;
	struct list_head owner_node;
	u8 user_sid[68];
	u8 user_sid_len;
	struct pid *producer_scope;
	u64 producer_exec;
	const struct gb_wnf_source_ops *source_ops;
	bool source_ready;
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
	struct pid *owner;
	u64 exec_id;
	PVOID notify_event; /* referenced kernel Event object, or NULL */
	struct list_head subs;
	struct list_head owned;
};

static DEFINE_MUTEX(gb_wnf_lock);
static DEFINE_HASHTABLE(gb_wnf_table, GB_WNF_HASH_BITS);
static LIST_HEAD(gb_wnf_procs);
static atomic64_t gb_wnf_seq = ATOMIC64_INIT(1);
static atomic64_t gb_wnf_sub_id = ATOMIC64_INIT(1);

/* Pin fixed-size output before publishing a name or subscription. This
 * covers split-page writes without holding the WNF mutex over user faults.
 * Only this syscall retains the pins. Release with NULL on failure. */
bool gb_wnf_pin_output(struct gb_wnf_output *out, u64 address, unsigned int size)
{
	unsigned int count;
	long n;

	if (!address || !size || size > PAGE_SIZE || !access_ok(u64_to_user_ptr(address), size))
		return false;
	out->offset = offset_in_page(address);
	count = DIV_ROUND_UP(out->offset + size, PAGE_SIZE);
	n = pin_user_pages_fast(address & PAGE_MASK, count, FOLL_WRITE, out->pages);
	if (n != count) {
		if (n > 0)
			unpin_user_pages(out->pages, n);
		return false;
	}
	out->count = count;
	out->size = size;
	return true;
}

void gb_wnf_release_output(struct gb_wnf_output *out, const void *data)
{
	unsigned int first;

	if (!out->count)
		return;
	if (data) {
		first = min_t(unsigned int, out->size, PAGE_SIZE - out->offset);
		memcpy_to_page(out->pages[0], out->offset, data, first);
		if (out->size > first)
			memcpy_to_page(out->pages[1], 0, (const char *)data + first, out->size - first);
	}
	unpin_user_pages_dirty_lock(out->pages, out->count, !!data);
}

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

static size_t gb_wnf_current_sid(u8 *sid, size_t cap)
{
	struct gb_se_subject_context ctx;
	size_t len;

	gb_se_capture_subject_context(&ctx);
	len = gb_se_copy_token_user_sid(ctx.client_token ? ctx.client_token : ctx.primary_token,
					sid, cap);
	gb_se_release_subject_context(&ctx);
	return len <= cap ? len : 0;
}

static void gb_wnf_scope_release(struct gb_wnf_scope_target *t)
{
	if (!t)
		return;
	put_pid(t->proc_owner);
	t->proc_owner = NULL;
	if (t->proc_obj) {
		gb_ob_dereference(t->proc_obj);
		t->proc_obj = NULL;
	}
}

static void gb_wnf_scope_default(u64 state_name, struct gb_wnf_scope_target *t)
{
	u32 scope = gb_wnf_decode_scope(state_name);

	memset(t, 0, sizeof(*t));
	t->key = gb_wnf_scope_key(state_name, 0);
	if (scope == GB_WNF_SCOPE_USER) {
		t->user_sid_len = (u8)gb_wnf_current_sid(t->user_sid, sizeof(t->user_sid));
	} else if (scope == GB_WNF_SCOPE_PROCESS) {
		t->proc_owner = get_pid(task_tgid(current));
		t->proc_exec_id = READ_ONCE(current->self_exec_id);
		t->has_proc_target = true;
	}
}

/* Resolve an optional ExplicitScope pointer for Session, User, or Process scope.
 * https://ntdoc.m417z.com/wnf_data_scope */
static NTSTATUS gb_wnf_user_scope(u64 name, u64 selector, struct gb_wnf_scope_target *t)
{
	u32 scope = gb_wnf_decode_scope(name);
	u32 session;
	u8 hdr[8];
	size_t sid_len;
	HANDLE handle = (HANDLE)(uintptr_t)selector;
	PVOID target;
	struct task_struct *task;
	NTSTATUS st;

	gb_wnf_scope_default(name, t);
	if (!selector)
		return STATUS_SUCCESS;
	switch (scope) {
	case GB_WNF_SCOPE_SESSION:
		if (copy_from_user(&session, u64_to_user_ptr(selector), sizeof(session)))
			return STATUS_ACCESS_VIOLATION;
		t->key = (u64)session;
		return STATUS_SUCCESS;
	case GB_WNF_SCOPE_USER:
		if (copy_from_user(hdr, u64_to_user_ptr(selector), sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		if (hdr[0] != 1U || hdr[1] > 15U)
			return STATUS_INVALID_SID;
		sid_len = 8U + (size_t)hdr[1] * 4U;
		if (sid_len > sizeof(t->user_sid))
			return STATUS_INVALID_SID;
		if (copy_from_user(t->user_sid, u64_to_user_ptr(selector), sid_len))
			return STATUS_ACCESS_VIOLATION;
		t->user_sid_len = (u8)sid_len;
		t->key = 0ULL;
		return STATUS_SUCCESS;
	case GB_WNF_SCOPE_PROCESS:
		if (selector == U64_MAX) /* NtCurrentProcess */
			return STATUS_SUCCESS;
		if (gb_ob_is_kernel_handle(handle)) {
			gb_wnf_scope_release(t);
			return STATUS_INVALID_HANDLE;
		}
		{
			ACCESS_MASK granted = 0;

			/* PROCESS_QUERY_INFORMATION (0x0400) implies QUERY_LIMITED (0x1000). */
			st = gb_ob_reference_by_handle(handle, gb_ps_process_type, &target, &granted);
			if (NT_SUCCESS(st) && !(granted & (0x0400U | 0x1000U))) {
				gb_ob_dereference(target);
				target = NULL;
				st = STATUS_ACCESS_DENIED;
			}
		}
		if (!NT_SUCCESS(st)) {
			gb_wnf_scope_release(t);
			return st;
		}
		if (gb_ps_signaled(target)) {
			gb_ob_dereference(target);
			gb_wnf_scope_release(t);
			return STATUS_PROCESS_IS_TERMINATING;
		}
		put_pid(t->proc_owner);
		t->proc_owner = NULL;
		t->proc_exec_id = 0;
		t->has_proc_target = false;
		t->key = (u64)(uintptr_t)gb_ps_process_id(target);
		task = gb_ps_get_task(target);
		if (task) {
			t->proc_owner = get_pid(task_tgid(task));
			t->proc_exec_id = READ_ONCE(task->self_exec_id);
			t->has_proc_target = true;
			put_task_struct(task);
		}
		t->proc_obj = target;
		return STATUS_SUCCESS;
	default:
		gb_wnf_scope_release(t);
		return STATUS_INVALID_PARAMETER;
	}
}

static u32 gb_wnf_hash_key(u64 state_name, u64 scope_key)
{
	return (u32)(state_name ^ (state_name >> 32) ^ (scope_key * 2654435761ULL));
}

static struct gb_wnf_entry *gb_wnf_find_locked(u64 state_name,
					       const struct gb_wnf_scope_target *t)
{
	struct gb_wnf_entry *e;
	u64 scope_key = t->key;
	u32 h = gb_wnf_hash_key(state_name, scope_key);

	hash_for_each_possible(gb_wnf_table, e, hnode, h) {
		if (e->state_name != state_name || e->scope_key != scope_key)
			continue;
		/* The CID can be reused before asynchronous Ps teardown, or
		 * overlap another PID namespace. Match the image generation too.
		 * File-backed sources have a separate producer check on user entry. */
		if (e->creator && gb_wnf_decode_scope(state_name) == GB_WNF_SCOPE_PROCESS &&
		    t->has_proc_target &&
		    (e->creator->owner != t->proc_owner ||
		     e->creator->exec_id != t->proc_exec_id))
			continue;
		if (e->user_sid_len) {
			if (!t->user_sid_len || t->user_sid_len != e->user_sid_len ||
			    memcmp(t->user_sid, e->user_sid, e->user_sid_len))
				continue;
		}
		return e;
	}
	return NULL;
}

static struct gb_wnf_entry *gb_wnf_find_source_locked(u64 state_name, u64 scope_key)
{
	struct gb_wnf_entry *e;
	u32 h = gb_wnf_hash_key(state_name, scope_key);

	hash_for_each_possible(gb_wnf_table, e, hnode, h) {
		if (e->state_name == state_name && e->scope_key == scope_key && e->producer_scope)
			return e;
	}
	return NULL;
}

/* Locate an existing user-created sibling entry for state_name so cross-scope
 * explicit selectors can materialize their per-scope instance under the same SD. */
static struct gb_wnf_entry *gb_wnf_find_template_locked(u64 state_name)
{
	struct gb_wnf_entry *e;
	int bkt;

	hash_for_each(gb_wnf_table, bkt, e, hnode) {
		if (e->state_name == state_name && e->security && !e->producer_scope)
			return e;
	}
	return NULL;
}

static struct gb_wnf_entry *gb_wnf_get_or_create_locked(u64 state_name,
							const struct gb_wnf_scope_target *t,
							u32 max_size)
{
	struct gb_wnf_entry *e = gb_wnf_find_locked(state_name, t);

	if (e)
		return e;
	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e)
		return NULL;
	if (gb_wnf_decode_scope(state_name) == GB_WNF_SCOPE_USER) {
		if (!t->user_sid_len) {
			kfree(e);
			return NULL;
		}
		memcpy(e->user_sid, t->user_sid, t->user_sid_len);
		e->user_sid_len = t->user_sid_len;
	}
	e->state_name = state_name;
	e->scope_key = t->key;
	e->max_size = max_size;
	INIT_LIST_HEAD(&e->subs);
	INIT_LIST_HEAD(&e->owner_node);
	hash_add(gb_wnf_table, &e->hnode, gb_wnf_hash_key(state_name, t->key));
	return e;
}

static struct gb_wnf_entry *gb_wnf_user_entry_locked(u64 name,
						     const struct gb_wnf_scope_target *t)
{
	struct gb_wnf_entry *e = gb_wnf_find_locked(name, t);

	if (e && e->producer_scope &&
	    (!t->has_proc_target ||
	     e->producer_scope != t->proc_owner ||
	     e->producer_exec != t->proc_exec_id))
		return NULL;
	return e;
}

static NTSTATUS gb_wnf_access_locked(const struct gb_wnf_entry *e, u32 access)
{
	if (!e)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (access == GB_WNF_DELETE &&
	    gb_wnf_decode_lifetime(e->state_name) == GB_WNF_LIFETIME_WELLKNOWN)
		return STATUS_ACCESS_DENIED;
	if (e->security && e->security->sd)
		return gb_se_check_state_sd(e->security->sd, access, &gb_wnf_access_map);
	/* A kernel producer owns its source. */
	return access == GB_WNF_QUERY ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

static struct gb_wnf_proc *gb_wnf_proc_get_for_locked(struct pid *owner, u64 exec_id, bool create);
static struct gb_wnf_proc *gb_wnf_proc_get_locked(bool create);

/* Resolving a provisioned name requires a trusted descriptor. It does not
 * create data, choose a TypeId or infer rights from the publisher image. */
static NTSTATUS gb_wnf_open_locked(u64 name, const struct gb_wnf_scope_target *t,
				   u32 access, struct gb_wnf_entry **out)
{
	struct gb_wnf_entry *e = gb_wnf_user_entry_locked(name, t);
	u32 lifetime = gb_wnf_decode_lifetime(name);
	u32 scope = gb_wnf_decode_scope(name);
	NTSTATUS st;

	*out = e;
	if (!e && lifetime == GB_WNF_LIFETIME_WELLKNOWN &&
	    ((name ^ GB_WNF_STATE_KEY) & 15) == GB_WNF_VERSION &&
	    scope <= GB_WNF_SCOPE_PHYSICAL) {
		struct gb_se_captured_sd *security;
		struct gb_wnf_sd_ref *sd_ref;
		struct gb_wnf_proc *owner = NULL;

		st = gb_cm_notification_sd(name, &security);
		if (!NT_SUCCESS(st))
			return st;
		sd_ref = gb_wnf_sd_ref_new(security);
		if (!sd_ref) {
			gb_se_release_state_sd(security);
			return STATUS_NO_MEMORY;
		}
		if (scope == GB_WNF_SCOPE_PROCESS) {
			PEPROCESS ep = t->proc_obj ? t->proc_obj : gb_ps_current_process();

			if (!gb_ps_mark_wnf_active(ep)) {
				gb_wnf_sd_ref_put(sd_ref);
				return STATUS_PROCESS_IS_TERMINATING;
			}
			if (t->has_proc_target && t->proc_owner)
				owner = gb_wnf_proc_get_for_locked(t->proc_owner,
								   t->proc_exec_id, true);
			else
				owner = gb_wnf_proc_get_locked(true);
			if (!owner) {
				gb_wnf_sd_ref_put(sd_ref);
				return STATUS_NO_MEMORY;
			}
		}
		e = gb_wnf_get_or_create_locked(name, t, GB_WNF_MAX_DATA_SIZE);
		if (!e) {
			gb_wnf_sd_ref_put(sd_ref);
			return STATUS_NO_MEMORY;
		}
		e->security = sd_ref;
		if (owner) {
			e->creator = owner;
			list_add_tail(&e->owner_node, &owner->owned);
		}
		*out = e;
	} else if (!e && (scope == GB_WNF_SCOPE_SESSION || scope == GB_WNF_SCOPE_USER)) {
		struct gb_wnf_entry *tmpl = gb_wnf_find_template_locked(name);

		if (tmpl) {
			st = gb_wnf_access_locked(tmpl, access);
			if (!NT_SUCCESS(st))
				return st;
			e = gb_wnf_get_or_create_locked(name, t, tmpl->max_size);
			if (!e)
				return STATUS_NO_MEMORY;
			e->security = gb_wnf_sd_ref_get(tmpl->security);
			if (tmpl->has_type_id) {
				memcpy(e->type_id, tmpl->type_id, sizeof(e->type_id));
				e->has_type_id = true;
			}
			if (tmpl->creator) {
				e->creator = tmpl->creator;
				list_add_tail(&e->owner_node, &tmpl->creator->owned);
			}
			*out = e;
			return STATUS_SUCCESS;
		}
	}
	return gb_wnf_access_locked(e, access);
}

static struct gb_wnf_proc *gb_wnf_proc_get_for_locked(struct pid *owner, u64 exec_id, bool create)
{
	struct gb_wnf_proc *p;

	list_for_each_entry(p, &gb_wnf_procs, node) {
		if (p->owner == owner && p->exec_id == exec_id)
			return p;
	}
	if (!create)
		return NULL;
	p = kzalloc(sizeof(*p), GFP_KERNEL_ACCOUNT);
	if (!p)
		return NULL;
	p->owner = get_pid(owner);
	p->exec_id = exec_id;
	INIT_LIST_HEAD(&p->subs);
	INIT_LIST_HEAD(&p->owned);
	list_add_tail(&p->node, &gb_wnf_procs);
	return p;
}

static struct gb_wnf_proc *gb_wnf_proc_get_locked(bool create)
{
	return gb_wnf_proc_get_for_locked(task_tgid(current), READ_ONCE(current->self_exec_id),
					  create);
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
		if (!(sub->event_mask & 1))
			continue;
		sub->dirty = true;
		if (!sub->pending_stamp)
			gb_wnf_signal_proc_locked(sub->proc);
	}
}

static void gb_wnf_free_sub_locked(struct gb_wnf_sub *sub)
{
	list_del(&sub->entry_node);
	list_del(&sub->proc_node);
	kfree(sub);
}

static void gb_wnf_free_entry_locked(struct gb_wnf_entry *e)
{
	struct gb_wnf_sub *sub, *tmp;

	list_for_each_entry_safe(sub, tmp, &e->subs, entry_node)
		gb_wnf_free_sub_locked(sub);
	hash_del(&e->hnode);
	list_del(&e->owner_node);
	gb_wnf_sd_ref_put(e->security);
	put_pid(e->producer_scope);
	kfree_sensitive(e->data);
	kfree(e);
}

static void gb_wnf_release_unused_locked(struct gb_wnf_entry *e)
{
	/* An implicit system subscription has no storage once the last
	 * listener leaves. Real user state and kernel sources have owners. */
	if (e && !e->security && !e->producer_scope && !e->has_data && list_empty(&e->subs))
		gb_wnf_free_entry_locked(e);
}

static void gb_wnf_drop_listener_locked(struct gb_wnf_sub *sub)
{
	struct gb_wnf_entry *e = sub->owner_entry;

	gb_wnf_free_sub_locked(sub);
	gb_wnf_release_unused_locked(e);
}

static void gb_wnf_free_proc_locked(struct gb_wnf_proc *p)
{
	struct gb_wnf_sub *sub, *tmp;
	struct gb_wnf_entry *e, *next;

	/* Removing a name can remove subscriptions from this process and peers. */
	list_for_each_entry_safe(e, next, &p->owned, owner_node)
		gb_wnf_free_entry_locked(e);
	list_for_each_entry_safe(sub, tmp, &p->subs, proc_node)
		gb_wnf_drop_listener_locked(sub);
	list_del(&p->node);
	if (p->notify_event)
		gb_ob_dereference(p->notify_event);
	put_pid(p->owner);
	kfree(p);
}

void gb_wnf_process_exit(struct pid *owner, u64 exec_id)
{
	struct gb_wnf_proc *p, *tmp;

	mutex_lock(&gb_wnf_lock);
	list_for_each_entry_safe(p, tmp, &gb_wnf_procs, node)
		if (p->owner == owner && p->exec_id == exec_id)
			gb_wnf_free_proc_locked(p);
	mutex_unlock(&gb_wnf_lock);
}

/* Kernel producers own temporary names. Process subscribers may read or
 * subscribe to the signal but may neither synthesize nor delete it.
 * https://ntdoc.m417z.com/wnf_data_scope */
NTSTATUS gb_wnf_source_create(struct gb_wnf_source *source, u32 capacity,
			      const struct gb_wnf_source_ops *ops)
{
	struct gb_wnf_entry *e;
	struct gb_wnf_scope_target target;
	u64 name;
	u8 *data;

	if (!capacity || capacity > GB_WNF_MAX_DATA_SIZE || !ops || !ops->peek || !ops->consume)
		return STATUS_INVALID_PARAMETER;
	data = kmalloc(capacity, GFP_KERNEL_ACCOUNT);
	if (!data)
		return STATUS_NO_MEMORY;
	name = gb_wnf_encode_name(GB_WNF_LIFETIME_TEMPORARY, GB_WNF_SCOPE_PROCESS,
				  false, atomic64_inc_return(&gb_wnf_seq));
	gb_wnf_scope_default(name, &target);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_get_or_create_locked(name, &target, capacity);
	if (e) {
		e->producer_scope = get_pid(task_tgid(current));
		e->producer_exec = READ_ONCE(current->self_exec_id);
		e->data = data;
		e->source_ops = ops;
		source->name = name;
		source->scope = target.key;
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	if (!e)
		kfree(data);
	return e ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}

static bool gb_wnf_source_load_locked(struct gb_wnf_entry *e, struct gb_wnf_proc *skip_proc)
{
	struct gb_wnf_sub *sub;
	u32 len = 0, stamp = 0;

	if (!e || !e->source_ops || e->source_ready)
		return false;
	if (!e->source_ops->peek(e->state_name, e->data, e->max_size, &len, &stamp))
		return false;
	if (len > e->max_size)
		return false;
	e->data_len = len;
	e->change_stamp = stamp;
	e->source_ready = true;
	e->has_data = true;
	list_for_each_entry(sub, &e->subs, entry_node) {
		if (!(sub->event_mask & 1))
			continue;
		sub->dirty = true;
		if (!sub->pending_stamp && sub->proc != skip_proc)
			gb_wnf_signal_proc_locked(sub->proc);
	}
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[cmnotify]: WNF stamp=%u bytes=%u subscribed=%d\n",
				    stamp, len, !list_empty(&e->subs));
	return true;
}

void gb_wnf_source_publish(const struct gb_wnf_source *source)
{
	struct gb_wnf_entry *e;

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_source_locked(source->name, source->scope);
	gb_wnf_source_load_locked(e, NULL);
	mutex_unlock(&gb_wnf_lock);
}

/* An acknowledgement retires a publication, leaving any backing driver
 * queue to the driver. A failed copy or STATUS_RETRY keeps the same stamp.
 * Immediately peek any pending follow-up record so a combined ACK+Get syscall
 * delivers it without waiting for an asynchronous workqueue turn. */
static bool gb_wnf_consume_locked(struct gb_wnf_entry *e, u32 stamp,
				  struct gb_wnf_proc *skip_proc)
{
	struct gb_wnf_sub *sub;

	if (!e->source_ready || stamp != e->change_stamp ||
	    !e->source_ops->consume(e->state_name, stamp))
		return false;
	e->source_ready = false;
	list_for_each_entry(sub, &e->subs, entry_node)
		sub->dirty = false;
	gb_wnf_source_load_locked(e, skip_proc);
	return true;
}

/* A direct reader drained the driver queue. Withdraw an undelivered
 * notification only if the stamp still matches. A callback already in
 * progress acknowledges its own delivery. Never replace data under an
 * existing stamp with a later record from the queue. */
void gb_wnf_source_clear(const struct gb_wnf_source *source, u32 stamp)
{
	struct gb_wnf_entry *e;
	struct gb_wnf_sub *sub;

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_source_locked(source->name, source->scope);
	if (!e || !e->source_ops)
		goto out;
	list_for_each_entry(sub, &e->subs, entry_node)
		if (sub->pending_stamp)
			goto out;
	gb_wnf_consume_locked(e, stamp, NULL);
out:
	mutex_unlock(&gb_wnf_lock);
}

void gb_wnf_source_delete(struct gb_wnf_source *source)
{
	struct gb_wnf_entry *e;

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_source_locked(source->name, source->scope);
	if (e && e->producer_scope)
		gb_wnf_free_entry_locked(e);
	source->name = 0;
	mutex_unlock(&gb_wnf_lock);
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
	u32 lifetime = a[1], scope = a[2], max_size = a[5];
	bool persist = (u8)a[3] != 0;
	struct gb_wnf_output output = {};
	struct gb_se_captured_sd *security;
	struct gb_wnf_sd_ref *sd_ref = NULL;
	struct gb_wnf_proc *creator = NULL;
	struct gb_wnf_entry *e;
	struct gb_wnf_scope_target target;
	u64 encoded;
	u8 type_id[16];
	NTSTATUS st;

	/* https://ntdoc.m417z.com/ntcreatewnfstatename */
	if (!a[0] || !a[6] || !lifetime || lifetime > GB_WNF_LIFETIME_TEMPORARY ||
	    scope >= GB_WNF_SCOPE_PHYSICAL || max_size > GB_WNF_MAX_DATA_SIZE ||
	    (lifetime == GB_WNF_LIFETIME_TEMPORARY && scope == GB_WNF_SCOPE_PROCESS) ||
	    (persist && (lifetime != GB_WNF_LIFETIME_PERMANENT ||
	     (scope != GB_WNF_SCOPE_SYSTEM && scope != GB_WNF_SCOPE_MACHINE))))
		return STATUS_INVALID_PARAMETER;
	if (lifetime != GB_WNF_LIFETIME_TEMPORARY &&
	    !gb_se_single_privilege_check(GB_SE_CREATE_PERMANENT_PRIVILEGE, UserMode))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (a[4] && copy_from_user(type_id, u64_to_user_ptr(a[4]), sizeof(type_id)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_se_capture_state_sd(a[6], &security);
	if (!NT_SUCCESS(st))
		return st;
	sd_ref = gb_wnf_sd_ref_new(security);
	if (!sd_ref) {
		gb_se_release_state_sd(security);
		return STATUS_NO_MEMORY;
	}
	if (!gb_wnf_pin_output(&output, a[0], sizeof(encoded))) {
		gb_wnf_sd_ref_put(sd_ref);
		return STATUS_ACCESS_VIOLATION;
	}
	encoded = gb_wnf_encode_name(lifetime, scope, false, atomic64_inc_return(&gb_wnf_seq));
	gb_wnf_scope_default(encoded, &target);
	mutex_lock(&gb_wnf_lock);
	if (!gb_ps_mark_wnf_active(gb_ps_current_process())) {
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	if (lifetime == GB_WNF_LIFETIME_TEMPORARY || scope == GB_WNF_SCOPE_PROCESS) {
		creator = gb_wnf_proc_get_locked(true);
		if (!creator) {
			st = STATUS_NO_MEMORY;
			goto out;
		}
	}
	e = gb_wnf_get_or_create_locked(encoded, &target, max_size);
	if (!e) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	e->security = sd_ref;
	sd_ref = NULL;
	if (creator) {
		e->creator = creator;
		list_add_tail(&e->owner_node, &creator->owned);
	}
	if (a[4]) {
		memcpy(e->type_id, type_id, sizeof(type_id));
		e->has_type_id = true;
	}
out:
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	gb_wnf_release_output(&output, NT_SUCCESS(st) ? &encoded : NULL);
	gb_wnf_sd_ref_put(sd_ref);
	return st;
}

/* NtDeleteWnfStateName(PCWNF_STATE_NAME StateName) */
NTSTATUS gb_svc_NtDeleteWnfStateName(const u64 *a)
{
	u64 name;
	struct gb_wnf_scope_target target;
	struct gb_wnf_entry *e;
	NTSTATUS st;

	if (!a[0])
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&name, u64_to_user_ptr(a[0]), sizeof(name)))
		return STATUS_ACCESS_VIOLATION;
	gb_wnf_scope_default(name, &target);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_user_entry_locked(name, &target);
	if (!e)
		e = gb_wnf_find_template_locked(name);
	st = gb_wnf_access_locked(e, GB_WNF_DELETE);
	if (NT_SUCCESS(st) && e->creator && e->creator != gb_wnf_proc_get_locked(false))
		st = STATUS_ACCESS_DENIED;
	if (NT_SUCCESS(st)) {
		struct gb_wnf_entry *it;
		struct hlist_node *tmp;
		int bkt;

		hash_for_each_safe(gb_wnf_table, bkt, tmp, it, hnode) {
			if (it->state_name == name && !it->producer_scope)
				gb_wnf_free_entry_locked(it);
		}
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	return st;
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
	u64 state_name = 0;
	struct gb_wnf_scope_target target;
	u32 caller_cap = 0, out_stamp = 0, out_len = 0;
	u8 type_id[16];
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

	if (a[1] && copy_from_user(type_id, u64_to_user_ptr(a[1]), sizeof(type_id)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_wnf_user_scope(state_name, explicit_scope, &target);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&gb_wnf_lock);
	st = gb_wnf_open_locked(state_name, &target, GB_WNF_QUERY, &e);
	if (NT_SUCCESS(st) && a[1] && e->has_type_id &&
	    memcmp(type_id, e->type_id, sizeof(type_id)))
		st = STATUS_OBJECT_TYPE_MISMATCH;
	if (NT_SUCCESS(st) && e->has_data) {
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
	if (unlikely(gb_trace_session) && (!NT_SUCCESS(st) || (e && e->producer_scope)))
		pr_info_ratelimited("glassbone[wnf]: query lifetime=%u scope=%u explicit=%d caller_type=%d declared=%d data=%d stamp=%u len=%u status=%08x\n",
				    gb_wnf_decode_lifetime(state_name), gb_wnf_decode_scope(state_name),
				    !!explicit_scope, !!a[1], e && e->has_type_id, e && e->has_data,
				    out_stamp, out_len, (u32)st);
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);

	if (!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL)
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
	u64 name;
	struct gb_wnf_scope_target target;
	u32 caller_cap = buf_size ? *buf_size : 0;
	u32 out_stamp = 0, out_len = 0;
	struct gb_wnf_entry *e;
	NTSTATUS st = STATUS_SUCCESS;

	if (!state_name)
		return STATUS_INVALID_PARAMETER;
	name = *state_name;
	gb_wnf_scope_default(name, &target);
	if (explicit_scope) {
		target.key = gb_wnf_scope_key(name, explicit_scope);
		target.has_proc_target = false;
	}

	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_find_locked(name, &target);
	if (e && e->has_data) {
		out_stamp = e->change_stamp;
		out_len = e->data_len;
		if (buf && caller_cap >= out_len && out_len > 0)
			memcpy(buf, e->data, out_len);
		else if (out_len > 0 && (!buf || caller_cap < out_len))
			st = STATUS_BUFFER_TOO_SMALL;
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);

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
	u64 state_name = 0;
	struct gb_wnf_scope_target target;
	u8 type_id[16];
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
	if (a[3] && copy_from_user(type_id, u64_to_user_ptr(a[3]), sizeof(type_id)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_wnf_user_scope(state_name, explicit_scope, &target);
	if (!NT_SUCCESS(st))
		return st;
	if (len > 0) {
		if (!buf_ptr) {
			gb_wnf_scope_release(&target);
			return STATUS_ACCESS_VIOLATION;
		}
		kbuf = kmalloc(len, GFP_KERNEL_ACCOUNT);
		if (!kbuf) {
			gb_wnf_scope_release(&target);
			return STATUS_NO_MEMORY;
		}
		if (copy_from_user(kbuf, (const void __user *)(uintptr_t)buf_ptr, len)) {
			kfree(kbuf);
			gb_wnf_scope_release(&target);
			return STATUS_ACCESS_VIOLATION;
		}
	}

	mutex_lock(&gb_wnf_lock);
	st = gb_wnf_open_locked(state_name, &target, GB_WNF_UPDATE, &e);
	if (!NT_SUCCESS(st))
		goto out;
	if (a[3] && e->has_type_id && memcmp(type_id, e->type_id, sizeof(type_id))) {
		st = STATUS_OBJECT_TYPE_MISMATCH;
	} else if (len > e->max_size) {
		st = STATUS_BUFFER_OVERFLOW;
	} else if (check_stamp && e->change_stamp != match_stamp) {
		st = STATUS_UNSUCCESSFUL;
	} else {
		kfree_sensitive(e->data);
		e->data = kbuf;
		kbuf = NULL;
		e->data_len = len;
		e->has_data = true;
		e->change_stamp++;
		if (e->change_stamp == 0)
			e->change_stamp = 1;
		gb_wnf_notify_entry_locked(e);
	}
out:
	if (unlikely(gb_trace_session) &&
	    gb_wnf_decode_lifetime(state_name) == GB_WNF_LIFETIME_WELLKNOWN)
		pr_info_ratelimited("glassbone[wnf]: update scope=%u typed=%d bytes=%u status=%08x\n",
				    gb_wnf_decode_scope(state_name), !!a[3], len, (u32)st);
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	kfree_sensitive(kbuf);
	return st;
}

/* NtDeleteWnfStateData(PCWNF_STATE_NAME StateName, PVOID ExplicitScope) */
NTSTATUS gb_svc_NtDeleteWnfStateData(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 explicit_scope = a[1];
	u64 state_name = 0;
	struct gb_wnf_scope_target target;
	struct gb_wnf_entry *e;
	NTSTATUS st;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	st = gb_wnf_user_scope(state_name, explicit_scope, &target);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&gb_wnf_lock);
	st = gb_wnf_open_locked(state_name, &target, GB_WNF_UPDATE, &e);
	if (NT_SUCCESS(st)) {
		struct gb_wnf_sub *sub;

		/* Clear payload and stamp without notifying. */
		kfree_sensitive(e->data);
		e->data = NULL;
		e->data_len = 0;
		e->has_data = false;
		e->change_stamp = 0;
		list_for_each_entry(sub, &e->subs, entry_node)
			sub->dirty = false;
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	return st;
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
	u64 state_name = 0;
	struct gb_wnf_scope_target target;
	u32 result = 0;
	struct gb_wnf_entry *e;
	NTSTATUS st;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;
	if ((buf_len != sizeof(u8) && buf_len < sizeof(u32)) ||
	    (info_class == GB_WNF_INFO_EXIST && explicit_scope))
		return STATUS_INVALID_PARAMETER;
	if (!buf_ptr)
		return STATUS_ACCESS_VIOLATION;

	st = gb_wnf_user_scope(state_name, explicit_scope, &target);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&gb_wnf_lock);
	st = gb_wnf_open_locked(state_name, &target, GB_WNF_QUERY, &e);
	if (!NT_SUCCESS(st) && st != STATUS_OBJECT_NAME_NOT_FOUND) {
		mutex_unlock(&gb_wnf_lock);
		gb_wnf_scope_release(&target);
		return st;
	}
	switch (info_class) {
	case GB_WNF_INFO_EXIST:
		result = e != NULL;
		break;
	case GB_WNF_INFO_SUBSCRIBERS:
		result = (e && !list_empty(&e->subs)) ? 1U : 0U;
		break;
	case GB_WNF_INFO_QUIESCENT: {
		struct gb_wnf_sub *sub;

		result = 1U;
		if (e) {
			list_for_each_entry(sub, &e->subs, entry_node) {
				if (sub->dirty || sub->pending_stamp) {
					result = 0;
					break;
				}
			}
		}
		break;
	}
	default:
		mutex_unlock(&gb_wnf_lock);
		gb_wnf_scope_release(&target);
		return STATUS_INVALID_INFO_CLASS;
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);

	if (buf_len == sizeof(u8)) {
		u8 b = result ? 1 : 0;

		return copy_to_user((void __user *)(uintptr_t)buf_ptr, &b, sizeof(b)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	return copy_to_user((void __user *)(uintptr_t)buf_ptr, &result, sizeof(result)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/*
 * NtSubscribeWnfStateChange(PCWNF_STATE_NAME StateName, WNF_CHANGE_STAMP ChangeStamp,
 *                           ULONG EventMask, PULONG64 SubscriptionId)
 */
NTSTATUS gb_svc_NtSubscribeWnfStateChange(const u64 *a)
{
	u32 caller_stamp = a[1], event_mask = a[2];
	u64 state_name, sub_id;
	struct gb_wnf_scope_target target;
	struct gb_wnf_output output = {};
	struct gb_wnf_entry *e = NULL;
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;
	NTSTATUS st = STATUS_NO_MEMORY;

	if (!a[0])
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, u64_to_user_ptr(a[0]), sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;
	if (a[3] && !gb_wnf_pin_output(&output, a[3], sizeof(sub_id)))
		return STATUS_ACCESS_VIOLATION;

	gb_wnf_scope_default(state_name, &target);
	mutex_lock(&gb_wnf_lock);
	if (!gb_ps_mark_wnf_active(gb_ps_current_process())) {
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	st = gb_wnf_open_locked(state_name, &target, GB_WNF_QUERY, &e);
	if (!NT_SUCCESS(st))
		goto out;
	st = STATUS_NO_MEMORY;
	p = gb_wnf_proc_get_locked(true);
	if (!p)
		goto out;
	if (unlikely(gb_trace_session) && e->producer_scope)
		pr_info_ratelimited("glassbone[cmnotify]: WNF subscribe mask=%x stamp=%u event=%d\n",
				    event_mask, caller_stamp, !!p->notify_event);
	list_for_each_entry(sub, &e->subs, entry_node)
		if (sub->proc == p)
			goto update;

	sub = kzalloc(sizeof(*sub), GFP_KERNEL_ACCOUNT);
	if (!sub)
		goto out;
	sub->owner_entry = e;
	sub->proc = p;
	sub->subscription_id = (u64)atomic64_inc_return(&gb_wnf_sub_id);
	list_add_tail(&sub->entry_node, &e->subs);
	list_add_tail(&sub->proc_node, &p->subs);
update:
	sub_id = sub->subscription_id;
	sub->event_mask = event_mask;
	sub->dirty = (event_mask & 1) &&
		     (sub->dirty || (e->has_data && (!e->source_ops || e->source_ready) &&
				     e->change_stamp != caller_stamp));
	if (sub->dirty && !sub->pending_stamp)
		gb_wnf_signal_proc_locked(p);
	st = STATUS_SUCCESS;
out:
	if (!NT_SUCCESS(st))
		gb_wnf_release_unused_locked(e);
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	gb_wnf_release_output(&output, NT_SUCCESS(st) ? &sub_id : NULL);
	return st;
}

/* NtUnsubscribeWnfStateChange(PCWNF_STATE_NAME StateName) */
NTSTATUS gb_svc_NtUnsubscribeWnfStateChange(const u64 *a)
{
	u64 name_ptr = a[0];
	u64 state_name = 0;
	struct gb_wnf_scope_target target;
	struct gb_wnf_entry *e;
	struct gb_wnf_sub *sub, *tmp;

	if (!name_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&state_name, (const void __user *)(uintptr_t)name_ptr,
			   sizeof(state_name)))
		return STATUS_ACCESS_VIOLATION;

	gb_wnf_scope_default(state_name, &target);
	mutex_lock(&gb_wnf_lock);
	e = gb_wnf_user_entry_locked(state_name, &target);
	if (e) {
		list_for_each_entry_safe(sub, tmp, &e->subs, entry_node) {
			if (sub->proc && sub->proc->owner == task_tgid(current) &&
			    sub->proc->exec_id == READ_ONCE(current->self_exec_id)) {
				gb_wnf_drop_listener_locked(sub);
				break;
			}
		}
	}
	mutex_unlock(&gb_wnf_lock);
	gb_wnf_scope_release(&target);
	return STATUS_SUCCESS;
}

/* NtSetWnfProcessNotificationEvent(HANDLE NotificationEvent) */
NTSTATUS gb_svc_NtSetWnfProcessNotificationEvent(const u64 *a)
{
	HANDLE ev_h = (HANDLE)(uintptr_t)a[0];
	PVOID ev_obj = NULL, old_ev = NULL;
	ACCESS_MASK grant = 0;
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;
	bool any_dirty = false;
	NTSTATUS st;

	if (ev_h) {
		if (gb_ob_is_kernel_handle(ev_h))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &ev_obj, &grant);
		if (!NT_SUCCESS(st))
			return st;
		if (!(grant & 2U)) {
			gb_ob_dereference(ev_obj);
			return STATUS_ACCESS_DENIED;
		}
	}
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[wnf]: process event=%d grant=%x\n", !!ev_h, grant);

	mutex_lock(&gb_wnf_lock);
	if (ev_obj && !gb_ps_mark_wnf_active(gb_ps_current_process())) {
		mutex_unlock(&gb_wnf_lock);
		gb_ob_dereference(ev_obj);
		return STATUS_PROCESS_IS_TERMINATING;
	}
	p = gb_wnf_proc_get_locked(ev_obj != NULL);
	if (p) {
		old_ev = p->notify_event;
		p->notify_event = ev_obj;
		ev_obj = NULL;
		if (p->notify_event) {
			list_for_each_entry(sub, &p->subs, proc_node) {
				if (sub->dirty && !sub->pending_stamp) {
					any_dirty = true;
					break;
				}
			}
			if (any_dirty)
				gb_wnf_signal_proc_locked(p);
		}
	}
	mutex_unlock(&gb_wnf_lock);

	if (ev_obj) {
		gb_ob_dereference(ev_obj);
		return STATUS_NO_MEMORY;
	}
	if (old_ev)
		gb_ob_dereference(old_ev);
	return STATUS_SUCCESS;
}

/* A delivery stays in flight until the process acknowledges it. A later
 * update coalesces on the same subscription, even across a copy fault.
 * https://ntdoc.m417z.com/ntgetcompletewnfstatesubscription */
#define GB_WNF_STATUS_RETRY ((NTSTATUS)0xc000022dU)
#define GB_WNF_MIN_DESCRIPTOR 0x1030U

static bool gb_wnf_finish_locked(struct gb_wnf_proc *p, u64 name, u64 id, u32 stamp,
				 bool retry, bool signal_if_dirty)
{
	struct gb_wnf_sub *sub;

	if (!p)
		return false;
	list_for_each_entry(sub, &p->subs, proc_node) {
		if (sub->subscription_id != id || sub->owner_entry->state_name != name ||
		    !sub->pending_stamp || (stamp && stamp != sub->pending_stamp))
			continue;
		if (!retry && sub->owner_entry->source_ops)
			gb_wnf_consume_locked(sub->owner_entry, sub->pending_stamp,
					      signal_if_dirty ? NULL : p);
		sub->pending_stamp = 0;
		if (retry && (sub->event_mask & 1) && sub->owner_entry->has_data)
			sub->dirty = true;
		if (signal_if_dirty && sub->dirty)
			gb_wnf_signal_proc_locked(p);
		return true;
	}
	return false;
}

/*
 * NtGetCompleteWnfStateSubscription(PCWNF_STATE_NAME OldStateName,
 *                                   PULONG64 OldSubId, ULONG OldMask, ULONG OldStatus,
 *                                   PWNF_DELIVERY_DESCRIPTOR NewDesc, ULONG DescSize)
 */
NTSTATUS gb_svc_NtGetCompleteWnfStateSubscription(const u64 *a)
{
	u64 old_name, old_id;
	u32 old_mask = a[2];
	NTSTATUS old_status = (NTSTATUS)a[3];
	bool ack = a[0] || a[1] || old_mask || old_status;
	u64 desc_ptr = a[4];
	u32 desc_size = (u32)a[5];
	struct gb_wnf_proc *p;
	struct gb_wnf_sub *sub;
	struct gb_wnf_delivery_desc_u desc;
	u8 *payload = NULL;
	u32 payload_len = 0;
	bool found = false, too_small = false;
	NTSTATUS st = STATUS_SUCCESS;

	if (desc_size && desc_size < GB_WNF_MIN_DESCRIPTOR)
		return STATUS_BUFFER_TOO_SMALL;
	if (desc_size && (desc_ptr & 7))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (desc_size && (!desc_ptr || !access_ok(u64_to_user_ptr(desc_ptr), desc_size)))
		return STATUS_ACCESS_VIOLATION;
	if (ack) {
		if (!a[0] || !a[1] || !(old_mask & 1U)) {
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[wnf]: complete invalid ack name=%d id=%d mask=%x status=%08x\n",
						    !!a[0], !!a[1], old_mask, (u32)old_status);
			return STATUS_INVALID_PARAMETER;
		}
		if (copy_from_user(&old_name, u64_to_user_ptr(a[0]), sizeof(old_name)) ||
		    copy_from_user(&old_id, u64_to_user_ptr(a[1]), sizeof(old_id)))
			return STATUS_ACCESS_VIOLATION;
	} else if (!desc_size) {
		return STATUS_INVALID_PARAMETER;
	}

	memset(&desc, 0, sizeof(desc));
	mutex_lock(&gb_wnf_lock);
	p = gb_wnf_proc_get_locked(false);
	if (ack && !gb_wnf_finish_locked(p, old_name, old_id, 0,
					 old_status == GB_WNF_STATUS_RETRY, !desc_size)) {
		mutex_unlock(&gb_wnf_lock);
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[wnf]: complete not found mask=%x status=%08x\n",
					    old_mask, (u32)old_status);
		return STATUS_NOT_FOUND;
	}
	if (unlikely(gb_trace_session) && ack)
		pr_info_ratelimited("glassbone[wnf]: complete ack mask=%x status=%08x retry=%d desc_sz=%u\n",
				    old_mask, (u32)old_status,
				    old_status == GB_WNF_STATUS_RETRY, desc_size);
	if (!desc_size) {
		mutex_unlock(&gb_wnf_lock);
		return STATUS_SUCCESS;
	}
	if (p) {
		list_for_each_entry(sub, &p->subs, proc_node) {
			if (sub->dirty && !sub->pending_stamp && sub->owner_entry) {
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
				if (unlikely(gb_trace_session) && e->producer_scope)
					pr_info_ratelimited("glassbone[cmnotify]: WNF deliver stamp=%u capacity=%u size=%u\n",
							    e->change_stamp, desc_size, needed);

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
					sub->pending_stamp = e->change_stamp;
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
	if (copy_to_user(u64_to_user_ptr(desc_ptr), &desc, sizeof(desc)) ||
	    (payload && copy_to_user(u64_to_user_ptr(desc_ptr + sizeof(desc)), payload, payload_len))) {
		st = STATUS_ACCESS_VIOLATION;
		if (!too_small) {
			mutex_lock(&gb_wnf_lock);
			gb_wnf_finish_locked(gb_wnf_proc_get_locked(false), desc.state_name,
					     desc.subscription_id, desc.change_stamp, true, true);
			mutex_unlock(&gb_wnf_lock);
		}
	} else if (too_small) {
		st = STATUS_BUFFER_TOO_SMALL;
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
	int bkt;

	mutex_lock(&gb_wnf_lock);
	hash_for_each_safe(gb_wnf_table, bkt, tmp, e, hnode)
		gb_wnf_free_entry_locked(e);
	list_for_each_entry_safe(p, ptmp, &gb_wnf_procs, node)
		gb_wnf_free_proc_locked(p);
	mutex_unlock(&gb_wnf_lock);
}
