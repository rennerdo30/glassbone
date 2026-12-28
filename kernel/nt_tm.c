// SPDX-License-Identifier: GPL-2.0-only
/*
 * Transactions (docs/KERNEL.md, "Transactions").
 *
 * There are two kinds. The full one (NtCreateTransaction, type TmTx) has an
 * id, a time limit and a description, and programs can wait for its end. The
 * light one (NtCreateRegistryTransaction) is for the registry only. Keys work
 * the same in both. Statuses, sizes and rights are those of Windows 11.
 *
 * A transaction runs until it is committed or rolled back, its time is over,
 * its last handle is closed, or somebody outside changes the same key.
 *
 * Resource managers of programs do not exist, so there are no transaction
 * manager objects and no enlistments. Files take no part in transactions.
 */
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>
#include <linux/workqueue.h>

#include "cm_overlay.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_services.h"
#include "nt_tm.h"
#include "nt_caller.h"

#define GB_TM_SYNCHRONIZE       0x00100000U
#define GB_TM_DO_NOT_PROMOTE    0x1U
#define GB_TM_TEXT_CHARS        64U /* MAX_TRANSACTION_DESCRIPTION_LENGTH */
#define GB_TM_NS_PER_TICK       100
#define GB_TM_NT_EPOCH_TICKS    116444736000000000LL /* 1601 to 1970 */

/* TRANSACTION_INFORMATION_CLASS */
#define GB_TM_BASIC             0U
#define GB_TM_PROPERTIES        1U
#define GB_TM_ENLISTMENTS       2U
#define GB_TM_SUPERIOR          3U
#define GB_TM_BIND              4U
#define GB_TM_DTC               5U
#define GB_TM_ENLISTMENTS_BYTES 0x24U /* the count and room for one */
#define GB_TM_SUPERIOR_BYTES    0x20U

struct gb_tm_basic {
	GUID id;
	u32  state;
	u32  outcome;
};

#define GB_TM_STATE_NORMAL 1U

struct gb_tm_properties {
	u32   isolation_level;
	u32   isolation_flags;
	s64   timeout;
	u32   outcome;
	u32   text_bytes;
	WCHAR text[GB_TM_TEXT_CHARS];
};

#define GB_TM_PROPERTIES_MIN 0x20U /* the size of the structure of Windows, with one character */

struct gb_tm_object {
	struct gb_tx            tx;
	bool                    is_full;
	/* Of full ones, under gb_tm_lock: */
	struct list_head        link;
	struct delayed_work     expiry;  /* holds a reference while it is queued */
	struct gb_tm_properties info;    /* without the outcome */
	GUID                    id;
};

static DEFINE_MUTEX(gb_tm_lock);
static LIST_HEAD(gb_tm_running);
static struct workqueue_struct *gb_tm_queue;
static POBJECT_TYPE gb_tm_full_type;
static POBJECT_TYPE gb_tm_light_type;

void gb_tm_signal_end(struct gb_tx *tx)
{
	gb_ke_signal_object(&tx->done.Header);
}

bool gb_tm_is_transaction(PVOID object)
{
	const POBJECT_TYPE type = gb_ob_type_of(object);

	return type && (type == gb_tm_full_type || type == gb_tm_light_type);
}

NTSTATUS gb_tm_reference(HANDLE handle, ACCESS_MASK right, struct gb_tx **tx)
{
	ACCESS_MASK granted = 0;
	PVOID object;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(handle))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(handle, NULL, &object, &granted);
	if (st)
		return st;
	if (!gb_tm_is_transaction(object))
		st = STATUS_OBJECT_TYPE_MISMATCH;
	else if ((granted & right) != right)
		st = STATUS_ACCESS_DENIED;
	if (st)
		gb_ob_dereference(object);
	else
		*tx = object;
	return st;
}

/* ---- The time limit ---- */

static void gb_tm_expire(struct work_struct *work)
{
	struct gb_tm_object *o = container_of(to_delayed_work(work), struct gb_tm_object, expiry);

	gb_cm_end_transaction(&o->tx, false);
	gb_ob_dereference(o);
}

/* Negative times count from now, positive ones are points in time. */
static unsigned long gb_tm_delay(s64 timeout)
{
	s64 ticks = -timeout;

	if (timeout > 0)
		ticks = timeout - GB_TM_NT_EPOCH_TICKS -
			ktime_get_real_ns() / GB_TM_NS_PER_TICK;
	ticks = clamp_t(s64, ticks, 0, S64_MAX / GB_TM_NS_PER_TICK);
	return min_t(u64, nsecs_to_jiffies64((u64)ticks * GB_TM_NS_PER_TICK), MAX_JIFFY_OFFSET);
}

/* Under gb_tm_lock; the caller has a reference. */
static void gb_tm_disarm(struct gb_tm_object *o)
{
	if (cancel_delayed_work(&o->expiry))
		gb_ob_dereference(o);
}

static void gb_tm_set_timeout(struct gb_tm_object *o, s64 timeout)
{
	mutex_lock(&gb_tm_lock);
	gb_tm_disarm(o);
	o->info.timeout = timeout;
	if (timeout && READ_ONCE(o->tx.outcome) == GB_TX_UNDETERMINED) {
		gb_ob_reference(o);
		if (!queue_delayed_work(gb_tm_queue, &o->expiry, gb_tm_delay(timeout)))
			gb_ob_dereference(o);
	}
	mutex_unlock(&gb_tm_lock);
}

/* Rolls it back unless it has ended; the time limit and the id go. The caller has a reference. */
static void gb_tm_finish(struct gb_tm_object *o)
{
	gb_cm_end_transaction(&o->tx, false);
	if (!o->is_full)
		return;
	mutex_lock(&gb_tm_lock);
	gb_tm_disarm(o);
	list_del_init(&o->link);
	mutex_unlock(&gb_tm_lock);
}

static void gb_tm_close_proc(PEPROCESS process, PVOID object, ULONG handle_count)
{
	(void)process;
	if (object && handle_count <= 1U)
		gb_tm_finish(object);
}

/* ---- Creating and opening ---- */

struct gb_tm_new {
	const GUID                    *id;   /* NULL: a light one */
	const struct gb_tm_properties *info; /* of a full one */
	struct gb_cmo_layer           *layer;
	struct gb_tm_object           *made;
};

/*
 * gb_ob_svc_create calls this before anybody has a handle: whoever closes the first one finds a
 * complete transaction. For a full one gb_tm_lock is held.
 */
static void gb_tm_init_body(PVOID body, const void *ctx)
{
	struct gb_tm_new *new = (struct gb_tm_new *)ctx;
	struct gb_tm_object *o = body;

	/* Windows gives a light one no end to wait for: it is always signaled. */
	gb_ke_initialize_event(&o->tx.done, NotificationEvent, !new->id);
	o->tx.outcome = GB_TX_UNDETERMINED;
	o->tx.layer = NULL;
	o->is_full = new->id != NULL;
	INIT_LIST_HEAD(&o->link);
	INIT_DELAYED_WORK(&o->expiry, gb_tm_expire);
	if (new->id) {
		o->id = *new->id;
		o->info = *new->info;
		list_add_tail(&o->link, &gb_tm_running);
	}
	gb_cm_begin_transaction(&o->tx, new->layer);
	new->layer = NULL;
	gb_ob_reference(o);
	new->made = o;
}

/* `*out`: the object with a reference, even if the program got no handle. Then the caller ends it. */
static NTSTATUS gb_tm_create(const u64 *a, const GUID *id, const struct gb_tm_properties *info,
			     struct gb_tm_object **out)
{
	struct gb_tm_new new = { .id = id, .info = info, .layer = gb_cmo_new_layer() };
	NTSTATUS st;

	if (!new.layer)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2],
			      id ? gb_tm_full_type : gb_tm_light_type,
			      sizeof(struct gb_tm_object), gb_tm_init_body, &new);
	gb_cmo_free_layer(new.layer);
	*out = new.made;
	return st;
}

/* Under gb_tm_lock. Listed objects have a handle, or somebody is about to take them out. */
static struct gb_tm_object *gb_tm_find(const GUID *id)
{
	struct gb_tm_object *o;

	list_for_each_entry(o, &gb_tm_running, link)
		if (!memcmp(&o->id, id, sizeof(*id)))
			return o;
	return NULL;
}

/* Reads the description; `*bytes` is its length. */
static NTSTATUS gb_tm_user_text(u64 ptr, WCHAR *text, u32 *bytes)
{
	UNICODE_STRING us;

	*bytes = 0;
	if (!ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&us, u64_to_user_ptr(ptr), sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (us.Length & 1U || us.Length > GB_TM_TEXT_CHARS * sizeof(WCHAR))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(text, (const void __user *)us.Buffer, us.Length))
		return STATUS_ACCESS_VIOLATION;
	*bytes = us.Length;
	return STATUS_SUCCESS;
}

/*
 * NtCreateTransaction(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LPGUID Uow, HANDLE TmHandle,
 *                     ULONG CreateOptions, ULONG IsolationLevel, ULONG IsolationFlags,
 *                     PLARGE_INTEGER Timeout, PUNICODE_STRING Description)
 */
NTSTATUS gb_svc_NtCreateTransaction(const u64 *a)
{
	struct gb_tm_properties info = {
		.isolation_level = (u32)a[6],
		.isolation_flags = (u32)a[7],
	};
	struct gb_tm_object *o = NULL;
	s64 timeout = 0;
	GUID id;
	NTSTATUS st;

	if (!a[0])
		return STATUS_ACCESS_VIOLATION;
	if (a[4] || ((u32)a[5] & ~GB_TM_DO_NOT_PROMOTE))
		return STATUS_INVALID_PARAMETER;
	if (a[8] && copy_from_user(&timeout, u64_to_user_ptr(a[8]), sizeof(timeout)))
		return STATUS_ACCESS_VIOLATION;
	if (a[3] && copy_from_user(&id, u64_to_user_ptr(a[3]), sizeof(id)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_tm_user_text(a[9], info.text, &info.text_bytes);
	if (st)
		return st;
	if (!a[3])
		guid_gen((guid_t *)&id);

	mutex_lock(&gb_tm_lock);
	st = gb_tm_find(&id) ? STATUS_OBJECT_NAME_COLLISION : gb_tm_create(a, &id, &info, &o);
	mutex_unlock(&gb_tm_lock);
	if (!o)
		return st;
	if (!NT_SUCCESS(st))
		gb_tm_finish(o);
	else if (timeout)
		gb_tm_set_timeout(o, timeout);
	gb_ob_dereference(o);
	return st;
}

/* NtOpenTransaction(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LPGUID Uow, HANDLE TmHandle) */
NTSTATUS gb_svc_NtOpenTransaction(const u64 *a)
{
	OBJECT_ATTRIBUTES oa = { 0 };
	struct gb_tm_object *o;
	PVOID other;
	HANDLE h;
	GUID id;
	NTSTATUS st;

	if (!a[0])
		return STATUS_ACCESS_VIOLATION;
	if (!a[3])
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&id, u64_to_user_ptr(a[3]), sizeof(id)) ||
	    (a[2] && copy_from_user(&oa, u64_to_user_ptr(a[2]), sizeof(oa))))
		return STATUS_ACCESS_VIOLATION;
	if (a[4]) {
		/* There are no managers, so this is something else. */
		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[4], NULL, 0, &other);
		if (st)
			return st;
		gb_ob_dereference(other);
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	mutex_lock(&gb_tm_lock);
	o = gb_tm_find(&id);
	if (o && READ_ONCE(o->tx.outcome) == GB_TX_UNDETERMINED)
		gb_ob_reference(o);
	else
		o = NULL;
	mutex_unlock(&gb_tm_lock);
	if (!o)
		return STATUS_TRANSACTION_NOT_FOUND;
	st = gb_ob_create_handle(o, (ACCESS_MASK)a[1], oa.Attributes & ~GB_OBJ_KERNEL_HANDLE, &h);
	if (!st && copy_to_user(u64_to_user_ptr(a[0]), &h, sizeof(h))) {
		gb_ob_close_handle(h);
		st = STATUS_ACCESS_VIOLATION;
	}
	gb_ob_dereference(o);
	return st;
}

/* ---- Ending ---- */

static NTSTATUS gb_tm_end(u64 handle, bool commit, bool wait)
{
	const ACCESS_MASK right = (commit ? GB_TX_COMMIT : GB_TX_ROLLBACK) |
				  (wait ? GB_TM_SYNCHRONIZE : 0);
	enum gb_tx_outcome before;
	PVOID object;
	NTSTATUS st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)handle, gb_tm_full_type,
						   right, &object);

	if (st)
		return st;
	before = gb_cm_end_transaction(object, commit);
	gb_tm_finish(object);
	gb_ob_dereference(object);
	if (before == GB_TX_COMMITTED)
		return STATUS_TRANSACTION_ALREADY_COMMITTED;
	return before == GB_TX_ABORTED && commit ? STATUS_TRANSACTION_ALREADY_ABORTED :
						   STATUS_SUCCESS;
}

/* NtCommitTransaction(HANDLE, BOOLEAN Wait): it is over when this returns, wait or not. */
NTSTATUS gb_svc_NtCommitTransaction(const u64 *a)
{
	return gb_tm_end(a[0], true, (u8)a[1]);
}

/* NtRollbackTransaction(HANDLE, BOOLEAN Wait) */
NTSTATUS gb_svc_NtRollbackTransaction(const u64 *a)
{
	return gb_tm_end(a[0], false, (u8)a[1]);
}

/* ---- Information ---- */

static NTSTATUS gb_tm_put(u64 out, u64 out_used, const void *data, u32 size, u32 used)
{
	if ((size && copy_to_user(u64_to_user_ptr(out), data, size)) ||
	    (out_used && copy_to_user(u64_to_user_ptr(out_used), &used, sizeof(used))))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* @cap: the size of the buffer at @out */
static NTSTATUS gb_tm_query(struct gb_tm_object *o, u32 class, u64 out, u32 cap, u64 out_used)
{
	static const u8 none[GB_TM_ENLISTMENTS_BYTES];
	struct gb_tm_properties info;
	struct gb_tm_basic basic;
	NTSTATUS st;
	u32 used;

	switch (class) {
	case GB_TM_BASIC:
		if (cap != sizeof(basic))
			return STATUS_INFO_LENGTH_MISMATCH;
		basic.id = o->id;
		basic.state = GB_TM_STATE_NORMAL;
		basic.outcome = READ_ONCE(o->tx.outcome);
		return gb_tm_put(out, out_used, &basic, sizeof(basic), sizeof(basic));
	case GB_TM_PROPERTIES:
		if (cap < GB_TM_PROPERTIES_MIN)
			break;
		mutex_lock(&gb_tm_lock);
		info = o->info;
		mutex_unlock(&gb_tm_lock);
		info.outcome = READ_ONCE(o->tx.outcome);
		used = max_t(u32, offsetof(struct gb_tm_properties, text) + info.text_bytes,
			     GB_TM_PROPERTIES_MIN);
		st = gb_tm_put(out, out_used, &info, min(cap, used), used);
		return st || cap >= used ? st : STATUS_BUFFER_OVERFLOW;
	case GB_TM_ENLISTMENTS:
		if (cap < sizeof(none))
			break;
		return gb_tm_put(out, out_used, none, sizeof(none), sizeof(none));
	case GB_TM_SUPERIOR:
		if (cap != GB_TM_SUPERIOR_BYTES)
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_tm_put(out, out_used, NULL, 0, 0);
		return st ? st : STATUS_TRANSACTION_NO_SUPERIOR;
	case GB_TM_DTC:
		return gb_tm_put(out, out_used, NULL, 0, 0);
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	st = gb_tm_put(out, out_used, NULL, 0, 0);
	return st ? st : STATUS_BUFFER_TOO_SMALL;
}

/* NtQueryInformationTransaction(HANDLE, CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryInformationTransaction(const u64 *a)
{
	PVOID object;
	NTSTATUS st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[0], gb_tm_full_type,
						   GB_TX_QUERY, &object);

	if (st)
		return st;
	st = gb_tm_query(object, (u32)a[1], a[2], (u32)a[3], a[4]);
	gb_ob_dereference(object);
	return st;
}

static NTSTATUS gb_tm_set_properties(struct gb_tm_object *o, u64 in, u32 size)
{
	const u32 head = offsetof(struct gb_tm_properties, text);
	struct gb_tm_properties info = { 0 };

	if (size < GB_TM_PROPERTIES_MIN)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&info, u64_to_user_ptr(in), min_t(u32, size, sizeof(info))))
		return STATUS_ACCESS_VIOLATION;
	if (info.text_bytes & 1U || info.text_bytes > sizeof(info.text) ||
	    info.text_bytes > size - head)
		return STATUS_INVALID_PARAMETER;
	if (READ_ONCE(o->tx.outcome) != GB_TX_UNDETERMINED)
		return STATUS_TRANSACTION_NOT_ACTIVE;
	memset((u8 *)info.text + info.text_bytes, 0, sizeof(info.text) - info.text_bytes);
	mutex_lock(&gb_tm_lock);
	o->info = info;
	mutex_unlock(&gb_tm_lock);
	gb_tm_set_timeout(o, info.timeout);
	return STATUS_SUCCESS;
}

/* NtSetInformationTransaction(HANDLE, CLASS, PVOID, ULONG) */
NTSTATUS gb_svc_NtSetInformationTransaction(const u64 *a)
{
	PVOID object;
	NTSTATUS st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[0], gb_tm_full_type,
						   GB_TX_SET, &object);

	if (st)
		return st;
	switch ((u32)a[1]) {
	case GB_TM_PROPERTIES:
		st = gb_tm_set_properties(object, a[2], (u32)a[3]);
		break;
	case GB_TM_BIND: /* to a manager */
	case GB_TM_DTC:
		st = STATUS_NOT_IMPLEMENTED;
		break;
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
	gb_ob_dereference(object);
	return st;
}

/* ---- Light transactions ---- */

/* NtCreateRegistryTransaction(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG CreateOptions) */
NTSTATUS gb_svc_NtCreateRegistryTransaction(const u64 *a)
{
	struct gb_tm_object *o = NULL;
	NTSTATUS st;

	if (!a[0])
		return STATUS_ACCESS_VIOLATION;
	if ((u32)a[3])
		return STATUS_INVALID_PARAMETER;
	st = gb_tm_create(a, NULL, NULL, &o);
	if (!o)
		return st;
	if (!NT_SUCCESS(st))
		gb_tm_finish(o);
	gb_ob_dereference(o);
	return st;
}

/* NtOpenRegistryTransaction(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenRegistryTransaction(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_tm_light_type, 0);
}

static NTSTATUS gb_tm_end_light(const u64 *a, bool commit)
{
	enum gb_tx_outcome before;
	PVOID object;
	NTSTATUS st;

	if ((u32)a[1])
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)a[0], gb_tm_light_type,
					  commit ? GB_TX_COMMIT : GB_TX_ROLLBACK, &object);
	if (st)
		return st;
	before = gb_cm_end_transaction(object, commit);
	gb_ob_dereference(object);
	if (before == GB_TX_COMMITTED)
		return STATUS_TRANSACTION_NOT_ACTIVE;
	return before == GB_TX_ABORTED ? STATUS_TRANSACTION_ALREADY_ABORTED : STATUS_SUCCESS;
}

/* NtCommitRegistryTransaction(HANDLE, ULONG Flags) */
NTSTATUS gb_svc_NtCommitRegistryTransaction(const u64 *a)
{
	return gb_tm_end_light(a, true);
}

/* NtRollbackRegistryTransaction(HANDLE, ULONG Flags) */
NTSTATUS gb_svc_NtRollbackRegistryTransaction(const u64 *a)
{
	return gb_tm_end_light(a, false);
}

/* ---- Init ---- */

int gb_tm_init(void)
{
	static const struct gb_ob_native_procs procs = { .close_proc = gb_tm_close_proc };
	static const struct gb_object_type_initializer full = {
		.Length = sizeof(full),
		.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
		.InvalidAttributes = 0x100U, /* OBJ_OPENLINK */
		.GenericMapping = { 0x00120001U, 0x0012003EU, 0x00120018U, 0x001F007FU },
		.ValidAccessMask = 0x001F007FU,
	};
	static const struct gb_object_type_initializer light = {
		.Length = sizeof(light),
		.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
		.InvalidAttributes = 0x30U, /* OBJ_PERMANENT, OBJ_EXCLUSIVE */
		.GenericMapping = { 0x00120001U, 0x0012003EU, 0x00120018U, 0x001F003FU },
		.ValidAccessMask = 0x001F003FU,
	};

	BUILD_BUG_ON(offsetof(struct gb_tm_object, tx.done) != 0);
	BUILD_BUG_ON(sizeof(struct gb_tm_basic) != 0x18);
	BUILD_BUG_ON(offsetof(struct gb_tm_properties, text) != 0x18);
	gb_tm_queue = alloc_workqueue("glassbone_tm", WQ_UNBOUND, 0);
	if (!gb_tm_queue)
		return -ENOMEM;
	if (gb_ob_create_type(L"TmTx", &full, &procs, &gb_tm_full_type) ||
	    gb_ob_create_type(L"RegistryTransaction", &light, &procs, &gb_tm_light_type)) {
		gb_tm_exit();
		return -ENOMEM;
	}
	return 0;
}

/* All handles are closed by now, so no time limit is running. */
void gb_tm_exit(void)
{
	if (gb_tm_queue)
		destroy_workqueue(gb_tm_queue);
	gb_tm_queue = NULL;
	gb_tm_full_type = NULL;
	gb_tm_light_type = NULL;
}
