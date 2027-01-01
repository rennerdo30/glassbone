// SPDX-License-Identifier: GPL-2.0-only
/*
 * The object manager of the glassbone NT kernel (docs/KERNEL.md, stage K1).
 *
 * Objects: one allocation holds glassbone's bookkeeping, a real
 * _OBJECT_HEADER (0x30 bytes) and the body. PointerCount and HandleCount live
 * in the header, as on Windows. Types are objects of type "Type" whose body
 * is a real _OBJECT_TYPE with the creator's OBJECT_TYPE_INITIALIZER, so
 * drivers' procedures (Open/Close/OkayToClose/Delete) run as on Windows.
 *
 * Handle tables: one per process (kernel handles live in the System process's
 * table and carry the KERNEL_HANDLE bit). Handle values are multiples of 4.
 *
 * Namespace: directories and symbolic links under "\", looked up component by
 * component; temporary named objects leave their directory when their last
 * handle closes, permanent ones stay.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/hashtable.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/bitmap.h>
#include <linux/sched/signal.h>

#include "nt_system_info.h"
#include "nt_info_classes.h"
#include "nt_ob.h"
#include "nt_nls.h"
#include "nt_dos_names.h"
#include "nt_volume.h"
#include "../include/glassbone_uapi.h"
#include "nt_services.h"
#include "nt_iocp.h"
#include "nt_ke.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_section.h"
#include "nt_file.h"
#include "nt_exports.h"
#include "nt_win32k_exports.h"
#include "driver_host.h"
#include "nt_caller.h"
#include "nt_worker.h"

#define GB_OB_HEADER_SIZE        0x30
#define GB_OB_HEADER_POINTERS    0x00
#define GB_OB_HEADER_HANDLES     0x08
#define GB_OB_HEADER_TYPE_INDEX  0x18
#define GB_OB_HEADER_FLAGS       0x1b
#define GB_OB_HEADER_SECURITY    0x28
#define GB_OB_FLAG_KERNEL_OBJECT BIT(1)
#define GB_OB_FLAG_PERMANENT     BIT(4)

/* _OBJECT_TYPE (0xe0 bytes) fields */
#define GB_OBT_SIZE        0xe0
#define GB_OBT_NAME        0x10
#define GB_OBT_INDEX       0x28
#define GB_OBT_OBJECTS     0x2c
#define GB_OBT_HANDLES     0x30
#define GB_OBT_HW_OBJECTS  0x34
#define GB_OBT_HW_HANDLES  0x38
#define GB_OBT_TYPE_INFO   0x40

#define GB_OB_MAX_TYPES     256
#define GB_OB_HASH_BITS     10
#define GB_OB_MAX_NAME      260
#define GB_OB_MAX_REPARSE   32
#define GB_OB_HANDLE_STEP   4
#define GB_OB_TABLE_INITIAL 64
#define GB_OB_TABLE_MAX     (1U << 20)
#define GB_OB_TABLE_PAGE    256 /* Windows keeps the first entry of each page for itself: no handle is 0, 0x400, 0x800 ... */

#define GB_OB_PROTECT_CLOSE 0x00000001U
#define GB_OB_DUP_CLOSE_SOURCE    0x00000001U
#define GB_OB_DUP_SAME_ACCESS     0x00000002U
#define GB_OB_DUP_SAME_ATTRIBUTES 0x00000004U
#define GB_OB_DUP_NO_RIGHTS_UPGRADE 0x00000008U
#define GB_OB_PROCESS_DUP_HANDLE  0x00000040U

/* Kernel handles: bit 31 set and sign-extended, like Windows' KERNEL_HANDLE_MASK */
#define GB_OB_KERNEL_HANDLE_BIT 0x80000000ULL
#define GB_OB_KERNEL_HANDLE_EXT 0xFFFFFFFF00000000ULL

/* ACCESS_MASK generic rights, mapped by the type's GenericMapping (Read, Write, Execute, All) */
#define GB_GENERIC_READ     0x80000000U
#define GB_GENERIC_WRITE    0x40000000U
#define GB_GENERIC_EXECUTE  0x20000000U
#define GB_GENERIC_ALL      0x10000000U

struct gb_ob_name_info {          /* _OBJECT_HEADER_NAME_INFO */
	PVOID          Directory;
	UNICODE_STRING Name;
	s32            ReferenceCount;
	u32            Reserved;
};

struct gb_ob_type_rec {
	PVOID                    body;         /* the _OBJECT_TYPE */
	struct gb_ob_native_procs native;
	WCHAR                    name[64];
};

struct gb_ob_object {
	struct hlist_node      by_body;
	struct list_head       dir_link;      /* in the parent directory */
	struct rcu_head        rcu;
	struct work_struct     delete_work;
	struct gb_ob_object   *parent;        /* directory holding the name */
	struct gb_ob_name_info name_info;
	WCHAR                 *name_buf;
	u8                    *sd_buf;
	u32                    sd_len;
	u32                    creator_level; /* tokens and jobs */
	u32                    session;
	ULONG                  attributes;
	bool                   inserted;
	void                 (*last_release)(PVOID);
	u8                     header[GB_OB_HEADER_SIZE] __aligned(16);
	u8                     body[] __aligned(16);
};

struct gb_ob_private_ns;

struct gb_ob_dir {                /* body of a Directory */
	struct list_head     entries;
	struct gb_ob_object *shadow;
	struct gb_ob_private_ns *private_ns;
	u32 session_id;         /* U32_MAX until associated by the session owner */
	bool session_bound;    /* ObjectSessionObjectInformation is one-shot */
};

struct gb_ob_symlink {            /* body of a SymbolicLink */
	UNICODE_STRING target;
	WCHAR          buf[GB_OB_MAX_NAME];
};

struct gb_ob_handle_entry {
	PVOID       object; /* NULL: free */
	ACCESS_MASK access;
	u32         attributes;
	u32         next_free; /* of a free one: the one that was closed before it, or 0 */
	bool        no_rights_upgrade;
	u64         serial; /* distinguish reuse while a duplicate callback is running */
};

/*
 * A process's table lives as long as its EPROCESS (callers hold a reference or
 * are the process); when the task is gone the teardown closes the handles and
 * marks it dead, and nothing is inserted any more. Entries change under `lock`.
 */
struct gb_ob_handle_table {
	spinlock_t                 lock;
	struct gb_ob_handle_entry *entries;
	size_t                     count;
	size_t                     next;    /* from here on no entry was ever used */
	u32                        free;    /* the last closed one: the next new handle, as on Windows. 0 for none */
	u64                        serial;
	bool                       inherited; /* consume even an empty inheritance snapshot once */
	bool                       dead;    /* the process exited: no new entries */
};

static DEFINE_SPINLOCK(gb_ob_lock);       /* object hash, types, namespace */
static DEFINE_HASHTABLE(gb_ob_by_body, GB_OB_HASH_BITS);
static struct gb_ob_type_rec gb_ob_types[GB_OB_MAX_TYPES];
static unsigned int gb_ob_type_count;
static struct gb_ob_object *gb_ob_root;
static struct gb_ob_object *gb_ob_types_dir;
static struct gb_ob_handle_table *gb_ob_kernel_table;
static struct workqueue_struct *gb_ob_wq;

POBJECT_TYPE gb_ob_type_type;
POBJECT_TYPE gb_ob_directory_type;
POBJECT_TYPE gb_ob_device_type;
POBJECT_TYPE gb_ob_driver_type;
POBJECT_TYPE gb_ob_symlink_type;
POBJECT_TYPE gb_ob_session_type;
POBJECT_TYPE gb_ob_partition_type;
static POBJECT_TYPE gb_ob_user_apc_reserve_type;
static POBJECT_TYPE gb_ob_io_comp_reserve_type;

static struct gb_ob_object *gb_ob_of(const void *body)
{
	return container_of((u8 *)body, struct gb_ob_object, body[0]);
}

static atomic64_t *gb_ob_pointers(struct gb_ob_object *o)
{
	return (atomic64_t *)(o->header + GB_OB_HEADER_POINTERS);
}

static atomic64_t *gb_ob_handles(struct gb_ob_object *o)
{
	return (atomic64_t *)(o->header + GB_OB_HEADER_HANDLES);
}

static struct gb_ob_type_rec *gb_ob_rec(struct gb_ob_object *o)
{
	return &gb_ob_types[o->header[GB_OB_HEADER_TYPE_INDEX]];
}

static bool gb_ob_is_ps(const void *obj)
{
	return gb_ps_is_process(obj) || gb_ps_is_thread(obj);
}

static struct gb_ob_type_rec *gb_ob_rec_any(const void *obj)
{
	if (gb_ps_is_process(obj))
		return gb_ps_process_type ?
			&gb_ob_types[*((u8 *)gb_ps_process_type + GB_OBT_INDEX)] : &gb_ob_types[0];
	if (gb_ps_is_thread(obj))
		return gb_ps_thread_type ?
			&gb_ob_types[*((u8 *)gb_ps_thread_type + GB_OBT_INDEX)] : &gb_ob_types[0];
	return gb_ob_rec(gb_ob_of(obj));
}

static atomic64_t *gb_ob_handles_any(void *obj)
{
	return (atomic64_t *)((u8 *)obj - GB_OB_HEADER_SIZE + GB_OB_HEADER_HANDLES);
}

static struct gb_object_type_initializer *gb_ob_init_of(struct gb_ob_type_rec *rec)
{
	return (struct gb_object_type_initializer *)((u8 *)rec->body + GB_OBT_TYPE_INFO);
}

/* RtlMapGenericMask; MAXIMUM_ALLOWED grants everything the type defines (no security yet, K4) */
static ACCESS_MASK gb_ob_map_generic(const struct gb_object_type_initializer *init,
				     ACCESS_MASK access)
{
	static const ACCESS_MASK generic[4] = { GB_GENERIC_READ, GB_GENERIC_WRITE,
						GB_GENERIC_EXECUTE, GB_GENERIC_ALL };
	ACCESS_MASK out = access & ~(GB_GENERIC_READ | GB_GENERIC_WRITE | GB_GENERIC_EXECUTE |
				     GB_GENERIC_ALL | GB_MAXIMUM_ALLOWED);
	int i;

	if (access & GB_MAXIMUM_ALLOWED)
		access |= GB_GENERIC_ALL;
	for (i = 0; i < 4; i++)
		if (access & generic[i])
			out |= init->GenericMapping[i];
	return out;
}

/* The generic mapping of the object's type; false when the type defines none. */
/* Every object of this type has a security descriptor, also without a name. */
bool gb_ob_needs_security(PVOID object)
{
	return gb_ob_init_of(gb_ob_rec(gb_ob_of(object)))->ObjectTypeFlags & GB_OBTYPE_SECURITY_REQUIRED;
}

bool gb_ob_generic_mapping(PVOID object, struct gb_generic_mapping *map)
{
	struct gb_ob_type_rec *rec = gb_ob_rec(gb_ob_of(object));
	const struct gb_object_type_initializer *init;

	if (!rec->body)
		return false;
	init = gb_ob_init_of(rec);
	map->generic_read = init->GenericMapping[0];
	map->generic_write = init->GenericMapping[1];
	map->generic_execute = init->GenericMapping[2];
	map->generic_all = init->GenericMapping[3];
	return map->generic_all != 0;
}

/* Rights implied by the full query, set and suspend/resume operations. Record
 * them in the actual grant so query, inheritance and duplication agree.
 */
static ACCESS_MASK gb_ob_map_grant(struct gb_ob_type_rec *rec, ACCESS_MASK access)
{
	if (!rec->body)
		return access;
	{
		const struct gb_object_type_initializer *init = gb_ob_init_of(rec);

		if (init->GenericMapping[0] || init->GenericMapping[1] ||
		    init->GenericMapping[2] || init->GenericMapping[3])
			access = gb_ob_map_generic(init, access);
	}
	if (rec->body == gb_ps_thread_type) {
		if (access & 0x0002U) /* THREAD_SUSPEND_RESUME */
			access |= 0x1000U; /* THREAD_RESUME */
		if (access & 0x0040U) /* THREAD_QUERY_INFORMATION */
			access |= 0x0800U; /* THREAD_QUERY_LIMITED_INFORMATION */
		if (access & 0x0020U) /* THREAD_SET_INFORMATION */
			access |= 0x0400U; /* THREAD_SET_LIMITED_INFORMATION */
	} else if (rec->body == gb_ps_process_type) {
		if (access & 0x0400U) /* PROCESS_QUERY_INFORMATION */
			access |= 0x1000U; /* PROCESS_QUERY_LIMITED_INFORMATION */
		if (access & 0x0200U) /* PROCESS_SET_INFORMATION */
			access |= 0x2000U; /* PROCESS_SET_LIMITED_INFORMATION */
		if ((access & 0x0028U) == 0x0028U) /* PROCESS_VM_OPERATION and PROCESS_VM_WRITE together */
			access |= 0x1000U;
	}
	return access;
}

#define GB_OB_NO_SUCH_RIGHTS     0x0CE00000U /* bits of an ACCESS_MASK without a meaning */
#define GB_OB_SYSTEM_SECURITY    0x01000000U

/* Whether the caller may have these rights to an object that it already has a handle of */
static NTSTATUS gb_ob_check_more_rights(PVOID object, const struct gb_object_type_initializer *init,
					ACCESS_MASK have, ACCESS_MASK wanted)
{
	struct gb_generic_mapping gm = {
		.generic_read = init->GenericMapping[0],
		.generic_write = init->GenericMapping[1],
		.generic_execute = init->GenericMapping[2],
		.generic_all = init->GenericMapping[3],
	};
	struct gb_se_subject_context ctx;
	u32 sd_len = 0, granted = 0;
	NTSTATUS st, status = STATUS_ACCESS_DENIED;
	u8 *sd = NULL;
	BOOLEAN ok;

	st = gb_ob_get_security_desc(object, &sd, &sd_len);
	if (!NT_SUCCESS(st))
		return st;
	if (!sd || !sd_len) {
		kfree(sd);
		/* Nothing protects an event without a name, for example. The security of files and keys is elsewhere. */
		return gb_ob_is_ps(object) || !gb_ob_has_security(object) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
	}
	gb_se_capture_subject_context(&ctx);
	ok = gb_se_access_check_kernel(sd, &ctx, 0, wanted, have & wanted, NULL, &gm, UserMode, &granted, &status);
	gb_se_release_subject_context(&ctx);
	kfree(sd);
	return ok ? STATUS_SUCCESS : status;
}

/* For drivers: whether @who may have @wanted besides @have. An object without security is open to everybody. */
NTSTATUS gb_ob_check_access(PVOID object, struct gb_se_subject_context *who, ACCESS_MASK wanted, ACCESS_MASK have, KPROCESSOR_MODE mode,
			    ACCESS_MASK *granted)
{
	struct gb_ob_type_rec *rec = gb_ob_rec_any(object);
	const struct gb_object_type_initializer *init = rec && rec->body ? gb_ob_init_of(rec) : NULL;
	struct gb_generic_mapping gm;
	NTSTATUS st, status = STATUS_ACCESS_DENIED;
	u32 len = 0, rights = 0;
	u8 *sd = NULL;
	BOOLEAN ok;

	*granted = 0;
	if (!init)
		return STATUS_INVALID_PARAMETER;
	gm = (struct gb_generic_mapping){ init->GenericMapping[0], init->GenericMapping[1], init->GenericMapping[2],
					  init->GenericMapping[3] };
	st = gb_ob_get_security_desc(object, &sd, &len);
	if (st)
		return st;
	if (!sd || mode == KernelMode) {
		kfree(sd);
		*granted = wanted & GB_MAXIMUM_ALLOWED ? init->GenericMapping[3] : gb_ob_map_grant(rec, wanted);
		return STATUS_SUCCESS;
	}
	ok = gb_se_access_check_kernel(sd, who, 0, wanted, have, NULL, &gm, mode, &rights, &status);
	kfree(sd);
	*granted = ok ? rights & ~GB_MAXIMUM_ALLOWED : 0;
	return ok ? STATUS_SUCCESS : status;
}

NTSTATUS gb_ob_check_open(PVOID object, ACCESS_MASK desired, bool as_self, ACCESS_MASK *granted)
{
	struct gb_ob_type_rec *rec = gb_ob_rec_any(object);
	const struct gb_object_type_initializer *init = rec && rec->body ? gb_ob_init_of(rec) : NULL;
	struct gb_se_subject_context ctx;
	struct gb_generic_mapping gm;
	NTSTATUS st, status = STATUS_ACCESS_DENIED;
	u32 sd_len = 0, rights = 0;
	u8 *sd = NULL;
	BOOLEAN ok;

	*granted = 0;
	if (!init || (desired & GB_OB_NO_SUCH_RIGHTS))
		return STATUS_ACCESS_DENIED;
	gm = (struct gb_generic_mapping){ init->GenericMapping[0], init->GenericMapping[1], init->GenericMapping[2],
					  init->GenericMapping[3] };
	desired = gb_ob_map_grant(rec, desired & ~GB_MAXIMUM_ALLOWED) | (desired & GB_MAXIMUM_ALLOWED);
	if (!desired || (desired & ~(init->ValidAccessMask | GB_OB_SYSTEM_SECURITY | GB_MAXIMUM_ALLOWED)))
		return STATUS_ACCESS_DENIED;
	st = gb_ob_get_security_desc(object, &sd, &sd_len);
	if (!NT_SUCCESS(st))
		return st;
	gb_se_capture_subject_context_ex(as_self ? NULL : gb_ps_current_thread(), gb_ps_current_process(), &ctx);
	ok = gb_se_access_check_kernel(sd, &ctx, 0, desired, 0, NULL, &gm, UserMode, &rights, &status);
	gb_se_release_subject_context(&ctx);
	kfree(sd);
	*granted = ok ? rights & ~GB_MAXIMUM_ALLOWED : 0;
	return ok ? STATUS_SUCCESS : status;
}

/*
 * The rights of a duplicate. As on Windows 11 it may have more of them than its source if the object's security allows
 * it. MAXIMUM_ALLOWED and what the type does not know are left out. Types with a security procedure of their own (keys,
 * files) never give more.
 */
static NTSTATUS gb_ob_duplicate_grant_obj(struct gb_ob_type_rec *rec, PVOID object,
					  bool no_rights_upgrade,
					  KPROCESSOR_MODE mode, ULONG options,
					  ACCESS_MASK desired, ACCESS_MASK *granted)
{
	const struct gb_object_type_initializer *init = rec->body ? gb_ob_init_of(rec) : NULL;
	ACCESS_MASK wanted;

	if (options & GB_OB_DUP_SAME_ACCESS)
		return STATUS_SUCCESS;
	if (mode != KernelMode) {
		if (desired & GB_OB_NO_SUCH_RIGHTS)
			return STATUS_ACCESS_DENIED;
		wanted = gb_ob_map_grant(rec, desired & ~GB_MAXIMUM_ALLOWED);
		if (init && init->ValidAccessMask)
			wanted &= init->ValidAccessMask | GB_OB_SYSTEM_SECURITY;
		if (wanted & ~*granted) {
			NTSTATUS st;

			if (no_rights_upgrade || !init || init->SecurityProcedure || !object ||
			    !(gb_ob_is_ps(object) || gb_ob_is_object(object)))
				return STATUS_ACCESS_DENIED;
			st = gb_ob_check_more_rights(object, init, *granted, wanted);
			if (!NT_SUCCESS(st))
				return st;
		}
	} else {
		wanted = gb_ob_map_grant(rec, desired);
	}
	*granted = wanted;
	return STATUS_SUCCESS;
}

static void gb_ob_type_count_add(struct gb_ob_type_rec *rec, u32 field, u32 hw_field, int delta)
{
	atomic_t *count;
	u32 now;

	if (!rec->body)
		return;
	count = (atomic_t *)((u8 *)rec->body + field);
	now = (u32)atomic_add_return(delta, count);
	if (delta > 0 && now > *(u32 *)((u8 *)rec->body + hw_field))
		*(u32 *)((u8 *)rec->body + hw_field) = now;
}

bool gb_ob_is_object(const void *body)
{
	struct gb_ob_object *o;
	bool found = false;

	if (!body)
		return false;
	rcu_read_lock();
	hash_for_each_possible_rcu(gb_ob_by_body, o, by_body, (unsigned long)body) {
		if (o->body == body) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

POBJECT_TYPE gb_ob_type_of(PVOID object)
{
	if (gb_ps_is_process(object))
		return gb_ps_process_type;
	if (gb_ps_is_thread(object))
		return gb_ps_thread_type;
	if (!gb_ob_is_object(object))
		return NULL;
	return gb_ob_rec(gb_ob_of(object))->body;
}

const UNICODE_STRING *gb_ob_type_name(POBJECT_TYPE type)
{
	return (const UNICODE_STRING *)((u8 *)type + GB_OBT_NAME);
}

/* For a referenced Ob object whose handle is held by a kernel subsystem. */
ACCESS_MASK gb_ob_map_object_access(PVOID object, ACCESS_MASK access)
{
	return gb_ob_map_grant(gb_ob_rec_any(object), access);
}

ACCESS_MASK gb_ob_effective_access(PVOID access_state, ACCESS_MASK desired)
{
	const struct gb_access_state *as = access_state;
	ACCESS_MASK eff = desired;

	if (as) {
		ACCESS_MASK from_as = as->previously_granted_access |
				      as->remaining_desired_access;

		if (!from_as)
			from_as = as->original_desired_access;
		eff |= from_as;
	}
	return eff;
}

void gb_ob_record_access_state(PVOID access_state, PVOID object, ACCESS_MASK granted)
{
	struct gb_access_state *as = access_state;

	if (!as || !object)
		return;
	as->previously_granted_access |= gb_ob_map_object_access(object, granted);
	as->remaining_desired_access = 0;
}

/* ---- Deletion ---- */

static void gb_ob_free_rcu(struct rcu_head *head)
{
	struct gb_ob_object *o = container_of(head, struct gb_ob_object, rcu);

	kfree(o->sd_buf);
	kfree(o->name_buf);
	kfree(o);
}

NTSTATUS gb_ob_set_security_desc(PVOID object, const u8 *sd, u32 len)
{
	struct gb_ob_object *o;
	u8 *copy = NULL, *old;
	unsigned long flags;

	if (!object || (!gb_ob_is_ps(object) && !gb_ob_is_object(object)))
		return STATUS_SUCCESS;
	if (sd && len > 0) {
		copy = kmemdup(sd, len, GFP_KERNEL);
		if (!copy)
			return STATUS_NO_MEMORY;
	}
	if (gb_ob_is_ps(object)) {
		gb_ps_set_security(object, copy, len);
		return STATUS_SUCCESS;
	}
	o = gb_ob_of(object);
	spin_lock_irqsave(&gb_ob_lock, flags);
	old = o->sd_buf;
	o->sd_buf = copy;
	o->sd_len = copy ? len : 0;
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	kfree(old);
	return STATUS_SUCCESS;
}

static void gb_ob_ensure_default_sd(struct gb_ob_object *o)
{
	u8 *sd;
	u32 sd_len = 0;
	unsigned long flags;

	if (!o || o->sd_buf)
		return;
	sd = gb_se_build_default_object_sd(&sd_len);
	if (!sd || !sd_len) {
		kfree(sd);
		return;
	}
	spin_lock_irqsave(&gb_ob_lock, flags);
	if (!o->sd_buf) {
		o->sd_buf = sd;
		o->sd_len = sd_len;
		sd = NULL;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	kfree(sd);
}

NTSTATUS gb_ob_get_security_desc(PVOID object, u8 **out_sd, u32 *out_len)
{
	struct gb_ob_object *o;
	u8 *copy = NULL;
	u32 len = 0;
	unsigned long flags;

	*out_sd = NULL;
	*out_len = 0;
	if (object && gb_ob_is_ps(object))
		return gb_ps_get_security(object, out_sd, out_len);
	if (!object || !gb_ob_is_object(object))
		return STATUS_SUCCESS;
	o = gb_ob_of(object);
	spin_lock_irqsave(&gb_ob_lock, flags);
	if (o->sd_buf && o->sd_len > 0) {
		len = o->sd_len;
		copy = kmemdup(o->sd_buf, len, GFP_ATOMIC);
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	if (len > 0 && !copy)
		return STATUS_NO_MEMORY;
	*out_sd = copy;
	*out_len = len;
	return STATUS_SUCCESS;
}

bool gb_ob_has_security(PVOID object)
{
	const struct gb_ob_object *o;
	POBJECT_TYPE type;

	if (gb_ob_is_ps(object) || !gb_ob_is_object(object))
		return true;
	o = gb_ob_of(object);
	type = gb_ob_type_of(object);
	return o->sd_buf || o->name_buf ||
	       (type != gb_ke_event_type && type != gb_ke_mutant_type && type != gb_ke_semaphore_type &&
		type != gb_ke_timer_type && type != gb_mm_section_object_type && type != gb_io_completion_type);
}

u32 gb_ob_creator_level(PVOID object)
{
	return gb_ob_is_ps(object) || !gb_ob_is_object(object) ? 0 : gb_ob_of(object)->creator_level;
}

u32 gb_ob_session_of(PVOID object)
{
	return gb_ob_of(object)->session;
}

/* A function that the driver of a type has for its objects */
static u64 gb_ob_ask_owner(PVOID fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6)
{
	const u64 args[] = { a1, a2, a3, a4, a5, a6 };

	return gb_win64_call_on_worker(fn, args, ARRAY_SIZE(args));
}

/* How many of the entries are handles of the object */
static u32 gb_ob_count_handles(const struct gb_ob_handle_entry *entries, size_t count, PVOID object)
{
	u32 handles = 0;
	size_t i;

	for (i = 0; i < count; i++)
		handles += entries[i].object == object;
	return handles;
}

/* The driver of the type wants to know when a program gets its first and loses its last handle. */
static u32 gb_ob_table_handles(struct gb_ob_handle_table *t, PVOID object)
{
	unsigned long flags;
	u32 handles;

	spin_lock_irqsave(&t->lock, flags);
	handles = gb_ob_count_handles(t->entries, t->count, object);
	spin_unlock_irqrestore(&t->lock, flags);
	return handles;
}

static bool gb_ob_has_close_procedure(struct gb_ob_type_rec *rec)
{
	return rec->body && gb_ob_init_of(rec)->CloseProcedure;
}

/* @handles: those that the process will have. The driver may refuse, or take rights away. */
static NTSTATUS gb_ob_ask_to_open(struct gb_ob_type_rec *rec, enum gb_ob_reason reason, KPROCESSOR_MODE mode,
				  PEPROCESS process, PVOID object, ACCESS_MASK *access, u32 handles)
{
	PVOID open = rec->body ? gb_ob_init_of(rec)->OpenProcedure : NULL;
	u64 granted = *access;
	NTSTATUS st;

	if (!open)
		return STATUS_SUCCESS;
	st = (NTSTATUS)gb_ob_ask_owner(open, reason, (u64)mode, (u64)(uintptr_t)process, (u64)(uintptr_t)object,
				       (u64)(uintptr_t)&granted, handles);
	if (NT_SUCCESS(st))
		*access &= (ACCESS_MASK)granted;
	return st;
}

static void gb_ob_delete_now(struct gb_ob_object *o)
{
	struct gb_ob_type_rec *rec = gb_ob_rec(o);
	PVOID proc = rec->body ? gb_ob_init_of(rec)->DeleteProcedure : NULL;
	unsigned long flags;

	if (unlikely(o->last_release)) {
		void (*last)(PVOID) = o->last_release;

		o->last_release = NULL;
		last(o->body);
		gb_ob_dereference(o->body);
		return;
	}
	if (rec->native.delete_proc)
		rec->native.delete_proc(o->body);
	else if (proc)
		gb_ob_ask_owner(proc, (u64)(uintptr_t)o->body, 0, 0, 0, 0, 0);
	gb_ob_type_count_add(rec, GB_OBT_OBJECTS, GB_OBT_HW_OBJECTS, -1);

	spin_lock_irqsave(&gb_ob_lock, flags);
	hash_del_rcu(&o->by_body);
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	call_rcu(&o->rcu, gb_ob_free_rcu);
}

/* Processes and threads are made in nt_ps.c. */
bool gb_ob_count_ps(POBJECT_TYPE type, int by)
{
	if (!type)
		return false;
	gb_ob_type_count_add(&gb_ob_types[*((u8 *)type + GB_OBT_INDEX)], GB_OBT_OBJECTS, GB_OBT_HW_OBJECTS, by);
	return true;
}

static void gb_ob_delete_work(struct work_struct *work)
{
	gb_ob_delete_now(container_of(work, struct gb_ob_object, delete_work));
}

void gb_ob_reference(PVOID object)
{
	if (!object)
		return;
	if (gb_ps_reference(object))
		return;
	if (!gb_ob_is_object(object))
		return;
	atomic64_inc(gb_ob_pointers(gb_ob_of(object)));
}

void gb_ob_on_last_release(PVOID object, void (*last_release)(PVOID))
{
	gb_ob_of(object)->last_release = last_release;
}

/* Delete procedures may block: they run in a worker when the caller cannot sleep. */
void gb_ob_dereference(PVOID object)
{
	struct gb_ob_object *o;

	if (!object)
		return;
	if (gb_ps_dereference(object))
		return;
	if (!gb_ob_is_object(object))
		return;
	o = gb_ob_of(object);
	/* Preserve the last live reference for a one-shot close procedure. A
	 * pending CLOSE can then take its own reference without reviving a
	 * deleted object. Reuse the regular passive-level deletion worker.
	 */
	if (unlikely(o->last_release)) {
		if (atomic64_add_unless(gb_ob_pointers(o), -1, 1))
			return;
	} else if (!atomic64_dec_and_test(gb_ob_pointers(o))) {
		return;
	}
	if (in_atomic() || irqs_disabled() || !gb_ob_wq) {
		INIT_WORK(&o->delete_work, gb_ob_delete_work);
		queue_work(gb_ob_wq ? gb_ob_wq : system_wq, &o->delete_work);
		return;
	}
	gb_ob_delete_now(o);
}

/* ---- Names ---- */

static bool gb_ob_name_eq(const UNICODE_STRING *a, const WCHAR *b, size_t b_chars, bool ci)
{
	size_t n = a->Length / sizeof(WCHAR), i;

	if (n != b_chars)
		return false;
	for (i = 0; i < n; i++) {
		WCHAR x = a->Buffer[i], y = b[i];

		if (ci) {
			if (x >= 'a' && x <= 'z')
				x -= 'a' - 'A';
			if (y >= 'a' && y <= 'z')
				y -= 'a' - 'A';
		}
		if (x != y)
			return false;
	}
	return true;
}

/* Directory entry by name (local directory only); gb_ob_lock held. */
static struct gb_ob_object *gb_ob_dir_find_local_locked(struct gb_ob_object *dir, const WCHAR *name,
							size_t chars, bool ci)
{
	struct gb_ob_dir *d = (struct gb_ob_dir *)dir->body;
	struct gb_ob_object *o;

	list_for_each_entry(o, &d->entries, dir_link) {
		if (gb_ob_name_eq(&o->name_info.Name, name, chars, ci))
			return o;
	}
	return NULL;
}

/* Directory entry by name (with shadow directory fallback); gb_ob_lock held. */
static struct gb_ob_object *gb_ob_dir_find_locked(struct gb_ob_object *dir, const WCHAR *name,
						  size_t chars, bool ci)
{
	struct gb_ob_object *cur = dir;
	int depth = 0;

	while (cur && depth++ < 4) {
		struct gb_ob_object *o = gb_ob_dir_find_local_locked(cur, name, chars, ci);

		if (o)
			return o;
		cur = ((struct gb_ob_dir *)cur->body)->shadow;
	}
	return NULL;
}

static bool gb_ob_type_case_insensitive(struct gb_ob_object *o)
{
	struct gb_ob_type_rec *rec = gb_ob_rec(o);

	return rec->body && (gb_ob_init_of(rec)->ObjectTypeFlags & GB_OBTYPE_CASE_INSENSITIVE);
}

/* \?? or something in it: that is a folder of the user (nt_dos_names.c). */
static bool gb_ob_is_dos_name(const WCHAR *path, size_t chars)
{
	return chars >= 3 && path[0] == '\\' && path[1] == '?' && path[2] == '?' && (chars == 3 || path[3] == '\\');
}

/*
 * Resolves a path to its directory and last component. Symbolic links in
 * the middle are followed; the final one too unless OBJ_OPENLINK. Returns the
 * referenced object when it exists, else the referenced parent directory and
 * the remaining name (into `leaf`).
 */
static NTSTATUS gb_ob_lookup(const WCHAR *path, size_t chars, ULONG attributes,
			     struct gb_ob_object **found, struct gb_ob_object **parent,
			     WCHAR *leaf, size_t *leaf_chars)
{
	WCHAR *work;
	size_t len = chars, pos, reparse = 0;
	bool ci = attributes & GB_OBJ_CASE_INSENSITIVE;
	struct gb_ob_object *cur;
	PVOID dos_names = NULL;
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;

	*found = NULL;
	if (parent)
		*parent = NULL;
	if (!chars || path[0] != '\\' || chars >= GB_OB_MAX_NAME)
		return STATUS_OBJECT_PATH_SYNTAX_BAD;
	work = kmalloc_array(GB_OB_MAX_NAME * 2, sizeof(WCHAR), GFP_KERNEL);
	if (!work)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(work, path, chars * sizeof(WCHAR));

restart:
	if (!dos_names && gb_ob_is_dos_name(work, len))
		dos_names = gb_dos_names_folder();
	spin_lock_irqsave(&gb_ob_lock, flags);
	cur = gb_ob_root;
	pos = 1;
	if (dos_names && gb_ob_is_dos_name(work, len)) {
		cur = gb_ob_of(dos_names);
		pos = min_t(size_t, 4, len);
	}
	while (pos < len) {
		size_t start = pos, n;
		struct gb_ob_object *next;
		bool last;

		while (pos < len && work[pos] != '\\')
			pos++;
		n = pos - start;
		last = pos >= len;
		if (pos < len)
			pos++;
		if (!n)
			continue;
		if (gb_ob_rec(cur)->body != gb_ob_directory_type) {
			st = STATUS_OBJECT_PATH_NOT_FOUND;
			break;
		}
		/* Inserting a new object (parent != NULL) checks only the local
		 * target directory on the final component so new entries shadow
		 * inherited names from cur->shadow instead of colliding with them.
		 */
		next = (parent && last) ?
		       gb_ob_dir_find_local_locked(cur, work + start, n, ci) :
		       gb_ob_dir_find_locked(cur, work + start, n, ci);
		if (!next) {
			if (!last) {
				st = STATUS_OBJECT_PATH_NOT_FOUND;
				break;
			}
			if (parent) {
				memcpy(leaf, work + start, n * sizeof(WCHAR));
				*leaf_chars = n;
				gb_ob_reference(cur->body);
				*parent = cur;
			}
			st = STATUS_OBJECT_NAME_NOT_FOUND;
			break;
		}
		if (gb_ob_rec(next)->body == gb_ob_symlink_type &&
		    (!last || !(attributes & GB_OBJ_OPENLINK))) {
			struct gb_ob_symlink *sl = (struct gb_ob_symlink *)next->body;
			size_t tl = sl->target.Length / sizeof(WCHAR), rest = len - pos;

			if (++reparse > GB_OB_MAX_REPARSE || tl + 1 + rest >= GB_OB_MAX_NAME * 2) {
				st = STATUS_OBJECT_PATH_NOT_FOUND;
				break;
			}
			/* target, then the rest of the path */
			memmove(work + tl + (rest ? 1 : 0), work + pos, rest * sizeof(WCHAR));
			memcpy(work, sl->target.Buffer, tl * sizeof(WCHAR));
			if (rest)
				work[tl] = '\\';
			len = tl + (rest ? 1 + rest : 0);
			spin_unlock_irqrestore(&gb_ob_lock, flags);
			goto restart;
		}
		cur = next;
		if (last) {
			gb_ob_reference(cur->body);
			*found = cur;
			break;
		}
	}
	if (pos >= len && !*found && (!parent || !*parent) && st == STATUS_SUCCESS) {
		/* the path named a directory itself, e.g. "\" */
		gb_ob_reference(cur->body);
		*found = cur;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	if (dos_names)
		gb_ob_dereference(dos_names);
	kfree(work);
	return st;
}

/* Puts a named object into its directory; the caller holds a reference to `dir`. */
static NTSTATUS gb_ob_link_name(struct gb_ob_object *o, struct gb_ob_object *dir,
				const WCHAR *leaf, size_t chars)
{
	unsigned long flags;
	bool restrict_session = false;
	u32 session = U32_MAX;

	/* Creating a section or symbolic link in a different session's namespace
	 * needs SeCreateGlobalPrivilege. Opening an existing name does not. A directory
	 * belongs to the session of who made it: programs of Cygwin make one among the
	 * global names, and their sections in it. Among the names of a session it belongs to
	 * that one: a service makes the folder of an app, and the app makes a section in it.
	 * Resolve the token before entering the namespace spinlock.
	 */
	if (!(o->attributes & GB_OBJ_KERNEL_HANDLE) &&
		(gb_ob_rec(o)->body == gb_mm_section_object_type ||
		 gb_ob_rec(o)->body == gb_ob_symlink_type)) {
		session = gb_ps_process_session_id(gb_ps_current_process());
		restrict_session = session && !gb_se_single_privilege_check(30, gb_caller_mode());
	}

	o->name_buf = kmalloc_array(chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!o->name_buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(o->name_buf, leaf, chars * sizeof(WCHAR));
	o->name_buf[chars] = 0;
	o->name_info.Name.Buffer = o->name_buf;
	o->name_info.Name.Length = (USHORT)(chars * sizeof(WCHAR));
	o->name_info.Name.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));

	spin_lock_irqsave(&gb_ob_lock, flags);
	if (gb_ob_dir_find_local_locked(dir, leaf, chars, gb_ob_type_case_insensitive(o))) {
		spin_unlock_irqrestore(&gb_ob_lock, flags);
		return STATUS_OBJECT_NAME_COLLISION;
	}
	if (restrict_session) {
		struct gb_ob_object *ancestor;

		for (ancestor = dir; ancestor; ancestor = ancestor->parent) {
			struct gb_ob_dir *d = (struct gb_ob_dir *)ancestor->body;

			if (d->session_id == U32_MAX)
				continue;
			if (d->session_id != session) {
				spin_unlock_irqrestore(&gb_ob_lock, flags);
				return STATUS_ACCESS_DENIED;
			}
			break;
		}
	}
	if (gb_ob_rec(o)->body == gb_ob_directory_type) {
		const struct gb_ob_object *above = dir;
		u32 of_parent = U32_MAX;

		for (; above && of_parent == U32_MAX; above = above->parent)
			of_parent = ((const struct gb_ob_dir *)above->body)->session_id;
		if (of_parent && of_parent != U32_MAX && ((struct gb_ob_dir *)o->body)->session_id != U32_MAX)
			((struct gb_ob_dir *)o->body)->session_id = of_parent;
	}
	o->name_info.Directory = dir->body;
	o->parent = dir;
	if (o->attributes & GB_OBJ_PERMANENT)
		o->header[GB_OB_HEADER_FLAGS] |= GB_OB_FLAG_PERMANENT;
	gb_ob_reference(dir->body);
	list_add_tail(&o->dir_link, &((struct gb_ob_dir *)dir->body)->entries);
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	return STATUS_SUCCESS;
}

/* Temporary objects leave the namespace when their last handle closes. */
static bool gb_ob_unlink_name(struct gb_ob_object *o)
{
	struct gb_ob_object *dir;
	unsigned long flags;

	spin_lock_irqsave(&gb_ob_lock, flags);
	dir = o->parent;
	if (dir) {
		list_del_init(&o->dir_link);
		o->parent = NULL;
		o->name_info.Directory = NULL;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	if (dir)
		gb_ob_dereference(dir->body);
	return dir != NULL;
}

void gb_ob_unpublish_object(PVOID obj)
{
	struct gb_ob_object *o;

	if (!obj)
		return;
	o = gb_ob_of(obj);
	if (gb_ob_unlink_name(o))
		gb_ob_dereference(obj);
}

void gb_ob_delete_left(POBJECT_TYPE type)
{
	const struct gb_ob_type_rec *rec;
	struct gb_ob_object *o, *left;
	unsigned int count = 0;
	unsigned long flags;
	int bucket;

	if (!type)
		return;
	rec = &gb_ob_types[*((u8 *)type + GB_OBT_INDEX)];
	flush_workqueue(gb_ob_wq);
	for (;;) {
		left = NULL;
		spin_lock_irqsave(&gb_ob_lock, flags);
		hash_for_each(gb_ob_by_body, bucket, o, by_body) {
			if (gb_ob_rec(o) == rec) {
				left = o;
				hash_del_rcu(&o->by_body); /* those that still point to it find nothing any more */
				break;
			}
		}
		spin_unlock_irqrestore(&gb_ob_lock, flags);
		if (!left)
			break;
		(void)gb_ob_unlink_name(left);
		rec->native.delete_proc(left->body);
		call_rcu(&left->rcu, gb_ob_free_rcu);
		count++;
	}
	if (count)
		pr_info("glassbone: %u objects were left for the end of the module (%ps)\n", count, rec->native.delete_proc);
}

void gb_ob_unpublish_device(PDEVICE_OBJECT device)
{
	gb_ob_unpublish_object(device);
}

/* ---- Types and objects ---- */

static struct gb_ob_object *gb_ob_alloc(unsigned int type_index, ULONG body_size)
{
	struct gb_ob_object *o;
	unsigned long flags;

	o = kzalloc(sizeof(*o) + body_size, GFP_KERNEL);
	if (!o)
		return NULL;
	INIT_LIST_HEAD(&o->dir_link);
	atomic64_set(gb_ob_pointers(o), 1);
	o->header[GB_OB_HEADER_TYPE_INDEX] = (u8)type_index;
	spin_lock_irqsave(&gb_ob_lock, flags);
	hash_add_rcu(gb_ob_by_body, &o->by_body, (unsigned long)o->body);
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	return o;
}

/* The rights of the object types, as NtQueryObject(ObjectTypesInformation) tells them on Windows 11: what the generic
 * rights to read, write, execute and do everything mean, and which rights exist.
 */
static const struct {
	const char *name;
	ACCESS_MASK generic[4];
	ACCESS_MASK valid;
} gb_ob_type_rights[] = {
	{ "ALPC Port", { 0x020001, 0x010001, 0x000000, 0x1f0001 }, 0x1f0001 },
	{ "ActivationObject", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x0f0003 },
	{ "Composition", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x0f0003 },
	{ "CoreMessaging", { 0x020000, 0x020000, 0x020000, 0x0f0000 }, 0x0f0000 },
	{ "Desktop", { 0x020041, 0x0200be, 0x020100, 0x0f01ff }, 0x0f01ff },
	{ "Device", { 0x120089, 0x120116, 0x1200a0, 0x1f01ff }, 0x1f01ff },
	{ "Directory", { 0x020003, 0x02000c, 0x020003, 0x0f000f }, 0x0f000f },
	{ "Driver", { 0x120089, 0x120116, 0x1200a0, 0x1f01ff }, 0x1f01ff },
	{ "DxgkCompositionObject", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x1f0003 },
	{ "DxgkDisplayManagerObject", { 0x020000, 0x020000, 0x020000, 0x1f0000 }, 0x1f0000 },
	{ "DxgkDisplayMuxSwitch", { 0x020000, 0x020000, 0x020000, 0x1f0000 }, 0x1f0000 },
	{ "DxgkSharedBundleObject", { 0x020001, 0x020003, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "DxgkSharedKeyedMutexObject", { 0x020000, 0x020000, 0x020000, 0x1f0000 }, 0x1f0000 },
	{ "DxgkSharedProtectedSessionObject", { 0x020000, 0x020000, 0x020000, 0x1f0000 }, 0x1f0000 },
	{ "DxgkSharedResource", { 0x020000, 0x020001, 0x020000, 0x0f0001 }, 0x1f0001 },
	{ "DxgkSharedSwapChainObject", { 0x020000, 0x020000, 0x020000, 0x1f0000 }, 0x1f0000 },
	{ "DxgkSharedSyncObject", { 0x020001, 0x020002, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "Event", { 0x020001, 0x020002, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "File", { 0x120089, 0x120116, 0x1200a0, 0x1f01ff }, 0x1f01ff },
	{ "IoCompletion", { 0x020001, 0x020002, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "IoCompletionReserve", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x0f0003 },
	{ "Job", { 0x020004, 0x02000b, 0x120000, 0x1f003f }, 0x1f003f },
	{ "Key", { 0x020019, 0x020006, 0x020039, 0x0f003f }, 0x1f003f },
	{ "Mutant", { 0x020001, 0x020000, 0x120000, 0x1f0001 }, 0x1f0001 },
	{ "Partition", { 0x020001, 0x020002, 0x120001, 0x1f0003 }, 0x1f0003 },
	{ "PcwObject", { 0x000001, 0x000002, 0x000000, 0x0f0003 }, 0x1f0003 },
	{ "Process", { 0x020410, 0x020bea, 0x121001, 0x1fffff }, 0x1fffff },
	{ "ProcessStateChange", { 0x020000, 0x020001, 0x020001, 0x0f0001 }, 0x1f0001 },
	{ "RawInputManager", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x0f0003 },
	{ "RegistryTransaction", { 0x120001, 0x12003e, 0x120018, 0x1f003f }, 0x1f003f },
	{ "SchedulerSharedData", { 0x020000, 0x020001, 0x020001, 0x0f0001 }, 0x1f0001 },
	{ "Section", { 0x020005, 0x020002, 0x020008, 0x0f001f }, 0x1f001f },
	{ "Semaphore", { 0x020001, 0x020002, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "Session", { 0x020001, 0x020002, 0x120001, 0x0f0003 }, 0x1f0003 },
	{ "SymbolicLink", { 0x020001, 0x020000, 0x020001, 0x0f0001 }, 0x0fffff },
	{ "Thread", { 0x020048, 0x020437, 0x121800, 0x1fffff }, 0x1fffff },
	{ "ThreadStateChange", { 0x020000, 0x020001, 0x020001, 0x0f0001 }, 0x1f0001 },
	{ "Timer", { 0x020001, 0x020002, 0x120000, 0x1f0003 }, 0x1f0003 },
	{ "TmTx", { 0x120001, 0x12003e, 0x120018, 0x1f007f }, 0x1f007f },
	{ "Token", { 0x02001a, 0x0201e0, 0x020005, 0x0f01ff }, 0x1f01ff },
	{ "TpWorkerFactory", { 0x020008, 0x020004, 0x020003, 0x0f00ff }, 0x0f00ff },
	{ "Type", { 0x020000, 0x020000, 0x020000, 0x0f0001 }, 0x1f0001 },
	{ "UserApcReserve", { 0x020001, 0x020002, 0x020000, 0x0f0003 }, 0x0f0003 },
	{ "WaitCompletionPacket", { 0x020001, 0x020001, 0x020001, 0x0f0001 }, 0x1f0001 },
	{ "WindowStation", { 0x020303, 0x02001c, 0x020060, 0x0f037f }, 0x0f037f },
};

static void gb_ob_set_type_rights(const WCHAR *name, struct gb_object_type_initializer *init)
{
	for (size_t i = 0; i < ARRAY_SIZE(gb_ob_type_rights); i++) {
		const char *known = gb_ob_type_rights[i].name;
		size_t n = 0;

		while (known[n] && name[n] == (WCHAR)known[n])
			n++;
		if (known[n] || name[n])
			continue;
		memcpy(init->GenericMapping, gb_ob_type_rights[i].generic, sizeof(init->GenericMapping));
		init->ValidAccessMask = gb_ob_type_rights[i].valid;
		return;
	}
}

NTSTATUS gb_ob_create_type(const WCHAR *name, const struct gb_object_type_initializer *init,
			   const struct gb_ob_native_procs *native, POBJECT_TYPE *out)
{
	struct gb_ob_type_rec *rec;
	struct gb_ob_object *o;
	unsigned int index;
	size_t chars = 0;
	UNICODE_STRING *uname;
	NTSTATUS st;

	while (name[chars] && chars < ARRAY_SIZE(rec->name) - 1)
		chars++;
	if (gb_ob_type_count >= GB_OB_MAX_TYPES)
		return STATUS_INSUFFICIENT_RESOURCES;
	index = gb_ob_type_count;
	rec = &gb_ob_types[index];
	/* Type objects belong to "Type", index 0, created first */
	o = gb_ob_alloc(0, GB_OBT_SIZE);
	if (!o)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(rec->name, name, chars * sizeof(WCHAR));
	rec->name[chars] = 0;
	uname = (UNICODE_STRING *)(o->body + GB_OBT_NAME);
	uname->Buffer = rec->name;
	uname->Length = (USHORT)(chars * sizeof(WCHAR));
	uname->MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
	o->body[GB_OBT_INDEX] = (u8)index;
	memcpy(o->body + GB_OBT_TYPE_INFO, init, sizeof(*init));
	gb_ob_set_type_rights(rec->name, (struct gb_object_type_initializer *)(o->body + GB_OBT_TYPE_INFO));
	rec->body = o->body;
	if (native)
		rec->native = *native;
	gb_ob_type_count++;
	o->header[GB_OB_HEADER_FLAGS] = GB_OB_FLAG_KERNEL_OBJECT | GB_OB_FLAG_PERMANENT;

	if (gb_ob_types_dir) {
		st = gb_ob_link_name(o, gb_ob_types_dir, rec->name, chars);
		if (st)
			return st;
	}
	*out = o->body;
	return STATUS_SUCCESS;
}

static int gb_ob_type_index(POBJECT_TYPE type)
{
	return type ? *((u8 *)type + GB_OBT_INDEX) : -1;
}

NTSTATUS gb_ob_create_object(POBJECT_TYPE type, const UNICODE_STRING *name, ULONG attributes,
			     HANDLE root, ULONG body_size, PVOID *out)
{
	struct gb_ob_object *o;
	int index = gb_ob_type_index(type);
	WCHAR *rbuf = NULL;
	size_t rchars = 0;

	if (index < 0 || !out)
		return STATUS_INVALID_PARAMETER;
	*out = NULL;
	if (root && name && name->Length && name->Buffer && name->Buffer[0] != '\\') {
		PVOID root_obj = NULL;
		UNICODE_STRING rname;
		NTSTATUS rst;

		rst = gb_ob_reference_by_handle(root, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(rst))
			return rst;
		rbuf = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
		if (!rbuf) {
			gb_ob_dereference(root_obj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		rst = gb_ob_query_name(root_obj, &rname, rbuf, GB_OB_MAX_NAME);
		gb_ob_dereference(root_obj);
		if (!NT_SUCCESS(rst)) {
			kfree(rbuf);
			return rst;
		}
		rchars = rname.Length / sizeof(WCHAR);
	}
	o = gb_ob_alloc((unsigned int)index, body_size);
	if (!o) {
		kfree(rbuf);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	o->attributes = attributes;
	if (type == gb_se_token_type || type == gb_ps_job_type)
		o->creator_level = gb_se_current_level();
	if (gb_ob_init_of(&gb_ob_types[index])->DeleteProcedure)
		o->session = gb_ps_process_session_id(gb_ps_current_process());
	if (name && name->Length) {
		/* Captured until ObInsertObject puts it into the namespace */
		size_t chars = name->Length / sizeof(WCHAR);
		bool need_sep = rchars > 0 && rbuf[rchars - 1] != '\\';
		size_t total = rchars + (need_sep ? 1 : 0) + chars;

		o->name_buf = kmalloc_array(total + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!o->name_buf) {
			kfree(rbuf);
			gb_ob_dereference(o->body);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		if (rchars) {
			memcpy(o->name_buf, rbuf, rchars * sizeof(WCHAR));
			if (need_sep)
				o->name_buf[rchars] = '\\';
		}
		memcpy(o->name_buf + rchars + (need_sep ? 1 : 0),
		       name->Buffer, chars * sizeof(WCHAR));
		o->name_buf[total] = 0;
		o->name_info.Name.Buffer = o->name_buf;
		o->name_info.Name.Length = (USHORT)(total * sizeof(WCHAR));
		o->name_info.Name.MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
	}
	kfree(rbuf);
	if (attributes & GB_OBJ_KERNEL_HANDLE)
		o->header[GB_OB_HEADER_FLAGS] |= GB_OB_FLAG_KERNEL_OBJECT;
	gb_ob_type_count_add(&gb_ob_types[index], GB_OBT_OBJECTS, GB_OBT_HW_OBJECTS, 1);
	*out = o->body;
	return STATUS_SUCCESS;
}

/* ---- Handle tables ---- */

void *gb_ob_get_kernel_table(void)
{
	return (void *)gb_ob_kernel_table;
}

static struct gb_ob_handle_table *gb_ob_table_new(void)
{
	struct gb_ob_handle_table *t = kzalloc(sizeof(*t), GFP_KERNEL);

	if (t)
		spin_lock_init(&t->lock);
	return t;
}

static void *gb_ob_table_ctor(void)
{
	return gb_ob_table_new();
}

static struct gb_ob_handle_table *gb_ob_current_table(bool kernel)
{
	PEPROCESS p;

	if (kernel)
		return gb_ob_kernel_table;
	p = gb_ps_current_process();
	if (!p || p == gb_ps_system_process())
		return gb_ob_kernel_table;
	return gb_ps_process_handle_table(p, gb_ob_table_ctor);
}

bool gb_ob_is_kernel_handle(HANDLE handle)
{
	u64 v = (u64)(uintptr_t)handle;

	return (v & GB_OB_KERNEL_HANDLE_EXT) == GB_OB_KERNEL_HANDLE_EXT &&
	       (v & GB_OB_KERNEL_HANDLE_BIT) && v < (u64)-6LL;
}

static HANDLE gb_ob_handle_value(size_t index, bool kernel)
{
	const u64 value = (u64)index * GB_OB_HANDLE_STEP;

	return (HANDLE)(uintptr_t)(kernel ? value | GB_OB_KERNEL_HANDLE_EXT | GB_OB_KERNEL_HANDLE_BIT : value);
}

static long gb_ob_handle_index(HANDLE handle)
{
	/* The low two bits are caller-owned tags. Keep pseudo-handle and
	 * kernel/user classification on the original value.
	 */
	u64 value = (u64)(uintptr_t)handle;

	if (gb_ob_is_kernel_handle(handle))
		value &= ~(GB_OB_KERNEL_HANDLE_EXT | GB_OB_KERNEL_HANDLE_BIT);
	value /= GB_OB_HANDLE_STEP;
	/* Process handles stay below 2^31 */
	return value && value < GB_OB_TABLE_MAX ? (long)value : -1;
}

/* Under the table's lock */
static void gb_ob_entry_release(struct gb_ob_handle_table *t, size_t index)
{
	t->entries[index].object = NULL;
	t->entries[index].next_free = t->free;
	t->free = (u32)index;
}

/* Under the table's lock: a free entry, or 0 when the table has to grow */
static size_t gb_ob_entry_take(struct gb_ob_handle_table *t)
{
	size_t index = t->free;

	if (index) {
		t->free = t->entries[index].next_free;
		return index;
	}
	index = t->next % GB_OB_TABLE_PAGE ? t->next : t->next + 1;
	if (index >= t->count)
		return 0;
	t->next = index + 1;
	return index;
}

/* Stores a referenced object in a table; the reference moves into the entry. */
static NTSTATUS gb_ob_table_add_flags(struct gb_ob_handle_table *t, PVOID object,
				      ACCESS_MASK access, u32 attributes,
				      bool no_rights_upgrade, size_t *index_out, u64 *serial)
{
	struct gb_ob_handle_entry *grown;
	unsigned long flags;
	size_t at, cap;

	for (;;) {
		spin_lock_irqsave(&t->lock, flags);
		if (t->dead) {
			spin_unlock_irqrestore(&t->lock, flags);
			return STATUS_PROCESS_IS_TERMINATING;
		}
		at = gb_ob_entry_take(t);
		if (at) {
			t->entries[at] = (struct gb_ob_handle_entry){
				.object = object, .access = access, .attributes = attributes,
				.no_rights_upgrade = no_rights_upgrade, .serial = ++t->serial,
			};
			if (serial)
				*serial = t->serial;
			spin_unlock_irqrestore(&t->lock, flags);
			*index_out = at;
			return STATUS_SUCCESS;
		}
		cap = t->count;
		spin_unlock_irqrestore(&t->lock, flags);
		if (cap >= GB_OB_TABLE_MAX)
			return STATUS_INSUFFICIENT_RESOURCES;

		grown = kvcalloc(cap ? cap * 2 : GB_OB_TABLE_INITIAL, sizeof(*grown), GFP_KERNEL);
		if (!grown)
			return STATUS_INSUFFICIENT_RESOURCES;
		spin_lock_irqsave(&t->lock, flags);
		if (!t->dead && t->count == cap) {
			if (cap)
				memcpy(grown, t->entries, cap * sizeof(*grown));
			swap(t->entries, grown);
			t->count = cap ? cap * 2 : GB_OB_TABLE_INITIAL;
		}
		spin_unlock_irqrestore(&t->lock, flags);
		kvfree(grown);
	}
}

static NTSTATUS gb_ob_table_add(struct gb_ob_handle_table *t, PVOID object, ACCESS_MASK access,
				u32 attributes, size_t *index_out, u64 *serial)
{
	return gb_ob_table_add_flags(t, object, access, attributes, false, index_out, serial);
}

static NTSTATUS gb_ob_new_handle(PVOID object, ACCESS_MASK access, ULONG attributes, enum gb_ob_reason reason,
				 KPROCESSOR_MODE mode, PHANDLE handle)
{
	bool kernel = attributes & GB_OBJ_KERNEL_HANDLE;
	struct gb_ob_handle_table *t = gb_ob_current_table(kernel);
	struct gb_ob_type_rec *rec = gb_ob_rec_any(object);
	size_t index;
	NTSTATUS st;

	if (!t)
		return STATUS_INSUFFICIENT_RESOURCES;
	access = gb_ob_map_grant(rec, access);
	atomic64_inc(gb_ob_handles_any(object));
	if (rec->body && gb_ob_init_of(rec)->OpenProcedure) {
		st = gb_ob_ask_to_open(rec, reason, mode,
				       t == gb_ob_kernel_table ? gb_ps_system_process() : gb_ps_current_process(),
				       object, &access, gb_ob_table_handles(t, object) + 1);
		if (!NT_SUCCESS(st)) {
			atomic64_dec(gb_ob_handles_any(object));
			return st;
		}
	}
	gb_ob_reference(object);
	st = gb_ob_table_add(t, object, access, attributes & GB_OBJ_INHERIT, &index, NULL);
	if (st) {
		atomic64_dec(gb_ob_handles_any(object));
		gb_ob_dereference(object);
		return st;
	}
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
	*handle = gb_ob_handle_value(index, t == gb_ob_kernel_table);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ob_create_handle(PVOID object, ACCESS_MASK access, ULONG attributes, PHANDLE handle)
{
	return gb_ob_new_handle(object, access, attributes, GB_OB_CREATE_HANDLE, KernelMode, handle);
}

NTSTATUS gb_ob_open_handle(PVOID object, ACCESS_MASK access, ULONG attributes, KPROCESSOR_MODE mode, PHANDLE handle)
{
	return gb_ob_new_handle(object, access, attributes, GB_OB_OPEN_HANDLE, mode, handle);
}

static struct gb_ob_handle_table *gb_ob_table_for(HANDLE handle)
{
	return gb_ob_current_table(gb_ob_is_kernel_handle(handle));
}

/* References the object of a handle of the table `t`. */
static NTSTATUS gb_ob_table_snapshot(struct gb_ob_handle_table *t, HANDLE handle,
				     struct gb_ob_handle_entry *entry)
{
	long i = gb_ob_handle_index(handle);
	unsigned long flags;

	entry->object = NULL;
	if (!t || i < 0)
		return STATUS_INVALID_HANDLE;
	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object) {
		*entry = t->entries[i];
		gb_ob_reference(entry->object);
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return entry->object ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

static NTSTATUS gb_ob_table_reference(struct gb_ob_handle_table *t, HANDLE handle,
				      PVOID *object, ACCESS_MASK *granted)
{
	struct gb_ob_handle_entry entry;
	NTSTATUS st = gb_ob_table_snapshot(t, handle, &entry);

	*object = entry.object;
	if (!st && granted)
		*granted = entry.access;
	return st;
}

#define GB_OB_CURRENT_PROCESS ((HANDLE)(intptr_t)-1)
#define GB_OB_CURRENT_THREAD  ((HANDLE)(intptr_t)-2)

#define GB_OB_ALL_OF_PROCESS 0x001FFFFFU /* PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS */

NTSTATUS gb_ob_reference_by_handle(HANDLE handle, POBJECT_TYPE type, PVOID *object,
				   ACCESS_MASK *granted)
{
	PVOID obj;
	NTSTATUS st;

	*object = NULL;
	/* The current process and thread are in no table. Who names them this way can do everything with them. */
	if (handle == GB_OB_CURRENT_PROCESS || handle == GB_OB_CURRENT_THREAD) {
		const bool is_process = handle == GB_OB_CURRENT_PROCESS;

		if (type && type != (is_process ? gb_ps_process_type : gb_ps_thread_type))
			return STATUS_OBJECT_TYPE_MISMATCH;
		obj = is_process ? (PVOID)gb_ps_current_process() : (PVOID)gb_ps_current_thread();
		if (!obj || !gb_ps_reference(obj))
			return is_process ? STATUS_PROCESS_IS_TERMINATING : STATUS_THREAD_IS_TERMINATING;
		if (granted)
			*granted = GB_OB_ALL_OF_PROCESS;
		*object = obj;
		return STATUS_SUCCESS;
	}
	st = gb_ob_table_reference(gb_ob_table_for(handle), handle, &obj, granted);
	if (st)
		return st;
	if (type && gb_ob_rec_any(obj)->body != type) {
		gb_ob_dereference(obj);
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	*object = obj;
	return STATUS_SUCCESS;
}

NTSTATUS gb_ob_reference_granted(HANDLE handle, POBJECT_TYPE type, ACCESS_MASK required,
				 PVOID *object)
{
	ACCESS_MASK granted = 0;
	NTSTATUS st;

	/* Check the grant captured with this reference. Looking the handle up
	 * again would race a concurrent close and slot reuse.
	 */
	st = gb_ob_reference_by_handle(handle, type, object, &granted);
	if (!NT_SUCCESS(st))
		return st;
	if (required & ~granted) {
		gb_ob_dereference(*object);
		*object = NULL;
		return STATUS_ACCESS_DENIED;
	}
	return STATUS_SUCCESS;
}

/* An abandoned snapshot has no matching driver OpenProcedure. If its
 * reservation was the last handle, still finish native last-close work.
 * @process_left: handles of the object that the process still has
 */
static void gb_ob_drop_handle(PEPROCESS process, PVOID object, bool opened, u32 process_left)
{
	struct gb_ob_type_rec *rec = gb_ob_rec_any(object);
	PVOID close = rec->body ? gb_ob_init_of(rec)->CloseProcedure : NULL;
	s64 left = atomic64_dec_return(gb_ob_handles_any(object));

	if (rec->native.close_proc && (opened || !left))
		rec->native.close_proc(process, object, (ULONG)(left + 1));
	else if (opened && close)
		gb_ob_ask_owner(close, (u64)(uintptr_t)process, (u64)(uintptr_t)object, process_left + 1, (u64)(left + 1), 0, 0);
	if (opened)
		gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, -1);
	if (!left && !gb_ob_is_ps(object)) {
		struct gb_ob_object *o = gb_ob_of(object);

		if (!(o->header[GB_OB_HEADER_FLAGS] & GB_OB_FLAG_PERMANENT))
			gb_ob_unlink_name(o);
	}
	gb_ob_dereference(object);
}

/* The handle has left the table `t`. */
static void gb_ob_handle_closed(struct gb_ob_handle_table *t, PEPROCESS process, PVOID object)
{
	const bool counts = gb_ob_has_close_procedure(gb_ob_rec_any(object));

	gb_ob_drop_handle(t == gb_ob_kernel_table && counts ? gb_ps_system_process() : process, object, true,
			  counts ? gb_ob_table_handles(t, object) : 0);
}

/*
 * Pin an object's handle count without creating a handle-table slot.
 * Keeps non-permanent named objects (e.g. AppContainer directories/symlinks
 * attached to a LowBox token) linked in the namespace even after the creator
 * closes its own handles. Balanced by gb_ob_unpin_object_handle().
 */
void gb_ob_pin_object_handle(PVOID object)
{
	struct gb_ob_type_rec *rec;

	if (!object || (!gb_ob_is_ps(object) && !gb_ob_is_object(object)))
		return;
	rec = gb_ob_rec_any(object);
	gb_ob_reference(object);
	atomic64_inc(gb_ob_handles_any(object));
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
}

void gb_ob_unpin_object_handle(PVOID object)
{
	struct gb_ob_type_rec *rec;

	if (!object || (!gb_ob_is_ps(object) && !gb_ob_is_object(object)))
		return;
	rec = gb_ob_rec_any(object);
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, -1);
	gb_ob_drop_handle(gb_ps_system_process(), object, false, 0);
}

/* Closes a handle of the table `t`, which belongs to `process`. */
static NTSTATUS gb_ob_table_close_checked(struct gb_ob_handle_table *t, PEPROCESS process,
					  HANDLE handle, u64 serial, KPROCESSOR_MODE mode)
{
	long i = gb_ob_handle_index(handle);
	struct gb_ob_type_rec *rec;
	unsigned long flags;
	PVOID obj = NULL, okay;
	NTSTATUS st = STATUS_INVALID_HANDLE;

	if (!t || i < 0)
		return STATUS_INVALID_HANDLE;
	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object &&
	    (!serial || t->entries[i].serial == serial)) {
		obj = t->entries[i].object;
		serial = t->entries[i].serial;
		gb_ob_reference(obj);
	}
	spin_unlock_irqrestore(&t->lock, flags);
	if (!obj)
		return STATUS_INVALID_HANDLE;

	rec = gb_ob_rec_any(obj);
	okay = rec->body ? gb_ob_init_of(rec)->OkayToCloseProcedure : NULL;
	if (okay && !(u8)gb_ob_ask_owner(okay, (u64)(uintptr_t)process, (u64)(uintptr_t)obj, (u64)(uintptr_t)handle, mode, 0, 0)) {
		gb_ob_dereference(obj);
		return STATUS_HANDLE_NOT_CLOSABLE;
	}

	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object == obj && t->entries[i].serial == serial) {
		if (t->entries[i].attributes & GB_OB_PROTECT_CLOSE)
			st = STATUS_HANDLE_NOT_CLOSABLE;
		else {
			gb_ob_entry_release(t, (size_t)i);
			st = STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&t->lock, flags);
	gb_ob_dereference(obj);
	if (st)
		return st;
	gb_ob_handle_closed(t, process, obj);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_ob_table_close(struct gb_ob_handle_table *t, PEPROCESS process, HANDLE handle)
{
	return gb_ob_table_close_checked(t, process, handle, 0, KernelMode);
}

NTSTATUS gb_ob_close_handle(HANDLE handle)
{
	return gb_ob_table_close(gb_ob_table_for(handle), gb_ps_current_process(), handle);
}

/*
 * Closes every handle of a process whose task is gone (called from a worker).
 * The entries leave the table under its lock, so other processes duplicating
 * into it see a dead, empty table; the table itself is freed with the EPROCESS.
 */
void gb_ob_destroy_handle_table(PEPROCESS process, void *table)
{
	struct gb_ob_handle_table *t = table;
	struct gb_ob_handle_entry *entries;
	unsigned long flags;
	size_t i, count;

	if (!t)
		return;
	spin_lock_irqsave(&t->lock, flags);
	t->dead = true;
	entries = t->entries;
	count = t->count;
	t->entries = NULL;
	t->count = 0;
	t->next = 0;
	t->free = 0;
	spin_unlock_irqrestore(&t->lock, flags);
	for (i = 0; i < count; i++) {
		PVOID object = entries[i].object;

		if (object)
			gb_ob_drop_handle(process, object, true, gb_ob_has_close_procedure(gb_ob_rec_any(object)) ?
					  gb_ob_count_handles(entries + i + 1, count - i - 1, object) : 0);
	}
	kvfree(entries);
}

void gb_ob_free_handle_table_memory(void *table)
{
	struct gb_ob_handle_table *t = table;

	if (!t)
		return;
	kvfree(t->entries);
	kfree(t);
}

bool gb_ob_find_handle_for_object(PEPROCESS process, PVOID object, POBJECT_TYPE type,
				  ULONG match_attrs, ACCESS_MASK match_access,
				  PHANDLE out_handle)
{
	struct gb_ob_handle_table *t;
	bool kernel = false;
	unsigned long flags;
	size_t i;

	if (out_handle)
		*out_handle = NULL;
	if (!process)
		process = gb_ps_current_process();
	if (!process || process == gb_ps_system_process()) {
		t = gb_ob_kernel_table;
		kernel = true;
	} else {
		t = gb_ps_process_handle_table(process, NULL);
	}
	if (!t)
		return false;

	spin_lock_irqsave(&t->lock, flags);
	if (!t->dead) {
		for (i = 0; i < t->count; i++) {
			struct gb_ob_handle_entry *e = &t->entries[i];

			if (!e->object)
				continue;
			if (object && e->object != object)
				continue;
			if (type && gb_ob_type_of(e->object) != type)
				continue;
			if (match_attrs && (e->attributes & match_attrs) != match_attrs)
				continue;
			if (match_access && (e->access & match_access) != match_access)
				continue;
			if (out_handle)
				*out_handle = gb_ob_handle_value(i, kernel);
			spin_unlock_irqrestore(&t->lock, flags);
			return true;
		}
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return false;
}

static struct gb_ob_handle_table *gb_ob_process_table(PEPROCESS process)
{
	if (!process || process == gb_ps_system_process())
		return NULL;
	return gb_ps_process_handle_table(process, gb_ob_table_ctor);
}

/* The caller's process handle authorizes the operation. Keep the exact
 * referenced EPROCESS until after publication or rollback.
 */
static NTSTATUS gb_ob_dup_process(PEPROCESS caller, HANDLE handle, PEPROCESS *result)
{
	PEPROCESS process;
	PVOID object;
	ACCESS_MASK grant;
	NTSTATUS st;

	*result = NULL;
	if (!caller || caller == gb_ps_system_process() || caller != gb_ps_process_of_task(current))
		return STATUS_ACCESS_DENIED;
	if (handle == GB_CURRENT_PROCESS_HANDLE) {
		if (!gb_ps_reference(caller))
			return STATUS_INVALID_HANDLE;
		process = caller;
	} else {
		if (!handle || gb_ob_is_kernel_handle(handle))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_by_handle(handle, gb_ps_process_type, &object, &grant);
		if (st)
			return st;
		if (!(grant & GB_OB_PROCESS_DUP_HANDLE)) {
			gb_ob_dereference(object);
			return STATUS_ACCESS_DENIED;
		}
		process = object;
	}
	if (process == gb_ps_system_process() || gb_ps_has_ended(process)) {
		st = process == gb_ps_system_process() ? STATUS_ACCESS_DENIED :
							STATUS_PROCESS_IS_TERMINATING;
		gb_ps_dereference(process);
		return st;
	}
	*result = process;
	return STATUS_SUCCESS;
}

/* Only roll back this newly created slot. A protected duplicate has not
 * been delivered to its caller yet, so ordinary close protection and veto
 * callbacks do not apply. A concurrently reused slot belongs to its new owner.
 */
static void gb_ob_undo_duplicate(struct gb_ob_handle_table *table, PEPROCESS process,
				 size_t index, u64 serial)
{
	unsigned long flags;
	PVOID object = NULL;

	spin_lock_irqsave(&table->lock, flags);
	if (index < table->count && table->entries[index].serial == serial) {
		object = table->entries[index].object;
		gb_ob_entry_release(table, index);
	}
	spin_unlock_irqrestore(&table->lock, flags);
	if (object)
		gb_ob_handle_closed(table, process, object);
}

static NTSTATUS gb_ob_publish_duplicate(struct gb_ob_handle_table *table, PEPROCESS target,
					const struct gb_ob_handle_entry *entry,
					ACCESS_MASK desired, u32 attrs, u32 options,
					size_t *index, u64 *serial)
{
	PVOID object = entry->object;
	struct gb_ob_type_rec *rec = gb_ob_rec_any(object);
	ACCESS_MASK granted = entry->access;
	bool no_upgrade = entry->no_rights_upgrade ||
			  !!(options & GB_OB_DUP_NO_RIGHTS_UPGRADE);
	NTSTATUS st;

	st = gb_ob_duplicate_grant_obj(rec, object, entry->no_rights_upgrade,
				       UserMode, options, desired, &granted);
	if (st)
		return st;
	atomic64_inc(gb_ob_handles_any(object));
	if (rec->body && gb_ob_init_of(rec)->OpenProcedure) {
		st = gb_ob_ask_to_open(rec, GB_OB_DUPLICATE_HANDLE, UserMode, target, object, &granted,
				       gb_ob_table_handles(table, object) + 1);
		if (!NT_SUCCESS(st)) {
			atomic64_dec(gb_ob_handles_any(object));
			return st;
		}
	}
	gb_ob_reference(object);
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
	st = gb_ob_table_add_flags(table, object, granted, attrs, no_upgrade, index, serial);
	if (st)
		gb_ob_handle_closed(table, target, object);
	return st;
}

/* NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess, TargetHandle, DesiredAccess, HandleAttributes, Options) */
NTSTATUS gb_svc_NtDuplicateObject(const u64 *a)
{
	PEPROCESS caller = gb_ps_current_process(), source = NULL, target = NULL;
	struct gb_ob_handle_table *src_table = NULL, *dst_table = NULL;
	struct gb_ob_handle_entry entry = { 0 };
	HANDLE src = (HANDLE)(uintptr_t)a[1];
	u64 __user *out = (u64 __user *)(uintptr_t)a[3];
	u32 attrs = (u32)a[5], options = (u32)a[6];
	bool close_source = options & GB_OB_DUP_CLOSE_SOURCE;
	bool pseudo = a[1] == (u64)-1 || a[1] == (u64)-2;
	size_t index = 0;
	u64 serial = 0;
	NTSTATUS st;

	st = gb_ob_dup_process(caller, (HANDLE)(uintptr_t)a[0], &source);
	if (st)
		return st;
	if (pseudo) {
		/*
		 * NtCurrentProcess (-1) resolves to SourceProcessHandle's EPROCESS
		 * (including remote process handles, e.g. csrss.exe SxS activation
		 * context creation). NtCurrentThread (-2) resolves to the calling
		 * thread. SourceProcessHandle already passed PROCESS_DUP_HANDLE
		 * validation in gb_ob_dup_process(); CLOSE_SOURCE is a no-op.
		 */
		entry.object = a[1] == (u64)-1 ? (PVOID)source : (PVOID)gb_ps_current_thread();
		if (!entry.object || !gb_ps_reference(entry.object)) {
			entry.object = NULL;
			st = STATUS_INVALID_HANDLE;
			goto out;
		}
		entry.access = gb_ob_map_grant(gb_ob_rec_any(entry.object), GB_GENERIC_ALL);
	} else {
		if (gb_ob_is_kernel_handle(src)) {
			st = STATUS_INVALID_HANDLE;
			goto out;
		}
		src_table = gb_ps_process_handle_table(source, NULL);
		st = gb_ob_table_snapshot(src_table, src, &entry);
		if (st)
			goto out;
	}
	if (close_source && (entry.attributes & GB_OB_PROTECT_CLOSE)) {
		st = STATUS_HANDLE_NOT_CLOSABLE;
		goto out;
	}
	if (a[2]) {
		st = gb_ob_dup_process(caller, (HANDLE)(uintptr_t)a[2], &target);
		if (st)
			goto finish;
	} else if (!close_source) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (options & GB_OB_DUP_SAME_ATTRIBUTES)
		attrs = entry.attributes;
	if (attrs & ~(GB_OBJ_INHERIT | GB_OB_PROTECT_CLOSE)) {
		st = STATUS_INVALID_PARAMETER;
		goto finish;
	}
	if (!target)
		goto finish;
	dst_table = gb_ob_process_table(target);
	if (!dst_table) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto finish;
	}
	/* A protected process stays closed also for handles that somebody else passes on. */
	if (gb_ps_is_process(entry.object) || gb_ps_is_thread(entry.object)) {
		const bool thread = gb_ps_is_thread(entry.object);

		st = gb_ps_check_protection(target, thread ? gb_ps_thread_process(entry.object) :
							     (PEPROCESS)entry.object,
					    options & GB_OB_DUP_SAME_ACCESS ?
					    entry.access : (ACCESS_MASK)a[4], thread);
		if (!NT_SUCCESS(st))
			goto finish;
	}
	st = gb_ob_publish_duplicate(dst_table, target, &entry, (ACCESS_MASK)a[4],
				     attrs, options, &index, &serial);

finish:
	/* Once accepted, CLOSE_SOURCE also applies to a failed duplication. */
	if (close_source && !pseudo) {
		NTSTATUS closed = gb_ob_table_close_checked(src_table, source, src,
							    entry.serial, UserMode);

		if (!st)
			st = closed;
	}
	if (serial) {
		u64 handle = (u64)(uintptr_t)gb_ob_handle_value(index, false);

		if (!st && out && put_user(handle, out))
			st = STATUS_ACCESS_VIOLATION;
		if (st)
			gb_ob_undo_duplicate(dst_table, target, index, serial);
	}
out:
	if (entry.object)
		gb_ob_dereference(entry.object);
	if (target)
		gb_ps_dereference(target);
	gb_ps_dereference(source);
	return st;
}

/* Kernel-mode ObDuplicateObject(SourceProcess, SourceHandle, TargetProcess, ...) */
NTSTATUS gb_ob_duplicate_object(PEPROCESS src_proc, HANDLE src_h,
				PEPROCESS dst_proc, PHANDLE dst_h,
				ACCESS_MASK access, ULONG attrs,
				ULONG options, KPROCESSOR_MODE prev_mode)
{
	struct gb_ob_handle_table *st_table = NULL, *t = NULL;
	struct gb_ob_handle_entry src_entry = { 0 };
	struct gb_ob_type_rec *rec;
	ACCESS_MASK granted = 0;
	PVOID object = NULL;
	bool pseudo = src_h == (HANDLE)(uintptr_t)-1 || src_h == (HANDLE)(uintptr_t)-2;
	bool src_nru = false;
	size_t index;
	NTSTATUS st;

	if (dst_h)
		*dst_h = NULL;
	if (!src_proc)
		src_proc = gb_ps_current_process();
	if (!src_proc)
		return STATUS_INVALID_PARAMETER;

	if (pseudo) {
		object = src_h == (HANDLE)(uintptr_t)-1 ?
			 (PVOID)src_proc : (PVOID)gb_ps_current_thread();
		if (!object || !gb_ps_reference(object))
			return STATUS_INVALID_HANDLE;
		granted = gb_ob_map_grant(gb_ob_rec_any(object), GB_GENERIC_ALL);
	} else {
		if (prev_mode != KernelMode && gb_ob_is_kernel_handle(src_h))
			return STATUS_INVALID_HANDLE;
		if (gb_ob_is_kernel_handle(src_h))
			st_table = gb_ob_kernel_table;
		else
			st_table = gb_ob_process_table(src_proc);
		if (!st_table)
			return STATUS_INVALID_HANDLE;

		st = gb_ob_table_snapshot(st_table, src_h, &src_entry);
		if (st)
			return st;
		object = src_entry.object;
		granted = src_entry.access;
		src_nru = src_entry.no_rights_upgrade;
	}

	if (!dst_proc) {
		if ((options & GB_OB_DUP_CLOSE_SOURCE) && !pseudo)
			gb_ob_table_close(st_table, src_proc, src_h);
		gb_ob_dereference(object);
		return STATUS_SUCCESS;
	}

	if (!dst_h) {
		gb_ob_dereference(object);
		return STATUS_INVALID_PARAMETER;
	}

	if (prev_mode == KernelMode && (attrs & GB_OBJ_KERNEL_HANDLE))
		t = gb_ob_kernel_table;
	else
		t = gb_ob_process_table(dst_proc);
	if (!t) {
		gb_ob_dereference(object);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	rec = gb_ob_rec_any(object);
	st = gb_ob_duplicate_grant_obj(rec, object, src_nru, prev_mode, options, access, &granted);
	if (st) {
		gb_ob_dereference(object);
		return st;
	}
	atomic64_inc(gb_ob_handles_any(object));
	if (rec->body && gb_ob_init_of(rec)->OpenProcedure) {
		st = gb_ob_ask_to_open(rec, GB_OB_DUPLICATE_HANDLE, prev_mode,
				       t == gb_ob_kernel_table ? gb_ps_system_process() : dst_proc, object, &granted,
				       gb_ob_table_handles(t, object) + 1);
		if (!NT_SUCCESS(st)) {
			atomic64_dec(gb_ob_handles_any(object));
			gb_ob_dereference(object);
			return st;
		}
	}

	/* The reference from gb_ob_table_reference moves into the new table entry. */
	st = gb_ob_table_add(t, object, granted, attrs & GB_OBJ_INHERIT, &index, NULL);
	if (st) {
		atomic64_dec(gb_ob_handles_any(object));
		gb_ob_dereference(object);
		return st;
	}
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
	*dst_h = gb_ob_handle_value(index, t == gb_ob_kernel_table);
	if ((options & GB_OB_DUP_CLOSE_SOURCE) && !pseudo)
		gb_ob_table_close(st_table, src_proc, src_h);
	return STATUS_SUCCESS;
}

/* Reserve entries in the creator before fork. The reservation pins the
 * original object, grant and numeric slot even if the creator closes and
 * reuses the handle before exec. Only adoption needs the target EPROCESS.
 */
struct gb_ob_inheritance {
	struct gb_ob_handle_entry *entries;
	size_t cap, next, transferred;
	u32 free;
};

static void gb_ob_drop_inheritance(struct gb_ob_inheritance *table, PEPROCESS target,
				   size_t prepared)
{
	size_t i;

	if (!table)
		return;
	if (table->entries) {
		for (i = 0; i < table->next; i++) {
			PVOID object = table->entries[i].object;

			if (object)
				gb_ob_drop_handle(target, object, i < prepared, i < prepared ?
						  gb_ob_count_handles(table->entries + i + 1, prepared - i - 1, object) : 0);
		}
		kvfree(table->entries);
	}
	kfree(table);
}

void gb_ob_cancel_inheritance(struct gb_ob_inheritance *table)
{
	gb_ob_drop_inheritance(table, NULL, 0);
}

NTSTATUS gb_ob_capture_inheritance(PEPROCESS source, u64 handles, u32 count,
				    struct gb_ob_inheritance **result)
{
	struct gb_ob_handle_table *src;
	struct gb_ob_inheritance *table;
	struct gb_ob_handle_entry *entries = NULL;
	u64 __user *list = (u64 __user *)(uintptr_t)handles;
	unsigned long *selected = NULL, flags;
	size_t i, cap = 0, end = 0, next = 0, transferred = 0, known;
	NTSTATUS st = STATUS_SUCCESS;

	*result = NULL;
	if (!source || (!!list != !!count) || count > GB_OB_TABLE_MAX)
		return STATUS_INVALID_PARAMETER;
	table = kzalloc(sizeof(*table), GFP_KERNEL);
	if (!table)
		return STATUS_INSUFFICIENT_RESOURCES;
	src = gb_ps_process_handle_table(source, NULL);
	if (!src) {
		st = list ? STATUS_INVALID_HANDLE : STATUS_SUCCESS;
		goto out;
	}
	if (list) {
		/* A mark for each handle there is. 128 kB in one piece for all there can be is more than a busy system has. */
		known = min_t(size_t, READ_ONCE(src->count), GB_OB_TABLE_MAX);
		selected = kvcalloc(BITS_TO_LONGS(known) + 1, sizeof(*selected), GFP_KERNEL);
		if (!selected) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto out;
		}
		for (i = 0; i < count; i++) {
			u64 h;
			long at;

			if (get_user(h, list + i)) {
				st = STATUS_ACCESS_VIOLATION;
				goto out;
			}
			at = gb_ob_handle_index((HANDLE)(uintptr_t)h);
			if (h >> 31 || at < 0 || (size_t)at >= known) {
				if (unlikely(gb_trace_session))
					pr_info("glassbone: inherit list rejects handle %#llx (not a table handle)\n",
						h);
				st = STATUS_INVALID_HANDLE;
				goto out;
			}
			__set_bit(at, selected);
			end = max_t(size_t, end, (size_t)at + 1);
		}
	}
	for (;;) {
		spin_lock_irqsave(&src->lock, flags);
		if (src->dead) {
			st = STATUS_PROCESS_IS_TERMINATING;
			goto unlock;
		}
		if (cap >= src->count)
			break;
		cap = src->count;
		spin_unlock_irqrestore(&src->lock, flags);
		kvfree(entries);
		entries = kvcalloc(cap, sizeof(*entries), GFP_KERNEL);
		if (!entries) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto out;
		}
	}
	/* Validate the entire requested list under the same lock as the snapshot. */
	if (selected) {
		if (end > src->count) {
			if (unlikely(gb_trace_session))
				pr_info("glassbone: inherit list rejects handle %#zx (beyond table)\n",
					(size_t)gb_ob_handle_value(end - 1, false));
			st = STATUS_INVALID_HANDLE;
			goto unlock;
		}
		for_each_set_bit(i, selected, end) {
			const struct gb_ob_handle_entry *e = &src->entries[i];

			if (!e->object || !(e->attributes & GB_OBJ_INHERIT)) {
				if (unlikely(gb_trace_session))
					pr_info("glassbone: inherit list rejects handle %#zx (%s)\n",
						(size_t)gb_ob_handle_value(i, false),
						e->object ? "not inheritable" : "no object");
				st = STATUS_INVALID_HANDLE;
				goto unlock;
			}
		}
	}
	for (i = 0; i < src->count; i++) {
		struct gb_ob_handle_entry *e = &src->entries[i];

		if (selected && !test_bit(i, selected))
			continue;
		if (!e->object || !(e->attributes & GB_OBJ_INHERIT))
			continue;
		entries[i] = *e;
		entries[i].serial = transferred + 1;
		gb_ob_reference(e->object);
		atomic64_inc(gb_ob_handles_any(e->object));
		next = i + 1;
		transferred++;
	}
unlock:
	spin_unlock_irqrestore(&src->lock, flags);
	/* The child's first new handles fill the gaps, the lowest first. */
	for (i = next; i-- > 1;) {
		if (entries[i].object || !(i % GB_OB_TABLE_PAGE))
			continue;
		entries[i].next_free = table->free;
		table->free = (u32)i;
	}
out:
	kvfree(selected);
	table->entries = entries;
	table->next = next;
	table->cap = cap;
	table->transferred = transferred;
	if (NT_SUCCESS(st))
		*result = table;
	else
		gb_ob_cancel_inheritance(table);
	return st;
}

/* Consume the whole snapshot, including on a failed callback or a process
 * whose handle table is already in use. Never publish a partial table.
 */
NTSTATUS gb_ob_apply_inheritance(PEPROCESS target, struct gb_ob_inheritance *table,
				  u32 *copied)
{
	struct gb_ob_handle_table *dst;
	struct gb_ob_handle_entry *entries = table->entries;
	size_t cap = table->cap, next = table->next, transferred = table->transferred;
	size_t i, prepared = 0;
	unsigned long flags;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	dst = gb_ob_process_table(target);
	if (!dst)
		goto out;
	/* Driver callbacks can sleep. Neither handle-table lock may be held here. */
	for (i = 0; i < next; i++) {
		PVOID obj = entries[i].object;
		struct gb_ob_type_rec *rec;

		if (!obj)
			continue;
		rec = gb_ob_rec_any(obj);
		if (rec->body && gb_ob_init_of(rec)->OpenProcedure) {
			st = gb_ob_ask_to_open(rec, GB_OB_INHERIT_HANDLE, UserMode, target, obj, &entries[i].access,
					       gb_ob_count_handles(entries, i, obj) + 1);
			if (!NT_SUCCESS(st))
				goto out;
		}
		gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
		prepared = i + 1;
	}
	spin_lock_irqsave(&dst->lock, flags);
	if (dst->dead || dst->inherited || dst->entries || dst->next) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		dst->inherited = true;
		dst->serial = transferred;
		dst->entries = entries;
		dst->count = cap;
		dst->next = next;
		dst->free = table->free;
		if (copied)
			*copied = (u32)transferred;
		table->entries = NULL;
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&dst->lock, flags);
out:
	gb_ob_drop_inheritance(table, target, prepared);
	return st;
}

/* NtClose(HANDLE). The handles of the program itself, of its thread and of their tokens may be closed as often as one likes. */
NTSTATUS gb_svc_NtClose(const u64 *a)
{
	const s64 first_pseudo = -6; /* NtCurrentThreadEffectiveToken() */
	const HANDLE h = (HANDLE)(uintptr_t)(a[0] & ~3ULL);

	if ((s64)a[0] < 0)
		return (s64)a[0] >= first_pseudo ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
	return gb_ob_close_handle(h);
}

/* ---- Insert ---- */

NTSTATUS gb_ob_insert(PVOID object, ACCESS_MASK access, ULONG pointer_bias,
		      PVOID *new_object, PHANDLE handle)
{
	struct gb_ob_object *o = gb_ob_of(object), *existing = NULL, *dir = NULL;
	ULONG handle_attrs = o->attributes;
	WCHAR *leaf = NULL;
	size_t leaf_chars = 0;
	NTSTATUS st = STATUS_SUCCESS, lookup;
	PVOID result = object;
	u32 i;

	if (o->inserted)
		return STATUS_INVALID_PARAMETER;
	o->inserted = true;
	if (o->name_buf) {
		WCHAR *full = o->name_buf;
		size_t chars = o->name_info.Name.Length / sizeof(WCHAR);

		leaf = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
		if (!leaf) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto fail;
		}
		ULONG lookup_attrs = o->attributes;

		if (gb_ob_rec(o)->body == gb_ob_symlink_type)
			lookup_attrs |= GB_OBJ_OPENLINK;
		lookup = gb_ob_lookup(full, chars, lookup_attrs, &existing, &dir, leaf,
				      &leaf_chars);
		o->name_buf = NULL;
		o->name_info.Name.Buffer = NULL;
		o->name_info.Name.Length = o->name_info.Name.MaximumLength = 0;
		kfree(full);
		if (existing) {
			if (!(o->attributes & GB_OBJ_OPENIF) ||
			    gb_ob_rec(existing) != gb_ob_rec(o)) {
				gb_ob_dereference(existing->body);
				st = (o->attributes & GB_OBJ_OPENIF) ? STATUS_OBJECT_TYPE_MISMATCH :
								       STATUS_OBJECT_NAME_COLLISION;
				goto fail;
			}
			/* OBJ_OPENIF: the existing object takes the new one's place */
			gb_ob_dereference(object);
			object = existing->body;
			o = existing;
			result = object;
			st = STATUS_OBJECT_NAME_EXISTS;
		} else if (lookup == STATUS_OBJECT_NAME_NOT_FOUND && dir) {
			NTSTATUS ls = gb_ob_link_name(o, dir, leaf, leaf_chars);

			gb_ob_dereference(dir->body);
			if (ls) {
				st = ls;
				goto fail;
			}
			if (o->attributes & GB_OBJ_PERMANENT)
				gb_ob_reference(object);
		} else {
			st = lookup ? lookup : STATUS_OBJECT_PATH_NOT_FOUND;
			goto fail;
		}
	}
	kfree(leaf);

	if (st == STATUS_SUCCESS && gb_ob_rec(o)->body &&
	    (gb_ob_init_of(gb_ob_rec(o))->ObjectTypeFlags & GB_OBTYPE_SECURITY_REQUIRED))
		gb_ob_ensure_default_sd(o);

	if (handle) {
		ACCESS_MASK grant = access;
		NTSTATUS hs;

		/* A creator of a brand-new Directory requesting directory specific rights
		 * (e.g. 0xf) also owns STANDARD_RIGHTS_REQUIRED (0xf0000), allowing
		 * winlogon/userenv to duplicate the handle with DIRECTORY_ALL_ACCESS (0xf000f).
		 */
		if (st == STATUS_SUCCESS && gb_ob_rec(o)->body == gb_ob_directory_type &&
		    (access & 0x0000000FU))
			grant |= 0x000F0000U;
		hs = st == STATUS_SUCCESS ? gb_ob_create_handle(object, grant, handle_attrs, handle) :
					    gb_ob_open_handle(object, grant, handle_attrs, KernelMode, handle);

		if (hs) {
			gb_ob_dereference(object);
			return hs;
		}
	}
	for (i = 0; i < pointer_bias; i++)
		gb_ob_reference(object);
	if (new_object)
		*new_object = result;     /* the creation reference goes to the caller */
	else
		gb_ob_dereference(object);
	return st;

fail:
	kfree(leaf);
	gb_ob_dereference(object);
	return st;
}

/* ---- By name ---- */

/* The name that a symbolic link stands for, in front of what follows it. @end: of the link's own name */
static WCHAR *gb_ob_behind_link(struct gb_ob_object *link, const WCHAR *path, size_t end, size_t *chars)
{
	const struct gb_ob_symlink *sl = (const struct gb_ob_symlink *)link->body;
	const size_t head = sl->target.Length / sizeof(WCHAR), tail = *chars - end;
	WCHAR *next = kvmalloc_array(head + tail + 1, sizeof(WCHAR), GFP_KERNEL);

	if (!next)
		return NULL;
	memcpy(next, sl->target.Buffer, head * sizeof(WCHAR));
	memcpy(next + head, path + end, tail * sizeof(WCHAR));
	*chars = head + tail;
	return next;
}

/* The name with what is behind the device apart: @rest is where that begins in @out. */
static NTSTATUS gb_ob_put_device_name(const WCHAR *path, size_t end, size_t chars, char *out, size_t cap, size_t *rest)
{
	const int head = gb_name_from_wide(path, end, out, cap);

	if (head < 0 || gb_name_from_wide(path + end, chars - end, out + head, cap - head) < 0)
		return STATUS_OBJECT_NAME_INVALID;
	*rest = head;
	return STATUS_SUCCESS;
}

/* One name after the other, because an object on the way may be one that knows by itself what the rest of the path means. */
NTSTATUS gb_ob_find_device(const char *name, char *out, size_t cap, PDEVICE_OBJECT *device, size_t *behind)
{
	size_t bytes = strlen(name), chars, end;
	unsigned int links = 0;
	const char *rest;
	WCHAR *path, *next;
	NTSTATUS st;

	*device = NULL;
	*behind = 0;
	if (name[0] != '\\')
		return STATUS_OBJECT_PATH_SYNTAX_BAD;
	if (bytes == 1)
		return STATUS_OBJECT_TYPE_MISMATCH;
	path = kvmalloc_array(bytes, sizeof(*path), GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	chars = gb_name_to_wide(name, bytes, path, bytes);
	for (end = 1;;) {
		const size_t start = end;
		struct gb_ob_object *o;
		POBJECT_TYPE type;

		while (end < chars && path[end] != '\\')
			end++;
		if (end == start) {
			st = STATUS_OBJECT_NAME_INVALID;
			break;
		}
		st = gb_ob_lookup(path, end, GB_OBJ_CASE_INSENSITIVE | GB_OBJ_OPENLINK, &o, NULL, NULL, NULL);
		if (st) {
			if (st == STATUS_OBJECT_NAME_NOT_FOUND && end < chars)
				st = STATUS_OBJECT_PATH_NOT_FOUND;
			break;
		}
		type = gb_ob_rec(o)->body;
		if (type == gb_ob_symlink_type) {
			next = ++links > GB_OB_MAX_REPARSE ? NULL : gb_ob_behind_link(o, path, end, &chars);
			gb_ob_dereference(o->body);
			if (!next) {
				st = links > GB_OB_MAX_REPARSE ? STATUS_OBJECT_NAME_INVALID : STATUS_INSUFFICIENT_RESOURCES;
				break;
			}
			kvfree(path);
			path = next;
			end = 1;
			if (gb_name_from_wide(path, chars, out, cap) >= 0 && gb_volume_of_path(out, &rest))
				break;
			continue;
		}
		if (type == gb_ob_device_type) {
			st = gb_ob_put_device_name(path, end, chars, out, cap, behind);
			if (NT_SUCCESS(st))
				*device = (PDEVICE_OBJECT)o->body;
			else
				gb_ob_dereference(o->body);
			break;
		}
		gb_ob_dereference(o->body);
		if (type != gb_ob_directory_type || end >= chars) {
			st = STATUS_OBJECT_TYPE_MISMATCH;
			break;
		}
		end++;
	}
	kvfree(path);
	return st;
}

NTSTATUS gb_ob_device_name(const char *name, char *out, size_t cap)
{
	PDEVICE_OBJECT device;
	size_t rest;
	const NTSTATUS st = gb_ob_find_device(name, out, cap, &device, &rest);

	if (device)
		gb_ob_dereference(device);
	return st;
}

NTSTATUS gb_ob_reference_by_name(const UNICODE_STRING *path, ULONG attributes,
				 POBJECT_TYPE type, PVOID *object)
{
	struct gb_ob_object *found = NULL;
	NTSTATUS st;

	*object = NULL;
	if (!path || !path->Buffer)
		return STATUS_OBJECT_NAME_INVALID;
	st = gb_ob_lookup(path->Buffer, path->Length / sizeof(WCHAR), attributes, &found, NULL,
			  NULL, NULL);
	if (!found)
		return st ? st : STATUS_OBJECT_NAME_NOT_FOUND;
	if (type && gb_ob_rec(found)->body != type) {
		gb_ob_dereference(found->body);
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	*object = found->body;
	return STATUS_SUCCESS;
}

/* The full path of a named object, e.g. "\BaseNamedObjects\x". */
u32 gb_ob_process_handle_count(PEPROCESS process)
{
	struct gb_ob_handle_table *t = gb_ps_process_handle_table(process, NULL);
	unsigned long flags;
	size_t i;
	u32 n = 0;

	if (!t)
		return 0;
	spin_lock_irqsave(&t->lock, flags);
	for (i = 0; i < t->count; i++) {
		if (t->entries[i].object)
			n++;
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return n;
}

u32 gb_ob_process_handle_rows(PEPROCESS process, struct gb_handle_row *rows, u32 room)
{
	struct gb_ob_handle_table *t = gb_ps_process_handle_table(process, NULL);
	unsigned long flags;
	size_t i;
	u32 n = 0;

	if (!t)
		return 0;
	spin_lock_irqsave(&t->lock, flags);
	for (i = 0; i < t->count; i++) {
		const struct gb_ob_handle_entry *e = &t->entries[i];
		const u8 *header;

		if (!e->object || n++ >= room)
			continue;
		header = (const u8 *)e->object - GB_OB_HEADER_SIZE;
		rows[n - 1] = (struct gb_handle_row){
			.handle = (u64)(uintptr_t)gb_ob_handle_value(i, false),
			.handle_count = (u64)atomic64_read((const atomic64_t *)(header + GB_OB_HEADER_HANDLES)),
			.pointer_count = (u64)atomic64_read((const atomic64_t *)(header + GB_OB_HEADER_POINTERS)),
			.access = e->access,
			.type_index = (u32)(gb_ob_rec_any(e->object) - gb_ob_types),
			.attributes = e->attributes,
		};
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return n;
}

u32 gb_ob_handle_items(PEPROCESS process, struct gb_handle_item *items, u32 room)
{
	struct gb_ob_handle_table *t = process ? gb_ps_process_handle_table(process, NULL) : gb_ob_kernel_table;
	const u64 owner = process ? (u64)(uintptr_t)gb_ps_process_id(process) : GB_PS_SYSTEM_PROCESS_ID;
	unsigned long flags;
	size_t i;
	u32 n = 0;

	if (!t)
		return 0;
	spin_lock_irqsave(&t->lock, flags);
	for (i = 0; i < t->count; i++) {
		const struct gb_ob_handle_entry *e = &t->entries[i];

		if (!e->object || n++ >= room)
			continue;
		items[n - 1] = (struct gb_handle_item){
			.object = (u64)(uintptr_t)e->object,
			.process = owner,
			.handle = (u64)(uintptr_t)gb_ob_handle_value(i, !process),
			.access = e->access,
			.type_index = (u16)(gb_ob_rec_any(e->object) - gb_ob_types),
			.attributes = e->attributes,
		};
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return n;
}

/* Stores up to capacity handle values in table order. Returns how many exist. */
u32 gb_ob_process_handle_values(PEPROCESS process, u32 *values, u32 capacity)
{
	struct gb_ob_handle_table *t = gb_ps_process_handle_table(process, NULL);
	unsigned long flags;
	size_t i;
	u32 n = 0;

	if (!t)
		return 0;
	spin_lock_irqsave(&t->lock, flags);
	for (i = 0; i < t->count; i++) {
		if (!t->entries[i].object)
			continue;
		if (n < capacity)
			values[n] = (u32)(uintptr_t)gb_ob_handle_value(i, false);
		n++;
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return n;
}

NTSTATUS gb_ob_query_name(PVOID object, UNICODE_STRING *name_out, WCHAR *buf, size_t buf_chars)
{
	struct gb_ob_object *o, *chain[GB_OB_MAX_REPARSE];
	size_t depth = 0, pos = 0, i, n;
	const struct gb_ob_type_rec *rec;
	unsigned long flags;

	if (!gb_ob_is_object(object))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	o = gb_ob_of(object);
	rec = gb_ob_rec(o);
	if (rec->native.query_name) {
		pos = rec->native.query_name(object, buf, buf_chars - 1);
		goto done;
	}

	spin_lock_irqsave(&gb_ob_lock, flags);
	while (o && o->parent && depth < ARRAY_SIZE(chain)) {
		chain[depth++] = o;
		o = o->parent;
	}
	for (i = depth; i-- > 0;) {
		n = chain[i]->name_info.Name.Length / sizeof(WCHAR);
		if (pos + 1 + n >= buf_chars) {
			spin_unlock_irqrestore(&gb_ob_lock, flags);
			return STATUS_BUFFER_TOO_SMALL;
		}
		buf[pos++] = '\\';
		memcpy(buf + pos, chain[i]->name_info.Name.Buffer, n * sizeof(WCHAR));
		pos += n;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	if (!depth && object == gb_ob_root->body && buf_chars > 1) {
		buf[pos++] = '\\';
	} else if (!depth && o->name_info.Name.Length) {
		/* In no directory: a desktop, of which only its window station knows, or an object without handles */
		n = o->name_info.Name.Length / sizeof(WCHAR);
		if (n + 2 > buf_chars)
			return STATUS_BUFFER_TOO_SMALL;
		if (o->name_info.Name.Buffer[0] != '\\')
			buf[pos++] = '\\';
		memcpy(buf + pos, o->name_info.Name.Buffer, n * sizeof(WCHAR));
		pos += n;
	}
done:
	buf[pos] = 0;
	name_out->Buffer = buf;
	name_out->Length = (USHORT)(pos * sizeof(WCHAR));
	name_out->MaximumLength = (USHORT)((pos + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

/* ---- Directories and symbolic links ---- */

static void gb_ob_dir_init(PVOID body)
{
	struct gb_ob_dir *dir = body;

	INIT_LIST_HEAD(&dir->entries);
	dir->session_id = U32_MAX;
}

/* Creates a permanent kernel directory, e.g. "\Device". */
static NTSTATUS gb_ob_make_dir(const WCHAR *path, struct gb_ob_object **out)
{
	UNICODE_STRING name;
	PVOID body;
	NTSTATUS st;
	size_t chars = 0;

	while (path[chars])
		chars++;
	name.Buffer = (WCHAR *)path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_create_object(gb_ob_directory_type, &name,
				 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
				 NULL, sizeof(struct gb_ob_dir), &body);
	if (st)
		return st;
	gb_ob_dir_init(body);
	st = gb_ob_insert(body, 0, 0, &body, NULL);
	if (st < 0)
		return st;
	if (out)
		*out = gb_ob_of(body);
	else
		gb_ob_dereference(body);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ob_link(const UNICODE_STRING *name, const UNICODE_STRING *target)
{
	struct gb_ob_symlink *sl;
	PVOID body;
	NTSTATUS st;

	if (!name->Length)
		return STATUS_OBJECT_NAME_INVALID;
	if (target->Length >= GB_OB_MAX_NAME * sizeof(WCHAR))
		return STATUS_NAME_TOO_LONG;
	st = gb_ob_create_object(gb_ob_symlink_type, name,
				 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
				 NULL, sizeof(*sl), &body);
	if (st)
		return st;
	sl = body;
	memcpy(sl->buf, target->Buffer, target->Length);
	sl->target.Buffer = sl->buf;
	sl->target.Length = target->Length;
	sl->target.MaximumLength = (USHORT)sizeof(sl->buf);
	st = gb_ob_insert(body, 0, 0, NULL, NULL);
	return st < 0 ? st : STATUS_SUCCESS;
}

NTSTATUS gb_ob_unlink(const UNICODE_STRING *name)
{
	PVOID link;
	const NTSTATUS st = gb_ob_reference_by_name(name, GB_OBJ_CASE_INSENSITIVE | GB_OBJ_OPENLINK, gb_ob_symlink_type, &link);

	if (!NT_SUCCESS(st))
		return st;
	gb_ob_unpublish_object(link);
	gb_ob_dereference(link);
	return STATUS_SUCCESS;
}

static UNICODE_STRING gb_ob_text(const WCHAR *text)
{
	USHORT bytes = 0;

	while (text[bytes / sizeof(WCHAR)])
		bytes += sizeof(WCHAR);
	return (UNICODE_STRING){ .Length = bytes, .MaximumLength = bytes, .Buffer = (WCHAR *)text };
}

static NTSTATUS gb_ob_make_link(const WCHAR *path, const WCHAR *target)
{
	const UNICODE_STRING name = gb_ob_text(path), to = gb_ob_text(target);

	return gb_ob_link(&name, &to);
}

PVOID gb_ob_make_folder(const WCHAR *path, PVOID behind, u32 session_id)
{
	struct gb_ob_object *made;
	struct gb_ob_dir *d;

	if (!NT_SUCCESS(gb_ob_make_dir(path, &made)))
		return NULL;
	d = (struct gb_ob_dir *)made->body;
	gb_ob_reference(behind);
	d->shadow = gb_ob_of(behind);
	d->session_id = session_id;
	return made->body;
}

NTSTATUS gb_ob_make_named_link(const WCHAR *path, const WCHAR *target)
{
	return gb_ob_make_link(path, target);
}

bool gb_ob_link_in_folder(PVOID folder, const WCHAR *name, size_t chars, bool behind, UNICODE_STRING *target)
{
	struct gb_ob_object *dir = gb_ob_of(folder), *o;
	bool found = false;
	unsigned long flags;

	spin_lock_irqsave(&gb_ob_lock, flags);
	o = behind ? gb_ob_dir_find_locked(dir, name, chars, true) : gb_ob_dir_find_local_locked(dir, name, chars, true);
	if (o && gb_ob_rec(o)->body == gb_ob_symlink_type) {
		const struct gb_ob_symlink *link = (const struct gb_ob_symlink *)o->body;

		if (link->target.Length <= target->MaximumLength) {
			memcpy(target->Buffer, link->target.Buffer, link->target.Length);
			target->Length = link->target.Length;
			found = true;
		}
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	return found;
}

void gb_ob_empty_folder(PVOID folder)
{
	struct gb_ob_dir *d = folder;
	struct gb_ob_object *o;
	unsigned long flags;

	for (;;) {
		spin_lock_irqsave(&gb_ob_lock, flags);
		o = list_first_entry_or_null(&d->entries, struct gb_ob_object, dir_link);
		if (o)
			gb_ob_reference(o->body);
		spin_unlock_irqrestore(&gb_ob_lock, flags);
		if (!o)
			return;
		gb_ob_unpublish_object(o->body);
		gb_ob_dereference(o->body);
	}
}

/* ---- Exports ---- */

static NTSTATUS NTAPI ob_ObCreateObjectType(PUNICODE_STRING type_name,
					    struct gb_object_type_initializer *init,
					    PVOID reserved, POBJECT_TYPE *out)
{
	WCHAR name[64];
	size_t chars;

	(void)reserved;
	if (!type_name || !type_name->Buffer || !init || !out)
		return STATUS_INVALID_PARAMETER;
	chars = min_t(size_t, type_name->Length / sizeof(WCHAR), ARRAY_SIZE(name) - 1);
	memcpy(name, type_name->Buffer, chars * sizeof(WCHAR));
	name[chars] = 0;
	return gb_ob_create_type(name, init, NULL, out);
}

static NTSTATUS NTAPI ob_ObCreateObject(KPROCESSOR_MODE probe_mode, POBJECT_TYPE type,
					POBJECT_ATTRIBUTES attrs, KPROCESSOR_MODE owner_mode,
					PVOID parse_context, ULONG body_size,
					ULONG paged_charge, ULONG nonpaged_charge, PVOID *object)
{
	NTSTATUS st;

	(void)probe_mode;
	(void)owner_mode;
	(void)parse_context;
	(void)paged_charge;
	(void)nonpaged_charge;
	st = gb_ob_create_object(type, attrs ? attrs->ObjectName : NULL,
				 attrs ? attrs->Attributes : 0,
				 attrs ? attrs->RootDirectory : NULL, body_size, object);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObCreateObject(type=%px, root=%px, sz=%u) -> 0x%08x obj=%px\n",
			type, attrs ? attrs->RootDirectory : NULL, body_size,
			(u32)st, object ? *object : NULL);
	return st;
}

/* A driver that wants no handle for an object with a name, or of a type with security, goes on
 * using the object: its reference stays. win32k keeps activation objects in a table this way.
 * For any other object the reference is dropped, with or without a handle.
 */
static bool gb_ob_creator_keeps(PVOID object, const HANDLE *handle)
{
	struct gb_ob_object *o = gb_ob_of(object);

	return !handle && (o->name_buf || (gb_ob_init_of(gb_ob_rec(o))->ObjectTypeFlags &
					   GB_OBTYPE_SECURITY_REQUIRED));
}

static NTSTATUS NTAPI ob_ObInsertObject(PVOID object, PVOID access_state, ACCESS_MASK access,
					ULONG pointer_bias, PVOID *new_object, PHANDLE handle)
{
	ACCESS_MASK eff;
	NTSTATUS st;
	PVOID kept;

	if (!object || !gb_ob_is_object(object))
		return STATUS_INVALID_PARAMETER;
	eff = gb_ob_effective_access(access_state, access);
	if (!new_object && gb_ob_creator_keeps(object, handle))
		new_object = &kept;
	st = gb_ob_insert(object, eff, pointer_bias, new_object, handle);
	if (NT_SUCCESS(st) && access_state)
		gb_ob_record_access_state(access_state, object, eff);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObInsertObject(obj=%px) -> 0x%08x h=%px\n",
			object, (u32)st, handle ? *handle : NULL);
	return st;
}

static PVOID NTAPI ob_ObQueryNameInfo(PVOID object)
{
	struct gb_ob_object *o;

	if (!gb_ob_is_object(object))
		return NULL;
	o = gb_ob_of(object);
	return o->name_info.Name.Length ? &o->name_info : NULL;
}

/* Drops the captured name of an object that will not be inserted. */
static void NTAPI ob_ObDeleteCapturedInsertInfo(PVOID object)
{
	struct gb_ob_object *o;

	if (!gb_ob_is_object(object))
		return;
	o = gb_ob_of(object);
	if (o->inserted)
		return;
	kfree(o->name_buf);
	o->name_buf = NULL;
	o->name_info.Name.Buffer = NULL;
	o->name_info.Name.Length = o->name_info.Name.MaximumLength = 0;
}

static const struct nt_export_entry gb_ob_exports[] = {
	{ "ObCreateObjectType",          (void *)ob_ObCreateObjectType },
	{ "ObCreateObject",              (void *)ob_ObCreateObject },
	{ "ObInsertObject",              (void *)ob_ObInsertObject },
	{ "ObQueryNameInfo",             (void *)ob_ObQueryNameInfo },
	{ "ObDeleteCapturedInsertInfo",  (void *)ob_ObDeleteCapturedInsertInfo },
};

const struct gb_export_table gb_ob_export_table = GB_EXPORT_TABLE(gb_ob_exports);

/* ---- Init ---- */

static const struct gb_object_type_initializer gb_ob_kernel_type_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
};

static const struct gb_object_type_initializer gb_ob_directory_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE | GB_OBTYPE_SECURITY_REQUIRED,
	/* READ_CONTROL plus query, create object/subdirectory, or traverse. */
	.GenericMapping = { 0x20001, 0x2000c, 0x20002, 0xf000f },
	.ValidAccessMask = 0xf000f,
};

#define GB_SESSION_QUERY_ACCESS   0x0001U
#define GB_SESSION_MODIFY_ACCESS  0x0002U
#define GB_IO_SESSION_EVENT_TERM  2U
#define GB_IO_SESSION_EVENT_MAX   7U
#define GB_IO_SESSION_STATE_TERM  8U
#define GB_IO_SESSION_STATE_MAX   9U
#define GB_IO_SESSION_MAX_PAYLOAD 4096U

struct gb_ob_session {
	KEVENT event;
	spinlock_t lock;
	u32 session_id;
	u32 change_seq;
	u32 state;
	u32 prev_state;
	u32 last_event;
	s64 change_timestamp;
};

static const struct gb_object_type_initializer gb_ob_session_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
	/* SESSION_QUERY_ACCESS (0x1), SESSION_MODIFY_ACCESS (0x2), SESSION_ALL_ACCESS (0xf0003) */
	.GenericMapping = { 0x00020001U, 0x00020002U, 0x00120001U, 0x000F0003U },
	.ValidAccessMask = 0x001F0003U,
};

static NTSTATUS gb_ob_apply_boot_dir_sd(struct gb_ob_object *dir_obj,
					enum gb_se_boot_dir_sd kind, u32 session_id)
{
	u8 *sd;
	u32 sd_len = 0;
	NTSTATUS st;

	sd = gb_se_build_boot_dir_sd(kind, session_id, &sd_len);
	if (!sd)
		return STATUS_NO_MEMORY;
	st = gb_ob_set_security_desc(dir_obj->body, sd, sd_len);
	kfree(sd);
	return st;
}

static NTSTATUS gb_ob_make_dir_sd(const WCHAR *path, enum gb_se_boot_dir_sd kind,
				  u32 session_id)
{
	struct gb_ob_object *dir_obj = NULL;
	NTSTATUS st;

	st = gb_ob_make_dir(path, &dir_obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_apply_boot_dir_sd(dir_obj, kind, session_id);
	gb_ob_dereference(dir_obj->body);
	return st;
}

static NTSTATUS gb_ob_make_dir_or_ok(const WCHAR *path)
{
	NTSTATUS st = gb_ob_make_dir(path, NULL);

	return (st == STATUS_OBJECT_NAME_COLLISION || NT_SUCCESS(st)) ? STATUS_SUCCESS : st;
}

/* \Device\Harddisk<number>, for the names of a disk and its partitions */
NTSTATUS gb_ob_make_disk_folder(u32 number)
{
	WCHAR wide[32] = { };
	char text[32];

	snprintf(text, sizeof(text), "\\Device\\Harddisk%u", number);
	gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1);
	return gb_ob_make_dir_or_ok(wide);
}

static NTSTATUS gb_ob_make_link_or_ok(const WCHAR *path, const WCHAR *target)
{
	NTSTATUS st = gb_ob_make_link(path, target);

	return (st == STATUS_OBJECT_NAME_COLLISION || NT_SUCCESS(st)) ? STATUS_SUCCESS : st;
}

static void gb_ob_ascii_to_w(const char *src, WCHAR *dst, size_t cap)
{
	size_t i = 0;

	while (src[i] && i + 1 < cap) {
		dst[i] = (WCHAR)(unsigned char)src[i];
		i++;
	}
	dst[i] = 0;
}

static void gb_ob_ensure_session_dirs(u32 session_id)
{
	char a1[96], a2[96];
	WCHAR w1[96], w2[96];

	if (session_id == 0)
		return;
	snprintf(a1, sizeof(a1), "\\Sessions\\%u", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	(void)gb_ob_make_dir_or_ok(w1);

	snprintf(a1, sizeof(a1), "\\Sessions\\%u\\BaseNamedObjects", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	{
		struct gb_ob_object *bno_dir = NULL;
		NTSTATUS bst = gb_ob_make_dir(w1, &bno_dir);

		if (NT_SUCCESS(bst) && bno_dir) {
			(void)gb_ob_apply_boot_dir_sd(bno_dir, GB_SE_BOOT_DIR_SESSION_BNO,
						      session_id);
			gb_ob_dereference(bno_dir->body);
		}
	}

	snprintf(a1, sizeof(a1), "\\Sessions\\%u\\AppContainerNamedObjects", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	(void)gb_ob_make_dir_or_ok(w1);

	snprintf(a1, sizeof(a1), "\\Sessions\\%u\\BaseNamedObjects\\Global", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	(void)gb_ob_make_link_or_ok(w1, L"\\BaseNamedObjects");

	snprintf(a1, sizeof(a1), "\\Sessions\\%u\\BaseNamedObjects\\Local", session_id);
	snprintf(a2, sizeof(a2), "\\Sessions\\%u\\BaseNamedObjects", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	gb_ob_ascii_to_w(a2, w2, ARRAY_SIZE(w2));
	(void)gb_ob_make_link_or_ok(w1, w2);

	snprintf(a1, sizeof(a1), "\\Sessions\\BNOLINKS\\%u", session_id);
	snprintf(a2, sizeof(a2), "\\Sessions\\%u\\BaseNamedObjects", session_id);
	gb_ob_ascii_to_w(a1, w1, ARRAY_SIZE(w1));
	gb_ob_ascii_to_w(a2, w2, ARRAY_SIZE(w2));
	(void)gb_ob_make_link_or_ok(w1, w2);
}

NTSTATUS gb_ob_ensure_session_object(u32 session_id)
{
	char apath[48];
	WCHAR wpath[48];
	UNICODE_STRING name;
	PVOID existing = NULL, body = NULL;
	struct gb_ob_session *sess;
	int n, i;
	NTSTATUS st;

	if (!gb_ob_session_type || session_id >= BITS_PER_LONG)
		return STATUS_INVALID_PARAMETER;
	gb_ob_ensure_session_dirs(session_id);
	n = snprintf(apath, sizeof(apath), "\\KernelObjects\\Session%u", session_id);
	if (n <= 0 || n >= (int)ARRAY_SIZE(wpath))
		return STATUS_NAME_TOO_LONG;
	for (i = 0; i < n; i++)
		wpath[i] = (WCHAR)(unsigned char)apath[i];
	wpath[n] = 0;
	name.Buffer = wpath;
	name.Length = name.MaximumLength = (USHORT)(n * sizeof(WCHAR));

	st = gb_ob_reference_by_name(&name, GB_OBJ_CASE_INSENSITIVE, gb_ob_session_type,
				     &existing);
	if (NT_SUCCESS(st)) {
		gb_ob_dereference(existing);
		return STATUS_SUCCESS;
	}

	st = gb_ob_create_object(gb_ob_session_type, &name,
				 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
				 NULL, sizeof(*sess), &body);
	if (!NT_SUCCESS(st))
		return st;
	sess = body;
	gb_ke_initialize_event(&sess->event, 0, false);
	spin_lock_init(&sess->lock);
	sess->session_id = session_id;
	sess->state = 1U; /* IoSessionStateCreated */
	st = gb_ob_insert(body, 0, 0, NULL, NULL);
	if (st == STATUS_OBJECT_NAME_COLLISION)
		return STATUS_SUCCESS;
	return st < 0 ? st : STATUS_SUCCESS;
}

#define GB_PARTITION_QUERY_ACCESS  0x0001U
#define GB_PARTITION_MODIFY_ACCESS 0x0002U

struct gb_ob_partition {
	spinlock_t lock;
	u32 partition_id;
	u32 preferred_node;
	u64 attributes;
};

static const struct gb_object_type_initializer gb_ob_partition_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
	.InvalidAttributes = GB_OBJ_PERMANENT,
	/* MEMORY_PARTITION_QUERY_ACCESS (0x1), MODIFY_ACCESS (0x2), ALL_ACCESS (0x1f0003) */
	.GenericMapping = { 0x00020001U, 0x00020002U, 0x00120001U, 0x001F0003U },
	.ValidAccessMask = 0x001F0003U,
};

static NTSTATUS gb_ob_make_partition0(void)
{
	static const WCHAR p0_path[] = L"\\KernelObjects\\MemoryPartition0";
	UNICODE_STRING name;
	PVOID body = NULL;
	struct gb_ob_partition *part;
	NTSTATUS st;

	name.Buffer = (WCHAR *)p0_path;
	name.Length = name.MaximumLength = (USHORT)((ARRAY_SIZE(p0_path) - 1) * sizeof(WCHAR));
	st = gb_ob_create_object(gb_ob_partition_type, &name,
				 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
				 NULL, sizeof(*part), &body);
	if (!NT_SUCCESS(st))
		return st;
	part = body;
	spin_lock_init(&part->lock);
	part->partition_id = 0;
	part->preferred_node = U32_MAX;
	st = gb_ob_insert(body, 0, 0, NULL, NULL);
	return (st == STATUS_OBJECT_NAME_COLLISION || st >= 0) ? STATUS_SUCCESS : st;
}

static DEFINE_SPINLOCK(gb_ob_private_ns_lock);
static LIST_HEAD(gb_ob_private_ns_list);
static atomic64_t gb_ob_private_ns_seq = ATOMIC64_INIT(0);

struct gb_ob_private_ns {
	struct list_head node;
	u32 session_id;
	u32 flags;
	u8 *key;
	u32 key_len;
	struct gb_ob_object *dir_obj;
	bool unlinked;
};

static void gb_ob_dir_close(PEPROCESS process, PVOID object, ULONG handle_count)
{
	struct gb_ob_dir *d = (struct gb_ob_dir *)object;
	unsigned long irq_flags;

	(void)process;
	if (handle_count > 1 || !d->private_ns)
		return;
	spin_lock_irqsave(&gb_ob_private_ns_lock, irq_flags);
	if (d->private_ns && !d->private_ns->unlinked) {
		list_del_init(&d->private_ns->node);
		d->private_ns->unlinked = true;
	}
	spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
}

static void gb_ob_dir_delete(PVOID object)
{
	struct gb_ob_dir *d = (struct gb_ob_dir *)object;
	struct gb_ob_object *shadow = d->shadow;
	struct gb_ob_private_ns *pns;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_ob_private_ns_lock, irq_flags);
	pns = d->private_ns;
	if (pns) {
		if (!pns->unlinked) {
			list_del_init(&pns->node);
			pns->unlinked = true;
		}
		d->private_ns = NULL;
	}
	spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
	if (pns) {
		kfree(pns->key);
		kfree(pns);
	}
	d->shadow = NULL;
	if (shadow)
		gb_ob_dereference(shadow->body);
}

int gb_ob_init(void)
{
	static const struct {
		const WCHAR *path;
		bool has_sd;
		enum gb_se_boot_dir_sd sd_kind;
		u32 session_id;
	} dirs[] = {
		{ L"\\Device", true, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Driver", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\DriverStore", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\DriverStore\\Nodes", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\FileSystem", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\GLOBAL??", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\KernelObjects", true, GB_SE_BOOT_DIR_KERNEL_OBJECTS, 0 },
		{ L"\\Callback", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Security", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\ArcName", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\RPC Control", true, GB_SE_BOOT_DIR_RPC_CONTROL, 0 },
		{ L"\\PrivateNamespaces", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\0", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\0\\AppContainerNamedObjects", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\0\\DosDevices", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\1", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\1\\BaseNamedObjects", true, GB_SE_BOOT_DIR_SESSION_BNO, 1 },
		{ L"\\Sessions\\1\\AppContainerNamedObjects", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\Sessions\\BNOLINKS", false, GB_SE_BOOT_DIR_ROOT, 0 },
		{ L"\\BaseNamedObjects", true, GB_SE_BOOT_DIR_BNO, 0 },
		{ L"\\UMDFCommunicationPorts", false, GB_SE_BOOT_DIR_ROOT, 0 },
	};
	struct gb_ob_native_procs dir_procs = {
		.close_proc = gb_ob_dir_close,
		.delete_proc = gb_ob_dir_delete,
	};
	struct gb_ob_object *root, *names;
	size_t i;

	gb_ob_wq = alloc_workqueue("glassbone_ob", WQ_UNBOUND, 0);
	gb_ob_kernel_table = gb_ob_table_new();
	if (!gb_ob_wq || !gb_ob_kernel_table)
		goto nomem;
	if (gb_ob_create_type(L"Type", &gb_ob_kernel_type_init, NULL, &gb_ob_type_type) ||
	    gb_ob_create_type(L"Directory", &gb_ob_directory_init, &dir_procs,
			      &gb_ob_directory_type) ||
	    gb_ob_create_type(L"SymbolicLink", &gb_ob_kernel_type_init, NULL,
			      &gb_ob_symlink_type) ||
	    gb_ob_create_type(L"Device", &gb_ob_kernel_type_init, NULL, &gb_ob_device_type) ||
	    gb_ob_create_type(L"Driver", &gb_ob_kernel_type_init, NULL, &gb_ob_driver_type))
		goto nomem;

	/* The root directory has no name and no parent */
	root = gb_ob_alloc((unsigned int)gb_ob_type_index(gb_ob_directory_type),
			   sizeof(struct gb_ob_dir));
	if (!root)
		goto nomem;
	gb_ob_dir_init(root->body);
	root->inserted = true;
	root->header[GB_OB_HEADER_FLAGS] = GB_OB_FLAG_KERNEL_OBJECT | GB_OB_FLAG_PERMANENT;
	gb_ob_root = root;
	if (!NT_SUCCESS(gb_ob_apply_boot_dir_sd(root, GB_SE_BOOT_DIR_ROOT, 0)))
		goto nomem;

	if (gb_ob_make_dir(L"\\ObjectTypes", &gb_ob_types_dir))
		goto nomem;
	/* The types created before "\ObjectTypes" existed */
	for (i = 0; i < gb_ob_type_count; i++) {
		struct gb_ob_object *t = gb_ob_of(gb_ob_types[i].body);
		size_t n = 0;

		while (gb_ob_types[i].name[n])
			n++;
		if (gb_ob_link_name(t, gb_ob_types_dir, gb_ob_types[i].name, n))
			goto nomem;
	}
	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		NTSTATUS dst = dirs[i].has_sd ?
			gb_ob_make_dir_sd(dirs[i].path, dirs[i].sd_kind, dirs[i].session_id) :
			gb_ob_make_dir(dirs[i].path, NULL);
		if (dst)
			goto nomem;
	}
	if (gb_ob_lookup(L"\\GLOBAL??", 9, GB_OBJ_CASE_INSENSITIVE, &names, NULL, NULL, NULL))
		goto nomem;
	gb_dos_names_init(names->body);
	gb_ob_dereference(names->body);
	if (gb_ob_make_link(L"\\GLOBAL??\\Global", L"\\GLOBAL??") ||
	    gb_ob_make_link(L"\\DosDevices", L"\\??") ||
	    gb_ob_make_link(L"\\SystemRoot", L"\\Device\\HarddiskVolume1\\Windows") ||
	    gb_ob_make_link(L"\\GLOBAL??\\C:", L"\\Device\\HarddiskVolume1") ||
	    gb_ob_make_link(L"\\GLOBAL??\\Z:", L"\\Device\\HarddiskVolume2") ||
	    gb_ob_make_link(L"\\GLOBAL??\\MountPointManager", L"\\Device\\MountPointManager") ||
	    gb_ob_make_link(L"\\GLOBAL??\\Volume{4742564f-0000-4000-8000-000000000001}",
			    L"\\Device\\HarddiskVolume1") ||
	    gb_ob_make_link(L"\\GLOBAL??\\Volume{4742564f-0000-4000-8000-000000000002}",
			    L"\\Device\\HarddiskVolume2") ||
	    gb_ob_make_link(L"\\ArcName\\" GB_ARC_DISK, L"\\Device\\Harddisk0\\Partition0") ||
	    gb_ob_make_link(L"\\ArcName\\" GB_ARC_PARTITION, L"\\Device\\HarddiskVolume1") ||
	    gb_ob_make_link(L"\\GLOBAL??\\Nsi", L"\\Device\\Nsi") ||
	    gb_ob_make_link(L"\\GLOBAL??\\GLOBALROOT", L"") ||
	    gb_ob_make_link(L"\\BaseNamedObjects\\Global", L"\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\BaseNamedObjects\\Local", L"\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\BaseNamedObjects\\Session", L"\\Sessions\\BNOLINKS") ||
	    gb_ob_make_link(L"\\Sessions\\0\\BaseNamedObjects", L"\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\Sessions\\1\\BaseNamedObjects\\Global", L"\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\Sessions\\1\\BaseNamedObjects\\Local",
			    L"\\Sessions\\1\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\Sessions\\BNOLINKS\\0", L"\\BaseNamedObjects") ||
	    gb_ob_make_link(L"\\Sessions\\BNOLINKS\\1", L"\\Sessions\\1\\BaseNamedObjects"))
		goto nomem;
	if (gb_ob_create_type(L"UserApcReserve", &gb_ob_kernel_type_init, NULL,
			      &gb_ob_user_apc_reserve_type) ||
	    gb_ob_create_type(L"IoCompletionReserve", &gb_ob_kernel_type_init, NULL,
			      &gb_ob_io_comp_reserve_type) ||
	    gb_ob_create_type(L"Session", &gb_ob_session_init, NULL,
			      &gb_ob_session_type) ||
	    gb_ob_ensure_session_object(0) ||
	    gb_ob_create_type(L"Partition", &gb_ob_partition_init, NULL,
			      &gb_ob_partition_type) ||
	    gb_ob_make_partition0())
		goto nomem;
	return 0;

nomem:
	pr_err("glassbone: object manager init failed\n");
	gb_ob_exit();
	return -ENOMEM;
}

void gb_ob_exit(void)
{
	struct gb_ob_object *o;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	gb_dos_names_exit();
	if (gb_ob_wq) {
		destroy_workqueue(gb_ob_wq);
		gb_ob_wq = NULL;
	}
	if (gb_ob_kernel_table) {
		kvfree(gb_ob_kernel_table->entries);
		kfree(gb_ob_kernel_table);
		gb_ob_kernel_table = NULL;
	}
	/* All drivers are gone: free every object without running procedures */
	spin_lock_irqsave(&gb_ob_private_ns_lock, flags);
	INIT_LIST_HEAD(&gb_ob_private_ns_list);
	spin_unlock_irqrestore(&gb_ob_private_ns_lock, flags);
	spin_lock_irqsave(&gb_ob_lock, flags);
	hash_for_each_safe(gb_ob_by_body, bkt, tmp, o, by_body) {
		if (gb_ob_directory_type && gb_ob_rec(o)->body == gb_ob_directory_type) {
			struct gb_ob_dir *d = (struct gb_ob_dir *)o->body;

			if (d->private_ns) {
				kfree(d->private_ns->key);
				kfree(d->private_ns);
				d->private_ns = NULL;
			}
		}
		hash_del_rcu(&o->by_body);
		call_rcu(&o->rcu, gb_ob_free_rcu);
	}
	gb_ob_root = NULL;
	gb_ob_types_dir = NULL;
	gb_ob_device_type = NULL;
	gb_ob_user_apc_reserve_type = NULL;
	gb_ob_io_comp_reserve_type = NULL;
	gb_ob_session_type = NULL;
	gb_ob_partition_type = NULL;
	memset(gb_ob_types, 0, sizeof(gb_ob_types));
	gb_ob_type_count = 0;
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	rcu_barrier();
}

/* ---- System services of the object manager (called from user mode) ---- */

#define GB_OB_SVC_MAX_TARGET 1024

/* Reads a user UNICODE_STRING into `buf` (at most `cap` characters). */
static NTSTATUS gb_ob_read_user_ustr(u64 uptr, WCHAR *buf, size_t cap, size_t *chars)
{
	UNICODE_STRING us;
	size_t n;

	if (!uptr || copy_from_user(&us, (const void __user *)(uintptr_t)uptr, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	n = us.Length / sizeof(WCHAR);
	if (n > cap)
		return STATUS_NAME_TOO_LONG;
	if (n && copy_from_user(buf, (const void __user *)us.Buffer, n * sizeof(WCHAR)))
		return STATUS_ACCESS_VIOLATION;
	*chars = n;
	return STATUS_SUCCESS;
}

/*
 * The full path an OBJECT_ATTRIBUTES from user mode names: RootDirectory's
 * path, a backslash and ObjectName, or ObjectName alone.
 */
static NTSTATUS gb_ob_user_path(u64 oa_ptr, WCHAR *path, size_t *chars, ULONG *attributes)
{
	OBJECT_ATTRIBUTES oa;
	size_t n = 0, rn;
	NTSTATUS st;

	if (!oa_ptr || copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	/* User mode cannot create kernel handles */
	*attributes = oa.Attributes & ~GB_OBJ_KERNEL_HANDLE;
	if (oa.RootDirectory) {
		PVOID root;
		UNICODE_STRING rname;

		st = gb_ob_reference_by_handle(oa.RootDirectory, gb_ob_directory_type, &root, NULL);
		if (st)
			return st;
		st = gb_ob_query_name(root, &rname, path, GB_OB_MAX_NAME);
		gb_ob_dereference(root);
		if (st)
			return st;
		n = rname.Length / sizeof(WCHAR);
		if (n == 1)
			n = 0;          /* the root itself: "\" + name */
		if (n + 1 >= GB_OB_MAX_NAME)
			return STATUS_NAME_TOO_LONG;
		path[n++] = '\\';
	}
	if (!oa.ObjectName)
		return n ? STATUS_SUCCESS : STATUS_OBJECT_NAME_INVALID;
	st = gb_ob_read_user_ustr((u64)(uintptr_t)oa.ObjectName, path + n,
				  GB_OB_MAX_NAME - 1 - n, &rn);
	if (st)
		return st;
	*chars = n + rn;
	path[*chars] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_ob_put_user_handle(u64 out, HANDLE h)
{
	if (out && copy_to_user((void __user *)(uintptr_t)out, &h, sizeof(h))) {
		gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* Creates a named or unnamed object of a kernel type from user mode and returns a handle. */
NTSTATUS gb_ob_svc_create(u64 out_handle, ACCESS_MASK access, u64 oa_ptr,
			  POBJECT_TYPE type, ULONG body_size,
			  void (*init)(PVOID body, const void *ctx), const void *ctx)
{
	WCHAR *path;
	UNICODE_STRING name;
	size_t chars = 0;
	ULONG attributes = 0;
	PVOID body;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_handle)
		return STATUS_ACCESS_VIOLATION;
	path = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (oa_ptr) {
		st = gb_ob_user_path(oa_ptr, path, &chars, &attributes);
		if (st == STATUS_OBJECT_NAME_INVALID)
			chars = 0;          /* unnamed */
		else if (st)
			goto out;
	}
	name.Buffer = path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_create_object(type, chars ? &name : NULL, attributes, NULL, body_size, &body);
	if (st)
		goto out;
	if (init)
		init(body, ctx);
	st = gb_se_set_creator_sd(body, oa_ptr);
	if (st) {
		gb_ob_dereference(body);
		goto out;
	}
	st = gb_ob_insert(body, access, 0, NULL, &h);
	if (st >= 0) {
		NTSTATUS put = gb_ob_put_user_handle(out_handle, h);

		if (put)
			st = put;
	}
out:
	kfree(path);
	return st;
}

/* Opens a named object of `type` from user mode. */
NTSTATUS gb_ob_svc_open(u64 out_handle, ACCESS_MASK access, u64 oa_ptr,
			POBJECT_TYPE type, ULONG extra_attributes)
{
	WCHAR *path;
	UNICODE_STRING name;
	size_t chars = 0;
	ULONG attributes;
	PVOID object;
	HANDLE h;
	NTSTATUS st;

	if (!out_handle)
		return STATUS_ACCESS_VIOLATION;
	path = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_user_path(oa_ptr, path, &chars, &attributes);
	if (st)
		goto out;
	name.Buffer = path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_reference_by_name(&name, attributes | extra_attributes, type, &object);
	if (st)
		goto out;
	st = gb_ob_open_handle(object, access, attributes, UserMode, &h);
	gb_ob_dereference(object);
	if (!st)
		st = gb_ob_put_user_handle(out_handle, h);
out:
	kfree(path);
	return st;
}

static void gb_ob_init_dir_body(PVOID body, const void *ctx)
{
	struct gb_ob_dir *d = body;
	struct gb_ob_object *shadow = (struct gb_ob_object *)ctx;

	gb_ob_dir_init(body);
	d->session_id = gb_ps_process_session_id(gb_ps_current_process());
	if (shadow) {
		gb_ob_reference(shadow->body);
		d->shadow = shadow;
	}
}

NTSTATUS gb_ob_create_directory_kernel(PHANDLE dir_h, ACCESS_MASK access,
				       POBJECT_ATTRIBUTES oa)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = oa ? oa->Attributes : 0;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	PVOID body = NULL;
	NTSTATUS st;

	if (!dir_h)
		return STATUS_INVALID_PARAMETER;
	*dir_h = NULL;
	st = gb_ob_create_object(gb_ob_directory_type, name, attrs, root,
				 sizeof(struct gb_ob_dir), &body);
	if (!NT_SUCCESS(st))
		return st;
	gb_ob_dir_init(body);
	return gb_ob_insert(body, access ? access : 0x000F000FU, 0, NULL, dir_h);
}

/* NtCreateDirectoryObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtCreateDirectoryObject(const u64 *a)
{
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ob_directory_type,
				sizeof(struct gb_ob_dir), gb_ob_init_dir_body, NULL);
}

/* NtCreateDirectoryObjectEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE ShadowDirectory, ULONG Flags) */
NTSTATUS gb_svc_NtCreateDirectoryObjectEx(const u64 *a)
{
	HANDLE shadow_h = (HANDLE)(uintptr_t)a[3];
	PVOID shadow_body = NULL;
	NTSTATUS st;

	if (shadow_h) {
		st = gb_ob_reference_by_handle(shadow_h, gb_ob_directory_type, &shadow_body, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ob_directory_type,
			      sizeof(struct gb_ob_dir), gb_ob_init_dir_body,
			      shadow_body ? gb_ob_of(shadow_body) : NULL);
	if (shadow_body)
		gb_ob_dereference(shadow_body);
	return st;
}

NTSTATUS gb_svc_NtOpenDirectoryObject(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ob_directory_type, 0);
}

static void gb_ob_init_link_body(PVOID body, const void *ctx)
{
	const UNICODE_STRING *target = ctx;
	struct gb_ob_symlink *sl = body;

	memcpy(sl->buf, target->Buffer, target->Length);
	sl->target.Buffer = sl->buf;
	sl->target.Length = target->Length;
	sl->target.MaximumLength = (USHORT)sizeof(sl->buf);
}

/* NtCreateSymbolicLinkObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING) */
NTSTATUS gb_svc_NtCreateSymbolicLinkObject(const u64 *a)
{
	WCHAR *buf = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	UNICODE_STRING target;
	size_t chars;
	NTSTATUS st;

	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_read_user_ustr(a[3], buf, GB_OB_MAX_NAME - 1, &chars);
	if (!st) {
		target.Buffer = buf;
		target.Length = target.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
		st = gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ob_symlink_type,
				      sizeof(struct gb_ob_symlink), gb_ob_init_link_body, &target);
	}
	kfree(buf);
	return st;
}

NTSTATUS gb_ob_open_symlink_kernel(PHANDLE link_h, ACCESS_MASK access,
				   POBJECT_ATTRIBUTES oa)
{
	const UNICODE_STRING *name;
	ULONG attrs;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!link_h)
		return STATUS_INVALID_PARAMETER;
	*link_h = NULL;
	if (!oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_OBJECT_NAME_INVALID;
	name = oa->ObjectName;
	attrs = oa->Attributes | GB_OBJ_OPENLINK;
	if (oa->RootDirectory) {
		PVOID root_obj = NULL;
		WCHAR *rbuf = NULL, *full = NULL;
		UNICODE_STRING root_us, full_us;
		size_t rchars, nchars, total;
		bool need_sep;

		st = gb_ob_reference_by_handle(oa->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		rbuf = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
		if (!rbuf) {
			gb_ob_dereference(root_obj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memset(&root_us, 0, sizeof(root_us));
		st = gb_ob_query_name(root_obj, &root_us, rbuf, GB_OB_MAX_NAME);
		gb_ob_dereference(root_obj);
		if (!NT_SUCCESS(st)) {
			kfree(rbuf);
			return st;
		}
		rchars = root_us.Length / sizeof(WCHAR);
		nchars = name->Length / sizeof(WCHAR);
		need_sep = (rchars > 0 && rbuf[rchars - 1] != '\\' &&
			    nchars > 0 && name->Buffer[0] != '\\');
		total = rchars + (need_sep ? 1 : 0) + nchars;
		full = kmalloc_array(total + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!full) {
			kfree(rbuf);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memcpy(full, rbuf, rchars * sizeof(WCHAR));
		if (need_sep)
			full[rchars] = '\\';
		memcpy(full + rchars + (need_sep ? 1 : 0), name->Buffer, nchars * sizeof(WCHAR));
		full[total] = 0;
		kfree(rbuf);
		full_us.Length = (USHORT)(total * sizeof(WCHAR));
		full_us.MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
		full_us.Buffer = full;
		st = gb_ob_reference_by_name(&full_us, attrs, gb_ob_symlink_type, &obj);
		kfree(full);
	} else {
		st = gb_ob_reference_by_name(name, attrs, gb_ob_symlink_type, &obj);
	}
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x000F0001U, attrs, link_h);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_ob_query_symlink_kernel(HANDLE link_h, PUNICODE_STRING target,
				    PULONG ret_len)
{
	struct gb_ob_symlink *sl;
	PVOID object = NULL;
	ULONG needed;
	NTSTATUS st;

	if (!target)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(link_h, gb_ob_symlink_type, &object, NULL);
	if (!NT_SUCCESS(st))
		return st;
	sl = object;
	needed = sl->target.Length + sizeof(WCHAR);
	if (ret_len)
		*ret_len = needed;
	if (!target->Buffer || target->MaximumLength < sl->target.Length) {
		gb_ob_dereference(object);
		return STATUS_BUFFER_TOO_SMALL;
	}
	memcpy(target->Buffer, sl->target.Buffer, sl->target.Length);
	if (target->MaximumLength >= needed)
		target->Buffer[sl->target.Length / sizeof(WCHAR)] = 0;
	target->Length = sl->target.Length;
	gb_ob_dereference(object);
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtOpenSymbolicLinkObject(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ob_symlink_type, GB_OBJ_OPENLINK);
}

/* The name of a permanent object, and one reference, stay when its last handle is closed. */
static NTSTATUS gb_ob_change_permanent(HANDLE handle, ACCESS_MASK needed, bool permanent)
{
	struct gb_ob_object *o;
	unsigned long flags;
	bool was = false;
	ACCESS_MASK granted;
	PVOID object;
	NTSTATUS st = gb_ob_reference_by_handle(handle, NULL, &object, &granted);

	if (!NT_SUCCESS(st))
		return st;
	if (needed & ~granted) {
		gb_ob_dereference(object);
		return STATUS_ACCESS_DENIED;
	}
	if (!gb_ob_is_ps(object)) { /* those have no names */
		o = gb_ob_of(object);
		spin_lock_irqsave(&gb_ob_lock, flags);
		was = o->header[GB_OB_HEADER_FLAGS] & GB_OB_FLAG_PERMANENT;
		if (!o->parent)
			permanent = was; /* there is nothing to keep */
		else if (permanent)
			o->header[GB_OB_HEADER_FLAGS] |= GB_OB_FLAG_PERMANENT;
		else
			o->header[GB_OB_HEADER_FLAGS] &= ~GB_OB_FLAG_PERMANENT;
		spin_unlock_irqrestore(&gb_ob_lock, flags);
		if (permanent && !was)
			gb_ob_reference(object);
		else if (was && !permanent)
			gb_ob_dereference(object);
	}
	gb_ob_dereference(object);
	return STATUS_SUCCESS;
}

NTSTATUS gb_ob_make_temporary(HANDLE handle, ACCESS_MASK needed)
{
	return gb_ob_change_permanent(handle, needed, false);
}

NTSTATUS gb_svc_NtMakeTemporaryObject(const u64 *a)
{
	return gb_ob_make_temporary((HANDLE)(uintptr_t)a[0], GB_OB_ACCESS_DELETE);
}

NTSTATUS gb_svc_NtMakePermanentObject(const u64 *a)
{
	if (!gb_se_single_privilege_check(16, gb_caller_mode())) /* SeCreatePermanentPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	return gb_ob_change_permanent((HANDLE)(uintptr_t)a[0], 0, true);
}

/* NtQuerySymbolicLinkObject(HANDLE, PUNICODE_STRING LinkTarget, PULONG ReturnedLength) */
NTSTATUS gb_svc_NtQuerySymbolicLinkObject(const u64 *a)
{
	struct gb_ob_symlink *sl;
	UNICODE_STRING out;
	PVOID object;
	ULONG needed;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_ob_symlink_type, &object, NULL);
	if (st)
		return st;
	sl = object;
	needed = sl->target.Length + sizeof(WCHAR);
	if (a[2] && copy_to_user((void __user *)(uintptr_t)a[2], &needed, sizeof(needed))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (!a[1] || copy_from_user(&out, (const void __user *)(uintptr_t)a[1], sizeof(out))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (out.MaximumLength < sl->target.Length) {
		st = STATUS_BUFFER_TOO_SMALL;
		goto out;
	}
	if (copy_to_user((void __user *)out.Buffer, sl->target.Buffer, sl->target.Length)) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (out.MaximumLength >= needed) {
		WCHAR nul = 0;

		if (copy_to_user((u8 __user *)out.Buffer + sl->target.Length, &nul, sizeof(nul))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out;
		}
	}
	out.Length = sl->target.Length;
	if (copy_to_user((void __user *)(uintptr_t)a[1], &out, sizeof(out)))
		st = STATUS_ACCESS_VIOLATION;
out:
	gb_ob_dereference(object);
	return st;
}

/*
 * NtQueryDirectoryObject(HANDLE, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry,
 *                        BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength)
 * The buffer gets OBJECT_DIRECTORY_INFORMATION entries (Name, TypeName), a zeroed
 * terminator entry, then the string data.
 */
NTSTATUS gb_svc_NtQueryDirectoryObject(const u64 *a)
{
	struct directory_entry {
		UNICODE_STRING name, type;
	};
	struct directory_entry terminator = { };
	const ULONG record = sizeof(terminator);
	u8 __user *ubuf = (u8 __user *)(uintptr_t)a[1];
	ULONG __user *cursor = (ULONG __user *)(uintptr_t)a[5];
	ULONG __user *returned = (ULONG __user *)(uintptr_t)a[6];
	ULONG length = (ULONG)a[2], context = 0, used = record;
	bool single = (u8)a[3], restart = (u8)a[4], more = false;
	struct gb_ob_object *o, **snap = NULL;
	struct gb_ob_dir *dir;
	unsigned long flags;
	size_t i, count = 0, capacity, taken = 0;
	u8 *buf = NULL;
	PVOID object;
	ACCESS_MASK grant;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_ob_directory_type, &object,
				       &grant);
	if (st)
		return st;
	if (!(grant & 1U)) { /* DIRECTORY_QUERY */
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	if (!cursor || (!restart && get_user(context, cursor))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	dir = object;
	/* Bound storage by live objects and the number of records that could
	 * fit, even if the caller supplies ULONG_MAX as the buffer size.
	 */
	if (!single) {
		spin_lock_irqsave(&gb_ob_lock, flags);
		list_for_each_entry(o, &dir->entries, dir_link)
			count++;
		spin_unlock_irqrestore(&gb_ob_lock, flags);
	}
	capacity = single ? 1 : max_t(size_t, 1, min_t(size_t, count, length / record));
	snap = kvmalloc_array(capacity, sizeof(*snap), GFP_KERNEL);
	if (!snap) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	/* Names and type strings are immutable while referenced. Keep the
	 * actual objects alive across unlink, but never copy to user under lock.
	 */
	i = 0;
	spin_lock_irqsave(&gb_ob_lock, flags);
	list_for_each_entry(o, &dir->entries, dir_link) {
		const UNICODE_STRING *type;
		ULONG bytes;

		if (i++ < context)
			continue;
		type = gb_ob_type_name(gb_ob_rec(o)->body);
		bytes = record + o->name_info.Name.Length + type->Length + 2 * sizeof(WCHAR);
		if (taken == capacity || used > length || bytes > length - used) {
			if (!taken)
				used += bytes; /* entry, terminator and two NUL-terminated strings */
			more = true;
			break;
		}
		atomic64_inc(gb_ob_pointers(o));
		snap[taken++] = o;
		used += bytes;
		if (single)
			break;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);

	if (!taken) {
		if (more) {
			st = STATUS_BUFFER_TOO_SMALL;
		} else {
			st = STATUS_NO_MORE_ENTRIES;
			used = ubuf && length >= record ? record : 0;
			if (used && copy_to_user(ubuf, &terminator, record)) {
				st = STATUS_ACCESS_VIOLATION;
				goto out;
			}
		}
	} else {
		ULONG off = (taken + 1) * record;

		buf = kvzalloc(used, GFP_KERNEL);
		if (!buf) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto out;
		}
		for (i = 0; i < taken; i++) {
			struct directory_entry *entry = ((struct directory_entry *)buf) + i;
			const UNICODE_STRING *name = &snap[i]->name_info.Name;
			const UNICODE_STRING *type = gb_ob_type_name(gb_ob_rec(snap[i])->body);

			entry->name.Length = name->Length;
			entry->name.MaximumLength = name->Length + sizeof(WCHAR);
			entry->name.Buffer = (WCHAR *)(ubuf + off);
			memcpy(buf + off, name->Buffer, name->Length);
			off += entry->name.MaximumLength;
			entry->type.Length = type->Length;
			entry->type.MaximumLength = type->Length + sizeof(WCHAR);
			entry->type.Buffer = (WCHAR *)(ubuf + off);
			memcpy(buf + off, type->Buffer, type->Length);
			off += entry->type.MaximumLength;
		}
		if (copy_to_user(ubuf, buf, used)) {
			st = STATUS_ACCESS_VIOLATION;
			goto out;
		}
		context += taken;
		st = more ? STATUS_MORE_ENTRIES : STATUS_SUCCESS;
	}
	if ((returned && put_user(used, returned)) || put_user(context, cursor))
		st = STATUS_ACCESS_VIOLATION;
out:
	for (i = 0; i < taken; ++i)
		gb_ob_dereference(snap[i]->body);
	kvfree(buf);
	kvfree(snap);
	gb_ob_dereference(object);
	return st;
}

/* ObjectHandleFlagInformation belongs to the handle, not to its object. */
static NTSTATUS gb_ob_handle_flags(const u64 *a, bool set)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	struct gb_ob_handle_table *table;
	long i = gb_ob_handle_index(h);
	u8 __user *buffer = (u8 __user *)(uintptr_t)a[2];
	u32 __user *ret = (u32 __user *)(uintptr_t)a[4];
	u8 bits[2] = { 0 };
	unsigned long flags;
	NTSTATUS st = STATUS_INVALID_HANDLE;

	if ((u32)a[1] != 4)
		return STATUS_INVALID_INFO_CLASS;
	if (i < 0 || gb_ob_is_kernel_handle(h))
		return STATUS_INVALID_HANDLE;
	if (!set && ret && put_user((u32)sizeof(bits), ret))
		return STATUS_ACCESS_VIOLATION;
	if ((u32)a[3] < sizeof(bits))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (set && copy_from_user(bits, buffer, sizeof(bits)))
		return STATUS_ACCESS_VIOLATION;
	table = gb_ob_current_table(false);
	if (!table)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&table->lock, flags);
	if ((size_t)i < table->count && table->entries[i].object) {
		struct gb_ob_handle_entry *entry = &table->entries[i];

		if (set) {
			entry->attributes &= ~(GB_OBJ_INHERIT | GB_OB_PROTECT_CLOSE);
			entry->attributes |= (bits[0] ? GB_OBJ_INHERIT : 0) |
						 (bits[1] ? GB_OB_PROTECT_CLOSE : 0);
		} else {
			bits[0] = !!(entry->attributes & GB_OBJ_INHERIT);
			bits[1] = !!(entry->attributes & GB_OB_PROTECT_CLOSE);
		}
		st = STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&table->lock, flags);
	if (!st && !set && copy_to_user(buffer, bits, sizeof(bits)))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

/* Directory association is keyed by the caller's kernel session. No
 * user-supplied pointer or numeric session identifier is accepted.
 */
static NTSTATUS gb_ob_set_directory_session(HANDLE handle, bool bind)
{
	struct gb_ob_dir *dir;
	unsigned long flags;
	PVOID body;
	NTSTATUS st;
	u32 session;

	if (gb_ob_is_kernel_handle(handle))
		return STATUS_INVALID_HANDLE;
	if (!gb_se_single_privilege_check(7, gb_caller_mode())) /* SeTcbPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	st = gb_ob_reference_by_handle(handle, gb_ob_directory_type, &body, NULL);
	if (st)
		return st;
	session = gb_ps_process_session_id(gb_ps_current_process());
	dir = body;
	spin_lock_irqsave(&gb_ob_lock, flags);
	if (session == U32_MAX || (bind && dir->session_id != U32_MAX) ||
		(dir->session_bound && dir->session_id != session)) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		dir->session_id = session;
		dir->session_bound |= bind;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	gb_ob_dereference(body);
	if (NT_SUCCESS(st))
		(void)gb_ob_ensure_session_object(session);
	return st;
}

NTSTATUS gb_svc_NtSetInformationObject(const u64 *a)
{
	switch ((u32)a[1]) {
	case 5: /* ObjectSessionInformation */
	case 6: /* ObjectSessionObjectInformation */
		if ((u32)a[3] != 0)
			return STATUS_INFO_LENGTH_MISMATCH;
		return gb_ob_set_directory_session((HANDLE)(uintptr_t)a[0], (u32)a[1] == 6);
	default:
		return gb_ob_handle_flags(a, true);
	}
}

/*
 * NtQueryObject(HANDLE Handle, OBJECT_INFORMATION_CLASS Class,
 *               PVOID ObjectInformation, ULONG Length, PULONG ReturnLength)
 * Supports ObjectBasicInformation (0), ObjectNameInformation (1), and
 * ObjectTypeInformation (2) for kernel object manager handles.
 */
/* References what a user handle names, including the process and thread pseudo handles. */
static NTSTATUS gb_ob_reference_compared(HANDLE handle, PVOID *object)
{
	if (handle == (HANDLE)(LONG_PTR)-1 || handle == (HANDLE)(LONG_PTR)-2) {
		*object = handle == (HANDLE)(LONG_PTR)-1 ? (PVOID)gb_ps_current_process() :
							   (PVOID)gb_ps_current_thread();
		if (!*object || !gb_ps_reference(*object)) {
			*object = NULL;
			return STATUS_INVALID_HANDLE;
		}
		return STATUS_SUCCESS;
	}
	*object = NULL;
	if (gb_ob_is_kernel_handle(handle))
		return STATUS_INVALID_HANDLE;
	return gb_ob_reference_by_handle(handle, NULL, object, NULL);
}

/* NtCompareObjects(HANDLE FirstObjectHandle, HANDLE SecondObjectHandle) */
NTSTATUS gb_svc_NtCompareObjects(const u64 *a)
{
	HANDLE first = (HANDLE)(uintptr_t)a[0], second = (HANDLE)(uintptr_t)a[1];
	PVOID obj1, obj2;
	NTSTATUS st;

	st = gb_ob_reference_compared(first, &obj1);
	if (st)
		return st;
	st = gb_ob_reference_compared(second, &obj2);
	if (st) {
		gb_ob_dereference(obj1);
		return st;
	}
	gb_ob_dereference(obj2);
	gb_ob_dereference(obj1);
	return obj1 == obj2 ? STATUS_SUCCESS : STATUS_NOT_SAME_OBJECT;
}

#define GB_OB_TYPE_INFO_SIZE 0x68U /* PUBLIC_OBJECT_TYPE_INFORMATION; the name follows */

static u32 gb_ob_type_info_size(struct gb_ob_type_rec *rec)
{
	const UNICODE_STRING *name = gb_ob_type_name(rec->body);

	return ALIGN(GB_OB_TYPE_INFO_SIZE + (name ? name->Length : 0) + sizeof(WCHAR), 8);
}

/* `info` is zeroed; `at` is where the program will see it. */
static void gb_ob_fill_type_info(struct gb_ob_type_rec *rec, u8 *info, u8 __user *at)
{
	const UNICODE_STRING *name = gb_ob_type_name(rec->body);
	const struct gb_object_type_initializer *init;
	UNICODE_STRING *out = (UNICODE_STRING *)info;

	if (name && name->Length) {
		out->Length = name->Length;
		out->MaximumLength = (USHORT)(name->Length + sizeof(WCHAR));
		out->Buffer = (WCHAR __force *)(at + GB_OB_TYPE_INFO_SIZE);
		memcpy(info + GB_OB_TYPE_INFO_SIZE, name->Buffer, name->Length);
	}
	if (!rec->body)
		return;
	init = gb_ob_init_of(rec);
	*(u32 *)(info + 0x10) = (u32)atomic_read((atomic_t *)((u8 *)rec->body + GB_OBT_OBJECTS));
	*(u32 *)(info + 0x14) = (u32)atomic_read((atomic_t *)((u8 *)rec->body + GB_OBT_HANDLES));
	*(u32 *)(info + 0x28) = (u32)atomic_read((atomic_t *)((u8 *)rec->body + GB_OBT_HW_OBJECTS));
	*(u32 *)(info + 0x2c) = (u32)atomic_read((atomic_t *)((u8 *)rec->body + GB_OBT_HW_HANDLES));
	*(u32 *)(info + 0x40) = init->InvalidAttributes;
	memcpy(info + 0x44, init->GenericMapping, sizeof(init->GenericMapping));
	*(u32 *)(info + 0x54) = init->ValidAccessMask;
	info[0x58] = !!(init->ObjectTypeFlags & GB_OBTYPE_SECURITY_REQUIRED);
	info[0x59] = !!(init->ObjectTypeFlags & GB_OBTYPE_MAINTAIN_HANDLES);
	info[0x5a] = *((u8 *)rec->body + GB_OBT_INDEX);
	*(u32 *)(info + 0x5c) = init->PoolType;
	*(u32 *)(info + 0x60) = init->DefaultPagedPoolCharge;
	*(u32 *)(info + 0x64) = init->DefaultNonPagedPoolCharge;
}

/* ObjectTypesInformation: the number of types, then each as in ObjectTypeInformation */
static NTSTATUS gb_ob_query_types(u8 __user *ubuf, u32 ulen, u32 __user *uret)
{
	const unsigned int count = READ_ONCE(gb_ob_type_count);
	u32 need = sizeof(u64), at = sizeof(u64);
	NTSTATUS st = STATUS_SUCCESS;
	u8 *list;

	for (unsigned int i = 0; i < count; i++)
		need += gb_ob_type_info_size(&gb_ob_types[i]);
	if (uret && put_user(need, uret))
		return STATUS_ACCESS_VIOLATION;
	if (!ubuf || ulen < need)
		return STATUS_INFO_LENGTH_MISMATCH;
	list = kvzalloc(need, GFP_KERNEL);
	if (!list)
		return STATUS_INSUFFICIENT_RESOURCES;
	*(u32 *)list = count;
	for (unsigned int i = 0; i < count; i++) {
		gb_ob_fill_type_info(&gb_ob_types[i], list + at, ubuf + at);
		at += gb_ob_type_info_size(&gb_ob_types[i]);
	}
	if (copy_to_user(ubuf, list, need))
		st = STATUS_ACCESS_VIOLATION;
	kvfree(list);
	return st;
}

/*
 * A buffer that has no room for the name. For a file the name comes from its driver, which gives what fits, but not less
 * than the device. A program that asks for the size this way counts on the other status.
 */
static NTSTATUS gb_ob_cut_name(PVOID object, const WCHAR *name, u32 bytes, u8 __user *to, u32 room)
{
	UNICODE_STRING cut = { 0 };
	u32 device = 0, parts = 0;

	if (gb_ob_type_of(object) != gb_io_file_object_type || room < sizeof(cut))
		return STATUS_INFO_LENGTH_MISMATCH;
	/* \Device\<name>, then the path on it */
	while (device < bytes / sizeof(WCHAR) && (name[device] != '\\' || ++parts < 3))
		device++;
	device *= sizeof(WCHAR);
	if (room < sizeof(cut) + sizeof(WCHAR) + device || device == bytes)
		return STATUS_BUFFER_OVERFLOW;
	cut.Length = (USHORT)round_down(room - sizeof(cut) - sizeof(WCHAR), sizeof(WCHAR));
	cut.MaximumLength = cut.Length + sizeof(WCHAR);
	cut.Buffer = (WCHAR __force *)(to + sizeof(cut));
	return copy_to_user(to, &cut, sizeof(cut)) || copy_to_user(to + sizeof(cut), name, cut.Length) ||
	       clear_user(to + sizeof(cut) + cut.Length, sizeof(WCHAR)) ? STATUS_ACCESS_VIOLATION : STATUS_BUFFER_OVERFLOW;
}

NTSTATUS gb_svc_NtQueryObject(const u64 *a)
{
	u32 info_class = (u32)a[1];
	u8 __user *ubuf = (u8 __user *)(uintptr_t)a[2];
	u32 ulen = (u32)a[3];
	u32 __user *uret = (u32 __user *)(uintptr_t)a[4];
	ACCESS_MASK granted = 0;
	PVOID object;
	struct gb_ob_type_rec *rec;
	NTSTATUS st;

	if (info_class == 3) /* needs no handle */
		return gb_ob_query_types(ubuf, ulen, uret);
	if (info_class == 4)
		return gb_ob_handle_flags(a, false);
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], NULL, &object, &granted);
	if (st)
		return st;
	rec = gb_ob_rec_any(object);

	switch (info_class) {
	case 0: { /* ObjectBasicInformation (PUBLIC_OBJECT_BASIC_INFORMATION, 0x38 bytes) */
		u32 buf[14] = { 0 };
		u32 need = sizeof(buf);

		if (uret && copy_to_user(uret, &need, sizeof(need))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!ubuf || ulen < need) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (gb_ob_is_ps(object)) {
			buf[0] = 0;
			buf[1] = granted;
			buf[2] = (u32)atomic64_read(gb_ob_handles_any(object));
			buf[3] = gb_ps_refcount(object);
		} else {
			struct gb_ob_object *o = gb_ob_of(object);

			buf[0] = o->attributes;
			buf[1] = granted;
			buf[2] = (u32)atomic64_read(gb_ob_handles(o));
			buf[3] = (u32)atomic64_read(gb_ob_pointers(o));
		}
		if (copy_to_user(ubuf, buf, need))
			st = STATUS_ACCESS_VIOLATION;
		break;
	}
	case 1: { /* ObjectNameInformation (UNICODE_STRING + UTF-16LE name) */
		WCHAR *kname = kmalloc_array(GB_OB_MAX_QUERIED, sizeof(WCHAR), GFP_KERNEL);
		UNICODE_STRING ustr = { 0 };
		u32 name_bytes = 0, need;

		if (!kname) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		if (gb_ob_query_name(object, &ustr, kname, GB_OB_MAX_QUERIED) == STATUS_SUCCESS &&
		    ustr.Length > 0) {
			name_bytes = ustr.Length;
			need = sizeof(UNICODE_STRING) + name_bytes + sizeof(WCHAR);
		} else {
			need = sizeof(UNICODE_STRING);
		}
		if (uret && copy_to_user(uret, &need, sizeof(need))) {
			kfree(kname);
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!ubuf || ulen < need) {
			st = ubuf ? gb_ob_cut_name(object, kname, name_bytes, ubuf, ulen) : STATUS_INFO_LENGTH_MISMATCH;
			kfree(kname);
			break;
		}
		if (name_bytes > 0) {
			UNICODE_STRING out_u;
			WCHAR nul = 0;

			out_u.Length = (USHORT)name_bytes;
			out_u.MaximumLength = (USHORT)(name_bytes + sizeof(WCHAR));
			out_u.Buffer = (WCHAR __force *)(ubuf + sizeof(UNICODE_STRING));
			if (copy_to_user(ubuf, &out_u, sizeof(out_u)) ||
			    copy_to_user(ubuf + sizeof(UNICODE_STRING), kname, name_bytes) ||
			    copy_to_user(ubuf + sizeof(UNICODE_STRING) + name_bytes, &nul,
					 sizeof(nul)))
				st = STATUS_ACCESS_VIOLATION;
		} else {
			UNICODE_STRING empty = { 0 };

			if (copy_to_user(ubuf, &empty, sizeof(empty)))
				st = STATUS_ACCESS_VIOLATION;
		}
		kfree(kname);
		break;
	}
	case 2: { /* ObjectTypeInformation */
		u32 need = gb_ob_type_info_size(rec);
		u8 *kbuf;

		if (uret && copy_to_user(uret, &need, sizeof(need))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!ubuf || ulen < need) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		kbuf = kzalloc(need, GFP_KERNEL);
		if (!kbuf) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		gb_ob_fill_type_info(rec, kbuf, ubuf);
		if (copy_to_user(ubuf, kbuf, need))
			st = STATUS_ACCESS_VIOLATION;
		kfree(kbuf);
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	gb_ob_dereference(object);
	return st;
}

/*
 * NtAllocateReserveObject(PHANDLE MemoryReserveHandle,
 *                         POBJECT_ATTRIBUTES ObjectAttributes,
 *                         MEMORY_RESERVE_OBJECT_TYPE Type)
 *   Type 0 = MemoryReserveObjectTypeUserApc (UserApcReserve)
 *   Type 1 = MemoryReserveObjectTypeIoCompletion (IoCompletionReserve)
 */
NTSTATUS gb_svc_NtAllocateReserveObject(const u64 *a)
{
	HANDLE __user *uh = (HANDLE __user *)(uintptr_t)a[0];
	u32 type = (u32)a[2];
	POBJECT_TYPE otype;
	PVOID obj = NULL;
	HANDLE kh = NULL;
	u64 out_h;
	NTSTATUS st;

	if (!uh)
		return STATUS_ACCESS_VIOLATION;
	if (type == 0)
		otype = gb_ob_user_apc_reserve_type;
	else if (type == 1)
		otype = gb_ob_io_comp_reserve_type;
	else
		return STATUS_INVALID_PARAMETER;
	if (!otype)
		return STATUS_INSUFFICIENT_RESOURCES;

	st = gb_ob_create_object(otype, NULL, 0, NULL, sizeof(u32), &obj);
	if (!NT_SUCCESS(st))
		return st;
	*(u32 *)obj = type;
	st = gb_ob_insert(obj, 0x001F0003U, 0, NULL, &kh);
	if (!NT_SUCCESS(st))
		return st;
	out_h = (u64)(uintptr_t)kh;
	if (copy_to_user(uh, &out_h, sizeof(out_h))) {
		gb_ob_close_handle(kh);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/*
 * NtOpenSession(PHANDLE SessionHandle, ACCESS_MASK DesiredAccess,
 *               POBJECT_ATTRIBUTES ObjectAttributes)
 * Opens a named kernel Session object (e.g. \KernelObjects\Session0).
 */
NTSTATUS gb_svc_NtOpenSession(const u64 *a)
{
	WCHAR *path;
	UNICODE_STRING name;
	size_t chars = 0;
	ULONG attributes = 0;
	PVOID object = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!a[0])
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ob_session_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	path = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_user_path(a[2], path, &chars, &attributes);
	if (st)
		goto out;
	if (!chars) {
		st = STATUS_OBJECT_NAME_INVALID;
		goto out;
	}
	name.Buffer = path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_reference_by_name(&name, attributes, gb_ob_session_type, &object);
	if (st)
		goto out;
	{
		PETHREAD cur_th = gb_ps_current_thread();
		PEPROCESS cur_proc = gb_ps_current_process();
		u32 imp_level = 0;
		PVOID tok = cur_th ?
			gb_se_reference_impersonation_token(cur_th, NULL, NULL, &imp_level) : NULL;
		bool allowed = true;

		if (tok) {
			if (imp_level < GB_SEC_IMPERSONATION || !gb_se_token_is_admin(tok))
				allowed = false;
		} else if (cur_proc) {
			tok = gb_se_reference_primary_token(cur_proc);
			if (!tok || !gb_se_token_is_admin(tok))
				allowed = false;
		} else {
			allowed = false;
		}
		if (tok)
			gb_se_dereference_token(tok);
		if (!allowed) {
			gb_ob_dereference(object);
			st = STATUS_ACCESS_DENIED;
			goto out;
		}
	}
	st = gb_ob_create_handle(object, (ACCESS_MASK)a[1], attributes, &h);
	gb_ob_dereference(object);
	if (!st)
		st = gb_ob_put_user_handle(a[0], h);
out:
	if (unlikely(gb_trace_session)) {
		char apath[64];
		size_t k, n = min_t(size_t, chars, sizeof(apath) - 1);

		for (k = 0; k < n; k++)
			apath[k] = (path[k] >= 0x20 && path[k] < 0x7f) ? (char)path[k] : '?';
		apath[n] = '\0';
		pr_info_ratelimited("glassbone[session]: NtOpenSession(pid=%d path='%s' access=0x%x) -> 0x%08x\n",
				    task_tgid_vnr(current), apath, (u32)a[1], (u32)st);
	}
	kfree(path);
	return st;
}

/*
 * NtNotifyChangeSession(HANDLE SessionHandle, ULONG ChangeSequenceNumber,
 *                       PLARGE_INTEGER ChangeTimeStamp, IO_SESSION_EVENT Event,
 *                       IO_SESSION_STATE NewState, IO_SESSION_STATE PreviousState,
 *                       PVOID Payload, ULONG PayloadSize)
 */
NTSTATUS gb_svc_NtNotifyChangeSession(const u64 *a)
{
	HANDLE session_h = (HANDLE)(uintptr_t)a[0];
	u32 seq = (u32)a[1];
	u64 ts_ptr = a[2];
	u32 ev = (u32)a[3];
	u32 new_state = (u32)a[4];
	u32 prev_state = (u32)a[5];
	u64 payload_ptr = a[6];
	u32 payload_size = (u32)a[7];
	PVOID object = NULL;
	struct gb_ob_session *sess;
	s64 ts = 0;
	u32 sid = 0;
	unsigned long flags;
	NTSTATUS st;

	if (!gb_ob_session_type)
		return STATUS_INSUFFICIENT_RESOURCES;

	/* Reference & check Session type + SESSION_MODIFY_ACCESS before parameter checks. */
	st = gb_ob_reference_user_granted(session_h, gb_ob_session_type,
					  GB_SESSION_MODIFY_ACCESS, &object);
	if (!NT_SUCCESS(st))
		goto log_out;

	sess = object;
	sid = sess->session_id;

	if (ev >= GB_IO_SESSION_EVENT_MAX ||
	    new_state == 0 || new_state >= GB_IO_SESSION_STATE_MAX ||
	    prev_state >= GB_IO_SESSION_STATE_MAX ||
	    payload_size > GB_IO_SESSION_MAX_PAYLOAD) {
		st = STATUS_INVALID_PARAMETER;
		goto deref;
	}

	if (ts_ptr && copy_from_user(&ts, (const void __user *)(uintptr_t)ts_ptr, sizeof(ts))) {
		st = STATUS_ACCESS_VIOLATION;
		goto deref;
	}

	if (payload_size > 0) {
		void *tmp;

		if (!payload_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			goto deref;
		}
		tmp = kmalloc(payload_size, GFP_KERNEL);
		if (!tmp) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto deref;
		}
		if (copy_from_user(tmp, (const void __user *)(uintptr_t)payload_ptr,
				   payload_size)) {
			kfree(tmp);
			st = STATUS_ACCESS_VIOLATION;
			goto deref;
		}
		kfree(tmp);
	}

	spin_lock_irqsave(&sess->lock, flags);
	sess->change_seq = seq;
	sess->change_timestamp = ts;
	sess->last_event = ev;
	sess->prev_state = prev_state;
	sess->state = new_state;
	spin_unlock_irqrestore(&sess->lock, flags);

	if (ev == GB_IO_SESSION_EVENT_TERM || new_state == GB_IO_SESSION_STATE_TERM)
		(void)gb_ke_set_event(&sess->event);

	st = STATUS_SUCCESS;
deref:
	gb_ob_dereference(object);
log_out:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: NtNotifyChangeSession(pid=%d sid=%u seq=%u ev=%u new=%u prev=%u sz=%u) -> 0x%08x\n",
				    task_tgid_vnr(current), sid, seq, ev, new_state, prev_state,
				    payload_size, (u32)st);
	return st;
}

/* ---- Memory Partitions (NtOpenPartition / NtCreatePartition / NtManagePartition) ---- */

static void gb_ob_init_partition_body(PVOID body, const void *ctx)
{
	struct gb_ob_partition *part = body;
	u32 pref = ctx ? *(const u32 *)ctx : U32_MAX;

	spin_lock_init(&part->lock);
	part->partition_id = 1;
	part->preferred_node = pref;
	part->attributes = 0;
}

/*
 * NtOpenPartition(PHANDLE PartitionHandle, ACCESS_MASK DesiredAccess,
 *                 POBJECT_ATTRIBUTES ObjectAttributes)
 */
NTSTATUS gb_svc_NtOpenPartition(const u64 *a)
{
	WCHAR *path;
	UNICODE_STRING name;
	size_t chars = 0;
	ULONG attributes = 0;
	PVOID object = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!a[0])
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ob_partition_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	path = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_user_path(a[2], path, &chars, &attributes);
	if (st)
		goto out;
	if (!chars) {
		st = STATUS_OBJECT_NAME_INVALID;
		goto out;
	}
	name.Buffer = path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_reference_by_name(&name, attributes, gb_ob_partition_type, &object);
	if (st)
		goto out;
	if (!gb_se_caller_is_admin()) {
		gb_ob_dereference(object);
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	st = gb_ob_create_handle(object, (ACCESS_MASK)a[1], attributes, &h);
	gb_ob_dereference(object);
	if (!st)
		st = gb_ob_put_user_handle(a[0], h);
out:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: NtOpenPartition(pid=%d access=0x%x) -> 0x%08x\n",
				    task_tgid_vnr(current), (u32)a[1], (u32)st);
	kfree(path);
	return st;
}

/*
 * NtCreatePartition(HANDLE ParentPartitionHandle, PHANDLE PartitionHandle,
 *                   ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
 *                   ULONG PreferredNode)
 */
NTSTATUS gb_svc_NtCreatePartition(const u64 *a)
{
	HANDLE parent_h = (HANDLE)(uintptr_t)a[0];
	u64 out_handle = a[1];
	ACCESS_MASK access = (ACCESS_MASK)a[2];
	u64 oa_ptr = a[3];
	u32 pref_node = (u32)a[4];
	PVOID parent_obj = NULL;
	NTSTATUS st;

	if (!out_handle)
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ob_partition_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		if (oa.Attributes & GB_OBJ_PERMANENT)
			return STATUS_INVALID_PARAMETER;
	}
	if (parent_h && parent_h != (HANDLE)(uintptr_t)-1 && parent_h != (HANDLE)(uintptr_t)-2) {
		st = gb_ob_reference_user_granted(parent_h, gb_ob_partition_type,
						  GB_PARTITION_MODIFY_ACCESS, &parent_obj);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (!gb_se_caller_is_admin()) {
		if (parent_obj)
			gb_ob_dereference(parent_obj);
		return STATUS_ACCESS_DENIED;
	}
	st = gb_ob_svc_create(out_handle, access, oa_ptr, gb_ob_partition_type,
			      sizeof(struct gb_ob_partition), gb_ob_init_partition_body,
			      &pref_node);
	if (parent_obj)
		gb_ob_dereference(parent_obj);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: NtCreatePartition(pid=%d access=0x%x) -> 0x%08x\n",
				    task_tgid_vnr(current), (u32)access, (u32)st);
	return st;
}

static NTSTATUS gb_ob_open_kernel_event_handle(const WCHAR *wpath, ACCESS_MASK access,
					       ULONG attrs, HANDLE *out_h)
{
	UNICODE_STRING us;
	PVOID obj = NULL;
	size_t n = 0;
	NTSTATUS st;

	while (wpath[n])
		n++;
	us.Buffer = (WCHAR *)wpath;
	us.Length = us.MaximumLength = (USHORT)(n * sizeof(WCHAR));
	st = gb_ob_reference_by_name(&us, GB_OBJ_CASE_INSENSITIVE, gb_ke_event_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x00100001U, attrs & GB_OBJ_INHERIT, out_h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS gb_ob_ref_partition_target(HANDLE h, ACCESS_MASK required, PVOID *out_obj,
					   bool *is_pseudo)
{
	*out_obj = NULL;
	*is_pseudo = false;
	if (h == (HANDLE)(uintptr_t)-1 || h == (HANDLE)(uintptr_t)-2) {
		*is_pseudo = true;
		return STATUS_SUCCESS;
	}
	return gb_ob_reference_user_granted(h, gb_ob_partition_type, required, out_obj);
}

/*
 * NtManagePartition(HANDLE TargetHandle, HANDLE SourceHandle,
 *                   MEMORY_PARTITION_INFORMATION_CLASS PartitionInformationClass,
 *                   PVOID PartitionInformation, ULONG PartitionInformationLength)
 */
NTSTATUS gb_svc_NtManagePartition(const u64 *a)
{
	HANDLE target_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[2];
	u64 buf_ptr = a[3];
	u32 buf_len = (u32)a[4];
	PVOID part_obj = NULL;
	bool is_pseudo = false;
	NTSTATUS st;

	if (!gb_ob_partition_type)
		return STATUS_INSUFFICIENT_RESOURCES;

	switch (info_class) {
	case 0: { /* SystemMemoryPartitionInformation (240 bytes) */
		struct {
			u32 flags;
			u32 numa_node;
			u32 channel;
			u32 number_of_numa_nodes;
			u64 resident_available_pages;
			u64 committed_pages;
			u64 commit_limit;
			u64 peak_commitment;
			u64 total_number_of_pages;
			u64 available_pages;
			u64 zero_pages;
			u64 free_pages;
			u64 standby_pages;
			u64 standby_page_count[8];
			u64 extra[11];
		} cfg;
		struct gb_sysinfo_memory mem;

		if (buf_len != sizeof(cfg))
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_ob_ref_partition_target(target_h, GB_PARTITION_QUERY_ACCESS,
						&part_obj, &is_pseudo);
		if (!NT_SUCCESS(st))
			return st;
		if (!buf_ptr || copy_from_user(&cfg, (const void __user *)(uintptr_t)buf_ptr,
					       16U)) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_deref;
		}
		if (cfg.flags != 0 ||
		    (cfg.numa_node != U32_MAX && cfg.numa_node != 0) ||
		    cfg.channel != U32_MAX) {
			st = STATUS_INVALID_PARAMETER;
			goto out_deref;
		}
		memset(&cfg, 0, sizeof(cfg));
		cfg.numa_node = U32_MAX;
		cfg.channel = U32_MAX;
		cfg.number_of_numa_nodes = 1;
		gb_sysinfo_memory_snapshot(&mem);
		cfg.resident_available_pages = mem.resident_available >> PAGE_SHIFT;
		cfg.committed_pages = mem.committed >> PAGE_SHIFT;
		cfg.commit_limit = mem.limit >> PAGE_SHIFT;
		cfg.peak_commitment = mem.peak >> PAGE_SHIFT;
		cfg.total_number_of_pages = mem.total >> PAGE_SHIFT;
		cfg.available_pages = mem.available >> PAGE_SHIFT;
		cfg.free_pages = global_zone_page_state(NR_FREE_PAGES);
		cfg.standby_pages = cfg.available_pages > cfg.free_pages ? cfg.available_pages - cfg.free_pages : 0;
		cfg.standby_page_count[5] = cfg.standby_pages;
		st = copy_to_user((void __user *)(uintptr_t)buf_ptr, &cfg, sizeof(cfg)) ?
		     STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		break;
	}
	case 5: { /* SystemMemoryPartitionGetMemoryEvents (40 bytes) */
		struct {
			u32 flags;
			u32 handle_attributes;
			u32 desired_access;
			u32 _pad;
			u64 low_event;
			u64 high_event;
			u64 max_event;
		} ev;
		HANDLE h_low = NULL, h_high = NULL, h_max = NULL;
		const WCHAR *p_low, *p_high;

		if (buf_len != sizeof(ev))
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_ob_ref_partition_target(target_h, GB_PARTITION_QUERY_ACCESS,
						&part_obj, &is_pseudo);
		if (!NT_SUCCESS(st))
			return st;
		if (is_pseudo && !gb_se_caller_is_admin()) {
			st = STATUS_ACCESS_DENIED;
			goto out_deref;
		}
		if (!buf_ptr || copy_from_user(&ev, (const void __user *)(uintptr_t)buf_ptr,
					       sizeof(ev))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_deref;
		}
		if (!ev.flags || (ev.flags & ~0x3U)) {
			st = STATUS_INVALID_PARAMETER;
			goto out_deref;
		}
		p_low = (ev.flags & 0x1U) ? L"\\KernelObjects\\LowCommitCondition" :
					    L"\\KernelObjects\\LowMemoryCondition";
		p_high = (ev.flags & 0x1U) ? L"\\KernelObjects\\HighCommitCondition" :
					     L"\\KernelObjects\\HighMemoryCondition";
		st = gb_ob_open_kernel_event_handle(p_low, ev.desired_access,
						    ev.handle_attributes, &h_low);
		if (NT_SUCCESS(st))
			st = gb_ob_open_kernel_event_handle(p_high, ev.desired_access,
							    ev.handle_attributes, &h_high);
		if (NT_SUCCESS(st) && (ev.flags & 0x1U))
			st = gb_ob_open_kernel_event_handle(L"\\KernelObjects\\MaximumCommitCondition",
							    ev.desired_access,
							    ev.handle_attributes, &h_max);
		if (NT_SUCCESS(st)) {
			ev.low_event = (u64)(uintptr_t)h_low;
			ev.high_event = (u64)(uintptr_t)h_high;
			ev.max_event = (u64)(uintptr_t)h_max;
			if (copy_to_user((void __user *)(uintptr_t)buf_ptr, &ev, sizeof(ev)))
				st = STATUS_ACCESS_VIOLATION;
		}
		if (!NT_SUCCESS(st)) {
			if (h_max)
				gb_ob_close_handle(h_max);
			if (h_high)
				gb_ob_close_handle(h_high);
			if (h_low)
				gb_ob_close_handle(h_low);
		}
		break;
	}
	case 6: { /* SystemMemoryPartitionSetAttributes (8 bytes) */
		u64 attrs = 0;

		if (buf_len != sizeof(attrs))
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_ob_ref_partition_target(target_h, GB_PARTITION_MODIFY_ACCESS,
						&part_obj, &is_pseudo);
		if (!NT_SUCCESS(st))
			return st;
		if (is_pseudo && !gb_se_caller_is_admin()) {
			st = STATUS_ACCESS_DENIED;
			goto out_deref;
		}
		if (!buf_ptr || copy_from_user(&attrs, (const void __user *)(uintptr_t)buf_ptr,
					       sizeof(attrs))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_deref;
		}
		if (part_obj) {
			struct gb_ob_partition *part = part_obj;
			unsigned long flags;

			spin_lock_irqsave(&part->lock, flags);
			part->attributes = attrs;
			spin_unlock_irqrestore(&part->lock, flags);
		}
		st = STATUS_SUCCESS;
		break;
	}
	case 7: { /* SystemMemoryPartitionNodeInformation (16 bytes) */
		struct {
			u32 number_of_nodes;
			u32 _pad;
			u64 node_info_ptr;
		} ni;

		if (buf_len != sizeof(ni))
			return STATUS_INFO_LENGTH_MISMATCH;
		st = gb_ob_ref_partition_target(target_h, GB_PARTITION_QUERY_ACCESS,
						&part_obj, &is_pseudo);
		if (!NT_SUCCESS(st))
			return st;
		if (!buf_ptr || copy_from_user(&ni, (const void __user *)(uintptr_t)buf_ptr,
					       sizeof(ni))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_deref;
		}
		ni.number_of_nodes = 1;
		ni._pad = 0;
		st = copy_to_user((void __user *)(uintptr_t)buf_ptr, &ni, sizeof(ni)) ?
		     STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
out_deref:
	if (part_obj)
		gb_ob_dereference(part_obj);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: NtManagePartition(pid=%d cls=%u len=%u) -> 0x%08x\n",
				    task_tgid_vnr(current), info_class, buf_len, (u32)st);
	return st;
}

/* ---- Private Namespaces (NtCreatePrivateNamespace / Open / Delete) ---- */

NTSTATUS gb_svc_NtCreatePrivateNamespace(const u64 *a);
NTSTATUS gb_svc_NtOpenPrivateNamespace(const u64 *a);
NTSTATUS gb_svc_NtDeletePrivateNamespace(const u64 *a);

#define GB_OB_BOUNDARY_VERSION   1U
#define GB_OB_BOUNDARY_MAX_SIZE  4096U
#define GB_OB_BOUNDARY_MAX_ITEMS 64U
#define GB_OB_BOUNDARY_NAME      1U
#define GB_OB_BOUNDARY_SID       2U
#define GB_OB_BOUNDARY_IL        3U

/*
 * Parse a user-mode OBJECT_BOUNDARY_DESCRIPTOR (16B header + 8B-aligned entries:
 * Name=1, SID=2, IntegrityLabel=3) into a canonical comparison key.
 */
static NTSTATUS gb_ob_parse_boundary_desc(u64 desc_ptr, u32 *out_flags,
					  u8 **out_key, u32 *out_key_len)
{
	struct {
		u32 version;
		u32 items;
		u32 total_size;
		u32 flags;
	} hdr;
	u8 *raw = NULL, *canon = NULL;
	u32 off, i, cpos = 0;
	u32 name_count = 0, il_count = 0;
	NTSTATUS st = STATUS_SUCCESS;

	*out_flags = 0;
	*out_key = NULL;
	*out_key_len = 0;
	if (!desc_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&hdr, (const void __user *)(uintptr_t)desc_ptr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.version != GB_OB_BOUNDARY_VERSION ||
	    hdr.items == 0 || hdr.items > GB_OB_BOUNDARY_MAX_ITEMS ||
	    hdr.total_size < sizeof(hdr) || hdr.total_size > GB_OB_BOUNDARY_MAX_SIZE ||
	    (hdr.total_size & 7U) != 0 || (hdr.flags & ~1U) != 0)
		return STATUS_INVALID_PARAMETER;

	raw = kmalloc(hdr.total_size, GFP_KERNEL);
	canon = kmalloc(hdr.total_size, GFP_KERNEL);
	if (!raw || !canon) {
		kfree(raw);
		kfree(canon);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (copy_from_user(raw, (const void __user *)(uintptr_t)desc_ptr, hdr.total_size)) {
		st = STATUS_ACCESS_VIOLATION;
		goto fail;
	}

	off = (u32)sizeof(hdr);
	for (i = 0; i < hdr.items; i++) {
		u32 etype, esize, pay_len, keep_len;
		const u8 *pay;

		if (off + 8U > hdr.total_size) {
			st = STATUS_INVALID_PARAMETER;
			goto fail;
		}
		etype = *(const u32 *)(raw + off);
		esize = *(const u32 *)(raw + off + 4);
		if (esize < 8U || off + esize > hdr.total_size) {
			st = STATUS_INVALID_PARAMETER;
			goto fail;
		}
		pay = raw + off + 8U;
		pay_len = esize - 8U;

		switch (etype) {
		case GB_OB_BOUNDARY_NAME: {
			u32 j;

			if (++name_count > 1U || pay_len < 2U || (pay_len & 1U) != 0) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			keep_len = pay_len;
			while (keep_len >= 2U && *(const u16 *)(pay + keep_len - 2U) == 0U)
				keep_len -= 2U;
			if (keep_len == 0) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			if (cpos + 8U + keep_len > hdr.total_size) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			*(u32 *)(canon + cpos) = etype;
			*(u32 *)(canon + cpos + 4U) = keep_len;
			cpos += 8U;
			for (j = 0; j < keep_len; j += 2U) {
				u16 ch = *(const u16 *)(pay + j);

				if (ch >= 'A' && ch <= 'Z')
					ch = (u16)(ch + ('a' - 'A'));
				*(u16 *)(canon + cpos + j) = ch;
			}
			cpos += keep_len;
			break;
		}
		case GB_OB_BOUNDARY_SID:
		case GB_OB_BOUNDARY_IL: {
			u32 sub_cnt, sid_len;

			if (etype == GB_OB_BOUNDARY_IL && ++il_count > 1U) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			if (pay_len < 8U || pay[0] != 1U || pay[1] > 15U) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			sub_cnt = pay[1];
			sid_len = 8U + sub_cnt * 4U;
			if (sid_len > pay_len || cpos + 8U + sid_len > hdr.total_size) {
				st = STATUS_INVALID_PARAMETER;
				goto fail;
			}
			*(u32 *)(canon + cpos) = etype;
			*(u32 *)(canon + cpos + 4U) = sid_len;
			memcpy(canon + cpos + 8U, pay, sid_len);
			cpos += 8U + sid_len;
			break;
		}
		default:
			st = STATUS_INVALID_PARAMETER;
			goto fail;
		}
		off += ALIGN(esize, 8U);
	}

	if (name_count != 1U || cpos == 0) {
		st = STATUS_INVALID_PARAMETER;
		goto fail;
	}
	kfree(raw);
	*out_flags = hdr.flags;
	*out_key = canon;
	*out_key_len = cpos;
	return STATUS_SUCCESS;

fail:
	kfree(raw);
	kfree(canon);
	return st;
}

static struct gb_ob_private_ns *gb_ob_find_private_ns_locked(u32 session_id, u32 flags,
							     const u8 *key, u32 key_len)
{
	struct gb_ob_private_ns *pns;

	list_for_each_entry(pns, &gb_ob_private_ns_list, node) {
		if (!pns->unlinked && pns->session_id == session_id &&
		    pns->flags == flags && pns->key_len == key_len &&
		    memcmp(pns->key, key, key_len) == 0)
			return pns;
	}
	return NULL;
}

/*
 * NtCreatePrivateNamespace(PHANDLE NamespaceHandle, ACCESS_MASK DesiredAccess,
 *                          POBJECT_ATTRIBUTES ObjectAttributes,
 *                          PVOID BoundaryDescriptor)
 */
NTSTATUS gb_svc_NtCreatePrivateNamespace(const u64 *a)
{
	u64 out_h_ptr = a[0];
	ACCESS_MASK access = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 desc_ptr = a[3];
	ULONG attrs = 0;
	u32 flags = 0, key_len = 0, session_id;
	u8 *key = NULL;
	struct gb_ob_private_ns *pns = NULL;
	char apath[80];
	WCHAR wpath[80];
	UNICODE_STRING uname;
	PVOID body = NULL;
	struct gb_ob_dir *dir;
	HANDLE h = NULL;
	u64 seq;
	NTSTATUS st;

	if (!out_h_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ob_directory_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		attrs = oa.Attributes & ~GB_OBJ_KERNEL_HANDLE;
	}
	st = gb_ob_parse_boundary_desc(desc_ptr, &flags, &key, &key_len);
	if (!NT_SUCCESS(st))
		goto log_out;

	session_id = gb_ps_process_session_id(gb_ps_current_process());
	pns = kzalloc(sizeof(*pns), GFP_KERNEL);
	if (!pns) {
		kfree(key);
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto log_out;
	}
	INIT_LIST_HEAD(&pns->node);
	pns->session_id = session_id;
	pns->flags = flags;
	pns->key = key;
	pns->key_len = key_len;

	seq = (u64)atomic64_inc_return(&gb_ob_private_ns_seq);
	snprintf(apath, sizeof(apath), "\\PrivateNamespaces\\S%u_%llu", session_id, seq);
	gb_ob_ascii_to_w(apath, wpath, ARRAY_SIZE(wpath));
	uname.Buffer = wpath;
	uname.Length = uname.MaximumLength = (USHORT)(strlen(apath) * sizeof(WCHAR));

	st = gb_ob_create_object(gb_ob_directory_type, &uname,
				 GB_OBJ_CASE_INSENSITIVE | (attrs & GB_OBJ_INHERIT),
				 NULL, sizeof(struct gb_ob_dir), &body);
	if (!NT_SUCCESS(st)) {
		kfree(pns->key);
		kfree(pns);
		goto log_out;
	}
	gb_ob_dir_init(body);
	((struct gb_ob_dir *)body)->session_id = session_id;

	{
		unsigned long irq_flags;

		spin_lock_irqsave(&gb_ob_private_ns_lock, irq_flags);
		if (gb_ob_find_private_ns_locked(session_id, flags, key, key_len)) {
			spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
			gb_ob_dereference(body);
			kfree(pns->key);
			kfree(pns);
			st = STATUS_OBJECT_NAME_COLLISION;
			goto log_out;
		}
		dir = body;
		dir->private_ns = pns;
		pns->dir_obj = gb_ob_of(body);
		list_add_tail(&pns->node, &gb_ob_private_ns_list);
		spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
	}

	st = gb_ob_insert(body, access ? access : 0x000F000FU, 0, NULL, &h);
	if (!NT_SUCCESS(st))
		goto log_out;
	st = gb_ob_put_user_handle(out_h_ptr, h);
log_out:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[ob]: NtCreatePrivateNamespace(pid=%d access=0x%x) -> 0x%08x\n",
				    task_tgid_vnr(current), (u32)access, (u32)st);
	return st;
}

/*
 * NtOpenPrivateNamespace(PHANDLE NamespaceHandle, ACCESS_MASK DesiredAccess,
 *                        POBJECT_ATTRIBUTES ObjectAttributes,
 *                        PVOID BoundaryDescriptor)
 */
NTSTATUS gb_svc_NtOpenPrivateNamespace(const u64 *a)
{
	u64 out_h_ptr = a[0];
	ACCESS_MASK access = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 desc_ptr = a[3];
	ULONG attrs = 0;
	u32 flags = 0, key_len = 0, session_id;
	u8 *key = NULL;
	struct gb_ob_private_ns *pns;
	PVOID dir_body = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (!gb_ob_directory_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		attrs = oa.Attributes & ~GB_OBJ_KERNEL_HANDLE;
	}
	st = gb_ob_parse_boundary_desc(desc_ptr, &flags, &key, &key_len);
	if (!NT_SUCCESS(st))
		goto log_out;

	session_id = gb_ps_process_session_id(gb_ps_current_process());
	{
		unsigned long irq_flags;

		spin_lock_irqsave(&gb_ob_private_ns_lock, irq_flags);
		pns = gb_ob_find_private_ns_locked(session_id, flags, key, key_len);
		if (pns && pns->dir_obj) {
			dir_body = pns->dir_obj->body;
			gb_ob_reference(dir_body);
		}
		spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
	}
	kfree(key);

	if (!dir_body) {
		st = STATUS_OBJECT_PATH_NOT_FOUND;
		goto log_out;
	}
	st = gb_ob_create_handle(dir_body, access ? access : 0x000F000FU,
				 attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(dir_body);
	if (NT_SUCCESS(st))
		st = gb_ob_put_user_handle(out_h_ptr, h);
log_out:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[ob]: NtOpenPrivateNamespace(pid=%d access=0x%x) -> 0x%08x\n",
				    task_tgid_vnr(current), (u32)access, (u32)st);
	return st;
}

/* NtDeletePrivateNamespace(HANDLE NamespaceHandle) */
NTSTATUS gb_svc_NtDeletePrivateNamespace(const u64 *a)
{
	HANDLE ns_h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	struct gb_ob_dir *dir;
	NTSTATUS st;

	if (!ns_h || gb_ob_is_kernel_handle(ns_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(ns_h, gb_ob_directory_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		goto log_out;
	dir = obj;
	{
		unsigned long irq_flags;

		spin_lock_irqsave(&gb_ob_private_ns_lock, irq_flags);
		if (!dir->private_ns) {
			st = STATUS_INVALID_PARAMETER;
		} else {
			if (!dir->private_ns->unlinked) {
				list_del_init(&dir->private_ns->node);
				dir->private_ns->unlinked = true;
			}
			st = STATUS_SUCCESS;
		}
		spin_unlock_irqrestore(&gb_ob_private_ns_lock, irq_flags);
	}
	gb_ob_dereference(obj);
log_out:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[ob]: NtDeletePrivateNamespace(pid=%d) -> 0x%08x\n",
				    task_tgid_vnr(current), (u32)st);
	return st;
}
