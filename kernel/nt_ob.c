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

#include "nt_ob.h"
#include "../include/glassbone_uapi.h"
#include "nt_ps.h"
#include "nt_exports.h"
#include "driver_host.h"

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

/*
 * First process handle value. gbexec used 0x20000 for its own table and
 * still tells its handles from pseudo handles by it during the migration.
 */
#define GB_OB_USER_HANDLE_BASE 0x20000ULL

/* Kernel handles: bit 31 set and sign-extended, like Windows' KERNEL_HANDLE_MASK */
#define GB_OB_KERNEL_HANDLE_BIT 0x80000000ULL
#define GB_OB_KERNEL_HANDLE_EXT 0xFFFFFFFF00000000ULL

/* OB_OPEN_REASON */
#define GB_OB_CREATE_HANDLE 0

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
	ULONG                  attributes;
	bool                   inserted;
	u8                     header[GB_OB_HEADER_SIZE] __aligned(16);
	u8                     body[] __aligned(16);
};

struct gb_ob_dir {                /* body of a Directory */
	struct list_head entries;
};

struct gb_ob_symlink {            /* body of a SymbolicLink */
	UNICODE_STRING target;
	WCHAR          buf[GB_OB_MAX_NAME];
};

struct gb_ob_handle_entry {
	PVOID       object;
	ACCESS_MASK access;
	u32         attributes;
};

struct gb_ob_handle_table {
	spinlock_t                 lock;
	struct gb_ob_handle_entry *entries;
	size_t                     count;
	size_t                     next;    /* allocation cursor */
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
POBJECT_TYPE gb_ob_symlink_type;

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

static struct gb_object_type_initializer *gb_ob_init_of(struct gb_ob_type_rec *rec)
{
	return (struct gb_object_type_initializer *)((u8 *)rec->body + GB_OBT_TYPE_INFO);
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
	if (!gb_ob_is_object(object))
		return NULL;
	return gb_ob_rec(gb_ob_of(object))->body;
}

const UNICODE_STRING *gb_ob_type_name(POBJECT_TYPE type)
{
	return (const UNICODE_STRING *)((u8 *)type + GB_OBT_NAME);
}

/* ---- Deletion ---- */

static void gb_ob_free_rcu(struct rcu_head *head)
{
	struct gb_ob_object *o = container_of(head, struct gb_ob_object, rcu);

	kfree(o->name_buf);
	kfree(o);
}

static void gb_ob_delete_now(struct gb_ob_object *o)
{
	struct gb_ob_type_rec *rec = gb_ob_rec(o);
	PVOID proc = rec->body ? gb_ob_init_of(rec)->DeleteProcedure : NULL;
	unsigned long flags;

	if (rec->native.delete_proc)
		rec->native.delete_proc(o->body);
	else if (proc)
		gb_win64_call1(proc, (u64)(uintptr_t)o->body);
	gb_ob_type_count_add(rec, GB_OBT_OBJECTS, GB_OBT_HW_OBJECTS, -1);

	spin_lock_irqsave(&gb_ob_lock, flags);
	hash_del_rcu(&o->by_body);
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	call_rcu(&o->rcu, gb_ob_free_rcu);
}

static void gb_ob_delete_work(struct work_struct *work)
{
	gb_ob_delete_now(container_of(work, struct gb_ob_object, delete_work));
}

void gb_ob_reference(PVOID object)
{
	atomic64_inc(gb_ob_pointers(gb_ob_of(object)));
}

/* Delete procedures may block: they run in a worker when the caller cannot sleep. */
void gb_ob_dereference(PVOID object)
{
	struct gb_ob_object *o = gb_ob_of(object);

	if (!atomic64_dec_and_test(gb_ob_pointers(o)))
		return;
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

/* Directory entry by name; gb_ob_lock held. */
static struct gb_ob_object *gb_ob_dir_find_locked(struct gb_ob_object *dir, const WCHAR *name,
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

static bool gb_ob_type_case_insensitive(struct gb_ob_object *o)
{
	struct gb_ob_type_rec *rec = gb_ob_rec(o);

	return rec->body && (gb_ob_init_of(rec)->ObjectTypeFlags & GB_OBTYPE_CASE_INSENSITIVE);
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
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;

	*found = NULL;
	*parent = NULL;
	if (!chars || path[0] != '\\' || chars >= GB_OB_MAX_NAME)
		return STATUS_OBJECT_PATH_SYNTAX_BAD;
	work = kmalloc_array(GB_OB_MAX_NAME * 2, sizeof(WCHAR), GFP_KERNEL);
	if (!work)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(work, path, chars * sizeof(WCHAR));

restart:
	spin_lock_irqsave(&gb_ob_lock, flags);
	cur = gb_ob_root;
	pos = 1;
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
		next = gb_ob_dir_find_locked(cur, work + start, n, ci);
		if (!next) {
			if (!last) {
				st = STATUS_OBJECT_PATH_NOT_FOUND;
				break;
			}
			memcpy(leaf, work + start, n * sizeof(WCHAR));
			*leaf_chars = n;
			gb_ob_reference(cur->body);
			*parent = cur;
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
	if (pos >= len && !*found && !*parent && st == STATUS_SUCCESS) {
		/* the path named a directory itself, e.g. "\" */
		gb_ob_reference(cur->body);
		*found = cur;
	}
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	kfree(work);
	return st;
}

/* Puts a named object into its directory; the caller holds a reference to `dir`. */
static NTSTATUS gb_ob_link_name(struct gb_ob_object *o, struct gb_ob_object *dir,
				const WCHAR *leaf, size_t chars)
{
	unsigned long flags;

	o->name_buf = kmalloc_array(chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!o->name_buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(o->name_buf, leaf, chars * sizeof(WCHAR));
	o->name_buf[chars] = 0;
	o->name_info.Name.Buffer = o->name_buf;
	o->name_info.Name.Length = (USHORT)(chars * sizeof(WCHAR));
	o->name_info.Name.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));

	spin_lock_irqsave(&gb_ob_lock, flags);
	if (gb_ob_dir_find_locked(dir, leaf, chars, gb_ob_type_case_insensitive(o))) {
		spin_unlock_irqrestore(&gb_ob_lock, flags);
		return STATUS_OBJECT_NAME_COLLISION;
	}
	o->name_info.Directory = dir->body;
	o->parent = dir;
	gb_ob_reference(dir->body);
	list_add_tail(&o->dir_link, &((struct gb_ob_dir *)dir->body)->entries);
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	return STATUS_SUCCESS;
}

/* Temporary objects leave the namespace when their last handle closes. */
static void gb_ob_unlink_name(struct gb_ob_object *o)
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

	if (index < 0 || !out)
		return STATUS_INVALID_PARAMETER;
	*out = NULL;
	if (root)
		return STATUS_NOT_SUPPORTED; /* relative names arrive with the handle-based callers */
	o = gb_ob_alloc((unsigned int)index, body_size);
	if (!o)
		return STATUS_INSUFFICIENT_RESOURCES;
	o->attributes = attributes;
	if (name && name->Length) {
		/* Captured until ObInsertObject puts it into the namespace */
		size_t chars = name->Length / sizeof(WCHAR);

		o->name_buf = kmalloc_array(chars + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!o->name_buf) {
			gb_ob_dereference(o->body);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memcpy(o->name_buf, name->Buffer, chars * sizeof(WCHAR));
		o->name_buf[chars] = 0;
		o->name_info.Name.Buffer = o->name_buf;
		o->name_info.Name.Length = (USHORT)(chars * sizeof(WCHAR));
		o->name_info.Name.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
	}
	if (attributes & GB_OBJ_KERNEL_HANDLE)
		o->header[GB_OB_HEADER_FLAGS] |= GB_OB_FLAG_KERNEL_OBJECT;
	gb_ob_type_count_add(&gb_ob_types[index], GB_OBT_OBJECTS, GB_OBT_HW_OBJECTS, 1);
	*out = o->body;
	return STATUS_SUCCESS;
}

/* ---- Handle tables ---- */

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
	if (kernel)
		return (HANDLE)(uintptr_t)((u64)(index + 1) * GB_OB_HANDLE_STEP |
					   GB_OB_KERNEL_HANDLE_EXT | GB_OB_KERNEL_HANDLE_BIT);
	return (HANDLE)(uintptr_t)(GB_OB_USER_HANDLE_BASE + (u64)index * GB_OB_HANDLE_STEP);
}

static long gb_ob_handle_index(HANDLE handle)
{
	u64 raw = (u64)(uintptr_t)handle;
	u64 v = raw & ~(GB_OB_KERNEL_HANDLE_EXT | GB_OB_KERNEL_HANDLE_BIT);

	if (gb_ob_is_kernel_handle(handle))
		return (v && !(v % GB_OB_HANDLE_STEP)) ? (long)(v / GB_OB_HANDLE_STEP) - 1 : -1;
	/* Process handles stay below 2^31 */
	if (raw >> 31 || raw < GB_OB_USER_HANDLE_BASE || raw % GB_OB_HANDLE_STEP)
		return -1;
	return (long)((raw - GB_OB_USER_HANDLE_BASE) / GB_OB_HANDLE_STEP);
}

/* Grows a table so that `index` exists. */
static NTSTATUS gb_ob_table_reserve(struct gb_ob_handle_table *t, size_t index)
{
	struct gb_ob_handle_entry *grown;
	unsigned long flags;
	size_t cap;

	for (;;) {
		spin_lock_irqsave(&t->lock, flags);
		cap = t->count;
		spin_unlock_irqrestore(&t->lock, flags);
		if (index < cap)
			return STATUS_SUCCESS;
		cap = max_t(size_t, cap ? cap * 2 : GB_OB_TABLE_INITIAL,
			    roundup_pow_of_two(index + 1));
		if (cap > GB_OB_TABLE_MAX)
			return STATUS_INSUFFICIENT_RESOURCES;
		grown = kcalloc(cap, sizeof(*grown), GFP_KERNEL);
		if (!grown)
			return STATUS_INSUFFICIENT_RESOURCES;
		spin_lock_irqsave(&t->lock, flags);
		if (t->count < cap) {
			if (t->count)
				memcpy(grown, t->entries, t->count * sizeof(*grown));
			swap(t->entries, grown);
			t->count = cap;
		}
		spin_unlock_irqrestore(&t->lock, flags);
		kfree(grown);
	}
}

/* Stores a referenced object at a given index; fails when the entry is in use. */
static NTSTATUS gb_ob_table_add_at(struct gb_ob_handle_table *t, size_t index, PVOID object,
				   ACCESS_MASK access, u32 attributes)
{
	unsigned long flags;
	NTSTATUS st = gb_ob_table_reserve(t, index);

	if (st)
		return st;
	spin_lock_irqsave(&t->lock, flags);
	if (t->entries[index].object) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		t->entries[index].object = object;
		t->entries[index].access = access;
		t->entries[index].attributes = attributes;
		if (index >= t->next)
			t->next = index + 1;
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return st;
}

/* Stores a referenced object in a table; the reference moves into the entry. */
static NTSTATUS gb_ob_table_add(struct gb_ob_handle_table *t, PVOID object, ACCESS_MASK access,
				u32 attributes, size_t *index_out)
{
	struct gb_ob_handle_entry *grown;
	unsigned long flags;
	size_t i, cap;

	for (;;) {
		spin_lock_irqsave(&t->lock, flags);
		/*
		 * Values are handed out in increasing order and reused only once the
		 * table is at its limit: gbexec keeps per-handle state keyed by value
		 * and does not expect a closed value to come back soon.
		 */
		cap = t->count;
		for (i = t->next; i < cap || (cap >= GB_OB_TABLE_MAX && i < cap + t->next); i++) {
			size_t at = i % cap;

			if (!t->entries[at].object) {
				t->entries[at].object = object;
				t->entries[at].access = access;
				t->entries[at].attributes = attributes;
				t->next = at + 1;
				spin_unlock_irqrestore(&t->lock, flags);
				*index_out = at;
				return STATUS_SUCCESS;
			}
		}
		spin_unlock_irqrestore(&t->lock, flags);
		if (cap >= GB_OB_TABLE_MAX)
			return STATUS_INSUFFICIENT_RESOURCES;

		grown = kcalloc(cap ? cap * 2 : GB_OB_TABLE_INITIAL, sizeof(*grown), GFP_KERNEL);
		if (!grown)
			return STATUS_INSUFFICIENT_RESOURCES;
		spin_lock_irqsave(&t->lock, flags);
		if (t->count == cap) {
			if (cap)
				memcpy(grown, t->entries, cap * sizeof(*grown));
			swap(t->entries, grown);
			t->count = cap ? cap * 2 : GB_OB_TABLE_INITIAL;
		}
		spin_unlock_irqrestore(&t->lock, flags);
		kfree(grown);
	}
}

NTSTATUS gb_ob_create_handle(PVOID object, ACCESS_MASK access, ULONG attributes, PHANDLE handle)
{
	bool kernel = attributes & GB_OBJ_KERNEL_HANDLE;
	struct gb_ob_handle_table *t = gb_ob_current_table(kernel);
	struct gb_ob_object *o = gb_ob_of(object);
	struct gb_ob_type_rec *rec = gb_ob_rec(o);
	PVOID open = rec->body ? gb_ob_init_of(rec)->OpenProcedure : NULL;
	size_t index;
	s64 handles;
	NTSTATUS st;

	if (!t)
		return STATUS_INSUFFICIENT_RESOURCES;
	handles = atomic64_inc_return(gb_ob_handles(o));
	if (open) {
		u64 granted = access;

		st = (NTSTATUS)gb_win64_call6(open, GB_OB_CREATE_HANDLE, KernelMode,
					      (u64)(uintptr_t)gb_ps_current_process(),
					      (u64)(uintptr_t)object, (u64)(uintptr_t)&granted,
					      (u64)handles);
		if (st < 0) {
			atomic64_dec(gb_ob_handles(o));
			return st;
		}
	}
	gb_ob_reference(object);
	st = gb_ob_table_add(t, object, access, attributes & GB_OBJ_INHERIT, &index);
	if (st) {
		atomic64_dec(gb_ob_handles(o));
		gb_ob_dereference(object);
		return st;
	}
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, 1);
	*handle = gb_ob_handle_value(index, t == gb_ob_kernel_table);
	return STATUS_SUCCESS;
}

static struct gb_ob_handle_table *gb_ob_table_for(HANDLE handle)
{
	return gb_ob_current_table(gb_ob_is_kernel_handle(handle));
}

NTSTATUS gb_ob_reference_by_handle(HANDLE handle, POBJECT_TYPE type, PVOID *object,
				   ACCESS_MASK *granted)
{
	struct gb_ob_handle_table *t = gb_ob_table_for(handle);
	long i = gb_ob_handle_index(handle);
	unsigned long flags;
	PVOID obj = NULL;

	*object = NULL;
	if (!t || i < 0)
		return STATUS_INVALID_HANDLE;
	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object) {
		obj = t->entries[i].object;
		if (granted)
			*granted = t->entries[i].access;
		gb_ob_reference(obj);
	}
	spin_unlock_irqrestore(&t->lock, flags);
	if (!obj)
		return STATUS_INVALID_HANDLE;
	if (type && gb_ob_rec(gb_ob_of(obj))->body != type) {
		gb_ob_dereference(obj);
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	*object = obj;
	return STATUS_SUCCESS;
}

/* Runs the type's close procedure and drops the handle's reference. */
static void gb_ob_handle_closed(PEPROCESS process, PVOID object)
{
	struct gb_ob_object *o = gb_ob_of(object);
	struct gb_ob_type_rec *rec = gb_ob_rec(o);
	PVOID close = rec->body ? gb_ob_init_of(rec)->CloseProcedure : NULL;
	s64 left = atomic64_dec_return(gb_ob_handles(o));

	if (rec->native.close_proc)
		rec->native.close_proc(process, object, (ULONG)(left + 1));
	else if (close)
		gb_win64_call4(close, (u64)(uintptr_t)process, (u64)(uintptr_t)object,
			       (u64)(left + 1), 0);
	gb_ob_type_count_add(rec, GB_OBT_HANDLES, GB_OBT_HW_HANDLES, -1);
	if (!left && !(o->header[GB_OB_HEADER_FLAGS] & GB_OB_FLAG_PERMANENT))
		gb_ob_unlink_name(o);
	gb_ob_dereference(object);
}

NTSTATUS gb_ob_close_handle(HANDLE handle)
{
	struct gb_ob_handle_table *t = gb_ob_table_for(handle);
	long i = gb_ob_handle_index(handle);
	struct gb_ob_type_rec *rec;
	unsigned long flags;
	PVOID obj = NULL, okay;

	if (!t || i < 0)
		return STATUS_INVALID_HANDLE;
	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count)
		obj = t->entries[i].object;
	spin_unlock_irqrestore(&t->lock, flags);
	if (!obj)
		return STATUS_INVALID_HANDLE;

	rec = gb_ob_rec(gb_ob_of(obj));
	okay = rec->body ? gb_ob_init_of(rec)->OkayToCloseProcedure : NULL;
	if (okay &&
	    !(u8)gb_win64_call4(okay, (u64)(uintptr_t)gb_ps_current_process(),
				(u64)(uintptr_t)obj, (u64)(uintptr_t)handle, KernelMode))
		return STATUS_HANDLE_NOT_CLOSABLE;

	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object == obj)
		t->entries[i].object = NULL;
	else
		obj = NULL;
	spin_unlock_irqrestore(&t->lock, flags);
	if (!obj)
		return STATUS_INVALID_HANDLE;
	gb_ob_handle_closed(gb_ps_current_process(), obj);
	return STATUS_SUCCESS;
}

/* Closes every handle of a process whose task is gone (called from a worker). */
void gb_ob_destroy_handle_table(PEPROCESS process, void *table)
{
	struct gb_ob_handle_table *t = table;
	size_t i;

	if (!t)
		return;
	for (i = 0; i < t->count; i++) {
		PVOID obj = t->entries[i].object;

		t->entries[i].object = NULL;
		if (obj)
			gb_ob_handle_closed(process, obj);
	}
	kfree(t->entries);
	kfree(t);
}

void gb_ob_free_handle_table_memory(void *table)
{
	struct gb_ob_handle_table *t = table;

	if (!t)
		return;
	kfree(t->entries);
	kfree(t);
}

/* ---- Entries for objects gbexec still implements (docs/KERNEL.md, K1) ---- */

/* Every such entry refers to this one permanent object of type GlassboneUserObject. */
static POBJECT_TYPE gb_ob_gbexec_type;
static PVOID gb_ob_gbexec_object;

static struct gb_ob_handle_table *gb_ob_process_table(PEPROCESS process)
{
	if (!process || process == gb_ps_system_process())
		return NULL;
	return gb_ps_process_handle_table(process, gb_ob_table_ctor);
}

static NTSTATUS gb_ob_reserve_gbexec(struct gb_ob_handle_table *t, u64 *handle, u32 access,
				     u32 attributes)
{
	size_t index;
	long at = -1;
	NTSTATUS st;

	if (*handle) {
		at = gb_ob_handle_index((HANDLE)(uintptr_t)*handle);
		if (at < 0 || gb_ob_is_kernel_handle((HANDLE)(uintptr_t)*handle))
			return STATUS_INVALID_PARAMETER;
	}
	gb_ob_reference(gb_ob_gbexec_object);
	if (at >= 0) {
		st = gb_ob_table_add_at(t, (size_t)at, gb_ob_gbexec_object, access, attributes);
		index = (size_t)at;
	} else {
		st = gb_ob_table_add(t, gb_ob_gbexec_object, access, attributes, &index);
	}
	if (st) {
		gb_ob_dereference(gb_ob_gbexec_object);
		return st;
	}
	*handle = (u64)(uintptr_t)gb_ob_handle_value(index, false);
	return STATUS_SUCCESS;
}

static u32 gb_ob_entry_kind(struct gb_ob_handle_table *t, HANDLE handle)
{
	long i = gb_ob_handle_index(handle);
	unsigned long flags;
	u32 kind = GB_HANDLE_KIND_NONE;

	if (!t || i < 0)
		return kind;
	spin_lock_irqsave(&t->lock, flags);
	if ((size_t)i < t->count && t->entries[i].object)
		kind = t->entries[i].object == gb_ob_gbexec_object ? GB_HANDLE_KIND_GBEXEC :
								      GB_HANDLE_KIND_KERNEL;
	spin_unlock_irqrestore(&t->lock, flags);
	return kind;
}

/* GLASSBONE_IOC_HANDLE: gbexec's view of its process's handle table. */
int gb_ob_handle_ioctl(struct gb_handle_op *op)
{
	struct gb_ob_handle_table *t;
	HANDLE handle = (HANDLE)(uintptr_t)op->handle;
	u32 attributes = op->attributes & GB_OBJ_INHERIT;
	PEPROCESS target;

	op->nt_status = STATUS_SUCCESS;
	switch (op->op) {
	case GB_HANDLE_OP_RESERVE:
		t = gb_ob_process_table(gb_ps_current_process());
		op->nt_status = t ? gb_ob_reserve_gbexec(t, &op->handle, op->access, attributes) :
				    STATUS_INSUFFICIENT_RESOURCES;
		return 0;
	case GB_HANDLE_OP_RESERVE_IN:
		target = gb_ps_lookup_process((HANDLE)(uintptr_t)op->target_pid);
		if (!target) {
			op->nt_status = STATUS_INVALID_CID;
			return 0;
		}
		t = gb_ob_process_table(target);
		op->handle = 0;
		op->nt_status = t ? gb_ob_reserve_gbexec(t, &op->handle, op->access, attributes) :
				    STATUS_INSUFFICIENT_RESOURCES;
		gb_ps_dereference(target);
		return 0;
	case GB_HANDLE_OP_QUERY:
		op->kind = gb_ob_entry_kind(gb_ob_table_for(handle), handle);
		return 0;
	case GB_HANDLE_OP_CLOSE:
		op->kind = gb_ob_entry_kind(gb_ob_table_for(handle), handle);
		if (op->kind == GB_HANDLE_KIND_NONE)
			op->nt_status = STATUS_INVALID_HANDLE;
		else
			op->nt_status = gb_ob_close_handle(handle);
		return 0;
	default:
		return -EINVAL;
	}
}

/* ---- Insert ---- */

NTSTATUS gb_ob_insert(PVOID object, ACCESS_MASK access, ULONG pointer_bias,
		      PVOID *new_object, PHANDLE handle)
{
	struct gb_ob_object *o = gb_ob_of(object), *existing = NULL, *dir = NULL;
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
		lookup = gb_ob_lookup(full, chars, o->attributes, &existing, &dir, leaf,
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
			if (o->attributes & GB_OBJ_PERMANENT) {
				o->header[GB_OB_HEADER_FLAGS] |= GB_OB_FLAG_PERMANENT;
				gb_ob_reference(object);
			}
		} else {
			st = lookup ? lookup : STATUS_OBJECT_PATH_NOT_FOUND;
			goto fail;
		}
	}
	kfree(leaf);

	if (handle) {
		NTSTATUS hs = gb_ob_create_handle(object, access, o->attributes, handle);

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

NTSTATUS gb_ob_reference_by_name(const UNICODE_STRING *path, ULONG attributes,
				 POBJECT_TYPE type, PVOID *object)
{
	struct gb_ob_object *found = NULL, *dir = NULL;
	WCHAR *leaf;
	size_t leaf_chars;
	NTSTATUS st;

	*object = NULL;
	if (!path || !path->Buffer)
		return STATUS_OBJECT_NAME_INVALID;
	leaf = kmalloc_array(GB_OB_MAX_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!leaf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_lookup(path->Buffer, path->Length / sizeof(WCHAR), attributes, &found, &dir,
			  leaf, &leaf_chars);
	kfree(leaf);
	if (dir)
		gb_ob_dereference(dir->body);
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
NTSTATUS gb_ob_query_name(PVOID object, UNICODE_STRING *name_out, WCHAR *buf, size_t buf_chars)
{
	struct gb_ob_object *o = gb_ob_of(object), *chain[GB_OB_MAX_REPARSE];
	size_t depth = 0, pos = 0, i, n;
	unsigned long flags;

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
	if (!depth && object == gb_ob_root->body && buf_chars > 1)
		buf[pos++] = '\\';
	buf[pos] = 0;
	name_out->Buffer = buf;
	name_out->Length = (USHORT)(pos * sizeof(WCHAR));
	name_out->MaximumLength = (USHORT)((pos + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

/* ---- Directories and symbolic links ---- */

static void gb_ob_dir_init(PVOID body)
{
	INIT_LIST_HEAD(&((struct gb_ob_dir *)body)->entries);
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

static NTSTATUS gb_ob_make_link(const WCHAR *path, const WCHAR *target)
{
	struct gb_ob_symlink *sl;
	UNICODE_STRING name;
	PVOID body;
	NTSTATUS st;
	size_t chars = 0, tchars = 0;

	while (path[chars])
		chars++;
	while (target[tchars])
		tchars++;
	if (tchars >= GB_OB_MAX_NAME)
		return STATUS_NAME_TOO_LONG;
	name.Buffer = (WCHAR *)path;
	name.Length = name.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	st = gb_ob_create_object(gb_ob_symlink_type, &name,
				 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
				 NULL, sizeof(*sl), &body);
	if (st)
		return st;
	sl = body;
	memcpy(sl->buf, target, tchars * sizeof(WCHAR));
	sl->target.Buffer = sl->buf;
	sl->target.Length = (USHORT)(tchars * sizeof(WCHAR));
	sl->target.MaximumLength = (USHORT)sizeof(sl->buf);
	st = gb_ob_insert(body, 0, 0, NULL, NULL);
	return st < 0 ? st : STATUS_SUCCESS;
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
	(void)probe_mode;
	(void)owner_mode;
	(void)parse_context;
	(void)paged_charge;
	(void)nonpaged_charge;
	return gb_ob_create_object(type, attrs ? attrs->ObjectName : NULL,
				   attrs ? attrs->Attributes : 0,
				   attrs ? attrs->RootDirectory : NULL, body_size, object);
}

static NTSTATUS NTAPI ob_ObInsertObject(PVOID object, PVOID access_state, ACCESS_MASK access,
					ULONG pointer_bias, PVOID *new_object, PHANDLE handle)
{
	(void)access_state;
	if (!object || !gb_ob_is_object(object))
		return STATUS_INVALID_PARAMETER;
	return gb_ob_insert(object, access, pointer_bias, new_object, handle);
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

int gb_ob_init(void)
{
	static const WCHAR *const dirs[] = {
		L"\\Device", L"\\Driver", L"\\FileSystem", L"\\GLOBAL??", L"\\KernelObjects",
		L"\\Callback", L"\\Security", L"\\ArcName",
	};
	struct gb_ob_native_procs dir_procs = { 0 };
	struct gb_ob_object *root;
	size_t i;

	gb_ob_wq = alloc_workqueue("glassbone_ob", WQ_UNBOUND, 0);
	gb_ob_kernel_table = gb_ob_table_new();
	if (!gb_ob_wq || !gb_ob_kernel_table)
		goto nomem;
	if (gb_ob_create_type(L"Type", &gb_ob_kernel_type_init, NULL, &gb_ob_type_type) ||
	    gb_ob_create_type(L"Directory", &gb_ob_kernel_type_init, &dir_procs,
			      &gb_ob_directory_type) ||
	    gb_ob_create_type(L"SymbolicLink", &gb_ob_kernel_type_init, NULL,
			      &gb_ob_symlink_type))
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
	for (i = 0; i < ARRAY_SIZE(dirs); i++)
		if (gb_ob_make_dir(dirs[i], NULL))
			goto nomem;
	if (gb_ob_make_link(L"\\??", L"\\GLOBAL??") ||
	    gb_ob_make_link(L"\\DosDevices", L"\\??"))
		goto nomem;
	/* The stand-in for objects gbexec still implements; its creation reference keeps it */
	if (gb_ob_create_type(L"GlassboneUserObject", &gb_ob_kernel_type_init, &dir_procs,
			      &gb_ob_gbexec_type) ||
	    gb_ob_create_object(gb_ob_gbexec_type, NULL, GB_OBJ_KERNEL_HANDLE, NULL, 0,
				&gb_ob_gbexec_object))
		goto nomem;
	gb_ob_of(gb_ob_gbexec_object)->inserted = true;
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

	if (gb_ob_wq) {
		destroy_workqueue(gb_ob_wq);
		gb_ob_wq = NULL;
	}
	if (gb_ob_kernel_table) {
		kfree(gb_ob_kernel_table->entries);
		kfree(gb_ob_kernel_table);
		gb_ob_kernel_table = NULL;
	}
	/* All drivers are gone: free every object without running procedures */
	spin_lock_irqsave(&gb_ob_lock, flags);
	hash_for_each_safe(gb_ob_by_body, bkt, tmp, o, by_body) {
		hash_del_rcu(&o->by_body);
		call_rcu(&o->rcu, gb_ob_free_rcu);
	}
	gb_ob_root = NULL;
	gb_ob_types_dir = NULL;
	gb_ob_gbexec_type = NULL;
	gb_ob_gbexec_object = NULL;
	memset(gb_ob_types, 0, sizeof(gb_ob_types));
	gb_ob_type_count = 0;
	spin_unlock_irqrestore(&gb_ob_lock, flags);
	rcu_barrier();
}
