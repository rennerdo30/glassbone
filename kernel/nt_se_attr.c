// SPDX-License-Identifier: GPL-2.0-only
/*
 * Security attributes of tokens (docs/KERNEL.md, stage K4).
 *
 * Named values that Windows keeps in a token: the service manager marks the
 * tokens of per-user services, packages put their identity there, and every
 * process has TSA://ProcUnique. Conditional ACEs can ask for them.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_se_attr.h"
#include "nt_caller.h"

#define GB_ATTR_VERSION       1U
#define GB_ATTR_MAX           256U     /* attributes of a token */
#define GB_ATTR_VALUES_MAX    1024U    /* values of an attribute */
#define GB_ATTR_DATA_MAX      0x10000U /* bytes of a value */
#define GB_ATTR_FLAGS_INVALID 0xff00U

/* TOKEN_SECURITY_ATTRIBUTE_OPERATION */
#define GB_ATTR_OP_NONE        0U
#define GB_ATTR_OP_REPLACE_ALL 1U
#define GB_ATTR_OP_ADD         2U
#define GB_ATTR_OP_DELETE      3U
#define GB_ATTR_OP_REPLACE     4U

/* Literals of conditional ACEs ([MS-DTYP] 2.4.4.17.5) */
#define GB_LIT_INT64     0x04U
#define GB_LIT_UNICODE   0x10U
#define GB_LIT_OCTET     0x18U
#define GB_LIT_SID       0x51U
#define GB_LIT_SIGN_NONE 0x03U
#define GB_LIT_BASE_10   0x02U

struct gb_attr_ustr_u {
	u16 len;
	u16 max;
	u32 pad;
	u64 buf;
};

struct gb_attr_u { /* TOKEN_SECURITY_ATTRIBUTE_V1 */
	struct gb_attr_ustr_u name;
	u16 type;
	u16 reserved;
	u32 flags;
	u32 count;
	u32 pad;
	u64 values;
};

struct gb_attrs_u { /* TOKEN_SECURITY_ATTRIBUTES_INFORMATION */
	u16 version;
	u16 reserved;
	u32 count;
	u64 attrs;
};

struct gb_attr_fqbn_u {
	u64 version;
	struct gb_attr_ustr_u name;
};

struct gb_attr_octet_u { /* also for SIDs */
	u64 ptr;
	u32 len;
	u32 pad;
};

struct gb_attr_value {
	u64 num; /* a number, or the version of an FQBN */
	u8 *data;
	u32 len;
};

struct gb_attr {
	struct list_head node;
	u16 type;
	u32 flags;
	u32 name_len;
	WCHAR *name;
	struct gb_attr_value *values;
	u32 count;
	u8 *literals;
	u32 literals_len;
};

struct gb_se_attrs {
	refcount_t ref;
	struct list_head list;
	u32 count;
};

struct gb_se_attr_change {
	bool has_list;
	u16 version;
	u16 reserved;
	u32 count;
	u32 *ops;
	struct gb_attr **attrs; /* NULL without a list */
	u16 *reserved_fields;
};

/* ---- One attribute ---- */

static void gb_attr_free(struct gb_attr *a)
{
	u32 i;

	if (!a)
		return;
	for (i = 0; i < a->count; i++)
		kfree(a->values[i].data);
	kfree(a->values);
	kfree(a->literals);
	kfree(a->name);
	kfree(a);
}

static struct gb_attr *gb_attr_new(const WCHAR *name, u32 name_len, u16 type, u32 flags)
{
	struct gb_attr *a = kzalloc(sizeof(*a), GFP_KERNEL);

	if (!a)
		return NULL;
	INIT_LIST_HEAD(&a->node);
	a->type = type;
	a->flags = flags;
	a->name_len = name_len;
	if (name_len) {
		a->name = kmemdup(name, name_len, GFP_KERNEL);
		if (!a->name) {
			kfree(a);
			return NULL;
		}
	}
	return a;
}

static bool gb_attr_add_value(struct gb_attr *a, u64 num, const u8 *data, u32 len)
{
	struct gb_attr_value *values;
	u8 *copy = NULL;

	values = krealloc(a->values, array_size(a->count + 1U, sizeof(*values)), GFP_KERNEL);
	if (!values)
		return false;
	a->values = values;
	if (len) {
		copy = kmemdup(data, len, GFP_KERNEL);
		if (!copy)
			return false;
	}
	values[a->count].num = num;
	values[a->count].data = copy;
	values[a->count].len = len;
	a->count++;
	return true;
}

static struct gb_attr *gb_attr_clone(const struct gb_attr *from)
{
	struct gb_attr *a = gb_attr_new(from->name, from->name_len, from->type, from->flags);
	u32 i;

	for (i = 0; a && i < from->count; i++) {
		const struct gb_attr_value *v = &from->values[i];

		if (!gb_attr_add_value(a, v->num, v->data, v->len)) {
			gb_attr_free(a);
			a = NULL;
		}
	}
	return a;
}

static u16 gb_attr_lower(u16 c)
{
	return (c >= 'A' && c <= 'Z') ? (u16)(c + 'a' - 'A') : c;
}

/* The bytes of a name in an ACE have no alignment. */
static bool gb_attr_text_equal(const u8 *a, const u8 *b, u32 bytes)
{
	u32 i;

	for (i = 0; i + 1U < bytes; i += 2U) {
		u16 x, y;

		memcpy(&x, a + i, sizeof(x));
		memcpy(&y, b + i, sizeof(y));
		if (gb_attr_lower(x) != gb_attr_lower(y))
			return false;
	}
	return true;
}

static bool gb_attr_is_named(const struct gb_attr *a, const u8 *name, u32 bytes)
{
	return a->name_len == bytes && gb_attr_text_equal((const u8 *)a->name, name, bytes);
}

static bool gb_attr_value_equal(u16 type, const struct gb_attr_value *a,
				const struct gb_attr_value *b)
{
	if (a->num != b->num || a->len != b->len)
		return false;
	if (type == GB_SE_ATTR_STRING || type == GB_SE_ATTR_FQBN)
		return gb_attr_text_equal(a->data, b->data, a->len);
	return !a->len || !memcmp(a->data, b->data, a->len);
}

static struct gb_attr_value *gb_attr_find_value(struct gb_attr *a, const struct gb_attr_value *v)
{
	u32 i;

	for (i = 0; i < a->count; i++)
		if (gb_attr_value_equal(a->type, &a->values[i], v))
			return &a->values[i];
	return NULL;
}

static void gb_attr_remove_value(struct gb_attr *a, struct gb_attr_value *v)
{
	u32 i = (u32)(v - a->values);

	kfree(v->data);
	memmove(v, v + 1, (a->count - i - 1U) * sizeof(*v));
	a->count--;
}

/* ---- Lists ---- */

static struct gb_attr *gb_attrs_find(const struct gb_se_attrs *attrs, const u8 *name, u32 bytes)
{
	struct gb_attr *a;

	if (attrs)
		list_for_each_entry(a, &attrs->list, node)
			if (gb_attr_is_named(a, name, bytes))
				return a;
	return NULL;
}

struct gb_se_attrs *gb_se_attrs_get(struct gb_se_attrs *attrs)
{
	if (attrs)
		refcount_inc(&attrs->ref);
	return attrs;
}

bool gb_se_attrs_has(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes)
{
	return gb_attrs_find(attrs, (const u8 *)name, name_bytes) != NULL;
}

bool gb_se_attrs_number(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes, u64 *value)
{
	const struct gb_attr *a = gb_attrs_find(attrs, (const u8 *)name, name_bytes);

	if (!a || !a->count || (a->type != GB_SE_ATTR_INT64 && a->type != GB_SE_ATTR_UINT64))
		return false;
	*value = a->values[0].num;
	return true;
}

bool gb_se_attrs_text(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes, u32 index,
		      const u8 **text, u32 *bytes)
{
	const struct gb_attr *a = gb_attrs_find(attrs, (const u8 *)name, name_bytes);

	if (!a || index >= a->count || a->type != GB_SE_ATTR_STRING)
		return false;
	*text = a->values[index].data;
	*bytes = a->values[index].len;
	return true;
}

static void gb_attrs_clear(struct gb_se_attrs *attrs)
{
	struct gb_attr *a, *next;

	list_for_each_entry_safe(a, next, &attrs->list, node) {
		list_del(&a->node);
		gb_attr_free(a);
	}
	attrs->count = 0;
}

void gb_se_attrs_put(struct gb_se_attrs *attrs)
{
	if (!attrs || !refcount_dec_and_test(&attrs->ref))
		return;
	gb_attrs_clear(attrs);
	kfree(attrs);
}

/* A copy to change; without the attributes that have one of @without_flags. */
static struct gb_se_attrs *gb_attrs_copy(const struct gb_se_attrs *from, u32 without_flags)
{
	struct gb_se_attrs *attrs = kzalloc(sizeof(*attrs), GFP_KERNEL);
	struct gb_attr *a, *copy;

	if (!attrs)
		return NULL;
	refcount_set(&attrs->ref, 1);
	INIT_LIST_HEAD(&attrs->list);
	if (!from)
		return attrs;
	list_for_each_entry(a, &from->list, node) {
		if (a->flags & without_flags)
			continue;
		copy = gb_attr_clone(a);
		if (!copy) {
			gb_se_attrs_put(attrs);
			return NULL;
		}
		list_add_tail(&copy->node, &attrs->list);
		attrs->count++;
	}
	return attrs;
}

static u8 *gb_attr_put_literal(u8 *p, u8 kind, const u8 *data, u32 len)
{
	*p++ = kind;
	memcpy(p, &len, sizeof(len));
	p += sizeof(len);
	memcpy(p, data, len);
	return p + len;
}

/* Conditional ACEs read the values as literals of their own format. */
static bool gb_attr_make_literals(struct gb_attr *a)
{
	size_t size = 0;
	u32 i;
	u8 *p;

	for (i = 0; i < a->count; i++)
		size += 1U + sizeof(u64) + 2U + a->values[i].len;
	p = kmalloc(size, GFP_KERNEL);
	if (!p)
		return false;
	a->literals = p;
	for (i = 0; i < a->count; i++) {
		const struct gb_attr_value *v = &a->values[i];

		switch (a->type) {
		case GB_SE_ATTR_STRING:
			p = gb_attr_put_literal(p, GB_LIT_UNICODE, v->data, v->len);
			break;
		case GB_SE_ATTR_SID:
			p = gb_attr_put_literal(p, GB_LIT_SID, v->data, v->len);
			break;
		case GB_SE_ATTR_OCTET:
			p = gb_attr_put_literal(p, GB_LIT_OCTET, v->data, v->len);
			break;
		case GB_SE_ATTR_FQBN: /* has no literal */
			break;
		default:
			*p++ = GB_LIT_INT64;
			memcpy(p, &v->num, sizeof(v->num));
			p += sizeof(v->num);
			*p++ = GB_LIT_SIGN_NONE;
			*p++ = GB_LIT_BASE_10;
			break;
		}
	}
	a->literals_len = (u32)(p - a->literals);
	return true;
}

static bool gb_attrs_finish(struct gb_se_attrs *attrs)
{
	struct gb_attr *a;

	list_for_each_entry(a, &attrs->list, node)
		if (!gb_attr_make_literals(a))
			return false;
	return true;
}

bool gb_se_attrs_literals(const struct gb_se_attrs *attrs, const u8 *name, u32 name_bytes,
			  const u8 **literals, u32 *bytes, u32 *count)
{
	const struct gb_attr *a = gb_attrs_find(attrs, name, name_bytes);

	if (!a)
		return false;
	*literals = a->literals;
	*bytes = a->literals_len;
	*count = a->count;
	return true;
}

/* ---- Changes ---- */

static bool gb_attr_type_known(u16 type)
{
	return (type >= GB_SE_ATTR_INT64 && type <= GB_SE_ATTR_BOOLEAN) ||
	       type == GB_SE_ATTR_OCTET;
}

static NTSTATUS gb_attr_capture_bytes(u64 uptr, u32 len, u8 **out)
{
	void *data;

	*out = NULL;
	if (!uptr || !len)
		return STATUS_INVALID_PARAMETER;
	if (len > GB_ATTR_DATA_MAX)
		return STATUS_INSUFFICIENT_RESOURCES;
	data = memdup_user((const void __user *)(uintptr_t)uptr, len);
	if (IS_ERR(data))
		return PTR_ERR(data) == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES :
						  STATUS_ACCESS_VIOLATION;
	*out = data;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_attr_capture_text(const struct gb_attr_ustr_u *s, u8 **out)
{
	if (!s->max || s->len > s->max || (s->len & 1U))
		return STATUS_INVALID_PARAMETER;
	return gb_attr_capture_bytes(s->buf, s->len, out);
}

static NTSTATUS gb_attr_capture_value(struct gb_attr *a, u64 values, u32 index)
{
	u64 num = 0;
	u8 *data = NULL;
	u32 len = 0;
	NTSTATUS st = STATUS_SUCCESS;

	switch (a->type) {
	case GB_SE_ATTR_STRING: {
		struct gb_attr_ustr_u s;

		if (copy_from_user(&s, (const void __user *)(uintptr_t)(values + (u64)index * sizeof(s)),
				   sizeof(s)))
			return STATUS_ACCESS_VIOLATION;
		st = gb_attr_capture_text(&s, &data);
		len = s.len;
		break;
	}
	case GB_SE_ATTR_FQBN: {
		struct gb_attr_fqbn_u f;

		if (copy_from_user(&f, (const void __user *)(uintptr_t)(values + (u64)index * sizeof(f)),
				   sizeof(f)))
			return STATUS_ACCESS_VIOLATION;
		num = f.version;
		st = gb_attr_capture_text(&f.name, &data);
		len = f.name.len;
		break;
	}
	case GB_SE_ATTR_SID:
	case GB_SE_ATTR_OCTET: {
		struct gb_attr_octet_u o;

		if (copy_from_user(&o, (const void __user *)(uintptr_t)(values + (u64)index * sizeof(o)),
				   sizeof(o)))
			return STATUS_ACCESS_VIOLATION;
		st = gb_attr_capture_bytes(o.ptr, o.len, &data);
		len = o.len;
		break;
	}
	default:
		if (get_user(num, (u64 __user *)(uintptr_t)(values + (u64)index * sizeof(num))))
			return STATUS_ACCESS_VIOLATION;
		if (a->type == GB_SE_ATTR_BOOLEAN && num > 1U)
			return STATUS_INVALID_PARAMETER;
		break;
	}
	if (NT_SUCCESS(st) && !gb_attr_add_value(a, num, data, len))
		st = STATUS_INSUFFICIENT_RESOURCES;
	kfree(data);
	return st;
}

static NTSTATUS gb_attr_capture(u64 uptr, struct gb_attr **out, u16 *reserved)
{
	struct gb_attr_u u;
	struct gb_attr *a;
	u8 *name = NULL;
	NTSTATUS st;
	u32 i;

	if (copy_from_user(&u, (const void __user *)(uintptr_t)uptr, sizeof(u)))
		return STATUS_ACCESS_VIOLATION;
	if (!gb_attr_type_known(u.type))
		return STATUS_NOT_SUPPORTED;
	if (u.count > GB_ATTR_VALUES_MAX)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_attr_capture_text(&u.name, &name);
	if (!NT_SUCCESS(st))
		return st;
	a = gb_attr_new((const WCHAR *)name, u.name.len, u.type, u.flags);
	kfree(name);
	if (!a)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (u.count && !u.values)
		st = STATUS_INVALID_PARAMETER;
	for (i = 0; NT_SUCCESS(st) && i < u.count; i++)
		st = gb_attr_capture_value(a, u.values, i);
	if (!NT_SUCCESS(st)) {
		gb_attr_free(a);
		return st;
	}
	*reserved = u.reserved;
	*out = a;
	return STATUS_SUCCESS;
}

void gb_se_attr_change_free(struct gb_se_attr_change *change)
{
	u32 i;

	if (!change)
		return;
	for (i = 0; change->attrs && i < change->count; i++)
		gb_attr_free(change->attrs[i]);
	kfree(change->attrs);
	kfree(change->reserved_fields);
	kfree(change->ops);
	kfree(change);
}

NTSTATUS gb_se_attr_change_capture(u64 uptr, struct gb_se_attr_change **out)
{
	struct gb_se_attr_change *change;
	struct gb_attrs_u list = { };
	u64 ptrs[2]; /* the list, the operations */
	NTSTATUS st = STATUS_SUCCESS;
	u32 nr_ops = 1, i;

	*out = NULL;
	if (copy_from_user(ptrs, (const void __user *)(uintptr_t)uptr, sizeof(ptrs)))
		return STATUS_ACCESS_VIOLATION;
	if (!ptrs[1])
		return STATUS_INVALID_PARAMETER;
	if (ptrs[0]) {
		if (copy_from_user(&list, (const void __user *)(uintptr_t)ptrs[0], sizeof(list)))
			return STATUS_ACCESS_VIOLATION;
		if (list.count > GB_ATTR_MAX)
			return STATUS_INSUFFICIENT_RESOURCES;
		nr_ops = max(list.count, 1U);
	}

	change = kzalloc(sizeof(*change), GFP_KERNEL);
	if (!change)
		return STATUS_INSUFFICIENT_RESOURCES;
	change->has_list = ptrs[0] != 0;
	change->version = list.version;
	change->reserved = list.reserved;
	change->ops = kcalloc(nr_ops, sizeof(*change->ops), GFP_KERNEL);
	change->attrs = kcalloc(nr_ops, sizeof(*change->attrs), GFP_KERNEL);
	change->reserved_fields = kcalloc(nr_ops, sizeof(*change->reserved_fields), GFP_KERNEL);
	if (!change->ops || !change->attrs || !change->reserved_fields)
		st = STATUS_INSUFFICIENT_RESOURCES;
	else if (copy_from_user(change->ops, (const void __user *)(uintptr_t)ptrs[1],
				nr_ops * sizeof(*change->ops)))
		st = STATUS_ACCESS_VIOLATION;
	else if (!change->has_list && change->ops[0] != GB_ATTR_OP_REPLACE_ALL)
		st = STATUS_INVALID_PARAMETER;
	else if (list.count && !list.attrs)
		st = STATUS_INVALID_PARAMETER;
	for (i = 0; NT_SUCCESS(st) && i < list.count; i++) {
		st = gb_attr_capture(list.attrs + (u64)i * sizeof(struct gb_attr_u),
				     &change->attrs[i], &change->reserved_fields[i]);
		if (NT_SUCCESS(st))
			change->count++;
	}
	if (!NT_SUCCESS(st)) {
		gb_se_attr_change_free(change);
		return st;
	}
	*out = change;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_attr_change_validate(const struct gb_se_attr_change *change)
{
	bool all = change->ops[0] == GB_ATTR_OP_REPLACE_ALL;
	u32 i;

	if (change->version != GB_ATTR_VERSION || change->reserved || (!change->count && !all))
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < change->count; i++) {
		const struct gb_attr *a = change->attrs[i];

		if (change->reserved_fields[i] || (a->flags & GB_ATTR_FLAGS_INVALID) ||
		    (all && !a->count) ||
		    (!all && change->ops[i] == GB_ATTR_OP_REPLACE_ALL))
			return STATUS_INVALID_PARAMETER;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS gb_attrs_add(struct gb_se_attrs *attrs, const struct gb_attr *add)
{
	struct gb_attr *a = gb_attrs_find(attrs, (const u8 *)add->name, add->name_len);
	u32 i;

	if (!add->count)
		return STATUS_INVALID_PARAMETER;
	if (!a) {
		if (attrs->count >= GB_ATTR_MAX)
			return STATUS_INSUFFICIENT_RESOURCES;
		a = gb_attr_new(add->name, add->name_len, add->type, add->flags);
		if (!a)
			return STATUS_INSUFFICIENT_RESOURCES;
		list_add_tail(&a->node, &attrs->list);
		attrs->count++;
	}
	if (a->type != add->type)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < add->count; i++) {
		const struct gb_attr_value *v = &add->values[i];

		if (gb_attr_find_value(a, v))
			return STATUS_OBJECT_NAME_COLLISION;
		if (a->count >= GB_ATTR_VALUES_MAX ||
		    !gb_attr_add_value(a, v->num, v->data, v->len))
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	return STATUS_SUCCESS;
}

/* Without values the whole attribute goes, else these values. */
static NTSTATUS gb_attrs_delete(struct gb_se_attrs *attrs, const struct gb_attr *del, bool whole)
{
	struct gb_attr *a = gb_attrs_find(attrs, (const u8 *)del->name, del->name_len);
	u32 i;

	if (!a)
		return STATUS_NOT_FOUND;
	if (!whole && del->count) {
		if (a->type != del->type)
			return STATUS_INVALID_PARAMETER;
		for (i = 0; i < del->count; i++) {
			struct gb_attr_value *v = gb_attr_find_value(a, &del->values[i]);

			if (!v)
				return STATUS_NOT_FOUND;
			gb_attr_remove_value(a, v);
		}
		if (a->count)
			return STATUS_SUCCESS;
	}
	list_del(&a->node);
	attrs->count--;
	gb_attr_free(a);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_attrs_replace(struct gb_se_attrs *attrs, const struct gb_attr *a)
{
	(void)gb_attrs_delete(attrs, a, true);
	return a->count ? gb_attrs_add(attrs, a) : STATUS_SUCCESS;
}

NTSTATUS gb_se_attrs_apply(struct gb_se_attrs *old, const struct gb_se_attr_change *change,
			   struct gb_se_attrs **out)
{
	bool all = change->ops[0] == GB_ATTR_OP_REPLACE_ALL;
	struct gb_se_attrs *attrs;
	NTSTATUS st = STATUS_SUCCESS;
	u32 i;

	*out = NULL;
	if (change->has_list)
		st = gb_attr_change_validate(change);
	if (!NT_SUCCESS(st))
		return st;
	attrs = gb_attrs_copy(all ? NULL : old, 0);
	if (!attrs)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; NT_SUCCESS(st) && i < change->count; i++) {
		switch (all ? GB_ATTR_OP_REPLACE : change->ops[i]) {
		case GB_ATTR_OP_NONE:
			break;
		case GB_ATTR_OP_ADD:
			st = gb_attrs_add(attrs, change->attrs[i]);
			break;
		case GB_ATTR_OP_DELETE:
			st = gb_attrs_delete(attrs, change->attrs[i], false);
			break;
		case GB_ATTR_OP_REPLACE:
			st = gb_attrs_replace(attrs, change->attrs[i]);
			break;
		default:
			st = STATUS_INVALID_PARAMETER;
			break;
		}
	}
	if (NT_SUCCESS(st) && !gb_attrs_finish(attrs))
		st = STATUS_INSUFFICIENT_RESOURCES;
	if (!NT_SUCCESS(st)) {
		gb_se_attrs_put(attrs);
		return st;
	}
	*out = attrs;
	return STATUS_SUCCESS;
}

NTSTATUS gb_se_attrs_for_process(struct gb_se_attrs *parent, u64 process_nr, u64 luid,
				 struct gb_se_attrs **out)
{
	static const WCHAR name[] = {
		'T', 'S', 'A', ':', '/', '/', 'P', 'r', 'o', 'c', 'U', 'n', 'i', 'q', 'u', 'e'
	};
	struct gb_se_attrs *attrs = gb_attrs_copy(parent, GB_SE_ATTR_NON_INHERITABLE);
	struct gb_attr *a;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	*out = NULL;
	if (!attrs)
		return st;
	a = gb_attr_new(name, sizeof(name), GB_SE_ATTR_UINT64,
			GB_SE_ATTR_NON_INHERITABLE | GB_SE_ATTR_COMPARE_IGNORE);
	if (a && gb_attr_add_value(a, process_nr, NULL, 0) && gb_attr_add_value(a, luid, NULL, 0))
		st = gb_attrs_replace(attrs, a);
	gb_attr_free(a);
	if (NT_SUCCESS(st) && !gb_attrs_finish(attrs))
		st = STATUS_INSUFFICIENT_RESOURCES;
	if (!NT_SUCCESS(st)) {
		gb_se_attrs_put(attrs);
		return st;
	}
	*out = attrs;
	return STATUS_SUCCESS;
}

/* ---- The answer to a query ---- */

static u32 gb_attr_value_size(u16 type)
{
	switch (type) {
	case GB_SE_ATTR_STRING:
		return sizeof(struct gb_attr_ustr_u);
	case GB_SE_ATTR_FQBN:
		return sizeof(struct gb_attr_fqbn_u);
	case GB_SE_ATTR_SID:
	case GB_SE_ATTR_OCTET:
		return sizeof(struct gb_attr_octet_u);
	default:
		return sizeof(u64);
	}
}

/* Name (aligned to 2) and values (aligned to 8, their data right behind) from @off on */
static size_t gb_attr_size(const struct gb_attr *a, size_t off)
{
	u32 i;

	off = ALIGN(off, 2) + a->name_len;
	off = ALIGN(off, 8) + (size_t)a->count * gb_attr_value_size(a->type);
	for (i = 0; i < a->count; i++)
		off += a->values[i].len;
	return off;
}

static struct gb_attr_ustr_u gb_attr_ustr(u32 len, u64 uptr)
{
	struct gb_attr_ustr_u s = { .len = (u16)len, .max = (u16)len, .buf = uptr };

	return s;
}

static size_t gb_attr_write(const struct gb_attr *a, u8 *buf, size_t off, u64 base,
			    struct gb_attr_u *u)
{
	size_t values, data;
	u32 i;

	off = ALIGN(off, 2);
	memcpy(buf + off, a->name, a->name_len);
	u->name = gb_attr_ustr(a->name_len, base + off);
	u->type = a->type;
	u->flags = a->flags;
	u->count = a->count;

	values = ALIGN(off + a->name_len, 8);
	data = values + (size_t)a->count * gb_attr_value_size(a->type);
	u->values = base + values;
	for (i = 0; i < a->count; i++) {
		const struct gb_attr_value *v = &a->values[i];
		u8 *slot = buf + values + (size_t)i * gb_attr_value_size(a->type);

		switch (a->type) {
		case GB_SE_ATTR_STRING:
			*(struct gb_attr_ustr_u *)slot = gb_attr_ustr(v->len, base + data);
			break;
		case GB_SE_ATTR_FQBN:
			((struct gb_attr_fqbn_u *)slot)->version = v->num;
			((struct gb_attr_fqbn_u *)slot)->name = gb_attr_ustr(v->len, base + data);
			break;
		case GB_SE_ATTR_SID:
		case GB_SE_ATTR_OCTET:
			((struct gb_attr_octet_u *)slot)->ptr = base + data;
			((struct gb_attr_octet_u *)slot)->len = v->len;
			break;
		default:
			*(u64 *)slot = v->num;
			break;
		}
		memcpy(buf + data, v->data, v->len);
		data += v->len;
	}
	return data;
}

static NTSTATUS gb_attrs_pick(struct gb_se_attrs *attrs, u64 names_uptr, u32 nr_names,
			      const struct gb_attr **picked)
{
	u32 i;

	for (i = 0; i < nr_names; i++) {
		struct gb_attr_ustr_u s;
		u8 *name;
		NTSTATUS st;

		if (copy_from_user(&s, (const void __user *)(uintptr_t)(names_uptr + (u64)i * sizeof(s)),
				   sizeof(s)))
			return STATUS_ACCESS_VIOLATION;
		st = gb_attr_capture_bytes(s.buf, s.len, &name);
		if (!NT_SUCCESS(st))
			return st;
		picked[i] = gb_attrs_find(attrs, name, s.len);
		kfree(name);
		if (!picked[i])
			return STATUS_NOT_FOUND;
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_se_attrs_copy_out(struct gb_se_attrs *attrs, u64 names_uptr, u32 nr_names,
			      bool kernel_buf, u64 buf_ptr, u32 len, u32 *need)
{
	u32 count = nr_names ? nr_names : attrs ? attrs->count : 0, i = 0;
	const struct gb_attr **picked = NULL;
	struct gb_attrs_u *head;
	struct gb_attr *a;
	NTSTATUS st = STATUS_SUCCESS;
	size_t off;
	u8 *buf = NULL;

	*need = 0;
	if (count > GB_ATTR_MAX)
		return STATUS_INVALID_PARAMETER;
	if (count) {
		picked = kcalloc(count, sizeof(*picked), GFP_KERNEL);
		if (!picked)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (nr_names)
		st = gb_attrs_pick(attrs, names_uptr, nr_names, picked);
	else if (attrs)
		list_for_each_entry(a, &attrs->list, node)
			picked[i++] = a;
	if (!NT_SUCCESS(st))
		goto out;

	off = sizeof(*head) + (size_t)count * sizeof(struct gb_attr_u);
	for (i = 0; i < count; i++)
		off = gb_attr_size(picked[i], off);
	*need = (u32)off;
	if (!buf_ptr || len < off) {
		st = STATUS_BUFFER_TOO_SMALL;
		goto out;
	}
	buf = kvzalloc(off, GFP_KERNEL);
	if (!buf) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	head = (struct gb_attrs_u *)buf;
	head->version = GB_ATTR_VERSION;
	head->count = count;
	head->attrs = count ? buf_ptr + sizeof(*head) : 0;
	off = sizeof(*head) + (size_t)count * sizeof(struct gb_attr_u);
	for (i = 0; i < count; i++)
		off = gb_attr_write(picked[i], buf, off, buf_ptr,
				    (struct gb_attr_u *)(buf + sizeof(*head)) + i);
	if (kernel_buf)
		memcpy((void *)(uintptr_t)buf_ptr, buf, off);
	else if (copy_to_user((void __user *)(uintptr_t)buf_ptr, buf, off))
		st = STATUS_ACCESS_VIOLATION;
out:
	kvfree(buf);
	kfree(picked);
	return st;
}
