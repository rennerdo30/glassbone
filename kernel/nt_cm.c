// SPDX-License-Identifier: GPL-2.0-only
/*
 * The configuration manager of the glassbone NT kernel (docs/KERNEL.md, K5),
 * read side. Booting loads the machine hives of the installation and mounts
 * them under \REGISTRY\MACHINE and \REGISTRY\USER\.DEFAULT. Keys are objects
 * of type "Key"; their bodies name a hive cell (or a key above the hives).
 * The services serve programs (user-mode buffers), the Zw* exports drivers.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>

#include "nt_cm.h"
#include "cm_hive.h"
#include "nt_ob.h"
#include "nt_services.h"
#include "nt_exports.h"
#include "../include/glassbone_uapi.h"

#define GB_CM_MAX_PATH   512
#define GB_CM_MAX_NAME   256
#define GB_CM_MAX_MOUNTS 16
#define GB_CM_LINUX_PATH 640

/* KEY_INFORMATION_CLASS */
#define GB_KEY_BASIC  0
#define GB_KEY_NODE   1
#define GB_KEY_FULL   2
#define GB_KEY_NAME   3
#define GB_KEY_CACHED 4
/* KEY_VALUE_INFORMATION_CLASS */
#define GB_KV_BASIC           0
#define GB_KV_FULL            1
#define GB_KV_PARTIAL         2
#define GB_KV_FULL_ALIGN64    3
#define GB_KV_PARTIAL_ALIGN64 4

#define GB_REG_DWORD 4

/* Header sizes of the information structures */
#define GB_KEY_BASIC_HDR   0x10
#define GB_KEY_NODE_HDR    0x18
#define GB_KEY_FULL_HDR    0x2c
#define GB_KEY_NAME_HDR    0x04
#define GB_KEY_CACHED_HDR  0x24
#define GB_KV_BASIC_HDR    0x0c
#define GB_KV_FULL_HDR     0x14
#define GB_KV_PARTIAL_HDR  0x0c
#define GB_KV_PARTIAL64_HDR 0x08

struct gb_cm_mount {
	WCHAR           path[GB_CM_MAX_PATH];
	size_t          chars;
	struct gb_hive *hive;
	u32             control_set;  /* SYSTEM: the cell CurrentControlSet links to */
};

/* Body of a Key object */
struct gb_cm_key {
	struct gb_hive *hive;     /* NULL above the hives (\REGISTRY, \REGISTRY\MACHINE, ...) */
	u32             cell;
	size_t          chars;
	WCHAR           path[GB_CM_MAX_PATH];
};

static DECLARE_RWSEM(gb_cm_lock);
static struct gb_cm_mount gb_cm_mounts[GB_CM_MAX_MOUNTS];
static unsigned int gb_cm_mount_count;
static POBJECT_TYPE gb_cm_key_type;

/* Keys above the hives, each with the mounts directly below it */
static const WCHAR *const gb_cm_virtual[] = {
	L"\\REGISTRY", L"\\REGISTRY\\MACHINE", L"\\REGISTRY\\USER",
};

static size_t gb_wlen(const WCHAR *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

static WCHAR gb_up(WCHAR c)
{
	return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

/* Whether `prefix` is `s` or a leading run of whole components of it */
static bool gb_prefix_ci(const WCHAR *s, size_t n, const WCHAR *prefix, size_t pn)
{
	size_t i;

	if (pn > n || (pn < n && s[pn] != '\\'))
		return false;
	for (i = 0; i < pn; i++)
		if (gb_up(s[i]) != gb_up(prefix[i]))
			return false;
	return true;
}

static bool gb_eq_ci(const WCHAR *a, size_t an, const WCHAR *b, size_t bn)
{
	return an == bn && gb_prefix_ci(a, an, b, bn);
}

/* ---- Resolution ---- */

static NTSTATUS gb_cm_resolve_locked(const WCHAR *path, size_t chars, struct gb_cm_key *key)
{
	static const WCHAR ccs[] = L"CurrentControlSet";
	struct gb_cm_mount *m = NULL;
	size_t i, pos, best = 0;
	u32 cell;

	while (chars > 1 && path[chars - 1] == '\\')
		chars--;
	if (chars >= GB_CM_MAX_PATH)
		return STATUS_OBJECT_NAME_INVALID;
	key->hive = NULL;
	key->cell = 0;
	if (path != key->path)
		memcpy(key->path, path, chars * sizeof(WCHAR));
	key->chars = chars;

	for (i = 0; i < gb_cm_mount_count; i++) {
		if (gb_cm_mounts[i].chars > best &&
		    gb_prefix_ci(path, chars, gb_cm_mounts[i].path, gb_cm_mounts[i].chars)) {
			m = &gb_cm_mounts[i];
			best = m->chars;
		}
	}
	if (!m) {
		for (i = 0; i < ARRAY_SIZE(gb_cm_virtual); i++)
			if (gb_eq_ci(path, chars, gb_cm_virtual[i], gb_wlen(gb_cm_virtual[i])))
				return STATUS_SUCCESS;
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	key->hive = m->hive;
	cell = m->hive->root;
	pos = m->chars;
	while (pos < chars) {
		size_t start = ++pos, n;

		while (pos < chars && path[pos] != '\\')
			pos++;
		n = pos - start;
		if (!n)
			continue;
		if (cell == m->hive->root && m->control_set != GB_HCELL_NIL &&
		    gb_eq_ci(path + start, n, ccs, ARRAY_SIZE(ccs) - 1))
			cell = m->control_set;
		else
			cell = gb_hive_find_subkey(m->hive, cell, path + start, n);
		if (cell == GB_HCELL_NIL)
			return pos < chars ? STATUS_OBJECT_PATH_NOT_FOUND : STATUS_OBJECT_NAME_NOT_FOUND;
	}
	key->cell = cell;
	return STATUS_SUCCESS;
}

/* ---- Boot: loading the machine hives ---- */

static u32 gb_cm_find_control_set(struct gb_hive *h)
{
	static const WCHAR select[] = L"Select", current_name[] = L"Current";
	struct gb_hive_value v;
	WCHAR name[] = L"ControlSet000";
	u32 sel, cur = 0;

	sel = gb_hive_find_subkey(h, h->root, select, ARRAY_SIZE(select) - 1);
	if (sel == GB_HCELL_NIL ||
	    !gb_hive_find_value(h, sel, current_name, ARRAY_SIZE(current_name) - 1, &v) ||
	    v.type != GB_REG_DWORD || gb_hive_value_data(h, &v, (u8 *)&cur, sizeof(cur)) != 4 ||
	    !cur || cur > 999)
		return GB_HCELL_NIL;
	name[10] = '0' + cur / 100;
	name[11] = '0' + cur / 10 % 10;
	name[12] = '0' + cur % 10;
	return gb_hive_find_subkey(h, h->root, name, ARRAY_SIZE(name) - 1);
}

static int gb_cm_mount(const char *root, const char *file, const WCHAR *nt_path)
{
	char *path = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	struct gb_cm_mount *m;
	struct gb_hive *h;
	int rc;

	if (!path)
		return -ENOMEM;
	snprintf(path, GB_CM_LINUX_PATH, "%s/System32/config/%s", root, file);
	rc = gb_hive_load(path, &h);
	if (rc) {
		pr_warn("glassbone: registry hive %s not loaded (%d)\n", path, rc);
		kfree(path);
		return rc;
	}
	kfree(path);
	m = &gb_cm_mounts[gb_cm_mount_count++];
	m->chars = gb_wlen(nt_path);
	memcpy(m->path, nt_path, (m->chars + 1) * sizeof(WCHAR));
	m->hive = h;
	m->control_set = GB_HCELL_NIL;
	if (!strcmp(file, "SYSTEM"))
		m->control_set = gb_cm_find_control_set(h);
	return 0;
}

int gb_cm_boot(struct gb_boot *req)
{
	static const struct { const char *file; const WCHAR *nt; } hives[] = {
		{ "SYSTEM",   L"\\REGISTRY\\MACHINE\\SYSTEM" },
		{ "SOFTWARE", L"\\REGISTRY\\MACHINE\\SOFTWARE" },
		{ "SAM",      L"\\REGISTRY\\MACHINE\\SAM" },
		{ "SECURITY", L"\\REGISTRY\\MACHINE\\SECURITY" },
		{ "DEFAULT",  L"\\REGISTRY\\USER\\.DEFAULT" },
	};
	size_t i;

	req->system_root[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	req->hives_loaded = 0;
	down_write(&gb_cm_lock);
	if (gb_cm_mount_count) {
		up_write(&gb_cm_lock);
		req->nt_status = STATUS_OBJECT_NAME_COLLISION; /* booted already */
		return 0;
	}
	for (i = 0; i < ARRAY_SIZE(hives); i++)
		if (!gb_cm_mount(req->system_root, hives[i].file, hives[i].nt))
			req->hives_loaded++;
	up_write(&gb_cm_lock);
	req->nt_status = req->hives_loaded ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
	pr_info("glassbone: booted on %s: %u registry hives\n", req->system_root,
		req->hives_loaded);
	return 0;
}

/* ---- Key objects ---- */

/* Opens a key by full path into a referenced Key object. */
static NTSTATUS gb_cm_open_path(const WCHAR *path, size_t chars, PVOID *out)
{
	struct gb_cm_key *key = kmalloc(sizeof(*key), GFP_KERNEL);
	PVOID body;
	NTSTATUS st;

	if (!key)
		return STATUS_INSUFFICIENT_RESOURCES;
	down_read(&gb_cm_lock);
	st = gb_cm_resolve_locked(path, chars, key);
	up_read(&gb_cm_lock);
	if (!st)
		st = gb_ob_create_object(gb_cm_key_type, NULL, 0, NULL, sizeof(*key), &body);
	if (!st) {
		memcpy(body, key, sizeof(*key));
		/* Unnamed in the object namespace: the registry path lives in the body */
		st = gb_ob_insert(body, 0, 0, out, NULL);
		if (st < 0)
			*out = NULL;
		else
			st = STATUS_SUCCESS;
	}
	kfree(key);
	return st;
}

/* The full path for an OBJECT_ATTRIBUTES: a root key's path plus the name, or the name. */
static NTSTATUS gb_cm_compose(HANDLE root, const WCHAR *name, size_t chars, WCHAR *out,
			      size_t *out_chars)
{
	size_t n = 0;

	if (root) {
		struct gb_cm_key *rk;
		PVOID obj;
		NTSTATUS st = gb_ob_reference_by_handle(root, gb_cm_key_type, &obj, NULL);

		if (st)
			return st;
		rk = obj;
		n = rk->chars;
		memcpy(out, rk->path, n * sizeof(WCHAR));
		gb_ob_dereference(obj);
		if (chars) {
			if (n + 1 >= GB_CM_MAX_PATH)
				return STATUS_OBJECT_NAME_INVALID;
			out[n++] = '\\';
		}
	}
	if (n + chars >= GB_CM_MAX_PATH)
		return STATUS_OBJECT_NAME_INVALID;
	memcpy(out + n, name, chars * sizeof(WCHAR));
	*out_chars = n + chars;
	return STATUS_SUCCESS;
}

/* ---- Information records (built in kernel memory) ---- */

static void gb_put32(u8 *b, u32 off, u32 v)
{
	memcpy(b + off, &v, sizeof(v));
}

static void gb_put64(u8 *b, u32 off, u64 v)
{
	memcpy(b + off, &v, sizeof(v));
}

/* The last component of a key path */
static const WCHAR *gb_cm_leaf(const struct gb_cm_key *k, size_t *chars)
{
	size_t i = k->chars;

	while (i > 0 && k->path[i - 1] != '\\')
		i--;
	*chars = k->chars - i;
	return k->path + i;
}

/* Subkey names and counts of a key above the hives come from the mounts. */
static u32 gb_cm_virtual_children(const struct gb_cm_key *k, u32 index, WCHAR *name,
				  size_t *chars)
{
	u32 found = 0;
	size_t i, v;

	/* children are the next components of the mounts and of deeper virtual keys */
	for (v = 0; v < ARRAY_SIZE(gb_cm_virtual) + gb_cm_mount_count; v++) {
		const WCHAR *p = v < ARRAY_SIZE(gb_cm_virtual) ? gb_cm_virtual[v] :
				 gb_cm_mounts[v - ARRAY_SIZE(gb_cm_virtual)].path;
		size_t pn = gb_wlen(p), start, n;

		if (pn <= k->chars || !gb_prefix_ci(p, pn, k->path, k->chars))
			continue;
		start = k->chars + 1;
		n = 0;
		while (start + n < pn && p[start + n] != '\\')
			n++;
		if (start + n != pn)
			continue;      /* only direct children */
		if (found++ == index && name) {
			for (i = 0; i < n; i++)
				name[i] = p[start + i];
			*chars = n;
		}
	}
	return found;
}

/* Builds KEY_*_INFORMATION; returns the full size, copying at most `cap` bytes. */
static NTSTATUS gb_cm_key_record(const struct gb_cm_key *k, u32 klass, u8 *buf, u32 cap,
				 u32 *needed)
{
	struct gb_hive_key info = { 0 };
	WCHAR name[GB_CM_MAX_NAME];
	size_t name_chars = 0;
	const WCHAR *leaf;
	const u8 *class_bytes = NULL;
	u16 class_len = 0;
	u32 hdr, size, nb;

	if (k->hive) {
		if (!gb_hive_key_info(k->hive, k->cell, &info))
			return STATUS_INTERNAL_ERROR;
		class_bytes = gb_hive_key_class(k->hive, k->cell, &class_len);
	} else {
		info.subkeys = gb_cm_virtual_children(k, U32_MAX, NULL, NULL);
	}
	leaf = gb_cm_leaf(k, &name_chars);
	memcpy(name, leaf, min(name_chars, ARRAY_SIZE(name)) * sizeof(WCHAR));
	nb = (u32)(name_chars * sizeof(WCHAR));

	memset(buf, 0, cap);
	switch (klass) {
	case GB_KEY_BASIC:
		hdr = GB_KEY_BASIC_HDR;
		size = hdr + nb;
		gb_put64(buf, 0, info.last_write);
		gb_put32(buf, 0xc, nb);
		memcpy(buf + hdr, name, min(nb, cap > hdr ? cap - hdr : 0));
		break;
	case GB_KEY_NODE:
		hdr = GB_KEY_NODE_HDR;
		size = hdr + nb + class_len;
		gb_put64(buf, 0, info.last_write);
		gb_put32(buf, 0xc, class_len ? hdr + nb : U32_MAX);
		gb_put32(buf, 0x10, class_len);
		gb_put32(buf, 0x14, nb);
		memcpy(buf + hdr, name, min(nb, cap > hdr ? cap - hdr : 0));
		if (class_len && cap > hdr + nb)
			memcpy(buf + hdr + nb, class_bytes, min_t(u32, class_len, cap - hdr - nb));
		break;
	case GB_KEY_FULL:
		hdr = GB_KEY_FULL_HDR;
		size = hdr + class_len;
		gb_put64(buf, 0, info.last_write);
		gb_put32(buf, 0xc, class_len ? hdr : U32_MAX);
		gb_put32(buf, 0x10, class_len);
		gb_put32(buf, 0x14, info.subkeys);
		gb_put32(buf, 0x18, info.max_name);
		gb_put32(buf, 0x1c, info.max_class);
		gb_put32(buf, 0x20, info.values);
		gb_put32(buf, 0x24, info.max_value_name);
		gb_put32(buf, 0x28, info.max_value_data);
		if (class_len && cap > hdr)
			memcpy(buf + hdr, class_bytes, min_t(u32, class_len, cap - hdr));
		break;
	case GB_KEY_NAME:
		hdr = GB_KEY_NAME_HDR;
		nb = (u32)(k->chars * sizeof(WCHAR));
		size = hdr + nb;
		gb_put32(buf, 0, nb);
		memcpy(buf + hdr, k->path, min(nb, cap > hdr ? cap - hdr : 0));
		break;
	case GB_KEY_CACHED:
		hdr = GB_KEY_CACHED_HDR;
		size = hdr;
		gb_put64(buf, 0, info.last_write);
		gb_put32(buf, 0xc, info.subkeys);
		gb_put32(buf, 0x10, info.max_name);
		gb_put32(buf, 0x14, info.values);
		gb_put32(buf, 0x18, info.max_value_name);
		gb_put32(buf, 0x1c, info.max_value_data);
		gb_put32(buf, 0x20, nb);
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	*needed = size;
	if (cap < hdr)
		return STATUS_BUFFER_TOO_SMALL;
	return cap < size ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* Builds KEY_VALUE_*_INFORMATION for a hive value. */
static NTSTATUS gb_cm_value_record(const struct gb_hive *h, const struct gb_hive_value *v,
				   u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	WCHAR name[GB_CM_MAX_NAME];
	size_t chars = 0, i;
	u32 hdr, nb, data_off, size;

	for (i = 0; i < (v->name_ascii ? v->name_len : v->name_len / 2u) && i < ARRAY_SIZE(name);
	     i++) {
		if (v->name_ascii) {
			name[i] = v->name[i];
		} else {
			u16 w;

			memcpy(&w, v->name + 2 * i, 2);
			name[i] = w;
		}
		chars++;
	}
	nb = (u32)(chars * sizeof(WCHAR));
	memset(buf, 0, cap);
	switch (klass) {
	case GB_KV_BASIC:
		hdr = GB_KV_BASIC_HDR;
		size = hdr + nb;
		gb_put32(buf, 4, v->type);
		gb_put32(buf, 8, nb);
		memcpy(buf + hdr, name, min(nb, cap > hdr ? cap - hdr : 0));
		break;
	case GB_KV_FULL:
	case GB_KV_FULL_ALIGN64:
		hdr = GB_KV_FULL_HDR;
		data_off = ALIGN(hdr + nb, klass == GB_KV_FULL ? 4 : 8);
		size = data_off + v->data_len;
		gb_put32(buf, 4, v->type);
		gb_put32(buf, 8, data_off);
		gb_put32(buf, 0xc, v->data_len);
		gb_put32(buf, 0x10, nb);
		memcpy(buf + hdr, name, min(nb, cap > hdr ? cap - hdr : 0));
		if (cap > data_off)
			gb_hive_value_data(h, v, buf + data_off, cap - data_off);
		break;
	case GB_KV_PARTIAL:
		hdr = GB_KV_PARTIAL_HDR;
		size = hdr + v->data_len;
		gb_put32(buf, 4, v->type);
		gb_put32(buf, 8, v->data_len);
		if (cap > hdr)
			gb_hive_value_data(h, v, buf + hdr, cap - hdr);
		break;
	case GB_KV_PARTIAL_ALIGN64:
		hdr = GB_KV_PARTIAL64_HDR;
		size = hdr + v->data_len;
		gb_put32(buf, 0, v->type);
		gb_put32(buf, 4, v->data_len);
		if (cap > hdr)
			gb_hive_value_data(h, v, buf + hdr, cap - hdr);
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	*needed = size;
	if (cap < hdr)
		return STATUS_BUFFER_TOO_SMALL;
	return cap < size ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* ---- Core operations (kernel pointers) ---- */

NTSTATUS gb_cm_open_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			PHANDLE out)
{
	WCHAR *path = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	size_t n;
	PVOID obj;
	NTSTATUS st;

	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_compose(root, name, chars, path, &n);
	if (!st)
		st = gb_cm_open_path(path, n, &obj);
	kfree(path);
	if (st)
		return st;
	st = gb_ob_create_handle(obj, 0, attributes, out);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_cm_query_key(HANDLE h, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL);

	if (st)
		return st;
	down_read(&gb_cm_lock);
	st = gb_cm_key_record(obj, klass, buf, cap, needed);
	up_read(&gb_cm_lock);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_cm_enumerate_key(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	struct gb_cm_key *k, *sub;
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL);

	if (st)
		return st;
	k = obj;
	sub = kmalloc(sizeof(*sub), GFP_KERNEL);
	if (!sub) {
		gb_ob_dereference(obj);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	down_read(&gb_cm_lock);
	*sub = *k;
	if (k->hive) {
		sub->cell = gb_hive_subkey_at(k->hive, k->cell, index);
		st = sub->cell == GB_HCELL_NIL ? STATUS_NO_MORE_ENTRIES : STATUS_SUCCESS;
		if (!st) {
			size_t n = gb_hive_key_name(k->hive, sub->cell, sub->path + k->chars + 1,
						    GB_CM_MAX_PATH - k->chars - 2);

			sub->path[k->chars] = '\\';
			sub->chars = k->chars + 1 + n;
		}
	} else {
		size_t n = 0;

		if (index >= gb_cm_virtual_children(k, index, sub->path + k->chars + 1, &n)) {
			st = STATUS_NO_MORE_ENTRIES;
		} else {
			sub->path[k->chars] = '\\';
			sub->chars = k->chars + 1 + n;
			st = gb_cm_resolve_locked(sub->path, sub->chars, sub);
		}
	}
	if (!st)
		st = gb_cm_key_record(sub, klass, buf, cap, needed);
	up_read(&gb_cm_lock);
	kfree(sub);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_cm_query_value(HANDLE h, const WCHAR *name, size_t chars, u32 klass, u8 *buf,
			   u32 cap, u32 *needed)
{
	struct gb_hive_value v;
	struct gb_cm_key *k;
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL);

	if (st)
		return st;
	k = obj;
	down_read(&gb_cm_lock);
	if (!k->hive || !gb_hive_find_value(k->hive, k->cell, name, chars, &v))
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	else
		st = gb_cm_value_record(k->hive, &v, klass, buf, cap, needed);
	up_read(&gb_cm_lock);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_cm_enumerate_value(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	struct gb_hive_value v;
	struct gb_cm_key *k;
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL);

	if (st)
		return st;
	k = obj;
	down_read(&gb_cm_lock);
	if (!k->hive || !gb_hive_value_at(k->hive, k->cell, index, &v))
		st = STATUS_NO_MORE_ENTRIES;
	else
		st = gb_cm_value_record(k->hive, &v, klass, buf, cap, needed);
	up_read(&gb_cm_lock);
	gb_ob_dereference(obj);
	return st;
}

/* ---- System services (user-mode pointers) ---- */

#define GB_CM_RECORD_MAX (1024U * 1024U)

static NTSTATUS gb_cm_user_name(u64 uptr, WCHAR *buf, size_t cap, size_t *chars)
{
	UNICODE_STRING us;

	if (!uptr || copy_from_user(&us, (const void __user *)(uintptr_t)uptr, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	*chars = us.Length / sizeof(WCHAR);
	if (*chars > cap)
		return STATUS_OBJECT_NAME_INVALID;
	if (*chars && copy_from_user(buf, (const void __user *)us.Buffer, us.Length))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* Runs a record builder into a kernel buffer and copies the result to user mode. */
static NTSTATUS gb_cm_to_user(NTSTATUS st, const u8 *kbuf, u32 cap, u32 needed, u64 ubuf,
			      u64 uret)
{
	if (st == STATUS_SUCCESS || st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
		if (uret && copy_to_user((void __user *)(uintptr_t)uret, &needed, sizeof(needed)))
			return STATUS_ACCESS_VIOLATION;
		if (st != STATUS_BUFFER_TOO_SMALL && cap &&
		    copy_to_user((void __user *)(uintptr_t)ubuf, kbuf, min(cap, needed)))
			return STATUS_ACCESS_VIOLATION;
	}
	return st;
}

static u8 *gb_cm_kbuf(u32 cap)
{
	return kvzalloc(max(cap, 1U), GFP_KERNEL);
}

/* NtOpenKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenKey(const u64 *a)
{
	WCHAR *name = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	OBJECT_ATTRIBUTES oa;
	size_t chars = 0;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!name)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!a[2] || copy_from_user(&oa, (const void __user *)(uintptr_t)a[2], sizeof(oa))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	st = oa.ObjectName ? gb_cm_user_name((u64)(uintptr_t)oa.ObjectName, name,
					     GB_CM_MAX_PATH - 1, &chars) : STATUS_SUCCESS;
	if (!st)
		st = gb_cm_open_key(oa.RootDirectory, name, chars,
				    oa.Attributes & ~GB_OBJ_KERNEL_HANDLE, &h);
	if (!st && copy_to_user((void __user *)(uintptr_t)a[0], &h, sizeof(h))) {
		gb_ob_close_handle(h);
		st = STATUS_ACCESS_VIOLATION;
	}
out:
	kfree(name);
	return st;
}

/* NtOpenKeyEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG OpenOptions) */
NTSTATUS gb_svc_NtOpenKeyEx(const u64 *a)
{
	return gb_svc_NtOpenKey(a);
}

/* NtQueryKey(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryKey(const u64 *a)
{
	u32 cap = min_t(u32, (u32)a[3], GB_CM_RECORD_MAX), needed = 0;
	u8 *kbuf = gb_cm_kbuf(cap);
	NTSTATUS st;

	if (!kbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_query_key((HANDLE)(uintptr_t)a[0], (u32)a[1], kbuf, cap, &needed);
	st = gb_cm_to_user(st, kbuf, cap, needed, a[2], a[4]);
	kvfree(kbuf);
	return st;
}

/* NtEnumerateKey(HANDLE, ULONG Index, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtEnumerateKey(const u64 *a)
{
	u32 cap = min_t(u32, (u32)a[4], GB_CM_RECORD_MAX), needed = 0;
	u8 *kbuf = gb_cm_kbuf(cap);
	NTSTATUS st;

	if (!kbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_enumerate_key((HANDLE)(uintptr_t)a[0], (u32)a[1], (u32)a[2], kbuf, cap,
				 &needed);
	st = gb_cm_to_user(st, kbuf, cap, needed, a[3], a[5]);
	kvfree(kbuf);
	return st;
}

/* NtQueryValueKey(HANDLE, PUNICODE_STRING, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryValueKey(const u64 *a)
{
	u32 cap = min_t(u32, (u32)a[4], GB_CM_RECORD_MAX), needed = 0;
	WCHAR name[GB_CM_MAX_NAME];
	size_t chars = 0;
	u8 *kbuf;
	NTSTATUS st;

	st = a[1] ? gb_cm_user_name(a[1], name, ARRAY_SIZE(name), &chars) : STATUS_SUCCESS;
	if (st)
		return st;
	kbuf = gb_cm_kbuf(cap);
	if (!kbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_query_value((HANDLE)(uintptr_t)a[0], name, chars, (u32)a[2], kbuf, cap,
			       &needed);
	st = gb_cm_to_user(st, kbuf, cap, needed, a[3], a[5]);
	kvfree(kbuf);
	return st;
}

/* NtEnumerateValueKey(HANDLE, ULONG Index, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtEnumerateValueKey(const u64 *a)
{
	u32 cap = min_t(u32, (u32)a[4], GB_CM_RECORD_MAX), needed = 0;
	u8 *kbuf = gb_cm_kbuf(cap);
	NTSTATUS st;

	if (!kbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_enumerate_value((HANDLE)(uintptr_t)a[0], (u32)a[1], (u32)a[2], kbuf, cap,
				   &needed);
	st = gb_cm_to_user(st, kbuf, cap, needed, a[3], a[5]);
	kvfree(kbuf);
	return st;
}

/* ---- Init ---- */

static const struct gb_object_type_initializer gb_cm_key_type_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
};

int gb_cm_init(void)
{
	struct gb_ob_native_procs none = { 0 };

	return gb_ob_create_type(L"Key", &gb_cm_key_type_init, &none, &gb_cm_key_type) ? -ENOMEM
										      : 0;
}

void gb_cm_exit(void)
{
	unsigned int i;

	down_write(&gb_cm_lock);
	for (i = 0; i < gb_cm_mount_count; i++)
		gb_hive_free(gb_cm_mounts[i].hive);
	gb_cm_mount_count = 0;
	gb_cm_key_type = NULL;
	up_write(&gb_cm_lock);
}
