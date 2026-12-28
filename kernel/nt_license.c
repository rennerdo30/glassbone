// SPDX-License-Identifier: GPL-2.0-only
/*
 * License values: NtQueryLicenseValue as the image's ntoskrnl answers it
 * (NtQueryLicenseValue, SLQueryLicenseValueInternal and its policy cache).
 *
 * The kernel caches the license policy of the booted installation, the
 * ProductPolicy value of SYSTEM\CurrentControlSet\Control\ProductOptions:
 *
 *   header (0x14): u32 total size, u32 size of the values, u32 size of the
 *                  end marker (4), u32 flags, u32 version (1)
 *   values:        u16 entry size, u16 name size, u16 type, u16 data size,
 *                  u32 flags, u32 reserved, name (UTF-16), data
 *   end marker:    u32 0x45
 *
 * A query finds its value by exact name (RtlCompareUnicodeStrings, case
 * sensitive) in a sorted index. ntoskrnl also answers a few names from
 * kernel providers (expiration date, event tracing counts and the like);
 * those are not cached values and report STATUS_OBJECT_NAME_NOT_FOUND here.
 *
 * The cache is built at the first query after the registry booted.
 */
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "nt_cm.h"
#include "nt_ob.h"
#include "nt_services.h"
#include "nt_caller.h"

#define GB_LIC_HEADER       0x14
#define GB_LIC_VALUE_HDR    0x10
#define GB_LIC_END_MARKER   0x45U
#define GB_LIC_END_SIZE     4
#define GB_LIC_VERSION      1
/* NtQueryLicenseValue refuses larger output buffers */
#define GB_LIC_MAX_DATA     0x800000U
/* KeyValuePartialInformationAlign64: Type, DataLength, Data */
#define GB_KV_PARTIAL_ALIGN64      4
#define GB_KV_PARTIAL_ALIGN64_HDR  8

static const WCHAR gb_lic_key[] =
	L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ProductOptions";
static const WCHAR gb_lic_value[] = L"ProductPolicy";

struct gb_lic_value {
	const WCHAR *name;
	u16 name_chars;
	u16 type;
	u16 data_len;
	const u8 *data;
};

static DEFINE_MUTEX(gb_lic_lock);
static u8 *gb_lic_blob;
static struct gb_lic_value *gb_lic_values;
static u32 gb_lic_count;

/* RtlCompareUnicodeStrings(CaseInSensitive = FALSE) */
static int gb_lic_compare_names(const WCHAR *a, u32 na, const WCHAR *b, u32 nb)
{
	u32 i, n = min(na, nb);

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return (int)a[i] - (int)b[i];
	return (int)na - (int)nb;
}

static int gb_lic_sort_cmp(const void *x, const void *y)
{
	const struct gb_lic_value *a = x, *b = y;

	return gb_lic_compare_names(a->name, a->name_chars, b->name, b->name_chars);
}

/* Parses a ProductPolicy blob; the index points into it */
static NTSTATUS gb_lic_parse(u8 *blob, u32 len)
{
	u32 total, array, end_size, version, off, end, n = 0;
	struct gb_lic_value *vals;

	if (len < GB_LIC_HEADER)
		return STATUS_INVALID_PARAMETER;
	total = *(u32 *)blob;
	array = *(u32 *)(blob + 4);
	end_size = *(u32 *)(blob + 8);
	version = *(u32 *)(blob + 16);
	if (total != len || version != GB_LIC_VERSION || end_size != GB_LIC_END_SIZE ||
	    array > len - GB_LIC_HEADER - GB_LIC_END_SIZE ||
	    *(u32 *)(blob + GB_LIC_HEADER + array) != GB_LIC_END_MARKER)
		return STATUS_INVALID_PARAMETER;
	end = GB_LIC_HEADER + array;

	/* Count, then index */
	for (off = GB_LIC_HEADER; off < end; n++) {
		u16 size = *(u16 *)(blob + off), cb_name = *(u16 *)(blob + off + 2);
		u16 cb_data = *(u16 *)(blob + off + 6);

		if (size < GB_LIC_VALUE_HDR || size > end - off || (cb_name & 1) ||
		    GB_LIC_VALUE_HDR + (u32)cb_name + cb_data > size)
			return STATUS_INVALID_PARAMETER;
		off += size;
	}
	vals = kvmalloc_array(n ? n : 1, sizeof(*vals), GFP_KERNEL);
	if (!vals)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (off = GB_LIC_HEADER, n = 0; off < end; n++) {
		u8 *v = blob + off;

		vals[n].name = (const WCHAR *)(v + GB_LIC_VALUE_HDR);
		vals[n].name_chars = *(u16 *)(v + 2) / sizeof(WCHAR);
		vals[n].type = *(u16 *)(v + 4);
		vals[n].data_len = *(u16 *)(v + 6);
		vals[n].data = v + GB_LIC_VALUE_HDR + *(u16 *)(v + 2);
		off += *(u16 *)v;
	}
	sort(vals, n, sizeof(*vals), gb_lic_sort_cmp, NULL);
	gb_lic_values = vals;
	gb_lic_count = n;
	return STATUS_SUCCESS;
}

/* Reads ProductPolicy from the kernel's registry (needs gb_lic_lock) */
static NTSTATUS gb_lic_load_locked(void)
{
	HANDLE key;
	u32 needed = 0, len;
	u8 *rec;
	NTSTATUS st;

	st = gb_cm_open_key(NULL, gb_lic_key, ARRAY_SIZE(gb_lic_key) - 1,
			    GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &key);
	if (st)
		return st;
	st = gb_cm_query_value(key, gb_lic_value, ARRAY_SIZE(gb_lic_value) - 1,
			       GB_KV_PARTIAL_ALIGN64, NULL, 0, &needed);
	if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) {
		gb_ob_close_handle(key);
		return st ? st : STATUS_INVALID_PARAMETER;
	}
	rec = kvmalloc(needed, GFP_KERNEL);
	if (!rec) {
		gb_ob_close_handle(key);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	st = gb_cm_query_value(key, gb_lic_value, ARRAY_SIZE(gb_lic_value) - 1,
			       GB_KV_PARTIAL_ALIGN64, rec, needed, &needed);
	gb_ob_close_handle(key);
	if (st) {
		kvfree(rec);
		return st;
	}
	len = *(u32 *)(rec + 4);
	if (len > needed - GB_KV_PARTIAL_ALIGN64_HDR) {
		kvfree(rec);
		return STATUS_INVALID_PARAMETER;
	}
	memmove(rec, rec + GB_KV_PARTIAL_ALIGN64_HDR, len);
	st = gb_lic_parse(rec, len);
	if (st) {
		pr_warn_once("glassbone: license policy of the installation is malformed (%#x): %u bytes, header %*ph\n",
			     st, len, (int)min_t(u32, len, GB_LIC_HEADER), rec);
		kvfree(rec);
		return st;
	}
	gb_lic_blob = rec;
	pr_info("glassbone: license policy: %u values\n", gb_lic_count);
	return STATUS_SUCCESS;
}

static const struct gb_lic_value *gb_lic_find(const WCHAR *name, u32 chars)
{
	u32 lo = 0, hi = gb_lic_count;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		int c = gb_lic_compare_names(name, chars, gb_lic_values[mid].name,
					     gb_lic_values[mid].name_chars);

		if (!c)
			return &gb_lic_values[mid];
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return NULL;
}

/*
 * NtQueryLicenseValue(PUNICODE_STRING ValueName, PULONG Type, PVOID Data,
 *                     ULONG DataSize, PULONG ResultDataSize)
 * Type and ResultDataSize come back as the caller passed them unless the
 * value is found; then they carry its type and size, also when the data
 * does not fit (STATUS_BUFFER_TOO_SMALL).
 */
NTSTATUS gb_svc_NtQueryLicenseValue(const u64 *a)
{
	u32 __user *utype = (u32 __user *)a[1];
	u32 __user *uresult = (u32 __user *)a[4];
	void __user *udata = (void __user *)a[2];
	u32 data_size = (u32)a[3], type = 0, result = 0;
	const struct gb_lic_value *v;
	UNICODE_STRING name;
	WCHAR *kname;
	NTSTATUS st;

	if (!a[0] || !uresult || data_size > GB_LIC_MAX_DATA || (!udata && data_size))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&name, (const void __user *)a[0], sizeof(name)))
		return STATUS_ACCESS_VIOLATION;
	if (!name.Buffer || !name.Length || (name.Length & 1))
		return STATUS_INVALID_PARAMETER;
	if ((utype && get_user(type, utype)) || get_user(result, uresult))
		return STATUS_ACCESS_VIOLATION;
	kname = kmalloc(name.Length, GFP_KERNEL);
	if (!kname)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(kname, (const void __user *)name.Buffer, name.Length)) {
		kfree(kname);
		return STATUS_ACCESS_VIOLATION;
	}

	mutex_lock(&gb_lic_lock);
	st = gb_lic_blob ? STATUS_SUCCESS : gb_lic_load_locked();
	v = st ? NULL : gb_lic_find(kname, name.Length / sizeof(WCHAR));
	kfree(kname);
	if (!v) {
		mutex_unlock(&gb_lic_lock);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	type = v->type;
	result = v->data_len;
	/* A size probe (no buffer) is answered like a short buffer */
	if (result > data_size)
		st = STATUS_BUFFER_TOO_SMALL;
	else if (udata && copy_to_user(udata, v->data, result))
		st = STATUS_ACCESS_VIOLATION;
	mutex_unlock(&gb_lic_lock);

	if ((utype && put_user(type, utype)) || put_user(result, uresult))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

void gb_license_exit(void)
{
	mutex_lock(&gb_lic_lock);
	kvfree(gb_lic_values);
	kvfree(gb_lic_blob);
	gb_lic_values = NULL;
	gb_lic_blob = NULL;
	gb_lic_count = 0;
	mutex_unlock(&gb_lic_lock);
}
