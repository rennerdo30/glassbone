// SPDX-License-Identifier: GPL-2.0-only
/*
 * Which app package a program belongs to, for drivers.
 *
 * Whoever starts an app writes that into the security attributes of its token. win32k asks for it: an
 * app from a package may use the window bands of the shell, and other rules hold for it.
 */
#include <linux/string.h>
#include "nt_exports.h"
#include "nt_package.h"
#include "nt_se.h"
#include "nt_se_attr.h"

/* Texts: the package's full name, the app's id, one we do not need, the id of a dynamic start */
static const WCHAR app_attribute[] = L"WIN://SYSAPPID";
#define APP_PACKAGE     0U
#define APP_ID          1U
#define APP_DYNAMIC_ID  3U

/* One number, PS_PKG_CLAIM: flags, and where the package comes from */
static const WCHAR claims_attribute[] = L"WIN://PKG";
static const WCHAR sku_attribute[] = L"WP://SKUID";
static const WCHAR license_attribute[] = L"XBOX://LI";

/* AttributesPresent */
#define HAS_APP         0x1U
#define HAS_CLAIMS      0x2U
#define HAS_SKU         0x4U
#define HAS_LICENSE     0x8U

#define GB_STATUS_NOT_AN_APP ((NTSTATUS)0xC000050CL)

#define NAME_BYTES(name) ((u32)(sizeof(name) - sizeof(WCHAR)))
#define HAS(attrs, name) gb_se_attrs_has(attrs, name, NAME_BYTES(name))

/* PsQueryProcessAttributesByToken */
void NTAPI gb_package_token_attributes(PVOID token, BOOLEAN *is_app, BOOLEAN *has_claims)
{
	struct gb_se_attrs *attrs = gb_se_token_attrs(token);

	if (is_app)
		*is_app = HAS(attrs, app_attribute);
	if (has_claims)
		*has_claims = HAS(attrs, claims_attribute);
	gb_se_attrs_put(attrs);
}

/* SeSecurityAttributePresent */
BOOLEAN NTAPI gb_package_attribute_present(PVOID token, PUNICODE_STRING name)
{
	struct gb_se_attrs *attrs = gb_se_token_attrs(token);
	const BOOLEAN found = name && gb_se_attrs_has(attrs, name->Buffer, name->Length);

	gb_se_attrs_put(attrs);
	return found;
}

/* A text of the app's attribute with its NUL. @size: the room in bytes, then what was used of it */
static NTSTATUS copy_text(const struct gb_se_attrs *attrs, u32 index, WCHAR *out, SIZE_T *size)
{
	const u8 *text;
	SIZE_T room;
	u32 len;

	if (!out)
		return STATUS_SUCCESS;
	if (!size)
		return STATUS_INVALID_PARAMETER;
	if (!gb_se_attrs_text(attrs, app_attribute, NAME_BYTES(app_attribute), index, &text, &len))
		return GB_STATUS_NOT_AN_APP;
	room = *size;
	if (room < len + sizeof(WCHAR)) {
		if (room >= sizeof(WCHAR))
			*out = 0;
		return STATUS_BUFFER_OVERFLOW;
	}
	memcpy(out, text, len);
	out[len / sizeof(WCHAR)] = 0;
	*size = len + sizeof(WCHAR);
	return STATUS_SUCCESS;
}

/* RtlQueryPackageClaims */
NTSTATUS NTAPI gb_package_claims(PVOID token, WCHAR *package, SIZE_T *package_size, WCHAR *app, SIZE_T *app_size,
				 GUID *dynamic_id, u64 *claims, u64 *present)
{
	struct gb_se_attrs *attrs = gb_se_token_attrs(token);
	NTSTATUS st = STATUS_NOT_FOUND;
	UNICODE_STRING id;
	const u8 *text;
	u64 number = 0;
	u32 len;

	if (present)
		*present = 0;
	if (!HAS(attrs, app_attribute))
		goto out;
	(void)gb_se_attrs_number(attrs, claims_attribute, NAME_BYTES(claims_attribute), &number);
	if (claims)
		*claims = number;
	if (present)
		*present = HAS_APP | (HAS(attrs, claims_attribute) ? HAS_CLAIMS : 0) |
			   (HAS(attrs, sku_attribute) ? HAS_SKU : 0) |
			   (HAS(attrs, license_attribute) ? HAS_LICENSE : 0);
	st = copy_text(attrs, APP_PACKAGE, package, package_size);
	if (NT_SUCCESS(st))
		st = copy_text(attrs, APP_ID, app, app_size);
	if (NT_SUCCESS(st) && dynamic_id) {
		memset(dynamic_id, 0, sizeof(*dynamic_id));
		if (gb_se_attrs_text(attrs, app_attribute, NAME_BYTES(app_attribute), APP_DYNAMIC_ID, &text, &len)) {
			id.Buffer = (WCHAR *)text;
			id.Length = id.MaximumLength = (USHORT)len;
			st = gb_nt_guid_from_string(&id, dynamic_id);
		}
	}
out:
	gb_se_attrs_put(attrs);
	return st;
}

/* RtlQueryPackageIdentity */
NTSTATUS NTAPI gb_package_identity(PVOID token, WCHAR *package, SIZE_T *package_size, WCHAR *app, SIZE_T *app_size,
				   BOOLEAN *packaged)
{
	u64 present;
	NTSTATUS st = gb_package_claims(token, package, package_size, app, app_size, NULL, NULL, &present);

	if (NT_SUCCESS(st) && packaged)
		*packaged = present != 0;
	return st;
}
