// SPDX-License-Identifier: GPL-2.0-only
/*
 * Objects, handles and names for drivers.
 */
#include "nt_exports_internal.h"

static USHORT NTAPI nt_ObGetFilterVersion(void)
{
	return OB_FLT_REGISTRATION_VERSION;
}

/* Process and thread objects are counted; the other objects live as long as their owners. */
LONG_PTR NTAPI nt_ObfReferenceObject(PVOID object)
{
	if (!object)
		return 0;
	if (!gb_ps_reference(object) && gb_ob_is_object(object))
		gb_ob_reference(object);
	return 1;
}

LONG_PTR NTAPI nt_ObfDereferenceObject(PVOID object)
{
	if (!object)
		return 0;
	if (!gb_ps_dereference(object) && gb_ob_is_object(object))
		gb_ob_dereference(object);
	return 0;
}

NTSTATUS NTAPI nt_ObReferenceObjectByHandle(HANDLE handle, ACCESS_MASK desired_access, POBJECT_TYPE obj_type,
						   KPROCESSOR_MODE access_mode, PVOID *out_object, PVOID handle_info)
{
	struct gb_obj_handle_info {
		ULONG       HandleAttributes;
		ACCESS_MASK GrantedAccess;
	} *hi = handle_info;
	ACCESS_MASK granted = 0;
	PVOID object = NULL;
	NTSTATUS st;

	if (!out_object)
		return STATUS_INVALID_PARAMETER;
	*out_object = NULL;
	/* What a program passes on must be its own, and good for what the driver wants to do. */
	st = access_mode != KernelMode && gb_ob_is_kernel_handle(handle) ? STATUS_INVALID_HANDLE :
									   gb_ob_reference_by_handle(handle, obj_type, &object, &granted);
	if (NT_SUCCESS(st) && access_mode != KernelMode && (gb_ob_map_object_access(object, desired_access) & ~granted)) {
		gb_ob_dereference(object);
		st = STATUS_ACCESS_DENIED;
	}
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[ob]: ObReferenceObjectByHandle(h=%px access=0x%x type=%px mode=%u) -> 0x%08x\n",
					    handle, (u32)desired_access, obj_type, (u32)access_mode, (u32)st);
		return st;
	}
	*out_object = object;
	if (hi) {
		hi->HandleAttributes = 0;
		hi->GrantedAccess = granted;
	}
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI nt_ZwClose(HANDLE handle)
{
	return handle ? gb_ob_close_handle(handle) : STATUS_INVALID_HANDLE;
}

static NTSTATUS NTAPI nt_ObOpenObjectByPointer(PVOID object, ULONG handle_attrs, PVOID passed_access_state,
					       ACCESS_MASK desired_access, POBJECT_TYPE obj_type,
					       KPROCESSOR_MODE access_mode, PHANDLE out_handle)
{
	const POBJECT_TYPE type = gb_ob_type_of(object);
	ACCESS_MASK eff;
	NTSTATUS st;

	(void)access_mode;
	if (!object || !out_handle)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;
	if (!type || (obj_type && type != obj_type))
		return STATUS_OBJECT_TYPE_MISMATCH;
	eff = gb_ob_effective_access(passed_access_state, desired_access);
	st = gb_ob_create_handle(object, eff, handle_attrs, out_handle);
	if (NT_SUCCESS(st) && passed_access_state)
		gb_ob_record_access_state(passed_access_state, object, eff);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObOpenObjectByPointer(ob=%px) -> 0x%08x h=%px\n", object, (u32)st, *out_handle);
	return st;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByPointer(PVOID object,
						    ACCESS_MASK desired_access,
						    POBJECT_TYPE obj_type,
						    KPROCESSOR_MODE access_mode)
{
	(void)desired_access;
	(void)obj_type;
	(void)access_mode;
	if (!object)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(object);
	return STATUS_SUCCESS;
}

static LONG_PTR NTAPI nt_ObfReferenceObjectWithTag(PVOID object, ULONG tag)
{
	(void)tag;
	return nt_ObfReferenceObject(object);
}

static LONG_PTR NTAPI nt_ObfDereferenceObjectWithTag(PVOID object, ULONG tag)
{
	(void)tag;
	return nt_ObfDereferenceObject(object);
}

static NTSTATUS NTAPI nt_ZwWaitForSingleObject(HANDLE handle,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(handle, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = nt_KeWaitForSingleObject(obj, 0, KernelMode, alertable, timeout);
	nt_ObfDereferenceObject(obj);
	return st;
}

/* Extended Ob* Object Manager APIs */
static NTSTATUS NTAPI nt_ObReferenceObjectByName(PUNICODE_STRING obj_name,
						 ULONG attrs,
						 PVOID access_state,
						 ACCESS_MASK desired_access,
						 PVOID obj_type,
						 KPROCESSOR_MODE access_mode,
						 PVOID parse_ctx,
						 PVOID *out_obj)
{
	char name_a[GLASSBONE_MAX_NAME];
	PDEVICE_OBJECT dev;
	NTSTATUS st;

	(void)access_state;
	(void)desired_access;
	(void)access_mode;
	(void)parse_ctx;
	if (!obj_name || !out_obj)
		return STATUS_INVALID_PARAMETER;
	*out_obj = NULL;

	st = gb_ob_reference_by_name(obj_name, attrs, (POBJECT_TYPE)obj_type, out_obj);
	if (NT_SUCCESS(st) || st == STATUS_OBJECT_TYPE_MISMATCH)
		return st;

	if (gb_utf16_to_ascii(obj_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	dev = gb_host_reference_device(name_a);
	if (dev) {
		if (obj_type && obj_type != gb_ob_device_type) {
			gb_ob_dereference(dev);
			return STATUS_OBJECT_TYPE_MISMATCH;
		}
		*out_obj = dev;
		return STATUS_SUCCESS;
	}
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_ObOpenObjectByName(POBJECT_ATTRIBUTES obj_attr,
					    PVOID obj_type,
					    KPROCESSOR_MODE access_mode,
					    PVOID access_state,
					    ACCESS_MASK desired_access,
					    PVOID parse_ctx,
					    PHANDLE out_handle)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!obj_attr || !out_handle)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;

	if (obj_attr->RootDirectory) {
		PVOID root_obj = NULL;

		st = gb_ob_reference_by_handle(obj_attr->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		if (gb_ex_window_station_type &&
		    gb_ob_type_of(root_obj) == gb_ex_window_station_type) {
			WCHAR *rem_buf = NULL, *comp_buf = NULL;
			UNICODE_STRING rem_us, comp_us, root_us;
			size_t rchars = 0, nchars = 0;

			memset(&rem_us, 0, sizeof(rem_us));
			memset(&comp_us, 0, sizeof(comp_us));
			memset(&root_us, 0, sizeof(root_us));

			if (obj_attr->ObjectName && obj_attr->ObjectName->Length > 0 &&
			    obj_attr->ObjectName->Buffer) {
				nchars = obj_attr->ObjectName->Length / sizeof(WCHAR);
				rem_buf = kmalloc_array(nchars + 1, sizeof(WCHAR), GFP_KERNEL);
				if (!rem_buf) {
					gb_ob_dereference(root_obj);
					return STATUS_INSUFFICIENT_RESOURCES;
				}
				memcpy(rem_buf, obj_attr->ObjectName->Buffer,
				       nchars * sizeof(WCHAR));
				rem_buf[nchars] = 0;
				rem_us.Buffer = rem_buf;
				rem_us.Length = (USHORT)(nchars * sizeof(WCHAR));
				rem_us.MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
			}

			comp_buf = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
			if (comp_buf) {
				if (NT_SUCCESS(gb_ob_query_name(root_obj, &root_us,
								comp_buf, 256))) {
					rchars = root_us.Length / sizeof(WCHAR);
					if (nchars > 0 && rchars + 1 + nchars < 512) {
						comp_buf[rchars] = '\\';
						memcpy(comp_buf + rchars + 1, rem_buf,
						       nchars * sizeof(WCHAR));
						rchars += 1 + nchars;
					}
					comp_buf[rchars] = 0;
					comp_us.Buffer = comp_buf;
					comp_us.Length = (USHORT)(rchars * sizeof(WCHAR));
					comp_us.MaximumLength =
						(USHORT)((rchars + 1) * sizeof(WCHAR));
				}
			}

			st = gb_w32_parse_window_station(root_obj, obj_type, access_state, desired_access,
							 (u64)(uintptr_t)obj_attr->SecurityDescriptor,
							 access_mode, obj_attr->Attributes,
							 comp_us.Length ? &comp_us : &rem_us,
							 &rem_us, parse_ctx,
							 obj_attr->SecurityQualityOfService,
							 &obj);
			kfree(rem_buf);
			kfree(comp_buf);
			gb_ob_dereference(root_obj);
			if (!NT_SUCCESS(st))
				return st;
			if (!obj)
				return STATUS_OBJECT_NAME_NOT_FOUND;
			{
				ACCESS_MASK eff = gb_ob_effective_access(access_state, desired_access);
				NTSTATUS hst = gb_ob_create_handle(obj, eff ? eff : 0x001F01FFU,
								   obj_attr->Attributes, out_handle);

				/* Keep the parse procedure's answer. win32k tells by it whether the
				 * desktop is new; for STATUS_OBJECT_NAME_EXISTS it must not build
				 * the desktop's windows again.
				 */
				if (!NT_SUCCESS(hst))
					st = hst;
			}
			gb_ob_dereference(obj);
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ObOpenObjectByName(winsta_parse) -> 0x%08x h=%px\n",
					(u32)st, *out_handle);
			return st;
		}
		if (!obj_attr->ObjectName || obj_attr->ObjectName->Length == 0 ||
		    !obj_attr->ObjectName->Buffer) {
			st = nt_ObOpenObjectByPointer(root_obj, obj_attr->Attributes, access_state,
						      desired_access, obj_type, access_mode,
						      out_handle);
			gb_ob_dereference(root_obj);
			return st;
		}
		{
			WCHAR *comp_buf = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
			UNICODE_STRING root_us, full_us;
			size_t nchars = obj_attr->ObjectName->Length / sizeof(WCHAR);

			if (!comp_buf) {
				gb_ob_dereference(root_obj);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			memset(&root_us, 0, sizeof(root_us));
			memset(&full_us, 0, sizeof(full_us));
			if (NT_SUCCESS(gb_ob_query_name(root_obj, &root_us, comp_buf, 256))) {
				size_t rchars = root_us.Length / sizeof(WCHAR);
				const WCHAR *rel = obj_attr->ObjectName->Buffer;
				bool need_sep = rchars > 0 && comp_buf[rchars - 1] != '\\' &&
						rel[0] != '\\';
				bool skip_lead = rchars > 0 && comp_buf[rchars - 1] == '\\' &&
						 rel[0] == '\\';
				size_t rel_off = skip_lead ? 1 : 0;
				size_t copy_n = nchars - rel_off;

				if (rchars + (need_sep ? 1 : 0) + copy_n < 512) {
					if (need_sep)
						comp_buf[rchars++] = '\\';
					if (copy_n > 0) {
						memcpy(comp_buf + rchars, rel + rel_off,
						       copy_n * sizeof(WCHAR));
						rchars += copy_n;
					}
					comp_buf[rchars] = 0;
					full_us.Buffer = comp_buf;
					full_us.Length = (USHORT)(rchars * sizeof(WCHAR));
					full_us.MaximumLength = (USHORT)((rchars + 1) * sizeof(WCHAR));
				}
			}
			gb_ob_dereference(root_obj);
			if (full_us.Length > 0) {
				st = nt_ObReferenceObjectByName(&full_us, obj_attr->Attributes,
								access_state, desired_access,
								obj_type, access_mode, parse_ctx,
								&obj);
				kfree(comp_buf);
				if (!NT_SUCCESS(st))
					return st;
				st = nt_ObOpenObjectByPointer(obj, obj_attr->Attributes,
							      access_state, desired_access,
							      obj_type, access_mode, out_handle);
				if (gb_ob_is_object(obj))
					gb_ob_dereference(obj);
				return st;
			}
			kfree(comp_buf);
		}
	}

	if (!obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	st = nt_ObReferenceObjectByName(obj_attr->ObjectName, obj_attr->Attributes,
					access_state, desired_access, obj_type,
					access_mode, parse_ctx, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = nt_ObOpenObjectByPointer(obj, obj_attr->Attributes, access_state, desired_access,
				      obj_type, access_mode, out_handle);
	if (gb_ob_is_object(obj))
		gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ObQueryNameString(PVOID object,
					   PVOID name_info,
					   ULONG len,
					   PULONG ret_len)
{
	PUNICODE_STRING ustr = (PUNICODE_STRING)name_info;
	WCHAR *wbuf;
	char resolved[GLASSBONE_MAX_WIN_PATH];
	size_t nchars;
	ULONG needed;

	resolved[0] = '\0';
	if (object && gb_file_query_object_name(object, resolved, sizeof(resolved))) {
		/* Real K7b File object NT path */
	} else if (object && gb_ob_is_object(object)) {
		WCHAR *ob_w = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);

		if (ob_w) {
			UNICODE_STRING ob_us;

			memset(&ob_us, 0, sizeof(ob_us));
			if (NT_SUCCESS(gb_ob_query_name(object, &ob_us, ob_w, 256)) &&
			    ob_us.Length > 0)
				gb_utf16_to_ascii(&ob_us, resolved, sizeof(resolved));
			kfree(ob_w);
		}
		if (!resolved[0]) {
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ObQueryNameString(obj=%px) -> '' (unnamed)\n",
					object);
			if (ret_len)
				*ret_len = sizeof(UNICODE_STRING);
			if (!name_info || len < sizeof(UNICODE_STRING))
				return STATUS_INFO_LENGTH_MISMATCH;
			ustr->Length = 0;
			ustr->MaximumLength = 0;
			ustr->Buffer = NULL;
			return STATUS_SUCCESS;
		}
	} else if (object && !gb_host_lookup_object_name(object, resolved, sizeof(resolved))) {
		resolved[0] = '\0';
	}
	if (!resolved[0])
		strscpy(resolved, "\\Device\\Glassbone", sizeof(resolved));

	nchars = gb_name_to_wide(resolved, strlen(resolved), NULL, 0);
	needed = (ULONG)(sizeof(UNICODE_STRING) + (nchars + 1) * sizeof(WCHAR));
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObQueryNameString(obj=%px) -> '%s'\n", object, resolved);
	if (ret_len)
		*ret_len = needed;
	if (!name_info || len < needed)
		return STATUS_INFO_LENGTH_MISMATCH;
	wbuf = (WCHAR *)(ustr + 1);
	gb_name_to_wide(resolved, strlen(resolved), wbuf, nchars);
	wbuf[nchars] = 0;
	ustr->Length = (USHORT)(nchars * sizeof(WCHAR));
	ustr->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
	ustr->Buffer = wbuf;
	return STATUS_SUCCESS;
}

static ULONG gb_generic_object_type = 0x54595045U;

static PVOID NTAPI nt_ObGetObjectType(PVOID object)
{
	POBJECT_TYPE type = gb_ob_type_of(object);

	return type ? type : &gb_generic_object_type;
}

static NTSTATUS NTAPI nt_ObCloseHandle(HANDLE handle, KPROCESSOR_MODE prev_mode)
{
	(void)prev_mode;
	return nt_ZwClose(handle);
}

static NTSTATUS NTAPI nt_ZwDuplicateObject(HANDLE src_proc_h, HANDLE src_h,
					   HANDLE dst_proc_h, PHANDLE dst_h,
					   ACCESS_MASK access, ULONG handle_attrs,
					   ULONG options)
{
	PVOID src_obj = NULL, dst_obj = NULL;
	NTSTATUS st;

	if (dst_h)
		*dst_h = NULL;
	st = nt_ObReferenceObjectByHandle(src_proc_h, 0, gb_ps_process_type,
					  KernelMode, &src_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (dst_proc_h) {
		st = nt_ObReferenceObjectByHandle(dst_proc_h, 0, gb_ps_process_type,
						  KernelMode, &dst_obj, NULL);
		if (!NT_SUCCESS(st)) {
			nt_ObfDereferenceObject(src_obj);
			return st;
		}
	}
	st = gb_ob_duplicate_object((PEPROCESS)src_obj, src_h, (PEPROCESS)dst_obj, dst_h,
				    access, handle_attrs, options, KernelMode);
	if (dst_obj)
		nt_ObfDereferenceObject(dst_obj);
	nt_ObfDereferenceObject(src_obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenDirectoryObject(PHANDLE dir_h, ACCESS_MASK access,
					       POBJECT_ATTRIBUTES obj_attr)
{
	const UNICODE_STRING *name;
	ULONG attrs;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!dir_h)
		return STATUS_INVALID_PARAMETER;
	*dir_h = NULL;
	if (!obj_attr || !obj_attr->ObjectName || obj_attr->ObjectName->Length == 0)
		return STATUS_OBJECT_NAME_INVALID;
	name = obj_attr->ObjectName;
	attrs = obj_attr->Attributes | GB_OBJ_KERNEL_HANDLE;

	if (obj_attr->RootDirectory) {
		PVOID root_obj = NULL;
		WCHAR *rbuf = NULL;
		WCHAR *full = NULL;
		UNICODE_STRING root_us, full_us;
		size_t rchars, nchars, total;
		bool need_sep;

		st = gb_ob_reference_by_handle(obj_attr->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		rbuf = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);
		if (!rbuf) {
			gb_ob_dereference(root_obj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memset(&root_us, 0, sizeof(root_us));
		st = gb_ob_query_name(root_obj, &root_us, rbuf, 256);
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
		st = gb_ob_reference_by_name(&full_us, attrs, gb_ob_directory_type, &obj);
		kfree(full);
	} else {
		st = gb_ob_reference_by_name(name, attrs, gb_ob_directory_type, &obj);
	}
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_nt)) {
			char nbuf[128];

			gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
			pr_info("glassbone[trace]: ZwOpenDirectoryObject(root=%px '%s') -> 0x%08x\n",
				obj_attr->RootDirectory, nbuf, (u32)st);
		}
		return st;
	}

	st = gb_ob_create_handle(obj, access ? access : 0x000F000FU, attrs, dir_h);
	gb_ob_dereference(obj);
	if (unlikely(gb_trace_nt)) {
		char nbuf[128];

		gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwOpenDirectoryObject(root=%px '%s') -> 0x%08x h=%px\n",
			obj_attr->RootDirectory, nbuf, (u32)st, *dir_h);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwMakeTemporaryObject(HANDLE handle)
{
	return gb_ob_make_temporary(handle, 0);
}

static NTSTATUS NTAPI nt_ZwOpenSymbolicLinkObject(PHANDLE link_h, ACCESS_MASK access,
						  POBJECT_ATTRIBUTES obj_attr)
{
	NTSTATUS st = gb_ob_open_symlink_kernel(link_h, access, obj_attr);

	if (unlikely(gb_trace_nt) && obj_attr && obj_attr->ObjectName) {
		char nbuf[128];

		gb_utf16_to_ascii(obj_attr->ObjectName, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwOpenSymbolicLinkObject('%s') -> 0x%08x h=%px\n",
			nbuf, (u32)st, link_h ? *link_h : NULL);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwQuerySymbolicLinkObject(HANDLE link_h, PUNICODE_STRING target,
						   PULONG ret_len)
{
	NTSTATUS st = gb_ob_query_symlink_kernel(link_h, target, ret_len);

	if (unlikely(gb_trace_nt) && NT_SUCCESS(st) && target) {
		char nbuf[128];

		gb_utf16_to_ascii(target, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwQuerySymbolicLinkObject(h=%px) -> '%s'\n",
			link_h, nbuf);
	}
	return st;
}

static void NTAPI nt_ObReleaseObjectSecurity(PVOID sd, BOOLEAN mem_alloc)
{
	if (mem_alloc && sd)
		nt_ExFreePool(sd);
}

static ULONG NTAPI nt_ObReferenceObjectSafe(PVOID obj)
{
	if (!obj)
		return 0;
	nt_ObfReferenceObject(obj);
	return 1;
}

static NTSTATUS NTAPI nt_ZwCreateDirectoryObject(PHANDLE dir_h, ACCESS_MASK access,
						 POBJECT_ATTRIBUTES oa)
{
	NTSTATUS st = gb_ob_create_directory_kernel(dir_h, access, oa);

	if (unlikely(gb_trace_nt) && oa && oa->ObjectName) {
		char nbuf[128];

		gb_utf16_to_ascii(oa->ObjectName, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwCreateDirectoryObject(root=%px '%s') -> 0x%08x h=%px\n",
			oa->RootDirectory, nbuf, (u32)st, dir_h ? *dir_h : NULL);
	}
	return st;
}

static ULONG NTAPI nt_ExEnumHandleTable(PVOID handle_table, void *enum_proc,
					  PVOID enum_param, PHANDLE out_handle)
{
	(void)handle_table;
	(void)enum_proc;
	(void)enum_param;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ExEnumHandleTable(ht=%px)\n", handle_table);
	if (out_handle)
		*out_handle = NULL;
	return 0;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByHandleWithTag(HANDLE h, ACCESS_MASK access,
							  PVOID obj_type, KPROCESSOR_MODE mode,
							  ULONG tag, PVOID *obj, PVOID hinfo)
{
	(void)tag;
	return nt_ObReferenceObjectByHandle(h, access, obj_type, mode, obj, hinfo);
}

static NTSTATUS NTAPI nt_ObReferenceObjectByPointerWithTag(PVOID obj, ACCESS_MASK access,
							   PVOID obj_type, KPROCESSOR_MODE mode,
							   ULONG tag)
{
	(void)access;
	(void)obj_type;
	(void)mode;
	(void)tag;
	if (!obj)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(obj);
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObDereferenceObjectWithTag(PVOID obj, ULONG tag)
{
	(void)tag;
	nt_ObfDereferenceObject(obj);
}

static ULONG NTAPI nt_ObIsKernelHandle(HANDLE h)
{
	return (gb_ob_is_kernel_handle(h) || (uintptr_t)h >= 0x80000000ULL) ? 1 : 0;
}

static NTSTATUS NTAPI nt_ObDuplicateObject(PEPROCESS src_proc, HANDLE src_h,
					   PEPROCESS dst_proc, PHANDLE dst_h,
					   ACCESS_MASK access, ULONG attrs,
					   ULONG opts, KPROCESSOR_MODE prev_mode)
{
	return gb_ob_duplicate_object(src_proc, src_h, dst_proc, dst_h,
				      access, attrs, opts, prev_mode);
}

static NTSTATUS NTAPI nt_ZwWaitForMultipleObjects(ULONG count, HANDLE *handles, ULONG wait_type,
						  BOOLEAN alertable, PLARGE_INTEGER timeout)
{
	PVOID objs[GB_KE_MAXIMUM_WAIT_OBJECTS];
	ULONG i;
	NTSTATUS st;

	if (count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS || !handles)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < count; i++) {
		objs[i] = NULL;
		st = nt_ObReferenceObjectByHandle(handles[i], 0, NULL, KernelMode,
						  &objs[i], NULL);
		if (!NT_SUCCESS(st)) {
			while (i > 0)
				nt_ObfDereferenceObject(objs[--i]);
			return st;
		}
	}
	st = nt_KeWaitForMultipleObjects(count, objs, wait_type, 0, KernelMode,
					 alertable, timeout, NULL);
	for (i = 0; i < count; i++)
		nt_ObfDereferenceObject(objs[i]);
	return st;
}

static NTSTATUS NTAPI nt_ObSetHandleAttributes(HANDLE h, PVOID info, KPROCESSOR_MODE mode)
{
	(void)mode; /* whose handle it is shows in the handle */
	return gb_zw_set_handle_flags(h, info);
}

static ULONG NTAPI nt_ObFindHandleForObject(PEPROCESS proc, PVOID obj, PVOID obj_type,
					      PVOID info, PHANDLE out_h)
{
	struct gb_obj_handle_info {
		ULONG HandleAttributes;
		ACCESS_MASK GrantedAccess;
	} *hinfo = (struct gb_obj_handle_info *)info;
	ULONG match_attrs = hinfo ? hinfo->HandleAttributes : 0;
	ACCESS_MASK match_access = hinfo ? hinfo->GrantedAccess : 0;

	return gb_ob_find_handle_for_object(proc, obj, (POBJECT_TYPE)obj_type,
					    match_attrs, match_access, out_h) ? 1 : 0;
}

static NTSTATUS NTAPI nt_ObQueryTypeName(PVOID obj, PUNICODE_STRING name, ULONG len, PULONG needed)
{
	return nt_ObQueryNameString(obj, name, len, needed);
}

#ifndef STATUS_INVALID_SECURITY_DESCR
#define STATUS_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079L)
#endif

#define GB_OB_SD_MAGIC 0x5344524546474221ULL

struct gb_ob_sd_hdr {
	u64      magic;
	atomic_t refs;
	u32      size;
	u8       data[];
};

static inline struct gb_ob_sd_hdr *gb_ob_sd_from_ptr(PSECURITY_DESCRIPTOR sd)
{
	return (struct gb_ob_sd_hdr *)((u8 *)sd - offsetof(struct gb_ob_sd_hdr, data));
}

static NTSTATUS NTAPI nt_ObLogSecurityDescriptor(PSECURITY_DESCRIPTOR in_sd,
						 PSECURITY_DESCRIPTOR *out_sd,
						 ULONG ref_count)
{
	struct gb_ob_sd_hdr *hdr;
	ULONG sd_len = 0;
	NTSTATUS st;

	if (!out_sd)
		return STATUS_INVALID_PARAMETER;
	*out_sd = NULL;
	if (!in_sd)
		return STATUS_SUCCESS;

	nt_RtlAbsoluteToSelfRelativeSD(in_sd, NULL, &sd_len);
	if (sd_len < sizeof(struct gb_sd_rel))
		return STATUS_INVALID_SECURITY_DESCR;
	hdr = kzalloc(sizeof(*hdr) + sd_len, GFP_KERNEL);
	if (!hdr)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = nt_RtlAbsoluteToSelfRelativeSD(in_sd, hdr->data, &sd_len);
	if (!NT_SUCCESS(st)) {
		kfree(hdr);
		return st;
	}
	hdr->magic = GB_OB_SD_MAGIC;
	atomic_set(&hdr->refs, ref_count ? (int)ref_count : 1);
	hdr->size = sd_len;
	*out_sd = (PSECURITY_DESCRIPTOR)hdr->data;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObReferenceSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG count)
{
	struct gb_ob_sd_hdr *hdr;
	u64 magic = 0;

	if (!sd || !count)
		return;
	hdr = gb_ob_sd_from_ptr(sd);
	if (copy_from_kernel_nofault(&magic, &hdr->magic, sizeof(magic)) == 0 &&
	    magic == GB_OB_SD_MAGIC)
		atomic_add((int)count, &hdr->refs);
}

static void NTAPI nt_ObDereferenceSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG count)
{
	struct gb_ob_sd_hdr *hdr;
	u64 magic = 0;

	if (!sd || !count)
		return;
	hdr = gb_ob_sd_from_ptr(sd);
	if (copy_from_kernel_nofault(&magic, &hdr->magic, sizeof(magic)) == 0 &&
	    magic == GB_OB_SD_MAGIC) {
		if (atomic_sub_return((int)count, &hdr->refs) <= 0) {
			hdr->magic = 0;
			kfree(hdr);
		}
	}
}

static const struct nt_export_entry exports[] = {
	{ "ObGetFilterVersion", (void *)nt_ObGetFilterVersion },
	{ "ObReferenceObjectByHandle", (void *)nt_ObReferenceObjectByHandle },
	{ "ObfReferenceObject", (void *)nt_ObfReferenceObject },
	{ "ObReferenceObject", (void *)nt_ObfReferenceObject },
	{ "ObfDereferenceObject", (void *)nt_ObfDereferenceObject },
	{ "ObDereferenceObject", (void *)nt_ObfDereferenceObject },
	{ "ZwClose", (void *)nt_ZwClose },
	{ "ObOpenObjectByPointer", (void *)nt_ObOpenObjectByPointer },
	{ "ObReferenceObjectByPointer", (void *)nt_ObReferenceObjectByPointer },
	{ "ObfReferenceObjectWithTag", (void *)nt_ObfReferenceObjectWithTag },
	{ "ObfDereferenceObjectWithTag", (void *)nt_ObfDereferenceObjectWithTag },
	{ "ZwWaitForSingleObject", (void *)nt_ZwWaitForSingleObject },
	{ "ObReferenceObjectByName", (void *)nt_ObReferenceObjectByName },
	{ "ObDereferenceObjectDeferDelete", (void *)nt_ObfDereferenceObject },
	{ "ObOpenObjectByName", (void *)nt_ObOpenObjectByName },
	{ "ObQueryNameString", (void *)nt_ObQueryNameString },
	{ "ObGetObjectType", (void *)nt_ObGetObjectType },
	{ "ObCloseHandle", (void *)nt_ObCloseHandle },
	{ "ZwDuplicateObject", (void *)nt_ZwDuplicateObject },
	{ "ZwOpenDirectoryObject", (void *)nt_ZwOpenDirectoryObject },
	{ "ZwOpenSymbolicLinkObject", (void *)nt_ZwOpenSymbolicLinkObject },
	{ "ZwQuerySymbolicLinkObject", (void *)nt_ZwQuerySymbolicLinkObject },
	{ "ObGetObjectSecurity", (void *)gb_se_object_sd_for_driver },
	{ "ObReleaseObjectSecurity", (void *)nt_ObReleaseObjectSecurity },
	{ "ObReferenceObjectSafe", (void *)nt_ObReferenceObjectSafe },
	{ "NtClose", (void *)nt_ZwClose },
	{ "NtDuplicateObject", (void *)nt_ZwDuplicateObject },
	{ "NtWaitForSingleObject", (void *)nt_ZwWaitForSingleObject },
	{ "ZwCreateDirectoryObject", (void *)nt_ZwCreateDirectoryObject },
	{ "ExEnumHandleTable", (void *)nt_ExEnumHandleTable },
	{ "ObReferenceObjectByHandleWithTag", (void *)nt_ObReferenceObjectByHandleWithTag },
	{ "ObReferenceObjectByPointerWithTag", (void *)nt_ObReferenceObjectByPointerWithTag },
	{ "ObDereferenceObjectWithTag", (void *)nt_ObDereferenceObjectWithTag },
	{ "ObIsKernelHandle", (void *)nt_ObIsKernelHandle },
	{ "ObDuplicateObject", (void *)nt_ObDuplicateObject },
	{ "ZwWaitForMultipleObjects", (void *)nt_ZwWaitForMultipleObjects },
	{ "NtWaitForMultipleObjects", (void *)nt_ZwWaitForMultipleObjects },
	{ "ZwDuplicateToken", (void *)gb_se_duplicate_for_driver },
	{ "NtOpenDirectoryObject", (void *)nt_ZwOpenDirectoryObject },
	{ "NtOpenSymbolicLinkObject", (void *)nt_ZwOpenSymbolicLinkObject },
	{ "ZwMakeTemporaryObject", (void *)nt_ZwMakeTemporaryObject },
	{ "NtQuerySymbolicLinkObject", (void *)nt_ZwQuerySymbolicLinkObject },
	{ "NtDuplicateToken", (void *)gb_se_duplicate_for_driver },
	{ "ObSetHandleAttributes", (void *)nt_ObSetHandleAttributes },
	{ "ObFindHandleForObject", (void *)nt_ObFindHandleForObject },
	{ "ObQueryTypeName", (void *)nt_ObQueryTypeName },
	{ "ObLogSecurityDescriptor", (void *)nt_ObLogSecurityDescriptor },
	{ "ObReferenceSecurityDescriptor", (void *)nt_ObReferenceSecurityDescriptor },
	{ "ObDereferenceSecurityDescriptor", (void *)nt_ObDereferenceSecurityDescriptor },
};

const struct gb_export_table gb_ob_driver_export_table = GB_EXPORT_TABLE(exports);
