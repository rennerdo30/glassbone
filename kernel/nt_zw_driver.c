// SPDX-License-Identifier: GPL-2.0-only
/*
 * Services that have a function of their own for drivers.
 */
#include "nt_exports_internal.h"

#define GB_OPEN_REPARSE_POINT 0x00200000U

static NTSTATUS NTAPI nt_ZwQuerySystemInformation(ULONG info_class,
						  PVOID sys_info,
						  ULONG sys_info_len,
						  PULONG ret_len)
{
	if (unlikely(gb_trace_nt) && info_class != 5)
		pr_info("glassbone[trace]: ZwQuerySystemInformation(class=%u, len=%u)\n",
			info_class, sys_info_len);

	if (info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO)
		return gb_topology_query(false, true, NULL, 0, sys_info, sys_info_len, ret_len);
	if (gb_sysinfo_handles_class(info_class))
		return gb_sysinfo_query_kernel(info_class, sys_info, sys_info_len, ret_len);
	switch (info_class) {
	case 5: /* SystemProcessInformation */
		return gb_ps_query_system_process_info_kernel(sys_info, sys_info_len, ret_len, false);
	case 57: /* SystemExtendedProcessInformation */
		return gb_ps_query_system_process_info_kernel(sys_info, sys_info_len, ret_len, true);
	case 11: /* SystemModuleInformation */
		return gb_host_query_modules((PRTL_PROCESS_MODULES)sys_info,
					     sys_info_len, ret_len);
	case 77: /* SystemModuleInformationEx */
		return gb_host_query_modules_ex(sys_info, sys_info_len, ret_len);
	case 76: /* SystemFirmwareTableInformation (e.g. ACPI BGRT query) */
		return STATUS_NOT_FOUND;
	case 90: /* SystemBootEnvironmentInformation */
		if (ret_len)
			*ret_len = sizeof(gb_boot_env);
		if (!sys_info || sys_info_len < sizeof(gb_boot_env))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(sys_info, &gb_boot_env, sizeof(gb_boot_env));
		return STATUS_SUCCESS;
	case 103: { /* SystemCodeIntegrityInformation */
		struct {
			ULONG Length;
			ULONG CodeIntegrityOptions;
		} ci = { 8, 0 }; /* NT code integrity is not enforced. */

		if (ret_len)
			*ret_len = sizeof(ci);
		if (!sys_info || sys_info_len < sizeof(ci))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(sys_info, &ci, sizeof(ci));
		return STATUS_SUCCESS;
	}
	case 117: { /* SystemBootEntropyInformation (0x75, BOOT_ENTROPY_NT_RESULT = 0x448 bytes) */
		static const WCHAR rng_path[] = {
			'\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\',
			'M', 'a', 'c', 'h', 'i', 'n', 'e', '\\',
			'S', 'Y', 'S', 'T', 'E', 'M', '\\', 'R', 'N', 'G', 0
		};
		static const WCHAR seed_name[] = { 'S', 'e', 'e', 'd', 0 };
		u8 *out = (u8 *)sys_info;
		u32 i;
		HANDLE rng_h = NULL;

		if (ret_len)
			*ret_len = 0x448U;
		if (!sys_info || sys_info_len < 0x448U)
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(out, 0, 0x448U);
		*(u32 *)(out + 0x00) = 10U; /* maxEntropySources */
		for (i = 0; i < 10U; i++) {
			u8 *slot = out + 0x08 + i * 0x68U;

			*(u32 *)(slot + 0x00) = i + 1U; /* BOOT_ENTROPY_SOURCE_ID */
			*(u32 *)(slot + 0x10) = 2U;     /* BootEntropySourceNotPresent */
			*(s32 *)(slot + 0x14) = STATUS_NOT_FOUND;
		}
		/*
		 * Slot 0: BootEntropySourceSeedfile (1). Populate with the real
		 * 64-byte seed from HKLM\SYSTEM\RNG\Seed when present so
		 * cng!CheckSeedfileValue sees a consistent boot seedfile.
		 */
		if (NT_SUCCESS(gb_cm_open_key(NULL, rng_path, ARRAY_SIZE(rng_path) - 1,
					      GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
					      &rng_h))) {
			u8 *vbuf = kmalloc(256, GFP_KERNEL);
			u32 needed = 0;

			if (vbuf) {
				NTSTATUS qst = gb_cm_query_value(rng_h, seed_name,
								 ARRAY_SIZE(seed_name) - 1,
								 2 /* KeyValuePartialInformation */,
								 vbuf, 256, &needed);
				if (NT_SUCCESS(qst) && needed >= 12U) {
					u32 vtype = *(const u32 *)(vbuf + 4);
					u32 vlen = *(const u32 *)(vbuf + 8);

					if (vtype == 3U && vlen >= 64U && 12U + vlen <= 256U) {
						u8 *slot0 = out + 0x08;

						*(u64 *)(slot0 + 0x08) = 1ULL; /* Policy */
						*(u32 *)(slot0 + 0x10) = 4U;   /* BootEntropySourceSuccess */
						*(s32 *)(slot0 + 0x14) = 0;    /* STATUS_SUCCESS */
						*(u32 *)(slot0 + 0x20) = 64U;
						memcpy(slot0 + 0x24, vbuf + 12U + (vlen - 64U), 64);
					}
				}
				kfree(vbuf);
			}
			gb_ob_close_handle(rng_h);
		}
		/* Slot 3: BootEntropySourceRdrand (4), Slot 4: BootEntropySourceTime (5) */
		for (i = 3U; i <= 4U; i++) {
			u8 *slot = out + 0x08 + i * 0x68U;

			*(u64 *)(slot + 0x08) = 1ULL; /* Policy */
			*(u32 *)(slot + 0x10) = 4U;   /* BootEntropySourceSuccess */
			*(s32 *)(slot + 0x14) = 0;    /* STATUS_SUCCESS */
			*(u32 *)(slot + 0x20) = 64U;  /* EntropyLength */
			get_random_bytes(slot + 0x24, 64);
		}
		get_random_bytes(out + 0x418, 48); /* SeedBytesForCng */
		return STATUS_SUCCESS;
	}
	case 126: { /* SystemBootGraphicsInformation (0x7E, 32 bytes) */
		struct {
			int64_t FrameBuffer;
			ULONG   Width;
			ULONG   Height;
			ULONG   PixelStride;
			ULONG   Flags;
			ULONG   Format;
			ULONG   _pad;
		} bg;

		if (ret_len)
			*ret_len = sizeof(bg);
		if (!sys_info || sys_info_len < sizeof(bg))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_boot_fb_ensure())
			return STATUS_INSUFFICIENT_RESOURCES;
		memset(&bg, 0, sizeof(bg));
		bg.FrameBuffer = (int64_t)GB_BOOT_FB_PHYS;
		bg.Width = GB_BOOT_FB_WIDTH;
		bg.Height = GB_BOOT_FB_HEIGHT;
		bg.PixelStride = GB_BOOT_FB_WIDTH;
		bg.Flags = 0;
		bg.Format = 4; /* SystemPixelFormatB8G8R8X8 -> D3DDDIFMT_X8R8G8B8 (32-bpp) */
		memcpy(sys_info, &bg, sizeof(bg));
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: SystemBootGraphicsInformation -> %ux%u phys=0x%llx\n",
				bg.Width, bg.Height, (unsigned long long)GB_BOOT_FB_PHYS);
		return STATUS_SUCCESS;
	}
	case 156: /* SystemEdidInformation (0x9C, 128-byte firmware boot EDID) */
		return STATUS_NOT_FOUND;
	case 184: { /* SystemPhysicalMemoryInformation (0xB8, 24 bytes) */
		struct {
			u64 TotalPhysicalBytes;
			u64 LowestPhysicalAddress;
			u64 HighestPhysicalAddress;
		} pm;
		u64 total_bytes = (u64)totalram_pages() * (u64)PAGE_SIZE;

		if (ret_len)
			*ret_len = sizeof(pm);
		if (!sys_info || sys_info_len < sizeof(pm))
			return STATUS_INFO_LENGTH_MISMATCH;
		pm.TotalPhysicalBytes = total_bytes;
		pm.LowestPhysicalAddress = 0;
		pm.HighestPhysicalAddress = total_bytes ? (total_bytes - 1ULL) : 0ULL;
		memcpy(sys_info, &pm, sizeof(pm));
		return STATUS_SUCCESS;
	}
	default:
		pr_info_ratelimited("glassbone: unimplemented ZwQuerySystemInformation class=%u len=%u\n", info_class, sys_info_len);
		return STATUS_INVALID_INFO_CLASS;
	}
}

/* The process that a driver's handle means. Drivers can do everything, whatever the handle was opened for. */
NTSTATUS gb_vm_reference_process(HANDLE h, PEPROCESS *out)
{
	PVOID obj = NULL;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_ps_process_type, &obj, NULL);

	*out = obj;
	return st;
}

void gb_trace_image_failure(const char *api, ULONG info_class, struct task_struct *task,
				   NTSTATUS status, const char *reason)
{
	if (unlikely(gb_trace_session && !NT_SUCCESS(status)))
		pr_info_ratelimited("glassbone[session]: %s class=%u target=%d worker=%u same_mm=%u reason=%s status=0x%08x\n",
				    api, info_class, task ? task_tgid_vnr(task) : 0,
				    !!(current->flags & PF_KTHREAD),
				    !!(task && current->mm && READ_ONCE(task->mm) == current->mm),
				    reason, (u32)status);
}

/* Zw output is in the caller's context, never the queried process's mm.
 * Driver buffers are kernel addresses. Any low address requires uaccess.
 */
NTSTATUS gb_vm_store(void *dst, const void *src, size_t bytes)
{
	unsigned long addr = (unsigned long)dst;

	if (!addr || bytes > ULONG_MAX - addr)
		return STATUS_ACCESS_VIOLATION;
	if ((long)addr < 0) {
		memcpy(dst, src, bytes);
	} else {
		bool failed = !current->mm || copy_to_user((void __user *)dst, src, bytes);

		gb_uac_restore_if_active();
		if (failed)
			return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* A handle can outlive both the address space and the task. Retain the
 * referenced process for the entire query, including its creation identity.
 */
NTSTATUS gb_vm_process_length(PVOID dst, ULONG capacity, PULONG ret_len, ULONG bytes)
{
	if (ret_len && !NT_SUCCESS(gb_vm_store(ret_len, &bytes, sizeof(bytes))))
		return STATUS_ACCESS_VIOLATION;
	return dst && capacity >= bytes ? STATUS_SUCCESS : STATUS_INFO_LENGTH_MISMATCH;
}

NTSTATUS gb_vm_process_output(PVOID dst, ULONG capacity, PULONG ret_len,
				      const void *src, ULONG bytes)
{
	NTSTATUS st = gb_vm_process_length(dst, capacity, ret_len, bytes);

	return NT_SUCCESS(st) ? gb_vm_store(dst, src, bytes) : st;
}

NTSTATUS gb_vm_process_basic(PEPROCESS proc, PVOID dst, ULONG capacity, PULONG ret_len)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	struct {
		u64 size;
		PROCESS_BASIC_INFORMATION basic;
		u32 flags, padding;
	} ext = { };
	PROCESS_BASIC_INFORMATION *pbi = &ext.basic;
	bool exited = gb_ps_signaled(proc);

	BUILD_BUG_ON(sizeof(ext) != 0x40);
	pbi->ExitStatus = READ_ONCE(*(s32 *)gb_ps_field(proc, l->eprocess_exit_status));
	pbi->PebBaseAddress = READ_ONCE(*(PVOID *)gb_ps_field(proc, l->eprocess_peb));
	pbi->AffinityMask = (ULONG_PTR)cpumask_bits(cpu_online_mask)[0] ?: 1;
	pbi->BasePriority = READ_ONCE(*(s8 *)gb_ps_field(proc, l->kprocess_base_priority));
	pbi->UniqueProcessId = (ULONG_PTR)gb_ps_process_id(proc);
	pbi->InheritedFromUniqueProcessId =
		READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_inherited_from_unique_process_id));
	if (capacity != sizeof(ext))
		return gb_vm_process_output(dst, capacity, ret_len, pbi, sizeof(*pbi));

	ext.size = sizeof(ext);
	if (READ_ONCE(*(u8 *)gb_ps_field(proc, l->eprocess_protection)) & 7)
		ext.flags |= BIT(0);
	if (READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_wow64_process)))
		ext.flags |= BIT(1);
	if (exited)
		ext.flags |= BIT(2);
	return gb_vm_process_output(dst, capacity, ret_len, &ext, sizeof(ext));
}

NTSTATUS gb_vm_process_filename(PEPROCESS proc, bool win32, PVOID dst, ULONG capacity,
					PULONG ret_len)
{
	char raw[GLASSBONE_MAX_WIN_PATH], path[GLASSBONE_MAX_WIN_PATH + sizeof(GB_VOLUME_PREFIX "1")];
	struct {
		UNICODE_STRING name;
		WCHAR text[ARRAY_SIZE(path)];
	} *out;
	NTSTATUS st = STATUS_FILE_INVALID;
	int n;

	/* The cached name fallback can be a Linux comm. A basename alone
	 * cannot establish a path or identify a mapped Windows executable.
	 */
	if (!gb_ps_copy_process_image_path(proc, raw, sizeof(raw)))
		return STATUS_FILE_INVALID;
	strreplace(raw, '/', '\\');
	if (raw[0] != '\\' && !(raw[0] && raw[1] == ':' && raw[2] == '\\'))
		return STATUS_FILE_INVALID;
	if (!(win32 ? gb_volume_dos_path(raw, path, sizeof(path)) : gb_volume_device_path(raw, path, sizeof(path))))
		strscpy(path, raw, sizeof(path));
	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = utf8s_to_utf16s(path, strlen(path), UTF16_LITTLE_ENDIAN, (wchar_t *)out->text,
			   ARRAY_SIZE(out->text) - 1);
	if (n > 0) {
		out->name.Length = n * sizeof(WCHAR);
		out->name.MaximumLength = out->name.Length + sizeof(WCHAR);
		out->name.Buffer = (WCHAR *)((uintptr_t)dst + sizeof(out->name));
		st = gb_vm_process_output(dst, capacity, ret_len, out,
					  sizeof(out->name) + out->name.MaximumLength);
	}
	kfree(out);
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryVirtualMemory(HANDLE proc_handle,
					      PVOID base_addr,
					      ULONG info_class,
					      PVOID mem_info,
					      SIZE_T mem_info_len,
					      PSIZE_T ret_len)
{
	struct gb_section_vm_reply reply;
	struct task_struct *task = NULL;
	PEPROCESS proc = NULL;
	const char *reason = "target";
	const u64 args[] = {
		(uintptr_t)proc_handle, (uintptr_t)base_addr, info_class,
		(uintptr_t)mem_info, mem_info_len,
	};
	NTSTATUS st;

	/* Resolve kernel and driver handles here, including the APC process
	 * of an attached worker. Nt's handle path remains user-only.
	 */
	st = gb_vm_reference_process(proc_handle, &proc);
	if (!NT_SUCCESS(st))
		goto out;
	task = gb_ps_get_task(proc);
	if (!task) {
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	reason = "query";
	st = gb_section_query_vm(task, args, &reply);
	gb_uac_restore_if_active();
	if (reply.bytes && ret_len && !NT_SUCCESS(gb_vm_store(ret_len, &reply.bytes, sizeof(reply.bytes)))) {
		reason = "length";
		st = STATUS_ACCESS_VIOLATION;
	} else if (NT_SUCCESS(st)) {
		reason = "output";
		st = gb_vm_store(mem_info, &reply.data, reply.bytes);
	}
out:
	if (unlikely(gb_trace_nt) && info_class)
		pr_info("glassbone[trace]: ZwQueryVirtualMemory(class=%u) -> st=0x%08x\n",
			info_class, (u32)st);
	gb_trace_image_failure("ZwQueryVirtualMemory", info_class, task, st, reason);
	if (task)
		put_task_struct(task);
	if (proc)
		gb_ps_dereference(proc);
	return st;
}

/* The caller owns the returned File reference. Its device pointer remains
 * valid without holding the registry lock across any driver call.
 */
NTSTATUS gb_open_driver_file(const char *name, ACCESS_MASK access, ULONG share,
				    ULONG options, ULONG disposition, ULONG attrs,
				    PVOID *file, PDEVICE_OBJECT *device)
{
	PDEVICE_OBJECT top = gb_dev_iface_lookup_device(name);
	NTSTATUS st;

	*file = NULL;
	*device = NULL;
	if (!top) {
		PDEVICE_OBJECT base = gb_host_reference_device(name);

		if (!base)
			return STATUS_OBJECT_NAME_NOT_FOUND;
		top = gb_host_reference_stack(base, false);
		gb_ob_dereference(base);
		if (!top)
			return STATUS_NO_SUCH_DEVICE;
	}
	st = gb_file_new_device(top, name, access, share, options, disposition, attrs, file);
	if (NT_SUCCESS(st))
		*device = top;
	gb_ob_dereference(top);
	return st;
}

/* Consume the private File on failure. Publish it only after the driver's
 * actual CREATE accepts the open, for both handle and pointer callers.
 */
NTSTATUS gb_create_driver_file(PDEVICE_OBJECT top, PVOID file, PIO_STATUS_BLOCK iosb)
{
	NTSTATUS st = gb_zw_driver_request(top, file, iosb, IRP_MJ_CREATE, 0, NULL, 0, NULL, 0);

	if (NT_SUCCESS(st))
		gb_file_device_opened(file);
	else
		gb_ob_dereference(file);
	return st;
}

/* A device that a driver made, by its name or by the link of one of its interfaces */
static NTSTATUS gb_zw_create_device_file(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES obj_attr, PIO_STATUS_BLOCK iosb,
					 ULONG file_attr, ULONG share_access, ULONG create_disp, ULONG create_opts)
{
	char nt_path[GLASSBONE_MAX_WIN_PATH];
	PDEVICE_OBJECT top;
	NTSTATUS st;
	PVOID fo;

	if (gb_utf16_to_ascii(obj_attr->ObjectName, nt_path, sizeof(nt_path)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	st = gb_open_driver_file(nt_path, access, share_access, create_opts, create_disp, file_attr, &fo, &top);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_create_driver_file(top, fo, iosb); /* which keeps the file only when it succeeds */
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(fo, access, obj_attr->Attributes, handle);
	if (!NT_SUCCESS(st))
		gb_nt_device_file_cleanup(fo);
	gb_ob_dereference(fo);
	return st;
}

NTSTATUS NTAPI nt_ZwCreateFile(PHANDLE file_handle, ACCESS_MASK desired_access, POBJECT_ATTRIBUTES obj_attr,
				      PIO_STATUS_BLOCK iosb, PLARGE_INTEGER alloc_size, ULONG file_attr, ULONG share_access,
				      ULONG create_disp, ULONG create_opts, PVOID ea_buf, ULONG ea_len)
{
	NTSTATUS st, device;

	(void)alloc_size;
	(void)ea_buf;
	(void)ea_len;
	if (!file_handle || !obj_attr || !obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	*file_handle = NULL;
	st = gb_file_create_kernel(file_handle, desired_access, obj_attr, iosb, file_attr, share_access, create_disp, create_opts);
	if (NT_SUCCESS(st) || st == STATUS_SHARING_VIOLATION || st == STATUS_DELETE_PENDING || st == STATUS_ACCESS_DENIED ||
	    st == STATUS_OBJECT_NAME_COLLISION)
		return st;
	device = gb_zw_create_device_file(file_handle, desired_access, obj_attr, iosb, file_attr, share_access, create_disp,
					  create_opts);
	if (device != STATUS_OBJECT_NAME_NOT_FOUND)
		return device;
	if (unlikely(gb_trace_nt || gb_trace_session)) {
		char name[128];

		gb_utf16_to_ascii(obj_attr->ObjectName, name, sizeof(name));
		pr_info("glassbone[file]: ZwCreateFile('%s') -> 0x%08x\n", name, (u32)st);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwReadFile(HANDLE file_handle, HANDLE event, PVOID apc_routine, PVOID apc_context,
				    PIO_STATUS_BLOCK iosb, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key)
{
	PDEVICE_OBJECT dobj;
	PVOID fo;
	NTSTATUS st;

	(void)key;
	if (!buffer && length > 0)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_handle, gb_io_file_object_type, &fo, NULL);
	if (!NT_SUCCESS(st))
		return st;
	dobj = gb_file_open_device(fo);
	st = dobj && gb_input_is_device(dobj) ?
		     gb_input_read_file(dobj, fo, event, apc_routine, apc_context, iosb, buffer, length, __builtin_return_address(0)) :
		     gb_file_read_kernel(file_handle, iosb, buffer, length, byte_offset);
	gb_ob_dereference(fo);
	return st;
}

static NTSTATUS NTAPI nt_ZwWriteFile(HANDLE file_handle, HANDLE event, PVOID apc_routine, PVOID apc_context,
				     PIO_STATUS_BLOCK iosb, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key)
{
	(void)event;
	(void)apc_routine;
	(void)apc_context;
	(void)key;
	if (!buffer && length > 0)
		return STATUS_INVALID_PARAMETER;
	return gb_file_write_kernel(file_handle, iosb, buffer, length, byte_offset);
}

static NTSTATUS NTAPI nt_ZwOpenFile(PHANDLE file_handle,
				    ACCESS_MASK desired_access,
				    POBJECT_ATTRIBUTES obj_attr,
				    PIO_STATUS_BLOCK iosb,
				    ULONG share_access,
				    ULONG open_opts)
{
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       NULL, 0, share_access, 1 /* FILE_OPEN */,
			       open_opts, NULL, 0);
}

static NTSTATUS NTAPI nt_ZwQueryInformationFile(HANDLE file_handle, PIO_STATUS_BLOCK iosb, PVOID file_info, ULONG length,
						ULONG info_class)
{
	return file_info ? gb_file_query_info_kernel(file_handle, iosb, file_info, length, info_class) : STATUS_INVALID_PARAMETER;
}

static NTSTATUS NTAPI nt_ZwCreateEvent(PHANDLE event_handle,
				       ACCESS_MASK desired_access,
				       POBJECT_ATTRIBUTES obj_attr,
				       ULONG event_type,
				       BOOLEAN initial_state)
{
	const UNICODE_STRING *name = (obj_attr && obj_attr->ObjectName &&
				      obj_attr->ObjectName->Length > 0) ?
				     obj_attr->ObjectName : NULL;
	ULONG attrs = obj_attr ? obj_attr->Attributes : 0;
	HANDLE root = obj_attr ? obj_attr->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!event_handle)
		return STATUS_INVALID_PARAMETER;
	*event_handle = NULL;
	if (!gb_ke_event_type)
		return STATUS_INSUFFICIENT_RESOURCES;

	st = gb_ob_create_object(gb_ke_event_type, name, attrs, root, sizeof(KEVENT), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_event((PKEVENT)obj, event_type, initial_state != 0);
	st = gb_ob_insert(obj, desired_access ? desired_access : 0x001F0003U,
			  0, NULL, event_handle);
	if (!NT_SUCCESS(st) && name && unlikely(gb_trace_nt)) {
		char nbuf[128];

		gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwCreateEvent('%s') failed: 0x%08x\n", nbuf, (u32)st);
	}
	return st;
}

#ifndef STATUS_VARIABLE_NOT_FOUND
#define STATUS_VARIABLE_NOT_FOUND       ((NTSTATUS)0xC0000100U)
#endif

typedef LONG                 *PLONG;

static NTSTATUS NTAPI nt_ZwManagePartition(HANDLE target, HANDLE src, ULONG info_class,
					   PVOID info, ULONG len)
{
	(void)target;
	(void)src;

	if (!info || len == 0)
		return STATUS_INVALID_PARAMETER;

	if (info_class == 0) {
		/*
		 * SystemMemoryPartitionInformation:
		 * MEMORY_PARTITION_CONFIGURATION_INFORMATION (0xF0 bytes on x64).
		 * dxgmms2.sys reads TotalNumberOfPages at +0x30 (shifted << 12) to
		 * size VIDMM_PARTITION->TotalPhysicalMemory and shared-RAM budgets,
		 * and PartitionId at +0xE8.
		 */
		struct sysinfo si;
		u64 total_pages, avail_pages, committed_pages, zero_pages, free_pages;
		u32 in_flags = 0, in_numa = 0, in_channel = 0;
		u8 *out = (u8 *)info;

		if (len < 0x50U)
			return STATUS_INFO_LENGTH_MISMATCH;

		in_flags = *(u32 *)(out + 0x00);
		in_numa = *(u32 *)(out + 0x04);
		in_channel = *(u32 *)(out + 0x08);

		si_meminfo(&si);
		total_pages = (u64)si.totalram;
		if (total_pages == 0)
			total_pages = (u64)totalram_pages();
		avail_pages = (u64)si_mem_available();
		if (avail_pages == 0)
			avail_pages = (u64)si.freeram;
		if (avail_pages > total_pages)
			avail_pages = total_pages;
		committed_pages = total_pages - avail_pages;
		zero_pages = avail_pages / 2ULL;
		free_pages = avail_pages - zero_pages;

		memset(out, 0, len);
		*(u32 *)(out + 0x00) = in_flags;
		*(u32 *)(out + 0x04) = in_numa;
		*(u32 *)(out + 0x08) = in_channel;
		*(u32 *)(out + 0x0C) = 1U;              /* NumberOfNumaNodes */
		*(u64 *)(out + 0x10) = avail_pages;     /* ResidentAvailablePages */
		*(u64 *)(out + 0x18) = committed_pages; /* CommittedPages */
		*(u64 *)(out + 0x20) = total_pages;     /* CommitLimit */
		*(u64 *)(out + 0x28) = committed_pages; /* PeakCommitment */
		*(u64 *)(out + 0x30) = total_pages;     /* TotalNumberOfPages */
		*(u64 *)(out + 0x38) = avail_pages;     /* AvailablePages */
		*(u64 *)(out + 0x40) = zero_pages;      /* ZeroPages */
		*(u64 *)(out + 0x48) = free_pages;      /* FreePages */
		if (len >= 0xE0U)
			*(u64 *)(out + 0xD8) = total_pages; /* MaximumCommitLimit */
		if (len >= 0xECU)
			*(u32 *)(out + 0xE8) = 0U;          /* PartitionId */
		return STATUS_SUCCESS;
	}

	memset(info, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwReadVirtualMemory(HANDLE proc_h,
					     PVOID base_addr,
					     PVOID buffer,
					     SIZE_T nbytes,
					     PSIZE_T nread)
{
	PVOID proc_obj = NULL;
	SIZE_T copied = 0;
	NTSTATUS st;

	if (!buffer || nbytes == 0)
		return STATUS_INVALID_PARAMETER;
	if (proc_h == (HANDLE)(uintptr_t)-1) {
		proc_obj = NULL; /* the calling process */
	} else {
		st = nt_ObReferenceObjectByHandle(proc_h, 0, NULL, KernelMode, &proc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = nt_MmCopyVirtualMemory((PEPROCESS)proc_obj, base_addr,
				    NULL, buffer,
				    nbytes, KernelMode, &copied);
	if (proc_h != (HANDLE)(uintptr_t)-1)
		nt_ObfDereferenceObject(proc_obj);
	if (nread)
		*nread = copied;
	return st;
}

static NTSTATUS NTAPI nt_ZwWriteVirtualMemory(HANDLE proc_h,
					      PVOID base_addr,
					      PVOID buffer,
					      SIZE_T nbytes,
					      PSIZE_T nwritten)
{
	PVOID proc_obj = NULL;
	SIZE_T copied = 0;
	NTSTATUS st;

	if (!buffer || nbytes == 0)
		return STATUS_INVALID_PARAMETER;
	if (proc_h == (HANDLE)(uintptr_t)-1) {
		proc_obj = NULL; /* the calling process */
	} else {
		st = nt_ObReferenceObjectByHandle(proc_h, 0, NULL, KernelMode, &proc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = nt_MmCopyVirtualMemory(NULL, buffer,
				    (PEPROCESS)proc_obj, base_addr,
				    nbytes, KernelMode, &copied);
	if (proc_h != (HANDLE)(uintptr_t)-1)
		nt_ObfDereferenceObject(proc_obj);
	if (nwritten)
		*nwritten = copied;
	return st;
}

static NTSTATUS NTAPI nt_ZwAllocateVirtualMemory(HANDLE proc_h,
						 PVOID *base_addr,
						 ULONG_PTR zero_bits,
						 PSIZE_T region_sz,
						 ULONG alloc_type,
						 ULONG protect)
{
	PEPROCESS target;
	NTSTATUS st = gb_vm_reference_process(proc_h, &target);

	if (NT_SUCCESS(st)) {
		if (target == gb_ps_system_process() && alloc_type == MEM_COMMIT && !zero_bits)
			st = gb_section_commit_system(base_addr, region_sz, protect);
		else
			st = gb_section_private_vm(target, base_addr, zero_bits, region_sz,
						   alloc_type, protect, false);
		gb_ps_dereference(target);
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: ZwAllocateVirtualMemory(system=%u fixed=%u kernel=%u size=%zu flags=%x prot=%x) -> %08x\n",
				    target && target == gb_ps_system_process(),
				    base_addr && *base_addr, base_addr && (unsigned long)*base_addr >= TASK_SIZE_MAX,
				    region_sz ? (size_t)*region_sz : 0, alloc_type, protect, (u32)st);
	gb_uac_restore_if_active();
	return st;
}

NTSTATUS gb_nt_zw_allocate_virtual_memory(HANDLE proc_h,
					  PVOID *base_addr,
					  ULONG_PTR zero_bits,
					  PSIZE_T region_sz,
					  ULONG alloc_type,
					  ULONG protect)
{
	return nt_ZwAllocateVirtualMemory(proc_h, base_addr, zero_bits,
					   region_sz, alloc_type, protect);
}

static NTSTATUS NTAPI nt_ZwFreeVirtualMemory(HANDLE proc_h,
					     PVOID *base_addr,
					     PSIZE_T region_sz,
					     ULONG free_type)
{
	PEPROCESS target;
	NTSTATUS st = gb_vm_reference_process(proc_h, &target);

	if (NT_SUCCESS(st)) {
		st = gb_section_private_vm(target, base_addr, 0, region_sz, free_type, 0, true);
		gb_ps_dereference(target);
	}
	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_ZwDeviceIoControlFile(HANDLE file_h, HANDLE ev, PVOID apc,
					       PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
					       ULONG ioctl_code, PVOID in_buf, ULONG in_len,
					       PVOID out_buf, ULONG out_len)
{
	PVOID fo = NULL;

	(void)apc;
	(void)apc_ctx;
	(void)gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &fo, NULL);
	if (fo) {
		PDEVICE_OBJECT top = gb_host_reference_stack(gb_file_open_device(fo), false);

		if (top) {
			PVOID user_ev = NULL;
			NTSTATUS st;

			if (ev && NT_SUCCESS(gb_ob_reference_by_handle(ev, gb_ke_event_type,
								       &user_ev, NULL)))
				gb_ke_reset_event((PKEVENT)user_ev);
			st = gb_zw_driver_request(top, fo, iosb, IRP_MJ_DEVICE_CONTROL,
						  ioctl_code, in_buf, in_len, out_buf, out_len);
			gb_ob_dereference(top);
			gb_ob_dereference(fo);
			if (user_ev) {
				gb_ke_set_event((PKEVENT)user_ev);
				gb_ob_dereference(user_ev);
			}
			return st;
		}
		gb_ob_dereference(fo);
	}

	if (iosb) {
		iosb->Status = STATUS_NOT_SUPPORTED;
		iosb->Information = 0;
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwCreateSection(PHANDLE sec_h, ACCESS_MASK access,
					 POBJECT_ATTRIBUTES obj_attr, PLARGE_INTEGER max_sz,
					 ULONG page_prot, ULONG alloc_attrs, HANDLE file_h)
{
	NTSTATUS st;

	st = gb_section_create_handle_kernel(sec_h, access, obj_attr, max_sz,
					     page_prot, alloc_attrs, file_h);
	if (unlikely(gb_trace_nt)) {
		char sname[128] = "";

		if (obj_attr && obj_attr->ObjectName)
			gb_utf16_to_ascii(obj_attr->ObjectName, sname, sizeof(sname));
		pr_info("glassbone[trace]: ZwCreateSection('%s', file_h=%px, attrs=0x%x) -> st=0x%x h=%px\n",
			sname, file_h, alloc_attrs, (u32)st, sec_h ? *sec_h : NULL);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenSection(PHANDLE sec_h, ACCESS_MASK access,
				       POBJECT_ATTRIBUTES obj_attr)
{
	return gb_section_open_handle_kernel(sec_h, access, obj_attr);
}

static NTSTATUS NTAPI nt_ZwMapViewOfSection(HANDLE sec_h, HANDLE proc_h, PVOID *base_addr,
					    ULONG_PTR zero_bits, SIZE_T commit_sz,
					    PLARGE_INTEGER sec_off, PSIZE_T view_sz,
					    ULONG inherit_disp, ULONG alloc_type, ULONG prot)
{
	PVOID obj = NULL;
	PEPROCESS target;
	NTSTATUS status;

	(void)commit_sz;
	(void)inherit_disp;
	(void)alloc_type;
	if (!base_addr || !view_sz)
		return STATUS_INVALID_PARAMETER;
	status = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &obj, NULL);
	if (!NT_SUCCESS(status))
		goto done;
	/* The section object owns the validated RVA layout for SEC_IMAGE.
	 * Neither a malformed image nor a stale process handle is a data view.
	 */
	status = gb_vm_reference_process(proc_h, &target);
	if (NT_SUCCESS(status)) {
		status = gb_section_map_process(obj, target, base_addr, zero_bits,
						 sec_off, view_sz, prot ? prot : NT_PAGE_READWRITE);
		if (NT_SUCCESS(status) && base_addr && view_sz)
			gb_trace_vmalloc_event("ZwMapViewOfSection", *base_addr, (u64)*view_sz,
					       0, __builtin_return_address(0));
		gb_ps_dereference(target);
	}
	gb_ob_dereference(obj);
done:
	if (unlikely(gb_trace_session && !NT_SUCCESS(status)))
		pr_info_ratelimited("glassbone[session]: ZwMapViewOfSection(fixed=%u size=%zu prot=%x) -> %08x\n",
				    !!*base_addr, (size_t)*view_sz, prot, (u32)status);
	gb_uac_restore_if_active();
	return status;
}

static NTSTATUS NTAPI nt_ZwUnmapViewOfSection(HANDLE proc_h, PVOID base_addr)
{
	PEPROCESS target;
	NTSTATUS status;

	if (!base_addr)
		return STATUS_INVALID_PARAMETER;
	status = gb_vm_reference_process(proc_h, &target);
	if (NT_SUCCESS(status)) {
		status = gb_section_unmap_process(target, base_addr);
		gb_ps_dereference(target);
	}
	gb_uac_restore_if_active();
	return status;
}

static NTSTATUS NTAPI nt_ZwQueryInformationToken(HANDLE token_h, ULONG info_class,
						 PVOID info, ULONG len, PULONG ret_len)
{
	NTSTATUS st = gb_se_query_token_kernel(token_h, info_class, info, len, ret_len);

	if (unlikely(gb_trace_session &&
		     ((!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL) ||
		      ((current->flags & PF_KTHREAD) && st != STATUS_BUFFER_TOO_SMALL))))
		pr_info("glassbone[se]: ZwQueryInformationToken(h=%px class=%u len=%u) -> 0x%08x\n",
			token_h, info_class, len, (u32)st);
	return st;
}

struct gb_sys_gdi_driver_info {
	UNICODE_STRING DriverName;
	PVOID          ImageAddress;
	PVOID          SectionPointer;
	PVOID          EntryPoint;
	PVOID          ExportSectionPointer;
	ULONG          ImageLength;
};

static NTSTATUS NTAPI nt_ZwSetSystemInformation(ULONG info_class, PVOID info, ULONG len)
{
	/* SystemThreadPriorityClientIdInformation (0x52 / 82):
	 * { HANDLE UniqueProcess; HANDLE UniqueThread; ULONG Priority; ULONG Pad; } (24 bytes on x64).
	 */
	if (info_class == 0x52U) {
		if (len != 24U)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!info)
			return STATUS_INVALID_PARAMETER;
		return STATUS_SUCCESS;
	}
	if (info_class == 0x83) { /* SystemEntropyInterruptTimingInformation */
		struct gb_entropy_timing timing;

		if (len != sizeof(timing))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!info || copy_from_kernel_nofault(&timing, info, sizeof(timing)))
			return STATUS_ACCESS_VIOLATION;
		return gb_host_register_entropy_timing(&timing);
	}
	/* SystemLoadGdiDriverInformation (0x1A) / SystemLoadGdiDriverInSystemSpace (0x36) */
	if (info_class == 0x1AU || info_class == 0x36U) {
		struct gb_sys_gdi_driver_info *gdi = info;
		char ascii[256];
		PVOID base = NULL, entry = NULL;
		u32 sz = 0;

		if (!gdi || len < 0x30U)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (gb_utf16_to_ascii(&gdi->DriverName, ascii, sizeof(ascii)) <= 0)
			return STATUS_INVALID_PARAMETER;
		if (!gb_host_find_loaded_image(ascii, &base, &sz, &entry)) {
			pr_info("glassbone: ZwSetSystemInformation(0x%x, '%s') -> NOT FOUND\n",
				info_class, ascii);
			return STATUS_OBJECT_NAME_NOT_FOUND;
		}
		gdi->ImageAddress = base;
		gdi->SectionPointer = base;
		gdi->EntryPoint = entry;
		{
			ULONG exp_sz = 0;
			gdi->ExportSectionPointer = nt_RtlImageDirectoryEntryToData(base, 1, 0,
										    &exp_sz);
		}
		if (len >= sizeof(*gdi))
			gdi->ImageLength = sz;
		pr_info("glassbone: ZwSetSystemInformation(0x%x, '%s') -> %px (entry=%px)\n",
			info_class, ascii, base, entry);
		return STATUS_SUCCESS;
	}
	pr_info_ratelimited("glassbone: unimplemented ZwSetSystemInformation class=%u len=%u\n", info_class, len);
	return STATUS_INVALID_INFO_CLASS;
}

static NTSTATUS NTAPI nt_ZwDelayExecution(BOOLEAN alertable, PLARGE_INTEGER interval)
{
	return nt_KeDelayExecutionThread(KernelMode, alertable, interval);
}

static NTSTATUS NTAPI nt_ZwYieldExecution(void)
{
	cond_resched();
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryWnfStateData(const u64 *state_name, const void *type_id,
					     const void *explicit_scope, u32 *change_stamp,
					     void *buf, u32 *buf_size)
{
	(void)type_id;
	return gb_wnf_query_kernel(state_name, (u64)(uintptr_t)explicit_scope,
				   change_stamp, buf, buf_size);
}

static NTSTATUS NTAPI nt_ZwSetEvent(HANDLE ev_h, PLONG prev_state)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(ev_h, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	{
		LONG prev = nt_KeSetEvent((PKEVENT)obj, 0, 0);

		if (prev_state)
			*prev_state = prev;
	}
	nt_ObfDereferenceObject(obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwResetEvent(HANDLE ev_h, PLONG prev_state)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(ev_h, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	{
		LONG prev = nt_KeResetEvent((PKEVENT)obj);

		if (prev_state)
			*prev_state = prev;
	}
	nt_ObfDereferenceObject(obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwClearEvent(HANDLE ev_h)
{
	return nt_ZwResetEvent(ev_h, NULL);
}

static NTSTATUS NTAPI nt_ZwOpenEvent(PHANDLE ev_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!ev_h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*ev_h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_event_type, &obj);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_nt)) {
			char nbuf[128];

			gb_utf16_to_ascii(oa->ObjectName, nbuf, sizeof(nbuf));
			pr_info("glassbone[trace]: ZwOpenEvent('%s', root=%px) failed: 0x%08x\n",
				nbuf, oa->RootDirectory, (u32)st);
		}
		return st;
	}
	st = gb_ob_create_handle(obj, access ? access : 0x001F0003U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, ev_h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwFlushInstructionCache(HANDLE proc_h, PVOID base, SIZE_T len)
{
	(void)proc_h;
	(void)base;
	(void)len;
	return STATUS_SUCCESS;
}

static u8 gb_power_display_off;

static void gb_pdc_po_cb_dump_ptr(unsigned int idx, const char *label, u64 ptr)
{
	u32 d[16] = { };
	char txt[65];
	unsigned int j;

	if (!ptr || !gb_is_kernel_va((unsigned long)ptr))
		return;
	if (copy_from_kernel_nofault(d, (const void *)(uintptr_t)ptr, sizeof(d)))
		return;
	for (j = 0; j < 64; j++) {
		u8 b = ((const u8 *)d)[j];

		txt[j] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
	}
	txt[64] = '\0';
	pr_info("glassbone[pdc-cb]: slot=%u %s(0x%llx)=%08x %08x %08x %08x %08x %08x %08x %08x | %08x %08x %08x %08x %08x %08x %08x %08x '%s'\n",
		idx, label, ptr,
		d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
		d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15], txt);
}

/*
 * Session trace: pdc.sys hands the Po PDC callbacks pointers into its own
 * image (e.g. slot 12 a0, a 1-byte global). Remember those image-resident
 * arguments so later trace points (the \PdcPort connection reject, PDC
 * invocations) can show whether that pdc.sys state ever changes.
 */
#define GB_PDC_WATCH_MAX   8U

#define GB_PDC_WATCH_BYTES 16U

#define GB_PDC_PORT_MESSAGE_LEN 0x28U  /* x64 PORT_MESSAGE header */

#define GB_PDC_INV_BODY_MAX     0x400U /* bounded copy of an invocation message body */

#define GB_PDC_CB_ARGS     6U /* a4/a5 are the caller's stack slots, maybe unused */

/* POWER_INFORMATION_LEVEL PowerInformationInternal and the
 * POWER_INFORMATION_LEVEL_INTERNAL sub-levels used below (phnt ntpoapi.h). */
#define GB_PWR_INFORMATION_INTERNAL          87U

#define GB_PWR_INT_REAPPLY_BRIGHTNESS        0x02U

#define GB_PWR_INT_SLEEPSTUDY_HELPER_BLOCK   0x3fU

#define GB_PWR_INT_PDC_AGENT_SESSION_QUERY   0x61U

struct gb_pdc_watch {
	u64 ptr;
	u8 slot;
	u8 arg;
};

static struct gb_pdc_watch gb_pdc_watches[GB_PDC_WATCH_MAX];

static unsigned int gb_pdc_watch_count;

static DEFINE_SPINLOCK(gb_pdc_watch_lock);

static void gb_pdc_watch_add(unsigned int idx, unsigned int arg, u64 ptr)
{
	unsigned long flags;
	unsigned int i;

	if (!ptr || !gb_is_kernel_va((unsigned long)ptr) ||
	    !gb_host_find_image_base_for_ptr((PVOID)(uintptr_t)ptr))
		return;
	spin_lock_irqsave(&gb_pdc_watch_lock, flags);
	for (i = 0; i < gb_pdc_watch_count; i++) {
		if (gb_pdc_watches[i].ptr == ptr)
			break;
	}
	if (i == gb_pdc_watch_count && i < GB_PDC_WATCH_MAX) {
		gb_pdc_watches[i].ptr = ptr;
		gb_pdc_watches[i].slot = (u8)idx;
		gb_pdc_watches[i].arg = (u8)arg;
		gb_pdc_watch_count++;
	}
	spin_unlock_irqrestore(&gb_pdc_watch_lock, flags);
}

void gb_pdc_trace_watch(const char *tag)
{
	struct gb_pdc_watch w[GB_PDC_WATCH_MAX];
	unsigned long flags;
	unsigned int n, i;

	spin_lock_irqsave(&gb_pdc_watch_lock, flags);
	n = gb_pdc_watch_count;
	memcpy(w, gb_pdc_watches, sizeof(w));
	spin_unlock_irqrestore(&gb_pdc_watch_lock, flags);
	if (!n) {
		pr_info("glassbone[pdc-cb]: watch@%s: no image-resident callback arguments\n", tag);
		return;
	}
	for (i = 0; i < n; i++) {
		u8 b[GB_PDC_WATCH_BYTES] = { };
		char mod[32] = "?";
		unsigned long rva = 0;

		(void)gb_host_describe_ptr((PVOID)(uintptr_t)w[i].ptr, mod, sizeof(mod), &rva);
		if (copy_from_kernel_nofault(b, (const void *)(uintptr_t)w[i].ptr, sizeof(b))) {
			pr_info("glassbone[pdc-cb]: watch@%s slot=%u a%u=%s+0x%lx unreadable\n",
				tag, w[i].slot, w[i].arg, mod, rva);
			continue;
		}
		pr_info("glassbone[pdc-cb]: watch@%s slot=%u a%u=%s+0x%lx = %*ph\n",
			tag, w[i].slot, w[i].arg, mod, rva, (int)sizeof(b), b);
	}
}

static void gb_pdc_po_cb_trace(unsigned int idx, u64 a0, u64 a1, u64 a2, u64 a3,
			       u64 a4, u64 a5)
{
	u64 args[GB_PDC_CB_ARGS] = { a0, a1, a2, a3, a4, a5 };
	unsigned int i;

	pr_info("glassbone[pdc-cb]: slot=%u comm=%s pid=%d a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx stk4=0x%llx stk5=0x%llx\n",
		idx, current->comm, task_pid_vnr(current), a0, a1, a2, a3, a4, a5);
	for (i = 0; i < GB_PDC_CB_ARGS; i++)
		gb_pdc_watch_add(idx, i, args[i]);
	for (i = 0; i < 4; i++) {
		u32 d[8] = { };

		if (args[i] && gb_is_kernel_va((unsigned long)args[i]) &&
		    !copy_from_kernel_nofault(d, (const void *)(uintptr_t)args[i], sizeof(d))) {
			pr_info("glassbone[pdc-cb]: slot=%u *a%u=%08x %08x %08x %08x %08x %08x %08x %08x\n",
				idx, i, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
		}
	}
	if (idx == 1U || idx == 17U) {
		if (a3 && gb_is_kernel_va((unsigned long)a3)) {
			gb_pdc_po_cb_dump_ptr(idx, "a3+00", a3);
			gb_pdc_po_cb_dump_ptr(idx, "a3+40", a3 + 64);
		}
	}
	if (idx == 12U) {
		u64 p = 0;

		if (a1 && gb_is_kernel_va((unsigned long)a1) &&
		    !copy_from_kernel_nofault(&p, (const void *)(uintptr_t)a1, sizeof(p)))
			gb_pdc_po_cb_dump_ptr(idx, "**a1", p);
		if (a3 && gb_is_kernel_va((unsigned long)a3) &&
		    !copy_from_kernel_nofault(&p, (const void *)(uintptr_t)(a3 + 16), sizeof(p)))
			gb_pdc_po_cb_dump_ptr(idx, "*(a3+16)", p);
	}
}

#define GB_PDC_CB_DECL(idx) \
static NTSTATUS NTAPI gb_pdc_po_cb_##idx(u64 a0, u64 a1, u64 a2, u64 a3, \
					   u64 a4, u64 a5) \
{ \
	if (unlikely(gb_trace_session || gb_trace_nt)) \
		gb_pdc_po_cb_trace((unsigned int)(idx), a0, a1, a2, a3, a4, a5); \
	return STATUS_SUCCESS; \
}

GB_PDC_CB_DECL(0)  GB_PDC_CB_DECL(1)  GB_PDC_CB_DECL(2)  GB_PDC_CB_DECL(3)
GB_PDC_CB_DECL(4)  GB_PDC_CB_DECL(5)  GB_PDC_CB_DECL(6)  GB_PDC_CB_DECL(7)
GB_PDC_CB_DECL(8)  GB_PDC_CB_DECL(9)  GB_PDC_CB_DECL(10) GB_PDC_CB_DECL(11)
GB_PDC_CB_DECL(12) GB_PDC_CB_DECL(13) GB_PDC_CB_DECL(14) GB_PDC_CB_DECL(15)
GB_PDC_CB_DECL(16) GB_PDC_CB_DECL(17) GB_PDC_CB_DECL(18) GB_PDC_CB_DECL(19)
GB_PDC_CB_DECL(20)

static void * const gb_pdc_po_callbacks[21] = {
	(void *)gb_pdc_po_cb_0,  (void *)gb_pdc_po_cb_1,  (void *)gb_pdc_po_cb_2,
	(void *)gb_pdc_po_cb_3,  (void *)gb_pdc_po_cb_4,  (void *)gb_pdc_po_cb_5,
	(void *)gb_pdc_po_cb_6,  (void *)gb_pdc_po_cb_7,  (void *)gb_pdc_po_cb_8,
	(void *)gb_pdc_po_cb_9,  (void *)gb_pdc_po_cb_10, (void *)gb_pdc_po_cb_11,
	(void *)gb_pdc_po_cb_12, (void *)gb_pdc_po_cb_13, (void *)gb_pdc_po_cb_14,
	(void *)gb_pdc_po_cb_15, (void *)gb_pdc_po_cb_16, (void *)gb_pdc_po_cb_17,
	(void *)gb_pdc_po_cb_18, (void *)gb_pdc_po_cb_19, (void *)gb_pdc_po_cb_20,
};

static NTSTATUS NTAPI nt_ZwPowerInformation(ULONG level, PVOID in_buf, ULONG in_len,
					    PVOID out_buf, ULONG out_len)
{
	if (unlikely(gb_trace_session)) {
		u32 w0 = (in_buf && in_len >= 4) ? *(const u32 *)in_buf : 0;
		u32 w1 = (in_buf && in_len >= 8) ? *((const u32 *)in_buf + 1) : 0;

		pr_info_ratelimited("glassbone[pwr]: ZwPowerInformation(level=%u comm=%s pid=%d in=%u out=%u w0=0x%x w1=0x%x)\n",
			level, current->comm, task_pid_vnr(current), in_len, out_len, w0, w1);
	}
	if (out_buf && out_len > 0)
		memset(out_buf, 0, out_len);
	/*
	 * POWER_INFORMATION_LEVEL 4 (SystemPowerCapabilities):
	 * Match Win11 SDK SYSTEM_POWER_CAPABILITIES (76 bytes, S3 desktop, AoAc=0).
	 */
	if (level == 4) {
		u8 *cap = out_buf;
		u32 rtc_wake = 4U, min_wake = 4U, low_lat = 1U;

		if (!out_buf || out_len < 76U)
			return STATUS_BUFFER_TOO_SMALL;
		cap[0] = 1; /* PowerButtonPresent */
		cap[1] = 1; /* SleepButtonPresent */
		cap[5] = 1; /* SystemS3 */
		cap[7] = 1; /* SystemS5 */
		cap[9] = 1; /* FullWake */
		memcpy(cap + 64, &rtc_wake, sizeof(rtc_wake));
		memcpy(cap + 68, &min_wake, sizeof(min_wake));
		memcpy(cap + 72, &low_lat, sizeof(low_lat));
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 5 (SystemBatteryState): AcOnLine = 1.
	 */
	if (level == 5) {
		if (!out_buf || out_len < 32U)
			return STATUS_BUFFER_TOO_SMALL;
		((u8 *)out_buf)[0] = 1;
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 29 (SystemVideoState):
	 * Returns MONITOR_DISPLAY_STATE (1 = PowerMonitorOn).
	 */
	if (level == 29) {
		if (!out_buf || out_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out_buf = 1U; /* PowerMonitorOn */
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 75 (PlatformRole): PlatformRoleDesktop = 1.
	 */
	if (level == 75) {
		if (!out_buf || out_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out_buf = 1U;
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 62 (SessionConnectNotification):
	 * Trace full payload for PDC / session diagnostics.
	 */
	if (level == 62) {
		if (unlikely(gb_trace_session && in_buf && in_len > 0)) {
			static atomic_t l62_logs = ATOMIC_INIT(0);
			u32 w[10] = { };
			size_t cp = min_t(size_t, in_len, sizeof(w));

			memcpy(w, in_buf, cp);
			if (atomic_inc_return(&l62_logs) <= 20)
				pr_info("glassbone[pwr]: ZwPowerInformation(62) comm=%s pid=%d in=%u out=%u w=%08x %08x %08x %08x %08x %08x %08x %08x %08x %08x\n",
					current->comm, task_pid_vnr(current), in_len, out_len,
					w[0], w[1], w[2], w[3], w[4],
					w[5], w[6], w[7], w[8], w[9]);
		}
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 67 (0x43, PdcInvocation):
	 * pdc.sys registers its PDC_INVOCATION table (Operation == 0) and receives
	 * the kernel Power Manager's PDC_INVOCATION_CALLBACKS table (up to 21
	 * NTAPI function pointers in out_buf).
	 */
	if (level == 67) {
		u32 op = (in_buf && in_len >= sizeof(u32)) ? *(const u32 *)in_buf : 0;

		if (unlikely((gb_trace_session || gb_trace_nt) && in_buf && in_len >= 72)) {
			const u64 *q = (const u64 *)in_buf;
			size_t nq = in_len / sizeof(u64);

			pr_info("glassbone[pwr]: PdcInvocation op=%u in=%u out=%u q1=%llx q2=%llx q3=%llx q4=%llx q5=%llx q6=%llx q7=%llx q8=%llx\n",
				op, in_len, out_len, q[1], q[2], q[3], q[4],
				q[5], q[6], q[7], q[8]);
			if (nq >= 28) {
				PVOID pdc_base = gb_host_find_image_base_for_ptr((PVOID)(uintptr_t)q[1]);

				pr_info("glassbone[pwr]: PdcInvocation op=%u q9..18=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
					op, q[9], q[10], q[11], q[12], q[13],
					q[14], q[15], q[16], q[17], q[18]);
				pr_info("glassbone[pwr]: PdcInvocation op=%u q19..27=%llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
					op, q[19], q[20], q[21], q[22], q[23],
					q[24], q[25], q[26], q[27]);
				if (op == 0 && pdc_base) {
					u64 b = (u64)(uintptr_t)pdc_base;

					pr_info("glassbone[pwr]: PdcInvocation base=%px rva1..14=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
						pdc_base,
						q[1] > b ? q[1] - b : 0ULL, q[2] > b ? q[2] - b : 0ULL,
						q[3] > b ? q[3] - b : 0ULL, q[4] > b ? q[4] - b : 0ULL,
						q[5] > b ? q[5] - b : 0ULL, q[6] > b ? q[6] - b : 0ULL,
						q[7] > b ? q[7] - b : 0ULL, q[8] > b ? q[8] - b : 0ULL,
						q[9] > b ? q[9] - b : 0ULL, q[10] > b ? q[10] - b : 0ULL,
						q[11] > b ? q[11] - b : 0ULL, q[12] > b ? q[12] - b : 0ULL,
						q[13] > b ? q[13] - b : 0ULL, q[14] > b ? q[14] - b : 0ULL);
					pr_info("glassbone[pwr]: PdcInvocation base=%px rva15..27=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
						pdc_base,
						q[15] > b ? q[15] - b : 0ULL, q[16] > b ? q[16] - b : 0ULL,
						q[17] > b ? q[17] - b : 0ULL, q[18] > b ? q[18] - b : 0ULL,
						q[19] > b ? q[19] - b : 0ULL, q[20] > b ? q[20] - b : 0ULL,
						q[21] > b ? q[21] - b : 0ULL, q[22] > b ? q[22] - b : 0ULL,
						q[23] > b ? q[23] - b : 0ULL, q[24] > b ? q[24] - b : 0ULL,
						q[25] > b ? q[25] - b : 0ULL, q[26] > b ? q[26] - b : 0ULL,
						q[27] > b ? q[27] - b : 0ULL);
				}
			}
			if (op != 0) {
				size_t i;

				for (i = 1; i <= 4 && i < nq; i++) {
					u32 d[8] = { };

					if (q[i] && gb_is_kernel_va((unsigned long)q[i]) &&
					    !copy_from_kernel_nofault(d, (const void *)(uintptr_t)q[i], sizeof(d))) {
						pr_info("glassbone[pwr]: PdcInvocation op=%u *q%zu=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, i, d[0], d[1], d[2], d[3],
							d[4], d[5], d[6], d[7]);
					}
				}
				if (q[1] && gb_is_kernel_va((unsigned long)q[1])) {
					u32 p1[24] = { };
					u16 body_len = 0;
					u8 *body = kmalloc(GB_PDC_INV_BODY_MAX, GFP_KERNEL);

					/* Whole PORT_MESSAGE body, comparable with the
					 * kconnreq dump of a \PdcPort client. */
					if (body && !copy_from_kernel_nofault(&body_len, (const void *)(uintptr_t)q[1],
									      sizeof(body_len))) {
						size_t n = min_t(size_t, body_len, GB_PDC_INV_BODY_MAX);

						if (!copy_from_kernel_nofault(body, (const u8 *)(uintptr_t)q[1] +
									      GB_PDC_PORT_MESSAGE_LEN, n))
							gb_alpc_trace_nonzero("pdcinv-q1", op, body, n);
					}
					kfree(body);
					gb_pdc_trace_watch("pdcinv");
					if (!copy_from_kernel_nofault(p1, (const u8 *)(uintptr_t)q[1] + 0x28, sizeof(p1))) {
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+28=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[0], p1[1], p1[2], p1[3], p1[4], p1[5], p1[6], p1[7]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+48=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[8], p1[9], p1[10], p1[11], p1[12], p1[13], p1[14], p1[15]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+68=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[16], p1[17], p1[18], p1[19], p1[20], p1[21], p1[22], p1[23]);
					}
				}
				if (q[2] && gb_is_kernel_va((unsigned long)q[2])) {
					u8 raw[128] = { };
					char asc[129];
					const u32 *p2 = (const u32 *)raw;

					if (!copy_from_kernel_nofault(raw, (const void *)(uintptr_t)q[2], sizeof(raw))) {
						size_t k;

						for (k = 0; k < 128; k++)
							asc[k] = (raw[k] >= 0x20 && raw[k] <= 0x7E) ? (char)raw[k] : '.';
						asc[128] = '\0';
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+00=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[0], p2[1], p2[2], p2[3], p2[4], p2[5], p2[6], p2[7]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+20=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[8], p2[9], p2[10], p2[11], p2[12], p2[13], p2[14], p2[15]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+40=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[16], p2[17], p2[18], p2[19], p2[20], p2[21], p2[22], p2[23]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+60=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[24], p2[25], p2[26], p2[27], p2[28], p2[29], p2[30], p2[31]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2_asc='%s'\n", op, asc);
					}
				}
			}
		}
		if (op == 0 && out_buf && out_len >= sizeof(u64)) {
			size_t n = min_t(size_t, out_len / sizeof(u64),
					 ARRAY_SIZE(gb_pdc_po_callbacks));
			size_t i;

			for (i = 0; i < n; i++)
				((u64 *)out_buf)[i] = (u64)(uintptr_t)gb_pdc_po_callbacks[i];
		}
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 87 (0x57, PowerInformationInternal). The input
	 * starts with POWER_INFORMATION_INTERNAL_HEADER { InternalType; Version; }
	 * (8 bytes); InternalType is a POWER_INFORMATION_LEVEL_INTERNAL value
	 * (public phnt ntpoapi.h numbering). Handled sub-levels:
	 * - ReapplyBrightnessSettings (0x02): no output, a pure notification.
	 * - PdcAgentSessionQuery (0x61): out BOOLEAN, FALSE (out_buf is zeroed).
	 * Everything else reports STATUS_NOT_SUPPORTED instead of fabricating
	 * output. Notably QuerySleepStudyHelperRoutineBlock (0x3f, issued by
	 * pdc.sys DriverEntry with in=8/out=8) returns
	 * POWER_INTERNAL_QUERY_SLEEPSTUDY_HELPER_ROUTINE_BLOCK_OUTPUT
	 * { PVOID HelperRoutineBlock; }: a pointer to an ntoskrnl SleepStudy
	 * routine table whose layout is not public, so a NULL or invented table
	 * would be a guess. pdc.sys tolerates the failure (it goes on to register
	 * with PdcInvocation and create \PdcPort).
	 */
	if (level == GB_PWR_INFORMATION_INTERNAL) {
		u32 w[4] = { };
		u32 sub;
		NTSTATUS st = STATUS_NOT_SUPPORTED;

		if (in_buf && in_len > 0)
			memcpy(w, in_buf, min_t(size_t, in_len, sizeof(w)));
		sub = w[0];
		if ((sub == GB_PWR_INT_REAPPLY_BRIGHTNESS && out_len == 0U) ||
		    (sub == GB_PWR_INT_PDC_AGENT_SESSION_QUERY &&
		     out_len == sizeof(BOOLEAN)))
			st = STATUS_SUCCESS;
		if (unlikely(gb_trace_session))
			pr_info("glassbone[pwr]: ZwPowerInformation(level=87 comm=%s pid=%d sub=0x%x%s in=%u out=%u w=%08x %08x %08x %08x) -> 0x%08x\n",
				current->comm, task_pid_vnr(current), sub,
				sub == GB_PWR_INT_SLEEPSTUDY_HELPER_BLOCK ?
				" QuerySleepStudyHelperRoutineBlock" : "",
				in_len, out_len, w[0], w[1], w[2], w[3], (u32)st);
		else if (!NT_SUCCESS(st))
			pr_info_ratelimited("glassbone: ZwPowerInformation(level=87 sub=0x%x in=%u out=%u) -> 0x%08x\n",
					    sub, in_len, out_len, (u32)st);
		return st;
	}
	/*
	 * POWER_INFORMATION_LEVEL 41 (0x29, Win32kPowerInitialize / SessionPowerInit):
	 * win32kbase.sys expects a 0x40-byte output block whose +0x08 qword is a
	 * PBOOLEAN indicating whether the session display is powered off, and +0x18
	 * dword is the power source (1 = AC).
	 */
	if (level == 41 && out_buf) {
		if (out_len >= 16)
			*(u64 *)((u8 *)out_buf + 8) = (u64)(uintptr_t)&gb_power_display_off;
		if (out_len >= 0x1c)
			*(u32 *)((u8 *)out_buf + 0x18) = 1;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info)
{
	NTSTATUS st = gb_file_query_attributes_kernel(oa, info, false);

	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryFullAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info)
{
	NTSTATUS st = gb_file_query_attributes_kernel(oa, info, true);

	gb_uac_restore_if_active();
	return st;
}

/* A question about a file that needs no handle */
static NTSTATUS NTAPI nt_ZwQueryInformationByName(POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK iosb, PVOID info,
						  ULONG len, ULONG info_class)
{
	IO_STATUS_BLOCK opened = {};
	HANDLE h = NULL;
	NTSTATUS st = nt_ZwCreateFile(&h, GB_READ_ATTRIBUTES, oa, &opened, NULL, 0, GB_SHARE_ALL,
				      GB_DISPOSITION_OPEN, GB_OPEN_REPARSE_POINT, NULL, 0);

	if (!NT_SUCCESS(st))
		return st;
	st = nt_ZwQueryInformationFile(h, iosb, info, len, info_class);
	nt_ZwClose(h);
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateNamedPipeFile(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					       PIO_STATUS_BLOCK iosb, ULONG share, ULONG disp,
					       ULONG opts, ULONG ptype, ULONG rmode, ULONG cmode,
					       ULONG max_inst, ULONG in_q, ULONG out_q,
					       PLARGE_INTEGER timeout)
{
	(void)access;
	(void)oa;
	(void)share;
	(void)disp;
	(void)opts;
	(void)ptype;
	(void)rmode;
	(void)cmode;
	(void)max_inst;
	(void)in_q;
	(void)out_q;
	(void)timeout;
	if (h)
		*h = NULL;
	if (iosb)
		iosb->Status = STATUS_NOT_SUPPORTED;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwCreateMutant(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					BOOLEAN initial_owner)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = (oa ? oa->Attributes : 0) | GB_OBJ_KERNEL_HANDLE;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	if (!gb_ke_mutant_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_mutant_type, name, attrs, root, sizeof(KMUTANT), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_mutant((PKMUTANT)obj, initial_owner != 0);
	return gb_ob_insert(obj, access ? access : 0x001F0001U, 0, NULL, h);
}

static NTSTATUS NTAPI nt_ZwOpenMutant(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_mutant_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x001F0001U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwReleaseMutant(HANDLE h, PLONG prev_cnt)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(h, 0, gb_ke_mutant_type, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ke_release_mutant((PKMUTANT)obj, false, prev_cnt);
	nt_ObfDereferenceObject(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateSemaphore(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					   LONG init_cnt, LONG max_cnt)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = oa ? oa->Attributes : 0;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || max_cnt <= 0 || init_cnt < 0 || init_cnt > max_cnt)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	if (!gb_ke_semaphore_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_semaphore_type, name, attrs, root, sizeof(KSEMAPHORE), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_semaphore((PKSEMAPHORE)obj, init_cnt, max_cnt);
	return gb_ob_insert(obj, access ? access : 0x001F0003U, 0, NULL, h);
}

static NTSTATUS NTAPI nt_ZwOpenSemaphore(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_semaphore_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x001F0003U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwReleaseSemaphore(HANDLE h, LONG rel_cnt, PLONG prev_cnt)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(h, 0, gb_ke_semaphore_type, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ke_release_semaphore((PKSEMAPHORE)obj, rel_cnt, prev_cnt);
	nt_ObfDereferenceObject(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwAllocateLocallyUniqueId(PLUID luid)
{
	u64 id;

	if (!luid)
		return STATUS_ACCESS_VIOLATION;
	id = gb_se_alloc_luid();
	luid->LowPart = (ULONG)id;
	luid->HighPart = (LONG)(id >> 32);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwPrivilegeCheck(HANDLE tok, PVOID req_privs, PBOOLEAN res)
{
	struct gb_se_subject_context ctx;
	PVOID tok_obj;
	u8 *p = req_privs;
	u32 count = 0, control = 0, matched = 0, i;
	u64 luid0 = 0;

	if (!res || !p)
		return STATUS_INVALID_PARAMETER;
	*res = 0;
	tok_obj = gb_se_ref_kernel_token_handle(tok);
	if (!tok_obj)
		return STATUS_INVALID_HANDLE;
	memset(&ctx, 0, sizeof(ctx));
	ctx.primary_token = tok_obj;

	count = *(const u32 *)p;
	control = *(const u32 *)(p + 4);
	if (count > 64U) {
		gb_ob_dereference(tok_obj);
		return STATUS_INVALID_PARAMETER;
	}
	if (count == 0) {
		*res = 1;
	} else {
		luid0 = *(const u64 *)(p + 8);
		/* Per WDK NtPrivilegeCheck, mark matched entries with SE_PRIVILEGE_USED_FOR_ACCESS. */
		for (i = 0; i < count; i++) {
			struct {
				u32 count;
				u32 control;
				u64 luid;
				u32 attrs;
			} __packed one;
			u8 *ent = p + 8U + (size_t)i * 12U;
			u32 attrs;

			one.count = 1;
			one.control = 1;
			memcpy(&one.luid, ent, sizeof(one.luid));
			memcpy(&attrs, ent + 8, sizeof(attrs));
			one.attrs = attrs;
			if (gb_se_privilege_check_kernel(&one, &ctx, UserMode)) {
				attrs |= 0x80000000U; /* SE_PRIVILEGE_USED_FOR_ACCESS */
				matched++;
			} else {
				attrs &= ~0x80000000U;
			}
			memcpy(ent + 8, &attrs, sizeof(attrs));
		}
		*res = (control & 1U) ? (matched == count ? 1 : 0) : (matched > 0 ? 1 : 0);
	}
	if (unlikely(gb_trace_session && (!(*res) || (current->flags & PF_KTHREAD))))
		pr_info("glassbone[se]: ZwPrivilegeCheck(tok=%px cnt=%u ctrl=%u luid0=%llu) -> res=%u\n",
			tok, count, control, (unsigned long long)luid0, (u32)*res);
	gb_ob_dereference(tok_obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSystemDebugControl(ULONG cmd, PVOID in_buf, ULONG in_len,
					      PVOID out_buf, ULONG out_len, PULONG ret_len)
{
	(void)cmd;
	(void)in_buf;
	(void)in_len;
	(void)out_buf;
	(void)out_len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwQuerySystemInformationEx(ULONG info_class, PVOID in_buf, ULONG in_len,
						    PVOID sys_info, ULONG sys_len, PULONG ret_len)
{
	if (gb_topology_class_ex(info_class))
		return gb_topology_query_ex(info_class, true, in_buf, in_len,
					    sys_info, sys_len, ret_len);
	return nt_ZwQuerySystemInformation(info_class, sys_info, sys_len, ret_len);
}

static NTSTATUS NTAPI nt_ZwLoadDriver(PUNICODE_STRING drv_svc_name)
{
	char path_a[256];
	const char *leaf;
	NTSTATUS st;

	if (!drv_svc_name || gb_utf16_to_ascii(drv_svc_name, path_a, sizeof(path_a)) <= 0)
		return STATUS_INVALID_PARAMETER;
	leaf = strrchr(path_a, '\\');
	/* Drivers that were mapped to be started at run time do not need the registry. */
	st = gb_host_init_driver_by_name(leaf ? leaf + 1 : path_a, drv_svc_name);
	return st == STATUS_OBJECT_NAME_NOT_FOUND ? gb_load_driver(drv_svc_name) : st;
}

static NTSTATUS NTAPI nt_ZwUnloadDriver(PUNICODE_STRING drv_svc_name)
{
	(void)drv_svc_name;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwQuerySystemEnvironmentValue(PUNICODE_STRING var_name, WCHAR *val_buf,
						       USHORT len, PUSHORT ret_len)
{
	(void)var_name;
	(void)val_buf;
	(void)len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_VARIABLE_NOT_FOUND;
}

static NTSTATUS NTAPI nt_ZwCreateSectionEx(PHANDLE sec_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					   PLARGE_INTEGER max_sz, ULONG page_prot, ULONG alloc_attrs,
					   HANDLE file_h, PVOID ext_params, ULONG ext_cnt)
{
	(void)ext_params;
	(void)ext_cnt;
	return nt_ZwCreateSection(sec_h, access, oa, max_sz, page_prot, alloc_attrs, file_h);
}

static NTSTATUS NTAPI nt_ZwQueryBootOptions(PVOID opts, PULONG len)
{
	(void)opts;
	if (len)
		*len = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwShutdownSystem(ULONG action)
{
	(void)action;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwDisplayString(PUNICODE_STRING str)
{
	char tmp[128];

	if (str && gb_utf16_to_ascii(str, tmp, sizeof(tmp)) > 0)
		pr_info("glassbone[nt]: ZwDisplayString: %s\n", tmp);
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "ZwQuerySystemInformation", (void *)nt_ZwQuerySystemInformation },
	{ "ZwQueryVirtualMemory", (void *)nt_ZwQueryVirtualMemory },
	{ "ZwCreateFile", (void *)nt_ZwCreateFile },
	{ "ZwReadFile", (void *)nt_ZwReadFile },
	{ "ZwWriteFile", (void *)nt_ZwWriteFile },
	{ "ZwOpenFile", (void *)nt_ZwOpenFile },
	{ "ZwQueryInformationFile", (void *)nt_ZwQueryInformationFile },
	{ "ZwCreateEvent", (void *)nt_ZwCreateEvent },
	{ "ZwManagePartition", (void *)nt_ZwManagePartition },
	{ "NtQuerySystemInformation", (void *)nt_ZwQuerySystemInformation },
	{ "NtQueryVirtualMemory", (void *)nt_ZwQueryVirtualMemory },
	{ "ZwReadVirtualMemory", (void *)nt_ZwReadVirtualMemory },
	{ "NtReadVirtualMemory", (void *)nt_ZwReadVirtualMemory },
	{ "ZwWriteVirtualMemory", (void *)nt_ZwWriteVirtualMemory },
	{ "NtWriteVirtualMemory", (void *)nt_ZwWriteVirtualMemory },
	{ "ZwAllocateVirtualMemory", (void *)nt_ZwAllocateVirtualMemory },
	{ "NtAllocateVirtualMemory", (void *)nt_ZwAllocateVirtualMemory },
	{ "ZwFreeVirtualMemory", (void *)nt_ZwFreeVirtualMemory },
	{ "NtFreeVirtualMemory", (void *)nt_ZwFreeVirtualMemory },
	{ "ZwDeviceIoControlFile", (void *)nt_ZwDeviceIoControlFile },
	{ "ZwFsControlFile", (void *)nt_ZwDeviceIoControlFile },
	{ "ZwCreateSection", (void *)nt_ZwCreateSection },
	{ "ZwOpenSection", (void *)nt_ZwOpenSection },
	{ "ZwMapViewOfSection", (void *)nt_ZwMapViewOfSection },
	{ "ZwUnmapViewOfSection", (void *)nt_ZwUnmapViewOfSection },
	{ "ZwQueryInformationToken", (void *)nt_ZwQueryInformationToken },
	{ "ZwSetSystemInformation", (void *)nt_ZwSetSystemInformation },
	{ "ZwDelayExecution", (void *)nt_ZwDelayExecution },
	{ "ZwYieldExecution", (void *)nt_ZwYieldExecution },
	{ "ZwQueryWnfStateData", (void *)nt_ZwQueryWnfStateData },
	{ "NtQueryWnfStateData", (void *)nt_ZwQueryWnfStateData },
	{ "ZwSetSecurityObject", (void *)gb_se_set_handle_sd_for_driver },
	{ "NtCreateFile", (void *)nt_ZwCreateFile },
	{ "NtOpenFile", (void *)nt_ZwOpenFile },
	{ "NtReadFile", (void *)nt_ZwReadFile },
	{ "NtWriteFile", (void *)nt_ZwWriteFile },
	{ "NtDeviceIoControlFile", (void *)nt_ZwDeviceIoControlFile },
	{ "NtFsControlFile", (void *)nt_ZwDeviceIoControlFile },
	{ "NtQueryInformationFile", (void *)nt_ZwQueryInformationFile },
	{ "NtCreateSection", (void *)nt_ZwCreateSection },
	{ "NtOpenSection", (void *)nt_ZwOpenSection },
	{ "NtMapViewOfSection", (void *)nt_ZwMapViewOfSection },
	{ "NtUnmapViewOfSection", (void *)nt_ZwUnmapViewOfSection },
	{ "NtQueryInformationToken", (void *)nt_ZwQueryInformationToken },
	{ "NtDelayExecution", (void *)nt_ZwDelayExecution },
	{ "NtYieldExecution", (void *)nt_ZwYieldExecution },
	{ "NtCreateEvent", (void *)nt_ZwCreateEvent },
	{ "NtSetEvent", (void *)nt_ZwSetEvent },
	{ "NtResetEvent", (void *)nt_ZwResetEvent },
	{ "NtClearEvent", (void *)nt_ZwClearEvent },
	{ "ZwSetEvent", (void *)nt_ZwSetEvent },
	{ "ZwResetEvent", (void *)nt_ZwResetEvent },
	{ "ZwClearEvent", (void *)nt_ZwClearEvent },
	{ "ZwOpenEvent", (void *)nt_ZwOpenEvent },
	{ "NtOpenEvent", (void *)nt_ZwOpenEvent },
	{ "ZwFlushInstructionCache", (void *)nt_ZwFlushInstructionCache },
	{ "ZwPowerInformation", (void *)nt_ZwPowerInformation },
	{ "ZwQueryAttributesFile", (void *)nt_ZwQueryAttributesFile },
	{ "ZwQueryInformationByName", (void *)nt_ZwQueryInformationByName },
	{ "ZwQueryFullAttributesFile", (void *)nt_ZwQueryFullAttributesFile },
	{ "ZwCreateNamedPipeFile", (void *)nt_ZwCreateNamedPipeFile },
	{ "ZwCreateMutant", (void *)nt_ZwCreateMutant },
	{ "ZwOpenMutant", (void *)nt_ZwOpenMutant },
	{ "ZwReleaseMutant", (void *)nt_ZwReleaseMutant },
	{ "ZwCreateSemaphore", (void *)nt_ZwCreateSemaphore },
	{ "ZwOpenSemaphore", (void *)nt_ZwOpenSemaphore },
	{ "ZwReleaseSemaphore", (void *)nt_ZwReleaseSemaphore },
	{ "ZwAllocateLocallyUniqueId", (void *)nt_ZwAllocateLocallyUniqueId },
	{ "ZwPrivilegeCheck", (void *)nt_ZwPrivilegeCheck },
	{ "ZwSystemDebugControl", (void *)nt_ZwSystemDebugControl },
	{ "ZwQuerySystemInformationEx", (void *)nt_ZwQuerySystemInformationEx },
	{ "NtQuerySystemInformationEx", (void *)nt_ZwQuerySystemInformationEx },
	{ "ZwLoadDriver", (void *)nt_ZwLoadDriver },
	{ "ZwUnloadDriver", (void *)nt_ZwUnloadDriver },
	{ "NtLoadDriver", (void *)nt_ZwLoadDriver },
	{ "NtUnloadDriver", (void *)nt_ZwUnloadDriver },
	{ "ZwQuerySystemEnvironmentValue", (void *)nt_ZwQuerySystemEnvironmentValue },
	{ "ZwCreateSectionEx", (void *)nt_ZwCreateSectionEx },
	{ "NtSetSecurityObject", (void *)gb_se_set_handle_sd_for_driver },
	{ "NtAllocateLocallyUniqueId", (void *)nt_ZwAllocateLocallyUniqueId },
	{ "NtPrivilegeCheck", (void *)nt_ZwPrivilegeCheck },
	{ "NtCreateMutant", (void *)nt_ZwCreateMutant },
	{ "NtOpenMutant", (void *)nt_ZwOpenMutant },
	{ "NtReleaseMutant", (void *)nt_ZwReleaseMutant },
	{ "NtCreateSemaphore", (void *)nt_ZwCreateSemaphore },
	{ "NtOpenSemaphore", (void *)nt_ZwOpenSemaphore },
	{ "NtReleaseSemaphore", (void *)nt_ZwReleaseSemaphore },
	{ "ZwQueryBootOptions", (void *)nt_ZwQueryBootOptions },
	{ "ZwShutdownSystem", (void *)nt_ZwShutdownSystem },
	{ "ZwDisplayString", (void *)nt_ZwDisplayString },
	{ "NtSetSystemInformation", (void *)nt_ZwSetSystemInformation },
};

const struct gb_export_table gb_zw_driver_export_table = GB_EXPORT_TABLE(exports);
