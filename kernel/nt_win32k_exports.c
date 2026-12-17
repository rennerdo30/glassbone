// SPDX-License-Identifier: GPL-2.0-only
/*
 * Remaining Ring-0 ntoskrnl.exe and HAL.dll exports required by Microsoft's
 * win32k.sys, win32kbase.sys, win32kfull.sys, dxgkrnl.sys, cng.sys, ksecdd.sys,
 * watchdog.sys, werkernel.sys, and msrpc.sys (docs/WIN32K.md, Milestone 2).
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/random.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/preempt.h>
#include <linux/stdarg.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <crypto/hash.h>

#include "nt_win32k_exports.h"
#include "nt_ob.h"
#include "nt_alpc.h"
#include "nt_ke.h"
#include "driver_host.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_iocp.h"
#include "nt_alpc.h"
#include "nt_file.h"
#include "nt_section.h"
#include "nt_cm.h"
#include "nt_wnf.h"
#include "nt_services.h"
#include "nt_exports.h"

#ifndef STATUS_BUFFER_ALL_ZEROS
#define STATUS_BUFFER_ALL_ZEROS ((NTSTATUS)0x00000117L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_PORT_DISCONNECTED
#define STATUS_PORT_DISCONNECTED ((NTSTATUS)0xC0000037L)
#endif
#ifndef STATUS_NO_SUCH_PACKAGE
#define STATUS_NO_SUCH_PACKAGE ((NTSTATUS)0xC00000FEL)
#endif

/* =========================================================================
 * 1. Global Data Exports & HAL Dispatch Table
 * ========================================================================= */

static USHORT gb_nls_ansi_code_page = 1252;
static USHORT gb_nls_oem_code_page = 437;
static BOOLEAN gb_nls_mb_code_page_tag;
static ULONG_PTR gb_ki_bugcheck_data[5];

/* Generic safe HAL callbacks for HalDispatchTable slots */
static NTSTATUS NTAPI w32_hal_stub_not_supported(PVOID a, PVOID b, PVOID c, PVOID d)
{
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI w32_hal_stub_success(PVOID a, PVOID b, PVOID c, PVOID d)
{
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_hal_stub_zero_u32(PVOID a, PVOID b, PVOID c, PVOID d)
{
	return 0;
}

static void NTAPI w32_hal_stub_void(PVOID a, PVOID b, PVOID c, PVOID d)
{
}

/*
 * Windows x64 HAL_DISPATCH table (Version 4, ~38 function-pointer slots).
 * Real drivers (dxgkrnl, win32k, watchdog) inspect Version and call
 * HalQuerySystemInformation / HalSetSystemInformation / HalQueryBusSlots / etc.
 */
struct gb_hal_dispatch_table {
	ULONG Version;
	ULONG _pad;
	PVOID entries[48];
};

static struct gb_hal_dispatch_table gb_hal_dispatch_table = {
	.Version = 4,
	.entries = {
		[0]  = (void *)w32_hal_stub_not_supported, /* HalQuerySystemInformation */
		[1]  = (void *)w32_hal_stub_not_supported, /* HalSetSystemInformation */
		[2]  = (void *)w32_hal_stub_not_supported, /* HalQueryBusSlots */
		[3]  = (void *)w32_hal_stub_zero_u32,      /* Spare1 */
		[4]  = (void *)w32_hal_stub_void,          /* HalExamineMBR */
		[5]  = (void *)w32_hal_stub_not_supported, /* HalIoAssignDriveLetters */
		[6]  = (void *)w32_hal_stub_not_supported, /* HalIoReadPartitionTable */
		[7]  = (void *)w32_hal_stub_not_supported, /* HalIoSetPartitionInformation */
		[8]  = (void *)w32_hal_stub_not_supported, /* HalIoWritePartitionTable */
		[9]  = (void *)w32_hal_stub_zero_u32,      /* HalHandlerForBus */
		[10] = (void *)w32_hal_stub_void,          /* HalReferenceBusHandler */
		[11] = (void *)w32_hal_stub_void,          /* HalDereferenceBusHandler */
		[12] = (void *)w32_hal_stub_not_supported, /* HalInitPnpDriver */
		[13] = (void *)w32_hal_stub_not_supported, /* HalInitPowerManagement */
		[14] = (void *)w32_hal_stub_zero_u32,      /* HalGetDmaAdapter */
		[15] = (void *)w32_hal_stub_not_supported, /* HalGetInterruptTranslator */
		[16] = (void *)w32_hal_stub_not_supported, /* HalStartMirroring */
		[17] = (void *)w32_hal_stub_not_supported, /* HalEndMirroring */
		[18] = (void *)w32_hal_stub_not_supported, /* HalMirrorPhysicalMemory */
		[19] = (void *)w32_hal_stub_void,          /* HalEndOfBoot */
		[20] = (void *)w32_hal_stub_not_supported, /* HalMirrorVerify */
		[21] = (void *)w32_hal_stub_not_supported, /* HalGetCachedAcpiTable */
		[22] = (void *)w32_hal_stub_not_supported, /* HalSetPciErrorHandlerCallback */
		[23] = (void *)w32_hal_stub_not_supported, /* HalGetPrmCache */
		[24] = (void *)w32_hal_stub_success,
		[25] = (void *)w32_hal_stub_success,
		[26] = (void *)w32_hal_stub_success,
		[27] = (void *)w32_hal_stub_success,
		[28] = (void *)w32_hal_stub_not_supported,
		[29] = (void *)w32_hal_stub_not_supported,
		[30] = (void *)w32_hal_stub_not_supported,
		[31] = (void *)w32_hal_stub_not_supported,
	},
};

/* HAL.dll exports */
static ULONG NTAPI w32_HalSetBusDataByOffset(ULONG bus_data_type, ULONG bus_number,
					     ULONG slot_number, PVOID buffer,
					     ULONG offset, ULONG length)
{
	return 0;
}

static NTSTATUS NTAPI w32_x86BiosCall(ULONG interrupt_number, PVOID registers)
{
	(void)interrupt_number;
	(void)registers;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI w32_x86BiosAllocateBuffer(ULONG *size, USHORT *seg, USHORT *off)
{
	(void)size;
	if (seg)
		*seg = 0;
	if (off)
		*off = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI w32_x86BiosFreeBuffer(USHORT seg, USHORT off)
{
	(void)seg;
	(void)off;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_x86BiosReadMemory(USHORT seg, USHORT off, PVOID buf, ULONG size)
{
	(void)seg;
	(void)off;
	if (buf && size)
		memset(buf, 0, size);
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI w32_x86BiosWriteMemory(USHORT seg, USHORT off, PVOID buf, ULONG size)
{
	(void)seg;
	(void)off;
	(void)buf;
	(void)size;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI w32_KsrQueryMetadata(PVOID handle, PVOID guid, PVOID ctx,
					   PVOID buf, SIZE_T *size)
{
	(void)handle;
	(void)guid;
	(void)ctx;
	(void)buf;
	if (size)
		*size = 0;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI w32_KsrEnumeratePersistedMemory(PVOID guid, PVOID cb, PVOID ctx)
{
	(void)guid;
	(void)cb;
	(void)ctx;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI w32_KsrFreePersistedMemoryBlock(PVOID guid, PVOID addr)
{
	(void)guid;
	(void)addr;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_KsrGetFirmwareInformation(PVOID info, SIZE_T *size)
{
	(void)info;
	if (size)
		*size = 0;
	return STATUS_NOT_SUPPORTED;
}

/* =========================================================================
 * 2. Ordinal #2 (ZwCreateUserProcess) & Miscellaneous Zw* / Nt* Kernel APIs
 * ========================================================================= */

static NTSTATUS NTAPI w32_ZwCreateUserProcess(PHANDLE proc_h, PHANDLE thread_h,
					      ACCESS_MASK proc_access,
					      ACCESS_MASK thread_access,
					      POBJECT_ATTRIBUTES proc_oa,
					      POBJECT_ATTRIBUTES thread_oa,
					      ULONG proc_flags, ULONG thread_flags,
					      PVOID proc_params, PVOID create_info,
					      PVOID attr_list)
{
	return STATUS_NOT_IMPLEMENTED;
}

static NTSTATUS NTAPI w32_NtShutdownSystem(ULONG action)
{
	return STATUS_PRIVILEGE_NOT_HELD;
}

static NTSTATUS NTAPI w32_ZwAlertThread(HANDLE thread_h)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwAllocateReserveObject(PHANDLE out_h, POBJECT_ATTRIBUTES oa,
						  ULONG type)
{
	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = (HANDLE)(uintptr_t)0x80005100ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwAllocateVirtualMemoryEx(HANDLE proc_h, PVOID *base_addr,
						    PSIZE_T region_size, ULONG alloc_type,
						    ULONG protect, PVOID ext_params,
						    ULONG ext_count)
{
	(void)ext_params;
	(void)ext_count;
	return gb_nt_zw_allocate_virtual_memory(proc_h, base_addr, 0,
						region_size, alloc_type, protect);
}

static NTSTATUS NTAPI w32_ZwSetInformationVirtualMemory(HANDLE proc_h, ULONG info_class,
							ULONG_PTR num_entries,
							PVOID addr_entries, PVOID info,
							ULONG info_len)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwFlushBuffersFileEx(HANDLE file_h, ULONG flags, PVOID params,
					       ULONG params_sz, PIO_STATUS_BLOCK iosb)
{
	return gb_file_flush_kernel(file_h, iosb);
}

static NTSTATUS NTAPI w32_ZwGetNextProcess(HANDLE proc_h, ACCESS_MASK access,
					   ULONG handle_attrs, ULONG flags,
					   PHANDLE new_proc_h)
{
	PVOID prev_obj = NULL;
	PEPROCESS next;
	NTSTATUS st;

	(void)flags;
	if (!new_proc_h)
		return STATUS_INVALID_PARAMETER;
	*new_proc_h = NULL;
	if (proc_h) {
		st = gb_ob_reference_by_handle(proc_h, gb_ps_process_type, &prev_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	next = gb_ps_next_process((PEPROCESS)prev_obj);
	if (prev_obj)
		gb_ob_dereference(prev_obj);
	if (!next)
		return STATUS_NO_MORE_ENTRIES;
	st = gb_ob_create_handle(next, access ? access : 0x001FFFFFU,
				 (handle_attrs & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE,
				 new_proc_h);
	gb_ps_dereference(next);
	return st;
}

static NTSTATUS NTAPI w32_ZwImpersonateAnonymousToken(HANDLE thread_h)
{
	PVOID ref_thr = NULL;
	PETHREAD thr;
	NTSTATUS st;

	if (thread_h == (HANDLE)(LONG_PTR)-2) {
		thr = gb_ps_current_thread();
		if (!thr)
			return STATUS_INVALID_HANDLE;
	} else {
		st = gb_ob_reference_by_handle(thread_h, gb_ps_thread_type, &ref_thr, NULL);
		if (!NT_SUCCESS(st))
			return st;
		thr = (PETHREAD)ref_thr;
	}
	st = gb_se_impersonate_anonymous_kernel(thr, GB_SEC_IMPERSONATION);
	if (ref_thr)
		gb_ob_dereference(ref_thr);
	return st;
}

static NTSTATUS NTAPI w32_ZwNotifyChangeKey(HANDLE key_h, HANDLE event_h, PVOID apc_rtn,
					    PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
					    ULONG filter, BOOLEAN watch_tree, PVOID buf,
					    ULONG buf_sz, BOOLEAN async)
{
	if (iosb) {
		iosb->Status = STATUS_PENDING;
		iosb->Information = 0;
	}
	return async ? STATUS_PENDING : STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwOpenThreadTokenEx(HANDLE thread_h, ACCESS_MASK access,
					      BOOLEAN open_as_self, ULONG handle_attrs,
					      PHANDLE token_h)
{
	PVOID ref_thr = NULL;
	PETHREAD thr;
	PVOID tok;
	BOOLEAN coo = 0, eff = 0;
	u32 lvl = 0;
	NTSTATUS st;

	(void)open_as_self;
	if (!token_h)
		return STATUS_INVALID_PARAMETER;
	*token_h = NULL;
	if (thread_h == (HANDLE)(LONG_PTR)-2) {
		thr = gb_ps_current_thread();
		if (!thr)
			return STATUS_NO_TOKEN;
	} else {
		st = gb_ob_reference_by_handle(thread_h, gb_ps_thread_type, &ref_thr, NULL);
		if (!NT_SUCCESS(st))
			return st;
		thr = (PETHREAD)ref_thr;
	}
	tok = gb_se_reference_impersonation_token(thr, &coo, &eff, &lvl);
	if (ref_thr)
		gb_ob_dereference(ref_thr);
	if (!tok)
		return STATUS_NO_TOKEN;
	st = gb_ob_create_handle(tok, access ? access : GB_TOKEN_ALL_ACCESS,
				 handle_attrs | GB_OBJ_KERNEL_HANDLE, token_h);
	gb_se_dereference_token(tok);
	return st;
}

static USHORT gb_default_ui_lang = 0x0409; /* en-US */
static ULONG  gb_default_locale  = 0x0409;

static NTSTATUS NTAPI w32_ZwQueryDefaultUILanguage(USHORT *lang_id)
{
	if (!lang_id)
		return STATUS_INVALID_PARAMETER;
	*lang_id = gb_default_ui_lang;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwSetDefaultUILanguage(USHORT lang_id)
{
	if (lang_id)
		gb_default_ui_lang = lang_id;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwSetDefaultLocale(BOOLEAN user_profile, ULONG locale_id)
{
	if (locale_id)
		gb_default_locale = locale_id;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwQuerySection(HANDLE sec_h, ULONG info_class, PVOID info,
					 SIZE_T info_len, PSIZE_T ret_len)
{
	u64 sec_size = 0;
	struct file *filp = gb_section_ref_file(sec_h, &sec_size);

	if (filp)
		fput(filp);

	if (info_class == 0) { /* SectionBasicInformation */
		struct {
			PVOID base_address;
			ULONG attributes;
			ULONG _pad;
			LARGE_INTEGER size;
		} basic = { 0 };

		if (ret_len)
			*ret_len = sizeof(basic);
		if (!info || info_len < sizeof(basic))
			return STATUS_INFO_LENGTH_MISMATCH;
		basic.attributes = 0x08000000U; /* SEC_COMMIT */
		basic.size.QuadPart = (LONGLONG)(sec_size ? sec_size : PAGE_SIZE);
		memcpy(info, &basic, sizeof(basic));
		return STATUS_SUCCESS;
	}
	return STATUS_INVALID_INFO_CLASS;
}

/* =========================================================================
 * 3. Kernel ALPC / LPC Exports (Alpc*, Lpc*, ZwAlpc*, ZwSecureConnectPort)
 * ========================================================================= */

struct gb_alpc_msg_attr {
	ULONG allocated_attributes;
	ULONG valid_attributes;
};

static size_t w32_alpc_attr_size(ULONG bit)
{
	/* Exact Windows x64 ntoskrnl!AlpcGetHeaderSize attribute sizes */
	switch (bit) {
	case 0x80000000U: return 0x18; /* ALPC_MESSAGE_SECURITY_ATTRIBUTE */
	case 0x40000000U: return 0x20; /* ALPC_MESSAGE_VIEW_ATTRIBUTE */
	case 0x20000000U: return 0x20; /* ALPC_MESSAGE_CONTEXT_ATTRIBUTE */
	case 0x10000000U: return 0x18; /* ALPC_MESSAGE_HANDLE_ATTRIBUTE */
	case 0x08000000U: return 0x18; /* ALPC_MESSAGE_TOKEN_ATTRIBUTE */
	case 0x04000000U: return 0x08; /* ALPC_MESSAGE_DIRECT_ATTRIBUTE */
	case 0x02000000U: return 0x08; /* ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE */
	default:          return 0;
	}
}

static size_t w32_alpc_total_attr_size(ULONG mask)
{
	size_t total = sizeof(struct gb_alpc_msg_attr);
	u32 bit;

	for (bit = 0x80000000U; bit >= 0x02000000U; bit >>= 1) {
		if (mask & bit)
			total += w32_alpc_attr_size(bit);
	}
	return total;
}

static NTSTATUS NTAPI w32_AlpcInitializeMessageAttribute(ULONG attr_flags,
							 struct gb_alpc_msg_attr *buf,
							 SIZE_T buf_sz, PSIZE_T req_sz)
{
	size_t need = w32_alpc_total_attr_size(attr_flags);

	if (req_sz)
		*req_sz = need;
	if (!buf || buf_sz < need)
		return STATUS_BUFFER_TOO_SMALL;
	memset(buf, 0, need);
	buf->allocated_attributes = attr_flags;
	buf->valid_attributes = 0;
	return STATUS_SUCCESS;
}

static PVOID NTAPI w32_AlpcGetMessageAttribute(struct gb_alpc_msg_attr *buf, ULONG attr_flag)
{
	size_t off = sizeof(struct gb_alpc_msg_attr);
	PVOID res = NULL;
	u32 bit;

	if (buf && attr_flag && !(attr_flag & (attr_flag - 1U)) &&
	    (buf->allocated_attributes & attr_flag)) {
		for (bit = 0x80000000U; bit >= 0x02000000U; bit >>= 1) {
			if (bit == attr_flag) {
				res = (u8 *)buf + off;
				break;
			}
			if (buf->allocated_attributes & bit)
				off += w32_alpc_attr_size(bit);
		}
	}
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD))) {
		static atomic_t attr_logs = ATOMIC_INIT(0);

		if (attr_flag != 0x20000000U || !res || atomic_inc_return(&attr_logs) <= 30) {
			if (attr_flag == 0x20000000U && res) {
				const u64 *q = (const u64 *)res;
				const u32 *d = (const u32 *)res;

				pr_info("glassbone[alpc]: kgetmsgattr comm=%s pid=%d flag=0x%x alloc=0x%x valid=0x%x pctx=%llx mctx=%llx seq=%u mid=%u cid=%u\n",
					current->comm, task_pid_vnr(current), (u32)attr_flag,
					buf ? (u32)buf->allocated_attributes : 0U,
					buf ? (u32)buf->valid_attributes : 0U,
					q[0], q[1], d[4], d[5], d[6]);
			} else {
				pr_info_ratelimited("glassbone[alpc]: kgetmsgattr comm=%s pid=%d flag=0x%x alloc=0x%x valid=0x%x ok=%u\n",
						    current->comm, task_pid_vnr(current), (u32)attr_flag,
						    buf ? (u32)buf->allocated_attributes : 0U,
						    buf ? (u32)buf->valid_attributes : 0U, !!res);
			}
		}
	}
	return res;
}

static NTSTATUS w32_alpc_call(NTSTATUS (*fn)(bool, const u64 *), const u64 *args)
{
	NTSTATUS st = fn(true, args);

	gb_uac_restore_if_active();
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

static NTSTATUS NTAPI w32_ZwAlpcCreatePort(PHANDLE port_h, POBJECT_ATTRIBUTES oa,
					   PVOID port_attrs)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)oa,
		      (u64)(uintptr_t)port_attrs };

	return w32_alpc_call(gb_alpc_NtAlpcCreatePort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcAcceptConnectPort(PHANDLE port_h, HANDLE conn_port,
						  ULONG flags, POBJECT_ATTRIBUTES oa,
						  PVOID port_attrs, PVOID port_ctx,
						  PVOID conn_req, PVOID conn_attr,
						  BOOLEAN accept)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)conn_port,
		      (u64)flags, (u64)(uintptr_t)oa, (u64)(uintptr_t)port_attrs,
		      (u64)(uintptr_t)port_ctx, (u64)(uintptr_t)conn_req,
		      (u64)(uintptr_t)conn_attr, (u64)accept };

	return w32_alpc_call(gb_alpc_NtAlpcAcceptConnectPort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcConnectPort(PHANDLE port_h, PUNICODE_STRING port_name,
					    POBJECT_ATTRIBUTES oa, PVOID port_attrs,
					    ULONG flags, PVOID required_sid,
					    PVOID conn_msg, PSIZE_T buf_len,
					    PVOID out_attr, PVOID in_attr,
					    PLARGE_INTEGER timeout)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)port_name,
		      (u64)(uintptr_t)oa, (u64)(uintptr_t)port_attrs,
		      (u64)flags, (u64)(uintptr_t)required_sid,
		      (u64)(uintptr_t)conn_msg, (u64)(uintptr_t)buf_len,
		      (u64)(uintptr_t)out_attr, (u64)(uintptr_t)in_attr,
		      (u64)(uintptr_t)timeout };

	return w32_alpc_call(gb_alpc_NtAlpcConnectPort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcConnectPortEx(PHANDLE port_h, POBJECT_ATTRIBUTES conn_oa,
					      POBJECT_ATTRIBUTES client_oa, PVOID port_attrs,
					      ULONG flags, PVOID server_sd, PVOID conn_msg,
					      PSIZE_T buf_len, PVOID out_attr, PVOID in_attr,
					      PLARGE_INTEGER timeout)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)conn_oa,
		      (u64)(uintptr_t)client_oa, (u64)(uintptr_t)port_attrs,
		      (u64)flags, (u64)(uintptr_t)server_sd,
		      (u64)(uintptr_t)conn_msg, (u64)(uintptr_t)buf_len,
		      (u64)(uintptr_t)out_attr, (u64)(uintptr_t)in_attr,
		      (u64)(uintptr_t)timeout };

	return w32_alpc_call(gb_alpc_NtAlpcConnectPortEx, a);
}

static NTSTATUS NTAPI w32_ZwSecureConnectPort(PHANDLE port_h, PUNICODE_STRING port_name,
					      PVOID sqos, PVOID client_view, PVOID req_sid,
					      PVOID server_view, PULONG max_msg_len,
					      PVOID conn_info, PULONG conn_info_len)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)port_name,
		      (u64)(uintptr_t)sqos, (u64)(uintptr_t)client_view,
		      (u64)(uintptr_t)req_sid, (u64)(uintptr_t)server_view,
		      (u64)(uintptr_t)max_msg_len, (u64)(uintptr_t)conn_info,
		      (u64)(uintptr_t)conn_info_len };

	return w32_alpc_call(gb_alpc_NtSecureConnectPort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcDisconnectPort(HANDLE port_h, ULONG flags)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags };

	return w32_alpc_call(gb_alpc_NtAlpcDisconnectPort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcSendWaitReceivePort(HANDLE port_h, ULONG flags,
						    PVOID send_msg, PVOID send_attr,
						    PVOID recv_msg, PSIZE_T buf_len,
						    PVOID recv_attr, PLARGE_INTEGER timeout)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags,
		      (u64)(uintptr_t)send_msg, (u64)(uintptr_t)send_attr,
		      (u64)(uintptr_t)recv_msg, (u64)(uintptr_t)buf_len,
		      (u64)(uintptr_t)recv_attr, (u64)(uintptr_t)timeout };

	return w32_alpc_call(gb_alpc_NtAlpcSendWaitReceivePort, a);
}

static NTSTATUS NTAPI w32_ZwAlpcCancelMessage(HANDLE port_h, ULONG flags, PVOID msg_ctx)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)msg_ctx };

	return w32_alpc_call(gb_alpc_NtAlpcCancelMessage, a);
}

static NTSTATUS NTAPI w32_ZwAlpcCreatePortSection(HANDLE port_h, ULONG flags, HANDLE sec_h,
						  SIZE_T sec_sz, PHANDLE alpc_sec_h,
						  PSIZE_T actual_sz)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)sec_h,
		      (u64)sec_sz, (u64)(uintptr_t)alpc_sec_h, (u64)(uintptr_t)actual_sz };

	return w32_alpc_call(gb_alpc_NtAlpcCreatePortSection, a);
}

static NTSTATUS NTAPI w32_ZwAlpcDeletePortSection(HANDLE port_h, ULONG flags, HANDLE sec_h)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)sec_h };

	return w32_alpc_call(gb_alpc_NtAlpcDeletePortSection, a);
}

static NTSTATUS NTAPI w32_ZwAlpcCreateSectionView(HANDLE port_h, ULONG flags, PVOID view_attr)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)view_attr };

	return w32_alpc_call(gb_alpc_NtAlpcCreateSectionView, a);
}

static NTSTATUS NTAPI w32_ZwAlpcDeleteSectionView(HANDLE port_h, ULONG flags, PVOID view_base)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)view_base };

	return w32_alpc_call(gb_alpc_NtAlpcDeleteSectionView, a);
}

static NTSTATUS NTAPI w32_ZwAlpcCreateSecurityContext(HANDLE port_h, ULONG flags, PVOID sec_attr)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)sec_attr };

	return w32_alpc_call(gb_alpc_NtAlpcCreateSecurityContext, a);
}

static NTSTATUS NTAPI w32_ZwAlpcDeleteSecurityContext(HANDLE port_h, ULONG flags, HANDLE ctx_h)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)(uintptr_t)ctx_h };

	return w32_alpc_call(gb_alpc_NtAlpcDeleteSecurityContext, a);
}

static NTSTATUS NTAPI w32_ZwAlpcCreateResourceReserve(HANDLE port_h, ULONG flags,
						      SIZE_T msg_sz, PHANDLE res_id)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)flags, (u64)msg_sz,
		      (u64)(uintptr_t)res_id };

	return w32_alpc_call(gb_alpc_NtAlpcCreateResourceReserve, a);
}

static NTSTATUS NTAPI w32_ZwAlpcQueryInformation(HANDLE port_h, ULONG info_class,
						 PVOID info, ULONG info_len, PULONG ret_len)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)info_class, (u64)(uintptr_t)info,
		      (u64)info_len, (u64)(uintptr_t)ret_len };

	return w32_alpc_call(gb_alpc_NtAlpcQueryInformation, a);
}

static NTSTATUS NTAPI w32_ZwAlpcSetInformation(HANDLE port_h, ULONG info_class,
					       PVOID info, ULONG info_len)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)info_class, (u64)(uintptr_t)info,
		      (u64)info_len };

	return w32_alpc_call(gb_alpc_NtAlpcSetInformation, a);
}

static NTSTATUS NTAPI w32_ZwAlpcQueryInformationMessage(HANDLE port_h, PVOID port_msg,
							ULONG info_class, PVOID info,
							ULONG info_len, PULONG ret_len)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)port_msg, (u64)info_class,
		      (u64)(uintptr_t)info, (u64)info_len, (u64)(uintptr_t)ret_len };

	return w32_alpc_call(gb_alpc_NtAlpcQueryInformationMessage, a);
}

static NTSTATUS NTAPI w32_ZwAlpcOpenSenderProcess(PHANDLE proc_h, HANDLE port_h,
						  PVOID port_msg, ULONG flags,
						  ACCESS_MASK desired,
						  POBJECT_ATTRIBUTES oa)
{
	u64 a[11] = { (u64)(uintptr_t)proc_h, (u64)(uintptr_t)port_h,
		      (u64)(uintptr_t)port_msg, (u64)flags,
		      (u64)desired, (u64)(uintptr_t)oa };

	return w32_alpc_call(gb_alpc_NtAlpcOpenSenderProcess, a);
}

static NTSTATUS NTAPI w32_ZwAlpcImpersonateClientOfPort(HANDLE port_h, PVOID port_msg,
							ULONG flags)
{
	u64 a[11] = { (u64)(uintptr_t)port_h, (u64)(uintptr_t)port_msg, (u64)flags };

	return w32_alpc_call(gb_alpc_NtAlpcImpersonateClientOfPort, a);
}

static NTSTATUS NTAPI w32_LpcRequestPort(PVOID port_obj, PVOID msg)
{
	NTSTATUS st = gb_alpc_kernel_request_port(port_obj, msg);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: LpcRequestPort(port=%px) -> 0x%08x\n",
			port_obj, (u32)st);
	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI w32_LpcSendWaitReceivePort(PVOID port_obj, ULONG flags,
						 PVOID send_msg, PVOID recv_msg,
						 ULONG_PTR *buf_len, PLARGE_INTEGER timeout)
{
	NTSTATUS st;
	size_t len = buf_len ? (size_t)(*buf_len) : 0;

	st = gb_alpc_kernel_send_wait_reply(port_obj, send_msg, recv_msg,
					    buf_len ? &len : NULL, timeout);
	if (buf_len)
		*buf_len = (ULONG_PTR)len;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: LpcSendWaitReceivePort(port=%px flags=0x%x send=%px recv=%px len=%zu) -> 0x%08x\n",
			port_obj, flags, send_msg, recv_msg, len, (u32)st);
	gb_uac_restore_if_active();
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

/* =========================================================================
 * 4. Kernel IOCP, WaitCompletionPacket, and WNF Exports
 * ========================================================================= */

static NTSTATUS NTAPI w32_IoSetIoCompletionEx(PVOID iocp_obj, PVOID key_ctx, PVOID apc_ctx,
					      NTSTATUS io_status, ULONG_PTR io_info,
					      BOOLEAN quota, PVOID reserve_pkt)
{
	if (!iocp_obj)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_is_object(iocp_obj) && gb_ob_type_of(iocp_obj) == gb_io_completion_type)
		return gb_iocp_post(iocp_obj, (u64)(uintptr_t)key_ctx,
				    (u64)(uintptr_t)apc_ctx, io_status, (u64)io_info);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwCreateIoCompletion(PHANDLE iocp_h, ACCESS_MASK access,
					       POBJECT_ATTRIBUTES oa, ULONG concurrency)
{
	ULONG attrs = oa ? oa->Attributes : 0;

	return gb_iocp_create_kernel(iocp_h, access, attrs, concurrency);
}

static NTSTATUS NTAPI w32_ZwSetIoCompletionEx(HANDLE iocp_h, HANDLE reserve_h, PVOID key_ctx,
					      PVOID apc_ctx, NTSTATUS io_status,
					      ULONG_PTR io_info)
{
	PVOID obj = NULL;

	(void)reserve_h;
	if (gb_ob_reference_by_handle(iocp_h, gb_io_completion_type, &obj, NULL) == STATUS_SUCCESS) {
		NTSTATUS st = gb_iocp_post(obj, (u64)(uintptr_t)key_ctx,
					   (u64)(uintptr_t)apc_ctx, io_status, (u64)io_info);
		gb_ob_dereference(obj);
		return st;
	}
	return STATUS_INVALID_HANDLE;
}

static NTSTATUS NTAPI w32_ZwRemoveIoCompletionEx(HANDLE iocp_h, PVOID entries, ULONG count,
						 PULONG removed, PLARGE_INTEGER timeout,
						 BOOLEAN alertable)
{
	const s64 *to = timeout ? &timeout->QuadPart : NULL;
	NTSTATUS st = gb_iocp_remove_ex_kernel(iocp_h, entries, count, removed, to, alertable != 0);

	gb_uac_restore_if_active();
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

static NTSTATUS NTAPI w32_ZwCreateWaitCompletionPacket(PHANDLE pkt_h, ACCESS_MASK access,
						       POBJECT_ATTRIBUTES oa)
{
	ULONG attrs = oa ? oa->Attributes : 0;

	return gb_wait_pkt_create_kernel(pkt_h, access, attrs);
}

static NTSTATUS NTAPI w32_ZwAssociateWaitCompletionPacket(HANDLE pkt_h, HANDLE iocp_h,
							  HANDLE target_h, PVOID key_ctx,
							  PVOID apc_ctx, NTSTATUS io_status,
							  ULONG_PTR io_info, BOOLEAN *signaled)
{
	return gb_wait_pkt_associate_kernel(pkt_h, iocp_h, target_h,
					    (u64)(uintptr_t)key_ctx,
					    (u64)(uintptr_t)apc_ctx,
					    io_status, (u64)io_info, signaled);
}

static NTSTATUS NTAPI w32_ZwCancelWaitCompletionPacket(HANDLE pkt_h, BOOLEAN remove_signaled)
{
	return gb_wait_pkt_cancel_kernel(pkt_h, remove_signaled != 0);
}

/* Kernel-mode WNF exports backed by the unified Ring-0 WNF store in nt_wnf.c */
static atomic64_t gb_kwnf_name_seq = ATOMIC64_INIT(0x41C64E6DA3BC0001ULL);

static inline bool w32_is_kernel_va(unsigned long addr)
{
	return addr >= 0xffff800000000000UL;
}

static NTSTATUS NTAPI w32_ZwCreateWnfStateName(u64 *state_name, ULONG name_lifetime,
					       ULONG data_scope, BOOLEAN persist,
					       PVOID type_id, ULONG max_size, PVOID sd)
{
	if (!state_name)
		return STATUS_INVALID_PARAMETER;
	*state_name = (u64)atomic64_inc_return(&gb_kwnf_name_seq);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwDeleteWnfStateName(const u64 *state_name)
{
	if (!state_name)
		return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ZwUpdateWnfStateData(const u64 *state_name, const void *buf,
					       ULONG len, PVOID type_id, PVOID scope,
					       ULONG match_stamp, ULONG check_stamp)
{
	return gb_wnf_update_kernel(state_name, buf, len, type_id,
				    (u64)(uintptr_t)scope, match_stamp,
				    check_stamp != 0);
}

static NTSTATUS NTAPI w32_ZwQueryWnfStateNameInformation(const u64 *state_name,
							 ULONG info_class, PVOID scope,
							 PVOID info_buf, ULONG info_len)
{
	u32 result = 0;

	if (!state_name || !info_buf)
		return STATUS_INVALID_PARAMETER;
	if (info_len != sizeof(u8) && info_len < sizeof(u32))
		return STATUS_INVALID_PARAMETER;
	if (info_class == 0 /* WnfInfoStateNameExist */ && scope)
		return STATUS_INVALID_PARAMETER;

	switch (info_class) {
	case 0: { /* WnfInfoStateNameExist */
		u32 stamp = 0, sz = 0;
		u64 dec = *state_name ^ 0x41C64E6DA3BC0074ULL;
		u32 ver = (u32)(dec & 0xFULL);
		u32 lifetime = (u32)((dec >> 4) & 3ULL);
		u32 wscope = (u32)((dec >> 6) & 0xFULL);

		(void)gb_wnf_query_kernel(state_name, 0, &stamp, NULL, &sz);
		if (stamp != 0 || sz != 0) {
			result = 1U;
		} else if (lifetime == 0U /* WellKnown */ && ver == 1U && wscope <= 4U) {
			struct gb_se_captured_sd *sd = NULL;
			NTSTATUS st = gb_cm_notification_sd(*state_name, &sd);

			if (NT_SUCCESS(st)) {
				gb_se_release_state_sd(sd);
				result = 1U;
			} else if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
				return st;
			}
		}
		break;
	}
	case 1: /* WnfInfoSubscribersPresent */
		result = 1U;
		break;
	case 2: /* WnfInfoIsQuiescent */
		result = 1U;
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}

	if (info_len == sizeof(u8))
		*(u8 *)info_buf = result ? 1U : 0U;
	else
		*(u32 *)info_buf = result;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ExQueryWnfStateData(PVOID sub_ptr, PULONG change_stamp,
					      PVOID buf, PULONG buf_sz)
{
	return gb_wnf_query_sub_kernel(sub_ptr, change_stamp, buf, buf_sz);
}

static NTSTATUS NTAPI w32_ExSubscribeWnfStateChange(PVOID *sub_out, const u64 *state_name,
						    ULONG event_mask, PULONG change_stamp,
						    PVOID callback, PVOID callback_ctx)
{
	bool stamp_is_ptr;
	u32 init_stamp;

	if (!sub_out || !state_name)
		return STATUS_INVALID_PARAMETER;

	stamp_is_ptr = change_stamp && w32_is_kernel_va((unsigned long)change_stamp);
	init_stamp = stamp_is_ptr ? *change_stamp : (u32)(uintptr_t)change_stamp;

	if (unlikely(gb_trace_session))
		pr_info("glassbone[wnf]: ksub name=0x%016llx mask=0x%x arg4=0x%llx(ptr=%d,init=%u) cb=%px ctx=%px\n",
			(unsigned long long)*state_name, event_mask,
			(unsigned long long)(uintptr_t)change_stamp, stamp_is_ptr,
			init_stamp, callback, callback_ctx);

	return gb_wnf_subscribe_kernel(*state_name, event_mask,
				       stamp_is_ptr ? change_stamp : NULL,
				       init_stamp, callback, callback_ctx,
				       sub_out);
}

static NTSTATUS NTAPI w32_ExUnsubscribeWnfStateChange(PVOID sub)
{
	gb_wnf_unsubscribe_kernel(sub);
	return STATUS_SUCCESS;
}

/* =========================================================================
 * 5. Object Manager, Process & Security Exports (Ob*, Ps*, Se*)
 * ========================================================================= */

static NTSTATUS NTAPI w32_ObWaitForMultipleObjects(ULONG count, HANDLE *handles,
						   KPROCESSOR_MODE handle_mode,
						   ULONG wait_type,
						   KPROCESSOR_MODE wait_mode,
						   BOOLEAN alertable,
						   PLARGE_INTEGER timeout)
{
	PVOID objs[GB_KE_MAXIMUM_WAIT_OBJECTS];
	u32 refd = 0, i;
	s64 t = 0;
	const s64 *tp = NULL;
	NTSTATUS st;

	(void)handle_mode;
	if (!handles || count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < count; i++) {
		st = gb_ob_reference_by_handle(handles[i], NULL, &objs[i], NULL);
		if (!NT_SUCCESS(st)) {
			while (refd > 0)
				gb_ob_dereference(objs[--refd]);
			return st;
		}
		refd++;
	}
	if (timeout) {
		t = timeout->QuadPart;
		tp = &t;
	}
	st = gb_ke_wait(count, objs, wait_type, wait_mode, alertable != 0, tp);
	while (refd > 0)
		gb_ob_dereference(objs[--refd]);
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

static NTSTATUS NTAPI w32_ObAssignSecurity(PVOID access_state, PVOID parent_sd, PVOID object,
					   POBJECT_TYPE obj_type)
{
	return STATUS_SUCCESS;
}

static BOOLEAN NTAPI w32_ObCheckCreateObjectAccess(PVOID dir_obj, ACCESS_MASK create_access,
						   PVOID access_state, PUNICODE_STRING name,
						   BOOLEAN lock_held, KPROCESSOR_MODE mode,
						   NTSTATUS *access_status)
{
	if (access_status)
		*access_status = STATUS_SUCCESS;
	return 1;
}

static BOOLEAN NTAPI w32_ObCheckObjectAccess(PVOID object, PVOID access_state,
					     BOOLEAN lock_held, KPROCESSOR_MODE mode,
					     NTSTATUS *access_status)
{
	if (access_status)
		*access_status = STATUS_SUCCESS;
	return 1;
}

static NTSTATUS NTAPI w32_ObSetSecurityDescriptorInfo(PVOID object, PULONG sec_info,
						      PVOID sec_desc, PVOID *obj_sd,
						      ULONG pool_type, PVOID generic_mapping)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ObSetSecurityObjectByPointer(PVOID object, ULONG sec_info,
						       PVOID sec_desc)
{
	return STATUS_SUCCESS;
}

/* Minimal valid API_SET_NAMESPACE v6 header (0 entries) */
static struct {
	ULONG Version;
	ULONG Size;
	ULONG Flags;
	ULONG Count;
	ULONG EntryOffset;
	ULONG HashOffset;
	ULONG HashFactor;
} gb_empty_apiset_schema = {
	.Version     = 6,
	.Size        = 28,
	.Flags       = 0,
	.Count       = 0,
	.EntryOffset = 28,
	.HashOffset  = 28,
	.HashFactor  = 31,
};

static DEFINE_MUTEX(gb_apiset_lock);
static void *gb_apiset_schema_buf;

/*
 * Load the real binary API_SET_NAMESPACE v6 (.apiset section) from the
 * Windows installation's System32/apisetschema.dll. win32k.sys and
 * win32kbase.sys query this schema via PsQueryCurrentApiSetSchema() to
 * resolve ext-ms-win-* host drivers (win32kbase.sys, win32kfull.sys, etc.).
 */
static void *gb_load_real_apiset_schema(void)
{
	const char *sysroot = gb_cm_get_system_root();
	char *path;
	struct file *filp = NULL;
	u8 *hdr = NULL;
	void *blob = NULL;
	loff_t pos = 0;
	ssize_t rd;
	u32 pe_off, sec_off;
	u16 num_sec, opt_sz, i;

	if (!sysroot || !sysroot[0])
		return NULL;

	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!path)
		return NULL;

	snprintf(path, PATH_MAX, "%s/System32/apisetschema.dll", sysroot);
	filp = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		snprintf(path, PATH_MAX, "%s/system32/apisetschema.dll", sysroot);
		filp = filp_open(path, O_RDONLY, 0);
	}
	kfree(path);
	if (IS_ERR(filp))
		return NULL;

	hdr = kmalloc(4096, GFP_KERNEL);
	if (!hdr)
		goto out_fput;

	rd = kernel_read(filp, hdr, 4096, &pos);
	if (rd < 0x100 || hdr[0] != 'M' || hdr[1] != 'Z')
		goto out_hdr;

	pe_off = *(u32 *)(hdr + 0x3c);
	if (pe_off > 2048 || pe_off + 24 > (u32)rd)
		goto out_hdr;
	if (memcmp(hdr + pe_off, "PE\0\0", 4) != 0)
		goto out_hdr;

	num_sec = *(u16 *)(hdr + pe_off + 6);
	opt_sz  = *(u16 *)(hdr + pe_off + 20);
	sec_off = pe_off + 24 + opt_sz;

	for (i = 0; i < num_sec; i++) {
		u32 off = sec_off + (u32)i * 40;
		u32 raw_sz, raw_ptr;

		if (off + 40 > (u32)rd)
			break;
		if (memcmp(hdr + off, ".apiset", 7) != 0)
			continue;
		raw_sz  = *(u32 *)(hdr + off + 16);
		raw_ptr = *(u32 *)(hdr + off + 20);
		if (raw_sz < 28 || raw_sz > (4U << 20))
			break;
		blob = vmalloc(raw_sz);
		if (!blob)
			break;
		pos = (loff_t)raw_ptr;
		rd = kernel_read(filp, blob, raw_sz, &pos);
		if (rd != (ssize_t)raw_sz) {
			vfree(blob);
			blob = NULL;
		} else {
			u32 ver = *(u32 *)blob;
			u32 cnt = *((u32 *)blob + 3);
			pr_info("glassbone: loaded real apisetschema.dll .apiset (v%u, %u entries, %u bytes)\n",
				ver, cnt, raw_sz);
		}
		break;
	}

out_hdr:
	kfree(hdr);
out_fput:
	fput(filp);
	return blob;
}

static PVOID NTAPI w32_PsQueryCurrentApiSetSchema(void)
{
	const void *shared = gb_host_get_apiset_schema();
	void *p;

	if (likely(shared))
		return (PVOID)shared;
	p = READ_ONCE(gb_apiset_schema_buf);
	if (likely(p))
		return p;
	mutex_lock(&gb_apiset_lock);
	p = gb_apiset_schema_buf;
	if (!p) {
		p = gb_load_real_apiset_schema();
		if (p)
			WRITE_ONCE(gb_apiset_schema_buf, p);
	}
	mutex_unlock(&gb_apiset_lock);
	return p ? p : (PVOID)&gb_empty_apiset_schema;
}

static NTSTATUS NTAPI w32_PsImpersonateClient(PETHREAD thread, PVOID token,
					      BOOLEAN copy_on_open, BOOLEAN effective_only,
					      ULONG imp_level)
{
	if (!token) {
		gb_se_revert_to_self(thread ? thread : gb_ps_current_thread());
		return STATUS_SUCCESS;
	}
	return gb_se_impersonate_token_kernel(token, imp_level);
}

static NTSTATUS NTAPI w32_PsQueryProcessAttributesByToken(PVOID token, BOOLEAN *is_pkg,
							  BOOLEAN *is_ac)
{
	if (is_pkg)
		*is_pkg = 0;
	if (is_ac)
		*is_ac = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_PsSetProcessFaultInformation(PEPROCESS proc, PULONG flags)
{
	return STATUS_SUCCESS;
}

/* Windows SECURITY_CLIENT_CONTEXT (0x48 bytes on x64) */
struct gb_sec_client_ctx {
	ULONG sqos_length;
	ULONG imp_level;
	BOOLEAN context_tracking;
	BOOLEAN effective_only;
	u8 _pad[2];
	u32 _pad2;
	PVOID client_token;
	BOOLEAN directly_access_client_token;
	BOOLEAN direct_access_effective_only;
	BOOLEAN server_is_remote;
	u8 _pad3;
	u32 _pad4;
	u8 token_control[40];
};

static NTSTATUS NTAPI w32_SeCreateClientSecurity(PETHREAD thread, PVOID sqos,
						 BOOLEAN remote_client,
						 struct gb_sec_client_ctx *ctx)
{
	PETHREAD target = thread ? thread : gb_ps_current_thread();
	PEPROCESS proc;
	PVOID tok = NULL;
	BOOLEAN coo = 0, eff = 0;
	u32 lvl = GB_SEC_IMPERSONATION;

	(void)sqos;
	(void)remote_client;
	if (!ctx)
		return STATUS_INVALID_PARAMETER;
	memset(ctx, 0, sizeof(*ctx));
	ctx->sqos_length = 12;
	if (target)
		tok = gb_se_reference_impersonation_token(target, &coo, &eff, &lvl);
	if (!tok) {
		proc = target ? gb_ps_thread_process(target) : NULL;
		if (!proc)
			proc = gb_ps_current_process();
		tok = gb_se_reference_primary_token(proc);
		lvl = GB_SEC_IMPERSONATION;
	}
	ctx->imp_level = lvl;
	ctx->direct_access_effective_only = eff;
	ctx->client_token = tok;
	return STATUS_SUCCESS;
}

static void NTAPI w32_SeDeleteClientSecurity(struct gb_sec_client_ctx *ctx)
{
	if (ctx && ctx->client_token) {
		gb_se_dereference_token(ctx->client_token);
		ctx->client_token = NULL;
	}
}

static NTSTATUS NTAPI w32_SeImpersonateClientEx(struct gb_sec_client_ctx *ctx, PETHREAD thread)
{
	if (!ctx || !ctx->client_token)
		return STATUS_SUCCESS;
	return gb_se_impersonate_token_kernel(ctx->client_token, ctx->imp_level);
}

static ULONG NTAPI w32_SeTokenImpersonationLevel(PVOID token)
{
	return GB_SEC_IMPERSONATION;
}

static BOOLEAN NTAPI w32_SeTokenIsRestricted(PVOID token)
{
	return 0;
}

static NTSTATUS NTAPI w32_SeSetSessionIdTokenWithLinked(PVOID token, ULONG session_id)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_SeIsParentOfChildAppContainer(PVOID parent_sid, PVOID child_sid,
							BOOLEAN *is_parent)
{
	if (is_parent)
		*is_parent = 0;
	return STATUS_SUCCESS;
}

static BOOLEAN NTAPI w32_SeSecurityAttributePresent(PVOID token, PUNICODE_STRING name)
{
	(void)token;
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD))) {
		static atomic_t secattr_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&secattr_logs) <= 30) {
			char nbuf[96] = "<null>";

			if (name && name->Buffer && name->Length) {
				size_t i, n = min_t(size_t, name->Length / sizeof(WCHAR),
						    sizeof(nbuf) - 1);

				for (i = 0; i < n; i++)
					nbuf[i] = name->Buffer[i] < 0x80U ?
						  (char)name->Buffer[i] : '?';
				nbuf[n] = '\0';
			}
			pr_info("glassbone[se]: kSeSecurityAttributePresent comm=%s pid=%d attr='%s' -> 0\n",
				current->comm, task_pid_vnr(current), nbuf);
		}
	}
	return 0;
}

static bool w32_parse_sid_u64(const WCHAR **pp, const WCHAR *end, u64 max_val, u64 *out)
{
	const WCHAR *p = *pp;
	u64 val = 0, base = 10;
	bool any = false;

	if (p + 1 < end && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		base = 16;
		p += 2;
	}
	while (p < end && *p) {
		u64 digit;
		WCHAR ch = *p;

		if (ch >= '0' && ch <= '9')
			digit = (u64)(ch - '0');
		else if (base == 16 && ch >= 'a' && ch <= 'f')
			digit = (u64)(ch - 'a' + 10);
		else if (base == 16 && ch >= 'A' && ch <= 'F')
			digit = (u64)(ch - 'A' + 10);
		else
			break;
		if (val > (max_val - digit) / base)
			return false;
		val = val * base + digit;
		any = true;
		p++;
	}
	if (!any)
		return false;
	*pp = p;
	*out = val;
	return true;
}

static bool w32_encode_sid_buf(u8 rev, u64 auth, const u32 *subs, u8 sub_count,
			       u8 *out_buf, u8 *out_len)
{
	u8 i;

	if (rev != 1 || sub_count > 15 || auth > 0xFFFFFFFFFFFFULL)
		return false;
	out_buf[0] = rev;
	out_buf[1] = sub_count;
	out_buf[2] = (u8)((auth >> 40) & 0xffU);
	out_buf[3] = (u8)((auth >> 32) & 0xffU);
	out_buf[4] = (u8)((auth >> 24) & 0xffU);
	out_buf[5] = (u8)((auth >> 16) & 0xffU);
	out_buf[6] = (u8)((auth >> 8) & 0xffU);
	out_buf[7] = (u8)(auth & 0xffU);
	for (i = 0; i < sub_count; i++) {
		u32 v = subs[i];

		out_buf[8 + i * 4 + 0] = (u8)(v & 0xffU);
		out_buf[8 + i * 4 + 1] = (u8)((v >> 8) & 0xffU);
		out_buf[8 + i * 4 + 2] = (u8)((v >> 16) & 0xffU);
		out_buf[8 + i * 4 + 3] = (u8)((v >> 24) & 0xffU);
	}
	*out_len = (u8)(8U + (size_t)sub_count * 4U);
	return true;
}

static bool w32_parse_sid_str(const WCHAR *s, size_t nchars, u8 *out_buf, u8 *out_len)
{
	static const struct {
		char tag[2];
		u64 auth;
		u8 count;
		u32 subs[6];
	} aliases[] = {
		{ { 'S', 'Y' },  5, 1, { 18 } },
		{ { 'B', 'A' },  5, 2, { 32, 544 } },
		{ { 'B', 'U' },  5, 2, { 32, 545 } },
		{ { 'B', 'G' },  5, 2, { 32, 546 } },
		{ { 'P', 'U' },  5, 2, { 32, 547 } },
		{ { 'A', 'O' },  5, 2, { 32, 548 } },
		{ { 'S', 'O' },  5, 2, { 32, 549 } },
		{ { 'P', 'O' },  5, 2, { 32, 550 } },
		{ { 'B', 'O' },  5, 2, { 32, 551 } },
		{ { 'R', 'D' },  5, 2, { 32, 555 } },
		{ { 'M', 'U' },  5, 2, { 32, 558 } },
		{ { 'R', 'M' },  5, 2, { 32, 580 } },
		{ { 'W', 'D' },  1, 1, { 0 } },
		{ { 'A', 'U' },  5, 1, { 11 } },
		{ { 'L', 'S' },  5, 1, { 19 } },
		{ { 'N', 'S' },  5, 1, { 20 } },
		{ { 'I', 'U' },  5, 1, { 4 } },
		{ { 'S', 'U' },  5, 1, { 6 } },
		{ { 'A', 'N' },  5, 1, { 7 } },
		{ { 'P', 'S' },  5, 1, { 10 } },
		{ { 'N', 'U' },  5, 1, { 2 } },
		{ { 'O', 'W' },  3, 1, { 4 } },
		{ { 'C', 'O' },  3, 1, { 0 } },
		{ { 'C', 'G' },  3, 1, { 1 } },
		{ { 'R', 'C' },  5, 1, { 12 } },
		{ { 'W', 'R' },  5, 1, { 33 } },
		{ { 'A', 'C' }, 15, 2, { 2, 1 } },
		{ { 'L', 'P' }, 15, 2, { 2, 2 } },
		{ { 'L', 'W' }, 16, 1, { 4096 } },
		{ { 'M', 'E' }, 16, 1, { 8192 } },
		{ { 'M', 'P' }, 16, 1, { 8448 } },
		{ { 'H', 'I' }, 16, 1, { 12288 } },
		{ { 'S', 'I' }, 16, 1, { 16384 } },
		{ { 'U', 'D' },  5, 6, { 84, 0, 0, 0, 0, 0 } },
	};
	const WCHAR *p = s, *end = s + nchars;
	u64 rev = 0, auth = 0;
	u32 subs[15];
	u8 sub_count = 0;

	if (!s || nchars == 0)
		return false;
	if (nchars == 2 && s[0] < 128 && s[1] < 128) {
		char c0 = (char)toupper((unsigned char)s[0]);
		char c1 = (char)toupper((unsigned char)s[1]);
		size_t i;

		for (i = 0; i < ARRAY_SIZE(aliases); i++) {
			if (aliases[i].tag[0] == c0 && aliases[i].tag[1] == c1)
				return w32_encode_sid_buf(1, aliases[i].auth,
							  aliases[i].subs,
							  aliases[i].count,
							  out_buf, out_len);
		}
		return false;
	}
	if (nchars < 4 || (p[0] != 'S' && p[0] != 's') || p[1] != '-')
		return false;
	p += 2;
	if (!w32_parse_sid_u64(&p, end, 255, &rev) || rev != 1 || p >= end || *p != '-')
		return false;
	p++;
	if (!w32_parse_sid_u64(&p, end, 0xFFFFFFFFFFFFULL, &auth))
		return false;
	while (p < end && *p == '-') {
		u64 sub = 0;

		p++;
		if (sub_count >= 15 || !w32_parse_sid_u64(&p, end, 0xFFFFFFFFULL, &sub))
			return false;
		subs[sub_count++] = (u32)sub;
	}
	if (p != end)
		return false;
	return w32_encode_sid_buf((u8)rev, auth, subs, sub_count, out_buf, out_len);
}

static NTSTATUS NTAPI w32_SeConvertStringSidToSid(const void *str_arg, PVOID *sid_out)
{
	WCHAR wbuf[257];
	u8 raw[68];
	u8 raw_len = 0;
	size_t nchars = 0;
	u8 *sid;
	NTSTATUS st;

	if (sid_out)
		*sid_out = NULL;
	if (!str_arg || !sid_out)
		return STATUS_INVALID_PARAMETER;

	/*
	 * Probe whether caller passed PCWSTR (null-terminated UTF-16LE) or
	 * PUNICODE_STRING so both conventions work safely without faulting.
	 */
	{
		u8 hdr[16] = { };
		const WCHAR *src = str_arg;
		size_t max_chars = 256;

		if (!copy_from_kernel_nofault(hdr, str_arg, sizeof(hdr))) {
			u16 ulen = *(const u16 *)(hdr + 0);
			u16 umax = *(const u16 *)(hdr + 2);
			u64 uptr = *(const u64 *)(hdr + 8);
			WCHAR w0 = *(const WCHAR *)(hdr + 0);
			WCHAR w1 = *(const WCHAR *)(hdr + 2);

			if (!((w0 == 'S' || w0 == 's') && w1 == '-') &&
			    ulen > 0 && !(ulen & 1U) && ulen <= umax && umax <= 1024U &&
			    uptr >= (u64)PAGE_OFFSET) {
				src = (const WCHAR *)(uintptr_t)uptr;
				max_chars = min_t(size_t, ulen / 2U, 256U);
			}
		}
		while (nchars < max_chars) {
			WCHAR ch = 0;

			if (copy_from_kernel_nofault(&ch, src + nchars, sizeof(ch)))
				break;
			if (!ch)
				break;
			wbuf[nchars++] = ch;
		}
		wbuf[nchars] = 0;
	}

	if (!nchars)
		st = STATUS_INVALID_PARAMETER;
	else if (!w32_parse_sid_str(wbuf, nchars, raw, &raw_len))
		st = STATUS_INVALID_SID;
	else {
		sid = gb_nt_pool_alloc(raw_len, 0x69536553U, true);
		if (!sid) {
			st = STATUS_NO_MEMORY;
		} else {
			memcpy(sid, raw, raw_len);
			*sid_out = sid;
			st = STATUS_SUCCESS;
		}
	}

	if (unlikely(gb_trace_session)) {
		char asc[160];
		size_t k, show = min_t(size_t, nchars, sizeof(asc) - 1);

		for (k = 0; k < show; k++)
			asc[k] = (wbuf[k] >= 32 && wbuf[k] < 127) ? (char)wbuf[k] : '?';
		asc[show] = '\0';
		pr_info_ratelimited("glassbone[se]: SeConvertStringSidToSid comm=%s '%s' (nchars=%zu sub=%u len=%u) -> 0x%08x\n",
				    current->comm, asc, nchars,
				    NT_SUCCESS(st) ? (u32)raw[1] : 0U,
				    NT_SUCCESS(st) ? (u32)raw_len : 0U, (u32)st);
	}
	return st;
}

static bool w32_sddl_parse_rights(const WCHAR *s, size_t n, u32 *out_mask)
{
	static const struct {
		char tag[2];
		u32 mask;
	} rmap[] = {
		{ { 'G', 'A' }, 0x10000000U }, { { 'G', 'R' }, 0x80000000U },
		{ { 'G', 'W' }, 0x40000000U }, { { 'G', 'X' }, 0x20000000U },
		{ { 'R', 'C' }, 0x00020000U }, { { 'S', 'D' }, 0x00010000U },
		{ { 'W', 'D' }, 0x00040000U }, { { 'W', 'O' }, 0x00080000U },
		{ { 'F', 'A' }, 0x001F01FFU }, { { 'F', 'R' }, 0x00120089U },
		{ { 'F', 'W' }, 0x00120116U }, { { 'F', 'X' }, 0x001200A0U },
		{ { 'K', 'A' }, 0x000F003FU }, { { 'K', 'R' }, 0x00020019U },
		{ { 'K', 'W' }, 0x00020006U }, { { 'K', 'X' }, 0x00020019U },
		{ { 'C', 'C' }, 0x00000001U }, { { 'D', 'C' }, 0x00000002U },
		{ { 'L', 'C' }, 0x00000004U }, { { 'S', 'W' }, 0x00000008U },
		{ { 'R', 'P' }, 0x00000010U }, { { 'W', 'P' }, 0x00000020U },
		{ { 'D', 'T' }, 0x00000040U }, { { 'L', 'O' }, 0x00000080U },
		{ { 'C', 'R' }, 0x00000100U }, { { 'N', 'W' }, 0x00000001U },
		{ { 'N', 'R' }, 0x00000002U }, { { 'N', 'X' }, 0x00000004U },
	};
	u32 mask = 0;
	size_t i = 0;

	if (n == 0) {
		*out_mask = 0;
		return true;
	}
	if (n >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		const WCHAR *p = s;
		u64 v = 0;

		if (!w32_parse_sid_u64(&p, s + n, 0xFFFFFFFFULL, &v) || p != s + n)
			return false;
		*out_mask = (u32)v;
		return true;
	}
	if (n & 1)
		return false;
	while (i + 1 < n) {
		char c0, c1;
		bool found = false;
		size_t k;

		if (s[i] >= 128 || s[i + 1] >= 128)
			return false;
		c0 = (char)toupper((unsigned char)s[i]);
		c1 = (char)toupper((unsigned char)s[i + 1]);
		for (k = 0; k < ARRAY_SIZE(rmap); k++) {
			if (rmap[k].tag[0] == c0 && rmap[k].tag[1] == c1) {
				mask |= rmap[k].mask;
				found = true;
				break;
			}
		}
		if (!found)
			return false;
		i += 2;
	}
	*out_mask = mask;
	return true;
}

static bool w32_sddl_parse_acl(const WCHAR **pp, const WCHAR *end, bool is_sacl,
			       u16 *ctrl_out, bool *null_acl_out,
			       u8 *acl_buf, size_t acl_cap, u32 *acl_len_out, u16 *ace_cnt_out)
{
	const WCHAR *p = *pp;
	u16 ctrl = is_sacl ? 0x0010U : 0x0004U; /* SE_SACL_PRESENT / SE_DACL_PRESENT */
	u32 off = 8;
	u16 ace_cnt = 0;

	*null_acl_out = false;
	*acl_len_out = 0;
	*ace_cnt_out = 0;

	/* Optional NO_ACCESS_CONTROL -> NULL DACL/SACL */
	if ((size_t)(end - p) >= 17) {
		static const char nac[] = "NO_ACCESS_CONTROL";
		size_t k;
		bool match = true;

		for (k = 0; k < 17; k++) {
			if (p[k] >= 128 || toupper((unsigned char)p[k]) != nac[k]) {
				match = false;
				break;
			}
		}
		if (match) {
			*pp = p + 17;
			*ctrl_out |= ctrl;
			*null_acl_out = true;
			return true;
		}
	}

	/* Control flags before '(' */
	while (p < end && *p != '(') {
		if (p + 1 < end && p[1] == ':')
			break; /* next section */
		if (*p == 'P' || *p == 'p') {
			ctrl |= is_sacl ? 0x2000U : 0x1000U;
			p++;
		} else if (p + 1 < end &&
			   (*p == 'A' || *p == 'a') &&
			   (p[1] == 'I' || p[1] == 'i')) {
			ctrl |= is_sacl ? 0x0800U : 0x0400U;
			p += 2;
		} else if (p + 1 < end &&
			   (*p == 'A' || *p == 'a') &&
			   (p[1] == 'R' || p[1] == 'r')) {
			ctrl |= is_sacl ? 0x0200U : 0x0100U;
			p += 2;
		} else {
			p++;
		}
	}

	/* Parse zero or more (type;flags;rights;obj_guid;inh_guid;sid[;cond]) ACEs */
	while (p < end && *p == '(') {
		const WCHAR *close = p + 1;
		const WCHAR *fields[7];
		size_t flens[7];
		int nf = 0;
		const WCHAR *fstart;
		u8 ace_type = 0, ace_flags = 0, sid_len = 0;
		u8 sid_raw[68];
		u32 mask = 0, ace_sz;
		bool skip = false;

		while (close < end && *close != ')')
			close++;
		if (close >= end)
			return false;
		fstart = p + 1;
		while (fstart <= close && nf < 7) {
			const WCHAR *semi = fstart;

			while (semi < close && *semi != ';')
				semi++;
			fields[nf] = fstart;
			flens[nf] = (size_t)(semi - fstart);
			nf++;
			if (semi >= close)
				break;
			fstart = semi + 1;
		}
		p = close + 1;
		if (nf < 6)
			continue;

		/* ACE type */
		if (flens[0] == 1 && (fields[0][0] == 'A' || fields[0][0] == 'a'))
			ace_type = 0; /* ACCESS_ALLOWED_ACE_TYPE */
		else if (flens[0] == 1 && (fields[0][0] == 'D' || fields[0][0] == 'd'))
			ace_type = 1; /* ACCESS_DENIED_ACE_TYPE */
		else if (flens[0] == 2 &&
			 (fields[0][0] == 'A' || fields[0][0] == 'a') &&
			 (fields[0][1] == 'U' || fields[0][1] == 'u'))
			ace_type = 2; /* SYSTEM_AUDIT_ACE_TYPE */
		else if (flens[0] == 2 &&
			 (fields[0][0] == 'M' || fields[0][0] == 'm') &&
			 (fields[0][1] == 'L' || fields[0][1] == 'l'))
			ace_type = 0x11; /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */
		else
			skip = true;
		if (skip)
			continue;

		/* ACE flags */
		if ((flens[1] & 1) == 0) {
			size_t k;

			for (k = 0; k + 1 < flens[1]; k += 2) {
				char c0 = (fields[1][k] < 128) ?
					  (char)toupper((unsigned char)fields[1][k]) : 0;
				char c1 = (fields[1][k + 1] < 128) ?
					  (char)toupper((unsigned char)fields[1][k + 1]) : 0;

				if (c0 == 'O' && c1 == 'I') ace_flags |= 0x01;
				else if (c0 == 'C' && c1 == 'I') ace_flags |= 0x02;
				else if (c0 == 'N' && c1 == 'P') ace_flags |= 0x04;
				else if (c0 == 'I' && c1 == 'O') ace_flags |= 0x08;
				else if (c0 == 'I' && c1 == 'D') ace_flags |= 0x10;
				else if (c0 == 'S' && c1 == 'A') ace_flags |= 0x40;
				else if (c0 == 'F' && c1 == 'A') ace_flags |= 0x80;
			}
		}

		if (!w32_sddl_parse_rights(fields[2], flens[2], &mask))
			continue;
		if (!w32_parse_sid_str(fields[5], flens[5], sid_raw, &sid_len))
			continue;

		ace_sz = 8U + sid_len;
		if (off + ace_sz > acl_cap)
			return false;
		acl_buf[off + 0] = ace_type;
		acl_buf[off + 1] = ace_flags;
		*(u16 *)(acl_buf + off + 2) = (u16)ace_sz;
		*(u32 *)(acl_buf + off + 4) = mask;
		memcpy(acl_buf + off + 8, sid_raw, sid_len);
		off += ace_sz;
		ace_cnt++;
	}

	/* Fill 8-byte ACL header */
	acl_buf[0] = 2; /* ACL_REVISION */
	acl_buf[1] = 0;
	*(u16 *)(acl_buf + 2) = (u16)off;
	*(u16 *)(acl_buf + 4) = ace_cnt;
	*(u16 *)(acl_buf + 6) = 0;

	*pp = p;
	*ctrl_out |= ctrl;
	*acl_len_out = off;
	*ace_cnt_out = ace_cnt;
	return true;
}

static NTSTATUS NTAPI w32_SeConvertStringSecurityDescriptorToSecurityDescriptor(
	const void *str_arg, ULONG rev, PVOID *sd_out, PULONG sd_len)
{
	WCHAR *wbuf = NULL;
	size_t nchars = 0;
	u8 owner[68], group[68];
	u8 owner_len = 0, group_len = 0;
	u8 *dacl_buf = NULL, *sacl_buf = NULL;
	u32 dacl_len = 0, sacl_len = 0;
	u16 dacl_aces = 0, sacl_aces = 0;
	bool has_dacl = false, dacl_null = false;
	bool has_sacl = false, sacl_null = false;
	u16 ctrl = 0x8000U; /* SE_SELF_RELATIVE */
	const WCHAR *p, *end;
	u32 total, cur, o_off = 0, g_off = 0, s_off = 0, d_off = 0;
	u8 *sd;

	if (!sd_out)
		return STATUS_INVALID_PARAMETER;
	*sd_out = NULL;
	if (sd_len)
		*sd_len = 0;
	if (!str_arg || (rev && rev != 1U))
		return STATUS_INVALID_PARAMETER;

	wbuf = kmalloc_array(2049, sizeof(WCHAR), GFP_KERNEL);
	dacl_buf = kzalloc(4096, GFP_KERNEL);
	sacl_buf = kzalloc(1024, GFP_KERNEL);
	if (!wbuf || !dacl_buf || !sacl_buf) {
		kfree(wbuf);
		kfree(dacl_buf);
		kfree(sacl_buf);
		return STATUS_NO_MEMORY;
	}

	/*
	 * Windows ntoskrnl!SeConvertStringSecurityDescriptorToSecurityDescriptor
	 * takes PCWSTR (null-terminated UTF-16LE). Probe the header safely so a
	 * PUNICODE_STRING caller cannot fault either.
	 */
	{
		u8 hdr[16] = { };
		const WCHAR *src = str_arg;
		size_t max_chars = 2048;

		if (!copy_from_kernel_nofault(hdr, str_arg, sizeof(hdr))) {
			u16 ulen = *(const u16 *)(hdr + 0);
			u16 umax = *(const u16 *)(hdr + 2);
			u64 uptr = *(const u64 *)(hdr + 8);
			WCHAR w0 = *(const WCHAR *)(hdr + 0);
			WCHAR w1 = *(const WCHAR *)(hdr + 2);

			if (w1 != ':' && w0 != '(' &&
			    ulen > 0 && !(ulen & 1U) && ulen <= umax && umax <= 8192U &&
			    uptr >= (u64)PAGE_OFFSET) {
				src = (const WCHAR *)(uintptr_t)uptr;
				max_chars = min_t(size_t, ulen / 2U, 2048U);
			}
		}
		while (nchars < max_chars) {
			WCHAR ch = 0;

			if (copy_from_kernel_nofault(&ch, src + nchars, sizeof(ch)))
				break;
			if (!ch)
				break;
			wbuf[nchars++] = ch;
		}
		wbuf[nchars] = 0;
	}

	p = wbuf;
	end = wbuf + nchars;
	while (p + 1 < end) {
		WCHAR sec = *p;

		if (p[1] != ':') {
			p++;
			continue;
		}
		p += 2;
		if (sec == 'O' || sec == 'o' || sec == 'G' || sec == 'g') {
			const WCHAR *sstart = p;

			while (p < end && !(p + 1 < end && p[1] == ':'))
				p++;
			if (sec == 'O' || sec == 'o')
				(void)w32_parse_sid_str(sstart, (size_t)(p - sstart),
							owner, &owner_len);
			else
				(void)w32_parse_sid_str(sstart, (size_t)(p - sstart),
							group, &group_len);
		} else if (sec == 'D' || sec == 'd') {
			if (w32_sddl_parse_acl(&p, end, false, &ctrl, &dacl_null,
					       dacl_buf, 4096, &dacl_len, &dacl_aces))
				has_dacl = true;
		} else if (sec == 'S' || sec == 's') {
			if (w32_sddl_parse_acl(&p, end, true, &ctrl, &sacl_null,
					       sacl_buf, 1024, &sacl_len, &sacl_aces))
				has_sacl = true;
		}
	}

	if (!has_dacl && !has_sacl && !owner_len && !group_len)
		ctrl |= 0x0004U; /* fallback minimal valid self-relative SD */

	cur = 20U;
	if (owner_len) {
		o_off = cur;
		cur += ALIGN(owner_len, 4U);
	}
	if (group_len) {
		g_off = cur;
		cur += ALIGN(group_len, 4U);
	}
	if (has_sacl && !sacl_null && sacl_len >= 8) {
		s_off = cur;
		cur += ALIGN(sacl_len, 4U);
	}
	if (has_dacl && !dacl_null && dacl_len >= 8) {
		d_off = cur;
		cur += ALIGN(dacl_len, 4U);
	}
	total = cur;

	sd = gb_nt_pool_alloc(total, 0x64536553U, true);
	if (!sd) {
		kfree(wbuf);
		kfree(dacl_buf);
		kfree(sacl_buf);
		return STATUS_NO_MEMORY;
	}
	sd[0] = 1; /* Revision */
	sd[1] = 0;
	*(u16 *)(sd + 2) = ctrl;
	*(u32 *)(sd + 4) = o_off;
	*(u32 *)(sd + 8) = g_off;
	*(u32 *)(sd + 12) = s_off;
	*(u32 *)(sd + 16) = d_off;
	if (o_off)
		memcpy(sd + o_off, owner, owner_len);
	if (g_off)
		memcpy(sd + g_off, group, group_len);
	if (s_off)
		memcpy(sd + s_off, sacl_buf, sacl_len);
	if (d_off)
		memcpy(sd + d_off, dacl_buf, dacl_len);

	if (unlikely(gb_trace_session)) {
		char asc[161];
		size_t k, show = min_t(size_t, nchars, sizeof(asc) - 1);

		for (k = 0; k < show; k++)
			asc[k] = (wbuf[k] >= 32 && wbuf[k] < 127) ? (char)wbuf[k] : '?';
		asc[show] = '\0';
		pr_info_ratelimited("glassbone[se]: SDDL comm=%s '%s' -> len=%u ctrl=0x%x dacl_aces=%u sacl_aces=%u\n",
				    current->comm, asc, total, (u32)ctrl, dacl_aces, sacl_aces);
	}

	kfree(wbuf);
	kfree(dacl_buf);
	kfree(sacl_buf);
	*sd_out = sd;
	if (sd_len)
		*sd_len = total;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_SeAuditFipsCryptoSelftests(BOOLEAN success)
{
	return STATUS_SUCCESS;
}

static void NTAPI w32_SePrivilegeObjectAuditAlarm(HANDLE handle, PVOID subject_ctx,
						  ACCESS_MASK desired, PVOID privs,
						  BOOLEAN granted, KPROCESSOR_MODE mode)
{
}

static NTSTATUS NTAPI w32_SeReportSecurityEventWithSubCategory(ULONG flags,
							       PUNICODE_STRING source_name,
							       PVOID user_sid, PVOID audit_params,
							       ULONG sub_category)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_SeSetAuditParameter(PVOID audit_params, ULONG type, ULONG index,
					      PVOID data)
{
	return STATUS_SUCCESS;
}

/* =========================================================================
 * 6. Real Cancel-Safe IRP Queues (IoCsq*) & I/O / PnP / WMI Exports
 * ========================================================================= */

typedef NTSTATUS (NTAPI *gb_csq_insert_irp_fn)(PVOID csq, PVOID irp);
typedef NTSTATUS (NTAPI *gb_csq_insert_irp_ex_fn)(PVOID csq, PVOID irp, PVOID insert_ctx);
typedef void     (NTAPI *gb_csq_remove_irp_fn)(PVOID csq, PVOID irp);
typedef PVOID    (NTAPI *gb_csq_peek_next_irp_fn)(PVOID csq, PVOID irp, PVOID peek_ctx);
typedef void     (NTAPI *gb_csq_acquire_lock_fn)(PVOID csq, KIRQL *irql);
typedef void     (NTAPI *gb_csq_release_lock_fn)(PVOID csq, KIRQL irql);
typedef void     (NTAPI *gb_csq_complete_canceled_fn)(PVOID csq, PVOID irp);

/* Windows x64 IO_CSQ (0x40 bytes) */
struct gb_io_csq {
	ULONG Type;
	ULONG _pad;
	PVOID CsqInsertIrp;
	PVOID CsqRemoveIrp;
	PVOID CsqPeekNextIrp;
	PVOID CsqAcquireLock;
	PVOID CsqReleaseLock;
	PVOID CsqCompleteCanceledIrp;
	PVOID ReservePointer;
};

/* Windows x64 IO_CSQ_IRP_CONTEXT (0x18 bytes) */
struct gb_io_csq_irp_ctx {
	ULONG Type;
	ULONG _pad;
	PVOID Irp;
	struct gb_io_csq *Csq;
};

#define GB_IO_TYPE_CSQ             1
#define GB_IO_TYPE_CSQ_IRP_CONTEXT 2
#define GB_IO_TYPE_CSQ_EX          3

static NTSTATUS NTAPI w32_IoCsqInitialize(struct gb_io_csq *csq, PVOID insert_irp,
					  PVOID remove_irp, PVOID peek_next,
					  PVOID acquire_lock, PVOID release_lock,
					  PVOID complete_canceled)
{
	if (!csq)
		return STATUS_INVALID_PARAMETER;
	csq->Type = GB_IO_TYPE_CSQ;
	csq->CsqInsertIrp = insert_irp;
	csq->CsqRemoveIrp = remove_irp;
	csq->CsqPeekNextIrp = peek_next;
	csq->CsqAcquireLock = acquire_lock;
	csq->CsqReleaseLock = release_lock;
	csq->CsqCompleteCanceledIrp = complete_canceled;
	csq->ReservePointer = NULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_IoCsqInitializeEx(struct gb_io_csq *csq, PVOID insert_irp_ex,
					    PVOID remove_irp, PVOID peek_next,
					    PVOID acquire_lock, PVOID release_lock,
					    PVOID complete_canceled)
{
	NTSTATUS st = w32_IoCsqInitialize(csq, insert_irp_ex, remove_irp, peek_next,
					  acquire_lock, release_lock, complete_canceled);
	if (st == STATUS_SUCCESS)
		csq->Type = GB_IO_TYPE_CSQ_EX;
	return st;
}

static NTSTATUS NTAPI w32_IoCsqInsertIrpEx(struct gb_io_csq *csq, PVOID irp,
					   struct gb_io_csq_irp_ctx *ctx, PVOID insert_ctx)
{
	KIRQL irql = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (!csq || !irp)
		return STATUS_INVALID_PARAMETER;
	if (csq->CsqAcquireLock)
		((gb_csq_acquire_lock_fn)csq->CsqAcquireLock)(csq, &irql);
	if (ctx) {
		ctx->Type = GB_IO_TYPE_CSQ_IRP_CONTEXT;
		ctx->Irp = irp;
		ctx->Csq = csq;
	}
	if (csq->CsqInsertIrp) {
		if (csq->Type == GB_IO_TYPE_CSQ_EX)
			st = ((gb_csq_insert_irp_ex_fn)csq->CsqInsertIrp)(csq, irp, insert_ctx);
		else
			((gb_csq_insert_irp_fn)csq->CsqInsertIrp)(csq, irp);
	}
	if (csq->CsqReleaseLock)
		((gb_csq_release_lock_fn)csq->CsqReleaseLock)(csq, irql);
	return st;
}

static void NTAPI w32_IoCsqInsertIrp(struct gb_io_csq *csq, PVOID irp,
				     struct gb_io_csq_irp_ctx *ctx)
{
	w32_IoCsqInsertIrpEx(csq, irp, ctx, NULL);
}

static PVOID NTAPI w32_IoCsqRemoveNextIrp(struct gb_io_csq *csq, PVOID peek_ctx)
{
	KIRQL irql = 0;
	PVOID irp = NULL;

	if (!csq || !csq->CsqPeekNextIrp)
		return NULL;
	if (csq->CsqAcquireLock)
		((gb_csq_acquire_lock_fn)csq->CsqAcquireLock)(csq, &irql);
	irp = ((gb_csq_peek_next_irp_fn)csq->CsqPeekNextIrp)(csq, NULL, peek_ctx);
	if (irp && csq->CsqRemoveIrp)
		((gb_csq_remove_irp_fn)csq->CsqRemoveIrp)(csq, irp);
	if (csq->CsqReleaseLock)
		((gb_csq_release_lock_fn)csq->CsqReleaseLock)(csq, irql);
	return irp;
}

static NTSTATUS NTAPI w32_IoAddBugcheckTriageThread(PVOID thread)
{
	(void)thread;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_IoConnectInterruptEx(PVOID params)
{
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI w32_IoDisconnectInterruptEx(PVOID params)
{
}

static NTSTATUS NTAPI w32_IoGetDeviceInterfacePropertyData(PUNICODE_STRING sym_link,
							   PVOID prop_key, ULONG lcid,
							   ULONG flags, ULONG size, PVOID data,
							   PULONG req_size, PULONG type)
{
	(void)lcid;
	(void)flags;
	return gb_pnp_get_iface_prop(sym_link, prop_key, size, data, req_size, type);
}

static NTSTATUS NTAPI w32_IoSetDeviceInterfacePropertyData(PUNICODE_STRING sym_link,
							   PVOID prop_key, ULONG lcid,
							   ULONG flags, ULONG type, ULONG size,
							   PVOID data)
{
	(void)lcid;
	(void)flags;
	return gb_pnp_set_iface_prop(sym_link, prop_key, type, size, data);
}

static NTSTATUS NTAPI w32_IoSetDevicePropertyData(PVOID pdo, PVOID prop_key, ULONG lcid,
						  ULONG flags, ULONG type, ULONG size,
						  PVOID data)
{
	(void)lcid;
	(void)flags;
	return gb_pnp_set_dev_prop((PDEVICE_OBJECT)pdo, prop_key, type, size, data);
}

static NTSTATUS NTAPI w32_IoGetIommuInterfaceEx(ULONG version, ULONG64 flags, PVOID iface)
{
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI w32_IoInvalidateDeviceRelations(PVOID pdo, ULONG type)
{
	gb_pnp_invalidate_device_relations((PDEVICE_OBJECT)pdo, type);
}

static void NTAPI w32_IoInvalidateDeviceState(PVOID pdo)
{
}

static NTSTATUS NTAPI w32_IoOpenDriverRegistryKey(PVOID drv_obj, ULONG reg_key_type,
						  ACCESS_MASK access, ULONG flags,
						  PHANDLE key_h)
{
	if (key_h)
		*key_h = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI w32_IoQueryDeviceDescription(PVOID bus_type, PULONG bus_num,
						   PVOID ctrl_type, PULONG ctrl_num,
						   PVOID periph_type, PULONG periph_num,
						   PVOID callout, PVOID ctx)
{
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static void NTAPI w32_IoQueueThreadIrp(PVOID irp)
{
}

static BOOLEAN NTAPI w32_IoRaiseInformationalHardError(NTSTATUS status, PUNICODE_STRING str,
						       PETHREAD thread)
{
	return 1;
}

static NTSTATUS NTAPI w32_IoReportRootDevice(PVOID drv_obj)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_IoUnregisterPlugPlayNotificationEx(PVOID notif_entry)
{
	return gb_pnp_unregister_notification(notif_entry);
}

static NTSTATUS NTAPI w32_IoWMIHandleToInstanceName(PVOID data_block, HANDLE file_h,
						    PUNICODE_STRING inst_name)
{
	return STATUS_NOT_SUPPORTED;
}

/* =========================================================================
 * 7. PoFx Power Framework, Po*, Inbv*, Ttm*, Pcw*, Etw*, Dbg*, Ex*, Sk*, Vsl*
 * ========================================================================= */

struct gb_pofx_device {
	PVOID context;
	ULONG component_count;
};

static NTSTATUS NTAPI w32_PoFxRegisterDevice(PVOID pdo, PVOID pofx_dev_info, PVOID *handle)
{
	struct gb_pofx_device *dev;

	if (!handle)
		return STATUS_INVALID_PARAMETER;
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return STATUS_NO_MEMORY;
	*handle = dev;
	return STATUS_SUCCESS;
}

static void NTAPI w32_PoFxUnregisterDevice(PVOID handle)
{
	kfree(handle);
}

static void NTAPI w32_PoFxStartDevicePowerManagement(PVOID handle) {}
static void NTAPI w32_PoFxActivateComponent(PVOID handle, ULONG comp, ULONG flags) {}
static void NTAPI w32_PoFxIdleComponent(PVOID handle, ULONG comp, ULONG flags) {}
static void NTAPI w32_PoFxCompleteIdleCondition(PVOID handle, ULONG comp) {}
static void NTAPI w32_PoFxCompleteIdleState(PVOID handle, ULONG comp) {}
static void NTAPI w32_PoFxCompleteDevicePowerNotRequired(PVOID handle) {}
static void NTAPI w32_PoFxCompleteDirectedPowerDown(PVOID handle) {}
static void NTAPI w32_PoFxReportDevicePoweredOn(PVOID handle) {}
static void NTAPI w32_PoFxSetComponentLatency(PVOID handle, ULONG comp, ULONGLONG lat) {}
static void NTAPI w32_PoFxSetComponentResidency(PVOID handle, ULONG comp, ULONGLONG res) {}
static void NTAPI w32_PoFxSetDeviceIdleTimeout(PVOID handle, ULONGLONG timeout) {}

static NTSTATUS NTAPI w32_PoFxAddComponentRelation(PVOID handle, ULONG comp, PVOID target,
						   ULONG target_comp, PVOID ctx)
{
	return STATUS_SUCCESS;
}

static void NTAPI w32_PoFxRemoveComponentRelation(PVOID handle, ULONG comp, PVOID target,
						  ULONG target_comp)
{
}

static NTSTATUS NTAPI w32_PoFxPowerControl(PVOID handle, PVOID code, PVOID in_buf, SIZE_T in_sz,
					   PVOID out_buf, SIZE_T out_sz, PSIZE_T bytes_ret,
					   PVOID ctx)
{
	if (bytes_ret)
		*bytes_ret = 0;
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI w32_PoLatencySensitivityHint(ULONG type) {}
static void NTAPI w32_PoNotifyVSyncChange(BOOLEAN enabled) {}
static void NTAPI w32_PoSetUserPresent(ULONG flags) {}

static NTSTATUS NTAPI w32_PoRequestShutdownEvent(PVOID *event_out)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!event_out)
		return STATUS_SUCCESS;
	*event_out = NULL;
	if (!gb_ke_event_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_event_type, NULL, 0, NULL,
				 sizeof(KEVENT), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_event((PKEVENT)obj, NotificationEvent, false);
	*event_out = obj;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PoRequestShutdownEvent -> 0x00000000 ev=%px\n", obj);
	return STATUS_SUCCESS;
}

static void NTAPI w32_InbvNotifyDisplayOwnershipChange(BOOLEAN acquired, PVOID cb) {}
static void NTAPI w32_InbvSetVirtualFrameBuffer(PVOID fb) {}

static NTSTATUS NTAPI w32_TtmNotifyDeviceArrival(ULONG type, HANDLE dev_h, BOOLEAN is_local,
						 PVOID *ttm_handle)
{
	if (ttm_handle)
		*ttm_handle = (PVOID)(uintptr_t)0x1;
	return STATUS_SUCCESS;
}

static void NTAPI w32_TtmNotifyDeviceDeparture(ULONG type, PVOID ttm_handle) {}
static void NTAPI w32_TtmNotifyDeviceInput(ULONG type, PVOID ttm_handle) {}

static NTSTATUS NTAPI w32_PcwRegister(PVOID *reg_out, PVOID info)
{
	if (reg_out)
		*reg_out = (PVOID)(uintptr_t)0x1;
	return STATUS_SUCCESS;
}

static void NTAPI w32_PcwUnregister(PVOID reg)
{
	(void)reg;
}

static NTSTATUS NTAPI w32_PcwCreateInstance(PVOID *inst_out, PVOID reg, PUNICODE_STRING name,
					    ULONG count, PVOID data)
{
	(void)reg;
	(void)name;
	(void)count;
	(void)data;
	if (inst_out)
		*inst_out = (PVOID)(uintptr_t)0x2;
	return STATUS_SUCCESS;
}

static void NTAPI w32_PcwCloseInstance(PVOID inst)
{
	(void)inst;
}

static NTSTATUS NTAPI w32_PcwAddInstance(PVOID buf, PUNICODE_STRING name, ULONG id,
					 ULONG count, PVOID data)
{
	return STATUS_SUCCESS;
}

static void NTAPI w32_EtwpDisableStackWalkApc(void) {}
static void NTAPI w32_EtwpReenableStackWalkApc(void) {}
static NTSTATUS NTAPI w32_EtwTelemetryCoverageReport(PVOID info) { return STATUS_SUCCESS; }

static NTSTATUS NTAPI w32_DbgkLkmdRegisterCallback(PVOID cb, PVOID ctx, ULONG flags)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_DbgkWerCaptureLiveKernelDump(PUNICODE_STRING comp, ULONG bugcheck,
						       ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3,
						       ULONG_PTR p4, PVOID secondary,
						       ULONG secondary_sz, ULONG flags)
{
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_DbgPrompt(const char *prompt, char *resp, ULONG max_len)
{
	if (resp && max_len)
		resp[0] = '\0';
	return 0;
}

static NTSTATUS NTAPI w32_DifRegisterClassDriverPlugin(PVOID info)
{
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_ExGetFirmwareType(void)
{
	return 2; /* FirmwareTypeUefi */
}

static BOOLEAN NTAPI w32_ExIsManufacturingModeEnabled(void) { return 0; }
static BOOLEAN NTAPI w32_ExIsSoftBoot(void) { return 0; }

static NTSTATUS NTAPI w32_ExQueryFastCacheDevLicense(PVOID info)
{
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI w32_ExRaiseHardError(NTSTATUS status, ULONG num_params,
					   ULONG unicode_mask, ULONG_PTR *params,
					   ULONG resp_opt, PULONG resp)
{
	if (resp)
		*resp = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_ExShareAddressSpaceWithDevice(PVOID dev_obj, PVOID *pasid)
{
	return STATUS_NOT_SUPPORTED;
}

static LONG NTAPI w32_ExSystemExceptionFilter(void)
{
	return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

/* Secure Kernel (Sk*) and VSL exports — Glassbone is VTL0 (not VBS/VTL1).
 * SkIsSecureKernel returns NTSTATUS (STATUS_SUCCESS iff running in VTL1). */
static NTSTATUS NTAPI w32_SkIsSecureKernel(void) { return STATUS_NOT_SUPPORTED; }

static NTSTATUS NTAPI w32_SkQuerySecureKernelInformation(ULONG info_class, PVOID buf,
							 ULONG len, PULONG ret_len)
{
	if (ret_len)
		*ret_len = 0;
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI w32_SkInitializePushLock(ULONG_PTR *lock)
{
	if (lock)
		*lock = 0;
}

static void NTAPI w32_SkAcquirePushLockExclusive(ULONG_PTR *lock)
{
	if (!lock)
		return;
	while (!__sync_bool_compare_and_swap(lock, 0ULL, 1ULL)) {
		if (fatal_signal_pending(current) || gb_w32_current_aborted() ||
		    gb_ke_is_unloading()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			schedule_timeout_killable(1);
	}
}

static void NTAPI w32_SkReleasePushLockExclusive(ULONG_PTR *lock)
{
	if (lock)
		__sync_lock_test_and_set(lock, 0ULL);
}

static PVOID NTAPI w32_SkAllocatePool(ULONG pool_type, SIZE_T bytes, ULONG tag)
{
	(void)pool_type;
	(void)tag;
	if (bytes > (32UL * 1024UL * 1024UL))
		return NULL;
	return kvzalloc(bytes ? bytes : 16, GFP_KERNEL);
}

static void NTAPI w32_SkFreePool(ULONG pool_type, PVOID ptr)
{
	(void)pool_type;
	kvfree(ptr);
}

static NTSTATUS NTAPI w32_VslExchangeEntropy(ULONG flags, PVOID in_buf, ULONG in_len,
					     PVOID out_buf, ULONG out_len)
{
	(void)flags;
	(void)in_buf;
	(void)in_len;
	(void)out_buf;
	(void)out_len;
	return STATUS_NOT_SUPPORTED;
}

/* =========================================================================
 * 8. Real RTL Subsystems (ACL/SID, Strings, CodePages, System Info, Crypto)
 * ========================================================================= */

/* Windows ACL & ACE header structures */
struct gb_acl_hdr {
	u8  AclRevision;
	u8  Sbz1;
	u16 AclSize;
	u16 AceCount;
	u16 Sbz2;
};

struct gb_ace_hdr {
	u8  AceType;
	u8  AceFlags;
	u16 AceSize;
};

static NTSTATUS NTAPI w32_RtlGetAcesBufferSize(struct gb_acl_hdr *acl, PULONG buf_sz)
{
	const u8 *p;
	size_t off = sizeof(*acl);
	u16 i;

	if (!acl || !buf_sz)
		return STATUS_INVALID_PARAMETER;
	p = (const u8 *)acl;
	for (i = 0; i < acl->AceCount; i++) {
		const struct gb_ace_hdr *ace;

		if (off + sizeof(*ace) > acl->AclSize)
			return STATUS_INVALID_ACL;
		ace = (const struct gb_ace_hdr *)(p + off);
		if (ace->AceSize < sizeof(*ace) || off + ace->AceSize > acl->AclSize)
			return STATUS_INVALID_ACL;
		off += ace->AceSize;
	}
	*buf_sz = (ULONG)(off - sizeof(*acl));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlAddAce(struct gb_acl_hdr *acl, ULONG ace_rev, ULONG start_idx,
				    const void *ace_list, ULONG ace_list_len)
{
	u8 *p = (u8 *)acl;
	size_t used = sizeof(*acl), insert_off = sizeof(*acl), tail_len;
	u16 i, added = 0;
	size_t lpos = 0;

	if (!acl || !ace_list || ace_list_len < sizeof(struct gb_ace_hdr))
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < acl->AceCount; i++) {
		const struct gb_ace_hdr *ace = (const struct gb_ace_hdr *)(p + used);

		if (i == start_idx)
			insert_off = used;
		if (used + sizeof(*ace) > acl->AclSize || ace->AceSize < sizeof(*ace))
			return STATUS_INVALID_ACL;
		used += ace->AceSize;
	}
	if (start_idx >= acl->AceCount)
		insert_off = used;
	if (used + ace_list_len > acl->AclSize)
		return STATUS_BUFFER_TOO_SMALL;

	while (lpos < ace_list_len) {
		const struct gb_ace_hdr *a = (const struct gb_ace_hdr *)((const u8 *)ace_list + lpos);

		if (lpos + sizeof(*a) > ace_list_len || a->AceSize < sizeof(*a) ||
		    lpos + a->AceSize > ace_list_len)
			return STATUS_INVALID_PARAMETER;
		lpos += a->AceSize;
		added++;
	}

	tail_len = used - insert_off;
	if (tail_len)
		memmove(p + insert_off + ace_list_len, p + insert_off, tail_len);
	memcpy(p + insert_off, ace_list, ace_list_len);
	acl->AceCount += added;
	if (ace_rev > acl->AclRevision)
		acl->AclRevision = (u8)ace_rev;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlDeleteAce(struct gb_acl_hdr *acl, ULONG ace_idx)
{
	u8 *p = (u8 *)acl;
	size_t used = sizeof(*acl), del_off = 0, del_sz = 0;
	u16 i;

	if (!acl || ace_idx >= acl->AceCount)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < acl->AceCount; i++) {
		const struct gb_ace_hdr *ace = (const struct gb_ace_hdr *)(p + used);

		if (used + sizeof(*ace) > acl->AclSize || ace->AceSize < sizeof(*ace))
			return STATUS_INVALID_ACL;
		if (i == ace_idx) {
			del_off = used;
			del_sz = ace->AceSize;
		}
		used += ace->AceSize;
	}
	if (used > del_off + del_sz)
		memmove(p + del_off, p + del_off + del_sz, used - (del_off + del_sz));
	acl->AceCount--;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlAddMandatoryAce(struct gb_acl_hdr *acl, ULONG ace_rev,
					     ULONG ace_flags, PVOID sid, UCHAR ace_type,
					     ACCESS_MASK mask)
{
	const u8 *s = sid;
	u32 sid_len, ace_sz;
	u8 buf[128];

	if (!acl || !sid || s[0] != 1 || s[1] > 15)
		return STATUS_INVALID_PARAMETER;
	sid_len = 8 + (u32)s[1] * 4;
	ace_sz = 8 + sid_len;
	if (ace_sz > sizeof(buf))
		return STATUS_INVALID_PARAMETER;
	buf[0] = ace_type;
	buf[1] = (u8)ace_flags;
	*(u16 *)(buf + 2) = (u16)ace_sz;
	*(u32 *)(buf + 4) = mask;
	memcpy(buf + 8, sid, sid_len);
	return w32_RtlAddAce(acl, ace_rev, 0xFFFFFFFFU, buf, ace_sz);
}

static BOOLEAN NTAPI w32_RtlAreAllAccessesGranted(ACCESS_MASK granted, ACCESS_MASK desired)
{
	return (granted & desired) == desired ? 1 : 0;
}

static BOOLEAN NTAPI w32_RtlAreAnyAccessesGranted(ACCESS_MASK granted, ACCESS_MASK desired)
{
	return (granted & desired) != 0 ? 1 : 0;
}

static NTSTATUS NTAPI w32_RtlInitializeSidEx(PVOID sid, const u8 *id_auth, UCHAR sub_count, ...)
{
	u8 *s = sid;
	__builtin_ms_va_list ap;
	UCHAR i;

	if (!sid || !id_auth || sub_count > 15)
		return STATUS_INVALID_PARAMETER;
	s[0] = 1;
	s[1] = sub_count;
	memcpy(s + 2, id_auth, 6);
	__builtin_ms_va_start(ap, sub_count);
	for (i = 0; i < sub_count; i++) {
		u32 sub = va_arg(ap, u32);
		memcpy(s + 8 + i * 4, &sub, 4);
	}
	__builtin_ms_va_end(ap);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlConvertSidToUnicodeString(PUNICODE_STRING out, PVOID sid,
						       BOOLEAN alloc_dest)
{
	const u8 *s = sid;
	char tmp[256];
	u64 auth = 0;
	int n, i;
	size_t bytes;

	if (!out || !sid || s[0] != 1 || s[1] > 15)
		return STATUS_INVALID_SID;
	for (i = 0; i < 6; i++)
		auth = (auth << 8) | s[2 + i];
	if (auth <= 0xFFFFFFFFULL)
		n = snprintf(tmp, sizeof(tmp), "S-1-%llu", auth);
	else
		n = snprintf(tmp, sizeof(tmp), "S-1-0x%llx", auth);
	for (i = 0; i < s[1] && n < (int)sizeof(tmp) - 12; i++) {
		u32 sub;
		memcpy(&sub, s + 8 + i * 4, 4);
		n += snprintf(tmp + n, sizeof(tmp) - n, "-%u", sub);
	}
	bytes = (size_t)n * sizeof(WCHAR);
	if (alloc_dest) {
		WCHAR *buf = gb_nt_pool_alloc(bytes + sizeof(WCHAR), 0x64695352U, true);
		if (!buf)
			return STATUS_NO_MEMORY;
		for (i = 0; i < n; i++)
			buf[i] = (u8)tmp[i];
		out->Buffer = buf;
		out->Length = (USHORT)bytes;
		out->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
		return STATUS_SUCCESS;
	}
	if (!out->Buffer || out->MaximumLength < bytes)
		return STATUS_BUFFER_TOO_SMALL;
	for (i = 0; i < n; i++)
		out->Buffer[i] = (u8)tmp[i];
	out->Length = (USHORT)bytes;
	if (out->MaximumLength >= bytes + sizeof(WCHAR))
		out->Buffer[n] = 0;
	return STATUS_SUCCESS;
}

static void NTAPI w32_RtlCopyLuid(u64 *dest, const u64 *src)
{
	if (dest && src)
		*dest = *src;
}

static NTSTATUS NTAPI w32_RtlCapabilityCheck(HANDLE token_h, PUNICODE_STRING cap_name,
					     BOOLEAN *has_cap)
{
	if (has_cap)
		*has_cap = 1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlCapabilityCheckForSingleSessionSku(HANDLE token_h,
								PUNICODE_STRING cap_name,
								BOOLEAN *has_cap)
{
	if (has_cap)
		*has_cap = 1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlCheckTokenMembership(HANDLE token_h, PVOID sid, BOOLEAN *is_member)
{
	NTSTATUS st = gb_se_check_token_membership_kernel(token_h, sid, is_member);

	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[se]: RtlCheckTokenMembership(h=%px sid=%px) -> 0x%08x\n",
				    token_h, sid, (u32)st);
	return st;
}

static void NTAPI w32_RtlCaptureContext(PVOID ctx_record)
{
	if (ctx_record)
		memset(ctx_record, 0, 0x4D0); /* sizeof(CONTEXT) on x64 */
}

static ULONG64 NTAPI w32_RtlConvertHostPerfCounterToPerfCounter(ULONG64 host_qpc, ULONG64 arg2)
{
	return host_qpc;
}

static WCHAR w32_upcase(WCHAR c)
{
	if (c >= 'a' && c <= 'z')
		return c - ('a' - 'A');
	return c;
}

static PUNICODE_STRING NTAPI w32_RtlFindUnicodeSubstring(const UNICODE_STRING *full,
							 const UNICODE_STRING *sub,
							 BOOLEAN case_insensitive)
{
	size_t flen, slen, i, j;

	if (!full || !sub || !full->Buffer || !sub->Buffer)
		return NULL;
	flen = full->Length / sizeof(WCHAR);
	slen = sub->Length / sizeof(WCHAR);
	if (slen == 0)
		return (PUNICODE_STRING)full->Buffer;
	if (slen > flen)
		return NULL;
	for (i = 0; i + slen <= flen; i++) {
		bool match = true;

		for (j = 0; j < slen; j++) {
			WCHAR a = full->Buffer[i + j];
			WCHAR b = sub->Buffer[j];

			if (case_insensitive) {
				a = w32_upcase(a);
				b = w32_upcase(b);
			}
			if (a != b) {
				match = false;
				break;
			}
		}
		if (match)
			return (PUNICODE_STRING)&full->Buffer[i];
	}
	return NULL;
}

static NTSTATUS NTAPI w32_RtlFormatCurrentUserKeyPath(PUNICODE_STRING key_path)
{
	static const char path_str[] = "\\REGISTRY\\USER\\.DEFAULT";
	size_t n = sizeof(path_str) - 1, i;
	WCHAR *buf;

	if (!key_path)
		return STATUS_INVALID_PARAMETER;
	buf = gb_nt_pool_alloc((n + 1) * sizeof(WCHAR), 0x704B7543U, true);
	if (!buf)
		return STATUS_NO_MEMORY;
	for (i = 0; i < n; i++)
		buf[i] = (u8)path_str[i];
	key_path->Buffer = buf;
	key_path->Length = (USHORT)(n * sizeof(WCHAR));
	key_path->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlGenerateClass5Guid(const u8 *ns_guid, const void *buf,
						ULONG buf_sz, u8 *out_guid)
{
	struct crypto_shash *tfm;
	u8 digest[20];
	int rc;

	if (!ns_guid || !out_guid)
		return STATUS_INVALID_PARAMETER;
	tfm = crypto_alloc_shash("sha1", 0, 0);
	if (IS_ERR(tfm)) {
		memset(out_guid, 0, 16);
		out_guid[6] = 0x50;
		out_guid[8] = 0x80;
		return STATUS_SUCCESS;
	}
	{
		SHASH_DESC_ON_STACK(desc, tfm);
		desc->tfm = tfm;
		rc = crypto_shash_init(desc);
		if (!rc)
			rc = crypto_shash_update(desc, ns_guid, 16);
		if (!rc && buf && buf_sz)
			rc = crypto_shash_update(desc, buf, buf_sz);
		if (!rc)
			rc = crypto_shash_final(desc, digest);
	}
	crypto_free_shash(tfm);
	if (rc)
		return STATUS_UNSUCCESSFUL;
	memcpy(out_guid, digest, 16);
	out_guid[6] = (out_guid[6] & 0x0F) | 0x50; /* version 5 */
	out_guid[8] = (out_guid[8] & 0x3F) | 0x80; /* RFC 4122 variant */
	return STATUS_SUCCESS;
}

static ULONG gb_active_console_id = GB_PS_INTERACTIVE_SESSION;
static ULONG gb_console_fg_pid;

static ULONG NTAPI w32_RtlGetActiveConsoleId(void)
{
	return gb_active_console_id;
}

static NTSTATUS NTAPI w32_RtlSetActiveConsoleId(ULONG session_id)
{
	if (unlikely(gb_trace_session))
		pr_info("glassbone[session]: RtlSetActiveConsoleId(%u -> %u) pid=%d sid=%u\n",
			gb_active_console_id, session_id, task_tgid_vnr(current),
			gb_ps_process_session_id(gb_ps_current_process()));
	gb_active_console_id = session_id;
	gb_kuser_set_active_console_id(session_id);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlSetConsoleSessionForegroundProcessId(ULONG_PTR pid)
{
	gb_console_fg_pid = (ULONG)pid;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlGetAppContainerSidType(PVOID sid, PULONG type_out)
{
	if (type_out)
		*type_out = 1; /* NotAppContainerSidType */
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_RtlGetCurrentServiceSessionId(void)
{
	return GB_PS_SYSTEM_SESSION;
}

static void NTAPI w32_RtlGetDefaultCodePage(USHORT *ansi_cp, USHORT *oem_cp)
{
	if (ansi_cp)
		*ansi_cp = gb_nls_ansi_code_page;
	if (oem_cp)
		*oem_cp = gb_nls_oem_code_page;
}

static NTSTATUS NTAPI w32_RtlGetMultiTimePrecise(u64 *times, ULONG mask, PULONG returned_mask)
{
	u64 now_ns = ktime_get_ns();
	u64 ticks = now_ns / 100ULL;

	if (times) {
		times[0] = ticks;
		times[1] = ticks;
		times[2] = ticks;
	}
	if (returned_mask)
		*returned_mask = mask;
	return STATUS_SUCCESS;
}

static BOOLEAN NTAPI w32_RtlGetNtProductType(PULONG product_type)
{
	if (product_type)
		*product_type = 1; /* NtProductWinNt (Workstation) */
	return 1;
}

static const WCHAR gb_nt_system_root_w[] = {
	'C', ':', '\\', 'W', 'i', 'n', 'd', 'o', 'w', 's', 0
};

static const WCHAR *NTAPI w32_RtlGetNtSystemRoot(void)
{
	return gb_nt_system_root_w;
}

static NTSTATUS NTAPI w32_RtlGetPersistedStateLocation(const WCHAR *src_id, const WCHAR *custom_val,
						       const WCHAR *def_path, ULONG type,
						       WCHAR *out_buf, ULONG out_bytes,
						       PULONG req_bytes)
{
	size_t len = 0;

	if (unlikely(gb_trace_session)) {
		char s_asc[64] = { }, c_asc[64] = { }, d_asc[128] = { };
		size_t k;

		if (src_id) {
			for (k = 0; k < sizeof(s_asc) - 1 && src_id[k]; k++)
				s_asc[k] = (src_id[k] >= 32 && src_id[k] < 127) ? (char)src_id[k] : '?';
		}
		if (custom_val) {
			for (k = 0; k < sizeof(c_asc) - 1 && custom_val[k]; k++)
				c_asc[k] = (custom_val[k] >= 32 && custom_val[k] < 127) ? (char)custom_val[k] : '?';
		}
		if (def_path) {
			for (k = 0; k < sizeof(d_asc) - 1 && def_path[k]; k++)
				d_asc[k] = (def_path[k] >= 32 && def_path[k] < 127) ? (char)def_path[k] : '?';
		}
		pr_info_ratelimited("glassbone[reg]: RtlGetPersistedStateLocation comm=%s src='%s' cust='%s' def='%s' type=%u out=%u\n",
				    current->comm, s_asc, c_asc, d_asc, type, out_bytes);
	}
	if (!def_path)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	while (def_path[len] && len < 260)
		len++;
	if (req_bytes)
		*req_bytes = (ULONG)((len + 1) * sizeof(WCHAR));
	if (!out_buf || out_bytes < (len + 1) * sizeof(WCHAR))
		return STATUS_BUFFER_OVERFLOW;
	if (len)
		memcpy(out_buf, def_path, len * sizeof(WCHAR));
	out_buf[len] = 0;
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_RtlGetSuiteMask(void)
{
	return 0x00000110U; /* VER_SUITE_SINGLEUSERTS | VER_SUITE_TERMINAL */
}

static NTSTATUS NTAPI w32_RtlGetThreadLangIdByIndex(PETHREAD thread, ULONG idx, USHORT *lang_id,
						    PULONG flags)
{
	if (idx != 0)
		return STATUS_NO_MORE_ENTRIES;
	if (lang_id)
		*lang_id = gb_default_ui_lang;
	return STATUS_SUCCESS;
}

/* Code page helpers (Latin-1 / CP1252 identity mapping) */
static void NTAPI w32_RtlInitCodePageTable(USHORT *table_base, PVOID cp_info)
{
	if (cp_info)
		memset(cp_info, 0, 0x40);
}

static NTSTATUS NTAPI w32_RtlCustomCPToUnicodeN(PVOID cp_info, WCHAR *uni_str, ULONG max_uni_bytes,
						PULONG res_bytes, const char *mb_str,
						ULONG mb_bytes)
{
	ULONG max_chars = max_uni_bytes / sizeof(WCHAR);
	ULONG n = min(max_chars, mb_bytes);
	ULONG i;

	if (uni_str && mb_str) {
		for (i = 0; i < n; i++)
			uni_str[i] = (u8)mb_str[i];
	}
	if (res_bytes)
		*res_bytes = n * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlUnicodeToCustomCPN(PVOID cp_info, char *mb_str, ULONG max_mb_bytes,
						PULONG res_bytes, const WCHAR *uni_str,
						ULONG uni_bytes)
{
	ULONG chars = uni_bytes / sizeof(WCHAR);
	ULONG n = min(max_mb_bytes, chars);
	ULONG i;

	if (mb_str && uni_str) {
		for (i = 0; i < n; i++)
			mb_str[i] = uni_str[i] < 0x100 ? (char)uni_str[i] : '?';
	}
	if (res_bytes)
		*res_bytes = n;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlUpcaseUnicodeToMultiByteN(char *mb_str, ULONG max_mb_bytes,
						       PULONG res_bytes, const WCHAR *uni_str,
						       ULONG uni_bytes)
{
	ULONG chars = uni_bytes / sizeof(WCHAR);
	ULONG n = min(max_mb_bytes, chars);
	ULONG i;

	if (mb_str && uni_str) {
		for (i = 0; i < n; i++) {
			WCHAR c = w32_upcase(uni_str[i]);
			mb_str[i] = c < 0x100 ? (char)c : '?';
		}
	}
	if (res_bytes)
		*res_bytes = n;
	return STATUS_SUCCESS;
}

static ULONG NTAPI w32_RtlxAnsiStringToUnicodeSize(const ANSI_STRING *ansi)
{
	if (!ansi)
		return sizeof(WCHAR);
	return ((ULONG)ansi->Length + 1U) * sizeof(WCHAR);
}

static NTSTATUS NTAPI w32_RtlIntegerToChar(ULONG val, ULONG base, LONG out_len, char *buf)
{
	char tmp[36];
	int n = 0;
	bool neg = false;
	ULONG abs_len;

	if (!buf)
		return STATUS_INVALID_PARAMETER;
	if (out_len < 0) {
		neg = true;
		abs_len = (ULONG)(-out_len);
	} else {
		abs_len = (ULONG)out_len;
	}
	switch (base) {
	case 0:
	case 10: n = snprintf(tmp, sizeof(tmp), "%u", val); break;
	case 16: n = snprintf(tmp, sizeof(tmp), "%X", val); break;
	case 8:  n = snprintf(tmp, sizeof(tmp), "%o", val); break;
	case 2: {
		u32 v = val;
		int i = 0;
		char rev[36];

		do {
			rev[i++] = (v & 1) ? '1' : '0';
			v >>= 1;
		} while (v && i < 32);
		while (i > 0)
			tmp[n++] = rev[--i];
		tmp[n] = '\0';
		break;
	}
	default:
		return STATUS_INVALID_PARAMETER;
	}
	if ((ULONG)n > abs_len)
		return STATUS_BUFFER_OVERFLOW;
	memcpy(buf, tmp, n);
	if (!neg && (ULONG)n < abs_len)
		buf[n] = '\0';
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlIntegerToUnicode(ULONG val, ULONG base, LONG out_len, WCHAR *buf)
{
	char tmp[36];
	NTSTATUS st;
	int i, n;
	ULONG max_chars;

	if (!buf)
		return STATUS_INVALID_PARAMETER;
	max_chars = (ULONG)(out_len < 0 ? -out_len : out_len) / sizeof(WCHAR);
	st = w32_RtlIntegerToChar(val, base, (LONG)sizeof(tmp), tmp);
	if (st != STATUS_SUCCESS)
		return st;
	n = (int)strlen(tmp);
	if ((ULONG)n > max_chars)
		return STATUS_BUFFER_OVERFLOW;
	for (i = 0; i < n; i++)
		buf[i] = (u8)tmp[i];
	if (out_len > 0 && (ULONG)n < max_chars)
		buf[n] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlIsApiSetImplemented(const char *contract)
{
	if (!contract || !contract[0])
		return STATUS_INVALID_PARAMETER;
	if (gb_host_is_apiset_implemented(contract))
		return STATUS_SUCCESS;
	return (NTSTATUS)0xC0000481L; /* STATUS_APISET_NOT_PRESENT */
}

static BOOLEAN NTAPI w32_RtlIsFunctionalityAvailable(ULONG feature_id) { return 1; }
/* Matches real ntoskrnl!RtlIsMultiSessionSku reading KUSER_SHARED_DATA+0x2F0 bit 8 (DbgMultiSessionSku). */
static BOOLEAN NTAPI w32_RtlIsMultiSessionSku(void) { return 1; }
static BOOLEAN NTAPI w32_RtlIsStateSeparationEnabled(void) { return 0; }

static BOOLEAN NTAPI w32_RtlIsZeroMemory(const void *buf, SIZE_T len)
{
	const u8 *p = buf;
	SIZE_T i;

	if (!p)
		return 1;
	for (i = 0; i < len; i++) {
		if (p[i] != 0)
			return 0;
	}
	return 1;
}

static void NTAPI w32_RtlLogUnexpectedCodepath(PVOID ctx) {}

static NTSTATUS NTAPI w32_RtlMapSecurityErrorToNtStatus(LONG sec_err)
{
	if (sec_err == 0)
		return STATUS_SUCCESS;
	return (NTSTATUS)sec_err;
}

struct gb_rtl_bitmap {
	ULONG SizeOfBitMap;
	ULONG _pad;
	PULONG Buffer;
};

static ULONG NTAPI w32_RtlNumberOfSetBitsInRange(const struct gb_rtl_bitmap *bm,
						 ULONG start_bit, ULONG num_bits)
{
	ULONG i, count = 0;

	if (!bm || !bm->Buffer || start_bit >= bm->SizeOfBitMap)
		return 0;
	if (start_bit + num_bits > bm->SizeOfBitMap)
		num_bits = bm->SizeOfBitMap - start_bit;
	for (i = start_bit; i < start_bit + num_bits; i++) {
		if (bm->Buffer[i >> 5] & (1U << (i & 31)))
			count++;
	}
	return count;
}

static NTSTATUS NTAPI w32_RtlQueryElevationFlags(PULONG flags)
{
	if (flags)
		*flags = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI w32_RtlQueryPackageClaims(HANDLE token_h, PVOID pkg_name, PSIZE_T pkg_len,
						PVOID app_id, PSIZE_T app_len, PVOID dyn_id,
						PVOID pkg_info, PVOID flags)
{
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI w32_RtlQueryPackageIdentity(HANDLE token_h, PVOID pkg_name, PSIZE_T pkg_len,
						  PVOID app_id, PSIZE_T app_len, BOOLEAN *packaged)
{
	if (packaged)
		*packaged = 0;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI w32_RtlSetSystemGlobalData(ULONG id, PVOID buf, ULONG size)
{
	return STATUS_SUCCESS;
}

/* =========================================================================
 * 9. CRT / Math / Unwind Exports (_local_unwind, rand, sqrt, sqrtf, vs*printf_s)
 * ========================================================================= */

struct gb_runtime_func {
	u32 begin_rva;
	u32 end_rva;
	u32 unwind_rva;
};

struct gb_c_scope_entry {
	u32 begin_rva;
	u32 end_rva;
	u32 handler_rva;
	u32 jump_target;
};

/*
 * Real x64 SEH _local_unwind runtime: walks the caller's PE .pdata RUNTIME_FUNCTION
 * and UNWIND_INFO C_SCOPE_TABLE and executes every __finally termination handler
 * whose scope contains (return_ip - 1) and does not contain target_ip.
 */
void gb_local_unwind_run(PVOID target_frame, PVOID target_ip, PVOID return_ip, u64 saved_rflags)
{
	u8 *base;
	u32 e_lfanew, opt_off, pdata_rva, pdata_size, count, i;
	u32 call_rva, target_rva, unwind_rva;
	const struct gb_runtime_func *rf, *found = NULL;
	u32 rearm_ac = (saved_rflags & (1ULL << 18)) ? 1U : 0U; /* X86_EFLAGS_AC */
	int chain_depth = 0;

	if (!return_ip || !target_ip)
		return;
	base = gb_host_find_image_base_for_ptr(return_ip);
	if (!base || (u8 *)return_ip <= base || (u8 *)target_ip < base)
		return;
	if (base[0] != 'M' || base[1] != 'Z')
		return;
	e_lfanew = *(const u32 *)(base + 0x3C);
	if (e_lfanew < 0x40 || e_lfanew > 0x1000)
		return;
	if (*(const u32 *)(base + e_lfanew) != 0x00004550U) /* "PE\0\0" */
		return;
	opt_off = e_lfanew + 24U;
	if (*(const u16 *)(base + opt_off) != 0x020BU) /* PE32+ */
		return;
	/* IMAGE_DIRECTORY_ENTRY_EXCEPTION (index 3) is at opt_off + 112 + 3*8 = opt_off + 136 */
	pdata_rva = *(const u32 *)(base + opt_off + 136U);
	pdata_size = *(const u32 *)(base + opt_off + 140U);
	if (!pdata_rva || pdata_size < sizeof(*rf))
		return;

	call_rva = (u32)((uintptr_t)return_ip - (uintptr_t)base) - 1U;
	target_rva = (u32)((uintptr_t)target_ip - (uintptr_t)base);
	rf = (const struct gb_runtime_func *)(base + pdata_rva);
	count = pdata_size / sizeof(*rf);
	for (i = 0; i < count; i++) {
		if (call_rva >= rf[i].begin_rva && call_rva < rf[i].end_rva) {
			found = &rf[i];
			break;
		}
	}
	if (!found)
		return;

	unwind_rva = found->unwind_rva;
	while (unwind_rva && chain_depth++ < 8) {
		const u8 *ui = base + unwind_rva;
		u8 flags = ui[0] >> 3;
		u8 ncodes = ui[2];
		u32 tail_off = 4U + (((u32)ncodes + 1U) & ~1U) * 2U;

		if (flags & 0x02U) { /* UNW_FLAG_UHANDLER */
			const u32 *scope_cnt_p = (const u32 *)(ui + tail_off + 4U);
			u32 sc_count = *scope_cnt_p;
			const struct gb_c_scope_entry *sc =
				(const struct gb_c_scope_entry *)(scope_cnt_p + 1);
			u32 k;

			if (sc_count > 64U)
				sc_count = 64U;
			for (k = 0; k < sc_count; k++) {
				if (sc[k].jump_target != 0 || sc[k].handler_rva == 0)
					continue;
				if (call_rva >= sc[k].begin_rva && call_rva < sc[k].end_rva &&
				    !(target_rva >= sc[k].begin_rva &&
				      target_rva < sc[k].end_rva)) {
					gb_win64_call_finally_raw(base + sc[k].handler_rva,
								  target_frame, rearm_ac);
				}
			}
			return;
		}
		if (flags & 0x04U) { /* UNW_FLAG_CHAININFO */
			const struct gb_runtime_func *chained =
				(const struct gb_runtime_func *)(ui + tail_off);
			unwind_rva = chained->unwind_rva;
			continue;
		}
		break;
	}
}

static atomic_t gb_rand_seed = ATOMIC_INIT(1);

static int NTAPI w32_rand(void)
{
	u32 s = (u32)atomic_read(&gb_rand_seed);

	s = s * 214013U + 2531011U;
	atomic_set(&gb_rand_seed, (int)s);
	return (int)((s >> 16) & 0x7FFFU);
}

/* MS-ABI narrow vsprintf_s (never pass an MS-ABI va_list to Linux SysV vsnprintf!) */
static int NTAPI w32_vsprintf_s(char *buf, SIZE_T size_in_bytes, const char *fmt,
				__builtin_ms_va_list ap)
{
	size_t out = 0;
	const char *p = fmt;

	if (!buf || size_in_bytes == 0 || !fmt)
		return -1;
	while (*p && out + 1 < size_in_bytes) {
		char num_buf[64];
		int nlen = 0, i;
		bool is_ll = false;

		if (*p != '%') {
			buf[out++] = *p++;
			continue;
		}
		p++;
		if (*p == '%') {
			buf[out++] = '%';
			p++;
			continue;
		}
		while (*p == '-' || *p == '+' || *p == ' ' || *p == '0' || *p == '#')
			p++;
		while (*p >= '0' && *p <= '9')
			p++;
		if (*p == '.') {
			p++;
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == 'l') {
			p++;
			if (*p == 'l') {
				is_ll = true;
				p++;
			}
		} else if (*p == 'I' && p[1] == '6' && p[2] == '4') {
			is_ll = true;
			p += 3;
		} else if (*p == 'z') {
			is_ll = true;
			p++;
		}
		switch (*p) {
		case 's': {
			const char *cs = va_arg(ap, const char *);
			if (!cs)
				cs = "(null)";
			while (*cs && out + 1 < size_in_bytes)
				buf[out++] = *cs++;
			p++;
			continue;
		}
		case 'S': {
			const WCHAR *ws = va_arg(ap, const WCHAR *);
			if (!ws)
				ws = (const WCHAR *)L"(null)";
			while (*ws && out + 1 < size_in_bytes)
				buf[out++] = (*ws < 128) ? (char)*ws : '?';
			p++;
			continue;
		}
		case 'c': {
			int ch = va_arg(ap, int);
			buf[out++] = (char)ch;
			p++;
			continue;
		}
		case 'd':
		case 'i':
			nlen = is_ll ? snprintf(num_buf, sizeof(num_buf), "%lld",
						va_arg(ap, long long))
				     : snprintf(num_buf, sizeof(num_buf), "%d",
						va_arg(ap, int));
			p++;
			break;
		case 'u':
			nlen = is_ll ? snprintf(num_buf, sizeof(num_buf), "%llu",
						va_arg(ap, unsigned long long))
				     : snprintf(num_buf, sizeof(num_buf), "%u",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'x':
			nlen = is_ll ? snprintf(num_buf, sizeof(num_buf), "%llx",
						va_arg(ap, unsigned long long))
				     : snprintf(num_buf, sizeof(num_buf), "%x",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'X':
			nlen = is_ll ? snprintf(num_buf, sizeof(num_buf), "%llX",
						va_arg(ap, unsigned long long))
				     : snprintf(num_buf, sizeof(num_buf), "%X",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'p':
			nlen = snprintf(num_buf, sizeof(num_buf), "%p", va_arg(ap, void *));
			p++;
			break;
		default:
			if (*p)
				buf[out++] = *p++;
			continue;
		}
		for (i = 0; i < nlen && out + 1 < size_in_bytes; i++)
			buf[out++] = num_buf[i];
	}
	buf[out] = '\0';
	return (int)out;
}

/* Minimal wide vsnprintf covering %s, %S, %d, %u, %x, %X, %p, %c, %ld/%lu/%lx/%lld/%llu/%llx */
static int NTAPI w32_vswprintf_s(WCHAR *buf, SIZE_T count, const WCHAR *fmt,
				 __builtin_ms_va_list ap)
{
	size_t out = 0;
	const WCHAR *p = fmt;

	if (!buf || count == 0 || !fmt)
		return -1;
	while (*p && out + 1 < count) {
		char num_buf[64];
		int nlen = 0, i;
		bool is_long = false, is_ll = false;

		if (*p != '%') {
			buf[out++] = *p++;
			continue;
		}
		p++;
		if (*p == '%') {
			buf[out++] = '%';
			p++;
			continue;
		}
		/* Skip flags / width / precision */
		while (*p == '-' || *p == '+' || *p == ' ' || *p == '0' || *p == '#')
			p++;
		while (*p >= '0' && *p <= '9')
			p++;
		if (*p == '.') {
			p++;
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == 'l') {
			is_long = true;
			p++;
			if (*p == 'l') {
				is_ll = true;
				p++;
			}
		} else if (*p == 'I' && p[1] == '6' && p[2] == '4') {
			is_ll = true;
			p += 3;
		} else if (*p == 'z') {
			is_ll = true;
			p++;
		}
		switch (*p) {
		case 's': {
			const WCHAR *ws = va_arg(ap, const WCHAR *);
			if (!ws)
				ws = (const WCHAR *)L"(null)";
			while (*ws && out + 1 < count)
				buf[out++] = *ws++;
			p++;
			continue;
		}
		case 'S': {
			const char *cs = va_arg(ap, const char *);
			if (!cs)
				cs = "(null)";
			while (*cs && out + 1 < count)
				buf[out++] = (u8)*cs++;
			p++;
			continue;
		}
		case 'c': {
			int ch = va_arg(ap, int);
			buf[out++] = (WCHAR)ch;
			p++;
			continue;
		}
		case 'd':
		case 'i':
			if (is_ll)
				nlen = snprintf(num_buf, sizeof(num_buf), "%lld",
						va_arg(ap, long long));
			else
				nlen = snprintf(num_buf, sizeof(num_buf), "%d", va_arg(ap, int));
			p++;
			break;
		case 'u':
			if (is_ll)
				nlen = snprintf(num_buf, sizeof(num_buf), "%llu",
						va_arg(ap, unsigned long long));
			else
				nlen = snprintf(num_buf, sizeof(num_buf), "%u",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'x':
			if (is_ll)
				nlen = snprintf(num_buf, sizeof(num_buf), "%llx",
						va_arg(ap, unsigned long long));
			else
				nlen = snprintf(num_buf, sizeof(num_buf), "%x",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'X':
			if (is_ll)
				nlen = snprintf(num_buf, sizeof(num_buf), "%llX",
						va_arg(ap, unsigned long long));
			else
				nlen = snprintf(num_buf, sizeof(num_buf), "%X",
						va_arg(ap, unsigned int));
			p++;
			break;
		case 'p':
			nlen = snprintf(num_buf, sizeof(num_buf), "%p", va_arg(ap, void *));
			p++;
			break;
		default:
			(void)is_long;
			if (*p)
				buf[out++] = *p++;
			continue;
		}
		for (i = 0; i < nlen && out + 1 < count; i++)
			buf[out++] = (u8)num_buf[i];
	}
	buf[out] = 0;
	return (int)out;
}

/* =========================================================================
 * 10. Export Table (all 204 remaining symbols)
 * ========================================================================= */

static const struct nt_export_entry gb_win32k_exports[] = {
	/* HAL.dll & Global data */
	{ "HalSetBusDataByOffset",               (void *)w32_HalSetBusDataByOffset },
	{ "x86BiosCall",                         (void *)w32_x86BiosCall },
	{ "x86BiosAllocateBuffer",               (void *)w32_x86BiosAllocateBuffer },
	{ "x86BiosFreeBuffer",                   (void *)w32_x86BiosFreeBuffer },
	{ "x86BiosReadMemory",                   (void *)w32_x86BiosReadMemory },
	{ "x86BiosWriteMemory",                  (void *)w32_x86BiosWriteMemory },
	{ "KsrQueryMetadata",                    (void *)w32_KsrQueryMetadata },
	{ "KsrEnumeratePersistedMemory",         (void *)w32_KsrEnumeratePersistedMemory },
	{ "KsrFreePersistedMemoryBlock",         (void *)w32_KsrFreePersistedMemoryBlock },
	{ "KsrGetFirmwareInformation",           (void *)w32_KsrGetFirmwareInformation },
	{ "HalDispatchTable",                    (void *)&gb_hal_dispatch_table },
	{ "KiBugCheckData",                      (void *)gb_ki_bugcheck_data },
	{ "NlsAnsiCodePage",                     (void *)&gb_nls_ansi_code_page },
	{ "NlsOemCodePage",                      (void *)&gb_nls_oem_code_page },
	{ "NlsMbCodePageTag",                    (void *)&gb_nls_mb_code_page_tag },

	/* Ordinal #2 (ZwCreateUserProcess) & Zw* / Nt* */
	{ "#2",                                  (void *)w32_ZwCreateUserProcess },
	{ "NtShutdownSystem",                    (void *)w32_NtShutdownSystem },
	{ "ZwAlertThread",                       (void *)w32_ZwAlertThread },
	{ "ZwAllocateReserveObject",             (void *)w32_ZwAllocateReserveObject },
	{ "ZwAllocateVirtualMemoryEx",           (void *)w32_ZwAllocateVirtualMemoryEx },
	{ "ZwSetInformationVirtualMemory",       (void *)w32_ZwSetInformationVirtualMemory },
	{ "ZwFlushBuffersFileEx",                (void *)w32_ZwFlushBuffersFileEx },
	{ "ZwGetNextProcess",                    (void *)w32_ZwGetNextProcess },
	{ "ZwImpersonateAnonymousToken",         (void *)w32_ZwImpersonateAnonymousToken },
	{ "ZwNotifyChangeKey",                   (void *)w32_ZwNotifyChangeKey },
	{ "ZwOpenThreadTokenEx",                 (void *)w32_ZwOpenThreadTokenEx },
	{ "ZwQueryDefaultUILanguage",            (void *)w32_ZwQueryDefaultUILanguage },
	{ "ZwSetDefaultUILanguage",              (void *)w32_ZwSetDefaultUILanguage },
	{ "ZwSetDefaultLocale",                  (void *)w32_ZwSetDefaultLocale },
	{ "ZwQuerySection",                      (void *)w32_ZwQuerySection },

	/* ALPC / LPC */
	{ "AlpcInitializeMessageAttribute",      (void *)w32_AlpcInitializeMessageAttribute },
	{ "AlpcGetMessageAttribute",             (void *)w32_AlpcGetMessageAttribute },
	{ "LpcRequestPort",                      (void *)w32_LpcRequestPort },
	{ "LpcSendWaitReceivePort",              (void *)w32_LpcSendWaitReceivePort },
	{ "ZwSecureConnectPort",                 (void *)w32_ZwSecureConnectPort },
	{ "ZwAlpcAcceptConnectPort",             (void *)w32_ZwAlpcAcceptConnectPort },
	{ "ZwAlpcCancelMessage",                 (void *)w32_ZwAlpcCancelMessage },
	{ "ZwAlpcConnectPort",                   (void *)w32_ZwAlpcConnectPort },
	{ "ZwAlpcConnectPortEx",                 (void *)w32_ZwAlpcConnectPortEx },
	{ "ZwAlpcCreatePort",                    (void *)w32_ZwAlpcCreatePort },
	{ "ZwAlpcCreatePortSection",             (void *)w32_ZwAlpcCreatePortSection },
	{ "ZwAlpcCreateResourceReserve",         (void *)w32_ZwAlpcCreateResourceReserve },
	{ "ZwAlpcCreateSectionView",             (void *)w32_ZwAlpcCreateSectionView },
	{ "ZwAlpcCreateSecurityContext",         (void *)w32_ZwAlpcCreateSecurityContext },
	{ "ZwAlpcDeletePortSection",             (void *)w32_ZwAlpcDeletePortSection },
	{ "ZwAlpcDeleteSectionView",             (void *)w32_ZwAlpcDeleteSectionView },
	{ "ZwAlpcDeleteSecurityContext",         (void *)w32_ZwAlpcDeleteSecurityContext },
	{ "ZwAlpcDisconnectPort",                (void *)w32_ZwAlpcDisconnectPort },
	{ "ZwAlpcImpersonateClientOfPort",       (void *)w32_ZwAlpcImpersonateClientOfPort },
	{ "ZwAlpcOpenSenderProcess",             (void *)w32_ZwAlpcOpenSenderProcess },
	{ "ZwAlpcQueryInformation",              (void *)w32_ZwAlpcQueryInformation },
	{ "ZwAlpcQueryInformationMessage",       (void *)w32_ZwAlpcQueryInformationMessage },
	{ "ZwAlpcSendWaitReceivePort",           (void *)w32_ZwAlpcSendWaitReceivePort },
	{ "ZwAlpcSetInformation",                (void *)w32_ZwAlpcSetInformation },

	/* IOCP / WaitCompletionPacket / WNF */
	{ "IoSetIoCompletionEx",                 (void *)w32_IoSetIoCompletionEx },
	{ "ZwCreateIoCompletion",                (void *)w32_ZwCreateIoCompletion },
	{ "ZwSetIoCompletionEx",                 (void *)w32_ZwSetIoCompletionEx },
	{ "ZwRemoveIoCompletionEx",              (void *)w32_ZwRemoveIoCompletionEx },
	{ "ZwCreateWaitCompletionPacket",        (void *)w32_ZwCreateWaitCompletionPacket },
	{ "ZwAssociateWaitCompletionPacket",     (void *)w32_ZwAssociateWaitCompletionPacket },
	{ "ZwCancelWaitCompletionPacket",        (void *)w32_ZwCancelWaitCompletionPacket },
	{ "ZwCreateWnfStateName",                (void *)w32_ZwCreateWnfStateName },
	{ "ZwDeleteWnfStateName",                (void *)w32_ZwDeleteWnfStateName },
	{ "ZwUpdateWnfStateData",                (void *)w32_ZwUpdateWnfStateData },
	{ "ZwQueryWnfStateNameInformation",      (void *)w32_ZwQueryWnfStateNameInformation },
	{ "ExQueryWnfStateData",                 (void *)w32_ExQueryWnfStateData },
	{ "ExSubscribeWnfStateChange",           (void *)w32_ExSubscribeWnfStateChange },
	{ "ExUnsubscribeWnfStateChange",         (void *)w32_ExUnsubscribeWnfStateChange },

	/* Ob / Ps / Se */
	{ "ObWaitForMultipleObjects",            (void *)w32_ObWaitForMultipleObjects },
	{ "ObAssignSecurity",                    (void *)w32_ObAssignSecurity },
	{ "ObCheckCreateObjectAccess",           (void *)w32_ObCheckCreateObjectAccess },
	{ "ObCheckObjectAccess",                 (void *)w32_ObCheckObjectAccess },
	{ "ObSetSecurityDescriptorInfo",         (void *)w32_ObSetSecurityDescriptorInfo },
	{ "ObSetSecurityObjectByPointer",        (void *)w32_ObSetSecurityObjectByPointer },
	{ "PsImpersonateClient",                 (void *)w32_PsImpersonateClient },
	{ "PsQueryCurrentApiSetSchema",          (void *)w32_PsQueryCurrentApiSetSchema },
	{ "PsQueryProcessAttributesByToken",     (void *)w32_PsQueryProcessAttributesByToken },
	{ "PsSetProcessFaultInformation",        (void *)w32_PsSetProcessFaultInformation },
	{ "SeAuditFipsCryptoSelftests",          (void *)w32_SeAuditFipsCryptoSelftests },
	{ "SeConvertStringSecurityDescriptorToSecurityDescriptor",
	  (void *)w32_SeConvertStringSecurityDescriptorToSecurityDescriptor },
	{ "SeConvertStringSidToSid",             (void *)w32_SeConvertStringSidToSid },
	{ "SeCreateClientSecurity",              (void *)w32_SeCreateClientSecurity },
	{ "SeDeleteClientSecurity",              (void *)w32_SeDeleteClientSecurity },
	{ "SeImpersonateClientEx",               (void *)w32_SeImpersonateClientEx },
	{ "SeIsParentOfChildAppContainer",       (void *)w32_SeIsParentOfChildAppContainer },
	{ "SePrivilegeObjectAuditAlarm",         (void *)w32_SePrivilegeObjectAuditAlarm },
	{ "SeReportSecurityEventWithSubCategory",(void *)w32_SeReportSecurityEventWithSubCategory },
	{ "SeSecurityAttributePresent",          (void *)w32_SeSecurityAttributePresent },
	{ "SeSetAuditParameter",                 (void *)w32_SeSetAuditParameter },
	{ "SeSetSessionIdTokenWithLinked",       (void *)w32_SeSetSessionIdTokenWithLinked },
	{ "SeTokenImpersonationLevel",           (void *)w32_SeTokenImpersonationLevel },
	{ "SeTokenIsRestricted",                 (void *)w32_SeTokenIsRestricted },

	/* Io / CSQ / PnP / WMI */
	{ "IoAddBugcheckTriageThread",           (void *)w32_IoAddBugcheckTriageThread },
	{ "IoCsqInitialize",                     (void *)w32_IoCsqInitialize },
	{ "IoCsqInitializeEx",                   (void *)w32_IoCsqInitializeEx },
	{ "IoCsqInsertIrp",                      (void *)w32_IoCsqInsertIrp },
	{ "IoCsqInsertIrpEx",                    (void *)w32_IoCsqInsertIrpEx },
	{ "IoCsqRemoveNextIrp",                  (void *)w32_IoCsqRemoveNextIrp },
	{ "IoConnectInterruptEx",                (void *)w32_IoConnectInterruptEx },
	{ "IoDisconnectInterruptEx",             (void *)w32_IoDisconnectInterruptEx },
	{ "IoGetDeviceInterfacePropertyData",    (void *)w32_IoGetDeviceInterfacePropertyData },
	{ "IoSetDeviceInterfacePropertyData",    (void *)w32_IoSetDeviceInterfacePropertyData },
	{ "IoSetDevicePropertyData",             (void *)w32_IoSetDevicePropertyData },
	{ "IoGetIommuInterfaceEx",               (void *)w32_IoGetIommuInterfaceEx },
	{ "IoInvalidateDeviceRelations",         (void *)w32_IoInvalidateDeviceRelations },
	{ "IoInvalidateDeviceState",             (void *)w32_IoInvalidateDeviceState },
	{ "IoOpenDriverRegistryKey",             (void *)w32_IoOpenDriverRegistryKey },
	{ "IoQueryDeviceDescription",            (void *)w32_IoQueryDeviceDescription },
	{ "IoQueueThreadIrp",                    (void *)w32_IoQueueThreadIrp },
	{ "IoRaiseInformationalHardError",       (void *)w32_IoRaiseInformationalHardError },
	{ "IoReportRootDevice",                  (void *)w32_IoReportRootDevice },
	{ "IoUnregisterPlugPlayNotificationEx",  (void *)w32_IoUnregisterPlugPlayNotificationEx },
	{ "IoWMIHandleToInstanceName",           (void *)w32_IoWMIHandleToInstanceName },

	/* PoFx / Po / Inbv / Ttm / Pcw / Etw / Dbg / Dif / Ex / Sk / Vsl */
	{ "PoFxActivateComponent",               (void *)w32_PoFxActivateComponent },
	{ "PoFxAddComponentRelation",            (void *)w32_PoFxAddComponentRelation },
	{ "PoFxCompleteDevicePowerNotRequired",  (void *)w32_PoFxCompleteDevicePowerNotRequired },
	{ "PoFxCompleteDirectedPowerDown",       (void *)w32_PoFxCompleteDirectedPowerDown },
	{ "PoFxCompleteIdleCondition",           (void *)w32_PoFxCompleteIdleCondition },
	{ "PoFxCompleteIdleState",               (void *)w32_PoFxCompleteIdleState },
	{ "PoFxIdleComponent",                   (void *)w32_PoFxIdleComponent },
	{ "PoFxPowerControl",                    (void *)w32_PoFxPowerControl },
	{ "PoFxRegisterDevice",                  (void *)w32_PoFxRegisterDevice },
	{ "PoFxRemoveComponentRelation",         (void *)w32_PoFxRemoveComponentRelation },
	{ "PoFxReportDevicePoweredOn",           (void *)w32_PoFxReportDevicePoweredOn },
	{ "PoFxSetComponentLatency",             (void *)w32_PoFxSetComponentLatency },
	{ "PoFxSetComponentResidency",           (void *)w32_PoFxSetComponentResidency },
	{ "PoFxSetDeviceIdleTimeout",            (void *)w32_PoFxSetDeviceIdleTimeout },
	{ "PoFxStartDevicePowerManagement",      (void *)w32_PoFxStartDevicePowerManagement },
	{ "PoFxUnregisterDevice",                (void *)w32_PoFxUnregisterDevice },
	{ "PoLatencySensitivityHint",            (void *)w32_PoLatencySensitivityHint },
	{ "PoNotifyVSyncChange",                 (void *)w32_PoNotifyVSyncChange },
	{ "PoRequestShutdownEvent",              (void *)w32_PoRequestShutdownEvent },
	{ "PoSetUserPresent",                    (void *)w32_PoSetUserPresent },
	{ "InbvNotifyDisplayOwnershipChange",    (void *)w32_InbvNotifyDisplayOwnershipChange },
	{ "InbvSetVirtualFrameBuffer",           (void *)w32_InbvSetVirtualFrameBuffer },
	{ "TtmNotifyDeviceArrival",              (void *)w32_TtmNotifyDeviceArrival },
	{ "TtmNotifyDeviceDeparture",            (void *)w32_TtmNotifyDeviceDeparture },
	{ "TtmNotifyDeviceInput",                (void *)w32_TtmNotifyDeviceInput },
	{ "PcwRegister",                         (void *)w32_PcwRegister },
	{ "PcwUnregister",                       (void *)w32_PcwUnregister },
	{ "PcwCreateInstance",                   (void *)w32_PcwCreateInstance },
	{ "PcwCloseInstance",                    (void *)w32_PcwCloseInstance },
	{ "PcwAddInstance",                      (void *)w32_PcwAddInstance },
	{ "EtwpDisableStackWalkApc",             (void *)w32_EtwpDisableStackWalkApc },
	{ "EtwpReenableStackWalkApc",            (void *)w32_EtwpReenableStackWalkApc },
	{ "EtwTelemetryCoverageReport",          (void *)w32_EtwTelemetryCoverageReport },
	{ "DbgkLkmdRegisterCallback",            (void *)w32_DbgkLkmdRegisterCallback },
	{ "DbgkWerCaptureLiveKernelDump",        (void *)w32_DbgkWerCaptureLiveKernelDump },
	{ "DbgPrompt",                           (void *)w32_DbgPrompt },
	{ "DifRegisterClassDriverPlugin",        (void *)w32_DifRegisterClassDriverPlugin },
	{ "ExGetFirmwareType",                   (void *)w32_ExGetFirmwareType },
	{ "ExIsManufacturingModeEnabled",        (void *)w32_ExIsManufacturingModeEnabled },
	{ "ExIsSoftBoot",                        (void *)w32_ExIsSoftBoot },
	{ "ExQueryFastCacheDevLicense",          (void *)w32_ExQueryFastCacheDevLicense },
	{ "ExRaiseHardError",                    (void *)w32_ExRaiseHardError },
	{ "ExShareAddressSpaceWithDevice",       (void *)w32_ExShareAddressSpaceWithDevice },
	{ "ExSystemExceptionFilter",             (void *)w32_ExSystemExceptionFilter },
	{ "SkAcquirePushLockExclusive",          (void *)w32_SkAcquirePushLockExclusive },
	{ "SkAllocatePool",                      (void *)w32_SkAllocatePool },
	{ "SkFreePool",                          (void *)w32_SkFreePool },
	{ "SkInitializePushLock",                (void *)w32_SkInitializePushLock },
	{ "SkIsSecureKernel",                    (void *)w32_SkIsSecureKernel },
	{ "SkQuerySecureKernelInformation",      (void *)w32_SkQuerySecureKernelInformation },
	{ "SkReleasePushLockExclusive",          (void *)w32_SkReleasePushLockExclusive },
	{ "VslExchangeEntropy",                  (void *)w32_VslExchangeEntropy },

	/* RTL */
	{ "RtlAddAce",                           (void *)w32_RtlAddAce },
	{ "RtlAddMandatoryAce",                  (void *)w32_RtlAddMandatoryAce },
	{ "RtlAreAllAccessesGranted",            (void *)w32_RtlAreAllAccessesGranted },
	{ "RtlAreAnyAccessesGranted",            (void *)w32_RtlAreAnyAccessesGranted },
	{ "RtlCapabilityCheck",                  (void *)w32_RtlCapabilityCheck },
	{ "RtlCapabilityCheckForSingleSessionSku",(void *)w32_RtlCapabilityCheckForSingleSessionSku },
	{ "RtlCaptureContext",                   (void *)w32_RtlCaptureContext },
	{ "RtlCheckTokenMembership",             (void *)w32_RtlCheckTokenMembership },
	{ "RtlConvertHostPerfCounterToPerfCounter",(void *)w32_RtlConvertHostPerfCounterToPerfCounter },
	{ "RtlConvertSidToUnicodeString",        (void *)w32_RtlConvertSidToUnicodeString },
	{ "RtlCopyLuid",                         (void *)w32_RtlCopyLuid },
	{ "RtlCustomCPToUnicodeN",               (void *)w32_RtlCustomCPToUnicodeN },
	{ "RtlDeleteAce",                        (void *)w32_RtlDeleteAce },
	{ "RtlFindUnicodeSubstring",             (void *)w32_RtlFindUnicodeSubstring },
	{ "RtlFormatCurrentUserKeyPath",         (void *)w32_RtlFormatCurrentUserKeyPath },
	{ "RtlGenerateClass5Guid",               (void *)w32_RtlGenerateClass5Guid },
	{ "RtlGetAcesBufferSize",                (void *)w32_RtlGetAcesBufferSize },
	{ "RtlGetActiveConsoleId",               (void *)w32_RtlGetActiveConsoleId },
	{ "RtlGetAppContainerSidType",           (void *)w32_RtlGetAppContainerSidType },
	{ "RtlGetCurrentServiceSessionId",       (void *)w32_RtlGetCurrentServiceSessionId },
	{ "RtlGetDefaultCodePage",               (void *)w32_RtlGetDefaultCodePage },
	{ "RtlGetMultiTimePrecise",              (void *)w32_RtlGetMultiTimePrecise },
	{ "RtlGetNtProductType",                 (void *)w32_RtlGetNtProductType },
	{ "RtlGetNtSystemRoot",                  (void *)w32_RtlGetNtSystemRoot },
	{ "RtlGetPersistedStateLocation",        (void *)w32_RtlGetPersistedStateLocation },
	{ "RtlGetSuiteMask",                     (void *)w32_RtlGetSuiteMask },
	{ "RtlGetThreadLangIdByIndex",           (void *)w32_RtlGetThreadLangIdByIndex },
	{ "RtlInitCodePageTable",                (void *)w32_RtlInitCodePageTable },
	{ "RtlInitializeSidEx",                  (void *)w32_RtlInitializeSidEx },
	{ "RtlIntegerToChar",                    (void *)w32_RtlIntegerToChar },
	{ "RtlIntegerToUnicode",                 (void *)w32_RtlIntegerToUnicode },
	{ "RtlIsApiSetImplemented",              (void *)w32_RtlIsApiSetImplemented },
	{ "RtlIsFunctionalityAvailable",         (void *)w32_RtlIsFunctionalityAvailable },
	{ "RtlIsMultiSessionSku",                (void *)w32_RtlIsMultiSessionSku },
	{ "RtlIsStateSeparationEnabled",         (void *)w32_RtlIsStateSeparationEnabled },
	{ "RtlIsZeroMemory",                     (void *)w32_RtlIsZeroMemory },
	{ "RtlLogUnexpectedCodepath",            (void *)w32_RtlLogUnexpectedCodepath },
	{ "RtlMapSecurityErrorToNtStatus",       (void *)w32_RtlMapSecurityErrorToNtStatus },
	{ "RtlNumberOfSetBitsInRange",           (void *)w32_RtlNumberOfSetBitsInRange },
	{ "RtlQueryElevationFlags",              (void *)w32_RtlQueryElevationFlags },
	{ "RtlQueryPackageClaims",               (void *)w32_RtlQueryPackageClaims },
	{ "RtlQueryPackageIdentity",             (void *)w32_RtlQueryPackageIdentity },
	{ "RtlSetActiveConsoleId",               (void *)w32_RtlSetActiveConsoleId },
	{ "RtlSetConsoleSessionForegroundProcessId",(void *)w32_RtlSetConsoleSessionForegroundProcessId },
	{ "RtlSetSystemGlobalData",              (void *)w32_RtlSetSystemGlobalData },
	{ "RtlUnicodeToCustomCPN",               (void *)w32_RtlUnicodeToCustomCPN },
	{ "RtlUpcaseUnicodeToMultiByteN",        (void *)w32_RtlUpcaseUnicodeToMultiByteN },
	{ "RtlxAnsiStringToUnicodeSize",         (void *)w32_RtlxAnsiStringToUnicodeSize },

	/* CRT / Math */
	{ "_local_unwind",                       (void *)gb_win64_local_unwind_raw },
	{ "rand",                                (void *)w32_rand },
	{ "sqrt",                                (void *)gb_win_sqrt },
	{ "sqrtf",                               (void *)gb_win_sqrtf },
	{ "vsprintf_s",                          (void *)w32_vsprintf_s },
	{ "vswprintf_s",                         (void *)w32_vswprintf_s },
};

const struct gb_export_table gb_win32k_export_table = {
	.entries = gb_win32k_exports,
	.count   = ARRAY_SIZE(gb_win32k_exports),
};

void gb_win32k_kwnf_exit(void)
{
	mutex_lock(&gb_apiset_lock);
	if (gb_apiset_schema_buf) {
		vfree(gb_apiset_schema_buf);
		gb_apiset_schema_buf = NULL;
	}
	mutex_unlock(&gb_apiset_lock);
}
