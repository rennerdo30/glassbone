// SPDX-License-Identifier: GPL-2.0-only
/*
 * Processors, interrupt levels, asynchronous calls and what the hardware offers.
 */
#include "nt_exports_internal.h"

u32 gb_opaque_handle_sentinel                    = 0x47425354U;

/* NT kernel global data exports */
static BOOLEAN   gb_kd_debugger_enabled     = 0;

static BOOLEAN   gb_kd_debugger_not_present = 1;

static CCHAR     gb_ke_number_processors    = 1;

static ULONG NTAPI nt_KeQueryActiveProcessorCountEx(USHORT group_num)
{
	return group_num == 0 || group_num == 0xffff ?
		min_t(ULONG, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS) : 0;
}

static ULONG NTAPI nt_KeQueryActiveProcessorCount(PKAFFINITY active_procs)
{
	unsigned int ncpus = min_t(u32, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS);

	if (active_procs)
		*active_procs = (ncpus >= 64) ? ~0ULL : (BIT_ULL(ncpus) - 1ULL);
	return (ULONG)ncpus;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER proc_num)
{
	unsigned int cpu = gb_nt_current_processor();

	if (proc_num) {
		proc_num->Group = 0;
		proc_num->Number = (UCHAR)cpu;
		proc_num->Reserved = 0;
	}
	return (ULONG)cpu;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumber(void)
{
	return gb_nt_current_processor();
}

static KIRQL NTAPI nt_KeGetCurrentIrql(void)
{
	return (KIRQL)gb_ps_get_current_irql();
}

KIRQL NTAPI nt_KfRaiseIrql(KIRQL new_irql)
{
	return (KIRQL)gb_ps_raise_current_irql((u8)new_irql);
}

void NTAPI nt_KeLowerIrql(KIRQL new_irql)
{
	gb_ps_lower_current_irql((u8)new_irql);
}

static void NTAPI nt_security_check_cookie(ULONG_PTR cookie)
{
	(void)cookie;
}

static void NTAPI nt_chkstk(void)
{
}

static ULONG NTAPI nt_GSHandlerCheck(PVOID exc_rec, PVOID frame, PVOID ctx, PVOID disp_ctx)
{
	(void)exc_rec;
	(void)frame;
	(void)ctx;
	(void)disp_ctx;
	return 1; /* ExceptionContinueSearch */
}

static ULONG NTAPI nt_KeQueryMaximumProcessorCountEx(USHORT group_num)
{
	(void)group_num;
	return (ULONG)num_possible_cpus();
}

static ULONG NTAPI nt_KeQueryMaximumProcessorCount(void)
{
	return (ULONG)num_possible_cpus();
}

static NTSTATUS NTAPI nt_KeGetProcessorNumberFromIndex(ULONG proc_index,
						       PPROCESSOR_NUMBER proc_num)
{
	if (!proc_num || proc_index >= (ULONG)num_possible_cpus())
		return STATUS_INVALID_PARAMETER;
	proc_num->Group = 0;
	proc_num->Number = (UCHAR)proc_index;
	proc_num->Reserved = 0;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER proc_num)
{
	if (!proc_num || proc_num->Group != 0 || proc_num->Number >= num_possible_cpus())
		return 0xFFFFFFFFU; /* INVALID_PROCESSOR_INDEX */
	return (ULONG)proc_num->Number;
}

#define GB_BUGCHECK_STACK_ENTRIES 10U

static void gb_bugcheck_common(ULONG code, ULONG_PTR p1, ULONG_PTR p2,
			       ULONG_PTR p3, ULONG_PTR p4, void *ret_addr)
{
	PVOID img_base = gb_host_find_image_base_for_ptr(ret_addr);
	char img_name[64] = "<unknown>";
	unsigned long img_rva = 0;

	if (gb_host_describe_ptr(ret_addr, img_name, sizeof(img_name), &img_rva))
		pr_err("glassbone: driver invoked KeBugCheckEx(0x%08x, 0x%llx, 0x%llx, 0x%llx, 0x%llx) comm=%s pid=%d caller=%s+0x%lx (%px)\n",
		       code, (unsigned long long)p1, (unsigned long long)p2,
		       (unsigned long long)p3, (unsigned long long)p4,
		       current->comm, task_pid_vnr(current),
		       img_name, img_rva, ret_addr);
	else
		pr_err("glassbone: driver invoked KeBugCheckEx(0x%08x, 0x%llx, 0x%llx, 0x%llx, 0x%llx) comm=%s pid=%d caller=%px (img=%px +0x%lx)\n",
		       code, (unsigned long long)p1, (unsigned long long)p2,
		       (unsigned long long)p3, (unsigned long long)p4,
		       current->comm, task_pid_vnr(current),
		       ret_addr, img_base,
		       img_base ? (unsigned long)((u8 *)ret_addr - (u8 *)img_base) : 0UL);
	gb_host_print_win_stack("bugcheck", (uintptr_t)&img_base, GB_BUGCHECK_STACK_ENTRIES);
	gb_w32_report_current_call();
	dump_stack();
	gb_eres_release_for_task(current);
	gb_fast_res_release_for_task(current);
	gb_ps_lower_current_irql(PASSIVE_LEVEL);
	if (gb_in_system_thread())
		nt_PsTerminateSystemThread(STATUS_UNSUCCESSFUL);
	gb_win64_try_bugcheck_unwind((u64)(u32)STATUS_UNSUCCESSFUL);
}

static void NTAPI nt_KeBugCheckEx(ULONG code, ULONG_PTR p1, ULONG_PTR p2,
				  ULONG_PTR p3, ULONG_PTR p4)
{
	gb_bugcheck_common(code, p1, p2, p3, p4, __builtin_return_address(0));
}

static void NTAPI nt_KeBugCheck(ULONG code)
{
	gb_bugcheck_common(code, 0, 0, 0, 0, __builtin_return_address(0));
}

/* The stack-supplied KAPC_STATE may have disappeared in an unwind. Everything
 * needed to restore the previous attachment lives in the host record.
 */
bool gb_ke_pop_attachment(PKAPC_STATE apc_state, bool unwind, u64 mark)
{
	struct gb_attach_frame *af, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_for_each_entry(af, &gb_attach_frames, list) {
		if (af->caller != current)
			continue;
		if (unwind ? af->sequence > mark : af->apc_state == apc_state) {
			list_del(&af->list);
			found = af;
		}
		break; /* Never detach across another live attachment. */
	}
	spin_unlock_irqrestore(&gb_attach_lock, flags);

	if (!found)
		return false;
	gb_uac_clear();
	if (found->used_kthread_mm) {
		kthread_unuse_mm(found->target_mm);
		if (found->prev_mm)
			kthread_use_mm(found->prev_mm);
	}
	gb_ps_set_thread_apc_process(gb_ps_current_thread(), found->prev_process);
	if (found->target_mm)
		mmput(found->target_mm);
	if (found->target)
		put_task_struct(found->target);
	gb_ps_dereference(found->process);
	kfree(found);
	return true;
}

void gb_ke_unwind_attachments(u64 mark)
{
	while (gb_ke_pop_attachment(NULL, true, mark))
		;
	gb_uac_clear();
}

static ULONG_PTR NTAPI nt_KeQueryActiveProcessors(void)
{
	unsigned int n = num_online_cpus();

	return (n >= 64) ? ~0ULL : (BIT_ULL(n) - 1ULL);
}

static USHORT NTAPI nt_KeQueryActiveGroupCount(void)
{
	return 1;
}

static ULONG_PTR NTAPI nt_KeQueryGroupAffinity(USHORT group_num)
{
	return (group_num == 0) ? nt_KeQueryActiveProcessors() : 0;
}

static ULONG_PTR NTAPI nt_KeSetSystemAffinityThreadEx(ULONG_PTR affinity)
{
	(void)affinity;
	return nt_KeQueryActiveProcessors();
}

static void NTAPI nt_KeSetSystemAffinityThread(ULONG_PTR affinity)
{
	(void)affinity;
}

static void NTAPI nt_KeRevertToUserAffinityThreadEx(ULONG_PTR prev_affinity)
{
	(void)prev_affinity;
}

static void NTAPI nt_KeRevertToUserAffinityThread(void)
{
}

typedef struct _GROUP_AFFINITY {
	ULONG_PTR Mask;
	USHORT    Group;
	USHORT    Reserved[3];
} GROUP_AFFINITY, *PGROUP_AFFINITY;

static void NTAPI nt_KeSetSystemGroupAffinityThread(PGROUP_AFFINITY affinity,
						    PGROUP_AFFINITY prev_affinity)
{
	(void)affinity;
	if (prev_affinity) {
		memset(prev_affinity, 0, sizeof(*prev_affinity));
		prev_affinity->Mask = nt_KeQueryActiveProcessors();
	}
}

static void NTAPI nt_KeRevertToUserGroupAffinityThread(PGROUP_AFFINITY prev_affinity)
{
	(void)prev_affinity;
}

static ULONG NTAPI nt_KeAreAllApcsDisabled(void)
{
	PETHREAD t;

	if (in_atomic())
		return 1;
	t = gb_ps_current_thread();
	if (t && READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable)) != 0)
		return 1;
	return 0;
}

static ULONG NTAPI nt_KeAreApcsDisabled(void)
{
	PETHREAD t;

	if (in_atomic())
		return 1;
	t = gb_ps_current_thread();
	if (t && (READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable)) != 0 ||
		  READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable)) != 0))
		return 1;
	return 0;
}

static void NTAPI nt_KeInitializeApc(PVOID apc, PETHREAD thread, ULONG env,
				     PVOID kern_r, PVOID rundown_r, PVOID norm_r,
				     KPROCESSOR_MODE mode, PVOID ctx)
{
	(void)thread;
	(void)env;
	(void)kern_r;
	(void)rundown_r;
	(void)norm_r;
	(void)mode;
	(void)ctx;
	if (apc)
		memset(apc, 0, 88);
}

static ULONG NTAPI nt_KeInsertQueueApc(PVOID apc, PVOID a1, PVOID a2, LONG inc)
{
	(void)inc;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: KeInsertQueueApc(apc=%px)\n", apc);
	return 1;
}

struct gb_ipi_ctx {
	void     *fn;
	ULONG_PTR arg;
	ULONG_PTR ret;
};

static void gb_ipi_cpu_cb(void *info)
{
	struct gb_ipi_ctx *c = (struct gb_ipi_ctx *)info;

	if (c && c->fn)
		c->ret = (ULONG_PTR)gb_win64_call1(c->fn, c->arg);
}

static ULONG_PTR NTAPI nt_KeIpiGenericCall(void *broadcast_fn, ULONG_PTR ctx_arg)
{
	struct gb_ipi_ctx c = { .fn = broadcast_fn, .arg = ctx_arg, .ret = 0 };

	if (!broadcast_fn)
		return 0;
	on_each_cpu(gb_ipi_cpu_cb, &c, 1);
	return c.ret;
}

/*
 * An exception nobody handles (seh.c) stops Windows. Here it ends the driver's thread, or the
 * driver call with the status. The locks go, or the next call would wait for them forever.
 */
void gb_driver_exception_unhandled(NTSTATUS status, const void *caller)
{
	char name[64] = "?";
	unsigned long rva = 0;

	gb_host_describe_ptr((PVOID)caller, name, sizeof(name), &rva);
	pr_warn_ratelimited("glassbone: driver exception 0x%08x raised at %s+0x%lx (%s)\n", (u32)status,
			    name, rva, current->comm);
	gb_eres_release_for_task(current);
	gb_fast_res_release_for_task(current);
	gb_ps_lower_current_irql(PASSIVE_LEVEL);
	if (gb_in_system_thread())
		nt_PsTerminateSystemThread(status);
	gb_win64_try_bugcheck_unwind((u64)(u32)status);
}

/* Extended Rtl* & Debug Print APIs */
static USHORT NTAPI nt_RtlCaptureStackBackTrace(ULONG frames_to_skip,
						ULONG frames_to_capture,
						PVOID *backtrace,
						PULONG backtrace_hash)
{
	(void)frames_to_skip;
	(void)frames_to_capture;
	(void)backtrace;
	if (backtrace_hash)
		*backtrace_hash = 0;
	return 0;
}

static ULONG NTAPI nt_RtlWalkFrameChain(PVOID *callers, ULONG count, ULONG flags)
{
	(void)callers;
	(void)count;
	(void)flags;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: RtlWalkFrameChain(count=%u flags=%u) -> 0\n",
			count, flags);
	return 0;
}

static PVOID NTAPI nt_VfQueryDispatchTable(ULONG type)
{
	(void)type;
	return NULL;
}

static USHORT NTAPI nt_KeGetCurrentNodeNumber(void)
{
	return 0;
}

static USHORT NTAPI nt_KeQueryHighestNodeNumber(void)
{
	return 0;
}

static NTSTATUS NTAPI nt_KeSaveExtendedProcessorState(ULONGLONG feature_mask, PVOID save_state)
{
	(void)feature_mask;
	if (save_state)
		memset(save_state, 0, 32);
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeRestoreExtendedProcessorState(PVOID save_state)
{
	(void)save_state;
}

static NTSTATUS NTAPI nt_KeSaveFloatingPointState(PVOID save_buf)
{
	if (save_buf)
		memset(save_buf, 0, 32);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeRestoreFloatingPointState(PVOID save_buf)
{
	(void)save_buf;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeExpandKernelStackAndCalloutEx(void *callout, PVOID param,
							 SIZE_T size, BOOLEAN wait, PVOID ctx)
{
	(void)size;
	(void)wait;
	(void)ctx;
	if (!callout)
		return STATUS_INVALID_PARAMETER;
	gb_win64_call1(callout, (u64)(uintptr_t)param);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeExpandKernelStackAndCallout(void *callout, PVOID param, SIZE_T size)
{
	return nt_KeExpandKernelStackAndCalloutEx(callout, param, size, 1, NULL);
}

static ULONG NTAPI nt_KdRefreshDebuggerNotPresent(void)
{
	return 1;
}

static u8 gb_ssdt_table[64];

static u8 gb_ssdt_shadow_table[64];

static BOOLEAN gb_kd_entered_debugger;

static BOOLEAN gb_kd_pitch_debugger = 1;

static NTSTATUS NTAPI nt_KdDisableDebugger(void)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KdEnableDebugger(void)
{
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_KeGetRecommendedSharedDataAlignment(void)
{
	return 64;
}

static void NTAPI nt_KeQueryNodeActiveAffinity(USHORT node, PGROUP_AFFINITY aff, PUSHORT count)
{
	(void)node;
	if (aff) {
		memset(aff, 0, sizeof(*aff));
		aff->Mask = nt_KeQueryActiveProcessors();
	}
	if (count)
		*count = (USHORT)num_online_cpus();
}

static ULONG NTAPI nt_ExIsProcessorFeaturePresent(ULONG feat)
{
	u32 word;

	if (feat >= 64)
		return 0;
	word = gb_kuser_read_u32(0x274 + (feat & ~3U));
	return (word >> (8 * (feat & 3))) & 0xff;
}

static NTSTATUS NTAPI nt_ExGetFirmwareEnvironmentVariable(PUNICODE_STRING name, GUID *guid,
							  PVOID val, PULONG val_len, PULONG attrs)
{
	return gb_zw_query_firmware_variable(name, guid, val, val_len, attrs);
}

static NTSTATUS NTAPI nt_ExSetFirmwareEnvironmentVariable(PUNICODE_STRING name, GUID *guid,
							  PVOID val, ULONG val_len, ULONG attrs)
{
	return gb_zw_set_firmware_variable(name, guid, val, val_len, attrs);
}

static ULONG NTAPI nt_HalGetBusDataByOffset(ULONG bus_type, ULONG bus_num, ULONG slot,
					    PVOID buf, ULONG off, ULONG len)
{
	(void)bus_type;
	(void)bus_num;
	(void)slot;
	(void)off;
	if (buf && len > 0)
		memset(buf, 0xFF, len);
	return 0;
}

static ULONG NTAPI nt_HalGetBusData(ULONG bus_type, ULONG bus_num, ULONG slot, PVOID buf, ULONG len)
{
	return nt_HalGetBusDataByOffset(bus_type, bus_num, slot, buf, 0, len);
}

static ULONG NTAPI nt_HalTranslateBusAddress(ULONG iface_type, ULONG bus_num,
					       PHYSICAL_ADDRESS bus_addr, PULONG addr_space,
					       PHYSICAL_ADDRESS *xlat_addr)
{
	(void)iface_type;
	(void)bus_num;
	(void)addr_space;
	if (xlat_addr)
		*xlat_addr = bus_addr;
	return 1;
}

static ULONG NTAPI nt_HalQueryRealTimeClock(PTIME_FIELDS tf)
{
	LARGE_INTEGER now = { 0 };

	if (!tf)
		return 0;
	nt_KeQuerySystemTimePrecise(&now);
	nt_RtlTimeToTimeFields(&now, tf);
	return 1;
}

static ULONG NTAPI nt_KeCapturePersistentThreadState(PVOID ctx, PETHREAD th, ULONG code,
						     ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3,
						     ULONG_PTR p4, PVOID dump_hdr)
{
	(void)ctx;
	(void)th;
	(void)code;
	(void)p1;
	(void)p2;
	(void)p3;
	(void)p4;
	(void)dump_hdr;
	return 0;
}

static NTSTATUS NTAPI nt_ExGetSystemFirmwareTable(ULONG prov_sig, ULONG tbl_id, PVOID buf,
						  ULONG len, PULONG ret_len)
{
	(void)prov_sig;
	(void)tbl_id;
	(void)buf;
	(void)len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_NOT_FOUND;
}

static USHORT NTAPI nt_KeQueryMaximumGroupCount(void)
{
	return 1;
}

int gb_ke_init_driver_data(void)
{
	gb_ke_number_processors = (CCHAR)min_t(unsigned int, num_online_cpus(), GB_MAX_PROCESSORS);
	return 0;
}

static const struct nt_export_entry exports[] = {
	{ "KeQueryActiveProcessorCountEx", (void *)nt_KeQueryActiveProcessorCountEx },
	{ "KeQueryActiveProcessorCount", (void *)nt_KeQueryActiveProcessorCount },
	{ "KeGetCurrentProcessorNumberEx", (void *)nt_KeGetCurrentProcessorNumberEx },
	{ "KeGetCurrentProcessorNumber", (void *)nt_KeGetCurrentProcessorNumber },
	{ "KeGetCurrentIrql", (void *)nt_KeGetCurrentIrql },
	{ "KfRaiseIrql", (void *)nt_KfRaiseIrql },
	{ "KeLowerIrql", (void *)nt_KeLowerIrql },
	{ "__security_check_cookie", (void *)nt_security_check_cookie },
	{ "__chkstk", (void *)nt_chkstk },
	{ "___chkstk_ms", (void *)nt_chkstk },
	{ "__C_specific_handler", (void *)gb_seh_c_specific_handler },
	{ "__GSHandlerCheck", (void *)nt_GSHandlerCheck },
	{ "KdDebuggerEnabled", (void *)&gb_kd_debugger_enabled },
	{ "KdDebuggerNotPresent", (void *)&gb_kd_debugger_not_present },
	{ "KeNumberProcessors", (void *)&gb_ke_number_processors },
	{ "KeQueryMaximumProcessorCountEx", (void *)nt_KeQueryMaximumProcessorCountEx },
	{ "KeQueryMaximumProcessorCount", (void *)nt_KeQueryMaximumProcessorCount },
	{ "KeGetProcessorNumberFromIndex", (void *)nt_KeGetProcessorNumberFromIndex },
	{ "KeGetProcessorIndexFromNumber", (void *)nt_KeGetProcessorIndexFromNumber },
	{ "KeBugCheckEx", (void *)nt_KeBugCheckEx },
	{ "KeBugCheck", (void *)nt_KeBugCheck },
	{ "KfLowerIrql", (void *)nt_KeLowerIrql },
	{ "KeQueryActiveProcessors", (void *)nt_KeQueryActiveProcessors },
	{ "KeQueryActiveGroupCount", (void *)nt_KeQueryActiveGroupCount },
	{ "KeQueryGroupAffinity", (void *)nt_KeQueryGroupAffinity },
	{ "KeSetSystemAffinityThread", (void *)nt_KeSetSystemAffinityThread },
	{ "KeSetSystemAffinityThreadEx", (void *)nt_KeSetSystemAffinityThreadEx },
	{ "KeRevertToUserAffinityThread", (void *)nt_KeRevertToUserAffinityThread },
	{ "KeRevertToUserAffinityThreadEx", (void *)nt_KeRevertToUserAffinityThreadEx },
	{ "KeSetSystemGroupAffinityThread", (void *)nt_KeSetSystemGroupAffinityThread },
	{ "KeRevertToUserGroupAffinityThread", (void *)nt_KeRevertToUserGroupAffinityThread },
	{ "KeAreAllApcsDisabled", (void *)nt_KeAreAllApcsDisabled },
	{ "KeAreApcsDisabled", (void *)nt_KeAreApcsDisabled },
	{ "KeInitializeApc", (void *)nt_KeInitializeApc },
	{ "KeInsertQueueApc", (void *)nt_KeInsertQueueApc },
	{ "KeIpiGenericCall", (void *)nt_KeIpiGenericCall },
	{ "RtlCaptureStackBackTrace", (void *)nt_RtlCaptureStackBackTrace },
	{ "RtlWalkFrameChain", (void *)nt_RtlWalkFrameChain },
	{ "VfQueryDispatchTable", (void *)nt_VfQueryDispatchTable },
	{ "KeGetCurrentNodeNumber", (void *)nt_KeGetCurrentNodeNumber },
	{ "KeQueryHighestNodeNumber", (void *)nt_KeQueryHighestNodeNumber },
	{ "KeSaveExtendedProcessorState", (void *)nt_KeSaveExtendedProcessorState },
	{ "KeRestoreExtendedProcessorState", (void *)nt_KeRestoreExtendedProcessorState },
	{ "KeSaveFloatingPointState", (void *)nt_KeSaveFloatingPointState },
	{ "KeRestoreFloatingPointState", (void *)nt_KeRestoreFloatingPointState },
	{ "KeExpandKernelStackAndCallout", (void *)nt_KeExpandKernelStackAndCallout },
	{ "KeExpandKernelStackAndCalloutEx", (void *)nt_KeExpandKernelStackAndCalloutEx },
	{ "KdRefreshDebuggerNotPresent", (void *)nt_KdRefreshDebuggerNotPresent },
	{ "KeServiceDescriptorTable", (void *)gb_ssdt_table },
	{ "KeServiceDescriptorTableShadow", (void *)gb_ssdt_shadow_table },
	{ "KdDisableDebugger", (void *)nt_KdDisableDebugger },
	{ "KdEnableDebugger", (void *)nt_KdEnableDebugger },
	{ "KdEnteredDebugger", (void *)&gb_kd_entered_debugger },
	{ "KdPitchDebugger", (void *)&gb_kd_pitch_debugger },
	{ "KeGetRecommendedSharedDataAlignment", (void *)nt_KeGetRecommendedSharedDataAlignment },
	{ "KeQueryNodeActiveAffinity", (void *)nt_KeQueryNodeActiveAffinity },
	{ "ExIsProcessorFeaturePresent", (void *)nt_ExIsProcessorFeaturePresent },
	{ "ExGetFirmwareEnvironmentVariable", (void *)nt_ExGetFirmwareEnvironmentVariable },
	{ "ExSetFirmwareEnvironmentVariable", (void *)nt_ExSetFirmwareEnvironmentVariable },
	{ "HalGetBusData", (void *)nt_HalGetBusData },
	{ "HalGetBusDataByOffset", (void *)nt_HalGetBusDataByOffset },
	{ "HalTranslateBusAddress", (void *)nt_HalTranslateBusAddress },
	{ "HalQueryRealTimeClock", (void *)nt_HalQueryRealTimeClock },
	{ "KeCapturePersistentThreadState", (void *)nt_KeCapturePersistentThreadState },
	{ "ExGetSystemFirmwareTable", (void *)nt_ExGetSystemFirmwareTable },
	{ "KeQueryMaximumGroupCount", (void *)nt_KeQueryMaximumGroupCount },
};

const struct gb_export_table gb_ke_cpu_export_table = GB_EXPORT_TABLE(exports);
