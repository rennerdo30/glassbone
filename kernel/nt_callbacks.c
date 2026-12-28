// SPDX-License-Identifier: GPL-2.0-only
/*
 * Notifications: processes, images, objects, callbacks, power, shutdown, WMI.
 */
#include "nt_exports_internal.h"

struct gb_notify_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	enum gb_notify_kind      kind;
	PVOID                    routine;
};

struct gb_ob_callback_reg {
	struct list_head            list;
	struct gb_loaded_driver    *owner;
	PVOID                       reg_context;
	USHORT                      op_count;
	OB_OPERATION_REGISTRATION  *ops;
};

static DEFINE_SPINLOCK(gb_notify_lock);

static LIST_HEAD(gb_notifies);

static LIST_HEAD(gb_ob_callbacks);

DECLARE_RWSEM(gb_notify_exec_rwsem);

size_t gb_snapshot_notifies(struct gb_notify_snap *out, size_t max_n,
				   bool want_proc, bool want_image)
{
	struct gb_notify_entry *ent;
	unsigned long flags;
	size_t n = 0;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry(ent, &gb_notifies, list) {
		bool match = false;

		if (ent->owner && ent->owner->unloading)
			continue;
		if (want_proc && (ent->kind == GB_NOTIFY_PROC ||
				  ent->kind == GB_NOTIFY_PROC_EX ||
				  ent->kind == GB_NOTIFY_PROC_EX2))
			match = true;
		else if (want_image && ent->kind == GB_NOTIFY_IMAGE)
			match = true;
		if (match && n < max_n) {
			out[n].kind = ent->kind;
			out[n].routine = ent->routine;
			n++;
		}
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);
	return n;
}

static NTSTATUS gb_notify_add_or_remove(enum gb_notify_kind kind,
					PVOID routine,
					BOOLEAN remove)
{
	struct gb_notify_entry *ent, *tmp;
	unsigned long flags;

	if (!routine)
		return STATUS_INVALID_PARAMETER;

	if (remove) {
		bool found = false;

		spin_lock_irqsave(&gb_notify_lock, flags);
		list_for_each_entry_safe(ent, tmp, &gb_notifies, list) {
			if (ent->kind == kind && ent->routine == routine) {
				list_del(&ent->list);
				kfree(ent);
				found = true;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_notify_lock, flags);
	/* Wait for any in-flight PsNotify / ObCallback invocations to finish before driver code is freed */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);
		return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	}

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;

	ent->owner = gb_current_driver();
	ent->kind = kind;
	ent->routine = routine;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_add_tail(&ent->list, &gb_notifies);
	spin_unlock_irqrestore(&gb_notify_lock, flags);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsNotify register kind=%d routine=%px\n",
			(int)kind, routine);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutine(PCREATE_PROCESS_NOTIFY_ROUTINE routine,
							 BOOLEAN remove)
{
	return gb_notify_add_or_remove(GB_NOTIFY_PROC, (PVOID)routine, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutineEx(PCREATE_PROCESS_NOTIFY_ROUTINE_EX routine,
							   BOOLEAN remove)
{
	return gb_notify_add_or_remove(GB_NOTIFY_PROC_EX, (PVOID)routine, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutineEx2(ULONG notify_type,
							    PVOID notify_info,
							    BOOLEAN remove)
{
	(void)notify_type;
	return gb_notify_add_or_remove(GB_NOTIFY_PROC_EX2, notify_info, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsSetCreateThreadNotifyRoutineEx(ULONG notify_type, PVOID notify_info)
{
	(void)notify_type;
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, notify_info, 0);
}

static NTSTATUS NTAPI nt_PsRemoveCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, (PVOID)routine, 1);
}

static NTSTATUS NTAPI nt_PsSetLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsSetLoadImageNotifyRoutineEx(PLOAD_IMAGE_NOTIFY_ROUTINE routine,
						       ULONG_PTR flags)
{
	(void)flags;
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsRemoveLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 1);
}

static NTSTATUS NTAPI nt_ObRegisterCallbacks(POB_CALLBACK_REGISTRATION reg,
					     PVOID *out_handle)
{
	struct gb_ob_callback_reg *entry;
	unsigned long flags;

	if (!reg || !out_handle)
		return STATUS_INVALID_PARAMETER;
	if ((reg->Version & 0xFF00U) != OB_FLT_REGISTRATION_VERSION)
		return STATUS_INVALID_PARAMETER;
	if (reg->OperationRegistrationCount == 0 || !reg->OperationRegistration)
		return STATUS_INVALID_PARAMETER;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return STATUS_INSUFFICIENT_RESOURCES;

	entry->ops = kcalloc(reg->OperationRegistrationCount,
			     sizeof(OB_OPERATION_REGISTRATION), GFP_KERNEL);
	if (!entry->ops) {
		kfree(entry);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	entry->owner = gb_current_driver();
	entry->reg_context = reg->RegistrationContext;
	entry->op_count = reg->OperationRegistrationCount;
	memcpy(entry->ops, reg->OperationRegistration,
	       (size_t)reg->OperationRegistrationCount * sizeof(OB_OPERATION_REGISTRATION));

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_add_tail(&entry->list, &gb_ob_callbacks);
	spin_unlock_irqrestore(&gb_notify_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObRegisterCallbacks ops=%u ctx=%px\n",
			reg->OperationRegistrationCount, reg->RegistrationContext);

	*out_handle = entry;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObUnRegisterCallbacks(PVOID reg_handle)
{
	struct gb_ob_callback_reg *entry, *tmp;
	unsigned long flags;

	if (!reg_handle)
		return;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry_safe(entry, tmp, &gb_ob_callbacks, list) {
		if ((PVOID)entry == reg_handle) {
			list_del(&entry->list);
			spin_unlock_irqrestore(&gb_notify_lock, flags);
	/* Wait for any in-flight PsNotify / ObCallback invocations to finish before driver code is freed */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);
			kfree(entry->ops);
			kfree(entry);
			return;
		}
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);
}

static NTSTATUS NTAPI nt_IoRegisterShutdownNotification(PDEVICE_OBJECT dev_obj)
{
	return gb_host_register_shutdown(dev_obj);
}

static void NTAPI nt_IoUnregisterShutdownNotification(PDEVICE_OBJECT dev_obj)
{
	gb_host_unregister_shutdown(dev_obj);
}

/* ExCreateCallback / ExRegisterCallback / ExUnregisterCallback / ExNotifyCallback */
struct gb_ex_callback_obj {
	struct list_head list;
	char             name[128];
	struct list_head regs;
};

struct gb_ex_callback_reg {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PCALLBACK_FUNCTION       fn;
	PVOID                    ctx;
};

static DEFINE_SPINLOCK(gb_excb_lock);

static LIST_HEAD(gb_excb_objs);

static NTSTATUS NTAPI nt_ExCreateCallback(PVOID *out_cb_obj,
					  POBJECT_ATTRIBUTES obj_attr,
					  BOOLEAN create,
					  BOOLEAN allow_multiple)
{
	struct gb_ex_callback_obj *obj;
	char name[128] = "";
	unsigned long flags;

	(void)allow_multiple;
	if (!out_cb_obj)
		return STATUS_INVALID_PARAMETER;
	*out_cb_obj = NULL;

	if (obj_attr && obj_attr->ObjectName)
		gb_utf16_to_ascii(obj_attr->ObjectName, name, sizeof(name));

	if (name[0]) {
		spin_lock_irqsave(&gb_excb_lock, flags);
		list_for_each_entry(obj, &gb_excb_objs, list) {
			if (strcasecmp(obj->name, name) == 0) {
				spin_unlock_irqrestore(&gb_excb_lock, flags);
				*out_cb_obj = obj;
				return STATUS_SUCCESS;
			}
		}
		spin_unlock_irqrestore(&gb_excb_lock, flags);
	}

	if (!create)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	obj = kzalloc(sizeof(*obj), GFP_KERNEL);
	if (!obj)
		return STATUS_INSUFFICIENT_RESOURCES;

	strscpy(obj->name, name, sizeof(obj->name));
	INIT_LIST_HEAD(&obj->regs);

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_add_tail(&obj->list, &gb_excb_objs);
	spin_unlock_irqrestore(&gb_excb_lock, flags);

	*out_cb_obj = obj;
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_ExRegisterCallback(PVOID cb_obj, PCALLBACK_FUNCTION fn, PVOID ctx)
{
	struct gb_ex_callback_obj *obj = (struct gb_ex_callback_obj *)cb_obj;
	struct gb_ex_callback_reg *reg;
	unsigned long flags;

	if (!obj || !fn)
		return NULL;
	reg = kzalloc(sizeof(*reg), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!reg)
		return NULL;

	reg->owner = gb_current_driver();
	reg->fn = fn;
	reg->ctx = ctx;

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_add_tail(&reg->list, &obj->regs);
	spin_unlock_irqrestore(&gb_excb_lock, flags);
	return (PVOID)reg;
}

static void NTAPI nt_ExUnregisterCallback(PVOID cb_reg)
{
	struct gb_ex_callback_obj *obj;
	struct gb_ex_callback_reg *reg, *tmp;
	unsigned long flags;

	if (!cb_reg)
		return;
	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry(obj, &gb_excb_objs, list) {
		list_for_each_entry_safe(reg, tmp, &obj->regs, list) {
			if ((PVOID)reg == cb_reg) {
				list_del(&reg->list);
				spin_unlock_irqrestore(&gb_excb_lock, flags);
				kfree(reg);
				return;
			}
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);
}

static void NTAPI nt_ExNotifyCallback(PVOID cb_obj, PVOID arg1, PVOID arg2)
{
	struct gb_ex_callback_obj *obj = (struct gb_ex_callback_obj *)cb_obj;
	struct gb_ex_callback_reg *reg;
	PCALLBACK_FUNCTION fns[16];
	PVOID ctxs[16];
	size_t n = 0, i;
	unsigned long flags;

	if (!obj)
		return;
	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry(reg, &obj->regs, list) {
		if (n < ARRAY_SIZE(fns)) {
			fns[n] = reg->fn;
			ctxs[n] = reg->ctx;
			n++;
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);

	for (i = 0; i < n; i++) {
		if (fns[i])
			gb_win64_call3(fns[i],
				       (u64)(uintptr_t)ctxs[i],
				       (u64)(uintptr_t)arg1,
				       (u64)(uintptr_t)arg2);
	}
}

void gb_ex_notify_callback(PVOID cb_obj, PVOID arg1, PVOID arg2)
{
	if (!cb_obj || gb_ke_is_unloading())
		return;
	nt_ExNotifyCallback(cb_obj, arg1, arg2);
}

static NTSTATUS NTAPI nt_IoWMIRegistrationControl(PDEVICE_OBJECT dev_obj, ULONG action)
{
	(void)dev_obj;
	(void)action;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoWMIWriteEvent(PVOID wnode_event_item)
{
	return gb_wmi_write_event(wnode_event_item);
}

static ULONG NTAPI nt_IoWMIDeviceObjectToProviderId(PDEVICE_OBJECT dev_obj)
{
	return (ULONG)(uintptr_t)dev_obj;
}

static NTSTATUS NTAPI nt_PoCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	return nt_IofCallDriver(dev_obj, irp);
}

static void NTAPI nt_PoStartNextPowerIrp(PIRP irp)
{
	(void)irp;
}

static ULONG NTAPI nt_PoSetPowerState(PDEVICE_OBJECT dev_obj, ULONG type, ULONG state)
{
	(void)dev_obj;
	(void)type;
	return state;
}

static NTSTATUS NTAPI nt_PoDisableSleepStates(ULONG states, ULONG flags, PVOID *out_handle)
{
	u32 *tok;

	(void)flags;
	if (!out_handle)
		return STATUS_INVALID_PARAMETER;
	tok = kzalloc(sizeof(*tok), GFP_KERNEL);
	if (!tok)
		return STATUS_INSUFFICIENT_RESOURCES;
	*tok = states;
	*out_handle = tok;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PoReenableSleepStates(PVOID handle)
{
	kfree(handle);
}

static ULONG NTAPI nt_KeRegisterBugCheckCallback(PVOID rec, PVOID fn, PVOID buf,
						   ULONG len, PUCHAR comp)
{
	(void)rec;
	(void)fn;
	(void)buf;
	(void)len;
	(void)comp;
	return 1;
}

static ULONG NTAPI nt_KeRegisterBugCheckReasonCallback(PVOID rec, PVOID fn, ULONG reason,
							 PUCHAR comp)
{
	(void)rec;
	(void)fn;
	(void)reason;
	(void)comp;
	return 1;
}

static ULONG NTAPI nt_KeDeregisterBugCheckReasonCallback(PVOID rec)
{
	(void)rec;
	return 1;
}

static PVOID NTAPI nt_KeRegisterNmiCallback(PVOID fn, PVOID ctx)
{
	(void)ctx;
	return fn ? fn : (PVOID)(uintptr_t)1;
}

static NTSTATUS NTAPI nt_KeDeregisterNmiCallback(PVOID handle)
{
	(void)handle;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PoSetSystemState(ULONG flags)
{
	(void)flags;
}

static ULONG NTAPI nt_PoGetSystemWake(PIRP irp)
{
	(void)irp;
	return 0;
}

static void NTAPI nt_PoSetSystemWake(PIRP irp)
{
	(void)irp;
}

/* KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT */
struct gb_processor_change {
	ULONG state;
	ULONG index;
	NTSTATUS status;
	USHORT group;
	UCHAR number, reserved;
};

#define GB_PROCESSOR_ADD_EXISTING 1U /* flag: also for the processors that are there */

#define GB_PROCESSOR_COMES        0U /* states */

#define GB_PROCESSOR_IS_THERE     1U

#define GB_PROCESSOR_FAILED       2U

/* Tells a driver about the processors below @count; returns how many it takes, all or up to the first that it refuses. */
static ULONG gb_tell_processors(PVOID fn, PVOID ctx, ULONG state, ULONG count, NTSTATUS *status)
{
	struct gb_processor_change change = { .state = state, .status = *status };
	NTSTATUS st = STATUS_SUCCESS;
	ULONG i;

	for (i = 0; i < count; i++) {
		change.index = i;
		change.number = (UCHAR)i;
		gb_win64_call_on_worker(fn, (const u64[]){ (u64)(uintptr_t)ctx, (u64)(uintptr_t)&change, (u64)(uintptr_t)&st }, 3);
		if (state == GB_PROCESSOR_COMES && !NT_SUCCESS(st))
			break;
	}
	*status = st;
	return i;
}

/* Processors never come or go here. Many drivers count those that are there with this function, though. */
static PVOID NTAPI nt_KeRegisterProcessorChangeCallback(PVOID fn, PVOID ctx, ULONG flags)
{
	const ULONG all = min_t(ULONG, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS);
	NTSTATUS st = STATUS_SUCCESS;
	ULONG taken;

	if (!fn || !(flags & GB_PROCESSOR_ADD_EXISTING))
		return fn;
	taken = gb_tell_processors(fn, ctx, GB_PROCESSOR_COMES, all, &st);
	if (taken < all) {
		gb_tell_processors(fn, ctx, GB_PROCESSOR_FAILED, taken, &st);
		return NULL;
	}
	gb_tell_processors(fn, ctx, GB_PROCESSOR_IS_THERE, all, &st);
	return fn;
}

static void NTAPI nt_KeDeregisterProcessorChangeCallback(PVOID handle)
{
	(void)handle;
}

/*
 * Power Setting Notification Callbacks (PoRegisterPowerSettingCallback /
 * PoUnregisterPowerSettingCallback). Per Windows NT (PopDispatchPowerSettingCallbacks),
 * registration queues the initial setting notification asynchronously onto a
 * system worker thread at PASSIVE_LEVEL so we never deadlock on caller locks.
 */
struct gb_po_setting_reg {
	struct list_head            list;
	struct work_struct          init_work;
	struct gb_driver_activity  *init_activity;
	struct task_struct         *running_task;
	GUID                        guid;
	const char                 *name;
	PVOID                       cb_fn;
	PVOID                       ctx;
	u8                          init_val[16];
	u32                         init_len;
	bool                        cancelled;
	bool                        free_deferred;
};

struct gb_po_cb_call {
	PVOID       cb_fn;
	const GUID *guid;
	PVOID       val;
	ULONG       len;
	PVOID       ctx;
};

struct gb_po_setting_def {
	GUID        guid;
	const char *name;
	u32         len;
	u32         u32_val;
	const GUID *guid_val;
};

static DEFINE_SPINLOCK(gb_po_setting_lock);

static LIST_HEAD(gb_po_setting_regs);

static const GUID gb_guid_typical_power_savings = {
	0x381B4222U, 0xF694U, 0x41F0U, { 0x96, 0x85, 0xFF, 0x5B, 0xB2, 0x60, 0xDF, 0x2E }
};

static const struct gb_po_setting_def gb_po_setting_defs[] = {
	/* GUID_ACDC_POWER_SOURCE -> PoAc (0) */
	{ { 0x5D3E9A59U, 0xE9D5U, 0x4B00U, { 0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48 } },
	  "GUID_ACDC_POWER_SOURCE", 4U, 0U, NULL },
	/* GUID_BATTERY_PERCENTAGE_REMAINING -> 100 */
	{ { 0xA7AD8041U, 0xB45AU, 0x4CAEU, { 0x87, 0xA3, 0xEE, 0xCB, 0xB4, 0x68, 0xA9, 0xE1 } },
	  "GUID_BATTERY_PERCENTAGE_REMAINING", 4U, 100U, NULL },
	/* GUID_BATTERY_COUNT -> 0 */
	{ { 0x7D263F15U, 0xFCA4U, 0x49E5U, { 0x85, 0x4B, 0xA9, 0xF2, 0xBF, 0xBD, 0x5C, 0x24 } },
	  "GUID_BATTERY_COUNT", 4U, 0U, NULL },
	/* GUID_MONITOR_POWER_ON -> 1 (on) */
	{ { 0x02731015U, 0x4510U, 0x4526U, { 0x99, 0xE6, 0xE5, 0xA1, 0x7E, 0xBD, 0x1A, 0xEA } },
	  "GUID_MONITOR_POWER_ON", 4U, 1U, NULL },
	/* GUID_CONSOLE_DISPLAY_STATE -> PowerMonitorOn (1) */
	{ { 0x6FE69556U, 0x704AU, 0x47A0U, { 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47 } },
	  "GUID_CONSOLE_DISPLAY_STATE", 4U, 1U, NULL },
	/* GUID_SESSION_DISPLAY_STATUS -> PowerMonitorOn (1) */
	{ { 0x2B84C20EU, 0xAD23U, 0x4DDFU, { 0x93, 0xDB, 0x05, 0xFF, 0xBD, 0x7E, 0xFC, 0xA5 } },
	  "GUID_SESSION_DISPLAY_STATUS", 4U, 1U, NULL },
	/* GUID_SESSION_USER_PRESENCE -> PowerUserPresent (0) */
	{ { 0x3C0F4548U, 0xC03FU, 0x4C4DU, { 0xB9, 0xF2, 0x23, 0x7E, 0xDE, 0x68, 0x63, 0x76 } },
	  "GUID_SESSION_USER_PRESENCE", 4U, 0U, NULL },
	/* GUID_GLOBAL_USER_PRESENCE -> PowerUserPresent (0) */
	{ { 0x786E8A1DU, 0xB427U, 0x4344U, { 0x92, 0x07, 0x09, 0xE7, 0x0B, 0xDC, 0xBE, 0xA9 } },
	  "GUID_GLOBAL_USER_PRESENCE", 4U, 0U, NULL },
	/* GUID_LIDSWITCH_STATE_CHANGE -> 1 (open) */
	{ { 0xBA3E0F4DU, 0xB817U, 0x4094U, { 0xA2, 0xD1, 0xD5, 0x63, 0x79, 0xE6, 0xA0, 0xF3 } },
	  "GUID_LIDSWITCH_STATE_CHANGE", 4U, 1U, NULL },
	/* GUID_POWER_SAVING_STATUS -> 0 (off) */
	{ { 0xE00958C0U, 0xC213U, 0x4ACEU, { 0xAC, 0x77, 0xFE, 0xCC, 0xED, 0x2E, 0xEE, 0xA5 } },
	  "GUID_POWER_SAVING_STATUS", 4U, 0U, NULL },
	/* GUID_ENERGY_SAVER_STATUS -> ENERGY_SAVER_OFF (0) */
	{ { 0x550E8400U, 0xE29BU, 0x41D4U, { 0xA7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00 } },
	  "GUID_ENERGY_SAVER_STATUS", 4U, 0U, NULL },
	/* GUID_SYSTEM_AWAYMODE -> 0 */
	{ { 0x98A7F580U, 0x01F7U, 0x48AAU, { 0x9C, 0x0F, 0x44, 0x35, 0x2C, 0x29, 0xE5, 0xC0 } },
	  "GUID_SYSTEM_AWAYMODE", 4U, 0U, NULL },
	/* GUID_ALLOW_AWAYMODE -> 0 */
	{ { 0x25DFA149U, 0x5DD1U, 0x4736U, { 0xB5, 0xAB, 0xE8, 0xA3, 0x7B, 0x5B, 0x81, 0x87 } },
	  "GUID_ALLOW_AWAYMODE", 4U, 0U, NULL },
	/* GUID_ALLOW_STANDBY_STATES -> 1 */
	{ { 0xABFC2519U, 0x3608U, 0x4C2AU, { 0x94, 0xEA, 0x17, 0x1B, 0x0E, 0xD5, 0x46, 0xAB } },
	  "GUID_ALLOW_STANDBY_STATES", 4U, 1U, NULL },
	/* GUID_ALLOW_SYSTEM_REQUIRED -> 1 */
	{ { 0xA4B195F5U, 0x8225U, 0x47D8U, { 0x80, 0x12, 0x9D, 0x41, 0x36, 0x97, 0x86, 0xE2 } },
	  "GUID_ALLOW_SYSTEM_REQUIRED", 4U, 1U, NULL },
	/* GUID_ALLOW_DISPLAY_REQUIRED -> 1 */
	{ { 0xA9CEB8DAU, 0xCD46U, 0x44FBU, { 0xA9, 0x8B, 0x02, 0xAF, 0x69, 0xDE, 0x46, 0x23 } },
	  "GUID_ALLOW_DISPLAY_REQUIRED", 4U, 1U, NULL },
	/* GUID_IDLE_BACKGROUND_TASK -> 0 */
	{ { 0x515C31D8U, 0xF734U, 0x163DU, { 0xA0, 0xFD, 0x11, 0xA0, 0x8C, 0x91, 0xE8, 0xF1 } },
	  "GUID_IDLE_BACKGROUND_TASK", 4U, 0U, NULL },
	/* GUID_POWERSCHEME_PERSONALITY -> GUID_TYPICAL_POWER_SAVINGS */
	{ { 0x245D8541U, 0x3943U, 0x4422U, { 0xB0, 0x25, 0x13, 0xA7, 0x84, 0xF6, 0x79, 0xB7 } },
	  "GUID_POWERSCHEME_PERSONALITY", 16U, 0U, &gb_guid_typical_power_savings },
	/* GUID_ACTIVE_POWERSCHEME -> GUID_TYPICAL_POWER_SAVINGS */
	{ { 0x31F9F286U, 0x5084U, 0x42FEU, { 0xB7, 0x20, 0x2B, 0x02, 0x64, 0x99, 0x37, 0x63 } },
	  "GUID_ACTIVE_POWERSCHEME", 16U, 0U, &gb_guid_typical_power_savings },
	/* GUID_EXECUTION_REQUIRED_REQUEST_TIMEOUT -> -1 (never deactivated) */
	{ { 0x3166BC41U, 0x7E98U, 0x4E03U, { 0xB3, 0x4E, 0xEC, 0x0F, 0x5F, 0x2B, 0x21, 0x8E } },
	  "GUID_EXECUTION_REQUIRED_REQUEST_TIMEOUT", 4U, 0xFFFFFFFFU, NULL },
	/* GUID_STANDBY_TIMEOUT -> 0 */
	{ { 0x29F6C1DBU, 0x86DAU, 0x48C5U, { 0x9F, 0xDB, 0xF2, 0xB6, 0x7B, 0x1F, 0x44, 0xDA } },
	  "GUID_STANDBY_TIMEOUT", 4U, 0U, NULL },
	/* GUID_VIDEO_POWERDOWN_TIMEOUT -> 0 */
	{ { 0x3C0BC021U, 0xC8A8U, 0x4E07U, { 0xA9, 0x73, 0x6B, 0x14, 0xCB, 0xCB, 0x2B, 0x7E } },
	  "GUID_VIDEO_POWERDOWN_TIMEOUT", 4U, 0U, NULL },
	/* GUID_DEEP_SLEEP_ENABLED -> 0 */
	{ { 0xD502F7EEU, 0x1DC7U, 0x4EFDU, { 0xA5, 0x5D, 0xF0, 0x4B, 0x6F, 0x5C, 0x05, 0x45 } },
	  "GUID_DEEP_SLEEP_ENABLED", 4U, 0U, NULL },
	/* GUID_MIXED_REALITY_MODE -> 0 */
	{ { 0x1E626B4EU, 0xCF04U, 0x4F8DU, { 0x9C, 0xC7, 0xC9, 0x7C, 0x5B, 0x0F, 0x23, 0x91 } },
	  "GUID_MIXED_REALITY_MODE", 4U, 0U, NULL },
	/* GUID_SPR_ACTIVE_SESSION_CHANGE -> 1 */
	{ { 0x0E24CE38U, 0xC393U, 0x4742U, { 0xBD, 0xB1, 0x74, 0x4F, 0x4B, 0x9E, 0xE0, 0x8E } },
	  "GUID_SPR_ACTIVE_SESSION_CHANGE", 4U, 1U, NULL },
	/* GUID_POWERBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SHUTDOWN (6) */
	{ { 0x7648EFA3U, 0xDD9CU, 0x4E3EU, { 0xB5, 0x66, 0x50, 0xF9, 0x29, 0x38, 0x62, 0x80 } },
	  "GUID_POWERBUTTON_ACTION", 4U, 6U, NULL },
	/* GUID_SLEEPBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0x96996BC0U, 0xAD50U, 0x47ECU, { 0x92, 0x3B, 0x6F, 0x41, 0x87, 0x4D, 0xD9, 0xEB } },
	  "GUID_SLEEPBUTTON_ACTION", 4U, 2U, NULL },
	/* GUID_USERINTERFACEBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0xA7066653U, 0x8D6CU, 0x40A8U, { 0x91, 0x0E, 0xA1, 0xF5, 0x4B, 0x84, 0xC7, 0xE5 } },
	  "GUID_USERINTERFACEBUTTON_ACTION", 4U, 2U, NULL },
	/* GUID_LIDCLOSE_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0x5CA83367U, 0x6E45U, 0x459FU, { 0xA2, 0x7B, 0x47, 0x6B, 0x1D, 0x01, 0xC9, 0x36 } },
	  "GUID_LIDCLOSE_ACTION", 4U, 2U, NULL },
	/* GUID_LIDOPEN_POWERSTATE -> 1 (turn on display) */
	{ { 0x99FF10E7U, 0x23B1U, 0x4C07U, { 0xA9, 0xD1, 0x5C, 0x32, 0x06, 0xD7, 0x41, 0xB4 } },
	  "GUID_LIDOPEN_POWERSTATE", 4U, 1U, NULL },
};

static u64 NTAPI gb_po_cb_trampoline(u64 a1, u64 a2)
{
	struct gb_po_cb_call *c = (struct gb_po_cb_call *)(uintptr_t)a1;

	(void)a2;
	return gb_win64_call4(c->cb_fn,
			      (u64)(uintptr_t)c->guid,
			      (u64)(uintptr_t)c->val,
			      (u64)c->len,
			      (u64)(uintptr_t)c->ctx);
}

static void gb_po_setting_init_run(void *arg)
{
	struct gb_po_setting_reg *reg = arg;
	struct gb_driver_activity *act = xchg(&reg->init_activity, NULL);
	struct gb_driver_scope scope;
	NTSTATUS init_st = STATUS_SUCCESS;
	const char *name;
	PVOID cb_fn;

	if (!act)
		return;
	if (gb_ke_is_unloading() || READ_ONCE(reg->cancelled)) {
		gb_driver_activity_put(act);
		return;
	}
	if (gb_driver_activity_enter(&scope, act)) {
		struct gb_po_cb_call call;
		GUID guid_copy = reg->guid;
		u8 val_copy[16];

		name = reg->name ? reg->name : "unknown";
		cb_fn = reg->cb_fn;
		memcpy(val_copy, reg->init_val, sizeof(val_copy));
		call.cb_fn = cb_fn;
		call.guid = &guid_copy;
		call.val = val_copy;
		call.len = reg->init_len;
		call.ctx = reg->ctx;

		WRITE_ONCE(reg->running_task, current);
		init_st = (NTSTATUS)gb_win64_call2_catch((void *)gb_po_cb_trampoline,
							 (u64)(uintptr_t)&call, 0);
		WRITE_ONCE(reg->running_task, NULL);
		gb_driver_scope_leave(&scope);

		if (unlikely(gb_trace_session || gb_trace_nt))
			pr_info("glassbone[po]: PoSetting init cb name=%s cb=%px -> 0x%08x\n",
				name, cb_fn, (u32)init_st);
	}
	if (READ_ONCE(reg->free_deferred))
		kfree(reg);
}

static void gb_po_setting_init_work_fn(struct work_struct *w)
{
	gb_on_system_worker(gb_po_setting_init_run, container_of(w, struct gb_po_setting_reg, init_work));
}

void gb_po_setting_exit(void)
{
	struct gb_po_setting_reg *reg, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_splice_init(&gb_po_setting_regs, &dead);
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);

	list_for_each_entry_safe(reg, tmp, &dead, list) {
		struct gb_driver_activity *act;

		list_del(&reg->list);
		WRITE_ONCE(reg->cancelled, true);
		cancel_work_sync(&reg->init_work);
		act = xchg(&reg->init_activity, NULL);
		if (act)
			gb_driver_activity_put(act);
		kfree(reg);
	}
}

static NTSTATUS NTAPI nt_PoRegisterPowerSettingCallback(PDEVICE_OBJECT dev, PVOID setting_guid,
							PVOID cb_fn, PVOID ctx, PVOID *handle)
{
	struct gb_po_setting_reg *reg;
	const struct gb_po_setting_def *def = NULL;
	const GUID *g = (const GUID *)setting_guid;
	unsigned long flags;
	size_t i;
	bool queued = false;

	(void)dev;
	if (!setting_guid || !cb_fn)
		return STATUS_INVALID_PARAMETER;

	reg = kzalloc(sizeof(*reg), GFP_KERNEL);
	if (!reg)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_WORK(&reg->init_work, gb_po_setting_init_work_fn);
	reg->guid = *g;
	reg->cb_fn = cb_fn;
	reg->ctx = ctx;

	for (i = 0; i < ARRAY_SIZE(gb_po_setting_defs); i++) {
		if (memcmp(&gb_po_setting_defs[i].guid, g, sizeof(GUID)) == 0) {
			def = &gb_po_setting_defs[i];
			break;
		}
	}
	if (def) {
		reg->name = def->name;
		reg->init_len = def->len;
		if (def->guid_val)
			memcpy(reg->init_val, def->guid_val, sizeof(GUID));
		else
			memcpy(reg->init_val, &def->u32_val, sizeof(u32));
	}

	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_add_tail(&reg->list, &gb_po_setting_regs);
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);

	if (handle)
		*handle = reg;

	if (def && gb_work_wq) {
		struct gb_driver_activity *act;

		act = gb_driver_activity_get(__builtin_return_address(0), cb_fn);
		if (act) {
			reg->init_activity = act;
			if (queue_work(gb_work_wq, &reg->init_work)) {
				queued = true;
			} else {
				act = xchg(&reg->init_activity, NULL);
				if (act)
					gb_driver_activity_put(act);
			}
		}
	}

	if (unlikely(gb_trace_session || gb_trace_nt))
		pr_info("glassbone[po]: PoRegisterPowerSettingCallback comm=%s guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x name=%s cb=%px queued=%d\n",
			current->comm, g->Data1, g->Data2, g->Data3,
			g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
			g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
			def ? def->name : "unknown", cb_fn, queued ? 1 : 0);

	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PoUnregisterPowerSettingCallback(PVOID handle)
{
	struct gb_po_setting_reg *reg, *tmp, *victim = NULL;
	struct gb_driver_activity *act;
	unsigned long flags;

	if (!handle)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_for_each_entry_safe(reg, tmp, &gb_po_setting_regs, list) {
		if (reg == (struct gb_po_setting_reg *)handle) {
			list_del(&reg->list);
			victim = reg;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);
	if (!victim)
		return STATUS_SUCCESS;

	WRITE_ONCE(victim->cancelled, true);
	if (READ_ONCE(victim->running_task) == current) {
		WRITE_ONCE(victim->free_deferred, true);
		return STATUS_SUCCESS;
	}
	cancel_work_sync(&victim->init_work);
	act = xchg(&victim->init_activity, NULL);
	if (act)
		gb_driver_activity_put(act);
	kfree(victim);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_WmiTraceMessage(ULONGLONG logger, ULONG flags, PVOID guid, USHORT num, ...)
{
	(void)logger;
	(void)flags;
	(void)guid;
	(void)num;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_WmiTraceMessageVa(ULONGLONG logger, ULONG flags, PVOID guid, USHORT num,
					   __builtin_ms_va_list ap)
{
	(void)logger;
	(void)flags;
	(void)guid;
	(void)num;
	(void)ap;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoWMIOpenBlock(GUID *guid, ULONG access, PVOID *data_blk)
{
	(void)guid;
	(void)access;
	if (data_blk)
		*data_blk = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_IoWMIQueryAllData(PVOID data_blk, PULONG buf_sz, PVOID buf)
{
	(void)data_blk;
	(void)buf;
	if (buf_sz)
		*buf_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_IoWMIQuerySingleInstance(PVOID data_blk, PUNICODE_STRING inst,
						  PULONG buf_sz, PVOID buf)
{
	(void)data_blk;
	(void)inst;
	(void)buf;
	if (buf_sz)
		*buf_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static PVOID NTAPI nt_KeRegisterBoundCallback(PVOID cb)
{
	return cb ? cb : (PVOID)(uintptr_t)1;
}

static NTSTATUS NTAPI nt_KeDeregisterBoundCallback(PVOID h)
{
	(void)h;
	return STATUS_SUCCESS;
}

void gb_notify_forget(struct gb_loaded_driver *drv)
{
	struct gb_ob_callback_reg *ob, *ob_next;
	struct gb_notify_entry *n, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry_safe(n, next, &gb_notifies, list) {
		if (n->owner != drv)
			continue;
		list_del(&n->list);
		kfree(n);
	}
	list_for_each_entry_safe(ob, ob_next, &gb_ob_callbacks, list) {
		if (ob->owner != drv)
			continue;
		list_del(&ob->list);
		kfree(ob->ops);
		kfree(ob);
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);
	/* One of them may be running, and the driver's code goes next. */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);
}

void gb_excb_forget(struct gb_loaded_driver *drv)
{
	struct gb_ex_callback_obj *cb, *cb_next;
	struct gb_ex_callback_reg *r, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry_safe(cb, cb_next, &gb_excb_objs, list) {
		list_for_each_entry_safe(r, next, &cb->regs, list) {
			if (drv && r->owner != drv)
				continue;
			list_del(&r->list);
			kfree(r);
		}
		if (!drv) {
			list_del(&cb->list);
			kfree(cb);
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);
}

void gb_callbacks_exit(void)
{
	gb_excb_forget(NULL);
}

static const struct nt_export_entry exports[] = {
	{ "PsSetCreateProcessNotifyRoutine", (void *)nt_PsSetCreateProcessNotifyRoutine },
	{ "PsSetCreateProcessNotifyRoutineEx", (void *)nt_PsSetCreateProcessNotifyRoutineEx },
	{ "PsSetCreateProcessNotifyRoutineEx2", (void *)nt_PsSetCreateProcessNotifyRoutineEx2 },
	{ "PsSetCreateThreadNotifyRoutine", (void *)nt_PsSetCreateThreadNotifyRoutine },
	{ "PsSetCreateThreadNotifyRoutineEx", (void *)nt_PsSetCreateThreadNotifyRoutineEx },
	{ "PsRemoveCreateThreadNotifyRoutine", (void *)nt_PsRemoveCreateThreadNotifyRoutine },
	{ "PsSetLoadImageNotifyRoutine", (void *)nt_PsSetLoadImageNotifyRoutine },
	{ "PsSetLoadImageNotifyRoutineEx", (void *)nt_PsSetLoadImageNotifyRoutineEx },
	{ "PsRemoveLoadImageNotifyRoutine", (void *)nt_PsRemoveLoadImageNotifyRoutine },
	{ "ObRegisterCallbacks", (void *)nt_ObRegisterCallbacks },
	{ "ObUnRegisterCallbacks", (void *)nt_ObUnRegisterCallbacks },
	{ "IoRegisterShutdownNotification", (void *)nt_IoRegisterShutdownNotification },
	{ "IoUnregisterShutdownNotification", (void *)nt_IoUnregisterShutdownNotification },
	{ "ExCreateCallback", (void *)nt_ExCreateCallback },
	{ "ExRegisterCallback", (void *)nt_ExRegisterCallback },
	{ "ExUnregisterCallback", (void *)nt_ExUnregisterCallback },
	{ "ExNotifyCallback", (void *)nt_ExNotifyCallback },
	{ "IoWMIRegistrationControl", (void *)nt_IoWMIRegistrationControl },
	{ "IoWMIWriteEvent", (void *)nt_IoWMIWriteEvent },
	{ "IoWMIDeviceObjectToProviderId", (void *)nt_IoWMIDeviceObjectToProviderId },
	{ "PoCallDriver", (void *)nt_PoCallDriver },
	{ "PoStartNextPowerIrp", (void *)nt_PoStartNextPowerIrp },
	{ "PoSetPowerState", (void *)nt_PoSetPowerState },
	{ "PoDisableSleepStates", (void *)nt_PoDisableSleepStates },
	{ "PoReenableSleepStates", (void *)nt_PoReenableSleepStates },
	{ "KeRegisterBugCheckCallback", (void *)nt_KeRegisterBugCheckCallback },
	{ "KeRegisterBugCheckReasonCallback", (void *)nt_KeRegisterBugCheckReasonCallback },
	{ "KeDeregisterBugCheckReasonCallback", (void *)nt_KeDeregisterBugCheckReasonCallback },
	{ "KeRegisterNmiCallback", (void *)nt_KeRegisterNmiCallback },
	{ "KeDeregisterNmiCallback", (void *)nt_KeDeregisterNmiCallback },
	{ "PoSetSystemState", (void *)nt_PoSetSystemState },
	{ "PoGetSystemWake", (void *)nt_PoGetSystemWake },
	{ "PoSetSystemWake", (void *)nt_PoSetSystemWake },
	{ "KeRegisterProcessorChangeCallback", (void *)nt_KeRegisterProcessorChangeCallback },
	{ "KeDeregisterProcessorChangeCallback", (void *)nt_KeDeregisterProcessorChangeCallback },
	{ "PoRegisterPowerSettingCallback", (void *)nt_PoRegisterPowerSettingCallback },
	{ "PoUnregisterPowerSettingCallback", (void *)nt_PoUnregisterPowerSettingCallback },
	{ "WmiTraceMessage", (void *)nt_WmiTraceMessage },
	{ "WmiTraceMessageVa", (void *)nt_WmiTraceMessageVa },
	{ "IoWMIOpenBlock", (void *)nt_IoWMIOpenBlock },
	{ "IoWMIQueryAllData", (void *)nt_IoWMIQueryAllData },
	{ "IoWMIQuerySingleInstance", (void *)nt_IoWMIQuerySingleInstance },
	{ "KeRegisterBoundCallback", (void *)nt_KeRegisterBoundCallback },
	{ "KeDeregisterBoundCallback", (void *)nt_KeDeregisterBoundCallback },
	{ "IoRegisterLastChanceShutdownNotification", (void *)nt_IoRegisterShutdownNotification },
};

const struct gb_export_table gb_callbacks_export_table = GB_EXPORT_TABLE(exports);
