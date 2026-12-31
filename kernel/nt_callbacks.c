// SPDX-License-Identifier: GPL-2.0-only
/*
 * Notifications: processes, images, objects, callbacks, power, shutdown, WMI.
 */
#include "nt_wmi_data.h"
#include "nt_exports_internal.h"
#include "nt_power_settings.h"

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

	ent->owner = gb_driver_of_routine(routine);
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

	entry->owner = gb_driver_of_routine(reg->OperationRegistration->PreOperation ?
						    (void *)reg->OperationRegistration->PreOperation :
						    (void *)reg->OperationRegistration->PostOperation);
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

	reg->owner = gb_driver_of_routine(fn);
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
	return gb_wmi_register(dev_obj, action);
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
	PVOID                       cb_fn;
	PVOID                       ctx;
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

static DEFINE_SPINLOCK(gb_po_setting_lock);

static LIST_HEAD(gb_po_setting_regs);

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
	u8 value[GB_POWER_GUID_LEN];
	u32 size;

	if (!act)
		return;
	if (gb_ke_is_unloading() || READ_ONCE(reg->cancelled)) {
		gb_driver_activity_put(act);
		return;
	}
	/* A setting that this computer has not has nothing to tell. */
	if (!NT_SUCCESS(gb_power_setting_now((const u8 *)&reg->guid, value, &size))) {
		gb_driver_activity_put(act);
	} else if (gb_driver_activity_enter(&scope, act)) {
		GUID guid = reg->guid;
		struct gb_po_cb_call call = { .cb_fn = reg->cb_fn, .guid = &guid, .val = value, .len = size, .ctx = reg->ctx };

		WRITE_ONCE(reg->running_task, current);
		(void)gb_win64_call2_catch((void *)gb_po_cb_trampoline, (u64)(uintptr_t)&call, 0);
		WRITE_ONCE(reg->running_task, NULL);
		gb_driver_scope_leave(&scope);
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
	unsigned long flags;

	(void)dev;
	if (!setting_guid || !cb_fn)
		return STATUS_INVALID_PARAMETER;

	reg = kzalloc(sizeof(*reg), GFP_KERNEL);
	if (!reg)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_WORK(&reg->init_work, gb_po_setting_init_work_fn);
	reg->guid = *(const GUID *)setting_guid;
	reg->cb_fn = cb_fn;
	reg->ctx = ctx;

	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_add_tail(&reg->list, &gb_po_setting_regs);
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);

	if (handle)
		*handle = reg;

	if (gb_work_wq) {
		struct gb_driver_activity *act;

		act = gb_driver_activity_get(__builtin_return_address(0), cb_fn);
		if (act) {
			reg->init_activity = act;
			if (!queue_work(gb_work_wq, &reg->init_work)) {
				act = xchg(&reg->init_activity, NULL);
				if (act)
					gb_driver_activity_put(act);
			}
		}
	}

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

static NTSTATUS NTAPI nt_IoWMIOpenBlock(GUID *guid, ULONG access, PVOID *block)
{
	const NTSTATUS st = gb_wmi_open_block(guid, access, block);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoWMIOpenBlock(%pUl, %x) -> 0x%08x\n", guid, access, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_IoWMIQueryAllData(PVOID block, PULONG bytes, PVOID out)
{
	return gb_wmi_query_block(block, NULL, out, bytes);
}

static NTSTATUS NTAPI nt_IoWMIQuerySingleInstance(PVOID block, PUNICODE_STRING instance, PULONG bytes, PVOID out)
{
	return gb_wmi_query_block(block, instance, out, bytes);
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
