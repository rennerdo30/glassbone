// SPDX-License-Identifier: GPL-2.0-only
/*
 * Power of devices: a driver asks here for its device to be switched on or off, and for being woken up by it. The request goes to all
 * drivers of the device, from the top. Linux switches the real hardware, so this is about what drivers do with each other.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_exports.h"
#include "nt_exports_internal.h"
#include "nt_ob.h"

#define STATUS_INVALID_PARAMETER_2 ((NTSTATUS)0xC00000F0L)
#define DEVICE_POWER_STATE 1U /* POWER_STATE_TYPE */

typedef void (NTAPI *PREQUEST_POWER_COMPLETE)(PDEVICE_OBJECT device, UCHAR minor, ULONG state, PVOID context, PIO_STATUS_BLOCK iosb);

struct power_request {
	struct work_struct work;
	PDEVICE_OBJECT device, top; /* with a reference */
	PIRP irp;
	UCHAR minor;
	ULONG state;
	PREQUEST_POWER_COMPLETE done;
	PVOID context;
};

static NTSTATUS NTAPI request_done(PDEVICE_OBJECT nobody, PIRP irp, PVOID context)
{
	struct power_request *r = context;

	(void)nobody;
	if (r->done)
		gb_win64_call6(r->done, (uintptr_t)r->device, r->minor, r->state, (uintptr_t)r->context, (uintptr_t)&irp->IoStatus, 0);
	gb_nt_free_irp(irp);
	gb_ob_dereference(r->top);
	gb_ob_dereference(r->device);
	kfree(r);
	return (NTSTATUS)0xC0000016L; /* STATUS_MORE_PROCESSING_REQUIRED: it is gone */
}

static void send_request(struct work_struct *work)
{
	struct power_request *r = container_of(work, struct power_request, work);

	gb_nt_call_driver(r->top, r->irp);
}

/* The driver may hold locks and may not sleep. It hears the end from its function, never from here. */
static NTSTATUS NTAPI nt_PoRequestPowerIrp(PDEVICE_OBJECT device, UCHAR minor, ULONG state, PREQUEST_POWER_COMPLETE done, PVOID context,
					   PIRP *out_irp)
{
	struct power_request *r;
	PIO_STACK_LOCATION sl;

	if (minor != IRP_MN_WAIT_WAKE && minor != IRP_MN_SET_POWER && minor != IRP_MN_QUERY_POWER)
		return STATUS_INVALID_PARAMETER_2;
	r = kzalloc(sizeof(*r), GFP_ATOMIC);
	if (!r)
		return STATUS_INSUFFICIENT_RESOURCES;
	r->top = device;
	while (r->top->AttachedDevice)
		r->top = r->top->AttachedDevice;
	r->irp = gb_nt_alloc_irp((CCHAR)(r->top->StackSize + 1));
	if (!r->irp) {
		kfree(r);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	r->device = device;
	r->minor = minor;
	r->state = state;
	r->done = done;
	r->context = context;
	gb_ob_reference(r->top);
	gb_ob_reference(r->device);

	r->irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	sl = r->irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = IRP_MJ_POWER;
	sl->MinorFunction = minor;
	if (minor == IRP_MN_WAIT_WAKE) {
		sl->Parameters.Others.Arg1 = (PVOID)(uintptr_t)state; /* the deepest sleep to wake from */
	} else {
		sl->Parameters.Others.Arg2 = (PVOID)(uintptr_t)DEVICE_POWER_STATE;
		sl->Parameters.Others.Arg3 = (PVOID)(uintptr_t)state;
	}
	sl->CompletionRoutine = (PVOID)request_done;
	sl->Context = r;
	sl->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	if (out_irp)
		*out_irp = r->irp;
	INIT_WORK(&r->work, send_request);
	queue_work(system_unbound_wq, &r->work);
	return STATUS_PENDING;
}

static NTSTATUS NTAPI nt_PoCallDriver(PDEVICE_OBJECT device, PIRP irp)
{
	return nt_IofCallDriver(device, irp);
}

/* Since Windows Vista the next one comes without it. */
static void NTAPI nt_PoStartNextPowerIrp(PIRP irp)
{
	(void)irp;
}

/* Returns the state before. Nobody else keeps it. */
static ULONG NTAPI nt_PoSetPowerState(PDEVICE_OBJECT device, ULONG type, ULONG state)
{
	(void)device;
	(void)type;
	return state;
}

/* Programs are not put to sleep while they wait for a device, because they are never put to sleep here. */
static NTSTATUS NTAPI nt_KeepAliveCount(PFILE_OBJECT file, PEPROCESS process)
{
	return file && process ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* Which devices are switched off in the standby with a running system, which Linux does in its own way */
static void NTAPI nt_PoDirectedDripsSetDeviceFlags(PDEVICE_OBJECT device, ULONG flags)
{
	(void)device;
	(void)flags;
}

static const struct nt_export_entry exports[] = {
	{ "PoRequestPowerIrp", (void *)nt_PoRequestPowerIrp },
	{ "PoCallDriver", (void *)nt_PoCallDriver },
	{ "PoStartNextPowerIrp", (void *)nt_PoStartNextPowerIrp },
	{ "PoSetPowerState", (void *)nt_PoSetPowerState },
	{ "IoIncrementKeepAliveCount", (void *)nt_KeepAliveCount },
	{ "IoDecrementKeepAliveCount", (void *)nt_KeepAliveCount },
	{ "PoDirectedDripsSetDeviceFlags", (void *)nt_PoDirectedDripsSetDeviceFlags },
};

const struct gb_export_table gb_power_irp_export_table = GB_EXPORT_TABLE(exports);
