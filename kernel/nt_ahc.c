// SPDX-License-Identifier: GPL-2.0-only
/*
 * The application compatibility cache: NtApphelpCacheControl.
 *
 * Windows keeps the cache in a driver of its own, ahcache.sys, and the kernel only passes requests on
 * to it. So does this one, to the original driver. It looks programs up in the compatibility database
 * and maps the table of "quirks" into a process: whether a changed behaviour applies to a program or
 * an app package. No app from a package starts without that answer.
 */
#include <linux/slab.h>
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_services.h"

#define AHC_DEVICE            "\\Device\\ahcache"
#define AHC_ACCESS            0xC0000000U /* GENERIC_READ | GENERIC_WRITE */
#define AHC_CLASSES           12U
#define AHC_HWID_QUERY        9U /* answered by the kernel itself, from the driver database */
#define AHC_IOCTL(class)      (0x00220003U | (class) << 2) /* METHOD_NEITHER: the caller's own memory */
#define AHC_SERVICE_DATA_SIZE 0x188U

struct ahc_request {
	struct gb_driver_request request;
	PVOID file;
	PDEVICE_OBJECT device;
	PIRP irp;
};

static void ahc_request_release(struct gb_driver_request *request)
{
	struct ahc_request *r = container_of(request, struct ahc_request, request);

	if (r->irp)
		gb_nt_free_irp(r->irp);
	gb_host_release_request(&request->owner);
	gb_ob_dereference(r->file);
	kfree(r);
}

/* NtApphelpCacheControl(AHC_SERVICE_CLASS Class, PVOID ServiceData) */
NTSTATUS gb_svc_NtApphelpCacheControl(const u64 *a)
{
	const u32 class = (u32)a[0];
	struct ahc_request *r;
	PIO_STACK_LOCATION sl;
	bool completed;
	NTSTATUS st;

	if (class >= AHC_CLASSES)
		return STATUS_INVALID_PARAMETER;
	if (class == AHC_HWID_QUERY)
		return STATUS_NOT_IMPLEMENTED;
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_nt_open_device(AHC_DEVICE, AHC_ACCESS, &r->file, &r->device);
	if (!NT_SUCCESS(st)) {
		kfree(r);
		return st;
	}
	refcount_set(&r->request.refs, 1);
	r->request.release = ahc_request_release;
	if (!gb_host_claim_request(r->device, &r->request.owner)) {
		st = STATUS_NO_SUCH_DEVICE;
		goto out;
	}
	r->irp = gb_nt_alloc_irp(r->device->StackSize);
	if (!r->irp) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	r->irp->RequestorMode = UserMode;
	r->irp->Tail.OriginalFileObject = r->file;
	sl = r->irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = IRP_MJ_DEVICE_CONTROL;
	sl->FileObject = r->file;
	sl->Parameters.DeviceIoControl.IoControlCode = AHC_IOCTL(class);
	sl->Parameters.DeviceIoControl.InputBufferLength = AHC_SERVICE_DATA_SIZE;
	sl->Parameters.DeviceIoControl.Type3InputBuffer = (PVOID)(uintptr_t)a[1];
	st = gb_driver_request_wait(&r->request, r->device, r->irp, &completed);
out:
	gb_driver_request_put(&r->request);
	return st;
}
