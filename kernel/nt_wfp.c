// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\WFP, \Device\WfpAle, \Device\NXTIPSEC and \Device\IPSECDOSP. The Base Filtering Engine, the service behind the Windows firewall,
 * sends its filters to the first one.
 *
 * The engine that keeps and applies them is Windows' own: NETIO.SYS, with fwpkclnt.sys for the drivers that want to see
 * the traffic themselves. On Windows tcpip.sys has the device and hands each request to a function of these two. This
 * file does that part, because the network is Linux' here.
 *
 * The second device knows the tokens and the properties of connections, by numbers that the engine's events carry. The
 * third one has the keys of IPsec, the fourth one protects a gateway for it. Linux does not get any keys from here:
 * there are none, and none can be added.
 *
 * Not done: the triggers of VPN connections, and asking the engine about connections (nt_afd.c).
 */
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/slab.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_wfp.h"
#include "pe_loader.h"

#define ENGINE_IMAGE  "NETIO.SYS"
#define CLIENT_IMAGE  "fwpkclnt.sys"
#define FILE_DEVICE_NETWORK 0x12U
#define DEVICE_SECURE_OPEN  0x100U

/* What a function of the drivers takes: the buffer, one length, where to put how much it has written, the request */
enum form {
	WITH_INPUT_LENGTH,
	WITH_OUTPUT_LENGTH,
	INPUT_ONLY,         /* nothing but the buffer and its length */
	CODE_FIRST,         /* the code, then as WITH_INPUT_LENGTH */
	CODE_FIRST_ONLY,    /* the code, the buffer and its length */
};

static const struct request {
	u32 code;
	enum form form;
	const char *image, *function;
} requests[] = {
	{ 0x128004, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdAddIndex" },
	{ 0x128008, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdDeleteIndex" },
	{ 0x128018, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdBatchUpdate" },
	{ 0x128028, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdAddCache" },
	{ 0x12802c, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdDeleteCache" },
	{ 0x128030, WITH_OUTPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdCommitTransaction" },
	{ 0x128034, WITH_INPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdAbortTransaction" },
	{ 0x128038, WITH_OUTPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdQueryLayerStatistics" },
	{ 0x12803c, WITH_OUTPUT_LENGTH, ENGINE_IMAGE, "IoctlKfdResetState" },
	{ 0x128088, INPUT_ONLY, ENGINE_IMAGE, "IoctlEnableAuditMode" },
	{ 0x124048, CODE_FIRST_ONLY, ENGINE_IMAGE, "IoctlKfdSetBfeEngineSd" },
	{ 0x12404c, CODE_FIRST_ONLY, ENGINE_IMAGE, "IoctlKfdSetBfeEngineSd" },
	{ 0x124050, CODE_FIRST_ONLY, ENGINE_IMAGE, "IoctlKfdSetBfeEngineSd" },
	{ 0x124044, CODE_FIRST, CLIENT_IMAGE, "FwppDispatchDevCtl0" },
	{ 0x12801c, CODE_FIRST, CLIENT_IMAGE, "FwppDispatchDevCtl0" },
	{ 0x128020, CODE_FIRST, CLIENT_IMAGE, "FwppDispatchDevCtl0" },
	{ 0x128040, CODE_FIRST, CLIENT_IMAGE, "FwppDispatchDevCtl0" },
	{ 0x128084, CODE_FIRST, CLIENT_IMAGE, "FwppDispatchDevCtl0" },
};

#define RESET_ENGINE 0x12803cU
#define STATUS_NOTHING_THERE ((NTSTATUS)0xC0000225L) /* STATUS_NOT_FOUND */

enum which {
	ENGINE,
	CONNECTIONS,
	IPSEC,
	IPSEC_GATEWAY,
	DEVICES
};

static const struct {
	const char *name, *link;
} names[DEVICES] = {
	[ENGINE] = { "\\Device\\WFP", "\\DosDevices\\WFPDev" },
	[CONNECTIONS] = { "\\Device\\WfpAle", "\\DosDevices\\WfpAle" },
	[IPSEC] = { "\\Device\\NXTIPSEC", "\\DosDevices\\NXTIPSECDevice" },
	[IPSEC_GATEWAY] = { "\\Device\\IPSECDOSP", "\\DosDevices\\IPSECDOSPDevice" },
};

static DEFINE_MUTEX(wfp_lock);
static PDRIVER_OBJECT wfp_driver;
static PDEVICE_OBJECT wfp_devices[DEVICES];

static void *function_of(const char *image, const char *name)
{
	PVOID base = NULL;
	u32 size = 0;

	return gb_host_find_loaded_image(image, &base, &size, NULL) ? gb_pe_find_export(base, size, name) : NULL;
}

/* The engine has been emptied for this service already. */
static bool reset_before(void)
{
	void *count = function_of(CLIENT_IMAGE, "FwppBfeStateGetResetCount0");

	return count && (u32)gb_win64_call1(count, 0) == 1;
}

static NTSTATUS hand_over(const struct request *r, void *buffer, u32 in, u32 out, u64 *info, PIRP irp)
{
	void *fn = function_of(r->image, r->function);

	if (!fn)
		return STATUS_NOT_SUPPORTED;
	switch (r->form) {
	case WITH_INPUT_LENGTH:
	case WITH_OUTPUT_LENGTH:
		return (NTSTATUS)gb_win64_call4(fn, (u64)(uintptr_t)buffer, r->form == WITH_INPUT_LENGTH ? in : out,
						(u64)(uintptr_t)info, (u64)(uintptr_t)irp);
	case INPUT_ONLY:
		return (NTSTATUS)gb_win64_call2(fn, (u64)(uintptr_t)buffer, in);
	case CODE_FIRST:
		return (NTSTATUS)gb_win64_call6(fn, r->code, (u64)(uintptr_t)buffer, in, (u64)(uintptr_t)info,
						(u64)(uintptr_t)irp, 0);
	case CODE_FIRST_ONLY:
		return (NTSTATUS)gb_win64_call3(fn, r->code, (u64)(uintptr_t)buffer, in);
	}
	return STATUS_INVALID_PARAMETER;
}

static NTSTATUS answer(PIRP irp, NTSTATUS st)
{
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, 0);
	return st;
}

static NTSTATUS ask_engine(u32 code, u32 in, u32 out, PIRP irp)
{
	size_t i;

	irp->IoStatus.Information = out;
	for (i = 0; i < ARRAY_SIZE(requests); i++)
		if (requests[i].code == code)
			break;
	if (i == ARRAY_SIZE(requests))
		return STATUS_INVALID_PARAMETER;
	if (code == RESET_ENGINE && reset_before())
		return STATUS_SUCCESS;
	return hand_over(&requests[i], irp->AssociatedIrp.SystemBuffer, in, out, (u64 *)&irp->IoStatus.Information, irp);
}

#define TOKEN_BY_NUMBER      0x124008U
#define CONNECTION_BY_NUMBER 0x124018U
#define SET_QUEUES           0x124020U
#define SET_AUDIT            0x128014U

/* Settings for the time when connections are checked. Until then they have no effect. */
static u32 packet_queues; /* whether packets wait for their check in queues, by direction */
static u16 audit_what;    /* which decisions go to the security log */

static NTSTATUS ask_connections(u32 code, u32 in, PIRP irp)
{
	const void *asked = irp->AssociatedIrp.SystemBuffer;

	switch (code) {
	case TOKEN_BY_NUMBER:
	case CONNECTION_BY_NUMBER: /* nobody has got a number yet */
		return in < sizeof(u64) ? STATUS_BUFFER_TOO_SMALL : STATUS_NOTHING_THERE;
	case SET_QUEUES:
		if (in < sizeof(packet_queues))
			return STATUS_BUFFER_TOO_SMALL;
		WRITE_ONCE(packet_queues, *(const u32 *)asked);
		return STATUS_SUCCESS;
	case SET_AUDIT:
		if (in < sizeof(audit_what))
			return STATUS_BUFFER_TOO_SMALL;
		WRITE_ONCE(audit_what, *(const u16 *)asked);
		return STATUS_SUCCESS;
	default:
		return STATUS_NOT_SUPPORTED;
	}
}

#define IPSEC_STATISTICS       0x124014U
#define IPSEC_STATISTICS_BYTES 0xD0U

/* Counts of packets, keys and errors */
static NTSTATUS ask_ipsec(u32 code, u32 out, PIRP irp)
{
	if (code != IPSEC_STATISTICS)
		return STATUS_NOT_SUPPORTED;
	if (out < IPSEC_STATISTICS_BYTES)
		return STATUS_BUFFER_TOO_SMALL;
	memset(irp->AssociatedIrp.SystemBuffer, 0, IPSEC_STATISTICS_BYTES);
	irp->IoStatus.Information = IPSEC_STATISTICS_BYTES;
	return STATUS_SUCCESS;
}

static enum which which(const DEVICE_OBJECT *device)
{
	size_t d = 0;

	while (d < DEVICES && READ_ONCE(wfp_devices[d]) != device)
		d++;
	return d;
}

static NTSTATUS NTAPI wfp_control(PDEVICE_OBJECT device, PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const u32 code = sl->Parameters.DeviceIoControl.IoControlCode;
	const u32 in = sl->Parameters.DeviceIoControl.InputBufferLength, out = sl->Parameters.DeviceIoControl.OutputBufferLength;
	NTSTATUS st;

	irp->IoStatus.Information = 0;
	switch (which(device)) {
	case ENGINE:
		st = ask_engine(code, in, out, irp);
		break;
	case CONNECTIONS:
		st = ask_connections(code, in, irp);
		break;
	case IPSEC:
		st = ask_ipsec(code, out, irp);
		break;
	default:
		st = STATUS_NOT_SUPPORTED;
	}
	if (st == STATUS_PENDING) /* the driver ends it */
		return st;
	if (!NT_SUCCESS(st))
		irp->IoStatus.Information = 0;
	if (unlikely(gb_trace_session))
		pr_info("glassbone[wfp]: %06x of %u in=%u out=%u -> %08x, %llu bytes\n", code,
			which(device), in, out, (u32)st, (u64)irp->IoStatus.Information);
	return answer(irp, st);
}

static NTSTATUS NTAPI wfp_open_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	irp->IoStatus.Information = 0;
	return answer(irp, STATUS_SUCCESS);
}

static NTSTATUS NTAPI wfp_refuse(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	irp->IoStatus.Information = 0;
	return answer(irp, STATUS_INVALID_DEVICE_REQUEST);
}

static bool make_driver(void)
{
	size_t i;

	wfp_driver = kzalloc(sizeof(*wfp_driver), GFP_KERNEL);
	if (!wfp_driver)
		return false;
	wfp_driver->Type = 4;
	wfp_driver->Size = sizeof(*wfp_driver);
	for (i = 0; i < ARRAY_SIZE(wfp_driver->MajorFunction); i++)
		wfp_driver->MajorFunction[i] = (PVOID)wfp_refuse;
	wfp_driver->MajorFunction[IRP_MJ_CREATE] = (PVOID)wfp_open_close;
	wfp_driver->MajorFunction[IRP_MJ_CLEANUP] = (PVOID)wfp_open_close;
	wfp_driver->MajorFunction[IRP_MJ_CLOSE] = (PVOID)wfp_open_close;
	wfp_driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PVOID)wfp_control;
	return true;
}

static NTSTATUS make_device(enum which d)
{
	WCHAR wide[GLASSBONE_MAX_NAME];
	UNICODE_STRING us = { .Buffer = wide };
	const int n = gb_ascii_to_utf16(names[d].name, wide, ARRAY_SIZE(wide));
	PDEVICE_OBJECT device;
	NTSTATUS st;

	us.Length = (USHORT)(n * sizeof(WCHAR));
	us.MaximumLength = us.Length + sizeof(WCHAR);
	st = gb_host_register_device(wfp_driver, 0, &us, FILE_DEVICE_NETWORK, DEVICE_SECURE_OPEN, 0, &device);
	if (!NT_SUCCESS(st))
		return st;
	WRITE_ONCE(wfp_devices[d], device);
	device->Flags &= ~DO_DEVICE_INITIALIZING;
	return gb_host_register_symlink(names[d].link, names[d].name);
}

static void remove_devices(void)
{
	size_t d;

	for (d = 0; d < DEVICES; d++) {
		if (!wfp_devices[d])
			continue;
		gb_host_unregister_symlink(names[d].link);
		gb_host_unregister_device(wfp_devices[d]);
		wfp_devices[d] = NULL;
	}
	kfree(wfp_driver);
	wfp_driver = NULL;
}

void gb_wfp_start(void)
{
	void *tell = function_of(ENGINE_IMAGE, "SetWfpDeviceObject");
	NTSTATUS st = STATUS_SUCCESS;
	size_t d;

	mutex_lock(&wfp_lock);
	if (!tell || wfp_driver || !make_driver())
		goto out;
	for (d = 0; d < DEVICES && NT_SUCCESS(st); d++)
		st = make_device(d);
	if (NT_SUCCESS(st))
		st = (NTSTATUS)gb_win64_call1(tell, (u64)(uintptr_t)wfp_devices[ENGINE]);
	if (!NT_SUCCESS(st)) {
		pr_warn("glassbone: no devices for the filter engine: %08x\n", (u32)st);
		remove_devices();
	}
out:
	mutex_unlock(&wfp_lock);
}

void gb_wfp_stop(void)
{
	mutex_lock(&wfp_lock);
	remove_devices();
	mutex_unlock(&wfp_lock);
}
