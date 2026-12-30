// SPDX-License-Identifier: GPL-2.0-only
/*
 * The requests of programs to the devices of loaded drivers. A file on such a device is an ordinary File object
 * (nt_file.c), so a driver can take it by its handle, find its completion port and hear when its last handle is
 * closed. A driver may keep a request for as long as it likes: lsass leaves one with ksecdd until the kernel wants
 * something from it.
 *
 * Not done: the security descriptor of a device, names behind the name of a device, and the requests of a thread go on
 * when it ends.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "driver_host.h"
#include "nt_abi.h"
#include "nt_devfile.h"
#include "nt_disk.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_volume.h"
#include "nt_caller.h"

#define FIRST_ERROR        0xC0000000U /* of an NTSTATUS */
#define LARGEST_BUFFER     SZ_32M
/* How a request passes its buffers: the lowest bits of its code */
#define METHOD_OF(code)    ((code) & 3U)
#define METHOD_BUFFERED    0U
#define METHOD_IN_DIRECT   1U
#define METHOD_NEITHER     3U
/* What the handle has to allow: bits 14 and 15 of the code */
#define ACCESS_OF(code)    (((code) >> 14) & 3U)
#define WANTS_READ         1U
#define WANTS_WRITE        2U
#define FILE_MAY_READ      1U
#define FILE_MAY_WRITE     2U

struct device_io {
	struct gb_driver_request request;
	struct gb_device_question q;
	u8 major;
	struct gb_device_request *asker; /* to be told of the end; NULL while the one who sent the request is there */
	struct list_head node;           /* in waiting, if there is an asker */
	bool canceled;
	PVOID file;
	PDEVICE_OBJECT device;
	PETHREAD thread;
	PIRP irp;
	void *system; /* copies of the buffers, where the driver does not work in the program's own */
	PMDL mdl;
};

/* Requests that a driver keeps */
static LIST_HEAD(waiting);
static DEFINE_SPINLOCK(waiting_lock);

/* Gives the driver's answer to the program. */
static NTSTATUS copy_back(const struct device_io *io, struct mm_struct *mm, NTSTATUS st, u64 info)
{
	const u32 bytes = (u32)min_t(u64, info, io->q.out_len);
	bool there;

	if ((u32)st >= FIRST_ERROR || !bytes || !io->system ||
	    (io->major != IRP_MJ_READ && (io->major != IRP_MJ_DEVICE_CONTROL || METHOD_OF(io->q.code) != METHOD_BUFFERED)))
		return st;
	there = mm == current->mm ? !copy_to_user(u64_to_user_ptr(io->q.out), io->system, bytes) :
				    gb_ps_write_memory(mm, io->q.out, io->system, bytes);
	return there ? st : STATUS_ACCESS_VIOLATION;
}

/* The driver has completed a request that it had kept. */
static void tell(struct device_io *io)
{
	struct gb_device_request *asker = io->asker;
	NTSTATUS st = io->irp->IoStatus.Status;
	u64 info = io->irp->IoStatus.Information;

	spin_lock(&waiting_lock);
	list_del(&io->node);
	spin_unlock(&waiting_lock);
	if (st == STATUS_PENDING) { /* the driver has gone without a word */
		st = STATUS_CANCELLED;
		info = 0;
	}
	st = copy_back(io, asker->mm, st, info);
	asker->done(asker, st, info);
}

static void device_io_release(struct gb_driver_request *request)
{
	struct device_io *io = container_of(request, struct device_io, request);

	if (io->asker)
		tell(io);
	if (request->abandoned_create) { /* it was opened after all, when nobody waited any more */
		gb_file_device_opened(io->file);
		gb_nt_device_file_cleanup(io->file);
	}
	kvfree(io->system);
	if (io->mdl)
		gb_nt_free_mdl(io->mdl);
	gb_nt_free_irp(io->irp);
	if (io->thread)
		gb_ps_dereference(io->thread);
	gb_ob_dereference(io->file);
	gb_ob_dereference(io->device);
	gb_host_release_request(&request->owner);
	kfree(io);
}

/* Buffered: the driver gets a copy. */
static NTSTATUS give_copy(struct device_io *io, u64 from, u32 bytes, u32 room)
{
	if (!room)
		return STATUS_SUCCESS;
	io->system = kvzalloc(room, GFP_KERNEL);
	if (!io->system)
		return STATUS_INSUFFICIENT_RESOURCES;
	io->irp->AssociatedIrp.SystemBuffer = io->system;
	return bytes && copy_from_user(io->system, u64_to_user_ptr(from), bytes) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* Direct: ksecdd encrypts in place, so what is in the buffer counts, too. */
static NTSTATUS give_pages(struct device_io *io, u64 buffer, u32 bytes, bool driver_writes)
{
	if (!bytes)
		return STATUS_SUCCESS;
	io->mdl = gb_nt_lock_buffer(buffer, bytes, driver_writes, io->irp->RequestorMode);
	io->irp->MdlAddress = io->mdl;
	return io->mdl ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS prepare(struct device_io *io, PIO_STACK_LOCATION sl)
{
	const struct gb_device_question *q = &io->q;
	const u32 method = METHOD_OF(q->code);
	NTSTATUS st = STATUS_SUCCESS;

	switch (io->major) {
	case IRP_MJ_CREATE:
		gb_file_prepare_create(io->file, sl);
		sl->Parameters.Create.EaLength = q->in_len;
		st = give_copy(io, q->in, q->in_len, q->in_len);
		break;
	case IRP_MJ_READ:
	case IRP_MJ_WRITE: {
		const bool write = io->major == IRP_MJ_WRITE;
		const u32 bytes = write ? q->in_len : q->out_len;

		sl->Parameters.ReadWrite.Length = bytes;
		sl->Parameters.ReadWrite.ByteOffset = q->position;
		io->irp->UserBuffer = (PVOID)(uintptr_t)(write ? q->in : q->out);
		if (io->device->Flags & DO_DIRECT_IO)
			st = give_pages(io, write ? q->in : q->out, bytes, !write);
		else if (io->device->Flags & DO_BUFFERED_IO)
			st = give_copy(io, q->in, write ? bytes : 0, bytes);
		break;
	}
	case IRP_MJ_DEVICE_CONTROL:
		sl->Parameters.DeviceIoControl.IoControlCode = q->code;
		sl->Parameters.DeviceIoControl.InputBufferLength = q->in_len;
		sl->Parameters.DeviceIoControl.OutputBufferLength = q->out_len;
		io->irp->UserBuffer = (PVOID)(uintptr_t)q->out;
		if (method == METHOD_NEITHER) { /* the driver looks at the program's memory itself */
			sl->Parameters.DeviceIoControl.Type3InputBuffer = (PVOID)(uintptr_t)q->in;
			break;
		}
		st = give_copy(io, q->in, q->in_len, method == METHOD_BUFFERED ? max(q->in_len, q->out_len) : q->in_len);
		if (NT_SUCCESS(st) && method != METHOD_BUFFERED)
			st = give_pages(io, q->out, q->out_len, method != METHOD_IN_DIRECT);
		break;
	}
	return st;
}

/* The caller stays until the file is open. */
static NTSTATUS send_create(struct device_io *io, u64 *info)
{
	bool completed;
	const NTSTATUS st = gb_driver_request_wait(&io->request, io->device, io->irp, &completed);

	if (completed)
		*info = io->irp->IoStatus.Information;
	return st;
}

static NTSTATUS send_request(struct device_io *io, struct gb_device_request *asker, u64 *info)
{
	const IO_STATUS_BLOCK *iosb = &io->irp->IoStatus;
	NTSTATUS st = gb_driver_request_send(&io->request, io->device, io->irp);

	if (st == STATUS_PENDING) {
		/* Whoever lets go of the request last tells of its end. The driver may have completed it already. */
		io->request.release_sleeps = true;
		spin_lock(&waiting_lock);
		io->asker = asker;
		list_add_tail(&io->node, &waiting);
		spin_unlock(&waiting_lock);
		return st;
	}
	if (NT_SUCCESS(st) && iosb->Status != STATUS_PENDING)
		st = iosb->Status;
	*info = iosb->Information;
	return copy_back(io, current->mm, st, *info);
}

static NTSTATUS send_irp(PDEVICE_OBJECT device, PVOID file, u8 major, const struct gb_device_question *q,
			 struct gb_device_request *asker, u64 *info)
{
	struct device_io *io;
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	*info = 0;
	if (q->in_len > LARGEST_BUFFER || q->out_len > LARGEST_BUFFER)
		return STATUS_INVALID_PARAMETER;
	io = kzalloc(sizeof(*io), GFP_KERNEL);
	if (!io)
		return STATUS_INSUFFICIENT_RESOURCES;
	refcount_set(&io->request.refs, 1);
	io->request.release = device_io_release;
	io->q = *q;
	io->major = major;
	gb_ob_reference(file);
	gb_ob_reference(device);
	io->file = file;
	io->device = device;
	io->thread = gb_ps_current_thread();
	if (io->thread && !gb_ps_reference(io->thread))
		io->thread = NULL;
	st = STATUS_NO_SUCH_DEVICE;
	if (!gb_host_claim_request(device, &io->request.owner))
		goto out;
	st = STATUS_INVALID_DEVICE_REQUEST;
	if (!device->DriverObject || !device->DriverObject->MajorFunction[major])
		goto out;
	st = STATUS_INSUFFICIENT_RESOURCES;
	io->irp = gb_nt_alloc_irp(device->StackSize);
	if (!io->irp)
		goto out;
	io->irp->RequestorMode = gb_caller_mode();
	io->irp->Tail.OriginalFileObject = file;
	io->irp->Tail.Thread = io->thread;
	sl = io->irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = major;
	sl->FileObject = file;
	st = prepare(io, sl);
	if (NT_SUCCESS(st))
		st = major == IRP_MJ_CREATE ? send_create(io, info) : send_request(io, asker, info);
out:
	gb_driver_request_put(&io->request);
	return st;
}

static NTSTATUS ask(PVOID file, u8 major, const struct gb_device_question *q, struct gb_device_request *r, u64 *info)
{
	PDEVICE_OBJECT device = gb_file_open_device(file), top = device ? gb_host_reference_stack(device, false) : NULL;
	NTSTATUS st;

	*info = 0;
	if (!top)
		return STATUS_NO_SUCH_DEVICE;
	st = send_irp(top, file, major, q, r, info);
	gb_ob_dereference(top);
	return st;
}

NTSTATUS gb_devfile_control(PVOID file, ACCESS_MASK granted, const struct gb_device_question *q,
			    struct gb_device_request *r, u64 *info)
{
	PDEVICE_OBJECT device = gb_file_open_device(file);
	IO_STATUS_BLOCK iosb;

	*info = 0;
	if (!gb_caller_is_kernel() && (((ACCESS_OF(q->code) & WANTS_READ) && !(granted & FILE_MAY_READ)) ||
				       ((ACCESS_OF(q->code) & WANTS_WRITE) && !(granted & FILE_MAY_WRITE))))
		return STATUS_ACCESS_DENIED;
	/* The driver's fast path gets the program's own buffers and may decline. */
	if (device && gb_host_fast_control(device, file, q, &iosb)) {
		*info = iosb.Information;
		return iosb.Status;
	}
	return ask(file, IRP_MJ_DEVICE_CONTROL, q, r, info);
}

NTSTATUS gb_devfile_transfer(PVOID file, ACCESS_MASK granted, bool write, const struct gb_device_question *q,
			     struct gb_device_request *r, u64 *info)
{
	*info = 0;
	if (!(granted & (write ? FILE_MAY_WRITE : FILE_MAY_READ)))
		return STATUS_ACCESS_DENIED;
	return ask(file, write ? IRP_MJ_WRITE : IRP_MJ_READ, q, r, info);
}

/* The next request to cancel, with a reference to it */
static struct device_io *next_to_cancel(PVOID file, bool (*match)(struct gb_device_request *r, void *arg), void *arg)
{
	struct device_io *io, *found = NULL;

	spin_lock(&waiting_lock);
	list_for_each_entry(io, &waiting, node) {
		if (io->file != file || io->canceled || !match(io->asker, arg))
			continue;
		io->canceled = true;
		if (!refcount_inc_not_zero(&io->request.refs)) /* it is over already */
			continue;
		found = io;
		break;
	}
	spin_unlock(&waiting_lock);
	return found;
}

unsigned int gb_devfile_cancel(PVOID file, bool (*match)(struct gb_device_request *r, void *arg), void *arg)
{
	struct device_io *io;
	unsigned int count = 0;

	while ((io = next_to_cancel(file, match, arg))) {
		gb_nt_cancel_irp(io->irp);
		gb_driver_request_put(&io->request);
		count++;
	}
	return count;
}

/* A driver's link is in the folder of the DOS devices, which has several names. */
static PDEVICE_OBJECT find_device(const char *name, const char **rest)
{
	static const char *const folders[] = { "\\??\\", "\\DosDevices\\", "\\Global??\\" };
	PDEVICE_OBJECT device;
	char other[GLASSBONE_MAX_NAME];
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(folders); i++)
		if (!strncasecmp(name, folders[i], strlen(folders[i])))
			break;
	if (i == ARRAY_SIZE(folders))
		return strncasecmp(name, "\\Device\\", 8) ? NULL : gb_host_reference_device_below(name, rest);
	name += strlen(folders[i]);
	if (!name[0] || name[1] == ':') /* a file on a drive */
		return NULL;
	for (j = 0, device = NULL; j < ARRAY_SIZE(folders) && !device; j++)
		if (snprintf(other, sizeof(other), "%s%s", folders[j], name) < (int)sizeof(other))
			device = gb_host_reference_device_below(other, rest);
	/* The rest as a part of the caller's text */
	if (device)
		*rest = name + strlen(name) - strlen(*rest);
	return device;
}

bool gb_devfile_is_storage(const char *name, u32 *disk, char *letter)
{
	const char *rest = "";
	PDEVICE_OBJECT device = find_device(name, &rest);
	bool found = false;

	*letter = 0;
	if (!device)
		return false;
	if (!*rest) {
		*letter = gb_volume_letter(device);
		found = *letter || gb_disk_number_of(device, disk);
	}
	gb_ob_dereference(device);
	return found;
}

NTSTATUS gb_devfile_open(const char *name, ACCESS_MASK access, ULONG share, ULONG options, ULONG disposition,
			 ULONG attributes, u64 extras, u32 extras_len, PVOID *file, u64 *info)
{
	const struct gb_device_question q = { .in = extras, .in_len = extras ? extras_len : 0 };
	const char *rest = "";
	PDEVICE_OBJECT device = find_device(name, &rest), top;
	NTSTATUS st;

	*file = NULL;
	if (!device)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (gb_volume_is_ours(device)) { /* nt_file.c opens it */
		gb_ob_dereference(device);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	top = gb_host_reference_stack(device, false);
	gb_ob_dereference(device);
	if (!top)
		return STATUS_NO_SUCH_DEVICE;
	st = gb_file_new_device(top, name, rest, access, share, options, disposition, attributes, file);
	if (NT_SUCCESS(st)) {
		st = send_irp(top, *file, IRP_MJ_CREATE, &q, NULL, info);
		if (NT_SUCCESS(st)) {
			gb_file_device_opened(*file);
		} else {
			gb_ob_dereference(*file);
			*file = NULL;
		}
	}
	gb_ob_dereference(top);
	return st;
}
