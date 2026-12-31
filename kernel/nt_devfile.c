// SPDX-License-Identifier: GPL-2.0-only
/*
 * The requests of programs to the devices of loaded drivers. A file on such a device is an ordinary File object
 * (nt_file.c), so a driver can take it by its handle, find its completion port and hear when its last handle is
 * closed. A driver may keep a request for as long as it likes: lsass leaves one with ksecdd until the kernel wants
 * something from it.
 *
 * Not done: the security descriptor of a device, and the requests of a thread go on when it ends.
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
#include "nt_exports_internal.h"
#include "nt_file.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_volume.h"
#include "nt_caller.h"

#define FIRST_ERROR        0xC0000000U /* of an NTSTATUS */
#define LARGEST_BUFFER     SZ_32M
#define STATUS_REPARSE     ((NTSTATUS)0x00000104L)
#define MOST_REPARSES      32U /* of one name */
#define CODE_OF(q)         ((q)->sl.Parameters.DeviceIoControl.IoControlCode)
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
	bool answer_is_copied; /* the driver answers in @system */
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

	if ((u32)st >= FIRST_ERROR || !bytes || !io->answer_is_copied)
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

void gb_devfile_drop(const struct gb_device_question *q)
{
	kfree(q->extra);
	if (q->other_file) {
		gb_nt_device_file_cleanup(q->other_file);
		gb_ob_dereference(q->other_file);
	}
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
	gb_devfile_drop(&io->q);
	if (io->thread)
		gb_ps_dereference(io->thread);
	gb_ob_dereference(io->file);
	gb_ob_dereference(io->device);
	gb_host_release_request(&request->owner);
	kfree(io);
}

/* Buffered: the driver gets a copy of the input, with room for more. */
static NTSTATUS give_copy(struct device_io *io, u32 room)
{
	const struct gb_device_question *q = &io->q;

	if (!room)
		return STATUS_SUCCESS;
	io->system = kvzalloc(room, GFP_KERNEL);
	if (!io->system)
		return STATUS_INSUFFICIENT_RESOURCES;
	io->irp->AssociatedIrp.SystemBuffer = io->system;
	if (q->copied_in) {
		memcpy(io->system, q->copied_in, q->in_len);
		return STATUS_SUCCESS;
	}
	return q->in_len && copy_from_user(io->system, u64_to_user_ptr(q->in), q->in_len) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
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

/* Neither: the driver works in the caller's memory itself. It believes the address, so an address of the kernel must not get there. */
static NTSTATUS give_address(struct device_io *io, u64 buffer, u32 bytes)
{
	io->irp->UserBuffer = (PVOID)(uintptr_t)buffer;
	return access_ok(u64_to_user_ptr(buffer), bytes) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS give_by_code(struct device_io *io, PIO_STACK_LOCATION sl)
{
	const struct gb_device_question *q = &io->q;
	const u32 method = METHOD_OF(CODE_OF(q));
	NTSTATUS st;

	io->irp->UserBuffer = (PVOID)(uintptr_t)q->out;
	if (method == METHOD_NEITHER) { /* such a driver checks the addresses, it knows which ones it needs */
		sl->Parameters.DeviceIoControl.Type3InputBuffer = (PVOID)(uintptr_t)q->in;
		return STATUS_SUCCESS;
	}
	io->answer_is_copied = method == METHOD_BUFFERED;
	st = give_copy(io, io->answer_is_copied ? max(q->in_len, q->out_len) : q->in_len);
	if (NT_SUCCESS(st) && !io->answer_is_copied)
		st = give_pages(io, q->out, q->out_len, method != METHOD_IN_DIRECT);
	return st;
}

/* Such a request has input or an answer, not both. */
static NTSTATUS give_by_device(struct device_io *io)
{
	const struct gb_device_question *q = &io->q;
	const bool answers = q->out_len;
	const u32 bytes = answers ? q->out_len : q->in_len;
	const u64 buffer = answers ? q->out : q->in;

	io->irp->UserBuffer = (PVOID)(uintptr_t)buffer;
	if (io->device->Flags & DO_DIRECT_IO)
		return give_pages(io, buffer, bytes, answers);
	if (!(io->device->Flags & DO_BUFFERED_IO))
		return give_address(io, buffer, bytes);
	io->answer_is_copied = answers;
	return give_copy(io, bytes);
}

static NTSTATUS prepare(struct device_io *io, PIO_STACK_LOCATION sl)
{
	switch (io->q.buffers) {
	case GB_BUFFERS_BY_DEVICE:
		return give_by_device(io);
	case GB_BUFFERS_BY_CODE:
		return give_by_code(io, sl);
	case GB_BUFFERS_COPIED:
		io->answer_is_copied = true;
		return give_copy(io, max(io->q.in_len, io->q.out_len));
	}
	return STATUS_INVALID_PARAMETER;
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

static NTSTATUS send_irp(PDEVICE_OBJECT device, PVOID file, const struct gb_device_question *q, struct gb_device_request *asker,
			 u64 *info)
{
	const u8 major = q->sl.MajorFunction;
	struct device_io *io;
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	*info = 0;
	io = q->in_len > LARGEST_BUFFER || q->out_len > LARGEST_BUFFER ? NULL : kzalloc(sizeof(*io), GFP_KERNEL);
	if (!io) {
		gb_devfile_drop(q);
		return q->in_len > LARGEST_BUFFER || q->out_len > LARGEST_BUFFER ? STATUS_INVALID_PARAMETER : STATUS_INSUFFICIENT_RESOURCES;
	}
	refcount_set(&io->request.refs, 1);
	io->request.release = device_io_release;
	io->q = *q;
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
	io->irp->Flags = q->flags;
	sl = io->irp->Tail.CurrentStackLocation - 1;
	*sl = q->sl;
	sl->FileObject = file;
	st = prepare(io, sl);
	if (NT_SUCCESS(st))
		st = major == IRP_MJ_CREATE ? send_create(io, info) : send_request(io, asker, info);
out:
	gb_driver_request_put(&io->request);
	return st;
}

NTSTATUS gb_devfile_ask(PVOID file, const struct gb_device_question *q, struct gb_device_request *r, u64 *info)
{
	PDEVICE_OBJECT device = gb_file_open_device(file), top = device ? gb_host_reference_stack(device, false) : NULL;
	NTSTATUS st;

	*info = 0;
	if (!top) {
		gb_devfile_drop(q);
		return STATUS_NO_SUCH_DEVICE;
	}
	st = send_irp(top, file, q, r, info);
	gb_ob_dereference(top);
	return st;
}

NTSTATUS gb_devfile_control(PVOID file, ACCESS_MASK granted, const struct gb_device_question *q,
			    struct gb_device_request *r, u64 *info)
{
	PDEVICE_OBJECT device = gb_file_open_device(file);
	IO_STATUS_BLOCK iosb;

	*info = 0;
	if (!gb_caller_is_kernel() && (((ACCESS_OF(CODE_OF(q)) & WANTS_READ) && !(granted & FILE_MAY_READ)) ||
				       ((ACCESS_OF(CODE_OF(q)) & WANTS_WRITE) && !(granted & FILE_MAY_WRITE))))
		return STATUS_ACCESS_DENIED;
	/* The driver's fast path gets the program's own buffers and may decline. */
	if (device && gb_host_fast_control(device, file, q, &iosb)) {
		*info = iosb.Information;
		return iosb.Status;
	}
	return gb_devfile_ask(file, q, r, info);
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

/* A name like \??\X: or \??\X:\file */
static bool has_drive_letter(const char *name)
{
	static const char *const folders[] = { "\\??\\", "\\DosDevices\\", "\\Global??\\" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(folders); i++)
		if (!strncasecmp(name, folders[i], strlen(folders[i])))
			return name[strlen(folders[i])] && name[strlen(folders[i]) + 1] == ':';
	return false;
}

bool gb_devfile_is_storage(const char *name, u32 *disk, char *letter)
{
	const struct gb_volume *volume;
	PDEVICE_OBJECT device;
	const char *rest;
	size_t behind;
	char *full;

	*letter = 0;
	if (has_drive_letter(name)) /* nt_file.c knows those */
		return false;
	full = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!full || !NT_SUCCESS(gb_ob_find_device(name, full, PATH_MAX, &device, &behind))) {
		kfree(full);
		return false;
	}
	if (device) {
		if (!full[behind])
			*letter = gb_volume_letter(device);
		if (!full[behind] && !*letter && gb_disk_number_of(device, disk))
			behind = SIZE_MAX;
		gb_ob_dereference(device);
	} else {
		volume = gb_volume_of_path(full, &rest);
		if (volume && !*rest)
			*letter = volume->letter;
	}
	kfree(full);
	return *letter || behind == SIZE_MAX;
}

/* The top of the devices that the name leads to. @full: the name without links, and @rest what of it is for the driver */
static PDEVICE_OBJECT find_top(const char *name, char *full, const char **rest)
{
	PDEVICE_OBJECT device = gb_host_find_device(name, full, PATH_MAX, rest), top;

	if (!device) {
		*rest = "";
		return strscpy(full, name, PATH_MAX) < 0 ? NULL : gb_dev_iface_lookup_device(name);
	}
	top = gb_volume_is_ours(device) ? NULL : gb_host_reference_stack(device, false); /* those files are for nt_file.c */
	gb_ob_dereference(device);
	return top;
}

/* STATUS_REPARSE: the driver has put another name into the File object. */
static NTSTATUS open_once(const struct gb_device_open *o, char *full, PVOID *file, u64 *info)
{
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_CREATE,
		.sl.Flags = o->of_folder ? SL_OPEN_TARGET_DIRECTORY : 0,
		.flags = IRP_CREATE_OPERATION | IRP_SYNCHRONOUS_API | IRP_DEFER_IO_COMPLETION,
		.buffers = GB_BUFFERS_COPIED,
		.in = o->extras,
		.in_len = o->extras ? o->extras_len : 0,
	};
	const char *rest = o->name;
	IO_STATUS_BLOCK iosb;
	PDEVICE_OBJECT top;
	NTSTATUS st;

	if (o->root) {
		top = gb_file_open_device(o->root);
		top = top ? gb_host_reference_stack(top, false) : NULL;
	} else {
		top = find_top(o->name, full, &rest);
	}
	if (o->on_device)
		*o->on_device = top;
	if (!top)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	st = gb_file_new_device(top, o, full, rest, file);
	if (NT_SUCCESS(st)) {
		if (o->by_driver) {
			st = gb_zw_file_request(top, *file, &iosb, IRP_MJ_CREATE);
			*info = iosb.Information;
		} else {
			gb_file_prepare_create(*file, &q.sl);
			q.sl.Parameters.Create.EaLength = q.in_len;
			st = send_irp(top, *file, &q, NULL, info);
		}
		if (NT_SUCCESS(st) && st != STATUS_REPARSE) {
			gb_file_device_opened(*file);
		} else if (st != STATUS_REPARSE) {
			gb_ob_dereference(*file);
			*file = NULL;
		}
	}
	gb_ob_dereference(top);
	return st;
}

NTSTATUS gb_devfile_open(const struct gb_device_open *o, PVOID *file, u64 *info)
{
	struct gb_device_open now = *o;
	char *full, *next = NULL;
	const FILE_OBJECT *fo;
	unsigned int i;
	NTSTATUS st;

	*file = NULL;
	*info = 0;
	if (o->on_device)
		*o->on_device = false;
	if (!o->root && gb_volume_of_path(o->name, &now.name)) /* most files */
		return STATUS_OBJECT_NAME_NOT_FOUND;
	now.name = o->name;
	full = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!full)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < MOST_REPARSES; i++) {
		st = open_once(&now, full, file, info);
		if (st != STATUS_REPARSE)
			break;
		fo = *file;
		if (!next)
			next = kmalloc(PATH_MAX, GFP_KERNEL);
		st = !next ? STATUS_INSUFFICIENT_RESOURCES :
		     gb_name_from_wide(fo->file_name.Buffer, fo->file_name.Length / sizeof(WCHAR), next, PATH_MAX) < 0 ?
			     STATUS_OBJECT_NAME_INVALID : STATUS_OBJECT_NAME_NOT_FOUND;
		gb_ob_dereference(*file);
		*file = NULL;
		if (st != STATUS_OBJECT_NAME_NOT_FOUND)
			break;
		now.name = next;
		now.root = NULL;
	}
	kfree(next);
	kfree(full);
	return st;
}
