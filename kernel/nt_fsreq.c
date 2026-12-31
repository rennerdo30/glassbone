// SPDX-License-Identifier: GPL-2.0-only
/*
 * What the kernel itself wants from the file system of a driver: a request about a file, and the locks of a file around work
 * with its pages.
 *
 * A file system takes its locks before the lock of a page. So whoever begins with the pages, like a section that is made or the
 * late writer, asks the file system for its locks first. There are two ways to ask: the callbacks of
 * FsRtlRegisterFileSystemFilterCallbacks, and those in the table for fast calls. A file system with neither has its locks in the
 * header of the file, where we can take them ourselves.
 */
#include "nt_exports_internal.h"
#include "nt_ex_lock.h"
#include "nt_fsrtl.h"

#define FIRST_OPERATION            0xFFU /* FS_FILTER_ACQUIRE_FOR_SECTION_SYNCHRONIZATION; from there they count down */
#define SYNC_TYPE_CREATE_SECTION   1U
#define MOD_WRITE_TOP_LEVEL_IRP    ((PIRP)3UL) /* what file systems expect from the late writer for mapped files */
#define CACHE_TOP_LEVEL_IRP        ((PIRP)2UL)
#define STATUS_FILTER_HAS_DONE_IT  ((NTSTATUS)0x00000126L) /* STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY */

/* FS_FILTER_CALLBACK_DATA */
struct filter_data {
	u32 size;
	u8 operation, reserved[3];
	PDEVICE_OBJECT device;
	PVOID file;
	union {
		struct {
			u32 sync_type, protection;
			PVOID output;
			u32 flags, attributes;
		} section;
		struct {
			s64 *end;
			PVOID *resource;
		} writer;
		PVOID to_release;
		PVOID others[5];
	};
};

/* FAST_IO_DISPATCH */
struct fast_calls {
	u32 size;
	PVOID before[10];
	PVOID acquire_for_section, release_for_section;
	PVOID detach, query_network_open_info;
	PVOID acquire_for_writer;
	PVOID pages[8];
	PVOID query_open;
	PVOID release_for_writer;
	PVOID acquire_for_flush, release_for_flush;
};
static_assert(sizeof(struct fast_calls) == 0xE0);

/* ---- Requests ---- */

struct ask_job {
	PVOID file;
	const struct gb_fs_request *what;
	u64 bytes;
	NTSTATUS st;
};

static void ask_now(void *arg)
{
	struct ask_job *job = arg;
	const struct gb_fs_request *what = job->what;
	PDEVICE_OBJECT device = gb_file_open_device(job->file);
	PIO_STACK_LOCATION sl;
	PIRP irp;

	if (!device) {
		job->st = STATUS_NO_SUCH_DEVICE;
		return;
	}
	irp = gb_nt_alloc_irp(device->StackSize);
	if (!irp) {
		job->st = STATUS_INSUFFICIENT_RESOURCES;
		return;
	}
	irp->RequestorMode = KernelMode;
	irp->Flags = what->flags;
	irp->MdlAddress = what->mdl;
	irp->AssociatedIrp.SystemBuffer = what->buffer;
	irp->UserBuffer = what->mdl ? NULL : what->buffer;
	irp->Tail.OriginalFileObject = job->file;
	irp->Tail.Thread = gb_ps_current_thread();
	sl = irp->Tail.CurrentStackLocation - 1;
	*sl = what->sl;
	sl->FileObject = job->file;
	job->st = gb_nt_call_driver_and_wait(device, irp);
	job->bytes = irp->IoStatus.Information;
	irp->MdlAddress = NULL;
	gb_nt_free_irp(irp);
}

NTSTATUS gb_fs_ask(PVOID file, const struct gb_fs_request *what, u64 *bytes)
{
	struct ask_job job = { .file = file, .what = what, .st = STATUS_UNSUCCESSFUL };

	gb_on_worker(ask_now, &job);
	if (bytes)
		*bytes = job.bytes;
	return job.st;
}

/* ---- The locks of a file ---- */

static u64 call_out(PVOID routine, u64 a, u64 b, u64 c, u64 d)
{
	struct gb_driver_scope scope;
	u64 result;

	if (!gb_driver_callback_enter(&scope, routine))
		return (u32)STATUS_DEVICE_REMOVED;
	result = gb_win64_call4(routine, a, b, c, d);
	gb_driver_scope_leave(&scope);
	return result;
}

static void prepare(struct filter_data *data, struct gb_fs_hold *h, bool release)
{
	*data = (struct filter_data){
		.size = sizeof(*data),
		.operation = FIRST_OPERATION - 2 * h->purpose - release,
		.device = h->device,
		.file = h->file,
	};
	if (h->purpose == GB_FS_SECTION && !release) {
		data->section.sync_type = SYNC_TYPE_CREATE_SECTION;
		data->section.protection = (u32)h->argument;
	} else if (h->purpose == GB_FS_LATE_WRITER && release) {
		data->to_release = h->resource;
	} else if (h->purpose == GB_FS_LATE_WRITER) {
		data->writer.end = &h->argument;
		data->writer.resource = &h->resource;
	}
}

/* What to call before and after */
static const PVOID *filter_of(const struct gb_fs_hold *h, bool release)
{
	const struct gb_fs_filter_callbacks *filter = h->device->DriverObject->DriverExtension->FsFilterCallbacks;

	if (!filter)
		return NULL;
	switch (h->purpose) {
	case GB_FS_SECTION:
		return release ? filter->release_for_section : filter->acquire_for_section;
	case GB_FS_LATE_WRITER:
		return release ? filter->release_for_writer : filter->acquire_for_writer;
	case GB_FS_FLUSH:
		return release ? filter->release_for_flush : filter->acquire_for_flush;
	}
	return NULL;
}

/* True: nobody else has to be asked. */
static bool ask_filter(struct gb_fs_hold *h, bool release, NTSTATUS *st)
{
	const PVOID *pair = filter_of(h, release);
	struct filter_data data;
	PVOID context = NULL;

	if (!pair || !pair[0])
		return false;
	prepare(&data, h, release);
	*st = (NTSTATUS)call_out(pair[0], (uintptr_t)&data, (uintptr_t)&context, 0, 0);
	if (context && pair[1])
		call_out(pair[1], (uintptr_t)&data, (u32)*st, (uintptr_t)context, 0);
	if (*st == STATUS_FILTER_HAS_DONE_IT) {
		*st = STATUS_SUCCESS;
		return true;
	}
	return !release && !NT_SUCCESS(*st);
}

static const struct fast_calls *fast_calls_of(const struct gb_fs_hold *h)
{
	const struct fast_calls *fast = h->device->DriverObject->FastIoDispatch;

	return fast && fast->size >= sizeof(*fast) ? fast : NULL;
}

/* False: the table has nothing for this. */
static bool ask_fast(struct gb_fs_hold *h, bool release, NTSTATUS *st)
{
	const struct fast_calls *fast = fast_calls_of(h);
	const u64 file = (uintptr_t)h->file, device = (uintptr_t)h->device;
	PVOID routine = NULL;

	*st = STATUS_SUCCESS;
	if (!fast)
		return false;
	switch (h->purpose) {
	case GB_FS_SECTION:
		routine = release ? fast->release_for_section : fast->acquire_for_section;
		if (routine)
			call_out(routine, file, 0, 0, 0);
		break;
	case GB_FS_FLUSH:
		routine = release ? fast->release_for_flush : fast->acquire_for_flush;
		if (routine)
			*st = (NTSTATUS)call_out(routine, file, device, 0, 0);
		break;
	case GB_FS_LATE_WRITER:
		routine = release ? fast->release_for_writer : fast->acquire_for_writer;
		if (routine && release)
			*st = (NTSTATUS)call_out(routine, file, (uintptr_t)h->resource, device, 0);
		else if (routine)
			*st = (NTSTATUS)call_out(routine, file, (uintptr_t)&h->argument, (uintptr_t)&h->resource, device);
		break;
	}
	return routine && *st != STATUS_INVALID_DEVICE_REQUEST;
}

static void take_locks_in_header(struct gb_fs_hold *h)
{
	const struct gb_fcb_header *header = ((const FILE_OBJECT *)h->file)->fs_context;

	if (!header)
		return;
	h->locks[0] = header->resource;
	h->locks[1] = header->paging_resource;
	if (h->purpose == GB_FS_LATE_WRITER && h->locks[1])
		h->locks[0] = NULL;
	gb_ex_resource_take(h->locks[0], h->purpose == GB_FS_SECTION);
	gb_ex_resource_take(h->locks[1], false);
}

/* The caller is on a worker. */
bool gb_fs_acquire(struct gb_fs_hold *h, PVOID file, enum gb_fs_purpose purpose, s64 argument)
{
	PETHREAD me = gb_ps_current_thread();
	NTSTATUS st;

	*h = (struct gb_fs_hold){
		.file = file,
		.purpose = purpose,
		.argument = argument,
		.device = gb_file_open_device(file),
		.top_level_irp = gb_ps_top_level_irp(me),
	};
	if (!h->device)
		return false;
	if (!h->top_level_irp) /* else the file system itself has begun this */
		gb_ps_set_top_level_irp(me, purpose == GB_FS_LATE_WRITER ? MOD_WRITE_TOP_LEVEL_IRP : CACHE_TOP_LEVEL_IRP);
	if (!ask_filter(h, false, &st) && !ask_fast(h, false, &st)) {
		take_locks_in_header(h);
		st = STATUS_SUCCESS;
	}
	if (!NT_SUCCESS(st))
		gb_ps_set_top_level_irp(me, h->top_level_irp);
	return NT_SUCCESS(st);
}

void gb_fs_release(struct gb_fs_hold *h)
{
	NTSTATUS st;

	if (h->locks[0] || h->locks[1]) {
		gb_ex_resource_release(h->locks[1]);
		gb_ex_resource_release(h->locks[0]);
	} else if (!ask_filter(h, true, &st)) {
		ask_fast(h, true, &st);
	}
	gb_ps_set_top_level_irp(gb_ps_current_thread(), h->top_level_irp);
}
