// SPDX-License-Identifier: GPL-2.0-only
/*
 * Device objects, requests, completion and remove locks.
 */
#include "nt_exports_internal.h"

struct gb_object_type_stub {
	u32  magic;
	char name[24];
};

static struct gb_object_type_stub gb_type_file_obj      = { 0x46494C45U, "File" };

static struct gb_object_type_stub gb_type_driver_obj    = { 0x44525652U, "Driver" };

static POBJECT_TYPE gb_io_driver_type    = &gb_type_driver_obj;

/* An expired wait drops the caller's reference, never the driver's. A late
 * completion has no pointers to the caller's buffers, status block or stack.
 */
static DEFINE_SPINLOCK(gb_request_lock);

static LIST_HEAD(gb_pending_requests);

static void gb_request_release_work(struct work_struct *work)
{
	struct gb_driver_request *request = container_of(work, struct gb_driver_request,
							 release_work);
	request->release(request);
}

void gb_driver_request_put(struct gb_driver_request *request)
{
	if (!refcount_dec_and_test(&request->refs))
		return;
	if (request->release_sleeps && gb_work_wq) {
		INIT_WORK(&request->release_work, gb_request_release_work);
		queue_work(gb_work_wq, &request->release_work);
		return;
	}
	if (request->abandoned_create) {
		NTSTATUS st = request->abandoned_create->IoStatus.Status;

		/* A successful late CREATE has no published handle. Run the
		 * matching cleanup at passive level, outside the completion
		 * callback and any host locks, while the driver is still pinned.
		 */
		if (NT_SUCCESS(st) && st != STATUS_PENDING && st != STATUS_TIMEOUT && gb_work_wq) {
			INIT_WORK(&request->release_work, gb_request_release_work);
			queue_work(gb_work_wq, &request->release_work);
			return;
		}
		request->abandoned_create = NULL;
	}
	request->release(request);
}

/* A driver may complete inline before returning STATUS_PENDING. A synchronous
 * rejection without IoCompleteRequest must release the very same reference.
 */
static void gb_request_finish(struct gb_driver_request *request)
{
	unsigned long flags;
	bool pending;

	spin_lock_irqsave(&gb_request_lock, flags);
	pending = !list_empty(&request->pending);
	if (pending)
		list_del_init(&request->pending);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	if (pending) {
		complete(&request->done);
		gb_driver_request_put(request);
	}
}

static NTSTATUS NTAPI gb_request_complete(PDEVICE_OBJECT device, PIRP irp, PVOID ctx)
{
	(void)device;
	(void)irp;
	gb_request_finish(ctx);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

NTSTATUS gb_driver_request_send(struct gb_driver_request *request, PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation - 1;
	unsigned long flags;
	NTSTATUS st;

	init_completion(&request->done);
	irp->IoStatus.Status = STATUS_PENDING;
	sl->CompletionRoutine = (PVOID)gb_request_complete;
	sl->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	sl->Context = request;
	refcount_inc(&request->refs);
	spin_lock_irqsave(&gb_request_lock, flags);
	list_add_tail(&request->pending, &gb_pending_requests);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	st = gb_nt_call_driver(device, irp);
	if (st != STATUS_PENDING)
		gb_request_finish(request);
	return st;
}

NTSTATUS gb_driver_request_wait(struct gb_driver_request *request, PDEVICE_OBJECT device,
				PIRP irp, bool *host_completed)
{
	bool create = irp->Tail.CurrentStackLocation[-1].MajorFunction == IRP_MJ_CREATE;
	NTSTATUS st = gb_driver_request_send(request, device, irp);
	long waited;

	if (host_completed) {
		waited = wait_for_completion_interruptible_timeout(&request->done,
								 msecs_to_jiffies(15000));
		*host_completed = waited > 0;
	} else {
		waited = wait_for_completion_timeout(&request->done, msecs_to_jiffies(5000));
	}
	if (waited <= 0 && create)
		request->abandoned_create = irp;
	if (waited < 0)
		return STATUS_CANCELLED;
	if (!waited)
		return (NTSTATUS)0xc00000b5L; /* STATUS_IO_TIMEOUT */
	if (NT_SUCCESS(st) && irp->IoStatus.Status != STATUS_PENDING)
		st = irp->IoStatus.Status;
	if (st == STATUS_TIMEOUT)
		return (NTSTATUS)0xc00000b5L;
	return st == STATUS_PENDING ? STATUS_INVALID_DEVICE_REQUEST : st;
}

/* All driver workers and images are gone at final module teardown. */
void gb_driver_requests_drain(void)
{
	struct gb_driver_request *request, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&gb_request_lock, flags);
	list_splice_init(&gb_pending_requests, &dead);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	list_for_each_entry_safe(request, tmp, &dead, pending) {
		list_del_init(&request->pending);
		request->abandoned_create = NULL;
		gb_driver_request_put(request);
	}
}

struct gb_zw_device_io {
	struct gb_driver_request request;
	PVOID file;
	PDEVICE_OBJECT device;
	PIRP irp;
	PMDL mdl;
	void *input, *output;
};

static NTSTATUS gb_zw_file_end(PVOID file, u8 major);

static void gb_zw_io_release(struct gb_driver_request *request)
{
	struct gb_zw_device_io *io = container_of(request, struct gb_zw_device_io, request);

	if (request->abandoned_create) {
		gb_file_device_opened(io->file);
		if (gb_file_begin_cleanup(io->file))
			gb_zw_file_end(io->file, IRP_MJ_CLEANUP);
	}
	if (io->mdl)
		nt_IoFreeMdl(io->mdl);
	kvfree(io->input);
	kvfree(io->output);
	gb_nt_free_irp(io->irp);
	gb_ob_dereference(io->file);
	gb_ob_dereference(io->device);
	gb_host_release_request(&request->owner);
	kfree(io);
}

NTSTATUS gb_zw_driver_request(PDEVICE_OBJECT device, PVOID file, PIO_STATUS_BLOCK iosb,
				     u8 major, ULONG code, PVOID in, ULONG in_len,
				     PVOID out, ULONG out_len)
{
	struct gb_zw_device_io *io;
	PIO_STACK_LOCATION sl;
	PIRP irp;
	ULONG method = code & 3;
	size_t size = method ? in_len : max(in_len, out_len);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	ULONG_PTR bytes = 0;

	if ((in_len && !in) || (out_len && !out) ||
	    in_len > SZ_32M || out_len > SZ_32M) {
		st = STATUS_INVALID_PARAMETER;
		goto result;
	}
	io = kzalloc(sizeof(*io), GFP_KERNEL);
	if (!io)
		goto result;
	refcount_set(&io->request.refs, 1);
	io->request.release = gb_zw_io_release;
	gb_ob_reference(file);
	gb_ob_reference(device);
	io->file = file;
	io->device = device;
	if (!gb_host_claim_request(device, &io->request.owner)) {
		st = STATUS_NO_SUCH_DEVICE;
		goto release;
	}
	irp = io->irp = gb_nt_alloc_irp(device->StackSize);
	if (!irp)
		goto release;
	irp->RequestorMode = KernelMode;
	irp->Tail.OriginalFileObject = file;
	sl = irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = major;
	sl->FileObject = file;
	if (major == IRP_MJ_CREATE)
		gb_file_prepare_create(file, sl);
	if (major == IRP_MJ_DEVICE_CONTROL) {
		/* Use request-owned memory, independent of the dispatching driver's
		 * pool. Only the waiting caller may copy a successful result back.
		 */
		if (size) {
			io->input = kvzalloc(size, GFP_KERNEL);
			if (!io->input)
				goto release;
			if (in_len)
				memcpy(io->input, in, in_len);
		}
		if (method && out_len) {
			io->output = kvzalloc(out_len, GFP_KERNEL);
			if (!io->output)
				goto release;
			if (method == 1) /* METHOD_IN_DIRECT */
				memcpy(io->output, out, out_len);
		}
		sl->Parameters.DeviceIoControl.IoControlCode = code;
		sl->Parameters.DeviceIoControl.InputBufferLength = in_len;
		sl->Parameters.DeviceIoControl.OutputBufferLength = out_len;
		irp->UserBuffer = method ? io->output : io->input;
		if (method == 3) {
			sl->Parameters.DeviceIoControl.Type3InputBuffer = io->input;
		} else {
			irp->AssociatedIrp.SystemBuffer = io->input;
			if (!method)
				irp->Flags |= 0x10U | (out_len ? 0x40U : 0);
			else if (out_len) {
				io->mdl = nt_IoAllocateMdl(io->output, out_len, 0, 0, irp);
				if (!io->mdl)
					goto release;
				io->mdl->MdlFlags |= MDL_PAGES_LOCKED;
			}
		}
	}
	st = gb_driver_request_wait(&io->request, device, irp, NULL);
	if (NT_SUCCESS(st)) {
		bytes = irp->IoStatus.Information;
		if (major == IRP_MJ_DEVICE_CONTROL && method != 1 && bytes) {
			bytes = min_t(ULONG_PTR, bytes, out_len);
			if (bytes)
				memcpy(out, method ? io->output : io->input, bytes);
		}
	}
release:
	gb_driver_request_put(&io->request);
result:
	if (iosb) {
		iosb->Status = st;
		iosb->Information = bytes;
	}
	return st;
}

/* CLEANUP follows removal of the sole kernel handle. CLOSE waits for every
 * outstanding File reference, including any late IRP, to be released.
 */
static NTSTATUS gb_zw_file_end(PVOID file, u8 major)
{
	PDEVICE_OBJECT device = gb_file_open_device(file);
	PDEVICE_OBJECT top = device ? gb_host_reference_stack(device, false) : NULL;
	NTSTATUS st = STATUS_NO_SUCH_DEVICE;

	if (top) {
		st = gb_zw_driver_request(top, file, NULL, major, 0, NULL, 0, NULL, 0);
		gb_ob_dereference(top);
	}
	if (!NT_SUCCESS(st) && unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: driver file major=0x%x status=0x%08x\n", major, (u32)st);
	return st;
}

void gb_nt_device_file_cleanup(PVOID file)
{
	if (!gb_file_begin_cleanup(file))
		return;
	gb_input_cancel_file(file); /* a read that waits has a reference to the file */
	if (!gb_ke_is_unloading())
		gb_zw_file_end(file, IRP_MJ_CLEANUP);
}

void gb_nt_last_device_file_reference(PVOID file)
{
	if (!gb_file_open_device(file))
		return;
	/* A pointer-only open has no handle to retire. Re-arm the final
	 * reference before CLEANUP so a pending cleanup delays CLOSE too.
	 */
	if (gb_file_begin_cleanup(file)) {
		gb_ob_on_last_release(file, gb_nt_last_device_file_reference);
		gb_zw_file_end(file, IRP_MJ_CLEANUP);
		return;
	}
	gb_zw_file_end(file, IRP_MJ_CLOSE);
}

static NTSTATUS NTAPI nt_IoCreateDevice(PDRIVER_OBJECT drv_obj,
					ULONG dev_ext_size,
					PUNICODE_STRING dev_name,
					ULONG dev_type,
					ULONG dev_chars,
					BOOLEAN exclusive,
					PDEVICE_OBJECT *out_dev)
{
	NTSTATUS st = gb_host_register_device(drv_obj, dev_ext_size, dev_name,
					      dev_type, dev_chars, exclusive, out_dev);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoCreateDevice(ext=%u, type=0x%x) -> 0x%08x\n",
			dev_ext_size, dev_type, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_IoCreateDeviceSecure(PDRIVER_OBJECT drv_obj,
					      ULONG dev_ext_size,
					      PUNICODE_STRING dev_name,
					      ULONG dev_type,
					      ULONG dev_chars,
					      BOOLEAN exclusive,
					      PUNICODE_STRING default_sddl,
					      PVOID device_class_guid,
					      PDEVICE_OBJECT *out_dev)
{
	(void)default_sddl;
	(void)device_class_guid;
	return gb_host_register_device(drv_obj, dev_ext_size, dev_name,
				       dev_type, dev_chars, exclusive, out_dev);
}

static void NTAPI nt_IoDeleteDevice(PDEVICE_OBJECT dev_obj)
{
	gb_host_unregister_device(dev_obj);
}

static NTSTATUS NTAPI nt_IoCreateSymbolicLink(PUNICODE_STRING sym_name,
					      PUNICODE_STRING dev_name)
{
	char sym_a[GLASSBONE_MAX_NAME];
	char dev_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	gb_utf16_to_ascii(dev_name, dev_a, sizeof(dev_a));
	return gb_host_register_symlink(sym_a, dev_a);
}

static NTSTATUS NTAPI nt_IoDeleteSymbolicLink(PUNICODE_STRING sym_name)
{
	char sym_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	return gb_host_unregister_symlink(sym_a);
}

static void NTAPI nt_IoCompleteRequest(PIRP irp, CCHAR priority_boost)
{
	(void)priority_boost;
	if (!irp)
		return;

	while (irp->CurrentLocation <= irp->StackCount) {
		PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation;
		uint8_t ctrl = sl ? sl->Control : 0;
		PVOID cb = sl ? sl->CompletionRoutine : NULL;
		PVOID ctx = sl ? sl->Context : NULL;
		PDEVICE_OBJECT dev;

		irp->PendingReturned = (ctrl & SL_PENDING_RETURNED) ? 1 : 0;
		if (sl) {
			sl->Control = 0;
			sl->CompletionRoutine = NULL;
			sl->Context = NULL;
		}
		irp->CurrentLocation++;
		irp->Tail.CurrentStackLocation++;

		dev = (irp->CurrentLocation <= irp->StackCount)
			? irp->Tail.CurrentStackLocation->DeviceObject
			: NULL;

		if (cb) {
			bool call = false;

			if (NT_SUCCESS(irp->IoStatus.Status) && (ctrl & SL_INVOKE_ON_SUCCESS))
				call = true;
			else if (!NT_SUCCESS(irp->IoStatus.Status) && (ctrl & SL_INVOKE_ON_ERROR))
				call = true;
			else if (irp->Cancel && (ctrl & SL_INVOKE_ON_CANCEL))
				call = true;
			if (call) {
				struct gb_driver_scope scope;
				NTSTATUS cst;

				if (!gb_driver_callback_enter(&scope, cb))
					continue;
				cst = (NTSTATUS)gb_win64_call3(
					cb,
					(u64)(uintptr_t)dev,
					(u64)(uintptr_t)irp,
					(u64)(uintptr_t)ctx);
				gb_driver_scope_leave(&scope);
				if (cst == (NTSTATUS)0xC0000016L)
					return;
			}
		}
	}

	if (irp->UserIosb)
		*irp->UserIosb = irp->IoStatus;
	if ((irp->Flags & 0x00000010U /* IRP_BUFFERED_IO */) &&
	    (irp->Flags & 0x00000040U /* IRP_INPUT_OPERATION */) &&
	    irp->UserBuffer && irp->AssociatedIrp.SystemBuffer &&
	    NT_SUCCESS(irp->IoStatus.Status) && irp->IoStatus.Information > 0) {
		size_t copy_len = (size_t)irp->IoStatus.Information;

		if (irp->StackCount > 0) {
			PIO_STACK_LOCATION top_sl =
				(PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP)) +
				(irp->StackCount - 1);
			if (top_sl->MajorFunction == IRP_MJ_DEVICE_CONTROL ||
			    top_sl->MajorFunction == IRP_MJ_INTERNAL_DEVICE_CONTROL) {
				size_t max_out = top_sl->Parameters.DeviceIoControl.OutputBufferLength;
				if (copy_len > max_out)
					copy_len = max_out;
			} else if (top_sl->MajorFunction == IRP_MJ_READ) {
				size_t max_out = top_sl->Parameters.ReadWrite.Length;
				if (copy_len > max_out)
					copy_len = max_out;
			}
		}
		if (copy_len > 0)
			memcpy(irp->UserBuffer, irp->AssociatedIrp.SystemBuffer, copy_len);
	}
	if ((irp->Flags & 0x00000020U /* IRP_DEALLOCATE_BUFFER */) &&
	    irp->AssociatedIrp.SystemBuffer) {
		nt_ExFreePool(irp->AssociatedIrp.SystemBuffer);
		irp->AssociatedIrp.SystemBuffer = NULL;
	}
	if ((irp->Flags & 0x00000080U /* GB_IRP_FREE_MDL */) && irp->MdlAddress) {
		nt_IoFreeMdl(irp->MdlAddress);
		irp->MdlAddress = NULL;
	}
	if (irp->UserEvent)
		nt_KeSetEvent(irp->UserEvent, 0, 0);
}

void gb_nt_complete_irp(PIRP irp)
{
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
}

static void gb_irp_complete(void *irp)
{
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
}

void gb_nt_complete_request(PIRP irp, CCHAR priority_boost)
{
	(void)priority_boost;
	gb_on_worker(gb_irp_complete, irp);
}

static PEPROCESS NTAPI nt_IoGetCurrentProcess(void)
{
	return gb_ps_current_process();
}

static NTSTATUS NTAPI nt_IoCreateDriver(PUNICODE_STRING driver_name,
					PDRIVER_INITIALIZE init_fn)
{
	return gb_host_create_driver(driver_name, init_fn);
}

static NTSTATUS NTAPI nt_IoGetDeviceObjectPointer(PUNICODE_STRING obj_name,
						  ACCESS_MASK desired_access,
						  PVOID *out_file_obj,
						  PDEVICE_OBJECT *out_dev_obj);

/* The File keeps the device. The caller owns a reference to the File. */
NTSTATUS gb_nt_open_device(const char *name, ACCESS_MASK access, PVOID *out_file, PDEVICE_OBJECT *out_device)
{
	PDEVICE_OBJECT top;
	PVOID file;
	NTSTATUS st = gb_open_driver_file(name, access, 3, 0, 1, 0, &file, &top);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_create_driver_file(top, file, NULL);
	if (NT_SUCCESS(st)) {
		*out_file = file;
		*out_device = top;
	}
	return st;
}

static NTSTATUS NTAPI nt_IoGetDeviceObjectPointer(PUNICODE_STRING obj_name,
						  ACCESS_MASK desired_access,
						  PVOID *out_file_obj,
						  PDEVICE_OBJECT *out_dev_obj)
{
	char name_a[GLASSBONE_MAX_NAME];

	if (!obj_name || !out_dev_obj || !out_file_obj)
		return STATUS_INVALID_PARAMETER;
	*out_file_obj = NULL;
	*out_dev_obj = NULL;
	if (gb_utf16_to_ascii(obj_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return gb_nt_open_device(name_a, desired_access, out_file_obj, out_dev_obj);
}

static NTSTATUS NTAPI nt_IoValidateDeviceIoControlAccess(PIRP irp, ULONG required_access)
{
	(void)irp;
	(void)required_access;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_IoIsWdmVersionAvailable(UCHAR major_ver, UCHAR minor_ver)
{
	if (major_ver < 6)
		return 1;
	if (major_ver == 6 && minor_ver == 0)
		return 1;
	return 0;
}

/* A driver may ask later, on another thread than the one that made the request. */
static PEPROCESS NTAPI nt_IoGetRequestorProcess(PIRP irp)
{
	PVOID thread = irp ? irp->Tail.Thread : NULL;

	return thread && gb_ps_is_thread(thread) ? gb_ps_thread_process(thread) : gb_ps_current_process();
}

/* Whether the pointers in a request are those of a 32-bit program. Without one it is about the caller. */
static ULONG NTAPI nt_IoIs32bitProcess(PIRP irp)
{
	if (irp ? irp->RequestorMode != UserMode : nt_ExGetPreviousMode() != UserMode)
		return 0;
	return nt_PsGetProcessWow64Process(nt_IoGetRequestorProcess(irp)) != NULL;
}

static ULONG NTAPI nt_IoGetRequestorProcessId(PIRP irp)
{
	PEPROCESS proc = nt_IoGetRequestorProcess(irp);

	return (ULONG)(uintptr_t)(proc ? gb_ps_process_id(proc) :
					 gb_ps_encode_cid(task_tgid_vnr(current)));
}

/* IRP Allocation, Reuse, Cancellation & Dispatch */
DEFINE_SPINLOCK(gb_cancel_spinlock);

static PIRP NTAPI nt_IoAllocateIrp(CCHAR stack_size, BOOLEAN charge_quota)
{
	size_t total_sz;
	u8 *mem;
	PIRP irp;
	PIO_STACK_LOCATION stacks;

	(void)charge_quota;
	if (stack_size <= 0)
		stack_size = 1;
	total_sz = sizeof(IRP) + (size_t)stack_size * sizeof(IO_STACK_LOCATION);
	mem = kzalloc(total_sz, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!mem)
		return NULL;

	irp = (PIRP)mem;
	stacks = (PIO_STACK_LOCATION)(mem + sizeof(IRP));
	irp->Type = 6; /* IO_TYPE_IRP */
	irp->Size = (USHORT)total_sz;
	irp->StackCount = stack_size;
	irp->CurrentLocation = (CCHAR)(stack_size + 1);
	irp->Tail.CurrentStackLocation = stacks + stack_size;
	return irp;
}

static PIRP NTAPI nt_IoAllocateIrpEx(PDEVICE_OBJECT dev_obj, CCHAR stack_size, BOOLEAN charge_quota)
{
	(void)dev_obj;
	return nt_IoAllocateIrp(stack_size, charge_quota);
}

static void gb_irp_activity_clear(PIRP irp);

static void NTAPI nt_IoFreeIrp(PIRP irp)
{
	if (irp)
		gb_irp_activity_clear(irp);
	kfree(irp);
}

static void NTAPI nt_IoReuseIrp(PIRP irp, NTSTATUS status)
{
	CCHAR stack_count;
	USHORT size;
	PIO_STACK_LOCATION stacks;

	if (!irp)
		return;
	gb_irp_activity_clear(irp);
	stack_count = irp->StackCount > 0 ? irp->StackCount : 1;
	size = irp->Size;
	memset(irp, 0, sizeof(*irp) + (size_t)stack_count * sizeof(IO_STACK_LOCATION));
	stacks = (PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP));
	irp->Type = 6;
	irp->Size = size;
	irp->StackCount = stack_count;
	irp->CurrentLocation = (CCHAR)(stack_count + 1);
	irp->Tail.CurrentStackLocation = stacks + stack_count;
	irp->IoStatus.Status = status;
}

/* Whoever takes the cancel routine out of the IRP ends the request: this, or the driver when it completes it. */
static ULONG NTAPI nt_IoCancelIrp(PIRP irp)
{
	PVOID routine;
	KIRQL irql;

	if (!irp)
		return 0;
	nt_IoAcquireCancelSpinLock(&irql);
	WRITE_ONCE(irp->Cancel, 1);
	routine = xchg(&irp->CancelRoutine, NULL);
	if (!routine) {
		nt_IoReleaseCancelSpinLock(irql);
		return 0;
	}
	irp->CancelIrql = irql; /* the routine gives the lock back with it */
	gb_win64_call2(routine, (uintptr_t)irp->Tail.CurrentStackLocation->DeviceObject, (uintptr_t)irp);
	return 1;
}

static void gb_irp_cancel(void *irp)
{
	nt_IoCancelIrp(irp);
}

void gb_nt_cancel_irp(PIRP irp)
{
	gb_on_worker(gb_irp_cancel, irp);
}

void gb_nt_release_cancel_lock(KIRQL irql)
{
	nt_IoReleaseCancelSpinLock(irql);
}

/*
 * A driver may use the memory of the program that it works for, as on Windows: METHOD_NEITHER hands it such pointers, http.sys
 * finds more of them inside a buffer, and it looks into the TEB of the thread. A wrong pointer ends in the driver's exception
 * handler. Requests of the kernel itself do not have this: there such a pointer is a mistake.
 */
static bool gb_irp_is_of_program(const IRP *irp)
{
	return irp->RequestorMode == UserMode && current->mm;
}

NTSTATUS NTAPI nt_IofCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	PIO_STACK_LOCATION sl;
	struct gb_driver_scope scope;
	PDRIVER_DISPATCH fn;

	if (!dev_obj || !irp)
		return STATUS_INVALID_PARAMETER;
	if (irp->CurrentLocation <= 1 || !irp->Tail.CurrentStackLocation) {
		irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
		nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
		return STATUS_INVALID_DEVICE_REQUEST;
	}

	irp->CurrentLocation--;
	irp->Tail.CurrentStackLocation--;
	sl = irp->Tail.CurrentStackLocation;
	sl->DeviceObject = dev_obj;

	fn = gb_driver_dispatch_enter(&scope, dev_obj, sl->MajorFunction);
	if (fn) {
		u8 major = sl->MajorFunction;
		u32 ioctl_c = (major == IRP_MJ_DEVICE_CONTROL || major == IRP_MJ_INTERNAL_DEVICE_CONTROL)
			      ? sl->Parameters.DeviceIoControl.IoControlCode : 0U;
		KPROCESSOR_MODE prev_mode = KernelMode;
		bool switch_mode = (irp->RequestorMode == KernelMode);
		NTSTATUS st;

		if (switch_mode)
			prev_mode = gb_ps_set_previous_mode(KernelMode);
		if (gb_irp_is_of_program(irp)) {
			const u64 args[] = { (uintptr_t)dev_obj, (uintptr_t)irp };

			st = (NTSTATUS)gb_win64_call_varargs_uac(fn, args, ARRAY_SIZE(args));
		} else {
			st = (NTSTATUS)gb_win64_call2(fn, (uintptr_t)dev_obj, (uintptr_t)irp);
		}
		if (switch_mode)
			gb_ps_set_previous_mode(prev_mode);
		gb_driver_scope_leave(&scope);
		if (unlikely(gb_trace_nt) &&
		    (major == IRP_MJ_DEVICE_CONTROL || major == IRP_MJ_INTERNAL_DEVICE_CONTROL))
			pr_info("glassbone[trace]: IofCallDriver(major=0x%x ioctl=0x%08x dev=%px) -> 0x%08x\n",
				major, ioctl_c, dev_obj, (u32)st);
		return st;
	}

	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_INVALID_DEVICE_REQUEST;
}

PIRP gb_nt_alloc_irp(CCHAR stack_size)
{
	return nt_IoAllocateIrp(stack_size, 0);
}

void gb_nt_free_irp(PIRP irp)
{
	nt_IoFreeIrp(irp);
}

struct gb_irp_errand {
	PDEVICE_OBJECT device;
	PIRP irp;
	NTSTATUS st;
};

static void gb_irp_call(void *arg)
{
	struct gb_irp_errand *e = arg;

	e->st = nt_IofCallDriver(e->device, e->irp);
}

NTSTATUS gb_nt_call_driver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	struct gb_irp_errand e = { .device = dev_obj, .irp = irp };

	gb_on_worker(gb_irp_call, &e);
	return e.st;
}

static NTSTATUS NTAPI gb_fwd_sync_completion(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx)
{
	(void)dev;
	(void)irp;
	if (ctx)
		nt_KeSetEvent((PKEVENT)ctx, 0, 0);
	return (NTSTATUS)0xC0000016L; /* STATUS_MORE_PROCESSING_REQUIRED */
}

static ULONG NTAPI nt_IoForwardIrpSynchronously(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	KEVENT ev;
	PIO_STACK_LOCATION cur, next;
	NTSTATUS st;

	if (!dev_obj || !irp || irp->CurrentLocation <= 1)
		return 0;
	nt_KeInitializeEvent(&ev, NotificationEvent, 0);
	cur = irp->Tail.CurrentStackLocation;
	next = cur - 1;
	*next = *cur;
	next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	next->CompletionRoutine = (PVOID)gb_fwd_sync_completion;
	next->Context = &ev;
	st = nt_IofCallDriver(dev_obj, irp);
	if (st == STATUS_PENDING)
		nt_KeWaitForSingleObject(&ev, 0, KernelMode, 0, NULL);
	return 1;
}

static PIRP NTAPI nt_IoBuildDeviceIoControlRequest(ULONG ioctl_code,
						   PDEVICE_OBJECT dev_obj,
						   PVOID in_buf,
						   ULONG in_len,
						   PVOID out_buf,
						   ULONG out_len,
						   BOOLEAN internal_ioctl,
						   PKEVENT event,
						   PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp = nt_IoAllocateIrp(stack_sz, 0);
	PIO_STACK_LOCATION next_sl;
	ULONG method = ioctl_code & 3U;

	if (!irp)
		return NULL;
	irp->UserEvent = event;
	irp->UserIosb = iosb;
	irp->UserBuffer = out_buf;

	if (method == 0 /* METHOD_BUFFERED */) {
		size_t sz = max((size_t)in_len, (size_t)out_len);

		if (sz > 0) {
			void *sb = gb_pool_alloc_common(sz, 0x66426F49U, true);

			if (!sb) {
				nt_IoFreeIrp(irp);
				return NULL;
			}
			if (in_buf && in_len > 0)
				memcpy(sb, in_buf, in_len);
			irp->AssociatedIrp.SystemBuffer = sb;
			irp->Flags |= 0x00000010U /* IRP_BUFFERED_IO */ |
				      0x00000020U /* IRP_DEALLOCATE_BUFFER */;
			if (out_buf && out_len > 0)
				irp->Flags |= 0x00000040U /* IRP_INPUT_OPERATION */;
		}
	} else if (method == 1 /* METHOD_IN_DIRECT */ || method == 2 /* METHOD_OUT_DIRECT */) {
		if (in_buf && in_len > 0) {
			void *sb = gb_pool_alloc_common(in_len, 0x66426F49U, false);

			if (!sb) {
				nt_IoFreeIrp(irp);
				return NULL;
			}
			memcpy(sb, in_buf, in_len);
			irp->AssociatedIrp.SystemBuffer = sb;
			irp->Flags |= 0x00000010U | 0x00000020U;
		}
		if (out_buf && out_len > 0) {
			PMDL mdl = nt_IoAllocateMdl(out_buf, out_len, 0, 0, NULL);

			if (mdl) {
				mdl->MappedSystemVa = out_buf;
				mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED;
				irp->MdlAddress = mdl;
				irp->Flags |= 0x00000080U /* GB_IRP_FREE_MDL */;
			}
		}
	}

	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = internal_ioctl ? IRP_MJ_INTERNAL_DEVICE_CONTROL : IRP_MJ_DEVICE_CONTROL;
	next_sl->Parameters.DeviceIoControl.IoControlCode = ioctl_code;
	next_sl->Parameters.DeviceIoControl.InputBufferLength = in_len;
	next_sl->Parameters.DeviceIoControl.OutputBufferLength = out_len;
	next_sl->Parameters.DeviceIoControl.Type3InputBuffer = in_buf;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoBuildDeviceIoControlRequest(ioctl=0x%08x dev=%px in=%u out=%u int=%u)\n",
			ioctl_code, dev_obj, in_len, out_len, internal_ioctl);
	return irp;
}

static PIRP NTAPI nt_IoBuildSynchronousFsdRequest(ULONG major_fn,
						  PDEVICE_OBJECT dev_obj,
						  PVOID buffer,
						  ULONG length,
						  PLARGE_INTEGER starting_offset,
						  PKEVENT event,
						  PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp = nt_IoAllocateIrp(stack_sz, 0);
	PIO_STACK_LOCATION next_sl;

	if (!irp)
		return NULL;
	irp->UserEvent = event;
	irp->UserIosb = iosb;
	irp->AssociatedIrp.SystemBuffer = buffer;
	irp->UserBuffer = buffer;

	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = (uint8_t)major_fn;
	next_sl->Parameters.ReadWrite.Length = length;
	next_sl->Parameters.ReadWrite.ByteOffset = starting_offset ? starting_offset->QuadPart : 0;
	return irp;
}

/* Device Stack Helpers */
static PDEVICE_OBJECT NTAPI nt_IoAttachDeviceToDeviceStack(PDEVICE_OBJECT src_dev,
							   PDEVICE_OBJECT target_dev)
{
	PDEVICE_OBJECT top = target_dev;

	if (!src_dev || !target_dev)
		return NULL;
	while (top->AttachedDevice)
		top = top->AttachedDevice;
	top->AttachedDevice = src_dev;
	src_dev->StackSize = (CCHAR)(top->StackSize + 1);
	if (src_dev->DeviceObjectExtension)
		src_dev->DeviceObjectExtension->AttachedTo = top;
	return top;
}

static void NTAPI nt_IoDetachDevice(PDEVICE_OBJECT target_dev)
{
	if (target_dev)
		target_dev->AttachedDevice = NULL;
}

static PDEVICE_OBJECT NTAPI nt_IoGetAttachedDeviceReference(PDEVICE_OBJECT dev_obj)
{
	return gb_host_reference_stack(dev_obj, false);
}

static PDEVICE_OBJECT NTAPI nt_IoGetRelatedDeviceObject(PVOID file_obj)
{
	PDEVICE_OBJECT dobj;

	if (!file_obj || file_obj == &gb_type_file_obj)
		return NULL;
	dobj = *(PDEVICE_OBJECT *)((u8 *)file_obj + 0x08);
	if (!dobj)
		return NULL;
	while (dobj->AttachedDevice)
		dobj = dobj->AttachedDevice;
	return dobj;
}

/* IO_REMOVE_LOCK */
static void NTAPI nt_IoInitializeRemoveLockEx(PIO_REMOVE_LOCK lock,
					      ULONG alloc_tag,
					      ULONG max_locked_min,
					      ULONG high_watermark,
					      ULONG rem_lock_size)
{
	(void)alloc_tag;
	(void)max_locked_min;
	(void)high_watermark;
	(void)rem_lock_size;
	if (!lock)
		return;
	memset(lock, 0, sizeof(*lock));
	lock->Common.Removed = 0;
	lock->Common.IoCount = 1;
	nt_KeInitializeEvent(&lock->Common.RemoveEvent, NotificationEvent, 0);
}

static NTSTATUS NTAPI nt_IoAcquireRemoveLockEx(PIO_REMOVE_LOCK lock,
					       PVOID tag,
					       const char *file,
					       ULONG line,
					       ULONG rem_lock_size)
{
	(void)tag;
	(void)file;
	(void)line;
	(void)rem_lock_size;
	if (!lock)
		return STATUS_INVALID_PARAMETER;
	__sync_fetch_and_add(&lock->Common.IoCount, 1);
	if (READ_ONCE(lock->Common.Removed)) {
		if (__sync_sub_and_fetch(&lock->Common.IoCount, 1) == 0)
			nt_KeSetEvent(&lock->Common.RemoveEvent, 0, 0);
		return STATUS_DELETE_PENDING;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoReleaseRemoveLockEx(PIO_REMOVE_LOCK lock, PVOID tag, ULONG rem_lock_size)
{
	(void)tag;
	(void)rem_lock_size;
	if (!lock)
		return;
	if (__sync_sub_and_fetch(&lock->Common.IoCount, 1) == 0)
		nt_KeSetEvent(&lock->Common.RemoveEvent, 0, 0);
}

static void NTAPI nt_IoReleaseRemoveLockAndWaitEx(PIO_REMOVE_LOCK lock,
						  PVOID tag,
						  ULONG rem_lock_size)
{
	(void)tag;
	(void)rem_lock_size;
	if (!lock)
		return;
	WRITE_ONCE(lock->Common.Removed, 1);
	if (__sync_sub_and_fetch(&lock->Common.IoCount, 2) > 0)
		nt_KeWaitForSingleObject(&lock->Common.RemoveEvent, 0, KernelMode, 0, NULL);
}

/* Error Log, Power, WMI, FileSystem & Device Interface */
static PVOID NTAPI nt_IoAllocateErrorLogEntry(PVOID io_obj, UCHAR entry_size)
{
	(void)io_obj;
	if (entry_size == 0)
		return NULL;
	return kzalloc(entry_size, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
}

static void NTAPI nt_IoWriteErrorLogEntry(PVOID entry)
{
	kfree(entry);
}

static void NTAPI nt_IoFreeErrorLogEntry(PVOID entry)
{
	kfree(entry);
}

static void NTAPI nt_IoRegisterFileSystem(PDEVICE_OBJECT dev_obj)
{
	(void)dev_obj;
}

static void NTAPI nt_IoUnregisterFileSystem(PDEVICE_OBJECT dev_obj)
{
	(void)dev_obj;
}

static NTSTATUS NTAPI nt_IoQueryFileInformation(PVOID file_object,
						ULONG info_class,
						ULONG length,
						PVOID file_info,
						PULONG returned_length)
{
	struct file *filp = NULL;
	struct inode *inode = NULL;
	bool is_dir = false;
	NTSTATUS st = STATUS_INVALID_INFO_CLASS;
	ULONG written = 0;

	if (returned_length)
		*returned_length = 0;
	if (!file_object || !file_info || !returned_length)
		return STATUS_INVALID_PARAMETER;

	filp = gb_file_ref_object_filp(file_object, &is_dir);
	if (filp)
		inode = file_inode(filp);

	switch (info_class) {
	case 4: { /* FileBasicInformation */
		FILE_BASIC_INFORMATION bi;

		if (length < sizeof(bi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&bi, 0, sizeof(bi));
		if (inode) {
			struct timespec64 mt = inode_get_mtime(inode);
			LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
				      (LONGLONG)(mt.tv_nsec / 100);

			bi.CreationTime.QuadPart = ft;
			bi.LastAccessTime.QuadPart = ft;
			bi.LastWriteTime.QuadPart = ft;
			bi.ChangeTime.QuadPart = ft;
			bi.FileAttributes = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		} else {
			bi.FileAttributes = is_dir ? 0x10U : 0x80U;
		}
		memcpy(file_info, &bi, sizeof(bi));
		written = sizeof(bi);
		st = STATUS_SUCCESS;
		break;
	}
	case 5: { /* FileStandardInformation */
		FILE_STANDARD_INFORMATION si;
		loff_t sz = inode ? i_size_read(inode) : 0;

		if (length < sizeof(si)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&si, 0, sizeof(si));
		si.EndOfFile.QuadPart = (LONGLONG)sz;
		si.AllocationSize.QuadPart = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		si.NumberOfLinks = inode ? inode->i_nlink : 1U;
		si.Directory = (inode ? S_ISDIR(inode->i_mode) : is_dir) ? 1 : 0;
		memcpy(file_info, &si, sizeof(si));
		written = sizeof(si);
		st = STATUS_SUCCESS;
		break;
	}
	case 6: { /* FileInternalInformation (8B) */
		u64 ino = inode ? (u64)inode->i_ino : (u64)(uintptr_t)file_object;

		if (length < sizeof(ino)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memcpy(file_info, &ino, sizeof(ino));
		written = sizeof(ino);
		st = STATUS_SUCCESS;
		break;
	}
	case 9:  /* FileNameInformation */
	case 48: /* FileNormalizedNameInformation */ {
		u32 bytes = 0;

		st = gb_file_name_information(file_object, file_info, length, &bytes);
		written = bytes;
		break;
	}
	case 14: { /* FilePositionInformation */
		FILE_POSITION_INFORMATION pi;

		if (length < sizeof(pi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		pi.CurrentByteOffset.QuadPart = filp ? (LONGLONG)filp->f_pos : 0LL;
		memcpy(file_info, &pi, sizeof(pi));
		written = sizeof(pi);
		st = STATUS_SUCCESS;
		break;
	}
	case 34: { /* FileNetworkOpenInformation (56B) */
		struct {
			LONGLONG creation_time;
			LONGLONG last_access_time;
			LONGLONG last_write_time;
			LONGLONG change_time;
			LONGLONG alloc_size;
			LONGLONG end_of_file;
			ULONG    attrs;
			ULONG    pad;
		} ni;
		loff_t sz = inode ? i_size_read(inode) : 0;

		if (length < sizeof(ni)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&ni, 0, sizeof(ni));
		if (inode) {
			struct timespec64 mt = inode_get_mtime(inode);
			LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
				      (LONGLONG)(mt.tv_nsec / 100);

			ni.creation_time = ft;
			ni.last_access_time = ft;
			ni.last_write_time = ft;
			ni.change_time = ft;
			ni.attrs = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		} else {
			ni.attrs = is_dir ? 0x10U : 0x80U;
		}
		ni.alloc_size = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		ni.end_of_file = (LONGLONG)sz;
		memcpy(file_info, &ni, sizeof(ni));
		written = sizeof(ni);
		st = STATUS_SUCCESS;
		break;
	}
	case 51: { /* FileIsRemoteDeviceInformation (1B BOOLEAN) */
		if (length < 1) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		*(u8 *)file_info = 0;
		written = 1;
		st = STATUS_SUCCESS;
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	if (filp)
		fput(filp);
	*returned_length = written;
	return st;
}

/* Per-task TopLevelIrp storage (small fixed slot table keyed by current) */
#define GB_MAX_TOPLEVEL_SLOTS 64

struct gb_toplevel_slot {
	struct task_struct *task;
	PIRP                irp;
};

static DEFINE_SPINLOCK(gb_toplevel_lock);

static struct gb_toplevel_slot gb_toplevel_slots[GB_MAX_TOPLEVEL_SLOTS];

static PIRP NTAPI nt_IoGetTopLevelIrp(void)
{
	unsigned long flags;
	PIRP res = NULL;
	int i;

	spin_lock_irqsave(&gb_toplevel_lock, flags);
	for (i = 0; i < GB_MAX_TOPLEVEL_SLOTS; i++) {
		if (gb_toplevel_slots[i].task == current) {
			res = gb_toplevel_slots[i].irp;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_toplevel_lock, flags);
	return res;
}

static void NTAPI nt_IoSetTopLevelIrp(PIRP irp)
{
	unsigned long flags;
	int i, free_idx = -1;

	spin_lock_irqsave(&gb_toplevel_lock, flags);
	for (i = 0; i < GB_MAX_TOPLEVEL_SLOTS; i++) {
		if (gb_toplevel_slots[i].task == current) {
			if (!irp) {
				gb_toplevel_slots[i].task = NULL;
				gb_toplevel_slots[i].irp = NULL;
			} else {
				gb_toplevel_slots[i].irp = irp;
			}
			spin_unlock_irqrestore(&gb_toplevel_lock, flags);
			return;
		}
		if (free_idx < 0 && !gb_toplevel_slots[i].task)
			free_idx = i;
	}
	if (irp && free_idx >= 0) {
		gb_toplevel_slots[free_idx].task = current;
		gb_toplevel_slots[free_idx].irp = irp;
	}
	spin_unlock_irqrestore(&gb_toplevel_lock, flags);
}

static PDEVICE_OBJECT NTAPI nt_IoGetDeviceAttachmentBaseRef(PDEVICE_OBJECT dev_obj)
{
	return gb_host_reference_stack(dev_obj, true);
}

static PDEVICE_OBJECT NTAPI nt_IoGetLowerDeviceObject(PDEVICE_OBJECT dev_obj)
{
	PDEVICE_OBJECT lower;

	if (!dev_obj || !dev_obj->DeviceObjectExtension)
		return NULL;
	lower = dev_obj->DeviceObjectExtension->AttachedTo;
	if (lower)
		nt_ObfReferenceObject(lower);
	return lower;
}

static NTSTATUS NTAPI nt_IoGetDiskDeviceObject(PDEVICE_OBJECT fs_dev, PDEVICE_OBJECT *disk_dev)
{
	if (!disk_dev)
		return STATUS_INVALID_PARAMETER;
	*disk_dev = fs_dev;
	if (!fs_dev)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(fs_dev);
	return STATUS_SUCCESS;
}

static const ULONG gb_file_generic_mapping[4] = {
	0x00120089U, /* FILE_GENERIC_READ */
	0x00120116U, /* FILE_GENERIC_WRITE */
	0x001200A0U, /* FILE_GENERIC_EXECUTE */
	0x001F01FFU, /* FILE_ALL_ACCESS */
};

static const void *NTAPI nt_IoGetFileObjectGenericMapping(void)
{
	return gb_file_generic_mapping;
}

static NTSTATUS NTAPI nt_IoQueryFileDosDeviceName(PVOID file_obj, PUNICODE_STRING *out_name)
{
	static const char dos[] = "\\??\\";
	const struct gb_volume *volume;
	char drive[] = "C:";
	PUNICODE_STRING ustr;
	const char *path;
	size_t cap;
	char *name;
	int n;

	if (!out_name || !file_obj)
		return STATUS_INVALID_PARAMETER;
	name = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	if (!name)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!gb_file_query_object_name(file_obj, name, GLASSBONE_MAX_WIN_PATH)) {
		kfree(name);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	path = name;
	volume = gb_volume_of_path(name, &path);
	if (volume)
		drive[0] = volume->letter;
	else if (!strncmp(path, dos, sizeof(dos) - 1))
		path += sizeof(dos) - 1;
	cap = strlen(path) + sizeof(drive);
	ustr = gb_pool_alloc_common(sizeof(*ustr) + cap * sizeof(WCHAR), 0x6E446F49U, true);
	if (ustr) {
		ustr->Buffer = (WCHAR *)(ustr + 1);
		n = path == name || *path != '\\' ? 0 : gb_ascii_to_utf16(drive, ustr->Buffer, cap);
		n += gb_name_to_wide(path, strlen(path), ustr->Buffer + n, cap - n);
		ustr->Length = (USHORT)(n * sizeof(WCHAR));
		ustr->MaximumLength = (USHORT)(cap * sizeof(WCHAR));
		*out_name = ustr;
	}
	kfree(name);
	return ustr ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS NTAPI nt_IoVolumeDeviceToDosName(PVOID vol_dev, PUNICODE_STRING dos_name)
{
	const char letter = gb_volume_letter(vol_dev);
	const char drive[] = { letter ? letter : 'C', ':', '\0' };
	WCHAR *buf;
	int n;

	if (!dos_name)
		return STATUS_INVALID_PARAMETER;
	buf = gb_pool_alloc_common(8, 0x64566F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_ascii_to_utf16(drive, buf, 4);
	dos_name->Buffer = buf;
	dos_name->Length = (USHORT)(n * sizeof(WCHAR));
	dos_name->MaximumLength = 8;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoGetRequestorSessionId(PIRP irp, PULONG session_id)
{
	PEPROCESS process = nt_IoGetRequestorProcess(irp);

	if (!session_id)
		return STATUS_INVALID_PARAMETER;
	*session_id = process ? gb_ps_process_session_id(process) : 0;
	return STATUS_SUCCESS;
}

static PIO_STACK_LOCATION NTAPI nt_IoGetCurrentIrpStackLocation(PIRP irp)
{
	return irp ? irp->Tail.CurrentStackLocation : NULL;
}

static PIRP NTAPI nt_IoBuildAsynchronousFsdRequest(ULONG major_fn,
						   PDEVICE_OBJECT dev_obj,
						   PVOID buffer,
						   ULONG length,
						   PLARGE_INTEGER start_off,
						   PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp;
	PIO_STACK_LOCATION sl;

	(void)start_off;
	irp = nt_IoAllocateIrp(stack_sz, 0);
	if (!irp)
		return NULL;
	sl = irp->Tail.CurrentStackLocation - 1;
	irp->AssociatedIrp.SystemBuffer = buffer;
	irp->UserBuffer = buffer;
	irp->UserIosb = iosb;
	sl->MajorFunction = (uint8_t)major_fn;
	sl->DeviceObject = dev_obj;
	sl->Parameters.DeviceIoControl.OutputBufferLength = length;
	return irp;
}

static NTSTATUS NTAPI nt_IoRegisterFsRegistrationChange(PDRIVER_OBJECT drv_obj, PVOID notify_fn)
{
	(void)drv_obj;
	(void)notify_fn;
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoUnregisterFsRegistrationChange(PDRIVER_OBJECT drv_obj, PVOID notify_fn)
{
	(void)drv_obj;
	(void)notify_fn;
}

static NTSTATUS NTAPI nt_IoCreateFile(PHANDLE file_handle,
				      ACCESS_MASK desired_access,
				      POBJECT_ATTRIBUTES obj_attr,
				      PIO_STATUS_BLOCK iosb,
				      PLARGE_INTEGER alloc_size,
				      ULONG file_attrs,
				      ULONG share_access,
				      ULONG disposition,
				      ULONG create_opts,
				      PVOID ea_buf,
				      ULONG ea_len,
				      ULONG create_file_type,
				      PVOID internal_params,
				      ULONG options)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

static NTSTATUS NTAPI nt_IoCreateFileEx(PHANDLE file_handle,
					ACCESS_MASK desired_access,
					POBJECT_ATTRIBUTES obj_attr,
					PIO_STATUS_BLOCK iosb,
					PLARGE_INTEGER alloc_size,
					ULONG file_attrs,
					ULONG share_access,
					ULONG disposition,
					ULONG create_opts,
					PVOID ea_buf,
					ULONG ea_len,
					ULONG create_file_type,
					PVOID internal_params,
					ULONG options,
					PVOID driver_ctx)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	(void)driver_ctx;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

static NTSTATUS NTAPI nt_IoCreateFileSpecifyDeviceObjectHint(PHANDLE file_handle,
							     ACCESS_MASK desired_access,
							     POBJECT_ATTRIBUTES obj_attr,
							     PIO_STATUS_BLOCK iosb,
							     PLARGE_INTEGER alloc_size,
							     ULONG file_attrs,
							     ULONG share_access,
							     ULONG disposition,
							     ULONG create_opts,
							     PVOID ea_buf,
							     ULONG ea_len,
							     ULONG create_file_type,
							     PVOID internal_params,
							     ULONG options,
							     PVOID dev_hint)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	(void)dev_hint;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

static void NTAPI nt_IoGetStackLimits(PULONG_PTR low, PULONG_PTR high)
{
	uintptr_t stack_low, stack_high;

	gb_driver_stack_limits((uintptr_t)&stack_low, &stack_low, &stack_high);
	if (low)
		*low = stack_low;
	if (high)
		*high = stack_high;
}

static PVOID NTAPI nt_IoGetInitialStack(void)
{
	ULONG_PTR low = 0, high = 0;

	nt_IoGetStackLimits(&low, &high);
	return (PVOID)high;
}

struct gb_irp_activity_entry {
	struct list_head list;
	PIRP irp;
	GUID guid;
};

static DEFINE_SPINLOCK(gb_irp_act_lock);

static LIST_HEAD(gb_irp_act_list);

static void gb_irp_activity_clear(PIRP irp)
{
	struct gb_irp_activity_entry *e, *tmp;
	unsigned long flags;

	if (!irp)
		return;
	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			list_del(&e->list);
			kfree(e);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
}

static const GUID * NTAPI nt_IoGetActivityIdThread(void)
{
	return (const GUID *)gb_ps_get_thread_activity_id(gb_ps_current_thread());
}

static const GUID * NTAPI nt_IoSetActivityIdThread(const GUID *activity_id)
{
	return (const GUID *)gb_ps_set_thread_activity_id(gb_ps_current_thread(), activity_id);
}

static void NTAPI nt_IoClearActivityIdThread(const GUID *original_id)
{
	(void)gb_ps_set_thread_activity_id(gb_ps_current_thread(), original_id);
}

static NTSTATUS NTAPI nt_IoGetActivityIdIrp(PIRP irp, GUID *guid)
{
	struct gb_irp_activity_entry *e;
	unsigned long flags;
	NTSTATUS st = (NTSTATUS)0xC0000225L; /* STATUS_NOT_FOUND */

	if (!irp || !guid)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry(e, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			*guid = e->guid;
			st = STATUS_SUCCESS;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
	return st;
}

static NTSTATUS NTAPI nt_IoSetActivityIdIrp(PIRP irp, const GUID *guid)
{
	const GUID *src = guid;
	struct gb_irp_activity_entry *e, *fresh = NULL;
	unsigned long flags;

	if (!irp)
		return STATUS_INVALID_PARAMETER;
	if (!src)
		src = nt_IoGetActivityIdThread();
	if (!src) {
		gb_irp_activity_clear(irp);
		return STATUS_SUCCESS;
	}

	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry(e, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			e->guid = *src;
			spin_unlock_irqrestore(&gb_irp_act_lock, flags);
			return STATUS_SUCCESS;
		}
	}
	fresh = kmalloc(sizeof(*fresh), GFP_ATOMIC);
	if (!fresh) {
		spin_unlock_irqrestore(&gb_irp_act_lock, flags);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	fresh->irp = irp;
	fresh->guid = *src;
	list_add_tail(&fresh->list, &gb_irp_act_list);
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoPropagateActivityIdToThread(PIRP irp, GUID *propagated_id,
						      const GUID **original_id)
{
	NTSTATUS st;

	if (!irp || !propagated_id || !original_id)
		return STATUS_INVALID_PARAMETER;
	st = nt_IoGetActivityIdIrp(irp, propagated_id);
	if (!NT_SUCCESS(st)) {
		*original_id = NULL;
		return st;
	}
	*original_id = nt_IoSetActivityIdThread(propagated_id);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoAllocateActivityIdIrp(PIRP irp, PVOID unused)
{
	(void)unused;
	return nt_IoSetActivityIdIrp(irp, NULL);
}

static void NTAPI nt_IoFreeActivityIdIrp(PIRP irp)
{
	gb_irp_activity_clear(irp);
}

static void NTAPI nt_IoTransferActivityId(const GUID *activity_id,
					  const GUID *related_activity_id)
{
	(void)activity_id;
	(void)related_activity_id;
}

static PEPROCESS NTAPI nt_IoGetInitiatorProcess(PVOID file_obj)
{
	(void)file_obj;
	return NULL;
}

struct gb_drv_ext_entry {
	struct list_head list;
	PDRIVER_OBJECT   drv;
	PVOID            client_id;
	PVOID            ext;
};

static DEFINE_SPINLOCK(gb_drv_ext_lock);

static LIST_HEAD(gb_drv_exts);

static NTSTATUS NTAPI nt_IoAllocateDriverObjectExtension(PDRIVER_OBJECT drv, PVOID client_id,
							 ULONG ext_size, PVOID *out_ext)
{
	struct gb_drv_ext_entry *e;
	void *mem;
	unsigned long flags;

	if (!drv || !out_ext)
		return STATUS_INVALID_PARAMETER;
	mem = gb_pool_alloc_common(ext_size ? ext_size : 16, 0x78457244U, true);
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!mem || !e) {
		nt_ExFreePool(mem);
		kfree(e);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	e->drv = drv;
	e->client_id = client_id;
	e->ext = mem;
	spin_lock_irqsave(&gb_drv_ext_lock, flags);
	list_add_tail(&e->list, &gb_drv_exts);
	spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
	*out_ext = mem;
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_IoGetDriverObjectExtension(PDRIVER_OBJECT drv, PVOID client_id)
{
	struct gb_drv_ext_entry *e;
	PVOID found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_drv_ext_lock, flags);
	list_for_each_entry(e, &gb_drv_exts, list) {
		if (e->drv == drv && e->client_id == client_id) {
			found = e->ext;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
	return found;
}

static NTSTATUS NTAPI nt_IoAttachDevice(PDEVICE_OBJECT src, PUNICODE_STRING target_name,
					PDEVICE_OBJECT *attached)
{
	char name_a[GLASSBONE_MAX_NAME];
	PDEVICE_OBJECT target;

	if (!src || !target_name || !attached)
		return STATUS_INVALID_PARAMETER;
	*attached = NULL;
	if (gb_utf16_to_ascii(target_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	target = gb_host_reference_device(name_a);
	if (!target)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	*attached = nt_IoAttachDeviceToDeviceStack(src, target);
	gb_ob_dereference(target);
	return *attached ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

static NTSTATUS NTAPI nt_IoAttachDeviceToDeviceStackSafe(PDEVICE_OBJECT src, PDEVICE_OBJECT target,
							 PDEVICE_OBJECT *attached)
{
	if (!attached)
		return STATUS_INVALID_PARAMETER;
	*attached = nt_IoAttachDeviceToDeviceStack(src, target);
	return *attached ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

static PKEVENT NTAPI nt_IoCreateNotificationEvent(PUNICODE_STRING name, PHANDLE ev_h)
{
	PKEVENT ev = gb_pool_alloc_common(sizeof(KEVENT), 0x76456F49U, true);

	(void)name;
	if (!ev)
		return NULL;
	nt_KeInitializeEvent(ev, 0, 1);
	if (ev_h)
		*ev_h = (HANDLE)ev;
	return ev;
}

static PKEVENT NTAPI nt_IoCreateSynchronizationEvent(PUNICODE_STRING name, PHANDLE ev_h)
{
	PKEVENT ev = gb_pool_alloc_common(sizeof(KEVENT), 0x76456F49U, true);

	(void)name;
	if (!ev)
		return NULL;
	nt_KeInitializeEvent(ev, 1, 1);
	if (ev_h)
		*ev_h = (HANDLE)ev;
	return ev;
}

static NTSTATUS NTAPI nt_IoQueryFullDriverPath(PDRIVER_OBJECT drv, PUNICODE_STRING full_path)
{
	WCHAR *buf;
	static const char prefix[] = "\\SystemRoot\\System32\\drivers\\";
	static const char fallback[] = "\\SystemRoot\\System32\\drivers\\driver.sys";
	int n;

	if (!full_path)
		return STATUS_INVALID_PARAMETER;

	/* Prefer KLDR_DATA_TABLE_ENTRY.FullDllName (+0x48) from DriverObject->DriverSection */
	if (drv && drv->DriverSection) {
		const UNICODE_STRING *ldr_full =
			(const UNICODE_STRING *)((const u8 *)drv->DriverSection + 0x48);

		if (ldr_full->Buffer && ldr_full->Length >= sizeof(WCHAR) &&
		    ldr_full->Length <= 1024U) {
			size_t bytes = ldr_full->Length;

			buf = gb_pool_alloc_common(bytes + sizeof(WCHAR), 0x70446F49U, true);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			memcpy(buf, ldr_full->Buffer, bytes);
			buf[bytes / sizeof(WCHAR)] = 0;
			full_path->Buffer = buf;
			full_path->Length = (USHORT)bytes;
			full_path->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
			return STATUS_SUCCESS;
		}
	}

	/* Fall back to \SystemRoot\System32\drivers\<basename>.sys from DriverName */
	if (drv && drv->DriverName.Buffer && drv->DriverName.Length >= sizeof(WCHAR) &&
	    drv->DriverName.Length <= 512U) {
		size_t wlen = drv->DriverName.Length / sizeof(WCHAR);
		size_t start = 0, i, base_len, total_w;
		bool has_dot = false;

		for (i = 0; i < wlen; i++) {
			if (drv->DriverName.Buffer[i] == L'\\')
				start = i + 1;
		}
		base_len = wlen - start;
		if (base_len > 0 && base_len < 128) {
			for (i = start; i < wlen; i++) {
				if (drv->DriverName.Buffer[i] == L'.')
					has_dot = true;
			}
			total_w = (sizeof(prefix) - 1) + base_len + (has_dot ? 0 : 4);
			buf = gb_pool_alloc_common((total_w + 1) * sizeof(WCHAR), 0x70446F49U, true);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			n = gb_ascii_to_utf16(prefix, buf, sizeof(prefix));
			memcpy(buf + n, drv->DriverName.Buffer + start, base_len * sizeof(WCHAR));
			n += (int)base_len;
			if (!has_dot)
				n += gb_ascii_to_utf16(".sys", buf + n, 5);
			buf[n] = 0;
			full_path->Buffer = buf;
			full_path->Length = (USHORT)(n * sizeof(WCHAR));
			full_path->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
			return STATUS_SUCCESS;
		}
	}

	buf = gb_pool_alloc_common(sizeof(fallback) * sizeof(WCHAR), 0x70446F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_ascii_to_utf16(fallback, buf, sizeof(fallback));
	full_path->Buffer = buf;
	full_path->Length = (USHORT)(n * sizeof(WCHAR));
	full_path->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static PDEVICE_OBJECT NTAPI nt_IoGetAttachedDevice(PDEVICE_OBJECT dev)
{
	while (dev && dev->AttachedDevice)
		dev = dev->AttachedDevice;
	return dev;
}

static PDEVICE_OBJECT NTAPI nt_IoGetBaseFileSystemDeviceObject(PVOID file_obj)
{
	(void)file_obj;
	return NULL;
}

static void NTAPI nt_IoCancelFileOpen(PDEVICE_OBJECT dev, PVOID file_obj)
{
	(void)dev;
	(void)file_obj;
}

static NTSTATUS NTAPI nt_IoVolumeDeviceToGuidPath(PVOID vol_dev, PUNICODE_STRING path)
{
	return nt_IoVolumeDeviceToDosName(vol_dev, path);
}

static NTSTATUS NTAPI nt_IoReplaceFileObjectName(PVOID file_obj, const WCHAR *new_name, USHORT len)
{
	(void)file_obj;
	(void)new_name;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoVerifyVolume(PDEVICE_OBJECT dev, BOOLEAN allow_raw)
{
	(void)dev;
	(void)allow_raw;
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoInitializeIrp(PIRP irp, USHORT pkt_sz, CCHAR stack_sz)
{
	if (!irp || pkt_sz < sizeof(IRP))
		return;
	memset(irp, 0, pkt_sz);
	irp->Type = 6;
	irp->Size = pkt_sz;
	irp->StackCount = stack_sz;
	irp->CurrentLocation = (CCHAR)(stack_sz + 1);
	if (stack_sz > 0 &&
	    pkt_sz >= sizeof(IRP) + (size_t)stack_sz * sizeof(IO_STACK_LOCATION))
		irp->Tail.CurrentStackLocation =
			(PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP)) + stack_sz;
}

static USHORT NTAPI nt_IoSizeOfIrp(CCHAR stack_sz)
{
	return (USHORT)(sizeof(IRP) + (size_t)(stack_sz > 0 ? stack_sz : 1) * sizeof(IO_STACK_LOCATION));
}

static PIRP NTAPI nt_IoMakeAssociatedIrp(PIRP master, CCHAR stack_sz)
{
	(void)master;
	return nt_IoAllocateIrp(stack_sz > 0 ? stack_sz : 1, 0);
}

static NTSTATUS NTAPI nt_IoSetCompletionRoutineEx(PDEVICE_OBJECT dev, PIRP irp, PVOID comp_fn,
						  PVOID ctx, BOOLEAN on_ok, BOOLEAN on_err,
						  BOOLEAN on_cancel)
{
	PIO_STACK_LOCATION next;

	(void)dev;
	if (!irp || !irp->Tail.CurrentStackLocation || irp->CurrentLocation <= 1)
		return STATUS_INVALID_PARAMETER;
	next = irp->Tail.CurrentStackLocation - 1;
	next->CompletionRoutine = comp_fn;
	next->Context = ctx;
	next->Control = 0;
	if (on_ok)
		next->Control |= SL_INVOKE_ON_SUCCESS;
	if (on_err)
		next->Control |= SL_INVOKE_ON_ERROR;
	if (on_cancel)
		next->Control |= SL_INVOKE_ON_CANCEL;
	return STATUS_SUCCESS;
}

static u8 gb_cfg_info_blob[64];

static PVOID NTAPI nt_IoGetConfigurationInformation(void)
{
	return gb_cfg_info_blob;
}

static NTSTATUS NTAPI nt_IoEnumerateDeviceObjectList(PDRIVER_OBJECT drv, PDEVICE_OBJECT *list,
						     ULONG list_sz, PULONG actual_cnt)
{
	ULONG cap = list_sz / sizeof(PDEVICE_OBJECT);
	ULONG n = 0, i = 0;
	PDEVICE_OBJECT dev;

	if (!drv || !actual_cnt)
		return STATUS_INVALID_PARAMETER;
	for (dev = drv->DeviceObject; dev; dev = dev->NextDevice)
		n++;
	*actual_cnt = n;
	if (!list || n > cap)
		return STATUS_BUFFER_TOO_SMALL;
	/* Per WDK, IoEnumerateDeviceObjectList takes an Ob reference on each returned device. */
	for (dev = drv->DeviceObject; dev && i < n; dev = dev->NextDevice, i++) {
		nt_ObfReferenceObject(dev);
		list[i] = dev;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoReportInterruptActive(PVOID params)
{
	(void)params;
}

static void NTAPI nt_IoReportInterruptInactive(PVOID params)
{
	(void)params;
}

/* The memory that a driver attached to its driver object; NULL: that of all */
void gb_drv_ext_forget(PDRIVER_OBJECT driver)
{
	struct gb_drv_ext_entry *e, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_drv_ext_lock, flags);
	list_for_each_entry_safe(e, next, &gb_drv_exts, list) {
		if (driver && e->drv != driver)
			continue;
		list_del(&e->list);
		kfree(e);
	}
	spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
}

void gb_irp_exit(void)
{
	struct gb_irp_activity_entry *a, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry_safe(a, next, &gb_irp_act_list, list) {
		list_del(&a->list);
		kfree(a);
	}
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
	gb_drv_ext_forget(NULL);
}

static const struct nt_export_entry exports[] = {
	{ "IoFileObjectType", (void *)&gb_io_file_object_type },
	{ "IoGetCurrentProcess", (void *)nt_IoGetCurrentProcess },
	{ "IoCreateDriver", (void *)nt_IoCreateDriver },
	{ "IoGetDeviceObjectPointer", (void *)nt_IoGetDeviceObjectPointer },
	{ "IoCreateDevice", (void *)nt_IoCreateDevice },
	{ "IoCreateDeviceSecure", (void *)nt_IoCreateDeviceSecure },
	{ "IoDeleteDevice", (void *)nt_IoDeleteDevice },
	{ "IoCreateSymbolicLink", (void *)nt_IoCreateSymbolicLink },
	{ "IoDeleteSymbolicLink", (void *)nt_IoDeleteSymbolicLink },
	{ "IoCompleteRequest", (void *)nt_IoCompleteRequest },
	{ "IofCompleteRequest", (void *)nt_IoCompleteRequest },
	{ "IoDeviceObjectType", (void *)&gb_ob_device_type },
	{ "IoDriverObjectType", (void *)&gb_io_driver_type },
	{ "IoIs32bitProcess", (void *)nt_IoIs32bitProcess },
	{ "IoIsWdmVersionAvailable", (void *)nt_IoIsWdmVersionAvailable },
	{ "IoGetRequestorProcess", (void *)nt_IoGetRequestorProcess },
	{ "IoGetRequestorProcessId", (void *)nt_IoGetRequestorProcessId },
	{ "IoAllocateIrp", (void *)nt_IoAllocateIrp },
	{ "IoFreeIrp", (void *)nt_IoFreeIrp },
	{ "IoReuseIrp", (void *)nt_IoReuseIrp },
	{ "IoCancelIrp", (void *)nt_IoCancelIrp },
	{ "IofCallDriver", (void *)nt_IofCallDriver },
	{ "IoCallDriver", (void *)nt_IofCallDriver },
	{ "IoForwardIrpSynchronously", (void *)nt_IoForwardIrpSynchronously },
	{ "IoBuildDeviceIoControlRequest", (void *)nt_IoBuildDeviceIoControlRequest },
	{ "IoBuildSynchronousFsdRequest", (void *)nt_IoBuildSynchronousFsdRequest },
	{ "IoAttachDeviceToDeviceStack", (void *)nt_IoAttachDeviceToDeviceStack },
	{ "IoDetachDevice", (void *)nt_IoDetachDevice },
	{ "IoGetAttachedDeviceReference", (void *)nt_IoGetAttachedDeviceReference },
	{ "IoGetRelatedDeviceObject", (void *)nt_IoGetRelatedDeviceObject },
	{ "IoInitializeRemoveLockEx", (void *)nt_IoInitializeRemoveLockEx },
	{ "IoAcquireRemoveLockEx", (void *)nt_IoAcquireRemoveLockEx },
	{ "IoReleaseRemoveLockEx", (void *)nt_IoReleaseRemoveLockEx },
	{ "IoReleaseRemoveLockAndWaitEx", (void *)nt_IoReleaseRemoveLockAndWaitEx },
	{ "IoAllocateErrorLogEntry", (void *)nt_IoAllocateErrorLogEntry },
	{ "IoWriteErrorLogEntry", (void *)nt_IoWriteErrorLogEntry },
	{ "IoFreeErrorLogEntry", (void *)nt_IoFreeErrorLogEntry },
	{ "IoRegisterFileSystem", (void *)nt_IoRegisterFileSystem },
	{ "IoUnregisterFileSystem", (void *)nt_IoUnregisterFileSystem },
	{ "IoValidateDeviceIoControlAccess", (void *)nt_IoValidateDeviceIoControlAccess },
	{ "IoGetTopLevelIrp", (void *)nt_IoGetTopLevelIrp },
	{ "IoSetTopLevelIrp", (void *)nt_IoSetTopLevelIrp },
	{ "IoGetDeviceAttachmentBaseRef", (void *)nt_IoGetDeviceAttachmentBaseRef },
	{ "IoGetLowerDeviceObject", (void *)nt_IoGetLowerDeviceObject },
	{ "IoGetDiskDeviceObject", (void *)nt_IoGetDiskDeviceObject },
	{ "IoGetFileObjectGenericMapping", (void *)nt_IoGetFileObjectGenericMapping },
	{ "IoQueryFileDosDeviceName", (void *)nt_IoQueryFileDosDeviceName },
	{ "IoVolumeDeviceToDosName", (void *)nt_IoVolumeDeviceToDosName },
	{ "IoGetRequestorSessionId", (void *)nt_IoGetRequestorSessionId },
	{ "IoGetCurrentIrpStackLocation", (void *)nt_IoGetCurrentIrpStackLocation },
	{ "IoBuildAsynchronousFsdRequest", (void *)nt_IoBuildAsynchronousFsdRequest },
	{ "IoRegisterFsRegistrationChange", (void *)nt_IoRegisterFsRegistrationChange },
	{ "IoUnregisterFsRegistrationChange", (void *)nt_IoUnregisterFsRegistrationChange },
	{ "IoCreateFile", (void *)nt_IoCreateFile },
	{ "IoCreateFileEx", (void *)nt_IoCreateFileEx },
	{ "IoCreateFileSpecifyDeviceObjectHint", (void *)nt_IoCreateFileSpecifyDeviceObjectHint },
	{ "IoGetStackLimits", (void *)nt_IoGetStackLimits },
	{ "IoGetInitialStack", (void *)nt_IoGetInitialStack },
	{ "IoGetActivityIdIrp", (void *)nt_IoGetActivityIdIrp },
	{ "IoSetActivityIdIrp", (void *)nt_IoSetActivityIdIrp },
	{ "IoGetActivityIdThread", (void *)nt_IoGetActivityIdThread },
	{ "IoSetActivityIdThread", (void *)nt_IoSetActivityIdThread },
	{ "IoClearActivityIdThread", (void *)nt_IoClearActivityIdThread },
	{ "IoPropagateActivityIdToThread", (void *)nt_IoPropagateActivityIdToThread },
	{ "IoAllocateActivityIdIrp", (void *)nt_IoAllocateActivityIdIrp },
	{ "IoFreeActivityIdIrp", (void *)nt_IoFreeActivityIdIrp },
	{ "IoTransferActivityId", (void *)nt_IoTransferActivityId },
	{ "IoGetInitiatorProcess", (void *)nt_IoGetInitiatorProcess },
	{ "IoGetDriverObjectExtension", (void *)nt_IoGetDriverObjectExtension },
	{ "IoAllocateDriverObjectExtension", (void *)nt_IoAllocateDriverObjectExtension },
	{ "IoAttachDevice", (void *)nt_IoAttachDevice },
	{ "IoAttachDeviceToDeviceStackSafe", (void *)nt_IoAttachDeviceToDeviceStackSafe },
	{ "IoCreateNotificationEvent", (void *)nt_IoCreateNotificationEvent },
	{ "IoCreateSynchronizationEvent", (void *)nt_IoCreateSynchronizationEvent },
	{ "IoCreateUnprotectedSymbolicLink", (void *)nt_IoCreateSymbolicLink },
	{ "IoQueryFullDriverPath", (void *)nt_IoQueryFullDriverPath },
	{ "IoGetAttachedDevice", (void *)nt_IoGetAttachedDevice },
	{ "IoGetBaseFileSystemDeviceObject", (void *)nt_IoGetBaseFileSystemDeviceObject },
	{ "IoCancelFileOpen", (void *)nt_IoCancelFileOpen },
	{ "IoVolumeDeviceToGuidPath", (void *)nt_IoVolumeDeviceToGuidPath },
	{ "IoReplaceFileObjectName", (void *)nt_IoReplaceFileObjectName },
	{ "IoVerifyVolume", (void *)nt_IoVerifyVolume },
	{ "IoInitializeIrp", (void *)nt_IoInitializeIrp },
	{ "IoSizeOfIrp", (void *)nt_IoSizeOfIrp },
	{ "IoMakeAssociatedIrp", (void *)nt_IoMakeAssociatedIrp },
	{ "IoSetCompletionRoutineEx", (void *)nt_IoSetCompletionRoutineEx },
	{ "IoGetConfigurationInformation", (void *)nt_IoGetConfigurationInformation },
	{ "RtlVolumeDeviceToDosName", (void *)nt_IoVolumeDeviceToDosName },
	{ "IoEnumerateDeviceObjectList", (void *)nt_IoEnumerateDeviceObjectList },
	{ "IoAllocateIrpEx", (void *)nt_IoAllocateIrpEx },
	{ "IoReportInterruptActive", (void *)nt_IoReportInterruptActive },
	{ "IoReportInterruptInactive", (void *)nt_IoReportInterruptInactive },
	{ "IoQueryFileInformation", (void *)nt_IoQueryFileInformation },
};

const struct gb_export_table gb_io_irp_export_table = GB_EXPORT_TABLE(exports);
