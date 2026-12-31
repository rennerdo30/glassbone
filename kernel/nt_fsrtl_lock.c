// SPDX-License-Identifier: GPL-2.0-only
/*
 * Byte range locks for file systems of drivers (FILE_LOCK). The rules are those of nt_lock.c; here are the driver's structure
 * and its requests. The driver tells the pages of the structure apart from its own data by nothing but the size.
 */
#include "nt_exports_internal.h"
#include "nt_lock.h"

/* FILE_LOCK_INFO */
struct lock_info {
	s64 start, length;
	u8 exclusive;
	u32 key;
	PVOID file;
	PVOID process;
	s64 end;
};

/* FILE_LOCK. Drivers read fast_io_is_questionable by a macro of the headers. */
struct driver_file_lock {
	PVOID complete_irp;    /* NTSTATUS (PVOID context, PIRP irp), or NULL */
	PVOID unlocked;        /* VOID (PVOID context, struct lock_info *lock), or NULL */
	u8 fast_io_is_questionable;
	u8 unused[3];
	PVOID lock_information;
	struct lock_info last_given;
	u64 last_serial;
	LONG requests;
};

_Static_assert(sizeof(struct lock_info) == 0x30, "FILE_LOCK_INFO size");
_Static_assert(sizeof(struct driver_file_lock) == 0x60, "FILE_LOCK size");

/* A request that waits for its range. The request knows it by IoStatus.Information. */
struct lock_wait {
	refcount_t refs; /* the wait, and the call that began it */
	bool cancelled;
	struct driver_file_lock *lock;
	PIRP irp;
	PVOID context;
	NTSTATUS st;
};

static void NTAPI nt_FsRtlInitializeFileLock(struct driver_file_lock *lock, PVOID complete_irp, PVOID unlocked)
{
	memset(lock, 0, sizeof(*lock));
	lock->complete_irp = complete_irp;
	lock->unlocked = unlocked;
}

static void NTAPI nt_FsRtlUninitializeFileLock(struct driver_file_lock *lock)
{
	gb_unlock_file(lock, NULL, NULL, NULL, NULL, NULL);
	lock->fast_io_is_questionable = 0;
}

static struct driver_file_lock *NTAPI nt_FsRtlAllocateFileLock(PVOID complete_irp, PVOID unlocked)
{
	struct driver_file_lock *lock = gb_pool_alloc_common(sizeof(*lock), 0x6B636C46U /* 'Flck' */, true);

	if (lock)
		nt_FsRtlInitializeFileLock(lock, complete_irp, unlocked);
	return lock;
}

static void NTAPI nt_FsRtlFreeFileLock(struct driver_file_lock *lock)
{
	nt_FsRtlUninitializeFileLock(lock);
	nt_ExFreePool(lock);
}

static struct lock_info told(const struct gb_lock_info *lock)
{
	return (struct lock_info) {
		.start = lock->offset, .length = lock->length, .exclusive = lock->exclusive, .key = lock->key,
		.file = lock->file, .process = lock->process, .end = lock->offset + lock->length - 1,
	};
}

/* ---- Requests ---- */

static NTSTATUS end_request(const struct driver_file_lock *lock, PIRP irp, PVOID context, NTSTATUS st)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = 0;
	if (lock->complete_irp)
		return (NTSTATUS)gb_win64_call2(lock->complete_irp, (uintptr_t)context, (uintptr_t)irp);
	gb_nt_complete_irp(irp);
	return st;
}

static void put_wait(struct lock_wait *w)
{
	if (refcount_dec_and_test(&w->refs))
		kfree(w);
}

static void end_wait(void *arg)
{
	struct lock_wait *w = arg;

	end_request(w->lock, w->irp, w->context, w->st);
	put_wait(w);
}

/* Whoever unlocked is here, or whoever cancels. The routine for cancelling must be over before the request is. */
static void wait_is_over(void *ctx, NTSTATUS st)
{
	struct lock_wait *w = ctx;
	KIRQL irql;

	nt_IoAcquireCancelSpinLock(&irql);
	w->irp->CancelRoutine = NULL;
	nt_IoReleaseCancelSpinLock(irql);
	w->st = st;
	gb_on_worker(end_wait, w);
}

static bool is_wait(void *ctx, void *wait)
{
	return ctx == wait;
}

static void cancel(struct lock_wait *w, PVOID file)
{
	gb_lock_cancel(file, is_wait, w);
	put_wait(w);
}

static void NTAPI cancel_wait(PDEVICE_OBJECT device, PIRP irp)
{
	struct lock_wait *w = (struct lock_wait *)irp->IoStatus.Information;
	PVOID file = irp->Tail.CurrentStackLocation->FileObject;

	(void)device;
	WRITE_ONCE(w->cancelled, true);
	refcount_inc(&w->refs);
	nt_IoReleaseCancelSpinLock(irp->CancelIrql);
	cancel(w, file);
}

static NTSTATUS wait_for_lock(struct driver_file_lock *lock, const struct gb_lock_owner *owner, u64 offset, u64 length,
			      bool exclusive, PIRP irp, PVOID context)
{
	struct lock_wait *w = kmalloc(sizeof(*w), GFP_KERNEL);
	KIRQL irql;
	NTSTATUS st;

	if (!w)
		return end_request(lock, irp, context, STATUS_INSUFFICIENT_RESOURCES);
	*w = (struct lock_wait) { .lock = lock, .irp = irp, .context = context };
	refcount_set(&w->refs, 2);
	/* It may be over before the call returns, so the request is ready for that before. */
	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
	irp->IoStatus.Information = (ULONG_PTR)w;
	nt_IoAcquireCancelSpinLock(&irql);
	irp->CancelRoutine = (PVOID)cancel_wait;
	nt_IoReleaseCancelSpinLock(irql);
	st = gb_lock_range(owner, offset, length, exclusive, wait_is_over, w);
	if (st != STATUS_PENDING)
		wait_is_over(w, st);
	/* From here on the request may be gone. Cancelled before the lock was on the list, nobody has found it there. */
	if (READ_ONCE(w->cancelled))
		cancel(w, owner->file);
	else
		put_wait(w);
	return STATUS_PENDING;
}

static NTSTATUS lock_it(struct driver_file_lock *lock, const struct gb_lock_owner *owner, u64 offset, u64 length,
			bool exclusive, bool fail_immediately, PIRP irp, PVOID context)
{
	NTSTATUS st;

	WRITE_ONCE(lock->fast_io_is_questionable, 1);
	st = gb_lock_range(owner, offset, length, exclusive, NULL, NULL);
	if (st == GB_STATUS_LOCK_NOT_GRANTED && !fail_immediately)
		return wait_for_lock(lock, owner, offset, length, exclusive, irp, context);
	return end_request(lock, irp, context, st);
}

struct unlock_errand {
	const struct driver_file_lock *lock;
	PVOID context;
};

static void tell_unlocked(void *ctx, const struct gb_lock_info *lock)
{
	const struct unlock_errand *e = ctx;
	struct lock_info info = told(lock);

	if (e->lock->unlocked)
		gb_win64_call2(e->lock->unlocked, (uintptr_t)e->context, (uintptr_t)&info);
}

static NTSTATUS unlock_all(struct driver_file_lock *lock, PVOID file, PEPROCESS process, const u32 *key, PVOID context)
{
	struct unlock_errand e = { .lock = lock, .context = context };

	return gb_unlock_file(lock, file, process, key, tell_unlocked, &e) ? STATUS_SUCCESS : GB_STATUS_RANGE_NOT_LOCKED;
}

static NTSTATUS unlock_one(struct driver_file_lock *lock, const struct gb_lock_owner *owner, u64 offset, u64 length, PVOID context)
{
	struct unlock_errand e = { .lock = lock, .context = context };
	const struct gb_lock_info info = {
		.offset = offset, .length = length, .key = owner->key, .file = owner->file, .process = owner->process,
	};
	NTSTATUS st = gb_unlock_range(owner, offset, length);

	if (NT_SUCCESS(st))
		tell_unlocked(&e, &info);
	return st;
}

static PEPROCESS process_of(PIRP irp)
{
	return irp->Tail.Thread && gb_ps_is_thread(irp->Tail.Thread) ? gb_ps_thread_process(irp->Tail.Thread) : gb_ps_current_process();
}

static NTSTATUS NTAPI nt_FsRtlProcessFileLock(struct driver_file_lock *lock, PIRP irp, PVOID context)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const struct gb_lock_owner owner = {
		.file_id = lock, .file = sl->FileObject, .process = process_of(irp), .key = sl->Parameters.LockControl.Key,
	};
	const u64 offset = sl->Parameters.LockControl.ByteOffset;

	switch (sl->MinorFunction) {
	case IRP_MN_LOCK:
		return lock_it(lock, &owner, offset, sl->Parameters.LockControl.Length->QuadPart, sl->Flags & SL_EXCLUSIVE_LOCK,
			       sl->Flags & SL_FAIL_IMMEDIATELY, irp, context);
	case IRP_MN_UNLOCK_SINGLE:
		return end_request(lock, irp, context, unlock_one(lock, &owner, offset, sl->Parameters.LockControl.Length->QuadPart, context));
	case IRP_MN_UNLOCK_ALL:
		return end_request(lock, irp, context, unlock_all(lock, owner.file, owner.process, NULL, context));
	case IRP_MN_UNLOCK_ALL_BY_KEY:
		return end_request(lock, irp, context, unlock_all(lock, owner.file, owner.process, &owner.key, context));
	}
	return end_request(lock, irp, context, STATUS_INVALID_DEVICE_REQUEST);
}

/* ---- Without a request ---- */

static BOOLEAN NTAPI nt_FsRtlPrivateLock(struct driver_file_lock *lock, PVOID file, const s64 *offset, const s64 *length, PEPROCESS process,
					 ULONG key, BOOLEAN fail_immediately, BOOLEAN exclusive, PIO_STATUS_BLOCK iosb, PIRP irp,
					 PVOID context, BOOLEAN already_locked)
{
	const struct gb_lock_owner owner = { .file_id = lock, .file = file, .process = process, .key = key };
	NTSTATUS st;

	(void)already_locked;
	if (irp) {
		iosb->Status = lock_it(lock, &owner, *offset, *length, exclusive, fail_immediately, irp, context);
		return 1;
	}
	WRITE_ONCE(lock->fast_io_is_questionable, 1);
	st = gb_lock_range(&owner, *offset, *length, exclusive, NULL, NULL);
	if (st == GB_STATUS_LOCK_NOT_GRANTED && !fail_immediately)
		return 0; /* it takes a request to wait */
	iosb->Status = st;
	iosb->Information = 0;
	return 1;
}

static NTSTATUS NTAPI nt_FsRtlFastUnlockSingle(struct driver_file_lock *lock, PVOID file, const s64 *offset, const s64 *length,
					       PEPROCESS process, ULONG key, PVOID context, BOOLEAN already_locked)
{
	const struct gb_lock_owner owner = { .file_id = lock, .file = file, .process = process, .key = key };

	(void)already_locked;
	return unlock_one(lock, &owner, *offset, *length, context);
}

static NTSTATUS NTAPI nt_FsRtlFastUnlockAll(struct driver_file_lock *lock, PVOID file, PEPROCESS process, PVOID context)
{
	return unlock_all(lock, file, process, NULL, context);
}

static NTSTATUS NTAPI nt_FsRtlFastUnlockAllByKey(struct driver_file_lock *lock, PVOID file, PEPROCESS process, ULONG key, PVOID context)
{
	return unlock_all(lock, file, process, &key, context);
}

static bool may(const struct driver_file_lock *lock, PVOID file, PVOID process, u32 key, u64 offset, u64 length, bool write)
{
	const struct gb_lock_owner owner = { .file_id = lock, .file = file, .process = process, .key = key };

	return !gb_lock_blocks_io(&owner, offset, length, write);
}

static BOOLEAN NTAPI nt_FsRtlFastCheckLockForRead(struct driver_file_lock *lock, const s64 *offset, const s64 *length, ULONG key,
						  PVOID file, PVOID process)
{
	return may(lock, file, process, key, *offset, *length, false);
}

static BOOLEAN NTAPI nt_FsRtlFastCheckLockForWrite(struct driver_file_lock *lock, const s64 *offset, const s64 *length, ULONG key,
						   PVOID file, PVOID process)
{
	return may(lock, file, process, key, *offset, *length, true);
}

static bool request_may(const struct driver_file_lock *lock, PIRP irp, bool write)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;

	return may(lock, sl->FileObject, process_of(irp), sl->Parameters.ReadWrite.Key, sl->Parameters.ReadWrite.ByteOffset,
		   sl->Parameters.ReadWrite.Length, write);
}

static BOOLEAN NTAPI nt_FsRtlCheckLockForReadAccess(struct driver_file_lock *lock, PIRP irp)
{
	return request_may(lock, irp, false);
}

static BOOLEAN NTAPI nt_FsRtlCheckLockForWriteAccess(struct driver_file_lock *lock, PIRP irp)
{
	return request_may(lock, irp, true);
}

/* Keeping the file open for others although it is locked is the oplock's business, and there are none. */
static BOOLEAN NTAPI nt_FsRtlCheckLockForOplockRequest(struct driver_file_lock *lock, const s64 *file_size)
{
	struct gb_lock_info info;

	return !gb_lock_next(lock, 0, &info) || info.offset >= (u64)*file_size;
}

static struct lock_info *NTAPI nt_FsRtlGetNextFileLock(struct driver_file_lock *lock, BOOLEAN restart)
{
	struct gb_lock_info info;

	if (!gb_lock_next(lock, restart ? 0 : lock->last_serial, &info))
		return NULL;
	lock->last_serial = info.serial;
	lock->last_given = told(&info);
	return &lock->last_given;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlAllocateFileLock", (void *)nt_FsRtlAllocateFileLock },
	{ "FsRtlCheckLockForOplockRequest", (void *)nt_FsRtlCheckLockForOplockRequest },
	{ "FsRtlCheckLockForReadAccess", (void *)nt_FsRtlCheckLockForReadAccess },
	{ "FsRtlCheckLockForWriteAccess", (void *)nt_FsRtlCheckLockForWriteAccess },
	{ "FsRtlFastCheckLockForRead", (void *)nt_FsRtlFastCheckLockForRead },
	{ "FsRtlFastCheckLockForWrite", (void *)nt_FsRtlFastCheckLockForWrite },
	{ "FsRtlFastUnlockAll", (void *)nt_FsRtlFastUnlockAll },
	{ "FsRtlFastUnlockAllByKey", (void *)nt_FsRtlFastUnlockAllByKey },
	{ "FsRtlFastUnlockSingle", (void *)nt_FsRtlFastUnlockSingle },
	{ "FsRtlFreeFileLock", (void *)nt_FsRtlFreeFileLock },
	{ "FsRtlGetNextFileLock", (void *)nt_FsRtlGetNextFileLock },
	{ "FsRtlInitializeFileLock", (void *)nt_FsRtlInitializeFileLock },
	{ "FsRtlPrivateLock", (void *)nt_FsRtlPrivateLock },
	{ "FsRtlProcessFileLock", (void *)nt_FsRtlProcessFileLock },
	{ "FsRtlUninitializeFileLock", (void *)nt_FsRtlUninitializeFileLock },
};

const struct gb_export_table gb_fsrtl_lock_export_table = GB_EXPORT_TABLE(exports);
