// SPDX-License-Identifier: GPL-2.0-only
/*
 * Opportunistic locks for file systems of drivers. Nobody is granted one: a program that asks hears STATUS_OPLOCK_NOT_GRANTED,
 * which it has to expect, and works without. So there is never one to break, and every request may go on.
 */
#include "nt_exports_internal.h"

#define STATUS_OPLOCK_NOT_GRANTED ((NTSTATUS)0xC00000E2L)

#define FSCTL_REQUEST_OPLOCK_LEVEL_2 0x00090004U
#define FSCTL_REQUEST_OPLOCK         0x00090240U
#define OPLOCK_LEVEL_CACHE_WRITE     4U

/* REQUEST_OPLOCK_INPUT_BUFFER */
struct oplock_request {
	u16 version, length;
	u32 level, flags;
};

static void NTAPI nt_FsRtlInitializeOplock(PVOID *oplock)
{
	*oplock = NULL;
}

static void NTAPI nt_FsRtlUninitializeOplock(PVOID *oplock)
{
	(void)oplock;
}

static NTSTATUS NTAPI nt_FsRtlOplockFsctrl(PVOID *oplock, PIRP irp, ULONG opens)
{
	(void)oplock;
	(void)opens;
	irp->IoStatus.Status = STATUS_OPLOCK_NOT_GRANTED;
	irp->IoStatus.Information = 0;
	gb_nt_complete_irp(irp);
	return STATUS_OPLOCK_NOT_GRANTED;
}

/* Nothing to break or to wait for */
static NTSTATUS NTAPI no_oplock_in_the_way(void)
{
	return STATUS_SUCCESS;
}

static BOOLEAN NTAPI nt_FsRtlOplockIsFastIoPossible(PVOID *oplock)
{
	(void)oplock;
	return 1;
}

static BOOLEAN NTAPI nt_FsRtlCurrentOplock(PVOID *oplock)
{
	(void)oplock;
	return 0;
}

/* Whether others may read at the same time */
static BOOLEAN NTAPI nt_FsRtlOplockIsSharedRequest(PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const struct oplock_request *r = irp->AssociatedIrp.SystemBuffer;
	const ULONG code = sl->Parameters.DeviceIoControl.IoControlCode;

	if (sl->MajorFunction != IRP_MJ_FILE_SYSTEM_CONTROL)
		return 0;
	if (code == FSCTL_REQUEST_OPLOCK_LEVEL_2)
		return 1;
	return code == FSCTL_REQUEST_OPLOCK && r && sl->Parameters.DeviceIoControl.InputBufferLength >= sizeof(*r) &&
	       !(r->level & OPLOCK_LEVEL_CACHE_WRITE);
}

/* Without a key a file object is only like itself. */
static BOOLEAN NTAPI nt_FsRtlOplockKeysEqual(PVOID one, PVOID other)
{
	return one && one == other;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlCheckOplock", (void *)no_oplock_in_the_way },
	{ "FsRtlCheckOplockEx", (void *)no_oplock_in_the_way },
	{ "FsRtlCheckUpperOplock", (void *)no_oplock_in_the_way },
	{ "FsRtlCurrentBatchOplock", (void *)nt_FsRtlCurrentOplock },
	{ "FsRtlCurrentOplock", (void *)nt_FsRtlCurrentOplock },
	{ "FsRtlCurrentOplockH", (void *)nt_FsRtlCurrentOplock },
	{ "FsRtlInitializeOplock", (void *)nt_FsRtlInitializeOplock },
	{ "FsRtlOplockBreakH", (void *)no_oplock_in_the_way },
	{ "FsRtlOplockBreakH2", (void *)no_oplock_in_the_way },
	{ "FsRtlOplockBreakToNone", (void *)no_oplock_in_the_way },
	{ "FsRtlOplockFsctrl", (void *)nt_FsRtlOplockFsctrl },
	{ "FsRtlOplockFsctrlEx", (void *)nt_FsRtlOplockFsctrl },
	{ "FsRtlOplockIsFastIoPossible", (void *)nt_FsRtlOplockIsFastIoPossible },
	{ "FsRtlOplockIsSharedRequest", (void *)nt_FsRtlOplockIsSharedRequest },
	{ "FsRtlOplockKeysEqual", (void *)nt_FsRtlOplockKeysEqual },
	{ "FsRtlUninitializeOplock", (void *)nt_FsRtlUninitializeOplock },
	{ "FsRtlUpperOplockFsctrl", (void *)nt_FsRtlOplockFsctrl },
};

const struct gb_export_table gb_fsrtl_oplock_export_table = GB_EXPORT_TABLE(exports);
