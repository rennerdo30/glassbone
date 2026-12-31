// SPDX-License-Identifier: GPL-2.0-only
/*
 * Helpers of the I/O manager for file systems: who may open a file together with whom, checks of what programs hand over, and
 * small questions about files and requests. Files on the volumes of Glassbone have their own (nt_file.c).
 */
#include "nt_exports_internal.h"
#include <linux/unaligned.h>
#include "nt_file_ea.h"

#define READS  (0x01U | 0x20U)      /* FILE_READ_DATA, FILE_EXECUTE */
#define WRITES (0x02U | 0x04U)      /* FILE_WRITE_DATA, FILE_APPEND_DATA */
#define DELETES 0x10000U
#define SHARE_READ 1U
#define SHARE_WRITE 2U
#define SHARE_DELETE 4U
#define EA_NAME_MAX 254U

/* SHARE_ACCESS: how many have the file open, and what they do and allow. The file system keeps it and locks it. */
struct share_access {
	ULONG opens, readers, writers, deleters;
	ULONG share_read, share_write, share_delete;
};

static bool takes_part(const FILE_OBJECT *fo)
{
	return fo->read_access || fo->write_access || fo->delete_access;
}

static void note_access(FILE_OBJECT *fo, ACCESS_MASK access, ULONG share)
{
	fo->read_access = !!(access & READS);
	fo->write_access = !!(access & WRITES);
	fo->delete_access = !!(access & DELETES);
	if (!takes_part(fo)) /* whoever only looks at the attributes disturbs nobody */
		return;
	fo->shared_read = !!(share & SHARE_READ);
	fo->shared_write = !!(share & SHARE_WRITE);
	fo->shared_delete = !!(share & SHARE_DELETE);
}

static void count_in(const FILE_OBJECT *fo, struct share_access *s, int by)
{
	if (!takes_part(fo))
		return;
	s->opens += by;
	s->readers += fo->read_access ? by : 0;
	s->writers += fo->write_access ? by : 0;
	s->deleters += fo->delete_access ? by : 0;
	s->share_read += fo->shared_read ? by : 0;
	s->share_write += fo->shared_write ? by : 0;
	s->share_delete += fo->shared_delete ? by : 0;
}

static NTSTATUS NTAPI nt_IoCheckShareAccess(ACCESS_MASK access, ULONG share, FILE_OBJECT *fo,
					    struct share_access *s, BOOLEAN update)
{
	note_access(fo, access, share);
	if (!takes_part(fo))
		return STATUS_SUCCESS;
	if ((fo->read_access && s->share_read < s->opens) || (fo->write_access && s->share_write < s->opens) ||
	    (fo->delete_access && s->share_delete < s->opens) || (s->readers && !fo->shared_read) ||
	    (s->writers && !fo->shared_write) || (s->deleters && !fo->shared_delete))
		return STATUS_SHARING_VIOLATION;
	if (update)
		count_in(fo, s, 1);
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoSetShareAccess(ACCESS_MASK access, ULONG share, FILE_OBJECT *fo, struct share_access *s)
{
	note_access(fo, access, share);
	memset(s, 0, sizeof(*s));
	count_in(fo, s, 1);
}

static void NTAPI nt_IoUpdateShareAccess(FILE_OBJECT *fo, struct share_access *s)
{
	count_in(fo, s, 1);
}

static void NTAPI nt_IoRemoveShareAccess(FILE_OBJECT *fo, struct share_access *s)
{
	count_in(fo, s, -1);
}

static ULONG NTAPI nt_IoIsFileObjectIgnoringSharing(PVOID file)
{
	(void)file; /* IoSetFileObjectIgnoreSharing is not here */
	return 0;
}

/* FILE_FULL_EA_INFORMATION: next, flags, length of the name, length of the value, name, NUL, value */
static NTSTATUS NTAPI nt_IoCheckEaBufferValidity(const u8 *buffer, ULONG bytes, PULONG error_at)
{
	ULONG at = 0, next, size;

	for (;;) {
		const u8 *e = buffer + at;

		*error_at = at;
		if (bytes - at < 9)
			return GB_STATUS_EA_LIST_INCONSISTENT;
		next = get_unaligned_le32(e);
		size = 8 + e[5] + 1 + get_unaligned_le16(e + 6);
		if (e[5] > EA_NAME_MAX || size > bytes - at || e[8 + e[5]])
			return GB_STATUS_EA_LIST_INCONSISTENT;
		if (!next) {
			*error_at = 0;
			return STATUS_SUCCESS;
		}
		if (next != ALIGN(size, 4) || next > bytes - at)
			return GB_STATUS_EA_LIST_INCONSISTENT;
		at += next;
	}
}

/* Whether the caller stays until the request is over */
static ULONG NTAPI nt_IoIsOperationSynchronous(PIRP irp)
{
	const FILE_OBJECT *fo = gb_io_get_current_irp_stack_location(irp)->FileObject;

	if (irp->Flags & IRP_PAGING_IO)
		return !!(irp->Flags & IRP_SYNCHRONOUS_PAGING_IO);
	return (irp->Flags & IRP_SYNCHRONOUS_API) || (fo && (fo->flags & FO_SYNCHRONOUS_IO));
}

static ULONG NTAPI nt_IoIsSystemThread(PETHREAD thread)
{
	return gb_ps_is_system_thread(thread);
}

static ULONG NTAPI nt_IoWithinStackLimits(ULONG_PTR start, SIZE_T bytes)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return start >= low && start <= high && bytes <= high - start;
}

static PVOID NTAPI nt_IoGetSiloParameters(PVOID file)
{
	(void)file; /* there are no containers */
	return NULL;
}

static NTSTATUS NTAPI nt_IoSetFileOrigin(FILE_OBJECT *fo, BOOLEAN remote)
{
	if (!!(fo->flags & FO_REMOTE_ORIGIN) == !!remote)
		return STATUS_INVALID_PARAMETER_MIX;
	fo->flags ^= FO_REMOTE_ORIGIN;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_IoIsFileOriginRemote(const FILE_OBJECT *fo)
{
	return !!(fo->flags & FO_REMOTE_ORIGIN);
}

static const struct nt_export_entry exports[] = {
	{ "IoCheckEaBufferValidity", (void *)nt_IoCheckEaBufferValidity },
	{ "IoCheckShareAccess", (void *)nt_IoCheckShareAccess },
	{ "IoGetSiloParameters", (void *)nt_IoGetSiloParameters },
	{ "IoIsFileObjectIgnoringSharing", (void *)nt_IoIsFileObjectIgnoringSharing },
	{ "IoIsFileOriginRemote", (void *)nt_IoIsFileOriginRemote },
	{ "IoIsOperationSynchronous", (void *)nt_IoIsOperationSynchronous },
	{ "IoIsSystemThread", (void *)nt_IoIsSystemThread },
	{ "IoRemoveShareAccess", (void *)nt_IoRemoveShareAccess },
	{ "IoSetFileOrigin", (void *)nt_IoSetFileOrigin },
	{ "IoSetShareAccess", (void *)nt_IoSetShareAccess },
	{ "IoUpdateShareAccess", (void *)nt_IoUpdateShareAccess },
	{ "IoWithinStackLimits", (void *)nt_IoWithinStackLimits },
};

const struct gb_export_table gb_io_share_export_table = GB_EXPORT_TABLE(exports);
