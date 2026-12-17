/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room kernel Console Driver (ConDrv) for Glassbone.
 *
 * Implements the Windows 10/11 kernel console pseudo-device namespace
 * (Server, Connect, Reference, Input, Output, CurrentIn, CurrentOut, Console)
 * and IOCTL_CONDRV_* (FILE_DEVICE_CONSOLE = 0x50) including
 * IOCTL_CONDRV_ISSUE_USER_IO (0x00500016) console API dispatch.
 */
#ifndef _GLASSBONE_NT_CONDRV_H
#define _GLASSBONE_NT_CONDRV_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_FILE_DEVICE_CONSOLE 0x00000050U

struct gb_condrv_handle;

int gb_condrv_init(void);
void gb_condrv_stop(void);
void gb_condrv_exit(void);

/* Matches absolute NT paths targeting the kernel ConDrv device namespace. */
bool gb_condrv_is_path(const char *nt_path);

/* Matches relative subpaths opened against an existing ConDrv File handle. */
bool gb_condrv_is_rel_subpath(const char *rel_path);

/* Open a ConDrv handle (absolute when parent == NULL, or relative to parent). */
NTSTATUS gb_condrv_open(struct gb_condrv_handle **out,
			struct gb_condrv_handle *parent,
			const char *nt_path,
			u64 ea_ptr, u32 ea_len,
			char *out_canonical_nt, size_t canonical_sz);

/* Handle-close hook (signals server disconnect on Server handle close). */
void gb_condrv_close(struct gb_condrv_handle *h);

/* Final object-delete hook (releases handle and drops server reference). */
void gb_condrv_free(struct gb_condrv_handle *h);

/* Dispatch IOCTL_CONDRV_* on an open ConDrv handle. */
NTSTATUS gb_condrv_ioctl(struct gb_condrv_handle *h,
			 ACCESS_MASK grant,
			 u32 ioctl_code,
			 u64 in_ptr, u32 in_len,
			 u64 out_ptr, u32 out_len,
			 u64 *out_info);

/* Direct NtReadFile / NtWriteFile on ConDrv handles. */
NTSTATUS gb_condrv_read(struct gb_condrv_handle *h,
			u64 user_buf, u32 len, u64 *out_bytes);
NTSTATUS gb_condrv_write(struct gb_condrv_handle *h,
			 u64 user_buf, u32 len, u64 *out_bytes);

/* NtQueryInformationFile on ConDrv handles. */
NTSTATUS gb_condrv_query_info(struct gb_condrv_handle *h,
			      u32 granted_access, u32 mode,
			      u32 info_class, u8 *buf, u32 len,
			      u32 *out_written);

/* Helper exported by nt_file.c so ConDrv can inspect Client handles safely. */
struct gb_condrv_handle *gb_file_ref_condrv(HANDLE h, PVOID *out_obj);

#endif /* _GLASSBONE_NT_CONDRV_H */
