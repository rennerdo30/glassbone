/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The configuration manager (registry) of the glassbone NT kernel
 * (docs/KERNEL.md, K5).
 */
#ifndef _GLASSBONE_NT_CM_H
#define _GLASSBONE_NT_CM_H

#include <linux/types.h>
#include "nt_abi.h"

struct gb_boot;

int  gb_cm_init(void);
void gb_cm_exit(void);
/* GLASSBONE_IOC_BOOT: loads the machine hives of the installation */
int  gb_cm_boot(struct gb_boot *req);

/* Kernel-pointer operations, shared by the Zw* exports and the system services */
NTSTATUS gb_cm_open_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			PHANDLE out);
NTSTATUS gb_cm_query_key(HANDLE h, u32 klass, u8 *buf, u32 cap, u32 *needed);
NTSTATUS gb_cm_enumerate_key(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed);
NTSTATUS gb_cm_query_value(HANDLE h, const WCHAR *name, size_t chars, u32 klass, u8 *buf,
			   u32 cap, u32 *needed);
NTSTATUS gb_cm_enumerate_value(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed);

#endif /* _GLASSBONE_NT_CM_H */
