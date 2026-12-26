/* SPDX-License-Identifier: GPL-2.0-only */
/* Paging files (nt_pagefile.c) */
#ifndef _GLASSBONE_NT_PAGEFILE_H
#define _GLASSBONE_NT_PAGEFILE_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_SYSINFO_PAGEFILE    18U
#define GB_SYSINFO_PAGEFILE_EX 144U

/* `out` and `ret` are user addresses. */
NTSTATUS gb_pagefile_query(u64 out, u32 len, u64 ret, bool ex);
void gb_pagefile_exit(void);

NTSTATUS gb_svc_NtCreatePagingFile(const u64 *a);

#endif /* _GLASSBONE_NT_PAGEFILE_H */
