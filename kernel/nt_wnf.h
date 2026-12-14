/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Windows Notification Facility (WNF) kernel state store and subscriptions
 * (docs/KERNEL.md, stage K6a).
 */
#ifndef _GLASSBONE_NT_WNF_H
#define _GLASSBONE_NT_WNF_H

#include <linux/types.h>
#include "nt_abi.h"

int  gb_wnf_init(void);
void gb_wnf_exit(void);
NTSTATUS gb_wnf_query_kernel(const u64 *state_name, u64 explicit_scope,
			     u32 *change_stamp, void *buf, u32 *buf_size);

#endif /* _GLASSBONE_NT_WNF_H */
