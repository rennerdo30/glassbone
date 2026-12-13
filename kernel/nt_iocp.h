/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Kernel I/O Completion Ports, Wait Completion Packets, and Worker Factories
 * (docs/KERNEL.md, stage K6b).
 */
#ifndef _GLASSBONE_NT_IOCP_H
#define _GLASSBONE_NT_IOCP_H

#include <linux/types.h>
#include "nt_abi.h"

extern POBJECT_TYPE gb_io_completion_type;
extern POBJECT_TYPE gb_wait_pkt_type;
extern POBJECT_TYPE gb_wf_type;

int  gb_iocp_init(void);
void gb_iocp_exit(void);

/* Post a completion packet directly into a referenced kernel IoCompletion object. */
NTSTATUS gb_iocp_post(PVOID iocp_obj, u64 key_ctx, u64 apc_ctx,
		      NTSTATUS status, u64 info);

/* Called by nt_ke.c (outside gb_ke_lock) whenever a dispatcher object signals. */
void gb_iocp_on_object_signaled(DISPATCHER_HEADER *hdr);

#endif /* _GLASSBONE_NT_IOCP_H */
