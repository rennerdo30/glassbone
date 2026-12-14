/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Kernel ALPC (Advanced Local Procedure Call) ports, cross-process messaging,
 * shmem section views, and native kernel SRM/Power ports (docs/KERNEL.md, stage K6c).
 */
#ifndef _GLASSBONE_NT_ALPC_H
#define _GLASSBONE_NT_ALPC_H

#include <linux/types.h>
#include "nt_abi.h"

extern POBJECT_TYPE gb_alpc_port_type;

int  gb_alpc_init(void);
void gb_alpc_quiesce(void);
void gb_alpc_exit(void);

NTSTATUS gb_alpc_kernel_request_port(PVOID port_obj, const void *msg);
NTSTATUS gb_alpc_kernel_send_wait_reply(PVOID port_obj, const void *send_msg,
					void *recv_msg, size_t *io_buf_len,
					const LARGE_INTEGER *timeout);

#endif /* _GLASSBONE_NT_ALPC_H */
