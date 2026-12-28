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
struct pid;
void gb_alpc_process_exit(struct pid *owner, u64 exec_id);

/* Explicit previous mode. Only kernel Zw entry points pass true. */
NTSTATUS gb_alpc_NtAlpcCreatePort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcAcceptConnectPort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcConnectPort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcConnectPortEx(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtSecureConnectPort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcDisconnectPort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcSendWaitReceivePort(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcCancelMessage(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcCreatePortSection(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcDeletePortSection(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcCreateSectionView(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcDeleteSectionView(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcCreateSecurityContext(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcDeleteSecurityContext(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcCreateResourceReserve(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcQueryInformation(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcSetInformation(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcQueryInformationMessage(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcOpenSenderProcess(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcOpenSenderThread(bool from_kernel, const u64 *a);
NTSTATUS gb_alpc_NtAlpcImpersonateClientOfPort(bool from_kernel, const u64 *a);

/* Session-trace diagnostics: callers gate them on gb_trace_session. */
void gb_alpc_trace_nonzero(const char *tag, u32 id, const void *buf, size_t len);
/* Defined in nt_exports.c next to the Po PDC callbacks: prints the current
 * contents of image-resident pointers pdc.sys passed to those callbacks. */
void gb_pdc_trace_watch(const char *tag);

NTSTATUS gb_alpc_kernel_request_port(PVOID port_obj, const void *msg);
void gb_alpc_send_process_moved(PVOID port_obj, PEPROCESS process);
void gb_alpc_send_client_died(PVOID port_obj, PETHREAD thread);
NTSTATUS gb_alpc_kernel_send_wait_reply(PVOID port_obj, const void *send_msg,
					void *recv_msg, size_t *io_buf_len,
					const LARGE_INTEGER *timeout);

#endif /* _GLASSBONE_NT_ALPC_H */
