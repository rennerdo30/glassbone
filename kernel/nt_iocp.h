/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Kernel I/O Completion Ports, Wait Completion Packets, and Worker Factories
 * (docs/KERNEL.md, stage K6b).
 */
#ifndef _GLASSBONE_NT_IOCP_H
#define _GLASSBONE_NT_IOCP_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_IOCP_QUERY_STATE  0x0001U
#define GB_IOCP_MODIFY_STATE 0x0002U

extern POBJECT_TYPE gb_io_completion_type;
extern POBJECT_TYPE gb_wait_pkt_type;
extern POBJECT_TYPE gb_wf_type;

struct pid;
struct task_struct;
int  gb_iocp_worker_start(unsigned long arg);
void gb_iocp_worker_exit(struct task_struct *task);
/* There is a thread to start in the program: wakes the one of its tasks that does it. */
void gb_iocp_wake_starter(const struct pid *program);
int  gb_iocp_init(void);
void gb_iocp_quiesce(void);
void gb_iocp_exit(void);

/* Post a completion packet directly into a referenced kernel IoCompletion object. */
NTSTATUS gb_iocp_post(PVOID iocp_obj, u64 key_ctx, u64 apc_ctx,
		      NTSTATUS status, u64 info);

/*
 * A packet that a driver owns and uses again and again. Its routine is called with the packet and the context
 * once the packet has left the port.
 */
PVOID NTAPI gb_IoAllocateMiniCompletionPacket(PVOID routine, PVOID context);
void NTAPI gb_IoFreeMiniCompletionPacket(PVOID packet);
NTSTATUS gb_iocp_post_driver_packet(PVOID iocp_obj, u64 key_ctx, u64 apc_ctx, NTSTATUS status, u64 info, PVOID packet);

/* Kernel-mode entrypoints for Zw*IoCompletion / Zw*WaitCompletionPacket exports. */
NTSTATUS gb_iocp_create_kernel(PHANDLE out_h, ACCESS_MASK desired,
			       ULONG attrs, ULONG concurrency);
NTSTATUS gb_iocp_remove_ex_kernel(HANDLE iocp_h, PVOID entries_out, ULONG count,
				  PULONG removed_out, const s64 *timeout, bool alertable);
NTSTATUS gb_wait_pkt_create_kernel(PHANDLE out_h, ACCESS_MASK desired, ULONG attrs);
NTSTATUS gb_wait_pkt_associate_kernel(HANDLE pkt_h, HANDLE iocp_h, HANDLE target_h,
				      u64 key_ctx, u64 apc_ctx, NTSTATUS io_st,
				      u64 io_info, BOOLEAN *already_sig);
NTSTATUS gb_wait_pkt_cancel_kernel(HANDLE pkt_h, bool remove_sig);

/* Called by nt_ke.c (outside gb_ke_lock) whenever a dispatcher object signals. */
void gb_iocp_on_object_signaled(DISPATCHER_HEADER *hdr);

#endif /* _GLASSBONE_NT_IOCP_H */
