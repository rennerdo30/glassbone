/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_SCHEDULER_H
#define _GLASSBONE_NT_SCHEDULER_H

#include "nt_abi.h"

int gb_scheduler_init(void);
void gb_scheduler_exit(void);
NTSTATUS gb_scheduler_create(PEPROCESS owner, u64 out);
NTSTATUS gb_scheduler_set(PETHREAD thread, u64 info, u32 size);
NTSTATUS gb_scheduler_query(PETHREAD thread, u64 *address);
void gb_scheduler_thread_exit(PETHREAD thread);
#endif
