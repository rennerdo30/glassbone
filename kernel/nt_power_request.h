/* SPDX-License-Identifier: GPL-2.0-only */
/* Power requests (nt_power_request.c) */
#ifndef _GLASSBONE_NT_POWER_REQUEST_H
#define _GLASSBONE_NT_POWER_REQUEST_H

#include "nt_abi.h"

int  gb_power_request_init(void);
void gb_power_request_exit(void);

/* NtPowerInformation(PowerRequestCreate) and (PowerRequestAction) */
NTSTATUS gb_power_request_create(u64 reason, u32 reason_bytes, u64 handle, u32 room);
NTSTATUS gb_power_request_action(u64 action, u32 bytes);

/* What programs want from the computer at the moment, as EXECUTION_STATE: requests that are set, and threads */
#define GB_ES_SYSTEM_REQUIRED   0x00000001U
#define GB_ES_DISPLAY_REQUIRED  0x00000002U
#define GB_ES_AWAYMODE_REQUIRED 0x00000040U
#define GB_ES_CONTINUOUS        0x80000000U

u32 gb_power_execution_state(void);
/* A thread wants something else than before (NtSetThreadExecutionState) */
void gb_power_thread_wants(u32 before, u32 now);

#endif
