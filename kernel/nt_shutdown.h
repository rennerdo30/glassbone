/* SPDX-License-Identifier: GPL-2.0-only */
/* The end of Windows (nt_shutdown.c) */
#ifndef _GLASSBONE_NT_SHUTDOWN_H
#define _GLASSBONE_NT_SHUTDOWN_H

#include "nt_abi.h"

/* Windows was started in this module */
void gb_windows_started(void);
bool gb_windows_ended(void);

NTSTATUS gb_shutdown_system(u32 action);
NTSTATUS gb_svc_NtShutdownSystem(const u64 *a);
NTSTATUS NTAPI nt_ZwShutdownSystem(ULONG action); /* the same for drivers */

/* The event that says to drivers that Windows ends, with a reference for the caller (PoRequestShutdownEvent) */
NTSTATUS gb_shutdown_event_reference(PVOID *event);
void gb_shutdown_exit(void);

#endif
