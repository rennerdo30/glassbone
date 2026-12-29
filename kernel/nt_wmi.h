/* SPDX-License-Identifier: GPL-2.0-only */
/* \Device\WMIDataDevice: programs hear of the events of drivers (nt_wmi.c) */
#ifndef _GLASSBONE_NT_WMI_H
#define _GLASSBONE_NT_WMI_H

#include "nt_abi.h"

void gb_wmi_start(void);
/* Before the drivers are unloaded */
void gb_wmi_stop(void);

/* An event that a program has opened. A KEVENT is at its start. */
bool gb_wmi_is_event(PVOID object);

/* IoWMIWriteEvent */
NTSTATUS gb_wmi_write_event(PVOID event);

/* IoWMIOpenBlock and the questions of drivers. @bytes: the room for the answer, and how much there is */
NTSTATUS gb_wmi_open_block(const GUID *guid, u32 access, PVOID *block);
NTSTATUS gb_wmi_query_block(PVOID block, const UNICODE_STRING *name, void *out, u32 *bytes);

#endif
