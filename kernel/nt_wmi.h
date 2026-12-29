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
#define WMIGUID_QUERY         0x0001U
#define WMIGUID_SET           0x0002U
#define WMIGUID_NOTIFICATION  0x0004U
#define WMIGUID_EXECUTE       0x0010U
#define TRACELOG_CREATE_REALTIME 0x0020U
#define TRACELOG_CREATE_ONDISK   0x0040U
#define TRACELOG_ACCESS_REALTIME 0x0400U
#define WMIGUID_ALL_ACCESS    0x00120FFFU

/* Who may do what with a GUID, or with every one that has no rule of its own. To be freed with kfree(), or NULL */
u8 *gb_wmi_security(const char *guid, u32 *bytes);
/* Whether the caller may do that: WMIGUID_..., TRACELOG_... */
NTSTATUS gb_wmi_check_access(const char *guid, u32 access);

#endif
