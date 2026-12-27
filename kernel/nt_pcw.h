/* SPDX-License-Identifier: GPL-2.0-only */
/* Performance counters of the kernel, behind Windows' own pcw.sys (nt_pcw.c) */
#ifndef _GLASSBONE_NT_PCW_H
#define _GLASSBONE_NT_PCW_H

#include "nt_abi.h"

/* After drivers were loaded: when pcw.sys is among them, it gets the kernel's own counter sets. */
void gb_pcw_start(void);

/* What ntoskrnl exports to drivers */
NTSTATUS NTAPI gb_PcwRegister(PVOID *registration, PVOID information);
void NTAPI gb_PcwUnregister(PVOID registration);
NTSTATUS NTAPI gb_PcwCreateInstance(PVOID *instance, PVOID registration, PUNICODE_STRING name, ULONG count, PVOID data);
void NTAPI gb_PcwCloseInstance(PVOID instance);
NTSTATUS NTAPI gb_PcwAddInstance(PVOID buffer, PUNICODE_STRING name, ULONG id, ULONG count, PVOID data);

#endif
