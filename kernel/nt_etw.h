/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Event Tracing for Windows, the kernel side of NtTraceControl that every
 * process uses (docs/KERNEL.md): provider registration, the notification
 * event, activity ids, the security provider.
 */
#ifndef _GLASSBONE_NT_ETW_H
#define _GLASSBONE_NT_ETW_H

#include "nt_abi.h"

int  gb_etw_init(void);
void gb_etw_boot(void);
void gb_etw_exit(void);

#endif /* _GLASSBONE_NT_ETW_H */
