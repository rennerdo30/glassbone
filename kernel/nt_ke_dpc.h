/* SPDX-License-Identifier: GPL-2.0-only */
/* Interrupt levels, deferred procedure calls and timers of drivers, see nt_ke_dpc.c and nt_ke_timer.c. */
#ifndef _GLASSBONE_NT_KE_DPC_H
#define _GLASSBONE_NT_KE_DPC_H

#include <linux/types.h>
#include "nt_abi.h"

struct gb_loaded_driver;
struct gb_wfpu_thread;

KIRQL gb_irql(void);
KIRQL NTAPI nt_KfRaiseIrql(KIRQL irql);
void NTAPI nt_KeLowerIrql(KIRQL irql);
/* Takes back the level and the processors that a driver has left on this thread. False when there was nothing. */
bool gb_irql_reset(void);

void NTAPI gb_dpc_initialize(PKDPC dpc, PKDEFERRED_ROUTINE routine, PVOID context);
/* From any context. It runs on @cpu unless the driver has chosen a processor. False when it is in a queue already. */
bool gb_dpc_insert(PKDPC dpc, PVOID arg1, PVOID arg2, unsigned int cpu);
/* Waits until all DPCs that are in a queue now have run. */
void gb_dpc_flush(void);
struct gb_wfpu_thread *gb_dpc_wfpu(void); /* of a thread that runs DPCs, or NULL */
int  gb_dpc_init(void);
void gb_dpc_exit(void);

/* Takes the timers of a driver out of the queue, or all of them. */
void gb_timers_forget(struct gb_loaded_driver *drv);
int  gb_timers_init(void);
void gb_timers_exit(void);

#endif /* _GLASSBONE_NT_KE_DPC_H */
