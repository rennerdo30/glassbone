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
void gb_alpc_exit(void);

#endif /* _GLASSBONE_NT_ALPC_H */
