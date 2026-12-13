/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Windows Notification Facility (WNF) kernel state store and subscriptions
 * (docs/KERNEL.md, stage K6a).
 */
#ifndef _GLASSBONE_NT_WNF_H
#define _GLASSBONE_NT_WNF_H

#include <linux/types.h>
#include "nt_abi.h"

int  gb_wnf_init(void);
void gb_wnf_exit(void);

#endif /* _GLASSBONE_NT_WNF_H */
