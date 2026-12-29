/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Power Manager system services (NtPowerInformation) of glassbone.ko.
 */
#ifndef _GLASSBONE_NT_POWER_H
#define _GLASSBONE_NT_POWER_H

#include <linux/types.h>
#include "nt_abi.h"

NTSTATUS gb_svc_NtPowerInformation(const u64 *a);
/* ZwPowerInformation: the buffers are the kernel's. */
NTSTATUS gb_power_for_driver(ULONG level, const void *in, ULONG in_size, PVOID out, ULONG room);
void gb_power_pdc_handle_connect(u8 *buf, u32 len);
void gb_power_pdc_handle_request(u8 *buf, u32 len, u32 msg_id);
int  gb_power_init(void);
void gb_power_exit(void);

#endif /* _GLASSBONE_NT_POWER_H */
