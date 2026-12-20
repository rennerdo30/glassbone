/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Power Manager system services (NtPowerInformation) of glassbone.ko.
 */
#ifndef _GLASSBONE_NT_POWER_H
#define _GLASSBONE_NT_POWER_H

#include <linux/types.h>
#include "nt_abi.h"

struct pid;

NTSTATUS gb_svc_NtPowerInformation(const u64 *a);
void gb_power_pdc_handle_connect(u8 *buf, u32 len);
void gb_power_pdc_handle_request(u8 *buf, u32 len, u32 msg_id);
void gb_power_process_exit(struct pid *owner, u64 exec_id);
void gb_power_exit(void);

#endif /* _GLASSBONE_NT_POWER_H */
