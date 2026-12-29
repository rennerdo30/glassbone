/* SPDX-License-Identifier: GPL-2.0-only */
/* \Device\DeviceApi\CMApi (nt_cmapi.c) */
#ifndef _GLASSBONE_NT_CMAPI_H
#define _GLASSBONE_NT_CMAPI_H

#include "nt_abi.h"

NTSTATUS gb_cmapi_ioctl(u32 ioctl_code, u64 in_ptr, u32 in_len, u64 out_ptr, u32 out_len, u64 *out_info);

#endif
