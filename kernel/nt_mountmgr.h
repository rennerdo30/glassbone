/* SPDX-License-Identifier: GPL-2.0-only */
/* The mount manager (nt_mountmgr.c) */
#ifndef _GLASSBONE_NT_MOUNTMGR_H
#define _GLASSBONE_NT_MOUNTMGR_H

#include "nt_abi.h"

/* A request of a program; @info is how much of its buffer was written. */
NTSTATUS gb_mountmgr_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64 *info);

#endif
