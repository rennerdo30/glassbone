/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_AFD_H
#define _GLASSBONE_NT_AFD_H

#include "nt_abi.h"

struct gb_afd;
NTSTATUS gb_afd_open(struct gb_afd **out, u64 ea, u32 len);
void gb_afd_close(struct gb_afd *ep);
void gb_afd_free(struct gb_afd *ep);
NTSTATUS gb_afd_ioctl(struct gb_afd *ep, ACCESS_MASK grant, const u64 *args, u64 *info);
NTSTATUS gb_file_afd_get(HANDLE h, PVOID *ref, struct gb_afd **ep, ACCESS_MASK *grant);

#endif
