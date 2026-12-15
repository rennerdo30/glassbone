/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_AFD_H
#define _GLASSBONE_NT_AFD_H

#include "nt_abi.h"

struct gb_afd;
struct gb_afd_completion {
	PVOID file, event, port;
	u64 key, context;
};

int gb_afd_init(void);
void gb_afd_exit(void);
NTSTATUS gb_afd_open(struct gb_afd **out, bool helper, u64 ea, u32 len);
NTSTATUS gb_afd_cancel(struct gb_afd *ep, u64 iosb, bool extended);
void gb_afd_close(struct gb_afd *ep);
void gb_afd_free(struct gb_afd *ep);
NTSTATUS gb_afd_ioctl(struct gb_afd *ep, ACCESS_MASK grant, const u64 *args, u64 *info,
		      const struct gb_afd_completion *completion);
NTSTATUS gb_file_afd_get(HANDLE h, PVOID *ref, struct gb_afd **ep, ACCESS_MASK *grant);

#endif
