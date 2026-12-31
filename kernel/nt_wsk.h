/* SPDX-License-Identifier: GPL-2.0-only */
/* Winsock Kernel: sockets for Windows' drivers (nt_wsk.c) */
#ifndef _GLASSBONE_NT_WSK_H
#define _GLASSBONE_NT_WSK_H

#include <linux/types.h>

#include "nt_abi.h"

#define GB_WSK_NAME_MOST 256

/* A computer that a driver looks for (nt_wsk_names.c). @family, @type and @protocol may be 0 for any. */
struct gb_wsk_name {
	WCHAR name[GB_WSK_NAME_MOST]; /* ends with 0 */
	u32 length, flags;
	s32 family, type, protocol;
	__be16 port;
};

/* Nobody has to be asked */
bool gb_wsk_name_is_text(const struct gb_wsk_name *ask);
/* May take long. @result: a list in pool memory */
NTSTATUS gb_wsk_find_name(const struct gb_wsk_name *ask, PVOID *result);
NTSTATUS gb_wsk_address_text(const void *address, u32 length, PUNICODE_STRING node, PUNICODE_STRING service, u32 flags);

/* Offers the interface to drivers through NETIO.SYS, once that is there. */
void gb_wsk_start(void);
/* When no driver runs any more, and before their memory goes: nobody hears of the sockets that are left. */
void gb_wsk_stop(void);

#endif
