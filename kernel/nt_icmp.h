/* SPDX-License-Identifier: GPL-2.0-only */
/* Echo requests, the table 4 of IPv4 and IPv6 in \Device\Nsi (nt_icmp.c) */
#ifndef _GLASSBONE_NT_ICMP_H
#define _GLASSBONE_NT_ICMP_H

#include "nt_abi.h"

#define GB_ECHO_KEY_SIZE 32U /* the program's own numbers, which come back with the answer */

/* Both read the memory of the current program. The answer goes to gb_nsi_tell_echo. */
NTSTATUS gb_echo_start(bool v6, u64 key, u32 key_size, u64 data, u32 size);
/* STATUS_NOT_FOUND when the answer has been given */
NTSTATUS gb_echo_cancel(u64 key, u32 key_size);

int gb_echo_init(void);
void gb_echo_exit(void);

#endif
