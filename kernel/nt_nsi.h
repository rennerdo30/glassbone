/* SPDX-License-Identifier: GPL-2.0-only */
/* \Device\Nsi: what programs learn about the network (nt_nsi.c) */
#ifndef _GLASSBONE_NT_NSI_H
#define _GLASSBONE_NT_NSI_H

#include "nt_abi.h"
#include "nt_lock.h"

/* A request of the current program. @used: the bytes for its status block */
NTSTATUS gb_nsi_ioctl(PVOID file, u32 code, u64 in, u32 in_size, u64 out, u32 out_size, u64 *used);

/* Requests that wait for a change of the network, and the one that ends them. They work like waits for locks. */
bool gb_nsi_waits(u32 code);
bool gb_nsi_cancels(u32 code);
NTSTATUS gb_nsi_wait(PVOID file, u64 in, u32 in_size, gb_lock_done_fn done, void *context);
unsigned int gb_nsi_cancel(PVOID file, gb_lock_match_fn match, void *arg);
/* The answer to an echo request (nt_icmp.c): a changed entry, whose key the program had chosen */
void gb_nsi_tell_echo(bool v6, const u8 *key, const void *answer, u32 size);
/* Ends all that a file waits for and is registered for. */
void gb_nsi_close(PVOID file);
void gb_nsi_exit(void);

/* How the tables call a card, for its device (nt_netcard.c) */
struct gb_net_card;
GUID gb_nsi_card_guid(const struct gb_net_card *card);
void gb_nsi_card_description(const struct gb_net_card *card, char *out, size_t size);
void gb_nsi_listen(void);
void gb_nsi_renamed(void);

#endif
