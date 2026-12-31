/* SPDX-License-Identifier: GPL-2.0-only */
/* \Device\Nsi: what programs learn about the network (nt_nsi.c) */
#ifndef _GLASSBONE_NT_NSI_H
#define _GLASSBONE_NT_NSI_H

#include "nt_abi.h"
#include "nt_lock.h"

/* The questions: about which table, and which parts of its rows */
enum { GB_NSI_PARTS = 4 }; /* the key, what can be set, what changes by itself, what stays */

struct gb_nsi_part {
	u64 data;
	u32 size, pad;
};
struct gb_nsi_question {
	u64 unknown[2];
	u64 module, table;
	u32 store, action;
};
struct gb_nsi_list {
	struct gb_nsi_question about;
	struct gb_nsi_part part[GB_NSI_PARTS];
	u64 count;
};
struct gb_nsi_row {
	struct gb_nsi_question about;
	struct gb_nsi_part part[GB_NSI_PARTS];
};
struct gb_nsi_set {
	struct gb_nsi_question about;
	struct gb_nsi_part key, value;
};
struct gb_nsi_value {
	struct gb_nsi_question about;
	struct gb_nsi_part key;
	u64 part;
	u64 data;
	u32 size, offset;
};

/* @module: which one, as a number (enum nsi_module). @driver: the memory in the question is a driver's. */
enum { GB_NSI_IPV4 = 0x00, GB_NSI_IPV6 = 0x01, GB_NSI_UDP = 0x02, GB_NSI_TCP = 0x03, GB_NSI_NDIS = 0x11 };
NTSTATUS gb_nsi_list(u8 module, struct gb_nsi_list *ask, bool driver);
NTSTATUS gb_nsi_row(u8 module, const struct gb_nsi_row *ask, bool driver);
NTSTATUS gb_nsi_value(u8 module, const struct gb_nsi_value *ask, bool driver);
NTSTATUS gb_nsi_change_for_driver(u8 module, const struct gb_nsi_set *ask);
u32 gb_nsi_table_sizes(u8 module, u32 number, u32 sizes[GB_NSI_PARTS]);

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
