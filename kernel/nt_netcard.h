/* SPDX-License-Identifier: GPL-2.0-only */
/* The network cards of Linux as devices of Windows (nt_netcard.c) */
#ifndef _GLASSBONE_NT_NETCARD_H
#define _GLASSBONE_NT_NETCARD_H

#include <linux/types.h>

/* When the registry is there. After that Linux tells about every change. */
void gb_netcards_start(void);
void gb_netcards_changed(void);
void gb_netcards_stop(void);

/* Fills in what Windows calls these cards. */
struct gb_net_card;
void gb_netcards_name(struct gb_net_card *cards, u32 count);
/* The number that Linux gave the card with this one */
#define GB_NET_NO_CARD 0xffffffffU
u32 gb_netcards_index(u32 number);

#endif
