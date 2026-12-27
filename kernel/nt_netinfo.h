/* SPDX-License-Identifier: GPL-2.0-only */
/* The network of Linux as it is at this moment: cards, addresses, routes (nt_netinfo.c) */
#ifndef _GLASSBONE_NT_NETINFO_H
#define _GLASSBONE_NT_NETINFO_H

#include <linux/if.h>
#include <linux/types.h>

#define GB_NET_ADDRESS_MAX   16U
#define GB_NET_MAC_MAX       32U
#define GB_NET_FOREVER       0xffffffffU /* a lifetime without an end */

struct gb_net_card {
	u32 index;
	u32 mtu;
	bool loopback;
	bool ethernet;
	bool enabled;   /* the owner wants it to work */
	bool connected; /* it does */
	u8 mac_length;
	u8 mac[GB_NET_MAC_MAX];
	char name[IFNAMSIZ];
	u64 in_octets, in_packets, in_multicast, in_errors, in_discards, in_unknown;
	u64 out_octets, out_packets, out_errors, out_discards;
};

struct gb_net_address {
	u32 card; /* its number in the list of cards */
	bool v6;
	bool link_local;
	bool automatic; /* from DHCP or from a router */
	bool tentative; /* still being checked for a double */
	u8 prefix;
	u8 address[GB_NET_ADDRESS_MAX];
	u32 valid, preferred; /* seconds */
	u32 age;              /* since it was set, in hundredths of a second */
};

struct gb_net_route {
	u32 card;
	bool v6;
	bool local;     /* leads to this machine */
	bool on_link;   /* made by the system for an address, not by a user or a router */
	bool automatic;
	u8 prefix;
	u8 destination[GB_NET_ADDRESS_MAX];
	u8 gateway[GB_NET_ADDRESS_MAX]; /* zero: none */
	u32 metric;
};

struct gb_net_info {
	struct gb_net_card *cards;
	struct gb_net_address *addresses;
	struct gb_net_route *routes;
	u32 card_count, address_count, route_count;
};

/* The lists: which to read besides the cards, and which have changed */
#define GB_NET_ADDRESSES BIT(0)
#define GB_NET_ROUTES    BIT(1)
#define GB_NET_CARDS     BIT(2)
#define GB_NET_ALL       (GB_NET_ADDRESSES | GB_NET_ROUTES | GB_NET_CARDS)

int gb_net_read(struct gb_net_info *info, u32 lists);
void gb_net_free(struct gb_net_info *info);

/* Calls back, and may sleep there, whenever one of the lists has changed. For one listener. */
int gb_net_listen(void (*changed)(u32 lists));
void gb_net_stop_listening(void);

#endif
