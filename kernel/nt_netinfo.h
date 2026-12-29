/* SPDX-License-Identifier: GPL-2.0-only */
/* The network of Linux as it is at this moment: cards, addresses, routes (nt_netinfo.c) */
#ifndef _GLASSBONE_NT_NETINFO_H
#define _GLASSBONE_NT_NETINFO_H

#include <linux/if.h>
#include <linux/types.h>

#define GB_NET_ADDRESS_MAX   16U
#define GB_NET_MAC_MAX       32U
#define GB_NET_ALIAS_MAX     256U
#define GB_NET_FOREVER       0xffffffffU /* a lifetime without an end */

struct gb_net_card {
	u32 index;
	u32 mtu;
	bool loopback;
	bool ethernet;
	bool enabled;   /* the owner wants it to work */
	bool connected; /* it does */
	bool filter;    /* not a card but what is above it (nt_nsi.c) */
	u8 mac_length;
	u8 mac[GB_NET_MAC_MAX];
	char name[IFNAMSIZ];
	/* What Windows calls it (nt_netcard.c): the number in its LUID and a name that the user can change */
	u32 number;
	u16 alias_bytes; /* 0: as in Linux */
	u16 alias[GB_NET_ALIAS_MAX];
	u64 in_octets, in_packets, in_multicast, in_errors, in_discards, in_unknown;
	u64 out_octets, out_packets, out_errors, out_discards;
	u64 in_octets6, in_packets6, out_octets6, out_packets6; /* the part of IPv6 */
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

/* A machine on the same network */
enum gb_net_known { GB_NET_UNREACHABLE, GB_NET_ASKING, GB_NET_PROBING, GB_NET_WAITING, GB_NET_STALE, GB_NET_REACHABLE, GB_NET_FIXED };
struct gb_net_neighbour {
	u32 card;
	bool v6;
	bool router;
	u8 known; /* enum gb_net_known */
	u8 address[GB_NET_ADDRESS_MAX];
	u8 mac_length;
	u8 mac[GB_NET_MAC_MAX];
	u32 confirmed; /* since it answered, in hundredths of a second */
};

struct gb_afd_entry;
struct gb_net_info {
	struct gb_net_card *cards;
	struct gb_net_address *addresses;
	struct gb_net_route *routes;
	struct gb_net_neighbour *neighbours;
	u32 card_count, address_count, route_count, neighbour_count;
	struct gb_afd_entry *sockets; /* of Windows programs, instead of the rest */
	u32 socket_count;
};

/* The lists: which to read besides the cards, and which have changed */
#define GB_NET_ADDRESSES  BIT(0)
#define GB_NET_ROUTES     BIT(1)
#define GB_NET_CARDS      BIT(2)
#define GB_NET_NEIGHBOURS BIT(3)
#define GB_NET_ALL        (GB_NET_ADDRESSES | GB_NET_ROUTES | GB_NET_CARDS | GB_NET_NEIGHBOURS)

int gb_net_read(struct gb_net_info *info, u32 lists);
void gb_net_free(struct gb_net_info *info);

/* Where a packet would go, with what the asking program demands */
struct gb_net_target {
	bool v6;
	u8 to[GB_NET_ADDRESS_MAX];
	u8 from[GB_NET_ADDRESS_MAX]; /* zero: any address of this machine */
	u32 card;                    /* the number that Linux gave it, 0: any */
};
struct gb_net_way {
	struct gb_net_info network; /* the cards and one route; none for multicast */
	u32 card;
	u8 source[GB_NET_ADDRESS_MAX];
};

/*
 * Asks Linux. -ENODEV: there is no such card; -EADDRNOTAVAIL: no such address; -EINVAL: loopback from an
 * address of another card; -ENETUNREACH: no way. Free the network after a success.
 */
int gb_net_find_way(struct gb_net_way *way, const struct gb_net_target *target);

/*
 * Lets Linux ask the network for the machine with an address, even if it knows an old answer. That takes some seconds
 * when there is none; @found says so then. @index: the number that Linux gave the card.
 */
int gb_net_find_neighbour(struct gb_net_neighbour *found, bool v6, u32 index, const u8 *address);

/* Calls back, and may sleep there, whenever one of the lists has changed. For one listener. */
int gb_net_listen(void (*changed)(u32 lists));
void gb_net_stop_listening(void);

#endif
