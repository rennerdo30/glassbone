// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\Nsi: what programs learn about the network. nsi.dll sends the questions, for iphlpapi and for the
 * services that watch the network. The answers are rows of tables, made from the Linux network.
 *
 * A row has up to four parts: its key, what an owner can set (rw), what changes by itself (dynamic) and what
 * stays (static). The caller says how large it takes each part to be, and is refused when that is wrong. The
 * layouts, the sizes and the refusals are measured on Windows 11.
 *
 * A program can also wait until a table changes. Such a request ends when Linux tells about a change that
 * the table shows, or when the program cancels it. Those that want to hear about every change register with
 * the service "nsi", and the service registers here. It gets one call for each entry that came, went or
 * changed, and passes it on.
 *
 * An echo request is an entry that a program adds to a table (nt_icmp.c). Some settings of a card are only for
 * Windows' own services: which network it leads to, whether that is a private one, whether the internet is there.
 *
 * Not done: changes to the network of Linux, open connections, and the smaller structures of 32-bit programs.
 */
#include <linux/in.h>
#include <linux/jhash.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <net/flow.h>
#include <net/ipv6.h>
#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_icmp.h"
#include "nt_lrpc.h"
#include "nt_netcard.h"
#include "nt_netinfo.h"
#include "nt_nsi.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_wow64.h"

#define IOCTL_GET_PARAMETER    0x00120007U
#define IOCTL_GET_ROW          0x0012000FU
#define IOCTL_LIST             0x0012001BU
#define IOCTL_WAIT_FOR_CHANGE  0x0012003FU
#define IOCTL_CANCEL_WAIT      0x00120040U
#define IOCTL_REGISTER         0x0012001FU
#define IOCTL_DEREGISTER       0x00120023U
#define IOCTL_SET_PARAMETER    0x0012000BU
#define IOCTL_SET_ROW          0x00120013U

#define STATUS_WRONG_SIZE      ((NTSTATUS)0xC0000206L) /* STATUS_INVALID_BUFFER_SIZE */

/* Values of netioapi.h, ipifcons.h and nldef.h */
#define TYPE_OTHER             1U
#define TYPE_ETHERNET          6U
#define TYPE_LOOPBACK          24U
#define ACCESS_LOOPBACK        1U
#define ACCESS_BROADCAST       2U
#define ACCESS_POINT_TO_POINT  3U
#define CONNECTION_DEDICATED   1U
#define STATUS_UP              1U
#define STATUS_DOWN            2U
#define MEDIUM_ETHERNET        0U
#define MEDIUM_LOOPBACK        17U
#define PHYSICAL_ETHERNET      14U
#define OPERATION_NO_MEDIUM    2U
#define OPERATION_DORMANT      5U
#define DUPLEX_FULL            2U
#define CARD_IS_HARDWARE       0x21U
#define CARD_IS_FILTER         0x02U
#define ORIGIN_MANUAL          1U
#define ORIGIN_WELL_KNOWN      2U
#define ORIGIN_DHCP            3U
#define ORIGIN_ROUTER          4U
#define SUFFIX_LINK_LAYER      4U
#define DAD_TENTATIVE          1U
#define DAD_PREFERRED          4U
#define PROTOCOL_LOCAL         2U
#define PROTOCOL_MANAGEMENT    3U
#define ROUTE_MANUAL           0U
#define ROUTE_WELL_KNOWN       1U
#define ROUTE_ROUTER           3U

#define COMPARTMENT            1U  /* there is one network */
#define SPEED_LOOPBACK         1073741824ULL
#define SPEED_ETHERNET         1000000000ULL /* Linux does not say it here */
#define METRIC_LOOPBACK        75U
#define METRIC_ETHERNET        25U
#define METRIC_ON_LINK         256U
#define TICKS_PER_CENTISECOND  100000ULL /* FILETIME */
#define NANOSECONDS_PER_TICK   100ULL
#define FILETIME_OF_1970       116444736000000000ULL

#define TEXT_CHARS             257U
struct counted_text {
	u16 bytes;
	u16 text[TEXT_CHARS];
};

struct hardware_address {
	u16 length;
	u8 bytes[GB_NET_MAC_MAX];
};

/* ndis table 0: a card with its counters */
struct card_rw {
	GUID network;
	u32 wanted;
	struct counted_text alias;
	struct hardware_address address;
	u8 rest[522];
};
struct card_dynamic {
	u32 status, operation, connected, duplex, mtu, flags;
	u64 send_speed, receive_speed;
	u64 unknown[2];
	u64 in_unknown, in_discards, in_errors;
	u64 in_octets, in_unicast, in_multicast, in_broadcast;
	u64 out_octets, out_unicast, out_multicast, out_broadcast;
	u64 out_errors, out_discards;
	u64 in_unicast_octets, in_multicast_octets, in_broadcast_octets;
	u64 out_unicast_octets, out_multicast_octets, out_broadcast_octets;
	u32 compartment, rest;
};
struct card_static {
	u32 index;
	struct counted_text description;
	u32 type, access, direction, connection;
	GUID guid;
	u16 has_connector;
	struct hardware_address permanent;
	u32 flags, medium, physical_medium;
};

/* ndis table 1: the same without counters, for lists */
struct brief_dynamic {
	u32 compartment;
	GUID network;
	struct counted_text alias;
	u32 status, operation, mtu;
	struct hardware_address address, permanent;
	u32 wanted, rest;
	u64 send_speed, receive_speed;
	u32 flags, connected, duplex, rest2;
} __packed;
struct brief_static {
	u32 index;
	struct counted_text description;
	u32 type, access, direction, connection;
	GUID guid;
	u32 has_connector, flags, medium, physical_medium;
};

/* ip table 7: a card as IPv4 or IPv6 sees it */
#define ZONES         4U
#define WIDE_SCOPES   10U
struct ip_card_rw {
	u8 unknown[5];
	u8 watch_neighbours, automatic_metric, unknown2;
	u8 unknown3[2];
	u8 managed, other_settings;
	u32 unknown4;
	u32 category; /* public, private, or that of a domain */
	u32 router_discovery;
	u32 unknown5;
	u32 metric;
	u32 reachable_ms, retransmit_ms, path_mtu_ms, double_checks;
	u32 link_local, link_local_ms;
	u32 zones[ZONES];
	u32 wide_scopes[WIDE_SCOPES];
	u32 unknown6;
	u32 unknown7;
	u32 mtu;
	u32 site_prefix;
	u32 unknown8[7];
	u32 unknown9;
	u32 unknown10;
	u32 unknown11[5];
	u32 unknown12;
	u32 signature_kind;
	GUID signature; /* of the network that the card leads to */
	u32 internet;
	u32 unknown14;
	u32 unknown15;
	u8 unknown16;
	u8 restrictions;
	u8 unknown16b[2];
	u32 unknown17;
	u32 unknown18;
	u32 unknown19;
	u32 unknown20;
};
struct ip_card_dynamic {
	u32 index, compartment;
	u32 wakes;
	u32 reachable_ms;
	u32 connected;
	u8 rest[68];
};
struct ip_card_static {
	u8 finds_neighbours, finds_routers, unknown, unknown2;
	u32 type;
	u64 unknown3;
	u64 hardware;
	u64 unknown4;
};

/* ip table 18: what went through a card. The key can name a part of it, but there are none here. */
struct traffic_key {
	u64 card, part;
};
struct traffic {
	u64 operation;
	u64 in_octets, out_octets, in_packets, out_packets;
	u64 rest[7];
};

/* ip tables 11 and 20: a machine on the same network. The second one asks the network. */
struct neighbour_key {
	u64 card, part;
	u8 address[GB_NET_ADDRESS_MAX];
};
struct neighbour_dynamic {
	u32 known;
	u32 reachable_ms; /* since then */
	u8 router, unreachable;
	u16 mac_length;
	u32 in_list;
};
#define NEIGHBOUR4_KEY_SIZE   24U
#define NEIGHBOUR_MANY        1U /* the last part of a row: multicast */
#define NEIGHBOUR_ONE4        5U
#define NEIGHBOUR_ONE6        11U
#define MAC_LENGTH            6U
#define MS_PER_CENTISECOND    10U

/* ip table 10: an address of a card */
struct address4_key {
	u64 card;
	u8 address[4];
	u32 rest;
};
struct address6_key {
	u64 card;
	u8 address[16];
};
struct address_rw {
	u32 valid, preferred, prefix_origin, suffix_origin;
	u8 prefix, rest[3];
	u32 rest2[2];
};
struct address_dynamic {
	u32 scope, state;
};

/* ip table 16: a route */
struct route4_key {
	u32 compartment;
	u8 destination[4];
	u8 prefix, rest[15];
	u64 card, card2;
	u8 gateway[4];
	u32 rest2;
};
struct route6_key {
	u32 compartment;
	u8 destination[16];
	u8 prefix, rest[19];
	u64 card, card2;
	u8 gateway[16];
};
struct route_rw {
	u32 site_prefix;
	u32 valid, preferred, metric, protocol;
	u8 local, automatic_address, publish, immortal;
	u8 unknown[3], unknown2;
	u32 rest;
};
struct route4_dynamic {
	u32 age, unknown[3];
	u8 own_address[4];
};
struct route6_dynamic {
	u32 age, unknown[3];
	u8 own_address[16];
};
struct route_static {
	u32 origin, index;
};

/* ip table 0: the best way to an address. Its answer is a route without some of its fields, and an address. */
struct way4_key {
	u32 compartment;
	u8 to[4];
	u32 zone;
	u8 from[4];
	u32 from_zone, rest;
	u64 card;
};
struct way6_key {
	u32 compartment;
	u8 to[16];
	u32 zone;
	u8 from[16];
	u32 from_zone, rest;
	u64 card;
};
#define WAY_RW_SIZE offsetof(struct route_rw, rest)
struct way4 {
	struct route4_key route;
	u8 rw[WAY_RW_SIZE];
	u32 age;
	u8 own_address[4];
	struct route_static fixed;
	u32 zone;
	u8 from[4];
	u32 rest;
};
struct way6 {
	struct route6_key route;
	u8 rw[WAY_RW_SIZE];
	u32 age;
	u8 own_address[16];
	struct route_static fixed;
	u32 zone;
	u8 from[16];
	u32 rest;
};

enum part { KEY, RW, DYNAMIC, STATIC, PARTS };
#define LARGEST_ROW 2048U

struct row {
	u8 *part[PARTS]; /* all zero before the table fills them */
};

/* Which list of the network a table shows */
enum source { NOTHING, NETWORK, CARDS, ADDRESSES, ROUTES, NEIGHBOURS, SOCKETS };

struct table {
	u8 module;
	u8 number;
	bool v6;
	enum source source;
	u16 sizes[PARTS];
	void (*fill)(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row);
};

/* ---- Rows ---- */

/*
 * On Windows filters stand above every card, and each is an entry of its own. The service that knows the state of the
 * networks ("netprofm") finds a card only when something is above it. In Linux that is the scheduler of the card's packets.
 */
#define FILTER_NAME  "-QoS Packet Scheduler-0000"
#define FILTER_INDEX 0x10000U /* and the number of the card */

static u64 card_luid(const struct gb_net_card *card)
{
	const u64 type = card->loopback ? TYPE_LOOPBACK : card->ethernet ? TYPE_ETHERNET : TYPE_OTHER;

	return type << 48 | (u64)(card->loopback ? 0 : card->number) << 24;
}

static u32 card_type(const struct gb_net_card *card)
{
	return (u32)(card_luid(card) >> 48);
}

/* The same for a card as long as Linux gives it the same name */
GUID gb_nsi_card_guid(const struct gb_net_card *card)
{
	GUID guid = { 0x67626e69U, (u16)card_type(card), 0x4000, { 0x80 } };
	const u32 length = strlen(card->name), hash = jhash(card->name, length, 0), more = jhash(card->name, length, 1);

	guid.Data4[1] = card->filter;
	memcpy(&guid.Data4[2], &hash, sizeof(hash));
	memcpy(&guid.Data4[6], &more, sizeof(u16));
	return guid;
}

static const GUID the_network = { 0x67626e65U, 0x7400, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };

static __printf(2, 3) void set_text(struct counted_text *out, const char *format, ...)
{
	char text[96];
	va_list args;
	int chars;

	va_start(args, format);
	vscnprintf(text, sizeof(text), format, args);
	va_end(args);
	chars = gb_ascii_to_utf16(text, out->text, TEXT_CHARS - 1);
	out->bytes = chars > 0 ? (u16)(chars * sizeof(u16)) : 0;
}

static void set_alias(struct counted_text *out, const struct gb_net_card *card)
{
	if (card->loopback)
		set_text(out, "Loopback Pseudo-Interface 1");
	else
		set_text(out, "%s", card->name);
	if (card->alias_bytes) {
		out->bytes = card->alias_bytes;
		memcpy(out->text, card->alias, card->alias_bytes);
	}
	if (card->filter) {
		const u32 at = out->bytes / sizeof(u16);
		const int more = gb_ascii_to_utf16(FILTER_NAME, out->text + at, TEXT_CHARS - at);

		out->bytes += max(more, 0) * sizeof(u16);
	}
}

void gb_nsi_card_description(const struct gb_net_card *card, char *out, size_t size)
{
	if (card->loopback)
		strscpy(out, "Software Loopback Interface 1", size);
	else
		snprintf(out, size, "Linux Network Adapter (%s)%s", card->name, card->filter ? FILTER_NAME : "");
}

static void set_description(struct counted_text *out, const struct gb_net_card *card)
{
	char text[96];

	gb_nsi_card_description(card, text, sizeof(text));
	set_text(out, "%s", text);
}

static void set_hardware(struct hardware_address *out, const struct gb_net_card *card)
{
	out->length = card->mac_length;
	memcpy(out->bytes, card->mac, card->mac_length);
}

static bool card_works(const struct gb_net_card *card)
{
	return card->enabled && card->connected;
}

static u64 card_speed(const struct gb_net_card *card)
{
	return card->loopback ? SPEED_LOOPBACK : card_works(card) ? SPEED_ETHERNET : 0;
}

static u32 card_access(const struct gb_net_card *card)
{
	return card->loopback ? ACCESS_LOOPBACK : card->ethernet ? ACCESS_BROADCAST : ACCESS_POINT_TO_POINT;
}

static void fill_card(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_card *card = &info->cards[entry];
	struct card_rw *rw = (struct card_rw *)row->part[RW];
	struct card_dynamic *dynamic = (struct card_dynamic *)row->part[DYNAMIC];
	struct card_static *fixed = (struct card_static *)row->part[STATIC];

	*(u64 *)row->part[KEY] = card_luid(card);
	rw->network = the_network;
	rw->wanted = card->enabled ? STATUS_UP : STATUS_DOWN;
	set_alias(&rw->alias, card);
	set_hardware(&rw->address, card);
	dynamic->status = card_works(card) ? STATUS_UP : STATUS_DOWN;
	dynamic->operation = card_works(card) ? 0 : OPERATION_NO_MEDIUM;
	dynamic->connected = card->connected ? 1 : 2;
	dynamic->duplex = card->ethernet ? DUPLEX_FULL : 0;
	dynamic->mtu = card->mtu;
	dynamic->send_speed = dynamic->receive_speed = card_speed(card);
	dynamic->in_unknown = card->in_unknown;
	dynamic->in_discards = card->in_discards;
	dynamic->in_errors = card->in_errors;
	dynamic->in_octets = card->in_octets;
	dynamic->in_multicast = card->in_multicast;
	dynamic->in_unicast = card->in_packets - min(card->in_multicast, card->in_packets);
	dynamic->out_octets = card->out_octets;
	dynamic->out_unicast = card->out_packets;
	dynamic->out_errors = card->out_errors;
	dynamic->out_discards = card->out_discards;
	dynamic->in_unicast_octets = card->in_octets;
	dynamic->out_unicast_octets = card->out_octets;
	dynamic->compartment = COMPARTMENT;
	fixed->index = card->index;
	set_description(&fixed->description, card);
	fixed->type = card_type(card);
	fixed->access = card_access(card);
	fixed->connection = CONNECTION_DEDICATED;
	fixed->guid = gb_nsi_card_guid(card);
	fixed->has_connector = card->ethernet && !card->filter;
	set_hardware(&fixed->permanent, card);
	fixed->flags = card->filter ? CARD_IS_FILTER : card->ethernet ? CARD_IS_HARDWARE : 0;
	fixed->medium = card->loopback ? MEDIUM_LOOPBACK : MEDIUM_ETHERNET;
	fixed->physical_medium = card->ethernet ? PHYSICAL_ETHERNET : 0;
}

static void fill_brief(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_card *card = &info->cards[entry];
	struct brief_dynamic *dynamic = (struct brief_dynamic *)row->part[DYNAMIC];
	struct brief_static *fixed = (struct brief_static *)row->part[STATIC];

	*(u64 *)row->part[KEY] = card_luid(card);
	dynamic->compartment = COMPARTMENT;
	dynamic->network = the_network;
	set_alias(&dynamic->alias, card);
	dynamic->status = card_works(card) ? STATUS_UP : STATUS_DOWN;
	dynamic->operation = card_works(card) ? 0 : OPERATION_NO_MEDIUM;
	dynamic->mtu = card->mtu;
	set_hardware(&dynamic->address, card);
	set_hardware(&dynamic->permanent, card);
	dynamic->wanted = card->enabled ? STATUS_UP : STATUS_DOWN;
	dynamic->send_speed = dynamic->receive_speed = card_speed(card);
	dynamic->connected = card->connected ? 1 : 2;
	dynamic->duplex = card->ethernet ? DUPLEX_FULL : 0;
	fixed->index = card->index;
	set_description(&fixed->description, card);
	fixed->type = card_type(card);
	fixed->access = card_access(card);
	fixed->connection = CONNECTION_DEDICATED;
	fixed->guid = gb_nsi_card_guid(card);
	fixed->has_connector = card->ethernet && !card->filter;
	fixed->flags = card->filter ? CARD_IS_FILTER : card->ethernet ? CARD_IS_HARDWARE : 0;
	fixed->medium = card->loopback ? MEDIUM_LOOPBACK : MEDIUM_ETHERNET;
	fixed->physical_medium = card->ethernet ? PHYSICAL_ETHERNET : 0;
}

/* The number of a card leads to its key. */
/* Which of the entries is above which */
struct stack_key {
	u32 above, below;
};
static void fill_stack(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const u32 filter = info->cards[entry].index;

	*(struct stack_key *)row->part[KEY] = (struct stack_key){ filter, filter & ~FILTER_INDEX };
}

static void fill_index(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	*(u32 *)row->part[KEY] = info->cards[entry].index;
	*(u64 *)row->part[STATIC] = card_luid(&info->cards[entry]);
}

/* The settings that Linux does not have are those of a new installation of Windows. */
/* What services keep with a card, for each protocol on its own */
#define NOT_KNOWN 0xffffffffU
struct card_settings {
	struct list_head node;
	u64 card;
	bool v6;
	u32 category, signature_kind, internet;
	GUID signature;
	u8 restrictions;
};
static DEFINE_MUTEX(settings_lock);
static LIST_HEAD(all_settings);

/* settings_lock held */
static struct card_settings *find_settings(u64 card, bool v6)
{
	struct card_settings *s;

	list_for_each_entry(s, &all_settings, node)
		if (s->card == card && s->v6 == v6)
			return s;
	return NULL;
}

static void fill_settings(struct ip_card_rw *rw, u64 card, bool v6)
{
	const struct card_settings *s;

	mutex_lock(&settings_lock);
	s = find_settings(card, v6);
	rw->category = s ? s->category : NOT_KNOWN;
	rw->internet = s ? s->internet : NOT_KNOWN;
	if (s) {
		rw->signature_kind = s->signature_kind;
		rw->signature = s->signature;
		rw->restrictions = s->restrictions;
	}
	mutex_unlock(&settings_lock);
}

static void fill_ip_card(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_card *card = &info->cards[entry];
	struct ip_card_rw *rw = (struct ip_card_rw *)row->part[RW];
	struct ip_card_dynamic *dynamic = (struct ip_card_dynamic *)row->part[DYNAMIC];
	struct ip_card_static *fixed = (struct ip_card_static *)row->part[STATIC];
	u32 i;

	*(u64 *)row->part[KEY] = card_luid(card);
	rw->watch_neighbours = !card->loopback;
	rw->automatic_metric = 1;
	rw->managed = rw->other_settings = !table->v6;
	rw->router_discovery = table->v6 ? 1 : 2; /* enabled; controlled by DHCP */
	rw->metric = card->loopback ? METRIC_LOOPBACK : METRIC_ETHERNET;
	rw->reachable_ms = 30000;
	rw->retransmit_ms = 1000;
	rw->path_mtu_ms = 600000;
	rw->double_checks = card->loopback ? 0 : table->v6 ? 1 : 3;
	rw->link_local = table->v6 ? 2 : 1; /* always on; delayed */
	rw->link_local_ms = table->v6 ? 0 : 6500;
	for (i = 0; i < ZONES; i++)
		rw->zones[i] = card->index;
	for (i = 0; i < WIDE_SCOPES; i++)
		rw->wide_scopes[i] = 1;
	rw->unknown7 = 1;
	rw->mtu = card->loopback ? 0xffffffffU : card->mtu;
	rw->site_prefix = 64;
	rw->unknown9 = 1800;
	rw->unknown10 = 1;
	rw->unknown12 = 3;
	rw->unknown15 = 1000;
	rw->unknown17 = 1;
	rw->unknown19 = 1;
	fill_settings(rw, card_luid(card), table->v6);
	dynamic->index = card->index;
	dynamic->compartment = COMPARTMENT;
	dynamic->reachable_ms = 30000;
	dynamic->connected = card_works(card);
	fixed->finds_neighbours = fixed->finds_routers = !card->loopback;
	fixed->unknown = 1;
	fixed->type = card_type(card);
	fixed->hardware = card->loopback ? 0 : card_luid(card);
}

static void fill_traffic(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_card *card = &info->cards[entry];
	struct traffic_key *key = (struct traffic_key *)row->part[KEY];
	struct traffic *t = (struct traffic *)row->part[DYNAMIC];

	key->card = key->part = card_luid(card);
	t->operation = card_works(card) ? STATUS_UP : OPERATION_DORMANT;
	if (table->v6) {
		t->in_octets = card->in_octets6;
		t->out_octets = card->out_octets6;
		t->in_packets = card->in_packets6;
		t->out_packets = card->out_packets6;
	} else {
		t->in_octets = card->in_octets - min(card->in_octets, card->in_octets6);
		t->out_octets = card->out_octets - min(card->out_octets, card->out_octets6);
		t->in_packets = card->in_packets - min(card->in_packets, card->in_packets6);
		t->out_packets = card->out_packets - min(card->out_packets, card->out_packets6);
	}
}

/* ip table 24: signs of the internet that the network code itself has seen. It does not look for any. */
static void fill_signs(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	*(u64 *)row->part[KEY] = card_luid(&info->cards[entry]);
}

static bool is_multicast(bool v6, const u8 *address)
{
	return v6 ? address[0] == 0xff : ipv4_is_multicast(*(const __be32 *)address);
}

static void fill_found(struct row *row, const struct gb_net_neighbour *n)
{
	struct neighbour_dynamic *d = (struct neighbour_dynamic *)row->part[DYNAMIC];

	memcpy(row->part[RW], n->mac, sizeof(n->mac));
	d->known = n->known;
	d->reachable_ms = n->known == GB_NET_FIXED ? 0 : n->confirmed * MS_PER_CENTISECOND;
	d->router = n->router;
	d->unreachable = n->known == GB_NET_UNREACHABLE;
	d->mac_length = n->mac_length;
}

static void fill_neighbour(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_neighbour *n = &info->neighbours[entry];
	struct neighbour_key *key = (struct neighbour_key *)row->part[KEY];

	key->card = key->part = card_luid(&info->cards[n->card]);
	memcpy(key->address, n->address, n->v6 ? 16 : 4);
	fill_found(row, n);
	((struct neighbour_dynamic *)row->part[DYNAMIC])->in_list = 1;
	*(u32 *)row->part[STATIC] = is_multicast(n->v6, n->address) ? NEIGHBOUR_MANY : n->v6 ? NEIGHBOUR_ONE6 : NEIGHBOUR_ONE4;
}

static void fill_address(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_address *address = &info->addresses[entry];
	const struct gb_net_card *card = &info->cards[address->card];
	struct address_rw *rw = (struct address_rw *)row->part[RW];
	struct address_dynamic *dynamic = (struct address_dynamic *)row->part[DYNAMIC];
	const u64 now = ktime_get_real_ns() / NANOSECONDS_PER_TICK + FILETIME_OF_1970;

	*(u64 *)row->part[KEY] = card_luid(card);
	memcpy(row->part[KEY] + sizeof(u64), address->address, table->v6 ? 16 : 4);
	rw->valid = address->valid;
	rw->preferred = address->preferred;
	if (card->loopback) {
		rw->prefix_origin = rw->suffix_origin = ORIGIN_WELL_KNOWN;
	} else if (address->link_local) {
		rw->prefix_origin = ORIGIN_WELL_KNOWN;
		rw->suffix_origin = SUFFIX_LINK_LAYER;
	} else if (address->automatic) {
		rw->prefix_origin = table->v6 ? ORIGIN_ROUTER : ORIGIN_DHCP;
		rw->suffix_origin = table->v6 ? SUFFIX_LINK_LAYER : ORIGIN_DHCP;
	} else {
		rw->prefix_origin = rw->suffix_origin = ORIGIN_MANUAL;
	}
	rw->prefix = address->prefix;
	dynamic->scope = address->link_local && table->v6 ? card->index : 0;
	dynamic->state = address->tentative ? DAD_TENTATIVE : DAD_PREFERRED;
	*(u64 *)row->part[STATIC] = now - (u64)address->age * TICKS_PER_CENTISECOND;
}

static void fill_route(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	static const u8 no_gateway[GB_NET_ADDRESS_MAX];
	const struct gb_net_route *route = &info->routes[entry];
	const struct gb_net_card *card = &info->cards[route->card];
	/* a route of the system to one address: this machine or a broadcast */
	const bool single = route->on_link && route->prefix == (table->v6 ? 128 : 32);
	const bool over_gateway = memcmp(route->gateway, no_gateway, sizeof(no_gateway));
	const u8 *next = single ? route->destination : route->gateway;
	struct route_rw *rw = (struct route_rw *)row->part[RW];
	struct route_static *fixed = (struct route_static *)row->part[STATIC];

	if (table->v6) {
		struct route6_key *key = (struct route6_key *)row->part[KEY];

		key->compartment = COMPARTMENT;
		memcpy(key->destination, route->destination, sizeof(key->destination));
		key->prefix = route->prefix;
		key->card = key->card2 = card_luid(card);
		memcpy(key->gateway, route->gateway, sizeof(key->gateway));
		if (single || over_gateway)
			memcpy(((struct route6_dynamic *)row->part[DYNAMIC])->own_address, next, sizeof(key->destination));
	} else {
		struct route4_key *key = (struct route4_key *)row->part[KEY];

		key->compartment = COMPARTMENT;
		memcpy(key->destination, route->destination, sizeof(key->destination));
		key->prefix = route->prefix;
		key->card = key->card2 = card_luid(card);
		memcpy(key->gateway, route->gateway, sizeof(key->gateway));
		if (single || over_gateway)
			memcpy(((struct route4_dynamic *)row->part[DYNAMIC])->own_address, next, sizeof(key->destination));
	}
	rw->valid = rw->preferred = GB_NET_FOREVER;
	/* Programs add the metric of the card, so that has to come off the one of Linux. */
	rw->metric = route->on_link ? METRIC_ON_LINK : route->metric > METRIC_ETHERNET ? route->metric - METRIC_ETHERNET : 0;
	rw->protocol = route->on_link ? PROTOCOL_LOCAL : PROTOCOL_MANAGEMENT;
	rw->local = single;
	rw->automatic_address = 1;
	rw->immortal = !route->on_link;
	rw->unknown[0] = rw->unknown[1] = 1;
	rw->unknown[2] = route->on_link;
	fixed->origin = is_multicast(route->v6, route->destination) ? ROUTE_WELL_KNOWN : table->v6 && route->automatic ? ROUTE_ROUTER : ROUTE_MANUAL;
	fixed->index = card->index;
}

/*
 * The name servers that routers announce with IPv6. In Linux programs listen for them, and put them where all name
 * servers are (gbctl hands these on), so the kernel never has any.
 */
#define ANNOUNCED_SERVERS_SIZE 0x34cU
static void fill_announced_servers(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	*(u64 *)row->part[KEY] = card_luid(&info->cards[entry]);
}

/* Connections and listeners of TCP, ports of UDP */
struct connection_key {
	u8 local[GB_AFD_INET_BYTES], peer[GB_AFD_INET_BYTES];
};
struct connection_dynamic {
	u32 state, alive, unknown;
	u32 offload; /* 6 where there is no connection */
	u32 since;   /* milliseconds */
	u32 pad;
};
struct connection_static {
	u8 scaled, unknown[2], both;
	u32 send_scale, receive_scale;
	u32 process;
	u64 made, module;
};
struct port_dynamic {
	u8 peer[GB_AFD_INET_BYTES];
	u32 unknown;
};
struct port_static {
	u32 process, unknown;
	u64 made, module, unknown2;
};

static void fill_connection(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_afd_entry *e = &info->sockets[entry];
	const bool listens = e->state == GB_AFD_LISTENS;
	struct connection_key *key = (struct connection_key *)row->part[KEY];

	memcpy(key->local, e->local, sizeof(key->local));
	memcpy(key->peer, e->peer, sizeof(key->peer));
	*(struct connection_dynamic *)row->part[DYNAMIC] = (struct connection_dynamic){
		.state = e->state, .alive = 1, .offload = listens ? 6 : 0, .since = e->since };
	*(struct connection_static *)row->part[STATIC] = (struct connection_static){
		.scaled = e->scaled, .both = e->both, .send_scale = e->send_scale, .receive_scale = e->receive_scale,
		.process = e->process, .made = e->made };
}

static void fill_bound(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_afd_entry *e = &info->sockets[entry];
	struct connection_key *key = (struct connection_key *)row->part[KEY];

	memcpy(key->local, e->bound, sizeof(key->local));
	memcpy(key->peer, e->bound, sizeof(u16)); /* the family */
	*(struct connection_dynamic *)row->part[DYNAMIC] = (struct connection_dynamic){ .state = GB_AFD_BOUND, .alive = 1, .offload = 6 };
	*(struct connection_static *)row->part[STATIC] = (struct connection_static){ .process = e->process, .made = e->made };
}

static void fill_port(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_afd_entry *e = &info->sockets[entry];

	memcpy(row->part[KEY], e->local, sizeof(e->local));
	memcpy(((struct port_dynamic *)row->part[DYNAMIC])->peer, e->peer, sizeof(e->peer));
	*(struct port_static *)row->part[STATIC] = (struct port_static){ .process = e->process, .made = e->made };
}

/* A network with everything that belongs to it: its loopback card and its name */
struct network_rw {
	u8 type, revision;
	u16 bytes;
	u32 rest;
	u64 loopback;
	GUID loopback_network, loopback_guid;
	struct counted_text loopback_description, loopback_alias;
	GUID guid;
	struct counted_text name;
	u32 unknown[2]; /* 1 and 4 for the first network */
	GUID identifier;
};
#define NETWORK_ROW_TYPE     0xADU
#define NETWORK_ROW_REVISION 3U
static const GUID network_identifier = {
	0x67626e69U, 0, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, COMPARTMENT }
};

static void fill_network(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	const struct gb_net_card loopback = { .loopback = true, .name = "lo" };
	struct network_rw *n = (struct network_rw *)row->part[RW];

	BUILD_BUG_ON(sizeof(*n) != 0x668);
	*(u32 *)row->part[KEY] = COMPARTMENT;
	n->type = NETWORK_ROW_TYPE;
	n->revision = NETWORK_ROW_REVISION;
	n->bytes = sizeof(*n);
	n->loopback = card_luid(&loopback);
	n->loopback_network = the_network;
	n->loopback_guid = gb_nsi_card_guid(&loopback);
	set_description(&n->loopback_description, &loopback);
	set_alias(&n->loopback_alias, &loopback);
	n->guid = n->identifier = network_identifier;
	set_text(&n->name, "Default Compartment");
	n->unknown[0] = 1;
	n->unknown[1] = 4;
}

/* ---- Tables ---- */

enum nsi_module { IPV4 = GB_NSI_IPV4, IPV6 = GB_NSI_IPV6, UDP = GB_NSI_UDP, TCP = GB_NSI_TCP, NDIS = GB_NSI_NDIS };

/* NPI_MODULEID of a module: its number is the last byte of Data1 */
struct module_id {
	u16 length;
	u16 rest;
	u32 type;
	GUID guid;
};
static const struct module_id any_module = {
	.length = sizeof(struct module_id), .type = 1,
	.guid = { 0xeb004a00U, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } },
};

#define TABLE_NETWORK         7U
#define TABLE_STACK           14U
#define TABLE_ECHOES          4U /* of IPv4 and IPv6 */
#define TABLE_IP_CARDS        7U
#define ACTION_CHANGE         0U
#define ACTION_EXACTLY        0U /* the entry with this key, not the first or the next one */
#define ACTION_ADD            6U
#define ACTION_REMOVE         7U
#define TABLE_CONNECTIONS_ALL 3U /* with the listeners */
#define TABLE_CONNECTIONS     4U
#define TABLE_LISTENERS       5U
#define TABLE_BOUND           35U /* ports that programs have, also for connections */

static const struct table tables[] = {
	{ NDIS, 0, false, CARDS, { 8, sizeof(struct card_rw), sizeof(struct card_dynamic), sizeof(struct card_static) }, fill_card },
	{ NDIS, 1, false, CARDS, { 8, 0, sizeof(struct brief_dynamic), sizeof(struct brief_static) }, fill_brief },
	{ NDIS, 2, false, CARDS, { 4, 0, 0, 8 }, fill_index },
	{ IPV4, 7, false, CARDS, { 8, sizeof(struct ip_card_rw), sizeof(struct ip_card_dynamic), sizeof(struct ip_card_static) }, fill_ip_card },
	{ IPV6, 7, true, CARDS, { 8, sizeof(struct ip_card_rw), sizeof(struct ip_card_dynamic), sizeof(struct ip_card_static) }, fill_ip_card },
	{ IPV4, 10, false, ADDRESSES, { sizeof(struct address4_key), sizeof(struct address_rw), sizeof(struct address_dynamic), 8 }, fill_address },
	{ IPV6, 10, true, ADDRESSES, { sizeof(struct address6_key), sizeof(struct address_rw), sizeof(struct address_dynamic), 8 }, fill_address },
	{ IPV4, 16, false, ROUTES, { sizeof(struct route4_key), sizeof(struct route_rw), sizeof(struct route4_dynamic), sizeof(struct route_static) }, fill_route },
	{ IPV6, 16, true, ROUTES, { sizeof(struct route6_key), sizeof(struct route_rw), sizeof(struct route6_dynamic), sizeof(struct route_static) }, fill_route },
	{ IPV6, 33, true, CARDS, { 8, 0, ANNOUNCED_SERVERS_SIZE, 0 }, fill_announced_servers },
	{ IPV4, 11, false, NEIGHBOURS, { NEIGHBOUR4_KEY_SIZE, GB_NET_MAC_MAX, sizeof(struct neighbour_dynamic), 4 }, fill_neighbour },
	{ IPV6, 11, true, NEIGHBOURS, { sizeof(struct neighbour_key), GB_NET_MAC_MAX, sizeof(struct neighbour_dynamic), 4 }, fill_neighbour },
	{ IPV4, 18, false, CARDS, { sizeof(struct traffic_key), 0, sizeof(struct traffic), 0 }, fill_traffic },
	{ IPV6, 18, true, CARDS, { sizeof(struct traffic_key), 0, sizeof(struct traffic), 0 }, fill_traffic },
	{ IPV4, 24, false, CARDS, { 8, 0, 1, 0 }, fill_signs },
	{ IPV6, 24, true, CARDS, { 8, 0, 1, 0 }, fill_signs },
	{ UDP, 1, false, SOCKETS, { GB_AFD_INET_BYTES, 0, sizeof(struct port_dynamic), sizeof(struct port_static) }, fill_port },
	{ TCP, TABLE_CONNECTIONS_ALL, false, SOCKETS, { sizeof(struct connection_key), 0, sizeof(struct connection_dynamic), sizeof(struct connection_static) }, fill_connection },
	{ TCP, TABLE_CONNECTIONS, false, SOCKETS, { sizeof(struct connection_key), 0, sizeof(struct connection_dynamic), sizeof(struct connection_static) }, fill_connection },
	{ TCP, TABLE_LISTENERS, false, SOCKETS, { sizeof(struct connection_key), 0, sizeof(struct connection_dynamic), sizeof(struct connection_static) }, fill_connection },
	{ TCP, TABLE_BOUND, false, SOCKETS, { sizeof(struct connection_key), 0, sizeof(struct connection_dynamic), sizeof(struct connection_static) }, fill_bound },
	{ NDIS, TABLE_STACK, false, CARDS, { sizeof(struct stack_key), 0, 0, 0 }, fill_stack },
	{ NDIS, TABLE_NETWORK, false, NETWORK, { 4, sizeof(struct network_rw), 0, 0 }, fill_network },
	/* Always empty: anycast and multicast addresses, neighbours */
	{ IPV4, 8, false, NOTHING, { 16, 0, 0, 0 } },
	{ IPV6, 8, true, NOTHING, { 24, 0, 0, 0 } },
	{ IPV4, 9, false, NOTHING, { 16, 0, 12, 4 } },
	{ IPV6, 9, true, NOTHING, { 24, 0, 12, 4 } },
};

/*
 * Single values: the identifier of a network, the network of this thread, of a session, and the
 * number that belongs to an identifier.
 */
#define TABLE_THREAD_NETWORK   8U
#define TABLE_SESSION_NETWORK  9U
#define TABLE_NETWORK_NUMBER   11U
#define NETWORK_IDENTIFIER_AT  offsetof(struct network_rw, identifier)
struct thread_network {
	u32 compartment, scope;
};

/* The same in a 32-bit program (nt_wow64.h) */
#define QUESTION_FORM "ppppdd"
#define PART_FORM     "pdx"
#define ROW_FORM      QUESTION_FORM PART_FORM PART_FORM PART_FORM PART_FORM
#define SET_FORM      QUESTION_FORM PART_FORM PART_FORM
#define LIST_FORM     ROW_FORM "p"
#define VALUE_FORM    QUESTION_FORM PART_FORM "ppdd"
#define WAIT_FORM     "ppppp"

struct registration_request {
	u64 unknown;
	u64 module, table;
	u64 routine; /* for drivers */
	u64 unknown2[2];
	u64 whose, client;
	u64 handle; /* where the handle goes */
};
struct deregistration_request {
	u64 unknown;
	u64 module, table;
	u64 handle, unknown2;
};
struct wait_request {
	u64 unknown;
	u64 module, table;
	u64 overlapped, device;
};

/* A program that waits for a change of one of these lists */
struct waiting {
	struct list_head node;
	PVOID file;
	u32 lists;
	gb_lock_done_fn done;
	void *context;
};

/* The tables that tell about changes. Nothing ever changes in those without a list. */
static const struct {
	u8 module, table;
	u32 lists;
} watched[] = {
	{ NDIS, 0, GB_NET_CARDS }, { NDIS, 1, GB_NET_CARDS }, { NDIS, 6, 0 }, { NDIS, 7, 0 }, { NDIS, 17, 0 },
	{ IPV4, 4, 0 }, { IPV4, 7, GB_NET_CARDS }, { IPV4, 10, GB_NET_ADDRESSES }, { IPV4, 11, GB_NET_NEIGHBOURS },
	{ IPV4, 16, GB_NET_ROUTES }, { IPV4, 23, 0 }, { IPV4, 26, 0 }, { IPV4, 36, 0 },
	{ IPV6, 4, 0 }, { IPV6, 7, GB_NET_CARDS }, { IPV6, 10, GB_NET_ADDRESSES }, { IPV6, 11, GB_NET_NEIGHBOURS }, { IPV6, 13, 0 },
	{ IPV6, 16, GB_NET_ROUTES }, { IPV6, 17, 0 }, { IPV6, 23, 0 }, { IPV6, 26, 0 }, { IPV6, 33, 0 }, { IPV6, 36, 0 },
	{ TCP, 32, 0 },
};

/* A table that the service "nsi" wants to hear about */
struct registration {
	struct list_head node;
	PVOID file;
	u64 handle;
	u8 module;
	u32 table;
};

static DEFINE_MUTEX(waiting_lock);
static LIST_HEAD(registrations);
static u64 last_handle;
static LIST_HEAD(all_waiting);
static bool listening;

/* What the caller wants from which rows */
static u32 lists_for(enum source source)
{
	return source == ADDRESSES ? GB_NET_ADDRESSES : source == ROUTES ? GB_NET_ROUTES : source == NEIGHBOURS ? GB_NET_NEIGHBOURS : 0;
}

/* The filters are behind the cards. */
static int add_filters(struct gb_net_info *info)
{
	struct gb_net_card *more = krealloc_array(info->cards, 2 * info->card_count, sizeof(*more), GFP_KERNEL);
	const u32 cards = info->card_count;
	u32 i;

	if (!more)
		return cards ? -ENOMEM : 0;
	info->cards = more;
	for (i = 0; i < cards; i++)
		if (more[i].ethernet) {
			more[info->card_count] = more[i];
			more[info->card_count].index |= FILTER_INDEX;
			more[info->card_count].number |= FILTER_INDEX;
			more[info->card_count++].filter = true;
		}
	return 0;
}

static int read_lists(const struct table *table, struct gb_net_info *info)
{
	int rc;

	if (table->source != SOCKETS) {
		rc = gb_net_read(info, lists_for(table->source));
		if (!rc && table->module == NDIS)
			rc = add_filters(info);
		if (rc)
			gb_net_free(info);
		return rc;
	}
	memset(info, 0, sizeof(*info));
	return gb_afd_snapshot(table->module == TCP, &info->sockets, &info->socket_count);
}

static u32 entry_count(const struct table *table, const struct gb_net_info *info)
{
	switch (table->source) {
	case NETWORK:
		return 1;
	case SOCKETS:
		return info->socket_count;
	case CARDS:
		return info->card_count;
	case ADDRESSES:
		return info->address_count;
	case NEIGHBOURS:
		return info->neighbour_count;
	case ROUTES:
		return info->route_count;
	default:
		return 0;
	}
}

/* One list holds the entries of both protocols. */
static bool entry_belongs(const struct table *table, const struct gb_net_info *info, u32 entry)
{
	if (table->source == SOCKETS && table->module == TCP) {
		const struct gb_afd_entry *e = &info->sockets[entry];

		if (table->number == TABLE_BOUND)
			return e->own_port;
		return e->state != GB_AFD_BOUND &&
		       (table->number == TABLE_CONNECTIONS_ALL || (e->state == GB_AFD_LISTENS) == (table->number == TABLE_LISTENERS));
	}
	if (table->module == NDIS && table->number == TABLE_STACK)
		return info->cards[entry].filter;
	if (table->source == ADDRESSES)
		return info->addresses[entry].v6 == table->v6;
	if (table->source == NEIGHBOURS)
		return info->neighbours[entry].v6 == table->v6;
	return table->source != ROUTES || info->routes[entry].v6 == table->v6;
}

static bool row_init(const struct table *table, struct row *row)
{
	u8 *at = kzalloc(LARGEST_ROW, GFP_KERNEL);
	int i;

	for (i = 0; at && i < PARTS; i++) {
		row->part[i] = at;
		at += ALIGN(table->sizes[i], 8);
	}
	return at;
}

static void row_make(const struct table *table, const struct gb_net_info *info, u32 entry, struct row *row)
{
	memset(row->part[KEY], 0, LARGEST_ROW);
	table->fill(table, info, entry, row);
}

static NTSTATUS read_module_id(u64 from, u8 *module)
{
	struct module_id id;

	if (copy_from_user(&id, u64_to_user_ptr(from), sizeof(id)))
		return STATUS_ACCESS_VIOLATION;
	*module = (u8)id.guid.Data1;
	id.guid.Data1 &= ~0xffU;
	if (id.length != any_module.length || id.type != any_module.type ||
	    memcmp(&id.guid, &any_module.guid, sizeof(id.guid)) ||
	    (*module != IPV4 && *module != IPV6 && *module != UDP && *module != TCP && *module != NDIS))
		return STATUS_NOT_SUPPORTED;
	return STATUS_SUCCESS;
}

static const struct table *find_table(u8 module, u64 number)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(tables); i++)
		if (tables[i].module == module && tables[i].number == number)
			return &tables[i];
	return NULL;
}

/* @wanted: the parts that the caller asks for, the key only when @key says so */
static NTSTATUS check_sizes(const struct table *table, const struct gb_nsi_part *wanted, bool key_needed)
{
	int i;

	if (wanted[KEY].size ? wanted[KEY].size != table->sizes[KEY] : key_needed)
		return STATUS_INVALID_PARAMETER;
	for (i = RW; i < PARTS; i++) {
		if (!wanted[i].size)
			continue;
		if (wanted[i].size < table->sizes[i])
			return STATUS_BUFFER_TOO_SMALL;
		if (wanted[i].size > table->sizes[i] && table->source != SOCKETS)
			return STATUS_WRONG_SIZE;
	}
	return STATUS_SUCCESS;
}

/* The memory of who asks: a program, or a driver (nt_nsi_driver.c) */
static bool take(bool driver, void *to, u64 from, size_t size)
{
	if (!driver)
		return !copy_from_user(to, u64_to_user_ptr(from), size);
	memcpy(to, (const void *)(uintptr_t)from, size);
	return true;
}

static bool give(bool driver, u64 to, const void *from, size_t size)
{
	if (!driver)
		return !copy_to_user(u64_to_user_ptr(to), from, size);
	memcpy((void *)(uintptr_t)to, from, size);
	return true;
}

static NTSTATUS copy_row(const struct table *table, const struct row *row, const struct gb_nsi_part *wanted, u64 at,
			 int first, bool driver)
{
	int i;

	for (i = first; i < PARTS; i++)
		if (wanted[i].size && !give(driver, wanted[i].data + at * wanted[i].size, row->part[i], table->sizes[i]))
			return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* ---- Questions ---- */

/*
 * Reads a request of @bytes, or the one of a 32-bit program. It may be longer. Nobody looks at the size of the
 * output, and the answer says that it used @bytes, to 32-bit programs too.
 */
static NTSTATUS read_request(void *ask, u32 bytes, u64 in, u32 in_size, const char *form)
{
	const bool narrow = gb_wow64_caller();

	if (in_size < (narrow ? gb_wow64_size(form) : bytes))
		return STATUS_INVALID_PARAMETER;
	if (narrow)
		return gb_wow64_get(ask, u64_to_user_ptr(in), form);
	return copy_from_user(ask, u64_to_user_ptr(in), bytes) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* All rows, as many as there is room for. Says how many there are. */
NTSTATUS gb_nsi_list(u8 module, struct gb_nsi_list *ask, bool driver)
{
	const struct table *table = find_table(module, ask->about.table);
	struct gb_net_info info;
	struct row row;
	u64 found = 0;
	u32 entry;
	NTSTATUS st;

	if (!table || !ask->about.action || ask->about.store > 1 || (ask->count && !ask->part[KEY].size))
		return STATUS_INVALID_PARAMETER;
	if (table->fill == fill_index)
		return STATUS_NOT_IMPLEMENTED;
	if (table->fill == fill_announced_servers)
		return STATUS_INVALID_PARAMETER;
	st = check_sizes(table, ask->part, ask->part[RW].size || ask->part[DYNAMIC].size || ask->part[STATIC].size);
	if (!NT_SUCCESS(st))
		return st;
	if (!row_init(table, &row))
		return STATUS_INSUFFICIENT_RESOURCES;
	if (table->source != NOTHING && ask->about.store) {
		if (read_lists(table, &info)) {
			kfree(row.part[KEY]);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		for (entry = 0; entry < entry_count(table, &info) && NT_SUCCESS(st); entry++) {
			if (!entry_belongs(table, &info, entry))
				continue;
			if (found < ask->count) {
				row_make(table, &info, entry, &row);
				st = copy_row(table, &row, ask->part, found, KEY, driver);
			}
			found++;
		}
		gb_net_free(&info);
	}
	kfree(row.part[KEY]);
	if (!NT_SUCCESS(st))
		return st;
	st = found > ask->count ? STATUS_MORE_ENTRIES : STATUS_SUCCESS;
	ask->count = found;
	return st;
}

static NTSTATUS answer_list(u64 in, u32 in_size, u64 out, u64 *used)
{
	struct gb_nsi_list ask;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, LIST_FORM);
	if (NT_SUCCESS(st))
		st = read_module_id(ask.about.module, &module);
	if (NT_SUCCESS(st))
		st = gb_nsi_list(module, &ask, false);
	if (!NT_SUCCESS(st))
		return st;
	if (gb_wow64_caller() ? !NT_SUCCESS(gb_wow64_put(u64_to_user_ptr(out), &ask, LIST_FORM)) :
				copy_to_user(u64_to_user_ptr(out), &ask, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	*used = sizeof(ask);
	return st;
}

/* Callers do not clear the space between the fields of a key. */
static void clean_key(const struct table *table, u8 *key)
{
	if (table->fill == fill_address && !table->v6) {
		((struct address4_key *)key)->rest = 0;
	} else if (table->fill == fill_neighbour && !table->v6) {
		memset(key + offsetof(struct neighbour_key, address) + 4, 0, 4);
	} else if (table->fill == fill_route && table->v6) {
		memset(((struct route6_key *)key)->rest, 0, sizeof(((struct route6_key *)key)->rest));
	} else if (table->fill == fill_route) {
		memset(((struct route4_key *)key)->rest, 0, sizeof(((struct route4_key *)key)->rest));
		((struct route4_key *)key)->rest2 = 0;
	}
}

static bool find_entry(const struct table *table, const struct gb_net_info *info, const u8 *key, struct row *row)
{
	u32 entry;

	for (entry = 0; entry < entry_count(table, info); entry++) {
		if (!entry_belongs(table, info, entry))
			continue;
		row_make(table, info, entry, row);
		if (!memcmp(row->part[KEY], key, table->sizes[KEY]))
			return true;
	}
	return false;
}

/* The row with a key. The caller frees its memory, row->part[KEY]. */
static NTSTATUS find_row(const struct table *table, u64 key, struct row *row, bool driver)
{
	u8 wanted[sizeof(struct route6_key)] __aligned(8);
	struct gb_net_info info;
	NTSTATUS st = table->fill == fill_announced_servers ? STATUS_NOT_FOUND : STATUS_OBJECT_NAME_NOT_FOUND;

	row->part[KEY] = NULL;
	if (!take(driver, wanted, key, table->sizes[KEY]))
		return STATUS_ACCESS_VIOLATION;
	if (table->source == NOTHING)
		return st;
	clean_key(table, wanted);
	if (!row_init(table, row) || read_lists(table, &info))
		return STATUS_INSUFFICIENT_RESOURCES;
	if (find_entry(table, &info, wanted, row))
		st = STATUS_SUCCESS;
	gb_net_free(&info);
	return st;
}

/* ---- The best way to an address ---- */

#define TABLE_WAY 0U
#define TABLE_ROUTES 16U
#define LUID_TYPE_SHIFT  48
#define LUID_INDEX_SHIFT 24
#define LUID_INDEX_MASK  0xffffffU

union way_answer {
	struct way4 v4;
	struct way6 v6;
};

/* The number that Linux gave the card with this key */
static u32 card_of_luid(u64 luid)
{
	return luid >> LUID_TYPE_SHIFT == TYPE_LOOPBACK ? LOOPBACK_IFINDEX :
							  gb_netcards_index((u32)(luid >> LUID_INDEX_SHIFT) & LUID_INDEX_MASK);
}

static NTSTATUS read_target(bool v6, u64 from, struct gb_net_target *target, bool driver)
{
	struct way4_key key4;
	struct way6_key key6;
	u32 compartment;

	memset(target, 0, sizeof(*target));
	target->v6 = v6;
	if (v6) {
		if (!take(driver, &key6, from, sizeof(key6)))
			return STATUS_ACCESS_VIOLATION;
		compartment = key6.compartment;
		memcpy(target->to, key6.to, sizeof(key6.to));
		memcpy(target->from, key6.from, sizeof(key6.from));
		target->card = key6.card ? card_of_luid(key6.card) :
			ipv6_addr_type((const struct in6_addr *)key6.to) & IPV6_ADDR_LINKLOCAL ? key6.zone : 0;
	} else {
		if (!take(driver, &key4, from, sizeof(key4)))
			return STATUS_ACCESS_VIOLATION;
		compartment = key4.compartment;
		memcpy(target->to, key4.to, sizeof(key4.to));
		memcpy(target->from, key4.from, sizeof(key4.from));
		target->card = key4.card ? card_of_luid(key4.card) : 0;
	}
	return compartment && compartment != COMPARTMENT ? STATUS_NOT_FOUND : STATUS_SUCCESS;
}

static NTSTATUS way_status(int error)
{
	switch (error) {
	case 0:
		return STATUS_SUCCESS;
	case -ENODEV:
	case -EADDRNOTAVAIL:
		return STATUS_NOT_FOUND;
	case -EINVAL:
		return STATUS_INVALID_PARAMETER;
	case -ENOMEM:
		return STATUS_INSUFFICIENT_RESOURCES;
	default:
		return STATUS_NETWORK_UNREACHABLE;
	}
}

/* @store: only the network as it is now has ways, not the settings that are kept */
static NTSTATUS find_way(bool v6, u32 store, u64 key, union way_answer *answer, bool driver)
{
	const struct table *routes = find_table(v6 ? IPV6 : IPV4, TABLE_ROUTES);
	struct gb_net_target target;
	struct gb_net_way way;
	struct row row = {};
	NTSTATUS st;

	if (!store)
		return STATUS_NOT_FOUND;
	st = read_target(v6, key, &target, driver);
	if (NT_SUCCESS(st))
		st = way_status(gb_net_find_way(&way, &target));
	if (!NT_SUCCESS(st))
		return st;
	memset(answer, 0, sizeof(*answer));
	if (!row_init(routes, &row)) {
		gb_net_free(&way.network);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (way.network.route_count)
		row_make(routes, &way.network, 0, &row); /* without a route all of it stays zero */
	if (v6) {
		memcpy(&answer->v6.route, row.part[KEY], sizeof(answer->v6.route));
		memcpy(answer->v6.rw, row.part[RW], sizeof(answer->v6.rw));
		memcpy(answer->v6.own_address, ((struct route6_dynamic *)row.part[DYNAMIC])->own_address,
		       sizeof(answer->v6.own_address));
		memcpy(&answer->v6.fixed, row.part[STATIC], sizeof(answer->v6.fixed));
		memcpy(answer->v6.from, way.source, sizeof(answer->v6.from));
		if (ipv6_addr_type((const struct in6_addr *)way.source) & IPV6_ADDR_LINKLOCAL)
			answer->v6.zone = way.network.cards[way.card].index;
	} else {
		memcpy(&answer->v4.route, row.part[KEY], sizeof(answer->v4.route));
		memcpy(answer->v4.rw, row.part[RW], sizeof(answer->v4.rw));
		memcpy(answer->v4.own_address, ((struct route4_dynamic *)row.part[DYNAMIC])->own_address,
		       sizeof(answer->v4.own_address));
		memcpy(&answer->v4.fixed, row.part[STATIC], sizeof(answer->v4.fixed));
		memcpy(answer->v4.from, way.source, sizeof(answer->v4.from));
	}
	kfree(row.part[KEY]);
	gb_net_free(&way.network);
	return STATUS_SUCCESS;
}

static bool is_way_table(u8 module, u64 table)
{
	return table == TABLE_WAY && (module == IPV4 || module == IPV6);
}

static u32 way_key_size(bool v6)
{
	return v6 ? sizeof(struct way6_key) : sizeof(struct way4_key);
}

static u32 way_size(bool v6)
{
	return v6 ? sizeof(struct way6) : sizeof(struct way4);
}

static NTSTATUS answer_way(bool v6, const struct gb_nsi_row *ask, bool driver)
{
	const struct gb_nsi_part *wanted = &ask->part[DYNAMIC];
	union way_answer answer;
	NTSTATUS st;

	if (ask->part[KEY].size != way_key_size(v6) || ask->part[RW].size)
		return STATUS_INVALID_PARAMETER;
	if (wanted->size && wanted->size < way_size(v6))
		return STATUS_BUFFER_TOO_SMALL;
	st = find_way(v6, ask->about.store, ask->part[KEY].data, &answer, driver);
	if (NT_SUCCESS(st) && wanted->size && !give(driver, wanted->data, &answer, way_size(v6)))
		st = STATUS_ACCESS_VIOLATION;
	return st;
}

/* ---- The machine with an address ---- */

#define TABLE_NEIGHBOURS 11U
#define TABLE_ASK_NEIGHBOUR 20U

/* Is it an address of @card, or one that means all or many machines of its network? Windows has one answer for them. */
static bool is_own(const struct gb_net_info *info, u32 card, bool v6, const u8 *address)
{
	const u32 wanted = v6 ? 0 : be32_to_cpu(*(const __be32 *)address);
	u32 i;

	if (is_multicast(v6, address) || wanted == INADDR_BROADCAST)
		return true;
	for (i = 0; i < info->address_count; i++) {
		const struct gb_net_address *a = &info->addresses[i];

		if (a->card != card || a->v6 != v6)
			continue;
		if (!memcmp(a->address, address, v6 ? 16 : 4))
			return true;
		if (!v6 && a->prefix < 31 && wanted == (be32_to_cpu(*(const __be32 *)a->address) | (U32_MAX >> a->prefix)))
			return true;
	}
	return false;
}

static NTSTATUS ask_neighbour(const struct table *table, u64 from, struct row *row, bool driver)
{
	struct neighbour_key key = {};
	struct gb_net_neighbour n = {};
	const struct gb_net_card *card;
	struct gb_net_info info;
	NTSTATUS st = STATUS_NOT_FOUND;

	if (!take(driver, &key, from, table->sizes[KEY]))
		return STATUS_ACCESS_VIOLATION;
	if (gb_net_read(&info, GB_NET_ADDRESSES))
		return STATUS_INSUFFICIENT_RESOURCES;
	while (n.card < info.card_count && card_luid(&info.cards[n.card]) != key.card)
		n.card++;
	if (n.card == info.card_count)
		goto out;
	card = &info.cards[n.card];
	st = STATUS_SUCCESS;
	if (card->loopback || is_own(&info, n.card, table->v6, key.address)) {
		n.known = GB_NET_FIXED;
		n.mac_length = card->mac_length;
		memcpy(n.mac, card->mac, sizeof(n.mac));
	} else {
		if (gb_net_find_neighbour(&n, table->v6, card->index, key.address))
			st = STATUS_INSUFFICIENT_RESOURCES;
		n.mac_length = MAC_LENGTH;
		((struct neighbour_dynamic *)row->part[DYNAMIC])->in_list = 1;
	}
	fill_found(row, &n);
out:
	gb_net_free(&info);
	return st;
}

static NTSTATUS answer_neighbour(bool v6, const struct gb_nsi_row *ask, bool driver)
{
	const struct table *table = find_table(v6 ? IPV6 : IPV4, TABLE_NEIGHBOURS);
	struct row row = {};
	NTSTATUS st = check_sizes(table, ask->part, true);

	if (NT_SUCCESS(st) && ask->about.action != ACTION_EXACTLY)
		st = STATUS_NOT_SUPPORTED;
	if (!NT_SUCCESS(st))
		return st;
	if (!row_init(table, &row))
		return STATUS_INSUFFICIENT_RESOURCES;
	st = ask_neighbour(table, ask->part[KEY].data, &row, driver);
	if (NT_SUCCESS(st))
		st = copy_row(table, &row, ask->part, 0, RW, driver);
	kfree(row.part[KEY]);
	return st;
}

/* The network of the calling thread */
static NTSTATUS answer_thread_network(const struct gb_nsi_row *ask, bool driver)
{
	const struct thread_network network = {
		.compartment = COMPARTMENT, .scope = gb_ps_thread_attrs(gb_ps_current_thread())->network_scope };

	if (ask->part[KEY].size)
		return STATUS_INVALID_PARAMETER;
	if (ask->part[RW].size < sizeof(network))
		return STATUS_BUFFER_TOO_SMALL;
	return give(driver, ask->part[RW].data, &network, sizeof(network)) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

NTSTATUS gb_nsi_row(u8 module, const struct gb_nsi_row *ask, bool driver)
{
	const struct table *table;
	struct row row = {};
	NTSTATUS st;

	if (is_way_table(module, ask->about.table))
		return answer_way(module == IPV6, ask, driver);
	if (ask->about.table == TABLE_ASK_NEIGHBOUR && (module == IPV4 || module == IPV6))
		return answer_neighbour(module == IPV6, ask, driver);
	if (module == NDIS && ask->about.table == TABLE_THREAD_NETWORK)
		return answer_thread_network(ask, driver);
	table = find_table(module, ask->about.table);
	if (!table)
		return STATUS_INVALID_PARAMETER;
	st = check_sizes(table, ask->part, true);
	if (NT_SUCCESS(st))
		st = find_row(table, ask->part[KEY].data, &row, driver);
	if (NT_SUCCESS(st))
		st = copy_row(table, &row, ask->part, 0, RW, driver);
	kfree(row.part[KEY]);
	return st;
}

static NTSTATUS answer_row(u64 in, u32 in_size, u64 *used)
{
	struct gb_nsi_row ask;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, ROW_FORM);
	if (NT_SUCCESS(st))
		st = read_module_id(ask.about.module, &module);
	if (NT_SUCCESS(st))
		st = gb_nsi_row(module, &ask, false);
	if (NT_SUCCESS(st))
		*used = sizeof(ask);
	return st;
}

/* The caller counts the parts of a value without the key. */
static enum part value_part(const struct gb_nsi_value *ask)
{
	return RW + (enum part)ask->part;
}

/* From the number of a network to its identifier */
static NTSTATUS answer_network(const struct gb_nsi_value *ask, bool driver)
{
	u32 number;

	if (ask->key.size != sizeof(number) || value_part(ask) != RW ||
	    ask->offset != NETWORK_IDENTIFIER_AT || ask->size != sizeof(network_identifier))
		return STATUS_INVALID_PARAMETER;
	if (!take(driver, &number, ask->key.data, sizeof(number)))
		return STATUS_ACCESS_VIOLATION;
	if (number != COMPARTMENT)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return give(driver, ask->data, &network_identifier, sizeof(network_identifier)) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

/* And back to the number */
static NTSTATUS answer_network_number(const struct gb_nsi_value *ask, bool driver)
{
	const u32 number = COMPARTMENT;
	GUID identifier;

	if (ask->key.size != sizeof(identifier) || value_part(ask) != STATIC ||
	    ask->offset || ask->size != sizeof(number))
		return STATUS_INVALID_PARAMETER;
	if (!take(driver, &identifier, ask->key.data, sizeof(identifier)))
		return STATUS_ACCESS_VIOLATION;
	if (memcmp(&identifier, &network_identifier, sizeof(identifier)))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return give(driver, ask->data, &number, sizeof(number)) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS answer_way_value(bool v6, const struct gb_nsi_value *ask, bool driver)
{
	union way_answer answer;
	NTSTATUS st;

	if (ask->key.size != way_key_size(v6) || ask->part > STATIC - RW)
		return STATUS_INVALID_PARAMETER;
	if (value_part(ask) != DYNAMIC)
		return STATUS_NOT_SUPPORTED;
	if ((u64)ask->offset + ask->size > way_size(v6))
		return STATUS_INVALID_PARAMETER;
	st = find_way(v6, ask->about.store, ask->key.data, &answer, driver);
	if (NT_SUCCESS(st) && !give(driver, ask->data, (u8 *)&answer + ask->offset, ask->size))
		st = STATUS_ACCESS_VIOLATION;
	return st;
}

/* Some bytes of one part of a row */
NTSTATUS gb_nsi_value(u8 module, const struct gb_nsi_value *ask, bool driver)
{
	const u32 compartment = COMPARTMENT;
	const struct table *table;
	struct row row = {};
	enum part part;
	NTSTATUS st;

	if (is_way_table(module, ask->about.table))
		return answer_way_value(module == IPV6, ask, driver);
	if (module == NDIS && ask->about.table == TABLE_SESSION_NETWORK)
		return STATUS_OBJECT_NAME_NOT_FOUND; /* no session has a network of its own */
	if (module == NDIS && ask->about.table == TABLE_NETWORK)
		return answer_network(ask, driver);
	if (module == NDIS && ask->about.table == TABLE_NETWORK_NUMBER)
		return answer_network_number(ask, driver);
	if (module == NDIS && ask->about.table == TABLE_THREAD_NETWORK) {
		if (ask->part || ask->offset || ask->size != sizeof(compartment))
			return ask->part ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
		return give(driver, ask->data, &compartment, sizeof(compartment)) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
	}
	table = find_table(module, ask->about.table);
	if (!table || ask->key.size != table->sizes[KEY] || ask->part > STATIC - RW)
		return STATUS_INVALID_PARAMETER;
	part = value_part(ask);
	if (!ask->size || (u64)ask->offset + ask->size > table->sizes[part] ||
	    (table->fill == fill_index && ask->size != table->sizes[part]))
		return STATUS_INVALID_PARAMETER;
	st = find_row(table, ask->key.data, &row, driver);
	if (NT_SUCCESS(st) && !give(driver, ask->data, row.part[part] + ask->offset, ask->size))
		st = STATUS_ACCESS_VIOLATION;
	kfree(row.part[KEY]);
	return st;
}

static NTSTATUS answer_value(u64 in, u32 in_size, u64 *used)
{
	struct gb_nsi_value ask;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, VALUE_FORM);
	if (NT_SUCCESS(st))
		st = read_module_id(ask.about.module, &module);
	if (NT_SUCCESS(st))
		st = gb_nsi_value(module, &ask, false);
	if (NT_SUCCESS(st))
		*used = sizeof(ask);
	return st;
}

/* What a driver has to know about the tables of a module before it asks. Returns how many tables there are. */
u32 gb_nsi_table_sizes(u8 module, u32 number, u32 sizes[GB_NSI_PARTS])
{
	const struct table *table = find_table(module, number);
	u32 end = 0;
	size_t i;

	memset(sizes, 0, GB_NSI_PARTS * sizeof(*sizes));
	if (is_way_table(module, number)) {
		sizes[KEY] = way_key_size(module == IPV6);
		sizes[DYNAMIC] = way_size(module == IPV6);
	} else if (number == TABLE_ASK_NEIGHBOUR && (module == IPV4 || module == IPV6)) {
		table = find_table(module, TABLE_NEIGHBOURS);
	}
	for (i = 0; table && i < PARTS; i++)
		sizes[i] = table->sizes[i];
	for (i = 0; i < ARRAY_SIZE(tables); i++)
		if (tables[i].module == module)
			end = max(end, tables[i].number + 1U);
	return end;
}

/* ---- Telling the service "nsi" about changes ---- */

static const struct gb_lrpc_interface service_interface = {
	{ 0x7ea70bcfU, 0x48af, 0x4f6a, { 0x89, 0x68, 0x6a, 0x44, 0x07, 0x54, 0xd5, 0xfa } }, 1, 0
};
#define PROCEDURE_CHANGE 8U /* RpcNsiParameterChange */

/* NT SERVICE\nsi: a revision, a count, an authority, and six numbers */
static const struct {
	u8 revision, count, authority[6];
	__le32 numbers[6];
} __packed service_sid = {
	1, 6, { 0, 0, 0, 0, 0, 5 },
	{ cpu_to_le32(80), cpu_to_le32(2310782386U), cpu_to_le32(4237065203U), cpu_to_le32(3688974353U),
	  cpu_to_le32(390202159), cpu_to_le32(3511571085U) },
};

enum change { ENTRY_CHANGED, ENTRY_ADDED, ENTRY_REMOVED };

static DEFINE_MUTEX(telling_lock);
static struct gb_net_info told; /* the network as the service knows it */
static bool told_any;
static struct gb_lrpc *service;

static void put_bytes(struct gb_ndr *ndr, const void *data, u32 size)
{
	gb_ndr_put32(ndr, size);
	gb_ndr_put(ndr, data, size, 1);
}

/* telling_lock held. @kind, @offset, @value, @size: what of the entry has changed; the parts count without the key */
static NTSTATUS tell_entry(u8 module, u32 number, const void *key, u32 key_size, enum change change, u16 kind, u32 offset,
			   const void *value, u32 size)
{
	struct gb_ndr *ndr = kzalloc(sizeof(*ndr), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	u32 refused = 0;
	int attempt;

	if (!ndr)
		return st;
	/* the table */
	gb_ndr_put32(ndr, 0);
	gb_ndr_put32(ndr, GB_NDR_POINTER);
	gb_ndr_put32(ndr, number);
	gb_ndr_put16(ndr, any_module.length);
	gb_ndr_put16(ndr, (u16)any_module.type);
	gb_ndr_put16(ndr, (u16)any_module.type);
	gb_ndr_put32(ndr, any_module.guid.Data1 | module);
	gb_ndr_put(ndr, &any_module.guid.Data2, sizeof(GUID) - offsetof(GUID, Data2), 1);
	/* the key of the entry */
	gb_ndr_put32(ndr, GB_NDR_POINTER);
	gb_ndr_put32(ndr, key_size);
	put_bytes(ndr, key, key_size);
	/* its new value */
	gb_ndr_put16(ndr, size ? kind : 0);
	gb_ndr_put32(ndr, size ? GB_NDR_POINTER : 0);
	gb_ndr_put32(ndr, size);
	gb_ndr_put32(ndr, offset);
	if (size)
		put_bytes(ndr, value, size);
	gb_ndr_put32(ndr, COMPARTMENT);
	gb_ndr_put16(ndr, (u16)change);

	/* The service may have been started anew since the last time. */
	for (attempt = 0; attempt < 2; attempt++) {
		st = service ? STATUS_SUCCESS : gb_lrpc_connect(&service_interface, &service);
		if (NT_SUCCESS(st))
			st = gb_lrpc_call(service, PROCEDURE_CHANGE, ndr, &refused, sizeof(refused));
		if (NT_SUCCESS(st))
			break;
		gb_lrpc_close(service);
		service = NULL;
	}
	if (!NT_SUCCESS(st) || refused)
		pr_warn_ratelimited("glassbone[nsi]: the service did not take a change: 0x%08x, %u\n", (u32)st, refused);
	kfree(ndr);
	return st;
}

/* @part, @offset, @size: what of the row has changed */
static NTSTATUS tell(const struct table *table, const struct row *row, enum change change, enum part part, u32 offset,
		     u32 size)
{
	return tell_entry(table->module, table->number, row->part[KEY], table->sizes[KEY], change, (u16)(part - RW), offset,
			  row->part[part] + offset, size);
}

static NTSTATUS tell_differences(const struct table *table, const struct row *before, const struct row *now)
{
	NTSTATUS st = STATUS_SUCCESS;
	enum part part;

	for (part = RW; part < STATIC && NT_SUCCESS(st); part++) {
		u32 first = 0, end = table->sizes[part];

		while (first < end && before->part[part][first] == now->part[part][first])
			first++;
		while (end > first && before->part[part][end - 1] == now->part[part][end - 1])
			end--;
		if (first == end)
			continue;
		first = ALIGN_DOWN(first, sizeof(u32));
		end = min_t(u32, ALIGN(end, sizeof(u32)), table->sizes[part]);
		st = tell(table, now, ENTRY_CHANGED, part, first, end - first);
	}
	return st;
}

static NTSTATUS tell_table(const struct table *table, const struct gb_net_info *now)
{
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	struct row old = {}, new = {};
	u32 entry;

	if (!row_init(table, &old) || !row_init(table, &new))
		goto out;
	st = STATUS_SUCCESS;
	for (entry = 0; entry < entry_count(table, &told) && NT_SUCCESS(st); entry++) {
		if (!entry_belongs(table, &told, entry))
			continue;
		row_make(table, &told, entry, &old);
		if (!find_entry(table, now, old.part[KEY], &new))
			st = tell(table, &old, ENTRY_REMOVED, KEY, 0, 0);
	}
	for (entry = 0; entry < entry_count(table, now) && NT_SUCCESS(st); entry++) {
		if (!entry_belongs(table, now, entry))
			continue;
		row_make(table, now, entry, &new);
		st = find_entry(table, &told, new.part[KEY], &old) ? tell_differences(table, &old, &new) :
								      tell(table, &new, ENTRY_ADDED, KEY, 0, 0);
	}
out:
	kfree(old.part[KEY]);
	kfree(new.part[KEY]);
	return st;
}

static bool is_registered(u8 module, u32 table)
{
	struct registration *r;
	bool found = false;

	mutex_lock(&waiting_lock);
	list_for_each_entry(r, &registrations, node)
		found |= r->module == module && r->table == table;
	mutex_unlock(&waiting_lock);
	return found;
}

/* Counters go up and lifetimes run down all the time. That is not a change. */
static void forget_progress(const struct gb_net_info *now)
{
	const size_t counters = offsetof(struct gb_net_card, in_octets); /* and all that follows */
	u32 i, j;

	for (i = 0; i < told.card_count; i++)
		for (j = 0; j < now->card_count; j++)
			if (told.cards[i].index == now->cards[j].index)
				memcpy((u8 *)&told.cards[i] + counters, (const u8 *)&now->cards[j] + counters,
				       sizeof(*told.cards) - counters);
	for (i = 0; i < told.neighbour_count; i++)
		for (j = 0; j < now->neighbour_count; j++)
			if (told.neighbours[i].v6 == now->neighbours[j].v6 &&
			    !memcmp(told.neighbours[i].address, now->neighbours[j].address, sizeof(now->neighbours[j].address)))
				told.neighbours[i].confirmed = now->neighbours[j].confirmed;
	for (i = 0; i < told.address_count; i++)
		for (j = 0; j < now->address_count; j++) {
			struct gb_net_address *old = &told.addresses[i];
			const struct gb_net_address *new = &now->addresses[j];

			if (old->v6 != new->v6 || memcmp(old->address, new->address, sizeof(old->address)) ||
			    told.cards[old->card].index != now->cards[new->card].index)
				continue;
			if (old->valid != GB_NET_FOREVER)
				old->valid = min(old->valid, max(new->valid, 1U));
			if (old->preferred != GB_NET_FOREVER && new->preferred)
				old->preferred = min(old->preferred, new->preferred);
		}
}

static void tell_changes(struct work_struct *work)
{
	struct gb_net_info now;
	NTSTATUS st = STATUS_SUCCESS;
	size_t i;

	mutex_lock(&telling_lock);
	if (told_any && !gb_net_read(&now, GB_NET_ALL)) {
		forget_progress(&now);
		for (i = 0; i < ARRAY_SIZE(tables) && NT_SUCCESS(st); i++)
			if (tables[i].source != NOTHING && is_registered(tables[i].module, tables[i].number))
				st = tell_table(&tables[i], &now);
		gb_net_free(&told);
		told = now;
	}
	mutex_unlock(&telling_lock);
}
static DECLARE_WORK(telling_work, tell_changes);

/* ---- Waiting for a change ---- */

/* Ends the waits in the list. */
void gb_nsi_tell_echo(bool v6, const u8 *key, const void *answer, u32 size)
{
	const u8 module = v6 ? IPV6 : IPV4;

	if (!is_registered(module, TABLE_ECHOES))
		return;
	mutex_lock(&telling_lock);
	tell_entry(module, TABLE_ECHOES, key, GB_ECHO_KEY_SIZE, ENTRY_CHANGED, DYNAMIC - RW, 0, answer, size);
	mutex_unlock(&telling_lock);
}

/* Administrators and the services that look after the network */
static bool may_change_network(void)
{
	static const struct {
		u8 revision, count, authority[6];
		__le32 number;
	} __packed services[] = {
		{ 1, 1, { 0, 0, 0, 0, 0, 5 }, cpu_to_le32(19) }, /* LOCAL SERVICE */
		{ 1, 1, { 0, 0, 0, 0, 0, 5 }, cpu_to_le32(20) }, /* NETWORK SERVICE */
	};
	const PEPROCESS process = gb_ps_current_process();
	PVOID token = gb_se_reference_primary_token(process);
	const bool admin = token && gb_se_token_is_admin(token);

	if (token)
		gb_se_dereference_token(token);
	return admin || gb_se_process_has_sid(process, &services[0]) || gb_se_process_has_sid(process, &services[1]);
}

/* Is a field left as it was? */
static bool is_same(const u8 *wanted, const u8 *now, const u8 *unchanged, u32 at, u32 size)
{
	return !memcmp(wanted + at, unchanged + at, size) || !memcmp(wanted + at, now + at, size);
}

/* Everything but what services keep belongs to Linux. */
static bool changes_linux(const struct ip_card_rw *wanted, const struct ip_card_rw *now, const struct ip_card_rw *unchanged)
{
	const u32 bytes_end = offsetof(struct ip_card_rw, unknown4), bytes2 = offsetof(struct ip_card_rw, unknown16);
	const u8 *w = (const u8 *)wanted, *n = (const u8 *)now, *u = (const u8 *)unchanged;
	u32 at, size;

	for (at = 0; at < sizeof(*wanted); at += size) {
		size = at < bytes_end || (at >= bytes2 && at < bytes2 + 4) ? 1 : 4;
		if (at == offsetof(struct ip_card_rw, category) || at == offsetof(struct ip_card_rw, internet) ||
		    at == offsetof(struct ip_card_rw, restrictions) ||
		    (at >= offsetof(struct ip_card_rw, signature_kind) && at < offsetof(struct ip_card_rw, internet)))
			continue;
		if (!is_same(w, n, u, at, size))
			return true;
	}
	return false;
}

static NTSTATUS keep_settings(u64 card, bool v6, const struct ip_card_rw *wanted, const struct ip_card_rw *unchanged)
{
	struct card_settings *s, *new = kzalloc(sizeof(*new), GFP_KERNEL);

	if (!new)
		return STATUS_INSUFFICIENT_RESOURCES;
	mutex_lock(&settings_lock);
	s = find_settings(card, v6);
	if (!s) {
		*new = (struct card_settings){ .card = card, .v6 = v6, .category = NOT_KNOWN, .internet = NOT_KNOWN };
		list_add_tail(&new->node, &all_settings);
		s = new;
		new = NULL;
	}
	if (wanted->category != unchanged->category)
		s->category = wanted->category;
	if (wanted->internet != unchanged->internet)
		s->internet = wanted->internet;
	if (wanted->signature_kind != unchanged->signature_kind)
		s->signature_kind = wanted->signature_kind;
	if (wanted->restrictions != unchanged->restrictions)
		s->restrictions = wanted->restrictions;
	if (memcmp(&wanted->signature, &unchanged->signature, sizeof(GUID)))
		s->signature = wanted->signature;
	mutex_unlock(&settings_lock);
	kfree(new);
	return STATUS_SUCCESS;
}

/* The caller fills in what it wants to change; all others have a value that says so. */
static NTSTATUS change_ip_card(const struct table *table, const struct gb_nsi_part *key, const struct gb_nsi_part *value,
			       bool driver)
{
	struct ip_card_rw *wanted, unchanged;
	struct row before = {}, now = {};
	NTSTATUS st;

	if (key->size != table->sizes[KEY] || value->size != sizeof(*wanted))
		return STATUS_INVALID_PARAMETER;
	memset(&unchanged, 0xff, sizeof(unchanged));
	unchanged.reachable_ms = unchanged.retransmit_ms = unchanged.path_mtu_ms = unchanged.mtu = unchanged.unknown15 = 0;
	wanted = kmalloc(sizeof(*wanted), GFP_KERNEL);
	if (!wanted)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = take(driver, wanted, value->data, sizeof(*wanted)) ? find_row(table, key->data, &before, driver) :
								  STATUS_ACCESS_VIOLATION;
	if (NT_SUCCESS(st) && changes_linux(wanted, (struct ip_card_rw *)before.part[RW], &unchanged))
		st = STATUS_ACCESS_DENIED;
	if (NT_SUCCESS(st))
		st = keep_settings(*(u64 *)before.part[KEY], table->v6, wanted, &unchanged);
	if (NT_SUCCESS(st))
		st = find_row(table, key->data, &now, driver);
	if (NT_SUCCESS(st) && is_registered(table->module, table->number)) {
		mutex_lock(&telling_lock);
		tell_differences(table, &before, &now);
		mutex_unlock(&telling_lock);
	}
	kfree(before.part[KEY]);
	kfree(now.part[KEY]);
	kfree(wanted);
	return st;
}

/* Which network a thread asks about: its number, and whether it means the others, too. There is only one. */
static NTSTATUS answer_set_value(u64 in, u32 in_size)
{
	struct gb_nsi_value ask;
	u32 value;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, VALUE_FORM);
	if (!NT_SUCCESS(st))
		return st;
	st = read_module_id(ask.about.module, &module);
	if (!NT_SUCCESS(st))
		return st;
	if (module != NDIS || ask.about.table != TABLE_THREAD_NETWORK || !may_change_network())
		return STATUS_ACCESS_DENIED;
	if (ask.key.size || value_part(&ask) != RW || ask.size != sizeof(value) ||
	    (ask.offset != offsetof(struct thread_network, compartment) && ask.offset != offsetof(struct thread_network, scope)))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&value, u64_to_user_ptr(ask.data), sizeof(value)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.offset == offsetof(struct thread_network, scope))
		gb_ps_thread_attrs(gb_ps_current_thread())->network_scope = value;
	else if (value && value != COMPARTMENT)
		return STATUS_NOT_FOUND;
	return STATUS_SUCCESS;
}

NTSTATUS gb_nsi_change_for_driver(u8 module, const struct gb_nsi_set *ask)
{
	if ((module != IPV4 && module != IPV6) || ask->about.table != TABLE_IP_CARDS || ask->about.action != ACTION_CHANGE)
		return STATUS_NOT_SUPPORTED;
	return change_ip_card(find_table(module, TABLE_IP_CARDS), &ask->key, &ask->value, true);
}

/* A program changes an entry, adds one to a table, or takes one away. The last two go with echo requests only. */
static NTSTATUS answer_set_row(u64 in, u32 in_size)
{
	struct gb_nsi_set ask;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, SET_FORM);
	if (!NT_SUCCESS(st))
		return st;
	st = read_module_id(ask.about.module, &module);
	if (!NT_SUCCESS(st))
		return st;
	if (module != IPV4 && module != IPV6)
		return STATUS_ACCESS_DENIED;
	if (ask.about.table == TABLE_IP_CARDS && ask.about.action == ACTION_CHANGE && may_change_network())
		return change_ip_card(find_table(module, TABLE_IP_CARDS), &ask.key, &ask.value, false);
	if (ask.about.table != TABLE_ECHOES)
		return STATUS_ACCESS_DENIED;
	switch (ask.about.action) {
	case ACTION_ADD:
		return gb_echo_start(module == IPV6, ask.key.data, ask.key.size, ask.value.data, ask.value.size);
	case ACTION_REMOVE:
		return gb_echo_cancel(ask.key.data, ask.key.size);
	default:
		return STATUS_INVALID_PARAMETER;
	}
}

static void end_waits(struct list_head *over, NTSTATUS status)
{
	struct waiting *w, *next;

	list_for_each_entry_safe(w, next, over, node) {
		list_del(&w->node);
		w->done(w->context, status);
		kfree(w);
	}
}

static void network_changed(u32 lists)
{
	struct waiting *w, *next;
	LIST_HEAD(over);

	mutex_lock(&waiting_lock);
	list_for_each_entry_safe(w, next, &all_waiting, node)
		if (w->lists & lists)
			list_move_tail(&w->node, &over);
	mutex_unlock(&waiting_lock);
	end_waits(&over, STATUS_SUCCESS);
	queue_work(system_long_wq, &telling_work);
	if (lists & GB_NET_CARDS)
		gb_netcards_changed();
}

static bool is_watched(u8 module, u32 table, u32 *lists)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(watched); i++)
		if (watched[i].module == module && watched[i].table == table) {
			*lists = watched[i].lists;
			return true;
		}
	return false;
}

static bool listen_locked(void)
{
	if (!listening)
		listening = !gb_net_listen(network_changed);
	return listening;
}

/* A card has another name now. */
void gb_nsi_renamed(void)
{
	network_changed(GB_NET_CARDS);
}

/* From now on Linux tells about changes, also when no program waits for one. */
void gb_nsi_listen(void)
{
	mutex_lock(&waiting_lock);
	listen_locked();
	mutex_unlock(&waiting_lock);
}

static NTSTATUS answer_registration(PVOID file, u64 in, u32 in_size, u64 *used)
{
	struct registration_request ask;
	struct registration *r;
	u8 module;
	u32 lists;
	NTSTATUS st;

	if (!gb_se_process_has_sid(gb_ps_current_process(), &service_sid))
		return STATUS_ACCESS_DENIED;
	if (in_size < sizeof(ask))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ask, u64_to_user_ptr(in), sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	st = read_module_id(ask.module, &module);
	if (!NT_SUCCESS(st))
		return st;
	if (ask.routine || !is_watched(module, (u32)ask.table, &lists))
		return STATUS_INVALID_PARAMETER;
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return STATUS_INSUFFICIENT_RESOURCES;

	/* Changes count from here on. */
	mutex_lock(&telling_lock);
	if (!told_any)
		told_any = !gb_net_read(&told, GB_NET_ALL);
	st = told_any ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
	mutex_unlock(&telling_lock);

	mutex_lock(&waiting_lock);
	if (NT_SUCCESS(st) && !listen_locked())
		st = STATUS_INSUFFICIENT_RESOURCES;
	*r = (struct registration){ .file = file, .handle = ++last_handle, .module = module, .table = (u32)ask.table };
	if (NT_SUCCESS(st) && put_user(r->handle, (u64 __user *)u64_to_user_ptr(ask.handle)))
		st = STATUS_ACCESS_VIOLATION;
	if (NT_SUCCESS(st)) {
		list_add_tail(&r->node, &registrations);
		*used = sizeof(ask);
	}
	mutex_unlock(&waiting_lock);
	if (!NT_SUCCESS(st))
		kfree(r);
	return st;
}

/* Ends the registration with a handle, or all of a file. */
static bool deregister(PVOID file, u64 handle)
{
	struct registration *r, *next;
	bool found = false;

	mutex_lock(&waiting_lock);
	list_for_each_entry_safe(r, next, &registrations, node)
		if (r->file == file && (!handle || r->handle == handle)) {
			list_del(&r->node);
			kfree(r);
			found = true;
		}
	mutex_unlock(&waiting_lock);
	return found;
}

static NTSTATUS answer_deregistration(PVOID file, u64 in, u32 in_size, u64 *used)
{
	struct deregistration_request ask;

	if (!gb_se_process_has_sid(gb_ps_current_process(), &service_sid))
		return STATUS_ACCESS_DENIED;
	if (in_size < sizeof(ask))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ask, u64_to_user_ptr(in), sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (!ask.handle || !deregister(file, ask.handle))
		return STATUS_INVALID_PARAMETER;
	*used = sizeof(ask);
	return STATUS_SUCCESS;
}

void gb_nsi_close(PVOID file)
{
	gb_nsi_cancel(file, NULL, NULL);
	deregister(file, 0);
}

bool gb_nsi_waits(u32 code)
{
	return code == IOCTL_WAIT_FOR_CHANGE;
}

bool gb_nsi_cancels(u32 code)
{
	return code == IOCTL_CANCEL_WAIT;
}

/* STATUS_PENDING: @done follows, once, with the end of the wait. */
NTSTATUS gb_nsi_wait(PVOID file, u64 in, u32 in_size, gb_lock_done_fn done, void *context)
{
	struct wait_request ask;
	struct waiting *w;
	u32 lists;
	u8 module;
	NTSTATUS st;

	st = read_request(&ask, sizeof(ask), in, in_size, WAIT_FORM);
	if (!NT_SUCCESS(st))
		return st;
	st = read_module_id(ask.module, &module);
	if (!NT_SUCCESS(st))
		return st;
	if (!is_watched(module, (u32)ask.table, &lists))
		return STATUS_INVALID_PARAMETER;
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return STATUS_INSUFFICIENT_RESOURCES;
	w->file = file;
	w->lists = lists;
	w->done = done;
	w->context = context;
	mutex_lock(&waiting_lock);
	if (listen_locked())
		list_add_tail(&w->node, &all_waiting);
	else
		st = STATUS_INSUFFICIENT_RESOURCES;
	mutex_unlock(&waiting_lock);
	if (NT_SUCCESS(st))
		return STATUS_PENDING;
	kfree(w);
	return st;
}

/* Cancels the waits on a file that match, or all of them. Returns how many. */
unsigned int gb_nsi_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct waiting *w, *next;
	unsigned int count = 0;
	LIST_HEAD(over);

	mutex_lock(&waiting_lock);
	list_for_each_entry_safe(w, next, &all_waiting, node)
		if (w->file == file && (!match || match(w->context, arg))) {
			list_move_tail(&w->node, &over);
			count++;
		}
	mutex_unlock(&waiting_lock);
	end_waits(&over, GB_STATUS_CANCELLED);
	return count;
}

void gb_nsi_exit(void)
{
	struct registration *r, *next;
	struct card_settings *s, *next_settings;
	LIST_HEAD(over);

	gb_net_stop_listening();
	cancel_work_sync(&telling_work);
	mutex_lock(&waiting_lock);
	list_splice_init(&all_waiting, &over);
	list_for_each_entry_safe(r, next, &registrations, node)
		kfree(r);
	INIT_LIST_HEAD(&registrations);
	mutex_unlock(&waiting_lock);
	end_waits(&over, GB_STATUS_CANCELLED);
	gb_lrpc_close(service);
	service = NULL;
	if (told_any)
		gb_net_free(&told);
	told_any = false;
	list_for_each_entry_safe(s, next_settings, &all_settings, node)
		kfree(s);
	INIT_LIST_HEAD(&all_settings);
}

NTSTATUS gb_nsi_ioctl(PVOID file, u32 code, u64 in, u32 in_size, u64 out, u32 out_size, u64 *used)
{
	BUILD_BUG_ON(sizeof(struct card_rw) != 0x444 || offsetof(struct card_rw, address) != 0x218);
	BUILD_BUG_ON(sizeof(struct card_dynamic) != 0xd8 || offsetof(struct card_dynamic, in_octets) != 0x50);
	BUILD_BUG_ON(sizeof(struct card_static) != 0x258 || offsetof(struct card_static, permanent) != 0x22a);
	BUILD_BUG_ON(sizeof(struct brief_dynamic) != 0x290 || offsetof(struct brief_dynamic, status) != 0x218);
	BUILD_BUG_ON(offsetof(struct brief_dynamic, wanted) != 0x268);
	BUILD_BUG_ON(sizeof(struct brief_static) != 0x238 || offsetof(struct brief_static, guid) != 0x218);
	BUILD_BUG_ON(sizeof(struct ip_card_rw) != 0xf0 || offsetof(struct ip_card_rw, mtu) != 0x78);
	BUILD_BUG_ON(offsetof(struct ip_card_rw, unknown9) != 0x9c || offsetof(struct ip_card_rw, internet) != 0xd0);
	BUILD_BUG_ON(offsetof(struct ip_card_rw, signature) != 0xc0 || offsetof(struct ip_card_rw, restrictions) != 0xdd);
	BUILD_BUG_ON(sizeof(struct traffic) != 0x60 || sizeof(struct neighbour_key) != 32 || sizeof(struct neighbour_dynamic) != 16);
	BUILD_BUG_ON(offsetof(struct ip_card_rw, unknown12) != 0xb8 || offsetof(struct ip_card_rw, unknown19) != 0xe8);
	BUILD_BUG_ON(sizeof(struct ip_card_dynamic) != 0x58 || sizeof(struct ip_card_static) != 0x20);
	BUILD_BUG_ON(sizeof(struct address4_key) != 16 || sizeof(struct address6_key) != 24);
	BUILD_BUG_ON(sizeof(struct address_rw) != 28 || sizeof(struct address_dynamic) != 8);
	BUILD_BUG_ON(sizeof(struct route4_key) != 48 || offsetof(struct route4_key, card) != 0x18);
	BUILD_BUG_ON(sizeof(struct route6_key) != 72 || offsetof(struct route6_key, card) != 0x28);
	BUILD_BUG_ON(sizeof(struct route_rw) != 32 || sizeof(struct route4_dynamic) != 20);
	BUILD_BUG_ON(sizeof(struct route6_dynamic) != 32 || sizeof(struct route_static) != 8);
	BUILD_BUG_ON(sizeof(struct gb_nsi_list) != 0x70 || sizeof(struct gb_nsi_row) != 0x68);
	BUILD_BUG_ON(sizeof(struct way4_key) != 0x20 || sizeof(struct way6_key) != 0x38);
	BUILD_BUG_ON(sizeof(struct way4) != 0x68 || sizeof(struct way6) != 0x98);
	BUILD_BUG_ON(sizeof(struct gb_nsi_set) != 0x48);
	BUILD_BUG_ON(sizeof(struct gb_nsi_value) != 0x50 || sizeof(struct wait_request) != 0x28);
	BUILD_BUG_ON(sizeof(struct registration_request) != 0x48 || sizeof(struct deregistration_request) != 0x28);
	BUILD_BUG_ON(sizeof(struct connection_dynamic) != 24 || sizeof(struct connection_static) != 32);
	BUILD_BUG_ON(sizeof(struct port_dynamic) != 32 || sizeof(struct port_static) != 32);
	BUILD_BUG_ON(sizeof(service_sid) != 32);
	BUILD_BUG_ON(sizeof(struct card_rw) + sizeof(struct card_dynamic) + sizeof(struct card_static) + 32 > LARGEST_ROW);

	*used = 0;
	switch (code) {
	case IOCTL_LIST:
		return answer_list(in, in_size, out, used);
	case IOCTL_GET_ROW:
		return answer_row(in, in_size, used);
	case IOCTL_GET_PARAMETER:
		return answer_value(in, in_size, used);
	case IOCTL_SET_ROW:
		return answer_set_row(in, in_size);
	case IOCTL_SET_PARAMETER:
		return answer_set_value(in, in_size);
	case IOCTL_REGISTER:
		return answer_registration(file, in, in_size, used);
	case IOCTL_DEREGISTER:
		return answer_deregistration(file, in, in_size, used);
	default:
		return STATUS_NOT_IMPLEMENTED;
	}
}
