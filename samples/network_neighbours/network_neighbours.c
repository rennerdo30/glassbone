// SPDX-License-Identifier: GPL-2.0-only
/*
 * The machines on the same network, as iphlpapi asks for them: ResolveIpNetEntry2 and GetIpNetTable2; and what went through
 * each card, as ncsi.dll asks for it. The same source runs on Windows 11 and printed network_neighbours.expected; against
 * glassbone.ko it has to print the same. Both need a network card with a gateway that answers.
 *
 * What only an administrator may do was not measured: which network a card leads to, and which networks a thread asks about.
 * That part runs on Linux only.
 *
 * Windows: cl /O2 network_neighbours.c, then network_neighbours.exe > network_neighbours.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o network_neighbours network_neighbours.c &&
 *          ./network_neighbours network_neighbours.expected
 */
#include <stddef.h>
#include "../common/nt_compare.h"

#define GET_ROW         0x0012000FU
#define LIST             0x0012001BU
#define CARDS            7U
#define ADDRESSES        10U
#define NEIGHBOURS       11U
#define ROUTES           16U
#define TRAFFIC          18U
#define ASK_NEIGHBOUR    20U
#define SIGNS            24U
#define V4               0U
#define V6               1U
#define NDIS             0x11U
#define MOST_ROWS        256U
#define TYPE_LOOPBACK    24ULL
#define UNKNOWN_CARD     0x0006000770000000ULL
#define UP               1U

struct module_id {
	uint32_t length, type, data1, data2, data3, data4;
};
struct part {
	uint64_t data;
	uint32_t size, pad;
};
struct request {
	uint64_t unknown[2];
	uint64_t module, table;
	uint32_t store, action;
	struct part part[4]; /* key, what an owner sets, what changes, what stays */
	uint64_t count;
};
struct neighbour_key {
	uint64_t card, part;
	uint8_t address[16];
};
struct neighbour {
	uint32_t known, reachable;
	uint8_t router, unreachable;
	uint16_t mac_length;
	uint32_t in_list;
};
struct route_key {
	uint32_t compartment;
	uint8_t to[4];
	uint8_t prefix, rest[15];
	uint64_t card, card2;
	uint8_t gateway[4];
	uint32_t rest2;
};
struct address_key {
	uint64_t card;
	uint8_t address[4];
	uint32_t rest;
};
struct traffic {
	uint64_t operation, in_octets, out_octets, in_packets, out_packets, rest[7];
};

#define EXACTLY 0U
#define FIRST   1U

static uint64_t g_nsi;

static uint32_t ask(uint32_t code, uint32_t module, uint32_t table, const struct part *part, uint64_t *count)
{
	const struct module_id id = { sizeof(id), 1, 0xeb004a00U | module, 0x11d49b1aU, 0x50002391U, 0xbc597704U };
	const uint64_t bytes = code == LIST ? sizeof(struct request) : sizeof(struct request) - sizeof(uint64_t);
	struct request r = { .module = PTR(&id), .table = table, .store = 1, .action = code == LIST ? FIRST : EXACTLY };
	struct nt_iosb io = { 0 };
	uint32_t st;

	memcpy(r.part, part, sizeof(r.part));
	r.count = count ? *count : 0;
	st = CALL("NtDeviceIoControlFile", g_nsi, 0, 0, 0, PTR(&io), code, PTR(&r), bytes, PTR(&r), bytes);
	if (count)
		*count = r.count;
	return st;
}

static uint8_t g_own_mac[6];

static const char *name_of(const uint8_t *mac, uint32_t length)
{
	static const uint8_t none[6], all[6] = { 255, 255, 255, 255, 255, 255 };

	return !length ? "none" : !memcmp(mac, none, 6) ? "zero" : !memcmp(mac, all, 6) ? "all" : mac[0] & 1 ? "many" :
	       !memcmp(mac, g_own_mac, 6) ? "own" : "one";
}

static void look_for(const char *what, uint32_t module, uint64_t card, const uint8_t *address)
{
	const uint32_t bytes = module == V6 ? 16 : 4;
	struct neighbour_key key = { .card = card, .part = card };
	struct neighbour n = { 0 };
	uint8_t mac[32] = { 0 };
	uint32_t fixed = 0, st;
	const struct part part[4] = { { PTR(&key), module == V6 ? 32 : 24, 0 }, { PTR(mac), sizeof(mac), 0 }, { PTR(&n), sizeof(n), 0 },
				      { PTR(&fixed), sizeof(fixed), 0 } };

	memcpy(key.address, address, bytes);
	st = ask(GET_ROW, module, ASK_NEIGHBOUR, part, NULL);
	say("%s: %08x, state %u, address %s of %u, router %u, unreachable %u, in the list %u, last part %u", what, st, n.known,
	    name_of(mac, n.mac_length), n.mac_length, n.router, n.unreachable, n.in_list, fixed);
	if (!strcmp(what, "own address"))
		memcpy(g_own_mac, mac, sizeof(g_own_mac));
}

/* The card with the way to all others, its gateway, and its own address */
static int find_card(uint64_t *card, uint8_t *gateway, uint8_t *own)
{
	static struct route_key routes[MOST_ROWS];
	static struct address_key addresses[MOST_ROWS];
	struct part part[4] = { { PTR(routes), sizeof(*routes), 0 } };
	uint64_t count = MOST_ROWS, i;

	*card = 0;
	if (ask(LIST, V4, ROUTES, part, &count))
		return 0;
	for (i = 0; i < count && !*card; i++)
		if (!routes[i].prefix && (routes[i].gateway[0] || routes[i].gateway[1])) {
			*card = routes[i].card;
			memcpy(gateway, routes[i].gateway, 4);
		}
	part[0] = (struct part){ PTR(addresses), sizeof(*addresses), 0 };
	count = MOST_ROWS;
	if (!*card || ask(LIST, V4, ADDRESSES, part, &count))
		return 0;
	for (i = 0; i < count; i++)
		if (addresses[i].card == *card) {
			memcpy(own, addresses[i].address, 4);
			return 1;
		}
	return 0;
}

static void list_neighbours(uint64_t card, const uint8_t *gateway)
{
	static struct neighbour_key keys[MOST_ROWS];
	static uint8_t macs[MOST_ROWS][32];
	static struct neighbour states[MOST_ROWS];
	static uint32_t last[MOST_ROWS];
	struct { uint64_t card, part; uint8_t address[4], rest[4]; } *keys4 = (void *)keys;
	const struct part part[4] = { { PTR(keys), sizeof(*keys4), 0 }, { PTR(macs), sizeof(*macs), 0 }, { PTR(states), sizeof(*states), 0 },
				      { PTR(last), sizeof(*last), 0 } };
	uint64_t count = MOST_ROWS, i, found = 0;
	uint32_t st = ask(LIST, V4, NEIGHBOURS, part, &count);

	for (i = 0; !st && i < count; i++) {
		if (keys4[i].card != card || memcmp(keys4[i].address, gateway, 4))
			continue;
		found++;
		say("  the gateway: part of the key %s, known %u, address %s of %u, unreachable %u, in the list %u, last part %u",
		    keys4[i].part == card ? "the card" : "other", states[i].known >= 2, name_of(macs[i], states[i].mac_length),
		    states[i].mac_length, states[i].unreachable, states[i].in_list, last[i]);
	}
	say("neighbours: %08x, the gateway %u times", st, (unsigned int)found);
}

static void list_traffic(uint32_t module, uint64_t card)
{
	static uint64_t cards[MOST_ROWS], keys[MOST_ROWS][2], signs_of[MOST_ROWS];
	static struct traffic traffic[MOST_ROWS];
	static uint8_t signs[MOST_ROWS];
	struct part part[4] = { { PTR(cards), sizeof(*cards), 0 } };
	uint64_t count = MOST_ROWS, all = 0, i;
	uint32_t st, same = 0, up = 0, moved = 0;

	ask(LIST, module, CARDS, part, &all);
	part[0] = (struct part){ PTR(keys), sizeof(*keys), 0 };
	part[2] = (struct part){ PTR(traffic), sizeof(*traffic), 0 };
	st = ask(LIST, module, TRAFFIC, part, &count);
	for (i = 0; !st && i < count; i++) {
		same += keys[i][0] == keys[i][1];
		if (keys[i][0] >> 48 == TYPE_LOOPBACK || keys[i][0] == card)
			up += traffic[i].operation == UP;
		if (keys[i][0] == card)
			moved = traffic[i].in_packets && traffic[i].out_packets && traffic[i].in_octets > traffic[i].in_packets &&
				traffic[i].out_octets > traffic[i].out_packets;
	}
	if (module == V4)
		say("IPv4: %u cards up, packets went in and out %u", up, moved);
	say("%s traffic: %08x, all cards %u, the key names the card twice %u", module == V6 ? "IPv6" : "IPv4", st, count == all, same == count);
	part[0] = (struct part){ PTR(signs_of), sizeof(*signs_of), 0 };
	part[2] = (struct part){ PTR(signs), sizeof(*signs), 0 };
	count = MOST_ROWS;
	st = ask(LIST, module, SIGNS, part, &count);
	say("%s signs: %08x, all cards %u", module == V6 ? "IPv6" : "IPv4", st, count == all);
}

#ifndef _WIN32
#define SET_VALUE       0x0012000BU
#define SET_ROW         0x00120013U
#define THREAD_NETWORK  8U
#define CATEGORY_AT     0x10U
#define MTU_AT          0x78U
#define SIGNATURE_AT    0xC0U
#define SETTINGS        0xF0U
#define NOT_KNOWN       0xffffffffU
#define PRIVATE         1U

static unsigned int g_failed;

static void check(int fine, const char *what, uint32_t st)
{
	if (fine)
		return;
	g_failed++;
	printf("FAIL %s: %08x\n", what, st);
}

struct set_value {
	uint64_t unknown[2];
	uint64_t module, table;
	uint32_t store, action;
	struct part key;
	uint64_t part, data;
	uint32_t size, offset;
};

static uint32_t set(uint32_t code, uint32_t module, void *request, uint32_t bytes)
{
	const struct module_id id = { sizeof(id), 1, 0xeb004a00U | module, 0x11d49b1aU, 0x50002391U, 0xbc597704U };
	struct nt_iosb io = { 0 };

	((struct request *)request)->module = PTR(&id);
	return CALL("NtDeviceIoControlFile", g_nsi, 0, 0, 0, PTR(&io), code, PTR(request), bytes, PTR(request), bytes);
}

/* 0xff, and 0 for some: leave it as it is */
static void nothing(uint8_t *settings)
{
	static const uint32_t zero[] = { 0x20, 0x24, 0x28, MTU_AT, 0xD8 };
	size_t i;

	memset(settings, 0xff, SETTINGS);
	for (i = 0; i < sizeof(zero) / sizeof(*zero); i++)
		memset(settings + zero[i], 0, 4);
}

static uint32_t change(uint32_t module, uint64_t card, uint8_t *settings)
{
	struct request r = { .table = CARDS, .store = 1, .part = { { PTR(&card), sizeof(card), 0 }, { PTR(settings), SETTINGS, 0 } } };

	return set(SET_ROW, module, &r, offsetof(struct request, part) + 2 * sizeof(struct part));
}

static uint32_t read_settings(uint32_t module, uint64_t card, uint8_t *settings)
{
	const struct part part[4] = { { PTR(&card), sizeof(card), 0 }, { PTR(settings), SETTINGS, 0 } };

	return ask(GET_ROW, module, CARDS, part, NULL);
}

static uint32_t set_network(uint32_t value, uint32_t offset)
{
	struct set_value v = { .table = THREAD_NETWORK, .store = 1, .data = PTR(&value), .size = 4, .offset = offset };

	return set(SET_VALUE, NDIS, &v, sizeof(v));
}

static void as_administrator(uint64_t card)
{
	static const uint8_t signature[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	const uint32_t category = PRIVATE, small = 600, unknown = NOT_KNOWN;
	uint8_t wanted[SETTINGS], first[SETTINGS], now[SETTINGS], other[SETTINGS];
	uint32_t network[2] = { 0 }, st;
	const struct part part[4] = { { 0 }, { PTR(network), sizeof(network), 0 } };

	check(!read_settings(V4, card, first) && !read_settings(V6, card, other), "the settings of the card", 0);
	nothing(wanted);
	st = change(V4, card, wanted);
	check(!st && !read_settings(V4, card, now) && !memcmp(now, first, SETTINGS), "a change of nothing", st);
	memcpy(wanted + CATEGORY_AT, &category, 4);
	memcpy(wanted + SIGNATURE_AT, signature, sizeof(signature));
	st = change(V4, card, wanted);
	check(!st && !read_settings(V4, card, now), "category and signature", st);
	check(!memcmp(now + CATEGORY_AT, &category, 4) && !memcmp(now + SIGNATURE_AT, signature, 16), "they are kept", 0);
	check(!read_settings(V6, card, now) && !memcmp(now, other, SETTINGS), "IPv6 has its own", 0);
	nothing(wanted);
	memcpy(wanted + MTU_AT, &small, 4);
	st = change(V4, card, wanted);
	check(st == 0xC0000022U, "Linux decides about the size of packets", st);
	st = change(V4, UNKNOWN_CARD, wanted);
	check(st == 0xC0000034U, "a card that is not there", st);
	nothing(wanted);
	memcpy(wanted + SIGNATURE_AT, first + SIGNATURE_AT, 16);
	change(V4, card, wanted);
	(void)unknown; /* a category cannot be taken back */

	st = set_network(1, 0);
	check(!st, "the network of this thread", st);
	st = set_network(2, 0);
	check(st == 0xC0000225U, "a network that is not there", st);
	st = set_network(NOT_KNOWN, 4);
	check(!st && !ask(GET_ROW, NDIS, THREAD_NETWORK, part, NULL) && network[0] == 1 && network[1] == NOT_KNOWN, "all networks", st);
	set_network(0, 4);
}
#endif

int main(int argc, char **argv)
{
	static const uint16_t device[] = { '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\', 'N', 's', 'i', 0 };
	static const uint8_t all[4] = { 255, 255, 255, 255 }, many[4] = { 224, 0, 0, 251 }, self[4] = { 127, 0, 0, 1 };
	static const uint8_t nobody[4] = { 192, 0, 2, 1 }; /* TEST-NET-1 */
	static const uint8_t self6[16] = { [15] = 1 };
	uint8_t gateway[4], own[4];
	uint64_t card;
	int failed;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	g_nsi = open_path(device, 0x00100000U, 3, 1, SYNC_NONALERT, NULL);
	if (!g_nsi || !find_card(&card, gateway, own)) {
		printf("no network card with a gateway\n");
		return 1;
	}
	look_for("the gateway", V4, card, gateway);
	look_for("own address", V4, card, own);
	look_for("everybody", V4, card, all);
	look_for("multicast", V4, card, many);
	look_for("nobody", V4, card, nobody);
	look_for("loopback", V4, TYPE_LOOPBACK << 48, self);
	look_for("no such card", V4, UNKNOWN_CARD, gateway);
	look_for("IPv6 loopback", V6, TYPE_LOOPBACK << 48, self6);
	look_for("no such card with IPv6", V6, UNKNOWN_CARD, self6);
	list_neighbours(card, gateway);
	list_traffic(V4, card);
	list_traffic(V6, card);
	failed = end_test("network_neighbours");
#ifndef _WIN32
	as_administrator(card);
	failed |= g_failed != 0;
#endif
	CALL("NtClose", g_nsi);
	return failed;
}
