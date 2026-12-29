// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/network_info/network_info.c -o network_info
 * \Device\Nsi, the device behind iphlpapi: the cards, addresses and routes of Linux as Windows sees them.
 * The refusals are those of Windows 11.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })

#define SUCCESS            0U
#define MORE_ENTRIES       0x00000105U
#define INVALID_PARAMETER  0xc000000dU
#define BUFFER_TOO_SMALL   0xc0000023U
#define NAME_NOT_FOUND     0xc0000034U
#define NOT_SUPPORTED      0xc00000bbU
#define INVALID_SIZE       0xc0000206U
#define NOT_IMPLEMENTED    0xc0000002U
#define PENDING            0x00000103U
#define CANCELLED          0xc0000120U
#define NOT_FOUND          0xc0000225U
#define UNREACHABLE        0xc000023cU

#define LIST               0x12001bU
#define GET_ROW            0x12000fU
#define GET_PARAMETER      0x120007U
#define WAIT_FOR_CHANGE    0x12003fU
#define CANCEL_WAIT        0x120040U
#define NDIS               0x11U
#define IPV4               0x00U
#define IPV6               0x01U
#define MAX_ROWS           128
#define LOOPBACK_LUID      (24ULL << 48)

struct module_id {
	uint16_t length, rest;
	uint32_t type;
	uint32_t data1;
	uint16_t data2, data3;
	uint8_t data4[8];
};
struct part {
	uint64_t data;
	uint32_t size, pad;
};
struct list {
	uint64_t unknown[2], module, table;
	uint32_t store, action;
	struct part part[4];
	uint64_t count;
};
struct value {
	uint64_t unknown[2], module, table;
	uint32_t store, action;
	struct part key;
	uint64_t part, data;
	uint32_t size, offset;
};

static int dev, passed, failed;
static uint64_t nsi;
static uint8_t room[4][MAX_ROWS * 1100];

static void check(int ok, const char *what)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s (errno %d)\n", what, errno);
	}
}

static uint32_t service(const char *name, struct gb_service_call call)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return UINT32_MAX;
	call.service = (uint32_t)lookup.service;
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &call))
		return UINT32_MAX;
	return (uint32_t)call.nt_status;
}

static struct module_id module_id(uint32_t number)
{
	return (struct module_id){ sizeof(struct module_id), 0, 1, 0xeb004a00U + number, 0x9b1a, 0x11d4,
		{ 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } };
}

static int open_device(void)
{
	static const uint16_t name[] = u"\\Device\\Nsi";
	struct { uint16_t length, room; uint32_t pad; uint64_t text; } text = { sizeof(name) - 2, sizeof(name), 0, PTR(name) };
	struct { uint32_t size, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t security, quality; } oa = {
		.size = sizeof(oa), .name = PTR(&text), .attributes = 0x40 };
	uint64_t io[2];

	return CALL("NtCreateFile", PTR(&nsi), 0x100000, PTR(&oa), PTR(io), 0, 0, 3, 1, 0, 0, 0) == SUCCESS;
}

static uint32_t request(uint32_t code, void *data, uint32_t size, uint64_t *used)
{
	uint64_t io[2] = { 0 };
	uint32_t status = CALL("NtDeviceIoControlFile", nsi, 0, 0, 0, PTR(io), code, PTR(data), size, PTR(data), size);

	*used = io[1];
	return status;
}

static uint32_t list(uint32_t module, uint32_t table, const uint32_t sizes[4], uint64_t *count)
{
	const struct module_id id = module_id(module);
	struct list ask = { .module = PTR(&id), .table = table, .store = 1, .action = 1, .count = *count };
	uint64_t used;
	uint32_t status;
	int i;

	memset(room, 0xee, sizeof(room));
	for (i = 0; i < 4; i++) {
		ask.part[i].data = sizes[i] ? PTR(room[i]) : 0;
		ask.part[i].size = sizes[i];
	}
	status = request(LIST, &ask, sizeof(ask), &used);
	*count = ask.count;
	if (status == SUCCESS || status == MORE_ENTRIES)
		check(used == sizeof(ask), "a list says how much it used");
	return status;
}

static uint32_t row(uint32_t module, uint32_t table, const void *key, const uint32_t sizes[4])
{
	const struct module_id id = module_id(module);
	struct list ask = { .module = PTR(&id), .table = table, .store = 1 };
	uint64_t used;
	int i;

	ask.part[0] = (struct part){ PTR(key), sizes[0], 0 };
	for (i = 1; i < 4; i++)
		ask.part[i] = (struct part){ sizes[i] ? PTR(room[i]) : 0, sizes[i], 0 };
	return request(GET_ROW, &ask, offsetof(struct list, count), &used);
}

static uint32_t value(uint32_t module, uint32_t table, const void *key, uint32_t key_size, uint32_t part, void *out,
		      uint32_t size, uint32_t offset)
{
	const struct module_id id = module_id(module);
	struct value ask = { .module = PTR(&id), .table = table, .store = 1, .key = { PTR(key), key_size, 0 }, .part = part,
		.data = PTR(out), .size = size, .offset = offset };
	uint64_t used;

	return request(GET_PARAMETER, &ask, sizeof(ask), &used);
}

#define SIZES(...) ((const uint32_t[4]){ __VA_ARGS__ })
#define COUNT(n) ((uint64_t[1]){ n })

static uint32_t word(const uint8_t *at)
{
	uint32_t w;

	memcpy(&w, at, sizeof(w));
	return w;
}

static uint64_t find_luid(const char *name)
{
	const uint32_t index = if_nametoindex(name);
	uint64_t luid = 0;

	check(value(NDIS, 2, &index, 4, 2, &luid, 8, 0) == SUCCESS, "a card's number leads to its key");
	return luid;
}

static void test_refusals(void)
{
	const uint64_t loopback = LOOPBACK_LUID, nobody = 0x6abcde000000ULL;
	const uint32_t one = 1, none = 0xfffff;
	uint32_t data[4];
	uint64_t count = 0;

	check(list(NDIS, 1, SIZES(0), &count) == MORE_ENTRIES && count, "a question for the number of cards");
	check(list(NDIS, 1, SIZES(0), COUNT(5)) == INVALID_PARAMETER, "room without parts");
	check(list(NDIS, 1, SIZES(4), COUNT(100)) == INVALID_PARAMETER, "a wrong key size");
	check(list(NDIS, 1, SIZES(8, 0, 0x28c), COUNT(100)) == BUFFER_TOO_SMALL, "a part that is too small");
	check(list(NDIS, 1, SIZES(8, 4), COUNT(100)) == INVALID_SIZE, "a part that the table does not have");
	check(list(NDIS, 1, SIZES(0, 0, 0x290), COUNT(100)) == INVALID_PARAMETER, "a part without the key");
	check(list(NDIS, 77, SIZES(8), COUNT(100)) == INVALID_PARAMETER, "an unknown table");
	check(list(0x77, 1, SIZES(8), COUNT(100)) == NOT_SUPPORTED, "an unknown module");
	check(list(NDIS, 2, SIZES(4, 0, 0, 8), COUNT(100)) == NOT_IMPLEMENTED, "the table of numbers has no list");
	check(row(NDIS, 1, &loopback, SIZES(8, 0, 0x28c, 0x238)) == BUFFER_TOO_SMALL, "a row with a small part");
	check(row(NDIS, 1, &loopback, SIZES(4, 0, 0x290, 0x238)) == INVALID_PARAMETER, "a row with a wrong key size");
	check(row(NDIS, 1, &nobody, SIZES(8, 0, 0x290, 0x238)) == NAME_NOT_FOUND, "a row that is not there");
	check(value(NDIS, 2, &none, 4, 2, data, 8, 0) == NAME_NOT_FOUND, "a number without a card");
	check(value(NDIS, 2, &one, 4, 2, data, 4, 4) == INVALID_PARAMETER, "half a key");
	check(value(NDIS, 1, &loopback, 8, 2, data, 4, 0x238) == INVALID_PARAMETER, "a value past the end");
	count = 100;
	check(list(IPV6, 33, SIZES(8, 0, 0x34c), &count) == INVALID_PARAMETER, "announced name servers have no list");
	check(row(IPV6, 33, &loopback, SIZES(8, 0, 0x34c)) == SUCCESS && !word(room[2]), "no router announced a name server");
	check(row(IPV6, 33, &nobody, SIZES(8, 0, 0x34c)) == NOT_FOUND, "nor to a card that is not there");
	check(value(NDIS, 1, &loopback, 8, 7, data, 4, 0) == INVALID_PARAMETER, "a part that no row has");
}

static void test_networks(void)
{
	const uint32_t session = 1, network = 1, unknown = 2;
	uint32_t data[4] = { 9, 9 }, identifier[4] = { 0 };

	check(value(NDIS, 8, NULL, 0, 0, data, 4, 0) == SUCCESS && data[0] == 1, "the network of the thread");
	check(value(NDIS, 9, &session, 4, 0, data, 4, 0) == NAME_NOT_FOUND, "no session has a network of its own");
	check(value(NDIS, 7, &network, 4, 0, identifier, 16, 0x654) == SUCCESS && identifier[0], "the identifier of a network");
	check(value(NDIS, 7, &unknown, 4, 0, data, 16, 0x654) == NAME_NOT_FOUND, "a network that is not there");
	data[0] = 9;
	check(value(NDIS, 11, identifier, 16, 2, data, 4, 0) == SUCCESS && data[0] == network, "back to its number");
	check(value(NDIS, 11, identifier, 16, 0, data, 4, 0) == INVALID_PARAMETER, "the number is in the fixed part only");
	identifier[0]++;
	check(value(NDIS, 11, identifier, 16, 2, data, 4, 0) == NAME_NOT_FOUND, "an identifier without a network");
	check(row(NDIS, 8, NULL, SIZES(0, 8)) == SUCCESS && word(room[1]) == 1 && !word(room[1] + 4), "both values at once");
	check(row(NDIS, 8, NULL, SIZES(0, 4)) == BUFFER_TOO_SMALL, "not enough room for both");
}

/* The full table and the brief one describe the cards that Linux has. */
static void test_cards(void)
{
	struct if_nameindex *cards = if_nameindex();
	uint64_t count = MAX_ROWS, brief = MAX_ROWS, loopback = LOOPBACK_LUID;
	uint32_t i, linux_count = 0, entries, connected = 0;

	for (i = 0; cards && cards[i].if_index; i++)
		linux_count++;
	entries = 2 * linux_count - 1; /* above each card, but not the loopback one, is its packet scheduler */
	check(list(NDIS, 1, SIZES(8, 0, 0x290, 0x238), &brief) == SUCCESS && brief == entries, "every card is in the list");
	for (i = 0; i < brief && i < MAX_ROWS; i++)
		if (word(room[2] + i * 0x290 + 0x218) == 1)
			connected++;
	check(connected >= 1, "a card works");
	check(list(NDIS, 0, SIZES(8, 0x444, 0xd8, 0x258), &count) == SUCCESS && count == entries, "with counters, too");
	check(row(NDIS, 0, &loopback, SIZES(8, 0x444, 0xd8, 0x258)) == SUCCESS, "the loopback card");
	check(word(room[3]) == if_nametoindex("lo") && word(room[3] + 0x208) == 24 && word(room[2]) == 1,
	      "its number, type and state");
	count = 1;
	if (linux_count > 1) {
		check(list(NDIS, 1, SIZES(8), &count) == MORE_ENTRIES && count == entries, "too little room");
		check(room[0][8] == 0xee, "nothing is written past it");
		count = MAX_ROWS;
		check(list(NDIS, 14, SIZES(8), &count) == SUCCESS && count == linux_count - 1, "what is above a card");
		for (i = connected = 0; i < count && i < MAX_ROWS; i++) {
			const uint32_t above = word(room[0] + 8 * i), below = word(room[0] + 8 * i + 4);

			connected += above != below && cards && below > 1 && below <= 0xffff;
		}
		check(connected == count, "it is an entry of its own");
	}
	count = MAX_ROWS;
	check(list(IPV4, 7, SIZES(8, 0xf0, 0x58, 0x20), &count) == SUCCESS && count == linux_count, "the cards of IPv4");
	count = MAX_ROWS;
	check(list(IPV6, 7, SIZES(8, 0xf0, 0x58, 0x20), &count) == SUCCESS && count == linux_count, "the cards of IPv6");
	if_freenameindex(cards);
}

static void test_addresses(void)
{
	struct ifaddrs *all, *a;
	int family;

	check(!getifaddrs(&all), "the addresses of Linux");
	for (family = 0; family < 2; family++) {
		const uint32_t key = family ? 24 : 16, bytes = family ? 16 : 4;
		uint64_t count = MAX_ROWS;
		uint32_t linux_count = 0, found = 0, i;

		check(list(family ? IPV6 : IPV4, 10, SIZES(key, 28, 8, 8), &count) == SUCCESS, "a list of addresses");
		for (a = all; a; a = a->ifa_next) {
			const void *address;
			uint64_t luid;

			if (!a->ifa_addr || a->ifa_addr->sa_family != (family ? AF_INET6 : AF_INET))
				continue;
			linux_count++;
			luid = find_luid(a->ifa_name);
			address = family ? (const void *)&((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr :
					   (const void *)&((struct sockaddr_in *)a->ifa_addr)->sin_addr;
			for (i = 0; i < count && i < MAX_ROWS; i++)
				found += !memcmp(room[0] + i * key, &luid, 8) && !memcmp(room[0] + i * key + 8, address, bytes);
		}
		check(count == linux_count && found == linux_count, "each address is there with its card");
	}
	freeifaddrs(all);
}

/* The way out, as /proc/net/route tells it */
/* Table 0 of the ip modules: the best way to an address */
struct way4 {
	uint32_t network;
	uint8_t to[4];
	uint32_t zone;
	uint8_t from[4];
	uint32_t from_zone, rest;
	uint64_t card;
};
struct way6 {
	uint32_t network;
	uint8_t to[16];
	uint32_t zone;
	uint8_t from[16];
	uint32_t from_zone, rest;
	uint64_t card;
};
#define WAY4 SIZES(sizeof(struct way4), 0, 0x68)
#define WAY6 SIZES(sizeof(struct way6), 0, 0x98)

static struct way4 way4(const char *to, const char *from)
{
	struct way4 key = { .network = 1 };

	inet_pton(AF_INET, to, key.to);
	if (from)
		inet_pton(AF_INET, from, key.from);
	return key;
}

/* @gateway, @luid: the default route of Linux, 0 when it has none */
static void test_ways(uint32_t gateway, uint64_t luid)
{
	struct way4 key = way4("127.0.0.1", NULL);
	struct way6 key6 = { .network = 1, .to = { [15] = 1 } };
	const uint8_t *got = room[2];
	char own[INET_ADDRSTRLEN];
	uint32_t number = 0, i, sum = 0;

	check(row(IPV4, 0, &key, WAY4) == SUCCESS && got[8] == 32 && word(got + 4) == htonl(INADDR_LOOPBACK) &&
	      word(got + 0x58) == 1 && word(got + 0x60) == htonl(INADDR_LOOPBACK) && got[0x44] == 1, "the way to this machine");
	check(value(IPV4, 0, &key, sizeof(key), 1, &number, 4, 0x58) == SUCCESS && number == 1, "only the number of its card");
	check(value(IPV4, 0, &key, sizeof(key), 1, &number, 0x10, 0x60) == INVALID_PARAMETER, "a value past the end of a way");
	check(value(IPV4, 0, &key, sizeof(key), 0, &number, 4, 0) == NOT_SUPPORTED, "a way has only one part");
	check(value(IPV4, 0, &key, sizeof(key), 3, &number, 4, 0) == INVALID_PARAMETER, "a part that no way has");
	check(row(IPV4, 0, &key, SIZES(0x1c, 0, 0x68)) == INVALID_PARAMETER, "half a question for a way");
	check(row(IPV4, 0, &key, SIZES(0x20, 0, 0x64)) == BUFFER_TOO_SMALL, "not enough room for a way");
	check(row(IPV4, 0, &key, SIZES(0x20, 0, 0x70)) == SUCCESS, "more room than a way needs");
	key.network = 2;
	check(row(IPV4, 0, &key, WAY4) == NOT_FOUND, "a way in a network that is not there");
	key = way4("127.0.0.53", NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && got[8] == 8 && word(got + 0x60) == htonl(INADDR_LOOPBACK) && !got[0x44],
	      "the way to another address of the loopback card");
	key = way4("1.1.1.1", "9.9.9.9");
	check(row(IPV4, 0, &key, WAY4) == NOT_FOUND, "from an address that this machine does not have");
	key = way4("1.1.1.1", "127.0.0.1");
	check(row(IPV4, 0, &key, WAY4) == UNREACHABLE, "to others from the loopback address");
	key = way4("1.1.1.1", NULL);
	key.card = LOOPBACK_LUID;
	check(row(IPV4, 0, &key, WAY4) == UNREACHABLE, "to others over the loopback card");
	key.card = 0x6abcde000000ULL;
	check(row(IPV4, 0, &key, WAY4) == NOT_FOUND, "over a card that is not there");
	check(row(IPV6, 0, &key6, WAY6) == SUCCESS && got[0x14] == 128 && word(got + 0x7c) == 1 &&
	      !memcmp(got + 0x84, key6.to, 16), "the way to this machine with IPv6");
	if (!luid)
		return;
	key = way4("1.1.1.1", NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && !got[8] && word(got + 0x28) == gateway && !memcmp(got + 0x18, &luid, 8) &&
	      word(got + 0x50) == gateway && word(got + 0x60), "the way to others");
	inet_ntop(AF_INET, got + 0x60, own, sizeof(own));
	key = way4("0.0.0.0", NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && !got[8] && word(got + 0x28) == gateway, "the way to nobody is the same");
	key = way4(own, NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && got[8] == 32 && !memcmp(got + 0x18, &luid, 8) &&
	      !memcmp(got + 0x60, key.to, 4), "the way to the own address");
	key = way4("1.1.1.1", own);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && !memcmp(got + 0x60, key.from, 4), "to others from the own address");
	key = way4("127.0.0.1", own);
	check(row(IPV4, 0, &key, WAY4) == INVALID_PARAMETER, "to the loopback card from the address of another one");
	key = way4("255.255.255.255", NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && got[8] == 32 && !memcmp(got + 0x18, &luid, 8), "the way to everybody near");
	key = way4("224.0.0.251", NULL);
	check(row(IPV4, 0, &key, WAY4) == SUCCESS && word(got + 0x60), "a group has a source address");
	for (i = 0; i < 0x60; i++)
		sum += got[i];
	check(!sum, "but no route");
}

static void test_routes(void)
{
	char line[256], name[IFNAMSIZ];
	unsigned int destination, gateway, flags;
	uint64_t count = MAX_ROWS, luid = 0;
	uint32_t i, way_out = 0;
	FILE *f = fopen("/proc/net/route", "r");

	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "%15s %x %x %x", name, &destination, &gateway, &flags) == 4 && !destination && gateway) {
			luid = find_luid(name);
			break;
		}
	if (f)
		fclose(f);
	check(list(IPV4, 16, SIZES(48, 32, 20, 8), &count) == SUCCESS && count >= 2, "a list of routes");
	for (i = 0; i < count && i < MAX_ROWS && luid; i++) {
		const uint8_t *key = room[0] + i * 48;

		if (!word(key + 4) && !key[8] && word(key + 0x28) == gateway && !memcmp(key + 0x18, &luid, 8)) {
			uint8_t copy[48];

			memcpy(copy, key, sizeof(copy));
			copy[9] = 0x55; /* callers leave rubbish there */
			way_out = row(IPV4, 16, copy, SIZES(48, 32, 20, 8)) == SUCCESS;
			break;
		}
	}
	check(!luid || way_out, "the way out is one of them");
	count = MAX_ROWS;
	check(list(IPV6, 16, SIZES(72, 32, 32, 8), &count) == SUCCESS, "a list of IPv6 routes");
	count = MAX_ROWS;
	check(list(IPV4, 8, SIZES(16), &count) == SUCCESS && !count, "an empty table");
	test_ways(gateway, luid);
}

struct wait {
	uint64_t status[2]; /* the status block */
	uint64_t event;
	struct module_id id;
	struct { uint64_t unknown, module, table, overlapped, device; } ask;
};

static uint32_t begin_wait(struct wait *w, uint32_t module, uint32_t table)
{
	memset(w, 0, sizeof(*w));
	w->status[0] = 0x55;
	w->id = module_id(module);
	w->ask.module = PTR(&w->id);
	w->ask.table = table;
	/* a manual event that is set: the request has to reset it */
	check(CALL("NtCreateEvent", PTR(&w->event), 0x1f0003, 0, 0, 1) == SUCCESS, "an event");
	return CALL("NtDeviceIoControlFile", nsi, w->event, 0, PTR(w), PTR(w->status), WAIT_FOR_CHANGE, PTR(&w->ask),
		    sizeof(w->ask), PTR(&w->ask), sizeof(w->ask));
}

static int is_over(const struct wait *w, int64_t tenths)
{
	int64_t limit = -tenths * 1000000;

	return CALL("NtWaitForSingleObject", w->event, 0, PTR(&limit)) == SUCCESS;
}

static uint32_t cancel_wait(const uint64_t *status)
{
	uint64_t io[2] = { 0 }, target = PTR(status);

	return CALL("NtDeviceIoControlFile", nsi, 0, 0, 0, PTR(io), CANCEL_WAIT, PTR(&target), sizeof(target), 0, 0);
}

static void close_handle(uint64_t handle)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = handle };

	check(!ioctl(dev, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status, "close a handle");
}

/* Needs root: an address of the loopback card comes and goes. */
static void test_waits(void)
{
	static struct wait addresses, routes, cards, refused;
	uint64_t nobody[2];

	check(begin_wait(&refused, NDIS, 2) == INVALID_PARAMETER, "a table that does not tell about changes");
	check(begin_wait(&refused, 0x77, 1) == NOT_SUPPORTED, "a wait for an unknown module");
	check(!is_over(&refused, 0), "a refused request resets its event");
	check(begin_wait(&addresses, IPV4, 10) == PENDING, "wait for a change of the addresses");
	check(begin_wait(&routes, IPV4, 16) == PENDING, "wait for a change of the routes");
	check(begin_wait(&cards, NDIS, 1) == PENDING, "wait for a change of the cards");
	check(!is_over(&addresses, 1) && !is_over(&cards, 0), "nothing has changed yet");
	check(!system("ip addr add 127.77.0.1/32 dev lo"), "a new address");
	check(is_over(&addresses, 20) && (uint32_t)addresses.status[0] == SUCCESS, "the program hears about it");
	check(is_over(&routes, 20) && (uint32_t)routes.status[0] == SUCCESS, "it has a route, too");
	check(!is_over(&cards, 2), "the cards are the same");
	check(cancel_wait(cards.status) == SUCCESS, "cancel a wait");
	check(is_over(&cards, 0) && (uint32_t)cards.status[0] == CANCELLED, "it ends as canceled");
	check(cancel_wait(nobody) == NOT_FOUND, "cancel a wait that does not exist");
	check(begin_wait(&addresses, IPV4, 10) == PENDING, "wait again");
	check(!system("ip addr del 127.77.0.1/32 dev lo"), "the address goes");
	check(is_over(&addresses, 20) && (uint32_t)addresses.status[0] == SUCCESS, "the program hears about that, too");
	check(begin_wait(&addresses, IPV4, 10) == PENDING, "a last wait");
	close_handle(nsi);
	check(is_over(&addresses, 0) && (uint32_t)addresses.status[0] == CANCELLED, "it ends with the file");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	dev = open("/dev/glassbone", O_RDWR);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	check(open_device(), "open the device");
	test_refusals();
	test_networks();
	test_cards();
	test_addresses();
	test_routes();
	test_waits();
	printf("network_info: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
