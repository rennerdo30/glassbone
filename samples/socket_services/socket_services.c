// SPDX-License-Identifier: GPL-2.0-only
/*
 * Sockets as Winsock uses them, told line by line: the requests to \Device\Afd, their status and their data.
 *
 * The same source runs on Windows 11, where it calls ntdll, and against glassbone.ko, where it calls
 * the kernel's services. socket_services.expected is what Windows 11 x64 prints. The kernel has to print
 * the same. It talks to itself over the loopback card only. Ports are not printed, they differ.
 *
 * Windows: cl /O2 socket_services.c, then socket_services.exe > socket_services.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o socket_services socket_services.c
 *          ./socket_services socket_services.expected
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[14]){ __VA_ARGS__ })

#ifdef _WIN32
#include <windows.h>

typedef LONG (NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static uint32_t call(const char *name, const uint64_t *a)
{
	nt_call f = (nt_call)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	return f ? (uint32_t)f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13]) :
		   0xC0000139U;
}

static int start(void)
{
	return 1;
}

#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

static int g_fd;

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };
	size_t n = sizeof(request.args) / sizeof(request.args[0]);

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, (n < 14 ? n : 14) * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static int start(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	return g_fd >= 0;
}

#endif

/* ---- What is printed, or compared with the lines of Windows ---- */

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[600], wanted[600];
	va_list ap;

	va_start(ap, format);
	vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (!g_expected) {
		printf("%s\n", line);
		return;
	}
	if (!fgets(wanted, sizeof(wanted), g_expected))
		snprintf(wanted, sizeof(wanted), "(no more lines)");
	wanted[strcspn(wanted, "\r\n")] = 0;
	if (!strcmp(line, wanted)) {
		g_same++;
		return;
	}
	g_different++;
	printf("FAIL got:     %s\n     Windows: %s\n", line, wanted);
}

/* ---- Requests ---- */

#define UNTOUCHED   0x5555U
#define SECONDS(n)  (-10000000LL * (n))
#define ACCESS      0xC0140000U /* as mswsock asks: read, write, synchronize, change the owner's rights */

#define BIND        0x12003U
#define CONNECT     0x12007U
#define LISTEN      0x1200bU
#define WAIT_LISTEN 0x1200cU
#define ACCEPT      0x12010U
#define RECEIVE     0x12017U
#define RECEIVE_FROM 0x1201bU
#define SEND        0x1201fU
#define SEND_TO     0x12023U
#define POLL        0x12024U
#define DISCONNECT  0x1202bU
#define ADDRESS     0x1202fU
#define WAITING_BYTES 0x12033U
#define SET_INFO    0x1203bU
#define PEER        0x1203fU
#define GET_INFO    0x1207bU
#define SUPER_ACCEPT 0x12083U
#define EVENT_SELECT 0x12087U
#define ENUM_EVENTS 0x1208bU
#define TRANSPORT   0x120bfU
#define SUPER_CONNECT 0x120c7U

#define V4          2U
#define V6          23U
#define STREAM      1U
#define DATAGRAM    2U
#define TCP         6U
#define UDP         17U

#define OVERLAPPED  2U
#define NORMAL      0x20U
#define PEEK        0x80U
#define WAIT_ALL    0x4000U

#define READABLE    0x001U
#define WRITABLE    0x004U
#define END_OF_DATA 0x008U
#define ABORTED     0x010U
#define CLOSED      0x020U
#define CONNECTED   0x040U
#define ACCEPTABLE  0x080U
#define CONNECT_FAILED 0x100U
#define EVERYTHING  0x1ffU

struct ustr {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
};

struct oattr {
	uint32_t length, pad;
	uint64_t root, name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};

struct iosb {
	uint64_t status, info;
};

struct address {
	uint16_t family, port;
	uint8_t v4[4]; /* or the flow of IPv6 */
	uint8_t v6[16];
	uint32_t scope;
};
#define SIZE_V4 16U
#define SIZE_V6 28U

struct buffer {
	uint32_t length, pad;
	uint64_t data;
};

struct transfer {
	uint64_t buffers;
	uint32_t count, flags, kind, pad;
	uint64_t address, address_length; /* of a received datagram */
	uint8_t more[48];
	uint32_t to_length, pad2; /* of a datagram to send */
	uint64_t to;
};

#define REQUESTS 12
static struct request {
	struct iosb io;
	uint64_t event;
	struct transfer transfer;
	struct buffer buffer[3];
	struct address address;
	uint32_t address_length;
	uint8_t data[256];
} g_requests[REQUESTS];

static struct request *fresh(int n)
{
	struct request *r = &g_requests[n];

	if (!r->event)
		CALL("NtCreateEvent", PTR(&r->event), 0x1F0003, 0, 0, 0);
	CALL("NtResetEvent", r->event, 0);
	r->io.status = UNTOUCHED;
	r->io.info = UNTOUCHED;
	memset(r->data, '.', sizeof(r->data));
	return r;
}

static int wait_event(uint64_t event, int64_t timeout)
{
	return !CALL("NtWaitForSingleObject", event, 0, PTR(&timeout));
}

static const char *shown(const struct request *r)
{
	static char text[300];
	const uint32_t n = (uint32_t)r->io.info;
	uint32_t i;

	if ((uint32_t)r->io.status == UNTOUCHED || n > sizeof(r->data))
		return "";
	text[0] = ' ';
	text[1] = '\'';
	for (i = 0; i < n; i++)
		text[2 + i] = r->data[i] >= 32 && r->data[i] < 127 ? (char)r->data[i] : '?';
	text[2 + n] = '\'';
	text[3 + n] = 0;
	return text;
}

static void outcome(const char *what, int n, uint32_t st, int with_data)
{
	const struct request *r = &g_requests[n];

	say("%s: %08x block %x/%x event %d%s", what, st, (uint32_t)r->io.status, (uint32_t)r->io.info,
	    wait_event(r->event, 0), with_data ? shown(r) : "");
}

/* A request that is still open, or one that ended in the meantime */
static void later(const char *what, int n, int with_data)
{
	const struct request *r = &g_requests[n];
	const int ended = wait_event(r->event, SECONDS(3));

	say("%s: ended %d block %x/%x%s", what, ended, (uint32_t)r->io.status, (uint32_t)r->io.info, with_data ? shown(r) : "");
}

/* For requests that Windows sometimes ends at once and sometimes not: only how they end */
static uint32_t settled(int n, uint32_t st)
{
	struct request *r = &g_requests[n];

	if (st == 0x103)
		return wait_event(r->event, SECONDS(5)) ? (uint32_t)r->io.status : 0x102;
	return st;
}

static uint32_t control(uint64_t h, int n, uint32_t code, const void *in, uint32_t in_length, void *out, uint32_t out_length)
{
	struct request *r = &g_requests[n];

	return CALL("NtDeviceIoControlFile", h, r->event, 0, 0, PTR(&r->io), code, PTR(in), in_length, PTR(out), out_length);
}

static uint32_t g_access = ACCESS;

static uint32_t open_raw(uint64_t *h, const char *path, const void *ea, uint32_t ea_length, struct iosb *io)
{
	static uint16_t wide[100];
	struct ustr name = { 0 };
	struct oattr oa = { 0 };
	size_t i;

	for (i = 0; path[i]; i++)
		wide[i] = (uint8_t)path[i];
	name.length = name.room = (uint16_t)(i * 2);
	name.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&name);
	oa.flags = 0x40;
	io->status = io->info = UNTOUCHED;
	*h = 0;
	return CALL("NtCreateFile", PTR(h), g_access, PTR(&oa), PTR(io), 0, 0, 3, 3, 0, PTR(ea), ea_length);
}

struct open_packet {
	uint32_t next;
	uint8_t flags, name_length;
	uint16_t value_length;
	char name[16];
	uint32_t endpoint, group, family, type, protocol, device_length;
	uint8_t rest[12];
};

static struct open_packet packet(uint32_t family, uint32_t type, uint32_t protocol)
{
	struct open_packet p = { 0 };

	p.name_length = 15;
	p.value_length = 30;
	memcpy(p.name, "AfdOpenPacketXX", 16);
	p.endpoint = type == DATAGRAM ? 0x11 : 0;
	p.family = family;
	p.type = type;
	p.protocol = protocol;
	return p;
}

static uint64_t sock(uint32_t family, uint32_t type)
{
	const struct open_packet p = packet(family, type, type == DATAGRAM ? UDP : TCP);
	struct iosb io;
	uint64_t h;
	const uint32_t st = open_raw(&h, "\\Device\\Afd\\Endpoint", &p, 57, &io);

	if (st)
		say("no socket: %08x", st);
	return h;
}

static void shut(uint64_t h)
{
	if (h)
		CALL("NtClose", h);
}

static struct address loopback(uint16_t port)
{
	struct address a = { 0 };

	a.family = V4;
	a.port = port;
	a.v4[0] = 127;
	a.v4[3] = 1;
	return a;
}

static struct address loopback6(uint16_t port)
{
	struct address a = { 0 };

	a.family = V6;
	a.port = port;
	a.v6[15] = 1;
	return a;
}

static uint32_t size_of(const struct address *a)
{
	return a->family == V6 ? SIZE_V6 : SIZE_V4;
}

/* Binds and gives the address back, with the port */
static uint32_t bind_to(uint64_t h, struct address *a, uint32_t sharing)
{
	struct {
		uint32_t sharing;
		struct address a;
	} in = { sharing, *a };
	const uint32_t size = size_of(a);

	fresh(11);
	return settled(11, control(h, 11, BIND, &in, 4 + size, a, size));
}

static uint32_t connect_start(uint64_t h, int n, const struct address *to)
{
	static struct {
		uint64_t san, root, leaf;
		struct address to;
	} in[REQUESTS];

	in[n].san = in[n].root = in[n].leaf = 0;
	in[n].to = *to;
	fresh(n);
	return control(h, n, CONNECT, &in[n], 24 + size_of(to), 0, 0);
}

static uint32_t connect_to(uint64_t h, const struct address *to)
{
	return settled(11, connect_start(h, 11, to));
}

static uint32_t listen_on(uint64_t h, uint32_t backlog)
{
	uint32_t in[3] = { 0, backlog, 0 };

	fresh(11);
	return settled(11, control(h, 11, LISTEN, in, 12, 0, 0));
}

static uint32_t receive(uint64_t h, int n, uint32_t length, uint32_t flags, uint32_t kind)
{
	struct request *r = fresh(n);

	memset(&r->transfer, 0, sizeof(r->transfer));
	r->buffer[0].length = length;
	r->buffer[0].data = PTR(r->data);
	r->transfer.buffers = PTR(r->buffer);
	r->transfer.count = 1;
	r->transfer.flags = flags;
	r->transfer.kind = kind;
	return control(h, n, RECEIVE, &r->transfer, 24, 0, 0);
}

static uint32_t send_text(uint64_t h, int n, const char *text, uint32_t flags)
{
	struct request *r = fresh(n);

	memset(&r->transfer, 0, sizeof(r->transfer));
	r->buffer[0].length = (uint32_t)strlen(text);
	memcpy(r->data, text, r->buffer[0].length);
	r->buffer[0].data = PTR(r->data);
	r->transfer.buffers = PTR(r->buffer);
	r->transfer.count = 1;
	r->transfer.flags = flags;
	return control(h, n, SEND, &r->transfer, 24, 0, 0);
}

static uint32_t receive_from(uint64_t h, int n, uint32_t length, uint32_t flags, uint32_t kind)
{
	struct request *r = fresh(n);

	memset(&r->transfer, 0, sizeof(r->transfer));
	memset(&r->address, 0, sizeof(r->address));
	r->address_length = sizeof(r->address);
	r->buffer[0].length = length;
	r->buffer[0].data = PTR(r->data);
	r->transfer.buffers = PTR(r->buffer);
	r->transfer.count = 1;
	r->transfer.flags = flags;
	r->transfer.kind = kind;
	r->transfer.address = PTR(&r->address);
	r->transfer.address_length = PTR(&r->address_length);
	return control(h, n, RECEIVE_FROM, &r->transfer, 40, 0, 0);
}

static uint32_t send_to(uint64_t h, int n, const char *text, uint32_t flags, const struct address *to)
{
	struct request *r = fresh(n);

	memset(&r->transfer, 0, sizeof(r->transfer));
	r->buffer[0].length = (uint32_t)strlen(text);
	memcpy(r->data, text, r->buffer[0].length);
	r->buffer[0].data = PTR(r->data);
	r->address = *to;
	r->transfer.buffers = PTR(r->buffer);
	r->transfer.count = 1;
	r->transfer.flags = flags;
	r->transfer.to_length = size_of(to);
	r->transfer.to = PTR(&r->address);
	return control(h, n, SEND_TO, &r->transfer, 104, 0, 0);
}

static void rx(const char *what, uint64_t h, int n, uint32_t length, uint32_t flags, uint32_t kind)
{
	const uint32_t st = receive(h, n, length, flags, kind);

	outcome(what, n, st, 1);
}

static void tx(const char *what, uint64_t h, int n, const char *text)
{
	const uint32_t st = send_text(h, n, text, 0);

	outcome(what, n, st, 0);
}

static void rx_from(const char *what, uint64_t h, int n, uint32_t length, uint32_t flags, uint32_t kind, uint16_t port)
{
	const uint32_t st = receive_from(h, n, length, flags, kind);
	const struct request *r = &g_requests[n];

	say("%s: %08x block %x/%x event %d%s from family %u port %s length %u", what, st, (uint32_t)r->io.status,
	    (uint32_t)r->io.info, wait_event(r->event, 0), shown(r), r->address.family,
	    !r->address.port ? "none" : r->address.port == port ? "right" : "other", r->address_length);
}

/* Whether data is there, so that no line depends on how fast it travels */
static void until(uint64_t h, uint32_t events)
{
	struct {
		int64_t timeout;
		uint32_t count, unique;
		struct {
			uint64_t handle;
			uint32_t events, status;
		} item[1];
	} poll = { SECONDS(3), 1, 0, { { h, events, 0 } } };

	fresh(10);
	settled(10, control(h, 10, POLL, &poll, sizeof(poll), &poll, sizeof(poll)));
}

struct poll_item {
	uint64_t handle;
	uint32_t events, status;
};
static struct poll_request {
	int64_t timeout;
	uint32_t count, unique;
	struct poll_item item[4];
} g_polls[REQUESTS];

static uint32_t poll_start(uint64_t h, int n, int64_t timeout, uint32_t count, const struct poll_item *items)
{
	struct poll_request *p = &g_polls[n];
	const uint32_t size = 16 + count * 16;

	memset(p, 0, sizeof(*p));
	p->timeout = timeout;
	p->count = count;
	memcpy(p->item, items, count * sizeof(*items));
	fresh(n);
	return control(h, n, POLL, p, size, p, size);
}

static void poll_told(const char *what, int n, uint32_t st, const uint64_t *handles, uint32_t known)
{
	const struct poll_request *p = &g_polls[n];
	const struct request *r = &g_requests[n];
	char list[200] = "";
	uint32_t i, k;

	for (i = 0; !(st >> 31) && i < p->count && i < 4; i++) {
		for (k = 0; k < known && handles[k] != p->item[i].handle; k++)
			;
		snprintf(list + strlen(list), sizeof(list) - strlen(list), ", socket %u events %03x status %08x", k,
			 p->item[i].events, p->item[i].status);
	}
	say("%s: %08x block %x/%x count %u%s", what, st, (uint32_t)r->io.status, (uint32_t)r->io.info, p->count, list);
}

static void poll_two(const char *what, uint64_t a, uint32_t events_a, uint64_t b, uint32_t events_b, int64_t timeout)
{
	const struct poll_item items[2] = { { a, events_a, 0 }, { b, events_b, 0 } };
	const uint64_t handles[2] = { a, b };
	const uint32_t st = settled(3, poll_start(a, 3, timeout, b ? 2 : 1, items));

	poll_told(what, 3, st, handles, 2);
}

/* ---- Files ---- */

static void opened(const char *what, const char *path, const void *ea, uint32_t ea_length)
{
	struct iosb io;
	uint64_t h;
	const uint32_t st = open_raw(&h, path, ea, ea_length, &io);

	say("%s: %08x block %x/%x", what, st, (uint32_t)io.status, (uint32_t)io.info);
	shut(st >> 31 ? 0 : h);
}

static void opens(void)
{
	struct open_packet p = packet(V4, STREAM, TCP);

	say("== opens");
	opened("stream", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V4, DATAGRAM, UDP);
	opened("datagram", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V6, STREAM, TCP);
	opened("stream IPv6", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V6, DATAGRAM, UDP);
	opened("datagram IPv6", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V4, STREAM, 0);
	opened("stream without a protocol", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V4, STREAM, TCP);
	opened("another name", "\\Device\\Afd\\Whatever", &p, 57);
	opened("without a packet", "\\Device\\Afd\\Endpoint", 0, 0);
	opened("helper file", "\\Device\\Afd\\AsyncConnectHlp", 0, 0);
	p = packet(99, STREAM, TCP);
	opened("unknown family", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V4, STREAM, UDP);
	opened("a stream of datagrams", "\\Device\\Afd\\Endpoint", &p, 57);
	p = packet(V4, STREAM, TCP);
	p.name[0] = 'B';
	opened("another packet", "\\Device\\Afd\\Endpoint", &p, 57);
}

/* ---- Addresses ---- */

static void where(const char *what, uint64_t h, uint32_t code, uint32_t room, uint16_t port)
{
	struct request *r = fresh(0);
	const uint32_t st = settled(0, control(h, 0, code, 0, 0, &r->address, room));

	if (st >> 31)
		say("%s: %08x", what, st);
	else
		say("%s: %08x length %x family %u port %s address %u.%u.%u.%u", what, st, (uint32_t)r->io.info, r->address.family,
		    !r->address.port ? "none" : r->address.port == port ? "right" : "other", r->address.v4[0], r->address.v4[1],
		    r->address.v4[2], r->address.v4[3]);
}

static void addresses(void)
{
	uint64_t a = sock(V4, STREAM), b = sock(V4, STREAM), c = sock(V6, STREAM);
	struct address at = loopback(0), other = loopback(0), six = loopback6(0), same;
	uint32_t st;

	say("== addresses");
	where("before a bind", a, ADDRESS, SIZE_V4, 0);
	where("the peer of nobody", a, PEER, SIZE_V4, 0);
	st = bind_to(a, &at, 2);
	say("bind: %08x length %x port %s", st, (uint32_t)g_requests[11].io.info, at.port ? "there" : "none");
	where("after a bind", a, ADDRESS, SIZE_V4, at.port);
	where("in less room", a, ADDRESS, 8, at.port);
	where("in more room", a, ADDRESS, SIZE_V6, at.port);
	where("the peer of nobody after a bind", a, PEER, SIZE_V4, 0);
	same = at;
	say("bind again: %08x", bind_to(a, &same, 2));
	same = at;
	say("bind to a port in use: %08x", bind_to(b, &same, 2));
	same = at;
	say("bind to a port in use, for itself: %08x", bind_to(b, &same, 3));
	other.v4[0] = 203;
	other.v4[2] = 113;
	say("bind to a foreign address: %08x", bind_to(b, &other, 2));
	other = loopback(0);
	other.family = 99;
	say("bind to an unknown family: %08x", bind_to(b, &other, 2));
	other = loopback6(0);
	say("bind to an address of the other family: %08x", bind_to(b, &other, 2));
	memset(&other, 0, sizeof(other));
	other.family = V4;
	st = bind_to(b, &other, 2);
	say("bind to any address: %08x address %u.%u.%u.%u port %s", st, other.v4[0], other.v4[1], other.v4[2], other.v4[3],
	    other.port ? "there" : "none");
	st = bind_to(c, &six, 2);
	say("bind IPv6: %08x length %x address ends with %u port %s", st, (uint32_t)g_requests[11].io.info, six.v6[15],
	    six.port ? "there" : "none");
	shut(a);
	shut(b);
	shut(c);
}

/* The machine needs an IPv4 address besides loopback. */
static void own_addresses(void)
{
	static const uint16_t families[] = { V4, 0, 99 };
	uint64_t h = sock(V4, DATAGRAM);
	uint8_t out[1024];
	uint32_t i, k, st;

	say("== own addresses");
	for (i = 0; i < 3; i++) {
		uint32_t count, right = 1, at = 4;

		memset(out, 0xcc, sizeof(out));
		fresh(0);
		st = settled(0, control(h, 0, 0x120b3U, &families[i], 2, out, sizeof(out)));
		count = *(uint32_t *)out;
		for (k = 0; k < count && k < 50; k++, at += 18)
			right &= *(uint16_t *)(out + at) == 14 && *(uint16_t *)(out + at + 2) == V4 && !out[at + 4] && out[at + 6] &&
				 out[at + 6] != 127 && !out[at + 17];
		say("family %u: %08x some %d right %u length %d", families[i], st, count > 0, right, (uint32_t)g_requests[0].io.info == at);
	}
	for (i = 0; i < 9; i += 4) {
		fresh(0);
		st = settled(0, control(h, 0, 0x120b3U, families, 2, out, i));
		say("in %u bytes: %08x", i, st);
	}
	fresh(0);
	say("without a family: %08x", settled(0, control(h, 0, 0x120b3U, 0, 0, out, sizeof(out))));
	shut(h);
}

/* ---- Datagrams ---- */

static void cancel(const char *what, uint64_t h, int n)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	const uint32_t st = CALL("NtCancelIoFileEx", h, n < 0 ? 0 : PTR(&g_requests[n].io), PTR(&io));

	say("%s: cancel %08x", what, st);
}

static void datagrams(void)
{
	uint64_t a = sock(V4, DATAGRAM), b = sock(V4, DATAGRAM), c;
	struct address at = loopback(0), from = loopback(0), nobody;
	struct request *r;
	uint32_t st;

	say("== datagrams");
	outcome("receive before a bind", 1, receive_from(a, 1, 20, OVERLAPPED, NORMAL), 1);
	bind_to(a, &at, 2);
	outcome("send before a bind", 0, send_to(b, 0, "early", 0, &at), 0);
	bind_to(b, &from, 2);
	outcome("send", 0, send_to(b, 0, "hello", 0, &at), 0);
	until(a, READABLE);
	rx_from("receive", a, 1, 20, 0, NORMAL, from.port);
	send_to(b, 0, "peeked", 0, &at);
	until(a, READABLE);
	rx_from("peek only", a, 1, 20, 0, PEEK, from.port);
	rx_from("peek", a, 1, 20, 0, NORMAL | PEEK, from.port);
	rx_from("receive after a peek", a, 1, 20, 0, NORMAL, from.port);
	send_to(b, 0, "too long", 0, &at);
	until(a, READABLE);
	rx_from("into less room", a, 1, 3, 0, NORMAL, from.port);
	send_to(b, 0, "", 0, &at);
	until(a, READABLE);
	rx_from("an empty one", a, 1, 20, 0, NORMAL, from.port);
	send_to(b, 0, "first", 0, &at);
	send_to(b, 0, "second", 0, &at);
	until(a, READABLE);
	fresh(0);
	st = control(a, 0, WAITING_BYTES, 0, 0, g_requests[0].data, 8);
	outcome("how much is there", 0, st, 0);
	say("  %u bytes, %u", *(uint32_t *)g_requests[0].data, *(uint32_t *)(g_requests[0].data + 4));
	rx_from("the first", a, 1, 20, 0, NORMAL, from.port);
	rx_from("the second", a, 1, 20, 0, NORMAL, from.port);
	outcome("nothing there, at once", 1, receive_from(a, 1, 20, 0, NORMAL), 1);
	cancel("the one that waits", a, 1);
	later("  it", 1, 0);
	outcome("nothing there, overlapped", 2, receive_from(a, 2, 20, OVERLAPPED, NORMAL), 1);
	outcome("another one", 3, receive_from(a, 3, 20, OVERLAPPED, NORMAL), 1);
	send_to(b, 0, "for the first", 0, &at);
	later("  the first", 2, 1);
	outcome("  the other", 3, 0, 0);
	send_to(b, 0, "for the other", 0, &at);
	later("  the other", 3, 1);

	/* in two parts */
	r = fresh(1);
	receive_from(a, 1, 4, OVERLAPPED, NORMAL);
	send_to(b, 0, "cut off", 0, &at);
	later("an open one into less room", 1, 1);
	send_to(b, 0, "scattered", 0, &at);
	until(a, READABLE);
	r = fresh(1);
	memset(&r->transfer, 0, sizeof(r->transfer));
	r->buffer[0].length = 3;
	r->buffer[0].data = PTR(r->data);
	r->buffer[1].length = 40;
	r->buffer[1].data = PTR(r->data + 100);
	r->transfer.buffers = PTR(r->buffer);
	r->transfer.count = 2;
	r->transfer.kind = NORMAL;
	st = control(a, 1, RECEIVE_FROM, &r->transfer, 40, 0, 0);
	say("scattered: %08x %x '%.3s' '%.6s'", st, (uint32_t)r->io.info, (char *)r->data, (char *)r->data + 100);

	/* with a fixed peer */
	say("connect: %08x", connect_to(b, &at));
	where("the peer", b, PEER, SIZE_V4, at.port);
	tx("send to the peer", b, 0, "over");
	rx_from("receive", a, 1, 20, 0, NORMAL, from.port);
	send_to(a, 0, "back", 0, &from);
	until(b, READABLE);
	rx("receive from the peer", b, 1, 20, 0, NORMAL);
	c = sock(V4, DATAGRAM);
	nobody = loopback(0);
	bind_to(c, &nobody, 2);
	send_to(c, 0, "stranger", 0, &from);
	outcome("a stranger does not get through", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 1);
	send_to(a, 0, "friend", 0, &from);
	later("  only the peer", 1, 1);
	shut(c);

	/* nobody there */
	c = sock(V4, DATAGRAM);
	from = loopback(0);
	bind_to(c, &from, 2);
	outcome("send to a closed port", 0, send_to(c, 0, "x", 0, &nobody), 0);
	until(c, READABLE | ABORTED | END_OF_DATA);
	poll_two("  a poll tells", c, EVERYTHING, 0, 0, 0);
	st = settled(1, receive_from(c, 1, 20, OVERLAPPED, NORMAL));
	say("  the next receive: %08x", st);
	outcome("  the one after that", 1, receive_from(c, 1, 20, OVERLAPPED, NORMAL), 0);

	/* the end of a socket ends its requests */
	shut(c);
	later("closed while it waits", 1, 0);
	outcome("receive on a closed handle", 1, receive_from(c, 1, 20, OVERLAPPED, NORMAL), 0);
	shut(a);
	shut(b);
}

/* ---- Streams ---- */

/* Gives a pair of connected sockets */
static int pair(uint64_t *client, uint64_t *server, uint16_t *client_port)
{
	uint64_t listener = sock(V4, STREAM);
	struct address at = loopback(0), own = loopback(0);
	struct {
		uint32_t sequence;
		struct address from;
	} got;
	struct {
		uint32_t san, sequence;
		uint64_t handle;
	} give = { 0 };
	uint32_t st;

	*client = sock(V4, STREAM);
	*server = sock(V4, STREAM);
	if (bind_to(listener, &at, 2) || listen_on(listener, 5) || bind_to(*client, &own, 2))
		return 0;
	if (connect_to(*client, &at))
		return 0;
	fresh(11);
	st = settled(11, control(listener, 11, WAIT_LISTEN, 0, 0, &got, 4 + SIZE_V4));
	if (st)
		return 0;
	give.sequence = got.sequence;
	give.handle = *server;
	fresh(11);
	st = settled(11, control(listener, 11, ACCEPT, &give, 16, 0, 0));
	shut(listener);
	if (client_port)
		*client_port = own.port;
	return !st;
}

static void disconnect(const char *what, uint64_t h, uint32_t how)
{
	struct {
		uint32_t how, pad;
		int64_t timeout;
	} in = { how, 0, -1 };

	fresh(9);
	say("%s: %08x", what, settled(9, control(h, 9, DISCONNECT, &in, 16, 0, 0)));
}

static void listeners(void)
{
	uint64_t l = sock(V4, STREAM), a = sock(V4, STREAM), b = sock(V4, STREAM), c = sock(V4, STREAM), d;
	struct address at = loopback(0), own = loopback(0), own2 = loopback(0), gone, other;
	struct {
		uint32_t sequence;
		struct address from;
	} got[2];
	struct {
		uint32_t san, sequence;
		uint64_t handle;
	} give = { 0 };
	uint32_t st;

	say("== listeners");
	say("listen before a bind: %08x", listen_on(l, 5));
	l = sock(V4, STREAM);
	bind_to(l, &at, 2);
	outcome("wait before a listen", 0, (fresh(0), control(l, 0, WAIT_LISTEN, 0, 0, &got[0], 4 + SIZE_V4)), 0);
	say("listen: %08x", listen_on(l, 5));
	say("listen again: %08x", listen_on(l, 5));
	where("the peer of a listener", l, PEER, SIZE_V4, 0);
	outcome("receive on a listener", 1, receive(l, 1, 10, OVERLAPPED, NORMAL), 0);
	fresh(0);
	outcome("wait for a connection", 0, control(l, 0, WAIT_LISTEN, 0, 0, &got[0], 4 + SIZE_V4), 0);
	bind_to(a, &own, 2);
	say("connect: %08x", connect_to(a, &at));
	later("  it came", 0, 0);
	say("  from family %u port %s", got[0].from.family, got[0].from.port == own.port ? "right" : "other");
	bind_to(b, &own2, 2);
	say("connect another one: %08x", connect_to(b, &at));
	fresh(1);
	st = settled(1, control(l, 1, WAIT_LISTEN, 0, 0, &got[1], 4 + SIZE_V4));
	say("wait again: %08x port %s sequence %s", st, got[1].from.port == own2.port ? "right" : "other",
	    got[1].sequence == got[0].sequence ? "same" : "another");
	give.sequence = 0x7777;
	give.handle = c;
	fresh(0);
	outcome("accept what never came", 0, control(l, 0, ACCEPT, &give, 16, 0, 0), 0);
	give.sequence = got[1].sequence;
	fresh(0);
	outcome("accept the second", 0, control(l, 0, ACCEPT, &give, 16, 0, 0), 0);
	where("  its address", c, ADDRESS, SIZE_V4, at.port);
	where("  its peer", c, PEER, SIZE_V4, own2.port);
	fresh(0);
	outcome("accept the same again", 0, control(l, 0, ACCEPT, &give, 16, 0, 0), 0);
	give.sequence = got[0].sequence;
	fresh(0);
	outcome("accept with a socket in use", 0, control(l, 0, ACCEPT, &give, 16, 0, 0), 0);
	d = sock(V4, STREAM);
	give.handle = d;
	fresh(0);
	outcome("accept the first", 0, control(l, 0, ACCEPT, &give, 16, 0, 0), 0);
	tx("send", b, 0, "second");
	until(c, READABLE);
	rx("receive", c, 1, 20, 0, NORMAL);
	fresh(0);
	outcome("wait for nobody", 0, control(l, 0, WAIT_LISTEN, 0, 0, &got[0], 4 + SIZE_V4), 0);
	gone = at;
	shut(l);
	later("  the listener went", 0, 0);
	l = sock(V4, STREAM);
	other = at;
	say("bind to its port while a connection is open: %08x", bind_to(l, &other, 2));
	shut(l);
	l = sock(V4, STREAM);
	other = own2;
	say("bind to the port of a client: %08x", bind_to(l, &other, 2));
	shut(l);
	disconnect("the server ends the connection first", c, 1);
	until(b, END_OF_DATA);
	shut(b);
	b = 0;
	until(c, END_OF_DATA);
	shut(c);
	l = sock(V4, STREAM);
	other = at;
	say("bind to the port of old connections: %08x", bind_to(l, &other, 2));
	shut(l);
	c = sock(V4, STREAM);
	say("connect to nobody: %08x", connect_to(c, &gone));
	where("  its address", c, ADDRESS, SIZE_V4, 0);
	say("connect a socket in use: %08x", connect_to(a, &gone));
	shut(a);
	shut(b);
	shut(c);
	shut(d);
}

static void streams(void)
{
	uint64_t a, b, c;
	uint16_t port = 0;
	struct request *r;
	uint32_t st;

	say("== streams");
	c = sock(V4, STREAM);
	outcome("receive without a connection", 1, receive(c, 1, 10, OVERLAPPED, NORMAL), 0);
	outcome("send without a connection", 0, send_text(c, 0, "x", 0), 0);
	shut(c);
	say("pair %d", pair(&a, &b, &port));
	where("the address of the client", a, ADDRESS, SIZE_V4, port);
	where("the peer of the server", b, PEER, SIZE_V4, port);
	tx("send", a, 0, "hello world");
	until(b, READABLE);
	rx("receive a part", b, 1, 5, 0, NORMAL);
	fresh(0);
	st = control(b, 0, WAITING_BYTES, 0, 0, g_requests[0].data, 8);
	say("how much is there: %08x %u bytes", st, *(uint32_t *)g_requests[0].data);
	rx("peek only", b, 1, 20, 0, PEEK);
	rx("peek", b, 1, 20, 0, NORMAL | PEEK);
	rx("the rest", b, 1, 20, 0, NORMAL);
	outcome("nothing there", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 1);
	outcome("  another one", 2, receive(b, 2, 4, OVERLAPPED, NORMAL), 1);
	send_text(a, 0, "one", 0);
	later("  the first", 1, 1);
	send_text(a, 0, "longer", 0);
	later("  the other", 2, 1);
	rx("  what is left", b, 1, 20, 0, NORMAL);
	outcome("no room", 1, receive(b, 1, 0, OVERLAPPED, NORMAL), 1);
	send_text(a, 0, "ab", 0);
	later("  it tells about data", 1, 0);
	rx("  the data", b, 1, 20, 0, NORMAL);
	outcome("all of it", 1, receive(b, 1, 6, OVERLAPPED, NORMAL | WAIT_ALL), 1);
	send_text(a, 0, "abc", 0);
	say("  half of it: event %d", wait_event(g_requests[1].event, SECONDS(1) / 10));
	send_text(a, 0, "defgh", 0);
	later("  the end of it", 1, 1);
	rx("  the rest", b, 1, 20, 0, NORMAL);
	outcome("cancelled", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 1);
	cancel("  it", b, 1);
	later("  it", 1, 0);
	cancel("  once more", b, 1);
	outcome("cancelled with all", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 1);
	cancel("  all", b, -1);
	later("  it", 1, 0);
	outcome("nothing to send", 0, send_text(a, 0, "", 0), 0);

	/* what is wrong with a request */
	r = fresh(1);
	memset(&r->transfer, 0, sizeof(r->transfer));
	r->transfer.kind = NORMAL;
	outcome("no buffers", 1, control(b, 1, RECEIVE, &r->transfer, 24, 0, 0), 0);
	r->transfer.count = 1;
	fresh(1);
	outcome("one buffer nowhere", 1, control(b, 1, RECEIVE, &r->transfer, 24, 0, 0), 0);
	fresh(1);
	outcome("half a request", 1, control(b, 1, RECEIVE, &r->transfer, 12, 0, 0), 0);
	r->buffer[0].length = 10;
	r->buffer[0].data = 0;
	r->transfer.buffers = PTR(r->buffer);
	fresh(1);
	outcome("a buffer nowhere", 1, control(b, 1, RECEIVE, &r->transfer, 24, 0, 0), 0);
	fresh(1);
	outcome("an unknown request", 1, control(b, 1, 0x12fffU, 0, 0, 0, 0), 0);

	/* the end of one direction */
	send_text(a, 0, "last", 0);
	disconnect("no more sends", a, 1);
	outcome("send after that", 0, send_text(a, 0, "x", 0), 0);
	until(b, READABLE);
	rx("the last data", b, 1, 20, 0, NORMAL);
	st = settled(1, receive(b, 1, 20, OVERLAPPED, NORMAL));
	say("the end: %08x %x", st, (uint32_t)g_requests[1].io.info);
	st = settled(1, receive(b, 1, 20, OVERLAPPED, NORMAL));
	say("the end again: %08x %x", st, (uint32_t)g_requests[1].io.info);
	tx("the other direction", b, 0, "still works");
	until(a, READABLE);
	rx("  receive", a, 1, 20, 0, NORMAL);
	disconnect("no more receives", a, 2);
	outcome("receive after that", 1, receive(a, 1, 20, OVERLAPPED, NORMAL), 0);
	shut(a);
	shut(b);

	say("pair %d", pair(&a, &b, NULL));
	outcome("a receive that waits", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 0);
	shut(a);
	later("  its peer went", 1, 0);
	shut(b);

	say("pair %d", pair(&a, &b, NULL));
	outcome("a receive that waits", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 0);
	disconnect("the peer aborts", a, 4);
	later("  the receive", 1, 0);
	st = settled(1, receive(b, 1, 20, OVERLAPPED, NORMAL));
	say("  the next one: %08x", st);
	st = settled(0, send_text(b, 0, "x", OVERLAPPED));
	say("  a send: %08x", st);
	outcome("  a receive of the one that aborted", 1, receive(a, 1, 20, OVERLAPPED, NORMAL), 0);
	shut(a);
	shut(b);

	say("pair %d", pair(&a, &b, NULL));
	outcome("a receive that waits", 1, receive(b, 1, 20, OVERLAPPED, NORMAL), 0);
	shut(b);
	later("  its own handle is closed", 1, 0);
	shut(a);
}

/* A socket is a file too. As every file for overlapped requests it wants a position, which means nothing. */
static void files(void)
{
	uint64_t a, b, position = 0;
	struct request *r;
	uint32_t st;

	say("== files");
	say("pair %d", pair(&a, &b, NULL));
	r = fresh(0);
	memcpy(r->data, "file", 4);
	st = CALL("NtWriteFile", a, r->event, 0, 0, PTR(&r->io), PTR(r->data), 4, 0, 0);
	outcome("write without a position", 0, st, 0);
	st = CALL("NtWriteFile", a, r->event, 0, 0, PTR(&r->io), PTR(r->data), 4, PTR(&position), 0);
	outcome("write", 0, st, 0);
	until(b, READABLE);
	r = fresh(1);
	st = CALL("NtReadFile", b, r->event, 0, 0, PTR(&r->io), PTR(r->data), 20, 0, 0);
	outcome("read without a position", 1, st, 0);
	st = CALL("NtReadFile", b, r->event, 0, 0, PTR(&r->io), PTR(r->data), 20, PTR(&position), 0);
	outcome("read", 1, st, 1);
	r = fresh(1);
	position = 77;
	st = CALL("NtReadFile", b, r->event, 0, 0, PTR(&r->io), PTR(r->data), 20, PTR(&position), 0);
	outcome("read when nothing is there", 1, st, 0);
	shut(a);
	later("  the end", 1, 0);
	shut(b);
	a = sock(V4, STREAM);
	r = fresh(1);
	st = CALL("NtReadFile", a, r->event, 0, 0, PTR(&r->io), PTR(r->data), 20, PTR(&position), 0);
	outcome("read without a connection", 1, st, 0);
	shut(a);
}

static uint32_t transport(uint64_t h, uint32_t what, uint32_t level, uint32_t option, void *value, uint32_t length, void *out,
			  uint32_t room)
{
	struct {
		uint32_t what, level, option, flag;
		uint64_t value, length;
	} in = { what, level, option, 1, PTR(value), length };

	fresh(6);
	return settled(6, control(h, 6, TRANSPORT, &in, sizeof(in), out, room));
}

/* ---- Which address of a name to try first ---- */

#define SORT 0xc8000019U /* SIO_ADDRESS_LIST_SORT */

struct address_list {
	uint32_t count, pad;
	struct {
		uint64_t address;
		uint32_t length, pad;
	} item[4];
};

static struct address mapped(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	struct address at = { .family = V6 };

	at.v6[10] = at.v6[11] = 0xff;
	at.v6[12] = a;
	at.v6[13] = b;
	at.v6[14] = c;
	at.v6[15] = d;
	return at;
}

static void sorted(const char *what, uint64_t h, const char *order, uint32_t room)
{
	/* a: 127.0.0.1, b: ::1, c: fe80::1 of no card, d: 169.254.7.7, e: an IPv4 address that is not mapped */
	static struct address known[5];
	struct address_list in = { .count = (uint32_t)strlen(order) }, out;
	char got[5] = "";
	uint32_t i, k, st;

	known[0] = mapped(127, 0, 0, 1);
	known[1] = loopback6(0);
	known[2] = loopback6(0);
	known[2].v6[0] = 0xfe;
	known[2].v6[1] = 0x80;
	known[3] = mapped(169, 254, 7, 7);
	known[4] = loopback(0);
	for (i = 0; i < in.count; i++) {
		in.item[i].address = PTR(&known[order[i] - 'a']);
		in.item[i].length = order[i] == 'e' ? SIZE_V4 : SIZE_V6;
	}
	memset(&out, 0, sizeof(out));
	st = transport(h, 3, 0, SORT, &in, 8 + in.count * 16, &out, room);
	for (i = 0; !(st >> 31) && i < out.count && i < 4; i++)
		for (k = 0; k < 5; k++)
			if (out.item[i].address == PTR(&known[k]))
				got[i] = (char)('a' + k);
	say("%s: %08x %x count %u '%s'", what, st, st >> 31 ? 0 : (uint32_t)g_requests[6].io.info, out.count, got);
}

static void sorting(void)
{
	uint64_t h = sock(V6, DATAGRAM), four = sock(V4, DATAGRAM);
	uint32_t one = 1;

	say("== sorting");
	sorted("both loopbacks", h, "ab", 256);
	sorted("the other way", h, "ba", 256);
	sorted("one of a link without its card", h, "cb", 256);
	sorted("only this", h, "c", 256);
	sorted("none", h, "", 256);
	sorted("twice the same", h, "aba", 256);
	sorted("in no more room than needed", h, "ab", 40);
	sorted("in less room", h, "ab", 39);
	sorted("in room for the count", h, "ab", 8);
	sorted("in no room", h, "ab", 0);
	sorted("in room for the one that stays", h, "cb", 24);
	sorted("an address of IPv4", h, "be", 256);
	sorted("over a socket of IPv4", four, "ab", 256);
	say("less than a list: %08x", transport(h, 3, 0, SORT, &one, 4, 0, 0));
	say("less than its count: %08x", transport(h, 3, 0, SORT, &(struct address_list){ .count = 2 }, 24, 0, 0));
	shut(h);
	shut(four);
}

/* ---- Wishes about a connection ---- */

static void wish(const char *what, uint32_t code)
{
	static const uint32_t sizes[] = { 0, 1, 2, 3, 4, 8 };
	uint8_t zero[8] = { 0 };
	char line[2][100] = { "", "" };
	uint32_t type, i;

	for (type = 0; type < 2; type++)
		for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
			const uint64_t h = sock(V4, type ? DATAGRAM : STREAM);

			snprintf(line[type] + strlen(line[type]), sizeof(line[type]) - strlen(line[type]), " %08x",
				 transport(h, 3, 0, code, zero, sizes[i], 0, 0));
			shut(h);
		}
	say("%s", what);
	say("  stream%s", line[0]);
	say("  datagram%s", line[1]);
}

static void wishes(void)
{
	uint64_t h = sock(V4, STREAM), a, b;
	uint8_t retries[4] = { 0xff, 0xff, 1, 0 };
	uint32_t i;

	say("== wishes");
	wish("SIO_LOOPBACK_FAST_PATH", 0x98000010U);
	wish("SIO_TCP_INITIAL_RTO", 0x98000011U);
	wish("SIO_TCP_SET_ICW", 0x98000016U);
	wish("SIO_TCP_SET_ACK_FREQUENCY", 0x98000017U);
	wish("SIO_SET_PRIORITY_HINT", 0x98000018U);
	wish("SIO_CPU_AFFINITY", 0x98000015U);
	/* This is a system account. Other programs get c0000022 for a stream. */
	wish("the network connection broker's socket", 0x98000012U);
	wish("nothing that exists", 0x98000022U);
	for (i = 1; i < 256; i += i < 253 ? 63 : 1) {
		retries[2] = (uint8_t)i;
		say("try %u times: %08x", i, transport(h, 3, 0, 0x98000011U, retries, 4, 0, 0));
	}
	pair(&a, &b, NULL);
	say("of a connection: %08x %08x", transport(a, 3, 0, 0x98000011U, retries, 4, 0, 0),
	    transport(b, 3, 0, 0x98000011U, retries, 4, 0, 0));
	shut(a);
	shut(b);
	shut(h);
}

/* ---- The tables of connections and ports ---- */

#define TABLE_ROWS 2000
static struct {
	uint8_t key[TABLE_ROWS][56], dynamic[TABLE_ROWS][32], fixed[TABLE_ROWS][32];
} g_table;

static uint32_t ask_table(uint32_t module, uint32_t table, uint32_t key, uint32_t dynamic, uint32_t fixed, uint64_t *count)
{
	struct { uint64_t data; uint32_t size, pad; } none = { 0, 0, 0 };
	const uint32_t id[6] = { 24, 1, 0xeb004a00U + module, 0x11d49b1aU, 0x50002391U, 0xbc597704U };
	struct {
		uint64_t unknown[2], module, table;
		uint32_t store, action;
		struct { uint64_t data; uint32_t size, pad; } part[4];
		uint64_t count;
	} ask = { { 0, 0 }, PTR(id), table, 1, 1, { { PTR(g_table.key), key, 0 }, { none.data, 0, 0 },
		  { dynamic ? PTR(g_table.dynamic) : 0, dynamic, 0 }, { fixed ? PTR(g_table.fixed) : 0, fixed, 0 } }, *count };
	const uint32_t access = g_access;
	struct iosb io;
	uint64_t nsi;
	uint32_t st;

	g_access = 0x100000;
	st = open_raw(&nsi, "\\Device\\Nsi", 0, 0, &io);
	g_access = access;
	if (st >> 31)
		return st;
	fresh(6);
	st = settled(6, control(nsi, 6, 0x12001bU, &ask, sizeof(ask), &ask, sizeof(ask)));
	*count = ask.count;
	shut(nsi);
	return st;
}

/* The rows whose own port is one of ours, in the order of our ports */
static void show_table(const char *what, uint32_t module, uint32_t table, const uint16_t *ports, uint32_t n)
{
	const uint32_t key = module == 2 ? 28 : 56, dynamic = module == 2 ? 32 : 24;
	uint64_t count = TABLE_ROWS;
	const uint32_t st = ask_table(module, table, key, dynamic, 32, &count);
	uint32_t i, k, p, v[8], pid;

	say("%s: %08x", what, st);
	for (p = 0; !(st >> 31) && p < n; p++)
		for (i = 0; i < count && i < TABLE_ROWS; i++) {
			const uint8_t *row = g_table.key[0] + i * key, *peer = module == 2 ? g_table.dynamic[0] + i * dynamic : row + 28;
			uint16_t port, to;

			memcpy(&port, row + 2, 2);
			memcpy(&to, peer + 2, 2);
			if (port != ports[p])
				continue;
			for (k = 0; k < n && ports[k] != to; k++)
				;
			memcpy(v, module == 2 ? g_table.fixed[0] + i * 32 : g_table.dynamic[0] + i * dynamic, module == 2 ? 32 : 24);
			memcpy(&pid, g_table.fixed[0] + i * 32 + (module == 2 ? 0 : 12), 4);
#ifdef _WIN32
			pid = pid == GetCurrentProcessId();
#else
			pid = pid == (uint32_t)getpid() * 4;
#endif
			say("  port %u: family %u address ends with %u, peer family %u port %s, state %u %u %u, %s, %s", p, row[0],
			    row[0] == V4 ? row[7] : row[23], peer[0], !to ? "none" : k < n ? "ours" : "?", module == 2 ? 0 : v[0],
			    module == 2 ? 0 : v[1], module == 2 ? 0 : v[3], pid ? "of this program" : "OF ANOTHER PROGRAM",
			    module != 2 && g_table.fixed[0][i * 32 + 3] ? "both families" : "one family");
		}
}

static void tables(void)
{
	uint64_t a, b, listener = sock(V4, STREAM), both = sock(V6, STREAM), bound = sock(V4, STREAM), c = sock(V4, DATAGRAM),
		 d = sock(V6, DATAGRAM), e = sock(V4, DATAGRAM), count;
	struct address at[8] = { { 0 } }, any = { 0 };
	uint16_t ports[8];
	uint32_t zero = 0, i;

	say("== tables");
	at[0] = at[2] = at[3] = at[5] = loopback(0);
	any.family = V6;
	at[1] = at[4] = any;
	transport(both, 1, 41, 27, &zero, 4, 0, 0); /* IPV6_V6ONLY off */
	bind_to(listener, &at[0], 2);
	bind_to(both, &at[1], 2);
	bind_to(bound, &at[2], 2);
	bind_to(c, &at[3], 2);
	bind_to(d, &at[4], 2);
	bind_to(e, &at[5], 2);
	listen_on(listener, 5);
	listen_on(both, 5);
	connect_to(e, &at[3]);
	pair(&a, &b, NULL);
	fresh(0);
	settled(0, control(a, 0, ADDRESS, 0, 0, &at[6], SIZE_V4));
	fresh(0);
	settled(0, control(b, 0, ADDRESS, 0, 0, &at[7], SIZE_V4));
	for (i = 0; i < 8; i++)
		ports[i] = at[i].port;
	show_table("listeners", 3, 5, ports, 3);
	show_table("connections", 3, 4, ports + 6, 2);
	show_table("both", 3, 3, ports, 3);
	show_table("ports", 2, 1, ports + 3, 3);
	count = 1;
	say("no room: %08x", ask_table(3, 3, 56, 24, 32, &count));
	disconnect("one side finishes", a, 1);
	until(b, END_OF_DATA);
	wait_event(g_requests[8].event ? g_requests[8].event : fresh(8)->event, -3000000); /* for the acknowledgement: 0.3 s */
	show_table("after one side has finished", 3, 4, ports + 6, 2);
	shut(a);
	shut(b);
	shut(listener);
	show_table("after the end", 3, 5, ports, 1);
	count = TABLE_ROWS;
	say("small parts: %08x %08x", ask_table(3, 3, 56, 20, 32, &count), ask_table(3, 3, 56, 24, 28, &count));
	say("large parts: %08x", ask_table(3, 3, 56, 32, 32, &count));
	say("a wrong key: %08x", ask_table(3, 3, 60, 24, 32, &count));
	shut(both);
	shut(bound);
	shut(c);
	shut(d);
	shut(e);
}

/* ---- Handles with less than all rights ---- */

static void rights(void)
{
	static const uint32_t access[] = { 0x100000, 0x100001, 0x100002, 0x100080, 0x80100000, 0x40100000 };
	uint32_t i;

	say("== rights");
	for (i = 0; i < sizeof(access) / sizeof(access[0]); i++) {
		struct address at = loopback(0), got;
		uint32_t bound, asked, set, sent, received, polled, value = 1;
		uint64_t h;

		g_access = access[i];
		h = sock(V4, DATAGRAM);
		g_access = ACCESS;
		bound = bind_to(h, &at, 2);
		fresh(0);
		asked = settled(0, control(h, 0, ADDRESS, 0, 0, &got, SIZE_V4));
		set = transport(h, 1, 0xffff, 0x20, &value, 4, 0, 0);
		sent = settled(0, send_to(h, 0, "self", 0, &at));
		until(h, READABLE);
		polled = (uint32_t)g_requests[10].io.status;
		received = settled(1, receive_from(h, 1, 20, 0, NORMAL));
		say("access %08x: bind %08x address %08x option %08x send %08x poll %08x receive %08x", access[i], bound, asked, set, sent,
		    polled, received);
		shut(h);
	}
}

/* ---- A connect through a file without a socket, as Winsock does it for sockets that do not block ---- */

static void helpers(void)
{
	static struct {
		uint64_t san, root, leaf;
		struct address to;
	} in;
	uint64_t l = sock(V4, STREAM), a = sock(V4, STREAM), h, event = 0;
	struct address at = loopback(0), own = loopback(0), gone;
	struct iosb io, inner = { UNTOUCHED, UNTOUCHED };
	uint32_t st;

	say("== helpers");
	open_raw(&h, "\\Device\\Afd\\AsyncConnectHlp", 0, 0, &io);
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	bind_to(l, &at, 2);
	listen_on(l, 5);
	bind_to(a, &own, 2);
	in.to = at;
	in.leaf = 0;
	fresh(0);
	st = settled(0, control(h, 0, CONNECT, &in, 40, &inner, 16));
	say("connect nothing: %08x", st);
	in.leaf = event;
	fresh(0);
	st = settled(0, control(h, 0, CONNECT, &in, 40, &inner, 16));
	say("connect an event: %08x", st);
	in.leaf = a;
	fresh(0);
	st = settled(0, control(h, 0, CONNECT, &in, 40, &inner, 16));
	say("connect: %08x %x, outcome %x/%x", st, (uint32_t)g_requests[0].io.info, (uint32_t)inner.status, (uint32_t)inner.info);
	poll_two("  the socket", a, EVERYTHING, 0, 0, SECONDS(3));
	tx("  send", a, 0, "x");
	shut(a);
	gone = at;
	shut(l);
	a = sock(V4, STREAM);
	own = loopback(0);
	bind_to(a, &own, 2);
	in.leaf = a;
	in.to = gone;
	inner.status = inner.info = UNTOUCHED;
	fresh(0);
	st = settled(0, control(h, 0, CONNECT, &in, 40, &inner, 16));
	say("connect to nobody: %08x, outcome %x", st, (uint32_t)inner.status);
	poll_two("  the socket", a, EVERYTHING, 0, 0, SECONDS(3));
	fresh(0);
	outcome("ask it for an address", 0, control(h, 0, ADDRESS, 0, 0, &own, SIZE_V4), 0);
	fresh(0);
	outcome("bind it", 0, control(h, 0, BIND, &in, 20, &own, SIZE_V4), 0);
	outcome("receive with it", 0, receive(h, 0, 10, OVERLAPPED, NORMAL), 0);
	shut(a);
	shut(h);
	shut(event);
}

/* ---- IPv6 ---- */

static void six(void)
{
	uint64_t a = sock(V6, DATAGRAM), b = sock(V6, DATAGRAM), c = sock(V6, STREAM), l = sock(V6, STREAM);
	struct address at = loopback6(0), from = loopback6(0);
	struct {
		uint32_t sequence;
		struct address from;
	} got;
	uint32_t st;

	say("== IPv6");
	bind_to(a, &at, 2);
	bind_to(b, &from, 2);
	outcome("send", 0, send_to(b, 0, "six", 0, &at), 0);
	st = receive_from(a, 1, 20, 0, NORMAL);
	outcome("receive", 1, st, 1);
	say("  from family %u port %s length %u address ends with %u", g_requests[1].address.family,
	    g_requests[1].address.port == from.port ? "right" : "other", g_requests[1].address_length, g_requests[1].address.v6[15]);
	at = loopback6(0);
	bind_to(l, &at, 2);
	listen_on(l, 5);
	from = loopback6(0);
	bind_to(c, &from, 2);
	say("connect: %08x", connect_to(c, &at));
	fresh(1);
	st = settled(1, control(l, 1, WAIT_LISTEN, 0, 0, &got, 4 + SIZE_V6));
	say("  it came: %08x %x family %u port %s", st, (uint32_t)g_requests[1].io.info, got.from.family,
	    got.from.port == from.port ? "right" : "other");
	shut(a);
	shut(b);
	shut(c);
	shut(l);
}

/* ---- What Winsock keeps with a socket ---- */

#define GET_CONTEXT 0x12043U
#define SET_CONTEXT 0x12047U
static void contexts(void)
{
	uint64_t a = sock(V4, DATAGRAM);
	static uint8_t in[300], out[300];
	uint32_t i, st;

	say("== contexts");
	for (i = 0; i < sizeof(in); i++)
		in[i] = (uint8_t)i;
	fresh(0);
	say("get none: %08x", control(a, 0, GET_CONTEXT, 0, 0, out, 200));
	fresh(0);
	outcome("set", 0, control(a, 0, SET_CONTEXT, in, 100, 0, 0), 0);
	fresh(0);
	st = control(a, 0, GET_CONTEXT, 0, 0, out, 200);
	outcome("get", 0, st, 0);
	say("  the same %d", !memcmp(in, out, 100));
	fresh(0);
	outcome("get into less room", 0, control(a, 0, GET_CONTEXT, 0, 0, out, 50), 0);
	fresh(0);
	outcome("set a shorter one", 0, control(a, 0, SET_CONTEXT, in, 40, 0, 0), 0);
	fresh(0);
	outcome("get", 0, control(a, 0, GET_CONTEXT, 0, 0, out, 200), 0);
	fresh(0);
	outcome("set nothing", 0, control(a, 0, SET_CONTEXT, in, 0, 0, 0), 0);
	fresh(0);
	outcome("get", 0, control(a, 0, GET_CONTEXT, 0, 0, out, 200), 0);
	shut(a);
}

/* ---- Polls ---- */

static void polls(void)
{
	uint64_t a, b, c, h, l;
	struct poll_item items[2];
	struct address at = loopback(0), gone;
	struct iosb io;
	uint64_t handles[2];
	uint32_t st;

	say("== polls");
	say("pair %d", pair(&a, &b, NULL));
	poll_two("everything of a fresh pair", a, EVERYTHING, b, EVERYTHING, 0);
	poll_two("nothing yet", a, READABLE, 0, 0, 0);
	poll_two("nothing for a while", a, READABLE, 0, 0, SECONDS(1) / 20);
	send_text(b, 0, "x", 0);
	poll_two("data came", a, READABLE | WRITABLE, b, READABLE, SECONDS(3));
	poll_two("both can be written", a, WRITABLE, b, WRITABLE, SECONDS(3));
	poll_two("nothing asked", a, 0, 0, 0, SECONDS(1) / 20);
	items[0] = (struct poll_item){ a, READABLE, 0 };
	fresh(4);
	outcome("no sockets", 4, poll_start(a, 4, 0, 0, items), 0);
	receive(a, 1, 20, 0, NORMAL);
	handles[0] = a;
	st = poll_start(a, 4, 0x7fffffffffffffffLL, 1, items);
	say("one that waits: %08x event %d", st, wait_event(g_requests[4].event, 0));
	send_text(b, 0, "y", 0);
	wait_event(g_requests[4].event, SECONDS(3));
	poll_told("  data came", 4, st, handles, 1);
	receive(a, 1, 20, 0, NORMAL);
	poll_start(a, 4, 0x7fffffffffffffffLL, 1, items);
	cancel("  cancelled", a, 4);
	later("  it", 4, 0);
	disconnect("the other side sends no more", b, 1);
	poll_two("the end of data", a, EVERYTHING, 0, 0, SECONDS(3));
	disconnect("the other side aborts", b, 4);
	until(a, ABORTED);
	poll_two("an abort", a, EVERYTHING, 0, 0, SECONDS(3));
	poll_two("the one that aborted", b, EVERYTHING, 0, 0, 0);
	shut(b);
	shut(a);
	say("pair %d", pair(&a, &b, NULL));
	disconnect("an abort without an end", b, 4);
	until(a, ABORTED);
	poll_two("the other side", a, EVERYTHING, 0, 0, SECONDS(3));
	poll_two("this side", b, EVERYTHING, 0, 0, 0);
	shut(b);
	shut(a);
	say("pair %d", pair(&a, &b, NULL));
	send_text(b, 0, "x", 0);
	until(a, READABLE);
	shut(a);
	until(b, ABORTED);
	poll_two("the peer closed with data that nobody read", b, EVERYTHING, 0, 0, 0);
	shut(b);
	say("pair %d", pair(&a, &b, NULL));
	disconnect("no more receives", a, 2);
	poll_two("this side", a, EVERYTHING, 0, 0, 0);
	disconnect("no more sends", a, 1);
	poll_two("this side", a, EVERYTHING, 0, 0, 0);
	shut(b);
	until(a, END_OF_DATA);
	poll_two("both ended", a, EVERYTHING, 0, 0, 0);

	/* over a file that is no socket, as wepoll and mio do it */
	st = open_raw(&h, "\\Device\\Afd\\Wepoll", 0, 0, &io);
	say("a file for polls: %08x", st);
	shut(a);
	say("pair %d", pair(&a, &b, NULL));
	items[0] = (struct poll_item){ a, READABLE | CLOSED, 0 };
	handles[0] = a;
	st = poll_start(h, 4, 0x7fffffffffffffffLL, 1, items);
	send_text(b, 0, "z", 0);
	wait_event(g_requests[4].event, SECONDS(3));
	poll_told("over it", 4, st, handles, 1);
	receive(a, 1, 20, 0, NORMAL);
	st = poll_start(h, 4, 0x7fffffffffffffffLL, 1, items);
	shut(a);
	wait_event(g_requests[4].event, SECONDS(3));
	poll_told("the socket is closed", 4, st, handles, 1);
	st = settled(4, poll_start(h, 4, 0, 1, items));
	poll_told("a handle that is none", 4, st, handles, 1);
	items[0].handle = h;
	st = settled(4, poll_start(h, 4, 0, 1, items));
	poll_told("a file that is no socket", 4, st, handles, 1);
	shut(b);

	/* connections */
	l = sock(V4, STREAM);
	bind_to(l, &at, 2);
	poll_two("bound only", l, EVERYTHING, 0, 0, 0);
	listen_on(l, 5);
	poll_two("nobody came", l, EVERYTHING, 0, 0, 0);
	a = sock(V4, STREAM);
	poll_two("not even bound", a, EVERYTHING, 0, 0, 0);
	gone = loopback(0);
	bind_to(a, &gone, 2);
	connect_to(a, &at);
	poll_two("somebody came", l, EVERYTHING, 0, 0, SECONDS(3));
	poll_two("connected", a, EVERYTHING, 0, 0, SECONDS(3));
	shut(a);
	c = sock(V4, STREAM);
	gone = loopback(0);
	bind_to(c, &gone, 2);
	shut(l);
	connect_to(c, &at);
	poll_two("refused", c, EVERYTHING, 0, 0, SECONDS(3));
	shut(c);
	c = sock(V4, DATAGRAM);
	poll_two("a datagram socket", c, EVERYTHING, 0, 0, 0);
	gone = loopback(0);
	bind_to(c, &gone, 2);
	poll_two("a bound datagram socket", c, EVERYTHING, 0, 0, 0);
	shut(c);
	shut(h);
}

/* ---- Events of a socket ---- */

static void enumerate(const char *what, uint64_t h, uint64_t event, uint64_t reset)
{
	struct {
		uint32_t events, status[13];
	} got;
	uint32_t i;
	char list[200] = "";
	const int set = wait_event(event, 0);
	uint32_t st;

	memset(&got, 0, sizeof(got));
	fresh(5);
	st = CALL("NtDeviceIoControlFile", h, g_requests[5].event, 0, 0, PTR(&g_requests[5].io), ENUM_EVENTS, reset, 0, PTR(&got),
		  sizeof(got));
	st = settled(5, st);
	for (i = 0; i < 13; i++)
		if (got.events >> i & 1)
			snprintf(list + strlen(list), sizeof(list) - strlen(list), " %u=%08x", i, got.status[i]);
	say("%s: event %d, %08x length %x events %03x%s, event %d", what, set, st, (uint32_t)g_requests[5].io.info, got.events, list,
	    wait_event(event, 0));
}

static uint32_t select_events(uint64_t h, uint64_t event, uint32_t events)
{
	struct {
		uint64_t event;
		uint32_t events, pad;
	} in = { event, events, 0 };

	fresh(5);
	return settled(5, control(h, 5, EVENT_SELECT, &in, 16, 0, 0));
}

static void events(void)
{
	uint64_t a, b, event = 0, other = 0;
	struct address at, own;

	say("== events");
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	CALL("NtCreateEvent", PTR(&other), 0x1F0003, 0, 0, 0);
	say("pair %d", pair(&a, &b, NULL));
	say("select: %08x", select_events(a, event, READABLE | WRITABLE | END_OF_DATA | ABORTED));
	enumerate("writable from the start", a, event, event);
	enumerate("told once", a, event, event);
	send_text(b, 0, "abcdef", 0);
	until(a, READABLE);
	wait_event(event, SECONDS(1) / 20);
	enumerate("data", a, event, event);
	send_text(b, 0, "ghi", 0);
	wait_event(event, SECONDS(1) / 20);
	enumerate("more data", a, event, event);
	rx("a part of it", a, 1, 3, 0, NORMAL);
	enumerate("the rest is still there", a, event, event);
	rx("all of it", a, 1, 30, 0, NORMAL);
	enumerate("nothing is left", a, event, event);
	send_text(b, 0, "x", 0);
	wait_event(event, SECONDS(3));
	enumerate("without a reset", a, event, 0);
	rx("the last", a, 1, 30, 0, NORMAL);
	disconnect("the other side sends no more", b, 1);
	wait_event(event, SECONDS(3));
	until(a, END_OF_DATA);
	enumerate("the end", a, event, event);
	say("select nothing: %08x", select_events(a, 0, 0));
	enumerate("nothing is told", a, event, event);
	shut(a);
	shut(b);
	say("pair %d", pair(&a, &b, NULL));
	select_events(a, event, READABLE | END_OF_DATA | ABORTED);
	disconnect("the other side aborts", b, 4);
	wait_event(event, SECONDS(3));
	enumerate("an abort", a, event, event);
	shut(a);
	shut(b);
	a = sock(V4, STREAM);
	at = loopback(0);
	bind_to(a, &at, 2);
	select_events(a, event, ACCEPTABLE);
	listen_on(a, 5);
	enumerate("nobody came", a, event, event);
	b = sock(V4, STREAM);
	own = loopback(0);
	bind_to(b, &own, 2);
	select_events(b, other, CONNECTED | CONNECT_FAILED | WRITABLE);
	enumerate("not connected yet", b, other, other);
	connect_to(b, &at);
	wait_event(event, SECONDS(3));
	enumerate("somebody came", a, event, event);
	enumerate("connected", b, other, other);
	shut(b);
	shut(a);
	b = sock(V4, STREAM);
	own = loopback(0);
	bind_to(b, &own, 2);
	select_events(b, other, CONNECTED | CONNECT_FAILED | WRITABLE);
	connect_to(b, &at);
	enumerate("refused", b, other, other);
	shut(b);
	shut(other);
	shut(event);
}

/* ---- Options ---- */

static void option(const char *what, uint64_t h, uint32_t level, uint32_t number, uint32_t value)
{
	uint32_t got = 0x77777777, st = transport(h, 2, level, number, 0, 0, &got, 4), set, after = 0x77777777;
	const uint32_t length = (uint32_t)g_requests[6].io.info;

	set = transport(h, 1, level, number, &value, 4, 0, 0);
	transport(h, 2, level, number, 0, 0, &after, 4);
	say("%s: get %08x %x length %x, set %x %08x, then %x", what, st, got, length, value, set, after);
}

static void options(void)
{
	uint64_t a, b, c = sock(V4, DATAGRAM), d = sock(V4, STREAM);
	struct address at = loopback(0);
	uint32_t value = 0, st;

	say("== options");
	say("pair %d", pair(&a, &b, NULL));
	option("TCP_NODELAY", a, 6, 1, 1);
	option("SO_KEEPALIVE", a, 0xffff, 8, 1);
	option("SO_OOBINLINE", a, 0xffff, 0x100, 1);
	option("SO_DONTROUTE", a, 0xffff, 0x10, 1);
	option("SO_REUSEADDR", d, 0xffff, 4, 1);
	option("SO_BROADCAST", c, 0xffff, 0x20, 1);
	option("SO_BROADCAST of a stream", a, 0xffff, 0x20, 1);
	option("IP_TTL", c, 0, 4, 9);
	option("IP_TTL of a stream", a, 0, 4, 9);
	option("IP_TOS", c, 0, 3, 8);
	option("IP_MULTICAST_TTL", c, 0, 10, 5);
	option("IP_MULTICAST_LOOP", c, 0, 11, 0);
	option("IP_DONTFRAGMENT", c, 0, 14, 1);
	option("SO_EXCLUSIVEADDRUSE", d, 0xffff, 0xfffffffbU, 1);
	option("SO_CONDITIONAL_ACCEPT", d, 0xffff, 0x3002, 1);
	option("SO_RANDOMIZE_PORT", d, 0xffff, 0x3005, 1);
	option("SO_PORT_SCALABILITY", d, 0xffff, 0x3006, 1);
	option("SO_REUSE_UNICASTPORT", d, 0xffff, 0x3007, 1);
	option("SO_RCVTIMEO", d, 0xffff, 0x1006, 100);
	option("SO_ERROR", d, 0xffff, 0x1007, 0);
	option("SO_TYPE", d, 0xffff, 0x1008, 1);
	option("SO_LINGER", a, 0xffff, 0x80, 0x50001);
	option("TCP_EXPEDITED_1122", a, 6, 2, 1);
	option("TCP_KEEPALIVE", a, 6, 3, 100);
	option("TCP_MAXRT", a, 6, 5, 20);
	option("TCP_STDURG", a, 6, 6, 1);
	option("TCP_NOURG", a, 6, 7, 1);
	option("TCP_TIMESTAMPS", a, 6, 10, 1);
	option("TCP_FASTOPEN", d, 6, 15, 1);
	option("TCP_NOSYNRETRIES", d, 6, 9, 1);
	option("TCP_OFFLOAD_PREFERENCE", d, 6, 11, 1);
	option("TCP_CONGESTION_ALGORITHM", d, 6, 12, 1);
	option("TCP_DELAY_FIN_ACK", d, 6, 13, 1);
	option("TCP_MAXRTMS", d, 6, 14, 3000);
	option("TCP_FAIL_CONNECT_ON_ICMP_ERROR", d, 6, 18, 1);
	option("TCP_KEEPCNT", a, 6, 16, 5);
	option("TCP_KEEPINTVL", a, 6, 17, 7);
	option("IP_HDRINCL", c, 0, 2, 1);
	option("IP_MULTICAST_IF", c, 0, 9, 0);
	option("IP_RECEIVE_BROADCAST", c, 0, 22, 0);
	option("IP_RECVTTL", c, 0, 21, 1);
	option("IP_UNICAST_IF", c, 0, 31, 0x01000000);
	option("IP_RECVTOS", c, 0, 40, 1);
	option("IP_MTU_DISCOVER", c, 0, 71, 1);
	option("IP_MTU", c, 0, 73, 1);
	option("UDP_NOCHECKSUM", c, 17, 1, 1);
	option("UDP_CHECKSUM_COVERAGE", c, 17, 20, 8);
	option("UDP_SEND_MSG_SIZE", c, 17, 2, 1000);
	option("UDP_RECV_MAX_COALESCED_SIZE", c, 17, 3, 1000);
	option("an unknown option", a, 6, 0x7777, 1);
	option("an unknown level", a, 0x55, 1, 1);
	st = transport(a, 2, 6, 1, 0, 0, &value, 1);
	say("in one byte: %08x %x", st, (uint32_t)g_requests[6].io.info);
	bind_to(c, &at, 2);
	option("IP_PKTINFO", c, 0, 19, 1);
	shut(a);
	shut(b);
	shut(c);
	shut(d);
}

/* ---- Messages: datagrams with more than their data ---- */

#define RECEIVE_MESSAGE 0x120cfU
#define SEND_MESSAGE    0x120d3U

struct extra { /* WSACMSGHDR and what follows it */
	uint64_t length;
	uint32_t level, type;
	uint8_t data[24];
};

static struct {
	uint64_t buffers;
	uint32_t count, flags, kind, pad;
	uint64_t name, name_length, control, control_length, message_flags;
} g_message;

static void rx_message(const char *what, uint64_t h, uint32_t length, uint32_t room)
{
	struct request *r = fresh(1);
	static uint8_t extras[256];
	static uint32_t control_length, flags;
	char list[300] = "";
	uint32_t type, at, st;

	until(h, READABLE);
	memset(extras, 0, sizeof(extras));
	memset(&g_message, 0, sizeof(g_message));
	memset(&r->address, 0, sizeof(r->address));
	r->address_length = sizeof(r->address);
	r->buffer[0].length = length;
	r->buffer[0].data = PTR(r->data);
	control_length = room;
	flags = 0;
	g_message.buffers = PTR(r->buffer);
	g_message.count = 1;
	g_message.kind = NORMAL;
	g_message.name = PTR(&r->address);
	g_message.name_length = PTR(&r->address_length);
	g_message.control = PTR(extras);
	g_message.control_length = PTR(&control_length);
	g_message.message_flags = PTR(&flags);
	st = settled(1, control(h, 1, RECEIVE_MESSAGE, &g_message, 64, 0, 0));
	if (st == 0x102) { /* it must not take the next one */
		struct iosb io;

		CALL("NtCancelIoFileEx", h, PTR(&r->io), PTR(&io));
		wait_event(r->event, SECONDS(3));
		say("%s: nothing", what);
		return;
	}
	/* in the order of their types */
	for (type = 0; type < 64 && !(flags & 0x200); type++) {
		for (at = 0; at + 16 <= control_length && control_length <= sizeof(extras);) {
			const struct extra *e = (const struct extra *)(extras + at);

			if (e->length < 16)
				break;
			if (e->type == type)
				snprintf(list + strlen(list), sizeof(list) - strlen(list), ", %u/%u length %u: %02x%02x%02x%02x", e->level,
					 e->type, (uint32_t)e->length, e->data[0], e->data[1], e->data[2], e->data[3]);
			at += (uint32_t)(e->length + 7) & ~7U;
		}
	}
	say("%s: %08x %x%s flags %x control %u%s", what, st, (uint32_t)r->io.info, shown(r), flags, control_length, list);
}

static struct extra extra(uint32_t level, uint32_t type, uint32_t value)
{
	struct extra e = { 20, level, type, { 0 } };

	memcpy(e.data, &value, 4);
	return e;
}

static void tx_message(const char *what, uint64_t h, const char *text, struct address *to, const struct extra *more, uint32_t count)
{
	struct request *r = fresh(0);
	static uint8_t extras[256];
	uint32_t i, at = 0, st;

	memset(extras, 0, sizeof(extras));
	for (i = 0; i < count; i++) {
		memcpy(extras + at, &more[i], (size_t)more[i].length);
		at += (uint32_t)(more[i].length + 7) & ~7U;
	}
	memset(&g_message, 0, sizeof(g_message));
	r->buffer[0].length = (uint32_t)strlen(text);
	memcpy(r->data, text, r->buffer[0].length);
	r->buffer[0].data = PTR(r->data);
	g_message.buffers = PTR(r->buffer);
	g_message.count = 1;
	g_message.name = PTR(to);
	g_message.name_length = size_of(to);
	g_message.control = at ? PTR(extras) : 0;
	g_message.control_length = at;
	st = settled(0, control(h, 0, SEND_MESSAGE, &g_message, 64, 0, 0));
	say("%s: %08x %x", what, st, st >> 31 ? 0 : (uint32_t)r->io.info);
}

static void messages(void)
{
	uint64_t a = sock(V4, DATAGRAM), b = sock(V4, DATAGRAM), c = sock(V6, DATAGRAM), d = sock(V6, DATAGRAM);
	struct address at = loopback(0), from = loopback(0), at6 = loopback6(0), from6 = loopback6(0);
	struct extra more[3];
	uint32_t yes = 1;

	say("== messages");
	bind_to(a, &at, 2);
	bind_to(b, &from, 2);
	tx_message("send", b, "plain", &at, NULL, 0);
	rx_message("receive", a, 40, 200);
	transport(a, 1, 0, 19, &yes, 4, 0, 0);
	tx_message("send", b, "where", &at, NULL, 0);
	rx_message("IP_PKTINFO", a, 40, 200);
	transport(a, 1, 0, 21, &yes, 4, 0, 0);
	tx_message("send", b, "how far", &at, NULL, 0);
	rx_message("IP_RECVTTL too", a, 40, 200);
	transport(a, 1, 0, 40, &yes, 4, 0, 0);
	tx_message("send", b, "how", &at, NULL, 0);
	rx_message("IP_RECVTOS too", a, 40, 200);
	say("IP_RECVECN: %08x", transport(a, 1, 0, 50, &yes, 4, 0, 0));
	tx_message("send", b, "marked", &at, NULL, 0);
	rx_message("IP_RECVECN too", a, 40, 200);
	tx_message("send", b, "no room", &at, NULL, 0);
	rx_message("less room for the rest", a, 40, 30);
	tx_message("send", b, "too long", &at, NULL, 0);
	rx_message("less room for the data", a, 3, 200);
	more[0] = extra(0, 21, 7);
	tx_message("send with IP_HOPLIMIT", b, "short way", &at, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(0, 50, 1);
	tx_message("send with IP_ECN", b, "ecn", &at, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(17, 2, 4);
	tx_message("send in parts of four", b, "aaaabbbbcc", &at, more, 1);
	rx_message("  the first", a, 40, 200);
	rx_message("  the second", a, 40, 200);
	rx_message("  the third", a, 40, 200);
	more[0] = extra(0, 19, 0x0100007f);
	more[0].length = 24;
	tx_message("send with IP_PKTINFO", b, "from", &at, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0].type = 51;
	more[0].length = 28;
	tx_message("send with IP_PKTINFO_EX", b, "card", &at, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0].type = 19;
	more[0].length = 24;
	more[1] = more[0];
	more[0] = extra(0, 21, 9);
	tx_message("send with two", b, "both", &at, more, 2);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(0, 3, 16);
	tx_message("send with IP_TOS", b, "tos", &at, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(0, 4, 7);
	tx_message("send with IP_TTL", b, "ttl", &at, more, 1);
	more[0] = extra(0, 60, 1);
	tx_message("send with something unknown", b, "what", &at, more, 1);

	shut(a); /* with what is left in it */
	a = 0;
	bind_to(c, &at6, 2);
	bind_to(d, &from6, 2);
	transport(c, 1, 41, 19, &yes, 4, 0, 0);
	transport(c, 1, 41, 21, &yes, 4, 0, 0);
	transport(c, 1, 41, 40, &yes, 4, 0, 0);
	say("IPV6_RECVECN: %08x", transport(c, 1, 41, 50, &yes, 4, 0, 0));
	tx_message("send IPv6", d, "six", &at6, NULL, 0);
	rx_message("  receive", c, 40, 200);
	more[0] = extra(41, 21, 5);
	tx_message("send with IPV6_HOPLIMIT", d, "near", &at6, more, 1);
	rx_message("  receive", c, 40, 200);
	more[0] = extra(41, 51, 0);
	more[0].data[15] = 1;
	more[0].length = 40;
	tx_message("send with IPV6_PKTINFO_EX", d, "card", &at6, more, 1);
	rx_message("  receive", c, 40, 200);
	more[0] = extra(41, 50, 2);
	tx_message("send with IPV6_ECN", d, "ecn", &at6, more, 1);
	rx_message("  receive", c, 40, 200);
	shut(c);
	shut(d);

	/* one socket for both families, as the DNS client has it */
	a = sock(V4, DATAGRAM);
	at = loopback(0);
	bind_to(a, &at, 2);
	transport(a, 1, 0, 19, &yes, 4, 0, 0);
	d = sock(V6, DATAGRAM);
	yes = 0;
	say("both families: %08x", transport(d, 1, 41, 27, &yes, 4, 0, 0));
	memset(&from6, 0, sizeof(from6));
	from6.family = V6;
	bind_to(d, &from6, 2);
	at6 = loopback6(at.port);
	at6.v6[15] = 1;
	at6.v6[12] = 127;
	at6.v6[10] = at6.v6[11] = 0xff;
	tx_message("send to IPv4 with IPv6", d, "mapped", &at6, NULL, 0);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(0, 51, 0x0100007f);
	more[0].length = 28;
	tx_message("with IP_PKTINFO_EX", d, "card", &at6, more, 1);
	rx_message("  receive", a, 40, 200);
	more[0] = extra(0, 21, 3);
	tx_message("with IP_HOPLIMIT", d, "near", &at6, more, 1);
	rx_message("  receive", a, 40, 200);
	yes = 1;
	at = loopback(from6.port);
	say("IPV6_PKTINFO for it: %08x", transport(d, 1, 41, 19, &yes, 4, 0, 0));
	tx_message("send to it with IPv4", a, "back", &at, NULL, 0);
	rx_message("  receive", d, 40, 200);
	transport(d, 1, 41, 21, &yes, 4, 0, 0);
	transport(d, 1, 41, 40, &yes, 4, 0, 0);
	tx_message("send to it with IPv4", a, "back", &at, NULL, 0);
	rx_message("  receive with more for IPv6", d, 40, 200);
	say("IP_PKTINFO for it: %08x", transport(d, 1, 0, 19, &yes, 4, 0, 0));
	tx_message("send to it with IPv4", a, "back", &at, NULL, 0);
	rx_message("  receive", d, 40, 200);
	shut(a);
	shut(b);
	shut(d);
}

/* ---- AcceptEx and ConnectEx ---- */

static void super(void)
{
	uint64_t l = sock(V4, STREAM), a = sock(V4, STREAM), b = sock(V4, STREAM), c = sock(V4, STREAM);
	struct address at = loopback(0), own = loopback(0), other;
	struct request *r;
	struct {
		uint8_t san, one, pad[6];
		uint64_t handle;
		uint32_t data, local, remote, pad2;
	} in = { 0 };
	struct {
		uint8_t san, pad[7];
		uint16_t length;
		uint8_t address[30];
	} to;
	uint32_t st, i;

	say("== AcceptEx and ConnectEx");
	bind_to(l, &at, 2);
	listen_on(l, 5);
	in.one = 1;
	in.handle = b;
	in.data = 8;
	in.local = in.remote = 32;
	r = fresh(0);
	outcome("accept into a socket", 0, control(l, 0, SUPER_ACCEPT, &in, 32, r->data, 72), 0);
	bind_to(a, &own, 2);
	memset(&to, 0, sizeof(to));
	to.length = 14;
	memcpy(to.address, &at, 16);
	fresh(1);
	memcpy(g_requests[1].data, "first data", 10);
	st = settled(1, control(a, 1, SUPER_CONNECT, &to, 40, g_requests[1].data, 10));
	say("connect with data: %08x %x", st, (uint32_t)g_requests[1].io.info);
	later("  the accept", 0, 0);
	say("  data '%.8s' local %u port %s remote %u port %s", (char *)r->data, *(uint16_t *)(r->data + 8),
	    *(uint16_t *)(r->data + 10) == at.port ? "right" : "other", *(uint16_t *)(r->data + 40),
	    *(uint16_t *)(r->data + 42) == own.port ? "right" : "other");
	say("  lengths %u %u", *(uint16_t *)(r->data + 38), *(uint16_t *)(r->data + 70));
	until(b, READABLE);
	rx("  the rest", b, 2, 20, 0, NORMAL);
	tx("  the way back", b, 2, "back");
	until(a, READABLE);
	rx("  received", a, 2, 20, 0, NORMAL);

	/* without data it ends with the connection */
	in.handle = c;
	in.data = 0;
	r = fresh(0);
	outcome("accept without data", 0, control(l, 0, SUPER_ACCEPT, &in, 32, r->data, 64), 0);
	shut(a);
	a = sock(V4, STREAM);
	say("connect without a bind: %08x", (fresh(1), settled(1, control(a, 1, SUPER_CONNECT, &to, 40, 0, 0))));
	own = loopback(0);
	bind_to(a, &own, 2);
	fresh(1);
	st = settled(1, control(a, 1, SUPER_CONNECT, &to, 40, 0, 0));
	say("connect: %08x %x", st, (uint32_t)g_requests[1].io.info);
	later("  the accept", 0, 0);
	in.handle = b;
	r = fresh(0);
	outcome("accept into a socket in use", 0, control(l, 0, SUPER_ACCEPT, &in, 32, r->data, 64), 0);
	shut(b);
	b = sock(V4, STREAM);
	in.handle = b;
	r = fresh(0);
	st = control(l, 0, SUPER_ACCEPT, &in, 32, r->data, 64);
	outcome("one that waits", 0, st, 0);
	cancel("  cancelled", l, 0);
	later("  it", 0, 0);
	r = fresh(0);
	st = control(l, 0, SUPER_ACCEPT, &in, 32, r->data, 64);
	shut(l);
	later("the listener went", 0, 0);
	shut(a);
	a = sock(V4, STREAM);
	other = loopback(0);
	bind_to(a, &other, 2);
	fresh(1);
	st = settled(1, control(a, 1, SUPER_CONNECT, &to, 40, 0, 0));
	say("connect to nobody: %08x", st);
	for (i = 0; i < 3; i++)
		shut(i == 0 ? a : i == 1 ? b : c);
}

/* ---- Ports that a socket reserves, for itself and those it tells the token ---- */

#define RESERVE         0x98000064U /* SIO_ACQUIRE_PORT_RESERVATION */
#define RELEASE         0x98000065U
#define ASSOCIATE       0x98000066U
#define COMPUTER_ORDER(port) ((uint16_t)((port) << 8 | (port) >> 8))

static struct reservation { /* INET_PORT_RESERVATION_INSTANCE */
	uint16_t first, count;
	uint32_t pad;
	uint64_t token;
} g_reserved;

static uint32_t reserve(uint64_t h, uint16_t first, uint16_t count)
{
	uint16_t want[2] = { first, count };

	memset(&g_reserved, 0, sizeof(g_reserved));
	return transport(h, 3, 0, RESERVE, want, sizeof(want), &g_reserved, sizeof(g_reserved));
}

static uint32_t with_token(uint64_t h, uint32_t code, uint64_t token)
{
	return transport(h, 3, 0, code, &token, sizeof(token), 0, 0);
}

static uint32_t take_port(uint64_t h, uint32_t family, uint16_t port)
{
	struct address a = family == V6 ? loopback6(port) : loopback(port);

	return bind_to(h, &a, 0);
}

/* A port that is reserved for one protocol is free for the other. The computer may have reserved some for itself: so many tries */
#define TRIES 12
static uint32_t other_protocol(uint32_t reserves, uint32_t binds)
{
	uint32_t st = 1, i;

	for (i = 0; i < TRIES && st; i++) {
		const uint64_t a = sock(V4, reserves), b = sock(V4, binds);

		st = reserve(a, 0, 1);
		if (!st)
			st = take_port(b, V4, g_reserved.first);
		shut(a);
		shut(b);
	}
	return st;
}

static void reservations(void)
{
	uint64_t a = sock(V4, STREAM), b = sock(V4, STREAM), c = sock(V4, STREAM), d = sock(V6, STREAM), token;
	uint32_t st = reserve(a, 0, 1);
	uint16_t port = g_reserved.first, one[2] = { 0, 1 };

	say("reserve any port: %08x, %x bytes, count %u, port %s, token %s", st, (uint32_t)g_requests[6].io.info, g_reserved.count,
	    port ? "yes" : "no", g_reserved.token && !(g_reserved.token >> 32) ? "yes" : "no");
	token = g_reserved.token;
	say("bind to it: others %08x, the owner %08x, IPv6 %08x", take_port(b, V4, port), take_port(a, V4, port), take_port(d, V6, port));
	say("reserve it again: %08x", reserve(b, port, 1));
	say("associate: a wrong token %08x", with_token(b, ASSOCIATE, token + 12345));
	st = with_token(b, ASSOCIATE, token);
	say("associate: %08x, then bind %08x", st, take_port(b, V4, port));
	st = with_token(d, ASSOCIATE, token);
	say("associate IPv6: %08x, then bind %08x", st, take_port(d, V6, port));
	st = with_token(c, ASSOCIATE, token);
	say("associate one more: %08x, then bind to any port %08x", st, take_port(c, V4, 0));
	say("associate a bound socket: %08x", with_token(b, ASSOCIATE, token));
	st = with_token(c, RELEASE, token);
	say("release from another socket: %08x, again %08x", st, with_token(c, RELEASE, token));
	shut(b);
	shut(c);
	shut(d);
	b = sock(V4, STREAM);
	st = take_port(b, V4, port);
	say("bind after the release: %08x, reserve what is in use %08x", st, reserve(a, port, 1));
	shut(b);

	st = reserve(a, 0, 20);
	port = g_reserved.first;
	token = g_reserved.token;
	b = sock(V4, STREAM);
	say("reserve twenty: %08x, count %u, bind to the last %08x", st, g_reserved.count,
	    take_port(b, V4, COMPUTER_ORDER((uint16_t)(COMPUTER_ORDER(port) + 19))));
	c = sock(V4, STREAM);
	st = with_token(c, ASSOCIATE, token);
	st |= take_port(c, V4, 0);
	say("any of them: %08x", st);
	shut(c);
	shut(a);
	say("bind when the owner is closed: %08x", take_port(b, V4, port));
	shut(b);
	b = sock(V4, STREAM);
	say("release: %08x", with_token(b, RELEASE, token));
	say("reserve none: %08x", reserve(b, 0, 0));
	say("little room: %08x", transport(b, 3, 0, RESERVE, one, sizeof(one), &g_reserved, 8));
	say("short questions: %08x %08x %08x", transport(b, 3, 0, RESERVE, one, 2, &g_reserved, sizeof(g_reserved)),
	    transport(b, 3, 0, ASSOCIATE, one, 4, 0, 0), transport(b, 3, 0, RELEASE, one, 4, 0, 0));
	shut(b);
	say("the other protocol: %08x %08x", other_protocol(STREAM, DATAGRAM), other_protocol(DATAGRAM, STREAM));
}

int main(int argc, char **argv)
{
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected) {
			fprintf(stderr, "%s: cannot be read\n", argv[1]);
			return 2;
		}
	}
	if (!start()) {
		fprintf(stderr, "no kernel to ask\n");
		return 2;
	}
	opens();
	addresses();
	own_addresses();
	datagrams();
	listeners();
	streams();
	files();
	rights();
	helpers();
	six();
	contexts();
	polls();
	events();
	options();
	messages();
	super();
	sorting();
	wishes();
	tables();
	reservations();
	if (!g_expected)
		return 0;
	printf("socket_services: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
