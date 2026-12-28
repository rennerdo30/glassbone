// SPDX-License-Identifier: GPL-2.0-only
/*
 * Requests of 32-bit programs, told line by line: sockets, pipes, the network store and the registry.
 *
 * wow64.dll translates the arguments of a call, but not the structures that a request points to. They have
 * pointers and handles of 4 bytes, and so has the status block of a request that ends later.
 *
 * The same source runs on Windows 11 as a 32-bit program, where it calls the 32-bit ntdll, and against
 * glassbone.ko, where it does what wow64.dll does. wow64_requests.expected is what Windows 11 x64 prints.
 * It talks to itself over the loopback card only. Ports are not printed, they differ.
 *
 * Windows: cl /O2 wow64_requests.c advapi32.lib (32-bit), then wow64_requests.exe > wow64_requests.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o wow64_requests wow64_requests.c
 *          ./wow64_requests wow64_requests.expected
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* What the structures of a request contain: addresses and handles of 4 bytes */
#define PTR(p) ((uint32_t)(uintptr_t)(p))

/* The status block of a 32-bit program, with a mark behind it that nobody may touch */
struct iosb {
	uint32_t status, info;
	uint32_t mark[2];
};
#define UNTOUCHED 0x5555U
#define MARK      0x4b52414dU

#define ARGUMENTS(...) (sizeof((uintptr_t[]){ __VA_ARGS__ }) / sizeof(uintptr_t))
#define CALL(name, ...) call(name, ARGUMENTS(__VA_ARGS__), (uintptr_t[14]){ __VA_ARGS__ })
#define A(p) ((uintptr_t)(p))

#ifdef _WIN32
#include <windows.h>

typedef uintptr_t u;
typedef LONG (NTAPI *call_1)(u);
typedef LONG (NTAPI *call_2)(u, u);
typedef LONG (NTAPI *call_3)(u, u, u);
typedef LONG (NTAPI *call_4)(u, u, u, u);
typedef LONG (NTAPI *call_5)(u, u, u, u, u);
typedef LONG (NTAPI *call_6)(u, u, u, u, u, u);
typedef LONG (NTAPI *call_9)(u, u, u, u, u, u, u, u, u);
typedef LONG (NTAPI *call_10)(u, u, u, u, u, u, u, u, u, u);
typedef LONG (NTAPI *call_11)(u, u, u, u, u, u, u, u, u, u, u);
typedef LONG (NTAPI *call_14)(u, u, u, u, u, u, u, u, u, u, u, u, u, u);

static uint32_t call(const char *name, size_t n, const uintptr_t *a)
{
	FARPROC f = GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	switch (f ? n : 0) {
	case 1: return ((call_1)f)(a[0]);
	case 2: return ((call_2)f)(a[0], a[1]);
	case 3: return ((call_3)f)(a[0], a[1], a[2]);
	case 4: return ((call_4)f)(a[0], a[1], a[2], a[3]);
	case 5: return ((call_5)f)(a[0], a[1], a[2], a[3], a[4]);
	case 6: return ((call_6)f)(a[0], a[1], a[2], a[3], a[4], a[5]);
	case 9: return ((call_9)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
	case 10: return ((call_10)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
	case 11: return ((call_11)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]);
	case 14: return ((call_14)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13]);
	default: return 0xC0000139U;
	}
}

/* A call with a status block at @at */
static uint32_t io_call(const char *name, size_t n, size_t at, struct iosb *io, uintptr_t *a)
{
	a[at] = A(io);
	return call(name, n, a);
}

static void *start(size_t bytes)
{
	return sizeof(void *) == 4 ? calloc(1, bytes) : NULL;
}

#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "glassbone_uapi.h"

static int g_fd;

static uint32_t call(const char *name, size_t n, const uintptr_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, n * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

/*
 * As wow64.dll does it: a 64-bit block on the stack, which starts with the address of the program's. It is
 * copied after the call if the kernel wrote it.
 */
static uint32_t io_call(const char *name, size_t n, size_t at, struct iosb *io, uintptr_t *a)
{
	struct { uint64_t status, info; } wide = { io ? PTR(io) : 0, 0 };
	uint32_t st;

	a[at] = io ? A(&wide) : 0;
	st = call(name, n, a);
	if (io && (uint32_t)wide.status != PTR(io)) {
		io->status = (uint32_t)wide.status;
		io->info = (uint32_t)wide.info;
	}
	memset(&wide, 0xdd, sizeof(wide)); /* the stack is used for other things now */
	__asm__ volatile("" : : "r"(&wide) : "memory");
	return st;
}

/* A 32-bit program, with all of its data below 4 GB */
static void *start(size_t bytes)
{
	uint8_t *low = mmap(NULL, bytes + 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	struct gb_register_process reg = { .flags = GB_PROC_FLAG_WOW64, .image_path = "wow64_requests.exe" };

	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0 || low == MAP_FAILED)
		return NULL;
	reg.peb_addr = A(low);
	reg.wow64_peb_addr = A(low + 0x2000);
	return ioctl(g_fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg) ? NULL : low + 0x4000;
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

#define SECONDS(n)    (-10000000LL * (n))
#define PENDING       0x103U
#define TIMEOUT       0x102U

#define BIND          0x12003U
#define CONNECT       0x12007U
#define LISTEN        0x1200bU
#define WAIT_LISTEN   0x1200cU
#define ACCEPT        0x12010U
#define RECEIVE       0x12017U
#define RECEIVE_FROM  0x1201bU
#define SEND          0x1201fU
#define SEND_TO       0x12023U
#define POLL          0x12024U
#define HANDLES       0x12037U
#define EVENT_SELECT  0x12087U
#define ENUM_EVENTS   0x1208bU
#define TRANSPORT     0x120bfU
#define RECEIVE_MESSAGE 0x120cfU
#define SUPER_ACCEPT  0x12083U
#define SUPER_CONNECT 0x120c7U

#define V4            2U
#define V6            23U
#define STREAM        1U
#define DATAGRAM      2U
#define TCP           6U
#define UDP           17U
#define OVERLAPPED    2U
#define NORMAL        0x20U
#define READABLE      0x001U
#define WRITABLE      0x004U
#define ACCEPTABLE    0x080U

struct address {
	uint16_t family, port;
	uint8_t v4[4], zero[8];
};

struct buffer {
	uint32_t length, data;
};

struct transfer { /* of a stream */
	uint32_t buffers, count, flags, kind;
};

struct receive_from {
	struct transfer t;
	uint32_t address, address_length;
	uint32_t control, control_length, message_flags; /* RECEIVE_MESSAGE only */
};

struct send_to {
	uint32_t buffers, count, flags;
	struct {
		uint32_t handle, notify, context, status;
	} tdi;
	uint32_t information;
	struct {
		uint32_t user_length, user, options_length, options, address_length, address;
	} to;
};

struct poll_item {
	uint32_t handle, events, status;
};

struct poll {
	int64_t timeout;
	uint32_t count, unique;
	struct poll_item item[2];
};

struct transport {
	uint32_t type, level, option, copy, value, length;
};

#define REQUESTS 8
struct data { /* everything that a request points to */
	struct request {
		struct iosb io;
		uintptr_t event;
		struct buffer buffer[2];
		struct address address;
		uint32_t address_length;
		uint8_t bytes[256];
	} r[REQUESTS];
	struct transfer stream;
	struct receive_from receive_from;
	struct send_to send_to;
	struct poll poll[2];
	struct poll_item handles[2];
	struct transport transport;
	uint32_t number[8];
	uint8_t in[64], out[256];
	struct { uint32_t length, level, type, data[9]; } control;
	uint32_t control_length, message_flags;
	uint8_t row[3][0x700];
	uint64_t luid;
	uint16_t module[12];
};
static struct data *g;

static struct request *fresh(int n)
{
	struct request *r = &g->r[n];

	if (!r->event)
		CALL("NtCreateEvent", A(&r->event), 0x1F0003, 0, 0, 0);
	CALL("NtResetEvent", r->event, 0);
	r->io = (struct iosb){ UNTOUCHED, UNTOUCHED, { MARK, MARK } };
	memset(r->bytes, '.', sizeof(r->bytes));
	return r;
}

static int wait_event(uintptr_t event, int64_t timeout)
{
	return !CALL("NtWaitForSingleObject", event, 0, A(&timeout));
}

static const char *shown(const struct request *r)
{
	static char text[300];
	const uint32_t n = r->io.info;
	uint32_t i;

	if (r->io.status == UNTOUCHED || n > sizeof(r->bytes))
		return "";
	text[0] = ' ';
	text[1] = '\'';
	for (i = 0; i < n; i++)
		text[2 + i] = r->bytes[i] >= 32 && r->bytes[i] < 127 ? (char)r->bytes[i] : '?';
	text[2 + n] = '\'';
	text[3 + n] = 0;
	return text;
}

static const char *marks(const struct request *r)
{
	return r->io.mark[0] == MARK && r->io.mark[1] == MARK ? "" : " AND MORE WAS WRITTEN";
}

static void outcome(const char *what, int n, uint32_t st, int with_data)
{
	const struct request *r = &g->r[n];

	say("%s: %08x block %x/%x event %d%s%s", what, st, r->io.status, r->io.info, wait_event(r->event, 0),
	    with_data ? shown(r) : "", marks(r));
}

/* A request that is still open, or one that ended in the meantime */
static void later(const char *what, int n, int with_data)
{
	const struct request *r = &g->r[n];
	const int ended = wait_event(r->event, SECONDS(3));

	say("%s: ended %d block %x/%x%s%s", what, ended, r->io.status, r->io.info, with_data ? shown(r) : "", marks(r));
}

/* For requests that Windows sometimes ends at once and sometimes not: only how they end */
static uint32_t settled(int n, uint32_t st)
{
	struct request *r = &g->r[n];

	if (st == PENDING)
		return wait_event(r->event, SECONDS(5)) ? r->io.status : TIMEOUT;
	return st;
}

static uint32_t control_with(uintptr_t h, int n, uintptr_t context, uint32_t code, const void *in, uint32_t in_length,
			     void *out, uint32_t out_length)
{
	uintptr_t a[14] = { h, g->r[n].event, 0, context, 0, code, A(in), in_length, A(out), out_length };

	return io_call("NtDeviceIoControlFile", 10, 4, &g->r[n].io, a);
}

static uint32_t control(uintptr_t h, int n, uint32_t code, const void *in, uint32_t in_length, void *out, uint32_t out_length)
{
	return control_with(h, n, 0, code, in, in_length, out, out_length);
}

/* ---- Files. These structures are translated: they are those of the system the test runs on. ---- */

struct ustr {
	uint16_t length, room;
	uintptr_t text;
};

struct oattr {
	uint32_t length;
	uintptr_t root, name;
	uint32_t flags;
	uintptr_t sd, qos;
};

static struct oattr named(const char *path, struct ustr *name, uint16_t *wide)
{
	struct oattr oa = { .length = sizeof(oa), .name = A(name), .flags = 0x40 };
	size_t i;

	for (i = 0; path[i]; i++)
		wide[i] = (uint8_t)path[i];
	name->length = name->room = (uint16_t)(i * 2);
	name->text = A(wide);
	return oa;
}

#define ACCESS      0xC0140000U /* as mswsock asks: read, write, synchronize, change the owner's rights */
#define ACCESS_WAIT 0x100000U

static uintptr_t open_file(const char *path, uint32_t access, const void *ea, uint32_t ea_length)
{
	uint16_t wide[100];
	struct ustr name;
	struct oattr oa = named(path, &name, wide);
	struct { uintptr_t status, info; } io;
	uintptr_t h = 0;
	const uint32_t st = CALL("NtCreateFile", A(&h), access, A(&oa), A(&io), 0, 0, 3, 3, 0, A(ea), ea_length);

	if (st)
		say("cannot open %s: %08x", path, st);
	return h;
}

static uintptr_t sock_of(uint32_t family, uint32_t type)
{
	struct {
		uint32_t next;
		uint8_t flags, name_length;
		uint16_t value_length;
		char name[16];
		uint32_t endpoint, group, family, type, protocol, device_length;
		uint8_t rest[12];
	} p = { .name_length = 15, .value_length = 30, .name = "AfdOpenPacketXX", .endpoint = type == DATAGRAM ? 0x11 : 0,
		.family = family, .type = type, .protocol = type == DATAGRAM ? UDP : TCP };

	return open_file("\\Device\\Afd\\Endpoint", ACCESS, &p, 57);
}

static uintptr_t sock(uint32_t type)
{
	return sock_of(V4, type);
}

static void shut(uintptr_t h)
{
	if (h)
		CALL("NtClose", h);
}

/* ---- The requests of a socket ---- */

static struct address loopback(uint16_t port)
{
	return (struct address){ .family = V4, .port = port, .v4 = { 127, 0, 0, 1 } };
}

/* Binds and gives the address back, with the port */
static uint32_t bind_to(uintptr_t h, struct address *a)
{
	struct address *back = (struct address *)g->out;
	const uint32_t sharing = 2;
	uint32_t st;

	memcpy(g->in, &sharing, 4);
	memcpy(g->in + 4, a, sizeof(*a));
	fresh(7);
	st = settled(7, control(h, 7, BIND, g->in, 4 + sizeof(*a), back, sizeof(*back)));
	*a = *back;
	return st;
}

static uint32_t connect_start(uintptr_t h, int n, const struct address *to, uint32_t length)
{
	memset(g->in, 0, 12);
	memcpy(g->in + 12, to, sizeof(*to));
	fresh(n);
	return control(h, n, CONNECT, g->in, length, 0, 0);
}

static uint32_t listen_on(uintptr_t h)
{
	const uint32_t in[3] = { 0, 5, 0 };

	memcpy(g->in, in, sizeof(in));
	fresh(7);
	return settled(7, control(h, 7, LISTEN, g->in, sizeof(in), 0, 0));
}

/* In two pieces: the first has @first bytes, the second starts at 100. */
static void pieces(struct request *r, uint32_t first, uint32_t second)
{
	r->buffer[0] = (struct buffer){ first, PTR(r->bytes) };
	r->buffer[1] = (struct buffer){ second, PTR(r->bytes + 100) };
}

static uint32_t receive(uintptr_t h, int n, uint32_t first, uint32_t second, uint32_t flags)
{
	struct request *r = fresh(n);

	pieces(r, first, second);
	g->stream = (struct transfer){ PTR(r->buffer), second ? 2 : 1, flags, NORMAL };
	return control(h, n, RECEIVE, &g->stream, sizeof(g->stream), 0, 0);
}

static uint32_t send_two(uintptr_t h, int n, const char *one, const char *two)
{
	struct request *r = fresh(n);

	pieces(r, (uint32_t)strlen(one), (uint32_t)strlen(two));
	memcpy(r->bytes, one, strlen(one));
	memcpy(r->bytes + 100, two, strlen(two));
	g->stream = (struct transfer){ PTR(r->buffer), 2, 0, 0 };
	return control(h, n, SEND, &g->stream, sizeof(g->stream), 0, 0);
}

#define RECEIVE_FROM_SIZE offsetof(struct receive_from, control)

static uint32_t receive_from_in(uintptr_t h, int n, uint32_t length, uint32_t flags, uint32_t size)
{
	struct request *r = fresh(n);

	memset(&r->address, 0, sizeof(r->address));
	r->address_length = sizeof(r->address);
	pieces(r, length, 0);
	g->receive_from = (struct receive_from){ .t = { PTR(r->buffer), 1, flags, NORMAL }, .address = PTR(&r->address),
						 .address_length = PTR(&r->address_length) };
	return control(h, n, RECEIVE_FROM, &g->receive_from, size, 0, 0);
}

static uint32_t receive_from(uintptr_t h, int n, uint32_t length, uint32_t flags)
{
	return receive_from_in(h, n, length, flags, RECEIVE_FROM_SIZE);
}

static uint32_t send_to(uintptr_t h, int n, const char *text, const struct address *to)
{
	struct request *r = fresh(n);

	pieces(r, (uint32_t)strlen(text), 0);
	memcpy(r->bytes, text, strlen(text));
	r->address = *to;
	g->send_to = (struct send_to){ .buffers = PTR(r->buffer), .count = 1,
				       .to = { .address_length = sizeof(*to), .address = PTR(&r->address) } };
	return control(h, n, SEND_TO, &g->send_to, sizeof(g->send_to), 0, 0);
}

static void from_whom(const char *what, int n, uint16_t port)
{
	const struct request *r = &g->r[n];

	say("%s: family %u port %s address %u.%u.%u.%u length %u", what, r->address.family, r->address.port == port ? "right" : "other",
	    r->address.v4[0], r->address.v4[1], r->address.v4[2], r->address.v4[3], r->address_length);
}

static uint32_t poll_start(uintptr_t h, int n, int which, int64_t timeout, uintptr_t a, uint32_t events_a, uintptr_t b,
			   uint32_t events_b)
{
	struct poll *p = &g->poll[which];

	*p = (struct poll){ .timeout = timeout, .count = b ? 2 : 1, .item = { { PTR(a), events_a, 0 }, { PTR(b), events_b, 0 } } };
	fresh(n);
	return control(h, n, POLL, p, 16 + p->count * 12, p, 16 + p->count * 12);
}

static void poll_told(const char *what, int which, uintptr_t a, uintptr_t b)
{
	const struct poll *p = &g->poll[which];
	uint32_t i;

	say("%s: count %u", what, p->count);
	for (i = 0; i < p->count && i < 2; i++)
		say("  socket %s events %03x status %08x", p->item[i].handle == PTR(a) ? "a" : p->item[i].handle == PTR(b) ? "b" : "?",
		    p->item[i].events, p->item[i].status);
}

/* ---- Datagrams ---- */

static void cancel(const char *what, uintptr_t h, int n)
{
	struct { uintptr_t status, info; } io = { UNTOUCHED, UNTOUCHED };

	say("%s: cancel %08x", what, CALL("NtCancelIoFileEx", h, A(&g->r[n].io), A(&io)));
}

static void datagrams(void)
{
	uintptr_t a = sock(DATAGRAM), b = sock(DATAGRAM);
	struct address at = loopback(0), from = loopback(0);
	uint32_t st, size;

	say("== datagrams");
	st = bind_to(a, &at);
	say("bind: %08x port %s", st, at.port ? "there" : "none");
	bind_to(b, &from);
	outcome("receive", 1, receive_from(a, 1, 20, OVERLAPPED), 1);
	outcome("send", 0, send_to(b, 0, "hello", &at), 0);
	later("  it", 1, 1);
	from_whom("  from", 1, from.port);
	outcome("receive to cancel", 1, receive_from(a, 1, 20, OVERLAPPED), 1);
	outcome("another one", 2, receive_from(a, 2, 20, OVERLAPPED), 1);
	cancel("the first", a, 1);
	later("  the first", 1, 0);
	outcome("  the other", 2, 0, 0);
	send_to(b, 0, "for the other", &at);
	later("  the other", 2, 1);
	send_to(b, 0, "too long", &at);
	outcome("into less room", 1, settled(1, receive_from(a, 1, 3, OVERLAPPED)), 1);
	send_to(b, 0, "x", &at);
	for (size = 52; size <= 56; size += 4) {
		fresh(0);
		say("send with %u bytes: %08x", size, settled(0, control(b, 0, SEND_TO, &g->send_to, size, 0, 0)));
	}
	for (size = 20; size <= 24; size += 4)
		say("receive with %u bytes: %08x", size, settled(1, receive_from_in(a, 1, 20, OVERLAPPED, size)));
	shut(a);
	shut(b);
}

/* With the address that a datagram was sent to */
static void messages(void)
{
	uintptr_t a = sock(DATAGRAM), b = sock(DATAGRAM);
	struct address at = loopback(0), from = loopback(0);
	struct request *r;
	uint32_t st;

	say("== messages");
	bind_to(a, &at);
	bind_to(b, &from);
	g->number[0] = 1;
	g->transport = (struct transport){ 1, 0, 19, 1, PTR(&g->number[0]), 4 }; /* IP_PKTINFO */
	fresh(0);
	st = settled(0, control(a, 0, TRANSPORT, &g->transport, sizeof(g->transport), 0, 0));
	say("ask for the address: %08x", st);
	r = fresh(1);
	pieces(r, 20, 0);
	memset(&g->control, 0, sizeof(g->control));
	memset(&r->address, 0, sizeof(r->address));
	r->address_length = sizeof(r->address);
	g->control_length = sizeof(g->control);
	g->message_flags = 0;
	g->receive_from = (struct receive_from){ .t = { PTR(r->buffer), 1, OVERLAPPED, NORMAL }, .address = PTR(&r->address),
						 .address_length = PTR(&r->address_length), .control = PTR(&g->control),
						 .control_length = PTR(&g->control_length), .message_flags = PTR(&g->message_flags) };
	outcome("receive", 1, control(a, 1, RECEIVE_MESSAGE, &g->receive_from, sizeof(g->receive_from), 0, 0), 1);
	send_to(b, 0, "hello", &at);
	later("  it", 1, 1);
	from_whom("  from", 1, from.port);
	say("  control %u: length %u level %u type %u address %08x card %u flags %x", g->control_length, g->control.length,
	    g->control.level, g->control.type, g->control.data[0], g->control.data[1], g->message_flags);
	shut(a);
	shut(b);
}

/* ---- Streams ---- */

static void streams(void)
{
	uintptr_t server = sock(STREAM), client = sock(STREAM), served = sock(STREAM), port = 0, key = 0, context = 0;
	struct { uintptr_t port, key; } to_port;
	struct { uintptr_t status, info; } io, done = { UNTOUCHED, UNTOUCHED };
	struct address at = loopback(0), from = loopback(0);
	int64_t patience = SECONDS(3);
	uint32_t st, sequence;

	say("== streams");
	bind_to(server, &at);
	bind_to(client, &from);
	say("listen: %08x", listen_on(server));
	fresh(1);
	outcome("wait for somebody", 1, control(server, 1, WAIT_LISTEN, 0, 0, g->out, 4 + sizeof(at)), 0);
	st = connect_start(client, 2, &at, 12 + sizeof(at));
	say("connect: %08x", settled(2, st));
	later("  somebody", 1, 0);
	memcpy(&sequence, g->out, 4);
	fresh(3);
	g->number[0] = 0;
	g->number[1] = sequence;
	g->number[2] = PTR(served);
	say("accept in less: %08x", settled(3, control(server, 3, ACCEPT, g->number, 8, 0, 0)));
	fresh(3);
	say("accept: %08x", settled(3, control(server, 3, ACCEPT, g->number, 12, 0, 0)));

	outcome("receive in two pieces", 1, receive(client, 1, 3, 10, OVERLAPPED), 0);
	outcome("send two pieces", 2, send_two(served, 2, "in tw", "o parts"), 0);
	later("  it", 1, 0);
	say("  '%.3s' '%.9s'", (char *)g->r[1].bytes, (char *)g->r[1].bytes + 100);
	fresh(1);
	say("receive with 12 bytes: %08x", control(client, 1, RECEIVE, &g->stream, 12, 0, 0));

	/* over a port */
	CALL("NtCreateIoCompletion", A(&port), 0x1F0003, 0, 0);
	to_port.port = port;
	to_port.key = 77;
	say("a port: %08x", CALL("NtSetInformationFile", client, A(&io), A(&to_port), sizeof(to_port), 30));
	fresh(1);
	g->r[1].buffer[0] = (struct buffer){ 20, PTR(g->r[1].bytes) };
	g->stream = (struct transfer){ PTR(g->r[1].buffer), 1, OVERLAPPED, NORMAL };
	outcome("receive with a port", 1, control_with(client, 1, 88, RECEIVE, &g->stream, sizeof(g->stream), 0, 0), 0);
	send_two(served, 2, "to the", " port");
	st = CALL("NtRemoveIoCompletion", port, A(&key), A(&context), A(&done), A(&patience));
	say("  %08x key %u context %u %x/%x", st, (uint32_t)key, (uint32_t)context, (uint32_t)done.status, (uint32_t)done.info);
	later("  it", 1, 1);
	shut(port);
	shut(client);
	shut(served);
	shut(server);
}

/* AcceptEx and ConnectEx */
static void at_once(void)
{
	uintptr_t server = sock(STREAM), client = sock(STREAM), served = sock(STREAM);
	struct address at = loopback(0), from = loopback(0);
	struct request *r;
	uint32_t st, i;
	struct { uint32_t code, endpoint, buffer_length, local_length, remote_length; } q = { 1, PTR(served), 0, 32, 32 };

	say("== at once");
	bind_to(server, &at);
	bind_to(client, &from);
	listen_on(server);
	memcpy(g->number, &q, sizeof(q));
	r = fresh(1);
	say("accept in less: %08x", control(server, 1, SUPER_ACCEPT, g->number, sizeof(q) - 4, r->bytes, 64));
	r = fresh(1);
	outcome("accept", 1, control(server, 1, SUPER_ACCEPT, g->number, sizeof(q), r->bytes, 64), 0);
	fresh(2);
	memset(g->in, 0, 10);
	memcpy(g->in + 10, &at, sizeof(at));
	st = control(client, 2, SUPER_CONNECT, g->in, 10 + sizeof(at), 0, 0);
	say("connect: %08x", settled(2, st));
	later("  accepted", 1, 0);
	for (i = 0; i < 64 && r->bytes[i] == '.'; i++)
		;
	say("  addresses %s", i < 64 ? "there" : "none");
	shut(client);
	shut(served);
	shut(server);
}

/* ---- Waiting ---- */

static void polls(void)
{
	uintptr_t a = sock(DATAGRAM), b = sock(DATAGRAM);
	struct address at = loopback(0), from = loopback(0);
	uint32_t st;

	say("== polls");
	bind_to(a, &at);
	bind_to(b, &from);
	outcome("one of two", 1, settled(1, poll_start(a, 1, 0, SECONDS(3), a, READABLE, b, WRITABLE)), 0);
	poll_told("  it", 0, a, b);
	outcome("nothing, at once", 1, settled(1, poll_start(a, 1, 0, 0, a, READABLE, b, READABLE)), 0);
	poll_told("  it", 0, a, b);
	outcome("nothing yet", 1, poll_start(a, 1, 0, SECONDS(5), a, READABLE, b, READABLE), 0);
	send_to(b, 0, "x", &at);
	later("  then", 1, 0);
	poll_told("  it", 0, a, b);
	st = poll_start(a, 1, 0, 0, a, READABLE, b, WRITABLE);
	outcome("both", 1, settled(1, st), 0);
	poll_told("  it", 0, a, b);
	g->poll[1] = (struct poll){ .count = 1, .item = { { PTR(a), READABLE, 0 } } };
	fresh(1);
	say("in 27 bytes: %08x", settled(1, control(a, 1, POLL, &g->poll[1], 27, &g->poll[1], 27)));
	g->poll[1] = (struct poll){ .count = 1, .item = { { 0x7ffc, READABLE, 0 } } };
	fresh(1);
	say("a wrong handle: %08x", settled(1, control(a, 1, POLL, &g->poll[1], 28, &g->poll[1], 28)));
	shut(a);
	shut(b);
}

static void events(void)
{
	uintptr_t a = sock(DATAGRAM), b = sock(DATAGRAM), event = 0;
	struct address at = loopback(0), from = loopback(0);
	uint32_t st;

	say("== events");
	bind_to(a, &at);
	bind_to(b, &from);
	CALL("NtCreateEvent", A(&event), 0x1F0003, 0, 0, 0);
	g->number[0] = PTR(event);
	g->number[1] = READABLE;
	fresh(1);
	say("in 7 bytes: %08x", settled(1, control(a, 1, EVENT_SELECT, g->number, 7, 0, 0)));
	fresh(1);
	say("select: %08x", settled(1, control(a, 1, EVENT_SELECT, g->number, 8, 0, 0)));
	say("  set %d", wait_event(event, 0));
	send_to(b, 0, "x", &at);
	say("  set after a datagram %d", wait_event(event, SECONDS(3)));
	fresh(1);
	memset(g->out, 0, sizeof(g->out));
	st = settled(1, control(a, 1, ENUM_EVENTS, 0, 0, g->out, 56));
	memcpy(g->number, g->out, 4);
	say("  which: %08x %x events %03x", st, g->r[1].io.info, g->number[0]);
	shut(event);
	shut(a);
	shut(b);
}

static uint32_t option(uintptr_t h, uint32_t type, uint32_t level, uint32_t number, uint32_t size)
{
	g->transport = (struct transport){ type, level, number, 1, type == 1 ? PTR(&g->number[0]) : 0, type == 1 ? 4 : 0 };
	fresh(1);
	return settled(1, control(h, 1, TRANSPORT, &g->transport, size, type == 1 ? 0 : &g->number[1], type == 1 ? 0 : 4));
}

/* SIO_ADDRESS_LIST_SORT: the list has addresses of 4 bytes, going in and coming out */
static void sorting(void)
{
	struct { uint32_t count; struct { uint32_t address, length; } item[2]; } *list = (void *)g->out;
	uintptr_t h = sock_of(V6, DATAGRAM);
	uint8_t *v4 = g->row[0], *v6 = g->row[1];
	uint32_t st, size;

	say("== sorting");
	memset(v4, 0, 28);
	memset(v6, 0, 28);
	v4[0] = v6[0] = V6;
	v4[18] = v4[19] = 0xff; /* 127.0.0.1, mapped */
	v4[20] = 127;
	v4[23] = v6[23] = 1;
	for (size = 4; size <= 20; size += 16) {
		list->count = 2;
		list->item[0].address = PTR(v4);
		list->item[1].address = PTR(v6);
		list->item[0].length = list->item[1].length = 28;
		g->transport = (struct transport){ 3, 0, 0xc8000019U, 1, PTR(list), size };
		fresh(1);
		st = settled(1, control(h, 1, TRANSPORT, &g->transport, sizeof(g->transport), list, sizeof(*list)));
		say("in %u bytes: %08x %x first %s", size, st, g->r[1].io.info,
		    list->item[0].address == PTR(v6) ? "IPv6" : list->item[0].address == PTR(v4) ? "IPv4" : "?");
	}
	shut(h);
}

static void options(void)
{
	uintptr_t a = sock(DATAGRAM);
	struct address at = loopback(0);
	uint32_t st;

	say("== options");
	bind_to(a, &at);
	g->number[0] = 77;
	g->number[1] = 0;
	say("set: %08x", option(a, 1, 0, 4, 24)); /* the time to live */
	st = option(a, 2, 0, 4, 24);
	say("get: %08x %u value %u", st, g->r[1].io.info, g->number[1]);
	say("in 20 bytes: %08x", option(a, 1, 0, 4, 20));
	g->number[0] = 3;
	fresh(1);
	st = settled(1, control(a, 1, HANDLES, g->number, 4, g->out, 8));
	say("the handles below: %08x %u", st, g->r[1].io.info);
	shut(a);
}

/* ---- Pipes: requests that end after their call ---- */

static uint32_t transfer(const char *name, uintptr_t h, int n, uint32_t length)
{
	uintptr_t a[14] = { h, g->r[n].event, 0, 0, 0, A(g->r[n].bytes), length, 0, 0 };

	return io_call(name, 9, 4, &g->r[n].io, a);
}

static void pipes(uint32_t options)
{
	static const char path[] = "\\Device\\NamedPipe\\glassbone wow64_requests";
	uint16_t wide[100];
	struct ustr name;
	struct oattr oa = named(path, &name, wide);
	struct { uintptr_t status, info; } io;
	int64_t timeout = SECONDS(1);
	uintptr_t server = 0, client, a[14] = { 0 };
	uint32_t st;

	say("== a pipe that %s", options ? "waits" : "does not wait");
	st = CALL("NtCreateNamedPipeFile", A(&server), 0xC0100000U, A(&oa), A(&io), 3, 2, options, 0, 0, 0, 1, 4096, 4096, A(&timeout));
	say("create: %08x", st);
	if (!options) {
		fresh(1);
		a[0] = server;
		a[1] = g->r[1].event;
		a[5] = 0x110008U; /* FSCTL_PIPE_LISTEN */
		st = io_call("NtFsControlFile", 10, 4, &g->r[1].io, a);
		outcome("listen", 1, st, 0);
	}
	client = open_file(path, ACCESS, 0, 0);
	if (!options) {
		later("  a client", 1, 0);
		fresh(1);
		outcome("read", 1, transfer("NtReadFile", server, 1, 20), 1);
	}
	fresh(2);
	memcpy(g->r[2].bytes, "hello", 5);
	st = settled(2, transfer("NtWriteFile", client, 2, 5));
	outcome("write", 2, st, 0);
	if (options) {
		fresh(1);
		outcome("read", 1, transfer("NtReadFile", server, 1, 20), 1);
	} else {
		later("  the read", 1, 1);
		fresh(1);
		outcome("read again", 1, transfer("NtReadFile", server, 1, 20), 1);
		cancel("it", server, 1);
		later("  it", 1, 0);
	}
	shut(client);
	shut(server);
}

/* ---- The network store ---- */

#define LIST          0x12001bU
#define GET_ROW       0x12000fU
#define GET_PARAMETER 0x120007U
#define WAIT_FOR_CHANGE 0x12003fU
#define CANCEL_WAIT   0x120040U
#define NDIS          0x11U
#define IPV4          0x00U
#define LOOPBACK_LUID (24ULL << 48)

struct part {
	uint32_t data, size;
};

struct question {
	uint32_t unknown[2], module, table, store, action;
};

struct list {
	struct question about;
	struct part part[4];
	uint32_t count;
};

struct value {
	struct question about;
	struct part key;
	uint32_t part, data, size, offset;
};

struct wait {
	uint32_t unknown, module, table, overlapped, device;
};

static struct question about(uint32_t module, uint32_t table)
{
	const uint32_t words[6] = { 24, 1, 0xeb004a00U + module, 0x11d49b1aU, 0x50002391U, 0xbc597704U };

	memcpy(g->module, words, sizeof(words));
	return (struct question){ .module = PTR(g->module), .table = table, .store = 1 };
}

static uint32_t ask(uintptr_t store, uint32_t code, const void *question, uint32_t size, uint32_t passed)
{
	memcpy(g->out, question, size);
	fresh(1);
	return settled(1, control(store, 1, code, g->out, passed, g->out, passed));
}

static void networks(void)
{
	uintptr_t store = open_file("\\Device\\Nsi", ACCESS_WAIT, 0, 0);
	struct value v = { .about = about(NDIS, 2), .part = 2, .size = 8 };
	struct list l = { .about = about(NDIS, 1) };
	uint32_t st, size, type;

	say("== networks");
	g->number[0] = 1; /* the number of the loopback card on both systems */
	g->luid = 0;
	v.key = (struct part){ PTR(&g->number[0]), 4 };
	v.data = PTR(&g->luid);
	for (size = 40; size <= 56; size += 4) {
		st = ask(store, GET_PARAMETER, &v, sizeof(v), size);
		say("a value with %u bytes: %08x used %x", size, st, g->r[1].io.info);
	}
	say("  key %08x%08x", (uint32_t)(g->luid >> 32), (uint32_t)g->luid);
	g->luid = LOOPBACK_LUID;
	l.part[0] = (struct part){ PTR(&g->luid), 8 };
	l.part[2] = (struct part){ PTR(g->row[0]), 0x290 };
	l.part[3] = (struct part){ PTR(g->row[1]), 0x238 };
	for (size = 52; size <= 60; size += 4) {
		st = ask(store, GET_ROW, &l, sizeof(l), size);
		say("a row with %u bytes: %08x used %x", size, st, g->r[1].io.info);
	}
	memcpy(&type, g->row[1] + 0x208, 4);
	memcpy(&size, g->row[1], 4);
	say("  number %u type %u", size, type);
	memset(l.part, 0, sizeof(l.part));
	l.about.action = 1;
	for (size = 56; size <= 64; size += 4) {
		st = ask(store, LIST, &l, sizeof(l), size);
		memcpy(&l, g->out, sizeof(l));
		say("a list with %u bytes: %08x used %x%s", size, st, g->r[1].io.info, l.count ? " and counts" : "");
		l.count = 0;
	}
	l.about = about(IPV4, 10); /* the addresses */
	*(struct wait *)g->in = (struct wait){ .module = l.about.module, .table = l.about.table, .overlapped = PTR(&g->r[2].io) };
	for (size = 16; size <= 24; size += 4) {
		fresh(2);
		st = control(store, 2, WAIT_FOR_CHANGE, g->in, size, 0, 0);
		say("a wait with %u bytes: %08x", size, st);
		if (st != PENDING)
			continue;
		g->number[0] = PTR(&g->r[2].io);
		fresh(3);
		say("  cancel in 3 bytes: %08x", settled(3, control(store, 3, CANCEL_WAIT, g->number, 3, 0, 0)));
		fresh(3);
		say("  cancel: %08x", settled(3, control(store, 3, CANCEL_WAIT, g->number, 4, 0, 0)));
		later("  it", 2, 0);
	}
	shut(store);
}

/* ---- The registry ---- */

#define CHANGE_LAST_SET 4U

/* A key that is gone after the test */
#ifdef _WIN32
static uintptr_t fresh_key(void)
{
	HKEY k = NULL;

	RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\glassbone wow64_requests", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL);
	return (uintptr_t)k;
}
#else
static uintptr_t fresh_key(void)
{
	uint16_t wide[100];
	struct ustr name;
	struct oattr oa = named("\\REGISTRY\\MACHINE\\SOFTWARE\\glassbone wow64_requests", &name, wide);
	uintptr_t h = 0;

	CALL("NtCreateKey", A(&h), 0xF003F, A(&oa), 0, 0, 1 /* volatile */, 0);
	return h;
}
#endif

static uint32_t watch(uintptr_t key, int n)
{
	/* wow64.dll leaves this block to the kernel. */
	return CALL("NtNotifyChangeKey", key, fresh(n)->event, 0, 0, A(&g->r[n].io), CHANGE_LAST_SET, 0, 0, 0, 1);
}

static void put_value(uintptr_t key, uint32_t value)
{
	uint16_t wide[100];
	struct ustr name;

	named("value", &name, wide);
	CALL("NtSetValueKey", key, A(&name), 0, 4, A(&value), sizeof(value));
}

/* Watching a key: the status block is the program's short one, whether the answer comes later or at once. */
static void registry(void)
{
	const uintptr_t key = fresh_key();

	say("registry");
	put_value(key, 1);
	say("  watch: %08x", watch(key, 1));
	put_value(key, 2);
	later("  a change", 1, 0);
	put_value(key, 3);
	say("  watch after a change: %08x", watch(key, 1));
	later("  it", 1, 0);
	say("  watch: %08x", watch(key, 1));
	CALL("NtDeleteKey", key);
	shut(key);
	later("  the end of the handle", 1, 0);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g = start(sizeof(*g));
	if (!g) {
		printf("this has to be a 32-bit program, with a kernel to call\n");
		return 2;
	}
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected) {
			perror(argv[1]);
			return 2;
		}
	}
	datagrams();
	messages();
	streams();
	at_once();
	polls();
	events();
	options();
	sorting();
	pipes(0);
	pipes(0x20);
	networks();
	registry();
	if (g_expected)
		printf("wow64_requests: %u passed, %u failed\n", g_same, g_different);
	return g_different != 0;
}
