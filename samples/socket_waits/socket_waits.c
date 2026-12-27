// SPDX-License-Identifier: GPL-2.0-only
/*
 * Requests of sockets when threads come and go: a thread that ended, Linux signals, completion ports, large
 * transfers, cancelling while data comes, handles that close under load. All over the loopback card.
 * What single calls answer is in samples/socket_services.
 *
 * cc -O2 -Wall -Wextra -pthread -I../../include -o socket_waits socket_waits.c && ./socket_waits
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[14]){ __VA_ARGS__ })

#define ST_SUCCESS      0U
#define ST_KERNEL_APC   0x100U
#define ST_TIMEOUT      0x102U
#define ST_PENDING      0x103U
#define ST_CANCELLED    0xC0000120U
#define ST_ABORTED      0xC0000241U
#define ST_NOT_FOUND    0xC0000225U
#define FAILED_CALL     0xC0000001U

#define ACCESS          0xC0140000U
#define INFO_PORT       30U
#define INFO_PORT_MODES 41U

#define BIND            0x12003U
#define CONNECT         0x12007U
#define LISTEN          0x1200bU
#define WAIT_LISTEN     0x1200cU
#define ACCEPT          0x12010U
#define RECEIVE         0x12017U
#define RECEIVE_FROM    0x1201bU
#define SEND            0x1201fU
#define SEND_TO         0x12023U
#define POLL            0x12024U
#define SUPER_ACCEPT    0x12083U
#define SUPER_CONNECT   0x120c7U

#define STREAM          1U
#define DATAGRAM        2U
#define OVERLAPPED      2U
#define NORMAL          0x20U
#define READABLE        0x001U

#define SIGNALS         50
#define TRANSFER        (48U << 20)
#define PIECE           70001U /* no power of two, larger than what Linux takes at once */
#define AT_ONCE         4
#define VISITORS        300
#define ACCEPTS         8
#define CANCEL_ROUNDS   4000
#define CLOSE_ROUNDS    400
#define POLLED          40

static int g_fd;
static unsigned int g_good, g_bad;

static uint32_t service(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? FAILED_CALL : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 14 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? FAILED_CALL : (uint32_t)request.nt_status;
}

/* As the loader does it: a call that a signal took out of its wait is made again. */
static uint32_t call(const char *name, const uint64_t *a)
{
	uint32_t st;

	do {
		st = service(name, a);
	} while (st == ST_KERNEL_APC);
	return st;
}

static void check(int good, const char *what, uint32_t got)
{
	if (good) {
		__atomic_fetch_add(&g_good, 1, __ATOMIC_RELAXED);
		return;
	}
	__atomic_fetch_add(&g_bad, 1, __ATOMIC_RELAXED);
	printf("FAIL %s (%08x)\n", what, got);
}

/* ---- Sockets ---- */

struct iosb {
	uint64_t status, info;
};

struct address {
	uint16_t family, port;
	uint8_t v4[4], zero[8];
};

struct buffer {
	uint32_t length, pad;
	uint64_t data;
};

struct request {
	struct iosb io;
	uint64_t event, context;
	struct buffer buffer;
	struct {
		uint64_t buffers;
		uint32_t count, flags, kind, pad;
		uint64_t from, from_length;
		uint8_t more[48];
		uint32_t to_length, pad2;
		uint64_t to;
	} transfer;
	struct address address;
	uint32_t address_length;
	uint8_t slots[80];
};

static uint64_t event(void)
{
	uint64_t h = 0;

	CALL("NtCreateEvent", PTR(&h), 0x1F0003, 0, 0, 0);
	return h;
}

static uint32_t wait_for(uint64_t h, int ms)
{
	int64_t timeout = -(int64_t)ms * 10000;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&timeout));
}

static uint64_t open_device(const void *ea, uint32_t ea_length)
{
	static const uint16_t path[] = u"\\Device\\Afd\\Endpoint";
	const struct { uint16_t length, room; uint32_t pad; uint64_t text; } name = { sizeof(path) - 2, sizeof(path), 0, PTR(path) };
	const struct { uint64_t length, root, name, flags, sd, qos; } oa = { 48, 0, PTR(&name), 0x40, 0, 0 };
	struct iosb io;
	uint64_t h = 0;
	const uint32_t st = CALL("NtCreateFile", PTR(&h), ACCESS, PTR(&oa), PTR(&io), 0, 0, 3, 3, 0, PTR(ea), ea_length);

	if (st)
		check(0, "open", st);
	return h;
}

static uint64_t sock(uint32_t type)
{
	const struct {
		uint32_t next;
		uint8_t flags, name_length;
		uint16_t value_length;
		char name[16];
		uint32_t endpoint, group, family, type, protocol, device_length;
		uint8_t rest[12];
	} p = { 0, 0, 15, 30, "AfdOpenPacketXX", type == DATAGRAM ? 0x11 : 0, 0, 2, type, type == DATAGRAM ? 17 : 6, 0, { 0 } };

	return open_device(&p, 57);
}

static void shut(uint64_t h)
{
	if (h)
		CALL("NtClose", h);
}

static uint32_t control(uint64_t h, struct request *r, uint32_t code, const void *in, uint32_t in_length, void *out, uint32_t out_length)
{
	r->io.status = ST_PENDING;
	r->io.info = 0;
	return CALL("NtDeviceIoControlFile", h, r->event, 0, r->context, PTR(&r->io), code, PTR(in), in_length, PTR(out), out_length);
}

/* Waits for the end of a request */
static uint32_t at_last(struct request *r, uint32_t st)
{
	if (st == ST_PENDING)
		return wait_for(r->event, 10000) ? ST_TIMEOUT : (uint32_t)r->io.status;
	return st;
}

static struct address loopback(uint16_t port)
{
	return (struct address){ 2, port, { 127, 0, 0, 1 }, { 0 } };
}

static uint32_t bind_to(uint64_t h, struct address *a)
{
	struct request r = { .event = event() };
	const struct { uint32_t sharing; struct address a; } in = { 2, *a };
	const uint32_t st = at_last(&r, control(h, &r, BIND, &in, 20, a, 16));

	shut(r.event);
	return st;
}

static uint32_t listen_on(uint64_t h)
{
	struct request r = { .event = event() };
	const uint32_t in[3] = { 0, 100, 0 };
	const uint32_t st = at_last(&r, control(h, &r, LISTEN, in, 12, 0, 0));

	shut(r.event);
	return st;
}

static uint32_t connect_to(uint64_t h, struct address to)
{
	struct request r = { .event = event() };
	struct address own = loopback(0);
	const struct { uint64_t san, root, leaf; struct address to; } in = { 0, 0, 0, to };
	uint32_t st = bind_to(h, &own);

	if (!st)
		st = at_last(&r, control(h, &r, CONNECT, &in, sizeof(in), 0, 0));
	shut(r.event);
	return st;
}

static uint32_t begin(uint64_t h, struct request *r, uint32_t code, void *data, uint32_t length)
{
	r->buffer = (struct buffer){ length, 0, PTR(data) };
	r->transfer.buffers = PTR(&r->buffer);
	r->transfer.count = 1;
	r->transfer.flags = OVERLAPPED;
	r->transfer.kind = code == RECEIVE || code == RECEIVE_FROM ? NORMAL : 0;
	r->transfer.from = PTR(&r->address);
	r->address_length = sizeof(r->address);
	r->transfer.from_length = PTR(&r->address_length);
	r->transfer.to = PTR(&r->address);
	r->transfer.to_length = sizeof(r->address);
	return control(h, r, code, &r->transfer, code == SEND_TO ? 104 : code == RECEIVE_FROM ? 40 : 24, 0, 0);
}

static uint32_t cancel(uint64_t h, struct request *r)
{
	struct iosb io;

	return CALL("NtCancelIoFileEx", h, r ? PTR(&r->io) : 0, PTR(&io));
}

static int pair(uint64_t *a, uint64_t *b)
{
	uint64_t l = sock(STREAM);
	struct address at = loopback(0);
	struct { uint32_t sequence; struct address from; } got;
	struct { uint32_t san, sequence; uint64_t handle; } give;
	struct request r = { .event = event() };
	uint32_t st;

	*a = sock(STREAM);
	*b = sock(STREAM);
	st = bind_to(l, &at);
	st = st ? st : listen_on(l);
	st = st ? st : connect_to(*a, at);
	st = st ? st : at_last(&r, control(l, &r, WAIT_LISTEN, 0, 0, &got, sizeof(got)));
	give.san = 0;
	give.sequence = got.sequence;
	give.handle = *b;
	st = st ? st : at_last(&r, control(l, &r, ACCEPT, &give, sizeof(give), 0, 0));
	if (st)
		check(0, "a pair of sockets", st);
	shut(l);
	shut(r.event);
	return !st;
}

static void rest(int ms)
{
	usleep((useconds_t)ms * 1000);
}

/* ---- The thread that asked has ended; signals ---- */

static volatile int g_signals;

static void on_signal(int s)
{
	(void)s;
	__atomic_fetch_add(&g_signals, 1, __ATOMIC_RELAXED);
}

struct reader {
	uint64_t h;
	struct request r;
	char data[64];
	uint32_t status;
	int waits, tid;
};

static void *read_thread(void *arg)
{
	struct reader *t = arg;

	t->tid = gettid();
	t->status = begin(t->h, &t->r, RECEIVE, t->data, sizeof(t->data));
	if (t->waits)
		t->status = at_last(&t->r, t->status);
	return NULL;
}

static void test_threads(void)
{
	uint64_t a, b;
	struct reader t = { .r.event = event() }, u = { .r.event = event(), .waits = 1 };
	struct request r = { .event = event() };
	pthread_t thread;
	int i;

	pair(&a, &b);
	t.h = u.h = b;
	pthread_create(&thread, NULL, read_thread, &t);
	pthread_join(thread, NULL);
	check(t.status == ST_PENDING, "a receive begins", t.status);
	begin(a, &r, SEND, "late", 4);
	check(!wait_for(t.r.event, 3000) && !t.r.io.status && t.r.io.info == 4 && !memcmp(t.data, "late", 4),
	      "the thread that asked has ended, the data is there", (uint32_t)t.r.io.status);
	pthread_create(&thread, NULL, read_thread, &u);
	for (i = 0; i < SIGNALS; i++) {
		rest(2);
		tgkill(getpid(), u.tid, SIGUSR1);
	}
	begin(a, &r, SEND, "once", 4);
	pthread_join(thread, NULL);
	check(!u.status && u.r.io.info == 4 && !memcmp(u.data, "once", 4), "a receive with signals", u.status);
	check(g_signals > 0, "the thread got its signals while it waited", (uint32_t)g_signals);
	/* the file is an event as well */
	check(begin(b, &t.r, RECEIVE, t.data, sizeof(t.data)) == ST_PENDING && wait_for(b, 0) == ST_TIMEOUT,
	      "the file is not signaled while a request is open", 0);
	begin(a, &r, SEND, "file", 4);
	check(wait_for(b, 3000) == ST_SUCCESS || !t.r.io.status, "it is at the end", (uint32_t)t.r.io.status);
	shut(a);
	shut(b);
	shut(t.r.event);
	shut(u.r.event);
	shut(r.event);
}

/* ---- Another process ---- */

static void test_processes(void)
{
	uint64_t l = sock(STREAM), b = sock(STREAM);
	struct address at = loopback(0);
	struct request r = { .event = event() };
	struct { uint8_t san, one, pad[6]; uint64_t handle; uint32_t data, local, remote, pad2; } in = { 0, 1, { 0 }, b, 0, 32, 32, 0 };
	char data[32];
	uint32_t st;
	int status = 0;
	pid_t pid;

	bind_to(l, &at);
	listen_on(l);
	st = control(l, &r, SUPER_ACCEPT, &in, 32, r.slots, 64);
	check(st == ST_PENDING, "wait for another process", st);
	pid = fork();
	if (!pid) {
		uint64_t c;

		close(g_fd);
		g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
		c = sock(STREAM);
		r.event = event();
		if (connect_to(c, at) || at_last(&r, begin(c, &r, SEND, "from outside", 12)) ||
		    at_last(&r, begin(c, &r, RECEIVE, data, sizeof(data))) || r.io.info != 9 || memcmp(data, "thank you", 9))
			_exit(1);
		pause(); /* it is killed with an open request of its peer */
	}
	check(!wait_for(r.event, 5000) && !r.io.status, "it connects", (uint32_t)r.io.status);
	st = at_last(&r, begin(b, &r, RECEIVE, data, sizeof(data)));
	check(!st && r.io.info == 12 && !memcmp(data, "from outside", 12), "it sends", st);
	at_last(&r, begin(b, &r, SEND, "thank you", 9));
	st = begin(b, &r, RECEIVE, data, sizeof(data));
	check(st == ST_PENDING, "wait for more", st);
	rest(100);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	check(WIFSIGNALED(status), "it was still there", (uint32_t)status);
	check(!wait_for(r.event, 5000) && !r.io.info, "its end ends the wait", (uint32_t)r.io.status);
	shut(b);
	shut(l);
	shut(r.event);
}

/* ---- Completion ports ---- */

struct packet {
	uint64_t key, context;
	struct iosb io;
};

static uint32_t next(uint64_t port, struct packet *p, int ms)
{
	int64_t timeout = -(int64_t)ms * 10000;

	return CALL("NtRemoveIoCompletion", port, PTR(&p->key), PTR(&p->context), PTR(&p->io), PTR(&timeout));
}

static void tell_port(uint64_t h, uint64_t port, uint64_t key, uint32_t modes)
{
	const struct { uint64_t port, key; } bind = { port, key };
	struct iosb io;
	uint32_t st = CALL("NtSetInformationFile", h, PTR(&io), PTR(&bind), sizeof(bind), INFO_PORT);

	check(st == ST_SUCCESS, "a socket tells a port", st);
	if (modes) {
		st = CALL("NtSetInformationFile", h, PTR(&io), PTR(&modes), sizeof(modes), INFO_PORT_MODES);
		check(st == ST_SUCCESS, "and not what ends at once", st);
	}
}

static void test_ports(void)
{
	uint64_t a, b, port = 0;
	struct request r = { .context = 0x1234 }, s = { .context = 0x1235 };
	struct packet p;
	char data[32];
	uint32_t st;

	pair(&a, &b);
	CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 1);
	tell_port(a, port, 7, 0);
	tell_port(b, port, 8, 0);
	st = begin(b, &r, RECEIVE, data, sizeof(data));
	check(st == ST_PENDING && next(port, &p, 30) == ST_TIMEOUT, "no packet for an open request", st);
	begin(a, &s, SEND, "packet", 6);
	st = next(port, &p, 3000);
	check(!st && ((p.key == 7 && p.context == 0x1235) || (p.key == 8 && p.context == 0x1234)) && p.io.info == 6, "the first packet", st);
	st = next(port, &p, 3000);
	check(!st && ((p.key == 7 && p.context == 0x1235) || (p.key == 8 && p.context == 0x1234)) && p.io.info == 6, "the second packet", st);
	st = begin(b, &r, RECEIVE, data, sizeof(data));
	cancel(b, &r);
	st = next(port, &p, 3000);
	check(!st && (uint32_t)p.io.status == ST_CANCELLED && p.context == 0x1234, "a packet for a cancelled request", st);
	begin(b, &r, RECEIVE, data, sizeof(data));
	shut(b);
	st = next(port, &p, 3000);
	check(!st && (uint32_t)p.io.status == ST_ABORTED && p.key == 8, "one for a closed handle", (uint32_t)p.io.status);
	shut(a);
	shut(port);
}

/*
 * Connects that stay open, through a file without a socket. Linux takes one connection for a listener without
 * a backlog and leaves the next ones waiting until somebody accepts the first.
 */
static void test_connects(void)
{
	struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t length = sizeof(at);
	const int door = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), first = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	uint64_t port = 0;
	int i;

	check(!bind(door, (void *)&at, length) && !getsockname(door, (void *)&at, &length) && !listen(door, 0) &&
	      !connect(first, (void *)&at, length), "a listener that is full", 0);
	CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 1);
	for (i = 0; i < 5; i++) {
		uint64_t helper = open_device(NULL, 0), h = sock(STREAM);
		struct address own = loopback(0);
		struct { uint64_t san, root, leaf; struct address to; } in = { 0, 0, h, loopback(at.sin_port) };
		struct request r = { .event = event(), .context = 100 + (uint64_t)i };
		uint32_t outcome = 0x5555, st, wanted = i == 4 ? ST_SUCCESS : ST_CANCELLED;
		struct iosb io, inner = { 0x5555, 0x5555 };
		struct packet p = { 0 };

		tell_port(helper, port, 900, 0);
		bind_to(h, &own);
		st = control(helper, &r, CONNECT, &in, sizeof(in), &inner, sizeof(inner));
		check(st == ST_PENDING, "a connect that nobody answers", st);
		switch (i) {
		case 0: /* no other request has this status block */
			st = CALL("NtCancelIoFileEx", helper, PTR(&io), PTR(&p.io));
			check(st == ST_NOT_FOUND, "cancel what is not there", st);
			cancel(helper, &r);
			break;
		case 1:
			CALL("NtCancelIoFile", helper, PTR(&io));
			break;
		case 2:
			shut(h);
			h = 0;
			break;
		case 3:
			shut(helper);
			helper = 0;
			break;
		default:
			close(accept4(door, NULL, NULL, SOCK_CLOEXEC));
		}
		st = next(port, &p, 5000);
		outcome = (uint32_t)inner.status;
		check(!st && p.key == 900 && p.context == 100 + (uint64_t)i && (uint32_t)p.io.status == wanted, "how a connect ends",
		      (uint32_t)p.io.status);
		check(outcome == wanted, "and what its outcome says", outcome);
		check(!wait_for(r.event, 0), "its event is set", 0);
		check(next(port, &p, 0) == ST_TIMEOUT, "there is one packet", 0);
		shut(h);
		shut(helper);
		shut(r.event);
	}
	shut(port);
	close(first);
	close(door);
}

/* Many connections over AcceptEx and ConnectEx, several accepts open at a time */
static struct address g_door;

static void *visit_thread(void *arg)
{
	uint32_t *wrong = arg;
	struct request r = { .event = event() };
	int i;

	for (i = 0; i < VISITORS / 3; i++) {
		uint64_t h = sock(STREAM);
		struct address own = loopback(0);
		struct { uint8_t san, pad[7]; uint16_t length; struct address to; uint8_t rest[14]; } in = { 0, { 0 }, 14, g_door, { 0 } };
		char text[16], back[16];

		snprintf(text, sizeof(text), "visit %05d", i);
		if (bind_to(h, &own) || at_last(&r, control(h, &r, SUPER_CONNECT, &in, 40, text, 11)) || r.io.info != 11 ||
		    at_last(&r, begin(h, &r, RECEIVE, back, 11)) || r.io.info != 11 || memcmp(text, back, 11))
			__atomic_fetch_add(wrong, 1, __ATOMIC_RELAXED);
		shut(h);
	}
	shut(r.event);
	return NULL;
}

static void test_visitors(void)
{
	uint64_t l = sock(STREAM), port = 0;
	static struct { struct request r; uint64_t h; uint8_t out[11 + 64]; int answered; } slot[ACCEPTS];
	struct { uint8_t san, one, pad[6]; uint64_t handle; uint32_t data, local, remote, pad2; } in = { 0, 1, { 0 }, 0, 11, 32, 32, 0 };
	struct packet p;
	uint32_t wrong = 0, st;
	int i, served = 0;
	pthread_t t[3];

	g_door = loopback(0);
	bind_to(l, &g_door);
	listen_on(l);
	CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 0);
	tell_port(l, port, 1, 0);
	for (i = 0; i < ACCEPTS; i++) {
		slot[i].h = in.handle = sock(STREAM);
		slot[i].r.context = (uint64_t)i + 1;
		st = control(l, &slot[i].r, SUPER_ACCEPT, &in, 32, slot[i].out, sizeof(slot[i].out));
		if (st != ST_PENDING)
			check(0, "an accept waits", st);
	}
	for (i = 0; i < 3; i++)
		pthread_create(&t[i], NULL, visit_thread, &wrong);
	while (served < VISITORS) {
		struct request r = { .event = event() };

		st = next(port, &p, 10000);
		if (st || !p.context || p.context > ACCEPTS || p.io.status || p.io.info != 11)
			break;
		i = (int)p.context - 1;
		st = at_last(&r, begin(slot[i].h, &r, SEND, slot[i].out, 11));
		if (st)
			wrong++;
		shut(slot[i].h);
		shut(r.event);
		served++;
		slot[i].h = in.handle = sock(STREAM);
		control(l, &slot[i].r, SUPER_ACCEPT, &in, 32, slot[i].out, sizeof(slot[i].out));
	}
	check(served == VISITORS, "all connections came", (uint32_t)served);
	for (i = 0; i < 3; i++)
		pthread_join(t[i], NULL);
	check(!wrong, "everybody got the right answer", wrong);
	shut(l); /* with its open accepts */
	for (i = 0; i < ACCEPTS; i++) {
		st = next(port, &p, 3000);
		if (st || (uint32_t)p.io.status != ST_CANCELLED)
			check(0, "an accept ends with its socket", st);
	}
	for (i = 0; i < ACCEPTS; i++)
		shut(slot[i].h);
	shut(port);
}

/* ---- Large transfers ---- */

struct stream {
	uint64_t h;
	uint32_t moved, wrong;
	int tid;
};

/* The byte at a place of the stream */
static uint8_t byte_at(uint32_t at)
{
	return (uint8_t)(at * 31 + (at >> 13));
}

static void *send_thread(void *arg)
{
	struct stream *s = arg;
	struct request r[AT_ONCE] = { 0 };
	uint8_t *data = malloc(AT_ONCE * PIECE);
	uint32_t at = 0, i, k;

	s->tid = gettid();
	for (k = 0; k < AT_ONCE; k++)
		r[k].event = event();
	while (at < TRANSFER) {
		uint32_t st[AT_ONCE], length[AT_ONCE] = { 0 };

		for (k = 0; k < AT_ONCE && at < TRANSFER; k++) {
			uint8_t *piece = data + k * PIECE;

			length[k] = TRANSFER - at < PIECE ? TRANSFER - at : PIECE;
			for (i = 0; i < length[k]; i++)
				piece[i] = byte_at(at + i);
			st[k] = begin(s->h, &r[k], SEND, piece, length[k]);
			at += length[k];
		}
		for (i = 0; i < k; i++) {
			if (at_last(&r[i], st[i]) || r[i].io.info != length[i]) {
				s->wrong++;
				goto out;
			}
		}
	}
out:
	s->moved = at;
	for (k = 0; k < AT_ONCE; k++)
		shut(r[k].event);
	free(data);
	return NULL;
}

static void *receive_thread(void *arg)
{
	struct stream *s = arg;
	struct request r = { .event = event() };
	uint8_t *data = malloc(PIECE);
	uint32_t i;

	s->tid = gettid();
	while (s->moved < TRANSFER) {
		if (at_last(&r, begin(s->h, &r, RECEIVE, data, 1 + s->moved % PIECE)) || !r.io.info) {
			s->wrong++;
			break;
		}
		for (i = 0; i < r.io.info; i++)
			s->wrong += data[i] != byte_at(s->moved + i);
		s->moved += (uint32_t)r.io.info;
	}
	shut(r.event);
	free(data);
	return NULL;
}

static void test_transfer(void)
{
	struct stream s[4] = { 0 };
	pthread_t t[4];
	int i, k;

	/* both directions of one pair at the same time */
	pair(&s[0].h, &s[1].h);
	s[2].h = s[1].h;
	s[3].h = s[0].h;
	for (i = 0; i < 4; i++)
		pthread_create(&t[i], NULL, i % 2 ? receive_thread : send_thread, &s[i]);
	rest(20);
	for (k = 0; k < 100; k++) {
		for (i = 0; i < 4; i++)
			if (__atomic_load_n(&s[i].moved, __ATOMIC_RELAXED) < TRANSFER)
				tgkill(getpid(), s[i].tid, SIGUSR1);
		rest(1);
	}
	for (i = 0; i < 4; i++) {
		pthread_join(t[i], NULL);
		check(s[i].moved == TRANSFER && !s[i].wrong, i % 2 ? "every byte came, in order" : "everything was sent", s[i].wrong);
	}
	shut(s[0].h);
	shut(s[1].h);
}

/* ---- Cancelling while data comes: a byte is either received or still there ---- */

static void *drip_thread(void *arg)
{
	const uint64_t h = *(uint64_t *)arg;
	struct request r = { .event = event() };
	uint8_t one;
	int i;

	for (i = 0; i < CANCEL_ROUNDS; i++) {
		one = (uint8_t)i;
		at_last(&r, begin(h, &r, SEND, &one, 1));
	}
	shut(r.event);
	return NULL;
}

static void test_cancel(void)
{
	uint64_t a, b;
	struct request r = { .event = event() };
	uint32_t came = 0, wrong = 0, cancelled = 0, st;
	uint8_t data[16];
	pthread_t t;

	pair(&a, &b);
	pthread_create(&t, NULL, drip_thread, &a);
	while (came < CANCEL_ROUNDS) {
		uint32_t i;

		st = begin(b, &r, RECEIVE, data, sizeof(data));
		if (st == ST_PENDING) {
			const uint32_t gone = cancel(b, &r);

			st = at_last(&r, ST_PENDING);
			if (gone == ST_NOT_FOUND && st == ST_CANCELLED)
				wrong++;
		}
		if (st == ST_CANCELLED) {
			cancelled++;
			continue;
		}
		if (st || !r.io.info) {
			wrong++;
			break;
		}
		for (i = 0; i < r.io.info; i++)
			wrong += data[i] != (uint8_t)(came + i);
		came += (uint32_t)r.io.info;
	}
	pthread_join(t, NULL);
	check(came == CANCEL_ROUNDS && !wrong, "no byte is lost or comes twice", wrong);
	check(cancelled > 0, "requests were cancelled", cancelled);
	shut(a);
	shut(b);
	shut(r.event);
}

/* ---- Handles that close while others use them ---- */

static uint64_t g_victim[2];
static int g_stop;

static void *disturb_thread(void *arg)
{
	struct request r = { .event = event() };
	struct { int64_t timeout; uint32_t count, unique; uint64_t handle; uint32_t events, status; } poll;
	uint8_t data[64];
	int i = (int)(intptr_t)arg;

	while (!__atomic_load_n(&g_stop, __ATOMIC_RELAXED)) {
		const uint64_t h = __atomic_load_n(&g_victim[i++ & 1], __ATOMIC_RELAXED);
		uint32_t st;

		if (i % 3 == 0) {
			poll.timeout = -20000;
			poll.count = 1;
			poll.unique = 0;
			poll.handle = h;
			poll.events = 0x1ff;
			st = control(h, &r, POLL, &poll, sizeof(poll), &poll, sizeof(poll));
		} else {
			st = begin(h, &r, i % 3 == 1 ? RECEIVE : SEND, data, sizeof(data));
		}
		if (st == ST_PENDING && wait_for(r.event, 30)) {
			cancel(h, &r);
			/* the number may stand for another file by now, so the request ends with its own */
			if (wait_for(r.event, 5000))
				check(0, "a request of a closed handle ends", (uint32_t)r.io.status);
		}
	}
	shut(r.event);
	return NULL;
}

static void test_close(void)
{
	pthread_t t[4];
	int i;

	pair(&g_victim[0], &g_victim[1]);
	for (i = 0; i < 4; i++)
		pthread_create(&t[i], NULL, disturb_thread, (void *)(intptr_t)i);
	for (i = 0; i < CLOSE_ROUNDS; i++) {
		const uint64_t old[2] = { g_victim[0], g_victim[1] };
		uint64_t fresh[2];

		if (!pair(&fresh[0], &fresh[1]))
			break;
		__atomic_store_n(&g_victim[0], fresh[0], __ATOMIC_RELAXED);
		__atomic_store_n(&g_victim[1], fresh[1], __ATOMIC_RELAXED);
		shut(old[i & 1]);
		shut(old[!(i & 1)]);
	}
	check(i == CLOSE_ROUNDS, "sockets come and go", (uint32_t)i);
	__atomic_store_n(&g_stop, 1, __ATOMIC_RELAXED);
	for (i = 0; i < 4; i++)
		pthread_join(t[i], NULL);
	shut(g_victim[0]);
	shut(g_victim[1]);
}

/* ---- One poll over many sockets, from two threads ---- */

static uint64_t g_near[POLLED], g_far[POLLED], g_polls;

static void *poll_thread(void *arg)
{
	struct { int64_t timeout; uint32_t count, unique; struct { uint64_t handle; uint32_t events, status; } item[POLLED]; } p;
	uint32_t *seen = arg, i, st;
	struct request r = { .event = event() };

	for (;;) {
		p.timeout = -20000000;
		p.count = POLLED;
		p.unique = 0;
		for (i = 0; i < POLLED; i++) {
			p.item[i].handle = g_near[i];
			p.item[i].events = READABLE;
			p.item[i].status = 0;
		}
		st = at_last(&r, control(g_polls, &r, POLL, &p, sizeof(p), &p, sizeof(p)));
		if (st || !p.count || p.count > POLLED)
			break;
		if (++*seen == 200)
			break;
	}
	shut(r.event);
	return NULL;
}

static void test_polls(void)
{
	uint32_t seen[2] = { 0 }, i, k, got = 0;
	struct request r = { .event = event() };
	uint8_t data[16];
	pthread_t t[2];

	g_polls = open_device(NULL, 0);
	for (i = 0; i < POLLED; i++)
		pair(&g_near[i], &g_far[i]);
	for (i = 0; i < 2; i++)
		pthread_create(&t[i], NULL, poll_thread, &seen[i]);
	for (k = 0; k < 3000 && (seen[0] < 200 || seen[1] < 200); k++) {
		const uint32_t n = k * 7 % POLLED;

		at_last(&r, begin(g_far[n], &r, SEND, "x", 1));
		usleep(300);
		if (!at_last(&r, begin(g_near[n], &r, RECEIVE, data, sizeof(data))))
			got += (uint32_t)r.io.info;
	}
	for (i = 0; i < 2; i++)
		pthread_join(t[i], NULL);
	check(seen[0] == 200 && seen[1] == 200, "both polls see what comes", seen[0]);
	check(got == k, "and nothing is lost", got);
	for (i = 0; i < POLLED; i++) {
		shut(g_near[i]);
		shut(g_far[i]);
	}
	shut(g_polls);
	shut(r.event);
}

/* ---- Datagrams from several threads ---- */

static struct address g_mailbox;

static void *mail_thread(void *arg)
{
	uint64_t h = sock(DATAGRAM);
	struct request r = { .event = event() };
	struct address own = loopback(0);
	uint32_t *wrong = arg, i;
	uint8_t data[1400];

	bind_to(h, &own);
	for (i = 0; i < 2000; i++) {
		const uint32_t length = 1 + i * 13 % 1399;

		memset(data, (int)i, length);
		r.address = g_mailbox;
		if (at_last(&r, begin(h, &r, SEND_TO, data, length)) || r.io.info != length)
			__atomic_fetch_add(wrong, 1, __ATOMIC_RELAXED);
		if (i % 16 == 0)
			usleep(200);
	}
	shut(h);
	shut(r.event);
	return NULL;
}

static void test_datagrams(void)
{
	uint64_t h = sock(DATAGRAM);
	struct request r = { .event = event() };
	uint32_t wrong = 0, came = 0, i, st;
	uint8_t data[2000];
	pthread_t t[2];

	g_mailbox = loopback(0);
	bind_to(h, &g_mailbox);
	for (i = 0; i < 2; i++)
		pthread_create(&t[i], NULL, mail_thread, &wrong);
	for (;;) {
		st = begin(h, &r, RECEIVE_FROM, data, sizeof(data));
		if (st == ST_PENDING && wait_for(r.event, 1000)) {
			cancel(h, &r);
			wait_for(r.event, 1000);
			break;
		}
		st = (uint32_t)r.io.status;
		for (i = 1; i < r.io.info; i++)
			wrong += data[i] != data[0];
		if (st || !r.io.info || r.address.family != 2 || r.address_length != 16)
			wrong++;
		came++;
	}
	for (i = 0; i < 2; i++)
		pthread_join(t[i], NULL);
	check(!wrong, "datagrams stay whole", wrong);
	check(came > 1000, "most of them came", came);
	shut(h);
	shut(r.event);
}

int main(void)
{
	struct sigaction sa = { .sa_handler = on_signal };

	setvbuf(stdout, NULL, _IONBF, 0);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}
	sigaction(SIGUSR1, &sa, NULL);
	test_threads();
	test_processes();
	test_ports();
	test_connects();
	test_visitors();
	test_transfer();
	test_cancel();
	test_close();
	test_polls();
	test_datagrams();
	printf("socket_waits: %u checks, %u failures\n", g_good + g_bad, g_bad);
	return g_bad != 0;
}
