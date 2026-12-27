// SPDX-License-Identifier: GPL-2.0-only
/*
 * What an ALPC port counts: completion packets, the port's number (AlpcBasicInformation) and the
 * number of each message, for messages, disconnects, closes and canceled requests; and the numbers
 * a sender gets back for its message.
 *
 * rpcrt4 frees a port's memory after as many completions as the number says, so the two must agree
 * at all times. Every expected line below was measured on Windows 11 x64. The races have no
 * expected order; they only check that the two agree in any case.
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o alpc_counts alpc_counts.c
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS             0x00000000U
#define STATUS_TIMEOUT             0x00000102U
#define STATUS_PENDING             0x00000103U
#define STATUS_MESSAGE_RETRIEVED   0x4000002EU
#define STATUS_UNSUCCESSFUL        0xC0000001U
#define STATUS_NOT_IMPLEMENTED     0xC0000002U
#define STATUS_LENGTH_MISMATCH     0xC0000004U
#define STATUS_INVALID_PARAMETER   0xC000000DU
#define STATUS_PORT_DISCONNECTED   0xC0000037U
#define STATUS_MESSAGE_NOT_FOUND   0xC0000109U
#define STATUS_PORT_REFUSED        0xC0000041U
#define STATUS_PORT_ALREADY_SET    0xC0000048U
#define STATUS_MESSAGE_LOST        0xC0000701U
#define STATUS_INVALID_MESSAGE     0xC0000702U
#define STATUS_REQUEST_CANCELED    0xC0000703U

#define RELEASE_MESSAGE 0x10000U
#define SYNC_REQUEST    0x20000U
#define ATTR_CONTEXT    0x20000000U
#define INFO_BASIC      0U
#define INFO_IOCP       2U
#define HEADER          40U
#define MANY            40 /* more than any fixed list */
#define MY_CONTEXT      0xABCULL
#define SERVER_CONTEXT  0x51ULL
#define UNTOUCHED       0x55555555U
#define PTR(p)          ((uint64_t)(uintptr_t)(p))

struct ustr {
	uint16_t length, room;
	uint32_t pad;
	uint64_t buffer;
};

struct oattr {
	uint32_t length, pad;
	uint64_t root, name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};

struct port_attributes {
	uint32_t flags, qos[3];
	uint64_t max_message, limits[5];
	uint32_t dup_types, reserved;
};

struct message {
	uint16_t data, total, type, offset;
	uint64_t pid, tid;
	uint32_t id, pad;
	uint64_t callback;
	uint32_t value[24];
};

struct context {
	uint64_t port, message;
	uint32_t number, id, callback, pad;
};

struct attributes {
	uint32_t allocated, valid;
	struct context context;
};

struct port {
	uint64_t h, queue;
};

static int g_fd = -1, g_pass, g_fail;
static struct port L, C, S;
static uint16_t wname[80];
static struct ustr name;
static const struct port_attributes plain = { .max_message = sizeof(struct message), .limits = { 0, 65536 } };

#define CHECK(cond, ...) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		printf("FAIL %d: ", __LINE__); \
		printf(__VA_ARGS__); \
		printf("\n"); \
	} \
} while (0)

static uint32_t call(const char *service, const uint64_t *args, size_t count)
{
	struct gb_service_lookup find;
	struct gb_service_call req;

	memset(&find, 0, sizeof(find));
	snprintf(find.name, sizeof(find.name), "%s", service);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &find) < 0)
		return 0xC0000002U;
	memset(&req, 0, sizeof(req));
	req.service = find.service;
	memcpy(req.args, args, count * sizeof(*args));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return 0xC0000001U;
	return (uint32_t)req.nt_status;
}

#define SVC(service, ...) ({ \
	const uint64_t a_[] = { __VA_ARGS__ }; \
	call(service, a_, sizeof(a_) / sizeof(a_[0])); \
})

static void close_handle(uint64_t *h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = *h };

	if (*h)
		ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
	*h = 0;
}

static uint32_t receive(uint64_t port, struct message *m, struct attributes *a)
{
	uint64_t size = sizeof(*m);
	int64_t now = 0;

	memset(m, 0, sizeof(*m));
	memset(a, 0, sizeof(*a));
	a->allocated = ATTR_CONTEXT;
	return SVC("NtAlpcSendWaitReceivePort", port, 0, 0, 0, PTR(m), PTR(&size), PTR(a), PTR(&now));
}

static uint32_t send_to(uint64_t port, uint32_t flags, const struct message *answer_to)
{
	struct attributes a = { ATTR_CONTEXT, ATTR_CONTEXT, { .message = MY_CONTEXT } };
	struct message m;

	memset(&m, 0, sizeof(m));
	if (answer_to)
		m = *answer_to;
	m.data = 4;
	m.total = HEADER + 4;
	m.type = 0;
	return SVC("NtAlpcSendWaitReceivePort", port, flags, PTR(&m), answer_to ? 0 : PTR(&a), 0, 0, 0, 0);
}

static int packets(struct port *p)
{
	uint64_t key, ctx, io[2];
	int64_t now = 0;
	int n = 0;

	while (p->queue && SVC("NtRemoveIoCompletion", p->queue, PTR(&key), PTR(&ctx), PTR(io), PTR(&now)) ==
	       STATUS_SUCCESS) {
		CHECK(io[1] == 0, "a port's packet carries no size, got %llu", (unsigned long long)io[1]);
		n++;
	}
	return n;
}

static void put(char *line, size_t room, const char *format, ...)
{
	size_t at = strlen(line);
	va_list ap;

	va_start(ap, format);
	vsnprintf(line + at, room - at, format, ap);
	va_end(ap);
}

static void put_number(char *line, size_t room, struct port *p)
{
	struct {
		uint32_t flags, number;
		uint64_t context;
	} basic = { 0, 9999, 0 };

	if (p->h)
		SVC("NtAlpcQueryInformation", p->h, INFO_BASIC, PTR(&basic), sizeof(basic), 0);
	if (p->h)
		put(line, room, "/%u", basic.number);
}

static void put_messages(char *line, size_t room, struct port *p)
{
	static const char *const kinds[16] = {
		[1] = "request", [2] = "reply", [3] = "datagram", [5] = "closed", [10] = "connect",
		[11] = "connected", [12] = "canceled",
	};
	struct attributes a;
	struct message m;
	uint32_t st;

	while (p->h && (st = receive(p->h, &m, &a)) != STATUS_UNSUCCESSFUL && st != STATUS_TIMEOUT) {
		if (st) {
			put(line, room, " %08x", st);
			return;
		}
		put(line, room, " %s", kinds[m.type & 15] ? kinds[m.type & 15] : "?");
		if (a.valid & ATTR_CONTEXT)
			put(line, room, "#%u", a.context.number);
		if ((m.type & 0xff) == 12)
			CHECK(!m.data && m.type == 12 &&
			      a.context.message == (p == &C && L.queue && a.context.number > 1 ? MY_CONTEXT : 0),
			      "a canceled message is empty and has the sender's context (type %#x, %u bytes, %#llx)",
			      m.type, m.data, (unsigned long long)a.context.message);
	}
}

/* "L<packets>/<number> <messages>, C..., S/<number>" */
static void expect(int line_no, const char *what, int drain, const char *expected)
{
	char line[1024] = "";

	put(line, sizeof(line), "L%d", packets(&L));
	put_number(line, sizeof(line), &L);
	if (drain)
		put_messages(line, sizeof(line), &L);
	if (C.h || C.queue) {
		put(line, sizeof(line), ", C%d", packets(&C));
		put_number(line, sizeof(line), &C);
		if (drain)
			put_messages(line, sizeof(line), &C);
	}
	if (S.h) {
		put(line, sizeof(line), ", S");
		put_number(line, sizeof(line), &S);
	}
	if (!strcmp(line, expected)) {
		g_pass++;
		return;
	}
	g_fail++;
	printf("FAIL %d: %s\n  is      %s\n  Windows %s\n", line_no, what, line, expected);
}

#define NOW(what, expected)    expect(__LINE__, what, 1, expected)
#define UNREAD(what, expected) expect(__LINE__, what, 0, expected)

static uint32_t give_queue(struct port *p)
{
	uint64_t link[2] = { 0x11, 0 };

	if (!p->queue)
		SVC("NtCreateIoCompletion", PTR(&p->queue), 0x1F0003, 0, 1);
	link[1] = p->queue;
	return SVC("NtAlpcSetInformation", p->h, INFO_IOCP, PTR(link), sizeof(link));
}

static uint32_t disconnect(struct port *p)
{
	return SVC("NtAlpcDisconnectPort", p->h, 0);
}

static void finish(void)
{
	close_handle(&C.h);
	close_handle(&S.h);
	close_handle(&L.h);
	close_handle(&C.queue);
	close_handle(&L.queue);
}

static void open_listener(void)
{
	static unsigned int serial;
	struct oattr oa = { .length = sizeof(oa), .name = PTR(&name) };
	char text[80];
	size_t i;

	snprintf(text, sizeof(text), "\\RPC Control\\gb_alpc_counts_%d_%u", (int)getpid(), ++serial);
	for (i = 0; text[i]; i++)
		wname[i] = (uint8_t)text[i];
	name.length = (uint16_t)(i * 2);
	name.room = name.length;
	name.buffer = PTR(wname);
	CHECK(!SVC("NtAlpcCreatePort", PTR(&L.h), PTR(&oa), PTR(&plain)), "create a listener");
	CHECK(!give_queue(&L), "give it a completion port");
}

static uint32_t connect_to(uint32_t flags)
{
	return SVC("NtAlpcConnectPort", PTR(&C.h), PTR(&name), 0, PTR(&plain), flags, 0, 0, 0, 0, 0, 0);
}

static uint32_t answer_connect(struct message *request, int accept)
{
	return SVC("NtAlpcAcceptConnectPort", PTR(&S.h), L.h, 0, 0, PTR(&plain), SERVER_CONTEXT, PTR(request), 0,
		   (uint64_t)accept);
}

/* A connected pair; the client has taken the connection reply. */
static void pair(void)
{
	struct attributes a;
	struct message m;

	open_listener();
	CHECK(!connect_to(0) && !receive(L.h, &m, &a) && !answer_connect(&m, 1) && !receive(C.h, &m, &a), "connect");
	packets(&L);
	CHECK(!give_queue(&C), "give the client a completion port");
}

static void *connect_and_wait(void *arg)
{
	*(uint32_t *)arg = connect_to(SYNC_REQUEST);
	return NULL;
}

static void wait_for_message(struct message *m, struct attributes *a)
{
	int i;

	for (i = 0; i < 200 && receive(L.h, m, a); i++)
		usleep(10000);
}

static void test_connecting(void)
{
	struct attributes a;
	struct message m;
	pthread_t thread;
	uint32_t st = 1;

	open_listener();
	NOW("a new listener", "L0/0");
	connect_to(0);
	give_queue(&C);
	UNREAD("a connection request", "L1/1, C0/0");
	receive(L.h, &m, &a);
	CHECK(a.context.number == 1, "it is number 1");
	answer_connect(&m, 1);
	NOW("accepted", "L0/1, C1/1 connected#1, S/0");
	finish();

	open_listener();
	pthread_create(&thread, NULL, connect_and_wait, &st);
	wait_for_message(&m, &a);
	answer_connect(&m, 1);
	pthread_join(thread, NULL);
	CHECK(!st, "a connect that waits: %08x", st);
	give_queue(&C);
	NOW("the reply counts, without a packet", "L1/1, C0/1, S/0");
	finish();

	open_listener();
	connect_to(0);
	receive(L.h, &m, &a);
	give_queue(&C);
	answer_connect(&m, 0);
	S.h = 0;
	NOW("refused", "L1/1, C1/1 c0000041");
	CHECK(!disconnect(&C), "a refused client can disconnect");
	NOW("  then", "L0/1, C0/1 c0000041");
	close_handle(&C.h);
	NOW("  and close", "L0/1, C0");
	finish();

	open_listener();
	connect_to(0);
	packets(&L);
	close_handle(&C.h);
	NOW("closed before the answer", "L0/1 canceled");
	finish();

	open_listener();
	connect_to(0);
	give_queue(&C);
	disconnect(&C);
	NOW("disconnected before the answer", "L1/1 canceled, C1/1 canceled#1");
	close_handle(&C.h);
	NOW("  then closed", "L0/1, C0");
	finish();

	open_listener();
	connect_to(0);
	give_queue(&C);
	close_handle(&L.h);
	NOW("the listener closes before the answer", "L1, C1/1 canceled#1");
	finish();
}

static void *call_server(void *arg)
{
	struct message s, r;
	uint64_t size = sizeof(r);

	memset(&s, 0, sizeof(s));
	s.data = 4;
	s.total = HEADER + 4;
	*(uint32_t *)arg = SVC("NtAlpcSendWaitReceivePort", C.h, SYNC_REQUEST, PTR(&s), 0, PTR(&r), PTR(&size), 0, 0);
	return NULL;
}

static uint32_t call_briefly(void)
{
	struct message s, r;
	uint64_t size = sizeof(r);
	int64_t soon = -1000000;

	memset(&s, 0, sizeof(s));
	s.data = 4;
	s.total = HEADER + 4;
	return SVC("NtAlpcSendWaitReceivePort", C.h, SYNC_REQUEST, PTR(&s), 0, PTR(&r), PTR(&size), 0, PTR(&soon));
}

static void test_messages(void)
{
	char many[1024];
	struct attributes a;
	struct message m;
	pthread_t thread;
	uint32_t st = 1;
	int i;

	pair();
	UNREAD("connected", "L0/1, C0/1, S/0");
	send_to(C.h, RELEASE_MESSAGE, NULL);
	UNREAD("a datagram counts at the server's end", "L1/1, C0/1, S/1");
	NOW("  received", "L0/1 datagram#1, C0/1, S/1");
	for (i = 0; i < MANY; i++)
		send_to(C.h, RELEASE_MESSAGE, NULL);
	snprintf(many, sizeof(many), "L%d/1", MANY);
	for (i = 0; i < MANY; i++)
		put(many, sizeof(many), " datagram#%d", i + 2);
	put(many, sizeof(many), ", C0/1, S/%d", MANY + 1);
	NOW("one packet for each of many", many);

	send_to(C.h, 0, NULL);
	receive(L.h, &m, &a);
	CHECK(a.context.number == MANY + 2 && a.context.port == SERVER_CONTEXT, "a request goes on counting");
	CHECK(!send_to(S.h, RELEASE_MESSAGE, &m), "answer it");
	packets(&L);
	CHECK(packets(&C) == 1 && !receive(C.h, &m, &a) && a.context.number == 2 && a.context.message == MY_CONTEXT &&
	      a.context.port == C.h, "the answer has the request's context and the client's handle");

	pthread_create(&thread, NULL, call_server, &st);
	wait_for_message(&m, &a);
	CHECK(!send_to(S.h, RELEASE_MESSAGE, &m), "answer a call that waits");
	pthread_join(thread, NULL);
	CHECK(!st, "the call returns: %08x", st);
	snprintf(many, sizeof(many), "L1/1, C0/3, S/%d", MANY + 3);
	NOW("that answer counts, without a packet", many);
	finish();
}

static void test_endings(void)
{
	struct attributes a;
	struct message m;
	int i;

	pair();
	CHECK(!disconnect(&C), "the client disconnects");
	NOW("nobody is told", "L0/1, C0/1, S/0");
	CHECK(disconnect(&C) == STATUS_PORT_DISCONNECTED, "a second time fails");
	CHECK(SVC("NtAlpcDisconnectPort", C.h, 2) == STATUS_INVALID_PARAMETER, "unknown flags");
	close_handle(&C.h);
	NOW("the server learns it from the close", "L1/1 closed#1, C0, S/1");
	finish();

	pair();
	close_handle(&C.h);
	NOW("the client only closes", "L1/1 closed#1, C0, S/1");
	finish();

	pair();
	disconnect(&S);
	NOW("the server disconnects", "L0/1, C0/1, S/0");
	CHECK(send_to(C.h, RELEASE_MESSAGE, NULL) == STATUS_PORT_DISCONNECTED, "the client cannot send any more");
	close_handle(&S.h);
	close_handle(&C.h);
	NOW("nobody is left to tell about the client", "L0/1, C0");
	finish();

	pair();
	close_handle(&S.h);
	NOW("the server only closes", "L0/1, C0/1");
	finish();

	pair();
	disconnect(&L);
	NOW("the listener disconnects", "L0/1, C0/1, S/0");
	CHECK(send_to(C.h, RELEASE_MESSAGE, NULL) == STATUS_PORT_DISCONNECTED, "that ends its connections");
	finish();

	pair();
	for (i = 0; i < MANY; i++)
		send_to(C.h, RELEASE_MESSAGE, NULL);
	close_handle(&L.h);
	CHECK(packets(&L) == MANY, "packets of a closed listener are still delivered");
	finish();

	pair();
	for (i = 0; i < 3; i++) {
		send_to(C.h, 0, NULL);
		receive(L.h, &m, &a);
		send_to(S.h, RELEASE_MESSAGE, &m);
	}
	packets(&L);
	disconnect(&C);
	NOW("answers that wait survive the disconnect", "L0/1, C3/4 reply#2 reply#3 reply#4, S/3");
	close_handle(&C.h);
	NOW("  then the close", "L1/1 closed#4, C0, S/4");
	finish();
}

static void request(int received, struct message *m, struct attributes *a)
{
	pair();
	send_to(C.h, 0, NULL);
	if (received)
		receive(L.h, m, a);
	packets(&L);
}

/* The sender cancels by disconnecting, the receiver only by closing. */
static void test_open_requests(void)
{
	struct attributes a;
	struct message m;

	request(0, &m, &a);
	disconnect(&C);
	NOW("not received, the client disconnects", "L0/1 canceled#1, C1/2 canceled#2, S/1");
	close_handle(&C.h);
	NOW("  and closes", "L1/1 closed#2, C0, S/2");
	finish();

	request(1, &m, &a);
	disconnect(&C);
	NOW("received, the client disconnects", "L0/1, C1/2 canceled#2, S/1");
	CHECK(send_to(S.h, RELEASE_MESSAGE, &m) == STATUS_REQUEST_CANCELED, "the answer comes too late");
	close_handle(&C.h);
	NOW("  and closes", "L1/1 closed#2, C0, S/2");
	finish();

	request(0, &m, &a);
	close_handle(&C.h);
	NOW("not received, the client closes", "L1/1 canceled#1 closed#2, C1, S/2");
	finish();

	request(0, &m, &a);
	disconnect(&S);
	NOW("not received, the server disconnects", "L0/1 request#1, C0/1, S/1");
	close_handle(&C.h);
	NOW("  the client closes", "L0/1, C1, S/1");
	finish();

	request(0, &m, &a);
	disconnect(&L);
	NOW("not received, the listener disconnects", "L0/1 request#1, C0/1, S/1");
	finish();

	request(1, &m, &a);
	disconnect(&L);
	NOW("received, the listener disconnects", "L0/1, C0/1, S/1");
	close_handle(&C.h);
	NOW("  the client closes", "L0/1, C1, S/1");
	finish();

	request(0, &m, &a);
	close_handle(&S.h);
	NOW("not received, the server closes", "L0/1, C1/2 canceled#2");
	finish();

	request(1, &m, &a);
	close_handle(&L.h);
	NOW("received, the listener closes", "L0, C1/2 canceled#2, S/1");
	finish();
}

static uint32_t cancel(uint64_t port, struct context context)
{
	return SVC("NtAlpcCancelMessage", port, 0, PTR(&context));
}

static void test_cancel(void)
{
	struct attributes a;
	struct message m;
	pthread_t thread;
	uint32_t st = 0;

	request(1, &m, &a);
	CHECK(cancel(S.h, a.context) == STATUS_PENDING, "the server cancels a request");
	CHECK(cancel(S.h, a.context) == STATUS_REQUEST_CANCELED, "it can do so once");
	CHECK(send_to(S.h, RELEASE_MESSAGE, &m) == STATUS_REQUEST_CANCELED, "and not answer it any more");
	NOW("the client gets a message", "L0/1, C1/2 canceled#2, S/1");
	a.context.id += 0x1000;
	CHECK(cancel(S.h, a.context) == STATUS_INVALID_MESSAGE, "an unknown message");
	finish();

	request(1, &m, &a);
	CHECK(cancel(L.h, a.context) == STATUS_PENDING, "the listener can cancel it too");
	NOW("  then", "L0/1, C1/2 canceled#2, S/1");
	finish();

	request(1, &m, &a);
	CHECK(cancel(C.h, a.context) == STATUS_MESSAGE_RETRIEVED, "the client cancels its own");
	NOW("  and needs no message", "L0/1, C0/1, S/1");
	finish();

	pair();
	pthread_create(&thread, NULL, call_server, &st);
	wait_for_message(&m, &a);
	cancel(S.h, a.context);
	pthread_join(thread, NULL);
	CHECK(st == STATUS_MESSAGE_LOST, "a canceled call ends: %08x", st);
	NOW("  without a message", "L1/1, C0/1, S/1");
	finish();

	pair();
	pthread_create(&thread, NULL, call_server, &st);
	wait_for_message(&m, &a);
	close_handle(&S.h);
	pthread_join(thread, NULL);
	CHECK(st == STATUS_MESSAGE_LOST, "the server closes during a call: %08x", st);
	finish();

	pair();
	CHECK(call_briefly() == STATUS_TIMEOUT, "a call gives up");
	NOW("before it was received", "L1/1 canceled#1, C0/1, S/1");
	finish();
}

/*
 * Two threads at one connection. Whatever a port gets, it gets before its disconnect returns or never:
 * rpcrt4 reads the number then, and frees the port's memory after that many packets.
 */
#define RACES 3000

enum side { CLIENT, SERVER };

struct race {
	const char *what;
	enum side leaves;       /* this end disconnects and reads its number */
	int request;            /* the client has sent one and the server has received it */
	void (*other)(void);    /* what the other thread does meanwhile */
};

static struct message race_message;
static struct context race_context;
static uint32_t race_start, race_ready;

static uint32_t number_of(uint64_t port)
{
	uint32_t basic[4] = { 0 };

	SVC("NtAlpcQueryInformation", port, INFO_BASIC, PTR(basic), sizeof(basic), 0);
	return basic[1];
}

static void server_closes(void)
{
	close_handle(&S.h);
}

static void server_answers(void)
{
	send_to(S.h, RELEASE_MESSAGE, &race_message);
}

static void server_cancels(void)
{
	cancel(S.h, race_context);
}

static void client_closes(void)
{
	close_handle(&C.h);
}

static void client_sends(void)
{
	send_to(C.h, RELEASE_MESSAGE, NULL);
}

static void client_takes_queue(void)
{
	give_queue(&C);
}

/* Both threads start within some nanoseconds, by turns the one and the other a little later. */
static void meet(unsigned int late)
{
	__atomic_add_fetch(&race_ready, 1, __ATOMIC_ACQ_REL);
	while (!__atomic_load_n(&race_start, __ATOMIC_ACQUIRE))
		;
	while (late--)
		__asm__ volatile("pause");
}

struct racer {
	void (*what)(void);
	unsigned int late;
};

static void *race_other(void *arg)
{
	const struct racer *r = arg;

	meet(r->late);
	r->what();
	return NULL;
}

static void start_race(pthread_t *thread, struct racer *r)
{
	__atomic_store_n(&race_ready, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&race_start, 0, __ATOMIC_RELEASE);
	pthread_create(thread, NULL, race_other, r);
	while (!__atomic_load_n(&race_ready, __ATOMIC_ACQUIRE))
		;
	__atomic_store_n(&race_start, 1, __ATOMIC_RELEASE);
}

static void test_races(void)
{
	static const struct race races[] = {
		{ "the server closes while the client disconnects", CLIENT, 1, server_closes },
		{ "the server answers while the client disconnects", CLIENT, 1, server_answers },
		{ "the server cancels while the client disconnects", CLIENT, 1, server_cancels },
		{ "the client closes while the server disconnects", SERVER, 1, client_closes },
		{ "the client sends while the server disconnects", SERVER, 0, client_sends },
	};
	struct attributes a;
	struct message m;
	pthread_t thread;
	size_t i;
	int n;

	for (i = 0; i < sizeof(races) / sizeof(races[0]); i++) {
		const struct race *r = &races[i];
		int late = 0, lost = 0;

		for (n = 0; n < RACES; n++) {
			struct racer other = { r->other, n & 64 ? n & 63 : 0 };
			struct port *leaver = r->leaves == CLIENT ? &C : &S;
			uint32_t then, now;
			unsigned int wait = n & 64 ? 0 : n & 63;
			int got;

			pair();
			if (r->request) {
				send_to(C.h, 0, NULL);
				receive(L.h, &race_message, &a);
				race_context = a.context;
			}
			start_race(&thread, &other);
			while (wait--)
				__asm__ volatile("pause");
			disconnect(leaver);
			then = number_of(leaver->h);
			pthread_join(thread, NULL);
			now = number_of(leaver->h);
			late += now != then;
			if (r->leaves == CLIENT) {
				got = packets(&C);
				lost += got + 1 != (int)then; /* the connection's answer came before the queue */
			}
			finish();
		}
		CHECK(!late && !lost, "%s: %d times counted later, %d times another number of packets, of %d",
		      r->what, late, lost, RACES);
	}

	for (n = i = 0; n < RACES; n++) {
		struct racer other = { client_takes_queue, n & 63 };

		open_listener();
		connect_to(0);
		receive(L.h, &m, &a);
		start_race(&thread, &other);
		answer_connect(&m, 0);
		S.h = 0;
		pthread_join(thread, NULL);
		i += packets(&C) != 1 || number_of(C.h) != 1;
		finish();
	}
	CHECK(!i, "refused while the client gives its port a queue: %zu times not one packet, of %d", i, RACES);
}

static uint32_t poll_port(uint64_t port)
{
	int64_t now = 0;

	return SVC("NtWaitForSingleObject", port, 0, PTR(&now));
}

/* A waitable port counts signals, but none for messages that come with a completion packet. */
static void test_signals(void)
{
	const struct port_attributes waitable = { .flags = 0x40000, .max_message = sizeof(struct message) };
	struct attributes a;
	struct message m;
	uint64_t port = 0;

	CHECK(!SVC("NtAlpcCreatePort", PTR(&port), 0, PTR(&waitable)) && poll_port(port) == STATUS_TIMEOUT,
	      "a new waitable port");
	send_to(port, RELEASE_MESSAGE, NULL);
	CHECK(!receive(port, &m, &a) && !poll_port(port) && poll_port(port) == STATUS_TIMEOUT,
	      "one signal for one message, also after its receive");
	L.h = port;
	CHECK(!give_queue(&L), "give it a completion port");
	send_to(port, RELEASE_MESSAGE, NULL);
	CHECK(poll_port(port) == STATUS_TIMEOUT && packets(&L) == 1, "now there is a packet instead");
	finish();
}

static void test_association(void)
{
	uint64_t link[2] = { 0, 0 };
	int i;

	pair();
	CHECK(give_queue(&C) == STATUS_PORT_ALREADY_SET, "a port takes one completion port");
	CHECK(SVC("NtAlpcSetInformation", S.h, INFO_IOCP, PTR(link), sizeof(link)) == STATUS_INVALID_PARAMETER,
	      "and none is no choice");
	CHECK(!give_queue(&S), "the server's end takes one as well");
	send_to(C.h, RELEASE_MESSAGE, NULL);
	CHECK(packets(&L) == 1 && packets(&S) == 0, "but its messages stay with the listener");
	close_handle(&S.queue);
	finish();

	open_listener();
	close_handle(&L.h);
	close_handle(&L.queue);
	open_listener();
	for (i = 0; i < MANY; i++) {
		connect_to(0);
		close_handle(&C.h);
	}
	CHECK(packets(&L) == MANY, "one packet for each connection request");
	finish();
}

/* What NtAlpcSetInformation says to each class. A class it does not serve must never succeed. */
static void test_classes(void)
{
	enum { SIZES = 8, TOO_LONG = SIZES - 1, CLASSES = 15 };
	static const uint32_t sizes[SIZES] = { 0, 4, 8, 16, 24, 32, 72, 80 };
	struct port_attributes attributes = { 0 };
	struct {
		uint64_t buffer;
		uint32_t size, threads, attributes, pad;
	} list = { 0x10000, 0x40000, 2, 0xAA000000U, 0 };
	uint64_t zero[16] = { 0 }, port = 0;
	uint32_t class, st, i, bit;

	CHECK(!SVC("NtAlpcCreatePort", PTR(&port), 0, PTR(&plain)), "a port");
	for (class = 0; class < CLASSES; class++) {
		for (i = 0; i < SIZES; i++) {
			uint32_t wanted = STATUS_INVALID_PARAMETER;

			if (i == TOO_LONG || (class == 1 && sizes[i] != 72) || (class == 2 && sizes[i] != 16))
				wanted = STATUS_LENGTH_MISMATCH;
			else if (class == 1 || (class == 5 && sizes[i] == 16) || (class == 7 && !sizes[i]))
				wanted = STATUS_SUCCESS;
			st = SVC("NtAlpcSetInformation", port, class, PTR(zero), sizes[i]);
			CHECK(st == wanted, "class %u, %u bytes: %08x", class, sizes[i], st);
		}
		st = SVC("NtAlpcSetInformation", port, class, 0, 0);
		CHECK(st == (class == 7 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER), "class %u, nothing: %08x", class, st);
	}
	CHECK(SVC("NtAlpcSetInformation", 0, 1, PTR(&attributes), 72) == STATUS_INVALID_PARAMETER, "no port");
	for (bit = 0; bit < 32; bit++) {
		uint32_t basic[4] = { 0 };

		attributes.flags = 1U << bit;
		st = SVC("NtAlpcSetInformation", port, 1, PTR(&attributes), 72);
		SVC("NtAlpcQueryInformation", port, INFO_BASIC, PTR(basic), sizeof(basic), 0);
		CHECK(st == (bit >= 16 && bit < 26 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER) &&
		      basic[0] == (bit == 17 ? attributes.flags : 0), "flag %u: %08x, %08x", bit, st, basic[0]);
	}
	list.size = 0x3000;
	CHECK(SVC("NtAlpcSetInformation", port, 6, PTR(&list), 24) == STATUS_INVALID_PARAMETER, "a list too small");
	list.size = 0x40000;
	list.threads = 0;
	CHECK(SVC("NtAlpcSetInformation", port, 6, PTR(&list), 24) == STATUS_INVALID_PARAMETER, "a list for nobody");
	list.threads = 2;
	/* Windows registers this one. We have no completion lists, and rpcrt4 has to know. */
	CHECK(SVC("NtAlpcSetInformation", port, 6, PTR(&list), 24) == STATUS_NOT_IMPLEMENTED, "a completion list");
	close_handle(&port);
}

/* One message; the sender's context attribute as the kernel left it. */
static uint32_t send_known(uint64_t port, uint32_t flags, uint32_t valid, struct attributes *a)
{
	struct message m, before;
	uint32_t st;

	memset(&m, 0, sizeof(m));
	m.data = 4;
	m.total = HEADER + 4;
	m.callback = 0x4242;
	before = m;
	*a = (struct attributes){ ATTR_CONTEXT, valid, { 1, MY_CONTEXT, UNTOUCHED, 0, 0x4141, 0 } };
	st = SVC("NtAlpcSendWaitReceivePort", port, flags, PTR(&m), PTR(a), 0, 0, 0, 0);
	CHECK(!memcmp(&m, &before, sizeof(m)), "the header stays as it was sent");
	return st;
}

static struct attributes waiting;

static void *call_known(void *arg)
{
	struct message s, r;
	uint64_t size = sizeof(r);

	memset(&s, 0, sizeof(s));
	s.data = 4;
	s.total = HEADER + 4;
	*(uint32_t *)arg = SVC("NtAlpcSendWaitReceivePort", C.h, SYNC_REQUEST, PTR(&s), PTR(&waiting), PTR(&r),
			       PTR(&size), 0, 0);
	return NULL;
}

static void wait_for_number(void)
{
	int i;

	for (i = 0; i < 200 && !__atomic_load_n(&waiting.context.id, __ATOMIC_ACQUIRE); i++)
		usleep(10000);
	CHECK(waiting.context.id && waiting.context.callback && !waiting.context.number &&
	      waiting.context.port == C.h && waiting.context.message == MY_CONTEXT,
	      "a call that waits has its numbers");
}

/* rpcrt4 cancels a call with the numbers the kernel left in the attribute it sent. */
static void test_numbers(void)
{
	static const uint32_t kinds[] = { 0, RELEASE_MESSAGE, 0x400000, 0x800000, 0xC00000 };
	struct attributes sent, got, answer;
	uint32_t last = 0, st = 1;
	struct message m;
	pthread_t thread;
	size_t i;

	pair();
	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		CHECK(!send_known(C.h, kinds[i], ATTR_CONTEXT, &sent), "send with flags %#x", kinds[i]);
		CHECK(!receive(L.h, &m, &got), "receive it");
		CHECK(sent.context.id && sent.context.id == m.id && sent.context.id == got.context.id,
		      "the sender knows the message's number (flags %#x: %u, %u)", kinds[i], sent.context.id, m.id);
		CHECK(sent.context.callback && sent.context.callback == m.callback &&
		      sent.context.callback == got.context.callback, "and its callback number (%u, %llu)",
		      sent.context.callback, (unsigned long long)m.callback);
		CHECK(sent.context.callback != last && sent.context.callback != 0x4141 &&
		      sent.context.callback != 0x4242, "which is the kernel's own");
		CHECK(sent.context.port == C.h && sent.context.message == MY_CONTEXT && !sent.context.number,
		      "with the port's context, its own one and no place in a queue");
		last = sent.context.callback;
	}
	send_known(C.h, 0, 0, &sent);
	CHECK(!sent.context.id && sent.context.number == UNTOUCHED && sent.context.port == 1,
	      "an attribute that is not valid stays as it is");
	receive(L.h, &m, &got);

	/* rpcrt4 ends its program when a cancel that comes too late is answered in any other way. */
	send_known(C.h, 0, ATTR_CONTEXT, &sent);
	receive(L.h, &m, &got);
	CHECK(!send_to(L.h, RELEASE_MESSAGE, &m) && cancel(C.h, sent.context) == STATUS_INVALID_MESSAGE,
	      "cancel what is answered already");
	receive(C.h, &m, &got);
	CHECK(cancel(C.h, sent.context) == STATUS_INVALID_MESSAGE, "and read");
	send_known(C.h, 0, ATTR_CONTEXT, &sent);
	sent.context.callback++;
	CHECK(cancel(C.h, sent.context) == STATUS_INVALID_MESSAGE, "with another callback number");
	sent.context.callback--;
	sent.context.id += 0x1000;
	CHECK(cancel(C.h, sent.context) == STATUS_INVALID_MESSAGE, "with an unknown number");
	sent.context.id = 0;
	CHECK(cancel(C.h, sent.context) == STATUS_MESSAGE_NOT_FOUND, "with none");
	receive(L.h, &m, &got);

	send_known(C.h, 0, ATTR_CONTEXT, &sent);
	CHECK(!SVC("NtAlpcCancelMessage", C.h, 0, PTR(&sent.context)), "cancel what nobody received");
	CHECK(SVC("NtAlpcCancelMessage", C.h, 0, PTR(&sent.context)) != 0, "only once");
	CHECK(!receive(L.h, &m, &got) && m.type == 12 && m.id == sent.context.id &&
	      got.context.callback == sent.context.callback, "the server gets the canceled message's numbers");

	send_known(C.h, 0, ATTR_CONTEXT, &sent);
	receive(L.h, &m, &got);
	CHECK(SVC("NtAlpcCancelMessage", C.h, 0, PTR(&sent.context)) == STATUS_MESSAGE_RETRIEVED,
	      "cancel what the server has");
	CHECK(send_to(L.h, RELEASE_MESSAGE, &m) == STATUS_REQUEST_CANCELED, "its answer is refused");
	finish();

	pair();
	memset(&waiting, 0, sizeof(waiting));
	waiting = (struct attributes){ ATTR_CONTEXT, ATTR_CONTEXT, { .message = MY_CONTEXT, .number = UNTOUCHED } };
	pthread_create(&thread, NULL, call_known, &st);
	wait_for_number();
	wait_for_message(&m, &got);
	CHECK(m.id == waiting.context.id, "the call's number");
	m.data = 4;
	m.total = HEADER + 4;
	answer = (struct attributes){ ATTR_CONTEXT, ATTR_CONTEXT, { 0x89, 0x88, UNTOUCHED, 0, 0, 0 } };
	CHECK(!SVC("NtAlpcSendWaitReceivePort", L.h, RELEASE_MESSAGE, PTR(&m), PTR(&answer), 0, 0, 0, 0), "answer it");
	pthread_join(thread, NULL);
	CHECK(!st, "the call returns: %08x", st);
	CHECK(answer.context.id == waiting.context.id && answer.context.callback && !answer.context.number &&
	      !answer.context.port && answer.context.message == 0x88,
	      "who answers gets the numbers and the context of the port it used (%#llx)",
	      (unsigned long long)answer.context.port);

	waiting = (struct attributes){ ATTR_CONTEXT, ATTR_CONTEXT, { .message = MY_CONTEXT, .number = UNTOUCHED } };
	pthread_create(&thread, NULL, call_known, &st);
	wait_for_number();
	CHECK(!SVC("NtAlpcCancelMessage", C.h, 0, PTR(&waiting.context)), "cancel a call from another thread");
	pthread_join(thread, NULL);
	CHECK(st == STATUS_MESSAGE_LOST, "it returns at once: %08x", st);

	receive(L.h, &m, &got);
	waiting = (struct attributes){ ATTR_CONTEXT, ATTR_CONTEXT, { .message = MY_CONTEXT, .number = UNTOUCHED } };
	pthread_create(&thread, NULL, call_known, &st);
	wait_for_number();
	wait_for_message(&m, &got);
	CHECK(SVC("NtAlpcCancelMessage", C.h, 0, PTR(&waiting.context)) == STATUS_MESSAGE_RETRIEVED,
	      "also when the server has it");
	pthread_join(thread, NULL);
	CHECK(st == STATUS_MESSAGE_LOST, "it returns at once as well: %08x", st);
	finish();
}

int main(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}
	test_connecting();
	test_messages();
	test_endings();
	test_open_requests();
	test_cancel();
	test_races();
	test_numbers();
	test_association();
	test_classes();
	test_signals();
	close(g_fd);
	printf("alpc_counts: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
