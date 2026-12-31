/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * How long the memory stays that a program shares over a port. csrss.exe depends on it: every program gives it a view when
 * it connects, and csrss.exe takes that away by itself, some time after it has closed its end of the connection. If the
 * view goes earlier, the next program gets the same address, and csrss.exe takes away the wrong one. Windows 11 prints
 * the expected file.
 */
#include "../common/nt_compare.h"

#ifdef _WIN32
#define PORT_NAME u"\\RPC Control\\gb_port_views"
typedef HANDLE thread_t;

static void settle(void)
{
	Sleep(30);
}

static int is_there(uint64_t base)
{
	MEMORY_BASIC_INFORMATION info;

	return base && VirtualQuery((void *)(uintptr_t)base, &info, sizeof(info)) && info.State == MEM_COMMIT && info.Type == MEM_MAPPED;
}
#else
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#define PORT_NAME u"\\gb_port_views"
typedef pthread_t thread_t;

static void settle(void)
{
	usleep(30000);
}

static int is_there(uint64_t base)
{
	unsigned char in_memory;

	return base && !mincore((void *)(uintptr_t)base, 1, &in_memory);
}
#endif

struct message {
	uint16_t data, total, type, info;
	uint64_t process, thread;
	uint32_t id, pad;
	uint64_t callback;
	char text[128];
};

struct view {
	uint32_t flags, pad;
	uint64_t section, base, size;
};

/* What a receiver asks for besides the message */
struct attributes {
	uint32_t wanted, valid;
	struct view view;
};

struct port_view {
	uint32_t length, pad;
	uint64_t section;
	uint32_t offset, pad2;
	uint64_t size, base, remote;
};

struct quality {
	uint32_t length, level;
	uint8_t tracking, effective;
};

struct port_attributes {
	uint32_t flags;
	struct quality quality;
	uint64_t most, bandwidth, pool, section, view, total;
	uint32_t types, pad;
};

#define HEADER        0x28U
#define VIEW          0x40000000U
#define RELEASE       0x00010000U
#define VIEW_SIZE     0x10000U
#define NOTHING_LEFT  0xffffffffffffffffULL

static struct nt_text g_name = { .length = sizeof(PORT_NAME) - 2, .room = sizeof(PORT_NAME) - 2, .text = 0 };

static const char *yes(uint64_t base)
{
	return is_there(base) ? "there" : "gone";
}

/* ---- The client connects in a thread of its own, everything else happens in the first thread. ---- */

struct client {
	int old; /* with a view, as programs connect to csrss.exe */
	uint32_t status;
	uint64_t port, section;
	struct port_view view;
};

static void run_client(struct client *c)
{
	struct quality q = { .length = 12, .level = 2, .tracking = 1, .effective = 1 };
	struct message m = { .total = HEADER };
	uint64_t size = VIEW_SIZE;

	if (!c->old) {
		struct port_attributes how = { .most = 160, .pool = NOTHING_LEFT, .section = NOTHING_LEFT, .view = NOTHING_LEFT,
					       .total = NOTHING_LEFT };

		size = sizeof(m);
		c->status = CALL("NtAlpcConnectPort", PTR(&c->port), PTR(&g_name), 0, PTR(&how), 0x20000, 0, PTR(&m), PTR(&size));
		return;
	}
	c->status = CALL("NtCreateSection", PTR(&c->section), 0xF001F, 0, PTR(&size), 4, 0x8000000, 0);
	if (c->status)
		return;
	c->view = (struct port_view){ .length = sizeof(c->view), .section = c->section, .size = VIEW_SIZE };
	c->status = CALL("NtConnectPort", PTR(&c->port), PTR(&g_name), PTR(&q), PTR(&c->view), 0, 0, 0, 0);
	CALL("NtClose", c->section);
}

#ifdef _WIN32
static DWORD WINAPI client_main(void *c)
{
	run_client(c);
	return 0;
}

static thread_t start_client(struct client *c)
{
	return CreateThread(NULL, 0, client_main, c, 0, NULL);
}

static void end_client(thread_t t)
{
	WaitForSingleObject(t, 5000);
	CloseHandle(t);
}
#else
static void *client_main(void *c)
{
	run_client(c);
	return NULL;
}

static thread_t start_client(struct client *c)
{
	pthread_t t;

	pthread_create(&t, NULL, client_main, c);
	return t;
}

static void end_client(thread_t t)
{
	pthread_join(t, NULL);
}
#endif

/* ---- The server ---- */

static uint64_t listen_here(void)
{
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&g_name), .flags = 0x40 };
	struct port_attributes how = { .most = 160, .pool = NOTHING_LEFT, .section = NOTHING_LEFT, .view = NOTHING_LEFT,
				       .total = NOTHING_LEFT };
	uint64_t port = 0;
	uint32_t st = CALL("NtAlpcCreatePort", PTR(&port), PTR(&oa), PTR(&how));

	if (st)
		say("a port: %08x", st);
	return port;
}

static uint64_t receive_with(uint32_t wanted, uint64_t port, struct message *m, const char *what)
{
	struct attributes a = { .wanted = wanted };
	int64_t limit = -20000000; /* 2 s: nobody waits for ever when something is wrong */
	uint64_t size = sizeof(*m);
	uint32_t st;

	memset(m, 0, sizeof(*m));
	st = CALL("NtAlpcSendWaitReceivePort", port, 0, 0, 0, PTR(m), PTR(&size), PTR(&a), PTR(&limit));
	say("%s: %08x type %x, view %s, size %llx, section %s", what, st, st ? 0 : m->type, a.valid & VIEW ? "yes" : "no",
	    a.valid & VIEW ? (unsigned long long)a.view.size : 0ULL, a.valid & VIEW && a.view.section ? "yes" : "no");
	return a.valid & VIEW ? a.view.base : 0;
}

static uint64_t receive(uint64_t port, struct message *m, const char *what)
{
	return receive_with(VIEW, port, m, what);
}

static uint32_t answer_request(uint64_t *own, uint64_t port, struct message *m, int yes_or_no)
{
	m->data = 0;
	m->total = HEADER;
	return CALL("NtAlpcAcceptConnectPort", PTR(own), port, 0, 0, 0, 0x1234, PTR(m), 0, (uint64_t)yes_or_no);
}

struct connection {
	uint64_t port, own, view;
	struct client client;
};

/* A client is connected, the server has a view of its memory. */
static void make_connection(struct connection *c)
{
	struct message m;
	thread_t t;

	*c = (struct connection){ .client.old = 1 };
	c->port = listen_here();
	t = start_client(&c->client);
	c->view = receive(c->port, &m, "a client connects");
	say("accept: %08x", answer_request(&c->own, c->port, &m, 1));
	end_client(t);
	say("client: %08x, its view is %s, it knows the other address: %s", c->client.status, yes(c->client.view.base),
	    c->client.view.remote == c->view ? "yes" : "no");
	say("the server's view is %s", yes(c->view));
}

/* What a call did to the view. The compiler may evaluate arguments in any order, so the call comes first. */
static void then(const char *what, uint32_t st, uint64_t view)
{
	say("%s: %08x, the view is %s", what, st, yes(view));
}

static uint32_t close_end(uint64_t handle)
{
	const uint32_t st = CALL("NtClose", handle);

	settle();
	return st;
}

static void take_away(const char *whose, uint64_t port, uint64_t view)
{
	const uint32_t st = CALL("NtAlpcDeleteSectionView", port, 0, view);

	say("take it away by the %s port: %08x, now it is %s", whose, st, yes(view));
}

static void closed_first_by_server(void)
{
	struct connection c;

	say("-- The server closes its end, then takes the view away, as csrss.exe does");
	make_connection(&c);
	then("close the server's end", close_end(c.own), c.view);
	take_away("listening", c.port, c.view);
	take_away("listening", c.port, c.view);
	then("the client's view", 0, c.client.view.base);
	then("close the client's end, its view", close_end(c.client.port), c.client.view.base);
	close_end(c.port);
}

static void closed_first_by_client(void)
{
	struct connection c;
	struct message m;

	say("-- The client goes first");
	make_connection(&c);
	then("close the client's end, the server's view", close_end(c.client.port), c.view);
	then("the client's view", 0, c.client.view.base);
	receive(c.port, &m, "the server hears of it");
	then("close the server's end", close_end(c.own), c.view);
	take_away("listening", c.port, c.view);
	close_end(c.port);
}

static void taken_by_its_own_port(void)
{
	struct connection c;

	say("-- The view is taken away while the connection is there");
	make_connection(&c);
	take_away("connection's", c.own, c.view);
	take_away("listening", c.port, c.view);
	then("the client's view", 0, c.client.view.base);
	take_away("client's", c.client.port, c.client.view.base);
	close_end(c.own);
	close_end(c.client.port);
	close_end(c.port);
}

static void disconnected(void)
{
	struct connection c;

	say("-- Both ends disconnect before they close");
	make_connection(&c);
	then("disconnect the client, its view", CALL("NtAlpcDisconnectPort", c.client.port, 0), c.client.view.base);
	settle();
	then("a little later", 0, c.client.view.base);
	take_away("client's", c.client.port, c.client.view.base);
	then("disconnect the server's end, its view", CALL("NtAlpcDisconnectPort", c.own, 0), c.view);
	then("disconnect the port", CALL("NtAlpcDisconnectPort", c.port, 0), c.view);
	settle();
	then("a little later", 0, c.view);
	take_away("listening", c.port, c.view);
	close_end(c.own);
	close_end(c.client.port);
	close_end(c.port);
}

/* All three ends in every order, and nobody takes the view away */
static void everything_closed(void)
{
	static const char *const ends[] = { "the port", "the server's end", "the client's end" };
	static const uint8_t orders[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
	int i, j;

	for (i = 0; i < 6; i++) {
		struct connection c;

		say("-- Nobody takes the view away, order %d", i + 1);
		make_connection(&c);
		for (j = 0; j < 3; j++) {
			const int end = orders[i][j];
			const uint32_t st = close_end(end == 0 ? c.port : end == 1 ? c.own : c.client.port);

			say("close %s: %08x, the server's view is %s, the client's is %s", ends[end], st, yes(c.view),
			    yes(c.client.view.base));
		}
	}
}

/* @first: the server takes the view away before it answers */
static void answered(int first, int yes_or_no)
{
	struct client client = { .old = 1 };
	uint64_t port = listen_here(), own = 0, view;
	struct message m;
	thread_t t;

	say("-- The server %s%s", first ? "takes the view away and " : "", yes_or_no ? "accepts" : "refuses");
	t = start_client(&client);
	view = receive(port, &m, "a client connects");
	if (first)
		take_away("listening", port, view);
	then("answer", answer_request(&own, port, &m, yes_or_no), view);
	end_client(t);
	say("client: %08x, its view is %s, it knows the other address: %s", client.status, yes(client.view.base),
	    client.view.remote == view ? "yes" : "no");
	say("the server has a connection: %s", own ? "yes" : "no");
	take_away("listening", port, view);
	if (own)
		close_end(own);
	if (client.port)
		close_end(client.port);
	then("close the port", close_end(port), view);
}

/* The server does not want to know of the view. */
static void not_asked_for(void)
{
	struct client client = { .old = 1 };
	uint64_t port = listen_here(), own = 0;
	struct message m;
	thread_t t;

	say("-- The server does not look at the view");
	t = start_client(&client);
	receive_with(0, port, &m, "a client connects");
	say("accept: %08x", answer_request(&own, port, &m, 1));
	end_client(t);
	say("client: %08x, its view is %s, the other address: %s", client.status, yes(client.view.base), client.view.remote ? "yes" : "none");
	close_end(own);
	if (client.port)
		close_end(client.port);
	close_end(port);
}

static void refused_and_left(void)
{
	struct client client = { .old = 1 };
	uint64_t port = listen_here(), own = 0, view;
	struct message m;
	thread_t t;

	say("-- The server refuses and leaves the view");
	t = start_client(&client);
	view = receive(port, &m, "a client connects");
	then("refuse", answer_request(&own, port, &m, 0), view);
	end_client(t);
	then("close the port", close_end(port), view);
}

static void given_back(uint64_t port, uint32_t flags, uint32_t type, struct message *m, uint64_t view)
{
	m->data = 0;
	m->total = HEADER;
	m->type = (uint16_t)type;
	then("give the message back", CALL("NtAlpcSendWaitReceivePort", port, flags, PTR(m), 0, 0, 0, 0, 0), view);
}

/* A client with a section of its own and a view of that */
struct sender {
	struct client client;
	uint64_t port, own;
	struct attributes attributes;
};

static void make_sender(struct sender *s)
{
	uint64_t section = 0, size = 0;
	struct message m;
	uint32_t st;
	thread_t t;

	*s = (struct sender){ .attributes = { .wanted = VIEW, .valid = VIEW } };
	s->port = listen_here();
	t = start_client(&s->client);
	receive(s->port, &m, "a client connects");
	say("accept: %08x", answer_request(&s->own, s->port, &m, 1));
	end_client(t);
	st = CALL("NtAlpcCreatePortSection", s->client.port, 0, 0, VIEW_SIZE, PTR(&section), PTR(&size));
	say("client: %08x, a section: %08x size %llx", s->client.status, st, (unsigned long long)size);
	s->attributes.view.section = section;
	s->attributes.view.size = VIEW_SIZE;
	st = CALL("NtAlpcCreateSectionView", s->client.port, 0, PTR(&s->attributes.view));
	say("its view: %08x size %llx, %s", st, (unsigned long long)s->attributes.view.size, yes(s->attributes.view.base));
}

/* A view that comes with a message; @when the server is done with the message: 0 before it takes the view away, 1 after,
 * 2 after the client has gone, 3 never
 */
static void sent_later(int when)
{
	static const char *const times[] = { "before the view goes", "after the view", "after the client has gone", "never" };
	struct sender s;
	struct message m = { .data = 4, .total = HEADER + 4 };
	uint64_t view;

	say("-- A view comes with a message, which is given back %s", times[when]);
	make_sender(&s);
	say("send it: %08x", CALL("NtAlpcSendWaitReceivePort", s.client.port, RELEASE, PTR(&m), PTR(&s.attributes), 0, 0, 0, 0));
	view = receive(s.port, &m, "the server gets it");
	if (when == 0)
		given_back(s.port, RELEASE, m.type, &m, view);
	take_away("listening", s.port, view);
	if (when == 1)
		given_back(s.port, RELEASE, m.type, &m, view);
	then("the client's view", 0, s.attributes.view.base);
	then("close the client's end, the server's view", close_end(s.client.port), view);
	then("the client's view", 0, s.attributes.view.base);
	if (when == 2)
		given_back(s.port, RELEASE, m.type, &m, view);
	then("close the server's end", close_end(s.own), view);
	take_away("listening", s.port, view);
	then("close the port", close_end(s.port), view);
}

/* A view that comes with an answer: the receiver gives the answer back as well. */
static void sent_with_answer(int take_first, int server_goes)
{
	struct sender s;
	struct message m = { .data = 4, .total = HEADER + 4 }, answer;
	struct attributes got = { .wanted = VIEW }, given = { .wanted = VIEW, .valid = VIEW };
	uint64_t section = 0, size = 0, view;
	int64_t limit = -20000000;
	uint32_t st;

	say("-- A view comes with an answer%s%s", take_first ? ", and goes before the answer is given back" : "",
	    server_goes ? ", and the server goes" : "");
	make_sender(&s);
	st = CALL("NtAlpcCreatePortSection", s.port, 0, 0, VIEW_SIZE, PTR(&section), PTR(&size));
	given.view.section = section;
	given.view.size = VIEW_SIZE;
	say("the server has a section: %08x and a view: %08x", st, CALL("NtAlpcCreateSectionView", s.port, 0, PTR(&given.view)));
	say("ask: %08x", CALL("NtAlpcSendWaitReceivePort", s.client.port, 0, PTR(&m), 0, 0, 0, 0, 0));
	receive(s.port, &m, "the server gets the question");
	m.data = 0;
	m.total = HEADER;
	say("answer: %08x", CALL("NtAlpcSendWaitReceivePort", s.port, RELEASE, PTR(&m), PTR(&given), 0, 0, 0, 0));
	size = sizeof(answer);
	memset(&answer, 0, sizeof(answer));
	st = CALL("NtAlpcSendWaitReceivePort", s.client.port, 0, 0, 0, PTR(&answer), PTR(&size), PTR(&got), PTR(&limit));
	view = got.valid & VIEW ? got.view.base : 0;
	say("the answer: %08x type %x, view %s, %s", st, st ? 0 : answer.type, view ? "yes" : "no", yes(view));
	if (take_first)
		take_away("client's", s.client.port, view);
	if (server_goes)
		then("close the server's end", close_end(s.own), view);
	given_back(s.client.port, take_first ? RELEASE : 0, answer.type, &answer, view);
	take_away("client's", s.client.port, view);
	if (!server_goes)
		then("close the server's end", close_end(s.own), view);
	then("close the port, the client's view", close_end(s.port), view);
	then("the server's view", 0, given.view.base);
	then("close the client's end", close_end(s.client.port), view);
}

/* The flags of a view when it is sent: 0x10000 the sender is done with it, 0x20000 the receiver need not take it away */
static void sent_with_flags(uint32_t flags, int back)
{
	struct sender s;
	struct message m = { .data = 4, .total = HEADER + 4 };
	struct attributes got = { .wanted = VIEW }, given = { .wanted = VIEW, .valid = VIEW };
	int64_t limit = -20000000;
	uint64_t size = sizeof(m), view;
	uint32_t st;

	say("-- A view is sent with the flags %x and given back with %x", flags, back);
	make_sender(&s);
	view = s.attributes.view.base;
	s.attributes.view.flags = flags;
	st = CALL("NtAlpcSendWaitReceivePort", s.client.port, RELEASE, PTR(&m), PTR(&s.attributes), 0, 0, 0, 0);
	then("send it, the client's view", st, view);
	st = CALL("NtAlpcSendWaitReceivePort", s.port, 0, 0, 0, PTR(&m), PTR(&size), PTR(&got), PTR(&limit));
	say("the server gets it: %08x flags %x, %s", st, got.view.flags, yes(got.view.base));
	given.view = got.view;
	given.view.flags = (uint32_t)back;
	m.data = 0;
	m.total = HEADER;
	st = CALL("NtAlpcSendWaitReceivePort", s.port, RELEASE, PTR(&m), back ? PTR(&given) : 0, 0, 0, 0, 0);
	then("give the message back", st, got.view.base);
	take_away("listening", s.port, got.view.base);
	take_away("client's", s.client.port, view);
	close_end(s.own);
	close_end(s.client.port);
	close_end(s.port);
}

/* The answer to a question that came with a view */
static void answered_with_flags(uint32_t flags, int back, int by_connection, int plain)
{
	struct sender s;
	struct message m = { .data = 4, .total = HEADER + 4 };
	struct attributes got = { .wanted = VIEW }, given = { .wanted = VIEW, .valid = VIEW };
	int64_t limit = -20000000;
	uint64_t size = sizeof(m);
	uint32_t st;

	say("-- A question is sent with a view with the flags %x and answered with %x%s%s", flags, back,
	    by_connection ? " at the connection's port" : "", plain ? ", without an address" : "");
	make_sender(&s);
	s.attributes.view.flags = flags;
	st = CALL("NtAlpcSendWaitReceivePort", s.client.port, 0, PTR(&m), PTR(&s.attributes), 0, 0, 0, 0);
	then("ask, the client's view", st, s.attributes.view.base);
	st = CALL("NtAlpcSendWaitReceivePort", s.port, 0, 0, 0, PTR(&m), PTR(&size), PTR(&got), PTR(&limit));
	say("the server gets it: %08x type %x flags %x, %s", st, m.type, got.view.flags, yes(got.view.base));
	given.view = got.view;
	given.view.flags = (uint32_t)back;
	if (plain)
		given.view.base = given.view.size = 0;
	m.data = 0;
	m.total = HEADER;
	st = CALL("NtAlpcSendWaitReceivePort", by_connection ? s.own : s.port, RELEASE, PTR(&m), back ? PTR(&given) : 0, 0, 0, 0, 0);
	then("answer", st, got.view.base);
	given.view.base = got.view.base;
	size = sizeof(m);
	got.valid = 0;
	st = CALL("NtAlpcSendWaitReceivePort", s.client.port, 0, 0, 0, PTR(&m), PTR(&size), PTR(&got), PTR(&limit));
	say("the client gets the answer: %08x type %x, view %s", st, m.type, got.valid & VIEW ? "yes" : "no");
	take_away("listening", s.port, given.view.base);
	take_away("client's", s.client.port, s.attributes.view.base);
	close_end(s.own);
	close_end(s.client.port);
	close_end(s.port);
}

int main(int argc, char **argv)
{
	g_name.text = PTR(PORT_NAME);
	if (!begin_test(argc, argv))
		return 1;
	closed_first_by_server();
	closed_first_by_client();
	taken_by_its_own_port();
	disconnected();
	everything_closed();
	answered(0, 0);
	answered(1, 1);
	answered(1, 0);
	not_asked_for();
	refused_and_left();
	sent_later(0);
	sent_later(1);
	sent_later(2);
	sent_later(3);
	sent_with_answer(0, 0);
	sent_with_answer(1, 0);
	sent_with_answer(1, 1);
	sent_with_flags(0, 0x10000);
	sent_with_flags(0, 0x20000);
	sent_with_flags(0x10000, 0);
	sent_with_flags(0x20000, 0);
	sent_with_flags(0x20000, 0x10000);
	sent_with_flags(0x30000, 0);
	answered_with_flags(0, 0, 0, 0);
	answered_with_flags(0, 0x10000, 0, 0);
	answered_with_flags(0x10000, 0, 0, 0);
	answered_with_flags(0x20000, 0, 0, 0);
	answered_with_flags(0x20000, 0x10000, 0, 0);
	answered_with_flags(0, 0x20000, 0, 0);
	answered_with_flags(0, 0x10000, 0, 1);
	answered_with_flags(0, 0x10000, 1, 0);
	answered_with_flags(0, 0x10000, 1, 1);
	return end_test("port_views");
}
