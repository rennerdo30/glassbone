/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The port calls from before ALPC. Services still use them: the link tracking service wakes its worker with a connection
 * to its own port. Windows 11 prints the expected file.
 */
#include "../common/nt_compare.h"

#ifdef _WIN32
#define PORT_NAME u"\\RPC Control\\gb_old_ports"
typedef HANDLE thread_t;

static uint64_t own_thread(void)
{
	return GetCurrentThreadId();
}

static uint64_t own_process(void)
{
	return GetCurrentProcessId();
}
#else
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PORT_NAME u"\\gb_old_ports"
typedef pthread_t thread_t;

static uint64_t own_thread(void)
{
	return (uint64_t)syscall(SYS_gettid) * 4;
}

static uint64_t own_process(void)
{
	return (uint64_t)getpid() * 4;
}
#endif

struct message {
	uint16_t data, total, type, info;
	uint64_t process, thread;
	uint32_t id, pad;
	uint64_t callback;
	char text[256];
};

#define HEADER 0x28U
#define CLOSED 5

struct qos {
	uint32_t length, level;
	uint8_t tracking, effective;
};

static uint64_t g_client_thread;
static struct nt_text g_name = { .length = sizeof(PORT_NAME) - 2, .room = sizeof(PORT_NAME) - 2, .text = 0 };

static void put(struct message *m, const char *text, uint16_t type)
{
	memset(m, 0, sizeof(*m));
	m->data = (uint16_t)(strlen(text) + 1);
	m->total = (uint16_t)(HEADER + m->data);
	m->type = type;
	memcpy(m->text, text, m->data);
}

static void show(const char *what, uint32_t st, const struct message *m, uint64_t context)
{
	if (st) {
		say("%s: %08x", what, st);
		return;
	}
	say("%s: %08x type %x data %u total %u info %x process %s thread %s id %s number %s context %llx %s '%.40s'", what, st, m->type,
	    m->data, m->total, m->info, m->process == own_process() ? "own" : m->process ? "other" : "none",
	    m->thread == g_client_thread ? "client" : m->thread == own_thread() ? "own" : m->thread ? "other" : "none",
	    m->id ? "yes" : "no", m->callback ? "yes" : "no", (unsigned long long)context, m->type == CLOSED ? "time" : "text",
	    m->type == CLOSED || !m->data ? "" : m->text);
}

/* ---- The client: what it does is a list of steps ---- */

enum step { CONNECT, ASK, SEND, HANG_UP, END };

struct client {
	const enum step *steps;
	uint32_t status[8];
	uint32_t most, length;
	char text[64];
	struct message answer[8];
};

static void run_client(struct client *c)
{
	struct qos q = { .length = 12, .level = 2, .tracking = 1, .effective = 1 };
	struct message m;
	uint64_t port = 0;
	int i;

	g_client_thread = own_thread();
	for (i = 0; c->steps[i] != END; i++) {
		switch (c->steps[i]) {
		case CONNECT:
			strcpy(c->text, "let me in");
			c->length = sizeof(c->text);
			c->status[i] = CALL("NtConnectPort", PTR(&port), PTR(&g_name), PTR(&q), 0, 0, PTR(&c->most), PTR(c->text), PTR(&c->length));
			break;
		case ASK:
			put(&m, "question", 0);
			c->status[i] = CALL("NtRequestWaitReplyPort", port, PTR(&m), PTR(&c->answer[i]));
			break;
		case SEND:
			put(&m, "note", 0);
			c->status[i] = CALL("NtRequestPort", port, PTR(&m));
			break;
		default:
			c->status[i] = CALL("NtClose", port);
		}
	}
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

static uint32_t receive(uint64_t port, uint64_t *context, struct message *answer, struct message *m)
{
	int64_t limit = -20000000; /* 2 s: nobody waits for ever when something is wrong */

	memset(m, 0xEE, sizeof(*m));
	*context = 0xAAAA;
	return CALL("NtReplyWaitReceivePortEx", port, PTR(context), PTR(answer), PTR(m), PTR(&limit));
}

static void await(const char *what, uint64_t port, struct message *answer, struct message *m)
{
	uint64_t context;
	const uint32_t st = receive(port, &context, answer, m);

	show(what, st, m, context);
}

static uint64_t listen_at(const char *service)
{
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&g_name), .flags = 0x40 };
	uint64_t port = 0;
	uint32_t st = CALL(service, PTR(&port), PTR(&oa), 64, 200, 0);

	say("%s: %08x", service, st);
	return port;
}

static void accepted(const char *service)
{
	static const enum step steps[] = { CONNECT, ASK, ASK, SEND, ASK, HANG_UP, END };
	struct client c = { .steps = steps };
	struct message m, answer;
	uint64_t port = listen_at(service), own = 0, context;
	thread_t t = start_client(&c);
	uint32_t st = receive(port, &context, NULL, &m);
	char data[16] = "";
	uint64_t done = 0;
	int i;

	show("a connection is asked for", st, &m, context);
	strcpy(m.text, "welcome");
	m.data = 8;
	m.total = HEADER + 8;
	st = CALL("NtAcceptConnectPort", PTR(&own), 0x1234, PTR(&m), 1, 0, 0);
	say("accept: %08x handle %s", st, own ? "yes" : "no");
	st = CALL("NtCompleteConnectPort", own);
	say("complete: %08x", st);
	say("complete again: %08x", CALL("NtCompleteConnectPort", own));

	/* An answer on its own */
	st = receive(port, &context, NULL, &m);
	show("a question", st, &m, context);
	answer = m;
	strcpy(answer.text, "answer 1");
	answer.data = 9;
	answer.total = HEADER + 9;
	say("impersonate: %08x", CALL("NtImpersonateClientOfPort", own, PTR(&m)));
	st = 0;
#ifdef _WIN32
	RevertToSelf();
#else
	{
		uint64_t none = 0;

		CALL("NtSetInformationThread", (uint64_t)-2, 5, PTR(&none), 8);
	}
#endif
	say("the request's data: read %08x write %08x", CALL("NtReadRequestData", own, PTR(&m), 0, PTR(data), sizeof(data), PTR(&done)),
	    CALL("NtWriteRequestData", own, PTR(&m), 0, PTR(data), sizeof(data), PTR(&done)));
	say("information: %08x %08x", CALL("NtQueryInformationPort", own, 0, PTR(data), sizeof(data), PTR(&done)),
	    CALL("NtQueryInformationPort", own, 0, 0, 0, 0));
	say("answer: %08x", CALL("NtReplyPort", port, PTR(&answer)));
	say("answer again: %s", CALL("NtReplyPort", port, PTR(&answer)) ? "refused" : "taken");

	/* An answer together with the wait for the next message */
	st = receive(port, &context, NULL, &m);
	show("the next question", st, &m, context);
	answer = m;
	strcpy(answer.text, "answer 2");
	answer.data = 9;
	answer.total = HEADER + 9;
	st = receive(port, &context, &answer, &m);
	show("answered, a note", st, &m, context);
	say("answer to a note: %08x", CALL("NtReplyPort", port, PTR(&m)));
	st = receive(port, &context, NULL, &m);
	show("a third question", st, &m, context);
	answer = m;
	answer.data = 0;
	answer.total = HEADER;
	st = receive(port, &context, &answer, &m);
	show("answered, the client hangs up", st, &m, context);
	st = receive(port, &context, NULL, &m);
	show("nobody is there", st, &m, context);
	end_client(t);
	say("client: connect %08x most %u length %u text '%.20s'", c.status[0], c.most, c.length, c.text);
	g_client_thread = 0;
	for (i = 1; steps[i] != END; i++) {
		if (steps[i] == ASK)
			show("client: its answer", c.status[i], &c.answer[i], 0);
		else
			say("client: step %d %08x", i, c.status[i]);
	}
	say("close: %08x %08x", CALL("NtClose", own), CALL("NtClose", port));
}

static void refused(void)
{
	static const enum step steps[] = { CONNECT, END };
	struct client c = { .steps = steps };
	uint64_t port = listen_at("NtCreatePort"), own = 0x77, context;
	thread_t t = start_client(&c);
	struct message m;
	uint32_t st = receive(port, &context, NULL, &m);

	show("a connection is asked for", st, &m, context);
	strcpy(m.text, "no");
	m.data = 3;
	m.total = HEADER + 3;
	st = CALL("NtAcceptConnectPort", PTR(&own), 0x1234, PTR(&m), 0, 0, 0);
	say("refuse: %08x handle %llx", st, (unsigned long long)own);
	end_client(t);
	say("client: connect %08x length %u text '%.20s'", c.status[0], c.length, c.text);
	st = CALL("NtAcceptConnectPort", PTR(&own), 0x1234, PTR(&m), 0, 0, 0);
	say("refuse again: %08x", st);

	/* The port goes away while a client waits for its answer. */
	t = start_client(&c);
	st = receive(port, &context, NULL, &m);
	show("a connection is asked for", st, &m, context);
	say("close: %08x", CALL("NtClose", port));
	end_client(t);
	say("client: connect %08x", c.status[0]);
}

static void listening(void)
{
	static const enum step steps[] = { CONNECT, ASK, END };
	struct client c = { .steps = steps };
	uint64_t port = listen_at("NtCreatePort"), own = 0;
	struct message m, next;
	thread_t t;
	uint32_t st;

	put(&m, "early", 0);
	say("a note comes first: %08x", CALL("NtRequestPort", port, PTR(&m)));
	t = start_client(&c);
	memset(&m, 0xEE, sizeof(m));
	st = CALL("NtListenPort", port, PTR(&m));
	show("listen", st, &m, 0);
	say("accept: %08x", CALL("NtAcceptConnectPort", PTR(&own), 0, PTR(&m), 1, 0, 0));
	say("complete: %08x", CALL("NtCompleteConnectPort", own));
	/* Without a context of its own a port gives its handle. */
	{
		uint64_t context = 0;

		st = receive(port, &context, NULL, &next);
		show("a question", st, &next, context == own ? 1 : context);
	}
	say("close: %08x", CALL("NtClose", own));
	say("answer after the close: %08x", CALL("NtReplyPort", port, PTR(&next)));
	say("close: %08x", CALL("NtClose", port));
	end_client(t);
	show("client: its answer", c.status[1], &c.answer[1], 0);
}

static void mistakes(void)
{
	struct qos q = { .length = 12, .level = 2, .tracking = 1, .effective = 1 };
	uint64_t port = 0, own = 0;
	struct message m, answer;
	uint32_t st;
	unsigned int i;

	say("nobody listens: %08x", CALL("NtConnectPort", PTR(&port), PTR(&g_name), PTR(&q), 0, 0, 0, 0, 0));
	port = listen_at("NtCreatePort");
	put(&m, "x", 0);
	say("accept what nobody asked: %08x", CALL("NtAcceptConnectPort", PTR(&own), 0, PTR(&m), 1, 0, 0));
	m.id = 0x7654321;
	say("answer what nobody asked: %08x", CALL("NtReplyPort", port, PTR(&m)));
	say("complete a listening port: %08x", CALL("NtCompleteConnectPort", port));
	say("impersonate nobody: %08x", CALL("NtImpersonateClientOfPort", port, PTR(&m)));
	say("a note to a listening port: %08x", CALL("NtRequestPort", port, PTR(&m)));
	await("nothing comes", port, NULL, &m);
	put(&m, "sizes", 0);
	m.data = 201;
	m.total = HEADER + 201;
	say("a note that is too long: %08x", CALL("NtRequestPort", port, PTR(&m)));
	m.data = 200;
	m.total = HEADER + 200;
	say("a note that is too long with its header: %08x", CALL("NtRequestPort", port, PTR(&m)));
	m.data = 200 - HEADER;
	m.total = 200;
	say("the longest note: %08x", CALL("NtRequestPort", port, PTR(&m)));
	await("it comes", port, NULL, &m);
	put(&m, "sizes", 0);
	m.data = 201 - HEADER;
	m.total = 201;
	say("one more: %08x", CALL("NtRequestPort", port, PTR(&m)));
	for (i = 0; i < 16; i++) {
		put(&m, "typed", (uint16_t)i);
		st = CALL("NtRequestPort", port, PTR(&m));
		if (st)
			say("a note of type %u: %08x", i, st);
		else
			await("typed", port, NULL, &m);
	}
	put(&m, "typed", 0x2000);
	say("a note with flags: %08x", CALL("NtRequestPort", port, PTR(&m)));
	await("typed", port, NULL, &m);
	put(&m, "sizes", 0);
	m.total = 0;
	say("a note without its length: %08x", CALL("NtRequestPort", port, PTR(&m)));
	m.total = HEADER + 100;
	say("a note with room: %08x", CALL("NtRequestPort", port, PTR(&m)));
	await("it comes", port, NULL, &m);
	say("information: %08x %08x", CALL("NtQueryInformationPort", port, 1, PTR(&m), 64, 0), CALL("NtQueryInformationPort", 0x7ffc, 0, 0, 0, 0));
	put(&m, "x", 0);
	say("answer nothing: %08x", CALL("NtReplyPort", port, PTR(&m)));
	m.id = 0x7654321;
	await("answer what nobody asked and receive", port, &m, &answer);
	put(&m, "x", 1);
	m.data = 0xEEEE;
	say("an answer with impossible lengths: %08x", CALL("NtReplyPort", port, PTR(&m)));
	say("close: %08x", CALL("NtClose", port));
	say("a closed port: %08x %08x", CALL("NtReplyPort", port, PTR(&m)), CALL("NtCompleteConnectPort", port));
}

int main(int argc, char **argv)
{
	g_name.text = PTR(PORT_NAME);
	if (!begin_test(argc, argv))
		return 1;
	accepted("NtCreatePort");
	accepted("NtCreateWaitablePort");
	refused();
	listening();
	mistakes();
	return end_test("old_ports");
}
