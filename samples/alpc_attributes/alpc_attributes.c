// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -pthread -Iinclude samples/alpc_attributes/alpc_attributes.c -o alpc_attributes
 * What the receiver of a message finds in its attribute buffer: only what the message has. Everything else
 * stays as it was, because a program may ask for more than it has room for. And how the services know which
 * layout a message has, and how much of a handle they write. Measured on Windows 11 with a 64-bit and a 32-bit
 * program.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })

#define SUCCESS         0U
#define REFUSED         0xc0000041U
#define WRONG_MESSAGE   0xc0000702U
#define INVALID_PARAMETER 0xc000000dU
#define SECONDS(n)      (-10000000LL * (n))
#define CASE_INSENSITIVE 0x40U

#define RELEASE_MESSAGE 0x00010000U /* a datagram, or the last word about a question */
#define SYNC_REQUEST    0x00020000U
#define NARROW_CALL     0x80000000U /* as wow64.dll calls: message and attributes have the 32-bit layout */
#define WIDE_MESSAGE    0x40000000U /* but not the message */

#define CONTINUATION    0x2000U
#define NARROW_MESSAGE  0x1000U /* it has the 32-bit layout */
#define REQUEST         1U
#define REPLY           2U
#define DATAGRAM        3U
#define CONNECTION_REPLY 11U
#define CONNECTION      10U

#define EVERY_ATTRIBUTE 0xfe000000U
#define CONTEXT         0x20000000U
#define TOKEN           0x08000000U
#define UNTOUCHED       0xccccccccU
#define WORDS           64

/* Where the attributes are when all of them are asked for */
struct layout {
	uint32_t flags, context, sequence, message, callback, handle, token, direct, end; /* in words */
};
static const struct layout wide = { 0, 16, 20, 21, 22, 24, 30, 36, 40 }, narrow = { NARROW_CALL | WIDE_MESSAGE, 9, 11, 12, 13, 14, 18, 24, 27 };

struct message {
	uint16_t data, total, type, info;
	uint64_t process, thread;
	uint32_t id, pad;
	uint64_t view;
	uint32_t text[8];
};

struct answer {
	const struct layout *l;
	uint32_t status, attributes[WORDS];
	struct message m;
};

static int dev, passed, failed;
static uint64_t server, client;
static struct answer reply;
static uint32_t connected[2], asked;
static struct message connect_reply;

static void check(int ok, const char *what, const char *who)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s: %s\n", who, what);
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

static struct message message(void)
{
	return (struct message){ .data = 4, .total = 44 };
}

/* Sends and receives, both if wanted */
static void talk(struct answer *a, const struct layout *l, uint64_t port, uint32_t flags, const struct message *send)
{
	uint64_t size = sizeof(a->m);
	int64_t patience = SECONDS(5);

	a->l = l;
	memset(a->attributes, UNTOUCHED & 255, sizeof(a->attributes));
	a->attributes[0] = EVERY_ATTRIBUTE;
	a->attributes[1] = 0;
	a->status = CALL("NtAlpcSendWaitReceivePort", port, flags | l->flags, PTR(send), 0, PTR(&a->m), PTR(&size),
			 PTR(a->attributes), send ? 0 : PTR(&patience));
}

static int untouched(const struct answer *a, uint32_t from, uint32_t to)
{
	while (from < to && a->attributes[from] == UNTOUCHED)
		from++;
	return from == to;
}

static void look(const struct answer *a, uint32_t type, uint32_t valid, uint64_t context, uint32_t sequence, const char *who)
{
	const struct layout *l = a->l;
	const int is_narrow = l == &narrow;

	check(a->status == SUCCESS, "received", who);
	check(a->m.type == type, "the type", who);
	check(a->attributes[0] == EVERY_ATTRIBUTE && a->attributes[1] == valid, "which attributes it has", who);
	check(untouched(a, 2, l->context), "no security, no view", who);
	check(a->attributes[l->context] == (uint32_t)context && a->attributes[l->sequence] == sequence, "context and sequence", who);
	if (is_narrow)
		check(untouched(a, l->message, l->handle), "a 32-bit program does not get the numbers of the message", who);
	else
		check(a->attributes[l->message] == a->m.id && untouched(a, l->callback + 1, l->handle), "the number of the message", who);
	check(untouched(a, l->handle, l->token), "no handle", who);
	if (valid & TOKEN)
		check(!untouched(a, l->token, l->token + 1), "the token", who);
	else
		check(untouched(a, l->token, l->direct), "no token", who);
	check(untouched(a, l->direct, l->end), "no event and no work on behalf of somebody", who);
}

static void *connect_and_ask(void *name)
{
	const struct layout *l = reply.l;
	struct message m = message();
	uint64_t size = sizeof(m);

	check(CALL("NtAlpcConnectPort", PTR(&client), PTR(name), 0, 0, SYNC_REQUEST, 0, PTR(&m), PTR(&size)) == SUCCESS, "connect", "client");
	m = message();
	check(CALL("NtAlpcSendWaitReceivePort", client, RELEASE_MESSAGE, PTR(&m)) == SUCCESS, "send", "client");
	m = message();
	talk(&reply, l, client, SYNC_REQUEST, &m);
	return NULL;
}

static void close_handle(uint64_t handle)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = handle };

	check(!ioctl(dev, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status, "close", "a handle");
}

/* One receiver for the whole life of a connection; @context: what the server gives it, 0 for nothing */
static void test_connection(const struct layout *l, uint64_t context)
{
	static uint16_t chars[64];
	struct { uint16_t length, room; uint32_t pad; uint64_t text; } name = { .text = PTR(chars) };
	struct { uint32_t size, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t security, quality; } oa = {
		.size = sizeof(oa), .name = PTR(&name), .attributes = CASE_INSENSITIVE };
	char text[64];
	struct answer a;
	uint64_t talking = 0;
	pthread_t thread;
	int i;

	snprintf(text, sizeof(text), "\\RPC Control\\alpc_attributes-%d", getpid());
	for (i = 0; text[i]; i++)
		chars[i] = (unsigned char)text[i];
	name.length = name.room = (uint16_t)(i * 2);
	check(CALL("NtAlpcCreatePort", PTR(&server), PTR(&oa), 0) == SUCCESS, "create", "a port");
	reply.l = l;
	if (pthread_create(&thread, NULL, connect_and_ask, &name))
		return;
	talk(&a, l, server, 0, NULL);
	look(&a, CONNECTION | CONTINUATION, TOKEN, 0, 1, "connection request");
	check(CALL("NtAlpcAcceptConnectPort", PTR(&talking), server, 0, 0, 0, context, PTR(&a.m), 0, 1) == SUCCESS, "accept", "server");
	if (!context)
		context = talking; /* a port without a context has its handle */
	talk(&a, l, server, 0, NULL);
	look(&a, DATAGRAM, CONTEXT | TOKEN, context, 1, "datagram");
	talk(&a, l, server, 0, NULL);
	look(&a, REQUEST | CONTINUATION, CONTEXT | TOKEN, context, 2, "question");
	check(CALL("NtAlpcSendWaitReceivePort", server, RELEASE_MESSAGE, PTR(&a.m)) == SUCCESS, "answer", "server");
	pthread_join(thread, NULL);
	look(&reply, REPLY, CONTEXT, client, 2, "answer");
	close_handle(client);
	close_handle(talking);
	close_handle(server);
}

struct narrow_message {
	uint16_t data, total, type, info;
	uint32_t process, thread, id, callback, text[8];
};

static void *connect_twice_and_ask(void *name)
{
	struct message m;
	uint64_t size;
	int i;

	for (i = 0; i < 2; i++) {
		connect_reply = message();
		size = sizeof(connect_reply);
		connected[i] = CALL("NtAlpcConnectPort", PTR(&client), PTR(name), 0, 0, SYNC_REQUEST, 0, PTR(&connect_reply), PTR(&size));
	}
	m = message();
	size = sizeof(m);
	asked = CALL("NtAlpcSendWaitReceivePort", client, SYNC_REQUEST, PTR(&m), 0, PTR(&m), PTR(&size));
	return NULL;
}

/* Opens the process that sent @m; the services write the whole handle here, and nothing if they do not know @m */
static uint32_t open_sender(uint64_t port, const void *m, uint32_t flags, const char *who)
{
	struct { uint32_t size, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t security, quality; } oa = {
		.size = sizeof(oa) };
	uint32_t place[2] = { UNTOUCHED, UNTOUCHED }, status;

	status = CALL("NtAlpcOpenSenderProcess", PTR(place), port, PTR(m), flags, 0x1000, PTR(&oa));
	check(status == SUCCESS ? place[0] != UNTOUCHED && !place[1] : place[0] == UNTOUCHED && place[1] == UNTOUCHED, "its handle", who);
	if (status == SUCCESS)
		close_handle(place[0]);
	return status;
}

static uint32_t impersonate(uint64_t port, const void *m)
{
	const uint32_t status = CALL("NtAlpcImpersonateClientOfPort", port, PTR(m), 0);
	uint64_t none = 0;

	CALL("NtSetInformationThread", -2, 5, PTR(&none), sizeof(none));
	return status;
}

/* @layout: the flags of the caller. A handle for a 32-bit program has only 4 bytes of room. */
static void test_layout(uint32_t layout, const char *who)
{
	static uint16_t chars[64];
	const int is_narrow = (layout & (NARROW_CALL | WIDE_MESSAGE)) == NARROW_CALL;
	struct { uint16_t length, room; uint32_t pad; uint64_t text; } name = { .text = PTR(chars) };
	struct { uint32_t size, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t security, quality; } oa = {
		.size = sizeof(oa), .name = PTR(&name), .attributes = CASE_INSENSITIVE };
	union { struct message wide; struct narrow_message narrow; } m;
	int64_t patience = SECONDS(5);
	uint64_t talking, size;
	char text[64];
	pthread_t thread;
	int i;

	snprintf(text, sizeof(text), "\\RPC Control\\alpc_layouts-%d", getpid());
	for (i = 0; text[i]; i++)
		chars[i] = (unsigned char)text[i];
	name.length = name.room = (uint16_t)(i * 2);
	check(CALL("NtAlpcCreatePort", PTR(&server), PTR(&oa), 0) == SUCCESS, "create", who);
	if (pthread_create(&thread, NULL, connect_twice_and_ask, &name))
		return;
	for (i = 0; i < 2; i++) {
		uint32_t place[3] = { UNTOUCHED, UNTOUCHED, UNTOUCHED };

		size = sizeof(m);
		check(CALL("NtAlpcSendWaitReceivePort", server, layout, 0, 0, PTR(&m), PTR(&size), 0, PTR(&patience)) == SUCCESS,
		      "connection request", who);
		check(m.wide.type == (CONNECTION | CONTINUATION | (is_narrow ? NARROW_MESSAGE : 0)), "its type", who);
		check(CALL("NtAlpcAcceptConnectPort", PTR(place), server, layout, 0, 0, 0x1234, PTR(&m), 0, i) == SUCCESS,
		      i ? "accept" : "refuse", who);
		if (i)
			check(place[0] != UNTOUCHED && place[1] == (layout & NARROW_CALL ? UNTOUCHED : 0), "the size of the handle", who);
		else
			check(place[0] == UNTOUCHED && place[1] == UNTOUCHED, "no handle", who);
		check(place[2] == UNTOUCHED, "nothing behind the handle", who);
		talking = place[0];
	}
	size = sizeof(m);
	check(CALL("NtAlpcSendWaitReceivePort", server, layout, 0, 0, PTR(&m), PTR(&size), 0, PTR(&patience)) == SUCCESS, "question", who);
	check(m.wide.type == (REQUEST | CONTINUATION | (is_narrow ? NARROW_MESSAGE : 0)), "the question's type", who);
	check(open_sender(talking, &m, 0, who) == (is_narrow ? WRONG_MESSAGE : SUCCESS), "sender, no flags", who);
	check(open_sender(talking, &m, WIDE_MESSAGE, who) == (is_narrow ? WRONG_MESSAGE : SUCCESS), "sender of a 64-bit message", who);
	check(open_sender(talking, &m, NARROW_CALL, who) == (is_narrow ? SUCCESS : WRONG_MESSAGE), "sender of a 32-bit message", who);
	check(open_sender(talking, &m, NARROW_CALL | WIDE_MESSAGE, who) == (is_narrow ? WRONG_MESSAGE : SUCCESS),
	      "sender of a 64-bit message to a 32-bit program", who);
	check(impersonate(talking, &m) == SUCCESS, "impersonate", who);
	m.wide.type ^= NARROW_MESSAGE;
	check(impersonate(talking, &m) == (is_narrow ? INVALID_PARAMETER : WRONG_MESSAGE), "impersonate by the other layout", who);
	m.wide.type ^= NARROW_MESSAGE;
	m.wide.total = m.wide.data = 0;
	check(impersonate(talking, &m) == SUCCESS, "the lengths do not matter", who);
	m.wide.data = 4;
	m.wide.total = is_narrow ? 28 : 44;
	check(CALL("NtAlpcSendWaitReceivePort", talking, RELEASE_MESSAGE | layout, PTR(&m)) == SUCCESS, "answer", who);
	pthread_join(thread, NULL);
	check(connected[0] == REFUSED && connected[1] == SUCCESS && asked == SUCCESS, "the client", who);
	check(connect_reply.type == CONNECTION_REPLY, "the answer to a connection request", who);
	close_handle(client);
	close_handle(talking);
	close_handle(server);
}

/* The memory that a 32-bit program shares over a port has to be where it can reach it. */
static void test_low_view(void)
{
	static unsigned char pebs[2][4096];
	struct gb_register_process reg = { .flags = GB_PROC_FLAG_WOW64, .peb_addr = PTR(pebs[0]), .wow64_peb_addr = PTR(pebs[1]),
					   .image_path = "alpc_attributes.exe" };
	struct { uint32_t flags, pad; uint64_t section, base, size; } view = { 0 };
	uint64_t port = 0, section = 0, bytes = 0;

	check(!ioctl(dev, GLASSBONE_IOC_REGISTER_PROCESS, &reg), "register", "32-bit program");
	check(CALL("NtAlpcCreatePort", PTR(&port), 0, 0) == SUCCESS, "create a port", "32-bit program");
	check(CALL("NtAlpcCreatePortSection", port, 0, 0, 0x40000, PTR(&section), PTR(&bytes)) == SUCCESS, "create a section",
	      "32-bit program");
	view.section = section;
	view.size = 0x40000;
	check(CALL("NtAlpcCreateSectionView", port, 0, PTR(&view)) == SUCCESS, "map it", "32-bit program");
	check(view.base && view.base + view.size <= 1ULL << 32, "at a low address", "32-bit program");
	if (view.base && view.base + view.size <= 1ULL << 32)
		memset((void *)(uintptr_t)view.base, 1, view.size);
}

int main(void)
{
	int status;
	pid_t child;

	setvbuf(stdout, NULL, _IONBF, 0);
	dev = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	test_connection(&wide, 0);
	test_connection(&narrow, 0);
	test_connection(&wide, 0x12345678);
	test_connection(&narrow, 0x12345678);
	test_layout(0, "64-bit program");
	test_layout(WIDE_MESSAGE, "64-bit program, 64-bit message");
	test_layout(NARROW_CALL | WIDE_MESSAGE, "32-bit program, 64-bit message");
	test_layout(NARROW_CALL, "32-bit program, 32-bit message");
	child = fork();
	if (!child) {
		failed = 0;
		dev = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
		test_low_view();
		_exit(failed != 0);
	}
	check(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status), "a view", "32-bit program");
	printf("alpc_attributes: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
