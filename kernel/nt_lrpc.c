// SPDX-License-Identifier: GPL-2.0-only
/*
 * Calls from the kernel to the RPC server of a service on this machine. On Windows msrpc.sys makes them for
 * the drivers.
 *
 * Local RPC runs over message ports. A client connects to the port of the server, binds the interface that
 * it wants, and sends one request for each call. A service that takes any free port tells the endpoint
 * mapper which one it got. That is an RPC server too, on a port that everybody knows. The layouts come from
 * the messages between rpcrt4 and rpcrt4 on Windows 11.
 *
 * Not done: parameters and answers that do not fit into a message, and calls back.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_alpc.h"
#include "nt_exports.h"
#include "nt_lrpc.h"
#include "nt_ob.h"

#define MESSAGE_ROOM        4096U
#define PORT_NAME_CHARS     64U
#define PORT_DIRECTORY      "\\RPC Control\\"
#define MAPPER_PORT         "epmapper"
#define MAPPER_MAP          3U /* ept_map */
#define MAPPER_SEARCH_SIZE  20U /* the context handle of a search */
#define MAPPER_PORTS        4U  /* as many as we want to hear about */

#define ASK_AND_WAIT        0x00020000U /* ALPC_MSGFLG_SYNC_REQUEST */
#define ANSWER_WITHIN       (-3LL * 10000000LL) /* three seconds from now, in 100 ns */

/* What a message is about */
#define REQUEST             0U
#define BIND                1U
#define FAULT               2U
#define RESPONSE            3U
#define SYNTAX_NDR          1U

/* A tower: how to reach an interface, floor by floor */
#define FLOORS              4U
#define FLOOR_UUID          0x0DU
#define FLOOR_LOCAL_RPC     0x0CU
#define FLOOR_PORT_NAME     0x10U
#define TOWER_ROOM          128U

struct header {
	u16 length, total_length, type, info;
	u64 process, thread;
	u32 id, pad;
	u64 context;
};

struct bind {
	u32 kind, pad;
	u32 status;
	struct gb_lrpc_interface wanted;
	u32 syntaxes;
	u8 rest[36];
};

struct request {
	u32 kind, pad;
	u32 flags;
	u32 call;
	u32 binding; /* the syntax, of those that were bound */
	u32 procedure;
	u8 rest[40];
};

struct answer {
	u32 kind, pad;
	u32 status;
	u32 call;
	u32 rest[2];
};

struct gb_lrpc {
	HANDLE port;
	u32 calls;
	struct {
		struct header header;
		u8 data[MESSAGE_ROOM];
	} message;
};

static_assert(sizeof(struct header) == 0x28);
static_assert(sizeof(struct bind) == 0x48);
static_assert(sizeof(struct request) == 0x40);
static_assert(sizeof(struct answer) == 0x18);
static_assert(sizeof(struct request) + GB_NDR_ROOM <= MESSAGE_ROOM);

static const struct gb_lrpc_interface ndr_syntax = {
	{ 0x8a885d04U, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, 2, 0
};
static const struct gb_lrpc_interface endpoint_mapper = {
	{ 0xe1af8308U, 0x5d1f, 0x11c9, { 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa } }, 3, 0
};

/* ---- Parameters ---- */

void gb_ndr_put(struct gb_ndr *ndr, const void *data, u32 size, u32 alignment)
{
	const u32 at = ALIGN(ndr->length, alignment);

	if (ndr->full || at > sizeof(ndr->data) || size > sizeof(ndr->data) - at) {
		ndr->full = true;
		return;
	}
	memset(ndr->data + ndr->length, 0, at - ndr->length);
	memcpy(ndr->data + at, data, size);
	ndr->length = at + size;
}

void gb_ndr_put16(struct gb_ndr *ndr, u16 value)
{
	gb_ndr_put(ndr, &value, sizeof(value), sizeof(value));
}

void gb_ndr_put32(struct gb_ndr *ndr, u32 value)
{
	gb_ndr_put(ndr, &value, sizeof(value), sizeof(value));
}

/* ---- Connection ---- */

/* Sends @length bytes of the message and waits for the answer, which takes their place. */
static NTSTATUS ask(struct gb_lrpc *service, u32 length)
{
	s64 wait = ANSWER_WITHIN;
	u64 room = sizeof(service->message);
	const u64 a[] = {
		(u64)(uintptr_t)service->port, ASK_AND_WAIT, (u64)(uintptr_t)&service->message, 0,
		(u64)(uintptr_t)&service->message, (u64)(uintptr_t)&room, 0, (u64)(uintptr_t)&wait,
	};
	NTSTATUS st;

	service->message.header = (struct header){
		.length = (u16)length, .total_length = (u16)(sizeof(struct header) + length),
	};
	st = gb_alpc_NtAlpcSendWaitReceivePort(true, a);
	if (st == STATUS_SUCCESS && service->message.header.length < sizeof(struct answer))
		return STATUS_INVALID_PARAMETER;
	return st == STATUS_TIMEOUT ? STATUS_CANCELLED : st;
}

static NTSTATUS connect_port(const char *name, struct gb_lrpc *service)
{
	WCHAR text[sizeof(PORT_DIRECTORY) + PORT_NAME_CHARS];
	char path[sizeof(PORT_DIRECTORY) + PORT_NAME_CHARS];
	const int chars = scnprintf(path, sizeof(path), PORT_DIRECTORY "%s", name);
	UNICODE_STRING where = {
		.Length = (USHORT)(chars * sizeof(WCHAR)), .MaximumLength = (USHORT)(chars * sizeof(WCHAR)),
		.Buffer = text,
	};
	s64 wait = ANSWER_WITHIN;
	const u64 a[11] = {
		[0] = (u64)(uintptr_t)&service->port, [1] = (u64)(uintptr_t)&where, [4] = ASK_AND_WAIT,
		[10] = (u64)(uintptr_t)&wait,
	};
	NTSTATUS st;
	int i;

	for (i = 0; i < chars; i++)
		text[i] = (u8)path[i];
	st = gb_alpc_NtAlpcConnectPort(true, a);
	return st == STATUS_TIMEOUT ? STATUS_CANCELLED : st;
}

static NTSTATUS bind_interface(struct gb_lrpc *service, const struct gb_lrpc_interface *wanted)
{
	struct bind *bind = (struct bind *)service->message.data;
	NTSTATUS st;

	*bind = (struct bind){ .kind = BIND, .wanted = *wanted, .syntaxes = SYNTAX_NDR };
	st = ask(service, sizeof(*bind));
	if (NT_SUCCESS(st) && (bind->kind != BIND || bind->status))
		st = STATUS_NOT_SUPPORTED;
	return st;
}

static NTSTATUS open_service(const char *port, const struct gb_lrpc_interface *wanted, struct gb_lrpc **out)
{
	struct gb_lrpc *service = kzalloc(sizeof(*service), GFP_KERNEL);
	NTSTATUS st;

	*out = NULL;
	if (!service)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = connect_port(port, service);
	if (NT_SUCCESS(st))
		st = bind_interface(service, wanted);
	if (NT_SUCCESS(st))
		*out = service;
	else
		gb_lrpc_close(service);
	return st;
}

void gb_lrpc_close(struct gb_lrpc *service)
{
	if (service && service->port)
		gb_ob_close_handle(service->port);
	kfree(service);
}

/* @length: of what the server returned, behind the head of the answer */
static NTSTATUS call(struct gb_lrpc *service, u32 procedure, const struct gb_ndr *in, u32 *length)
{
	struct request *request = (struct request *)service->message.data;
	const struct answer *answer = (const struct answer *)service->message.data;
	NTSTATUS st;

	if (in->full)
		return STATUS_BUFFER_TOO_SMALL;
	*request = (struct request){ .kind = REQUEST, .call = ++service->calls, .procedure = procedure };
	memcpy(request + 1, in->data, in->length);
	st = ask(service, sizeof(*request) + in->length);
	if (!NT_SUCCESS(st))
		return st;
	if (answer->kind != RESPONSE) {
		pr_warn_ratelimited("glassbone[lrpc]: call %u failed: answer %u, status 0x%08x\n", procedure,
				    answer->kind, answer->kind == FAULT ? answer->status : 0);
		return STATUS_UNSUCCESSFUL;
	}
	*length = service->message.header.length - sizeof(*answer);
	return STATUS_SUCCESS;
}

NTSTATUS gb_lrpc_call(struct gb_lrpc *service, u32 procedure, const struct gb_ndr *in, void *answer, u32 size)
{
	u32 length;
	NTSTATUS st = call(service, procedure, in, &length);

	if (!NT_SUCCESS(st))
		return st;
	if (length < size)
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(answer, service->message.data + sizeof(struct answer), size);
	return STATUS_SUCCESS;
}

/* ---- Endpoint mapper ---- */

/* The floors of a tower are packed, so this writes byte by byte. */
static void put_floor(struct gb_ndr *tower, u8 protocol, const void *left, u16 left_size, const void *right,
		      u16 right_size)
{
	const u16 left_length = sizeof(protocol) + left_size;

	gb_ndr_put(tower, &left_length, sizeof(left_length), 1);
	gb_ndr_put(tower, &protocol, sizeof(protocol), 1);
	gb_ndr_put(tower, left, left_size, 1);
	gb_ndr_put(tower, &right_size, sizeof(right_size), 1);
	gb_ndr_put(tower, right, right_size, 1);
}

static void put_interface(struct gb_ndr *tower, const struct gb_lrpc_interface *interface)
{
	put_floor(tower, FLOOR_UUID, interface, offsetof(struct gb_lrpc_interface, minor), &interface->minor,
		  sizeof(interface->minor));
}

/* Reads the name of the port from the last floor. */
static bool read_tower(const u8 *tower, u32 size, char *port, size_t room)
{
	const u8 *end = tower + size;
	u16 floors, length;
	bool named = false;
	int side;

	if (size < sizeof(floors))
		return false;
	memcpy(&floors, tower, sizeof(floors));
	if (floors != FLOORS)
		return false;
	tower += sizeof(floors);
	for (side = 0; side < 2 * FLOORS; side++) {
		if (end - tower < (ptrdiff_t)sizeof(length))
			return false;
		memcpy(&length, tower, sizeof(length));
		tower += sizeof(length);
		if (length > end - tower)
			return false;
		if (side == 2 * FLOORS - 2)
			named = length == sizeof(u8) && *tower == FLOOR_PORT_NAME;
		else if (side == 2 * FLOORS - 1)
			return named && length > 1 && length <= room && !tower[length - 1] &&
			       strscpy(port, (const char *)tower, room) > 0;
		tower += length;
	}
	return false;
}

/* The answer: the search, how many ports, their list, and the towers that it points to */
static NTSTATUS read_ports(const u8 *data, u32 size, char *port, size_t room)
{
	struct {
		u8 search[MAPPER_SEARCH_SIZE];
		u32 count, max, first, listed;
	} head;
	u32 at, tower[2];

	if (size < sizeof(head))
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(&head, data, sizeof(head));
	if (!head.count || !head.listed)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (head.listed > MAPPER_PORTS)
		return STATUS_INFO_LENGTH_MISMATCH;
	at = sizeof(head) + head.listed * sizeof(u32);
	if (at > size || size - at < sizeof(tower))
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(tower, data + at, sizeof(tower)); /* its length, twice */
	at += sizeof(tower);
	if (tower[1] > size - at || !read_tower(data + at, tower[1], port, room))
		return STATUS_INFO_LENGTH_MISMATCH;
	return STATUS_SUCCESS;
}

/* Every port of a process leads to all its interfaces, so the first one will do. */
static NTSTATUS find_port(const struct gb_lrpc_interface *wanted, char *port, size_t room)
{
	static const u16 floors = FLOORS, minor;
	static const u8 any_name[1], new_search[MAPPER_SEARCH_SIZE];
	struct gb_ndr *tower = kzalloc(sizeof(*tower), GFP_KERNEL), *in = kzalloc(sizeof(*in), GFP_KERNEL);
	struct gb_lrpc *mapper = NULL;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	u32 length;

	if (!tower || !in)
		goto out;
	gb_ndr_put16(tower, floors);
	put_interface(tower, wanted);
	put_interface(tower, &ndr_syntax);
	put_floor(tower, FLOOR_LOCAL_RPC, NULL, 0, &minor, sizeof(minor));
	put_floor(tower, FLOOR_PORT_NAME, NULL, 0, any_name, sizeof(any_name));

	gb_ndr_put32(in, 0); /* no particular object */
	gb_ndr_put32(in, GB_NDR_POINTER);
	gb_ndr_put32(in, tower->length);
	gb_ndr_put32(in, tower->length);
	gb_ndr_put(in, tower->data, tower->length, 1);
	gb_ndr_put(in, new_search, sizeof(new_search), sizeof(u32));
	gb_ndr_put32(in, MAPPER_PORTS);

	st = open_service(MAPPER_PORT, &endpoint_mapper, &mapper);
	if (NT_SUCCESS(st))
		st = call(mapper, MAPPER_MAP, in, &length);
	if (NT_SUCCESS(st))
		st = read_ports(mapper->message.data + sizeof(struct answer), length, port, room);
out:
	gb_lrpc_close(mapper);
	kfree(in);
	kfree(tower);
	return st;
}

NTSTATUS gb_lrpc_connect(const struct gb_lrpc_interface *wanted, struct gb_lrpc **out)
{
	char port[PORT_NAME_CHARS];
	NTSTATUS st = find_port(wanted, port, sizeof(port));

	*out = NULL;
	return NT_SUCCESS(st) ? open_service(port, wanted, out) : st;
}
