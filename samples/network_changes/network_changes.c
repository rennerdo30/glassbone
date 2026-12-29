// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -pthread -Iinclude samples/network_changes/network_changes.c -o network_changes
 * The kernel tells the service "nsi" about every change of the network, by local RPC. This program plays that
 * service, and the endpoint mapper that knows its port, and reads what the kernel sends. Needs root, and must
 * not run beside a session.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })

#define SUCCESS            0U
#define INVALID_PARAMETER  0xc000000dU
#define ACCESS_DENIED      0xc0000022U
#define NOT_SUPPORTED      0xc00000bbU

#define REGISTER           0x12001fU
#define DEREGISTER         0x120023U
#define NDIS               0x11U
#define IPV4               0x00U
#define ADDRESSES          10U
#define ROUTES             16U

#define CONNECTION_REQUEST 10U
#define REQUEST            1U
#define KERNEL_MESSAGE     0x8000U
#define RELEASE            0x10000U
#define PROCEDURE_CHANGE   8U
#define PROCEDURE_MAP      3U
#define PORT_NAME          "LRPC-glassbone-test"
#define MAX_CALLS          32

enum { CHANGED, ADDED, REMOVED };

struct message {
	uint16_t length, total, type, info;
	uint64_t process, thread;
	uint32_t id, pad;
	uint64_t context;
	uint8_t data[4096];
};

struct module_id {
	uint16_t length, rest;
	uint32_t type;
	uint32_t data1;
	uint16_t data2, data3;
	uint8_t data4[8];
};

/* One call of the kernel, unpacked */
struct change {
	uint32_t module, table, compartment, what;
	uint32_t key_size;
	uint8_t key[128];
	uint32_t part, size, offset;
	uint8_t value[256];
	int whole; /* there was nothing more and nothing less */
};

struct server {
	const char *name;
	uint64_t port;
	int is_mapper;
	pthread_t thread;
};

static int dev, passed, failed;
static uint64_t nsi;
static struct change changes[MAX_CALLS];
static volatile int change_count, connections, kernel_connections, maps, refuse_next;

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

static void handle_op(uint32_t op_code, uint64_t handle, const char *what)
{
	struct gb_handle_op op = { .op = op_code, .handle = handle };

	check(!ioctl(dev, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status, what);
}

struct object_name {
	struct { uint16_t length, room; uint32_t pad; uint64_t text; } name;
	struct { uint32_t size, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t security, quality; } oa;
	uint16_t text[64];
};

static uint64_t name_object(struct object_name *n, const char *text)
{
	size_t i;

	memset(n, 0, sizeof(*n));
	for (i = 0; text[i]; i++)
		n->text[i] = (unsigned char)text[i];
	n->name.length = n->name.room = (uint16_t)(i * 2);
	n->name.text = PTR(n->text);
	n->oa.size = sizeof(n->oa);
	n->oa.name = PTR(&n->name);
	n->oa.attributes = 0x40;
	return PTR(&n->oa);
}

/* ---- The two servers ---- */

static uint32_t word(const uint8_t *at)
{
	uint32_t w;

	memcpy(&w, at, sizeof(w));
	return w;
}

struct reader {
	const uint8_t *data;
	uint32_t at, size;
	int bad;
};

static const uint8_t *take(struct reader *r, uint32_t size, uint32_t alignment)
{
	const uint32_t at = (r->at + alignment - 1) & ~(alignment - 1);
	static const uint8_t nothing[256];

	if (r->bad || at > r->size || size > r->size - at || size > sizeof(nothing)) {
		r->bad = 1;
		return nothing;
	}
	r->at = at + size;
	return r->data + at;
}

static uint32_t take32(struct reader *r)
{
	return word(take(r, 4, 4));
}

static uint32_t take16(struct reader *r)
{
	uint16_t v;

	memcpy(&v, take(r, 2, 2), sizeof(v));
	return v;
}

/* The parameters of RpcNsiParameterChange in NDR */
static void read_change(const uint8_t *data, uint32_t size, struct change *c)
{
	struct reader r = { .data = data, .size = size };
	uint32_t pointer;

	memset(c, 0, sizeof(*c));
	take32(&r);
	r.bad |= !take32(&r); /* a pointer to the module */
	c->table = take32(&r);
	r.bad |= take16(&r) != 0x18 || take16(&r) != 1 || take16(&r) != 1;
	c->module = take32(&r) - 0xeb004a00U;
	take(&r, 12, 1);
	r.bad |= !take32(&r);
	c->key_size = take32(&r);
	r.bad |= take32(&r) != c->key_size || c->key_size > sizeof(c->key);
	memcpy(c->key, take(&r, c->key_size, 1), r.bad ? 0 : c->key_size);
	c->part = take16(&r);
	pointer = take32(&r);
	c->size = take32(&r);
	c->offset = take32(&r);
	if (pointer) {
		r.bad |= take32(&r) != c->size || c->size > sizeof(c->value);
		memcpy(c->value, take(&r, c->size, 1), r.bad ? 0 : c->size);
	}
	c->compartment = take32(&r);
	c->what = take16(&r);
	c->whole = !r.bad && r.at == size;
}

/* A list with one tower. The kernel's question holds the first floors of it. */
static uint32_t answer_map(const uint8_t *ask, uint8_t *out)
{
	const uint32_t tower = word(ask + 8), name = sizeof(PORT_NAME);
	const uint32_t head[] = { 1, 4, 0, 1, 0x20000, tower - 1 + name, tower - 1 + name };
	const uint16_t name_size = (uint16_t)name;
	uint32_t at = 20;

	memset(out, 0, at);
	memcpy(out + at, head, sizeof(head));
	at += sizeof(head);
	memcpy(out + at, ask + 16, tower - 3); /* all but the size and the text of an empty name */
	at += tower - 3;
	memcpy(out + at, &name_size, 2);
	memcpy(out + at + 2, PORT_NAME, name);
	at = (at + 2 + name + 3) & ~3U;
	memset(out + at, 0, 4);
	return at + 4;
}

static void answer(const struct server *server, struct message *m)
{
	uint32_t *head = (uint32_t *)m->data, size = 4;
	uint8_t body[1024] = { 0 };

	if (head[0] == 1) { /* bind: the same message, with a status */
		head[2] = 0;
		return;
	}
	if (server->is_mapper) {
		maps++;
		size = head[5] == PROCEDURE_MAP ? answer_map(m->data + 0x40, body) : 4;
	} else if (head[5] == PROCEDURE_CHANGE && change_count < MAX_CALLS && !refuse_next) {
		read_change(m->data + 0x40, m->length - 0x40U, &changes[change_count]);
		__sync_synchronize();
		change_count++;
	}
	head[0] = 3; /* the call number stays where it is */
	head[2] = 0;
	if (!server->is_mapper && refuse_next) {
		refuse_next = 0;
		head[0] = 2;
		head[2] = 1702;
	}
	head[4] = head[5] = 0;
	memcpy(m->data + 0x18, body, size);
	m->length = (uint16_t)(0x18 + size);
	m->total = (uint16_t)(0x28 + m->length);
}

static void *serve(void *arg)
{
	const struct server *server = arg;
	static __thread struct message m;
	uint64_t room, client;

	for (;;) {
		room = sizeof(m);
		if (CALL("NtAlpcSendWaitReceivePort", server->port, 0, 0, 0, PTR(&m), PTR(&room), 0, 0))
			return NULL;
		if ((m.type & 0xff) == CONNECTION_REQUEST) {
			if (!server->is_mapper) {
				connections++;
				kernel_connections += !!(m.type & KERNEL_MESSAGE);
			}
			m.length = 0;
			m.total = 0x28;
			if (CALL("NtAlpcAcceptConnectPort", PTR(&client), server->port, 0, 0, 0, 0, PTR(&m), 0, 1))
				printf("accept failed\n");
		} else if ((m.type & 0xff) == REQUEST) {
			answer(server, &m);
			if (CALL("NtAlpcSendWaitReceivePort", server->port, RELEASE, PTR(&m), 0, 0, 0, 0, 0))
				printf("answer failed\n");
		}
	}
}

static void start_server(struct server *server)
{
	struct object_name name;
	char path[64];

	snprintf(path, sizeof(path), "\\RPC Control\\%s", server->name);
	check(CALL("NtAlpcCreatePort", PTR(&server->port), name_object(&name, path), 0) == SUCCESS, "a port");
	check(!pthread_create(&server->thread, NULL, serve, server), "a thread that serves");
}

/* ---- Who may register ---- */

struct sid_and_attributes {
	uint64_t sid;
	uint32_t attributes, pad;
};

/* This program becomes SYSTEM in the group @service. */
static void become(const void *service_sid)
{
	static const uint8_t system[] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
	static const uint8_t source[16] = "GBTEST  ";
	const uint64_t logon = 0x3e7, never = INT64_MAX, owner = PTR(system);
	const struct sid_and_attributes user = { PTR(system), 0, 0 };
	const struct { uint32_t count, pad; struct sid_and_attributes one; } groups = { 1, 0, { PTR(service_sid), 7, 0 } };
	const struct { uint32_t count, luid[2], attributes; } privileges = { 1, { 23, 0 }, 3 };
	uint64_t token = 0, access[2] = { 0 };

	check(CALL("NtCreateToken", PTR(&token), 0xf01ff, 0, 1, PTR(&logon), PTR(&never), PTR(&user), PTR(&groups),
		   PTR(&privileges), PTR(&owner), PTR(&owner), 0, PTR(source)) == SUCCESS, "a token");
	access[0] = token;
	check(CALL("NtSetInformationProcess", (uint64_t)-1, 9 /* ProcessAccessToken */, PTR(access), sizeof(access)) == SUCCESS,
	      "the program gets it");
	handle_op(GB_HANDLE_OP_CLOSE, token, "close the token");
}

static uint32_t request(uint32_t code, void *data, uint32_t size, uint64_t *used)
{
	uint64_t io[2] = { 0 };
	uint32_t status = CALL("NtDeviceIoControlFile", nsi, 0, 0, 0, PTR(io), code, PTR(data), size, PTR(data), size);

	*used = io[1];
	return status;
}

static struct module_id module_id(uint32_t number)
{
	return (struct module_id){ sizeof(struct module_id), 0, 1, 0xeb004a00U + number, 0x9b1a, 0x11d4,
		{ 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } };
}

static uint32_t enroll(uint32_t module, uint32_t table, uint64_t *handle)
{
	const struct module_id id = module_id(module);
	uint64_t ask[9] = { [1] = PTR(&id), [2] = table, [8] = PTR(handle) }, used;
	const uint32_t status = request(REGISTER, ask, sizeof(ask), &used);

	check(status || used == sizeof(ask), "a registration says how much it used");
	return status;
}

static uint32_t leave(uint32_t module, uint32_t table, uint64_t handle)
{
	const struct module_id id = module_id(module);
	uint64_t ask[5] = { [1] = PTR(&id), [2] = table, [3] = handle }, used;

	return request(DEREGISTER, ask, sizeof(ask), &used);
}

static void open_device(void)
{
	struct object_name name;
	uint64_t io[2];

	check(CALL("NtCreateFile", PTR(&nsi), 0x100000, name_object(&name, "\\Device\\Nsi"), PTR(io), 0, 0, 3, 1, 0, 0,
		   0) == SUCCESS, "open the device");
}

/* Waits until the kernel has called @count times, and a little longer for a call too many. */
static int calls_are(int count)
{
	int i;

	for (i = 0; i < 40 && change_count < count; i++)
		usleep(50000);
	usleep(300000);
	return change_count == count;
}

static const struct change *find(uint32_t module, uint32_t table, uint32_t what, const char *address)
{
	const uint32_t ip = inet_addr(address);
	int i;

	for (i = 0; i < change_count; i++) {
		const struct change *c = &changes[i];
		const uint32_t at = table == ADDRESSES ? 8 : 4; /* where the key has the address */

		if (c->module == module && c->table == table && c->what == what && c->key_size > at + 4 &&
		    word(c->key + at) == ip)
			return c;
	}
	return NULL;
}

int main(void)
{
	static const uint32_t service_numbers[] = { 80, 2310782386U, 4237065203U, 3688974353U, 390202159U, 3511571085U };
	static const uint32_t other_numbers[] = { 80, 1, 2, 3, 4, 5 };
	static struct server mapper = { .name = "epmapper", .is_mapper = 1 }, server = { .name = PORT_NAME };
	struct { uint8_t head[8]; uint32_t numbers[6]; } sid = { { 1, 6, 0, 0, 0, 0, 0, 5 }, { 0 } };
	uint64_t addresses = 0, routes = 0, cards = 0, none = 0;
	const struct change *c;
	sigset_t children;

	setvbuf(stdout, NULL, _IONBF, 0);
	sigemptyset(&children);
	sigaddset(&children, SIGCHLD);
	pthread_sigmask(SIG_BLOCK, &children, NULL); /* system() must not interrupt the servers */
	dev = open("/dev/glassbone", O_RDWR);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	open_device();
	memcpy(sid.numbers, other_numbers, sizeof(sid.numbers));
	become(&sid);
	check(enroll(IPV4, ADDRESSES, &none) == ACCESS_DENIED, "another service may not register");
	check(leave(IPV4, ADDRESSES, 1) == ACCESS_DENIED, "nor end a registration");
	memcpy(sid.numbers, service_numbers, sizeof(sid.numbers));
	become(&sid);
	start_server(&mapper);
	start_server(&server);
	check(enroll(IPV4, 99, &none) == INVALID_PARAMETER, "a table that does not tell about changes");
	check(enroll(0x77, 1, &none) == NOT_SUPPORTED, "an unknown module");
	check(leave(IPV4, ADDRESSES, 0x1234) == INVALID_PARAMETER, "a handle that does not exist");
	check(enroll(IPV4, ADDRESSES, &addresses) == SUCCESS && addresses, "register for the addresses");
	check(enroll(IPV4, ROUTES, &routes) == SUCCESS && routes && routes != addresses, "register for the routes");
	check(enroll(NDIS, 0, &cards) == SUCCESS, "register for the cards");
	check(calls_are(0) && !connections, "nothing has changed yet");

	check(!system("ip addr add 127.77.0.2/32 dev lo"), "a new address");
	check(calls_are(2), "one call for the address and one for its route");
	check(connections == 1 && kernel_connections == 1 && maps == 1, "they come from the kernel, on one connection");
	c = find(IPV4, ADDRESSES, ADDED, "127.77.0.2");
	check(c && c->whole && c->key_size == 16 && c->compartment == 1, "the address came");
	check(c && word(c->key + 4) == 24U << 16 && !c->size && !c->part, "on the loopback card, without a value");
	c = find(IPV4, ROUTES, ADDED, "127.77.0.2");
	check(c && c->whole && c->key_size == 48 && c->key[8] == 32, "the route came");

	change_count = 0;
	check(!system("ip addr change 127.77.0.2/32 dev lo valid_lft 5000 preferred_lft 4000"), "a new lifetime");
	check(calls_are(1), "one call for it");
	c = find(IPV4, ADDRESSES, CHANGED, "127.77.0.2");
	check(c && c->whole && !c->part && !c->offset && c->size == 8, "it says which part of the entry is new");
	check(c && word(c->value) <= 5000 && word(c->value) > 4900 && word(c->value + 4) <= 4000, "and the value");
	change_count = 0;
	check(!system("ip addr change 127.77.0.2/32 dev lo valid_lft 4990 preferred_lft 3990"), "time goes by");
	check(calls_are(0), "that is no change");

	refuse_next = 1;
	check(leave(IPV4, ROUTES, routes) == SUCCESS, "end the registration for the routes");
	check(!system("ip addr del 127.77.0.2/32 dev lo"), "the address goes");
	check(calls_are(1), "one call only");
	check(!refuse_next && connections == 2 && maps == 2, "the kernel connects again after a failed call");
	c = find(IPV4, ADDRESSES, REMOVED, "127.77.0.2");
	check(c && c->whole && !c->size, "the address went");
	check(leave(IPV4, ROUTES, routes) == INVALID_PARAMETER, "a registration ends once");

	change_count = 0;
	handle_op(GB_HANDLE_OP_CLOSE, nsi, "close the device");
	check(!system("ip addr add 127.77.0.3/32 dev lo && ip addr del 127.77.0.3/32 dev lo"), "another address");
	check(calls_are(0), "registrations end with the file");
	printf("network_changes: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
