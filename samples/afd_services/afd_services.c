// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -pthread -Wall -Wextra -Werror -Iinclude samples/afd_services/afd_services.c -o afd_services
 * Run under timeout 15 in a guest with glassbone.ko. Only this program's
 * loopback server and kernel AFD client exchange data. No external hosts.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>
#include "glassbone_uapi.h"

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "FAIL afd_services pid=%ld line=%d %s\n", (long)getpid(), __LINE__, #x); \
	exit(1); \
} } while (0)
#define CALL(s, ...) invoke((struct gb_service_lookup){ .name = s }, \
			      (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define INVALID_HANDLE ((int32_t)0xc0000008)
#define INVALID_PARAMETER ((int32_t)0xc000000d)
#define ACCESS_DENIED ((int32_t)0xc0000022)
#define ACCESS_VIOLATION ((int32_t)0xc0000005)
#define BUFFER_TOO_SMALL ((int32_t)0xc0000023)
#define UNSUPPORTED ((int32_t)0xc00000bb)
#define INVALID_REQUEST ((int32_t)0xc0000010)
#define TYPE_MISMATCH ((int32_t)0xc0000024)
#define WAIT_TIMEOUT 0x102
#define PENDING 0x103
#define NOT_FOUND ((int32_t)0xc0000225)
#define CANCELLED ((int32_t)0xc0000120)

static int fd;
struct iosb { int32_t status; uint32_t reserved; uint64_t count; };
struct ea {
	uint32_t next;
	uint8_t flags, name_len;
	uint16_t length;
	char name[16];
	uint32_t endpoint_flags, group, family, type, protocol, device_len;
};
struct poll_data {
	int64_t timeout;
	uint32_t count, unique;
	struct { uint64_t handle; uint32_t mask; int32_t status; } item[2];
};
struct buffer { uint32_t length, reserved; uint64_t address; };
struct request { uint64_t vec; uint32_t count, flags, tdi; };
struct address { uint8_t san; uint64_t root, leaf; struct sockaddr_in remote; };
_Static_assert(sizeof(struct ea) == 48 && sizeof(struct address) == 40 &&
	       sizeof(struct request) == 24 && sizeof(struct poll_data) == 48,
	       "x64 transport ABI");

static int32_t invoke(struct gb_service_lookup lookup, struct gb_service_call req)
{
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) == 0 && lookup.service >= 0);
	req.service = lookup.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) == 0);
	return req.nt_status;
}

static void release(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0);
}

static uint64_t create_file(int helper, const struct ea *ea, uint32_t grant, uint32_t n,
			    int32_t expected)
{
	static const uint16_t device[] = u"\\Device\\Afd\\Endpoint";
	static const uint16_t control_device[] = u"\\Device\\Afd\\AsyncConnectHlp";
	uint16_t bytes = helper ? sizeof(control_device) : sizeof(device);
	struct { uint16_t len, max; uint32_t pad; uint64_t data; } name = {
		bytes - 2, bytes, 0, PTR(helper ? control_device : device)
	};
	uint64_t oa[6] = { sizeof(oa), 0, PTR(&name), 0x40 };
	uint64_t h = 0;
	struct iosb io = { .status = -1 };
	int32_t st = CALL("NtCreateFile", PTR(&h), grant, PTR(oa), PTR(&io), 0, 0, 3, 3,
			 0, PTR(ea), n);

	if (st != expected)
		fprintf(stderr, "NtCreateFile got %08x expected %08x\n", (unsigned)st, (unsigned)expected);
	CHECK(st == expected && st == io.status && !io.reserved);
	CHECK(expected ? !h : h && io.count == 1);
	return h;
}

static uint64_t create(struct ea ea, uint32_t grant, uint32_t n, int32_t expected)
{
	return create_file(0, &ea, grant, n, expected);
}

static uint64_t control(uint64_t h, uint64_t ev, uint32_t code,
			const void *in, uint32_t len, void *out, uint32_t size, int32_t expected)
{
	struct iosb io = { .status = -1 };
	int32_t st = CALL("NtDeviceIoControlFile", h, ev, 0, 0, PTR(&io), code, PTR(in),
			 len, PTR(out), size);

	if (st != expected)
		fprintf(stderr, "AFD %x got %08x expected %08x\n", code, (unsigned)st, (unsigned)expected);
	CHECK(st == expected);
	if (st >= 0)
		CHECK(io.status == st && io.reserved == 0);
	return io.count;
}

static void poll_one(uint64_t h, uint64_t second, uint32_t mask, int32_t expected)
{
	struct poll_data p = { .count = 1, .timeout = expected == WAIT_TIMEOUT ? 0 : -10000000 };
	uint32_t n = 32;

	p.item[0].handle = h;
	p.item[0].mask = mask;
	if (second) {
		p.item[1].handle = second;
		p.item[1].mask = 1;
		p.count++;
		n += 16;
	}
	if (expected == WAIT_TIMEOUT) {
		CHECK(control(h, 0, 0x12024, &p, n, &p, n, expected) == 16 && !p.count);
	} else {
		CHECK(control(h, 0, 0x12024, &p, n, &p, n, expected) == 32 && p.count == 1);
		CHECK(p.item[0].handle == h && p.item[0].mask == mask && !p.item[0].status);
	}
}

struct poll_job {
	uint64_t h;
	struct iosb io;
	int32_t st;
};

static void *poll_thread(void *arg)
{
	struct poll_job *job = arg;
	struct poll_data p = { .timeout = -20000000, .count = 1 };

	p.item[0].handle = job->h;
	p.item[0].mask = 1;
	job->st = CALL("NtDeviceIoControlFile", job->h, 0, 0, 0, PTR(&job->io),
		       0x12024, PTR(&p), 32, PTR(&p), 32);
	return NULL;
}

static void cancel_poll(uint64_t h)
{
	pthread_t worker;
	struct poll_job job = { .h = h };
	struct iosb result = {};
	int32_t st = NOT_FOUND;

	CHECK(!pthread_create(&worker, NULL, poll_thread, &job));
	CHECK(CALL("NtCancelIoFile", h, PTR(&result)) == 0);
	CHECK(CALL("NtCancelIoFileEx", h, PTR(&result), PTR(&result)) == NOT_FOUND);
	/* Synchronize on the specific outstanding IOSB, independent of scheduling. */
	for (int i = 0; i < 250 && st == NOT_FOUND; i++) {
		st = CALL("NtCancelIoFileEx", h, PTR(&job.io), PTR(&result));
		if (st == NOT_FOUND)
			usleep(1000);
	}
	CHECK(!pthread_join(worker, NULL) && !st && !result.status);
	CHECK(job.st == CANCELLED && job.io.status == CANCELLED && !job.io.count);
	CHECK(CALL("NtCancelIoFileEx", h, PTR(&job.io), PTR(&result)) == NOT_FOUND);
}

static void helper_connect(struct ea ea, uint64_t ev, uint64_t readonly, struct sockaddr_in loop)
{
	uint64_t helper, h, port = 0, key = 0, context = 0;
	struct { uint64_t port, key; } binding = { .key = 0x3210 };
	struct iosb io = {}, inner = {}, completion = {};
	struct address request = {};
	struct sockaddr_in addr = {};
	socklen_t size = sizeof(addr);
	int64_t timeout = -20000000;
	int32_t st;
	int server, peer;

	server = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(server >= 0 && !bind(server, (void *)&loop, sizeof(loop)));
	CHECK(!getsockname(server, (void *)&loop, &size) && loop.sin_port && !listen(server, 1));
	create_file(1, &ea, 3, sizeof(ea), UNSUPPORTED);
	helper = create_file(1, NULL, 0xc0100000U, 0, 0);
	h = create(ea, 3, sizeof(ea), 0);
	request.remote = loop;
	request.leaf = readonly;
	control(helper, 0, 0x12007, &request, sizeof(request), NULL, 0, ACCESS_DENIED);
	request.leaf = helper;
	control(helper, 0, 0x12007, &request, sizeof(request), NULL, 0, ACCESS_DENIED);
	request.leaf = ev;
	control(helper, 0, 0x12007, &request, sizeof(request), NULL, 0, TYPE_MISMATCH);
	request.leaf = h;
	control(helper, 0, 0x12007, &request, sizeof(request), &inner, 1, BUFFER_TOO_SMALL);
	control(helper, 0, 0x1202f, NULL, 0, &addr, sizeof(addr), INVALID_REQUEST);
	CHECK(!CALL("NtCreateIoCompletion", PTR(&port), 1, 0, 1));
	binding.port = port;
	CHECK(CALL("NtSetInformationFile", helper, PTR(&io), PTR(&binding), sizeof(binding), 30)
	      == ACCESS_DENIED);
	release(port);
	CHECK(!CALL("NtCreateIoCompletion", PTR(&port), 0x1f0003, 0, 1));
	binding.port = port;
	CHECK(!CALL("NtSetInformationFile", helper, PTR(&io), PTR(&binding), sizeof(binding), 30));
	CHECK(CALL("NtSetInformationFile", helper, PTR(&io), PTR(&binding), sizeof(binding), 30)
	      == INVALID_PARAMETER);
	io.status = inner.status = -1;
	st = CALL("NtDeviceIoControlFile", helper, 0, 0, 0x1234, PTR(&io), 0x12007,
		  PTR(&request), sizeof(request), PTR(&inner), sizeof(inner));
	CHECK(st == 0 || st == PENDING);
	CHECK(!CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&completion), PTR(&timeout)));
	CHECK(key == binding.key && context == 0x1234 && !completion.status && !completion.count);
	CHECK(!io.status && !io.count && !inner.status);
	/* The low event bit suppresses an otherwise eligible completion. */
	{
		struct poll_data p = { .count = 1 };

		p.item[0].handle = h;
		p.item[0].mask = 4;
		CHECK(control(helper, ev | 1, 0x12024, &p, 32, &p, 32, 0) == 32);
	}
	release(helper);
	peer = accept4(server, (void *)&addr, &size, SOCK_CLOEXEC);
	CHECK(peer >= 0 && addr.sin_port && addr.sin_addr.s_addr == loop.sin_addr.s_addr);
	CHECK(control(h, 0, 0x1203f, NULL, 0, &addr, sizeof(addr), 0) == sizeof(addr));
	CHECK(addr.sin_port == loop.sin_port && addr.sin_addr.s_addr == loop.sin_addr.s_addr);
	poll_one(h, 0, 4, 0);
	cancel_poll(h);
	timeout = 0;
	CHECK(CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&completion),
		   PTR(&timeout)) == WAIT_TIMEOUT);
	close(peer);
	close(server);
	release(h);
	release(port);
}

/* Linux accepts the first connection to a zero-backlog listener, then
 * holds back further SYNs until it is drained. No network policy changes
 * or other processes are involved. Exercise genuinely pending operations.
 */
static void pending_connect(struct ea ea, uint64_t event, struct sockaddr_in loop)
{
	uint64_t port = 0;
	int server, filler;
	socklen_t len = sizeof(loop);
	struct timeval cap = { .tv_sec = 1 };

	server = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	filler = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(server >= 0 && filler >= 0 && !bind(server, (void *)&loop, len));
	CHECK(!getsockname(server, (void *)&loop, &len) && loop.sin_port && !listen(server, 0));
	CHECK(!setsockopt(filler, SOL_SOCKET, SO_SNDTIMEO, &cap, sizeof(cap)));
	CHECK(!connect(filler, (void *)&loop, len));
	CHECK(!CALL("NtCreateIoCompletion", PTR(&port), 0x1f0003, 0, 1));
	for (unsigned i = 0; i < 5; i++) {
		uint64_t helper = create_file(1, NULL, 0xc0100000U, 0, 0);
		uint64_t h = create(ea, 3, sizeof(ea), 0);
		struct address req = { .leaf = h, .remote = loop };
		uint64_t binding[2] = { port, 0x900 + i }, key = 0, context = 0;
		struct iosb io = {}, result = {}, packet = {}, cancel = {};
		int32_t st, expected = i == 4 ? 0 : CANCELLED;
		int64_t timeout = -30000000;
		int32_t state[2] = {};

		CHECK(!CALL("NtSetInformationFile", helper, PTR(&io), PTR(binding), sizeof(binding), 30));
		st = CALL("NtDeviceIoControlFile", helper, event, 0, 17 + i, PTR(&io), 0x12007,
			  PTR(&req), sizeof(req), PTR(&result), sizeof(result));
		CHECK(st == PENDING && io.status == PENDING);
		CHECK(!CALL("NtQueryEvent", event, 0, PTR(state), sizeof(state), 0) && !state[1]);
		switch (i) {
		case 0:
			CHECK(CALL("NtCancelIoFileEx", helper, PTR(&packet), PTR(&cancel)) == NOT_FOUND);
			CHECK(!CALL("NtCancelIoFileEx", helper, PTR(&io), PTR(&cancel)));
			break;
		case 1:
			CHECK(!CALL("NtCancelIoFile", helper, PTR(&cancel)));
			break;
		case 2:
			release(h);
			h = 0;
			break;
		case 3:
			release(helper);
			helper = 0;
			break;
		default: {
			int first = accept4(server, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);

			CHECK(first >= 0);
			close(first);
			break;
		}
		}
		CHECK(!CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&packet),
			    PTR(&timeout)));
		CHECK(key == binding[1] && context == 17 + i && packet.status == expected);
		CHECK(io.status == expected && result.status == expected && !io.count && !packet.count);
		CHECK(!CALL("NtQueryEvent", event, 0, PTR(state), sizeof(state), 0) && state[1] == 1);
		timeout = 0;
		CHECK(CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&packet),
			   PTR(&timeout)) == WAIT_TIMEOUT);
		if (h)
			release(h);
		if (helper)
			release(helper);
	}
	release(port);
	close(filler);
	close(server);
}

int main(void)
{
	struct ea ea = { .name_len = 15, .length = 24, .name = "AfdOpenPacketXX",
			 .family = AF_INET, .type = SOCK_STREAM, .protocol = IPPROTO_TCP };
	struct sockaddr_in loop = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr_in local = {}, addr = {};
	struct { uint32_t sharing; struct sockaddr_in addr; } bind_req = { .addr = loop };
	struct address conn = { .remote = loop };
	struct { uint32_t type, pad; uint64_t value; } option = { 2, 0, 1 };
	uint32_t value = 1;
	struct { uint32_t type, level, code; uint8_t endpoint; uint64_t data, len; } transport = {
		3, 0, 0x8004667eU, 1, PTR(&value), sizeof(value)
	};
	uint8_t reuse = 1;
	struct { uint32_t type, level, code; uint8_t endpoint; uint64_t data, len; } defer = {
		1, 0xffff, 0x3007, 1, PTR(&reuse), 1
	};
	struct poll_data invalid = { .count = UINT32_MAX };
	struct { uint32_t mode, pad; int64_t timeout; } shutdown_send = { .mode = 1 };
	uint8_t sent[32], received[32] = {}, echo[32] = {}, ctx[32];
	struct buffer vec[2] = { { 7, 0, PTR(received) }, { 25, 0, PTR(received + 7) } };
	struct request req = { .vec = PTR(vec), .count = 2, .tdi = 0x20 };
	uint64_t h, ev, readonly, dup = 0, weak_ev;
	int32_t state[2] = {};
	int server, peer;
	socklen_t addr_len = sizeof(loop);

	alarm(12);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	create(ea, 3, sizeof(ea) - 1, INVALID_PARAMETER);
	ea.length = 99;
	create(ea, 3, sizeof(ea), INVALID_PARAMETER);
	ea.length = 24;
	ea.name[0] = 'X';
	create(ea, 3, sizeof(ea), INVALID_PARAMETER);
	ea.name[0] = 'A';
	ea.type = SOCK_RAW;
	create(ea, 3, sizeof(ea), UNSUPPORTED);
	ea.type = SOCK_STREAM;
	h = create(ea, 0xc0100000U, sizeof(ea), 0);
	readonly = create(ea, 1, sizeof(ea), 0);
	CHECK(CALL("NtCreateEvent", PTR(&ev), 0x100003, 0, 0, 0) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&weak_ev), 1, 0, 0, 0) == 0);
	helper_connect(ea, ev, readonly, loop);
	pending_connect(ea, ev, loop);
	control(h, weak_ev, 0x1203b, &option, sizeof(option), NULL, 0, ACCESS_DENIED);
	control(readonly, 0, 0x1203b, &option, sizeof(option), NULL, 0, ACCESS_DENIED);
	control(h, 0, 0x12004, NULL, 0, NULL, 0, INVALID_REQUEST);
	control(h, 0, 0x12024, &invalid, sizeof(invalid), &invalid, sizeof(invalid), INVALID_PARAMETER);
	invalid.count = 1;
	invalid.item[0].handle = ev;
	control(h, 0, 0x12024, &invalid, 32, &invalid, 32, TYPE_MISMATCH);
	control(h, 0, 0x12003, &bind_req, sizeof(bind_req) - 1, &local, sizeof(local), INVALID_PARAMETER);
	control(h, 0, 0x12003, &bind_req, sizeof(bind_req), &local, 1, BUFFER_TOO_SMALL);
	bind_req.addr.sin_port = htons(12345);
	control(h, 0, 0x12003, &bind_req, sizeof(bind_req), &local, sizeof(local), UNSUPPORTED);
	bind_req.addr.sin_port = 0;
	/* The normal bind claims a port at once. The provider's one-byte
	 * SO_REUSE_UNICASTPORT request must defer allocation until connect.
	 */
	dup = create(ea, 3, sizeof(ea), 0);
	CHECK(control(dup, 0, 0x12003, &bind_req, sizeof(bind_req), &local, sizeof(local), 0)
	      == sizeof(local) && local.sin_port);
	release(dup);
	dup = 0;
	control(readonly, 0, 0x120bf, &defer, sizeof(defer), NULL, 0, ACCESS_DENIED);
	defer.len = 2;
	control(h, 0, 0x120bf, &defer, sizeof(defer), NULL, 0, INVALID_PARAMETER);
	defer.len = sizeof(value);
	value = 0;
	defer.data = PTR(&value);
	control(h, 0, 0x120bf, &defer, sizeof(defer), NULL, 0, 0);
	defer.data = PTR(&reuse);
	defer.len = 1;
	control(h, 0, 0x120bf, &defer, sizeof(defer), NULL, 0, 0);
	defer.type = 2;
	defer.data = defer.len = 0;
	CHECK(control(h, 0, 0x120bf, &defer, sizeof(defer), &value, sizeof(value), 0) == sizeof(value));
	CHECK(value == 1);
	CHECK(control(h, ev | 1, 0x12003, &bind_req, sizeof(bind_req), &local, sizeof(local), 0)
	      == sizeof(local));
	CHECK(local.sin_addr.s_addr == loop.sin_addr.s_addr && !local.sin_port);
	CHECK(CALL("NtQueryEvent", ev, 0, PTR(state), sizeof(state), 0) == 0 && state[1] == 1);
	CHECK(control(h, 0, 0x1202f, NULL, 0, &addr, sizeof(addr), 0) == sizeof(addr));
	CHECK(addr.sin_port == local.sin_port && addr.sin_addr.s_addr == local.sin_addr.s_addr);
	control(h, 0, 0x1203b, &option, sizeof(option), NULL, 0, 0);
	option.value = 0;
	CHECK(control(h, 0, 0x1207b, &option, sizeof(option), &option, sizeof(option), 0) == sizeof(option));
	CHECK(option.value == 1);
	control(h, 0, 0x120bf, &transport, sizeof(transport) - 1, NULL, 0, INVALID_PARAMETER);
	control(readonly, 0, 0x120bf, &transport, sizeof(transport), NULL, 0, ACCESS_DENIED);
	transport.data = UINT64_MAX;
	control(h, 0, 0x120bf, &transport, sizeof(transport), NULL, 0, ACCESS_VIOLATION);
	transport.data = PTR(&value);
	control(h, 0, 0x120bf, &transport, sizeof(transport), NULL, 0, 0);
	transport.type = 1;
	transport.level = 0xffff;
	transport.code = 8;
	control(h, 0, 0x120bf, &transport, sizeof(transport), NULL, 0, 0);
	transport.type = 2;
	transport.code = 0x1008;
	transport.data = transport.len = 0;
	value = 0;
	CHECK(control(h, 0, 0x120bf, &transport, sizeof(transport), &value, sizeof(value), 0) == sizeof(value));
	CHECK(value == SOCK_STREAM);

	CHECK(getrandom(sent, sizeof(sent), 0) == sizeof(sent));
	control(h, 0, 0x12047, sent, sizeof(sent), NULL, 0, 0);
	CHECK(control(h, 0, 0x12043, NULL, 0, ctx, sizeof(ctx), 0) == sizeof(ctx));
	CHECK(!memcmp(sent, ctx, sizeof(ctx)));
	CHECK(CALL("NtDuplicateObject", UINT64_MAX, h, UINT64_MAX, PTR(&dup), 0, 0, 2) == 0 && dup);
	release(h);
	control(h, 0, 0x12043, NULL, 0, ctx, sizeof(ctx), INVALID_HANDLE);
	h = dup;
	CHECK(control(h, 0, 0x12043, NULL, 0, ctx, sizeof(ctx), 0) == sizeof(ctx));
	CHECK(!memcmp(sent, ctx, sizeof(ctx)));

	server = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(server >= 0 && bind(server, (void *)&loop, sizeof(loop)) == 0);
	CHECK(getsockname(server, (void *)&loop, &addr_len) == 0 && loop.sin_port);
	CHECK(listen(server, 1) == 0);
	conn.remote = loop;
	conn.remote.sin_family = AF_UNSPEC;
	control(h, 0, 0x12007, &conn, sizeof(conn), NULL, 0, UNSUPPORTED);
	conn.remote = loop;
	control(h, 0, 0x12007, &conn, sizeof(conn), NULL, 0, 0);
	CHECK(control(h, 0, 0x1202f, NULL, 0, &local, sizeof(local), 0) == sizeof(local));
	CHECK(local.sin_addr.s_addr == loop.sin_addr.s_addr && local.sin_port);
	peer = accept4(server, (void *)&addr, &addr_len, SOCK_CLOEXEC);
	CHECK(peer >= 0 && addr.sin_port == local.sin_port && addr.sin_addr.s_addr == loop.sin_addr.s_addr);
	close(server);
	CHECK(control(h, 0, 0x1203f, NULL, 0, &addr, sizeof(addr), 0) == sizeof(addr));
	CHECK(addr.sin_port == loop.sin_port && addr.sin_addr.s_addr == loop.sin_addr.s_addr);
	poll_one(h, readonly, 4, 0);
	transport.code = 0x1007;
	CHECK(control(h, 0, 0x120bf, &transport, sizeof(transport), &value, sizeof(value), 0) == sizeof(value));
	CHECK(!value);
	poll_one(h, 0, 1, WAIT_TIMEOUT);
	req.count = UINT32_MAX;
	control(h, 0, 0x12017, &req, sizeof(req), NULL, 0, INVALID_PARAMETER);
	req.count = 2;
	req.vec = UINT64_MAX;
	control(h, 0, 0x12017, &req, sizeof(req), NULL, 0, ACCESS_VIOLATION);
	req.vec = PTR(vec);

	CHECK(send(peer, sent, sizeof(sent), MSG_NOSIGNAL) == sizeof(sent));
	poll_one(h, readonly, 1, 0);
	CHECK(control(h, 0, 0x12017, &req, sizeof(req), NULL, 0, 0) == sizeof(sent));
	CHECK(memcmp(sent, received, sizeof(sent)) == 0);
	req.tdi = 0;
	CHECK(control(h, 0, 0x1201f, &req, sizeof(req), NULL, 0, 0) == sizeof(sent));
	CHECK(recv(peer, echo, sizeof(echo), MSG_WAITALL) == sizeof(echo));
	CHECK(memcmp(sent, echo, sizeof(sent)) == 0);
	control(h, 0, 0x1202b, &shutdown_send, sizeof(shutdown_send), NULL, 0, 0);
	CHECK(recv(peer, echo, 1, 0) == 0);
	CHECK(send(peer, sent, 1, MSG_NOSIGNAL) == 1);
	poll_one(h, 0, 1, 0);
	CHECK(control(h, 0, 0x12017, &req, sizeof(req), NULL, 0, 0) == 1);
	CHECK(received[0] == sent[0]);
	close(peer);
	poll_one(h, 0, 8, 0);
	CHECK(control(h, 0, 0x12017, &req, sizeof(req), NULL, 0, 0) == 0);
	release(h);
	release(readonly);
	release(ev);
	release(weak_ev);
	close(fd);
	puts("PASS afd_services: inline/pending connect, IOCP, cancellation/close, bind, context, grants, event, poll, loopback echo, EOF");
	return 0;
}
