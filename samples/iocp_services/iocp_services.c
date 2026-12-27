// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K6b I/O Completion, WaitCompletionPacket, and WorkerFactory
 * subsystem of glassbone.ko:
 *   - IoCompletion / WaitCompletionPacket / TpWorkerFactory Object Manager types
 *   - NtCreateIoCompletion / NtSetIoCompletion / NtSetIoCompletionEx /
 *     NtRemoveIoCompletion / NtRemoveIoCompletionEx / NtQueryIoCompletion
 *   - NtAssociateWaitCompletionPacket on unsignaled + signaled kernel Event & Timer
 *     (verifying native Ring-0 firing from nt_ke.c on Event signal & hrtimer expiry!)
 *   - NtCancelWaitCompletionPacket (armed cancel -> SUCCESS, queued remove -> SUCCESS,
 *     queued keep -> STATUS_PENDING, delivered or unassociated -> STATUS_CANCELLED)
 *   - NtCreateWorkerFactory / NtReleaseWorkerFactoryWorker /
 *     NtWaitForWorkViaWorkerFactory / NtQueryInformationWorkerFactory /
 *     NtSetInformationWorkerFactory / NtShutdownWorkerFactory
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o iocp_services iocp_services.c
 */
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS          0
#define STATUS_TIMEOUT          ((int32_t)0x00000102)
#define STATUS_PENDING          ((int32_t)0x00000103)
#define STATUS_CANCELLED        ((int32_t)0xC0000120)

struct iosb {
	int32_t  status;
	uint32_t pad;
	uint64_t info;
};

struct iocp_entry {
	uint64_t key;
	uint64_t apc;
	int32_t  status;
	uint32_t pad;
	uint64_t info;
};

struct ustr {
	uint16_t len;
	uint16_t max_len;
	uint32_t pad;
	uint64_t buf;
};

struct wf_basic {
	int64_t  timeout;
	int64_t  retry_timeout;
	int64_t  idle_timeout;
	uint8_t  paused;
	uint8_t  timer_set;
	uint8_t  queued_to_ex;
	uint8_t  may_create;
	uint8_t  create_in_progress;
	uint8_t  inserted;
	uint8_t  shutdown;
	uint8_t  pad0;
	uint32_t binding_count;
	uint32_t thread_min;
	uint32_t thread_max;
	uint32_t pending_workers;
	uint32_t waiting_workers;
	uint32_t total_workers;
	uint32_t release_count;
	int64_t  infinite_wait_goal;
	uint64_t start_routine;
	uint64_t start_param;
	uint64_t process_id;
	uint64_t stack_reserve;
	uint64_t stack_commit;
	int32_t  last_status;
	uint32_t pad1;
};

static int g_fd = -1;
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		g_fail++; \
	} \
} while (0)

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t svc_call(int32_t id, uint64_t a0, uint64_t a1, uint64_t a2,
			uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	req.args[0] = a0;
	req.args[1] = a1;
	req.args[2] = a2;
	req.args[3] = a3;
	req.args[4] = a4;
	req.args[5] = a5;
	req.args[6] = a6;
	req.args[7] = a7;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int32_t s_wf_new, s_wf_put, s_wf_ask, s_wf_end;

/* A value for a setting of a worker factory, the answer of Windows and what the factory then says */
struct wf_setting {
	uint32_t info_class, size;
	uint64_t value, value2;
	uint32_t status;
	uint32_t min, max, bindings;
	int64_t idle;
	uint64_t reserve, commit;
	const char *name;
};

#define WF_IDLE (-670000000)
static const struct wf_setting wf_settings[] = {
	{ 2, 8, 1, 0, 0xc000000d, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "idle time that is a date" },
	{ 2, 8, 0, 0, 0xc000000d, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "no idle time" },
	{ 2, 8, (uint64_t)-300000000LL, 0, 0, 0, 8, 0, -300000000, 0x40000, 0x2000, "idle time of 30 s" },
	{ 2, 8, (uint64_t)-1, 0, 0, 0, 8, 0, -10000000, 0x40000, 0x2000, "idle time of 100 ns" },
	{ 2, 8, 1ULL << 63, 0, 0, 0, 8, 0, -6000000000LL, 0x40000, 0x2000, "endless idle time" },
	{ 4, 4, 2, 0, 0, 2, 8, 0, WF_IDLE, 0x40000, 0x2000, "minimum" },
	{ 4, 4, 100, 0, 0, 100, 100, 0, WF_IDLE, 0x40000, 0x2000, "minimum above the maximum" },
	{ 5, 4, 0, 0, 0, 0, 0, 0, WF_IDLE, 0x40000, 0x2000, "maximum 0" },
	{ 5, 4, 0x10000, 0, 0, 0, 0x10000, 0, WF_IDLE, 0x40000, 0x2000, "maximum" },
	{ 3, 4, 0xffffffff, 0, 0, 0, 8, 0xffffffff, WF_IDLE, 0x40000, 0x2000, "one binding less than none" },
	{ 3, 4, 2, 0, 0, 0, 8, 2, WF_IDLE, 0x40000, 0x2000, "two bindings" },
	{ 9, 4, 0, 0, 0xc0000001, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "callback type 0" },
	{ 9, 4, 1, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "callback type 1" },
	{ 9, 4, 3, 0, 0xc0000001, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "callback type 3" },
	{ 9, 4, 4, 0, 0xc000000d, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "callback type 4" },
	{ 10, 16, 0x100000, 0x4000, 0, 0, 8, 0, WF_IDLE, 0x100000, 0x4000, "stack" },
	{ 10, 16, 0, 0x8000, 0, 0, 8, 0, WF_IDLE, 0, 0x8000, "stack without a reserve" },
	{ 10, 16, 0x12345, 0x1234, 0, 0, 8, 0, WF_IDLE, 0x12345, 0x1234, "stack of odd sizes" },
	{ 10, 16, ~0ULL, ~0ULL, 0, 0, 8, 0, WF_IDLE, ~0ULL, ~0ULL, "endless stack" },
	{ 10, 15, 0, 0, 0xc0000004, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "stack, 15 bytes" },
	{ 11, 4, 15, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "priority" },
	{ 6, 4, 1, 0, 0xc0000002, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "paused" },
	{ 8, 4, 100, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "thread goal" },
	{ 12, 4, 1, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "timeout waiters" },
	{ 14, 4, 3, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "soft maximum" },
	{ 15, 0, 0, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "no processors" },
	{ 15, 8, 0, 0, 0, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "processors" },
	{ 15, 16, 0, 0, 0xc00001af, 0, 8, 0, WF_IDLE, 0x40000, 0x2000, "processors of a second group" },
};

/* The sizes that each class takes, from 0 to 32 bytes, as one bit each */
static const struct { uint32_t info_class; uint64_t sizes; uint32_t otherwise; } wf_sizes[] = {
	{ 0, 0, 0xc0000003 }, { 1, 0, 0xc0000003 }, { 3, 1ULL << 4, 0xc0000004 }, { 4, 1ULL << 4, 0xc0000004 },
	{ 5, 1ULL << 4, 0xc0000004 }, { 6, 0, 0xc0000002 }, { 7, 0, 0xc0000003 }, { 8, 1ULL << 4, 0xc0000004 },
	{ 10, 1ULL << 16, 0xc0000004 }, { 11, 1ULL << 4, 0xc0000004 }, { 12, 1ULL << 4, 0xc0000004 },
	{ 13, 1ULL << 4, 0xc0000004 }, { 14, 1ULL << 4, 0xc0000004 }, { 16, 0, 0xc0000003 }, { 19, 0, 0xc0000003 },
};

static uint64_t wf_make(uint64_t port)
{
	uint64_t h = 0;
	struct gb_service_call req = { .service = (uint32_t)s_wf_new };

	req.args[0] = (uintptr_t)&h;
	req.args[1] = 0xf00ff;
	req.args[3] = port;
	req.args[4] = ~0ULL;
	req.args[5] = 0x140001000ULL;
	req.args[7] = 8;
	req.args[8] = 0x40000;
	req.args[9] = 0x2000;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0 || req.nt_status)
		return 0;
	return h;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op;

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static int ustr_eq(const struct ustr *u, const char *s)
{
	size_t n = strlen(s), i;
	const uint16_t *w = (const uint16_t *)(uintptr_t)u->buf;

	if (!w || u->len != n * 2)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] != (uint16_t)(unsigned char)s[i])
			return 0;
	}
	return 1;
}

struct start_check {
	struct gb_worker_start req;
	int result, error;
};

static void *get_start(void *opaque)
{
	struct start_check *claim = opaque;

	claim->result = ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &claim->req);
	claim->error = errno;
	return NULL;
}

struct wf_thread_ctx {
	int32_t s_wf_wait;
	uint64_t wf_h;
	uint64_t got_key;
	uint32_t got_zero_release;
	int32_t  final_st;
};

static void *wf_worker_fn(void *arg)
{
	struct wf_thread_ctx *c = arg;
	struct iocp_entry pkts[4];
	uint32_t n = 0;
	int32_t st;

	/* First wake: posted IOCP packet */
	memset(pkts, 0, sizeof(pkts));
	st = svc_call(c->s_wf_wait, c->wf_h, (uint64_t)(uintptr_t)pkts, 4,
		      (uint64_t)(uintptr_t)&n, 0, 0, 0, 0);
	if (st == STATUS_SUCCESS && n == 1)
		c->got_key = pkts[0].key;

	/* Second wake: ReleaseWorkerFactoryWorker (zeroed mini-packet) */
	memset(pkts, 0xAA, sizeof(pkts));
	n = 0;
	st = svc_call(c->s_wf_wait, c->wf_h, (uint64_t)(uintptr_t)pkts, 4,
		      (uint64_t)(uintptr_t)&n, 0, 0, 0, 0);
	if (st == STATUS_SUCCESS && n == 1 && pkts[0].key == 0 && pkts[0].apc == 0)
		c->got_zero_release = 1;

	/* Third wake: Shutdown -> STATUS_TIMEOUT */
	n = 99;
	c->final_st = svc_call(c->s_wf_wait, c->wf_h, (uint64_t)(uintptr_t)pkts, 4,
			       (uint64_t)(uintptr_t)&n, 0, 0, 0, 0);
	return NULL;
}

struct deferred_work {
	uint64_t message, port;
	uint32_t send_flags, flags;
};

struct deferred_message {
	uint16_t data, total, type, offset;
	uint64_t pid, tid;
	uint32_t id, reserved;
	uint64_t view, cookie;
};

_Static_assert(sizeof(struct deferred_work) == 24, "deferred work ABI");
_Static_assert(sizeof(struct deferred_message) == 48, "datagram ABI");

#define ALPC_PORT_WAITABLE 0x40000U /* waits count the queued messages, like a semaphore */

struct port_attributes {
	uint32_t flags, qos[3];
	uint64_t max_message, limits[5];
	uint32_t dup_types, reserved;
};

_Static_assert(sizeof(struct port_attributes) == 72, "ALPC_PORT_ATTRIBUTES ABI");

static const struct port_attributes waitable_port = {
	.flags = ALPC_PORT_WAITABLE, .max_message = 0x200,
};

static void test_deferred(uint64_t iocp)
{
	const int32_t create = svc_lookup("NtCreateWorkerFactory");
	const int32_t wait = svc_lookup("NtWaitForWorkViaWorkerFactory");
	const int32_t post = svc_lookup("NtSetIoCompletion");
	const int32_t swr = svc_lookup("NtAlpcSendWaitReceivePort");
	const int32_t query = svc_lookup("NtQueryIoCompletion");
	const int32_t poll = svc_lookup("NtWaitForSingleObject");
	const int32_t denied = (int32_t)0xc0000022, access_fault = (int32_t)0xc0000005;
	uint64_t wf = 0, limited = 0, port = 0, length;
	struct deferred_message tx = { .data = 8, .total = sizeof(tx), .type = 3, .cookie = 0x73656e64 }, rx = {};
	struct deferred_work work = { .message = (uintptr_t)&tx, .send_flags = 0x10000, .flags = 1 };
	struct iocp_entry out = {};
	uint32_t count = 0, depth = 0;
	int64_t zero = 0;
	int32_t st;
	void *guard;

	st = svc_call(svc_lookup("NtAlpcCreatePort"), (uintptr_t)&port, 0,
		      (uintptr_t)&waitable_port, 0, 0, 0, 0, 0);
	CHECK(!st && port, "create private port for worker deferred work");
	work.port = port;
	st = svc_call(create, (uintptr_t)&wf, 0x1f00ff, 0, iocp, UINT64_MAX, 0x140001000, 0, 1);
	CHECK(!st && wf, "create granted factory for deferred work");
	st = svc_call(create, (uintptr_t)&limited, 8, 0, iocp, UINT64_MAX, 0x140001000, 0, 1);
	CHECK(!st && limited, "create query-only factory");
	if (!port || !wf || !limited)
		goto done;
	st = svc_call(wait, limited, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
	CHECK(st == denied && !count, "no deferred work without WORKER_FACTORY_WAIT");
	st = svc_call(wait, 0, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
	CHECK(st == (int32_t)0xc0000008 && !count, "invalid factory cannot post a message");
	CHECK(svc_call(poll, port, 0, (uintptr_t)&zero, 0, 0, 0, 0, 0) == STATUS_TIMEOUT,
	      "access failures do not reach the port");
	guard = mmap(NULL, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	CHECK(guard != MAP_FAILED, "inaccessible work record");
	if (guard == MAP_FAILED)
		goto done;
	CHECK(!svc_call(post, iocp, 0xd1, 0xd2, 0, 0xd3, 0, 0, 0), "prequeue first work item");
	st = svc_call(wait, wf, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)guard, 0, 0, 0);
	CHECK(st == access_fault && !count, "faulting deferred record does not take a queue item");
	st = svc_call(query, iocp, 0, (uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0);
	CHECK(!st && depth == 1, "bad deferred work preserves queue depth");
	if (!depth)
		svc_call(post, iocp, 0xd1, 0xd2, 0, 0xd3, 0, 0, 0);
	work.message = (uintptr_t)guard;
	st = svc_call(wait, wf, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
	CHECK(st == access_fault && !count, "faulting nested send does not consume work");
	work.message = (uintptr_t)&tx;
	work.send_flags = 0x20000;
	st = svc_call(wait, wf, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
	CHECK(st == (int32_t)0xc000000d && !count, "synchronous request is not a deferred send");
	work.send_flags = 0x10000;
	st = svc_call(query, iocp, 0, (uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0);
	CHECK(!st && depth == 1, "malformed sends preserve queue depth");
	if (!depth)
		svc_call(post, iocp, 0xd1, 0xd2, 0, 0xd3, 0, 0, 0);
	work.flags = 0;
	work.message = (uintptr_t)guard;
	st = svc_call(wait, wf, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
	CHECK(!st && count == 1 && out.key == 0xd1 && out.info == 0xd3, "no send flag ignores stale message");
	munmap(guard, 4096);
	CHECK(svc_call(poll, port, 0, (uintptr_t)&zero, 0, 0, 0, 0, 0) == STATUS_TIMEOUT,
	      "inactive send leaves the listener idle");
	work.flags = 1;
	work.message = (uintptr_t)&tx;
	for (unsigned int i = 1; i <= 2; ++i) {
		tx.cookie++;
		count = 0;
		CHECK(!svc_call(post, iocp, 0xd2 + i, 0xd4, 0, 1, 0, 0, 0), "prequeue distinct work");
		st = svc_call(wait, wf, (uintptr_t)&out, 1, (uintptr_t)&count, (uintptr_t)&work, 0, 0, 0);
		CHECK(!st && count == 1 && out.key == 0xd2 + i, "worker receives original completion");
		length = sizeof(rx);
		st = svc_call(swr, port, 0, 0, 0, (uintptr_t)&rx, (uintptr_t)&length, 0, (uintptr_t)&zero);
		CHECK(!st && length == sizeof(rx) && rx.cookie == tx.cookie && rx.data == sizeof(tx.cookie),
		      "successful wait sends the matching ALPC datagram");
		/* Receiving a message does not take its signal back. */
		CHECK(!svc_call(poll, port, 0, (uintptr_t)&zero, 0, 0, 0, 0, 0) &&
		      svc_call(poll, port, 0, (uintptr_t)&zero, 0, 0, 0, 0, 0) == STATUS_TIMEOUT,
		      "deferred send enqueued only once");
	}
done:
	if (limited) close_handle(limited);
	if (wf) close_handle(wf);
	if (port) close_handle(port);
}

#define WAIT_PACKET_IN_USE  ((int32_t)0xC00000EFU)
#define WAIT_PACKET_NO_TYPE ((int32_t)0xC00000F1U)

/* Every state of a packet, with the answers measured on Windows 11. The event resets itself. */
static void test_wait_packet_states(uint64_t packet, uint64_t port, uint64_t event)
{
	const int32_t assoc = svc_lookup("NtAssociateWaitCompletionPacket");
	const int32_t cancel = svc_lookup("NtCancelWaitCompletionPacket");
	const int32_t set = svc_lookup("NtSetEvent"), query = svc_lookup("NtQueryIoCompletion");
	const int32_t remove_entry = svc_lookup("NtRemoveIoCompletion");
	const int32_t create_mutant = svc_lookup("NtCreateMutant");
	struct { int64_t status; uint64_t info; } io = { 0, 0 };
	uint64_t key = 0, context = 0, mutant = 0;
	int64_t now = 0;
	uint8_t signaled = 9;
	int32_t depth = -1, st;

#define DEPTH() (depth = -1, svc_call(query, port, 0, (uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0), depth)
#define ASSOCIATE(target, k) \
	svc_call(assoc, packet, port, target, k, (k) + 1, 0, (k) + 2, (uintptr_t)&signaled)
#define CANCEL(take) svc_call(cancel, packet, take, 0, 0, 0, 0, 0, 0)

	CHECK(CANCEL(0) == STATUS_CANCELLED && CANCEL(1) == STATUS_CANCELLED, "wait packet: nothing to cancel");
	CHECK(!ASSOCIATE(event, 0x100) && !signaled, "wait packet: armed");
	CHECK(ASSOCIATE(event, 0x110) == WAIT_PACKET_IN_USE, "wait packet: an armed one is in use");
	CHECK(CANCEL(0) == STATUS_SUCCESS && CANCEL(0) == STATUS_CANCELLED, "wait packet: an armed one is cancelled once");

	/* Fired, but nobody took it yet */
	CHECK(!ASSOCIATE(event, 0x200) && !svc_call(set, event, 0, 0, 0, 0, 0, 0, 0) && DEPTH() == 1,
	      "wait packet: the event puts it into the queue");
	CHECK(CANCEL(0) == STATUS_PENDING && CANCEL(0) == STATUS_PENDING && DEPTH() == 1,
	      "wait packet: a cancel that keeps queued packets changes nothing");
	CHECK(ASSOCIATE(event, 0x210) == WAIT_PACKET_IN_USE, "wait packet: a queued one is in use");
	st = svc_call(remove_entry, port, (uintptr_t)&key, (uintptr_t)&context, (uintptr_t)&io, (uintptr_t)&now, 0, 0, 0);
	CHECK(!st && key == 0x200 && context == 0x201 && io.info == 0x202, "wait packet: it is still delivered");
	CHECK(CANCEL(0) == STATUS_CANCELLED, "wait packet: a delivered one is not pending any more");

	CHECK(!ASSOCIATE(event, 0x300) && !svc_call(set, event, 0, 0, 0, 0, 0, 0, 0) &&
	      CANCEL(0) == STATUS_PENDING && CANCEL(1) == STATUS_SUCCESS && CANCEL(1) == STATUS_CANCELLED && !DEPTH(),
	      "wait packet: the second cancel takes it out of the queue");
	CHECK(!ASSOCIATE(event, 0x310) && !signaled && CANCEL(0) == STATUS_SUCCESS,
	      "wait packet: usable again after that");

	/* Objects that can be waited for, but not with a packet */
	CHECK(!svc_call(create_mutant, (uintptr_t)&mutant, 0x1F0001U, 0, 0, 0, 0, 0, 0) && mutant,
	      "wait packet: create a mutant");
	CHECK(ASSOCIATE(mutant, 0x400) == WAIT_PACKET_NO_TYPE, "wait packet: not for a mutant");
	CHECK(ASSOCIATE(port, 0x410) == WAIT_PACKET_NO_TYPE, "wait packet: not for a completion port");
	CHECK(!DEPTH(), "wait packet: the port is empty at the end");
	close_handle(mutant);
#undef DEPTH
#undef ASSOCIATE
#undef CANCEL
}

static void test_wf_settings(uint64_t port)
{
	static const uint32_t some_sizes[] = { 0, 1, 2, 4, 8, 12, 16, 24, 32 };
	uint64_t data[4] = { 0x100000, 0x4000 };
	char name[96];
	uint64_t h;
	int32_t st, left = 0;

	for (size_t i = 0; i < sizeof(wf_settings) / sizeof(*wf_settings); i++) {
		const struct wf_setting *s = &wf_settings[i];
		uint64_t value[2] = { s->value, s->value2 };
		struct wf_basic now = { 0 };

		h = wf_make(port);
		st = svc_call(s_wf_put, h, s->info_class, (uintptr_t)value, s->size, 0, 0, 0, 0);
		snprintf(name, sizeof(name), "%s: status (got %#x)", s->name, (uint32_t)st);
		CHECK((uint32_t)st == s->status, name);
		st = svc_call(s_wf_ask, h, 7, (uintptr_t)&now, sizeof(now), 0, 0, 0, 0);
		snprintf(name, sizeof(name), "%s: the factory afterwards", s->name);
		CHECK(!st && now.thread_min == s->min && now.thread_max == s->max && now.binding_count == s->bindings &&
		      now.idle_timeout == s->idle && now.stack_reserve == s->reserve && now.stack_commit == s->commit,
		      name);
		close_handle(h);
	}
	for (size_t i = 0; i < sizeof(wf_sizes) / sizeof(*wf_sizes); i++)
		for (size_t k = 0; k < sizeof(some_sizes) / sizeof(*some_sizes); k++) {
			uint64_t zero[4] = { 0 };
			bool good = wf_sizes[i].sizes >> some_sizes[k] & 1;

			h = wf_make(port);
			st = svc_call(s_wf_put, h, wf_sizes[i].info_class, (uintptr_t)zero, some_sizes[k], 0, 0, 0, 0);
			snprintf(name, sizeof(name), "class %u, %u bytes (got %#x)", wf_sizes[i].info_class,
				 some_sizes[k], (uint32_t)st);
			CHECK((uint32_t)st == (good ? 0 : wf_sizes[i].otherwise), name);
			close_handle(h);
		}
	h = wf_make(port);
	CHECK(svc_call(s_wf_put, h, 10, 0, 16, 0, 0, 0, 0) == (int32_t)0xc0000005U, "setting without memory");
	CHECK(svc_call(s_wf_put, h, 10, 8, 4, 0, 0, 0, 0) == (int32_t)0xc0000004U, "the size counts before the memory");
	CHECK(svc_call(s_wf_put, 0, 10, 8, 4, 0, 0, 0, 0) == (int32_t)0xc0000004U, "the size counts before the handle");
	CHECK(svc_call(s_wf_put, port, 10, (uintptr_t)data, 16, 0, 0, 0, 0) == (int32_t)0xc0000024U,
	      "a setting is for worker factories");
	svc_call(s_wf_end, h, (uintptr_t)&left, 0, 0, 0, 0, 0, 0);
	CHECK(svc_call(s_wf_put, h, 10, (uintptr_t)data, 16, 0, 0, 0, 0) == 0x80, "a setting after the end");
	close_handle(h);
}

int main(void)
{
	int32_t s_iocp_create, s_iocp_set, s_iocp_rm, s_iocp_rm_ex, s_iocp_q;
	int32_t s_wp_create, s_wp_assoc, s_wp_cancel;
	int32_t s_wf_create, s_wf_rel, s_wf_wait, s_wf_shut, s_wf_q, s_wf_set;
	int32_t s_ev_create, s_ev_set, s_tmr_create, s_tmr_set, s_q_obj;
	int32_t s_wait_one, s_alpc_create, s_alpc_swr;

	alarm(16);
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_iocp_create = svc_lookup("NtCreateIoCompletion");
	s_iocp_set    = svc_lookup("NtSetIoCompletion");
	s_iocp_rm     = svc_lookup("NtRemoveIoCompletion");
	s_iocp_rm_ex  = svc_lookup("NtRemoveIoCompletionEx");
	s_iocp_q      = svc_lookup("NtQueryIoCompletion");
	s_wp_create   = svc_lookup("NtCreateWaitCompletionPacket");
	s_wp_assoc    = svc_lookup("NtAssociateWaitCompletionPacket");
	s_wp_cancel   = svc_lookup("NtCancelWaitCompletionPacket");
	s_wf_create   = svc_lookup("NtCreateWorkerFactory");
	s_wf_rel      = svc_lookup("NtReleaseWorkerFactoryWorker");
	s_wf_wait     = svc_lookup("NtWaitForWorkViaWorkerFactory");
	s_wf_shut     = svc_lookup("NtShutdownWorkerFactory");
	s_wf_q        = svc_lookup("NtQueryInformationWorkerFactory");
	s_wf_set      = svc_lookup("NtSetInformationWorkerFactory");
	s_ev_create   = svc_lookup("NtCreateEvent");
	s_ev_set      = svc_lookup("NtSetEvent");
	s_tmr_create  = svc_lookup("NtCreateTimer");
	s_tmr_set     = svc_lookup("NtSetTimer");
	s_q_obj       = svc_lookup("NtQueryObject");
	s_wait_one    = svc_lookup("NtWaitForSingleObject");
	s_alpc_create = svc_lookup("NtAlpcCreatePort");
	s_alpc_swr    = svc_lookup("NtAlpcSendWaitReceivePort");

	CHECK(s_iocp_create >= 0 && s_iocp_set >= 0 && s_iocp_rm >= 0 && s_iocp_rm_ex >= 0,
	      "lookup IoCompletion services");
	CHECK(s_wp_create >= 0 && s_wp_assoc >= 0 && s_wp_cancel >= 0,
	      "lookup WaitCompletionPacket services");
	CHECK(s_wf_create >= 0 && s_wf_rel >= 0 && s_wf_wait >= 0 && s_wf_shut >= 0,
	      "lookup WorkerFactory services");

	/* 1. IoCompletion type, post, query depth, remove & batch remove */
	uint64_t iocp_h = 0;
	int32_t st;
	uint8_t tbuf[256];

	st = svc_call(s_iocp_create, (uint64_t)(uintptr_t)&iocp_h, 0x001F0003U, 0, 2, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && iocp_h != 0, "NtCreateIoCompletion");

	memset(tbuf, 0, sizeof(tbuf));
	st = svc_call(s_q_obj, iocp_h, 2, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && ustr_eq((struct ustr *)tbuf, "IoCompletion"),
	      "NtQueryObject(Type) == IoCompletion");

	int64_t zero_to = 0;
	uint64_t k = 0, a = 0;
	struct iosb io;
	st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
		      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0);
	CHECK(st == STATUS_TIMEOUT, "empty IoCompletion times out immediately");

	st = svc_call(s_iocp_set, iocp_h, 0x1111, 0x2222, 0x1234, 0x5678, 0, 0, 0);
	st |= svc_call(s_iocp_set, iocp_h, 0x3333, 0x4444, 0, 99, 0, 0, 0);
	st |= svc_call(s_iocp_set, iocp_h, 0x5555, 0x6666, 0, 100, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtSetIoCompletion x3");

	uint32_t depth = 0;
	st = svc_call(s_iocp_q, iocp_h, 0, (uint64_t)(uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && depth == 3, "NtQueryIoCompletion depth == 3");

	st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
		      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && k == 0x1111 && a == 0x2222 &&
	      io.status == 0x1234 && io.info == 0x5678, "NtRemoveIoCompletion FIFO #1");

	struct iocp_entry batch[4];
	uint32_t removed = 0;
	memset(batch, 0, sizeof(batch));
	st = svc_call(s_iocp_rm_ex, iocp_h, (uint64_t)(uintptr_t)batch, 4,
		      (uint64_t)(uintptr_t)&removed, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && removed == 2 && batch[0].key == 0x3333 &&
	      batch[1].key == 0x5555, "NtRemoveIoCompletionEx pops remaining 2");

	/* 2. WaitCompletionPacket: native firing from Event signal AND hrtimer expiry! */
	uint64_t wp_h = 0, ev_h = 0, tmr_h = 0;
	uint8_t already_sig = 99;

	st = svc_call(s_wp_create, (uint64_t)(uintptr_t)&wp_h, 0x001F0001U, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && wp_h != 0, "NtCreateWaitCompletionPacket");

	st = svc_call(s_ev_create, (uint64_t)(uintptr_t)&ev_h, 0x001F0003U, 0,
		      1 /* SynchronizationEvent */, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && ev_h != 0, "create SynchronizationEvent");

	st = svc_call(s_wp_assoc, wp_h, iocp_h, ev_h, 0xBEEF, 0xCAFE, 0, 42,
		      (uint64_t)(uintptr_t)&already_sig);
	CHECK(st == STATUS_SUCCESS && already_sig == 0, "associate unsignaled Event");

	/* Signal Event -> kernel nt_ke.c fires WaitCompletionPacket into iocp_h! */
	st = svc_call(s_ev_set, ev_h, 0, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtSetEvent triggers WaitCompletionPacket");

	int64_t short_to = -10000000LL;
	k = a = 0;
	st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
		      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&short_to, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && k == 0xBEEF && a == 0xCAFE && io.info == 42,
	      "WaitCompletionPacket delivered packet on Event signal");

	/* A delivered packet has nothing left to cancel */
	st = svc_call(s_wp_cancel, wp_h, 1, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_CANCELLED, "cancel after the delivery -> STATUS_CANCELLED");
	test_wait_packet_states(wp_h, iocp_h, ev_h);

	/* Associate with a 40ms kernel Timer -> hrtimer softirq fires WaitCompletionPacket! */
	st = svc_call(s_tmr_create, (uint64_t)(uintptr_t)&tmr_h, 0x001F0003U, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && tmr_h != 0, "create kernel Timer");
	int64_t due_40ms = -400000LL;
	st = svc_call(s_tmr_set, tmr_h, (uint64_t)(uintptr_t)&due_40ms, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "arm 40ms Timer");

	already_sig = 99;
	st = svc_call(s_wp_assoc, wp_h, iocp_h, tmr_h, 0x71E0, 0x9999, 0, 77,
		      (uint64_t)(uintptr_t)&already_sig);
	CHECK(st == STATUS_SUCCESS && already_sig == 0, "associate 40ms Timer");

	int64_t wait_1s = -10000000LL;
	k = a = 0;
	st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
		      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&wait_1s, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && k == 0x71E0 && a == 0x9999 && io.info == 77,
	      "hrtimer expiry natively fired WaitCompletionPacket into IoCompletion!");

	/* Associate with already-signaled Timer, then cancel with RemoveSignaledPacket=TRUE */
	already_sig = 0;
	st = svc_call(s_wp_assoc, wp_h, iocp_h, tmr_h, 0xD00D, 0xF00D, 0, 1,
		      (uint64_t)(uintptr_t)&already_sig);
	CHECK(st == STATUS_SUCCESS && already_sig == 1, "already-signaled Timer sets AlreadySignaled=1");
	st = svc_call(s_wp_cancel, wp_h, 1, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "CancelWaitCompletionPacket(remove=1) removes queued packet");
	st = svc_call(s_iocp_q, iocp_h, 0, (uint64_t)(uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && depth == 0, "queue depth back to 0 after cancel-remove");

	close_handle(tmr_h);

	/* An ntdll worker immediately associates the same wait packet again.
	 * No new work should appear until the timer is actually set again.
	 */
	int32_t create2 = svc_lookup("NtCreateTimer2"), set2 = svc_lookup("NtSetTimer2");
	tmr_h = 0;
	st = svc_call(create2, (uintptr_t)&tmr_h, 0, 0, 0, 0x100002, 0, 0, 0);
	CHECK(!st && tmr_h, "create synchronization Timer2 for completion delivery");
	for (unsigned int i = 0; i < 2; ++i) {
		already_sig = 99;
		st = svc_call(s_wp_assoc, wp_h, iocp_h, tmr_h, 0x7000 + i, 0x9999, 0, 77, (uintptr_t)&already_sig);
		CHECK(!st && !already_sig, "Timer2 packet waits for a distinct expiration");
		st = svc_call(s_iocp_q, iocp_h, 0, (uintptr_t)&depth, sizeof(depth), 0, 0, 0, 0);
		CHECK(!st && !depth, "no Timer2 packet replay on immediate reassociation");
		st = svc_call(set2, tmr_h, (uintptr_t)&due_40ms, 0, 0, 0, 0, 0, 0);
		CHECK(!st, "start Timer2 after packet association");
		st = svc_call(s_iocp_rm, iocp_h, (uintptr_t)&k, (uintptr_t)&a,
			      (uintptr_t)&io, (uintptr_t)&wait_1s, 0, 0, 0);
		CHECK(!st && k == 0x7000 + i && a == 0x9999 && io.info == 77, "one callback per Timer2 arming");
	}
	close_handle(tmr_h);
	close_handle(ev_h);
	close_handle(wp_h);

	/* 3. TpWorkerFactory: create, query/set, live worker thread wakeups & shutdown */
	uint64_t wf_h = 0;
	st = svc_call(s_wf_create, (uint64_t)(uintptr_t)&wf_h, 0x001F00FFU, 0, iocp_h,
		      (uint64_t)-1LL, 0x140001000ULL, 0x200000ULL, 8);
	CHECK(st == STATUS_SUCCESS && wf_h != 0, "NtCreateWorkerFactory");

	memset(tbuf, 0, sizeof(tbuf));
	st = svc_call(s_q_obj, wf_h, 2, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && ustr_eq((struct ustr *)tbuf, "TpWorkerFactory"),
	      "NtQueryObject(Type) == TpWorkerFactory");

	struct gb_worker_start trial = { .op = GB_WORKER_TRY };
	CHECK(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) == -1 && errno == EAGAIN,
	      "idle factory does not manufacture work");
	uint32_t wf_flags = 1;
	st = svc_call(s_wf_set, wf_h, 13, (uintptr_t)&wf_flags, sizeof(wf_flags), 0, 0, 0, 0);
	CHECK(!st, "capture worker factory startup flags");
	st = svc_call(s_wf_set, wf_h, 9, (uintptr_t)&wf_flags, sizeof(wf_flags), 0, 0, 0, 0);
	CHECK(!st, "every thread may say that its callback takes long");
	uint32_t binding = 1;
	st = svc_call(s_wf_set, wf_h, 3, (uintptr_t)&binding, sizeof(binding), 0, 0, 0, 0);
	CHECK(!st, "attach a binding without lowering the factory maximum");
	uint32_t max_t = 6;
	st = svc_call(s_wf_set, wf_h, 5, (uintptr_t)&max_t, sizeof(max_t), 0, 0, 0, 0);
	CHECK(!st, "set ThreadMaximum by its own class");
	st = svc_call(s_wf_set, wf_h, 4, (uintptr_t)&max_t, 2, 0, 0, 0, 0);
	CHECK(st == (int32_t)0xc0000004U, "reject truncated worker limit");

	/* A real asynchronous producer fires a packet on the port after the
	 * helper has entered the blocking wait. No launcher post is required.
	 */
	struct start_check claim = { .req.op = GB_WORKER_WAIT };
	pthread_t waiter;
	int spawned = pthread_create(&waiter, NULL, get_start, &claim);
	CHECK(!spawned, "start the demand waiter");
	usleep(15000);
	st = svc_call(s_iocp_set, iocp_h, 0x1849, 0x22, 0, 0, 0, 0, 0);
	CHECK(!st && !spawned && !pthread_join(waiter, NULL), "demand waiter wakes on queue insertion");
	CHECK(!claim.result && claim.req.ticket && claim.req.flags == wf_flags && claim.req.start_routine == 0x140001000ULL &&
	      claim.req.start_parameter == 0x200000ULL, "worker start comes from the live factory");
	CHECK(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) == -1 && errno == EAGAIN,
	      "one packet has a single pending launch");
	struct gb_worker_start drop = { .op = GB_WORKER_DROP, .ticket = claim.req.ticket };
	pid_t foreign = fork();
	if (!foreign)
		_exit(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &drop) == -1 && errno == ENOENT ? 0 : 1);
	int child_status = -1;
	CHECK(foreign > 0 && waitpid(foreign, &child_status, 0) == foreign && child_status == 0,
	      "fork with the same descriptor cannot consume the owner's launch");
	CHECK(!ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &drop) &&
	      ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &drop) == -1 && errno == ENOENT,
	      "failed start can be returned exactly once");
	CHECK(!ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) &&
	      trial.ticket && trial.ticket != drop.ticket, "a returned ticket cannot alias its replacement");
	struct start_check join = { .req = { .op = GB_WORKER_JOIN, .ticket = trial.ticket } };
	spawned = pthread_create(&waiter, NULL, get_start, &join);
	CHECK(!spawned && !pthread_join(waiter, NULL) && !join.result, "replacement worker admitted");
	CHECK(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &join.req) == -1 && errno == ENOENT,
	      "worker entry cannot be replayed");
	trial = (struct gb_worker_start){ .op = GB_WORKER_TRY };
	for (unsigned int n = 0; n < 100; ++n) {
		if (ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) == 0)
			break;
		usleep(1000);
	}
	CHECK(trial.ticket && trial.ticket != join.req.ticket, "worker exit restores launch capacity");
	drop.ticket = trial.ticket;
	CHECK(!ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &drop), "return replacement launch");
	st = svc_call(s_iocp_rm, iocp_h, (uintptr_t)&k, (uintptr_t)&a, (uintptr_t)&io,
		      (uintptr_t)&zero_to, 0, 0, 0);
	CHECK(!st && k == 0x1849 && a == 0x22, "startup handoff never consumes the completion");
	uint32_t min_t = 2;
	st = svc_call(s_wf_set, wf_h, 4, (uint64_t)(uintptr_t)&min_t, sizeof(min_t), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtSetInformationWorkerFactory(ThreadMinimum=2)");

	struct wf_basic wfb;
	memset(&wfb, 0, sizeof(wfb));
	st = svc_call(s_wf_q, wf_h, 7, (uint64_t)(uintptr_t)&wfb, sizeof(wfb), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && wfb.thread_min == 2 && wfb.thread_max == 6 && wfb.binding_count == 1 &&
	      wfb.start_routine == 0x140001000ULL && wfb.start_param == 0x200000ULL,
	      "NtQueryInformationWorkerFactory(Basic)");

	trial = (struct gb_worker_start){ .op = GB_WORKER_TRY };
	CHECK(!ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) && trial.ticket,
	      "minimum requests a worker without an existing packet");
	struct wf_thread_ctx wctx;
	memset(&wctx, 0, sizeof(wctx));
	wctx.s_wf_wait = s_wf_wait;
	wctx.wf_h = wf_h;
	pthread_t pt;
	CHECK(pthread_create(&pt, NULL, wf_worker_fn, &wctx) == 0, "spawn wf worker thread");
	usleep(40000);
	svc_call(s_iocp_set, iocp_h, 0xFACEFEEDULL, 1, 0, 2, 0, 0, 0);
	usleep(40000);
	svc_call(s_wf_rel, wf_h, 0, 0, 0, 0, 0, 0, 0);
	usleep(40000);
	int32_t pend = -1;
	st = svc_call(s_wf_shut, wf_h, (uint64_t)(uintptr_t)&pend, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && pend == 0, "NtShutdownWorkerFactory");
	pthread_join(pt, NULL);
	CHECK(wctx.got_key == 0xFACEFEEDULL, "worker received IOCP packet via WorkerFactory");
	CHECK(wctx.got_zero_release == 1, "worker received zero mini-packet from ReleaseWorker");
	CHECK(wctx.final_st == STATUS_TIMEOUT, "worker exited with STATUS_TIMEOUT on shutdown");

	join.req.ticket = trial.ticket;
	CHECK(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &join.req) == -1 && errno == ENOENT,
	      "shutdown revokes outstanding launch rights");
	trial = (struct gb_worker_start){ .op = GB_WORKER_TRY };
	CHECK(ioctl(g_fd, GLASSBONE_IOC_WORKER_START, &trial) == -1 && errno == EAGAIN,
	      "shutdown cannot start another worker");
	close_handle(wf_h);

	s_wf_new = svc_lookup("NtCreateWorkerFactory");
	s_wf_put = s_wf_set;
	s_wf_ask = s_wf_q;
	s_wf_end = s_wf_shut;
	test_wf_settings(iocp_h);

	/* 4. Waitable IoCompletion & Waitable ALPC Port + WaitCompletionPacket(ALPC Port) */
	{
		uint64_t alpc_h = 0, wp2_h = 0;
		uint8_t alpc_msg[0x28 + 8];
		uint8_t already2 = 99;

		/* IoCompletion dispatcher header: unsignaled when empty, signaled when queued */
		st = svc_call(s_wait_one, iocp_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_TIMEOUT, "empty IoCompletion is unsignaled for NtWaitForSingleObject");
		st = svc_call(s_iocp_set, iocp_h, 0xCAFE1234ULL, 0, 0, 7, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "queue packet into IoCompletion for wait check");
		st = svc_call(s_wait_one, iocp_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "non-empty IoCompletion wakes NtWaitForSingleObject");
		st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
			      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && k == 0xCAFE1234ULL, "drain packet from IoCompletion");
		st = svc_call(s_wait_one, iocp_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_TIMEOUT, "drained IoCompletion returns to unsignaled");

		/* Waitable ALPC Port + WaitCompletionPacket association (CoreMessagingRegistrar pattern) */
		st = svc_call(s_alpc_create, (uint64_t)(uintptr_t)&alpc_h, 0, 0, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && alpc_h != 0, "NtAlpcCreatePort without attributes");
		st = svc_call(s_wait_one, alpc_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "a port that is not waitable is always signaled");
		close_handle(alpc_h);
		alpc_h = 0;
		st = svc_call(s_alpc_create, (uint64_t)(uintptr_t)&alpc_h, 0,
			      (uint64_t)(uintptr_t)&waitable_port, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && alpc_h != 0, "NtAlpcCreatePort for waitability check");
		st = svc_call(s_wait_one, alpc_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_TIMEOUT, "empty ALPC Port is unsignaled");

		st = svc_call(s_wp_create, (uint64_t)(uintptr_t)&wp2_h, 0x001F0003U, 0, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && wp2_h != 0, "NtCreateWaitCompletionPacket for ALPC");
		st = svc_call(s_wp_assoc, wp2_h, iocp_h, alpc_h, 0xA1BC, 0x55AA, 0, 9,
			      (uint64_t)(uintptr_t)&already2);
		CHECK(st == STATUS_SUCCESS && already2 == 0,
		      "NtAssociateWaitCompletionPacket accepts ALPC Port target");

		/* Self-post a datagram to the connection port -> signals port and fires IOCP */
		memset(alpc_msg, 0, sizeof(alpc_msg));
		*(uint16_t *)(alpc_msg + 0) = 8;
		*(uint16_t *)(alpc_msg + 2) = sizeof(alpc_msg);
		*(uint16_t *)(alpc_msg + 4) = 3; /* LPC_DATAGRAM */
		st = svc_call(s_alpc_swr, alpc_h, 0, (uint64_t)(uintptr_t)alpc_msg, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "self-post datagram to ALPC Port");

		st = svc_call(s_wait_one, alpc_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0, 0);
		CHECK(st == STATUS_TIMEOUT, "the armed packet has taken the port's signal");

		k = a = 0;
		st = svc_call(s_iocp_rm, iocp_h, (uint64_t)(uintptr_t)&k, (uint64_t)(uintptr_t)&a,
			      (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&short_to, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && k == 0xA1BC && a == 0x55AA && io.info == 9,
		      "WaitCompletionPacket delivered packet on ALPC Port signal");

		close_handle(wp2_h);
		close_handle(alpc_h);
	}

	test_deferred(iocp_h);
	close_handle(iocp_h);
	close(g_fd);
	printf("iocp_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
