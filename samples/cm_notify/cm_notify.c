// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -Wall -Wextra -Werror -Iinclude samples/cm_notify/cm_notify.c -o cm_notify
 * Run only in a disposable guest with glassbone.ko and hello_drv.sys loaded.
 * cm_notify on / off toggles only the sample's dedicated device interface.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "glassbone_uapi.h"

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "FAIL cm_notify line=%d %s\n", __LINE__, #x); \
	exit(1); \
} } while (0)
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(s, ...) service((struct gb_service_lookup){ .name = s }, \
			    (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define ACCESS_VIOLATION ((int32_t)0xc0000005)
#define INVALID_HANDLE ((int32_t)0xc0000008)
#define INVALID_PARAMETER ((int32_t)0xc000000d)
#define ACCESS_DENIED ((int32_t)0xc0000022)
#define INVALID_REQUEST ((int32_t)0xc0000010)
#define BUFFER_TOO_SMALL ((int32_t)0xc0000023)
#define BUFFER_OVERFLOW ((int32_t)0x80000005)
#define RETRY ((int32_t)0xc000022d)
#define ALREADY_REGISTERED ((int32_t)0xc0000718)
#define NO_MORE_ENTRIES ((int32_t)0x8000001a)
#define NOT_SUPPORTED ((int32_t)0xc00000bb)
#define NOT_FOUND ((int32_t)0xc0000225)
#define NAME_EXISTS ((int32_t)0x40000000)
#define NAME_NOT_FOUND ((int32_t)0xc0000034)

static int fd;
static uint32_t driver_file;
struct iosb { int32_t status; uint32_t reserved; uint64_t bytes; };

static int32_t service(struct gb_service_lookup lookup, struct gb_service_call call)
{
	CHECK(!ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) && lookup.service >= 0);
	call.service = lookup.service;
	CHECK(!ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call));
	return call.nt_status;
}

static void release(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status);
}

static uint64_t open_device(int notify)
{
	static const uint16_t cmn[] = u"\\Device\\DeviceApi\\CMNotify";
	static const uint16_t cma[] = u"\\Device\\DeviceApi\\CMApi";
	uint16_t len = notify ? sizeof(cmn) : sizeof(cma);
	struct { uint16_t len, max; uint32_t pad; uint64_t pointer; } name = {
		len - 2, len, 0, PTR(notify ? cmn : cma)
	};
	uint64_t oa[6] = { sizeof(oa), 0, PTR(&name), 0x40 };
	struct iosb io = {};
	uint64_t h = 0;

	CHECK(!CALL("NtCreateFile", PTR(&h), 0x100003, PTR(oa), PTR(&io), 0, 0, 3, 1, 0x20));
	CHECK(h && !io.status && io.bytes == 1);
	return h;
}

static int32_t notify_ioctl(uint64_t h, uint32_t code, void *out, size_t size)
{
	struct iosb io = { .status = -1 };
	int32_t st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), code, 0, 0, PTR(out), size);

	CHECK(io.status == st && !io.reserved);
	CHECK(io.bytes == (!st && code == 0x470800 ? 8U : 0U));
	return st;
}

static void check_event(uint64_t event, int expected)
{
	int64_t immediate = expected ? -10000000 : -100000;
	int32_t st = CALL("NtWaitForSingleObject", event, 0, PTR(&immediate));

	CHECK(st == (expected ? 0 : 0x102));
}

static void check_interfaces(uint64_t h, int expected)
{
	uint32_t request[10] = { sizeof(request), 0x10000, 0x21d74987, 0x49bb2d16,
		0xe562ec94, 0x475b9c03 };
	uint32_t result[128];
	struct iosb io = {};

	memset(result, 0xa5, sizeof(result));
	CHECK(!CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470807,
		    PTR(request), sizeof(request), PTR(result), sizeof(result)));
	CHECK(!io.status && !result[1] && io.bytes == 16 + result[2]);
	CHECK(io.bytes < sizeof(result) && ((unsigned char *)result)[io.bytes] == 0xa5);
	CHECK(expected ? result[2] > 2 && result[4] : result[2] == 2 && !(result[4] & 0xffff));
	if (expected) {
		uint32_t exact = (uint32_t)io.bytes;

		CHECK(!CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470807,
			    PTR(request), sizeof(request), PTR(result), 20));
		CHECK(io.bytes == 20 && (int32_t)result[1] == BUFFER_TOO_SMALL &&
		      result[2] + 16 == exact);
		CHECK(!CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470807,
			    PTR(request), sizeof(request), PTR(result), exact));
		CHECK(io.bytes == exact && !result[1]);
	}
}

static int32_t set_interface(uint32_t enabled)
{
	struct gb_device_ioctl req = {
		.device_name = "\\Device\\GlassboneHello", .ioctl_code = 0x00222014,
		.in_len = sizeof(enabled), .in_ptr = PTR(&enabled),
		.reserved = driver_file << GB_IRP_FILE_ID_SHIFT
	};

	if (ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &req)) {
		perror("sample interface IOCTL");
		exit(1);
	}
	CHECK(!req.bytes_returned);
	return req.nt_status;
}

struct registration {
	unsigned char opaque[520];
	uint32_t bytes, flags, type, reserved, target[100];
};
_Static_assert(sizeof(struct registration) == 936, "x64 CMNotify registration");

struct change {
	uint32_t action, type, reserved, class_id[4];
	uint16_t link[GLASSBONE_MAX_NAME];
};
_Static_assert(offsetof(struct change, link) == 28, "action and CM_NOTIFY_EVENT_DATA");

static void check_change(const struct change *c, size_t bytes, uint32_t action)
{
	static const uint32_t guid[] = { 0x21d74987, 0x49bb2d16, 0xe562ec94, 0x475b9c03 };
	size_t chars;

	CHECK(bytes <= sizeof(*c) && bytes >= offsetof(struct change, link) + 4 && !(bytes & 1));
	CHECK(c->action == action && !c->type && !c->reserved);
	CHECK(!memcmp(guid, c->class_id, sizeof(guid)));
	chars = (bytes - offsetof(struct change, link)) / sizeof(c->link[0]);
	CHECK(!c->link[chars - 1]);
	for (size_t i = 0; i < chars - 1; i++)
		CHECK(c->link[i]);
}

struct delivery {
	uint64_t id, state;
	uint32_t stamp, bytes, mask;
	uint8_t type_id[16];
	uint32_t offset;
	struct change body;
};
_Static_assert(offsetof(struct delivery, body) == 48, "x64 WNF_DELIVERY_DESCRIPTOR");

static int32_t get_delivery(struct delivery *d)
{
	union {
		struct delivery header;
		uint8_t storage[0x1030];
	} buffer = {};
	int32_t st = CALL("NtGetCompleteWnfStateSubscription", 0, 0, 0, 0, PTR(&buffer), sizeof(buffer));

	if (!st)
		*d = buffer.header;
	return st;
}

static uint32_t state_info(uint64_t state, uint32_t type)
{
	uint32_t result = UINT32_MAX;

	CHECK(!CALL("NtQueryWnfStateNameInformation", PTR(&state), type, 0, PTR(&result), sizeof(result)));
	return result;
}

static uint64_t subscribe(uint64_t state)
{
	uint64_t id = 0;

	CHECK(state_info(state, 0) == 1 && !state_info(state, 1));
	CHECK(!CALL("NtSubscribeWnfStateChange", PTR(&state), 0, 1, PTR(&id)) && id);
	CHECK(state_info(state, 1) == 1);
	return id;
}

static uint64_t process_event(void)
{
	uint64_t h = 0;

	CHECK(!CALL("NtCreateEvent", PTR(&h), 0x100003, 0, 0, 0));
	CHECK(!CALL("NtSetWnfProcessNotificationEvent", h));
	return h;
}

static void check_idle(uint64_t event)
{
	struct delivery d;

	CHECK(!CALL("NtResetEvent", event, 0));
	CHECK(get_delivery(&d) == NO_MORE_ENTRIES);
	check_event(event, 0);
}

static struct delivery receive_pending(uint64_t event, uint32_t action)
{
	struct delivery d = {};
	struct change current = {};
	uint32_t stamp = 0, size = sizeof(current);
	int32_t st;

	/* Drain already queued work before waiting. Two subscriptions may
	 * share a single process event, and either worker may finish first. */
	CHECK(!CALL("NtResetEvent", event, 0));
	st = get_delivery(&d);
	if (st == NO_MORE_ENTRIES) {
		check_event(event, 1);
		st = get_delivery(&d);
	}
	CHECK(!st && d.id && d.state && d.mask == 1 && d.stamp);
	CHECK(d.offset == offsetof(struct delivery, body));
	check_change(&d.body, d.bytes, action);
	CHECK(!CALL("NtQueryWnfStateData", PTR(&d.state), 0, 0, PTR(&stamp), PTR(&current), PTR(&size)));
	CHECK(stamp == d.stamp && size == d.bytes && !memcmp(&current, &d.body, size));
	return d;
}

static struct delivery receive(uint64_t event, uint32_t action)
{
	struct delivery d = receive_pending(event, action);

	CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&d.state), PTR(&d.id), d.mask, 0, 0, 0));
	return d;
}

static int32_t register_filter(uint64_t h, struct registration *filter, size_t bytes, uint64_t *state)
{
	struct iosb io = { .status = -1 };
	int32_t st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470800,
			  PTR(filter), bytes, PTR(state), 8);

	CHECK(st == io.status && io.bytes == (st ? 0U : 8U));
	CHECK(st ? !*state : !!*state);
	return st;
}

static uint32_t get_change_sized(uint64_t h, struct change *c, size_t size, uint32_t action)
{
	struct iosb io = { .status = -1 };

	CHECK(size <= sizeof(*c));
	memset(c, 0xa5, sizeof(*c));
	CHECK(!CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470804, 0, 0, PTR(c), size));
	CHECK(!io.status && !io.reserved && io.bytes <= size);
	check_change(c, io.bytes, action);
	for (size_t i = io.bytes; i < sizeof(*c); i++)
		CHECK(((unsigned char *)c)[i] == 0xa5);
	return io.bytes;
}

static uint32_t get_change(uint64_t h, struct change *c, uint32_t action)
{
	return get_change_sized(h, c, sizeof(*c), action);
}

static void check_filters(uint64_t event)
{
	struct registration req = { .bytes = 416, .target = {
		0x21d74987, 0x49bb2d16, 0xe562ec94, 0x475b9c03 } };
	uint64_t files[3], states[3] = {}, ids[3];

	for (int i = 0; i < 3; i++)
		files[i] = open_device(1);
	CHECK(register_filter(files[0], NULL, 0, &states[0]) == INVALID_PARAMETER);
	CHECK(register_filter(files[0], &req, sizeof(req) - 1, &states[0]) == INVALID_PARAMETER);
	req.flags = 1;
	CHECK(register_filter(files[0], &req, sizeof(req), &states[0]) == INVALID_PARAMETER);
	req.flags = 0;
	req.reserved = 1;
	CHECK(register_filter(files[0], &req, sizeof(req), &states[0]) == INVALID_PARAMETER);
	req.reserved = 0;
	CHECK(!register_filter(files[0], &req, sizeof(req), &states[0]));
	req.target[0] ^= 1;
	CHECK(!register_filter(files[1], &req, sizeof(req), &states[1]));
	memset(req.target, 0, sizeof(req.target));
	req.type = 2;
	req.flags = 2;
	CHECK(register_filter(files[2], &req, sizeof(req), &states[2]) == NOT_SUPPORTED);
	req.type = 0;
	req.flags = 1;
	CHECK(!register_filter(files[2], &req, sizeof(req), &states[2]));
	for (int i = 0; i < 3; i++)
		ids[i] = subscribe(states[i]);
	for (int enabled = 1; enabled >= 0; enabled--) {
		unsigned int seen = 0;

		CHECK(!set_interface(enabled));
		for (int i = 0; i < 2; i++) {
			struct delivery d = receive(event, !enabled);
			int slot = d.state == states[0] ? 0 : 2;
			struct change got;

			CHECK(d.state == states[slot] && d.id == ids[slot]);
			CHECK(d.stamp == 2U - enabled);
			CHECK(get_change(files[slot], &got, !enabled) == d.bytes &&
			      !memcmp(&got, &d.body, d.bytes));
			CHECK(notify_ioctl(files[slot], 0x470804, NULL, 0) == NO_MORE_ENTRIES);
			seen |= 1U << slot;
		}
		CHECK(seen == 5);
		check_idle(event);
	}
	CHECK(notify_ioctl(files[1], 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	for (int i = 0; i < 3; i++) {
		release(files[i]);
		CHECK(!state_info(states[i], 0));
	}
}

static void check_queue(uint64_t event)
{
	struct registration req = { .bytes = 416, .flags = 1 };
	uint64_t h = open_device(1), state = 0, id;
	struct delivery first, retry, last, d;
	struct change a, b, got;
	uint32_t bytes;
	size_t probe;

	CHECK(!register_filter(h, &req, sizeof(req), &state));
	CHECK(!set_interface(1));
	CHECK(!set_interface(0));
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == BUFFER_TOO_SMALL);
	CHECK(notify_ioctl(h, 0x470804, &a, 1) == BUFFER_TOO_SMALL);
	CHECK(notify_ioctl(h, 0x470804, (void *)1, sizeof(a)) == ACCESS_VIOLATION);
	CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, 1, 0x470804, 0, 0, PTR(&a), sizeof(a)) ==
	      ACCESS_VIOLATION);
	bytes = get_change(h, &a, 0);
	/* Short-buffer probes (0, doubling powers of two, bytes - 1) and invalid
	 * overlapping buffers must leave the queued head intact for retry. */
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == BUFFER_TOO_SMALL);
	for (probe = 1; probe < bytes; probe *= 2)
		CHECK(notify_ioctl(h, 0x470804, &b, probe) == BUFFER_TOO_SMALL);
	CHECK(notify_ioctl(h, 0x470804, &b, bytes - 1) == BUFFER_TOO_SMALL);
	{
		struct {
			struct iosb io;
			struct change body;
		} overlap = { .io = { .status = -1 } };

		CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&overlap.io), 0x470804,
			   0, 0, PTR(&overlap.io) + 8, bytes) == INVALID_PARAMETER);
		CHECK(overlap.io.status == INVALID_PARAMETER && !overlap.io.bytes);
	}
	CHECK(get_change_sized(h, &b, bytes, 1) == bytes &&
	      !memcmp(a.link, b.link, bytes - offsetof(struct change, link)));
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);

	id = subscribe(state);
	check_idle(event);

	/* In-flight WNF delivery: STATUS_RETRY preserves both WNF and queue,
	 * doubling short-buffer probes return BUFFER_TOO_SMALL, CM_GET succeeds
	 * while WNF is still unacknowledged, and unread tail events re-publish
	 * once the first WNF delivery is acknowledged. */
	CHECK(!set_interface(1));
	CHECK(!set_interface(0));
	first = receive_pending(event, 0);
	CHECK(first.state == state && first.id == id && first.stamp);
	CHECK(first.bytes == bytes && !memcmp(&a, &first.body, bytes));
	CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, RETRY, 0, 0));
	retry = receive_pending(event, 0);
	CHECK(retry.stamp == first.stamp && retry.bytes == bytes && !memcmp(&a, &retry.body, bytes));
	for (probe = 1; probe < bytes; probe *= 2)
		CHECK(notify_ioctl(h, 0x470804, &got, probe) == BUFFER_TOO_SMALL);
	CHECK(probe <= sizeof(got));
	CHECK(get_change_sized(h, &got, probe, 0) == bytes && !memcmp(&a, &got, bytes));
	CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0));
	last = receive_pending(event, 1);
	CHECK(last.state == state && last.id == id && last.stamp > retry.stamp);
	CHECK(last.bytes == bytes && !memcmp(&b, &last.body, bytes));
	CHECK(get_change(h, &got, 1) == bytes && !memcmp(&b, &got, bytes));
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0));
	check_idle(event);

	/* WNF acknowledgement must NOT dequeue unread live events or spin-loop. */
	CHECK(!set_interface(1));
	d = receive(event, 0);
	CHECK(d.state == state && d.id == id && d.stamp > last.stamp);
	CHECK(d.bytes == bytes && !memcmp(&a, &d.body, bytes));
	check_idle(event);
	CHECK(!set_interface(0));
	last = receive(event, 0);
	CHECK(last.state == state && last.id == id && last.stamp > d.stamp);
	CHECK(last.bytes == bytes && !memcmp(&a, &last.body, bytes));
	check_idle(event);
	CHECK(get_change(h, &got, 0) == bytes && !memcmp(&a, &got, bytes));
	CHECK(get_change(h, &got, 1) == bytes && !memcmp(&b, &got, bytes));
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	check_idle(event);

	/* Combined ACK+Get with non-retry callback status retires delivery #1
	 * and delivers the queued follow-up event synchronously in the same call. */
	{
		union {
			struct delivery header;
			uint8_t storage[0x1030];
		} next = {};

		CHECK(!set_interface(1));
		CHECK(!set_interface(0));
		first = receive_pending(event, 0);
		CHECK(get_change(h, &got, 0) == bytes && !memcmp(&a, &got, bytes));
		CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1,
			    (uint32_t)NO_MORE_ENTRIES, PTR(&next), sizeof(next)));
		CHECK(next.header.state == state && next.header.id == id &&
		      next.header.stamp > first.stamp && next.header.bytes == bytes &&
		      !memcmp(&b, &next.header.body, bytes));
		CHECK(get_change(h, &got, 1) == bytes && !memcmp(&b, &got, bytes));
		CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
		CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0));
		check_idle(event);
	}

	/* Overflow while subscribed: WNF wakes on overflow, CM_GET reports
	 * BUFFER_OVERFLOW once, short buffer preserves head, and all 16 oldest
	 * records drain in strict FIFO order. */
	CHECK(!set_interface(1));
	d = receive(event, 0);
	CHECK(d.state == state && d.id == id);
	for (int i = 1; i < 18; ++i)
		CHECK(!set_interface(!(i & 1)));
	d = receive_pending(event, 0);
	CHECK(d.state == state && d.id == id);
	CHECK(notify_ioctl(h, 0x470804, &got, sizeof(got)) == BUFFER_OVERFLOW);
	CHECK(notify_ioctl(h, 0x470804, &got, 1) == BUFFER_TOO_SMALL);
	for (int i = 0; i < 16; ++i)
		CHECK(get_change(h, &got, i & 1) == bytes);
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	CHECK(!CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0));
	check_idle(event);

	/* Bounded backlog preserves its oldest entries without a subscriber too. */
	CHECK(!CALL("NtUnsubscribeWnfStateChange", PTR(&state)));
	for (int i = 0; i < 18; ++i)
		CHECK(!set_interface(!(i & 1)));
	CHECK(notify_ioctl(h, 0x470804, &got, sizeof(got)) == BUFFER_OVERFLOW);
	for (int i = 0; i < 16; ++i)
		CHECK(get_change(h, &got, i & 1) == bytes);
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	release(h);
	CHECK(!state_info(state, 0));
}

static void check_close(uint64_t event)
{
	struct registration req = { .bytes = 416, .flags = 1 };
	uint64_t h = open_device(1), dup = 0, state = 0, state2 = 0, id;
	struct delivery d;
	struct change got;

	/* Unregister drops unread queued events and deletes the WNF source. */
	CHECK(!register_filter(h, &req, sizeof(req), &state));
	id = subscribe(state);
	CHECK(!set_interface(1));
	CHECK(!set_interface(0));
	d = receive_pending(event, 0);
	CHECK(d.state == state && d.id == id);
	CHECK(!notify_ioctl(h, 0x47080c, NULL, 0));
	CHECK(!state_info(state, 0));
	CHECK(CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0) == NOT_FOUND);
	CHECK(notify_ioctl(h, 0x470804, &got, sizeof(got)) == INVALID_HANDLE);
	CHECK(!register_filter(h, &req, sizeof(req), &state2) && state2 != state);
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	release(h);
	CHECK(!state_info(state2, 0));
	check_idle(event);

	/* Closing one duplicated handle preserves the queue; last close detaches
	 * unread records and deletes the WNF source even with WNF in flight. */
	h = open_device(1);
	state = 0;
	CHECK(!register_filter(h, &req, sizeof(req), &state));
	id = subscribe(state);
	CHECK(!CALL("NtDuplicateObject", UINT64_MAX, h, UINT64_MAX, PTR(&dup), 0, 0, 2));
	CHECK(!set_interface(1));
	CHECK(!set_interface(0));
	d = receive_pending(event, 0);
	CHECK(d.state == state && d.id == id);
	release(h);
	CHECK(state_info(state, 0) == 1);
	CHECK(get_change(dup, &got, 0) == d.bytes && !memcmp(&got, &d.body, d.bytes));
	release(dup);
	CHECK(!state_info(state, 0));
	CHECK(CALL("NtGetCompleteWnfStateSubscription", PTR(&state), PTR(&id), 1, 0, 0, 0) == NOT_FOUND);
	check_idle(event);
}

/* A real synchronization event armed while unsignaled has to wake the port
 * when the kernel publishes later. The caller never sets this event. */
static void check_wait_packet(void)
{
	struct registration req = { .bytes = 416, .flags = 1 };
	uint64_t h = open_device(1), state = 0, event = 0, packet = 0, port = 0, id;
	int64_t timeout = -10000000, now = 0;

	CHECK(!register_filter(h, &req, sizeof(req), &state));
	CHECK(!CALL("NtCreateEvent", PTR(&event), 0x100003, 0, 1, 0));
	CHECK(!CALL("NtSetWnfProcessNotificationEvent", event));
	CHECK(!CALL("NtCreateIoCompletion", PTR(&port), 0x1f0003, 0, 1));
	CHECK(!CALL("NtCreateWaitCompletionPacket", PTR(&packet), 0x1f0001, 0));
	id = subscribe(state);
	for (uint32_t stamp = 1; stamp <= 2; stamp++) {
		struct delivery d;
		struct iosb io = {};
		uint64_t key = 0, context = 0;
		uint8_t already = 0xff;

		CHECK(!CALL("NtAssociateWaitCompletionPacket", packet, port, event, 0x3250,
			    0x1234, 0, stamp, PTR(&already)) && !already);
		CHECK(CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context),
			   PTR(&io), PTR(&now)) == 0x102);
		CHECK(!set_interface(stamp == 1));
		CHECK(!CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context),
			    PTR(&io), PTR(&timeout)));
		CHECK(key == 0x3250 && context == 0x1234 && !io.status && io.bytes == stamp);
		check_event(event, 0);
		d = receive(event, stamp - 1);
		CHECK(d.state == state && d.id == id && d.stamp == stamp);
		{
			struct change got;

			CHECK(get_change(h, &got, stamp - 1) == d.bytes &&
			      !memcmp(&got, &d.body, d.bytes));
			CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
		}
		CHECK(CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context),
			   PTR(&io), PTR(&now)) == 0x102);
	}
	CHECK(!CALL("NtSetWnfProcessNotificationEvent", 0));
	release(packet);
	release(port);
	release(event);
	release(h);
}

static void check_publication(void)
{
	uint64_t h = open_device(1), state = 0;
	struct registration req = { .bytes = 416, .flags = 1 };
	long page = sysconf(_SC_PAGESIZE);
	unsigned char *area, *out;
	struct iosb *io;

	CHECK(page >= 4096);
	area = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(area != MAP_FAILED);
	out = area + page - 4;
	io = (struct iosb *)(area + 3 * page - 8);
	CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), 0x470800,
		   PTR(&req), sizeof(req), PTR(io), 8) == INVALID_PARAMETER);
	CHECK(!mprotect(area + page, page, PROT_NONE));
	memset(out, 0xa5, 4);
	CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), 0x470800,
		   PTR(&req), sizeof(req), PTR(out), 8) == ACCESS_VIOLATION);
	CHECK(!io->bytes && io->status == ACCESS_VIOLATION);
	CHECK(out[0] == 0xa5 && out[1] == 0xa5 && out[2] == 0xa5 && out[3] == 0xa5);
	CHECK(!mprotect(area + page, page, PROT_READ | PROT_WRITE));
	CHECK(!CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), 0x470800,
		    PTR(&req), sizeof(req), PTR(out), 8));
	memcpy(&state, out, sizeof(state));
	CHECK(state && !io->status && io->bytes == 8 && state_info(state, 0));
	/* A split, half-inaccessible subscription ID must not attach a listener. */
	CHECK(!mprotect(area + page, page, PROT_NONE));
	CHECK(CALL("NtSubscribeWnfStateChange", PTR(&state), 0, 1, PTR(out)) == ACCESS_VIOLATION);
	CHECK(!state_info(state, 1));
	CHECK(!mprotect(area + page, page, PROT_READ | PROT_WRITE));
	CHECK(!CALL("NtSubscribeWnfStateChange", PTR(&state), 0, 1, PTR(out)));
	{
		uint64_t id;

		memcpy(&id, out, sizeof(id));
		CHECK(id && state_info(state, 1));
	}
	CHECK(!munmap(area, 4 * page));
	release(h);
	CHECK(!state_info(state, 0));
}

struct peer_args {
	pid_t parent;
	uint64_t source;
	int ready[2], finish[2];
	int close_explicitly;
};

static int peer_main(void *argument)
{
	struct peer_args *args = argument;
	uint64_t cid[2] = { (uint64_t)args->parent << 2, 0 };
	uint64_t process = 0, mine = 0, state = 0, remote = 0, event, id;
	struct registration req = { .bytes = 416, .flags = 1 };
	struct delivery d;
	uint32_t basic[14] = {};
	struct iosb io = {};
	char byte;

	alarm(3);
	close(args->ready[0]);
	close(args->finish[1]);
	/* Sharing the caller's mm does not confer access to its NT table. */
	if (CALL("NtDeviceIoControlFile", args->source, 0, 0, 0, PTR(&io), 0x470800,
		 PTR(&req), sizeof(req), PTR(&state), sizeof(state)) != INVALID_HANDLE || state)
		return 1;
	if (CALL("NtOpenProcess", PTR(&process), 0x40, 0, PTR(cid)))
		return 2;
	if (CALL("NtDuplicateObject", process, args->source, UINT64_MAX, PTR(&mine), 1, 0, 0))
		return 3;
	if (CALL("NtQueryObject", mine, 0, PTR(basic), sizeof(basic), 0) || basic[1] != 1)
		return 4;
	if (CALL("NtDeviceIoControlFile", mine, 0, 0, 0, PTR(&io), 0x470800,
		 PTR(&req), sizeof(req), PTR(&state), sizeof(state)) || !state)
		return 5;
	event = process_event();
	id = subscribe(state);
	if (CALL("NtDuplicateObject", UINT64_MAX, event, process, PTR(&remote), 0, 0, 2))
		return 6;
	if (write(args->ready[1], &remote, sizeof(remote)) != (ssize_t)sizeof(remote) ||
	    read(args->finish[0], &byte, 1) != 1)
		return 7;
	d = receive(event, 0);
	if (d.id != id || d.state != state || d.stamp != 1)
		return 8;
	{
		struct change got;

		if (get_change(mine, &got, 0) != d.bytes || memcmp(&got, &d.body, d.bytes))
			return 9;
	}
	if (args->close_explicitly) {
		release(mine);
		CHECK(!state_info(state, 0));
		CHECK(!CALL("NtSetWnfProcessNotificationEvent", 0));
		release(event);
		release(process);
	}
	return 0;
}

static void check_peer(int shared_mm)
{
	static unsigned char stack[65536] __attribute__((aligned(16)));
	struct peer_args args = {
		.parent = getpid(), .source = open_device(1), .close_explicitly = shared_mm
	};
	uint64_t event = 0, process = 0;
	int64_t immediate = 0;
	pid_t child;
	int status = 0;
	ssize_t n;

	CHECK(!pipe(args.ready) && !pipe(args.finish));
	if (shared_mm) {
		child = clone(peer_main, stack + sizeof(stack), CLONE_VM | SIGCHLD, &args);
	} else {
		child = fork();
		if (!child)
			_exit(peer_main(&args));
	}
	CHECK(child > 0);
	close(args.ready[1]);
	close(args.finish[0]);
	n = read(args.ready[0], &event, sizeof(event));
	close(args.ready[0]);
	release(args.source);
	if (n == (ssize_t)sizeof(event)) {
		uint64_t cid[2] = { (uint64_t)child << 2, 0 };

		CHECK(!CALL("NtOpenProcess", PTR(&process), 0x100000, 0, PTR(cid)));
		check_event(event, 0);
		CHECK(!set_interface(1));
		check_event(event, 1);
		CHECK(write(args.finish[1], "x", 1) == 1);
	}
	close(args.finish[1]);
	CHECK(waitpid(child, &status, 0) == child);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		fprintf(stderr, "cm_notify peer shared_mm=%d status=%x\n", shared_mm, status);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status) && event);
	CHECK(!CALL("NtWaitForSingleObject", process, 0, PTR(&immediate)));
	release(process);
	/* The duplicated Event survives the child's state and process. */
	CHECK(!CALL("NtResetEvent", event, 0));
	check_event(event, 0);
	CHECK(!set_interface(0));
	check_event(event, 0);
	release(event);
}

static void test_lifecycle(void)
{
	uint64_t h = open_device(1), api = open_device(0), duplicate = 0;
	uint64_t event, state = 0, spare = 0, id, other = 0;
	struct registration req = { .bytes = 416, .flags = 1 };
	struct delivery d;
	struct gb_device_ioctl driver = {
		.device_name = "\\Device\\GlassboneHello", .reserved = GB_IRP_OP_CREATE
	};
	int32_t st;

	CHECK(!ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &driver) && !driver.nt_status);
	driver_file = driver.bytes_returned;
	CHECK(driver_file && driver_file <= UINT32_MAX >> GB_IRP_FILE_ID_SHIFT);
	st = set_interface(0);
	CHECK(!st || st == NAME_NOT_FOUND);
	check_interfaces(api, 0);
	{
		struct iosb io = {};
		uint64_t weak = 0;

		CHECK(!CALL("NtCreateEvent", PTR(&weak), 1, 0, 0, 0));
		CHECK(CALL("NtSetWnfProcessNotificationEvent", weak) == ACCESS_DENIED);
		CHECK(CALL("NtDeviceIoControlFile", h, weak, 0, 0, PTR(&io), 0x470800,
			   PTR(&req), sizeof(req), PTR(&state), sizeof(state)) == ACCESS_DENIED && !state);
		release(weak);
		CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470800,
			   PTR(&req), sizeof(req), PTR(&state), 7) == BUFFER_TOO_SMALL && !state);
		CHECK(CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x470800,
			   PTR(&req), sizeof(req), 1, 8) == ACCESS_VIOLATION);
	}
	event = process_event();
	CHECK(!register_filter(h, &req, sizeof(req), &state));
	CHECK(register_filter(h, &req, sizeof(req), &spare) == ALREADY_REGISTERED && !spare);
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	CHECK(notify_ioctl(h, 0x470808, NULL, 0) == INVALID_REQUEST);
	CHECK(CALL("NtDeleteWnfStateName", PTR(&state)) == ACCESS_DENIED);
	CHECK(CALL("NtDeleteWnfStateData", PTR(&state), 0) == ACCESS_DENIED);
	CHECK(CALL("NtUpdateWnfStateData", PTR(&state), 0, 0, 0, 0, 0, 0) == ACCESS_DENIED);
	id = subscribe(state);
	/* An invalid result pointer must also preserve an existing event mask. */
	CHECK(CALL("NtSubscribeWnfStateChange", PTR(&state), 0, 0, 8) == ACCESS_VIOLATION);
	check_idle(event);
	CHECK(!CALL("NtDuplicateObject", UINT64_MAX, h, UINT64_MAX, PTR(&duplicate), 0, 0, 2));
	release(h);
	CHECK(!set_interface(1));
	check_interfaces(api, 1);
	check_event(event, 1);
	CHECK(CALL("NtGetCompleteWnfStateSubscription", 0, 0, 0, 0, PTR(&d), sizeof(d) - 1) == BUFFER_TOO_SMALL);
	CHECK(CALL("NtGetCompleteWnfStateSubscription", 0, 0, 0, 0, 8, 0x1030) == ACCESS_VIOLATION);
	d = receive(event, 0);
	CHECK(d.id == id && d.state == state && d.stamp == 1);
	{
		struct change got;

		CHECK(get_change(duplicate, &got, 0) == d.bytes && !memcmp(&got, &d.body, d.bytes));
		CHECK(notify_ioctl(duplicate, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	}
	CHECK(set_interface(1) == NAME_EXISTS);
	check_idle(event);

	/* A later registration sees future transitions only. */
	h = open_device(1);
	CHECK(!register_filter(h, &req, sizeof(req), &spare) && spare != state);
	other = subscribe(spare);
	check_idle(event);
	CHECK(!set_interface(0));
	check_interfaces(api, 0);
	{
		unsigned int seen = 0;

		for (int i = 0; i < 2; i++) {
			struct change got;

			d = receive(event, 1);
			if (d.state == state && d.id == id && d.stamp == 2) {
				CHECK(get_change(duplicate, &got, 1) == d.bytes &&
				      !memcmp(&got, &d.body, d.bytes));
				seen |= 1;
			}
			if (d.state == spare && d.id == other && d.stamp == 1) {
				CHECK(get_change(h, &got, 1) == d.bytes &&
				      !memcmp(&got, &d.body, d.bytes));
				seen |= 2;
			}
		}
		CHECK(seen == 3);
	}
	CHECK(set_interface(0) == NAME_NOT_FOUND);
	check_idle(event);
	CHECK(!CALL("NtUnsubscribeWnfStateChange", PTR(&state)) && !state_info(state, 1));
	CHECK(!notify_ioctl(duplicate, 0x47080c, NULL, 0));
	CHECK(!state_info(state, 0));
	CHECK(CALL("NtSubscribeWnfStateChange", PTR(&state), 0, 1, PTR(&id)) == NAME_NOT_FOUND);
	CHECK(CALL("NtUpdateWnfStateData", PTR(&state), 0, 0, 0, 0, 0, 0) == NAME_NOT_FOUND);
	CHECK(notify_ioctl(duplicate, 0x47080c, NULL, 0) == INVALID_HANDLE);
	id = 0;
	CHECK(!register_filter(duplicate, &req, sizeof(req), &id) && id != state);
	release(duplicate);
	CHECK(!state_info(id, 0));
	release(h);
	CHECK(!state_info(spare, 0));
	CHECK(!set_interface(1));
	check_interfaces(api, 1);
	check_idle(event);
	CHECK(!set_interface(0));
	check_idle(event);
	release(api);
	check_filters(event);
	check_queue(event);
	check_close(event);
	CHECK(!CALL("NtSetWnfProcessNotificationEvent", 0));
	release(event);
	check_wait_packet();
	check_publication();
	check_peer(0);
	check_peer(1);
	driver.reserved = (driver_file << GB_IRP_FILE_ID_SHIFT) | GB_IRP_OP_CLOSE;
	CHECK(!ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &driver) && !driver.nt_status);
	puts("PASS cm_notify: WNF payload, queue, retry, GET, wait packet, IOCP, filters, CMApi visibility, split pages, duplicate, fork/CLONE_VM, teardown");
}

int main(int argc, char **argv)
{
	alarm(8);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	if (argc == 1) {
		test_lifecycle();
	} else if (argc == 2 && (!strcmp(argv[1], "on") || !strcmp(argv[1], "off"))) {
		int32_t st = set_interface(!strcmp(argv[1], "on"));

		printf("CM_TRIGGER %s %08x\n", argv[1], (unsigned)st);
		CHECK(st >= 0 || (st == NAME_NOT_FOUND && !strcmp(argv[1], "off")));
	} else {
		fprintf(stderr, "usage: cm_notify [on|off]\n");
		return 2;
	}
	close(fd);
	return 0;
}
