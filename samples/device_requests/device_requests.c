// SPDX-License-Identifier: GPL-2.0-only
/*
 * Requests that a driver keeps: how a program hears of their end, how it takes them back, and what happens to them when
 * the file is closed or the program ends. The rules are those of pipes on Windows 11 (samples/pipe_services); keeper.sys
 * is the driver. lsass waits with such a request for the kernel, and nobody can sign in if that fails.
 *
 * Build: make, load keeper.sys with gbctl, then
 *        cc -O2 -Wall -Wextra -pthread -I../../include -o device_requests device_requests.c && ./device_requests
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"
#include "keeper.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#define PENDING         0x103U
#define TIMEOUT         0x102U
#define NO_MORE_ENTRIES 0x8000001AU
#define ACCESS_VIOLATION 0xC0000005U
#define BAD_PARAMETER   0xC000000DU
#define CANCELED        0xC0000120U
#define NOT_FOUND       0xC0000225U
#define UNTOUCHED       0x5555U
#define SYNC_NONALERT   0x20U
#define GENERIC_RW      0xC0100000U
#define CONTEXT         0x77U
#define KEY             0x5E7U
#define ID_PER_PID      4U
#define STEPS           2000 /* of a millisecond: how long to wait for something that has to happen */

struct iosb {
	uint64_t status, info;
};

static int g_fd;
static unsigned int g_passed, g_failed;

static void check(int good, const char *what, uint32_t got)
{
	if (good) {
		g_passed++;
		return;
	}
	g_failed++;
	printf("FAIL %s: %08x\n", what, got);
}

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static uint64_t open_with(const char *name, uint32_t options, const void *extras, uint32_t extras_length)
{
	struct {
		uint16_t length, room;
		uint32_t pad;
		uint64_t text;
	} us = { 0 };
	struct {
		uint32_t length, pad;
		uint64_t root, name;
		uint32_t flags, pad2;
		uint64_t sd, qos;
	} oa = { 0 };
	uint16_t wide[64];
	struct iosb io;
	uint64_t h = 0;
	size_t i;

	for (i = 0; name[i] && i < 64; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	return CALL("NtCreateFile", PTR(&h), GENERIC_RW, PTR(&oa), PTR(&io), 0, 0, 3, 1, options, PTR(extras), extras_length) ? 0 : h;
}

static uint64_t open_device(const char *name, uint32_t options)
{
	return open_with(name, options, NULL, 0);
}

static uint64_t open_keeper(uint32_t options)
{
	return open_device("\\Device\\GlassboneKeeper", options);
}

static uint32_t control(uint64_t file, uint64_t event, uint64_t context, struct iosb *io, uint32_t code, const void *in,
			uint32_t in_len, void *out, uint32_t out_len)
{
	return CALL("NtDeviceIoControlFile", file, event, 0, context, PTR(io), code, PTR(in), in_len, PTR(out), out_len);
}

static uint64_t new_event(void)
{
	uint64_t h = 0;

	check(!CALL("NtCreateEvent", PTR(&h), 0x1F0003, 0, 0, 0), "an event", 0);
	return h;
}

static uint32_t is_signaled(uint64_t h)
{
	int64_t now = 0;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&now)) == 0;
}

static int becomes_signaled(uint64_t h)
{
	int64_t patience = -(int64_t)STEPS * 10000;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&patience)) == 0;
}

static uint32_t count_kept(uint64_t file)
{
	struct iosb io;
	uint32_t n = ~0U;

	control(file, 0, 0, &io, KEEPER_COUNT, NULL, 0, &n, sizeof(n));
	return n;
}

static int wait_for_count(uint64_t file, uint32_t wanted)
{
	int i;

	for (i = 0; i < STEPS && count_kept(file) != wanted; i++)
		usleep(1000);
	return i < STEPS;
}

/* Lets the driver end the oldest request it has. */
static uint32_t answer(uint64_t file, uint32_t status, uint32_t value, uint32_t *who)
{
	const struct keeper_answer a = { status, value };
	struct iosb io;
	uint32_t pid = 0, st = control(file, 0, 0, &io, KEEPER_ANSWER, &a, sizeof(a), &pid, sizeof(pid));

	if (who)
		*who = pid;
	return st;
}

static void test_event(uint64_t other)
{
	const uint64_t file = open_keeper(0), event = new_event();
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t out = 0, who = 0, st;

	check(!is_signaled(file), "a new file is not signaled", 0);
	st = control(file, event, 0, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	check(st == PENDING, "the driver keeps the request", st);
	check((uint32_t)io.status == UNTOUCHED && !is_signaled(event) && !is_signaled(file), "nothing has ended", (uint32_t)io.status);
	st = answer(other, 0, 0x1234, &who);
	check(!st && who == (uint32_t)getpid() * ID_PER_PID, "the driver knows whose request it is", who);
	check(becomes_signaled(event), "the event tells of the end", 0);
	check(!io.status && io.info == sizeof(out) && out == 0x1234, "status and answer", out);
	check(!is_signaled(file), "with an event the file stays quiet", 0);

	/* An error that comes later is in the status block. */
	io.status = UNTOUCHED;
	st = control(file, event, 0, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	check(st == PENDING && !is_signaled(event), "the event starts anew", st);
	answer(other, 0xC0000010U, 0x9999, NULL);
	check(becomes_signaled(event) && (uint32_t)io.status == 0xC0000010U && out == 0x1234, "a later error", (uint32_t)io.status);

	/* Without an event it is the file. */
	st = control(file, 0, 0, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	check(st == PENDING && !is_signaled(file), "the file starts anew", st);
	answer(other, 0, 7, NULL);
	check(becomes_signaled(file) && out == 7, "the file tells of the end", out);

	st = control(file, event, 0, &io, KEEPER_PENDING_NOW, NULL, 0, &out, sizeof(out));
	check(st == PENDING, "pending and over", st);
	check(becomes_signaled(event) && out == KEEPER_NOW_VALUE, "pending and over: the answer", out);
	CALL("NtClose", event);
	CALL("NtClose", file);
}

static void test_port(uint64_t other)
{
	const uint64_t file = open_keeper(0);
	uint64_t port = 0, key = 0, context = 0;
	struct { uint64_t port, key; } bind = { 0, KEY };
	struct iosb io = { UNTOUCHED, UNTOUCHED }, got = { 0 }, set;
	int64_t patience = -(int64_t)STEPS * 10000, now = 0;
	uint32_t out = 0, st, modes = 1;

	CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 0);
	bind.port = port;
	st = CALL("NtSetInformationFile", file, PTR(&set), PTR(&bind), sizeof(bind), 30);
	check(!st, "a completion port", st);
	control(file, 0, CONTEXT, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&got), PTR(&now));
	check(st == TIMEOUT, "nothing at the port yet", st);
	answer(other, 0, 1, NULL);
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&got), PTR(&patience));
	check(!st && key == KEY && context == CONTEXT && !got.status && got.info == sizeof(out), "the end at the port", st);
	/* This mode is only about requests that are over at once. */
	CALL("NtSetInformationFile", file, PTR(&set), PTR(&modes), sizeof(modes), 41);
	control(file, 0, CONTEXT, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	answer(other, 0, 1, NULL);
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&got), PTR(&patience));
	check(!st, "the end at the port with another mode", st);
	control(file, 0, CONTEXT, &io, KEEPER_COUNT, NULL, 0, &out, sizeof(out));
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&got), PTR(&now));
	check(st == TIMEOUT, "over at once, and no packet", st);
	CALL("NtClose", port);
	CALL("NtClose", file);
}

static void test_cancel(uint64_t other)
{
	const uint64_t file = open_keeper(0), event = new_event();
	struct iosb one = { UNTOUCHED, UNTOUCHED }, two = one, io;
	uint32_t out, st;

	st = CALL("NtCancelIoFileEx", file, 0, PTR(&io));
	check(st == NOT_FOUND, "nothing to cancel", st);
	control(file, event, 0, &one, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	control(file, 0, 0, &two, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	st = CALL("NtCancelIoFileEx", file, PTR(&one), PTR(&io));
	check(!st && becomes_signaled(event) && (uint32_t)one.status == CANCELED, "one of two canceled", (uint32_t)one.status);
	check((uint32_t)two.status == UNTOUCHED && count_kept(other) == 1, "the other goes on", (uint32_t)two.status);
	st = CALL("NtCancelIoFile", file, PTR(&io));
	check(!st && becomes_signaled(file) && (uint32_t)two.status == CANCELED, "all of the thread canceled", (uint32_t)two.status);
	check(!count_kept(other) && answer(other, 0, 0, NULL) == NO_MORE_ENTRIES, "the driver has none left", 0);
	CALL("NtClose", event);
	CALL("NtClose", file);
}

/* The last handle goes: the driver hears of it and gives up the requests. */
static void test_close(uint64_t other)
{
	const uint64_t file = open_keeper(0), event = new_event();
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t out;
	int status = 0;
	pid_t child;

	control(file, event, 0, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
	CALL("NtClose", file);
	check(becomes_signaled(event) && (uint32_t)io.status == CANCELED, "closed with a request", (uint32_t)io.status);
	CALL("NtClose", event);

	child = fork();
	if (!child) {
		uint64_t mine;

		g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
		mine = open_keeper(0);
		control(mine, 0, 0, &io, KEEPER_KEEP, NULL, 0, &out, sizeof(out));
		_exit(count_kept(mine) == 1 ? 0 : 1);
	}
	waitpid(child, &status, 0);
	check(!status, "a request of another program", (uint32_t)status);
	check(wait_for_count(other, 0), "gone with its program", count_kept(other));
}

struct waiter {
	uint64_t file;
	uint32_t st, out;
	struct iosb io;
};

static void *wait_in_call(void *arg)
{
	struct waiter *w = arg;

	w->st = control(w->file, 0, 0, &w->io, KEEPER_KEEP, NULL, 0, &w->out, sizeof(w->out));
	return NULL;
}

/* A synchronous file: the call itself lasts. */
static void test_synchronous(uint64_t other)
{
	struct waiter w = { .file = open_keeper(SYNC_NONALERT), .st = UNTOUCHED };
	pthread_t thread;

	pthread_create(&thread, NULL, wait_in_call, &w);
	check(wait_for_count(other, 1) && w.st == UNTOUCHED, "the call waits", w.st);
	answer(other, 0, 42, NULL);
	pthread_join(thread, NULL);
	check(!w.st && w.out == 42 && w.io.info == sizeof(w.out), "and has the answer", w.st);
	pthread_create(&thread, NULL, wait_in_call, &w);
	wait_for_count(other, 1);
	answer(other, 0xC0000010U, 0, NULL);
	pthread_join(thread, NULL);
	check(w.st == 0xC0000010U, "and the error", w.st);
	CALL("NtClose", w.file);
}

static void test_buffers(uint64_t other)
{
	const uint64_t file = open_keeper(0), event = new_event();
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	static uint8_t large[3 * 4096] __attribute__((aligned(4096)));
	uint8_t *odd = large + 4096 - 5; /* across two pages */
	uint32_t st, bad = 0, i, out = 0;
	int64_t start = 0;

	for (i = 0; i < 4096; i++)
		odd[i] = (uint8_t)i;
	st = control(file, event, 0, &io, KEEPER_INVERT, NULL, 0, odd, 4096);
	for (i = 0; i < 4096; i++)
		bad += odd[i] != (uint8_t)~i;
	check(!st && !bad && !odd[-1] && !odd[4096], "a buffer changed in place", st ? st : bad);
	st = control(file, event, 0, &io, KEEPER_INVERT, NULL, 0, NULL, 0);
	check(st == BAD_PARAMETER, "no buffer, no list", st);
	st = control(file, event, 0, &io, KEEPER_INVERT, NULL, 0, (void *)0x10000, 64);
	check(st == ACCESS_VIOLATION, "a buffer that is not there", st);
	st = control(file, event, 0, &io, KEEPER_INVERT, NULL, 0, (void *)0xFFFF888000000000ULL, 64);
	check(st == ACCESS_VIOLATION, "a buffer of the kernel", st);
	st = control(file, event, 0, NULL, KEEPER_COUNT, NULL, 0, &out, sizeof(out));
	check(st == ACCESS_VIOLATION, "no status block", st);

	/* Reading */
	st = CALL("NtReadFile", file, event, 0, 0, PTR(&io), PTR(&out), sizeof(out), 0, 0);
	check(st == BAD_PARAMETER, "to read without a position", st);
	st = CALL("NtReadFile", file, event, 0, 0, PTR(&io), PTR(&out), sizeof(out), PTR(&start), 0);
	check(st == PENDING, "the driver keeps the reader", st);
	answer(other, 0, 0xFEEDU, NULL);
	check(becomes_signaled(event) && out == 0xFEEDU && io.info == sizeof(out), "what was read", out);
	CALL("NtClose", event);
	CALL("NtClose", file);
}

/* What a program opens a device with (extended attributes) is for the driver. */
static void test_extras(uint64_t other)
{
	static const struct {
		uint32_t next;
		uint8_t flags, name_length;
		uint16_t value_length;
		char name[7], value[5];
	} extras = { 0, 0, 6, 5, "Packet", { 'h', 'e', 'l', 'l', 'o' } };
	struct keeper_extras got = { 0 };
	struct iosb io;
	uint64_t file;
	uint32_t st;

	file = open_with("\\Device\\GlassboneKeeper", SYNC_NONALERT, &extras, sizeof(extras));
	st = control(other, 0, 0, &io, KEEPER_EXTRAS, NULL, 0, &got, sizeof(got));
	check(file && !st && got.length == sizeof(extras) && !memcmp(got.bytes, &extras, sizeof(extras)), "extended attributes", got.length);
	CALL("NtClose", file);
	file = open_keeper(SYNC_NONALERT);
	st = control(other, 0, 0, &io, KEEPER_EXTRAS, NULL, 0, &got, sizeof(got));
	check(file && !st && !got.length, "and none", got.length);
	CALL("NtClose", file);
}

/* What a program hears of the events of drivers, through \Device\WMIDataDevice as wmiclnt.dll uses it */
#define WMI_OPEN_DATA   0x0022413CU
#define WMI_QUERY_ALL   0x00224000U
#define WMI_QUERY_ONE   0x00224004U
#define WMI_CHANGE      0x00228008U
#define WMI_CHANGE_ITEM 0x0022800CU
#define WMI_METHOD      0x00228024U
#define WMI_OPEN_EVENT  0x00224140U
#define WMI_RECEIVE     0x00228144U
#define NOTIFICATION    4U
#define SYNCHRONIZE     0x00100000U
#define INVALID_HANDLE  0xC0000008U

struct open_event {
	uint64_t attributes;
	uint32_t access, rest;
	uint64_t handle;
};
struct listen {
	uint32_t count, rest;
	uint64_t handles[2];
};
struct happened { /* the event of keeper.sys */
	uint32_t bytes, provider, version, next;
	uint64_t time;
	uint8_t guid[16];
	uint32_t client, flags;
	uint32_t value, rest;
};

static uint64_t open_wmi(uint64_t wmi, uint32_t code, const char *guid, uint32_t access, uint32_t *status)
{
	struct {
		uint16_t length, room;
		uint32_t pad;
		uint64_t text;
	} us = { 0 };
	struct {
		uint32_t length, pad;
		uint64_t root, name;
		uint32_t flags, pad2;
		uint64_t sd, qos;
	} oa = { .length = sizeof(oa), .name = PTR(&us) };
	struct open_event ask = { .attributes = PTR(&oa), .access = access };
	uint16_t wide[64];
	char name[64];
	struct iosb io;
	int i;

	snprintf(name, sizeof(name), "\\WmiGuid\\%s", guid);
	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	*status = control(wmi, 0, 0, &io, code, &ask, sizeof(ask), &ask, sizeof(ask));
	return *status ? 0 : ask.handle;
}

static uint64_t open_event(uint64_t wmi, const char *guid, uint32_t access, uint32_t *status)
{
	return open_wmi(wmi, WMI_OPEN_EVENT, guid, access, status);
}

static uint32_t announce(uint64_t keeper, uint8_t first, uint32_t value)
{
	const struct keeper_event e = { .guid = { first, 0x22, 0x33, 0x44, 1, 0, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10 }, .value = value };
	struct iosb io;

	return control(keeper, 0, 0, &io, KEEPER_ANNOUNCE, &e, sizeof(e), NULL, 0);
}

static void test_events(uint64_t other)
{
	const uint64_t now = open_device("\\Device\\WMIDataDevice", SYNC_NONALERT), wmi = open_device("\\Device\\WMIDataDevice", 0);
	const uint64_t event = new_event();
	const int64_t at_once = 0;
	struct listen listen = { .count = 2 };
	struct happened got[3];
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t st;

	check(now && wmi, "the device for events", 0);
	listen.handles[0] = open_event(now, "44332211-0001-0002-0304-05060708090a", NOTIFICATION | SYNCHRONIZE, &st);
	check(listen.handles[0] != 0, "an event", st);
	listen.handles[1] = open_event(now, "44332212-0001-0002-0304-05060708090A", NOTIFICATION, &st);
	check(listen.handles[1] != 0, "a second one", st);
	open_event(now, "44332212-0001-0002-0304", NOTIFICATION, &st);
	check(st == 0xC0000033U, "a name that is no GUID", st);
	st = CALL("NtWaitForSingleObject", listen.handles[0], 0, PTR(&at_once));
	check(st == TIMEOUT, "programs can wait for an event itself", st);
	st = CALL("NtWaitForSingleObject", listen.handles[1], 0, PTR(&at_once));
	check(st == 0xC0000022U, "but have to ask for that right", st);

	st = control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, sizeof(got));
	check(st == PENDING && !is_signaled(event), "nothing has happened", st);
	st = announce(other, 0x13, 1);
	check(!st && !is_signaled(event), "somebody else's event", st);
	st = announce(other, 0x11, 2);
	check(!st && becomes_signaled(event) && !io.status && io.info == offsetof(struct happened, rest), "the event", (uint32_t)io.status);
	check(got[0].bytes == io.info && got[0].value == 2 && got[0].guid[0] == 0x11 && !got[0].next, "what it says", got[0].value);

	/* What happens while nobody asks is not lost. */
	announce(other, 0x12, 3);
	announce(other, 0x11, 4);
	check(is_signaled(listen.handles[0]) && is_signaled(listen.handles[0]), "it is signaled until somebody asks", 0);
	st = control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, sizeof(got));
	check((!st || st == PENDING) && becomes_signaled(event) && got[0].value == 4 && got[0].next == sizeof(*got) && got[1].value == 3 &&
	      !got[1].next, "two at once", got[1].value);
	check(!is_signaled(listen.handles[0]), "and no longer", 0);
	announce(other, 0x11, 5);
	st = control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, 0x38);
	check((!st || st == PENDING) && becomes_signaled(event) && got[0].value == 5 && io.info == 0x34, "just enough room", (uint32_t)io.info);

	/* The end of the wait */
	st = control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, sizeof(got));
	check(st == PENDING, "to wait again", st);
	st = CALL("NtCancelIoFileEx", wmi, PTR(&io), PTR(got));
	check(!st && becomes_signaled(event) && io.status == CANCELED, "cancelled", (uint32_t)io.status);
	control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, sizeof(got));
	CALL("NtClose", listen.handles[0]);
	check(becomes_signaled(event) && (uint32_t)io.status == INVALID_HANDLE, "one of the events is closed", (uint32_t)io.status);
	st = control(wmi, event, 0, &io, WMI_RECEIVE, &listen, sizeof(listen), got, sizeof(got));
	check(st == INVALID_HANDLE, "to wait for a closed one", st);
	CALL("NtClose", listen.handles[1]);
	CALL("NtClose", event);
	CALL("NtClose", wmi);
	CALL("NtClose", now);
}

/* ---- Data that a driver offers ---- */

#define NUMBERS "44332221-0001-0002-0304-05060708090a"
struct node {
	uint32_t bytes, provider, version, next;
	uint64_t time;
	uint8_t guid[16];
	uint32_t client, flags;
	uint32_t body[52];
};

/* A request for one instance. @item: of it, or the number of a method; the value goes with it when @code changes something. */
static uint32_t one(uint64_t wmi, uint64_t block, uint32_t code, const char *instance, uint32_t item, uint32_t value, struct node *got)
{
	const int part = code == WMI_CHANGE_ITEM || code == WMI_METHOD, ask = code == WMI_QUERY_ONE;
	const uint32_t head = part ? 68 : 64;
	struct node n = { .time = block, .flags = code == WMI_METHOD ? 0x8000 : code == WMI_CHANGE_ITEM ? 4 : 2 };
	uint8_t *raw = (uint8_t *)&n;
	uint16_t length = (uint16_t)(2 * strlen(instance));
	const uint32_t data = (head + 2 + length + 7) & ~7U;
	struct iosb io = { 0 };
	uint32_t i, st;

	n.body[0] = head;
	if (part)
		n.body[2] = item;
	n.body[part ? 3 : 2] = data;
	n.body[part ? 4 : 3] = ask ? 0 : sizeof(value);
	memcpy(raw + head, &length, 2);
	for (i = 0; instance[i]; i++)
		raw[head + 2 + 2 * i] = (uint8_t)instance[i];
	memcpy(raw + data, &value, sizeof(value));
	n.bytes = data + (ask ? 0 : sizeof(value));
	memset(got, 0, sizeof(*got));
	st = control(wmi, 0, 0, &io, code, &n, n.bytes, got, ask || code == WMI_METHOD ? sizeof(*got) : 12);
	if (!st && (ask || code == WMI_METHOD))
		memcpy(&got->client, (uint8_t *)got + data, sizeof(value)); /* where the test looks */
	return st;
}

static uint32_t listeners(uint64_t keeper)
{
	struct iosb io;
	uint32_t n = 0;

	control(keeper, 0, 0, &io, KEEPER_LISTENERS, NULL, 0, &n, sizeof(n));
	return n;
}

static void test_data(uint64_t other)
{
	const uint64_t wmi = open_device("\\Device\\WMIDataDevice", SYNC_NONALERT);
	struct node n = { .bytes = 48, .flags = 1 }, got;
	struct iosb io = { 0 };
	uint64_t block, reader, event, again;
	uint32_t st, before = listeners(other);

	block = open_wmi(wmi, WMI_OPEN_DATA, NUMBERS, 0x13, &st);
	check(block != 0, "a block of a driver", st);
	open_wmi(wmi, WMI_OPEN_DATA, "44332229-0001-0002-0304-05060708090a", 1, &st);
	check(st == 0xC0000295U, "a block that it does not have", st);
	n.time = block;
	st = control(wmi, 0, 0, &io, WMI_QUERY_ALL, &n, 48, &got, 72);
	check(!st && got.flags == 0x20 && got.body[0] == 0x80, "all of it: how much room it takes", got.body[0]);
	st = control(wmi, 0, 0, &io, WMI_QUERY_ALL, &n, 48, &got, sizeof(got));
	check(!st && io.info == 0x80 && got.bytes == 0x80 && got.flags == 0x81 && got.body[1] == 2, "all of it", (uint32_t)io.info);
	check(got.body[7] == 11 && got.body[8] == 22, "the numbers of both instances", got.body[8]);
	{
		const uint8_t *raw = (const uint8_t *)&got;
		const uint32_t *places = (const uint32_t *)(raw + got.body[2]);

		check(got.body[2] == 84 && places[0] == 92 && places[1] == 106, "where their names are", places[1]);
		check(*(const uint16_t *)(raw + places[0]) == 12 && raw[places[0] + 2] == 'F' && *(const uint16_t *)(raw + places[1]) == 14 &&
		      raw[places[1] + 2] == 'S' && !raw[places[1] + 14], "the names, with an end", raw[places[1] + 2]);
	}
	st = one(wmi, block, WMI_QUERY_ONE, "second", 0, 0, &got);
	check(!st && got.client == 22 && got.body[1] == 1 && got.flags == 0x82, "the second one by its name", got.client);
	st = one(wmi, block, WMI_QUERY_ONE, "Third", 0, 0, &got);
	check(st == 0xC0000296U, "one that is not there", st);
	st = one(wmi, block, WMI_CHANGE, "First", 0, 100, &got);
	check(!st && !one(wmi, block, WMI_QUERY_ONE, "First", 0, 0, &got) && got.client == 100, "another number", got.client);
	st = one(wmi, block, WMI_CHANGE_ITEM, "First", 1, 200, &got);
	check(!st && !one(wmi, block, WMI_QUERY_ONE, "First", 0, 0, &got) && got.client == 200, "another item", got.client);
	st = one(wmi, block, WMI_CHANGE_ITEM, "First", 2, 200, &got);
	check(st == 0xC0000297U, "what the driver refuses", st);
	st = one(wmi, block, WMI_METHOD, "Second", 7, 5, &got);
	check(!st && got.client == 27, "a method, and its answer", got.client);
	one(wmi, block, WMI_CHANGE, "First", 0, 11, &got);
	one(wmi, block, WMI_CHANGE, "Second", 0, 22, &got);
	reader = open_wmi(wmi, WMI_OPEN_DATA, NUMBERS, 1, &st);
	st = one(wmi, reader, WMI_CHANGE, "First", 0, 1, &got);
	check(st == 0xC0000022U, "without the right to change", st);

	/* The driver hears when the first program listens to its event, and when the last one stops. */
	event = open_event(wmi, "44332211-0001-0002-0304-05060708090a", NOTIFICATION, &st);
	again = open_event(wmi, "44332211-0001-0002-0304-05060708090a", NOTIFICATION, &st);
	check(listeners(other) == before + 1, "somebody listens", listeners(other));
	CALL("NtClose", event);
	check(listeners(other) == before + 1, "still", listeners(other));
	CALL("NtClose", again);
	check(listeners(other) == before + 0x10001, "nobody any more", listeners(other));
	CALL("NtClose", reader);
	CALL("NtClose", block);
	CALL("NtClose", wmi);
}

int main(void)
{
	uint64_t other;

	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0)
		return 1;
	alarm(60);
	other = open_keeper(SYNC_NONALERT);
	if (!other) {
		printf("keeper.sys is not loaded\n");
		return 1;
	}
	test_event(other);
	test_port(other);
	test_cancel(other);
	test_close(other);
	test_synchronous(other);
	test_buffers(other);
	test_extras(other);
	test_events(other);
	test_data(other);
	CALL("NtClose", other);
	printf("device_requests: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
