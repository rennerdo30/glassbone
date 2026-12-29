// SPDX-License-Identifier: GPL-2.0-only
/*
 * Notifications of Event Tracing for Windows (kernel/nt_etw_notify.c): who gets them, in which order, what their headers say,
 * and how questions are answered. All values are what Windows 11 (build 26300) gives.
 *
 * cc -O2 -Wall -Wextra -I../../include -o etw_notices etw_notices.c && ./etw_notices
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)            ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...)   service(name, (uint64_t[11]){ __VA_ARGS__ })
#define INVALID_HANDLE    0xC0000008U
#define INVALID_PARAMETER 0xC000000DU
#define TOO_SMALL         0xC0000023U
#define WRONG_TYPE        0xC0000024U
#define WRONG_SIZE        0xC0000206U
#define UNSUCCESSFUL      0xC0000001U
#define NOBODY_KNOWS_IT   0xC0000295U
#define SENDER_HAS_GONE   0xC0000301U
#define NO_MORE           0x8000001AU
#define MORE              0x105U
#define TIMEOUT           0x102U
#define NARROW            0x80000000U /* from the ntdll.dll of a 32-bit program */

enum { REGISTER = 15, FETCH = 16, SEND = 17, ANSWER = 18, COLLECT = 19 };
enum { NO_REPLY = 1, LEGACY_ENABLE = 2, ENABLE = 3, TEST = 8 };

struct header {
	uint32_t type, size, offset;
	uint8_t wants_answer, pad[3];
	uint32_t timeout, count;
	uint64_t handle;
	uint32_t target, source;
	uint8_t to[16], from[16];
};
struct packet {
	struct header h;
	uint32_t value[4];
};

static int g_fd, g_good, g_bad;
static uint32_t g_length;
static uint8_t g_guid[16] = "gb notices test";

static uint32_t service(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xDEADU : (uint32_t)request.nt_status;
}

static uint32_t control(uint32_t what, const void *in, uint32_t in_size, void *out, uint32_t out_size)
{
	return CALL("NtTraceControl", what, PTR(in), in_size, PTR(out), out_size, PTR(&g_length));
}

static void expect(const char *what, uint64_t got, uint64_t wanted)
{
	if (got == wanted) {
		g_good++;
		return;
	}
	g_bad++;
	printf("FAIL: %s: %#llx, not %#llx\n", what, (unsigned long long)got, (unsigned long long)wanted);
}

static uint64_t enroll_from(uint32_t caller, uint32_t type, uint16_t number)
{
	uint8_t in[0xA0] = { 0 }, out[0x200] = { 0 };
	uint64_t handle = 0;

	memcpy(in, g_guid, sizeof(g_guid));
	memcpy(in + 0x10, &type, sizeof(type));
	memcpy(in + 0x14, &number, sizeof(number));
	if (control(REGISTER | caller, in, sizeof(in), out, sizeof(out)))
		return 0;
	memcpy(&handle, out + 0x18, sizeof(handle));
	return handle;
}

static uint64_t enroll(uint32_t type, uint16_t number)
{
	return enroll_from(0, type, number);
}

static uint32_t post(uint32_t type, int question, uint32_t value, struct header *back)
{
	struct packet p = { .h = { .type = type, .size = sizeof(p), .wants_answer = (uint8_t)question, .timeout = 1000 },
			    .value = { value } };

	memcpy(p.h.to, g_guid, sizeof(g_guid));
	memset(back, 0, sizeof(*back));
	return control(SEND, &p, sizeof(p), back, sizeof(*back));
}

static uint32_t answer(const struct packet *p, uint64_t registration, uint32_t question, uint32_t value)
{
	struct packet a = *p;

	a.h.handle = registration;
	a.h.timeout = question;
	a.value[0] = value;
	return control(ANSWER, &a, sizeof(a), NULL, 0);
}

static uint32_t collect(uint64_t handle, uint32_t timeout, struct packet *p)
{
	const uint32_t in[2] = { (uint32_t)handle, timeout };

	memset(p, 0, sizeof(*p));
	return control(COLLECT, in, sizeof(in), p, sizeof(*p));
}

static uint32_t drop(uint64_t handle)
{
	return CALL("NtClose", handle);
}

static void test_delivery(void)
{
	struct packet p[2];
	struct header sent;
	uint64_t first, second, provider;

	expect("nobody has registered", post(TEST, 0, 0, &sent), NOBODY_KNOWS_IT);
	first = enroll(TEST, 0x21);
	second = enroll(TEST, 0x22);
	provider = enroll(ENABLE, 0x23);
	expect("three registrations", first && second && provider, 1);
	expect("nothing there", control(FETCH, NULL, 0, p, sizeof(p)), NO_MORE);

	expect("send", post(TEST, 0, 0xaaa, &sent), 0);
	expect("  the header comes back", g_length, sizeof(struct header));
	expect("  two get it, providers of events do not", sent.count, 2);
	expect("  no handle without a question", sent.handle, 0);
	expect("  the sender", sent.source, (uint32_t)getpid() << 2);
	expect("too little room", control(FETCH, NULL, 0, p, 80), TOO_SMALL);
	expect("  how much it needs", g_length, sizeof(struct packet));
	expect("fetch", control(FETCH, NULL, 0, &p[0], sizeof(p[0])), MORE);
	expect("  the newest registration is the first", p[0].h.handle, 0x22);
	expect("  its place", p[0].h.count, 1);
	expect("  how many have yet to fetch it", p[0].h.offset, 2);
	expect("  the timeout as sent", p[0].h.timeout, 1000);
	expect("  the data", p[0].value[0], 0xaaa);
	expect("fetch the other", control(FETCH, NULL, 0, &p[1], sizeof(p[1])), 0);
	expect("  the other registration", p[1].h.handle, 0x21);
	expect("  its place", p[1].h.count, 2);
	expect("  the last one", p[1].h.offset, 1);
	g_length = 77;
	expect("no more", control(FETCH, NULL, 0, p, sizeof(p)), NO_MORE);
	expect("  the length stays", g_length, 77);
	expect("input for a call without one", control(FETCH, p, 4, p, sizeof(p)), INVALID_PARAMETER);
	expect("close", drop(first) | drop(second) | drop(provider), 0);
	expect("nobody any more", post(TEST, 0, 0, &sent), NOBODY_KNOWS_IT);

	provider = enroll(ENABLE, 1);
	expect("only a provider of events", post(TEST, 0, 0, &sent), NOBODY_KNOWS_IT);
	drop(provider);
	provider = enroll(LEGACY_ENABLE, 1);
	expect("also one of the old kind", post(TEST, 0, 0, &sent), NOBODY_KNOWS_IT);
	drop(provider);
}

static void test_answers(void)
{
	const uint64_t a = enroll(TEST, 1), b = enroll(TEST, 2);
	uint64_t event = 0;
	struct packet p[4], back;
	struct header sent, other;
	uint32_t i;

	expect("ask", post(TEST, 1, 0xbbb, &sent), 0);
	expect("  a handle for the answers", sent.handle != 0, 1);
	expect("nobody has answered", collect(sent.handle, 0, &back), TIMEOUT);
	for (i = 0; i < 2; i++)
		control(FETCH, NULL, 0, &p[i], sizeof(p[i]));
	expect("the timeout is the number of the question", p[0].h.timeout | p[1].h.timeout, 0);
	expect("answer a question that is none", answer(&p[0], b, 4, 1), INVALID_PARAMETER);
	expect("one that was not asked", answer(&p[0], b, 1, 1), INVALID_PARAMETER);
	expect("for the sender's handle", answer(&p[0], sent.handle, 0, 1), INVALID_HANDLE);
	expect("for no handle", answer(&p[0], 0, 0, 1), INVALID_HANDLE);
	expect("answer", answer(&p[0], b, 0, 2), 0);
	expect("twice", answer(&p[0], b, 0, 3), INVALID_PARAMETER);
	expect("the other one", answer(&p[1], a, 0, 4), 0);
	{
		const uint32_t in[2] = { (uint32_t)sent.handle, 0 };

		expect("no room for the answer", control(COLLECT, in, sizeof(in), &back, 10), TOO_SMALL);
		expect("  what it needs", g_length, sizeof(struct packet));
	}
	expect("the first answer", collect(sent.handle, 0, &back), 0);
	expect("  its data", back.value[0], 2);
	expect("  who it is from", back.h.source, (uint32_t)getpid() << 2);
	expect("  alone", back.h.offset, 1);
	expect("  its place", back.h.count, 1);
	expect("the second", collect(sent.handle, 0, &back), 0);
	expect("  its data", back.value[0], 4);
	expect("no more", collect(sent.handle, 50, &back), TIMEOUT);
	expect("  no length", g_length, 0);
	expect("collect at a registration", collect(a, 0, &back), INVALID_HANDLE);
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	expect("at an event", collect(event, 0, &back), WRONG_TYPE);
	drop(event);
	drop(sent.handle);

	/* The sender of one question goes, and a receiver of the other */
	post(TEST, 1, 1, &sent);
	post(TEST, 1, 2, &other);
	for (i = 0; i < 4; i++)
		control(FETCH, NULL, 0, &p[i], sizeof(p[i]));
	expect("two questions", (uint64_t)p[0].h.timeout | (uint64_t)p[2].h.timeout << 32, 1ULL << 32);
	drop(sent.handle);
	expect("answer to nobody", answer(&p[0], b, 0, 5), SENDER_HAS_GONE);
	expect("again", answer(&p[0], b, 0, 5), INVALID_PARAMETER);
	expect("answer the second", answer(&p[2], b, 1, 6), 0);
	drop(a);
	expect("the answer", collect(other.handle, 0, &back), 0);
	expect("  its data", back.value[0], 6);
	expect("the other has gone", collect(other.handle, 0, &back), 0);
	expect("  a header alone", g_length, sizeof(struct header));
	expect("  it says so", back.h.type, NO_REPLY);
	expect("that was all", collect(other.handle, 0, &back), TIMEOUT);
	drop(other.handle);

	/* A registration has room for four questions. */
	for (i = 0; i < 4; i++)
		expect("ask", post(TEST, 1, i, &sent), 0);
	expect("a fifth question", post(TEST, 1, i, &sent), UNSUCCESSFUL);
	expect("  nobody got it", sent.count, 0);
	expect("but a notification", post(TEST, 0, i, &sent), 0);
	drop(b);
	expect("what was not fetched goes with the registration", control(FETCH, NULL, 0, p, sizeof(p)), NO_MORE);
}

static void test_leaving(void)
{
	const uint64_t a = enroll(TEST, 1), b = enroll(TEST, 2), c = enroll(TEST, 3);
	struct header sent;
	struct packet p;

	post(TEST, 0, 0, &sent);
	expect("three receivers", sent.count, 3);
	drop(b);
	expect("the first", control(FETCH, NULL, 0, &p, sizeof(p)), MORE);
	expect("  its number", p.h.handle, 3);
	expect("  one less has yet to fetch it", p.h.offset, 2);
	expect("the third", control(FETCH, NULL, 0, &p, sizeof(p)), 0);
	expect("  its number", p.h.handle, 1);
	expect("  its place is the same", p.h.count, 3);
	drop(a);
	drop(c);
}

static void test_waiting(void)
{
	struct packet p, back;
	struct header sent;
	struct timespec t, end;
	uint64_t a = enroll(TEST, 1), dead;
	int status, ready[2];
	pid_t child;
	int64_t ms;

	/* The other program answers after a while, then ends with a question open. */
	if (pipe(ready))
		exit(2);
	child = fork();
	if (!child) {
		uint64_t own;
		char c = 0;

		g_fd = open("/dev/glassbone", O_RDWR);
		drop(a); /* not of this program: nothing happens */
		own = enroll(TEST, 9);
		if (write(ready[1], &c, 1) != 1)
			_exit(3);
		while (control(FETCH, NULL, 0, &p, sizeof(p)) == NO_MORE)
			usleep(1000);
		usleep(100000);
		answer(&p, own, p.h.timeout, 0x99);
		while (control(FETCH, NULL, 0, &p, sizeof(p)) == NO_MORE)
			usleep(1000);
		_exit(0);
	}
	if (read(ready[0], &status, 1) != 1)
		exit(2);
	drop(a);
	expect("ask the other program", post(TEST, 1, 7, &sent), 0);
	expect("  it alone", sent.count, 1);
	expect("wait too short", collect(sent.handle, 20, &back), TIMEOUT);
	clock_gettime(CLOCK_MONOTONIC, &t);
	expect("wait long enough", collect(sent.handle, 5000, &back), 0);
	clock_gettime(CLOCK_MONOTONIC, &end);
	ms = (end.tv_sec - t.tv_sec) * 1000 + (end.tv_nsec - t.tv_nsec) / 1000000;
	expect("  no longer than needed", ms < 1000, 1);
	expect("  the answer", back.value[0], 0x99);
	expect("  who it is from", back.h.source, (uint32_t)child << 2);
	dead = sent.handle;
	expect("ask it again", post(TEST, 1, 7, &sent), 0);
	expect("it ends", collect(sent.handle, 5000, &back), 0);
	expect("  that is no answer", back.h.type, NO_REPLY);
	waitpid(child, &status, 0);
	drop(dead);
	drop(sent.handle);

	/* What was sent to a program that has ended does not wait for the next one with its number: its queue is gone. */
	expect("nobody", post(TEST, 0, 0, &sent), NOBODY_KNOWS_IT);

	/* A 32-bit program has two of everything. */
	a = enroll_from(NARROW, TEST, 5);
	post(TEST, 0, 3, &sent);
	expect("the 64-bit part has nothing", control(FETCH, NULL, 0, &p, sizeof(p)), NO_MORE);
	expect("the 32-bit part has it", control(FETCH | NARROW, NULL, 0, &p, sizeof(p)), 0);
	drop(a);
}

static void test_requests(void)
{
	static uint8_t big[0x10010];
	static const struct { uint32_t size, status; } sizes[] = {
		{ 72, 0 }, { 73, 0 }, { 0x1001, 0 }, { 0x10000, 0 }, { 0x10001, WRONG_SIZE },
	};
	struct header *h = (struct header *)big, sent;
	const uint64_t a = enroll(TEST, 1);
	uint32_t i;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		memset(big, 0, sizeof(big));
		h->type = TEST;
		h->size = sizes[i].size;
		memcpy(h->to, g_guid, sizeof(g_guid));
		big[sizes[i].size - 1] |= 0x40;
		expect("a size", control(SEND, big, sizes[i].size, &sent, sizeof(sent)), sizes[i].status);
		if (sizes[i].status)
			continue;
		memset(big, 0, sizeof(big));
		expect("  it comes", control(FETCH, NULL, 0, big, sizeof(big)), 0);
		expect("  all of it", big[sizes[i].size - 1] & 0x40, 0x40);
	}
	h->size = 40;
	expect("smaller than its header", control(SEND, big, 40, &sent, sizeof(sent)), INVALID_PARAMETER);
	h->size = 80;
	expect("another size than it says", control(SEND, big, 88, &sent, sizeof(sent)), INVALID_PARAMETER);
	expect("nowhere to write", control(SEND, big, 80, NULL, 0), INVALID_PARAMETER);
	h->size = 80;
	h->type = TEST;
	h->target = 0x7ffffff0;
	expect("to a program that is not there", control(SEND, big, 80, &sent, sizeof(sent)), 0);
	expect("  nobody got it", sent.count, 0);
	for (i = 0; i < 3000 && !post(TEST, 0, i, &sent) && sent.count == 1; i++)
		;
	expect("three thousand can wait", i, 3000);
	for (i = 0; control(FETCH, NULL, 0, big, sizeof(big)) != NO_MORE; i++)
		;
	expect("  and come", i, 3000);
	drop(a);
}

int main(void)
{
	alarm(30);
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	test_delivery();
	test_answers();
	test_leaving();
	test_waiting();
	test_requests();
	printf("%d checks passed, %d failed\n", g_good, g_bad);
	return g_bad ? 1 : 0;
}
