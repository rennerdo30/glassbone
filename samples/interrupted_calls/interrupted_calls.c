// SPDX-License-Identifier: GPL-2.0-only
/*
 * Linux takes a thread out of its wait to handle a signal, and makes the call again after that. The program must not
 * notice: a wait does not get longer, nothing happens twice. A signal comes every few milliseconds here.
 *
 * cc -O2 -Wall -Wextra -pthread -I../../include -o interrupted_calls interrupted_calls.c && ./interrupted_calls
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)               ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...)      service(name, (uint64_t[11]){ __VA_ARGS__ })
#define ST_SUCCESS           0U
#define ST_TIMEOUT           0x102U
#define ALL_ACCESS           0x1F0003U
#define MS                   (-10000LL)
#define SYNC_REQUEST         0x20000U
#define CASE_INSENSITIVE     0x40U
#define TYPE_REQUEST         1
#define TYPE_CONNECT         10

struct message {
	uint16_t data, total, type, info;
	uint64_t process, thread;
	uint32_t id, pad;
	uint64_t client;
	char text[64];
};
_Static_assert(__builtin_offsetof(struct message, text) == 40, "PORT_MESSAGE");

static int g_fd, g_good, g_bad;
static volatile int g_signals, g_over;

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

static void check(int good, const char *what, uint32_t got)
{
	if (good) {
		g_good++;
		return;
	}
	g_bad++;
	printf("FAIL: %s (%#x)\n", what, got);
}

static int64_t now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void on_signal(int s)
{
	(void)s;
	g_signals++;
}

static void *disturb(void *thread)
{
	while (!g_over) {
		usleep(3000);
		pthread_kill(*(pthread_t *)thread, SIGUSR1);
	}
	return NULL;
}

static uint64_t make_event(void)
{
	uint64_t h = 0;

	check(CALL("NtCreateEvent", PTR(&h), ALL_ACCESS, 0, 0, 0) == ST_SUCCESS, "make an event", 0);
	return h;
}

/* ---- Time ---- */

static void check_time(const char *what, int64_t from, uint32_t st, uint32_t expected)
{
	const int64_t took = now() - from;

	check(st == expected, what, st);
	check(took >= 199 && took < 400, "it takes 200 ms, whatever Linux does meanwhile", (uint32_t)took);
}

static void test_time(void)
{
	const int64_t timeout = 200 * MS;
	uint64_t event = make_event(), port = 0, key, context, status[2];
	int64_t from = now();

	check_time("a delay", from, CALL("NtDelayExecution", 0, PTR(&timeout)), ST_SUCCESS);
	from = now();
	check_time("a wait for an object", from, CALL("NtWaitForSingleObject", event, 0, PTR(&timeout)), ST_TIMEOUT);
	from = now();
	check_time("a wait for several", from, CALL("NtWaitForMultipleObjects", 1, PTR(&event), 1, 0, PTR(&timeout)), ST_TIMEOUT);
	from = now();
	check_time("a wait for an alert", from, CALL("NtWaitForAlertByThreadId", 0, PTR(&timeout)), ST_TIMEOUT);
	CALL("NtCreateIoCompletion", PTR(&port), ALL_ACCESS, 0, 0);
	from = now();
	check_time("a wait for a packet", from, CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(status), PTR(&timeout)),
		   ST_TIMEOUT);
	CALL("NtClose", port);
	CALL("NtClose", event);
}

/* ---- Once ---- */

static void test_signal_and_wait(void)
{
	const int64_t timeout = 100 * MS;
	uint64_t event = make_event(), semaphore = 0;
	uint32_t info[2] = { 0 }, st;

	CALL("NtCreateSemaphore", PTR(&semaphore), ALL_ACCESS, 0, 0, 1000);
	st = CALL("NtSignalAndWaitForSingleObject", semaphore, event, 0, PTR(&timeout));
	check(st == ST_TIMEOUT, "signal one object and wait for another", st);
	CALL("NtQuerySemaphore", semaphore, 0, PTR(info), sizeof(info), 0);
	check(info[0] == 1, "the semaphore was released once", info[0]);
	CALL("NtClose", semaphore);
	CALL("NtClose", event);
}

static volatile uint64_t g_keyed;

static void *release_key(void *arg)
{
	const int64_t timeout = 2000 * MS;

	(void)arg;
	usleep(60000);
	return (void *)(uintptr_t)CALL("NtReleaseKeyedEvent", g_keyed, 0x1000, 0, PTR(&timeout));
}

static void test_keyed_event(void)
{
	const int64_t timeout = 2000 * MS, shortly = 50 * MS;
	uint64_t h = 0;
	pthread_t t;
	uint32_t st;
	void *released;

	CALL("NtCreateKeyedEvent", PTR(&h), 0xF0003, 0, 0);
	g_keyed = h;
	pthread_create(&t, NULL, release_key, NULL);
	st = CALL("NtWaitForKeyedEvent", h, 0x1000, 0, PTR(&timeout));
	pthread_join(t, &released);
	check(st == ST_SUCCESS && !released, "both threads of a keyed event meet", st);
	st = CALL("NtWaitForKeyedEvent", h, 0x1000, 0, PTR(&shortly));
	check(st == ST_TIMEOUT, "and nothing is left of it", st);
	CALL("NtClose", h);
}

/* ---- A message is sent once ---- */

static uint16_t g_wide[64];
static struct gb_unicode {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
} g_name;
static volatile int g_requests, g_connections;
static uint64_t g_port;

static void name_port(void)
{
	char text[64];
	int i, n = snprintf(text, sizeof(text), "\\RPC Control\\gb-interrupted-%d", getpid());

	for (i = 0; i < n; i++)
		g_wide[i] = (uint16_t)text[i];
	g_name.length = g_name.room = (uint16_t)(2 * n);
	g_name.text = PTR(g_wide);
}

/* Answers every request after 150 ms, and counts them */
static void *serve(void *arg)
{
	const int64_t timeout = 3000 * MS;
	uint64_t client = 0;

	(void)arg;
	for (;;) {
		struct message m;
		uint64_t length = sizeof(m);

		memset(&m, 0, sizeof(m));
		if (CALL("NtAlpcSendWaitReceivePort", g_port, 0, 0, 0, PTR(&m), PTR(&length), 0, PTR(&timeout)))
			break;
		if ((m.type & 0xFF) == TYPE_CONNECT) {
			g_connections++;
			m.data = 0;
			m.total = 40;
			CALL("NtAlpcAcceptConnectPort", PTR(&client), g_port, 0, 0, 0, 0, PTR(&m), 0, 1);
			continue;
		}
		if ((m.type & 0xFF) != TYPE_REQUEST)
			break; /* the client has closed its port */
		g_requests++;
		usleep(150000);
		m.text[0] = 'A';
		CALL("NtAlpcSendWaitReceivePort", g_port, 0, PTR(&m), 0, 0, 0, 0, 0);
	}
	CALL("NtClose", client);
	return NULL;
}

static void test_message(void)
{
	struct {
		uint32_t length, pad;
		uint64_t root, name;
		uint32_t attributes, pad2;
		uint64_t security, quality;
	} attributes = { .length = 48, .name = PTR(&g_name), .attributes = CASE_INSENSITIVE };
	struct message ask = { .data = 4, .total = 44, .text = "ask" }, answer;
	uint64_t h = 0, length = sizeof(answer);
	pthread_t t;
	uint32_t st;

	name_port();
	st = CALL("NtAlpcCreatePort", PTR(&g_port), PTR(&attributes), 0);
	check(st == ST_SUCCESS, "make a port", st);
	if (st)
		return;
	pthread_create(&t, NULL, serve, NULL);
	st = CALL("NtAlpcConnectPort", PTR(&h), PTR(&g_name), 0, 0, SYNC_REQUEST);
	check(st == ST_SUCCESS, "connect", st);
	memset(&answer, 0, sizeof(answer));
	st = CALL("NtAlpcSendWaitReceivePort", h, SYNC_REQUEST, PTR(&ask), 0, PTR(&answer), PTR(&length), 0, 0);
	check(st == ST_SUCCESS && !strcmp(answer.text, "Ask"), "ask and get the answer", st);
	check(g_requests == 1, "the other side was asked once", (uint32_t)g_requests);
	CALL("NtClose", h);
	pthread_join(t, NULL);
	CALL("NtClose", g_port);
}

int main(void)
{
	const struct sigaction action = { .sa_handler = on_signal };
	pthread_t self = pthread_self(), t;

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}
	sigaction(SIGUSR1, &action, NULL);
	pthread_create(&t, NULL, disturb, &self);
	test_time();
	test_signal_and_wait();
	test_keyed_event();
	test_message();
	g_over = 1;
	pthread_join(t, NULL);
	check(g_signals > 100, "there were signals", (uint32_t)g_signals);
	close(g_fd);
	printf("interrupted_calls: %d passed, %d failed\n", g_good, g_bad);
	return g_bad ? 1 : 0;
}
