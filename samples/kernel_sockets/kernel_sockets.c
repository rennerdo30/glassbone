// SPDX-License-Identifier: GPL-2.0-only
/*
 * Sockets of drivers (Winsock Kernel): echo.sys has servers and a client, and this program is on the other side with sockets
 * of Linux. http.sys and SMB work this way.
 *
 * Build: make, load echo.sys with gbctl (NETIO.SYS has to run), then
 *        cc -O2 -Wall -Wextra -pthread -I../../include -o kernel_sockets kernel_sockets.c && ./kernel_sockets
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "echo.h"
#include "glassbone_uapi.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#define CANCELED        0xC0000120U
#define REFUSED         0xC0000236U
#define NO_CALL         0xC0000001U
#define SYNC_NONALERT   0x20U
#define GENERIC_RW      0xC0100000U
#define MANY            8
#define BIG             (300U * 1024U)
#define STEPS           3000 /* of a millisecond: how long to wait for something that has to happen */
#define SHORT_PATIENCE  50U
#define PATIENCE        5000U

static int g_fd;
static uint64_t g_echo;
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

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return NO_CALL;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? NO_CALL : (uint32_t)request.nt_status;
}

static uint64_t open_echo(void)
{
	static const char name[] = "\\Device\\GlassboneEcho";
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
	uint16_t wide[sizeof(name)];
	uint64_t io[2], h = 0;
	size_t i;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	return CALL("NtCreateFile", PTR(&h), GENERIC_RW, PTR(&oa), PTR(io), 0, 0, 3, 1, SYNC_NONALERT, 0, 0) ? 0 : h;
}

/* Each caller has a file of its own: a synchronous file serves one after the other. */
static uint32_t control(uint64_t file, uint32_t code, const void *in, uint32_t in_length, void *out, uint32_t out_length)
{
	uint64_t io[2];

	return CALL("NtDeviceIoControlFile", file, 0, 0, 0, PTR(io), code, PTR(in), in_length, PTR(out), out_length);
}

static struct echo_state state(void)
{
	struct echo_state s = { 0 };

	check(!control(g_echo, ECHO_STATE, NULL, 0, &s, sizeof(s)), "the driver's state", 0);
	return s;
}

/* A socket of Linux and the loopback address of its family */
static int new_socket(uint32_t family, uint32_t port, struct sockaddr_storage *a, socklen_t *length)
{
	struct sockaddr_in6 *six = (struct sockaddr_in6 *)a;
	struct sockaddr_in *four = (struct sockaddr_in *)a;

	memset(a, 0, sizeof(*a));
	if (family == ECHO_IPV6) {
		*six = (struct sockaddr_in6){ .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_addr = in6addr_loopback };
		*length = sizeof(*six);
	} else {
		*four = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
		*length = sizeof(*four);
	}
	return socket(a->ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
}

static int reach(uint32_t family, uint32_t port)
{
	const struct timeval patience = { .tv_sec = PATIENCE / 1000 };
	struct sockaddr_storage a;
	socklen_t length;
	int s = new_socket(family, port, &a, &length);

	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof(patience));
	if (!connect(s, (struct sockaddr *)&a, length))
		return s;
	close(s);
	return -1;
}

/* A port that is free: the kernel of Linux finds one */
static int listen_somewhere(uint32_t *port)
{
	struct sockaddr_storage a;
	socklen_t length;
	int s = new_socket(ECHO_IPV4, 0, &a, &length);

	if (bind(s, (struct sockaddr *)&a, length) || listen(s, MANY) || getsockname(s, (struct sockaddr *)&a, &length)) {
		close(s);
		return -1;
	}
	*port = ntohs(((struct sockaddr_in *)&a)->sin_port);
	return s;
}

/* ---- One conversation with an echo server ---- */

struct talk {
	pthread_t thread;
	int socket;
	uint32_t length, seed;
	int good;
};

static uint8_t pattern(uint32_t seed, uint32_t i)
{
	return (uint8_t)((i * 31 + seed) ^ i >> 8);
}

static void *send_all(void *argument)
{
	const struct talk *t = argument;
	uint8_t *data = malloc(t->length);
	uint32_t i, done = 0;
	ssize_t n;

	for (i = 0; i < t->length; i++)
		data[i] = pattern(t->seed, i);
	while (done < t->length && (n = send(t->socket, data + done, t->length - done, MSG_NOSIGNAL)) > 0)
		done += (uint32_t)n;
	shutdown(t->socket, SHUT_WR);
	free(data);
	return NULL;
}

/* Everything comes back in its order, and then the end */
static void *talk(void *argument)
{
	struct talk *t = argument;
	pthread_t sender;
	uint8_t piece[4096];
	uint32_t at = 0;
	int good = 1;
	ssize_t n, i;

	pthread_create(&sender, NULL, send_all, t);
	while ((n = recv(t->socket, piece, sizeof(piece), 0)) > 0) {
		for (i = 0; i < n; i++)
			good &= piece[i] == pattern(t->seed, at + (uint32_t)i);
		at += (uint32_t)n;
	}
	pthread_join(sender, NULL);
	close(t->socket);
	t->good = good && !n && at == t->length;
	return NULL;
}

/* ---- The tests ---- */

static void wait_until_closed(const char *what)
{
	int i;

	for (i = 0; i < STEPS && state().open; i++) {
		g_passed--; /* state() counts itself */
		usleep(1000);
	}
	check(!state().open, what, state().open);
}

static void test_events(uint32_t family)
{
	const struct echo_where where = { .family = family };
	const struct echo_state before = state();
	struct talk talks[MANY] = { 0 };
	uint32_t port = 0, st, i;
	struct echo_state after;
	int good = 1, s;

	st = control(g_echo, ECHO_START, &where, sizeof(where), &port, sizeof(port));
	check(!st && port, "a server that lives from events", st);
	if (st)
		return;
	for (i = 0; i < MANY; i++) {
		talks[i] = (struct talk){ .socket = reach(family, port), .length = i ? i * 100 : BIG, .seed = i };
		check(talks[i].socket >= 0, "a connection to it", i);
	}
	for (i = 0; i < MANY; i++)
		pthread_create(&talks[i].thread, NULL, talk, &talks[i]);
	for (i = 0; i < MANY; i++) {
		pthread_join(talks[i].thread, NULL);
		good &= talks[i].good;
	}
	check(good, "everything comes back, on all connections at once", 0);
	wait_until_closed("the driver closes its sockets");
	after = state();
	check(after.accepted - before.accepted == MANY, "the number of connections", after.accepted);
	check(after.bytes - before.bytes == BIG + (MANY - 1) * MANY / 2 * 100, "the number of bytes", (uint32_t)(after.bytes - before.bytes));

	/* A program that dies: the connection ends with a reset */
	s = reach(family, port);
	check(s >= 0, "one more connection", 0);
	setsockopt(s, SOL_SOCKET, SO_LINGER, &(struct linger){ 1, 0 }, sizeof(struct linger));
	close(s);
	wait_until_closed("a connection that breaks is over, too");

	/* Connections live on without the listening socket */
	s = reach(family, port);
	for (i = 0; i < STEPS && !state().open; i++) {
		g_passed--;
		usleep(1000);
	}
	check(!control(g_echo, ECHO_STOP, NULL, 0, NULL, 0), "the server stops", 0);
	check(reach(family, port) < 0, "nobody can connect then", 0);
	talks[0] = (struct talk){ .socket = s, .length = 1000, .seed = 9 };
	talk(&talks[0]);
	check(talks[0].good, "a connection from before still works", 0);
	wait_until_closed("and ends as the others");
}

struct served {
	struct echo_where where;
	uint32_t st, bytes;
};

static void *be_served(void *argument)
{
	struct served *s = argument;
	const uint64_t file = open_echo();

	s->st = control(file, ECHO_SERVE, &s->where, sizeof(s->where), &s->bytes, sizeof(s->bytes));
	CALL("NtClose", file);
	return NULL;
}

static void test_requests(void)
{
	struct served s = { .where = { .family = ECHO_IPV4, .patience = PATIENCE } };
	struct talk t = { .socket = -1, .length = BIG, .seed = 5 };
	pthread_t thread;
	int i;

	close(listen_somewhere(&s.where.port));
	pthread_create(&thread, NULL, be_served, &s);
	for (i = 0; i < STEPS && t.socket < 0; i++) {
		usleep(1000);
		t.socket = reach(ECHO_IPV4, s.where.port);
	}
	check(t.socket >= 0, "a connection to a server that asks for it", 0);
	talk(&t);
	check(t.good, "it sends everything back", 0);
	pthread_join(thread, NULL);
	check(!s.st, "and its driver sees no error", s.st);
	check(s.bytes == BIG, "nor other data", s.bytes);

	s.where.patience = SHORT_PATIENCE;
	be_served(&s);
	check(s.st == CANCELED, "nobody comes: the request can be cancelled", s.st);
	check(reach(ECHO_IPV4, s.where.port) < 0, "and the port is free again", 0);
}

static void *answer_once(void *argument)
{
	const int listener = *(int *)argument, s = accept(listener, NULL, NULL);
	uint8_t text[ECHO_LONGEST];
	const ssize_t n = recv(s, text, sizeof(text), 0);
	ssize_t i;

	for (i = 0; i < n; i++)
		text[i] ^= 0x20;
	send(s, text, 1, MSG_NOSIGNAL); /* in two pieces: the driver waits for all of it */
	usleep(SHORT_PATIENCE * 1000);
	send(s, text + 1, (size_t)n - 1, MSG_NOSIGNAL);
	close(s);
	return NULL;
}

static void test_client(void)
{
	struct echo_where where = { .family = ECHO_IPV4, .patience = PATIENCE, .length = 5, .text = "HELLO" }, got = { 0 };
	int listener = listen_somewhere(&where.port);
	pthread_t thread;
	uint32_t st;

	pthread_create(&thread, NULL, answer_once, &listener);
	st = control(g_echo, ECHO_ASK, &where, sizeof(where), &got, sizeof(got));
	check(!st, "the driver asks a server of Linux", st);
	check(!memcmp(got.text, "hello", 5), "and gets the whole answer", got.text[0]);
	pthread_join(thread, NULL);
	close(listener);
	st = control(g_echo, ECHO_ASK, &where, sizeof(where), &got, sizeof(got));
	check(st == REFUSED, "a server that is not there", st);
}

static uint32_t find(const char *name, struct echo_where *got)
{
	struct echo_where where = { .patience = PATIENCE, .length = (uint32_t)strlen(name) };

	memcpy(where.text, name, where.length);
	memset(got, 0, sizeof(*got));
	return control(g_echo, ECHO_FIND, &where, sizeof(where), got, sizeof(*got));
}

static void test_names(void)
{
	static const uint8_t home[] = { 127, 0, 0, 1 }, home6[16] = { [15] = 1 };
	char name[64] = "";
	struct echo_where got;
	uint32_t st;

	st = find("127.0.0.1", &got);
	check(!st && got.family == ECHO_IPV4 && !memcmp(got.text + 4, home, 4), "an address as text", st);
	st = find("::1", &got);
	check(!st && got.family == ECHO_IPV6 && !memcmp(got.text + 8, home6, 16), "an address of IPv6 as text", st);
	st = find("no-such-computer.invalid", &got);
	check(st >> 30 == 3, "a computer that is not there", st);
	gethostname(name, sizeof(name) - 1);
	st = find(name, &got);
	check(!st && (got.family == ECHO_IPV4 || got.family == ECHO_IPV6), "the name of this computer", st);
}

int main(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		printf("glassbone.ko is not loaded\n");
		return 2;
	}
	g_echo = open_echo();
	if (!g_echo) {
		printf("echo.sys is not loaded\n");
		return 2;
	}
	test_events(ECHO_IPV4);
	test_events(ECHO_IPV6);
	test_requests();
	test_client();
	test_names();
	CALL("NtClose", g_echo);
	printf("kernel_sockets: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
