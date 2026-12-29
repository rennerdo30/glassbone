// SPDX-License-Identifier: GPL-2.0-only
/*
 * Standalone, isolated glassbone.ko test. Use a fresh idle test module,
 * before starting any Windows session. No real service names or accounts.
 * cc -O2 -Wall -Wextra -Werror -pthread -Iinclude samples/hard_error/hard_error.c -o hard_error
 */
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/types.h>
#include "glassbone_uapi.h"

#define PTR(x) ((uint64_t)(uintptr_t)(x))
#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); exit(1); \
} } while (0)
#define CALL(name, ...) service((name), (uint64_t[GB_SERVICE_MAX_ARGS]){ __VA_ARGS__ })
#define INVALID_PARAMETER ((int32_t)0xc000000d)
#define ACCESS_VIOLATION  ((int32_t)0xc0000005)
#define DISCONNECTED      ((int32_t)0xc0000037)
#define PRIVILEGE_MISSING ((int32_t)0xc0000061)
#define MISMATCH          ((int32_t)0xc000021f)
#define MESSAGE_LOST      ((int32_t)0xc0000701)
#define TEST_STATUS       0x40000012U
#define UNWRITTEN         0xfedcba98U

static int fd;

static int32_t service(const char *name, const uint64_t *args)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call call = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) == 0 && lookup.service >= 0);
	call.service = lookup.service;
	memcpy(call.args, args, sizeof(call.args));
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call) == 0);
	return call.nt_status;
}

static void handle_op(uint32_t op, uint64_t h)
{
	struct gb_handle_op req = { .op = op, .handle = h };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &req) == 0 && !req.nt_status);
}

/* Disposable NT test identity, local to this test process, as in se_services. */
static void test_identity(uint64_t privilege)
{
	static const uint8_t a[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 99 };
	static const uint8_t b[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 88 };
	struct sid_attrs { uint64_t sid; uint32_t attrs, pad; };
	struct sid_attrs user = { PTR(a), 0, 0 };
	struct { uint32_t count, pad; struct sid_attrs groups[1]; } groups =
		{ 1, 0, { { PTR(b), 7, 0 } } };
	struct __attribute__((packed)) { uint32_t count; uint64_t luid; uint32_t attrs; }
		privs = { 1, privilege, 3 };
	uint64_t token = 0, auth_id = 0x1245, expires = INT64_MAX, owner = PTR(a), group = PTR(b), access[2] = { 0 };
	uint8_t source[16] = "GBTEST";

	CHECK(CALL("NtCreateToken", PTR(&token), 0x000f01ff, 0, 1, PTR(&auth_id), PTR(&expires),
		   PTR(&user), PTR(&groups), PTR(&privs), PTR(&owner), PTR(&group), 0,
		   PTR(source)) == 0 && token);
	access[0] = token;
	CHECK(CALL("NtSetInformationProcess", (uint64_t)-1, 9 /* ProcessAccessToken */, PTR(access), sizeof(access)) == 0);
	handle_op(GB_HANDLE_OP_CLOSE, token);
}

struct unicode_string {
	uint16_t length, capacity;
	uint32_t pad;
	uint64_t address;
};

static uint64_t create_port(uint16_t suffix)
{
	uint16_t label[] = u"\\RPC Control\\GbHardErrorTest0";
	struct unicode_string name = { sizeof(label) - 2, sizeof(label), 0, PTR(label) };
	struct {
		uint32_t size, pad;
		uint64_t root, name;
		uint32_t attrs, pad2;
		uint64_t sd, sqos;
	} obj = { .size = sizeof(obj), .name = PTR(&name) };
	uint64_t port = 0;

	label[sizeof(label) / sizeof(*label) - 2] = suffix;
	CHECK(CALL("NtAlpcCreatePort", PTR(&port), PTR(&obj), 0) == 0 && port);
	return port;
}

struct request {
	uint64_t params[2];
	uint32_t response;
	int32_t status;
};

static void *raise_error(void *arg)
{
	struct request *r = arg;

	r->status = CALL("NtRaiseHardError", TEST_STATUS, 2, 2, PTR(r->params), 1, PTR(&r->response));
	return NULL;
}

/* Check the public port header and the x64 packet at explicit byte offsets. The size of the buffer stays as it was. */
static uint32_t word(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return v;
}

enum mode { GOOD, INVALID_REPLY, DROP };

static void exercise(uint64_t port, uint64_t other, enum mode mode)
{
	uint16_t value[] = u"test";
	struct unicode_string str = { sizeof(value) - 2, sizeof(value), 0, PTR(value) };
	struct request r = { { 0x123456789abcdef0ULL, PTR(&str) }, UNWRITTEN, 0 };
	uint8_t buf[128] = { 0 };
	uint64_t size = sizeof(buf);
	int64_t timeout = -20000000;
	pthread_t thread;

	CHECK(pthread_create(&thread, NULL, raise_error, &r) == 0);
	CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, 0, 0, PTR(buf), PTR(&size), 0,
		   PTR(&timeout)) == 0);
	CHECK(size == sizeof(buf) && word(buf) == 0x00680040 && buf[4] == 9);
	CHECK(word(buf + 8) && word(buf + 16) && word(buf + 24));
	CHECK(word(buf + 0x28) == TEST_STATUS && word(buf + 0x34));
	CHECK(word(buf + 0x38) == 1 && word(buf + 0x3c) == 1);
	CHECK(word(buf + 0x40) == 2 && word(buf + 0x44) == 2);
	CHECK(memcmp(buf + 0x48, r.params, sizeof(r.params)) == 0);
	if (mode == DROP) {
		handle_op(GB_HANDLE_OP_CLOSE, port);
	} else {
		uint32_t response = mode == GOOD ? 6 : UINT32_MAX;

		buf[4] = 2; /* LPC_REPLY */
		buf[5] = 0;
		memcpy(buf + 0x3c, &response, sizeof(response));
		CHECK(CALL("NtAlpcSendWaitReceivePort", other, 0, PTR(buf)) == MISMATCH);
		CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, PTR(buf)) == 0);
		CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, PTR(buf)) == MISMATCH);
	}
	CHECK(pthread_join(thread, NULL) == 0);
	/* a call whose receiver goes away ends as lost, see alpc_counts */
	CHECK(r.status == (mode == GOOD ? 0 : mode == DROP ? MESSAGE_LOST : MISMATCH));
	CHECK(r.response == (mode == GOOD ? 6 : UNWRITTEN));
}

struct exception_port {
	uint64_t port;
	uint32_t flags, pad;
};

/* The former exception port gets the id of the process that left it (message type 13). */
static void expect_moved(uint64_t port)
{
	uint8_t buf[128] = { 0 };
	uint64_t size = sizeof(buf);
	int64_t timeout = -20000000;

	CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, 0, 0, PTR(buf), PTR(&size), 0,
		   PTR(&timeout)) == 0);
	CHECK(size == sizeof(buf) && word(buf) == 0x00300008 && buf[4] == 13);
	CHECK(word(buf + 0x28) && word(buf + 0x28) == word(buf + 8));
}

/* The exception port hears of each thread that ends (message type 6), with the time when it was made. */
static void expect_died(uint64_t port)
{
	uint8_t buf[128] = { 0 };
	uint64_t size = sizeof(buf);
	int64_t timeout = -20000000;

	CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, 0, 0, PTR(buf), PTR(&size), 0,
		   PTR(&timeout)) == 0);
	CHECK(size == sizeof(buf) && word(buf) == 0x00300008 && buf[4] == 6);
	CHECK(word(buf + 8) == (uint32_t)getpid() << 2 && word(buf + 16) && word(buf + 0x2c));
}

#define MODE(set, value) CALL(set ? "NtSetInformationProcess" : "NtQueryInformationProcess", UINT64_MAX, 12, PTR(value), 4, 0)

/* SetErrorMode: a program that does not want errors shown goes on at once, and so do those that it starts. */
static void silent_program(void)
{
	uint32_t mode = 9, silent = 2, shown = 1, response = UNWRITTEN;
	pid_t child;
	int status;

	CHECK(MODE(0, &mode) == 0 && mode == 1);
	CHECK(MODE(1, &silent) == 0);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 1, PTR(&response)) == 0 && response == 0);
	response = UNWRITTEN;
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 9, PTR(&response)) == INVALID_PARAMETER);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 1, 0) == ACCESS_VIOLATION);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS | 0x10000000, 0, 0, 0, 1, PTR(&response)) == DISCONNECTED);
	CHECK(response == UNWRITTEN);
	child = fork();
	if (!child) {
		CHECK(close(fd) == 0);
		fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(MODE(0, &mode) == 0 && mode == 2);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	CHECK(MODE(1, &shown) == 0);
}

int main(void)
{
	uint32_t response = UNWRITTEN;
	struct unicode_string invalid = { 3, 4, 0, 1 };
	uint64_t param = PTR(&invalid), port, other = 0;
	struct exception_port process_port = { 0 }, taken;

	alarm(12);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	silent_program();
	port = create_port('A');
	CHECK(CALL("NtAlpcCreatePort", PTR(&other), 0, 0) == 0 && other);
	test_identity(23); /* SeChangeNotifyPrivilege only */
	CHECK(CALL("NtSetDefaultHardErrorPort", port) == PRIVILEGE_MISSING);
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&port), sizeof(port)) == PRIVILEGE_MISSING);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 6, PTR(&response)) == PRIVILEGE_MISSING);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 5, 0, 0, 1, PTR(&response)) == INVALID_PARAMETER);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 1, 0, 1, PTR(&response)) == INVALID_PARAMETER);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 9, PTR(&response)) == INVALID_PARAMETER);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 1, 0, 1, 1, PTR(&response)) == ACCESS_VIOLATION);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 1, 1, PTR(&param), 1, PTR(&response)) == INVALID_PARAMETER);
	invalid.length = 4;
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 1, 1, PTR(&param), 1, PTR(&response)) == ACCESS_VIOLATION);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 1, 0) == ACCESS_VIOLATION);
	CHECK(response == UNWRITTEN);
	test_identity(7); /* SeTcbPrivilege */
	CHECK(CALL("NtSetDefaultHardErrorPort", other) == DISCONNECTED);
	CHECK(CALL("NtSetDefaultHardErrorPort", port) == 0);
	CHECK(CALL("NtSetDefaultHardErrorPort", port) == (int32_t)0xc0000001);
	exercise(port, other, GOOD);
	exercise(port, other, INVALID_REPLY);
	exercise(port, other, DROP);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 1, PTR(&response)) == DISCONNECTED);
	CHECK(response == UNWRITTEN);
	port = create_port('A');
	CHECK(CALL("NtSetDefaultHardErrorPort", port) == 0);
	process_port.port = create_port('B');
	process_port.flags = 8;
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&process_port),
		   sizeof(process_port)) == INVALID_PARAMETER);
	process_port.flags = 0;
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&process_port),
		   sizeof(process_port)) == 0);
	/* A port with state flags: the long form reports them, the short form must not drop them */
	process_port.flags = 5;
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&process_port),
		   sizeof(process_port)) == 0 && process_port.flags == 0);
	expect_moved(process_port.port);
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&port), sizeof(port)) ==
	      INVALID_PARAMETER);
	/* Another port takes the process over; the owner of the old one is told */
	taken = (struct exception_port){ port, 0, 0 };
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&taken), sizeof(taken)) == 0 &&
	      taken.flags == 5);
	expect_moved(process_port.port);
	CHECK(CALL("NtSetInformationProcess", UINT64_MAX, 8, PTR(&process_port.port),
		   sizeof(process_port.port)) == 0);
	expect_moved(port);
	exercise(process_port.port, port, GOOD);
	expect_died(process_port.port);
	exercise(process_port.port, port, DROP);
	CHECK(CALL("NtRaiseHardError", TEST_STATUS, 0, 0, 0, 1, PTR(&response)) == DISCONNECTED);
	CHECK(response == UNWRITTEN);
	handle_op(GB_HANDLE_OP_CLOSE, port);
	handle_op(GB_HANDLE_OP_CLOSE, other);
	CHECK(close(fd) == 0);
	puts("hard_error: PASS");
	return 0;
}
