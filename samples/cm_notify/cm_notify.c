// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -Wall -Wextra -Werror -Iinclude samples/cm_notify/cm_notify.c -o cm_notify
 * Run only in a disposable guest with glassbone.ko and hello_drv.sys loaded.
 * cm_notify on / off toggles only the sample's dedicated device interface.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
#define INVALID_REQUEST ((int32_t)0xc0000010)
#define BUFFER_TOO_SMALL ((int32_t)0xc0000023)
#define ALREADY_REGISTERED ((int32_t)0xc0000718)
#define NO_MORE_ENTRIES ((int32_t)0x8000001a)
#define NOT_SUPPORTED ((int32_t)0xc00000bb)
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
	int64_t immediate = 0;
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

static void test_lifecycle(void)
{
	uint64_t h = open_device(1), api = open_device(0), duplicate = 0;
	uint64_t event = 0, spare = 0, other = 0;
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
	CHECK(notify_ioctl(h, 0x470800, &event, 7) == BUFFER_TOO_SMALL && !event);
	CHECK(notify_ioctl(h, 0x470800, (void *)1, 8) == ACCESS_VIOLATION);
	CHECK(!notify_ioctl(h, 0x470800, &event, 8) && event);
	CHECK(notify_ioctl(h, 0x470800, &spare, 8) == ALREADY_REGISTERED && !spare);
	CHECK(notify_ioctl(h, 0x470804, NULL, 0) == NO_MORE_ENTRIES);
	CHECK(notify_ioctl(h, 0x470808, NULL, 0) == INVALID_REQUEST);
	check_event(event, 0);
	CHECK(!CALL("NtDuplicateObject", UINT64_MAX, h, UINT64_MAX, PTR(&duplicate), 0, 0, 2));
	release(h);
	CHECK(!set_interface(1));
	check_interfaces(api, 1);
	check_event(event, 1);
	CHECK(notify_ioctl(duplicate, 0x470804, NULL, 0) == NOT_SUPPORTED);
	CHECK(!CALL("NtResetEvent", event, 0));
	CHECK(set_interface(1) == NAME_EXISTS);
	check_event(event, 0);

	/* A later registration sees future transitions only. */
	h = open_device(1);
	CHECK(!notify_ioctl(h, 0x470800, &spare, 8) && spare);
	check_event(spare, 0);
	CHECK(!set_interface(0));
	check_interfaces(api, 0);
	check_event(event, 1);
	check_event(spare, 1);
	CHECK(!CALL("NtResetEvent", spare, 0));
	CHECK(set_interface(0) == NAME_NOT_FOUND);
	check_event(spare, 0);
	release(duplicate);
	check_event(event, 0);
	release(spare);
	CHECK(!CALL("NtCreateEvent", PTR(&other), 0x100003, 0, 0, 0));
	CHECK(!set_interface(1));
	check_interfaces(api, 1);
	check_event(event, 0);
	check_event(other, 0);
	release(h);
	CHECK(!set_interface(0));
	check_event(other, 0);
	release(other);
	release(event);
	release(api);
	driver.reserved = (driver_file << GB_IRP_FILE_ID_SHIFT) | GB_IRP_OP_CLOSE;
	CHECK(!ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &driver) && !driver.nt_status);
	puts("PASS cm_notify: interface transitions, CMApi visibility, duplicate, last close, event lifetime");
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
