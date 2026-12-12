// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises NtQueryLicenseValue of glassbone.ko against the booted
 * installation's license policy (ProductOptions\ProductPolicy), the way
 * ntdll/kernelbase callers use it: size probes, short buffers, exact names.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o license_services license_services.c
 * Needs the kernel booted on an installation (module parameter system_root).
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS                0
#define STATUS_INVALID_PARAMETER      ((int32_t)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL       ((int32_t)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND  ((int32_t)0xC0000034)
#define SL_DATA_DWORD                 4
#define UNTOUCHED                     0xdeadbeefU
#define MAX_NAME                      128

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static int32_t query(const char *ascii, uint32_t *type, void *data, uint32_t size,
		     uint32_t *result)
{
	static uint16_t wname[MAX_NAME];
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };
	struct ustr name;
	size_t i, n = strlen(ascii);

	for (i = 0; i < n && i < MAX_NAME; i++)
		wname[i] = (uint8_t)ascii[i];
	name.length = name.maximum_length = (uint16_t)(i * 2);
	name.pad = 0;
	name.buffer = wname;
	strncpy(lk.name, "NtQueryLicenseValue", sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = (uint64_t)(uintptr_t)&name;
	call.args[1] = (uint64_t)(uintptr_t)type;
	call.args[2] = (uint64_t)(uintptr_t)data;
	call.args[3] = size;
	call.args[4] = (uint64_t)(uintptr_t)result;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

int main(void)
{
	static const char product_info[] = "Kernel-ProductInfo";
	uint32_t type, result, value;
	uint8_t small[2];
	int32_t st;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}

	type = result = UNTOUCHED;
	st = query(product_info, &type, NULL, 0, &result);
	check(st == STATUS_BUFFER_TOO_SMALL && type == SL_DATA_DWORD && result == 4,
	      "a size probe reports the type and size of a DWORD value");
	value = 0;
	st = query(product_info, &type, &value, sizeof(value), &result);
	check(st == STATUS_SUCCESS && result == 4 && value != 0,
	      "Kernel-ProductInfo is the installation's product type");
	printf("     Kernel-ProductInfo = %#x\n", value);
	st = query(product_info, &type, small, sizeof(small), &result);
	check(st == STATUS_BUFFER_TOO_SMALL && result == 4, "a short buffer is refused");

	value = 0;
	st = query("TerminalServices-RemoteConnectionManager-AllowMultipleSessions", NULL, &value,
		   sizeof(value), &result);
	check(st == STATUS_SUCCESS && result == 4, "the type is optional");

	type = result = UNTOUCHED;
	st = query("kernel-productinfo", &type, &value, sizeof(value), &result);
	check(st == STATUS_OBJECT_NAME_NOT_FOUND && type == UNTOUCHED && result == UNTOUCHED,
	      "names are case sensitive; a missing value leaves the outputs alone");
	st = query("Glassbone-NoSuchValue", &type, &value, sizeof(value), &result);
	check(st == STATUS_OBJECT_NAME_NOT_FOUND, "an unknown name is not found");
	st = query("", &type, &value, sizeof(value), &result);
	check(st == STATUS_INVALID_PARAMETER, "an empty name is invalid");
	st = query(product_info, &type, &value, sizeof(value), NULL);
	check(st == STATUS_INVALID_PARAMETER, "ResultDataSize is required");

	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
