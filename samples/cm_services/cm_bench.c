// SPDX-License-Identifier: GPL-2.0-only
/*
 * Times the configuration manager of glassbone.ko the way services.exe uses it
 * at boot: every subkey of CurrentControlSet\Services, each opened and its
 * values enumerated. The kernel must have booted (gbctl boot).
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o cm_bench cm_bench.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define OBJ_CASE_INSENSITIVE 0x40
#define KEY_READ 0x20019
#define KEY_BASIC 0
#define KEY_FULL 2
#define KV_FULL 1
#define NAME_CHARS 256
#define REC_BYTES 4096
#define NS_PER_SEC 1000000000.0
#define KEY_BASIC_NAME_LEN 0xc
#define KEY_BASIC_NAME 0x10
#define SERVICES "\\Registry\\Machine\\System\\CurrentControlSet\\Services"

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes;
	uint32_t pad1;
	void *sd;
	void *sqos;
};

static int g_fd;
static int32_t g_ids[5];
static const char *const g_names[5] = { "NtOpenKey", "NtEnumerateKey", "NtEnumerateValueKey",
					"NtQueryKey", "NtQueryValueKey" };

static int32_t call(int which, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
		    uint64_t a5)
{
	struct gb_service_call c = { .service = (uint32_t)g_ids[which] };

	c.args[0] = a0; c.args[1] = a1; c.args[2] = a2; c.args[3] = a3; c.args[4] = a4;
	c.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &c))
		return -1;
	return c.nt_status;
}

static int32_t open_rel(uint64_t root, const uint16_t *name, uint16_t bytes, uint64_t *h)
{
	struct ustr u = { .length = bytes, .maximum_length = bytes, .buffer = (uint16_t *)name };
	struct oattr oa = { .length = sizeof(oa), .root = root, .name = &u,
			    .attributes = OBJ_CASE_INSENSITIVE };

	return call(0, (uint64_t)(uintptr_t)h, KEY_READ, (uint64_t)(uintptr_t)&oa, 0, 0, 0);
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / NS_PER_SEC;
}

int main(void)
{
	static uint8_t rec[REC_BYTES], vrec[REC_BYTES];
	uint16_t path[NAME_CHARS];
	uint64_t services = 0;
	uint32_t ret, index, keys = 0, values = 0, calls = 0;
	double t0, t_enum, t_total;
	size_t i, n = strlen(SERVICES);
	int k;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	for (k = 0; k < 5; k++) {
		struct gb_service_lookup lk = { 0 };

		strncpy(lk.name, g_names[k], sizeof(lk.name) - 1);
		if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
			return 2;
		g_ids[k] = lk.service;
	}
	for (i = 0; i < n; i++)
		path[i] = (uint16_t)(unsigned char)SERVICES[i];
	if (open_rel(0, path, (uint16_t)(n * 2), &services))
		return 3;

	t0 = now();
	for (index = 0;; index++, calls++) {
		if (call(1, services, index, KEY_BASIC, (uint64_t)(uintptr_t)rec, sizeof(rec),
			 (uint64_t)(uintptr_t)&ret))
			break;
		keys++;
	}
	t_enum = now() - t0;

	t0 = now();
	for (index = 0; index < keys; index++) {
		uint32_t nlen, v;
		uint64_t sub = 0;

		call(1, services, index, KEY_BASIC, (uint64_t)(uintptr_t)rec, sizeof(rec),
		     (uint64_t)(uintptr_t)&ret);
		memcpy(&nlen, rec + KEY_BASIC_NAME_LEN, sizeof(nlen));
		calls += 2;
		if (open_rel(services, (const uint16_t *)(rec + KEY_BASIC_NAME), (uint16_t)nlen, &sub))
			continue;
		call(3, sub, KEY_FULL, (uint64_t)(uintptr_t)vrec, sizeof(vrec),
		     (uint64_t)(uintptr_t)&ret, 0);
		calls++;
		for (v = 0;; v++, calls++) {
			if (call(2, sub, v, KV_FULL, (uint64_t)(uintptr_t)vrec, sizeof(vrec),
				 (uint64_t)(uintptr_t)&ret))
				break;
			values++;
		}
		close_handle(sub);
	}
	t_total = now() - t0;
	printf("Services: %u subkeys enumerated in %.3f s; open + query + %u values in %.3f s "
	       "(%u calls, %.1f us/call)\n", keys, t_enum, values, t_total, calls,
	       (t_enum + t_total) * 1e6 / (calls ? calls : 1));
	close_handle(services);
	return 0;
}
