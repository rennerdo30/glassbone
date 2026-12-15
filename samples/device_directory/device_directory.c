// SPDX-License-Identifier: GPL-2.0-only
/* Run absent, present, absent around the normal hello_drv load and unload.
 * The caller only enumerates the namespace and opens its own test directory.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../../include/glassbone_uapi.h"

#define SUCCESS 0U
#define MORE_ENTRIES 0x00000105U
#define NO_MORE_ENTRIES 0x8000001aU
#define BUFFER_TOO_SMALL 0xc0000023U
#define ACCESS_DENIED 0xc0000022U
#define NAME_COLLISION 0xc0000035U
#define TYPE_MISMATCH 0xc0000024U
#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "device_directory FAIL line %d: %s (NT=%08x)\n", __LINE__, #expr, last); \
	goto out; \
} } while (0)

struct string {
	uint16_t len, max;
	uint32_t pad;
	const uint16_t *buf;
};
struct attributes {
	uint32_t size, pad;
	uint64_t root;
	const struct string *name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};
struct entry {
	struct string name, type;
};
_Static_assert(sizeof(struct entry) == 32, "x64 directory ABI");

static int fd;
static uint32_t last;

static uint32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			uint64_t a4, uint64_t a5, uint64_t a6)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call call = { .args = { a0, a1, a2, a3, a4, a5, a6 } };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return last = UINT32_MAX;
	call.service = (uint32_t)lookup.service;
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return last = UINT32_MAX;
	return last = (uint32_t)call.nt_status;
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return !h || (!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status);
}

static uint32_t directory(const char *op, const char *name, uint32_t access, uint64_t *handle)
{
	uint16_t text[128];
	struct string str = { .buf = text };
	struct attributes attr = { .size = sizeof(attr), .name = &str, .flags = 0x40 };
	size_t n = strlen(name);

	if (n >= sizeof(text) / sizeof(*text))
		return last = UINT32_MAX;
	for (size_t i = 0; i < n; ++i)
		text[i] = (unsigned char)name[i];
	str.len = str.max = n * 2;
	return service(op, (uintptr_t)handle, access, (uintptr_t)&attr, 0, 0, 0, 0);
}

static uint32_t query(uint64_t h, void *buf, uint32_t size, int single, int restart,
		      uint32_t *context, uint32_t *returned)
{
	return service("NtQueryDirectoryObject", h, (uintptr_t)buf, size, single, restart,
		       (uintptr_t)context, (uintptr_t)returned);
}

static int same(const struct string *str, const char *ascii)
{
	if (str->len != 2 * strlen(ascii))
		return 0;
	for (size_t i = 0; i < str->len / 2; ++i)
		if (str->buf[i] != (unsigned char)ascii[i])
			return 0;
	return 1;
}

static int valid(const struct string *str, const void *buf, size_t off, size_t bytes)
{
	return str->len && !(str->len & 1) && str->max == str->len + 2 &&
	       off <= bytes && str->max <= bytes - off &&
	       (uintptr_t)str->buf == (uintptr_t)buf + off && str->buf[str->len / 2] == 0;
}

static int valid_batch(const struct entry *buf, uint32_t count, uint32_t bytes)
{
	static const struct entry zero;
	size_t off = ((size_t)count + 1) * sizeof(*buf);

	if (off > bytes || memcmp(&buf[count], &zero, sizeof(zero)))
		return 0;
	for (uint32_t i = 0; i < count; ++i) {
		if (!valid(&buf[i].name, buf, off, bytes))
			return 0;
		off += buf[i].name.max;
		if (!valid(&buf[i].type, buf, off, bytes))
			return 0;
		off += buf[i].type.max;
	}
	return off == bytes;
}

int main(int argc, char **argv)
{
	struct entry one[64], all[2048];
	uint64_t h = 0, denied = 0, empty = 0, wrong = 0, read = 0, maximum = 0;
	uint32_t cursor = 123, bytes = 0, need, found = 0, keyboard = 0, pointer = 0, total;
	char child[80];
	int present, rc = 1;

	if (argc != 2 || (strcmp(argv[1], "present") && strcmp(argv[1], "absent")))
		return 2;
	present = !strcmp(argv[1], "present");
	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	CHECK(directory("NtOpenDirectoryObject", "\\Device", 1, &h) == SUCCESS && h);
	CHECK(directory("NtOpenDirectoryObject", "\\Device", 2, &denied) == SUCCESS && denied);
	CHECK(query(denied, one, sizeof(one), 0, 1, &cursor, &bytes) == ACCESS_DENIED);
	CHECK(directory("NtOpenDirectoryObject", "\\Device", 0x80000000u, &read) == SUCCESS && read);
	CHECK(query(read, one, sizeof(one), 1, 1, &cursor, &bytes) == SUCCESS && cursor == 1);
	CHECK(directory("NtOpenDirectoryObject", "\\Device", 0x02000000u, &maximum) == SUCCESS && maximum);
	CHECK(query(maximum, one, sizeof(one), 1, 1, &cursor, &bytes) == SUCCESS && cursor == 1);
	CHECK(query(h, NULL, 0, 1, 1, &cursor, &need) == BUFFER_TOO_SMALL);
	CHECK(cursor == 0 && need > 2 * sizeof(*one) && need <= sizeof(one));
	CHECK(query(h, one, need - 1, 1, 0, &cursor, &bytes) == BUFFER_TOO_SMALL);
	CHECK(!cursor && bytes == need);
	CHECK(query(h, one, need, 1, 0, &cursor, &bytes) == SUCCESS);
	CHECK(cursor == 1 && bytes == need && valid_batch(one, 1, bytes));
	CHECK(query(h, one, need, 0, 1, &cursor, &bytes) == MORE_ENTRIES);
	CHECK(cursor == 1 && bytes == need && valid_batch(one, 1, bytes));
	CHECK(query(h, all, sizeof(all), 0, 0, &cursor, &bytes) == SUCCESS);
	CHECK(cursor >= 2 && bytes <= sizeof(all) && valid_batch(all, cursor - 1, bytes));
	total = cursor;
	CHECK(query(h, all, sizeof(all), 0, 1, &cursor, &bytes) == SUCCESS);
	CHECK(cursor == total && bytes <= sizeof(all) && valid_batch(all, total, bytes));
	for (uint32_t i = 0; i < total; i++) {
		if (!same(&all[i].type, "Device"))
			continue;
		found += same(&all[i].name, "GlassboneHello");
		keyboard += same(&all[i].name, "KeyboardClass0");
		pointer += same(&all[i].name, "PointerClass0");
	}
	CHECK(found == (uint32_t)present && keyboard == 1 && pointer == 1);
	cursor = 0;
	for (uint32_t i = 0; i < total; ++i) {
		CHECK(query(h, one, sizeof(one), 1, 0, &cursor, &bytes) == SUCCESS);
		CHECK(cursor == i + 1 && bytes <= sizeof(one) && valid_batch(one, 1, bytes));
		CHECK(one[0].name.len == all[i].name.len &&
		      !memcmp(one[0].name.buf, all[i].name.buf, one[0].name.len));
	}
	for (int single = 0; single <= 1; ++single) {
		memset(one, 0xa5, sizeof(one));
		bytes = UINT32_MAX;
		CHECK(query(h, one, sizeof(one), single, 0, &cursor, &bytes) == NO_MORE_ENTRIES);
		CHECK(cursor == total && bytes == sizeof(*one) && valid_batch(one, 0, bytes));
		CHECK(((unsigned char *)one)[bytes] == 0xa5);
	}
	CHECK(query(h, NULL, 0, 0, 0, &cursor, &bytes) == NO_MORE_ENTRIES && !bytes && cursor == total);
	if (present) {
		CHECK(directory("NtOpenDirectoryObject", "\\Device\\GlassboneHello", 1, &wrong) == TYPE_MISMATCH);
		CHECK(directory("NtCreateDirectoryObject", "\\Device\\glassbonehello", 1, &wrong) == NAME_COLLISION);
	}
	snprintf(child, sizeof(child), "\\BaseNamedObjects\\GbEmptyDir_%ld", (long)getpid());
	CHECK(directory("NtCreateDirectoryObject", child, 1, &empty) == SUCCESS && empty);
	memset(one, 0xa5, sizeof(one));
	CHECK(query(empty, one, sizeof(one), 0, 1, &cursor, &bytes) == NO_MORE_ENTRIES);
	CHECK(cursor == 0 && bytes == sizeof(*one) && valid_batch(one, 0, bytes));
	rc = 0;
out:
	rc |= !close_handle(wrong);
	rc |= !close_handle(empty);
	rc |= !close_handle(maximum);
	rc |= !close_handle(read);
	rc |= !close_handle(denied);
	rc |= !close_handle(h);
	close(fd);
	if (!rc)
		printf("device_directory PASS %s\n", argv[1]);
	return rc;
}
