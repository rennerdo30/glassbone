// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/alpc_names/alpc_names.c -o alpc_names
 * Message ports are objects of the namespace: links lead to them, and an app from a package finds the
 * ports of the system in its own "RPC Control", which has the system's directory in its shadow.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })

#define SUCCESS          0U
#define TYPE_MISMATCH    0xc0000024U
#define NAME_NOT_FOUND   0xc0000034U
#define NAME_COLLISION   0xc0000035U
#define PATH_NOT_FOUND   0xc000003aU

#define CASE_INSENSITIVE 0x40U
#define DIRECTORY_ALL    0xf000fU
#define OBJECT_NAME      1U
#define NAME_CHARS       200

struct name {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
	uint16_t chars[NAME_CHARS];
};

struct object_attributes {
	uint32_t size, pad;
	uint64_t root, name;
	uint32_t attributes, pad2;
	uint64_t security, quality;
};

static int dev, passed, failed;

static void check(int ok, const char *what)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s (errno %d)\n", what, errno);
	}
}

static uint32_t service(const char *name, struct gb_service_call call)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return UINT32_MAX;
	call.service = (uint32_t)lookup.service;
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &call))
		return UINT32_MAX;
	return (uint32_t)call.nt_status;
}

static void close_handle(uint64_t handle)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = handle };

	check(!ioctl(dev, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status, "close a handle");
}

static void set_name(struct name *n, const char *text)
{
	size_t i;

	n->length = n->room = (uint16_t)(strlen(text) * 2);
	n->text = PTR(n->chars);
	for (i = 0; text[i]; i++)
		n->chars[i] = (unsigned char)text[i];
}

static struct object_attributes object(struct name *n, const char *text, uint64_t root)
{
	set_name(n, text);
	return (struct object_attributes){ .size = sizeof(struct object_attributes), .root = root,
		.name = PTR(n), .attributes = CASE_INSENSITIVE };
}

static uint32_t create_port(const char *text, uint64_t *port)
{
	struct name n;
	struct object_attributes oa = object(&n, text, 0);

	*port = 0;
	return CALL("NtAlpcCreatePort", PTR(port), PTR(&oa), 0);
}

static uint32_t connect_port(const char *text)
{
	struct name n;
	uint64_t port = 0;
	uint32_t status;

	set_name(&n, text);
	status = CALL("NtAlpcConnectPort", PTR(&port), PTR(&n), 0);
	if (port)
		close_handle(port);
	return status;
}

static uint64_t create_directory(const char *text, uint64_t root, uint64_t shadow)
{
	struct name n;
	struct object_attributes oa = object(&n, text, root);
	uint64_t directory = 0;

	check(CALL("NtCreateDirectoryObjectEx", PTR(&directory), DIRECTORY_ALL, PTR(&oa), shadow, 0) == SUCCESS &&
	      directory, "create a directory");
	return directory;
}

static uint64_t open_directory(const char *text)
{
	struct name n;
	struct object_attributes oa = object(&n, text, 0);
	uint64_t directory = 0;

	check(CALL("NtOpenDirectoryObject", PTR(&directory), 3, PTR(&oa)) == SUCCESS, "open a directory");
	return directory;
}

/* The full name that NtQueryObject tells for a handle */
static int has_name(uint64_t handle, const char *text)
{
	uint8_t reply[1024] = { 0 };
	struct name want;
	uint16_t length;
	uint64_t at;

	set_name(&want, text);
	if (CALL("NtQueryObject", handle, OBJECT_NAME, PTR(reply), sizeof(reply), 0) != SUCCESS)
		return 0;
	memcpy(&length, reply, sizeof(length));
	memcpy(&at, reply + 8, sizeof(at));
	return length == want.length && !memcmp((const void *)(uintptr_t)at, want.chars, length);
}

static void test_names(const char *id)
{
	char port_name[64], other_case[64], linked[96];
	uint64_t port, second;
	size_t i;

	snprintf(port_name, sizeof(port_name), "\\BaseNamedObjects\\%s", id);
	snprintf(linked, sizeof(linked), "\\Sessions\\0\\BaseNamedObjects\\%s", id);
	for (i = 0; port_name[i]; i++)
		other_case[i] = port_name[i] >= 'a' && port_name[i] <= 'z' ? port_name[i] - 32 : port_name[i];
	other_case[i] = 0;

	check(connect_port(port_name) == NAME_NOT_FOUND, "no port yet");
	check(create_port(port_name, &port) == SUCCESS && port, "create a port");
	check(has_name(port, port_name), "the port knows its name, in its own case");
	check(connect_port(port_name) == SUCCESS, "connect by name");
	check(connect_port(other_case) == SUCCESS, "capitals do not matter");
	check(connect_port(linked) == SUCCESS, "connect through a link");
	check(create_port(port_name, &second) == NAME_COLLISION && !second, "a name exists once");
	check(create_port(linked, &second) == NAME_COLLISION && !second, "also through a link");
	close_handle(port);
	check(connect_port(port_name) == NAME_NOT_FOUND, "a closed port loses its name");
	check(create_port(port_name, &port) == SUCCESS, "the name is free again");
	close_handle(port);
	check(connect_port("\\BaseNamedObjects") == TYPE_MISMATCH, "a directory is no port");
	check(connect_port("\\no such directory\\port") == PATH_NOT_FOUND, "a missing directory");
	check(create_port("\\no such directory\\port", &port) == PATH_NOT_FOUND && !port, "no port in a missing directory");
}

/* What CreateProcess makes for an app from a package */
static void test_shadow(const char *id)
{
	char app[64], system_port[64], app_port[96];
	uint64_t shared, home, control, port, own;

	snprintf(app, sizeof(app), "\\BaseNamedObjects\\app_%s", id);
	snprintf(system_port, sizeof(system_port), "\\RPC Control\\%s", id);
	snprintf(app_port, sizeof(app_port), "%s\\RPC Control\\%s", app, id);
	shared = open_directory("\\RPC Control");
	home = create_directory(app, 0, 0);
	control = create_directory("RPC Control", home, shared);

	check(connect_port(app_port) == NAME_NOT_FOUND, "no port of the system yet");
	check(create_port(system_port, &port) == SUCCESS, "a port of the system");
	check(connect_port(app_port) == SUCCESS, "the app finds it in its own directory");
	check(create_port(app_port, &own) == SUCCESS && own, "the app may have a port of the same name");
	close_handle(port);
	check(connect_port(system_port) == NAME_NOT_FOUND, "the system's port is gone");
	check(connect_port(app_port) == SUCCESS, "the app's own port stays");
	close_handle(own);
	check(connect_port(app_port) == NAME_NOT_FOUND, "both are gone");
	close_handle(control);
	close_handle(home);
	close_handle(shared);
}

int main(void)
{
	char id[32];

	setvbuf(stdout, NULL, _IONBF, 0);
	dev = open("/dev/glassbone", O_RDWR);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	snprintf(id, sizeof(id), "gb_alpc_names_%d", (int)getpid());
	test_names(id);
	test_shadow(id);
	printf("alpc_names: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
