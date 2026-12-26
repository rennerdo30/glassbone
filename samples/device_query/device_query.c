// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/device_query/device_query.c -o device_query
 * \Device\DeviceApi\Dev\Query, the device behind DevGetObjects and DevGetObjectProperties.
 * The requests and the replies are those that Windows 11 exchanges with a 64-bit and a 32-bit program.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define INVALID_PARAMETER 0xc000000dU
#define COUNT(a) (sizeof(a) / sizeof(*(a)))

#define CREATE 0x470000U
#define FETCH 0x470007U
#define WAIT 0x470008U
#define ALL 0U
#define ONE 1U
#define LIST 2U
#define UPDATES 1U
#define DEVICE 3U
#define REPLY_64 80U
#define FIRST_REF 0x20000U /* numbers of pointers: only zero or not matters */
#define LAST_REF 0x200ffU

static int dev, passed, failed;
static const uint16_t root[] = u"HTREE\\ROOT\\0", missing[] = u"ROOT\\NOTHING\\0000";
/* DEVPKEY_Device_InstanceId and a key that nobody has: GUID, id, store, no language */
static const uint32_t instance_id[7] = { 0x78c34fc8, 0x4aca104a, 0x4d52a49e, 0x576e9952, 0x100 };
static const uint32_t unknown_key[7] = { 0x12345678, 0x12341234, 0x4030201, 0x8070605, 7 };

/* Two properties of HTREE\ROOT\0: the reply to a 64-bit and to a 32-bit program */
static const uint32_t found_64[] = {
	0x0, 0x0, 0x0, 0x0, 0x401002, 0xcccccccc, 0xcccccccc, 0xcccccccc,
	0xcccccccc, 0xcccccccc, 0x71710533, 0x4937beba, 0xdbb51983, 0x36cc9cef, 0x1, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x100, 0x0, 0x0, 0x0,
	0x20000, 0x0, 0x1, 0x0, 0x1, 0x0, 0x3, 0x0,
	0x20000, 0x0, 0x2, 0x0, 0x20000, 0x0, 0xd, 0x0,
	0x0, 0x0, 0xd, 0x0, 0x540048, 0x450052, 0x5c0045, 0x4f0052,
	0x54004f, 0x30005c, 0x0, 0x0, 0x2, 0x0, 0x78c34fc8, 0x4aca104a,
	0x4d52a49e, 0x576e9952, 0x100, 0x0, 0x0, 0x0, 0x12, 0x1a,
	0x20000, 0x0, 0x12345678, 0x12341234, 0x4030201, 0x8070605, 0x7, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1a, 0x0,
	0x540048, 0x450052, 0x5c0045, 0x4f0052, 0x54004f, 0x30005c, 0x0, 0x0,
	0x20, 0x0, 0x0, 0x0, 0x20000, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x1, 0x0,
};
static const uint32_t found_32[] = {
	0x0, 0x0, 0x0, 0x0, 0x81001, 0xcccccccc, 0xb8, 0x0,
	0x20000, 0x1, 0x1, 0x3, 0x20004, 0x2, 0x20008, 0xd,
	0x0, 0xd, 0x540048, 0x450052, 0x5c0045, 0x4f0052, 0x54004f, 0x30005c,
	0x0, 0x2, 0x78c34fc8, 0x4aca104a, 0x4d52a49e, 0x576e9952, 0x100, 0x0,
	0x0, 0x12, 0x1a, 0x2000c, 0x12345678, 0x12341234, 0x4030201, 0x8070605,
	0x7, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1a, 0x540048,
	0x450052, 0x5c0045, 0x4f0052, 0x54004f, 0x30005c, 0x0, 0x10, 0x0,
	0x20010, 0x0, 0x0, 0x1,
};
/* An object that does not exist: only "the list is complete" */
static const uint32_t absent_64[] = {
	0x0, 0x0, 0x0, 0x0, 0x401002, 0xcccccccc, 0xcccccccc, 0xcccccccc,
	0xcccccccc, 0xcccccccc, 0x71710533, 0x4937beba, 0xdbb51983, 0x36cc9cef, 0x1, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x20, 0x0, 0x0, 0x0,
	0x20000, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0,
};
static const uint32_t absent_32[] = {
	0x0, 0x0, 0x0, 0x0, 0x81001, 0xcccccccc, 0x10, 0x0,
	0x20000, 0x0, 0x0, 0x1,
};

struct request {
	uint32_t about, flags;
	const uint16_t *ids;
	uint32_t id_chars;
	int languages;
	const uint32_t (*keys)[7];
	uint32_t key_count;
	const uint16_t *filter; /* the instance id must be this one */
	uint32_t filter_chars, filter_times;
};

static uint32_t wire[16384];
static uint32_t used;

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
	call.service = lookup.service;
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &call))
		return UINT32_MAX;
	return call.nt_status;
}

static void leave(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	ioctl(dev, GLASSBONE_IOC_HANDLE, &op);
}

static void put(uint32_t v) { wire[used++] = v; }

static void put_text(const uint16_t *text, uint32_t chars)
{
	wire[used + chars / 2] = 0;
	memcpy(wire + used, text, chars * 2);
	used += (chars + 1) / 2;
}

/* The request of cfgmgr32: type serialization version 1 with 32-bit pointers. Returns its bytes. */
static uint32_t encode(const struct request *q)
{
	static const uint16_t languages[] = u"en-US\0en\0en-GB\0";
	uint32_t i, k;

	used = 0;
	put(0x81001);
	put(0xcccccccc);
	put(0);
	put(0);
	put(FIRST_REF);
	for (i = 0; i < 4; i++)
		put(0x11111111); /* activity id */
	put(DEVICE);
	put(q->about);
	put(q->about);
	if (q->about == LIST)
		put(q->id_chars);
	put(q->about == ALL ? 0 : FIRST_REF);
	put(q->flags);
	put(q->languages ? COUNT(languages) : 0);
	put(q->languages ? FIRST_REF : 0);
	put(q->key_count);
	put(q->key_count ? FIRST_REF : 0);
	put(q->filter_times);
	put(q->filter_times ? FIRST_REF : 0);
	put(0);
	put(0);
	if (q->about == ONE) {
		put(q->id_chars);
		put(0);
	}
	if (q->about != ALL) {
		put(q->id_chars);
		put_text(q->ids, q->id_chars);
	}
	if (q->languages) {
		put(COUNT(languages));
		put_text(languages, COUNT(languages));
	}
	if (q->key_count) {
		put(q->key_count);
		for (i = 0; i < q->key_count; i++)
			for (k = 0; k < 7; k++)
				put(q->keys[i][k]);
	}
	if (q->filter_times) {
		put(q->filter_times);
		for (i = 0; i < q->filter_times; i++) {
			put(2); /* equals */
			for (k = 0; k < 7; k++)
				put(instance_id[k]);
			put(0x12);
			put(q->filter_chars * 2);
			put(FIRST_REF);
		}
		for (i = 0; i < q->filter_times; i++) {
			put(q->filter_chars * 2);
			put_text(q->filter, q->filter_chars);
		}
	}
	if (used % 2)
		put(0);
	wire[2] = used * 4 - 16;
	return used * 4;
}

static uint64_t open_query(void)
{
	static const uint16_t path[] = u"\\Device\\DeviceApi\\Dev\\Query";
	struct { uint16_t len, max; uint32_t pad; uint64_t text; } name = {
		sizeof(path) - 2, sizeof(path), 0, PTR(path)
	};
	uint64_t oa[6] = { sizeof(oa), 0, PTR(&name), 0x40 }, io[2], h = 0;

	return CALL("NtCreateFile", PTR(&h), 0x80100000, PTR(oa), PTR(io), 0, 0, 1, 1, 0x20) ? 0 : h;
}

static uint32_t control(uint64_t h, uint32_t code, const void *in, uint32_t in_len, void *out, uint32_t out_len,
			uint32_t *bytes)
{
	uint64_t io[2] = { 0, 0 };
	uint32_t st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), code, PTR(in), in_len, PTR(out), out_len);

	*bytes = (uint32_t)io[1];
	return st;
}

/* One request with a reply buffer of @room; the query is closed again. */
static uint32_t ask(const struct request *q, void *out, uint32_t room, uint32_t *bytes)
{
	uint64_t h = open_query();
	uint32_t st, len = encode(q);

	memset(out, 0xa5, room);
	st = control(h, CREATE, wire, len, out, room, bytes);
	leave(h);
	return st;
}

static int is_ref(uint32_t v) { return v >= FIRST_REF && v <= LAST_REF; }

static int same(const uint32_t *got, uint32_t bytes, const uint32_t *want, uint32_t want_bytes)
{
	uint32_t i;

	if (bytes != want_bytes) {
		printf("  %u bytes instead of %u\n", bytes, want_bytes);
		return 0;
	}
	for (i = 0; i < bytes / 4; i++)
		if (got[i] != want[i] && !(is_ref(got[i]) && is_ref(want[i]))) {
			printf("  word %u is %#x instead of %#x\n", i, got[i], want[i]);
			return 0;
		}
	return 1;
}

static void test_one_object(int narrow)
{
	uint32_t keys[2][7], out[1024], bytes;
	struct request q = { .about = ONE, .ids = root, .id_chars = COUNT(root), .keys = keys, .key_count = 2 };

	memcpy(keys[0], instance_id, sizeof(instance_id));
	memcpy(keys[1], unknown_key, sizeof(unknown_key));
	check(!ask(&q, out, 1024, &bytes) &&
	      same(out, bytes, narrow ? found_32 : found_64, narrow ? sizeof(found_32) : sizeof(found_64)),
	      narrow ? "32-bit: every requested property comes back, a missing one as empty" :
		       "every requested property comes back, a missing one as empty");
	q.languages = 1;
	check(!ask(&q, out, 1024, &bytes) &&
	      same(out, bytes, narrow ? found_32 : found_64, narrow ? sizeof(found_32) : sizeof(found_64)),
	      "a list of languages does not move the properties");
	q.languages = 0;
	q.ids = missing;
	q.id_chars = COUNT(missing);
	check(!ask(&q, out, 1024, &bytes) &&
	      same(out, bytes, narrow ? absent_32 : absent_64, narrow ? sizeof(absent_32) : sizeof(absent_64)),
	      narrow ? "32-bit: an object that does not exist is not reported" :
		       "an object that does not exist is not reported");
}

static void test_lists_and_filters(void)
{
	static const uint16_t both[] = u"ROOT\\NOTHING\\0000\0HTREE\\ROOT\\0\0", neither[] = u"ROOT\\NOTHING\\0000\0X\0";
	static uint32_t keys[100][7];
	uint32_t out[4096], bytes, i;
	uint16_t longer[400];
	struct request q = { .about = LIST, .ids = both, .id_chars = COUNT(both), .keys = keys, .key_count = 2 };

	memcpy(keys[0], instance_id, sizeof(instance_id));
	for (i = 1; i < COUNT(keys); i++) {
		memcpy(keys[i], unknown_key, sizeof(unknown_key));
		keys[i][4] = i == 1 ? 7 : i;
	}
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, found_64, sizeof(found_64)),
	      "of a list of names the existing object is reported");
	q.ids = neither;
	q.id_chars = COUNT(neither);
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, absent_64, sizeof(absent_64)),
	      "of a list without an existing object nothing is reported");

	q = (struct request){ .about = ALL, .keys = keys, .key_count = 2, .filter = root,
			      .filter_chars = COUNT(root), .filter_times = 1 };
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, found_64, sizeof(found_64)),
	      "a filter finds the object by its name");
	q.languages = 1;
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, found_64, sizeof(found_64)),
	      "a list of languages does not move the filter");
	q.languages = 0;
	q.filter_times = 80;
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, found_64, sizeof(found_64)),
	      "eighty filters that all hold find it as well");
	for (i = 0; i < COUNT(longer); i++)
		longer[i] = i < COUNT(root) - 1 ? root[i] : 'x';
	longer[COUNT(longer) - 1] = 0;
	q.filter = longer;
	q.filter_chars = COUNT(longer);
	q.filter_times = 1;
	check(!ask(&q, out, 1024, &bytes) && same(out, bytes, absent_64, sizeof(absent_64)),
	      "a long value is compared as a whole");

	q = (struct request){ .about = ONE, .ids = root, .id_chars = COUNT(root), .keys = keys, .key_count = 100 };
	check(!ask(&q, out, sizeof(out), &bytes) && out[34] == 100, "a hundred properties come back as a hundred");
	q.key_count = 0;
	check(!ask(&q, out, 1024, &bytes) && bytes == 256 && out[34] == 0 && out[36] == 0,
	      "without a request for properties the object comes alone");
}

static void test_rooms(void)
{
	uint32_t keys[2][7], out[1024], bytes, len, st;
	struct request q = { .about = ONE, .ids = root, .id_chars = COUNT(root), .keys = keys, .key_count = 2 };
	uint64_t h = open_query();

	memcpy(keys[0], instance_id, sizeof(instance_id));
	memcpy(keys[1], unknown_key, sizeof(unknown_key));
	len = encode(&q);
	st = control(h, CREATE, wire, len, out, 16, &bytes);
	check(!st && bytes == 16 && out[0] == FETCH && out[1] == 4096, "without room the reply names the next call and 4096 bytes");
	st = control(h, FETCH, NULL, 0, out, 4096, &bytes);
	check(!st && same(out, bytes, found_64, sizeof(found_64)), "the next call has the records");
	st = control(h, FETCH, NULL, 0, out, 4096, &bytes);
	check(!st && bytes == 16 && !out[0] && !out[1], "after the records there is no further call");
	leave(h);

	h = open_query();
	st = control(h, CREATE, wire, len, out, REPLY_64 + 16 + 256, &bytes);
	check(!st && bytes == REPLY_64 + 16 + 256 && out[0] == FETCH && out[20] == 256, "what fits comes at once");
	st = control(h, FETCH, NULL, 0, out, 4096, &bytes);
	check(!st && same(out, bytes, absent_64, sizeof(absent_64)), "and the rest with the next call");
	leave(h);

	q.flags = UPDATES;
	check(!ask(&q, out, 1024, &bytes) && bytes == sizeof(found_64) && out[0] == WAIT && out[1] == 16,
	      "a query that watches for changes waits next");
}

static void test_broken_requests(void)
{
	uint32_t keys[2][7], out[256], bytes, len, cut, wrong = 0, good[256];
	struct request q = { .about = ONE, .ids = root, .id_chars = COUNT(root), .languages = 1, .keys = keys,
			     .key_count = 2, .filter = root, .filter_chars = COUNT(root), .filter_times = 1 };
	uint64_t h = open_query();

	memcpy(keys[0], instance_id, sizeof(instance_id));
	memcpy(keys[1], unknown_key, sizeof(unknown_key));
	len = encode(&q);
	memcpy(good, wire, len);
	/* The last word may be padding. */
	for (cut = 0; cut + 4 < len; cut++)
		wrong += control(h, CREATE, wire, cut, out, sizeof(out), &bytes) != INVALID_PARAMETER;
	check(!wrong, "a request that ends early is refused");
	wire[11] = LIST;
	check(control(h, CREATE, wire, len, out, sizeof(out), &bytes) == INVALID_PARAMETER,
	      "the tag of the union must be that of the request");
	memcpy(wire, good, len);
	wrong = 0;
	for (cut = 4; cut < len / 4; cut++) {
		uint32_t st;

		wire[cut] = 0xfffffffe;
		st = control(h, CREATE, wire, len, out, sizeof(out), &bytes);
		wrong += st && st != INVALID_PARAMETER;
		wire[cut] = good[cut];
	}
	check(!wrong, "huge counts are survived");
	check(!control(h, CREATE, wire, len, out, sizeof(out), &bytes), "and the good request still works");
	leave(h);
}

/* The same as a 32-bit program */
static void test_narrow(void)
{
	static unsigned char pebs[2][4096];
	struct gb_register_process reg = { .flags = GB_PROC_FLAG_WOW64, .peb_addr = PTR(pebs[0]),
					   .wow64_peb_addr = PTR(pebs[1]), .image_path = "device_query.exe" };

	check(!ioctl(dev, GLASSBONE_IOC_REGISTER_PROCESS, &reg), "register as a 32-bit program");
	test_one_object(1);
}

int main(void)
{
	int status;
	pid_t child;

	setvbuf(stdout, NULL, _IONBF, 0);
	dev = open("/dev/glassbone", O_RDWR);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	check(sizeof(found_64) == 400 && sizeof(found_32) == 240, "sizes of the measured replies");
	test_one_object(0);
	test_lists_and_filters();
	test_rooms();
	test_broken_requests();
	child = fork();
	if (!child) {
		passed = failed = 0;
		close(dev);
		dev = open("/dev/glassbone", O_RDWR);
		test_narrow();
		printf("32-bit: %d passed, %d failed\n", passed, failed);
		_exit(failed != 0);
	}
	check(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status), "the 32-bit program");
	printf("device_query: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
