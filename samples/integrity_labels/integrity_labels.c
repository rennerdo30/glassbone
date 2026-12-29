// SPDX-License-Identifier: GPL-2.0-only
/*
 * The integrity of what a program with less trust creates. A page of a browser runs with the level "low" and has to be able to
 * write to a pipe that it made itself. The thread takes a copy of its token with another level; the objects get a label or not.
 * Windows 11 prints the expected file (as a user without administrator rights).
 */
#include "../common/nt_compare.h"

#define MYSELF          ((uint64_t)-1)
#define THIS_THREAD     ((uint64_t)-2)
#define LABEL           0x10U
#define OWNER           0x01U
#define TOKEN_INTEGRITY 25U
#define IMPERSONATION   5U
#define ALL             0x1F0000U
#define PIPE_ACCESS     0xC0100000U

static const uint8_t integrity_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16 }; /* S-1-16-x */

struct quality {
	uint32_t length, level;
	uint8_t mode, effective, pad[2];
};
struct descriptor {
	uint8_t revision, zero;
	uint16_t control;
	uint32_t pad;
	uint64_t owner, group, sacl, dacl;
};

static struct descriptor g_everybody = { .revision = 1, .control = 4 }; /* a list of rights that is empty: all may do all */

static uint32_t become(uint32_t level)
{
	struct quality quality = { .length = sizeof(quality), .level = 2 };
	struct nt_object_attributes oa = { .length = sizeof(oa), .qos = PTR(&quality) };
	struct {
		uint64_t sid;
		uint32_t attributes, pad;
	} label;
	uint8_t sid[12];
	uint64_t token = 0, copy = 0;
	uint32_t st = CALL("NtOpenProcessTokenEx", MYSELF, 0x8A /* copy, ask, change */, 0, PTR(&token));

	memcpy(sid, integrity_sid, sizeof(sid));
	memcpy(sid + 8, &level, sizeof(level));
	label.sid = PTR(sid);
	label.attributes = 0x20;
	label.pad = 0;
	if (!st)
		st = CALL("NtDuplicateToken", token, 0x8C, PTR(&oa), 0, 2, PTR(&copy));
	if (!st)
		st = CALL("NtSetInformationToken", copy, TOKEN_INTEGRITY, PTR(&label), sizeof(label) + sizeof(sid));
	if (!st)
		st = CALL("NtSetInformationThread", THIS_THREAD, IMPERSONATION, PTR(&copy), 8);
	CALL("NtClose", token);
	CALL("NtClose", copy);
	return st;
}

static uint32_t stop(void)
{
	uint64_t none = 0;

	return CALL("NtSetInformationThread", THIS_THREAD, IMPERSONATION, PTR(&none), 8);
}

/* The label in the security of an object: its level, what it forbids, or that there is none */
static void show(const char *what, uint32_t made, uint64_t handle)
{
	uint8_t sd[512] = { 0 };
	uint32_t needed = 0, st, sacl;

	if (made) {
		say("%s: %08x", what, made);
		return;
	}
	st = CALL("NtQuerySecurityObject", handle, LABEL, PTR(sd), sizeof(sd), PTR(&needed));
	memcpy(&sacl, sd + 12, sizeof(sacl));
	if (st || !sacl)
		say("%s: %08x, no label", what, st);
	else
		say("%s: %08x, %u entries, kind %u, forbids %u, level %x", what, st, *(uint16_t *)(sd + sacl + 4), sd[sacl + 8], *(uint32_t *)(sd + sacl + 12),
		    *(uint32_t *)(sd + sacl + 24));
	CALL("NtClose", handle);
}

static uint32_t pipe_at(const char *name, uint64_t security, uint64_t *handle)
{
	const int64_t timeout = -500000;
	uint16_t path[64];
	struct nt_text us = { 0 };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40, .sd = security };
	struct nt_iosb io = { 0 };
	int i;

	for (i = 0; name[i]; i++)
		path[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(2 * i);
	us.text = PTR(path);
	/* NtCreateNamedPipeFile has 14 arguments; the last ones do not fit into CALL */
#ifdef _WIN32
	{
		typedef LONG(NTAPI *create)(uint64_t *, uint32_t, void *, void *, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
					    uint32_t, uint32_t, const int64_t *);

		return (uint32_t)((create)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateNamedPipeFile"))(
			handle, PIPE_ACCESS | 0x60000, &oa, &io, 3, 2, SYNC_NONALERT, 0, 0, 0, 1, 4096, 4096, &timeout);
	}
#else
	{
		struct gb_service_lookup lookup = { .name = "NtCreateNamedPipeFile" };
		struct gb_service_call request = { 0 };
		const uint64_t args[14] = { PTR(handle), PIPE_ACCESS | 0x60000, PTR(&oa), PTR(&io), 3, 2, SYNC_NONALERT, 0, 0, 0, 1, 4096, 4096, PTR(&timeout) };

		if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
			return 0xC0000139U;
		request.service = (uint32_t)lookup.service;
		memcpy(request.args, args, sizeof(args));
		return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
	}
#endif
}

static uint32_t open_pipe(const char *name, uint32_t access)
{
	uint16_t path[64];
	uint32_t st, i;
	uint64_t h;

	for (i = 0; name[i]; i++)
		path[i] = (uint8_t)name[i];
	path[i] = 0;
	h = open_path(path, access, 3, 1, SYNC_NONALERT, &st);
	if (h)
		CALL("NtClose", h);
	return st;
}

static void objects(const char *who, uint64_t security)
{
	struct nt_object_attributes oa = { .length = sizeof(oa), .sd = security };
	const uint64_t at = PTR(&oa);
	const int64_t bytes = 4096;
	uint64_t h = 0;
	uint32_t st;
	char what[64];

#define ONE(name, call) do { h = 0; st = call; snprintf(what, sizeof(what), "%s, %s", who, name); show(what, st, h); } while (0)
	ONE("an event", CALL("NtCreateEvent", PTR(&h), ALL | 3, at, 0, 0));
	ONE("a mutant", CALL("NtCreateMutant", PTR(&h), ALL | 1, at, 0));
	ONE("a semaphore", CALL("NtCreateSemaphore", PTR(&h), ALL | 3, at, 1, 1));
	ONE("a timer", CALL("NtCreateTimer", PTR(&h), ALL | 3, at, 0));
	ONE("a section", CALL("NtCreateSection", PTR(&h), 0xF001F, at, PTR(&bytes), 4, 0x8000000, 0));
	ONE("a port for completions", CALL("NtCreateIoCompletion", PTR(&h), ALL | 3, at, 1));
	ONE("a job", CALL("NtCreateJobObject", PTR(&h), 0x1F001F, at));
	ONE("a folder", CALL("NtCreateDirectoryObject", PTR(&h), 0xF000F, at));
}

static void level(const char *who, uint32_t number)
{
	static const char name[] = "\\??\\pipe\\glassbone-integrity-labels";
	uint64_t pipe = 0;
	uint32_t st = become(number);
	char what[64];

	say("== %s: %08x", who, st);
	objects(who, 0);
	snprintf(what, sizeof(what), "%s, for everybody", who);
	objects(what, PTR(&g_everybody));
	st = pipe_at(name, 0, &pipe);
	if (!st) {
		say("%s, opening its own pipe to write: %08x", who, open_pipe(name, 0x12019B));
		stop();
		become(number ? number - 0x1000 : 0);
		say("%s, somebody below it, to write: %08x", who, open_pipe(name, 0x40100000));
		become(number);
	}
	snprintf(what, sizeof(what), "%s, a pipe", who);
	show(what, st, pipe);
	say("back: %08x", stop());
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv))
		return 1;
	level("medium", 0x2000);
	level("below medium", 0x1FFF);
	level("low", 0x1000);
	level("untrusted", 0);
	return end_test("integrity_labels");
}
