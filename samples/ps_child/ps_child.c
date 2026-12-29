// SPDX-License-Identifier: GPL-2.0-only
/*
 * Run on a fresh, idle glassbone.ko before loading drivers or starting Windows.
 * cc -O2 -Wall -Wextra -Werror -Iinclude samples/ps_child/ps_child.c -o ps_child
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "glassbone_uapi.h"

#define PTR(x) ((uint64_t)(uintptr_t)(x))
#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "ps_child pid=%ld line=%d failed: %s\n", (long)getpid(), __LINE__, #expr); \
	exit(1); \
} } while (0)
#define CALL(name, ...) service((name), (uint64_t[GB_SERVICE_MAX_ARGS]){ __VA_ARGS__ })
#define INVALID_HANDLE     ((int32_t)0xc0000008)
#define ACCESS_DENIED      ((int32_t)0xc0000022)
#define PRIVILEGE_MISSING  ((int32_t)0xc0000061)
#define BAD_TOKEN_TYPE     ((int32_t)0xc00000a7)
#define CREATE_SESSION     0x80U
#define REPLAY_DENIED      UINT32_MAX
#define AUTH_FIRST         0x1245U
#define AUTH_PARENT        0x1246U
#define BAD_PARAMETER      ((int32_t)0xc000000d)
#define WINDOWS_LIGHT      0x51U /* PS_PROTECTION: signer Windows, light */
#define CURRENT_PROCESS    UINT64_MAX
#define PROTECTION_INFO    61U /* ProcessProtectionInformation */
#define ID_UNIT            4U /* NT process and thread ids per Linux id */
#define PROCESS_END        0x0001U
#define PROCESS_READ       0x0010U
#define PROCESS_DUP        0x0040U
#define PROCESS_LIMITED    0x1000U
#define PROCESS_ALL        0x1fffffU
#define THREAD_CONTEXT     0x0010U
#define THREAD_LIMITED     0x0800U
#define SAME_ACCESS        2U
#define MAXIMUM_ALLOWED    0x02000000U
#define PROCESS_ENDS       ((int32_t)0xc000010a)
#define NOT_CLOSABLE       ((int32_t)0xc0000235)
#define CLASS_BELOW_NORMAL 5U /* PROCESS_PRIORITY_CLASS_BELOW_NORMAL */

static int fd;
static uint64_t snapshot_event, unselected_event;

static void check_snapshot(void);


static uint8_t peb[4096] __attribute__((aligned(4096)));

static void register_image(void)
{
	static uint8_t image[4096];
	struct gb_register_process reg = {
		.peb_addr = PTR(peb), .image_base = PTR(image), .image_size = sizeof(image),
		.image_path = "C:\\GbTest\\ps_child.exe", .command_line = "ps_child.exe",
	};

	/* Do not supply a session ID. The test reads the kernel's assignment. */
	CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg) == 0);
}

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

static struct gb_handle_op operation(uint32_t kind, uint64_t handle,
				     uint32_t flags, int32_t expected)
{
	struct gb_handle_op op = { .op = kind, .handle = handle, .options = flags };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &op) == 0);
	if (op.nt_status != expected) {
		fprintf(stderr, "op=%u flags=%#x status=%#x expected=%#x\n",
			kind, flags, (unsigned)op.nt_status, (unsigned)expected);
		exit(1);
	}
	return op;
}

static void close_token(uint64_t token)
{
	operation(GB_HANDLE_OP_CLOSE, token, 0, 0);
}

/* The program gets the token, whose handle is closed. */
static void become(uint64_t token)
{
	const uint64_t access[2] = { token };

	CHECK(CALL("NtSetInformationProcess", (uint64_t)-1, 9 /* ProcessAccessToken */, PTR(access), sizeof(access)) == 0);
	close_token(token);
}

/* Disposable primary or impersonation token with one enabled privilege. */
static uint64_t make_token(uint32_t type, uint64_t auth, uint64_t privilege)
{
	static const uint8_t a[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 99 };
	static const uint8_t b[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 88 };
	struct sid_attrs { uint64_t sid; uint32_t attrs, pad; };
	struct sid_attrs user = { PTR(a), 0, 0 };
	struct { uint32_t count, pad; struct sid_attrs groups[1]; } groups =
		{ 1, 0, { { PTR(b), 7, 0 } } };
	struct __attribute__((packed)) { uint32_t count; uint64_t luid; uint32_t attrs; }
		privs = { 1, privilege, 3 };
	uint64_t token = 0, expires = INT64_MAX, owner = PTR(a), group = PTR(b);
	uint8_t source[16] = "GBTEST";

	CHECK(CALL("NtCreateToken", PTR(&token), 0x000f01ff, 0, type, PTR(&auth), PTR(&expires),
		   PTR(&user), PTR(&groups), PTR(&privs), PTR(&owner), PTR(&group), 0,
		   PTR(source)) == 0 && token);
	return token;
}

static uint64_t open_primary(uint32_t access)
{
	uint64_t token = 0;

	CHECK(CALL("NtOpenProcessToken", UINT64_MAX, access, PTR(&token)) == 0 && token);
	return token;
}

static uint64_t check_identity(uint32_t session, uint64_t auth)
{
	uint64_t token = open_primary(8); /* TOKEN_QUERY */
	uint32_t sid = UINT32_MAX, len = 0;
	struct {
		uint64_t id, auth, expires;
		uint32_t type, level, charged, available, groups, privileges;
		uint64_t modified;
	} stats = { 0 };

	CHECK(CALL("NtQueryInformationProcess", UINT64_MAX, 24, PTR(&sid), sizeof(sid),
		   PTR(&len)) == 0 && len == sizeof(sid) && sid == session);
	sid = UINT32_MAX;
	len = 0;
	CHECK(CALL("NtQueryInformationToken", token, 12, PTR(&sid), sizeof(sid),
		   PTR(&len)) == 0 && len == sizeof(sid) && sid == session);
	CHECK(CALL("NtQueryInformationToken", token, 10, PTR(&stats), sizeof(stats),
		   PTR(&len)) == 0 && len == sizeof(stats));
	CHECK(stats.id && stats.auth == auth && stats.type == 1);
	CHECK(stats.groups == 1 && stats.privileges == 1);
	close_token(token);
	return stats.id;
}

static int prepare(uint64_t token, uint32_t flags)
{
	struct gb_handle_op op = operation(GB_HANDLE_OP_PREPARE_CHILD, token, flags, 0);
	int descriptor_flags;

	CHECK(op.handle <= INT_MAX && op.handle != (uint64_t)fd);
	descriptor_flags = fcntl((int)op.handle, F_GETFD);
	CHECK(descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC));
	return (int)op.handle;
}

/* Each parent owns at most two live children. A socket holds each process
 * until its parent has checked the other allocation, without timing guesses. */
static struct { pid_t pid; int socket; } children[2];
static unsigned live;

static int reap_last(void)
{
	int status;
	pid_t pid;

	--live;
	close(children[live].socket);
	do {
		pid = waitpid(children[live].pid, &status, 0);
	} while (pid < 0 && errno == EINTR);
	return pid == children[live].pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void cleanup(void)
{
	while (live)
		(void)reap_last();
}

static uint64_t launch(int ticket, uint32_t session, uint64_t auth,
		       uint64_t source_id, int *replay, int with_descendant)
{
	int pair[2];
	uint64_t id = 0;
	pid_t parent = getpid(), pid;

	CHECK(live < 2 && socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid) {
		close(pair[1]);
		children[live].pid = pid;
		children[live++].socket = pair[0];
		if (replay) {
			*replay = fcntl(ticket, F_DUPFD_CLOEXEC, 0);
			CHECK(*replay >= 0);
		}
		close(ticket);
		CHECK(recv(pair[0], &id, sizeof(id), 0) == sizeof(id));
		CHECK(session == REPLAY_DENIED ? !id : id && id != source_id);
		return id;
	}

	alarm(10);
	while (live)
		close(children[--live].socket);
	close(pair[0]);
	CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent);
	close(fd);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	if (session == REPLAY_DENIED) {
		/* The sibling has no registered image yet. Only single use should deny this. */
		operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, ACCESS_DENIED);
	} else {
		struct gb_handle_op op = operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, 0);

		CHECK(op.kind == session);
		if (snapshot_event)
			check_snapshot();
		register_image();
		id = check_identity(session, auth);
	}
	close(ticket);
	if (with_descendant) {
		launch(prepare(0, 0), session, auth, id, NULL, 0);
		CHECK(reap_last());
	}
	CHECK(send(pair[1], &id, sizeof(id), MSG_NOSIGNAL) == sizeof(id));
	CHECK(recv(pair[1], &id, sizeof(id), 0) == 0);
	if (session != REPLAY_DENIED)
		CHECK(check_identity(session, auth) == id);
	close(pair[1]);
	close(fd);
	_exit(0);
}

static void check_snapshot(void)
{
	int32_t info[2] = { 0 };
	uint8_t flags[2] = { 0 };

	/* This is still the parent's signaled event and its query-only grant,
	 * even though the creator has already reused the numeric slot.
	 */
	CHECK(CALL("NtQueryEvent", snapshot_event, 0, PTR(info), sizeof(info), 0) == 0);
	CHECK(info[0] == 0 && info[1] == 1);
	CHECK(CALL("NtResetEvent", snapshot_event, 0) == ACCESS_DENIED);
	CHECK(CALL("NtQueryEvent", unselected_event, 0, PTR(info), sizeof(info), 0) == INVALID_HANDLE);
	/* Flags belong to the handle and come along. */
	CHECK(CALL("NtQueryObject", snapshot_event, 4, PTR(flags), sizeof(flags), 0) == 0 && flags[0] && flags[1]);
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, NOT_CLOSABLE);
	flags[1] = 0;
	CHECK(CALL("NtSetInformationObject", snapshot_event, 4, PTR(flags), sizeof(flags)) == 0);
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, 0);
}

static void test_snapshot(uint64_t parent_id)
{
	/* NT x64 OBJECT_ATTRIBUTES with OBJ_INHERIT. */
	uint64_t oa[6] = { sizeof(oa), 0, 0, 2, 0, 0 };
	uint64_t private = 0, reused = 0, selection[3];
	struct gb_child_inheritance request = { .handles = PTR(selection), .count = 2 };
	struct gb_handle_op op;
	uint8_t both[2] = { 1, 1 }, neither[2] = { 0 };
	unsigned int i;
	int ticket;

	CHECK(CALL("NtCreateEvent", PTR(&snapshot_event), 1, PTR(oa), 0, 1) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&unselected_event), 1, PTR(oa), 0, 0) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&private), 1, 0, 0, 0) == 0);
	selection[0] = snapshot_event;
	selection[1] = private;
	operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), CREATE_SESSION, INVALID_HANDLE);
	{
		const uint64_t bad[] = { private + 0x40000, 0x300000, 0, UINT64_MAX, 0xffffffff80000004ULL };

		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			selection[1] = bad[i];
			operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), 0, INVALID_HANDLE);
		}
	}
	request.count = 1;
	request.reserved = 1;
	operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), 0, (int32_t)0xc000000d);
	request.reserved = 0;

	/* Closing an unused ticket must cancel all pending reservations. */
	op = operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), CREATE_SESSION, 0);
	CHECK(op.handle <= INT_MAX && close((int)op.handle) == 0);
	/* The low bits of a handle do not count, and the same one twice is once. */
	selection[1] = snapshot_event | 2;
	selection[2] = snapshot_event;
	request.count = 3;
	CHECK(CALL("NtSetInformationObject", snapshot_event, 4, PTR(both), sizeof(both)) == 0);
	op = operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), 0, 0);
	CHECK(op.handle <= INT_MAX);
	ticket = (int)op.handle;
	CHECK((fcntl(ticket, F_GETFD) & FD_CLOEXEC) != 0);
	CHECK(CALL("NtSetInformationObject", snapshot_event, 4, PTR(neither), sizeof(neither)) == 0);
	selection[0] = unselected_event;
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, 0);
	CHECK(CALL("NtCreateEvent", PTR(&reused), 1, 0, 0, 0) == 0 && reused == snapshot_event);
	launch(ticket, 0, AUTH_PARENT, parent_id, NULL, 0);
	CHECK(reap_last());
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, 0);
	operation(GB_HANDLE_OP_CLOSE, unselected_event, 0, 0);
	operation(GB_HANDLE_OP_CLOSE, private, 0, 0);
	snapshot_event = unselected_event = 0;
}

static void test_child_and_impersonation_tokens(void)
{
	uint64_t primary = open_primary(0x0b);
	uint64_t assign_only = open_primary(1); /* TOKEN_ASSIGN_PRIMARY only */
	uint64_t filtered = 0, foreign = 0, imp = 0, no_tok = 0, priv_tok = 0;
	int ticket;

	/* TOKEN_ASSIGN_PRIMARY alone is sufficient (matching NT ObReferenceObjectByHandle). */
	ticket = prepare(assign_only, 0);
	CHECK(close(ticket) == 0);
	close_token(assign_only);

	/* Filtered child token stays assignable even after NtAdjustPrivilegesToken bumps modified_id. */
	CHECK(CALL("NtFilterToken", primary, 1 /* DISABLE_MAX_PRIVILEGE */, 0, 0, 0,
		   PTR(&filtered)) == 0 && filtered);
	CHECK(CALL("NtAdjustPrivilegesToken", filtered, 1 /* DisableAllPrivileges */,
		   0, 0, 0, 0) == 0);
	ticket = prepare(filtered, 0);
	CHECK(close(ticket) == 0);
	close_token(filtered);
	close_token(primary);

	/* Process holding SeAssignPrimaryTokenPrivilege while impersonating a stripped token
	 * (exact services.exe ImpersonateLoggedOnUser + CreateProcessAsUserW flow) must still
	 * be allowed to prepare a child with a foreign logon-session token. The privilege is
	 * off, as in the system token: process creation turns it on for itself. */
	priv_tok = make_token(1, 0x1247U, 3 /* SeAssignPrimaryTokenPrivilege */);
	CHECK(CALL("NtAdjustPrivilegesToken", priv_tok, 1 /* DisableAllPrivileges */,
		   0, 0, 0, 0) == 0);
	become(priv_tok);
	foreign = make_token(1, 0x1248U, 23 /* SeChangeNotifyPrivilege only */);
	imp = make_token(2, 0x1248U, 23 /* impersonation token without assign-primary */);
	CHECK(CALL("NtSetInformationThread", (uint64_t)-2, 5 /* ThreadImpersonationToken */,
		   PTR(&imp), sizeof(imp)) == 0);
	ticket = prepare(foreign, 0);
	CHECK(close(ticket) == 0);
	CHECK(CALL("NtSetInformationThread", (uint64_t)-2, 5 /* ThreadImpersonationToken */,
		   PTR(&no_tok), sizeof(no_tok)) == 0);
	close_token(imp);
	close_token(foreign);
}

/*
 * Which tokens a program can start a child with, without a privilege: its own, those that NtFilterToken made of
 * it, and copies of both. A token for an app container counts like the one it was made of. As CreateProcessAsUser
 * answers on Windows 11 x64.
 */
static void test_kinship(void)
{
	/* What is done to the own token, one after the other: Duplicate, Filter, Low box */
	static const struct { const char *steps; int may_start; } kin[] = {
		{ "", 1 }, { "D", 1 }, { "F", 1 }, { "FD", 1 }, { "FF", 0 }, { "DF", 0 }, { "L", 1 }, { "FL", 1 }, { "FDLD", 1 },
		{ "LF", 0 }, { "FFL", 0 },
	};
	static const uint8_t package[] = { 1, 4, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 1, 0, 0, 2, 1, 0, 0, 3, 1, 0, 0 };

	for (unsigned i = 0; i < sizeof(kin) / sizeof(kin[0]); i++) {
		uint64_t token = open_primary(0xf01ff);

		for (const char *s = kin[i].steps; *s; s++) {
			uint64_t next = 0;
			int32_t status = *s == 'F' ? CALL("NtFilterToken", token, 1, 0, 0, 0, PTR(&next)) :
					 *s == 'D' ? CALL("NtDuplicateToken", token, 0xf01ff, 0, 0, 1, PTR(&next)) :
						     CALL("NtCreateLowBoxToken", PTR(&next), token, 0xf01ff, 0, PTR(package), 0, 0, 0, 0);

			CHECK(status == 0 && next);
			close_token(token);
			token = next;
		}
		if (kin[i].may_start)
			CHECK(close(prepare(token, 0)) == 0);
		else
			operation(GB_HANDLE_OP_PREPARE_CHILD, token, 0, PRIVILEGE_MISSING);
		close_token(token);
	}
}

/* The kernel writes into the PEB what kind of program it is, also when that changes later. */
#define PEB_KIND          3
#define PEB_APP_CONTAINER 0x20U
#define PEB_CROSS_FLAGS   0x50
#define PEB_IN_JOB        1U

static void test_kind(int in_container)
{
	static const uint8_t package[] = { 1, 4, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 1, 0, 0, 2, 1, 0, 0, 3, 1, 0, 0 };
	uint64_t token = open_primary(0xf01ff), app = 0;
	int ticket, status;
	pid_t pid;

	if (in_container)
		CHECK(CALL("NtCreateLowBoxToken", PTR(&app), token, 0xf01ff, 0, PTR(package), 0, 0, 0, 0) == 0);
	ticket = prepare(in_container ? app : token, 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		uint64_t job = 0;

		alarm(10);
		close(fd);
		fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(fd >= 0);
		operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, 0);
		peb[PEB_KIND] = 4; /* the loader's own bit stays */
		register_image();
		CHECK(peb[PEB_KIND] == (in_container ? 4U | PEB_APP_CONTAINER : 4U));
		CHECK(!(peb[PEB_CROSS_FLAGS] & PEB_IN_JOB));
		CHECK(CALL("NtCreateJobObject", PTR(&job), 0x1f003f, 0) == 0);
		CHECK(CALL("NtAssignProcessToJobObject", job, (uint64_t)-1) == 0);
		CHECK(peb[PEB_CROSS_FLAGS] & PEB_IN_JOB);
		_exit(0);
	}
	close(ticket);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	if (app)
		close_token(app);
	close_token(token);
}

static int32_t open_by_id(const char *name, pid_t pid, pid_t tid, uint32_t access, uint64_t *handle)
{
	uint64_t oa[6] = { sizeof(oa) }, id[2] = { (uint64_t)pid * ID_UNIT, (uint64_t)tid * ID_UNIT };

	*handle = 0;
	return CALL(name, PTR(handle), access, PTR(oa), PTR(id));
}

static void check_open(const char *name, pid_t pid, pid_t tid, uint32_t access, int32_t expected)
{
	uint64_t handle;
	const int32_t status = open_by_id(name, pid, tid, access, &handle);

	if (status != expected) {
		fprintf(stderr, "%s access=%#x status=%#x expected=%#x\n", name, access,
			(unsigned)status, (unsigned)expected);
		exit(1);
	}
	if (handle)
		operation(GB_HANDLE_OP_CLOSE, handle, 0, 0);
}

/* Whether a walk over all processes with this access gets to `pid`. */
static int walk_finds(pid_t pid, uint32_t access)
{
	uint64_t handle = 0, next, basic[6];
	int found = 0;

	while (!CALL("NtGetNextProcess", handle, access, 0, 0, PTR(&next))) {
		if (handle)
			operation(GB_HANDLE_OP_CLOSE, handle, 0, 0);
		handle = next;
		/* A handle without a query right cannot tell its id. */
		if (!CALL("NtQueryInformationProcess", handle, 0, PTR(basic), sizeof(basic), 0) &&
		    basic[4] == (uint64_t)pid * ID_UNIT)
			found = 1;
	}
	if (handle)
		operation(GB_HANDLE_OP_CLOSE, handle, 0, 0);
	return found;
}

/* The last two parts of the token's trust level S-1-19-<type>-<level>, 0 without one */
#define TOKEN_TRUST_LEVEL   41U
#define TRUST_WINDOWS_LIGHT (512ULL << 32 | 4096U)
static uint64_t trust_level(void)
{
	struct { uint64_t sid; uint8_t raw[64]; } info = { 0 };
	const uint8_t *sid;
	uint32_t need = 0;

	CHECK(!CALL("NtQueryInformationToken", (uint64_t)-4, TOKEN_TRUST_LEVEL, PTR(&info), sizeof(info), PTR(&need)));
	sid = (const uint8_t *)(uintptr_t)info.sid;
	if (!sid)
		return 0;
	CHECK(sid[0] == 1 && sid[1] == 2 && sid[7] == 19);
	return (uint64_t)*(const uint32_t *)(sid + 8) << 32 | *(const uint32_t *)(sid + 12);
}

static void protected_child(int ticket, int socket, pid_t parent)
{
	struct gb_handle_op op;
	uint64_t creator, copy = 0;
	uint8_t level = 0;

	alarm(10);
	CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent);
	close(fd);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	op = operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, 0);
	CHECK(op.access == WINDOWS_LIGHT);
	register_image();
	CHECK(!CALL("NtQueryInformationProcess", CURRENT_PROCESS, PROTECTION_INFO, PTR(&level),
		    sizeof(level), 0) && level == WINDOWS_LIGHT);
	check_open("NtOpenProcess", getpid(), 0, PROCESS_ALL, 0);
	CHECK(trust_level() == TRUST_WINDOWS_LIGHT);
	CHECK(send(socket, &copy, sizeof(copy), MSG_NOSIGNAL) == sizeof(copy)); /* the creator may finish it now */
	CHECK(recv(socket, &copy, sizeof(copy), 0) == sizeof(copy));

	/* It cannot be opened by passing on its own handle either. */
	CHECK(!open_by_id("NtOpenProcess", parent, 0, PROCESS_DUP, &creator));
	CHECK(CALL("NtDuplicateObject", CURRENT_PROCESS, CURRENT_PROCESS, creator, PTR(&copy), 0, 0,
		   SAME_ACCESS) == ACCESS_DENIED);
	CHECK(!CALL("NtDuplicateObject", CURRENT_PROCESS, CURRENT_PROCESS, creator, PTR(&copy),
		    PROCESS_LIMITED, 0, 0));
	CHECK(send(socket, &copy, sizeof(copy), MSG_NOSIGNAL) == sizeof(copy));
	CHECK(recv(socket, &copy, sizeof(copy), 0) == 0);
	_exit(0);
}

static uint32_t rights_of(uint64_t handle)
{
	uint32_t basic[14] = { 0 };

	CHECK(!CALL("NtQueryObject", handle, 0, PTR(basic), sizeof(basic), 0));
	return basic[1];
}

static int32_t finish_child(pid_t pid, uint32_t process, uint32_t thread, struct gb_child_handles *handles)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_FINISH_CHILD, .target_pid = (uint32_t)pid, .handle = PTR(handles) };

	*handles = (struct gb_child_handles){ .process_access = process, .thread_access = thread };
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op));
	return op.nt_status;
}

/*
 * The loader completes the child, so until then the child is open to it. The handles that the program gets have the
 * rights that Windows 11 gives the creator of sppsvc.exe: all that the protection leaves if it asks for as many as
 * possible, else exactly those it asks for or none.
 */
static void test_creator_rights(pid_t pid)
{
	static const struct { uint32_t process, thread; } refused[] = {
		{ 0x1fffff, 0x1fffff }, { 0x1010, 0x808 }, { 0x10000000, 0x10000000 }, { 0x10, 0x8 },
		{ 0x80000000, 0x80000000 }, { 0x101000, 0x808 }, { 0x1010, 0x100800 },
	};
	struct gb_child_handles handles;

	check_open("NtOpenProcess", pid, 0, PROCESS_ALL, 0);
	check_open("NtOpenThread", pid, pid, THREAD_CONTEXT, 0);
	for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
		CHECK(finish_child(pid, refused[i].process, refused[i].thread, &handles) == ACCESS_DENIED);
	CHECK(!finish_child(pid, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, &handles));
	CHECK(rights_of(handles.process) == 0x103901 && rights_of(handles.thread) == 0x101c03);
	operation(GB_HANDLE_OP_CLOSE, handles.process, 0, 0);
	operation(GB_HANDLE_OP_CLOSE, handles.thread, 0, 0);
	CHECK(finish_child(pid, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, &handles) == ACCESS_DENIED);
}

/* The generic rights to processes and threads, and those that come with others */
static void test_rights(void)
{
	static const struct { uint32_t asked, process, thread; } known[] = {
		{ 0x02, 0x02, 0x1002 }, { 0x20, 0x20, 0x420 }, { 0x40, 0x40, 0x840 }, { 0x200, 0x2200, 0x200 },
		{ 0x400, 0x1400, 0x400 }, { 0x28, 0x1028, 0x428 }, { 0x02000000, 0x1fffff, 0x1fffff }, { 0x10000000, 0x1fffff, 0x1fffff },
		{ 0x20000000, 0x121001, 0x121800 }, { 0x40000000, 0x23bea, 0x21437 }, { 0x80000000, 0x21410, 0x20848 },
	};
	uint64_t handle;

	for (unsigned i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
		CHECK(!open_by_id("NtOpenProcess", getpid(), 0, known[i].asked, &handle));
		CHECK(rights_of(handle) == known[i].process);
		operation(GB_HANDLE_OP_CLOSE, handle, 0, 0);
		CHECK(!open_by_id("NtOpenThread", getpid(), getpid(), known[i].asked, &handle));
		CHECK(rights_of(handle) == known[i].thread);
		operation(GB_HANDLE_OP_CLOSE, handle, 0, 0);
	}
	check_open("NtOpenProcess", getpid(), 0, 0, ACCESS_DENIED);
	check_open("NtOpenThread", getpid(), getpid(), 0, ACCESS_DENIED);
	check_open("NtOpenProcess", getpid(), 0, 0x200000, ACCESS_DENIED);
}

/* A protected process answers questions, but nobody below it gets at its memory or threads. */
static void test_protection(void)
{
	CHECK(trust_level() == 0);
	static const uint32_t bad[] = { 0x01, 0x03, 0x50, 0x59, 0x91 };
	struct gb_handle_op op = { .op = GB_HANDLE_OP_PREPARE_CHILD };
	const pid_t parent = getpid();
	uint64_t copy;
	int pair[2], status;
	pid_t pid;

	for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		op.access = bad[i];
		CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && op.nt_status == BAD_PARAMETER);
	}
	op.access = WINDOWS_LIGHT;
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status);
	CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(pair[0]);
		protected_child((int)op.handle, pair[1], parent);
	}
	close(pair[1]);
	close((int)op.handle);
	CHECK(recv(pair[0], &copy, sizeof(copy), 0) == sizeof(copy));
	test_creator_rights(pid);
	CHECK(send(pair[0], &copy, sizeof(copy), MSG_NOSIGNAL) == sizeof(copy));
	CHECK(recv(pair[0], &copy, sizeof(copy), 0) == sizeof(copy));
	operation(GB_HANDLE_OP_CLOSE, copy, 0, 0);

	check_open("NtOpenProcess", pid, 0, PROCESS_LIMITED, 0);
	check_open("NtOpenProcess", pid, 0, PROCESS_END, 0);
	check_open("NtOpenProcess", pid, 0, PROCESS_READ, ACCESS_DENIED);
	check_open("NtOpenProcess", pid, 0, PROCESS_DUP | PROCESS_LIMITED, ACCESS_DENIED);
	check_open("NtOpenProcess", pid, 0, PROCESS_ALL, ACCESS_DENIED);
	check_open("NtOpenThread", pid, pid, THREAD_LIMITED, 0);
	check_open("NtOpenThread", pid, pid, THREAD_CONTEXT, ACCESS_DENIED);
	CHECK(walk_finds(pid, PROCESS_LIMITED));
	CHECK(!walk_finds(pid, PROCESS_LIMITED | PROCESS_READ));
	CHECK(walk_finds(parent, PROCESS_LIMITED | PROCESS_READ));

	close(pair[0]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
}

/*
 * A creator may name another process as the parent. What the child has then, was measured on Windows 11: number, handles,
 * priority and error mode are those of that process. csrss still wants to hear who the creator was.
 */
static void other_parent(int socket)
{
	uint64_t oa[6] = { sizeof(oa), 0, 0, 2, 0, 0 }, event = 0, filler;
	const uint8_t below_normal[2] = { 0, CLASS_BELOW_NORMAL };
	const uint32_t errors = 0; /* the message for hard errors stays away */

	alarm(10);
	close(fd);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	register_image();
	CHECK(CALL("NtSetInformationProcess", CURRENT_PROCESS, 18, PTR(below_normal), sizeof(below_normal)) == 0);
	CHECK(CALL("NtSetInformationProcess", CURRENT_PROCESS, 12, PTR(&errors), sizeof(errors)) == 0);
	for (int i = 0; i < 20; i++) /* a number that the creator does not have */
		CHECK(CALL("NtCreateEvent", PTR(&filler), 1, 0, 0, 0) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&event), 1, PTR(oa), 0, 1) == 0);
	CHECK(send(socket, &event, sizeof(event), 0) == sizeof(event));
	CHECK(recv(socket, &event, sizeof(event), 0) == 0);
	_exit(0);
}

static void child_of_another(int ticket, pid_t creator, pid_t parent, uint64_t event)
{
	uint64_t basic[6] = { 0 }, owner = 0;
	uint32_t errors = 1;
	uint8_t class[2] = { 0 };
	int32_t info[2] = { 0 };

	alarm(10);
	close(fd);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, 0);
	register_image();
	CHECK(CALL("NtQueryInformationProcess", CURRENT_PROCESS, 0, PTR(basic), sizeof(basic), 0) == 0);
	CHECK(basic[5] == (uint64_t)parent * ID_UNIT);
	CHECK(CALL("NtQueryInformationProcess", CURRENT_PROCESS, 49, PTR(&owner), sizeof(owner), 0) == 0);
	CHECK(owner == (uint64_t)creator * ID_UNIT);
	CHECK(CALL("NtQueryEvent", event, 0, PTR(info), sizeof(info), 0) == 0 && info[1] == 1);
	CHECK(CALL("NtQueryInformationProcess", CURRENT_PROCESS, 18, PTR(class), sizeof(class), 0) == 0);
	CHECK(class[1] == CLASS_BELOW_NORMAL);
	CHECK(CALL("NtQueryInformationProcess", CURRENT_PROCESS, 12, PTR(&errors), sizeof(errors), 0) == 0 && !errors);
	_exit(0);
}

static void test_other_parent(void)
{
	struct gb_child_inheritance request = { 0 };
	struct gb_handle_op op = { .op = GB_HANDLE_OP_PREPARE_INHERIT, .handle = PTR(&request) };
	uint64_t event = 0, all = 0, limited = 0;
	const pid_t creator = getpid();
	int pair[2], status;
	pid_t parent, child;

	CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	parent = fork();
	CHECK(parent >= 0);
	if (!parent) {
		close(pair[0]);
		other_parent(pair[1]);
	}
	close(pair[1]);
	CHECK(recv(pair[0], &event, sizeof(event), 0) == sizeof(event));
	CHECK(open_by_id("NtOpenProcess", parent, 0, PROCESS_LIMITED, &limited) == 0);
	CHECK(open_by_id("NtOpenProcess", parent, 0, PROCESS_ALL, &all) == 0);
	op.parent = limited;
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && op.nt_status == ACCESS_DENIED);
	op.parent = all;
	op.handle = PTR(&request);
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && !op.nt_status);
	child = fork();
	CHECK(child >= 0);
	if (!child)
		child_of_another((int)op.handle, creator, parent, event);
	close((int)op.handle);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	close(pair[0]);
	CHECK(waitpid(parent, &status, 0) == parent && WIFEXITED(status) && !WEXITSTATUS(status));
	op.handle = PTR(&request);
	CHECK(!ioctl(fd, GLASSBONE_IOC_HANDLE, &op) && op.nt_status == PROCESS_ENDS);
	operation(GB_HANDLE_OP_CLOSE, limited, 0, 0);
	operation(GB_HANDLE_OP_CLOSE, all, 0, 0);
}

int main(void)
{
	uint64_t token, first_id, parent_id, zero_id, one_id;
	int ticket, replay;

	alarm(15);
	CHECK(atexit(cleanup) == 0);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	operation(GB_HANDLE_OP_PREPARE_CHILD, 0, 0, ACCESS_DENIED);
	register_image();
	token = make_token(1, AUTH_FIRST, 23); /* SeChangeNotifyPrivilege only */
	become(token);
	first_id = check_identity(0, AUTH_FIRST);
	operation(GB_HANDLE_OP_PREPARE_CHILD, 0, CREATE_SESSION, PRIVILEGE_MISSING);
	operation(GB_HANDLE_OP_ADOPT_CHILD, fd, 0, INVALID_HANDLE);
	operation(GB_HANDLE_OP_PREPARE_CHILD, (uint64_t)-4, 0, INVALID_HANDLE);
	token = open_primary(8);
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, 0, ACCESS_DENIED);
	close_token(token);
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, 0, INVALID_HANDLE);
	token = make_token(2, AUTH_FIRST, 23);
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, 0, BAD_TOKEN_TYPE);
	close_token(token);

	/* A successful preparation snapshots the source even if the parent
	 * changes primary tokens before the child exists. */
	token = open_primary(0x0b);
	ticket = prepare(token, 0);
	close_token(token);
	token = make_token(1, AUTH_PARENT, 10); /* SeLoadDriverPrivilege */
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, 0, PRIVILEGE_MISSING);
	become(token);
	parent_id = check_identity(0, AUTH_PARENT);
	launch(ticket, 0, AUTH_FIRST, first_id, NULL, 0);
	CHECK(reap_last());

	test_snapshot(parent_id);

	/* Failed preparations must release their reserved session. */
	operation(GB_HANDLE_OP_PREPARE_CHILD, (uint64_t)-4, CREATE_SESSION, INVALID_HANDLE);
	ticket = prepare(0, CREATE_SESSION);
	operation(GB_HANDLE_OP_ADOPT_CHILD, ticket, 0, ACCESS_DENIED);
	zero_id = launch(ticket, 0, AUTH_PARENT, parent_id, &replay, 0);
	launch(replay, REPLAY_DENIED, 0, 0, NULL, 0);
	CHECK(reap_last());
	/* Session 0 is occupied. Moving an explicit token into session 1 needs
	 * TOKEN_ADJUST_SESSIONID and SeTcbPrivilege in addition to load-driver. */
	token = open_primary(0x0b);
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, CREATE_SESSION, ACCESS_DENIED);
	close_token(token);
	token = open_primary(0x10b);
	operation(GB_HANDLE_OP_PREPARE_CHILD, token, CREATE_SESSION, PRIVILEGE_MISSING);
	close_token(token);
	one_id = launch(prepare(0, CREATE_SESSION), 1, AUTH_PARENT, parent_id, NULL, 1);
	CHECK(one_id != zero_id && check_identity(0, AUTH_PARENT) == parent_id);
	CHECK(reap_last());
	CHECK(reap_last());
	test_rights();
	test_protection();
	test_other_parent();
	test_kinship();
	test_kind(0);
	test_kind(1);
	test_child_and_impersonation_tokens();
	close(fd);
	puts("ps_child: PASS (inherited slot reuse, token checks, single use, concurrent sessions 0/1, descendant, protection, another parent)");
	return 0;
}
