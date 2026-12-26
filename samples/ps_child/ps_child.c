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

static int fd;
static uint64_t snapshot_event, unselected_event;

static void check_snapshot(void);


static void register_image(void)
{
	static uint8_t peb[4096], image[4096];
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

	/* This is still the parent's signaled event and its query-only grant,
	 * even though the creator has already reused the numeric slot.
	 */
	CHECK(CALL("NtQueryEvent", snapshot_event, 0, PTR(info), sizeof(info), 0) == 0);
	CHECK(info[0] == 0 && info[1] == 1);
	CHECK(CALL("NtResetEvent", snapshot_event, 0) == ACCESS_DENIED);
	CHECK(CALL("NtQueryEvent", unselected_event, 0, PTR(info), sizeof(info), 0) == INVALID_HANDLE);
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, 0);
}

static void test_snapshot(uint64_t parent_id)
{
	/* NT x64 OBJECT_ATTRIBUTES with OBJ_INHERIT. */
	uint64_t oa[6] = { sizeof(oa), 0, 0, 2, 0, 0 };
	uint64_t private = 0, selection[2];
	struct gb_child_inheritance request = { .handles = PTR(selection), .count = 2 };
	struct gb_handle_op op;
	int ticket;

	CHECK(CALL("NtCreateEvent", PTR(&snapshot_event), 1, PTR(oa), 0, 1) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&unselected_event), 1, PTR(oa), 0, 0) == 0);
	CHECK(CALL("NtCreateEvent", PTR(&private), 1, 0, 0, 0) == 0);
	selection[0] = snapshot_event;
	selection[1] = private;
	operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), CREATE_SESSION, INVALID_HANDLE);
	request.count = 1;
	request.reserved = 1;
	operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), 0, (int32_t)0xc000000d);
	request.reserved = 0;

	/* Closing an unused ticket must cancel all pending reservations. */
	op = operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), CREATE_SESSION, 0);
	CHECK(op.handle <= INT_MAX && close((int)op.handle) == 0);
	op = operation(GB_HANDLE_OP_PREPARE_INHERIT, PTR(&request), 0, 0);
	CHECK(op.handle <= INT_MAX);
	ticket = (int)op.handle;
	CHECK((fcntl(ticket, F_GETFD) & FD_CLOEXEC) != 0);
	selection[0] = unselected_event;
	operation(GB_HANDLE_OP_CLOSE, snapshot_event, 0, 0);
	op = operation(GB_HANDLE_OP_RESERVE, snapshot_event, 0, 0);
	CHECK(op.handle == snapshot_event);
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
	operation(GB_HANDLE_OP_SET_PROCESS_TOKEN, priv_tok, 0, 0);
	close_token(priv_tok);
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
	operation(GB_HANDLE_OP_SET_PROCESS_TOKEN, token, 0, 0);
	close_token(token);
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
	operation(GB_HANDLE_OP_SET_PROCESS_TOKEN, token, 0, 0);
	close_token(token);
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
	test_child_and_impersonation_tokens();
	close(fd);
	puts("ps_child: PASS (inherited slot reuse, token checks, single use, concurrent sessions 0/1, descendant)");
	return 0;
}
