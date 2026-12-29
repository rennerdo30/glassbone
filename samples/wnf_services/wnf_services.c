// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K6a WNF subsystem of glassbone.ko:
 *   - NtCreateWnfStateName / NtDeleteWnfStateName
 *   - NtUpdateWnfStateData / NtQueryWnfStateData (with ChangeStamp & CAS check)
 *   - Cross-process access checks, immutable descriptors and creator exit
 *   - NtDeleteWnfStateData (clears payload & stamp without notifying)
 *   - NtQueryWnfStateNameInformation (Exist, SubscribersPresent, Quiescent)
 *   - NtSetWnfProcessNotificationEvent + NtSubscribeWnfStateChange +
 *     NtGetCompleteWnfStateSubscription + NtUnsubscribeWnfStateChange
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o wnf_services wnf_services.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS          0
#define STATUS_WAIT_0           0
#define STATUS_TIMEOUT          ((int32_t)0x00000102)
#define STATUS_NO_MORE_ENTRIES  ((int32_t)0x8000001A)
#define STATUS_UNSUCCESSFUL     ((int32_t)0xC0000001)
#define STATUS_BUFFER_TOO_SMALL ((int32_t)0xC0000023)
#define INVALID_PARAMETER       ((int32_t)0xc000000d)
#define BAD_IMPERSONATION_LEVEL ((int32_t)0xc00000a5)
#define ACCESS_DENIED           ((int32_t)0xc0000022)
#define NAME_NOT_FOUND          ((int32_t)0xc0000034)
#define PTR(x)                  ((uint64_t)(uintptr_t)(x))

/* A self-relative descriptor for this disposable, public test payload.
 * The only ACE grants Everyone query, update and DELETE on this state. */
struct test_sd {
	uint8_t revision, pad;
	uint16_t flags;
	uint32_t owner, group, sacl, dacl;
	uint8_t acl_revision, acl_pad;
	uint16_t acl_size, count, acl_pad2;
	uint8_t kind, ace_flags;
	uint16_t ace_size;
	uint32_t rights;
	uint8_t sid[12];
};
_Static_assert(sizeof(struct test_sd) == 48, "self-relative descriptor with one ACE");
static const struct test_sd test_access = {
	.revision = 1, .flags = 0x8004, .dacl = 20,
	.acl_revision = 2, .acl_size = 28, .count = 1, .ace_size = 20,
	.rights = 0x10003, .sid = { 1, 1, 0, 0, 0, 0, 0, 1 }
};

struct wnf_delivery_desc {
	uint64_t subscription_id;
	uint64_t state_name;
	uint32_t change_stamp;
	uint32_t state_data_size;
	uint32_t event_mask;
	uint8_t  type_id[16];
	uint32_t state_data_offset;
};

static int g_fd = -1;
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		g_fail++; \
	} \
} while (0)

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t svc_call7(int32_t id, uint64_t a0, uint64_t a1, uint64_t a2,
			 uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	req.args[0] = a0;
	req.args[1] = a1;
	req.args[2] = a2;
	req.args[3] = a3;
	req.args[4] = a4;
	req.args[5] = a5;
	req.args[6] = a6;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op;

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static void check_security(int32_t create, int32_t query, int32_t update, int32_t clear,
			   int32_t remove, int32_t sub)
{
	struct test_sd sd = test_access;
	uint64_t name = 0, id = 0;
	uint32_t value = 0x54534554, stamp = 99, cap = 4;
	uint8_t type[16] = { 1 }, wrong[16] = { 2 };
	uint64_t missing = 0x41c64e6da3bc0074ULL ^ 0xfffffffffffff801ULL;

	CHECK(svc_call7(query, PTR(&missing), PTR(type), 0, PTR(&stamp), 0, PTR(&cap), 0)
	      == NAME_NOT_FOUND, "Missing well-known backing is distinct from a type mismatch");
	CHECK(svc_call7(update, PTR(&missing), PTR(&value), 4, 0, 0, 0, 0) == NAME_NOT_FOUND,
	      "An arbitrary caller cannot provision a well-known name by publishing");
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, 0) == INVALID_PARAMETER && !name,
	      "Creation requires a descriptor");
	CHECK(svc_call7(create, PTR(&name), 3, 3, 0, 0, 4, PTR(&sd)) == INVALID_PARAMETER,
	      "Temporary process-scoped user creation is invalid");
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4097, PTR(&sd)) == INVALID_PARAMETER,
	      "State capacity is capped at 4096");
	CHECK(svc_call7(create, PTR(&name), 2, 0, 0, 0, 4, PTR(&sd)) == (int32_t)0xc0000061,
	      "Default caller lacks SeCreatePermanentPrivilege");
	sd.ace_size = 24;
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&sd)) == (int32_t)0xc0000077,
	      "ACE extending past the captured ACL is invalid");
	/* Lists Windows 11 accepts: room behind the entries, spare bytes in one, revision 3 */
	{
		struct {
			struct test_sd base;
			uint8_t spare[8];
		} roomy = { .base = test_access };
		int i;

		for (i = 0; i < 4; i++) {
			roomy.base = test_access;
			if (i == 0)
				roomy.base.acl_size += 8;
			else if (i == 1)
				roomy.base.acl_size += 1; /* not a multiple of four */
			else if (i == 2)
				roomy.base.acl_size += 4, roomy.base.ace_size += 4;
			else
				roomy.base.acl_revision = 3;
			name = 0;
			CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&roomy)) == 0 && name,
			      "An access list Windows accepts is accepted");
			CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) == 0,
			      "and grants what its entry says");
			svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0);
		}
	}
	/* Audit entries and unknown ones are accepted, but they must not grant anything */
	{
		static const uint8_t kinds[2] = { 2, 0x40 };
		int i;

		for (i = 0; i < 2; i++) {
			sd = test_access;
			sd.kind = kinds[i];
			name = 0;
			CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&sd)) == 0 && name,
			      "An entry that is neither allow nor deny is accepted");
			CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) ==
			      (int32_t)0xc0000022, "but grants nothing");
		}
	}
	name = 0;
	sd = test_access;
	sd.kind = 5;
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&sd)) == (int32_t)0xc00000bb,
	      "Unsupported object ACE type is still rejected");
	/* Malformed 0x09 conditional ACE (missing "artx" header) -> STATUS_INVALID_ACL */
	{
		struct {
			struct test_sd base;
			uint8_t bad[4];
		} bad_cb = { .base = test_access, .bad = { 'B', 'A', 'D', '!' } };

		bad_cb.base.kind = 9;
		bad_cb.base.ace_size += 4;
		bad_cb.base.acl_size += 4;
		CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&bad_cb)) == (int32_t)0xc0000077 && !name,
		      "Malformed conditional ACE payload is rejected as INVALID_ACL");
	}
	/* Mixed 0x00 (DELETE) + 0x09 (false condition for QUERY|UPDATE):
	 * conditional access is evaluated, never treated as an unconditional grant. */
	{
		struct {
			struct test_sd first;
			uint8_t ace_hdr[8];
			uint8_t sid[12];
			uint8_t cond[24];
		} cond_sd = { .first = test_access };
		/* artx + SID(S-1-5-9999, 12B) + Member_of(0x89) = 4+1+4+12+1 = 22 -> 24B */
		static const uint8_t false_cond[24] = {
			'a', 'r', 't', 'x', 0x51, 12, 0, 0, 0,
			1, 1, 0, 0, 0, 0, 0, 5, 0x0f, 0x27, 0, 0,
			0x89, 0x00, 0x00
		};

		cond_sd.first.rights = 0x10000; /* DELETE only via unconditional ACE */
		cond_sd.first.count = 2;
		cond_sd.first.acl_size += (uint16_t)(8 + 12 + sizeof(false_cond));
		cond_sd.ace_hdr[0] = 9; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
		*(uint16_t *)(cond_sd.ace_hdr + 2) = (uint16_t)(8 + 12 + sizeof(false_cond));
		*(uint32_t *)(cond_sd.ace_hdr + 4) = 0x00003; /* QUERY | UPDATE */
		memcpy(cond_sd.sid, test_access.sid, sizeof(cond_sd.sid));
		memcpy(cond_sd.cond, false_cond, sizeof(false_cond));
		CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&cond_sd)) && name,
		      "Create state name with mixed 0x00 + 0x09 conditional DACL");
		CHECK(svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), 0, PTR(&cap), 0) == ACCESS_DENIED,
		      "Conditional access is never treated as an unconditional grant");
		CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
		      "Delete conditional-ACL state name");
		name = 0;
	}
	sd = test_access;
	sd.sid[1] = 15;
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&sd)) == (int32_t)0xc0000077,
	      "An ACE cannot contain a truncated SID");
	{
		struct {
			struct test_sd first;
			uint8_t second[20];
		} both = { .first = test_access };
		struct {
			uint8_t revision, pad;
			uint16_t flags;
			uint32_t align;
			uint64_t owner, group, sacl, dacl;
		} absolute = { .revision = 1, .flags = 4, .dacl = PTR(&both.first.acl_revision) };

		memcpy(both.second, (const uint8_t *)&test_access + 28, sizeof(both.second));
		both.first.acl_size += sizeof(both.second);
		both.first.count = 2;
		both.first.kind = 1;
		both.first.rights = 2;
		CHECK(!svc_call7(create, PTR(&name), 3, 1, 0, 0, 4, PTR(&absolute)),
		      "An absolute descriptor can specify a deny ACE before an allow ACE");
		CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) == ACCESS_DENIED,
		      "A later allow does not override the explicit deny");
		CHECK(!svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), 0, PTR(&cap), 0) &&
		      !stamp && !cap, "Other explicit rights remain usable");
		CHECK(svc_call7(query, PTR(&name), 0, 1, PTR(&stamp), 0, PTR(&cap), 0)
		      == (int32_t)0xc0000005, "Explicit session selector is a pointer");
		CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0), "Release session name");
	}
	sd = test_access;
	sd.rights = 0x10001;
	CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&sd)), "Create read-only name");
	sd.rights = 0x10003;
	CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) == ACCESS_DENIED,
	      "Mutating the user's ACL does not alter the captured grant");
	CHECK(svc_call7(clear, PTR(&name), 0, 0, 0, 0, 0, 0) == ACCESS_DENIED,
	      "Read access cannot delete state data");
	CHECK(!svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), 0, PTR(&cap), 0) && !stamp && !cap,
	      "Read-only name still has no state");
	CHECK(!svc_call7(query, PTR(&name), PTR(type), 0, PTR(&stamp), 0, PTR(&cap), 0) &&
	      !stamp && !cap, "An optional query TypeId cannot conflict with an untyped name");
	CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0), "DELETE is separate from update");
	CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) == NAME_NOT_FOUND,
	      "A deleted name cannot be recreated by update");
	sd.rights = 0x10002;
	CHECK(!svc_call7(create, PTR(&name), 3, 2, 0, PTR(type), 4, PTR(&sd)),
	      "Create typed user-scoped write-only name");
	CHECK(svc_call7(update, PTR(&name), PTR(type), 5, PTR(type), 0, 0, 0) == (int32_t)0x80000005,
	      "A publisher cannot exceed the per-name maximum");
	CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, PTR(wrong), 0, 0, 0) == (int32_t)0xc0000024,
	      "A mismatched type is rejected");
	CHECK(!svc_call7(update, PTR(&name), PTR(&value), 4, PTR(type), 0, 0, 0),
	      "The matching type accepts an exact-fit update");
	stamp = 0xabcdef;
	cap = 4;
	CHECK(svc_call7(query, PTR(&name), PTR(type), 0, PTR(&stamp), PTR(&value), PTR(&cap), 0)
	      == ACCESS_DENIED && stamp == 0xabcdef && cap == 4, "No data or metadata on denied query");
	CHECK(svc_call7(sub, PTR(&name), 0, 1, PTR(&id), 0, 0, 0) == ACCESS_DENIED && !id,
	      "Write-only access cannot subscribe to the payload");
	CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0), "Delete typed name");
}

/* A thread that acts for a client which only identified itself. As measured on Windows 11 the states
 * answer "bad level", never "access denied": the system event broker depends on the difference.
 */
static void check_level(int32_t create, int32_t query, int32_t update, int32_t remove)
{
	static const struct {
		uint32_t level;
		int32_t expected;
	} cases[] = { { 0, BAD_IMPERSONATION_LEVEL }, { 1, BAD_IMPERSONATION_LEVEL }, { 2, 0 }, { 3, 0 } };
	int32_t duplicate = svc_lookup("NtDuplicateToken"), set = svc_lookup("NtSetInformationThread");
	int32_t open = svc_lookup("NtOpenProcessToken");
	uint64_t name = 0, own = 0, none = 0;
	uint32_t value = 1, stamp, cap, i;

	CHECK(!svc_call7(create, PTR(&name), 3, 4, 0, 0, 4, PTR(&test_access)) &&
	      !svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) &&
	      !svc_call7(open, UINT64_MAX, 0x0a /* duplicate, query */, PTR(&own), 0, 0, 0, 0),
	      "Create a state and open the own token");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		/* SECURITY_QUALITY_OF_SERVICE in OBJECT_ATTRIBUTES */
		struct { uint32_t size, level; uint8_t tracking, effective, pad[2]; } quality = {
			.size = 12, .level = cases[i].level };
		uint64_t attributes[6] = { sizeof(attributes), 0, 0, 0, 0, PTR(&quality) };
		uint64_t token = 0;
		int32_t queried, updated;

		CHECK(!svc_call7(duplicate, own, 0x0c /* query, impersonate */, PTR(attributes), 0,
				 2 /* impersonation */, PTR(&token), 0) &&
		      !svc_call7(set, (uint64_t)-2, 5, PTR(&token), sizeof(token), 0, 0, 0),
		      "Impersonate at a chosen level");
		cap = sizeof(value);
		queried = svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), PTR(&value), PTR(&cap), 0);
		updated = svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0);
		svc_call7(set, (uint64_t)-2, 5, PTR(&none), sizeof(none), 0, 0, 0);
		CHECK(queried == cases[i].expected, "Query at each impersonation level");
		CHECK(updated == cases[i].expected, "Update at each impersonation level");
		close_handle(token);
	}
	close_handle(own);
	svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0);
}

static void check_explicit_scope(int32_t create, int32_t query, int32_t update,
				 int32_t clear, int32_t remove, int32_t info)
{
	uint64_t name = 0;
	uint32_t sess_other = 42, val_local = 0x11223344U, val_other = 0x55667788U;
	uint32_t got = 0, stamp = 0, sz = sizeof(got), subs = 99;
	static const uint8_t sid_sys[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
	static const uint8_t sid_ls[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0 };
	static const uint8_t sid_bad[12] = { 99, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };

	/* 1. Cross-session ExplicitScope isolation */
	CHECK(!svc_call7(create, PTR(&name), 3, 1 /* Session */, 0, 0, 16, PTR(&test_access)) && name,
	      "Create session-scoped name for cross-session ExplicitScope test");
	CHECK(!svc_call7(update, PTR(&name), PTR(&val_local), sizeof(val_local), 0, 0, 0, 0),
	      "Update default session scope");
	CHECK(!svc_call7(update, PTR(&name), PTR(&val_other), sizeof(val_other), 0, PTR(&sess_other), 0, 0),
	      "Update explicit remote session (42) scope");
	got = 0; stamp = 0; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      stamp == 1 && sz == sizeof(got) && got == val_local,
	      "Default session scope retains its own payload");
	got = 0; stamp = 0; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, PTR(&sess_other), PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      stamp == 1 && sz == sizeof(got) && got == val_other,
	      "Explicit remote session (42) returns its own payload");
	CHECK(!svc_call7(info, PTR(&name), 1, PTR(&sess_other), PTR(&subs), sizeof(subs), 0, 0) &&
	      subs == 0, "NtQueryWnfStateNameInformation accepts cross-session ExplicitScope");
	CHECK(!svc_call7(clear, PTR(&name), PTR(&sess_other), 0, 0, 0, 0, 0),
	      "NtDeleteWnfStateData clears only explicit remote session");
	got = 0; stamp = 99; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, PTR(&sess_other), PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      stamp == 0 && sz == 0, "Cleared remote session is empty");
	got = 0; stamp = 0; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      stamp == 1 && got == val_local, "Default session survived remote session clear");
	CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
	      "Delete session-scoped name cleans up all scope instances");
	CHECK(svc_call7(query, PTR(&name), 0, PTR(&sess_other), PTR(&stamp), PTR(&got), PTR(&sz), 0) == NAME_NOT_FOUND,
	      "Remote session instance is gone after NtDeleteWnfStateName");

	/* 2. Cross-user ExplicitScope isolation */
	name = 0;
	CHECK(!svc_call7(create, PTR(&name), 3, 2 /* User */, 0, 0, 16, PTR(&test_access)) && name,
	      "Create user-scoped name for cross-user ExplicitScope test");
	CHECK(svc_call7(query, PTR(&name), 0, PTR(sid_bad), PTR(&stamp), PTR(&got), PTR(&sz), 0)
	      == (int32_t)0xc0000078, "Invalid explicit user SID is rejected");
	CHECK(!svc_call7(update, PTR(&name), PTR(&val_local), sizeof(val_local), 0, PTR(sid_sys), 0, 0),
	      "Update explicit user SID S-1-5-18");
	CHECK(!svc_call7(update, PTR(&name), PTR(&val_other), sizeof(val_other), 0, PTR(sid_ls), 0, 0),
	      "Update explicit user SID S-1-5-19");
	got = 0; stamp = 0; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, PTR(sid_sys), PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      got == val_local, "Explicit user SID S-1-5-18 returns its own payload");
	got = 0; stamp = 0; sz = sizeof(got);
	CHECK(!svc_call7(query, PTR(&name), 0, PTR(sid_ls), PTR(&stamp), PTR(&got), PTR(&sz), 0) &&
	      got == val_other, "Explicit user SID S-1-5-19 returns its own payload");
	CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
	      "Delete user-scoped name cleans up all user instances");
}

static void check_labels(int32_t create, int32_t query, int32_t update, int32_t remove, int32_t sub)
{
	struct {
		struct test_sd sd;
		struct {
			uint8_t revision, pad;
			uint16_t bytes, count, pad2;
			uint8_t kind, flags;
			uint16_t ace_size;
			uint32_t mask;
			uint8_t sid[8];
			uint32_t level;
		} label;
	} obj = { .sd = test_access, .label = {
		.revision = 2, .bytes = 28, .count = 1, .kind = 0x11, .ace_size = 20, .mask = 3,
		.sid = { 1, 1, 0, 0, 0, 0, 0, 16 }, .level = 0x2000 } };
	uint64_t name = 0, other = 0, id = 0, primary = 0, token = 0, none = 0;
	uint32_t qos[3] = { sizeof(qos), 2 }, stamp = 99, size = 4, value = 7;
	uint64_t oa[6] = { sizeof(oa), 0, 0, 0, 0, PTR(qos) };
	uint8_t low[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10 };
	uint64_t label[2] = { PTR(low), 0x60 };
	int32_t set_thread = svc_lookup("NtSetInformationThread");

	_Static_assert(sizeof(obj) == 76, "SD with one DACL ACE and one mandatory label");
	obj.sd.flags |= 0x10;
	obj.sd.sacl = sizeof(obj.sd);
	/* What Windows 11 takes: only an entry that is cut off is wrong. */
	obj.label.ace_size = 16;
	CHECK(svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&obj)) == (int32_t)0xc0000077 && !name,
	      "A truncated label ACE is invalid");
	obj.label.ace_size = 20;
	obj.label.kind = 2;
	CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&obj)) && !svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
	      "An audit ACE is allowed");
	obj.label.kind = 0x11;
	obj.label.mask = 8;
	CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&obj)) && !svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
	      "Unknown mandatory policy bits are allowed");
	obj.label.mask = 3;
	obj.label.sid[7] = 5;
	CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&obj)) && !svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0),
	      "A label of another authority is allowed");
	obj.label.sid[7] = 16;
	name = 0;
	CHECK(!svc_call7(create, PTR(&name), 3, 0, 0, 0, 4, PTR(&obj)) && name,
	      "Capture a medium integrity label alongside an Everyone DACL");
	CHECK(!svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0),
	      "Initial publication at sufficient integrity");
	/* Lower only a disposable duplicate, leaving the process token intact. */
	CHECK(!svc_call7(svc_lookup("NtOpenProcessToken"), UINT64_MAX, 0x8e, PTR(&primary), 0, 0, 0, 0) &&
	      primary, "Open a token for the restricted caller");
	CHECK(!svc_call7(svc_lookup("NtDuplicateToken"), primary, 0x8c, PTR(oa), 0, 2, PTR(&token), 0) &&
	      token, "Duplicate as an impersonation token");
	CHECK(!svc_call7(svc_lookup("NtSetInformationToken"), token, 25, PTR(label), sizeof(label), 0, 0, 0),
	      "Lower integrity on the disposable duplicate");
	CHECK(!svc_call7(set_thread, UINT64_MAX - 1, 5, PTR(&token), sizeof(token), 0, 0, 0),
	      "Use the low-integrity caller");
	CHECK(svc_call7(create, PTR(&other), 3, 0, 0, 0, 4, PTR(&obj)) == ACCESS_DENIED && !other,
	      "A low-integrity caller cannot assign a higher label");
	obj.label.mask = 0;
	value = 9;
	CHECK(svc_call7(update, PTR(&name), PTR(&value), 4, 0, 0, 0, 0) == ACCESS_DENIED,
	      "Captured no-write-up survives changes to the source descriptor");
	CHECK(svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), PTR(&value), PTR(&size), 0) == ACCESS_DENIED &&
	      stamp == 99 && value == 9, "No-read-up denies the payload and its metadata");
	CHECK(svc_call7(sub, PTR(&name), 0, 1, PTR(&id), 0, 0, 0) == ACCESS_DENIED && !id,
	      "No-read-up also denies a subscription");
	CHECK(svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0) == ACCESS_DENIED,
	      "No-write-up protects deletion even by the creating process");
	CHECK(!svc_call7(set_thread, UINT64_MAX - 1, 5, PTR(&none), sizeof(none), 0, 0, 0),
	      "Restore the original subject");
	close_handle(token);
	close_handle(primary);
	CHECK(!svc_call7(query, PTR(&name), 0, 0, PTR(&stamp), PTR(&value), PTR(&size), 0) &&
	      stamp == 1 && size == 4 && value == 7, "Denied update preserved the original data");
	CHECK(!svc_call7(remove, PTR(&name), 0, 0, 0, 0, 0, 0), "Remove labeled state");
}

/* A restricted caller needs a second grant, to one of its restricting SIDs. Only an allow entry is one. */
static void check_restricted(int32_t create, int32_t update, int32_t remove)
{
	static const struct {
		uint8_t kind;
		int32_t status;
		const char *what;
	} cases[] = {
		{ 0, 0, "An allow entry for the restricting SID lets the restricted caller in" },
		{ 2, ACCESS_DENIED, "An audit entry for the restricting SID grants nothing" },
		{ 0x40, ACCESS_DENIED, "An unknown entry for the restricting SID grants nothing" },
	};
	const uint32_t n = sizeof(cases) / sizeof(cases[0]);
	uint8_t restricted[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 }; /* S-1-5-12 */
	struct {
		uint32_t count, pad;
		uint64_t sid;
		uint32_t attrs, pad2;
	} sids = { .count = 1, .sid = PTR(restricted) };
	struct {
		struct test_sd everyone;
		uint8_t second[20];
	} obj = { .everyone = test_access };
	uint32_t qos[3] = { sizeof(qos), 2 }, value = 7, i;
	uint64_t oa[6] = { sizeof(oa), 0, 0, 0, 0, PTR(qos) };
	uint64_t names[sizeof(cases) / sizeof(cases[0])] = { 0 };
	uint64_t primary = 0, copy = 0, token = 0, none = 0;
	int32_t set_thread = svc_lookup("NtSetInformationThread");

	memcpy(obj.second, (const uint8_t *)&test_access + 28, sizeof(obj.second));
	memcpy(obj.second + 8, restricted, sizeof(restricted));
	obj.everyone.acl_size += sizeof(obj.second);
	obj.everyone.count = 2;
	for (i = 0; i < n; i++) {
		obj.second[0] = cases[i].kind;
		CHECK(!svc_call7(create, PTR(&names[i]), 3, 0, 0, 0, 4, PTR(&obj)) && names[i],
		      "Create a name with an entry for the restricting SID");
	}
	CHECK(!svc_call7(svc_lookup("NtOpenProcessToken"), UINT64_MAX, 0x8e, PTR(&primary), 0, 0, 0, 0) &&
	      primary, "Open a token to restrict");
	CHECK(!svc_call7(svc_lookup("NtDuplicateToken"), primary, 0x8e, PTR(oa), 0, 2, PTR(&copy), 0) &&
	      copy, "Duplicate it as an impersonation token");
	CHECK(!svc_call7(svc_lookup("NtFilterToken"), copy, 0, 0, 0, PTR(&sids), PTR(&token), 0) &&
	      token, "Add a restricting SID");
	CHECK(!svc_call7(set_thread, UINT64_MAX - 1, 5, PTR(&token), sizeof(token), 0, 0, 0),
	      "Use the restricted caller");
	for (i = 0; i < n; i++)
		CHECK(svc_call7(update, PTR(&names[i]), PTR(&value), 4, 0, 0, 0, 0) == cases[i].status,
		      cases[i].what);
	CHECK(!svc_call7(set_thread, UINT64_MAX - 1, 5, PTR(&none), sizeof(none), 0, 0, 0),
	      "Restore the original subject");
	for (i = 0; i < n; i++)
		CHECK(!svc_call7(remove, PTR(&names[i]), 0, 0, 0, 0, 0, 0), "Remove the name");
	close_handle(token);
	close_handle(copy);
	close_handle(primary);
}

static void check_creator_exit(int32_t create, int32_t info, int32_t remove, int32_t sub, int32_t wait1)
{
	int ready[2], finish[2], status;
	uint64_t state = 0, id = 0, process = 0;
	uint32_t exists = 1;
	const int64_t soon = -50000000; /* 5 s */
	pid_t pid;

	if (pipe(ready) || pipe(finish) || (pid = fork()) < 0) {
		CHECK(0, "Create WNF-only child");
		return;
	}
	if (!pid) {
		char byte;

		alarm(3);
		close(ready[0]);
		close(finish[1]);
		/* No NT event, process handle or file handle belongs to the creator. */
		if (svc_call7(create, PTR(&state), 3, 0, 0, 0, 0, PTR(&test_access)) ||
		    write(ready[1], &state, sizeof(state)) != (ssize_t)sizeof(state) ||
		    read(finish[0], &byte, 1) != 1)
			_exit(1);
		_exit(0);
	}
	close(ready[1]);
	close(finish[0]);
	if (read(ready[0], &state, sizeof(state)) == (ssize_t)sizeof(state) && state) {
		uint64_t cid[2] = { (uint64_t)pid << 2, 0 };

		CHECK(!svc_call7(svc_lookup("NtOpenProcess"), PTR(&process), 0x100000, 0,
				 PTR(cid), 0, 0, 0), "Observe the live creator from a peer");
		CHECK(!svc_call7(sub, PTR(&state), 0, 1, PTR(&id), 0, 0, 0) && id,
		      "Peer can subscribe under an explicit grant");
		CHECK(svc_call7(remove, PTR(&state), 0, 0, 0, 0, 0, 0) == ACCESS_DENIED,
		      "A peer cannot delete the creator's temporary name");
		CHECK(write(finish[1], "x", 1) == 1, "Release WNF-only child");
	}
	close(ready[0]);
	close(finish[1]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status) && state,
	      "WNF-only creator exited");
	if (process) {
		/* NT says so when everything of the process is gone, a little later than Linux */
		CHECK(!svc_call7(wait1, process, 0, PTR(&soon), 0, 0, 0, 0), "Creator exited in NT");
		close_handle(process);
	}
	for (int i = 0; i < 500 && exists; i++) {
		if (svc_call7(info, PTR(&state), 0, 0, PTR(&exists), 4, 0, 0))
			break;
		if (exists)
			usleep(1000);
	}
	CHECK(!exists && svc_call7(sub, PTR(&state), 0, 1, PTR(&id), 0, 0, 0) == NAME_NOT_FOUND,
	      "Process rundown retires outstanding names and foreign subscriptions");
}

int main(void)
{
	int32_t s_create, s_del_name, s_query, s_update, s_del_data, s_info;
	int32_t s_sub, s_unsub, s_set_ev, s_get_sub;
	int32_t s_ev_create, s_wait1, s_ev_reset;

	alarm(10);
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create    = svc_lookup("NtCreateWnfStateName");
	s_del_name  = svc_lookup("NtDeleteWnfStateName");
	s_query     = svc_lookup("NtQueryWnfStateData");
	s_update    = svc_lookup("NtUpdateWnfStateData");
	s_del_data  = svc_lookup("NtDeleteWnfStateData");
	s_info      = svc_lookup("NtQueryWnfStateNameInformation");
	s_sub       = svc_lookup("NtSubscribeWnfStateChange");
	s_unsub     = svc_lookup("NtUnsubscribeWnfStateChange");
	s_set_ev    = svc_lookup("NtSetWnfProcessNotificationEvent");
	s_get_sub   = svc_lookup("NtGetCompleteWnfStateSubscription");
	s_ev_create = svc_lookup("NtCreateEvent");
	s_wait1     = svc_lookup("NtWaitForSingleObject");
	s_ev_reset  = svc_lookup("NtResetEvent");

	CHECK(s_create >= 0 && s_query >= 0 && s_update >= 0 && s_del_data >= 0,
	      "lookup core WNF services");
	CHECK(s_sub >= 0 && s_unsub >= 0 && s_set_ev >= 0 && s_get_sub >= 0 && s_info >= 0,
	      "lookup WNF subscription/info services");

	check_security(s_create, s_query, s_update, s_del_data, s_del_name, s_sub);
	check_level(s_create, s_query, s_update, s_del_name);
	check_explicit_scope(s_create, s_query, s_update, s_del_data, s_del_name, s_info);
	check_labels(s_create, s_query, s_update, s_del_name, s_sub);
	check_restricted(s_create, s_update, s_del_name);
	check_creator_exit(s_create, s_info, s_del_name, s_sub, s_wait1);

	/* 1. Create system-scoped temporary state name + update/query/CAS/delete */
	uint64_t wnf_name = 0;
	int32_t st;

	st = svc_call7(s_create, (uint64_t)(uintptr_t)&wnf_name, 3 /* Temporary */,
		       0 /* System */, 0, 0, 4096, PTR(&test_access));
	CHECK(st == STATUS_SUCCESS && wnf_name != 0, "NtCreateWnfStateName");

	uint32_t exists = 0, has_subs = 99;
	uint8_t exists_b = 0;
	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&exists, sizeof(exists), 0, 0);
	CHECK(st == STATUS_SUCCESS && exists == 1, "WnfInfoStateNameExist == 1");
	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&exists_b, sizeof(exists_b), 0, 0);
	CHECK(st == STATUS_SUCCESS && exists_b == 1, "WnfInfoStateNameExist accepts BOOLEAN");
	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 1, 0,
		       (uint64_t)(uintptr_t)&has_subs, sizeof(has_subs), 0, 0);
	CHECK(st == STATUS_SUCCESS && has_subs == 0, "WnfInfoSubscribersPresent == 0");

	/* Empty query returns stamp 0, size 0 */
	uint32_t stamp = 99, sz = 64;
	uint8_t buf[64];
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 0 && sz == 0, "initial empty WNF query");

	/* Update payload + query short buffer -> BUFFER_TOO_SMALL + full read */
	const char msg1[] = "hello-wnf-k6a";
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg1,
		       sizeof(msg1), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtUpdateWnfStateData #1");

	sz = 4;
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_BUFFER_TOO_SMALL && stamp == 1 && sz == sizeof(msg1),
	      "short buffer returns BUFFER_TOO_SMALL and required size");

	sz = sizeof(buf);
	memset(buf, 0, sizeof(buf));
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 1 && sz == sizeof(msg1) &&
	      memcmp(buf, msg1, sizeof(msg1)) == 0, "WNF payload round-trip");

	/* CAS mismatch rejected, CAS match succeeds */
	const char msg2[] = "cas-updated";
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg2,
		       sizeof(msg2), 0, 0, 999, 1);
	CHECK(st == STATUS_UNSUCCESSFUL, "CheckStamp mismatch rejected");
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg2,
		       sizeof(msg2), 0, 0, 1, 1);
	CHECK(st == STATUS_SUCCESS, "CheckStamp match succeeds");

	/* 2. Notification event + subscription + cross-process publish! */
	uint64_t ev_h = 0, sub_id = 0;
	st = svc_call7(s_ev_create, (uint64_t)(uintptr_t)&ev_h, 0x001F0003U, 0,
		       0 /* NotificationEvent */, 0 /* initial=unsignaled */, 0, 0);
	CHECK(st == STATUS_SUCCESS && ev_h != 0, "create WNF notification event");

	st = svc_call7(s_set_ev, ev_h, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtSetWnfProcessNotificationEvent");

	/* Subscribe at current stamp (2) -> not yet dirty */
	st = svc_call7(s_sub, (uint64_t)(uintptr_t)&wnf_name, 2, 1,
		       (uint64_t)(uintptr_t)&sub_id, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && sub_id != 0, "NtSubscribeWnfStateChange");

	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 1, 0,
		       (uint64_t)(uintptr_t)&has_subs, sizeof(has_subs), 0, 0);
	CHECK(st == STATUS_SUCCESS && has_subs == 1, "WnfInfoSubscribersPresent == 1");

	int64_t zero_to = 0;
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
	CHECK(st == STATUS_TIMEOUT, "notification event initially unsignaled");

	/* Fork child that publishes a new payload to the SAME system WNF state! */
	pid_t cpid = fork();
	if (cpid == 0) {
		const char cmsg[] = "from-child-proc";
		int cfd = open("/dev/glassbone", O_RDWR);
		if (cfd >= 0) {
			g_fd = cfd;
			svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name,
				  (uint64_t)(uintptr_t)cmsg, sizeof(cmsg), 0, 0, 0, 0);
			close(cfd);
		}
		_exit(0);
	}
	int wst = 0;
	waitpid(cpid, &wst, 0);

	/* Parent's notification event must now be signaled! */
	int64_t wait_to = -20000000LL;
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&wait_to, 0, 0, 0, 0);
	CHECK(st == STATUS_WAIT_0, "cross-process WNF update signals subscriber event");

	_Alignas(8) uint8_t desc_buf[0x1030];
	struct wnf_delivery_desc *desc = (struct wnf_delivery_desc *)desc_buf;
	memset(desc_buf, 0, sizeof(desc_buf));
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uintptr_t)desc_buf, sizeof(desc_buf) - 1, 0);
	CHECK(st == STATUS_BUFFER_TOO_SMALL, "WNF rejects a short descriptor without consuming it");
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uint64_t)(uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_SUCCESS && desc->subscription_id == sub_id &&
	      desc->state_name == wnf_name && desc->change_stamp == 3 &&
	      desc->state_data_offset == sizeof(*desc) &&
	      desc->state_data_size == sizeof("from-child-proc") &&
	      !memcmp(desc_buf + desc->state_data_offset, "from-child-proc", sizeof("from-child-proc")),
	      "NtGetCompleteWnfStateSubscription delivers stamp 3 + inline payload");

	st = svc_call7(s_get_sub, (uintptr_t)&wnf_name, (uintptr_t)&sub_id, 1, 0xc000022dU,
		       (uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_SUCCESS && desc->subscription_id == sub_id && desc->change_stamp == 3,
	      "STATUS_RETRY requeues the same subscription");
	st = svc_call7(s_get_sub, (uintptr_t)&wnf_name, (uintptr_t)&sub_id, 1, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "WNF acknowledges without retrieving another descriptor");
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uint64_t)(uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_NO_MORE_ENTRIES, "no further delivery after acknowledgement");

	sz = sizeof(buf);
	memset(buf, 0, sizeof(buf));
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 3 && strcmp((char *)buf, "from-child-proc") == 0,
	      "parent reads child-published WNF data");

	/* Keep one delivery in flight while the kernel publishes another. */
	CHECK(!svc_call7(s_update, PTR(&wnf_name), 0, 0, 0, 0, 0, 0) &&
	      !svc_call7(s_get_sub, 0, 0, 0, 0, PTR(desc_buf), sizeof(desc_buf), 0) &&
	      desc->change_stamp == 4 && !desc->state_data_size, "Receive a zero-length update");
	CHECK(!svc_call7(s_update, PTR(&wnf_name), PTR(msg2), sizeof(msg2), 0, 0, 0, 0) &&
	      svc_call7(s_get_sub, 0, 0, 0, 0, PTR(desc_buf), sizeof(desc_buf), 0)
	      == STATUS_NO_MORE_ENTRIES, "A second delivery waits for acknowledgement");
	CHECK(!svc_call7(s_get_sub, PTR(&wnf_name), PTR(&sub_id), 1, 0, PTR(desc_buf), sizeof(desc_buf), 0)
	      && desc->change_stamp == 5 && desc->state_data_size == sizeof(msg2) &&
	      desc->state_data_offset == sizeof(*desc) &&
	      !memcmp(desc_buf + sizeof(*desc), msg2, sizeof(msg2)),
	      "Combined acknowledgement delivers the pending update exactly once");
	CHECK(!svc_call7(s_get_sub, PTR(&wnf_name), PTR(&sub_id), 1, (uint32_t)STATUS_UNSUCCESSFUL,
			 0, 0, 0),
	      "Non-retry callback error status still retires the delivery");
	CHECK(!svc_call7(s_update, PTR(&wnf_name), PTR(msg1), sizeof(msg1), 0, 0, 0, 0) &&
	      !svc_call7(s_get_sub, 0, 0, 0, 0, PTR(desc_buf), sizeof(desc_buf), 0) &&
	      desc->change_stamp == 6 && desc->state_data_size == sizeof(msg1),
	      "Subsequent update delivers after non-retry error acknowledgement");
	CHECK(!svc_call7(s_get_sub, PTR(&wnf_name), PTR(&sub_id), 1, 0, 0, 0, 0),
	      "Release the post-error descriptor");

	/* Delete data resets stamp=0 without signaling event */
	svc_call7(s_ev_reset, ev_h, 0, 0, 0, 0, 0, 0);
	st = svc_call7(s_del_data, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtDeleteWnfStateData");
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
	CHECK(st == STATUS_TIMEOUT, "NtDeleteWnfStateData does not signal subscribers");
	sz = sizeof(buf);
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 0 && sz == 0, "data cleared after DeleteWnfStateData");

	/* Unsubscribe + delete name */
	st = svc_call7(s_unsub, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtUnsubscribeWnfStateChange");
	st = svc_call7(s_del_name, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtDeleteWnfStateName");
	st = svc_call7(s_set_ev, 0, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "clear WNF notification event");
	close_handle(ev_h);

	close(g_fd);
	printf("wnf_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
