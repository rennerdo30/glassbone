// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K4 Security & Token subsystem of glassbone.ko:
 *   - Token Object Manager type (NtQueryObject ObjectTypeInformation == "Token")
 *   - NtOpenProcessToken[Ex], NtOpenThreadToken[Ex], pseudo token handles (-4/-5/-6)
 *   - NtCreateToken / NtCreateTokenEx / NtDuplicateToken / NtFilterToken
 *   - NtQueryInformationToken / NtSetInformationToken
 *   - NtAdjustPrivilegesToken / NtAdjustGroupsToken / NtPrivilegeCheck / NtCompareTokens
 *   - NtSetInformationThread(ThreadImpersonationToken) / NtSetInformationProcess(ProcessAccessToken)
 *   - NtAccessCheck / NtAccessCheckAndAuditAlarm (ALLOW/DENY ACEs, GENERIC_MAPPING, MAXIMUM_ALLOWED)
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o se_services se_services.c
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

#define STATUS_SUCCESS                0
#define STATUS_NOT_ALL_ASSIGNED       ((int32_t)0x00000106)
#define STATUS_INVALID_INFO_CLASS     ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH   ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION       ((int32_t)0xC0000005)
#define STATUS_INVALID_PARAMETER      ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED          ((int32_t)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL       ((int32_t)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND  ((int32_t)0xC0000034)
#define STATUS_OBJECT_NAME_COLLISION  ((int32_t)0xC0000035)
#define STATUS_PRIVILEGE_NOT_HELD     ((int32_t)0xC0000061)
#define STATUS_NOT_SUPPORTED          ((int32_t)0xC00000BB)
#define STATUS_NO_TOKEN               ((int32_t)0xC000007C)
#define STATUS_BAD_IMPERSONATION      ((int32_t)0xC00000A5)
#define STATUS_CANT_OPEN_ANONYMOUS    ((int32_t)0xC00000A6)
#define STATUS_BAD_TOKEN_TYPE         ((int32_t)0xC00000A7)
#define STATUS_NOT_FOUND              ((int32_t)0xC0000225)
#define STATUS_CANT_ENABLE_DENY_ONLY  ((int32_t)0xC00002B3)

#define CURRENT_PROCESS               ((uint64_t)-1LL)
#define CURRENT_THREAD                ((uint64_t)-2LL)
#define CURRENT_PROCESS_TOKEN         ((uint64_t)-4LL)
#define CURRENT_THREAD_TOKEN          ((uint64_t)-5LL)
#define CURRENT_EFFECTIVE_TOKEN       ((uint64_t)-6LL)

#define TOKEN_PRIMARY                 1U
#define TOKEN_IMPERSONATION           2U
#define SEC_IDENTIFICATION            1U
#define SEC_IMPERSONATION             2U
#define SEC_DELEGATION                3U

#define SE_GROUP_MANDATORY            0x01U
#define SE_GROUP_ENABLED_BY_DEFAULT   0x02U
#define SE_GROUP_ENABLED              0x04U
#define SE_GROUP_USE_FOR_DENY_ONLY    0x10U

#define SE_PRIV_ENABLED_BY_DEFAULT    0x01U
#define SE_PRIV_ENABLED               0x02U
#define SE_PRIV_REMOVED               0x04U
#define SE_PRIV_USED_FOR_ACCESS       0x80000000U

struct sid_and_attrs {
	uint64_t sid;
	uint32_t attrs;
	uint32_t pad;
};

struct __attribute__((packed)) luid_and_attrs {
	uint64_t luid;
	uint32_t attrs;
};

struct sqos {
	uint32_t length;
	uint32_t level;
	uint8_t  tracking;
	uint8_t  effective_only;
	uint16_t pad;
};

struct ustr {
	uint16_t  length;
	uint16_t  max_length;
	uint32_t  pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	void    *name;
	uint32_t attrs;
	uint32_t pad1;
	void    *sd;
	void    *sqos;
};

static void make_ustr(struct ustr *u, uint16_t *buf, size_t cap, const char *s)
{
	size_t i = 0;

	while (s[i] && i + 1 < cap) {
		buf[i] = (uint16_t)(unsigned char)s[i];
		i++;
	}
	buf[i] = 0;
	u->length = (uint16_t)(i * sizeof(uint16_t));
	u->max_length = (uint16_t)((i + 1) * sizeof(uint16_t));
	u->pad = 0;
	u->buffer = buf;
}

struct generic_map {
	uint32_t read;
	uint32_t write;
	uint32_t exec;
	uint32_t all;
};

static int g_fd, g_pass, g_fail;

#define CHECK(cond, fmt, ...) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); \
	} \
} while (0)

static int32_t svc_id(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	strncpy(req.name, name, sizeof(req.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t svc_call(const char *name, const uint64_t *args, size_t n)
{
	struct gb_service_call req;
	int32_t id = svc_id(name);

	if (id < 0) {
		fprintf(stderr, "service not found: %s\n", name);
		return -1;
	}
	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	if (n > GB_SERVICE_MAX_ARGS)
		n = GB_SERVICE_MAX_ARGS;
	if (n)
		memcpy(req.args, args, n * sizeof(uint64_t));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return -1;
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

static int utf16_eq_ascii(const uint16_t *u, uint16_t bytes, const char *s)
{
	size_t n = strlen(s), i;

	if (bytes != n * 2)
		return 0;
	for (i = 0; i < n; i++) {
		if (u[i] != (uint16_t)(unsigned char)s[i])
			return 0;
	}
	return 1;
}

static const uint8_t SID_EVERYONE[12] = { 1, 1, 0, 0, 0, 0, 0, 1,  0, 0, 0, 0 };
static const uint8_t SID_CUSTOM_A[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0 };
static const uint8_t SID_CUSTOM_B[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 88, 0, 0, 0 };
static const uint8_t SID_ADMINS[16]   = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };

static uint64_t make_custom_token(uint32_t token_type, uint64_t auth_id, int with_priv20)
{
	uint64_t h = 0;
	int64_t exp = 0x7FFFFFFFFFFFFFFFLL;
	struct sid_and_attrs user = { (uint64_t)(uintptr_t)SID_CUSTOM_A, 0, 0 };
	struct {
		uint32_t count;
		uint32_t pad;
		struct sid_and_attrs g[2];
	} groups;
	struct __attribute__((packed)) {
		uint32_t count;
		struct luid_and_attrs p[2];
	} privs;
	uint64_t owner = (uint64_t)(uintptr_t)SID_CUSTOM_A;
	uint64_t pgroup = (uint64_t)(uintptr_t)SID_EVERYONE;
	uint8_t source[16];
	uint64_t a[13];
	int32_t st;

	groups.count = 2;
	groups.pad = 0;
	groups.g[0].sid = (uint64_t)(uintptr_t)SID_EVERYONE;
	groups.g[0].attrs = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
	groups.g[0].pad = 0;
	groups.g[1].sid = (uint64_t)(uintptr_t)SID_CUSTOM_B;
	groups.g[1].attrs = SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
	groups.g[1].pad = 0;

	privs.count = with_priv20 ? 2 : 1;
	privs.p[0].luid = 23; /* SeChangeNotifyPrivilege */
	privs.p[0].attrs = SE_PRIV_ENABLED_BY_DEFAULT | SE_PRIV_ENABLED;
	privs.p[1].luid = 20; /* SeDebugPrivilege */
	privs.p[1].attrs = 0; /* present, disabled */

	memset(source, 0, sizeof(source));
	memcpy(source, "GBTEST  ", 8);
	*(uint64_t *)(source + 8) = 0x4242;

	a[0] = (uint64_t)(uintptr_t)&h;
	a[1] = 0x000F01FF;
	a[2] = 0;
	a[3] = token_type;
	a[4] = (uint64_t)(uintptr_t)&auth_id;
	a[5] = (uint64_t)(uintptr_t)&exp;
	a[6] = (uint64_t)(uintptr_t)&user;
	a[7] = (uint64_t)(uintptr_t)&groups;
	a[8] = (uint64_t)(uintptr_t)&privs;
	a[9] = (uint64_t)(uintptr_t)&owner;
	a[10] = (uint64_t)(uintptr_t)&pgroup;
	a[11] = 0;
	a[12] = (uint64_t)(uintptr_t)source;

	st = svc_call("NtCreateToken", a, 13);
	CHECK(st == STATUS_SUCCESS && h != 0, "NtCreateToken failed: 0x%x", st);
	return h;
}

static void test_open_and_query_type(void)
{
	uint64_t tok = 0;
	uint64_t a[5];
	uint8_t buf[256];
	uint32_t ret = 0, val = 0;
	int32_t st;

	a[0] = CURRENT_PROCESS;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&tok;
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS && tok != 0, "NtOpenProcessToken: 0x%x", st);

	/* NtQueryObject(ObjectTypeInformation = 2) -> "Token" */
	memset(buf, 0, sizeof(buf));
	a[0] = tok;
	a[1] = 2;
	a[2] = (uint64_t)(uintptr_t)buf;
	a[3] = sizeof(buf);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryObject", a, 5);
	CHECK(st == STATUS_SUCCESS, "NtQueryObject(Token, Type): 0x%x", st);
	{
		uint16_t name_len = *(uint16_t *)buf;
		uint16_t *name_ptr = *(uint16_t **)(buf + 8);
		CHECK(name_ptr != NULL && utf16_eq_ascii(name_ptr, name_len, "Token"),
		      "ObjectTypeInformation != Token (len=%u)", name_len);
	}

	/* TokenType == Primary, TokenImpersonationLevel -> STATUS_INVALID_INFO_CLASS */
	a[0] = tok;
	a[1] = 8;
	a[2] = (uint64_t)(uintptr_t)&val;
	a[3] = sizeof(val);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && val == TOKEN_PRIMARY, "TokenType=%u st=0x%x", val, st);

	a[1] = 9;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_INVALID_INFO_CLASS, "Primary TokenImpersonationLevel expected INVALID_INFO_CLASS got 0x%x", st);

	/* Pseudo handle -4 works directly */
	val = 0;
	a[0] = CURRENT_PROCESS_TOKEN;
	a[1] = 20; /* TokenElevation */
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && val == 1, "Pseudo -4 TokenElevation=%u st=0x%x", val, st);

	/* Pseudo handle -5 fails with STATUS_NO_TOKEN when not impersonating */
	a[0] = CURRENT_THREAD_TOKEN;
	a[1] = 8;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_NO_TOKEN, "Pseudo -5 expected NO_TOKEN got 0x%x", st);

	close_handle(tok);
}

static uint32_t token_u32(uint64_t tok, uint32_t info_class)
{
	uint32_t val = 0xFFFFFFFFU, ret = 0;
	uint64_t a[5] = { tok, info_class, (uint64_t)(uintptr_t)&val, sizeof(val),
			  (uint64_t)(uintptr_t)&ret };

	return svc_call("NtQueryInformationToken", a, 5) == STATUS_SUCCESS ? val : 0xFFFFFFFFU;
}

static int32_t other_half(uint64_t tok, uint64_t *half, uint32_t size, uint32_t *needs)
{
	uint64_t a[5] = { tok, 19, (uint64_t)(uintptr_t)half, size, (uint64_t)(uintptr_t)needs };

	return svc_call("NtQueryInformationToken", a, 5);
}

struct token_facts {
	uint64_t id, logon;
	uint32_t type, elevation, elevated;
};

static struct token_facts token_facts(uint64_t tok)
{
	struct token_facts f = { 0 };
	uint8_t stats[56] = { 0 };
	uint32_t ret = 0;
	uint64_t a[5] = { tok, 10, (uint64_t)(uintptr_t)stats, sizeof(stats), (uint64_t)(uintptr_t)&ret };

	svc_call("NtQueryInformationToken", a, 5);
	memcpy(&f.id, stats, 8);
	memcpy(&f.logon, stats + 8, 8);
	f.type = token_u32(tok, 8);
	f.elevation = token_u32(tok, 18);
	f.elevated = token_u32(tok, 20);
	return f;
}

/* The two halves of an administrator's sign-in, as measured on Windows 11 */
static void test_halves(uint64_t admin, uint64_t user)
{
	uint64_t half = 0, again = 0, back = 0, copy = 0, a[6];
	struct token_facts f, g;
	struct oattr oa = { .length = sizeof(oa) };
	uint32_t needs = 77;
	int32_t st;

	st = other_half(user, &half, 8, &needs);
	f = token_facts(half);
	CHECK(!st && needs == 8 && f.logon == 0x5151 && f.elevation == 2 && f.elevated == 1,
	      "other half of the user's token: 0x%x, session %#llx, type %u, elevated %u", st,
	      (unsigned long long)f.logon, f.elevation, f.elevated);
	other_half(user, &again, 8, &needs);
	g = token_facts(again);
	CHECK(f.id != g.id, "every question gets a new token");
	st = other_half(half, &back, 8, &needs);
	g = token_facts(back);
	CHECK(!st && g.logon == 0x5150 && g.elevation == 3 && !g.elevated,
	      "other half of the other half: 0x%x, session %#llx, type %u", st, (unsigned long long)g.logon, g.elevation);
	close_handle(back);
	close_handle(again);

	a[0] = user;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = 0;
	a[4] = TOKEN_PRIMARY;
	a[5] = (uint64_t)(uintptr_t)&copy;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(!st && token_u32(copy, 18) == 3, "a copy belongs to the pair: 0x%x, type %u", st, token_u32(copy, 18));
	close_handle(copy);
	copy = 0;
	a[0] = half;
	a[1] = 4; /* LUA_TOKEN */
	a[2] = a[3] = a[4] = 0;
	a[5] = (uint64_t)(uintptr_t)&copy;
	st = svc_call("NtFilterToken", a, 6);
	CHECK(!st && token_u32(copy, 18) == 2 && !token_u32(copy, 20),
	      "the sign-in counts, not the rights of the copy: 0x%x, type %u", st, token_u32(copy, 18));
	close_handle(copy);

	for (uint32_t size = 0; size <= 16; size += 4) {
		uint64_t room[2] = { 0 };

		needs = 77;
		st = other_half(user, room, size, &needs);
		CHECK((uint32_t)st == (size == 8 ? 0 : 0xC0000004U) && needs == 8,
		      "other half with %u bytes: 0x%x, needs %u", size, st, needs);
		if (!st)
			close_handle(room[0]);
	}
	a[0] = admin;
	a[1] = 19;
	a[2] = (uint64_t)(uintptr_t)&admin;
	a[3] = 8;
	CHECK(svc_call("NtSetInformationToken", a, 4) < 0, "a sign-in is not its own other half");

	/* As long as anybody uses one of the tokens, both stay */
	close_handle(admin);
	close_handle(half);
	st = other_half(user, &half, 8, &needs);
	CHECK(!st, "the other half without a handle: 0x%x", st);
	close_handle(half);
	close_handle(user);
	user = make_custom_token(TOKEN_PRIMARY, 0x5150, 0);
	CHECK(token_u32(user, 18) == 1, "the pair ends with its last token: type %u", token_u32(user, 18));
	close_handle(user);
}

/* A standard user's token is neither elevated nor split; winlogon relies on it. */
static void test_elevation(void)
{
	uint64_t user = make_custom_token(TOKEN_PRIMARY, 0x5150, 0);
	uint64_t admin = make_custom_token(TOKEN_PRIMARY, 0x5151, 1);
	uint64_t linked = 0, a[5];
	uint32_t ret = 0;
	int32_t st;

	CHECK(token_u32(user, 18) == 1 && token_u32(user, 20) == 0,
	      "standard token: type %u elevated %u", token_u32(user, 18), token_u32(user, 20));
	CHECK(token_u32(admin, 18) == 1 && token_u32(admin, 20) == 1,
	      "token with SeDebugPrivilege: type %u elevated %u", token_u32(admin, 18),
	      token_u32(admin, 20));
	a[0] = user;
	a[1] = 19; /* TokenLinkedToken */
	a[2] = (uint64_t)(uintptr_t)&linked;
	a[3] = sizeof(linked);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == (int32_t)0xC000005F, "linked token of an unsplit token: 0x%x", st);

	a[0] = admin;
	a[2] = (uint64_t)(uintptr_t)&user;
	st = svc_call("NtSetInformationToken", a, 4);
	CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "an administrator may not link sign-ins: 0x%x", st);
	close_handle(user);
	close_handle(admin);
}

/* Runs as a system process */
static void test_linked_sign_ins(void)
{
	struct __attribute__((packed)) {
		uint32_t count;
		struct luid_and_attrs p;
	} create_token = { 1, { 2 /* SeCreateTokenPrivilege */, SE_PRIV_ENABLED } };
	uint64_t user = make_custom_token(TOKEN_PRIMARY, 0x5150, 0);
	uint64_t admin = make_custom_token(TOKEN_PRIMARY, 0x5151, 1);
	uint64_t own = 0;
	uint64_t open[3] = { CURRENT_PROCESS, 0x000F01FF, (uint64_t)(uintptr_t)&own };
	uint64_t adjust[6] = { 0, 0, (uint64_t)(uintptr_t)&create_token };
	uint64_t a[4] = { admin, 19, (uint64_t)(uintptr_t)&user, sizeof(user) };
	int32_t st;

	st = svc_call("NtSetInformationToken", a, 4);
	CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "the system has to switch its privilege on: 0x%x", st);
	svc_call("NtOpenProcessToken", open, 3);
	adjust[0] = own;
	st = svc_call("NtAdjustPrivilegesToken", adjust, 6);
	CHECK(st == STATUS_SUCCESS, "SeCreateTokenPrivilege: 0x%x", st);
	close_handle(own);
	st = svc_call("NtSetInformationToken", a, 4);
	CHECK(st == STATUS_SUCCESS && token_u32(admin, 18) == 2 && token_u32(user, 18) == 3,
	      "linked pair: 0x%x, types %u and %u", st, token_u32(admin, 18), token_u32(user, 18));
	test_halves(admin, user); /* closes both */
}

static void test_impersonation_and_duplicate(void)
{
	uint64_t tok_prim = make_custom_token(TOKEN_PRIMARY, 0x99887766ULL, 1);
	uint64_t tok_imp = 0, tok_id = 0, tok_eff = 0, opened = 0;
	struct sqos q = { sizeof(q), SEC_IMPERSONATION, 0, 0, 0 };
	struct oattr oa;
	uint64_t a[6];
	uint32_t ret = 0, val = 0;
	uint8_t stats[56];
	int32_t st;

	/* NtOpenThreadToken fails before impersonating */
	a[0] = CURRENT_THREAD;
	a[1] = 0x000F01FF;
	a[2] = 1;
	a[3] = (uint64_t)(uintptr_t)&opened;
	st = svc_call("NtOpenThreadToken", a, 4);
	CHECK(st == STATUS_NO_TOKEN, "NtOpenThreadToken before imp: 0x%x", st);

	/* Setting a PRIMARY token as ThreadImpersonationToken is rejected */
	a[0] = CURRENT_THREAD;
	a[1] = 5; /* ThreadImpersonationToken */
	a[2] = (uint64_t)(uintptr_t)&tok_prim;
	a[3] = sizeof(tok_prim);
	st = svc_call("NtSetInformationThread", a, 4);
	CHECK(st == STATUS_BAD_TOKEN_TYPE, "SetThreadImp(Primary) expected BAD_TOKEN_TYPE got 0x%x", st);

	/* Duplicate primary -> Impersonation (SecurityImpersonation) */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.sqos = &q;
	a[0] = tok_prim;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = 0;
	a[4] = TOKEN_IMPERSONATION;
	a[5] = (uint64_t)(uintptr_t)&tok_imp;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_SUCCESS && tok_imp != 0, "NtDuplicateToken(Imp): 0x%x", st);

	/* Cannot raise impersonation level above source (Impersonation -> Delegation) */
	q.level = SEC_DELEGATION;
	a[0] = tok_imp;
	a[5] = (uint64_t)(uintptr_t)&tok_id;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_BAD_IMPERSONATION, "Raise imp level expected BAD_IMPERSONATION got 0x%x", st);

	/* EffectiveOnly strips disabled priv (priv 20) */
	q.level = SEC_IDENTIFICATION;
	a[0] = tok_prim;
	a[3] = 1; /* EffectiveOnly */
	a[5] = (uint64_t)(uintptr_t)&tok_eff;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_SUCCESS && tok_eff != 0, "NtDuplicateToken(EffectiveOnly): 0x%x", st);

	memset(stats, 0, sizeof(stats));
	a[0] = tok_eff;
	a[1] = 10; /* TokenStatistics */
	a[2] = (uint64_t)(uintptr_t)stats;
	a[3] = sizeof(stats);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && *(uint32_t *)(stats + 44) == 1,
	      "EffectiveOnly priv count expected 1 got %u", *(uint32_t *)(stats + 44));

	/* Impersonate tok_imp on current thread */
	a[0] = CURRENT_THREAD;
	a[1] = 5;
	a[2] = (uint64_t)(uintptr_t)&tok_imp;
	a[3] = sizeof(tok_imp);
	st = svc_call("NtSetInformationThread", a, 4);
	CHECK(st == STATUS_SUCCESS, "NtSetInformationThread(Imp): 0x%x", st);

	/* NtOpenThreadToken now succeeds and matches auth_id 0x99887766 */
	a[0] = CURRENT_THREAD;
	a[1] = 0x000F01FF;
	a[2] = 1;
	a[3] = (uint64_t)(uintptr_t)&opened;
	st = svc_call("NtOpenThreadToken", a, 4);
	CHECK(st == STATUS_SUCCESS && opened != 0, "NtOpenThreadToken while imp: 0x%x", st);

	memset(stats, 0, sizeof(stats));
	a[0] = opened;
	a[1] = 10;
	a[2] = (uint64_t)(uintptr_t)stats;
	a[3] = sizeof(stats);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && *(uint64_t *)(stats + 8) == 0x99887766ULL &&
	      *(uint32_t *)(stats + 24) == TOKEN_IMPERSONATION &&
	      *(uint32_t *)(stats + 28) == SEC_IMPERSONATION,
	      "Impersonated token stats mismatch: auth=0x%llx type=%u lvl=%u",
	      (unsigned long long)*(uint64_t *)(stats + 8),
	      *(uint32_t *)(stats + 24), *(uint32_t *)(stats + 28));

	/* Pseudo handle -5 and -6 see the impersonation token */
	val = 0;
	a[0] = CURRENT_THREAD_TOKEN;
	a[1] = 9; /* TokenImpersonationLevel */
	a[2] = (uint64_t)(uintptr_t)&val;
	a[3] = sizeof(val);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && val == SEC_IMPERSONATION, "Pseudo -5 imp level=%u", val);

	/* Revert to self */
	uint64_t null_h = 0;
	a[0] = CURRENT_THREAD;
	a[1] = 5;
	a[2] = (uint64_t)(uintptr_t)&null_h;
	a[3] = sizeof(null_h);
	st = svc_call("NtSetInformationThread", a, 4);
	CHECK(st == STATUS_SUCCESS, "Revert to self: 0x%x", st);

	a[0] = CURRENT_THREAD;
	a[1] = 0x000F01FF;
	a[2] = 1;
	a[3] = (uint64_t)(uintptr_t)&opened;
	st = svc_call("NtOpenThreadToken", a, 4);
	CHECK(st == STATUS_NO_TOKEN, "After revert expected NO_TOKEN got 0x%x", st);

	close_handle(tok_eff);
	close_handle(tok_imp);
	close_handle(tok_prim);
}

/* What a filtered token loses. @flags and @without: as for NtFilterToken; the rest: what Windows 11 leaves */
static void check_filtered(uint64_t tok, uint32_t flags, const uint8_t *without, const uint8_t *owner, uint32_t admins,
			   uint32_t user, uint32_t restrictions, uint32_t privileges, const char *what)
{
	struct { uint32_t count, pad; struct sid_and_attrs g[1]; } off = { 1, 0, { { (uint64_t)(uintptr_t)without, 0, 0 } } };
	uint64_t half = 0, buf[128];
	uint64_t a[6] = { tok, flags, without ? (uint64_t)(uintptr_t)&off : 0, 0, 0, (uint64_t)(uintptr_t)&half };
	uint64_t q[5] = { 0, 0, (uint64_t)(uintptr_t)buf, sizeof(buf), (uint64_t)(uintptr_t)&off.pad };
	const struct sid_and_attrs *g = (const struct sid_and_attrs *)(buf + 1);
	int32_t st = svc_call("NtFilterToken", a, 6);

	CHECK(!st, "%s: 0x%x", what, st);
	q[0] = half;
	q[1] = 4; /* TokenOwner */
	st = svc_call("NtQueryInformationToken", q, 5);
	CHECK(!st && !memcmp((const void *)(uintptr_t)buf[0], owner, 8 + owner[1] * 4), "%s: the owner", what);
	q[1] = 2; /* TokenGroups */
	st = svc_call("NtQueryInformationToken", q, 5);
	CHECK(!st && g[1].attrs == admins, "%s: administrators %#x instead of %#x", what, g[1].attrs, admins);
	q[1] = 1; /* TokenUser */
	st = svc_call("NtQueryInformationToken", q, 5);
	CHECK(!st && (uint32_t)buf[1] == user, "%s: the user %#x instead of %#x", what, (uint32_t)buf[1], user);
	q[1] = 3; /* TokenPrivileges */
	st = svc_call("NtQueryInformationToken", q, 5);
	CHECK(!st && (uint32_t)buf[0] == privileges, "%s: %u privileges instead of %u", what, (uint32_t)buf[0], privileges);
	CHECK((uint8_t)token_u32(half, 21) == restrictions, "%s: restrictions %#x", what, token_u32(half, 21)); /* one byte */
	CHECK(token_u32(half, 15) == 0, "%s: only the system may leave the software restrictions", what);
	close_handle(half);
}

static void test_filtered_owner(void)
{
	struct { uint32_t count, pad; struct sid_and_attrs g[2]; } groups = { 2, 0, {
		{ (uint64_t)(uintptr_t)SID_EVERYONE, 7, 0 }, { (uint64_t)(uintptr_t)SID_ADMINS, 15, 0 } } };
	struct { uint32_t count; struct luid_and_attrs p[3]; } privs = { 3, { { 23, 3 }, { 20, 0 }, { 19, 0 } } };
	struct sid_and_attrs user = { (uint64_t)(uintptr_t)SID_CUSTOM_A, 0, 0 };
	uint64_t owner = (uint64_t)(uintptr_t)SID_ADMINS, group = (uint64_t)(uintptr_t)SID_EVERYONE, tok = 0, id = 0x999;
	int64_t never = INT64_MAX;
	uint8_t source[16] = "GBTEST  ";
	uint64_t a[13] = { (uint64_t)(uintptr_t)&tok, 0x000F01FF, 0, TOKEN_PRIMARY, (uint64_t)(uintptr_t)&id,
			   (uint64_t)(uintptr_t)&never, (uint64_t)(uintptr_t)&user, (uint64_t)(uintptr_t)&groups,
			   (uint64_t)(uintptr_t)&privs, (uint64_t)(uintptr_t)&owner, (uint64_t)(uintptr_t)&group, 0,
			   (uint64_t)(uintptr_t)source };
	const int32_t st = svc_call("NtCreateToken", a, 13);

	CHECK(!st && tok, "an administrator's token: 0x%x", st);
	check_filtered(tok, 0, NULL, SID_ADMINS, 15, 0, 0, 3, "nothing taken away");
	check_filtered(tok, 0, SID_ADMINS, SID_CUSTOM_A, 0x10, 0, 1, 3, "without administrators");
	check_filtered(tok, 0, SID_CUSTOM_A, SID_ADMINS, 15, 0x10, 1, 3, "without the user");
	check_filtered(tok, 4, NULL, SID_CUSTOM_A, 0x10, 0, 1, 2, "as a limited user");
	check_filtered(tok, 1, NULL, SID_ADMINS, 15, 0, 1, 1, "without privileges");
	close_handle(tok);
}

static void test_privileges_groups_filter_compare(void)
{
	uint64_t t1 = make_custom_token(TOKEN_PRIMARY, 0x1111ULL, 1);
	uint64_t t2 = make_custom_token(TOKEN_PRIMARY, 0x2222ULL, 1);
	uint64_t t_filt = 0;
	uint64_t a[6];
	int32_t st;
	uint8_t eq = 0, res = 0;

	/* Compare identical identity tokens */
	a[0] = t1;
	a[1] = t2;
	a[2] = (uint64_t)(uintptr_t)&eq;
	st = svc_call("NtCompareTokens", a, 3);
	CHECK(st == STATUS_SUCCESS && eq == 1, "NtCompareTokens equal: st=0x%x eq=%u", st, eq);

	/* PrivilegeCheck: priv 20 is present but disabled -> FALSE */
	struct __attribute__((packed)) {
		uint32_t count;
		uint32_t control;
		struct luid_and_attrs p[2];
	} pset;
	pset.count = 1;
	pset.control = 1; /* PRIVILEGE_SET_ALL_NECESSARY */
	pset.p[0].luid = 20;
	pset.p[0].attrs = 0;
	a[0] = t1;
	a[1] = (uint64_t)(uintptr_t)&pset;
	a[2] = (uint64_t)(uintptr_t)&res;
	st = svc_call("NtPrivilegeCheck", a, 3);
	CHECK(st == STATUS_SUCCESS && res == 0, "PrivCheck disabled priv20: res=%u", res);

	/* Enable priv 20 + ask for missing priv 99 -> STATUS_NOT_ALL_ASSIGNED */
	struct __attribute__((packed)) {
		uint32_t count;
		struct luid_and_attrs p[2];
	} adj, prev;
	uint32_t ret = 0;
	adj.count = 2;
	adj.p[0].luid = 20;
	adj.p[0].attrs = SE_PRIV_ENABLED;
	adj.p[1].luid = 99;
	adj.p[1].attrs = SE_PRIV_ENABLED;
	memset(&prev, 0, sizeof(prev));
	a[0] = t1;
	a[1] = 0;
	a[2] = (uint64_t)(uintptr_t)&adj;
	a[3] = sizeof(prev);
	a[4] = (uint64_t)(uintptr_t)&prev;
	a[5] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtAdjustPrivilegesToken", a, 6);
	CHECK(st == STATUS_NOT_ALL_ASSIGNED && prev.count == 1 && prev.p[0].luid == 20 &&
	      prev.p[0].attrs == 0,
	      "NtAdjustPrivilegesToken: st=0x%x prev_cnt=%u", st, prev.count);

	/* Now PrivilegeCheck for priv 20 succeeds and sets USED_FOR_ACCESS */
	pset.p[0].attrs = 0;
	a[0] = t1;
	a[1] = (uint64_t)(uintptr_t)&pset;
	a[2] = (uint64_t)(uintptr_t)&res;
	st = svc_call("NtPrivilegeCheck", a, 3);
	CHECK(st == STATUS_SUCCESS && res == 1 && (pset.p[0].attrs & SE_PRIV_USED_FOR_ACCESS),
	      "PrivCheck enabled priv20: res=%u attrs=0x%x", res, pset.p[0].attrs);

	/* Compare now differs because t1 has priv20 enabled and t2 does not */
	eq = 1;
	a[0] = t1;
	a[1] = t2;
	a[2] = (uint64_t)(uintptr_t)&eq;
	st = svc_call("NtCompareTokens", a, 3);
	CHECK(st == STATUS_SUCCESS && eq == 0, "NtCompareTokens unequal: eq=%u", eq);

	/* AdjustGroups: try disabling mandatory Everyone and optional CustomB */
	struct {
		uint32_t count;
		uint32_t pad;
		struct sid_and_attrs g[2];
	} gadj;
	gadj.count = 2;
	gadj.pad = 0;
	gadj.g[0].sid = (uint64_t)(uintptr_t)SID_EVERYONE;
	gadj.g[0].attrs = 0;
	gadj.g[0].pad = 0;
	gadj.g[1].sid = (uint64_t)(uintptr_t)SID_CUSTOM_B;
	gadj.g[1].attrs = 0;
	gadj.g[1].pad = 0;
	a[0] = t1;
	a[1] = 0;
	a[2] = (uint64_t)(uintptr_t)&gadj;
	a[3] = 0;
	a[4] = 0;
	a[5] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtAdjustGroupsToken", a, 6);
	CHECK(st == STATUS_SUCCESS, "NtAdjustGroupsToken: 0x%x", st);

	uint8_t gbuf[256];
	a[0] = t1;
	a[1] = 2; /* TokenGroups */
	a[2] = (uint64_t)(uintptr_t)gbuf;
	a[3] = sizeof(gbuf);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS, "Query TokenGroups: 0x%x", st);
	{
		struct sid_and_attrs *ga = (struct sid_and_attrs *)(gbuf + 8);
		CHECK((ga[0].attrs & SE_GROUP_ENABLED) != 0, "Mandatory group disabled!");
		CHECK((ga[1].attrs & SE_GROUP_ENABLED) == 0, "Optional group not disabled!");
	}

	/* AdjustGroups: unknown SID returns STATUS_NOT_ALL_ASSIGNED and preserves ret when prev==NULL */
	{
		static const uint8_t SID_UNKNOWN[12] = { 1, 1, 0,0,0,0,0,5, 99,0,0,0 };
		struct {
			uint32_t count;
			uint32_t pad;
			struct sid_and_attrs g[1];
		} gunk = { 1, 0, { { (uint64_t)(uintptr_t)SID_UNKNOWN, SE_GROUP_ENABLED, 0 } } };
		uint32_t keep_ret = 0xCAFE1234U;

		a[0] = t1;
		a[1] = 0;
		a[2] = (uint64_t)(uintptr_t)&gunk;
		a[3] = 0;
		a[4] = 0;
		a[5] = (uint64_t)(uintptr_t)&keep_ret;
		st = svc_call("NtAdjustGroupsToken", a, 6);
		CHECK(st == STATUS_NOT_ALL_ASSIGNED && keep_ret == 0xCAFE1234U,
		      "AdjustGroups unknown SID: st=0x%x ret=0x%x", st, keep_ret);
	}

	/* FilterToken with DISABLE_MAX_PRIVILEGE and SID_CUSTOM_B disabled (USE_FOR_DENY_ONLY) */
	{
		struct {
			uint32_t count;
			uint32_t pad;
			struct sid_and_attrs g[1];
		} sdis = { 1, 0, { { (uint64_t)(uintptr_t)SID_CUSTOM_B, 0, 0 } } };
		uint64_t t_deny = 0;

		a[0] = t1;
		a[1] = 0;
		a[2] = (uint64_t)(uintptr_t)&sdis;
		a[3] = 0;
		a[4] = 0;
		a[5] = (uint64_t)(uintptr_t)&t_deny;
		st = svc_call("NtFilterToken", a, 6);
		CHECK(st == STATUS_SUCCESS && t_deny != 0, "NtFilterToken(disable CustomB): 0x%x", st);

		sdis.g[0].attrs = SE_GROUP_ENABLED;
		a[0] = t_deny;
		a[1] = 0;
		a[2] = (uint64_t)(uintptr_t)&sdis;
		a[3] = 0;
		a[4] = 0;
		a[5] = 0;
		st = svc_call("NtAdjustGroupsToken", a, 6);
		CHECK(st == STATUS_CANT_ENABLE_DENY_ONLY,
		      "AdjustGroups enable deny-only expected 0xc00002b3 got 0x%x", st);
		close_handle(t_deny);
	}

	/* FilterToken with DISABLE_MAX_PRIVILEGE keeps only SeChangeNotifyPrivilege (23) */
	a[0] = t1;
	a[1] = 1; /* DISABLE_MAX_PRIVILEGE */
	a[2] = 0;
	a[3] = 0;
	a[4] = 0;
	a[5] = (uint64_t)(uintptr_t)&t_filt;
	st = svc_call("NtFilterToken", a, 6);
	CHECK(st == STATUS_SUCCESS && t_filt != 0, "NtFilterToken: 0x%x", st);

	pset.count = 1;
	pset.p[0].luid = 20;
	pset.p[0].attrs = 0;
	a[0] = t_filt;
	a[1] = (uint64_t)(uintptr_t)&pset;
	a[2] = (uint64_t)(uintptr_t)&res;
	st = svc_call("NtPrivilegeCheck", a, 3);
	CHECK(st == STATUS_SUCCESS && res == 0, "Filtered token still had priv20!");

	/* SetInformationToken(TokenSessionId) round-trip */
	uint32_t sess = 7, got_sess = 0;
	a[0] = t1;
	a[1] = 12;
	a[2] = (uint64_t)(uintptr_t)&sess;
	a[3] = sizeof(sess);
	st = svc_call("NtSetInformationToken", a, 4);
	CHECK(st == STATUS_SUCCESS, "Set SessionId: 0x%x", st);

	a[0] = t1;
	a[1] = 12;
	a[2] = (uint64_t)(uintptr_t)&got_sess;
	a[3] = sizeof(got_sess);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && got_sess == 7, "SessionId roundtrip got %u", got_sess);

	close_handle(t_filt);
	close_handle(t2);
	close_handle(t1);
}

static void test_access_check(void)
{
	uint64_t tok = make_custom_token(TOKEN_IMPERSONATION, 0x3333ULL, 0);
	struct generic_map map = { 0x0001, 0x0002, 0x0004, 0x000F };
	uint8_t sd_buf[128];
	uint8_t pset[20];
	uint32_t pset_len = sizeof(pset), granted = 0;
	int32_t acc_st = 0, st;
	uint64_t a[8];

	/*
	 * Build a self-relative SECURITY_DESCRIPTOR with:
	 *   ACE 0: DENY  0x0002 (WRITE) to SID_CUSTOM_B
	 *   ACE 1: ALLOW 0x0007 (READ|WRITE|EXEC) to SID_EVERYONE
	 *   ACE 2: ALLOW 0x0008 to SID_ADMINS (not in token!)
	 */
	memset(sd_buf, 0, sizeof(sd_buf));
	sd_buf[0] = 1; /* Revision */
	*(uint16_t *)(sd_buf + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
	*(uint32_t *)(sd_buf + 16) = 20;    /* Dacl offset */

	uint8_t *acl = sd_buf + 20;
	uint16_t ace0_sz = 8 + sizeof(SID_CUSTOM_B);
	uint16_t ace1_sz = 8 + sizeof(SID_EVERYONE);
	uint16_t ace2_sz = 8 + sizeof(SID_ADMINS);
	uint16_t acl_sz = 8 + ace0_sz + ace1_sz + ace2_sz;
	acl[0] = 2; /* ACL_REVISION */
	*(uint16_t *)(acl + 2) = acl_sz;
	*(uint16_t *)(acl + 4) = 3; /* AceCount */

	uint8_t *p = acl + 8;
	p[0] = 1; /* ACCESS_DENIED_ACE_TYPE */
	*(uint16_t *)(p + 2) = ace0_sz;
	*(uint32_t *)(p + 4) = 0x0002;
	memcpy(p + 8, SID_CUSTOM_B, sizeof(SID_CUSTOM_B));
	p += ace0_sz;

	p[0] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
	*(uint16_t *)(p + 2) = ace1_sz;
	*(uint32_t *)(p + 4) = 0x0007;
	memcpy(p + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
	p += ace1_sz;

	p[0] = 0;
	*(uint16_t *)(p + 2) = ace2_sz;
	*(uint32_t *)(p + 4) = 0x0008;
	memcpy(p + 8, SID_ADMINS, sizeof(SID_ADMINS));

	/* Request GENERIC_READ (maps to 0x0001) -> ALLOWED */
	pset_len = sizeof(pset);
	a[0] = (uint64_t)(uintptr_t)sd_buf;
	a[1] = tok;
	a[2] = 0x80000000U; /* GENERIC_READ */
	a[3] = (uint64_t)(uintptr_t)&map;
	a[4] = (uint64_t)(uintptr_t)pset;
	a[5] = (uint64_t)(uintptr_t)&pset_len;
	a[6] = (uint64_t)(uintptr_t)&granted;
	a[7] = (uint64_t)(uintptr_t)&acc_st;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0001,
	      "AccessCheck GENERIC_READ: st=0x%x acc=0x%x granted=0x%x", st, acc_st, granted);

	/* Request GENERIC_WRITE (maps to 0x0002) -> DENIED by ACE 0 */
	pset_len = sizeof(pset);
	a[2] = 0x40000000U; /* GENERIC_WRITE */
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
	      "AccessCheck GENERIC_WRITE expected DENIED: acc=0x%x granted=0x%x", acc_st, granted);

	/* Request 0x0008 (only granted to ADMINS) -> DENIED */
	pset_len = sizeof(pset);
	a[2] = 0x0008;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED,
	      "AccessCheck ADMINS-only expected DENIED: acc=0x%x", acc_st);

	/* Request MAXIMUM_ALLOWED -> grants 0x0005 (0x0007 minus denied 0x0002) */
	pset_len = sizeof(pset);
	a[2] = 0x02000000U; /* MAXIMUM_ALLOWED */
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0005,
	      "AccessCheck MAXIMUM_ALLOWED expected 0x5 got 0x%x (acc=0x%x)", granted, acc_st);

	/* QuerySecurityAttributesToken returns Version=1, Count=0 for 0 attrs; names need a list */
	uint8_t sec_attr[16];
	uint32_t ret = 0;
	uint64_t qa[6] = { tok, 0, 0, (uint64_t)(uintptr_t)sec_attr, sizeof(sec_attr),
			   (uint64_t)(uintptr_t)&ret };
	st = svc_call("NtQuerySecurityAttributesToken", qa, 6);
	CHECK(st == STATUS_SUCCESS && *(uint16_t *)sec_attr == 1 && *(uint32_t *)(sec_attr + 4) == 0,
	      "QuerySecurityAttributesToken(0): st=0x%x", st);
	qa[2] = 1;
	st = svc_call("NtQuerySecurityAttributesToken", qa, 6);
	CHECK(st == STATUS_INVALID_PARAMETER,
	      "QuerySecurityAttributesToken: one name, no list: 0x%x", st);

	/* Milestone 12: ACCESS_ALLOWED/DENIED_CALLBACK_OBJECT_ACE_TYPE (11 / 12) */
	{
		uint8_t cb_sd[192];
		uint8_t *cb_acl = cb_sd + 20;
		/* Object ACE with Flags=1 (ObjectType GUID present = +16 bytes) -> header(12)+guid(16)+SID */
		uint16_t cb_deny_sz = 12 + 16 + sizeof(SID_CUSTOM_B);
		uint16_t cb_allow_sz = 12 + sizeof(SID_EVERYONE); /* Flags=0 */
		uint16_t cb_acl_sz = 8 + cb_deny_sz + cb_allow_sz;
		uint8_t *q;

		memset(cb_sd, 0, sizeof(cb_sd));
		cb_sd[0] = 1;
		*(uint16_t *)(cb_sd + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
		*(uint32_t *)(cb_sd + 16) = 20;

		cb_acl[0] = 4; /* ACL_REVISION_DS */
		*(uint16_t *)(cb_acl + 2) = cb_acl_sz;
		*(uint16_t *)(cb_acl + 4) = 2;

		q = cb_acl + 8;
		q[0] = 12; /* ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE */
		*(uint16_t *)(q + 2) = cb_deny_sz;
		*(uint32_t *)(q + 4) = 0x0002;
		*(uint32_t *)(q + 8) = 1; /* ACE_OBJECT_TYPE_PRESENT */
		memset(q + 12, 0x5A, 16); /* dummy ObjectType GUID */
		memcpy(q + 28, SID_CUSTOM_B, sizeof(SID_CUSTOM_B));
		q += cb_deny_sz;

		q[0] = 11; /* ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE */
		*(uint16_t *)(q + 2) = cb_allow_sz;
		*(uint32_t *)(q + 4) = 0x0007;
		*(uint32_t *)(q + 8) = 0; /* no GUIDs */
		memcpy(q + 12, SID_EVERYONE, sizeof(SID_EVERYONE));

		pset_len = sizeof(pset);
		a[0] = (uint64_t)(uintptr_t)cb_sd;
		a[1] = tok;
		a[2] = 0x80000000U; /* GENERIC_READ -> 0x0001 ALLOWED by type-11 ACE */
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0001,
		      "CallbackObject ACE(11) GENERIC_READ: st=0x%x acc=0x%x granted=0x%x",
		      st, acc_st, granted);

		pset_len = sizeof(pset);
		a[2] = 0x40000000U; /* GENERIC_WRITE -> 0x0002 DENIED by type-12 ACE */
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
		      "CallbackObject ACE(12) GENERIC_WRITE expected DENIED: acc=0x%x granted=0x%x",
		      acc_st, granted);
	}

	/* [MS-DTYP] 2.4.4.17 Conditional ACEs (0x09 ALLOW / 0x0A DENY with "artx" bytecode) */
	{
		/* artx + SID(SID_CUSTOM_B, 12B) + Member_of(0x89) -> 4+1+4+12+1 = 22 -> 24B */
		uint8_t cond_member_true[24] = { 'a', 'r', 't', 'x', 0x51, 12, 0, 0, 0 };
		/* artx + SID(SID_ADMINS, 16B) + Member_of(0x89) -> 4+1+4+16+1 = 26 -> 28B */
		uint8_t cond_member_false[28] = { 'a', 'r', 't', 'x', 0x51, 16, 0, 0, 0 };
		/* artx + User_Attribute("X") + Int32(1) + == -> UNKNOWN (4+7+11+1 = 23 -> 24B) */
		uint8_t cond_unknown[24] = {
			'a', 'r', 't', 'x',
			0xF9, 2, 0, 0, 0, 'X', 0,
			0x03, 1, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x02,
			0x80, 0x00
		};
		/* Malformed ApplicationData (not "artx") -> 4B */
		uint8_t cond_bad[4] = { 'B', 'A', 'D', '!' };
		uint8_t c_sd[256];
		uint8_t *c_acl = c_sd + 20;
		uint8_t *q;
		uint16_t sz0, sz1, sz2;

		memcpy(cond_member_true + 9, SID_CUSTOM_B, sizeof(SID_CUSTOM_B));
		cond_member_true[21] = 0x89; /* Member_of */
		memcpy(cond_member_false + 9, SID_ADMINS, sizeof(SID_ADMINS));
		cond_member_false[25] = 0x89; /* Member_of */

		/* 1. Mixed 0x00 + 0x09(TRUE) + 0x09(FALSE) DACL */
		memset(c_sd, 0, sizeof(c_sd));
		c_sd[0] = 1;
		*(uint16_t *)(c_sd + 2) = 0x8004;
		*(uint32_t *)(c_sd + 16) = 20;
		sz0 = 8 + sizeof(SID_CUSTOM_B);
		sz1 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_member_true);
		sz2 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_member_false);
		c_acl[0] = 4;
		*(uint16_t *)(c_acl + 2) = 8 + sz0 + sz1 + sz2;
		*(uint16_t *)(c_acl + 4) = 3;
		q = c_acl + 8;
		q[0] = 0; /* unconditional ALLOW 0x0001 to SID_CUSTOM_B */
		*(uint16_t *)(q + 2) = sz0;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_CUSTOM_B, sizeof(SID_CUSTOM_B));
		q += sz0;
		q[0] = 9; /* conditional ALLOW 0x0002 to Everyone if Member_of(SID_CUSTOM_B) */
		*(uint16_t *)(q + 2) = sz1;
		*(uint32_t *)(q + 4) = 0x0002;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_member_true, sizeof(cond_member_true));
		q += sz1;
		q[0] = 9; /* conditional ALLOW 0x0004 to Everyone if Member_of(SID_ADMINS) */
		*(uint16_t *)(q + 2) = sz2;
		*(uint32_t *)(q + 4) = 0x0004;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_member_false, sizeof(cond_member_false));

		a[0] = (uint64_t)(uintptr_t)c_sd;
		a[1] = tok;
		pset_len = sizeof(pset);
		a[2] = 0x0001;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0001,
		      "Mixed 0x00+0x09 unconditional READ allowed: acc=0x%x granted=0x%x", acc_st, granted);

		pset_len = sizeof(pset);
		a[2] = 0x0002;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0002,
		      "Conditional 0x09 Member_of(TRUE) grants WRITE: acc=0x%x granted=0x%x", acc_st, granted);

		pset_len = sizeof(pset);
		a[2] = 0x0004;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
		      "Conditional 0x09 Member_of(FALSE) denies EXEC: acc=0x%x granted=0x%x", acc_st, granted);

		/* 2. 3-valued UNKNOWN on 0x09 (ALLOW skips) */
		memset(c_sd, 0, sizeof(c_sd));
		c_sd[0] = 1;
		*(uint16_t *)(c_sd + 2) = 0x8004;
		*(uint32_t *)(c_sd + 16) = 20;
		sz0 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_unknown);
		c_acl[0] = 4;
		*(uint16_t *)(c_acl + 2) = 8 + sz0;
		*(uint16_t *)(c_acl + 4) = 1;
		q = c_acl + 8;
		q[0] = 9;
		*(uint16_t *)(q + 2) = sz0;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_unknown, sizeof(cond_unknown));

		pset_len = sizeof(pset);
		a[2] = 0x0001;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
		      "Conditional 0x09 UNKNOWN attribute skips ALLOW: acc=0x%x granted=0x%x", acc_st, granted);

		/* 3. 3-valued UNKNOWN on 0x0A (DENY applies, fail-closed) before unconditional ALLOW */
		memset(c_sd, 0, sizeof(c_sd));
		c_sd[0] = 1;
		*(uint16_t *)(c_sd + 2) = 0x8004;
		*(uint32_t *)(c_sd + 16) = 20;
		sz0 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_unknown);
		sz1 = 8 + sizeof(SID_EVERYONE);
		c_acl[0] = 4;
		*(uint16_t *)(c_acl + 2) = 8 + sz0 + sz1;
		*(uint16_t *)(c_acl + 4) = 2;
		q = c_acl + 8;
		q[0] = 10; /* ACCESS_DENIED_CALLBACK_ACE_TYPE */
		*(uint16_t *)(q + 2) = sz0;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_unknown, sizeof(cond_unknown));
		q += sz0;
		q[0] = 0;
		*(uint16_t *)(q + 2) = sz1;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));

		pset_len = sizeof(pset);
		a[2] = 0x0001;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
		      "Conditional 0x0A UNKNOWN attribute fails closed (DENY): acc=0x%x granted=0x%x",
		      acc_st, granted);

		/* 4. 0x0A DENY with FALSE condition skips deny -> following ALLOW grants */
		memset(c_sd, 0, sizeof(c_sd));
		c_sd[0] = 1;
		*(uint16_t *)(c_sd + 2) = 0x8004;
		*(uint32_t *)(c_sd + 16) = 20;
		sz0 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_member_false);
		sz1 = 8 + sizeof(SID_EVERYONE);
		c_acl[0] = 4;
		*(uint16_t *)(c_acl + 2) = 8 + sz0 + sz1;
		*(uint16_t *)(c_acl + 4) = 2;
		q = c_acl + 8;
		q[0] = 10;
		*(uint16_t *)(q + 2) = sz0;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_member_false, sizeof(cond_member_false));
		q += sz0;
		q[0] = 0;
		*(uint16_t *)(q + 2) = sz1;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));

		pset_len = sizeof(pset);
		a[2] = 0x0001;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0001,
		      "Conditional 0x0A Member_of(FALSE) skips DENY: acc=0x%x granted=0x%x",
		      acc_st, granted);

		/* 5. Malformed 0x09 ("BAD!") fails closed in NtAccessCheck */
		memset(c_sd, 0, sizeof(c_sd));
		c_sd[0] = 1;
		*(uint16_t *)(c_sd + 2) = 0x8004;
		*(uint32_t *)(c_sd + 16) = 20;
		sz0 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_bad);
		c_acl[0] = 4;
		*(uint16_t *)(c_acl + 2) = 8 + sz0;
		*(uint16_t *)(c_acl + 4) = 1;
		q = c_acl + 8;
		q[0] = 9;
		*(uint16_t *)(q + 2) = sz0;
		*(uint32_t *)(q + 4) = 0x0001;
		memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
		memcpy(q + 8 + sizeof(SID_EVERYONE), cond_bad, sizeof(cond_bad));

		pset_len = sizeof(pset);
		a[2] = 0x0001;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
		      "Malformed 0x09 condition fails closed: acc=0x%x granted=0x%x", acc_st, granted);

		/* 6. [MS-DTYP] 2.4.4.17.7 Not_Exists(WIN://PKG) -> TRUE for desktop token, Exists -> FALSE */
		{
			/* artx + Local_Attribute(0xF8, len=18, "WIN://PKG") + Not_Exists(0x8D) = 4+1+4+18+1 = 28B */
			uint8_t cond_not_pkg[28] = {
				'a', 'r', 't', 'x',
				0xF8, 18, 0, 0, 0,
				'W', 0, 'I', 0, 'N', 0, ':', 0, '/', 0, '/', 0, 'P', 0, 'K', 0, 'G', 0,
				0x8D
			};
			uint8_t cond_has_pkg[28];

			memcpy(cond_has_pkg, cond_not_pkg, sizeof(cond_not_pkg));
			cond_has_pkg[27] = 0x87; /* Exists */

			memset(c_sd, 0, sizeof(c_sd));
			c_sd[0] = 1;
			*(uint16_t *)(c_sd + 2) = 0x8004;
			*(uint32_t *)(c_sd + 16) = 20;
			sz0 = 8 + sizeof(SID_EVERYONE) + sizeof(cond_not_pkg);
			c_acl[0] = 4;
			*(uint16_t *)(c_acl + 2) = 8 + sz0;
			*(uint16_t *)(c_acl + 4) = 1;
			q = c_acl + 8;
			q[0] = 9;
			*(uint16_t *)(q + 2) = sz0;
			*(uint32_t *)(q + 4) = 0x0001;
			memcpy(q + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
			memcpy(q + 8 + sizeof(SID_EVERYONE), cond_not_pkg, sizeof(cond_not_pkg));

			pset_len = sizeof(pset);
			a[2] = 0x0001;
			st = svc_call("NtAccessCheck", a, 8);
			CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS && granted == 0x0001,
			      "Conditional 0x09 Not_Exists(WIN://PKG) allows non-AppContainer: acc=0x%x granted=0x%x",
			      acc_st, granted);

			memcpy(q + 8 + sizeof(SID_EVERYONE), cond_has_pkg, sizeof(cond_has_pkg));
			pset_len = sizeof(pset);
			st = svc_call("NtAccessCheck", a, 8);
			CHECK(st == STATUS_SUCCESS && acc_st == STATUS_ACCESS_DENIED && granted == 0,
			      "Conditional 0x09 Exists(WIN://PKG) denies non-AppContainer: acc=0x%x granted=0x%x",
			      acc_st, granted);
		}
	}

	/* ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
	{
		uint8_t null_dacl_sd[32];

		memset(null_dacl_sd, 0, sizeof(null_dacl_sd));
		null_dacl_sd[0] = 1;
		*(uint16_t *)(null_dacl_sd + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL) */

		pset_len = sizeof(pset);
		a[0] = (uint64_t)(uintptr_t)sd_buf;
		a[1] = tok;
		a[2] = 0x01000000U; /* ACCESS_SYSTEM_SECURITY */
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_PRIVILEGE_NOT_HELD && granted == 0,
		      "AccessCheck ACCESS_SYSTEM_SECURITY (DACL): st=0x%x acc=0x%x granted=0x%x",
		      st, acc_st, granted);

		pset_len = sizeof(pset);
		a[0] = (uint64_t)(uintptr_t)null_dacl_sd;
		st = svc_call("NtAccessCheck", a, 8);
		CHECK(st == STATUS_SUCCESS && acc_st == STATUS_PRIVILEGE_NOT_HELD && granted == 0,
		      "AccessCheck ACCESS_SYSTEM_SECURITY (NULL DACL): st=0x%x acc=0x%x granted=0x%x",
		      st, acc_st, granted);
	}

	{
		uint64_t null_tok = 0;

		a[0] = CURRENT_THREAD;
		a[1] = 5; /* ThreadImpersonationToken */
		a[2] = (uint64_t)(uintptr_t)&tok;
		a[3] = sizeof(tok);
		st = svc_call("NtSetInformationThread", a, 4);
		CHECK(st == STATUS_SUCCESS, "Impersonate: 0x%x", st);

		/* NtAccessCheck PRIVILEGE_SET sizing (verified on Windows 11 x64):
		 * < 20B -> STATUS_BUFFER_TOO_SMALL (writes required 20B, does not write granted/status);
		 * >= 20B -> STATUS_SUCCESS, zeroes 8B header, preserves caller's buffer length;
		 * NULL PrivilegeSet with >= 20B -> STATUS_ACCESS_VIOLATION. */
		{
			uint8_t small_pset[8];
			uint8_t big_pset[256];
			uint32_t pset_len = sizeof(small_pset);
			uint64_t ac[8] = {
				(uint64_t)(uintptr_t)sd_buf,
				(uint64_t)-5LL, /* NtCurrentThreadToken */
				0x80000000U,    /* GENERIC_READ -> 0x0001 */
				(uint64_t)(uintptr_t)&map,
				(uint64_t)(uintptr_t)small_pset,
				(uint64_t)(uintptr_t)&pset_len,
				(uint64_t)(uintptr_t)&granted,
				(uint64_t)(uintptr_t)&acc_st,
			};

			granted = 0xDEADBEEFU;
			acc_st = 0x12345678;
			st = svc_call("NtAccessCheck", ac, 8);
			CHECK(st == STATUS_BUFFER_TOO_SMALL && pset_len == 20 &&
			      granted == 0xDEADBEEFU && acc_st == 0x12345678,
			      "AccessCheck (-5 + 8B PRIVILEGE_SET -> TOO_SMALL/20): st=0x%x len=%u g=0x%x",
			      st, pset_len, granted);

			memset(big_pset, 0xCC, sizeof(big_pset));
			pset_len = sizeof(big_pset);
			ac[4] = (uint64_t)(uintptr_t)big_pset;
			granted = 0;
			acc_st = -1;
			st = svc_call("NtAccessCheck", ac, 8);
			CHECK(st == STATUS_SUCCESS && acc_st == STATUS_SUCCESS &&
			      granted == 0x0001 && pset_len == sizeof(big_pset) &&
			      *(uint32_t *)big_pset == 0 && *(uint32_t *)(big_pset + 4) == 0 &&
			      big_pset[8] == 0xCC,
			      "AccessCheck (-5 + 256B PRIVILEGE_SET preserves len=256): st=0x%x acc=0x%x g=0x%x len=%u",
			      st, acc_st, granted, pset_len);

			pset_len = 20;
			ac[4] = 0;
			st = svc_call("NtAccessCheck", ac, 8);
			CHECK(st == STATUS_ACCESS_VIOLATION,
			      "AccessCheck (NULL PrivilegeSet with len=20 -> ACCESS_VIOLATION): st=0x%x",
			      st);
		}

		a[0] = CURRENT_THREAD;
		a[1] = 5;
		a[2] = (uint64_t)(uintptr_t)&null_tok;
		a[3] = sizeof(null_tok);
		(void)svc_call("NtSetInformationThread", a, 4);
	}

	close_handle(tok);
}

static void test_process_token_replace(void)
{
	uint64_t custom = make_custom_token(TOKEN_PRIMARY, 0xCAFEBABEULL, 0);
	uint64_t pat[2] = { custom, 0 };
	uint64_t a[5], opened = 0;
	uint8_t stats[56];
	uint32_t ret = 0;
	int32_t st;

	/* Replace current process primary token via NtSetInformationProcess(ProcessAccessToken=9) */
	a[0] = CURRENT_PROCESS;
	a[1] = 9;
	a[2] = (uint64_t)(uintptr_t)pat;
	a[3] = sizeof(pat);
	st = svc_call("NtSetInformationProcess", a, 4);
	CHECK(st == STATUS_SUCCESS, "NtSetInformationProcess(ProcessAccessToken): 0x%x", st);

	/* Open it again and verify auth_id == 0xCAFEBABE */
	a[0] = CURRENT_PROCESS;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&opened;
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS && opened, "NtOpenProcessToken: st=0x%x h=0x%llx", st, (unsigned long long)opened);

	memset(stats, 0, sizeof(stats));
	a[0] = opened;
	a[1] = 10;
	a[2] = (uint64_t)(uintptr_t)stats;
	a[3] = sizeof(stats);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && *(uint64_t *)(stats + 8) == 0xCAFEBABEULL,
	      "Replaced process token auth_id=0x%llx",
	      (unsigned long long)*(uint64_t *)(stats + 8));

	close_handle(opened);
	close_handle(custom);
}

static void test_lowbox_anonymous_and_security_object(void)
{
	/* AppContainer SID S-1-15-2-10-20-30-40-50-60-70 */
	static const uint8_t SID_AC[40] = {
		1, 8, 0,0,0,0,0,15,
		2,0,0,0, 10,0,0,0, 20,0,0,0, 30,0,0,0,
		40,0,0,0, 50,0,0,0, 60,0,0,0, 70,0,0,0
	};
	/* Capability SID S-1-15-3-1 */
	static const uint8_t SID_CAP[16] = {
		1, 2, 0,0,0,0,0,15, 3,0,0,0, 1,0,0,0
	};
	/* Anonymous Logon SID S-1-5-7 */
	static const uint8_t SID_ANON[12] = {
		1, 1, 0,0,0,0,0,5, 7,0,0,0
	};
	uint64_t a[9];
	int32_t st;
	uint64_t th_tok = 0, base_tok = 0, lb_tok = 0, null_tok = 0;
	uint8_t buf[256];
	uint32_t ret = 0, val = 0;

	/* 1. NtImpersonateAnonymousToken -> thread token has S-1-5-7 */
	a[0] = CURRENT_THREAD;
	st = svc_call("NtImpersonateAnonymousToken", a, 1);
	CHECK(st == STATUS_SUCCESS, "NtImpersonateAnonymousToken: 0x%x", st);

	a[0] = CURRENT_THREAD;
	a[1] = 0x0008; /* TOKEN_QUERY */
	a[2] = 1;      /* OpenAsSelf */
	a[3] = (uint64_t)(uintptr_t)&th_tok;
	st = svc_call("NtOpenThreadToken", a, 4);
	CHECK(st == STATUS_SUCCESS && th_tok != 0, "OpenThreadToken(anon): 0x%x", st);

	memset(buf, 0, sizeof(buf));
	a[0] = th_tok;
	a[1] = 1; /* TokenUser */
	a[2] = (uint64_t)(uintptr_t)buf;
	a[3] = sizeof(buf);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	uint64_t sid_ptr = *(uint64_t *)buf;
	CHECK(st == STATUS_SUCCESS && sid_ptr != 0 &&
	      memcmp((const void *)(uintptr_t)sid_ptr, SID_ANON, sizeof(SID_ANON)) == 0,
	      "Anonymous token user SID is S-1-5-7: st=0x%x", st);
	close_handle(th_tok);

	/* Revert impersonation */
	a[0] = CURRENT_THREAD;
	a[1] = 5; /* ThreadImpersonationToken */
	a[2] = (uint64_t)(uintptr_t)&null_tok;
	a[3] = sizeof(null_tok);
	st = svc_call("NtSetInformationThread", a, 4);
	CHECK(st == STATUS_SUCCESS, "Revert anonymous impersonation: 0x%x", st);

	/* 2. NtCreateLowBoxToken + AppContainer metadata queries */
	a[0] = CURRENT_PROCESS;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&base_tok;
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS && base_tok != 0, "OpenProcessToken for LowBox: 0x%x", st);

	struct { uint64_t sid; uint32_t attrs; uint32_t pad; } cap = {
		(uint64_t)(uintptr_t)SID_CAP, 0x00000004, 0
	};
	a[0] = (uint64_t)(uintptr_t)&lb_tok;
	a[1] = base_tok;
	a[2] = 0x000F01FF;
	a[3] = 0; /* OA */
	a[4] = (uint64_t)(uintptr_t)SID_AC;
	a[5] = 1; /* CapabilityCount */
	a[6] = (uint64_t)(uintptr_t)&cap;
	a[7] = 0; /* HandleCount */
	a[8] = 0; /* Handles */
	st = svc_call("NtCreateLowBoxToken", a, 9);
	CHECK(st == STATUS_SUCCESS && lb_tok != 0, "NtCreateLowBoxToken: 0x%x h=0x%llx",
	      st, (unsigned long long)lb_tok);

	val = 0;
	a[0] = lb_tok; a[1] = 29; /* TokenIsAppContainer */
	a[2] = (uint64_t)(uintptr_t)&val; a[3] = sizeof(val); a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && val == 1, "TokenIsAppContainer == 1: st=0x%x val=%u", st, val);

	memset(buf, 0, sizeof(buf));
	a[1] = 31; /* TokenAppContainerSid */
	a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
	st = svc_call("NtQueryInformationToken", a, 5);
	sid_ptr = *(uint64_t *)buf;
	CHECK(st == STATUS_SUCCESS && sid_ptr != 0 &&
	      memcmp((const void *)(uintptr_t)sid_ptr, SID_AC, sizeof(SID_AC)) == 0,
	      "TokenAppContainerSid matches: st=0x%x", st);

	memset(buf, 0, sizeof(buf));
	a[1] = 30; /* TokenCapabilities */
	a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && *(uint32_t *)buf == 1,
	      "TokenCapabilities count == 1: st=0x%x cnt=%u", st, *(uint32_t *)buf);

	val = 0;
	a[1] = 32; /* TokenAppContainerNumber */
	a[2] = (uint64_t)(uintptr_t)&val; a[3] = sizeof(val);
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_SUCCESS && val > 0, "TokenAppContainerNumber > 0: st=0x%x val=%u", st, val);

	close_handle(lb_tok);
	close_handle(base_tok);

	/* 3. NtQuerySecurityObject + NtSetSecurityObject round-trip on an Event */
	uint64_t ev = 0;
	a[0] = (uint64_t)(uintptr_t)&ev; a[1] = 0x001F0003; a[2] = 0; a[3] = 1; a[4] = 0;
	st = svc_call("NtCreateEvent", a, 5);
	CHECK(st == STATUS_SUCCESS && ev != 0, "NtCreateEvent for SD test: 0x%x", st);

	ret = 0;
	a[0] = ev; a[1] = 0x7; a[2] = 0; a[3] = 0; a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQuerySecurityObject", a, 5);
	CHECK(st == STATUS_BUFFER_TOO_SMALL && ret >= 20,
	      "NtQuerySecurityObject size probe: st=0x%x ret=%u", st, ret);

	memset(buf, 0, sizeof(buf));
	a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
	st = svc_call("NtQuerySecurityObject", a, 5);
	CHECK(st == STATUS_SUCCESS && buf[0] == 1 && (*(uint16_t *)(buf + 2) & 0x8000) != 0,
	      "NtQuerySecurityObject default SD valid: st=0x%x rev=%u ctrl=0x%x",
	      st, buf[0], *(uint16_t *)(buf + 2));

	/* Set a custom self-relative SD with owner SID_EVERYONE */
	uint8_t custom_sd[64];
	memset(custom_sd, 0, sizeof(custom_sd));
	custom_sd[0] = 1;
	*(uint16_t *)(custom_sd + 2) = 0x8000; /* SE_SELF_RELATIVE */
	*(uint32_t *)(custom_sd + 4) = 20;     /* Owner offset */
	memcpy(custom_sd + 20, SID_EVERYONE, sizeof(SID_EVERYONE));
	a[0] = ev; a[1] = 0x1; a[2] = (uint64_t)(uintptr_t)custom_sd;
	st = svc_call("NtSetSecurityObject", a, 3);
	CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject: 0x%x", st);

	memset(buf, 0, sizeof(buf));
	a[0] = ev; a[1] = 0x1; a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQuerySecurityObject", a, 5);
	uint32_t own_off = *(uint32_t *)(buf + 4);
	CHECK(st == STATUS_SUCCESS && own_off >= 20 && own_off + sizeof(SID_EVERYONE) <= ret &&
	      memcmp(buf + own_off, SID_EVERYONE, sizeof(SID_EVERYONE)) == 0,
	      "NtQuerySecurityObject reads back set owner SID: st=0x%x off=%u", st, own_off);

	/* Partial NtSetSecurityObject(DACL_SECURITY_INFORMATION) preserves existing owner SID */
	{
		uint8_t dacl_sd[64];
		uint8_t *acl = dacl_sd + 20;
		uint16_t ace_sz = 8 + sizeof(SID_EVERYONE);
		uint16_t acl_sz = 8 + ace_sz;

		memset(dacl_sd, 0, sizeof(dacl_sd));
		dacl_sd[0] = 1;
		*(uint16_t *)(dacl_sd + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
		*(uint32_t *)(dacl_sd + 16) = 20;
		acl[0] = 2;
		*(uint16_t *)(acl + 2) = acl_sz;
		*(uint16_t *)(acl + 4) = 1;
		acl[8] = 0;
		*(uint16_t *)(acl + 10) = ace_sz;
		*(uint32_t *)(acl + 12) = 0x001F0003U;
		memcpy(acl + 16, SID_EVERYONE, sizeof(SID_EVERYONE));

		a[0] = ev; a[1] = 0x4; a[2] = (uint64_t)(uintptr_t)dacl_sd;
		st = svc_call("NtSetSecurityObject", a, 3);
		CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject(DACL only): 0x%x", st);

		memset(buf, 0, sizeof(buf));
		a[0] = ev; a[1] = 0x5; a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
		a[4] = (uint64_t)(uintptr_t)&ret;
		st = svc_call("NtQuerySecurityObject", a, 5);
		own_off = *(uint32_t *)(buf + 4);
		uint32_t dacl_off = *(uint32_t *)(buf + 16);
		CHECK(st == STATUS_SUCCESS && own_off >= 20 &&
		      own_off + sizeof(SID_EVERYONE) <= ret &&
		      memcmp(buf + own_off, SID_EVERYONE, sizeof(SID_EVERYONE)) == 0 &&
		      dacl_off >= 20 && dacl_off + acl_sz <= ret,
		      "Partial SetSecurityObject(DACL) preserves owner & stores DACL: st=0x%x own=%u dacl=%u",
		      st, own_off, dacl_off);
	}
	close_handle(ev);

	/* 4. NtSetUuidSeed */
	uint8_t seed[6] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC };
	a[0] = (uint64_t)(uintptr_t)seed;
	st = svc_call("NtSetUuidSeed", a, 1);
	CHECK(st == STATUS_SUCCESS, "NtSetUuidSeed: 0x%x", st);
}

static void test_lowbox_handle_pinning(void)
{
	/* AppContainer SID S-1-15-2-10-20-30-40-50-60-71 */
	static const uint8_t SID_AC_PIN[40] = {
		1, 8, 0,0,0,0,0,15,
		2,0,0,0, 10,0,0,0, 20,0,0,0, 30,0,0,0,
		40,0,0,0, 50,0,0,0, 60,0,0,0, 71,0,0,0
	};
	uint16_t w_dir[128], w_child_rel[32], w_child_full[160];
	uint16_t w_link_rel[32], w_link_full[160], w_target[32];
	struct ustr us_dir, us_child_rel, us_child_full;
	struct ustr us_link_rel, us_link_full, us_target;
	struct oattr oa;
	uint64_t a[9];
	uint64_t handles[3];
	uint64_t base_tok = 0, lb_tok = 0, dup_tok = 0, dup_h = 0;
	uint64_t dir_h = 0, child_h = 0, link_h = 0, probe_h = 0;
	int32_t st;

	make_ustr(&us_dir, w_dir, 128,
		  "\\Sessions\\1\\AppContainerNamedObjects\\GbLowBoxPinTest");
	make_ustr(&us_child_rel, w_child_rel, 32, "Child");
	make_ustr(&us_child_full, w_child_full, 160,
		  "\\Sessions\\1\\AppContainerNamedObjects\\GbLowBoxPinTest\\Child");
	make_ustr(&us_link_rel, w_link_rel, 32, "Link");
	make_ustr(&us_link_full, w_link_full, 160,
		  "\\Sessions\\1\\AppContainerNamedObjects\\GbLowBoxPinTest\\Link");
	make_ustr(&us_target, w_target, 32, "\\Device");

	/* Open base primary token */
	a[0] = CURRENT_PROCESS;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&base_tok;
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS && base_tok != 0,
	      "LowBox pin OpenProcessToken: 0x%x", st);

	/* Create temporary (non-permanent) directory, child directory, and child symlink */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &us_dir;
	oa.attrs = 0x40; /* OBJ_CASE_INSENSITIVE */
	a[0] = (uint64_t)(uintptr_t)&dir_h;
	a[1] = 0x000F000F; /* DIRECTORY_ALL_ACCESS */
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtCreateDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && dir_h != 0,
	      "LowBox pin create dir: 0x%x h=0x%llx", st, (unsigned long long)dir_h);

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.root = dir_h;
	oa.name = &us_child_rel;
	oa.attrs = 0x40;
	a[0] = (uint64_t)(uintptr_t)&child_h;
	a[1] = 0x000F000F;
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtCreateDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && child_h != 0,
	      "LowBox pin create child dir: 0x%x h=0x%llx", st, (unsigned long long)child_h);

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.root = dir_h;
	oa.name = &us_link_rel;
	oa.attrs = 0x40;
	a[0] = (uint64_t)(uintptr_t)&link_h;
	a[1] = 0x000F0001; /* SYMBOLIC_LINK_ALL_ACCESS */
	a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = (uint64_t)(uintptr_t)&us_target;
	st = svc_call("NtCreateSymbolicLinkObject", a, 4);
	CHECK(st == STATUS_SUCCESS && link_h != 0,
	      "LowBox pin create child symlink: 0x%x h=0x%llx", st, (unsigned long long)link_h);

	/* Pass all 3 handles into NtCreateLowBoxToken */
	handles[0] = dir_h;
	handles[1] = child_h;
	handles[2] = link_h;
	a[0] = (uint64_t)(uintptr_t)&lb_tok;
	a[1] = base_tok;
	a[2] = 0x000F01FF;
	a[3] = 0; /* OA */
	a[4] = (uint64_t)(uintptr_t)SID_AC_PIN;
	a[5] = 0; /* CapabilityCount */
	a[6] = 0; /* Capabilities */
	a[7] = 3; /* HandleCount */
	a[8] = (uint64_t)(uintptr_t)handles;
	st = svc_call("NtCreateLowBoxToken", a, 9);
	CHECK(st == STATUS_SUCCESS && lb_tok != 0,
	      "NtCreateLowBoxToken with 3 pinned handles: 0x%x h=0x%llx",
	      st, (unsigned long long)lb_tok);

	/* Close all original creator handles (mirrors winlogon.exe) */
	close_handle(link_h);
	close_handle(child_h);
	close_handle(dir_h);

	/* All 3 objects must remain linked and openable by name while LowBox token lives */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &us_dir;
	oa.attrs = 0x40;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0003; /* DIRECTORY_QUERY | DIRECTORY_TRAVERSE */
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned parent dir survives creator close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	oa.name = &us_child_full;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned child dir survives creator close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	oa.name = &us_link_full;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0001; /* SYMBOLIC_LINK_QUERY */
	st = svc_call("NtOpenSymbolicLinkObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned child symlink survives creator close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	/* Duplicate LowBox token (new token object via NtDuplicateToken) and close original */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	a[0] = lb_tok;
	a[1] = 0x000F01FF;
	a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = 0;
	a[4] = TOKEN_PRIMARY;
	a[5] = (uint64_t)(uintptr_t)&dup_tok;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_SUCCESS && dup_tok != 0,
	      "NtDuplicateToken(LowBox): 0x%x", st);

	/* Also duplicate handle to dup_tok via NtDuplicateObject */
	a[0] = CURRENT_PROCESS;
	a[1] = dup_tok;
	a[2] = CURRENT_PROCESS;
	a[3] = (uint64_t)(uintptr_t)&dup_h;
	a[4] = 0;
	a[5] = 0;
	a[6] = 2; /* DUPLICATE_SAME_ACCESS */
	st = svc_call("NtDuplicateObject", a, 7);
	CHECK(st == STATUS_SUCCESS && dup_h != 0,
	      "NtDuplicateObject(LowBox): 0x%x", st);

	/* Close original LowBox token; duplicated token must keep namespace pinned */
	close_handle(lb_tok);

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &us_dir;
	oa.attrs = 0x40;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0003;
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned parent dir survives original LowBox close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	oa.name = &us_child_full;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned child dir survives original LowBox close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	oa.name = &us_link_full;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0001;
	st = svc_call("NtOpenSymbolicLinkObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned child symlink survives original LowBox close: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	/* Close first handle to dup_tok; second handle dup_h still pins */
	close_handle(dup_tok);

	oa.name = &us_dir;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0003;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && probe_h != 0,
	      "Pinned parent dir survives while dup_h remains open: 0x%x", st);
	if (probe_h)
		close_handle(probe_h);

	/* Close final LowBox handle; non-permanent directory tree must unlink automatically */
	close_handle(dup_h);

	oa.name = &us_dir;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	a[1] = 0x0003;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND && probe_h == 0,
	      "Parent dir unlinked after last LowBox close (got 0x%x)", st);
	if (probe_h)
		close_handle(probe_h);

	oa.name = &us_child_full;
	probe_h = 0;
	a[0] = (uint64_t)(uintptr_t)&probe_h;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == (int32_t)0xC000003AU && probe_h == 0,
	      "Child dir path gone after last LowBox close (got 0x%x)", st);
	if (probe_h)
		close_handle(probe_h);

	close_handle(base_tok);
}

/* As AccessCheck on Windows 11: ERROR_NO_IMPERSONATION_TOKEN and ERROR_BAD_IMPERSONATION_LEVEL */
static void test_access_check_wants_impersonation(void)
{
	const uint64_t anonymous = make_custom_token(TOKEN_IMPERSONATION, 0x3334ULL, 0);
	struct sqos qos = { sizeof(qos), 0 /* SecurityAnonymous */, 0, 0, 0 };
	struct generic_map map = { 0x0001, 0x0002, 0x0004, 0x000F };
	uint32_t pset_len = 20, granted = 0;
	uint8_t sd[20] = { 1 }, pset[20];
	uint64_t primary = 0, nobody = 0;
	int32_t status = 0, st;
	struct oattr oa = { 0 };
	uint64_t a[8] = { CURRENT_PROCESS, 0x000F01FFU, (uint64_t)(uintptr_t)&primary };

	*(uint16_t *)(sd + 2) = 0x8000; /* SE_SELF_RELATIVE */
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS, "own token: 0x%x", st);
	oa.length = sizeof(oa);
	oa.sqos = &qos;
	a[0] = anonymous; a[1] = 0x000F01FFU; a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = 0; a[4] = TOKEN_IMPERSONATION; a[5] = (uint64_t)(uintptr_t)&nobody;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_SUCCESS, "anonymous copy: 0x%x", st);
	a[0] = (uint64_t)(uintptr_t)sd; a[1] = primary; a[2] = 1; a[3] = (uint64_t)(uintptr_t)&map;
	a[4] = (uint64_t)(uintptr_t)pset; a[5] = (uint64_t)(uintptr_t)&pset_len;
	a[6] = (uint64_t)(uintptr_t)&granted; a[7] = (uint64_t)(uintptr_t)&status;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK((uint32_t)st == 0xC000005CU, "access check with a primary token: 0x%x", st);
	a[1] = nobody;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK((uint32_t)st == 0xC00000A5U, "access check with an anonymous token: 0x%x", st);
}

static void test_anonymous_pseudo_token_access_check(void)
{
	uint64_t base_tok = 0, anon_tok = 0, zero = 0;
	struct sqos qos = { sizeof(qos), 0 /* SecurityAnonymous */, 0, 0, 0 };
	struct oattr oa;
	uint64_t a[8];
	uint8_t sd[64], ps[64], qbuf[16];
	uint32_t gm[4] = { 0x20001U, 0x20002U, 0x20000U, 0xF000FU };
	uint32_t psl = sizeof(ps), gr = 0, qlen = 0;
	int32_t ast = 0, st;

	a[0] = CURRENT_PROCESS; a[1] = 0x000F01FFU; a[2] = (uint64_t)(uintptr_t)&base_tok;
	st = svc_call("NtOpenProcessToken", a, 3);
	CHECK(st == STATUS_SUCCESS && base_tok != 0,
	      "anon pseudo-handle test OpenProcessToken: 0x%x", st);

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.sqos = &qos;
	a[0] = base_tok; a[1] = 0x000F01FFU; a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = 0; a[4] = TOKEN_IMPERSONATION; a[5] = (uint64_t)(uintptr_t)&anon_tok;
	st = svc_call("NtDuplicateToken", a, 6);
	CHECK(st == STATUS_SUCCESS && anon_tok != 0,
	      "NtDuplicateToken(SecurityAnonymous): 0x%x", st);

	a[0] = CURRENT_THREAD; a[1] = 5 /* ThreadImpersonationToken */;
	a[2] = (uint64_t)(uintptr_t)&anon_tok; a[3] = sizeof(anon_tok);
	st = svc_call("NtSetInformationThread", a, 4);
	CHECK(st == STATUS_SUCCESS,
	      "NtSetInformationThread(SecurityAnonymous): 0x%x", st);

	/* Self-relative SD: Owner=S-1-1-0, Group=Owner, DACL=[ALLOW 0x20001 S-1-1-0] */
	memset(sd, 0, sizeof(sd));
	sd[0] = 1;
	*(uint16_t *)(sd + 2) = 0x8004U;
	*(uint32_t *)(sd + 4) = 20;
	*(uint32_t *)(sd + 8) = 20;
	*(uint32_t *)(sd + 16) = 32;
	memcpy(sd + 20, SID_EVERYONE, sizeof(SID_EVERYONE));
	sd[32] = 2; *(uint16_t *)(sd + 34) = 28; *(uint16_t *)(sd + 36) = 1;
	sd[40] = 0; *(uint16_t *)(sd + 42) = 20;
	*(uint32_t *)(sd + 44) = 0x20001U;
	memcpy(sd + 48, SID_EVERYONE, sizeof(SID_EVERYONE));

	a[0] = (uint64_t)(uintptr_t)sd; a[1] = CURRENT_THREAD_TOKEN;
	a[2] = 0x02000000U; a[3] = (uint64_t)(uintptr_t)gm;
	a[4] = (uint64_t)(uintptr_t)ps; a[5] = (uint64_t)(uintptr_t)&psl;
	a[6] = (uint64_t)(uintptr_t)&gr; a[7] = (uint64_t)(uintptr_t)&ast;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_CANT_OPEN_ANONYMOUS,
	      "NtAccessCheck(-5) under SecurityAnonymous -> STATUS_CANT_OPEN_ANONYMOUS (0x%x)", st);

	a[1] = CURRENT_EFFECTIVE_TOKEN;
	st = svc_call("NtAccessCheck", a, 8);
	CHECK(st == STATUS_CANT_OPEN_ANONYMOUS,
	      "NtAccessCheck(-6) under SecurityAnonymous -> STATUS_CANT_OPEN_ANONYMOUS (0x%x)", st);

	a[0] = CURRENT_THREAD_TOKEN; a[1] = 9;
	a[2] = (uint64_t)(uintptr_t)qbuf; a[3] = 4; a[4] = (uint64_t)(uintptr_t)&qlen;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_CANT_OPEN_ANONYMOUS,
	      "NtQueryInformationToken(-5) under SecurityAnonymous -> STATUS_CANT_OPEN_ANONYMOUS (0x%x)", st);

	a[0] = CURRENT_EFFECTIVE_TOKEN;
	st = svc_call("NtQueryInformationToken", a, 5);
	CHECK(st == STATUS_CANT_OPEN_ANONYMOUS,
	      "NtQueryInformationToken(-6) under SecurityAnonymous -> STATUS_CANT_OPEN_ANONYMOUS (0x%x)", st);

	/* Revert impersonation */
	a[0] = CURRENT_THREAD; a[1] = 5;
	a[2] = (uint64_t)(uintptr_t)&zero; a[3] = sizeof(zero);
	svc_call("NtSetInformationThread", a, 4);

	close_handle(anon_tok);
	close_handle(base_tok);
}

static void test_boot_dir_security_and_token_sizing(void)
{
	static const uint8_t SID_SY[12] = {
		1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
	};
	static const uint8_t SID_BA[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0
	};
	static const uint8_t SID_RC[12] = {
		1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0
	};
	static const uint8_t SID_CO[12] = {
		1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0
	};
	static const uint8_t SID_LW[12] = {
		1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0
	};
	uint16_t wname[64];
	struct ustr us;
	struct oattr oa;
	uint64_t a[6];
	uint64_t dir_h = 0, ev_h = 0;
	uint8_t buf[512];
	uint32_t ret = 0;
	int32_t st;

	/* 1. \RPC Control exact Win11 SD & SecurityInformation filtering */
	make_ustr(&us, wname, 64, "\\RPC Control");
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &us;
	oa.attrs = 0x40U; /* OBJ_CASE_INSENSITIVE */
	a[0] = (uint64_t)(uintptr_t)&dir_h;
	a[1] = 0x20001U; /* READ_CONTROL | DIRECTORY_QUERY */
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && dir_h != 0,
	      "NtOpenDirectoryObject(\\RPC Control): st=0x%x h=0x%llx",
	      st, (unsigned long long)dir_h);

	if (dir_h) {
		/* 0x00: header only */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[0] = dir_h; a[1] = 0x00U;
		a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
		a[4] = (uint64_t)(uintptr_t)&ret;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 20U &&
		      *(uint16_t *)(buf + 2) == 0x8000U &&
		      *(uint32_t *)(buf + 4) == 0U && *(uint32_t *)(buf + 8) == 0U &&
		      *(uint32_t *)(buf + 12) == 0U && *(uint32_t *)(buf + 16) == 0U,
		      "\\RPC Control SD(0x00): st=0x%x len=%u ctrl=0x%x",
		      st, ret, *(uint16_t *)(buf + 2));

		/* 0x01: OWNER = BA (len=36, O=20) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x01U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 36U &&
		      *(uint16_t *)(buf + 2) == 0x8000U &&
		      *(uint32_t *)(buf + 4) == 20U && *(uint32_t *)(buf + 8) == 0U &&
		      memcmp(buf + 20, SID_BA, sizeof(SID_BA)) == 0,
		      "\\RPC Control SD(0x01 OWNER=BA): st=0x%x len=%u ctrl=0x%x",
		      st, ret, *(uint16_t *)(buf + 2));

		/* 0x02: GROUP = SY (len=32, G=20) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x02U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 32U &&
		      *(uint16_t *)(buf + 2) == 0x8000U &&
		      *(uint32_t *)(buf + 4) == 0U && *(uint32_t *)(buf + 8) == 20U &&
		      memcmp(buf + 20, SID_SY, sizeof(SID_SY)) == 0,
		      "\\RPC Control SD(0x02 GROUP=SY): st=0x%x len=%u ctrl=0x%x",
		      st, ret, *(uint16_t *)(buf + 2));

		/* 0x04: DACL (len=176, ctrl=0x8004, D=20, 7 ACEs incl. 4 OICIIO ACEs) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x04U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 176U &&
		      *(uint16_t *)(buf + 2) == 0x8004U &&
		      *(uint32_t *)(buf + 16) == 20U &&
		      *(uint16_t *)(buf + 20 + 4) == 7U,
		      "\\RPC Control SD(0x04 DACL): st=0x%x len=%u ctrl=0x%x aces=%u",
		      st, ret, *(uint16_t *)(buf + 2), *(uint16_t *)(buf + 24));
		if (st == STATUS_SUCCESS && ret == 176U) {
			const uint8_t *p = buf + 28;
			int ok_aces = 1;
			/* ACE 0: A;;0x2000f;;;WD */
			ok_aces &= (p[0] == 0 && p[1] == 0 && *(const uint32_t *)(p + 4) == 0x2000FU &&
				    memcmp(p + 8, SID_EVERYONE, 12) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 1: A;;0x2000f;;;RC */
			ok_aces &= (p[0] == 0 && p[1] == 0 && *(const uint32_t *)(p + 4) == 0x2000FU &&
				    memcmp(p + 8, SID_RC, 12) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 2: A;;0xf000f;;;BA */
			ok_aces &= (p[0] == 0 && p[1] == 0 && *(const uint32_t *)(p + 4) == 0xF000FU &&
				    memcmp(p + 8, SID_BA, 16) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 3: A;OICIIO;GXGWGR;;;WD */
			ok_aces &= (p[0] == 0 && p[1] == 0x0BU && *(const uint32_t *)(p + 4) == 0xE0000000U &&
				    memcmp(p + 8, SID_EVERYONE, 12) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 4: A;OICIIO;GXGWGR;;;RC */
			ok_aces &= (p[0] == 0 && p[1] == 0x0BU && *(const uint32_t *)(p + 4) == 0xE0000000U &&
				    memcmp(p + 8, SID_RC, 12) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 5: A;OICIIO;GA;;;BA */
			ok_aces &= (p[0] == 0 && p[1] == 0x0BU && *(const uint32_t *)(p + 4) == 0x10000000U &&
				    memcmp(p + 8, SID_BA, 16) == 0);
			p += *(const uint16_t *)(p + 2);
			/* ACE 6: A;OICIIO;GA;;;CO */
			ok_aces &= (p[0] == 0 && p[1] == 0x0BU && *(const uint32_t *)(p + 4) == 0x10000000U &&
				    memcmp(p + 8, SID_CO, 12) == 0);
			CHECK(ok_aces, "\\RPC Control DACL carries all 7 Win11 ACEs incl. 4 OICIIO");
		}

		/* 0x07: OWNER|GROUP|DACL (len=204, O=20, G=36, D=48) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x07U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 204U &&
		      *(uint16_t *)(buf + 2) == 0x8004U &&
		      *(uint32_t *)(buf + 4) == 20U && *(uint32_t *)(buf + 8) == 36U &&
		      *(uint32_t *)(buf + 12) == 0U && *(uint32_t *)(buf + 16) == 48U,
		      "\\RPC Control SD(0x07): st=0x%x len=%u ctrl=0x%x O=%u G=%u D=%u",
		      st, ret, *(uint16_t *)(buf + 2),
		      *(uint32_t *)(buf + 4), *(uint32_t *)(buf + 8), *(uint32_t *)(buf + 16));

		/* 0x10: LABEL (len=48, ctrl=0x8810, S=20, ML;;NW;;;LW) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x10U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 48U &&
		      *(uint16_t *)(buf + 2) == 0x8810U &&
		      *(uint32_t *)(buf + 12) == 20U &&
		      *(uint16_t *)(buf + 24) == 1U &&
		      buf[28] == 0x11U && *(uint32_t *)(buf + 32) == 1U &&
		      memcmp(buf + 36, SID_LW, sizeof(SID_LW)) == 0,
		      "\\RPC Control SD(0x10 LABEL=ML;;NW;;;LW): st=0x%x len=%u ctrl=0x%x",
		      st, ret, *(uint16_t *)(buf + 2));

		/* 0x17: OWNER|GROUP|DACL|LABEL (len=232, ctrl=0x8814, O=20 G=36 D=48 S=204) */
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[1] = 0x17U;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && ret == 232U &&
		      *(uint16_t *)(buf + 2) == 0x8814U &&
		      *(uint32_t *)(buf + 4) == 20U && *(uint32_t *)(buf + 8) == 36U &&
		      *(uint32_t *)(buf + 16) == 48U && *(uint32_t *)(buf + 12) == 204U,
		      "\\RPC Control SD(0x17): st=0x%x len=%u ctrl=0x%x O=%u G=%u D=%u S=%u",
		      st, ret, *(uint16_t *)(buf + 2),
		      *(uint32_t *)(buf + 4), *(uint32_t *)(buf + 8),
		      *(uint32_t *)(buf + 16), *(uint32_t *)(buf + 12));

		close_handle(dir_h);
		dir_h = 0;
	}

	/* 2. \BaseNamedObjects & \Sessions\1\BaseNamedObjects carry LABEL + O:BA G:SY */
	make_ustr(&us, wname, 64, "\\BaseNamedObjects");
	a[0] = (uint64_t)(uintptr_t)&dir_h;
	a[1] = 0x20001U;
	a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtOpenDirectoryObject", a, 3);
	CHECK(st == STATUS_SUCCESS && dir_h != 0,
	      "NtOpenDirectoryObject(\\BaseNamedObjects): st=0x%x", st);
	if (dir_h) {
		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[0] = dir_h; a[1] = 0x17U;
		a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
		a[4] = (uint64_t)(uintptr_t)&ret;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS && (*(uint16_t *)(buf + 2) & 0x8814U) == 0x8814U &&
		      *(uint32_t *)(buf + 4) == 20U &&
		      memcmp(buf + 20, SID_BA, sizeof(SID_BA)) == 0 &&
		      *(uint32_t *)(buf + 12) >= 20U,
		      "\\BaseNamedObjects SD(0x17) has O:BA + DACL + S:AI(ML): st=0x%x ctrl=0x%x",
		      st, *(uint16_t *)(buf + 2));
		close_handle(dir_h);
		dir_h = 0;
	}

	/* 3. NtSetSecurityObject preserves GROUP + LABEL + SACL flags when updating DACL */
	a[0] = (uint64_t)(uintptr_t)&ev_h; a[1] = 0x001F0003U; a[2] = 0; a[3] = 1; a[4] = 0;
	st = svc_call("NtCreateEvent", a, 5);
	CHECK(st == STATUS_SUCCESS && ev_h != 0, "CreateEvent for GROUP/LABEL SD test: 0x%x", st);
	if (ev_h) {
		uint8_t set_sd[128];
		uint8_t *p;

		/* Set GROUP=BA + LABEL=ML;;NW;;;LW with SE_SACL_AUTO_INHERITED */
		memset(set_sd, 0, sizeof(set_sd));
		set_sd[0] = 1;
		*(uint16_t *)(set_sd + 2) = 0x8810U; /* SE_SELF_RELATIVE | SE_SACL_AUTO_INHERITED | SE_SACL_PRESENT */
		*(uint32_t *)(set_sd + 8) = 20U;     /* Group */
		*(uint32_t *)(set_sd + 12) = 36U;    /* SACL */
		memcpy(set_sd + 20, SID_BA, sizeof(SID_BA));
		p = set_sd + 36;
		p[0] = 2; *(uint16_t *)(p + 2) = 28U; *(uint16_t *)(p + 4) = 1U;
		p[8] = 0x11U; *(uint16_t *)(p + 10) = 20U; *(uint32_t *)(p + 12) = 1U;
		memcpy(p + 16, SID_LW, sizeof(SID_LW));
		a[0] = ev_h; a[1] = 0x12U; /* GROUP | LABEL */
		a[2] = (uint64_t)(uintptr_t)set_sd;
		st = svc_call("NtSetSecurityObject", a, 3);
		CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject(GROUP|LABEL): 0x%x", st);

		/* Now update DACL only and verify GROUP + LABEL + AI flag survive */
		memset(set_sd, 0, sizeof(set_sd));
		set_sd[0] = 1;
		*(uint16_t *)(set_sd + 2) = 0x8004U;
		*(uint32_t *)(set_sd + 16) = 20U;
		p = set_sd + 20;
		p[0] = 2; *(uint16_t *)(p + 2) = 28U; *(uint16_t *)(p + 4) = 1U;
		p[8] = 0; *(uint16_t *)(p + 10) = 20U; *(uint32_t *)(p + 12) = 0x1F0003U;
		memcpy(p + 16, SID_EVERYONE, sizeof(SID_EVERYONE));
		a[0] = ev_h; a[1] = 0x04U;
		a[2] = (uint64_t)(uintptr_t)set_sd;
		st = svc_call("NtSetSecurityObject", a, 3);
		CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject(DACL only): 0x%x", st);

		memset(buf, 0, sizeof(buf));
		ret = 0;
		a[0] = ev_h; a[1] = 0x16U; /* GROUP | DACL | LABEL */
		a[2] = (uint64_t)(uintptr_t)buf; a[3] = sizeof(buf);
		a[4] = (uint64_t)(uintptr_t)&ret;
		st = svc_call("NtQuerySecurityObject", a, 5);
		CHECK(st == STATUS_SUCCESS &&
		      *(uint16_t *)(buf + 2) == 0x8814U &&
		      *(uint32_t *)(buf + 8) == 20U &&
		      memcmp(buf + 20, SID_BA, sizeof(SID_BA)) == 0 &&
		      *(uint32_t *)(buf + 16) == 36U &&
		      *(uint32_t *)(buf + 12) == 64U &&
		      buf[64 + 8] == 0x11U,
		      "Partial SetSecurityObject(DACL) preserves GROUP+LABEL+S:AI: st=0x%x ctrl=0x%x G=%u D=%u S=%u",
		      st, *(uint16_t *)(buf + 2),
		      *(uint32_t *)(buf + 8), *(uint32_t *)(buf + 16), *(uint32_t *)(buf + 12));

		close_handle(ev_h);
	}

	/* 4. TokenElevation (20): exact Win11 STATUS_INFO_LENGTH_MISMATCH for len != 4 */
	{
		uint8_t tbuf[8];
		uint32_t rl = 0;

		memset(tbuf, 0, sizeof(tbuf));
		a[0] = CURRENT_PROCESS_TOKEN; a[1] = 20U;
		a[2] = (uint64_t)(uintptr_t)tbuf; a[3] = 0U; a[4] = (uint64_t)(uintptr_t)&rl;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_INFO_LENGTH_MISMATCH && rl == 4U,
		      "TokenElevation(len=0) -> INFO_LENGTH_MISMATCH rl=4 (st=0x%x rl=%u)", st, rl);

		rl = 0; a[3] = 1U;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_INFO_LENGTH_MISMATCH && rl == 4U,
		      "TokenElevation(len=1) -> INFO_LENGTH_MISMATCH rl=4 (st=0x%x rl=%u)", st, rl);

		rl = 0; a[3] = 8U;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_INFO_LENGTH_MISMATCH && rl == 4U,
		      "TokenElevation(len=8) -> INFO_LENGTH_MISMATCH rl=4 (st=0x%x rl=%u)", st, rl);

		rl = 0; a[3] = 4U;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_SUCCESS && rl == 4U,
		      "TokenElevation(len=4) -> SUCCESS rl=4 (st=0x%x rl=%u)", st, rl);
	}

	/* 5. TokenHasRestrictions (21): 1-byte BOOLEAN */
	{
		uint8_t tbuf[4];
		uint32_t rl = 0;

		memset(tbuf, 0xCC, sizeof(tbuf));
		a[0] = CURRENT_PROCESS_TOKEN; a[1] = 21U;
		a[2] = (uint64_t)(uintptr_t)tbuf; a[3] = 0U; a[4] = (uint64_t)(uintptr_t)&rl;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_BUFFER_TOO_SMALL && rl == 1U,
		      "TokenHasRestrictions(len=0) -> BUFFER_TOO_SMALL rl=1 (st=0x%x rl=%u)", st, rl);

		rl = 0; a[3] = 1U;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_SUCCESS && rl == 1U && tbuf[0] == 0U && tbuf[1] == 0xCCU,
		      "TokenHasRestrictions(len=1) -> SUCCESS rl=1 val=%u (st=0x%x)", tbuf[0], st);

		rl = 0; a[3] = 4U;
		st = svc_call("NtQueryInformationToken", a, 5);
		CHECK(st == STATUS_SUCCESS && rl == 1U,
		      "TokenHasRestrictions(len=4) -> SUCCESS rl=1 (st=0x%x rl=%u)", st, rl);
	}
}

/* Reads a new object's descriptor back and compares it with what Windows 11 stores. */
static void check_creator_sd(uint64_t h, const char *what, const uint32_t want[3])
{
	uint64_t a[8] = { 0 };
	uint8_t out[512];
	uint32_t ret = 0, dacl, off, i;
	int32_t st;

	memset(out, 0, sizeof(out));
	a[0] = h; a[1] = 0x7; a[2] = (uint64_t)(uintptr_t)out; a[3] = sizeof(out);
	a[4] = (uint64_t)(uintptr_t)&ret;
	st = svc_call("NtQuerySecurityObject", a, 5);
	CHECK(st == STATUS_SUCCESS && *(uint16_t *)(out + 2) == 0x8004U,
	      "%s: descriptor of the creator: st=0x%x ctrl=0x%x", what, st, *(uint16_t *)(out + 2));
	CHECK(*(uint32_t *)(out + 4) >= 20 && *(uint32_t *)(out + 8) >= 20,
	      "%s: owner and group come from the token", what);
	dacl = *(uint32_t *)(out + 16);
	CHECK(dacl >= 20 && dacl + 8 < sizeof(out) && *(uint16_t *)(out + dacl + 4) == 3U,
	      "%s: three entries: dacl=%u", what, dacl);
	if (dacl < 20 || dacl + 8 >= sizeof(out))
		return;
	for (i = 0, off = dacl + 8; i < 3 && off + 8 < sizeof(out); i++) {
		CHECK(*(uint32_t *)(out + off + 4) == want[i], "%s: entry %u mask 0x%x, want 0x%x",
		      what, i, *(uint32_t *)(out + off + 4), want[i]);
		off += *(uint16_t *)(out + off + 2);
	}
}

/* An object keeps the access list it is created with; masks as measured on Windows 11. */
static void test_creator_security_descriptor(void)
{
	/* GENERIC_ALL; SYNCHRONIZE | 2; GENERIC_ALL that is only there to be inherited */
	static const uint32_t given[3] = { 0x10000000U, 0x00100002U, 0x10000000U };
	static const uint8_t flags[3] = { 0x00, 0x00, 0x0B };
	static const uint32_t event_masks[3] = { 0x001F0003U, 0x00100002U, 0x10000000U };
	static const uint32_t section_masks[3] = { 0x000F001FU, 0x00000002U, 0x10000000U };
	const uint16_t ace_size = 8 + sizeof(SID_EVERYONE);
	uint8_t sd[128];
	uint8_t *acl = sd + 20, *ace = acl + 8;
	uint64_t a[8] = { 0 }, h = 0, size = 4096;
	struct oattr oa;
	int32_t st;
	int i;

	memset(sd, 0, sizeof(sd));
	sd[0] = 1;
	*(uint16_t *)(sd + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
	*(uint32_t *)(sd + 16) = 20;
	acl[0] = 2;
	*(uint16_t *)(acl + 2) = (uint16_t)(8 + 3 * ace_size);
	*(uint16_t *)(acl + 4) = 3;
	for (i = 0; i < 3; i++, ace += ace_size) {
		ace[1] = flags[i];
		*(uint16_t *)(ace + 2) = ace_size;
		*(uint32_t *)(ace + 4) = given[i];
		memcpy(ace + 8, SID_EVERYONE, sizeof(SID_EVERYONE));
	}
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.sd = sd;

	a[0] = (uint64_t)(uintptr_t)&h; a[1] = 0x001F0003; a[2] = (uint64_t)(uintptr_t)&oa;
	st = svc_call("NtCreateEvent", a, 5);
	CHECK(st == STATUS_SUCCESS, "NtCreateEvent with a descriptor: 0x%x", st);
	if (st == STATUS_SUCCESS) {
		check_creator_sd(h, "event", event_masks);
		close_handle(h);
	}

	memset(a, 0, sizeof(a));
	h = 0;
	a[0] = (uint64_t)(uintptr_t)&h; a[1] = 0x000F001F; a[2] = (uint64_t)(uintptr_t)&oa;
	a[3] = (uint64_t)(uintptr_t)&size; a[4] = 0x04; a[5] = 0x08000000;
	st = svc_call("NtCreateSection", a, 7);
	CHECK(st == STATUS_SUCCESS, "NtCreateSection with a descriptor: 0x%x", st);
	if (st == STATUS_SUCCESS) {
		check_creator_sd(h, "section", section_masks);
		close_handle(h);
	}
}

#define TEB_IS_IMPERSONATING 0x179c

/* The kernel tells a program in its TEB whether a thread impersonates, as measured on Windows 11 */
static void test_teb_is_impersonating(void)
{
	static _Alignas(4096) uint8_t teb[0x2000];
	volatile uint32_t *flag = (volatile uint32_t *)(teb + TEB_IS_IMPERSONATING);
	struct gb_handle_op op = { .op = GB_HANDLE_OP_REGISTER_THREAD,
				   .handle = (uint64_t)(uintptr_t)teb };
	uint64_t token = make_custom_token(TOKEN_IMPERSONATION, 0x7eb7eb, 0), handle;
	uint64_t a[4] = { CURRENT_THREAD, 5, (uint64_t)(uintptr_t)&handle, sizeof(handle) };
	static const struct {
		int token; /* 1: a token, 0: none, -1: a bad handle */
		uint32_t before, after;
		const char *what;
	} steps[] = {
		{ 1, 0, 1, "a token sets it" },
		{ 1, 0x55, 1, "every token sets it" },
		{ -1, 1, 1, "a bad handle leaves it alone" },
		{ 0, 1, 0, "giving up the token clears it" },
		{ 0, 0x55, 0x55, "without a token it is left alone" },
	};
	uint32_t i;

	CHECK(ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == STATUS_SUCCESS && token,
	      "Register a TEB: 0x%x", op.nt_status);
	for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		int32_t st;

		*flag = steps[i].before;
		handle = steps[i].token > 0 ? token : steps[i].token ? 0x7ffc : 0;
		st = svc_call("NtSetInformationThread", a, 4);
		CHECK((steps[i].token < 0) == (st != STATUS_SUCCESS) && *flag == steps[i].after,
		      "TEB.IsImpersonating, %s: st=0x%x flag=0x%x", steps[i].what, st, *flag);
	}
	close_handle(token);
}

/* The token of the first system process, as the Windows 11 kernel makes it: "e" is enabled. The service
 * manager refuses services that require a privilege this token does not have.
 */
static int compare_system_privileges(void)
{
	static const char expected[] = "2 3 4e 5 7e 8 9 10 11e 12 13e 14e 15e 16e 17 18 19 20e 21e 22 23e 25 28 "
				       "29e 30e 31 32 33e 34e 35e 36e ";
	struct gb_handle_op op = { .op = GB_HANDLE_OP_SYSTEM_PROCESS };
	struct __attribute__((packed)) {
		uint32_t count;
		struct luid_and_attrs p[64];
	} privs = { 0 };
	uint32_t got = 0, i;
	uint64_t a[5] = { CURRENT_PROCESS_TOKEN, 3 /* TokenPrivileges */, (uint64_t)(uintptr_t)&privs,
			  sizeof(privs), (uint64_t)(uintptr_t)&got };
	char text[sizeof(expected) * 2] = "";
	size_t used = 0;

	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status != STATUS_SUCCESS ||
	    svc_call("NtQueryInformationToken", a, 5) != STATUS_SUCCESS)
		return 2;
	for (i = 0; i < privs.count && i < 64 && used < sizeof(text) - 8; i++)
		used += snprintf(text + used, sizeof(text) - used, "%u%s ", (unsigned int)privs.p[i].luid,
				 privs.p[i].attrs == (SE_PRIV_ENABLED_BY_DEFAULT | SE_PRIV_ENABLED) ? "e" : "");
	if (!strcmp(text, expected))
		return 0;
	fprintf(stderr, "system token: %s\n", text);
	return 1;
}

static void test_system_privileges(void)
{
	int result = -1;
	pid_t child = fork(); /* the token stays with the process */

	if (!child)
		_exit(compare_system_privileges());
	waitpid(child, &result, 0);
	CHECK(result == 0, "the system token has the privileges of Windows: %d", result);
}

/*
 * Checks with an audit are for services: the process needs the right to write audits, the client it acts for does not have
 * it. An ordinary program is refused, which samples/privileged_calls has.
 */
static int check_audited(void)
{
	/* Everybody may read (1), nobody write (2) */
	static const uint32_t security[] = { 0x80040001, 0, 0, 0, 20, 0x001C0002, 1, 0x00140000, 1, 0x0101, 0x01000000, 0 };
	static const uint32_t map[4] = { 1, 2, 0, 3 };
	static const struct {
		uint32_t wanted, granted;
		int32_t answer;
	} steps[] = { { 0x80000000U, 1, STATUS_SUCCESS }, { 0x40000000U, 0, STATUS_ACCESS_DENIED } };
	struct gb_handle_op op = { .op = GB_HANDLE_OP_SYSTEM_PROCESS };
	uint64_t client = make_custom_token(TOKEN_IMPERSONATION, 0x3333ULL, 0);
	uint64_t act[4] = { CURRENT_THREAD, 5 /* ThreadImpersonationToken */, (uint64_t)(uintptr_t)&client, sizeof(client) };
	uint64_t opened[12] = { 0 };
	uint32_t granted, i;
	int32_t answer;
	uint8_t later;

	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status || svc_call("NtSetInformationThread", act, 4))
		return 2;
	for (i = 0; i < 2; i++) {
		uint64_t a[11] = { [4] = (uint64_t)(uintptr_t)security, [5] = steps[i].wanted, [6] = (uint64_t)(uintptr_t)map,
				   [8] = (uint64_t)(uintptr_t)&granted, [9] = (uint64_t)(uintptr_t)&answer,
				   [10] = (uint64_t)(uintptr_t)&later };
		int32_t st;

		granted = 0x55;
		answer = -1;
		later = 0x55;
		st = svc_call("NtAccessCheckAndAuditAlarm", a, 11);
		if (st || answer != steps[i].answer || granted != steps[i].granted || later) {
			fprintf(stderr, "audited check %u: st=0x%x answer=0x%x granted=0x%x later=%u\n", i, st, answer, granted, later);
			return 3;
		}
	}
	later = 0x55;
	opened[4] = (uint64_t)(uintptr_t)security;
	opened[5] = client;
	opened[11] = (uint64_t)(uintptr_t)&later;
	return svc_call("NtOpenObjectAuditAlarm", opened, 12) || later ? 4 : 0;
}

static void test_audited(void)
{
	int result = -1;
	pid_t child = fork(); /* it becomes the system */

	if (!child)
		_exit(check_audited());
	waitpid(child, &result, 0);
	CHECK(result == 0, "checks with an audit in a service: %d", result);
}

/* ---- Security attributes: sizes and errors as measured on Windows 11 ---- */

#define ATTR_CLASS         39U /* TokenSecurityAttributes */
#define ATTR_UINT64        2U
#define ATTR_STRING        3U
#define ATTR_OP_REPLACE_ALL 1U
#define ATTR_OP_ADD        2U
#define ATTR_OP_DELETE     3U
#define ATTR_OP_REPLACE    4U

struct ustr16 {
	uint16_t len;
	uint16_t max;
	uint32_t pad;
	uint64_t buf;
};

struct sec_attr {
	struct ustr16 name;
	uint16_t type;
	uint16_t reserved;
	uint32_t flags;
	uint32_t count;
	uint32_t pad;
	uint64_t values;
};

struct sec_attrs {
	uint16_t version;
	uint16_t reserved;
	uint32_t count;
	uint64_t attrs;
};

static struct ustr16 text16(uint16_t *store, const char *text)
{
	struct ustr16 u = { 0 };
	size_t i;

	for (i = 0; text[i]; i++)
		store[i] = (uint8_t)text[i];
	u.len = u.max = (uint16_t)(i * 2U);
	u.buf = (uint64_t)(uintptr_t)store;
	return u;
}

static int32_t set_attr(uint64_t tok, uint32_t op, const struct sec_attr *attr)
{
	struct sec_attrs list = { 1, 0, attr ? 1U : 0U, (uint64_t)(uintptr_t)attr };
	uint64_t info[2] = { (uint64_t)(uintptr_t)&list, (uint64_t)(uintptr_t)&op };
	uint64_t a[4] = { tok, ATTR_CLASS, (uint64_t)(uintptr_t)info, sizeof(info) };

	if (!attr)
		info[0] = 0;
	return svc_call("NtSetInformationToken", a, 4);
}

static int32_t get_attrs(uint64_t tok, uint8_t *buf, uint32_t len, uint32_t *need)
{
	uint64_t a[5] = { tok, ATTR_CLASS, (uint64_t)(uintptr_t)buf, len, (uint64_t)(uintptr_t)need };

	return svc_call("NtQueryInformationToken", a, 5);
}

static int32_t find_attr(uint64_t tok, const char *name, uint8_t *buf, uint32_t len, uint32_t *need)
{
	uint16_t store[64];
	struct ustr16 u = text16(store, name);
	uint64_t a[6] = { tok, (uint64_t)(uintptr_t)&u, 1, (uint64_t)(uintptr_t)buf, len,
			  (uint64_t)(uintptr_t)need };

	return svc_call("NtQuerySecurityAttributesToken", a, 6);
}

/* A condition on an attribute: its name, then `tail`, more of the byte code */
static uint32_t put_condition(uint8_t *cond, const char *name, const uint8_t *tail, uint32_t tail_len)
{
	uint32_t n = 5, i;

	memcpy(cond, "artx\xF8", 5);
	*(uint32_t *)(void *)(cond + n) = 2U * (uint32_t)strlen(name);
	n += 4;
	for (i = 0; name[i]; i++, n += 2)
		*(uint16_t *)(void *)(cond + n) = (uint8_t)name[i];
	memcpy(cond + n, tail, tail_len);
	return (n + tail_len + 3U) & ~3U;
}

/* What everyone gets who may read under a condition */
static uint32_t check_condition(uint64_t tok, const char *name, const uint8_t *tail, uint32_t tail_len)
{
	static const uint8_t everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
	uint32_t map[4] = { 1, 2, 4, 7 }, granted = 0, plen;
	uint8_t sd[192] = { 1 }, pset[128], cond[96] = { 0 }, *ace = sd + 28;
	uint32_t n = put_condition(cond, name, tail, tail_len);
	int32_t acc = 0, st;

	*(uint16_t *)(sd + 2) = 0x8004;
	*(uint32_t *)(sd + 16) = 20;
	sd[20] = 4;
	*(uint16_t *)(sd + 22) = (uint16_t)(8U + 8U + sizeof(everyone) + n);
	*(uint16_t *)(sd + 24) = 1;
	ace[0] = 9; /* ACCESS_ALLOWED_CALLBACK_ACE */
	*(uint16_t *)(ace + 2) = (uint16_t)(8U + sizeof(everyone) + n);
	*(uint32_t *)(ace + 4) = 1;
	memcpy(ace + 8, everyone, sizeof(everyone));
	memcpy(ace + 8 + sizeof(everyone), cond, n);

	plen = sizeof(pset);
	{
		uint64_t a[8] = { (uint64_t)(uintptr_t)sd, tok, 1, (uint64_t)(uintptr_t)map,
				  (uint64_t)(uintptr_t)pset, (uint64_t)(uintptr_t)&plen,
				  (uint64_t)(uintptr_t)&granted, (uint64_t)(uintptr_t)&acc };

		st = svc_call("NtAccessCheck", a, 8);
	}
	return st == STATUS_SUCCESS && acc == STATUS_SUCCESS ? granted : 0U;
}

/* Everyone may read if the token's own GB://Level is 7 */
static uint32_t check_attr_access(uint64_t tok)
{
	static const uint8_t is_seven[12] = { 0x04, 7, 0, 0, 0, 0, 0, 0, 0, 3, 2, 0x80 }; /* Int64, == */

	return check_condition(tok, "gb://level", is_seven, sizeof(is_seven));
}

/* Attributes that stand alone, and the one of the system: descriptors of notifications ask for it. */
static void test_lone_attributes(uint64_t tok)
{
	static const uint8_t none[1] = { 0 }, no[1] = { 0xA2 }, exists[1] = { 0x87 };
	static const char multi[] = "WIN://ISMULTISESSIONSKU";

	CHECK(check_condition(tok, multi, none, 0) == 1U && check_condition(tok, multi, no, 1) == 0U &&
	      check_condition(tok, multi, exists, 1) == 1U, "several users can be signed in, as on Windows 11 Pro");
	CHECK(check_condition(tok, "GB://Level", none, 0) == 1U && check_condition(tok, "GB://Level", no, 1) == 0U,
	      "a number that is not 0 is true");
	CHECK(check_condition(tok, "GB://Names", none, 0) == 1U, "and so are several values");
	CHECK(check_condition(tok, "GB://None", none, 0) == 0U && check_condition(tok, "GB://None", no, 1) == 0U,
	      "an attribute that is not there is neither true nor false");
}

static uint64_t duplicate(uint64_t tok, uint32_t type)
{
	struct { uint32_t len, level; uint8_t mode, effective; uint16_t pad; } q = { 12, 2, 0, 0, 0 };
	struct { uint32_t len, pad; uint64_t root, name; uint32_t attrs, pad2; uint64_t sd, sqos; } oa = {
		sizeof(oa), 0, 0, 0, 0, 0, 0, (uint64_t)(uintptr_t)&q
	};
	uint64_t h = 0;
	uint64_t a[6] = { tok, 0x000F01FF, (uint64_t)(uintptr_t)&oa, 0, type, (uint64_t)(uintptr_t)&h };

	return svc_call("NtDuplicateToken", a, 6) == STATUS_SUCCESS ? h : 0;
}

static void test_security_attributes(void)
{
	uint8_t buf[512], small[16];
	struct sec_attrs *out = (struct sec_attrs *)buf;
	struct sec_attr *got = (struct sec_attr *)(buf + sizeof(*out)), at = { 0 };
	uint16_t name[64], text1[16], text2[16];
	struct ustr16 texts[2];
	uint64_t numbers[2] = { 7, 9 }, base = 0, tok, imp, weak = 0;
	uint32_t need = 0, need2 = 0;
	struct gb_handle_op op = { .op = GB_HANDLE_OP_SYSTEM_PROCESS };
	int32_t st;

	{
		uint64_t a[3] = { CURRENT_PROCESS, 0x000F01FF, (uint64_t)(uintptr_t)&base };

		(void)svc_call("NtOpenProcessToken", a, 3);
	}
	tok = duplicate(base, TOKEN_PRIMARY);
	CHECK(tok != 0, "a token of our own to change");
	st = set_attr(tok, ATTR_OP_REPLACE_ALL, NULL);
	CHECK(st == STATUS_PRIVILEGE_NOT_HELD, "an administrator may not change attributes: 0x%x", st);
	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status != STATUS_SUCCESS) {
		CHECK(0, "become a system process: 0x%x", op.nt_status);
		return;
	}
	st = set_attr(tok, ATTR_OP_REPLACE_ALL, NULL);
	CHECK(st == STATUS_SUCCESS, "remove all attributes: 0x%x", st);
	st = get_attrs(tok, buf, sizeof(buf), &need);
	CHECK(st == STATUS_SUCCESS && need == 0x10 && out->version == 1 && !out->count,
	      "a token without attributes: 0x%x need 0x%x", st, need);

	at.name = text16(name, "GB://Level");
	at.type = ATTR_UINT64;
	at.flags = 0x40;
	at.count = 1;
	at.values = (uint64_t)(uintptr_t)numbers;
	CHECK((st = set_attr(tok, ATTR_OP_ADD, &at)) == STATUS_SUCCESS, "add an attribute: 0x%x", st);
	CHECK((st = set_attr(tok, ATTR_OP_ADD, &at)) == STATUS_OBJECT_NAME_COLLISION,
	      "the same value again: 0x%x", st);

	/* 0x10 + 0x28, the name of 20 bytes, the number aligned to 8 */
	st = get_attrs(tok, small, sizeof(small), &need);
	CHECK(st == STATUS_BUFFER_TOO_SMALL && need == 0x58, "size: 0x%x need 0x%x", st, need);
	memset(buf, 0xcc, sizeof(buf));
	st = get_attrs(tok, buf, need, &need2);
	CHECK(st == STATUS_SUCCESS && need2 == need && out->count == 1 &&
	      out->attrs == (uint64_t)(uintptr_t)got && got->name.len == 20 &&
	      got->name.buf == (uint64_t)(uintptr_t)(buf + 0x38) &&
	      !memcmp(buf + 0x38, name, 20) && got->type == ATTR_UINT64 && got->flags == 0x40 &&
	      got->count == 1 && got->values == (uint64_t)(uintptr_t)(buf + 0x50) &&
	      *(uint64_t *)(buf + 0x50) == 7, "what was added comes back: 0x%x", st);

	at.name = text16(name, "GB://Names");
	at.type = ATTR_STRING;
	at.flags = 0;
	at.count = 2;
	texts[0] = text16(text1, "one");
	texts[1] = text16(text2, "three");
	at.values = (uint64_t)(uintptr_t)texts;
	CHECK((st = set_attr(tok, ATTR_OP_REPLACE, &at)) == STATUS_SUCCESS, "add strings: 0x%x", st);
	st = find_attr(tok, "gb://names", buf, sizeof(buf), &need);
	CHECK(st == STATUS_SUCCESS && need == 0x80 && got->count == 2 &&
	      ((struct ustr16 *)(uintptr_t)got->values)[1].len == 10 &&
	      ((struct ustr16 *)(uintptr_t)got->values)[1].buf == (uint64_t)(uintptr_t)(buf + 0x76) &&
	      !memcmp(buf + 0x70, text1, 6) && !memcmp(buf + 0x76, text2, 10),
	      "strings by name, whatever the case: 0x%x need 0x%x", st, need);
	need = 1;
	st = find_attr(tok, "GB://None", buf, sizeof(buf), &need);
	CHECK(st == STATUS_NOT_FOUND && need == 0, "an unknown name: 0x%x need 0x%x", st, need);

	/* Copies keep them, and access rules can ask for them. */
	imp = duplicate(tok, TOKEN_IMPERSONATION);
	CHECK(imp && find_attr(imp, "GB://Level", buf, sizeof(buf), &need) == STATUS_SUCCESS,
	      "a copy has the attributes, too");
	CHECK(check_attr_access(imp) == 1U, "a rule for GB://Level == 7 lets this token in");
	test_lone_attributes(imp);
	at.name = text16(name, "GB://Level");
	at.type = ATTR_UINT64;
	at.count = 1;
	at.values = (uint64_t)(uintptr_t)&numbers[1];
	CHECK((st = set_attr(imp, ATTR_OP_REPLACE, &at)) == STATUS_SUCCESS, "another level: 0x%x", st);
	CHECK(check_attr_access(imp) == 0U, "and keeps it out with another level");
	st = find_attr(tok, "GB://Level", buf, sizeof(buf), &need);
	CHECK(st == STATUS_SUCCESS && *(uint64_t *)(uintptr_t)got->values == 7,
	      "the original keeps its own value: 0x%x", st);

	at.count = 0;
	CHECK((st = set_attr(imp, ATTR_OP_DELETE, &at)) == STATUS_SUCCESS, "delete: 0x%x", st);
	CHECK((st = set_attr(imp, ATTR_OP_DELETE, &at)) == STATUS_NOT_FOUND, "delete again: 0x%x", st);
	CHECK((st = set_attr(imp, ATTR_OP_ADD, &at)) == STATUS_INVALID_PARAMETER,
	      "add without a value: 0x%x", st);
	at.count = 1;
	CHECK((st = set_attr(imp, 9, &at)) == STATUS_INVALID_PARAMETER, "operation 9: 0x%x", st);
	CHECK((st = set_attr(imp, ATTR_OP_ADD, NULL)) == STATUS_INVALID_PARAMETER,
	      "add without a list: 0x%x", st);
	at.type = 9;
	CHECK((st = set_attr(imp, ATTR_OP_ADD, &at)) == STATUS_NOT_SUPPORTED, "type 9: 0x%x", st);
	at.type = ATTR_UINT64;
	{
		uint64_t a[3] = { CURRENT_PROCESS, 0x0008, (uint64_t)(uintptr_t)&weak };

		(void)svc_call("NtOpenProcessToken", a, 3);
	}
	CHECK((st = set_attr(weak, ATTR_OP_ADD, &at)) == STATUS_ACCESS_DENIED,
	      "a handle without the right to change: 0x%x", st);
	close_handle(weak);
	close_handle(imp);
	close_handle(tok);
	close_handle(base);
}

/* A self-relative descriptor that has nothing but one label, as Windows 11 returns it */
struct labelled {
	uint8_t revision, pad;
	uint16_t control;
	uint32_t owner, group, sacl, dacl;
	uint8_t acl_revision, pad2;
	uint16_t acl_size, aces, pad3;
	uint8_t type, flags;
	uint16_t size;
	uint32_t mask;
	uint8_t sid[8];
	uint32_t level;
};

#define LABEL_INFORMATION 0x10U

static int32_t label_of(uint64_t h, struct labelled *l)
{
	uint32_t need = 0;
	uint64_t a[5] = { h, LABEL_INFORMATION, (uintptr_t)l, sizeof(*l), (uintptr_t)&need };

	memset(l, 0, sizeof(*l));
	return svc_call("NtQuerySecurityObject", a, 5);
}

/* Programs, threads, tokens and jobs have a label without anybody setting one, other objects do not. */
static void test_labels(void)
{
	uint8_t integrity[64] = { 0 };
	uint32_t need = 0, level = 0;
	uint64_t token = 0, copy = 0, job = 0, event = 0;
	struct labelled l;
	size_t i;
	int32_t st;

	{
		uint64_t a[3] = { CURRENT_PROCESS, 0xF01FF, (uintptr_t)&token };
		uint64_t q[5] = { 0, 25, (uintptr_t)integrity, sizeof(integrity), (uintptr_t)&need };
		uint64_t j[3] = { (uintptr_t)&job, 0x1F001F, 0 };
		uint64_t e[5] = { (uintptr_t)&event, 0x1F0003, 0, 0, 0 };

		(void)svc_call("NtOpenProcessToken", a, 3);
		q[0] = token;
		st = svc_call("NtQueryInformationToken", q, 5);
		memcpy(&level, integrity + 16 + 8, sizeof(level));
		CHECK(st == STATUS_SUCCESS && level, "own integrity level: 0x%x, %x", st, level);
		(void)svc_call("NtCreateJobObject", j, 3);
		(void)svc_call("NtCreateEvent", e, 5);
		{
			uint64_t d[6] = { token, 0xF01FF, 0, 0, TOKEN_PRIMARY, (uintptr_t)&copy };

			(void)svc_call("NtDuplicateToken", d, 6); /* the other one can be from before a change of level */
		}
	}
	{
		const struct {
			const char *what;
			uint64_t h;
			uint32_t mask;
		} all[] = { { "process", CURRENT_PROCESS, 3 }, { "thread", CURRENT_THREAD, 3 }, { "token", copy, 1 }, { "job", job, 1 } };

		for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
			st = label_of(all[i].h, &l);
			CHECK(st == STATUS_SUCCESS && l.control == 0x8810 && l.aces == 1 && l.type == 0x11 && !l.flags &&
			      l.mask == all[i].mask && l.level == level,
			      "%s has a label: 0x%x control %x type %x mask %x level %x", all[i].what, st, l.control, l.type,
			      l.mask, l.level);
		}
	}
	st = label_of(event, &l);
	CHECK(st == STATUS_SUCCESS && l.control == 0x8000 && !l.sacl, "an event has none: 0x%x control %x", st, l.control);

	/* A browser makes its own label stricter: nobody below may start code in it either. */
	(void)label_of(CURRENT_PROCESS, &l);
	l.mask |= 4;
	{
		uint64_t a[3] = { CURRENT_PROCESS, LABEL_INFORMATION, (uintptr_t)&l };

		st = svc_call("NtSetSecurityObject", a, 3);
	}
	CHECK(st == STATUS_SUCCESS, "a stricter label: 0x%x", st);
	st = label_of(CURRENT_PROCESS, &l);
	CHECK(st == STATUS_SUCCESS && l.mask == 7 && l.level == level, "is kept: 0x%x mask %x", st, l.mask);
	st = label_of(CURRENT_THREAD, &l);
	CHECK(st == STATUS_SUCCESS && l.mask == 3, "that of the thread is another one: 0x%x mask %x", st, l.mask);
	close_handle(event);
	close_handle(job);
	close_handle(copy);
	close_handle(token);
}

int main(void)
{
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}

	test_open_and_query_type();
	test_elevation();
	test_impersonation_and_duplicate();
	test_privileges_groups_filter_compare();
	test_filtered_owner();
	test_access_check();
	test_process_token_replace();
	test_lowbox_anonymous_and_security_object();
	test_lowbox_handle_pinning();
	test_access_check_wants_impersonation();
	test_anonymous_pseudo_token_access_check();
	test_boot_dir_security_and_token_sizing();
	test_creator_security_descriptor();
	test_teb_is_impersonating();
	test_system_privileges();
	test_audited();
	test_security_attributes(); /* makes this a system process, what follows as well */
	test_linked_sign_ins();
	test_labels();

	close(g_fd);
	printf("se_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
