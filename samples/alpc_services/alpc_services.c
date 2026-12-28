// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K6c Kernel ALPC subsystem of glassbone.ko:
 *   - ALPC Port first-class Object Manager type (NtQueryObject == "ALPC Port")
 *   - Cross-process NtAlpcCreatePort / NtAlpcConnectPort / NtAlpcAcceptConnectPort
 *   - Synchronous & asynchronous NtAlpcSendWaitReceivePort + PortContext / MessageContext
 *   - Direct completion delivery to K6b kernel IoCompletion port
 *   - Cross-process shmem section views (NtAlpcCreatePortSection / NtAlpcCreateSectionView
 *     / ALPC_MESSAGE_VIEW_ATTRIBUTE / NtAlpcDeleteSectionView / NtAlpcDeletePortSection)
 *   - Native Ring-0 NtAlpcOpenSenderProcess, NtAlpcOpenSenderThread,
 *     NtAlpcImpersonateClientOfPort, and NtAlpcQueryInformationMessage(SID)
 *   - Built-in kernel \PowerPort & \SeRmCommandPort
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o alpc_services alpc_services.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS              0
#define STATUS_ACCESS_VIOLATION     ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE       ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER    ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED        ((int32_t)0xC0000022)
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)
#define STATUS_PORT_DISCONNECTED    ((int32_t)0xC0000037)
#define STATUS_PORT_CONNECTION_REFUSED ((int32_t)0xC0000041)
#define STATUS_INVALID_SID          ((int32_t)0xC0000078)
#define STATUS_REPLY_MISMATCH       ((int32_t)0xC000021F)
#define STATUS_NO_TOKEN             ((int32_t)0xC000007C)
#define STATUS_INVALID_CID          ((int32_t)0xC000000B)
#define STATUS_BAD_IMPERSONATION_LEVEL ((int32_t)0xc00000a5)
#define STATUS_CANT_OPEN_ANONYMOUS  ((int32_t)0xC00000A6)
#define STATUS_SERVER_SID_MISMATCH  ((int32_t)0xC00002A0)
#define STATUS_TIMEOUT              ((int32_t)0x00000102)
#define STATUS_UNSUCCESSFUL         ((int32_t)0xC0000001)
#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define HANDLE_SENTINEL             0x3333333333333333ULL

#define ALPC_MSGFLG_SYNC_REQUEST    0x00020000U
#define ALPC_ATTR_VIEW              0x40000000U
#define ALPC_ATTR_CONTEXT           0x20000000U
#define ALPC_ATTR_HANDLE            0x10000000U
#define ALPC_ATTR_TOKEN             0x08000000U
#define ALPC_HANDLEFLG_SAME_ACCESS  0x00010000U

struct ustr {
	uint16_t len;
	uint16_t max_len;
	uint32_t pad;
	uint64_t buf;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	uint64_t name;
	uint32_t attrs;
	uint32_t pad1;
	uint64_t sd;
	uint64_t sqos;
};

struct port_msg {
	uint16_t data_len;
	uint16_t total_len;
	uint16_t type;
	uint16_t data_info_off;
	uint64_t pid;
	uint64_t tid;
	uint32_t msg_id;
	uint32_t pad0;
	uint32_t cb_id;
	uint32_t pad1;
};

struct attr_hdr {
	uint32_t allocated;
	uint32_t valid;
};

struct view_attr {
	uint32_t flags;
	uint32_t pad;
	uint64_t section_handle;
	uint64_t view_base;
	uint64_t view_size;
};

struct ctx_attr {
	uint64_t port_ctx;
	uint64_t msg_ctx;
	uint32_t seq;
	uint32_t msg_id;
	uint32_t cb_id;
	uint32_t pad;
};

struct handle_attr {
	uint32_t flags;
	uint32_t pad;
	uint64_t handle;
	uint32_t obj_type;
	uint32_t desired_access;
};

struct token_attr {
	uint64_t token_id;
	uint64_t auth_id;
	uint64_t modified_id;
};

struct iosb {
	int32_t  status;
	uint32_t pad;
	uint64_t info;
};

static int g_fd = -1;
static int g_pass = 0;
static int g_fail = 0;

struct conn_sync_ctx {
	int32_t s_swr;
	uint64_t port_h;
	int ok;
};

static void *conn_sync_responder(void *arg)
{
	struct conn_sync_ctx *c = (struct conn_sync_ctx *)arg;
	uint8_t rbuf[128];
	struct port_msg *rm = (struct port_msg *)rbuf;
	uint64_t rlen = sizeof(rbuf);
	int64_t to = -20000000LL; /* 2 s */
	struct gb_service_call sc;

	memset(rbuf, 0, sizeof(rbuf));
	memset(&sc, 0, sizeof(sc));
	sc.service = (uint32_t)c->s_swr;
	sc.args[0] = c->port_h;
	sc.args[4] = (uint64_t)(uintptr_t)rbuf;
	sc.args[5] = (uint64_t)(uintptr_t)&rlen;
	sc.args[7] = (uint64_t)(uintptr_t)&to;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &sc) != 0 || sc.nt_status != STATUS_SUCCESS)
		return NULL;
	if (rm->data_len != 8 || memcmp(rbuf + sizeof(*rm), "DWMSYNC", 8) != 0)
		return NULL;

	memcpy(rbuf + sizeof(*rm), "DWMACK!", 8);
	rm->data_len = 8;
	rm->total_len = sizeof(*rm) + 8;
	memset(&sc, 0, sizeof(sc));
	sc.service = (uint32_t)c->s_swr;
	sc.args[0] = c->port_h;
	sc.args[2] = (uint64_t)(uintptr_t)rbuf;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &sc) == 0 && sc.nt_status == STATUS_SUCCESS)
		c->ok = 1;
	return NULL;
}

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

static int32_t svc_call_n(int32_t id, const uint64_t *a, size_t nargs)
{
	struct gb_service_call req;

	if (nargs > GB_SERVICE_MAX_ARGS)
		return (int32_t)0xC000000D;
	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	memcpy(req.args, a, nargs * sizeof(uint64_t));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int32_t svc_call11(int32_t id, const uint64_t a[11])
{
	return svc_call_n(id, a, 11);
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op;

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static void check_sender(uint64_t port, const struct port_msg *m)
{
	uint64_t handle = 0, info[6] = { 0 };
	uint64_t open_args[11] = { PTR(&handle), port, PTR(m), 0, 0x0400 };
	uint64_t query[11] = { 0, 0, PTR(info), sizeof(info) };
	uint64_t token = 0, stats[7] = { 0 }, modified = 0;
	uint32_t length = 0;

	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderProcess"), open_args) == 0 && handle,
	      "open received sender process");
	query[0] = handle;
	CHECK(svc_call11(svc_lookup("NtQueryInformationProcess"), query) == 0 && info[4] == m->pid,
	      "process handle identifies the actual sender");
	uint64_t tok_args[11] = { handle, 8, PTR(&token) };
	uint64_t mod_args[11] = { port, PTR(m), 1, PTR(&modified), sizeof(modified), PTR(&length) };
	CHECK(svc_call11(svc_lookup("NtOpenProcessToken"), tok_args) == 0 && token,
	      "open the non-impersonating test sender's primary token");
	uint64_t stats_args[11] = { token, 10, PTR(stats), sizeof(stats), PTR(&length) };
	CHECK(svc_call11(svc_lookup("NtQueryInformationToken"), stats_args) == 0 &&
	      length == sizeof(stats) && stats[6], "query sender token modification ID");
	CHECK(svc_call11(svc_lookup("NtAlpcQueryInformationMessage"), mod_args) == 0 &&
	      length == sizeof(modified) && modified == stats[6],
	      "message token modification ID matches the captured sender");
	close_handle(token);
	close_handle(handle);
	handle = 0;
	open_args[4] = 0x40;
	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderThread"), open_args) == 0 && handle,
	      "open received sender thread");
	query[0] = handle;
	CHECK(svc_call11(svc_lookup("NtQueryInformationThread"), query) == 0 &&
	      info[2] == m->pid && info[3] == m->tid, "thread handle identifies the actual sender");
	close_handle(handle);
}

static void reject_sender(uint64_t port, const struct port_msg *m)
{
	uint64_t untouched = 0xfefefefe, thread_token = 0;
	uint8_t sid[68] = { 0 };
	uint32_t len = 0;
	uint64_t open_args[11] = { PTR(&untouched), port, PTR(m), 0, 0x0400 };
	uint64_t imp[11] = { port, PTR(m), 0 };
	uint64_t query[11] = { port, PTR(m), 0, PTR(sid), sizeof(sid), PTR(&len) };
	uint64_t tok[11] = { (uint64_t)-2, 8, 1, PTR(&thread_token) };

	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderProcess"), open_args) < 0 &&
	      untouched == 0xfefefefe, "unmatched header cannot select a process");
	open_args[4] = 0x40;
	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderThread"), open_args) < 0 &&
	      untouched == 0xfefefefe, "unmatched header cannot select a thread");
	CHECK(svc_call11(svc_lookup("NtAlpcQueryInformationMessage"), query) < 0 && !len,
	      "unmatched header cannot query a SID");
	query[2] = 1;
	CHECK(svc_call11(svc_lookup("NtAlpcQueryInformationMessage"), query) < 0 && !len,
	      "unmatched header cannot query a token modification ID");
	CHECK(svc_call11(svc_lookup("NtAlpcImpersonateClientOfPort"), imp) < 0,
	      "unmatched header cannot impersonate a sender");
	CHECK(svc_call11(svc_lookup("NtOpenThreadToken"), tok) == STATUS_NO_TOKEN && !thread_token,
	      "a failed impersonation leaves the caller unchanged");
}

/* The number of a message is right, but not its process or thread. Windows 11 then opens neither of them. The
 * token is that of the message all the same. */
static void reject_foreign_sender(uint64_t port, const struct port_msg *m)
{
	uint64_t handle = 0, none = 0;
	uint64_t open_args[11] = { PTR(&handle), port, PTR(m), 0, 0x0400 };
	uint64_t imp[11] = { port, PTR(m), 0 };
	uint64_t revert[11] = { (uint64_t)-2, 5, PTR(&none), sizeof(none) };

	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderProcess"), open_args) == STATUS_INVALID_CID && !handle,
	      "the process of the header is not the sender's");
	open_args[4] = 0x40;
	CHECK(svc_call11(svc_lookup("NtAlpcOpenSenderThread"), open_args) == STATUS_ACCESS_DENIED && !handle,
	      "the thread of the header is not the sender's");
	CHECK(svc_call11(svc_lookup("NtAlpcImpersonateClientOfPort"), imp) == STATUS_SUCCESS, "the token belongs to the message");
	CHECK(svc_call11(svc_lookup("NtSetInformationThread"), revert) == STATUS_SUCCESS, "and back");
}

static void make_ustr(struct ustr *u, uint16_t *wbuf, const char *s)
{
	size_t n = strlen(s), i;

	for (i = 0; i < n; i++)
		wbuf[i] = (uint16_t)(unsigned char)s[i];
	wbuf[n] = 0;
	u->len = (uint16_t)(n * 2);
	u->max_len = (uint16_t)((n + 1) * 2);
	u->pad = 0;
	u->buf = (uint64_t)(uintptr_t)wbuf;
}

static int ustr_eq(const struct ustr *u, const char *s)
{
	size_t n = strlen(s), i;
	const uint16_t *w = (const uint16_t *)(uintptr_t)u->buf;

	if (!w || u->len != n * 2)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] != (uint16_t)(unsigned char)s[i])
			return 0;
	}
	return 1;
}

static int write_all_fd(int fd, const void *buf, size_t n)
{
	const uint8_t *p = (const uint8_t *)buf;

	while (n > 0) {
		ssize_t w = write(fd, p, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += (size_t)w;
		n -= (size_t)w;
	}
	return 0;
}

static int read_all_fd(int fd, void *buf, size_t n)
{
	uint8_t *p = (uint8_t *)buf;

	while (n > 0) {
		ssize_t r = read(fd, p, n);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		p += (size_t)r;
		n -= (size_t)r;
	}
	return 0;
}

struct sid_child_counts {
	int pass;
	int fail;
};

static void collect_sid_child(pid_t pid, int pipe_rd)
{
	struct sid_child_counts cc = { 0, 0 };
	int st = 0, waited = 0, got = 0;

	while (waited < 8000) {
		pid_t r = waitpid(pid, &st, WNOHANG);

		if (r == pid)
			break;
		if (r < 0 && errno != EINTR)
			break;
		usleep(5000);
		waited += 5;
	}
	if (waited >= 8000) {
		(void)kill(pid, SIGKILL);
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	if (read_all_fd(pipe_rd, &cc, sizeof(cc)) == 0) {
		g_pass += cc.pass;
		g_fail += cc.fail;
		got = 1;
	}
	close(pipe_rd);
	CHECK(got && waited < 8000 && WIFEXITED(st) &&
	      (WEXITSTATUS(st) == 0 || (cc.fail > 0 && WEXITSTATUS(st) == 1)),
	      "SID test child exited without crash or timeout");
}

static int32_t create_sid_token(uint32_t token_type, const uint8_t *user_sid, uint64_t *out_tok)
{
	static const uint8_t sid_group[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
	struct {
		uint64_t sid;
		uint32_t attrs;
		uint32_t pad;
	} user = { PTR(user_sid), 0, 0 };
	struct {
		uint32_t count;
		uint32_t pad;
		struct {
			uint64_t sid;
			uint32_t attrs;
			uint32_t pad;
		} g[1];
	} groups;
	struct __attribute__((packed)) {
		uint32_t count;
		uint64_t luid;
		uint32_t attrs;
	} privs = { 1, 23ULL, 3U };
	uint64_t auth_id = 0x6677ULL, owner = PTR(user_sid), pgroup = PTR(sid_group);
	int64_t expires = INT64_MAX;
	uint8_t source[16];
	uint64_t a[13];
	int32_t s_create_tok = svc_lookup("NtCreateToken");

	*out_tok = 0;
	if (s_create_tok < 0)
		return (int32_t)0xC0000001;
	memset(&groups, 0, sizeof(groups));
	groups.count = 1;
	groups.g[0].sid = PTR(sid_group);
	groups.g[0].attrs = 7U;
	memset(source, 0, sizeof(source));
	memcpy(source, "GBALPCS ", 8);

	memset(a, 0, sizeof(a));
	a[0] = PTR(out_tok);
	a[1] = 0x000F01FFU;
	a[3] = token_type;
	a[4] = PTR(&auth_id);
	a[5] = PTR(&expires);
	a[6] = PTR(&user);
	a[7] = PTR(&groups);
	a[8] = PTR(&privs);
	a[9] = PTR(&owner);
	a[10] = PTR(&pgroup);
	a[12] = PTR(source);
	return svc_call_n(s_create_tok, a, 13);
}

static int32_t set_proc_primary_sid(const uint8_t *user_sid)
{
	struct gb_handle_op op;
	uint64_t tok = 0;
	int32_t st = create_sid_token(1U, user_sid, &tok);

	if (st != STATUS_SUCCESS || !tok)
		return st ? st : (int32_t)0xC0000001;
	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_SET_PROCESS_TOKEN;
	op.handle = tok;
	st = (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0) ? op.nt_status : (int32_t)0xC0000001;
	close_handle(tok);
	return st;
}

static int32_t set_thread_imp_sid(const uint8_t *user_sid)
{
	int32_t s_set_thrd = svc_lookup("NtSetInformationThread");
	uint64_t tok = 0, a[11];
	int32_t st;

	if (s_set_thrd < 0)
		return (int32_t)0xC0000001;
	if (!user_sid) {
		uint64_t z = 0;

		memset(a, 0, sizeof(a));
		a[0] = (uint64_t)-2LL;
		a[1] = 5U;
		a[2] = PTR(&z);
		a[3] = sizeof(z);
		return svc_call11(s_set_thrd, a);
	}
	st = create_sid_token(2U, user_sid, &tok);
	if (st != STATUS_SUCCESS || !tok)
		return st ? st : (int32_t)0xC0000001;
	memset(a, 0, sizeof(a));
	a[0] = (uint64_t)-2LL;
	a[1] = 5U;
	a[2] = PTR(&tok);
	a[3] = sizeof(tok);
	st = svc_call11(s_set_thrd, a);
	close_handle(tok);
	return st;
}

struct alpc_sid_srv_ctx {
	int32_t s_swr;
	int32_t s_accept;
	uint64_t listen_h;
	_Atomic int stop;
	_Atomic int accepted;
	uint64_t comms[32];
	size_t comm_n;
};

static void *alpc_sid_srv_thread(void *arg)
{
	struct alpc_sid_srv_ctx *s = (struct alpc_sid_srv_ctx *)arg;
	uint8_t rbuf[256];

	while (!atomic_load(&s->stop)) {
		uint64_t rlen = sizeof(rbuf);
		int64_t to = -1000000LL; /* 100 ms */
		uint64_t swa[11];
		int32_t st;

		memset(rbuf, 0, sizeof(rbuf));
		memset(swa, 0, sizeof(swa));
		swa[0] = s->listen_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[7] = PTR(&to);
		st = svc_call11(s->s_swr, swa);
		if (st == STATUS_TIMEOUT)
			continue;
		if (st == STATUS_UNSUCCESSFUL) {
			/* The listener has a completion port, so a receive does not wait. */
			usleep(1000);
			continue;
		}
		if (st != STATUS_SUCCESS) {
			fprintf(stderr, "  the server's receive ends with %08x\n", (unsigned int)st);
			break;
		}
		{
			struct port_msg *rm = (struct port_msg *)rbuf;

			if ((rm->type & 0xFFU) == 10U) {
				uint64_t ch = 0, aa[11];

				memcpy(rbuf + sizeof(*rm), "ALPC-SID-ACK", 13);
				rm->data_len = 13;
				rm->total_len = (uint16_t)(sizeof(*rm) + 13);
				memset(aa, 0, sizeof(aa));
				aa[0] = PTR(&ch);
				aa[1] = s->listen_h;
				aa[5] = 0x55AA1122ULL;
				aa[6] = PTR(rbuf);
				aa[8] = 1;
				if (svc_call11(s->s_accept, aa) == STATUS_SUCCESS && ch) {
					atomic_fetch_add(&s->accepted, 1);
					if (s->comm_n < 32)
						s->comms[s->comm_n++] = ch;
					else
						close_handle(ch);
				}
			}
		}
	}
	return NULL;
}

static void test_alpc_server_sid(int32_t s_create, int32_t s_conn, int32_t s_conn_ex,
				 int32_t s_accept, int32_t s_swr, int32_t s_set_info,
				 int32_t s_iocp_create, int32_t s_iocp_rm)
{
	static const uint8_t sid_system[12] = {
		1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
	};
	static const uint8_t sid_srv[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0, 0x01, 0x04, 0, 0
	};
	static const uint8_t sid_imp[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0, 0x02, 0x08, 0, 0
	};
	static const uint8_t sid_cli[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0, 0x03, 0x0C, 0, 0
	};
	static const uint8_t sid_other[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0, 0x04, 0x10, 0, 0
	};
	static const uint8_t sid_prefix[12] = {
		1, 1, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0
	};
	static const uint8_t sid_extended[20] = {
		1, 3, 0, 0, 0, 0, 0, 5, 98, 0, 0, 0, 0x01, 0x04, 0, 0, 0, 0, 0, 0
	};
	static const uint8_t sid_zero_sub[8] = {
		1, 0, 0, 0, 0, 0, 0, 5
	};
	int32_t s_dup = svc_lookup("NtDuplicateObject");
	int32_t s_disc = svc_lookup("NtAlpcDisconnectPort");
	int32_t s_open_p = svc_lookup("NtOpenProcess");

	CHECK(s_conn_ex >= 0 && s_dup >= 0 && s_disc >= 0 && s_open_p >= 0,
	      "lookup NtAlpcConnectPortEx / NtDuplicateObject / NtAlpcDisconnectPort / NtOpenProcess");

	/* A. Built-in kernel \PowerPort verifies against real System primary identity (S-1-5-18) */
	{
		uint16_t w[64];
		struct ustr us;
		uint64_t ph = HANDLE_SENTINEL;
		uint8_t bad_rev[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
		uint8_t bad_cnt[68];
		uint8_t *noacc;

		make_ustr(&us, w, "\\PowerPort");
		memset(bad_cnt, 0, sizeof(bad_cnt));
		bad_cnt[0] = 1;
		bad_cnt[1] = 16;
		bad_cnt[7] = 5;

		{
			uint64_t a[11] = { PTR(&ph), PTR(&us), 0, 0, 0, PTR(sid_system) };

			CHECK(svc_call11(s_conn, a) == STATUS_SUCCESS &&
			      ph != HANDLE_SENTINEL && ph != 0,
			      "NtAlpcConnectPort(\\PowerPort, S-1-5-18) matches System primary");
			if (ph != HANDLE_SENTINEL && ph != 0)
				close_handle(ph);
		}
		{
			uint64_t a[11] = { PTR(&ph), PTR(&us), 0, 0, 0, PTR(sid_other) };

			ph = HANDLE_SENTINEL;
			CHECK(svc_call11(s_conn, a) == STATUS_SERVER_SID_MISMATCH &&
			      ph == HANDLE_SENTINEL,
			      "NtAlpcConnectPort(\\PowerPort, non-System SID) -> STATUS_SERVER_SID_MISMATCH");
		}
		{
			uint64_t a[11] = { PTR(&ph), PTR(&us), 0, 0, 0, PTR(bad_rev) };

			ph = HANDLE_SENTINEL;
			CHECK(svc_call11(s_conn, a) == STATUS_INVALID_SID &&
			      ph == HANDLE_SENTINEL,
			      "NtAlpcConnectPort(\\PowerPort, bad revision) -> STATUS_INVALID_SID");
		}
		{
			uint64_t a[11] = { PTR(&ph), PTR(&us), 0, 0, 0, PTR(bad_cnt) };

			ph = HANDLE_SENTINEL;
			CHECK(svc_call11(s_conn, a) == STATUS_INVALID_SID &&
			      ph == HANDLE_SENTINEL,
			      "NtAlpcConnectPort(\\PowerPort, SubAuthorityCount=16) -> STATUS_INVALID_SID");
		}
		noacc = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (noacc != MAP_FAILED) {
			uint64_t a1[11] = { PTR(&ph), PTR(&us), 0, 0, 0, PTR(noacc) };
			uint64_t a2[11] = { PTR(&ph), PTR(&us), 0, 0, 0, 0xFFFF800000000000ULL };

			ph = HANDLE_SENTINEL;
			CHECK(svc_call11(s_conn, a1) == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL,
			      "NtAlpcConnectPort(\\PowerPort, PROT_NONE SID) -> STATUS_ACCESS_VIOLATION");
			ph = HANDLE_SENTINEL;
			CHECK(svc_call11(s_conn, a2) == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL,
			      "NtAlpcConnectPort(\\PowerPort, kernel ptr SID) -> STATUS_ACCESS_VIOLATION");
			munmap(noacc, 4096);
		}
	}

	/* B. User-mode ALPC server with distinct primary SID + IOCP stray check + ConnectPortEx + dup */
	{
		char pname[96];
		uint16_t wname[128];
		struct ustr u_name;
		struct oattr conn_oa;
		int srv_ready[2], srv_cmd[2], srv_cnt[2], cli_cnt[2];
		pid_t spid, cpid;
		uint8_t msg = 0;

		snprintf(pname, sizeof(pname), "\\RPC Control\\k6c_sid_test_%d", (int)getpid());
		make_ustr(&u_name, wname, pname);
		memset(&conn_oa, 0, sizeof(conn_oa));
		conn_oa.length = sizeof(conn_oa);
		conn_oa.name = PTR(&u_name);

		if (pipe(srv_ready) != 0 || pipe(srv_cmd) != 0 || pipe(srv_cnt) != 0 ||
		    pipe(cli_cnt) != 0) {
			CHECK(0, "create ALPC SID test pipes");
			return;
		}

		fflush(stdout);
		fflush(stderr);
		spid = fork();
		if (spid == 0) {
			uint64_t listen_h = 0, dup_h = 0, iocp_h = 0;
			struct alpc_sid_srv_ctx sctx;
			pthread_t thr;
			struct sid_child_counts cc;
			uint8_t cmd = 0;
			size_t i;

			alarm(12);
			close(srv_ready[0]);
			close(srv_cmd[1]);
			close(srv_cnt[0]);
			close(cli_cnt[0]);
			close(cli_cnt[1]);
			g_pass = 0;
			g_fail = 0;
			g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
			CHECK(g_fd >= 0, "ALPC SID server open /dev/glassbone");
			if (g_fd < 0)
				goto alpc_srv_exit;

			CHECK(set_proc_primary_sid(sid_srv) == STATUS_SUCCESS,
			      "ALPC server sets primary SID");
			CHECK(set_thread_imp_sid(sid_imp) == STATUS_SUCCESS,
			      "ALPC server impersonates distinct SID during port creation");
			{
				uint64_t ca[11] = { PTR(&listen_h), PTR(&conn_oa), 0 };

				CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && listen_h,
				      "ALPC server creates named connection port");
			}
			CHECK(set_thread_imp_sid(NULL) == STATUS_SUCCESS,
			      "ALPC server reverts thread impersonation");

			{
				uint64_t ia[11] = { PTR(&iocp_h), 0x001F0003U, 0, 1, 0 };
				uint64_t assoc[2] = { 0xBEEF51D0ULL, 0 };

				CHECK(svc_call11(s_iocp_create, ia) == STATUS_SUCCESS && iocp_h,
				      "ALPC server creates IoCompletion for stray-delivery check");
				assoc[1] = iocp_h;
				{
					uint64_t sa[11] = { listen_h, 2, PTR(assoc), sizeof(assoc) };

					CHECK(svc_call11(s_set_info, sa) == STATUS_SUCCESS,
					      "ALPC server associates IoCompletion with listener");
				}
			}

			msg = '1';
			(void)write_all_fd(srv_ready[1], &msg, 1);

			/* Phase 1: wait while client runs all negative cases, then poll IOCP & inbox */
			if (read_all_fd(srv_cmd[0], &cmd, 1) == 0 && cmd == 'N') {
				uint64_t ck = 0, ca_ctx = 0;
				struct iosb io;
				int64_t poll = 0;
				uint8_t rbuf[128];
				uint64_t rlen = sizeof(rbuf);
				uint64_t ra[11] = { iocp_h, PTR(&ck), PTR(&ca_ctx),
						    PTR(&io), PTR(&poll) };
				uint64_t swa[11] = { listen_h, 0, 0, 0, PTR(rbuf),
						     PTR(&rlen), 0, PTR(&poll) };
				/* Windows: a port with a completion port only polls, and says so. */
				int clean = (svc_call11(s_iocp_rm, ra) == STATUS_TIMEOUT &&
					     svc_call11(s_swr, swa) == STATUS_UNSUCCESSFUL);

				CHECK(clean,
				      "zero stray IOCP completions or inbox messages on ALPC SID rejections");
				msg = clean ? '0' : 'E';
				(void)write_all_fd(srv_ready[1], &msg, 1);
			}

			/* Phase 2: start accept thread for positive + ConnectPortEx + copyout tests */
			memset(&sctx, 0, sizeof(sctx));
			sctx.s_swr = s_swr;
			sctx.s_accept = s_accept;
			sctx.listen_h = listen_h;
			atomic_init(&sctx.stop, 0);
			atomic_init(&sctx.accepted, 0);
			CHECK(pthread_create(&thr, NULL, alpc_sid_srv_thread, &sctx) == 0,
			      "start ALPC SID server accept thread");
			msg = 'A';
			(void)write_all_fd(srv_ready[1], &msg, 1);

			/* Phase 3: same-process port duplication + close original handle */
			if (read_all_fd(srv_cmd[0], &cmd, 1) == 0 && cmd == 'D') {
				uint64_t da[11] = { UINT64_MAX, listen_h, UINT64_MAX,
						    PTR(&dup_h), 0, 0, 2U };

				atomic_store(&sctx.stop, 1);
				pthread_join(thr, NULL);
				CHECK(svc_call11(s_dup, da) == STATUS_SUCCESS && dup_h,
				      "ALPC server duplicates listener handle in owner process");
				close_handle(listen_h);
				listen_h = dup_h;
				sctx.listen_h = listen_h;
				atomic_store(&sctx.stop, 0);
				atomic_store(&sctx.accepted, 0);
				CHECK(pthread_create(&thr, NULL, alpc_sid_srv_thread, &sctx) == 0,
				      "restart ALPC SID accept thread on duplicated handle");
				msg = '2';
				(void)write_all_fd(srv_ready[1], &msg, 1);

				if (read_all_fd(srv_cmd[0], &cmd, 1) == 0 && cmd == 'Q') {
					CHECK(atomic_load(&sctx.accepted) == 1,
					      "duplicated ALPC listener accepted only the matching connect");
				}
			}

			atomic_store(&sctx.stop, 1);
			{
				uint64_t da[11] = { listen_h };

				(void)svc_call11(s_disc, da);
			}
			pthread_join(thr, NULL);
			for (i = 0; i < sctx.comm_n; i++)
				close_handle(sctx.comms[i]);
			close_handle(listen_h);
			close_handle(iocp_h);
			close(g_fd);
alpc_srv_exit:
			cc.pass = g_pass;
			cc.fail = g_fail;
			(void)write_all_fd(srv_cnt[1], &cc, sizeof(cc));
			close(srv_ready[1]);
			close(srv_cmd[0]);
			close(srv_cnt[1]);
			_exit(g_fail ? 1 : 0);
		}

		close(srv_ready[1]);
		close(srv_cmd[0]);
		close(srv_cnt[1]);
		CHECK(spid > 0 && read_all_fd(srv_ready[0], &msg, 1) == 0 && msg == '1',
		      "ALPC SID server child ready");
		if (spid <= 0 || msg != '1') {
			close(srv_ready[0]);
			close(srv_cmd[1]);
			close(cli_cnt[0]);
			close(cli_cnt[1]);
			if (spid > 0)
				collect_sid_child(spid, srv_cnt[0]);
			else
				close(srv_cnt[0]);
			return;
		}

		fflush(stdout);
		fflush(stderr);
		cpid = fork();
		if (cpid == 0) {
			uint8_t *guard_pair = MAP_FAILED, *ro_page = MAP_FAILED;
			uint8_t sid_max[68];
			struct sid_child_counts cc;
			uint8_t ack = 0;

			alarm(12);
			close(cli_cnt[0]);
			close(srv_cnt[0]);
			g_pass = 0;
			g_fail = 0;
			g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
			CHECK(g_fd >= 0, "ALPC SID client open /dev/glassbone");
			if (g_fd < 0)
				goto alpc_cli_exit;

			CHECK(set_proc_primary_sid(sid_cli) == STATUS_SUCCESS,
			      "ALPC client sets distinct primary SID");
			CHECK(set_thread_imp_sid(sid_srv) == STATUS_SUCCESS,
			      "ALPC client impersonates server SID to verify no token conflation");

			guard_pair = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
					  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (guard_pair != MAP_FAILED)
				CHECK(mprotect(guard_pair + 4096, 4096, PROT_NONE) == 0,
				      "protect ALPC SID guard page PROT_NONE");
			ro_page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

			memset(sid_max, 0, sizeof(sid_max));
			sid_max[0] = 1;
			sid_max[1] = 15;
			sid_max[7] = 5;

			/* 1. Mismatch cases on NtAlpcConnectPort */
			{
				const uint8_t *mismatches[7] = {
					sid_other, sid_imp, sid_cli, sid_prefix,
					sid_extended, sid_zero_sub, sid_max
				};
				size_t i;

				for (i = 0; i < 7; i++) {
					uint64_t ch = HANDLE_SENTINEL;
					int64_t to = -10000000LL;
					uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0,
							   PTR(mismatches[i]), 0, 0, 0, 0, PTR(&to) };

					CHECK(svc_call11(s_conn, a) == STATUS_SERVER_SID_MISMATCH &&
					      ch == HANDLE_SENTINEL,
					      "NtAlpcConnectPort mismatch -> STATUS_SERVER_SID_MISMATCH");
					if (ch != HANDLE_SENTINEL)
						close_handle(ch);
				}
			}

			/* 2. Malformed revision and subauthority count */
			{
				const uint8_t bad[5][2] = {
					{ 0, 1 }, { 2, 1 }, { 0x11, 1 }, { 1, 16 }, { 1, 255 }
				};
				size_t i;

				for (i = 0; i < 5; i++) {
					uint8_t buf[68];
					uint64_t ch = HANDLE_SENTINEL;
					uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0, PTR(buf) };

					memset(buf, 0, sizeof(buf));
					buf[0] = bad[i][0];
					buf[1] = bad[i][1];
					buf[7] = 5;
					CHECK(svc_call11(s_conn, a) == STATUS_INVALID_SID &&
					      ch == HANDLE_SENTINEL,
					      "NtAlpcConnectPort malformed SID -> STATUS_INVALID_SID");
					if (ch != HANDLE_SENTINEL)
						close_handle(ch);
				}
			}

			/* 3. Unreadable / truncated / kernel-pointer SID copy-in faults */
			if (guard_pair != MAP_FAILED) {
				uint8_t *hdr_trunc = guard_pair + 4096 - 4;
				uint8_t *sub_trunc = guard_pair + 4096 - 12;
				const uint64_t ptrs[4] = {
					PTR(guard_pair + 4096),
					PTR(hdr_trunc),
					PTR(sub_trunc),
					0xFFFF800000000000ULL,
				};
				size_t i;

				memset(hdr_trunc, 0, 4);
				hdr_trunc[0] = 1;
				hdr_trunc[1] = 1;
				memcpy(sub_trunc, sid_srv, 12);
				for (i = 0; i < 4; i++) {
					uint64_t ch = HANDLE_SENTINEL;
					uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0, ptrs[i] };

					CHECK(svc_call11(s_conn, a) == STATUS_ACCESS_VIOLATION &&
					      ch == HANDLE_SENTINEL,
					      "NtAlpcConnectPort bad SID ptr -> STATUS_ACCESS_VIOLATION");
					if (ch != HANDLE_SENTINEL)
						close_handle(ch);
				}
			}

			/* Ask server to verify zero stray IOCP completions & zero stray inbox msgs */
			ack = 'N';
			CHECK(write_all_fd(srv_cmd[1], &ack, 1) == 0 &&
			      read_all_fd(srv_ready[0], &ack, 1) == 0 && ack == '0',
			      "ALPC server confirmed zero stray deliveries after rejections");

			/* Wait for server accept thread */
			CHECK(read_all_fd(srv_ready[0], &ack, 1) == 0 && ack == 'A',
			      "ALPC SID server accept thread started");

			/* 4. Positive: NULL optional SID succeeds */
			{
				uint64_t ch = HANDLE_SENTINEL;
				int64_t to = -20000000LL;
				uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0, 0, 0, 0, 0, 0, PTR(&to) };

				CHECK(svc_call11(s_conn, a) == STATUS_SUCCESS &&
				      ch != HANDLE_SENTINEL && ch != 0,
				      "NtAlpcConnectPort with NULL RequiredServerSid succeeds");
				if (ch != HANDLE_SENTINEL && ch != 0)
					close_handle(ch);
			}

			/* 5. Positive: matching primary SID with connection message succeeds */
			{
				uint64_t ch = HANDLE_SENTINEL;
				uint8_t cmsg[128];
				struct port_msg *cm = (struct port_msg *)cmsg;
				int32_t st;
				uint64_t clen = sizeof(cmsg);
				int64_t to = -20000000LL;
				uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, ALPC_MSGFLG_SYNC_REQUEST,
						   PTR(sid_srv), PTR(cmsg), PTR(&clen),
						   0, 0, PTR(&to) };

				memset(cmsg, 0, sizeof(cmsg));
				memcpy(cmsg + sizeof(*cm), "ALPC-SID-OK", 12);
				cm->data_len = 12;
				cm->total_len = (uint16_t)(sizeof(*cm) + 12);
				st = svc_call11(s_conn, a);
				CHECK(st == STATUS_SUCCESS && ch != HANDLE_SENTINEL && ch != 0,
				      "NtAlpcConnectPort with matching primary SID succeeds");
				CHECK(strcmp((char *)(cmsg + sizeof(*cm)), "ALPC-SID-ACK") == 0,
				      "with the answer of the server");
				if (st || strcmp((char *)(cmsg + sizeof(*cm)), "ALPC-SID-ACK"))
					fprintf(stderr, "  status %08x, handle %llx, type %x, %u bytes: %.*s\n", (unsigned int)st, (unsigned long long)ch,
					       cm->type, cm->data_len, 16, (char *)(cmsg + sizeof(*cm)));
				if (ch != HANDLE_SENTINEL && ch != 0)
					close_handle(ch);
			}

			/* 6. Copy-out error path with matching SID: read-only PortHandle -> AV */
			if (ro_page != MAP_FAILED) {
				int64_t to = -20000000LL;
				uint64_t a[11] = { PTR(ro_page), PTR(&u_name), 0, 0, 0,
						   PTR(sid_srv), 0, 0, 0, 0, PTR(&to) };

				CHECK(svc_call11(s_conn, a) == STATUS_ACCESS_VIOLATION,
				      "NtAlpcConnectPort matching SID with RO PortHandle -> AV");
			}

			/* 7. API difference: NtAlpcConnectPortEx a[5] is PSECURITY_DESCRIPTOR, never PSID */
			{
				/* Self-relative SECURITY_DESCRIPTOR headers:
				 * sd1 looks like rev=1, sub_count=0 if wrongly parsed as SID;
				 * sd2 has byte[1]=0x20 (>15) which would be STATUS_INVALID_SID if parsed as SID.
				 */
				uint8_t sd1[20], sd2[20];
				uint64_t ch = HANDLE_SENTINEL;
				int64_t to = -20000000LL;
				uint64_t a1[11] = { PTR(&ch), PTR(&conn_oa), 0, 0, 0,
						    PTR(sd1), 0, 0, 0, 0, PTR(&to) };
				uint64_t a2[11] = { PTR(&ch), PTR(&conn_oa), 0, 0, 0,
						    PTR(sd2), 0, 0, 0, 0, PTR(&to) };

				memset(sd1, 0, sizeof(sd1));
				sd1[0] = 1;    /* SECURITY_DESCRIPTOR_REVISION */
				sd1[1] = 0;    /* Sbz1 */
				sd1[2] = 0x04; /* SE_DACL_PRESENT */
				sd1[3] = 0x80; /* SE_SELF_RELATIVE */

				memset(sd2, 0, sizeof(sd2));
				sd2[0] = 1;
				sd2[1] = 0x20;
				sd2[3] = 0x80;

				CHECK(svc_call11(s_conn_ex, a1) == STATUS_SUCCESS &&
				      ch != HANDLE_SENTINEL && ch != 0,
				      "NtAlpcConnectPortEx does not treat ServerSecurityRequirements SD as SID (sd1)");
				if (ch != HANDLE_SENTINEL && ch != 0)
					close_handle(ch);

				ch = HANDLE_SENTINEL;
				CHECK(svc_call11(s_conn_ex, a2) == STATUS_SUCCESS &&
				      ch != HANDLE_SENTINEL && ch != 0,
				      "NtAlpcConnectPortEx does not treat ServerSecurityRequirements SD as SID (sd2)");
				if (ch != HANDLE_SENTINEL && ch != 0)
					close_handle(ch);
			}

			/* 8. Same-process port duplication + close original */
			ack = 'D';
			CHECK(write_all_fd(srv_cmd[1], &ack, 1) == 0 &&
			      read_all_fd(srv_ready[0], &ack, 1) == 0 && ack == '2',
			      "ALPC server duplicated listener and closed original");
			if (ack == '2') {
				uint64_t ch = HANDLE_SENTINEL;
				int64_t to = -20000000LL;
				uint64_t am[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0,
						    PTR(sid_other), 0, 0, 0, 0, PTR(&to) };
				uint64_t ap[11] = { PTR(&ch), PTR(&u_name), 0, 0, ALPC_MSGFLG_SYNC_REQUEST,
						    PTR(sid_srv), 0, 0, 0, 0, PTR(&to) };

				CHECK(svc_call11(s_conn, am) == STATUS_SERVER_SID_MISMATCH &&
				      ch == HANDLE_SENTINEL,
				      "duplicated ALPC listener rejects mismatched SID");
				ch = HANDLE_SENTINEL;
				CHECK(svc_call11(s_conn, ap) == STATUS_SUCCESS &&
				      ch != HANDLE_SENTINEL && ch != 0,
				      "duplicated ALPC listener accepts matching owner primary SID");
				if (ch != HANDLE_SENTINEL && ch != 0)
					close_handle(ch);
			}

			ack = 'Q';
			(void)write_all_fd(srv_cmd[1], &ack, 1);

			if (ro_page != MAP_FAILED)
				munmap(ro_page, 4096);
			if (guard_pair != MAP_FAILED)
				munmap(guard_pair, 8192);
			close(g_fd);
alpc_cli_exit:
			cc.pass = g_pass;
			cc.fail = g_fail;
			(void)write_all_fd(cli_cnt[1], &cc, sizeof(cc));
			close(srv_ready[0]);
			close(srv_cmd[1]);
			close(cli_cnt[1]);
			_exit(g_fail ? 1 : 0);
		}

		close(cli_cnt[1]);
		if (cpid > 0) {
			collect_sid_child(cpid, cli_cnt[0]);
		} else {
			CHECK(0, "fork ALPC SID client child");
			close(cli_cnt[0]);
			msg = 'Q';
			(void)write_all_fd(srv_cmd[1], &msg, 1);
		}
		collect_sid_child(spid, srv_cnt[0]);
		close(srv_ready[0]);
		close(srv_cmd[1]);
	}

	/* C. Cross-process port duplication: owner closing handle disconnects port */
	{
		char pname[96];
		uint16_t wname[128];
		struct ustr u_name;
		struct oattr conn_oa;
		int p_b_ready[2], p_a_to_b[2], p_b_done[2], p_closed[2], p_exit[2];
		int a_cnt[2], b_cnt[2];
		pid_t apid, bpid;
		uint8_t byte = 0;

		snprintf(pname, sizeof(pname), "\\RPC Control\\k6c_sid_xdup_%d", (int)getpid());
		make_ustr(&u_name, wname, pname);
		memset(&conn_oa, 0, sizeof(conn_oa));
		conn_oa.length = sizeof(conn_oa);
		conn_oa.name = PTR(&u_name);

		if (pipe(p_b_ready) != 0 || pipe(p_a_to_b) != 0 || pipe(p_b_done) != 0 ||
		    pipe(p_closed) != 0 || pipe(p_exit) != 0 ||
		    pipe(a_cnt) != 0 || pipe(b_cnt) != 0) {
			CHECK(0, "create ALPC cross-dup pipes");
			return;
		}

		fflush(stdout);
		fflush(stderr);
		bpid = fork();
		if (bpid == 0) {
			uint64_t dup_h = 0;
			uint8_t rbuf[128];
			uint64_t rlen = sizeof(rbuf);
			int64_t poll = 0;
			struct sid_child_counts cc;

			alarm(10);
			close(p_b_ready[0]);
			close(p_a_to_b[1]);
			close(p_b_done[0]);
			close(p_closed[0]);
			close(p_closed[1]);
			close(p_exit[1]);
			close(a_cnt[0]);
			close(a_cnt[1]);
			close(b_cnt[0]);
			g_pass = 0;
			g_fail = 0;
			g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
			if (g_fd >= 0) {
				CHECK(set_proc_primary_sid(sid_other) == STATUS_SUCCESS,
				      "ALPC xdup holder B sets distinct SID");
				byte = 'B';
				(void)write_all_fd(p_b_ready[1], &byte, 1);
				if (read_all_fd(p_a_to_b[0], &dup_h, sizeof(dup_h)) == 0 && dup_h) {
					uint64_t swa[11] = { dup_h, 0, 0, 0, PTR(rbuf),
							     PTR(&rlen), 0, PTR(&poll) };

					CHECK(svc_call11(s_swr, swa) == STATUS_ACCESS_DENIED,
					      "ALPC non-owner holder B cannot receive on duplicated listener");
					byte = 'D';
					(void)write_all_fd(p_b_done[1], &byte, 1);
					(void)read_all_fd(p_exit[0], &byte, 1);
					close_handle(dup_h);
				}
				close(g_fd);
			}
			cc.pass = g_pass;
			cc.fail = g_fail;
			(void)write_all_fd(b_cnt[1], &cc, sizeof(cc));
			close(p_b_ready[1]);
			close(p_a_to_b[0]);
			close(p_b_done[1]);
			close(p_exit[0]);
			close(b_cnt[1]);
			_exit(g_fail ? 1 : 0);
		}

		fflush(stdout);
		fflush(stderr);
		apid = (bpid > 0) ? fork() : -1;
		if (apid == 0) {
			uint64_t listen_h = 0, proc_b = 0, dup_h = 0;
			uint64_t cid[2] = { (uint64_t)bpid << 2, 0 };
			struct sid_child_counts cc;

			alarm(10);
			close(p_b_ready[1]);
			close(p_a_to_b[0]);
			close(p_b_done[1]);
			close(p_closed[0]);
			close(p_exit[0]);
			close(p_exit[1]);
			close(a_cnt[0]);
			close(b_cnt[0]);
			close(b_cnt[1]);
			g_pass = 0;
			g_fail = 0;
			g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
			if (g_fd >= 0) {
				uint64_t ca[11] = { PTR(&listen_h), PTR(&conn_oa), 0 };
				uint64_t oa[11] = { PTR(&proc_b), 0x40U, 0, PTR(cid) };

				CHECK(set_proc_primary_sid(sid_srv) == STATUS_SUCCESS,
				      "ALPC xdup owner A sets primary SID");
				CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && listen_h,
				      "ALPC xdup owner A creates listener");
				CHECK(read_all_fd(p_b_ready[0], &byte, 1) == 0 && byte == 'B',
				      "ALPC xdup holder B ready");
				CHECK(svc_call11(s_open_p, oa) == STATUS_SUCCESS && proc_b,
				      "ALPC xdup owner A opens holder B");
				if (listen_h && proc_b) {
					uint64_t da[11] = { UINT64_MAX, listen_h, proc_b,
							    PTR(&dup_h), 0, 0, 2U };

					CHECK(svc_call11(s_dup, da) == STATUS_SUCCESS && dup_h,
					      "ALPC xdup owner A duplicates listener into holder B");
					(void)write_all_fd(p_a_to_b[1], &dup_h, sizeof(dup_h));
					CHECK(read_all_fd(p_b_done[0], &byte, 1) == 0 && byte == 'D',
					      "ALPC xdup holder B checked non-owner receive");
				}
				if (listen_h)
					close_handle(listen_h);
				if (proc_b)
					close_handle(proc_b);
				close(g_fd);
			}
			byte = 'C';
			(void)write_all_fd(p_closed[1], &byte, 1);
			cc.pass = g_pass;
			cc.fail = g_fail;
			(void)write_all_fd(a_cnt[1], &cc, sizeof(cc));
			close(p_b_ready[0]);
			close(p_a_to_b[1]);
			close(p_b_done[0]);
			close(p_closed[1]);
			close(a_cnt[1]);
			_exit(g_fail ? 1 : 0);
		}

		close(p_b_ready[0]);
		close(p_b_ready[1]);
		close(p_a_to_b[0]);
		close(p_a_to_b[1]);
		close(p_b_done[0]);
		close(p_b_done[1]);
		close(p_closed[1]);
		close(p_exit[0]);
		close(a_cnt[1]);
		close(b_cnt[1]);

		CHECK(apid > 0 && bpid > 0 &&
		      read_all_fd(p_closed[0], &byte, 1) == 0 && byte == 'C',
		      "ALPC xdup owner closed its handle while holder B stays alive");
		if (byte == 'C') {
			uint64_t ch = HANDLE_SENTINEL;
			uint64_t a[11] = { PTR(&ch), PTR(&u_name), 0, 0, 0, PTR(sid_srv) };

			CHECK(svc_call11(s_conn, a) == STATUS_OBJECT_NAME_NOT_FOUND &&
			      ch == HANDLE_SENTINEL,
			      "NtAlpcConnectPort fails after owner closes handle despite peer duplicate");
			if (ch != HANDLE_SENTINEL)
				close_handle(ch);
		}
		byte = 'X';
		(void)write_all_fd(p_exit[1], &byte, 1);
		close(p_closed[0]);
		close(p_exit[1]);
		if (apid > 0)
			collect_sid_child(apid, a_cnt[0]);
		else
			close(a_cnt[0]);
		if (bpid > 0)
			collect_sid_child(bpid, b_cnt[0]);
		else
			close(b_cnt[0]);
	}
}

int main(void)
{
	int32_t s_create, s_conn, s_conn_ex, s_accept, s_swr, s_set_info, s_q_info, s_q_msg;
	int32_t s_sec_create, s_sec_del, s_view_create, s_view_del;
	int32_t s_open_proc, s_imp, s_q_obj, s_iocp_create, s_iocp_rm;
	int32_t s_open_ttok, s_set_thrd;

	alarm(25);
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create      = svc_lookup("NtAlpcCreatePort");
	s_conn        = svc_lookup("NtAlpcConnectPort");
	s_conn_ex     = svc_lookup("NtAlpcConnectPortEx");
	s_accept      = svc_lookup("NtAlpcAcceptConnectPort");
	s_swr         = svc_lookup("NtAlpcSendWaitReceivePort");
	s_set_info    = svc_lookup("NtAlpcSetInformation");
	s_q_info      = svc_lookup("NtAlpcQueryInformation");
	s_q_msg       = svc_lookup("NtAlpcQueryInformationMessage");
	s_sec_create  = svc_lookup("NtAlpcCreatePortSection");
	s_sec_del     = svc_lookup("NtAlpcDeletePortSection");
	s_view_create = svc_lookup("NtAlpcCreateSectionView");
	s_view_del    = svc_lookup("NtAlpcDeleteSectionView");
	s_open_proc   = svc_lookup("NtAlpcOpenSenderProcess");
	s_imp         = svc_lookup("NtAlpcImpersonateClientOfPort");
	s_q_obj       = svc_lookup("NtQueryObject");
	s_iocp_create = svc_lookup("NtCreateIoCompletion");
	s_iocp_rm     = svc_lookup("NtRemoveIoCompletion");
	s_open_ttok   = svc_lookup("NtOpenThreadToken");
	s_set_thrd    = svc_lookup("NtSetInformationThread");

	CHECK(s_create >= 0 && s_conn >= 0 && s_accept >= 0 && s_swr >= 0,
	      "lookup core ALPC services");
	CHECK(s_sec_create >= 0 && s_view_create >= 0 && s_open_proc >= 0 && s_imp >= 0,
	      "lookup section/view/security ALPC services");

	/* 1. Missing port returns OBJECT_NAME_NOT_FOUND */
	{
		uint16_t w[64];
		struct ustr us;
		uint64_t h = 0;
		make_ustr(&us, w, "\\RPC Control\\nonexistent_k6c_test");
		uint64_t a[11] = { (uint64_t)(uintptr_t)&h, (uint64_t)(uintptr_t)&us, 0 };
		CHECK(svc_call11(s_conn, a) == STATUS_OBJECT_NAME_NOT_FOUND,
		      "connect to missing port -> STATUS_OBJECT_NAME_NOT_FOUND");
	}

	/* 2. Built-in kernel \PowerPort accepts and replies STATUS_SUCCESS */
	{
		uint16_t w[64];
		struct ustr us;
		uint64_t ph = 0;
		make_ustr(&us, w, "\\PowerPort");
		uint64_t a[11] = { (uint64_t)(uintptr_t)&ph, (uint64_t)(uintptr_t)&us, 0 };
		CHECK(svc_call11(s_conn, a) == STATUS_SUCCESS && ph != 0,
		      "connect to built-in \\PowerPort");

		uint8_t sbuf[64], rbuf[64];
		memset(sbuf, 0, sizeof(sbuf));
		memset(rbuf, 0, sizeof(rbuf));
		struct port_msg *sm = (struct port_msg *)sbuf;
		sm->data_len = 4;
		sm->total_len = sizeof(*sm) + 4;
		sm->type = 1;
		uint64_t rlen = sizeof(rbuf);
		uint64_t swa[11] = { ph, ALPC_MSGFLG_SYNC_REQUEST, (uint64_t)(uintptr_t)sbuf, 0,
				     (uint64_t)(uintptr_t)rbuf, (uint64_t)(uintptr_t)&rlen, 0 };
		CHECK(svc_call11(s_swr, swa) == STATUS_SUCCESS && rlen == sizeof(*sm) + 4,
		      "sync request to built-in \\PowerPort succeeds");
		close_handle(ph);
	}

	/* 3. Cross-process ALPC server + client + IOCP + shmem View + Impersonate + OpenSender */
	char pname[96];
	snprintf(pname, sizeof(pname), "\\RPC Control\\k6c_test_%d", (int)getpid());
	uint16_t wname[128];
	struct ustr u_name;
	make_ustr(&u_name, wname, pname);
	struct oattr oa;
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = (uint64_t)(uintptr_t)&u_name;

	uint64_t listen_h = 0, iocp_h = 0, unrelated = 0;
	{
		uint64_t a[11] = { (uint64_t)(uintptr_t)&listen_h, (uint64_t)(uintptr_t)&oa, 0 };
		CHECK(svc_call11(s_create, a) == STATUS_SUCCESS && listen_h != 0,
		      "NtAlpcCreatePort");
		uint64_t other[11] = { PTR(&unrelated) };
		CHECK(svc_call11(s_create, other) == STATUS_SUCCESS && unrelated,
		      "create unrelated inbox");
		struct port_msg none = { .pid = (uint64_t)getpid() << 2, .tid = (uint64_t)getpid() << 2 };
		reject_sender(listen_h, &none);

		uint8_t tbuf[256];
		memset(tbuf, 0, sizeof(tbuf));
		uint64_t qa[11] = { listen_h, 2, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf), 0 };
		CHECK(svc_call11(s_q_obj, qa) == STATUS_SUCCESS &&
		      ustr_eq((struct ustr *)tbuf, "ALPC Port"),
		      "NtQueryObject(Type) == ALPC Port");

		uint64_t ia[11] = { (uint64_t)(uintptr_t)&iocp_h, 0x001F0003U, 0, 1, 0 };
		CHECK(svc_call11(s_iocp_create, ia) == STATUS_SUCCESS && iocp_h != 0,
		      "create IoCompletion for ALPC server");

		uint64_t assoc[2] = { 0xCAFEBABEULL, iocp_h };
		uint64_t sa[11] = { listen_h, 2, (uint64_t)(uintptr_t)assoc, sizeof(assoc), 0 };
		CHECK(svc_call11(s_set_info, sa) == STATUS_SUCCESS,
		      "NtAlpcSetInformation(AssociateCompletionPort)");
	}

	pid_t cpid = fork();
	if (cpid == 0) {
		alarm(12);
		int cfd = open("/dev/glassbone", O_RDWR);
		if (cfd < 0)
			_exit(10);
		g_fd = cfd;

		uint64_t ch = 0;
		uint8_t cmsg[128];
		memset(cmsg, 0, sizeof(cmsg));
		struct port_msg *cm = (struct port_msg *)cmsg;
		memcpy(cmsg + sizeof(*cm), "HELLO", 6);
		cm->data_len = 6;
		cm->total_len = sizeof(*cm) + 6;
		uint64_t clen = sizeof(cmsg);
		struct { uint32_t flags, length, level, padding; uint64_t max_length; }
			attrs = { 0x10000U, 12, 2, 0, 0 };
		uint64_t ca[11] = { (uint64_t)(uintptr_t)&ch, (uint64_t)(uintptr_t)&u_name,
				    0, PTR(&attrs), ALPC_MSGFLG_SYNC_REQUEST, 0,
				    (uint64_t)(uintptr_t)cmsg,
				    (uint64_t)(uintptr_t)&clen, 0, 0, 0 };
		if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !ch)
			_exit(11);
		if (strcmp((char *)(cmsg + sizeof(*cm)), "WELCOME") != 0)
			_exit(12);

		/* Allocate shmem port section + view and send large payload in view! */
		uint64_t sec_h = 0, sec_sz = 0;
		uint64_t sa[11] = { ch, 0, 0, 8192, (uint64_t)(uintptr_t)&sec_h,
				    (uint64_t)(uintptr_t)&sec_sz, 0 };
		if (svc_call11(s_sec_create, sa) != STATUS_SUCCESS || !sec_h)
			_exit(13);

		struct view_attr va;
		memset(&va, 0, sizeof(va));
		va.section_handle = sec_h;
		va.view_size = 8192;
		uint64_t vca[11] = { ch, 0, (uint64_t)(uintptr_t)&va, 0 };
		if (svc_call11(s_view_create, vca) != STATUS_SUCCESS || !va.view_base)
			_exit(14);
		memcpy((void *)(uintptr_t)va.view_base, "SHMEM-ZERO-COPY-K6C", 20);

		/* Sync request carrying both inline payload and ALPC_DATA_VIEW_ATTR */
		uint8_t sbuf[128], rbuf[128];
		uint8_t sattr[8 + sizeof(struct view_attr) + sizeof(struct ctx_attr)];
		memset(sbuf, 0, sizeof(sbuf));
		memset(rbuf, 0, sizeof(rbuf));
		memset(sattr, 0, sizeof(sattr));
		struct port_msg *sm = (struct port_msg *)sbuf;
		memcpy(sbuf + sizeof(*sm), "PING", 5);
		sm->data_len = 5;
		sm->total_len = sizeof(*sm) + 5;
		sm->type = 1;

		struct attr_hdr *sh = (struct attr_hdr *)sattr;
		sh->allocated = ALPC_ATTR_VIEW | ALPC_ATTR_CONTEXT;
		sh->valid = ALPC_ATTR_VIEW | ALPC_ATTR_CONTEXT;
		struct view_attr *sv = (struct view_attr *)(sattr + 8);
		*sv = va;
		struct ctx_attr *sc = (struct ctx_attr *)(sattr + 8 + sizeof(struct view_attr));
		sc->msg_ctx = 0x99887766ULL;

		uint64_t rlen = sizeof(rbuf);
		uint64_t swa[11] = { ch, ALPC_MSGFLG_SYNC_REQUEST, (uint64_t)(uintptr_t)sbuf,
				     (uint64_t)(uintptr_t)sattr, (uint64_t)(uintptr_t)rbuf,
				     (uint64_t)(uintptr_t)&rlen, 0, 0 };
		if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
			_exit(15);
		if (strcmp((char *)(rbuf + sizeof(*sm)), "PONG-OK") != 0)
			_exit(16);

		uint64_t vda[11] = { ch, 0, va.view_base, 0 };
		svc_call11(s_view_del, vda);
		uint64_t sda[11] = { ch, 0, sec_h, 0 };
		svc_call11(s_sec_del, sda);
		close_handle(ch);
		close(cfd);
		_exit(0);
	}

	/* Server receives completion notification on IoCompletion for LPC_CONNECTION_REQUEST */
	uint64_t ck = 0, ca_ctx = 0;
	struct iosb io;
	int64_t to_3s = -30000000LL;
	{
		uint64_t ra[11] = { iocp_h, (uint64_t)(uintptr_t)&ck,
				    (uint64_t)(uintptr_t)&ca_ctx, (uint64_t)(uintptr_t)&io,
				    (uint64_t)(uintptr_t)&to_3s, 0 };
		CHECK(svc_call11(s_iocp_rm, ra) == STATUS_SUCCESS && ck == 0xCAFEBABEULL,
		      "LPC_CONNECTION_REQUEST posted completion to kernel IoCompletion");
	}

	uint8_t rbuf[256];
	uint64_t rlen = sizeof(rbuf);
	memset(rbuf, 0, sizeof(rbuf));
	{
		uint64_t swa[11] = { listen_h, 0, 0, 0, (uint64_t)(uintptr_t)rbuf,
				     (uint64_t)(uintptr_t)&rlen, 0, (uint64_t)(uintptr_t)&to_3s };
		struct port_msg *rm = (struct port_msg *)rbuf;
		CHECK(svc_call11(s_swr, swa) == STATUS_SUCCESS && (rm->type & 0xFF) == 10 &&
		      rm->pid == ((uint64_t)cpid << 2) && strcmp((char *)(rbuf + sizeof(*rm)), "HELLO") == 0,
		      "server received LPC_CONNECTION_REQUEST with child PID and HELLO");
		check_sender(listen_h, rm);
		reject_sender(unrelated, rm);
		struct port_msg changed = *rm;
		changed.pid = (uint64_t)getpid() << 2;
		reject_foreign_sender(listen_h, &changed);
		uint64_t bad_accept[11] = { 0, unrelated, 0, 0, 0, 0, PTR(rm), 0, 0 };
		CHECK(svc_call11(s_accept, bad_accept) == STATUS_REPLY_MISMATCH,
		      "an unrelated listener cannot consume a pending connection");
	}

	/* Accept connection with PortContext = 0x12345678 and reply "WELCOME" */
	uint64_t srv_comm_h = 0;
	{
		struct port_msg *rm = (struct port_msg *)rbuf;
		memcpy(rbuf + sizeof(*rm), "WELCOME", 8);
		rm->data_len = 8;
		rm->total_len = sizeof(*rm) + 8;
		uint64_t aa[11] = { (uint64_t)(uintptr_t)&srv_comm_h, listen_h, 0, 0, 0,
				    0x12345678ULL, (uint64_t)(uintptr_t)rbuf, 0, 1 };
		CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && srv_comm_h != 0,
		      "NtAlpcAcceptConnectPort");
		reject_sender(listen_h, rm);

		uint8_t qinfo[16];
		memset(qinfo, 0, sizeof(qinfo));
		uint64_t qa[11] = { srv_comm_h, 0, (uint64_t)(uintptr_t)qinfo, sizeof(qinfo), 0 };
		CHECK(svc_call11(s_q_info, qa) == STATUS_SUCCESS &&
		      *(uint64_t *)(qinfo + 8) == 0x12345678ULL,
		      "NtAlpcQueryInformation returns PortContext");
	}

	/* Server receives completion on IoCompletion for client's PING + shmem View! */
	{
		uint64_t ra[11] = { iocp_h, (uint64_t)(uintptr_t)&ck,
				    (uint64_t)(uintptr_t)&ca_ctx, (uint64_t)(uintptr_t)&io,
				    (uint64_t)(uintptr_t)&to_3s, 0 };
		CHECK(svc_call11(s_iocp_rm, ra) == STATUS_SUCCESS && ck == 0xCAFEBABEULL,
		      "client request posted completion to kernel IoCompletion");
	}

	uint8_t rattr[8 + sizeof(struct view_attr) + sizeof(struct ctx_attr)];
	memset(rbuf, 0, sizeof(rbuf));
	memset(rattr, 0, sizeof(rattr));
	((struct attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW | ALPC_ATTR_CONTEXT;
	rlen = sizeof(rbuf);
	{
		uint64_t swa[11] = { listen_h, 0, 0, 0, (uint64_t)(uintptr_t)rbuf,
				     (uint64_t)(uintptr_t)&rlen, (uint64_t)(uintptr_t)rattr,
				     (uint64_t)(uintptr_t)&to_3s };
		struct port_msg *rm = (struct port_msg *)rbuf;
		struct attr_hdr *rh = (struct attr_hdr *)rattr;
		struct view_attr *rv = (struct view_attr *)(rattr + 8);
		struct ctx_attr *rc = (struct ctx_attr *)(rattr + 8 + sizeof(struct view_attr));

		CHECK(svc_call11(s_swr, swa) == STATUS_SUCCESS &&
		      strcmp((char *)(rbuf + sizeof(*rm)), "PING") == 0,
		      "server received PING request");
		check_sender(srv_comm_h, rm);
		reject_sender(unrelated, rm);
		struct port_msg changed = *rm;
		changed.tid = (uint64_t)getpid() << 2;
		reject_foreign_sender(listen_h, &changed);
		changed = *rm;
		changed.cb_id ^= 1;
		reject_sender(listen_h, &changed);
		changed = *rm;
		changed.msg_id = 0;
		reject_sender(listen_h, &changed);
		CHECK((rh->valid & ALPC_ATTR_CONTEXT) && rc->port_ctx == 0x12345678ULL,
		      "received ALPC_CONTEXT_ATTR carries PortContext");
		CHECK((rh->valid & ALPC_ATTR_VIEW) && rv->view_base != 0 &&
		      strcmp((char *)(uintptr_t)rv->view_base, "SHMEM-ZERO-COPY-K6C") == 0,
		      "received ALPC_DATA_VIEW_ATTR mapped child's exact shmem pages!");

		/* Real Ring-0 NtAlpcOpenSenderProcess, NtAlpcImpersonateClientOfPort, QuerySID */
		uint64_t sproc_h = 0;
		uint64_t opa[11] = { (uint64_t)(uintptr_t)&sproc_h, listen_h,
				     (uint64_t)(uintptr_t)rbuf, 0, 0x0400U, 0 };
		CHECK(svc_call11(s_open_proc, opa) == STATUS_SUCCESS && sproc_h != 0,
		      "NtAlpcOpenSenderProcess opens real kernel Process handle");
		close_handle(sproc_h);

		uint8_t sid[68];
		uint32_t sid_len = 0;
		uint64_t qma[11] = { listen_h, (uint64_t)(uintptr_t)rbuf, 0,
				     (uint64_t)(uintptr_t)sid, sizeof(sid),
				     (uint64_t)(uintptr_t)&sid_len };
		CHECK(svc_call11(s_q_msg, qma) == STATUS_SUCCESS && sid_len >= 12 && sid[0] == 1,
		      "NtAlpcQueryInformationMessage(SID) returns real sender SID");

		int s_q_tok = svc_lookup("NtQueryInformationToken");
		uint64_t ttok = 0, z = 0;
		uint32_t ilvl = 99, ilen = 0;
		uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1,
				     (uint64_t)(uintptr_t)&ttok, 0 };
		uint64_t rva[11] = { (uint64_t)-2LL, 5, (uint64_t)(uintptr_t)&z, sizeof(z), 0 };
		uint64_t impa[11] = { listen_h, (uint64_t)(uintptr_t)rbuf, 4 };

		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort(flags=4) installs Identification token");
		ttok = 0;
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
		      "NtOpenThreadToken succeeds for Identification impersonation token");
		if (ttok) {
			uint64_t qta[11] = { ttok, 9 /* TokenImpersonationLevel */,
					     (uint64_t)(uintptr_t)&ilvl, sizeof(ilvl),
					     (uint64_t)(uintptr_t)&ilen };
			CHECK(s_q_tok >= 0 && svc_call11(s_q_tok, qta) == STATUS_SUCCESS &&
			      ilvl == 1,
			      "flags=4 downgrades to SecurityIdentification (1), not full impersonation");
			close_handle(ttok);
		}
		svc_call11(s_set_thrd, rva);

		impa[2] = 1;
		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort(flags=1) preserves client token on Win11");
		ttok = 0;
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
		      "NtOpenThreadToken succeeds for flags=1 client impersonation token");
		if (ttok) {
			uint8_t ubuf[128];
			uint32_t ulen = 0;
			uint64_t qta[11] = { ttok, 1 /* TokenUser */,
					     (uint64_t)(uintptr_t)ubuf, sizeof(ubuf),
					     (uint64_t)(uintptr_t)&ulen };
			uint64_t qla[11] = { ttok, 9 /* TokenImpersonationLevel */,
					     (uint64_t)(uintptr_t)&ilvl, sizeof(ilvl),
					     (uint64_t)(uintptr_t)&ilen };
			uint64_t sid_ptr = 0;
			int is_anon = 0;

			memset(ubuf, 0, sizeof(ubuf));
			ilvl = 99;
			if (s_q_tok >= 0 && svc_call11(s_q_tok, qta) == STATUS_SUCCESS &&
			    ulen >= 28) {
				const uint8_t *s;
				uint32_t rid = 0;

				memcpy(&sid_ptr, ubuf, sizeof(sid_ptr));
				s = (const uint8_t *)(uintptr_t)sid_ptr;
				if (s >= ubuf && s + 12 <= ubuf + sizeof(ubuf)) {
					memcpy(&rid, s + 8, sizeof(rid));
					is_anon = (s[0] == 1 && s[1] == 1 && s[2] == 0 &&
						   s[3] == 0 && s[4] == 0 && s[5] == 0 &&
						   s[6] == 0 && s[7] == 5 && rid == 7U);
				}
			}
			CHECK(!is_anon && svc_call11(s_q_tok, qla) == STATUS_SUCCESS && ilvl == 2,
			      "flags=1 on Impersonation client keeps real client SID at SecurityImpersonation");
			close_handle(ttok);
		}
		svc_call11(s_set_thrd, rva);

		impa[2] = 3;
		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort(flags=3) installs S-1-5-7 at SecurityAnonymous");
		ttok = 0;
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_CANT_OPEN_ANONYMOUS,
		      "flags=3 Anonymous-level S-1-5-7 rejects NtOpenThreadToken with CANT_OPEN_ANONYMOUS");
		svc_call11(s_set_thrd, rva);

		impa[2] = 2;
		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort(flags=2) installs Anonymous token");
		ttok = 0;
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_CANT_OPEN_ANONYMOUS,
		      "NtOpenThreadToken rejects Anonymous token with STATUS_CANT_OPEN_ANONYMOUS");
		svc_call11(s_set_thrd, rva);

		impa[2] = 0xc;
		CHECK(svc_call11(s_imp, impa) == STATUS_ACCESS_DENIED,
		      "NtAlpcImpersonateClientOfPort(flags=0xc) denies Delegation past Impersonation");
		impa[2] = 0x10;
		CHECK(svc_call11(s_imp, impa) == STATUS_INVALID_PARAMETER,
		      "NtAlpcImpersonateClientOfPort(flags=0x10) rejects unknown flag bits");

		impa[2] = 0;
		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort impersonates sender token");
		ttok = 0;
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
		      "NtOpenThreadToken succeeds during ALPC client impersonation");
		if (ttok) {
			ilvl = 99;
			uint64_t qta[11] = { ttok, 9, (uint64_t)(uintptr_t)&ilvl, sizeof(ilvl),
					     (uint64_t)(uintptr_t)&ilen };
			CHECK(s_q_tok >= 0 && svc_call11(s_q_tok, qta) == STATUS_SUCCESS &&
			      ilvl == 2,
			      "flags=0 installs SecurityImpersonation (2) for Impersonation client");
			close_handle(ttok);
		}
		svc_call11(s_set_thrd, rva);

		/* Unmap receiver view + send reply "PONG-OK" */
		if (rv->view_base) {
			uint64_t vda[11] = { listen_h, 0, rv->view_base, 0 };
			svc_call11(s_view_del, vda);
		}
		memcpy(rbuf + sizeof(*rm), "PONG-OK", 8);
		rm->data_len = 8;
		rm->total_len = sizeof(*rm) + 8;
		uint64_t repa[11] = { listen_h, 0, (uint64_t)(uintptr_t)rbuf, 0, 0, 0, 0, 0 };
		uint64_t bad_reply[11] = { unrelated, 0, PTR(rm) };
		CHECK(svc_call11(s_swr, bad_reply) == STATUS_REPLY_MISMATCH,
		      "wrong inbox cannot take the pending reply");
		CHECK(svc_call11(s_swr, repa) == STATUS_SUCCESS, "server replies PONG-OK");
		reject_sender(listen_h, rm);
	}

	int wst = 0;
	waitpid(cpid, &wst, 0);
	CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "child ALPC client exited cleanly (0)");
	{
		uint64_t imp[11] = { srv_comm_h, PTR(rbuf) };
		CHECK(svc_call11(s_imp, imp) == STATUS_PORT_DISCONNECTED,
		      "closed peer returns STATUS_PORT_DISCONNECTED");
	}

	/* Connection-port self-post (MessageId == 0, non-sync, e.g. CoreMessagingRegistrar) */
	{
		uint64_t self_h = 0;
		uint64_t cpa[11] = {
			(uint64_t)(uintptr_t)&self_h, 0, 0,
		};
		uint8_t sbuf[128];
		uint8_t rbuf2[128];
		struct port_msg *sm = (struct port_msg *)sbuf;
		struct port_msg *rm2 = (struct port_msg *)rbuf2;
		uint64_t rlen2 = sizeof(rbuf2);
		int64_t to2 = -5000000LL; /* 500 ms */

		CHECK(svc_call11(s_create, cpa) == STATUS_SUCCESS && self_h != 0,
		      "NtAlpcCreatePort creates unnamed connection port for self-post");

		memset(sbuf, 0, sizeof(sbuf));
		sm->data_len = 8;
		sm->total_len = sizeof(*sm) + 8;
		memcpy(sbuf + sizeof(*sm), "SELFMSG", 8);
		uint64_t sp_args[11] = {
			self_h, 0x10000ULL /* ALPC_MSGFLG_RELEASE_MESSAGE */,
			(uint64_t)(uintptr_t)sbuf, 0, 0, 0, 0, 0,
		};
		CHECK(svc_call11(s_swr, sp_args) == STATUS_SUCCESS,
		      "connection-port self-post (MessageId=0) succeeds");

		memset(rbuf2, 0, sizeof(rbuf2));
		uint64_t rv_args[11] = {
			self_h, 0, 0, 0, (uint64_t)(uintptr_t)rbuf2,
			(uint64_t)(uintptr_t)&rlen2, 0, (uint64_t)(uintptr_t)&to2,
		};
		CHECK(svc_call11(s_swr, rv_args) == STATUS_SUCCESS &&
		      rm2->data_len == 8 &&
		      memcmp(rbuf2 + sizeof(*rm2), "SELFMSG", 8) == 0,
		      "connection-port self-post received back on own inbox");
		{
			int64_t poll = 0;
			uint64_t send[11] = { self_h, ALPC_MSGFLG_SYNC_REQUEST, PTR(sbuf), 0,
					      PTR(rbuf2), PTR(&rlen2), 0, PTR(&poll) };
			uint64_t receive[11] = { self_h, 0, 0, 0, PTR(rbuf2), PTR(&rlen2), 0, PTR(&poll) };

			rlen2 = sizeof(rbuf2);
			CHECK(svc_call11(s_swr, send) == STATUS_TIMEOUT, "unanswered self request times out");
			CHECK(svc_call11(s_swr, receive) == STATUS_SUCCESS && rm2->type == 12 && !rm2->data_len,
			      "a \"canceled\" message takes the place of an undelivered request");
			rlen2 = sizeof(rbuf2);
			CHECK(svc_call11(s_swr, receive) == STATUS_TIMEOUT, "and nothing else is left");
		}

		/* Milestone 12: Connection-port ALPC_MSGFLG_SYNC_REQUEST round-trip (dwm.exe) */
		{
			struct conn_sync_ctx sctx = { s_swr, self_h, 0 };
			pthread_t thr;
			uint8_t req_buf[128], rep_buf[128];
			struct port_msg *qm = (struct port_msg *)req_buf;
			struct port_msg *pm = (struct port_msg *)rep_buf;
			uint64_t rep_len = sizeof(rep_buf);
			int64_t sto = -20000000LL; /* 2 s */

			CHECK(pthread_create(&thr, NULL, conn_sync_responder, &sctx) == 0,
			      "spawn responder thread for connection-port sync request");
			usleep(20000);
			memset(req_buf, 0, sizeof(req_buf));
			memset(rep_buf, 0, sizeof(rep_buf));
			qm->data_len = 8;
			qm->total_len = sizeof(*qm) + 8;
			memcpy(req_buf + sizeof(*qm), "DWMSYNC", 8);
			uint64_t sq_args[11] = {
				self_h, ALPC_MSGFLG_SYNC_REQUEST,
				(uint64_t)(uintptr_t)req_buf, 0,
				(uint64_t)(uintptr_t)rep_buf, (uint64_t)(uintptr_t)&rep_len,
				0, (uint64_t)(uintptr_t)&sto,
			};
			CHECK(svc_call11(s_swr, sq_args) == STATUS_SUCCESS &&
			      pm->data_len == 8 &&
			      memcmp(rep_buf + sizeof(*pm), "DWMACK!", 8) == 0,
			      "connection-port ALPC_MSGFLG_SYNC_REQUEST receives reply");
			pthread_join(thr, NULL);
			CHECK(sctx.ok == 1,
			      "connection-port sync responder received DWMSYNC and replied");
		}
		close_handle(self_h);
	}

	close_handle(srv_comm_h);
	close_handle(unrelated);
	close_handle(listen_h);
	close_handle(iocp_h);

	/* RO-84: NtAlpcConnectPort RequiredServerSid + NtAlpcConnectPortEx SD separation */
	test_alpc_server_sid(s_create, s_conn, s_conn_ex, s_accept, s_swr, s_set_info,
			     s_iocp_create, s_iocp_rm);

	/* Identification-level client SQOS impersonation (e.g. RPC_C_IMP_LEVEL_IDENTIFY / RpcEptMapper) */
	{
		struct {
			uint32_t flags;
			uint32_t qos_len;
			uint32_t qos_imp;
			uint8_t  qos_ctx;
			uint8_t  qos_eff;
			uint16_t qos_pad;
			uint64_t max_msg_len;
		} cli_pa;
		uint16_t iw[64];
		struct ustr ius;
		struct oattr ioa;
		char iname[64];
		uint64_t ilisten = 0, icomm = 0;
		int s_q_tok = svc_lookup("NtQueryInformationToken");

		snprintf(iname, sizeof(iname), "\\RPC Control\\gb_alpc_ident_%d", (int)getpid());
		make_ustr(&ius, iw, iname);
		memset(&ioa, 0, sizeof(ioa));
		ioa.length = sizeof(ioa);
		ioa.name = PTR(&ius);
		uint64_t ca[11] = { PTR(&ilisten), PTR(&ioa), 0 };
		CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && ilisten != 0,
		      "create ALPC port for Identification SQOS test");

		pid_t ipid = fork();
		if (ipid == 0) {
			uint64_t cport = 0;
			uint8_t sreq[128], srep[128];
			struct port_msg *qm = (struct port_msg *)sreq;
			uint64_t rlen = sizeof(srep);
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(10);
			g_fd = cfd;

			memset(&cli_pa, 0, sizeof(cli_pa));
			cli_pa.flags = 0x10000U;
			cli_pa.qos_len = 12;
			cli_pa.qos_imp = 1; /* SecurityIdentification */
			cli_pa.qos_ctx = 1;
			cli_pa.max_msg_len = 256;
			uint64_t cna[11] = { PTR(&cport), PTR(&ius), 0, PTR(&cli_pa),
					     0, 0, 0, 0, 0, 0, 0 };
			if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cport)
				_exit(2);
			memset(sreq, 0, sizeof(sreq));
			memset(srep, 0, sizeof(srep));
			qm->data_len = 4;
			qm->total_len = sizeof(*qm) + 4;
			memcpy(sreq + sizeof(*qm), "IDNT", 4);
			uint64_t swa[11] = { cport, ALPC_MSGFLG_SYNC_REQUEST, PTR(sreq), 0,
					     PTR(srep), PTR(&rlen), 0, 0 };
			if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
				_exit(3);
			close_handle(cport);
			close(g_fd);
			_exit(0);
		}
		if (ipid > 0) {
			uint8_t msgbuf[128];
			struct port_msg *m = (struct port_msg *)msgbuf;
			uint64_t mlen = sizeof(msgbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { ilisten, 0, 0, 0, PTR(msgbuf), PTR(&mlen), 0, PTR(&to) };

			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS,
			      "Identification client connection request received");
			uint64_t aa[11] = { PTR(&icomm), ilisten, 0, 0, 0, 0, PTR(msgbuf), 0, 1 };
			CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && icomm != 0,
			      "accept Identification client connection");
			mlen = sizeof(msgbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS,
			      "receive request from Identification client");

			uint64_t ttok = 0, z = 0;
			uint32_t ilvl = 99, ilen = 0;
			uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1, PTR(&ttok), 0 };
			uint64_t rva[11] = { (uint64_t)-2LL, 5, PTR(&z), sizeof(z), 0 };
			uint64_t ia[11] = { ilisten, PTR(msgbuf), 0 };

			CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
			      "NtAlpcImpersonateClientOfPort(flags=0) succeeds for Identification client");
			CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
			      "NtOpenThreadToken succeeds on Identification client token");
			if (ttok) {
				uint64_t qta[11] = { ttok, 9, PTR(&ilvl), sizeof(ilvl), PTR(&ilen) };
				CHECK(s_q_tok >= 0 && svc_call11(s_q_tok, qta) == STATUS_SUCCESS &&
				      ilvl == 1,
				      "Identification client impersonates at SecurityIdentification (1)");
				close_handle(ttok);
			}
			svc_call11(s_set_thrd, rva);

			ia[2] = 1;
			CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
			      "NtAlpcImpersonateClientOfPort(flags=1) succeeds for Identification client");
			ttok = 0;
			CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
			      "NtOpenThreadToken succeeds for flags=1 on Identification client");
			if (ttok) {
				uint8_t ubuf[128];
				uint32_t ulen = 0;
				uint64_t qta[11] = { ttok, 1 /* TokenUser */,
						     PTR(ubuf), sizeof(ubuf), PTR(&ulen) };
				uint64_t qla[11] = { ttok, 9, PTR(&ilvl), sizeof(ilvl), PTR(&ilen) };
				uint64_t sid_ptr = 0;
				int is_anon = 0;

				memset(ubuf, 0, sizeof(ubuf));
				ilvl = 99;
				if (s_q_tok >= 0 && svc_call11(s_q_tok, qta) == STATUS_SUCCESS &&
				    ulen >= 28) {
					const uint8_t *s;
					uint32_t rid = 0;

					memcpy(&sid_ptr, ubuf, sizeof(sid_ptr));
					s = (const uint8_t *)(uintptr_t)sid_ptr;
					if (s >= ubuf && s + 12 <= ubuf + sizeof(ubuf)) {
						memcpy(&rid, s + 8, sizeof(rid));
						is_anon = (s[0] == 1 && s[1] == 1 && s[2] == 0 &&
							   s[3] == 0 && s[4] == 0 && s[5] == 0 &&
							   s[6] == 0 && s[7] == 5 && rid == 7U);
					}
				}
				CHECK(!is_anon && svc_call11(s_q_tok, qla) == STATUS_SUCCESS &&
				      ilvl == 1,
				      "flags=1 on Identification client keeps real client SID at SecurityIdentification");
				close_handle(ttok);
			}
			svc_call11(s_set_thrd, rva);

			ia[2] = 4;
			CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
			      "NtAlpcImpersonateClientOfPort(flags=4) succeeds for Identification client");
			svc_call11(s_set_thrd, rva);

			ia[2] = 8;
			CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
			      "NtAlpcImpersonateClientOfPort(flags=8) denies upgrading Identification client");

			m->data_len = 4;
			m->total_len = sizeof(*m) + 4;
			uint64_t sa[11] = { ilisten, 0, PTR(msgbuf), 0, 0, 0, 0, 0 };
			CHECK(svc_call11(s_swr, sa) == STATUS_SUCCESS,
			      "reply to Identification client");
			int iwst = 0;
			waitpid(ipid, &iwst, 0);
			CHECK(WIFEXITED(iwst) && WEXITSTATUS(iwst) == 0,
			      "Identification client exited cleanly");
		}
		if (icomm)
			close_handle(icomm);
		if (ilisten)
			close_handle(ilisten);
	}

	/* Handle + Token attributes across Connect/Accept/SendWaitReceive & refusal reply payload */
	{
		struct {
			struct attr_hdr hdr;
			struct ctx_attr ctx;
			struct handle_attr ha;
		} cli_out_attr, cli_in_attr, srv_acc_attr;
		struct {
			struct attr_hdr hdr;
			struct ctx_attr ctx;
			struct handle_attr ha;
			struct token_attr tok;
		} srv_recv_attr;
		uint16_t hw[64];
		struct ustr hus;
		struct oattr hoa;
		char hname[64];
		uint64_t hlisten = 0, hcomm = 0, ev_s = 0;
		int32_t s_cev = svc_lookup("NtCreateEvent");
		int32_t s_sev = svc_lookup("NtSetEvent");
		int32_t s_wait = svc_lookup("NtWaitForSingleObject");

		snprintf(hname, sizeof(hname), "\\RPC Control\\gb_alpc_htok_%d", (int)getpid());
		make_ustr(&hus, hw, hname);
		memset(&hoa, 0, sizeof(hoa));
		hoa.length = sizeof(hoa);
		hoa.name = PTR(&hus);
		uint64_t ca[11] = { PTR(&hlisten), PTR(&hoa), 0 };
		CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && hlisten != 0,
		      "create ALPC port for Handle/Token attr test");

		uint64_t cea[11] = { PTR(&ev_s), 0x001F0003U, 0, 0, 0 };
		CHECK(s_cev >= 0 && svc_call11(s_cev, cea) == STATUS_SUCCESS && ev_s != 0,
		      "create server event for ALPC handle passing");

		pid_t hpid = fork();
		if (hpid == 0) {
			uint64_t cport = 0, ev_c = 0;
			uint8_t sreq[128], srep[128];
			struct port_msg *qm = (struct port_msg *)sreq;
			uint64_t rlen = sizeof(srep);
			int64_t zto = 0;
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(10);
			g_fd = cfd;

			uint64_t eca[11] = { PTR(&ev_c), 0x001F0003U, 0, 0, 0 };
			if (svc_call11(s_cev, eca) != STATUS_SUCCESS || !ev_c)
				_exit(11);

			memset(&cli_out_attr, 0, sizeof(cli_out_attr));
			cli_out_attr.hdr.allocated = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE;
			cli_out_attr.hdr.valid = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE;
			cli_out_attr.ctx.msg_ctx = 0x55AAULL;
			cli_out_attr.ha.flags = ALPC_HANDLEFLG_SAME_ACCESS;
			cli_out_attr.ha.handle = ev_c;

			memset(&cli_in_attr, 0, sizeof(cli_in_attr));
			cli_in_attr.hdr.allocated = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE;

			uint64_t cna[11] = { PTR(&cport), PTR(&hus), 0, 0, ALPC_MSGFLG_SYNC_REQUEST,
					     0, 0, 0,
					     PTR(&cli_out_attr), PTR(&cli_in_attr), 0 };
			if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cport)
				_exit(12);
			if (!(cli_in_attr.hdr.valid & ALPC_ATTR_HANDLE) || !cli_in_attr.ha.handle)
				_exit(13);
			if (!(cli_in_attr.hdr.valid & ALPC_ATTR_CONTEXT) ||
			    cli_in_attr.ctx.msg_ctx != 0x55AAULL)
				_exit(14);
			/* Server signaled our ev_c before accepting */
			uint64_t wa[11] = { ev_c, 0, PTR(&zto) };
			if (svc_call11(s_wait, wa) != STATUS_SUCCESS)
				_exit(15);
			/* Signal server's ev_s via the received handle */
			uint64_t sa[11] = { cli_in_attr.ha.handle, 0 };
			if (svc_call11(s_sev, sa) != STATUS_SUCCESS)
				_exit(16);
			close_handle(cli_in_attr.ha.handle);

			/* Send a sync request with ev_c attached */
			memset(sreq, 0, sizeof(sreq));
			memset(srep, 0, sizeof(srep));
			qm->data_len = 4;
			qm->total_len = sizeof(*qm) + 4;
			memcpy(sreq + sizeof(*qm), "HMSG", 4);
			cli_out_attr.hdr.valid = ALPC_ATTR_HANDLE;
			uint64_t swa[11] = { cport, ALPC_MSGFLG_SYNC_REQUEST, PTR(sreq),
					     PTR(&cli_out_attr), PTR(srep), PTR(&rlen), 0, 0 };
			if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
				_exit(17);

			close_handle(cport);
			close_handle(ev_c);
			close(g_fd);
			_exit(0);
		}
		if (hpid > 0) {
			uint8_t msgbuf[128];
			struct port_msg *m = (struct port_msg *)msgbuf;
			uint64_t mlen = sizeof(msgbuf);
			int64_t to = -20000000LL;
			int64_t zto = 0;

			memset(&srv_recv_attr, 0, sizeof(srv_recv_attr));
			srv_recv_attr.hdr.allocated = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE |
						      ALPC_ATTR_TOKEN;
			uint64_t ra[11] = { hlisten, 0, 0, 0, PTR(msgbuf), PTR(&mlen),
					    PTR(&srv_recv_attr), PTR(&to) };
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS,
			      "receive connection request with Handle/Token attrs");
			/* The context is there, but Windows does not tell (samples/alpc_attributes). */
			CHECK((srv_recv_attr.hdr.valid & (ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE |
							  ALPC_ATTR_TOKEN)) ==
			      (ALPC_ATTR_HANDLE | ALPC_ATTR_TOKEN),
			      "connection request received HANDLE|TOKEN valid mask");
			CHECK(srv_recv_attr.ctx.msg_ctx == 0x55AAULL &&
			      srv_recv_attr.ha.handle != 0 &&
			      srv_recv_attr.tok.auth_id != 0 &&
			      srv_recv_attr.tok.modified_id != 0,
			      "connection request received valid handle & token LUIDs");
			if (srv_recv_attr.ha.handle) {
				uint64_t sa[11] = { srv_recv_attr.ha.handle, 0 };
				CHECK(s_sev >= 0 && svc_call11(s_sev, sa) == STATUS_SUCCESS,
				      "server signals client event received via ALPC_HANDLE_ATTR");
				close_handle(srv_recv_attr.ha.handle);
			}

			memset(&srv_acc_attr, 0, sizeof(srv_acc_attr));
			srv_acc_attr.hdr.allocated = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE;
			srv_acc_attr.hdr.valid = ALPC_ATTR_HANDLE;
			srv_acc_attr.ha.flags = ALPC_HANDLEFLG_SAME_ACCESS;
			srv_acc_attr.ha.handle = ev_s;
			uint64_t aa[11] = { PTR(&hcomm), hlisten, 0, 0, 0, 0xCAFE1234ULL,
					    PTR(msgbuf), PTR(&srv_acc_attr), 1 };
			CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && hcomm != 0,
			      "accept connection passing server handle via ConnMsgAttrs");

			/* Receive client's sync request */
			mlen = sizeof(msgbuf);
			memset(&srv_recv_attr, 0, sizeof(srv_recv_attr));
			srv_recv_attr.hdr.allocated = ALPC_ATTR_CONTEXT | ALPC_ATTR_HANDLE |
						      ALPC_ATTR_TOKEN;
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS,
			      "receive sync request with Handle/Token attrs");
			CHECK(srv_recv_attr.ctx.port_ctx == 0xCAFE1234ULL &&
			      (srv_recv_attr.hdr.valid & (ALPC_ATTR_HANDLE | ALPC_ATTR_TOKEN)) ==
			      (ALPC_ATTR_HANDLE | ALPC_ATTR_TOKEN) &&
			      srv_recv_attr.ha.handle != 0,
			      "sync request carries PortContext + Handle + Token attrs");
			if (srv_recv_attr.ha.handle)
				close_handle(srv_recv_attr.ha.handle);

			/* Client signaled our ev_s before sending the sync request */
			uint64_t wa[11] = { ev_s, 0, PTR(&zto) };
			CHECK(s_wait >= 0 && svc_call11(s_wait, wa) == STATUS_SUCCESS,
			      "server event signaled by client via InMessageAttributes handle");

			/* Reply to client */
			m->data_len = 4;
			m->total_len = sizeof(*m) + 4;
			uint64_t repa[11] = { hlisten, 0, PTR(msgbuf), 0, 0, 0, 0, 0 };
			CHECK(svc_call11(s_swr, repa) == STATUS_SUCCESS,
			      "reply to Handle/Token attr client");

			int hwst = 0;
			waitpid(hpid, &hwst, 0);
			CHECK(WIFEXITED(hwst) && WEXITSTATUS(hwst) == 0,
			      "Handle/Token attr client exited cleanly");
		}

		/* Refusal reply payload propagation */
		pid_t rpid = fork();
		if (rpid == 0) {
			uint64_t cport = 0;
			uint8_t cbuf[128];
			struct port_msg *cm = (struct port_msg *)cbuf;
			uint64_t clen = sizeof(cbuf);
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(20);
			g_fd = cfd;

			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 4;
			cm->total_len = sizeof(*cm) + 4;
			memcpy(cbuf + sizeof(*cm), "PING", 4);
			uint64_t cna[11] = { PTR(&cport), PTR(&hus), 0, 0, ALPC_MSGFLG_SYNC_REQUEST,
					     0, PTR(cbuf), PTR(&clen), 0, 0, 0 };
			int32_t cst = svc_call11(s_conn, cna);
			if (cst != STATUS_PORT_CONNECTION_REFUSED)
				_exit(21);
			if (cm->data_len != 4 || memcmp(cbuf + sizeof(*cm), "NOPE", 4) != 0)
				_exit(22);
			close(g_fd);
			_exit(0);
		}
		if (rpid > 0) {
			uint8_t msgbuf[128];
			struct port_msg *m = (struct port_msg *)msgbuf;
			uint64_t mlen = sizeof(msgbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { hlisten, 0, 0, 0, PTR(msgbuf), PTR(&mlen), 0, PTR(&to) };

			int32_t rst = STATUS_SUCCESS;
			for (int tries = 0; tries < 4; tries++) {
				mlen = sizeof(msgbuf);
				rst = svc_call11(s_swr, ra);
				if (rst != STATUS_SUCCESS || (m->type & 0xFF) == 10 /* LPC_CONNECTION_REQUEST */)
					break;
			}
			CHECK(rst == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "receive connection request for refusal payload test");
			m->data_len = 4;
			m->total_len = sizeof(*m) + 4;
			memcpy(msgbuf + sizeof(*m), "NOPE", 4);
			uint64_t aa[11] = { 0, hlisten, 0, 0, 0, 0, PTR(msgbuf), 0, 0 };
			CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS,
			      "refuse connection with 4-byte reply payload");
			int rwst = 0;
			waitpid(rpid, &rwst, 0);
			CHECK(WIFEXITED(rwst) && WEXITSTATUS(rwst) == 0,
			      "refused client received STATUS_PORT_CONNECTION_REFUSED + payload");
		}
		if (ev_s)
			close_handle(ev_s);
		if (hcomm)
			close_handle(hcomm);
		if (hlisten)
			close_handle(hlisten);
	}

	/* Per-message ALPC security context (ALPC_MESSAGE_SECURITY_ATTRIBUTE = 0x80000000)
	 * overrides a lower connection-level SQOS (SecurityIdentification -> SecurityImpersonation).
	 */
	{
		struct {
			uint32_t flags;
			uint32_t qos_len;
			uint32_t qos_imp;
			uint8_t qos_ctx;
			uint8_t qos_eff;
			uint16_t qos_pad;
			uint64_t max_msg_len;
			uint64_t extra[4];
		} pa_ident;
		struct {
			uint32_t length;
			uint32_t level;
			uint8_t tracking;
			uint8_t effective_only;
			uint16_t pad;
		} sec_qos = { 12, 2 /* SecurityImpersonation */, 0 /* static */, 0, 0 };
		struct {
			uint32_t flags;
			uint32_t pad;
			uint64_t qos_ptr;
			uint64_t ctx_handle;
		} sec_attr = { 0, 0, PTR(&sec_qos), 0 };
		struct {
			uint32_t allocated;
			uint32_t valid;
			uint32_t sec_flags;
			uint32_t sec_pad;
			uint64_t sec_qos_ptr;
			uint64_t sec_ctx;
		} send_sec_attr;
		uint16_t pname[64];
		char pstr[64];
		struct ustr pus;
		struct oattr poa;
		uint64_t slisten = 0, scomm = 0;
		uint32_t s_create_sec = svc_lookup("NtAlpcCreateSecurityContext");
		uint32_t s_del_sec = svc_lookup("NtAlpcDeleteSecurityContext");
		uint32_t s_imp_port = svc_lookup("NtAlpcImpersonateClientOfPort");
		uint32_t s_set_thr = svc_lookup("NtSetInformationThread");
		pid_t spid;

		snprintf(pstr, sizeof(pstr), "\\RPC Control\\gb_alpc_secctx_%d", getpid());
		make_ustr(&pus, pname, pstr);
		memset(&poa, 0, sizeof(poa));
		poa.length = sizeof(poa);
		poa.name = PTR(&pus);
		{
			uint64_t ca[11] = { PTR(&slisten), PTR(&poa), 0 };
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && slisten != 0,
			      "create ALPC port for security context test");
		}
		memset(&pa_ident, 0, sizeof(pa_ident));
		pa_ident.flags = 0x10000U;
		pa_ident.qos_len = 12;
		pa_ident.qos_imp = 1; /* SecurityIdentification */
		pa_ident.max_msg_len = 256;

		spid = fork();
		if (spid == 0) {
			uint64_t cport = 0;
			uint8_t mbuf[128], rbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t rlen = sizeof(rbuf);
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(30);
			g_fd = cfd;

			{
				uint64_t cna[11] = { PTR(&cport), PTR(&pus), 0, PTR(&pa_ident),
						     0, 0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cport)
					_exit(31);
			}
			{
				uint64_t csa[11] = { cport, 0, PTR(&sec_attr) };
				if (svc_call11(s_create_sec, csa) != STATUS_SUCCESS ||
				    sec_attr.ctx_handle == 0)
					_exit(32);
			}
			memset(&send_sec_attr, 0, sizeof(send_sec_attr));
			send_sec_attr.allocated = 0x80000000U;
			send_sec_attr.valid = 0x80000000U;
			send_sec_attr.sec_ctx = sec_attr.ctx_handle;
			memset(mbuf, 0, sizeof(mbuf));
			m->data_len = 4;
			m->total_len = sizeof(*m) + 4;
			memcpy(mbuf + sizeof(*m), "SECC", 4);
			{
				uint64_t swa[11] = { cport, ALPC_MSGFLG_SYNC_REQUEST,
						     PTR(mbuf), PTR(&send_sec_attr),
						     PTR(rbuf), PTR(&rlen), 0, 0 };
				if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
					_exit(33);
			}
			{
				uint64_t dsa[11] = { cport, 0, sec_attr.ctx_handle };
				if (svc_call11(s_del_sec, dsa) != STATUS_SUCCESS)
					_exit(34);
			}
			close_handle(cport);
			close(g_fd);
			_exit(0);
		}
		if (spid > 0) {
			uint8_t mbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { slisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };
			int32_t st;

			st = svc_call11(s_swr, ra);
			CHECK(st == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "secctx test received connection request");
			{
				uint64_t aa[11] = { PTR(&scomm), slisten, 0, 0, 0, 0,
						    PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && scomm != 0,
				      "secctx test accepted SecurityIdentification connection");
			}
			mlen = sizeof(mbuf);
			st = svc_call11(s_swr, ra);
			CHECK(st == STATUS_SUCCESS && m->data_len == 4 &&
			      memcmp(mbuf + sizeof(*m), "SECC", 4) == 0,
			      "secctx test received message with security context");
			{
				/* Request SecurityImpersonation (flags=0x8: req=(0x8>>2)=2) */
				uint64_t ia[11] = { scomm, PTR(mbuf), 0x8ULL };
				uint64_t rev = 0;
				uint64_t ta[11] = { (uint64_t)-2LL, 5, PTR(&rev), sizeof(rev) };
				int32_t ist = svc_call11(s_imp_port, ia);

				CHECK(ist == STATUS_SUCCESS,
				      "ALPC security context permits SecurityImpersonation over Identification port");
				svc_call11(s_set_thr, ta);

				/* Downgrade to SecurityIdentification (flags=0x4) and verify token level == 1 */
				ia[2] = 0x4ULL;
				ist = svc_call11(s_imp_port, ia);
				CHECK(ist == STATUS_SUCCESS,
				      "ALPC security context downgrade to SecurityIdentification succeeds");
				{
					int32_t s_q_tok = svc_lookup("NtQueryInformationToken");
					uint64_t ttok = 0;
					uint32_t ilvl = 99, ilen = 0;
					uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1, PTR(&ttok), 0 };

					if (svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok) {
						uint64_t qla[11] = { ttok, 9, PTR(&ilvl), sizeof(ilvl), PTR(&ilen) };
						CHECK(s_q_tok >= 0 &&
						      svc_call11(s_q_tok, qla) == STATUS_SUCCESS &&
						      ilvl == 1,
						      "Downgraded impersonation token reports SecurityIdentification (1)");
						close_handle(ttok);
					} else {
						CHECK(0, "NtOpenThreadToken succeeds after downgraded impersonation");
					}
				}
				svc_call11(s_set_thr, ta);
			}
			{
				uint64_t repa[11] = { scomm, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				CHECK(svc_call11(s_swr, repa) == STATUS_SUCCESS,
				      "secctx test replied cleanly");
			}
			int swst = 0;
			waitpid(spid, &swst, 0);
			CHECK(WIFEXITED(swst) && WEXITSTATUS(swst) == 0,
			      "secctx client exited cleanly");
		}
		if (scomm)
			close_handle(scomm);
		if (slisten)
			close_handle(slisten);
	}

	/* ALPC default SQOS (PortAttributes == NULL) -> SecurityAnonymous (0)
	 * Verified on Windows 11 x64: NtOpenThreadToken(-2) and NtAccessCheck(-5/-6)
	 * both return STATUS_CANT_OPEN_ANONYMOUS (0xC00000A6).
	 */
	{
		uint16_t aw[64];
		char aname[64];
		struct ustr aus;
		struct oattr aoa;
		uint64_t alisten = 0, acomm = 0;
		int32_t s_ac = svc_lookup("NtAccessCheck");
		pid_t apid;

		snprintf(aname, sizeof(aname), "\\RPC Control\\gb_alpc_anon_%d", getpid());
		make_ustr(&aus, aw, aname);
		memset(&aoa, 0, sizeof(aoa));
		aoa.length = sizeof(aoa);
		aoa.name = PTR(&aus);
		{
			uint64_t ca[11] = { PTR(&alisten), PTR(&aoa), 0 };
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && alisten != 0,
			      "create ALPC port for default-anonymous SQOS test");
		}
		apid = fork();
		if (apid == 0) {
			uint64_t cport = 0;
			uint8_t mbuf[128], rbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t rlen = sizeof(rbuf);
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(40);
			g_fd = cfd;

			/* PortAttributes == NULL -> SecurityAnonymous */
			{
				uint64_t cna[11] = { PTR(&cport), PTR(&aus), 0, 0,
						     0, 0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cport)
					_exit(41);
			}
			memset(mbuf, 0, sizeof(mbuf));
			m->data_len = 4;
			m->total_len = sizeof(*m) + 4;
			memcpy(mbuf + sizeof(*m), "ANON", 4);
			{
				uint64_t swa[11] = { cport, ALPC_MSGFLG_SYNC_REQUEST,
						     PTR(mbuf), 0, PTR(rbuf), PTR(&rlen), 0, 0 };
				if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
					_exit(42);
			}
			close_handle(cport);
			close(g_fd);
			_exit(0);
		}
		if (apid > 0) {
			uint8_t mbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { alisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };

			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "default-anon client connection request received");
			{
				uint64_t aa[11] = { PTR(&acomm), alisten, 0, 0, 0, 0xCAFEBEEFULL,
						    PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && acomm != 0,
				      "default-anon client connection accepted");
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && m->data_len == 4 &&
			      memcmp(mbuf + sizeof(*m), "ANON", 4) == 0,
			      "default-anon client message received");

			/* Build self-relative SD: Owner=S-1-5-32-544, Group=Owner, DACL=[ALLOW 0x20001 S-1-5-7] */
			uint8_t sd[64];
			uint32_t gm[4] = { 0x20001U, 0x20002U, 0x20000U, 0xF000FU };
			uint8_t ps[64];
			uint32_t psl = sizeof(ps), gr = 0;
			int32_t ast = 0;
			uint64_t ttok = 0, rev = 0;
			uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1, PTR(&ttok), 0 };
			uint64_t rva[11] = { (uint64_t)-2LL, 5, PTR(&rev), sizeof(rev) };

			memset(sd, 0, sizeof(sd));
			sd[0] = 1;
			*(uint16_t *)(sd + 2) = 0x8004U;
			*(uint32_t *)(sd + 4) = 20;
			*(uint32_t *)(sd + 8) = 20;
			*(uint32_t *)(sd + 16) = 36;
			static const uint8_t sid_ba[16] = {
				1, 2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0
			};
			static const uint8_t sid_an[12] = {
				1, 1, 0,0,0,0,0,5, 7,0,0,0
			};
			memcpy(sd + 20, sid_ba, sizeof(sid_ba));
			sd[36] = 2; *(uint16_t *)(sd + 38) = 28; *(uint16_t *)(sd + 40) = 1;
			sd[44] = 0; *(uint16_t *)(sd + 46) = 20;
			*(uint32_t *)(sd + 48) = 0x20001U;
			memcpy(sd + 52, sid_an, sizeof(sid_an));

			uint64_t ia[11] = { acomm, PTR(mbuf), 1 };
			CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
			      "default-anon client NtAlpcImpersonateClientOfPort(flags=1) succeeds");
			CHECK(svc_call11(s_open_ttok, ota) == STATUS_CANT_OPEN_ANONYMOUS,
			      "default-anon client NtOpenThreadToken -> STATUS_CANT_OPEN_ANONYMOUS");
			if (s_ac >= 0) {
				uint64_t ac5[11] = { PTR(sd), (uint64_t)-5LL, 0x02000000U,
						     PTR(gm), PTR(ps), PTR(&psl),
						     PTR(&gr), PTR(&ast) };
				uint64_t ac6[11] = { PTR(sd), (uint64_t)-6LL, 0x02000000U,
						     PTR(gm), PTR(ps), PTR(&psl),
						     PTR(&gr), PTR(&ast) };
				CHECK(svc_call11(s_ac, ac5) == STATUS_CANT_OPEN_ANONYMOUS,
				      "default-anon client NtAccessCheck(-5) -> STATUS_CANT_OPEN_ANONYMOUS");
				CHECK(svc_call11(s_ac, ac6) == STATUS_CANT_OPEN_ANONYMOUS,
				      "default-anon client NtAccessCheck(-6) -> STATUS_CANT_OPEN_ANONYMOUS");
			}
			svc_call11(s_set_thrd, rva);

			ia[2] = 4;
			CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
			      "default-anon client rejects Identification upgrade (flags=4)");

			uint64_t repa[11] = { acomm, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
			CHECK(svc_call11(s_swr, repa) == STATUS_SUCCESS,
			      "default-anon client reply succeeds");
			int awst = 0;
			waitpid(apid, &awst, 0);
			CHECK(WIFEXITED(awst) && WEXITSTATUS(awst) == 0,
			      "default-anon client exited cleanly");
		}
		if (acomm)
			close_handle(acomm);
		if (alisten)
			close_handle(alisten);
	}

	/* Legacy LPC NtReplyWaitReceivePort / NtReplyWaitReceivePortEx (when wired) */
	{
		int32_t s_rwr = svc_lookup("NtReplyWaitReceivePort");
		int32_t s_rwrex = svc_lookup("NtReplyWaitReceivePortEx");

		if (s_rwr >= 0 && s_rwrex >= 0) {
			uint16_t lw[64];
			char lname[64];
			struct ustr lus;
			struct oattr loa;
			uint64_t llisten = 0, lcomm = 0;
			pid_t lpid;

			snprintf(lname, sizeof(lname), "\\RPC Control\\gb_lpc_rwr_%d", getpid());
			make_ustr(&lus, lw, lname);
			memset(&loa, 0, sizeof(loa));
			loa.length = sizeof(loa);
			loa.name = PTR(&lus);
			{
				uint64_t ca[11] = { PTR(&llisten), PTR(&loa), 0 };
				CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && llisten != 0,
				      "create port for NtReplyWaitReceivePort test");
			}
			lpid = fork();
			if (lpid == 0) {
				uint64_t cport = 0;
				uint8_t mbuf[128], rbuf[128];
				struct port_msg *m = (struct port_msg *)mbuf;
				uint64_t rlen = sizeof(rbuf);
				int cfd;

				alarm(10);
				close(g_fd);
				cfd = open("/dev/glassbone", O_RDWR);
				if (cfd < 0)
					_exit(50);
				g_fd = cfd;
				{
					uint64_t cna[11] = { PTR(&cport), PTR(&lus), 0, 0,
							     ALPC_MSGFLG_SYNC_REQUEST, 0, 0, 0, 0, 0, 0 };
					if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cport)
						_exit(51);
				}
				memset(mbuf, 0, sizeof(mbuf));
				m->data_len = 4;
				m->total_len = sizeof(*m) + 4;
				memcpy(mbuf + sizeof(*m), "LPC!", 4);
				{
					uint64_t swa[11] = { cport, ALPC_MSGFLG_SYNC_REQUEST,
							     PTR(mbuf), 0, PTR(rbuf), PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
						_exit(52);
					if (memcmp(rbuf + sizeof(*m), "RPLY", 4) != 0)
						_exit(53);
				}
				close_handle(cport);
				close(g_fd);
				_exit(0);
			}
			if (lpid > 0) {
				uint8_t mbuf[128], mbuf2[128];
				struct port_msg *m = (struct port_msg *)mbuf;
				uint64_t pctx = 0;
				int64_t to = -20000000LL;
				int64_t short_to = -100000LL;
				uint64_t r1[11] = { llisten, PTR(&pctx), 0, PTR(mbuf), PTR(&to) };

				CHECK(svc_call11(s_rwrex, r1) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
				      "NtReplyWaitReceivePortEx receives connection request");
				{
					uint64_t aa[11] = { PTR(&lcomm), llisten, 0, 0, 0, 0x1122334455667788ULL,
							    PTR(mbuf), 0, 1 };
					CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && lcomm != 0,
					      "accept connection for NtReplyWaitReceivePort test");
				}
				pctx = 0;
				memset(mbuf, 0, sizeof(mbuf));
				{
					uint64_t r2[11] = { llisten, PTR(&pctx), 0, PTR(mbuf) };
					CHECK(svc_call11(s_rwr, r2) == STATUS_SUCCESS &&
					      pctx == 0x1122334455667788ULL &&
					      memcmp(mbuf + sizeof(*m), "LPC!", 4) == 0,
					      "NtReplyWaitReceivePort delivers message + PortContext");
				}
				memcpy(mbuf + sizeof(*m), "RPLY", 4);
				m->data_len = 4;
				m->total_len = sizeof(*m) + 4;
				{
					uint64_t r3[11] = { llisten, PTR(&pctx), PTR(mbuf),
							    PTR(mbuf2), PTR(&short_to) };
					int32_t st3 = svc_call11(s_rwrex, r3);
					CHECK(st3 == STATUS_TIMEOUT || st3 == STATUS_SUCCESS,
					      "NtReplyWaitReceivePortEx sends reply and waits with timeout");
				}
				int lwst = 0;
				waitpid(lpid, &lwst, 0);
				CHECK(WIFEXITED(lwst) && WEXITSTATUS(lwst) == 0,
				      "NtReplyWaitReceivePort client received RPLY and exited cleanly");
			}
			if (lcomm)
				close_handle(lcomm);
			if (llisten)
				close_handle(llisten);
		}
	}

	/* ALPC_PORFLG_ALLOW_IMPERSONATION (0x10000) gating + ALPC_IMPERSONATEFLG_ANONYMOUS (0x1)
	 * fallback on bad client impersonation level + Static vs Dynamic ContextTrackingMode
	 * (all empirically verified on Windows 11 x64).
	 */
	{
		struct {
			uint32_t flags;
			uint32_t qos_len;
			uint32_t qos_imp;
			uint8_t qos_ctx;
			uint8_t qos_eff;
			uint16_t qos_pad;
			uint64_t max_msg_len;
		} noallow_pa, dyn_pa;
		uint16_t gw[64];
		char gname[64];
		struct ustr gus;
		struct oattr goa;
		uint64_t glisten = 0, gcomm1 = 0, gcomm2 = 0;
		int32_t s_create_sec = svc_lookup("NtAlpcCreateSecurityContext");
		int32_t s_del_sec = svc_lookup("NtAlpcDeleteSecurityContext");
		int32_t s_open_ptok = svc_lookup("NtOpenProcessToken");
		int32_t s_dup_tok = svc_lookup("NtDuplicateToken");
		pid_t gpid;

		snprintf(gname, sizeof(gname), "\\RPC Control\\gb_alpc_gate_%d", getpid());
		make_ustr(&gus, gw, gname);
		memset(&goa, 0, sizeof(goa));
		goa.length = sizeof(goa);
		goa.name = PTR(&gus);
		{
			uint64_t ca[11] = { PTR(&glisten), PTR(&goa), 0 };
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && glisten != 0,
			      "create ALPC port for ALLOW_IMPERSONATION & bad-imp fallback test");
		}
		memset(&noallow_pa, 0, sizeof(noallow_pa));
		noallow_pa.flags = 0; /* omits ALPC_PORFLG_ALLOW_IMPERSONATION (0x10000) */
		noallow_pa.qos_len = 12;
		noallow_pa.qos_imp = 2;
		noallow_pa.max_msg_len = 256;

		memset(&dyn_pa, 0, sizeof(dyn_pa));
		dyn_pa.flags = 0x10000U;
		dyn_pa.qos_len = 12;
		dyn_pa.qos_imp = 2;
		dyn_pa.qos_ctx = 1; /* SECURITY_DYNAMIC_TRACKING */
		dyn_pa.max_msg_len = 256;

		gpid = fork();
		if (gpid == 0) {
			uint64_t cp1 = 0, cp2 = 0;
			uint8_t mbuf[128], rbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t rlen = sizeof(rbuf);
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(60);
			g_fd = cfd;

			/* 1. Connect without 0x10000: plain msg denied, ALPC_ATTR_SECURITY msg allowed */
			{
				uint64_t cna[11] = { PTR(&cp1), PTR(&gus), 0, PTR(&noallow_pa),
						     0, 0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cp1)
					_exit(61);
			}
			memset(mbuf, 0, sizeof(mbuf));
			m->data_len = 4; m->total_len = sizeof(*m) + 4;
			memcpy(mbuf + sizeof(*m), "NOAL", 4);
			{
				uint64_t swa[11] = { cp1, ALPC_MSGFLG_SYNC_REQUEST,
						     PTR(mbuf), 0, PTR(rbuf), PTR(&rlen), 0, 0 };
				if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
					_exit(62);
			}
			/* Same port, with ALPC_ATTR_SECURITY context attached */
			{
				struct {
					uint32_t length, level;
					uint8_t tracking, effective_only;
					uint16_t pad;
				} sq = { 12, 2, 0, 0, 0 };
				struct {
					uint32_t flags, pad;
					uint64_t qos_ptr, ctx_handle;
				} sa = { 0, 0, PTR(&sq), 0 };
				struct {
					uint32_t allocated, valid;
					uint32_t sec_flags, sec_pad;
					uint64_t sec_qos_ptr, sec_ctx;
				} ma;
				uint64_t csa[11] = { cp1, 0, PTR(&sa) };

				if (s_create_sec < 0 || svc_call11(s_create_sec, csa) != STATUS_SUCCESS || !sa.ctx_handle)
					_exit(63);
				memset(&ma, 0, sizeof(ma));
				ma.allocated = 0x80000000U;
				ma.valid = 0x80000000U;
				ma.sec_ctx = sa.ctx_handle;
				memset(mbuf, 0, sizeof(mbuf));
				m->data_len = 4; m->total_len = sizeof(*m) + 4;
				memcpy(mbuf + sizeof(*m), "SCTX", 4);
				rlen = sizeof(rbuf);
				{
					uint64_t swa[11] = { cp1, ALPC_MSGFLG_SYNC_REQUEST,
							     PTR(mbuf), PTR(&ma),
							     PTR(rbuf), PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
						_exit(64);
				}
				{
					uint64_t dsa[11] = { cp1, 0, sa.ctx_handle };
					svc_call11(s_del_sec, dsa);
				}
			}
			close_handle(cp1);

			/* 2. Connect with 0x10000 + Dynamic tracking, then impersonate Identification (1) */
			{
				uint64_t cna[11] = { PTR(&cp2), PTR(&gus), 0, PTR(&dyn_pa),
						     0, 0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cp2)
					_exit(65);
			}
			if (s_open_ptok >= 0 && s_dup_tok >= 0) {
				uint64_t pt = 0, it = 0, rev = 0;
				struct {
					uint32_t length, level;
					uint8_t tracking, effective_only;
					uint16_t pad;
				} iq = { 12, 1 /* SecurityIdentification */, 0, 0, 0 };
				struct oattr toa;
				uint64_t opa[11] = { (uint64_t)-1LL, 0x000F01FFU, PTR(&pt) };

				memset(&toa, 0, sizeof(toa));
				toa.length = sizeof(toa);
				toa.sqos = PTR(&iq);
				if (svc_call11(s_open_ptok, opa) != STATUS_SUCCESS || !pt)
					_exit(66);
				{
					uint64_t dpa[11] = { pt, 0x000F01FFU, PTR(&toa), 0, 2, PTR(&it) };
					if (svc_call11(s_dup_tok, dpa) != STATUS_SUCCESS || !it)
						_exit(67);
				}
				{
					uint64_t sta[11] = { (uint64_t)-2LL, 5, PTR(&it), sizeof(it) };
					if (svc_call11(s_set_thrd, sta) != STATUS_SUCCESS)
						_exit(68);
				}
				memset(mbuf, 0, sizeof(mbuf));
				m->data_len = 4; m->total_len = sizeof(*m) + 4;
				memcpy(mbuf + sizeof(*m), "BIMP", 4);
				rlen = sizeof(rbuf);
				{
					uint64_t swa[11] = { cp2, ALPC_MSGFLG_SYNC_REQUEST,
							     PTR(mbuf), 0, PTR(rbuf), PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
						_exit(69);
				}
				{
					uint64_t rva[11] = { (uint64_t)-2LL, 5, PTR(&rev), sizeof(rev) };
					svc_call11(s_set_thrd, rva);
				}
				close_handle(it);
				close_handle(pt);
			}
			close_handle(cp2);
			close(g_fd);
			_exit(0);
		}
		if (gpid > 0) {
			uint8_t mbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { glisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };
			uint64_t ttok = 0, rev = 0;
			uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1, PTR(&ttok), 0 };
			uint64_t rva[11] = { (uint64_t)-2LL, 5, PTR(&rev), sizeof(rev) };

			/* Conn 1: no 0x10000 */
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "no-ALLOW_IMPERSONATION client connect received");
			{
				uint64_t aa[11] = { PTR(&gcomm1), glisten, 0, 0, 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && gcomm1 != 0,
				      "no-ALLOW_IMPERSONATION client accepted");
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && memcmp(mbuf + sizeof(*m), "NOAL", 4) == 0,
			      "received NOAL msg without security context");
			{
				uint64_t ia[11] = { gcomm1, PTR(mbuf), 0 };
				CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
				      "omitted ALPC_PORFLG_ALLOW_IMPERSONATION denies flags=0");
				ia[2] = 1;
				CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
				      "omitted ALPC_PORFLG_ALLOW_IMPERSONATION denies flags=1");
				ia[2] = 8;
				CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
				      "omitted ALPC_PORFLG_ALLOW_IMPERSONATION denies flags=8");
			}
			{
				uint64_t repa[11] = { gcomm1, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				svc_call11(s_swr, repa);
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && memcmp(mbuf + sizeof(*m), "SCTX", 4) == 0,
			      "received SCTX msg with per-message ALPC_ATTR_SECURITY");
			{
				uint64_t ia[11] = { gcomm1, PTR(mbuf), 1 };
				CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
				      "per-message ALPC_ATTR_SECURITY overrides omitted ALLOW_IMPERSONATION");
				ttok = 0;
				CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
				      "per-message ALPC_ATTR_SECURITY installs real client token");
				if (ttok)
					close_handle(ttok);
				svc_call11(s_set_thrd, rva);
			}
			{
				uint64_t repa[11] = { gcomm1, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				svc_call11(s_swr, repa);
			}

			/* Conn 2: client impersonating Identification on Impersonation port */
			for (int tries = 0; tries < 4; tries++) {
				mlen = sizeof(mbuf);
				if (svc_call11(s_swr, ra) != STATUS_SUCCESS || (m->type & 0xFF) == 10)
					break;
			}
			CHECK((m->type & 0xFF) == 10, "dynamic client connect received");
			{
				uint64_t aa[11] = { PTR(&gcomm2), glisten, 0, 0, 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && gcomm2 != 0,
				      "dynamic client accepted");
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && memcmp(mbuf + sizeof(*m), "BIMP", 4) == 0,
			      "received BIMP msg from Identification-impersonating client");
			{
				uint64_t ia[11] = { gcomm2, PTR(mbuf), 0 };
				CHECK(svc_call11(s_imp, ia) == STATUS_BAD_IMPERSONATION_LEVEL,
				      "bad client impersonation level: flags=0 -> STATUS_BAD_IMPERSONATION_LEVEL");
				ia[2] = 4;
				CHECK(svc_call11(s_imp, ia) == STATUS_BAD_IMPERSONATION_LEVEL,
				      "bad client impersonation level: flags=4 -> STATUS_BAD_IMPERSONATION_LEVEL");
				ia[2] = 1;
				CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
				      "bad client impersonation level: flags=1 falls back to SecurityAnonymous");
				ttok = 0;
				CHECK(svc_call11(s_open_ttok, ota) == STATUS_CANT_OPEN_ANONYMOUS,
				      "flags=1 fallback installs SecurityAnonymous (CANT_OPEN_ANONYMOUS)");
				svc_call11(s_set_thrd, rva);
			}
			{
				uint64_t repa[11] = { gcomm2, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				svc_call11(s_swr, repa);
			}
			int gwst = 0;
			waitpid(gpid, &gwst, 0);
			CHECK(WIFEXITED(gwst) && WEXITSTATUS(gwst) == 0,
			      "ALLOW_IMPERSONATION & bad-imp client exited cleanly");
		}
		if (gcomm2)
			close_handle(gcomm2);
		if (gcomm1)
			close_handle(gcomm1);
		if (glisten)
			close_handle(glisten);
	}

	/* Verify LPC_NO_IMPERSONATE (0x4000) preservation & impersonation denial,
	 * ALPC_ATTR_SECURITY zero/bogus context handle -> STATUS_INVALID_HANDLE,
	 * and cross-port (comm -> listen same inbox) security context on reply. */
	{
		uint16_t nbuf[64];
		char nstr[64];
		struct ustr nus;
		struct oattr noa;
		uint64_t nlisten = 0, ncomm = 0;
		int32_t s_imp = svc_lookup("NtAlpcImpersonateClientOfPort");
		int32_t s_create_sec = svc_lookup("NtAlpcCreateSecurityContext");
		int32_t s_del_sec = svc_lookup("NtAlpcDeleteSecurityContext");
		struct {
			uint32_t flags;
			uint32_t qos_len;
			uint32_t qos_imp;
			uint8_t  qos_trk;
			uint8_t  qos_eff;
			uint16_t qos_pad;
			uint64_t max_msg_len;
			uint64_t mem_bw, max_pool, max_sec, max_view, max_total_sec;
			uint32_t dup_types, reserved;
		} npa;
		pid_t npid;

		snprintf(nstr, sizeof(nstr), "\\RPC Control\\gb_alpc_noimp_%d", getpid());
		make_ustr(&nus, nbuf, nstr);
		memset(&noa, 0, sizeof(noa));
		noa.length = sizeof(noa);
		noa.name = PTR(&nus);
		memset(&npa, 0, sizeof(npa));
		npa.flags = 0x10000U;
		npa.qos_len = 12;
		npa.qos_imp = 2;
		npa.max_msg_len = 256;
		{
			uint64_t ca[11] = { PTR(&nlisten), PTR(&noa), PTR(&npa) };
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && nlisten != 0,
			      "create ALPC port for LPC_NO_IMPERSONATE & sec-attr tests");
		}
		npid = fork();
		if (npid == 0) {
			uint64_t cp = 0;
			uint8_t mbuf[128], rbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t rlen = sizeof(rbuf);
			struct {
				uint32_t length, level;
				uint8_t tracking, effective_only;
				uint16_t pad;
			} sq = { 12, 2, 0, 0, 0 };
			struct {
				uint32_t flags, pad;
				uint64_t qos_ptr, ctx_handle;
			} sa = { 0, 0, PTR(&sq), 0 };
			struct {
				uint32_t allocated, valid;
				uint32_t sec_flags, sec_pad;
				uint64_t sec_qos_ptr, sec_ctx;
			} ma;
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(70);
			g_fd = cfd;
			{
				uint64_t cna[11] = { PTR(&cp), PTR(&nus), 0, PTR(&npa),
						     0, 0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, cna) != STATUS_SUCCESS || !cp)
					_exit(71);
			}
			/* Zero and bogus ALPC_ATTR_SECURITY context handles must fail STATUS_INVALID_HANDLE */
			memset(&ma, 0, sizeof(ma));
			ma.allocated = 0x80000000U;
			ma.valid = 0x80000000U;
			ma.sec_ctx = 0;
			memset(mbuf, 0, sizeof(mbuf));
			m->data_len = 4; m->total_len = sizeof(*m) + 4;
			memcpy(mbuf + sizeof(*m), "BAD0", 4);
			{
				uint64_t swa[11] = { cp, ALPC_MSGFLG_SYNC_REQUEST,
						     PTR(mbuf), PTR(&ma),
						     PTR(rbuf), PTR(&rlen), 0, 0 };
				if (svc_call11(s_swr, swa) != STATUS_INVALID_HANDLE)
					_exit(72);
				ma.sec_ctx = 0x123456ULL;
				if (svc_call11(s_swr, swa) != STATUS_INVALID_HANDLE)
					_exit(73);
			}
			/* Create valid security context, then send with LPC_NO_IMPERSONATE (0x4000) */
			{
				uint64_t csa[11] = { cp, 0, PTR(&sa) };
				if (svc_call11(s_create_sec, csa) != STATUS_SUCCESS || !sa.ctx_handle)
					_exit(74);
			}
			ma.sec_ctx = sa.ctx_handle;
			memset(mbuf, 0, sizeof(mbuf));
			m->data_len = 4; m->total_len = sizeof(*m) + 4;
			m->type = 0x4001; /* LPC_REQUEST | LPC_NO_IMPERSONATE */
			memcpy(mbuf + sizeof(*m), "NIMP", 4);
			rlen = sizeof(rbuf);
			{
				uint64_t swa[11] = { cp, ALPC_MSGFLG_SYNC_REQUEST,
						     PTR(mbuf), PTR(&ma),
						     PTR(rbuf), PTR(&rlen), 0, 0 };
				if (svc_call11(s_swr, swa) != STATUS_SUCCESS)
					_exit(75);
			}
			{
				uint64_t dsa[11] = { cp, 0, sa.ctx_handle };
				svc_call11(s_del_sec, dsa);
			}
			close_handle(cp);
			close(g_fd);
			_exit(0);
		}
		if (npid > 0) {
			uint8_t mbuf[128];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			struct {
				uint32_t allocated, valid;
				uint64_t token_id, auth_id, modified_id;
			} rattr;
			uint64_t ra[11] = { nlisten, 0, 0, 0, PTR(mbuf), PTR(&mlen),
					    PTR(&rattr), PTR(&to) };

			memset(&rattr, 0, sizeof(rattr));
			rattr.allocated = ALPC_ATTR_TOKEN;
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "noimp test received connection request");
			{
				uint64_t aa[11] = { PTR(&ncomm), nlisten, 0, 0, 0, 0,
						    PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && ncomm != 0,
				      "noimp test accepted connection");
			}
			mlen = sizeof(mbuf);
			memset(&rattr, 0, sizeof(rattr));
			rattr.allocated = ALPC_ATTR_TOKEN;
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS &&
			      memcmp(mbuf + sizeof(*m), "NIMP", 4) == 0,
			      "noimp test received NIMP request");
			CHECK((m->type & 0x4000U) != 0,
			      "LPC_NO_IMPERSONATE (0x4000) preserved in delivered PORT_MESSAGE.Type");
			CHECK((rattr.valid & ALPC_ATTR_TOKEN) != 0 && rattr.token_id != 0,
			      "ALPC_ATTR_TOKEN delivered with non-zero TokenId under LPC_NO_IMPERSONATE");
			{
				uint64_t ia[11] = { ncomm, PTR(mbuf), 0 };
				CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
				      "LPC_NO_IMPERSONATE denies NtAlpcImpersonateClientOfPort flags=0");
				ia[2] = 1;
				CHECK(svc_call11(s_imp, ia) == STATUS_ACCESS_DENIED,
				      "LPC_NO_IMPERSONATE denies NtAlpcImpersonateClientOfPort flags=1");
			}
			/* Create security context on comm port (ncomm) and reply via listen port (nlisten) */
			{
				struct {
					uint32_t length, level;
					uint8_t tracking, effective_only;
					uint16_t pad;
				} sq = { 12, 2, 0, 0, 0 };
				struct {
					uint32_t flags, pad;
					uint64_t qos_ptr, ctx_handle;
				} sa = { 0, 0, PTR(&sq), 0 };
				struct {
					uint32_t allocated, valid;
					uint32_t sec_flags, sec_pad;
					uint64_t sec_qos_ptr, sec_ctx;
				} ma;
				uint64_t csa[11] = { ncomm, 0, PTR(&sa) };

				CHECK(svc_call11(s_create_sec, csa) == STATUS_SUCCESS &&
				      sa.ctx_handle != 0,
				      "NtAlpcCreateSecurityContext on server comm port succeeds");
				memset(&ma, 0, sizeof(ma));
				ma.allocated = 0x80000000U;
				ma.valid = 0x80000000U;
				ma.sec_ctx = sa.ctx_handle;
				{
					uint64_t repa[11] = { nlisten, 0, PTR(mbuf), PTR(&ma),
							      0, 0, 0, 0 };
					CHECK(svc_call11(s_swr, repa) == STATUS_SUCCESS,
					      "reply on listen port accepts comm-port security context");
				}
				{
					uint64_t dsa[11] = { ncomm, 0, sa.ctx_handle };
					svc_call11(s_del_sec, dsa);
				}
			}
			int nwst = 0;
			waitpid(npid, &nwst, 0);
			CHECK(WIFEXITED(nwst) && WEXITSTATUS(nwst) == 0,
			      "LPC_NO_IMPERSONATE & invalid sec-attr client exited cleanly");
		}
		if (ncomm)
			close_handle(ncomm);
		if (nlisten)
			close_handle(nlisten);
	}

	/*
	 * 27. SecurityQos.Length == 0 in ALPC_PORT_ATTRIBUTES (smss.exe pattern)
	 *     and ALPC_CREATE_SECURITY_CONTEXT sentinel (-2) inline per-message QoS
	 *     (msrpc.sys pattern), both empirically verified on Windows 11 x64.
	 */
	{
		uint16_t qbuf[64];
		char qstr[64];
		struct ustr qname;
		struct oattr qoa;
		uint64_t qlisten = 0, qcomm = 0;
		int32_t s_imp = svc_lookup("NtAlpcImpersonateClientOfPort");

		snprintf(qstr, sizeof(qstr), "\\RPC Control\\gb_alpc_qlen_inline_%d", getpid());
		make_ustr(&qname, qbuf, qstr);
		memset(&qoa, 0, sizeof(qoa));
		qoa.length = sizeof(qoa);
		qoa.name = PTR(&qname);
		{
			struct {
				uint32_t flags;
				uint32_t qos_len, qos_imp;
				uint8_t qos_ctx, qos_eff;
				uint16_t qos_pad;
				uint64_t max_msg, mem_bw, max_pool, max_sec, max_view, max_tot;
				uint32_t dup_types, resv;
			} spa;
			uint64_t ca[11] = { PTR(&qlisten), PTR(&qoa), PTR(&spa) };

			memset(&spa, 0, sizeof(spa));
			spa.flags = 0x10000U;
			spa.max_msg = 256;
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && qlisten != 0,
			      "qlen/inline test listen port created");
		}
		pid_t qpid = fork();
		if (qpid == 0) {
			alarm(10);
			close(g_fd);
			g_fd = open("/dev/glassbone", O_RDWR);
			if (g_fd < 0)
				_exit(70);
			int ok = 1;
			/* Connect #1: qos_len = 0, qos_imp = 2, ALPC_PORFLG_ALLOW_IMPERSONATION */
			struct {
				uint32_t flags;
				uint32_t qos_len, qos_imp;
				uint8_t qos_ctx, qos_eff;
				uint16_t qos_pad;
				uint64_t max_msg, mem_bw, max_pool, max_sec, max_view, max_tot;
				uint32_t dup_types, resv;
			} cpa;
			uint64_t c1 = 0, c2 = 0;

			memset(&cpa, 0, sizeof(cpa));
			cpa.flags = 0x10000U;
			cpa.qos_len = 0;
			cpa.qos_imp = 2;
			cpa.qos_ctx = 1;
			cpa.max_msg = 256;
			{
				uint64_t ca[11] = { PTR(&c1), PTR(&qname), 0, PTR(&cpa), 0x20000,
						    0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !c1)
					ok = 0;
			}
			if (ok) {
				uint8_t sb[128], rb[128];
				struct port_msg *sm = (struct port_msg *)sb;
				uint64_t rlen = sizeof(rb);

				memset(sb, 0, sizeof(sb));
				sm->data_len = 4;
				sm->total_len = sizeof(*sm) + 4;
				memcpy(sb + sizeof(*sm), "QL0!", 4);
				{
					uint64_t sa[11] = { c1, 0x20000, PTR(sb), 0, PTR(rb),
							    PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, sa) != STATUS_SUCCESS)
						ok = 0;
				}
			}
			if (c1)
				close_handle(c1);

			/* Connect #2: no ALLOW_IMPERSONATION, test ContextHandle == -2 */
			memset(&cpa, 0, sizeof(cpa));
			cpa.flags = 0;
			cpa.qos_len = 12;
			cpa.qos_imp = 0;
			cpa.qos_ctx = 1;
			cpa.max_msg = 256;
			{
				uint64_t ca[11] = { PTR(&c2), PTR(&qname), 0, PTR(&cpa), 0x20000,
						    0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !c2)
					ok = 0;
			}
			if (ok) {
				uint8_t sb[128], rb[128];
				struct port_msg *sm = (struct port_msg *)sb;
				struct {
					uint32_t length, level;
					uint8_t tracking, effective_only;
					uint16_t pad;
				} sq = { 12, 2, 1, 0, 0 };
				struct {
					uint32_t allocated, valid;
					uint32_t sec_flags, sec_pad;
					uint64_t sec_qos_ptr, sec_ctx;
				} ma;
				uint64_t rlen = sizeof(rb);

				/* -2 with ALPC_SECFLG_RELEASE_HANDLE (0x10000) -> STATUS_INVALID_HANDLE */
				memset(sb, 0, sizeof(sb));
				sm->data_len = 4;
				sm->total_len = sizeof(*sm) + 4;
				memcpy(sb + sizeof(*sm), "BAD2", 4);
				memset(&ma, 0, sizeof(ma));
				ma.allocated = 0x80000000U;
				ma.valid = 0x80000000U;
				ma.sec_flags = 0x10000U;
				ma.sec_qos_ptr = PTR(&sq);
				ma.sec_ctx = (uint64_t)-2LL;
				{
					uint64_t sa[11] = { c2, 0x20000, PTR(sb), PTR(&ma),
							    PTR(rb), PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, sa) != STATUS_INVALID_HANDLE)
						ok = 0;
				}

				/* -2 with pQoS -> succeeds with SecurityImpersonation */
				ma.sec_flags = 0;
				memcpy(sb + sizeof(*sm), "INL2", 4);
				rlen = sizeof(rb);
				{
					uint64_t sa[11] = { c2, 0x20000, PTR(sb), PTR(&ma),
							    PTR(rb), PTR(&rlen), 0, 0 };
					if (svc_call11(s_swr, sa) != STATUS_SUCCESS)
						ok = 0;
				}
			}
			if (c2)
				close_handle(c2);
			_exit(ok ? 0 : 1);
		}
		if (qpid > 0) {
			uint8_t mbuf[256];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { qlisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };
			uint64_t tok = 0, zero_h = 0;

			/* Connection #1: qos_len = 0, qos_imp = 2 */
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "qlen=0 test received connect #1");
			{
				uint64_t aa[11] = { PTR(&qcomm), qlisten, 0, 0, 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && qcomm != 0,
				      "qlen=0 test accepted connect #1");
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS &&
			      memcmp(mbuf + sizeof(*m), "QL0!", 4) == 0,
			      "qlen=0 test received QL0! request");
			{
				uint64_t ia[11] = { qcomm, PTR(mbuf), 0 };
				uint64_t oa_tt[11] = { (uint64_t)-2LL, 8, 1, PTR(&tok) };
				uint64_t st_rev[11] = { (uint64_t)-2LL, 5, PTR(&zero_h), 8 };

				CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
				      "qlen=0 with qlvl=2 allows NtAlpcImpersonateClientOfPort");
				CHECK(svc_call11(s_open_ttok, oa_tt) == STATUS_SUCCESS && tok != 0,
				      "qlen=0 with qlvl=2 impersonates real token (not anonymous)");
				if (tok) {
					close_handle(tok);
					tok = 0;
				}
				svc_call11(s_set_thrd, st_rev);
			}
			{
				uint64_t repa[11] = { qcomm, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				svc_call11(s_swr, repa);
			}
			close_handle(qcomm);
			qcomm = 0;

			/* Connection #2: ContextHandle == -2 inline pQoS */
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "ctx=-2 test received connect #2");
			{
				uint64_t aa[11] = { PTR(&qcomm), qlisten, 0, 0, 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && qcomm != 0,
				      "ctx=-2 test accepted connect #2");
			}
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS &&
			      memcmp(mbuf + sizeof(*m), "INL2", 4) == 0,
			      "ctx=-2 test received INL2 request");
			{
				uint64_t ia[11] = { qcomm, PTR(mbuf), 0 };
				uint64_t oa_tt[11] = { (uint64_t)-2LL, 8, 1, PTR(&tok) };
				uint64_t st_rev[11] = { (uint64_t)-2LL, 5, PTR(&zero_h), 8 };

				CHECK(svc_call11(s_imp, ia) == STATUS_SUCCESS,
				      "ctx=-2 with pQoS overrides port without ALLOW_IMPERSONATION");
				CHECK(svc_call11(s_open_ttok, oa_tt) == STATUS_SUCCESS && tok != 0,
				      "ctx=-2 with pQoS impersonates real token");
				if (tok) {
					close_handle(tok);
					tok = 0;
				}
				svc_call11(s_set_thrd, st_rev);
			}
			{
				uint64_t repa[11] = { qcomm, 0, PTR(mbuf), 0, 0, 0, 0, 0 };
				svc_call11(s_swr, repa);
			}
			int qwst = 0;
			waitpid(qpid, &qwst, 0);
			CHECK(WIFEXITED(qwst) && WEXITSTATUS(qwst) == 0,
			      "qlen=0 & ctx=-2 inline security client exited cleanly");
		}
		if (qcomm)
			close_handle(qcomm);
		if (qlisten)
			close_handle(qlisten);
	}

	/*
	 * Verify NtAlpcQueryInformation(AlpcBasicInformation = 0) reports actual
	 * port Flags for listening, client-comm, and server-comm ports.
	 */
	{
		char fn_ascii[96];
		uint16_t fn_w[96];
		struct ustr fname;
		struct oattr foa;
		uint64_t flisten = 0, fcomm1 = 0, fcomm2 = 0;
		struct {
			uint32_t flags;
			uint32_t qos_len, qos_imp;
			uint8_t qos_ctx, qos_eff;
			uint16_t qos_pad;
			uint64_t max_msg, mem_bw, max_pool, max_sec, max_view, max_tot;
			uint32_t dup_types, resv;
		} fpa;
		uint8_t bi[16];
		uint32_t bi_ret = 0;

		snprintf(fn_ascii, sizeof(fn_ascii), "\\RPC Control\\gb_alpc_bflags_%d", getpid());
		make_ustr(&fname, fn_w, fn_ascii);
		memset(&foa, 0, sizeof(foa));
		foa.length = sizeof(foa);
		foa.name = PTR(&fname);
		foa.attrs = 0x40;

		memset(&fpa, 0, sizeof(fpa));
		fpa.flags = 0x020B0000U;
		fpa.max_msg = 256;
		{
			uint64_t ca[11] = { PTR(&flisten), PTR(&foa), PTR(&fpa) };
			CHECK(svc_call11(s_create, ca) == STATUS_SUCCESS && flisten != 0,
			      "AlpcBasicInformation flags listen port created");
		}
		memset(bi, 0, sizeof(bi));
		{
			uint64_t qa[11] = { flisten, 0, PTR(bi), sizeof(bi), PTR(&bi_ret) };
			CHECK(svc_call11(s_q_info, qa) == STATUS_SUCCESS &&
			      bi_ret == sizeof(bi) && *(uint32_t *)bi == 0x020B0000U,
			      "AlpcBasicInformation(listen) returns Flags=0x020B0000");
		}

		pid_t fpid = fork();
		if (fpid == 0) {
			alarm(10);
			close(g_fd);
			g_fd = open("/dev/glassbone", O_RDWR);
			if (g_fd < 0)
				_exit(71);
			int ok = 1;
			uint64_t fc1 = 0, fc2 = 0;
			uint8_t cbi[16];
			uint32_t cbi_ret = 0;

			memset(&fpa, 0, sizeof(fpa));
			fpa.flags = 0x02090000U;
			fpa.qos_len = 12;
			fpa.qos_imp = 2;
			fpa.qos_ctx = 1;
			fpa.max_msg = 256;
			{
				uint64_t ca[11] = { PTR(&fc1), PTR(&fname), 0, PTR(&fpa), 0x20000,
						    0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !fc1)
					ok = 0;
			}
			if (ok) {
				memset(cbi, 0, sizeof(cbi));
				uint64_t qa[11] = { fc1, 0, PTR(cbi), sizeof(cbi), PTR(&cbi_ret) };
				if (svc_call11(s_q_info, qa) != STATUS_SUCCESS ||
				    cbi_ret != sizeof(cbi) || *(uint32_t *)cbi != 0x02090000U)
					ok = 0;
			}
			{
				uint64_t ca[11] = { PTR(&fc2), PTR(&fname), 0, PTR(&fpa), 0x20000,
						    0, 0, 0, 0, 0, 0 };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !fc2)
					ok = 0;
			}
			if (fc1)
				close_handle(fc1);
			if (fc2)
				close_handle(fc2);
			_exit(ok ? 0 : 1);
		}
		if (fpid > 0) {
			uint8_t mbuf[256];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { flisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };

			/* Accept #1 with NULL PortAttributes -> inherits listen flags */
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "AlpcBasicInformation flags recv connect #1");
			{
				uint64_t aa[11] = { PTR(&fcomm1), flisten, 0, 0, 0,
						    0xABCDEF01ULL, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && fcomm1 != 0,
				      "AlpcBasicInformation flags accept #1");
			}
			memset(bi, 0, sizeof(bi));
			{
				uint64_t qa[11] = { fcomm1, 0, PTR(bi), sizeof(bi), PTR(&bi_ret) };
				CHECK(svc_call11(s_q_info, qa) == STATUS_SUCCESS &&
				      *(uint32_t *)bi == 0x020B0000U &&
				      *(uint64_t *)(bi + 8) == 0xABCDEF01ULL,
				      "AlpcBasicInformation(srv_comm inherit) returns Flags=0x020B0000");
			}

			/* Accept #2 with explicit PortAttributes -> overrides flags */
			mlen = sizeof(mbuf);
			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFF) == 10,
			      "AlpcBasicInformation flags recv connect #2");
			memset(&fpa, 0, sizeof(fpa));
			fpa.flags = 0x00090000U;
			fpa.max_msg = 256;
			{
				uint64_t aa[11] = { PTR(&fcomm2), flisten, 0, 0, PTR(&fpa),
						    0x13572468ULL, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && fcomm2 != 0,
				      "AlpcBasicInformation flags accept #2");
			}
			memset(bi, 0, sizeof(bi));
			{
				uint64_t qa[11] = { fcomm2, 0, PTR(bi), sizeof(bi), PTR(&bi_ret) };
				CHECK(svc_call11(s_q_info, qa) == STATUS_SUCCESS &&
				      *(uint32_t *)bi == 0x00090000U &&
				      *(uint64_t *)(bi + 8) == 0x13572468ULL,
				      "AlpcBasicInformation(srv_comm explicit) returns Flags=0x00090000");
			}

			int fwst = 0;
			waitpid(fpid, &fwst, 0);
			CHECK(WIFEXITED(fwst) && WEXITSTATUS(fwst) == 0,
			      "AlpcBasicInformation(client_comm) returns Flags=0x02090000");
		}
		if (fcomm1)
			close_handle(fcomm1);
		if (fcomm2)
			close_handle(fcomm2);
		if (flisten)
			close_handle(flisten);
	}

	/* Async NtAlpcConnectPort(Flags=0): accept delivers LPC_CONNECTION_REPLY (0x000b)
	 * on client inbox; refuse fails subsequent receive with STATUS_PORT_CONNECTION_REFUSED. */
	{
		uint16_t aname_buf[64];
		struct ustr aname;
		struct oattr aoa;
		struct {
			uint32_t flags, qos_len, qos_imp, pad;
			uint64_t max_msg, mem_bw, max_pool, max_sec, max_view, max_tot, dup_obj;
		} apa;
		uint64_t alisten = 0, acomm = 0;

		make_ustr(&aname, aname_buf, "\\BaseNamedObjects\\GbAlpcAsyncConnTest");
		memset(&aoa, 0, sizeof(aoa));
		aoa.length = sizeof(aoa);
		aoa.name = PTR(&aname);
		memset(&apa, 0, sizeof(apa));
		apa.flags = 0x00090000U;
		apa.max_msg = 256;
		{
			uint64_t a[11] = { PTR(&alisten), PTR(&aoa), PTR(&apa) };

			CHECK(svc_call11(s_create, a) == STATUS_SUCCESS && alisten != 0,
			      "create listener for async NtAlpcConnectPort(Flags=0) test");
		}
		pid_t apid = fork();
		if (apid == 0) {
			uint64_t ac1 = 0, ac2 = 0;
			uint8_t cbuf[128], rbuf[128];
			struct port_msg *cm = (struct port_msg *)cbuf;
			struct port_msg *rm = (struct port_msg *)rbuf;
			uint64_t clen = sizeof(cbuf), rlen = sizeof(rbuf);
			int64_t to = -20000000LL;
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(80);
			g_fd = cfd;

			/* 1. Async accept: Flags=0 returns STATUS_SUCCESS immediately,
			 *    then NtAlpcSendWaitReceivePort receives LPC_CONNECTION_REPLY (11). */
			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 5;
			cm->total_len = sizeof(*cm) + 5;
			memcpy(cbuf + sizeof(*cm), "ASYNC", 5);
			{
				uint64_t ca[11] = { PTR(&ac1), PTR(&aname), 0, PTR(&apa), 0,
						    0, PTR(cbuf), PTR(&clen), 0, 0, PTR(&to) };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !ac1)
					_exit(81);
			}
			memset(rbuf, 0, sizeof(rbuf));
			rlen = sizeof(rbuf);
			{
				uint64_t ra[11] = { ac1, 0, 0, 0, PTR(rbuf), PTR(&rlen), 0, PTR(&to) };
				if (svc_call11(s_swr, ra) != STATUS_SUCCESS)
					_exit(82);
			}
			if ((rm->type & 0xFFU) != 11U /* LPC_CONNECTION_REPLY */ ||
			    rm->data_len != 6 || memcmp(rbuf + sizeof(*rm), "A-OKAY", 6) != 0)
				_exit(83);
			close_handle(ac1);

			/* 2. Async refuse: Flags=0 returns STATUS_SUCCESS or REFUSED if server
			 *    already refused, and receiving on ac2 yields REFUSED/DISCONNECTED. */
			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 4;
			cm->total_len = sizeof(*cm) + 4;
			memcpy(cbuf + sizeof(*cm), "DENY", 4);
			clen = sizeof(cbuf);
			{
				uint64_t ca[11] = { PTR(&ac2), PTR(&aname), 0, PTR(&apa), 0,
						    0, PTR(cbuf), PTR(&clen), 0, 0, PTR(&to) };
				int32_t cst = svc_call11(s_conn, ca);
				if (cst == STATUS_SUCCESS && ac2 != 0) {
					rlen = sizeof(rbuf);
					uint64_t ra[11] = { ac2, 0, 0, 0, PTR(rbuf), PTR(&rlen), 0, PTR(&to) };
					int32_t rst = svc_call11(s_swr, ra);
					close_handle(ac2);
					if (rst != STATUS_PORT_CONNECTION_REFUSED &&
					    rst != STATUS_PORT_DISCONNECTED &&
					    !(rst == STATUS_SUCCESS && (rm->type & 0xFFU) == 5U))
						_exit(84);
				} else if (cst != STATUS_PORT_CONNECTION_REFUSED) {
					_exit(85);
				}
			}
			close(g_fd);
			_exit(0);
		}
		if (apid > 0) {
			uint8_t mbuf[256];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			uint64_t ra[11] = { alisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };

			CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFFU) == 10U,
			      "async connect #1 received LPC_CONNECTION_REQUEST");
			m->data_len = 6;
			m->total_len = sizeof(*m) + 6;
			memcpy(mbuf + sizeof(*m), "A-OKAY", 6);
			{
				uint64_t aa[11] = { PTR(&acomm), alisten, 0, 0, 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && acomm != 0,
				      "async connect #1 accepted with reply payload");
			}

			int32_t rst = STATUS_SUCCESS;
			for (int tries = 0; tries < 4; tries++) {
				mlen = sizeof(mbuf);
				rst = svc_call11(s_swr, ra);
				if (rst != STATUS_SUCCESS || (m->type & 0xFFU) == 10U)
					break;
			}
			CHECK(rst == STATUS_SUCCESS && (m->type & 0xFFU) == 10U,
			      "async connect #2 received LPC_CONNECTION_REQUEST");
			{
				uint64_t aa[11] = { 0, alisten, 0, 0, 0, 0, PTR(mbuf), 0, 0 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS,
				      "async connect #2 refused");
			}
			int awst = 0;
			waitpid(apid, &awst, 0);
			CHECK(WIFEXITED(awst) && WEXITSTATUS(awst) == 0,
			      "async NtAlpcConnectPort(Flags=0) accept + refuse verified");
		}
		if (acomm)
			close_handle(acomm);
		if (alisten)
			close_handle(alisten);
	}

	/*
	 * 31. ALPC_PORFLG_ALLOW_MULTIHANDLE_ATTRIBUTE (0x02000000):
	 *     - Single-handle send to a multi-handle-enabled port delivers
	 *       ALPC_HANDLEFLG_INDIRECT (0x40000) with object_type=1 (count),
	 *       and NtAlpcQueryInformationMessage(AlpcMessageHandleInformation=3)
	 *       retrieves the duplicated handle.
	 *     - Indirect multi-handle send (2 event handles via 16B ALPC_HANDLE_ATTR32
	 *       array) delivers both handles retrievable via index 0 and index 1,
	 *       rejects out-of-range index 2, and releases cleanly on reply.
	 */
	{
		uint16_t mname_buf[64];
		struct ustr mname;
		struct oattr moa;
		struct {
			uint32_t flags, qos_len, qos_imp, pad;
			uint64_t max_msg, mem_bw, max_pool, max_sec, max_view, max_tot, dup_obj;
		} mpa;
		struct {
			uint32_t flags;
			uint32_t handle;
			uint32_t obj_type;
			uint32_t desired_access;
		} ih_arr[2];
		struct {
			uint32_t index;
			uint32_t flags;
			uint32_t handle;
			uint32_t obj_type;
			uint32_t granted_access;
		} mhi;
		uint64_t mlisten = 0, mcomm = 0, mcli = 0;
		uint64_t ev1 = 0, ev2 = 0;
		int s_create_ev = svc_lookup("NtCreateEvent");
		int s_wait = svc_lookup("NtWaitForSingleObject");

		make_ustr(&mname, mname_buf, "\\BaseNamedObjects\\GbAlpcMultiHandleTest");
		memset(&moa, 0, sizeof(moa));
		moa.length = sizeof(moa);
		moa.name = PTR(&mname);
		memset(&mpa, 0, sizeof(mpa));
		mpa.flags = 0x02090000U; /* ALLOW_MULTIHANDLE_ATTRIBUTE | ALLOW_DUP_OBJECT | ALLOW_IMPERSONATION */
		mpa.max_msg = 256;
		{
			uint64_t a[11] = { PTR(&mlisten), PTR(&moa), PTR(&mpa) };

			CHECK(svc_call11(s_create, a) == STATUS_SUCCESS && mlisten != 0,
			      "create listener with ALPC_PORFLG_ALLOW_MULTIHANDLE_ATTRIBUTE");
		}
		{
			uint64_t ea1[11] = { PTR(&ev1), 0x1F0003U, 0, 0, 1 }; /* manual, signaled */
			uint64_t ea2[11] = { PTR(&ev2), 0x1F0003U, 0, 0, 0 }; /* manual, non-signaled */

			CHECK(svc_call11(s_create_ev, ea1) == STATUS_SUCCESS && ev1 != 0 &&
			      svc_call11(s_create_ev, ea2) == STATUS_SUCCESS && ev2 != 0,
			      "create two events for ALPC multihandle test");
		}
		pid_t mpid = fork();
		if (mpid == 0) {
			uint8_t cbuf[128], rbuf[128];
			struct port_msg *cm = (struct port_msg *)cbuf;
			uint64_t clen = sizeof(cbuf), rlen = sizeof(rbuf);
			int64_t to = -20000000LL;
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(90);
			g_fd = cfd;

			/* Connect asynchronously so parent can accept before messages */
			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 4;
			cm->total_len = sizeof(*cm) + 4;
			memcpy(cbuf + sizeof(*cm), "MHGO", 4);
			{
				uint64_t ca[11] = { PTR(&mcli), PTR(&mname), 0, PTR(&mpa), 0,
						    0, PTR(cbuf), PTR(&clen), 0, 0, PTR(&to) };
				if (svc_call11(s_conn, ca) != STATUS_SUCCESS || !mcli)
					_exit(91);
			}
			memset(rbuf, 0, sizeof(rbuf));
			rlen = sizeof(rbuf);
			{
				uint64_t ra[11] = { mcli, 0, 0, 0, PTR(rbuf), PTR(&rlen), 0, PTR(&to) };
				if (svc_call11(s_swr, ra) != STATUS_SUCCESS)
					_exit(92);
			}

			/* Create two events in child process (ev1 signaled, ev2 unsignaled) */
			uint64_t cev1 = 0, cev2 = 0;
			{
				uint64_t ea1[11] = { PTR(&cev1), 0x1F0003U, 0, 0, 1 };
				uint64_t ea2[11] = { PTR(&cev2), 0x1F0003U, 0, 0, 0 };
				if (svc_call11(s_create_ev, ea1) != STATUS_SUCCESS ||
				    svc_call11(s_create_ev, ea2) != STATUS_SUCCESS)
					_exit(93);
			}

			/* 1. Single-handle direct send -> server must receive INDIRECT count=1 */
			struct {
				struct attr_hdr hdr;
				struct handle_attr ha;
			} sattr;
			memset(&sattr, 0, sizeof(sattr));
			sattr.hdr.allocated = ALPC_ATTR_HANDLE;
			sattr.hdr.valid = ALPC_ATTR_HANDLE;
			sattr.ha.flags = ALPC_HANDLEFLG_SAME_ACCESS;
			sattr.ha.handle = cev1;
			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 4;
			cm->total_len = sizeof(*cm) + 4;
			memcpy(cbuf + sizeof(*cm), "ONEH", 4);
			rlen = sizeof(rbuf);
			{
				uint64_t sa[11] = { mcli, ALPC_MSGFLG_SYNC_REQUEST, PTR(cbuf),
						    PTR(&sattr), PTR(rbuf), PTR(&rlen), 0, PTR(&to) };
				if (svc_call11(s_swr, sa) != STATUS_SUCCESS)
					_exit(94);
			}

			/* 2. Indirect 2-handle array send */
			memset(ih_arr, 0, sizeof(ih_arr));
			ih_arr[0].flags = ALPC_HANDLEFLG_SAME_ACCESS;
			ih_arr[0].handle = (uint32_t)cev1;
			ih_arr[1].flags = ALPC_HANDLEFLG_SAME_ACCESS;
			ih_arr[1].handle = (uint32_t)cev2;
			memset(&sattr, 0, sizeof(sattr));
			sattr.hdr.allocated = ALPC_ATTR_HANDLE;
			sattr.hdr.valid = ALPC_ATTR_HANDLE;
			sattr.ha.flags = 0x00040000U; /* ALPC_HANDLEFLG_INDIRECT */
			sattr.ha.handle = PTR(ih_arr);
			sattr.ha.obj_type = 2U;
			memset(cbuf, 0, sizeof(cbuf));
			cm->data_len = 4;
			cm->total_len = sizeof(*cm) + 4;
			memcpy(cbuf + sizeof(*cm), "TWOH", 4);
			rlen = sizeof(rbuf);
			{
				uint64_t sa[11] = { mcli, ALPC_MSGFLG_SYNC_REQUEST, PTR(cbuf),
						    PTR(&sattr), PTR(rbuf), PTR(&rlen), 0, PTR(&to) };
				if (svc_call11(s_swr, sa) != STATUS_SUCCESS)
					_exit(95);
			}
			close_handle(cev1);
			close_handle(cev2);
			close_handle(mcli);
			close(g_fd);
			_exit(0);
		}
		if (mpid > 0) {
			uint8_t mbuf[256];
			struct port_msg *m = (struct port_msg *)mbuf;
			uint64_t mlen = sizeof(mbuf);
			int64_t to = -20000000LL;
			int64_t zero_to = 0;
			struct {
				struct attr_hdr hdr;
				struct handle_attr ha;
			} rattr;
			uint32_t qret = 0;

			/* Accept connection */
			{
				uint64_t ra[11] = { mlisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), 0, PTR(&to) };
				CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS && (m->type & 0xFFU) == 10U,
				      "multihandle port received connection request");
			}
			{
				uint64_t aa[11] = { PTR(&mcomm), mlisten, 0, PTR(&mpa), 0, 0, PTR(mbuf), 0, 1 };
				CHECK(svc_call11(s_accept, aa) == STATUS_SUCCESS && mcomm != 0,
				      "multihandle port accepted connection");
			}

			/* Receive #1 (single-handle sent -> must arrive as INDIRECT count=1) */
			memset(&rattr, 0, sizeof(rattr));
			rattr.hdr.allocated = ALPC_ATTR_HANDLE;
			mlen = sizeof(mbuf);
			{
				uint64_t ra[11] = { mlisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), PTR(&rattr), PTR(&to) };
				CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS &&
				      (rattr.hdr.valid & ALPC_ATTR_HANDLE) != 0 &&
				      (rattr.ha.flags & 0x00040000U) != 0 &&
				      rattr.ha.obj_type == 1U,
				      "ALLOW_MULTIHANDLE_ATTRIBUTE delivers single handle as INDIRECT count=1");
			}
			memset(&mhi, 0, sizeof(mhi));
			mhi.index = 0;
			qret = 0;
			{
				uint64_t qa[11] = { mlisten, PTR(mbuf), 3 /* AlpcMessageHandleInformation */,
						    PTR(&mhi), sizeof(mhi), PTR(&qret) };
				int32_t qst = svc_call11(s_q_msg, qa);
				uint64_t wa[11] = { (uint64_t)mhi.handle, 0, PTR(&zero_to) };
				CHECK(qst == STATUS_SUCCESS && mhi.handle != 0 &&
				      svc_call11(s_wait, wa) == STATUS_SUCCESS,
				      "AlpcMessageHandleInformation(0) returns live signaled event handle");
				if (mhi.handle)
					close_handle((uint64_t)mhi.handle);
			}
			memset(&mhi, 0, sizeof(mhi));
			mhi.index = 1;
			{
				uint64_t qa[11] = { mlisten, PTR(mbuf), 3, PTR(&mhi), sizeof(mhi), PTR(&qret) };
				CHECK(svc_call11(s_q_msg, qa) != STATUS_SUCCESS,
				      "AlpcMessageHandleInformation(1) rejects out-of-range index");
			}
			/* Reply to #1 (releases continuation) */
			{
				uint64_t sa[11] = { mlisten, 0, PTR(mbuf), 0, 0, 0, 0, PTR(&to) };
				CHECK(svc_call11(s_swr, sa) == STATUS_SUCCESS,
				      "reply to single-handle indirect request succeeds");
			}

			/* Receive #2 (2-handle indirect array) */
			memset(&rattr, 0, sizeof(rattr));
			rattr.hdr.allocated = ALPC_ATTR_HANDLE;
			mlen = sizeof(mbuf);
			{
				uint64_t ra[11] = { mlisten, 0, 0, 0, PTR(mbuf), PTR(&mlen), PTR(&rattr), PTR(&to) };
				CHECK(svc_call11(s_swr, ra) == STATUS_SUCCESS &&
				      (rattr.hdr.valid & ALPC_ATTR_HANDLE) != 0 &&
				      (rattr.ha.flags & 0x00040000U) != 0 &&
				      rattr.ha.obj_type == 2U,
				      "2-handle indirect array arrives with INDIRECT count=2");
			}
			uint64_t rh0 = 0, rh1 = 0;
			memset(&mhi, 0, sizeof(mhi));
			mhi.index = 0;
			{
				uint64_t qa[11] = { mlisten, PTR(mbuf), 3, PTR(&mhi), sizeof(mhi), PTR(&qret) };
				if (svc_call11(s_q_msg, qa) == STATUS_SUCCESS)
					rh0 = mhi.handle;
			}
			memset(&mhi, 0, sizeof(mhi));
			mhi.index = 1;
			{
				uint64_t qa[11] = { mlisten, PTR(mbuf), 3, PTR(&mhi), sizeof(mhi), PTR(&qret) };
				if (svc_call11(s_q_msg, qa) == STATUS_SUCCESS)
					rh1 = mhi.handle;
			}
			{
				uint64_t w0[11] = { rh0, 0, PTR(&zero_to) };
				uint64_t w1[11] = { rh1, 0, PTR(&zero_to) };
				CHECK(rh0 != 0 && rh1 != 0 && rh0 != rh1 &&
				      svc_call11(s_wait, w0) == STATUS_SUCCESS &&
				      svc_call11(s_wait, w1) == STATUS_TIMEOUT,
				      "AlpcMessageHandleInformation(0,1) returns both distinct event handles");
			}
			if (rh0)
				close_handle(rh0);
			if (rh1)
				close_handle(rh1);
			{
				uint64_t sa[11] = { mlisten, 0, PTR(mbuf), 0, 0, 0, 0, PTR(&to) };
				CHECK(svc_call11(s_swr, sa) == STATUS_SUCCESS,
				      "reply to 2-handle indirect request succeeds");
			}
			int mwst = 0;
			waitpid(mpid, &mwst, 0);
			CHECK(WIFEXITED(mwst) && WEXITSTATUS(mwst) == 0,
			      "ALPC multihandle child completed cleanly");
		}
		if (ev1)
			close_handle(ev1);
		if (ev2)
			close_handle(ev2);
		if (mcomm)
			close_handle(mcomm);
		if (mlisten)
			close_handle(mlisten);
	}

	close(g_fd);
	printf("alpc_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
