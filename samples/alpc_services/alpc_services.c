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
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS              0
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)
#define STATUS_PORT_DISCONNECTED    ((int32_t)0xC0000037)
#define STATUS_REPLY_MISMATCH       ((int32_t)0xC000021F)
#define STATUS_NO_TOKEN             ((int32_t)0xC000007C)
#define STATUS_BAD_IMPERSONATION_LEVEL ((int32_t)0xc00000a5)
#define STATUS_TIMEOUT              ((int32_t)0x00000102)
#define PTR(p) ((uint64_t)(uintptr_t)(p))

#define ALPC_MSGFLG_SYNC_REQUEST    0x00020000U
#define ALPC_ATTR_VIEW              0x40000000U
#define ALPC_ATTR_CONTEXT           0x20000000U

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

static int32_t svc_call11(int32_t id, const uint64_t a[11])
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	memcpy(req.args, a, 11 * sizeof(uint64_t));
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

int main(void)
{
	int32_t s_create, s_conn, s_accept, s_swr, s_set_info, s_q_info, s_q_msg;
	int32_t s_sec_create, s_sec_del, s_view_create, s_view_del;
	int32_t s_open_proc, s_imp, s_q_obj, s_iocp_create, s_iocp_rm;
	int32_t s_open_ttok, s_set_thrd;

	alarm(15);
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create      = svc_lookup("NtAlpcCreatePort");
	s_conn        = svc_lookup("NtAlpcConnectPort");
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
			attrs = { 0, 12, 2, 0, 0 };
		uint64_t ca[11] = { (uint64_t)(uintptr_t)&ch, (uint64_t)(uintptr_t)&u_name,
				    0, PTR(&attrs), 0, 0, (uint64_t)(uintptr_t)cmsg,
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
		reject_sender(listen_h, &changed);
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
		reject_sender(listen_h, &changed);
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

		uint64_t impa[11] = { listen_h, (uint64_t)(uintptr_t)rbuf, 4 };
		CHECK(svc_call11(s_imp, impa) == STATUS_BAD_IMPERSONATION_LEVEL,
		      "identification request cannot turn into full impersonation");
		impa[2] = 0;
		CHECK(svc_call11(s_imp, impa) == STATUS_SUCCESS,
		      "NtAlpcImpersonateClientOfPort impersonates sender token");
		uint64_t ttok = 0;
		uint64_t ota[11] = { (uint64_t)-2LL, 0x000F01FFU, 1,
				     (uint64_t)(uintptr_t)&ttok, 0 };
		CHECK(svc_call11(s_open_ttok, ota) == STATUS_SUCCESS && ttok != 0,
		      "NtOpenThreadToken succeeds during ALPC client impersonation");
		close_handle(ttok);
		uint64_t z = 0;
		uint64_t rva[11] = { (uint64_t)-2LL, 5, (uint64_t)(uintptr_t)&z, sizeof(z), 0 };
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
			CHECK(svc_call11(s_swr, receive) == STATUS_TIMEOUT,
			      "timeout removes an undelivered request");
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
	close(g_fd);
	printf("alpc_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
