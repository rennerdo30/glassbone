// SPDX-License-Identifier: GPL-2.0-only
/*
 * Regression fixture for legacy LPC PORT_VIEW / REMOTE_PORT_VIEW handling in
 * NtConnectPort and NtSecureConnectPort against glassbone.ko's /dev/glassbone
 * service dispatch.
 *
 * Uses private test ports only and real kernel NtCreateSection objects paired
 * with NtAlpcCreatePort / NtAlpcSendWaitReceivePort / NtAlpcAcceptConnectPort.
 *
 * Build:
 *   cc -O2 -Wall -Wextra -Werror -pthread -Iinclude \
 *      samples/lpc_views/lpc_views.c -o lpc_views
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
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

#define PTR(p) ((uint64_t)(uintptr_t)(p))

/* NTSTATUS codes */
#define STATUS_SUCCESS                 ((int32_t)0x00000000)
#define STATUS_TIMEOUT                 ((int32_t)0x00000102)
#define STATUS_BUFFER_OVERFLOW         ((int32_t)0x80000005)
#define STATUS_UNSUCCESSFUL            ((int32_t)0xC0000001)
#define STATUS_ACCESS_VIOLATION        ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE          ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER       ((int32_t)0xC000000D)
#define STATUS_INVALID_VIEW_SIZE       ((int32_t)0xC000001F)
#define STATUS_ACCESS_DENIED           ((int32_t)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL        ((int32_t)0xC0000023)
#define STATUS_OBJECT_TYPE_MISMATCH    ((int32_t)0xC0000024)
#define STATUS_OBJECT_NAME_NOT_FOUND   ((int32_t)0xC0000034)
#define STATUS_PORT_DISCONNECTED       ((int32_t)0xC0000037)
#define STATUS_PORT_CONNECTION_REFUSED ((int32_t)0xC0000041)
#define STATUS_SECTION_PROTECTION      ((int32_t)0xC000004E)
#define STATUS_INVALID_SID             ((int32_t)0xC0000078)
#define STATUS_INTEGER_OVERFLOW        ((int32_t)0xC0000095)
#define STATUS_SERVER_SID_MISMATCH     ((int32_t)0xC00002A0)

/* Section constants */
#define SECTION_QUERY                  0x00000001U
#define SECTION_MAP_WRITE              0x00000002U
#define SECTION_MAP_READ               0x00000004U
#define SECTION_ALL_ACCESS             0x000F001FU
#define PAGE_READONLY                  0x00000002U
#define PAGE_READWRITE                 0x00000004U
#define SEC_COMMIT                     0x08000000U

/* ALPC / LPC constants */
#define LPC_CONNECTION_REQUEST         10U
#define LPC_TYPE_MASK                  0x00FFU
#define ALPC_ATTR_VIEW                 0x40000000U
#define ALPC_ATTR_CONTEXT              0x20000000U
#define PORT_MAX_MSG_LEN               0x00000200U

#define HANDLE_SENTINEL                0x3333333333333333ULL
#define BASE_SENTINEL                  0x1111111111111111ULL
#define REMOTE_SENTINEL                0x2222222222222222ULL
#define MAXMSG_SENTINEL                0x44444444U
#define PORT_CTX_MAGIC                 0x55AA123456789ABCULL

/* Exact x64 NT ABI layouts */
struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint64_t buffer;
};

struct obj_attr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root_directory;
	uint64_t object_name;
	uint32_t attributes;
	uint32_t pad1;
	uint64_t security_descriptor;
	uint64_t security_qos;
};

struct sec_qos {
	uint32_t length;
	uint32_t impersonation_level;
	uint8_t  context_tracking_mode;
	uint8_t  effective_only;
	uint16_t pad;
};

struct alpc_port_attrs {
	uint32_t flags;
	struct sec_qos qos;
	uint64_t max_msg_len;
	uint64_t memory_bandwidth;
	uint64_t max_pool_usage;
	uint64_t max_section_size;
	uint64_t max_view_size;
	uint64_t max_total_section_size;
	uint32_t dup_object_types;
	uint32_t reserved;
};

struct port_message {
	uint16_t data_length;
	uint16_t total_length;
	uint16_t type;
	uint16_t data_info_offset;
	uint64_t unique_process;
	uint64_t unique_thread;
	uint32_t message_id;
	uint32_t pad0;
	uint32_t callback_id;
	uint32_t pad1;
};

struct alpc_attr_hdr {
	uint32_t allocated;
	uint32_t valid;
};

struct alpc_view_attr {
	uint32_t flags;
	uint32_t pad;
	uint64_t section_handle;
	uint64_t view_base;
	uint64_t view_size;
};

struct alpc_ctx_attr {
	uint64_t port_context;
	uint64_t message_context;
	uint32_t sequence;
	uint32_t message_id;
	uint32_t callback_id;
	uint32_t pad;
};

struct lpc_port_view {
	uint32_t length;
	uint32_t pad0;
	uint64_t section_handle;
	uint32_t section_offset;
	uint32_t pad1;
	uint64_t view_size;
	uint64_t view_base;
	uint64_t view_remote_base;
};

struct lpc_remote_view {
	uint32_t length;
	uint32_t pad0;
	uint64_t view_size;
	uint64_t view_base;
};

_Static_assert(sizeof(struct ustr) == 16, "UNICODE_STRING x64 size");
_Static_assert(sizeof(struct obj_attr) == 48, "OBJECT_ATTRIBUTES x64 size");
_Static_assert(sizeof(struct sec_qos) == 12, "SECURITY_QUALITY_OF_SERVICE size");
_Static_assert(offsetof(struct alpc_port_attrs, max_msg_len) == 16, "ALPC_PORT_ATTRIBUTES offset");
_Static_assert(sizeof(struct port_message) == 0x28, "PORT_MESSAGE x64 size");
_Static_assert(sizeof(struct alpc_attr_hdr) == 8, "ALPC_MESSAGE_ATTRIBUTES header size");
_Static_assert(sizeof(struct alpc_view_attr) == 0x20, "ALPC_DATA_VIEW_ATTR x64 size");
_Static_assert(sizeof(struct alpc_ctx_attr) == 0x20, "ALPC_CONTEXT_ATTR x64 size");
_Static_assert(sizeof(struct lpc_port_view) == 0x30, "PORT_VIEW x64 size");
_Static_assert(sizeof(struct lpc_remote_view) == 0x18, "REMOTE_PORT_VIEW x64 size");

struct svc_ids {
	int32_t create_port;
	int32_t connect_port;
	int32_t secure_connect_port;
	int32_t accept_connect;
	int32_t send_wait_recv;
	int32_t req_wait_reply;
	int32_t disconnect_port;
	int32_t create_port_sec;
	int32_t delete_port_sec;
	int32_t create_sec_view;
	int32_t delete_sec_view;
	int32_t create_section;
	int32_t map_view;
	int32_t unmap_view;
	int32_t create_event;
	int32_t create_token;
	int32_t set_info_thread;
	int32_t dup_object;
	int32_t open_process;
};

struct child_counts {
	int pass;
	int fail;
};

static int g_fd = -1;
static struct svc_ids g_svc;
static int g_pass = 0;
static int g_fail = 0;

static void check_cond(int cond, int line, const char *ctx, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		fprintf(stderr, "FAIL [%s:%d]: %s\n", ctx, line, msg);
		fflush(stderr);
	}
}

#define CHECK(ctx, cond, msg) check_cond((cond) != 0, __LINE__, (ctx), (msg))

static int32_t svc_lookup(int fd, const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t svc_call_n(int fd, int32_t id, const uint64_t *a, size_t nargs)
{
	struct gb_service_call req;

	if (nargs > GB_SERVICE_MAX_ARGS)
		return STATUS_INVALID_PARAMETER;
	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	memcpy(req.args, a, nargs * sizeof(uint64_t));
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return STATUS_UNSUCCESSFUL;
	return req.nt_status;
}

static int32_t svc_call(int fd, int32_t id, const uint64_t a[11])
{
	return svc_call_n(fd, id, a, 11);
}

static int32_t close_handle(int fd, uint64_t h)
{
	struct gb_handle_op op;

	if (!h || h == HANDLE_SENTINEL)
		return STATUS_SUCCESS;
	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	if (ioctl(fd, GLASSBONE_IOC_HANDLE, &op) < 0)
		return STATUS_UNSUCCESSFUL;
	return op.nt_status;
}

static int32_t legacy_connect_sid(int fd, int secure, uint64_t out_ptr, uint64_t name_ptr,
				  uint64_t qos_ptr, uint64_t cli_view_ptr, uint64_t req_sid_ptr,
				  uint64_t srv_view_ptr, uint64_t max_msg_ptr,
				  uint64_t conn_info_ptr, uint64_t conn_len_ptr)
{
	uint64_t a[11];

	memset(a, 0, sizeof(a));
	a[0] = out_ptr;
	a[1] = name_ptr;
	a[2] = qos_ptr;
	a[3] = cli_view_ptr;
	if (secure) {
		a[4] = req_sid_ptr;
		a[5] = srv_view_ptr;
		a[6] = max_msg_ptr;
		a[7] = conn_info_ptr;
		a[8] = conn_len_ptr;
		return svc_call(fd, g_svc.secure_connect_port, a);
	}
	a[4] = srv_view_ptr;
	a[5] = max_msg_ptr;
	a[6] = conn_info_ptr;
	a[7] = conn_len_ptr;
	return svc_call(fd, g_svc.connect_port, a);
}

static int32_t legacy_connect(int fd, int secure, uint64_t out_ptr, uint64_t name_ptr,
			      uint64_t qos_ptr, uint64_t cli_view_ptr, uint64_t srv_view_ptr,
			      uint64_t max_msg_ptr, uint64_t conn_info_ptr, uint64_t conn_len_ptr)
{
	return legacy_connect_sid(fd, secure, out_ptr, name_ptr, qos_ptr, cli_view_ptr, 0,
				  srv_view_ptr, max_msg_ptr, conn_info_ptr, conn_len_ptr);
}

static void make_ustr(struct ustr *u, uint16_t *wbuf, size_t wcap, const char *ascii)
{
	size_t n = strlen(ascii), i;

	if (n + 1 > wcap)
		n = wcap - 1;
	for (i = 0; i < n; i++)
		wbuf[i] = (uint16_t)(unsigned char)ascii[i];
	wbuf[n] = 0;
	u->length = (uint16_t)(n * 2);
	u->maximum_length = (uint16_t)((n + 1) * 2);
	u->pad = 0;
	u->buffer = PTR(wbuf);
}

static int32_t create_test_port(int fd, const char *name, uint64_t *out_port)
{
	uint16_t wbuf[128];
	struct ustr us;
	struct obj_attr oa;
	struct alpc_port_attrs pa;
	uint64_t a[11];

	*out_port = 0;
	make_ustr(&us, wbuf, sizeof(wbuf) / sizeof(wbuf[0]), name);
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.object_name = PTR(&us);

	memset(&pa, 0, sizeof(pa));
	pa.qos.length = sizeof(pa.qos);
	pa.qos.impersonation_level = 2;
	pa.max_msg_len = PORT_MAX_MSG_LEN;

	memset(a, 0, sizeof(a));
	a[0] = PTR(out_port);
	a[1] = PTR(&oa);
	a[2] = PTR(&pa);
	return svc_call(fd, g_svc.create_port, a);
}

static int32_t create_anon_section(int fd, uint32_t desired_access, uint64_t size,
				   uint32_t page_prot, uint64_t *out_sec)
{
	uint64_t a[11];
	uint64_t max_sz = size;

	*out_sec = 0;
	memset(a, 0, sizeof(a));
	a[0] = PTR(out_sec);
	a[1] = desired_access;
	a[3] = PTR(&max_sz);
	a[4] = page_prot;
	a[5] = SEC_COMMIT;
	return svc_call(fd, g_svc.create_section, a);
}

static int32_t map_section_rw(int fd, uint64_t sec_h, uint64_t *base, uint64_t *vsz)
{
	uint64_t a[11];

	memset(a, 0, sizeof(a));
	a[0] = sec_h;
	a[1] = UINT64_MAX;
	a[2] = PTR(base);
	a[6] = PTR(vsz);
	a[9] = PAGE_READWRITE;
	return svc_call(fd, g_svc.map_view, a);
}

static int32_t unmap_section_view(int fd, uint64_t base)
{
	uint64_t a[11];

	memset(a, 0, sizeof(a));
	a[0] = UINT64_MAX;
	a[1] = base;
	return svc_call(fd, g_svc.unmap_view, a);
}

static void delete_alpc_view(int fd, uint64_t port, uint64_t base)
{
	uint64_t a[11];

	if (!base)
		return;
	memset(a, 0, sizeof(a));
	a[0] = port;
	a[2] = base;
	(void)svc_call(fd, g_svc.delete_sec_view, a);
}

static void delete_alpc_section(int fd, uint64_t port, uint64_t sec)
{
	uint64_t a[11];

	if (!sec)
		return;
	memset(a, 0, sizeof(a));
	a[0] = port;
	a[2] = sec;
	(void)svc_call(fd, g_svc.delete_port_sec, a);
}

static void disconnect_port(int fd, uint64_t port)
{
	uint64_t a[11];

	if (!port)
		return;
	memset(a, 0, sizeof(a));
	a[0] = port;
	(void)svc_call(fd, g_svc.disconnect_port, a);
}

static int count_shared_vmas(void)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	int count = 0;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		uint64_t start = 0, end = 0;
		char perms[8];

		if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %7s", &start, &end, perms) == 3) {
			if (strlen(perms) >= 4 && perms[3] == 's')
				count++;
		}
	}
	fclose(f);
	return count;
}

static int vma_contains(uint64_t addr)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	int found = 0;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		uint64_t start = 0, end = 0;

		if (sscanf(line, "%" SCNx64 "-%" SCNx64, &start, &end) == 2) {
			if (addr >= start && addr < end) {
				found = 1;
				break;
			}
		}
	}
	fclose(f);
	return found;
}

static int write_all(int fd, const void *buf, size_t n)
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

static int read_all(int fd, void *buf, size_t n)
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

static int reap_child(pid_t pid, int timeout_ms, int *out_status)
{
	int waited = 0;
	int st = 0;

	while (waited < timeout_ms) {
		pid_t r = waitpid(pid, &st, WNOHANG);

		if (r == pid) {
			*out_status = st;
			return 0;
		}
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		usleep(5000);
		waited += 5;
	}
	(void)kill(pid, SIGKILL);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	*out_status = st;
	return 1; /* timed out */
}

static void finish_child_and_collect(const char *ctx, pid_t cpid, int pipe_rd)
{
	struct child_counts cc = { 0, 0 };
	int wst = 0;
	int timed_out = reap_child(cpid, 8000, &wst);
	int got_counts = (read_all(pipe_rd, &cc, sizeof(cc)) == 0);

	close(pipe_rd);
	if (got_counts) {
		g_pass += cc.pass;
		g_fail += cc.fail;
	} else {
		CHECK(ctx, 0, "failed to read child result counts");
	}
	CHECK(ctx, timed_out == 0 && WIFEXITED(wst) &&
	      (WEXITSTATUS(wst) == 0 || (got_counts && cc.fail > 0 && WEXITSTATUS(wst) == 1)),
	      "forked client exited without crash or timeout");
}

static int is_size_err(int32_t st)
{
	return st == STATUS_INVALID_VIEW_SIZE || st == STATUS_INVALID_PARAMETER ||
	       st == STATUS_INTEGER_OVERFLOW;
}

/*
 * Background guard thread for negative validation tests.
 * If an unfixed kernel mistakenly allows a malformed/invalid connect request
 * to reach the server inbox, this thread immediately refuses it (preventing a
 * hang) and records the violation in unexpected_connects.
 */
struct neg_guard_ctx {
	uint64_t port_h;
	_Atomic int stop;
	_Atomic int unexpected_connects;
};

static void *neg_guard_thread(void *arg)
{
	struct neg_guard_ctx *g = (struct neg_guard_ctx *)arg;
	uint8_t rbuf[256];
	uint8_t rattr[8 + sizeof(struct alpc_view_attr)];

	while (!atomic_load(&g->stop)) {
		uint64_t rlen = sizeof(rbuf);
		int64_t to = -2000000LL; /* 200 ms */
		uint64_t swa[11];
		int32_t st;

		memset(rbuf, 0, sizeof(rbuf));
		memset(rattr, 0, sizeof(rattr));
		((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW;

		memset(swa, 0, sizeof(swa));
		swa[0] = g->port_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[6] = PTR(rattr);
		swa[7] = PTR(&to);

		st = svc_call(g_fd, g_svc.send_wait_recv, swa);
		if (st == STATUS_TIMEOUT)
			continue;
		if (st != STATUS_SUCCESS)
			break;

		{
			struct port_message *rm = (struct port_message *)rbuf;
			struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
			struct alpc_view_attr *rv = (struct alpc_view_attr *)(rattr + 8);

			if ((rm->type & LPC_TYPE_MASK) == LPC_CONNECTION_REQUEST) {
				uint64_t aa[11];

				atomic_fetch_add(&g->unexpected_connects, 1);
				memset(aa, 0, sizeof(aa));
				aa[1] = g->port_h;
				aa[6] = PTR(rbuf);
				aa[8] = 0; /* Reject */
				(void)svc_call(g_fd, g_svc.accept_connect, aa);
			}
			if ((rh->valid & ALPC_ATTR_VIEW) && rv->view_base)
				delete_alpc_view(g_fd, g->port_h, rv->view_base);
		}
	}
	return NULL;
}

/*
 * Test 1 (Regression): Malformed PORT_VIEW / REMOTE_PORT_VIEW lengths,
 * out-of-bounds / overflowing view sizes, invalid/wrong-type/kernel section
 * handles, insufficient-grant and read-only sections, and unreadable inputs.
 */
static void test_malformed_and_invalid_views(int secure)
{
	const char *ctx = secure ? "neg_secure" : "neg_legacy";
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	uint64_t listen_h = 0;
	struct neg_guard_ctx gctx;
	pthread_t thr;
	int pfd[2];
	pid_t cpid;

	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_neg_%d_%d",
		 (int)getpid(), secure);
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	CHECK(ctx, create_test_port(g_fd, pname, &listen_h) == STATUS_SUCCESS && listen_h != 0,
	      "create private negative-test port");
	if (!listen_h)
		return;

	gctx.port_h = listen_h;
	atomic_init(&gctx.stop, 0);
	atomic_init(&gctx.unexpected_connects, 0);

	CHECK(ctx, pthread_create(&thr, NULL, neg_guard_thread, &gctx) == 0,
	      "start unexpected-connect guard thread");

	if (pipe(pfd) != 0) {
		CHECK(ctx, 0, "create child report pipe");
		atomic_store(&gctx.stop, 1);
		disconnect_port(g_fd, listen_h);
		pthread_join(thr, NULL);
		close_handle(g_fd, listen_h);
		return;
	}

	fflush(stdout);
	fflush(stderr);
	cpid = fork();
	if (cpid == 0) {
		int cfd;
		uint64_t sec_rw = 0, sec_closed = 0, sec_query = 0, sec_ro_grant = 0;
		uint64_t sec_wo_grant = 0, sec_ro_prot = 0, ev_h = 0, dummy_port = 0;
		uint8_t *guard_pair;
		uint8_t *noacc;
		int shared_base;
		struct sec_qos qos;
		struct child_counts cc;

		alarm(10);
		close(pfd[0]);
		g_pass = 0;
		g_fail = 0;

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, cfd >= 0, "child open /dev/glassbone");
		if (cfd < 0)
			goto child_done;

		memset(&qos, 0, sizeof(qos));
		qos.length = sizeof(qos);
		qos.impersonation_level = 2;

		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x4000,
					       PAGE_READWRITE, &sec_rw) == STATUS_SUCCESS && sec_rw,
		      "create 16 KiB RW section");
		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x4000,
					       PAGE_READWRITE, &sec_closed) == STATUS_SUCCESS &&
		      sec_closed && close_handle(cfd, sec_closed) == STATUS_SUCCESS,
		      "create and close section for stale-handle check");
		CHECK(ctx, create_anon_section(cfd, SECTION_QUERY, 0x4000,
					       PAGE_READWRITE, &sec_query) == STATUS_SUCCESS &&
		      sec_query, "create SECTION_QUERY-only section");
		CHECK(ctx, create_anon_section(cfd, SECTION_MAP_READ, 0x4000,
					       PAGE_READWRITE, &sec_ro_grant) == STATUS_SUCCESS &&
		      sec_ro_grant, "create SECTION_MAP_READ-only section");
		CHECK(ctx, create_anon_section(cfd, SECTION_MAP_WRITE, 0x4000,
					       PAGE_READWRITE, &sec_wo_grant) == STATUS_SUCCESS &&
		      sec_wo_grant, "create SECTION_MAP_WRITE-only section");
		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x4000,
					       PAGE_READONLY, &sec_ro_prot) == STATUS_SUCCESS &&
		      sec_ro_prot, "create PAGE_READONLY section");

		{
			uint64_t ea[11] = { PTR(&ev_h), 0x001F0003U, 0, 0, 0 };
			uint64_t pa[11] = { PTR(&dummy_port), 0, 0 };

			CHECK(ctx, svc_call(cfd, g_svc.create_event, ea) == STATUS_SUCCESS && ev_h,
			      "create Event handle for wrong-type check");
			CHECK(ctx, svc_call(cfd, g_svc.create_port, pa) == STATUS_SUCCESS &&
			      dummy_port, "create ALPC Port handle for wrong-type check");
		}

		guard_pair = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(ctx, guard_pair != MAP_FAILED, "allocate 2-page guard pair");
		if (guard_pair != MAP_FAILED) {
			CHECK(ctx, mprotect(guard_pair + 4096, 4096, PROT_NONE) == 0,
			      "protect second page PROT_NONE");
			noacc = guard_pair + 4096;
		} else {
			noacc = (uint8_t *)(uintptr_t)0x1000;
		}

		shared_base = count_shared_vmas();
		CHECK(ctx, shared_base >= 0, "baseline /proc/self/maps readable");

		/* 1. Malformed PORT_VIEW.Length */
		{
			const uint32_t bad_lens[3] = {
				0U,
				(uint32_t)(sizeof(struct lpc_port_view) - 8U),
				(uint32_t)(sizeof(struct lpc_port_view) + 8U),
			};
			size_t i;

			for (i = 0; i < 3; i++) {
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(&cv, 0, sizeof(cv));
				cv.length = bad_lens[i];
				cv.section_handle = sec_rw;
				cv.section_offset = 0;
				cv.view_size = 4096;
				cv.view_base = BASE_SENTINEL;
				cv.view_remote_base = REMOTE_SENTINEL;

				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    PTR(&cv), 0, 0, 0, 0);
				CHECK(ctx, st == STATUS_INVALID_PARAMETER &&
				      ph == HANDLE_SENTINEL &&
				      cv.view_base == BASE_SENTINEL &&
				      cv.view_remote_base == REMOTE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      "reject malformed PORT_VIEW.Length with no VMA leak");
				if (ph != HANDLE_SENTINEL)
					close_handle(cfd, ph);
			}
		}

		/* 2. Malformed REMOTE_PORT_VIEW.Length */
		{
			const uint32_t bad_rv_lens[3] = {
				0U,
				(uint32_t)(sizeof(struct lpc_remote_view) - 4U),
				(uint32_t)(sizeof(struct lpc_remote_view) + 8U),
			};
			size_t i;

			for (i = 0; i < 3; i++) {
				struct lpc_remote_view rv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(&rv, 0, sizeof(rv));
				rv.length = bad_rv_lens[i];
				rv.view_base = BASE_SENTINEL;

				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    0, PTR(&rv), 0, 0, 0);
				CHECK(ctx, st == STATUS_INVALID_PARAMETER &&
				      ph == HANDLE_SENTINEL &&
				      rv.view_base == BASE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      "reject malformed REMOTE_PORT_VIEW.Length");
				if (ph != HANDLE_SENTINEL)
					close_handle(cfd, ph);
			}
		}

		/* 3. Malformed PORT_VIEW sizes and offsets against 16 KiB section */
		{
			const struct {
				uint32_t off;
				uint64_t sz;
				const char *desc;
			} bad_ranges[] = {
				{ 0x0000U, 0x10000ULL, "ViewSize exceeds section size" },
				{ 0x3000U, 0x2000ULL,  "SectionOffset + ViewSize exceeds section size" },
				{ 0x4000U, 0x1000ULL,  "SectionOffset at/past section end" },
				{ 0x1000U, UINT64_MAX - 0x100ULL, "ViewSize overflows offset+size / PAGE_ALIGN" },
			};
			size_t i;

			for (i = 0; i < sizeof(bad_ranges) / sizeof(bad_ranges[0]); i++) {
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(&cv, 0, sizeof(cv));
				cv.length = sizeof(cv);
				cv.section_handle = sec_rw;
				cv.section_offset = bad_ranges[i].off;
				cv.view_size = bad_ranges[i].sz;
				cv.view_base = BASE_SENTINEL;
				cv.view_remote_base = REMOTE_SENTINEL;

				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    PTR(&cv), 0, 0, 0, 0);
				CHECK(ctx, is_size_err(st) &&
				      ph == HANDLE_SENTINEL &&
				      cv.view_base == BASE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      bad_ranges[i].desc);
				if (ph != HANDLE_SENTINEL)
					close_handle(cfd, ph);
			}
		}

		/* 4. Excessive ConnectionInformationLength */
		{
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t dummy[16] = { 0 };
			uint32_t huge_len = 0x10000U;
			int32_t st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    0, 0, 0, PTR(dummy), PTR(&huge_len));
			CHECK(ctx, st == STATUS_INVALID_PARAMETER && ph == HANDLE_SENTINEL,
			      "reject excessive ConnectionInformationLength");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 5. Invalid, closed, kernel-tagged, and wrong-type section handles */
		{
			struct lpc_port_view cv;
			uint64_t ph;
			int32_t st;

			/* NULL SectionHandle inside non-NULL PORT_VIEW */
			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = 0;
			cv.view_size = 4096;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, (st == STATUS_INVALID_HANDLE || st == STATUS_INVALID_PARAMETER) &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject NULL SectionHandle in PORT_VIEW");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);

			/* Bogus SectionHandle */
			cv.section_handle = 0x123456ULL;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_INVALID_HANDLE &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject bogus SectionHandle in PORT_VIEW");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);

			/* Closed SectionHandle */
			CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 4096, PAGE_READWRITE, &sec_closed) == STATUS_SUCCESS &&
			      close_handle(cfd, sec_closed) == STATUS_SUCCESS, "one more section, closed at once");
			cv.section_handle = sec_closed;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_INVALID_HANDLE &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject closed SectionHandle in PORT_VIEW");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);

			/* Kernel-handle bit set from user mode */
			cv.section_handle = 0x8000000000000004ULL;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_INVALID_HANDLE &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject kernel-tagged SectionHandle from user mode");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);

			/* Wrong object type: Event handle */
			cv.section_handle = ev_h;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_OBJECT_TYPE_MISMATCH &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject Event handle passed as PORT_VIEW SectionHandle");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);

			/* Wrong object type: ALPC Port handle */
			cv.section_handle = dummy_port;
			ph = HANDLE_SENTINEL;
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_OBJECT_TYPE_MISMATCH &&
			      ph == HANDLE_SENTINEL && count_shared_vmas() == shared_base,
			      "reject ALPC Port handle passed as PORT_VIEW SectionHandle");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 6. Insufficient-grant and read-only sections */
		{
			const struct {
				uint64_t h;
				int allow_prot_err;
				const char *desc;
			} bad_grants[] = {
				{ sec_query,    0, "reject SECTION_QUERY-only section" },
				{ sec_ro_grant, 0, "reject SECTION_MAP_READ-only section (missing write)" },
				{ sec_wo_grant, 0, "reject SECTION_MAP_WRITE-only section (missing read)" },
				{ sec_ro_prot,  1, "reject PAGE_READONLY section for writable PORT_VIEW" },
			};
			size_t i;

			for (i = 0; i < sizeof(bad_grants) / sizeof(bad_grants[0]); i++) {
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;
				int ok;

				memset(&cv, 0, sizeof(cv));
				cv.length = sizeof(cv);
				cv.section_handle = bad_grants[i].h;
				cv.section_offset = 0;
				cv.view_size = 4096;

				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    PTR(&cv), 0, 0, 0, 0);
				ok = (st == STATUS_ACCESS_DENIED) ||
				     (bad_grants[i].allow_prot_err &&
				      st == STATUS_SECTION_PROTECTION);
				CHECK(ctx, ok && ph == HANDLE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      bad_grants[i].desc);
				if (ph != HANDLE_SENTINEL)
					close_handle(cfd, ph);
			}
		}

		/* 7. Unreadable input pointers and guard-page straddling */
		{
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t dummy[16] = { 0 };
			uint32_t clen = 16;
			int32_t st;

			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(noacc), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION && ph == HANDLE_SENTINEL,
			      "unreadable ClientView returns STATUS_ACCESS_VIOLATION");

			if (guard_pair != MAP_FAILED) {
				struct lpc_port_view partial;
				uint8_t *straddle = guard_pair + 4096 - 32;

				memset(&partial, 0, sizeof(partial));
				partial.length = sizeof(partial);
				partial.section_handle = sec_rw;
				partial.view_size = 4096;
				memcpy(straddle, &partial, 32);
				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
						    PTR(straddle), 0, 0, 0, 0);
				CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
				      ph == HANDLE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      "page-straddling truncated ClientView returns STATUS_ACCESS_VIOLATION");
			}

			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(noacc),
					    0, 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION && ph == HANDLE_SENTINEL,
			      "unreadable SecurityQos returns STATUS_ACCESS_VIOLATION");

			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    0, 0, 0, PTR(dummy), PTR(noacc));
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION && ph == HANDLE_SENTINEL,
			      "unreadable ConnectionInformationLength returns STATUS_ACCESS_VIOLATION");

			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    0, 0, 0, PTR(noacc), PTR(&clen));
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION && ph == HANDLE_SENTINEL,
			      "unreadable ConnectionInformation returns STATUS_ACCESS_VIOLATION");

			/* Nonexistent private port */
			{
				char missing[128];
				uint16_t wmiss[128];
				struct ustr umiss;

				snprintf(missing, sizeof(missing),
					 "\\RPC Control\\gb_lpc_views_missing_%d", (int)getpid());
				make_ustr(&umiss, wmiss, sizeof(wmiss) / sizeof(wmiss[0]), missing);
				st = legacy_connect(cfd, secure, PTR(&ph), PTR(&umiss), PTR(&qos),
						    0, 0, 0, 0, 0);
				CHECK(ctx, st == STATUS_OBJECT_NAME_NOT_FOUND &&
				      ph == HANDLE_SENTINEL,
				      "connect to nonexistent port returns STATUS_OBJECT_NAME_NOT_FOUND");
			}
		}

		if (guard_pair != MAP_FAILED)
			munmap(guard_pair, 8192);
		close_handle(cfd, dummy_port);
		close_handle(cfd, ev_h);
		close_handle(cfd, sec_ro_prot);
		close_handle(cfd, sec_wo_grant);
		close_handle(cfd, sec_ro_grant);
		close_handle(cfd, sec_query);
		close_handle(cfd, sec_rw);
		close(cfd);

child_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(pfd[1], &cc, sizeof(cc));
		close(pfd[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(pfd[1]);
	CHECK(ctx, cpid > 0, "fork negative-test client");
	if (cpid > 0)
		finish_child_and_collect(ctx, cpid, pfd[0]);
	else
		close(pfd[0]);

	atomic_store(&gctx.stop, 1);
	disconnect_port(g_fd, listen_h);
	pthread_join(thr, NULL);
	CHECK(ctx, atomic_load(&gctx.unexpected_connects) == 0,
	      "zero invalid connect requests reached the server inbox");
	close_handle(g_fd, listen_h);
}

/*
 * Test 2 (Regression): Server refuses legacy connect carrying a valid
 * PORT_VIEW (Accept == 0). Client must receive STATUS_PORT_CONNECTION_REFUSED,
 * leave output buffers untouched, and leak zero mapped VMAs.
 */
static void test_refused_connect(int secure)
{
	const char *ctx = secure ? "refuse_secure" : "refuse_legacy";
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	uint64_t listen_h = 0;
	int pfd[2];
	pid_t cpid;
	int srv_shared_before;

	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_refuse_%d_%d",
		 (int)getpid(), secure);
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	CHECK(ctx, create_test_port(g_fd, pname, &listen_h) == STATUS_SUCCESS && listen_h != 0,
	      "create private refuse-test port");
	if (!listen_h)
		return;

	if (pipe(pfd) != 0) {
		CHECK(ctx, 0, "create child report pipe");
		close_handle(g_fd, listen_h);
		return;
	}

	srv_shared_before = count_shared_vmas();
	fflush(stdout);
	fflush(stderr);
	cpid = fork();
	if (cpid == 0) {
		int cfd;
		uint64_t sec_h = 0, tmp_base = 0, tmp_sz = 0x20000;
		uint64_t ph = HANDLE_SENTINEL;
		uint32_t max_msg = MAXMSG_SENTINEL;
		char cinfo[32];
		uint32_t clen = 14;
		struct sec_qos qos;
		struct lpc_port_view cv;
		int shared_before, shared_after;
		int32_t st;
		struct child_counts cc;

		alarm(10);
		close(pfd[0]);
		g_pass = 0;
		g_fail = 0;

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, cfd >= 0, "child open /dev/glassbone");
		if (cfd < 0)
			goto refuse_child_done;

		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x20000,
					       PAGE_READWRITE, &sec_h) == STATUS_SUCCESS && sec_h,
		      "create 128 KiB RW section for refused connect");
		CHECK(ctx, map_section_rw(cfd, sec_h, &tmp_base, &tmp_sz) == STATUS_SUCCESS &&
		      tmp_base, "map section to pre-populate bytes");
		if (tmp_base) {
			memcpy((void *)(uintptr_t)(tmp_base + 0x10000), "REFUSE-VIEW-DATA", 17);
			CHECK(ctx, unmap_section_view(cfd, tmp_base) == STATUS_SUCCESS,
			      "unmap setup view");
		}

		memset(&qos, 0, sizeof(qos));
		qos.length = sizeof(qos);
		qos.impersonation_level = 2;

		memset(&cv, 0, sizeof(cv));
		cv.length = sizeof(cv);
		cv.section_handle = sec_h;
		cv.section_offset = 0x10000U;
		cv.view_size = 0x2000ULL;
		cv.view_base = BASE_SENTINEL;
		cv.view_remote_base = REMOTE_SENTINEL;

		memset(cinfo, 0xCC, sizeof(cinfo));
		memcpy(cinfo, "PLEASE-REFUSE", 14);

		shared_before = count_shared_vmas();
		st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
				    PTR(&cv), 0, PTR(&max_msg), PTR(cinfo), PTR(&clen));
		shared_after = count_shared_vmas();

		CHECK(ctx, st == STATUS_PORT_CONNECTION_REFUSED,
		      "refused connect returns STATUS_PORT_CONNECTION_REFUSED");
		CHECK(ctx, ph == HANDLE_SENTINEL && max_msg == MAXMSG_SENTINEL &&
		      cv.view_base == BASE_SENTINEL && cv.view_remote_base == REMOTE_SENTINEL,
		      "refused connect leaves PortHandle, MaxMessageLength and view bases untouched");
		CHECK(ctx, shared_before >= 0 && shared_after == shared_before,
		      "refused connect leaks zero MAP_SHARED VMAs in client");

		if (ph != HANDLE_SENTINEL)
			close_handle(cfd, ph);
		close_handle(cfd, sec_h);
		close(cfd);

refuse_child_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(pfd[1], &cc, sizeof(cc));
		close(pfd[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(pfd[1]);
	CHECK(ctx, cpid > 0, "fork refused-connect client");
	if (cpid > 0) {
		uint8_t rbuf[256];
		uint8_t rattr[8 + sizeof(struct alpc_view_attr)];
		uint64_t rlen = sizeof(rbuf);
		int64_t to = -30000000LL; /* 3 s */
		uint64_t swa[11];
		int32_t st;

		memset(rbuf, 0, sizeof(rbuf));
		memset(rattr, 0, sizeof(rattr));
		((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW;

		memset(swa, 0, sizeof(swa));
		swa[0] = listen_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[6] = PTR(rattr);
		swa[7] = PTR(&to);
		st = svc_call(g_fd, g_svc.send_wait_recv, swa);
		CHECK(ctx, st == STATUS_SUCCESS, "server received connection request to refuse");
		if (st == STATUS_SUCCESS) {
			struct port_message *rm = (struct port_message *)rbuf;
			struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
			struct alpc_view_attr *rv = (struct alpc_view_attr *)(rattr + 8);
			uint64_t aa[11];

			CHECK(ctx, (rm->type & LPC_TYPE_MASK) == LPC_CONNECTION_REQUEST &&
			      rm->data_length == 14 &&
			      memcmp(rbuf + sizeof(*rm), "PLEASE-REFUSE", 14) == 0,
			      "server received expected refused-connect request payload");

			memset(aa, 0, sizeof(aa));
			aa[1] = listen_h;
			aa[6] = PTR(rbuf);
			aa[8] = 0; /* Accept = FALSE */
			CHECK(ctx, svc_call(g_fd, g_svc.accept_connect, aa) == STATUS_SUCCESS,
			      "NtAlpcAcceptConnectPort(Accept=0) succeeds");

			if ((rh->valid & ALPC_ATTR_VIEW) && rv->view_base)
				delete_alpc_view(g_fd, listen_h, rv->view_base);
		} else {
			disconnect_port(g_fd, listen_h);
		}
		CHECK(ctx, srv_shared_before >= 0 && count_shared_vmas() == srv_shared_before,
		      "server has zero leftover MAP_SHARED VMAs after refuse");
		finish_child_and_collect(ctx, cpid, pfd[0]);
	} else {
		close(pfd[0]);
	}

	close_handle(g_fd, listen_h);
}

/*
 * Test 3 (Positive): Full bidirectional byte exchange over legacy PORT_VIEW
 * (and REMOTE_PORT_VIEW on NtSecureConnectPort) with non-zero aligned section
 * offset, exact ViewBase + ViewRemoteBase verification, server short-buffer
 * retry on receive, post-connect follow-up round trip, and view cleanup.
 */
static void test_positive_bidirectional(int secure)
{
	const char *ctx = secure ? "pos_secure" : "pos_legacy";
	const uint64_t sec_total = secure ? 0x30000ULL : 0x20000ULL;
	const uint32_t sec_off = secure ? 0x20000U : 0x10000U;
	const uint64_t view_sz = 0x2000ULL; /* 2 pages */
	const uint32_t sec_grant = secure ? SECTION_ALL_ACCESS :
				   (SECTION_MAP_READ | SECTION_MAP_WRITE);
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	uint64_t listen_h = 0;
	int pfd[2];
	pid_t cpid;
	int srv_shared_before;

	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_pos_%d_%d",
		 (int)getpid(), secure);
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	CHECK(ctx, create_test_port(g_fd, pname, &listen_h) == STATUS_SUCCESS && listen_h != 0,
	      "create private positive-test port");
	if (!listen_h)
		return;

	if (pipe(pfd) != 0) {
		CHECK(ctx, 0, "create child report pipe");
		close_handle(g_fd, listen_h);
		return;
	}

	srv_shared_before = count_shared_vmas();
	fflush(stdout);
	fflush(stderr);
	cpid = fork();
	if (cpid == 0) {
		int cfd;
		uint64_t sec_h = 0, setup_base = 0, setup_sz = sec_total;
		uint64_t cli_port = HANDLE_SENTINEL;
		uint32_t max_msg = 0;
		uint8_t cinfo[64];
		uint32_t clen = 32;
		struct sec_qos qos;
		struct lpc_port_view cv;
		struct lpc_remote_view sv;
		int32_t st;
		struct child_counts cc;

		alarm(10);
		close(pfd[0]);
		g_pass = 0;
		g_fail = 0;

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, cfd >= 0, "child open /dev/glassbone");
		if (cfd < 0)
			goto pos_child_done;

		CHECK(ctx, create_anon_section(cfd, sec_grant, sec_total,
					       PAGE_READWRITE, &sec_h) == STATUS_SUCCESS && sec_h,
		      "create RW section (exact min grant for NtConnectPort, full for Secure)");
		CHECK(ctx, map_section_rw(cfd, sec_h, &setup_base, &setup_sz) == STATUS_SUCCESS &&
		      setup_base && setup_sz == sec_total,
		      "map section to seed page-0 sentinel and aligned-offset payload");
		if (setup_base) {
			memcpy((void *)(uintptr_t)setup_base, "POISON-PAGE0-WRONG-OFF", 23);
			memcpy((void *)(uintptr_t)(setup_base + sec_off),
			       "CLI->SRV-PAGE0-INIT", 20);
			memcpy((void *)(uintptr_t)(setup_base + sec_off + 0x1040),
			       "CLI->SRV-PAGE1-INIT", 20);
			CHECK(ctx, unmap_section_view(cfd, setup_base) == STATUS_SUCCESS,
			      "unmap setup view before connect");
		}

		memset(&qos, 0, sizeof(qos));
		qos.length = sizeof(qos);
		qos.impersonation_level = 2;

		memset(&cv, 0, sizeof(cv));
		cv.length = sizeof(cv);
		cv.section_handle = sec_h;
		cv.section_offset = sec_off;
		cv.view_size = view_sz;

		memset(&sv, 0, sizeof(sv));
		sv.length = sizeof(sv);

		memset(cinfo, 0, sizeof(cinfo));
		memcpy(cinfo, "HELLO-LEGACY-LPC", 17);

		st = legacy_connect(cfd, secure, PTR(&cli_port), PTR(&u_name), PTR(&qos),
				    PTR(&cv), secure ? PTR(&sv) : 0, PTR(&max_msg),
				    PTR(cinfo), PTR(&clen));
		CHECK(ctx, st == STATUS_SUCCESS && cli_port != 0 && cli_port != HANDLE_SENTINEL,
		      "legacy connect with PORT_VIEW succeeds");
		if (st != STATUS_SUCCESS || !cli_port || cli_port == HANDLE_SENTINEL) {
			close_handle(cfd, sec_h);
			close(cfd);
			goto pos_child_done;
		}

		CHECK(ctx, max_msg == PORT_MAX_MSG_LEN, "MaxMessageLength matches server port");
		CHECK(ctx, clen == 16 && memcmp(cinfo + 8, "ACK-LPC", 8) == 0,
		      "ConnectionInformation carries server connect reply");

		{
			uint64_t srv_reported_base = 0;

			memcpy(&srv_reported_base, cinfo, sizeof(srv_reported_base));
			CHECK(ctx, cv.view_base != 0 && (cv.view_base & 0xFFFULL) == 0,
			      "PORT_VIEW.ViewBase is non-zero and page-aligned");
			CHECK(ctx, cv.view_remote_base != 0 &&
			      (cv.view_remote_base & 0xFFFULL) == 0,
			      "PORT_VIEW.ViewRemoteBase is non-zero and page-aligned");
			CHECK(ctx, cv.view_remote_base == srv_reported_base,
			      "PORT_VIEW.ViewRemoteBase matches server ALPC_DATA_VIEW_ATTR.ViewBase");
			CHECK(ctx, cv.view_size == view_sz && cv.section_offset == sec_off,
			      "PORT_VIEW preserves ViewSize and aligned SectionOffset");
		}

		/* Closing the section handle now must not break live mapped views. */
		CHECK(ctx, close_handle(cfd, sec_h) == STATUS_SUCCESS,
		      "close client section handle while view is live");
		sec_h = 0;

		if (cv.view_base) {
			const uint8_t *v = (const uint8_t *)(uintptr_t)cv.view_base;
			uint8_t *vw = (uint8_t *)(uintptr_t)cv.view_base;

			CHECK(ctx, memcmp(v, "CLI->SRV-PAGE0-INIT", 20) == 0,
			      "ViewBase points to SectionOffset (not page 0)");
			CHECK(ctx, memcmp(v + 0x100, "SRV->CLI-PAGE0-ACCEPT", 22) == 0 &&
			      memcmp(v + 0x1140, "SRV->CLI-PAGE1-ACCEPT", 22) == 0,
			      "client reads server bytes written across both view pages");

			if (secure) {
				CHECK(ctx, sv.length == sizeof(sv) && sv.view_base != 0 &&
				      (sv.view_base & 0xFFFULL) == 0 && sv.view_size == 8192,
				      "REMOTE_PORT_VIEW returns aligned server view");
				if (sv.view_base) {
					uint8_t *svw = (uint8_t *)(uintptr_t)sv.view_base;

					CHECK(ctx, memcmp(svw, "SRV-VIEW-HELLO-P0", 18) == 0 &&
					      memcmp(svw + 0x1080, "SRV-VIEW-HELLO-P1", 18) == 0,
					      "client reads server REMOTE_PORT_VIEW pages");
					memcpy(svw + 0x200, "CLI->SRV-REMOTE-DATA", 21);
				}
			}

			/* Round 2: client writes new bytes into PORT_VIEW and sync-requests server */
			memcpy(vw + 0x200, "CLI->SRV-R2-PAGE0", 18);
			memcpy(vw + 0x1200, "CLI->SRV-R2-PAGE1", 18);

			{
				uint8_t sbuf[128], rbuf[128];
				struct port_message *sm = (struct port_message *)sbuf;
				struct port_message *rm = (struct port_message *)rbuf;
				uint64_t rwa[11];

				memset(sbuf, 0, sizeof(sbuf));
				memset(rbuf, 0, sizeof(rbuf));
				sm->data_length = 6;
				sm->total_length = (uint16_t)(sizeof(*sm) + 6);
				sm->type = 1; /* LPC_REQUEST */
				memcpy(sbuf + sizeof(*sm), "R2REQ", 6);

				memset(rwa, 0, sizeof(rwa));
				rwa[0] = cli_port;
				rwa[1] = PTR(sbuf);
				rwa[2] = PTR(rbuf);
				st = svc_call(cfd, g_svc.req_wait_reply, rwa);
				CHECK(ctx, st == STATUS_SUCCESS && rm->data_length == 6 &&
				      memcmp(rbuf + sizeof(*rm), "R2ACK", 6) == 0,
				      "NtRequestWaitReplyPort follow-up round trip succeeds");
				CHECK(ctx, memcmp(v + 0x300, "SRV->CLI-R2-PAGE0", 18) == 0 &&
				      memcmp(v + 0x1300, "SRV->CLI-R2-PAGE1", 18) == 0,
				      "client observes round-2 bidirectional server writes");
			}
		}

		/* Cleanup: close client port; verify view unmaps (on close or NtUnmapViewOfSection) */
		CHECK(ctx, close_handle(cfd, cli_port) == STATUS_SUCCESS,
		      "close client communication port");
		if (cv.view_base) {
			if (vma_contains(cv.view_base) == 1)
				(void)unmap_section_view(cfd, cv.view_base);
			if (vma_contains(cv.view_base) == 1)
				delete_alpc_view(cfd, 0, cv.view_base);
			CHECK(ctx, vma_contains(cv.view_base) == 0,
			      "client PORT_VIEW VMA cleaned up after port close / unmap");
		}
		if (secure && sv.view_base) {
			if (vma_contains(sv.view_base) == 1)
				(void)unmap_section_view(cfd, sv.view_base);
			if (vma_contains(sv.view_base) == 1)
				delete_alpc_view(cfd, 0, sv.view_base);
			CHECK(ctx, vma_contains(sv.view_base) == 0,
			      "client REMOTE_PORT_VIEW VMA cleaned up after port close / unmap");
		}
		close(cfd);

pos_child_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(pfd[1], &cc, sizeof(cc));
		close(pfd[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(pfd[1]);
	CHECK(ctx, cpid > 0, "fork positive-test client");
	if (cpid > 0) {
		uint8_t rbuf[256];
		uint8_t rattr[8 + sizeof(struct alpc_view_attr) + sizeof(struct alpc_ctx_attr)];
		uint64_t rlen;
		int64_t to = -30000000LL; /* 3 s */
		uint64_t swa[11];
		uint64_t srv_comm_h = 0;
		uint64_t srv_mapped_base = 0;
		uint64_t srv_psec = 0;
		struct alpc_view_attr srv_va;
		int32_t st;

		memset(&srv_va, 0, sizeof(srv_va));

		/* First probe with a short receive buffer -> STATUS_BUFFER_TOO_SMALL + needed size */
		memset(rbuf, 0, sizeof(rbuf));
		rlen = sizeof(struct port_message) + 4;
		memset(swa, 0, sizeof(swa));
		swa[0] = listen_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[7] = PTR(&to);
		st = svc_call(g_fd, g_svc.send_wait_recv, swa);
		CHECK(ctx, st == STATUS_BUFFER_TOO_SMALL &&
		      rlen == sizeof(struct port_message) + 32,
		      "short server receive buffer returns STATUS_BUFFER_TOO_SMALL with required size");

		/* Now receive the pending connection request with full buffer and ALPC_ATTR_VIEW */
		memset(rbuf, 0, sizeof(rbuf));
		memset(rattr, 0, sizeof(rattr));
		((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW | ALPC_ATTR_CONTEXT;
		rlen = sizeof(rbuf);
		swa[6] = PTR(rattr);
		st = svc_call(g_fd, g_svc.send_wait_recv, swa);
		CHECK(ctx, st == STATUS_SUCCESS,
		      "server retries and receives LPC_CONNECTION_REQUEST");

		if (st == STATUS_SUCCESS) {
			struct port_message *rm = (struct port_message *)rbuf;
			struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
			struct alpc_view_attr *rv = (struct alpc_view_attr *)(rattr + 8);
			uint8_t sattr[8 + sizeof(struct alpc_view_attr)];
			uint64_t aa[11];

			CHECK(ctx, (rm->type & LPC_TYPE_MASK) == LPC_CONNECTION_REQUEST &&
			      rm->unique_process == ((uint64_t)cpid << 2) &&
			      rm->data_length == 32 &&
			      memcmp(rbuf + sizeof(*rm), "HELLO-LEGACY-LPC", 17) == 0,
			      "server sees client PID and connect payload");
			CHECK(ctx, (rh->valid & ALPC_ATTR_VIEW) != 0 && rv->view_base != 0 &&
			      (rv->view_base & 0xFFFULL) == 0 && rv->view_size == view_sz,
			      "server received page-aligned ALPC_DATA_VIEW_ATTR of exact size");

			srv_mapped_base = rv->view_base;
			if (srv_mapped_base) {
				uint8_t *sv = (uint8_t *)(uintptr_t)srv_mapped_base;

				CHECK(ctx, memcmp(sv, "CLI->SRV-PAGE0-INIT", 20) == 0 &&
				      memcmp(sv + 0x1040, "CLI->SRV-PAGE1-INIT", 20) == 0,
				      "server reads client's offset-aligned bytes across both pages");
				memcpy(sv + 0x100, "SRV->CLI-PAGE0-ACCEPT", 22);
				memcpy(sv + 0x1140, "SRV->CLI-PAGE1-ACCEPT", 22);
			}

			memset(sattr, 0, sizeof(sattr));
			if (secure) {
				uint64_t actual = 0;
				uint64_t psa[11] = {
					listen_h, 0, 0, 8192, PTR(&srv_psec), PTR(&actual)
				};
				uint64_t vsa[11] = { listen_h, 0, PTR(&srv_va) };

				CHECK(ctx, svc_call(g_fd, g_svc.create_port_sec, psa) == STATUS_SUCCESS &&
				      srv_psec && actual == 8192,
				      "server creates ALPC port section for REMOTE_PORT_VIEW");
				srv_va.section_handle = srv_psec;
				srv_va.view_size = 8192;
				CHECK(ctx, svc_call(g_fd, g_svc.create_sec_view, vsa) == STATUS_SUCCESS &&
				      srv_va.view_base,
				      "server creates ALPC section view for REMOTE_PORT_VIEW");
				if (srv_va.view_base) {
					uint8_t *p = (uint8_t *)(uintptr_t)srv_va.view_base;
					struct alpc_attr_hdr *sh = (struct alpc_attr_hdr *)sattr;
					struct alpc_view_attr *sva =
						(struct alpc_view_attr *)(sattr + 8);

					memcpy(p, "SRV-VIEW-HELLO-P0", 18);
					memcpy(p + 0x1080, "SRV-VIEW-HELLO-P1", 18);
					sh->allocated = ALPC_ATTR_VIEW;
					sh->valid = ALPC_ATTR_VIEW;
					*sva = srv_va;
				}
			}

			/* Reply carries server's mapped view address (8 bytes) + "ACK-LPC\0" (8 bytes) */
			memcpy(rbuf + sizeof(*rm), &srv_mapped_base, sizeof(srv_mapped_base));
			memcpy(rbuf + sizeof(*rm) + 8, "ACK-LPC", 8);
			rm->data_length = 16;
			rm->total_length = (uint16_t)(sizeof(*rm) + 16);

			memset(aa, 0, sizeof(aa));
			aa[0] = PTR(&srv_comm_h);
			aa[1] = listen_h;
			aa[5] = PORT_CTX_MAGIC;
			aa[6] = PTR(rbuf);
			aa[7] = (secure && srv_va.view_base) ? PTR(sattr) : 0;
			aa[8] = 1; /* Accept = TRUE */
			CHECK(ctx, svc_call(g_fd, g_svc.accept_connect, aa) == STATUS_SUCCESS &&
			      srv_comm_h != 0,
			      "NtAlpcAcceptConnectPort accepts legacy PORT_VIEW connection");
		}

		/* Receive Round-2 follow-up request from client */
		if (srv_comm_h) {
			memset(rbuf, 0, sizeof(rbuf));
			memset(rattr, 0, sizeof(rattr));
			((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_CONTEXT;
			rlen = sizeof(rbuf);
			memset(swa, 0, sizeof(swa));
			swa[0] = listen_h;
			swa[4] = PTR(rbuf);
			swa[5] = PTR(&rlen);
			swa[6] = PTR(rattr);
			swa[7] = PTR(&to);
			st = svc_call(g_fd, g_svc.send_wait_recv, swa);
			CHECK(ctx, st == STATUS_SUCCESS,
			      "server received round-2 follow-up request");
			if (st == STATUS_SUCCESS) {
				struct port_message *rm = (struct port_message *)rbuf;
				struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
				struct alpc_ctx_attr *rc = (struct alpc_ctx_attr *)(rattr + 8);
				uint64_t repa[11];

				CHECK(ctx, rm->data_length == 6 &&
				      memcmp(rbuf + sizeof(*rm), "R2REQ", 6) == 0 &&
				      (rh->valid & ALPC_ATTR_CONTEXT) &&
				      rc->port_context == PORT_CTX_MAGIC,
				      "round-2 request carries R2REQ and PortContext");
				if (srv_mapped_base) {
					uint8_t *sv = (uint8_t *)(uintptr_t)srv_mapped_base;

					CHECK(ctx, memcmp(sv + 0x200, "CLI->SRV-R2-PAGE0", 18) == 0 &&
					      memcmp(sv + 0x1200, "CLI->SRV-R2-PAGE1", 18) == 0,
					      "server observes client round-2 writes in PORT_VIEW");
					memcpy(sv + 0x300, "SRV->CLI-R2-PAGE0", 18);
					memcpy(sv + 0x1300, "SRV->CLI-R2-PAGE1", 18);
				}
				if (secure && srv_va.view_base) {
					const uint8_t *p =
						(const uint8_t *)(uintptr_t)srv_va.view_base;
					CHECK(ctx, memcmp(p + 0x200, "CLI->SRV-REMOTE-DATA", 21) == 0,
					      "server observes client write in REMOTE_PORT_VIEW");
				}

				memcpy(rbuf + sizeof(*rm), "R2ACK", 6);
				rm->data_length = 6;
				rm->total_length = (uint16_t)(sizeof(*rm) + 6);
				memset(repa, 0, sizeof(repa));
				repa[0] = listen_h;
				repa[2] = PTR(rbuf);
				CHECK(ctx, svc_call(g_fd, g_svc.send_wait_recv, repa) == STATUS_SUCCESS,
				      "server sends R2ACK reply");
			}
		} else {
			disconnect_port(g_fd, listen_h);
		}

		finish_child_and_collect(ctx, cpid, pfd[0]);

		if (srv_mapped_base) {
			delete_alpc_view(g_fd, listen_h, srv_mapped_base);
			CHECK(ctx, vma_contains(srv_mapped_base) == 0,
			      "server NtAlpcDeleteSectionView unmaps received client view");
		}
		if (srv_va.view_base) {
			delete_alpc_view(g_fd, listen_h, srv_va.view_base);
			CHECK(ctx, vma_contains(srv_va.view_base) == 0,
			      "server NtAlpcDeleteSectionView unmaps server REMOTE_PORT_VIEW");
		}
		if (srv_psec)
			delete_alpc_section(g_fd, listen_h, srv_psec);
		close_handle(g_fd, srv_comm_h);
		CHECK(ctx, srv_shared_before >= 0 && count_shared_vmas() == srv_shared_before,
		      "server MAP_SHARED VMA count returns to baseline after cleanup");
	} else {
		close(pfd[0]);
	}

	close_handle(g_fd, listen_h);
}

/*
 * Background server thread for short-output and copyout-error tests.
 * Accepts incoming connections, optionally attaches a server ALPC view,
 * replies with a fixed 28-byte payload, and tracks all accepted handles and
 * received views for orderly cleanup once the client finishes.
 */
struct accept_loop_ctx {
	uint64_t listen_h;
	int attach_server_view;
	uint64_t srv_psec;
	struct alpc_view_attr srv_va;
	uint64_t comm_handles[32];
	size_t comm_count;
	_Atomic int stop;
};

#define LONG_REPLY_LEN 28U
static const char LONG_REPLY_STR[] = "0123456789ABCDEFGHIJKLMNOPQR";
_Static_assert(sizeof(LONG_REPLY_STR) - 1 == LONG_REPLY_LEN, "LONG_REPLY_STR length");

static void *accept_loop_thread(void *arg)
{
	struct accept_loop_ctx *c = (struct accept_loop_ctx *)arg;
	uint8_t rbuf[256];
	uint8_t rattr[8 + sizeof(struct alpc_view_attr)];
	uint8_t sattr[8 + sizeof(struct alpc_view_attr)];

	memset(sattr, 0, sizeof(sattr));
	if (c->attach_server_view && c->srv_va.view_base) {
		struct alpc_attr_hdr *sh = (struct alpc_attr_hdr *)sattr;
		struct alpc_view_attr *sva = (struct alpc_view_attr *)(sattr + 8);

		sh->allocated = ALPC_ATTR_VIEW;
		sh->valid = ALPC_ATTR_VIEW;
		*sva = c->srv_va;
	}

	while (!atomic_load(&c->stop)) {
		uint64_t rlen = sizeof(rbuf);
		int64_t to = -2000000LL; /* 200 ms */
		uint64_t swa[11];
		int32_t st;

		memset(rbuf, 0, sizeof(rbuf));
		memset(rattr, 0, sizeof(rattr));
		((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW;

		memset(swa, 0, sizeof(swa));
		swa[0] = c->listen_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[6] = PTR(rattr);
		swa[7] = PTR(&to);

		st = svc_call(g_fd, g_svc.send_wait_recv, swa);
		if (st == STATUS_TIMEOUT)
			continue;
		if (st != STATUS_SUCCESS)
			break;

		{
			struct port_message *rm = (struct port_message *)rbuf;
			struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
			struct alpc_view_attr *rv = (struct alpc_view_attr *)(rattr + 8);

			if ((rm->type & LPC_TYPE_MASK) == LPC_CONNECTION_REQUEST) {
				uint64_t comm_h = 0;
				uint64_t aa[11];

				memcpy(rbuf + sizeof(*rm), LONG_REPLY_STR, LONG_REPLY_LEN);
				rm->data_length = (uint16_t)LONG_REPLY_LEN;
				rm->total_length = (uint16_t)(sizeof(*rm) + LONG_REPLY_LEN);

				memset(aa, 0, sizeof(aa));
				aa[0] = PTR(&comm_h);
				aa[1] = c->listen_h;
				aa[6] = PTR(rbuf);
				aa[7] = (c->attach_server_view && c->srv_va.view_base) ?
					PTR(sattr) : 0;
				aa[8] = 1; /* Accept = TRUE */
				if (svc_call(g_fd, g_svc.accept_connect, aa) == STATUS_SUCCESS &&
				    comm_h) {
					if (c->comm_count < 32)
						c->comm_handles[c->comm_count++] = comm_h;
					else
						close_handle(g_fd, comm_h);
				}
			}
			if ((rh->valid & ALPC_ATTR_VIEW) && rv->view_base)
				delete_alpc_view(g_fd, c->listen_h, rv->view_base);
		}
	}
	return NULL;
}

static int all_bytes_eq(const uint8_t *buf, size_t len, uint8_t val)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i] != val)
			return 0;
	}
	return 1;
}

/*
 * Test 4: Short ConnectionInformation output buffers (no tail overrun) and
 * copyout access violations (PROT_READ pages & PROT_NONE guard-page straddle)
 * across every output argument, asserting zero leaked client VMAs.
 */
static void test_short_output_and_copyout_errors(int secure)
{
	const char *ctx = secure ? "fault_secure" : "fault_legacy";
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	struct accept_loop_ctx actx;
	pthread_t thr;
	int pfd[2];
	pid_t cpid;
	size_t i;
	int srv_shared_before;

	memset(&actx, 0, sizeof(actx));
	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_fault_%d_%d",
		 (int)getpid(), secure);
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	CHECK(ctx, create_test_port(g_fd, pname, &actx.listen_h) == STATUS_SUCCESS &&
	      actx.listen_h != 0, "create private copyout/short-output test port");
	if (!actx.listen_h)
		return;

	srv_shared_before = count_shared_vmas();
	actx.attach_server_view = 1;
	{
		uint64_t actual = 0;
		uint64_t psa[11] = {
			actx.listen_h, 0, 0, 4096, PTR(&actx.srv_psec), PTR(&actual)
		};
		uint64_t vsa[11] = { actx.listen_h, 0, PTR(&actx.srv_va) };

		CHECK(ctx, svc_call(g_fd, g_svc.create_port_sec, psa) == STATUS_SUCCESS &&
		      actx.srv_psec, "server creates port section for copyout ServerView test");
		actx.srv_va.section_handle = actx.srv_psec;
		actx.srv_va.view_size = 4096;
		CHECK(ctx, svc_call(g_fd, g_svc.create_sec_view, vsa) == STATUS_SUCCESS &&
		      actx.srv_va.view_base, "server creates view for copyout ServerView test");
	}

	atomic_init(&actx.stop, 0);
	CHECK(ctx, pthread_create(&thr, NULL, accept_loop_thread, &actx) == 0,
	      "start accept-loop thread");

	if (pipe(pfd) != 0) {
		CHECK(ctx, 0, "create child report pipe");
		atomic_store(&actx.stop, 1);
		disconnect_port(g_fd, actx.listen_h);
		pthread_join(thr, NULL);
		delete_alpc_view(g_fd, actx.listen_h, actx.srv_va.view_base);
		delete_alpc_section(g_fd, actx.listen_h, actx.srv_psec);
		close_handle(g_fd, actx.listen_h);
		return;
	}

	fflush(stdout);
	fflush(stderr);
	cpid = fork();
	if (cpid == 0) {
		int cfd;
		uint64_t sec_h = 0;
		uint8_t *ro_page;
		uint8_t *guard_pair;
		struct sec_qos qos;
		int shared_before;
		struct child_counts cc;

		alarm(10);
		close(pfd[0]);
		g_pass = 0;
		g_fail = 0;

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, cfd >= 0, "child open /dev/glassbone");
		if (cfd < 0)
			goto fault_child_done;

		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x4000,
					       PAGE_READWRITE, &sec_h) == STATUS_SUCCESS && sec_h,
		      "create 16 KiB RW section for short-output / copyout tests");

		memset(&qos, 0, sizeof(qos));
		qos.length = sizeof(qos);
		qos.impersonation_level = 2;

		ro_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		guard_pair = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(ctx, ro_page != MAP_FAILED && guard_pair != MAP_FAILED,
		      "allocate test pages for copyout fault checks");
		if (guard_pair != MAP_FAILED)
			CHECK(ctx, mprotect(guard_pair + 4096, 4096, PROT_NONE) == 0,
			      "protect guard page PROT_NONE");

		/* 1. Short ConnectionInformation output (8-byte cap vs 28-byte server reply) */
		{
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t cinfo[64];
			uint32_t clen = 8;
			int32_t st;

			memset(cinfo, 0xAA, sizeof(cinfo));
			memcpy(cinfo, "SHORTIN!", 8);
			shared_before = count_shared_vmas();

			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    0, 0, 0, PTR(cinfo), PTR(&clen));
			CHECK(ctx, all_bytes_eq(cinfo + 8, sizeof(cinfo) - 8, 0xAA),
			      "short ConnectionInformation never overruns past caller length");
			if (st == STATUS_SUCCESS || st == STATUS_BUFFER_OVERFLOW) {
				CHECK(ctx, memcmp(cinfo, LONG_REPLY_STR, 8) == 0 &&
				      (clen == 8U || clen == LONG_REPLY_LEN) &&
				      ph != 0 && ph != HANDLE_SENTINEL,
				      "short ConnectionInformation copies bounded prefix and reports length");
				close_handle(cfd, ph);
			} else {
				CHECK(ctx, st == STATUS_BUFFER_TOO_SMALL &&
				      clen == LONG_REPLY_LEN &&
				      ph == HANDLE_SENTINEL &&
				      count_shared_vmas() == shared_before,
				      "rejected short ConnectionInformation returns required length cleanly");
			}
		}

		/* 2. Zero-length ConnectionInformation output (0-byte cap vs 28-byte reply) */
		{
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t cinfo[64];
			uint32_t clen = 0;
			int32_t st;

			memset(cinfo, 0xBB, sizeof(cinfo));
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    0, 0, 0, PTR(cinfo), PTR(&clen));
			CHECK(ctx, all_bytes_eq(cinfo, sizeof(cinfo), 0xBB),
			      "zero-length ConnectionInformation writes zero bytes to buffer");
			CHECK(ctx, (st == STATUS_SUCCESS || st == STATUS_BUFFER_OVERFLOW ||
				    st == STATUS_BUFFER_TOO_SMALL) &&
			      (clen == 0U || clen == LONG_REPLY_LEN),
			      "zero-length ConnectionInformation returns valid status and length");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		if (ro_page == MAP_FAILED || guard_pair == MAP_FAILED)
			goto fault_cleanup;

		/* 3. Read-only ClientView copyout fault (must not leak mapped client view) */
		{
			struct lpc_port_view *ro_cv = (struct lpc_port_view *)ro_page;
			uint64_t ph = HANDLE_SENTINEL;
			int32_t st;

			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ | PROT_WRITE) == 0,
			      "make ro_page RW for ClientView setup");
			memset(ro_cv, 0, sizeof(*ro_cv));
			ro_cv->length = sizeof(*ro_cv);
			ro_cv->section_handle = sec_h;
			ro_cv->section_offset = 0;
			ro_cv->view_size = 4096;
			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ) == 0,
			      "make ClientView page PROT_READ");

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(ro_cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL &&
			      count_shared_vmas() == shared_before,
			      "read-only ClientView returns STATUS_ACCESS_VIOLATION with zero VMA leak");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 4. Read-only PortHandle copyout fault with valid PORT_VIEW */
		{
			struct lpc_port_view cv;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(ro_page), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      count_shared_vmas() == shared_before,
			      "read-only PortHandle returns STATUS_ACCESS_VIOLATION with zero VMA leak");
		}

		/* 5. Read-only MaxMessageLength copyout fault with valid PORT_VIEW */
		{
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, PTR(ro_page), 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL &&
			      count_shared_vmas() == shared_before,
			      "read-only MaxMessageLength returns STATUS_ACCESS_VIOLATION with zero VMA leak");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 6. Read-only ConnectionInformation copyout fault with valid PORT_VIEW */
		{
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			uint32_t clen = 16;
			int32_t st;

			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ | PROT_WRITE) == 0,
			      "make ro_page RW for ConnectionInformation setup");
			memcpy(ro_page, "READONLY-CINFO!!", 16);
			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ) == 0,
			      "make ConnectionInformation page PROT_READ");

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, PTR(ro_page), PTR(&clen));
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL &&
			      count_shared_vmas() == shared_before,
			      "read-only ConnectionInformation returns STATUS_ACCESS_VIOLATION with zero VMA leak");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 7. Read-only ConnectionInformationLength copyout fault with valid PORT_VIEW */
		{
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t cinfo[32];
			uint32_t *ro_len = (uint32_t *)ro_page;
			int32_t st;

			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ | PROT_WRITE) == 0,
			      "make ro_page RW for ConnectionInformationLength setup");
			*ro_len = 16;
			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ) == 0,
			      "make ConnectionInformationLength page PROT_READ");

			memset(cinfo, 0, sizeof(cinfo));
			memcpy(cinfo, "WRITABLE-CINFO!!", 16);

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, PTR(cinfo), PTR(ro_len));
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL &&
			      count_shared_vmas() == shared_before,
			      "read-only ConnectionInformationLength returns STATUS_ACCESS_VIOLATION with zero VMA leak");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 8. Read-only ServerView (REMOTE_PORT_VIEW) copyout fault -> neither view leaks */
		{
			struct lpc_port_view cv;
			struct lpc_remote_view *ro_rv = (struct lpc_remote_view *)ro_page;
			uint64_t ph = HANDLE_SENTINEL;
			int32_t st;

			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ | PROT_WRITE) == 0,
			      "make ro_page RW for ServerView setup");
			memset(ro_rv, 0, sizeof(*ro_rv));
			ro_rv->length = sizeof(*ro_rv);
			CHECK(ctx, mprotect(ro_page, 4096, PROT_READ) == 0,
			      "make ServerView page PROT_READ");

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(&ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), PTR(ro_rv), 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      ph == HANDLE_SENTINEL &&
			      count_shared_vmas() == shared_before,
			      "read-only ServerView returns STATUS_ACCESS_VIOLATION with zero client/server VMA leak");
			if (ph != HANDLE_SENTINEL)
				close_handle(cfd, ph);
		}

		/* 9. Page-boundary truncated PortHandle (only 4 of 8 bytes writable before PROT_NONE) */
		{
			struct lpc_port_view cv;
			uint8_t *short_ph = guard_pair + 4096 - 4;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_h;
			cv.view_size = 4096;

			shared_before = count_shared_vmas();
			st = legacy_connect(cfd, secure, PTR(short_ph), PTR(&u_name), PTR(&qos),
					    PTR(&cv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      count_shared_vmas() == shared_before,
			      "guard-straddling short PortHandle returns STATUS_ACCESS_VIOLATION with zero VMA leak");
		}

fault_cleanup:
		if (ro_page != MAP_FAILED)
			munmap(ro_page, 4096);
		if (guard_pair != MAP_FAILED)
			munmap(guard_pair, 8192);
		close_handle(cfd, sec_h);
		close(cfd);

fault_child_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(pfd[1], &cc, sizeof(cc));
		close(pfd[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(pfd[1]);
	CHECK(ctx, cpid > 0, "fork copyout/short-output client");
	if (cpid > 0)
		finish_child_and_collect(ctx, cpid, pfd[0]);
	else
		close(pfd[0]);

	atomic_store(&actx.stop, 1);
	disconnect_port(g_fd, actx.listen_h);
	pthread_join(thr, NULL);

	for (i = 0; i < actx.comm_count; i++)
		close_handle(g_fd, actx.comm_handles[i]);
	delete_alpc_view(g_fd, actx.listen_h, actx.srv_va.view_base);
	delete_alpc_section(g_fd, actx.listen_h, actx.srv_psec);
	close_handle(g_fd, actx.listen_h);
	CHECK(ctx, srv_shared_before >= 0 && count_shared_vmas() == srv_shared_before,
	      "server MAP_SHARED VMA count returns to baseline after copyout tests");
}

/* ---- RO-84: NtSecureConnectPort RequiredServerSid regression suite ---- */

static int32_t create_test_token_with_sid(int fd, uint32_t token_type, const uint8_t *user_sid,
					  uint64_t *out_tok)
{
	static const uint8_t sid_group[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
	struct {
		uint64_t sid;
		uint32_t attrs;
		uint32_t pad;
	} user;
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
	} privs;
	uint64_t auth_id = 0x7788ULL;
	int64_t expires = INT64_MAX;
	uint64_t owner = PTR(user_sid);
	uint64_t pgroup = PTR(sid_group);
	uint8_t source[16];
	uint64_t a[13];

	*out_tok = 0;
	memset(&user, 0, sizeof(user));
	user.sid = PTR(user_sid);
	memset(&groups, 0, sizeof(groups));
	groups.count = 1;
	groups.g[0].sid = PTR(sid_group);
	groups.g[0].attrs = 7U;
	privs.count = 1;
	privs.luid = 23ULL; /* SeChangeNotifyPrivilege */
	privs.attrs = 3U;
	memset(source, 0, sizeof(source));
	memcpy(source, "GBSIDTST", 8);

	memset(a, 0, sizeof(a));
	a[0] = PTR(out_tok);
	a[1] = 0x000F01FFU;
	a[2] = 0;
	a[3] = token_type;
	a[4] = PTR(&auth_id);
	a[5] = PTR(&expires);
	a[6] = PTR(&user);
	a[7] = PTR(&groups);
	a[8] = PTR(&privs);
	a[9] = PTR(&owner);
	a[10] = PTR(&pgroup);
	a[11] = 0;
	a[12] = PTR(source);
	return svc_call_n(fd, g_svc.create_token, a, 13);
}

static int32_t set_self_primary_sid(int fd, const uint8_t *user_sid)
{
	uint64_t tok = 0, access[2] = { 0 };
	int32_t st;

	st = create_test_token_with_sid(fd, 1U /* TokenPrimary */, user_sid, &tok);
	if (st != STATUS_SUCCESS || !tok)
		return st ? st : STATUS_UNSUCCESSFUL;
	access[0] = tok;
	st = svc_call_n(fd, svc_lookup(fd, "NtSetInformationProcess"),
			(uint64_t[]){ (uint64_t)-1, 9 /* ProcessAccessToken */, (uintptr_t)access, sizeof(access) }, 4);
	(void)close_handle(fd, tok);
	return st;
}

static int32_t set_self_impersonation_sid(int fd, const uint8_t *user_sid)
{
	uint64_t tok = 0;
	uint64_t a[11];
	int32_t st;

	if (!user_sid) {
		uint64_t zero = 0;

		memset(a, 0, sizeof(a));
		a[0] = (uint64_t)-2LL;
		a[1] = 5U; /* ThreadImpersonationToken */
		a[2] = PTR(&zero);
		a[3] = sizeof(zero);
		return svc_call(fd, g_svc.set_info_thread, a);
	}
	st = create_test_token_with_sid(fd, 2U /* TokenImpersonation */, user_sid, &tok);
	if (st != STATUS_SUCCESS || !tok)
		return st ? st : STATUS_UNSUCCESSFUL;
	memset(a, 0, sizeof(a));
	a[0] = (uint64_t)-2LL;
	a[1] = 5U;
	a[2] = PTR(&tok);
	a[3] = sizeof(tok);
	st = svc_call(fd, g_svc.set_info_thread, a);
	(void)close_handle(fd, tok);
	return st;
}

struct sid_accept_ctx {
	int fd;
	uint64_t listen_h;
	_Atomic int stop;
	_Atomic int accepted;
	uint64_t comm_handles[32];
	size_t comm_count;
};

static void *sid_accept_thread(void *arg)
{
	struct sid_accept_ctx *s = (struct sid_accept_ctx *)arg;
	uint8_t rbuf[256];
	uint8_t rattr[8 + sizeof(struct alpc_view_attr)];

	while (!atomic_load(&s->stop)) {
		uint64_t rlen = sizeof(rbuf);
		int64_t to = -1000000LL; /* 100 ms */
		uint64_t swa[11];
		int32_t st;

		memset(rbuf, 0, sizeof(rbuf));
		memset(rattr, 0, sizeof(rattr));
		((struct alpc_attr_hdr *)rattr)->allocated = ALPC_ATTR_VIEW;

		memset(swa, 0, sizeof(swa));
		swa[0] = s->listen_h;
		swa[4] = PTR(rbuf);
		swa[5] = PTR(&rlen);
		swa[6] = PTR(rattr);
		swa[7] = PTR(&to);

		st = svc_call(s->fd, g_svc.send_wait_recv, swa);
		if (st == STATUS_TIMEOUT)
			continue;
		if (st != STATUS_SUCCESS)
			break;

		{
			struct port_message *rm = (struct port_message *)rbuf;
			struct alpc_attr_hdr *rh = (struct alpc_attr_hdr *)rattr;
			struct alpc_view_attr *rv = (struct alpc_view_attr *)(rattr + 8);

			if ((rm->type & LPC_TYPE_MASK) == LPC_CONNECTION_REQUEST) {
				uint64_t comm_h = 0;
				uint64_t aa[11];

				if ((rh->valid & ALPC_ATTR_VIEW) && rv->view_base &&
				    rv->view_size >= 16)
					memcpy((void *)(uintptr_t)rv->view_base, "SID-VIEW-OK!", 13);

				memcpy(rbuf + sizeof(*rm), "SID-ACK!", 9);
				rm->data_length = 9;
				rm->total_length = (uint16_t)(sizeof(*rm) + 9);

				memset(aa, 0, sizeof(aa));
				aa[0] = PTR(&comm_h);
				aa[1] = s->listen_h;
				aa[5] = PORT_CTX_MAGIC;
				aa[6] = PTR(rbuf);
				aa[8] = 1;
				if (svc_call(s->fd, g_svc.accept_connect, aa) == STATUS_SUCCESS &&
				    comm_h) {
					atomic_fetch_add(&s->accepted, 1);
					if (s->comm_count < 32)
						s->comm_handles[s->comm_count++] = comm_h;
					else
						(void)close_handle(s->fd, comm_h);
				}
			}
		}
	}
	return NULL;
}

static void test_secure_server_sid(void)
{
	/* Disposable test SIDs (no real accounts or system names) */
	static const uint8_t sid_srv[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0xE9, 0x03, 0, 0
	};
	static const uint8_t sid_imp[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0xD2, 0x07, 0, 0
	};
	static const uint8_t sid_cli[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0xBB, 0x0B, 0, 0
	};
	static const uint8_t sid_other[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0xA4, 0x0F, 0, 0
	};
	static const uint8_t sid_prefix[12] = {
		1, 1, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0
	};
	static const uint8_t sid_extended[20] = {
		1, 3, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0xE9, 0x03, 0, 0, 0, 0, 0, 0
	};
	static const uint8_t sid_zero_sub[8] = {
		1, 0, 0, 0, 0, 0, 0, 5
	};
	const char *ctx = "secure_sid";
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	int srv_ready[2], srv_cmd[2], srv_cnt[2];
	int cli_cnt[2];
	pid_t spid, cpid;
	uint8_t msg = 0;

	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_sid_%d", (int)getpid());
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	if (pipe(srv_ready) != 0 || pipe(srv_cmd) != 0 || pipe(srv_cnt) != 0) {
		CHECK(ctx, 0, "create server control pipes");
		return;
	}

	fflush(stdout);
	fflush(stderr);
	spid = fork();
	if (spid == 0) {
		int sfd;
		uint64_t listen_h = 0, dup_h = 0;
		struct sid_accept_ctx sctx;
		pthread_t thr;
		struct child_counts cc;
		uint8_t cmd = 0;
		size_t i;

		alarm(12);
		close(srv_ready[0]);
		close(srv_cmd[1]);
		close(srv_cnt[0]);
		g_pass = 0;
		g_fail = 0;

		sfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, sfd >= 0, "server child open /dev/glassbone");
		if (sfd < 0)
			goto srv_done;

		/* Set server primary token to sid_srv, and impersonate sid_imp while creating port. */
		CHECK(ctx, set_self_primary_sid(sfd, sid_srv) == STATUS_SUCCESS,
		      "server sets primary token SID");
		CHECK(ctx, set_self_impersonation_sid(sfd, sid_imp) == STATUS_SUCCESS,
		      "server impersonates distinct SID during NtAlpcCreatePort");
		CHECK(ctx, create_test_port(sfd, pname, &listen_h) == STATUS_SUCCESS && listen_h,
		      "server creates named connection port while impersonating");
		CHECK(ctx, set_self_impersonation_sid(sfd, NULL) == STATUS_SUCCESS,
		      "server reverts thread impersonation");
		if (!listen_h)
			goto srv_close_fd;

		memset(&sctx, 0, sizeof(sctx));
		sctx.fd = sfd;
		sctx.listen_h = listen_h;
		atomic_init(&sctx.stop, 0);
		atomic_init(&sctx.accepted, 0);
		CHECK(ctx, pthread_create(&thr, NULL, sid_accept_thread, &sctx) == 0,
		      "start server accept thread");

		msg = '1';
		(void)write_all(srv_ready[1], &msg, 1);

		/* Wait for check-zero-strays command ('C') */
		if (read_all(srv_cmd[0], &cmd, 1) == 0 && cmd == 'C') {
			CHECK(ctx, atomic_load(&sctx.accepted) == 0,
			      "zero stray connection requests reached server on rejected SIDs");
			msg = (atomic_load(&sctx.accepted) == 0) ? '0' : 'E';
			(void)write_all(srv_ready[1], &msg, 1);
		}

		/* Wait for same-process duplicate command ('D') */
		if (read_all(srv_cmd[0], &cmd, 1) == 0 && cmd == 'D') {
			uint64_t da[11];

			atomic_store(&sctx.stop, 1);
			pthread_join(thr, NULL);

			memset(da, 0, sizeof(da));
			da[0] = UINT64_MAX;
			da[1] = listen_h;
			da[2] = UINT64_MAX;
			da[3] = PTR(&dup_h);
			da[6] = 2U; /* DUPLICATE_SAME_ACCESS */
			CHECK(ctx, svc_call(sfd, g_svc.dup_object, da) == STATUS_SUCCESS && dup_h,
			      "duplicate server connection port within owner process");
			CHECK(ctx, close_handle(sfd, listen_h) == STATUS_SUCCESS,
			      "close original server port handle after duplication");
			listen_h = dup_h;

			sctx.listen_h = listen_h;
			atomic_store(&sctx.stop, 0);
			atomic_store(&sctx.accepted, 0);
			CHECK(ctx, pthread_create(&thr, NULL, sid_accept_thread, &sctx) == 0,
			      "restart server accept thread on duplicated handle");
			msg = '2';
			(void)write_all(srv_ready[1], &msg, 1);

			if (read_all(srv_cmd[0], &cmd, 1) == 0 && cmd == 'Q') {
				CHECK(ctx, atomic_load(&sctx.accepted) == 1,
				      "duplicated server port accepted exactly the one matching connect");
			}
		}

		atomic_store(&sctx.stop, 1);
		disconnect_port(sfd, listen_h);
		pthread_join(thr, NULL);
		for (i = 0; i < sctx.comm_count; i++)
			(void)close_handle(sfd, sctx.comm_handles[i]);
		(void)close_handle(sfd, listen_h);
srv_close_fd:
		close(sfd);
srv_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(srv_cnt[1], &cc, sizeof(cc));
		close(srv_ready[1]);
		close(srv_cmd[0]);
		close(srv_cnt[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(srv_ready[1]);
	close(srv_cmd[0]);
	close(srv_cnt[1]);
	CHECK(ctx, spid > 0 && read_all(srv_ready[0], &msg, 1) == 0 && msg == '1',
	      "SID test server child ready");
	if (spid <= 0 || msg != '1') {
		close(srv_ready[0]);
		close(srv_cmd[1]);
		if (spid > 0)
			finish_child_and_collect(ctx, spid, srv_cnt[0]);
		else
			close(srv_cnt[0]);
		return;
	}

	if (pipe(cli_cnt) != 0) {
		CHECK(ctx, 0, "create client count pipe");
		msg = 'Q';
		(void)write_all(srv_cmd[1], &msg, 1);
		finish_child_and_collect(ctx, spid, srv_cnt[0]);
		close(srv_ready[0]);
		close(srv_cmd[1]);
		return;
	}

	fflush(stdout);
	fflush(stderr);
	cpid = fork();
	if (cpid == 0) {
		int cfd;
		uint64_t sec_rw = 0;
		uint8_t *guard_pair = MAP_FAILED;
		uint8_t *ro_page = MAP_FAILED;
		uint8_t *noacc;
		int shared_base;
		struct sec_qos qos;
		struct child_counts cc;
		uint8_t sid_max[68];
		uint8_t ack = 0;

		alarm(12);
		close(cli_cnt[0]);
		close(srv_cnt[0]);
		g_pass = 0;
		g_fail = 0;

		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, cfd >= 0, "client child open /dev/glassbone");
		if (cfd < 0)
			goto cli_done;

		/* Client primary is sid_cli, while client thread impersonates sid_srv. */
		CHECK(ctx, set_self_primary_sid(cfd, sid_cli) == STATUS_SUCCESS,
		      "client sets distinct primary token SID");
		CHECK(ctx, set_self_impersonation_sid(cfd, sid_srv) == STATUS_SUCCESS,
		      "client impersonates server SID to verify no token conflation");

		CHECK(ctx, create_anon_section(cfd, SECTION_ALL_ACCESS, 0x4000,
					       PAGE_READWRITE, &sec_rw) == STATUS_SUCCESS && sec_rw,
		      "create client 16 KiB RW section for SID tests");

		guard_pair = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(ctx, guard_pair != MAP_FAILED, "allocate 2-page guard pair for SID tests");
		if (guard_pair != MAP_FAILED) {
			CHECK(ctx, mprotect(guard_pair + 4096, 4096, PROT_NONE) == 0,
			      "protect SID guard page PROT_NONE");
			noacc = guard_pair + 4096;
		} else {
			noacc = (uint8_t *)(uintptr_t)0x1000;
		}
		ro_page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(ctx, ro_page != MAP_FAILED, "allocate PROT_READ page for copyout fault");

		memset(&qos, 0, sizeof(qos));
		qos.length = sizeof(qos);
		qos.impersonation_level = 2;

		memset(sid_max, 0, sizeof(sid_max));
		sid_max[0] = 1;
		sid_max[1] = 15;
		sid_max[7] = 5;

		shared_base = count_shared_vmas();
		CHECK(ctx, shared_base >= 0, "baseline MAP_SHARED VMA count readable");

		/* 1. Real SID mismatches with valid PORT_VIEW: must fail before mapping/delivery */
		{
			const struct {
				const uint8_t *sid;
				const char *desc;
			} mismatches[] = {
				{ sid_other,    "unrelated SID returns STATUS_SERVER_SID_MISMATCH" },
				{ sid_imp,      "server impersonation SID is not server primary" },
				{ sid_cli,      "client primary SID mismatches server primary" },
				{ sid_prefix,   "shorter prefix SID mismatches server primary" },
				{ sid_extended, "longer extended SID mismatches server primary" },
				{ sid_zero_sub, "0-subauthority SID mismatches server primary" },
				{ sid_max,      "15-subauthority SID mismatches server primary" },
			};
			size_t i;

			for (i = 0; i < sizeof(mismatches) / sizeof(mismatches[0]); i++) {
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(&cv, 0, sizeof(cv));
				cv.length = sizeof(cv);
				cv.section_handle = sec_rw;
				cv.view_size = 4096;
				cv.view_base = BASE_SENTINEL;
				cv.view_remote_base = REMOTE_SENTINEL;

				st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
							PTR(&cv), PTR(mismatches[i].sid),
							0, 0, 0, 0);
				CHECK(ctx, st == STATUS_SERVER_SID_MISMATCH &&
				      ph == HANDLE_SENTINEL &&
				      cv.view_base == BASE_SENTINEL &&
				      cv.view_remote_base == REMOTE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      mismatches[i].desc);
				if (ph != HANDLE_SENTINEL)
					(void)close_handle(cfd, ph);
			}
		}

		/* 2. Malformed SID revision / subauthority count */
		{
			const struct {
				uint8_t rev;
				uint8_t cnt;
				const char *desc;
			} bad_sids[] = {
				{ 0,    1,   "Revision=0 returns STATUS_INVALID_SID" },
				{ 2,    1,   "Revision=2 returns STATUS_INVALID_SID" },
				{ 0x11, 1,   "Revision=0x11 returns STATUS_INVALID_SID" },
				{ 1,    16,  "SubAuthorityCount=16 returns STATUS_INVALID_SID" },
				{ 1,    255, "SubAuthorityCount=255 returns STATUS_INVALID_SID" },
			};
			size_t i;

			for (i = 0; i < sizeof(bad_sids) / sizeof(bad_sids[0]); i++) {
				uint8_t buf[68];
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(buf, 0, sizeof(buf));
				buf[0] = bad_sids[i].rev;
				buf[1] = bad_sids[i].cnt;
				buf[7] = 5;

				memset(&cv, 0, sizeof(cv));
				cv.length = sizeof(cv);
				cv.section_handle = sec_rw;
				cv.view_size = 4096;
				cv.view_base = BASE_SENTINEL;
				cv.view_remote_base = REMOTE_SENTINEL;

				st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
							PTR(&cv), PTR(buf), 0, 0, 0, 0);
				CHECK(ctx, st == STATUS_INVALID_SID &&
				      ph == HANDLE_SENTINEL &&
				      cv.view_base == BASE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      bad_sids[i].desc);
				if (ph != HANDLE_SENTINEL)
					(void)close_handle(cfd, ph);
			}
		}

		/* 3. Unreadable / truncated / kernel-pointer SID copy-in faults */
		if (guard_pair != MAP_FAILED) {
			uint8_t *hdr_trunc = guard_pair + 4096 - 4;
			uint8_t *sub_trunc = guard_pair + 4096 - 12; /* claims 2 subauths (16B) */
			const uint64_t fault_ptrs[4] = {
				PTR(noacc),
				PTR(hdr_trunc),
				PTR(sub_trunc),
				0xFFFF800000000000ULL,
			};
			size_t i;

			memset(hdr_trunc, 0, 4);
			hdr_trunc[0] = 1;
			hdr_trunc[1] = 1;
			memcpy(sub_trunc, sid_srv, 12); /* rev=1, cnt=2 -> needs 16B */

			for (i = 0; i < 4; i++) {
				struct lpc_port_view cv;
				uint64_t ph = HANDLE_SENTINEL;
				int32_t st;

				memset(&cv, 0, sizeof(cv));
				cv.length = sizeof(cv);
				cv.section_handle = sec_rw;
				cv.view_size = 4096;
				cv.view_base = BASE_SENTINEL;

				st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
							PTR(&cv), fault_ptrs[i], 0, 0, 0, 0);
				CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
				      ph == HANDLE_SENTINEL &&
				      cv.view_base == BASE_SENTINEL &&
				      count_shared_vmas() == shared_base,
				      "faulting/truncated/kernel SID returns STATUS_ACCESS_VIOLATION");
				if (ph != HANDLE_SENTINEL)
					(void)close_handle(cfd, ph);
			}
		}

		/* Confirm zero stray deliveries hit the server across all negative cases */
		ack = 'C';
		CHECK(ctx, write_all(srv_cmd[1], &ack, 1) == 0 &&
		      read_all(srv_ready[0], &ack, 1) == 0 && ack == '0',
		      "server saw zero stray deliveries across all SID rejections");

		/* 4. Positive: NULL optional RequiredServerSid succeeds */
		{
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_rw;
			cv.view_size = 4096;
			st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
						PTR(&cv), 0, 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_SUCCESS && ph != HANDLE_SENTINEL && ph != 0 &&
			      cv.view_base != 0,
			      "NtSecureConnectPort with NULL RequiredServerSid succeeds");
			if (ph != HANDLE_SENTINEL)
				(void)close_handle(cfd, ph);
			CHECK(ctx, count_shared_vmas() == shared_base,
			      "NULL-SID connect view unmaps cleanly on close");
		}

		/* 5. Positive: matching RequiredServerSid with view + connection info succeeds */
		{
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			uint8_t cinfo[32];
			uint32_t clen = 16;
			int32_t st;

			memset(cinfo, 0, sizeof(cinfo));
			memcpy(cinfo, "HELLO-SID", 10);
			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_rw;
			cv.view_size = 4096;

			st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
						PTR(&cv), PTR(sid_srv), 0, 0,
						PTR(cinfo), PTR(&clen));
			CHECK(ctx, st == STATUS_SUCCESS && ph != HANDLE_SENTINEL && ph != 0 &&
			      cv.view_base != 0 &&
			      memcmp((void *)(uintptr_t)cv.view_base, "SID-VIEW-OK!", 13) == 0 &&
			      clen == 9 && memcmp(cinfo, "SID-ACK!", 9) == 0,
			      "NtSecureConnectPort with matching primary SID succeeds with view+info");
			if (ph != HANDLE_SENTINEL)
				(void)close_handle(cfd, ph);
			CHECK(ctx, count_shared_vmas() == shared_base,
			      "matching-SID connect view unmaps cleanly on close");
		}

		/* 6. Error copy-out path with matching SID: read-only PortHandle -> AV, zero VMA leak */
		if (ro_page != MAP_FAILED) {
			struct lpc_port_view cv;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_rw;
			cv.view_size = 4096;
			st = legacy_connect_sid(cfd, 1, PTR(ro_page), PTR(&u_name), PTR(&qos),
						PTR(&cv), PTR(sid_srv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_ACCESS_VIOLATION &&
			      count_shared_vmas() == shared_base,
			      "matching SID with read-only PortHandle returns AV with zero VMA leak");
		}

		/* 7. Same-process port duplication: owner duplicates handle and closes original */
		ack = 'D';
		CHECK(ctx, write_all(srv_cmd[1], &ack, 1) == 0 &&
		      read_all(srv_ready[0], &ack, 1) == 0 && ack == '2',
		      "server duplicated connection port handle and closed original");
		if (ack == '2') {
			struct lpc_port_view cv;
			uint64_t ph = HANDLE_SENTINEL;
			int32_t st;

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_rw;
			cv.view_size = 4096;
			cv.view_base = BASE_SENTINEL;
			st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
						PTR(&cv), PTR(sid_other), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_SERVER_SID_MISMATCH &&
			      ph == HANDLE_SENTINEL &&
			      cv.view_base == BASE_SENTINEL &&
			      count_shared_vmas() == shared_base,
			      "duplicated port rejects mismatched SID with zero VMA leak");

			memset(&cv, 0, sizeof(cv));
			cv.length = sizeof(cv);
			cv.section_handle = sec_rw;
			cv.view_size = 4096;
			ph = HANDLE_SENTINEL;
			st = legacy_connect_sid(cfd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
						PTR(&cv), PTR(sid_srv), 0, 0, 0, 0);
			CHECK(ctx, st == STATUS_SUCCESS && ph != HANDLE_SENTINEL && ph != 0 &&
			      cv.view_base != 0,
			      "duplicated port accepts matching owner primary SID");
			if (ph != HANDLE_SENTINEL)
				(void)close_handle(cfd, ph);
			CHECK(ctx, count_shared_vmas() == shared_base,
			      "duplicated-port view unmaps cleanly on close");
		}

		ack = 'Q';
		(void)write_all(srv_cmd[1], &ack, 1);

		if (ro_page != MAP_FAILED)
			munmap(ro_page, 4096);
		if (guard_pair != MAP_FAILED)
			munmap(guard_pair, 8192);
		(void)close_handle(cfd, sec_rw);
		close(cfd);
cli_done:
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(cli_cnt[1], &cc, sizeof(cc));
		close(srv_ready[0]);
		close(srv_cmd[1]);
		close(cli_cnt[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(cli_cnt[1]);
	CHECK(ctx, cpid > 0, "fork SID client child");
	if (cpid > 0) {
		finish_child_and_collect(ctx, cpid, cli_cnt[0]);
	} else {
		close(cli_cnt[0]);
		msg = 'Q';
		(void)write_all(srv_cmd[1], &msg, 1);
	}
	finish_child_and_collect(ctx, spid, srv_cnt[0]);
	close(srv_ready[0]);
	close(srv_cmd[1]);
}

static void test_secure_server_sid_cross_dup(void)
{
	static const uint8_t sid_owner[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0x11, 0x11, 0, 0
	};
	static const uint8_t sid_holder[16] = {
		1, 2, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0, 0x22, 0x22, 0, 0
	};
	const char *ctx = "secure_sid_xdup";
	char pname[128];
	uint16_t wname[128];
	struct ustr u_name;
	int p_b_ready[2], p_a_to_b[2], p_b_done[2], p_owner_closed[2], p_done[2];
	int a_cnt[2], b_cnt[2];
	pid_t apid, bpid;
	uint8_t byte = 0;

	snprintf(pname, sizeof(pname), "\\RPC Control\\gb_lpc_views_xdup_%d", (int)getpid());
	make_ustr(&u_name, wname, sizeof(wname) / sizeof(wname[0]), pname);

	if (pipe(p_b_ready) != 0 || pipe(p_a_to_b) != 0 || pipe(p_b_done) != 0 ||
	    pipe(p_owner_closed) != 0 || pipe(p_done) != 0 ||
	    pipe(a_cnt) != 0 || pipe(b_cnt) != 0) {
		CHECK(ctx, 0, "create cross-process dup pipes");
		return;
	}

	fflush(stdout);
	fflush(stderr);
	bpid = fork();
	if (bpid == 0) {
		int bfd;
		uint64_t dup_h = 0;
		uint8_t rbuf[128];
		uint64_t rlen = sizeof(rbuf);
		int64_t poll = 0;
		uint64_t swa[11];
		struct child_counts cc;

		alarm(10);
		close(p_b_ready[0]);
		close(p_a_to_b[1]);
		close(p_b_done[0]);
		close(p_owner_closed[0]);
		close(p_owner_closed[1]);
		close(p_done[1]);
		close(a_cnt[0]);
		close(a_cnt[1]);
		close(b_cnt[0]);
		g_pass = 0;
		g_fail = 0;

		bfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, bfd >= 0, "holder process B open /dev/glassbone");
		if (bfd >= 0) {
			CHECK(ctx, set_self_primary_sid(bfd, sid_holder) == STATUS_SUCCESS,
			      "holder process B sets distinct primary SID");
			byte = 'B';
			(void)write_all(p_b_ready[1], &byte, 1);

			if (read_all(p_a_to_b[0], &dup_h, sizeof(dup_h)) == 0 && dup_h) {
				memset(swa, 0, sizeof(swa));
				swa[0] = dup_h;
				swa[4] = PTR(rbuf);
				swa[5] = PTR(&rlen);
				swa[7] = PTR(&poll);
				CHECK(ctx, svc_call(bfd, g_svc.send_wait_recv, swa) ==
				      STATUS_ACCESS_DENIED,
				      "non-owner holder B cannot receive on duplicated connection port");
				byte = 'D';
				(void)write_all(p_b_done[1], &byte, 1);
				(void)read_all(p_done[0], &byte, 1);
				(void)close_handle(bfd, dup_h);
			}
			close(bfd);
		}
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(b_cnt[1], &cc, sizeof(cc));
		close(p_b_ready[1]);
		close(p_a_to_b[0]);
		close(p_b_done[1]);
		close(p_done[0]);
		close(b_cnt[1]);
		_exit(g_fail ? 1 : 0);
	}

	fflush(stdout);
	fflush(stderr);
	apid = (bpid > 0) ? fork() : -1;
	if (apid == 0) {
		int afd;
		uint64_t listen_h = 0, proc_b = 0, dup_h = 0;
		uint64_t cid[2] = { (uint64_t)bpid << 2, 0 };
		uint64_t oa[11], da[11];
		struct child_counts cc;

		alarm(10);
		close(p_b_ready[1]);
		close(p_a_to_b[0]);
		close(p_b_done[1]);
		close(p_owner_closed[0]);
		close(p_done[0]);
		close(p_done[1]);
		close(a_cnt[0]);
		close(b_cnt[0]);
		close(b_cnt[1]);
		g_pass = 0;
		g_fail = 0;

		afd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(ctx, afd >= 0, "owner process A open /dev/glassbone");
		if (afd >= 0) {
			CHECK(ctx, set_self_primary_sid(afd, sid_owner) == STATUS_SUCCESS,
			      "owner process A sets primary SID");
			CHECK(ctx, create_test_port(afd, pname, &listen_h) == STATUS_SUCCESS &&
			      listen_h, "owner process A creates connection port");
			CHECK(ctx, read_all(p_b_ready[0], &byte, 1) == 0 && byte == 'B',
			      "holder process B ready");
			memset(oa, 0, sizeof(oa));
			oa[0] = PTR(&proc_b);
			oa[1] = 0x40U; /* PROCESS_DUP_HANDLE */
			oa[3] = PTR(cid);
			CHECK(ctx, svc_call(afd, g_svc.open_process, oa) == STATUS_SUCCESS &&
			      proc_b, "owner A opens holder process B for duplication");
			if (listen_h && proc_b) {
				memset(da, 0, sizeof(da));
				da[0] = UINT64_MAX;
				da[1] = listen_h;
				da[2] = proc_b;
				da[3] = PTR(&dup_h);
				da[6] = 2U; /* DUPLICATE_SAME_ACCESS */
				CHECK(ctx, svc_call(afd, g_svc.dup_object, da) == STATUS_SUCCESS &&
				      dup_h, "owner A duplicates connection port into holder B");
				(void)write_all(p_a_to_b[1], &dup_h, sizeof(dup_h));
				CHECK(ctx, read_all(p_b_done[0], &byte, 1) == 0 && byte == 'D',
				      "holder B finished non-owner receive check");
			}
			if (listen_h)
				CHECK(ctx, close_handle(afd, listen_h) == STATUS_SUCCESS,
				      "owner A closes its own port handle while B holds duplicate");
			if (proc_b)
				(void)close_handle(afd, proc_b);
			close(afd);
		}
		byte = 'C';
		(void)write_all(p_owner_closed[1], &byte, 1);
		cc.pass = g_pass;
		cc.fail = g_fail;
		(void)write_all(a_cnt[1], &cc, sizeof(cc));
		close(p_b_ready[0]);
		close(p_a_to_b[1]);
		close(p_b_done[0]);
		close(p_owner_closed[1]);
		close(a_cnt[1]);
		_exit(g_fail ? 1 : 0);
	}

	close(p_b_ready[0]);
	close(p_b_ready[1]);
	close(p_a_to_b[0]);
	close(p_a_to_b[1]);
	close(p_b_done[0]);
	close(p_b_done[1]);
	close(p_owner_closed[1]);
	close(p_done[0]);
	close(a_cnt[1]);
	close(b_cnt[1]);

	CHECK(ctx, apid > 0 && bpid > 0 &&
	      read_all(p_owner_closed[0], &byte, 1) == 0 && byte == 'C',
	      "owner process A closed its handle while holder B stays alive");
	if (byte == 'C') {
		struct sec_qos qos = { sizeof(qos), 2, 0, 0, 0 };
		uint64_t ph = HANDLE_SENTINEL;
		int32_t st;

		st = legacy_connect_sid(g_fd, 1, PTR(&ph), PTR(&u_name), PTR(&qos),
					0, PTR(sid_owner), 0, 0, 0, 0);
		CHECK(ctx, st == STATUS_OBJECT_NAME_NOT_FOUND && ph == HANDLE_SENTINEL,
		      "closing owner handle disconnects port even while another process holds duplicate");
		if (ph != HANDLE_SENTINEL)
			(void)close_handle(g_fd, ph);
	}

	byte = 'X';
	(void)write_all(p_done[1], &byte, 1);
	close(p_owner_closed[0]);
	close(p_done[1]);
	if (apid > 0)
		finish_child_and_collect(ctx, apid, a_cnt[0]);
	else
		close(a_cnt[0]);
	if (bpid > 0)
		finish_child_and_collect(ctx, bpid, b_cnt[0]);
	else
		close(b_cnt[0]);
}

int main(void)
{
	alarm(30);

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	g_svc.create_port         = svc_lookup(g_fd, "NtAlpcCreatePort");
	g_svc.connect_port        = svc_lookup(g_fd, "NtConnectPort");
	g_svc.secure_connect_port = svc_lookup(g_fd, "NtSecureConnectPort");
	g_svc.accept_connect      = svc_lookup(g_fd, "NtAlpcAcceptConnectPort");
	g_svc.send_wait_recv      = svc_lookup(g_fd, "NtAlpcSendWaitReceivePort");
	g_svc.req_wait_reply      = svc_lookup(g_fd, "NtRequestWaitReplyPort");
	g_svc.disconnect_port     = svc_lookup(g_fd, "NtAlpcDisconnectPort");
	g_svc.create_port_sec     = svc_lookup(g_fd, "NtAlpcCreatePortSection");
	g_svc.delete_port_sec     = svc_lookup(g_fd, "NtAlpcDeletePortSection");
	g_svc.create_sec_view     = svc_lookup(g_fd, "NtAlpcCreateSectionView");
	g_svc.delete_sec_view     = svc_lookup(g_fd, "NtAlpcDeleteSectionView");
	g_svc.create_section      = svc_lookup(g_fd, "NtCreateSection");
	g_svc.map_view            = svc_lookup(g_fd, "NtMapViewOfSection");
	g_svc.unmap_view          = svc_lookup(g_fd, "NtUnmapViewOfSection");
	g_svc.create_event        = svc_lookup(g_fd, "NtCreateEvent");
	g_svc.create_token        = svc_lookup(g_fd, "NtCreateToken");
	g_svc.set_info_thread     = svc_lookup(g_fd, "NtSetInformationThread");
	g_svc.dup_object          = svc_lookup(g_fd, "NtDuplicateObject");
	g_svc.open_process        = svc_lookup(g_fd, "NtOpenProcess");

	CHECK("init",
	      g_svc.create_port >= 0 && g_svc.connect_port >= 0 &&
	      g_svc.secure_connect_port >= 0 && g_svc.accept_connect >= 0 &&
	      g_svc.send_wait_recv >= 0 && g_svc.req_wait_reply >= 0 &&
	      g_svc.disconnect_port >= 0 && g_svc.create_port_sec >= 0 &&
	      g_svc.delete_port_sec >= 0 && g_svc.create_sec_view >= 0 &&
	      g_svc.delete_sec_view >= 0 && g_svc.create_section >= 0 &&
	      g_svc.map_view >= 0 && g_svc.unmap_view >= 0 && g_svc.create_event >= 0 &&
	      g_svc.create_token >= 0 && g_svc.set_info_thread >= 0 &&
	      g_svc.dup_object >= 0 && g_svc.open_process >= 0,
	      "lookup all required ALPC/LPC, Section, and Security kernel services");

	if (g_fail == 0) {
		/* Regression validation & refusal suites first */
		test_malformed_and_invalid_views(0);
		test_malformed_and_invalid_views(1);
		test_refused_connect(0);
		test_refused_connect(1);

		/* Positive bidirectional exchange with aligned offsets and both addresses */
		test_positive_bidirectional(0);
		test_positive_bidirectional(1);

		/* Short output & copyout access-violation suites */
		test_short_output_and_copyout_errors(0);
		test_short_output_and_copyout_errors(1);

		/* RO-84: NtSecureConnectPort server SID matching, duplication, and lifetime */
		test_secure_server_sid();
		test_secure_server_sid_cross_dup();
	}

	close(g_fd);
	printf("lpc_views: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
