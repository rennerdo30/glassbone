// SPDX-License-Identifier: GPL-2.0-only
/*
 * Focused kernel contract tests for NtQueryInformationProcess
 * ProcessCommandLineInformation (class 60) served by kernel/nt_ps_svc.c.
 *
 * Every target process is forked and reaped by this fixture (plus the NT
 * System process CID 4). Never queries arbitrary host PIDs or prints raw
 * command-line payloads.
 *
 * Build: cc -O2 -Wall -Wextra -Werror -pthread -Iinclude \
 *           samples/process_command/process_command.c -o process_command
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define CURRENT_PROCESS                UINT64_MAX

#define STATUS_SUCCESS                 0
#define STATUS_WAIT_0                  0
#define STATUS_PARTIAL_COPY            ((int32_t)0x8000000D)
#define STATUS_UNSUCCESSFUL            ((int32_t)0xC0000001)
#define STATUS_INVALID_INFO_CLASS      ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH    ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION        ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE          ((int32_t)0xC0000008)
#define STATUS_ACCESS_DENIED           ((int32_t)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH    ((int32_t)0xC0000024)
#define STATUS_INTEGER_OVERFLOW        ((int32_t)0xC0000095)
#define STATUS_PROCESS_IS_TERMINATING  ((int32_t)0xC000010A)

#define PROCESS_TERMINATE              0x00000001U
#define PROCESS_VM_READ                0x00000010U
#define PROCESS_SET_INFORMATION        0x00000200U
#define PROCESS_QUERY_INFORMATION      0x00000400U
#define PROCESS_QUERY_LIMITED          0x00001000U
#define PROCESS_SET_LIMITED            0x00002000U
#define SYNCHRONIZE                    0x00100000U
#define PROCESS_ALL_ACCESS             0x001FFFFFU
#define THREAD_QUERY_LIMITED           0x00000800U

#define PROC_INFO_COMMAND_LINE         60U

#define PEB_PROC_PARAMS_OFF            0x20U
#define PARAMS_FLAGS_OFF               0x08U
#define PARAMS_CMDLINE_OFF             0x70U
#define PARAMS_NORMALIZED              0x00000001U

#define PTR(x) ((uint64_t)(uintptr_t)(x))

struct unicode_string64 {
	uint16_t length;
	uint16_t max_length;
	uint32_t pad;
	uint64_t buffer;
};

_Static_assert(sizeof(struct unicode_string64) == 16, "UNICODE_STRING64 ABI");

struct client_id {
	uint64_t unique_process;
	uint64_t unique_thread;
};

static int g_fd = -1;
static int32_t g_open_proc = -1;
static int32_t g_open_thrd = -1;
static int32_t g_q_proc = -1;
static int32_t g_s_proc = -1;
static int32_t g_wait1 = -1;
static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL process_command pid=%ld line=%d: %s\n", \
			(long)getpid(), __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

#define CHILD_CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL process_command child pid=%ld line=%d: %s\n", \
			(long)getpid(), __LINE__, #cond); \
		_exit(2); \
	} \
} while (0)

static uint64_t cid_of(pid_t pid)
{
	return (uint64_t)pid << 2;
}

static int32_t svc_lookup(int fd, const char *name)
{
	struct gb_service_lookup lk;

	memset(&lk, 0, sizeof(lk));
	snprintf(lk.name, sizeof(lk.name), "%s", name);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) < 0)
		return -1;
	return lk.service;
}

static int32_t svc_call(int fd, int32_t id, uint64_t a0, uint64_t a1, uint64_t a2,
			uint64_t a3, uint64_t a4)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	req.args[0] = a0;
	req.args[1] = a1;
	req.args[2] = a2;
	req.args[3] = a3;
	req.args[4] = a4;
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return STATUS_UNSUCCESSFUL;
	return req.nt_status;
}

static void close_handle(int fd, uint64_t h)
{
	struct gb_handle_op op;

	if (!h)
		return;
	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(fd, GLASSBONE_IOC_HANDLE, &op);
}

static uint64_t open_process_cid(int fd, uint64_t proc_cid, uint32_t access)
{
	struct client_id cid = { proc_cid, 0 };
	uint64_t h = 0;

	if (svc_call(fd, g_open_proc, PTR(&h), access, 0, PTR(&cid), 0) != STATUS_SUCCESS)
		return 0;
	return h;
}

static uint64_t open_thread_cid(int fd, uint64_t proc_cid, uint64_t thrd_cid, uint32_t access)
{
	struct client_id cid = { proc_cid, thrd_cid };
	uint64_t h = 0;

	if (svc_call(fd, g_open_thrd, PTR(&h), access, 0, PTR(&cid), 0) != STATUS_SUCCESS)
		return 0;
	return h;
}

static int32_t q_cmdline(int fd, uint64_t h, void *buf, uint32_t len, uint32_t *ret)
{
	return svc_call(fd, g_q_proc, h, PROC_INFO_COMMAND_LINE, PTR(buf), len, PTR(ret));
}

static int32_t s_cmdline(int fd, uint64_t h, void *buf, uint32_t len)
{
	return svc_call(fd, g_s_proc, h, PROC_INFO_COMMAND_LINE, PTR(buf), len, 0);
}

static void put_u32(uint8_t *p, uint32_t v)
{
	memcpy(p, &v, sizeof(v));
}

static void put_u64(uint8_t *p, uint64_t v)
{
	memcpy(p, &v, sizeof(v));
}

static void put_us64(uint8_t *p, uint16_t len, uint16_t max_len, uint64_t buf)
{
	struct unicode_string64 us = { len, max_len, 0, buf };

	memcpy(p, &us, sizeof(us));
}

static int write_token(int fd, char tok)
{
	ssize_t n;

	do {
		n = write(fd, &tok, 1);
	} while (n < 0 && errno == EINTR);
	return n == 1 ? 0 : -1;
}

static int read_token(int fd, char expected)
{
	char got = 0;
	ssize_t n;

	do {
		n = read(fd, &got, 1);
	} while (n < 0 && errno == EINTR);
	return (n == 1 && got == expected) ? 0 : -1;
}

static int all_bytes(const uint8_t *p, size_t len, uint8_t val)
{
	for (size_t i = 0; i < len; i++) {
		if (p[i] != val)
			return 0;
	}
	return 1;
}

/*
 * Verify the exact ProcessCommandLineInformation (60) wire contract:
 *  - sizing probe (NULL, 0, &need) returns STATUS_INFO_LENGTH_MISMATCH + exact size
 *  - short buffer returns STATUS_INFO_LENGTH_MISMATCH + exact size, leaves bytes untouched
 *  - exact buffer returns STATUS_SUCCESS, zeroed padding, caller-relative Buffer,
 *    exact UTF-16LE bytes and trailing NUL, leaving trailing sentinel untouched
 *  - oversized second buffer returns caller-relative Buffer at the new address
 */
static int verify_cmdline_exact(int fd, uint64_t h, const uint16_t *expected,
				uint16_t expected_bytes)
{
	uint32_t need = 0, got = 0;
	uint32_t want = (uint32_t)sizeof(struct unicode_string64) + (uint32_t)expected_bytes + 2U;
	size_t alloc_sz = (size_t)want + 128U;
	uint8_t *buf_a = malloc(alloc_sz);
	uint8_t *buf_b = malloc(alloc_sz);
	struct unicode_string64 us;
	int ok = 0;

	if (!buf_a || !buf_b) {
		free(buf_a);
		free(buf_b);
		return 0;
	}

	if (q_cmdline(fd, h, NULL, 0, &need) != STATUS_INFO_LENGTH_MISMATCH || need != want)
		goto out;

	memset(buf_a, 0xA5, alloc_sz);
	got = 0;
	if (q_cmdline(fd, h, buf_a, want - 1U, &got) != STATUS_INFO_LENGTH_MISMATCH ||
	    got != want || !all_bytes(buf_a, alloc_sz, 0xA5))
		goto out;

	memset(buf_a, 0xA5, alloc_sz);
	got = 0;
	if (q_cmdline(fd, h, buf_a, want, &got) != STATUS_SUCCESS || got != want)
		goto out;
	memcpy(&us, buf_a, sizeof(us));
	if (us.length != expected_bytes || us.max_length != (uint16_t)(expected_bytes + 2U) ||
	    us.pad != 0 || us.buffer != PTR(buf_a + sizeof(us)))
		goto out;
	if (expected_bytes && memcmp(buf_a + sizeof(us), expected, expected_bytes) != 0)
		goto out;
	if (buf_a[sizeof(us) + expected_bytes] != 0 ||
	    buf_a[sizeof(us) + expected_bytes + 1U] != 0)
		goto out;
	if (!all_bytes(buf_a + want, alloc_sz - want, 0xA5))
		goto out;

	/* Oversized buffer at a distinct caller address verifies caller-relative pointer. */
	memset(buf_b, 0x5A, alloc_sz);
	got = 0;
	if (q_cmdline(fd, h, buf_b, (uint32_t)alloc_sz, &got) != STATUS_SUCCESS || got != want)
		goto out;
	memcpy(&us, buf_b, sizeof(us));
	if (us.length != expected_bytes || us.max_length != (uint16_t)(expected_bytes + 2U) ||
	    us.pad != 0 || us.buffer != PTR(buf_b + sizeof(us)))
		goto out;
	if (expected_bytes && memcmp(buf_b + sizeof(us), expected, expected_bytes) != 0)
		goto out;
	if (buf_b[sizeof(us) + expected_bytes] != 0 ||
	    buf_b[sizeof(us) + expected_bytes + 1U] != 0)
		goto out;
	if (!all_bytes(buf_b + want, alloc_sz - want, 0x5A))
		goto out;

	/* NULL ReturnLength is allowed on a valid query. */
	memset(buf_a, 0x33, alloc_sz);
	if (q_cmdline(fd, h, buf_a, want, NULL) != STATUS_SUCCESS)
		goto out;
	memcpy(&us, buf_a, sizeof(us));
	if (us.length != expected_bytes || us.buffer != PTR(buf_a + sizeof(us)))
		goto out;

	ok = 1;
out:
	free(buf_a);
	free(buf_b);
	return ok;
}

/* UTF-16LE test payloads (with non-ASCII BMP, surrogate pair, embedded NUL). */
static const uint16_t k_cmd_unicode[] = {
	'\"', 'C', ':', '\\', 'a', 'p', 'p', '.', 'e', 'x', 'e', '\"', ' ',
	'-', '-', 'u', '=', 0x03A9, 0x65E5, 0xD83D, 0xDE80, 0x0000, 't', 'a', 'i', 'l'
};

static const uint16_t k_cmd_denorm[] = {
	'd', 'e', 'n', 'o', 'r', 'm', ' ', 0x00E9, ' ', 'o', 'k'
};

static const uint16_t k_cmd_leader[] = {
	'w', 'o', 'r', 'k', 'e', 'r', '-', 'a', 'l', 'i', 'v', 'e', ' ', 0x03BB
};

static void fill_multipage_cmd(uint16_t *dst, size_t wchars)
{
	for (size_t i = 0; i < wchars; i++)
		dst[i] = (uint16_t)(0x0021U + (i % 90U) + ((i & 7U) == 0 ? 0x0390U : 0U));
}

static void register_proc_peb(int fd, void *peb, const char *image_name)
{
	struct gb_register_process reg;

	memset(&reg, 0, sizeof(reg));
	reg.peb_addr = PTR(peb);
	reg.image_base = PTR(register_proc_peb);
	reg.image_size = 4096;
	reg.flags = GB_PROC_FLAG_HAS_SESSION | (1U << (GB_PROC_SESSION_SHIFT));
	snprintf(reg.image_path, sizeof(reg.image_path),
		 "\\Device\\HarddiskVolume1\\test\\%s", image_name);
	/* Deliberate decoy: class 60 must read live PEB, never registration cmdline. */
	snprintf(reg.command_line, sizeof(reg.command_line),
		 "DECOY-REGISTRATION-CMDLINE-MUST-NOT-BE-RETURNED");
	CHILD_CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg) == 0);
}

static void run_unregistered_child_test(void)
{
	int c2p[2], p2c[2], status = 0;
	pid_t pid;
	uint64_t h_qlim, h_all;
	uint8_t buf[256];
	uint32_t ret = 0x5555U;

	CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipes for unregistered child");
	pid = fork();
	CHECK(pid >= 0, "fork unregistered child");
	if (pid == 0) {
		alarm(10);
		close(c2p[0]);
		close(p2c[1]);
		close(g_fd);
		/* Deliberately never register this process with /dev/glassbone. */
		CHILD_CHECK(write_token(c2p[1], 'R') == 0);
		CHILD_CHECK(read_token(p2c[0], 'X') == 0);
		_exit(0);
	}
	close(c2p[1]);
	close(p2c[0]);
	CHECK(read_token(c2p[0], 'R') == 0, "unregistered child ready");

	h_qlim = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_LIMITED);
	h_all = open_process_cid(g_fd, cid_of(pid), PROCESS_ALL_ACCESS);
	CHECK(h_qlim != 0 && h_all != 0, "open handles to unregistered direct child");

	CHECK(q_cmdline(g_fd, h_qlim, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
	      ret == 0x5555U,
	      "unregistered direct child denied with QUERY_LIMITED (never /proc cmdline)");
	CHECK(q_cmdline(g_fd, h_all, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
	      ret == 0x5555U,
	      "unregistered direct child denied even with PROCESS_ALL_ACCESS");

	CHECK(write_token(p2c[1], 'X') == 0, "release unregistered child");
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "reap unregistered child");
	close_handle(g_fd, h_qlim);
	close_handle(g_fd, h_all);
	close(c2p[0]);
	close(p2c[1]);
}

static void child_full_lifecycle(int c2p_w, int p2c_r)
{
	int cfd;
	size_t pg = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *peb;
	uint8_t *params_pair;
	uint8_t *multi_region;
	uint8_t *straddle_pair;
	uint16_t *multi_cmd;
	uint64_t h_qlim, h_qinfo, h_vmr;
	uint8_t dummy[64];
	const size_t multi_wchars = 5000U;
	const uint16_t multi_bytes = (uint16_t)(multi_wchars * sizeof(uint16_t));

	alarm(12);
	cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHILD_CHECK(cfd >= 0);

	/* Allocate PEB page, params + guard page, 3 RW pages + guard page, straddle pair. */
	peb = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	params_pair = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	multi_region = mmap(NULL, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	straddle_pair = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHILD_CHECK(peb != MAP_FAILED && params_pair != MAP_FAILED &&
		    multi_region != MAP_FAILED && straddle_pair != MAP_FAILED);
	CHILD_CHECK(mprotect(params_pair + pg, pg, PROT_NONE) == 0);
	CHILD_CHECK(mprotect(multi_region + 3 * pg, pg, PROT_NONE) == 0);
	CHILD_CHECK(mprotect(straddle_pair + pg, pg, PROT_NONE) == 0);

	/* Phase 1: Normalized RTL_USER_PROCESS_PARAMETERS with Unicode + embedded NUL. */
	memcpy(params_pair + 0x100, k_cmd_unicode, sizeof(k_cmd_unicode));
	put_u32(params_pair + PARAMS_FLAGS_OFF, PARAMS_NORMALIZED);
	put_us64(params_pair + PARAMS_CMDLINE_OFF,
		 (uint16_t)sizeof(k_cmd_unicode),
		 (uint16_t)(sizeof(k_cmd_unicode) + 2U),
		 PTR(params_pair + 0x100));
	put_u64(peb + PEB_PROC_PARAMS_OFF, PTR(params_pair));

	register_proc_peb(cfd, peb, "cmd_target.exe");

	/* Self queries inside registered child (including access & set-only checks). */
	CHILD_CHECK(verify_cmdline_exact(cfd, CURRENT_PROCESS, k_cmd_unicode,
					 (uint16_t)sizeof(k_cmd_unicode)));
	h_qlim = open_process_cid(cfd, cid_of(getpid()), PROCESS_QUERY_LIMITED);
	h_qinfo = open_process_cid(cfd, cid_of(getpid()), PROCESS_QUERY_INFORMATION);
	h_vmr = open_process_cid(cfd, cid_of(getpid()), PROCESS_VM_READ);
	CHILD_CHECK(h_qlim && h_qinfo && h_vmr);
	CHILD_CHECK(verify_cmdline_exact(cfd, h_qlim, k_cmd_unicode,
					 (uint16_t)sizeof(k_cmd_unicode)));
	CHILD_CHECK(verify_cmdline_exact(cfd, h_qinfo, k_cmd_unicode,
					 (uint16_t)sizeof(k_cmd_unicode)));
	CHILD_CHECK(q_cmdline(cfd, h_vmr, dummy, sizeof(dummy), NULL) == STATUS_ACCESS_DENIED);
	CHILD_CHECK(s_cmdline(cfd, CURRENT_PROCESS, dummy, sizeof(dummy)) ==
		    STATUS_INVALID_INFO_CLASS);
	close_handle(cfd, h_qlim);
	close_handle(cfd, h_qinfo);
	close_handle(cfd, h_vmr);

	CHILD_CHECK(write_token(c2p_w, '1') == 0 && read_token(p2c_r, '2') == 0);

	/* Phase 2: Empty command line (Length = 0, MaximumLength = 0, Buffer = NULL). */
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 0, 0, 0);
	CHILD_CHECK(write_token(c2p_w, '2') == 0 && read_token(p2c_r, '3') == 0);

	/* Phase 3: Denormalized RTL_USER_PROCESS_PARAMETERS (Flags = 0, relative Buffer = 0x80). */
	memcpy(params_pair + 0x80, k_cmd_denorm, sizeof(k_cmd_denorm));
	put_u32(params_pair + PARAMS_FLAGS_OFF, 0);
	put_us64(params_pair + PARAMS_CMDLINE_OFF,
		 (uint16_t)sizeof(k_cmd_denorm),
		 (uint16_t)(sizeof(k_cmd_denorm) + 2U),
		 0x80ULL);
	CHILD_CHECK(write_token(c2p_w, '3') == 0 && read_token(p2c_r, '4') == 0);

	/* Phase 4: Multi-page non-NUL-terminated string flush against PROT_NONE guard page. */
	multi_cmd = (uint16_t *)(multi_region + 3 * pg - multi_bytes);
	fill_multipage_cmd(multi_cmd, multi_wchars);
	put_u32(params_pair + PARAMS_FLAGS_OFF, PARAMS_NORMALIZED);
	put_us64(params_pair + PARAMS_CMDLINE_OFF, multi_bytes, multi_bytes, PTR(multi_cmd));
	CHILD_CHECK(write_token(c2p_w, '4') == 0 && read_token(p2c_r, '5') == 0);

	/* Phase 5: PEB->ProcessParameters == NULL. */
	put_u64(peb + PEB_PROC_PARAMS_OFF, 0);
	CHILD_CHECK(write_token(c2p_w, '5') == 0 && read_token(p2c_r, '6') == 0);

	/* Phase 6: PEB->ProcessParameters -> PROT_NONE guard page. */
	put_u64(peb + PEB_PROC_PARAMS_OFF, PTR(params_pair + pg));
	CHILD_CHECK(write_token(c2p_w, '6') == 0 && read_token(p2c_r, '7') == 0);

	/* Phase 7: PEB->ProcessParameters -> kernel VA. */
	put_u64(peb + PEB_PROC_PARAMS_OFF, 0xFFFF800000000000ULL);
	CHILD_CHECK(write_token(c2p_w, '7') == 0 && read_token(p2c_r, '8') == 0);

	/* Phase 8: Odd CommandLine.Length (5). */
	put_u64(peb + PEB_PROC_PARAMS_OFF, PTR(params_pair));
	put_u32(params_pair + PARAMS_FLAGS_OFF, PARAMS_NORMALIZED);
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 5, 6, PTR(params_pair + 0x100));
	CHILD_CHECK(write_token(c2p_w, '8') == 0 && read_token(p2c_r, '9') == 0);

	/* Phase 9: CommandLine.Length > CommandLine.MaximumLength. */
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 20, 10, PTR(params_pair + 0x100));
	CHILD_CHECK(write_token(c2p_w, '9') == 0 && read_token(p2c_r, 'A') == 0);

	/* Phase 10: CommandLine.Length == 0xFFFE (MaximumLength + NUL overflows u16). */
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 0xFFFEU, 0xFFFEU, PTR(params_pair + 0x100));
	CHILD_CHECK(write_token(c2p_w, 'A') == 0 && read_token(p2c_r, 'B') == 0);

	/* Phase 11: Non-zero CommandLine.Length with NULL Buffer. */
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 8, 8, 0);
	CHILD_CHECK(write_token(c2p_w, 'B') == 0 && read_token(p2c_r, 'C') == 0);

	/* Phase 12: CommandLine.Buffer -> kernel VA. */
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 8, 8, 0xFFFF800000000000ULL);
	CHILD_CHECK(write_token(c2p_w, 'C') == 0 && read_token(p2c_r, 'D') == 0);

	/* Phase 13: Denormalized CommandLine.Buffer u64 wraparound. */
	put_u32(params_pair + PARAMS_FLAGS_OFF, 0);
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 8, 8, UINT64_MAX - 4ULL);
	CHILD_CHECK(write_token(c2p_w, 'D') == 0 && read_token(p2c_r, 'E') == 0);

	/* Phase 14: CommandLine.Buffer straddling RW page into PROT_NONE guard page. */
	put_u32(params_pair + PARAMS_FLAGS_OFF, PARAMS_NORMALIZED);
	put_us64(params_pair + PARAMS_CMDLINE_OFF, 16, 16, PTR(straddle_pair + pg - 8));
	CHILD_CHECK(write_token(c2p_w, 'E') == 0 && read_token(p2c_r, 'F') == 0);

	/* Phase 15: Restore valid PEB, then close registering fd (unregister while alive). */
	put_us64(params_pair + PARAMS_CMDLINE_OFF,
		 (uint16_t)sizeof(k_cmd_unicode),
		 (uint16_t)(sizeof(k_cmd_unicode) + 2U),
		 PTR(params_pair + 0x100));
	close(cfd);
	CHILD_CHECK(write_token(c2p_w, 'F') == 0 && read_token(p2c_r, 'G') == 0);
	_exit(0);
}

static void run_full_lifecycle_test(void)
{
	int c2p[2], p2c[2], status = 0;
	pid_t pid;
	size_t pg = (size_t)sysconf(_SC_PAGESIZE);
	uint64_t h_qlim, h_qinfo, h_all, h_closed, h_thrd;
	uint32_t denied_masks[] = {
		PROCESS_TERMINATE,
		PROCESS_VM_READ,
		PROCESS_SET_INFORMATION,
		PROCESS_SET_LIMITED,
		SYNCHRONIZE,
	};
	uint8_t buf[256];
	uint32_t ret = 0, need = 0;
	uint8_t *ro_page, *straddle;
	uint16_t *multi_expected;
	const size_t multi_wchars = 5000U;
	const uint16_t multi_bytes = (uint16_t)(multi_wchars * sizeof(uint16_t));

	CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipes for full lifecycle child");
	pid = fork();
	CHECK(pid >= 0, "fork full lifecycle child");
	if (pid == 0) {
		close(c2p[0]);
		close(p2c[1]);
		close(g_fd);
		child_full_lifecycle(c2p[1], p2c[0]);
	}
	close(c2p[1]);
	close(p2c[0]);

	CHECK(read_token(c2p[0], '1') == 0, "phase 1 child ready");

	h_qlim = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_LIMITED);
	h_qinfo = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_INFORMATION);
	h_all = open_process_cid(g_fd, cid_of(pid), PROCESS_ALL_ACCESS);
	h_thrd = open_thread_cid(g_fd, cid_of(pid), cid_of(pid), THREAD_QUERY_LIMITED);
	CHECK(h_qlim && h_qinfo && h_all && h_thrd, "open valid test handles");

	/* Allowed access masks (including QUERY_LIMITED without VM_READ). */
	CHECK(verify_cmdline_exact(g_fd, h_qlim, k_cmd_unicode,
				   (uint16_t)sizeof(k_cmd_unicode)),
	      "remote QUERY_LIMITED query returns exact live UTF-16LE PEB command line");
	CHECK(verify_cmdline_exact(g_fd, h_qinfo, k_cmd_unicode,
				   (uint16_t)sizeof(k_cmd_unicode)),
	      "remote QUERY_INFORMATION query succeeds");
	CHECK(verify_cmdline_exact(g_fd, h_all, k_cmd_unicode,
				   (uint16_t)sizeof(k_cmd_unicode)),
	      "remote PROCESS_ALL_ACCESS query succeeds");

	/* Nobody gets a handle without any right. */
	CHECK(!open_process_cid(g_fd, cid_of(pid), 0U), "a handle without rights");
	/* Denied access masks. */
	for (size_t i = 0; i < sizeof(denied_masks) / sizeof(denied_masks[0]); i++) {
		uint64_t hd = open_process_cid(g_fd, cid_of(pid), denied_masks[i]);

		ret = 0x7777U;
		CHECK(hd != 0 &&
		      q_cmdline(g_fd, hd, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
		      ret == 0x7777U,
		      "handle without QUERY / QUERY_LIMITED is denied");
		close_handle(g_fd, hd);
	}

	/* Invalid, closed, kernel, and wrong-type handles. */
	h_closed = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_LIMITED);
	CHECK(h_closed != 0, "open handle to close");
	close_handle(g_fd, h_closed);
	CHECK(q_cmdline(g_fd, 0, buf, sizeof(buf), NULL) == STATUS_INVALID_HANDLE,
	      "NULL handle rejected");
	CHECK(q_cmdline(g_fd, h_closed, buf, sizeof(buf), NULL) == STATUS_INVALID_HANDLE,
	      "closed handle rejected");
	CHECK(q_cmdline(g_fd, 0x8000000000000004ULL, buf, sizeof(buf), NULL) ==
	      STATUS_INVALID_HANDLE,
	      "kernel handle rejected");
	CHECK(q_cmdline(g_fd, h_thrd, buf, sizeof(buf), NULL) == STATUS_OBJECT_TYPE_MISMATCH,
	      "thread handle rejected with OBJECT_TYPE_MISMATCH");
	close_handle(g_fd, h_thrd);

	/* Query-only enforcement via NtSetInformationProcess. */
	CHECK(s_cmdline(g_fd, h_all, buf, sizeof(buf)) == STATUS_INVALID_INFO_CLASS,
	      "NtSetInformationProcess class 60 rejected as query-only");

	/* Caller pointer / read-only / guard-page / wraparound negative probes. */
	need = (uint32_t)sizeof(struct unicode_string64) +
	       (uint32_t)sizeof(k_cmd_unicode) + 2U;
	ret = 0x4444U;
	CHECK(q_cmdline(g_fd, h_qlim, NULL, need, &ret) == STATUS_ACCESS_VIOLATION &&
	      ret == 0x4444U,
	      "NULL output buffer with sufficient length faults without modifying ReturnLength");
	CHECK(q_cmdline(g_fd, h_qlim, (void *)1, need, NULL) == STATUS_ACCESS_VIOLATION,
	      "unmapped low output buffer faults");
	CHECK(q_cmdline(g_fd, h_qlim, (void *)(uintptr_t)0xFFFFFFFFFFFFFFF8ULL, need, NULL) ==
	      STATUS_ACCESS_VIOLATION,
	      "wraparound output buffer pointer faults");
	CHECK(q_cmdline(g_fd, h_qlim, NULL, 0, (uint32_t *)1) == STATUS_ACCESS_VIOLATION,
	      "bad ReturnLength pointer faults on sizing probe");
	memset(buf, 0xCC, sizeof(buf));
	CHECK(q_cmdline(g_fd, h_qlim, buf, need, (uint32_t *)1) == STATUS_ACCESS_VIOLATION &&
	      all_bytes(buf, sizeof(buf), 0xCC),
	      "bad ReturnLength pointer faults without touching output buffer");

	ro_page = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	straddle = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(ro_page != MAP_FAILED && straddle != MAP_FAILED, "alloc caller fault pages");
	if (ro_page != MAP_FAILED) {
		CHECK(mprotect(ro_page, pg, PROT_READ) == 0, "protect read-only page");
		CHECK(q_cmdline(g_fd, h_qlim, ro_page, need, NULL) == STATUS_ACCESS_VIOLATION,
		      "read-only output buffer faults");
		memset(buf, 0xDD, sizeof(buf));
		CHECK(q_cmdline(g_fd, h_qlim, buf, need, (uint32_t *)ro_page) ==
		      STATUS_ACCESS_VIOLATION && all_bytes(buf, sizeof(buf), 0xDD),
		      "read-only ReturnLength pointer faults without touching output buffer");
		munmap(ro_page, pg);
	}
	if (straddle != MAP_FAILED) {
		CHECK(mprotect(straddle + pg, pg, PROT_NONE) == 0, "protect caller guard page");
		CHECK(q_cmdline(g_fd, h_qlim, straddle + pg - 16, need, NULL) ==
		      STATUS_ACCESS_VIOLATION,
		      "caller output buffer straddling guard page faults");
		munmap(straddle, 2 * pg);
	}

	/* Phase 2: Empty command line. */
	CHECK(write_token(p2c[1], '2') == 0 && read_token(c2p[0], '2') == 0, "phase 2 sync");
	CHECK(verify_cmdline_exact(g_fd, h_qlim, NULL, 0),
	      "empty PEB CommandLine returns Length=0 MaximumLength=2 NUL-terminated string");

	/* Phase 3: Denormalized RTL_USER_PROCESS_PARAMETERS. */
	CHECK(write_token(p2c[1], '3') == 0 && read_token(c2p[0], '3') == 0, "phase 3 sync");
	CHECK(verify_cmdline_exact(g_fd, h_qlim, k_cmd_denorm, (uint16_t)sizeof(k_cmd_denorm)),
	      "live denormalized RTL_USER_PROCESS_PARAMETERS resolves relative Buffer offset");

	/* Phase 4: Multi-page non-NUL-terminated string flush against guard page. */
	CHECK(write_token(p2c[1], '4') == 0 && read_token(c2p[0], '4') == 0, "phase 4 sync");
	multi_expected = malloc(multi_bytes);
	CHECK(multi_expected != NULL, "alloc multi-page expected buffer");
	if (multi_expected) {
		fill_multipage_cmd(multi_expected, multi_wchars);
		CHECK(verify_cmdline_exact(g_fd, h_qlim, multi_expected, multi_bytes),
		      "multi-page non-NUL-terminated string flush against guard page succeeds");
		free(multi_expected);
	}

	/* Phases 5..14: Malformed remote PEB / ProcessParameters negative probes. */
	{
		const struct {
			char tok;
			int32_t expect;
			const char *desc;
		} cases[] = {
			{ '5', STATUS_UNSUCCESSFUL,     "NULL PEB->ProcessParameters rejected" },
			{ '6', STATUS_PARTIAL_COPY,     "PROT_NONE ProcessParameters rejected" },
			{ '7', STATUS_PARTIAL_COPY,     "kernel-VA ProcessParameters rejected" },
			{ '8', STATUS_UNSUCCESSFUL,     "odd CommandLine.Length rejected" },
			{ '9', STATUS_UNSUCCESSFUL,     "Length > MaximumLength rejected" },
			{ 'A', STATUS_INTEGER_OVERFLOW, "0xFFFE Length overflow rejected" },
			{ 'B', STATUS_UNSUCCESSFUL,     "non-zero Length with NULL Buffer rejected" },
			{ 'C', STATUS_PARTIAL_COPY,     "kernel-VA CommandLine.Buffer rejected" },
			{ 'D', STATUS_PARTIAL_COPY,     "denormalized Buffer u64 wraparound rejected" },
			{ 'E', STATUS_PARTIAL_COPY,     "CommandLine.Buffer straddling guard page rejected" },
		};

		for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
			ret = 0x6666U;
			CHECK(write_token(p2c[1], cases[i].tok) == 0 &&
			      read_token(c2p[0], cases[i].tok) == 0, "malformed phase sync");
			CHECK(q_cmdline(g_fd, h_qlim, buf, sizeof(buf), &ret) == cases[i].expect &&
			      ret == 0x6666U,
			      cases[i].desc);
			CHECK(q_cmdline(g_fd, h_qlim, NULL, 0, &ret) == cases[i].expect &&
			      ret == 0x6666U,
			      "malformed target rejected on sizing probe without fake ReturnLength");
		}
	}

	/* Phase 15: Unregistered after closing registration fd while process stays alive. */
	CHECK(write_token(p2c[1], 'F') == 0 && read_token(c2p[0], 'F') == 0, "phase 15 sync");
	ret = 0x8888U;
	CHECK(q_cmdline(g_fd, h_qlim, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
	      ret == 0x8888U,
	      "unregistered process after closing registration fd is denied");

	/* Phase 16: Exited child queried through retained handle. */
	CHECK(write_token(p2c[1], 'G') == 0, "release full lifecycle child");
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "reap full lifecycle child");
	ret = 0x9999U;
	CHECK(q_cmdline(g_fd, h_qlim, buf, sizeof(buf), &ret) == STATUS_PROCESS_IS_TERMINATING &&
	      ret == 0x9999U,
	      "exited child returns STATUS_PROCESS_IS_TERMINATING on retained handle");

	close_handle(g_fd, h_qlim);
	close_handle(g_fd, h_qinfo);
	close_handle(g_fd, h_all);
	close(c2p[0]);
	close(p2c[1]);
}

/* Shared state inside the exited-leader child process (no leader-stack references). */
struct leader_exit_state {
	int cfd;
	int c2p_w;
	int p2c_r;
	uint64_t leader_th;
};

static struct leader_exit_state g_leader_state;

static void *exited_leader_worker(void *unused)
{
	int64_t limit = -30000000LL; /* 3 seconds relative */

	(void)unused;
	/* Wait for kernel exit probe to retire the thread group leader, then allow exit_mm. */
	CHILD_CHECK(svc_call(g_leader_state.cfd, g_wait1, g_leader_state.leader_th, 0,
			     PTR(&limit), 0, 0) == STATUS_WAIT_0);
	usleep(20000);
	close_handle(g_leader_state.cfd, g_leader_state.leader_th);

	/* Self query from live worker thread after group leader exited. */
	CHILD_CHECK(verify_cmdline_exact(g_leader_state.cfd, CURRENT_PROCESS,
					 k_cmd_leader, (uint16_t)sizeof(k_cmd_leader)));

	CHILD_CHECK(write_token(g_leader_state.c2p_w, '3') == 0);
	CHILD_CHECK(read_token(g_leader_state.p2c_r, '4') == 0);
	close(g_leader_state.cfd);
	_exit(0);
}

static void run_exited_leader_test(void)
{
	int c2p[2], p2c[2], status = 0;
	pid_t pid;
	uint64_t h_before, h_after;
	uint8_t buf[256];

	CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipes for exited-leader child");
	pid = fork();
	CHECK(pid >= 0, "fork exited-leader child");
	if (pid == 0) {
		size_t pg = (size_t)sysconf(_SC_PAGESIZE);
		uint8_t *peb, *params;
		pthread_t worker;
		pthread_attr_t attr;

		alarm(10);
		close(c2p[0]);
		close(p2c[1]);
		close(g_fd);

		g_leader_state.cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		g_leader_state.c2p_w = c2p[1];
		g_leader_state.p2c_r = p2c[0];
		CHILD_CHECK(g_leader_state.cfd >= 0);

		peb = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		params = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHILD_CHECK(peb != MAP_FAILED && params != MAP_FAILED);

		memcpy(params + 0x100, k_cmd_leader, sizeof(k_cmd_leader));
		put_u32(params + PARAMS_FLAGS_OFF, PARAMS_NORMALIZED);
		put_us64(params + PARAMS_CMDLINE_OFF,
			 (uint16_t)sizeof(k_cmd_leader),
			 (uint16_t)(sizeof(k_cmd_leader) + 2U),
			 PTR(params + 0x100));
		put_u64(peb + PEB_PROC_PARAMS_OFF, PTR(params));
		register_proc_peb(g_leader_state.cfd, peb, "leader_exit.exe");

		g_leader_state.leader_th = open_thread_cid(g_leader_state.cfd, cid_of(getpid()),
							   cid_of(getpid()),
							   SYNCHRONIZE | THREAD_QUERY_LIMITED);
		CHILD_CHECK(g_leader_state.leader_th != 0);

		CHILD_CHECK(write_token(c2p[1], '1') == 0 && read_token(p2c[0], '2') == 0);

		CHILD_CHECK(pthread_attr_init(&attr) == 0);
		CHILD_CHECK(pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0);
		CHILD_CHECK(pthread_create(&worker, &attr, exited_leader_worker, NULL) == 0);
		pthread_attr_destroy(&attr);

		/* Exit only the thread group leader; worker thread keeps the process live. */
		syscall(SYS_exit, 0);
		_exit(99);
	}
	close(c2p[1]);
	close(p2c[0]);

	CHECK(read_token(c2p[0], '1') == 0, "exited-leader child ready before leader exit");
	h_before = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_LIMITED);
	CHECK(h_before != 0, "open handle before leader exit");
	CHECK(verify_cmdline_exact(g_fd, h_before, k_cmd_leader, (uint16_t)sizeof(k_cmd_leader)),
	      "query succeeds before leader exits");

	CHECK(write_token(p2c[1], '2') == 0 && read_token(c2p[0], '3') == 0,
	      "leader exited and worker self-query passed");

	/* Retained handle opened before leader exit must still read live PEB. */
	CHECK(verify_cmdline_exact(g_fd, h_before, k_cmd_leader, (uint16_t)sizeof(k_cmd_leader)),
	      "retained handle succeeds after thread group leader exits");

	/* Fresh handle opened after leader exit must also read live PEB. */
	h_after = open_process_cid(g_fd, cid_of(pid), PROCESS_QUERY_LIMITED);
	CHECK(h_after != 0, "open fresh handle after leader exit");
	CHECK(verify_cmdline_exact(g_fd, h_after, k_cmd_leader, (uint16_t)sizeof(k_cmd_leader)),
	      "fresh handle opened after leader exit succeeds");

	CHECK(write_token(p2c[1], '4') == 0, "release worker thread");
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "reap exited-leader child");

	CHECK(q_cmdline(g_fd, h_before, buf, sizeof(buf), NULL) == STATUS_PROCESS_IS_TERMINATING &&
	      q_cmdline(g_fd, h_after, buf, sizeof(buf), NULL) == STATUS_PROCESS_IS_TERMINATING,
	      "both handles report STATUS_PROCESS_IS_TERMINATING after last thread exits");

	close_handle(g_fd, h_before);
	close_handle(g_fd, h_after);
	close(c2p[0]);
	close(p2c[1]);
}

int main(void)
{
	uint8_t buf[256];
	uint32_t ret = 0x1234U;
	uint64_t h_sys;

	/* A failed peer assertion must not keep the parent from reaping it. */
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
		return 1;
	alarm(25);
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	g_open_proc = svc_lookup(g_fd, "NtOpenProcess");
	g_open_thrd = svc_lookup(g_fd, "NtOpenThread");
	g_q_proc = svc_lookup(g_fd, "NtQueryInformationProcess");
	g_s_proc = svc_lookup(g_fd, "NtSetInformationProcess");
	g_wait1 = svc_lookup(g_fd, "NtWaitForSingleObject");
	CHECK(g_open_proc >= 0 && g_open_thrd >= 0 && g_q_proc >= 0 &&
	      g_s_proc >= 0 && g_wait1 >= 0,
	      "lookup required NT process/thread services");
	if (g_fail) {
		close(g_fd);
		return 1;
	}

	/* Negative probe: unregistered self must be denied (never /proc/self/cmdline). */
	CHECK(q_cmdline(g_fd, CURRENT_PROCESS, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
	      ret == 0x1234U,
	      "unregistered self query denied without modifying ReturnLength");

	/* Negative probe: NT System process (CID 4) has no user PEB ProcessParameters. */
	h_sys = open_process_cid(g_fd, 4ULL, PROCESS_QUERY_LIMITED);
	CHECK(h_sys != 0, "open NT System process handle");
	ret = 0x2345U;
	CHECK(q_cmdline(g_fd, h_sys, buf, sizeof(buf), &ret) == STATUS_ACCESS_DENIED &&
	      ret == 0x2345U,
	      "NT System process denied for ProcessCommandLineInformation");
	close_handle(g_fd, h_sys);

	run_unregistered_child_test();
	run_full_lifecycle_test();
	run_exited_leader_test();

	close(g_fd);
	if (g_fail) {
		fprintf(stderr, "FAIL process_command: %d passed, %d failed\n", g_pass, g_fail);
		return 1;
	}
	printf("PASS process_command: %d checks\n", g_pass);
	return 0;
}
