// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises real Microsoft win32k.sys W32 SSDT (0x1000+) syscalls and GUI
 * process/thread callout conversion through GLASSBONE_IOC_W32_SYSCALL.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o w32_services w32_services.c
 * Needs cng.sys + win32k.sys (+ win32kbase.sys, win32kfull.sys,
 * win32kbase_rs.sys) loaded in glassbone.ko via `gbctl load-system-image`.
 */
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_INVALID_SYSTEM_SERVICE ((uint32_t)0xC000001CU)

/* Windows 11 26100 win32u.dll SSNs */
#define SSN_NTUSER_GET_THREAD_STATE  0x1000U
#define SSN_NTGDI_DELETE_OBJECT_APP  0x1020U
#define SSN_NTGDI_CREATE_BITMAP      0x1066U
#define SSN_NTGDI_CREATE_SOLID_BRUSH 0x10AAU
#define SSN_NTGDI_INIT               0x12EDU
#define SSN_OUT_OF_RANGE             0x1FFFU

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static int w32_call(uint32_t ssn, uint32_t nargs, const uint64_t *args, uint64_t *out_ret)
{
	struct gb_w32_syscall req;
	int rc;

	memset(&req, 0, sizeof(req));
	req.ssn = ssn;
	req.nargs = nargs;
	if (args && nargs > 0) {
		uint32_t n = nargs > GB_SERVICE_MAX_ARGS ? GB_SERVICE_MAX_ARGS : nargs;

		memcpy(req.args, args, n * sizeof(uint64_t));
	}
	rc = ioctl(g_fd, GLASSBONE_IOC_W32_SYSCALL, &req);
	if (out_ret)
		*out_ret = req.ret;
	return rc;
}

int main(void)
{
	struct gb_register_process reg;
	uint8_t *mem, *peb, *pp, *teb;
	uint64_t ret = 0, args[5], hbrush = 0, hbmp = 0, gdi_shared = 0;
	int rc;

	setvbuf(stdout, NULL, _IONBF, 0);

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}

	/*
	 * Map user-mode PEB, RTL_USER_PROCESS_PARAMETERS, and TEB (bound to
	 * GS_BASE) matching the layout gbexec creates for every Windows thread.
	 */
	mem = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) {
		perror("mmap peb/teb");
		close(g_fd);
		return 2;
	}
	memset(mem, 0, 0x4000);
	peb = mem;
	pp = mem + 0x1000;
	teb = mem + 0x2000;
	{
		uint16_t *wimg = (uint16_t *)(pp + 0x400);
		uint16_t *wdesk = (uint16_t *)(pp + 0x500);
		const char *img_s = "C:\\Windows\\System32\\w32_services.exe";
		const char *desk_s = "WinSta0\\Default";
		size_t i, img_len = strlen(img_s), desk_len = strlen(desk_s);

		for (i = 0; i <= img_len; i++)
			wimg[i] = (uint8_t)img_s[i];
		for (i = 0; i <= desk_len; i++)
			wdesk[i] = (uint8_t)desk_s[i];
		*(uint32_t *)(pp + 0x00) = 0x1000; /* MaximumLength */
		*(uint32_t *)(pp + 0x04) = 0x1000; /* Length */
		*(uint32_t *)(pp + 0x08) = 1;      /* RTL_USER_PROC_PARAMS_NORMALIZED */
		*(uint16_t *)(pp + 0x60) = (uint16_t)(img_len * 2);
		*(uint16_t *)(pp + 0x62) = (uint16_t)((img_len + 1) * 2);
		*(uint64_t *)(pp + 0x68) = (uint64_t)(uintptr_t)wimg;
		*(uint16_t *)(pp + 0x70) = (uint16_t)(img_len * 2);
		*(uint16_t *)(pp + 0x72) = (uint16_t)((img_len + 1) * 2);
		*(uint64_t *)(pp + 0x78) = (uint64_t)(uintptr_t)wimg;
		*(uint16_t *)(pp + 0xb0) = (uint16_t)(img_len * 2);
		*(uint16_t *)(pp + 0xb2) = (uint16_t)((img_len + 1) * 2);
		*(uint64_t *)(pp + 0xb8) = (uint64_t)(uintptr_t)wimg;
		*(uint16_t *)(pp + 0xc0) = (uint16_t)(desk_len * 2);
		*(uint16_t *)(pp + 0xc2) = (uint16_t)((desk_len + 1) * 2);
		*(uint64_t *)(pp + 0xc8) = (uint64_t)(uintptr_t)wdesk;
		*(uint64_t *)(peb + 0x20) = (uint64_t)(uintptr_t)pp;

		*(uint64_t *)(teb + 0x30) = (uint64_t)(uintptr_t)teb;
		*(uint64_t *)(teb + 0x40) = (uint64_t)getpid() << 2;
		*(uint64_t *)(teb + 0x48) = (uint64_t)gettid() << 2;
		*(uint64_t *)(teb + 0x60) = (uint64_t)(uintptr_t)peb;
		(void)syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)teb);
	}
	memset(&reg, 0, sizeof(reg));
	reg.peb_addr = (uint64_t)(uintptr_t)peb;
	reg.image_base = (uint64_t)(uintptr_t)peb;
	reg.image_size = 0x1000;
	snprintf(reg.image_path, sizeof(reg.image_path), "C:\\Windows\\System32\\w32_services.exe");
	snprintf(reg.command_line, sizeof(reg.command_line), "w32_services.exe");
	(void)ioctl(g_fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg);

	/* 1. Invalid SSN >= limit returns STATUS_INVALID_SYSTEM_SERVICE */
	rc = w32_call(SSN_OUT_OF_RANGE, 0, NULL, &ret);
	if (rc < 0 && errno == ENOSYS) {
		printf("SKIP win32k.sys W32 SSDT not loaded (ENOSYS)\n");
		close(g_fd);
		return 0;
	}
	check(rc == 0 && (uint32_t)ret == STATUS_INVALID_SYSTEM_SERVICE,
	      "out-of-range W32 SSN returns STATUS_INVALID_SYSTEM_SERVICE");

	/* 2. First real W32 syscall triggers GUI ProcessCallout + ThreadCallout + NtGdiInit */
	rc = w32_call(SSN_NTGDI_INIT, 0, NULL, &ret);
	gdi_shared = *(uint64_t *)(peb + 0xf8);
	printf("     NtGdiInit(0x%04x) -> rc=%d ret=0x%llx GdiSharedHandleTable=0x%llx\n",
	       SSN_NTGDI_INIT, rc, (unsigned long long)ret, (unsigned long long)gdi_shared);
	check(rc == 0 && ret == 1,
	      "NtGdiInit executes through real win32k.sys and returns TRUE");
	check(gdi_shared != 0,
	      "GdiProcessCallout mapped real GdiSharedHandleTable into PEB+0xf8");

	/* 3. Create & delete a real GDI solid brush through Ring-0 win32kbase.sys */
	args[0] = 0x00112233ULL; /* COLORREF RGB(0x33, 0x22, 0x11) */
	args[1] = 0;
	rc = w32_call(SSN_NTGDI_CREATE_SOLID_BRUSH, 2, args, &hbrush);
	printf("     NtGdiCreateSolidBrush(0x00112233) -> rc=%d hbrush=0x%llx\n",
	       rc, (unsigned long long)hbrush);
	check(rc == 0 && hbrush != 0,
	      "NtGdiCreateSolidBrush returns a live Ring-0 HBRUSH handle");
	if (hbrush) {
		args[0] = hbrush;
		rc = w32_call(SSN_NTGDI_DELETE_OBJECT_APP, 1, args, &ret);
		printf("     NtGdiDeleteObjectApp(0x%llx) -> rc=%d ret=0x%llx\n",
		       (unsigned long long)hbrush, rc, (unsigned long long)ret);
		check(rc == 0 && ret == 1,
		      "NtGdiDeleteObjectApp deletes the Ring-0 HBRUSH cleanly");
	}

	/* 4. Create & delete a real 64x64x32 GDI bitmap through Ring-0 win32kbase.sys */
	args[0] = 64; /* cx */
	args[1] = 64; /* cy */
	args[2] = 1;  /* cPlanes */
	args[3] = 32; /* cBitsPixel */
	args[4] = 0;  /* pjInit */
	rc = w32_call(SSN_NTGDI_CREATE_BITMAP, 5, args, &hbmp);
	printf("     NtGdiCreateBitmap(64,64,1,32) -> rc=%d hbmp=0x%llx\n",
	       rc, (unsigned long long)hbmp);
	check(rc == 0 && hbmp != 0,
	      "NtGdiCreateBitmap returns a live Ring-0 HBITMAP handle");
	if (hbmp) {
		args[0] = hbmp;
		rc = w32_call(SSN_NTGDI_DELETE_OBJECT_APP, 1, args, &ret);
		printf("     NtGdiDeleteObjectApp(0x%llx) -> rc=%d ret=0x%llx\n",
		       (unsigned long long)hbmp, rc, (unsigned long long)ret);
		check(rc == 0 && (uint32_t)ret == 1,
		      "NtGdiDeleteObjectApp deletes the Ring-0 HBITMAP cleanly");
	}

	/* 5. Real win32kfull.sys USER syscall: NtUserGetThreadState(THREADSTATE_CHANGEBITS=9) */
	args[0] = 9;
	rc = w32_call(SSN_NTUSER_GET_THREAD_STATE, 1, args, &ret);
	printf("     NtUserGetThreadState(9) -> rc=%d ret=0x%llx\n",
	       rc, (unsigned long long)ret);
	check(rc == 0, "NtUserGetThreadState(9) executes through real win32kfull.sys");

	close(g_fd);
	printf("%d failure(s)\n", g_failures);
	return g_failures ? 1 : 0;
}
