/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hello_win32.exe: Genuine x86_64 Windows PE64 Win32 executable importing
 * standard kernel32.dll APIs, talking directly to hello_drv.sys via
 * CreateFileA("\\.\GlassboneHello") + DeviceIoControl — zero VM, zero Wine!
 */
#include <stdint.h>
#include <stddef.h>

#define DECLSPEC_IMPORT __declspec(dllimport)

DECLSPEC_IMPORT void *GetStdHandle(uint32_t nStdHandle);
DECLSPEC_IMPORT int   WriteFile(void *h, const void *buf, uint32_t len, uint32_t *written, void *ov);
DECLSPEC_IMPORT void *CreateFileA(const char *path, uint32_t access, uint32_t share,
				  void *sec, uint32_t disp, uint32_t flags, void *tmpl);
DECLSPEC_IMPORT int   DeviceIoControl(void *h, uint32_t code,
				      void *in_buf, uint32_t in_len,
				      void *out_buf, uint32_t out_len,
				      uint32_t *bytes_ret, void *ov);
DECLSPEC_IMPORT int   CloseHandle(void *h);
DECLSPEC_IMPORT void *VirtualAlloc(void *addr, size_t size, uint32_t type, uint32_t prot);
DECLSPEC_IMPORT int   VirtualFree(void *addr, size_t size, uint32_t type);
DECLSPEC_IMPORT uint64_t GetTickCount64(void);
DECLSPEC_IMPORT uint32_t GetCurrentProcessId(void);
DECLSPEC_IMPORT void  ExitProcess(uint32_t code);

static size_t slen(const char *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

static void wprint(void *hOut, const char *s)
{
	uint32_t w = 0;

	WriteFile(hOut, s, (uint32_t)slen(s), &w, NULL);
}

static void wprint_u64(void *hOut, uint64_t v)
{
	char buf[24];
	int i = 23;

	buf[i] = '\0';
	if (v == 0) {
		buf[--i] = '0';
	} else {
		while (v > 0 && i > 0) {
			buf[--i] = (char)('0' + (v % 10));
			v /= 10;
		}
	}
	wprint(hOut, &buf[i]);
}

uint32_t mainCRTStartup(void)
{
	void *hOut = GetStdHandle(0xFFFFFFF5U); /* STD_OUTPUT_HANDLE */
	uint32_t pid = GetCurrentProcessId();
	uint64_t ticks = GetTickCount64();
	char *buf;
	void *hDev;

	wprint(hOut, "=== hello_win32.exe (Win32 kernel32.dll PE64, Zero VM, Zero Wine) ===\n");
	wprint(hOut, "  PID="); wprint_u64(hOut, pid);
	wprint(hOut, "  GetTickCount64="); wprint_u64(hOut, ticks); wprint(hOut, " ms\n");

	buf = (char *)VirtualAlloc(NULL, 4096, 0x3000, 0x04);
	if (buf) {
		buf[0] = 'O'; buf[1] = 'K'; buf[2] = '\0';
		wprint(hOut, "  VirtualAlloc(4096) -> "); wprint(hOut, buf); wprint(hOut, "\n");
		VirtualFree(buf, 4096, 0x8000);
	}

	hDev = CreateFileA("\\\\.\\GlassboneHello", 0xC0000000U, 0, NULL, 3, 0, NULL);
	if (hDev != (void *)(uintptr_t)-1) {
		char in_msg[] = "Win32 CreateFileA+DeviceIoControl from hello_win32.exe!";
		char reply[256] = {0};
		uint32_t ret = 0;

		if (DeviceIoControl(hDev, 0x00222000U, in_msg, sizeof(in_msg),
				    reply, sizeof(reply) - 1, &ret, NULL)) {
			wprint(hOut, "  DeviceIoControl(\\Device\\GlassboneHello) -> \"");
			wprint(hOut, reply);
			wprint(hOut, "\"\n");
		}
		CloseHandle(hDev);
	} else {
		wprint(hOut, "  Device \\\\.\\GlassboneHello not loaded (load hello_drv.sys first)\n");
	}

	ExitProcess(0);
	return 0;
}
