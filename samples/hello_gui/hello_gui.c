/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hello_gui.exe: Genuine x86_64 Windows GUI-subsystem PE64 executable
 * (-Wl,--subsystem,windows) using standard Win32 USER32 + GDI32 + KERNEL32 + WS2_32.
 *
 * Opens a real native Linux Wayland desktop window via Glassbone (zero VM, zero Wine),
 * queries the live Linux hostname and calls hello_drv.sys in Linux Ring 0 via
 * CreateFileA("\\.\GlassboneHello") + DeviceIoControl, and renders the live result
 * with Win32 GDI32.
 */
#include <stdint.h>
#include <stddef.h>

#define DECLSPEC_IMPORT __declspec(dllimport)
#define RGB(r, g, b) ((uint32_t)(((uint8_t)(r)) | ((uint16_t)((uint8_t)(g)) << 8) | (((uint32_t)(uint8_t)(b)) << 16)))

#define WM_CREATE      0x0001U
#define WM_DESTROY     0x0002U
#define WM_PAINT       0x000FU
#define WM_CLOSE       0x0010U
#define WM_KEYDOWN     0x0100U
#define WM_LBUTTONDOWN 0x0201U
#define VK_ESCAPE      0x1BU
#define TRANSPARENT    1
#define WS_OVERLAPPEDWINDOW 0x00CF0000U
#define SW_SHOW        5

typedef struct { int32_t left, top, right, bottom; } RECT;

typedef struct {
	uint32_t cbSize;
	uint32_t style;
	intptr_t (*lpfnWndProc)(void *, uint32_t, uintptr_t, intptr_t);
	int32_t  cbClsExtra;
	int32_t  cbWndExtra;
	void    *hInstance;
	void    *hIcon;
	void    *hCursor;
	void    *hbrBackground;
	const uint16_t *lpszMenuName;
	const uint16_t *lpszClassName;
	void    *hIconSm;
} WNDCLASSEXW;

typedef struct {
	void     *hwnd;
	uint32_t  message;
	uint32_t  _pad0;
	uintptr_t wParam;
	intptr_t  lParam;
	uint32_t  time;
	int32_t   pt_x;
	int32_t   pt_y;
	uint32_t  _pad1;
} MSG;

typedef struct {
	void    *hdc;
	int32_t  fErase;
	RECT     rcPaint;
	int32_t  fRestore;
	int32_t  fIncUpdate;
	uint8_t  rgbReserved[32];
} PAINTSTRUCT;

DECLSPEC_IMPORT uint16_t RegisterClassExW(const WNDCLASSEXW *wc);
DECLSPEC_IMPORT void    *CreateWindowExW(uint32_t ex, const uint16_t *cls, const uint16_t *title,
					 uint32_t style, int32_t x, int32_t y, int32_t w, int32_t h,
					 void *parent, void *menu, void *inst, void *param);
DECLSPEC_IMPORT int32_t  ShowWindow(void *hwnd, int32_t cmd);
DECLSPEC_IMPORT int32_t  UpdateWindow(void *hwnd);
DECLSPEC_IMPORT int32_t  InvalidateRect(void *hwnd, const RECT *r, int32_t erase);
DECLSPEC_IMPORT int32_t  GetClientRect(void *hwnd, RECT *r);
DECLSPEC_IMPORT void    *BeginPaint(void *hwnd, PAINTSTRUCT *ps);
DECLSPEC_IMPORT int32_t  EndPaint(void *hwnd, const PAINTSTRUCT *ps);
DECLSPEC_IMPORT int32_t  FillRect(void *hdc, const RECT *r, void *hbr);
DECLSPEC_IMPORT void     PostQuitMessage(int32_t code);
DECLSPEC_IMPORT int32_t  DestroyWindow(void *hwnd);
DECLSPEC_IMPORT intptr_t DefWindowProcW(void *hwnd, uint32_t msg, uintptr_t wp, intptr_t lp);
DECLSPEC_IMPORT int32_t  GetMessageW(MSG *msg, void *hwnd, uint32_t min, uint32_t max);
DECLSPEC_IMPORT int32_t  TranslateMessage(const MSG *msg);
DECLSPEC_IMPORT intptr_t DispatchMessageW(const MSG *msg);
DECLSPEC_IMPORT void    *LoadCursorW(void *inst, const uint16_t *name);

DECLSPEC_IMPORT void    *CreateSolidBrush(uint32_t color);
DECLSPEC_IMPORT void    *CreatePen(int32_t style, int32_t width, uint32_t color);
DECLSPEC_IMPORT void    *CreateFontW(int32_t h, int32_t w, int32_t esc, int32_t ori, int32_t wt,
				     uint32_t it, uint32_t ul, uint32_t so, uint32_t cs,
				     uint32_t op, uint32_t cp, uint32_t q, uint32_t pf, const uint16_t *face);
DECLSPEC_IMPORT void    *SelectObject(void *hdc, void *obj);
DECLSPEC_IMPORT int32_t  DeleteObject(void *obj);
DECLSPEC_IMPORT uint32_t SetTextColor(void *hdc, uint32_t color);
DECLSPEC_IMPORT int32_t  SetBkMode(void *hdc, int32_t mode);
DECLSPEC_IMPORT int32_t  Rectangle(void *hdc, int32_t l, int32_t t, int32_t r, int32_t b);
DECLSPEC_IMPORT int32_t  TextOutA(void *hdc, int32_t x, int32_t y, const char *s, int32_t len);

DECLSPEC_IMPORT void    *GetModuleHandleW(const uint16_t *name);
DECLSPEC_IMPORT uint32_t GetCurrentProcessId(void);
DECLSPEC_IMPORT uint64_t GetTickCount64(void);
DECLSPEC_IMPORT void    *CreateFileA(const char *path, uint32_t acc, uint32_t share,
				     void *sec, uint32_t disp, uint32_t flags, void *tmpl);
DECLSPEC_IMPORT int32_t  DeviceIoControl(void *h, uint32_t code, void *inb, uint32_t inl,
					 void *outb, uint32_t outl, uint32_t *ret, void *ov);
DECLSPEC_IMPORT int32_t  CloseHandle(void *h);
DECLSPEC_IMPORT void     ExitProcess(uint32_t code);

DECLSPEC_IMPORT int32_t  WSAStartup(uint16_t ver, void *wsa_data);
DECLSPEC_IMPORT int32_t  GetHostNameW(uint16_t *name, int32_t len);

static char g_drv_reply[256] = "hello_drv.sys not loaded (load via gbctl)";
static char g_hostname[128] = "unknown";
static uint32_t g_clicks = 0;

static int32_t cstrlen(const char *s)
{
	int32_t n = 0;

	while (s[n])
		n++;
	return n;
}

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s)
{
	while (*s && pos + 1 < cap)
		dst[pos++] = *s++;
	dst[pos] = '\0';
	return pos;
}

static size_t append_u64(char *dst, size_t cap, size_t pos, uint64_t v)
{
	char tmp[24];
	int n = 0;

	if (v == 0) {
		tmp[n++] = '0';
	} else {
		while (v > 0 && n < 24) {
			tmp[n++] = (char)('0' + (v % 10));
			v /= 10;
		}
	}
	while (n > 0 && pos + 1 < cap)
		dst[pos++] = tmp[--n];
	dst[pos] = '\0';
	return pos;
}

static void query_ring0_driver(void)
{
	void *h = CreateFileA("\\\\.\\GlassboneHello", 0xC0000000U, 0, NULL, 3, 0, NULL);

	if (h != (void *)(uintptr_t)-1) {
		char req[] = "hello_gui.exe (Win32 GUI on Linux Wayland)";
		uint32_t ret = 0;

		if (DeviceIoControl(h, 0x00222000U, req, sizeof(req),
				    g_drv_reply, sizeof(g_drv_reply) - 1, &ret, NULL)) {
			g_drv_reply[ret < sizeof(g_drv_reply) ? ret : sizeof(g_drv_reply) - 1] = '\0';
		}
		CloseHandle(h);
	}
}

static void query_hostname(void)
{
	uint8_t wsa[408];
	uint16_t wname[128];

	WSAStartup(0x0202, wsa);
	if (GetHostNameW(wname, 128) == 0) {
		int i = 0;

		while (i < 127 && wname[i] != 0) {
			g_hostname[i] = (wname[i] < 128) ? (char)wname[i] : '?';
			i++;
		}
		g_hostname[i] = '\0';
	}
}

static void draw_line(void *hdc, int32_t x, int32_t y, const char *s)
{
	TextOutA(hdc, x, y, s, cstrlen(s));
}

static intptr_t WndProc(void *hwnd, uint32_t msg, uintptr_t wp, intptr_t lp)
{
	if (msg == WM_CREATE) {
		query_hostname();
		query_ring0_driver();
		return 0;
	}

	if (msg == WM_LBUTTONDOWN) {
		g_clicks++;
		query_ring0_driver();
		InvalidateRect(hwnd, NULL, 1);
		return 0;
	}

	if (msg == WM_KEYDOWN && wp == VK_ESCAPE) {
		DestroyWindow(hwnd);
		return 0;
	}

	if (msg == WM_PAINT) {
		PAINTSTRUCT ps;
		RECT rc;
		void *hdc = BeginPaint(hwnd, &ps);
		void *bg_br = CreateSolidBrush(RGB(22, 24, 29));
		void *card_br = CreateSolidBrush(RGB(32, 35, 42));
		void *accent_br = CreateSolidBrush(RGB(255, 122, 26));
		void *ok_br = CreateSolidBrush(RGB(38, 166, 91));
		void *border_pen = CreatePen(0, 1, RGB(58, 63, 75));
		void *title_font = CreateFontW(24, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, NULL);
		void *body_font = CreateFontW(14, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, NULL);
		char line[256];
		size_t p;

		GetClientRect(hwnd, &rc);
		FillRect(hdc, &rc, bg_br);

		/* Top accent bar */
		{
			RECT bar = { 0, 0, rc.right, 5 };

			FillRect(hdc, &bar, accent_br);
		}

		SetBkMode(hdc, TRANSPARENT);

		/* Header */
		SelectObject(hdc, title_font);
		SetTextColor(hdc, RGB(244, 246, 250));
		draw_line(hdc, 28, 26, "GLASSBONE");

		SelectObject(hdc, body_font);
		SetTextColor(hdc, RGB(255, 138, 52));
		draw_line(hdc, 28, 52, "Native x86_64 Windows PE64 GUI (.exe) on Linux Wayland");

		/* Status badge */
		{
			RECT badge = { rc.right - 220, 26, rc.right - 28, 52 };

			FillRect(hdc, &badge, ok_br);
			SetTextColor(hdc, RGB(255, 255, 255));
			draw_line(hdc, rc.right - 208, 35, "ZERO VM  |  ZERO WINE");
		}

		/* Card 1: Runtime info */
		SelectObject(hdc, card_br);
		SelectObject(hdc, border_pen);
		Rectangle(hdc, 28, 78, rc.right - 28, 198);

		SetTextColor(hdc, RGB(150, 160, 178));
		draw_line(hdc, 46, 94, "WINDOWS PE64 PROCESS CONTEXT");

		SetTextColor(hdc, RGB(230, 234, 242));
		p = 0;
		p = append_str(line, sizeof(line), p, "Subsystem : IMAGE_SUBSYSTEM_WINDOWS_GUI (USER32 + GDI32)");
		draw_line(hdc, 46, 118, line);

		p = 0;
		p = append_str(line, sizeof(line), p, "Host      : ");
		p = append_str(line, sizeof(line), p, g_hostname);
		p = append_str(line, sizeof(line), p, "   |   PID: ");
		p = append_u64(line, sizeof(line), p, GetCurrentProcessId());
		p = append_str(line, sizeof(line), p, "   |   Uptime: ");
		p = append_u64(line, sizeof(line), p, GetTickCount64());
		p = append_str(line, sizeof(line), p, " ms");
		draw_line(hdc, 46, 142, line);

		p = 0;
		p = append_str(line, sizeof(line), p, "Display   : Native Linux Wayland (wl_shm + xdg_toplevel)  |  Clicks: ");
		p = append_u64(line, sizeof(line), p, g_clicks);
		draw_line(hdc, 46, 166, line);

		/* Card 2: Live Ring-0 Windows .sys Driver Bridge */
		SelectObject(hdc, card_br);
		SelectObject(hdc, border_pen);
		Rectangle(hdc, 28, 218, rc.right - 28, 344);

		SetTextColor(hdc, RGB(255, 138, 52));
		draw_line(hdc, 46, 234, "LIVE RING-0 WINDOWS .SYS DRIVER BRIDGE (\\Device\\GlassboneHello)");

		SetTextColor(hdc, RGB(180, 238, 196));
		draw_line(hdc, 46, 264, g_drv_reply);

		SetTextColor(hdc, RGB(140, 148, 166));
		draw_line(hdc, 46, 304, "Path: hello_gui.exe -> glassbone.ko (NT 10.0 syscall) -> hello_drv.sys");

		/* Footer */
		SetTextColor(hdc, RGB(115, 122, 138));
		draw_line(hdc, 28, rc.bottom - 34, "Click window to send a live Ring-0 IOCTL   |   Press ESC or close button to exit");

		DeleteObject(bg_br);
		DeleteObject(card_br);
		DeleteObject(accent_br);
		DeleteObject(ok_br);
		DeleteObject(border_pen);
		DeleteObject(title_font);
		DeleteObject(body_font);
		EndPaint(hwnd, &ps);
		return 0;
	}

	if (msg == WM_DESTROY) {
		PostQuitMessage(0);
		return 0;
	}

	return DefWindowProcW(hwnd, msg, wp, lp);
}

uint32_t WinMainCRTStartup(void)
{
	static const uint16_t cls_name[] = L"GlassboneGuiClass";
	static const uint16_t title[] = L"Glassbone - Native Windows GUI on Linux Wayland";
	void *hinst = GetModuleHandleW(NULL);
	WNDCLASSEXW wc = {0};
	void *hwnd;
	MSG msg;

	wc.cbSize = sizeof(wc);
	wc.lpfnWndProc = WndProc;
	wc.hInstance = hinst;
	wc.hCursor = LoadCursorW(NULL, (const uint16_t *)32512);
	wc.lpszClassName = cls_name;
	RegisterClassExW(&wc);

	hwnd = CreateWindowExW(0, cls_name, title, WS_OVERLAPPEDWINDOW,
			       100, 100, 760, 400, NULL, NULL, hinst, NULL);
	if (!hwnd)
		ExitProcess(1);

	ShowWindow(hwnd, SW_SHOW);
	UpdateWindow(hwnd);

	while (GetMessageW(&msg, NULL, 0, 0) > 0) {
		TranslateMessage(&msg);
		DispatchMessageW(&msg);
	}

	ExitProcess((uint32_t)msg.wParam);
	return 0;
}
