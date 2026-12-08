// SPDX-License-Identifier: GPL-2.0-only
/*
 * hello_dxgi.exe: Freestanding x86_64 Windows PE64 GUI + DXGI/D3D11 + Vulkan 1.3 demo.
 *
 * Imports directly from dxgi.dll, d3d11.dll, vulkan-1.dll, USER32.dll, GDI32.dll, KERNEL32.dll.
 * Renders a live 60 FPS rotating 3D neon wireframe cube via D3D11/DXGI Present +
 * crisp anti-aliased TrueType HUD text via FreeType-backed GDI32 on Linux Wayland.
 */
#include <stdint.h>

#undef WIN64
#define WIN64 __attribute__((ms_abi))
#define WS_OVERLAPPEDWINDOW 0x00CF0000u
#define CW_USEDEFAULT       ((int32_t)0x80000000u)
#define SW_SHOW             5
#define WM_DESTROY          0x0002u
#define WM_CLOSE            0x0010u
#define WM_KEYDOWN          0x0100u
#define VK_ESCAPE           0x1Bu
#define TRANSPARENT         1
#define PM_REMOVE           1u

typedef void    *HANDLE;
typedef void    *HWND;
typedef void    *HDC;
typedef void    *HFONT;
typedef void    *HMODULE;
typedef int32_t  HRESULT;
typedef uint16_t WCHAR;

typedef int64_t (WIN64 *WNDPROC)(HWND, uint32_t, uint64_t, int64_t);

typedef struct {
    uint32_t cbSize, style;
    WNDPROC  lpfnWndProc;
    int32_t  cbClsExtra, cbWndExtra;
    HMODULE  hInstance;
    HANDLE   hIcon, hCursor, hbrBackground;
    const WCHAR *lpszMenuName, *lpszClassName;
    HANDLE   hIconSm;
} WNDCLASSEXW;

typedef struct {
    HWND     hwnd;
    uint32_t message, _pad0;
    uint64_t wParam;
    int64_t  lParam;
    uint32_t time;
    int32_t  pt_x, pt_y, _pad1;
} MSG;

typedef struct {
    HDC     hdc;
    int32_t fErase;
    int32_t left, top, right, bottom;
    int32_t fRestore, fIncUpdate;
    uint8_t rgbReserved[32];
} PAINTSTRUCT;

typedef struct {
    uint32_t Width, Height, RefreshNum, RefreshDen, Format, ScanlineOrder, Scaling;
} DXGI_MODE_DESC;

typedef struct {
    uint32_t Count, Quality;
} DXGI_SAMPLE_DESC;

typedef struct {
    DXGI_MODE_DESC   BufferDesc;
    DXGI_SAMPLE_DESC SampleDesc;
    uint32_t         BufferUsage, BufferCount;
    HWND             OutputWindow;
    int32_t          Windowed;
    uint32_t         SwapEffect, Flags;
} DXGI_SWAP_CHAIN_DESC;

typedef struct {
    WCHAR    Description[128];
    uint32_t VendorId, DeviceId, SubSysId, Revision;
    uint64_t DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    uint32_t LuidLow;
    int32_t  LuidHigh;
    uint32_t Flags;
} DXGI_ADAPTER_DESC1;

typedef struct {
    void    *pData;
    uint32_t RowPitch, DepthPitch;
} D3D11_MAPPED_SUBRESOURCE;

typedef struct {
    uint32_t sType, _pad0;
    const void *pNext;
    uint32_t flags, _pad1;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount, _pad2;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount, _pad3;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

extern WIN64 uint16_t RegisterClassExW(const WNDCLASSEXW *);
extern WIN64 HWND     CreateWindowExW(uint32_t, const WCHAR *, const WCHAR *, uint32_t,
                                      int32_t, int32_t, int32_t, int32_t, HWND, HANDLE, HMODULE, void *);
extern WIN64 int32_t  ShowWindow(HWND, int32_t);
extern WIN64 int32_t  PeekMessageW(MSG *, HWND, uint32_t, uint32_t, uint32_t);
extern WIN64 int32_t  TranslateMessage(const MSG *);
extern WIN64 int64_t  DispatchMessageW(const MSG *);
extern WIN64 int64_t  DefWindowProcW(HWND, uint32_t, uint64_t, int64_t);
extern WIN64 void     PostQuitMessage(int32_t);
extern WIN64 HDC      GetDC(HWND);
extern WIN64 int32_t  ReleaseDC(HWND, HDC);
extern WIN64 HDC      BeginPaint(HWND, PAINTSTRUCT *);
extern WIN64 int32_t  EndPaint(HWND, const PAINTSTRUCT *);

extern WIN64 HFONT    CreateFontW(int32_t, int32_t, int32_t, int32_t, int32_t,
                                  uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                  uint32_t, uint32_t, uint32_t, const WCHAR *);
extern WIN64 HANDLE   SelectObject(HDC, HANDLE);
extern WIN64 int32_t  SetBkMode(HDC, int32_t);
extern WIN64 uint32_t SetTextColor(HDC, uint32_t);
extern WIN64 int32_t  TextOutW(HDC, int32_t, int32_t, const WCHAR *, int32_t);

extern WIN64 HMODULE  GetModuleHandleW(const WCHAR *);
extern WIN64 void     Sleep(uint32_t);
extern WIN64 void     ExitProcess(uint32_t) __attribute__((noreturn));

extern WIN64 HRESULT  CreateDXGIFactory1(const void *, void **);
extern WIN64 HRESULT  D3D11CreateDeviceAndSwapChain(
    void *, uint32_t, HMODULE, uint32_t, const uint32_t *, uint32_t, uint32_t,
    const DXGI_SWAP_CHAIN_DESC *, void **, void **, uint32_t *, void **);

extern WIN64 int32_t  vkEnumerateInstanceVersion(uint32_t *);
extern WIN64 int32_t  vkCreateInstance(const VkInstanceCreateInfo *, const void *, void **);
extern WIN64 void     vkDestroyInstance(void *, const void *);
extern WIN64 int32_t  vkEnumeratePhysicalDevices(void *, uint32_t *, void **);
extern WIN64 void     vkGetPhysicalDeviceProperties(void *, void *);

static int g_running = 1;

static int64_t WIN64 WndProc(HWND hwnd, uint32_t msg, uint64_t wp, int64_t lp)
{
    if (msg == WM_CLOSE || msg == WM_DESTROY || (msg == WM_KEYDOWN && wp == VK_ESCAPE)) {
        g_running = 0;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void zero_mem(void *p, uint32_t n)
{
    uint8_t *b = (uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = 0;
}

static float approx_sin(float x)
{
    const float PI = 3.14159265f;
    while (x > PI) x -= 2.0f * PI;
    while (x < -PI) x += 2.0f * PI;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}

static float approx_cos(float x)
{
    return approx_sin(x + 1.57079633f);
}

static int wlen(const WCHAR *s)
{
    int n = 0;
    while (s[n]) n++;
    return n;
}

static int wappend(WCHAR *dst, int pos, int cap, const WCHAR *src)
{
    while (*src && pos + 1 < cap) dst[pos++] = *src++;
    dst[pos] = 0;
    return pos;
}

static int wappend_ascii(WCHAR *dst, int pos, int cap, const char *src)
{
    while (*src && pos + 1 < cap) dst[pos++] = (uint8_t)*src++;
    dst[pos] = 0;
    return pos;
}

static int wappend_u32(WCHAR *dst, int pos, int cap, uint32_t v)
{
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v && n < 15) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    }
    while (n > 0 && pos + 1 < cap) dst[pos++] = (WCHAR)tmp[--n];
    dst[pos] = 0;
    return pos;
}

static void draw_line(uint32_t *px, int w, int h, int x0, int y0, int x1, int y1, uint32_t col)
{
    int dx = x1 > x0 ? (x1 - x0) : (x0 - x1);
    int dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1));
    int sx = x0 < x1 ? 1 : -1;
    int sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (;;) {
        for (int oy = -1; oy <= 1; oy++) {
            for (int ox = -1; ox <= 1; ox++) {
                int xx = x0 + ox, yy = y0 + oy;
                if (xx >= 0 && xx < w && yy >= 0 && yy < h)
                    px[yy * w + xx] = col;
            }
        }
        if (x0 == x1 && y0 == y1) break;
        int e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

void WIN64 WinMainCRTStartup(void)
{
    const int W = 880, H = 520;
    HMODULE hInst = GetModuleHandleW((const WCHAR *)0);

    WNDCLASSEXW wc;
    zero_mem(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = u"GlassboneDxgiDemo";
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName,
        u"Glassbone Native Windows 3D (DXGI / D3D11 + Vulkan 1.3)",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, W, H,
        (HWND)0, (HANDLE)0, hInst, (void *)0);
    ShowWindow(hwnd, SW_SHOW);

    /* 1. Query Vulkan 1.3 via vulkan-1.dll */
    uint32_t vk_ver = 0;
    vkEnumerateInstanceVersion(&vk_ver);
    VkInstanceCreateInfo ci;
    zero_mem(&ci, sizeof(ci));
    ci.sType = 1;
    void *vk_inst = (void *)0;
    char vk_gpu[256];
    zero_mem(vk_gpu, sizeof(vk_gpu));
    if (vkCreateInstance(&ci, (void *)0, &vk_inst) == 0 && vk_inst) {
        uint32_t cnt = 1;
        void *phys = (void *)0;
        if (vkEnumeratePhysicalDevices(vk_inst, &cnt, &phys) == 0 && cnt > 0 && phys) {
            uint8_t props[832];
            zero_mem(props, sizeof(props));
            vkGetPhysicalDeviceProperties(phys, props);
            for (int i = 0; i < 255 && props[20 + i]; i++)
                vk_gpu[i] = (char)props[20 + i];
        }
        vkDestroyInstance(vk_inst, (void *)0);
    }

    /* 2. Query DXGI Adapter + Create D3D11 Device & SwapChain */
    WCHAR dxgi_gpu[128];
    zero_mem(dxgi_gpu, sizeof(dxgi_gpu));
    void *factory = (void *)0;
    if (CreateDXGIFactory1((void *)0, &factory) == 0 && factory) {
        void **fvtbl = *(void ***)factory;
        HRESULT (WIN64 *EnumAdapters1)(void *, uint32_t, void **) =
            (HRESULT (WIN64 *)(void *, uint32_t, void **))fvtbl[12];
        void *adapter = (void *)0;
        if (EnumAdapters1(factory, 0, &adapter) == 0 && adapter) {
            void **avtbl = *(void ***)adapter;
            HRESULT (WIN64 *GetDesc1)(void *, DXGI_ADAPTER_DESC1 *) =
                (HRESULT (WIN64 *)(void *, DXGI_ADAPTER_DESC1 *))avtbl[10];
            DXGI_ADAPTER_DESC1 desc;
            zero_mem(&desc, sizeof(desc));
            if (GetDesc1(adapter, &desc) == 0)
                wappend(dxgi_gpu, 0, 128, desc.Description);
        }
    }

    DXGI_SWAP_CHAIN_DESC scd;
    zero_mem(&scd, sizeof(scd));
    scd.BufferDesc.Width = (uint32_t)W;
    scd.BufferDesc.Height = (uint32_t)H;
    scd.BufferDesc.Format = 87;
    scd.SampleDesc.Count = 1;
    scd.BufferCount = 2;
    scd.OutputWindow = hwnd;
    scd.Windowed = 1;

    void *sc = (void *)0, *dev = (void *)0, *ctx = (void *)0;
    uint32_t fl = 0;
    if (D3D11CreateDeviceAndSwapChain((void *)0, 1, (HMODULE)0, 0, (void *)0, 0, 7,
                                      &scd, &sc, &dev, &fl, &ctx) != 0)
        ExitProcess(2);

    void **sc_vtbl  = *(void ***)sc;
    void **dev_vtbl = *(void ***)dev;
    void **ctx_vtbl = *(void ***)ctx;

    HRESULT (WIN64 *Present)(void *, uint32_t, uint32_t) =
        (HRESULT (WIN64 *)(void *, uint32_t, uint32_t))sc_vtbl[8];
    HRESULT (WIN64 *GetBuffer)(void *, uint32_t, const void *, void **) =
        (HRESULT (WIN64 *)(void *, uint32_t, const void *, void **))sc_vtbl[9];
    HRESULT (WIN64 *CreateRTV)(void *, void *, const void *, void **) =
        (HRESULT (WIN64 *)(void *, void *, const void *, void **))dev_vtbl[9];
    HRESULT (WIN64 *Map)(void *, void *, uint32_t, uint32_t, uint32_t, D3D11_MAPPED_SUBRESOURCE *) =
        (HRESULT (WIN64 *)(void *, void *, uint32_t, uint32_t, uint32_t, D3D11_MAPPED_SUBRESOURCE *))ctx_vtbl[14];
    void (WIN64 *Unmap)(void *, void *, uint32_t) =
        (void (WIN64 *)(void *, void *, uint32_t))ctx_vtbl[15];
    void (WIN64 *ClearRTV)(void *, void *, const float[4]) =
        (void (WIN64 *)(void *, void *, const float[4]))ctx_vtbl[50];

    void *backbuf = (void *)0, *rtv = (void *)0;
    GetBuffer(sc, 0, (void *)0, &backbuf);
    CreateRTV(dev, backbuf, (void *)0, &rtv);

    const float verts[8][3] = {
        {-1,-1,-1}, { 1,-1,-1}, { 1, 1,-1}, {-1, 1,-1},
        {-1,-1, 1}, { 1,-1, 1}, { 1, 1, 1}, {-1, 1, 1}
    };
    const int edges[12][2] = {
        {0,1},{1,2},{2,3},{3,0},{4,5},{5,6},{6,7},{7,4},{0,4},{1,5},{2,6},{3,7}
    };

    HFONT f_title = CreateFontW(-24, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, u"Noto Sans");
    HFONT f_body  = CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, u"Noto Sans");

    for (uint32_t frame = 0; frame < 360 && g_running; frame++) {
        MSG msg;
        while (PeekMessageW(&msg, (HWND)0, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        const float clear_col[4] = { 0.06f, 0.08f, 0.13f, 1.0f };
        ClearRTV(ctx, rtv, clear_col);

        D3D11_MAPPED_SUBRESOURCE mapped;
        zero_mem(&mapped, sizeof(mapped));
        if (Map(ctx, backbuf, 0, 4, 0, &mapped) == 0 && mapped.pData) {
            uint32_t *px = (uint32_t *)mapped.pData;
            float t = (float)frame * 0.035f;

            for (int y = 0; y < H; y++) {
                uint32_t r = 12u + (uint32_t)((H - y) * 10 / H);
                uint32_t g = 18u + (uint32_t)(y * 16 / H);
                uint32_t b = 30u + (uint32_t)(y * 32 / H);
                uint32_t c = 0xFF000000u | (r << 16) | (g << 8) | b;
                uint32_t *row = px + y * W;
                for (int x = 0; x < W; x++) row[x] = c;
            }
            for (int y = 0; y < 4; y++)
                for (int x = 0; x < W; x++)
                    px[y * W + x] = 0xFF38BDF8u;

            int sx[8], sy[8];
            float ca = approx_cos(t), sa = approx_sin(t);
            float cb = approx_cos(t * 0.67f), sb = approx_sin(t * 0.67f);
            for (int i = 0; i < 8; i++) {
                float x = verts[i][0], y = verts[i][1], z = verts[i][2];
                float x1 = x * ca - z * sa;
                float z1 = x * sa + z * ca;
                float y2 = y * cb - z1 * sb;
                float z2 = y * sb + z1 * cb + 3.6f;
                float scf = 340.0f / z2;
                sx[i] = (W / 2) + 170 + (int)(x1 * scf);
                sy[i] = (H / 2) + 35 + (int)(y2 * scf);
            }
            for (int e = 0; e < 12; e++) {
                uint32_t col = (e < 4) ? 0xFF38BDF8u : (e < 8) ? 0xFFA855F7u : 0xFF22D3EEu;
                draw_line(px, W, H, sx[edges[e][0]], sy[edges[e][0]],
                          sx[edges[e][1]], sy[edges[e][1]], col);
            }
            Unmap(ctx, backbuf, 0);
        }

        Present(sc, 0, 0);

        /* Anti-aliased TrueType HUD drawn via FreeType-backed GDI32 */
        HDC hdc = GetDC(hwnd);
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, f_title);
        SetTextColor(hdc, 0x00F9F5F1u);
        const WCHAR *title = u"Glassbone Native Windows 3D (DXGI / D3D11 + Vulkan)";
        TextOutW(hdc, 28, 24, title, wlen(title));

        SelectObject(hdc, f_body);
        SetTextColor(hdc, 0x00F8BD38u);
        WCHAR line[256];
        int p = wappend(line, 0, 256, u"DXGI Adapter: ");
        p = wappend(line, p, 256, dxgi_gpu);
        TextOutW(hdc, 28, 70, line, p);

        SetTextColor(hdc, 0x00FC84C0u);
        p = wappend(line, 0, 256, u"Vulkan ");
        p = wappend_u32(line, p, 256, (vk_ver >> 22) & 0x7Fu);
        p = wappend(line, p, 256, u".");
        p = wappend_u32(line, p, 256, (vk_ver >> 12) & 0x3FFu);
        p = wappend(line, p, 256, u" Bridge: ");
        p = wappend_ascii(line, p, 256, vk_gpu);
        TextOutW(hdc, 28, 96, line, p);

        SetTextColor(hdc, 0x00B8A394u);
        p = wappend(line, 0, 256, u"Zero VM  |  Zero Wine  |  FreeType Anti-Aliased Fonts  |  Frame #");
        p = wappend_u32(line, p, 256, frame + 1);
        TextOutW(hdc, 28, H - 38, line, p);
        ReleaseDC(hwnd, hdc);

        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        EndPaint(hwnd, &ps);
        Sleep(16);
    }

    ExitProcess(0);
}
