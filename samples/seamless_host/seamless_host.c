/*
 * Clean-room Glassbone Session-1 Desktop & Seamless Window Observer.
 *
 * Uses only standard Windows 11 user32/gdi32/kernel32 APIs inside Session 1
 * (WinSta0\Default) so hosted Windows applications remain completely unaware
 * of Linux/Wayland presentation:
 *   1. Publishes visible top-level HWNDs (in Z-order) to /run/glassbone/wm_state.bin
 *      so `gbctl display` renders each Win32 window as a native borderless Wayland
 *      window (and popups/menus as anchored xdg_popups).
 *   2. Executes focus, resize, close, restore, WM_NCHITTEST, and occluded-window
 *      PrintWindow capture commands posted by `gbctl display`.
 */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GB_WM_MAGIC         0x4742574Du
#define GB_WM_VERSION       1u
#define GB_WM_MAX_WINDOWS   64u
#define GB_WM_WIN_OFFSET    256u
#define GB_WM_CAP_OFFSET    65536u
#define GB_WM_CAP_CAP       (4u * 1024u * 1024u)
#define GB_WM_SHM_SIZE      (GB_WM_CAP_OFFSET + GB_WM_CAP_CAP)

#define GB_WM_FLAG_POPUP      (1u << 0)
#define GB_WM_FLAG_ICONIC     (1u << 1)
#define GB_WM_FLAG_MAXIMIZED  (1u << 2)
#define GB_WM_FLAG_TOOL       (1u << 3)
#define GB_WM_FLAG_FOREGROUND (1u << 4)
#define GB_WM_FLAG_RESIZABLE  (1u << 5)

#define GB_WM_CMD_NONE      0u
#define GB_WM_CMD_ACTIVATE  1u
#define GB_WM_CMD_RESIZE    2u
#define GB_WM_CMD_CLOSE     3u
#define GB_WM_CMD_RESTORE   4u
#define GB_WM_CMD_NCHITTEST 5u
#define GB_WM_CMD_CAPTURE   6u

typedef struct {
    uint32_t magic;
    uint32_t version;
    volatile uint32_t state_seq;
    uint32_t window_count;
    uint64_t foreground_hwnd;
    uint32_t screen_width;
    uint32_t screen_height;
    uint32_t agent_pid;
    uint32_t agent_tick_ms;
    volatile uint32_t cmd_seq;
    volatile uint32_t cmd_ack_seq;
    uint32_t cmd_op;
    int32_t  cmd_arg0;
    int32_t  cmd_arg1;
    int32_t  cmd_result;
    uint64_t cmd_hwnd;
    uint64_t cap_hwnd;
    uint32_t cap_width;
    uint32_t cap_height;
    uint32_t cap_seq;
    uint32_t cap_stride;
    uint8_t  reserved[160];
} GbWmHeader;

typedef struct {
    uint64_t hwnd;
    uint64_t owner_hwnd;
    uint32_t pid;
    uint32_t flags;
    int32_t  left;
    int32_t  top;
    int32_t  right;
    int32_t  bottom;
    uint32_t style;
    uint32_t ex_style;
    char     title[128];
    char     class_name[64];
    uint8_t  reserved[16];
} GbWmWindow;

typedef char check_hdr_sz[(sizeof(GbWmHeader) == 256) ? 1 : -1];
typedef char check_win_sz[(sizeof(GbWmWindow) == 256) ? 1 : -1];

typedef struct {
    GbWmWindow list[GB_WM_MAX_WINDOWS];
    uint32_t   count;
    HWND       fg;
    HWND       desktop;
    int        screen_w;
    int        screen_h;
} EnumState;

static void wide_to_utf8(const wchar_t *src, char *dst, int dst_cap) {
    if (!src || !dst || dst_cap <= 0) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, dst_cap, NULL, NULL);
    if (n <= 0) dst[0] = '\0';
    dst[dst_cap - 1] = '\0';
}

static int is_popup_class(const wchar_t *cls) {
    if (!cls || !cls[0]) return 0;
    return (_wcsicmp(cls, L"#32768") == 0 ||
            _wcsicmp(cls, L"ComboLBox") == 0 ||
            _wcsicmp(cls, L"DropDown") == 0 ||
            _wcsicmp(cls, L"tooltips_class32") == 0 ||
            _wcsicmp(cls, L"SysShadow") == 0);
}

static int is_system_helper_class(const wchar_t *cls) {
    if (!cls || !cls[0]) return 0;
    return (_wcsicmp(cls, L"#32769") == 0 ||
            _wcsicmp(cls, L"Progman") == 0 ||
            _wcsicmp(cls, L"WorkerW") == 0 ||
            _wcsicmp(cls, L"Default IME") == 0 ||
            _wcsicmp(cls, L"MSCTFIME UI") == 0 ||
            _wcsicmp(cls, L"IME") == 0 ||
            _wcsicmp(cls, L"CicMarshalWndClass") == 0);
}

static BOOL CALLBACK enum_windows_cb(HWND hwnd, LPARAM lp) {
    EnumState *st = (EnumState *)lp;
    if (st->count >= GB_WM_MAX_WINDOWS) return FALSE;
    if (hwnd == st->desktop) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;

    wchar_t cls_w[64] = {0};
    GetClassNameW(hwnd, cls_w, 63);
    if (is_system_helper_class(cls_w)) return TRUE;

    BOOL iconic = IsIconic(hwnd);
    RECT r = {0};
    if (!GetWindowRect(hwnd, &r)) return TRUE;
    int w = r.right - r.left;
    int h = r.bottom - r.top;

    if (!iconic) {
        if (w < 4 || h < 4) return TRUE;
        if (r.right <= 0 || r.bottom <= 0 || r.left >= st->screen_w || r.top >= st->screen_h) {
            return TRUE;
        }
    }

    DWORD style = (DWORD)GetWindowLongPtrW(hwnd, GWL_STYLE);
    DWORD exstyle = (DWORD)GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if (style & WS_CHILD) return TRUE;

    HWND owner = GetWindow(hwnd, GW_OWNER);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    wchar_t title_w[128] = {0};
    /* InternalGetWindowText reads tagWND->strName directly in win32k with zero cross-process SendMessage. */
    InternalGetWindowText(hwnd, title_w, 127);

    uint32_t flags = 0;
    if (iconic) flags |= GB_WM_FLAG_ICONIC;
    if (IsZoomed(hwnd)) flags |= GB_WM_FLAG_MAXIMIZED;
    if (hwnd == st->fg) flags |= GB_WM_FLAG_FOREGROUND;
    if (style & WS_THICKFRAME) flags |= GB_WM_FLAG_RESIZABLE;
    if ((exstyle & WS_EX_TOOLWINDOW) || (exstyle & WS_EX_NOACTIVATE)) {
        flags |= GB_WM_FLAG_TOOL;
    }

    /* Classify menus, dropdowns, tooltips, and borderless owned popups as xdg_popup. */
    int has_caption = (style & WS_CAPTION) == WS_CAPTION;
    if (is_popup_class(cls_w) ||
        ((style & WS_POPUP) && !has_caption && !(exstyle & WS_EX_APPWINDOW))) {
        flags |= GB_WM_FLAG_POPUP;
    }

    GbWmWindow *out = &st->list[st->count++];
    memset(out, 0, sizeof(*out));
    out->hwnd = (uint64_t)(uintptr_t)hwnd;
    out->owner_hwnd = (uint64_t)(uintptr_t)owner;
    out->pid = (uint32_t)pid;
    out->flags = flags;
    out->left = (int32_t)r.left;
    out->top = (int32_t)r.top;
    out->right = (int32_t)r.right;
    out->bottom = (int32_t)r.bottom;
    out->style = (uint32_t)style;
    out->ex_style = (uint32_t)exstyle;
    wide_to_utf8(title_w, out->title, sizeof(out->title));
    wide_to_utf8(cls_w, out->class_name, sizeof(out->class_name));
    return TRUE;
}

/*
 * PrintWindow is a synchronous cross-thread request (WM_PRINT / redirection
 * render) answered by the window's owning thread. A hung or dying owner never
 * answers, so the capture runs on a disposable worker thread that renders into
 * private memory. The publisher thread waits a bounded time, then abandons the
 * job and quarantines the HWND; the shared capture buffer is only written by
 * the publisher thread, so a late worker can never tear a newer capture.
 */
#define GB_CAPTURE_TIMEOUT_MS 400u
#define GB_CAPTURE_MAX_WEDGED 8u

typedef struct {
    volatile LONG refs;
    HANDLE done;
    HWND hwnd;
    int w;
    int h;
    uint8_t *pixels;
    int ok;
} CaptureJob;

typedef struct {
    HWND hwnd;
    CaptureJob *job;
} WedgedCapture;

static WedgedCapture g_wedged[GB_CAPTURE_MAX_WEDGED];
static HDESK g_desktop; /* workers bind the observed desktop before any GUI call */
static uint32_t g_wedged_count;

static void capture_job_release(CaptureJob *job) {
    if (InterlockedDecrement(&job->refs) != 0) return;
    if (job->done) CloseHandle(job->done);
    free(job->pixels);
    free(job);
}

/* Drop quarantine entries whose abandoned PrintWindow finally returned (or
 * whose window is gone: its worker unblocks once the owner is torn down). */
static void reap_wedged_captures(void) {
    uint32_t i = 0;
    while (i < g_wedged_count) {
        if (WaitForSingleObject(g_wedged[i].job->done, 0) == WAIT_OBJECT_0) {
            fprintf(stderr, "[seamless-host] capture hwnd=0x%llx recovered\n",
                    (unsigned long long)(uintptr_t)g_wedged[i].hwnd);
            fflush(stderr);
            capture_job_release(g_wedged[i].job);
            g_wedged[i] = g_wedged[--g_wedged_count];
            continue;
        }
        i++;
    }
}

static int capture_is_wedged(HWND hwnd) {
    for (uint32_t i = 0; i < g_wedged_count; i++) {
        if (g_wedged[i].hwnd == hwnd) return 1;
    }
    return 0;
}

static int render_hwnd_pixels(CaptureJob *job) {
    HWND hwnd = job->hwnd;
    int w = job->w;
    int h = job->h;
    HDC screen_dc = GetDC(NULL);
    if (!screen_dc) {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx rect=%dx%d GetDC gle=%lu\n",
                (unsigned long long)(uintptr_t)hwnd, w, h, GetLastError());
        fflush(stderr);
        return 0;
    }
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    if (!mem_dc) {
        DWORD gle = GetLastError();
        ReleaseDC(NULL, screen_dc);
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx rect=%dx%d CreateCompatibleDC gle=%lu\n",
                (unsigned long long)(uintptr_t)hwnd, w, h, gle);
        fflush(stderr);
        return 0;
    }

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down BGRA32 */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    HBITMAP dib = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    int ok = 0;
    if (dib && bits) {
        HGDIOBJ old = SelectObject(mem_dc, dib);
        DWORD gle2 = 0, gle0 = 0;
        /* Try WM_PRINT (0) first so capture does not block on synchronous DWM ALPC 0x80000007. */
        SetLastError(0);
        int pw0 = PrintWindow(hwnd, mem_dc, 0);
        gle0 = pw0 ? 0 : GetLastError();
        int pw2 = 0;
        ok = pw0;
        if (!ok) {
            SetLastError(0);
            pw2 = PrintWindow(hwnd, mem_dc, 2);
            gle2 = pw2 ? 0 : GetLastError();
            ok = pw2;
        }
        if (ok) {
            memcpy(job->pixels, bits, (size_t)w * 4u * (size_t)h);
        } else {
            fprintf(stderr,
                    "[seamless-host] capture failed hwnd=0x%llx rect=%dx%d pw2=%d(gle=%lu) pw0=%d(gle=%lu)\n",
                    (unsigned long long)(uintptr_t)hwnd, w, h, pw2, gle2, pw0, gle0);
            fflush(stderr);
        }
        SelectObject(mem_dc, old);
        DeleteObject(dib);
    } else {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx rect=%dx%d CreateDIBSection gle=%lu\n",
                (unsigned long long)(uintptr_t)hwnd, w, h, GetLastError());
        fflush(stderr);
    }
    DeleteDC(mem_dc);
    ReleaseDC(NULL, screen_dc);
    return ok;
}

static DWORD WINAPI capture_worker(LPVOID param) {
    CaptureJob *job = (CaptureJob *)param;
    job->ok = (g_desktop && SetThreadDesktop(g_desktop)) ? render_hwnd_pixels(job) : 0;
    MemoryBarrier();
    SetEvent(job->done);
    capture_job_release(job);
    return 0;
}

static int capture_hwnd_pixels(HWND hwnd, uint8_t *dst_buf, GbWmHeader *hdr) {
    reap_wedged_captures();
    if (!IsWindow(hwnd) || !IsWindowVisible(hwnd) || IsIconic(hwnd)) {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx invisible/iconic\n",
                (unsigned long long)(uintptr_t)hwnd);
        fflush(stderr);
        return 0;
    }
    /* An unanswered capture is still outstanding: the owner thread is not
     * servicing requests, so a second one would only park another worker. */
    if (capture_is_wedged(hwnd) || g_wedged_count >= GB_CAPTURE_MAX_WEDGED) {
        return 0;
    }
    RECT r = {0};
    if (!GetWindowRect(hwnd, &r)) {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx GetWindowRect gle=%lu\n",
                (unsigned long long)(uintptr_t)hwnd, GetLastError());
        fflush(stderr);
        return 0;
    }
    int w = r.right - r.left;
    int h = r.bottom - r.top;
    if (w <= 0 || h <= 0 || (uint64_t)w * (uint64_t)h * 4u > GB_WM_CAP_CAP) {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx rect=%dx%d invalid\n",
                (unsigned long long)(uintptr_t)hwnd, w, h);
        fflush(stderr);
        return 0;
    }

    CaptureJob *job = (CaptureJob *)calloc(1, sizeof(*job));
    if (!job) return 0;
    job->refs = 2; /* publisher + worker */
    job->hwnd = hwnd;
    job->w = w;
    job->h = h;
    job->pixels = (uint8_t *)malloc((size_t)w * 4u * (size_t)h);
    job->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!job->pixels || !job->done) {
        job->refs = 1;
        capture_job_release(job);
        return 0;
    }
    HANDLE th = CreateThread(NULL, 256u * 1024u, capture_worker, job,
                             STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!th) {
        fprintf(stderr, "[seamless-host] capture failed hwnd=0x%llx CreateThread gle=%lu\n",
                (unsigned long long)(uintptr_t)hwnd, GetLastError());
        fflush(stderr);
        job->refs = 1;
        capture_job_release(job);
        return 0;
    }
    CloseHandle(th);

    if (WaitForSingleObject(job->done, GB_CAPTURE_TIMEOUT_MS) != WAIT_OBJECT_0) {
        fprintf(stderr, "[seamless-host] capture hwnd=0x%llx rect=%dx%d unanswered after %ums; quarantined\n",
                (unsigned long long)(uintptr_t)hwnd, w, h, GB_CAPTURE_TIMEOUT_MS);
        fflush(stderr);
        g_wedged[g_wedged_count].hwnd = hwnd;
        g_wedged[g_wedged_count].job = job; /* keeps the publisher reference */
        g_wedged_count++;
        return 0;
    }
    MemoryBarrier();
    int ok = job->ok;
    if (ok) {
        uint32_t stride = (uint32_t)w * 4u;
        memcpy(dst_buf, job->pixels, (size_t)stride * (size_t)h);
        hdr->cap_hwnd = (uint64_t)(uintptr_t)hwnd;
        hdr->cap_width = (uint32_t)w;
        hdr->cap_height = (uint32_t)h;
        hdr->cap_stride = stride;
        hdr->cap_seq++;
    }
    capture_job_release(job);
    return ok;
}

static int32_t local_nchittest(HWND hwnd, int32_t sx, int32_t sy) {
    RECT wr = {0}, cr = {0};
    if (!GetWindowRect(hwnd, &wr)) return 0;
    if (sx < wr.left || sx >= wr.right || sy < wr.top || sy >= wr.bottom) return 0;

    DWORD style = (DWORD)GetWindowLongPtrW(hwnd, GWL_STYLE);
    int resizable = (style & WS_THICKFRAME) != 0;
    int border = 6;

    if (resizable && !IsZoomed(hwnd)) {
        int on_l = (sx - wr.left) < border;
        int on_r = (wr.right - sx) <= border;
        int on_t = (sy - wr.top) < border;
        int on_b = (wr.bottom - sy) <= border;
        if (on_t && on_l) return HTTOPLEFT;
        if (on_t && on_r) return HTTOPRIGHT;
        if (on_b && on_l) return HTBOTTOMLEFT;
        if (on_b && on_r) return HTBOTTOMRIGHT;
        if (on_l) return HTLEFT;
        if (on_r) return HTRIGHT;
        if (on_t) return HTTOP;
        if (on_b) return HTBOTTOM;
    }

    if ((style & WS_CAPTION) == WS_CAPTION) {
        POINT pt = {0, 0};
        int cap_bottom = wr.top + GetSystemMetrics(SM_CYCAPTION) + GetSystemMetrics(SM_CYFRAME);
        if (GetClientRect(hwnd, &cr) && ClientToScreen(hwnd, &pt) && pt.y > wr.top) {
            /* Exclude menu bar below caption if present. */
            if (pt.y < cap_bottom) cap_bottom = pt.y;
        }
        /* Keep the rightmost caption buttons (min/max/close) interactive inside win32k. */
        int btn_reserve = (style & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX)) ? 105 : 40;
        if (sy >= wr.top && sy < cap_bottom && sx < (wr.right - btn_reserve)) {
            return HTCAPTION;
        }
    }
    return HTCLIENT;
}

static void handle_command(GbWmHeader *hdr, uint8_t *cap_buf) {
    uint32_t seq = hdr->cmd_seq;
    if (seq == hdr->cmd_ack_seq) return;

    HWND hwnd = (HWND)(uintptr_t)hdr->cmd_hwnd;
    int32_t result = 0;
    switch (hdr->cmd_op) {
        case GB_WM_CMD_ACTIVATE:
            if (IsWindow(hwnd)) {
                if (IsIconic(hwnd)) ShowWindowAsync(hwnd, SW_RESTORE);
                SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_ASYNCWINDOWPOS);
                if (SetForegroundWindow(hwnd)) {
                    result = 1;
                } else {
                    HWND fg = GetForegroundWindow();
                    DWORD cur_tid = GetCurrentThreadId();
                    DWORD fg_tid = fg ? GetWindowThreadProcessId(fg, NULL) : 0;
                    if (fg_tid && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, TRUE)) {
                        BringWindowToTop(hwnd);
                        result = SetForegroundWindow(hwnd) ? 1 : 0;
                        AttachThreadInput(cur_tid, fg_tid, FALSE);
                    }
                }
            }
            break;
        case GB_WM_CMD_RESIZE:
            if (IsWindow(hwnd) && hdr->cmd_arg0 > 0 && hdr->cmd_arg1 > 0) {
                result = SetWindowPos(hwnd, NULL, 0, 0, hdr->cmd_arg0, hdr->cmd_arg1,
                                      SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE |
                                      SWP_ASYNCWINDOWPOS) ? 1 : 0;
            }
            break;
        case GB_WM_CMD_CLOSE:
            if (IsWindow(hwnd)) {
                result = PostMessageW(hwnd, WM_CLOSE, 0, 0) ? 1 : 0;
            }
            break;
        case GB_WM_CMD_RESTORE:
            if (IsWindow(hwnd)) {
                ShowWindowAsync(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
                result = 1;
            }
            break;
        case GB_WM_CMD_NCHITTEST:
            if (IsWindow(hwnd)) {
                result = local_nchittest(hwnd, hdr->cmd_arg0, hdr->cmd_arg1);
            }
            break;
        case GB_WM_CMD_CAPTURE:
            result = capture_hwnd_pixels(hwnd, cap_buf, hdr);
            break;
        default:
            break;
    }
    hdr->cmd_result = result;
    MemoryBarrier();
    hdr->cmd_ack_seq = seq;
}

int main(void) {
    /* Observe only an existing interactive session. The Windows session and
     * logon processes own station creation, fonts and theme initialization. */
    HWINSTA ws = OpenWindowStationW(L"WinSta0", FALSE, MAXIMUM_ALLOWED);
    if (!ws || !SetProcessWindowStation(ws)) {
        fprintf(stderr, "[seamless-host] no interactive window station (%lu)\n", GetLastError());
        if (ws) CloseWindowStation(ws);
        return 1;
    }
    HDESK dk = OpenDesktopW(L"Default", 0, FALSE, MAXIMUM_ALLOWED);
    if (!dk) {
        fprintf(stderr, "[seamless-host] no default desktop (%lu)\n", GetLastError());
        CloseWindowStation(ws);
        return 1;
    }
    int need_switch = 1;
    HDESK cur = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (cur) {
        WCHAR name[64];
        DWORD needed = 0;
        if (GetUserObjectInformationW(cur, UOI_NAME, name, sizeof(name), &needed)) {
            name[(sizeof(name) / sizeof(name[0])) - 1] = L'\0';
            if (_wcsicmp(name, L"Default") == 0) {
                need_switch = 0;
            }
        }
        CloseDesktop(cur);
    }
    if (need_switch && !SwitchDesktop(dk)) {
        fprintf(stderr, "[seamless-host] SwitchDesktop(Default) warning gle=%lu\n", GetLastError());
    }
    g_desktop = dk;
    if (!SetThreadDesktop(dk)) {
        fprintf(stderr, "[seamless-host] SetThreadDesktop(Default) failed (%lu)\n", GetLastError());
        CloseDesktop(dk);
        CloseWindowStation(ws);
        return 1;
    }

    CreateDirectoryW(L"Z:\\run\\glassbone", NULL);
    HANDLE hFile = CreateFileW(
        L"Z:\\run\\glassbone\\wm_state.bin",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[seamless-host] CreateFileW wm_state.bin failed gle=%lu\n", GetLastError());
        CloseDesktop(dk);
        CloseWindowStation(ws);
        return 1;
    }

    LARGE_INTEGER sz;
    sz.QuadPart = GB_WM_SHM_SIZE;
    SetFilePointerEx(hFile, sz, NULL, FILE_BEGIN);
    SetEndOfFile(hFile);

    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READWRITE, 0, GB_WM_SHM_SIZE, NULL);
    if (!hMap) {
        fprintf(stderr, "[seamless-host] CreateFileMappingW failed gle=%lu\n", GetLastError());
        CloseHandle(hFile);
        CloseDesktop(dk);
        CloseWindowStation(ws);
        return 1;
    }
    uint8_t *base = (uint8_t *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, GB_WM_SHM_SIZE);
    if (!base) {
        fprintf(stderr, "[seamless-host] MapViewOfFile failed gle=%lu\n", GetLastError());
        CloseHandle(hMap);
        CloseHandle(hFile);
        CloseDesktop(dk);
        CloseWindowStation(ws);
        return 1;
    }

    memset(base, 0, GB_WM_CAP_OFFSET);
    GbWmHeader *hdr = (GbWmHeader *)base;
    GbWmWindow *wins = (GbWmWindow *)(base + GB_WM_WIN_OFFSET);
    uint8_t *cap_buf = base + GB_WM_CAP_OFFSET;

    hdr->magic = GB_WM_MAGIC;
    hdr->version = GB_WM_VERSION;
    hdr->agent_pid = (uint32_t)GetCurrentProcessId();
    hdr->screen_width = (uint32_t)GetSystemMetrics(SM_CXSCREEN);
    hdr->screen_height = (uint32_t)GetSystemMetrics(SM_CYSCREEN);
    MemoryBarrier();

    printf("[seamless-host] active (pid=%lu screen=%ux%u shm=Z:\\run\\glassbone\\wm_state.bin)\n",
           (unsigned long)hdr->agent_pid, hdr->screen_width, hdr->screen_height);
    fflush(stdout);

    for (;;) {
        handle_command(hdr, cap_buf);

        EnumState st;
        memset(&st, 0, sizeof(st));
        st.fg = GetForegroundWindow();
        st.desktop = GetDesktopWindow();
        st.screen_w = GetSystemMetrics(SM_CXSCREEN);
        st.screen_h = GetSystemMetrics(SM_CYSCREEN);
        EnumWindows(enum_windows_cb, (LPARAM)&st);

        /* Seqlock publish: odd = writing, even = consistent snapshot. */
        uint32_t seq = hdr->state_seq + 1u;
        if ((seq & 1u) == 0u) seq++;
        hdr->state_seq = seq;
        MemoryBarrier();

        hdr->window_count = st.count;
        hdr->foreground_hwnd = (uint64_t)(uintptr_t)st.fg;
        hdr->screen_width = (uint32_t)st.screen_w;
        hdr->screen_height = (uint32_t)st.screen_h;
        hdr->agent_tick_ms = (uint32_t)GetTickCount();
        if (st.count > 0) {
            memcpy(wins, st.list, st.count * sizeof(GbWmWindow));
        }

        MemoryBarrier();
        hdr->state_seq = seq + 1u;

        /* Responsive command polling: 4 x 4ms = ~16ms (60Hz) window publish cadence. */
        for (int i = 0; i < 4; i++) {
            Sleep(4);
            handle_command(hdr, cap_buf);
        }
    }
}
