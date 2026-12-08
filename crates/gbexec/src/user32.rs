//! Clean-room `extern "win64"` `USER32.dll` window manager and Win32 message loop
//! backed directly by Glassbone's zero-dependency Wayland client.

use crate::gdi32::{
    GdiObject, WinRect, colorref_to_xrgb, draw_text_w_in_rect, fill_rect_raw, lookup_obj,
};
use crate::runtime::{SUD_ALLOW, SUD_BLOCK, SUD_SELECTOR, SudGuard, read_wide_cstr};
use crate::wayland::{WaylandWindow, WindowEvent};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::sync::Mutex;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_KEYDOWN: u32 = 0x0100;
const WM_LBUTTONDOWN: u32 = 0x0201;

const CW_USEDEFAULT: i32 = -2_147_483_648i32;

type WndProcFn = extern "win64" fn(*mut c_void, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinMsg {
    hwnd: *mut c_void,
    message: u32,
    _pad0: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
    _pad1: u32,
}

#[repr(C)]
struct PaintStruct {
    hdc: *mut c_void,
    f_erase: i32,
    rc_paint: WinRect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

pub struct GdiDcState {
    pub brush_handle: *mut c_void,
    pub brush_color: u32,
    pub pen_handle: *mut c_void,
    pub pen_color: u32,
    pub pen_width: i32,
    pub font_handle: *mut c_void,
    pub font_scale: u32,
    pub text_color: u32,
    pub bk_color: u32,
    pub bk_mode: i32,
}

impl Default for GdiDcState {
    fn default() -> Self {
        Self {
            brush_handle: ptr::null_mut(),
            brush_color: 0x001E_1A18,
            pen_handle: ptr::null_mut(),
            pen_color: 0x0044_4448,
            pen_width: 1,
            font_handle: ptr::null_mut(),
            font_scale: 1,
            text_color: 0x00F0_F0F0,
            bk_color: 0x001E_1A18,
            bk_mode: 1, // TRANSPARENT
        }
    }
}

struct WindowEntry {
    wnd_proc: usize,
    wayland: WaylandWindow,
    dc: GdiDcState,
    needs_paint: bool,
}

struct User32State {
    next_hwnd: usize,
    classes: HashMap<String, usize>,
    windows: HashMap<usize, WindowEntry>,
    queue: VecDeque<WinMsg>,
    quit_posted: bool,
    quit_code: usize,
    auto_quit_after_frames: Option<u32>,
    frames_presented: u32,
}
unsafe impl Send for User32State {}

static USER32: Mutex<Option<User32State>> = Mutex::new(None);

fn with_user32<R, F: FnOnce(&mut User32State) -> R>(f: F) -> R {
    let mut guard = USER32.lock().unwrap();
    let st = guard.get_or_insert_with(|| {
        let auto_quit = env::var("GLASSBONE_AUTO_QUIT_FRAMES")
            .ok()
            .and_then(|v| v.parse::<u32>().ok());
        User32State {
            next_hwnd: 0x10000,
            classes: HashMap::new(),
            windows: HashMap::new(),
            queue: VecDeque::new(),
            quit_posted: false,
            quit_code: 0,
            auto_quit_after_frames: auto_quit,
            frames_presented: 0,
        }
    });
    f(st)
}

pub fn with_window_dc<F>(hdc: *mut c_void, f: F)
where
    F: FnOnce(&mut GdiDcState, &mut [u32], u32, u32),
{
    let hwnd_id = hdc as usize;
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&hwnd_id) {
            let w = win.wayland.width;
            let h = win.wayland.height;
            let dc = &mut win.dc;
            let pixels = win.wayland.pixels_mut();
            f(dc, pixels, w, h);
        }
    });
}

fn call_wnd_proc(wnd_proc: usize, hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    if wnd_proc == 0 {
        return 0;
    }
    let f: WndProcFn = unsafe { core::mem::transmute(wnd_proc) };
    // Re-arm SUD while running Windows WndProc code!
    let prev = SUD_SELECTOR.swap(SUD_BLOCK, Ordering::AcqRel);
    let ret = f(hwnd, msg, wp, lp);
    SUD_SELECTOR.store(prev, Ordering::Release);
    ret
}

/* ---------------- USER32.dll `extern "win64"` Exports ---------------- */

unsafe extern "win64" fn u32_register_class_ex_w(wc: *const WndClassExW) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let wc_ref = unsafe { &*wc };
    let name = unsafe { read_wide_cstr(wc_ref.lpsz_class_name, 256) }.to_ascii_lowercase();
    let proc = wc_ref.lpfn_wnd_proc;
    with_user32(|st| {
        st.classes.insert(name, proc);
        st.classes.len() as u16
    })
}

unsafe extern "win64" fn u32_create_window_ex_w(
    _ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    _style: u32,
    _x: i32,
    _y: i32,
    width: i32,
    height: i32,
    _parent: *mut c_void,
    _menu: *mut c_void,
    _inst: *mut c_void,
    _param: *mut c_void,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let cname = unsafe { read_wide_cstr(class_name, 256) }.to_ascii_lowercase();
    let title = unsafe { read_wide_cstr(window_name, 256) };
    let w = if width <= 0 || width == CW_USEDEFAULT {
        760
    } else {
        width as u32
    };
    let h = if height <= 0 || height == CW_USEDEFAULT {
        420
    } else {
        height as u32
    };

    let (hwnd_id, wnd_proc, is_wl) = with_user32(|st| {
        let proc = st.classes.get(&cname).copied().unwrap_or(0);
        let id = st.next_hwnd;
        st.next_hwnd += 1;
        let wayland = WaylandWindow::create(&title, w, h);
        let is_wl = wayland.is_wayland();
        st.windows.insert(
            id,
            WindowEntry {
                wnd_proc: proc,
                wayland,
                dc: GdiDcState::default(),
                needs_paint: true,
            },
        );
        (id, proc, is_wl)
    });

    eprintln!(
        "[glassbone-gui] CreateWindowExW('{}', {}x{}) -> HWND=0x{:x} ({})",
        title,
        w,
        h,
        hwnd_id,
        if is_wl {
            "native Wayland window"
        } else {
            "headless ARGB surface"
        }
    );

    let hwnd = hwnd_id as *mut c_void;
    call_wnd_proc(wnd_proc, hwnd, WM_CREATE, 0, 0);
    hwnd
}

extern "win64" fn u32_show_window(hwnd: *mut c_void, _cmd: i32) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.needs_paint = true;
        }
    });
    1
}

extern "win64" fn u32_update_window(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let proc = with_user32(|st| st.windows.get(&(hwnd as usize)).map(|w| w.wnd_proc));
    if let Some(p) = proc {
        call_wnd_proc(p, hwnd, WM_PAINT, 0, 0);
    }
    1
}

extern "win64" fn u32_invalidate_rect(
    hwnd: *mut c_void,
    _rect: *const WinRect,
    _erase: i32,
) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.needs_paint = true;
        }
    });
    1
}

unsafe extern "win64" fn u32_get_client_rect(hwnd: *mut c_void, out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let (w, h) = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .map(|win| (win.wayland.width as i32, win.wayland.height as i32))
            .unwrap_or((0, 0))
    });
    unsafe {
        *out = WinRect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
    }
    1
}

unsafe extern "win64" fn u32_begin_paint(hwnd: *mut c_void, ps: *mut PaintStruct) -> *mut c_void {
    let _g = SudGuard::enter();
    let (w, h) = with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.needs_paint = false;
            (win.wayland.width as i32, win.wayland.height as i32)
        } else {
            (0, 0)
        }
    });
    if !ps.is_null() {
        unsafe {
            ptr::write_bytes(ps, 0, 1);
            (*ps).hdc = hwnd;
            (*ps).f_erase = 1;
            (*ps).rc_paint = WinRect {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
        }
    }
    hwnd
}

extern "win64" fn u32_end_paint(hwnd: *mut c_void, _ps: *const PaintStruct) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.wayland.present();
            st.frames_presented += 1;
            if let Some(limit) = st.auto_quit_after_frames
                && st.frames_presented >= limit
            {
                st.quit_posted = true;
                st.quit_code = 0;
            }
        }
    });
    1
}

unsafe extern "win64" fn u32_fill_rect(
    hdc: *mut c_void,
    rect: *const WinRect,
    hbr: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if rect.is_null() {
        return 0;
    }
    let color = match lookup_obj(hbr) {
        Some(GdiObject::Brush(c)) => c,
        _ => 0x001E_1A18,
    };
    let r = unsafe { *rect };
    with_window_dc(hdc, |_, pixels, w, h| {
        fill_rect_raw(pixels, w, h, r, colorref_to_xrgb(color));
    });
    1
}

unsafe extern "win64" fn u32_draw_text_w(
    hdc: *mut c_void,
    text: *const u16,
    len: i32,
    rect: *const WinRect,
    _fmt: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if rect.is_null() {
        return 0;
    }
    let r = unsafe { *rect };
    unsafe { draw_text_w_in_rect(hdc, text, len, &r) };
    16
}

extern "win64" fn u32_post_quit_message(code: i32) {
    let _g = SudGuard::enter();
    with_user32(|st| {
        st.quit_posted = true;
        st.quit_code = code as usize;
    });
}

extern "win64" fn u32_destroy_window(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let proc = with_user32(|st| st.windows.get(&(hwnd as usize)).map(|w| w.wnd_proc));
    if let Some(p) = proc {
        call_wnd_proc(p, hwnd, WM_DESTROY, 0, 0);
    }
    with_user32(|st| {
        st.windows.remove(&(hwnd as usize));
    });
    1
}

extern "win64" fn u32_def_window_proc_w(
    hwnd: *mut c_void,
    msg: u32,
    _wp: usize,
    _lp: isize,
) -> isize {
    if msg == WM_CLOSE {
        u32_destroy_window(hwnd);
        return 0;
    }
    0
}

unsafe extern "win64" fn u32_get_message_w(
    out_msg: *mut WinMsg,
    _hwnd_filter: *mut c_void,
    _min: u32,
    _max: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if out_msg.is_null() {
        return -1;
    }

    loop {
        let next = with_user32(|st| {
            // Drain Wayland events from all active windows
            let ids: Vec<usize> = st.windows.keys().copied().collect();
            for id in ids {
                if let Some(win) = st.windows.get_mut(&id) {
                    win.wayland.poll_and_dispatch(16);
                    while let Some(ev) = win.wayland.events.pop_front() {
                        match ev {
                            WindowEvent::Configured => win.needs_paint = true,
                            WindowEvent::CloseRequested => st.queue.push_back(WinMsg {
                                hwnd: id as *mut c_void,
                                message: WM_CLOSE,
                                _pad0: 0,
                                wparam: 0,
                                lparam: 0,
                                time: 0,
                                pt_x: 0,
                                pt_y: 0,
                                _pad1: 0,
                            }),
                            WindowEvent::KeyDown(code) => {
                                // Linux evdev KEY_ESC (1) -> Win32 VK_ESCAPE (0x1B)
                                let vk = if code == 1 { 0x1B } else { code as usize };
                                st.queue.push_back(WinMsg {
                                    hwnd: id as *mut c_void,
                                    message: WM_KEYDOWN,
                                    _pad0: 0,
                                    wparam: vk,
                                    lparam: 0,
                                    time: 0,
                                    pt_x: 0,
                                    pt_y: 0,
                                    _pad1: 0,
                                });
                            }
                            WindowEvent::PointerButton { x, y, pressed } if pressed => {
                                let lp = (((y & 0xFFFF) << 16) | (x & 0xFFFF)) as isize;
                                st.queue.push_back(WinMsg {
                                    hwnd: id as *mut c_void,
                                    message: WM_LBUTTONDOWN,
                                    _pad0: 0,
                                    wparam: 1,
                                    lparam: lp,
                                    time: 0,
                                    pt_x: x,
                                    pt_y: y,
                                    _pad1: 0,
                                });
                            }
                            WindowEvent::PointerButton { .. } => {}
                        }
                    }
                    if win.needs_paint {
                        win.needs_paint = false;
                        st.queue.push_back(WinMsg {
                            hwnd: id as *mut c_void,
                            message: WM_PAINT,
                            _pad0: 0,
                            wparam: 0,
                            lparam: 0,
                            time: 0,
                            pt_x: 0,
                            pt_y: 0,
                            _pad1: 0,
                        });
                    }
                }
            }

            if let Some(m) = st.queue.pop_front() {
                return Some((m, true));
            }
            if st.quit_posted || st.windows.is_empty() {
                let q = WinMsg {
                    hwnd: ptr::null_mut(),
                    message: WM_QUIT,
                    _pad0: 0,
                    wparam: st.quit_code,
                    lparam: 0,
                    time: 0,
                    pt_x: 0,
                    pt_y: 0,
                    _pad1: 0,
                };
                return Some((q, false));
            }
            None
        });

        if let Some((m, keep_running)) = next {
            unsafe { *out_msg = m };
            return i32::from(keep_running);
        }
    }
}

extern "win64" fn u32_translate_message(_msg: *const WinMsg) -> i32 {
    1
}

unsafe extern "win64" fn u32_dispatch_message_w(msg: *const WinMsg) -> isize {
    let _g = SudGuard::enter();
    if msg.is_null() {
        return 0;
    }
    let m = unsafe { *msg };
    let proc = with_user32(|st| st.windows.get(&(m.hwnd as usize)).map(|w| w.wnd_proc));
    if let Some(p) = proc {
        call_wnd_proc(p, m.hwnd, m.message, m.wparam, m.lparam)
    } else {
        0
    }
}

extern "win64" fn u32_load_cursor_w(_inst: *mut c_void, _name: *const u16) -> *mut c_void {
    ptr::dangling_mut::<c_void>()
}

pub fn resolve_user32_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("USER32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "RegisterClassExW" => u32_register_class_ex_w as *const () as usize,
        "CreateWindowExW" => u32_create_window_ex_w as *const () as usize,
        "ShowWindow" => u32_show_window as *const () as usize,
        "UpdateWindow" => u32_update_window as *const () as usize,
        "InvalidateRect" => u32_invalidate_rect as *const () as usize,
        "GetClientRect" => u32_get_client_rect as *const () as usize,
        "BeginPaint" => u32_begin_paint as *const () as usize,
        "EndPaint" => u32_end_paint as *const () as usize,
        "FillRect" => u32_fill_rect as *const () as usize,
        "DrawTextW" => u32_draw_text_w as *const () as usize,
        "PostQuitMessage" => u32_post_quit_message as *const () as usize,
        "DestroyWindow" => u32_destroy_window as *const () as usize,
        "DefWindowProcW" => u32_def_window_proc_w as *const () as usize,
        "GetMessageW" => u32_get_message_w as *const () as usize,
        "TranslateMessage" => u32_translate_message as *const () as usize,
        "DispatchMessageW" => u32_dispatch_message_w as *const () as usize,
        "LoadCursorW" => u32_load_cursor_w as *const () as usize,
        _ => return None,
    };
    let _ = SUD_ALLOW;
    Some(addr as u64)
}
