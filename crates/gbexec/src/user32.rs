//! Clean-room `extern "win64"` `USER32.dll` window manager and Win32 message loop
//! backed directly by Glassbone's zero-dependency Wayland client.

use crate::fonts;
use crate::gdi32::{
    GdiObject, WinRect, colorref_to_xrgb, draw_text_raw, draw_text_w_in_rect, fill_rect_raw,
    lookup_obj,
};
use crate::runtime::{
    SUD_ALLOW, SUD_BLOCK, SUD_SELECTOR, SudGuard, read_ansi_cstr, read_wide_cstr,
};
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
    pub font_bold: bool,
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
            font_scale: 14,
            font_bold: false,
            text_color: 0x00F0_F0F0,
            bk_color: 0x001E_1A18,
            bk_mode: 1, // TRANSPARENT
        }
    }
}

struct ChildControl {
    id: usize,
    class_name: String,
    text: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    progress_pos: u32,
    progress_max: u32,
}

struct WindowEntry {
    wnd_proc: usize,
    title: String,
    wayland: WaylandWindow,
    dc: GdiDcState,
    children: Vec<ChildControl>,
    needs_paint: bool,
}

struct User32State {
    next_hwnd: usize,
    classes: HashMap<String, usize>,
    windows: HashMap<usize, WindowEntry>,
    child_to_parent: HashMap<usize, usize>,
    wnd_longs: HashMap<(usize, i32), isize>,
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
            child_to_parent: HashMap::new(),
            wnd_longs: HashMap::new(),
            queue: VecDeque::new(),
            quit_posted: false,
            quit_code: 0,
            auto_quit_after_frames: auto_quit,
            frames_presented: 0,
        }
    });
    f(st)
}

pub fn present_hwnd_pixels(hwnd: usize, src_w: u32, src_h: u32, src: &[u32]) {
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&hwnd) {
            win.wayland.poll_and_dispatch(0);
            let dst_w = win.wayland.width as usize;
            let dst_h = win.wayland.height as usize;
            let dst = win.wayland.pixels_mut();
            let copy_w = dst_w.min(src_w as usize);
            let copy_h = dst_h.min(src_h as usize);
            for y in 0..copy_h {
                let s_off = y * (src_w as usize);
                let d_off = y * dst_w;
                if s_off + copy_w <= src.len() && d_off + copy_w <= dst.len() {
                    dst[d_off..d_off + copy_w].copy_from_slice(&src[s_off..s_off + copy_w]);
                }
            }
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

fn render_child_controls(win: &mut WindowEntry) {
    if win.children.is_empty() {
        return;
    }
    let w = win.wayland.width;
    let h = win.wayland.height;
    let pixels = win.wayland.pixels_mut();

    // Clean dark Win32 dialog background + 1px accent border
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: 0,
            top: 0,
            right: w as i32,
            bottom: h as i32,
        },
        0xFF1B_2838,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: 0,
            top: 0,
            right: w as i32,
            bottom: 2,
        },
        0xFF66_C0F4,
    );

    if !win.title.is_empty()
        && !fonts::draw_text_aa(pixels, w, h, 15, 6, &win.title, 0xFF66_C0F4, 15, true)
    {
        draw_text_raw(pixels, w, h, 14, 6, &win.title, 0xFF66_C0F4, None, 1);
    }

    for c in &win.children {
        let rect = WinRect {
            left: c.x,
            top: c.y,
            right: c.x + c.w,
            bottom: c.y + c.h,
        };
        if c.class_name.contains("button") {
            fill_rect_raw(pixels, w, h, rect, 0xFF2A_475E);
            fill_rect_raw(
                pixels,
                w,
                h,
                WinRect {
                    left: rect.left,
                    top: rect.top,
                    right: rect.right,
                    bottom: rect.top + 1,
                },
                0xFF66_C0F4,
            );
            let (tw, th) =
                fonts::measure_text_aa(&c.text, 13, false).unwrap_or((c.text.len() as i32 * 8, 13));
            let tx = rect.left + ((c.w - tw) / 2).max(4);
            let ty = rect.top + ((c.h - th) / 2).max(2);
            if !fonts::draw_text_aa(pixels, w, h, tx, ty, &c.text, 0xFFFF_FFFF, 13, false) {
                draw_text_raw(pixels, w, h, tx, ty, &c.text, 0xFFFF_FFFF, None, 1);
            }
        } else if c.class_name.contains("progress") {
            fill_rect_raw(pixels, w, h, rect, 0xFF10_1822);
            let max_v = c.progress_max.max(1);
            let pct = if c.progress_pos > 0 {
                (c.progress_pos as f32 / max_v as f32).clamp(0.05, 1.0)
            } else {
                0.35
            };
            let fill_w = ((c.w as f32) * pct) as i32;
            fill_rect_raw(
                pixels,
                w,
                h,
                WinRect {
                    left: rect.left + 1,
                    top: rect.top + 1,
                    right: (rect.left + fill_w).min(rect.right - 1),
                    bottom: rect.bottom - 1,
                },
                0xFF66_C0F4,
            );
        } else if !c.text.is_empty() {
            let tx = rect.left.max(15);
            let ty = rect.top + 4;
            if !fonts::draw_text_aa(pixels, w, h, tx, ty, &c.text, 0xFFE5_EEF5, 14, false) {
                draw_text_raw(pixels, w, h, tx, ty, &c.text, 0xFFE5_EEF5, None, 1);
            }
        }
    }
    win.wayland.present();
}

unsafe extern "win64" fn u32_create_window_ex_w(
    _ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    _style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: *mut c_void,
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

    let parent_id = parent as usize;
    if parent_id != 0 {
        let child_id = with_user32(|st| {
            if let Some(pwin) = st.windows.get_mut(&parent_id) {
                let id = st.next_hwnd;
                st.next_hwnd += 1;
                pwin.children.push(ChildControl {
                    id,
                    class_name: cname.clone(),
                    text: title.clone(),
                    x: x.max(0),
                    y: y.max(0),
                    w: w as i32,
                    h: h as i32,
                    progress_pos: 0,
                    progress_max: 100,
                });
                pwin.needs_paint = true;
                st.child_to_parent.insert(id, parent_id);
                render_child_controls(pwin);
                return Some(id);
            }
            None
        });
        if let Some(id) = child_id {
            eprintln!(
                "[glassbone-gui] ChildControl(parent=0x{parent_id:x}, class='{cname}', '{title}', {x},{y} {w}x{h}) -> HWND=0x{id:x}"
            );
            return id as *mut c_void;
        }
    }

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
                title: title.clone(),
                wayland,
                dc: GdiDcState::default(),
                children: Vec::new(),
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
            render_child_controls(win);
        }
    });
    1
}

unsafe extern "win64" fn u32_set_window_text_w(hwnd: *mut c_void, text: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(text, 512) };
    let id = hwnd as usize;
    eprintln!("[glassbone-gui] SetWindowTextW(HWND=0x{id:x}, '{s}')");
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&id) {
            win.title = s;
            win.needs_paint = true;
            render_child_controls(win);
        } else if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get_mut(&pid)
        {
            if let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) {
                c.text = s;
            }
            pwin.needs_paint = true;
            render_child_controls(pwin);
        }
    });
    1
}

unsafe extern "win64" fn u32_send_message_w(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    if msg == 0x000C {
        // WM_SETTEXT
        return unsafe { u32_set_window_text_w(hwnd, lp as *const u16) as isize };
    }
    if msg == 0x0402 || msg == 0x0406 {
        // PBM_SETPOS / PBM_SETRANGE32
        with_user32(|st| {
            if let Some(&pid) = st.child_to_parent.get(&id)
                && let Some(pwin) = st.windows.get_mut(&pid)
            {
                if let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) {
                    if msg == 0x0402 {
                        c.progress_pos = wp as u32;
                    } else if lp > 0 {
                        c.progress_max = lp as u32;
                    }
                }
                render_child_controls(pwin);
            }
        });
    }
    0
}

unsafe extern "win64" fn u32_peek_message_w(
    out_msg: *mut WinMsg,
    _hwnd_filter: *mut c_void,
    _min: u32,
    _max: u32,
    remove_flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let found = with_user32(|st| {
        let ids: Vec<usize> = st.windows.keys().copied().collect();
        for id in ids {
            if let Some(win) = st.windows.get_mut(&id) {
                win.wayland.poll_and_dispatch(4);
                while let Some(ev) = win.wayland.events.pop_front() {
                    if matches!(ev, WindowEvent::Configured) {
                        win.needs_paint = true;
                    } else if matches!(ev, WindowEvent::CloseRequested) {
                        st.queue.push_back(WinMsg {
                            hwnd: id as *mut c_void,
                            message: WM_CLOSE,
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
                if win.needs_paint && !win.children.is_empty() {
                    win.needs_paint = false;
                    render_child_controls(win);
                }
            }
        }
        if (remove_flags & 1) != 0 {
            st.queue.pop_front()
        } else {
            st.queue.front().copied()
        }
    });
    if let Some(m) = found {
        if !out_msg.is_null() {
            unsafe { *out_msg = m };
        }
        1
    } else {
        0
    }
}

extern "win64" fn u32_get_dc(hwnd: *mut c_void) -> *mut c_void {
    if hwnd.is_null() {
        0x10000usize as *mut c_void
    } else {
        hwnd
    }
}

extern "win64" fn u32_release_dc(_hwnd: *mut c_void, _hdc: *mut c_void) -> i32 {
    1
}

unsafe extern "win64" fn u32_get_class_info_ex_w(
    _inst: *mut c_void,
    name: *const u16,
    out: *mut WndClassExW,
) -> i32 {
    let _g = SudGuard::enter();
    let cname = unsafe { read_wide_cstr(name, 256) }.to_ascii_lowercase();
    let found = with_user32(|st| st.classes.get(&cname).copied());
    if let Some(proc) = found {
        if !out.is_null() {
            unsafe { (*out).lpfn_wnd_proc = proc };
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn u32_unregister_class_w(name: *const u16, _inst: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let cname = unsafe { read_wide_cstr(name, 256) }.to_ascii_lowercase();
    with_user32(|st| i32::from(st.classes.remove(&cname).is_some()))
}

extern "win64" fn u32_set_window_long_ptr_w(hwnd: *mut c_void, idx: i32, val: isize) -> isize {
    let _g = SudGuard::enter();
    with_user32(|st| st.wnd_longs.insert((hwnd as usize, idx), val).unwrap_or(0))
}

extern "win64" fn u32_get_window_long_ptr_w(hwnd: *mut c_void, idx: i32) -> isize {
    let _g = SudGuard::enter();
    with_user32(|st| {
        st.wnd_longs
            .get(&(hwnd as usize, idx))
            .copied()
            .unwrap_or(0)
    })
}

extern "win64" fn u32_set_window_pos(
    hwnd: *mut c_void,
    _after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    _flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get_mut(&pid)
        {
            if let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) {
                if cx > 0 {
                    c.w = cx;
                }
                if cy > 0 {
                    c.h = cy;
                }
                c.x = x;
                c.y = y;
            }
            render_child_controls(pwin);
        }
    });
    1
}

extern "win64" fn u32_move_window(
    hwnd: *mut c_void,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    _repaint: i32,
) -> i32 {
    u32_set_window_pos(hwnd, ptr::null_mut(), x, y, w, h, 0)
}

extern "win64" fn u32_set_timer(
    _hwnd: *mut c_void,
    id: usize,
    _elapse: u32,
    _proc: *mut c_void,
) -> usize {
    if id == 0 { 1 } else { id }
}

extern "win64" fn u32_kill_timer(_hwnd: *mut c_void, _id: usize) -> i32 {
    1
}

extern "win64" fn u32_msg_wait_for_multiple_objects(
    _count: u32,
    _handles: *const *mut c_void,
    _wait_all: i32,
    ms: u32,
    _wake_mask: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let sleep_ms = ms.min(20) as u64;
    if sleep_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
    }
    0x0000_0102 // WAIT_TIMEOUT
}

extern "win64" fn u32_monitor_handle(_a: u64, _b: u32) -> *mut c_void {
    0x3000_0001usize as *mut c_void
}

unsafe extern "win64" fn u32_get_monitor_info_a(_hmon: *mut c_void, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    // MONITORINFO: cbSize(4), rcMonitor(16), rcWork(16), dwFlags(4)
    unsafe {
        let cb = u32::from_le_bytes(*(out as *const [u8; 4]));
        ptr::write_bytes(out, 0, (cb as usize).clamp(40, 128));
        ptr::copy_nonoverlapping(40u32.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(1920i32.to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping(1080i32.to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(1920i32.to_le_bytes().as_ptr(), out.add(28), 4);
        ptr::copy_nonoverlapping(1040i32.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(36), 4);
    }
    1
}

extern "win64" fn u32_get_window_thread_pid(_hwnd: *mut c_void, out_pid: *mut u32) -> u32 {
    let _g = SudGuard::enter();
    let pid = unsafe { crate::runtime::getpid() as u32 };
    if !out_pid.is_null() {
        unsafe { *out_pid = pid };
    }
    pid
}

extern "win64" fn u32_get_desktop_window() -> *mut c_void {
    0x0001_0000usize as *mut c_void
}

extern "win64" fn u32_get_process_winsta() -> *mut c_void {
    0x3000_0010usize as *mut c_void
}

unsafe extern "win64" fn u32_get_user_obj_info_w(
    _h: *mut c_void,
    idx: i32,
    buf: *mut u8,
    len: u32,
    needed: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if idx == 1 && !buf.is_null() && len >= 12 {
        // UOI_FLAGS: WSF_VISIBLE = 1
        unsafe {
            ptr::write_bytes(buf, 0, 12);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(8), 4);
        }
        if !needed.is_null() {
            unsafe { *needed = 12 };
        }
        return 1;
    }
    if !buf.is_null() && len >= 16 {
        let n = unsafe {
            crate::runtime::write_wide_cstr(buf as *mut u16, (len / 2) as usize, "WinSta0")
        };
        if !needed.is_null() {
            unsafe { *needed = ((n + 1) * 2) as u32 };
        }
        return 1;
    }
    0
}

extern "win64" fn u32_ret_one(_a: u64) -> i32 {
    1
}

extern "win64" fn u32_ret_zero(_a: u64) -> i32 {
    0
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

unsafe extern "win64" fn u32_message_box_a(
    _hwnd: *mut c_void,
    text: *const u8,
    caption: *const u8,
    _ty: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let t = unsafe { read_ansi_cstr(text, 2048) };
    let c = unsafe { read_ansi_cstr(caption, 256) };
    eprintln!("[MessageBoxA] [{c}] {t}");
    1 // IDOK
}

unsafe extern "win64" fn u32_message_box_w(
    _hwnd: *mut c_void,
    text: *const u16,
    caption: *const u16,
    _ty: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let t = unsafe { read_wide_cstr(text, 2048) };
    let c = unsafe { read_wide_cstr(caption, 256) };
    eprintln!("[MessageBoxW] [{c}] {t}");
    1 // IDOK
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
        "GetClientRect" | "GetWindowRect" => u32_get_client_rect as *const () as usize,
        "BeginPaint" => u32_begin_paint as *const () as usize,
        "EndPaint" => u32_end_paint as *const () as usize,
        "FillRect" => u32_fill_rect as *const () as usize,
        "DrawTextW" => u32_draw_text_w as *const () as usize,
        "PostQuitMessage" => u32_post_quit_message as *const () as usize,
        "DestroyWindow" => u32_destroy_window as *const () as usize,
        "DefWindowProcW" => u32_def_window_proc_w as *const () as usize,
        "GetMessageW" => u32_get_message_w as *const () as usize,
        "PeekMessageW" | "PeekMessageA" => u32_peek_message_w as *const () as usize,
        "SetWindowTextW" => u32_set_window_text_w as *const () as usize,
        "SendMessageW" | "SendMessageA" => u32_send_message_w as *const () as usize,
        "GetDC" => u32_get_dc as *const () as usize,
        "ReleaseDC" => u32_release_dc as *const () as usize,
        "TranslateMessage" => u32_translate_message as *const () as usize,
        "DispatchMessageW" => u32_dispatch_message_w as *const () as usize,
        "LoadCursorW" | "LoadCursorA" | "LoadIconA" => u32_load_cursor_w as *const () as usize,
        "MessageBoxA" => u32_message_box_a as *const () as usize,
        "MessageBoxW" => u32_message_box_w as *const () as usize,
        "GetClassInfoExW" => u32_get_class_info_ex_w as *const () as usize,
        "UnregisterClassW" => u32_unregister_class_w as *const () as usize,
        "SetWindowLongPtrW" => u32_set_window_long_ptr_w as *const () as usize,
        "GetWindowLongPtrW" => u32_get_window_long_ptr_w as *const () as usize,
        "SetClassLongPtrA" => u32_ret_zero as *const () as usize,
        "SetWindowPos" => u32_set_window_pos as *const () as usize,
        "MoveWindow" => u32_move_window as *const () as usize,
        "SetTimer" => u32_set_timer as *const () as usize,
        "KillTimer" => u32_kill_timer as *const () as usize,
        "MsgWaitForMultipleObjects" => u32_msg_wait_for_multiple_objects as *const () as usize,
        "MonitorFromWindow" | "MonitorFromPoint" => u32_monitor_handle as *const () as usize,
        "GetMonitorInfoA" => u32_get_monitor_info_a as *const () as usize,
        "GetWindowThreadProcessId" => u32_get_window_thread_pid as *const () as usize,
        "GetDesktopWindow" => u32_get_desktop_window as *const () as usize,
        "GetProcessWindowStation" => u32_get_process_winsta as *const () as usize,
        "GetUserObjectInformationW" => u32_get_user_obj_info_w as *const () as usize,
        "AllowSetForegroundWindow"
        | "IsWindowVisible"
        | "RedrawWindow"
        | "EnumWindows"
        | "EnumChildWindows"
        | "PostThreadMessageA"
        | "OpenClipboard"
        | "CloseClipboard"
        | "EmptyClipboard"
        | "EndDialog"
        | "SetDlgItemInt"
        | "SetDlgItemTextA" => u32_ret_one as *const () as usize,
        "MapWindowPoints"
        | "GetWindowTextLengthA"
        | "GetDlgItem"
        | "GetDlgItemInt"
        | "SetClipboardData"
        | "DialogBoxParamA"
        | "wsprintfA" => u32_ret_zero as *const () as usize,
        _ => return None,
    };
    let _ = SUD_ALLOW;
    Some(addr as u64)
}
