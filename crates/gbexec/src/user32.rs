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
const WM_TIMER: u32 = 0x0113;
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

struct TimerEntry {
    hwnd: usize,
    id: usize,
    elapse_ms: u64,
    proc: usize,
    next_fire: std::time::Instant,
}

struct User32State {
    next_hwnd: usize,
    next_atom: u16,
    classes: HashMap<String, usize>,
    atoms: HashMap<u16, String>,
    windows: HashMap<usize, WindowEntry>,
    child_to_parent: HashMap<usize, usize>,
    wnd_longs: HashMap<(usize, i32), isize>,
    wnd_props: HashMap<(usize, String), usize>,
    timers: Vec<TimerEntry>,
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
            next_atom: 0xC001,
            classes: HashMap::new(),
            atoms: HashMap::new(),
            windows: HashMap::new(),
            child_to_parent: HashMap::new(),
            wnd_longs: HashMap::new(),
            wnd_props: HashMap::new(),
            timers: Vec::new(),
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

fn register_class_name(name: String, proc: usize) -> u16 {
    with_user32(|st| {
        st.classes.insert(name.clone(), proc);
        let atom = st.next_atom;
        st.next_atom = st.next_atom.wrapping_add(1).max(0xC001);
        st.atoms.insert(atom, name);
        atom
    })
}

fn resolve_class_name_w(class_name: *const u16) -> String {
    let raw = class_name as usize;
    if raw == 0 {
        return String::new();
    }
    if raw < 0x10000 {
        return with_user32(|st| st.atoms.get(&(raw as u16)).cloned().unwrap_or_default());
    }
    unsafe { read_wide_cstr(class_name, 256) }.to_ascii_lowercase()
}

unsafe extern "win64" fn u32_register_class_ex_w(wc: *const WndClassExW) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let wc_ref = unsafe { &*wc };
    let name = resolve_class_name_w(wc_ref.lpsz_class_name);
    register_class_name(name, wc_ref.lpfn_wnd_proc)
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

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
    h_instance: *mut c_void,
    h_menu: *mut c_void,
    hwnd_parent: *mut c_void,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
    _pad: u32,
}

unsafe extern "win64" fn u32_create_window_ex_w(
    ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: *mut c_void,
    menu: *mut c_void,
    inst: *mut c_void,
    param: *mut c_void,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let cname = resolve_class_name_w(class_name);
    let title = if (window_name as usize) < 0x10000 {
        String::new()
    } else {
        unsafe { read_wide_cstr(window_name, 256) }
    };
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

    const WS_CHILD: u32 = 0x4000_0000;
    let parent_id = parent as usize;
    if parent_id != 0 && (style & WS_CHILD) != 0 {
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

    let is_message_only = (parent as isize) == -3
        || title == "OleMainThreadWndName"
        || cname.eq_ignore_ascii_case("OleMainThreadWndClass")
        || (width > 0 && height > 0 && width <= 64 && height <= 64 && title.is_empty());
    let (hwnd_id, wnd_proc, is_wl) = with_user32(|st| {
        let proc = st.classes.get(&cname).copied().unwrap_or(0);
        let id = st.next_hwnd;
        st.next_hwnd += 1;
        let wayland = if is_message_only {
            WaylandWindow::create_headless(w, h)
        } else {
            WaylandWindow::create(&title, w, h)
        };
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
    let cs = CreateStructW {
        lp_create_params: param,
        h_instance: inst,
        h_menu: menu,
        hwnd_parent: parent,
        cy: h as i32,
        cx: w as i32,
        y,
        x,
        style: style as i32,
        lpsz_name: window_name,
        lpsz_class: class_name,
        dw_ex_style: ex_style,
        _pad: 0,
    };
    let cs_lp = (&cs as *const CreateStructW) as isize;
    const WM_NCCREATE: u32 = 0x0081;
    let _ = call_wnd_proc(wnd_proc, hwnd, WM_NCCREATE, 0, cs_lp);
    let _ = call_wnd_proc(wnd_proc, hwnd, WM_CREATE, 0, cs_lp);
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
            win.wayland.set_title(&s);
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
        return 0;
    }
    let proc = with_user32(|st| st.windows.get(&id).map(|w| w.wnd_proc));
    if let Some(p) = proc
        && p != 0
    {
        return call_wnd_proc(p, hwnd, msg, wp, lp);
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
    let cname = resolve_class_name_w(name);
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
    let cname = resolve_class_name_w(name);
    with_user32(|st| i32::from(st.classes.remove(&cname).is_some()))
}

extern "win64" fn u32_set_window_long_ptr_w(hwnd: *mut c_void, idx: i32, val: isize) -> isize {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if idx == -4
            && let Some(win) = st.windows.get_mut(&(hwnd as usize))
        {
            let prev = win.wnd_proc as isize;
            win.wnd_proc = val as usize;
            st.wnd_longs.insert((hwnd as usize, idx), val);
            return prev;
        }
        st.wnd_longs.insert((hwnd as usize, idx), val).unwrap_or(0)
    })
}

extern "win64" fn u32_get_window_long_ptr_w(hwnd: *mut c_void, idx: i32) -> isize {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if idx == -4
            && let Some(win) = st.windows.get(&(hwnd as usize))
            && win.wnd_proc != 0
        {
            return win.wnd_proc as isize;
        }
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
    flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    const SWP_NOSIZE: u32 = 0x0001;
    let resized_proc: Option<(usize, u32, u32)> = with_user32(|st| {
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
            return None;
        }
        if (flags & SWP_NOSIZE) == 0
            && cx > 0
            && cy > 0
            && let Some(win) = st.windows.get_mut(&id)
        {
            win.wayland.resize(cx as u32, cy as u32);
            win.needs_paint = true;
            let nw = win.wayland.width;
            let nh = win.wayland.height;
            if !win.children.is_empty() {
                render_child_controls(win);
            }
            return Some((win.wnd_proc, nw, nh));
        }
        None
    });
    if let Some((proc, nw, nh)) = resized_proc
        && proc != 0
    {
        let lp = (((nh & 0xFFFF) << 16) | (nw & 0xFFFF)) as isize;
        call_wnd_proc(proc, hwnd, 0x0005, 0, lp); // WM_SIZE
    }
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

fn enqueue_due_timers(st: &mut User32State) {
    let now = std::time::Instant::now();
    for t in &mut st.timers {
        if now >= t.next_fire {
            let ms = t.elapse_ms.max(10);
            t.next_fire = now + std::time::Duration::from_millis(ms);
            st.queue.push_back(WinMsg {
                hwnd: t.hwnd as *mut c_void,
                message: WM_TIMER,
                _pad0: 0,
                wparam: t.id,
                lparam: t.proc as isize,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            });
        }
    }
}

extern "win64" fn u32_set_timer(
    hwnd: *mut c_void,
    id: usize,
    elapse: u32,
    proc: *mut c_void,
) -> usize {
    let _g = SudGuard::enter();
    let tid = if id == 0 { 1 } else { id };
    let ms = (elapse as u64).max(10);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-gui] SetTimer(hwnd=0x{:x}, id={tid}, elapse={elapse}, proc=0x{:x})",
            hwnd as usize, proc as usize
        );
    }
    with_user32(|st| {
        let now = std::time::Instant::now();
        if let Some(existing) = st
            .timers
            .iter_mut()
            .find(|t| t.hwnd == hwnd as usize && t.id == tid)
        {
            existing.elapse_ms = ms;
            existing.proc = proc as usize;
            existing.next_fire = now + std::time::Duration::from_millis(ms);
        } else {
            st.timers.push(TimerEntry {
                hwnd: hwnd as usize,
                id: tid,
                elapse_ms: ms,
                proc: proc as usize,
                next_fire: now + std::time::Duration::from_millis(ms),
            });
        }
    });
    tid
}

extern "win64" fn u32_kill_timer(hwnd: *mut c_void, id: usize) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        let before = st.timers.len();
        st.timers
            .retain(|t| !(t.hwnd == hwnd as usize && t.id == id));
        i32::from(st.timers.len() != before)
    })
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

extern "win64" fn u32_get_system_metrics(idx: i32) -> i32 {
    match idx {
        0 | 78 => 1920, // SM_CXSCREEN / SM_CXVIRTUALSCREEN
        1 | 79 => 1080, // SM_CYSCREEN / SM_CYVIRTUALSCREEN
        80 => 1,        // SM_CMONITORS
        _ => 0,
    }
}

extern "win64" fn u32_is_window(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        i32::from(st.windows.contains_key(&id) || st.child_to_parent.contains_key(&id))
    })
}

unsafe extern "win64" fn u32_set_prop_w(
    hwnd: *mut c_void,
    name: *const u16,
    data: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let key = if (name as usize) < 0x10000 {
        format!("#{}", name as usize)
    } else {
        unsafe { read_wide_cstr(name, 256) }
    };
    with_user32(|st| {
        st.wnd_props.insert((hwnd as usize, key), data as usize);
    });
    1
}

unsafe extern "win64" fn u32_get_prop_w(hwnd: *mut c_void, name: *const u16) -> *mut c_void {
    let _g = SudGuard::enter();
    let key = if (name as usize) < 0x10000 {
        format!("#{}", name as usize)
    } else {
        unsafe { read_wide_cstr(name, 256) }
    };
    with_user32(|st| {
        st.wnd_props
            .get(&(hwnd as usize, key))
            .copied()
            .unwrap_or(0) as *mut c_void
    })
}

unsafe extern "win64" fn u32_remove_prop_w(hwnd: *mut c_void, name: *const u16) -> *mut c_void {
    let _g = SudGuard::enter();
    let key = if (name as usize) < 0x10000 {
        format!("#{}", name as usize)
    } else {
        unsafe { read_wide_cstr(name, 256) }
    };
    with_user32(|st| st.wnd_props.remove(&(hwnd as usize, key)).unwrap_or(0) as *mut c_void)
}

extern "win64" fn u32_post_message_w(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        st.queue.push_back(WinMsg {
            hwnd,
            message: msg,
            _pad0: 0,
            wparam: wp,
            lparam: lp,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            _pad1: 0,
        });
    });
    1
}

extern "win64" fn u32_register_window_message(_name: *const c_void) -> u32 {
    0xC001
}

extern "win64" fn u32_get_double_click_time() -> u32 {
    500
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
    if msg == 0x0081 || msg == 0x0014 {
        // WM_NCCREATE / WM_ERASEBKGND must return TRUE (1)
        return 1;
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

            if st.queue.is_empty() {
                enqueue_due_timers(st);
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
    if m.message == WM_TIMER && m.lparam != 0 {
        call_wnd_proc(m.lparam as usize, m.hwnd, WM_TIMER, m.wparam, 0);
        return 0;
    }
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

#[repr(C)]
struct WndClassA {
    style: u32,
    _pad0: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u8,
    lpsz_class_name: *const u8,
}

#[repr(C)]
struct WndClassW {
    style: u32,
    _pad0: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

unsafe extern "win64" fn u32_register_class_a(wc: *const WndClassA) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let w = unsafe { &*wc };
    let name = if (w.lpsz_class_name as usize) < 0x10000 {
        format!("#atom_{}", w.lpsz_class_name as usize)
    } else {
        unsafe { read_ansi_cstr(w.lpsz_class_name, 256) }.to_ascii_lowercase()
    };
    register_class_name(name, w.lpfn_wnd_proc)
}

unsafe extern "win64" fn u32_register_class_w(wc: *const WndClassW) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let w = unsafe { &*wc };
    let name = resolve_class_name_w(w.lpsz_class_name);
    register_class_name(name, w.lpfn_wnd_proc)
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn u32_create_window_ex_a(
    ex_style: u32,
    class_name: *const u8,
    window_name: *const u8,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: *mut c_void,
    menu: *mut c_void,
    inst: *mut c_void,
    param: *mut c_void,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let cname: Vec<u16> = if (class_name as usize) < 0x10000 {
        Vec::new()
    } else {
        unsafe { read_ansi_cstr(class_name, 256) }
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect()
    };
    let wname: Vec<u16> = if window_name.is_null() {
        Vec::new()
    } else {
        unsafe { read_ansi_cstr(window_name, 512) }
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect()
    };
    let cp = if cname.is_empty() {
        class_name as *const u16
    } else {
        cname.as_ptr()
    };
    let wp = if wname.is_empty() {
        ptr::null()
    } else {
        wname.as_ptr()
    };
    unsafe {
        u32_create_window_ex_w(
            ex_style, cp, wp, style, x, y, width, height, parent, menu, inst, param,
        )
    }
}

unsafe extern "win64" fn u32_set_window_text_a(hwnd: *mut c_void, text: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(text, 512) };
    let wide: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    unsafe { u32_set_window_text_w(hwnd, wide.as_ptr()) }
}

unsafe extern "win64" fn u32_get_window_text_w(hwnd: *mut c_void, buf: *mut u16, cap: i32) -> i32 {
    let _g = SudGuard::enter();
    let title = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .map(|w| w.title.clone())
            .unwrap_or_default()
    });
    unsafe { crate::runtime::write_wide_cstr(buf, cap.max(0) as usize, &title) as i32 }
}

extern "win64" fn u32_call_window_proc_w(
    prev: usize,
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    call_wnd_proc(prev, hwnd, msg, wp, lp)
}

unsafe extern "win64" fn u32_get_cursor_pos(pt: *mut i32) -> i32 {
    if !pt.is_null() {
        unsafe {
            *pt = 640;
            *pt.add(1) = 360;
        }
    }
    1
}

unsafe extern "win64" fn u32_sys_params_info_w(
    action: u32,
    _ui_param: u32,
    pv_param: *mut u8,
    _fwinini: u32,
) -> i32 {
    if action == 48 && !pv_param.is_null() {
        unsafe {
            ptr::copy_nonoverlapping(0i32.to_le_bytes().as_ptr(), pv_param, 4);
            ptr::copy_nonoverlapping(0i32.to_le_bytes().as_ptr(), pv_param.add(4), 4);
            ptr::copy_nonoverlapping(1920i32.to_le_bytes().as_ptr(), pv_param.add(8), 4);
            ptr::copy_nonoverlapping(1040i32.to_le_bytes().as_ptr(), pv_param.add(12), 4);
        }
    }
    1
}

unsafe extern "win64" fn u32_pt_in_rect(r: *const WinRect, pt_packed: u64) -> i32 {
    if r.is_null() {
        return 0;
    }
    let rr = unsafe { *r };
    let x = (pt_packed & 0xFFFF_FFFF) as i32;
    let y = (pt_packed >> 32) as i32;
    i32::from(x >= rr.left && x < rr.right && y >= rr.top && y < rr.bottom)
}

unsafe extern "win64" fn u32_is_rect_empty(r: *const WinRect) -> i32 {
    if r.is_null() {
        return 1;
    }
    let rr = unsafe { *r };
    i32::from(rr.left >= rr.right || rr.top >= rr.bottom)
}

unsafe extern "win64" fn u32_set_rect_empty(r: *mut WinRect) -> i32 {
    if !r.is_null() {
        unsafe {
            *r = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
        }
    }
    1
}

unsafe extern "win64" fn u32_intersect_rect(
    dst: *mut WinRect,
    a: *const WinRect,
    b: *const WinRect,
) -> i32 {
    if dst.is_null() || a.is_null() || b.is_null() {
        return 0;
    }
    let (ra, rb) = unsafe { (*a, *b) };
    let out = WinRect {
        left: ra.left.max(rb.left),
        top: ra.top.max(rb.top),
        right: ra.right.min(rb.right),
        bottom: ra.bottom.min(rb.bottom),
    };
    if out.left < out.right && out.top < out.bottom {
        unsafe { *dst = out };
        1
    } else {
        unsafe { u32_set_rect_empty(dst) };
        0
    }
}

unsafe extern "win64" fn u32_union_rect(
    dst: *mut WinRect,
    a: *const WinRect,
    b: *const WinRect,
) -> i32 {
    if dst.is_null() || a.is_null() || b.is_null() {
        return 0;
    }
    let (ra, rb) = unsafe { (*a, *b) };
    unsafe {
        *dst = WinRect {
            left: ra.left.min(rb.left),
            top: ra.top.min(rb.top),
            right: ra.right.max(rb.right),
            bottom: ra.bottom.max(rb.bottom),
        };
    }
    1
}

unsafe extern "win64" fn u32_enum_display_settings_w(
    _dev: *const c_void,
    mode: u32,
    dm: *mut u8,
) -> i32 {
    if dm.is_null() || (mode != u32::MAX && mode != u32::MAX - 1 && mode > 0) {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(32u32.to_le_bytes().as_ptr(), dm.add(168), 4);
        ptr::copy_nonoverlapping(1920u32.to_le_bytes().as_ptr(), dm.add(172), 4);
        ptr::copy_nonoverlapping(1080u32.to_le_bytes().as_ptr(), dm.add(176), 4);
        ptr::copy_nonoverlapping(60u32.to_le_bytes().as_ptr(), dm.add(184), 4);
    }
    1
}

extern "win64" fn u32_get_foreground_window() -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| st.windows.keys().next().copied().unwrap_or(0x10000) as *mut c_void)
}

extern "win64" fn u32_set_coalescable_timer(
    hwnd: *mut c_void,
    id: usize,
    elapse: u32,
    proc: *mut c_void,
    _tol: u32,
) -> usize {
    u32_set_timer(hwnd, id, elapse, proc)
}

thread_local! {
    static THREAD_DPI_CTX: core::cell::Cell<isize> = const { core::cell::Cell::new(-4) };
}

extern "win64" fn u32_get_thread_dpi_ctx() -> isize {
    THREAD_DPI_CTX.with(|c| c.get())
}

extern "win64" fn u32_set_thread_dpi_ctx(ctx: isize) -> isize {
    THREAD_DPI_CTX.with(|c| {
        let prev = c.get();
        if ctx != 0 {
            c.set(ctx);
        }
        prev
    })
}

extern "win64" fn u32_get_window_dpi_ctx(_hwnd: *mut c_void) -> isize {
    -4 // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
}

extern "win64" fn u32_get_awareness_from_ctx(ctx: isize) -> i32 {
    match ctx {
        -1 | -5 => 0, // DPI_AWARENESS_UNAWARE
        -2 => 1,      // DPI_AWARENESS_SYSTEM_AWARE
        _ => 2,       // DPI_AWARENESS_PER_MONITOR_AWARE
    }
}

extern "win64" fn u32_are_dpi_ctx_equal(a: isize, b: isize) -> i32 {
    i32::from(a == b)
}

extern "win64" fn u32_get_dpi_for_window(_hwnd: *mut c_void) -> u32 {
    96
}

extern "win64" fn u32_get_keyboard_layout(_tid: u32) -> *mut c_void {
    0x0409_0409usize as *mut c_void
}

pub fn resolve_user32_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("USER32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "RegisterClassExW" => u32_register_class_ex_w as *const () as usize,
        "RegisterClassA" => u32_register_class_a as *const () as usize,
        "RegisterClassW" => u32_register_class_w as *const () as usize,
        "CreateWindowExW" => u32_create_window_ex_w as *const () as usize,
        "CreateWindowExA" => u32_create_window_ex_a as *const () as usize,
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
        "SetWindowTextA" => u32_set_window_text_a as *const () as usize,
        "GetWindowTextW" => u32_get_window_text_w as *const () as usize,
        "CallWindowProcW" => u32_call_window_proc_w as *const () as usize,
        "GetCursorPos" => u32_get_cursor_pos as *const () as usize,
        "SystemParametersInfoW" | "SystemParametersInfoA" => {
            u32_sys_params_info_w as *const () as usize
        }
        "PtInRect" => u32_pt_in_rect as *const () as usize,
        "IsRectEmpty" => u32_is_rect_empty as *const () as usize,
        "SetRectEmpty" => u32_set_rect_empty as *const () as usize,
        "IntersectRect" => u32_intersect_rect as *const () as usize,
        "UnionRect" => u32_union_rect as *const () as usize,
        "EnumDisplaySettingsW" | "EnumDisplaySettingsA" => {
            u32_enum_display_settings_w as *const () as usize
        }
        "GetForegroundWindow" | "GetFocus" | "GetShellWindow" => {
            u32_get_foreground_window as *const () as usize
        }
        "GetKeyboardLayout" => u32_get_keyboard_layout as *const () as usize,
        "SendMessageW" | "SendMessageA" => u32_send_message_w as *const () as usize,
        "GetDC" => u32_get_dc as *const () as usize,
        "ReleaseDC" => u32_release_dc as *const () as usize,
        "TranslateMessage" => u32_translate_message as *const () as usize,
        "DispatchMessageW" => u32_dispatch_message_w as *const () as usize,
        "LoadCursorW" | "LoadCursorA" | "LoadIconA" | "LoadImageA" | "LoadImageW" => {
            u32_load_cursor_w as *const () as usize
        }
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
        "SetCoalescableTimer" => u32_set_coalescable_timer as *const () as usize,
        "KillTimer" => u32_kill_timer as *const () as usize,
        "GetThreadDpiAwarenessContext" => u32_get_thread_dpi_ctx as *const () as usize,
        "SetThreadDpiAwarenessContext" => u32_set_thread_dpi_ctx as *const () as usize,
        "GetWindowDpiAwarenessContext" => u32_get_window_dpi_ctx as *const () as usize,
        "GetAwarenessFromDpiAwarenessContext" => u32_get_awareness_from_ctx as *const () as usize,
        "AreDpiAwarenessContextsEqual" => u32_are_dpi_ctx_equal as *const () as usize,
        "GetDpiForWindow" => u32_get_dpi_for_window as *const () as usize,
        "MsgWaitForMultipleObjects" => u32_msg_wait_for_multiple_objects as *const () as usize,
        "MonitorFromWindow" | "MonitorFromPoint" | "MonitorFromRect" => {
            u32_monitor_handle as *const () as usize
        }
        "GetMonitorInfoA" | "GetMonitorInfoW" => u32_get_monitor_info_a as *const () as usize,
        "GetSystemMetrics" => u32_get_system_metrics as *const () as usize,
        "IsWindow" => u32_is_window as *const () as usize,
        "SetPropW" => u32_set_prop_w as *const () as usize,
        "GetPropW" => u32_get_prop_w as *const () as usize,
        "RemovePropW" => u32_remove_prop_w as *const () as usize,
        "PostMessageW" | "PostMessageA" => u32_post_message_w as *const () as usize,
        "RegisterWindowMessageA" | "RegisterWindowMessageW" => {
            u32_register_window_message as *const () as usize
        }
        "GetDoubleClickTime" => u32_get_double_click_time as *const () as usize,
        "GetWindowLongW" | "GetWindowLongA" | "GetWindowLongPtrA" => {
            u32_get_window_long_ptr_w as *const () as usize
        }
        "SetWindowLongW" | "SetWindowLongA" | "SetWindowLongPtrA" => {
            u32_set_window_long_ptr_w as *const () as usize
        }
        "DefWindowProcA" => u32_def_window_proc_w as *const () as usize,
        "DispatchMessageA" => u32_dispatch_message_w as *const () as usize,
        "GetMessageA" => u32_get_message_w as *const () as usize,
        "LoadIconW" => u32_load_cursor_w as *const () as usize,
        "GetWindowThreadProcessId" => u32_get_window_thread_pid as *const () as usize,
        "GetDesktopWindow" => u32_get_desktop_window as *const () as usize,
        "GetProcessWindowStation" => u32_get_process_winsta as *const () as usize,
        "GetUserObjectInformationW" => u32_get_user_obj_info_w as *const () as usize,
        "AllowSetForegroundWindow"
        | "IsWindowVisible"
        | "IsWindowUnicode"
        | "IsProcessDPIAware"
        | "EnableWindow"
        | "SetForegroundWindow"
        | "RedrawWindow"
        | "ValidateRect"
        | "ClientToScreen"
        | "ScreenToClient"
        | "AdjustWindowRectEx"
        | "DestroyIcon"
        | "DestroyCursor"
        | "EnumWindows"
        | "EnumChildWindows"
        | "EnumDisplayMonitors"
        | "PostThreadMessageA"
        | "PostThreadMessageW"
        | "OpenClipboard"
        | "CloseClipboard"
        | "EmptyClipboard"
        | "EndDialog"
        | "SetDlgItemInt"
        | "SetDlgItemTextA"
        | "SetCursorPos"
        | "SetCursor"
        | "SetFocus"
        | "SetActiveWindow"
        | "SetCapture"
        | "ReleaseCapture"
        | "ClipCursor"
        | "GetClipCursor"
        | "TrackMouseEvent"
        | "FlashWindowEx"
        | "SetLayeredWindowAttributes"
        | "SetWindowRgn"
        | "UnregisterClassA"
        | "SetParent"
        | "AttachThreadInput"
        | "CloseDesktop"
        | "UnhookWindowsHookEx"
        | "UnhookWinEvent"
        | "RegisterRawInputDevices"
        | "DestroyMenu"
        | "InsertMenuW"
        | "DeleteMenu"
        | "EnableMenuItem"
        | "CheckMenuItem"
        | "SetMenuItemInfoW"
        | "SendNotifyMessageA"
        | "SendMessageTimeoutA"
        | "SendMessageTimeoutW"
        | "SetProcessDpiAwarenessContext"
        | "SetProcessDPIAware"
        | "EnableNonClientDpiScaling"
        | "AdjustWindowRectExForDpi"
        | "IsValidDpiAwarenessContext"
        | "MapDialogRect"
        | "GetKeyboardState"
        | "GetWindowPlacement"
        | "GetWindowInfo"
        | "GetCursorInfo"
        | "User32InitializeImmEntryTable"
        | "RegisterClipboardFormatW" => u32_ret_one as *const () as usize,
        "MapWindowPoints"
        | "GetWindowTextLengthA"
        | "GetWindowTextLengthW"
        | "GetDlgItem"
        | "GetDlgItemInt"
        | "SetClipboardData"
        | "GetClipboardData"
        | "GetClipboardFormatNameA"
        | "GetClipboardSequenceNumber"
        | "IsClipboardFormatAvailable"
        | "EnumClipboardFormats"
        | "DialogBoxParamA"
        | "DialogBoxIndirectParamA"
        | "DialogBoxIndirectParamW"
        | "CreateDialogIndirectParamA"
        | "IsIconic"
        | "IsZoomed"
        | "GetParent"
        | "GetAncestor"
        | "GetWindow"
        | "FindWindowExW"
        | "FindWindowA"
        | "FindWindowW"
        | "WindowFromPoint"
        | "GetClassWord"
        | "GetCursor"
        | "GetUpdateRect"
        | "GetKeyState"
        | "GetAsyncKeyState"
        | "MapVirtualKeyA"
        | "MapVirtualKeyW"
        | "MapVirtualKeyExA"
        | "ToUnicode"
        | "VkKeyScanExA"
        | "GetClassLongPtrA"
        | "GetClassNameA"
        | "GetMessagePos"
        | "GetMessageTime"
        | "GetMessageExtraInfo"
        | "GetQueueStatus"
        | "EnumDisplayDevicesA"
        | "EnumDisplayDevicesW"
        | "ChangeDisplaySettingsExA"
        | "ChangeDisplaySettingsExW"
        | "GetDisplayConfigBufferSizes"
        | "QueryDisplayConfig"
        | "DisplayConfigGetDeviceInfo"
        | "DisplayConfigSetDeviceInfo"
        | "GetRawInputDeviceList"
        | "GetRawInputDeviceInfoA"
        | "GetRawInputBuffer"
        | "CreatePopupMenu"
        | "GetMenu"
        | "GetMenuItemInfoW"
        | "TrackPopupMenu"
        | "OpenInputDesktop"
        | "OpenDesktopA"
        | "EnumDesktopWindows"
        | "SetWindowsHookExW"
        | "CallNextHookEx"
        | "SetWinEventHook"
        | "CreateIconIndirect"
        | "CreateIconFromResource"
        | "CreateIconFromResourceEx"
        | "GetIconInfo"
        | "SendInput"
        | "keybd_event"
        | "InitializeTouchInjection"
        | "InjectTouchInput"
        | "ExitWindowsEx"
        | "wsprintfA" => u32_ret_zero as *const () as usize,
        _ => return None,
    };
    let _ = SUD_ALLOW;
    Some(addr as u64)
}
