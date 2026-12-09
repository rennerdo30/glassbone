//! Clean-room `extern "win64"` `USER32.dll` window manager and Win32 message loop
//! backed directly by Glassbone's zero-dependency Wayland client.

use crate::fonts;
use crate::gdi32::{
    GdiObject, WinRect, colorref_to_xrgb, draw_text_raw, draw_text_w_in_rect, fill_rect_raw,
    lookup_obj,
};
use crate::runtime::{
    MAP_FAILED, PROT_READ, PROT_WRITE, SUD_ALLOW, SUD_BLOCK, SudGuard, getpid, mmap, munmap,
    read_ansi_cstr, read_wide_cstr, sud_set, sud_swap, syscall,
};
use crate::wayland::{WaylandWindow, WindowEvent};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::sync::Mutex;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_ACTIVATE: u32 = 0x0006;
const WM_SETFOCUS: u32 = 0x0007;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_MOUSEACTIVATE: u32 = 0x0021;
const WM_SETFONT: u32 = 0x0030;
const WM_WINDOWPOSCHANGED: u32 = 0x0047;
const WM_NCHITTEST: u32 = 0x0084;
const WM_NCLBUTTONDOWN: u32 = 0x00A1;
const EM_GETSEL: u32 = 0x00B0;
const EM_SETSEL: u32 = 0x00B1;
const EM_LINESCROLL: u32 = 0x00B6;
const EM_SCROLLCARET: u32 = 0x00B7;
const EM_GETLINECOUNT: u32 = 0x00BA;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_LIMITTEXT: u32 = 0x00C5;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BM_CLICK: u32 = 0x00F5;
const WM_INPUT: u32 = 0x00FF;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_INITDIALOG: u32 = 0x0110;
const WM_COMMAND: u32 = 0x0111;
const WM_SYSCOMMAND: u32 = 0x0112;
const WM_TIMER: u32 = 0x0113;
const STM_SETIMAGE: u32 = 0x0172;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_RBUTTONDBLCLK: u32 = 0x0206;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MBUTTONDBLCLK: u32 = 0x0209;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_XBUTTONDOWN: u32 = 0x020B;
const WM_XBUTTONUP: u32 = 0x020C;
const WM_XBUTTONDBLCLK: u32 = 0x020D;
const WM_MOUSEHWHEEL: u32 = 0x020E;

const CS_DBLCLKS: u32 = 0x0008;

// Win32 Raw Input constants (clean-room ABI values)
const RIM_INPUT: usize = 0;
const RIM_INPUTSINK: usize = 1;
const RIM_TYPEMOUSE: u32 = 0;
const RIM_TYPEKEYBOARD: u32 = 1;
const RID_INPUT: u32 = 0x1000_0003;
const RID_HEADER: u32 = 0x1000_0005;
const RIDI_PREPARSEDDATA: u32 = 0x2000_0005;
const RIDI_DEVICENAME: u32 = 0x2000_0007;
const RIDI_DEVICEINFO: u32 = 0x2000_000B;
const RIDEV_REMOVE: u32 = 0x0000_0001;
const RIDEV_PAGEONLY: u32 = 0x0000_0020;
const RIDEV_NOLEGACY: u32 = 0x0000_0030;
const RIDEV_INPUTSINK: u32 = 0x0000_0100;
const MOUSE_MOVE_RELATIVE: u16 = 0x0000;
const RI_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
const RI_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
const RI_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
const RI_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
const RI_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
const RI_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
const RI_MOUSE_WHEEL: u16 = 0x0400;
const RI_MOUSE_HWHEEL: u16 = 0x0800;
const RAW_MOUSE_HANDLE: usize = 0x0001_0001;
const RAW_KBD_HANDLE: usize = 0x0001_0002;
const RAW_INPUT_RING_MAX: usize = 256;
const RAW_MOUSE_DEVICENAME: &str =
    r"\\?\HID#VID_045E&PID_00CB#6&12345678&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}";
const RAW_KBD_DEVICENAME: &str =
    r"\\?\HID#VID_045E&PID_0750#6&12345678&0&0001#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}";

const CW_USEDEFAULT: i32 = -2_147_483_648i32;

type WndProcFn = extern "win64" fn(*mut c_void, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExA {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u8,
    lpsz_class_name: *const u8,
    h_icon_sm: *mut c_void,
}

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
    ctrl_id: i32,
    class_name: String,
    text: String,
    style: u32,
    ex_style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    visible: bool,
    enabled: bool,
    checked: u32,
    pressed: bool,
    sel_start: usize,
    sel_end: usize,
    scroll_bottom: bool,
    progress_pos: u32,
    progress_max: u32,
}

struct ShmFb {
    ptr: *mut u8,
    map_len: usize,
    w: u32,
    h: u32,
}
unsafe impl Send for ShmFb {}

impl ShmFb {
    fn path_for(root_id: usize) -> String {
        format!("/dev/shm/gb_winfb_{root_id:x}")
    }

    fn create(root_id: usize, w: u32, h: u32) -> Option<Self> {
        const SYS_FTRUNCATE: i64 = 77;
        const MAP_SHARED: i32 = 0x01;
        let w = w.clamp(1, 8192);
        let h = h.clamp(1, 8192);
        let map_len = 16 + (w as usize) * (h as usize) * 4;
        let path = Self::path_for(root_id);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .ok()?;
        unsafe { syscall(SYS_FTRUNCATE, f.as_raw_fd(), map_len as i64) };
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                map_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                f.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return None;
        }
        let p = ptr as *mut u8;
        unsafe {
            ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), p, 4);
            ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), p.add(4), 4);
            (*(p.add(8) as *const AtomicU32)).store(0, Ordering::Release);
        }
        Some(Self {
            ptr: p,
            map_len,
            w,
            h,
        })
    }

    fn open(root_id: usize) -> Option<Self> {
        const MAP_SHARED: i32 = 0x01;
        let path = Self::path_for(root_id);
        let f = OpenOptions::new().read(true).write(true).open(&path).ok()?;
        let flen = f.metadata().ok()?.len() as usize;
        if flen < 20 {
            return None;
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                flen,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                f.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return None;
        }
        let p = ptr as *mut u8;
        let w = u32::from_le_bytes(unsafe { *(p as *const [u8; 4]) }).clamp(1, 8192);
        let h = u32::from_le_bytes(unsafe { *(p.add(4) as *const [u8; 4]) }).clamp(1, 8192);
        if 16 + (w as usize) * (h as usize) * 4 > flen {
            unsafe { munmap(ptr, flen) };
            return None;
        }
        Some(Self {
            ptr: p,
            map_len: flen,
            w,
            h,
        })
    }

    fn pixels(&self) -> &[u32] {
        unsafe {
            core::slice::from_raw_parts(self.ptr.add(16) as *const u32, (self.w * self.h) as usize)
        }
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        unsafe {
            core::slice::from_raw_parts_mut(
                self.ptr.add(16) as *mut u32,
                (self.w * self.h) as usize,
            )
        }
    }

    fn seq(&self) -> u32 {
        unsafe { (*(self.ptr.add(8) as *const AtomicU32)).load(Ordering::Acquire) }
    }

    fn bump_seq(&self) {
        unsafe {
            (*(self.ptr.add(8) as *const AtomicU32)).fetch_add(1, Ordering::Release);
        }
    }
}

impl Drop for ShmFb {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.map_len > 0 {
            unsafe { munmap(self.ptr as *mut c_void, self.map_len) };
        }
    }
}

fn publish_hwnd_meta(id: usize, root_id: usize, ox: i32, oy: i32, w: u32, h: u32) {
    let pid = unsafe { getpid() as u32 };
    let path = format!("/dev/shm/gb_hwnd_{id:x}");
    let _ = std::fs::write(&path, format!("{pid} {root_id:x} {ox} {oy} {w} {h}"));
}

fn read_remote_hwnd_meta(id: usize) -> Option<(u32, usize, i32, i32, u32, u32)> {
    let txt = std::fs::read_to_string(format!("/dev/shm/gb_hwnd_{id:x}")).ok()?;
    let parts: Vec<&str> = txt.split_whitespace().collect();
    if parts.len() < 6 {
        return None;
    }
    let pid = parts[0].parse::<u32>().ok()?;
    let root_id = usize::from_str_radix(parts[1], 16).ok()?;
    let ox = parts[2].parse::<i32>().ok()?;
    let oy = parts[3].parse::<i32>().ok()?;
    let w = parts[4].parse::<u32>().ok()?;
    let h = parts[5].parse::<u32>().ok()?;
    Some((pid, root_id, ox, oy, w, h))
}

fn current_tid() -> u32 {
    const SYS_GETTID: i64 = 186;
    unsafe { syscall(SYS_GETTID) as u32 }
}

struct WindowEntry {
    wnd_proc: usize,
    owner_tid: u32,
    class_name: String,
    title: String,
    wayland: WaylandWindow,
    dc: GdiDcState,
    children: Vec<ChildControl>,
    needs_paint: bool,
    update_dirty: bool,
    is_message_only: bool,
    is_dialog: bool,
    dlg_proc: usize,
    dlg_ended: bool,
    dlg_result: isize,
    parent_id: usize,
    rel_x: i32,
    rel_y: i32,
    screen_x: i32,
    screen_y: i32,
    popup_parent_hwnd: usize,
    shm_fb: Option<ShmFb>,
    last_fb_seq: u32,
    composite_dirty: bool,
    present_w: u32,
    present_h: u32,
}

/// Map Wayland surface-local pointer coordinates into the window's active swapchain
/// coordinate space when a full-window D3D/DXGI swapchain is viewport-scaled onto a
/// differently-sized compositor surface (e.g. a 1920x1080 fullscreen swapchain scaled
/// via `wp_viewporter` onto a 2560x1392 Wayland surface). Identity for 1:1 windows.
fn scale_surface_to_present(win: &WindowEntry, x: i32, y: i32) -> (i32, i32) {
    let sw = win.wayland.width as i64;
    let sh = win.wayland.height as i64;
    let pw = win.present_w as i64;
    let ph = win.present_h as i64;
    if pw > 0 && ph > 0 && sw > 0 && sh > 0 && (pw != sw || ph != sh) {
        let sx = ((x as i64) * pw + (sw / 2)) / sw;
        let sy = ((y as i64) * ph + (sh / 2)) / sh;
        (sx as i32, sy as i32)
    } else {
        (x, y)
    }
}

fn ht_to_wl_resize_edge(hit: isize) -> u32 {
    match hit {
        10 => 4,  // HTLEFT -> left
        11 => 8,  // HTRIGHT -> right
        12 => 1,  // HTTOP -> top
        13 => 5,  // HTTOPLEFT -> top_left
        14 => 9,  // HTTOPRIGHT -> top_right
        15 => 2,  // HTBOTTOM -> bottom
        16 => 6,  // HTBOTTOMLEFT -> bottom_left
        17 => 10, // HTBOTTOMRIGHT -> bottom_right
        _ => 0,
    }
}

fn is_builtin_control_class(class_name: &str) -> bool {
    let lc = class_name.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "button" | "edit" | "static" | "listbox" | "scrollbar" | "combobox"
    )
}

fn is_descendant_visible(st: &User32State, hwnd_id: usize, root_id: usize) -> bool {
    const WS_VISIBLE: isize = 0x1000_0000;
    let mut cur = hwnd_id;
    for _ in 0..16 {
        let Some(w) = st.windows.get(&cur) else {
            return false;
        };
        if w.is_message_only {
            return false;
        }
        let vis = st
            .wnd_longs
            .get(&(cur, -16))
            .map(|&s| (s & WS_VISIBLE) != 0)
            .unwrap_or(true);
        if !vis {
            return false;
        }
        if cur == root_id {
            return true;
        }
        if w.parent_id == 0 {
            return false;
        }
        cur = w.parent_id;
    }
    false
}

struct TimerEntry {
    hwnd: usize,
    owner_tid: u32,
    id: usize,
    elapse_ms: u64,
    proc: usize,
    next_fire: std::time::Instant,
}

struct QueuedMsg {
    target_tid: u32,
    seq: u64,
    msg: WinMsg,
}

#[derive(Clone, Copy)]
struct RawInputRegistration {
    usage_page: u16,
    usage: u16,
    flags: u32,
    hwnd_target: usize,
}

#[derive(Clone, Copy)]
enum RawInputPayload {
    Mouse {
        us_flags: u16,
        us_button_flags: u16,
        us_button_data: u16,
        ul_raw_buttons: u32,
        l_last_x: i32,
        l_last_y: i32,
        ul_extra_information: u32,
    },
    Keyboard {
        make_code: u16,
        flags: u16,
        reserved: u16,
        vkey: u16,
        message: u32,
        extra_information: u32,
    },
}

#[derive(Clone, Copy)]
struct RawInputPacket {
    h_device: usize,
    wparam: usize,
    payload: RawInputPayload,
}

#[derive(Clone, Copy)]
struct LastClickInfo {
    hwnd: usize,
    button: u32,
    time_ms: u32,
    x: i32,
    y: i32,
}

struct User32State {
    next_hwnd: usize,
    next_atom: u16,
    classes: HashMap<String, usize>,
    class_cursors: HashMap<String, usize>,
    class_styles: HashMap<String, u32>,
    wnd_class_cursors: HashMap<usize, usize>,
    atoms: HashMap<u16, String>,
    windows: HashMap<usize, WindowEntry>,
    remote_fbs: HashMap<usize, ShmFb>,
    child_to_parent: HashMap<usize, usize>,
    wnd_longs: HashMap<(usize, i32), isize>,
    wnd_props: HashMap<(usize, String), usize>,
    reg_msgs: HashMap<String, u32>,
    next_reg_msg: u32,
    timers: Vec<TimerEntry>,
    queue: VecDeque<QueuedMsg>,
    next_msg_seq: u64,
    pending_hit_tests: Vec<PendingHitTest>,
    quit_posted: bool,
    quit_code: usize,
    active_hwnd: usize,
    focus_hwnd: usize,
    capture_hwnd: usize,
    current_cursor: usize,
    cursor_display_count: i32,
    cursor_x: i32,
    cursor_y: i32,
    raw_pointer_x: i32,
    raw_pointer_y: i32,
    clip_rect: Option<WinRect>,
    last_click: Option<LastClickInfo>,
    last_msg_pos: u32,
    last_wl_serial: u32,
    mods_depressed: u32,
    mods_locked: u32,
    key_state: [u8; 256],
    async_key_pressed: [bool; 256],
    raw_input_devices: HashMap<(u16, u16), RawInputRegistration>,
    raw_input_packets: HashMap<usize, RawInputPacket>,
    raw_input_order: VecDeque<usize>,
    next_raw_input_handle: usize,
    start_instant: std::time::Instant,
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
        let pid_tag = ((unsafe { getpid() } as usize) & 0x3FF) + 1;
        User32State {
            next_hwnd: (pid_tag << 16) | 0x0001,
            next_atom: 0xC001,
            classes: HashMap::new(),
            class_cursors: HashMap::new(),
            class_styles: HashMap::new(),
            wnd_class_cursors: HashMap::new(),
            atoms: HashMap::new(),
            windows: HashMap::new(),
            remote_fbs: HashMap::new(),
            child_to_parent: HashMap::new(),
            wnd_longs: HashMap::new(),
            wnd_props: HashMap::new(),
            reg_msgs: HashMap::new(),
            next_reg_msg: 0xC001,
            timers: Vec::new(),
            queue: VecDeque::new(),
            next_msg_seq: 1,
            pending_hit_tests: Vec::new(),
            quit_posted: false,
            quit_code: 0,
            active_hwnd: 0,
            focus_hwnd: 0,
            capture_hwnd: 0,
            current_cursor: HCURSOR_TAG | 32512,
            cursor_display_count: 0,
            cursor_x: 0,
            cursor_y: 0,
            raw_pointer_x: 0,
            raw_pointer_y: 0,
            clip_rect: None,
            last_click: None,
            last_msg_pos: 0,
            last_wl_serial: 0,
            mods_depressed: 0,
            mods_locked: 0,
            key_state: [0u8; 256],
            async_key_pressed: [false; 256],
            raw_input_devices: HashMap::new(),
            raw_input_packets: HashMap::new(),
            raw_input_order: VecDeque::new(),
            next_raw_input_handle: 0x2000_0001,
            start_instant: std::time::Instant::now(),
            auto_quit_after_frames: auto_quit,
            frames_presented: 0,
        }
    });
    f(st)
}

fn resolve_root_window(st: &User32State, mut id: usize) -> (usize, i32, i32) {
    let mut ox = 0i32;
    let mut oy = 0i32;
    let mut depth = 0;
    while depth < 16 {
        let Some(w) = st.windows.get(&id) else {
            break;
        };
        if w.parent_id == 0 || !st.windows.contains_key(&w.parent_id) {
            break;
        }
        ox += w.rel_x;
        oy += w.rel_y;
        id = w.parent_id;
        depth += 1;
    }
    (id, ox, oy)
}

pub fn present_hwnd_now(hwnd: usize) {
    with_user32(|st| {
        let (root_id, ox, oy) = resolve_root_window(st, hwnd);
        if root_id != hwnd {
            let child_copy = st.windows.get_mut(&hwnd).map(|cw| {
                (
                    cw.wayland.width as usize,
                    cw.wayland.height as usize,
                    cw.wayland.pixels_mut().to_vec(),
                )
            });
            if let (Some((cw, ch, cpix)), Some(rwin)) = (child_copy, st.windows.get_mut(&root_id)) {
                rwin.wayland.poll_and_dispatch(0);
                let rw = rwin.wayland.width as usize;
                let rh = rwin.wayland.height as usize;
                let dst = rwin.wayland.pixels_mut();
                let ox_u = ox.max(0) as usize;
                let oy_u = oy.max(0) as usize;
                let copy_w = cw.min(rw.saturating_sub(ox_u));
                let copy_h = ch.min(rh.saturating_sub(oy_u));
                for y in 0..copy_h {
                    let s_off = y * cw;
                    let d_off = (oy_u + y) * rw + ox_u;
                    if s_off + copy_w <= cpix.len() && d_off + copy_w <= dst.len() {
                        dst[d_off..d_off + copy_w].copy_from_slice(&cpix[s_off..s_off + copy_w]);
                    }
                }
                rwin.present_w = 0;
                rwin.present_h = 0;
                rwin.wayland.present();
                st.frames_presented += 1;
            }
            return;
        }
        if st.windows.contains_key(&hwnd) {
            // Check if any visible descendant has an active ShmFb layer; if so, composite
            // everything offscreen first so we never flash the root's black under-layer!
            let ids: Vec<usize> = st.windows.keys().copied().collect();
            let has_child_fb = ids.iter().any(|&cid| {
                cid != hwnd
                    && st
                        .windows
                        .get(&cid)
                        .is_some_and(|cw| cw.last_fb_seq > 0 && cw.shm_fb.is_some())
                    && resolve_root_window(st, cid).0 == hwnd
                    && is_descendant_visible(st, cid, hwnd)
            });
            if has_child_fb {
                if let Some(rw) = st.windows.get_mut(&hwnd) {
                    rw.composite_dirty = true;
                }
                sync_shm_fbs_in_state(st);
                return;
            }
            if let Some(win) = st.windows.get_mut(&hwnd) {
                win.wayland.poll_and_dispatch(0);
                win.present_w = 0;
                win.present_h = 0;
                win.wayland.present();
                st.frames_presented += 1;
            }
            return;
        }
        if let Some(fb) = st.remote_fbs.get(&hwnd) {
            fb.bump_seq();
        } else if let Some((_, root_id, _, _, _, _)) = read_remote_hwnd_meta(hwnd)
            && let Some(fb) = st.remote_fbs.get(&root_id)
        {
            fb.bump_seq();
        }
    });
}

pub fn present_hwnd_pixels(hwnd: usize, src_w: u32, src_h: u32, src: &[u32]) {
    with_user32(|st| {
        let (root_id, ox, oy) = resolve_root_window(st, hwnd);
        if let Some(win) = st.windows.get_mut(&root_id) {
            win.wayland.poll_and_dispatch(0);
            let dst_w = win.wayland.width as usize;
            let dst_h = win.wayland.height as usize;
            let dst = win.wayland.pixels_mut();
            let ox_u = ox.max(0) as usize;
            let oy_u = oy.max(0) as usize;
            let sw = src_w as usize;
            let sh = src_h as usize;
            if ox_u == 0
                && oy_u == 0
                && sw > 0
                && sh > 0
                && dst_w > 0
                && dst_h > 0
                && (sw != dst_w || sh != dst_h)
                && sw.saturating_mul(sh) <= src.len()
                && dst_w.saturating_mul(dst_h) <= dst.len()
            {
                // Scale swapchain image to fill the target window (matching Windows DWM flip-model
                // presentation when swapchain backbuffer resolution differs from window size).
                win.present_w = src_w;
                win.present_h = src_h;
                let x_map: Vec<usize> = (0..dst_w).map(|x| (x * sw) / dst_w).collect();
                for y in 0..dst_h {
                    let sy = (y * sh) / dst_h;
                    let s_row = &src[sy * sw..(sy + 1) * sw];
                    let d_row = &mut dst[y * dst_w..(y + 1) * dst_w];
                    for (dx, &sx) in x_map.iter().enumerate() {
                        d_row[dx] = s_row[sx];
                    }
                }
            } else {
                win.present_w = 0;
                win.present_h = 0;
                let copy_w = dst_w.saturating_sub(ox_u).min(sw);
                let copy_h = dst_h.saturating_sub(oy_u).min(sh);
                for y in 0..copy_h {
                    let s_off = y * sw;
                    let d_off = (oy_u + y) * dst_w + ox_u;
                    if s_off + copy_w <= src.len() && d_off + copy_w <= dst.len() {
                        dst[d_off..d_off + copy_w].copy_from_slice(&src[s_off..s_off + copy_w]);
                    }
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

#[allow(clippy::too_many_arguments)]
pub fn present_hwnd_dmabuf(
    hwnd: usize,
    tex_key: u64,
    fd: i32,
    src_w: u32,
    src_h: u32,
    stride: u32,
    offset: u32,
    fourcc: u32,
    modifier: u64,
) -> bool {
    // Wait for the previous wl_surface.frame VSync callback WITHOUT holding the USER32
    // lock so input/message-pump threads never stall during VBlank waits.
    let _ = wait_hwnd_vblank(hwnd);
    with_user32(|st| {
        let (root_id, ox, oy) = resolve_root_window(st, hwnd);
        if ox != 0 || oy != 0 {
            return false;
        }
        if let Some(win) = st.windows.get_mut(&root_id) {
            win.wayland.poll_and_dispatch(0);
            let ok = win
                .wayland
                .present_dmabuf(tex_key, fd, src_w, src_h, stride, offset, fourcc, modifier);
            if ok {
                win.present_w = src_w;
                win.present_h = src_h;
                st.frames_presented += 1;
                if let Some(limit) = st.auto_quit_after_frames
                    && st.frames_presented >= limit
                {
                    st.quit_posted = true;
                    st.quit_code = 0;
                }
            }
            ok
        } else {
            false
        }
    })
}

pub fn is_hwnd_dmabuf_busy(hwnd: usize, tex_key: u64) -> bool {
    with_user32(|st| {
        let (root_id, _, _) = resolve_root_window(st, hwnd);
        st.windows
            .get_mut(&root_id)
            .is_some_and(|w| w.wayland.is_dmabuf_busy(tex_key))
    })
}

pub fn wait_hwnd_vblank(hwnd: usize) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(45);
    loop {
        let state = with_user32(|st| {
            let target = if hwnd != 0 {
                resolve_root_window(st, hwnd).0
            } else {
                st.active_hwnd
            };
            if let Some(win) = st.windows.get_mut(&target)
                && win.wayland.is_wayland()
            {
                Some(win.wayland.pending_frame_fd())
            } else {
                None
            }
        });
        match state {
            None => return false,
            Some(None) => return true,
            Some(Some(fd)) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return true;
                }
                let rem_ms = (deadline - now).as_millis().clamp(1, 45) as i32;
                WaylandWindow::wait_fd_readable(fd, rem_ms);
            }
        }
    }
}

pub fn get_hwnd_size(hwnd: usize) -> Option<(u32, u32)> {
    with_user32(|st| {
        st.windows
            .get(&hwnd)
            .map(|w| (w.wayland.width, w.wayland.height))
    })
}

pub fn get_primary_hwnd() -> usize {
    with_user32(|st| {
        st.windows
            .iter()
            .max_by_key(|(id, w)| {
                let area = (w.wayland.width as u64) * (w.wayland.height as u64);
                (area, **id)
            })
            .map(|(id, _)| *id)
            .unwrap_or(0)
    })
}

pub fn with_window_dc<F>(hdc: *mut c_void, f: F)
where
    F: FnOnce(&mut GdiDcState, &mut [u32], u32, u32),
{
    with_window_dc_offset(hdc, |dc, pixels, w, h, _ox, _oy| f(dc, pixels, w, h));
}

pub fn with_window_dc_offset<F>(hdc: *mut c_void, f: F)
where
    F: FnOnce(&mut GdiDcState, &mut [u32], u32, u32, i32, i32),
{
    let hwnd_id = hdc as usize;
    if hwnd_id >= 0x2000_0000 {
        let _ = crate::gdi32::with_mem_dc(hdc, |dc, pixels, w, h| f(dc, pixels, w, h, 0, 0));
        return;
    }
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&hwnd_id) {
            let w = win.wayland.width;
            let h = win.wayland.height;
            let dc = &mut win.dc;
            let pixels = win.wayland.pixels_mut();
            f(dc, pixels, w, h, 0, 0);
            return;
        }
        if let Some((_, root_id, ox, oy, hw, hh)) = read_remote_hwnd_meta(hwnd_id) {
            let own_exists =
                hw > 32 && hh > 32 && std::path::Path::new(&ShmFb::path_for(hwnd_id)).exists();
            let (fb_id, exp_dims, draw_ox, draw_oy) = if own_exists {
                (hwnd_id, Some((hw, hh)), 0, 0)
            } else {
                let root_dims = read_remote_hwnd_meta(root_id).map(|(_, _, _, _, rw, rh)| (rw, rh));
                (root_id, root_dims, ox, oy)
            };
            let need_reopen = st.remote_fbs.get(&fb_id).is_none_or(|fb| {
                fb.w == 0 || fb.h == 0 || exp_dims.is_some_and(|(rw, rh)| fb.w != rw || fb.h != rh)
            });
            if need_reopen && let Some(fb) = ShmFb::open(fb_id) {
                st.remote_fbs.insert(fb_id, fb);
            }
            if let Some(fb) = st.remote_fbs.get_mut(&fb_id) {
                let w = fb.w;
                let h = fb.h;
                let mut dc = GdiDcState::default();
                let pixels = fb.pixels_mut();
                f(&mut dc, pixels, w, h, draw_ox, draw_oy);
            }
        }
    });
}

fn republish_subtree_meta(st: &User32State, start_id: usize) {
    let mut stack = vec![start_id];
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        visited += 1;
        if visited > 128 {
            break;
        }
        if let Some(w) = st.windows.get(&cur)
            && !w.is_message_only
        {
            let (root_id, ox, oy) = resolve_root_window(st, cur);
            publish_hwnd_meta(cur, root_id, ox, oy, w.wayland.width, w.wayland.height);
        }
        for (&cid, cw) in &st.windows {
            if cw.parent_id == cur {
                stack.push(cid);
            }
        }
    }
}

fn call_wnd_proc(wnd_proc: usize, hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    if wnd_proc == 0 {
        return 0;
    }
    if crate::runtime::WOW64_MODE.load(core::sync::atomic::Ordering::Relaxed) != 0
        && wnd_proc < 0x1_0000_0000
    {
        return crate::wow64_bridge::call_win32_stdcall4(
            wnd_proc as u32,
            hwnd as u32,
            msg,
            wp as u32,
            lp as u32,
        );
    }
    let f: WndProcFn = unsafe { core::mem::transmute(wnd_proc) };
    // Re-arm SUD on THIS thread (never touch global SUD_SELECTOR from worker threads!)
    let prev = sud_swap(SUD_BLOCK);
    let ret = f(hwnd, msg, wp, lp);
    sud_set(prev);
    ret
}

/* ---------------- USER32.dll `extern "win64"` Exports ---------------- */

fn register_class_name(name: String, proc: usize, h_cursor: usize, style: u32) -> u16 {
    let key = name.to_ascii_lowercase();
    with_user32(|st| {
        st.classes.insert(key.clone(), proc);
        st.class_cursors.insert(key.clone(), h_cursor);
        st.class_styles.insert(key.clone(), style);
        let atom = st.next_atom;
        st.next_atom = st.next_atom.wrapping_add(1).max(0xC001);
        st.atoms.insert(atom, key);
        atom
    })
}

unsafe extern "win64" fn u32_register_class_ex_a(wc: *const WndClassExA) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let wc_ref = unsafe { &*wc };
    let name = if (wc_ref.lpsz_class_name as usize) < 0x10000 {
        format!("#atom_{}", wc_ref.lpsz_class_name as usize)
    } else {
        unsafe { read_ansi_cstr(wc_ref.lpsz_class_name, 256) }
    };
    register_class_name(
        name,
        wc_ref.lpfn_wnd_proc,
        wc_ref.h_cursor as usize,
        wc_ref.style,
    )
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
    register_class_name(
        name,
        wc_ref.lpfn_wnd_proc,
        wc_ref.h_cursor as usize,
        wc_ref.style,
    )
}

fn strip_win32_mnemonic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            if chars.peek() == Some(&'&') {
                out.push('&');
                chars.next();
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn draw_rect_outline(pixels: &mut [u32], w: u32, h: u32, r: WinRect, color: u32) {
    if r.right <= r.left || r.bottom <= r.top {
        return;
    }
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.top + 1,
        },
        color,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.bottom - 1,
            right: r.right,
            bottom: r.bottom,
        },
        color,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.top,
            right: r.left + 1,
            bottom: r.bottom,
        },
        color,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.right - 1,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        },
        color,
    );
}

fn wrap_text_lines(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(8);
    let mut lines = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut cur = String::new();
        for word in line.split(' ') {
            if cur.is_empty() {
                if word.chars().count() <= limit {
                    cur.push_str(word);
                } else {
                    let mut chunk = String::new();
                    for ch in word.chars() {
                        chunk.push(ch);
                        if chunk.chars().count() >= limit {
                            lines.push(core::mem::take(&mut chunk));
                        }
                    }
                    cur = chunk;
                }
            } else if cur.chars().count() + 1 + word.chars().count() <= limit {
                cur.push(' ');
                cur.push_str(word);
            } else {
                lines.push(core::mem::take(&mut cur));
                if word.chars().count() <= limit {
                    cur.push_str(word);
                } else {
                    let mut chunk = String::new();
                    for ch in word.chars() {
                        chunk.push(ch);
                        if chunk.chars().count() >= limit {
                            lines.push(core::mem::take(&mut chunk));
                        }
                    }
                    cur = chunk;
                }
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn draw_multiline_clipped(
    pixels: &mut [u32],
    w: u32,
    h: u32,
    rect: WinRect,
    text: &str,
    fg: u32,
    px_height: u32,
    scroll_bottom: bool,
) {
    if text.is_empty() {
        return;
    }
    let pad_x = 6i32;
    let pad_y = 4i32;
    let inner_w = (rect.right - rect.left - pad_x * 2).max(16);
    let inner_h = (rect.bottom - rect.top - pad_y * 2).max(12);
    let char_w = ((px_height as i32) * 6 / 10).max(7);
    let line_h = (px_height as i32 + 3).max(12);
    let max_chars = (inner_w / char_w).max(6) as usize;
    let max_lines = (inner_h / line_h).max(1) as usize;

    let lines = wrap_text_lines(text, max_chars);
    let start_idx = if scroll_bottom && lines.len() > max_lines {
        lines.len() - max_lines
    } else {
        0
    };

    for (row, line) in lines.iter().skip(start_idx).take(max_lines).enumerate() {
        if line.is_empty() {
            continue;
        }
        let tx = rect.left + pad_x;
        let ty = rect.top + pad_y + (row as i32) * line_h;
        if ty + line_h > rect.bottom {
            break;
        }
        let clipped: String = line.chars().take(max_chars).collect();
        if !fonts::draw_text_aa(pixels, w, h, tx, ty, &clipped, fg, px_height, false) {
            draw_text_raw(pixels, w, h, tx, ty, &clipped, fg, None, 1);
        }
    }
}

fn render_child_controls(win: &mut WindowEntry) {
    if win.children.is_empty() && !win.is_dialog {
        return;
    }
    let w = win.wayland.width;
    let h = win.wayland.height;
    let pixels = win.wayland.pixels_mut();

    // Clean dark Win32 dialog background + 1px accent bar + subtle frame border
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
    draw_rect_outline(
        pixels,
        w,
        h,
        WinRect {
            left: 0,
            top: 0,
            right: w as i32,
            bottom: h as i32,
        },
        0xFF31_465C,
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

    let top_clear = !win.is_dialog || win.children.iter().all(|c| !c.visible || c.y >= 24);
    if top_clear
        && !win.title.is_empty()
        && !fonts::draw_text_aa(pixels, w, h, 15, 6, &win.title, 0xFF66_C0F4, 15, true)
    {
        draw_text_raw(pixels, w, h, 14, 6, &win.title, 0xFF66_C0F4, None, 1);
    }

    for c in &win.children {
        if !c.visible {
            continue;
        }
        let rect = WinRect {
            left: c.x,
            top: c.y,
            right: c.x + c.w,
            bottom: c.y + c.h,
        };
        let lc = c.class_name.to_ascii_lowercase();
        if lc.contains("button") {
            let btn_type = c.style & 0x0F;
            let label = strip_win32_mnemonic(&c.text);
            let fg = if c.enabled { 0xFFFF_FFFF } else { 0xFF7B_8D9E };
            if matches!(btn_type, 0x02 | 0x03 | 0x05 | 0x06 | 0x04 | 0x09) {
                // Checkbox or Radio button
                let box_sz = 14i32;
                let bx = rect.left + 2;
                let by = rect.top + ((c.h - box_sz) / 2).max(0);
                let box_rect = WinRect {
                    left: bx,
                    top: by,
                    right: bx + box_sz,
                    bottom: by + box_sz,
                };
                fill_rect_raw(pixels, w, h, box_rect, 0xFF10_1822);
                draw_rect_outline(
                    pixels,
                    w,
                    h,
                    box_rect,
                    if c.enabled { 0xFF66_C0F4 } else { 0xFF47_596B },
                );
                if c.checked != 0 {
                    fill_rect_raw(
                        pixels,
                        w,
                        h,
                        WinRect {
                            left: bx + 3,
                            top: by + 3,
                            right: bx + box_sz - 3,
                            bottom: by + box_sz - 3,
                        },
                        0xFF66_C0F4,
                    );
                }
                let tx = bx + box_sz + 6;
                let ty = rect.top + ((c.h - 13) / 2).max(0);
                if !fonts::draw_text_aa(pixels, w, h, tx, ty, &label, fg, 13, false) {
                    draw_text_raw(pixels, w, h, tx, ty, &label, fg, None, 1);
                }
            } else if btn_type == 0x07 {
                // GroupBox
                draw_rect_outline(pixels, w, h, rect, 0xFF3A_506B);
                if !label.is_empty() {
                    let tx = rect.left + 8;
                    let ty = rect.top + 2;
                    if !fonts::draw_text_aa(pixels, w, h, tx, ty, &label, 0xFF9E_B8CF, 12, false) {
                        draw_text_raw(pixels, w, h, tx, ty, &label, 0xFF9E_B8CF, None, 1);
                    }
                }
            } else {
                // PushButton / DefPushButton
                let bg = if !c.enabled {
                    0xFF1E_2A36
                } else if c.pressed {
                    0xFF1B_374D
                } else if btn_type == 0x01 || c.ctrl_id == 1 {
                    0xFF2E_5270
                } else {
                    0xFF2A_475E
                };
                let border = if !c.enabled {
                    0xFF3B_4D5E
                } else if btn_type == 0x01 || c.ctrl_id == 1 {
                    0xFF66_C0F4
                } else {
                    0xFF4B_7496
                };
                fill_rect_raw(pixels, w, h, rect, bg);
                draw_rect_outline(pixels, w, h, rect, border);
                let (tw, th) = fonts::measure_text_aa(&label, 13, false)
                    .unwrap_or((label.len() as i32 * 8, 13));
                let tx = rect.left + ((c.w - tw) / 2).max(4);
                let ty = rect.top + ((c.h - th) / 2).max(2);
                if !fonts::draw_text_aa(pixels, w, h, tx, ty, &label, fg, 13, false) {
                    draw_text_raw(pixels, w, h, tx, ty, &label, fg, None, 1);
                }
            }
        } else if lc.contains("edit") || lc.contains("richedit") || lc.contains("listbox") {
            fill_rect_raw(pixels, w, h, rect, 0xFF10_1822);
            draw_rect_outline(pixels, w, h, rect, 0xFF3A_506B);
            draw_multiline_clipped(pixels, w, h, rect, &c.text, 0xFFDCE7F2, 13, c.scroll_bottom);
        } else if lc.contains("combobox") {
            fill_rect_raw(pixels, w, h, rect, 0xFF10_1822);
            draw_rect_outline(pixels, w, h, rect, 0xFF3A_506B);
            if !c.text.is_empty() {
                let tx = rect.left + 6;
                let ty = rect.top + ((c.h - 13) / 2).max(2);
                if !fonts::draw_text_aa(pixels, w, h, tx, ty, &c.text, 0xFFE5_EEF5, 13, false) {
                    draw_text_raw(pixels, w, h, tx, ty, &c.text, 0xFFE5_EEF5, None, 1);
                }
            }
        } else if lc.contains("progress") {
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
        } else if lc.contains("static") && (c.style & 0x1F) == 0x0E {
            // SS_BITMAP image placeholder panel
            fill_rect_raw(pixels, w, h, rect, 0xFF14_202E);
            draw_rect_outline(pixels, w, h, rect, 0xFF2B_4159);
        } else if !c.text.is_empty() {
            let label = strip_win32_mnemonic(&c.text);
            draw_multiline_clipped(pixels, w, h, rect, &label, 0xFFE5_EEF5, 13, false);
        }
    }
    if let Some(ref mut fb) = win.shm_fb {
        let src = win.wayland.pixels_mut();
        let dst = fb.pixels_mut();
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
        fb.bump_seq();
        win.last_fb_seq = fb.seq();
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
    let is_ws_child = parent_id != 0 && (parent as isize) != -3 && (style & WS_CHILD) != 0;
    let lower_cname = cname.to_ascii_lowercase();
    let is_builtin_ctrl = matches!(
        lower_cname.as_str(),
        "static" | "button" | "edit" | "msctls_progress32" | "listbox" | "combobox"
    );
    if is_ws_child && is_builtin_ctrl {
        let child_id = with_user32(|st| {
            if st.classes.get(&lower_cname).copied().unwrap_or(0) == 0
                && let Some(pwin) = st.windows.get_mut(&parent_id)
            {
                let id = st.next_hwnd;
                st.next_hwnd += 1;
                pwin.children.push(ChildControl {
                    id,
                    ctrl_id: (menu as usize) as i32,
                    class_name: cname.clone(),
                    text: title.clone(),
                    style,
                    ex_style,
                    x: x.max(0),
                    y: y.max(0),
                    w: w as i32,
                    h: h as i32,
                    visible: (style & 0x1000_0000) != 0,
                    enabled: (style & 0x0800_0000) == 0,
                    checked: 0,
                    pressed: false,
                    sel_start: 0,
                    sel_end: 0,
                    scroll_bottom: false,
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

    const WS_VISIBLE: u32 = 0x1000_0000;
    let is_message_only = (parent as isize) == -3
        || ((style & WS_VISIBLE) == 0 && width <= 0 && height <= 0 && !is_ws_child);
    let show_now = !is_ws_child
        && !is_message_only
        && (style & WS_VISIBLE) != 0
        && !(width <= 64 && height <= 64 && title.is_empty());
    let decorated = style_wants_ssd(style as isize);
    let (hwnd_id, wnd_proc, is_wl) = with_user32(|st| {
        let proc = st.classes.get(&lower_cname).copied().unwrap_or(0);
        let id = st.next_hwnd;
        st.next_hwnd += 1;
        let wayland = if show_now {
            WaylandWindow::create_with_decorations(&title, w, h, decorated)
        } else {
            WaylandWindow::create_headless(w, h)
        };
        let is_wl = wayland.is_wayland();
        let eff_parent = if is_ws_child { parent_id } else { 0 };
        let shm_fb = if !is_message_only
            && (eff_parent == 0 || (w > 32 && h > 32 && !is_builtin_control_class(&lower_cname)))
        {
            ShmFb::create(id, w, h)
        } else {
            None
        };
        st.windows.insert(
            id,
            WindowEntry {
                wnd_proc: proc,
                owner_tid: current_tid(),
                class_name: cname.clone(),
                title: title.clone(),
                wayland,
                dc: GdiDcState::default(),
                children: Vec::new(),
                needs_paint: true,
                update_dirty: true,
                is_message_only,
                is_dialog: false,
                dlg_proc: 0,
                dlg_ended: false,
                dlg_result: 0,
                parent_id: eff_parent,
                rel_x: if is_ws_child { x.max(0) } else { 0 },
                rel_y: if is_ws_child { y.max(0) } else { 0 },
                screen_x: if !is_ws_child && x != CW_USEDEFAULT && x.abs() < 100_000 {
                    x
                } else {
                    0
                },
                screen_y: if !is_ws_child && y != CW_USEDEFAULT && y.abs() < 100_000 {
                    y
                } else {
                    0
                },
                popup_parent_hwnd: 0,
                shm_fb,
                last_fb_seq: 0,
                composite_dirty: false,
                present_w: 0,
                present_h: 0,
            },
        );
        if eff_parent != 0 {
            st.child_to_parent.insert(id, eff_parent);
        }
        let (root_id, ox, oy) = resolve_root_window(st, id);
        if !is_message_only {
            publish_hwnd_meta(id, root_id, ox, oy, w, h);
        }
        st.wnd_longs.insert((id, -16), style as isize);
        st.wnd_longs.insert((id, -20), ex_style as isize);
        if is_ws_child && !menu.is_null() {
            st.wnd_longs.insert((id, -12), menu as isize);
        }
        (id, proc, is_wl)
    });

    eprintln!(
        "[glassbone-gui] CreateWindowExW('{}', class='{}', {}x{}, proc=0x{:x}) -> HWND=0x{:x} ({})",
        title,
        cname,
        w,
        h,
        wnd_proc,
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
    let cs_lp = if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
        crate::wow64_bridge::scratch_create_struct32(
            param as u32,
            inst as u32,
            menu as u32,
            parent as u32,
            h as i32,
            w as i32,
            y,
            x,
            style as i32,
            if (window_name as usize) < 0x1_0000_0000 {
                window_name as u32
            } else {
                0
            },
            if (class_name as usize) < 0x1_0000_0000 {
                class_name as u32
            } else {
                0
            },
            ex_style,
        ) as isize
    } else {
        (&cs as *const CreateStructW) as isize
    };
    const WM_NCCREATE: u32 = 0x0081;
    let _ = call_wnd_proc(wnd_proc, hwnd, WM_NCCREATE, 0, cs_lp);
    let _ = call_wnd_proc(wnd_proc, hwnd, WM_CREATE, 0, cs_lp);
    hwnd
}

/// Standard Win32 top-level windows with `WS_CAPTION` (and without `WS_POPUP`) expect
/// native window-manager titlebars, borders, and minimize/maximize/close controls.
fn style_wants_ssd(style: isize) -> bool {
    let s = style as u32;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    (s & WS_CHILD) == 0 && (s & WS_CAPTION) == WS_CAPTION && (s & WS_POPUP) == 0
}

/// Choose an existing live Wayland toplevel parent for a borderless popup / dropdown window
/// (e.g. Steam CEF `contextmenu_*` dropdowns) so it opens as a native `xdg_popup` anchored at
/// its exact `(dx, dy)` offset instead of a compositor-centered `xdg_toplevel`.
fn find_popup_parent_in_state(st: &User32State, id: usize) -> Option<(usize, i32, i32)> {
    let win = st.windows.get(&id)?;
    if win.parent_id != 0 || win.is_message_only {
        return None;
    }
    let style = st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0);
    let ex_style = st.wnd_longs.get(&(id, -20)).copied().unwrap_or(0) as u32;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    let is_borderless = !style_wants_ssd(style);
    let looks_like_popup = is_borderless
        && win.title.is_empty()
        && ((ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0
            || win.screen_x != 0
            || win.screen_y != 0
            || (win.wayland.width <= 600 && win.wayland.height <= 600));
    if !looks_like_popup {
        return None;
    }
    let candidate = if st.active_hwnd != 0
        && st.active_hwnd != id
        && st
            .windows
            .get(&st.active_hwnd)
            .is_some_and(|p| p.wayland.is_wayland() && p.popup_parent_hwnd == 0)
    {
        Some(st.active_hwnd)
    } else {
        st.windows
            .iter()
            .filter(|(pid, p)| **pid != id && p.wayland.is_wayland() && p.popup_parent_hwnd == 0)
            .max_by_key(|(pid, p)| {
                let area = (p.wayland.width as u64) * (p.wayland.height as u64);
                (area, **pid)
            })
            .map(|(pid, _)| *pid)
    }?;
    let parent = st.windows.get(&candidate)?;
    let dx = (win.screen_x - parent.screen_x).clamp(-64, parent.wayland.width as i32);
    let dy = (win.screen_y - parent.screen_y).clamp(-64, parent.wayland.height as i32);
    Some((candidate, dx, dy))
}

fn close_popup_for_hwnd_in_state(st: &mut User32State, id: usize) {
    let p_id = st
        .windows
        .get_mut(&id)
        .map(|w| {
            let p = w.popup_parent_hwnd;
            w.popup_parent_hwnd = 0;
            w.wayland.pixels_mut().fill(0);
            p
        })
        .unwrap_or(0);
    if p_id != 0
        && let Some(parent) = st.windows.get_mut(&p_id)
    {
        parent.wayland.close_popup(id);
    }
}

fn open_or_update_popup_in_state(
    st: &mut User32State,
    id: usize,
    p_id: usize,
    dx: i32,
    dy: i32,
) -> Option<(u32, u32)> {
    // Defer creating/presenting the Wayland xdg_popup until this popup root actually
    // has non-black painted pixels so newly shown popups never flash as an empty black box.
    // If a descendant ShmFb already has frames, mark composite_dirty so sync_shm_fbs_in_state
    // composites and presents it immediately on the next tick.
    let has_descendant_fb = st.windows.keys().copied().any(|cid| {
        st.windows
            .get(&cid)
            .is_some_and(|cw| cw.last_fb_seq > 0 && cw.shm_fb.is_some())
            && resolve_root_window(st, cid).0 == id
    });
    let (w, h, px, has_painted) = {
        let win = st.windows.get_mut(&id)?;
        win.popup_parent_hwnd = p_id;
        if has_descendant_fb {
            win.composite_dirty = true;
        }
        let w = win.wayland.width.max(1);
        let h = win.wayland.height.max(1);
        let pix = win.wayland.pixels_mut();
        let has_px = pix.iter().any(|&p| (p & 0x00FF_FFFF) != 0);
        if !has_px {
            (w, h, Vec::new(), false)
        } else {
            (w, h, pix.to_vec(), true)
        }
    };
    if !has_painted {
        return None;
    }
    if let Some(parent) = st.windows.get_mut(&p_id) {
        parent.wayland.present_popup(id, dx, dy, w, h, &px);
        return Some((w, h));
    }
    None
}

extern "win64" fn u32_show_window(hwnd: *mut c_void, cmd: i32) -> i32 {
    let _g = SudGuard::enter();
    const WS_VISIBLE: isize = 0x1000_0000;
    let id = hwnd as usize;
    let now_visible = cmd != 0;
    let (was_visible, promoted, hidden_title) = with_user32(|st| {
        if !st.windows.contains_key(&id)
            && let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get_mut(&pid)
        {
            let mut prev = false;
            if let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) {
                prev = c.visible;
                c.visible = now_visible;
            }
            pwin.needs_paint = true;
            render_child_controls(pwin);
            return (prev, None, None);
        }
        let cur_style = st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0);
        let prev_visible = (cur_style & WS_VISIBLE) != 0;
        let is_dlg = st.windows.get(&id).is_some_and(|w| w.is_dialog);
        let decorated = if is_dlg {
            ((cur_style as u32) & 0x00C0_0000) == 0x00C0_0000
        } else {
            style_wants_ssd(cur_style)
        };
        if let Some(style) = st.wnd_longs.get_mut(&(id, -16)) {
            if !now_visible {
                *style &= !WS_VISIBLE;
            } else {
                *style |= WS_VISIBLE;
            }
        }
        let (root_for_dirty, _, _) = resolve_root_window(st, id);
        if root_for_dirty != id
            && let Some(rw) = st.windows.get_mut(&root_for_dirty)
        {
            rw.composite_dirty = true;
        }
        if !now_visible {
            close_popup_for_hwnd_in_state(st, id);
            let mut closed_title = None;
            if let Some(win) = st.windows.get_mut(&id)
                && win.wayland.is_wayland()
            {
                let w = win.wayland.width;
                let h = win.wayland.height;
                let old_pixels = win.wayland.pixels_mut().to_vec();
                let mut hl = WaylandWindow::create_headless(w, h);
                let dst = hl.pixels_mut();
                let n = dst.len().min(old_pixels.len());
                dst[..n].copy_from_slice(&old_pixels[..n]);
                win.wayland = hl;
                closed_title = Some(win.title.clone());
            }
            return (prev_visible, None, closed_title);
        }
        if let Some((p_id, dx, dy)) = find_popup_parent_in_state(st, id) {
            if let Some((w, h)) = open_or_update_popup_in_state(st, id, p_id, dx, dy) {
                eprintln!(
                    "[glassbone-gui] ShowWindow(HWND=0x{id:x}, popup {w}x{h} @ {dx},{dy} on parent 0x{p_id:x}) -> native xdg_popup"
                );
            }
            return (prev_visible, None, None);
        }
        let init_cursor_shape = effective_cursor_shape(st);
        if let Some(win) = st.windows.get_mut(&id) {
            if win.parent_id == 0 && !win.is_message_only && !win.wayland.is_wayland() {
                let w = win.wayland.width.max(1);
                let h = win.wayland.height.max(1);
                let old_pixels = win.wayland.pixels_mut().to_vec();
                let old_w = win.wayland.width as usize;
                let old_h = win.wayland.height as usize;
                let mut wl = WaylandWindow::create_with_decorations(&win.title, w, h, decorated);
                if wl.is_wayland() {
                    wl.set_cursor_shape(init_cursor_shape);
                    let nw = wl.width as usize;
                    let nh = wl.height as usize;
                    let dst = wl.pixels_mut();
                    let cw = old_w.min(nw);
                    let ch = old_h.min(nh);
                    for y in 0..ch {
                        dst[y * nw..y * nw + cw]
                            .copy_from_slice(&old_pixels[y * old_w..y * old_w + cw]);
                    }
                    if cmd == 3 {
                        wl.set_maximized(true);
                    } else if matches!(cmd, 2 | 6 | 11) {
                        wl.set_minimized();
                    }
                    wl.present();
                    win.wayland = wl;
                    win.needs_paint = true;
                    win.update_dirty = true;
                    st.active_hwnd = id;
                    st.focus_hwnd = id;
                    if !win.children.is_empty() || win.is_dialog {
                        render_child_controls(win);
                    }
                    return (
                        prev_visible,
                        Some((win.title.clone(), win.wayland.width, win.wayland.height)),
                        None,
                    );
                }
            } else if win.wayland.is_wayland() {
                if matches!(cmd, 2 | 6 | 11) {
                    win.wayland.set_minimized();
                } else if cmd == 3 {
                    win.wayland.set_maximized(true);
                } else if matches!(cmd, 1 | 9) {
                    win.wayland.set_maximized(false);
                }
            }
            win.needs_paint = true;
            if !win.children.is_empty() || win.is_dialog {
                render_child_controls(win);
            }
        }
        (prev_visible, None, None)
    });
    if let Some((t, w, h)) = promoted {
        eprintln!(
            "[glassbone-gui] ShowWindow(HWND=0x{id:x}, '{t}', {w}x{h}) -> promoted to native Wayland window"
        );
    }
    if let Some(t) = hidden_title {
        eprintln!(
            "[glassbone-gui] ShowWindow(HWND=0x{id:x}, '{t}', SW_HIDE) -> closed native Wayland window"
        );
    }
    i32::from(was_visible)
}

fn set_hwnd_text(id: usize, s: String) -> i32 {
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let preview: String = s.chars().take(120).collect();
        eprintln!("[glassbone-gui] SetWindowText(HWND=0x{id:x}, '{preview}')");
    }
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&id) {
            win.wayland.set_title(&s);
            win.title = s;
            win.needs_paint = true;
            render_child_controls(win);
            1
        } else if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get_mut(&pid)
        {
            if let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) {
                let len = s.chars().count();
                c.text = s;
                c.sel_start = len;
                c.sel_end = len;
                c.scroll_bottom = false;
            }
            pwin.needs_paint = true;
            render_child_controls(pwin);
            1
        } else {
            0
        }
    })
}

fn get_hwnd_text_in_state(st: &User32State, id: usize) -> String {
    if let Some(win) = st.windows.get(&id) {
        return win.title.clone();
    }
    if let Some(&pid) = st.child_to_parent.get(&id)
        && let Some(pwin) = st.windows.get(&pid)
        && let Some(c) = pwin.children.iter().find(|c| c.id == id)
    {
        return c.text.clone();
    }
    String::new()
}

unsafe extern "win64" fn u32_set_window_text_w(hwnd: *mut c_void, text: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(text, 65536) };
    set_hwnd_text(hwnd as usize, s)
}

fn send_message_impl(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize, is_ansi: bool) -> isize {
    let id = hwnd as usize;
    if msg == WM_SETTEXT {
        let s = if is_ansi {
            unsafe { read_ansi_cstr(lp as *const u8, 65536) }
        } else {
            unsafe { read_wide_cstr(lp as *const u16, 65536) }
        };
        return set_hwnd_text(id, s) as isize;
    }
    if msg == WM_GETTEXT {
        let cap = wp;
        if cap == 0 || lp == 0 {
            return 0;
        }
        let s = with_user32(|st| get_hwnd_text_in_state(st, id));
        return if is_ansi {
            unsafe { crate::runtime::write_ansi_cstr(lp as *mut u8, cap, &s) as isize }
        } else {
            unsafe { crate::runtime::write_wide_cstr(lp as *mut u16, cap, &s) as isize }
        };
    }
    if msg == WM_GETTEXTLENGTH {
        let s = with_user32(|st| get_hwnd_text_in_state(st, id));
        return if is_ansi {
            s.len() as isize
        } else {
            s.encode_utf16().count() as isize
        };
    }

    // Handle messages sent directly to built-in child controls (Button, Edit, Static, ProgressBar)
    let child_parent = with_user32(|st| {
        if !st.windows.contains_key(&id) {
            st.child_to_parent.get(&id).copied()
        } else {
            None
        }
    });
    if let Some(pid) = child_parent {
        if msg == BM_CLICK {
            let click_info = with_user32(|st| {
                let pwin = st.windows.get_mut(&pid)?;
                let c = pwin.children.iter_mut().find(|c| c.id == id)?;
                let btn_type = c.style & 0x0F;
                if matches!(btn_type, 0x03 | 0x06) {
                    c.checked = u32::from(c.checked == 0);
                }
                let ctrl_id = c.ctrl_id;
                render_child_controls(pwin);
                Some(ctrl_id)
            });
            if let Some(ctrl_id) = click_info {
                return send_message_impl(
                    pid as *mut c_void,
                    WM_COMMAND,
                    (ctrl_id as u16) as usize,
                    id as isize,
                    false,
                );
            }
            return 0;
        }
        return with_user32(|st| {
            let Some(pwin) = st.windows.get_mut(&pid) else {
                return 0;
            };
            let Some(c) = pwin.children.iter_mut().find(|c| c.id == id) else {
                return 0;
            };
            match msg {
                EM_GETSEL => {
                    if wp != 0 {
                        unsafe { *(wp as *mut u32) = c.sel_start as u32 };
                    }
                    if lp != 0 {
                        unsafe { *(lp as *mut u32) = c.sel_end as u32 };
                    }
                    (((c.sel_end & 0xFFFF) << 16) | (c.sel_start & 0xFFFF)) as isize
                }
                EM_SETSEL => {
                    let len = c.text.chars().count();
                    let s = wp as i32;
                    let e = lp as i32;
                    if s < 0 {
                        c.sel_start = len;
                        c.sel_end = len;
                    } else {
                        let ss = (s as usize).min(len);
                        let ee = if e < 0 { len } else { (e as usize).min(len) };
                        c.sel_start = ss.min(ee);
                        c.sel_end = ss.max(ee);
                    }
                    0
                }
                EM_REPLACESEL => {
                    let repl = if lp == 0 {
                        String::new()
                    } else if is_ansi {
                        unsafe { read_ansi_cstr(lp as *const u8, 65536) }
                    } else {
                        unsafe { read_wide_cstr(lp as *const u16, 65536) }
                    };
                    let chars: Vec<char> = c.text.chars().collect();
                    let len = chars.len();
                    let s = c.sel_start.min(len);
                    let e = c.sel_end.min(len).max(s);
                    let mut next = String::with_capacity(c.text.len() + repl.len());
                    for &ch in &chars[..s] {
                        next.push(ch);
                    }
                    next.push_str(&repl);
                    let new_pos = s + repl.chars().count();
                    for &ch in &chars[e..] {
                        next.push(ch);
                    }
                    if !repl.is_empty() {
                        let line_preview = repl.trim();
                        if !line_preview.is_empty() {
                            eprintln!("[glassbone-dlg-edit] ctrl={}: {line_preview}", c.ctrl_id);
                        }
                    }
                    c.text = next;
                    c.sel_start = new_pos;
                    c.sel_end = new_pos;
                    c.scroll_bottom = true;
                    pwin.needs_paint = true;
                    render_child_controls(pwin);
                    0
                }
                EM_LINESCROLL | EM_SCROLLCARET => 1,
                EM_GETLINECOUNT => c.text.split('\n').count().max(1) as isize,
                EM_LIMITTEXT | WM_SETFONT | STM_SETIMAGE => 0,
                BM_GETCHECK => c.checked as isize,
                BM_SETCHECK => {
                    c.checked = wp as u32;
                    pwin.needs_paint = true;
                    render_child_controls(pwin);
                    0
                }
                0x0402 | 0x0406 => {
                    // PBM_SETPOS / PBM_SETRANGE32
                    if msg == 0x0402 {
                        c.progress_pos = wp as u32;
                    } else if lp > 0 {
                        c.progress_max = lp as u32;
                    }
                    render_child_controls(pwin);
                    0
                }
                _ => 0,
            }
        });
    }

    let info = with_user32(|st| {
        st.windows
            .get(&id)
            .map(|w| (w.is_dialog, w.wnd_proc, w.dlg_proc))
    });
    if let Some((is_dialog, wnd_proc, _dlg_proc)) = info {
        if is_dialog {
            return dispatch_dialog_message(hwnd, msg, wp, lp);
        }
        if wnd_proc != 0 {
            return call_wnd_proc(wnd_proc, hwnd, msg, wp, lp);
        }
    }
    0
}

unsafe extern "win64" fn u32_send_message_w(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    send_message_impl(hwnd, msg, wp, lp, false)
}

unsafe extern "win64" fn u32_send_message_a(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    send_message_impl(hwnd, msg, wp, lp, true)
}

fn find_deepest_child_at(st: &User32State, root_id: usize, x: i32, y: i32) -> (usize, i32, i32) {
    const WS_VISIBLE: isize = 0x1000_0000;
    let mut cur = root_id;
    let mut lx = x;
    let mut ly = y;
    for _ in 0..16 {
        let mut best: Option<(usize, i32, i32)> = None;
        for (&cid, cw) in &st.windows {
            if cw.parent_id != cur || cw.is_message_only {
                continue;
            }
            let vis = st
                .wnd_longs
                .get(&(cid, -16))
                .map(|&s| (s & WS_VISIBLE) != 0)
                .unwrap_or(true);
            if !vis {
                continue;
            }
            let cx = lx - cw.rel_x;
            let cy = ly - cw.rel_y;
            if cx >= 0 && cy >= 0 && cx < cw.wayland.width as i32 && cy < cw.wayland.height as i32 {
                // Prefer highest HWND id (most recently created child in Z-order)
                if best.is_none_or(|(bid, _, _)| cid > bid) {
                    best = Some((cid, cx, cy));
                }
            }
        }
        if let Some((cid, cx, cy)) = best {
            cur = cid;
            lx = cx;
            ly = cy;
        } else {
            break;
        }
    }
    (cur, lx, ly)
}

fn find_default_focus_child(st: &User32State, root_id: usize) -> usize {
    let (cx, cy) = st
        .windows
        .get(&root_id)
        .map(|w| (w.wayland.width as i32 / 2, w.wayland.height as i32 / 2))
        .unwrap_or((100, 100));
    find_deepest_child_at(st, root_id, cx, cy).0
}

fn is_descendant_or_self(st: &User32State, hwnd: usize, root_id: usize) -> bool {
    if hwnd == 0 || !st.windows.contains_key(&hwnd) {
        return false;
    }
    resolve_root_window(st, hwnd).0 == root_id
}

/// Maps Linux evdev keycode -> (Windows VK code, unshifted ASCII/UTF-16 char, shifted char).
fn evdev_to_win_key(code: u32) -> (u8, u16, u16) {
    match code {
        1 => (0x1B, 0x1B, 0x1B), // ESC
        2 => (b'1', b'1' as u16, b'!' as u16),
        3 => (b'2', b'2' as u16, b'@' as u16),
        4 => (b'3', b'3' as u16, b'#' as u16),
        5 => (b'4', b'4' as u16, b'$' as u16),
        6 => (b'5', b'5' as u16, b'%' as u16),
        7 => (b'6', b'6' as u16, b'^' as u16),
        8 => (b'7', b'7' as u16, b'&' as u16),
        9 => (b'8', b'8' as u16, b'*' as u16),
        10 => (b'9', b'9' as u16, b'(' as u16),
        11 => (b'0', b'0' as u16, b')' as u16),
        12 => (0xBD, b'-' as u16, b'_' as u16), // VK_OEM_MINUS
        13 => (0xBB, b'=' as u16, b'+' as u16), // VK_OEM_PLUS
        14 => (0x08, 0x08, 0x08),               // VK_BACK
        15 => (0x09, 0x09, 0x09),               // VK_TAB
        16 => (b'Q', b'q' as u16, b'Q' as u16),
        17 => (b'W', b'w' as u16, b'W' as u16),
        18 => (b'E', b'e' as u16, b'E' as u16),
        19 => (b'R', b'r' as u16, b'R' as u16),
        20 => (b'T', b't' as u16, b'T' as u16),
        21 => (b'Y', b'y' as u16, b'Y' as u16),
        22 => (b'U', b'u' as u16, b'U' as u16),
        23 => (b'I', b'i' as u16, b'I' as u16),
        24 => (b'O', b'o' as u16, b'O' as u16),
        25 => (b'P', b'p' as u16, b'P' as u16),
        26 => (0xDB, b'[' as u16, b'{' as u16),
        27 => (0xDD, b']' as u16, b'}' as u16),
        28 | 96 => (0x0D, 0x0D, 0x0D), // ENTER / KPENTER
        29 | 97 => (0x11, 0, 0),       // VK_CONTROL
        30 => (b'A', b'a' as u16, b'A' as u16),
        31 => (b'S', b's' as u16, b'S' as u16),
        32 => (b'D', b'd' as u16, b'D' as u16),
        33 => (b'F', b'f' as u16, b'F' as u16),
        34 => (b'G', b'g' as u16, b'G' as u16),
        35 => (b'H', b'h' as u16, b'H' as u16),
        36 => (b'J', b'j' as u16, b'J' as u16),
        37 => (b'K', b'k' as u16, b'K' as u16),
        38 => (b'L', b'l' as u16, b'L' as u16),
        39 => (0xBA, b';' as u16, b':' as u16),
        40 => (0xDE, b'\'' as u16, b'"' as u16),
        41 => (0xC0, b'`' as u16, b'~' as u16),
        42 | 54 => (0x10, 0, 0), // VK_SHIFT
        43 => (0xDC, b'\\' as u16, b'|' as u16),
        44 => (b'Z', b'z' as u16, b'Z' as u16),
        45 => (b'X', b'x' as u16, b'X' as u16),
        46 => (b'C', b'c' as u16, b'C' as u16),
        47 => (b'V', b'v' as u16, b'V' as u16),
        48 => (b'B', b'b' as u16, b'B' as u16),
        49 => (b'N', b'n' as u16, b'N' as u16),
        50 => (b'M', b'm' as u16, b'M' as u16),
        51 => (0xBC, b',' as u16, b'<' as u16),
        52 => (0xBE, b'.' as u16, b'>' as u16),
        53 => (0xBF, b'/' as u16, b'?' as u16),
        56 | 100 => (0x12, 0, 0),                      // VK_MENU (Alt)
        57 => (0x20, b' ' as u16, b' ' as u16),        // VK_SPACE
        58 => (0x14, 0, 0),                            // VK_CAPITAL
        59..=68 => ((0x70 + (code - 59)) as u8, 0, 0), // F1..F10
        87 => (0x7A, 0, 0),                            // F11
        88 => (0x7B, 0, 0),                            // F12
        102 => (0x24, 0, 0),                           // VK_HOME
        103 => (0x26, 0, 0),                           // VK_UP
        104 => (0x21, 0, 0),                           // VK_PRIOR (PageUp)
        105 => (0x25, 0, 0),                           // VK_LEFT
        106 => (0x27, 0, 0),                           // VK_RIGHT
        107 => (0x23, 0, 0),                           // VK_END
        108 => (0x28, 0, 0),                           // VK_DOWN
        109 => (0x22, 0, 0),                           // VK_NEXT (PageDown)
        110 => (0x2D, 0, 0),                           // VK_INSERT
        111 => (0x2E, 0, 0),                           // VK_DELETE
        _ => ((code & 0xFF) as u8, 0, 0),
    }
}

fn current_mk_flags(st: &User32State) -> usize {
    let mut mk = 0usize;
    if (st.key_state[0x01] & 0x80) != 0 {
        mk |= 0x0001; // MK_LBUTTON
    }
    if (st.key_state[0x02] & 0x80) != 0 {
        mk |= 0x0002; // MK_RBUTTON
    }
    if (st.key_state[0x10] & 0x80) != 0 {
        mk |= 0x0004; // MK_SHIFT
    }
    if (st.key_state[0x11] & 0x80) != 0 {
        mk |= 0x0008; // MK_CONTROL
    }
    if (st.key_state[0x04] & 0x80) != 0 {
        mk |= 0x0010; // MK_MBUTTON
    }
    if (st.key_state[0x05] & 0x80) != 0 {
        mk |= 0x0020; // MK_XBUTTON1
    }
    if (st.key_state[0x06] & 0x80) != 0 {
        mk |= 0x0040; // MK_XBUTTON2
    }
    mk
}

fn current_raw_mouse_buttons(st: &User32State) -> u32 {
    let mut b = 0u32;
    if (st.key_state[0x01] & 0x80) != 0 {
        b |= 0x01;
    }
    if (st.key_state[0x02] & 0x80) != 0 {
        b |= 0x02;
    }
    if (st.key_state[0x04] & 0x80) != 0 {
        b |= 0x04;
    }
    if (st.key_state[0x05] & 0x80) != 0 {
        b |= 0x08;
    }
    if (st.key_state[0x06] & 0x80) != 0 {
        b |= 0x10;
    }
    b
}

fn clamp_to_clip_rect(st: &User32State, x: i32, y: i32) -> (i32, i32) {
    if let Some(rc) = st.clip_rect {
        let max_x = (rc.right - 1).max(rc.left);
        let max_y = (rc.bottom - 1).max(rc.top);
        (x.clamp(rc.left, max_x), y.clamp(rc.top, max_y))
    } else {
        (x, y)
    }
}

fn map_evdev_mouse_button(button: u32) -> Option<(usize, u32, u32, u32, u16, u16, usize)> {
    match button {
        0x110 => Some((
            0x01,
            WM_LBUTTONDOWN,
            WM_LBUTTONUP,
            WM_LBUTTONDBLCLK,
            RI_MOUSE_LEFT_BUTTON_DOWN,
            RI_MOUSE_LEFT_BUTTON_UP,
            0,
        )),
        0x111 => Some((
            0x02,
            WM_RBUTTONDOWN,
            WM_RBUTTONUP,
            WM_RBUTTONDBLCLK,
            RI_MOUSE_RIGHT_BUTTON_DOWN,
            RI_MOUSE_RIGHT_BUTTON_UP,
            0,
        )),
        0x112 => Some((
            0x04,
            WM_MBUTTONDOWN,
            WM_MBUTTONUP,
            WM_MBUTTONDBLCLK,
            RI_MOUSE_MIDDLE_BUTTON_DOWN,
            RI_MOUSE_MIDDLE_BUTTON_UP,
            0,
        )),
        0x113 => Some((
            0x05,
            WM_XBUTTONDOWN,
            WM_XBUTTONUP,
            WM_XBUTTONDBLCLK,
            RI_MOUSE_BUTTON_4_DOWN,
            RI_MOUSE_BUTTON_4_UP,
            1,
        )),
        0x114 => Some((
            0x06,
            WM_XBUTTONDOWN,
            WM_XBUTTONUP,
            WM_XBUTTONDBLCLK,
            RI_MOUSE_BUTTON_5_DOWN,
            RI_MOUSE_BUTTON_5_UP,
            2,
        )),
        _ => None,
    }
}

fn window_has_dblclks(st: &User32State, hwnd: usize) -> bool {
    st.windows
        .get(&hwnd)
        .and_then(|w| st.class_styles.get(&w.class_name.to_ascii_lowercase()))
        .is_some_and(|&s| (s & CS_DBLCLKS) != 0)
}

fn check_double_click(
    st: &mut User32State,
    hwnd: usize,
    button: u32,
    now_ms: u32,
    x: i32,
    y: i32,
) -> bool {
    let is_dbl = if window_has_dblclks(st, hwnd)
        && let Some(prev) = st.last_click
    {
        prev.hwnd == hwnd
            && prev.button == button
            && now_ms.wrapping_sub(prev.time_ms) <= 500
            && (x - prev.x).abs() <= 4
            && (y - prev.y).abs() <= 4
    } else {
        false
    };
    if is_dbl {
        st.last_click = None;
    } else {
        st.last_click = Some(LastClickInfo {
            hwnd,
            button,
            time_ms: now_ms,
            x,
            y,
        });
    }
    is_dbl
}

fn raw_input_reg_for(
    st: &User32State,
    usage_page: u16,
    usage: u16,
) -> Option<RawInputRegistration> {
    if let Some(&reg) = st.raw_input_devices.get(&(usage_page, usage)) {
        return Some(reg);
    }
    if let Some(&reg) = st.raw_input_devices.get(&(usage_page, 0))
        && (reg.flags & RIDEV_PAGEONLY) != 0
    {
        return Some(reg);
    }
    None
}

fn is_raw_input_nolegacy(st: &User32State, usage_page: u16, usage: u16) -> bool {
    raw_input_reg_for(st, usage_page, usage)
        .is_some_and(|r| (r.flags & RIDEV_NOLEGACY) == RIDEV_NOLEGACY)
}

fn resolve_raw_input_target(
    st: &User32State,
    reg: RawInputRegistration,
    root_id: usize,
) -> Option<(usize, usize)> {
    let target = if reg.hwnd_target != 0 && st.windows.contains_key(&reg.hwnd_target) {
        reg.hwnd_target
    } else if st.focus_hwnd != 0 && st.windows.contains_key(&st.focus_hwnd) {
        st.focus_hwnd
    } else if st.active_hwnd != 0 && st.windows.contains_key(&st.active_hwnd) {
        st.active_hwnd
    } else if root_id != 0 && st.windows.contains_key(&root_id) {
        root_id
    } else {
        return None;
    };
    let target_root = resolve_root_window(st, target).0;
    let is_fg = st.active_hwnd == 0
        || st.active_hwnd == target_root
        || st.active_hwnd == root_id
        || target == st.focus_hwnd;
    let wparam = if is_fg { RIM_INPUT } else { RIM_INPUTSINK };
    if wparam == RIM_INPUTSINK && (reg.flags & RIDEV_INPUTSINK) == 0 {
        return None;
    }
    Some((target, wparam))
}

fn enqueue_raw_input_packet(
    st: &mut User32State,
    target_hwnd: usize,
    wparam: usize,
    h_device: usize,
    payload: RawInputPayload,
    now_ms: u32,
) {
    let handle = st.next_raw_input_handle;
    let next = handle.wrapping_add(1);
    st.next_raw_input_handle = if !(0x2000_0001..=0x7FFF_FFFE).contains(&next) {
        0x2000_0001
    } else {
        next
    };
    while st.raw_input_order.len() >= RAW_INPUT_RING_MAX {
        if let Some(old) = st.raw_input_order.pop_front() {
            st.raw_input_packets.remove(&old);
        }
    }
    st.raw_input_order.push_back(handle);
    st.raw_input_packets.insert(
        handle,
        RawInputPacket {
            h_device,
            wparam,
            payload,
        },
    );
    push_wnd_msg(
        st,
        WinMsg {
            hwnd: target_hwnd as *mut c_void,
            message: WM_INPUT,
            _pad0: 0,
            wparam,
            lparam: handle as isize,
            time: now_ms,
            pt_x: st.cursor_x,
            pt_y: st.cursor_y,
            _pad1: 0,
        },
    );
}

fn emit_raw_input_mouse(
    st: &mut User32State,
    root_id: usize,
    now_ms: u32,
    dx: i32,
    dy: i32,
    button_flags: u16,
    button_data: u16,
) {
    let Some(reg) = raw_input_reg_for(st, 1, 2) else {
        return;
    };
    let Some((target, wparam)) = resolve_raw_input_target(st, reg, root_id) else {
        return;
    };
    let ul_raw_buttons = current_raw_mouse_buttons(st);
    enqueue_raw_input_packet(
        st,
        target,
        wparam,
        RAW_MOUSE_HANDLE,
        RawInputPayload::Mouse {
            us_flags: MOUSE_MOVE_RELATIVE,
            us_button_flags: button_flags,
            us_button_data: button_data,
            ul_raw_buttons,
            l_last_x: dx,
            l_last_y: dy,
            ul_extra_information: 0,
        },
        now_ms,
    );
}

fn emit_raw_input_keyboard(
    st: &mut User32State,
    root_id: usize,
    now_ms: u32,
    make_code: u16,
    vkey: u16,
    pressed: bool,
) {
    let Some(reg) = raw_input_reg_for(st, 1, 6) else {
        return;
    };
    let Some((target, wparam)) = resolve_raw_input_target(st, reg, root_id) else {
        return;
    };
    enqueue_raw_input_packet(
        st,
        target,
        wparam,
        RAW_KBD_HANDLE,
        RawInputPayload::Keyboard {
            make_code,
            flags: if pressed { 0 } else { 1 },
            reserved: 0,
            vkey,
            message: if pressed { WM_KEYDOWN } else { WM_KEYUP },
            extra_information: 0,
        },
        now_ms,
    );
}

/// Pending synchronous hit-test check when a left mouse button is pressed on a native Wayland window.
struct PendingHitTest {
    owner_tid: u32,
    seq: u64,
    root_id: usize,
    target_id: usize,
    x: i32,
    y: i32,
    lx: i32,
    ly: i32,
    mk_flags: usize,
    time_ms: u32,
    serial: u32,
}

fn alloc_msg_seq(st: &mut User32State) -> u64 {
    let seq = st.next_msg_seq;
    st.next_msg_seq = st.next_msg_seq.wrapping_add(1).max(1);
    seq
}

fn push_wnd_msg(st: &mut User32State, msg: WinMsg) {
    let tid = st
        .windows
        .get(&(msg.hwnd as usize))
        .map(|w| w.owner_tid)
        .unwrap_or(0);
    let seq = alloc_msg_seq(st);
    st.queue.push_back(QueuedMsg {
        target_tid: tid,
        seq,
        msg,
    });
}

fn insert_wnd_msg_at_seq(st: &mut User32State, seq: u64, msg: WinMsg) {
    let tid = st
        .windows
        .get(&(msg.hwnd as usize))
        .map(|w| w.owner_tid)
        .unwrap_or(0);
    let qm = QueuedMsg {
        target_tid: tid,
        seq,
        msg,
    };
    if let Some(pos) = st.queue.iter().position(|existing| existing.seq > seq) {
        st.queue.insert(pos, qm);
    } else {
        st.queue.push_back(qm);
    }
}

fn poll_thread_wayland_events_deferred(st: &mut User32State, my_tid: u32) {
    let ids: Vec<usize> = st.windows.keys().copied().collect();
    for id in ids {
        let is_mine = st.windows.get(&id).is_some_and(|w| w.owner_tid == my_tid);
        if is_mine {
            if let Some(win) = st.windows.get_mut(&id) {
                win.wayland.poll_and_dispatch(0);
            }
            let hts = drain_wayland_events_in_state(st, id);
            st.pending_hit_tests.extend(hts);
        }
    }
}

fn msg_for_tid(qm: &QueuedMsg, my_tid: u32) -> bool {
    qm.target_tid == 0 || qm.target_tid == my_tid
}

fn drain_wayland_events_in_state(st: &mut User32State, id: usize) -> Vec<PendingHitTest> {
    let evs: Vec<WindowEvent> = match st.windows.get_mut(&id) {
        Some(win) => win.wayland.events.drain(..).collect(),
        None => return Vec::new(),
    };
    let mut hit_tests = Vec::new();
    let now_ms = st.start_instant.elapsed().as_millis() as u32;
    for ev in evs {
        match ev {
            WindowEvent::Configured => {
                if let Some(win) = st.windows.get_mut(&id) {
                    win.needs_paint = true;
                }
            }
            WindowEvent::Resized { width, height } => {
                if let Some(win) = st.windows.get_mut(&id) {
                    if win.parent_id == 0 && !win.is_message_only {
                        win.shm_fb = ShmFb::create(id, width, height);
                        win.last_fb_seq = 0;
                    }
                    win.needs_paint = true;
                    win.update_dirty = true;
                }
                republish_subtree_meta(st, id);
                let lp = (((height as usize) & 0xFFFF).wrapping_shl(16)
                    | ((width as usize) & 0xFFFF)) as isize;
                push_wnd_msg(
                    st,
                    WinMsg {
                        hwnd: id as *mut c_void,
                        message: WM_SIZE,
                        _pad0: 0,
                        wparam: 0,
                        lparam: lp,
                        time: now_ms,
                        pt_x: st.cursor_x,
                        pt_y: st.cursor_y,
                        _pad1: 0,
                    },
                );
            }
            WindowEvent::CloseRequested => push_wnd_msg(
                st,
                WinMsg {
                    hwnd: id as *mut c_void,
                    message: WM_CLOSE,
                    _pad0: 0,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms,
                    pt_x: st.cursor_x,
                    pt_y: st.cursor_y,
                    _pad1: 0,
                },
            ),
            WindowEvent::FocusChanged(focused) => {
                if focused {
                    st.active_hwnd = id;
                    let target = if is_descendant_or_self(st, st.focus_hwnd, id) {
                        st.focus_hwnd
                    } else {
                        find_default_focus_child(st, id)
                    };
                    let old_focus = st.focus_hwnd;
                    st.focus_hwnd = target;
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: id as *mut c_void,
                            message: WM_ACTIVATE,
                            _pad0: 0,
                            wparam: 1, // WA_ACTIVE
                            lparam: 0,
                            time: now_ms,
                            pt_x: st.cursor_x,
                            pt_y: st.cursor_y,
                            _pad1: 0,
                        },
                    );
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_SETFOCUS,
                            _pad0: 0,
                            wparam: old_focus,
                            lparam: 0,
                            time: now_ms,
                            pt_x: st.cursor_x,
                            pt_y: st.cursor_y,
                            _pad1: 0,
                        },
                    );
                } else {
                    let old_focus = st.focus_hwnd;
                    if old_focus != 0 {
                        push_wnd_msg(
                            st,
                            WinMsg {
                                hwnd: old_focus as *mut c_void,
                                message: WM_KILLFOCUS,
                                _pad0: 0,
                                wparam: 0,
                                lparam: 0,
                                time: now_ms,
                                pt_x: st.cursor_x,
                                pt_y: st.cursor_y,
                                _pad1: 0,
                            },
                        );
                    }
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: id as *mut c_void,
                            message: WM_ACTIVATE,
                            _pad0: 0,
                            wparam: 0, // WA_INACTIVE
                            lparam: 0,
                            time: now_ms,
                            pt_x: st.cursor_x,
                            pt_y: st.cursor_y,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::Modifiers { depressed, locked } => {
                st.mods_depressed = depressed;
                st.mods_locked = locked;
                let set_mod = |ks: &mut [u8; 256], vk: usize, on: bool| {
                    if on {
                        ks[vk] |= 0x80;
                    } else {
                        ks[vk] &= !0x80;
                    }
                };
                set_mod(&mut st.key_state, 0x10, (depressed & 1) != 0); // VK_SHIFT
                set_mod(&mut st.key_state, 0xA0, (depressed & 1) != 0); // VK_LSHIFT
                set_mod(&mut st.key_state, 0x11, (depressed & 4) != 0); // VK_CONTROL
                set_mod(&mut st.key_state, 0xA2, (depressed & 4) != 0); // VK_LCONTROL
                set_mod(&mut st.key_state, 0x12, (depressed & 8) != 0); // VK_MENU
                set_mod(&mut st.key_state, 0xA4, (depressed & 8) != 0); // VK_LMENU
                if (locked & 2) != 0 {
                    st.key_state[0x14] |= 0x01; // VK_CAPITAL
                } else {
                    st.key_state[0x14] &= !0x01;
                }
            }
            WindowEvent::PointerMotion { x, y } => {
                let (win_sx, win_sy, x, y) = st
                    .windows
                    .get(&id)
                    .map(|w| {
                        let (px, py) = scale_surface_to_present(w, x, y);
                        (w.screen_x, w.screen_y, px, py)
                    })
                    .unwrap_or((0, 0, x, y));
                let (sx, sy) = (win_sx + x, win_sy + y);
                let dx = sx - st.raw_pointer_x;
                let dy = sy - st.raw_pointer_y;
                st.raw_pointer_x = sx;
                st.raw_pointer_y = sy;
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if dx != 0 || dy != 0 {
                    emit_raw_input_mouse(st, id, now_ms, dx, dy, 0, 0);
                }
                if is_raw_input_nolegacy(st, 1, 2) {
                    continue;
                }
                let rx = cx - win_sx;
                let ry = cy - win_sy;
                let (target, lx, ly) =
                    if st.capture_hwnd != 0 && is_descendant_or_self(st, st.capture_hwnd, id) {
                        let (_, ox, oy) = resolve_root_window(st, st.capture_hwnd);
                        (st.capture_hwnd, rx - ox, ry - oy)
                    } else {
                        find_deepest_child_at(st, id, rx, ry)
                    };
                let lp = (((ly & 0xFFFF) << 16) | (lx & 0xFFFF)) as isize;
                let mk = current_mk_flags(st);
                // Coalesce consecutive WM_MOUSEMOVE messages for the same HWND
                if let Some(back) = st.queue.back_mut()
                    && back.msg.hwnd == target as *mut c_void
                    && back.msg.message == WM_MOUSEMOVE
                {
                    back.msg.wparam = mk;
                    back.msg.lparam = lp;
                    back.msg.time = now_ms;
                    back.msg.pt_x = cx;
                    back.msg.pt_y = cy;
                    // Also keep any immediately preceding WM_SETCURSOR coordinates current
                    let qlen = st.queue.len();
                    if qlen >= 2
                        && let Some(prev) = st.queue.get_mut(qlen - 2)
                        && prev.msg.hwnd == target as *mut c_void
                        && prev.msg.message == WM_SETCURSOR
                    {
                        prev.msg.pt_x = cx;
                        prev.msg.pt_y = cy;
                        prev.msg.time = now_ms;
                    }
                } else {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_SETCURSOR,
                            _pad0: 0,
                            wparam: target,
                            lparam: (((WM_MOUSEMOVE as usize) << 16) | 1) as isize, // HTCLIENT
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEMOVE,
                            _pad0: 0,
                            wparam: mk,
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::PointerButton {
                x,
                y,
                button,
                pressed,
                serial,
            } => {
                let Some((vk_btn, msg_down, msg_up, msg_dblclk, ri_down, ri_up, xbtn_hi)) =
                    map_evdev_mouse_button(button)
                else {
                    continue;
                };
                let (win_sx, win_sy, x, y) = st
                    .windows
                    .get(&id)
                    .map(|w| {
                        let (px, py) = scale_surface_to_present(w, x, y);
                        (w.screen_x, w.screen_y, px, py)
                    })
                    .unwrap_or((0, 0, x, y));
                let (sx, sy) = (win_sx + x, win_sy + y);
                st.raw_pointer_x = sx;
                st.raw_pointer_y = sy;
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if pressed {
                    st.last_wl_serial = serial;
                    st.key_state[vk_btn] |= 0x80;
                    st.async_key_pressed[vk_btn] = true;
                } else {
                    st.key_state[vk_btn] &= !0x80;
                }
                emit_raw_input_mouse(
                    st,
                    id,
                    now_ms,
                    0,
                    0,
                    if pressed { ri_down } else { ri_up },
                    0,
                );
                let rx = cx - win_sx;
                let ry = cy - win_sy;
                let (target, lx, ly) =
                    if st.capture_hwnd != 0 && is_descendant_or_self(st, st.capture_hwnd, id) {
                        let (_, ox, oy) = resolve_root_window(st, st.capture_hwnd);
                        (st.capture_hwnd, rx - ox, ry - oy)
                    } else {
                        find_deepest_child_at(st, id, rx, ry)
                    };
                if is_raw_input_nolegacy(st, 1, 2) {
                    if pressed {
                        st.active_hwnd = id;
                        if st.focus_hwnd != target {
                            let old = st.focus_hwnd;
                            st.focus_hwnd = target;
                            if old != 0 {
                                push_wnd_msg(
                                    st,
                                    WinMsg {
                                        hwnd: old as *mut c_void,
                                        message: WM_KILLFOCUS,
                                        _pad0: 0,
                                        wparam: target,
                                        lparam: 0,
                                        time: now_ms,
                                        pt_x: cx,
                                        pt_y: cy,
                                        _pad1: 0,
                                    },
                                );
                            }
                            push_wnd_msg(
                                st,
                                WinMsg {
                                    hwnd: target as *mut c_void,
                                    message: WM_SETFOCUS,
                                    _pad0: 0,
                                    wparam: old,
                                    lparam: 0,
                                    time: now_ms,
                                    pt_x: cx,
                                    pt_y: cy,
                                    _pad1: 0,
                                },
                            );
                        }
                    }
                    continue;
                }
                if pressed && button == 0x110 {
                    let seq = alloc_msg_seq(st);
                    let owner_tid = st.windows.get(&id).map(|w| w.owner_tid).unwrap_or(0);
                    hit_tests.push(PendingHitTest {
                        owner_tid,
                        seq,
                        root_id: id,
                        target_id: target,
                        x: cx,
                        y: cy,
                        lx,
                        ly,
                        mk_flags: current_mk_flags(st),
                        time_ms: now_ms,
                        serial,
                    });
                } else {
                    let message = if pressed {
                        st.active_hwnd = id;
                        if st.focus_hwnd != target {
                            let old = st.focus_hwnd;
                            st.focus_hwnd = target;
                            if old != 0 {
                                push_wnd_msg(
                                    st,
                                    WinMsg {
                                        hwnd: old as *mut c_void,
                                        message: WM_KILLFOCUS,
                                        _pad0: 0,
                                        wparam: target,
                                        lparam: 0,
                                        time: now_ms,
                                        pt_x: cx,
                                        pt_y: cy,
                                        _pad1: 0,
                                    },
                                );
                            }
                            push_wnd_msg(
                                st,
                                WinMsg {
                                    hwnd: target as *mut c_void,
                                    message: WM_SETFOCUS,
                                    _pad0: 0,
                                    wparam: old,
                                    lparam: 0,
                                    time: now_ms,
                                    pt_x: cx,
                                    pt_y: cy,
                                    _pad1: 0,
                                },
                            );
                        }
                        if check_double_click(st, target, button, now_ms, cx, cy) {
                            msg_dblclk
                        } else {
                            msg_down
                        }
                    } else {
                        msg_up
                    };
                    let lp = (((ly & 0xFFFF) << 16) | (lx & 0xFFFF)) as isize;
                    let wp = (xbtn_hi << 16) | current_mk_flags(st);
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message,
                            _pad0: 0,
                            wparam: wp,
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::PointerWheel {
                x,
                y,
                delta_x,
                delta_y,
            } => {
                let (win_sx, win_sy, x, y) = st
                    .windows
                    .get(&id)
                    .map(|w| {
                        let (px, py) = scale_surface_to_present(w, x, y);
                        (w.screen_x, w.screen_y, px, py)
                    })
                    .unwrap_or((0, 0, x, y));
                let (sx, sy) = (win_sx + x, win_sy + y);
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if delta_y != 0 {
                    emit_raw_input_mouse(
                        st,
                        id,
                        now_ms,
                        0,
                        0,
                        RI_MOUSE_WHEEL,
                        (delta_y as i16) as u16,
                    );
                }
                if delta_x != 0 {
                    emit_raw_input_mouse(
                        st,
                        id,
                        now_ms,
                        0,
                        0,
                        RI_MOUSE_HWHEEL,
                        (delta_x as i16) as u16,
                    );
                }
                if is_raw_input_nolegacy(st, 1, 2) {
                    continue;
                }
                let (target, _, _) = find_deepest_child_at(st, id, cx - win_sx, cy - win_sy);
                let mk = current_mk_flags(st);
                let lp = pack_screen_lparam(cx, cy);
                if delta_y != 0 {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEWHEEL,
                            _pad0: 0,
                            wparam: pack_wheel_wparam(delta_y, mk),
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
                if delta_x != 0 {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEHWHEEL,
                            _pad0: 0,
                            wparam: pack_wheel_wparam(delta_x, mk),
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::PopupPointerMotion { hwnd_id, x, y } => {
                let (win_sx, win_sy) = st
                    .windows
                    .get(&hwnd_id)
                    .map(|w| (w.screen_x, w.screen_y))
                    .unwrap_or((0, 0));
                let (sx, sy) = (win_sx + x, win_sy + y);
                let dx = sx - st.raw_pointer_x;
                let dy = sy - st.raw_pointer_y;
                st.raw_pointer_x = sx;
                st.raw_pointer_y = sy;
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if dx != 0 || dy != 0 {
                    emit_raw_input_mouse(st, hwnd_id, now_ms, dx, dy, 0, 0);
                }
                if is_raw_input_nolegacy(st, 1, 2) {
                    continue;
                }
                let (target, lx, ly) = find_deepest_child_at(st, hwnd_id, cx - win_sx, cy - win_sy);
                let lp = (((ly & 0xFFFF) << 16) | (lx & 0xFFFF)) as isize;
                let mk = current_mk_flags(st);
                if let Some(back) = st.queue.back_mut()
                    && back.msg.hwnd == target as *mut c_void
                    && back.msg.message == WM_MOUSEMOVE
                {
                    back.msg.wparam = mk;
                    back.msg.lparam = lp;
                    back.msg.time = now_ms;
                    back.msg.pt_x = cx;
                    back.msg.pt_y = cy;
                    let qlen = st.queue.len();
                    if qlen >= 2
                        && let Some(prev) = st.queue.get_mut(qlen - 2)
                        && prev.msg.hwnd == target as *mut c_void
                        && prev.msg.message == WM_SETCURSOR
                    {
                        prev.msg.pt_x = cx;
                        prev.msg.pt_y = cy;
                        prev.msg.time = now_ms;
                    }
                } else {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_SETCURSOR,
                            _pad0: 0,
                            wparam: target,
                            lparam: (((WM_MOUSEMOVE as usize) << 16) | 1) as isize, // HTCLIENT
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEMOVE,
                            _pad0: 0,
                            wparam: mk,
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::PopupPointerButton {
                hwnd_id,
                x,
                y,
                button,
                pressed,
                serial,
            } => {
                let Some((vk_btn, msg_down, msg_up, msg_dblclk, ri_down, ri_up, xbtn_hi)) =
                    map_evdev_mouse_button(button)
                else {
                    continue;
                };
                let (win_sx, win_sy) = st
                    .windows
                    .get(&hwnd_id)
                    .map(|w| (w.screen_x, w.screen_y))
                    .unwrap_or((0, 0));
                let (sx, sy) = (win_sx + x, win_sy + y);
                st.raw_pointer_x = sx;
                st.raw_pointer_y = sy;
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if pressed {
                    st.last_wl_serial = serial;
                    st.key_state[vk_btn] |= 0x80;
                    st.async_key_pressed[vk_btn] = true;
                } else {
                    st.key_state[vk_btn] &= !0x80;
                }
                emit_raw_input_mouse(
                    st,
                    hwnd_id,
                    now_ms,
                    0,
                    0,
                    if pressed { ri_down } else { ri_up },
                    0,
                );
                if is_raw_input_nolegacy(st, 1, 2) {
                    continue;
                }
                let (target, lx, ly) = find_deepest_child_at(st, hwnd_id, cx - win_sx, cy - win_sy);
                let message = if pressed {
                    if check_double_click(st, target, button, now_ms, cx, cy) {
                        msg_dblclk
                    } else {
                        msg_down
                    }
                } else {
                    msg_up
                };
                let lp = (((ly & 0xFFFF) << 16) | (lx & 0xFFFF)) as isize;
                let wp = (xbtn_hi << 16) | current_mk_flags(st);
                push_wnd_msg(
                    st,
                    WinMsg {
                        hwnd: target as *mut c_void,
                        message,
                        _pad0: 0,
                        wparam: wp,
                        lparam: lp,
                        time: now_ms,
                        pt_x: cx,
                        pt_y: cy,
                        _pad1: 0,
                    },
                );
            }
            WindowEvent::PopupPointerWheel {
                hwnd_id,
                x,
                y,
                delta_x,
                delta_y,
            } => {
                let (win_sx, win_sy) = st
                    .windows
                    .get(&hwnd_id)
                    .map(|w| (w.screen_x, w.screen_y))
                    .unwrap_or((0, 0));
                let (sx, sy) = (win_sx + x, win_sy + y);
                let (cx, cy) = clamp_to_clip_rect(st, sx, sy);
                st.cursor_x = cx;
                st.cursor_y = cy;
                st.last_msg_pos = (((cy as u32) & 0xFFFF) << 16) | ((cx as u32) & 0xFFFF);
                if delta_y != 0 {
                    emit_raw_input_mouse(
                        st,
                        hwnd_id,
                        now_ms,
                        0,
                        0,
                        RI_MOUSE_WHEEL,
                        (delta_y as i16) as u16,
                    );
                }
                if delta_x != 0 {
                    emit_raw_input_mouse(
                        st,
                        hwnd_id,
                        now_ms,
                        0,
                        0,
                        RI_MOUSE_HWHEEL,
                        (delta_x as i16) as u16,
                    );
                }
                if is_raw_input_nolegacy(st, 1, 2) {
                    continue;
                }
                let (target, _, _) = find_deepest_child_at(st, hwnd_id, cx - win_sx, cy - win_sy);
                let mk = current_mk_flags(st);
                let lp = pack_screen_lparam(cx, cy);
                if delta_y != 0 {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEWHEEL,
                            _pad0: 0,
                            wparam: pack_wheel_wparam(delta_y, mk),
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
                if delta_x != 0 {
                    push_wnd_msg(
                        st,
                        WinMsg {
                            hwnd: target as *mut c_void,
                            message: WM_MOUSEHWHEEL,
                            _pad0: 0,
                            wparam: pack_wheel_wparam(delta_x, mk),
                            lparam: lp,
                            time: now_ms,
                            pt_x: cx,
                            pt_y: cy,
                            _pad1: 0,
                        },
                    );
                }
            }
            WindowEvent::PopupDismissed { hwnd_id } => {
                close_popup_for_hwnd_in_state(st, hwnd_id);
                const WM_CANCELMODE: u32 = 0x001F;
                push_wnd_msg(
                    st,
                    WinMsg {
                        hwnd: hwnd_id as *mut c_void,
                        message: WM_CANCELMODE,
                        _pad0: 0,
                        wparam: 0,
                        lparam: 0,
                        time: now_ms,
                        pt_x: st.cursor_x,
                        pt_y: st.cursor_y,
                        _pad1: 0,
                    },
                );
            }
            WindowEvent::Key { code, pressed } => {
                let (vk, ch_lo, ch_hi) = evdev_to_win_key(code);
                if pressed {
                    st.key_state[vk as usize] |= 0x80;
                    st.async_key_pressed[vk as usize] = true;
                    if vk == 0x10 {
                        st.mods_depressed |= 1;
                        st.key_state[0xA0] |= 0x80;
                        st.async_key_pressed[0xA0] = true;
                    } else if vk == 0x11 {
                        st.mods_depressed |= 4;
                        st.key_state[0xA2] |= 0x80;
                        st.async_key_pressed[0xA2] = true;
                    } else if vk == 0x12 {
                        st.mods_depressed |= 8;
                        st.key_state[0xA4] |= 0x80;
                        st.async_key_pressed[0xA4] = true;
                    } else if vk == 0x14 {
                        st.key_state[0x14] ^= 0x01;
                    }
                } else {
                    st.key_state[vk as usize] &= !0x80;
                    if vk == 0x10 {
                        st.mods_depressed &= !1;
                        st.key_state[0xA0] &= !0x80;
                    } else if vk == 0x11 {
                        st.mods_depressed &= !4;
                        st.key_state[0xA2] &= !0x80;
                    } else if vk == 0x12 {
                        st.mods_depressed &= !8;
                        st.key_state[0xA4] &= !0x80;
                    }
                }
                emit_raw_input_keyboard(st, id, now_ms, code as u16, vk as u16, pressed);
                if is_raw_input_nolegacy(st, 1, 6) {
                    continue;
                }
                let target = if is_descendant_or_self(st, st.focus_hwnd, id) {
                    st.focus_hwnd
                } else {
                    let t = find_default_focus_child(st, id);
                    st.focus_hwnd = t;
                    t
                };
                let scan = (code & 0xFF) as isize;
                let lp = if pressed {
                    1 | (scan << 16)
                } else {
                    1 | (scan << 16) | (3isize << 30)
                };
                push_wnd_msg(
                    st,
                    WinMsg {
                        hwnd: target as *mut c_void,
                        message: if pressed { WM_KEYDOWN } else { WM_KEYUP },
                        _pad0: 0,
                        wparam: vk as usize,
                        lparam: lp,
                        time: now_ms,
                        pt_x: st.cursor_x,
                        pt_y: st.cursor_y,
                        _pad1: 0,
                    },
                );
                if pressed && ch_lo != 0 {
                    let ctrl = (st.mods_depressed & 4) != 0 || (st.key_state[0x11] & 0x80) != 0;
                    let alt = (st.mods_depressed & 8) != 0 || (st.key_state[0x12] & 0x80) != 0;
                    if !ctrl && !alt {
                        let shift =
                            (st.mods_depressed & 1) != 0 || (st.key_state[0x10] & 0x80) != 0;
                        let caps = (st.key_state[0x14] & 0x01) != 0;
                        let is_alpha = vk.is_ascii_uppercase();
                        let use_hi = if is_alpha { shift ^ caps } else { shift };
                        let ch = if use_hi { ch_hi } else { ch_lo };
                        if ch != 0 {
                            push_wnd_msg(
                                st,
                                WinMsg {
                                    hwnd: target as *mut c_void,
                                    message: WM_CHAR,
                                    _pad0: 0,
                                    wparam: ch as usize,
                                    lparam: lp,
                                    time: now_ms,
                                    pt_x: st.cursor_x,
                                    pt_y: st.cursor_y,
                                    _pad1: 0,
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    hit_tests
}

fn process_pending_hit_tests(hit_tests: Vec<PendingHitTest>) {
    const HTCAPTION: isize = 2;
    const HTTRANSPARENT: isize = -1;
    let my_tid = current_tid();
    for ht in hit_tests {
        let screen_lp = (((ht.y & 0xFFFF) << 16) | (ht.x & 0xFFFF)) as isize;
        // Only invoke synchronous WM_NCHITTEST on windows owned by the CURRENT thread
        // (never call a foreign thread's WndProc directly).
        let mut chain = Vec::new();
        with_user32(|st| {
            let mut cur = ht.target_id;
            for _ in 0..16 {
                let Some(w) = st.windows.get(&cur) else {
                    break;
                };
                if w.owner_tid == my_tid && w.wnd_proc != 0 {
                    chain.push((cur, w.wnd_proc));
                }
                if cur == ht.root_id || w.parent_id == 0 {
                    break;
                }
                cur = w.parent_id;
            }
        });
        let mut hit = 1isize; // HTCLIENT default
        for &(hwnd_id, proc) in &chain {
            let r = call_wnd_proc(proc, hwnd_id as *mut c_void, WM_NCHITTEST, 0, screen_lp);
            if r == HTCAPTION {
                hit = HTCAPTION;
                break;
            }
            if r != HTTRANSPARENT && r != 0 && r != 1 {
                hit = r;
            }
        }
        if ht.ly < 48 {
            static HT_LOG: AtomicU32 = AtomicU32::new(0);
            if HT_LOG.fetch_add(1, Ordering::Relaxed) < 12 {
                eprintln!(
                    "[glassbone-hit] root=0x{:x} target=0x{:x} screen=({},{}) local=({},{}) chain_len={} hit={}",
                    ht.root_id,
                    ht.target_id,
                    ht.x,
                    ht.y,
                    ht.lx,
                    ht.ly,
                    chain.len(),
                    hit
                );
            }
        }
        if hit == HTCAPTION {
            with_user32(|st| {
                st.key_state[0x01] &= !0x80;
                if let Some(root) = st.windows.get(&ht.root_id) {
                    root.wayland.start_interactive_move(ht.serial);
                }
            });
            continue;
        }
        let resize_edges = ht_to_wl_resize_edge(hit);
        if resize_edges != 0 {
            with_user32(|st| {
                st.key_state[0x01] &= !0x80;
                if let Some(root) = st.windows.get(&ht.root_id) {
                    root.wayland
                        .start_interactive_resize(ht.serial, resize_edges);
                }
            });
            continue;
        }
        // Normal client-area click: activate, focus deepest child, and enqueue WM_LBUTTONDOWN
        // (or WM_LBUTTONDBLCLK if CS_DBLCLKS is set) at the original press sequence number so a
        // fast press+release in one Wayland batch ALWAYS delivers DOWN before UP!
        with_user32(|st| {
            st.active_hwnd = ht.root_id;
            if st.focus_hwnd != ht.target_id {
                let old = st.focus_hwnd;
                st.focus_hwnd = ht.target_id;
                if old != 0 {
                    insert_wnd_msg_at_seq(
                        st,
                        ht.seq,
                        WinMsg {
                            hwnd: old as *mut c_void,
                            message: WM_KILLFOCUS,
                            _pad0: 0,
                            wparam: ht.target_id,
                            lparam: 0,
                            time: ht.time_ms,
                            pt_x: ht.x,
                            pt_y: ht.y,
                            _pad1: 0,
                        },
                    );
                }
                insert_wnd_msg_at_seq(
                    st,
                    ht.seq,
                    WinMsg {
                        hwnd: ht.target_id as *mut c_void,
                        message: WM_SETFOCUS,
                        _pad0: 0,
                        wparam: old,
                        lparam: 0,
                        time: ht.time_ms,
                        pt_x: ht.x,
                        pt_y: ht.y,
                        _pad1: 0,
                    },
                );
            }
            let msg_code = if check_double_click(st, ht.target_id, 0x110, ht.time_ms, ht.x, ht.y) {
                WM_LBUTTONDBLCLK
            } else {
                WM_LBUTTONDOWN
            };
            let lp = (((ht.ly & 0xFFFF) << 16) | (ht.lx & 0xFFFF)) as isize;
            insert_wnd_msg_at_seq(
                st,
                ht.seq,
                WinMsg {
                    hwnd: ht.target_id as *mut c_void,
                    message: msg_code,
                    _pad0: 0,
                    wparam: ht.mk_flags,
                    lparam: lp,
                    time: ht.time_ms,
                    pt_x: ht.x,
                    pt_y: ht.y,
                    _pad1: 0,
                },
            );
        });
    }
}

fn sync_shm_fbs_in_state(st: &mut User32State) {
    const WS_VISIBLE: isize = 0x1000_0000;
    let ids: Vec<usize> = st.windows.keys().copied().collect();
    let mut dirty_roots: Vec<usize> = Vec::new();
    let mut log_events: Vec<(usize, String, u32, u32, u32, bool)> = Vec::new();

    for &id in &ids {
        let updated = if let Some(win) = st.windows.get_mut(&id) {
            let mut changed = false;
            if let Some(ref fb) = win.shm_fb {
                let seq = fb.seq();
                if seq != win.last_fb_seq {
                    win.last_fb_seq = seq;
                    changed = true;
                    if seq <= 3 {
                        log_events.push((
                            id,
                            win.title.clone(),
                            fb.w,
                            fb.h,
                            seq,
                            win.wayland.is_wayland(),
                        ));
                    }
                }
            }
            if win.composite_dirty {
                win.composite_dirty = false;
                changed = true;
            }
            changed
        } else {
            false
        };
        if updated {
            let (root_id, _, _) = resolve_root_window(st, id);
            if !dirty_roots.contains(&root_id) {
                dirty_roots.push(root_id);
            }
        }
    }

    for root_id in dirty_roots {
        let cur_style = st.wnd_longs.get(&(root_id, -16)).copied().unwrap_or(0);
        let is_visible = (cur_style & WS_VISIBLE) != 0;
        let existing_popup_parent = st
            .windows
            .get(&root_id)
            .map(|w| w.popup_parent_hwnd)
            .unwrap_or(0);
        let popup_target = if is_visible {
            if existing_popup_parent != 0 {
                st.windows.get(&root_id).and_then(|win| {
                    st.windows.get(&existing_popup_parent).map(|p| {
                        let dx = (win.screen_x - p.screen_x).clamp(-64, p.wayland.width as i32);
                        let dy = (win.screen_y - p.screen_y).clamp(-64, p.wayland.height as i32);
                        (existing_popup_parent, dx, dy)
                    })
                })
            } else {
                find_popup_parent_in_state(st, root_id)
            }
        } else {
            None
        };

        // Collect all visible painted layers belonging to root_id in Z-order
        // (root first, then visible descendants sorted by HWND id ascending so
        // embedded views like SteamBrowser composite cleanly above SP Desktop).
        let mut layers: Vec<(usize, i32, i32, u32, u32)> = Vec::new();
        for &cid in &ids {
            let Some(cw) = st.windows.get(&cid) else {
                continue;
            };
            if cw.last_fb_seq == 0 {
                continue;
            }
            let Some(ref fb) = cw.shm_fb else {
                continue;
            };
            let (r, ox, oy) = resolve_root_window(st, cid);
            if r != root_id {
                continue;
            }
            if cid != root_id && !is_descendant_visible(st, cid, root_id) {
                continue;
            }
            layers.push((cid, ox, oy, fb.w, fb.h));
        }
        if layers.is_empty() {
            continue;
        }
        layers.sort_by_key(|&(cid, _, _, _, _)| (usize::from(cid != root_id), cid));

        let mut layer_pixels: Vec<(i32, i32, u32, u32, Vec<u32>)> =
            Vec::with_capacity(layers.len());
        for (cid, ox, oy, fw, fh) in layers {
            if let Some(cw) = st.windows.get(&cid)
                && let Some(ref fb) = cw.shm_fb
            {
                layer_pixels.push((ox, oy, fw, fh, fb.pixels().to_vec()));
            }
        }

        let mut popup_present: Option<(usize, i32, i32, u32, u32, Vec<u32>)> = None;
        if let Some(root) = st.windows.get_mut(&root_id) {
            if popup_target.is_none()
                && !root.wayland.is_wayland()
                && !root.is_message_only
                && root.parent_id == 0
                && is_visible
            {
                let dec = style_wants_ssd(cur_style);
                let rw = root.wayland.width.max(1);
                let rh = root.wayland.height.max(1);
                let wl = WaylandWindow::create_with_decorations(&root.title, rw, rh, dec);
                if wl.is_wayland() {
                    root.wayland = wl;
                    st.active_hwnd = root_id;
                    st.focus_hwnd = root_id;
                }
            }
            let dw = root.wayland.width as usize;
            let dh = root.wayland.height as usize;
            let dst = root.wayland.pixels_mut();
            // Composite all layers into a local offscreen buffer FIRST so the live wl_shm
            // buffer shared with the Wayland compositor never transiently contains an
            // uncovered black parent background between layer blits (eliminates flicker!).
            if layer_pixels.len() <= 1 {
                for (ox, oy, fw, fh, src) in &layer_pixels {
                    let sw = *fw as usize;
                    let sh = *fh as usize;
                    let dx0 = (*ox).max(0) as usize;
                    let dy0 = (*oy).max(0) as usize;
                    if dx0 >= dw || dy0 >= dh {
                        continue;
                    }
                    let cw = sw.min(dw - dx0);
                    let ch = sh.min(dh - dy0);
                    for y in 0..ch {
                        let s0 = y * sw;
                        let d0 = (dy0 + y) * dw + dx0;
                        if s0 + cw <= src.len() && d0 + cw <= dst.len() {
                            dst[d0..d0 + cw].copy_from_slice(&src[s0..s0 + cw]);
                        }
                    }
                }
            } else {
                let mut comp = dst.to_vec();
                for (ox, oy, fw, fh, src) in &layer_pixels {
                    let sw = *fw as usize;
                    let sh = *fh as usize;
                    let dx0 = (*ox).max(0) as usize;
                    let dy0 = (*oy).max(0) as usize;
                    if dx0 >= dw || dy0 >= dh {
                        continue;
                    }
                    let cw = sw.min(dw - dx0);
                    let ch = sh.min(dh - dy0);
                    for y in 0..ch {
                        let s0 = y * sw;
                        let d0 = (dy0 + y) * dw + dx0;
                        if s0 + cw <= src.len() && d0 + cw <= comp.len() {
                            comp[d0..d0 + cw].copy_from_slice(&src[s0..s0 + cw]);
                        }
                    }
                }
                dst.copy_from_slice(&comp);
            }
            if let Some((p_id, dx, dy)) = popup_target {
                root.popup_parent_hwnd = p_id;
                let snap = root.wayland.pixels_mut().to_vec();
                popup_present = Some((p_id, dx, dy, root.wayland.width, root.wayland.height, snap));
            } else {
                root.wayland.present();
            }
            st.frames_presented += 1;
        }
        if let Some((p_id, dx, dy, w, h, src)) = popup_present
            && let Some(parent) = st.windows.get_mut(&p_id)
        {
            // Never create/show a brand-new Wayland xdg_popup from an all-black initial
            // clear frame; wait until the first non-black painted frame arrives.
            if parent.wayland.has_popup(root_id) || src.iter().any(|&p| (p & 0x00FF_FFFF) != 0) {
                parent.wayland.present_popup(root_id, dx, dy, w, h, &src);
            }
        }
    }

    for (id, title, w, h, seq, is_wl) in log_events {
        eprintln!(
            "[glassbone-gui] ShmFb presented remote frame seq={seq} onto HWND=0x{id:x} ('{title}', {w}x{h}, wayland={is_wl})"
        );
    }
}

unsafe extern "win64" fn u32_peek_message_w(
    out_msg: *mut WinMsg,
    hwnd_filter: *mut c_void,
    min_msg: u32,
    max_msg: u32,
    remove_flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let my_tid = current_tid();
    let hit_tests = with_user32(|st| {
        sync_shm_fbs_in_state(st);
        enqueue_due_timers(st);
        let ids: Vec<usize> = st.windows.keys().copied().collect();
        let mut hts = Vec::new();
        let mut keep_hts = Vec::new();
        for ht in st.pending_hit_tests.drain(..) {
            if ht.owner_tid == my_tid || ht.owner_tid == 0 {
                hts.push(ht);
            } else {
                keep_hts.push(ht);
            }
        }
        st.pending_hit_tests = keep_hts;
        for id in ids {
            let is_mine = st.windows.get(&id).is_some_and(|w| w.owner_tid == my_tid);
            if is_mine {
                if let Some(win) = st.windows.get_mut(&id) {
                    win.wayland.poll_and_dispatch(0);
                }
                hts.extend(drain_wayland_events_in_state(st, id));
                let paint_owner = if let Some(win) = st.windows.get_mut(&id)
                    && win.needs_paint
                {
                    win.needs_paint = false;
                    if !win.children.is_empty() || win.is_dialog {
                        render_child_controls(win);
                        None
                    } else if win.wayland.is_wayland() {
                        Some(win.owner_tid)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(owner) = paint_owner {
                    let seq = alloc_msg_seq(st);
                    st.queue.push_back(QueuedMsg {
                        target_tid: owner,
                        seq,
                        msg: WinMsg {
                            hwnd: id as *mut c_void,
                            message: WM_PAINT,
                            _pad0: 0,
                            wparam: 0,
                            lparam: 0,
                            time: 0,
                            pt_x: 0,
                            pt_y: 0,
                            _pad1: 0,
                        },
                    });
                }
            }
        }
        hts
    });
    if !hit_tests.is_empty() {
        process_pending_hit_tests(hit_tests);
    }
    let found = with_user32(|st| {
        let matches_filter = |qm: &QueuedMsg| -> bool {
            let t_ok = msg_for_tid(qm, my_tid);
            let h_ok = hwnd_filter.is_null() || qm.msg.hwnd == hwnd_filter;
            let r_ok = (min_msg == 0 && max_msg == 0)
                || (qm.msg.message >= min_msg && qm.msg.message <= max_msg);
            t_ok && h_ok && r_ok
        };
        if let Some(pos) = st.queue.iter().position(matches_filter) {
            if (remove_flags & 1) != 0 {
                st.queue.remove(pos).map(|qm| qm.msg)
            } else {
                st.queue.get(pos).map(|qm| qm.msg)
            }
        } else {
            None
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
    let key = cname.to_ascii_lowercase();
    let found = with_user32(|st| {
        st.classes.get(&key).copied().map(|proc| {
            (
                proc,
                st.class_cursors.get(&key).copied().unwrap_or(0),
                st.class_styles.get(&key).copied().unwrap_or(0),
            )
        })
    });
    if let Some((proc, h_cursor, style)) = found {
        if !out.is_null() {
            unsafe {
                (*out).style = style;
                (*out).lpfn_wnd_proc = proc;
                (*out).h_cursor = h_cursor as *mut c_void;
            }
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn u32_unregister_class_w(name: *const u16, _inst: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let cname = resolve_class_name_w(name);
    with_user32(|st| {
        st.class_cursors.remove(&cname);
        st.class_styles.remove(&cname);
        i32::from(st.classes.remove(&cname).is_some())
    })
}

extern "win64" fn u32_get_class_long_ptr_w(hwnd: *mut c_void, idx: i32) -> usize {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| match idx {
        -12 => {
            // GCLP_HCURSOR
            if let Some(&h) = st.wnd_class_cursors.get(&id) {
                return h;
            }
            st.windows
                .get(&id)
                .and_then(|w| {
                    st.class_cursors
                        .get(&w.class_name.to_ascii_lowercase())
                        .copied()
                })
                .unwrap_or(0)
        }
        -24 => {
            // GCLP_WNDPROC
            st.windows
                .get(&id)
                .and_then(|w| st.classes.get(&w.class_name.to_ascii_lowercase()).copied())
                .unwrap_or(0)
        }
        -26 => {
            // GCL_STYLE
            st.windows
                .get(&id)
                .and_then(|w| {
                    st.class_styles
                        .get(&w.class_name.to_ascii_lowercase())
                        .copied()
                })
                .unwrap_or(0) as usize
        }
        _ => 0,
    })
}

extern "win64" fn u32_set_class_long_ptr_w(hwnd: *mut c_void, idx: i32, val: isize) -> usize {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| match idx {
        -12 => {
            // GCLP_HCURSOR
            let prev = st
                .wnd_class_cursors
                .get(&id)
                .copied()
                .or_else(|| {
                    st.windows.get(&id).and_then(|w| {
                        st.class_cursors
                            .get(&w.class_name.to_ascii_lowercase())
                            .copied()
                    })
                })
                .unwrap_or(0);
            st.wnd_class_cursors.insert(id, val as usize);
            prev
        }
        -24 => {
            // GCLP_WNDPROC
            if let Some(cls) = st
                .windows
                .get(&id)
                .map(|w| w.class_name.to_ascii_lowercase())
            {
                st.classes.insert(cls, val as usize).unwrap_or(0)
            } else {
                0
            }
        }
        -26 => {
            // GCL_STYLE
            if let Some(cls) = st
                .windows
                .get(&id)
                .map(|w| w.class_name.to_ascii_lowercase())
            {
                st.class_styles.insert(cls, val as u32).unwrap_or(0) as usize
            } else {
                0
            }
        }
        _ => 0,
    })
}

extern "win64" fn u32_set_window_long_ptr_w(hwnd: *mut c_void, idx: i32, val: isize) -> isize {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        if idx == -4
            && let Some(win) = st.windows.get_mut(&id)
        {
            let prev = win.wnd_proc as isize;
            win.wnd_proc = val as usize;
            st.wnd_longs.insert((id, idx), val);
            return prev;
        }
        if (idx == 4 || idx == 8)
            && let Some(win) = st.windows.get_mut(&id)
            && win.is_dialog
        {
            let prev = win.dlg_proc as isize;
            win.dlg_proc = val as usize;
            st.wnd_longs.insert((id, idx), val);
            return prev;
        }
        if idx == -16 {
            const WS_VISIBLE: isize = 0x1000_0000;
            let becoming_hidden = (val & WS_VISIBLE) == 0;
            let is_top_wl = st
                .windows
                .get(&id)
                .is_some_and(|w| w.parent_id == 0 && w.wayland.is_wayland());
            if is_top_wl && becoming_hidden {
                close_popup_for_hwnd_in_state(st, id);
                if let Some(win) = st.windows.get_mut(&id) {
                    let w = win.wayland.width;
                    let h = win.wayland.height;
                    let old_pixels = win.wayland.pixels_mut().to_vec();
                    let mut hl = WaylandWindow::create_headless(w, h);
                    let dst = hl.pixels_mut();
                    let n = dst.len().min(old_pixels.len());
                    dst[..n].copy_from_slice(&old_pixels[..n]);
                    win.wayland = hl;
                }
            } else if is_top_wl && let Some(win) = st.windows.get(&id) {
                let dec = if win.is_dialog {
                    ((val as u32) & 0x00C0_0000) == 0x00C0_0000
                } else {
                    style_wants_ssd(val)
                };
                win.wayland.set_decorated(dec);
            } else if let Some(&pid) = st.child_to_parent.get(&id)
                && let Some(pwin) = st.windows.get_mut(&pid)
                && let Some(c) = pwin.children.iter_mut().find(|c| c.id == id)
            {
                let prev = c.style as isize;
                c.style = val as u32;
                c.visible = (c.style & 0x1000_0000) != 0;
                c.enabled = (c.style & 0x0800_0000) == 0;
                st.wnd_longs.insert((id, idx), val);
                render_child_controls(pwin);
                return prev;
            }
        }
        st.wnd_longs.insert((id, idx), val).unwrap_or(0)
    })
}

extern "win64" fn u32_get_window_long_ptr_w(hwnd: *mut c_void, idx: i32) -> isize {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        if idx == -4
            && let Some(win) = st.windows.get(&id)
            && win.wnd_proc != 0
        {
            return win.wnd_proc as isize;
        }
        if (idx == 4 || idx == 8)
            && let Some(win) = st.windows.get(&id)
            && win.is_dialog
            && win.dlg_proc != 0
        {
            return win.dlg_proc as isize;
        }
        if !st.windows.contains_key(&id)
            && let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get(&pid)
            && let Some(c) = pwin.children.iter().find(|c| c.id == id)
        {
            match idx {
                -16 => return c.style as isize,
                -20 => return c.ex_style as isize,
                -12 => return c.ctrl_id as isize,
                _ => {}
            }
        }
        st.wnd_longs.get(&(id, idx)).copied().unwrap_or(0)
    })
}

extern "win64" fn u32_set_window_pos(
    hwnd: *mut c_void,
    after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const SWP_HIDEWINDOW: u32 = 0x0080;
    const WS_VISIBLE: isize = 0x1000_0000;
    const WS_EX_TOPMOST: isize = 0x0000_0008;
    let resized_proc: Option<(usize, u32, i32, i32, u32, u32)> = with_user32(|st| {
        if let Some(style) = st.wnd_longs.get_mut(&(id, -16)) {
            if (flags & SWP_SHOWWINDOW) != 0 {
                *style |= WS_VISIBLE;
            } else if (flags & SWP_HIDEWINDOW) != 0 {
                *style &= !WS_VISIBLE;
            }
        }
        if (flags & SWP_NOZORDER) == 0 {
            let after_i = after as isize;
            if after_i == -1 {
                // HWND_TOPMOST
                *st.wnd_longs.entry((id, -20)).or_insert(0) |= WS_EX_TOPMOST;
            } else if after_i == -2 {
                // HWND_NOTOPMOST
                if let Some(ex) = st.wnd_longs.get_mut(&(id, -20)) {
                    *ex &= !WS_EX_TOPMOST;
                }
            }
        }
        if !st.windows.contains_key(&id)
            && let Some(&pid) = st.child_to_parent.get(&id)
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
        if let Some(win) = st.windows.get_mut(&id) {
            let mut meta_changed = false;
            if (flags & 0x0002) == 0 {
                // !SWP_NOMOVE
                if win.parent_id != 0 {
                    let nx = x.max(0);
                    let ny = y.max(0);
                    if nx != win.rel_x || ny != win.rel_y {
                        win.rel_x = nx;
                        win.rel_y = ny;
                        meta_changed = true;
                    }
                } else if x.abs() < 100_000 && y.abs() < 100_000 {
                    win.screen_x = x;
                    win.screen_y = y;
                }
            }
            if (flags & SWP_NOSIZE) == 0 && cx > 0 && cy > 0 {
                let old_w = win.wayland.width;
                let old_h = win.wayland.height;
                let size_changed = cx as u32 != old_w || cy as u32 != old_h;
                if size_changed {
                    win.wayland.resize(cx as u32, cy as u32);
                    if !win.is_message_only
                        && (win.parent_id == 0
                            || (win.wayland.width > 32
                                && win.wayland.height > 32
                                && !is_builtin_control_class(&win.class_name)))
                    {
                        win.shm_fb = ShmFb::create(id, win.wayland.width, win.wayland.height);
                        win.last_fb_seq = 0;
                    }
                    meta_changed = true;
                }
                win.needs_paint = true;
                if !win.children.is_empty() {
                    render_child_controls(win);
                }
            }
            if (flags & SWP_HIDEWINDOW) != 0 {
                let is_wl = win.wayland.is_wayland();
                if is_wl {
                    eprintln!(
                        "[glassbone-gui] SetWindowPos(HWND=0x{id:x}, '{}', SWP_HIDEWINDOW) -> closed native Wayland window",
                        win.title
                    );
                    let w = win.wayland.width;
                    let h = win.wayland.height;
                    let old_pixels = win.wayland.pixels_mut().to_vec();
                    let mut hl = WaylandWindow::create_headless(w, h);
                    let dst = hl.pixels_mut();
                    let n = dst.len().min(old_pixels.len());
                    dst[..n].copy_from_slice(&old_pixels[..n]);
                    win.wayland = hl;
                }
                close_popup_for_hwnd_in_state(st, id);
                if meta_changed {
                    republish_subtree_meta(st, id);
                }
                let (rid, _, _) = resolve_root_window(st, id);
                if rid != id
                    && let Some(rw) = st.windows.get_mut(&rid)
                {
                    rw.composite_dirty = true;
                }
                return None;
            }
            let cur_popup_parent = win.popup_parent_hwnd;
            let is_wl_now = win.wayland.is_wayland();
            let is_root = win.parent_id == 0 && !win.is_message_only;
            let res_now = (
                win.wnd_proc,
                win.owner_tid,
                win.rel_x,
                win.rel_y,
                win.wayland.width,
                win.wayland.height,
            );
            if cur_popup_parent != 0 {
                if let Some((p_id, dx, dy)) = find_popup_parent_in_state(st, id) {
                    let _ = open_or_update_popup_in_state(st, id, p_id, dx, dy);
                }
                if meta_changed {
                    republish_subtree_meta(st, id);
                }
                return if (flags & SWP_NOSIZE) == 0 && cx > 0 && cy > 0 {
                    Some(res_now)
                } else {
                    None
                };
            }
            if (flags & SWP_SHOWWINDOW) != 0 && is_root && !is_wl_now {
                if let Some((p_id, dx, dy)) = find_popup_parent_in_state(st, id) {
                    let _ = open_or_update_popup_in_state(st, id, p_id, dx, dy);
                    republish_subtree_meta(st, id);
                    return if (flags & SWP_NOSIZE) == 0 && cx > 0 && cy > 0 {
                        Some(res_now)
                    } else {
                        None
                    };
                }
                let init_cursor_shape = effective_cursor_shape(st);
                if let Some(win) = st.windows.get_mut(&id) {
                    let w = win.wayland.width.max(1);
                    let h = win.wayland.height.max(1);
                    let dec = style_wants_ssd(st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0));
                    let mut wl = WaylandWindow::create_with_decorations(&win.title, w, h, dec);
                    if wl.is_wayland() {
                        wl.set_cursor_shape(init_cursor_shape);
                        wl.present();
                        eprintln!(
                            "[glassbone-gui] SetWindowPos(HWND=0x{id:x}, '{}', {w}x{h}, SWP_SHOWWINDOW) -> promoted to native Wayland window",
                            win.title
                        );
                        win.wayland = wl;
                        win.needs_paint = true;
                        win.update_dirty = true;
                        st.active_hwnd = id;
                        st.focus_hwnd = id;
                        let res = Some((
                            win.wnd_proc,
                            win.owner_tid,
                            win.rel_x,
                            win.rel_y,
                            win.wayland.width,
                            win.wayland.height,
                        ));
                        republish_subtree_meta(st, id);
                        return res;
                    }
                }
            }
            if meta_changed || (flags & SWP_SHOWWINDOW) != 0 {
                if meta_changed {
                    republish_subtree_meta(st, id);
                }
                let (rid, _, _) = resolve_root_window(st, id);
                if rid != id
                    && let Some(rw) = st.windows.get_mut(&rid)
                {
                    rw.composite_dirty = true;
                }
            }
            return if (flags & SWP_NOSIZE) == 0 && cx > 0 && cy > 0 {
                Some(res_now)
            } else {
                None
            };
        }
        None
    });
    if let Some((proc, owner_tid, rx, ry, nw, nh)) = resized_proc
        && proc != 0
    {
        #[repr(C)]
        struct WindowPos {
            hwnd: *mut c_void,
            hwnd_insert_after: *mut c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
            _pad: u32,
        }
        let lp = (((nh & 0xFFFF) << 16) | (nw & 0xFFFF)) as isize;
        if owner_tid == current_tid() {
            let wp = WindowPos {
                hwnd,
                hwnd_insert_after: ptr::null_mut(),
                x: rx,
                y: ry,
                cx: nw as i32,
                cy: nh as i32,
                flags,
                _pad: 0,
            };
            let wp_lp = if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
                crate::wow64_bridge::scratch_window_pos32(
                    hwnd as u32,
                    0,
                    rx,
                    ry,
                    nw as i32,
                    nh as i32,
                    flags,
                ) as isize
            } else {
                (&wp as *const WindowPos) as isize
            };
            call_wnd_proc(proc, hwnd, WM_WINDOWPOSCHANGED, 0, wp_lp);
            call_wnd_proc(proc, hwnd, WM_SIZE, 0, lp);
        } else {
            u32_post_message_w(hwnd, WM_SIZE, 0, lp);
        }
    }
    1
}

extern "win64" fn u32_get_parent(hwnd: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        st.windows
            .get(&id)
            .map(|w| w.parent_id)
            .or_else(|| st.child_to_parent.get(&id).copied())
            .unwrap_or(0) as *mut c_void
    })
}

extern "win64" fn u32_get_ancestor(hwnd: *mut c_void, flags: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| match flags {
        1 => st
            .windows
            .get(&id)
            .map(|w| w.parent_id)
            .or_else(|| st.child_to_parent.get(&id).copied())
            .unwrap_or(0) as *mut c_void,
        2 | 3 => resolve_root_window(st, id).0 as *mut c_void,
        _ => id as *mut c_void,
    })
}

extern "win64" fn u32_set_parent(hwnd: *mut c_void, new_parent: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    let np = if (new_parent as isize) == -3 {
        0
    } else {
        new_parent as usize
    };
    with_user32(|st| {
        let old = st.windows.get(&id).map(|w| w.parent_id).unwrap_or(0);
        let (old_root, _, _) = resolve_root_window(st, id);
        if let Some(w) = st.windows.get_mut(&id) {
            w.parent_id = np;
            if (new_parent as isize) == -3 {
                w.is_message_only = true;
            }
        }
        if np != 0 {
            st.child_to_parent.insert(id, np);
        } else {
            st.child_to_parent.remove(&id);
        }
        let (new_root, _, _) = resolve_root_window(st, id);
        if let Some(rw) = st.windows.get_mut(&old_root) {
            rw.composite_dirty = true;
        }
        if new_root != old_root
            && let Some(rw) = st.windows.get_mut(&new_root)
        {
            rw.composite_dirty = true;
        }
        republish_subtree_meta(st, id);
        old as *mut c_void
    })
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
    let mut due = Vec::new();
    for t in &mut st.timers {
        if now >= t.next_fire {
            let ms = t.elapse_ms.max(10);
            t.next_fire = now + std::time::Duration::from_millis(ms);
            due.push((t.owner_tid, t.hwnd, t.id, t.proc));
        }
    }
    for (owner_tid, hwnd, id, proc) in due {
        let seq = alloc_msg_seq(st);
        st.queue.push_back(QueuedMsg {
            target_tid: owner_tid,
            seq,
            msg: WinMsg {
                hwnd: hwnd as *mut c_void,
                message: WM_TIMER,
                _pad0: 0,
                wparam: id,
                lparam: proc as isize,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            },
        });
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
    let my_tid = current_tid();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-gui] SetTimer(hwnd=0x{:x}, id={tid}, elapse={elapse}, proc=0x{:x})",
            hwnd as usize, proc as usize
        );
    }
    with_user32(|st| {
        let owner_tid = st
            .windows
            .get(&(hwnd as usize))
            .map(|w| w.owner_tid)
            .unwrap_or(my_tid);
        let now = std::time::Instant::now();
        if let Some(existing) = st
            .timers
            .iter_mut()
            .find(|t| t.hwnd == hwnd as usize && t.id == tid)
        {
            existing.owner_tid = owner_tid;
            existing.elapse_ms = ms;
            existing.proc = proc as usize;
            existing.next_fire = now + std::time::Duration::from_millis(ms);
        } else {
            st.timers.push(TimerEntry {
                hwnd: hwnd as usize,
                owner_tid,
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

extern "win64" fn u32_msg_wait_for_multiple_objects_ex(
    count: u32,
    handles: *const *mut c_void,
    ms: u32,
    _wake_mask: u32,
    _flags: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let n = (count as usize).min(64);
    let mut hvec = Vec::with_capacity(n);
    if !handles.is_null() && n > 0 {
        for i in 0..n {
            hvec.push(unsafe { *handles.add(i) as u64 });
        }
    }
    let deadline = if ms == u32::MAX {
        None
    } else {
        Some(std::time::Instant::now() + std::time::Duration::from_millis(ms as u64))
    };
    loop {
        if !hvec.is_empty()
            && let Some(idx) = crate::nt_syscalls::poll_nt_handles_ready(&hvec)
        {
            return idx as u32;
        }
        let my_tid = current_tid();
        let has_msg = with_user32(|st| {
            sync_shm_fbs_in_state(st);
            enqueue_due_timers(st);
            let ids: Vec<usize> = st.windows.keys().copied().collect();
            for id in ids {
                if let Some(win) = st.windows.get_mut(&id)
                    && win.owner_tid == my_tid
                {
                    win.wayland.poll_and_dispatch(0);
                    if !win.wayland.events.is_empty()
                        || (win.needs_paint && win.wayland.is_wayland())
                    {
                        return true;
                    }
                }
            }
            st.queue.iter().any(|qm| msg_for_tid(qm, my_tid))
                || st
                    .pending_hit_tests
                    .iter()
                    .any(|ht| ht.owner_tid == my_tid || ht.owner_tid == 0)
        });
        if has_msg {
            return count;
        }
        if let Some(dl) = deadline {
            let now = std::time::Instant::now();
            if now >= dl {
                return 0x0000_0102; // WAIT_TIMEOUT
            }
            let step = (dl - now).min(std::time::Duration::from_millis(2));
            std::thread::sleep(step);
        } else {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

extern "win64" fn u32_msg_wait_for_multiple_objects(
    count: u32,
    handles: *const *mut c_void,
    _wait_all: i32,
    ms: u32,
    wake_mask: u32,
) -> u32 {
    u32_msg_wait_for_multiple_objects_ex(count, handles, ms, wake_mask, 0)
}

extern "win64" fn u32_post_thread_message_w(tid: u32, msg: u32, wp: usize, lp: isize) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        let seq = alloc_msg_seq(st);
        st.queue.push_back(QueuedMsg {
            target_tid: tid,
            seq,
            msg: WinMsg {
                hwnd: ptr::null_mut(),
                message: msg,
                _pad0: 0,
                wparam: wp,
                lparam: lp,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            },
        });
    });
    1
}

unsafe extern "win64" fn u32_update_layered_window(
    hwnd: *mut c_void,
    _hdc_dst: *mut c_void,
    _ppt_dst: *const c_void,
    psize: *const i32,
    hdc_src: *mut c_void,
    ppt_src: *const i32,
    _cr_key: u32,
    _pblend: *const c_void,
    _flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if let Some((sw, sh, top_down, bits)) = crate::gdi32::lookup_mem_dc_bitmap(hdc_src) {
        let (dw, dh) = if !psize.is_null() {
            unsafe { (*psize, *psize.add(1)) }
        } else {
            (sw as i32, sh as i32)
        };
        let (sx, sy) = if !ppt_src.is_null() {
            unsafe { (*ppt_src, *ppt_src.add(1)) }
        } else {
            (0, 0)
        };
        crate::gdi32::blit_bgra_to_hwnd(
            hwnd,
            0,
            0,
            dw,
            dh,
            bits as *const u32,
            sw,
            sh,
            sx,
            sy,
            dw,
            dh,
            top_down,
        );
    }
    1
}

extern "win64" fn u32_monitor_handle(_a: u64, _b: u32) -> *mut c_void {
    0x3000_0001usize as *mut c_void
}

unsafe extern "win64" fn u32_get_monitor_info_a(_hmon: *mut c_void, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    // MONITORINFO (40 bytes) or MONITORINFOEXA (72 bytes: +40 szDevice[32])
    let (dw, dh) = crate::runtime::host_display_size();
    let (w, h) = (dw as i32, dh as i32);
    let work_h = (h - 40).max(h / 2);
    unsafe {
        let cb = u32::from_le_bytes(*(out as *const [u8; 4]));
        let n = (cb as usize).clamp(40, 128);
        ptr::write_bytes(out, 0, n);
        ptr::copy_nonoverlapping((n as u32).to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out.add(28), 4);
        ptr::copy_nonoverlapping(work_h.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(36), 4);
        if n >= 72 {
            let dev = b"\\\\.\\DISPLAY1\0";
            ptr::copy_nonoverlapping(dev.as_ptr(), out.add(40), dev.len());
        }
    }
    1
}

unsafe extern "win64" fn u32_get_monitor_info_w(_hmon: *mut c_void, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    // MONITORINFO (40 bytes) or MONITORINFOEXW (104 bytes: +40 szDevice[32] UTF-16)
    let (dw, dh) = crate::runtime::host_display_size();
    let (w, h) = (dw as i32, dh as i32);
    let work_h = (h - 40).max(h / 2);
    unsafe {
        let cb = u32::from_le_bytes(*(out as *const [u8; 4]));
        let n = (cb as usize).clamp(40, 128);
        ptr::write_bytes(out, 0, n);
        ptr::copy_nonoverlapping((n as u32).to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out.add(28), 4);
        ptr::copy_nonoverlapping(work_h.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(36), 4);
        if n >= 104 {
            crate::runtime::write_wide_cstr(out.add(40) as *mut u16, 32, "\\\\.\\DISPLAY1");
        }
    }
    1
}

type MonitorEnumProcFn = extern "win64" fn(*mut c_void, *mut c_void, *const WinRect, isize) -> i32;

unsafe extern "win64" fn u32_enum_display_monitors(
    hdc: *mut c_void,
    _lprc_clip: *const WinRect,
    lpfn_enum: usize,
    dw_data: isize,
) -> i32 {
    let _g = SudGuard::enter();
    if lpfn_enum == 0 {
        return 0;
    }
    let (dw, dh) = crate::runtime::host_display_size();
    let rect = WinRect {
        left: 0,
        top: 0,
        right: dw as i32,
        bottom: dh as i32,
    };
    if crate::runtime::WOW64_MODE.load(core::sync::atomic::Ordering::Relaxed) != 0
        && lpfn_enum < 0x1_0000_0000
    {
        if let Some(low_rect) = crate::wow64_bridge::scratch_rect_low32(rect) {
            let _ = crate::wow64_bridge::call_win32_stdcall4(
                lpfn_enum as u32,
                0x3000_0001u32,
                hdc as u32,
                low_rect,
                dw_data as u32,
            );
        }
        return 1;
    }
    let cb: MonitorEnumProcFn = unsafe { core::mem::transmute(lpfn_enum) };
    let prev = sud_swap(SUD_BLOCK);
    let _ = cb(
        0x3000_0001usize as *mut c_void,
        hdc,
        &rect as *const WinRect,
        dw_data,
    );
    sud_set(prev);
    1
}

unsafe extern "win64" fn u32_enum_display_devices_w(
    _dev: *const u16,
    dev_num: u32,
    out: *mut u8,
    _flags: u32,
) -> i32 {
    if out.is_null() || dev_num > 0 {
        return 0;
    }
    // DISPLAY_DEVICEW (840 bytes): +0 cb(4), +4 DeviceName[32](64), +68 DeviceString[128](256), +324 StateFlags(4)
    let gpu = crate::runtime::host_gpu_info();
    let pci_id = format!(
        "PCI\\VEN_{:04X}&DEV_{:04X}&SUBSYS_{:04X}{:04X}&REV_{:02X}",
        gpu.vendor_id, gpu.device_id, gpu.subsys_device_id, gpu.subsys_vendor_id, gpu.revision_id
    );
    unsafe {
        let cb = u32::from_le_bytes(*(out as *const [u8; 4]));
        if cb >= 328 {
            ptr::write_bytes(out.add(4), 0, (cb as usize - 4).min(836));
            crate::runtime::write_wide_cstr(out.add(4) as *mut u16, 32, "\\\\.\\DISPLAY1");
            crate::runtime::write_wide_cstr(out.add(68) as *mut u16, 128, &gpu.description);
            ptr::copy_nonoverlapping(5u32.to_le_bytes().as_ptr(), out.add(324), 4);
            if cb >= 584 {
                crate::runtime::write_wide_cstr(out.add(328) as *mut u16, 128, &pci_id);
            }
            if cb >= 840 {
                crate::runtime::write_wide_cstr(
                    out.add(584) as *mut u16,
                    128,
                    "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{474C4153-424F-4E45-5744-444D00000001}\\0000",
                );
            }
        }
    }
    1
}

unsafe extern "win64" fn u32_enum_display_devices_a(
    _dev: *const u8,
    dev_num: u32,
    out: *mut u8,
    _flags: u32,
) -> i32 {
    if out.is_null() || dev_num > 0 {
        return 0;
    }
    // DISPLAY_DEVICEA (424 bytes): +0 cb(4), +4 DeviceName[32], +36 DeviceString[128], +164 StateFlags(4)
    let gpu = crate::runtime::host_gpu_info();
    let pci_id = format!(
        "PCI\\VEN_{:04X}&DEV_{:04X}&SUBSYS_{:04X}{:04X}&REV_{:02X}",
        gpu.vendor_id, gpu.device_id, gpu.subsys_device_id, gpu.subsys_vendor_id, gpu.revision_id
    );
    unsafe {
        let cb = u32::from_le_bytes(*(out as *const [u8; 4]));
        if cb >= 168 {
            ptr::write_bytes(out.add(4), 0, (cb as usize - 4).min(420));
            let dn = b"\\\\.\\DISPLAY1\0";
            ptr::copy_nonoverlapping(dn.as_ptr(), out.add(4), dn.len());
            let ds = gpu.description.as_bytes();
            let ds_n = ds.len().min(127);
            ptr::copy_nonoverlapping(ds.as_ptr(), out.add(36), ds_n);
            ptr::copy_nonoverlapping(5u32.to_le_bytes().as_ptr(), out.add(164), 4);
            if cb >= 296 {
                let did = pci_id.as_bytes();
                let did_n = did.len().min(127);
                ptr::copy_nonoverlapping(did.as_ptr(), out.add(168), did_n);
            }
            if cb >= 424 {
                let dkey = b"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{474C4153-424F-4E45-5744-444D00000001}\\0000\0";
                ptr::copy_nonoverlapping(dkey.as_ptr(), out.add(296), dkey.len());
            }
        }
    }
    1
}

unsafe extern "win64" fn u32_get_window_placement(hwnd: *mut c_void, out: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let (w, h) = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .map(|win| (win.wayland.width as i32, win.wayland.height as i32))
            .unwrap_or((800, 600))
    });
    // WINDOWPLACEMENT (44 bytes): +0 length(4), +4 flags(4), +8 showCmd(4), +12 ptMin(8), +20 ptMax(8), +28 rcNormal(16)
    unsafe {
        ptr::write_bytes(out, 0, 44);
        ptr::copy_nonoverlapping(44u32.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(8), 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out.add(36), 4);
        ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), out.add(40), 4);
    }
    1
}

extern "win64" fn u32_get_window_thread_pid(hwnd: *mut c_void, out_pid: *mut u32) -> u32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    let local_tid = with_user32(|st| {
        st.windows.get(&id).map(|w| w.owner_tid).or_else(|| {
            st.child_to_parent
                .get(&id)
                .and_then(|pid| st.windows.get(pid).map(|w| w.owner_tid))
        })
    });
    let (pid, tid) = if let Some(t) = local_tid {
        (unsafe { crate::runtime::getpid() as u32 }, t)
    } else if let Some((rp, _, _, _, _, _)) = read_remote_hwnd_meta(id) {
        (rp, rp)
    } else {
        let p = unsafe { crate::runtime::getpid() as u32 };
        (p, p)
    };
    if !out_pid.is_null() {
        unsafe { *out_pid = pid };
    }
    tid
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
    let (w, h) = crate::runtime::host_display_size();
    match idx {
        0 | 78 => w as i32, // SM_CXSCREEN / SM_CXVIRTUALSCREEN
        1 | 79 => h as i32, // SM_CYSCREEN / SM_CYVIRTUALSCREEN
        2 | 3 => 17,        // SM_CXVSCROLL / SM_CYHSCROLL
        4 => 23,            // SM_CYCAPTION
        5 | 6 => 1,         // SM_CXBORDER / SM_CYBORDER
        11 | 12 => 32,      // SM_CXICON / SM_CYICON
        13 | 14 => 32,      // SM_CXCURSOR / SM_CYCURSOR
        19 => 1,            // SM_MOUSEPRESENT
        32 | 33 => 4,       // SM_CXSIZEFRAME / SM_CYSIZEFRAME
        36 | 37 => 4,       // SM_CXDOUBLECLK / SM_CYDOUBLECLK
        43 => 5,            // SM_CMOUSEBUTTONS
        49 | 50 => 16,      // SM_CXSMICON / SM_CYSMICON
        68 | 69 => 4,       // SM_CXDRAG / SM_CYDRAG
        75 => 1,            // SM_MOUSEWHEELPRESENT
        80 => 1,            // SM_CMONITORS
        91 => 1,            // SM_MOUSEHORIZONTALWHEELPRESENT
        92 => 4,            // SM_CXPADDEDBORDER
        _ => 0,
    }
}

extern "win64" fn u32_is_window_visible(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    const WS_VISIBLE: isize = 0x1000_0000;
    let id = hwnd as usize;
    with_user32(|st| {
        if let Some(&s) = st.wnd_longs.get(&(id, -16)) {
            i32::from((s & WS_VISIBLE) != 0)
        } else if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get(&pid)
            && let Some(c) = pwin.children.iter().find(|c| c.id == id)
        {
            i32::from(c.visible)
        } else {
            i32::from(read_remote_hwnd_meta(id).is_some())
        }
    })
}

extern "win64" fn u32_enable_window(hwnd: *mut c_void, enable: i32) -> i32 {
    let _g = SudGuard::enter();
    const WS_DISABLED: isize = 0x0800_0000;
    let id = hwnd as usize;
    let want_enabled = enable != 0;
    with_user32(|st| {
        if !st.windows.contains_key(&id)
            && let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get_mut(&pid)
            && let Some(c) = pwin.children.iter_mut().find(|c| c.id == id)
        {
            let was_disabled = !c.enabled;
            c.enabled = want_enabled;
            if want_enabled {
                c.style &= !(WS_DISABLED as u32);
            } else {
                c.style |= WS_DISABLED as u32;
            }
            pwin.needs_paint = true;
            render_child_controls(pwin);
            return i32::from(was_disabled);
        }
        let entry = st.wnd_longs.entry((id, -16)).or_insert(0);
        let was_disabled = (*entry & WS_DISABLED) != 0;
        if want_enabled {
            *entry &= !WS_DISABLED;
        } else {
            *entry |= WS_DISABLED;
        }
        i32::from(was_disabled)
    })
}

extern "win64" fn u32_is_window_enabled(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    const WS_DISABLED: isize = 0x0800_0000;
    let id = hwnd as usize;
    with_user32(|st| {
        if !st.windows.contains_key(&id)
            && let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get(&pid)
            && let Some(c) = pwin.children.iter().find(|c| c.id == id)
        {
            return i32::from(c.enabled);
        }
        let style = st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0);
        i32::from((style & WS_DISABLED) == 0)
    })
}

extern "win64" fn u32_is_window(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        i32::from(
            st.windows.contains_key(&id)
                || st.child_to_parent.contains_key(&id)
                || read_remote_hwnd_meta(id).is_some(),
        )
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
    let my_tid = current_tid();
    with_user32(|st| {
        let tid = if hwnd.is_null() {
            my_tid
        } else {
            st.windows
                .get(&(hwnd as usize))
                .map(|w| w.owner_tid)
                .unwrap_or(0)
        };
        let seq = alloc_msg_seq(st);
        st.queue.push_back(QueuedMsg {
            target_tid: tid,
            seq,
            msg: WinMsg {
                hwnd,
                message: msg,
                _pad0: 0,
                wparam: wp,
                lparam: lp,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            },
        });
    });
    1
}

unsafe extern "win64" fn u32_register_window_message_a(name: *const u8) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 256) }.to_ascii_lowercase();
    with_user32(|st| {
        if let Some(&id) = st.reg_msgs.get(&s) {
            return id;
        }
        let id = st.next_reg_msg;
        st.next_reg_msg = st.next_reg_msg.saturating_add(1).min(0xFFFF);
        st.reg_msgs.insert(s, id);
        id
    })
}

unsafe extern "win64" fn u32_register_window_message_w(name: *const u16) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(name, 256) }.to_ascii_lowercase();
    with_user32(|st| {
        if let Some(&id) = st.reg_msgs.get(&s) {
            return id;
        }
        let id = st.next_reg_msg;
        st.next_reg_msg = st.next_reg_msg.saturating_add(1).min(0xFFFF);
        st.reg_msgs.insert(s, id);
        id
    })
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
            win.update_dirty = true;
        }
    });
    1
}

extern "win64" fn u32_validate_rect(hwnd: *mut c_void, _rect: *const WinRect) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.needs_paint = false;
            win.update_dirty = false;
        }
    });
    1
}

unsafe extern "win64" fn u32_get_update_rect(
    hwnd: *mut c_void,
    out: *mut WinRect,
    _erase: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let info = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .filter(|w| w.update_dirty)
            .map(|w| (w.wayland.width as i32, w.wayland.height as i32))
    });
    if let Some((w, h)) = info {
        if !out.is_null() {
            unsafe {
                *out = WinRect {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: h,
                };
            }
        }
        1
    } else {
        if !out.is_null() {
            unsafe {
                *out = WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
            }
        }
        0
    }
}

unsafe extern "win64" fn u32_get_client_rect(hwnd: *mut c_void, out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let (w, h) = with_user32(|st| {
        let id = hwnd as usize;
        st.windows
            .get(&id)
            .map(|win| (win.wayland.width as i32, win.wayland.height as i32))
            .or_else(|| {
                let &pid = st.child_to_parent.get(&id)?;
                let pwin = st.windows.get(&pid)?;
                let c = pwin.children.iter().find(|c| c.id == id)?;
                Some((c.w, c.h))
            })
            .or_else(|| {
                read_remote_hwnd_meta(id).map(|(_, _, _, _, rw, rh)| (rw as i32, rh as i32))
            })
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
    static BP_LOG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let (w, h) = with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&(hwnd as usize)) {
            win.needs_paint = false;
            win.update_dirty = false;
            (win.wayland.width as i32, win.wayland.height as i32)
        } else if let Some((_, _, _, _, rw, rh)) = read_remote_hwnd_meta(hwnd as usize) {
            (rw as i32, rh as i32)
        } else {
            (0, 0)
        }
    });
    if BP_LOG.fetch_add(1, Ordering::Relaxed) < 8
        && crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
    {
        eprintln!(
            "[glassbone-gui] BeginPaint(HWND=0x{:x}, {}x{})",
            hwnd as usize, w, h
        );
    }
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
    present_hwnd_now(hwnd as usize);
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
    const WM_NCDESTROY: u32 = 0x0082;
    let id = hwnd as usize;
    // Destroy child windows first (matching real Windows DestroyWindow order)
    let child_ids: Vec<usize> = with_user32(|st| {
        st.windows
            .iter()
            .filter_map(|(&cid, cw)| (cw.parent_id == id).then_some(cid))
            .collect()
    });
    for cid in child_ids {
        u32_destroy_window(cid as *mut c_void);
    }
    let (proc, is_dlg, dlg_proc) = with_user32(|st| {
        st.windows
            .get(&id)
            .map(|w| (w.wnd_proc, w.is_dialog, w.dlg_proc))
            .unwrap_or((0, false, 0))
    });
    if is_dlg && dlg_proc != 0 {
        call_wnd_proc(dlg_proc, hwnd, WM_DESTROY, 0, 0);
    } else if proc != 0 {
        call_wnd_proc(proc, hwnd, WM_DESTROY, 0, 0);
        call_wnd_proc(proc, hwnd, WM_NCDESTROY, 0, 0);
    }
    with_user32(|st| {
        let (root_id, _, _) = resolve_root_window(st, id);
        close_popup_for_hwnd_in_state(st, id);
        if let Some(removed) = st.windows.remove(&id) {
            if removed.wayland.is_wayland() {
                eprintln!(
                    "[glassbone-gui] DestroyWindow(HWND=0x{id:x}, '{}') -> closed native Wayland window",
                    removed.title
                );
            }
            for c in removed.children {
                st.child_to_parent.remove(&c.id);
            }
        }
        st.child_to_parent.remove(&id);
        if root_id != id
            && let Some(rw) = st.windows.get_mut(&root_id)
        {
            rw.composite_dirty = true;
        }
        let _ = std::fs::remove_file(ShmFb::path_for(id));
        let _ = std::fs::remove_file(format!("/dev/shm/gb_hwnd_{id:x}"));
    });
    1
}

extern "win64" fn u32_close_window(hwnd: *mut c_void) -> i32 {
    u32_show_window(hwnd, 6) // SW_MINIMIZE
}

unsafe extern "win64" fn u32_set_window_placement(hwnd: *mut c_void, pl: *const u8) -> i32 {
    if pl.is_null() {
        return 0;
    }
    let (show_cmd, left, top, right, bottom) = unsafe {
        let sc = u32::from_le_bytes(*(pl.add(8) as *const [u8; 4])) as i32;
        let l = i32::from_le_bytes(*(pl.add(28) as *const [u8; 4]));
        let t = i32::from_le_bytes(*(pl.add(32) as *const [u8; 4]));
        let r = i32::from_le_bytes(*(pl.add(36) as *const [u8; 4]));
        let b = i32::from_le_bytes(*(pl.add(40) as *const [u8; 4]));
        (sc, l, t, r, b)
    };
    let w = right - left;
    let h = bottom - top;
    if w > 0 && h > 0 {
        u32_set_window_pos(hwnd, ptr::null_mut(), left, top, w, h, 0x0014);
    }
    u32_show_window(hwnd, show_cmd);
    1
}

extern "win64" fn u32_is_child(parent: *mut c_void, hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let pid = parent as usize;
    let mut cur = hwnd as usize;
    if pid == 0 || cur == 0 || pid == cur {
        return 0;
    }
    with_user32(|st| {
        for _ in 0..32 {
            let next = st
                .windows
                .get(&cur)
                .map(|w| w.parent_id)
                .or_else(|| st.child_to_parent.get(&cur).copied())
                .unwrap_or(0);
            if next == 0 {
                return 0;
            }
            if next == pid {
                return 1;
            }
            cur = next;
        }
        0
    })
}

/// Win32 top-level Z-order sort key (higher tuple = closer to top of Z-order).
/// On Windows, `EnumWindows` and `GetWindow(GW_HWNDFIRST..GW_HWNDPREV)` walk
/// top-level windows from frontmost/topmost down to bottommost. Returning them
/// in inverted order causes occlusion trackers (e.g. `NativeWindowOcclusionTrackerWin`)
/// to treat popups and topmost windows as occluded behind their parent window.
fn z_order_key(st: &User32State, id: usize) -> (u8, u8, u8, usize) {
    const WS_VISIBLE: isize = 0x1000_0000;
    const WS_EX_TOPMOST: isize = 0x0000_0008;
    const WS_EX_TOOL_OR_NOACTIVATE: isize = 0x0800_0080;
    let style = st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0);
    let ex_style = st.wnd_longs.get(&(id, -20)).copied().unwrap_or(0);
    let is_popup = st
        .windows
        .get(&id)
        .is_some_and(|w| w.popup_parent_hwnd != 0);
    let is_topmost = u8::from(
        is_popup || (ex_style & WS_EX_TOPMOST) != 0 || (ex_style & WS_EX_TOOL_OR_NOACTIVATE) != 0,
    );
    let is_visible = u8::from((style & WS_VISIBLE) != 0);
    let is_active = u8::from(id == st.active_hwnd);
    (is_topmost, is_visible, is_active, id)
}

extern "win64" fn u32_get_window(hwnd: *mut c_void, cmd: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    if id == 0 {
        return ptr::null_mut();
    }
    with_user32(|st| {
        match cmd {
            5 => {
                // GW_CHILD: first child window of hwnd
                let mut kids: Vec<usize> = st
                    .windows
                    .iter()
                    .filter_map(|(&cid, cw)| (cw.parent_id == id).then_some(cid))
                    .collect();
                kids.sort_unstable();
                if let Some(&first) = kids.first() {
                    return first as *mut c_void;
                }
                if let Some(w) = st.windows.get(&id)
                    && let Some(c) = w.children.first()
                {
                    return c.id as *mut c_void;
                }
                ptr::null_mut()
            }
            4 => {
                // GW_OWNER
                st.windows
                    .get(&id)
                    .map(|w| w.popup_parent_hwnd)
                    .unwrap_or(0) as *mut c_void
            }
            0..=3 => {
                // GW_HWNDFIRST(0), GW_HWNDLAST(1), GW_HWNDNEXT(2), GW_HWNDPREV(3)
                let parent_id = st
                    .windows
                    .get(&id)
                    .map(|w| w.parent_id)
                    .or_else(|| st.child_to_parent.get(&id).copied())
                    .unwrap_or(0);
                let mut sibs: Vec<usize> = st
                    .windows
                    .iter()
                    .filter_map(|(&sid, sw)| {
                        (sw.parent_id == parent_id && !sw.is_message_only).then_some(sid)
                    })
                    .collect();
                if parent_id != 0
                    && let Some(pw) = st.windows.get(&parent_id)
                {
                    for c in &pw.children {
                        if !sibs.contains(&c.id) {
                            sibs.push(c.id);
                        }
                    }
                    sibs.sort_unstable();
                } else {
                    // Top-level windows are ordered frontmost/topmost first (Win32 Z-order).
                    sibs.sort_unstable_by_key(|&a| std::cmp::Reverse(z_order_key(st, a)));
                }
                let pos = sibs.iter().position(|&s| s == id);
                match cmd {
                    0 => sibs.first().copied().unwrap_or(0) as *mut c_void,
                    1 => sibs.last().copied().unwrap_or(0) as *mut c_void,
                    2 => pos.and_then(|p| sibs.get(p + 1).copied()).unwrap_or(0) as *mut c_void,
                    3 => pos
                        .and_then(|p| p.checked_sub(1).and_then(|q| sibs.get(q).copied()))
                        .unwrap_or(0) as *mut c_void,
                    _ => ptr::null_mut(),
                }
            }
            _ => ptr::null_mut(),
        }
    })
}

type EnumWndProcFn = extern "win64" fn(*mut c_void, isize) -> i32;

fn invoke_enum_wnd_proc(cb: usize, hwnd: usize, lp: isize) -> bool {
    if cb == 0 {
        return false;
    }
    if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 && cb < 0x1_0000_0000 {
        return crate::wow64_bridge::call_win32_stdcall4(cb as u32, hwnd as u32, lp as u32, 0, 0)
            != 0;
    }
    let f: EnumWndProcFn = unsafe { core::mem::transmute(cb) };
    let prev = sud_swap(SUD_BLOCK);
    let r = f(hwnd as *mut c_void, lp);
    sud_set(prev);
    r != 0
}

extern "win64" fn u32_enum_windows(cb: usize, lp: isize) -> i32 {
    let _g = SudGuard::enter();
    if cb == 0 {
        return 0;
    }
    let tops: Vec<usize> = with_user32(|st| {
        let mut list: Vec<usize> = st
            .windows
            .iter()
            .filter_map(|(&id, w)| (w.parent_id == 0 && !w.is_message_only).then_some(id))
            .collect();
        // EnumWindows visits top-level windows in Z-order (topmost/frontmost first).
        list.sort_unstable_by_key(|&a| std::cmp::Reverse(z_order_key(st, a)));
        list
    });
    for id in tops {
        if !invoke_enum_wnd_proc(cb, id, lp) {
            return 0;
        }
    }
    1
}

extern "win64" fn u32_enum_thread_windows(tid: u32, cb: usize, lp: isize) -> i32 {
    let _g = SudGuard::enter();
    if cb == 0 {
        return 0;
    }
    let tops: Vec<usize> = with_user32(|st| {
        let mut list: Vec<usize> = st
            .windows
            .iter()
            .filter_map(|(&id, w)| {
                (w.parent_id == 0 && !w.is_message_only && (tid == 0 || w.owner_tid == tid))
                    .then_some(id)
            })
            .collect();
        list.sort_unstable_by_key(|&a| std::cmp::Reverse(z_order_key(st, a)));
        list
    });
    for id in tops {
        if !invoke_enum_wnd_proc(cb, id, lp) {
            return 0;
        }
    }
    1
}

extern "win64" fn u32_enum_child_windows(parent: *mut c_void, cb: usize, lp: isize) -> i32 {
    let _g = SudGuard::enter();
    if cb == 0 {
        return 0;
    }
    let pid = parent as usize;
    if pid == 0 {
        return u32_enum_windows(cb, lp);
    }
    let mut descendants: Vec<usize> = with_user32(|st| {
        let mut out = Vec::new();
        for &id in st.windows.keys() {
            if id == pid {
                continue;
            }
            let mut cur = id;
            for _ in 0..32 {
                let next = st.windows.get(&cur).map(|w| w.parent_id).unwrap_or(0);
                if next == 0 {
                    break;
                }
                if next == pid {
                    out.push(id);
                    break;
                }
                cur = next;
            }
        }
        if let Some(pw) = st.windows.get(&pid) {
            for c in &pw.children {
                if !out.contains(&c.id) {
                    out.push(c.id);
                }
            }
        }
        out
    });
    descendants.sort_unstable();
    for id in descendants {
        if !invoke_enum_wnd_proc(cb, id, lp) {
            return 0;
        }
    }
    1
}

extern "win64" fn u32_begin_defer_window_pos(_n: i32) -> *mut c_void {
    0x4400_0001usize as *mut c_void
}

extern "win64" fn u32_defer_window_pos(
    hdwp: *mut c_void,
    hwnd: *mut c_void,
    after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> *mut c_void {
    u32_set_window_pos(hwnd, after, x, y, cx, cy, flags);
    hdwp
}

extern "win64" fn u32_end_defer_window_pos(_hdwp: *mut c_void) -> i32 {
    1
}

extern "win64" fn u32_send_notify_message_w(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    let _g = SudGuard::enter();
    let my_tid = current_tid();
    let same_thread = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .is_some_and(|w| w.owner_tid == my_tid)
    });
    if same_thread {
        let _ = send_message_impl(hwnd, msg, wp, lp, false);
        1
    } else {
        u32_post_message_w(hwnd, msg, wp, lp)
    }
}

extern "win64" fn u32_send_notify_message_a(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    let _g = SudGuard::enter();
    let my_tid = current_tid();
    let same_thread = with_user32(|st| {
        st.windows
            .get(&(hwnd as usize))
            .is_some_and(|w| w.owner_tid == my_tid)
    });
    if same_thread {
        let _ = send_message_impl(hwnd, msg, wp, lp, true);
        1
    } else {
        u32_post_message_w(hwnd, msg, wp, lp)
    }
}

extern "win64" fn u32_def_window_proc_w(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    _lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    if msg == WM_CLOSE {
        u32_destroy_window(hwnd);
        return 0;
    }
    if msg == 0x0081 || msg == 0x0014 {
        // WM_NCCREATE / WM_ERASEBKGND must return TRUE (1)
        return 1;
    }
    if msg == WM_NCHITTEST {
        return 1; // HTCLIENT
    }
    if msg == WM_SETCURSOR {
        // Real Windows DefWindowProc bubbles WM_SETCURSOR to the parent window first;
        // if unhandled, for HTCLIENT it sets the window's class hCursor ONLY when non-NULL
        // (windows with hCursor == NULL manage their own cursor via SetCursor, e.g. CEF/SDL);
        // for non-client areas it sets the standard resize/arrow cursor.
        let parent = with_user32(|st| {
            st.windows
                .get(&(hwnd as usize))
                .map(|w| w.parent_id)
                .unwrap_or(0)
        });
        if parent != 0 {
            let r = unsafe { u32_send_message_w(parent as *mut c_void, WM_SETCURSOR, wp, _lp) };
            if r != 0 {
                return r;
            }
        }
        let ht = (_lp as usize) & 0xFFFF;
        if ht == 1 {
            let cls_cursor = with_user32(|st| {
                let id = hwnd as usize;
                if let Some(&h) = st.wnd_class_cursors.get(&id) {
                    return h;
                }
                st.windows
                    .get(&id)
                    .and_then(|w| {
                        st.class_cursors
                            .get(&w.class_name.to_ascii_lowercase())
                            .copied()
                    })
                    .unwrap_or(0)
            });
            if cls_cursor != 0 {
                u32_set_cursor(cls_cursor as *mut c_void);
                return 1;
            }
            return 0;
        }
        let idc: usize = match ht {
            10 | 11 => 32644, // HTLEFT / HTRIGHT -> IDC_SIZEWE
            12 | 15 => 32645, // HTTOP / HTBOTTOM -> IDC_SIZENS
            13 | 17 => 32642, // HTTOPLEFT / HTBOTTOMRIGHT -> IDC_SIZENWSE
            14 | 16 => 32643, // HTTOPRIGHT / HTBOTTOMLEFT -> IDC_SIZENESW
            _ => 32512,       // IDC_ARROW
        };
        u32_set_cursor((HCURSOR_TAG | idc) as *mut c_void);
        return 1;
    }
    if msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL {
        // Real Windows DefWindowProc bubbles unhandled WM_MOUSEWHEEL / WM_MOUSEHWHEEL to the
        // parent window (e.g. Chrome_RenderWidgetHostHWND -> Chrome_WidgetWin_1).
        let parent = with_user32(|st| {
            st.windows
                .get(&(hwnd as usize))
                .map(|w| w.parent_id)
                .unwrap_or(0)
        });
        if parent != 0 {
            return unsafe { u32_send_message_w(parent as *mut c_void, msg, wp, _lp) };
        }
        return 0;
    }
    if msg == WM_MOUSEACTIVATE {
        return 1; // MA_ACTIVATE
    }
    if (msg == WM_NCLBUTTONDOWN && wp == 2) || (msg == WM_SYSCOMMAND && (wp & 0xFFF0) == 0xF010) {
        // HTCAPTION / SC_MOVE -> trigger native Wayland xdg_toplevel.move
        with_user32(|st| {
            let (root_id, _, _) = resolve_root_window(st, hwnd as usize);
            let serial = st.last_wl_serial;
            if let Some(root) = st.windows.get(&root_id) {
                root.wayland.start_interactive_move(serial);
            }
        });
        return 0;
    }
    if msg == WM_NCLBUTTONDOWN {
        let edges = ht_to_wl_resize_edge(wp as isize);
        if edges != 0 {
            with_user32(|st| {
                let (root_id, _, _) = resolve_root_window(st, hwnd as usize);
                let serial = st.last_wl_serial;
                if let Some(root) = st.windows.get(&root_id) {
                    root.wayland.start_interactive_resize(serial, edges);
                }
            });
            return 0;
        }
    }
    if msg == WM_SYSCOMMAND && (wp & 0xFFF0) == 0xF060 {
        // SC_CLOSE
        u32_post_message_w(hwnd, WM_CLOSE, 0, 0);
        return 0;
    }
    0
}

unsafe extern "win64" fn u32_get_message_w(
    out_msg: *mut WinMsg,
    hwnd_filter: *mut c_void,
    min_msg: u32,
    max_msg: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if out_msg.is_null() {
        return -1;
    }

    loop {
        let my_tid = current_tid();
        let hit_tests = with_user32(|st| {
            // Sync cross-process shared framebuffers (e.g. Chromium Viz -> Browser HWND)
            sync_shm_fbs_in_state(st);
            // Drain Wayland events from active windows owned by THIS thread
            enqueue_due_timers(st);
            let ids: Vec<usize> = st.windows.keys().copied().collect();
            let mut hts = Vec::new();
            let mut keep_hts = Vec::new();
            for ht in st.pending_hit_tests.drain(..) {
                if ht.owner_tid == my_tid || ht.owner_tid == 0 {
                    hts.push(ht);
                } else {
                    keep_hts.push(ht);
                }
            }
            st.pending_hit_tests = keep_hts;
            for id in ids {
                let is_mine = st.windows.get(&id).is_some_and(|w| w.owner_tid == my_tid);
                if is_mine {
                    if let Some(win) = st.windows.get_mut(&id) {
                        win.wayland.poll_and_dispatch(4);
                    }
                    hts.extend(drain_wayland_events_in_state(st, id));
                    let paint_owner = if let Some(win) = st.windows.get_mut(&id)
                        && win.needs_paint
                    {
                        win.needs_paint = false;
                        if !win.children.is_empty() || win.is_dialog {
                            render_child_controls(win);
                            None
                        } else if win.wayland.is_wayland() {
                            win.update_dirty = true;
                            Some(win.owner_tid)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(owner) = paint_owner {
                        let seq = alloc_msg_seq(st);
                        st.queue.push_back(QueuedMsg {
                            target_tid: owner,
                            seq,
                            msg: WinMsg {
                                hwnd: id as *mut c_void,
                                message: WM_PAINT,
                                _pad0: 0,
                                wparam: 0,
                                lparam: 0,
                                time: 0,
                                pt_x: 0,
                                pt_y: 0,
                                _pad1: 0,
                            },
                        });
                    }
                }
            }
            hts
        });
        if !hit_tests.is_empty() {
            process_pending_hit_tests(hit_tests);
        }

        let next = with_user32(|st| {
            let matches_filter = |qm: &QueuedMsg| -> bool {
                let t_ok = msg_for_tid(qm, my_tid);
                let h_ok = hwnd_filter.is_null() || qm.msg.hwnd == hwnd_filter;
                let r_ok = (min_msg == 0 && max_msg == 0)
                    || (qm.msg.message >= min_msg && qm.msg.message <= max_msg);
                t_ok && h_ok && r_ok
            };
            if let Some(pos) = st.queue.iter().position(matches_filter)
                && let Some(qm) = st.queue.remove(pos)
            {
                let keep = qm.msg.message != WM_QUIT;
                return Some((qm.msg, keep));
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
        std::thread::sleep(std::time::Duration::from_millis(2));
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
    let mut m = unsafe { *msg };
    if m.message == WM_TIMER && m.lparam != 0 {
        call_wnd_proc(m.lparam as usize, m.hwnd, WM_TIMER, m.wparam, 0);
        return 0;
    }
    if m.message == WM_SETCURSOR {
        // Run safe same-thread WM_NCHITTEST so borderless/custom-chrome windows receive the
        // true hit-test code (HTLEFT/HTRIGHT/HTTOP/HTBOTTOM/corners/HTCAPTION) in LOWORD(lParam).
        const HTTRANSPARENT: isize = -1;
        let my_tid = current_tid();
        let chain = with_user32(|st| {
            let mut c = Vec::new();
            let mut cur = m.hwnd as usize;
            let (rid, _, _) = resolve_root_window(st, cur);
            for _ in 0..16 {
                let Some(w) = st.windows.get(&cur) else {
                    break;
                };
                if w.owner_tid == my_tid && w.wnd_proc != 0 {
                    c.push((cur, w.wnd_proc));
                }
                if cur == rid || w.parent_id == 0 {
                    break;
                }
                cur = w.parent_id;
            }
            c
        });
        let screen_lp = pack_screen_lparam(m.pt_x, m.pt_y);
        let mut hit = 1isize; // HTCLIENT
        for &(hid, hproc) in &chain {
            let r = call_wnd_proc(hproc, hid as *mut c_void, WM_NCHITTEST, 0, screen_lp);
            if r != HTTRANSPARENT && r != 0 {
                hit = r;
                if r != 1 {
                    break;
                }
            }
        }
        let hi_msg = (m.lparam as usize) & !0xFFFF;
        m.lparam = (hi_msg | ((hit as u16) as usize)) as isize;
    }
    if m.message == WM_LBUTTONDOWN {
        // Run WM_NCHITTEST on this child window (safely on its owning thread!)
        // so Chromium -webkit-app-region: drag areas trigger native Wayland xdg_toplevel.move.
        const HTCAPTION: isize = 2;
        const HTTRANSPARENT: isize = -1;
        let my_tid = current_tid();
        let (root_id, chain) = with_user32(|st| {
            let mut c = Vec::new();
            let mut cur = m.hwnd as usize;
            let (rid, _, _) = resolve_root_window(st, cur);
            for _ in 0..16 {
                let Some(w) = st.windows.get(&cur) else {
                    break;
                };
                if w.owner_tid == my_tid && w.wnd_proc != 0 {
                    c.push((cur, w.wnd_proc));
                }
                if cur == rid || w.parent_id == 0 {
                    break;
                }
                cur = w.parent_id;
            }
            (rid, c)
        });
        let screen_lp = (((m.pt_y & 0xFFFF) << 16) | (m.pt_x & 0xFFFF)) as isize;
        let mut hit = 1isize;
        for &(hid, hproc) in &chain {
            let r = call_wnd_proc(hproc, hid as *mut c_void, WM_NCHITTEST, 0, screen_lp);
            if r == HTCAPTION {
                hit = HTCAPTION;
                break;
            }
            if r != HTTRANSPARENT && r != 0 && r != 1 {
                hit = r;
            }
        }
        if m.pt_y < 48 {
            static HT_CHILD_LOG: AtomicU32 = AtomicU32::new(0);
            if HT_CHILD_LOG.fetch_add(1, Ordering::Relaxed) < 12 {
                eprintln!(
                    "[glassbone-hit-child] root=0x{:x} hwnd=0x{:x} ({},{}) chain_len={} hit={}",
                    root_id,
                    m.hwnd as usize,
                    m.pt_x,
                    m.pt_y,
                    chain.len(),
                    hit
                );
            }
        }
        if hit == HTCAPTION {
            with_user32(|st| {
                st.key_state[0x01] &= !0x80;
                let serial = st.last_wl_serial;
                if let Some(root) = st.windows.get(&root_id) {
                    root.wayland.start_interactive_move(serial);
                }
            });
            return 0;
        }
        let resize_edges = ht_to_wl_resize_edge(hit);
        if resize_edges != 0 {
            with_user32(|st| {
                st.key_state[0x01] &= !0x80;
                let serial = st.last_wl_serial;
                if let Some(root) = st.windows.get(&root_id) {
                    root.wayland.start_interactive_resize(serial, resize_edges);
                }
            });
            return 0;
        }
    }
    let target_info = with_user32(|st| {
        st.windows
            .get(&(m.hwnd as usize))
            .map(|w| (w.is_dialog, w.wnd_proc))
    });
    if let Some((is_dialog, p)) = target_info {
        if is_dialog {
            return dispatch_dialog_message(m.hwnd, m.message, m.wparam, m.lparam);
        }
        if m.message == WM_SIZE && p != 0 {
            #[repr(C)]
            struct WindowPos {
                hwnd: *mut c_void,
                hwnd_insert_after: *mut c_void,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                flags: u32,
                _pad: u32,
            }
            let (rx, ry) = with_user32(|st| {
                st.windows
                    .get(&(m.hwnd as usize))
                    .map(|w| (w.rel_x, w.rel_y))
                    .unwrap_or((0, 0))
            });
            let wp = WindowPos {
                hwnd: m.hwnd,
                hwnd_insert_after: ptr::null_mut(),
                x: rx,
                y: ry,
                cx: (m.lparam & 0xFFFF) as i32,
                cy: ((m.lparam >> 16) & 0xFFFF) as i32,
                flags: 0,
                _pad: 0,
            };
            let wp_lp = if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
                crate::wow64_bridge::scratch_window_pos32(
                    m.hwnd as u32,
                    0,
                    rx,
                    ry,
                    (m.lparam & 0xFFFF) as i32,
                    ((m.lparam >> 16) & 0xFFFF) as i32,
                    0,
                ) as isize
            } else {
                (&wp as *const WindowPos) as isize
            };
            call_wnd_proc(p, m.hwnd, WM_WINDOWPOSCHANGED, 0, wp_lp);
        }
        static DISP_LOG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if (m.hwnd as usize) >= 0x10006
            && m.message != WM_TIMER
            && DISP_LOG.fetch_add(1, Ordering::Relaxed) < 16
        {
            eprintln!(
                "[glassbone-gui] Dispatch(HWND=0x{:x}, msg=0x{:04x}, wp=0x{:x}, lp=0x{:x})",
                m.hwnd as usize, m.message, m.wparam, m.lparam
            );
        }
        call_wnd_proc(p, m.hwnd, m.message, m.wparam, m.lparam)
    } else {
        0
    }
}

const WM_SETCURSOR: u32 = 0x0020;
const HCURSOR_TAG: usize = 0x5C00_0000;

/// Pack a Win32 `WM_MOUSEWHEEL` / `WM_MOUSEHWHEEL` `wParam`:
/// `HIWORD(wParam)` = signed `i16` wheel delta (clamped), `LOWORD(wParam)` = `MK_*` key flags.
fn pack_wheel_wparam(delta: i32, mk_flags: usize) -> usize {
    let clamped = delta.clamp(i16::MIN as i32, i16::MAX as i32) as i16 as u16 as usize;
    (clamped << 16) | (mk_flags & 0xFFFF)
}

/// Pack screen `(sx, sy)` coordinates into a Win32 `LPARAM` (`MAKELPARAM(sx, sy)`),
/// zero-extending the 32-bit packed coordinates without sign-extending bit 31.
fn pack_screen_lparam(sx: i32, sy: i32) -> isize {
    ((((sy as u16) as usize) << 16) | ((sx as u16) as usize)) as isize
}

/// Map a Win32 `HCURSOR` handle (`0` = hidden, `HCURSOR_TAG | IDC_*`) to the exact
/// Wayland `wp_cursor_shape_device_v1::shape` enum value (`cursor-shape-v1.xml`).
fn hcursor_to_wp_shape(hcursor: usize) -> u32 {
    if hcursor == 0 {
        return 0; // hide cursor via wl_pointer.set_cursor(serial, NULL, 0, 0)
    }
    if (hcursor & !0xFFFF) == HCURSOR_TAG {
        return match hcursor & 0xFFFF {
            32512 => 1,  // IDC_ARROW -> default (1)
            32513 => 9,  // IDC_IBEAM -> text (9)
            32514 => 6,  // IDC_WAIT -> wait (6)
            32515 => 8,  // IDC_CROSS -> crosshair (8)
            32516 => 19, // IDC_UPARROW -> n_resize (19)
            32642 => 29, // IDC_SIZENWSE -> nwse_resize (29)
            32643 => 28, // IDC_SIZENESW -> nesw_resize (28)
            32644 => 26, // IDC_SIZEWE -> ew_resize (26)
            32645 => 27, // IDC_SIZENS -> ns_resize (27)
            32646 => 32, // IDC_SIZEALL -> all_scroll (32)
            32648 => 15, // IDC_NO -> not_allowed (15)
            32649 => 4,  // IDC_HAND -> pointer (4)
            32650 => 5,  // IDC_APPSTARTING -> progress (5)
            32651 => 3,  // IDC_HELP -> help (3)
            32671 => 4,  // IDC_PIN -> pointer (4)
            32672 => 4,  // IDC_PERSON -> pointer (4)
            _ => 1,
        };
    }
    1 // custom cursor handle -> default arrow
}

fn effective_cursor_shape(st: &User32State) -> u32 {
    if st.cursor_display_count < 0 {
        0
    } else {
        hcursor_to_wp_shape(st.current_cursor)
    }
}

fn apply_effective_cursor_in_state(st: &mut User32State) {
    let shape = effective_cursor_shape(st);
    let mut applied = false;
    for win in st.windows.values_mut() {
        if win.wayland.has_pointer() {
            win.wayland.set_cursor_shape(shape);
            applied = true;
        }
    }
    if !applied && let Some(win) = st.windows.get_mut(&st.active_hwnd) {
        win.wayland.set_cursor_shape(shape);
    }
}

extern "win64" fn u32_load_cursor_w(inst: *mut c_void, name: *const u16) -> *mut c_void {
    let raw = name as usize;
    if inst.is_null() && raw > 0 && raw < 0x10000 {
        return (HCURSOR_TAG | raw) as *mut c_void;
    }
    (HCURSOR_TAG | 32512) as *mut c_void
}

extern "win64" fn u32_load_image_w(
    inst: *mut c_void,
    name: *const u16,
    img_type: u32,
    _cx: i32,
    _cy: i32,
    _flags: u32,
) -> *mut c_void {
    let raw = name as usize;
    if img_type == 2 && inst.is_null() && raw > 0 && raw < 0x10000 {
        // IMAGE_CURSOR with OEM IDC_* / OCR_* resource id
        return (HCURSOR_TAG | raw) as *mut c_void;
    }
    (HCURSOR_TAG | 32512) as *mut c_void
}

extern "win64" fn u32_copy_icon(h: *mut c_void) -> *mut c_void {
    h
}

extern "win64" fn u32_copy_image(
    h: *mut c_void,
    _img_type: u32,
    _cx: i32,
    _cy: i32,
    _flags: u32,
) -> *mut c_void {
    h
}

extern "win64" fn u32_set_cursor(hcursor: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let new_h = hcursor as usize;
    let prev = with_user32(|st| {
        let prev = st.current_cursor;
        st.current_cursor = new_h;
        apply_effective_cursor_in_state(st);
        prev
    });
    prev as *mut c_void
}

extern "win64" fn u32_show_cursor(b_show: i32) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if b_show != 0 {
            st.cursor_display_count = st.cursor_display_count.saturating_add(1);
        } else {
            st.cursor_display_count = st.cursor_display_count.saturating_sub(1);
        }
        apply_effective_cursor_in_state(st);
        st.cursor_display_count
    })
}

extern "win64" fn u32_get_cursor() -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| st.current_cursor) as *mut c_void
}

#[repr(C)]
struct CursorInfo {
    cb_size: u32,
    flags: u32,
    h_cursor: *mut c_void,
    pt_x: i32,
    pt_y: i32,
}

unsafe extern "win64" fn u32_get_cursor_info(pci: *mut CursorInfo) -> i32 {
    let _g = SudGuard::enter();
    if pci.is_null() {
        return 0;
    }
    let (visible, h_cursor, cx, cy) = with_user32(|st| {
        (
            st.cursor_display_count >= 0 && st.current_cursor != 0,
            st.current_cursor as *mut c_void,
            st.cursor_x,
            st.cursor_y,
        )
    });
    unsafe {
        (*pci).flags = if visible { 1 } else { 0 }; // CURSOR_SHOWING
        (*pci).h_cursor = h_cursor;
        (*pci).pt_x = cx;
        (*pci).pt_y = cy;
    }
    1
}

fn run_message_box(text: &str, caption: &str, ty: u32) -> i32 {
    let title = if caption.is_empty() {
        "Message"
    } else {
        caption
    };
    eprintln!("[MessageBox] [{title}] {text}");
    let has_wayland = env::var("WAYLAND_DISPLAY").is_ok();
    let auto_quit = with_user32(|st| st.auto_quit_after_frames.is_some());
    if !has_wayland || auto_quit || env::var("GLASSBONE_HEADLESS").is_ok() {
        return match ty & 0x0F {
            3 | 4 => 6, // MB_YESNOCANCEL / MB_YESNO -> IDYES
            _ => 1,     // IDOK
        };
    }

    let buttons: Vec<(i32, &str)> = match ty & 0x0F {
        1 => vec![(1, "OK"), (2, "Cancel")],
        2 => vec![(3, "Abort"), (4, "Retry"), (5, "Ignore")],
        3 => vec![(6, "Yes"), (7, "No"), (2, "Cancel")],
        4 => vec![(6, "Yes"), (7, "No")],
        5 => vec![(4, "Retry"), (2, "Cancel")],
        _ => vec![(1, "OK")],
    };

    let dlg_w = 420u32;
    let line_count = wrap_text_lines(text, 52).len().clamp(1, 14) as i32;
    let text_h = (line_count * 18 + 20).max(56);
    let dlg_h = (text_h + 64) as u32;
    let btn_w = 82i32;
    let btn_h = 26i32;
    let gap = 10i32;
    let total_bw = (buttons.len() as i32) * btn_w + ((buttons.len() as i32) - 1).max(0) * gap;
    let mut bx = ((dlg_w as i32) - total_bw) / 2;
    let by = text_h + 18;

    let mut items = vec![ParsedDialogItem {
        id: -1,
        class_name: "Static".to_string(),
        text: text.to_string(),
        style: 0x5000_0000,
        ex_style: 0,
        x: 16,
        y: 16,
        cx: (dlg_w as i32) - 32,
        cy: text_h - 12,
    }];
    for (idx, (bid, label)) in buttons.iter().enumerate() {
        items.push(ParsedDialogItem {
            id: *bid,
            class_name: "Button".to_string(),
            text: (*label).to_string(),
            style: 0x5001_0000 | if idx == 0 { 0x01 } else { 0x00 },
            ex_style: 0,
            x: bx,
            y: by,
            cx: btn_w,
            cy: btn_h,
        });
        bx += btn_w + gap;
    }

    let dlg_hwnd = create_dialog_window_raw(
        title,
        0x90C8_00C0, // WS_POPUP | WS_VISIBLE | WS_CAPTION | WS_SYSMENU
        0,
        dlg_w,
        dlg_h,
        &items,
        0,
        true,
    );
    if dlg_hwnd.is_null() {
        return 1;
    }
    run_modal_dialog_loop(dlg_hwnd) as i32
}

unsafe extern "win64" fn u32_message_box_a(
    _hwnd: *mut c_void,
    text: *const u8,
    caption: *const u8,
    ty: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let t = unsafe { read_ansi_cstr(text, 4096) };
    let c = unsafe { read_ansi_cstr(caption, 256) };
    run_message_box(&t, &c, ty)
}

unsafe extern "win64" fn u32_message_box_w(
    _hwnd: *mut c_void,
    text: *const u16,
    caption: *const u16,
    ty: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let t = unsafe { read_wide_cstr(text, 4096) };
    let c = unsafe { read_wide_cstr(caption, 256) };
    run_message_box(&t, &c, ty)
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
    register_class_name(name, w.lpfn_wnd_proc, w.h_cursor as usize, w.style)
}

unsafe extern "win64" fn u32_register_class_w(wc: *const WndClassW) -> u16 {
    let _g = SudGuard::enter();
    if wc.is_null() {
        return 0;
    }
    let w = unsafe { &*wc };
    let name = resolve_class_name_w(w.lpsz_class_name);
    register_class_name(name, w.lpfn_wnd_proc, w.h_cursor as usize, w.style)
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
    let s = unsafe { read_ansi_cstr(text, 65536) };
    set_hwnd_text(hwnd as usize, s)
}

unsafe extern "win64" fn u32_get_window_text_w(hwnd: *mut c_void, buf: *mut u16, cap: i32) -> i32 {
    let _g = SudGuard::enter();
    let title = with_user32(|st| get_hwnd_text_in_state(st, hwnd as usize));
    unsafe { crate::runtime::write_wide_cstr(buf, cap.max(0) as usize, &title) as i32 }
}

unsafe extern "win64" fn u32_get_window_text_a(hwnd: *mut c_void, buf: *mut u8, cap: i32) -> i32 {
    let _g = SudGuard::enter();
    let title = with_user32(|st| get_hwnd_text_in_state(st, hwnd as usize));
    unsafe { crate::runtime::write_ansi_cstr(buf, cap.max(0) as usize, &title) as i32 }
}

extern "win64" fn u32_get_window_text_length_w(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let title = with_user32(|st| get_hwnd_text_in_state(st, hwnd as usize));
    title.encode_utf16().count() as i32
}

extern "win64" fn u32_get_window_text_length_a(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let title = with_user32(|st| get_hwnd_text_in_state(st, hwnd as usize));
    title.len() as i32
}

unsafe extern "win64" fn u32_get_window_info(hwnd: *mut c_void, out: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let id = hwnd as usize;
    let info = with_user32(|st| {
        let win = st.windows.get(&id)?;
        let (root, rx, ry) = resolve_root_window(st, id);
        let (sx, sy) = st
            .windows
            .get(&root)
            .map(|rw| (rw.screen_x, rw.screen_y))
            .unwrap_or((0, 0));
        let style = st.wnd_longs.get(&(id, -16)).copied().unwrap_or(0) as u32;
        let ex_style = st.wnd_longs.get(&(id, -20)).copied().unwrap_or(0) as u32;
        Some((
            sx + rx,
            sy + ry,
            win.wayland.width as i32,
            win.wayland.height as i32,
            style,
            ex_style,
        ))
    });
    let Some((ox, oy, w, h, style, ex_style)) = info else {
        return 0;
    };
    // WINDOWINFO (60 bytes):
    // +0 cbSize(4), +4 rcWindow(16), +20 rcClient(16), +36 dwStyle(4), +40 dwExStyle(4),
    // +44 dwWindowStatus(4), +48 cxWindowBorders(4), +52 cyWindowBorders(4), +56 atomWindowType(2), +58 wCreatorVersion(2)
    unsafe {
        ptr::write_bytes(out, 0, 60);
        ptr::copy_nonoverlapping(60u32.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(ox.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(oy.to_le_bytes().as_ptr(), out.add(8), 4);
        ptr::copy_nonoverlapping((ox + w).to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping((oy + h).to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(ox.to_le_bytes().as_ptr(), out.add(20), 4);
        ptr::copy_nonoverlapping(oy.to_le_bytes().as_ptr(), out.add(24), 4);
        ptr::copy_nonoverlapping((ox + w).to_le_bytes().as_ptr(), out.add(28), 4);
        ptr::copy_nonoverlapping((oy + h).to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(style.to_le_bytes().as_ptr(), out.add(36), 4);
        ptr::copy_nonoverlapping(ex_style.to_le_bytes().as_ptr(), out.add(40), 4);
        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(44), 4);
    }
    1
}

unsafe extern "win64" fn u32_send_message_timeout_w(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
    _flags: u32,
    _timeout: u32,
    out_res: *mut usize,
) -> isize {
    let res = unsafe { u32_send_message_w(hwnd, msg, wp, lp) };
    if !out_res.is_null() {
        unsafe { *out_res = res as usize };
    }
    1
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

unsafe extern "win64" fn u32_get_window_rect(hwnd: *mut c_void, out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let (ox, oy, w, h) = with_user32(|st| {
        let id = hwnd as usize;
        if let Some(win) = st.windows.get(&id) {
            let (root, rx, ry) = resolve_root_window(st, id);
            let (sx, sy) = st
                .windows
                .get(&root)
                .map(|rw| (rw.screen_x, rw.screen_y))
                .unwrap_or((0, 0));
            (
                sx + rx,
                sy + ry,
                win.wayland.width as i32,
                win.wayland.height as i32,
            )
        } else if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get(&pid)
            && let Some(c) = pwin.children.iter().find(|c| c.id == id)
        {
            (pwin.screen_x + c.x, pwin.screen_y + c.y, c.w, c.h)
        } else if let Some((_, _, rx, ry, rw, rh)) = read_remote_hwnd_meta(id) {
            (rx, ry, rw as i32, rh as i32)
        } else {
            (0, 0, 0, 0)
        }
    });
    unsafe {
        *out = WinRect {
            left: ox,
            top: oy,
            right: ox + w,
            bottom: oy + h,
        };
    }
    1
}

unsafe extern "win64" fn u32_get_cursor_pos(pt: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    if pt.is_null() {
        return 0;
    }
    let my_tid = current_tid();
    let (cx, cy) = with_user32(|st| {
        poll_thread_wayland_events_deferred(st, my_tid);
        (st.cursor_x, st.cursor_y)
    });
    unsafe {
        *pt = cx;
        *pt.add(1) = cy;
    }
    1
}

extern "win64" fn u32_set_cursor_pos(x: i32, y: i32) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        let (cx, cy) = clamp_to_clip_rect(st, x, y);
        // Update virtual cursor coordinates WITHOUT touching raw_pointer_x/y so
        // relative WM_INPUT deltas stay immune to game cursor-recentering warps!
        st.cursor_x = cx;
        st.cursor_y = cy;
    });
    1
}

unsafe extern "win64" fn u32_clip_cursor(rect: *const WinRect) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if rect.is_null() {
            st.clip_rect = None;
            return 1;
        }
        let rc = unsafe { *rect };
        if rc.right < rc.left || rc.bottom < rc.top {
            return 0;
        }
        st.clip_rect = Some(rc);
        let (cx, cy) = clamp_to_clip_rect(st, st.cursor_x, st.cursor_y);
        st.cursor_x = cx;
        st.cursor_y = cy;
        1
    })
}

unsafe extern "win64" fn u32_get_clip_cursor(out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let rc = with_user32(|st| {
        if let Some(r) = st.clip_rect {
            r
        } else {
            let (w, h) = crate::runtime::host_display_size();
            WinRect {
                left: 0,
                top: 0,
                right: w as i32,
                bottom: h as i32,
            }
        }
    });
    unsafe {
        *out = rc;
    }
    1
}

extern "win64" fn u32_get_message_pos() -> u32 {
    let _g = SudGuard::enter();
    with_user32(|st| st.last_msg_pos)
}

extern "win64" fn u32_get_message_time() -> u32 {
    let _g = SudGuard::enter();
    with_user32(|st| st.start_instant.elapsed().as_millis() as u32)
}

extern "win64" fn u32_get_key_state(vk: i32) -> i16 {
    let _g = SudGuard::enter();
    if !(0..256).contains(&vk) {
        return 0;
    }
    let s = with_user32(|st| st.key_state[vk as usize]);
    let mut out = 0u16;
    if (s & 0x80) != 0 {
        out |= 0x8000;
    }
    if (s & 0x01) != 0 {
        out |= 0x0001;
    }
    out as i16
}

extern "win64" fn u32_get_async_key_state(vk: i32) -> i16 {
    let _g = SudGuard::enter();
    if !(0..256).contains(&vk) {
        return 0;
    }
    let my_tid = current_tid();
    let (down, pressed_since) = with_user32(|st| {
        poll_thread_wayland_events_deferred(st, my_tid);
        let idx = vk as usize;
        let d = (st.key_state[idx] & 0x80) != 0;
        let p = st.async_key_pressed[idx];
        st.async_key_pressed[idx] = false;
        (d, p)
    });
    let mut out = 0u16;
    if down {
        out |= 0x8000;
    }
    if pressed_since {
        out |= 0x0001;
    }
    out as i16
}

unsafe extern "win64" fn u32_get_keyboard_state(buf: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() {
        return 0;
    }
    let ks = with_user32(|st| st.key_state);
    unsafe { ptr::copy_nonoverlapping(ks.as_ptr(), buf, 256) };
    1
}

unsafe extern "win64" fn u32_client_to_screen(hwnd: *mut c_void, pt: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    if pt.is_null() {
        return 0;
    }
    let (ox, oy) = with_user32(|st| {
        let (root, rx, ry) = resolve_root_window(st, hwnd as usize);
        let (sx, sy) = st
            .windows
            .get(&root)
            .map(|rw| (rw.screen_x, rw.screen_y))
            .unwrap_or((0, 0));
        (sx + rx, sy + ry)
    });
    unsafe {
        *pt += ox;
        *pt.add(1) += oy;
    }
    1
}

unsafe extern "win64" fn u32_screen_to_client(hwnd: *mut c_void, pt: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    if pt.is_null() {
        return 0;
    }
    let (ox, oy) = with_user32(|st| {
        let (root, rx, ry) = resolve_root_window(st, hwnd as usize);
        let (sx, sy) = st
            .windows
            .get(&root)
            .map(|rw| (rw.screen_x, rw.screen_y))
            .unwrap_or((0, 0));
        (sx + rx, sy + ry)
    });
    unsafe {
        *pt -= ox;
        *pt.add(1) -= oy;
    }
    1
}

unsafe extern "win64" fn u32_map_window_points(
    from: *mut c_void,
    to: *mut c_void,
    pts: *mut i32,
    count: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pts.is_null() || count == 0 {
        return 0;
    }
    let (dx, dy) = with_user32(|st| {
        let screen_origin = |hwnd: *mut c_void| -> (i32, i32) {
            if hwnd.is_null() {
                return (0, 0);
            }
            let (root, rx, ry) = resolve_root_window(st, hwnd as usize);
            let (sx, sy) = st
                .windows
                .get(&root)
                .map(|rw| (rw.screen_x, rw.screen_y))
                .unwrap_or((0, 0));
            (sx + rx, sy + ry)
        };
        let (fx, fy) = screen_origin(from);
        let (tx, ty) = screen_origin(to);
        (fx - tx, fy - ty)
    });
    for i in 0..count as usize {
        unsafe {
            *pts.add(i * 2) += dx;
            *pts.add(i * 2 + 1) += dy;
        }
    }
    ((dy & 0xFFFF) << 16) | (dx & 0xFFFF)
}

extern "win64" fn u32_window_from_point(pt_packed: u64) -> *mut c_void {
    let _g = SudGuard::enter();
    let x = (pt_packed & 0xFFFF_FFFF) as i32;
    let y = (pt_packed >> 32) as i32;
    with_user32(|st| {
        let root = if st.active_hwnd != 0 && st.windows.contains_key(&st.active_hwnd) {
            st.active_hwnd
        } else {
            st.windows
                .iter()
                .find(|(_, w)| w.wayland.is_wayland())
                .map(|(&id, _)| id)
                .unwrap_or(0)
        };
        if root == 0 {
            return ptr::null_mut();
        }
        let (sx, sy) = st
            .windows
            .get(&root)
            .map(|w| (w.screen_x, w.screen_y))
            .unwrap_or((0, 0));
        find_deepest_child_at(st, root, x - sx, y - sy).0 as *mut c_void
    })
}

extern "win64" fn u32_child_window_from_point(hwnd: *mut c_void, pt_packed: u64) -> *mut c_void {
    let _g = SudGuard::enter();
    let x = (pt_packed & 0xFFFF_FFFF) as i32;
    let y = (pt_packed >> 32) as i32;
    with_user32(|st| find_deepest_child_at(st, hwnd as usize, x, y).0 as *mut c_void)
}

extern "win64" fn u32_set_capture(hwnd: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| {
        let prev = st.capture_hwnd;
        st.capture_hwnd = hwnd as usize;
        prev as *mut c_void
    })
}

extern "win64" fn u32_get_capture() -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| st.capture_hwnd as *mut c_void)
}

extern "win64" fn u32_release_capture() -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        st.capture_hwnd = 0;
    });
    1
}

unsafe extern "win64" fn u32_get_class_name_w(hwnd: *mut c_void, buf: *mut u16, cap: i32) -> i32 {
    let _g = SudGuard::enter();
    let cn = with_user32(|st| {
        let id = hwnd as usize;
        st.windows
            .get(&id)
            .map(|w| w.class_name.clone())
            .or_else(|| {
                let &pid = st.child_to_parent.get(&id)?;
                let pwin = st.windows.get(&pid)?;
                pwin.children
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| c.class_name.clone())
            })
            .unwrap_or_default()
    });
    unsafe { crate::runtime::write_wide_cstr(buf, cap.max(0) as usize, &cn) as i32 }
}

unsafe extern "win64" fn u32_get_class_name_a(hwnd: *mut c_void, buf: *mut u8, cap: i32) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() || cap <= 0 {
        return 0;
    }
    let cn = with_user32(|st| {
        let id = hwnd as usize;
        st.windows
            .get(&id)
            .map(|w| w.class_name.clone())
            .or_else(|| {
                let &pid = st.child_to_parent.get(&id)?;
                let pwin = st.windows.get(&pid)?;
                pwin.children
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| c.class_name.clone())
            })
            .unwrap_or_default()
    });
    let bytes = cn.as_bytes();
    let n = bytes.len().min((cap as usize).saturating_sub(1));
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    n as i32
}

extern "win64" fn u32_map_virtual_key_w(code: u32, map_type: u32) -> u32 {
    match map_type {
        // MAPVK_VK_TO_CHAR
        2 => match code {
            0x30..=0x39 | 0x41..=0x5A | 0x20 => code,
            0xBA => b';' as u32,
            0xBB => b'=' as u32,
            0xBC => b',' as u32,
            0xBD => b'-' as u32,
            0xBE => b'.' as u32,
            0xBF => b'/' as u32,
            0xC0 => b'`' as u32,
            0xDB => b'[' as u32,
            0xDC => b'\\' as u32,
            0xDD => b']' as u32,
            0xDE => b'\'' as u32,
            _ => 0,
        },
        // MAPVK_VSC_TO_VK / MAPVK_VSC_TO_VK_EX
        1 | 3 => evdev_to_win_key(code & 0xFF).0 as u32,
        // MAPVK_VK_TO_VSC
        0 | 4 => {
            for ev in 1..=111u32 {
                if evdev_to_win_key(ev).0 as u32 == code {
                    return ev;
                }
            }
            0
        }
        _ => 0,
    }
}

extern "win64" fn u32_map_virtual_key_ex_w(code: u32, map_type: u32, _hkl: *mut c_void) -> u32 {
    u32_map_virtual_key_w(code, map_type)
}

unsafe extern "win64" fn u32_to_unicode(
    vk: u32,
    scan: u32,
    key_state: *const u8,
    buf: *mut u16,
    cap: i32,
    _flags: u32,
) -> i32 {
    if buf.is_null() || cap <= 0 {
        return 0;
    }
    let shift = !key_state.is_null() && unsafe { (*key_state.add(0x10) & 0x80) != 0 };
    let caps = !key_state.is_null() && unsafe { (*key_state.add(0x14) & 0x01) != 0 };
    let ev = if scan != 0 && scan < 128 {
        scan
    } else {
        u32_map_virtual_key_w(vk, 0)
    };
    let (ev_vk, lo, hi) = evdev_to_win_key(ev);
    let ch = if ev_vk as u32 == vk && lo != 0 {
        let is_alpha = ev_vk.is_ascii_uppercase();
        if if is_alpha { shift ^ caps } else { shift } {
            hi
        } else {
            lo
        }
    } else {
        0
    };
    if ch != 0 {
        unsafe { *buf = ch };
        1
    } else {
        0
    }
}

unsafe extern "win64" fn u32_sys_params_info_w(
    action: u32,
    _ui_param: u32,
    pv_param: *mut u8,
    _fwinini: u32,
) -> i32 {
    if pv_param.is_null() {
        return 0;
    }
    match action {
        0x0030 => {
            // SPI_GETWORKAREA (48)
            let (dw, dh) = crate::runtime::host_display_size();
            let w = dw as i32;
            let work_h = (dh as i32 - 40).max(dh as i32 / 2);
            unsafe {
                ptr::copy_nonoverlapping(0i32.to_le_bytes().as_ptr(), pv_param, 4);
                ptr::copy_nonoverlapping(0i32.to_le_bytes().as_ptr(), pv_param.add(4), 4);
                ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), pv_param.add(8), 4);
                ptr::copy_nonoverlapping(work_h.to_le_bytes().as_ptr(), pv_param.add(12), 4);
            }
            1
        }
        0x0068 => {
            // SPI_GETWHEELSCROLLLINES (104): authentic Windows default is 3 lines/notch
            unsafe { ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), pv_param, 4) };
            1
        }
        0x006C => {
            // SPI_GETWHEELSCROLLCHARS (108): authentic Windows default is 3 chars/notch
            unsafe { ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), pv_param, 4) };
            1
        }
        0x0062 | 0x0064 => {
            // SPI_GETMOUSEHOVERWIDTH / SPI_GETMOUSEHOVERHEIGHT
            unsafe { ptr::copy_nonoverlapping(4u32.to_le_bytes().as_ptr(), pv_param, 4) };
            1
        }
        0x0066 => {
            // SPI_GETMOUSEHOVERTIME (400ms)
            unsafe { ptr::copy_nonoverlapping(400u32.to_le_bytes().as_ptr(), pv_param, 4) };
            1
        }
        0x0026 | 0x1042 | 0x2006 => {
            // SPI_GETDRAGFULLWINDOWS / SPI_GETCLIENTAREAANIMATION / SPI_GETCARETWIDTH
            unsafe { ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), pv_param, 4) };
            1
        }
        _ => 0,
    }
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

unsafe extern "win64" fn u32_offset_rect(r: *mut WinRect, dx: i32, dy: i32) -> i32 {
    if r.is_null() {
        return 0;
    }
    unsafe {
        (*r).left += dx;
        (*r).right += dx;
        (*r).top += dy;
        (*r).bottom += dy;
    }
    1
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
    if dm.is_null() {
        return 0;
    }
    let modes = crate::runtime::host_display_modes();
    let (w, h) = if mode == u32::MAX || mode == u32::MAX - 1 {
        modes[0]
    } else if let Some(&wh) = modes.get(mode as usize) {
        wh
    } else {
        return 0;
    };
    // DEVMODEW (220 bytes): +64 dmSpecVersion(2), +68 dmSize(2), +72 dmFields(4),
    // +168 dmBitsPerPel(4), +172 dmPelsWidth(4), +176 dmPelsHeight(4), +184 dmDisplayFrequency(4).
    // Note: Real Win32 callers (including Win11 dxgi.dll) may pass legacy dmSize (e.g. 0x9c = 156)
    // in a 220-byte DEVMODEW buffer and still expect all core fields including dmDisplayFrequency.
    unsafe {
        ptr::copy_nonoverlapping(0x0401u16.to_le_bytes().as_ptr(), dm.add(64), 2);
        ptr::copy_nonoverlapping(220u16.to_le_bytes().as_ptr(), dm.add(68), 2);
        ptr::copy_nonoverlapping(0x005C_0000u32.to_le_bytes().as_ptr(), dm.add(72), 4);
        ptr::copy_nonoverlapping(32u32.to_le_bytes().as_ptr(), dm.add(168), 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), dm.add(172), 4);
        ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), dm.add(176), 4);
        ptr::copy_nonoverlapping(60u32.to_le_bytes().as_ptr(), dm.add(184), 4);
    }
    1
}

unsafe extern "win64" fn u32_enum_display_settings_a(
    _dev: *const c_void,
    mode: u32,
    dm: *mut u8,
) -> i32 {
    if dm.is_null() {
        return 0;
    }
    let modes = crate::runtime::host_display_modes();
    let (w, h) = if mode == u32::MAX || mode == u32::MAX - 1 {
        modes[0]
    } else if let Some(&wh) = modes.get(mode as usize) {
        wh
    } else {
        return 0;
    };
    // DEVMODEA (156 bytes): +32 dmSpecVersion(2), +36 dmSize(2), +40 dmFields(4),
    // +104 dmBitsPerPel(4), +108 dmPelsWidth(4), +112 dmPelsHeight(4), +120 dmDisplayFrequency(4)
    unsafe {
        ptr::copy_nonoverlapping(0x0401u16.to_le_bytes().as_ptr(), dm.add(32), 2);
        ptr::copy_nonoverlapping(156u16.to_le_bytes().as_ptr(), dm.add(36), 2);
        ptr::copy_nonoverlapping(0x005C_0000u32.to_le_bytes().as_ptr(), dm.add(40), 4);
        ptr::copy_nonoverlapping(32u32.to_le_bytes().as_ptr(), dm.add(104), 4);
        ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), dm.add(108), 4);
        ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), dm.add(112), 4);
        ptr::copy_nonoverlapping(60u32.to_le_bytes().as_ptr(), dm.add(120), 4);
    }
    1
}

unsafe extern "win64" fn u32_enum_display_settings_ex_w(
    dev: *const c_void,
    mode: u32,
    dm: *mut u8,
    _flags: u32,
) -> i32 {
    unsafe { u32_enum_display_settings_w(dev, mode, dm) }
}

unsafe extern "win64" fn u32_enum_display_settings_ex_a(
    dev: *const c_void,
    mode: u32,
    dm: *mut u8,
    _flags: u32,
) -> i32 {
    unsafe { u32_enum_display_settings_a(dev, mode, dm) }
}

extern "win64" fn u32_get_foreground_window() -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if st.active_hwnd != 0 && st.windows.contains_key(&st.active_hwnd) {
            return st.active_hwnd as *mut c_void;
        }
        st.windows
            .iter()
            .find(|(_, w)| w.wayland.is_wayland())
            .map(|(&id, _)| id)
            .or_else(|| st.windows.keys().next().copied())
            .unwrap_or(0x10000) as *mut c_void
    })
}

extern "win64" fn u32_get_focus() -> *mut c_void {
    let _g = SudGuard::enter();
    with_user32(|st| {
        if st.focus_hwnd != 0 && st.windows.contains_key(&st.focus_hwnd) {
            return st.focus_hwnd as *mut c_void;
        }
        st.active_hwnd as *mut c_void
    })
}

extern "win64" fn u32_set_focus(hwnd: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let new_id = hwnd as usize;
    let my_tid = current_tid();
    let (prev_id, prev_proc, new_proc) = with_user32(|st| {
        let prev = st.focus_hwnd;
        st.focus_hwnd = new_id;
        let pp = st
            .windows
            .get(&prev)
            .filter(|w| w.owner_tid == my_tid)
            .map(|w| w.wnd_proc)
            .unwrap_or(0);
        let np = st
            .windows
            .get(&new_id)
            .filter(|w| w.owner_tid == my_tid)
            .map(|w| w.wnd_proc)
            .unwrap_or(0);
        (prev, pp, np)
    });
    if prev_id != new_id {
        if prev_id != 0 && prev_proc != 0 {
            call_wnd_proc(prev_proc, prev_id as *mut c_void, WM_KILLFOCUS, new_id, 0);
        }
        if new_id != 0 && new_proc != 0 {
            call_wnd_proc(new_proc, new_id as *mut c_void, WM_SETFOCUS, prev_id, 0);
        }
    }
    prev_id as *mut c_void
}

extern "win64" fn u32_set_foreground_window(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    with_user32(|st| {
        st.active_hwnd = hwnd as usize;
        st.focus_hwnd = hwnd as usize;
    });
    1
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

unsafe extern "win64" fn u32_char_lower_buff_a(lpsz: *mut u8, cch: u32) -> u32 {
    if lpsz.is_null() {
        return 0;
    }
    for i in 0..(cch as usize) {
        unsafe {
            let b = *lpsz.add(i);
            if b.is_ascii_uppercase() {
                *lpsz.add(i) = b + 32;
            }
        }
    }
    cch
}

unsafe extern "win64" fn u32_char_lower_buff_w(lpsz: *mut u16, cch: u32) -> u32 {
    if lpsz.is_null() {
        return 0;
    }
    for i in 0..(cch as usize) {
        unsafe {
            let w = *lpsz.add(i);
            if let Some(ch) = char::from_u32(w as u32)
                && let Some(lo) = ch.to_lowercase().next()
                && (lo as u32) <= 0xFFFF
            {
                *lpsz.add(i) = lo as u16;
            }
        }
    }
    cch
}

unsafe extern "win64" fn u32_char_upper_buff_a(lpsz: *mut u8, cch: u32) -> u32 {
    if lpsz.is_null() {
        return 0;
    }
    for i in 0..(cch as usize) {
        unsafe {
            let b = *lpsz.add(i);
            if b.is_ascii_lowercase() {
                *lpsz.add(i) = b - 32;
            }
        }
    }
    cch
}

unsafe extern "win64" fn u32_char_upper_buff_w(lpsz: *mut u16, cch: u32) -> u32 {
    if lpsz.is_null() {
        return 0;
    }
    for i in 0..(cch as usize) {
        unsafe {
            let w = *lpsz.add(i);
            if let Some(ch) = char::from_u32(w as u32)
                && let Some(up) = ch.to_uppercase().next()
                && (up as u32) <= 0xFFFF
            {
                *lpsz.add(i) = up as u16;
            }
        }
    }
    cch
}

unsafe extern "win64" fn u32_char_lower_a(lpsz: *mut u8) -> *mut u8 {
    let raw = lpsz as usize;
    if raw < 0x10000 {
        let b = (raw & 0xFF) as u8;
        return (b.to_ascii_lowercase() as usize) as *mut u8;
    }
    let mut p = lpsz;
    unsafe {
        while *p != 0 {
            if (*p).is_ascii_uppercase() {
                *p += 32;
            }
            p = p.add(1);
        }
    }
    lpsz
}

unsafe extern "win64" fn u32_char_lower_w(lpsz: *mut u16) -> *mut u16 {
    let raw = lpsz as usize;
    if raw < 0x10000 {
        let w = (raw & 0xFFFF) as u16;
        let out = char::from_u32(w as u32)
            .and_then(|c| c.to_lowercase().next())
            .filter(|&c| (c as u32) <= 0xFFFF)
            .map(|c| c as u16)
            .unwrap_or(w);
        return (out as usize) as *mut u16;
    }
    let mut p = lpsz;
    unsafe {
        while *p != 0 {
            if let Some(ch) = char::from_u32(*p as u32)
                && let Some(lo) = ch.to_lowercase().next()
                && (lo as u32) <= 0xFFFF
            {
                *p = lo as u16;
            }
            p = p.add(1);
        }
    }
    lpsz
}

unsafe extern "win64" fn u32_char_upper_a(lpsz: *mut u8) -> *mut u8 {
    let raw = lpsz as usize;
    if raw < 0x10000 {
        let b = (raw & 0xFF) as u8;
        return (b.to_ascii_uppercase() as usize) as *mut u8;
    }
    let mut p = lpsz;
    unsafe {
        while *p != 0 {
            if (*p).is_ascii_lowercase() {
                *p -= 32;
            }
            p = p.add(1);
        }
    }
    lpsz
}

unsafe extern "win64" fn u32_char_upper_w(lpsz: *mut u16) -> *mut u16 {
    let raw = lpsz as usize;
    if raw < 0x10000 {
        let w = (raw & 0xFFFF) as u16;
        let out = char::from_u32(w as u32)
            .and_then(|c| c.to_uppercase().next())
            .filter(|&c| (c as u32) <= 0xFFFF)
            .map(|c| c as u16)
            .unwrap_or(w);
        return (out as usize) as *mut u16;
    }
    let mut p = lpsz;
    unsafe {
        while *p != 0 {
            if let Some(ch) = char::from_u32(*p as u32)
                && let Some(up) = ch.to_uppercase().next()
                && (up as u32) <= 0xFFFF
            {
                *p = up as u16;
            }
            p = p.add(1);
        }
    }
    lpsz
}

unsafe extern "win64" fn u32_char_next_a(lpsz: *const u8) -> *const u8 {
    if lpsz.is_null() {
        return ptr::null();
    }
    unsafe { if *lpsz == 0 { lpsz } else { lpsz.add(1) } }
}

unsafe extern "win64" fn u32_char_next_w(lpsz: *const u16) -> *const u16 {
    if lpsz.is_null() {
        return ptr::null();
    }
    unsafe { if *lpsz == 0 { lpsz } else { lpsz.add(1) } }
}

unsafe extern "win64" fn u32_char_next_ex_a(_cp: u16, lpsz: *const u8, _flags: u32) -> *const u8 {
    unsafe { u32_char_next_a(lpsz) }
}

unsafe extern "win64" fn u32_char_prev_a(start: *const u8, current: *const u8) -> *const u8 {
    if current.is_null() || start.is_null() {
        return start;
    }
    if (current as usize) > (start as usize) {
        unsafe { current.sub(1) }
    } else {
        start
    }
}

unsafe extern "win64" fn u32_char_prev_w(start: *const u16, current: *const u16) -> *const u16 {
    if current.is_null() || start.is_null() {
        return start;
    }
    if (current as usize) > (start as usize) {
        unsafe { current.sub(1) }
    } else {
        start
    }
}

unsafe extern "win64" fn u32_char_prev_ex_a(
    _cp: u16,
    start: *const u8,
    current: *const u8,
    _flags: u32,
) -> *const u8 {
    unsafe { u32_char_prev_a(start, current) }
}

extern "win64" fn u32_is_char_alpha_a(ch: u8) -> i32 {
    i32::from(ch.is_ascii_alphabetic())
}

extern "win64" fn u32_is_char_alpha_w(ch: u16) -> i32 {
    i32::from(char::from_u32(ch as u32).is_some_and(|c| c.is_alphabetic()))
}

extern "win64" fn u32_is_char_alnum_a(ch: u8) -> i32 {
    i32::from(ch.is_ascii_alphanumeric())
}

extern "win64" fn u32_is_char_alnum_w(ch: u16) -> i32 {
    i32::from(char::from_u32(ch as u32).is_some_and(|c| c.is_alphanumeric()))
}

extern "win64" fn u32_is_char_lower_a(ch: u8) -> i32 {
    i32::from(ch.is_ascii_lowercase())
}

extern "win64" fn u32_is_char_lower_w(ch: u16) -> i32 {
    i32::from(char::from_u32(ch as u32).is_some_and(|c| c.is_lowercase()))
}

extern "win64" fn u32_is_char_upper_a(ch: u8) -> i32 {
    i32::from(ch.is_ascii_uppercase())
}

extern "win64" fn u32_is_char_upper_w(ch: u16) -> i32 {
    i32::from(char::from_u32(ch as u32).is_some_and(|c| c.is_uppercase()))
}

unsafe extern "win64" fn u32_vk_key_scan_a(ch: u8) -> i16 {
    if ch.is_ascii_lowercase() {
        (ch - 32) as i16
    } else if ch.is_ascii_uppercase() {
        (ch as i16) | 0x0100
    } else {
        ch as i16
    }
}

const DISPLAYCONFIG_ADAPTER_LUID_LO: u32 = 0x0001_0001;
const DISPLAYCONFIG_ADAPTER_LUID_HI: u32 = 0;

unsafe fn dc_write_u32(p: *mut u8, off: usize, v: u32) {
    unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4) };
}

unsafe fn dc_write_u64(p: *mut u8, off: usize, v: u64) {
    unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8) };
}

unsafe fn dc_write_utf16(p: *mut u8, off: usize, cap_u16: usize, s: &str) {
    let dst = unsafe { p.add(off) as *mut u16 };
    unsafe { ptr::write_bytes(dst, 0, cap_u16) };
    for (i, ch) in s.encode_utf16().take(cap_u16.saturating_sub(1)).enumerate() {
        unsafe { *dst.add(i) = ch };
    }
}

unsafe extern "win64" fn u32_get_display_config_buffer_sizes(
    _flags: u32,
    num_path_elements: *mut u32,
    num_mode_elements: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if num_path_elements.is_null() || num_mode_elements.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    unsafe {
        *num_path_elements = 1;
        *num_mode_elements = 2; // 1 source mode + 1 target mode
    }
    if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-u32] GetDisplayConfigBufferSizes -> 1 path, 2 modes");
    }
    0 // ERROR_SUCCESS
}

unsafe extern "win64" fn u32_query_display_config(
    _flags: u32,
    num_path_elements: *mut u32,
    path_array: *mut u8,
    num_mode_elements: *mut u32,
    mode_array: *mut u8,
    current_topology_id: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if num_path_elements.is_null()
        || path_array.is_null()
        || num_mode_elements.is_null()
        || mode_array.is_null()
    {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let path_cap = unsafe { *num_path_elements };
    let mode_cap = unsafe { *num_mode_elements };
    if path_cap < 1 || mode_cap < 2 {
        unsafe {
            *num_path_elements = 1;
            *num_mode_elements = 2;
        }
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    let (w, h) = crate::runtime::host_display_size();
    unsafe {
        // DISPLAYCONFIG_PATH_INFO (72 bytes)
        ptr::write_bytes(path_array, 0, 72);
        // sourceInfo (20 bytes @ +0)
        dc_write_u32(path_array, 0, DISPLAYCONFIG_ADAPTER_LUID_LO);
        dc_write_u32(path_array, 4, DISPLAYCONFIG_ADAPTER_LUID_HI);
        dc_write_u32(path_array, 8, 0); // id = VidPnSourceId 0
        dc_write_u32(path_array, 12, 0); // modeInfoIdx = 0 (SOURCE)
        dc_write_u32(path_array, 16, 1); // DISPLAYCONFIG_SOURCE_IN_USE
        // targetInfo (48 bytes @ +20)
        dc_write_u32(path_array, 20, DISPLAYCONFIG_ADAPTER_LUID_LO);
        dc_write_u32(path_array, 24, DISPLAYCONFIG_ADAPTER_LUID_HI);
        dc_write_u32(path_array, 28, 0); // id = VidPnTargetId 0
        dc_write_u32(path_array, 32, 1); // modeInfoIdx = 1 (TARGET)
        dc_write_u32(path_array, 36, 10); // DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EXTERNAL
        dc_write_u32(path_array, 40, 1); // DISPLAYCONFIG_ROTATION_IDENTITY
        dc_write_u32(path_array, 44, 1); // DISPLAYCONFIG_SCALING_IDENTITY
        dc_write_u32(path_array, 48, 60); // refreshRate.Numerator
        dc_write_u32(path_array, 52, 1); // refreshRate.Denominator
        dc_write_u32(path_array, 56, 1); // DISPLAYCONFIG_SCANLINE_ORDERING_PROGRESSIVE
        dc_write_u32(path_array, 60, 1); // targetAvailable = TRUE
        dc_write_u32(path_array, 64, 1); // DISPLAYCONFIG_TARGET_IN_USE
        dc_write_u32(path_array, 68, 1); // flags = DISPLAYCONFIG_PATH_ACTIVE

        // DISPLAYCONFIG_MODE_INFO[2] (2 * 64 = 128 bytes)
        ptr::write_bytes(mode_array, 0, 128);
        // [0]: SOURCE mode
        dc_write_u32(mode_array, 0, 1); // DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE
        dc_write_u32(mode_array, 4, 0); // id
        dc_write_u32(mode_array, 8, DISPLAYCONFIG_ADAPTER_LUID_LO);
        dc_write_u32(mode_array, 12, DISPLAYCONFIG_ADAPTER_LUID_HI);
        dc_write_u32(mode_array, 16, w);
        dc_write_u32(mode_array, 20, h);
        dc_write_u32(mode_array, 24, 4); // DISPLAYCONFIG_PIXELFORMAT_32BPP
        dc_write_u32(mode_array, 28, 0); // position.x
        dc_write_u32(mode_array, 32, 0); // position.y

        // [1]: TARGET mode
        let m1 = mode_array.add(64);
        dc_write_u32(m1, 0, 2); // DISPLAYCONFIG_MODE_INFO_TYPE_TARGET
        dc_write_u32(m1, 4, 0); // id
        dc_write_u32(m1, 8, DISPLAYCONFIG_ADAPTER_LUID_LO);
        dc_write_u32(m1, 12, DISPLAYCONFIG_ADAPTER_LUID_HI);
        dc_write_u64(m1, 16, (w as u64) * (h as u64) * 60); // pixelRate
        dc_write_u32(m1, 24, h * 60); // hSyncFreq.Numerator
        dc_write_u32(m1, 28, 1); // hSyncFreq.Denominator
        dc_write_u32(m1, 32, 60); // vSyncFreq.Numerator
        dc_write_u32(m1, 36, 1); // vSyncFreq.Denominator
        dc_write_u32(m1, 40, w); // activeSize.cx
        dc_write_u32(m1, 44, h); // activeSize.cy
        dc_write_u32(m1, 48, w); // totalSize.cx
        dc_write_u32(m1, 52, h); // totalSize.cy
        dc_write_u32(m1, 56, 255); // videoStandard = D3DKMDT_VSS_OTHER
        dc_write_u32(m1, 60, 1); // scanLineOrdering = PROGRESSIVE

        *num_path_elements = 1;
        *num_mode_elements = 2;
        if !current_topology_id.is_null() {
            *current_topology_id = 1; // DISPLAYCONFIG_TOPOLOGY_INTERNAL
        }
    }
    if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-u32] QueryDisplayConfig -> 1 path, 2 modes");
    }
    0 // ERROR_SUCCESS
}

unsafe extern "win64" fn u32_display_config_get_device_info(req: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if req.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let req_type = unsafe { *(req as *const u32) };
    let req_size = unsafe { *(req.add(4) as *const u32) } as usize;
    if req_size < 20 {
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    unsafe {
        if req_size > 20 {
            ptr::write_bytes(req.add(20), 0, req_size - 20);
        }
    }
    let (w, h) = crate::runtime::host_display_size();
    let gpu = crate::runtime::host_gpu_info();
    let rc = match req_type {
        // DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME (1, size 84)
        1 if req_size >= 84 => {
            unsafe { dc_write_utf16(req, 20, 32, "\\\\.\\DISPLAY1") };
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME (2, size 420)
        2 if req_size >= 420 => {
            unsafe {
                dc_write_u32(req, 20, 1); // flags: friendlyNameFromEdid
                dc_write_u32(req, 24, 10); // outputTechnology: DP
                *(req.add(28) as *mut u16) = 0x1E6D; // edidManufactureId
                *(req.add(30) as *mut u16) = 0x0001; // edidProductCodeId
                dc_write_u32(req, 32, 0); // connectorInstance
                dc_write_utf16(req, 36, 64, "Glassbone Display");
                dc_write_utf16(
                    req,
                    164,
                    128,
                    "\\\\?\\DISPLAY#GBD0001#1&00000000&0&UID0#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}",
                );
            }
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE (3, size 76)
        3 if req_size >= 76 => {
            unsafe {
                dc_write_u32(req, 20, w);
                dc_write_u32(req, 24, h);
                dc_write_u64(req, 28, (w as u64) * (h as u64) * 60);
                dc_write_u32(req, 36, h * 60);
                dc_write_u32(req, 40, 1);
                dc_write_u32(req, 44, 60);
                dc_write_u32(req, 48, 1);
                dc_write_u32(req, 52, w);
                dc_write_u32(req, 56, h);
                dc_write_u32(req, 60, w);
                dc_write_u32(req, 64, h);
                dc_write_u32(req, 68, 255);
                dc_write_u32(req, 72, 1);
            }
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME (4, size 276)
        4 if req_size >= 276 => {
            unsafe {
                dc_write_utf16(req, 20, 128, &gpu.pnp_device_path);
            }
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_BASE_TYPE (6, size 24)
        6 if req_size >= 24 => {
            unsafe { dc_write_u32(req, 20, 10) };
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_SUPPORT_VIRTUAL_RESOLUTION (7, size 24)
        7 if req_size >= 24 => 0,
        // DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO (9, size 32)
        9 if req_size >= 32 => {
            unsafe {
                dc_write_u32(req, 20, 0);
                dc_write_u32(req, 24, 0); // RGB
                dc_write_u32(req, 28, 8); // 8 bpc
            }
            0
        }
        // DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL (11, size 24)
        11 if req_size >= 24 => {
            unsafe { dc_write_u32(req, 20, 1000) };
            0
        }
        // Windows 11 internal DISPLAYCONFIG_GET_MONITOR_INTERNAL_INFO (-21 = 0xFFFFFFEB, size 2056)
        // Populates both the adapter hardware IDs/description (+0x340..+0x45C, consumed by dxgi.dll
        // for DXGI_ADAPTER_DESC1) and monitor target/mode info (+0x67C..+0x7BC).
        0xFFFF_FFEB if req_size >= 2056 => {
            unsafe {
                dc_write_u32(req, 0x340, 1); // BusType = PCI
                dc_write_u32(req, 0x344, gpu.vendor_id);
                dc_write_u32(req, 0x348, gpu.device_id);
                dc_write_u32(req, 0x34C, gpu.subsys_vendor_id);
                dc_write_u32(req, 0x350, gpu.subsys_device_id);
                dc_write_u32(req, 0x354, gpu.revision_id);
                dc_write_u32(req, 0x358, 1); // PhysicalAdapterCount
                dc_write_utf16(req, 0x35C, 128, &gpu.description);
                dc_write_utf16(req, 0x67C, 32, "\\\\.\\DISPLAY1");
                dc_write_u32(req, 0x77C, 0); // VidPnTargetId
                dc_write_u32(req, 0x7B0, w);
                dc_write_u32(req, 0x7B4, h);
                dc_write_u32(req, 0x7B8, 8); // bitsPerColorChannel
            }
            0
        }
        // Other Windows 11 internal DisplayConfig queries (e.g. -34 / 0xFFFFFFDE):
        // return ERROR_SUCCESS with zeroed payload so CreateDXGIFactory1 succeeds cleanly.
        _ => 0,
    };
    if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-u32] DisplayConfigGetDeviceInfo(type={req_type}, sz={req_size}) -> {rc}"
        );
    }
    rc
}

unsafe extern "win64" fn u32_display_config_set_device_info(_req: *const u8) -> i32 {
    0
}

/* ---------------- Win32 PE RT_DIALOG Resource & Dialog Manager ---------------- */

#[derive(Debug, Clone, PartialEq, Eq)]
enum DialogTemplateId {
    Id(u16),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDialogItem {
    id: i32,
    class_name: String,
    text: String,
    style: u32,
    ex_style: u32,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDialogTemplate {
    is_ex: bool,
    style: u32,
    ex_style: u32,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    title: String,
    items: Vec<ParsedDialogItem>,
}

#[inline]
fn dlu_to_px_x(dlu: i32) -> i32 {
    (dlu * 7 + 2) / 4
}

#[inline]
fn dlu_to_px_y(dlu: i32) -> i32 {
    (dlu * 14 + 4) / 8
}

fn ordinal_to_control_class(ord: u16) -> String {
    match ord {
        0x0080 => "Button".to_string(),
        0x0081 => "Edit".to_string(),
        0x0082 => "Static".to_string(),
        0x0083 => "ListBox".to_string(),
        0x0084 => "ScrollBar".to_string(),
        0x0085 => "ComboBox".to_string(),
        other => format!("#{other}"),
    }
}

enum TemplateSource<'a> {
    Slice(&'a [u8]),
    RawPtr(*const u8, usize),
}

struct TemplateCursor<'a> {
    src: TemplateSource<'a>,
    off: usize,
}

impl<'a> TemplateCursor<'a> {
    fn from_slice(data: &'a [u8]) -> Self {
        Self {
            src: TemplateSource::Slice(data),
            off: 0,
        }
    }

    unsafe fn from_ptr(ptr: *const u8, max_len: usize) -> Self {
        Self {
            src: TemplateSource::RawPtr(ptr, max_len),
            off: 0,
        }
    }

    fn len(&self) -> usize {
        match self.src {
            TemplateSource::Slice(s) => s.len(),
            TemplateSource::RawPtr(_, max_len) => max_len,
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        if self.off >= self.len() {
            return None;
        }
        let v = match self.src {
            TemplateSource::Slice(s) => s[self.off],
            TemplateSource::RawPtr(p, _) => unsafe { *p.add(self.off) },
        };
        self.off += 1;
        Some(v)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let b0 = self.read_u8()?;
        let b1 = self.read_u8()?;
        Some(u16::from_le_bytes([b0, b1]))
    }

    fn read_i16(&mut self) -> Option<i16> {
        Some(self.read_u16()? as i16)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b0 = self.read_u8()?;
        let b1 = self.read_u8()?;
        let b2 = self.read_u8()?;
        let b3 = self.read_u8()?;
        Some(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    fn align4(&mut self) {
        self.off = (self.off + 3) & !3;
    }

    fn skip(&mut self, n: usize) -> bool {
        if self.off.saturating_add(n) > self.len() {
            return false;
        }
        self.off += n;
        true
    }

    fn read_utf16_z(&mut self) -> Option<String> {
        let mut units = Vec::new();
        for _ in 0..4096 {
            let w = self.read_u16()?;
            if w == 0 {
                return Some(String::from_utf16_lossy(&units));
            }
            units.push(w);
        }
        Some(String::from_utf16_lossy(&units))
    }

    fn read_sz_or_ord(&mut self) -> Option<(Option<u16>, String)> {
        let first = self.read_u16()?;
        if first == 0x0000 {
            return Some((None, String::new()));
        }
        if first == 0xFFFF {
            let ord = self.read_u16()?;
            return Some((Some(ord), String::new()));
        }
        let mut units = vec![first];
        for _ in 0..4096 {
            let w = self.read_u16()?;
            if w == 0 {
                break;
            }
            units.push(w);
        }
        Some((None, String::from_utf16_lossy(&units)))
    }
}

fn parse_dialog_template_cursor(cur: &mut TemplateCursor<'_>) -> Option<ParsedDialogTemplate> {
    let w0 = cur.read_u16()?;
    let w1 = cur.read_u16()?;
    let is_ex = w0 == 1 && w1 == 0xFFFF;

    let (style, ex_style, cdit, x, y, cx, cy) = if is_ex {
        let _help_id = cur.read_u32()?;
        let ex_style = cur.read_u32()?;
        let style = cur.read_u32()?;
        let cdit = cur.read_u16()?;
        let x = cur.read_i16()? as i32;
        let y = cur.read_i16()? as i32;
        let cx = cur.read_i16()? as i32;
        let cy = cur.read_i16()? as i32;
        (style, ex_style, cdit, x, y, cx, cy)
    } else {
        let style = (w0 as u32) | ((w1 as u32) << 16);
        let ex_style = cur.read_u32()?;
        let cdit = cur.read_u16()?;
        let x = cur.read_i16()? as i32;
        let y = cur.read_i16()? as i32;
        let cx = cur.read_i16()? as i32;
        let cy = cur.read_i16()? as i32;
        (style, ex_style, cdit, x, y, cx, cy)
    };

    // Menu, window class, title
    let _menu = cur.read_sz_or_ord()?;
    let _wnd_class = cur.read_sz_or_ord()?;
    let title = cur.read_utf16_z()?;

    // DS_SETFONT (0x40) / DS_SHELLFONT (0x48 = 0x40 | 0x08)
    const DS_SETFONT: u32 = 0x0040;
    if (style & DS_SETFONT) != 0 {
        let _pointsize = cur.read_u16()?;
        if is_ex {
            let _weight = cur.read_u16()?;
            let _italic = cur.read_u8()?;
            let _charset = cur.read_u8()?;
        }
        let _typeface = cur.read_utf16_z()?;
    }

    let mut items = Vec::with_capacity((cdit as usize).min(256));
    for _ in 0..(cdit as usize).min(256) {
        cur.align4();
        let (item_style, item_ex, ix, iy, icx, icy, item_id) = if is_ex {
            let _help_id = cur.read_u32()?;
            let item_ex = cur.read_u32()?;
            let item_style = cur.read_u32()?;
            let ix = cur.read_i16()? as i32;
            let iy = cur.read_i16()? as i32;
            let icx = cur.read_i16()? as i32;
            let icy = cur.read_i16()? as i32;
            let item_id = cur.read_u32()? as i32;
            (item_style, item_ex, ix, iy, icx, icy, item_id)
        } else {
            let item_style = cur.read_u32()?;
            let item_ex = cur.read_u32()?;
            let ix = cur.read_i16()? as i32;
            let iy = cur.read_i16()? as i32;
            let icx = cur.read_i16()? as i32;
            let icy = cur.read_i16()? as i32;
            let raw_id = cur.read_u16()?;
            let item_id = if raw_id == 0xFFFF { -1 } else { raw_id as i32 };
            (item_style, item_ex, ix, iy, icx, icy, item_id)
        };

        let (cls_ord, cls_str) = cur.read_sz_or_ord()?;
        let class_name = if let Some(ord) = cls_ord {
            ordinal_to_control_class(ord)
        } else if !cls_str.is_empty() {
            cls_str
        } else {
            "Static".to_string()
        };

        let (txt_ord, txt_str) = cur.read_sz_or_ord()?;
        let text = if let Some(_ord) = txt_ord {
            // Resource ordinal (e.g. SS_BITMAP image ID) - keep display text empty
            String::new()
        } else {
            txt_str
        };

        let extra_count = cur.read_u16()? as usize;
        if extra_count > 0 && !cur.skip(extra_count) {
            break;
        }

        items.push(ParsedDialogItem {
            id: item_id,
            class_name,
            text,
            style: item_style,
            ex_style: item_ex,
            x: ix,
            y: iy,
            cx: icx,
            cy: icy,
        });
    }

    Some(ParsedDialogTemplate {
        is_ex,
        style,
        ex_style,
        x,
        y,
        cx,
        cy,
        title,
        items,
    })
}

fn parse_dialog_template_bytes(data: &[u8]) -> Option<ParsedDialogTemplate> {
    let mut cur = TemplateCursor::from_slice(data);
    parse_dialog_template_cursor(&mut cur)
}

unsafe fn parse_dialog_template_ptr(ptr: *const u8) -> Option<ParsedDialogTemplate> {
    if ptr.is_null() {
        return None;
    }
    let mut cur = unsafe { TemplateCursor::from_ptr(ptr, 65536) };
    parse_dialog_template_cursor(&mut cur)
}

fn read_le_u16(slice: &[u8], off: usize) -> Option<u16> {
    let b = slice.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_le_u32(slice: &[u8], off: usize) -> Option<u32> {
    let b = slice.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_rsrc_dir_string(image: &[u8], rsrc_rva: usize, str_off: usize) -> Option<String> {
    let abs = rsrc_rva.checked_add(str_off)?;
    let len = read_le_u16(image, abs)? as usize;
    let bytes = image.get(abs + 2..abs + 2 + len * 2)?;
    let mut units = Vec::with_capacity(len);
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes([b0, b1]));
    }
    Some(String::from_utf16_lossy(&units))
}

fn rsrc_dir_find_entry(
    image: &[u8],
    rsrc_rva: usize,
    dir_off: usize,
    want: &DialogTemplateId,
) -> Option<u32> {
    let dir_abs = rsrc_rva.checked_add(dir_off)?;
    let num_named = read_le_u16(image, dir_abs + 12)? as usize;
    let num_id = read_le_u16(image, dir_abs + 14)? as usize;
    let total = (num_named + num_id).min(4096);
    for i in 0..total {
        let e_abs = dir_abs + 16 + i * 8;
        let name_or_id = read_le_u32(image, e_abs)?;
        let data_or_sub = read_le_u32(image, e_abs + 4)?;
        let matched = match want {
            DialogTemplateId::Id(id) => {
                (name_or_id & 0x8000_0000) == 0 && (name_or_id & 0xFFFF) as u16 == *id
            }
            DialogTemplateId::Name(want_name) => {
                if (name_or_id & 0x8000_0000) != 0 {
                    read_rsrc_dir_string(image, rsrc_rva, (name_or_id & 0x7FFF_FFFF) as usize)
                        .is_some_and(|s| s.eq_ignore_ascii_case(want_name))
                } else if let Some(num) = want_name
                    .strip_prefix('#')
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    (name_or_id & 0xFFFF) as u16 == num
                } else {
                    false
                }
            }
        };
        if matched {
            return Some(data_or_sub);
        }
    }
    None
}

fn find_dialog_resource_in_image<'a>(
    image: &'a [u8],
    template: &DialogTemplateId,
) -> Option<&'a [u8]> {
    if image.len() < 0x40 || &image[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_le_u32(image, 0x3C)? as usize;
    if image.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let opt_off = pe_off + 24;
    let magic = read_le_u16(image, opt_off)?;
    let (num_dd_off, dd_off) = match magic {
        0x010B => (opt_off + 92, opt_off + 96),   // PE32
        0x020B => (opt_off + 108, opt_off + 112), // PE32+
        _ => return None,
    };
    let num_dd = read_le_u32(image, num_dd_off)?;
    if num_dd <= 2 {
        return None;
    }
    // DataDirectory[2] = IMAGE_DIRECTORY_ENTRY_RESOURCE
    let rsrc_rva = read_le_u32(image, dd_off + 16)? as usize;
    let rsrc_size = read_le_u32(image, dd_off + 20)? as usize;
    if rsrc_rva == 0 || rsrc_size < 16 || rsrc_rva.checked_add(rsrc_size)? > image.len() {
        return None;
    }

    // Level 1: RT_DIALOG (5)
    let type_entry = rsrc_dir_find_entry(image, rsrc_rva, 0, &DialogTemplateId::Id(5))?;
    if (type_entry & 0x8000_0000) == 0 {
        return None;
    }
    let name_dir_off = (type_entry & 0x7FFF_FFFF) as usize;

    // Level 2: Template ID or Name
    let name_entry = rsrc_dir_find_entry(image, rsrc_rva, name_dir_off, template)?;

    // Level 3: Language directory -> prefer en-US (0x0409), else primary English, else first leaf
    let data_entry_off = if (name_entry & 0x8000_0000) != 0 {
        let lang_dir_off = (name_entry & 0x7FFF_FFFF) as usize;
        let lang_abs = rsrc_rva.checked_add(lang_dir_off)?;
        let num_named = read_le_u16(image, lang_abs + 12)? as usize;
        let num_id = read_le_u16(image, lang_abs + 14)? as usize;
        let total = (num_named + num_id).min(256);
        let mut best: Option<(u8, u32)> = None;
        for i in 0..total {
            let e_abs = lang_abs + 16 + i * 8;
            let lang_id = read_le_u32(image, e_abs)?;
            let dto = read_le_u32(image, e_abs + 4)?;
            if (dto & 0x8000_0000) != 0 {
                continue;
            }
            let prio = if lang_id == 0x0409 {
                3
            } else if (lang_id & 0x03FF) == 0x0009 {
                2
            } else {
                1
            };
            if best.is_none_or(|(bp, _)| prio > bp) {
                best = Some((prio, dto));
            }
        }
        best?.1 as usize
    } else {
        name_entry as usize
    };

    let data_abs = rsrc_rva.checked_add(data_entry_off)?;
    let data_rva = read_le_u32(image, data_abs)? as usize;
    let data_size = read_le_u32(image, data_abs + 4)? as usize;
    image.get(data_rva..data_rva.checked_add(data_size)?)
}

fn find_dialog_resource_at_base(
    hinstance: *mut c_void,
    template: &DialogTemplateId,
) -> Option<Vec<u8>> {
    let base = if (hinstance as usize) >= 0x10000 {
        hinstance as usize
    } else {
        crate::runtime::MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize
    };
    if base < 0x10000 {
        return None;
    }
    unsafe {
        let hdr = core::slice::from_raw_parts(base as *const u8, 0x1000);
        if &hdr[0..2] != b"MZ" {
            return None;
        }
        let pe_off = read_le_u32(hdr, 0x3C)? as usize;
        if pe_off > 0x0F00 || hdr.get(pe_off..pe_off + 4)? != b"PE\0\0" {
            return None;
        }
        let opt_off = pe_off + 24;
        let magic = read_le_u16(hdr, opt_off)?;
        if magic != 0x010B && magic != 0x020B {
            return None;
        }
        let size_of_image = read_le_u32(hdr, opt_off + 56)? as usize;
        if !(0x1000..=512 * 1024 * 1024).contains(&size_of_image) {
            return None;
        }
        let image = core::slice::from_raw_parts(base as *const u8, size_of_image);
        find_dialog_resource_in_image(image, template).map(|s| s.to_vec())
    }
}

fn template_id_from_wide(lp_template: *const u16) -> DialogTemplateId {
    let raw = lp_template as usize;
    if raw < 0x10000 {
        DialogTemplateId::Id(raw as u16)
    } else {
        DialogTemplateId::Name(unsafe { read_wide_cstr(lp_template, 256) })
    }
}

fn template_id_from_ansi(lp_template: *const u8) -> DialogTemplateId {
    let raw = lp_template as usize;
    if raw < 0x10000 {
        DialogTemplateId::Id(raw as u16)
    } else {
        DialogTemplateId::Name(unsafe { read_ansi_cstr(lp_template, 256) })
    }
}

#[allow(clippy::too_many_arguments)]
fn create_dialog_window_raw(
    title: &str,
    style: u32,
    ex_style: u32,
    px_w: u32,
    px_h: u32,
    items: &[ParsedDialogItem],
    dlg_proc: usize,
    coords_are_pixels: bool,
) -> *mut c_void {
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_DISABLED: u32 = 0x0800_0000;
    const WS_CAPTION: u32 = 0x00C0_0000;
    let w = px_w.clamp(120, 1600);
    let h = px_h.clamp(60, 1200);
    let show_now = (style & WS_VISIBLE) != 0;
    let decorated = (style & WS_CAPTION) == WS_CAPTION;

    let (hwnd_id, is_wl, child_count) = with_user32(|st| {
        let id = st.next_hwnd;
        st.next_hwnd += 1;
        let wayland = if show_now {
            WaylandWindow::create_with_decorations(title, w, h, decorated)
        } else {
            WaylandWindow::create_headless(w, h)
        };
        let is_wl = wayland.is_wayland();
        let shm_fb = ShmFb::create(id, w, h);

        let mut children = Vec::with_capacity(items.len());
        for item in items {
            let cid = st.next_hwnd;
            st.next_hwnd += 1;
            let (cx, cy, cw, ch) = if coords_are_pixels {
                (item.x, item.y, item.cx, item.cy)
            } else {
                (
                    dlu_to_px_x(item.x),
                    dlu_to_px_y(item.y),
                    dlu_to_px_x(item.cx),
                    dlu_to_px_y(item.cy),
                )
            };
            let text_len = item.text.chars().count();
            children.push(ChildControl {
                id: cid,
                ctrl_id: item.id,
                class_name: item.class_name.clone(),
                text: item.text.clone(),
                style: item.style,
                ex_style: item.ex_style,
                x: cx.max(0),
                y: cy.max(0),
                w: cw.max(12),
                h: ch.max(12),
                visible: (item.style & WS_VISIBLE) != 0,
                enabled: (item.style & WS_DISABLED) == 0,
                checked: 0,
                pressed: false,
                sel_start: text_len,
                sel_end: text_len,
                scroll_bottom: false,
                progress_pos: 0,
                progress_max: 100,
            });
            st.child_to_parent.insert(cid, id);
            st.wnd_longs.insert((cid, -16), item.style as isize);
            st.wnd_longs.insert((cid, -20), item.ex_style as isize);
            st.wnd_longs.insert((cid, -12), item.id as isize);
        }
        let child_count = children.len();

        let mut entry = WindowEntry {
            wnd_proc: 0,
            owner_tid: current_tid(),
            class_name: "#32770".to_string(),
            title: title.to_string(),
            wayland,
            dc: GdiDcState::default(),
            children,
            needs_paint: true,
            update_dirty: true,
            is_message_only: false,
            is_dialog: true,
            dlg_proc,
            dlg_ended: false,
            dlg_result: 0,
            parent_id: 0,
            rel_x: 0,
            rel_y: 0,
            screen_x: 0,
            screen_y: 0,
            popup_parent_hwnd: 0,
            shm_fb,
            last_fb_seq: 0,
            composite_dirty: false,
            present_w: 0,
            present_h: 0,
        };
        render_child_controls(&mut entry);
        st.windows.insert(id, entry);
        publish_hwnd_meta(id, id, 0, 0, w, h);
        st.wnd_longs.insert((id, -16), style as isize);
        st.wnd_longs.insert((id, -20), ex_style as isize);
        if show_now {
            st.active_hwnd = id;
            st.focus_hwnd = id;
        }
        (id, is_wl, child_count)
    });

    eprintln!(
        "[glassbone-dlg] Created dialog '{}' ({w}x{h}, items={child_count}, dlg_proc=0x{dlg_proc:x}, visible={show_now}, wayland={is_wl}) -> HWND=0x{hwnd_id:x}",
        title
    );
    hwnd_id as *mut c_void
}

fn create_dialog_from_template(
    tpl: &ParsedDialogTemplate,
    dlg_proc: usize,
    init_param: isize,
) -> *mut c_void {
    let px_w = dlu_to_px_x(tpl.cx).max(160) as u32;
    let px_h = dlu_to_px_y(tpl.cy).max(80) as u32;
    let hwnd = create_dialog_window_raw(
        &tpl.title,
        tpl.style,
        tpl.ex_style,
        px_w,
        px_h,
        &tpl.items,
        dlg_proc,
        false,
    );
    if hwnd.is_null() {
        return ptr::null_mut();
    }
    let id = hwnd as usize;
    let first_ctrl = with_user32(|st| {
        st.windows
            .get(&id)
            .and_then(|w| {
                w.children
                    .iter()
                    .find(|c| c.visible && c.enabled)
                    .or_else(|| w.children.first())
                    .map(|c| c.id)
            })
            .unwrap_or(0)
    });

    if dlg_proc != 0 {
        let init_ret = call_wnd_proc(dlg_proc, hwnd, WM_INITDIALOG, first_ctrl, init_param);
        if init_ret != 0 && first_ctrl != 0 {
            with_user32(|st| {
                st.focus_hwnd = first_ctrl;
            });
        }
    }

    // Re-render after WM_INITDIALOG (which typically sets initial control text / checkbox state)
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&id) {
            render_child_controls(win);
        }
    });
    hwnd
}

fn dispatch_dialog_message(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    let id = hwnd as usize;
    let (wnd_proc, dlg_proc) = with_user32(|st| {
        st.windows
            .get(&id)
            .map(|w| (w.wnd_proc, w.dlg_proc))
            .unwrap_or((0, 0))
    });
    if wnd_proc != 0 {
        return call_wnd_proc(wnd_proc, hwnd, msg, wp, lp);
    }

    if dlg_proc != 0 {
        let handled = call_wnd_proc(dlg_proc, hwnd, msg, wp, lp);
        if msg == WM_INITDIALOG {
            return handled;
        }
        if handled != 0 {
            return with_user32(|st| st.wnd_longs.get(&(id, 0)).copied().unwrap_or(handled));
        }
    }

    default_dialog_proc(hwnd, msg, wp, lp)
}

fn default_dialog_proc(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    let id = hwnd as usize;
    match msg {
        WM_PAINT => {
            with_user32(|st| {
                if let Some(win) = st.windows.get_mut(&id) {
                    win.needs_paint = false;
                    win.update_dirty = false;
                    render_child_controls(win);
                }
            });
            0
        }
        WM_ERASEBKGND => 1,
        WM_NCHITTEST => 1,
        WM_MOUSEACTIVATE => 1,
        WM_LBUTTONDOWN => {
            let lx = (lp & 0xFFFF) as i16 as i32;
            let ly = ((lp >> 16) & 0xFFFF) as i16 as i32;
            with_user32(|st| {
                if let Some(win) = st.windows.get_mut(&id) {
                    let mut changed = false;
                    for c in &mut win.children {
                        let is_btn = c.class_name.eq_ignore_ascii_case("button");
                        let hit = c.visible
                            && c.enabled
                            && is_btn
                            && lx >= c.x
                            && lx < c.x + c.w
                            && ly >= c.y
                            && ly < c.y + c.h;
                        if c.pressed != hit {
                            c.pressed = hit;
                            changed = true;
                        }
                    }
                    if changed {
                        render_child_controls(win);
                    }
                }
            });
            0
        }
        WM_LBUTTONUP => {
            let lx = (lp & 0xFFFF) as i16 as i32;
            let ly = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let clicked: Option<(i32, usize)> = with_user32(|st| {
                let win = st.windows.get_mut(&id)?;
                let mut found = None;
                let mut changed = false;
                for c in &mut win.children {
                    if c.pressed {
                        c.pressed = false;
                        changed = true;
                    }
                    let is_btn = c.class_name.eq_ignore_ascii_case("button");
                    if c.visible
                        && c.enabled
                        && is_btn
                        && lx >= c.x
                        && lx < c.x + c.w
                        && ly >= c.y
                        && ly < c.y + c.h
                    {
                        let btn_type = c.style & 0x0F;
                        if matches!(btn_type, 0x03 | 0x06) {
                            c.checked = u32::from(c.checked == 0);
                            changed = true;
                        }
                        found = Some((c.ctrl_id, c.id));
                    }
                }
                if changed {
                    render_child_controls(win);
                }
                found
            });
            if let Some((ctrl_id, ctrl_hwnd)) = clicked {
                let has_dlg_proc =
                    with_user32(|st| st.windows.get(&id).is_some_and(|w| w.dlg_proc != 0));
                if has_dlg_proc {
                    let cmd_wp = (ctrl_id as u16) as usize; // HIWORD=BN_CLICKED(0), LOWORD=ctrl_id
                    dispatch_dialog_message(hwnd, WM_COMMAND, cmd_wp, ctrl_hwnd as isize);
                } else {
                    // Built-in modal dialog (e.g. MessageBox): clicking any button ends the dialog
                    u32_end_dialog(hwnd, ctrl_id as isize);
                }
            }
            0
        }
        WM_CLOSE => {
            let has_dlg_proc =
                with_user32(|st| st.windows.get(&id).is_some_and(|w| w.dlg_proc != 0));
            if has_dlg_proc {
                dispatch_dialog_message(hwnd, WM_COMMAND, 2, 0); // IDCANCEL
            }
            let still_open = with_user32(|st| st.windows.get(&id).is_some_and(|w| !w.dlg_ended));
            if still_open {
                u32_end_dialog(hwnd, 2); // IDCANCEL
            }
            0
        }
        WM_SYSCOMMAND if (wp & 0xFFF0) == 0xF060 => {
            u32_post_message_w(hwnd, WM_CLOSE, 0, 0);
            0
        }
        _ => 0,
    }
}

fn run_modal_dialog_loop(hwnd: *mut c_void) -> isize {
    let id = hwnd as usize;
    let already_ended = with_user32(|st| {
        st.windows
            .get(&id)
            .map(|w| (w.dlg_ended, w.dlg_result))
            .unwrap_or((true, 0))
    });
    if already_ended.0 {
        u32_destroy_window(hwnd);
        return already_ended.1;
    }

    u32_show_window(hwnd, 5); // SW_SHOW

    let mut msg = WinMsg {
        hwnd: ptr::null_mut(),
        message: 0,
        _pad0: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
        _pad1: 0,
    };

    loop {
        let ended = with_user32(|st| match st.windows.get(&id) {
            Some(w) if w.dlg_ended => Some(w.dlg_result),
            None => Some(0),
            _ => None,
        });
        if let Some(res) = ended {
            if with_user32(|st| st.windows.contains_key(&id)) {
                u32_destroy_window(hwnd);
            }
            return res;
        }

        let got = unsafe { u32_peek_message_w(&mut msg, ptr::null_mut(), 0, 0, 1) };
        if got != 0 {
            if msg.message == WM_QUIT {
                with_user32(|st| {
                    st.quit_posted = true;
                    st.quit_code = msg.wparam;
                });
                u32_destroy_window(hwnd);
                return 0;
            }
            if unsafe { u32_is_dialog_message_w(hwnd, &msg) } == 0 {
                u32_translate_message(&msg);
                unsafe { u32_dispatch_message_w(&msg) };
            }
        } else {
            let quit = with_user32(|st| st.quit_posted);
            if quit {
                u32_destroy_window(hwnd);
                return 0;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

unsafe extern "win64" fn u32_create_dialog_param_w(
    hinstance: *mut c_void,
    lp_template: *const u16,
    _hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let tid = template_id_from_wide(lp_template);
    let Some(bytes) = find_dialog_resource_at_base(hinstance, &tid) else {
        eprintln!(
            "[glassbone-dlg] CreateDialogParamW(hInst=0x{:x}, tpl={tid:?}) -> resource not found",
            hinstance as usize
        );
        return ptr::null_mut();
    };
    let Some(tpl) = parse_dialog_template_bytes(&bytes) else {
        eprintln!(
            "[glassbone-dlg] CreateDialogParamW(tpl={tid:?}) -> failed to parse {} bytes",
            bytes.len()
        );
        return ptr::null_mut();
    };
    create_dialog_from_template(&tpl, lp_dialog_func, dw_init_param)
}

unsafe extern "win64" fn u32_create_dialog_param_a(
    hinstance: *mut c_void,
    lp_template: *const u8,
    _hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let tid = template_id_from_ansi(lp_template);
    let Some(bytes) = find_dialog_resource_at_base(hinstance, &tid) else {
        eprintln!(
            "[glassbone-dlg] CreateDialogParamA(hInst=0x{:x}, tpl={tid:?}) -> resource not found",
            hinstance as usize
        );
        return ptr::null_mut();
    };
    let Some(tpl) = parse_dialog_template_bytes(&bytes) else {
        return ptr::null_mut();
    };
    create_dialog_from_template(&tpl, lp_dialog_func, dw_init_param)
}

unsafe extern "win64" fn u32_create_dialog_indirect_param_w(
    _hinstance: *mut c_void,
    lp_template: *const u8,
    _hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let Some(tpl) = (unsafe { parse_dialog_template_ptr(lp_template) }) else {
        return ptr::null_mut();
    };
    create_dialog_from_template(&tpl, lp_dialog_func, dw_init_param)
}

unsafe extern "win64" fn u32_dialog_box_param_w(
    hinstance: *mut c_void,
    lp_template: *const u16,
    hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> isize {
    let _g = SudGuard::enter();
    let hwnd = unsafe {
        u32_create_dialog_param_w(
            hinstance,
            lp_template,
            hwnd_parent,
            lp_dialog_func,
            dw_init_param,
        )
    };
    if hwnd.is_null() {
        return -1;
    }
    run_modal_dialog_loop(hwnd)
}

unsafe extern "win64" fn u32_dialog_box_param_a(
    hinstance: *mut c_void,
    lp_template: *const u8,
    hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> isize {
    let _g = SudGuard::enter();
    let hwnd = unsafe {
        u32_create_dialog_param_a(
            hinstance,
            lp_template,
            hwnd_parent,
            lp_dialog_func,
            dw_init_param,
        )
    };
    if hwnd.is_null() {
        return -1;
    }
    run_modal_dialog_loop(hwnd)
}

unsafe extern "win64" fn u32_dialog_box_indirect_param_w(
    hinstance: *mut c_void,
    lp_template: *const u8,
    hwnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> isize {
    let _g = SudGuard::enter();
    let hwnd = unsafe {
        u32_create_dialog_indirect_param_w(
            hinstance,
            lp_template,
            hwnd_parent,
            lp_dialog_func,
            dw_init_param,
        )
    };
    if hwnd.is_null() {
        return -1;
    }
    run_modal_dialog_loop(hwnd)
}

extern "win64" fn u32_end_dialog(hwnd: *mut c_void, result: isize) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        if let Some(win) = st.windows.get_mut(&id) {
            win.dlg_ended = true;
            win.dlg_result = result;
            1
        } else {
            0
        }
    })
}

extern "win64" fn u32_get_dlg_item(hdlg: *mut c_void, ctrl_id: i32) -> *mut c_void {
    let _g = SudGuard::enter();
    let id = hdlg as usize;
    with_user32(|st| {
        if let Some(win) = st.windows.get(&id)
            && let Some(c) = win.children.iter().find(|c| c.ctrl_id == ctrl_id)
        {
            return c.id as *mut c_void;
        }
        // Fallback: check full WindowEntry children registered with GWLP_ID (-12)
        for (&cid, cw) in &st.windows {
            if cw.parent_id == id
                && st.wnd_longs.get(&(cid, -12)).copied().unwrap_or(0) as i32 == ctrl_id
            {
                return cid as *mut c_void;
            }
        }
        ptr::null_mut()
    })
}

extern "win64" fn u32_get_dlg_ctrl_id(hwnd: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let id = hwnd as usize;
    with_user32(|st| {
        if let Some(&pid) = st.child_to_parent.get(&id)
            && let Some(pwin) = st.windows.get(&pid)
            && let Some(c) = pwin.children.iter().find(|c| c.id == id)
        {
            return c.ctrl_id;
        }
        st.wnd_longs.get(&(id, -12)).copied().unwrap_or(0) as i32
    })
}

unsafe extern "win64" fn u32_set_dlg_item_text_w(
    hdlg: *mut c_void,
    ctrl_id: i32,
    text: *const u16,
) -> i32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        return 0;
    }
    unsafe { u32_set_window_text_w(ctrl, text) }
}

unsafe extern "win64" fn u32_set_dlg_item_text_a(
    hdlg: *mut c_void,
    ctrl_id: i32,
    text: *const u8,
) -> i32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        return 0;
    }
    unsafe { u32_set_window_text_a(ctrl, text) }
}

unsafe extern "win64" fn u32_get_dlg_item_text_w(
    hdlg: *mut c_void,
    ctrl_id: i32,
    buf: *mut u16,
    cap: i32,
) -> u32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        if !buf.is_null() && cap > 0 {
            unsafe { *buf = 0 };
        }
        return 0;
    }
    unsafe { u32_get_window_text_w(ctrl, buf, cap).max(0) as u32 }
}

unsafe extern "win64" fn u32_get_dlg_item_text_a(
    hdlg: *mut c_void,
    ctrl_id: i32,
    buf: *mut u8,
    cap: i32,
) -> u32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        if !buf.is_null() && cap > 0 {
            unsafe { *buf = 0 };
        }
        return 0;
    }
    unsafe { u32_get_window_text_a(ctrl, buf, cap).max(0) as u32 }
}

extern "win64" fn u32_set_dlg_item_int(
    hdlg: *mut c_void,
    ctrl_id: i32,
    val: u32,
    signed: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        return 0;
    }
    let s = if signed != 0 {
        format!("{}", val as i32)
    } else {
        format!("{val}")
    };
    set_hwnd_text(ctrl as usize, s)
}

unsafe extern "win64" fn u32_get_dlg_item_int(
    hdlg: *mut c_void,
    ctrl_id: i32,
    translated: *mut i32,
    signed: i32,
) -> u32 {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        if !translated.is_null() {
            unsafe { *translated = 0 };
        }
        return 0;
    }
    let txt = with_user32(|st| get_hwnd_text_in_state(st, ctrl as usize));
    let trimmed = txt.trim();
    let parsed = if signed != 0 {
        trimmed.parse::<i32>().ok().map(|v| v as u32)
    } else {
        trimmed.parse::<u32>().ok()
    };
    if let Some(v) = parsed {
        if !translated.is_null() {
            unsafe { *translated = 1 };
        }
        v
    } else {
        if !translated.is_null() {
            unsafe { *translated = 0 };
        }
        0
    }
}

unsafe extern "win64" fn u32_send_dlg_item_message_w(
    hdlg: *mut c_void,
    ctrl_id: i32,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        return 0;
    }
    send_message_impl(ctrl, msg, wp, lp, false)
}

unsafe extern "win64" fn u32_send_dlg_item_message_a(
    hdlg: *mut c_void,
    ctrl_id: i32,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    let _g = SudGuard::enter();
    let ctrl = u32_get_dlg_item(hdlg, ctrl_id);
    if ctrl.is_null() {
        return 0;
    }
    send_message_impl(ctrl, msg, wp, lp, true)
}

extern "win64" fn u32_check_dlg_button(hdlg: *mut c_void, ctrl_id: i32, check: u32) -> i32 {
    let _g = SudGuard::enter();
    let id = hdlg as usize;
    with_user32(|st| {
        let Some(win) = st.windows.get_mut(&id) else {
            return 0;
        };
        let Some(c) = win.children.iter_mut().find(|c| c.ctrl_id == ctrl_id) else {
            return 0;
        };
        c.checked = check;
        win.needs_paint = true;
        render_child_controls(win);
        1
    })
}

extern "win64" fn u32_is_dlg_button_checked(hdlg: *mut c_void, ctrl_id: i32) -> u32 {
    let _g = SudGuard::enter();
    let id = hdlg as usize;
    with_user32(|st| {
        st.windows
            .get(&id)
            .and_then(|w| w.children.iter().find(|c| c.ctrl_id == ctrl_id))
            .map(|c| c.checked)
            .unwrap_or(0)
    })
}

extern "win64" fn u32_check_radio_button(
    hdlg: *mut c_void,
    first_id: i32,
    last_id: i32,
    check_id: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let id = hdlg as usize;
    with_user32(|st| {
        let Some(win) = st.windows.get_mut(&id) else {
            return 0;
        };
        for c in &mut win.children {
            if c.ctrl_id >= first_id && c.ctrl_id <= last_id {
                c.checked = u32::from(c.ctrl_id == check_id);
            }
        }
        win.needs_paint = true;
        render_child_controls(win);
        1
    })
}

unsafe extern "win64" fn u32_is_dialog_message_w(hdlg: *mut c_void, msg: *const WinMsg) -> i32 {
    let _g = SudGuard::enter();
    if hdlg.is_null() || msg.is_null() {
        return 0;
    }
    let dlg_id = hdlg as usize;
    let m = unsafe { *msg };
    let belongs = with_user32(|st| {
        if !st.windows.contains_key(&dlg_id) {
            return false;
        }
        let target = m.hwnd as usize;
        target == dlg_id || st.child_to_parent.get(&target).copied() == Some(dlg_id)
    });
    if !belongs {
        return 0;
    }

    if m.message == WM_KEYDOWN {
        match m.wparam {
            0x0D => {
                // VK_RETURN -> trigger IDOK (1)
                let ok_hwnd = u32_get_dlg_item(hdlg, 1);
                dispatch_dialog_message(hdlg, WM_COMMAND, 1, ok_hwnd as isize);
                return 1;
            }
            0x1B => {
                // VK_ESCAPE -> trigger IDCANCEL (2)
                let cancel_hwnd = u32_get_dlg_item(hdlg, 2);
                dispatch_dialog_message(hdlg, WM_COMMAND, 2, cancel_hwnd as isize);
                return 1;
            }
            _ => {}
        }
    }

    if matches!(
        m.message,
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_CLOSE | WM_PAINT | WM_COMMAND | WM_SYSCOMMAND
    ) {
        u32_translate_message(msg);
        unsafe { u32_dispatch_message_w(msg) };
        return 1;
    }
    0
}

extern "win64" fn u32_def_dlg_proc_w(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    let _g = SudGuard::enter();
    default_dialog_proc(hwnd, msg, wp, lp)
}

unsafe extern "win64" fn u32_map_dialog_rect(_hdlg: *mut c_void, rect: *mut WinRect) -> i32 {
    if rect.is_null() {
        return 0;
    }
    unsafe {
        (*rect).left = dlu_to_px_x((*rect).left);
        (*rect).right = dlu_to_px_x((*rect).right);
        (*rect).top = dlu_to_px_y((*rect).top);
        (*rect).bottom = dlu_to_px_y((*rect).bottom);
    }
    1
}

extern "win64" fn u32_get_dialog_base_units() -> i32 {
    (14 << 16) | 7
}

extern "win64" fn u32_get_next_dlg_tab_item(
    hdlg: *mut c_void,
    hctl: *mut c_void,
    previous: i32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    const WS_TABSTOP: u32 = 0x0001_0000;
    let id = hdlg as usize;
    let cur_id = hctl as usize;
    with_user32(|st| {
        let Some(win) = st.windows.get(&id) else {
            return ptr::null_mut();
        };
        let stops: Vec<usize> = win
            .children
            .iter()
            .filter(|c| c.visible && c.enabled && (c.style & WS_TABSTOP) != 0)
            .map(|c| c.id)
            .collect();
        if stops.is_empty() {
            return ptr::null_mut();
        }
        if let Some(pos) = stops.iter().position(|&x| x == cur_id) {
            let next = if previous != 0 {
                (pos + stops.len() - 1) % stops.len()
            } else {
                (pos + 1) % stops.len()
            };
            stops[next] as *mut c_void
        } else {
            stops[0] as *mut c_void
        }
    })
}

/* ---------------- Win32 Raw Input API ---------------- */

fn raw_input_payload_len(payload: &RawInputPayload) -> u32 {
    match payload {
        RawInputPayload::Mouse { .. } => 24,
        RawInputPayload::Keyboard { .. } => 16,
    }
}

fn raw_input_dw_type(payload: &RawInputPayload) -> u32 {
    match payload {
        RawInputPayload::Mouse { .. } => RIM_TYPEMOUSE,
        RawInputPayload::Keyboard { .. } => RIM_TYPEKEYBOARD,
    }
}

unsafe fn write_raw_input_packet(
    pkt: &RawInputPacket,
    ui_command: u32,
    p_data: *mut u8,
    cb_size_header: u32,
) -> u32 {
    let payload_len = raw_input_payload_len(&pkt.payload);
    let total_size = cb_size_header + payload_len;
    let dw_type = raw_input_dw_type(&pkt.payload);
    unsafe {
        if cb_size_header == 24 {
            // x64 RAWINPUTHEADER (24 bytes): dwType(4), dwSize(4), hDevice(8), wParam(8)
            ptr::copy_nonoverlapping(dw_type.to_le_bytes().as_ptr(), p_data, 4);
            ptr::copy_nonoverlapping(total_size.to_le_bytes().as_ptr(), p_data.add(4), 4);
            ptr::copy_nonoverlapping(
                (pkt.h_device as u64).to_le_bytes().as_ptr(),
                p_data.add(8),
                8,
            );
            ptr::copy_nonoverlapping(
                (pkt.wparam as u64).to_le_bytes().as_ptr(),
                p_data.add(16),
                8,
            );
        } else {
            // x86 WoW64 RAWINPUTHEADER (16 bytes): dwType(4), dwSize(4), hDevice(4), wParam(4)
            ptr::copy_nonoverlapping(dw_type.to_le_bytes().as_ptr(), p_data, 4);
            ptr::copy_nonoverlapping(total_size.to_le_bytes().as_ptr(), p_data.add(4), 4);
            ptr::copy_nonoverlapping(
                (pkt.h_device as u32).to_le_bytes().as_ptr(),
                p_data.add(8),
                4,
            );
            ptr::copy_nonoverlapping(
                (pkt.wparam as u32).to_le_bytes().as_ptr(),
                p_data.add(12),
                4,
            );
        }
        if ui_command == RID_HEADER {
            return cb_size_header;
        }
        let body = p_data.add(cb_size_header as usize);
        match pkt.payload {
            RawInputPayload::Mouse {
                us_flags,
                us_button_flags,
                us_button_data,
                ul_raw_buttons,
                l_last_x,
                l_last_y,
                ul_extra_information,
            } => {
                // RAWMOUSE (24 bytes):
                // +0 usFlags(2), +2 pad(2), +4 usButtonFlags(2), +6 usButtonData(2),
                // +8 ulRawButtons(4), +12 lLastX(4), +16 lLastY(4), +20 ulExtraInformation(4)
                ptr::copy_nonoverlapping(us_flags.to_le_bytes().as_ptr(), body, 2);
                ptr::copy_nonoverlapping(0u16.to_le_bytes().as_ptr(), body.add(2), 2);
                ptr::copy_nonoverlapping(us_button_flags.to_le_bytes().as_ptr(), body.add(4), 2);
                ptr::copy_nonoverlapping(us_button_data.to_le_bytes().as_ptr(), body.add(6), 2);
                ptr::copy_nonoverlapping(ul_raw_buttons.to_le_bytes().as_ptr(), body.add(8), 4);
                ptr::copy_nonoverlapping(l_last_x.to_le_bytes().as_ptr(), body.add(12), 4);
                ptr::copy_nonoverlapping(l_last_y.to_le_bytes().as_ptr(), body.add(16), 4);
                ptr::copy_nonoverlapping(
                    ul_extra_information.to_le_bytes().as_ptr(),
                    body.add(20),
                    4,
                );
            }
            RawInputPayload::Keyboard {
                make_code,
                flags,
                reserved,
                vkey,
                message,
                extra_information,
            } => {
                // RAWKEYBOARD (16 bytes):
                // +0 MakeCode(2), +2 Flags(2), +4 Reserved(2), +6 VKey(2),
                // +8 Message(4), +12 ExtraInformation(4)
                ptr::copy_nonoverlapping(make_code.to_le_bytes().as_ptr(), body, 2);
                ptr::copy_nonoverlapping(flags.to_le_bytes().as_ptr(), body.add(2), 2);
                ptr::copy_nonoverlapping(reserved.to_le_bytes().as_ptr(), body.add(4), 2);
                ptr::copy_nonoverlapping(vkey.to_le_bytes().as_ptr(), body.add(6), 2);
                ptr::copy_nonoverlapping(message.to_le_bytes().as_ptr(), body.add(8), 4);
                ptr::copy_nonoverlapping(extra_information.to_le_bytes().as_ptr(), body.add(12), 4);
            }
        }
    }
    total_size
}

unsafe extern "win64" fn u32_register_raw_input_devices(
    p_raw_input_devices: *const u8,
    ui_num_devices: u32,
    cb_size: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if p_raw_input_devices.is_null() || ui_num_devices == 0 || (cb_size != 16 && cb_size != 12) {
        return 0;
    }
    let mut parsed = Vec::with_capacity(ui_num_devices as usize);
    for i in 0..ui_num_devices as usize {
        let base = unsafe { p_raw_input_devices.add(i * cb_size as usize) };
        let usage_page = unsafe { u16::from_le_bytes([*base, *base.add(1)]) };
        let usage = unsafe { u16::from_le_bytes([*base.add(2), *base.add(3)]) };
        let flags =
            unsafe { u32::from_le_bytes([*base.add(4), *base.add(5), *base.add(6), *base.add(7)]) };
        let hwnd_target = if cb_size == 16 {
            let mut b = [0u8; 8];
            unsafe { ptr::copy_nonoverlapping(base.add(8), b.as_mut_ptr(), 8) };
            u64::from_le_bytes(b) as usize
        } else {
            let mut b = [0u8; 4];
            unsafe { ptr::copy_nonoverlapping(base.add(8), b.as_mut_ptr(), 4) };
            u32::from_le_bytes(b) as usize
        };
        parsed.push(RawInputRegistration {
            usage_page,
            usage,
            flags,
            hwnd_target,
        });
    }
    with_user32(|st| {
        for reg in parsed {
            let key = (reg.usage_page, reg.usage);
            if (reg.flags & RIDEV_REMOVE) != 0 {
                st.raw_input_devices.remove(&key);
            } else {
                st.raw_input_devices.insert(key, reg);
            }
        }
    });
    1
}

unsafe extern "win64" fn u32_get_registered_raw_input_devices(
    p_raw_input_devices: *mut u8,
    pui_num_devices: *mut u32,
    cb_size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if pui_num_devices.is_null() || (cb_size != 16 && cb_size != 12) {
        return u32::MAX;
    }
    let regs: Vec<RawInputRegistration> =
        with_user32(|st| st.raw_input_devices.values().copied().collect());
    let count = regs.len() as u32;
    if p_raw_input_devices.is_null() {
        unsafe { *pui_num_devices = count };
        return 0;
    }
    let cap = unsafe { *pui_num_devices };
    if cap < count {
        unsafe { *pui_num_devices = count };
        return u32::MAX;
    }
    for (i, reg) in regs.iter().enumerate() {
        let base = unsafe { p_raw_input_devices.add(i * cb_size as usize) };
        unsafe {
            ptr::copy_nonoverlapping(reg.usage_page.to_le_bytes().as_ptr(), base, 2);
            ptr::copy_nonoverlapping(reg.usage.to_le_bytes().as_ptr(), base.add(2), 2);
            ptr::copy_nonoverlapping(reg.flags.to_le_bytes().as_ptr(), base.add(4), 4);
            if cb_size == 16 {
                ptr::copy_nonoverlapping(
                    (reg.hwnd_target as u64).to_le_bytes().as_ptr(),
                    base.add(8),
                    8,
                );
            } else {
                ptr::copy_nonoverlapping(
                    (reg.hwnd_target as u32).to_le_bytes().as_ptr(),
                    base.add(8),
                    4,
                );
            }
        }
    }
    unsafe { *pui_num_devices = count };
    count
}

unsafe extern "win64" fn u32_get_raw_input_device_list(
    p_raw_input_device_list: *mut u8,
    pui_num_devices: *mut u32,
    cb_size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if pui_num_devices.is_null() || (cb_size != 16 && cb_size != 8) {
        return u32::MAX;
    }
    const DEVICES: [(usize, u32); 2] = [
        (RAW_MOUSE_HANDLE, RIM_TYPEMOUSE),
        (RAW_KBD_HANDLE, RIM_TYPEKEYBOARD),
    ];
    let count = DEVICES.len() as u32;
    if p_raw_input_device_list.is_null() {
        unsafe { *pui_num_devices = count };
        return 0;
    }
    let cap = unsafe { *pui_num_devices };
    if cap < count {
        unsafe { *pui_num_devices = count };
        return u32::MAX;
    }
    for (i, &(h_dev, dw_type)) in DEVICES.iter().enumerate() {
        let base = unsafe { p_raw_input_device_list.add(i * cb_size as usize) };
        unsafe {
            if cb_size == 16 {
                ptr::copy_nonoverlapping((h_dev as u64).to_le_bytes().as_ptr(), base, 8);
                ptr::copy_nonoverlapping(dw_type.to_le_bytes().as_ptr(), base.add(8), 4);
                ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), base.add(12), 4);
            } else {
                ptr::copy_nonoverlapping((h_dev as u32).to_le_bytes().as_ptr(), base, 4);
                ptr::copy_nonoverlapping(dw_type.to_le_bytes().as_ptr(), base.add(4), 4);
            }
        }
    }
    unsafe { *pui_num_devices = count };
    count
}

unsafe fn raw_input_device_info_common(
    h_device: *mut c_void,
    ui_command: u32,
    p_data: *mut u8,
    pcb_size: *mut u32,
    wide: bool,
) -> u32 {
    if pcb_size.is_null() {
        return u32::MAX;
    }
    let h = h_device as usize;
    let is_mouse = match h {
        RAW_MOUSE_HANDLE => true,
        RAW_KBD_HANDLE => false,
        _ => return u32::MAX,
    };
    match ui_command {
        RIDI_PREPARSEDDATA => {
            unsafe { *pcb_size = 0 };
            0
        }
        RIDI_DEVICENAME => {
            let name = if is_mouse {
                RAW_MOUSE_DEVICENAME
            } else {
                RAW_KBD_DEVICENAME
            };
            let needed_chars = (name.len() + 1) as u32;
            if p_data.is_null() {
                unsafe { *pcb_size = needed_chars };
                return 0;
            }
            let cap = unsafe { *pcb_size };
            if cap < needed_chars {
                unsafe { *pcb_size = needed_chars };
                return u32::MAX;
            }
            unsafe {
                if wide {
                    let out = p_data as *mut u16;
                    for (i, ch) in name.encode_utf16().enumerate() {
                        *out.add(i) = ch;
                    }
                    *out.add(name.len()) = 0;
                } else {
                    ptr::copy_nonoverlapping(name.as_ptr(), p_data, name.len());
                    *p_data.add(name.len()) = 0;
                }
                *pcb_size = needed_chars;
            }
            needed_chars
        }
        RIDI_DEVICEINFO => {
            const INFO_SIZE: u32 = 32;
            if p_data.is_null() {
                unsafe { *pcb_size = INFO_SIZE };
                return 0;
            }
            let cap = unsafe { *pcb_size };
            if cap < INFO_SIZE {
                unsafe { *pcb_size = INFO_SIZE };
                return u32::MAX;
            }
            unsafe {
                ptr::write_bytes(p_data, 0, INFO_SIZE as usize);
                ptr::copy_nonoverlapping(INFO_SIZE.to_le_bytes().as_ptr(), p_data, 4);
                if is_mouse {
                    // RID_DEVICE_INFO_MOUSE: dwId=1, dwNumberOfButtons=5, dwSampleRate=1000, fHasHorizontalWheel=1
                    ptr::copy_nonoverlapping(
                        RIM_TYPEMOUSE.to_le_bytes().as_ptr(),
                        p_data.add(4),
                        4,
                    );
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p_data.add(8), 4);
                    ptr::copy_nonoverlapping(5u32.to_le_bytes().as_ptr(), p_data.add(12), 4);
                    ptr::copy_nonoverlapping(1000u32.to_le_bytes().as_ptr(), p_data.add(16), 4);
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p_data.add(20), 4);
                } else {
                    // RID_DEVICE_INFO_KEYBOARD: dwType=4, dwSubType=0, dwKeyboardMode=1,
                    // dwNumberOfFunctionKeys=12, dwNumberOfIndicators=3, dwNumberOfKeysTotal=104
                    ptr::copy_nonoverlapping(
                        RIM_TYPEKEYBOARD.to_le_bytes().as_ptr(),
                        p_data.add(4),
                        4,
                    );
                    ptr::copy_nonoverlapping(4u32.to_le_bytes().as_ptr(), p_data.add(8), 4);
                    ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), p_data.add(12), 4);
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p_data.add(16), 4);
                    ptr::copy_nonoverlapping(12u32.to_le_bytes().as_ptr(), p_data.add(20), 4);
                    ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), p_data.add(24), 4);
                    ptr::copy_nonoverlapping(104u32.to_le_bytes().as_ptr(), p_data.add(28), 4);
                }
                *pcb_size = INFO_SIZE;
            }
            INFO_SIZE
        }
        _ => u32::MAX,
    }
}

unsafe extern "win64" fn u32_get_raw_input_device_info_a(
    h_device: *mut c_void,
    ui_command: u32,
    p_data: *mut u8,
    pcb_size: *mut u32,
) -> u32 {
    let _g = SudGuard::enter();
    unsafe { raw_input_device_info_common(h_device, ui_command, p_data, pcb_size, false) }
}

unsafe extern "win64" fn u32_get_raw_input_device_info_w(
    h_device: *mut c_void,
    ui_command: u32,
    p_data: *mut u8,
    pcb_size: *mut u32,
) -> u32 {
    let _g = SudGuard::enter();
    unsafe { raw_input_device_info_common(h_device, ui_command, p_data, pcb_size, true) }
}

unsafe extern "win64" fn u32_get_raw_input_data(
    h_raw_input: usize,
    ui_command: u32,
    p_data: *mut u8,
    pcb_size: *mut u32,
    cb_size_header: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if pcb_size.is_null()
        || (cb_size_header != 24 && cb_size_header != 16)
        || (ui_command != RID_INPUT && ui_command != RID_HEADER)
    {
        return u32::MAX;
    }
    let Some(pkt) = with_user32(|st| st.raw_input_packets.get(&h_raw_input).copied()) else {
        return u32::MAX;
    };
    let needed = if ui_command == RID_HEADER {
        cb_size_header
    } else {
        cb_size_header + raw_input_payload_len(&pkt.payload)
    };
    if p_data.is_null() {
        unsafe { *pcb_size = needed };
        return 0;
    }
    let cap = unsafe { *pcb_size };
    if cap < needed {
        unsafe { *pcb_size = needed };
        return u32::MAX;
    }
    let written = unsafe { write_raw_input_packet(&pkt, ui_command, p_data, cb_size_header) };
    unsafe { *pcb_size = written };
    written
}

unsafe extern "win64" fn u32_get_raw_input_buffer(
    p_data: *mut u8,
    pcb_size: *mut u32,
    cb_size_header: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if pcb_size.is_null() || (cb_size_header != 24 && cb_size_header != 16) {
        return u32::MAX;
    }
    let my_tid = current_tid();
    let align = if cb_size_header == 24 { 8u32 } else { 4u32 };
    let align_up = |n: u32| -> u32 { (n + (align - 1)) & !(align - 1) };

    if p_data.is_null() {
        let needed = with_user32(|st| {
            poll_thread_wayland_events_deferred(st, my_tid);
            for qm in &st.queue {
                if msg_for_tid(qm, my_tid)
                    && qm.msg.message == WM_INPUT
                    && let Some(pkt) = st.raw_input_packets.get(&(qm.msg.lparam as usize))
                {
                    return align_up(cb_size_header + raw_input_payload_len(&pkt.payload));
                }
            }
            0
        });
        unsafe { *pcb_size = needed };
        return 0;
    }

    let cap = unsafe { *pcb_size };
    let (packets, first_needed) = with_user32(|st| {
        poll_thread_wayland_events_deferred(st, my_tid);
        let mut out = Vec::new();
        let mut offset = 0u32;
        let mut remaining = VecDeque::with_capacity(st.queue.len());
        let mut stopped = false;
        let mut needed_if_empty = 0u32;
        while let Some(qm) = st.queue.pop_front() {
            if !stopped
                && msg_for_tid(&qm, my_tid)
                && qm.msg.message == WM_INPUT
                && let Some(&pkt) = st.raw_input_packets.get(&(qm.msg.lparam as usize))
            {
                let entry_size = align_up(cb_size_header + raw_input_payload_len(&pkt.payload));
                if offset + entry_size <= cap {
                    out.push((offset, pkt));
                    offset += entry_size;
                    continue;
                } else {
                    if out.is_empty() {
                        needed_if_empty = entry_size;
                    }
                    stopped = true;
                }
            }
            remaining.push_back(qm);
        }
        st.queue = remaining;
        (out, needed_if_empty)
    });

    if first_needed != 0 {
        unsafe { *pcb_size = first_needed };
        return u32::MAX;
    }
    for (offset, pkt) in &packets {
        unsafe {
            write_raw_input_packet(pkt, RID_INPUT, p_data.add(*offset as usize), cb_size_header);
        }
    }
    packets.len() as u32
}

extern "win64" fn u32_def_raw_input_proc(
    _pa_raw_input: *const *const u8,
    _n_input: i32,
    _cb_size_header: u32,
) -> isize {
    0
}

pub fn resolve_user32_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("USER32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "RegisterClassExW" => u32_register_class_ex_w as *const () as usize,
        "RegisterClassExA" => u32_register_class_ex_a as *const () as usize,
        "RegisterClassA" => u32_register_class_a as *const () as usize,
        "RegisterClassW" => u32_register_class_w as *const () as usize,
        "CreateWindowExW" => u32_create_window_ex_w as *const () as usize,
        "CreateWindowExA" => u32_create_window_ex_a as *const () as usize,
        "ShowWindow" | "ShowWindowAsync" => u32_show_window as *const () as usize,
        "CloseWindow" => u32_close_window as *const () as usize,
        "SetWindowPlacement" => u32_set_window_placement as *const () as usize,
        "IsChild" => u32_is_child as *const () as usize,
        "GetWindow" => u32_get_window as *const () as usize,
        "EnumWindows" => u32_enum_windows as *const () as usize,
        "EnumChildWindows" => u32_enum_child_windows as *const () as usize,
        "EnumThreadWindows" => u32_enum_thread_windows as *const () as usize,
        "BeginDeferWindowPos" => u32_begin_defer_window_pos as *const () as usize,
        "DeferWindowPos" => u32_defer_window_pos as *const () as usize,
        "EndDeferWindowPos" => u32_end_defer_window_pos as *const () as usize,
        "SendNotifyMessageW" => u32_send_notify_message_w as *const () as usize,
        "SendNotifyMessageA" => u32_send_notify_message_a as *const () as usize,
        "UpdateWindow" => u32_update_window as *const () as usize,
        "InvalidateRect" => u32_invalidate_rect as *const () as usize,
        "ValidateRect" => u32_validate_rect as *const () as usize,
        "GetUpdateRect" => u32_get_update_rect as *const () as usize,
        "GetClientRect" => u32_get_client_rect as *const () as usize,
        "GetWindowRect" => u32_get_window_rect as *const () as usize,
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
        "GetWindowTextA" => u32_get_window_text_a as *const () as usize,
        "GetWindowTextLengthW" => u32_get_window_text_length_w as *const () as usize,
        "GetWindowTextLengthA" => u32_get_window_text_length_a as *const () as usize,
        "CreateDialogParamW" => u32_create_dialog_param_w as *const () as usize,
        "CreateDialogParamA" => u32_create_dialog_param_a as *const () as usize,
        "CreateDialogIndirectParamW" | "CreateDialogIndirectParamA" => {
            u32_create_dialog_indirect_param_w as *const () as usize
        }
        "DialogBoxParamW" => u32_dialog_box_param_w as *const () as usize,
        "DialogBoxParamA" => u32_dialog_box_param_a as *const () as usize,
        "DialogBoxIndirectParamW" | "DialogBoxIndirectParamA" => {
            u32_dialog_box_indirect_param_w as *const () as usize
        }
        "EndDialog" => u32_end_dialog as *const () as usize,
        "GetDlgItem" => u32_get_dlg_item as *const () as usize,
        "GetDlgCtrlID" => u32_get_dlg_ctrl_id as *const () as usize,
        "SetDlgItemTextW" => u32_set_dlg_item_text_w as *const () as usize,
        "SetDlgItemTextA" => u32_set_dlg_item_text_a as *const () as usize,
        "GetDlgItemTextW" => u32_get_dlg_item_text_w as *const () as usize,
        "GetDlgItemTextA" => u32_get_dlg_item_text_a as *const () as usize,
        "SetDlgItemInt" => u32_set_dlg_item_int as *const () as usize,
        "GetDlgItemInt" => u32_get_dlg_item_int as *const () as usize,
        "SendDlgItemMessageW" => u32_send_dlg_item_message_w as *const () as usize,
        "SendDlgItemMessageA" => u32_send_dlg_item_message_a as *const () as usize,
        "CheckDlgButton" => u32_check_dlg_button as *const () as usize,
        "IsDlgButtonChecked" => u32_is_dlg_button_checked as *const () as usize,
        "CheckRadioButton" => u32_check_radio_button as *const () as usize,
        "IsDialogMessageW" | "IsDialogMessageA" => u32_is_dialog_message_w as *const () as usize,
        "DefDlgProcW" | "DefDlgProcA" => u32_def_dlg_proc_w as *const () as usize,
        "MapDialogRect" => u32_map_dialog_rect as *const () as usize,
        "GetDialogBaseUnits" => u32_get_dialog_base_units as *const () as usize,
        "GetNextDlgTabItem" | "GetNextDlgGroupItem" => {
            u32_get_next_dlg_tab_item as *const () as usize
        }
        "EnableWindow" => u32_enable_window as *const () as usize,
        "IsWindowEnabled" => u32_is_window_enabled as *const () as usize,
        "CallWindowProcW" | "CallWindowProcA" => u32_call_window_proc_w as *const () as usize,
        "GetWindowInfo" => u32_get_window_info as *const () as usize,
        "SendMessageTimeoutA" | "SendMessageTimeoutW" => {
            u32_send_message_timeout_w as *const () as usize
        }
        "GetCursorPos" => u32_get_cursor_pos as *const () as usize,
        "SystemParametersInfoW" | "SystemParametersInfoA" => {
            u32_sys_params_info_w as *const () as usize
        }
        "PtInRect" => u32_pt_in_rect as *const () as usize,
        "IsRectEmpty" => u32_is_rect_empty as *const () as usize,
        "SetRectEmpty" => u32_set_rect_empty as *const () as usize,
        "IntersectRect" => u32_intersect_rect as *const () as usize,
        "UnionRect" => u32_union_rect as *const () as usize,
        "OffsetRect" => u32_offset_rect as *const () as usize,
        "EnumDisplaySettingsW" => u32_enum_display_settings_w as *const () as usize,
        "EnumDisplaySettingsA" => u32_enum_display_settings_a as *const () as usize,
        "EnumDisplaySettingsExW" => u32_enum_display_settings_ex_w as *const () as usize,
        "EnumDisplaySettingsExA" => u32_enum_display_settings_ex_a as *const () as usize,
        "GetForegroundWindow" | "GetShellWindow" | "GetActiveWindow" => {
            u32_get_foreground_window as *const () as usize
        }
        "GetFocus" => u32_get_focus as *const () as usize,
        "SetFocus" => u32_set_focus as *const () as usize,
        "SetForegroundWindow" | "SetActiveWindow" => {
            u32_set_foreground_window as *const () as usize
        }
        "GetCapture" => u32_get_capture as *const () as usize,
        "SetCapture" => u32_set_capture as *const () as usize,
        "ReleaseCapture" => u32_release_capture as *const () as usize,
        "ClientToScreen" => u32_client_to_screen as *const () as usize,
        "ScreenToClient" => u32_screen_to_client as *const () as usize,
        "MapWindowPoints" => u32_map_window_points as *const () as usize,
        "WindowFromPoint" => u32_window_from_point as *const () as usize,
        "ChildWindowFromPoint" | "ChildWindowFromPointEx" => {
            u32_child_window_from_point as *const () as usize
        }
        "GetKeyState" => u32_get_key_state as *const () as usize,
        "GetAsyncKeyState" => u32_get_async_key_state as *const () as usize,
        "GetKeyboardState" => u32_get_keyboard_state as *const () as usize,
        "GetMessagePos" => u32_get_message_pos as *const () as usize,
        "GetMessageTime" => u32_get_message_time as *const () as usize,
        "GetClassNameW" => u32_get_class_name_w as *const () as usize,
        "GetClassNameA" => u32_get_class_name_a as *const () as usize,
        "MapVirtualKeyA" | "MapVirtualKeyW" => u32_map_virtual_key_w as *const () as usize,
        "MapVirtualKeyExA" | "MapVirtualKeyExW" => u32_map_virtual_key_ex_w as *const () as usize,
        "ToUnicode" | "ToUnicodeEx" => u32_to_unicode as *const () as usize,
        "GetKeyboardLayout" => u32_get_keyboard_layout as *const () as usize,
        "SendMessageW" => u32_send_message_w as *const () as usize,
        "SendMessageA" => u32_send_message_a as *const () as usize,
        "GetDC" => u32_get_dc as *const () as usize,
        "ReleaseDC" => u32_release_dc as *const () as usize,
        "TranslateMessage" => u32_translate_message as *const () as usize,
        "DispatchMessageW" => u32_dispatch_message_w as *const () as usize,
        "LoadCursorW" | "LoadCursorA" | "LoadIconA" | "LoadBitmapA" | "LoadBitmapW" => {
            u32_load_cursor_w as *const () as usize
        }
        "LoadImageA" | "LoadImageW" => u32_load_image_w as *const () as usize,
        "CopyIcon" => u32_copy_icon as *const () as usize,
        "CopyImage" => u32_copy_image as *const () as usize,
        "CharLowerBuffA" => u32_char_lower_buff_a as *const () as usize,
        "CharLowerBuffW" => u32_char_lower_buff_w as *const () as usize,
        "CharUpperBuffA" => u32_char_upper_buff_a as *const () as usize,
        "CharUpperBuffW" => u32_char_upper_buff_w as *const () as usize,
        "CharLowerA" => u32_char_lower_a as *const () as usize,
        "CharLowerW" => u32_char_lower_w as *const () as usize,
        "CharUpperA" => u32_char_upper_a as *const () as usize,
        "CharUpperW" => u32_char_upper_w as *const () as usize,
        "CharNextA" => u32_char_next_a as *const () as usize,
        "CharNextW" => u32_char_next_w as *const () as usize,
        "CharNextExA" => u32_char_next_ex_a as *const () as usize,
        "CharPrevA" => u32_char_prev_a as *const () as usize,
        "CharPrevW" => u32_char_prev_w as *const () as usize,
        "CharPrevExA" => u32_char_prev_ex_a as *const () as usize,
        "IsCharAlphaA" => u32_is_char_alpha_a as *const () as usize,
        "IsCharAlphaW" => u32_is_char_alpha_w as *const () as usize,
        "IsCharAlphaNumericA" => u32_is_char_alnum_a as *const () as usize,
        "IsCharAlphaNumericW" => u32_is_char_alnum_w as *const () as usize,
        "IsCharLowerA" => u32_is_char_lower_a as *const () as usize,
        "IsCharLowerW" => u32_is_char_lower_w as *const () as usize,
        "IsCharUpperA" => u32_is_char_upper_a as *const () as usize,
        "IsCharUpperW" => u32_is_char_upper_w as *const () as usize,
        "VkKeyScanA" => u32_vk_key_scan_a as *const () as usize,
        "MessageBoxA" => u32_message_box_a as *const () as usize,
        "MessageBoxW" => u32_message_box_w as *const () as usize,
        "GetClassInfoExW" => u32_get_class_info_ex_w as *const () as usize,
        "UnregisterClassW" => u32_unregister_class_w as *const () as usize,
        "SetWindowLongPtrW" => u32_set_window_long_ptr_w as *const () as usize,
        "GetWindowLongPtrW" => u32_get_window_long_ptr_w as *const () as usize,
        "SetClassLongPtrA" | "SetClassLongPtrW" | "SetClassLongA" | "SetClassLongW" => {
            u32_set_class_long_ptr_w as *const () as usize
        }
        "GetClassLongPtrA" | "GetClassLongPtrW" | "GetClassLongA" | "GetClassLongW" => {
            u32_get_class_long_ptr_w as *const () as usize
        }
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
        "MsgWaitForMultipleObjectsEx" => u32_msg_wait_for_multiple_objects_ex as *const () as usize,
        "PostThreadMessageA" | "PostThreadMessageW" => {
            u32_post_thread_message_w as *const () as usize
        }
        "UpdateLayeredWindow" => u32_update_layered_window as *const () as usize,
        "MonitorFromWindow" | "MonitorFromPoint" | "MonitorFromRect" => {
            u32_monitor_handle as *const () as usize
        }
        "GetMonitorInfoA" => u32_get_monitor_info_a as *const () as usize,
        "GetMonitorInfoW" => u32_get_monitor_info_w as *const () as usize,
        "EnumDisplayMonitors" => u32_enum_display_monitors as *const () as usize,
        "EnumDisplayDevicesW" => u32_enum_display_devices_w as *const () as usize,
        "EnumDisplayDevicesA" => u32_enum_display_devices_a as *const () as usize,
        "GetWindowPlacement" => u32_get_window_placement as *const () as usize,
        "GetSystemMetrics" => u32_get_system_metrics as *const () as usize,
        "IsWindow" => u32_is_window as *const () as usize,
        "IsWindowVisible" => u32_is_window_visible as *const () as usize,
        "SetPropW" => u32_set_prop_w as *const () as usize,
        "GetPropW" => u32_get_prop_w as *const () as usize,
        "RemovePropW" => u32_remove_prop_w as *const () as usize,
        "PostMessageW" | "PostMessageA" => u32_post_message_w as *const () as usize,
        "RegisterWindowMessageA" => u32_register_window_message_a as *const () as usize,
        "RegisterWindowMessageW" => u32_register_window_message_w as *const () as usize,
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
        "SetCursor" => u32_set_cursor as *const () as usize,
        "ShowCursor" => u32_show_cursor as *const () as usize,
        "GetCursor" => u32_get_cursor as *const () as usize,
        "GetCursorInfo" => u32_get_cursor_info as *const () as usize,
        "SetCursorPos" => u32_set_cursor_pos as *const () as usize,
        "ClipCursor" => u32_clip_cursor as *const () as usize,
        "GetClipCursor" => u32_get_clip_cursor as *const () as usize,
        "RegisterRawInputDevices" => u32_register_raw_input_devices as *const () as usize,
        "GetRegisteredRawInputDevices" => {
            u32_get_registered_raw_input_devices as *const () as usize
        }
        "GetRawInputDeviceList" => u32_get_raw_input_device_list as *const () as usize,
        "GetRawInputDeviceInfoA" => u32_get_raw_input_device_info_a as *const () as usize,
        "GetRawInputDeviceInfoW" => u32_get_raw_input_device_info_w as *const () as usize,
        "GetRawInputData" => u32_get_raw_input_data as *const () as usize,
        "GetRawInputBuffer" => u32_get_raw_input_buffer as *const () as usize,
        "DefRawInputProc" => u32_def_raw_input_proc as *const () as usize,
        "AllowSetForegroundWindow"
        | "IsWindowUnicode"
        | "IsProcessDPIAware"
        | "RedrawWindow"
        | "AdjustWindowRectEx"
        | "DestroyIcon"
        | "DestroyCursor"
        | "OpenClipboard"
        | "CloseClipboard"
        | "EmptyClipboard"
        | "TrackMouseEvent"
        | "FlashWindowEx"
        | "SetLayeredWindowAttributes"
        | "SetWindowRgn"
        | "UnregisterClassA"
        | "AttachThreadInput"
        | "CloseDesktop"
        | "UnhookWindowsHookEx"
        | "UnhookWinEvent"
        | "DestroyMenu"
        | "InsertMenuW"
        | "DeleteMenu"
        | "EnableMenuItem"
        | "CheckMenuItem"
        | "SetMenuItemInfoW"
        | "SetProcessDpiAwarenessContext"
        | "SetProcessDPIAware"
        | "EnableNonClientDpiScaling"
        | "AdjustWindowRectExForDpi"
        | "IsValidDpiAwarenessContext"
        | "User32InitializeImmEntryTable"
        | "MessageBeep"
        | "InvertRect"
        | "RegisterClipboardFormatW" => u32_ret_one as *const () as usize,
        "SetParent" => u32_set_parent as *const () as usize,
        "GetParent" => u32_get_parent as *const () as usize,
        "GetAncestor" => u32_get_ancestor as *const () as usize,
        "SetClipboardData"
        | "GetClipboardData"
        | "GetClipboardFormatNameA"
        | "GetClipboardSequenceNumber"
        | "IsClipboardFormatAvailable"
        | "EnumClipboardFormats"
        | "IsIconic"
        | "IsZoomed"
        | "FindWindowExW"
        | "FindWindowA"
        | "FindWindowW"
        | "GetClassWord"
        | "VkKeyScanExA"
        | "GetMessageExtraInfo"
        | "GetQueueStatus"
        | "ChangeDisplaySettingsExA"
        | "ChangeDisplaySettingsExW" => u32_ret_zero as *const () as usize,
        "GetDisplayConfigBufferSizes" => u32_get_display_config_buffer_sizes as *const () as usize,
        "QueryDisplayConfig" => u32_query_display_config as *const () as usize,
        "DisplayConfigGetDeviceInfo" => u32_display_config_get_device_info as *const () as usize,
        "DisplayConfigSetDeviceInfo" => u32_display_config_set_device_info as *const () as usize,
        "CreatePopupMenu"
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
        | "WaitForInputIdle"
        | "TranslateAcceleratorA"
        | "TranslateAcceleratorW"
        | "LoadStringA"
        | "LoadStringW"
        | "DrawTextExA"
        | "DrawTextExW"
        | "wsprintfA" => u32_ret_zero as *const () as usize,
        _ => return None,
    };
    let _ = SUD_ALLOW;
    Some(addr as u64)
}

#[cfg(test)]
static USER32_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod dialog_tests {
    use super::*;

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_i16(buf: &mut Vec<u8>, v: i16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_utf16_z(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            push_u16(buf, u);
        }
        push_u16(buf, 0);
    }

    fn align4(buf: &mut Vec<u8>) {
        while (buf.len() & 3) != 0 {
            buf.push(0);
        }
    }

    fn build_standard_dlg_template() -> Vec<u8> {
        let mut b = Vec::new();
        // style = WS_POPUP | WS_CAPTION | DS_SETFONT (0x80C0_0040)
        push_u32(&mut b, 0x80C0_0040);
        push_u32(&mut b, 0x0000_0008); // exStyle
        push_u16(&mut b, 3); // cdit = 3
        push_i16(&mut b, 10);
        push_i16(&mut b, 20);
        push_i16(&mut b, 240);
        push_i16(&mut b, 120);
        push_u16(&mut b, 0); // no menu
        push_u16(&mut b, 0); // default dialog class
        push_utf16_z(&mut b, "Classic Dialog");
        push_u16(&mut b, 9); // pointsize
        push_utf16_z(&mut b, "Segoe UI");

        // Item 0: Static label (IDC_STATIC = 0xFFFF -> -1)
        align4(&mut b);
        push_u32(&mut b, 0x5000_0000);
        push_u32(&mut b, 0);
        push_i16(&mut b, 8);
        push_i16(&mut b, 8);
        push_i16(&mut b, 200);
        push_i16(&mut b, 16);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0082); // Static
        push_utf16_z(&mut b, "Enter name:");
        push_u16(&mut b, 0); // extraCount

        // Item 1: Edit control (id=1001)
        align4(&mut b);
        push_u32(&mut b, 0x5081_0000);
        push_u32(&mut b, 0x0000_0200);
        push_i16(&mut b, 8);
        push_i16(&mut b, 28);
        push_i16(&mut b, 220);
        push_i16(&mut b, 40);
        push_u16(&mut b, 1001);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0081); // Edit
        push_u16(&mut b, 0); // empty text
        push_u16(&mut b, 2); // extraCount = 2 bytes
        push_u16(&mut b, 0x1234);

        // Item 2: Button (IDOK=1)
        align4(&mut b);
        push_u32(&mut b, 0x5001_0001);
        push_u32(&mut b, 0);
        push_i16(&mut b, 160);
        push_i16(&mut b, 90);
        push_i16(&mut b, 60);
        push_i16(&mut b, 18);
        push_u16(&mut b, 1);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0080); // Button
        push_utf16_z(&mut b, "&OK");
        push_u16(&mut b, 0);
        b
    }

    fn build_ex_dlg_template() -> Vec<u8> {
        let mut b = Vec::new();
        push_u16(&mut b, 1); // dlgVer
        push_u16(&mut b, 0xFFFF); // signature
        push_u32(&mut b, 0); // helpID
        push_u32(&mut b, 0x0000_0008); // exStyle
        push_u32(&mut b, 0x80C8_08C8); // style (DS_SHELLFONT | DS_SETFONT | WS_POPUP | WS_CAPTION)
        push_u16(&mut b, 3); // cDlgItems
        push_i16(&mut b, 0);
        push_i16(&mut b, 0);
        push_i16(&mut b, 311);
        push_i16(&mut b, 106);
        push_u16(&mut b, 0); // menu
        push_u16(&mut b, 0); // class
        push_utf16_z(&mut b, "BattlEye Launcher");
        push_u16(&mut b, 8); // pointsize
        push_u16(&mut b, 400); // weight
        b.push(0); // italic
        b.push(1); // charset
        push_utf16_z(&mut b, "MS Shell Dlg");

        // Item 0: Edit id=1001
        align4(&mut b);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0x50A1_0804);
        push_i16(&mut b, 7);
        push_i16(&mut b, 7);
        push_i16(&mut b, 297);
        push_i16(&mut b, 60);
        push_u32(&mut b, 1001);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0081); // Edit
        push_u16(&mut b, 0);
        push_u16(&mut b, 0);

        // Item 1: Static bitmap with ordinal title 0x0067
        align4(&mut b);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0x5000_000E);
        push_i16(&mut b, 7);
        push_i16(&mut b, 72);
        push_i16(&mut b, 32);
        push_i16(&mut b, 24);
        push_u32(&mut b, 1003);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0082); // Static
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0067);
        push_u16(&mut b, 0);

        // Item 2: Button id=1 "I Accept"
        align4(&mut b);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0);
        push_u32(&mut b, 0x5001_0000);
        push_i16(&mut b, 220);
        push_i16(&mut b, 80);
        push_i16(&mut b, 75);
        push_i16(&mut b, 18);
        push_u32(&mut b, 1);
        push_u16(&mut b, 0xFFFF);
        push_u16(&mut b, 0x0080); // Button
        push_utf16_z(&mut b, "I Accept");
        push_u16(&mut b, 0);
        b
    }

    fn build_synthetic_pe_with_dialog(
        pe64: bool,
        res_id: Option<u16>,
        res_name: Option<&str>,
        lang_id: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut img = vec![0u8; 0x3000];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80usize;
        img[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let opt = pe + 24;
        let magic: u16 = if pe64 { 0x020B } else { 0x010B };
        img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let img_len = img.len() as u32;
        img[opt + 56..opt + 60].copy_from_slice(&img_len.to_le_bytes());
        let (num_dd_off, dd_off) = if pe64 {
            (opt + 108, opt + 112)
        } else {
            (opt + 92, opt + 96)
        };
        img[num_dd_off..num_dd_off + 4].copy_from_slice(&16u32.to_le_bytes());
        let rsrc_rva = 0x1000usize;
        let rsrc_sz = 0x1000usize;
        img[dd_off + 16..dd_off + 20].copy_from_slice(&(rsrc_rva as u32).to_le_bytes());
        img[dd_off + 20..dd_off + 24].copy_from_slice(&(rsrc_sz as u32).to_le_bytes());

        // Level 1 dir at rsrc + 0x00: 1 ID entry (RT_DIALOG = 5) -> subdir at 0x40
        img[rsrc_rva + 14..rsrc_rva + 16].copy_from_slice(&1u16.to_le_bytes());
        img[rsrc_rva + 16..rsrc_rva + 20].copy_from_slice(&5u32.to_le_bytes());
        img[rsrc_rva + 20..rsrc_rva + 24].copy_from_slice(&0x8000_0040u32.to_le_bytes());

        // Level 2 dir at rsrc + 0x40 -> subdir at 0x80
        let l2 = rsrc_rva + 0x40;
        if let Some(name) = res_name {
            img[l2 + 12..l2 + 14].copy_from_slice(&1u16.to_le_bytes());
            let str_off = 0x200usize;
            img[l2 + 16..l2 + 20].copy_from_slice(&(0x8000_0000u32 | str_off as u32).to_le_bytes());
            let units: Vec<u16> = name.encode_utf16().collect();
            img[rsrc_rva + str_off..rsrc_rva + str_off + 2]
                .copy_from_slice(&(units.len() as u16).to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                let p = rsrc_rva + str_off + 2 + i * 2;
                img[p..p + 2].copy_from_slice(&u.to_le_bytes());
            }
        } else {
            img[l2 + 14..l2 + 16].copy_from_slice(&1u16.to_le_bytes());
            img[l2 + 16..l2 + 20].copy_from_slice(&(res_id.unwrap_or(101) as u32).to_le_bytes());
        }
        img[l2 + 20..l2 + 24].copy_from_slice(&0x8000_0080u32.to_le_bytes());

        // Level 3 dir at rsrc + 0x80 -> data entry at 0xC0
        let l3 = rsrc_rva + 0x80;
        img[l3 + 14..l3 + 16].copy_from_slice(&1u16.to_le_bytes());
        img[l3 + 16..l3 + 20].copy_from_slice(&lang_id.to_le_bytes());
        img[l3 + 20..l3 + 24].copy_from_slice(&0xC0u32.to_le_bytes());

        // Data entry at rsrc + 0xC0 -> payload at RVA 0x2000
        let de = rsrc_rva + 0xC0;
        let data_rva = 0x2000usize;
        img[de..de + 4].copy_from_slice(&(data_rva as u32).to_le_bytes());
        img[de + 4..de + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img[data_rva..data_rva + payload.len()].copy_from_slice(payload);
        img
    }

    #[test]
    fn parse_standard_dlgtemplate_with_controls() {
        let raw = build_standard_dlg_template();
        let tpl = parse_dialog_template_bytes(&raw).expect("standard DLGTEMPLATE should parse");
        assert!(!tpl.is_ex);
        assert_eq!(tpl.title, "Classic Dialog");
        assert_eq!((tpl.cx, tpl.cy), (240, 120));
        assert_eq!(tpl.items.len(), 3);
        assert_eq!(tpl.items[0].id, -1);
        assert_eq!(tpl.items[0].class_name, "Static");
        assert_eq!(tpl.items[0].text, "Enter name:");
        assert_eq!(tpl.items[1].id, 1001);
        assert_eq!(tpl.items[1].class_name, "Edit");
        assert_eq!(tpl.items[1].text, "");
        assert_eq!(tpl.items[2].id, 1);
        assert_eq!(tpl.items[2].class_name, "Button");
        assert_eq!(tpl.items[2].text, "&OK");
    }

    #[test]
    fn parse_dlgtemplateex_battleye_style() {
        let raw = build_ex_dlg_template();
        let tpl = parse_dialog_template_bytes(&raw).expect("DLGTEMPLATEEX should parse");
        assert!(tpl.is_ex);
        assert_eq!(tpl.title, "BattlEye Launcher");
        assert_eq!((tpl.cx, tpl.cy), (311, 106));
        assert_eq!(tpl.items.len(), 3);
        assert_eq!(tpl.items[0].id, 1001);
        assert_eq!(tpl.items[0].class_name, "Edit");
        assert_eq!(
            (
                tpl.items[0].x,
                tpl.items[0].y,
                tpl.items[0].cx,
                tpl.items[0].cy
            ),
            (7, 7, 297, 60)
        );
        assert_eq!(tpl.items[1].id, 1003);
        assert_eq!(tpl.items[1].class_name, "Static");
        assert_eq!(tpl.items[1].text, "");
        assert_eq!(tpl.items[2].id, 1);
        assert_eq!(tpl.items[2].class_name, "Button");
        assert_eq!(tpl.items[2].text, "I Accept");
    }

    #[test]
    fn find_rt_dialog_in_pe32_and_pe64_images() {
        let ex_raw = build_ex_dlg_template();
        let pe32 = build_synthetic_pe_with_dialog(false, Some(101), None, 1031, &ex_raw);
        let found32 = find_dialog_resource_in_image(&pe32, &DialogTemplateId::Id(101))
            .expect("PE32 RT_DIALOG #101 should resolve");
        assert_eq!(found32, ex_raw.as_slice());
        assert!(find_dialog_resource_in_image(&pe32, &DialogTemplateId::Id(999)).is_none());

        let std_raw = build_standard_dlg_template();
        let pe64 = build_synthetic_pe_with_dialog(true, None, Some("ABOUT_DLG"), 0x0409, &std_raw);
        let found64 =
            find_dialog_resource_in_image(&pe64, &DialogTemplateId::Name("about_dlg".to_string()))
                .expect("PE32+ named RT_DIALOG should resolve case-insensitively");
        assert_eq!(found64, std_raw.as_slice());
    }

    #[test]
    fn dialog_controls_and_edit_replace_sel_lifecycle() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let raw = build_ex_dlg_template();
        let hdlg = unsafe {
            u32_create_dialog_indirect_param_w(ptr::null_mut(), raw.as_ptr(), ptr::null_mut(), 0, 0)
        };
        assert!(!hdlg.is_null());

        let h_edit = u32_get_dlg_item(hdlg, 1001);
        let h_btn = u32_get_dlg_item(hdlg, 1);
        assert!(!h_edit.is_null());
        assert!(!h_btn.is_null());
        assert_eq!(u32_get_dlg_ctrl_id(h_edit), 1001);
        assert_eq!(u32_get_dlg_ctrl_id(h_btn), 1);

        let line1: Vec<u16> = "01:02:03: Starting BattlEye Service...\r\n"
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let line2: Vec<u16> = "01:02:04: Launching game..."
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        unsafe {
            u32_send_dlg_item_message_w(hdlg, 1001, EM_SETSEL, 0, -1);
            u32_send_dlg_item_message_w(hdlg, 1001, EM_REPLACESEL, 0, line1.as_ptr() as isize);
            u32_send_dlg_item_message_w(hdlg, 1001, EM_REPLACESEL, 0, line2.as_ptr() as isize);
        }
        let mut out = [0u16; 256];
        let n = unsafe { u32_get_dlg_item_text_w(hdlg, 1001, out.as_mut_ptr(), 256) } as usize;
        let text = String::from_utf16_lossy(&out[..n]);
        assert!(text.contains("Starting BattlEye Service..."));
        assert!(text.contains("Launching game..."));

        assert_eq!(u32_check_dlg_button(hdlg, 1, 1), 1);
        assert_eq!(u32_is_dlg_button_checked(hdlg, 1), 1);
        assert_eq!(u32_end_dialog(hdlg, 1), 1);
        assert_eq!(u32_destroy_window(hdlg), 1);
    }

    #[test]
    fn cursor_shape_mapping_matches_wayland_protocol_v1() {
        assert_eq!(hcursor_to_wp_shape(0), 0); // NULL -> hide
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32512), 1); // IDC_ARROW -> default
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32513), 9); // IDC_IBEAM -> text
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32514), 6); // IDC_WAIT -> wait
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32515), 8); // IDC_CROSS -> crosshair
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32516), 19); // IDC_UPARROW -> n_resize
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32642), 29); // IDC_SIZENWSE -> nwse_resize
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32643), 28); // IDC_SIZENESW -> nesw_resize
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32644), 26); // IDC_SIZEWE -> ew_resize
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32645), 27); // IDC_SIZENS -> ns_resize
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32646), 32); // IDC_SIZEALL -> all_scroll
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32648), 15); // IDC_NO -> not_allowed
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32649), 4); // IDC_HAND -> pointer
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32650), 5); // IDC_APPSTARTING -> progress
        assert_eq!(hcursor_to_wp_shape(HCURSOR_TAG | 32651), 3); // IDC_HELP -> help
    }

    #[test]
    fn wheel_wparam_and_screen_lparam_packing() {
        // Positive notch (+120) with MK_CONTROL (0x0008)
        let wp_up = pack_wheel_wparam(120, 0x0008);
        assert_eq!((wp_up >> 16) as u16 as i16, 120);
        assert_eq!(wp_up & 0xFFFF, 0x0008);

        // Negative notch (-120) with MK_SHIFT (0x0004)
        let wp_dn = pack_wheel_wparam(-120, 0x0004);
        assert_eq!((wp_dn >> 16) as u16 as i16, -120);
        assert_eq!(wp_dn & 0xFFFF, 0x0004);

        // Screen coords (320, 480)
        let lp_pos = pack_screen_lparam(320, 480);
        assert_eq!((lp_pos as usize & 0xFFFF) as u16 as i16, 320);
        assert_eq!(((lp_pos as usize >> 16) & 0xFFFF) as u16 as i16, 480);

        // Negative multi-monitor screen coords (-10, -20) must not sign-extend upper 32 bits
        let lp_neg = pack_screen_lparam(-10, -20);
        assert_eq!((lp_neg as usize) >> 32, 0);
        assert_eq!((lp_neg as usize & 0xFFFF) as u16 as i16, -10);
        assert_eq!(((lp_neg as usize >> 16) & 0xFFFF) as u16 as i16, -20);
    }

    #[test]
    fn wheel_system_parameters_and_metrics() {
        let mut lines = 0u32;
        let ok_v =
            unsafe { u32_sys_params_info_w(0x0068, 0, (&mut lines as *mut u32) as *mut u8, 0) };
        assert_eq!(ok_v, 1);
        assert_eq!(lines, 3);

        let mut chars = 0u32;
        let ok_h =
            unsafe { u32_sys_params_info_w(0x006C, 0, (&mut chars as *mut u32) as *mut u8, 0) };
        assert_eq!(ok_h, 1);
        assert_eq!(chars, 3);

        assert_eq!(u32_get_system_metrics(19), 1); // SM_MOUSEPRESENT
        assert_eq!(u32_get_system_metrics(75), 1); // SM_MOUSEWHEELPRESENT
        assert_eq!(u32_get_system_metrics(91), 1); // SM_MOUSEHORIZONTALWHEELPRESENT
    }

    #[test]
    fn wm_setcursor_preserves_cursor_when_class_hcursor_is_null() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cls_name: Vec<u16> = "NullCursorTestClass\0".encode_utf16().collect();
        let wc = WndClassExW {
            cb_size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            lpfn_wnd_proc: u32_def_window_proc_w as *const () as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: ptr::null_mut(),
            h_icon: ptr::null_mut(),
            h_cursor: ptr::null_mut(), // NULL class cursor (like Chromium/SDL)
            hbr_background: ptr::null_mut(),
            lpsz_menu_name: ptr::null(),
            lpsz_class_name: cls_name.as_ptr(),
            h_icon_sm: ptr::null_mut(),
        };
        assert_ne!(unsafe { u32_register_class_ex_w(&wc) }, 0);
        let hwnd = unsafe {
            u32_create_window_ex_w(
                0,
                cls_name.as_ptr(),
                ptr::null(),
                0,
                0,
                0,
                200,
                200,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert!(!hwnd.is_null());

        let hand = u32_load_cursor_w(ptr::null_mut(), 32649usize as *const u16);
        u32_set_cursor(hand);
        assert_eq!(u32_get_cursor(), hand);

        // DefWindowProcW(WM_SETCURSOR, HTCLIENT) must NOT overwrite IDC_HAND back to IDC_ARROW
        let r = u32_def_window_proc_w(
            hwnd,
            WM_SETCURSOR,
            hwnd as usize,
            (((WM_MOUSEMOVE as usize) << 16) | 1) as isize,
        );
        assert_eq!(r, 0);
        assert_eq!(u32_get_cursor(), hand);

        // DefWindowProcW(WM_SETCURSOR, HTRIGHT=11) MUST set IDC_SIZEWE
        let r2 = u32_def_window_proc_w(
            hwnd,
            WM_SETCURSOR,
            hwnd as usize,
            (((WM_MOUSEMOVE as usize) << 16) | 11) as isize,
        );
        assert_eq!(r2, 1);
        assert_eq!(u32_get_cursor(), (HCURSOR_TAG | 32644) as *mut c_void);

        // ShowCursor display counter hide/show
        assert_eq!(u32_show_cursor(0), -1);
        assert_eq!(with_user32(|st| effective_cursor_shape(st)), 0);
        assert_eq!(u32_show_cursor(1), 0);
        assert_eq!(with_user32(|st| effective_cursor_shape(st)), 26); // IDC_SIZEWE -> ew_resize

        assert_eq!(u32_destroy_window(hwnd), 1);
    }
}

#[cfg(test)]
mod raw_input_tests {
    use super::*;

    fn make_test_window(cls: &str, style: u32) -> *mut c_void {
        let cls_w: Vec<u16> = format!("{cls}\0").encode_utf16().collect();
        let wc = WndClassExW {
            cb_size: core::mem::size_of::<WndClassExW>() as u32,
            style,
            lpfn_wnd_proc: u32_def_window_proc_w as *const () as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: ptr::null_mut(),
            h_icon: ptr::null_mut(),
            h_cursor: ptr::null_mut(),
            hbr_background: ptr::null_mut(),
            lpsz_menu_name: ptr::null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: ptr::null_mut(),
        };
        assert_ne!(unsafe { u32_register_class_ex_w(&wc) }, 0);
        let hwnd = unsafe {
            u32_create_window_ex_w(
                0,
                cls_w.as_ptr(),
                ptr::null(),
                0x1000_0000, // WS_VISIBLE
                0,
                0,
                1920,
                1080,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert!(!hwnd.is_null());
        hwnd
    }

    fn reset_raw_input_state() {
        with_user32(|st| {
            st.raw_input_devices.clear();
            st.raw_input_packets.clear();
            st.raw_input_order.clear();
            st.queue.clear();
            st.pending_hit_tests.clear();
            st.clip_rect = None;
            st.cursor_x = 0;
            st.cursor_y = 0;
            st.raw_pointer_x = 0;
            st.active_hwnd = 0;
            st.focus_hwnd = 0;
            st.raw_pointer_y = 0;
            st.last_click = None;
            st.key_state = [0u8; 256];
            st.async_key_pressed = [false; 256];
        });
    }

    fn read_u16_le(buf: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([buf[off], buf[off + 1]])
    }

    fn read_u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn read_i32_le(buf: &[u8], off: usize) -> i32 {
        i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ])
    }

    #[test]
    fn raw_input_device_list_and_info_w_and_a() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_raw_input_state();

        // NULL query reports 2 devices (mouse + keyboard)
        let mut count = 0u32;
        assert_eq!(
            unsafe { u32_get_raw_input_device_list(ptr::null_mut(), &mut count, 16) },
            0
        );
        assert_eq!(count, 2);

        // Insufficient buffer returns u32::MAX and updates count
        let mut small_buf = [0u8; 16];
        let mut small_cnt = 1u32;
        assert_eq!(
            unsafe { u32_get_raw_input_device_list(small_buf.as_mut_ptr(), &mut small_cnt, 16) },
            u32::MAX
        );
        assert_eq!(small_cnt, 2);

        // x64 16-byte list
        let mut list64 = [0u8; 32];
        let mut cnt64 = 2u32;
        assert_eq!(
            unsafe { u32_get_raw_input_device_list(list64.as_mut_ptr(), &mut cnt64, 16) },
            2
        );
        let h_mouse = read_u64_le(&list64, 0) as *mut c_void;
        let ty_mouse = read_u32_le(&list64, 8);
        let h_kbd = read_u64_le(&list64, 16) as *mut c_void;
        let ty_kbd = read_u32_le(&list64, 24);
        assert_eq!(h_mouse as usize, RAW_MOUSE_HANDLE);
        assert_eq!(ty_mouse, RIM_TYPEMOUSE);
        assert_eq!(h_kbd as usize, RAW_KBD_HANDLE);
        assert_eq!(ty_kbd, RIM_TYPEKEYBOARD);

        // x86 8-byte list
        let mut list32 = [0u8; 16];
        let mut cnt32 = 2u32;
        assert_eq!(
            unsafe { u32_get_raw_input_device_list(list32.as_mut_ptr(), &mut cnt32, 8) },
            2
        );
        assert_eq!(read_u32_le(&list32, 0) as usize, RAW_MOUSE_HANDLE);
        assert_eq!(read_u32_le(&list32, 4), RIM_TYPEMOUSE);
        assert_eq!(read_u32_le(&list32, 8) as usize, RAW_KBD_HANDLE);
        assert_eq!(read_u32_le(&list32, 12), RIM_TYPEKEYBOARD);

        // GetRawInputDeviceInfoW: RIDI_DEVICENAME
        let mut chars = 0u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_device_info_w(
                    h_mouse,
                    RIDI_DEVICENAME,
                    ptr::null_mut(),
                    &mut chars,
                )
            },
            0
        );
        assert_eq!(chars as usize, RAW_MOUSE_DEVICENAME.len() + 1);
        let mut wbuf = vec![0u16; chars as usize];
        let written = unsafe {
            u32_get_raw_input_device_info_w(
                h_mouse,
                RIDI_DEVICENAME,
                wbuf.as_mut_ptr() as *mut u8,
                &mut chars,
            )
        };
        assert_eq!(written as usize, RAW_MOUSE_DEVICENAME.len() + 1);
        let decoded = String::from_utf16(&wbuf[..wbuf.len() - 1]).unwrap();
        assert_eq!(decoded, RAW_MOUSE_DEVICENAME);

        // GetRawInputDeviceInfoW: RIDI_DEVICEINFO (mouse & keyboard)
        let mut info = [0u8; 32];
        let mut sz = 32u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_device_info_w(
                    h_mouse,
                    RIDI_DEVICEINFO,
                    info.as_mut_ptr(),
                    &mut sz,
                )
            },
            32
        );
        assert_eq!(read_u32_le(&info, 0), 32); // cbSize
        assert_eq!(read_u32_le(&info, 4), RIM_TYPEMOUSE);
        assert_eq!(read_u32_le(&info, 8), 1); // dwId
        assert_eq!(read_u32_le(&info, 12), 5); // dwNumberOfButtons
        assert_eq!(read_u32_le(&info, 16), 1000); // dwSampleRate
        assert_eq!(read_u32_le(&info, 20), 1); // fHasHorizontalWheel

        let mut kinfo = [0u8; 32];
        let mut ksz = 32u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_device_info_a(
                    h_kbd,
                    RIDI_DEVICEINFO,
                    kinfo.as_mut_ptr(),
                    &mut ksz,
                )
            },
            32
        );
        assert_eq!(read_u32_le(&kinfo, 0), 32);
        assert_eq!(read_u32_le(&kinfo, 4), RIM_TYPEKEYBOARD);
        assert_eq!(read_u32_le(&kinfo, 8), 4); // dwType
        assert_eq!(read_u32_le(&kinfo, 20), 12); // dwNumberOfFunctionKeys
        assert_eq!(read_u32_le(&kinfo, 24), 3); // dwNumberOfIndicators
        assert_eq!(read_u32_le(&kinfo, 28), 104); // dwNumberOfKeysTotal

        // RIDI_PREPARSEDDATA -> 0 bytes
        let mut prep_sz = 99u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_device_info_w(
                    h_mouse,
                    RIDI_PREPARSEDDATA,
                    ptr::null_mut(),
                    &mut prep_sz,
                )
            },
            0
        );
        assert_eq!(prep_sz, 0);
        assert_eq!(u32_def_raw_input_proc(ptr::null(), 0, 24), 0);
    }

    #[test]
    fn raw_input_register_wm_input_and_get_raw_input_data_x64_and_x86() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_raw_input_state();

        let hwnd = make_test_window("RawInputTestClass", 0);
        let id = hwnd as usize;

        // Register Mouse (1, 2) + Keyboard (1, 6) using x64 16-byte RAWINPUTDEVICE structs
        let mut rids = [0u8; 32];
        // Mouse
        rids[0..2].copy_from_slice(&1u16.to_le_bytes());
        rids[2..4].copy_from_slice(&2u16.to_le_bytes());
        rids[4..8].copy_from_slice(&0u32.to_le_bytes());
        rids[8..16].copy_from_slice(&(id as u64).to_le_bytes());
        // Keyboard
        rids[16..18].copy_from_slice(&1u16.to_le_bytes());
        rids[18..20].copy_from_slice(&6u16.to_le_bytes());
        rids[20..24].copy_from_slice(&0u32.to_le_bytes());
        rids[24..32].copy_from_slice(&(id as u64).to_le_bytes());
        assert_eq!(
            unsafe { u32_register_raw_input_devices(rids.as_ptr(), 2, 16) },
            1
        );

        // Verify GetRegisteredRawInputDevices (x86 12-byte format too!)
        let mut reg_cnt = 0u32;
        assert_eq!(
            unsafe { u32_get_registered_raw_input_devices(ptr::null_mut(), &mut reg_cnt, 12) },
            0
        );
        assert_eq!(reg_cnt, 2);
        let mut reg_buf = [0u8; 24];
        assert_eq!(
            unsafe { u32_get_registered_raw_input_devices(reg_buf.as_mut_ptr(), &mut reg_cnt, 12) },
            2
        );

        // Push Wayland events directly onto the test window and drain them
        with_user32(|st| {
            st.active_hwnd = id;
            st.focus_hwnd = id;
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland
                .events
                .push_back(WindowEvent::PointerMotion { x: 120, y: 80 });
            win.wayland.events.push_back(WindowEvent::PointerButton {
                x: 120,
                y: 80,
                button: 0x110, // Left
                pressed: true,
                serial: 1,
            });
            win.wayland.events.push_back(WindowEvent::PointerButton {
                x: 120,
                y: 80,
                button: 0x113, // Side / X1
                pressed: true,
                serial: 2,
            });
            win.wayland.events.push_back(WindowEvent::PointerWheel {
                x: 120,
                y: 80,
                delta_x: 0,
                delta_y: 120,
            });
            win.wayland.events.push_back(WindowEvent::Key {
                code: 30, // KEY_A -> VK 'A' (0x41)
                pressed: true,
            });
            let _hts = drain_wayland_events_in_state(st, id);
        });

        // Collect all WM_INPUT handles in order
        let handles: Vec<(usize, usize)> = with_user32(|st| {
            st.queue
                .iter()
                .filter(|qm| qm.msg.message == WM_INPUT)
                .map(|qm| (qm.msg.wparam, qm.msg.lparam as usize))
                .collect()
        });
        assert_eq!(handles.len(), 5);
        assert!(handles.iter().all(|&(wp, _)| wp == RIM_INPUT));

        // 1. Motion packet: verify x64 (cbSizeHeader=24 -> 48B) AND x86 (cbSizeHeader=16 -> 40B)
        let h_motion = handles[0].1;
        let mut sz64 = 0u32;
        assert_eq!(
            unsafe { u32_get_raw_input_data(h_motion, RID_INPUT, ptr::null_mut(), &mut sz64, 24) },
            0
        );
        assert_eq!(sz64, 48);
        let mut buf64 = [0u8; 48];
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(h_motion, RID_INPUT, buf64.as_mut_ptr(), &mut sz64, 24)
            },
            48
        );
        assert_eq!(read_u32_le(&buf64, 0), RIM_TYPEMOUSE);
        assert_eq!(read_u32_le(&buf64, 4), 48);
        assert_eq!(read_u64_le(&buf64, 8) as usize, RAW_MOUSE_HANDLE);
        assert_eq!(read_u64_le(&buf64, 16) as usize, RIM_INPUT);
        assert_eq!(read_u16_le(&buf64, 24), MOUSE_MOVE_RELATIVE); // usFlags at +0
        assert_eq!(read_u16_le(&buf64, 26), 0); // alignment pad at +2
        assert_eq!(read_u16_le(&buf64, 28), 0); // usButtonFlags at +4
        assert_eq!(read_i32_le(&buf64, 36), 120); // lLastX at +12
        assert_eq!(read_i32_le(&buf64, 40), 80); // lLastY at +16

        // Same packet via x86 WoW64 (cbSizeHeader=16 -> 40B)
        let mut sz32 = 0u32;
        assert_eq!(
            unsafe { u32_get_raw_input_data(h_motion, RID_INPUT, ptr::null_mut(), &mut sz32, 16) },
            0
        );
        assert_eq!(sz32, 40);
        let mut buf32 = [0u8; 40];
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(h_motion, RID_INPUT, buf32.as_mut_ptr(), &mut sz32, 16)
            },
            40
        );
        assert_eq!(read_u32_le(&buf32, 0), RIM_TYPEMOUSE);
        assert_eq!(read_u32_le(&buf32, 4), 40);
        assert_eq!(read_u32_le(&buf32, 8) as usize, RAW_MOUSE_HANDLE);
        assert_eq!(read_i32_le(&buf32, 28), 120); // 16 + 12 = lLastX
        assert_eq!(read_i32_le(&buf32, 32), 80); // 16 + 16 = lLastY

        // RID_HEADER query
        let mut hdr_sz = 24u32;
        let mut hdr = [0u8; 24];
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(h_motion, RID_HEADER, hdr.as_mut_ptr(), &mut hdr_sz, 24)
            },
            24
        );
        assert_eq!(read_u32_le(&hdr, 0), RIM_TYPEMOUSE);
        assert_eq!(read_u32_le(&hdr, 4), 48);

        // 2. Left click packet: RI_MOUSE_LEFT_BUTTON_DOWN at +4 in RAWMOUSE (offset 28)
        let mut lbuf = [0u8; 48];
        let mut lsz = 48u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(handles[1].1, RID_INPUT, lbuf.as_mut_ptr(), &mut lsz, 24)
            },
            48
        );
        assert_eq!(read_u16_le(&lbuf, 28), RI_MOUSE_LEFT_BUTTON_DOWN);

        // 3. X1 side button packet: RI_MOUSE_BUTTON_4_DOWN
        let mut xbuf = [0u8; 48];
        let mut xsz = 48u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(handles[2].1, RID_INPUT, xbuf.as_mut_ptr(), &mut xsz, 24)
            },
            48
        );
        assert_eq!(read_u16_le(&xbuf, 28), RI_MOUSE_BUTTON_4_DOWN);

        // 4. Wheel packet: RI_MOUSE_WHEEL + usButtonData = 120 at +6 in RAWMOUSE (offset 30)
        let mut wbuf = [0u8; 48];
        let mut wsz = 48u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(handles[3].1, RID_INPUT, wbuf.as_mut_ptr(), &mut wsz, 24)
            },
            48
        );
        assert_eq!(read_u16_le(&wbuf, 28), RI_MOUSE_WHEEL);
        assert_eq!(read_u16_le(&wbuf, 30) as i16, 120);

        // 5. Keyboard packet: x64=40B, x86=32B
        let h_key = handles[4].1;
        let mut kbuf64 = [0u8; 40];
        let mut ksz64 = 40u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(h_key, RID_INPUT, kbuf64.as_mut_ptr(), &mut ksz64, 24)
            },
            40
        );
        assert_eq!(read_u32_le(&kbuf64, 0), RIM_TYPEKEYBOARD);
        assert_eq!(read_u32_le(&kbuf64, 4), 40);
        assert_eq!(read_u16_le(&kbuf64, 24), 30); // MakeCode
        assert_eq!(read_u16_le(&kbuf64, 26), 0); // RI_KEY_MAKE
        assert_eq!(read_u16_le(&kbuf64, 30), b'A' as u16); // VKey
        assert_eq!(read_u32_le(&kbuf64, 32), WM_KEYDOWN); // Message

        let mut kbuf32 = [0u8; 32];
        let mut ksz32 = 32u32;
        assert_eq!(
            unsafe {
                u32_get_raw_input_data(h_key, RID_INPUT, kbuf32.as_mut_ptr(), &mut ksz32, 16)
            },
            32
        );
        assert_eq!(read_u32_le(&kbuf32, 0), RIM_TYPEKEYBOARD);
        assert_eq!(read_u32_le(&kbuf32, 4), 32);
        assert_eq!(read_u16_le(&kbuf32, 22), b'A' as u16); // 16 + 6 = VKey

        // GetRawInputBuffer drains all 5 queued WM_INPUT messages
        let mut bsz = 0u32;
        assert_eq!(
            unsafe { u32_get_raw_input_buffer(ptr::null_mut(), &mut bsz, 24) },
            0
        );
        assert_eq!(bsz, 48);
        let mut ring_buf = vec![0u8; 512];
        let mut cap = ring_buf.len() as u32;
        assert_eq!(
            unsafe { u32_get_raw_input_buffer(ring_buf.as_mut_ptr(), &mut cap, 24) },
            5
        );
        // Queue should now contain 0 WM_INPUT messages
        assert_eq!(
            unsafe { u32_get_raw_input_buffer(ring_buf.as_mut_ptr(), &mut cap, 24) },
            0
        );

        // RIDEV_REMOVE unregisters Mouse (1, 2)
        let mut rem = [0u8; 16];
        rem[0..2].copy_from_slice(&1u16.to_le_bytes());
        rem[2..4].copy_from_slice(&2u16.to_le_bytes());
        rem[4..8].copy_from_slice(&RIDEV_REMOVE.to_le_bytes());
        assert_eq!(
            unsafe { u32_register_raw_input_devices(rem.as_ptr(), 1, 16) },
            1
        );
        let mut after_cnt = 0u32;
        assert_eq!(
            unsafe { u32_get_registered_raw_input_devices(ptr::null_mut(), &mut after_cnt, 16) },
            0
        );
        assert_eq!(after_cnt, 1);

        assert_eq!(u32_destroy_window(hwnd), 1);
        reset_raw_input_state();
    }

    #[test]
    fn get_async_key_state_fast_click_order_and_cursor_clip() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_raw_input_state();

        let hwnd = make_test_window("AsyncKeyAndClickTestClass", CS_DBLCLKS);
        let id = hwnd as usize;

        // Register raw mouse so we verify SetCursorPos doesn't corrupt raw deltas
        let mut rid = [0u8; 16];
        rid[0..2].copy_from_slice(&1u16.to_le_bytes());
        rid[2..4].copy_from_slice(&2u16.to_le_bytes());
        rid[8..16].copy_from_slice(&(id as u64).to_le_bytes());
        assert_eq!(
            unsafe { u32_register_raw_input_devices(rid.as_ptr(), 1, 16) },
            1
        );

        // Move to (100, 100), then recenter via SetCursorPos(500, 500), then move to (115, 105)
        with_user32(|st| {
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland
                .events
                .push_back(WindowEvent::PointerMotion { x: 100, y: 100 });
            let _ = drain_wayland_events_in_state(st, id);
        });
        assert_eq!(u32_set_cursor_pos(500, 500), 1);
        let mut pt = [0i32; 2];
        assert_eq!(unsafe { u32_get_cursor_pos(pt.as_mut_ptr()) }, 1);
        assert_eq!(pt, [500, 500]);

        with_user32(|st| {
            st.queue.clear();
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland
                .events
                .push_back(WindowEvent::PointerMotion { x: 115, y: 105 });
            let _ = drain_wayland_events_in_state(st, id);
        });
        let h_rel = with_user32(|st| {
            st.queue
                .iter()
                .find(|qm| qm.msg.message == WM_INPUT)
                .map(|qm| qm.msg.lparam as usize)
                .unwrap()
        });
        let mut rbuf = [0u8; 48];
        let mut rsz = 48u32;
        assert_eq!(
            unsafe { u32_get_raw_input_data(h_rel, RID_INPUT, rbuf.as_mut_ptr(), &mut rsz, 24) },
            48
        );
        // True delta is (115 - 100, 105 - 100) = (15, 5), NOT (115 - 500, 105 - 500)!
        assert_eq!(read_i32_le(&rbuf, 36), 15);
        assert_eq!(read_i32_le(&rbuf, 40), 5);

        // ClipCursor & GetClipCursor
        let clip = WinRect {
            left: 10,
            top: 20,
            right: 210,
            bottom: 120,
        };
        assert_eq!(unsafe { u32_clip_cursor(&clip) }, 1);
        let mut got_clip = WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        assert_eq!(unsafe { u32_get_clip_cursor(&mut got_clip) }, 1);
        assert_eq!(got_clip.left, 10);
        assert_eq!(got_clip.top, 20);
        assert_eq!(got_clip.right, 210);
        assert_eq!(got_clip.bottom, 120);
        assert_eq!(u32_set_cursor_pos(999, 999), 1);
        assert_eq!(unsafe { u32_get_cursor_pos(pt.as_mut_ptr()) }, 1);
        assert_eq!(pt, [209, 119]);
        assert_eq!(unsafe { u32_clip_cursor(ptr::null()) }, 1);

        // Fast press + release of VK_LBUTTON in a single Wayland batch:
        // 1) GetAsyncKeyState(VK_LBUTTON) sees bit 0 (0x0001) set after release, cleared on second read
        // 2) WM_LBUTTONDOWN is delivered BEFORE WM_LBUTTONUP with MK_LBUTTON (0x0001) set!
        with_user32(|st| {
            st.queue.clear();
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland.events.push_back(WindowEvent::PointerButton {
                x: 50,
                y: 60,
                button: 0x110,
                pressed: true,
                serial: 10,
            });
            win.wayland.events.push_back(WindowEvent::PointerButton {
                x: 50,
                y: 60,
                button: 0x110,
                pressed: false,
                serial: 11,
            });
        });

        // GetAsyncKeyState polls events on current thread, sees latched press bit 0 (even though now up)
        let ks_after_fast_click = u32_get_async_key_state(0x01) as u16;
        assert_eq!(ks_after_fast_click & 0x0001, 0x0001);
        assert_eq!(ks_after_fast_click & 0x8000, 0x0000);
        // Second call clears bit 0
        assert_eq!(u32_get_async_key_state(0x01), 0);

        // Now pump PeekMessageW and confirm WM_LBUTTONDOWN arrives BEFORE WM_LBUTTONUP!
        let mut msg = WinMsg {
            hwnd: ptr::null_mut(),
            message: 0,
            _pad0: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            _pad1: 0,
        };
        let mut button_msgs = Vec::new();
        while unsafe { u32_peek_message_w(&mut msg, ptr::null_mut(), 0, 0, 1) } != 0 {
            if msg.message == WM_LBUTTONDOWN || msg.message == WM_LBUTTONUP {
                button_msgs.push((msg.message, msg.wparam));
            }
        }
        assert_eq!(button_msgs.len(), 2);
        assert_eq!(button_msgs[0].0, WM_LBUTTONDOWN);
        assert_eq!(button_msgs[0].1 & 0x0001, 0x0001); // MK_LBUTTON set on DOWN!
        assert_eq!(button_msgs[1].0, WM_LBUTTONUP);
        assert_eq!(button_msgs[1].1 & 0x0001, 0x0000);

        // Held VK_LBUTTON sets both bit 15 (0x8000) and bit 0 (0x0001)
        with_user32(|st| {
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland.events.push_back(WindowEvent::PointerButton {
                x: 50,
                y: 60,
                button: 0x110,
                pressed: true,
                serial: 12,
            });
        });
        let ks_held = u32_get_async_key_state(0x01) as u16;
        assert_eq!(ks_held, 0x8001);
        // Subsequent poll while still held keeps bit 15 and clears bit 0
        assert_eq!(u32_get_async_key_state(0x01) as u16, 0x8000);

        // Verify MapWindowPoints matches ClientToScreen when root has non-zero screen_x/screen_y
        with_user32(|st| {
            let win = st.windows.get_mut(&id).unwrap();
            win.screen_x = 120;
            win.screen_y = 60;
        });
        let mut p1 = [30i32, 40i32];
        let mut p2 = [30i32, 40i32];
        assert_eq!(unsafe { u32_client_to_screen(hwnd, p1.as_mut_ptr()) }, 1);
        assert_ne!(
            unsafe { u32_map_window_points(hwnd, ptr::null_mut(), p2.as_mut_ptr(), 1) },
            0
        );
        assert_eq!(p1, [150, 100]);
        assert_eq!(p2, p1);

        // Verify all new shims resolve
        for sym in [
            "RegisterRawInputDevices",
            "GetRegisteredRawInputDevices",
            "GetRawInputDeviceList",
            "GetRawInputDeviceInfoA",
            "GetRawInputDeviceInfoW",
            "GetRawInputData",
            "GetRawInputBuffer",
            "DefRawInputProc",
            "GetAsyncKeyState",
            "SetCursorPos",
            "ClipCursor",
            "GetClipCursor",
        ] {
            assert!(
                resolve_user32_shim("USER32.dll", sym).is_some(),
                "missing shim for {sym}"
            );
        }

        assert_eq!(u32_destroy_window(hwnd), 1);
        reset_raw_input_state();
    }

    #[test]
    fn scaled_swapchain_maps_surface_pointer_to_present_coords() {
        let _guard = USER32_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_raw_input_state();
        let hwnd = make_test_window("ScaleTestWnd", 0);
        let id = hwnd as usize;
        with_user32(|st| {
            let win = st.windows.get_mut(&id).unwrap();
            win.wayland.resize(2560, 1392);
        });

        // 1:1 window (present_w == 0): coordinates pass through unchanged
        with_user32(|st| {
            let win = st.windows.get(&id).unwrap();
            assert_eq!(scale_surface_to_present(win, 1280, 696), (1280, 696));
        });

        // Viewport-scaled 1920x1080 swapchain on 2560x1392 surface
        with_user32(|st| {
            let win = st.windows.get_mut(&id).unwrap();
            win.present_w = 1920;
            win.present_h = 1080;
            assert_eq!(scale_surface_to_present(win, 0, 0), (0, 0));
            assert_eq!(scale_surface_to_present(win, 1280, 696), (960, 540));
            assert_eq!(scale_surface_to_present(win, 2560, 1392), (1920, 1080));
            win.wayland
                .events
                .push_back(WindowEvent::PointerMotion { x: 1280, y: 696 });
        });
        let mut msg = WinMsg {
            hwnd: ptr::null_mut(),
            message: 0,
            _pad0: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            _pad1: 0,
        };
        let mut got_move = None;
        while unsafe { u32_peek_message_w(&mut msg, ptr::null_mut(), 0, 0, 1) } != 0 {
            if msg.message == WM_MOUSEMOVE {
                got_move = Some((msg.pt_x, msg.pt_y, msg.lparam));
            }
        }
        assert_eq!(got_move, Some((960, 540, ((540isize) << 16) | 960isize)));

        assert_eq!(u32_destroy_window(hwnd), 1);
        reset_raw_input_state();
    }
}
