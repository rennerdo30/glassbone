//! Rootless (seamless) per-HWND Wayland presenter for Glassbone.
//!
//! Reads the live Win32 top-level window inventory published by the Session-1
//! desktop observer (`/run/glassbone/wm_state.bin`) and creates one native
//! borderless Wayland `xdg_toplevel` (with `CLIENT_SIDE` decoration mode so
//! KDE/Wayland never draws a second outer titlebar) per visible Win32 window,
//! plus anchored `xdg_popup` surfaces for menus, dropdowns, and tooltips.
//!
//! Unoccluded window pixels are copied directly from `/dev/glassbone`'s zero-copy
//! `cdd.dll` framebuffer at 60 FPS; occluded regions retain each window's own
//! clean backing pixels (seeded via `PrintWindow` if born occluded) so overlapping
//! Win32 windows never bleed into each other's Wayland surfaces.

use crate::clipboard::{self, Clipboard};
use crate::display::{MappedFb, ShmSlot, mouse_event};
use crate::presenter::{Events, Frames, View};
use crate::seat::{self, Keyboard, Mouse};
use crate::wayland::{self, Wire, push_str, read_str, read_u32, remaining_ms};
use glassbone_uapi::{
    GB_MOUSE_MOVE_RELATIVE, GB_WM_CAPTURE_CAP, GB_WM_CAPTURE_OFFSET, GB_WM_CMD_ACTIVATE,
    GB_WM_CMD_CAPTURE, GB_WM_CMD_CLOSE, GB_WM_CMD_NCHITTEST, GB_WM_CMD_RESIZE, GB_WM_CMD_RESTORE,
    GB_WM_FLAG_ICONIC, GB_WM_FLAG_POPUP, GB_WM_FLAG_RESIZABLE, GB_WM_MAGIC, GB_WM_MAX_WINDOWS,
    GB_WM_SHM_SIZE, GB_WM_VERSION, GB_WM_WINDOWS_OFFSET, GLASSBONE_WM_SHM_PATH, GbInputEvent,
    GbWmHeader, GbWmWindow, fixed_bytes_to_str,
};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_int, c_void};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering, fence};
use std::thread;
use std::time::{Duration, Instant};

const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 0x01;
const WL_SHM_FORMAT_XRGB8888: u32 = 1;

// Occluded-window capture pacing. The publisher bounds PrintWindow at 400ms.
const CAPTURE_ACK_TIMEOUT_MS: u64 = 700;
const CAPTURE_RETRY_MIN: Duration = Duration::from_millis(250);
const CAPTURE_RETRY_MAX: Duration = Duration::from_secs(4);

// Win32 WM_NCHITTEST return values
const HTCLIENT: i32 = 1;
const HTCAPTION: i32 = 2;
const HTLEFT: i32 = 10;
const HTRIGHT: i32 = 11;
const HTTOP: i32 = 12;
const HTTOPLEFT: i32 = 13;
const HTTOPRIGHT: i32 = 14;
const HTBOTTOM: i32 = 15;
const HTBOTTOMLEFT: i32 = 16;
const HTBOTTOMRIGHT: i32 = 17;

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

pub struct WmShm {
    _file: File,
    publisher_pid: u32,
    last_seq: u32,
    last_publish: Instant,
    ptr: *mut u8,
    len: usize,
}

#[derive(Clone)]
struct WinInfo {
    hwnd: u64,
    owner_hwnd: u64,
    pid: u32,
    flags: u32,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    title: String,
    class_name: String,
}

struct WmSnapshot {
    publisher_pid: u32,
    seq: u32,
    foreground_hwnd: u64,
    windows: Vec<WinInfo>,
}

impl WmShm {
    // File presence and a plausible header are insufficient. A previous
    // publisher may have died leaving a complete inventory on disk.
    pub fn open_live(required: bool) -> Option<Self> {
        let until = Instant::now() + Duration::from_millis(if required { 2000 } else { 300 });
        let mut previous = None;
        let mut wm = None;
        while Instant::now() < until {
            if wm.is_none() {
                wm = Self::try_open();
                if !required && wm.is_none() {
                    return None;
                }
            }
            if let Some(snap) = wm.as_ref().and_then(Self::read_snapshot) {
                if previous.is_some_and(|(pid, seq)| snap.publisher_pid == pid && snap.seq != seq) {
                    let mut live = wm?;
                    live.publisher_pid = snap.publisher_pid;
                    live.last_seq = snap.seq;
                    live.last_publish = Instant::now();
                    return Some(live);
                }
                previous = Some((snap.publisher_pid, snap.seq));
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }

    fn next_snapshot(&mut self) -> Result<Option<WmSnapshot>, String> {
        let snap = self.read_snapshot();
        if let Some(s) = &snap {
            if self.publisher_pid != s.publisher_pid {
                return Err("window publisher changed".into());
            }
            if self.last_seq != s.seq {
                self.last_seq = s.seq;
                self.last_publish = Instant::now();
            }
        }
        if self.last_publish.elapsed() >= Duration::from_secs(2) {
            return Err("window publisher stopped updating".into());
        }
        Ok(snap)
    }

    fn try_open() -> Option<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(GLASSBONE_WM_SHM_PATH)
            .ok()?;
        Self::map(file)
    }

    fn map(file: File) -> Option<Self> {
        let meta = file.metadata().ok()?;
        if (meta.len() as usize) < GB_WM_SHM_SIZE {
            return None;
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                GB_WM_SHM_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == usize::MAX as *mut c_void || ptr.is_null() {
            return None;
        }
        let hdr = unsafe { ptr::read_volatile(ptr.cast::<GbWmHeader>()) };
        if hdr.magic != GB_WM_MAGIC || hdr.version != GB_WM_VERSION {
            unsafe {
                munmap(ptr, GB_WM_SHM_SIZE);
            }
            return None;
        }
        Some(Self {
            _file: file,
            publisher_pid: 0,
            last_seq: 0,
            last_publish: Instant::now(),
            ptr: ptr as *mut u8,
            len: GB_WM_SHM_SIZE,
        })
    }

    fn hdr_ptr(&self) -> *const GbWmHeader {
        self.ptr.cast::<GbWmHeader>()
    }

    fn hdr_mut_ptr(&mut self) -> *mut GbWmHeader {
        self.ptr.cast::<GbWmHeader>()
    }

    fn read_hdr(&self) -> GbWmHeader {
        unsafe { ptr::read_volatile(self.hdr_ptr()) }
    }

    fn atomic_u32_at(&self, byte_off: usize) -> &AtomicU32 {
        unsafe { &*(self.ptr.add(byte_off) as *const AtomicU32) }
    }

    fn read_snapshot(&self) -> Option<WmSnapshot> {
        for _ in 0..8 {
            let seq_ptr = self.atomic_u32_at(core::mem::offset_of!(GbWmHeader, state_seq));
            let seq1 = seq_ptr.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                thread::yield_now();
                continue;
            }
            let hdr = self.read_hdr();
            if hdr.magic != GB_WM_MAGIC
                || hdr.version != GB_WM_VERSION
                || hdr.agent_pid == 0
                || hdr.window_count as usize > GB_WM_MAX_WINDOWS
            {
                return None;
            }
            let count = hdr.window_count as usize;
            let fg = hdr.foreground_hwnd;
            let mut windows = Vec::with_capacity(count);
            for i in 0..count {
                let w = unsafe {
                    ptr::read_volatile(
                        self.ptr
                            .add(GB_WM_WINDOWS_OFFSET + i * core::mem::size_of::<GbWmWindow>())
                            .cast::<GbWmWindow>(),
                    )
                };
                windows.push(WinInfo {
                    hwnd: w.hwnd,
                    owner_hwnd: w.owner_hwnd,
                    pid: w.pid,
                    flags: w.flags,
                    left: w.left,
                    top: w.top,
                    right: w.right,
                    bottom: w.bottom,
                    title: fixed_bytes_to_str(&w.title).to_string(),
                    class_name: fixed_bytes_to_str(&w.class_name).to_string(),
                });
            }
            fence(Ordering::Acquire);
            let seq2 = seq_ptr.load(Ordering::Acquire);
            if seq1 == seq2 {
                return Some(WmSnapshot {
                    publisher_pid: hdr.agent_pid,
                    seq: seq2,
                    foreground_hwnd: fg,
                    windows,
                });
            }
        }
        None
    }

    fn send_cmd(
        &mut self,
        op: u32,
        hwnd: u64,
        arg0: i32,
        arg1: i32,
        timeout_ms: u64,
    ) -> Option<i32> {
        let cmd_seq_off = core::mem::offset_of!(GbWmHeader, cmd_seq);
        let ack_seq_off = core::mem::offset_of!(GbWmHeader, cmd_ack_seq);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        // One mailbox slot: a late acknowledgement of an earlier command that
        // timed out still owns it. Wait for it within this command's budget
        // instead of failing every later command for the session.
        let cur_seq = loop {
            let cur = self.atomic_u32_at(cmd_seq_off).load(Ordering::Acquire);
            if cur == self.atomic_u32_at(ack_seq_off).load(Ordering::Acquire) {
                break cur;
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(1));
        };
        let hp = self.hdr_mut_ptr();
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).cmd_op), op);
            ptr::write_volatile(ptr::addr_of_mut!((*hp).cmd_hwnd), hwnd);
            ptr::write_volatile(ptr::addr_of_mut!((*hp).cmd_arg0), arg0);
            ptr::write_volatile(ptr::addr_of_mut!((*hp).cmd_arg1), arg1);
            ptr::write_volatile(ptr::addr_of_mut!((*hp).cmd_result), 0);
        }
        let next_seq = cur_seq.wrapping_add(1).max(1);
        let cmd_seq_atom = self.atomic_u32_at(cmd_seq_off);
        let ack_seq_atom = self.atomic_u32_at(ack_seq_off);
        cmd_seq_atom.store(next_seq, Ordering::Release);

        while Instant::now() < deadline {
            if ack_seq_atom.load(Ordering::Acquire) == next_seq {
                return Some(unsafe {
                    ptr::read_volatile(ptr::addr_of!((*self.hdr_ptr()).cmd_result))
                });
            }
            thread::sleep(Duration::from_millis(1));
        }
        None
    }

    /// Window-management commands are best effort. A slow or wedged target
    /// window must never tear down the presenter; publisher liveness is judged
    /// solely by `next_snapshot`.
    fn command(&mut self, op: u32, hwnd: u64, x: i32, y: i32) -> Option<i32> {
        let res = self.send_cmd(op, hwnd, x, y, 120);
        if res.is_none() {
            eprintln!("[seamless] command {op} hwnd=0x{hwnd:x} not acknowledged within 120ms");
        }
        res
    }

    fn capture_into(&mut self, hwnd: u64, dst: &mut [u8], expect_w: u32, expect_h: u32) -> bool {
        let previous = unsafe { ptr::read_volatile(ptr::addr_of!((*self.hdr_ptr()).cap_seq)) };
        // The publisher abandons an unanswered PrintWindow after 400ms, so a
        // longer wait only starves the Wayland loop (missed xdg_wm_base pings
        // make the compositor grey out every window as "Not Responding").
        let send_res = self.send_cmd(GB_WM_CMD_CAPTURE, hwnd, 0, 0, CAPTURE_ACK_TIMEOUT_MS);
        let Some(res) = send_res else {
            eprintln!(
                "[seamless] capture_into hwnd=0x{hwnd:x} {expect_w}x{expect_h} timed out (prev_seq={previous})"
            );
            return false;
        };
        if res == 0 {
            eprintln!(
                "[seamless] capture_into hwnd=0x{hwnd:x} {expect_w}x{expect_h} returned 0 (prev_seq={previous})"
            );
            return false;
        }
        let h = self.read_hdr();
        if h.cap_hwnd != hwnd
            || h.cap_width != expect_w
            || h.cap_height != expect_h
            || h.cap_seq == previous
        {
            eprintln!(
                "[seamless] capture_into hwnd=0x{hwnd:x} mismatch got hwnd=0x{:x} {}x{} seq={} (expect {}x{} prev={previous})",
                h.cap_hwnd, h.cap_width, h.cap_height, h.cap_seq, expect_w, expect_h
            );
            return false;
        }
        let cw = expect_w as usize;
        let ch = expect_h as usize;
        let src_stride = h.cap_stride as usize;
        let dst_stride = expect_w as usize * 4;
        if src_stride < dst_stride
            || src_stride
                .checked_mul(ch)
                .is_none_or(|n| n > GB_WM_CAPTURE_CAP)
        {
            eprintln!(
                "[seamless] capture_into hwnd=0x{hwnd:x} invalid stride src={src_stride} dst={dst_stride} ch={ch}"
            );
            return false;
        }
        let src = unsafe {
            std::slice::from_raw_parts(self.ptr.add(GB_WM_CAPTURE_OFFSET), GB_WM_CAPTURE_CAP)
        };
        for y in 0..ch {
            let srow = &src[y * src_stride..y * src_stride + cw * 4];
            let drow = &mut dst[y * dst_stride..y * dst_stride + cw * 4];
            for (d, s) in drow
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(srow.as_chunks::<4>().0)
            {
                *d = [s[0], s[1], s[2], 0xff];
            }
        }
        true
    }
}

impl Drop for WmShm {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                munmap(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

struct RootlessWin {
    is_popup: bool,
    pid: u32,
    surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    xdg_popup_id: u32,
    deco_id: u32,
    configured: bool,
    frame_cb_id: u32,
    frame_pending: bool,
    frames: Frames,
    last_capture: Option<Instant>,
    capture_backoff: Duration,
    left: i32,
    top: i32,
    width: u32,
    height: u32,
    flags: u32,
    title: String,
    was_iconic: bool,
    has_clean_pixels: bool,
    dirty: bool,
    last_occluders: Vec<(i32, i32, i32, i32)>,
    back_pixels: Vec<u8>,
    slots: [ShmSlot; 2],
    pending_resize: Option<(u32, u32)>,
    pending_close: bool,
    pending_activate: bool,
    pending_restore: bool,
}

enum PendingAction {
    Input(u32, GbInputEvent),
    PointerDown {
        surface_id: u32,
        position: (i32, i32),
        serial: u32,
        time: u32,
        button: u32,
    },
    PointerUp {
        surface_id: u32,
        position: (i32, i32),
        button: u32,
    },
    ActivateSurface(u32),
}

struct RootlessWl {
    wire: Wire,
    compositor_id: u32,
    compositor_ver: u32,
    shm_id: u32,
    xdg_wm_base_id: u32,
    deco_mgr_id: u32,
    seat_id: u32,
    seat_ver: u32,
    data_mgr_id: u32,
    clipboard: Clipboard,
    pointer_id: u32,
    keyboard_id: u32,
    registry_id: u32,
    sync_cb_id: u32,
    sync_done: bool,
    fb_width: u32,
    fb_height: u32,
    keyboard_surface: u32,
    pointer_surface: u32,
    pointer_x: i32,
    pointer_y: i32,
    keyboard: Keyboard,
    mouse: Mouse,
    windows: HashMap<u64, RootlessWin>,
    surface_to_hwnd: HashMap<u32, u64>,
    xdg_surf_to_hwnd: HashMap<u32, u64>,
    toplevel_to_hwnd: HashMap<u32, u64>,
    popup_to_hwnd: HashMap<u32, u64>,
    frame_cb_to_hwnd: HashMap<u32, u64>,
    buf_to_hwnd: HashMap<u32, u64>,
    actions: Vec<PendingAction>,
    last_caption_click: (u64, u32),
}

impl RootlessWl {
    fn connect(fb_w: u32, fb_h: u32) -> Result<Self, String> {
        let mut s = Self {
            wire: Wire::connect()?,
            compositor_id: 0,
            compositor_ver: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            deco_mgr_id: 0,
            seat_id: 0,
            seat_ver: 0,
            data_mgr_id: 0,
            clipboard: Clipboard::default(),
            pointer_id: 0,
            keyboard_id: 0,
            registry_id: 0,
            sync_cb_id: 0,
            sync_done: false,
            fb_width: fb_w.max(1),
            fb_height: fb_h.max(1),
            keyboard_surface: 0,
            pointer_surface: 0,
            pointer_x: 0,
            pointer_y: 0,
            keyboard: Keyboard::default(),
            mouse: Mouse::default(),
            windows: HashMap::new(),
            surface_to_hwnd: HashMap::new(),
            xdg_surf_to_hwnd: HashMap::new(),
            toplevel_to_hwnd: HashMap::new(),
            popup_to_hwnd: HashMap::new(),
            frame_cb_to_hwnd: HashMap::new(),
            buf_to_hwnd: HashMap::new(),
            actions: Vec::new(),
            last_caption_click: (0, 0),
        };
        s.registry_id = s.wire.new_id();
        s.wire.send(wayland::DISPLAY, 1, &[s.registry_id], None)?;
        s.roundtrip()?;
        if s.compositor_id == 0 || s.shm_id == 0 || s.xdg_wm_base_id == 0 {
            return Err("Wayland compositor missing wl_compositor/wl_shm/xdg_wm_base".to_string());
        }
        s.clipboard.attach(&mut s.wire, s.data_mgr_id, s.seat_id)?;
        // Second roundtrip so wl_seat::capabilities arrives and binds pointer/keyboard.
        s.roundtrip()?;
        Ok(s)
    }

    fn bind_global(&self, name: u32, iface: &str, ver: u32, new_id: u32) -> Result<(), String> {
        let mut p = Vec::new();
        p.push(name);
        push_str(&mut p, iface);
        p.push(ver);
        p.push(new_id);
        self.wire.send(self.registry_id, 0, &p, None)
    }

    fn roundtrip(&mut self) -> Result<(), String> {
        let cb = self.wire.new_id();
        self.sync_cb_id = cb;
        self.sync_done = false;
        self.wire.send(wayland::DISPLAY, 0, &[cb], None)?;
        let deadline = Instant::now() + wayland::PATIENCE;
        while !self.sync_done {
            self.poll_and_dispatch(remaining_ms(deadline)?)?;
        }
        Ok(())
    }

    fn poll_and_dispatch(&mut self, timeout_ms: c_int) -> Result<(), String> {
        self.wire.receive(timeout_ms)?;
        while let Some(event) = self.wire.next_event()? {
            self.handle_event(event.sender, event.opcode, &event.payload)?;
        }
        Ok(())
    }

    fn inject(
        &self,
        fb: &MappedFb,
        events: &mut Events<'_>,
        surface: u32,
        ev: GbInputEvent,
    ) -> Result<(), String> {
        let hwnd = self.surface_to_hwnd.get(&surface);
        match hwnd.and_then(|hwnd| self.windows.get(hwnd)) {
            Some(win) => fb.inject_input(ev, &win.frames, events),
            // Alt+F4: the window is gone before the keys come up.
            None => fb.inject(ev).map(drop),
        }
    }

    fn pointer_to_win32_abs(
        &self,
        surface_id: u32,
        sx: i32,
        sy: i32,
    ) -> Option<(i32, i32, i32, i32)> {
        let hwnd = *self.surface_to_hwnd.get(&surface_id)?;
        let win = self.windows.get(&hwnd)?;
        let wx = win.left.saturating_add(sx);
        let wy = win.top.saturating_add(sy);
        let max_x = (self.fb_width.saturating_sub(1)).max(1) as i64;
        let max_y = (self.fb_height.saturating_sub(1)).max(1) as i64;
        let dx = (wx.clamp(0, max_x as i32) as i64 * 65535 / max_x) as i32;
        let dy = (wy.clamp(0, max_y as i32) as i64 * 65535 / max_y) as i32;
        Some((wx, wy, dx, dy))
    }

    fn push_mouse_move(&mut self) {
        if let Some((_, _, dx, dy)) =
            self.pointer_to_win32_abs(self.pointer_surface, self.pointer_x, self.pointer_y)
        {
            let event = mouse_event(0, (dx, dy));
            self.actions
                .push(PendingAction::Input(self.pointer_surface, event));
        }
    }

    fn push_wheel(&mut self) {
        let turned = self.mouse.turned();
        let surface = self.pointer_surface;
        let Some((_, _, dx, dy)) =
            self.pointer_to_win32_abs(surface, self.pointer_x, self.pointer_y)
        else {
            return;
        };
        self.actions.extend(turned.map(|(wheel, far)| {
            let event = GbInputEvent {
                button_data: far,
                ..mouse_event(wheel, (dx, dy))
            };
            PendingAction::Input(surface, event)
        }));
    }

    /// Buttons change at a place of a surface, or just where the pointer is when the surface is gone.
    fn buttons_at(&self, surface: u32, (x, y): (i32, i32), buttons: u16) -> Option<GbInputEvent> {
        let at = self.pointer_to_win32_abs(surface, x, y);
        (buttons != 0).then(|| match at {
            Some((_, _, dx, dy)) => mouse_event(buttons, (dx, dy)),
            None => GbInputEvent {
                flags: GB_MOUSE_MOVE_RELATIVE,
                ..mouse_event(buttons, (0, 0))
            },
        })
    }

    fn handle_event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> Result<(), String> {
        if sender == wayland::DISPLAY {
            if opcode == 0 {
                let obj = read_u32(payload, 0).unwrap_or(0);
                let code = read_u32(payload, 4).unwrap_or(0);
                let msg = read_str(payload, 8).map(|(s, _)| s).unwrap_or_default();
                return Err(format!("wayland error obj={obj} code={code}: {msg}"));
            }
            return Ok(());
        }

        if sender == self.registry_id && opcode == 0 {
            if let Some(name) = read_u32(payload, 0)
                && let Some((iface, next_off)) = read_str(payload, 4)
                && let Some(ver) = read_u32(payload, next_off)
            {
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id == 0 => {
                        let bv = ver.min(4);
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, bv, id)?;
                        self.compositor_id = id;
                        self.compositor_ver = bv;
                    }
                    "wl_shm" if self.shm_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.shm_id = id;
                    }
                    "xdg_wm_base" if self.xdg_wm_base_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, ver.min(2), id)?;
                        self.xdg_wm_base_id = id;
                    }
                    "zxdg_decoration_manager_v1" if self.deco_mgr_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.deco_mgr_id = id;
                    }
                    "wl_seat" if self.seat_id == 0 => {
                        let bv = ver.min(seat::VERSION);
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, bv, id)?;
                        self.seat_id = id;
                        self.seat_ver = bv;
                    }
                    clipboard::INTERFACE if self.data_mgr_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, ver.min(clipboard::VERSION), id)?;
                        self.data_mgr_id = id;
                    }
                    _ => {}
                }
            }
            return Ok(());
        }

        if self
            .clipboard
            .event(&mut self.wire, sender, opcode, payload)?
        {
            return Ok(());
        }

        if sender == self.sync_cb_id && opcode == 0 {
            self.sync_done = true;
            return Ok(());
        }

        if sender == self.xdg_wm_base_id && opcode == 0 {
            if let Some(serial) = read_u32(payload, 0) {
                self.wire.send(self.xdg_wm_base_id, 3, &[serial], None)?;
            }
            return Ok(());
        }

        if let Some(&hwnd) = self.xdg_surf_to_hwnd.get(&sender) {
            if opcode == 0
                && let Some(serial) = read_u32(payload, 0)
            {
                self.wire.send(sender, 4, &[serial], None)?;
                if let Some(w) = self.windows.get_mut(&hwnd) {
                    w.configured = true;
                    w.dirty = true;
                }
            }
            return Ok(());
        }

        if let Some(&hwnd) = self.toplevel_to_hwnd.get(&sender) {
            if opcode == 0 && payload.len() >= 12 {
                // xdg_toplevel::configure(width, height, states_array)
                let cw = read_u32(payload, 0).unwrap_or(0);
                let ch = read_u32(payload, 4).unwrap_or(0);
                let states_bytes = read_u32(payload, 8).unwrap_or(0) as usize;
                let mut activated = false;
                let mut off = 12usize;
                while off + 4 <= payload.len() && off < 12 + states_bytes {
                    if read_u32(payload, off) == Some(4) {
                        activated = true;
                    }
                    off += 4;
                }
                if let Some(w) = self.windows.get_mut(&hwnd) {
                    if cw > 0
                        && ch > 0
                        && (cw != w.width || ch != w.height)
                        && (w.flags & GB_WM_FLAG_RESIZABLE) != 0
                    {
                        w.pending_resize = Some((cw, ch));
                    }
                    if activated {
                        if w.was_iconic {
                            w.pending_restore = true;
                        } else {
                            w.pending_activate = true;
                        }
                    }
                }
            } else if opcode == 1 {
                // xdg_toplevel::close
                if let Some(w) = self.windows.get_mut(&hwnd) {
                    w.pending_close = true;
                }
            }
            return Ok(());
        }

        if let Some(&hwnd) = self.popup_to_hwnd.get(&sender) {
            if opcode == 1 {
                // xdg_popup::popup_done -> dismiss in Win32 via Escape or close
                if let Some(w) = self.windows.get_mut(&hwnd) {
                    w.pending_close = true;
                }
            }
            return Ok(());
        }

        if let Some(hwnd) = self.frame_cb_to_hwnd.remove(&sender) {
            if opcode == 0
                && payload.len() == 4
                && let Some(w) = self.windows.get_mut(&hwnd)
                && w.frame_cb_id == sender
            {
                w.frame_pending = false;
            }
            return Ok(());
        }

        if let Some(&hwnd) = self.buf_to_hwnd.get(&sender) {
            if opcode == 0
                && payload.is_empty()
                && let Some(w) = self.windows.get_mut(&hwnd)
            {
                for slot in &mut w.slots {
                    if slot.buffer_id == sender {
                        slot.busy = false;
                    }
                }
            }
            return Ok(());
        }

        if sender == self.seat_id && self.seat_id != 0 && opcode == 0 {
            if let Some(caps) = read_u32(payload, 0) {
                if (caps & 1) != 0 && self.pointer_id == 0 {
                    let id = self.wire.new_id();
                    self.wire.send(self.seat_id, 0, &[id], None)?;
                    self.pointer_id = id;
                }
                if (caps & 2) != 0 && self.keyboard_id == 0 {
                    let id = self.wire.new_id();
                    self.wire.send(self.seat_id, 1, &[id], None)?;
                    self.keyboard_id = id;
                }
            }
            return Ok(());
        }

        if sender == self.pointer_id && self.pointer_id != 0 {
            match opcode {
                0 if payload.len() >= 16 => {
                    // wl_pointer::enter(serial, surface, x_fixed, y_fixed)
                    self.pointer_surface = read_u32(payload, 4).unwrap_or(0);
                    self.pointer_x = read_u32(payload, 8).unwrap_or(0) as i32 >> 8;
                    self.pointer_y = read_u32(payload, 12).unwrap_or(0) as i32 >> 8;
                    self.push_mouse_move();
                }
                1 => {
                    // wl_pointer::leave
                    let left_surf = read_u32(payload, 4).unwrap_or(0);
                    let up = self.mouse.leave();
                    let place = (self.pointer_x, self.pointer_y);
                    if let Some(event) = self.buttons_at(left_surf, place, up) {
                        self.actions.push(PendingAction::Input(left_surf, event));
                    }
                    if self.pointer_surface == left_surf {
                        self.pointer_surface = 0;
                    }
                }
                2 if payload.len() >= 12 => {
                    // wl_pointer::motion(time, x_fixed, y_fixed)
                    self.pointer_x = read_u32(payload, 4).unwrap_or(0) as i32 >> 8;
                    self.pointer_y = read_u32(payload, 8).unwrap_or(0) as i32 >> 8;
                    self.push_mouse_move();
                }
                3 if payload.len() >= 16 => {
                    // wl_pointer::button(serial, time, button, state)
                    let serial = read_u32(payload, 0).unwrap_or(0);
                    self.clipboard.clicked(serial);
                    let time = read_u32(payload, 4).unwrap_or(0);
                    let btn = read_u32(payload, 8).unwrap_or(0);
                    let pressed = read_u32(payload, 12).unwrap_or(0) == 1;
                    if pressed {
                        self.actions.push(PendingAction::PointerDown {
                            surface_id: self.pointer_surface,
                            position: (self.pointer_x, self.pointer_y),
                            serial,
                            time,
                            button: btn,
                        });
                    } else {
                        self.actions.push(PendingAction::PointerUp {
                            surface_id: self.pointer_surface,
                            position: (self.pointer_x, self.pointer_y),
                            button: btn,
                        });
                    }
                }
                4 | 8 | 9 => {
                    self.mouse.turn(opcode, payload);
                    if self.seat_ver < 5 {
                        self.push_wheel();
                    }
                }
                5 => self.push_wheel(),
                _ => {}
            }
            return Ok(());
        }

        if sender == self.keyboard_id && self.keyboard_id != 0 {
            if let Some(serial) = seat::serial(opcode, payload) {
                self.clipboard.focus(serial);
            }
            let before = self.keyboard_surface;
            match opcode {
                0 => drop(self.wire.take_file()), // the keymap
                1 => {
                    // wl_keyboard::enter(serial, surface, keys)
                    self.keyboard_surface = read_u32(payload, 4).unwrap_or(0);
                    if self.keyboard_surface != 0 {
                        let to = PendingAction::ActivateSurface(self.keyboard_surface);
                        self.actions.push(to);
                    }
                }
                // wl_keyboard::leave(serial, surface)
                2 => self.keyboard_surface = 0,
                _ => {}
            }
            let surface = before.max(self.keyboard_surface);
            let events = self.keyboard.event(opcode, payload);
            self.actions.extend(
                events
                    .into_iter()
                    .map(|event| PendingAction::Input(surface, event)),
            );
            return Ok(());
        }

        Ok(())
    }

    fn alloc_slots_for_window(
        &mut self,
        hwnd: u64,
        width: u32,
        height: u32,
    ) -> Result<[ShmSlot; 2], String> {
        let stride = width * 4;
        let len = (stride as usize) * (height as usize);
        let mut s0 = ShmSlot::new(len)?;
        let mut s1 = ShmSlot::new(len)?;
        for slot in [&mut s0, &mut s1] {
            let pool_id = self.wire.new_id();
            self.wire
                .send(self.shm_id, 0, &[pool_id, slot.len as u32], Some(slot.fd))?;
            let buf_id = self.wire.new_id();
            self.wire.send(
                pool_id,
                0,
                &[buf_id, 0, width, height, stride, WL_SHM_FORMAT_XRGB8888],
                None,
            )?;
            slot.pool_id = pool_id;
            slot.buffer_id = buf_id;
            self.buf_to_hwnd.insert(buf_id, hwnd);
        }
        Ok([s0, s1])
    }

    fn destroy_slots(&mut self, slots: &[ShmSlot; 2]) -> Result<(), String> {
        for slot in slots {
            if slot.buffer_id != 0 {
                self.buf_to_hwnd.remove(&slot.buffer_id);
                self.wire.send(slot.buffer_id, 0, &[], None)?;
            }
            if slot.pool_id != 0 {
                self.wire.send(slot.pool_id, 1, &[], None)?;
            }
        }
        Ok(())
    }

    fn create_window(&mut self, info: &WinInfo, w: u32, h: u32) -> Result<(), String> {
        let surface_id = self.wire.new_id();
        self.wire.send(self.compositor_id, 0, &[surface_id], None)?;

        let xdg_surface_id = self.wire.new_id();
        self.wire
            .send(self.xdg_wm_base_id, 2, &[xdg_surface_id, surface_id], None)?;

        // Check if this window should be an anchored xdg_popup.
        let parent_info = if (info.flags & GB_WM_FLAG_POPUP) != 0 {
            let by_owner = if info.owner_hwnd != 0 {
                self.windows
                    .get(&info.owner_hwnd)
                    .filter(|p| !p.is_popup && p.configured)
                    .map(|p| (p.xdg_surface_id, p.left, p.top))
            } else {
                None
            };
            by_owner
                .or_else(|| {
                    self.windows
                        .values()
                        .find(|p| !p.is_popup && p.configured && p.pid == info.pid)
                        .map(|p| (p.xdg_surface_id, p.left, p.top))
                })
                .or_else(|| {
                    self.windows
                        .values()
                        .find(|p| !p.is_popup && p.configured)
                        .map(|p| (p.xdg_surface_id, p.left, p.top))
                })
        } else {
            None
        };

        let mut xdg_toplevel_id = 0u32;
        let mut xdg_popup_id = 0u32;
        let mut deco_id = 0u32;
        let is_popup;

        if let Some((parent_xdg_surf, parent_left, parent_top)) = parent_info {
            is_popup = true;
            let pos_id = self.wire.new_id();
            self.wire.send(self.xdg_wm_base_id, 1, &[pos_id], None)?;
            // set_size(w, h)
            self.wire.send(pos_id, 1, &[w, h], None)?;
            // set_anchor_rect(rel_x, rel_y, 1, 1)
            let rel_x = info.left - parent_left;
            let rel_y = info.top - parent_top;
            self.wire
                .send(pos_id, 2, &[rel_x as u32, rel_y as u32, 1, 1], None)?;
            // set_anchor(5 = top_left), set_gravity(8 = bottom_right), constraint_adjustment(3 = slide_x|slide_y)
            self.wire.send(pos_id, 3, &[5], None)?;
            self.wire.send(pos_id, 4, &[8], None)?;
            self.wire.send(pos_id, 5, &[3], None)?;

            xdg_popup_id = self.wire.new_id();
            self.wire.send(
                xdg_surface_id,
                2,
                &[xdg_popup_id, parent_xdg_surf, pos_id],
                None,
            )?;
            // xdg_positioner::destroy
            self.wire.send(pos_id, 0, &[], None)?;
        } else {
            is_popup = false;
            xdg_toplevel_id = self.wire.new_id();
            self.wire
                .send(xdg_surface_id, 1, &[xdg_toplevel_id], None)?;

            if info.owner_hwnd != 0
                && let Some(owner) = self.windows.get(&info.owner_hwnd)
                && owner.xdg_toplevel_id != 0
            {
                self.wire
                    .send(xdg_toplevel_id, 1, &[owner.xdg_toplevel_id], None)?;
            }

            let title = if info.title.is_empty() {
                info.class_name.as_str()
            } else {
                info.title.as_str()
            };
            let mut tp = Vec::new();
            push_str(&mut tp, title);
            self.wire.send(xdg_toplevel_id, 2, &tp, None)?;

            let mut ap = Vec::new();
            push_str(&mut ap, "dev.renner.glassbone.app");
            self.wire.send(xdg_toplevel_id, 3, &ap, None)?;

            if self.deco_mgr_id != 0 {
                deco_id = self.wire.new_id();
                self.wire
                    .send(self.deco_mgr_id, 1, &[deco_id, xdg_toplevel_id], None)?;
                // zxdg_toplevel_decoration_v1::set_mode(1 = CLIENT_SIDE) -> no outer KDE frame!
                self.wire.send(deco_id, 1, &[1], None)?;
            }
        }

        // Initial empty commit to trigger xdg_surface::configure.
        self.wire.send(surface_id, 6, &[], None)?;

        let slots = self.alloc_slots_for_window(info.hwnd, w, h)?;
        let win = RootlessWin {
            is_popup,
            pid: info.pid,
            surface_id,
            xdg_surface_id,
            xdg_toplevel_id,
            xdg_popup_id,
            deco_id,
            configured: false,
            frame_cb_id: 0,
            frame_pending: false,
            frames: Frames::default(),
            last_capture: None,
            capture_backoff: CAPTURE_RETRY_MIN,
            left: info.left,
            top: info.top,
            width: w,
            height: h,
            flags: info.flags,
            title: info.title.clone(),
            was_iconic: (info.flags & GB_WM_FLAG_ICONIC) != 0,
            has_clean_pixels: false,
            dirty: true,
            last_occluders: Vec::new(),
            back_pixels: vec![0u8; (w as usize) * (h as usize) * 4],
            slots,
            pending_resize: None,
            pending_close: false,
            pending_activate: false,
            pending_restore: false,
        };
        self.surface_to_hwnd.insert(surface_id, info.hwnd);
        self.xdg_surf_to_hwnd.insert(xdg_surface_id, info.hwnd);
        if xdg_toplevel_id != 0 {
            self.toplevel_to_hwnd.insert(xdg_toplevel_id, info.hwnd);
        }
        if xdg_popup_id != 0 {
            self.popup_to_hwnd.insert(xdg_popup_id, info.hwnd);
        }
        self.windows.insert(info.hwnd, win);
        Ok(())
    }

    fn destroy_window(&mut self, hwnd: u64) -> Result<(), String> {
        let Some(win) = self.windows.remove(&hwnd) else {
            return Ok(());
        };
        self.surface_to_hwnd.remove(&win.surface_id);
        self.xdg_surf_to_hwnd.remove(&win.xdg_surface_id);
        if win.xdg_toplevel_id != 0 {
            self.toplevel_to_hwnd.remove(&win.xdg_toplevel_id);
        }
        if win.xdg_popup_id != 0 {
            self.popup_to_hwnd.remove(&win.xdg_popup_id);
        }
        if win.frame_cb_id != 0 {
            self.frame_cb_to_hwnd.remove(&win.frame_cb_id);
        }
        if self.keyboard_surface == win.surface_id {
            self.keyboard_surface = 0;
        }
        if self.pointer_surface == win.surface_id {
            self.pointer_surface = 0;
        }
        self.destroy_slots(&win.slots)?;
        if win.deco_id != 0 {
            self.wire.send(win.deco_id, 0, &[], None)?;
        }
        if win.xdg_popup_id != 0 {
            self.wire.send(win.xdg_popup_id, 0, &[], None)?;
        }
        if win.xdg_toplevel_id != 0 {
            self.wire.send(win.xdg_toplevel_id, 0, &[], None)?;
        }
        self.wire.send(win.xdg_surface_id, 0, &[], None)?;
        self.wire.send(win.surface_id, 0, &[], None)
    }

    fn present_window(&mut self, hwnd: u64, events: &Events<'_>) -> Result<(), String> {
        let (surf_id, xdg_surf_id, w, h, buf_id) = {
            let Some(win) = self.windows.get_mut(&hwnd) else {
                return Ok(());
            };
            if !win.configured || !win.dirty || win.frame_pending || win.was_iconic {
                return Ok(());
            }
            let Some(slot) = win.slots.iter_mut().find(|s| !s.busy) else {
                return Ok(());
            };
            slot.as_mut_slice().copy_from_slice(&win.back_pixels);
            slot.busy = true;
            win.dirty = false;
            (
                win.surface_id,
                win.xdg_surface_id,
                win.width,
                win.height,
                slot.buffer_id,
            )
        };

        // Update xdg_surface::set_window_geometry(0, 0, w, h)
        self.wire.send(xdg_surf_id, 3, &[0, 0, w, h], None)?;
        // wl_surface::attach(buf_id, 0, 0)
        self.wire.send(surf_id, 1, &[buf_id, 0, 0], None)?;
        if self.compositor_ver >= 4 {
            self.wire.send(surf_id, 9, &[0, 0, w, h], None)?;
        } else {
            self.wire.send(surf_id, 2, &[0, 0, w, h], None)?;
        }
        let cb = self.wire.new_id();
        self.wire.send(surf_id, 3, &[cb], None)?;
        self.wire.send(surf_id, 6, &[], None)?;
        if let Some(win) = self.windows.get_mut(&hwnd) {
            win.frame_cb_id = cb;
            win.frame_pending = true;
            win.frames.submit(events, &win.back_pixels, w as usize * 4);
        }
        self.frame_cb_to_hwnd.insert(cb, hwnd);
        Ok(())
    }
}

fn hittest_to_xdg_resize_edge(ht: i32) -> Option<u32> {
    match ht {
        HTTOP => Some(1),
        HTBOTTOM => Some(2),
        HTLEFT => Some(4),
        HTTOPLEFT => Some(5),
        HTBOTTOMLEFT => Some(6),
        HTRIGHT => Some(8),
        HTTOPRIGHT => Some(9),
        HTBOTTOMRIGHT => Some(10),
        _ => None,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Blit {
    changed: bool,
    visible_pixels: u64,
    nonzero_pixels: u64,
}

/// Copy only exposed spans. Merge overlapping occluders per scanline so the
/// evidence and the pixels handed to Wayland use exactly the same clipping.
fn blit_unoccluded(
    dst: &mut [u8],
    fb_src: &[u8],
    fb_w: i32,
    fb_h: i32,
    fb_stride: usize,
    rect: (i32, i32, u32, u32),
    occluders: &[(i32, i32, i32, i32)],
) -> Blit {
    let (left, top, width, height) = rect;
    let mut result = Blit::default();
    let x0 = left.max(0);
    let x1 = left.saturating_add_unsigned(width).min(fb_w);
    if x1 <= x0 {
        return result;
    }
    let mut blocked = Vec::with_capacity(occluders.len());
    for y in top.max(0)..top.saturating_add_unsigned(height).min(fb_h) {
        blocked.clear();
        for &(l, t, r, b) in occluders {
            if y >= t && y < b && r > x0 && l < x1 && r > l {
                blocked.push((l.max(x0), r.min(x1)));
            }
        }
        blocked.sort_unstable();
        let mut x = x0;
        for (end, next) in blocked.iter().copied().chain([(x1, x1)]) {
            if end > x {
                let len = (end - x) as usize * 4;
                let src = y as usize * fb_stride + x as usize * 4;
                let out = ((y - top) as usize * width as usize + (x - left) as usize) * 4;
                result.visible_pixels += (end - x) as u64;
                for (d, s) in dst[out..out + len]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(fb_src[src..src + len].as_chunks::<4>().0)
                {
                    let px = [s[0], s[1], s[2], 0xff];
                    result.nonzero_pixels += u64::from(px[0] | px[1] | px[2] != 0);
                    if *d != px {
                        *d = px;
                        result.changed = true;
                    }
                }
            }
            x = x.max(next);
        }
    }
    result
}

impl WinInfo {
    fn valid(&self, fb_w: i32, fb_h: i32) -> bool {
        self.hwnd != 0
            && self.pid != 0
            && (self.flags & GB_WM_FLAG_ICONIC != 0
                || (self.right > self.left
                    && self.bottom > self.top
                    && self.right > 0
                    && self.bottom > 0
                    && self.left < fb_w
                    && self.top < fb_h))
    }
}

pub fn run_seamless(
    fb: &mut MappedFb,
    mut wm: WmShm,
    fps: u32,
    once: bool,
    events: &mut Events<'_>,
) -> Result<(), String> {
    let mut wl = RootlessWl::connect(fb.info.width, fb.info.height)?;
    let frame_ms = (1000 / fps).max(1) as c_int;
    let fb_w = fb.info.width as i32;
    let fb_h = fb.info.height as i32;
    fb.check_live()?;
    events.record(
        "connected",
        format_args!(r#""publisher_pid":{}"#, wm.publisher_pid),
    )?;

    loop {
        let snap = wm.next_snapshot()?;
        if events.check(fb, wm.publisher_pid, once)? {
            break;
        }
        let Some(mut snap) = snap else {
            wl.poll_and_dispatch(frame_ms)?;
            continue;
        };
        let mut seen = HashSet::new();
        snap.windows
            .retain(|info| info.valid(fb_w, fb_h) && seen.insert(info.hwnd));

        // Retire stale surfaces before routing queued input. The next owner
        // of a recycled HWND must never inherit another process's buffers.
        let mut stale: Vec<_> = wl
            .windows
            .iter()
            .filter_map(|(&hwnd, w)| {
                (!snap
                    .windows
                    .iter()
                    .any(|s| s.hwnd == hwnd && s.pid == w.pid))
                .then_some((w.surface_id, hwnd, w.pid))
            })
            .collect();
        stale.sort_unstable();
        for (_, hwnd, pid) in stale.into_iter().rev() {
            wl.destroy_window(hwnd)?;
            events.record(
                "window_removed",
                format_args!(r#""pid":{pid},"hwnd":{hwnd}"#),
            )?;
        }

        // 1. Drain Wayland input & window-management actions.
        let actions = std::mem::take(&mut wl.actions);
        for act in actions {
            match act {
                PendingAction::Input(surface, ev) => wl.inject(fb, events, surface, ev)?,
                PendingAction::ActivateSurface(surf) => {
                    if let Some(&hwnd) = wl.surface_to_hwnd.get(&surf)
                        && hwnd != snap.foreground_hwnd
                    {
                        wm.command(GB_WM_CMD_ACTIVATE, hwnd, 0, 0);
                    }
                }
                PendingAction::PointerDown {
                    surface_id,
                    position: (x, y),
                    serial,
                    time,
                    button,
                } => {
                    if let Some((wx, wy, dx, dy)) = wl.pointer_to_win32_abs(surface_id, x, y) {
                        let mut handled_by_wm = false;
                        if button == 0x110
                            && let Some(&hwnd) = wl.surface_to_hwnd.get(&surface_id)
                            && let Some(win) = wl.windows.get(&hwnd)
                        {
                            let tl_id = win.xdg_toplevel_id;
                            let is_popup = win.is_popup;
                            if hwnd != snap.foreground_hwnd && !is_popup {
                                wm.command(GB_WM_CMD_ACTIVATE, hwnd, 0, 0);
                            }
                            if !is_popup && tl_id != 0 && wl.seat_id != 0 {
                                // Unanswered hit test: deliver the click to the window.
                                let ht = wm
                                    .command(GB_WM_CMD_NCHITTEST, hwnd, wx, wy)
                                    .unwrap_or(HTCLIENT);
                                if ht == HTCAPTION {
                                    let (last_h, last_t) = wl.last_caption_click;
                                    let is_dbl = last_h == hwnd && time.wrapping_sub(last_t) <= 400;
                                    wl.last_caption_click = (hwnd, time);
                                    if !is_dbl {
                                        // xdg_toplevel::move(seat, serial)
                                        wl.wire.send(tl_id, 5, &[wl.seat_id, serial], None)?;
                                        handled_by_wm = true;
                                    }
                                } else if let Some(edge) = hittest_to_xdg_resize_edge(ht) {
                                    // xdg_toplevel::resize(seat, serial, edges)
                                    wl.wire.send(tl_id, 6, &[wl.seat_id, serial, edge], None)?;
                                    handled_by_wm = true;
                                }
                            }
                        }
                        if !handled_by_wm {
                            let down = wl.mouse.button(button, true);
                            if down != 0 {
                                wl.inject(fb, events, surface_id, mouse_event(down, (dx, dy)))?;
                            }
                        }
                    }
                }
                PendingAction::PointerUp {
                    surface_id,
                    position: (x, y),
                    button,
                } => {
                    let up = wl.mouse.button(button, false);
                    if let Some(event) = wl.buttons_at(surface_id, (x, y), up) {
                        wl.inject(fb, events, surface_id, event)?;
                    }
                }
            }
        }
        wl.clipboard.turn(&mut wl.wire)?;
        for event in wl.keyboard.compare_locks(fb.now()?.locks) {
            wl.inject(fb, events, wl.keyboard_surface, event)?;
        }

        // 2. Process pending xdg_toplevel configure/close/activate/restore requests.
        let hwnds_existing: Vec<u64> = wl.windows.keys().copied().collect();
        for hwnd in hwnds_existing {
            let (resize, do_close, do_act, do_restore) = {
                let w = wl.windows.get_mut(&hwnd).unwrap();
                (
                    w.pending_resize.take(),
                    std::mem::take(&mut w.pending_close),
                    std::mem::take(&mut w.pending_activate),
                    std::mem::take(&mut w.pending_restore),
                )
            };
            if let Some((rw, rh)) = resize {
                wm.command(GB_WM_CMD_RESIZE, hwnd, rw as i32, rh as i32);
            }
            if do_close {
                wm.command(GB_WM_CMD_CLOSE, hwnd, 0, 0);
            }
            if do_restore {
                wm.command(GB_WM_CMD_RESTORE, hwnd, 0, 0);
            } else if do_act && hwnd != snap.foreground_hwnd {
                wm.command(GB_WM_CMD_ACTIVATE, hwnd, 0, 0);
            }
        }

        // Create non-popups bottom-to-top so the foreground window (idx 0) is
        // created last on Wayland and stays on top; create popups after them.
        let mut order: Vec<usize> = (0..snap.windows.len()).collect();
        order.sort_by_key(|&idx| {
            (
                usize::from((snap.windows[idx].flags & GB_WM_FLAG_POPUP) != 0),
                std::cmp::Reverse(idx),
            )
        });

        fb.read_next()?;
        let fb_stride = fb.info.stride as usize;
        let fb_bytes = fb.bytes();

        for idx in order {
            let info = &snap.windows[idx];
            let iconic = (info.flags & GB_WM_FLAG_ICONIC) != 0;
            if iconic {
                if let Some(w) = wl.windows.get_mut(&info.hwnd)
                    && !w.was_iconic
                {
                    let tl = w.xdg_toplevel_id;
                    w.was_iconic = true;
                    w.frames.observe(
                        events,
                        View {
                            pid: info.pid,
                            hwnd: info.hwnd,
                            flags: info.flags,
                            width: w.width,
                            height: w.height,
                            ..Default::default()
                        },
                    )?;
                    if tl != 0 {
                        wl.wire.send(tl, 12, &[], None)?;
                    }
                }
                continue;
            }

            let rw = info.right.saturating_sub(info.left).clamp(1, fb_w) as u32;
            let rh = info.bottom.saturating_sub(info.top).clamp(1, fb_h) as u32;

            if !wl.windows.contains_key(&info.hwnd) {
                wl.create_window(info, rw, rh)?;
            } else {
                // Check title / size / iconic updates.
                let (need_title, need_realloc, tl_id) = {
                    let w = wl.windows.get_mut(&info.hwnd).unwrap();
                    w.left = info.left;
                    w.top = info.top;
                    w.flags = info.flags;
                    w.was_iconic = false;
                    let nt = w.title != info.title && w.xdg_toplevel_id != 0;
                    if nt {
                        w.title = info.title.clone();
                    }
                    let nr = w.width != rw || w.height != rh;
                    (nt, nr, w.xdg_toplevel_id)
                };
                if need_title {
                    let mut tp = Vec::new();
                    push_str(&mut tp, &info.title);
                    wl.wire.send(tl_id, 2, &tp, None)?;
                }
                if need_realloc {
                    let new_slots = wl.alloc_slots_for_window(info.hwnd, rw, rh)?;
                    let old_slots = {
                        let w = wl.windows.get_mut(&info.hwnd).unwrap();
                        w.width = rw;
                        w.height = rh;
                        w.back_pixels = vec![0u8; (rw as usize) * (rh as usize) * 4];
                        w.has_clean_pixels = false;
                        w.dirty = true;
                        std::mem::replace(&mut w.slots, new_slots)
                    };
                    wl.destroy_slots(&old_slots)?;
                }
            }

            // Compute higher-Z occluders (indices 0..idx in Z-order).
            let occluders: Vec<(i32, i32, i32, i32)> = snap.windows[..idx]
                .iter()
                .filter(|h| (h.flags & GB_WM_FLAG_ICONIC) == 0)
                .filter(|h| {
                    h.left < info.right
                        && h.right > info.left
                        && h.top < info.bottom
                        && h.bottom > info.top
                })
                .map(|h| (h.left, h.top, h.right, h.bottom))
                .collect();

            if let Some(w) = wl.windows.get_mut(&info.hwnd) {
                let occluders_changed = w.last_occluders != occluders;
                if !occluders.is_empty()
                    && (!w.has_clean_pixels || occluders_changed)
                    && w.last_capture
                        .is_none_or(|t| t.elapsed() >= w.capture_backoff)
                {
                    w.last_capture = Some(Instant::now());
                    if wm.capture_into(info.hwnd, &mut w.back_pixels, rw, rh) {
                        w.has_clean_pixels = true;
                        w.dirty = true;
                        w.capture_backoff = CAPTURE_RETRY_MIN;
                    } else {
                        // A window that cannot answer PrintWindow keeps its last
                        // pixels; retry with exponential backoff so it cannot
                        // monopolise the presenter loop.
                        w.capture_backoff = (w.capture_backoff * 2).min(CAPTURE_RETRY_MAX);
                        events.record(
                            "capture_failed",
                            format_args!(r#""pid":{},"hwnd":{}"#, info.pid, info.hwnd),
                        )?;
                    }
                }
                let blit = blit_unoccluded(
                    &mut w.back_pixels,
                    fb_bytes,
                    fb_w,
                    fb_h,
                    fb_stride,
                    (info.left, info.top, rw, rh),
                    &occluders,
                );
                if blit.visible_pixels == u64::from(rw) * u64::from(rh) {
                    w.has_clean_pixels = true;
                }
                w.last_occluders = occluders;
                w.dirty |= blit.changed;
                w.dirty |= w.frames.observe(
                    events,
                    View {
                        pid: info.pid,
                        hwnd: info.hwnd,
                        flags: info.flags,
                        width: rw,
                        height: rh,
                        visible_pixels: blit.visible_pixels,
                        nonzero_pixels: blit.nonzero_pixels,
                    },
                )?;
            }
        }

        let mut visible = 0;
        for w in wl.windows.values_mut() {
            if !w.frame_pending && w.frames.complete(events)? {
                visible += 1;
            }
        }
        if once && visible > 0 {
            if !events.enabled() {
                println!("presented {visible} rootless Win32 window(s) on Wayland");
            }
            break;
        }

        for info in &snap.windows {
            wl.present_window(info.hwnd, events)?;
        }

        wl.poll_and_dispatch(frame_ms)?;
    }

    let mut remaining: Vec<_> = wl
        .windows
        .iter()
        .map(|(&hwnd, w)| (w.surface_id, hwnd))
        .collect();
    remaining.sort_unstable();
    for (_, hwnd) in remaining.into_iter().rev() {
        wl.destroy_window(hwnd)?;
    }
    wl.roundtrip()
}

#[cfg(test)]
mod presenter_tests {
    use super::*;

    #[test]
    fn overlapping_windows_keep_private_pixels_and_count_only_exposed_clipped_area() {
        // A five-column window begins off-screen. Two overlapping blockers
        // jointly cover the first three framebuffer columns of its top row.
        let mut pixels = [0x55; 40];
        let mut fb = [0x11; 40]; // width 4, one padding pixel per row
        fb[20..24].fill(0); // a visible black pixel
        let upper = [(1, 0, 3, 1), (-1, -1, 2, 1)];
        let rect = (-1, 0, 5, 2);
        let changed = blit_unoccluded(&mut pixels, &fb, 4, 2, 20, rect, &upper);
        assert_eq!(
            changed,
            Blit {
                changed: true,
                visible_pixels: 5,
                nonzero_pixels: 4
            }
        );
        assert_eq!(&pixels[..16], &[0x55; 16]);
        assert_eq!(&pixels[16..20], &[0x11, 0x11, 0x11, 0xff]);
        assert_eq!(&pixels[20..24], &[0x55; 4]);
        assert_eq!(&pixels[24..28], &[0, 0, 0, 0xff]);
        fb[..12].fill(0x77);
        let repeat = blit_unoccluded(&mut pixels, &fb, 4, 2, 20, rect, &upper);
        assert!(!repeat.changed);
        let covered = blit_unoccluded(&mut pixels, &fb, 4, 2, 20, rect, &[(0, 0, 4, 2)]);
        assert_eq!(covered, Blit::default());
        let revealed = blit_unoccluded(&mut pixels, &fb, 4, 2, 20, rect, &[]);
        assert_eq!(
            revealed,
            Blit {
                changed: true,
                visible_pixels: 8,
                nonzero_pixels: 7
            }
        );
        assert_eq!(&pixels[4..8], &[0x77, 0x77, 0x77, 0xff]);
    }

    #[test]
    fn offscreen_and_degenerate_rects_never_read_pixels() {
        for rect in [(i32::MAX, 0, 8, 8), (0, i32::MIN, 8, 8), (0, 0, 0, 8)] {
            assert_eq!(
                blit_unoccluded(&mut [], &[], 4, 4, 16, rect, &[]),
                Blit::default()
            );
        }
    }

    #[test]
    fn window_state_rejects_torn_malformed_stalled_or_replaced_publishers() {
        use std::os::fd::BorrowedFd;
        let mut slot = ShmSlot::new(GB_WM_SHM_SIZE).unwrap();
        // SAFETY: slot owns the memfd until the clone operation completes.
        let fd = unsafe { BorrowedFd::borrow_raw(slot.fd) }
            .try_clone_to_owned()
            .unwrap();
        slot.as_mut_slice()[..4].copy_from_slice(&GB_WM_MAGIC.to_ne_bytes());
        slot.as_mut_slice()[4..8].copy_from_slice(&GB_WM_VERSION.to_ne_bytes());
        let mut wm = WmShm::map(File::from(fd)).unwrap();
        wm.publisher_pid = 12;
        let hp = wm.hdr_mut_ptr();
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).agent_pid), 12);
            ptr::write_volatile(ptr::addr_of_mut!((*hp).state_seq), 1);
        }
        assert!(wm.read_snapshot().is_none());
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).state_seq), 2);
            ptr::write_volatile(
                ptr::addr_of_mut!((*hp).window_count),
                GB_WM_MAX_WINDOWS as u32 + 1,
            );
        }
        assert!(wm.read_snapshot().is_none());
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).window_count), 0);
        }
        let snapshot = wm.next_snapshot().unwrap().unwrap();
        assert_eq!((snapshot.publisher_pid, snapshot.seq), (12, 2));
        wm.last_publish = Instant::now() - Duration::from_secs(3);
        assert!(wm.next_snapshot().is_err());
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).state_seq), 4);
        }
        assert_eq!(wm.next_snapshot().unwrap().unwrap().seq, 4);
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*hp).agent_pid), 16);
        }
        assert!(wm.next_snapshot().is_err());
    }
}
