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

use crate::display::{MappedFb, ShmSlot, evdev_to_ps2_set1};
use glassbone_uapi::{
    GB_INPUT_KIND_KEYBOARD, GB_INPUT_KIND_MOUSE, GB_KEY_BREAK, GB_KEY_E0, GB_KEY_MAKE,
    GB_MOUSE_BUTTON_4_DOWN, GB_MOUSE_BUTTON_4_UP, GB_MOUSE_BUTTON_5_DOWN, GB_MOUSE_BUTTON_5_UP,
    GB_MOUSE_HWHEEL, GB_MOUSE_LEFT_BUTTON_DOWN, GB_MOUSE_LEFT_BUTTON_UP,
    GB_MOUSE_MIDDLE_BUTTON_DOWN, GB_MOUSE_MIDDLE_BUTTON_UP, GB_MOUSE_MOVE_ABSOLUTE,
    GB_MOUSE_RIGHT_BUTTON_DOWN, GB_MOUSE_RIGHT_BUTTON_UP, GB_MOUSE_VIRTUAL_DESKTOP, GB_MOUSE_WHEEL,
    GB_WM_CAPTURE_CAP, GB_WM_CAPTURE_OFFSET, GB_WM_CMD_ACTIVATE, GB_WM_CMD_CAPTURE,
    GB_WM_CMD_CLOSE, GB_WM_CMD_NCHITTEST, GB_WM_CMD_RESIZE, GB_WM_CMD_RESTORE, GB_WM_FLAG_ICONIC,
    GB_WM_FLAG_POPUP, GB_WM_FLAG_RESIZABLE, GB_WM_MAGIC, GB_WM_MAX_WINDOWS, GB_WM_SHM_SIZE,
    GB_WM_VERSION, GB_WM_WINDOWS_OFFSET, GLASSBONE_WM_SHM_PATH, GbInputEvent, GbWmHeader,
    GbWmWindow, fixed_bytes_to_str,
};
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::{c_int, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering, fence};
use std::thread;
use std::time::{Duration, Instant};

const POLLIN: i16 = 0x0001;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 0x01;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const MSG_NOSIGNAL: c_int = 0x4000;
const CMSG_HDR_LEN: usize = 16;

const WL_DISPLAY_ID: u32 = 1;
const WL_SHM_FORMAT_XRGB8888: u32 = 1;

// Win32 WM_NCHITTEST return values
const HTCAPTION: i32 = 2;
const HTLEFT: i32 = 10;
const HTRIGHT: i32 = 11;
const HTTOP: i32 = 12;
const HTTOPLEFT: i32 = 13;
const HTTOPRIGHT: i32 = 14;
const HTBOTTOM: i32 = 15;
const HTBOTTOMLEFT: i32 = 16;
const HTBOTTOMRIGHT: i32 = 17;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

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
    fn close(fd: c_int) -> c_int;
    fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: c_int) -> c_int;
}

pub struct WmShm {
    _file: File,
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
    foreground_hwnd: u64,
    windows: Vec<WinInfo>,
}

impl WmShm {
    pub fn try_open() -> Option<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(GLASSBONE_WM_SHM_PATH)
            .ok()?;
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
        let hdr = unsafe { &*(ptr as *const GbWmHeader) };
        if hdr.magic != GB_WM_MAGIC || hdr.version != GB_WM_VERSION {
            unsafe {
                munmap(ptr, GB_WM_SHM_SIZE);
            }
            return None;
        }
        Some(Self {
            _file: file,
            ptr: ptr as *mut u8,
            len: GB_WM_SHM_SIZE,
        })
    }

    fn hdr(&self) -> &GbWmHeader {
        unsafe { &*(self.ptr as *const GbWmHeader) }
    }

    fn hdr_mut(&mut self) -> &mut GbWmHeader {
        unsafe { &mut *(self.ptr as *mut GbWmHeader) }
    }

    fn read_snapshot(&self) -> Option<WmSnapshot> {
        for _ in 0..8 {
            let seq_ptr = unsafe { &*((self.ptr.add(8)) as *const AtomicU32) };
            let seq1 = seq_ptr.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                thread::yield_now();
                continue;
            }
            let hdr = self.hdr();
            if hdr.magic != GB_WM_MAGIC {
                return None;
            }
            let count = (hdr.window_count as usize).min(GB_WM_MAX_WINDOWS);
            let fg = hdr.foreground_hwnd;
            let mut windows = Vec::with_capacity(count);
            for i in 0..count {
                let w = unsafe {
                    &*(self
                        .ptr
                        .add(GB_WM_WINDOWS_OFFSET + i * core::mem::size_of::<GbWmWindow>())
                        as *const GbWmWindow)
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
        let next_seq = {
            let h = self.hdr_mut();
            h.cmd_op = op;
            h.cmd_hwnd = hwnd;
            h.cmd_arg0 = arg0;
            h.cmd_arg1 = arg1;
            h.cmd_result = 0;
            h.cmd_seq.wrapping_add(1).max(1)
        };
        let cmd_seq_atom = unsafe { &*(self.ptr.add(0x28) as *const AtomicU32) };
        let ack_seq_atom = unsafe { &*(self.ptr.add(0x2C) as *const AtomicU32) };
        cmd_seq_atom.store(next_seq, Ordering::Release);

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline {
            if ack_seq_atom.load(Ordering::Acquire) == next_seq {
                return Some(self.hdr().cmd_result);
            }
            thread::sleep(Duration::from_millis(1));
        }
        None
    }

    fn activate(&mut self, hwnd: u64) {
        let _ = self.send_cmd(GB_WM_CMD_ACTIVATE, hwnd, 0, 0, 60);
    }

    fn resize(&mut self, hwnd: u64, w: i32, h: i32) {
        let _ = self.send_cmd(GB_WM_CMD_RESIZE, hwnd, w, h, 60);
    }

    fn close(&mut self, hwnd: u64) {
        let _ = self.send_cmd(GB_WM_CMD_CLOSE, hwnd, 0, 0, 60);
    }

    fn restore(&mut self, hwnd: u64) {
        let _ = self.send_cmd(GB_WM_CMD_RESTORE, hwnd, 0, 0, 60);
    }

    fn nchittest(&mut self, hwnd: u64, x: i32, y: i32) -> i32 {
        self.send_cmd(GB_WM_CMD_NCHITTEST, hwnd, x, y, 60)
            .unwrap_or(0)
    }

    fn capture_into(&mut self, hwnd: u64, dst: &mut [u8], expect_w: u32, expect_h: u32) -> bool {
        let res = self
            .send_cmd(GB_WM_CMD_CAPTURE, hwnd, 0, 0, 120)
            .unwrap_or(0);
        if res == 0 {
            return false;
        }
        let h = self.hdr();
        if h.cap_hwnd != hwnd || h.cap_width == 0 || h.cap_height == 0 {
            return false;
        }
        let cw = h.cap_width.min(expect_w) as usize;
        let ch = h.cap_height.min(expect_h) as usize;
        let src_stride = h.cap_stride as usize;
        let dst_stride = expect_w as usize * 4;
        if src_stride * ch > GB_WM_CAPTURE_CAP {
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
    frame_sent_at: Instant,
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
    Input(GbInputEvent),
    PointerDown {
        surface_id: u32,
        serial: u32,
        time: u32,
        button: u32,
    },
    PointerUp {
        surface_id: u32,
        button: u32,
    },
    ActivateSurface(u32),
}

struct RootlessWl {
    stream: UnixStream,
    next_id: u32,
    rx_buf: Vec<u8>,
    compositor_id: u32,
    compositor_ver: u32,
    shm_id: u32,
    xdg_wm_base_id: u32,
    deco_mgr_id: u32,
    seat_id: u32,
    seat_ver: u32,
    pointer_id: u32,
    keyboard_id: u32,
    registry_id: u32,
    sync_cb_id: u32,
    sync_done: bool,
    closed: bool,
    fb_width: u32,
    fb_height: u32,
    pointer_surface: u32,
    pointer_x: i32,
    pointer_y: i32,
    pending_axis_y: i32,
    pending_axis_x: i32,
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
        let display = env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".to_string());
        let sock_path = if display.starts_with('/') {
            PathBuf::from(&display)
        } else {
            let runtime = env::var("XDG_RUNTIME_DIR")
                .map_err(|_| "XDG_RUNTIME_DIR is not set (no Wayland session)".to_string())?;
            PathBuf::from(runtime).join(&display)
        };
        let stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("connect Wayland socket {}: {e}", sock_path.display()))?;
        let mut s = Self {
            stream,
            next_id: 2,
            rx_buf: Vec::with_capacity(8192),
            compositor_id: 0,
            compositor_ver: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            deco_mgr_id: 0,
            seat_id: 0,
            seat_ver: 0,
            pointer_id: 0,
            keyboard_id: 0,
            registry_id: 0,
            sync_cb_id: 0,
            sync_done: false,
            closed: false,
            fb_width: fb_w.max(1),
            fb_height: fb_h.max(1),
            pointer_surface: 0,
            pointer_x: 0,
            pointer_y: 0,
            pending_axis_y: 0,
            pending_axis_x: 0,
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
        s.registry_id = s.alloc_id();
        s.send_msg(WL_DISPLAY_ID, 1, &[s.registry_id], None)?;
        s.roundtrip()?;
        if s.compositor_id == 0 || s.shm_id == 0 || s.xdg_wm_base_id == 0 {
            return Err("Wayland compositor missing wl_compositor/wl_shm/xdg_wm_base".to_string());
        }
        // Second roundtrip so wl_seat::capabilities arrives and binds pointer/keyboard.
        s.roundtrip()?;
        Ok(s)
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(2);
        id
    }

    fn send_raw(&self, words: &[u32], fd: Option<c_int>) -> Result<(), String> {
        let bytes =
            unsafe { std::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 4) };
        let mut iov = IoVec {
            iov_base: bytes.as_ptr() as *mut c_void,
            iov_len: bytes.len(),
        };
        let mut cmsg_buf = [0u8; 24];
        let (ctrl_ptr, ctrl_len) = if let Some(pass_fd) = fd {
            let cmsg_len: usize = CMSG_HDR_LEN + 4;
            cmsg_buf[0..8].copy_from_slice(&cmsg_len.to_ne_bytes());
            cmsg_buf[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
            cmsg_buf[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
            cmsg_buf[16..20].copy_from_slice(&pass_fd.to_ne_bytes());
            (cmsg_buf.as_mut_ptr() as *mut c_void, cmsg_buf.len())
        } else {
            (ptr::null_mut(), 0)
        };
        let hdr = MsgHdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: ctrl_ptr,
            msg_controllen: ctrl_len,
            msg_flags: 0,
        };
        let n = unsafe { sendmsg(self.stream.as_raw_fd(), &hdr, MSG_NOSIGNAL) };
        if n < 0 {
            return Err(format!("wayland sendmsg: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    fn send_msg(
        &self,
        obj: u32,
        opcode: u16,
        payload: &[u32],
        fd: Option<c_int>,
    ) -> Result<(), String> {
        let byte_len = (2 + payload.len()) * 4;
        let mut words = Vec::with_capacity(2 + payload.len());
        words.push(obj);
        words.push(((byte_len as u32) << 16) | u32::from(opcode));
        words.extend_from_slice(payload);
        self.send_raw(&words, fd)
    }

    fn push_str(out: &mut Vec<u32>, s: &str) {
        let bytes = s.as_bytes();
        let len_with_nul = bytes.len() + 1;
        out.push(len_with_nul as u32);
        let word_count = len_with_nul.div_ceil(4);
        let mut tmp = vec![0u8; word_count * 4];
        tmp[..bytes.len()].copy_from_slice(bytes);
        for chunk in tmp.as_chunks::<4>().0 {
            out.push(u32::from_ne_bytes(*chunk));
        }
    }

    fn read_u32(data: &[u8], off: usize) -> Option<u32> {
        data.get(off..off + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_str(data: &[u8], off: usize) -> Option<(String, usize)> {
        let len = Self::read_u32(data, off)? as usize;
        let start = off + 4;
        let end = start.checked_add(len)?;
        let raw = data.get(start..end)?;
        let s = String::from_utf8_lossy(raw.strip_suffix(&[0]).unwrap_or(raw)).into_owned();
        let padded = (len + 3) & !3;
        Some((s, start + padded))
    }

    fn bind_global(&self, name: u32, iface: &str, ver: u32, new_id: u32) -> Result<(), String> {
        let mut p = Vec::new();
        p.push(name);
        Self::push_str(&mut p, iface);
        p.push(ver);
        p.push(new_id);
        self.send_msg(self.registry_id, 0, &p, None)
    }

    fn roundtrip(&mut self) -> Result<(), String> {
        let cb = self.alloc_id();
        self.sync_cb_id = cb;
        self.sync_done = false;
        self.send_msg(WL_DISPLAY_ID, 0, &[cb], None)?;
        while !self.sync_done && !self.closed {
            self.poll_and_dispatch(2000)?;
        }
        Ok(())
    }

    fn poll_and_dispatch(&mut self, timeout_ms: c_int) -> Result<(), String> {
        let mut pfd = PollFd {
            fd: self.stream.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        let r = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(format!("wayland poll: {err}"));
        }
        if r == 0 || (pfd.revents & POLLIN) == 0 {
            return Ok(());
        }

        let mut tmp = [0u8; 8192];
        let mut iov = IoVec {
            iov_base: tmp.as_mut_ptr() as *mut c_void,
            iov_len: tmp.len(),
        };
        let mut ctrl = [0u8; 128];
        let mut hdr = MsgHdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: ctrl.as_mut_ptr() as *mut c_void,
            msg_controllen: ctrl.len(),
            msg_flags: 0,
        };
        let n = unsafe { recvmsg(self.stream.as_raw_fd(), &mut hdr, 0) };
        if n < 0 {
            return Err(format!("wayland recvmsg: {}", io::Error::last_os_error()));
        }
        if n == 0 {
            self.closed = true;
            return Ok(());
        }
        if hdr.msg_controllen >= CMSG_HDR_LEN {
            let mut coff = 0usize;
            while coff + CMSG_HDR_LEN <= hdr.msg_controllen {
                let cmsg_len =
                    usize::from_ne_bytes(ctrl[coff..coff + 8].try_into().unwrap_or([0; 8]));
                let level =
                    c_int::from_ne_bytes(ctrl[coff + 8..coff + 12].try_into().unwrap_or([0; 4]));
                let ty =
                    c_int::from_ne_bytes(ctrl[coff + 12..coff + 16].try_into().unwrap_or([0; 4]));
                if cmsg_len < CMSG_HDR_LEN || coff + cmsg_len > hdr.msg_controllen {
                    break;
                }
                if level == SOL_SOCKET && ty == SCM_RIGHTS {
                    let mut foff = coff + CMSG_HDR_LEN;
                    while foff + 4 <= coff + cmsg_len {
                        let fd =
                            c_int::from_ne_bytes(ctrl[foff..foff + 4].try_into().unwrap_or([0; 4]));
                        if fd >= 0 {
                            unsafe {
                                close(fd);
                            }
                        }
                        foff += 4;
                    }
                }
                coff += (cmsg_len + 7) & !7;
            }
        }
        self.rx_buf.extend_from_slice(&tmp[..n as usize]);

        let mut offset = 0usize;
        while self.rx_buf.len().saturating_sub(offset) >= 8 {
            let sender = u32::from_ne_bytes(self.rx_buf[offset..offset + 4].try_into().unwrap());
            let size_op =
                u32::from_ne_bytes(self.rx_buf[offset + 4..offset + 8].try_into().unwrap());
            let msg_size = (size_op >> 16) as usize;
            let opcode = (size_op & 0xffff) as u16;
            if msg_size < 8 || offset + msg_size > self.rx_buf.len() {
                break;
            }
            let payload = self.rx_buf[offset + 8..offset + msg_size].to_vec();
            offset += msg_size;
            self.handle_event(sender, opcode, &payload)?;
        }
        if offset > 0 {
            self.rx_buf.drain(..offset);
        }
        Ok(())
    }

    fn pointer_to_win32_abs(
        &self,
        surface_id: u32,
        sx: i32,
        sy: i32,
    ) -> Option<(i32, i32, i32, i32)> {
        let hwnd = *self.surface_to_hwnd.get(&surface_id)?;
        let win = self.windows.get(&hwnd)?;
        let wx = win.left + sx;
        let wy = win.top + sy;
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
            self.actions.push(PendingAction::Input(GbInputEvent {
                kind: GB_INPUT_KIND_MOUSE,
                flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                dx,
                dy,
                ..Default::default()
            }));
        }
    }

    fn flush_pointer_axis(&mut self) {
        let Some((_, _, dx, dy)) =
            self.pointer_to_win32_abs(self.pointer_surface, self.pointer_x, self.pointer_y)
        else {
            self.pending_axis_y = 0;
            self.pending_axis_x = 0;
            return;
        };
        if self.pending_axis_y != 0 {
            let delta = (-(self.pending_axis_y as i64) * 120 / (15 * 256))
                .clamp(i16::MIN as i64, i16::MAX as i64) as i16;
            self.pending_axis_y = 0;
            if delta != 0 {
                self.actions.push(PendingAction::Input(GbInputEvent {
                    kind: GB_INPUT_KIND_MOUSE,
                    flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                    button_flags: GB_MOUSE_WHEEL,
                    button_data: delta,
                    dx,
                    dy,
                    ..Default::default()
                }));
            }
        }
        if self.pending_axis_x != 0 {
            let delta = ((self.pending_axis_x as i64) * 120 / (15 * 256))
                .clamp(i16::MIN as i64, i16::MAX as i64) as i16;
            self.pending_axis_x = 0;
            if delta != 0 {
                self.actions.push(PendingAction::Input(GbInputEvent {
                    kind: GB_INPUT_KIND_MOUSE,
                    flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                    button_flags: GB_MOUSE_HWHEEL,
                    button_data: delta,
                    dx,
                    dy,
                    ..Default::default()
                }));
            }
        }
    }

    fn handle_event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> Result<(), String> {
        if sender == WL_DISPLAY_ID {
            if opcode == 0 {
                let obj = Self::read_u32(payload, 0).unwrap_or(0);
                let code = Self::read_u32(payload, 4).unwrap_or(0);
                let msg = Self::read_str(payload, 8)
                    .map(|(s, _)| s)
                    .unwrap_or_default();
                return Err(format!("wayland error obj={obj} code={code}: {msg}"));
            }
            return Ok(());
        }

        if sender == self.registry_id && opcode == 0 {
            if let Some(name) = Self::read_u32(payload, 0)
                && let Some((iface, next_off)) = Self::read_str(payload, 4)
                && let Some(ver) = Self::read_u32(payload, next_off)
            {
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id == 0 => {
                        let bv = ver.min(4);
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, bv, id)?;
                        self.compositor_id = id;
                        self.compositor_ver = bv;
                    }
                    "wl_shm" if self.shm_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.shm_id = id;
                    }
                    "xdg_wm_base" if self.xdg_wm_base_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, ver.min(2), id)?;
                        self.xdg_wm_base_id = id;
                    }
                    "zxdg_decoration_manager_v1" if self.deco_mgr_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.deco_mgr_id = id;
                    }
                    "wl_seat" if self.seat_id == 0 => {
                        let bv = ver.min(7);
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, bv, id)?;
                        self.seat_id = id;
                        self.seat_ver = bv;
                    }
                    _ => {}
                }
            }
            return Ok(());
        }

        if sender == self.sync_cb_id && opcode == 0 {
            self.sync_done = true;
            return Ok(());
        }

        if sender == self.xdg_wm_base_id && opcode == 0 {
            if let Some(serial) = Self::read_u32(payload, 0) {
                self.send_msg(self.xdg_wm_base_id, 3, &[serial], None)?;
            }
            return Ok(());
        }

        if let Some(&hwnd) = self.xdg_surf_to_hwnd.get(&sender) {
            if opcode == 0
                && let Some(serial) = Self::read_u32(payload, 0)
            {
                self.send_msg(sender, 4, &[serial], None)?;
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
                let cw = Self::read_u32(payload, 0).unwrap_or(0);
                let ch = Self::read_u32(payload, 4).unwrap_or(0);
                let states_bytes = Self::read_u32(payload, 8).unwrap_or(0) as usize;
                let mut activated = false;
                let mut off = 12usize;
                while off + 4 <= payload.len() && off < 12 + states_bytes {
                    if Self::read_u32(payload, off) == Some(4) {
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
            if let Some(caps) = Self::read_u32(payload, 0) {
                if (caps & 1) != 0 && self.pointer_id == 0 {
                    let id = self.alloc_id();
                    self.send_msg(self.seat_id, 0, &[id], None)?;
                    self.pointer_id = id;
                }
                if (caps & 2) != 0 && self.keyboard_id == 0 {
                    let id = self.alloc_id();
                    self.send_msg(self.seat_id, 1, &[id], None)?;
                    self.keyboard_id = id;
                }
            }
            return Ok(());
        }

        if sender == self.pointer_id && self.pointer_id != 0 {
            match opcode {
                0 if payload.len() >= 16 => {
                    // wl_pointer::enter(serial, surface, x_fixed, y_fixed)
                    self.pointer_surface = Self::read_u32(payload, 4).unwrap_or(0);
                    self.pointer_x = Self::read_u32(payload, 8).unwrap_or(0) as i32 >> 8;
                    self.pointer_y = Self::read_u32(payload, 12).unwrap_or(0) as i32 >> 8;
                    self.push_mouse_move();
                }
                1 => {
                    // wl_pointer::leave
                    let left_surf = Self::read_u32(payload, 4).unwrap_or(0);
                    if self.pointer_surface == left_surf {
                        self.pointer_surface = 0;
                    }
                }
                2 if payload.len() >= 12 => {
                    // wl_pointer::motion(time, x_fixed, y_fixed)
                    self.pointer_x = Self::read_u32(payload, 4).unwrap_or(0) as i32 >> 8;
                    self.pointer_y = Self::read_u32(payload, 8).unwrap_or(0) as i32 >> 8;
                    self.push_mouse_move();
                }
                3 if payload.len() >= 16 => {
                    // wl_pointer::button(serial, time, button, state)
                    let serial = Self::read_u32(payload, 0).unwrap_or(0);
                    let time = Self::read_u32(payload, 4).unwrap_or(0);
                    let btn = Self::read_u32(payload, 8).unwrap_or(0);
                    let pressed = Self::read_u32(payload, 12).unwrap_or(0) == 1;
                    if pressed {
                        self.actions.push(PendingAction::PointerDown {
                            surface_id: self.pointer_surface,
                            serial,
                            time,
                            button: btn,
                        });
                    } else {
                        self.actions.push(PendingAction::PointerUp {
                            surface_id: self.pointer_surface,
                            button: btn,
                        });
                    }
                }
                4 if payload.len() >= 12 => {
                    let axis = Self::read_u32(payload, 4).unwrap_or(0);
                    let val = Self::read_u32(payload, 8).unwrap_or(0) as i32;
                    if axis == 0 {
                        self.pending_axis_y = self.pending_axis_y.saturating_add(val);
                    } else if axis == 1 {
                        self.pending_axis_x = self.pending_axis_x.saturating_add(val);
                    }
                    if self.seat_ver < 5 {
                        self.flush_pointer_axis();
                    }
                }
                5 => self.flush_pointer_axis(),
                _ => {}
            }
            return Ok(());
        }

        if sender == self.keyboard_id && self.keyboard_id != 0 {
            match opcode {
                1 if payload.len() >= 8 => {
                    // wl_keyboard::enter(serial, surface, keys)
                    let surf = Self::read_u32(payload, 4).unwrap_or(0);
                    if surf != 0 {
                        self.actions.push(PendingAction::ActivateSurface(surf));
                    }
                }
                3 if payload.len() >= 16 => {
                    // wl_keyboard::key(serial, time, key_evdev, state)
                    let evdev = Self::read_u32(payload, 8).unwrap_or(0);
                    let state = Self::read_u32(payload, 12).unwrap_or(0);
                    if let Some((make_code, is_e0)) = evdev_to_ps2_set1(evdev) {
                        let mut flags = if state == 0 {
                            GB_KEY_BREAK
                        } else {
                            GB_KEY_MAKE
                        };
                        if is_e0 {
                            flags |= GB_KEY_E0;
                        }
                        self.actions.push(PendingAction::Input(GbInputEvent {
                            kind: GB_INPUT_KIND_KEYBOARD,
                            flags,
                            make_code,
                            ..Default::default()
                        }));
                    }
                }
                _ => {}
            }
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
            let pool_id = self.alloc_id();
            self.send_msg(self.shm_id, 0, &[pool_id, slot.len as u32], Some(slot.fd))?;
            let buf_id = self.alloc_id();
            self.send_msg(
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

    fn destroy_slots(&mut self, slots: &[ShmSlot; 2]) {
        for slot in slots {
            if slot.buffer_id != 0 {
                self.buf_to_hwnd.remove(&slot.buffer_id);
                let _ = self.send_msg(slot.buffer_id, 0, &[], None);
            }
            if slot.pool_id != 0 {
                let _ = self.send_msg(slot.pool_id, 1, &[], None);
            }
        }
    }

    fn create_window(&mut self, info: &WinInfo, w: u32, h: u32) -> Result<(), String> {
        let surface_id = self.alloc_id();
        self.send_msg(self.compositor_id, 0, &[surface_id], None)?;

        let xdg_surface_id = self.alloc_id();
        self.send_msg(self.xdg_wm_base_id, 2, &[xdg_surface_id, surface_id], None)?;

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
            let pos_id = self.alloc_id();
            self.send_msg(self.xdg_wm_base_id, 1, &[pos_id], None)?;
            // set_size(w, h)
            self.send_msg(pos_id, 1, &[w, h], None)?;
            // set_anchor_rect(rel_x, rel_y, 1, 1)
            let rel_x = info.left - parent_left;
            let rel_y = info.top - parent_top;
            self.send_msg(pos_id, 2, &[rel_x as u32, rel_y as u32, 1, 1], None)?;
            // set_anchor(5 = top_left), set_gravity(8 = bottom_right), constraint_adjustment(3 = slide_x|slide_y)
            self.send_msg(pos_id, 3, &[5], None)?;
            self.send_msg(pos_id, 4, &[8], None)?;
            self.send_msg(pos_id, 5, &[3], None)?;

            xdg_popup_id = self.alloc_id();
            self.send_msg(
                xdg_surface_id,
                2,
                &[xdg_popup_id, parent_xdg_surf, pos_id],
                None,
            )?;
            // xdg_positioner::destroy
            self.send_msg(pos_id, 0, &[], None)?;
        } else {
            is_popup = false;
            xdg_toplevel_id = self.alloc_id();
            self.send_msg(xdg_surface_id, 1, &[xdg_toplevel_id], None)?;

            if info.owner_hwnd != 0
                && let Some(owner) = self.windows.get(&info.owner_hwnd)
                && owner.xdg_toplevel_id != 0
            {
                self.send_msg(xdg_toplevel_id, 1, &[owner.xdg_toplevel_id], None)?;
            }

            let title = if info.title.is_empty() {
                info.class_name.as_str()
            } else {
                info.title.as_str()
            };
            let mut tp = Vec::new();
            Self::push_str(&mut tp, title);
            self.send_msg(xdg_toplevel_id, 2, &tp, None)?;

            let mut ap = Vec::new();
            Self::push_str(&mut ap, "dev.renner.glassbone.app");
            self.send_msg(xdg_toplevel_id, 3, &ap, None)?;

            if self.deco_mgr_id != 0 {
                deco_id = self.alloc_id();
                self.send_msg(self.deco_mgr_id, 1, &[deco_id, xdg_toplevel_id], None)?;
                // zxdg_toplevel_decoration_v1::set_mode(1 = CLIENT_SIDE) -> no outer KDE frame!
                self.send_msg(deco_id, 1, &[1], None)?;
            }
        }

        // Initial empty commit to trigger xdg_surface::configure.
        self.send_msg(surface_id, 6, &[], None)?;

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
            frame_sent_at: Instant::now(),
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

    fn destroy_window(&mut self, hwnd: u64) {
        let Some(win) = self.windows.remove(&hwnd) else {
            return;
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
        if self.pointer_surface == win.surface_id {
            self.pointer_surface = 0;
        }
        self.destroy_slots(&win.slots);
        if win.deco_id != 0 {
            let _ = self.send_msg(win.deco_id, 0, &[], None);
        }
        if win.xdg_popup_id != 0 {
            let _ = self.send_msg(win.xdg_popup_id, 0, &[], None);
        }
        if win.xdg_toplevel_id != 0 {
            let _ = self.send_msg(win.xdg_toplevel_id, 0, &[], None);
        }
        let _ = self.send_msg(win.xdg_surface_id, 0, &[], None);
        let _ = self.send_msg(win.surface_id, 0, &[], None);
    }

    fn present_window(&mut self, hwnd: u64) -> Result<bool, String> {
        let (surf_id, xdg_surf_id, w, h, buf_id) = {
            let Some(win) = self.windows.get_mut(&hwnd) else {
                return Ok(false);
            };
            if !win.configured || !win.dirty {
                return Ok(false);
            }
            if win.frame_pending && win.frame_sent_at.elapsed() < Duration::from_millis(400) {
                return Ok(false);
            }
            let Some(slot) = win.slots.iter_mut().find(|s| !s.busy) else {
                return Ok(false);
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
        self.send_msg(xdg_surf_id, 3, &[0, 0, w, h], None)?;
        // wl_surface::attach(buf_id, 0, 0)
        self.send_msg(surf_id, 1, &[buf_id, 0, 0], None)?;
        if self.compositor_ver >= 4 {
            self.send_msg(surf_id, 9, &[0, 0, w, h], None)?;
        } else {
            self.send_msg(surf_id, 2, &[0, 0, w, h], None)?;
        }
        let cb = self.alloc_id();
        self.send_msg(surf_id, 3, &[cb], None)?;
        self.send_msg(surf_id, 6, &[], None)?;
        if let Some(win) = self.windows.get_mut(&hwnd) {
            win.frame_cb_id = cb;
            win.frame_pending = true;
            win.frame_sent_at = Instant::now();
        }
        self.frame_cb_to_hwnd.insert(cb, hwnd);
        Ok(true)
    }
}

fn button_to_flag(btn: u32, pressed: bool) -> u16 {
    match (btn, pressed) {
        (0x110, true) => GB_MOUSE_LEFT_BUTTON_DOWN,
        (0x110, false) => GB_MOUSE_LEFT_BUTTON_UP,
        (0x111, true) => GB_MOUSE_RIGHT_BUTTON_DOWN,
        (0x111, false) => GB_MOUSE_RIGHT_BUTTON_UP,
        (0x112, true) => GB_MOUSE_MIDDLE_BUTTON_DOWN,
        (0x112, false) => GB_MOUSE_MIDDLE_BUTTON_UP,
        (0x113, true) => GB_MOUSE_BUTTON_4_DOWN,
        (0x113, false) => GB_MOUSE_BUTTON_4_UP,
        (0x114, true) => GB_MOUSE_BUTTON_5_DOWN,
        (0x114, false) => GB_MOUSE_BUTTON_5_UP,
        _ => 0,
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

/// Blit unoccluded pixels of `rect` from the kernel `cdd.dll` framebuffer into `dst`.
/// Returns `true` if any pixel changed.
fn blit_unoccluded(
    dst: &mut [u8],
    fb_src: &[u8],
    fb_w: i32,
    fb_h: i32,
    fb_stride: usize,
    rect: (i32, i32, u32, u32),
    occluders: &[(i32, i32, i32, i32)],
) -> bool {
    let (wl, wt, ww, wh) = rect;
    let dst_stride = (ww as usize) * 4;
    let mut changed = false;

    for row in 0..(wh as i32) {
        let sy = wt + row;
        if sy < 0 || sy >= fb_h {
            continue;
        }
        let fb_row_off = (sy as usize) * fb_stride;
        let dst_row_off = (row as usize) * dst_stride;

        if occluders.is_empty() {
            let x0 = (-wl).max(0);
            let x1 = (ww as i32).min(fb_w - wl);
            if x1 <= x0 {
                continue;
            }
            for col in x0..x1 {
                let s = fb_row_off + ((wl + col) as usize) * 4;
                let d = dst_row_off + (col as usize) * 4;
                let px = [fb_src[s], fb_src[s + 1], fb_src[s + 2], 0xff];
                if dst[d..d + 4] != px {
                    dst[d..d + 4].copy_from_slice(&px);
                    changed = true;
                }
            }
        } else {
            // Collect x-intervals covered by occluders on this scanline.
            for col in 0..(ww as i32) {
                let sx = wl + col;
                if sx < 0 || sx >= fb_w {
                    continue;
                }
                let occluded = occluders
                    .iter()
                    .any(|&(ol, ot, or, ob)| sx >= ol && sx < or && sy >= ot && sy < ob);
                if occluded {
                    continue;
                }
                let s = fb_row_off + (sx as usize) * 4;
                let d = dst_row_off + (col as usize) * 4;
                let px = [fb_src[s], fb_src[s + 1], fb_src[s + 2], 0xff];
                if dst[d..d + 4] != px {
                    dst[d..d + 4].copy_from_slice(&px);
                    changed = true;
                }
            }
        }
    }
    changed
}

pub fn run_seamless(fb: &MappedFb, mut wm: WmShm, fps: u32, once: bool) -> Result<(), String> {
    let mut wl = RootlessWl::connect(fb.info.width, fb.info.height)?;
    let frame_ms = (1000 / fps).max(1) as c_int;
    let mut presented_total = 0u64;

    while !wl.closed {
        let Some(snap) = wm.read_snapshot() else {
            wl.poll_and_dispatch(frame_ms)?;
            continue;
        };

        // 1. Drain Wayland input & window-management actions.
        let actions = std::mem::take(&mut wl.actions);
        for act in actions {
            match act {
                PendingAction::Input(ev) => fb.inject_input(ev),
                PendingAction::ActivateSurface(surf) => {
                    if let Some(&hwnd) = wl.surface_to_hwnd.get(&surf)
                        && hwnd != snap.foreground_hwnd
                    {
                        wm.activate(hwnd);
                    }
                }
                PendingAction::PointerDown {
                    surface_id,
                    serial,
                    time,
                    button,
                } => {
                    if let Some((wx, wy, dx, dy)) =
                        wl.pointer_to_win32_abs(surface_id, wl.pointer_x, wl.pointer_y)
                    {
                        let mut handled_by_wm = false;
                        if button == 0x110
                            && let Some(&hwnd) = wl.surface_to_hwnd.get(&surface_id)
                            && let Some(win) = wl.windows.get(&hwnd)
                        {
                            let tl_id = win.xdg_toplevel_id;
                            let is_popup = win.is_popup;
                            if hwnd != snap.foreground_hwnd && !is_popup {
                                wm.activate(hwnd);
                            }
                            if !is_popup && tl_id != 0 && wl.seat_id != 0 {
                                let ht = wm.nchittest(hwnd, wx, wy);
                                if ht == HTCAPTION {
                                    let (last_h, last_t) = wl.last_caption_click;
                                    let is_dbl = last_h == hwnd && time.wrapping_sub(last_t) <= 400;
                                    wl.last_caption_click = (hwnd, time);
                                    if !is_dbl {
                                        // xdg_toplevel::move(seat, serial)
                                        let _ = wl.send_msg(tl_id, 5, &[wl.seat_id, serial], None);
                                        handled_by_wm = true;
                                    }
                                } else if let Some(edge) = hittest_to_xdg_resize_edge(ht) {
                                    // xdg_toplevel::resize(seat, serial, edges)
                                    let _ =
                                        wl.send_msg(tl_id, 6, &[wl.seat_id, serial, edge], None);
                                    handled_by_wm = true;
                                }
                            }
                        }
                        if !handled_by_wm {
                            let bf = button_to_flag(button, true);
                            if bf != 0 {
                                fb.inject_input(GbInputEvent {
                                    kind: GB_INPUT_KIND_MOUSE,
                                    flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                                    button_flags: bf,
                                    dx,
                                    dy,
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
                PendingAction::PointerUp { surface_id, button } => {
                    if let Some((_, _, dx, dy)) =
                        wl.pointer_to_win32_abs(surface_id, wl.pointer_x, wl.pointer_y)
                    {
                        let bf = button_to_flag(button, false);
                        if bf != 0 {
                            fb.inject_input(GbInputEvent {
                                kind: GB_INPUT_KIND_MOUSE,
                                flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                                button_flags: bf,
                                dx,
                                dy,
                                ..Default::default()
                            });
                        }
                    }
                }
            }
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
                wm.resize(hwnd, rw as i32, rh as i32);
            }
            if do_close {
                wm.close(hwnd);
            }
            if do_restore {
                wm.restore(hwnd);
            } else if do_act && hwnd != snap.foreground_hwnd {
                wm.activate(hwnd);
            }
        }

        // 3. Reconcile Win32 window list -> Wayland surfaces.
        let mut live_hwnds: HashSet<u64> = HashSet::new();
        for info in &snap.windows {
            live_hwnds.insert(info.hwnd);
        }
        let stale: Vec<u64> = wl
            .windows
            .keys()
            .copied()
            .filter(|h| !live_hwnds.contains(h))
            .collect();
        for h in stale {
            wl.destroy_window(h);
        }

        // Create non-popups first so popups find their parent xdg_surface immediately.
        let mut order: Vec<usize> = (0..snap.windows.len()).collect();
        order.sort_by_key(|&idx| usize::from((snap.windows[idx].flags & GB_WM_FLAG_POPUP) != 0));

        let fb_w = fb.info.width as i32;
        let fb_h = fb.info.height as i32;
        let fb_stride = fb.info.stride as usize;
        let fb_bytes = fb.bytes();

        for idx in order {
            let info = &snap.windows[idx];
            let iconic = (info.flags & GB_WM_FLAG_ICONIC) != 0;
            if iconic {
                if let Some(w) = wl.windows.get_mut(&info.hwnd)
                    && !w.was_iconic
                    && w.xdg_toplevel_id != 0
                {
                    let tl = w.xdg_toplevel_id;
                    w.was_iconic = true;
                    let _ = wl.send_msg(tl, 12, &[], None);
                }
                continue;
            }

            let rw = (info.right - info.left).clamp(1, fb_w) as u32;
            let rh = (info.bottom - info.top).clamp(1, fb_h) as u32;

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
                    RootlessWl::push_str(&mut tp, &info.title);
                    let _ = wl.send_msg(tl_id, 2, &tp, None);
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
                    wl.destroy_slots(&old_slots);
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
                    && wm.capture_into(info.hwnd, &mut w.back_pixels, rw, rh)
                {
                    w.has_clean_pixels = true;
                    w.dirty = true;
                }
                w.last_occluders = occluders.clone();
                let changed = blit_unoccluded(
                    &mut w.back_pixels,
                    fb_bytes,
                    fb_w,
                    fb_h,
                    fb_stride,
                    (info.left, info.top, rw, rh),
                    &occluders,
                );
                if occluders.is_empty() {
                    w.has_clean_pixels = true;
                }
                if changed {
                    w.dirty = true;
                }
            }
        }

        // 4. Present every configured dirty window surface.
        let present_list: Vec<u64> = wl.windows.keys().copied().collect();
        for hwnd in present_list {
            if wl.present_window(hwnd)? {
                presented_total += 1;
            }
        }

        if once && presented_total > 0 {
            wl.roundtrip()?;
            println!(
                "presented {} rootless Win32 window(s) on Wayland (frames={presented_total})",
                wl.windows.len()
            );
            break;
        }

        wl.poll_and_dispatch(frame_ms)?;
    }

    let remaining: Vec<u64> = wl.windows.keys().copied().collect();
    for hwnd in remaining {
        wl.destroy_window(hwnd);
    }
    Ok(())
}
