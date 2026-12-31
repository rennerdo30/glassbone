//! Zero-dependency Wayland wire-protocol client for the Control Center.
//!
//! Speaks the core protocol plus the extensions a polished KDE Plasma client
//! needs: `xdg_wm_base` (v4), `zxdg_decoration_manager_v1` (server-side frame),
//! `wp_fractional_scale_manager_v1` + `wp_viewporter` (fractional HiDPI),
//! integer `wl_output`/`preferred_buffer_scale` fallback, `wp_cursor_shape_manager_v1`,
//! `wl_data_device_manager` (clipboard copy/paste), and `org_kde_kwin_blur_manager`
//! (frosted sidebar). Rendering uses double-buffered `wl_shm` ARGB8888 buffers
//! with frame-callback pacing.
//!
//! The design follows `gbexec/src/wayland.rs` (same socket + memfd + `SCM_RIGHTS`
//! approach) but keeps its own event model because the Control Center needs
//! fd-carrying events (keymaps, clipboard) that the Win32 bridge does not.

use crate::sys;
use crate::{log_debug, log_error, log_info, log_warn};
use std::collections::VecDeque;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

const DISPLAY_ID: u32 = 1;
const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const MAX_BUFFERS: usize = 3;
const SCALE_DENOMINATOR: u32 = 120;
const DECORATION_MODE_SERVER: u32 = 2;
const STATE_MAXIMIZED: u32 = 1;
const RX_CHUNK: usize = 16 * 1024;
const MAX_RX_FDS: usize = 8;
const TEXT_MIMES: [&str; 3] = ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];

/// Cursor shapes from `wp_cursor_shape_device_v1.shape`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CursorShape {
    Default = 1,
    Pointer = 4,
    Text = 9,
    ResizeEw = 26,
    ResizeNs = 27,
    ResizeNesw = 28,
    ResizeNwse = 29,
}

#[derive(Debug)]
pub enum Event {
    /// The compositor (re)configured the toplevel; `logical_w/h` are updated.
    Configure,
    CloseRequested,
    ScaleChanged,
    PointerEnter {
        x: f64,
        y: f64,
    },
    PointerLeave,
    PointerMotion {
        x: f64,
        y: f64,
    },
    PointerButton {
        button: u32,
        pressed: bool,
    },
    /// Vertical scroll in logical pixels (positive = scroll content down).
    Scroll {
        dy: f64,
    },
    KeyboardFocus(bool),
    Key {
        key: u32,
        pressed: bool,
    },
    Modifiers {
        depressed: u32,
        latched: u32,
        locked: u32,
        group: u32,
    },
    Keymap {
        fd: i32,
        size: u32,
    },
    RepeatInfo {
        rate: i32,
        delay: i32,
    },
    Paste(String),
}

struct ShmBuffer {
    id: u32,
    pool: u32,
    fd: i32,
    ptr: *mut u32,
    len_bytes: usize,
    width: u32,
    height: u32,
    busy: bool,
}

struct Output {
    id: u32,
    global: u32,
    scale: i32,
}

struct Offer {
    id: u32,
    mimes: Vec<String>,
}

/// Outgoing message builder (native endian, 32-bit aligned).
struct Msg {
    buf: Vec<u8>,
    opcode: u16,
}

impl Msg {
    fn new(obj: u32, opcode: u16) -> Self {
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&obj.to_ne_bytes());
        buf.extend_from_slice(&[0; 4]);
        Msg { buf, opcode }
    }
    fn u(mut self, v: u32) -> Self {
        self.buf.extend_from_slice(&v.to_ne_bytes());
        self
    }
    fn i(mut self, v: i32) -> Self {
        self.buf.extend_from_slice(&v.to_ne_bytes());
        self
    }
    fn s(mut self, s: &str) -> Self {
        let len = s.len() + 1;
        self.buf.extend_from_slice(&(len as u32).to_ne_bytes());
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        self
    }
    fn finish(mut self) -> Vec<u8> {
        let header = ((self.buf.len() as u32) << 16) | self.opcode as u32;
        self.buf[4..8].copy_from_slice(&header.to_ne_bytes());
        self.buf
    }
}

/// Incoming event argument reader.
struct Args<'a> {
    p: &'a [u8],
    off: usize,
}

impl<'a> Args<'a> {
    fn u(&mut self) -> u32 {
        let v = self
            .p
            .get(self.off..self.off + 4)
            .map_or(0, |b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
        self.off += 4;
        v
    }
    fn i(&mut self) -> i32 {
        self.u() as i32
    }
    fn fixed(&mut self) -> f64 {
        self.i() as f64 / 256.0
    }
    fn string(&mut self) -> String {
        let len = self.u() as usize;
        let end = (self.off + len).min(self.p.len());
        let raw = &self.p[self.off.min(end)..end];
        let s = String::from_utf8_lossy(raw.strip_suffix(&[0]).unwrap_or(raw)).into_owned();
        self.off += (len + 3) & !3;
        s
    }
    fn array(&mut self) -> &'a [u8] {
        let len = self.u() as usize;
        let end = (self.off + len).min(self.p.len());
        let raw = &self.p[self.off.min(end)..end];
        self.off += (len + 3) & !3;
        raw
    }
}

pub struct Window {
    stream: UnixStream,
    next_id: u32,
    rx: Vec<u8>,
    rx_fds: VecDeque<i32>,
    pub events: VecDeque<Event>,
    pub alive: bool,

    registry: u32,
    compositor: u32,
    compositor_ver: u32,
    shm: u32,
    wm_base: u32,
    seat: u32,
    deco_mgr: u32,
    frac_mgr: u32,
    viewporter: u32,
    cursor_mgr: u32,
    ddm: u32,
    blur_mgr: u32,
    outputs: Vec<Output>,

    surface: u32,
    xdg_surface: u32,
    toplevel: u32,
    frac_scale: u32,
    viewport: u32,
    pointer: u32,
    keyboard: u32,
    cursor_dev: u32,
    data_device: u32,

    sync_cb: u32,
    sync_done: bool,
    configured: bool,
    is_maximized: bool,
    pending_w: u32,
    pending_h: u32,
    pub logical_w: u32,
    pub logical_h: u32,
    bounds_w: u32,
    bounds_h: u32,
    scale120: u32,
    preferred_int_scale: i32,
    entered: Vec<u32>,
    applied_buffer_scale: i32,
    applied_dest: (u32, u32),

    buffers: Vec<ShmBuffer>,
    frame_cb: u32,
    frame_pending: bool,
    pointer_serial: u32,
    input_serial: u32,
    cursor: CursorShape,

    source: u32,
    clip_text: String,
    offers: Vec<Offer>,
    selection_offer: u32,
    paste_rx: Option<Receiver<String>>,
}

fn socket_path() -> Option<PathBuf> {
    let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
    let p = PathBuf::from(&display);
    if p.is_absolute() {
        return Some(p);
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok()?;
    Some(PathBuf::from(runtime).join(display))
}

impl Window {
    /// Connect to the compositor and create a configured, server-side
    /// decorated toplevel. Returns an error string for the caller to log.
    pub fn open(
        title: &str,
        app_id: &str,
        width: u32,
        height: u32,
        min: (u32, u32),
    ) -> Result<Window, String> {
        let path = socket_path().ok_or("XDG_RUNTIME_DIR is not set")?;
        let stream =
            UnixStream::connect(&path).map_err(|e| format!("connect {}: {e}", path.display()))?;
        let mut w = Window {
            stream,
            next_id: 2,
            rx: Vec::with_capacity(RX_CHUNK),
            rx_fds: VecDeque::new(),
            events: VecDeque::new(),
            alive: true,
            registry: 0,
            compositor: 0,
            compositor_ver: 0,
            shm: 0,
            wm_base: 0,
            seat: 0,
            deco_mgr: 0,
            frac_mgr: 0,
            viewporter: 0,
            cursor_mgr: 0,
            ddm: 0,
            blur_mgr: 0,
            outputs: Vec::new(),
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            frac_scale: 0,
            viewport: 0,
            pointer: 0,
            keyboard: 0,
            cursor_dev: 0,
            data_device: 0,
            sync_cb: 0,
            sync_done: false,
            configured: false,
            is_maximized: false,
            pending_w: 0,
            pending_h: 0,
            logical_w: width,
            logical_h: height,
            bounds_w: 0,
            bounds_h: 0,
            scale120: SCALE_DENOMINATOR,
            preferred_int_scale: 0,
            entered: Vec::new(),
            applied_buffer_scale: 1,
            applied_dest: (0, 0),
            buffers: Vec::new(),
            frame_cb: 0,
            frame_pending: false,
            pointer_serial: 0,
            input_serial: 0,
            cursor: CursorShape::Default,
            source: 0,
            clip_text: String::new(),
            offers: Vec::new(),
            selection_offer: 0,
            paste_rx: None,
        };

        w.registry = w.alloc();
        let reg = w.registry;
        w.send(Msg::new(DISPLAY_ID, 1).u(reg));
        w.roundtrip()?;
        if w.compositor == 0 || w.shm == 0 || w.wm_base == 0 {
            return Err("compositor lacks wl_compositor/wl_shm/xdg_wm_base".into());
        }
        // Second roundtrip: seat capabilities, output scales.
        w.roundtrip()?;

        w.surface = w.alloc();
        let (comp, surf) = (w.compositor, w.surface);
        w.send(Msg::new(comp, 0).u(surf));
        if w.frac_mgr != 0 && w.viewporter != 0 {
            w.frac_scale = w.alloc();
            let (m, f) = (w.frac_mgr, w.frac_scale);
            w.send(Msg::new(m, 1).u(f).u(surf));
            w.viewport = w.alloc();
            let (vp_mgr, vp) = (w.viewporter, w.viewport);
            w.send(Msg::new(vp_mgr, 1).u(vp).u(surf));
        }
        w.xdg_surface = w.alloc();
        let (wm, xs) = (w.wm_base, w.xdg_surface);
        w.send(Msg::new(wm, 2).u(xs).u(surf));
        w.toplevel = w.alloc();
        let tl = w.toplevel;
        w.send(Msg::new(xs, 1).u(tl));
        w.send(Msg::new(tl, 2).s(title));
        w.send(Msg::new(tl, 3).s(app_id));
        w.send(Msg::new(tl, 8).i(min.0 as i32).i(min.1 as i32));
        if w.deco_mgr != 0 {
            let deco = w.alloc();
            let dm = w.deco_mgr;
            w.send(Msg::new(dm, 1).u(deco).u(tl));
            w.send(Msg::new(deco, 1).u(DECORATION_MODE_SERVER));
        }
        if w.blur_mgr != 0 {
            let blur = w.alloc();
            let bm = w.blur_mgr;
            w.send(Msg::new(bm, 0).u(blur).u(surf));
            w.send(Msg::new(blur, 1).u(0)); // whole surface
            w.send(Msg::new(blur, 0));
        }
        w.send(Msg::new(surf, 6)); // initial commit -> configure

        for _ in 0..200 {
            if w.configured {
                break;
            }
            w.dispatch(20);
            if !w.alive {
                return Err("connection closed during setup".into());
            }
        }
        if !w.configured {
            return Err("compositor never configured the toplevel".into());
        }
        if w.bounds_w > 0 && w.bounds_h > 0 {
            w.logical_w = w.logical_w.min(w.bounds_w);
            w.logical_h = w.logical_h.min(w.bounds_h);
        }
        log_info!(
            "wayland: {}x{} logical, scale {:.2}, fractional {}, server-side frame {}, blur {}, cursor shapes {}, clipboard {}",
            w.logical_w,
            w.logical_h,
            w.scale(),
            w.frac_scale != 0,
            w.deco_mgr != 0,
            w.blur_mgr != 0,
            w.cursor_mgr != 0,
            w.ddm != 0
        );
        Ok(w)
    }

    fn alloc(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn roundtrip(&mut self) -> Result<(), String> {
        self.sync_done = false;
        self.sync_cb = self.alloc();
        let cb = self.sync_cb;
        self.send(Msg::new(DISPLAY_ID, 0).u(cb));
        for _ in 0..250 {
            self.dispatch(20);
            if self.sync_done {
                return Ok(());
            }
            if !self.alive {
                break;
            }
        }
        Err("wayland roundtrip timed out".into())
    }

    /// Effective output scale (fractional when supported).
    pub fn scale(&self) -> f64 {
        if self.frac_scale != 0 {
            self.scale120 as f64 / SCALE_DENOMINATOR as f64
        } else {
            self.int_scale() as f64
        }
    }

    fn int_scale(&self) -> i32 {
        if self.preferred_int_scale > 0 {
            return self.preferred_int_scale;
        }
        self.outputs
            .iter()
            .filter(|o| self.entered.contains(&o.id))
            .map(|o| o.scale)
            .max()
            .unwrap_or(1)
            .max(1)
    }

    /// Physical buffer size for the current logical size and scale.
    pub fn physical_size(&self) -> (u32, u32) {
        if self.frac_scale != 0 {
            let s = self.scale();
            (
                ((self.logical_w as f64) * s).round().max(1.0) as u32,
                ((self.logical_h as f64) * s).round().max(1.0) as u32,
            )
        } else {
            let s = self.int_scale() as u32;
            (self.logical_w * s, self.logical_h * s)
        }
    }

    /// KWin blur-behind is available, so translucent surfaces look like frosted glass.
    pub fn has_blur(&self) -> bool {
        self.blur_mgr != 0
    }

    /// The compositor draws no frame, so the window has to. Then: is it maximized?
    pub fn own_frame(&self) -> Option<bool> {
        (self.deco_mgr == 0).then_some(self.is_maximized)
    }

    /// The mouse takes the window along until its button is released.
    pub fn start_move(&mut self) {
        let (tl, seat, serial) = (self.toplevel, self.seat, self.input_serial);
        self.send(Msg::new(tl, 5).u(seat).u(serial));
    }

    /// The mouse pulls these edges until its button is released.
    pub fn start_resize(&mut self, edges: u32) {
        let (tl, seat, serial) = (self.toplevel, self.seat, self.input_serial);
        self.send(Msg::new(tl, 6).u(seat).u(serial).u(edges));
    }

    pub fn show_menu(&mut self, x: i32, y: i32) {
        let (tl, seat, serial) = (self.toplevel, self.seat, self.input_serial);
        self.send(Msg::new(tl, 4).u(seat).u(serial).i(x).i(y));
    }

    pub fn toggle_maximized(&mut self) {
        let request = if self.is_maximized { 10 } else { 9 };
        self.send(Msg::new(self.toplevel, request));
    }

    pub fn minimize(&mut self) {
        self.send(Msg::new(self.toplevel, 13));
    }

    pub fn can_render(&self) -> bool {
        self.alive && self.configured && !self.frame_pending
    }

    /// Render a frame into a free shm buffer and commit it.
    pub fn render(&mut self, draw: impl FnOnce(&mut [u32], u32, u32)) -> bool {
        if !self.can_render() {
            return false;
        }
        let (pw, ph) = self.physical_size();
        let Some(idx) = self.acquire_buffer(pw, ph) else {
            return false;
        };
        {
            let b = &self.buffers[idx];
            let px = unsafe { core::slice::from_raw_parts_mut(b.ptr, b.len_bytes / 4) };
            draw(px, pw, ph);
        }
        let (surf, bid) = (self.surface, self.buffers[idx].id);
        self.buffers[idx].busy = true;
        if self.viewport != 0 {
            let dest = (self.logical_w, self.logical_h);
            if self.applied_dest != dest {
                let vp = self.viewport;
                self.send(Msg::new(vp, 2).i(dest.0 as i32).i(dest.1 as i32));
                self.applied_dest = dest;
            }
        } else if self.compositor_ver >= 3 {
            let s = self.int_scale();
            if s != self.applied_buffer_scale {
                self.send(Msg::new(surf, 8).i(s));
                self.applied_buffer_scale = s;
            }
        }
        self.send(Msg::new(surf, 1).u(bid).i(0).i(0));
        self.send(Msg::new(surf, 9).i(0).i(0).i(pw as i32).i(ph as i32));
        self.frame_cb = self.alloc();
        let cb = self.frame_cb;
        self.send(Msg::new(surf, 3).u(cb));
        self.frame_pending = true;
        self.send(Msg::new(surf, 6));
        true
    }

    fn acquire_buffer(&mut self, w: u32, h: u32) -> Option<usize> {
        // Drop idle buffers that no longer match the surface size.
        let mut i = 0;
        while i < self.buffers.len() {
            let b = &self.buffers[i];
            if !b.busy && (b.width != w || b.height != h) {
                let b = self.buffers.remove(i);
                self.destroy_buffer(b);
            } else {
                i += 1;
            }
        }
        if let Some(i) = self
            .buffers
            .iter()
            .position(|b| !b.busy && b.width == w && b.height == h)
        {
            return Some(i);
        }
        if self.buffers.len() >= MAX_BUFFERS {
            return None;
        }
        let b = self.create_buffer(w, h)?;
        self.buffers.push(b);
        Some(self.buffers.len() - 1)
    }

    fn create_buffer(&mut self, w: u32, h: u32) -> Option<ShmBuffer> {
        let len_bytes = (w as usize) * (h as usize) * 4;
        let fd = unsafe { sys::memfd_create(c"gbgui-shm".as_ptr(), sys::MFD_CLOEXEC) };
        if fd < 0 {
            log_error!("memfd_create failed: {}", std::io::Error::last_os_error());
            return None;
        }
        if unsafe { sys::ftruncate(fd, len_bytes as i64) } != 0 {
            unsafe { sys::close(fd) };
            return None;
        }
        let ptr = unsafe {
            sys::mmap(
                core::ptr::null_mut(),
                len_bytes,
                sys::PROT_READ | sys::PROT_WRITE,
                sys::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == sys::map_failed() {
            unsafe { sys::close(fd) };
            return None;
        }
        let pool = self.alloc();
        let shm = self.shm;
        self.send_fd(Msg::new(shm, 0).u(pool).i(len_bytes as i32), fd);
        let id = self.alloc();
        self.send(
            Msg::new(pool, 0)
                .u(id)
                .i(0)
                .i(w as i32)
                .i(h as i32)
                .i((w * 4) as i32)
                .u(WL_SHM_FORMAT_ARGB8888),
        );
        log_debug!("shm buffer {id} {w}x{h}");
        Some(ShmBuffer {
            id,
            pool,
            fd,
            ptr: ptr as *mut u32,
            len_bytes,
            width: w,
            height: h,
            busy: false,
        })
    }

    fn destroy_buffer(&mut self, b: ShmBuffer) {
        self.send(Msg::new(b.id, 0));
        self.send(Msg::new(b.pool, 1));
        unsafe {
            sys::munmap(b.ptr as *mut core::ffi::c_void, b.len_bytes);
            sys::close(b.fd);
        }
    }

    pub fn set_cursor(&mut self, shape: CursorShape) {
        if self.cursor_dev == 0 || self.pointer_serial == 0 || self.cursor == shape {
            return;
        }
        self.cursor = shape;
        let (dev, serial) = (self.cursor_dev, self.pointer_serial);
        self.send(Msg::new(dev, 1).u(serial).u(shape as u32));
    }

    /// Offer `text` as the clipboard selection.
    pub fn copy_to_clipboard(&mut self, text: String) -> bool {
        if self.ddm == 0 || self.data_device == 0 || self.input_serial == 0 {
            log_warn!("clipboard unavailable (no data device or input serial)");
            return false;
        }
        if self.source != 0 {
            let old = self.source;
            self.send(Msg::new(old, 1));
        }
        self.source = self.alloc();
        let (ddm, src) = (self.ddm, self.source);
        self.send(Msg::new(ddm, 0).u(src));
        for m in TEXT_MIMES {
            self.send(Msg::new(src, 0).s(m));
        }
        let (dd, serial) = (self.data_device, self.input_serial);
        self.send(Msg::new(dd, 1).u(src).u(serial));
        self.clip_text = text;
        true
    }

    /// Request the current clipboard text; it arrives later as `Event::Paste`.
    pub fn request_paste(&mut self) {
        if self.selection_offer == 0 || self.paste_rx.is_some() {
            return;
        }
        let Some(offer) = self.offers.iter().find(|o| o.id == self.selection_offer) else {
            return;
        };
        let Some(mime) = TEXT_MIMES
            .iter()
            .find(|m| offer.mimes.iter().any(|x| x == *m))
            .map(|m| m.to_string())
        else {
            return;
        };
        let mut fds = [0i32; 2];
        if unsafe { sys::pipe2(fds.as_mut_ptr(), sys::O_CLOEXEC) } != 0 {
            return;
        }
        let oid = offer.id;
        self.send_fd(Msg::new(oid, 1).s(&mime), fds[1]);
        unsafe { sys::close(fds[1]) };
        let (tx, rx) = channel();
        let read_fd = fds[0];
        std::thread::spawn(move || {
            let mut f = unsafe { std::fs::File::from_raw_fd(read_fd) };
            let mut buf = Vec::new();
            let _ = f.read_to_end(&mut buf);
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
        });
        self.paste_rx = Some(rx);
    }

    pub fn paste_pending(&self) -> bool {
        self.paste_rx.is_some()
    }

    fn send(&mut self, m: Msg) {
        self.send_raw(&m.finish(), None);
    }

    fn send_fd(&mut self, m: Msg, fd: i32) {
        self.send_raw(&m.finish(), Some(fd));
    }

    fn send_raw(&mut self, data: &[u8], fd: Option<i32>) {
        if !self.alive {
            return;
        }
        let mut iov = sys::IoVec {
            iov_base: data.as_ptr() as *mut core::ffi::c_void,
            iov_len: data.len(),
        };
        let mut cmsg = [0u64; 3]; // 16-byte header + 4-byte fd, 8-byte aligned
        let mut msg = sys::MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        if let Some(fd) = fd {
            let bytes = unsafe {
                core::slice::from_raw_parts_mut(cmsg.as_mut_ptr() as *mut u8, size_of_val(&cmsg))
            };
            bytes[0..8].copy_from_slice(&((sys::CMSG_HDR_LEN + 4) as u64).to_ne_bytes());
            bytes[8..12].copy_from_slice(&sys::SOL_SOCKET.to_ne_bytes());
            bytes[12..16].copy_from_slice(&sys::SCM_RIGHTS.to_ne_bytes());
            bytes[16..20].copy_from_slice(&fd.to_ne_bytes());
            msg.msg_control = cmsg.as_mut_ptr() as *mut core::ffi::c_void;
            msg.msg_controllen = size_of_val(&cmsg);
        }
        let n = unsafe { sys::sendmsg(self.stream.as_raw_fd(), &msg, 0) };
        if n < 0 {
            log_error!(
                "wayland sendmsg failed: {}",
                std::io::Error::last_os_error()
            );
            self.alive = false;
        }
    }

    /// Wait up to `timeout_ms` for compositor events and dispatch them.
    pub fn dispatch(&mut self, timeout_ms: i32) {
        if let Some(rx) = &self.paste_rx
            && let Ok(text) = rx.try_recv()
        {
            self.paste_rx = None;
            self.events.push_back(Event::Paste(text));
        }
        if !self.alive {
            return;
        }
        let mut pfd = sys::PollFd {
            fd: self.stream.as_raw_fd(),
            events: sys::POLLIN,
            revents: 0,
        };
        let r = unsafe { sys::poll(&mut pfd, 1, timeout_ms) };
        if r <= 0 {
            return;
        }
        if pfd.revents & sys::POLLIN == 0 {
            log_error!("wayland socket hangup");
            self.alive = false;
            return;
        }
        let mut buf = vec![0u8; RX_CHUNK];
        let mut iov = sys::IoVec {
            iov_base: buf.as_mut_ptr() as *mut core::ffi::c_void,
            iov_len: buf.len(),
        };
        let mut cmsg = [0u64; (sys::CMSG_HDR_LEN + 4 * MAX_RX_FDS).div_ceil(8)];
        let mut msg = sys::MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cmsg.as_mut_ptr() as *mut core::ffi::c_void,
            msg_controllen: size_of_val(&cmsg),
            msg_flags: 0,
        };
        let n = unsafe { sys::recvmsg(self.stream.as_raw_fd(), &mut msg, sys::MSG_CMSG_CLOEXEC) };
        if n <= 0 {
            log_error!("wayland connection closed by compositor");
            self.alive = false;
            return;
        }
        if msg.msg_controllen >= sys::CMSG_HDR_LEN {
            let bytes = unsafe {
                core::slice::from_raw_parts(cmsg.as_ptr() as *const u8, msg.msg_controllen)
            };
            let mut off = 0;
            while off + sys::CMSG_HDR_LEN <= bytes.len() {
                let len =
                    u64::from_ne_bytes(bytes[off..off + 8].try_into().unwrap_or([0; 8])) as usize;
                let level =
                    i32::from_ne_bytes(bytes[off + 8..off + 12].try_into().unwrap_or([0; 4]));
                let ty = i32::from_ne_bytes(bytes[off + 12..off + 16].try_into().unwrap_or([0; 4]));
                if len < sys::CMSG_HDR_LEN || off + len > bytes.len() {
                    break;
                }
                if level == sys::SOL_SOCKET && ty == sys::SCM_RIGHTS {
                    let mut p = off + sys::CMSG_HDR_LEN;
                    while p + 4 <= off + len {
                        let fd = i32::from_ne_bytes(bytes[p..p + 4].try_into().unwrap_or([0; 4]));
                        self.rx_fds.push_back(fd);
                        p += 4;
                    }
                }
                off += (len + 7) & !7;
            }
        }
        self.rx.extend_from_slice(&buf[..n as usize]);
        let mut off = 0;
        while off + 8 <= self.rx.len() {
            let obj = u32::from_ne_bytes(self.rx[off..off + 4].try_into().unwrap_or([0; 4]));
            let hdr = u32::from_ne_bytes(self.rx[off + 4..off + 8].try_into().unwrap_or([0; 4]));
            let size = (hdr >> 16) as usize;
            let op = (hdr & 0xffff) as u16;
            if size < 8 || off + size > self.rx.len() {
                break;
            }
            let payload = self.rx[off + 8..off + size].to_vec();
            off += size;
            self.handle(obj, op, &payload);
        }
        self.rx.drain(..off);
    }

    fn bind(&mut self, name: u32, iface: &str, version: u32) -> u32 {
        let id = self.alloc();
        let reg = self.registry;
        self.send(Msg::new(reg, 0).u(name).s(iface).u(version).u(id));
        id
    }

    fn handle(&mut self, obj: u32, op: u16, payload: &[u8]) {
        let mut a = Args { p: payload, off: 0 };
        if obj == DISPLAY_ID {
            if op == 0 {
                let id = a.u();
                let code = a.u();
                let msg = a.string();
                log_error!("wayland protocol error on object {id} (code {code}): {msg}");
                self.alive = false;
            }
            return;
        }
        if obj == self.sync_cb && op == 0 {
            self.sync_done = true;
            return;
        }
        if obj == self.registry {
            if op == 0 {
                let name = a.u();
                let iface = a.string();
                let ver = a.u();
                self.on_global(name, &iface, ver);
            } else if op == 1 {
                let name = a.u();
                self.outputs.retain(|o| o.global != name);
            }
            return;
        }
        if obj == self.wm_base && op == 0 {
            let serial = a.u();
            let wm = self.wm_base;
            self.send(Msg::new(wm, 3).u(serial));
            return;
        }
        if obj == self.toplevel {
            match op {
                0 => {
                    self.pending_w = a.i().max(0) as u32;
                    self.pending_h = a.i().max(0) as u32;
                    self.is_maximized = a
                        .array()
                        .as_chunks::<4>()
                        .0
                        .contains(&STATE_MAXIMIZED.to_ne_bytes());
                }
                1 => self.events.push_back(Event::CloseRequested),
                2 => {
                    self.bounds_w = a.i().max(0) as u32;
                    self.bounds_h = a.i().max(0) as u32;
                }
                _ => {}
            }
            return;
        }
        if obj == self.xdg_surface && op == 0 {
            let serial = a.u();
            let xs = self.xdg_surface;
            self.send(Msg::new(xs, 4).u(serial));
            self.configured = true;
            if self.pending_w > 0 && self.pending_h > 0 {
                self.logical_w = self.pending_w;
                self.logical_h = self.pending_h;
            }
            self.events.push_back(Event::Configure);
            return;
        }
        if obj == self.frame_cb && op == 0 {
            self.frame_pending = false;
            return;
        }
        if let Some(b) = self.buffers.iter_mut().find(|b| b.id == obj) {
            if op == 0 {
                b.busy = false;
            }
            return;
        }
        if obj == self.frac_scale && op == 0 {
            let s = a.u().max(1);
            if s != self.scale120 {
                self.scale120 = s;
                self.events.push_back(Event::ScaleChanged);
            }
            return;
        }
        if obj == self.surface {
            match op {
                0 => {
                    let out = a.u();
                    if !self.entered.contains(&out) {
                        self.entered.push(out);
                        self.events.push_back(Event::ScaleChanged);
                    }
                }
                1 => {
                    let out = a.u();
                    self.entered.retain(|&o| o != out);
                    self.events.push_back(Event::ScaleChanged);
                }
                2 => {
                    self.preferred_int_scale = a.i();
                    self.events.push_back(Event::ScaleChanged);
                }
                _ => {}
            }
            return;
        }
        if let Some(o) = self.outputs.iter_mut().find(|o| o.id == obj) {
            if op == 3 {
                o.scale = a.i();
                self.events.push_back(Event::ScaleChanged);
            }
            return;
        }
        if obj == self.seat {
            if op == 0 {
                let caps = a.u();
                if caps & 1 != 0 && self.pointer == 0 {
                    self.pointer = self.alloc();
                    let (s, p) = (self.seat, self.pointer);
                    self.send(Msg::new(s, 0).u(p));
                    if self.cursor_mgr != 0 {
                        self.cursor_dev = self.alloc();
                        let (m, d) = (self.cursor_mgr, self.cursor_dev);
                        self.send(Msg::new(m, 1).u(d).u(p));
                    }
                }
                if caps & 2 != 0 && self.keyboard == 0 {
                    self.keyboard = self.alloc();
                    let (s, k) = (self.seat, self.keyboard);
                    self.send(Msg::new(s, 1).u(k));
                }
            }
            return;
        }
        if obj == self.pointer {
            self.on_pointer(op, &mut a);
            return;
        }
        if obj == self.keyboard {
            self.on_keyboard(op, &mut a);
            return;
        }
        if obj == self.data_device {
            match op {
                0 => {
                    let id = a.u();
                    self.offers.push(Offer {
                        id,
                        mimes: Vec::new(),
                    });
                }
                5 => {
                    let id = a.u();
                    let stale: Vec<u32> = self
                        .offers
                        .iter()
                        .filter(|o| o.id != id)
                        .map(|o| o.id)
                        .collect();
                    for sid in stale {
                        self.send(Msg::new(sid, 2));
                    }
                    self.offers.retain(|o| o.id == id);
                    self.selection_offer = id;
                }
                _ => {}
            }
            return;
        }
        if let Some(o) = self.offers.iter_mut().find(|o| o.id == obj) {
            if op == 0 {
                let mime = a.string();
                o.mimes.push(mime);
            }
            return;
        }
        if obj == self.source && self.source != 0 {
            match op {
                1 => {
                    let _mime = a.string();
                    if let Some(fd) = self.rx_fds.pop_front() {
                        let text = self.clip_text.clone();
                        std::thread::spawn(move || {
                            let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
                            let _ = std::io::Write::write_all(&mut f, text.as_bytes());
                        });
                    }
                }
                2 => {
                    let src = self.source;
                    self.send(Msg::new(src, 1));
                    self.source = 0;
                }
                _ => {}
            }
        }
    }

    fn on_global(&mut self, name: u32, iface: &str, ver: u32) {
        match iface {
            "wl_compositor" if self.compositor == 0 => {
                self.compositor_ver = ver.min(6);
                self.compositor = self.bind(name, iface, self.compositor_ver);
            }
            "wl_shm" if self.shm == 0 => self.shm = self.bind(name, iface, 1),
            "xdg_wm_base" if self.wm_base == 0 => self.wm_base = self.bind(name, iface, ver.min(4)),
            "wl_seat" if self.seat == 0 => {
                self.seat = self.bind(name, iface, ver.min(5));
                if self.ddm != 0 {
                    self.make_data_device();
                }
            }
            "wl_output" => {
                let id = self.bind(name, iface, ver.min(3));
                self.outputs.push(Output {
                    id,
                    global: name,
                    scale: 1,
                });
            }
            "zxdg_decoration_manager_v1" if self.deco_mgr == 0 => {
                self.deco_mgr = self.bind(name, iface, 1)
            }
            "wp_fractional_scale_manager_v1" if self.frac_mgr == 0 => {
                self.frac_mgr = self.bind(name, iface, 1)
            }
            "wp_viewporter" if self.viewporter == 0 => self.viewporter = self.bind(name, iface, 1),
            "wp_cursor_shape_manager_v1" if self.cursor_mgr == 0 => {
                self.cursor_mgr = self.bind(name, iface, 1)
            }
            "wl_data_device_manager" if self.ddm == 0 => {
                self.ddm = self.bind(name, iface, ver.min(3));
                if self.seat != 0 {
                    self.make_data_device();
                }
            }
            "org_kde_kwin_blur_manager" if self.blur_mgr == 0 => {
                self.blur_mgr = self.bind(name, iface, 1)
            }
            _ => {}
        }
    }

    fn make_data_device(&mut self) {
        if self.data_device != 0 {
            return;
        }
        self.data_device = self.alloc();
        let (ddm, dd, seat) = (self.ddm, self.data_device, self.seat);
        self.send(Msg::new(ddm, 1).u(dd).u(seat));
    }

    fn on_pointer(&mut self, op: u16, a: &mut Args) {
        match op {
            0 => {
                self.pointer_serial = a.u();
                let _surface = a.u();
                let x = a.fixed();
                let y = a.fixed();
                // Force the shape to be re-sent for the new enter serial.
                self.cursor = CursorShape::Text;
                self.set_cursor(CursorShape::Default);
                self.events.push_back(Event::PointerEnter { x, y });
            }
            1 => self.events.push_back(Event::PointerLeave),
            2 => {
                let _time = a.u();
                let x = a.fixed();
                let y = a.fixed();
                self.events.push_back(Event::PointerMotion { x, y });
            }
            3 => {
                let serial = a.u();
                let _time = a.u();
                let button = a.u();
                let state = a.u();
                self.input_serial = serial;
                self.events.push_back(Event::PointerButton {
                    button,
                    pressed: state == 1,
                });
            }
            4 => {
                let _time = a.u();
                let axis = a.u();
                let v = a.fixed();
                if axis == 0 && v != 0.0 {
                    self.events.push_back(Event::Scroll { dy: v });
                }
            }
            _ => {}
        }
    }

    fn on_keyboard(&mut self, op: u16, a: &mut Args) {
        match op {
            0 => {
                let format = a.u();
                let size = a.u();
                if let Some(fd) = self.rx_fds.pop_front() {
                    if format == 1 {
                        self.events.push_back(Event::Keymap { fd, size });
                    } else {
                        unsafe { sys::close(fd) };
                    }
                }
            }
            1 => {
                self.input_serial = a.u();
                let _surface = a.u();
                let _keys = a.array();
                self.events.push_back(Event::KeyboardFocus(true));
            }
            2 => self.events.push_back(Event::KeyboardFocus(false)),
            3 => {
                let serial = a.u();
                let _time = a.u();
                let key = a.u();
                let state = a.u();
                self.input_serial = serial;
                self.events.push_back(Event::Key {
                    key,
                    pressed: state == 1,
                });
            }
            4 => {
                let _serial = a.u();
                let depressed = a.u();
                let latched = a.u();
                let locked = a.u();
                let group = a.u();
                self.events.push_back(Event::Modifiers {
                    depressed,
                    latched,
                    locked,
                    group,
                });
            }
            5 => {
                let rate = a.i();
                let delay = a.i();
                self.events.push_back(Event::RepeatInfo { rate, delay });
            }
            _ => {}
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        for b in std::mem::take(&mut self.buffers) {
            unsafe {
                sys::munmap(b.ptr as *mut core::ffi::c_void, b.len_bytes);
                sys::close(b.fd);
            }
        }
        for fd in self.rx_fds.drain(..) {
            unsafe { sys::close(fd) };
        }
    }
}
