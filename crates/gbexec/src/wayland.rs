//! Zero-dependency pure-Rust Wayland (`wl_compositor`, `wl_shm`, `xdg_wm_base`,
//! `wl_seat`) wire-protocol client over Unix domain sockets + `memfd_create` + `SCM_RIGHTS`.
//!
//! When `WAYLAND_DISPLAY` is available, opens a real native Linux Wayland desktop
//! window (KDE KWin, Weston, Sway, GNOME, etc.). When running headless (e.g. CI),
//! falls back cleanly to an offscreen ARGB8888 surface.

use crate::runtime::{MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE, mmap, munmap, syscall};
use core::ffi::c_void;
use core::ptr;
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::path::PathBuf;

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_CLOEXEC: i32 = 0x80000;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_DONTWAIT: i32 = 0x40;
const MAP_SHARED: i32 = 0x01;
const SYS_MEMFD_CREATE: i64 = 319;
const MFD_CLOEXEC: u32 = 1;
const POLLIN: i16 = 0x0001;

const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const WL_SHM_FORMAT_XRGB8888: u32 = 1;

// DRM FourCC codes for zwp_linux_dmabuf_v1 zero-copy GPU presentation
const DRM_FORMAT_ABGR8888: u32 = 0x3432_4241; // 'AB24'
const DRM_FORMAT_XBGR8888: u32 = 0x3432_4258; // 'XB24'
const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241; // 'AR24'
const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258; // 'XR24'
const DRM_FORMAT_ABGR2101010: u32 = 0x3033_4241; // 'AB30'
const DRM_FORMAT_XBGR2101010: u32 = 0x3033_4258; // 'XB30'
const DRM_FORMAT_ARGB2101010: u32 = 0x3033_5241; // 'AR30'
const DRM_FORMAT_XRGB2101010: u32 = 0x3033_5258; // 'XR30'
const MAX_CACHED_DMABUF_BUFFERS: usize = 8;

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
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
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    fn connect(fd: i32, addr: *const SockAddrUn, len: u32) -> i32;
    fn sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: i32) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn close(fd: i32) -> i32;
}

#[derive(Debug, Clone)]
pub enum WindowEvent {
    Configured,
    Resized {
        width: u32,
        height: u32,
    },
    CloseRequested,
    FocusChanged(bool),
    Key {
        code: u32,
        pressed: bool,
    },
    Modifiers {
        depressed: u32,
        locked: u32,
    },
    PointerMotion {
        x: i32,
        y: i32,
    },
    PointerButton {
        x: i32,
        y: i32,
        button: u32,
        pressed: bool,
        serial: u32,
    },
    PointerWheel {
        x: i32,
        y: i32,
        delta_x: i32,
        delta_y: i32,
    },
    PopupPointerMotion {
        hwnd_id: usize,
        x: i32,
        y: i32,
    },
    PopupPointerButton {
        hwnd_id: usize,
        x: i32,
        y: i32,
        button: u32,
        pressed: bool,
        serial: u32,
    },
    PopupPointerWheel {
        hwnd_id: usize,
        x: i32,
        y: i32,
        delta_x: i32,
        delta_y: i32,
    },
    PopupDismissed {
        hwnd_id: usize,
    },
}

struct CachedDmabufBuffer {
    tex_key: u64,
    src_w: u32,
    src_h: u32,
    fourcc: u32,
    modifier: u64,
    buffer_id: u32,
    in_use: bool,
}

struct WaylandPopup {
    hwnd_id: usize,
    width: u32,
    height: u32,
    rel_x: i32,
    rel_y: i32,
    shm_fd: i32,
    pixels: *mut u32,
    pixel_bytes: usize,
    surface_id: u32,
    xdg_surface_id: u32,
    xdg_popup_id: u32,
    pool_id: u32,
    buffer_id: u32,
    configured: bool,
}

pub struct WaylandWindow {
    sock_fd: i32,
    shm_fd: i32,
    icon_shm_fd: i32,
    pub width: u32,
    pub height: u32,
    pixels: *mut u32,
    pixel_bytes: usize,
    headless: bool,

    // Wayland object IDs
    next_id: u32,
    sync_cb_id: u32,
    sync_done: bool,
    compositor_id: u32,
    shm_id: u32,
    xdg_wm_base_id: u32,
    seat_id: u32,
    seat_version: u32,
    icon_manager_id: u32,
    decoration_manager_id: u32,
    cursor_shape_mgr_id: u32,
    cursor_shape_dev_id: u32,
    dmabuf_id: u32,
    viewporter_id: u32,
    viewport_id: u32,
    viewport_dest: Option<(i32, i32)>,
    dmabuf_buffers: Vec<CachedDmabufBuffer>,
    frame_cb_id: u32,
    frame_pending: bool,
    last_frame_ms: u32,
    surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    toplevel_decoration_id: u32,
    pool_id: u32,
    buffer_id: u32,
    icon_pool_id: u32,
    icon_buffer_id: u32,
    icon_obj_id: u32,
    keyboard_id: u32,
    pointer_id: u32,

    configured: bool,
    pending_cfg_w: u32,
    pending_cfg_h: u32,
    pointer_x: i32,
    pointer_y: i32,
    pointer_surface_id: u32,
    pointer_enter_serial: u32,
    cursor_shape: u32,
    last_applied_cursor_shape: Option<u32>,
    last_button_serial: u32,
    pending_axis_v120_x: i32,
    pending_axis_v120_y: i32,
    pending_axis_discrete_x: i32,
    pending_axis_discrete_y: i32,
    pending_axis_fixed_x: i32,
    pending_axis_fixed_y: i32,
    pending_axis_has_v120_x: bool,
    pending_axis_has_v120_y: bool,
    pending_axis_has_discrete_x: bool,
    pending_axis_has_discrete_y: bool,
    popups: Vec<WaylandPopup>,
    rx_buf: Vec<u8>,
    pub events: VecDeque<WindowEvent>,
}

unsafe impl Send for WaylandWindow {}

impl WaylandWindow {
    pub fn create_with_decorations(title: &str, width: u32, height: u32, decorated: bool) -> Self {
        let w = width.clamp(1, 3840);
        let h = height.clamp(1, 2160);

        if let Some(win) = Self::try_connect_wayland(title, w, h, decorated) {
            return win;
        }
        Self::create_headless(w, h)
    }

    pub fn create_headless(width: u32, height: u32) -> Self {
        let w = width.clamp(1, 3840);
        let h = height.clamp(1, 2160);

        // Headless fallback: allocate an anonymous ARGB8888 surface so GDI still renders
        let pixel_bytes = (w as usize) * (h as usize) * 4;
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                pixel_bytes,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | 0x20,
                -1,
                0,
            )
        };
        let pixels = if ptr == MAP_FAILED {
            ptr::null_mut()
        } else {
            ptr as *mut u32
        };

        Self {
            sock_fd: -1,
            shm_fd: -1,
            icon_shm_fd: -1,
            width: w,
            height: h,
            pixels,
            pixel_bytes,
            headless: true,
            next_id: 2,
            sync_cb_id: 0,
            sync_done: true,
            compositor_id: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            seat_id: 0,
            seat_version: 0,
            icon_manager_id: 0,
            decoration_manager_id: 0,
            cursor_shape_mgr_id: 0,
            cursor_shape_dev_id: 0,
            dmabuf_id: 0,
            viewporter_id: 0,
            viewport_id: 0,
            viewport_dest: None,
            dmabuf_buffers: Vec::new(),
            frame_cb_id: 0,
            frame_pending: false,
            last_frame_ms: 0,
            surface_id: 0,
            xdg_surface_id: 0,
            xdg_toplevel_id: 0,
            toplevel_decoration_id: 0,
            pool_id: 0,
            buffer_id: 0,
            icon_pool_id: 0,
            icon_buffer_id: 0,
            icon_obj_id: 0,
            keyboard_id: 0,
            pointer_id: 0,
            configured: true,
            pending_cfg_w: 0,
            pending_cfg_h: 0,
            pointer_x: 0,
            pointer_y: 0,
            pointer_surface_id: 0,
            pointer_enter_serial: 0,
            cursor_shape: 1, // default arrow
            last_applied_cursor_shape: None,
            last_button_serial: 0,
            pending_axis_v120_x: 0,
            pending_axis_v120_y: 0,
            pending_axis_discrete_x: 0,
            pending_axis_discrete_y: 0,
            pending_axis_fixed_x: 0,
            pending_axis_fixed_y: 0,
            pending_axis_has_v120_x: false,
            pending_axis_has_v120_y: false,
            pending_axis_has_discrete_x: false,
            pending_axis_has_discrete_y: false,
            popups: Vec::new(),
            rx_buf: Vec::new(),
            events: VecDeque::new(),
        }
    }

    pub fn is_wayland(&self) -> bool {
        !self.headless
    }

    pub fn has_pointer(&self) -> bool {
        !self.headless && self.pointer_surface_id != 0
    }

    /// Update the active Wayland pointer cursor shape via `wp_cursor_shape_manager_v1`
    /// (`shape == 0` hides the cursor via `wl_pointer.set_cursor(serial, 0, 0, 0)`).
    pub fn set_cursor_shape(&mut self, shape: u32) {
        let clamped = if shape == 0 || (1..=34).contains(&shape) {
            shape
        } else {
            1
        };
        self.cursor_shape = clamped;
        self.apply_cursor_shape();
    }

    fn apply_cursor_shape(&mut self) {
        if self.headless
            || self.sock_fd < 0
            || self.pointer_id == 0
            || self.pointer_surface_id == 0
            || self.pointer_enter_serial == 0
        {
            return;
        }
        if self.last_applied_cursor_shape == Some(self.cursor_shape) {
            return;
        }
        if self.cursor_shape == 0 {
            // wl_pointer.set_cursor(serial, surface=NULL, hotspot_x=0, hotspot_y=0) -> opcode 0
            self.send_msg(
                self.pointer_id,
                0,
                &[self.pointer_enter_serial, 0, 0, 0],
                None,
            );
            self.last_applied_cursor_shape = Some(0);
            return;
        }
        if self.cursor_shape_dev_id == 0 && self.cursor_shape_mgr_id != 0 {
            let dev = self.alloc_id();
            self.cursor_shape_dev_id = dev;
            // wp_cursor_shape_manager_v1.get_pointer(new_id, pointer) -> opcode 1
            self.send_msg(self.cursor_shape_mgr_id, 1, &[dev, self.pointer_id], None);
        }
        if self.cursor_shape_dev_id != 0 {
            // wp_cursor_shape_device_v1.set_shape(serial, shape) -> opcode 1
            self.send_msg(
                self.cursor_shape_dev_id,
                1,
                &[self.pointer_enter_serial, self.cursor_shape],
                None,
            );
            self.last_applied_cursor_shape = Some(self.cursor_shape);
        }
    }

    pub fn pixels_mut(&mut self) -> &mut [u32] {
        if self.pixels.is_null() {
            &mut []
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.pixels, self.pixel_bytes / 4) }
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn wayland_socket_path() -> Option<PathBuf> {
        let display = env::var("WAYLAND_DISPLAY").ok()?;
        if display.is_empty() {
            return None;
        }
        let p = PathBuf::from(&display);
        if p.is_absolute() {
            return Some(p);
        }
        let runtime_dir = env::var("XDG_RUNTIME_DIR").ok()?;
        Some(PathBuf::from(runtime_dir).join(display))
    }

    fn try_connect_wayland(title: &str, width: u32, height: u32, decorated: bool) -> Option<Self> {
        let sock_path = Self::wayland_socket_path()?;
        let path_str = sock_path.to_str()?;
        if path_str.len() >= 107 {
            return None;
        }

        let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let mut addr = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        addr.sun_path[..path_str.len()].copy_from_slice(path_str.as_bytes());
        let addr_len = (2 + path_str.len() + 1) as u32;
        if unsafe { connect(fd, &addr, addr_len) } != 0 {
            unsafe { close(fd) };
            return None;
        }

        let mut win = Self {
            sock_fd: fd,
            shm_fd: -1,
            icon_shm_fd: -1,
            width,
            height,
            pixels: ptr::null_mut(),
            pixel_bytes: 0,
            headless: false,
            next_id: 2,
            sync_cb_id: 0,
            sync_done: false,
            compositor_id: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            seat_id: 0,
            seat_version: 0,
            icon_manager_id: 0,
            decoration_manager_id: 0,
            cursor_shape_mgr_id: 0,
            cursor_shape_dev_id: 0,
            dmabuf_id: 0,
            viewporter_id: 0,
            viewport_id: 0,
            viewport_dest: None,
            dmabuf_buffers: Vec::new(),
            frame_cb_id: 0,
            frame_pending: false,
            last_frame_ms: 0,
            surface_id: 0,
            xdg_surface_id: 0,
            xdg_toplevel_id: 0,
            toplevel_decoration_id: 0,
            pool_id: 0,
            buffer_id: 0,
            icon_pool_id: 0,
            icon_buffer_id: 0,
            icon_obj_id: 0,
            keyboard_id: 0,
            pointer_id: 0,
            configured: false,
            pending_cfg_w: 0,
            pending_cfg_h: 0,
            pointer_x: 0,
            pointer_y: 0,
            pointer_surface_id: 0,
            pointer_enter_serial: 0,
            cursor_shape: 1, // default arrow
            last_applied_cursor_shape: None,
            last_button_serial: 0,
            pending_axis_v120_x: 0,
            pending_axis_v120_y: 0,
            pending_axis_discrete_x: 0,
            pending_axis_discrete_y: 0,
            pending_axis_fixed_x: 0,
            pending_axis_fixed_y: 0,
            pending_axis_has_v120_x: false,
            pending_axis_has_v120_y: false,
            pending_axis_has_discrete_x: false,
            pending_axis_has_discrete_y: false,
            popups: Vec::new(),
            rx_buf: Vec::with_capacity(4096),
            events: VecDeque::new(),
        };

        // 1. wl_display(1).get_registry(new_id) + wl_display(1).sync(cb_id)
        let registry_id = win.alloc_id();
        let sync_cb_id = win.alloc_id();
        win.sync_cb_id = sync_cb_id;
        win.send_msg(1, 1, &[registry_id], None);
        win.send_msg(1, 0, &[sync_cb_id], None);

        // Drain ALL initial registry globals until sync callback finishes
        for _ in 0..40 {
            win.poll_and_dispatch(25);
            if win.sync_done {
                break;
            }
        }
        if win.compositor_id == 0 || win.shm_id == 0 || win.xdg_wm_base_id == 0 {
            unsafe { close(fd) };
            return None;
        }

        // 2. Create wl_surface, xdg_surface, xdg_toplevel
        win.surface_id = win.alloc_id();
        win.send_msg(win.compositor_id, 0, &[win.surface_id], None); // create_surface

        win.xdg_surface_id = win.alloc_id();
        win.send_msg(
            win.xdg_wm_base_id,
            2, // get_xdg_surface
            &[win.xdg_surface_id, win.surface_id],
            None,
        );

        win.xdg_toplevel_id = win.alloc_id();
        win.send_msg(win.xdg_surface_id, 1, &[win.xdg_toplevel_id], None); // get_toplevel

        // set_title (opcode 2 on xdg_toplevel) & set_app_id (opcode 3)
        win.send_str_msg(win.xdg_toplevel_id, 2, title);
        let exe_path = crate::runtime::MAIN_EXE_PATH
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        let app_id = std::path::Path::new(&exe_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("glassbone");
        win.send_str_msg(win.xdg_toplevel_id, 3, app_id);

        // Attach native PE .rsrc icon via xdg_toplevel_icon_manager_v1 if advertised
        if win.icon_manager_id != 0
            && !exe_path.is_empty()
            && let Some((iw, ih, ipx)) = extract_pe_icon_argb(&exe_path)
        {
            win.set_icon_argb(iw, ih, &ipx);
        }

        // Request native compositor window frame & controls (minimize/maximize/close) via
        // zxdg_decoration_manager_v1 (mode 2 = server-side, 1 = client-side).
        if win.decoration_manager_id != 0 {
            win.toplevel_decoration_id = win.alloc_id();
            // zxdg_decoration_manager_v1.get_toplevel_decoration(id, toplevel) -> opcode 1
            win.send_msg(
                win.decoration_manager_id,
                1,
                &[win.toplevel_decoration_id, win.xdg_toplevel_id],
                None,
            );
            // zxdg_toplevel_decoration_v1.set_mode(mode) -> opcode 1
            let mode = if decorated { 2u32 } else { 1u32 };
            win.send_msg(win.toplevel_decoration_id, 1, &[mode], None);
        }

        // Initial empty commit triggers compositor xdg_surface.configure
        win.send_msg(win.surface_id, 6, &[], None); // wl_surface.commit

        // Wait briefly for initial configure
        for _ in 0..30 {
            win.poll_and_dispatch(20);
            if win.configured {
                break;
            }
        }

        // 3. Allocate shared-memory pixel buffer via memfd_create + wl_shm
        if !win.create_shm_buffer(width, height) {
            unsafe { close(fd) };
            return None;
        }

        Some(win)
    }

    fn create_shm_buffer(&mut self, w: u32, h: u32) -> bool {
        let name = b"glassbone-shm\0";
        let fd =
            unsafe { syscall(SYS_MEMFD_CREATE, name.as_ptr() as u64, MFD_CLOEXEC as u64) } as i32;
        if fd < 0 {
            return false;
        }
        let byte_size = (w as usize) * (h as usize) * 4;
        if unsafe { ftruncate(fd, byte_size as i64) } != 0 {
            unsafe { close(fd) };
            return false;
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                byte_size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == MAP_FAILED {
            unsafe { close(fd) };
            return false;
        }

        self.shm_fd = fd;
        self.pixels = ptr as *mut u32;
        self.pixel_bytes = byte_size;
        self.width = w;
        self.height = h;

        self.pool_id = self.alloc_id();
        // wl_shm.create_pool(id, fd, size)
        self.send_msg(self.shm_id, 0, &[self.pool_id, byte_size as u32], Some(fd));

        self.buffer_id = self.alloc_id();
        // wl_shm_pool.create_buffer(id, offset, width, height, stride, format)
        self.send_msg(
            self.pool_id,
            0,
            &[self.buffer_id, 0, w, h, w * 4, WL_SHM_FORMAT_XRGB8888],
            None,
        );
        true
    }

    pub fn set_title(&self, title: &str) {
        if !self.headless && self.sock_fd >= 0 && self.xdg_toplevel_id != 0 {
            self.send_str_msg(self.xdg_toplevel_id, 2, title);
        }
    }

    pub fn set_decorated(&self, decorated: bool) {
        if !self.headless && self.sock_fd >= 0 && self.toplevel_decoration_id != 0 {
            let mode = if decorated { 2u32 } else { 1u32 };
            // zxdg_toplevel_decoration_v1.set_mode(mode) -> opcode 1
            self.send_msg(self.toplevel_decoration_id, 1, &[mode], None);
        }
    }

    pub fn set_minimized(&self) {
        if !self.headless && self.sock_fd >= 0 && self.xdg_toplevel_id != 0 {
            // xdg_toplevel.set_minimized -> opcode 13
            self.send_msg(self.xdg_toplevel_id, 13, &[], None);
        }
    }

    pub fn set_maximized(&self, maximized: bool) {
        if !self.headless && self.sock_fd >= 0 && self.xdg_toplevel_id != 0 {
            // xdg_toplevel.set_maximized -> opcode 9, unset_maximized -> opcode 10
            let op = if maximized { 9 } else { 10 };
            self.send_msg(self.xdg_toplevel_id, op, &[], None);
        }
    }

    pub fn start_interactive_move(&self, serial: u32) {
        if self.headless || self.sock_fd < 0 || self.xdg_toplevel_id == 0 || self.seat_id == 0 {
            return;
        }
        let s = if serial != 0 {
            serial
        } else {
            self.last_button_serial
        };
        if s != 0 {
            // xdg_toplevel.move(seat, serial) -> opcode 5
            self.send_msg(self.xdg_toplevel_id, 5, &[self.seat_id, s], None);
        }
    }

    pub fn start_interactive_resize(&self, serial: u32, edges: u32) {
        if self.headless
            || self.sock_fd < 0
            || self.xdg_toplevel_id == 0
            || self.seat_id == 0
            || edges == 0
        {
            return;
        }
        let s = if serial != 0 {
            serial
        } else {
            self.last_button_serial
        };
        if s != 0 {
            // xdg_toplevel.resize(seat, serial, edges) -> opcode 6
            self.send_msg(self.xdg_toplevel_id, 6, &[self.seat_id, s, edges], None);
        }
    }

    pub fn set_icon_argb(&mut self, w: u32, h: u32, pixels: &[u32]) {
        if self.headless
            || self.sock_fd < 0
            || self.icon_manager_id == 0
            || self.xdg_toplevel_id == 0
            || self.shm_id == 0
            || w == 0
            || h == 0
            || pixels.len() < (w as usize) * (h as usize)
        {
            return;
        }
        let byte_size = (w as usize) * (h as usize) * 4;
        let name = b"glassbone-icon\0";
        let fd =
            unsafe { syscall(SYS_MEMFD_CREATE, name.as_ptr() as u64, MFD_CLOEXEC as u64) } as i32;
        if fd < 0 {
            return;
        }
        if unsafe { ftruncate(fd, byte_size as i64) } != 0 {
            unsafe { close(fd) };
            return;
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                byte_size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == MAP_FAILED {
            unsafe { close(fd) };
            return;
        }
        unsafe {
            ptr::copy_nonoverlapping(pixels.as_ptr() as *const u8, ptr as *mut u8, byte_size);
            munmap(ptr, byte_size);
        }
        if self.icon_obj_id != 0 {
            self.send_msg(self.icon_obj_id, 0, &[], None);
            self.icon_obj_id = 0;
        }
        if self.icon_buffer_id != 0 {
            self.send_msg(self.icon_buffer_id, 0, &[], None);
            self.icon_buffer_id = 0;
        }
        if self.icon_pool_id != 0 {
            self.send_msg(self.icon_pool_id, 1, &[], None);
            self.icon_pool_id = 0;
        }
        if self.icon_shm_fd >= 0 {
            unsafe { close(self.icon_shm_fd) };
        }
        self.icon_shm_fd = fd;
        self.icon_pool_id = self.alloc_id();
        self.send_msg(
            self.shm_id,
            0,
            &[self.icon_pool_id, byte_size as u32],
            Some(fd),
        );
        self.icon_buffer_id = self.alloc_id();
        self.send_msg(
            self.icon_pool_id,
            0,
            &[self.icon_buffer_id, 0, w, h, w * 4, WL_SHM_FORMAT_ARGB8888],
            None,
        );
        // xdg_toplevel_icon_manager_v1.create_icon (opcode 1)
        self.icon_obj_id = self.alloc_id();
        self.send_msg(self.icon_manager_id, 1, &[self.icon_obj_id], None);
        // xdg_toplevel_icon_v1.add_buffer(buffer, scale=1) (opcode 2)
        self.send_msg(self.icon_obj_id, 2, &[self.icon_buffer_id, 1], None);
        // xdg_toplevel_icon_manager_v1.set_icon(toplevel, icon) (opcode 2)
        self.send_msg(
            self.icon_manager_id,
            2,
            &[self.xdg_toplevel_id, self.icon_obj_id],
            None,
        );
    }

    pub fn open_popup(
        &mut self,
        hwnd_id: usize,
        dx: i32,
        dy: i32,
        width: u32,
        height: u32,
    ) -> bool {
        if self.headless
            || self.sock_fd < 0
            || self.compositor_id == 0
            || self.shm_id == 0
            || self.xdg_wm_base_id == 0
            || self.xdg_surface_id == 0
        {
            return false;
        }
        self.close_popup(hwnd_id);
        let w = width.clamp(1, 3840);
        let h = height.clamp(1, 2160);
        let pos_id = self.alloc_id();
        let surf_id = self.alloc_id();
        let xdg_surf_id = self.alloc_id();
        let xdg_popup_id = self.alloc_id();

        // xdg_wm_base.create_positioner(pos_id) -> opcode 1
        self.send_msg(self.xdg_wm_base_id, 1, &[pos_id], None);
        // xdg_positioner.set_size(w, h) -> opcode 1
        self.send_msg(pos_id, 1, &[w, h], None);
        // xdg_positioner.set_anchor_rect(dx, dy, 1, 1) -> opcode 2
        self.send_msg(pos_id, 2, &[dx as u32, dy as u32, 1, 1], None);
        // xdg_positioner.set_anchor(TOP_LEFT=5) -> opcode 3
        self.send_msg(pos_id, 3, &[5], None);
        // xdg_positioner.set_gravity(BOTTOM_RIGHT=8) -> opcode 4
        self.send_msg(pos_id, 4, &[8], None);
        // xdg_positioner.set_constraint_adjustment(SLIDE|FLIP=0x0F) -> opcode 5
        self.send_msg(pos_id, 5, &[0x0F], None);

        // wl_compositor.create_surface(surf_id) -> opcode 0
        self.send_msg(self.compositor_id, 0, &[surf_id], None);
        // xdg_wm_base.get_xdg_surface(xdg_surf_id, surf_id) -> opcode 2
        self.send_msg(self.xdg_wm_base_id, 2, &[xdg_surf_id, surf_id], None);
        // xdg_surface.get_popup(xdg_popup_id, parent_xdg_surface, pos_id) -> opcode 2
        self.send_msg(
            xdg_surf_id,
            2,
            &[xdg_popup_id, self.xdg_surface_id, pos_id],
            None,
        );
        // xdg_positioner.destroy() -> opcode 0
        self.send_msg(pos_id, 0, &[], None);
        // Initial empty wl_surface.commit() -> triggers xdg_surface.configure
        self.send_msg(surf_id, 6, &[], None);

        let name = b"glassbone-popup\0";
        let shm_fd =
            unsafe { syscall(SYS_MEMFD_CREATE, name.as_ptr() as u64, MFD_CLOEXEC as u64) } as i32;
        if shm_fd < 0 {
            self.send_msg(xdg_popup_id, 0, &[], None);
            self.send_msg(xdg_surf_id, 0, &[], None);
            self.send_msg(surf_id, 0, &[], None);
            return false;
        }
        let byte_size = (w as usize) * (h as usize) * 4;
        if unsafe { ftruncate(shm_fd, byte_size as i64) } != 0 {
            unsafe { close(shm_fd) };
            self.send_msg(xdg_popup_id, 0, &[], None);
            self.send_msg(xdg_surf_id, 0, &[], None);
            self.send_msg(surf_id, 0, &[], None);
            return false;
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                byte_size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                shm_fd,
                0,
            )
        };
        if ptr == MAP_FAILED {
            unsafe { close(shm_fd) };
            self.send_msg(xdg_popup_id, 0, &[], None);
            self.send_msg(xdg_surf_id, 0, &[], None);
            self.send_msg(surf_id, 0, &[], None);
            return false;
        }
        let pool_id = self.alloc_id();
        self.send_msg(self.shm_id, 0, &[pool_id, byte_size as u32], Some(shm_fd));
        let buffer_id = self.alloc_id();
        self.send_msg(
            pool_id,
            0,
            &[buffer_id, 0, w, h, w * 4, WL_SHM_FORMAT_XRGB8888],
            None,
        );

        self.popups.push(WaylandPopup {
            hwnd_id,
            width: w,
            height: h,
            rel_x: dx,
            rel_y: dy,
            shm_fd,
            pixels: ptr as *mut u32,
            pixel_bytes: byte_size,
            surface_id: surf_id,
            xdg_surface_id: xdg_surf_id,
            xdg_popup_id,
            pool_id,
            buffer_id,
            configured: false,
        });

        for _ in 0..20 {
            self.poll_and_dispatch(2);
            if self
                .popups
                .iter()
                .find(|p| p.hwnd_id == hwnd_id)
                .is_some_and(|p| p.configured)
            {
                break;
            }
        }
        true
    }

    pub fn has_popup(&self, hwnd_id: usize) -> bool {
        self.popups.iter().any(|p| p.hwnd_id == hwnd_id)
    }

    pub fn present_popup(&mut self, hwnd_id: usize, dx: i32, dy: i32, w: u32, h: u32, src: &[u32]) {
        let w = w.clamp(1, 3840);
        let h = h.clamp(1, 2160);
        let need_reopen = match self.popups.iter().find(|p| p.hwnd_id == hwnd_id) {
            Some(p) => p.width != w || p.height != h || p.rel_x != dx || p.rel_y != dy,
            None => true,
        };
        if need_reopen && !self.open_popup(hwnd_id, dx, dy, w, h) {
            return;
        }
        let Some((surf_id, buf_id, dst_ptr, dst_len)) = self
            .popups
            .iter()
            .find(|p| p.hwnd_id == hwnd_id)
            .map(|p| (p.surface_id, p.buffer_id, p.pixels, p.pixel_bytes / 4))
        else {
            return;
        };
        if !dst_ptr.is_null() {
            let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, dst_len) };
            let n = dst.len().min(src.len());
            dst[..n].copy_from_slice(&src[..n]);
        }
        self.send_msg(surf_id, 1, &[buf_id, 0, 0], None);
        self.send_msg(surf_id, 9, &[0, 0, w, h], None);
        self.send_msg(surf_id, 6, &[], None);
        self.poll_and_dispatch(0);
    }

    pub fn close_popup(&mut self, hwnd_id: usize) {
        let Some(pos) = self.popups.iter().position(|p| p.hwnd_id == hwnd_id) else {
            return;
        };
        let p = self.popups.remove(pos);
        if self.pointer_surface_id == p.surface_id {
            self.pointer_surface_id = 0;
        }
        if self.sock_fd >= 0 {
            self.send_msg(p.xdg_popup_id, 0, &[], None);
            self.send_msg(p.xdg_surface_id, 0, &[], None);
            self.send_msg(p.surface_id, 0, &[], None);
            self.send_msg(p.buffer_id, 0, &[], None);
            self.send_msg(p.pool_id, 1, &[], None);
        }
        if !p.pixels.is_null() {
            unsafe { munmap(p.pixels as *mut c_void, p.pixel_bytes) };
        }
        if p.shm_fd >= 0 {
            unsafe { close(p.shm_fd) };
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let w = width.clamp(1, 3840);
        let h = height.clamp(1, 2160);
        if w == self.width && h == self.height {
            return;
        }
        if !self.pixels.is_null() {
            unsafe { munmap(self.pixels as *mut c_void, self.pixel_bytes) };
            self.pixels = ptr::null_mut();
            self.pixel_bytes = 0;
        }
        if self.headless || self.sock_fd < 0 {
            let byte_size = (w as usize) * (h as usize) * 4;
            let p = unsafe {
                mmap(
                    ptr::null_mut(),
                    byte_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | 0x20,
                    -1,
                    0,
                )
            };
            if p != MAP_FAILED {
                self.pixels = p as *mut u32;
                self.pixel_bytes = byte_size;
                self.width = w;
                self.height = h;
            }
            return;
        }
        if self.buffer_id != 0 {
            // wl_buffer.destroy (opcode 0)
            self.send_msg(self.buffer_id, 0, &[], None);
            self.buffer_id = 0;
        }
        if self.pool_id != 0 {
            // wl_shm_pool.destroy (opcode 1)
            self.send_msg(self.pool_id, 1, &[], None);
            self.pool_id = 0;
        }
        if self.shm_fd >= 0 {
            unsafe { close(self.shm_fd) };
            self.shm_fd = -1;
        }
        let _ = self.create_shm_buffer(w, h);
    }

    fn ensure_viewport(&mut self) -> u32 {
        if self.viewport_id == 0 && self.viewporter_id != 0 && self.surface_id != 0 {
            let vp = self.alloc_id();
            self.viewport_id = vp;
            // wp_viewporter.get_viewport(id, surface) -> opcode 1
            self.send_msg(self.viewporter_id, 1, &[vp, self.surface_id], None);
        }
        self.viewport_id
    }

    fn set_viewport_destination(&mut self, dest_w: i32, dest_h: i32) {
        if self.viewport_dest == Some((dest_w, dest_h)) {
            return;
        }
        if dest_w == -1 && dest_h == -1 && self.viewport_id == 0 {
            return;
        }
        let vp = self.ensure_viewport();
        if vp != 0 {
            // wp_viewport.set_destination(width, height) -> opcode 2
            self.send_msg(vp, 2, &[dest_w as u32, dest_h as u32], None);
            self.viewport_dest = Some((dest_w, dest_h));
        }
    }

    /// Zero-copy GPU presentation via `zwp_linux_dmabuf_v1` + `wp_viewporter`.
    ///
    /// Imports `fd` (caller retains ownership; `SCM_RIGHTS` duplicates it over the Wayland
    /// socket without closing `fd`) into a cached `wl_buffer` keyed by
    /// `(tex_key, src_w, src_h, effective_fourcc, modifier)`, scales to the current surface
    /// size on the compositor GPU via `wp_viewport.set_destination`, and commits.
    /// Returns `false` if DMA-BUF is unavailable so the caller can fall back to `wl_shm`.
    #[allow(clippy::too_many_arguments)]
    pub fn present_dmabuf(
        &mut self,
        tex_key: u64,
        fd: i32,
        src_w: u32,
        src_h: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
        modifier: u64,
    ) -> bool {
        if self.headless
            || self.sock_fd < 0
            || self.dmabuf_id == 0
            || self.surface_id == 0
            || fd < 0
            || src_w == 0
            || src_h == 0
            || stride == 0
        {
            return false;
        }
        if env::var_os("GLASSBONE_DUMP_PPM").is_some_and(|v| !v.is_empty()) {
            return false;
        }

        let effective_fourcc = opaque_dmabuf_fourcc(fourcc);

        let buf_id = if let Some(idx) = self.dmabuf_buffers.iter().position(|b| {
            b.tex_key == tex_key
                && b.src_w == src_w
                && b.src_h == src_h
                && b.fourcc == effective_fourcc
                && b.modifier == modifier
        }) {
            let mut entry = self.dmabuf_buffers.remove(idx);
            let id = entry.buffer_id;
            entry.in_use = true;
            self.dmabuf_buffers.push(entry);
            id
        } else {
            // Destroy any stale buffer previously imported for the same tex_key at another size/format
            if let Some(old_idx) = self
                .dmabuf_buffers
                .iter()
                .position(|b| b.tex_key == tex_key)
            {
                let old = self.dmabuf_buffers.remove(old_idx);
                // wl_buffer.destroy() -> opcode 0
                self.send_msg(old.buffer_id, 0, &[], None);
            }
            while self.dmabuf_buffers.len() >= MAX_CACHED_DMABUF_BUFFERS {
                let oldest = self.dmabuf_buffers.remove(0);
                // wl_buffer.destroy() -> opcode 0
                self.send_msg(oldest.buffer_id, 0, &[], None);
            }

            let params_id = self.alloc_id();
            let new_buf_id = self.alloc_id();
            // zwp_linux_dmabuf_v1.create_params(params_id) -> opcode 1
            self.send_msg(self.dmabuf_id, 1, &[params_id], None);
            // zwp_linux_buffer_params_v1.add(fd, plane_idx=0, offset, stride, mod_hi, mod_lo) -> opcode 1
            self.send_msg(
                params_id,
                1,
                &[0, offset, stride, (modifier >> 32) as u32, modifier as u32],
                Some(fd),
            );
            // zwp_linux_buffer_params_v1.create_immed(buffer_id, width, height, format, flags=0) -> opcode 3
            // flags = 0: D3D11 VS negates gl_Position.y, so FBO/DMA-BUF row 0 is already top-of-frame.
            self.send_msg(
                params_id,
                3,
                &[new_buf_id, src_w, src_h, effective_fourcc, 0],
                None,
            );
            // zwp_linux_buffer_params_v1.destroy() -> opcode 0
            self.send_msg(params_id, 0, &[], None);

            self.dmabuf_buffers.push(CachedDmabufBuffer {
                tex_key,
                src_w,
                src_h,
                fourcc: effective_fourcc,
                modifier,
                buffer_id: new_buf_id,
                in_use: true,
            });
            new_buf_id
        };

        if self.viewporter_id != 0 {
            if src_w != self.width || src_h != self.height {
                self.set_viewport_destination(self.width as i32, self.height as i32);
            } else {
                self.set_viewport_destination(-1, -1);
            }
        }

        // wl_surface.attach(buffer, 0, 0) -> opcode 1
        self.send_msg(self.surface_id, 1, &[buf_id, 0, 0], None);
        // wl_surface.damage_buffer(0, 0, src_w, src_h) -> opcode 9
        self.send_msg(self.surface_id, 9, &[0, 0, src_w, src_h], None);
        // wl_surface.frame(callback) -> opcode 3 (only if no frame callback is already pending)
        if !self.frame_pending {
            let cb_id = self.alloc_id();
            self.frame_cb_id = cb_id;
            self.frame_pending = true;
            self.send_msg(self.surface_id, 3, &[cb_id], None);
        }
        // wl_surface.commit() -> opcode 6
        self.send_msg(self.surface_id, 6, &[], None);
        self.poll_and_dispatch(0);
        true
    }

    /// Returns true if the compositor has not yet sent `wl_buffer.release` for `tex_key`.
    pub fn is_dmabuf_busy(&mut self, tex_key: u64) -> bool {
        if !self.headless && self.sock_fd >= 0 {
            self.poll_and_dispatch(0);
        }
        self.dmabuf_buffers
            .iter()
            .any(|b| b.tex_key == tex_key && b.in_use)
    }

    /// Returns `Some(sock_fd)` if a `wl_surface.frame` VSync callback is currently pending.
    pub fn pending_frame_fd(&mut self) -> Option<i32> {
        if self.headless || self.sock_fd < 0 {
            return None;
        }
        self.poll_and_dispatch(0);
        self.frame_pending.then_some(self.sock_fd)
    }

    /// Wait up to `max_wait_ms` for readable events on a Wayland socket fd without holding
    /// any caller locks.
    pub fn wait_fd_readable(fd: i32, timeout_ms: i32) {
        if fd < 0 || timeout_ms <= 0 {
            return;
        }
        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        unsafe {
            poll(&mut pfd, 1, timeout_ms);
        }
    }

    pub fn present(&mut self) {
        if let Ok(dump_path) = env::var("GLASSBONE_DUMP_PPM")
            && !dump_path.is_empty()
        {
            self.dump_ppm(&dump_path);
        }

        if self.headless || self.sock_fd < 0 || self.buffer_id == 0 {
            return;
        }
        // Reset any active wp_viewport destination size so wl_shm presents use 1:1 surface coords
        if self.viewport_id != 0 {
            self.set_viewport_destination(-1, -1);
        }
        // wl_surface.attach(buffer, 0, 0)
        self.send_msg(self.surface_id, 1, &[self.buffer_id, 0, 0], None);
        // wl_surface.damage_buffer(0, 0, width, height) (opcode 9)
        self.send_msg(self.surface_id, 9, &[0, 0, self.width, self.height], None);
        // wl_surface.commit() (opcode 6)
        self.send_msg(self.surface_id, 6, &[], None);
        self.poll_and_dispatch(0);
    }

    pub fn dump_ppm(&self, path: &str) {
        if self.pixels.is_null() {
            return;
        }
        let slice = unsafe { core::slice::from_raw_parts(self.pixels, self.pixel_bytes / 4) };
        let header = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(header.len() + slice.len() * 3);
        out.extend_from_slice(header.as_bytes());
        for &px in slice {
            out.push(((px >> 16) & 0xFF) as u8);
            out.push(((px >> 8) & 0xFF) as u8);
            out.push((px & 0xFF) as u8);
        }
        let _ = fs::write(path, out);
    }

    pub fn poll_and_dispatch(&mut self, timeout_ms: i32) {
        if self.headless || self.sock_fd < 0 {
            return;
        }
        let mut pfd = PollFd {
            fd: self.sock_fd,
            events: POLLIN,
            revents: 0,
        };
        let ready = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if ready <= 0 || (pfd.revents & POLLIN) == 0 {
            return;
        }
        let mut tmp = [0u8; 4096];
        let n = unsafe {
            recv(
                self.sock_fd,
                tmp.as_mut_ptr() as *mut c_void,
                tmp.len(),
                MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            return;
        }
        self.rx_buf.extend_from_slice(&tmp[..n as usize]);
        self.process_rx_messages();
    }

    fn process_rx_messages(&mut self) {
        let mut off = 0usize;
        while off + 8 <= self.rx_buf.len() {
            let obj_id = u32::from_ne_bytes(self.rx_buf[off..off + 4].try_into().unwrap());
            let size_op = u32::from_ne_bytes(self.rx_buf[off + 4..off + 8].try_into().unwrap());
            let opcode = (size_op & 0xFFFF) as u16;
            let size = (size_op >> 16) as usize;
            if size < 8 || off + size > self.rx_buf.len() {
                break;
            }
            let payload = self.rx_buf[off + 8..off + size].to_vec();
            off += size;
            self.handle_event(obj_id, opcode, &payload);
        }
        if off > 0 {
            self.rx_buf.drain(..off);
        }
    }

    fn handle_event(&mut self, obj_id: u32, opcode: u16, payload: &[u8]) {
        // wl_display.error (obj_id == 1, opcode == 0): object_id:u32, code:u32, message:str
        if obj_id == 1 && opcode == 0 && payload.len() >= 12 {
            let err_obj = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let err_code = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            let str_len = u32::from_ne_bytes(payload[8..12].try_into().unwrap()) as usize;
            let msg = if str_len > 0 && 12 + str_len <= payload.len() {
                core::str::from_utf8(&payload[12..12 + str_len - 1]).unwrap_or("")
            } else {
                ""
            };
            eprintln!("[glassbone-wl] wl_display.error(obj={err_obj}, code={err_code}): {msg}");
            return;
        }

        // wl_callback.done (opcode 0) for initial registry sync
        if obj_id == self.sync_cb_id && self.sync_cb_id != 0 && opcode == 0 {
            self.sync_done = true;
            return;
        }

        // wl_callback.done (opcode 0) for wl_surface.frame VSync callback
        if obj_id == self.frame_cb_id && self.frame_cb_id != 0 && opcode == 0 {
            self.frame_pending = false;
            self.frame_cb_id = 0;
            if payload.len() >= 4 {
                self.last_frame_ms = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            }
            return;
        }

        // wl_buffer.release (opcode 0) for cached DMA-BUF buffers
        if opcode == 0
            && let Some(buf) = self
                .dmabuf_buffers
                .iter_mut()
                .find(|b| b.buffer_id == obj_id)
        {
            buf.in_use = false;
            return;
        }

        // wl_registry.global (obj_id == 2, opcode == 0): name:u32, interface:str, version:u32
        if obj_id == 2 && opcode == 0 && payload.len() >= 12 {
            let global_name = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let str_len = u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as usize;
            if str_len > 0 && 8 + str_len <= payload.len() {
                let padded = (str_len + 3) & !3;
                let iface = core::str::from_utf8(&payload[8..8 + str_len - 1]).unwrap_or("");
                let ver_off = 8 + padded;
                let ver = if ver_off + 4 <= payload.len() {
                    u32::from_ne_bytes(payload[ver_off..ver_off + 4].try_into().unwrap())
                } else {
                    1
                };
                match iface {
                    "wl_compositor" if self.compositor_id == 0 => {
                        let id = self.alloc_id();
                        self.compositor_id = id;
                        self.bind_global(2, global_name, iface, ver.min(4), id);
                    }
                    "wl_shm" if self.shm_id == 0 => {
                        let id = self.alloc_id();
                        self.shm_id = id;
                        self.bind_global(2, global_name, iface, 1, id);
                    }
                    "xdg_wm_base" if self.xdg_wm_base_id == 0 => {
                        let id = self.alloc_id();
                        self.xdg_wm_base_id = id;
                        self.bind_global(2, global_name, iface, ver.min(2), id);
                    }
                    "wl_seat" if self.seat_id == 0 => {
                        let id = self.alloc_id();
                        let bind_ver = ver.min(8);
                        self.seat_id = id;
                        self.seat_version = bind_ver;
                        self.bind_global(2, global_name, iface, bind_ver, id);
                    }
                    "xdg_toplevel_icon_manager_v1" if self.icon_manager_id == 0 => {
                        let id = self.alloc_id();
                        self.icon_manager_id = id;
                        self.bind_global(2, global_name, iface, 1, id);
                    }
                    "zxdg_decoration_manager_v1" if self.decoration_manager_id == 0 => {
                        let id = self.alloc_id();
                        self.decoration_manager_id = id;
                        self.bind_global(2, global_name, iface, 1, id);
                    }
                    "wp_cursor_shape_manager_v1" if self.cursor_shape_mgr_id == 0 => {
                        let id = self.alloc_id();
                        self.cursor_shape_mgr_id = id;
                        self.bind_global(2, global_name, iface, 1, id);
                    }
                    "zwp_linux_dmabuf_v1" if self.dmabuf_id == 0 && ver >= 2 => {
                        let id = self.alloc_id();
                        self.dmabuf_id = id;
                        self.bind_global(2, global_name, iface, ver.min(4), id);
                    }
                    "wp_viewporter" if self.viewporter_id == 0 => {
                        let id = self.alloc_id();
                        self.viewporter_id = id;
                        self.bind_global(2, global_name, iface, 1, id);
                    }
                    _ => {}
                }
            }
            return;
        }

        // xdg_wm_base.ping (opcode 0) -> xdg_wm_base.pong (opcode 3)
        if obj_id == self.xdg_wm_base_id && opcode == 0 && payload.len() >= 4 {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            self.send_msg(self.xdg_wm_base_id, 3, &[serial], None);
            return;
        }

        // xdg_toplevel.configure (opcode 0): width:i32, height:i32, states:array
        if obj_id == self.xdg_toplevel_id && opcode == 0 && payload.len() >= 8 {
            let cw = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let ch = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
            if cw > 0 && ch > 0 {
                self.pending_cfg_w = (cw as u32).clamp(1, 3840);
                self.pending_cfg_h = (ch as u32).clamp(1, 2160);
            }
            return;
        }

        // xdg_surface.configure (opcode 0) for child popups
        if opcode == 0
            && payload.len() >= 4
            && let Some(p) = self.popups.iter_mut().find(|p| p.xdg_surface_id == obj_id)
        {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            p.configured = true;
            self.send_msg(obj_id, 4, &[serial], None);
            return;
        }

        // xdg_popup.popup_done (opcode 1)
        if opcode == 1
            && let Some(hwnd_id) = self
                .popups
                .iter()
                .find(|p| p.xdg_popup_id == obj_id)
                .map(|p| p.hwnd_id)
        {
            self.events
                .push_back(WindowEvent::PopupDismissed { hwnd_id });
            return;
        }

        // xdg_surface.configure (opcode 0) -> xdg_surface.ack_configure (opcode 4)
        if obj_id == self.xdg_surface_id && opcode == 0 && payload.len() >= 4 {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            self.send_msg(self.xdg_surface_id, 4, &[serial], None);
            let was_configured = self.configured;
            self.configured = true;
            let nw = self.pending_cfg_w;
            let nh = self.pending_cfg_h;
            self.pending_cfg_w = 0;
            self.pending_cfg_h = 0;
            if was_configured && nw >= 1 && nh >= 1 && (nw != self.width || nh != self.height) {
                self.resize(nw, nh);
                self.events.push_back(WindowEvent::Resized {
                    width: self.width,
                    height: self.height,
                });
            }
            self.events.push_back(WindowEvent::Configured);
            return;
        }

        // xdg_toplevel.close (opcode 1)
        if obj_id == self.xdg_toplevel_id && opcode == 1 {
            self.events.push_back(WindowEvent::CloseRequested);
            return;
        }

        // wl_seat.capabilities (opcode 0)
        if obj_id == self.seat_id && opcode == 0 && payload.len() >= 4 {
            let caps = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            if (caps & 1) != 0 && self.pointer_id == 0 {
                let id = self.alloc_id();
                self.pointer_id = id;
                self.send_msg(self.seat_id, 0, &[id], None); // get_pointer
            }
            if (caps & 2) != 0 && self.keyboard_id == 0 {
                let id = self.alloc_id();
                self.keyboard_id = id;
                self.send_msg(self.seat_id, 1, &[id], None); // get_keyboard
            }
            return;
        }

        // wl_keyboard.enter (opcode 1)
        if obj_id == self.keyboard_id && self.keyboard_id != 0 && opcode == 1 {
            self.events.push_back(WindowEvent::FocusChanged(true));
            return;
        }

        // wl_keyboard.leave (opcode 2)
        if obj_id == self.keyboard_id && self.keyboard_id != 0 && opcode == 2 {
            self.events.push_back(WindowEvent::FocusChanged(false));
            return;
        }

        // wl_keyboard.key (opcode 3): serial, time, key, state
        if obj_id == self.keyboard_id && self.keyboard_id != 0 && opcode == 3 && payload.len() >= 16
        {
            let key = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
            let state = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
            self.events.push_back(WindowEvent::Key {
                code: key,
                pressed: state != 0,
            });
            return;
        }

        // wl_keyboard.modifiers (opcode 4): serial, mods_depressed, mods_latched, mods_locked, group
        if obj_id == self.keyboard_id && self.keyboard_id != 0 && opcode == 4 && payload.len() >= 20
        {
            let depressed = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            let locked = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
            self.events
                .push_back(WindowEvent::Modifiers { depressed, locked });
            return;
        }

        // wl_pointer.enter (opcode 0): serial, surface, surface_x(fixed), surface_y(fixed)
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 0 && payload.len() >= 16 {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let surf = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            self.pointer_enter_serial = serial;
            self.pointer_surface_id = surf;
            self.last_applied_cursor_shape = None;
            self.apply_cursor_shape();
            self.pointer_x = i32::from_ne_bytes(payload[8..12].try_into().unwrap()) >> 8;
            self.pointer_y = i32::from_ne_bytes(payload[12..16].try_into().unwrap()) >> 8;
            if let Some(hwnd_id) = self
                .popups
                .iter()
                .find(|p| p.surface_id == surf)
                .map(|p| p.hwnd_id)
            {
                self.events.push_back(WindowEvent::PopupPointerMotion {
                    hwnd_id,
                    x: self.pointer_x,
                    y: self.pointer_y,
                });
            } else {
                self.events.push_back(WindowEvent::PointerMotion {
                    x: self.pointer_x,
                    y: self.pointer_y,
                });
            }
            return;
        }

        // wl_pointer.leave (opcode 1): serial, surface
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 1 && payload.len() >= 8 {
            let surf = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            if self.pointer_surface_id == surf {
                self.pointer_surface_id = 0;
                self.last_applied_cursor_shape = None;
            }
            return;
        }

        // wl_pointer.motion (opcode 2): time, surface_x(fixed), surface_y(fixed)
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 2 && payload.len() >= 12 {
            self.pointer_x = i32::from_ne_bytes(payload[4..8].try_into().unwrap()) >> 8;
            self.pointer_y = i32::from_ne_bytes(payload[8..12].try_into().unwrap()) >> 8;
            if let Some(hwnd_id) = self
                .popups
                .iter()
                .find(|p| p.surface_id == self.pointer_surface_id)
                .map(|p| p.hwnd_id)
            {
                self.events.push_back(WindowEvent::PopupPointerMotion {
                    hwnd_id,
                    x: self.pointer_x,
                    y: self.pointer_y,
                });
            } else {
                self.events.push_back(WindowEvent::PointerMotion {
                    x: self.pointer_x,
                    y: self.pointer_y,
                });
            }
            return;
        }

        // wl_pointer.button (opcode 3): serial, time, button, state
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 3 && payload.len() >= 16 {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let button = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
            let state = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
            if state == 1 {
                self.last_button_serial = serial;
            }
            if let Some(hwnd_id) = self
                .popups
                .iter()
                .find(|p| p.surface_id == self.pointer_surface_id)
                .map(|p| p.hwnd_id)
            {
                self.events.push_back(WindowEvent::PopupPointerButton {
                    hwnd_id,
                    x: self.pointer_x,
                    y: self.pointer_y,
                    button,
                    pressed: state == 1,
                    serial,
                });
            } else {
                self.events.push_back(WindowEvent::PointerButton {
                    x: self.pointer_x,
                    y: self.pointer_y,
                    button,
                    pressed: state == 1,
                    serial,
                });
            }
            return;
        }

        // wl_pointer.axis (opcode 4): time, axis, value(fixed 24.8)
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 4 && payload.len() >= 12 {
            let axis = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            let raw_fixed = i32::from_ne_bytes(payload[8..12].try_into().unwrap());
            if raw_fixed != 0 {
                if axis == 0 {
                    self.pending_axis_fixed_y = self.pending_axis_fixed_y.saturating_add(raw_fixed);
                } else if axis == 1 {
                    self.pending_axis_fixed_x = self.pending_axis_fixed_x.saturating_add(raw_fixed);
                }
                if self.seat_version < 5 {
                    self.flush_pending_axis();
                }
            }
            return;
        }

        // wl_pointer.frame (opcode 5): commit accumulated pointer axis events
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 5 {
            self.flush_pending_axis();
            return;
        }

        // wl_pointer.axis_discrete (opcode 8, wl_seat v5..v7): axis, discrete(i32)
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 8 && payload.len() >= 8 {
            let axis = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let discrete = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
            if discrete != 0 {
                if axis == 0 {
                    self.pending_axis_discrete_y =
                        self.pending_axis_discrete_y.saturating_add(discrete);
                    self.pending_axis_has_discrete_y = true;
                } else if axis == 1 {
                    self.pending_axis_discrete_x =
                        self.pending_axis_discrete_x.saturating_add(discrete);
                    self.pending_axis_has_discrete_x = true;
                }
            }
            return;
        }

        // wl_pointer.axis_value120 (opcode 10, wl_seat v8+): axis, value120(i32)
        if obj_id == self.pointer_id && self.pointer_id != 0 && opcode == 10 && payload.len() >= 8 {
            let axis = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let value120 = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
            if value120 != 0 {
                if axis == 0 {
                    self.pending_axis_v120_y = self.pending_axis_v120_y.saturating_add(value120);
                    self.pending_axis_has_v120_y = true;
                } else if axis == 1 {
                    self.pending_axis_v120_x = self.pending_axis_v120_x.saturating_add(value120);
                    self.pending_axis_has_v120_x = true;
                }
            }
        }
    }

    fn flush_pending_axis(&mut self) {
        let delta_y = wl_axis_to_win32_delta(
            self.pending_axis_has_v120_y,
            self.pending_axis_v120_y,
            self.pending_axis_has_discrete_y,
            self.pending_axis_discrete_y,
            self.pending_axis_fixed_y,
            true, // Wayland vertical +down -> Win32 WM_MOUSEWHEEL -down
        );
        let delta_x = wl_axis_to_win32_delta(
            self.pending_axis_has_v120_x,
            self.pending_axis_v120_x,
            self.pending_axis_has_discrete_x,
            self.pending_axis_discrete_x,
            self.pending_axis_fixed_x,
            false, // Wayland horizontal +right -> Win32 WM_MOUSEHWHEEL +right
        );
        self.pending_axis_v120_x = 0;
        self.pending_axis_v120_y = 0;
        self.pending_axis_discrete_x = 0;
        self.pending_axis_discrete_y = 0;
        self.pending_axis_fixed_x = 0;
        self.pending_axis_fixed_y = 0;
        self.pending_axis_has_v120_x = false;
        self.pending_axis_has_v120_y = false;
        self.pending_axis_has_discrete_x = false;
        self.pending_axis_has_discrete_y = false;

        if delta_x == 0 && delta_y == 0 {
            return;
        }
        if let Some(hwnd_id) = self
            .popups
            .iter()
            .find(|p| p.surface_id == self.pointer_surface_id)
            .map(|p| p.hwnd_id)
        {
            self.events.push_back(WindowEvent::PopupPointerWheel {
                hwnd_id,
                x: self.pointer_x,
                y: self.pointer_y,
                delta_x,
                delta_y,
            });
        } else {
            self.events.push_back(WindowEvent::PointerWheel {
                x: self.pointer_x,
                y: self.pointer_y,
                delta_x,
                delta_y,
            });
        }
    }

    fn bind_global(&self, registry_id: u32, name: u32, iface: &str, version: u32, new_id: u32) {
        let mut bytes = Vec::with_capacity(64);
        let str_len = iface.len() + 1;
        let padded = (str_len + 3) & !3;
        let total = 8 + 4 + 4 + padded + 4 + 4;
        bytes.extend_from_slice(&registry_id.to_ne_bytes());
        bytes.extend_from_slice(&((total as u32) << 16).to_ne_bytes()); // opcode 0 = bind
        bytes.extend_from_slice(&name.to_ne_bytes());
        bytes.extend_from_slice(&(str_len as u32).to_ne_bytes());
        bytes.extend_from_slice(iface.as_bytes());
        bytes.push(0);
        bytes.resize(bytes.len() + (padded - str_len), 0);
        bytes.extend_from_slice(&version.to_ne_bytes());
        bytes.extend_from_slice(&new_id.to_ne_bytes());
        self.send_raw(&bytes, None);
    }

    fn send_str_msg(&self, obj_id: u32, opcode: u16, s: &str) {
        let str_len = s.len() + 1;
        let padded = (str_len + 3) & !3;
        let total = 8 + 4 + padded;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&obj_id.to_ne_bytes());
        bytes.extend_from_slice(&(((total as u32) << 16) | (opcode as u32)).to_ne_bytes());
        bytes.extend_from_slice(&(str_len as u32).to_ne_bytes());
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        bytes.resize(bytes.len() + (padded - str_len), 0);
        self.send_raw(&bytes, None);
    }

    fn send_msg(&self, obj_id: u32, opcode: u16, args: &[u32], fd: Option<i32>) {
        let total = 8 + args.len() * 4;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&obj_id.to_ne_bytes());
        bytes.extend_from_slice(&(((total as u32) << 16) | (opcode as u32)).to_ne_bytes());
        for &a in args {
            bytes.extend_from_slice(&a.to_ne_bytes());
        }
        self.send_raw(&bytes, fd);
    }

    fn send_raw(&self, data: &[u8], fd: Option<i32>) {
        if self.sock_fd < 0 {
            return;
        }
        let mut iov = IoVec {
            iov_base: data.as_ptr() as *mut c_void,
            iov_len: data.len(),
        };
        let mut cmsg_buf = [0u8; 32];
        let mut msg = MsgHdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            _pad1: 0,
        };
        if let Some(attach_fd) = fd {
            let hdr_size = core::mem::size_of::<CMsgHdr>();
            let cmsg = CMsgHdr {
                cmsg_len: hdr_size + 4,
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            };
            unsafe {
                ptr::copy_nonoverlapping(
                    (&cmsg as *const CMsgHdr) as *const u8,
                    cmsg_buf.as_mut_ptr(),
                    hdr_size,
                );
                ptr::copy_nonoverlapping(
                    attach_fd.to_ne_bytes().as_ptr(),
                    cmsg_buf.as_mut_ptr().add(hdr_size),
                    4,
                );
            }
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = (hdr_size + 4 + 7) & !7;
        }
        unsafe { sendmsg(self.sock_fd, &msg, 0) };
    }
}

impl Drop for WaylandWindow {
    fn drop(&mut self) {
        let popup_ids: Vec<usize> = self.popups.iter().map(|p| p.hwnd_id).collect();
        for pid in popup_ids {
            self.close_popup(pid);
        }
        if self.sock_fd >= 0 {
            for cached in core::mem::take(&mut self.dmabuf_buffers) {
                // wl_buffer.destroy() -> opcode 0
                self.send_msg(cached.buffer_id, 0, &[], None);
            }
            if self.viewport_id != 0 {
                // wp_viewport.destroy() -> opcode 0
                self.send_msg(self.viewport_id, 0, &[], None);
                self.viewport_id = 0;
            }
            if self.viewporter_id != 0 {
                // wp_viewporter.destroy() -> opcode 0
                self.send_msg(self.viewporter_id, 0, &[], None);
                self.viewporter_id = 0;
            }
            if self.toplevel_decoration_id != 0 {
                // zxdg_toplevel_decoration_v1.destroy() -> opcode 0
                self.send_msg(self.toplevel_decoration_id, 0, &[], None);
                self.toplevel_decoration_id = 0;
            }
            if self.xdg_toplevel_id != 0 {
                // xdg_toplevel.destroy() -> opcode 0
                self.send_msg(self.xdg_toplevel_id, 0, &[], None);
                self.xdg_toplevel_id = 0;
            }
            if self.xdg_surface_id != 0 {
                // xdg_surface.destroy() -> opcode 0
                self.send_msg(self.xdg_surface_id, 0, &[], None);
                self.xdg_surface_id = 0;
            }
            if self.surface_id != 0 {
                // wl_surface.destroy() -> opcode 0
                self.send_msg(self.surface_id, 0, &[], None);
                self.surface_id = 0;
            }
            if self.dmabuf_id != 0 {
                // zwp_linux_dmabuf_v1.destroy() -> opcode 0
                self.send_msg(self.dmabuf_id, 0, &[], None);
                self.dmabuf_id = 0;
            }
        }
        if !self.pixels.is_null() {
            unsafe { munmap(self.pixels as *mut c_void, self.pixel_bytes) };
        }
        if self.icon_shm_fd >= 0 {
            unsafe { close(self.icon_shm_fd) };
        }
        if self.shm_fd >= 0 {
            unsafe { close(self.shm_fd) };
        }
        if self.sock_fd >= 0 {
            unsafe { close(self.sock_fd) };
        }
    }
}

/// Map alpha-bearing DRM FourCC formats to their opaque equivalents (`AB24`->`XB24`,
/// `AR24`->`XR24`, `AB30`->`XB30`, `AR30`->`XR30`) so D3D11 backbuffers with alpha=0
/// never render as transparent windows in Wayland compositors.
#[inline]
pub(crate) fn opaque_dmabuf_fourcc(fourcc: u32) -> u32 {
    match fourcc {
        DRM_FORMAT_ABGR8888 => DRM_FORMAT_XBGR8888,
        DRM_FORMAT_ARGB8888 => DRM_FORMAT_XRGB8888,
        DRM_FORMAT_ABGR2101010 => DRM_FORMAT_XBGR2101010,
        DRM_FORMAT_ARGB2101010 => DRM_FORMAT_XRGB2101010,
        other => other,
    }
}

/// Generic pure-Rust PE `.rsrc` icon extractor (`RT_GROUP_ICON` / `RT_ICON`).
/// Returns `(width, height, premultiplied_argb8888_pixels)` for the best 32bpp/24bpp
/// icon in the executable's primary icon group.
pub fn extract_pe_icon_argb(exe_path: &str) -> Option<(u32, u32, Vec<u32>)> {
    let data = fs::read(exe_path).ok()?;
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    if pe + 24 > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let nsec = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().ok()?) as usize;
    let optsz = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().ok()?) as usize;
    let opt = pe + 24;
    if opt + optsz > data.len() || optsz < 112 {
        return None;
    }
    let magic = u16::from_le_bytes(data[opt..opt + 2].try_into().ok()?);
    let dd_off = if magic == 0x20b { opt + 112 } else { opt + 96 };
    if dd_off + 24 > data.len() {
        return None;
    }
    // DataDirectory[2] = Resource Table
    let rsrc_rva = u32::from_le_bytes(data[dd_off + 16..dd_off + 20].try_into().ok()?) as usize;
    let rsrc_sz = u32::from_le_bytes(data[dd_off + 20..dd_off + 24].try_into().ok()?) as usize;
    if rsrc_rva == 0 || rsrc_sz == 0 {
        return None;
    }
    let sec_tbl = opt + optsz;
    let mut secs: Vec<(usize, usize, usize)> = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let o = sec_tbl + i * 40;
        if o + 40 > data.len() {
            break;
        }
        let vsz = u32::from_le_bytes(data[o + 8..o + 12].try_into().ok()?) as usize;
        let va = u32::from_le_bytes(data[o + 12..o + 16].try_into().ok()?) as usize;
        let rsz = u32::from_le_bytes(data[o + 16..o + 20].try_into().ok()?) as usize;
        let roff = u32::from_le_bytes(data[o + 20..o + 24].try_into().ok()?) as usize;
        secs.push((va, vsz.max(rsz), roff));
    }
    let rva_to_off = |rva: usize| -> Option<usize> {
        for &(va, sz, roff) in &secs {
            if rva >= va && rva < va + sz {
                let off = roff + (rva - va);
                if off < data.len() {
                    return Some(off);
                }
            }
        }
        None
    };
    let rsrc_base = rva_to_off(rsrc_rva)?;

    // Helper to list (id_or_name_off, is_dir, sub_off) in an IMAGE_RESOURCE_DIRECTORY
    let dir_entries = |dir_off: usize| -> Vec<(u32, bool, usize)> {
        if dir_off + 16 > data.len() {
            return Vec::new();
        }
        let nn = u16::from_le_bytes(data[dir_off + 12..dir_off + 14].try_into().unwrap()) as usize;
        let ni = u16::from_le_bytes(data[dir_off + 14..dir_off + 16].try_into().unwrap()) as usize;
        let mut out = Vec::with_capacity(nn + ni);
        for i in 0..(nn + ni) {
            let e = dir_off + 16 + i * 8;
            if e + 8 > data.len() {
                break;
            }
            let id = u32::from_le_bytes(data[e..e + 4].try_into().unwrap());
            let raw = u32::from_le_bytes(data[e + 4..e + 8].try_into().unwrap());
            out.push((id, (raw & 0x8000_0000) != 0, (raw & 0x7FFF_FFFF) as usize));
        }
        out
    };
    let read_data_entry = |entry_off: usize| -> Option<&[u8]> {
        let eo = rsrc_base + entry_off;
        if eo + 8 > data.len() {
            return None;
        }
        let drva = u32::from_le_bytes(data[eo..eo + 4].try_into().ok()?) as usize;
        let dsz = u32::from_le_bytes(data[eo + 4..eo + 8].try_into().ok()?) as usize;
        let doff = rva_to_off(drva)?;
        if doff + dsz <= data.len() {
            Some(&data[doff..doff + dsz])
        } else {
            None
        }
    };

    // Collect RT_ICON (type 3) by resource ID and first RT_GROUP_ICON (type 14)
    let mut rt_icons: std::collections::HashMap<u16, &[u8]> = std::collections::HashMap::new();
    let mut group_icon_ids: Vec<u16> = Vec::new();
    for (res_type, is_dir, sub) in dir_entries(rsrc_base) {
        if !is_dir {
            continue;
        }
        if res_type == 3 {
            for (icon_id, is_dir2, sub2) in dir_entries(rsrc_base + sub) {
                if !is_dir2 {
                    continue;
                }
                if let Some(&(_, false, data_sub)) = dir_entries(rsrc_base + sub2).first()
                    && let Some(bytes) = read_data_entry(data_sub)
                {
                    rt_icons.insert(icon_id as u16, bytes);
                }
            }
        } else if res_type == 14 && group_icon_ids.is_empty() {
            for (_, is_dir2, sub2) in dir_entries(rsrc_base + sub) {
                if !is_dir2 {
                    continue;
                }
                if let Some(&(_, false, data_sub)) = dir_entries(rsrc_base + sub2).first()
                    && let Some(bytes) = read_data_entry(data_sub)
                    && bytes.len() >= 6
                {
                    let count = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
                    for i in 0..count {
                        let eo = 6 + i * 14;
                        if eo + 14 <= bytes.len() {
                            let nid =
                                u16::from_le_bytes(bytes[eo + 12..eo + 14].try_into().unwrap());
                            group_icon_ids.push(nid);
                        }
                    }
                    break;
                }
            }
        }
    }

    let candidates: Vec<&[u8]> = if !group_icon_ids.is_empty() {
        group_icon_ids
            .iter()
            .filter_map(|id| rt_icons.get(id).copied())
            .collect()
    } else {
        rt_icons.values().copied().collect()
    };

    // Pick best uncompressed DIB icon (prefer 64x64 / 48x48 / 32x32 at 32bpp, then 24bpp)
    let mut best: Option<(i32, u32, u32, Vec<u32>)> = None;
    for raw in candidates {
        if raw.len() < 40 || raw.starts_with(b"\x89PNG") {
            continue;
        }
        let bi_size = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        if bi_size < 40 || bi_size > raw.len() {
            continue;
        }
        let bw = i32::from_le_bytes(raw[4..8].try_into().unwrap());
        let bh_raw = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        let bpp = u16::from_le_bytes(raw[14..16].try_into().unwrap());
        let comp = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if comp != 0 || bw <= 0 || bh_raw <= 0 || (bpp != 32 && bpp != 24) {
            continue;
        }
        let w = bw as u32;
        let h = (bh_raw / 2) as u32;
        if w == 0 || h == 0 || w > 256 || h > 256 {
            continue;
        }
        // Score: prefer 32bpp and sizes near 64/48/32px (crisp on KDE Plasma taskbar)
        let size_score = match w {
            64 => 100,
            48 => 95,
            32 => 90,
            128 => 85,
            256 => 80,
            40 => 75,
            24 => 60,
            _ => 40,
        };
        let score = size_score + if bpp == 32 { 50 } else { 0 };
        if let Some((best_score, _, _, _)) = &best
            && score <= *best_score
        {
            continue;
        }

        let xor_off = bi_size;
        let row_bytes = ((w as usize * bpp as usize).div_ceil(32)) * 4;
        let xor_size = row_bytes * (h as usize);
        if xor_off + xor_size > raw.len() {
            continue;
        }
        let and_off = xor_off + xor_size;
        let and_stride = ((w as usize).div_ceil(32)) * 4;
        let has_and = and_off + and_stride * (h as usize) <= raw.len();

        let mut pixels = vec![0u32; (w as usize) * (h as usize)];
        let mut any_alpha = false;
        for y in 0..h as usize {
            let src_y = (h as usize) - 1 - y;
            let row = &raw[xor_off + src_y * row_bytes..xor_off + (src_y + 1) * row_bytes];
            for x in 0..w as usize {
                let (b, g, r, mut a) = if bpp == 32 {
                    (
                        row[x * 4] as u32,
                        row[x * 4 + 1] as u32,
                        row[x * 4 + 2] as u32,
                        row[x * 4 + 3] as u32,
                    )
                } else {
                    (
                        row[x * 3] as u32,
                        row[x * 3 + 1] as u32,
                        row[x * 3 + 2] as u32,
                        255u32,
                    )
                };
                if bpp == 32 && a > 0 {
                    any_alpha = true;
                }
                if bpp == 24 && has_and {
                    let mask_byte = raw[and_off + src_y * and_stride + (x / 8)];
                    if (mask_byte & (0x80 >> (x % 8))) != 0 {
                        a = 0;
                    }
                }
                // Premultiply RGB by alpha per Wayland WL_SHM_FORMAT_ARGB8888 spec
                let pr = (r * a + 127) / 255;
                let pg = (g * a + 127) / 255;
                let pb = (b * a + 127) / 255;
                pixels[y * (w as usize) + x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
            }
        }
        // Fallback for 32bpp DIBs with all-zero alpha channel: apply AND mask
        if bpp == 32 && !any_alpha && has_and {
            for y in 0..h as usize {
                let src_y = (h as usize) - 1 - y;
                let row = &raw[xor_off + src_y * row_bytes..xor_off + (src_y + 1) * row_bytes];
                for x in 0..w as usize {
                    let mask_byte = raw[and_off + src_y * and_stride + (x / 8)];
                    let a = if (mask_byte & (0x80 >> (x % 8))) != 0 {
                        0u32
                    } else {
                        255u32
                    };
                    let b = row[x * 4] as u32;
                    let g = row[x * 4 + 1] as u32;
                    let r = row[x * 4 + 2] as u32;
                    let pr = (r * a + 127) / 255;
                    let pg = (g * a + 127) / 255;
                    let pb = (b * a + 127) / 255;
                    pixels[y * (w as usize) + x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
                }
            }
        }
        best = Some((score, w, h, pixels));
    }

    best.map(|(_, w, h, px)| (w, h, px))
}

/// Convert accumulated Wayland `wl_pointer` axis events (`axis_value120`, `axis_discrete`,
/// or `axis` 24.8 fixed-point surface pixels) into a Win32 `WHEEL_DELTA` (120-unit) delta
/// clamped to `i16::MIN..=i16::MAX`.
///
/// Sign convention:
/// - Vertical (`invert_sign = true`): Wayland `+down` -> Win32 `WM_MOUSEWHEEL` `-down` (`+up`).
/// - Horizontal (`invert_sign = false`): Wayland `+right` -> Win32 `WM_MOUSEHWHEEL` `+right`.
pub fn wl_axis_to_win32_delta(
    has_v120: bool,
    v120: i32,
    has_discrete: bool,
    discrete: i32,
    fixed_24_8: i32,
    invert_sign: bool,
) -> i32 {
    let raw: i64 = if has_v120 {
        v120 as i64
    } else if has_discrete {
        (discrete as i64).saturating_mul(120)
    } else if fixed_24_8 != 0 {
        // 15.0 surface pixels (15 * 256 fixed) corresponds to 1 standard wheel detent (120).
        let scaled = ((fixed_24_8 as i64) * 120) / (15 * 256);
        if scaled != 0 {
            scaled
        } else {
            fixed_24_8.signum() as i64
        }
    } else {
        0
    };
    let signed = if invert_sign { -raw } else { raw };
    signed.clamp(i16::MIN as i64, i16::MAX as i64) as i32
}

#[cfg(test)]
mod wayland_tests {
    use super::*;

    #[test]
    fn axis_value120_vertical_and_horizontal_signs() {
        // Wayland vertical +120 (scroll down) -> Win32 -120
        assert_eq!(
            wl_axis_to_win32_delta(true, 120, false, 0, 3840, true),
            -120
        );
        // Wayland vertical -120 (scroll up) -> Win32 +120
        assert_eq!(
            wl_axis_to_win32_delta(true, -120, false, 0, -3840, true),
            120
        );
        // High-resolution wheel step (1/4 notch = 30)
        assert_eq!(wl_axis_to_win32_delta(true, 30, false, 0, 960, true), -30);
        // Wayland horizontal +120 (scroll right) -> Win32 WM_MOUSEHWHEEL +120
        assert_eq!(
            wl_axis_to_win32_delta(true, 120, false, 0, 3840, false),
            120
        );
        // Wayland horizontal -120 (scroll left) -> Win32 WM_MOUSEHWHEEL -120
        assert_eq!(
            wl_axis_to_win32_delta(true, -120, false, 0, -3840, false),
            -120
        );
    }

    #[test]
    fn axis_discrete_and_fixed_fallback() {
        // Multi-tick discrete wheel (2 detents down -> -240)
        assert_eq!(wl_axis_to_win32_delta(false, 0, true, 2, 7680, true), -240);
        // Pure 24.8 fixed-point (15.0 px = 3840 -> 120)
        assert_eq!(wl_axis_to_win32_delta(false, 0, false, 0, 3840, true), -120);
        // Tiny sub-pixel touchpad delta must never truncate to zero
        assert_eq!(wl_axis_to_win32_delta(false, 0, false, 0, 16, true), -1);
        assert_eq!(wl_axis_to_win32_delta(false, 0, false, 0, -16, false), -1);
        // Clamping to i16 range
        assert_eq!(
            wl_axis_to_win32_delta(true, 100_000, false, 0, 0, false),
            i16::MAX as i32
        );
        assert_eq!(
            wl_axis_to_win32_delta(true, 100_000, false, 0, 0, true),
            i16::MIN as i32
        );
    }

    #[test]
    fn wl_pointer_frame_coalesces_axis_and_value120() {
        let mut win = WaylandWindow::create_headless(640, 480);
        win.pointer_id = 9;
        win.seat_version = 8;
        win.pointer_x = 120;
        win.pointer_y = 240;

        // Send wl_pointer.axis (opcode 4: time=1, axis=0, value=15.0=3840)
        let mut p_axis = [0u8; 12];
        p_axis[0..4].copy_from_slice(&1u32.to_ne_bytes());
        p_axis[4..8].copy_from_slice(&0u32.to_ne_bytes());
        p_axis[8..12].copy_from_slice(&3840i32.to_ne_bytes());
        win.handle_event(9, 4, &p_axis);

        // Send wl_pointer.axis_value120 (opcode 10: axis=0, value120=120)
        let mut p_v120 = [0u8; 8];
        p_v120[0..4].copy_from_slice(&0u32.to_ne_bytes());
        p_v120[4..8].copy_from_slice(&120i32.to_ne_bytes());
        win.handle_event(9, 10, &p_v120);

        // Before frame: nothing emitted yet (prevents double counting!)
        assert!(win.events.is_empty());

        // Send wl_pointer.frame (opcode 5)
        win.handle_event(9, 5, &[]);
        assert_eq!(win.events.len(), 1);
        match win.events.pop_front().unwrap() {
            WindowEvent::PointerWheel {
                x,
                y,
                delta_x,
                delta_y,
            } => {
                assert_eq!((x, y, delta_x, delta_y), (120, 240, 0, -120));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn dmabuf_opaque_fourcc_mapping_and_headless_guard() {
        assert_eq!(
            opaque_dmabuf_fourcc(DRM_FORMAT_ABGR8888),
            DRM_FORMAT_XBGR8888
        );
        assert_eq!(
            opaque_dmabuf_fourcc(DRM_FORMAT_ARGB8888),
            DRM_FORMAT_XRGB8888
        );
        assert_eq!(
            opaque_dmabuf_fourcc(DRM_FORMAT_ABGR2101010),
            DRM_FORMAT_XBGR2101010
        );
        assert_eq!(
            opaque_dmabuf_fourcc(DRM_FORMAT_ARGB2101010),
            DRM_FORMAT_XRGB2101010
        );
        assert_eq!(opaque_dmabuf_fourcc(0x4834_4241), 0x4834_4241); // AB4H unchanged

        let mut win = WaylandWindow::create_headless(1920, 1080);
        assert!(!win.present_dmabuf(1, 5, 1920, 1080, 7680, 0, DRM_FORMAT_ABGR8888, 0));
    }

    #[test]
    fn registry_binds_dmabuf_and_viewporter() {
        let mut win = WaylandWindow::create_headless(640, 480);
        let encode_global = |name: u32, iface: &str, ver: u32| -> Vec<u8> {
            let str_len = iface.len() + 1;
            let padded = (str_len + 3) & !3;
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_ne_bytes());
            p.extend_from_slice(&(str_len as u32).to_ne_bytes());
            p.extend_from_slice(iface.as_bytes());
            p.push(0);
            p.resize(p.len() + (padded - str_len), 0);
            p.extend_from_slice(&ver.to_ne_bytes());
            p
        };

        // v1 dmabuf lacks create_immed -> must not bind
        win.handle_event(2, 0, &encode_global(59, "zwp_linux_dmabuf_v1", 1));
        assert_eq!(win.dmabuf_id, 0);

        // v6 dmabuf -> binds cleanly
        win.handle_event(2, 0, &encode_global(59, "zwp_linux_dmabuf_v1", 6));
        assert_ne!(win.dmabuf_id, 0);

        // v1 wp_viewporter -> binds cleanly
        win.handle_event(2, 0, &encode_global(7, "wp_viewporter", 1));
        assert_ne!(win.viewporter_id, 0);
    }

    #[test]
    fn frame_callback_and_buffer_release_pacing() {
        let mut win = WaylandWindow::create_headless(1920, 1080);
        win.frame_cb_id = 42;
        win.frame_pending = true;
        win.dmabuf_buffers.push(CachedDmabufBuffer {
            tex_key: 0xAA,
            src_w: 1920,
            src_h: 1080,
            fourcc: DRM_FORMAT_XBGR8888,
            modifier: 0,
            buffer_id: 77,
            in_use: true,
        });
        assert!(win.is_dmabuf_busy(0xAA));
        // wl_buffer.release (opcode 0 on buffer_id 77) clears in_use
        win.handle_event(77, 0, &[]);
        assert!(!win.is_dmabuf_busy(0xAA));
        // wl_callback.done (opcode 0 on frame_cb_id 42) clears frame_pending and records ms
        win.handle_event(42, 0, &12345u32.to_ne_bytes());
        assert!(!win.frame_pending);
        assert_eq!(win.frame_cb_id, 0);
        assert_eq!(win.last_frame_ms, 12345);
    }
}
