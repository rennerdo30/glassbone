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
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_DONTWAIT: i32 = 0x40;
const MAP_SHARED: i32 = 0x01;
const SYS_MEMFD_CREATE: i64 = 319;
const MFD_CLOEXEC: u32 = 1;
const POLLIN: i16 = 0x0001;

const WL_SHM_FORMAT_XRGB8888: u32 = 1;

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
    CloseRequested,
    KeyDown(u32),
    PointerButton { x: i32, y: i32, pressed: bool },
}

pub struct WaylandWindow {
    sock_fd: i32,
    shm_fd: i32,
    pub width: u32,
    pub height: u32,
    pixels: *mut u32,
    pixel_bytes: usize,
    headless: bool,

    // Wayland object IDs
    next_id: u32,
    compositor_id: u32,
    shm_id: u32,
    xdg_wm_base_id: u32,
    seat_id: u32,
    surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    pool_id: u32,
    buffer_id: u32,
    keyboard_id: u32,
    pointer_id: u32,

    configured: bool,
    pointer_x: i32,
    pointer_y: i32,
    rx_buf: Vec<u8>,
    pub events: VecDeque<WindowEvent>,
}

unsafe impl Send for WaylandWindow {}

impl WaylandWindow {
    pub fn create(title: &str, width: u32, height: u32) -> Self {
        let w = width.clamp(160, 3840);
        let h = height.clamp(120, 2160);

        if let Some(win) = Self::try_connect_wayland(title, w, h) {
            return win;
        }
        Self::create_headless(w, h)
    }

    pub fn create_headless(width: u32, height: u32) -> Self {
        let w = width.clamp(160, 3840);
        let h = height.clamp(120, 2160);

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
            width: w,
            height: h,
            pixels,
            pixel_bytes,
            headless: true,
            next_id: 2,
            compositor_id: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            seat_id: 0,
            surface_id: 0,
            xdg_surface_id: 0,
            xdg_toplevel_id: 0,
            pool_id: 0,
            buffer_id: 0,
            keyboard_id: 0,
            pointer_id: 0,
            configured: true,
            pointer_x: 0,
            pointer_y: 0,
            rx_buf: Vec::new(),
            events: VecDeque::new(),
        }
    }

    pub fn is_wayland(&self) -> bool {
        !self.headless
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

    fn try_connect_wayland(title: &str, width: u32, height: u32) -> Option<Self> {
        let sock_path = Self::wayland_socket_path()?;
        let path_str = sock_path.to_str()?;
        if path_str.len() >= 107 {
            return None;
        }

        let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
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
            width,
            height,
            pixels: ptr::null_mut(),
            pixel_bytes: 0,
            headless: false,
            next_id: 2,
            compositor_id: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            seat_id: 0,
            surface_id: 0,
            xdg_surface_id: 0,
            xdg_toplevel_id: 0,
            pool_id: 0,
            buffer_id: 0,
            keyboard_id: 0,
            pointer_id: 0,
            configured: false,
            pointer_x: 0,
            pointer_y: 0,
            rx_buf: Vec::with_capacity(4096),
            events: VecDeque::new(),
        };

        // 1. wl_display(1).get_registry(new_id) + wl_display(1).sync(cb_id)
        let registry_id = win.alloc_id();
        let sync_cb_id = win.alloc_id();
        win.send_msg(1, 1, &[registry_id], None);
        win.send_msg(1, 0, &[sync_cb_id], None);

        // Drain initial registry globals until sync callback finishes
        for _ in 0..40 {
            win.poll_and_dispatch(50);
            if win.compositor_id != 0 && win.shm_id != 0 && win.xdg_wm_base_id != 0 {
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
        win.send_str_msg(win.xdg_toplevel_id, 3, "glassbone");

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

    pub fn resize(&mut self, width: u32, height: u32) {
        let w = width.clamp(160, 3840);
        let h = height.clamp(120, 2160);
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

    pub fn present(&mut self) {
        if let Ok(dump_path) = env::var("GLASSBONE_DUMP_PPM")
            && !dump_path.is_empty()
        {
            self.dump_ppm(&dump_path);
        }

        if self.headless || self.sock_fd < 0 || self.buffer_id == 0 {
            return;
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
                        self.seat_id = id;
                        self.bind_global(2, global_name, iface, ver.min(5), id);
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

        // xdg_surface.configure (opcode 0) -> xdg_surface.ack_configure (opcode 4)
        if obj_id == self.xdg_surface_id && opcode == 0 && payload.len() >= 4 {
            let serial = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            self.send_msg(self.xdg_surface_id, 4, &[serial], None);
            self.configured = true;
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

        // wl_keyboard.key (opcode 3): serial, time, key, state
        if obj_id == self.keyboard_id && opcode == 3 && payload.len() >= 16 {
            let key = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
            let state = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
            if state == 1 {
                self.events.push_back(WindowEvent::KeyDown(key));
            }
            return;
        }

        // wl_pointer.motion (opcode 2): time, surface_x(fixed), surface_y(fixed)
        if obj_id == self.pointer_id && opcode == 2 && payload.len() >= 12 {
            self.pointer_x = i32::from_ne_bytes(payload[4..8].try_into().unwrap()) >> 8;
            self.pointer_y = i32::from_ne_bytes(payload[8..12].try_into().unwrap()) >> 8;
            return;
        }

        // wl_pointer.button (opcode 3): serial, time, button, state
        if obj_id == self.pointer_id && opcode == 3 && payload.len() >= 16 {
            let state = u32::from_ne_bytes(payload[12..16].try_into().unwrap());
            self.events.push_back(WindowEvent::PointerButton {
                x: self.pointer_x,
                y: self.pointer_y,
                pressed: state == 1,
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
        if !self.pixels.is_null() {
            unsafe { munmap(self.pixels as *mut c_void, self.pixel_bytes) };
        }
        if self.shm_fd >= 0 {
            unsafe { close(self.shm_fd) };
        }
        if self.sock_fd >= 0 {
            unsafe { close(self.sock_fd) };
        }
    }
}
