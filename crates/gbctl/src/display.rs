//! Zero-dependency Wayland (`wl_shm` + `xdg_shell`) display presenter and
//! framebuffer inspector for Glassbone's kernel GOP framebuffer (`/dev/glassbone`).

use crate::module::{self, Windows};
use crate::pointer::{Pointer, Shape};
use crate::presenter::{Events, Frames, View};
use glassbone_uapi::{
    GB_INPUT_KIND_KEYBOARD, GB_INPUT_KIND_MOUSE, GB_KEY_BREAK, GB_KEY_E0, GB_KEY_MAKE,
    GB_MOUSE_BUTTON_4_DOWN, GB_MOUSE_BUTTON_4_UP, GB_MOUSE_BUTTON_5_DOWN, GB_MOUSE_BUTTON_5_UP,
    GB_MOUSE_HWHEEL, GB_MOUSE_LEFT_BUTTON_DOWN, GB_MOUSE_LEFT_BUTTON_UP,
    GB_MOUSE_MIDDLE_BUTTON_DOWN, GB_MOUSE_MIDDLE_BUTTON_UP, GB_MOUSE_MOVE_ABSOLUTE,
    GB_MOUSE_RIGHT_BUTTON_DOWN, GB_MOUSE_RIGHT_BUTTON_UP, GB_MOUSE_VIRTUAL_DESKTOP, GB_MOUSE_WHEEL,
    GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_GET_FB_INFO, GLASSBONE_IOC_INJECT_INPUT,
    GLASSBONE_IOC_SET_SCREEN_SIZE, GbFbInfo, GbInputEvent, GbScreenSize,
};
use std::env;
use std::ffi::{c_char, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

const POLLIN: i16 = 0x0001;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 0x01;
const MFD_CLOEXEC: u32 = 1;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const MSG_NOSIGNAL: c_int = 0x4000;
const CMSG_HDR_LEN: usize = 16;

const WL_DISPLAY_ID: u32 = 1;
const WL_SHM_FORMAT_XRGB8888: u32 = 1;
const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const BLACK: [u8; 4] = [0, 0, 0, 255];

/* What the kernel takes at least, see `include/glassbone_uapi.h` */
const GB_SCREEN_MIN_WIDTH: u32 = 800;
const GB_SCREEN_MIN_HEIGHT: u32 = 600;
const GB_SCREEN_MAX_WIDTH: u32 = 3840;
const GB_SCREEN_MAX_HEIGHT: u32 = 2400;
const GB_SCREEN_USUAL_DPI: u32 = 96;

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
    fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn memfd_create(name: *const c_char, flags: u32) -> c_int;
    fn ftruncate(fd: c_int, len: i64) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: c_int) -> c_int;
}

#[inline]
fn map_failed() -> *mut c_void {
    usize::MAX as *mut c_void
}

pub(crate) struct MappedFb {
    file: File,
    pub(crate) info: GbFbInfo,
    ptr: *const u8,
    len: usize,
}

fn framebuffer_len(info: &GbFbInfo) -> Result<usize, String> {
    if info.width == 0
        || info.height == 0
        || info.format != 4
        || !info.stride.is_multiple_of(4)
        || u64::from(info.width) * 4 > u64::from(info.stride)
        || u64::from(info.stride) * u64::from(info.height) > info.size
        || info.size > i32::MAX as u64
    {
        return Err("invalid XRGB8888 framebuffer geometry or format".into());
    }
    Ok(info.size as usize)
}

impl MappedFb {
    fn query(file: &File) -> Result<GbFbInfo, String> {
        let mut info = GbFbInfo::default();
        let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_GET_FB_INFO, &mut info) };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_GET_FB_INFO failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(info)
    }

    pub(crate) fn check_live(&self) -> Result<(), String> {
        let info = Self::query(&self.file)?;
        if info.active == 0
            || info.width != self.info.width
            || info.height != self.info.height
            || info.format != self.info.format
            || info.stride != self.info.stride
            || info.size != self.info.size
            || info.phys_addr != self.info.phys_addr
        {
            return Err("framebuffer disconnected or changed while presenting".into());
        }
        Ok(())
    }

    pub(crate) fn open() -> Result<Self, String> {
        let path = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open {path}: {e} (is glassbone.ko loaded?)"))?;

        let info = Self::query(&file)?;
        let len = framebuffer_len(&info)?;

        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == map_failed() || ptr.is_null() {
            return Err(format!(
                "mmap {path} ({len} bytes) failed: {}",
                io::Error::last_os_error()
            ));
        }

        Ok(Self {
            file,
            info,
            ptr: ptr as *const u8,
            len,
        })
    }

    /// Whether both show a screen of the same size
    pub(crate) fn is_as_large_as(&self, other: &Self) -> bool {
        (self.info.width, self.info.height) == (other.info.width, other.info.height)
    }

    /// Tells Windows how large the window is, in dots, and how close they are. It switches its screen a moment later.
    fn ask_for_size(&self, (width, height): (u32, u32), dpi: u32) -> Result<(), String> {
        let mut size = GbScreenSize {
            width,
            height,
            dpi,
            reserved: 0,
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                GLASSBONE_IOC_SET_SCREEN_SIZE,
                &mut size,
            )
        };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_SET_SCREEN_SIZE failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub(crate) fn inject_input(
        &self,
        mut ev: GbInputEvent,
        frames: &Frames,
        events: &mut Events<'_>,
    ) -> Result<(), String> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), GLASSBONE_IOC_INJECT_INPUT, &mut ev) };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_INJECT_INPUT failed: {}",
                io::Error::last_os_error()
            ));
        }
        frames.input(events, ev)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn count_nonzero_pixels(&self) -> usize {
        count_nonzero(self.bytes(), &self.info)
    }

    fn dump_ppm(&self, path: &str) -> Result<usize, String> {
        let w = self.info.width as usize;
        let h = self.info.height as usize;
        let stride = self.info.stride as usize;
        let src = self.bytes();
        let header = format!("P6\n{w} {h}\n255\n");
        let mut out = Vec::with_capacity(header.len() + w * h * 3);
        out.extend_from_slice(header.as_bytes());

        let mut nonzero = 0usize;
        for y in 0..h {
            let row = &src[y * stride..y * stride + w * 4];
            for px in row.as_chunks::<4>().0 {
                // B8G8R8X8 -> R, G, B
                let b = px[0];
                let g = px[1];
                let r = px[2];
                if (r | g | b) != 0 {
                    nonzero += 1;
                }
                out.push(r);
                out.push(g);
                out.push(b);
            }
        }
        fs::write(path, &out).map_err(|e| format!("write {path}: {e}"))?;
        Ok(nonzero)
    }
}

impl Drop for MappedFb {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                munmap(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

pub(crate) struct ShmSlot {
    pub(crate) fd: c_int,
    ptr: *mut u8,
    pub(crate) len: usize,
    pub(crate) pool_id: u32,
    pub(crate) buffer_id: u32,
    pub(crate) busy: bool,
}

impl ShmSlot {
    pub(crate) fn new(len: usize) -> Result<Self, String> {
        let name = c"glassbone-display";
        let fd = unsafe { memfd_create(name.as_ptr(), MFD_CLOEXEC) };
        if fd < 0 {
            return Err(format!("memfd_create: {}", io::Error::last_os_error()));
        }
        if unsafe { ftruncate(fd, len as i64) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                close(fd);
            }
            return Err(format!("ftruncate({len}): {err}"));
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == map_failed() || ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                close(fd);
            }
            return Err(format!("mmap memfd: {err}"));
        }
        Ok(Self {
            fd,
            ptr: ptr as *mut u8,
            len,
            pool_id: 0,
            buffer_id: 0,
            busy: false,
        })
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for ShmSlot {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                munmap(self.ptr as *mut c_void, self.len);
            }
        }
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

pub(crate) fn send_wayland(
    stream: &UnixStream,
    words: &[u32],
    fd: Option<c_int>,
) -> Result<(), String> {
    let bytes = unsafe {
        std::slice::from_raw_parts(words.as_ptr() as *const u8, std::mem::size_of_val(words))
    };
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
    let n = unsafe { sendmsg(stream.as_raw_fd(), &hdr, MSG_NOSIGNAL) };
    if n < 0 {
        return Err(format!("wayland sendmsg: {}", io::Error::last_os_error()));
    }
    if n as usize != bytes.len() {
        return Err("short Wayland request".into());
    }
    Ok(())
}

pub(crate) fn read_wayland(
    stream: &UnixStream,
    rx_buf: &mut Vec<u8>,
    timeout_ms: c_int,
) -> Result<(), String> {
    let mut pfd = PollFd {
        fd: stream.as_raw_fd(),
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
    if r == 0 {
        return Ok(());
    }
    if (pfd.revents & POLLIN) == 0 {
        return Err(format!(
            "Wayland socket closed or failed (poll flags {:#x})",
            pfd.revents
        ));
    }

    let mut tmp = [0u8; 4096];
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
    let n = unsafe { recvmsg(stream.as_raw_fd(), &mut hdr, 0) };
    if n < 0 {
        return Err(format!("wayland recvmsg: {}", io::Error::last_os_error()));
    }
    if n == 0 {
        return Err("Wayland compositor disconnected".into());
    }
    // Close any SCM_RIGHTS fds (such as wl_keyboard::keymap) so we never leak descriptors.
    if hdr.msg_controllen >= CMSG_HDR_LEN {
        let mut coff = 0usize;
        while coff + CMSG_HDR_LEN <= hdr.msg_controllen {
            let cmsg_len = usize::from_ne_bytes(ctrl[coff..coff + 8].try_into().unwrap_or([0; 8]));
            let level =
                c_int::from_ne_bytes(ctrl[coff + 8..coff + 12].try_into().unwrap_or([0; 4]));
            let ty = c_int::from_ne_bytes(ctrl[coff + 12..coff + 16].try_into().unwrap_or([0; 4]));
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
    rx_buf.extend_from_slice(&tmp[..n as usize]);

    Ok(())
}

pub(crate) fn stdin_closed() -> Result<bool, String> {
    use std::io::Read;
    let mut pfd = PollFd {
        fd: 0,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd, 1, 0) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(format!("poll display control pipe: {err}"));
    }
    if rc == 0 {
        return Ok(false);
    }
    if pfd.revents & (POLLIN | 0x10/* POLLHUP */) == 0 {
        return Err("invalid display control pipe".into());
    }
    match io::stdin().read(&mut [0]) {
        Ok(0) => Ok(true),
        Ok(_) => Err("--stop-on-eof requires a dedicated empty stdin pipe".into()),
        Err(e) => Err(format!("read display control pipe: {e}")),
    }
}

pub(crate) fn remaining_ms(deadline: Instant) -> Result<c_int, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("timed out waiting for a Wayland response".into());
    }
    Ok(remaining.as_millis().max(1) as c_int)
}

/// How many dots the screen has for one unit of the compositor, in 120ths as `wp_fractional_scale_v1` counts
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scale(u32);

impl Scale {
    const ONE: Self = Self(120);

    /// This scale, or the largest one at which Windows can have a screen as large as the window
    fn for_window(self, (width, height): (u32, u32)) -> Self {
        let most_wide = GB_SCREEN_MAX_WIDTH * Self::ONE.0 / width.max(1);
        let most_high = GB_SCREEN_MAX_HEIGHT * Self::ONE.0 / height.max(1);
        Self(self.0.min(most_wide).min(most_high).max(Self::ONE.0))
    }

    fn to_dots(self, units: u32) -> u32 {
        (units * self.0 + Self::ONE.0 / 2) / Self::ONE.0
    }

    fn size(self, (width, height): (u32, u32)) -> (u32, u32) {
        (self.to_dots(width), self.to_dots(height))
    }

    fn to_units(self, dots: u32) -> u32 {
        (dots * Self::ONE.0).div_ceil(self.0)
    }

    /// A place of the pointer, which comes with 8 bits behind the point
    fn place(self, fixed: u32) -> i32 {
        (i64::from(fixed as i32) * i64::from(self.0) / i64::from(Self::ONE.0 * 256)) as i32
    }

    fn of_dpi(dpi: u32) -> Self {
        Self((dpi * Self::ONE.0 / GB_SCREEN_USUAL_DPI).max(Self::ONE.0))
    }

    fn dpi(self) -> u32 {
        GB_SCREEN_USUAL_DPI * self.0 / Self::ONE.0
    }
}

struct WlClient {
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
    viewporter_id: u32,
    scale_mgr_id: u32,
    scale_id: u32,
    viewport_id: u32,
    pointer_viewport_id: u32,
    /// What the compositor wants, and what the window has
    wanted_scale: Scale,
    scale: Scale,
    pointer_id: u32,
    keyboard_id: u32,
    surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    registry_id: u32,
    sync_cb_id: u32,
    sync_done: bool,
    frame_cb_id: u32,
    frame_pending: bool,
    configured: bool,
    closed: bool,
    fb_width: u32,
    fb_height: u32,
    /// Where the screen begins in the window
    origin: (i32, i32),
    /// What the window manager wants the window to be, if that is something new
    wanted: Option<(u32, u32)>,
    /// The largest window that makes sense
    bounds: Option<(u32, u32)>,
    /// The mouse came into the window with this number, and the window has not said yet what pointer it wants.
    entered: Option<u32>,
    enter_serial: u32,
    pointer_surface_id: u32,
    /// The picture of the pointer, and the one before, which may still be shown
    pointer_slots: [Option<ShmSlot>; 2],
    pointer_x: i32,
    pointer_y: i32,
    pending_axis_y: i32,
    pending_axis_x: i32,
    released_bufs: Vec<u32>,
    input_events: Vec<GbInputEvent>,
}

impl WlClient {
    fn connect() -> Result<Self, String> {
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
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| format!("set Wayland socket timeout: {e}"))?;
        Ok(Self {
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
            viewporter_id: 0,
            scale_mgr_id: 0,
            scale_id: 0,
            viewport_id: 0,
            pointer_viewport_id: 0,
            wanted_scale: Scale::ONE,
            scale: Scale::ONE,
            pointer_id: 0,
            keyboard_id: 0,
            surface_id: 0,
            xdg_surface_id: 0,
            xdg_toplevel_id: 0,
            registry_id: 0,
            sync_cb_id: 0,
            sync_done: false,
            frame_cb_id: 0,
            frame_pending: false,
            configured: false,
            closed: false,
            fb_width: 1280,
            fb_height: 720,
            origin: (0, 0),
            wanted: None,
            bounds: None,
            entered: None,
            enter_serial: 0,
            pointer_surface_id: 0,
            pointer_slots: [None, None],
            pointer_x: 0,
            pointer_y: 0,
            pending_axis_y: 0,
            pending_axis_x: 0,
            released_bufs: Vec::new(),
            input_events: Vec::new(),
        })
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(2);
        id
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
        send_wayland(&self.stream, &words, fd)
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

    fn poll_and_dispatch(&mut self, timeout_ms: c_int) -> Result<(), String> {
        read_wayland(&self.stream, &mut self.rx_buf, timeout_ms)?;
        let mut offset = 0usize;
        while self.rx_buf.len().saturating_sub(offset) >= 8 {
            let sender = u32::from_ne_bytes(self.rx_buf[offset..offset + 4].try_into().unwrap());
            let size_op =
                u32::from_ne_bytes(self.rx_buf[offset + 4..offset + 8].try_into().unwrap());
            let msg_size = (size_op >> 16) as usize;
            let opcode = (size_op & 0xffff) as u16;
            if msg_size < 8 || !msg_size.is_multiple_of(4) {
                return Err("invalid Wayland event length".into());
            }
            if offset + msg_size > self.rx_buf.len() {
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

    fn handle_event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> Result<(), String> {
        if sender == WL_DISPLAY_ID {
            if opcode == 0 {
                // wl_display::error(object_id, code, message)
                let obj = Self::read_u32(payload, 0).unwrap_or(0);
                let code = Self::read_u32(payload, 4).unwrap_or(0);
                let msg = Self::read_str(payload, 8)
                    .map(|(s, _)| s)
                    .unwrap_or_default();
                return Err(format!(
                    "wayland protocol error obj={obj} code={code}: {msg}"
                ));
            }
            return Ok(());
        }

        if sender == self.registry_id && opcode == 0 {
            // wl_registry::global(name, interface, version)
            if let Some(name) = Self::read_u32(payload, 0)
                && let Some((iface, next_off)) = Self::read_str(payload, 4)
                && let Some(ver) = Self::read_u32(payload, next_off)
            {
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id == 0 => {
                        let bind_ver = ver.min(4);
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, bind_ver, id)?;
                        self.compositor_id = id;
                        self.compositor_ver = bind_ver;
                    }
                    "wl_shm" if self.shm_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.shm_id = id;
                    }
                    "xdg_wm_base" if self.xdg_wm_base_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, ver.min(4), id)?;
                        self.xdg_wm_base_id = id;
                    }
                    "zxdg_decoration_manager_v1" if self.deco_mgr_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.deco_mgr_id = id;
                    }
                    "wp_viewporter" if self.viewporter_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.viewporter_id = id;
                    }
                    "wp_fractional_scale_manager_v1" if self.scale_mgr_id == 0 => {
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.scale_mgr_id = id;
                    }
                    "wl_seat" if self.seat_id == 0 => {
                        let bind_ver = ver.min(7);
                        let id = self.alloc_id();
                        self.bind_global(name, &iface, bind_ver, id)?;
                        self.seat_id = id;
                        self.seat_ver = bind_ver;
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

        if sender == self.frame_cb_id && self.frame_pending && opcode == 0 && payload.len() == 4 {
            self.frame_pending = false;
            return Ok(());
        }

        if sender == self.scale_id && self.scale_id != 0 && opcode == 0 {
            // wp_fractional_scale_v1::preferred_scale(120ths)
            if let Some(scale) = Self::read_u32(payload, 0) {
                self.wanted_scale = Scale(scale);
            }
            return Ok(());
        }

        if sender == self.xdg_wm_base_id && opcode == 0 {
            // xdg_wm_base::ping(serial) -> pong(serial)
            if let Some(serial) = Self::read_u32(payload, 0) {
                self.send_msg(self.xdg_wm_base_id, 3, &[serial], None)?;
            }
            return Ok(());
        }

        if sender == self.xdg_surface_id && opcode == 0 {
            // xdg_surface::configure(serial)
            if let Some(serial) = Self::read_u32(payload, 0) {
                self.send_msg(self.xdg_surface_id, 4, &[serial], None)?;
                self.configured = true;
            }
            return Ok(());
        }

        if sender == self.xdg_toplevel_id && opcode == 0 {
            // xdg_toplevel::configure(width, height, states); 0 leaves the size to us
            if let (Some(width), Some(height)) =
                (Self::read_u32(payload, 0), Self::read_u32(payload, 4))
                && width > 0
                && height > 0
            {
                self.wanted = Some((width, height));
            }
            return Ok(());
        }

        if sender == self.xdg_toplevel_id && opcode == 1 {
            // xdg_toplevel::close
            self.closed = true;
            return Ok(());
        }

        if sender == self.xdg_toplevel_id && opcode == 2 {
            // xdg_toplevel::configure_bounds(width, height): what fits on the screen; 0 if that is not known
            self.bounds = Self::read_u32(payload, 0)
                .zip(Self::read_u32(payload, 4))
                .filter(|&(width, height)| width > 0 && height > 0);
            return Ok(());
        }

        if sender == self.seat_id && self.seat_id != 0 && opcode == 0 {
            // wl_seat::capabilities(caps)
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
                    self.entered = Self::read_u32(payload, 0);
                    self.pointer_x = self.scale.place(Self::read_u32(payload, 8).unwrap_or(0));
                    self.pointer_y = self.scale.place(Self::read_u32(payload, 12).unwrap_or(0));
                    self.push_mouse_move();
                }
                2 if payload.len() >= 12 => {
                    // wl_pointer::motion(time, x_fixed, y_fixed)
                    self.pointer_x = self.scale.place(Self::read_u32(payload, 4).unwrap_or(0));
                    self.pointer_y = self.scale.place(Self::read_u32(payload, 8).unwrap_or(0));
                    self.push_mouse_move();
                }
                3 if payload.len() >= 16 => {
                    // wl_pointer::button(serial, time, button, state)
                    let btn = Self::read_u32(payload, 8).unwrap_or(0);
                    let pressed = Self::read_u32(payload, 12).unwrap_or(0) == 1;
                    let bf = match (btn, pressed) {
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
                    };
                    if bf != 0 {
                        let (dx, dy) = self.pointer_abs();
                        self.input_events.push(GbInputEvent {
                            kind: GB_INPUT_KIND_MOUSE,
                            flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                            button_flags: bf,
                            dx,
                            dy,
                            ..Default::default()
                        });
                    }
                }
                4 if payload.len() >= 12 => {
                    // wl_pointer::axis(time, axis, value_fixed)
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
                5 => {
                    // wl_pointer::frame
                    self.flush_pointer_axis();
                }
                _ => {}
            }
            return Ok(());
        }

        if sender == self.keyboard_id && self.keyboard_id != 0 {
            if opcode == 3 && payload.len() >= 16 {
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
                    self.input_events.push(GbInputEvent {
                        kind: GB_INPUT_KIND_KEYBOARD,
                        flags,
                        make_code,
                        ..Default::default()
                    });
                }
            }
            return Ok(());
        }

        if opcode == 0 && payload.is_empty() {
            // wl_buffer::release
            self.released_bufs.push(sender);
        }
        Ok(())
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
        let deadline = Instant::now() + Duration::from_secs(3);
        while !self.sync_done {
            self.poll_and_dispatch(remaining_ms(deadline)?)?;
        }
        Ok(())
    }

    /// `screen`: how many dots Windows' screen has
    fn init_window(&mut self, title: &str, screen: (u32, u32)) -> Result<(), String> {
        (self.fb_width, self.fb_height) = screen;
        self.registry_id = self.alloc_id();
        self.send_msg(WL_DISPLAY_ID, 1, &[self.registry_id], None)?;
        self.roundtrip()?;

        if self.compositor_id == 0 || self.shm_id == 0 || self.xdg_wm_base_id == 0 {
            return Err(
                "Wayland compositor missing required wl_compositor/wl_shm/xdg_wm_base".to_string(),
            );
        }

        self.surface_id = self.alloc_id();
        self.send_msg(self.compositor_id, 0, &[self.surface_id], None)?;
        if self.viewporter_id != 0 && self.scale_mgr_id != 0 {
            self.viewport_id = self.new_viewport(self.surface_id)?;
            self.scale_id = self.alloc_id();
            // wp_fractional_scale_manager_v1::get_fractional_scale(id, surface)
            self.send_msg(
                self.scale_mgr_id,
                1,
                &[self.scale_id, self.surface_id],
                None,
            )?;
        }

        self.xdg_surface_id = self.alloc_id();
        self.send_msg(
            self.xdg_wm_base_id,
            2,
            &[self.xdg_surface_id, self.surface_id],
            None,
        )?;

        self.xdg_toplevel_id = self.alloc_id();
        self.send_msg(self.xdg_surface_id, 1, &[self.xdg_toplevel_id], None)?;

        let mut tp = Vec::new();
        Self::push_str(&mut tp, title);
        self.send_msg(self.xdg_toplevel_id, 2, &tp, None)?;

        let mut ap = Vec::new();
        Self::push_str(&mut ap, "dev.renner.glassbone.display");
        self.send_msg(self.xdg_toplevel_id, 3, &ap, None)?;

        self.tell_smallest()?;

        if self.deco_mgr_id != 0 {
            let deco_id = self.alloc_id();
            self.send_msg(self.deco_mgr_id, 1, &[deco_id, self.xdg_toplevel_id], None)?;
            // zxdg_toplevel_decoration_v1::set_mode(2 = server-side)
            self.send_msg(deco_id, 1, &[2], None)?;
        }

        // Initial empty commit to receive xdg_surface::configure
        self.send_msg(self.surface_id, 6, &[], None)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !self.configured {
            if self.closed {
                return Err("Wayland window closed during configuration".into());
            }
            self.poll_and_dispatch(remaining_ms(deadline)?)?;
        }
        Ok(())
    }

    /// wp_viewporter::get_viewport(id, surface): its picture can have another size than the surface
    fn new_viewport(&mut self, surface: u32) -> Result<u32, String> {
        let id = self.alloc_id();
        self.send_msg(self.viewporter_id, 1, &[id, surface], None)?;
        Ok(id)
    }

    fn tell_smallest(&self) -> Result<(), String> {
        let smallest = [GB_SCREEN_MIN_WIDTH, GB_SCREEN_MIN_HEIGHT].map(|n| self.scale.to_units(n));
        // xdg_toplevel::set_min_size(width, height)
        self.send_msg(self.xdg_toplevel_id, 8, &smallest, None)
    }

    /// The window has this size in units of the compositor. How many dots it has then
    fn set_size(&mut self, window: (u32, u32)) -> Result<(u32, u32), String> {
        let before = self.scale;
        self.scale = self.wanted_scale.for_window(window);
        if self.viewport_id != 0 {
            // wp_viewport::set_destination(width, height)
            self.send_msg(self.viewport_id, 2, &[window.0, window.1], None)?;
        }
        if self.scale != before {
            self.tell_smallest()?;
        }
        Ok(self.scale.size(window))
    }

    fn create_shm_buffer(
        &mut self,
        slot: &mut ShmSlot,
        width: u32,
        height: u32,
        format: u32,
    ) -> Result<(), String> {
        let stride = width * 4;
        let pool_id = self.alloc_id();
        self.send_msg(self.shm_id, 0, &[pool_id, slot.len as u32], Some(slot.fd))?;
        let buf_id = self.alloc_id();
        self.send_msg(
            pool_id,
            0,
            &[buf_id, 0, width, height, stride, format],
            None,
        )?;
        slot.pool_id = pool_id;
        slot.buffer_id = buf_id;
        Ok(())
    }

    /// Gives the window this pointer. `None`: there is none to see
    fn show_pointer(&mut self, shape: Option<&Shape>) -> Result<(), String> {
        if self.pointer_id == 0 || self.enter_serial == 0 {
            return Ok(());
        }
        let Some(shape) = shape else {
            // wl_pointer::set_cursor(serial, no surface, 0, 0)
            return self.send_msg(self.pointer_id, 0, &[self.enter_serial, 0, 0, 0], None);
        };
        if self.pointer_surface_id == 0 {
            self.pointer_surface_id = self.alloc_id();
            self.send_msg(self.compositor_id, 0, &[self.pointer_surface_id], None)?;
            if self.viewport_id != 0 {
                self.pointer_viewport_id = self.new_viewport(self.pointer_surface_id)?;
            }
        }
        let mut slot = ShmSlot::new(shape.pixels.len())?;
        slot.as_mut_slice().copy_from_slice(&shape.pixels);
        self.create_shm_buffer(&mut slot, shape.width, shape.height, WL_SHM_FORMAT_ARGB8888)?;
        let surface = self.pointer_surface_id;
        // wl_surface::attach, damage, commit
        self.send_msg(surface, 1, &[slot.buffer_id, 0, 0], None)?;
        self.send_msg(surface, 2, &[0, 0, shape.width, shape.height], None)?;
        let (mut x, mut y) = shape.hot;
        if self.pointer_viewport_id != 0 {
            let size = [shape.width, shape.height].map(|n| self.scale.to_units(n));
            self.send_msg(self.pointer_viewport_id, 2, &size, None)?;
            (x, y) = (
                x * Scale::ONE.0 / self.scale.0,
                y * Scale::ONE.0 / self.scale.0,
            );
        }
        self.send_msg(surface, 6, &[], None)?;
        self.send_msg(
            self.pointer_id,
            0,
            &[self.enter_serial, surface, x, y],
            None,
        )?;
        self.pointer_slots.swap(0, 1);
        if let Some(old) = self.pointer_slots[1].replace(slot) {
            self.destroy_shm_buffer(&old)?;
        }
        Ok(())
    }

    /// The compositor keeps what it still shows.
    fn destroy_shm_buffer(&self, slot: &ShmSlot) -> Result<(), String> {
        self.send_msg(slot.buffer_id, 0, &[], None)?;
        self.send_msg(slot.pool_id, 1, &[], None)
    }

    fn present(&mut self, buf_id: u32, width: u32, height: u32) -> Result<(), String> {
        // wl_surface::attach(buffer, 0, 0)
        self.send_msg(self.surface_id, 1, &[buf_id, 0, 0], None)?;
        if self.compositor_ver >= 4 {
            // wl_surface::damage_buffer(0, 0, w, h)
            self.send_msg(self.surface_id, 9, &[0, 0, width, height], None)?;
        } else {
            // wl_surface::damage(0, 0, w, h)
            self.send_msg(self.surface_id, 2, &[0, 0, width, height], None)?;
        }
        let cb = self.alloc_id();
        self.frame_cb_id = cb;
        self.frame_pending = true;
        self.send_msg(self.surface_id, 3, &[cb], None)?;
        // wl_surface::commit
        self.send_msg(self.surface_id, 6, &[], None)?;
        Ok(())
    }

    fn pointer_abs(&self) -> (i32, i32) {
        let max_x = (self.fb_width.saturating_sub(1)).max(1) as i64;
        let max_y = (self.fb_height.saturating_sub(1)).max(1) as i64;
        let (left, top) = self.origin;
        let x = i64::from(self.pointer_x - left).clamp(0, max_x) * 65535 / max_x;
        let y = i64::from(self.pointer_y - top).clamp(0, max_y) * 65535 / max_y;
        (x as i32, y as i32)
    }

    fn push_mouse_move(&mut self) {
        let (dx, dy) = self.pointer_abs();
        self.input_events.push(GbInputEvent {
            kind: GB_INPUT_KIND_MOUSE,
            flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
            dx,
            dy,
            ..Default::default()
        });
    }

    fn flush_pointer_axis(&mut self) {
        if self.pending_axis_y != 0 {
            let delta = (-(self.pending_axis_y as i64) * 120 / (15 * 256))
                .clamp(i16::MIN as i64, i16::MAX as i64) as i16;
            self.pending_axis_y = 0;
            if delta != 0 {
                let (dx, dy) = self.pointer_abs();
                self.input_events.push(GbInputEvent {
                    kind: GB_INPUT_KIND_MOUSE,
                    flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                    button_flags: GB_MOUSE_WHEEL,
                    button_data: delta,
                    dx,
                    dy,
                    ..Default::default()
                });
            }
        }
        if self.pending_axis_x != 0 {
            let delta = ((self.pending_axis_x as i64) * 120 / (15 * 256))
                .clamp(i16::MIN as i64, i16::MAX as i64) as i16;
            self.pending_axis_x = 0;
            if delta != 0 {
                let (dx, dy) = self.pointer_abs();
                self.input_events.push(GbInputEvent {
                    kind: GB_INPUT_KIND_MOUSE,
                    flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
                    button_flags: GB_MOUSE_HWHEEL,
                    button_data: delta,
                    dx,
                    dy,
                    ..Default::default()
                });
            }
        }
    }
}

pub(crate) fn evdev_to_ps2_set1(code: u32) -> Option<(u16, bool)> {
    match code {
        1..=88 => Some((code as u16, false)),
        96 => Some((0x1C, true)),  // KPENTER
        97 => Some((0x1D, true)),  // RIGHTCTRL
        98 => Some((0x35, true)),  // KPSLASH
        99 => Some((0x37, true)),  // SYSRQ / PRTSC
        100 => Some((0x38, true)), // RIGHTALT
        102 => Some((0x47, true)), // HOME
        103 => Some((0x48, true)), // UP
        104 => Some((0x49, true)), // PAGEUP
        105 => Some((0x4B, true)), // LEFT
        106 => Some((0x4D, true)), // RIGHT
        107 => Some((0x4F, true)), // END
        108 => Some((0x50, true)), // DOWN
        109 => Some((0x51, true)), // PAGEDOWN
        110 => Some((0x52, true)), // INSERT
        111 => Some((0x53, true)), // DELETE
        125 => Some((0x5B, true)), // LEFTMETA
        126 => Some((0x5C, true)), // RIGHTMETA
        127 => Some((0x5D, true)), // COMPOSE / APPS
        _ => None,
    }
}

fn count_nonzero(pixels: &[u8], info: &GbFbInfo) -> usize {
    pixels
        .chunks_exact(info.stride as usize)
        .take(info.height as usize)
        .map(|row| {
            row[..info.width as usize * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[0] | px[1] | px[2] != 0)
                .count()
        })
        .sum()
}

/// How the screen lies in the window: in the middle, and where it is larger, its first part. For one direction: where it begins in
/// the window, and how much of it can be seen
fn placed(window: u32, screen: u32) -> (usize, usize) {
    (
        (window.saturating_sub(screen) / 2) as usize,
        window.min(screen) as usize,
    )
}

/// The screen in a window of another size, with black around it
fn copy_placed(dst: &mut [u8], window: (u32, u32), src: &[u8], info: &GbFbInfo) {
    let (left, wide) = placed(window.0, info.width);
    let (top, high) = placed(window.1, info.height);
    let line = window.0 as usize * 4;
    for (y, row) in dst.chunks_exact_mut(line).enumerate() {
        row.as_chunks_mut::<4>().0.fill(BLACK);
        if y < top || y >= top + high {
            continue;
        }
        let from = (y - top) * info.stride as usize;
        copy_bgrx_opaque(
            &mut row[left * 4..(left + wide) * 4],
            &src[from..from + wide * 4],
        );
    }
}

fn copy_bgrx_opaque(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<4>().0)
    {
        *d = [s[0], s[1], s[2], 0xff];
    }
}

pub fn cmd_display(args: &[String]) -> Result<(), String> {
    let mut info_only = false;
    let mut once = false;
    let mut desktop_mode = false;
    let mut require_windows = false;
    let mut log_events = false;
    let mut stop_on_eof = false;
    let mut dump_ppm: Option<String> = None;
    let mut fps = USUAL_FPS;
    let mut title = "Glassbone Display".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--info" => info_only = true,
            "--once" => once = true,
            "--desktop" => desktop_mode = true,
            "--require-windows" => require_windows = true,
            "--events" => log_events = true,
            "--stop-on-eof" => stop_on_eof = true,
            "--dump-ppm" if i + 1 < args.len() => {
                dump_ppm = Some(args[i + 1].clone());
                i += 1;
            }
            "--fps" if i + 1 < args.len() => {
                fps = args[i + 1]
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --fps value '{}'", args[i + 1]))?
                    .clamp(1, 240);
                i += 1;
            }
            "--title" if i + 1 < args.len() => {
                title = args[i + 1].clone();
                i += 1;
            }
            other => return Err(format!("unknown display option '{other}'")),
        }
        i += 1;
    }

    if require_windows && desktop_mode {
        return Err("--desktop conflicts with --require-windows".into());
    }
    if (info_only || dump_ppm.is_some()) && (log_events || require_windows || stop_on_eof) {
        return Err("--events, --require-windows and --stop-on-eof require a live display".into());
    }
    if once && stop_on_eof {
        return Err("--once conflicts with --stop-on-eof".into());
    }
    let mut out = io::stdout();
    let mode = if require_windows {
        "windows"
    } else {
        "desktop"
    };
    if !once && !log_events && !info_only && !require_windows && dump_ppm.is_none() {
        return show(desktop_mode, stop_on_eof, fps, &title);
    }
    let mut events = Events::new(log_events.then_some(&mut out), mode);
    events.stop_on_eof = stop_on_eof;
    let fb = match MappedFb::open() {
        Ok(fb) => fb,
        Err(err) => {
            events.record("disconnected", format_args!(r#""ok":false"#))?;
            return Err(err);
        }
    };
    if info_only {
        let nonzero = fb.count_nonzero_pixels();
        println!(
            "framebuffer: {}x{} stride={} format={} size={} phys=0x{:x} active={} nonzero_pixels={}",
            fb.info.width,
            fb.info.height,
            fb.info.stride,
            fb.info.format,
            fb.info.size,
            fb.info.phys_addr,
            fb.info.active,
            nonzero
        );
        return Ok(());
    }

    if let Some(ref ppm_path) = dump_ppm {
        let nonzero = fb.dump_ppm(ppm_path)?;
        println!(
            "dumped {}x{} framebuffer to {ppm_path} (nonzero_pixels={nonzero})",
            fb.info.width, fb.info.height
        );
        return Ok(());
    }

    let result =
        if !desktop_mode && let Some(wm) = crate::seamless::WmShm::open_live(require_windows) {
            events.mode = "windows";
            crate::seamless::run_seamless(&fb, wm, fps, once, &mut events)
        } else if require_windows {
            Err("no live Glassbone window publisher (missing or stale window state)".into())
        } else {
            run_desktop(fb, &title, fps, once, &mut events)
        };
    events.record("disconnected", format_args!(r#""ok":{}"#, result.is_ok()))?;
    result
}

pub const USUAL_FPS: u32 = 60;

/// How long Windows takes at most from its end until it shows something again
const TIME_TO_RESTART: Duration = Duration::from_secs(120);

/// The screen for a person: it stays when Windows restarts, and goes with Windows.
pub fn show(desktop_mode: bool, stop_on_eof: bool, fps: u32, title: &str) -> Result<(), String> {
    crate::sound::start();
    loop {
        let fb = MappedFb::open()?;
        // As long as this is open the kernel module stays, and says how Windows has ended.
        let device = fb
            .file
            .try_clone()
            .map_err(|e| format!("{GLASSBONE_DEVICE_PATH}: {e}"))?;
        let mut events = Events::new(None, "desktop");
        events.stop_on_eof = stop_on_eof;
        let windows = (!desktop_mode)
            .then(|| crate::seamless::WmShm::open_live(false))
            .flatten();
        let result = match windows {
            Some(wm) => {
                let result = crate::seamless::run_seamless(&fb, wm, fps, false, &mut events);
                // With another size of the screen it begins anew.
                if result.is_err() && MappedFb::open().is_ok_and(|now| !now.is_as_large_as(&fb)) {
                    continue;
                }
                result
            }
            None => run_desktop(fb, title, fps, false, &mut events),
        };
        let state = state_at_end(&device);
        drop(device);
        match (result, state) {
            (Ok(()), _) | (Err(_), Ok(Some(Windows::Ended))) => return Ok(()),
            (Err(_), Ok(Some(Windows::Restarts))) => wait_for_windows()?,
            (Err(e), _) => return Err(e),
        }
    }
}

/// What Windows does after the window could show nothing any more. While it ends, the kernel still has things to write.
fn state_at_end(device: &File) -> Result<Option<Windows>, String> {
    const TIME_TO_WRITE: Duration = Duration::from_secs(20);
    let until = Instant::now() + TIME_TO_WRITE;
    loop {
        let state = module::windows()?;
        let is_ending = MappedFb::query(device).is_ok_and(|info| info.active == 0);
        if state != Some(Windows::Running) || !is_ending || Instant::now() >= until {
            return Ok(state);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn wait_for_windows() -> Result<(), String> {
    const STEP: Duration = Duration::from_millis(200);
    let until = Instant::now() + TIME_TO_RESTART;
    while module::windows() != Ok(Some(Windows::Running)) {
        if Instant::now() >= until {
            return Err("Windows does not start again".into());
        }
        std::thread::sleep(STEP);
    }
    Ok(())
}

/// The buffers of a window of this size
fn new_slots(wl: &mut WlClient, (width, height): (u32, u32)) -> Result<[ShmSlot; 2], String> {
    let len = width as usize * 4 * height as usize;
    let mut slots = [ShmSlot::new(len)?, ShmSlot::new(len)?];
    for slot in &mut slots {
        wl.create_shm_buffer(slot, width, height, WL_SHM_FORMAT_XRGB8888)?;
    }
    Ok(slots)
}

fn view_of(fb: &MappedFb) -> View {
    View {
        width: fb.info.width,
        height: fb.info.height,
        visible_pixels: u64::from(fb.info.width) * u64::from(fb.info.height),
        ..Default::default()
    }
}

fn run_desktop(
    mut fb: MappedFb,
    title: &str,
    fps: u32,
    once: bool,
    events: &mut Events<'_>,
) -> Result<(), String> {
    /// While somebody drags the edge of the window, Windows does not switch for every step.
    const SETTLED: Duration = Duration::from_millis(250);
    let mut wl = WlClient::connect()?;
    // In units of the compositor. A window that is opened again has the size it had.
    let scale_before = Scale::of_dpi(fb.info.dpi);
    let mut window = (
        scale_before.to_units(fb.info.width),
        scale_before.to_units(fb.info.height),
    );
    wl.init_window(title, (fb.info.width, fb.info.height))?;
    if let Some(most) = wl.bounds {
        window = (window.0.min(most.0), window.1.min(most.1));
    }
    let mut dots = wl.set_size(window)?;
    let mut slots = new_slots(&mut wl, dots)?;
    let mut resized =
        (dots != (fb.info.width, fb.info.height) || wl.scale != scale_before).then(Instant::now);
    let mut pointer = Pointer::default();
    let mut shown = None; // the number of the picture in the window

    let frame_ms = (1000 / fps).max(1) as c_int;
    let mut frames = Frames::default();
    let mut view = view_of(&fb);
    fb.check_live()?;
    events.record("connected", format_args!(r#""publisher_pid":0"#))?;
    if events.enabled() {
        view.nonzero_pixels = fb.count_nonzero_pixels() as u64;
    }
    frames.observe(events, view)?;
    while !wl.closed {
        // Windows has switched to another size.
        let now = MappedFb::query(&fb.file)?;
        if now.active == 0 {
            return Err("Windows has ended".into());
        }
        if (now.width, now.height) != (fb.info.width, fb.info.height) {
            fb = MappedFb::open()?;
            (wl.fb_width, wl.fb_height) = (fb.info.width, fb.info.height);
            view = view_of(&fb);
            shown = None;
        }
        let size = wl.wanted.take().unwrap_or(window);
        let rescaled = wl.wanted_scale.for_window(size) != wl.scale;
        if size != window || rescaled {
            for slot in &slots {
                wl.destroy_shm_buffer(slot)?;
            }
            window = size;
            dots = wl.set_size(window)?;
            slots = new_slots(&mut wl, dots)?;
            shown = None;
            resized = Some(Instant::now());
        }
        if resized.is_some_and(|at| at.elapsed() >= SETTLED) {
            resized = None;
            fb.ask_for_size(dots, wl.scale.dpi())?;
        }
        wl.origin = (
            placed(dots.0, fb.info.width).0 as i32,
            placed(dots.1, fb.info.height).0 as i32,
        );
        let entered = wl.entered.take();
        if let Some(serial) = entered {
            wl.enter_serial = serial;
        }
        if (pointer.look(&fb.file)? || entered.is_some() || rescaled) && pointer.is_known() {
            wl.show_pointer(pointer.shown())?;
        }
        if events.check(&fb, 0, once)? {
            break;
        }
        if !wl.frame_pending && frames.complete(events)? && once {
            if !events.enabled() {
                println!(
                    "presented {}x{} XRGB8888 frame on Wayland (frames=1)",
                    fb.info.width, fb.info.height
                );
            }
            break;
        }
        for ev in wl.input_events.drain(..) {
            fb.inject_input(ev, &frames, events)?;
        }
        for released in wl.released_bufs.drain(..) {
            for slot in &mut slots {
                if slot.buffer_id == released {
                    slot.busy = false;
                }
            }
        }
        // Who reads the events counts frames, also of a picture that stays the same.
        if !wl.frame_pending
            && (shown != Some(now.picture) || events.enabled())
            && let Some(slot) = slots.iter_mut().find(|s| !s.busy)
        {
            shown = Some(now.picture);
            let buf_id = slot.buffer_id;
            slot.busy = true;
            let pixels = slot.as_mut_slice();
            if dots == (fb.info.width, fb.info.height) {
                copy_bgrx_opaque(pixels, fb.bytes());
            } else {
                copy_placed(pixels, dots, fb.bytes(), &fb.info);
            }
            if events.enabled() {
                view.nonzero_pixels = fb.count_nonzero_pixels() as u64;
            }
            frames.observe(events, view)?;
            wl.present(buf_id, dots.0, dots.1)?;
            frames.submit(events, pixels, dots.0 as usize * 4);
        }
        wl.poll_and_dispatch(frame_ms)?;
    }
    if once && wl.closed {
        return Err("Wayland window closed before its first frame callback".into());
    }
    for slot in &slots {
        wl.destroy_shm_buffer(slot)?;
    }
    wl.roundtrip()
}

#[cfg(test)]
mod placing_tests {
    use super::*;

    #[test]
    fn a_window_has_the_dots_of_the_screen() {
        let one_and_a_half = Scale(180);
        assert_eq!(one_and_a_half.size((1280, 720)), (1920, 1080));
        assert_eq!(one_and_a_half.dpi(), 144);
        assert_eq!(Scale::of_dpi(144), one_and_a_half);
        assert_eq!(Scale::of_dpi(0), Scale::ONE);
        assert_eq!(one_and_a_half.place(100 * 256 + 128), 150);
        assert_eq!(one_and_a_half.place((-2i32 * 256) as u32), -3);
        assert_eq!(one_and_a_half.to_units(GB_SCREEN_MIN_WIDTH), 534);
        assert_eq!(Scale(150).size((1001, 3)), (1251, 4), "rounded");
    }

    #[test]
    fn a_window_has_no_more_dots_than_windows_can_draw() {
        let double = Scale(240);
        assert_eq!(double.for_window((1920, 1080)), double);
        let less = double.for_window((2560, 1440));
        assert_eq!(less.size((2560, 1440)), (3840, 2160));
        assert_eq!(double.for_window((5120, 2880)), Scale::ONE);
    }

    #[test]
    fn a_screen_lies_in_the_middle_of_its_window() {
        assert_eq!(placed(1000, 800), (100, 800));
        assert_eq!(placed(800, 800), (0, 800));
        assert_eq!(placed(600, 800), (0, 600));
        let info = GbFbInfo {
            width: 1,
            height: 1,
            stride: 4,
            ..Default::default()
        };
        let mut window = [0u8; 3 * 3 * 4];
        copy_placed(&mut window, (3, 3), &[1, 2, 3, 0], &info);
        let pixels = window.as_chunks::<4>().0;
        assert_eq!(pixels[4], [1, 2, 3, 255]);
        assert!(
            pixels
                .iter()
                .enumerate()
                .all(|(i, p)| i == 4 || *p == BLACK)
        );
    }
}

#[cfg(test)]
mod presenter_tests {
    use super::*;

    #[test]
    fn geometry_and_visible_pixel_count_account_for_pitch_and_format() {
        let info = GbFbInfo {
            width: 1,
            height: 2,
            format: 4,
            stride: 8,
            size: 16,
            ..Default::default()
        };
        assert_eq!(framebuffer_len(&info), Ok(16));
        for invalid in [
            GbFbInfo { size: 15, ..info },
            GbFbInfo { stride: 3, ..info },
            GbFbInfo {
                width: u32::MAX,
                ..info
            },
            GbFbInfo { format: 1, ..info },
            GbFbInfo {
                size: u64::MAX,
                ..info
            },
        ] {
            assert!(framebuffer_len(&invalid).is_err());
        }
        let mut pixels = [0u8; 16];
        pixels[3] = 255;
        pixels[4] = 255;
        pixels[14] = 255;
        assert_eq!(count_nonzero(&pixels, &info), 0);
        pixels[9] = 1;
        assert_eq!(count_nonzero(&pixels, &info), 1);
    }

    #[test]
    fn strict_modes_reject_conflicts_before_opening_devices() {
        for pair in [
            ["--desktop", "--require-windows"],
            ["--info", "--events"],
            ["--once", "--stop-on-eof"],
        ] {
            let msg = cmd_display(&pair.map(String::from)).unwrap_err();
            assert!(msg.contains("conflicts") || msg.contains("require a live display"));
        }
    }

    #[test]
    fn wayland_disconnect_is_not_an_idle_poll_or_successful_frame() {
        let (reader, writer) = UnixStream::pair().unwrap();
        let mut bytes = Vec::new();
        read_wayland(&reader, &mut bytes, 0).unwrap();
        assert!(bytes.is_empty());
        send_wayland(&writer, &[19, 12 << 16, 42], None).unwrap();
        read_wayland(&reader, &mut bytes, 100).unwrap();
        assert_eq!(bytes.len(), 12);
        drop(writer);
        assert!(read_wayland(&reader, &mut bytes, 100).is_err());
        assert!(remaining_ms(Instant::now() - Duration::from_secs(1)).is_err());
    }
}
