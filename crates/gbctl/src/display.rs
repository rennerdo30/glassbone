//! Zero-dependency Wayland (`wl_shm` + `xdg_shell`) display presenter and
//! framebuffer inspector for Glassbone's kernel GOP framebuffer (`/dev/glassbone`).

use crate::buffers::{self, Buffers};
use crate::clipboard::{self, Clipboard};
use crate::frame::{self, Frame};
use crate::full_screen::{self, FullScreen};
use crate::module::{self, Windows};
use crate::mouse_look::{self, MouseLook};
use crate::pointer::{Pointer, Shape};
use crate::presenter::{Events, Frames, View};
use crate::readback::Reader;
use crate::screens::{self, Screens};
use crate::seat::{self, Keyboard, Mouse};
use crate::wayland::{self, Wire, poll_for_input, push_str, read_str, read_u32, remaining_ms};
use glassbone_uapi::{
    GB_INPUT_KIND_MOUSE, GB_MOUSE_MOVE_ABSOLUTE, GB_MOUSE_VIRTUAL_DESKTOP, GLASSBONE_DEVICE_PATH,
    GLASSBONE_IOC_GET_FB_INFO, GLASSBONE_IOC_GET_SCREEN, GLASSBONE_IOC_INJECT_INPUT,
    GLASSBONE_IOC_SCREEN_SHOWN, GLASSBONE_IOC_SET_SCREEN_SIZE, GbFbInfo, GbInputEvent,
    GbScreenPicture, GbScreenSize,
};
use std::ffi::{c_char, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::time::{Duration, Instant};

const POLLIN: i16 = 0x0001;
const POLLHUP: i16 = 0x0010;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 0x01;
const MFD_CLOEXEC: u32 = 1;

const WL_SHM_FORMAT_XRGB8888: u32 = 1;
const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const BLACK: [u8; 4] = [0, 0, 0, 255];

/* What the kernel takes at least, see `include/glassbone_uapi.h` */
const GB_SCREEN_MIN_WIDTH: u32 = 800;
const GB_SCREEN_MIN_HEIGHT: u32 = 600;
const GB_SCREEN_MAX_WIDTH: u32 = 3840;
const GB_SCREEN_MAX_HEIGHT: u32 = 2400;
const GB_SCREEN_USUAL_DPI: u32 = 96;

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
}

#[inline]
fn map_failed() -> *mut c_void {
    usize::MAX as *mut c_void
}

/// What Windows shows now: in memory of the graphics driver with a file for it, or in the memory for the processor
pub(crate) struct Picture {
    about: GbScreenPicture,
    file: Option<OwnedFd>,
}

pub(crate) struct MappedFb {
    file: File,
    pub(crate) info: GbFbInfo,
    ptr: *const u8,
    len: usize,
    /// Reads what is in memory of the graphics driver
    reader: Option<Reader>,
    /// The pixels of such a picture, as long as `ptr` is not what is shown
    pixels: Vec<u8>,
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
            reader: None,
            pixels: Vec::new(),
        })
    }

    /// Asks for the picture on the screen. After that, `poll` waits for the next one.
    pub(crate) fn picture(&self) -> Result<Picture, String> {
        let mut about = GbScreenPicture::default();
        let rc = unsafe { ioctl(self.file.as_raw_fd(), GLASSBONE_IOC_GET_SCREEN, &mut about) };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_GET_SCREEN failed: {}",
                io::Error::last_os_error()
            ));
        }
        let file = (about.file >= 0).then(|| unsafe { OwnedFd::from_raw_fd(about.file) });
        Ok(Picture { about, file })
    }

    /// Windows may draw in the memory that was shown before this flip.
    fn tell_shown(&self, mut flip: u64) -> Result<(), String> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), GLASSBONE_IOC_SCREEN_SHOWN, &mut flip) };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_SCREEN_SHOWN failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Makes `bytes` the pixels of this picture.
    pub(crate) fn read(&mut self, picture: Picture) -> Result<(), String> {
        let Picture { about, file } = picture;
        let Some(file) = file else {
            self.pixels.clear();
            return Ok(());
        };
        let reader = match &mut self.reader {
            Some(reader) => reader,
            none => none.insert(Reader::for_picture(&about, &file)?),
        };
        let from = reader.read(&about, file)?;
        let line = self.info.stride as usize;
        let from_line = about.width as usize * 4;
        self.pixels.resize(self.len, 0);
        // While Windows changes the size of its screen, the two can differ for a moment.
        for (to, from) in self
            .pixels
            .chunks_exact_mut(line)
            .zip(from.chunks_exact(from_line))
        {
            let both = line.min(from_line);
            to[..both].copy_from_slice(&from[..both]);
        }
        Ok(())
    }

    /// Reads the picture that is on the screen now.
    pub(crate) fn read_now(&mut self) -> Result<(), String> {
        let picture = self.picture()?;
        self.read(picture)
    }

    /// The same for a program that shows one picture after the other, so that Windows goes on.
    pub(crate) fn read_next(&mut self) -> Result<(), String> {
        let picture = self.picture()?;
        let flip = picture.about.flip;
        self.read(picture)?;
        self.tell_shown(flip)
    }

    /// Whether both show a screen of the same size
    pub(crate) fn is_as_large_as(&self, other: &Self) -> bool {
        (self.info.width, self.info.height) == (other.info.width, other.info.height)
    }

    /// Tells Windows how large the window is, in dots, how close they are, and how many pictures the screen shows in 1000 seconds.
    /// It switches its screen a moment later.
    fn ask_for_size(
        &self,
        (width, height): (u32, u32),
        dpi: u32,
        refresh: u32,
    ) -> Result<(), String> {
        let mut size = GbScreenSize {
            width,
            height,
            dpi,
            refresh,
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

    /// What the kernel says about the screen now
    pub(crate) fn now(&self) -> Result<GbFbInfo, String> {
        Self::query(&self.file)
    }

    /// Something that the keyboard or the mouse does. `delivered` says afterwards whether Windows was waiting for it.
    pub(crate) fn inject(&self, mut ev: GbInputEvent) -> Result<GbInputEvent, String> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), GLASSBONE_IOC_INJECT_INPUT, &mut ev) };
        if rc < 0 {
            return Err(format!(
                "GLASSBONE_IOC_INJECT_INPUT failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(ev)
    }

    pub(crate) fn inject_input(
        &self,
        ev: GbInputEvent,
        frames: &Frames,
        events: &mut Events<'_>,
    ) -> Result<(), String> {
        frames.input(events, self.inject(ev)?)
    }

    /// The pixels on the screen. What is in memory of the graphics driver has to be `read` first.
    pub(crate) fn bytes(&self) -> &[u8] {
        if !self.pixels.is_empty() {
            return &self.pixels;
        }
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

    /// The compositor keeps what it still shows.
    pub(crate) fn destroy(&self, wire: &Wire) -> Result<(), String> {
        // wl_buffer::destroy, wl_shm_pool::destroy
        wire.send(self.buffer_id, 0, &[], None)?;
        wire.send(self.pool_id, 1, &[], None)
    }
}

/// Makes the memory a buffer of the compositor.
pub(crate) fn shm_buffer(
    wire: &mut Wire,
    shm: u32,
    slot: &mut ShmSlot,
    width: u32,
    height: u32,
    format: u32,
) -> Result<(), String> {
    slot.pool_id = wire.new_id();
    // wl_shm::create_pool(id, file, size)
    wire.send(shm, 0, &[slot.pool_id, slot.len as u32], Some(slot.fd))?;
    slot.buffer_id = wire.new_id();
    // wl_shm_pool::create_buffer(id, offset, width, height, stride, format)
    let buffer = [slot.buffer_id, 0, width, height, width * 4, format];
    wire.send(slot.pool_id, 0, &buffer, None)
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

pub(crate) fn stdin_closed() -> Result<bool, String> {
    use std::io::Read;
    let ready = poll_for_input(0, 0).map_err(|e| format!("poll display control pipe: {e}"))?;
    if ready == 0 {
        return Ok(false);
    }
    if ready & (POLLIN | POLLHUP) == 0 {
        return Err("invalid display control pipe".into());
    }
    match io::stdin().read(&mut [0]) {
        Ok(0) => Ok(true),
        Ok(_) => Err("--stop-on-eof requires a dedicated empty stdin pipe".into()),
        Err(e) => Err(format!("read display control pipe: {e}")),
    }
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

    /// The other way round
    fn fixed(self, dots: i32) -> u32 {
        (i64::from(dots) * i64::from(Self::ONE.0 * 256) / i64::from(self.0)) as u32
    }

    fn of_dpi(dpi: u32) -> Self {
        Self((dpi * Self::ONE.0 / GB_SCREEN_USUAL_DPI).max(Self::ONE.0))
    }

    fn dpi(self) -> u32 {
        GB_SCREEN_USUAL_DPI * self.0 / Self::ONE.0
    }
}

struct WlClient {
    wire: Wire,
    compositor_id: u32,
    compositor_ver: u32,
    shm_id: u32,
    xdg_wm_base_id: u32,
    deco_mgr_id: u32,
    frame: Frame,
    full_screen: FullScreen,
    screens: Screens,
    seat_id: u32,
    seat_ver: u32,
    data_mgr_id: u32,
    clipboard: Clipboard,
    buffers: Buffers,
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
    keyboard: Keyboard,
    mouse: Mouse,
    look: MouseLook,
    released_bufs: Vec<u32>,
    input_events: Vec<GbInputEvent>,
}

impl WlClient {
    fn connect() -> Result<Self, String> {
        Ok(Self {
            wire: Wire::connect()?,
            compositor_id: 0,
            compositor_ver: 0,
            shm_id: 0,
            xdg_wm_base_id: 0,
            deco_mgr_id: 0,
            frame: Frame::default(),
            full_screen: FullScreen::default(),
            screens: Screens::default(),
            seat_id: 0,
            seat_ver: 0,
            data_mgr_id: 0,
            clipboard: Clipboard::default(),
            buffers: Buffers::default(),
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
            keyboard: Keyboard::default(),
            mouse: Mouse::default(),
            look: MouseLook::default(),
            released_bufs: Vec::new(),
            input_events: Vec::new(),
        })
    }

    fn poll_and_dispatch(&mut self, timeout_ms: c_int) -> Result<(), String> {
        self.wire.receive(timeout_ms)?;
        while let Some(event) = self.wire.next_event()? {
            self.handle_event(event.sender, event.opcode, &event.payload)?;
        }
        Ok(())
    }

    fn handle_event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> Result<(), String> {
        if sender == wayland::DISPLAY {
            if opcode == 0 {
                // wl_display::error(object_id, code, message)
                let obj = read_u32(payload, 0).unwrap_or(0);
                let code = read_u32(payload, 4).unwrap_or(0);
                let msg = read_str(payload, 8).map(|(s, _)| s).unwrap_or_default();
                return Err(format!(
                    "wayland protocol error obj={obj} code={code}: {msg}"
                ));
            }
            return Ok(());
        }

        if sender == self.registry_id && opcode == 0 {
            // wl_registry::global(name, interface, version)
            if let Some(name) = read_u32(payload, 0)
                && let Some((iface, next_off)) = read_str(payload, 4)
                && let Some(ver) = read_u32(payload, next_off)
            {
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id == 0 => {
                        let bind_ver = ver.min(4);
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, bind_ver, id)?;
                        self.compositor_id = id;
                        self.compositor_ver = bind_ver;
                    }
                    "wl_shm" if self.shm_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.shm_id = id;
                    }
                    "xdg_wm_base" if self.xdg_wm_base_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, ver.min(4), id)?;
                        self.xdg_wm_base_id = id;
                    }
                    "zxdg_decoration_manager_v1" if self.deco_mgr_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.deco_mgr_id = id;
                    }
                    frame::PARTS if self.frame.subcompositor == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.frame.subcompositor = id;
                    }
                    frame::SHAPES if self.frame.shapes == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.frame.shapes = id;
                    }
                    full_screen::KEYS if self.full_screen.manager == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.full_screen.manager = id;
                    }
                    screens::INTERFACE => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.screens.add(name, id);
                    }
                    "wp_viewporter" if self.viewporter_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.viewporter_id = id;
                    }
                    "wp_fractional_scale_manager_v1" if self.scale_mgr_id == 0 => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.scale_mgr_id = id;
                    }
                    "wl_seat" if self.seat_id == 0 => {
                        let bind_ver = ver.min(seat::VERSION);
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, bind_ver, id)?;
                        self.seat_id = id;
                        self.seat_ver = bind_ver;
                    }
                    buffers::INTERFACE if !self.buffers.is_known() && ver >= buffers::VERSION => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, buffers::VERSION, id)?;
                        self.buffers.attach(id);
                    }
                    mouse_look::LOCKS | mouse_look::MOVES if !self.look.has(&iface) => {
                        let id = self.wire.new_id();
                        self.bind_global(name, &iface, 1, id)?;
                        self.look.attach(&iface, id);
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

        if sender == self.registry_id {
            // wl_registry::global_remove(name)
            self.screens.remove(read_u32(payload, 0).unwrap_or(0));
            return Ok(());
        }

        if self
            .clipboard
            .event(&mut self.wire, sender, opcode, payload)?
        {
            return Ok(());
        }

        if self.screens.event(sender, opcode, payload) {
            return Ok(());
        }

        if sender == self.surface_id && self.surface_id != 0 {
            self.screens.window(opcode, payload);
            return Ok(());
        }

        if self.buffers.event(sender, opcode, payload) {
            return Ok(());
        }

        if self.look.event(sender, opcode, payload) {
            self.push_steps();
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
            if let Some(scale) = read_u32(payload, 0) {
                self.wanted_scale = Scale(scale);
            }
            return Ok(());
        }

        if sender == self.xdg_wm_base_id && opcode == 0 {
            // xdg_wm_base::ping(serial) -> pong(serial)
            if let Some(serial) = read_u32(payload, 0) {
                self.wire.send(self.xdg_wm_base_id, 3, &[serial], None)?;
            }
            return Ok(());
        }

        if sender == self.xdg_surface_id && opcode == 0 {
            // xdg_surface::configure(serial)
            if let Some(serial) = read_u32(payload, 0) {
                self.wire.send(self.xdg_surface_id, 4, &[serial], None)?;
                self.configured = true;
            }
            return Ok(());
        }

        if sender == self.xdg_toplevel_id && opcode == 0 {
            // xdg_toplevel::configure(width, height, states); 0 leaves the size to us
            self.frame.configure(payload);
            let is_full = self.frame.is_fullscreen();
            self.full_screen
                .follow(&mut self.wire, is_full, self.surface_id, self.seat_id)?;
            if let (Some(width), Some(height)) = (read_u32(payload, 0), read_u32(payload, 4))
                && width > 0
                && height > 0
            {
                self.wanted = Some((width, height.saturating_sub(self.frame.height()).max(1)));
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
            self.bounds = read_u32(payload, 0)
                .zip(read_u32(payload, 4))
                .filter(|&(width, height)| width > 0 && height > 0);
            return Ok(());
        }

        if sender == self.seat_id && self.seat_id != 0 && opcode == 0 {
            // wl_seat::capabilities(caps)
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
            if self
                .frame
                .pointer(&mut self.wire, self.pointer_id, opcode, payload)?
            {
                self.closed |= self.frame.wants_to_close;
                if opcode == 0 {
                    self.enter_serial = 0;
                    self.entered = read_u32(payload, 0).filter(|_| self.frame.lacks_pointer());
                }
                return Ok(());
            }
            match opcode {
                0 if payload.len() >= 16 => {
                    // wl_pointer::enter(serial, surface, x_fixed, y_fixed)
                    self.entered = read_u32(payload, 0);
                    self.pointer_x = self.scale.place(read_u32(payload, 8).unwrap_or(0));
                    self.pointer_y = self.scale.place(read_u32(payload, 12).unwrap_or(0));
                    if !self.look.is_on() {
                        self.push_mouse_move();
                    }
                }
                2 if payload.len() >= 12 => {
                    // wl_pointer::motion(time, x_fixed, y_fixed)
                    let before = (self.pointer_x, self.pointer_y);
                    self.pointer_x = self.scale.place(read_u32(payload, 4).unwrap_or(0));
                    self.pointer_y = self.scale.place(read_u32(payload, 8).unwrap_or(0));
                    self.look
                        .pointer_moved((self.pointer_x - before.0, self.pointer_y - before.1));
                    if self.look.is_on() {
                        self.push_steps();
                    } else {
                        self.push_mouse_move();
                    }
                }
                1 => {
                    // wl_pointer::leave(serial, surface)
                    let up = self.mouse.leave();
                    self.push_buttons(up);
                }
                3 if payload.len() >= 16 => {
                    // wl_pointer::button(serial, time, button, state)
                    let button = read_u32(payload, 8).unwrap_or(0);
                    let is_down = read_u32(payload, 12) == Some(1);
                    self.clipboard.clicked(read_u32(payload, 0).unwrap_or(0));
                    let change = self.mouse.button(button, is_down);
                    self.push_buttons(change);
                }
                4 | 8 | 9 => {
                    self.mouse.turn(opcode, payload);
                    if self.seat_ver < 5 {
                        self.push_wheel(); // nobody says when it is complete
                    }
                }
                5 => {
                    // wl_pointer::frame
                    self.look.complete();
                    self.push_wheel();
                }
                _ => {}
            }
            return Ok(());
        }

        if sender == self.keyboard_id && self.keyboard_id != 0 {
            if opcode == 0 {
                drop(self.wire.take_file()); // the keymap
            }
            if let Some(serial) = seat::serial(opcode, payload) {
                self.clipboard.focus(serial);
            }
            self.input_events
                .extend(self.keyboard.event(opcode, payload));
            if self.keyboard.asks_for_full_screen() {
                let is_full = self.frame.is_fullscreen();
                full_screen::toggle(&self.wire, self.xdg_toplevel_id, is_full)?;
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

    /// `screen`: how many dots Windows' screen has
    fn init_window(&mut self, title: &str, screen: (u32, u32)) -> Result<(), String> {
        (self.fb_width, self.fb_height) = screen;
        self.registry_id = self.wire.new_id();
        self.wire
            .send(wayland::DISPLAY, 1, &[self.registry_id], None)?;
        self.roundtrip()?;

        if self.compositor_id == 0 || self.shm_id == 0 || self.xdg_wm_base_id == 0 {
            return Err(
                "Wayland compositor missing required wl_compositor/wl_shm/xdg_wm_base".to_string(),
            );
        }

        self.clipboard
            .attach(&mut self.wire, self.data_mgr_id, self.seat_id)?;
        self.surface_id = self.wire.new_id();
        self.wire
            .send(self.compositor_id, 0, &[self.surface_id], None)?;
        if self.viewporter_id != 0 && self.scale_mgr_id != 0 {
            self.viewport_id = self.new_viewport(self.surface_id)?;
            self.scale_id = self.wire.new_id();
            // wp_fractional_scale_manager_v1::get_fractional_scale(id, surface)
            self.wire.send(
                self.scale_mgr_id,
                1,
                &[self.scale_id, self.surface_id],
                None,
            )?;
        }

        self.xdg_surface_id = self.wire.new_id();
        self.wire.send(
            self.xdg_wm_base_id,
            2,
            &[self.xdg_surface_id, self.surface_id],
            None,
        )?;

        self.xdg_toplevel_id = self.wire.new_id();
        self.wire
            .send(self.xdg_surface_id, 1, &[self.xdg_toplevel_id], None)?;

        let mut tp = Vec::new();
        push_str(&mut tp, title);
        self.wire.send(self.xdg_toplevel_id, 2, &tp, None)?;

        let mut ap = Vec::new();
        push_str(&mut ap, "dev.renner.glassbone.display");
        self.wire.send(self.xdg_toplevel_id, 3, &ap, None)?;

        if self.deco_mgr_id != 0 {
            let deco_id = self.wire.new_id();
            self.wire
                .send(self.deco_mgr_id, 1, &[deco_id, self.xdg_toplevel_id], None)?;
            // zxdg_toplevel_decoration_v1::set_mode(2 = server-side)
            self.wire.send(deco_id, 1, &[2], None)?;
        } else {
            let globals = frame::Globals {
                compositor: self.compositor_id,
                viewporter: self.viewporter_id,
                shm: self.shm_id,
                seat: self.seat_id,
                toplevel: self.xdg_toplevel_id,
                ..Default::default()
            };
            self.frame.begin(&mut self.wire, globals, self.surface_id)?;
        }
        self.tell_smallest()?;

        // Initial empty commit to receive xdg_surface::configure
        self.wire.send(self.surface_id, 6, &[], None)?;
        let deadline = Instant::now() + wayland::PATIENCE;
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
        let id = self.wire.new_id();
        self.wire
            .send(self.viewporter_id, 1, &[id, surface], None)?;
        Ok(id)
    }

    fn tell_smallest(&self) -> Result<(), String> {
        let mut smallest =
            [GB_SCREEN_MIN_WIDTH, GB_SCREEN_MIN_HEIGHT].map(|n| self.scale.to_units(n));
        smallest[1] += self.frame.height();
        // xdg_toplevel::set_min_size(width, height)
        self.wire.send(self.xdg_toplevel_id, 8, &smallest, None)
    }

    /// The window has this size in units of the compositor. How many dots it has then
    fn set_size(&mut self, window: (u32, u32)) -> Result<(u32, u32), String> {
        let before = self.scale;
        self.scale = self.wanted_scale.for_window(window);
        if self.viewport_id != 0 {
            // wp_viewport::set_destination(width, height)
            self.wire
                .send(self.viewport_id, 2, &[window.0, window.1], None)?;
        }
        if self.scale != before {
            self.tell_smallest()?;
        }
        self.frame
            .arrange(&self.wire, self.xdg_surface_id, window, |size| {
                self.scale.size(size)
            })?;
        Ok(self.scale.size(window))
    }

    fn create_shm_buffer(
        &mut self,
        slot: &mut ShmSlot,
        width: u32,
        height: u32,
        format: u32,
    ) -> Result<(), String> {
        shm_buffer(&mut self.wire, self.shm_id, slot, width, height, format)
    }

    /// Gives the window this pointer. `None`: there is none to see
    fn show_pointer(&mut self, shape: Option<&Shape>) -> Result<(), String> {
        if self.pointer_id == 0 || self.enter_serial == 0 {
            return Ok(());
        }
        let Some(shape) = shape else {
            // wl_pointer::set_cursor(serial, no surface, 0, 0)
            return self
                .wire
                .send(self.pointer_id, 0, &[self.enter_serial, 0, 0, 0], None);
        };
        if self.pointer_surface_id == 0 {
            self.pointer_surface_id = self.wire.new_id();
            self.wire
                .send(self.compositor_id, 0, &[self.pointer_surface_id], None)?;
            if self.viewport_id != 0 {
                self.pointer_viewport_id = self.new_viewport(self.pointer_surface_id)?;
            }
        }
        let mut slot = ShmSlot::new(shape.pixels.len())?;
        slot.as_mut_slice().copy_from_slice(&shape.pixels);
        self.create_shm_buffer(&mut slot, shape.width, shape.height, WL_SHM_FORMAT_ARGB8888)?;
        let surface = self.pointer_surface_id;
        // wl_surface::attach, damage, commit
        self.wire.send(surface, 1, &[slot.buffer_id, 0, 0], None)?;
        self.wire
            .send(surface, 2, &[0, 0, shape.width, shape.height], None)?;
        let (mut x, mut y) = shape.hot;
        if self.pointer_viewport_id != 0 {
            let size = [shape.width, shape.height].map(|n| self.scale.to_units(n));
            self.wire.send(self.pointer_viewport_id, 2, &size, None)?;
            (x, y) = (
                x * Scale::ONE.0 / self.scale.0,
                y * Scale::ONE.0 / self.scale.0,
            );
        }
        self.wire.send(surface, 6, &[], None)?;
        self.wire.send(
            self.pointer_id,
            0,
            &[self.enter_serial, surface, x, y],
            None,
        )?;
        self.pointer_slots.swap(0, 1);
        if let Some(old) = self.pointer_slots[1].replace(slot) {
            old.destroy(&self.wire)?;
        }
        Ok(())
    }

    fn present(&mut self, buf_id: u32, width: u32, height: u32) -> Result<(), String> {
        // wl_surface::attach(buffer, 0, 0)
        self.wire.send(self.surface_id, 1, &[buf_id, 0, 0], None)?;
        if self.compositor_ver >= 4 {
            // wl_surface::damage_buffer(0, 0, w, h)
            self.wire
                .send(self.surface_id, 9, &[0, 0, width, height], None)?;
        } else {
            // wl_surface::damage(0, 0, w, h)
            self.wire
                .send(self.surface_id, 2, &[0, 0, width, height], None)?;
        }
        let cb = self.wire.new_id();
        self.frame_cb_id = cb;
        self.frame_pending = true;
        self.wire.send(self.surface_id, 3, &[cb], None)?;
        // wl_surface::commit
        self.wire.send(self.surface_id, 6, &[], None)?;
        Ok(())
    }

    /// The buffer of the compositor for a picture in memory of the graphics driver. `None`: it does not take it.
    fn buffer_for(&mut self, picture: &Picture) -> Result<Option<u32>, String> {
        let Some(file) = &picture.file else {
            return Ok(None);
        };
        if !self.buffers.takes(&picture.about) {
            return Ok(None);
        }
        if let Some(known) = self.buffers.find(&picture.about) {
            return Ok(Some(known));
        }
        self.buffers.ask(&mut self.wire, &picture.about, file)?;
        let deadline = Instant::now() + wayland::PATIENCE;
        while !self.buffers.is_answered() {
            self.poll_and_dispatch(remaining_ms(deadline)?)?;
        }
        self.buffers.answer(&self.wire, &picture.about)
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
        let at = self.pointer_abs();
        self.input_events.push(mouse_event(0, at));
    }

    /// What the mouse does where it is
    fn at_pointer(&self, button_flags: u16) -> GbInputEvent {
        if self.look.is_on() {
            return mouse_steps(button_flags, (0, 0));
        }
        mouse_event(button_flags, self.pointer_abs())
    }

    fn push_steps(&mut self) {
        let Some((dx, dy)) = self.look.take_steps() else {
            return;
        };
        match self.input_events.last_mut() {
            // A mouse says it up to 8000 times a second, and it is the sum that counts.
            Some(last) if *last == mouse_steps(0, (last.dx, last.dy)) => {
                last.dx += dx;
                last.dy += dy;
            }
            _ => self.input_events.push(mouse_steps(0, (dx, dy))),
        }
    }

    fn push_wheel(&mut self) {
        let here = self.at_pointer(0);
        self.input_events
            .extend(
                self.mouse
                    .turned()
                    .map(|(button_flags, button_data)| GbInputEvent {
                        button_flags,
                        button_data,
                        ..here
                    }),
            );
    }

    fn push_buttons(&mut self, buttons: u16) {
        if buttons != 0 {
            self.input_events.push(self.at_pointer(buttons));
        }
    }

    /// Windows shows no pointer, or shows it at this place of its screen.
    fn follow_pointer(&mut self, is_hidden: bool, place: (i32, i32)) -> Result<(), String> {
        self.look.listen(&mut self.wire, self.pointer_id)?;
        if !is_hidden && !self.look.is_on() {
            return Ok(());
        }
        if is_hidden {
            return self
                .look
                .begin(&mut self.wire, self.surface_id, self.pointer_id);
        }
        if self.look.is_held() {
            self.pointer_x = place.0 + self.origin.0;
            self.pointer_y = place.1 + self.origin.1;
        } else if self.look.has_moved() {
            self.push_mouse_move();
        }
        let at = [self.pointer_x, self.pointer_y].map(|dots| self.scale.fixed(dots));
        self.look.end(&self.wire, self.surface_id, at)
    }
}

/// Something that the mouse does after so many steps of it
fn mouse_steps(button_flags: u16, (dx, dy): (i32, i32)) -> GbInputEvent {
    GbInputEvent {
        kind: GB_INPUT_KIND_MOUSE,
        button_flags,
        dx,
        dy,
        ..Default::default()
    }
}

/// Something that the mouse does at a place, in 65536ths of the screen
pub(crate) fn mouse_event(button_flags: u16, (dx, dy): (i32, i32)) -> GbInputEvent {
    GbInputEvent {
        kind: GB_INPUT_KIND_MOUSE,
        flags: GB_MOUSE_MOVE_ABSOLUTE | GB_MOUSE_VIRTUAL_DESKTOP,
        button_flags,
        dx,
        dy,
        ..Default::default()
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
    let mut fb = match MappedFb::open() {
        Ok(fb) => fb,
        Err(err) => {
            events.record("disconnected", format_args!(r#""ok":false"#))?;
            return Err(err);
        }
    };
    if info_only || dump_ppm.is_some() {
        fb.read_now()?;
    }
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
            crate::seamless::run_seamless(&mut fb, wm, fps, once, &mut events)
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
        let mut fb = MappedFb::open()?;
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
                let result = crate::seamless::run_seamless(&mut fb, wm, fps, false, &mut events);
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
    /// A compositor that says nothing about a picture for so long does not show the window.
    const HIDDEN: Duration = Duration::from_millis(100);
    let mut wl = WlClient::connect()?;
    // In units of the compositor. A window that is opened again has the size it had.
    let scale_before = Scale::of_dpi(fb.info.dpi);
    let mut window = (
        scale_before.to_units(fb.info.width),
        scale_before.to_units(fb.info.height),
    );
    wl.init_window(title, (fb.info.width, fb.info.height))?;
    if let Some(most) = wl.bounds {
        let high = most.1.saturating_sub(wl.frame.height()).max(1);
        window = (window.0.min(most.0), window.1.min(high));
    }
    let mut dots = wl.set_size(window)?;
    let mut slots = new_slots(&mut wl, dots)?;
    let mut resized =
        (dots != (fb.info.width, fb.info.height) || wl.scale != scale_before).then(Instant::now);
    let mut refresh = 0;
    let mut pointer = Pointer::default();
    let mut shown = None; // the number of the picture in the window
    let mut shown_at = Instant::now();
    let mut untold = None; // a flip in the window that Windows does not know of yet, and its buffer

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
        let now = fb.now()?;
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
                slot.destroy(&wl.wire)?;
            }
            window = size;
            dots = wl.set_size(window)?;
            slots = new_slots(&mut wl, dots)?;
            shown = None;
            resized = Some(Instant::now());
        }
        if ![0, refresh].contains(&wl.screens.refresh()) {
            refresh = wl.screens.refresh();
            resized = Some(Instant::now());
        }
        if resized.is_some_and(|at| at.elapsed() >= SETTLED) {
            resized = None;
            fb.ask_for_size(dots, wl.scale.dpi(), refresh)?;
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
            let on_frame = wl.frame.lacks_pointer();
            wl.show_pointer(if on_frame {
                pointer.last()
            } else {
                pointer.shown()
            })?;
        }
        wl.frame.draw(&mut wl.wire)?;
        let is_hidden = pointer.is_known() && pointer.shown().is_none();
        wl.follow_pointer(is_hidden, pointer.place)?;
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
        wl.input_events.extend(wl.keyboard.compare_locks(now.locks));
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
        let picture = fb.picture()?;
        let (number, flip) = (picture.about.picture, picture.about.flip);
        // Who reads the events counts frames, also of a picture that stays the same.
        let is_new = shown != Some(number) || events.enabled();
        let fits = dots == (picture.about.width, picture.about.height) && !events.enabled();
        let buffer = if fits && is_new && !wl.frame_pending {
            wl.buffer_for(&picture)?
        } else {
            None
        };
        if let Some(buffer) = buffer {
            (shown, shown_at) = (Some(number), Instant::now());
            untold = Some((flip, buffer));
            wl.buffers.is_shown(buffer);
            wl.present(buffer, dots.0, dots.1)?;
        } else if wl.frame_pending && is_new && shown_at.elapsed() >= HIDDEN {
            fb.tell_shown(flip)?;
        } else if !wl.frame_pending
            && is_new
            && let Some(slot) = slots.iter_mut().find(|s| !s.busy)
        {
            (shown, shown_at) = (Some(number), Instant::now());
            fb.read(picture)?;
            fb.tell_shown(flip)?;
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
        wl.wire.wait_with(fb.file.as_raw_fd(), frame_ms)?;
        wl.poll_and_dispatch(0)?;
        if let Some((flip, buffer)) = untold
            && wl.buffers.is_alone(buffer)
        {
            fb.tell_shown(flip)?;
            untold = None;
        }
        wl.clipboard.turn(&mut wl.wire)?;
    }
    if once && wl.closed {
        return Err("Wayland window closed before its first frame callback".into());
    }
    for slot in &slots {
        slot.destroy(&wl.wire)?;
    }
    wl.buffers.end(&wl.wire)?;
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
        assert_eq!(one_and_a_half.fixed(150), 100 * 256);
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
}
