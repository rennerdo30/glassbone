//! The system calls of Windows programs.
//!
//! `ntdll.dll` and `win32u.dll` are Microsoft's. Their names of the calls and the numbers of this version of Windows are read
//! from them when they are mapped (`scan_syscall_stubs`), so there is no table of numbers here.

use crate::image_layout::ImageLayout;
use crate::runtime::{GB_FD, TRACE_SYSCALLS, WOW64_MODE, ioctl, syscall};
use core::cell::Cell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use glassbone_uapi::{STATUS_INSUFFICIENT_RESOURCES, copy_str_to_fixed};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

mod console;
pub mod creation;
mod errors;
mod kernel_iocp;
mod kernel_ps;
pub mod search;
mod services;
mod threads;
mod trace;
mod views;

pub(crate) use console::{Handle, start_host};
pub(crate) use kernel_iocp::{attach_worker, ensure_starter, hold_start, wait_for_creator};
pub(crate) use kernel_ps::{end_this_process, end_this_thread, is_this_program};
pub use services::{Args, answer, ask_kernel};
pub use threads::context_of_another_thread;

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
pub const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_UNABLE_TO_DELETE_SECTION: i32 = 0xC000_001Bu32 as i32;
pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
pub const STATUS_INVALID_PAGE_PROTECTION: i32 = 0xC000_0045u32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;

static WINDOWS_ROOT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static PEB_ADDRESS: AtomicU64 = AtomicU64::new(0);
static PEB32_ADDRESS: AtomicU64 = AtomicU64::new(0);

/// Before there is a PEB: host paths of programs in Windows' folder become `C:\\Windows\\...`.
pub fn preset_windows_root(root: PathBuf) {
    if let Ok(mut g) = WINDOWS_ROOT_DIR.lock() {
        *g = Some(root);
    }
}

pub fn set_windows_root(root: PathBuf) -> Result<(), String> {
    check_boot_root(&root)?;
    creation::become_system()
        .map_err(|status| format!("kernel token setup failed ({status:#x})"))?;
    make_known_dlls();
    preset_windows_root(root);
    Ok(())
}

/// `smss.exe` makes these folders of the object manager when Windows starts, and no program loads a DLL without them. A
/// program that runs without Windows, and those it starts, have them as long as one of them runs.
fn make_known_dlls() {
    const RUNS_ALONE: &str = "GLASSBONE_RUNS_ALONE";
    const OPEN_IF_THERE: u32 = 0x80; // OBJ_OPENIF
    const CASE_INSENSITIVE: u32 = 0x40;
    const DIRECTORY_ALL_ACCESS: u64 = 0xF_000F;
    const LINK_ALL_ACCESS: u64 = 0xF_0001;
    if std::env::var("GLASSBONE_BOOT_PROCESS").is_ok() {
        return; // this is smss.exe
    }
    if !crate::is_created_child() {
        unsafe { std::env::set_var(RUNS_ALONE, "1") };
    } else if std::env::var_os(RUNS_ALONE).is_none() {
        return;
    }
    let make =
        |service: &str, access: u64, path: &str, more: Option<&glassbone_uapi::UnicodeString>| {
            let units: Vec<u16> = path.encode_utf16().collect();
            let name = unicode_string(&units);
            let attributes = glassbone_uapi::ObjectAttributes {
                length: 48,
                object_name: &raw const name as u64,
                attributes: OPEN_IF_THERE | CASE_INSENSITIVE,
                ..Default::default()
            };
            // The handle stays open: it is what keeps the object.
            let mut handle = 0u64;
            ask_kernel(
                service,
                &[
                    &raw mut handle as u64,
                    access,
                    &raw const attributes as u64,
                    more.map_or(0, |text| ptr::from_ref(text) as u64),
                ],
            );
        };
    for (folder, files) in [
        (r"\KnownDlls", r"C:\Windows\System32"),
        (r"\KnownDlls32", r"C:\Windows\SysWOW64"),
    ] {
        let files: Vec<u16> = files.encode_utf16().collect();
        make(
            "NtCreateDirectoryObject",
            DIRECTORY_ALL_ACCESS,
            folder,
            None,
        );
        make(
            "NtCreateSymbolicLinkObject",
            LINK_ALL_ACCESS,
            &format!(r"{folder}\KnownDllPath"),
            Some(&unicode_string(&files)),
        );
    }
}

fn unicode_string(units: &[u16]) -> glassbone_uapi::UnicodeString {
    let bytes = (units.len() * 2) as u16;
    glassbone_uapi::UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: units.as_ptr() as u64,
        ..Default::default()
    }
}

/// The registry is that of the installation the kernel booted on. A program of another one would find the wrong keys.
fn check_boot_root(root: &Path) -> Result<(), String> {
    let Some(booted) = crate::runtime::kernel_boot_root() else {
        return Err("glassbone.ko needs all five boot hives (gbctl boot)".into());
    };
    match (Path::new(&booted).canonicalize(), root.canonicalize()) {
        (Ok(a), Ok(b)) if a == b => Ok(()),
        _ => Err(format!(
            "the kernel runs the Windows in {booted}, not the one in {}",
            root.display()
        )),
    }
}

pub fn set_peb_address(peb: u64) {
    PEB_ADDRESS.store(peb, Ordering::Release);
}

pub fn get_peb_address() -> u64 {
    PEB_ADDRESS.load(Ordering::Acquire)
}

pub fn set_peb32_address(peb32: u64) {
    PEB32_ADDRESS.store(peb32, Ordering::Release);
}

pub fn get_peb32_address() -> u64 {
    PEB32_ADDRESS.load(Ordering::Acquire)
}

/* ---- The images of this program ---- */

/// An image as this program sees it
struct Image {
    base: usize,
    size: usize,
    path: String,
    /// What the kernel knows it by. The loader itself has mapped those without one, and nobody unmaps them.
    cookie: Option<u64>,
}

impl Image {
    fn holds(&self, address: usize) -> bool {
        (self.base..self.base + self.size).contains(&address)
    }
}

struct Program {
    images: Vec<Image>,
    /// Code of the 32-bit `d3d9.dll`: the base of the image, and the range
    wow64_d3d9_code: Vec<(usize, std::ops::Range<usize>)>,
}

impl Program {
    /// What was there before has been unmapped without a word.
    fn record_image(&mut self, image: Image) {
        let old: Vec<_> = self
            .images
            .iter()
            .filter(|other| {
                other.base < image.base + image.size && image.base < other.base + other.size
            })
            .map(|other| other.base)
            .collect();
        for base in old {
            self.forget_image(base);
        }
        self.images.push(image);
    }

    fn forget_image(&mut self, base: usize) {
        self.images.retain(|image| image.base != base);
        self.wow64_d3d9_code.retain(|(start, _)| *start != base);
    }
}

static PROGRAM: Mutex<Program> = Mutex::new(Program {
    images: Vec::new(),
    wow64_d3d9_code: Vec::new(),
});

fn with_program<R>(f: impl FnOnce(&mut Program) -> R) -> R {
    f(&mut PROGRAM.lock().unwrap_or_else(|e| e.into_inner()))
}

pub fn register_image_range(base: u64, size: u64, path: String) {
    with_program(|p| {
        p.record_image(Image {
            base: base as usize,
            size: size as usize,
            path,
            cookie: None,
        });
    });
}

/// The launch barrier belongs to the kernel. It gets the DLLs in the same call as the main image, so that others can look
/// at a program that has not started yet.
pub fn initial_dlls(executable: u64) -> Result<Vec<glassbone_uapi::GbRegisterImage>, i32> {
    with_program(|p| {
        p.images
            .iter()
            .filter(|image| image.base as u64 != executable)
            .map(|image| {
                let size = u32::try_from(image.size).map_err(|_| STATUS_INVALID_PARAMETER)?;
                views::image_descriptor(image.base as u64, size, &image.path)
            })
            .collect()
    })
}

/// Name, base and size of the image at an address. It is asked for in signal handlers, so it does not wait.
pub fn find_image_for_addr(addr: u64) -> Option<(String, u64, u64)> {
    let program = PROGRAM.try_lock().ok()?;
    let image = program
        .images
        .iter()
        .find(|image| image.holds(addr as usize))?;
    let name = image.path.rsplit('\\').next().unwrap_or(&image.path);
    Some((name.to_string(), image.base as u64, image.size as u64))
}

fn is_wow64_d3d9_image(path: &str) -> bool {
    [
        r"\Device\HarddiskVolume1\Windows\SysWOW64\d3d9.dll",
        r"\SystemRoot\SysWOW64\d3d9.dll",
        r"\??\C:\Windows\SysWOW64\d3d9.dll",
    ]
    .iter()
    .any(|known| path.eq_ignore_ascii_case(known))
}

pub(crate) fn is_wow64_d3d9_runtime_code(addr: u32) -> bool {
    const PAGE_EXECUTE_READ: u32 = 0x20;
    let addr = addr as usize;
    addr != 0
        && WOW64_MODE.load(Ordering::Acquire) != 0
        && with_program(|p| {
            p.wow64_d3d9_code
                .iter()
                .any(|(_, range)| range.contains(&addr))
        })
        && crate::runtime::query_linux_page_win_prot(addr) == PAGE_EXECUTE_READ
}

/* ---- Debug registers ---- */

thread_local! {
    /// What the program has set for this thread. There are no hardware breakpoints.
    static DEBUG_REGISTERS: Cell<[u64; 6]> = const { Cell::new([0; 6]) };
}

pub fn debug_registers() -> [u64; 6] {
    DEBUG_REGISTERS.get()
}

pub fn set_debug_registers(registers: [u64; 6]) {
    DEBUG_REGISTERS.set(registers);
}

/* ---- Structures of Windows ---- */

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _pad0: u32,
    root_directory: u64,
    object_name: *const UnicodeString,
    attributes: u32,
    _pad1: u32,
    security_descriptor: *const c_void,
    security_qos: *const c_void,
}

fn read_unicode_string(us: *const UnicodeString) -> Option<String> {
    if us.is_null() {
        return None;
    }
    let u = unsafe { &*us };
    if u.buffer.is_null() || u.length == 0 {
        return Some(String::new());
    }
    let chars = ((u.length as usize) / 2).min(4096);
    let slice = unsafe { core::slice::from_raw_parts(u.buffer, chars) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

fn read_obj_attr_path(oa: *const ObjectAttributes) -> (u64, String) {
    if oa.is_null() {
        return (0, String::new());
    }
    let a = unsafe { &*oa };
    let name = read_unicode_string(a.object_name).unwrap_or_default();
    (a.root_directory, name)
}

/* ---- Paths ---- */

/// The volume devices: drive C:, and Z:, which is the Linux root (kernel/nt_volume.c).
const VOLUME_DEVICE: &str = "\\Device\\HarddiskVolume1";

const LINUX_DEVICE: &str = "\\Device\\HarddiskVolume2";

/// The device of a drive.
fn drive_device(letter: u8) -> &'static str {
    if letter.eq_ignore_ascii_case(&b'z') {
        LINUX_DEVICE
    } else {
        VOLUME_DEVICE
    }
}

/// Win32 name of a host file as Windows code sees it: `C:\` is the folder around the Windows folder, and all of Linux is `Z:\`.
fn host_path_to_win32(host: &str, windows_root: Option<&Path>) -> String {
    let strip = |root: &Path| -> Option<String> {
        let r = root.to_string_lossy();
        let r = r.trim_end_matches('/');
        let rest = host.get(r.len()..)?;
        (host[..r.len()].eq_ignore_ascii_case(r) && (rest.is_empty() || rest.starts_with('/')))
            .then(|| rest.replace('/', "\\"))
    };
    if let Some(rest) = windows_root.and_then(strip) {
        return format!("C:\\Windows{rest}");
    }
    let drive = windows_root
        .and_then(Path::parent)
        .filter(|drive| drive.parent().is_some());
    if let Some(rest) = drive.and_then(strip) {
        return format!("C:{}", if rest.is_empty() { "\\" } else { &rest });
    }
    format!("Z:{}", host.replace('/', "\\"))
}

/// Public wrapper translating a Linux host path to its canonical Win32 DOS path
pub fn host_path_to_windows_dos(host: &str) -> String {
    if let Some((dos, _)) = creation::names_of(host) {
        return dos.to_string();
    }
    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
    host_path_to_win32(host, win_root.as_deref())
}

/// Converts a Linux host executable path into its NT `\Device\HarddiskVolume1\...`
/// image path using the active Windows root directory.
pub fn nt_image_path_for_host(host: &str) -> String {
    if let Some((_, nt)) = creation::names_of(host) {
        return nt.to_string();
    }
    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
    let win32 = host_path_to_win32(host, win_root.as_deref());
    if win32.len() >= 2 && win32.as_bytes()[1] == b':' {
        format!("{}{}", drive_device(win32.as_bytes()[0]), &win32[2..])
    } else {
        format!("{VOLUME_DEVICE}\\{}", win32.trim_start_matches('\\'))
    }
}

/// `GLASSBONE_DBGPRINT`: what programs say with DbgPrint(Ex) goes to stderr, as with a kernel debugger on Windows.
pub fn dbgprint_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_DBGPRINT").is_some())
}

/// `C:\...`, `C:/...` or `\\server\...`
pub fn is_windows_path(name: &str) -> bool {
    match name.as_bytes() {
        [b'\\', b'\\', first, ..] => *first != b'\\',
        [letter, b':', b'\\' | b'/', ..] => letter.is_ascii_alphabetic(),
        _ => false,
    }
}

/// Whether `csrss.exe` of this program's session is there. No program for Windows starts without it. While one user signs out and the
/// next one can sign in, only that of the services is there, and this waits for the other one.
pub fn windows_runs() -> bool {
    const PATIENCE: Duration = Duration::from_secs(30);
    const PAUSE: Duration = Duration::from_millis(50);
    if let Some(session) = crate::chosen_session() {
        return has_server(session);
    }
    let start = Instant::now();
    while has_server(0) && start.elapsed() < PATIENCE {
        if crate::console_session().is_some_and(has_server) {
            return true;
        }
        std::thread::sleep(PAUSE);
    }
    false
}

fn has_server(session: u32) -> bool {
    const SECTION_QUERY: u64 = 1;
    const CASE_INSENSITIVE: u32 = 0x40;
    let name = match session {
        0 => r"\Windows\SharedSection".to_string(),
        session => format!(r"\Sessions\{session}\Windows\SharedSection"),
    };
    let units: Vec<u16> = name.encode_utf16().collect();
    let text = unicode_string(&units);
    let attributes = glassbone_uapi::ObjectAttributes {
        length: 48,
        object_name: &raw const text as u64,
        attributes: CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut handle = Handle(0);
    let status = ask_kernel(
        "NtOpenSection",
        &[
            &raw mut handle.0 as u64,
            SECTION_QUERY,
            &raw const attributes as u64,
        ],
    );
    status >= 0
}

/// A handle for what this process has open in Linux. Programs that it starts can inherit it.
pub fn handle_of_host(fd: i32) -> Result<u64, i32> {
    let mut op = glassbone_uapi::GbHandleOp {
        op: glassbone_uapi::GB_HANDLE_OP_HOST_FILE,
        options: fd as u32,
        ..Default::default()
    };
    creation::handle_op(&mut op).map(|()| op.handle)
}

/// Handles for what Linux gave this program as its input, output and errors. 0 where there is nothing.
pub fn standard_handles() -> [u64; 3] {
    [0, 1, 2].map(|fd| handle_of_host(fd).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_paths_map_to_the_drives_windows_code_sees() {
        let root = Some(Path::new("/run/glassbone/c/Windows"));
        for (host, root, windows) in [
            (
                "/run/glassbone/c/Windows/System32/lsass.exe",
                root,
                "C:\\Windows\\System32\\lsass.exe",
            ),
            (
                "/run/glassbone/c/windows/system32/lsass.exe",
                root,
                "C:\\Windows\\system32\\lsass.exe",
            ),
            (
                "/run/glassbone/c/Program Files/app.exe",
                root,
                "C:\\Program Files\\app.exe",
            ),
            (
                "/run/glassbone/c/WindowsApps/x.exe",
                root,
                "C:\\WindowsApps\\x.exe",
            ),
            (
                "/run/glassbone/cc/x.exe",
                root,
                "Z:\\run\\glassbone\\cc\\x.exe",
            ),
            ("/usr/x.exe", Some(Path::new("/Windows")), "Z:\\usr\\x.exe"),
            ("/opt/steam/steam.exe", None, "Z:\\opt\\steam\\steam.exe"),
        ] {
            assert_eq!(host_path_to_win32(host, root), windows);
        }
    }
}
