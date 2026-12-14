//! Clean-room `extern "win64"` Win32 (`kernel32.dll` / `kernelbase.dll` / `api-ms-win-core-*`)
//! shims backed by `glassbone.ko` NT 10.0 syscalls.

use crate::runtime::{
    _exit, MAIN_EXE_PATH, MAIN_IMAGE_BASE, PROCESS_ARGS, SUD_ALLOW, SUD_SELECTOR, SudGuard,
    dyn_find_loaded_module, dyn_get_proc_address, dyn_load_library, get_last_error,
    handle_nt_alloc_vm, handle_nt_free_vm, handle_nt_protect_vm, heap_alloc, heap_free,
    heap_realloc, heap_size, invoke_kernel_nt_syscall, read_ansi_cstr, read_wide_cstr,
    set_last_error, syscall, tls_alloc, tls_free, tls_get, tls_set, write_ansi_cstr,
    write_wide_cstr,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;
use glassbone_uapi::{
    GB_STD_OUTPUT_HANDLE, IoStatusBlock, NT_SSN_CLOSE, NT_SSN_CREATE_FILE, NT_SSN_DELAY_EXECUTION,
    NT_SSN_DEVICE_IO_CONTROL_FILE, NT_SSN_QUERY_PERFORMANCE_COUNTER, NT_SSN_READ_FILE,
    NT_SSN_WRITE_FILE, ObjectAttributes, UnicodeString, nt_success,
};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FILE_TYPE_PIPE: u32 = 3;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;

const SYNC_HANDLE_BASE: u64 = 0x2000_0000;
const THREAD_HANDLE_BASE: u64 = 0x2800_0000;
const FIND_HANDLE_BASE: u64 = 0x2C00_0000;

type ThreadWaiter = Arc<(Mutex<Option<u32>>, Condvar)>;
type SuspendGate = Arc<(Mutex<bool>, Condvar)>;

struct ThreadTable {
    next: u64,
    threads: HashMap<u64, ThreadWaiter>,
    gates: HashMap<u64, SuspendGate>,
    tid_to_waiter: HashMap<u32, ThreadWaiter>,
}

struct FindState {
    entries: Vec<(String, bool, u64, u64)>,
    cursor: usize,
}

struct FindTable {
    next: u64,
    searches: HashMap<u64, FindState>,
}

static THREAD_TBL: Mutex<Option<ThreadTable>> = Mutex::new(None);
static FIND_TBL: Mutex<Option<FindTable>> = Mutex::new(None);

pub fn register_thread_waiter(waiter: ThreadWaiter, gate: SuspendGate) -> u64 {
    let mut g = THREAD_TBL.lock().unwrap();
    let tbl = g.get_or_insert_with(|| ThreadTable {
        next: THREAD_HANDLE_BASE,
        threads: HashMap::new(),
        gates: HashMap::new(),
        tid_to_waiter: HashMap::new(),
    });
    let h = tbl.next;
    tbl.next += 4;
    tbl.threads.insert(h, waiter);
    tbl.gates.insert(h, gate);
    h
}

pub fn register_thread_tid(tid: u32, waiter: ThreadWaiter) {
    let mut g = THREAD_TBL.lock().unwrap();
    let tbl = g.get_or_insert_with(|| ThreadTable {
        next: THREAD_HANDLE_BASE,
        threads: HashMap::new(),
        gates: HashMap::new(),
        tid_to_waiter: HashMap::new(),
    });
    tbl.tid_to_waiter.insert(tid, waiter);
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    if pattern == "*" || pattern == "*.*" {
        return true;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn system_time_to_filetime(t: SystemTime) -> u64 {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    (dur.as_secs() + 11_644_473_600) * 10_000_000 + (dur.subsec_nanos() as u64 / 100)
}

fn meta_filetime(meta: Option<&std::fs::Metadata>) -> u64 {
    meta.and_then(|m| m.modified().ok())
        .map(system_time_to_filetime)
        .unwrap_or_else(|| system_time_to_filetime(SystemTime::now()))
}

unsafe fn write_find_data_w(out: *mut u8, name: &str, is_dir: bool, size: u64, ft: u64) {
    unsafe {
        ptr::write_bytes(out, 0, 592);
        let attr: u32 = if is_dir { 0x10 } else { 0x80 };
        let ft_bytes = ft.to_le_bytes();
        ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(ft_bytes.as_ptr(), out.add(4), 8);
        ptr::copy_nonoverlapping(ft_bytes.as_ptr(), out.add(12), 8);
        ptr::copy_nonoverlapping(ft_bytes.as_ptr(), out.add(20), 8);
        ptr::copy_nonoverlapping(((size >> 32) as u32).to_le_bytes().as_ptr(), out.add(28), 4);
        ptr::copy_nonoverlapping((size as u32).to_le_bytes().as_ptr(), out.add(32), 4);
        write_wide_cstr(out.add(44) as *mut u16, 260, name);
    }
}

#[derive(Clone)]
enum SyncObj {
    Event {
        manual_reset: bool,
        signaled: bool,
        name: Option<String>,
    },
    Mutex {
        name: Option<String>,
    },
    Semaphore {
        count: i32,
        max: i32,
        name: Option<String>,
    },
    Iocp {
        queue: std::collections::VecDeque<(u32, usize, u64)>,
    },
    FileMapping {
        size: usize,
        ptr: usize,
        fd: Option<i32>,
        readonly: bool,
        name: Option<String>,
    },
}

struct SyncTable {
    next: u64,
    objs: HashMap<u64, SyncObj>,
}

static SYNC_OBJS: Mutex<Option<SyncTable>> = Mutex::new(None);

fn linux_path_to_win(p: &str) -> String {
    if p.len() >= 2 && p.as_bytes()[1] == b':' {
        return p.replace('/', "\\");
    }
    let clean = p.replace('/', "\\");
    if clean.starts_with('\\') {
        format!("Z:{clean}")
    } else {
        format!("Z:\\{clean}")
    }
}

fn alloc_sync_handle(obj: SyncObj) -> *mut c_void {
    let mut g = SYNC_OBJS.lock().unwrap();
    let tbl = g.get_or_insert_with(|| SyncTable {
        next: SYNC_HANDLE_BASE,
        objs: HashMap::new(),
    });
    let h = tbl.next;
    tbl.next += 4;
    tbl.objs.insert(h, obj);
    h as usize as *mut c_void
}

fn find_named_sync_handle(want: &str) -> Option<u64> {
    let g = SYNC_OBJS.lock().ok()?;
    let tbl = g.as_ref()?;
    for (&h, obj) in &tbl.objs {
        let name = match obj {
            SyncObj::Event { name, .. }
            | SyncObj::Mutex { name }
            | SyncObj::Semaphore { name, .. }
            | SyncObj::FileMapping { name, .. } => name.as_deref(),
            SyncObj::Iocp { .. } => None,
        };
        if let Some(n) = name
            && n.eq_ignore_ascii_case(want)
        {
            return Some(h);
        }
    }
    None
}

fn close_sync_handle(h: u64) -> bool {
    if h < SYNC_HANDLE_BASE {
        return false;
    }
    if let Ok(mut g) = SYNC_OBJS.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(obj) = tbl.objs.remove(&h)
    {
        if let SyncObj::FileMapping { fd: Some(fd), .. } = obj {
            const SYS_CLOSE: i64 = 3;
            unsafe { syscall(SYS_CLOSE, fd) };
        }
        return true;
    }
    false
}

static CMDLINE_A: Mutex<Option<Vec<u8>>> = Mutex::new(None);
static CMDLINE_W: Mutex<Option<Vec<u16>>> = Mutex::new(None);
static EXTRA_ENV: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

extern "win64" fn w32_get_std_handle(std_handle: u32) -> *mut c_void {
    (std_handle as usize) as *mut c_void
}

const FILE_HANDLE_BASE: u64 = 0x3000_0000;

struct UserFileTable {
    next: u64,
    files: HashMap<u64, std::fs::File>,
}

static USER_FILES: Mutex<Option<UserFileTable>> = Mutex::new(None);

fn alloc_user_file(f: std::fs::File) -> *mut c_void {
    let mut g = USER_FILES.lock().unwrap();
    let tbl = g.get_or_insert_with(|| UserFileTable {
        next: FILE_HANDLE_BASE,
        files: HashMap::new(),
    });
    let h = tbl.next;
    tbl.next += 4;
    tbl.files.insert(h, f);
    h as usize as *mut c_void
}

fn open_user_file(path: &str, access: u32, disp: u32) -> Option<*mut c_void> {
    let linux = win_path_to_linux(path);
    let mut opts = std::fs::OpenOptions::new();
    let want_write =
        (access & 0x4000_0000) != 0 || (access & 0x1000_0000) != 0 || (access & 2) != 0;
    // Always request read alongside write so Linux mmap(PROT_READ|PROT_WRITE) works on writable files
    opts.read(true).write(want_write);
    match disp {
        1 => {
            opts.create_new(true).write(true);
        } // CREATE_NEW
        2 => {
            opts.create(true).truncate(true).write(true);
        } // CREATE_ALWAYS
        3 => {} // OPEN_EXISTING
        4 => {
            opts.create(true);
        } // OPEN_ALWAYS
        5 => {
            opts.truncate(true).write(true);
        } // TRUNCATE_EXISTING
        _ => {
            opts.create(true);
        }
    }
    match opts.open(Path::new(&linux)) {
        Ok(f) => Some(alloc_user_file(f)),
        Err(_) => {
            set_last_error(ERROR_FILE_NOT_FOUND);
            None
        }
    }
}

unsafe extern "win64" fn w32_write_file(
    h_file: *mut c_void,
    buf: *const c_void,
    len: u32,
    written: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if raw >= FILE_HANDLE_BASE {
        if let Ok(mut g) = USER_FILES.lock()
            && let Some(tbl) = g.as_mut()
            && let Some(f) = tbl.files.get_mut(&raw)
        {
            if !_overlapped.is_null() {
                use std::io::{Seek, SeekFrom};
                let o = _overlapped as *const u8;
                let lo = u32::from_le_bytes(unsafe { *(o.add(16) as *const [u8; 4]) }) as u64;
                let hi = u32::from_le_bytes(unsafe { *(o.add(20) as *const [u8; 4]) }) as u64;
                let _ = f.seek(SeekFrom::Start((hi << 32) | lo));
            }
            let slice = unsafe { core::slice::from_raw_parts(buf as *const u8, len as usize) };
            match f.write(slice) {
                Ok(n) => {
                    if !written.is_null() {
                        unsafe { *written = n as u32 };
                    }
                    return 1;
                }
                Err(_) => return 0,
            }
        }
        return 0;
    }
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = raw;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = buf as u64;
    args[6] = len as u64;

    let st = invoke_kernel_nt_syscall(NT_SSN_WRITE_FILE, args);
    if !written.is_null() {
        unsafe { *written = iosb.information as u32 };
    }
    i32::from(nt_success(st))
}

unsafe extern "win64" fn w32_read_file(
    h_file: *mut c_void,
    buf: *mut c_void,
    len: u32,
    nread: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    use std::io::Read;
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if raw >= FILE_HANDLE_BASE {
        if let Ok(mut g) = USER_FILES.lock()
            && let Some(tbl) = g.as_mut()
            && let Some(f) = tbl.files.get_mut(&raw)
        {
            if !_overlapped.is_null() {
                use std::io::{Seek, SeekFrom};
                let o = _overlapped as *const u8;
                let lo = u32::from_le_bytes(unsafe { *(o.add(16) as *const [u8; 4]) }) as u64;
                let hi = u32::from_le_bytes(unsafe { *(o.add(20) as *const [u8; 4]) }) as u64;
                let _ = f.seek(SeekFrom::Start((hi << 32) | lo));
            }
            let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len as usize) };
            let mut total = 0usize;
            while total < slice.len() {
                match f.read(&mut slice[total..]) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => {
                        if total > 0 {
                            break;
                        }
                        return 0;
                    }
                }
            }
            if !nread.is_null() {
                unsafe { *nread = total as u32 };
            }
            if len > 1_000_000 && crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                eprintln!("[gbexec-io] ReadFile(h={raw:#x}, len={len}) -> total={total}");
            }
            return 1;
        }
        return 0;
    }
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = raw;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = buf as u64;
    args[6] = len as u64;

    let st = invoke_kernel_nt_syscall(NT_SSN_READ_FILE, args);
    if !nread.is_null() {
        unsafe { *nread = iosb.information as u32 };
    }
    i32::from(nt_success(st))
}

unsafe extern "win64" fn w32_create_file_a(
    path: *const u8,
    access: u32,
    share: u32,
    _sec: *mut c_void,
    disp: u32,
    flags: u32,
    _tmpl: *mut c_void,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let invalid = !0usize as *mut c_void;
    if path.is_null() {
        return invalid;
    }

    let mut len = 0usize;
    while len < 256 && unsafe { *path.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(path, len) };
    let Ok(pstr) = core::str::from_utf8(slice) else {
        return invalid;
    };

    // Route regular filesystem paths through native Linux files while keeping
    // NT device paths (\\.\..., \Device\..., \??\...) routed straight to glassbone.ko!
    if !pstr.starts_with("\\\\.\\")
        && !pstr.starts_with("\\Device\\")
        && !pstr.starts_with("\\??\\")
    {
        return open_user_file(pstr, access, disp).unwrap_or(invalid);
    }

    let nt_str = if let Some(rest) = pstr.strip_prefix("\\\\.\\") {
        format!("\\??\\{rest}")
    } else if pstr.starts_with('\\') {
        pstr.to_string()
    } else {
        format!("\\??\\{pstr}")
    };

    let mut utf16: Vec<u16> = nt_str.encode_utf16().collect();
    let byte_len = (utf16.len() * 2) as u16;
    utf16.push(0);

    let ustr = UnicodeString {
        length: byte_len,
        maximum_length: byte_len + 2,
        _pad: 0,
        buffer: utf16.as_ptr() as u64,
    };
    let oa = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        object_name: (&ustr as *const UnicodeString) as u64,
        ..Default::default()
    };
    let mut iosb = IoStatusBlock::default();
    let mut out_handle: u64 = !0u64;
    let mut args = [0u64; 11];
    args[0] = (&mut out_handle as *mut u64) as u64;
    args[1] = access as u64;
    args[2] = (&oa as *const ObjectAttributes) as u64;
    args[3] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[6] = share as u64;
    args[7] = match disp {
        2 => 5,
        3 => 1,
        _ => 3,
    };
    args[8] = flags as u64;

    let st = invoke_kernel_nt_syscall(NT_SSN_CREATE_FILE, args);
    if nt_success(st) {
        out_handle as usize as *mut c_void
    } else {
        invalid
    }
}

unsafe extern "win64" fn w32_device_io_control(
    h_dev: *mut c_void,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    bytes_ret: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = h_dev as u64;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = code as u64;
    args[6] = in_buf as u64;
    args[7] = in_len as u64;
    args[8] = out_buf as u64;
    args[9] = out_len as u64;

    let st = invoke_kernel_nt_syscall(NT_SSN_DEVICE_IO_CONTROL_FILE, args);
    if !bytes_ret.is_null() {
        unsafe { *bytes_ret = iosb.information as u32 };
    }
    i32::from(nt_success(st))
}

extern "win64" fn w32_close_handle(h_obj: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_obj as u64;
    if raw >= FILE_HANDLE_BASE {
        if let Ok(mut g) = USER_FILES.lock()
            && let Some(tbl) = g.as_mut()
        {
            return i32::from(tbl.files.remove(&raw).is_some());
        }
        return 0;
    }
    if (THREAD_HANDLE_BASE..FIND_HANDLE_BASE).contains(&raw) {
        if let Ok(mut g) = THREAD_TBL.lock()
            && let Some(tbl) = g.as_mut()
        {
            return i32::from(tbl.threads.remove(&raw).is_some());
        }
        return 1;
    }
    if raw >= SYNC_HANDLE_BASE {
        return i32::from(close_sync_handle(raw));
    }
    let mut args = [0u64; 11];
    args[0] = raw;
    i32::from(nt_success(invoke_kernel_nt_syscall(NT_SSN_CLOSE, args)))
}

extern "win64" fn w32_virtual_alloc(
    addr: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let mut base = addr as u64;
    let mut sz = size as u64;
    let mut args = [0u64; 11];
    args[0] = !0u64;
    args[1] = (&mut base as *mut u64) as u64;
    args[3] = (&mut sz as *mut u64) as u64;
    args[4] = alloc_type as u64;
    args[5] = protect as u64;
    let st = unsafe { handle_nt_alloc_vm(&args) };
    if nt_success(st) {
        base as usize as *mut c_void
    } else {
        ptr::null_mut()
    }
}

extern "win64" fn w32_virtual_free(addr: *mut c_void, size: usize, free_type: u32) -> i32 {
    let _g = SudGuard::enter();
    let base = addr as u64;
    let sz = size as u64;
    let mut args = [0u64; 11];
    args[0] = !0u64;
    args[1] = (&base as *const u64) as u64;
    args[2] = (&sz as *const u64) as u64;
    args[3] = free_type as u64;
    i32::from(nt_success(unsafe { handle_nt_free_vm(&args) }))
}

extern "win64" fn w32_local_alloc(flags: u32, bytes: usize) -> *mut c_void {
    let _g = SudGuard::enter();
    heap_alloc(bytes, (flags & 0x40) != 0)
}

extern "win64" fn w32_local_free(mem: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let _ = heap_free(mem);
    ptr::null_mut()
}

extern "win64" fn w32_get_tick_count64() -> u64 {
    let _g = SudGuard::enter();
    let mut cnt: i64 = 0;
    let mut freq: i64 = 1;
    let mut args = [0u64; 11];
    args[0] = (&mut cnt as *mut i64) as u64;
    args[1] = (&mut freq as *mut i64) as u64;
    invoke_kernel_nt_syscall(NT_SSN_QUERY_PERFORMANCE_COUNTER, args);
    if freq > 0 {
        (cnt.saturating_mul(1000) / freq) as u64
    } else {
        0
    }
}

extern "win64" fn w32_get_tick_count() -> u32 {
    w32_get_tick_count64() as u32
}

unsafe extern "win64" fn w32_query_performance_counter(out: *mut i64) -> i32 {
    let _g = SudGuard::enter();
    let mut freq: i64 = 1;
    let mut args = [0u64; 11];
    args[0] = out as u64;
    args[1] = (&mut freq as *mut i64) as u64;
    i32::from(nt_success(invoke_kernel_nt_syscall(
        NT_SSN_QUERY_PERFORMANCE_COUNTER,
        args,
    )))
}

unsafe extern "win64" fn w32_get_system_time_as_file_time(out: *mut u64) {
    let _g = SudGuard::enter();
    if out.is_null() {
        return;
    }
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // FILETIME epoch is 1601-01-01 (11644473600 seconds before Unix epoch) in 100ns units
    let ft = (dur.as_secs() + 11_644_473_600) * 10_000_000 + (dur.subsec_nanos() as u64 / 100);
    unsafe { *out = ft };
}

extern "win64" fn w32_sleep(ms: u32) {
    let _g = SudGuard::enter();
    if ms >= 10
        && crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && WAIT_TRACE_CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!(
            "[gbexec-wait] Sleep(tid={}, ms={ms})",
            w32_get_current_thread_id()
        );
    }
    let rel: i64 = -(ms as i64) * 10_000;
    let mut args = [0u64; 11];
    args[1] = (&rel as *const i64) as u64;
    invoke_kernel_nt_syscall(NT_SSN_DELAY_EXECUTION, args);
}

extern "win64" fn w32_get_current_process() -> *mut c_void {
    !0usize as *mut c_void
}

extern "win64" fn w32_get_current_process_id() -> u32 {
    let _g = SudGuard::enter();
    crate::runtime::current_win_pid()
}

extern "win64" fn w32_get_current_thread_id() -> u32 {
    let _g = SudGuard::enter();
    crate::runtime::current_win_tid()
}

extern "win64" fn w32_terminate_process(_h_proc: *mut c_void, code: u32) -> i32 {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(code as i32) }
}

extern "win64" fn w32_exit_process(code: u32) -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(code as i32) }
}

extern "win64" fn w32_get_last_error() -> u32 {
    get_last_error()
}

extern "win64" fn w32_set_last_error(code: u32) {
    set_last_error(code);
}

extern "win64" fn w32_set_unhandled_exception_filter(_filter: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}

extern "win64" fn w32_unhandled_exception_filter(_info: *mut c_void) -> i32 {
    0
}

extern "win64" fn w32_get_module_handle_w(name: *const u16) -> *mut c_void {
    let _g = SudGuard::enter();
    if name.is_null() {
        MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void
    } else {
        let s = unsafe { read_wide_cstr(name, 256) };
        dyn_find_loaded_module(&s).unwrap_or(0) as usize as *mut c_void
    }
}

extern "win64" fn w32_get_file_type(h_file: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if raw >= FILE_HANDLE_BASE {
        if let Ok(g) = USER_FILES.lock()
            && let Some(tbl) = g.as_ref()
            && let Some(f) = tbl.files.get(&raw)
            && let Ok(m) = f.metadata()
            && m.is_file()
        {
            return 1; // FILE_TYPE_DISK
        }
        return 1; // FILE_TYPE_DISK
    }
    FILE_TYPE_PIPE
}

extern "win64" fn w32_get_console_mode(_h_con: *mut c_void, _out_mode: *mut u32) -> i32 {
    // Returning 0 tells Win32 CLI tools to use standard file/pipe output instead of Console API
    set_last_error(ERROR_INVALID_HANDLE);
    0
}

unsafe extern "win64" fn w32_get_environment_variable_w(
    name: *const u16,
    buf: *mut u16,
    size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let key = unsafe { read_wide_cstr(name, 256) };
    match std::env::var(&key) {
        Ok(val) => {
            let needed = val.encode_utf16().count() as u32;
            if buf.is_null() || size <= needed {
                return needed + 1;
            }
            unsafe { write_wide_cstr(buf, size as usize, &val) as u32 }
        }
        Err(_) => {
            set_last_error(ERROR_ENVVAR_NOT_FOUND);
            0
        }
    }
}

unsafe extern "win64" fn w32_wide_char_to_multi_byte(
    _cp: u32,
    _flags: u32,
    wide_ptr: *const u16,
    wide_len: i32,
    mb_ptr: *mut u8,
    mb_len: i32,
    _def_char: *const u8,
    _used_def: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    if wide_ptr.is_null() {
        return 0;
    }
    let slice = if wide_len < 0 {
        let mut n = 0usize;
        while n < 65536 && unsafe { *wide_ptr.add(n) } != 0 {
            n += 1;
        }
        unsafe { core::slice::from_raw_parts(wide_ptr, n + 1) }
    } else {
        unsafe { core::slice::from_raw_parts(wide_ptr, wide_len as usize) }
    };
    let s = String::from_utf16_lossy(slice);
    let bytes = s.as_bytes();
    if mb_ptr.is_null() || mb_len <= 0 {
        return bytes.len() as i32;
    }
    let copy_n = bytes.len().min(mb_len as usize);
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), mb_ptr, copy_n) };
    copy_n as i32
}

extern "win64" fn w32_format_message_w(
    _flags: u32,
    _src: *const c_void,
    _msg_id: u32,
    _lang_id: u32,
    _buf: *mut u16,
    _size: u32,
    _args: *mut c_void,
) -> u32 {
    0
}

extern "win64" fn w32_set_thread_ui_language(lang_id: u16) -> u16 {
    if lang_id == 0 { 0x0409 } else { lang_id }
}

extern "win64" fn rtl_capture_context(_ctx: *mut c_void) {}
extern "win64" fn rtl_lookup_function_entry(
    _pc: u64,
    _img_base: *mut u64,
    _hist: *mut c_void,
) -> *mut c_void {
    ptr::null_mut()
}
extern "win64" fn rtl_virtual_unwind(
    _ht: u32,
    _base: u64,
    _pc: u64,
    _entry: *mut c_void,
    _ctx: *mut c_void,
    _hdata: *mut *mut c_void,
    _est_frame: *mut u64,
    _ctx_ptrs: *mut c_void,
) -> *mut c_void {
    ptr::null_mut()
}

/* ---------------- Expanded Core Win32 (MSVC CRT / Real Apps) ---------------- */

extern "win64" fn w32_get_process_heap() -> *mut c_void {
    0xDEAD_0001usize as *mut c_void
}

extern "win64" fn w32_heap_alloc(_heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void {
    let _g = SudGuard::enter();
    heap_alloc(bytes, (flags & 0x08) != 0)
}

extern "win64" fn w32_heap_realloc(
    _heap: *mut c_void,
    _flags: u32,
    mem: *mut c_void,
    bytes: usize,
) -> *mut c_void {
    let _g = SudGuard::enter();
    heap_realloc(mem, bytes)
}

extern "win64" fn w32_heap_free(_heap: *mut c_void, _flags: u32, mem: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    i32::from(heap_free(mem))
}

extern "win64" fn w32_heap_size(_heap: *mut c_void, _flags: u32, mem: *mut c_void) -> usize {
    let _g = SudGuard::enter();
    heap_size(mem)
}

extern "win64" fn w32_heap_validate(_heap: *mut c_void, _flags: u32, _mem: *mut c_void) -> i32 {
    1
}

extern "win64" fn w32_global_alloc(flags: u32, bytes: usize) -> *mut c_void {
    let _g = SudGuard::enter();
    heap_alloc(bytes, (flags & 0x40) != 0)
}

extern "win64" fn w32_global_free(mem: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let _ = heap_free(mem);
    ptr::null_mut()
}

extern "win64" fn w32_global_lock(mem: *mut c_void) -> *mut c_void {
    mem
}

extern "win64" fn w32_global_unlock(_mem: *mut c_void) -> i32 {
    1
}

extern "win64" fn w32_tls_alloc() -> u32 {
    let _g = SudGuard::enter();
    tls_alloc()
}

extern "win64" fn w32_fls_alloc(_cb: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    tls_alloc()
}

extern "win64" fn w32_tls_get_value(idx: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    set_last_error(0);
    tls_get(idx) as usize as *mut c_void
}

extern "win64" fn w32_tls_set_value(idx: u32, val: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    i32::from(tls_set(idx, val as u64))
}

extern "win64" fn w32_tls_free(idx: u32) -> i32 {
    let _g = SudGuard::enter();
    i32::from(tls_free(idx))
}

type CsEntry = Arc<(Mutex<(u32, u32)>, Condvar)>;
type SrwEntry = Arc<(Mutex<i32>, Condvar)>;

static CS_MAP: Mutex<Option<HashMap<usize, CsEntry>>> = Mutex::new(None);
static SRW_MAP: Mutex<Option<HashMap<usize, SrwEntry>>> = Mutex::new(None);

fn get_cs(addr: usize) -> CsEntry {
    let mut g = CS_MAP.lock().unwrap();
    g.get_or_insert_with(HashMap::new)
        .entry(addr)
        .or_insert_with(|| Arc::new((Mutex::new((0u32, 0u32)), Condvar::new())))
        .clone()
}

fn get_srw(addr: usize) -> SrwEntry {
    let mut g = SRW_MAP.lock().unwrap();
    g.get_or_insert_with(HashMap::new)
        .entry(addr)
        .or_insert_with(|| Arc::new((Mutex::new(0i32), Condvar::new())))
        .clone()
}

extern "win64" fn w32_enter_critical_section(cs: *mut c_void) {
    let _g = SudGuard::enter();
    if cs.is_null() {
        return;
    }
    let tid = w32_get_current_thread_id();
    let entry = get_cs(cs as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    while st.1 > 0 && st.0 != tid {
        st = cvar.wait(st).unwrap();
    }
    st.0 = tid;
    st.1 += 1;
}

extern "win64" fn w32_try_enter_critical_section(cs: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if cs.is_null() {
        return 0;
    }
    let tid = w32_get_current_thread_id();
    let entry = get_cs(cs as usize);
    let (lock, _) = &*entry;
    let mut st = lock.lock().unwrap();
    if st.1 == 0 || st.0 == tid {
        st.0 = tid;
        st.1 += 1;
        1
    } else {
        0
    }
}

extern "win64" fn w32_leave_critical_section(cs: *mut c_void) {
    let _g = SudGuard::enter();
    if cs.is_null() {
        return;
    }
    let entry = get_cs(cs as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    if st.1 > 0 {
        st.1 -= 1;
        if st.1 == 0 {
            st.0 = 0;
            cvar.notify_one();
        }
    }
}

extern "win64" fn w32_delete_critical_section(cs: *mut c_void) {
    let _g = SudGuard::enter();
    if !cs.is_null()
        && let Ok(mut g) = CS_MAP.lock()
        && let Some(map) = g.as_mut()
    {
        map.remove(&(cs as usize));
    }
}

extern "win64" fn w32_acquire_srw_exclusive(srw: *mut c_void) {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return;
    }
    let entry = get_srw(srw as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    while *st != 0 {
        st = cvar.wait(st).unwrap();
    }
    *st = -1;
}

extern "win64" fn w32_try_acquire_srw_exclusive(srw: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return 0;
    }
    let entry = get_srw(srw as usize);
    let (lock, _) = &*entry;
    let mut st = lock.lock().unwrap();
    if *st == 0 {
        *st = -1;
        1
    } else {
        0
    }
}

extern "win64" fn w32_release_srw_exclusive(srw: *mut c_void) {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return;
    }
    let entry = get_srw(srw as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    if *st < 0 {
        *st = 0;
        cvar.notify_all();
    }
}

extern "win64" fn w32_acquire_srw_shared(srw: *mut c_void) {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return;
    }
    let entry = get_srw(srw as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    while *st < 0 {
        st = cvar.wait(st).unwrap();
    }
    *st += 1;
}

extern "win64" fn w32_try_acquire_srw_shared(srw: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return 0;
    }
    let entry = get_srw(srw as usize);
    let (lock, _) = &*entry;
    let mut st = lock.lock().unwrap();
    if *st >= 0 {
        *st += 1;
        1
    } else {
        0
    }
}

extern "win64" fn w32_release_srw_shared(srw: *mut c_void) {
    let _g = SudGuard::enter();
    if srw.is_null() {
        return;
    }
    let entry = get_srw(srw as usize);
    let (lock, cvar) = &*entry;
    let mut st = lock.lock().unwrap();
    if *st > 0 {
        *st -= 1;
        if *st == 0 {
            cvar.notify_all();
        }
    }
}

extern "win64" fn w32_nop_void(_p: *mut c_void) {}
extern "win64" fn w32_ret_one() -> i32 {
    1
}
extern "win64" fn w32_ret_zero() -> i32 {
    0
}

unsafe extern "win64" fn w32_init_once_begin(
    init_once: *mut usize,
    _flags: u32,
    pending: *mut i32,
    ctx: *mut *mut c_void,
) -> i32 {
    if init_once.is_null() {
        return 0;
    }
    let val = unsafe { *init_once };
    if val == 0 {
        unsafe { *init_once = 1 };
        if !pending.is_null() {
            unsafe { *pending = 1 };
        }
    } else {
        if !pending.is_null() {
            unsafe { *pending = 0 };
        }
        if !ctx.is_null() {
            unsafe { *ctx = (val & !3) as *mut c_void };
        }
    }
    1
}

unsafe extern "win64" fn w32_init_once_complete(
    init_once: *mut usize,
    _flags: u32,
    ctx: *mut c_void,
) -> i32 {
    if !init_once.is_null() {
        unsafe { *init_once = (ctx as usize) | 2 };
    }
    1
}

extern "win64" fn w32_encode_decode_ptr(p: *mut c_void) -> *mut c_void {
    p
}

extern "win64" fn w32_is_processor_feature_present(feat: u32) -> i32 {
    // SSE / SSE2 / XMMI64 / RDTSC / CMPXCHG16B / AVX
    match feat {
        6 | 10 | 12 | 14 | 17 | 23 | 28 | 36..=40 => 1,
        _ => 0,
    }
}

extern "win64" fn w32_get_command_line_a() -> *const u8 {
    let _g = SudGuard::enter();
    let mut guard = CMDLINE_A.lock().unwrap();
    let buf = guard.get_or_insert_with(|| {
        let joined = PROCESS_ARGS
            .lock()
            .map(|a| a.join(" "))
            .unwrap_or_else(|_| "app.exe".into());
        let mut v = joined.into_bytes();
        v.push(0);
        v
    });
    buf.as_ptr()
}

extern "win64" fn w32_get_command_line_w() -> *const u16 {
    let _g = SudGuard::enter();
    let mut guard = CMDLINE_W.lock().unwrap();
    let buf = guard.get_or_insert_with(|| {
        let joined = PROCESS_ARGS
            .lock()
            .map(|a| a.join(" "))
            .unwrap_or_else(|_| "app.exe".into());
        let mut v: Vec<u16> = joined.encode_utf16().collect();
        v.push(0);
        v
    });
    buf.as_ptr()
}

unsafe extern "win64" fn w32_get_startup_info_w(si: *mut u8) {
    if !si.is_null() {
        unsafe {
            ptr::write_bytes(si, 0, 104);
            let cb = 104u32.to_le_bytes();
            ptr::copy_nonoverlapping(cb.as_ptr(), si, 4);
        }
    }
}

extern "win64" fn w32_get_env_strings_w() -> *mut u16 {
    let _g = SudGuard::enter();
    let mut units: Vec<u16> = Vec::new();
    for (k, v) in std::env::vars() {
        let entry = format!("{k}={v}");
        units.extend(entry.encode_utf16());
        units.push(0);
    }
    units.push(0);
    let mem = heap_alloc(units.len() * 2, true) as *mut u16;
    if !mem.is_null() {
        unsafe { ptr::copy_nonoverlapping(units.as_ptr(), mem, units.len()) };
    }
    mem
}

extern "win64" fn w32_free_env_strings_w(p: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let _ = heap_free(p);
    1
}

unsafe extern "win64" fn w32_multi_byte_to_wide_char(
    _cp: u32,
    _flags: u32,
    mb: *const u8,
    mb_len: i32,
    wide: *mut u16,
    wide_len: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if mb.is_null() {
        return 0;
    }
    let slice = if mb_len < 0 {
        let mut n = 0usize;
        while n < 65536 && unsafe { *mb.add(n) } != 0 {
            n += 1;
        }
        unsafe { core::slice::from_raw_parts(mb, n + 1) }
    } else {
        unsafe { core::slice::from_raw_parts(mb, mb_len as usize) }
    };
    let s = String::from_utf8_lossy(slice);
    let units: Vec<u16> = s.encode_utf16().collect();
    if wide.is_null() || wide_len <= 0 {
        return units.len() as i32;
    }
    let copy_n = units.len().min(wide_len as usize);
    unsafe { ptr::copy_nonoverlapping(units.as_ptr(), wide, copy_n) };
    copy_n as i32
}

extern "win64" fn w32_get_acp() -> u32 {
    65001 // UTF-8
}

unsafe extern "win64" fn w32_get_cp_info(_cp: u32, out: *mut u8) -> i32 {
    if !out.is_null() {
        unsafe {
            ptr::write_bytes(out, 0, 20);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out, 4);
            *out.add(4) = b'?';
        }
    }
    1
}

unsafe extern "win64" fn w32_output_debug_string_a(s: *const u8) {
    let _g = SudGuard::enter();
    let text = unsafe { read_ansi_cstr(s, 2048) };
    let _ = writeln!(
        std::io::stderr(),
        "[OutputDebugStringA] {}",
        text.trim_end()
    );
}

unsafe extern "win64" fn w32_output_debug_string_w(s: *const u16) {
    let _g = SudGuard::enter();
    let text = unsafe { read_wide_cstr(s, 2048) };
    let _ = writeln!(
        std::io::stderr(),
        "[OutputDebugStringW] {}",
        text.trim_end()
    );
}

unsafe extern "win64" fn w32_write_console_w(
    _h: *mut c_void,
    buf: *const u16,
    chars: u32,
    written: *mut u32,
    _res: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts(buf, (chars as usize).min(65536)) };
    let s = String::from_utf16_lossy(slice);
    let bytes = s.as_bytes();
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = GB_STD_OUTPUT_HANDLE;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = bytes.as_ptr() as u64;
    args[6] = bytes.len() as u64;
    let _ = invoke_kernel_nt_syscall(NT_SSN_WRITE_FILE, args);
    if !written.is_null() {
        unsafe { *written = chars };
    }
    1
}

unsafe extern "win64" fn w32_query_performance_frequency(out: *mut i64) -> i32 {
    if !out.is_null() {
        unsafe { *out = 10_000_000 };
    }
    1
}

unsafe extern "win64" fn w32_get_system_info(out: *mut u8) {
    if out.is_null() {
        return;
    }
    let ncpu = crate::runtime::host_cpu_count();
    let mask = crate::runtime::host_cpu_affinity_mask();
    unsafe {
        ptr::write_bytes(out, 0, 48);
        ptr::copy_nonoverlapping(9u16.to_le_bytes().as_ptr(), out, 2); // PROCESSOR_ARCHITECTURE_AMD64
        ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(0x10000u64.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(0x7FFF_FFFE_FFFFu64.to_le_bytes().as_ptr(), out.add(16), 8);
        ptr::copy_nonoverlapping(mask.to_le_bytes().as_ptr(), out.add(24), 8);
        ptr::copy_nonoverlapping(ncpu.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), out.add(40), 4);
    }
}

unsafe extern "win64" fn w32_global_memory_status_ex(out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let mem = crate::runtime::host_mem_info();
    let load_pct = mem
        .total_bytes
        .saturating_sub(mem.available_bytes)
        .saturating_mul(100)
        .checked_div(mem.total_bytes)
        .unwrap_or(0)
        .min(100) as u32;
    let avail_page = mem.commit_limit_bytes.saturating_sub(mem.committed_bytes);
    unsafe {
        ptr::write_bytes(out, 0, 64);
        ptr::copy_nonoverlapping(64u32.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(load_pct.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(mem.total_bytes.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(mem.available_bytes.to_le_bytes().as_ptr(), out.add(16), 8);
        ptr::copy_nonoverlapping(
            mem.commit_limit_bytes.to_le_bytes().as_ptr(),
            out.add(24),
            8,
        );
        ptr::copy_nonoverlapping(avail_page.to_le_bytes().as_ptr(), out.add(32), 8);
    }
    1
}

unsafe extern "win64" fn w32_get_version_ex_a(out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(10u32.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), out.add(8), 4);
        ptr::copy_nonoverlapping(26300u32.to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping(2u32.to_le_bytes().as_ptr(), out.add(16), 4);
    }
    1
}

extern "win64" fn w32_get_module_handle_a(name: *const u8) -> *mut c_void {
    let _g = SudGuard::enter();
    if name.is_null() {
        return MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void;
    }
    let s = unsafe { read_ansi_cstr(name, 256) };
    dyn_find_loaded_module(&s).unwrap_or(0) as usize as *mut c_void
}

unsafe extern "win64" fn w32_get_module_handle_ex_w(
    flags: u32,
    name: *const u16,
    out: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let h = if (flags & 4) != 0 || name.is_null() {
        MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void
    } else {
        let s = unsafe { read_wide_cstr(name, 256) };
        dyn_find_loaded_module(&s).unwrap_or(0) as usize as *mut c_void
    };
    if !out.is_null() {
        unsafe { *out = h };
    }
    i32::from(!h.is_null())
}

unsafe extern "win64" fn w32_get_module_handle_ex_a(
    flags: u32,
    name: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let h = if (flags & 4) != 0 || name.is_null() {
        MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void
    } else {
        let s = unsafe { read_ansi_cstr(name, 256) };
        dyn_find_loaded_module(&s).unwrap_or(0) as usize as *mut c_void
    };
    if !out.is_null() {
        unsafe { *out = h };
    }
    i32::from(!h.is_null())
}

unsafe extern "win64" fn w32_get_module_file_name_w(
    _hmod: *mut c_void,
    buf: *mut u16,
    size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let path = MAIN_EXE_PATH
        .lock()
        .map(|s| linux_path_to_win(&s))
        .unwrap_or_else(|_| "Z:\\app.exe".into());
    unsafe { write_wide_cstr(buf, size as usize, &path) as u32 }
}

unsafe extern "win64" fn w32_get_module_file_name_a(
    _hmod: *mut c_void,
    buf: *mut u8,
    size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let path = MAIN_EXE_PATH
        .lock()
        .map(|s| linux_path_to_win(&s))
        .unwrap_or_else(|_| "Z:\\app.exe".into());
    unsafe { write_ansi_cstr(buf, size as usize, &path) as u32 }
}

unsafe extern "win64" fn w32_load_library_a(name: *const u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 512) };
    let _ = writeln!(std::io::stderr(), "[gbexec] LoadLibraryA('{s}')");
    dyn_load_library(&s).unwrap_or(0) as usize as *mut c_void
}

unsafe extern "win64" fn w32_load_library_w(name: *const u16) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(name, 512) };
    let _ = writeln!(std::io::stderr(), "[gbexec] LoadLibraryW('{s}')");
    dyn_load_library(&s).unwrap_or(0) as usize as *mut c_void
}

unsafe extern "win64" fn w32_load_library_ex_a(
    name: *const u8,
    _file: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    unsafe { w32_load_library_a(name) }
}

unsafe extern "win64" fn w32_load_library_ex_w(
    name: *const u16,
    _file: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    unsafe { w32_load_library_w(name) }
}

unsafe extern "win64" fn w32_get_proc_address(hmod: *mut c_void, sym: *const u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let name = if (sym as usize) < 0x10000 {
        format!("#{}", sym as u16)
    } else {
        unsafe { read_ansi_cstr(sym, 256) }
    };
    dyn_get_proc_address(hmod as u64, &name).unwrap_or(0) as usize as *mut c_void
}

fn win_path_to_linux(p: &str) -> String {
    let mut s = p.trim();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest;
    }
    if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s = &s[2..];
    }
    let raw = s.replace('\\', "/");
    if raw.is_empty() || Path::new(&raw).exists() {
        return raw;
    }
    // Case-insensitive path lookup on Linux for Windows filenames (e.g. SteamUI.dll vs steamui.dll)
    let is_abs = raw.starts_with('/');
    let mut cur = std::path::PathBuf::from(if is_abs { "/" } else { "." });
    for comp in raw.split('/').filter(|c| !c.is_empty() && *c != ".") {
        let exact = cur.join(comp);
        if exact.exists() {
            cur = exact;
            continue;
        }
        let mut matched = None;
        if let Ok(rd) = std::fs::read_dir(&cur) {
            for ent in rd.flatten() {
                if let Some(name) = ent.file_name().to_str()
                    && name.eq_ignore_ascii_case(comp)
                {
                    matched = Some(ent.path());
                    break;
                }
            }
        }
        cur = matched.unwrap_or(exact);
    }
    let out = cur.to_string_lossy().into_owned();
    if !is_abs {
        out.strip_prefix("./").unwrap_or(&out).to_string()
    } else {
        out
    }
}

unsafe extern "win64" fn w32_create_file_w(
    path: *const u16,
    access: u32,
    share: u32,
    sec: *mut c_void,
    disp: u32,
    flags: u32,
    tmpl: *mut c_void,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(path, 512) };
    let mut cbytes = s.into_bytes();
    cbytes.push(0);
    unsafe { w32_create_file_a(cbytes.as_ptr(), access, share, sec, disp, flags, tmpl) }
}

unsafe extern "win64" fn w32_get_current_directory_w(len: u32, buf: *mut u16) -> u32 {
    let _g = SudGuard::enter();
    let cur = std::env::current_dir()
        .map(|p| linux_path_to_win(&p.display().to_string()))
        .unwrap_or_else(|_| "Z:\\tmp".into());
    unsafe { write_wide_cstr(buf, len as usize, &cur) as u32 }
}

unsafe extern "win64" fn w32_get_current_directory_a(len: u32, buf: *mut u8) -> u32 {
    let _g = SudGuard::enter();
    let cur = std::env::current_dir()
        .map(|p| linux_path_to_win(&p.display().to_string()))
        .unwrap_or_else(|_| "Z:\\tmp".into());
    unsafe { write_ansi_cstr(buf, len as usize, &cur) as u32 }
}

unsafe extern "win64" fn w32_set_current_directory_w(path: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let raw = unsafe { read_wide_cstr(path, 512) };
    let linux = win_path_to_linux(&raw);
    let ok = std::env::set_current_dir(Path::new(&linux)).is_ok();
    if crate::runtime::ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] SetCurrentDirectoryW('{raw}' -> '{linux}') = {ok}"
        );
    }
    if ok {
        1
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        0
    }
}

unsafe extern "win64" fn w32_set_current_directory_a(path: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let raw = unsafe { read_ansi_cstr(path, 512) };
    let linux = win_path_to_linux(&raw);
    let ok = std::env::set_current_dir(Path::new(&linux)).is_ok();
    if crate::runtime::ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] SetCurrentDirectoryA('{raw}' -> '{linux}') = {ok}"
        );
    }
    if ok {
        1
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        0
    }
}

unsafe extern "win64" fn w32_set_environment_variable_w(name: *const u16, val: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let k = unsafe { read_wide_cstr(name, 256) };
    if k.is_empty() {
        return 0;
    }
    if k.contains('=') {
        // Windows per-drive cwd variables (e.g. "=Z:") contain '=' which POSIX setenv rejects.
        if let Ok(mut g) = EXTRA_ENV.lock() {
            let map = g.get_or_insert_with(HashMap::new);
            if val.is_null() {
                map.remove(&k);
            } else {
                map.insert(k, unsafe { read_wide_cstr(val, 2048) });
            }
        }
        return 1;
    }
    if val.is_null() {
        unsafe { std::env::remove_var(&k) };
    } else {
        let v = unsafe { read_wide_cstr(val, 2048) };
        unsafe { std::env::set_var(&k, &v) };
    }
    1
}

unsafe extern "win64" fn w32_set_environment_variable_a(name: *const u8, val: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let k = unsafe { read_ansi_cstr(name, 256) };
    if k.is_empty() {
        return 0;
    }
    if k.contains('=') {
        if let Ok(mut g) = EXTRA_ENV.lock() {
            let map = g.get_or_insert_with(HashMap::new);
            if val.is_null() {
                map.remove(&k);
            } else {
                map.insert(k, unsafe { read_ansi_cstr(val, 2048) });
            }
        }
        return 1;
    }
    if val.is_null() {
        unsafe { std::env::remove_var(&k) };
    } else {
        let v = unsafe { read_ansi_cstr(val, 2048) };
        unsafe { std::env::set_var(&k, &v) };
    }
    1
}

unsafe extern "win64" fn w32_create_directory_w(path: *const u16, _sec: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let linux = win_path_to_linux(&unsafe { read_wide_cstr(path, 512) });
    match std::fs::create_dir_all(Path::new(&linux)) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

unsafe extern "win64" fn w32_create_directory_a(path: *const u8, _sec: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let linux = win_path_to_linux(&unsafe { read_ansi_cstr(path, 512) });
    match std::fs::create_dir_all(Path::new(&linux)) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

unsafe extern "win64" fn w32_get_temp_path_w(len: u32, buf: *mut u16) -> u32 {
    let _g = SudGuard::enter();
    unsafe { write_wide_cstr(buf, len as usize, "Z:\\tmp\\") as u32 }
}

unsafe extern "win64" fn w32_get_temp_path_a(len: u32, buf: *mut u8) -> u32 {
    let _g = SudGuard::enter();
    unsafe { write_ansi_cstr(buf, len as usize, "Z:\\tmp\\") as u32 }
}

unsafe extern "win64" fn w32_get_environment_variable_a(
    name: *const u8,
    buf: *mut u8,
    size: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let key = unsafe { read_ansi_cstr(name, 256) };
    match std::env::var(&key) {
        Ok(val) => {
            let needed = val.len() as u32;
            if buf.is_null() || size <= needed {
                return needed + 1;
            }
            unsafe { write_ansi_cstr(buf, size as usize, &val) as u32 }
        }
        Err(_) => {
            set_last_error(ERROR_ENVVAR_NOT_FOUND);
            0
        }
    }
}

fn create_event_common(
    manual_reset: bool,
    initial_state: bool,
    name: Option<String>,
) -> *mut c_void {
    if let Some(ref n) = name
        && let Some(existing) = find_named_sync_handle(n)
    {
        set_last_error(ERROR_ALREADY_EXISTS);
        return existing as usize as *mut c_void;
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::Event {
        manual_reset,
        signaled: initial_state,
        name,
    })
}

unsafe extern "win64" fn w32_create_event_a(
    _sec: *mut c_void,
    manual: i32,
    initial: i32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_ansi_cstr(name, 256) })
    };
    create_event_common(manual != 0, initial != 0, nm)
}

unsafe extern "win64" fn w32_create_event_w(
    _sec: *mut c_void,
    manual: i32,
    initial: i32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_wide_cstr(name, 256) })
    };
    create_event_common(manual != 0, initial != 0, nm)
}

unsafe extern "win64" fn w32_open_event_a(
    _access: u32,
    _inherit: i32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = unsafe { read_ansi_cstr(name, 256) };
    if let Some(h) = find_named_sync_handle(&nm) {
        h as usize as *mut c_void
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        ptr::null_mut()
    }
}

unsafe extern "win64" fn w32_open_event_w(
    _access: u32,
    _inherit: i32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = unsafe { read_wide_cstr(name, 256) };
    if let Some(h) = find_named_sync_handle(&nm) {
        h as usize as *mut c_void
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        ptr::null_mut()
    }
}

extern "win64" fn w32_set_event(h: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut g) = SYNC_OBJS.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(SyncObj::Event { signaled, .. }) = tbl.objs.get_mut(&(h as u64))
    {
        *signaled = true;
        return 1;
    }
    0
}

extern "win64" fn w32_reset_event(h: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut g) = SYNC_OBJS.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(SyncObj::Event { signaled, .. }) = tbl.objs.get_mut(&(h as u64))
    {
        *signaled = false;
        return 1;
    }
    0
}

unsafe extern "win64" fn w32_create_mutex_a(
    _sec: *mut c_void,
    _owner: i32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_ansi_cstr(name, 256) })
    };
    if let Some(ref n) = nm
        && let Some(existing) = find_named_sync_handle(n)
    {
        set_last_error(ERROR_ALREADY_EXISTS);
        return existing as usize as *mut c_void;
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::Mutex { name: nm })
}

unsafe extern "win64" fn w32_create_mutex_w(
    _sec: *mut c_void,
    _owner: i32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_wide_cstr(name, 256) })
    };
    if let Some(ref n) = nm
        && let Some(existing) = find_named_sync_handle(n)
    {
        set_last_error(ERROR_ALREADY_EXISTS);
        return existing as usize as *mut c_void;
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::Mutex { name: nm })
}

extern "win64" fn w32_wait_for_single_object(h: *mut c_void, timeout_ms: u32) -> u32 {
    let _g = SudGuard::enter();
    let raw = h as u64;
    if timeout_ms > 50
        && crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && WAIT_TRACE_CNT.fetch_add(1, Ordering::Relaxed) < 30
    {
        eprintln!(
            "[gbexec-wait] WFSO(tid={}, h={raw:#x}, ms={timeout_ms})",
            w32_get_current_thread_id()
        );
    }
    if (THREAD_HANDLE_BASE..FIND_HANDLE_BASE).contains(&raw) {
        let waiter = THREAD_TBL
            .lock()
            .ok()
            .and_then(|g| g.as_ref()?.threads.get(&raw).cloned());
        if let Some(w) = waiter {
            let (lock, cvar) = &*w;
            if let Ok(mut guard) = lock.lock() {
                if guard.is_some() {
                    return WAIT_OBJECT_0;
                }
                if timeout_ms == 0 {
                    return WAIT_TIMEOUT;
                }
                let dur = if timeout_ms == u32::MAX {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(timeout_ms.min(5000) as u64)
                };
                if let Ok((g2, _)) = cvar.wait_timeout_while(guard, dur, |v| v.is_none()) {
                    guard = g2;
                    return if guard.is_some() {
                        WAIT_OBJECT_0
                    } else {
                        WAIT_TIMEOUT
                    };
                }
            }
        }
        return WAIT_OBJECT_0;
    }
    let deadline = if timeout_ms == u32::MAX {
        std::time::Instant::now() + Duration::from_secs(10)
    } else {
        std::time::Instant::now() + Duration::from_millis(timeout_ms as u64)
    };
    loop {
        if let Ok(mut g) = SYNC_OBJS.lock()
            && let Some(tbl) = g.as_mut()
            && let Some(obj) = tbl.objs.get_mut(&raw)
        {
            match obj {
                SyncObj::Event {
                    manual_reset,
                    signaled,
                    ..
                } => {
                    if *signaled {
                        if !*manual_reset {
                            *signaled = false;
                        }
                        return WAIT_OBJECT_0;
                    }
                }
                SyncObj::Semaphore { count, .. } => {
                    if *count > 0 {
                        *count -= 1;
                        return WAIT_OBJECT_0;
                    }
                }
                SyncObj::Mutex { .. } | SyncObj::Iocp { .. } | SyncObj::FileMapping { .. } => {
                    return WAIT_OBJECT_0;
                }
            }
        } else {
            return WAIT_FAILED;
        }
        if timeout_ms == 0 || std::time::Instant::now() >= deadline {
            return WAIT_TIMEOUT;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

static WAIT_TRACE_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

unsafe extern "win64" fn w32_wait_for_multiple_objects(
    count: u32,
    handles: *const *mut c_void,
    wait_all: i32,
    timeout_ms: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if count == 0 || handles.is_null() {
        return WAIT_FAILED;
    }
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && WAIT_TRACE_CNT.fetch_add(1, Ordering::Relaxed) < 30
    {
        let mut hs = Vec::new();
        for i in 0..count.min(8) {
            hs.push(format!("{:#x}", unsafe { *handles.add(i as usize) } as u64));
        }
        eprintln!(
            "[gbexec-wait] WFMO(tid={}, n={count}, all={wait_all}, ms={timeout_ms}, hs=[{}])",
            w32_get_current_thread_id(),
            hs.join(",")
        );
    }
    let deadline = if timeout_ms == u32::MAX {
        std::time::Instant::now() + Duration::from_secs(10)
    } else {
        std::time::Instant::now() + Duration::from_millis(timeout_ms as u64)
    };
    loop {
        if wait_all != 0 {
            let mut all_ready = true;
            for i in 0..count {
                let h = unsafe { *handles.add(i as usize) };
                if w32_wait_for_single_object(h, 0) != WAIT_OBJECT_0 {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                return WAIT_OBJECT_0;
            }
        } else {
            for i in 0..count {
                let h = unsafe { *handles.add(i as usize) };
                if w32_wait_for_single_object(h, 0) == WAIT_OBJECT_0 {
                    return WAIT_OBJECT_0 + i;
                }
            }
        }
        if timeout_ms == 0 || std::time::Instant::now() >= deadline {
            return WAIT_TIMEOUT;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

type CondVarEntry = Arc<(Mutex<u64>, Condvar)>;
static COND_VARS: Mutex<Option<HashMap<usize, CondVarEntry>>> = Mutex::new(None);

fn get_cond_var(addr: usize) -> CondVarEntry {
    let mut g = COND_VARS.lock().unwrap();
    let map = g.get_or_insert_with(HashMap::new);
    map.entry(addr)
        .or_insert_with(|| Arc::new((Mutex::new(0u64), Condvar::new())))
        .clone()
}

extern "win64" fn w32_sleep_condition_variable_srw(
    cv: *mut c_void,
    srw: *mut c_void,
    timeout_ms: u32,
    flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if cv.is_null() {
        set_last_error(87);
        return 0;
    }
    let entry = get_cond_var(cv as usize);
    let (lock, cvar) = &*entry;
    let Ok(guard) = lock.lock() else {
        return 0;
    };
    let start_gen = *guard;
    // Release the associated SRWLock while holding the condvar mutex so no wakeup can be lost
    if !srw.is_null() {
        if (flags & 1) != 0 {
            w32_release_srw_shared(srw);
        } else {
            w32_release_srw_exclusive(srw);
        }
    }
    let res = if timeout_ms == 0 {
        set_last_error(1460);
        0
    } else {
        let dur = if timeout_ms == u32::MAX {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(timeout_ms as u64)
        };
        match cvar.wait_timeout_while(guard, dur, |g| *g == start_gen) {
            Ok((g2, _)) if *g2 != start_gen => 1,
            _ => {
                set_last_error(1460); // ERROR_TIMEOUT
                0
            }
        }
    };
    if !srw.is_null() {
        if (flags & 1) != 0 {
            w32_acquire_srw_shared(srw);
        } else {
            w32_acquire_srw_exclusive(srw);
        }
    }
    res
}

extern "win64" fn w32_wake_condition_variable(cv: *mut c_void) {
    let _g = SudGuard::enter();
    if cv.is_null() {
        return;
    }
    let entry = get_cond_var(cv as usize);
    let (lock, cvar) = &*entry;
    if let Ok(mut g) = lock.lock() {
        *g = g.wrapping_add(1);
        cvar.notify_one();
    }
}

extern "win64" fn w32_wake_all_condition_variable(cv: *mut c_void) {
    let _g = SudGuard::enter();
    if cv.is_null() {
        return;
    }
    let entry = get_cond_var(cv as usize);
    let (lock, cvar) = &*entry;
    if let Ok(mut g) = lock.lock() {
        *g = g.wrapping_add(1);
        cvar.notify_all();
    }
}

extern "win64" fn w32_create_iocp(
    file: *mut c_void,
    existing: *mut c_void,
    key: usize,
    _threads: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && WAIT_TRACE_CNT.fetch_add(1, Ordering::Relaxed) < 30
    {
        eprintln!(
            "[gbexec-wait] CreateIOCP(tid={}, file={:#x}, existing={:#x}, key={:#x})",
            w32_get_current_thread_id(),
            file as u64,
            existing as u64,
            key
        );
    }
    if !existing.is_null() {
        return existing;
    }
    alloc_sync_handle(SyncObj::Iocp {
        queue: std::collections::VecDeque::new(),
    })
}

extern "win64" fn w32_post_queued_completion_status(
    h_iocp: *mut c_void,
    bytes: u32,
    key: usize,
    ovl: u64,
) -> i32 {
    let _g = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-iocp] PQCS(h={:#x}, bytes={bytes}, key={key:#x}, ovl={ovl:#x})",
            h_iocp as u64
        );
    }
    if let Ok(mut g) = SYNC_OBJS.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(SyncObj::Iocp { queue }) = tbl.objs.get_mut(&(h_iocp as u64))
    {
        queue.push_back((bytes, key, ovl));
        return 1;
    }
    0
}

unsafe extern "win64" fn w32_get_queued_completion_status(
    h_iocp: *mut c_void,
    out_bytes: *mut u32,
    out_key: *mut usize,
    out_ovl: *mut u64,
    timeout_ms: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let deadline = if timeout_ms == u32::MAX {
        std::time::Instant::now() + Duration::from_secs(5)
    } else {
        std::time::Instant::now() + Duration::from_millis(timeout_ms as u64)
    };
    loop {
        if let Ok(mut g) = SYNC_OBJS.lock()
            && let Some(tbl) = g.as_mut()
            && let Some(SyncObj::Iocp { queue }) = tbl.objs.get_mut(&(h_iocp as u64))
            && let Some((b, k, o)) = queue.pop_front()
        {
            if !out_bytes.is_null() {
                unsafe { *out_bytes = b };
            }
            if !out_key.is_null() {
                unsafe { *out_key = k };
            }
            if !out_ovl.is_null() {
                unsafe { *out_ovl = o };
            }
            return 1;
        }
        if timeout_ms == 0 || std::time::Instant::now() >= deadline {
            set_last_error(258); // WAIT_TIMEOUT
            return 0;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[repr(C)]
struct OverlappedEntry {
    key: usize,
    ovl: u64,
    internal: usize,
    bytes: u32,
    _pad: u32,
}

unsafe extern "win64" fn w32_get_queued_completion_status_ex(
    h_iocp: *mut c_void,
    entries: *mut OverlappedEntry,
    count: u32,
    removed_out: *mut u32,
    timeout_ms: u32,
    _alertable: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if entries.is_null() || count == 0 || removed_out.is_null() {
        return 0;
    }
    let mut b = 0u32;
    let mut k = 0usize;
    let mut o = 0u64;
    if unsafe { w32_get_queued_completion_status(h_iocp, &mut b, &mut k, &mut o, timeout_ms) } != 0
    {
        unsafe {
            *entries = OverlappedEntry {
                key: k,
                ovl: o,
                internal: 0,
                bytes: b,
                _pad: 0,
            };
            *removed_out = 1;
        }
        1
    } else {
        unsafe { *removed_out = 0 };
        0
    }
}

unsafe extern "win64" fn w32_create_semaphore_a(
    _sec: *mut c_void,
    init: i32,
    max: i32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_ansi_cstr(name, 256) })
    };
    if let Some(ref n) = nm
        && let Some(existing) = find_named_sync_handle(n)
    {
        set_last_error(ERROR_ALREADY_EXISTS);
        return existing as usize as *mut c_void;
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::Semaphore {
        count: init.max(0),
        max: max.max(1),
        name: nm,
    })
}

unsafe extern "win64" fn w32_create_semaphore_w(
    _sec: *mut c_void,
    init: i32,
    max: i32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_wide_cstr(name, 256) })
    };
    if let Some(ref n) = nm
        && let Some(existing) = find_named_sync_handle(n)
    {
        set_last_error(ERROR_ALREADY_EXISTS);
        return existing as usize as *mut c_void;
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::Semaphore {
        count: init.max(0),
        max: max.max(1),
        name: nm,
    })
}

unsafe extern "win64" fn w32_release_semaphore(
    h: *mut c_void,
    rel: i32,
    prev_out: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut g) = SYNC_OBJS.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(SyncObj::Semaphore { count, max, .. }) = tbl.objs.get_mut(&(h as u64))
    {
        if !prev_out.is_null() {
            unsafe { *prev_out = *count };
        }
        *count = (*count + rel).min(*max);
        return 1;
    }
    0
}

extern "win64" fn w32_wait_for_single_object_ex(
    h: *mut c_void,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    w32_wait_for_single_object(h, timeout_ms)
}

static MAPPED_VIEWS: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

fn sanitize_shm_name(name: &str) -> String {
    let mut out = String::from("/dev/shm/gb_shm_");
    for ch in name.chars().take(180) {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn create_file_mapping_common(
    hfile: *mut c_void,
    prot: u32,
    max_hi: u32,
    max_lo: u32,
    nm: Option<String>,
) -> *mut c_void {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let req_sz = (((max_hi as u64) << 32) | (max_lo as u64)) as usize;
    let raw_f = hfile as u64;
    let readonly = (prot & 0xFF) == 0x02; // PAGE_READONLY
    if raw_f >= FILE_HANDLE_BASE && raw_f != u64::MAX {
        if let Some(ref n) = nm
            && let Some(existing) = find_named_sync_handle(n)
        {
            set_last_error(ERROR_ALREADY_EXISTS);
            return existing as usize as *mut c_void;
        }
        let info = USER_FILES.lock().ok().and_then(|g| {
            let f = g.as_ref()?.files.get(&raw_f)?;
            let flen = f.metadata().ok()?.len() as usize;
            const SYS_DUP: i64 = 32;
            let dup_fd = unsafe { syscall(SYS_DUP, f.as_raw_fd()) } as i32;
            if dup_fd >= 0 {
                Some((dup_fd, flen))
            } else {
                None
            }
        });
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!(
                "[gbexec-fs] CreateFileMapping(h={raw_f:#x}, prot={prot:#x}, req_sz={req_sz}) -> info={info:?}"
            );
        }
        if let Some((dup_fd, flen)) = info {
            let sz = if req_sz == 0 { flen.max(1) } else { req_sz };
            if !readonly && sz > flen {
                const SYS_FTRUNCATE: i64 = 77;
                let _ = unsafe { syscall(SYS_FTRUNCATE, dup_fd, sz) };
            }
            set_last_error(0);
            return alloc_sync_handle(SyncObj::FileMapping {
                size: sz,
                ptr: 0,
                fd: Some(dup_fd),
                readonly,
                name: nm,
            });
        }
    }

    // Cross-process named shared memory backed by /dev/shm so steam.exe <-> steamwebhelper.exe
    // share real MAP_SHARED memory and observe accurate ERROR_ALREADY_EXISTS semantics.
    if let Some(ref n) = nm
        && !n.is_empty()
    {
        let shm_path = sanitize_shm_name(n);
        let existed = std::path::Path::new(&shm_path).exists();
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&shm_path)
        {
            let cur_len = f.metadata().map(|m| m.len() as usize).unwrap_or(0);
            let sz = if req_sz == 0 {
                cur_len.max(4096)
            } else {
                req_sz.clamp(4096, 128 * 1024 * 1024)
            };
            let fd = f.into_raw_fd();
            if sz > cur_len {
                const SYS_FTRUNCATE: i64 = 77;
                let _ = unsafe { syscall(SYS_FTRUNCATE, fd, sz) };
            }
            set_last_error(if existed { ERROR_ALREADY_EXISTS } else { 0 });
            return alloc_sync_handle(SyncObj::FileMapping {
                size: sz,
                ptr: 0,
                fd: Some(fd),
                readonly,
                name: nm,
            });
        }
    }

    let sz = req_sz.clamp(4096, 128 * 1024 * 1024);
    let mem = heap_alloc(sz, true) as usize;
    if mem == 0 {
        return ptr::null_mut();
    }
    set_last_error(0);
    alloc_sync_handle(SyncObj::FileMapping {
        size: sz,
        ptr: mem,
        fd: None,
        readonly,
        name: nm,
    })
}

fn open_file_mapping_common(acc: u32, nm: &str) -> *mut c_void {
    use std::os::fd::IntoRawFd;
    if let Some(h) = find_named_sync_handle(nm) {
        set_last_error(0);
        return h as usize as *mut c_void;
    }
    let shm_path = sanitize_shm_name(nm);
    let readonly = (acc & 2) == 0;
    let f = if readonly {
        std::fs::OpenOptions::new().read(true).open(&shm_path)
    } else {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&shm_path)
    };
    if let Ok(file) = f {
        let sz = file
            .metadata()
            .map(|m| m.len() as usize)
            .unwrap_or(4096)
            .max(4096);
        let fd = file.into_raw_fd();
        set_last_error(0);
        return alloc_sync_handle(SyncObj::FileMapping {
            size: sz,
            ptr: 0,
            fd: Some(fd),
            readonly,
            name: Some(nm.to_string()),
        });
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

unsafe extern "win64" fn w32_create_file_mapping_a(
    hfile: *mut c_void,
    _sec: *mut c_void,
    prot: u32,
    max_hi: u32,
    max_lo: u32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_ansi_cstr(name, 256) })
    };
    create_file_mapping_common(hfile, prot, max_hi, max_lo, nm)
}

unsafe extern "win64" fn w32_create_file_mapping_w(
    hfile: *mut c_void,
    _sec: *mut c_void,
    prot: u32,
    max_hi: u32,
    max_lo: u32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = if name.is_null() {
        None
    } else {
        Some(unsafe { read_wide_cstr(name, 256) })
    };
    create_file_mapping_common(hfile, prot, max_hi, max_lo, nm)
}

unsafe extern "win64" fn w32_open_file_mapping_a(
    acc: u32,
    _inh: i32,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = unsafe { read_ansi_cstr(name, 256) };
    open_file_mapping_common(acc, &nm)
}

unsafe extern "win64" fn w32_open_file_mapping_w(
    acc: u32,
    _inh: i32,
    name: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let nm = unsafe { read_wide_cstr(name, 256) };
    open_file_mapping_common(acc, &nm)
}

extern "win64" fn w32_map_view_of_file(
    h: *mut c_void,
    acc: u32,
    off_hi: u32,
    off_lo: u32,
    bytes: usize,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let off = (((off_hi as u64) << 32) | (off_lo as u64)) as usize;
    let info = SYNC_OBJS.lock().ok().and_then(|g| {
        if let Some(SyncObj::FileMapping {
            size,
            ptr,
            fd,
            readonly,
            ..
        }) = g.as_ref()?.objs.get(&(h as u64))
        {
            Some((*size, *ptr, *fd, *readonly))
        } else {
            None
        }
    });
    let Some((size, base_ptr, fd_opt, readonly)) = info else {
        return ptr::null_mut();
    };
    if let Some(fd) = fd_opt {
        let len = if bytes == 0 {
            size.saturating_sub(off).max(1)
        } else {
            bytes
        };
        let want_rw = !readonly && ((acc & 2) != 0);
        let prot = if want_rw { 3i32 } else { 1i32 }; // PROT_READ | PROT_WRITE vs PROT_READ
        let flags = if want_rw { 1i32 } else { 2i32 }; // MAP_SHARED vs MAP_PRIVATE
        let mapped =
            unsafe { crate::runtime::mmap(ptr::null_mut(), len, prot, flags, fd, off as i64) };
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!(
                "[gbexec-fs] MapViewOfFile(fd={fd}, len={len}, off={off}, prot={prot}, flags={flags}) -> {mapped:?}"
            );
        }
        if mapped == !0usize as *mut c_void || mapped.is_null() {
            return ptr::null_mut();
        }
        if let Ok(mut vg) = MAPPED_VIEWS.lock() {
            vg.get_or_insert_with(HashMap::new)
                .insert(mapped as usize, len);
        }
        return mapped;
    }
    if off < size {
        (base_ptr + off) as *mut c_void
    } else {
        ptr::null_mut()
    }
}

extern "win64" fn w32_unmap_view_of_file(addr: *const c_void) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut vg) = MAPPED_VIEWS.lock()
        && let Some(map) = vg.as_mut()
        && let Some(len) = map.remove(&(addr as usize))
    {
        unsafe { crate::runtime::munmap(addr as *mut c_void, len) };
    }
    1
}

unsafe extern "win64" fn w32_lstrlen_w(s: *const u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut n = 0i32;
    while n < 65536 && unsafe { *s.add(n as usize) } != 0 {
        n += 1;
    }
    n
}

unsafe extern "win64" fn w32_lstrcmp_a(a: *const u8, b: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let sa = unsafe { read_ansi_cstr(a, 4096) };
    let sb = unsafe { read_ansi_cstr(b, 4096) };
    match sa.cmp(&sb) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

unsafe extern "win64" fn w32_get_file_size(h_file: *mut c_void, out_hi: *mut u32) -> u32 {
    let mut sz: i64 = 0;
    if unsafe { w32_get_file_size_ex(h_file, &mut sz) } != 0 {
        if !out_hi.is_null() {
            unsafe { *out_hi = (sz >> 32) as u32 };
        }
        sz as u32
    } else {
        u32::MAX
    }
}

unsafe extern "win64" fn w32_get_system_dir_w(buf: *mut u16, cap: u32) -> u32 {
    let _g = SudGuard::enter();
    unsafe { write_wide_cstr(buf, cap as usize, "C:\\Windows\\System32") as u32 }
}

unsafe extern "win64" fn w32_expand_env_w(src: *const u16, dst: *mut u16, cap: u32) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(src, 1024) };
    (unsafe { write_wide_cstr(dst, cap as usize, &s) } + 1) as u32
}

unsafe extern "win64" fn w32_get_computer_name_ex_w(
    _fmt: u32,
    buf: *mut u16,
    cap: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if cap.is_null() {
        return 0;
    }
    let mut hbuf = [0u8; 128];
    let _ = unsafe { crate::runtime::gethostname(hbuf.as_mut_ptr(), hbuf.len() - 1) };
    let end = hbuf.iter().position(|&b| b == 0).unwrap_or(hbuf.len());
    let host = core::str::from_utf8(&hbuf[..end]).unwrap_or("linux");
    let n = unsafe { write_wide_cstr(buf, *cap as usize, host) as u32 };
    unsafe { *cap = n };
    1
}

unsafe extern "win64" fn w32_is_wow64_process(_h: *mut c_void, out: *mut i32) -> i32 {
    if !out.is_null() {
        unsafe { *out = 0 }; // Native x86_64
    }
    1
}

extern "win64" fn w32_get_logical_drives() -> u32 {
    (1 << 2) | (1 << 25) // C: and Z:
}

extern "win64" fn w32_get_user_default_lcid() -> u32 {
    0x0409 // en-US
}

unsafe extern "win64" fn w32_query_unbiased_interrupt_time(out: *mut u64) -> i32 {
    if !out.is_null() {
        unsafe { *out = w32_get_tick_count64() * 10_000 };
    }
    1
}

unsafe extern "win64" fn w32_copy_file_w(
    src: *const u16,
    dst: *const u16,
    _fail_exists: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_wide_cstr(src, 512) });
    let d = win_path_to_linux(&unsafe { read_wide_cstr(dst, 512) });
    i32::from(std::fs::copy(Path::new(&s), Path::new(&d)).is_ok())
}

unsafe extern "win64" fn w32_move_file_w(src: *const u16, dst: *const u16) -> i32 {
    unsafe { w32_move_file_ex_w(src, dst, 0) }
}

extern "win64" fn w32_global_size(mem: *mut c_void) -> usize {
    let _g = SudGuard::enter();
    heap_size(mem)
}

unsafe extern "win64" fn w32_get_full_path_name_w(
    name: *const u16,
    buf_len: u32,
    buf: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(name, 512) };
    let full = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s
    } else if s.starts_with('\\') || s.starts_with('/') {
        format!("Z:{}", s.replace('/', "\\"))
    } else {
        let cwd = std::env::current_dir()
            .map(|p| linux_path_to_win(&p.display().to_string()))
            .unwrap_or_else(|_| "Z:\\tmp".into());
        let rel = s.trim_start_matches(".\\").trim_start_matches("./");
        format!("{}\\{}", cwd.trim_end_matches('\\'), rel.replace('/', "\\"))
    };
    let need = full.encode_utf16().count() as u32;
    if buf.is_null() || buf_len == 0 {
        return need + 1;
    }
    let written = unsafe { write_wide_cstr(buf, buf_len as usize, &full) as u32 };
    if !file_part.is_null() {
        let mut last_sep = None;
        for i in 0..(written as usize) {
            let ch = unsafe { *buf.add(i) };
            if ch == b'\\' as u16 || ch == b'/' as u16 {
                last_sep = Some(i);
            }
        }
        unsafe {
            *file_part = match last_sep {
                Some(idx) if idx + 1 < written as usize => buf.add(idx + 1),
                _ => buf,
            };
        }
    }
    written
}

unsafe extern "win64" fn w32_get_file_attributes_w(path: *const u16) -> u32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_wide_cstr(path, 512) });
    match std::fs::metadata(Path::new(&s)) {
        Ok(m) if m.is_dir() => 0x10, // FILE_ATTRIBUTE_DIRECTORY
        Ok(_) => 0x80,               // FILE_ATTRIBUTE_NORMAL
        Err(_) => {
            set_last_error(ERROR_FILE_NOT_FOUND);
            u32::MAX
        }
    }
}

unsafe extern "win64" fn w32_get_file_attributes_ex_w(
    path: *const u16,
    _level: u32,
    out: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let raw_w = unsafe { read_wide_cstr(path, 512) };
    let s = win_path_to_linux(&raw_w);
    match std::fs::metadata(Path::new(&s)) {
        Ok(m) => {
            let ft = meta_filetime(Some(&m)).to_le_bytes();
            let sz = m.len();
            unsafe {
                ptr::write_bytes(out, 0, 36);
                let attr: u32 = if m.is_dir() { 0x10 } else { 0x80 };
                ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
                ptr::copy_nonoverlapping(ft.as_ptr(), out.add(4), 8);
                ptr::copy_nonoverlapping(ft.as_ptr(), out.add(12), 8);
                ptr::copy_nonoverlapping(ft.as_ptr(), out.add(20), 8);
                ptr::copy_nonoverlapping(
                    ((sz >> 32) as u32).to_le_bytes().as_ptr(),
                    out.add(28),
                    4,
                );
                ptr::copy_nonoverlapping((sz as u32).to_le_bytes().as_ptr(), out.add(32), 4);
            }
            1
        }
        Err(_) => {
            set_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    }
}

unsafe extern "win64" fn w32_set_file_pointer(
    h_file: *mut c_void,
    dist_low: i32,
    dist_high: *mut i32,
    method: u32,
) -> u32 {
    use std::io::{Seek, SeekFrom};
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    let hi = if dist_high.is_null() {
        if dist_low < 0 { -1i64 } else { 0i64 }
    } else {
        unsafe { *dist_high as i64 }
    };
    let off = (hi << 32) | (dist_low as u32 as i64);
    if raw >= FILE_HANDLE_BASE
        && let Ok(mut g) = USER_FILES.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(f) = tbl.files.get_mut(&raw)
    {
        let from = match method {
            0 => SeekFrom::Start(off.max(0) as u64),
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => {
                set_last_error(87);
                return u32::MAX;
            }
        };
        if let Ok(pos) = f.seek(from) {
            set_last_error(0);
            if !dist_high.is_null() {
                unsafe { *dist_high = (pos >> 32) as i32 };
            }
            return pos as u32;
        }
        set_last_error(131); // ERROR_NEGATIVE_SEEK
    }
    u32::MAX
}

unsafe extern "win64" fn w32_get_file_size_ex(h_file: *mut c_void, out: *mut i64) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if !out.is_null()
        && raw >= FILE_HANDLE_BASE
        && let Ok(g) = USER_FILES.lock()
        && let Some(tbl) = g.as_ref()
        && let Some(f) = tbl.files.get(&raw)
        && let Ok(meta) = f.metadata()
    {
        unsafe { *out = meta.len() as i64 };
        return 1;
    }
    0
}

unsafe extern "win64" fn w32_get_file_attributes_a(path: *const u8) -> u32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_ansi_cstr(path, 512) });
    match std::fs::metadata(Path::new(&s)) {
        Ok(m) if m.is_dir() => 0x10,
        Ok(_) => 0x80,
        Err(_) => {
            set_last_error(ERROR_FILE_NOT_FOUND);
            u32::MAX
        }
    }
}

unsafe extern "win64" fn w32_virtual_protect(
    addr: *mut c_void,
    size: usize,
    new_prot: u32,
    old_prot: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    let base = addr as u64;
    let sz = size as u64;
    let mut args = [0u64; 11];
    args[1] = (&base as *const u64) as u64;
    args[2] = (&sz as *const u64) as u64;
    args[3] = new_prot as u64;
    args[4] = old_prot as u64;
    i32::from(nt_success(unsafe { handle_nt_protect_vm(&args) }))
}

extern "win64" fn w32_get_current_thread() -> *mut c_void {
    (!1usize) as *mut c_void
}

extern "win64" fn w32_mul_div(n: i32, num: i32, den: i32) -> i32 {
    if den == 0 {
        -1
    } else {
        (((n as i64) * (num as i64)) / (den as i64)) as i32
    }
}

/* ---------------- Complete Batched Win32 Subsystems ---------------- */

unsafe extern "win64" fn w32_create_thread(
    _sec: *mut c_void,
    _stack: usize,
    start: *mut c_void,
    param: *mut c_void,
    flags: u32,
    out_tid: *mut u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let suspended = (flags & 0x4) != 0; // CREATE_SUSPENDED
    if let Some((h, tid)) =
        crate::runtime::spawn_win32_thread(start as u64, param as u64, suspended)
    {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!(
                "[gbexec-thr] CreateThread(start=0x{:x}, param=0x{:x}, susp={suspended}) -> h=0x{:x} tid={tid}",
                start as u64, param as u64, h
            );
        }
        if !out_tid.is_null() {
            unsafe { *out_tid = tid };
        }
        return h as usize as *mut c_void;
    }
    ptr::null_mut()
}

extern "win64" fn w32_open_thread(_access: u32, _inherit: i32, tid: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    let waiter = THREAD_TBL.lock().ok().and_then(|g| {
        let tbl = g.as_ref()?;
        let w = tbl.tid_to_waiter.get(&tid)?.clone();
        // Only return a handle if the thread hasn't exited yet
        let alive = w.0.lock().ok().is_some_and(|v| v.is_none());
        if alive { Some(w) } else { None }
    });
    if let Some(w) = waiter {
        let dummy_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let dup_h = register_thread_waiter(w, dummy_gate);
        return dup_h as usize as *mut c_void;
    }
    ptr::null_mut()
}

extern "win64" fn w32_resume_thread(h: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let gate = THREAD_TBL
        .lock()
        .ok()
        .and_then(|g| g.as_ref()?.gates.get(&(h as u64)).cloned());
    if let Some(gt) = gate {
        let (lock, cvar) = &*gt;
        if let Ok(mut s) = lock.lock() {
            let prev = u32::from(*s);
            *s = false;
            cvar.notify_all();
            return prev;
        }
    }
    0
}

unsafe extern "win64" fn w32_get_exit_code_thread(h: *mut c_void, out: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    let raw = h as u64;
    if !out.is_null() {
        let code = THREAD_TBL
            .lock()
            .ok()
            .and_then(|g| g.as_ref()?.threads.get(&raw).cloned())
            .and_then(|w| *w.0.lock().ok()?)
            .unwrap_or(259); // STILL_ACTIVE
        unsafe { *out = code };
    }
    1
}

unsafe extern "win64" fn w32_find_first_file_w(pattern: *const u16, out: *mut u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let invalid = !0usize as *mut c_void;
    if pattern.is_null() || out.is_null() {
        return invalid;
    }
    let linux = win_path_to_linux(&unsafe { read_wide_cstr(pattern, 512) });
    let p = Path::new(&linux);
    let dir = p.parent().unwrap_or_else(|| Path::new("."));
    let dir_use = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mask = p.file_name().and_then(|s| s.to_str()).unwrap_or("*");
    let Ok(rd) = std::fs::read_dir(dir_use) else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return invalid;
    };
    let mut entries = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if wildcard_match(mask, &name) {
            let meta = ent.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let sz = meta.as_ref().map_or(0, |m| m.len());
            let ft = meta_filetime(meta.as_ref());
            entries.push((name, is_dir, sz, ft));
        }
    }
    if entries.is_empty() {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return invalid;
    }
    unsafe { write_find_data_w(out, &entries[0].0, entries[0].1, entries[0].2, entries[0].3) };
    let mut g = FIND_TBL.lock().unwrap();
    let tbl = g.get_or_insert_with(|| FindTable {
        next: FIND_HANDLE_BASE,
        searches: HashMap::new(),
    });
    let h = tbl.next;
    tbl.next += 4;
    tbl.searches.insert(h, FindState { entries, cursor: 1 });
    h as usize as *mut c_void
}

unsafe extern "win64" fn w32_find_first_file_ex_w(
    pattern: *const u16,
    _info: u32,
    out: *mut u8,
    _op: u32,
    _filter: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    unsafe { w32_find_first_file_w(pattern, out) }
}

unsafe extern "win64" fn w32_find_next_file_w(h: *mut c_void, out: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    if let Ok(mut g) = FIND_TBL.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(st) = tbl.searches.get_mut(&(h as u64))
        && st.cursor < st.entries.len()
    {
        let (ref name, is_dir, sz, ft) = st.entries[st.cursor];
        unsafe { write_find_data_w(out, name, is_dir, sz, ft) };
        st.cursor += 1;
        return 1;
    }
    set_last_error(18); // ERROR_NO_MORE_FILES
    0
}

extern "win64" fn w32_find_close(h: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut g) = FIND_TBL.lock()
        && let Some(tbl) = g.as_mut()
    {
        return i32::from(tbl.searches.remove(&(h as u64)).is_some());
    }
    1
}

unsafe extern "win64" fn w32_delete_file_w(path: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let linux = win_path_to_linux(&unsafe { read_wide_cstr(path, 512) });
    if std::fs::remove_file(Path::new(&linux)).is_ok() {
        1
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        0
    }
}

unsafe extern "win64" fn w32_remove_directory_w(path: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let linux = win_path_to_linux(&unsafe { read_wide_cstr(path, 512) });
    i32::from(std::fs::remove_dir(Path::new(&linux)).is_ok())
}

unsafe extern "win64" fn w32_remove_directory_a(path: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let linux = win_path_to_linux(&unsafe { read_ansi_cstr(path, 512) });
    i32::from(std::fs::remove_dir(Path::new(&linux)).is_ok())
}

unsafe extern "win64" fn w32_delete_file_transacted_w(path: *const u16, _tx: *mut c_void) -> i32 {
    unsafe { w32_delete_file_w(path) }
}

unsafe extern "win64" fn w32_move_file_transacted_w(
    src: *const u16,
    dst: *const u16,
    _prog: *mut c_void,
    _data: *mut c_void,
    flags: u32,
    _tx: *mut c_void,
) -> i32 {
    unsafe { w32_move_file_ex_w(src, dst, flags) }
}

unsafe extern "win64" fn w32_move_file_ex_w(src: *const u16, dst: *const u16, _flags: u32) -> i32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_wide_cstr(src, 512) });
    let d = win_path_to_linux(&unsafe { read_wide_cstr(dst, 512) });
    let ok = std::fs::rename(Path::new(&s), Path::new(&d)).is_ok();
    i32::from(ok)
}

unsafe extern "win64" fn w32_copy_file_ex_w(
    src: *const u16,
    dst: *const u16,
    _prog: *mut c_void,
    _data: *mut c_void,
    _cancel: *mut i32,
    _flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_wide_cstr(src, 512) });
    let d = win_path_to_linux(&unsafe { read_wide_cstr(dst, 512) });
    i32::from(std::fs::copy(Path::new(&s), Path::new(&d)).is_ok())
}

unsafe extern "win64" fn w32_set_file_pointer_ex(
    h_file: *mut c_void,
    dist: i64,
    new_pos: *mut i64,
    method: u32,
) -> i32 {
    use std::io::{Seek, SeekFrom};
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if raw >= FILE_HANDLE_BASE
        && let Ok(mut g) = USER_FILES.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(f) = tbl.files.get_mut(&raw)
    {
        let from = match method {
            0 => SeekFrom::Start(dist.max(0) as u64),
            1 => SeekFrom::Current(dist),
            2 => SeekFrom::End(dist),
            _ => {
                set_last_error(87);
                return 0;
            }
        };
        if let Ok(pos) = f.seek(from) {
            set_last_error(0);
            if !new_pos.is_null() {
                unsafe { *new_pos = pos as i64 };
            }
            return 1;
        }
        set_last_error(131); // ERROR_NEGATIVE_SEEK
    }
    0
}

extern "win64" fn w32_set_end_of_file(h_file: *mut c_void) -> i32 {
    use std::io::Seek;
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if raw >= FILE_HANDLE_BASE
        && let Ok(mut g) = USER_FILES.lock()
        && let Some(tbl) = g.as_mut()
        && let Some(f) = tbl.files.get_mut(&raw)
        && let Ok(pos) = f.stream_position()
    {
        return i32::from(f.set_len(pos).is_ok());
    }
    0
}

unsafe extern "win64" fn w32_get_file_info_by_handle(h_file: *mut c_void, out: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if !out.is_null()
        && raw >= FILE_HANDLE_BASE
        && let Ok(g) = USER_FILES.lock()
        && let Some(tbl) = g.as_ref()
        && let Some(f) = tbl.files.get(&raw)
        && let Ok(m) = f.metadata()
    {
        let ft = meta_filetime(Some(&m)).to_le_bytes();
        unsafe {
            ptr::write_bytes(out, 0, 52);
            let attr: u32 = if m.is_dir() { 0x10 } else { 0x80 };
            let sz = m.len();
            ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
            ptr::copy_nonoverlapping(ft.as_ptr(), out.add(4), 8);
            ptr::copy_nonoverlapping(ft.as_ptr(), out.add(12), 8);
            ptr::copy_nonoverlapping(ft.as_ptr(), out.add(20), 8);
            ptr::copy_nonoverlapping(((sz >> 32) as u32).to_le_bytes().as_ptr(), out.add(32), 4);
            ptr::copy_nonoverlapping((sz as u32).to_le_bytes().as_ptr(), out.add(36), 4);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(40), 4);
        }
        return 1;
    }
    0
}

unsafe extern "win64" fn w32_get_disk_free_space_ex_w(
    _dir: *const u16,
    free_avail: *mut u64,
    total_bytes: *mut u64,
    total_free: *mut u64,
) -> i32 {
    let free: u64 = 64 * 1024 * 1024 * 1024;
    let total: u64 = 128 * 1024 * 1024 * 1024;
    unsafe {
        if !free_avail.is_null() {
            *free_avail = free;
        }
        if !total_bytes.is_null() {
            *total_bytes = total;
        }
        if !total_free.is_null() {
            *total_free = free;
        }
    }
    1
}

extern "win64" fn w32_get_drive_type_w(_root: *const u16) -> u32 {
    3 // DRIVE_FIXED
}

unsafe extern "win64" fn w32_get_time_zone_info(out: *mut u8) -> u32 {
    if !out.is_null() {
        unsafe { ptr::write_bytes(out, 0, 172) };
    }
    0 // TIME_ZONE_ID_UNKNOWN (UTC)
}

unsafe extern "win64" fn w32_get_system_time(out: *mut u16) {
    if out.is_null() {
        return;
    }
    unsafe {
        let vals = [2026u16, 12, 2, 8, 12, 0, 0, 0];
        ptr::copy_nonoverlapping(vals.as_ptr(), out, 8);
    }
}

unsafe extern "win64" fn w32_file_time_to_system_time(_ft: *const u64, out: *mut u16) -> i32 {
    unsafe { w32_get_system_time(out) };
    1
}

unsafe extern "win64" fn w32_system_time_to_file_time(_st: *const u16, out: *mut u64) -> i32 {
    unsafe { w32_get_system_time_as_file_time(out) };
    1
}

unsafe extern "win64" fn w32_sys_time_to_tz_local(
    _tz: *const c_void,
    src: *const u16,
    dst: *mut u16,
) -> i32 {
    if !src.is_null() && !dst.is_null() {
        unsafe { ptr::copy_nonoverlapping(src, dst, 8) };
    }
    1
}

unsafe extern "win64" fn w32_get_product_info(
    _maj: u32,
    _min: u32,
    _sp_maj: u32,
    _sp_min: u32,
    out_type: *mut u32,
) -> i32 {
    if !out_type.is_null() {
        unsafe { *out_type = 0x0000_0030 }; // PRODUCT_PROFESSIONAL
    }
    1
}

extern "win64" fn w32_ver_set_cond_mask(mask: u64, _ty: u32, _cond: u8) -> u64 {
    mask
}

unsafe extern "win64" fn w32_compare_string_w(
    _loc: u32,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let read_slice = |p: *const u16, c: i32| -> String {
        if p.is_null() {
            return String::new();
        }
        if c < 0 {
            unsafe { read_wide_cstr(p, 4096) }
        } else {
            String::from_utf16_lossy(unsafe {
                core::slice::from_raw_parts(p, (c as usize).min(4096))
            })
        }
    };
    let mut a = read_slice(s1, c1);
    let mut b = read_slice(s2, c2);
    if (flags & 1) != 0 {
        a.make_ascii_lowercase();
        b.make_ascii_lowercase();
    }
    match a.cmp(&b) {
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Equal => 2,
        core::cmp::Ordering::Greater => 3,
    }
}

unsafe extern "win64" fn w32_lc_map_string_w(
    _loc: u32,
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if src.is_null() {
        return 0;
    }
    let s = if src_len < 0 {
        unsafe { read_wide_cstr(src, 4096) }
    } else {
        String::from_utf16_lossy(unsafe {
            core::slice::from_raw_parts(src, (src_len as usize).min(4096))
        })
    };
    let mapped = if (flags & 0x100) != 0 {
        s.to_ascii_lowercase()
    } else if (flags & 0x200) != 0 {
        s.to_ascii_uppercase()
    } else {
        s
    };
    let units: Vec<u16> = mapped.encode_utf16().collect();
    if dst.is_null() || dst_len <= 0 {
        return (units.len() + usize::from(src_len < 0)) as i32;
    }
    let n = units.len().min(dst_len as usize);
    unsafe { ptr::copy_nonoverlapping(units.as_ptr(), dst, n) };
    if src_len < 0 && n < dst_len as usize {
        unsafe { *dst.add(n) = 0 };
        return (n + 1) as i32;
    }
    n as i32
}

unsafe extern "win64" fn w32_get_string_type_w(
    _info: u32,
    src: *const u16,
    len: i32,
    out: *mut u16,
) -> i32 {
    if src.is_null() || out.is_null() {
        return 0;
    }
    let n = if len < 0 {
        let mut k = 0usize;
        while k < 4096 && unsafe { *src.add(k) } != 0 {
            k += 1;
        }
        k + 1
    } else {
        (len as usize).min(4096)
    };
    for i in 0..n {
        let ch = char::from_u32(unsafe { *src.add(i) } as u32).unwrap_or('\0');
        let mut mask = 0u16;
        if ch.is_ascii_uppercase() {
            mask |= 0x0001 | 0x0100;
        }
        if ch.is_ascii_lowercase() {
            mask |= 0x0002 | 0x0100;
        }
        if ch.is_ascii_digit() {
            mask |= 0x0004;
        }
        if ch.is_ascii_whitespace() {
            mask |= 0x0008;
        }
        if ch.is_ascii_punctuation() {
            mask |= 0x0010;
        }
        if ch.is_ascii_control() {
            mask |= 0x0020;
        }
        if ch == ' ' || ch == '\t' {
            mask |= 0x0040;
        }
        if ch.is_ascii_hexdigit() {
            mask |= 0x0080;
        }
        unsafe { *out.add(i) = mask };
    }
    1
}

unsafe extern "win64" fn w32_virtual_query(addr: *const c_void, out: *mut u8, len: usize) -> usize {
    if out.is_null() || len < 48 {
        return 0;
    }
    let base = (addr as usize) & !0xFFF;
    unsafe {
        ptr::write_bytes(out, 0, 48);
        ptr::copy_nonoverlapping((base as u64).to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping((base as u64).to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(0x04u32.to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(0x10_0000u64.to_le_bytes().as_ptr(), out.add(24), 8);
        ptr::copy_nonoverlapping(0x1000u32.to_le_bytes().as_ptr(), out.add(32), 4); // MEM_COMMIT
        ptr::copy_nonoverlapping(0x04u32.to_le_bytes().as_ptr(), out.add(36), 4); // PAGE_READWRITE
        ptr::copy_nonoverlapping(0x2_0000u32.to_le_bytes().as_ptr(), out.add(40), 4); // MEM_PRIVATE
    }
    48
}

unsafe extern "win64" fn w32_duplicate_handle(
    _src_proc: *mut c_void,
    src_h: *mut c_void,
    _dst_proc: *mut c_void,
    dst_h: *mut *mut c_void,
    _acc: u32,
    _inh: i32,
    _opts: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let mut out_h = src_h;
    if src_h == (!1usize as *mut c_void) {
        // Pseudo-handle GetCurrentThread() (-2) -> duplicate into a fresh waitable thread handle
        let tid = w32_get_current_thread_id();
        let waiter = THREAD_TBL
            .lock()
            .ok()
            .and_then(|g| g.as_ref()?.tid_to_waiter.get(&tid).cloned());
        if let Some(w) = waiter {
            let dummy_gate = Arc::new((Mutex::new(false), Condvar::new()));
            let dup_h = register_thread_waiter(w, dummy_gate);
            out_h = dup_h as usize as *mut c_void;
        }
    }
    if !dst_h.is_null() {
        unsafe { *dst_h = out_h };
    }
    1
}

unsafe extern "win64" fn w32_process_id_to_session_id(_pid: u32, out: *mut u32) -> i32 {
    if !out.is_null() {
        unsafe { *out = 1 };
    }
    1
}

unsafe extern "win64" fn w32_get_proc_affinity(
    _h: *mut c_void,
    proc_mask: *mut usize,
    sys_mask: *mut usize,
) -> i32 {
    if !proc_mask.is_null() {
        unsafe { *proc_mask = 0xF };
    }
    if !sys_mask.is_null() {
        unsafe { *sys_mask = 0xF };
    }
    1
}

extern "win64" fn w32_sleep_ex(ms: u32, _alertable: i32) -> u32 {
    w32_sleep(ms);
    0
}

extern "win64" fn w32_rtl_pc_to_file_header(_pc: u64, base_out: *mut *mut c_void) -> *mut c_void {
    let base = MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void;
    if !base_out.is_null() {
        unsafe { *base_out = base };
    }
    base
}

unsafe extern "win64" fn w32_get_system_dir_a(buf: *mut u8, cap: u32) -> u32 {
    let _g = SudGuard::enter();
    unsafe { write_ansi_cstr(buf, cap as usize, "C:\\Windows\\System32") as u32 }
}

unsafe extern "win64" fn w32_get_windows_dir_w(buf: *mut u16, cap: u32) -> u32 {
    let _g = SudGuard::enter();
    unsafe { write_wide_cstr(buf, cap as usize, "C:\\Windows") as u32 }
}

unsafe extern "win64" fn w32_get_long_short_path_w(
    src: *const u16,
    dst: *mut u16,
    cap: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(src, 512) };
    unsafe { write_wide_cstr(dst, cap as usize, &s) as u32 }
}

unsafe extern "win64" fn w32_get_temp_file_name_w(
    dir: *const u16,
    prefix: *const u16,
    unique: u32,
    out: *mut u16,
) -> u32 {
    let _g = SudGuard::enter();
    let d = unsafe { read_wide_cstr(dir, 260) };
    let p = unsafe { read_wide_cstr(prefix, 16) };
    let u = if unique == 0 {
        (w32_get_tick_count() & 0xFFFF).max(1)
    } else {
        unique & 0xFFFF
    };
    let full = format!("{}\\{}{:04x}.tmp", d.trim_end_matches('\\'), p, u);
    unsafe { write_wide_cstr(out, 260, &full) };
    u
}

unsafe extern "win64" fn w32_get_locale_info_w(
    _loc: u32,
    _lctype: u32,
    buf: *mut u16,
    cap: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let val = "en-US";
    if buf.is_null() || cap <= 0 {
        return (val.len() + 1) as i32;
    }
    (unsafe { write_wide_cstr(buf, cap as usize, val) } + 1) as i32
}

unsafe extern "win64" fn w32_get_locale_info_a(
    _loc: u32,
    _lctype: u32,
    buf: *mut u8,
    cap: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let val = "en-US";
    if buf.is_null() || cap <= 0 {
        return (val.len() + 1) as i32;
    }
    (unsafe { write_ansi_cstr(buf, cap as usize, val) } + 1) as i32
}

unsafe extern "win64" fn w32_compare_string_a(
    _loc: u32,
    flags: u32,
    s1: *const u8,
    c1: i32,
    s2: *const u8,
    c2: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let read_s = |p: *const u8, c: i32| -> String {
        if p.is_null() {
            return String::new();
        }
        if c < 0 {
            unsafe { read_ansi_cstr(p, 4096) }
        } else {
            String::from_utf8_lossy(unsafe {
                core::slice::from_raw_parts(p, (c as usize).min(4096))
            })
            .into_owned()
        }
    };
    let mut a = read_s(s1, c1);
    let mut b = read_s(s2, c2);
    if (flags & 1) != 0 {
        a.make_ascii_lowercase();
        b.make_ascii_lowercase();
    }
    match a.cmp(&b) {
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Equal => 2,
        core::cmp::Ordering::Greater => 3,
    }
}

unsafe extern "win64" fn w32_lstrcmpi_a(a: *const u8, b: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let sa = unsafe { read_ansi_cstr(a, 4096) }.to_ascii_lowercase();
    let sb = unsafe { read_ansi_cstr(b, 4096) }.to_ascii_lowercase();
    match sa.cmp(&sb) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

unsafe extern "win64" fn w32_create_pipe(
    read_out: *mut *mut c_void,
    write_out: *mut *mut c_void,
    _sec: *mut c_void,
    _size: u32,
) -> i32 {
    use std::os::fd::FromRawFd;
    let _g = SudGuard::enter();
    let mut fds = [0i32; 2];
    const SYS_PIPE2: i64 = 293;
    if unsafe { syscall(SYS_PIPE2, fds.as_mut_ptr(), 0) } != 0 {
        return 0;
    }
    let rf = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let wf = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let rh = alloc_user_file(rf);
    let wh = alloc_user_file(wf);
    if !read_out.is_null() {
        unsafe { *read_out = rh };
    }
    if !write_out.is_null() {
        unsafe { *write_out = wh };
    }
    1
}

unsafe extern "win64" fn w32_get_disk_free_space_a(
    _root: *const u8,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    tot_c: *mut u32,
) -> i32 {
    unsafe {
        if !spc.is_null() {
            *spc = 8;
        }
        if !bps.is_null() {
            *bps = 512;
        }
        if !free_c.is_null() {
            *free_c = 16_000_000;
        }
        if !tot_c.is_null() {
            *tot_c = 32_000_000;
        }
    }
    1
}

unsafe extern "win64" fn w32_get_logical_drive_strings_a(len: u32, buf: *mut u8) -> u32 {
    let drives = b"C:\\\0Z:\\\0\0";
    if !buf.is_null() && (len as usize) >= drives.len() {
        unsafe { ptr::copy_nonoverlapping(drives.as_ptr(), buf, drives.len()) };
    }
    (drives.len() - 1) as u32
}

unsafe extern "win64" fn w32_get_file_info_by_handle_ex(
    h_file: *mut c_void,
    info_class: u32,
    out: *mut u8,
    buf_sz: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    if out.is_null() || raw < FILE_HANDLE_BASE {
        return 0;
    }
    let meta = USER_FILES
        .lock()
        .ok()
        .and_then(|g| g.as_ref()?.files.get(&raw)?.metadata().ok());
    let Some(m) = meta else {
        return 0;
    };
    unsafe { ptr::write_bytes(out, 0, buf_sz as usize) };
    if info_class == 0 && buf_sz >= 40 {
        // FileBasicInfo
        let attr: u32 = if m.is_dir() { 0x10 } else { 0x80 };
        unsafe { ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out.add(32), 4) };
        return 1;
    }
    if info_class == 1 && buf_sz >= 24 {
        // FileStandardInfo
        let sz = m.len() as i64;
        unsafe {
            ptr::copy_nonoverlapping(sz.to_le_bytes().as_ptr(), out, 8);
            ptr::copy_nonoverlapping(sz.to_le_bytes().as_ptr(), out.add(8), 8);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(16), 4);
            *out.add(21) = u8::from(m.is_dir());
        }
        return 1;
    }
    0
}

unsafe extern "win64" fn w32_replace_file_w(
    replaced: *const u16,
    replacement: *const u16,
    _backup: *const u16,
    _flags: u32,
    _ex: *mut c_void,
    _res: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let dst = win_path_to_linux(&unsafe { read_wide_cstr(replaced, 512) });
    let src = win_path_to_linux(&unsafe { read_wide_cstr(replacement, 512) });
    let ok = std::fs::rename(Path::new(&src), Path::new(&dst)).is_ok();
    i32::from(ok)
}

unsafe extern "win64" fn w32_move_file_ex_a(src: *const u8, dst: *const u8, _flags: u32) -> i32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_ansi_cstr(src, 512) });
    let d = win_path_to_linux(&unsafe { read_ansi_cstr(dst, 512) });
    i32::from(std::fs::rename(Path::new(&s), Path::new(&d)).is_ok())
}

unsafe extern "win64" fn w32_get_system_power_status(out: *mut u8) -> i32 {
    if !out.is_null() {
        unsafe {
            ptr::write_bytes(out, 0, 12);
            *out = 1; // ACLineStatus = online
            *out.add(1) = 128; // No system battery
            *out.add(2) = 255; // Unknown %
        }
    }
    1
}

unsafe extern "win64" fn w32_get_process_times(
    _h: *mut c_void,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    unsafe {
        if !creation.is_null() {
            w32_get_system_time_as_file_time(creation);
        }
        if !exit.is_null() {
            *exit = 0;
        }
        if !kernel.is_null() {
            *kernel = 10_000;
        }
        if !user.is_null() {
            *user = 10_000;
        }
    }
    1
}

extern "win64" fn w32_get_env_strings_a() -> *mut u8 {
    let _g = SudGuard::enter();
    let mut bytes = Vec::new();
    for (k, v) in std::env::vars() {
        bytes.extend_from_slice(format!("{k}={v}").as_bytes());
        bytes.push(0);
    }
    bytes.push(0);
    let mem = heap_alloc(bytes.len(), true) as *mut u8;
    if !mem.is_null() {
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), mem, bytes.len()) };
    }
    mem
}

unsafe extern "win64" fn w32_format_message_a(
    _flags: u32,
    _src: *const c_void,
    msg_id: u32,
    _lang: u32,
    buf: *mut u8,
    size: u32,
    _args: *mut c_void,
) -> u32 {
    let _g = SudGuard::enter();
    let msg = format!("Win32 error {msg_id}");
    unsafe { write_ansi_cstr(buf, size as usize, &msg) as u32 }
}

unsafe extern "win64" fn w32_get_volume_info_a(
    _root: *const u8,
    vol_name: *mut u8,
    vol_sz: u32,
    serial: *mut u32,
    max_comp: *mut u32,
    flags: *mut u32,
    fs_name: *mut u8,
    fs_sz: u32,
) -> i32 {
    let _g = SudGuard::enter();
    unsafe {
        if !vol_name.is_null() {
            write_ansi_cstr(vol_name, vol_sz as usize, "Glassbone");
        }
        if !serial.is_null() {
            *serial = 0x4742_0001;
        }
        if !max_comp.is_null() {
            *max_comp = 255;
        }
        if !flags.is_null() {
            *flags = 0x0000_0006;
        }
        if !fs_name.is_null() {
            write_ansi_cstr(fs_name, fs_sz as usize, "NTFS");
        }
    }
    1
}

unsafe extern "win64" fn w32_get_volume_info_w(
    _root: *const u16,
    vol_name: *mut u16,
    vol_sz: u32,
    serial: *mut u32,
    max_comp: *mut u32,
    flags: *mut u32,
    fs_name: *mut u16,
    fs_sz: u32,
) -> i32 {
    let _g = SudGuard::enter();
    unsafe {
        if !vol_name.is_null() {
            write_wide_cstr(vol_name, vol_sz as usize, "Glassbone");
        }
        if !serial.is_null() {
            *serial = 0x4742_0001;
        }
        if !max_comp.is_null() {
            *max_comp = 255;
        }
        if !flags.is_null() {
            *flags = 0x0000_0006;
        }
        if !fs_name.is_null() {
            write_wide_cstr(fs_name, fs_sz as usize, "NTFS");
        }
    }
    1
}

extern "win64" fn w32_create_toolhelp_snapshot(_flags: u32, _pid: u32) -> *mut c_void {
    !0usize as *mut c_void // INVALID_HANDLE_VALUE (clean empty)
}

unsafe extern "win64" fn w32_virtual_query_ex(
    _proc: *mut c_void,
    addr: *const c_void,
    out: *mut u8,
    len: usize,
) -> usize {
    unsafe { w32_virtual_query(addr, out, len) }
}

unsafe extern "win64" fn w32_get_file_time(
    h_file: *mut c_void,
    creation: *mut u64,
    access: *mut u64,
    write: *mut u64,
) -> i32 {
    let _g = SudGuard::enter();
    let raw = h_file as u64;
    let ft = if raw >= FILE_HANDLE_BASE {
        USER_FILES
            .lock()
            .ok()
            .and_then(|g| g.as_ref()?.files.get(&raw)?.metadata().ok())
            .map(|m| meta_filetime(Some(&m)))
            .unwrap_or_else(|| system_time_to_filetime(SystemTime::now()))
    } else {
        system_time_to_filetime(SystemTime::now())
    };
    unsafe {
        if !creation.is_null() {
            *creation = ft;
        }
        if !access.is_null() {
            *access = ft;
        }
        if !write.is_null() {
            *write = ft;
        }
    }
    1
}

fn parse_win_cmdline(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(core::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn spawn_child_win_process(app: &str, cmdline: &str, pi_out: *mut u8) -> i32 {
    let parts = parse_win_cmdline(cmdline);
    let target_raw = if !app.is_empty() {
        app.to_string()
    } else if let Some(first) = parts.first() {
        first.clone()
    } else {
        return 0;
    };
    let linux_exe = win_path_to_linux(&target_raw);
    if !Path::new(&linux_exe).is_file() {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    let child_args: Vec<String> = parts.into_iter().skip(1).collect();
    let mut cmd = std::process::Command::new("/proc/self/exe");
    if crate::runtime::ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        cmd.arg("--allow-stubs");
    }
    cmd.arg(&linux_exe);
    for a in &child_args {
        cmd.arg(a);
    }
    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            eprintln!("[gbexec] CreateProcess('{linux_exe}') -> pid={pid}");
            let done = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
            let done_c = Arc::clone(&done);
            let gate = Arc::new((Mutex::new(false), Condvar::new()));
            let h_proc = register_thread_waiter(Arc::clone(&done), Arc::clone(&gate));
            let h_thr = register_thread_waiter(done, gate);
            let _ = std::thread::spawn(move || {
                let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(0) as u32;
                let (lock, cvar) = &*done_c;
                if let Ok(mut g) = lock.lock() {
                    *g = Some(code);
                    cvar.notify_all();
                }
            });
            if !pi_out.is_null() {
                unsafe {
                    // PROCESS_INFORMATION (24 bytes): hProcess(8), hThread(8), dwProcessId(4), dwThreadId(4)
                    let win_pid = crate::runtime::win_cid_from_linux(pid);
                    ptr::copy_nonoverlapping(h_proc.to_le_bytes().as_ptr(), pi_out, 8);
                    ptr::copy_nonoverlapping(h_thr.to_le_bytes().as_ptr(), pi_out.add(8), 8);
                    ptr::copy_nonoverlapping(win_pid.to_le_bytes().as_ptr(), pi_out.add(16), 4);
                    ptr::copy_nonoverlapping(win_pid.to_le_bytes().as_ptr(), pi_out.add(20), 4);
                }
            }
            1
        }
        Err(_) => {
            set_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn w32_create_process_w(
    app: *const u16,
    cmdline: *const u16,
    _pa: *mut c_void,
    _ta: *mut c_void,
    _inh: i32,
    _flags: u32,
    _env: *mut c_void,
    _dir: *const u16,
    _si: *mut c_void,
    pi: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    let a = unsafe { read_wide_cstr(app, 512) };
    let c = unsafe { read_wide_cstr(cmdline, 4096) };
    spawn_child_win_process(&a, &c, pi)
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn w32_create_process_a(
    app: *const u8,
    cmdline: *const u8,
    _pa: *mut c_void,
    _ta: *mut c_void,
    _inh: i32,
    _flags: u32,
    _env: *mut c_void,
    _dir: *const u8,
    _si: *mut c_void,
    pi: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    let a = unsafe { read_ansi_cstr(app, 512) };
    let c = unsafe { read_ansi_cstr(cmdline, 4096) };
    spawn_child_win_process(&a, &c, pi)
}

extern "win64" fn w32_exit_thread(_code: u32) -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { crate::runtime::syscall(60, 0) };
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/* ---------------- Chromium CEF / SteamWebHelper Core Win32 ---------------- */

static INIT_ONCE_LOCK: Mutex<()> = Mutex::new(());

unsafe extern "win64" fn w32_init_once_execute_once(
    init_once: *mut usize,
    init_fn: *const c_void,
    param: *mut c_void,
    context: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if init_once.is_null() || init_fn.is_null() {
        return 0;
    }
    let _lock = INIT_ONCE_LOCK.lock().ok();
    let state = unsafe { *init_once };
    if (state & 2) != 0 {
        if !context.is_null() {
            unsafe { *context = (state & !3) as *mut c_void };
        }
        return 1;
    }
    let f: extern "win64" fn(*mut usize, *mut c_void, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(init_fn) };
    let mut ctx_val: *mut c_void = ptr::null_mut();
    let ok = f(init_once, param, &mut ctx_val);
    if ok != 0 {
        unsafe {
            *init_once = ((ctx_val as usize) & !3) | 2;
            if !context.is_null() {
                *context = ctx_val;
            }
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn w32_delete_file_a(path: *const u8) -> i32 {
    let _g = SudGuard::enter();
    let raw = unsafe { read_ansi_cstr(path, 512) };
    let linux = win_path_to_linux(&raw);
    if std::fs::remove_file(&linux).is_ok() {
        1
    } else {
        set_last_error(ERROR_FILE_NOT_FOUND);
        0
    }
}

unsafe extern "win64" fn w32_get_full_path_name_a(
    path: *const u8,
    n_buf: u32,
    buf: *mut u8,
    file_part: *mut *mut u8,
) -> u32 {
    let _g = SudGuard::enter();
    let raw = unsafe { read_ansi_cstr(path, 512) };
    let full = if raw.len() >= 2 && raw.as_bytes()[1] == b':' {
        raw.replace('/', "\\")
    } else {
        let cwd = std::env::current_dir()
            .ok()
            .and_then(|p| p.to_str().map(String::from))
            .unwrap_or_else(|| "/tmp".into());
        format!(
            "Z:{}\\{}",
            cwd.replace('/', "\\"),
            raw.trim_start_matches(['\\', '/']).replace('/', "\\")
        )
    };
    let n = full.len() as u32;
    if !buf.is_null() && n_buf > 0 {
        let written = unsafe { write_ansi_cstr(buf, n_buf as usize, &full) };
        if !file_part.is_null() {
            if let Some(pos) = full.rfind('\\') {
                unsafe { *file_part = buf.add((pos + 1).min(written)) };
            } else {
                unsafe { *file_part = buf };
            }
        }
        written as u32
    } else {
        n + 1
    }
}

unsafe extern "win64" fn w32_get_temp_file_name_a(
    dir: *const u8,
    prefix: *const u8,
    unique: u32,
    out: *mut u8,
) -> u32 {
    let _g = SudGuard::enter();
    let d = unsafe { read_ansi_cstr(dir, 260) };
    let p = unsafe { read_ansi_cstr(prefix, 16) };
    static SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    let id = if unique != 0 {
        unique
    } else {
        (SEQ.fetch_add(1, Ordering::Relaxed) as u32) & 0xFFFF
    };
    let sep = if d.ends_with('\\') || d.ends_with('/') {
        ""
    } else {
        "\\"
    };
    let name = format!("{d}{sep}{p}{id:04X}.tmp");
    if !out.is_null() {
        unsafe { write_ansi_cstr(out, 260, &name) };
    }
    id.max(1)
}

unsafe extern "win64" fn w32_get_computer_name_w(buf: *mut u16, sz: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if sz.is_null() {
        return 0;
    }
    let cap = unsafe { *sz } as usize;
    let host = "GLASSBONE";
    if !buf.is_null() && cap > host.len() {
        let n = unsafe { write_wide_cstr(buf, cap, host) };
        unsafe { *sz = n as u32 };
        1
    } else {
        unsafe { *sz = (host.len() + 1) as u32 };
        0
    }
}

unsafe extern "win64" fn w32_get_windows_dir_a(buf: *mut u8, sz: u32) -> u32 {
    let _g = SudGuard::enter();
    if buf.is_null() || sz == 0 {
        return 11;
    }
    unsafe { write_ansi_cstr(buf, sz as usize, "C:\\Windows") as u32 }
}

unsafe extern "win64" fn w32_get_version_ex_w(info: *mut u8) -> i32 {
    if info.is_null() {
        return 0;
    }
    unsafe {
        let cb = u32::from_le_bytes([*info, *info.add(1), *info.add(2), *info.add(3)]);
        if cb >= 276 {
            ptr::copy_nonoverlapping(10u32.to_le_bytes().as_ptr(), info.add(4), 4);
            ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), info.add(8), 4);
            ptr::copy_nonoverlapping(26100u32.to_le_bytes().as_ptr(), info.add(12), 4);
            ptr::copy_nonoverlapping(2u32.to_le_bytes().as_ptr(), info.add(16), 4);
        }
    }
    1
}

unsafe extern "win64" fn w32_query_full_process_image_name_w(
    _proc: *mut c_void,
    _flags: u32,
    buf: *mut u16,
    sz: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() || sz.is_null() {
        return 0;
    }
    let cap = unsafe { *sz } as usize;
    let p = crate::runtime::MAIN_EXE_PATH
        .lock()
        .map(|s| format!("Z:{}", s.replace('/', "\\")))
        .unwrap_or_else(|_| "Z:\\app.exe".into());
    let written = unsafe { write_wide_cstr(buf, cap, &p) };
    unsafe { *sz = written as u32 };
    1
}

unsafe extern "win64" fn w32_query_full_process_image_name_a(
    _proc: *mut c_void,
    _flags: u32,
    buf: *mut u8,
    sz: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() || sz.is_null() {
        return 0;
    }
    let cap = unsafe { *sz } as usize;
    let p = crate::runtime::MAIN_EXE_PATH
        .lock()
        .map(|s| format!("Z:{}", s.replace('/', "\\")))
        .unwrap_or_else(|_| "Z:\\app.exe".into());
    let written = unsafe { write_ansi_cstr(buf, cap, &p) };
    unsafe { *sz = written as u32 };
    1
}

unsafe extern "win64" fn w32_lstrlen_a(s: *const u8) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut n = 0i32;
    while n < 65536 && unsafe { *s.add(n as usize) } != 0 {
        n += 1;
    }
    n
}

unsafe extern "win64" fn w32_lstrcmpi_w(a: *const u16, b: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let sa = unsafe { read_wide_cstr(a, 4096) }.to_ascii_lowercase();
    let sb = unsafe { read_wide_cstr(b, 4096) }.to_ascii_lowercase();
    match sa.cmp(&sb) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

extern "win64" fn w32_get_max_proc_count(_grp: u16) -> u32 {
    4
}

extern "win64" fn w32_get_priority_class(_proc: *mut c_void) -> u32 {
    0x20 // NORMAL_PRIORITY_CLASS
}

extern "win64" fn w32_heap_create(_opt: u32, _init: usize, _max: usize) -> *mut c_void {
    0xDEAD_0002usize as *mut c_void
}

extern "win64" fn w32_create_dummy_sync_handle() -> *mut c_void {
    let _g = SudGuard::enter();
    alloc_sync_handle(SyncObj::Event {
        manual_reset: true,
        signaled: false,
        name: None,
    })
}

unsafe extern "win64" fn w32_check_remote_debugger_present(
    _proc: *mut c_void,
    out: *mut i32,
) -> i32 {
    if !out.is_null() {
        unsafe { *out = 0 };
    }
    1
}

unsafe extern "win64" fn w32_get_firmware_type(out: *mut u32) -> i32 {
    if !out.is_null() {
        unsafe { *out = 2 }; // FirmwareTypeUefi
    }
    1
}

unsafe extern "win64" fn w32_get_process_handle_count(_proc: *mut c_void, out: *mut u32) -> i32 {
    if !out.is_null() {
        unsafe { *out = 32 };
    }
    1
}

unsafe extern "win64" fn w32_get_user_default_locale_name(buf: *mut u16, cch: i32) -> i32 {
    let _g = SudGuard::enter();
    if buf.is_null() || cch <= 0 {
        return 6;
    }
    (unsafe { write_wide_cstr(buf, cch as usize, "en-US") } + 1) as i32
}

unsafe extern "win64" fn w32_lcid_to_locale_name(
    _lcid: u32,
    buf: *mut u16,
    cch: i32,
    _flags: u32,
) -> i32 {
    unsafe { w32_get_user_default_locale_name(buf, cch) }
}

unsafe extern "win64" fn w32_resolve_locale_name(
    _name: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    unsafe { w32_get_user_default_locale_name(buf, cch) }
}

unsafe extern "win64" fn w32_get_locale_info_ex(
    _locale: *const u16,
    _lctype: u32,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    unsafe { w32_get_user_default_locale_name(buf, cch) }
}

unsafe extern "win64" fn w32_get_logical_drive_strings_w(len: u32, buf: *mut u16) -> u32 {
    let drives: [u16; 9] = [
        b'C' as u16,
        b':' as u16,
        b'\\' as u16,
        0,
        b'Z' as u16,
        b':' as u16,
        b'\\' as u16,
        0,
        0,
    ];
    if !buf.is_null() && (len as usize) >= drives.len() {
        unsafe { ptr::copy_nonoverlapping(drives.as_ptr(), buf, drives.len()) };
        8
    } else {
        8
    }
}

unsafe extern "win64" fn w32_get_disk_free_space_w(
    _root: *const u16,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    tot_c: *mut u32,
) -> i32 {
    unsafe {
        if !spc.is_null() {
            *spc = 8;
        }
        if !bps.is_null() {
            *bps = 512;
        }
        if !free_c.is_null() {
            *free_c = 1_000_000;
        }
        if !tot_c.is_null() {
            *tot_c = 4_000_000;
        }
    }
    1
}

unsafe extern "win64" fn w32_get_dynamic_tz_info(out: *mut u8) -> u32 {
    if !out.is_null() {
        unsafe { ptr::write_bytes(out, 0, 432) };
    }
    0 // TIME_ZONE_ID_UNKNOWN
}

unsafe extern "win64" fn w32_copy_filetime(src: *const u64, dst: *mut u64) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    unsafe { *dst = *src };
    1
}

unsafe extern "win64" fn w32_tz_to_sys_time(
    _tz: *const c_void,
    local: *const u8,
    utc: *mut u8,
) -> i32 {
    if local.is_null() || utc.is_null() {
        return 0;
    }
    unsafe { ptr::copy_nonoverlapping(local, utc, 16) };
    1
}

extern "win64" fn w32_map_view_of_file_ex(
    h: *mut c_void,
    acc: u32,
    off_hi: u32,
    off_lo: u32,
    bytes: usize,
    _base: *mut c_void,
) -> *mut c_void {
    w32_map_view_of_file(h, acc, off_hi, off_lo, bytes)
}

unsafe extern "win64" fn w32_get_thread_times(
    _h: *mut c_void,
    c: *mut u64,
    e: *mut u64,
    k: *mut u64,
    u: *mut u64,
) -> i32 {
    unsafe {
        if !c.is_null() {
            *c = 0;
        }
        if !e.is_null() {
            *e = 0;
        }
        if !k.is_null() {
            *k = 1000;
        }
        if !u.is_null() {
            *u = 1000;
        }
    }
    1
}

unsafe extern "win64" fn w32_query_cycle_time(_h: *mut c_void, out: *mut u64) -> i32 {
    if !out.is_null() {
        unsafe { *out = 1_000_000 };
    }
    1
}

unsafe extern "win64" fn w32_get_thread_group_affinity(_h: *mut c_void, out: *mut u8) -> i32 {
    if !out.is_null() {
        unsafe {
            ptr::write_bytes(out, 0, 16);
            ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out, 8);
        }
    }
    1
}

unsafe extern "win64" fn w32_find_first_file_a(pat: *const u8, out: *mut u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(pat, 512) };
    let wide: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let mut wdata = [0u8; 600];
    let h = unsafe { w32_find_first_file_w(wide.as_ptr(), wdata.as_mut_ptr()) };
    if h == (!0usize as *mut c_void) || out.is_null() {
        return h;
    }
    unsafe {
        ptr::write_bytes(out, 0, 320);
        ptr::copy_nonoverlapping(wdata.as_ptr(), out, 44);
        let name = read_wide_cstr(wdata.as_ptr().add(44) as *const u16, 260);
        write_ansi_cstr(out.add(44), 260, &name);
    }
    h
}

unsafe extern "win64" fn w32_find_first_file_ex_a(
    pat: *const u8,
    _lvl: u32,
    out: *mut u8,
    _op: u32,
    _filt: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    unsafe { w32_find_first_file_a(pat, out) }
}

unsafe extern "win64" fn w32_find_next_file_a(h: *mut c_void, out: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    let mut wdata = [0u8; 600];
    let ok = unsafe { w32_find_next_file_w(h, wdata.as_mut_ptr()) };
    if ok == 0 || out.is_null() {
        return ok;
    }
    unsafe {
        ptr::write_bytes(out, 0, 320);
        ptr::copy_nonoverlapping(wdata.as_ptr(), out, 44);
        let name = read_wide_cstr(wdata.as_ptr().add(44) as *const u16, 260);
        write_ansi_cstr(out.add(44), 260, &name);
    }
    1
}

pub fn resolve_win32_shim(dll: &str, sym: &str) -> Option<u64> {
    let lower = dll.to_ascii_lowercase();
    if lower != "kernel32.dll"
        && lower != "kernelbase.dll"
        && !lower.starts_with("api-ms-win-core-")
    {
        return None;
    }

    let addr: usize = match sym {
        "GetStdHandle" => w32_get_std_handle as *const () as usize,
        "WriteFile" => w32_write_file as *const () as usize,
        "ReadFile" => w32_read_file as *const () as usize,
        "CreateFileA" => w32_create_file_a as *const () as usize,
        "CreateFileW" => w32_create_file_w as *const () as usize,
        "DeviceIoControl" => w32_device_io_control as *const () as usize,
        "CloseHandle" => w32_close_handle as *const () as usize,
        "VirtualAlloc" => w32_virtual_alloc as *const () as usize,
        "VirtualFree" => w32_virtual_free as *const () as usize,
        "VirtualProtect" => w32_virtual_protect as *const () as usize,
        "GetProcessHeap" => w32_get_process_heap as *const () as usize,
        "HeapAlloc" => w32_heap_alloc as *const () as usize,
        "HeapReAlloc" => w32_heap_realloc as *const () as usize,
        "HeapFree" => w32_heap_free as *const () as usize,
        "HeapSize" => w32_heap_size as *const () as usize,
        "HeapValidate" | "HeapLock" | "HeapUnlock" | "HeapSetInformation" => {
            w32_heap_validate as *const () as usize
        }
        "LocalAlloc" => w32_local_alloc as *const () as usize,
        "LocalFree" => w32_local_free as *const () as usize,
        "GlobalAlloc" => w32_global_alloc as *const () as usize,
        "GlobalFree" => w32_global_free as *const () as usize,
        "GlobalLock" => w32_global_lock as *const () as usize,
        "GlobalUnlock" => w32_global_unlock as *const () as usize,
        "TlsAlloc" => w32_tls_alloc as *const () as usize,
        "FlsAlloc" => w32_fls_alloc as *const () as usize,
        "TlsGetValue" | "FlsGetValue" | "FlsGetValue2" => w32_tls_get_value as *const () as usize,
        "TlsSetValue" | "FlsSetValue" => w32_tls_set_value as *const () as usize,
        "TlsFree" | "FlsFree" => w32_tls_free as *const () as usize,
        "InitializeCriticalSection"
        | "InitializeSRWLock"
        | "InitializeConditionVariable"
        | "InitializeSListHead" => w32_nop_void as *const () as usize,
        "EnterCriticalSection" => w32_enter_critical_section as *const () as usize,
        "TryEnterCriticalSection" => w32_try_enter_critical_section as *const () as usize,
        "LeaveCriticalSection" => w32_leave_critical_section as *const () as usize,
        "DeleteCriticalSection" => w32_delete_critical_section as *const () as usize,
        "AcquireSRWLockExclusive" => w32_acquire_srw_exclusive as *const () as usize,
        "TryAcquireSRWLockExclusive" => w32_try_acquire_srw_exclusive as *const () as usize,
        "ReleaseSRWLockExclusive" => w32_release_srw_exclusive as *const () as usize,
        "AcquireSRWLockShared" => w32_acquire_srw_shared as *const () as usize,
        "TryAcquireSRWLockShared" => w32_try_acquire_srw_shared as *const () as usize,
        "ReleaseSRWLockShared" => w32_release_srw_shared as *const () as usize,
        "WakeConditionVariable" => w32_wake_condition_variable as *const () as usize,
        "WakeAllConditionVariable" => w32_wake_all_condition_variable as *const () as usize,
        "SleepConditionVariableSRW" | "SleepConditionVariableCS" => {
            w32_sleep_condition_variable_srw as *const () as usize
        }
        "InitializeCriticalSectionAndSpinCount"
        | "InitializeCriticalSectionEx"
        | "IsValidCodePage"
        | "AreFileApisANSI"
        | "FlushFileBuffers"
        | "FreeLibrary"
        | "ReleaseMutex"
        | "SetHandleInformation"
        | "SwitchToThread" => w32_ret_one as *const () as usize,
        "CreateEventA" => w32_create_event_a as *const () as usize,
        "CreateEventW" => w32_create_event_w as *const () as usize,
        "OpenEventA" => w32_open_event_a as *const () as usize,
        "OpenEventW" => w32_open_event_w as *const () as usize,
        "SetEvent" => w32_set_event as *const () as usize,
        "ResetEvent" => w32_reset_event as *const () as usize,
        "CreateMutexA" => w32_create_mutex_a as *const () as usize,
        "CreateMutexW" => w32_create_mutex_w as *const () as usize,
        "OpenMutexA" => w32_open_event_a as *const () as usize,
        "OpenMutexW" => w32_open_event_w as *const () as usize,
        "WaitForSingleObject" => w32_wait_for_single_object as *const () as usize,
        "WaitForMultipleObjects" => w32_wait_for_multiple_objects as *const () as usize,
        "CreateIoCompletionPort" => w32_create_iocp as *const () as usize,
        "SetCurrentDirectoryA" => w32_set_current_directory_a as *const () as usize,
        "SetCurrentDirectoryW" => w32_set_current_directory_w as *const () as usize,
        "CreateDirectoryA" => w32_create_directory_a as *const () as usize,
        "CreateDirectoryW" => w32_create_directory_w as *const () as usize,
        "GetTempPathA" => w32_get_temp_path_a as *const () as usize,
        "GetTempPathW" => w32_get_temp_path_w as *const () as usize,
        "GetEnvironmentVariableA" => w32_get_environment_variable_a as *const () as usize,
        "SetEnvironmentVariableA" => w32_set_environment_variable_a as *const () as usize,
        "SetEnvironmentVariableW" => w32_set_environment_variable_w as *const () as usize,
        "IsDebuggerPresent" | "SetErrorMode" => w32_ret_zero as *const () as usize,
        "InitOnceBeginInitialize" => w32_init_once_begin as *const () as usize,
        "InitOnceComplete" => w32_init_once_complete as *const () as usize,
        "EncodePointer" | "DecodePointer" => w32_encode_decode_ptr as *const () as usize,
        "IsProcessorFeaturePresent" => w32_is_processor_feature_present as *const () as usize,
        "GetCommandLineA" => w32_get_command_line_a as *const () as usize,
        "GetCommandLineW" => w32_get_command_line_w as *const () as usize,
        "GetStartupInfoW" => w32_get_startup_info_w as *const () as usize,
        "GetEnvironmentStringsW" => w32_get_env_strings_w as *const () as usize,
        "FreeEnvironmentStringsW" => w32_free_env_strings_w as *const () as usize,
        "MultiByteToWideChar" => w32_multi_byte_to_wide_char as *const () as usize,
        "WideCharToMultiByte" => w32_wide_char_to_multi_byte as *const () as usize,
        "GetACP" | "GetOEMCP" | "GetConsoleOutputCP" => w32_get_acp as *const () as usize,
        "GetCPInfo" => w32_get_cp_info as *const () as usize,
        "OutputDebugStringA" => w32_output_debug_string_a as *const () as usize,
        "OutputDebugStringW" => w32_output_debug_string_w as *const () as usize,
        "WriteConsoleW" => w32_write_console_w as *const () as usize,
        "GetTickCount" => w32_get_tick_count as *const () as usize,
        "GetTickCount64" => w32_get_tick_count64 as *const () as usize,
        "QueryPerformanceCounter" => w32_query_performance_counter as *const () as usize,
        "QueryPerformanceFrequency" => w32_query_performance_frequency as *const () as usize,
        "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => {
            w32_get_system_time_as_file_time as *const () as usize
        }
        "GetSystemInfo" => w32_get_system_info as *const () as usize,
        "GlobalMemoryStatusEx" => w32_global_memory_status_ex as *const () as usize,
        "GetVersionExA" => w32_get_version_ex_a as *const () as usize,
        "Sleep" => w32_sleep as *const () as usize,
        "GetCurrentProcess" => w32_get_current_process as *const () as usize,
        "GetCurrentThread" => w32_get_current_thread as *const () as usize,
        "GetCurrentProcessId" => w32_get_current_process_id as *const () as usize,
        "GetCurrentThreadId" => w32_get_current_thread_id as *const () as usize,
        "TerminateProcess" => w32_terminate_process as *const () as usize,
        "ExitProcess" => w32_exit_process as *const () as usize,
        "GetLastError" => w32_get_last_error as *const () as usize,
        "SetLastError" => w32_set_last_error as *const () as usize,
        "SetUnhandledExceptionFilter" => w32_set_unhandled_exception_filter as *const () as usize,
        "UnhandledExceptionFilter" => w32_unhandled_exception_filter as *const () as usize,
        "GetModuleHandleA" => w32_get_module_handle_a as *const () as usize,
        "GetModuleHandleW" => w32_get_module_handle_w as *const () as usize,
        "GetModuleHandleExA" => w32_get_module_handle_ex_a as *const () as usize,
        "GetModuleHandleExW" => w32_get_module_handle_ex_w as *const () as usize,
        "GetModuleFileNameA" => w32_get_module_file_name_a as *const () as usize,
        "GetModuleFileNameW" => w32_get_module_file_name_w as *const () as usize,
        "LoadLibraryA" => w32_load_library_a as *const () as usize,
        "LoadLibraryW" => w32_load_library_w as *const () as usize,
        "LoadLibraryExA" => w32_load_library_ex_a as *const () as usize,
        "LoadLibraryExW" => w32_load_library_ex_w as *const () as usize,
        "GetProcAddress" => w32_get_proc_address as *const () as usize,
        "GetCurrentDirectoryA" => w32_get_current_directory_a as *const () as usize,
        "GetCurrentDirectoryW" => w32_get_current_directory_w as *const () as usize,
        "GetFullPathNameW" => w32_get_full_path_name_w as *const () as usize,
        "GetFileAttributesA" => w32_get_file_attributes_a as *const () as usize,
        "GetFileAttributesW" => w32_get_file_attributes_w as *const () as usize,
        "GetFileAttributesExW" => w32_get_file_attributes_ex_w as *const () as usize,
        "SetFilePointer" => w32_set_file_pointer as *const () as usize,
        "GetFileSizeEx" => w32_get_file_size_ex as *const () as usize,
        "GetFileType" => w32_get_file_type as *const () as usize,
        "GetConsoleMode" => w32_get_console_mode as *const () as usize,
        "GetEnvironmentVariableW" => w32_get_environment_variable_w as *const () as usize,
        "FormatMessageW" => w32_format_message_w as *const () as usize,
        "SetThreadUILanguage" => w32_set_thread_ui_language as *const () as usize,
        "MulDiv" => w32_mul_div as *const () as usize,
        "RtlCaptureContext" => rtl_capture_context as *const () as usize,
        "RtlLookupFunctionEntry" => rtl_lookup_function_entry as *const () as usize,
        "RtlVirtualUnwind" => rtl_virtual_unwind as *const () as usize,
        "RtlPcToFileHeader" => w32_rtl_pc_to_file_header as *const () as usize,
        "CreateThread" => w32_create_thread as *const () as usize,
        "CreateProcessW" => w32_create_process_w as *const () as usize,
        "CreateProcessA" => w32_create_process_a as *const () as usize,
        "GetExitCodeProcess" => w32_get_exit_code_thread as *const () as usize,
        "OpenThread" => w32_open_thread as *const () as usize,
        "ResumeThread" => w32_resume_thread as *const () as usize,
        "GetExitCodeThread" => w32_get_exit_code_thread as *const () as usize,
        "FindFirstFileW" => w32_find_first_file_w as *const () as usize,
        "FindFirstFileExW" => w32_find_first_file_ex_w as *const () as usize,
        "FindNextFileW" => w32_find_next_file_w as *const () as usize,
        "FindClose" => w32_find_close as *const () as usize,
        "DeleteFileW" => w32_delete_file_w as *const () as usize,
        "DeleteFileTransactedW" => w32_delete_file_transacted_w as *const () as usize,
        "RemoveDirectoryW" => w32_remove_directory_w as *const () as usize,
        "RemoveDirectoryA" => w32_remove_directory_a as *const () as usize,
        "MoveFileExW" => w32_move_file_ex_w as *const () as usize,
        "MoveFileTransactedW" => w32_move_file_transacted_w as *const () as usize,
        "CopyFileExW" => w32_copy_file_ex_w as *const () as usize,
        "SetFilePointerEx" => w32_set_file_pointer_ex as *const () as usize,
        "SetEndOfFile" => w32_set_end_of_file as *const () as usize,
        "GetFileInformationByHandle" => w32_get_file_info_by_handle as *const () as usize,
        "GetFileTime" => w32_get_file_time as *const () as usize,
        "GetDiskFreeSpaceExW" => w32_get_disk_free_space_ex_w as *const () as usize,
        "GetDriveTypeW" => w32_get_drive_type_w as *const () as usize,
        "GetTimeZoneInformation" => w32_get_time_zone_info as *const () as usize,
        "GetSystemTime" | "GetLocalTime" => w32_get_system_time as *const () as usize,
        "FileTimeToSystemTime" => w32_file_time_to_system_time as *const () as usize,
        "SystemTimeToFileTime" => w32_system_time_to_file_time as *const () as usize,
        "SystemTimeToTzSpecificLocalTime" => w32_sys_time_to_tz_local as *const () as usize,
        "GetProductInfo" => w32_get_product_info as *const () as usize,
        "VerSetConditionMask" => w32_ver_set_cond_mask as *const () as usize,
        "PostQueuedCompletionStatus" => w32_post_queued_completion_status as *const () as usize,
        "GetQueuedCompletionStatus" => w32_get_queued_completion_status as *const () as usize,
        "GetQueuedCompletionStatusEx" => w32_get_queued_completion_status_ex as *const () as usize,
        "CreateSemaphoreA" => w32_create_semaphore_a as *const () as usize,
        "CreateSemaphoreW" => w32_create_semaphore_w as *const () as usize,
        "ReleaseSemaphore" => w32_release_semaphore as *const () as usize,
        "WaitForSingleObjectEx" => w32_wait_for_single_object_ex as *const () as usize,
        "CreateFileMappingA" => w32_create_file_mapping_a as *const () as usize,
        "CreateFileMappingW" => w32_create_file_mapping_w as *const () as usize,
        "OpenFileMappingA" => w32_open_file_mapping_a as *const () as usize,
        "OpenFileMappingW" => w32_open_file_mapping_w as *const () as usize,
        "MapViewOfFile" => w32_map_view_of_file as *const () as usize,
        "UnmapViewOfFile" => w32_unmap_view_of_file as *const () as usize,
        "lstrlenW" => w32_lstrlen_w as *const () as usize,
        "lstrcmpA" => w32_lstrcmp_a as *const () as usize,
        "GetFileSize" => w32_get_file_size as *const () as usize,
        "GetSystemDirectoryW" => w32_get_system_dir_w as *const () as usize,
        "ExpandEnvironmentStringsW" => w32_expand_env_w as *const () as usize,
        "GetComputerNameExW" => w32_get_computer_name_ex_w as *const () as usize,
        "IsWow64Process" => w32_is_wow64_process as *const () as usize,
        "GetLogicalDrives" => w32_get_logical_drives as *const () as usize,
        "GetUserDefaultLCID" | "GetUserDefaultLangID" => {
            w32_get_user_default_lcid as *const () as usize
        }
        "QueryUnbiasedInterruptTime" => w32_query_unbiased_interrupt_time as *const () as usize,
        "CopyFileW" => w32_copy_file_w as *const () as usize,
        "MoveFileW" => w32_move_file_w as *const () as usize,
        "GlobalSize" => w32_global_size as *const () as usize,
        "GetDriveTypeA" => w32_get_drive_type_w as *const () as usize,
        "GetProcessId" => w32_get_current_process_id as *const () as usize,
        "VerifyVersionInfoW"
        | "SetFileAttributesW"
        | "SetFileTime"
        | "SetThreadPriority"
        | "SetFileCompletionNotificationModes"
        | "SetConsoleCtrlHandler"
        | "SetConsoleMode"
        | "SetStdHandle"
        | "SetDllDirectoryA"
        | "SetThreadErrorMode"
        | "SetThreadExecutionState"
        | "SetPriorityClass"
        | "SetThreadAffinityMask"
        | "WTSGetActiveConsoleSessionId" => w32_ret_one as *const () as usize,
        "IsBadWritePtr"
        | "PeekNamedPipe"
        | "GetProcessHeaps"
        | "GetLogicalProcessorInformationEx"
        | "SuspendThread"
        | "TerminateThread"
        | "OpenProcess"
        | "CreateSymbolicLinkW"
        | "FindResourceA"
        | "LoadResource"
        | "LockResource"
        | "SizeofResource"
        | "GetCurrentProcessorNumber"
        | "InterlockedFlushSList"
        | "InterlockedPushEntrySList"
        | "AddVectoredExceptionHandler"
        | "RemoveVectoredExceptionHandler" => w32_ret_zero as *const () as usize,
        "CompareStringW" => w32_compare_string_w as *const () as usize,
        "LCMapStringW" => w32_lc_map_string_w as *const () as usize,
        "GetStringTypeW" => w32_get_string_type_w as *const () as usize,
        "VirtualQuery" => w32_virtual_query as *const () as usize,
        "DuplicateHandle" => w32_duplicate_handle as *const () as usize,
        "ProcessIdToSessionId" => w32_process_id_to_session_id as *const () as usize,
        "GetProcessAffinityMask" => w32_get_proc_affinity as *const () as usize,
        "SleepEx" => w32_sleep_ex as *const () as usize,
        "GetSystemDirectoryA" => w32_get_system_dir_a as *const () as usize,
        "GetWindowsDirectoryW" => w32_get_windows_dir_w as *const () as usize,
        "GetLongPathNameW" | "GetShortPathNameW" | "GetVolumePathNameW" => {
            w32_get_long_short_path_w as *const () as usize
        }
        "GetTempFileNameW" => w32_get_temp_file_name_w as *const () as usize,
        "GetLocaleInfoW" => w32_get_locale_info_w as *const () as usize,
        "GetLocaleInfoA" => w32_get_locale_info_a as *const () as usize,
        "CompareStringA" => w32_compare_string_a as *const () as usize,
        "lstrcmpiA" => w32_lstrcmpi_a as *const () as usize,
        "CreatePipe" => w32_create_pipe as *const () as usize,
        "GetDiskFreeSpaceA" => w32_get_disk_free_space_a as *const () as usize,
        "GetDiskFreeSpaceExA" => w32_get_disk_free_space_ex_w as *const () as usize,
        "GetLogicalDriveStringsA" => w32_get_logical_drive_strings_a as *const () as usize,
        "GetFileInformationByHandleEx" => w32_get_file_info_by_handle_ex as *const () as usize,
        "ReplaceFileW" => w32_replace_file_w as *const () as usize,
        "MoveFileExA" => w32_move_file_ex_a as *const () as usize,
        "GetSystemPowerStatus" => w32_get_system_power_status as *const () as usize,
        "GetProcessTimes" => w32_get_process_times as *const () as usize,
        "GetEnvironmentStrings" => w32_get_env_strings_a as *const () as usize,
        "FreeEnvironmentStringsA" => w32_free_env_strings_w as *const () as usize,
        "FormatMessageA" => w32_format_message_a as *const () as usize,
        "GetVolumeInformationA" => w32_get_volume_info_a as *const () as usize,
        "GetVolumeInformationW" => w32_get_volume_info_w as *const () as usize,
        "CreateToolhelp32Snapshot" => w32_create_toolhelp_snapshot as *const () as usize,
        "VirtualQueryEx" => w32_virtual_query_ex as *const () as usize,
        "ExitThread" | "FreeLibraryAndExitThread" => w32_exit_thread as *const () as usize,
        "K32GetModuleFileNameExA" => w32_get_module_file_name_a as *const () as usize,
        "K32GetModuleFileNameExW" => w32_get_module_file_name_w as *const () as usize,
        "InitOnceExecuteOnce" => w32_init_once_execute_once as *const () as usize,
        "DeleteFileA" => w32_delete_file_a as *const () as usize,
        "FindFirstFileA" => w32_find_first_file_a as *const () as usize,
        "FindFirstFileExA" => w32_find_first_file_ex_a as *const () as usize,
        "FindNextFileA" => w32_find_next_file_a as *const () as usize,
        "GetFullPathNameA" => w32_get_full_path_name_a as *const () as usize,
        "GetTempFileNameA" => w32_get_temp_file_name_a as *const () as usize,
        "GetComputerNameW" => w32_get_computer_name_w as *const () as usize,
        "GetWindowsDirectoryA" => w32_get_windows_dir_a as *const () as usize,
        "GetNativeSystemInfo" => w32_get_system_info as *const () as usize,
        "GetVersionExW" => w32_get_version_ex_w as *const () as usize,
        "QueryFullProcessImageNameW" => w32_query_full_process_image_name_w as *const () as usize,
        "QueryFullProcessImageNameA" => w32_query_full_process_image_name_a as *const () as usize,
        "lstrlenA" => w32_lstrlen_a as *const () as usize,
        "lstrcmpiW" => w32_lstrcmpi_w as *const () as usize,
        "GetThreadId" => w32_get_current_thread_id as *const () as usize,
        "GetMaximumProcessorCount" => w32_get_max_proc_count as *const () as usize,
        "GetPriorityClass" => w32_get_priority_class as *const () as usize,
        "HeapCreate" => w32_heap_create as *const () as usize,
        "CreateJobObjectW"
        | "CreateWaitableTimerExW"
        | "CreateMemoryResourceNotification"
        | "PowerCreateRequest" => w32_create_dummy_sync_handle as *const () as usize,
        "CheckRemoteDebuggerPresent" => w32_check_remote_debugger_present as *const () as usize,
        "GetFirmwareType" => w32_get_firmware_type as *const () as usize,
        "GetProcessHandleCount" => w32_get_process_handle_count as *const () as usize,
        "GetUserDefaultLocaleName" => w32_get_user_default_locale_name as *const () as usize,
        "LCIDToLocaleName" => w32_lcid_to_locale_name as *const () as usize,
        "ResolveLocaleName" => w32_resolve_locale_name as *const () as usize,
        "GetLocaleInfoEx" => w32_get_locale_info_ex as *const () as usize,
        "GetSystemDefaultLCID"
        | "GetThreadLocale"
        | "GetUserDefaultUILanguage"
        | "LocaleNameToLCID" => w32_get_user_default_lcid as *const () as usize,
        "GetLogicalDriveStringsW" => w32_get_logical_drive_strings_w as *const () as usize,
        "GetDiskFreeSpaceW" => w32_get_disk_free_space_w as *const () as usize,
        "GetDynamicTimeZoneInformation" => w32_get_dynamic_tz_info as *const () as usize,
        "FileTimeToLocalFileTime" | "LocalFileTimeToFileTime" => {
            w32_copy_filetime as *const () as usize
        }
        "TzSpecificLocalTimeToSystemTime" => w32_tz_to_sys_time as *const () as usize,
        "MapViewOfFileEx" => w32_map_view_of_file_ex as *const () as usize,
        "GetThreadTimes" => w32_get_thread_times as *const () as usize,
        "QueryProcessCycleTime" | "QueryThreadCycleTime" => {
            w32_query_cycle_time as *const () as usize
        }
        "GetThreadGroupAffinity" => w32_get_thread_group_affinity as *const () as usize,
        "IsValidLocale"
        | "SetFileAttributesA"
        | "CancelIo"
        | "CancelIoEx"
        | "SetNamedPipeHandleState"
        | "SetProcessShutdownParameters"
        | "SetInformationJobObject"
        | "AssignProcessToJobObject"
        | "TerminateJobObject"
        | "QueryInformationJobObject"
        | "CreateHardLinkW"
        | "HeapDestroy"
        | "GetMaximumProcessorGroupCount"
        | "FlushViewOfFile"
        | "FlushInstructionCache"
        | "LockFile"
        | "LockFileEx"
        | "UnlockFile"
        | "UnlockFileEx"
        | "SetFileInformationByHandle"
        | "SetDefaultDllDirectories"
        | "SetDllDirectoryW"
        | "SetProcessInformation"
        | "SetProcessMitigationPolicy"
        | "SetThreadInformation"
        | "SetThreadPriorityBoost"
        | "GetThreadPriorityBoost"
        | "SetWaitableTimer"
        | "RtlAddFunctionTable"
        | "RtlDeleteFunctionTable"
        | "PrefetchVirtualMemory"
        | "DiscardVirtualMemory"
        | "PowerSetRequest"
        | "PowerClearRequest"
        | "InitializeProcThreadAttributeList"
        | "UpdateProcThreadAttribute"
        | "DeleteProcThreadAttributeList"
        | "SetConsoleTextAttribute"
        | "AllocConsole"
        | "FreeConsole" => w32_ret_one as *const () as usize,
        "GetThreadPriority"
        | "GetOverlappedResult"
        | "GetPrivateProfileStringA"
        | "GetPrivateProfileStringW"
        | "GetDateFormatW"
        | "GetDateFormatEx"
        | "GetTimeFormatW"
        | "GetTimeFormatEx"
        | "GetCurrencyFormatEx"
        | "GetNumberFormatEx"
        | "GetBinaryTypeW"
        | "GetFinalPathNameByHandleW"
        | "GetVolumeNameForVolumeMountPointW"
        | "GetVolumePathNamesForVolumeNameW"
        | "HeapQueryInformation"
        | "HeapWalk"
        | "HeapCompact"
        | "Process32First"
        | "Process32FirstW"
        | "Process32Next"
        | "Process32NextW"
        | "Module32First"
        | "Module32FirstW"
        | "Module32Next"
        | "Module32NextW"
        | "FindFirstVolumeW"
        | "FindNextVolumeW"
        | "FindVolumeClose"
        | "FindResourceW"
        | "QueryDosDeviceW"
        | "ReadDirectoryChangesW"
        | "EnumResourceNamesW"
        | "EnumSystemLocalesW"
        | "EnumSystemLocalesEx"
        | "FoldStringW"
        | "LCMapStringEx"
        | "AttachConsole"
        | "ReadConsoleA"
        | "ReadConsoleW"
        | "GetConsoleDisplayMode"
        | "GetConsoleScreenBufferInfo"
        | "GenerateConsoleCtrlEvent"
        | "DebugActiveProcess"
        | "DebugActiveProcessStop"
        | "DebugBreak"
        | "K32EnumProcessModules"
        | "K32GetModuleBaseNameA"
        | "K32GetModuleInformation"
        | "K32GetMappedFileNameW"
        | "K32GetPerformanceInfo"
        | "K32GetProcessMemoryInfo"
        | "K32QueryWorkingSetEx"
        | "ReadProcessMemory"
        | "WriteProcessMemory"
        | "VirtualAllocEx"
        | "VirtualFreeEx"
        | "VirtualProtectEx"
        | "GetThreadContext"
        | "SetThreadContext"
        | "Wow64GetThreadContext"
        | "SetSystemPowerState"
        | "ReadFileEx"
        | "WriteFileEx"
        | "ConvertThreadToFiber"
        | "ConvertFiberToThread"
        | "CreateFiber"
        | "DeleteFiber"
        | "SwitchToFiber"
        | "RaiseException"
        | "RtlUnwind"
        | "RtlUnwindEx"
        | "CreateNamedPipeW"
        | "ConnectNamedPipe"
        | "DisconnectNamedPipe"
        | "TransactNamedPipe"
        | "WaitNamedPipeW"
        | "GetNamedPipeClientProcessId"
        | "GetNamedPipeServerProcessId"
        | "CreateRemoteThread"
        | "ClearCommError"
        | "EscapeCommFunction"
        | "GetCommModemStatus"
        | "GetCommState"
        | "PurgeComm"
        | "SetCommState"
        | "SetCommTimeouts"
        | "GetGeoInfoW"
        | "GetUserGeoID"
        | "GetLogicalProcessorInformation"
        | "GetProcessMitigationPolicy"
        | "GetThreadPreferredUILanguages"
        | "InterlockedPopEntrySList"
        | "RegisterWaitForSingleObject"
        | "UnregisterWait"
        | "UnregisterWaitEx"
        | "WerRegisterRuntimeExceptionModule" => w32_ret_zero as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
