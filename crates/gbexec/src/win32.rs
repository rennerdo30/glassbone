//! Clean-room `extern "win64"` Win32 (`kernel32.dll` / `kernelbase.dll` / `api-ms-win-core-*`)
//! shims backed by `glassbone.ko` NT 10.0 syscalls.

use crate::runtime::{
    _exit, MAIN_EXE_PATH, MAIN_IMAGE_BASE, PROCESS_ARGS, SUD_ALLOW, SUD_SELECTOR, SudGuard,
    dyn_get_proc_address, dyn_load_library, get_last_error, getpid, handle_nt_alloc_vm,
    handle_nt_free_vm, handle_nt_protect_vm, heap_alloc, heap_free, heap_realloc, heap_size,
    invoke_kernel_nt_syscall, read_ansi_cstr, read_wide_cstr, set_last_error, syscall, tls_alloc,
    tls_free, tls_get, tls_set, write_ansi_cstr, write_wide_cstr,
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

const SYS_GETTID: i64 = 186;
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

struct ThreadTable {
    next: u64,
    threads: HashMap<u64, ThreadWaiter>,
}

struct FindState {
    entries: Vec<(String, bool, u64)>,
    cursor: usize,
}

struct FindTable {
    next: u64,
    searches: HashMap<u64, FindState>,
}

static THREAD_TBL: Mutex<Option<ThreadTable>> = Mutex::new(None);
static FIND_TBL: Mutex<Option<FindTable>> = Mutex::new(None);

pub fn register_thread_waiter(waiter: ThreadWaiter) -> u64 {
    let mut g = THREAD_TBL.lock().unwrap();
    let tbl = g.get_or_insert_with(|| ThreadTable {
        next: THREAD_HANDLE_BASE,
        threads: HashMap::new(),
    });
    let h = tbl.next;
    tbl.next += 4;
    tbl.threads.insert(h, waiter);
    h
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

unsafe fn write_find_data_w(out: *mut u8, name: &str, is_dir: bool, size: u64) {
    unsafe {
        ptr::write_bytes(out, 0, 592);
        let attr: u32 = if is_dir { 0x10 } else { 0x80 };
        ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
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
    Iocp,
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
            SyncObj::Event { name, .. } | SyncObj::Mutex { name } => name.as_deref(),
            SyncObj::Iocp => None,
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
    {
        return tbl.objs.remove(&h).is_some();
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
    let want_read = (access & 0x8000_0000) != 0 || (access & 0x1000_0000) != 0 || !want_write;
    opts.read(want_read).write(want_write);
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
            let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len as usize) };
            match f.read(slice) {
                Ok(n) => {
                    if !nread.is_null() {
                        unsafe { *nread = n as u32 };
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
    unsafe { getpid() as u32 }
}

extern "win64" fn w32_get_current_thread_id() -> u32 {
    let _g = SudGuard::enter();
    unsafe { syscall(SYS_GETTID) as u32 }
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
    if name.is_null() {
        MAIN_IMAGE_BASE.load(Ordering::Acquire) as usize as *mut c_void
    } else {
        ptr::null_mut()
    }
}

extern "win64" fn w32_get_file_type(_h_file: *mut c_void) -> u32 {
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
    unsafe {
        ptr::write_bytes(out, 0, 48);
        ptr::copy_nonoverlapping(9u16.to_le_bytes().as_ptr(), out, 2); // PROCESSOR_ARCHITECTURE_AMD64
        ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(0x10000u64.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(0x7FFF_FFFE_FFFFu64.to_le_bytes().as_ptr(), out.add(16), 8);
        ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out.add(24), 8);
        ptr::copy_nonoverlapping(4u32.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), out.add(40), 4);
    }
}

unsafe extern "win64" fn w32_global_memory_status_ex(out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let four_gb: u64 = 4 * 1024 * 1024 * 1024;
    unsafe {
        ptr::write_bytes(out, 0, 64);
        ptr::copy_nonoverlapping(64u32.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(25u32.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(four_gb.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping((four_gb / 2).to_le_bytes().as_ptr(), out.add(16), 8);
        ptr::copy_nonoverlapping(four_gb.to_le_bytes().as_ptr(), out.add(24), 8);
        ptr::copy_nonoverlapping((four_gb / 2).to_le_bytes().as_ptr(), out.add(32), 8);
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
    dyn_load_library(&s).unwrap_or(0) as usize as *mut c_void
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
        dyn_load_library(&s).unwrap_or(0) as usize as *mut c_void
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
        dyn_load_library(&s).unwrap_or(0) as usize as *mut c_void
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
    s.replace('\\', "/")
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
                SyncObj::Mutex { .. } | SyncObj::Iocp => return WAIT_OBJECT_0,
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

unsafe extern "win64" fn w32_wait_for_multiple_objects(
    count: u32,
    handles: *const *mut c_void,
    _wait_all: i32,
    timeout_ms: u32,
) -> u32 {
    if count == 0 || handles.is_null() {
        return WAIT_FAILED;
    }
    for i in 0..count {
        let h = unsafe { *handles.add(i as usize) };
        if w32_wait_for_single_object(h, 0) == WAIT_OBJECT_0 {
            return WAIT_OBJECT_0 + i;
        }
    }
    if timeout_ms > 0 {
        std::thread::sleep(Duration::from_millis(timeout_ms.min(10) as u64));
    }
    WAIT_TIMEOUT
}

extern "win64" fn w32_create_iocp(
    _file: *mut c_void,
    existing: *mut c_void,
    _key: usize,
    _threads: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    if !existing.is_null() {
        return existing;
    }
    alloc_sync_handle(SyncObj::Iocp)
}

unsafe extern "win64" fn w32_get_full_path_name_w(
    name: *const u16,
    buf_len: u32,
    buf: *mut u16,
    _file_part: *mut *mut u16,
) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(name, 512) };
    unsafe { write_wide_cstr(buf, buf_len as usize, &s) as u32 }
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
    let s = win_path_to_linux(&unsafe { read_wide_cstr(path, 512) });
    match std::fs::metadata(Path::new(&s)) {
        Ok(m) => {
            unsafe {
                ptr::write_bytes(out, 0, 36);
                let attr: u32 = if m.is_dir() { 0x10 } else { 0x80 };
                let sz = m.len();
                ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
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
            _ => return u32::MAX,
        };
        if let Ok(pos) = f.seek(from) {
            if !dist_high.is_null() {
                unsafe { *dist_high = (pos >> 32) as i32 };
            }
            return pos as u32;
        }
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
    _flags: u32,
    out_tid: *mut u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    if let Some((h, tid)) = crate::runtime::spawn_win32_thread(start as u64, param as u64) {
        if !out_tid.is_null() {
            unsafe { *out_tid = tid };
        }
        return h as usize as *mut c_void;
    }
    ptr::null_mut()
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
            entries.push((name, is_dir, sz));
        }
    }
    if entries.is_empty() {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return invalid;
    }
    unsafe { write_find_data_w(out, &entries[0].0, entries[0].1, entries[0].2) };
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
        let (ref name, is_dir, sz) = st.entries[st.cursor];
        unsafe { write_find_data_w(out, name, is_dir, sz) };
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

unsafe extern "win64" fn w32_move_file_ex_w(src: *const u16, dst: *const u16, _flags: u32) -> i32 {
    let _g = SudGuard::enter();
    let s = win_path_to_linux(&unsafe { read_wide_cstr(src, 512) });
    let d = win_path_to_linux(&unsafe { read_wide_cstr(dst, 512) });
    i32::from(std::fs::rename(Path::new(&s), Path::new(&d)).is_ok())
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
            _ => return 0,
        };
        if let Ok(pos) = f.seek(from) {
            if !new_pos.is_null() {
                unsafe { *new_pos = pos as i64 };
            }
            return 1;
        }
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
        unsafe {
            ptr::write_bytes(out, 0, 52);
            let attr: u32 = if m.is_dir() { 0x10 } else { 0x80 };
            let sz = m.len();
            ptr::copy_nonoverlapping(attr.to_le_bytes().as_ptr(), out, 4);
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
    if !dst_h.is_null() {
        unsafe { *dst_h = src_h };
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
        | "EnterCriticalSection"
        | "LeaveCriticalSection"
        | "DeleteCriticalSection"
        | "InitializeSRWLock"
        | "AcquireSRWLockExclusive"
        | "ReleaseSRWLockExclusive"
        | "AcquireSRWLockShared"
        | "ReleaseSRWLockShared"
        | "InitializeConditionVariable"
        | "WakeConditionVariable"
        | "WakeAllConditionVariable"
        | "InitializeSListHead" => w32_nop_void as *const () as usize,
        "InitializeCriticalSectionAndSpinCount"
        | "InitializeCriticalSectionEx"
        | "TryEnterCriticalSection"
        | "TryAcquireSRWLockExclusive"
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
        "GetExitCodeThread" => w32_get_exit_code_thread as *const () as usize,
        "FindFirstFileW" => w32_find_first_file_w as *const () as usize,
        "FindFirstFileExW" => w32_find_first_file_ex_w as *const () as usize,
        "FindNextFileW" => w32_find_next_file_w as *const () as usize,
        "FindClose" => w32_find_close as *const () as usize,
        "DeleteFileW" => w32_delete_file_w as *const () as usize,
        "RemoveDirectoryW" => w32_remove_directory_w as *const () as usize,
        "RemoveDirectoryA" => w32_remove_directory_a as *const () as usize,
        "MoveFileExW" => w32_move_file_ex_w as *const () as usize,
        "CopyFileExW" => w32_copy_file_ex_w as *const () as usize,
        "SetFilePointerEx" => w32_set_file_pointer_ex as *const () as usize,
        "SetEndOfFile" => w32_set_end_of_file as *const () as usize,
        "GetFileInformationByHandle" => w32_get_file_info_by_handle as *const () as usize,
        "GetDiskFreeSpaceExW" => w32_get_disk_free_space_ex_w as *const () as usize,
        "GetDriveTypeW" => w32_get_drive_type_w as *const () as usize,
        "GetTimeZoneInformation" => w32_get_time_zone_info as *const () as usize,
        "GetSystemTime" => w32_get_system_time as *const () as usize,
        "FileTimeToSystemTime" => w32_file_time_to_system_time as *const () as usize,
        "SystemTimeToFileTime" => w32_system_time_to_file_time as *const () as usize,
        "SystemTimeToTzSpecificLocalTime" => w32_sys_time_to_tz_local as *const () as usize,
        "GetProductInfo" => w32_get_product_info as *const () as usize,
        "VerSetConditionMask" => w32_ver_set_cond_mask as *const () as usize,
        "VerifyVersionInfoW"
        | "SetFileAttributesW"
        | "SetFileTime"
        | "GetFileTime"
        | "SetThreadPriority"
        | "SetFileCompletionNotificationModes"
        | "PostQueuedCompletionStatus"
        | "SetConsoleCtrlHandler"
        | "SetConsoleMode"
        | "SetStdHandle" => w32_ret_one as *const () as usize,
        "IsBadWritePtr"
        | "PeekNamedPipe"
        | "GetProcessHeaps"
        | "GetLogicalProcessorInformationEx"
        | "SuspendThread"
        | "ResumeThread"
        | "TerminateThread"
        | "SleepConditionVariableSRW"
        | "CreateProcessW"
        | "OpenProcess"
        | "GetExitCodeProcess"
        | "OpenThread"
        | "CreateSymbolicLinkW" => w32_ret_zero as *const () as usize,
        "CompareStringW" => w32_compare_string_w as *const () as usize,
        "LCMapStringW" => w32_lc_map_string_w as *const () as usize,
        "GetStringTypeW" => w32_get_string_type_w as *const () as usize,
        "VirtualQuery" => w32_virtual_query as *const () as usize,
        "DuplicateHandle" => w32_duplicate_handle as *const () as usize,
        "ProcessIdToSessionId" => w32_process_id_to_session_id as *const () as usize,
        "GetProcessAffinityMask" => w32_get_proc_affinity as *const () as usize,
        "SleepEx" => w32_sleep_ex as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
