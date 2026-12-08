//! Clean-room `extern "win64"` `msvcrt.dll` runtime shims so real unmodified
//! MSVC-compiled Windows 10/11 CLI binaries execute natively on Linux.

use crate::runtime::{
    _exit, PROCESS_ARGS, SUD_ALLOW, SUD_SELECTOR, SudGuard, invoke_kernel_nt_syscall,
    read_wide_cstr, write_wide_cstr,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;
use glassbone_uapi::{
    GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE, IoStatusBlock,
    NT_SSN_WRITE_FILE, nt_success,
};
use std::sync::Mutex;

static mut CRT_COMMODE: i32 = 0;
static mut CRT_FMODE: i32 = 0;

/// Minimal x64 MSVC `FILE` layout (48 bytes) matching `__iob_func()[0..3]`.
#[repr(C)]
#[derive(Clone, Copy)]
struct MsvcrtFile {
    ptr: *mut u8,
    cnt: i32,
    _pad0: i32,
    base: *mut u8,
    flag: i32,
    file: i32,
    charbuf: i32,
    bufsiz: i32,
    tmpfname: *mut u8,
}

static mut IOB_ARRAY: [MsvcrtFile; 3] = [
    MsvcrtFile {
        ptr: ptr::null_mut(),
        cnt: 0,
        _pad0: 0,
        base: ptr::null_mut(),
        flag: 1,
        file: 0,
        charbuf: 0,
        bufsiz: 0,
        tmpfname: ptr::null_mut(),
    },
    MsvcrtFile {
        ptr: ptr::null_mut(),
        cnt: 0,
        _pad0: 0,
        base: ptr::null_mut(),
        flag: 2,
        file: 1,
        charbuf: 0,
        bufsiz: 0,
        tmpfname: ptr::null_mut(),
    },
    MsvcrtFile {
        ptr: ptr::null_mut(),
        cnt: 0,
        _pad0: 0,
        base: ptr::null_mut(),
        flag: 2,
        file: 2,
        charbuf: 0,
        bufsiz: 0,
        tmpfname: ptr::null_mut(),
    },
];

struct WArgvStore {
    _strings: Vec<Vec<u16>>,
    ptrs: Vec<*mut u16>,
    env_ptrs: Vec<*mut u16>,
}
unsafe impl Send for WArgvStore {}

static WARGV_STORE: Mutex<Option<WArgvStore>> = Mutex::new(None);

extern "win64" fn crt_iob_func() -> *mut c_void {
    (&raw mut IOB_ARRAY) as *mut c_void
}

unsafe extern "win64" fn crt_fileno(stream: *const MsvcrtFile) -> i32 {
    if stream.is_null() {
        -1
    } else {
        unsafe { (*stream).file }
    }
}

extern "win64" fn crt_get_osfhandle(fd: i32) -> i64 {
    match fd {
        0 => GB_STD_INPUT_HANDLE as i64,
        1 => GB_STD_OUTPUT_HANDLE as i64,
        2 => GB_STD_ERROR_HANDLE as i64,
        _ => -1,
    }
}

extern "win64" fn crt_setmode(_fd: i32, _mode: i32) -> i32 {
    0x4000 // _O_TEXT
}

unsafe extern "win64" fn crt_fgetpos(_stream: *mut c_void, pos: *mut i64) -> i32 {
    if !pos.is_null() {
        unsafe { *pos = 0 };
    }
    0
}

unsafe extern "win64" fn crt_write(fd: i32, buf: *const c_void, count: u32) -> i32 {
    let _g = SudGuard::enter();
    let handle = match fd {
        1 => GB_STD_OUTPUT_HANDLE,
        2 => GB_STD_ERROR_HANDLE,
        _ => return -1,
    };
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = handle;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = buf as u64;
    args[6] = count as u64;
    let st = invoke_kernel_nt_syscall(NT_SSN_WRITE_FILE, args);
    if nt_success(st) {
        iosb.information as i32
    } else {
        -1
    }
}

extern "win64" fn crt_fflush(_stream: *mut c_void) -> i32 {
    0
}

extern "win64" fn crt_set_app_type(_app_type: i32) {}
extern "win64" fn crt_setusermatherr(_handler: *mut c_void) {}
extern "win64" fn crt_cexit() {}

extern "win64" fn crt_exit(code: i32) -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(code) }
}

extern "win64" fn crt_amsg_exit(code: i32) -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(code) }
}

extern "win64" fn crt_terminate() -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(3) }
}

extern "win64" fn crt_xcpt_filter(_code: u32, _info: *mut c_void) -> i32 {
    0
}

extern "win64" fn crt_c_specific_handler(
    _rec: *mut c_void,
    _frame: *mut c_void,
    _ctx: *mut c_void,
    _disp: *mut c_void,
) -> i32 {
    1 // ExceptionContinueSearch
}

unsafe extern "win64" fn crt_initterm(start: *const u64, end: *const u64) {
    if start.is_null() || end.is_null() {
        return;
    }
    let mut cur = start;
    while cur < end {
        let fn_addr = unsafe { *cur };
        if fn_addr != 0 {
            let init_fn: extern "win64" fn() = unsafe { core::mem::transmute(fn_addr) };
            init_fn();
        }
        cur = unsafe { cur.add(1) };
    }
}

unsafe extern "win64" fn crt_wgetmainargs(
    argc_out: *mut i32,
    argv_out: *mut *mut *mut u16,
    envp_out: *mut *mut *mut u16,
    _do_wildcard: i32,
    _startup_info: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let args = PROCESS_ARGS
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| vec!["app.exe".into()]);

    let mut strings: Vec<Vec<u16>> = args
        .iter()
        .map(|s| {
            let mut v: Vec<u16> = s.encode_utf16().collect();
            v.push(0);
            v
        })
        .collect();
    let mut ptrs: Vec<*mut u16> = strings.iter_mut().map(|v| v.as_mut_ptr()).collect();
    let argc = ptrs.len() as i32;
    ptrs.push(ptr::null_mut());
    let env_ptrs = vec![ptr::null_mut()];

    let store = WArgvStore {
        _strings: strings,
        ptrs,
        env_ptrs,
    };

    if let Ok(mut guard) = WARGV_STORE.lock() {
        *guard = Some(store);
        if let Some(st) = guard.as_mut() {
            if !argc_out.is_null() {
                unsafe { *argc_out = argc };
            }
            if !argv_out.is_null() {
                unsafe { *argv_out = st.ptrs.as_mut_ptr() };
            }
            if !envp_out.is_null() {
                unsafe { *envp_out = st.env_ptrs.as_mut_ptr() };
            }
        }
    }
    0
}

unsafe extern "win64" fn crt_wcsicmp(a: *const u16, b: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let sa = unsafe { read_wide_cstr(a, 4096) }.to_ascii_lowercase();
    let sb = unsafe { read_wide_cstr(b, 4096) }.to_ascii_lowercase();
    match sa.cmp(&sb) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

unsafe extern "win64" fn crt_wcschr(s: *const u16, ch: u16) -> *const u16 {
    if s.is_null() {
        return ptr::null();
    }
    let mut p = s;
    loop {
        let c = unsafe { *p };
        if c == ch {
            return p;
        }
        if c == 0 {
            return ptr::null();
        }
        p = unsafe { p.add(1) };
    }
}

/// Format a wide printf format string using an x64 Windows flat `u64` argument array.
unsafe fn format_wide_args(fmt: *const u16, args: &[u64]) -> String {
    let fmt_str = unsafe { read_wide_cstr(fmt, 4096) };
    let chars: Vec<char> = fmt_str.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut arg_idx = 0usize;

    let mut next_arg = || -> u64 {
        let v = args.get(arg_idx).copied().unwrap_or(0);
        arg_idx += 1;
        v
    };

    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i < chars.len() && chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        // Skip flags/width/precision
        while i < chars.len() && matches!(chars[i], '-' | '+' | ' ' | '#' | '0'..='9' | '.') {
            i += 1;
        }
        let mut is_short = false;
        let mut is_long = false;
        while i < chars.len() && matches!(chars[i], 'l' | 'h' | 'z' | 'I') {
            if chars[i] == 'h' {
                is_short = true;
            }
            if chars[i] == 'l' {
                is_long = true;
            }
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;
        match spec {
            's' if !is_short => {
                // In wide printf (fwprintf/vswprintf_s), %s / %ls is a wide string (UTF-16LE)
                let p = next_arg() as *const u16;
                out.push_str(&unsafe { read_wide_cstr(p, 4096) });
            }
            's' | 'S' => {
                let p = next_arg() as *const u8;
                if !p.is_null() {
                    let mut n = 0usize;
                    while n < 4096 && unsafe { *p.add(n) } != 0 {
                        n += 1;
                    }
                    let slice = unsafe { core::slice::from_raw_parts(p, n) };
                    out.push_str(&String::from_utf8_lossy(slice));
                }
            }
            'c' => {
                let c = (next_arg() as u32) & 0xFFFF;
                if let Some(ch) = char::from_u32(c) {
                    out.push(ch);
                }
            }
            'd' | 'i' => {
                let v = if is_long {
                    next_arg() as i64
                } else {
                    (next_arg() as i32) as i64
                };
                out.push_str(&v.to_string());
            }
            'u' => {
                let v = if is_long {
                    next_arg()
                } else {
                    (next_arg() as u32) as u64
                };
                out.push_str(&v.to_string());
            }
            'x' => out.push_str(&format!("{:x}", next_arg() as u32)),
            'X' => out.push_str(&format!("{:X}", next_arg() as u32)),
            'p' => out.push_str(&format!("0x{:016x}", next_arg())),
            _ => out.push('?'),
        }
    }
    out
}

unsafe extern "win64" fn crt_vscwprintf(fmt: *const u16, va: *const u64) -> i32 {
    let _g = SudGuard::enter();
    let slice = if va.is_null() {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(va, 8) }
    };
    let s = unsafe { format_wide_args(fmt, slice) };
    s.encode_utf16().count() as i32
}

unsafe extern "win64" fn crt_vswprintf_s(
    dst: *mut u16,
    cap: usize,
    fmt: *const u16,
    va: *const u64,
) -> i32 {
    let _g = SudGuard::enter();
    let slice = if va.is_null() {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(va, 8) }
    };
    let s = unsafe { format_wide_args(fmt, slice) };
    unsafe { write_wide_cstr(dst, cap, &s) as i32 }
}

unsafe extern "win64" fn crt_fwprintf(
    stream: *const MsvcrtFile,
    fmt: *const u16,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> i32 {
    let _g = SudGuard::enter();
    let fd = if stream.is_null() {
        1
    } else {
        unsafe { (*stream).file }
    };
    let formatted = unsafe { format_wide_args(fmt, &[a0, a1, a2, a3, a4, a5]) };
    let bytes = formatted.as_bytes();
    let handle = if fd == 2 {
        GB_STD_ERROR_HANDLE
    } else {
        GB_STD_OUTPUT_HANDLE
    };
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = handle;
    args[4] = (&mut iosb as *mut IoStatusBlock) as u64;
    args[5] = bytes.as_ptr() as u64;
    args[6] = bytes.len() as u64;
    let st = invoke_kernel_nt_syscall(NT_SSN_WRITE_FILE, args);
    if nt_success(st) {
        formatted.encode_utf16().count() as i32
    } else {
        -1
    }
}

pub fn resolve_msvcrt_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("msvcrt.dll") && !dll.eq_ignore_ascii_case("ucrtbase.dll") {
        return None;
    }

    let addr: usize = match sym {
        "_commode" => (&raw mut CRT_COMMODE) as usize,
        "_fmode" => (&raw mut CRT_FMODE) as usize,
        "__iob_func" => crt_iob_func as *const () as usize,
        "_fileno" => crt_fileno as *const () as usize,
        "_get_osfhandle" => crt_get_osfhandle as *const () as usize,
        "_setmode" => crt_setmode as *const () as usize,
        "fgetpos" => crt_fgetpos as *const () as usize,
        "_write" => crt_write as *const () as usize,
        "fflush" => crt_fflush as *const () as usize,
        "__set_app_type" => crt_set_app_type as *const () as usize,
        "__setusermatherr" => crt_setusermatherr as *const () as usize,
        "_cexit" => crt_cexit as *const () as usize,
        "exit" | "_exit" => crt_exit as *const () as usize,
        "_amsg_exit" => crt_amsg_exit as *const () as usize,
        "?terminate@@YAXXZ" => crt_terminate as *const () as usize,
        "_XcptFilter" => crt_xcpt_filter as *const () as usize,
        "__C_specific_handler" => crt_c_specific_handler as *const () as usize,
        "_initterm" => crt_initterm as *const () as usize,
        "__wgetmainargs" => crt_wgetmainargs as *const () as usize,
        "_wcsicmp" => crt_wcsicmp as *const () as usize,
        "wcschr" => crt_wcschr as *const () as usize,
        "_vscwprintf" => crt_vscwprintf as *const () as usize,
        "vswprintf_s" => crt_vswprintf_s as *const () as usize,
        "fwprintf" => crt_fwprintf as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
