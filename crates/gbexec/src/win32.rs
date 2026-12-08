//! Clean-room `extern "win64"` Win32 (`kernel32.dll` / `kernelbase.dll` / `api-ms-win-core-*`)
//! shims backed by `glassbone.ko` NT 10.0 syscalls.

use crate::runtime::{
    _exit, MAIN_IMAGE_BASE, SUD_ALLOW, SUD_SELECTOR, SudGuard, get_last_error, getpid,
    handle_nt_alloc_vm, handle_nt_free_vm, heap_alloc, heap_free, invoke_kernel_nt_syscall,
    read_wide_cstr, set_last_error, syscall, write_wide_cstr,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;
use glassbone_uapi::{
    IoStatusBlock, NT_SSN_CLOSE, NT_SSN_CREATE_FILE, NT_SSN_DELAY_EXECUTION,
    NT_SSN_DEVICE_IO_CONTROL_FILE, NT_SSN_QUERY_PERFORMANCE_COUNTER, NT_SSN_READ_FILE,
    NT_SSN_WRITE_FILE, ObjectAttributes, UnicodeString, nt_success,
};
use std::time::{SystemTime, UNIX_EPOCH};

const SYS_GETTID: i64 = 186;
const FILE_TYPE_PIPE: u32 = 3;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;

extern "win64" fn w32_get_std_handle(std_handle: u32) -> *mut c_void {
    (std_handle as usize) as *mut c_void
}

unsafe extern "win64" fn w32_write_file(
    h_file: *mut c_void,
    buf: *const c_void,
    len: u32,
    written: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = h_file as u64;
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
    let _g = SudGuard::enter();
    let mut iosb = IoStatusBlock::default();
    let mut args = [0u64; 11];
    args[0] = h_file as u64;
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
    let mut args = [0u64; 11];
    args[0] = h_obj as u64;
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

extern "win64" fn w32_heap_set_information(
    _heap: *mut c_void,
    _info_class: u32,
    _info: *mut c_void,
    _info_len: usize,
) -> i32 {
    1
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
        "DeviceIoControl" => w32_device_io_control as *const () as usize,
        "CloseHandle" => w32_close_handle as *const () as usize,
        "VirtualAlloc" => w32_virtual_alloc as *const () as usize,
        "VirtualFree" => w32_virtual_free as *const () as usize,
        "LocalAlloc" => w32_local_alloc as *const () as usize,
        "LocalFree" => w32_local_free as *const () as usize,
        "HeapSetInformation" => w32_heap_set_information as *const () as usize,
        "GetTickCount" => w32_get_tick_count as *const () as usize,
        "GetTickCount64" => w32_get_tick_count64 as *const () as usize,
        "QueryPerformanceCounter" => w32_query_performance_counter as *const () as usize,
        "GetSystemTimeAsFileTime" => w32_get_system_time_as_file_time as *const () as usize,
        "Sleep" => w32_sleep as *const () as usize,
        "GetCurrentProcess" => w32_get_current_process as *const () as usize,
        "GetCurrentProcessId" => w32_get_current_process_id as *const () as usize,
        "GetCurrentThreadId" => w32_get_current_thread_id as *const () as usize,
        "TerminateProcess" => w32_terminate_process as *const () as usize,
        "ExitProcess" => w32_exit_process as *const () as usize,
        "GetLastError" => w32_get_last_error as *const () as usize,
        "SetLastError" => w32_set_last_error as *const () as usize,
        "SetUnhandledExceptionFilter" => w32_set_unhandled_exception_filter as *const () as usize,
        "UnhandledExceptionFilter" => w32_unhandled_exception_filter as *const () as usize,
        "GetModuleHandleW" => w32_get_module_handle_w as *const () as usize,
        "GetFileType" => w32_get_file_type as *const () as usize,
        "GetConsoleMode" => w32_get_console_mode as *const () as usize,
        "GetEnvironmentVariableW" => w32_get_environment_variable_w as *const () as usize,
        "WideCharToMultiByte" => w32_wide_char_to_multi_byte as *const () as usize,
        "FormatMessageW" => w32_format_message_w as *const () as usize,
        "SetThreadUILanguage" => w32_set_thread_ui_language as *const () as usize,
        "RtlCaptureContext" => rtl_capture_context as *const () as usize,
        "RtlLookupFunctionEntry" => rtl_lookup_function_entry as *const () as usize,
        "RtlVirtualUnwind" => rtl_virtual_unwind as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
