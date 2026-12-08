//! `gbexec`: Pure-Rust, zero-virtualization, zero-Wine x86_64 Windows PE64 `.exe` / `.dll` runner.
//!
//! Architecture:
//!   - Maps PE32+ binaries via `glassbone-pe` with strict W^X page protections
//!   - Sets up real x86_64 Windows TEB + PEB on `%gs` (`arch_prctl(ARCH_SET_GS)`)
//!   - Traps raw Windows NT 10.0 `syscall` instructions via `PR_SET_SYSCALL_USER_DISPATCH`
//!     and routes them directly into `glassbone.ko`
//!   - Uses native Rust `extern "win64"` ABI for Win32/NT shims and PE entry points
//!   - Supports `--sysroot <Windows/System32>` to load real Windows ISO DLLs

use core::arch::global_asm;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, Ordering};
use glassbone_pe::{
    ExportTarget, PE_SCN_MEM_EXECUTE, PE_SCN_MEM_WRITE, PeMeta, apply_relocations, find_export,
    for_each_export, for_each_section, map_sections, parse_ntdll_syscall_stub, resolve_imports,
    validate,
};
use glassbone_uapi::{
    GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE, GLASSBONE_DEVICE_PATH,
    GLASSBONE_IOC_NT_SYSCALL, GbNtSyscall, IoStatusBlock, NT_SSN_ALLOCATE_VIRTUAL_MEMORY,
    NT_SSN_CLOSE, NT_SSN_CREATE_FILE, NT_SSN_DELAY_EXECUTION, NT_SSN_DEVICE_IO_CONTROL_FILE,
    NT_SSN_FREE_VIRTUAL_MEMORY, NT_SSN_PROTECT_VIRTUAL_MEMORY, NT_SSN_QUERY_PERFORMANCE_COUNTER,
    NT_SSN_QUERY_SYSTEM_INFORMATION, NT_SSN_READ_FILE, NT_SSN_TERMINATE_PROCESS, NT_SSN_WRITE_FILE,
    ObjectAttributes, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL, UnicodeString, nt_success,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

/* ---------------- Linux x86_64 Low-Level ABI Constants & Externs ---------------- */

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_FIXED: i32 = 0x10;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

const KUSER_SHARED_DATA_ADDR: usize = 0x7FFE_0000;
const SSN_TABLE_SIZE: usize = 4096;
const SSN_UNMAPPED: u32 = u32::MAX;

const SIGSYS: i32 = 31;
const SA_SIGINFO: u64 = 0x0000_0004;
const SA_RESTORER: u64 = 0x0400_0000;

const SYS_RT_SIGACTION: i64 = 13;
const SYS_ARCH_PRCTL: i64 = 158;
const SYS_GETTID: i64 = 186;
const ARCH_SET_GS: u64 = 0x1001;

const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_ON: u64 = 1;
const SUD_ALLOW: u8 = 0;
const SUD_BLOCK: u8 = 1;

/* x86_64 Linux ucontext gregs[] indices */
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RSP: usize = 15;

#[repr(C)]
struct KernelSigAction {
    handler: unsafe extern "C" fn(i32, *mut c_void, *mut c_void),
    flags: u64,
    restorer: unsafe extern "C" fn(),
    mask: u64,
}

#[repr(C)]
struct MContext {
    gregs: [i64; 23],
}

#[repr(C)]
struct UContext {
    uc_flags: u64,
    uc_link: *mut c_void,
    uc_stack_sp: *mut c_void,
    uc_stack_flags: i32,
    _pad0: i32,
    uc_stack_size: usize,
    uc_mcontext: MContext,
}

unsafe extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64)
    -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn getpid() -> i32;
    fn _exit(status: i32) -> !;
}

/*
 * Dedicated rt_sigreturn trampoline exempted in PR_SET_SYSCALL_USER_DISPATCH.
 * Trailing `nop` instructions ensure RIP right after `syscall` remains strictly
 * inside [gb_sigreturn_restorer, gb_sigreturn_restorer_end).
 */
global_asm!(
    ".text",
    ".p2align 4",
    ".globl gb_sigreturn_restorer",
    ".globl gb_sigreturn_restorer_end",
    "gb_sigreturn_restorer:",
    "  mov eax, 15",
    "  syscall",
    "  nop",
    "  nop",
    "gb_sigreturn_restorer_end:",
);

unsafe extern "C" {
    fn gb_sigreturn_restorer();
    fn gb_sigreturn_restorer_end();
}

/* ---------------- Global Runtime State ---------------- */

static GB_FD: AtomicI32 = AtomicI32::new(-1);
static SUD_SELECTOR: AtomicU8 = AtomicU8::new(SUD_ALLOW);
static TRACE_SYSCALLS: AtomicU8 = AtomicU8::new(0);

/// Signal-safe runtime SSN remapping table: `runtime_ssn -> canonical_gb_ssn`.
/// Populated automatically by scanning a real Windows ISO `ntdll.dll` so
/// Windows 10 22H2, Windows 11 23H2/24H2/25H2+ all map seamlessly.
static SSN_MAP: [AtomicU32; SSN_TABLE_SIZE] =
    [const { AtomicU32::new(SSN_UNMAPPED) }; SSN_TABLE_SIZE];

fn canonical_ssn_for_name(name: &str) -> Option<u32> {
    match name {
        "NtReadFile" => Some(NT_SSN_READ_FILE),
        "NtDeviceIoControlFile" => Some(NT_SSN_DEVICE_IO_CONTROL_FILE),
        "NtWriteFile" => Some(NT_SSN_WRITE_FILE),
        "NtClose" => Some(NT_SSN_CLOSE),
        "NtAllocateVirtualMemory" => Some(NT_SSN_ALLOCATE_VIRTUAL_MEMORY),
        "NtFreeVirtualMemory" => Some(NT_SSN_FREE_VIRTUAL_MEMORY),
        "NtTerminateProcess" => Some(NT_SSN_TERMINATE_PROCESS),
        "NtQueryPerformanceCounter" => Some(NT_SSN_QUERY_PERFORMANCE_COUNTER),
        "NtDelayExecution" => Some(NT_SSN_DELAY_EXECUTION),
        "NtQuerySystemInformation" => Some(NT_SSN_QUERY_SYSTEM_INFORMATION),
        "NtProtectVirtualMemory" => Some(NT_SSN_PROTECT_VIRTUAL_MEMORY),
        "NtCreateFile" => Some(NT_SSN_CREATE_FILE),
        _ => None,
    }
}

fn scan_ntdll_ssns(img: &[u8], meta: &PeMeta) {
    let mut total_stubs = 0usize;
    let mut mapped_known = 0usize;
    let _ = for_each_export(img, meta, |name, rva| {
        if !name.starts_with("Nt") {
            return;
        }
        if let Some(runtime_ssn) = parse_ntdll_syscall_stub(img, rva) {
            total_stubs += 1;
            if let Some(canonical) = canonical_ssn_for_name(name)
                && (runtime_ssn as usize) < SSN_TABLE_SIZE
            {
                SSN_MAP[runtime_ssn as usize].store(canonical, Ordering::Release);
                mapped_known += 1;
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    eprintln!(
                        "[gbexec] ntdll.dll dynamic SSN: {name} -> 0x{runtime_ssn:04x} (canonical 0x{canonical:04x})"
                    );
                }
            }
        }
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec] scanned real ntdll.dll: {total_stubs} syscall stubs discovered ({mapped_known} mapped to glassbone.ko)"
        );
    }
}

#[inline]
fn resolve_canonical_ssn(raw_ssn: u32) -> u32 {
    if (raw_ssn as usize) < SSN_TABLE_SIZE {
        let mapped = SSN_MAP[raw_ssn as usize].load(Ordering::Acquire);
        if mapped != SSN_UNMAPPED {
            return mapped;
        }
    }
    raw_ssn
}

struct LoadedModule {
    name: String,
    base: *mut u8,
    meta: PeMeta,
}
unsafe impl Send for LoadedModule {}

struct LoaderState {
    sysroot: Option<PathBuf>,
    modules: Vec<LoadedModule>,
}

static LOADER: Mutex<LoaderState> = Mutex::new(LoaderState {
    sysroot: None,
    modules: Vec::new(),
});

/* ---------------- Kernel NT 10.0 Syscall Dispatch ---------------- */

fn invoke_kernel_nt_syscall(ssn: u32, args: [u64; 11]) -> i32 {
    let fd = GB_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let mut req = GbNtSyscall {
        ssn,
        nt_status: 0,
        args,
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_NT_SYSCALL, &mut req) };
    if rc < 0 {
        STATUS_UNSUCCESSFUL
    } else {
        req.nt_status
    }
}

unsafe fn handle_nt_alloc_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[3] as *mut u64;
    let protect = args[5] as u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let req_size = (unsafe { *size_ptr }) as usize;
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned = (req_size + 4095) & !4095;
    let mut prot = PROT_READ | PROT_WRITE;
    if protect == 0x40 || protect == 0x20 {
        prot |= PROT_EXEC;
    }
    let hint = unsafe { *base_ptr } as *mut c_void;
    let mapped = unsafe { mmap(hint, aligned, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    if mapped == MAP_FAILED {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    unsafe {
        *base_ptr = mapped as u64;
        *size_ptr = aligned as u64;
    }
    STATUS_SUCCESS
}

unsafe fn handle_nt_free_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *const u64;
    let size_ptr = args[2] as *const u64;
    if base_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let base = unsafe { *base_ptr };
    if base == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let sz = if !size_ptr.is_null() && unsafe { *size_ptr } != 0 {
        (unsafe { *size_ptr }) as usize
    } else {
        4096
    };
    unsafe { munmap(base as *mut c_void, (sz + 4095) & !4095) };
    STATUS_SUCCESS
}

unsafe fn handle_nt_protect_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *const u64;
    let size_ptr = args[2] as *const u64;
    let new_prot = args[3] as u32;
    let old_prot = args[4] as *mut u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut prot = PROT_READ;
    if new_prot == 0x04 || new_prot == 0x40 {
        prot |= PROT_WRITE;
    }
    if new_prot == 0x20 || new_prot == 0x40 {
        prot |= PROT_EXEC;
    }
    let base = ((unsafe { *base_ptr }) as usize) & !4095;
    let len = (((unsafe { *size_ptr }) as usize) + 4095) & !4095;
    if unsafe { mprotect(base as *mut c_void, len, prot) } != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    if !old_prot.is_null() {
        unsafe { *old_prot = 0x04 };
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn gb_sigsys_handler(_sig: i32, _info: *mut c_void, uctx: *mut c_void) {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);

    let uc = unsafe { &mut *(uctx as *mut UContext) };
    let raw_ssn = uc.uc_mcontext.gregs[REG_RAX] as u32;
    let ssn = resolve_canonical_ssn(raw_ssn);
    let mut args = [0u64; 11];
    args[0] = uc.uc_mcontext.gregs[REG_R10] as u64;
    args[1] = uc.uc_mcontext.gregs[REG_RDX] as u64;
    args[2] = uc.uc_mcontext.gregs[REG_R8] as u64;
    args[3] = uc.uc_mcontext.gregs[REG_R9] as u64;

    let rsp = uc.uc_mcontext.gregs[REG_RSP] as *const u64;
    for i in 0..7 {
        args[4 + i] = unsafe { *rsp.add(5 + i) };
    }

    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] trapped NT syscall raw=0x{raw_ssn:04x} canon=0x{ssn:04x} (a0=0x{:x}, a1=0x{:x})",
            args[0],
            args[1]
        );
    }

    let status = match ssn {
        NT_SSN_TERMINATE_PROCESS => unsafe { _exit(args[1] as i32) },
        NT_SSN_ALLOCATE_VIRTUAL_MEMORY => unsafe { handle_nt_alloc_vm(&args) },
        NT_SSN_FREE_VIRTUAL_MEMORY => unsafe { handle_nt_free_vm(&args) },
        NT_SSN_PROTECT_VIRTUAL_MEMORY => unsafe { handle_nt_protect_vm(&args) },
        _ => invoke_kernel_nt_syscall(ssn, args),
    };

    uc.uc_mcontext.gregs[REG_RAX] = status as i64;
    SUD_SELECTOR.store(SUD_BLOCK, Ordering::Release);
}

/* ---------------- Native Rust `extern "win64"` Win32 Shims ---------------- */

struct SudGuard(u8);
impl SudGuard {
    #[inline]
    fn enter() -> Self {
        let prev = SUD_SELECTOR.swap(SUD_ALLOW, Ordering::AcqRel);
        Self(prev)
    }
}
impl Drop for SudGuard {
    #[inline]
    fn drop(&mut self) {
        SUD_SELECTOR.store(self.0, Ordering::Release);
    }
}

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
        2 => 5, // CREATE_ALWAYS -> FILE_OVERWRITE_IF
        3 => 1, // OPEN_EXISTING -> FILE_OPEN
        _ => 3, // FILE_OPEN_IF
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

extern "win64" fn w32_sleep(ms: u32) {
    let _g = SudGuard::enter();
    let rel: i64 = -(ms as i64) * 10_000;
    let mut args = [0u64; 11];
    args[1] = (&rel as *const i64) as u64;
    invoke_kernel_nt_syscall(NT_SSN_DELAY_EXECUTION, args);
}

extern "win64" fn w32_get_current_process_id() -> u32 {
    let _g = SudGuard::enter();
    unsafe { getpid() as u32 }
}

extern "win64" fn w32_exit_process(code: u32) -> ! {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    unsafe { _exit(code as i32) }
}

fn resolve_builtin_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("kernel32.dll") && !dll.eq_ignore_ascii_case("kernelbase.dll") {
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
        "GetTickCount64" => w32_get_tick_count64 as *const () as usize,
        "Sleep" => w32_sleep as *const () as usize,
        "GetCurrentProcessId" => w32_get_current_process_id as *const () as usize,
        "ExitProcess" => w32_exit_process as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}

/* ---------------- PE64 Mapping + --sysroot Windows ISO DLL Loader ---------------- */

fn find_in_sysroot(dll_name: &str) -> Option<PathBuf> {
    let root = LOADER.lock().ok()?.sysroot.clone()?;
    for entry in fs::read_dir(&root).ok()?.flatten() {
        if let Some(fname) = entry.file_name().to_str()
            && fname.eq_ignore_ascii_case(dll_name)
        {
            return Some(entry.path());
        }
    }
    None
}

fn find_export_in_loaded(dll_name: &str, sym_name: &str, depth: usize) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    let fwd_target: Option<(String, String)> = {
        let state = LOADER.lock().ok()?;
        let m = state
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(dll_name))?;
        let img = unsafe { core::slice::from_raw_parts(m.base, m.meta.size_of_image as usize) };
        match find_export(img, &m.meta, sym_name).ok()?? {
            ExportTarget::Rva(rva) => return Some(m.base as u64 + rva as u64),
            ExportTarget::Forwarder(fwd) => {
                let (t_dll, t_sym) = fwd.split_once('.')?;
                let full_dll = if t_dll.contains('.') {
                    t_dll.to_string()
                } else {
                    format!("{t_dll}.dll")
                };
                Some((full_dll, t_sym.to_string()))
            }
        }
    };

    let (target_dll, target_sym) = fwd_target?;
    resolve_symbol(&target_dll, &target_sym, depth + 1)
}

fn resolve_symbol(dll: &str, sym: &str, depth: usize) -> Option<u64> {
    // Map Windows API Set virtual DLLs to their real host DLLs
    let effective_dll = if dll.to_ascii_lowercase().starts_with("api-ms-win-core-") {
        "kernelbase.dll"
    } else {
        dll
    };

    if let Some(addr) = find_export_in_loaded(effective_dll, sym, depth) {
        return Some(addr);
    }
    if let Some(dll_path) = find_in_sysroot(effective_dll)
        && let Some(pstr) = dll_path.to_str()
        && load_pe_module(pstr, effective_dll).is_ok()
        && let Some(addr) = find_export_in_loaded(effective_dll, sym, depth)
    {
        return Some(addr);
    }
    resolve_builtin_shim(effective_dll, sym)
}

fn load_pe_module(path: &str, mod_name: &str) -> Result<(*mut u8, PeMeta), String> {
    let raw = fs::read(path).map_err(|e| format!("read '{path}': {e}"))?;
    let meta = validate(&raw).map_err(|e| format!("invalid PE64 '{path}': {e:?}"))?;

    let aligned_size = ((meta.size_of_image as usize) + 4095) & !4095;
    let base = unsafe {
        mmap(
            meta.preferred_base as *mut c_void,
            aligned_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base == MAP_FAILED {
        return Err(format!("mmap failed for '{path}'"));
    }

    let img_slice =
        unsafe { core::slice::from_raw_parts_mut(base as *mut u8, meta.size_of_image as usize) };
    map_sections(&raw, &meta, img_slice).map_err(|e| format!("map_sections '{path}': {e:?}"))?;
    apply_relocations(img_slice, &meta, base as u64)
        .map_err(|e| format!("relocations '{path}': {e:?}"))?;

    if let Ok(mut state) = LOADER.lock() {
        state.modules.push(LoadedModule {
            name: mod_name.to_string(),
            base: base as *mut u8,
            meta,
        });
    }

    if mod_name.eq_ignore_ascii_case("ntdll.dll") {
        scan_ntdll_ssns(img_slice, &meta);
    }

    let mut missing_desc = String::new();
    let res = resolve_imports(img_slice, &meta, |dll, sym| {
        if let Some(addr) = resolve_symbol(dll, sym, 0) {
            return Some(addr);
        }
        missing_desc = format!("{dll}!{sym}");
        None
    });
    if let Err(e) = res {
        return Err(format!("resolve_imports '{path}': {e:?} ({missing_desc})"));
    }

    // Apply strict W^X page permissions per section
    for_each_section(img_slice, &meta, |s| {
        let vsize = if s.virtual_size != 0 {
            s.virtual_size
        } else {
            s.raw_size
        };
        if vsize == 0 || s.virtual_address >= meta.size_of_image {
            return;
        }
        let start = ((base as usize) + (s.virtual_address as usize)) & !4095;
        let end =
            (((base as usize) + (s.virtual_address as usize) + (vsize as usize)) + 4095) & !4095;
        if end <= start {
            return;
        }
        let prot = if (s.characteristics & PE_SCN_MEM_EXECUTE) != 0 {
            PROT_READ | PROT_EXEC
        } else if (s.characteristics & PE_SCN_MEM_WRITE) != 0 {
            PROT_READ | PROT_WRITE
        } else {
            PROT_READ
        };
        unsafe { mprotect(start as *mut c_void, end - start, prot) };
    })
    .map_err(|e| format!("section protect '{path}': {e:?}"))?;

    Ok((base as *mut u8, meta))
}

/* ---------------- KUSER_SHARED_DATA at 0x7FFE0000 ---------------- */

/// Map the fixed Windows x64 `KUSER_SHARED_DATA` page at `0x7FFE0000`.
/// Real Microsoft `ntdll.dll` reads `[0x7FFE0308]` (`SystemCall`) inside every
/// syscall stub before executing `syscall` (`0F 05`).
fn setup_kuser_shared_data() -> Result<(), String> {
    let p = unsafe {
        mmap(
            KUSER_SHARED_DATA_ADDR as *mut c_void,
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1,
            0,
        )
    };
    if p == MAP_FAILED || (p as usize) != KUSER_SHARED_DATA_ADDR {
        return Err(format!(
            "mmap KUSER_SHARED_DATA at 0x{KUSER_SHARED_DATA_ADDR:x} failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let base = p as *mut u8;
    unsafe {
        let write_u32 = |off: usize, v: u32| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), base.add(off), 4);
        };
        // TickCountMultiplier (+0x0004)
        write_u32(0x0004, 0x0FA0_0000);
        // NtMajorVersion (+0x0260), NtMinorVersion (+0x0264), NtBuildNumber (+0x026C)
        write_u32(0x0260, 10);
        write_u32(0x0264, 0);
        write_u32(0x026C, 26100);
        // SystemCall (+0x0308): 0 => execute `syscall` (not `int 2Eh`)
        write_u32(0x0308, 0);

        mprotect(p, 4096, PROT_READ);
    }
    Ok(())
}

/* ---------------- Real x86_64 Windows TEB + PEB on %gs ---------------- */

fn setup_teb_peb(image_base: *mut u8) -> Result<(), String> {
    let alloc_page = || -> Result<*mut u8, String> {
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            Err("mmap TEB/PEB page failed".into())
        } else {
            Ok(p as *mut u8)
        }
    };

    let teb = alloc_page()?;
    let peb = alloc_page()?;
    let params = alloc_page()?;

    unsafe {
        let write_u64 = |p: *mut u8, off: usize, v: u64| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
        };
        let write_u32 = |p: *mut u8, off: usize, v: u32| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
        };
        let write_u16 = |p: *mut u8, off: usize, v: u16| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
        };

        // RTL_USER_PROCESS_PARAMETERS standard handles
        write_u64(params, 0x20, GB_STD_INPUT_HANDLE);
        write_u64(params, 0x28, GB_STD_OUTPUT_HANDLE);
        write_u64(params, 0x30, GB_STD_ERROR_HANDLE);

        // PEB x64: ImageBase (+0x10), ProcessParameters (+0x20),
        // OSMajorVersion (+0x118), OSMinorVersion (+0x11C), OSBuildNumber (+0x120)
        write_u64(peb, 0x10, image_base as u64);
        write_u64(peb, 0x20, params as u64);
        write_u32(peb, 0x118, 10);
        write_u32(peb, 0x11C, 0);
        write_u16(peb, 0x120, 26100);

        // TEB x64: Self (+0x30), PID (+0x40), TID (+0x48), PEB (+0x60)
        write_u64(teb, 0x30, teb as u64);
        write_u64(teb, 0x40, getpid() as u64);
        write_u64(teb, 0x48, syscall(SYS_GETTID) as u64);
        write_u64(teb, 0x60, peb as u64);

        if syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, teb as u64) != 0 {
            return Err(format!(
                "arch_prctl(ARCH_SET_GS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut exe_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sysroot" if i + 1 < args.len() => {
                if let Ok(mut st) = LOADER.lock() {
                    st.sysroot = Some(PathBuf::from(&args[i + 1]));
                }
                i += 2;
            }
            "--trace" => {
                TRACE_SYSCALLS.store(1, Ordering::Relaxed);
                i += 1;
            }
            other => {
                if exe_path.is_none() {
                    exe_path = Some(other.to_string());
                }
                i += 1;
            }
        }
    }

    if let Ok(env_root) = env::var("GLASSBONE_SYSROOT")
        && !env_root.is_empty()
        && let Ok(mut st) = LOADER.lock()
        && st.sysroot.is_none()
    {
        st.sysroot = Some(PathBuf::from(env_root));
    }

    let Some(exe) = exe_path else {
        eprintln!(
            "usage: {} [--sysroot <Windows/System32>] [--trace] <app.exe>",
            args.first().map(String::as_str).unwrap_or("gbexec")
        );
        return ExitCode::from(2);
    };

    let dev_path = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
    let file = match OpenOptions::new().read(true).write(true).open(dev_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("gbexec: open {dev_path}: {e} (is glassbone.ko loaded?)");
            return ExitCode::FAILURE;
        }
    };
    GB_FD.store(file.into_raw_fd(), Ordering::Release);

    if let Err(e) = setup_kuser_shared_data() {
        eprintln!("gbexec: {e}");
        return ExitCode::FAILURE;
    }

    let (base, meta) = match load_pe_module(&exe, &exe) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("gbexec: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = setup_teb_peb(base) {
        eprintln!("gbexec: {e}");
        return ExitCode::FAILURE;
    }

    let ksa = KernelSigAction {
        handler: gb_sigsys_handler,
        flags: SA_SIGINFO | SA_RESTORER,
        restorer: gb_sigreturn_restorer,
        mask: 0,
    };
    if unsafe {
        syscall(
            SYS_RT_SIGACTION,
            SIGSYS,
            &ksa as *const KernelSigAction,
            0usize,
            8usize,
        )
    } != 0
    {
        eprintln!(
            "gbexec: rt_sigaction(SIGSYS) failed: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::FAILURE;
    }

    let restorer_start = gb_sigreturn_restorer as *const () as usize as u64;
    let restorer_len =
        (gb_sigreturn_restorer_end as *const () as usize - restorer_start as usize) as u64;
    let sel_ptr = (&SUD_SELECTOR as *const AtomicU8) as u64;

    if unsafe {
        prctl(
            PR_SET_SYSCALL_USER_DISPATCH,
            PR_SYS_DISPATCH_ON,
            restorer_start,
            restorer_len,
            sel_ptr,
        )
    } != 0
    {
        eprintln!(
            "gbexec: PR_SET_SYSCALL_USER_DISPATCH failed: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::FAILURE;
    }

    let entry_addr = unsafe { base.add(meta.entry_rva as usize) };
    let entry: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_addr) };

    SUD_SELECTOR.store(SUD_BLOCK, Ordering::Release);
    let code = entry();
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);

    ExitCode::from((code & 0xFF) as u8)
}
