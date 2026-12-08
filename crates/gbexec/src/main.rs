//! `gbexec`: Pure-Rust, zero-virtualization, zero-Wine x86_64 Windows PE64 `.exe` / `.dll` runner.
//!
//! Architecture:
//!   - Maps PE32+ binaries via `glassbone-pe` with strict W^X page protections
//!   - Maps `KUSER_SHARED_DATA` (`0x7FFE0000`) and real x86_64 `TEB`/`PEB` on `%gs`
//!   - Traps raw Windows NT 10.0 `syscall` instructions via `PR_SET_SYSCALL_USER_DISPATCH`
//!     and routes them directly into `glassbone.ko`
//!   - Dynamically scans real Microsoft `ntdll.dll` stubs for build-independent SSN mapping
//!   - Supports `--sysroot <Windows/System32>` (and `GLASSBONE_SYSROOT`) + clean-room
//!     `extern "win64"` Win32, `msvcrt`, and Winsock shims

mod advapi32;
mod dxgi;
mod fonts;
mod gdi32;
mod msvcrt;
mod runtime;
mod stubs;
mod user32;
mod vulkan;
mod wayland;
mod win32;
mod ws2;

use core::arch::global_asm;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use glassbone_pe::{
    ExportTarget, ImportSymbol, PE_SCN_MEM_EXECUTE, PE_SCN_MEM_WRITE, PeMeta, apply_relocations,
    find_export, for_each_export, for_each_section, map_sections, parse_ntdll_syscall_stub,
    parse_tls_directory, resolve_imports, validate,
};
use glassbone_uapi::{
    GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE, GLASSBONE_DEVICE_PATH,
    NT_SSN_ALLOCATE_VIRTUAL_MEMORY, NT_SSN_CLOSE, NT_SSN_CREATE_FILE, NT_SSN_DELAY_EXECUTION,
    NT_SSN_DEVICE_IO_CONTROL_FILE, NT_SSN_FREE_VIRTUAL_MEMORY, NT_SSN_PROTECT_VIRTUAL_MEMORY,
    NT_SSN_QUERY_PERFORMANCE_COUNTER, NT_SSN_QUERY_SYSTEM_INFORMATION, NT_SSN_READ_FILE,
    NT_SSN_TERMINATE_PROCESS, NT_SSN_WRITE_FILE,
};
use runtime::{
    _exit, ALLOW_STUBS, GB_FD, MAIN_EXE_PATH, MAIN_IMAGE_BASE, MAP_ANONYMOUS, MAP_FAILED,
    MAP_FIXED, MAP_PRIVATE, PROCESS_ARGS, PROT_EXEC, PROT_READ, PROT_WRITE, SUD_ALLOW, SUD_BLOCK,
    SUD_SELECTOR, TRACE_SYSCALLS, getpid, handle_nt_alloc_vm, handle_nt_free_vm,
    handle_nt_protect_vm, invoke_kernel_nt_syscall, mark_sud_active_on_current_thread, mmap,
    mprotect, prctl, register_dyn_loader, register_thread_spawner, syscall,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

const KUSER_SHARED_DATA_ADDR: usize = 0x7FFE_0000;
const SSN_TABLE_SIZE: usize = 4096;
const SSN_UNMAPPED: u32 = u32::MAX;

const SIGILL: i32 = 4;
const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;
const SIGSYS: i32 = 31;
const SA_SIGINFO: u64 = 0x0000_0004;
const SA_RESTORER: u64 = 0x0400_0000;

const SYS_RT_SIGACTION: i64 = 13;
const SYS_ARCH_PRCTL: i64 = 158;
const SYS_GETTID: i64 = 186;
const ARCH_SET_GS: u64 = 0x1001;

const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_OFF: u64 = 0;
const PR_SYS_DISPATCH_ON: u64 = 1;

static MAIN_PEB_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TLS_TEMPLATE: Mutex<Option<(Vec<u8>, usize)>> = Mutex::new(None);

const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_ERR: usize = 19;
const REG_CR2: usize = 22;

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

static SSN_MAP: [AtomicU32; SSN_TABLE_SIZE] =
    [const { AtomicU32::new(SSN_UNMAPPED) }; SSN_TABLE_SIZE];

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
            }
        }
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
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

unsafe extern "C" fn gb_crash_handler(sig: i32, _info: *mut c_void, uctx: *mut c_void) {
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    let uc = unsafe { &*(uctx as *const UContext) };
    let r = &uc.uc_mcontext.gregs;
    let rip = r[REG_RIP] as u64;
    let cr2 = r[REG_CR2] as u64;
    let err = r[REG_ERR] as u64;
    let rsp = r[REG_RSP] as u64;
    let main_base = MAIN_IMAGE_BASE.load(Ordering::Relaxed);
    let rel = rip.wrapping_sub(main_base);
    let _ = writeln!(
        std::io::stderr(),
        "\n[gbexec] CRASH sig={sig} RIP=0x{rip:016x} (main+0x{rel:x}) CR2=0x{cr2:016x} ERR=0x{err:x}"
    );
    let _ = writeln!(
        std::io::stderr(),
        "  RAX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x} RBX=0x{:016x}",
        r[REG_RAX] as u64,
        r[REG_RCX] as u64,
        r[REG_RDX] as u64,
        r[REG_RBX] as u64
    );
    let _ = writeln!(
        std::io::stderr(),
        "  R8 =0x{:016x} R9 =0x{:016x} R10=0x{:016x} RSP=0x{:016x}",
        r[REG_R8] as u64,
        r[REG_R9] as u64,
        r[REG_R10] as u64,
        rsp
    );
    let _ = writeln!(
        std::io::stderr(),
        "  RBP=0x{:016x} RSI=0x{:016x} RDI=0x{:016x}",
        r[REG_RBP] as u64,
        r[REG_RSI] as u64,
        r[REG_RDI] as u64
    );
    if let Ok(st) = LOADER.try_lock() {
        for m in &st.modules {
            let start = m.base as u64;
            let end = start + m.meta.size_of_image as u64;
            if rip >= start && rip < end {
                let rva = rip - start;
                let _ = writeln!(
                    std::io::stderr(),
                    "  module: '{}' base=0x{start:x} RVA=0x{rva:x}",
                    m.name
                );
                let avail = (end - rip).min(16) as usize;
                let bytes = unsafe { core::slice::from_raw_parts(rip as *const u8, avail) };
                let _ = write!(std::io::stderr(), "  code @RIP:");
                for b in bytes {
                    let _ = write!(std::io::stderr(), " {b:02x}");
                }
                let _ = writeln!(std::io::stderr());
            }
        }
    }
    unsafe { _exit(128 + sig) };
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
    resolve_symbol(&target_dll, ImportSymbol::Name(&target_sym), depth + 1)
}

fn resolve_symbol(dll: &str, sym: ImportSymbol<'_>, depth: usize) -> Option<u64> {
    // 1. Winsock / MSWSOCK (including ordinal imports like WS2_32!#115)
    if let Some(addr) = ws2::resolve_ws2_shim(dll, sym) {
        return Some(addr);
    }
    // Ordinal imports on SHELL32 (e.g. SHELL32!#680 = IsUserAnAdmin)
    if let ImportSymbol::Ordinal(ord) = sym
        && let Some(addr) = advapi32::resolve_ordinal_shim(dll, ord)
    {
        return Some(addr);
    }

    let sym_name = match sym {
        ImportSymbol::Name(s) => s,
        ImportSymbol::Ordinal(_) => return None,
    };

    // 2. Always prefer real Windows ISO `ntdll.dll` from --sysroot when available
    let lower = dll.to_ascii_lowercase();
    if lower == "ntdll.dll" || lower.starts_with("api-ms-win-core-rtlsupport-") {
        if let Some(addr) = find_export_in_loaded("ntdll.dll", sym_name, depth) {
            return Some(addr);
        }
        if let Some(dll_path) = find_in_sysroot("ntdll.dll")
            && let Some(pstr) = dll_path.to_str()
            && load_pe_module(pstr, "ntdll.dll").is_ok()
            && let Some(addr) = find_export_in_loaded("ntdll.dll", sym_name, depth)
        {
            return Some(addr);
        }
    }

    // 3. Clean-room built-in shims (Win32 / USER32 / GDI32 / ADVAPI32 / SHELL32 / msvcrt)
    if dll.eq_ignore_ascii_case("ntdll.dll") && sym_name == "RtlCaptureStackBackTrace" {
        extern "win64" fn ntdll_capture_stack_back_trace(
            _skip: u32,
            _capture: u32,
            _out: *mut *mut c_void,
            _hash: *mut u32,
        ) -> u16 {
            0
        }
        return Some(ntdll_capture_stack_back_trace as *const () as usize as u64);
    }
    if let Some(addr) = win32::resolve_win32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = user32::resolve_user32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = gdi32::resolve_gdi32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = dxgi::resolve_dxgi_d3d11_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = vulkan::resolve_vulkan_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = advapi32::resolve_advapi_shell_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = msvcrt::resolve_msvcrt_shim(dll, sym_name) {
        return Some(addr);
    }

    // 4. Fallback to other real DLLs in --sysroot if not a core shimmed system DLL
    let is_shimmed_core = matches!(
        lower.as_str(),
        "ntdll.dll"
            | "kernel32.dll"
            | "kernelbase.dll"
            | "msvcrt.dll"
            | "ucrtbase.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "advapi32.dll"
            | "shell32.dll"
            | "ws2_32.dll"
    ) || lower.starts_with("api-ms-win-core-");
    if !is_shimmed_core {
        if let Some(addr) = find_export_in_loaded(dll, sym_name, depth) {
            return Some(addr);
        }
        if let Some(dll_path) = find_in_sysroot(dll)
            && let Some(pstr) = dll_path.to_str()
            && load_pe_module(pstr, dll).is_ok()
            && let Some(addr) = find_export_in_loaded(dll, sym_name, depth)
        {
            return Some(addr);
        }
    }

    if ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        return stubs::alloc_stub(dll, sym_name);
    }
    None
}

struct SyntheticDll {
    name: &'static str,
    base: u64,
}

static SYNTHETIC_DLLS: Mutex<Vec<SyntheticDll>> = Mutex::new(Vec::new());

fn get_or_alloc_synthetic_hmodule(canonical_name: &'static str) -> Option<u64> {
    let mut list = SYNTHETIC_DLLS.lock().ok()?;
    if let Some(existing) = list.iter().find(|d| d.name == canonical_name) {
        return Some(existing.base);
    }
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
        return None;
    }
    let base = p as *mut u8;
    // Populate a minimal, structurally valid PE32+ header so PE scanners
    // (e.g. reading e_lfanew at +0x3c and optional header data directories)
    // inspect clean zeroed directories without faulting.
    unsafe {
        ptr::copy_nonoverlapping(0x5A4Du16.to_le_bytes().as_ptr(), base, 2); // MZ
        ptr::copy_nonoverlapping(0x80u32.to_le_bytes().as_ptr(), base.add(0x3C), 4); // e_lfanew
        ptr::copy_nonoverlapping(0x0000_4550u32.to_le_bytes().as_ptr(), base.add(0x80), 4); // PE\0\0
        ptr::copy_nonoverlapping(0x8664u16.to_le_bytes().as_ptr(), base.add(0x84), 2); // AMD64
        ptr::copy_nonoverlapping(240u16.to_le_bytes().as_ptr(), base.add(0x94), 2); // SizeOfOptionalHeader
        ptr::copy_nonoverlapping(0x020Bu16.to_le_bytes().as_ptr(), base.add(0x98), 2); // PE32+
        ptr::copy_nonoverlapping((base as u64).to_le_bytes().as_ptr(), base.add(0xB0), 8); // ImageBase
        ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), base.add(0xD0), 4); // SizeOfImage
        ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), base.add(0xD4), 4); // SizeOfHeaders
        ptr::copy_nonoverlapping(16u32.to_le_bytes().as_ptr(), base.add(0x104), 4); // NumberOfRvaAndSizes
        mprotect(p, 4096, PROT_READ);
    }
    let addr = base as u64;
    list.push(SyntheticDll {
        name: canonical_name,
        base: addr,
    });
    Some(addr)
}

fn find_synthetic_dll_name(hmod: u64) -> Option<&'static str> {
    let list = SYNTHETIC_DLLS.lock().ok()?;
    list.iter().find(|d| d.base == hmod).map(|d| d.name)
}

fn dyn_load_cb(name: &str) -> Option<u64> {
    let norm = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.dll")
    };
    let lower = norm.to_ascii_lowercase();
    if let Ok(st) = LOADER.lock()
        && let Some(m) = st
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&norm))
    {
        return Some(m.base as u64);
    }
    // Load real Windows ISO ntdll.dll if present; for built-in shimmed Win32 DLLs
    // return a mapped minimal PE32+ header so GetProcAddress uses our shims cleanly.
    if lower == "ntdll.dll"
        && let Some(p) = find_in_sysroot(&norm)
        && let Some(pstr) = p.to_str()
        && let Ok((base, _)) = load_pe_module(pstr, &norm)
    {
        stubs::finalize_wx();
        return Some(base as u64);
    }
    let canonical: Option<&'static str> = match lower.as_str() {
        "kernel32.dll" | "kernelbase.dll" => Some("kernel32.dll"),
        "user32.dll" => Some("user32.dll"),
        "gdi32.dll" => Some("gdi32.dll"),
        "advapi32.dll" => Some("advapi32.dll"),
        "shell32.dll" => Some("shell32.dll"),
        "ws2_32.dll" => Some("ws2_32.dll"),
        "msvcrt.dll" | "ucrtbase.dll" => Some("msvcrt.dll"),
        "ntdll.dll" => Some("ntdll.dll"),
        "comctl32.dll" => Some("comctl32.dll"),
        "ole32.dll" => Some("ole32.dll"),
        "oleaut32.dll" => Some("oleaut32.dll"),
        "winmm.dll" => Some("winmm.dll"),
        "uxtheme.dll" => Some("uxtheme.dll"),
        "dwmapi.dll" => Some("dwmapi.dll"),
        "shlwapi.dll" => Some("shlwapi.dll"),
        "version.dll" => Some("version.dll"),
        "psapi.dll" => Some("psapi.dll"),
        "crypt32.dll" => Some("crypt32.dll"),
        "wintrust.dll" => Some("wintrust.dll"),
        "iphlpapi.dll" => Some("iphlpapi.dll"),
        "winhttp.dll" => Some("winhttp.dll"),
        "wininet.dll" => Some("wininet.dll"),
        "secur32.dll" => Some("secur32.dll"),
        "userenv.dll" => Some("userenv.dll"),
        "wtsapi32.dll" => Some("wtsapi32.dll"),
        "imm32.dll" => Some("imm32.dll"),
        "msimg32.dll" => Some("msimg32.dll"),
        "bcrypt.dll" => Some("bcrypt.dll"),
        "rpcrt4.dll" => Some("rpcrt4.dll"),
        "powrprof.dll" => Some("powrprof.dll"),
        "setupapi.dll" => Some("setupapi.dll"),
        "wsock32.dll" => Some("wsock32.dll"),
        "dxgi.dll" => Some("dxgi.dll"),
        "d3d11.dll" => Some("d3d11.dll"),
        "vulkan-1.dll" => Some("vulkan-1.dll"),
        "api-ms-win-shcore-scaling-l1-1-1.dll" | "shcore.dll" => Some("shcore.dll"),
        _ => None,
    };
    if let Some(c) = canonical {
        return get_or_alloc_synthetic_hmodule(c);
    }
    if let Some(p) = find_in_sysroot(&norm)
        && let Some(pstr) = p.to_str()
        && let Ok((base, _)) = load_pe_module(pstr, &norm)
    {
        stubs::finalize_wx();
        return Some(base as u64);
    }
    None
}

fn dyn_proc_cb(hmod: u64, sym: &str) -> Option<u64> {
    if let Some(dll) = find_synthetic_dll_name(hmod) {
        // Keep core kernel/CRT DLLs strict in GetProcAddress so MSVC CRT
        // feature probes cleanly see NULL for genuinely absent optional APIs.
        // For delay-loaded UI/helper DLLs, allow logged stubs under --allow-stubs.
        let strict_probe = matches!(dll, "kernel32.dll" | "ntdll.dll" | "msvcrt.dll");
        let prev = if strict_probe {
            ALLOW_STUBS.swap(0, Ordering::AcqRel)
        } else {
            ALLOW_STUBS.load(Ordering::Relaxed)
        };
        let imp = if let Some(ord_str) = sym.strip_prefix('#')
            && let Ok(ord) = ord_str.parse::<u16>()
        {
            ImportSymbol::Ordinal(ord)
        } else {
            ImportSymbol::Name(sym)
        };
        let mut addr = resolve_symbol(dll, imp, 0);
        if addr.is_none() && !strict_probe && prev != 0 {
            addr = stubs::alloc_stub(dll, sym);
        }
        if strict_probe {
            ALLOW_STUBS.store(prev, Ordering::Release);
        }
        stubs::finalize_wx();
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec] GetProcAddress({dll}, '{sym}') -> 0x{:x}",
                addr.unwrap_or(0)
            );
        }
        return addr;
    }
    let mod_name = LOADER.lock().ok().and_then(|st| {
        st.modules
            .iter()
            .find(|m| m.base as u64 == hmod)
            .map(|m| m.name.clone())
    })?;
    let addr = find_export_in_loaded(&mod_name, sym, 0);
    stubs::finalize_wx();
    addr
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
        if ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
            let sname = match sym {
                ImportSymbol::Name(s) => s.to_string(),
                ImportSymbol::Ordinal(o) => format!("#{o}"),
            };
            if let Some(addr) = stubs::alloc_stub(dll, &sname) {
                return Some(addr);
            }
        }
        missing_desc = match sym {
            ImportSymbol::Name(s) => format!("{dll}!{s}"),
            ImportSymbol::Ordinal(o) => format!("{dll}!#{o}"),
        };
        None
    });
    if let Err(e) = res {
        return Err(format!("resolve_imports '{path}': {e:?} ({missing_desc})"));
    }

    // Accumulate strict W^X page protections across sections (preventing adjacent
    // read-only sections that share a 4KB page boundary from stripping PROT_EXEC).
    let num_pages = aligned_size / 4096;
    let mut page_prot = vec![PROT_READ; num_pages];
    for_each_section(img_slice, &meta, |s| {
        let vsize = if s.virtual_size != 0 {
            s.virtual_size
        } else {
            s.raw_size
        };
        if vsize == 0 || s.virtual_address >= meta.size_of_image {
            return;
        }
        let first_pg = (s.virtual_address as usize) / 4096;
        let last_pg = ((s.virtual_address as usize) + (vsize as usize))
            .div_ceil(4096)
            .min(num_pages);
        for slot in &mut page_prot[first_pg..last_pg] {
            if (s.characteristics & PE_SCN_MEM_EXECUTE) != 0 {
                *slot = PROT_READ | PROT_EXEC;
            } else if (s.characteristics & PE_SCN_MEM_WRITE) != 0 && (*slot & PROT_EXEC) == 0 {
                *slot = PROT_READ | PROT_WRITE;
            }
        }
    })
    .map_err(|e| format!("section protect '{path}': {e:?}"))?;
    for (pg, &prot) in page_prot.iter().enumerate() {
        unsafe { mprotect((base as usize + pg * 4096) as *mut c_void, 4096, prot) };
    }

    Ok((base as *mut u8, meta))
}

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
        write_u32(0x0004, 0x0FA0_0000);
        write_u32(0x0260, 10);
        write_u32(0x0264, 0);
        write_u32(0x026C, 26100);
        write_u32(0x0308, 0);
        mprotect(p, 4096, PROT_READ);
    }
    Ok(())
}

fn setup_teb_peb(image_base: *mut u8, meta: &PeMeta) -> Result<Vec<u64>, String> {
    let alloc_pages = |bytes: usize| -> Result<*mut u8, String> {
        let aligned = (bytes + 4095) & !4095;
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                aligned.max(4096),
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            Err("mmap TEB/PEB/TLS page failed".into())
        } else {
            Ok(p as *mut u8)
        }
    };

    let teb = alloc_pages(4096)?;
    let peb = alloc_pages(4096)?;
    let params = alloc_pages(4096)?;
    let tls_array = alloc_pages(4096)?;
    let mut tls_callbacks = Vec::new();

    let img_slice = unsafe { core::slice::from_raw_parts(image_base, meta.size_of_image as usize) };
    if let Ok(Some(tls)) = parse_tls_directory(img_slice, meta) {
        let raw_len = tls
            .end_address_of_raw_data
            .saturating_sub(tls.start_address_of_raw_data) as usize;
        let total_len = raw_len
            .saturating_add(tls.size_of_zero_fill as usize)
            .max(64);
        let tls_buf = alloc_pages(total_len)?;
        let img_start = image_base as u64;
        let img_end = img_start + meta.size_of_image as u64;
        let mut tmpl_copy = vec![0u8; raw_len];
        if raw_len > 0
            && tls.start_address_of_raw_data >= img_start
            && tls.end_address_of_raw_data <= img_end
        {
            unsafe {
                ptr::copy_nonoverlapping(
                    tls.start_address_of_raw_data as *const u8,
                    tls_buf,
                    raw_len,
                );
                ptr::copy_nonoverlapping(
                    tls.start_address_of_raw_data as *const u8,
                    tmpl_copy.as_mut_ptr(),
                    raw_len,
                );
            }
        }
        if let Ok(mut g) = TLS_TEMPLATE.lock() {
            *g = Some((tmpl_copy, total_len));
        }
        unsafe {
            ptr::copy_nonoverlapping((tls_buf as u64).to_le_bytes().as_ptr(), tls_array, 8);
            if tls.address_of_index >= img_start && tls.address_of_index + 4 <= img_end {
                *(tls.address_of_index as *mut u32) = 0;
            }
            if tls.address_of_callbacks >= img_start && tls.address_of_callbacks + 8 <= img_end {
                let mut cb_ptr = tls.address_of_callbacks as *const u64;
                for _ in 0..64 {
                    if (cb_ptr as u64) + 8 > img_end {
                        break;
                    }
                    let cb = *cb_ptr;
                    if cb == 0 {
                        break;
                    }
                    tls_callbacks.push(cb);
                    cb_ptr = cb_ptr.add(1);
                }
            }
        }
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec] initialized PE TLS (raw={raw_len}B, zero={}B, callbacks={})",
                tls.size_of_zero_fill,
                tls_callbacks.len()
            );
        }
    }

    let stack_probe = 0u64;
    let cur_sp = (&stack_probe as *const u64) as u64;
    let stack_base = (cur_sp + 0x1_0000) & !0xFFF;
    let stack_limit = cur_sp.saturating_sub(0x40_0000) & !0xFFF;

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

        write_u64(params, 0x20, GB_STD_INPUT_HANDLE);
        write_u64(params, 0x28, GB_STD_OUTPUT_HANDLE);
        write_u64(params, 0x30, GB_STD_ERROR_HANDLE);

        write_u64(peb, 0x10, image_base as u64);
        write_u64(peb, 0x20, params as u64);
        write_u64(peb, 0x30, 0x1000_0000); // ProcessHeap
        write_u32(peb, 0x118, 10);
        write_u32(peb, 0x11C, 0);
        write_u16(peb, 0x120, 26100);

        write_u64(teb, 0x08, stack_base);
        write_u64(teb, 0x10, stack_limit);
        write_u64(teb, 0x30, teb as u64);
        write_u64(teb, 0x40, getpid() as u64);
        write_u64(teb, 0x48, syscall(SYS_GETTID) as u64);
        write_u64(teb, 0x58, tls_array as u64);
        write_u64(teb, 0x60, peb as u64);
        MAIN_PEB_ADDR.store(peb as u64, Ordering::Release);

        if syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, teb as u64) != 0 {
            return Err(format!(
                "arch_prctl(ARCH_SET_GS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(tls_callbacks)
}

fn spawn_win32_thread_cb(start_addr: u64, param: u64) -> Option<(u64, u32)> {
    use std::sync::{Arc, Condvar};
    if start_addr == 0 {
        return None;
    }
    let tid_ready = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
    let tid_ready_c = Arc::clone(&tid_ready);
    let done = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
    let done_c = Arc::clone(&done);
    let peb_addr = MAIN_PEB_ADDR.load(Ordering::Acquire);
    let tls_tmpl = TLS_TEMPLATE.lock().ok().and_then(|g| g.clone());

    let handle_id = win32::register_thread_waiter(Arc::clone(&done));

    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            // Worker threads run Win32 shims directly without trapping Linux syscalls
            unsafe {
                prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
            }
            mark_sud_active_on_current_thread(false);

            let alloc_pg = |sz: usize| -> *mut u8 {
                let aligned = ((sz.max(4096)) + 4095) & !4095;
                let p = unsafe {
                    mmap(
                        ptr::null_mut(),
                        aligned,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if p == MAP_FAILED {
                    ptr::null_mut()
                } else {
                    p as *mut u8
                }
            };

            let teb = alloc_pg(4096);
            let tls_arr = alloc_pg(4096);
            if !teb.is_null() && !tls_arr.is_null() {
                if let Some((raw, total)) = tls_tmpl {
                    let tbuf = alloc_pg(total);
                    if !tbuf.is_null() {
                        unsafe {
                            if !raw.is_empty() {
                                ptr::copy_nonoverlapping(raw.as_ptr(), tbuf, raw.len());
                            }
                            ptr::copy_nonoverlapping(
                                (tbuf as u64).to_le_bytes().as_ptr(),
                                tls_arr,
                                8,
                            );
                        }
                    }
                }
                let sp_probe = 0u64;
                let cur_sp = (&sp_probe as *const u64) as u64;
                let stack_base = (cur_sp + 0x1_0000) & !0xFFF;
                let stack_limit = cur_sp.saturating_sub(0x18_0000) & !0xFFF;
                let tid = unsafe { syscall(SYS_GETTID) as u32 };
                unsafe {
                    let wu64 = |off: usize, v: u64| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), teb.add(off), 8);
                    };
                    wu64(0x08, stack_base);
                    wu64(0x10, stack_limit);
                    wu64(0x30, teb as u64);
                    wu64(0x40, getpid() as u64);
                    wu64(0x48, tid as u64);
                    wu64(0x58, tls_arr as u64);
                    wu64(0x60, peb_addr);
                    syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, teb as u64);
                }
                {
                    let (lock, cvar) = &*tid_ready_c;
                    if let Ok(mut g) = lock.lock() {
                        *g = Some(tid);
                        cvar.notify_all();
                    }
                }
                let entry: extern "win64" fn(u64) -> u32 =
                    unsafe { core::mem::transmute(start_addr) };
                let exit_code = entry(param);
                let (lock, cvar) = &*done_c;
                if let Ok(mut g) = lock.lock() {
                    *g = Some(exit_code);
                    cvar.notify_all();
                }
            }
        })
        .ok()?;

    let (lock, cvar) = &*tid_ready;
    let mut g = lock.lock().ok()?;
    while g.is_none() {
        g = cvar.wait(g).ok()?;
    }
    Some((handle_id, g.unwrap_or(1)))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut exe_path: Option<String> = None;
    let mut guest_args: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if exe_path.is_none() {
            match args[i].as_str() {
                "--sysroot" if i + 1 < args.len() => {
                    if let Ok(mut st) = LOADER.lock() {
                        st.sysroot = Some(PathBuf::from(&args[i + 1]));
                    }
                    i += 2;
                    continue;
                }
                "--trace" => {
                    TRACE_SYSCALLS.store(1, Ordering::Relaxed);
                    i += 1;
                    continue;
                }
                "--allow-stubs" => {
                    ALLOW_STUBS.store(1, Ordering::Relaxed);
                    i += 1;
                    continue;
                }
                other => {
                    exe_path = Some(other.to_string());
                    guest_args.push(other.to_string());
                    i += 1;
                    continue;
                }
            }
        }
        guest_args.push(args[i].clone());
        i += 1;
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
            "usage: {} [--sysroot <Windows/System32>] [--trace] <app.exe> [args...]",
            args.first().map(String::as_str).unwrap_or("gbexec")
        );
        return ExitCode::from(2);
    };

    if let Ok(mut guard) = PROCESS_ARGS.lock() {
        *guard = guest_args;
    }
    if let Ok(mut guard) = MAIN_EXE_PATH.lock() {
        *guard = exe.clone();
    }
    register_dyn_loader(dyn_load_cb, dyn_proc_cb);
    register_thread_spawner(spawn_win32_thread_cb);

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
    MAIN_IMAGE_BASE.store(base as u64, Ordering::Release);

    let tls_callbacks = match setup_teb_peb(base, &meta) {
        Ok(cbs) => cbs,
        Err(e) => {
            eprintln!("gbexec: {e}");
            return ExitCode::FAILURE;
        }
    };

    let crash_sa = KernelSigAction {
        handler: gb_crash_handler,
        flags: SA_SIGINFO | SA_RESTORER,
        restorer: gb_sigreturn_restorer,
        mask: 0,
    };
    for sig in [SIGSEGV, SIGILL, SIGBUS, SIGFPE] {
        unsafe {
            syscall(
                SYS_RT_SIGACTION,
                sig,
                &crash_sa as *const KernelSigAction,
                0usize,
                8usize,
            );
        }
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
    let sel_ptr = (&SUD_SELECTOR as *const core::sync::atomic::AtomicU8) as u64;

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

    stubs::finalize_wx();
    if ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec] loaded '{}' (base=0x{:x}, entry=+0x{:x}, active stubs={})",
            exe,
            base as usize,
            meta.entry_rva,
            stubs::stub_count()
        );
    }

    let entry_addr = unsafe { base.add(meta.entry_rva as usize) };
    let entry: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_addr) };

    mark_sud_active_on_current_thread(true);
    SUD_SELECTOR.store(SUD_BLOCK, Ordering::Release);
    for cb in tls_callbacks {
        let f: extern "win64" fn(u64, u32, u64) = unsafe { core::mem::transmute(cb) };
        f(base as u64, 1, 0);
    }
    let code = entry();
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);
    mark_sud_active_on_current_thread(false);

    ExitCode::from((code & 0xFF) as u8)
}
