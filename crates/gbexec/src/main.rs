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

mod gdi32;
mod msvcrt;
mod runtime;
mod user32;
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
    resolve_imports, validate,
};
use glassbone_uapi::{
    GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE, GLASSBONE_DEVICE_PATH,
    NT_SSN_ALLOCATE_VIRTUAL_MEMORY, NT_SSN_CLOSE, NT_SSN_CREATE_FILE, NT_SSN_DELAY_EXECUTION,
    NT_SSN_DEVICE_IO_CONTROL_FILE, NT_SSN_FREE_VIRTUAL_MEMORY, NT_SSN_PROTECT_VIRTUAL_MEMORY,
    NT_SSN_QUERY_PERFORMANCE_COUNTER, NT_SSN_QUERY_SYSTEM_INFORMATION, NT_SSN_READ_FILE,
    NT_SSN_TERMINATE_PROCESS, NT_SSN_WRITE_FILE,
};
use runtime::{
    _exit, GB_FD, MAIN_IMAGE_BASE, MAP_ANONYMOUS, MAP_FAILED, MAP_FIXED, MAP_PRIVATE, PROCESS_ARGS,
    PROT_EXEC, PROT_READ, PROT_WRITE, SUD_ALLOW, SUD_BLOCK, SUD_SELECTOR, TRACE_SYSCALLS, getpid,
    handle_nt_alloc_vm, handle_nt_free_vm, handle_nt_protect_vm, invoke_kernel_nt_syscall, mmap,
    mprotect, prctl, syscall,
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

const SIGSYS: i32 = 31;
const SA_SIGINFO: u64 = 0x0000_0004;
const SA_RESTORER: u64 = 0x0400_0000;

const SYS_RT_SIGACTION: i64 = 13;
const SYS_ARCH_PRCTL: i64 = 158;
const SYS_GETTID: i64 = 186;
const ARCH_SET_GS: u64 = 0x1001;

const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_ON: u64 = 1;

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

    let sym_name = match sym {
        ImportSymbol::Name(s) => s,
        ImportSymbol::Ordinal(_) => return None,
    };

    // 2. Try real Windows ISO DLL from --sysroot (e.g. ntdll.dll)
    let lower = dll.to_ascii_lowercase();
    let effective_dll = if lower.starts_with("api-ms-win-core-rtlsupport-") {
        "ntdll.dll"
    } else if lower.starts_with("api-ms-win-core-") {
        "kernelbase.dll"
    } else {
        dll
    };

    if let Some(addr) = find_export_in_loaded(effective_dll, sym_name, depth) {
        return Some(addr);
    }
    if let Some(dll_path) = find_in_sysroot(effective_dll)
        && let Some(pstr) = dll_path.to_str()
        && load_pe_module(pstr, effective_dll).is_ok()
        && let Some(addr) = find_export_in_loaded(effective_dll, sym_name, depth)
    {
        return Some(addr);
    }

    // 3. Clean-room built-in shims (Win32 / USER32 / GDI32 / msvcrt)
    if let Some(addr) = win32::resolve_win32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = user32::resolve_user32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = gdi32::resolve_gdi32_shim(dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = msvcrt::resolve_msvcrt_shim(dll, sym_name) {
        return Some(addr);
    }
    None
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
        missing_desc = match sym {
            ImportSymbol::Name(s) => format!("{dll}!{s}"),
            ImportSymbol::Ordinal(o) => format!("{dll}!#{o}"),
        };
        None
    });
    if let Err(e) = res {
        return Err(format!("resolve_imports '{path}': {e:?} ({missing_desc})"));
    }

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

        write_u64(params, 0x20, GB_STD_INPUT_HANDLE);
        write_u64(params, 0x28, GB_STD_OUTPUT_HANDLE);
        write_u64(params, 0x30, GB_STD_ERROR_HANDLE);

        write_u64(peb, 0x10, image_base as u64);
        write_u64(peb, 0x20, params as u64);
        write_u32(peb, 0x118, 10);
        write_u32(peb, 0x11C, 0);
        write_u16(peb, 0x120, 26100);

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

    let entry_addr = unsafe { base.add(meta.entry_rva as usize) };
    let entry: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_addr) };

    SUD_SELECTOR.store(SUD_BLOCK, Ordering::Release);
    let code = entry();
    SUD_SELECTOR.store(SUD_ALLOW, Ordering::Release);

    ExitCode::from((code & 0xFF) as u8)
}
