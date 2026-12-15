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

mod actctx;
mod advapi32;
mod bridge_pe;
mod d3d9_shader;
mod d3dkmt;
mod diag_break;
mod dpapi;
mod dxbc;
mod dxgi;
mod fonts;
mod gdi32;
mod msvcrt;
mod nt_syscalls;
mod opengl32;
mod regf;
mod remote_vm;
mod runtime;
mod sspicli;
mod stubs;
mod user32;
mod vulkan;
mod wasapi;
mod wayland;
mod wddm_d3d11;
mod wddm_d3d9;
mod win32;
mod wow64_bridge;
mod ws2;

use core::arch::{global_asm, naked_asm};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use glassbone_pe::{
    ExportTarget, ImportSymbol, PE_SCN_MEM_EXECUTE, PE_SCN_MEM_WRITE, PeMeta, apply_relocations,
    find_export, find_export_by_ordinal, find_section_by_name, for_each_apiset_v6, for_each_export,
    for_each_section, map_sections, parse_ntdll_syscall_stub, parse_tls_directory, resolve_imports,
    validate, validate_any,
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
    SUD_SELECTOR, TEB64_BRIDGE_RSP_OFF, TEB64_LINUX_FS_OFF, TEB64_WOW32_FS_SEL_OFF, TRACE_SYSCALLS,
    WOW64_MODE, alloc_low32_pages, alloc_teb32_ldt, getpid, handle_nt_alloc_vm, handle_nt_free_vm,
    handle_nt_protect_vm, invoke_kernel_nt_syscall, mark_sud_active_on_current_thread, mmap,
    mprotect, prctl, rdfsbase_raw, register_dyn_loader, register_thread_spawner,
    set_thread_sud_ptr, sud_set, sud_swap, syscall, write_fs_sel,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

const KUSER_SHARED_DATA_ADDR: usize = 0x7FFE_0000;
const SSN_TABLE_SIZE: usize = 8192;
const SSN_UNMAPPED: u32 = u32::MAX;

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;
const SIGSYS: i32 = 31;
const SA_SIGINFO: u64 = 0x0000_0004;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;

const SYS_RT_SIGACTION: i64 = 13;
const SYS_RT_SIGPROCMASK: i64 = 14;
const SYS_SIGALTSTACK: i64 = 131;
const SYS_ARCH_PRCTL: i64 = 158;
const SYS_GETTID: i64 = 186;
const SYS_CLOCK_GETTIME: i64 = 228;
const CLOCK_MONOTONIC: i64 = 1;
const CLOCK_BOOTTIME: i64 = 7;
const ARCH_SET_GS: u64 = 0x1001;

#[inline]
unsafe fn boottime_ns() -> u64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe {
        syscall(
            SYS_CLOCK_GETTIME,
            CLOCK_BOOTTIME as usize,
            (&mut ts as *mut Timespec) as usize,
            0,
            0,
            0,
            0,
        )
    };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        unsafe { monotonic_ns_signal_safe() }
    }
}

/// Async-signal-safe monotonic nanosecond timestamp for exception-loop detection.
#[inline]
unsafe fn monotonic_ns_signal_safe() -> u64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe {
        syscall(
            SYS_CLOCK_GETTIME,
            CLOCK_MONOTONIC as usize,
            (&mut ts as *mut Timespec) as usize,
            0,
            0,
            0,
            0,
        )
    };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_OFF: u64 = 0;
const PR_SYS_DISPATCH_ON: u64 = 1;

pub(crate) fn process_session_id() -> u32 {
    static SID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *SID.get_or_init(|| {
        std::env::var("GLASSBONE_SESSION_ID")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(1)
    })
}

static MAIN_TEB_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MAIN_PEB_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MAIN_LDR_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MAIN_TLS_ARRAY_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static NTDLL_BASE_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LDR_INIT_THUNK_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RTL_USER_THREAD_START_ADDR: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static NTDLL32_RTL_USER_THREAD_START_ADDR: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static NTDLL32_KI_USER_EXC_DISP_ADDR: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static KI_USER_EXC_DISP_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static KI_USER_CALLBACK_DISP_ADDR: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

const W32_CB_BUF_CAP: usize = 64 * 1024;

struct W32CallbackFrame {
    token: u64,
    raw_ssn: u32,
    a0: u64,
    a1: u64,
    saved_gregs: [i64; 23],
    saved_fpregs: Option<[u8; 512]>,
}

thread_local! {
    static W32_CB_STACK: core::cell::RefCell<Vec<W32CallbackFrame>> =
        const { core::cell::RefCell::new(Vec::new()) };
    static W32_CB_BUF: core::cell::RefCell<Vec<u8>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

fn w32_cb_buf_ptr_cap() -> (u64, u32) {
    W32_CB_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < W32_CB_BUF_CAP {
            buf.resize(W32_CB_BUF_CAP, 0);
        }
        (buf.as_mut_ptr() as u64, buf.len() as u32)
    })
}

unsafe fn w32_enter_user_callback(
    uc: &mut UContext,
    base_rsp: u64,
    ki_cb: u64,
    api_num: u32,
    in_len: u32,
) {
    let payload_space = ((in_len as u64) + 15) & !15;
    let new_rsp = (base_rsp - 128 - payload_space - 0x40) & !0xFu64;
    let payload_va = new_rsp + 0x40;
    if in_len > 0 {
        W32_CB_BUF.with(|cell| {
            let buf = cell.borrow();
            let n = (in_len as usize).min(buf.len());
            unsafe {
                ptr::copy_nonoverlapping(buf.as_ptr(), payload_va as *mut u8, n);
            }
        });
    }
    unsafe {
        ptr::write_bytes(new_rsp as *mut u8, 0, 0x40);
        *((new_rsp + 0x20) as *mut u64) = payload_va;
        *((new_rsp + 0x28) as *mut u32) = in_len;
        *((new_rsp + 0x2c) as *mut u32) = api_num;
    }
    uc.uc_mcontext.gregs[REG_RSP] = new_rsp as i64;
    uc.uc_mcontext.gregs[REG_RIP] = ki_cb as i64;
    uc.uc_mcontext.gregs[REG_EFL] &= !(1i64 << 10); // clear DF
}
static NTDLL_RTL_ALLOCATE_HEAP_ADDR: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static NTDLL32_RTL_ALLOCATE_HEAP_ADDR: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Allocate memory directly from the real Windows `PEB->ProcessHeap` via unmodified
/// `ntdll!RtlAllocateHeap` so callers can safely free it with Windows `LocalFree()`.
pub fn alloc_win_process_heap(size: usize) -> *mut u8 {
    let fn_addr = NTDLL_RTL_ALLOCATE_HEAP_ADDR.load(Ordering::Acquire);
    let peb = nt_syscalls::get_peb_address();
    if fn_addr == 0 || peb == 0 {
        return crate::runtime::heap_alloc(size.max(1), true) as *mut u8;
    }
    let heap = unsafe { *((peb as *const u8).add(0x30) as *const u64) };
    if heap == 0 {
        return crate::runtime::heap_alloc(size.max(1), true) as *mut u8;
    }
    type RtlAllocHeapFn = unsafe extern "win64" fn(u64, u32, usize) -> *mut u8;
    let f: RtlAllocHeapFn = unsafe { core::mem::transmute(fn_addr as usize) };
    let prev = sud_swap(SUD_BLOCK);
    let p = unsafe {
        f(heap, 0x0000_0008 /* HEAP_ZERO_MEMORY */, size.max(1))
    };
    sud_set(prev);
    p
}

/// Allocate memory directly from the 32-bit WoW64 `PEB32->ProcessHeap` via unmodified
/// `SysWOW64\ntdll.dll!RtlAllocateHeap` so 32-bit callers can free it with `LocalFree()`.
pub fn alloc_win32_process_heap(size: usize) -> u32 {
    let fn32 = NTDLL32_RTL_ALLOCATE_HEAP_ADDR.load(Ordering::Acquire);
    let peb32 = nt_syscalls::get_peb32_address();
    if fn32 == 0 || peb32 == 0 {
        return 0;
    }
    let heap32 = unsafe { *((peb32 as *const u8).add(0x18) as *const u32) };
    if heap32 == 0 {
        return 0;
    }
    wow64_bridge::call_win32_stdcall4(
        fn32,
        heap32,
        0x0000_0008, /* HEAP_ZERO_MEMORY */
        size.max(1) as u32,
        0,
    ) as u32
}
static NEXT_TLS_INDEX: AtomicU32 = AtomicU32::new(0);
static FULL_WINDOWS_MODE: AtomicU32 = AtomicU32::new(0);
static TLS_TEMPLATES: Mutex<Vec<(u32, Vec<u8>, usize)>> = Mutex::new(Vec::new());
static API_SET_MAP: Mutex<Option<std::collections::HashMap<String, String>>> = Mutex::new(None);
static PENDING_DLL_INITS: Mutex<Vec<(String, u64, PeMeta)>> = Mutex::new(Vec::new());

const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;
const REG_ERR: usize = 19;
const REG_CR2: usize = 22;

#[repr(C)]
struct SigAltStack {
    ss_sp: *mut c_void,
    ss_flags: i32,
    _pad: i32,
    ss_size: usize,
}

fn install_thread_altstack() {
    let sz = 64 * 1024;
    let sp = unsafe {
        mmap(
            ptr::null_mut(),
            sz,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if sp != MAP_FAILED {
        let ss = SigAltStack {
            ss_sp: sp,
            ss_flags: 0,
            _pad: 0,
            ss_size: sz,
        };
        unsafe {
            syscall(SYS_SIGALTSTACK, &ss as *const SigAltStack, 0usize);
        }
    }
}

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
    fpregs: *mut u8,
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
static SSN_NAME_PTR: [AtomicPtr<u8>; SSN_TABLE_SIZE] =
    [const { AtomicPtr::new(ptr::null_mut()) }; SSN_TABLE_SIZE];
static SSN_NAME_LEN: [AtomicUsize; SSN_TABLE_SIZE] =
    [const { AtomicUsize::new(0) }; SSN_TABLE_SIZE];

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

pub fn scan_syscall_stubs(dll_label: &str, img: &[u8], meta: &PeMeta) {
    let mut total_stubs = 0usize;
    let mut mapped_known = 0usize;
    let _ = for_each_export(img, meta, |name, rva| {
        if !name.starts_with("Nt") {
            return;
        }
        if let Some(runtime_ssn) = parse_ntdll_syscall_stub(img, rva) {
            total_stubs += 1;
            if (runtime_ssn as usize) < SSN_TABLE_SIZE {
                let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
                SSN_NAME_PTR[runtime_ssn as usize]
                    .store(leaked.as_ptr() as *mut u8, Ordering::Release);
                SSN_NAME_LEN[runtime_ssn as usize].store(leaked.len(), Ordering::Release);
                if let Some(canonical) = canonical_ssn_for_name(name) {
                    SSN_MAP[runtime_ssn as usize].store(canonical, Ordering::Release);
                    mapped_known += 1;
                }
            }
        }
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || FULL_WINDOWS_MODE.load(Ordering::Relaxed) != 0
    {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] scanned real {dll_label}: {total_stubs} syscall stubs discovered ({mapped_known} mapped to glassbone.ko)"
        );
    }
}

fn scan_ntdll_ssns(img: &[u8], meta: &PeMeta) {
    scan_syscall_stubs("ntdll.dll", img, meta);
}

#[inline]
fn resolve_ssn_name(raw_ssn: u32) -> Option<&'static str> {
    if (raw_ssn as usize) >= SSN_TABLE_SIZE {
        return None;
    }
    let p = SSN_NAME_PTR[raw_ssn as usize].load(Ordering::Acquire);
    let len = SSN_NAME_LEN[raw_ssn as usize].load(Ordering::Acquire);
    if p.is_null() || len == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(p, len) };
    core::str::from_utf8(slice).ok()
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

thread_local! {
    static TL_IN_SYSCALL: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    static TL_SYSCALL_SSN: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    static TL_SYSCALL_RIP: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
    static TL_SYSCALL_RSP: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
    static TL_SYSCALL_A0: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Argument `index` (0-based) of the NT syscall being handled on this thread, for syscalls
/// with more parameters than the dispatcher's register/stack copy holds. x64 passes the
/// first four in registers and the rest at [rsp+0x28 + 8*(index-4)] (rsp at the syscall).
pub(crate) fn nt_syscall_stack_arg(index: usize) -> u64 {
    const FIRST_STACK_ARG: usize = 4;
    const STACK_ARG_SLOT: usize = 5; // return address + 32-byte home area
    let rsp = TL_SYSCALL_RSP.get() as *const u64;
    if rsp.is_null() || index < FIRST_STACK_ARG {
        return 0;
    }
    unsafe { *rsp.add(STACK_ARG_SLOT + index - FIRST_STACK_ARG) }
}

struct SyscallTraceGuard;
impl Drop for SyscallTraceGuard {
    fn drop(&mut self) {
        TL_IN_SYSCALL.set(false);
    }
}

unsafe extern "C" fn gb_sigusr1_handler(_sig: i32, _info: *mut c_void, _uctx: *mut c_void) {
    let prev = TRACE_SYSCALLS.load(Ordering::Relaxed);
    TRACE_SYSCALLS.store(u8::from(prev == 0), Ordering::Relaxed);
}

unsafe extern "C" fn gb_sigusr2_handler(_sig: i32, _info: *mut c_void, uctx: *mut c_void) {
    let prev_sud = sud_swap(SUD_ALLOW);
    let tid = unsafe { syscall(SYS_GETTID, 0, 0, 0, 0, 0, 0) } as u32;
    let uc = unsafe { &*(uctx as *const UContext) };
    let in_sys = TL_IN_SYSCALL.get();
    let (win_rip, win_rsp, sys_desc) = if in_sys {
        let ssn = TL_SYSCALL_SSN.get();
        let name = resolve_ssn_name(ssn).unwrap_or("unknown");
        let a0 = TL_SYSCALL_A0.get();
        (
            TL_SYSCALL_RIP.get(),
            TL_SYSCALL_RSP.get(),
            format!("{name}(a0={a0:#x})"),
        )
    } else {
        (
            uc.uc_mcontext.gregs[REG_RIP] as u64,
            uc.uc_mcontext.gregs[REG_RSP] as u64,
            String::from("user"),
        )
    };
    let fmt_addr = |addr: u64| -> String {
        if let Some((m, base, _)) = nt_syscalls::find_image_for_addr(addr) {
            format!("{m}+0x{:x}", addr - base)
        } else {
            format!("{addr:#x}")
        }
    };
    let frames = scan_stack_frames(win_rsp);
    let _ = writeln!(
        std::io::stderr(),
        "[gbexec-bt] tid={tid} (0x{tid:x}) sys={sys_desc} rip={} rsp={win_rsp:#x} bt=[{}]",
        fmt_addr(win_rip),
        frames.join(", ")
    );
    sud_set(prev_sud);
}

/// Module-relative return-address candidates on the Windows stack at `rsp` (a stack scan,
/// so it includes stale values). Scans up to TEB.NtTib.StackBase when `rsp` is on the TEB's
/// stack; GLASSBONE_BT_DEPTH raises the frame count for deep stacks.
fn scan_stack_frames(rsp: u64) -> Vec<String> {
    const DEFAULT_FRAMES: usize = 14;
    const MAX_SCAN_BYTES: usize = 0x20000;
    const TEB_STACK_BASE_OFF: u64 = 0x08;
    const TEB_STACK_LIMIT_OFF: u64 = 0x10;
    const TEB_SELF_OFF: u64 = 0x30;
    const SYS_ARCH_PRCTL: i64 = 158;
    const ARCH_GET_GS: i64 = 0x1004;
    let mut frames = Vec::new();
    if rsp <= 0x1_0000 || (rsp & 7) != 0 {
        return frames;
    }
    let max_frames = env::var("GLASSBONE_BT_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_FRAMES);
    // gbexec's own helper threads have no TEB (GS base 0): ask the kernel first.
    let mut gs_base: u64 = 0;
    unsafe { syscall(SYS_ARCH_PRCTL, ARCH_GET_GS, &mut gs_base as *mut u64 as i64) };
    let teb = if gs_base > 0x1_0000 {
        unsafe { *((gs_base + TEB_SELF_OFF) as *const u64) }
    } else {
        0
    };
    // Only trust the TEB bounds when RSP is on that stack (a thread interrupted in host
    // code runs on another stack).
    let (stack_base, stack_limit) = if teb > 0x1_0000 {
        unsafe {
            (
                *((teb + TEB_STACK_BASE_OFF) as *const u64),
                *((teb + TEB_STACK_LIMIT_OFF) as *const u64),
            )
        }
    } else {
        (0, 0)
    };
    let max_bytes = if stack_base > rsp && rsp >= stack_limit {
        ((stack_base - rsp) as usize).min(MAX_SCAN_BYTES)
    } else {
        0x1000usize.min(0x10000 - ((rsp as usize) & 0xFFFF))
    };
    for i in 0..max_bytes / 8 {
        let v = unsafe { *((rsp as *const u64).add(i)) };
        if v > 0x1_0000
            && let Some((m, base, _)) = nt_syscalls::find_image_for_addr(v)
        {
            frames.push(format!("{m}+0x{:x}", v - base));
            if frames.len() >= max_frames {
                break;
            }
        }
    }
    frames
}

/// `GLASSBONE_BT_EXCEPTION=<hex code>`: the exception code whose dispatch gets a stack scan.
fn bt_exception_code() -> Option<u32> {
    static CODE: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *CODE.get_or_init(|| {
        env::var("GLASSBONE_BT_EXCEPTION")
            .ok()
            .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
    })
}

#[unsafe(naked)]
unsafe extern "C" fn gb_crash_entry(_sig: i32, _info: *mut c_void, _uctx: *mut c_void) {
    naked_asm!(
        "push r12",
        "xor r12d, r12d",
        "mov r12w, fs",
        "test r12w, r12w",
        "jz 2f",
        "mov rax, gs:[0x1f80]",
        "test rax, rax",
        "jz 2f",
        "wrfsbase rax",
        "2:",
        "call {handler}",
        "test r12w, r12w",
        "jz 3f",
        "mov fs, r12w",
        "3:",
        "pop r12",
        "ret",
        handler = sym gb_crash_handler,
    );
}

#[unsafe(naked)]
unsafe extern "C" fn gb_sigsys_entry(_sig: i32, _info: *mut c_void, _uctx: *mut c_void) {
    naked_asm!(
        "push r12",
        "xor r12d, r12d",
        "mov r12w, fs",
        "test r12w, r12w",
        "jz 2f",
        "mov rax, gs:[0x1f80]",
        "test rax, rax",
        "jz 2f",
        "wrfsbase rax",
        "2:",
        "call {handler}",
        "test r12w, r12w",
        "jz 3f",
        "mov fs, r12w",
        "3:",
        "pop r12",
        "ret",
        handler = sym gb_sigsys_handler,
    );
}

/// Detect x86/x64 Ring-0 privileged instructions that raise `#GP(0)` (`SIGSEGV` with
/// `cr2 == 0, err == 0` on Linux), which Windows NT delivers to user-mode SEH as
/// `STATUS_PRIVILEGED_INSTRUCTION (0xC0000096)` rather than `STATUS_ACCESS_VIOLATION`.
unsafe fn is_privileged_x86_instruction(rip: u64, is_64: bool) -> bool {
    if rip < 0x1_0000 {
        return false;
    }
    let mut off = 0usize;
    while off < 4 {
        let b = unsafe { *((rip + off as u64) as *const u8) };
        let is_legacy = matches!(
            b,
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
        );
        let is_rex = is_64 && (0x40..=0x4F).contains(&b);
        if is_legacy || is_rex {
            off += 1;
        } else {
            break;
        }
    }
    let b0 = unsafe { *((rip + off as u64) as *const u8) };
    if matches!(
        b0,
        0x6C..=0x6F | 0xE4..=0xE7 | 0xEC..=0xEF | 0xF4 | 0xFA | 0xFB
    ) {
        return true;
    }
    if b0 == 0x0F {
        let b1 = unsafe { *((rip + off as u64 + 1) as *const u8) };
        if matches!(b1, 0x06 | 0x08 | 0x09 | 0x20..=0x23 | 0x30 | 0x32) {
            return true;
        }
    }
    false
}

unsafe extern "C" fn gb_crash_handler(sig: i32, _info: *mut c_void, uctx: *mut c_void) {
    let prev_sud = sud_swap(SUD_ALLOW);
    let uc = unsafe { &mut *(uctx as *mut UContext) };
    let rip = uc.uc_mcontext.gregs[REG_RIP] as u64;
    let cr2 = uc.uc_mcontext.gregs[REG_CR2] as u64;
    let err = uc.uc_mcontext.gregs[REG_ERR] as u64;
    let rsp = uc.uc_mcontext.gregs[REG_RSP] as u64;
    let efl = uc.uc_mcontext.gregs[REG_EFL] as u64;
    let cs = (uc.uc_mcontext.gregs[18] as u64) & 0xFFFF;
    if sig == SIGSEGV && runtime::try_handle_guard_page_fault(cr2, cs == 0x23) {
        sud_set(prev_sud);
        return;
    }

    // Dispatch hardware exceptions from 32-bit WoW64 Windows guest code (CS=0x23) directly to
    // real unmodified SysWOW64\ntdll.dll!KiUserExceptionDispatcher with EXCEPTION_RECORD32 and
    // WOW64_CONTEXT on the 32-bit stack so 32-bit VEH and FS:[0] SEH chains run authentically.
    let ki32 = NTDLL32_KI_USER_EXC_DISP_ADDR.load(Ordering::Acquire);
    if cs == 0x23
        && prev_sud == SUD_BLOCK
        && ki32 != 0
        && rsp > 0x1_0000
        && rsp < 0x1_0000_0000
        && !(rip >= ki32 && rip < ki32 + 0x200)
        && matches!(sig, SIGSEGV | SIGILL | SIGFPE | SIGBUS | 5)
    {
        static LAST_EXC32_RIP: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        static LAST_EXC32_RSP: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        static LAST_EXC32_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        static REPEAT_EXC32_CNT: AtomicU32 = AtomicU32::new(0);
        let is_intentional_trap =
            (sig == 5 && rip > 0x1000 && unsafe { *((rip - 1) as *const u8) == 0xCC })
                || (sig == SIGSEGV
                    && cr2 == 0
                    && err == 0
                    && unsafe { is_privileged_x86_instruction(rip, false) });
        let same_site = if is_intentional_trap {
            false
        } else {
            let now_ns = unsafe { monotonic_ns_signal_safe() };
            let prev_ns = LAST_EXC32_NS.swap(now_ns, Ordering::Relaxed);
            let prev_rip = LAST_EXC32_RIP.swap(rip, Ordering::Relaxed);
            let prev_rsp = LAST_EXC32_RSP.swap(rsp, Ordering::Relaxed);
            let rapid_repeat = now_ns == 0 || now_ns.saturating_sub(prev_ns) < 100_000_000;
            rapid_repeat && prev_rip == rip && prev_rsp == rsp
        };
        let rep = if same_site {
            REPEAT_EXC32_CNT.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            if !is_intentional_trap {
                REPEAT_EXC32_CNT.store(0, Ordering::Relaxed);
            }
            0
        };
        if rep < 64 {
            let (exc_code, exc_addr, num_params, p0, p1) = match sig {
                SIGSEGV => {
                    if cr2 == 0 && err == 0 && unsafe { is_privileged_x86_instruction(rip, false) }
                    {
                        (0xC000_0096u32, rip as u32, 0u32, 0u32, 0u32)
                    } else {
                        let kind = if (err & 0x10) != 0 {
                            8u32
                        } else if (err & 0x2) != 0 {
                            1u32
                        } else {
                            0u32
                        };
                        (0xC000_0005u32, rip as u32, 2u32, kind, cr2 as u32)
                    }
                }
                SIGILL => (0xC000_001Du32, rip as u32, 0u32, 0u32, 0u32),
                SIGFPE => (0xC000_0094u32, rip as u32, 0u32, 0u32, 0u32),
                SIGBUS => (0x8000_0002u32, rip as u32, 0u32, 0u32, 0u32),
                5 => {
                    let is_int3 = rip > 0x1000 && unsafe { *((rip - 1) as *const u8) == 0xCC };
                    if is_int3 {
                        (0x8000_0003u32, (rip - 1) as u32, 1u32, 0u32, 0u32)
                    } else {
                        (0x8000_0004u32, rip as u32, 0u32, 0u32, 0u32)
                    }
                }
                _ => (0xC000_0005u32, rip as u32, 0u32, 0u32, 0u32),
            };
            let sp32 = (rsp as u32).wrapping_sub(0x380) & !0xF;
            if sp32 > 0x1_0000 {
                let er32_va = sp32 + 8;
                let ctx32_va = sp32 + 8 + 80;
                let tid = runtime::current_win_tid();
                let drs = nt_syscalls::get_thread_dr(tid);
                let wow_fs_sel: u64;
                unsafe {
                    core::arch::asm!(
                        "mov {}, gs:[0x1F88]",
                        out(reg) wow_fs_sel,
                        options(nostack, readonly)
                    );
                }
                let fs_sel = if wow_fs_sel != 0 {
                    wow_fs_sel as u32
                } else {
                    0x0053
                };
                unsafe {
                    let sp_p = sp32 as usize as *mut u8;
                    ptr::write_bytes(sp_p, 0, 0x380);
                    let w32 = |p: *mut u8, off: usize, v: u32| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
                    };
                    // Stack args for ntdll32!KiUserExceptionDispatcher: [esp+0]=ExceptionRecord, [esp+4]=Context
                    w32(sp_p, 0, er32_va);
                    w32(sp_p, 4, ctx32_va);

                    // EXCEPTION_RECORD32 (80 bytes)
                    let er = er32_va as usize as *mut u8;
                    w32(er, 0x00, exc_code);
                    w32(er, 0x04, 0);
                    w32(er, 0x08, 0);
                    w32(er, 0x0C, exc_addr);
                    w32(er, 0x10, num_params);
                    w32(er, 0x14, p0);
                    w32(er, 0x18, p1);

                    // WOW64_CONTEXT (0x2CC bytes)
                    let c32 = ctx32_va as usize as *mut u8;
                    w32(c32, 0x00, 0x0001_003F); // CONTEXT_i386 | FULL | FP | EXT
                    w32(c32, 0x04, drs[0] as u32);
                    w32(c32, 0x08, drs[1] as u32);
                    w32(c32, 0x0C, drs[2] as u32);
                    w32(c32, 0x10, drs[3] as u32);
                    w32(c32, 0x14, drs[4] as u32);
                    w32(c32, 0x18, drs[5] as u32);
                    w32(c32, 0x1C, 0x027F); // FloatSave.ControlWord
                    w32(c32, 0x24, 0xFFFF); // FloatSave.TagWord
                    w32(c32, 0x8C, 0x2B); // SegGs
                    w32(c32, 0x90, fs_sel); // SegFs
                    w32(c32, 0x94, 0x2B); // SegEs
                    w32(c32, 0x98, 0x2B); // SegDs
                    let g = &uc.uc_mcontext.gregs;
                    w32(c32, 0x9C, g[REG_RDI] as u32); // Edi
                    w32(c32, 0xA0, g[REG_RSI] as u32); // Esi
                    w32(c32, 0xA4, g[REG_RBX] as u32); // Ebx
                    w32(c32, 0xA8, g[REG_RDX] as u32); // Edx
                    w32(c32, 0xAC, g[REG_RCX] as u32); // Ecx
                    w32(c32, 0xB0, g[REG_RAX] as u32); // Eax
                    w32(c32, 0xB4, g[REG_RBP] as u32); // Ebp
                    w32(c32, 0xB8, exc_addr); // Eip
                    w32(c32, 0xBC, 0x23); // SegCs
                    w32(c32, 0xC0, efl as u32); // EFlags
                    w32(c32, 0xC4, rsp as u32); // Esp
                    w32(c32, 0xC8, 0x2B); // SegSs
                    if !uc.uc_mcontext.fpregs.is_null() {
                        ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs, c32.add(0xCC), 512);
                    } else {
                        w32(c32, 0xCC, 0x027F);
                        w32(c32, 0xCC + 0x18, 0x1F80);
                        w32(c32, 0xCC + 0x1C, 0xFFFF);
                    }
                }
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-exc32] dispatch sig={sig} code=0x{exc_code:08x} eip=0x{exc_addr:x} cr2=0x{cr2:x} -> ntdll32!KiUserExceptionDispatcher"
                    );
                }
                uc.uc_mcontext.gregs[REG_RSP] = sp32 as i64;
                uc.uc_mcontext.gregs[REG_RIP] = ki32 as i64;
                uc.uc_mcontext.gregs[REG_EFL] = (efl & !0x500) as i64;
                sud_set(SUD_BLOCK);
                return;
            }
        }
    }

    // Dispatch hardware exceptions from 64-bit Windows guest code to real unmodified
    // ntdll!KiUserExceptionDispatcher so VEH (AddVectoredExceptionHandler) and SEH
    // (.pdata unwind tables, e.g. Destiny 2 / anti-tamper / C++ exceptions) run authentically.
    let ki_disp = KI_USER_EXC_DISP_ADDR.load(Ordering::Acquire);
    if cs == 0x33
        && prev_sud == SUD_BLOCK
        && ki_disp != 0
        && rsp > 0x1_0000
        && !(rip >= ki_disp && rip < ki_disp + 0x200)
        && matches!(sig, SIGSEGV | SIGILL | SIGFPE | SIGBUS | 5)
    {
        static LAST_EXC_RIP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        static LAST_EXC_RSP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        static LAST_EXC_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        static REPEAT_EXC_CNT: AtomicU32 = AtomicU32::new(0);
        // Intentional software traps (int 0x2d / int 0x2c / int3) and privileged-instruction
        // SEH/VEH probes (e.g. `mov rax, cr2` inside `__try/__except`) legitimately fire
        // periodically from the same loop site; likewise, faults separated by >100 ms are not
        // tight stuck-fault loops and must reset the repeat counter.
        let is_sw_trap = (sig == SIGSEGV
            && cr2 == 0
            && rip > 0x1_0000
            && matches!(err, 0x16A | 0x162 | 0x14A)
            && unsafe { *(rip as *const u8) == 0xCD })
            || (sig == SIGSEGV
                && cr2 == 0
                && err == 0
                && unsafe { is_privileged_x86_instruction(rip, true) })
            || (sig == 5 && rip > 0x1000 && unsafe { *((rip - 1) as *const u8) == 0xCC });
        let same_site = if is_sw_trap {
            false
        } else {
            let now_ns = unsafe { monotonic_ns_signal_safe() };
            let prev_ns = LAST_EXC_NS.swap(now_ns, Ordering::Relaxed);
            let prev_rip = LAST_EXC_RIP.swap(rip, Ordering::Relaxed);
            let prev_rsp = LAST_EXC_RSP.swap(rsp, Ordering::Relaxed);
            let rapid_repeat = now_ns == 0 || now_ns.saturating_sub(prev_ns) < 100_000_000;
            rapid_repeat && prev_rip == rip && prev_rsp == rsp
        };
        let rep = if same_site {
            REPEAT_EXC_CNT.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            if !is_sw_trap {
                REPEAT_EXC_CNT.store(0, Ordering::Relaxed);
            }
            0
        };
        // DebugService(BREAKPOINT_PRINT, Buffer, Length, ComponentId, Level) is `int 0x2d; int3`.
        // Without a kernel debugger the kernel consumes the print and resumes after the int3;
        // no exception reaches user mode. GLASSBONE_DBGPRINT copies the text to stderr.
        const BREAKPOINT_PRINT: i64 = 1;
        const DEBUG_SERVICE_LEN: u64 = 3; // cd 2d cc
        const MAX_DBGPRINT: usize = 512;
        if sig == SIGSEGV
            && cr2 == 0
            && rip > 0x1_0000
            && matches!(err, 0x16A | 0x162 | 0x14A)
            && unsafe { *(rip as *const u8) == 0xCD && *((rip + 1) as *const u8) == 0x2D }
            && uc.uc_mcontext.gregs[REG_RAX] == BREAKPOINT_PRINT
        {
            let g = &uc.uc_mcontext.gregs;
            let (buf, len) = (g[REG_RCX] as u64, (g[REG_RDX] as u64 & 0xFFFF) as usize);
            if nt_syscalls::dbgprint_enabled() && buf > 0x1_0000 && len > 0 {
                let text = unsafe { core::slice::from_raw_parts(buf as *const u8, len) };
                let mut line = [0u8; MAX_DBGPRINT + 32];
                let prefix = b"[gbexec-dbgprint] ";
                let n = text.len().min(MAX_DBGPRINT);
                line[..prefix.len()].copy_from_slice(prefix);
                line[prefix.len()..prefix.len() + n].copy_from_slice(&text[..n]);
                let mut end = prefix.len() + n;
                if text.get(n.wrapping_sub(1)) != Some(&b'\n') {
                    line[end] = b'\n';
                    end += 1;
                }
                unsafe { syscall(1i64, 2i64, line.as_ptr(), end) };
            }
            uc.uc_mcontext.gregs[REG_RIP] = (rip + DEBUG_SERVICE_LEN) as i64;
            uc.uc_mcontext.gregs[REG_RAX] = 0;
            sud_set(prev_sud);
            return;
        }
        if sig == SIGTRAP && diag_break::hit(rip.wrapping_sub(1), uc) {
            sud_set(prev_sud);
            return;
        }
        if rep < 64 {
            let (exc_code, exc_flags, exc_addr, num_params, p0, p1) = match sig {
                SIGSEGV => {
                    // Authentic Windows x86_64 kernel software interrupt traps:
                    // Linux delivers #GP(vec*8+2) as SIGSEGV with cr2==0 for ring-3 `int N`.
                    let int_op =
                        if cr2 == 0 && rip > 0x1_0000 && matches!(err, 0x16A | 0x162 | 0x14A) {
                            unsafe {
                                let b0 = *(rip as *const u8);
                                let b1 = *((rip + 1) as *const u8);
                                if b0 == 0xCD { Some(b1) } else { None }
                            }
                        } else {
                            None
                        };
                    match int_op {
                        Some(0x2D) => {
                            // KiDebugServiceTrap (`int 0x2d`): raises STATUS_BREAKPOINT at RIP+2
                            // (hardware advances past 2-byte `cd 2d`, KiDebugServiceTrap does inc Rip,
                            // KiDispatchException does dec Rip -> Context.Rip & ExceptionAddress = RIP+2).
                            let g = &uc.uc_mcontext.gregs;
                            (0x8000_0003u32, 0u32, rip + 2, 1u32, g[REG_RAX] as u64, 0u64)
                        }
                        Some(0x2C) => {
                            // KiRaiseAssertion (`int 0x2c`): raises STATUS_ASSERTION_FAILURE
                            (0xC000_0420u32, 0u32, rip + 2, 0u32, 0u64, 0u64)
                        }
                        Some(0x29) => {
                            // KiRaiseSecurityCheckFailure (`int 0x29` / __fastfail)
                            let g = &uc.uc_mcontext.gregs;
                            let rcx_v = g[REG_RCX] as u64;
                            let ret0 = if rsp > 0x10000 {
                                unsafe { *(rsp as *const u64) }
                            } else {
                                0
                            };
                            let mut buf = [0u8; 160];
                            let mut pos = 0usize;
                            fn push_s(buf: &mut [u8], pos: &mut usize, s: &[u8]) {
                                let n = s.len().min(buf.len().saturating_sub(*pos));
                                buf[*pos..*pos + n].copy_from_slice(&s[..n]);
                                *pos += n;
                            }
                            fn push_hex(buf: &mut [u8], pos: &mut usize, v: u64) {
                                let mut tmp = [0u8; 18];
                                tmp[0] = b'0';
                                tmp[1] = b'x';
                                let hex = b"0123456789abcdef";
                                let mut d = 16usize;
                                while d > 1 && (v >> ((d - 1) * 4)) == 0 {
                                    d -= 1;
                                }
                                for i in 0..d {
                                    let nib = ((v >> ((d - 1 - i) * 4)) & 0xF) as usize;
                                    tmp[2 + i] = hex[nib];
                                }
                                push_s(buf, pos, &tmp[..2 + d]);
                            }
                            push_s(&mut buf, &mut pos, b"[gbexec-fastfail] rip=");
                            push_hex(&mut buf, &mut pos, rip);
                            push_s(&mut buf, &mut pos, b" rcx=");
                            push_hex(&mut buf, &mut pos, rcx_v);
                            push_s(&mut buf, &mut pos, b" rsp=");
                            push_hex(&mut buf, &mut pos, rsp);
                            push_s(&mut buf, &mut pos, b" ret0=");
                            push_hex(&mut buf, &mut pos, ret0);
                            push_s(&mut buf, &mut pos, b"\n");
                            unsafe {
                                syscall(1i64, 2i64, buf.as_ptr(), pos);
                            }
                            (0xC000_0409u32, 1u32, rip, 1u32, rcx_v, 0u64)
                        }
                        _ => {
                            if cr2 == 0
                                && err == 0
                                && unsafe { is_privileged_x86_instruction(rip, true) }
                            {
                                (0xC000_0096u32, 0u32, rip, 0u32, 0u64, 0u64)
                            } else {
                                let kind = if (err & 0x10) != 0 {
                                    8u64
                                } else if (err & 0x2) != 0 {
                                    1u64
                                } else {
                                    0u64
                                };
                                (0xC000_0005u32, 0u32, rip, 2u32, kind, cr2)
                            }
                        }
                    }
                }
                SIGILL => (0xC000_001Du32, 0u32, rip, 0u32, 0u64, 0u64),
                SIGFPE => (0xC000_0094u32, 0u32, rip, 0u32, 0u64, 0u64),
                SIGBUS => (0x8000_0002u32, 0u32, rip, 0u32, 0u64, 0u64),
                5 => {
                    let is_int3 = rip > 0x1000 && unsafe { *((rip - 1) as *const u8) == 0xCC };
                    if is_int3 {
                        (0x8000_0003u32, 0u32, rip - 1, 1u32, 0u64, 0u64)
                    } else {
                        (0x8000_0004u32, 0u32, rip, 0u32, 0u64, 0u64)
                    }
                }
                _ => (0xC000_0005u32, 0u32, rip, 0u32, 0u64, 0u64),
            };
            // Reserve 128-byte red zone + CONTEXT (0x4D0 @ +0x000) + EXCEPTION_RECORD (0x98 @ +0x4F0)
            // + x64 MACHINE_FRAME (40B @ +0x590: RIP, CS, EFlags, RSP, SS) required by
            // ntdll!KiUserExceptionDispatcher's .pdata (UWOP_ALLOC_LARGE 0x590 + UWOP_PUSH_MACHFRAME)
            // whenever RtlUnwindEx unwinds through a hardware exception frame!
            let sp = (rsp.saturating_sub(0x680)) & !0xF;
            let ctx = sp as *mut u8;
            let er = (sp + 0x4F0) as *mut u8;
            let mf = (sp + 0x590) as *mut u8;
            unsafe {
                ptr::write_bytes(ctx, 0, 0x4D0);
                ptr::write_bytes(er, 0, 0x98);
                ptr::write_bytes(mf, 0, 0x28);
                let w32 = |p: *mut u8, off: usize, v: u32| {
                    ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
                };
                let w16 = |p: *mut u8, off: usize, v: u16| {
                    ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
                };
                let w64 = |p: *mut u8, off: usize, v: u64| {
                    ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
                };
                // CONTEXT (CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT)
                w32(ctx, 0x30, 0x0010_001F);
                let mxcsr = if !uc.uc_mcontext.fpregs.is_null() {
                    ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs, ctx.add(0x100), 512);
                    let mut b = [0u8; 4];
                    ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs.add(0x18), b.as_mut_ptr(), 4);
                    u32::from_le_bytes(b)
                } else {
                    0x1F80
                };
                w32(ctx, 0x34, mxcsr);
                w16(ctx, 0x38, 0x0033);
                w16(ctx, 0x3A, 0x002B);
                w16(ctx, 0x3C, 0x002B);
                w16(ctx, 0x3E, 0x0053);
                w16(ctx, 0x40, 0x002B);
                w16(ctx, 0x42, 0x002B);
                // On #DB (SIGTRAP), authentic Windows KiDebugTrapOrFault clears TF (0x100)
                // in TrapFrame->EFlags before building CONTEXT for KiUserExceptionDispatcher.
                let ctx_efl = if sig == 5 { efl & !0x100 } else { efl };
                w32(ctx, 0x44, ctx_efl as u32);
                let tid = runtime::current_win_tid();
                let drs = nt_syscalls::get_thread_dr(tid);
                w64(ctx, 0x48, drs[0]);
                w64(ctx, 0x50, drs[1]);
                w64(ctx, 0x58, drs[2]);
                w64(ctx, 0x60, drs[3]);
                w64(ctx, 0x68, drs[4]);
                w64(ctx, 0x70, drs[5]);
                let g = &uc.uc_mcontext.gregs;
                w64(ctx, 0x78, g[REG_RAX] as u64);
                w64(ctx, 0x80, g[REG_RCX] as u64);
                w64(ctx, 0x88, g[REG_RDX] as u64);
                w64(ctx, 0x90, g[REG_RBX] as u64);
                w64(ctx, 0x98, rsp);
                w64(ctx, 0xA0, g[REG_RBP] as u64);
                w64(ctx, 0xA8, g[REG_RSI] as u64);
                w64(ctx, 0xB0, g[REG_RDI] as u64);
                w64(ctx, 0xB8, g[REG_R8] as u64);
                w64(ctx, 0xC0, g[REG_R9] as u64);
                w64(ctx, 0xC8, g[REG_R10] as u64);
                w64(ctx, 0xD0, g[REG_R11] as u64);
                w64(ctx, 0xD8, g[REG_R12] as u64);
                w64(ctx, 0xE0, g[REG_R13] as u64);
                w64(ctx, 0xE8, g[REG_R14] as u64);
                w64(ctx, 0xF0, g[REG_R15] as u64);
                w64(ctx, 0xF8, exc_addr);
                // EXCEPTION_RECORD
                w32(er, 0x00, exc_code);
                w32(er, 0x04, exc_flags);
                w64(er, 0x08, 0);
                w64(er, 0x10, exc_addr);
                w32(er, 0x18, num_params);
                w64(er, 0x20, p0);
                w64(er, 0x28, p1);
                // x64 MACHINE_FRAME at [sp + 0x590] for RtlUnwindEx -> KiUserExceptionDispatcher
                w64(mf, 0x00, exc_addr);
                w64(mf, 0x08, 0x0033);
                w64(mf, 0x10, ctx_efl);
                w64(mf, 0x18, rsp);
                w64(mf, 0x20, 0x002B);
            }
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let g = &uc.uc_mcontext.gregs;
                let mod_str = nt_syscalls::find_image_for_addr(exc_addr)
                    .map(|(n, b, _)| {
                        let short = n.rsplit(['/', '\\']).next().unwrap_or(&n);
                        format!("{short}+0x{:x}", exc_addr - b)
                    })
                    .unwrap_or_else(|| format!("0x{exc_addr:x}"));
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc] dispatch sig={sig} code=0x{exc_code:08x} rip=0x{exc_addr:x} ({mod_str}) cr2=0x{cr2:x} err=0x{err:x} -> KiUserExceptionDispatcher"
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc]   RAX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x} RBX=0x{:016x}",
                    g[REG_RAX] as u64,
                    g[REG_RCX] as u64,
                    g[REG_RDX] as u64,
                    g[REG_RBX] as u64,
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc]   RSP=0x{:016x} RBP=0x{:016x} RSI=0x{:016x} RDI=0x{:016x}",
                    rsp,
                    g[REG_RBP] as u64,
                    g[REG_RSI] as u64,
                    g[REG_RDI] as u64,
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc]   R8 =0x{:016x} R9 =0x{:016x} R10=0x{:016x} R11=0x{:016x}",
                    g[REG_R8] as u64,
                    g[REG_R9] as u64,
                    g[REG_R10] as u64,
                    g[REG_R11] as u64,
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc]   R12=0x{:016x} R13=0x{:016x} R14=0x{:016x} R15=0x{:016x} EFL=0x{:x}",
                    g[REG_R12] as u64,
                    g[REG_R13] as u64,
                    g[REG_R14] as u64,
                    g[REG_R15] as u64,
                    efl,
                );
                if let Some((_, start, sz)) = nt_syscalls::find_image_for_addr(exc_addr) {
                    let pre = exc_addr.saturating_sub(start).min(16) as usize;
                    let avail = (start + sz - exc_addr).min(32) as usize;
                    let pre_bytes = unsafe {
                        core::slice::from_raw_parts((exc_addr - pre as u64) as *const u8, pre)
                    };
                    let bytes =
                        unsafe { core::slice::from_raw_parts(exc_addr as *const u8, avail) };
                    let _ = write!(std::io::stderr(), "[gbexec-exc]   code [-{pre}..+0]:");
                    for b in pre_bytes {
                        let _ = write!(std::io::stderr(), " {b:02x}");
                    }
                    let _ = write!(std::io::stderr(), " | @RIP:");
                    for b in bytes {
                        let _ = write!(std::io::stderr(), " {b:02x}");
                    }
                    let _ = writeln!(std::io::stderr());
                }
            }
            if bt_exception_code() == Some(exc_code) {
                let at = nt_syscalls::find_image_for_addr(exc_addr)
                    .map(|(n, b, _)| format!("{n}+0x{:x}", exc_addr - b))
                    .unwrap_or_else(|| format!("{exc_addr:#x}"));
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-exc-bt] code=0x{exc_code:08x} at {at} cr2=0x{cr2:x} rsp=0x{rsp:x} bt=[{}]",
                    scan_stack_frames(rsp).join(", ")
                );
            }
            uc.uc_mcontext.gregs[REG_RSP] = sp as i64;
            uc.uc_mcontext.gregs[REG_RIP] = ki_disp as i64;
            uc.uc_mcontext.gregs[REG_EFL] = (efl & !0x500) as i64; // clear TF + DF
            sud_set(SUD_BLOCK);
            return;
        }
    }

    let r = &uc.uc_mcontext.gregs;
    let main_base = MAIN_IMAGE_BASE.load(Ordering::Relaxed);
    let rel = rip.wrapping_sub(main_base);
    let pid = unsafe { runtime::getpid() };
    let _ = writeln!(
        std::io::stderr(),
        "\n[gbexec] CRASH pid={pid} sig={sig} CS=0x{cs:x} RIP=0x{rip:016x} (main+0x{rel:x}) CR2=0x{cr2:016x} ERR=0x{err:x}"
    );
    if sig == SIGSEGV
        && cr2 >= 0x10000
        && let Ok(maps) = std::fs::read_to_string("/proc/self/maps")
    {
        let mut prev: Option<&str> = None;
        for line in maps.lines() {
            if let Some(range) = line.split_whitespace().next()
                && let Some((s_hex, e_hex)) = range.split_once('-')
                && let (Ok(s), Ok(e)) = (
                    u64::from_str_radix(s_hex, 16),
                    u64::from_str_radix(e_hex, 16),
                )
            {
                if cr2 >= s && cr2 < e {
                    let _ = writeln!(std::io::stderr(), "  CR2-vma: {line}");
                    break;
                }
                if s > cr2 {
                    if let Some(p) = prev {
                        let _ = writeln!(std::io::stderr(), "  CR2-unmapped prev: {p}");
                    }
                    let _ = writeln!(std::io::stderr(), "  CR2-unmapped next: {line}");
                    break;
                }
                prev = Some(line);
            }
        }
    }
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
    if let Some((mname, start, sz)) = nt_syscalls::find_image_for_addr(rip) {
        let rva = rip - start;
        let _ = writeln!(
            std::io::stderr(),
            "  nt-module: '{mname}' base=0x{start:x} RVA=0x{rva:x}"
        );
        let avail = (start + sz - rip).min(16) as usize;
        let bytes = unsafe { core::slice::from_raw_parts(rip as *const u8, avail) };
        let _ = write!(std::io::stderr(), "  code @RIP:");
        for b in bytes {
            let _ = write!(std::io::stderr(), " {b:02x}");
        }
        let _ = writeln!(std::io::stderr());
    }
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
        if cs == 0x23 {
            let rdi = r[REG_RDI] as u64;
            if rdi > 0x10000 && rdi < 0xF000_0000 {
                let p = rdi as *const u32;
                let _ = writeln!(
                    std::io::stderr(),
                    "  [RDI..+24]: {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
                    unsafe { *p },
                    unsafe { *p.add(1) },
                    unsafe { *p.add(2) },
                    unsafe { *p.add(3) },
                    unsafe { *p.add(4) },
                    unsafe { *p.add(5) },
                );
            }
            let _ = write!(std::io::stderr(), "  ebp-bt:");
            let mut bp = r[REG_RBP] as u32;
            for _ in 0..16 {
                if bp < 0x10000 || (bp & 3) != 0 || bp > 0xF000_0000 {
                    break;
                }
                let next_bp = unsafe { *(bp as usize as *const u32) };
                let ret_ip = unsafe { *((bp as usize + 4) as *const u32) } as u64;
                if let Some((mname, start, _)) = nt_syscalls::find_image_for_addr(ret_ip) {
                    let short = mname.rsplit(['/', '\\']).next().unwrap_or(&mname);
                    let _ = write!(std::io::stderr(), " -> {}+0x{:x}", short, ret_ip - start);
                } else {
                    let _ = write!(std::io::stderr(), " -> 0x{ret_ip:x}");
                }
                if next_bp <= bp {
                    break;
                }
                bp = next_bp;
            }
            let _ = writeln!(std::io::stderr());
            let _ = write!(std::io::stderr(), "  stack:");
            let sp32 = rsp as *const u32;
            for i in 0..48usize {
                let val = unsafe { *sp32.add(i) } as u64;
                if let Some((mname, start, _)) = nt_syscalls::find_image_for_addr(val) {
                    let short = mname.rsplit(['/', '\\']).next().unwrap_or(&mname);
                    let _ = write!(
                        std::io::stderr(),
                        " [+0x{:x}={} +0x{:x}]",
                        i * 4,
                        short,
                        val - start
                    );
                }
            }
        } else {
            let sp = rsp as *const u64;
            for i in 0..32usize {
                let val = unsafe { *sp.add(i) };
                let mut matched = false;
                for m in &st.modules {
                    let start = m.base as u64;
                    let end = start + m.meta.size_of_image as u64;
                    if val >= start && val < end {
                        let _ = write!(
                            std::io::stderr(),
                            " [+0x{:x}={} +0x{:x}]",
                            i * 8,
                            m.name,
                            val - start
                        );
                        matched = true;
                        break;
                    }
                }
                if !matched && let Some((mname, start, _)) = nt_syscalls::find_image_for_addr(val) {
                    let short = mname.rsplit(['/', '\\']).next().unwrap_or(&mname);
                    let _ = write!(
                        std::io::stderr(),
                        " [+0x{:x}={} +0x{:x}]",
                        i * 8,
                        short,
                        val - start
                    );
                }
            }
        }
        let _ = writeln!(std::io::stderr());
    }
    unsafe { _exit(128 + sig) };
}

unsafe extern "C" fn gb_sigsys_handler(_sig: i32, _info: *mut c_void, uctx: *mut c_void) {
    sud_set(SUD_ALLOW);

    let uc = unsafe { &mut *(uctx as *mut UContext) };
    // Windows KiSystemCall64 masks EAX to 14 bits (stripping wow64cpu turbo-thunk high bits e.g. 0x7000e -> 0x000e).
    let raw_ssn = (uc.uc_mcontext.gregs[REG_RAX] as u32) & 0x3FFF;
    let ssn = resolve_canonical_ssn(raw_ssn);
    TL_SYSCALL_SSN.set(raw_ssn);
    TL_SYSCALL_RIP.set(uc.uc_mcontext.gregs[REG_RIP] as u64);
    TL_SYSCALL_RSP.set(uc.uc_mcontext.gregs[REG_RSP] as u64);
    TL_SYSCALL_A0.set(uc.uc_mcontext.gregs[REG_R10] as u64);
    TL_IN_SYSCALL.set(true);
    let _sys_guard = SyscallTraceGuard;
    let mut args = [0u64; 11];
    args[0] = uc.uc_mcontext.gregs[REG_R10] as u64;
    args[1] = uc.uc_mcontext.gregs[REG_RDX] as u64;
    args[2] = uc.uc_mcontext.gregs[REG_R8] as u64;
    args[3] = uc.uc_mcontext.gregs[REG_R9] as u64;

    let rsp = uc.uc_mcontext.gregs[REG_RSP] as *const u64;
    for i in 0..7 {
        args[4 + i] = unsafe { *rsp.add(5 + i) };
    }

    if raw_ssn >= 0x1000 {
        let mut w32_args = [0u64; glassbone_uapi::GB_SERVICE_MAX_ARGS];
        w32_args[..11].copy_from_slice(&args);
        let teb: u64;
        unsafe {
            core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly));
        }
        let stack_base = if teb > 0x10000 {
            unsafe { *((teb + 0x08) as *const u64) as usize }
        } else {
            0
        };
        for i in 7..(glassbone_uapi::GB_SERVICE_MAX_ARGS - 4) {
            let slot = unsafe { rsp.add(5 + i) } as usize;
            if stack_base == 0 || slot + 8 <= stack_base {
                w32_args[4 + i] = unsafe { *(slot as *const u64) };
            }
        }
        let ki_cb = KI_USER_CALLBACK_DISP_ADDR.load(Ordering::Acquire);
        let has_kcb = ki_cb != 0
            && teb > 0x10000
            && unsafe {
                let peb = *((teb + 0x60) as *const u64);
                peb > 0x10000 && *((peb + 0x58) as *const u64) != 0
            };
        let (cb_ptr, cb_cap) = if has_kcb {
            w32_cb_buf_ptr_cap()
        } else {
            (0, 0)
        };
        if let Some(res) = runtime::invoke_kernel_w32_syscall(raw_ssn, w32_args, cb_ptr, cb_cap) {
            match res {
                runtime::W32SyscallResult::Done(w32_ret) => {
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        let nm = resolve_ssn_name(raw_ssn).unwrap_or("?");
                        if nm == "NtUserRegisterClassExWOW" && w32_ret == 0 {
                            let read_ustr = |ptr: u64| -> String {
                                if ptr < 0x10000 {
                                    return format!("{ptr:#x}");
                                }
                                unsafe {
                                    let len = *(ptr as *const u16) as usize / 2;
                                    let buf = *((ptr + 8) as *const u64);
                                    if buf < 0x10000 || len == 0 || len > 256 {
                                        return format!("len={len},buf={buf:#x}");
                                    }
                                    let s = std::slice::from_raw_parts(buf as *const u16, len);
                                    String::from_utf16_lossy(s)
                                }
                            };
                            let gle = if teb > 0x10000 {
                                unsafe { *((teb + 0x68) as *const u32) }
                            } else {
                                0
                            };
                            let _ = writeln!(
                                std::io::stderr(),
                                "[gbexec-w32] {nm} (ssn=0x{raw_ssn:04x}, cls='{}', ver='{}', flags={:#x}, gle={gle}) -> 0x0",
                                read_ustr(w32_args[1]),
                                read_ustr(w32_args[2]),
                                w32_args[5]
                            );
                        } else {
                            let _ = writeln!(
                                std::io::stderr(),
                                "[gbexec-w32] {nm} (ssn=0x{raw_ssn:04x}, a0={:#x}, a1={:#x}) -> {w32_ret:#x}",
                                w32_args[0],
                                w32_args[1]
                            );
                        }
                    }
                    uc.uc_mcontext.gregs[REG_RAX] = w32_ret as i64;
                    sud_set(SUD_BLOCK);
                    return;
                }
                runtime::W32SyscallResult::Callback {
                    token,
                    api_num,
                    in_len,
                } => {
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        let nm = resolve_ssn_name(raw_ssn).unwrap_or("?");
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-w32] {nm} (ssn=0x{raw_ssn:04x}) -> KeUserModeCallback(api={api_num}, in={in_len}, tok={token})"
                        );
                    }
                    let saved_fpregs = if !uc.uc_mcontext.fpregs.is_null() {
                        let mut fp = [0u8; 512];
                        unsafe {
                            ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs, fp.as_mut_ptr(), 512)
                        };
                        Some(fp)
                    } else {
                        None
                    };
                    let base_rsp = uc.uc_mcontext.gregs[REG_RSP] as u64;
                    W32_CB_STACK.with(|st| {
                        st.borrow_mut().push(W32CallbackFrame {
                            token,
                            raw_ssn,
                            a0: w32_args[0],
                            a1: w32_args[1],
                            saved_gregs: uc.uc_mcontext.gregs,
                            saved_fpregs,
                        });
                    });
                    unsafe { w32_enter_user_callback(uc, base_rsp, ki_cb, api_num, in_len) };
                    sud_set(SUD_BLOCK);
                    return;
                }
            }
        }
    }

    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] trapped NT syscall raw=0x{raw_ssn:04x} canon=0x{ssn:04x} (a0=0x{:x}, a1=0x{:x})",
            args[0],
            args[1]
        );
    }

    let status = if let Some(nt_name) = resolve_ssn_name(raw_ssn) {
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-nt] {nt_name} (ssn=0x{raw_ssn:04x}, a0={:#x}, a1={:#x})",
                args[0],
                args[1]
            );
        }
        if nt_name == "NtCallbackReturn" {
            let popped = W32_CB_STACK.with(|st| st.borrow_mut().pop());
            if let Some(frame) = popped {
                let ki_cb = KI_USER_CALLBACK_DISP_ADDR.load(Ordering::Acquire);
                let (cb_ptr, cb_cap) = w32_cb_buf_ptr_cap();
                if let Some(res) = runtime::invoke_kernel_w32_callback_return(
                    frame.token,
                    args[0],
                    args[1] as u32,
                    args[2] as i32,
                    cb_ptr,
                    cb_cap,
                ) {
                    match res {
                        runtime::W32SyscallResult::Callback {
                            api_num, in_len, ..
                        } => {
                            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                                let nm = resolve_ssn_name(frame.raw_ssn).unwrap_or("?");
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "[gbexec-w32] {nm} (ssn=0x{:04x}) -> next KeUserModeCallback(api={api_num}, in={in_len}, tok={})",
                                    frame.raw_ssn,
                                    frame.token
                                );
                            }
                            let base_rsp = frame.saved_gregs[REG_RSP] as u64;
                            W32_CB_STACK.with(|st| st.borrow_mut().push(frame));
                            unsafe {
                                w32_enter_user_callback(uc, base_rsp, ki_cb, api_num, in_len);
                            }
                            sud_set(SUD_BLOCK);
                            return;
                        }
                        runtime::W32SyscallResult::Done(w32_ret) => {
                            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                                let nm = resolve_ssn_name(frame.raw_ssn).unwrap_or("?");
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "[gbexec-w32] {nm} (ssn=0x{:04x}, a0={:#x}, a1={:#x}) -> {w32_ret:#x} (post-cb)",
                                    frame.raw_ssn,
                                    frame.a0,
                                    frame.a1
                                );
                            }
                            uc.uc_mcontext.gregs = frame.saved_gregs;
                            if let Some(fp) = frame.saved_fpregs
                                && !uc.uc_mcontext.fpregs.is_null()
                            {
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        fp.as_ptr(),
                                        uc.uc_mcontext.fpregs,
                                        512,
                                    );
                                }
                            }
                            uc.uc_mcontext.gregs[REG_RAX] = w32_ret as i64;
                            sud_set(SUD_BLOCK);
                            return;
                        }
                    }
                }
            }
        }
        if nt_name == "NtRaiseException" && args[0] != 0 && args[1] != 0 && (args[2] & 0xFF) != 0 {
            let er_src = args[0] as *const u8;
            let ctx_src = args[1] as *const u8;
            let exc_addr = unsafe { *(er_src.add(16) as *const u64) };
            // In WoW64 mode, dispatch 32-bit first-chance SEH directly to ntdll32!KiUserExceptionDispatcher
            // by placing EXCEPTION_RECORD32 + WOW64_CONTEXT on the 32-bit stack and redirecting cpu_area.
            let ki32 = NTDLL32_KI_USER_EXC_DISP_ADDR.load(Ordering::Acquire) as u32;
            if WOW64_MODE.load(Ordering::Relaxed) != 0 && ki32 != 0 && exc_addr < 0x1_0000_0000 {
                let cpu_area: u64;
                unsafe {
                    core::arch::asm!(
                        "mov {}, gs:[0x1488]",
                        out(reg) cpu_area,
                        options(nostack, readonly)
                    );
                }
                if cpu_area > 0x10000 {
                    let ctx32_live = (cpu_area as usize + 4) as *mut u8;
                    let r64c = |off: usize| -> u64 {
                        let mut b = [0u8; 8];
                        unsafe { ptr::copy_nonoverlapping(ctx_src.add(off), b.as_mut_ptr(), 8) };
                        u64::from_le_bytes(b)
                    };
                    let esp32 =
                        (r64c(0x98) as u32).max(unsafe { *(ctx32_live.add(0xC4) as *const u32) });
                    let sp32 = esp32.wrapping_sub(0x380) & !0xF;
                    if sp32 > 0x10000 {
                        let er32_va = sp32 + 8;
                        let ctx32_va = sp32 + 8 + 80;
                        unsafe {
                            let sp_p = sp32 as usize as *mut u8;
                            ptr::write_bytes(sp_p, 0, 0x380);
                            ptr::copy_nonoverlapping(er32_va.to_le_bytes().as_ptr(), sp_p, 4);
                            ptr::copy_nonoverlapping(
                                ctx32_va.to_le_bytes().as_ptr(),
                                sp_p.add(4),
                                4,
                            );
                            // Build EXCEPTION_RECORD32 (80 bytes) from 64-bit EXCEPTION_RECORD
                            let er32_p = er32_va as usize as *mut u8;
                            let code = *(er_src as *const u32);
                            let flags = *(er_src.add(4) as *const u32);
                            let nparams = (*(er_src.add(24) as *const u32)).min(15);
                            ptr::copy_nonoverlapping(code.to_le_bytes().as_ptr(), er32_p, 4);
                            ptr::copy_nonoverlapping(
                                flags.to_le_bytes().as_ptr(),
                                er32_p.add(4),
                                4,
                            );
                            ptr::copy_nonoverlapping(
                                (exc_addr as u32).to_le_bytes().as_ptr(),
                                er32_p.add(12),
                                4,
                            );
                            ptr::copy_nonoverlapping(
                                nparams.to_le_bytes().as_ptr(),
                                er32_p.add(16),
                                4,
                            );
                            for k in 0..(nparams as usize) {
                                let pv = *(er_src.add(32 + k * 8) as *const u64) as u32;
                                ptr::copy_nonoverlapping(
                                    pv.to_le_bytes().as_ptr(),
                                    er32_p.add(20 + k * 4),
                                    4,
                                );
                            }
                            // Copy live WOW64_CONTEXT (0x2CC bytes) and overlay 32-bit regs from ctx64
                            let c32_p = ctx32_va as usize as *mut u8;
                            ptr::copy_nonoverlapping(ctx32_live, c32_p, 0x2CC);
                            let w32c = |off: usize, v: u32| {
                                ptr::copy_nonoverlapping(
                                    v.to_le_bytes().as_ptr(),
                                    c32_p.add(off),
                                    4,
                                );
                            };
                            w32c(0x9C, r64c(0xB0) as u32); // Edi
                            w32c(0xA0, r64c(0xA8) as u32); // Esi
                            w32c(0xA4, r64c(0x90) as u32); // Ebx
                            w32c(0xA8, r64c(0x88) as u32); // Edx
                            w32c(0xAC, r64c(0x80) as u32); // Ecx
                            w32c(0xB0, r64c(0x78) as u32); // Eax
                            w32c(0xB4, r64c(0xA0) as u32); // Ebp
                            w32c(0xB8, r64c(0xF8) as u32); // Eip
                            w32c(0xC0, *(ctx_src.add(0x44) as *const u32)); // EFlags
                            w32c(0xC4, r64c(0x98) as u32); // Esp
                            // Redirect cpu_area so wow64cpu resumes at ntdll32!KiUserExceptionDispatcher
                            ptr::copy_nonoverlapping(
                                ki32.to_le_bytes().as_ptr(),
                                ctx32_live.add(0xB8),
                                4,
                            );
                            ptr::copy_nonoverlapping(
                                sp32.to_le_bytes().as_ptr(),
                                ctx32_live.add(0xC4),
                                4,
                            );
                        }
                        uc.uc_mcontext.gregs[REG_RAX] = 0;
                        sud_set(SUD_BLOCK);
                        return;
                    }
                }
            }
            let ki_disp = KI_USER_EXC_DISP_ADDR.load(Ordering::Acquire);
            if ki_disp != 0 {
                // Place CONTEXT (0x4D0 bytes) at [sp + 0x000], EXCEPTION_RECORD (0x98 bytes)
                // at [sp + 0x4F0], and x64 MACHINE_FRAME (40 bytes) at [sp + 0x590], matching
                // ntdll!KiUserExceptionDispatcher's exact stack ABI and .pdata unwind info.
                let cur_sp = uc.uc_mcontext.gregs[REG_RSP] as u64;
                let sp = (cur_sp.saturating_sub(0x680)) & !0xF;
                unsafe {
                    ptr::copy_nonoverlapping(ctx_src, sp as *mut u8, 0x4D0);
                    ptr::copy_nonoverlapping(er_src, (sp + 0x4F0) as *mut u8, 0x98);
                    let mf = (sp + 0x590) as *mut u8;
                    let c_rip = ptr::read_unaligned(ctx_src.add(0xF8) as *const u64);
                    let c_rsp = ptr::read_unaligned(ctx_src.add(0x98) as *const u64);
                    let c_efl = ptr::read_unaligned(ctx_src.add(0x44) as *const u32) as u64;
                    ptr::write_unaligned(mf as *mut u64, c_rip);
                    ptr::write_unaligned(mf.add(0x08) as *mut u64, 0x0033);
                    ptr::write_unaligned(mf.add(0x10) as *mut u64, c_efl);
                    ptr::write_unaligned(mf.add(0x18) as *mut u64, c_rsp);
                    ptr::write_unaligned(mf.add(0x20) as *mut u64, 0x002B);
                }
                uc.uc_mcontext.gregs[REG_RSP] = sp as i64;
                uc.uc_mcontext.gregs[REG_RIP] = ki_disp as i64;
                sud_set(SUD_BLOCK);
                return;
            }
        }
        if (nt_name == "NtContinue" || nt_name == "NtContinueEx") && args[0] != 0 {
            let ctx = args[0] as *const u8;
            let r64 = |off: usize| -> i64 {
                let mut b = [0u8; 8];
                unsafe { ptr::copy_nonoverlapping(ctx.add(off), b.as_mut_ptr(), 8) };
                i64::from_le_bytes(b)
            };
            uc.uc_mcontext.gregs[REG_RAX] = r64(0x78);
            uc.uc_mcontext.gregs[REG_RCX] = r64(0x80);
            uc.uc_mcontext.gregs[REG_RDX] = r64(0x88);
            uc.uc_mcontext.gregs[REG_RBX] = r64(0x90);
            uc.uc_mcontext.gregs[REG_RSP] = r64(0x98);
            uc.uc_mcontext.gregs[REG_RBP] = r64(0xA0);
            uc.uc_mcontext.gregs[REG_RSI] = r64(0xA8);
            uc.uc_mcontext.gregs[REG_RDI] = r64(0xB0);
            uc.uc_mcontext.gregs[REG_R8] = r64(0xB8);
            uc.uc_mcontext.gregs[REG_R9] = r64(0xC0);
            uc.uc_mcontext.gregs[REG_R10] = r64(0xC8);
            uc.uc_mcontext.gregs[REG_R11] = r64(0xD0);
            uc.uc_mcontext.gregs[REG_R12] = r64(0xD8);
            uc.uc_mcontext.gregs[REG_R13] = r64(0xE0);
            uc.uc_mcontext.gregs[REG_R14] = r64(0xE8);
            uc.uc_mcontext.gregs[REG_R15] = r64(0xF0);
            uc.uc_mcontext.gregs[REG_RIP] = r64(0xF8);
            let mut cf_b = [0u8; 4];
            unsafe { ptr::copy_nonoverlapping(ctx.add(0x30), cf_b.as_mut_ptr(), 4) };
            let ctx_flags = u32::from_le_bytes(cf_b);
            let mut efl_b = [0u8; 4];
            unsafe { ptr::copy_nonoverlapping(ctx.add(0x44), efl_b.as_mut_ptr(), 4) };
            let new_efl = u32::from_le_bytes(efl_b) as u64;
            if (ctx_flags & 0x01) != 0 && new_efl != 0 {
                let cur_efl = uc.uc_mcontext.gregs[REG_EFL] as u64;
                uc.uc_mcontext.gregs[REG_EFL] =
                    ((cur_efl & !0x0000_0DD5) | (new_efl & 0x0000_0DD5)) as i64;
            }
            if (ctx_flags & 0x08) != 0 && !uc.uc_mcontext.fpregs.is_null() {
                let mut mx_b = [0u8; 4];
                unsafe { ptr::copy_nonoverlapping(ctx.add(0x118), mx_b.as_mut_ptr(), 4) };
                if u32::from_le_bytes(mx_b) != 0 {
                    unsafe { ptr::copy_nonoverlapping(ctx.add(0x100), uc.uc_mcontext.fpregs, 512) };
                }
            }
            sud_set(SUD_BLOCK);
            return;
        }
        if nt_name == "NtGetContextThread" && args[1] != 0 {
            let h = args[0];
            let dst = args[1] as *mut u8;
            let status = if let Some((tid, is_cur)) = nt_syscalls::resolve_thread_handle_tid(h) {
                let req_flags = unsafe { ptr::read_unaligned(dst.add(0x30) as *const u32) };
                if is_cur {
                    let drs = nt_syscalls::get_thread_dr(tid);
                    let g = &uc.uc_mcontext.gregs;
                    unsafe {
                        let w16 = |off: usize, v: u16| {
                            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(off), 2);
                        };
                        let w32 = |off: usize, v: u32| {
                            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(off), 4);
                        };
                        let w64 = |off: usize, v: u64| {
                            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(off), 8);
                        };
                        w32(0x30, req_flags | 0x0010_0000);
                        if (req_flags & 0x01) != 0 {
                            // CONTEXT_CONTROL
                            w16(0x38, 0x0033);
                            w16(0x42, 0x002B);
                            w32(0x44, g[REG_EFL] as u32);
                            w64(0x98, g[REG_RSP] as u64);
                            w64(0xF8, g[REG_RIP] as u64);
                        }
                        if (req_flags & 0x02) != 0 {
                            // CONTEXT_INTEGER
                            w64(0x78, g[REG_RAX] as u64);
                            w64(0x80, g[REG_RCX] as u64);
                            w64(0x88, g[REG_RDX] as u64);
                            w64(0x90, g[REG_RBX] as u64);
                            w64(0x98, g[REG_RSP] as u64);
                            w64(0xA0, g[REG_RBP] as u64);
                            w64(0xA8, g[REG_RSI] as u64);
                            w64(0xB0, g[REG_RDI] as u64);
                            w64(0xB8, g[REG_R8] as u64);
                            w64(0xC0, g[REG_R9] as u64);
                            w64(0xC8, g[REG_R10] as u64);
                            w64(0xD0, g[REG_R11] as u64);
                            w64(0xD8, g[REG_R12] as u64);
                            w64(0xE0, g[REG_R13] as u64);
                            w64(0xE8, g[REG_R14] as u64);
                            w64(0xF0, g[REG_R15] as u64);
                        }
                        if (req_flags & 0x04) != 0 {
                            // CONTEXT_SEGMENTS
                            w16(0x3A, 0x002B);
                            w16(0x3C, 0x002B);
                            w16(0x3E, 0x0053);
                            w16(0x40, 0x002B);
                        }
                        if (req_flags & 0x08) != 0 {
                            // CONTEXT_FLOATING_POINT (FXSAVE + XMM0..XMM15 + MXCSR)
                            let mxcsr = if !uc.uc_mcontext.fpregs.is_null() {
                                ptr::copy_nonoverlapping(
                                    uc.uc_mcontext.fpregs,
                                    dst.add(0x100),
                                    512,
                                );
                                ptr::read_unaligned(uc.uc_mcontext.fpregs.add(0x18) as *const u32)
                            } else {
                                ptr::write_bytes(dst.add(0x100), 0, 512);
                                w16(0x100, 0x027F);
                                w32(0x118, 0x1F80);
                                0x1F80
                            };
                            w32(0x34, mxcsr);
                        }
                        if (req_flags & 0x10) != 0 {
                            // CONTEXT_DEBUG_REGISTERS
                            w64(0x48, drs[0]);
                            w64(0x50, drs[1]);
                            w64(0x58, drs[2]);
                            w64(0x60, drs[3]);
                            w64(0x68, drs[4]);
                            w64(0x70, drs[5]);
                        }
                        nt_syscalls::save_thread_ctx64(
                            tid,
                            core::slice::from_raw_parts(dst, 0x4D0),
                        );
                    }
                    nt_syscalls::STATUS_SUCCESS
                } else {
                    nt_syscalls::get_remote_thread_ctx64(tid, dst, req_flags)
                }
            } else {
                nt_syscalls::STATUS_INVALID_HANDLE
            };
            uc.uc_mcontext.gregs[REG_RAX] = (status as u32) as i64;
            sud_set(SUD_BLOCK);
            return;
        }
        if nt_name == "NtSetContextThread" && args[1] != 0 {
            let h = args[0];
            let src = args[1] as *const u8;
            let mut rip_redirected = false;
            let status = if let Some((tid, is_cur)) = nt_syscalls::resolve_thread_handle_tid(h) {
                let req_flags = unsafe { ptr::read_unaligned(src.add(0x30) as *const u32) };
                nt_syscalls::set_remote_thread_ctx64(tid, src, req_flags);
                if is_cur {
                    let r64 = |off: usize| -> i64 {
                        unsafe { ptr::read_unaligned(src.add(off) as *const i64) }
                    };
                    if (req_flags & 0x02) != 0 {
                        // CONTEXT_INTEGER
                        uc.uc_mcontext.gregs[REG_RCX] = r64(0x80);
                        uc.uc_mcontext.gregs[REG_RDX] = r64(0x88);
                        uc.uc_mcontext.gregs[REG_RBX] = r64(0x90);
                        uc.uc_mcontext.gregs[REG_RBP] = r64(0xA0);
                        uc.uc_mcontext.gregs[REG_RSI] = r64(0xA8);
                        uc.uc_mcontext.gregs[REG_RDI] = r64(0xB0);
                        uc.uc_mcontext.gregs[REG_R8] = r64(0xB8);
                        uc.uc_mcontext.gregs[REG_R9] = r64(0xC0);
                        uc.uc_mcontext.gregs[REG_R10] = r64(0xC8);
                        uc.uc_mcontext.gregs[REG_R11] = r64(0xD0);
                        uc.uc_mcontext.gregs[REG_R12] = r64(0xD8);
                        uc.uc_mcontext.gregs[REG_R13] = r64(0xE0);
                        uc.uc_mcontext.gregs[REG_R14] = r64(0xE8);
                        uc.uc_mcontext.gregs[REG_R15] = r64(0xF0);
                    }
                    if (req_flags & 0x08) != 0 && !uc.uc_mcontext.fpregs.is_null() {
                        let mxcsr = unsafe { ptr::read_unaligned(src.add(0x118) as *const u32) };
                        if mxcsr != 0 {
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    src.add(0x100),
                                    uc.uc_mcontext.fpregs,
                                    512,
                                );
                            }
                        }
                    }
                    if (req_flags & 0x01) != 0 {
                        let new_rsp = r64(0x98);
                        let new_rip = r64(0xF8);
                        let new_efl =
                            unsafe { ptr::read_unaligned(src.add(0x44) as *const u32) } as u64;
                        if new_efl != 0 {
                            let cur_efl = uc.uc_mcontext.gregs[REG_EFL] as u64;
                            uc.uc_mcontext.gregs[REG_EFL] =
                                ((cur_efl & !0x0000_0DD5) | (new_efl & 0x0000_0DD5)) as i64;
                        }
                        if new_rsp != 0 && new_rip != 0 && new_rip != uc.uc_mcontext.gregs[REG_RIP]
                        {
                            uc.uc_mcontext.gregs[REG_RSP] = new_rsp;
                            uc.uc_mcontext.gregs[REG_RIP] = new_rip;
                            if (req_flags & 0x02) != 0 {
                                uc.uc_mcontext.gregs[REG_RAX] = r64(0x78);
                            }
                            rip_redirected = true;
                        }
                    }
                }
                nt_syscalls::STATUS_SUCCESS
            } else {
                nt_syscalls::STATUS_INVALID_HANDLE
            };
            if !rip_redirected {
                uc.uc_mcontext.gregs[REG_RAX] = (status as u32) as i64;
            }
            sud_set(SUD_BLOCK);
            return;
        }
        if (nt_name == "NtRaiseHardError" && (args[0] as u32) == 0xD000_0409)
            || backtrace_requested_for(nt_name)
        {
            let cur_rsp = uc.uc_mcontext.gregs[REG_RSP] as usize;
            let cur_rip = uc.uc_mcontext.gregs[REG_RIP] as u64;
            let mut mods: Vec<(u64, u64, String)> = Vec::new();
            let peb: u64;
            unsafe {
                core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
            }
            if peb > 0x10000 {
                let ldr = unsafe { *((peb as usize + 0x18) as *const u64) };
                if ldr > 0x10000 {
                    let head = ldr + 0x10;
                    let mut cur = unsafe { *(head as *const u64) };
                    let mut guard = 0usize;
                    while cur > 0x10000 && cur != head && guard < 256 {
                        guard += 1;
                        let base = unsafe { *((cur as usize + 0x30) as *const u64) };
                        let sz = unsafe { *((cur as usize + 0x40) as *const u32) } as u64;
                        let len_b = unsafe { *((cur as usize + 0x58) as *const u16) } as usize;
                        let buf_p = unsafe { *((cur as usize + 0x60) as *const u64) };
                        if base > 0x10000 && sz > 0 && buf_p > 0x10000 && len_b <= 256 {
                            let sl = unsafe {
                                core::slice::from_raw_parts(buf_p as *const u16, len_b / 2)
                            };
                            let nm = String::from_utf16_lossy(sl);
                            mods.push((base, base + sz, nm));
                        }
                        cur = unsafe { *(cur as *const u64) };
                    }
                }
            }
            let mut bt = format!(
                "[gbexec-syscall-bt] {nt_name} pid={} rip={:#x} rsp={:#x}",
                std::process::id(),
                cur_rip,
                cur_rsp
            );
            // Scan up to the thread's stack base (TEB.NtTib.StackBase) so deep stacks are
            // covered without reading past the stack; GLASSBONE_BT_DEPTH caps the frames.
            const DEFAULT_BT_FRAMES: usize = 24;
            const MAX_SCAN_QWORDS: usize = 16 * 1024;
            const TEB_STACK_BASE_OFF: u64 = 0x08;
            let max_frames = env::var("GLASSBONE_BT_DEPTH")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_BT_FRAMES);
            let teb: u64;
            unsafe {
                core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly));
            }
            let stack_base = if teb > 0x10000 {
                unsafe { *((teb + TEB_STACK_BASE_OFF) as *const u64) as usize }
            } else {
                0
            };
            let scan = if stack_base > cur_rsp {
                ((stack_base - cur_rsp) / 8).min(MAX_SCAN_QWORDS)
            } else {
                768
            };
            let mut hits = 0usize;
            for k in 0..scan {
                let q = unsafe { *((cur_rsp + k * 8) as *const u64) };
                if let Some((sb, _, nm)) = mods.iter().find(|(s, e, _)| q >= *s && q < *e) {
                    bt.push_str(&format!(" {nm}+{:#x}", q - *sb));
                    hits += 1;
                    if hits >= max_frames {
                        break;
                    }
                }
            }
            eprintln!("{bt}");
            // GLASSBONE_BT_EXCEPTION=<code>: find EXCEPTION_RECORDs with that code on the stack
            // and print their ExceptionAddress (who raised it; stack scans are noisy).
            const EXCEPTION_RECORD_ADDRESS_OFF: usize = 0x10;
            if let Some(code) = bt_exception_code() {
                for k in 0..scan * 2 {
                    let at = cur_rsp + k * 4;
                    if unsafe { *(at as *const u32) } != code || !at.is_multiple_of(8) {
                        continue;
                    }
                    let addr = unsafe { *((at + EXCEPTION_RECORD_ADDRESS_OFF) as *const u64) };
                    if let Some((sb, _, nm)) = mods.iter().find(|(s, e, _)| addr >= *s && addr < *e)
                    {
                        eprintln!(
                            "[gbexec-syscall-bt] exception {code:#x} record at {at:#x}: raised at {nm}+{:#x}",
                            addr - *sb
                        );
                    }
                }
            }
        }
        nt_syscalls::dispatch_nt_syscall(nt_name, raw_ssn, &args)
    } else {
        match ssn {
            NT_SSN_TERMINATE_PROCESS => {
                nt_syscalls::record_process_exit_code(unsafe { getpid() as u32 }, args[1] as u32);
                unsafe { _exit(args[1] as i32) }
            }
            NT_SSN_ALLOCATE_VIRTUAL_MEMORY => unsafe { handle_nt_alloc_vm(&args) },
            NT_SSN_FREE_VIRTUAL_MEMORY => unsafe { handle_nt_free_vm(&args) },
            NT_SSN_PROTECT_VIRTUAL_MEMORY => unsafe { handle_nt_protect_vm(&args) },
            _ => invoke_kernel_nt_syscall(ssn, args),
        }
    };

    // Error and warning statuses (severity bit set) name the call that failed in traces.
    if status < 0 && TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] ssn=0x{raw_ssn:04x} -> status=0x{:08x}",
            status as u32
        );
    }
    uc.uc_mcontext.gregs[REG_RAX] = (status as u32) as i64;
    sud_set(SUD_BLOCK);
}

/// `GLASSBONE_BT_SYSCALL=NtFoo,NtBar` prints a module-relative stack scan whenever one of
/// those syscalls is trapped (diagnostics for "who calls this?").
fn backtrace_requested_for(nt_name: &str) -> bool {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES
        .get_or_init(|| {
            env::var("GLASSBONE_BT_SYSCALL")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default()
        })
        .iter()
        .any(|n| n == nt_name)
}

/// Build `PEB->ActivationContextData` from the image manifest, as Windows process creation
/// does, so ntdll resolves the application's private-assembly DLLs.
fn install_process_activation_context(peb: *mut u8, base: *mut u8, meta: &PeMeta) {
    const PEB_ACTIVATION_CONTEXT_DATA: usize = 0x2F8;
    let trace = TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        || std::env::var_os("GLASSBONE_TRACE_ACTCTX").is_some();
    let Some(exe) = MAIN_EXE_PATH.lock().ok().map(|s| s.clone()) else {
        return;
    };
    let image = unsafe { core::slice::from_raw_parts(base, meta.size_of_image as usize) };
    let Some(raw) = actctx::process_manifest(
        image,
        meta.opt_offset + meta.data_dir_offset,
        std::path::Path::new(&exe),
    ) else {
        if trace {
            eprintln!("[gbexec-actctx] '{exe}': no process manifest");
        }
        return;
    };
    let Some(manifest) = actctx::parse_manifest(&raw) else {
        if trace {
            eprintln!(
                "[gbexec-actctx] '{exe}': manifest ({} bytes) has no <assembly>",
                raw.len()
            );
        }
        return;
    };
    let win_exe = nt_syscalls::host_path_to_windows_dos(&exe);
    let Some(sep) = win_exe.rfind('\\') else {
        return;
    };
    let win_dir = LOADER.lock().ok().and_then(|s| {
        s.sysroot
            .as_ref()
            .and_then(|p| p.parent().map(PathBuf::from))
    });
    let (blob, sxs_dlls, unresolved) = actctx::build_with_winsxs(
        &manifest,
        &win_exe[..=sep],
        &win_exe,
        win_dir.as_deref(),
        meta.is_pe32,
    );
    let mem = unsafe {
        mmap(
            ptr::null_mut(),
            blob.len(),
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if mem == MAP_FAILED {
        return;
    }
    unsafe {
        ptr::copy_nonoverlapping(blob.as_ptr(), mem as *mut u8, blob.len());
        mprotect(mem, blob.len(), PROT_READ);
        ptr::copy_nonoverlapping(
            (mem as u64).to_le_bytes().as_ptr(),
            peb.add(PEB_ACTIVATION_CONTEXT_DATA),
            8,
        );
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        || std::env::var_os("GLASSBONE_TRACE_ACTCTX").is_some()
    {
        eprintln!(
            "[gbexec-actctx] process default context: {} bytes, {} private files, {} WinSxS DLLs resolved, {} dependent assemblies unresolved ({:?})",
            blob.len(),
            manifest.files.len(),
            sxs_dlls,
            unresolved.len(),
            unresolved,
        );
    }
}

fn find_in_dir_ci(dir: &std::path::Path, dll_name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        if let Some(fname) = entry.file_name().to_str()
            && fname.eq_ignore_ascii_case(dll_name)
        {
            return Some(entry.path());
        }
    }
    None
}

fn find_dll_path(dll_name: &str) -> Option<PathBuf> {
    let mut s = dll_name.trim();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest;
    }
    if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s = &s[2..];
    }
    let linux_candidate = s.replace('\\', "/");
    let direct = PathBuf::from(&linux_candidate);
    if direct.is_file() {
        return Some(direct);
    }
    if let Some(parent) = direct.parent()
        && let Some(fname) = direct.file_name().and_then(|n| n.to_str())
    {
        if let Some(found) = find_in_dir_ci(parent, fname) {
            return Some(found);
        }
        if !fname.to_ascii_lowercase().ends_with(".dll") {
            let with_ext = format!("{fname}.dll");
            if let Some(found) = find_in_dir_ci(parent, &with_ext) {
                return Some(found);
            }
        }
    }
    let raw_base = direct
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(dll_name);
    let base_name = if raw_base.to_ascii_lowercase().ends_with(".dll") {
        raw_base.to_string()
    } else {
        format!("{raw_base}.dll")
    };
    if let Ok(exe_p) = MAIN_EXE_PATH.lock()
        && let Some(parent) = std::path::Path::new(exe_p.as_str()).parent()
    {
        for dir in [
            parent.to_path_buf(),
            parent.join("bin"),
            parent.join("win64"),
        ] {
            if let Some(found) = find_in_dir_ci(&dir, &base_name) {
                return Some(found);
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for dir in [cwd.clone(), cwd.join("bin"), cwd.join("win64")] {
            if let Some(found) = find_in_dir_ci(&dir, &base_name) {
                return Some(found);
            }
        }
    }
    let root = LOADER.lock().ok()?.sysroot.clone()?;
    find_in_dir_ci(&root, &base_name)
}

fn find_in_sysroot(dll_name: &str) -> Option<PathBuf> {
    let root = LOADER.lock().ok()?.sysroot.clone()?;
    find_in_dir_ci(&root, dll_name)
}

fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&units)
}

fn apiset_lookup_key(dll: &str) -> Option<String> {
    let base = dll.rsplit(['/', '\\']).next().unwrap_or(dll);
    let lower = base.to_ascii_lowercase();
    if !lower.starts_with("api-ms-") && !lower.starts_with("ext-ms-") {
        return None;
    }
    let no_ext = lower.strip_suffix(".dll").unwrap_or(&lower);
    let key = match no_ext.rfind('-') {
        Some(pos) => &no_ext[..pos],
        None => no_ext,
    };
    Some(key.to_string())
}

fn resolve_apiset(dll: &str) -> Option<String> {
    let key = apiset_lookup_key(dll)?;
    let guard = API_SET_MAP.lock().ok()?;
    let map = guard.as_ref()?;
    map.get(&key).cloned()
}

fn is_hardware_bridge_dll(lower: &str) -> bool {
    if matches!(
        lower,
        "user32.dll" | "gdi32.dll" | "gdi32full.dll" | "msimg32.dll" | "win32u.dll"
    ) && runtime::kernel_win32k_active()
    {
        return false;
    }
    matches!(
        lower,
        "user32.dll"
            | "gdi32.dll"
            | "msimg32.dll"
            | "win32u.dll"
            | "dxgi.dll"
            | "d3d11.dll"
            | "d3d12.dll"
            | "vulkan-1.dll"
            | "ws2_32.dll"
            | "mswsock.dll"
            | "wsock32.dll"
            | "winmm.dll"
    )
}

fn load_apiset_and_nls(peb: *mut u8) {
    let Some(sysroot) = LOADER.lock().ok().and_then(|s| s.sysroot.clone()) else {
        return;
    };
    if let Some(parent) = sysroot.parent()
        && sysroot
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("system32"))
    {
        nt_syscalls::set_windows_root(parent.to_path_buf());
    } else {
        nt_syscalls::set_windows_root(sysroot.clone());
    }

    let has_ntdll = find_in_dir_ci(&sysroot, "ntdll.dll").is_some();
    let has_kbase = find_in_dir_ci(&sysroot, "kernelbase.dll").is_some();
    let apiset_path = find_in_dir_ci(&sysroot, "apisetschema.dll");

    if let Some(p) = apiset_path
        && let Ok(raw) = fs::read(&p)
        && let Ok(meta) = validate(&raw)
    {
        let aligned = ((meta.size_of_image as usize) + 4095) & !4095;
        let mem = alloc_low32_pages(aligned, 0, PROT_READ | PROT_WRITE)
            .map(|p| p as *mut c_void)
            .unwrap_or(MAP_FAILED);
        if mem != MAP_FAILED {
            let slice = unsafe {
                core::slice::from_raw_parts_mut(mem as *mut u8, meta.size_of_image as usize)
            };
            if map_sections(&raw, &meta, slice).is_ok()
                && let Ok(Some(sec)) = find_section_by_name(slice, &meta, b".apiset")
            {
                let sec_start = sec.virtual_address as usize;
                let sec_len = (if sec.virtual_size != 0 {
                    sec.virtual_size
                } else {
                    sec.raw_size
                }) as usize;
                if let Some(sec_bytes) = slice.get(sec_start..sec_start.saturating_add(sec_len)) {
                    let mut map = std::collections::HashMap::new();
                    let _ = for_each_apiset_v6(sec_bytes, |name_b, hashed_len, host_b| {
                        let key = decode_utf16le_lossy(&name_b[..hashed_len]).to_ascii_lowercase();
                        let host = decode_utf16le_lossy(host_b).to_ascii_lowercase();
                        if !key.is_empty() && !host.is_empty() {
                            map.insert(key, host);
                        }
                    });
                    let count = map.len();
                    if let Ok(mut g) = API_SET_MAP.lock() {
                        *g = Some(map);
                    }
                    let apiset_ptr = unsafe { (mem as *mut u8).add(sec_start) as u64 };
                    unsafe {
                        ptr::copy_nonoverlapping(
                            apiset_ptr.to_le_bytes().as_ptr(),
                            peb.add(0x68),
                            8,
                        );
                    }
                    if has_ntdll && has_kbase && count > 0 {
                        FULL_WINDOWS_MODE.store(1, Ordering::Release);
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec] Full Windows OS mode active: parsed {count} API-set mappings from apisetschema.dll"
                        );
                    }
                }
            }
        }
    }

    // Map real Windows NLS tables (c_1252.nls, l_intl.nls) into PEB for real ntdll/kernelbase
    let map_ro_file = |fname: &str| -> u64 {
        let Some(p) = find_in_dir_ci(&sysroot, fname) else {
            return 0;
        };
        let Ok(data) = fs::read(&p) else {
            return 0;
        };
        if data.is_empty() {
            return 0;
        }
        let aligned = (data.len() + 4095) & !4095;
        let mem = alloc_low32_pages(aligned, 0, PROT_READ | PROT_WRITE)
            .map(|p| p as *mut c_void)
            .unwrap_or(MAP_FAILED);
        if mem == MAP_FAILED {
            return 0;
        }
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
            mprotect(mem, aligned, PROT_READ);
        }
        mem as u64
    };
    let cp_ansi = map_ro_file("c_1252.nls");
    let cp_oem = map_ro_file("c_437.nls");
    let intl = map_ro_file("l_intl.nls");
    unsafe {
        if cp_ansi != 0 {
            ptr::copy_nonoverlapping(cp_ansi.to_le_bytes().as_ptr(), peb.add(0xA0), 8);
        }
        if cp_oem != 0 {
            ptr::copy_nonoverlapping(cp_oem.to_le_bytes().as_ptr(), peb.add(0xA8), 8);
        } else if cp_ansi != 0 {
            ptr::copy_nonoverlapping(cp_ansi.to_le_bytes().as_ptr(), peb.add(0xA8), 8);
        }
        if intl != 0 {
            ptr::copy_nonoverlapping(intl.to_le_bytes().as_ptr(), peb.add(0xB0), 8);
        }
    }
}

fn link_module_into_peb_ldr(mod_name: &str, base: *mut u8, meta: &PeMeta) {
    let ldr = MAIN_LDR_ADDR.load(Ordering::Acquire) as *mut u8;
    if ldr.is_null() {
        return;
    }
    let entry = unsafe {
        mmap(
            ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if entry == MAP_FAILED {
        return;
    }
    let e = entry as *mut u8;
    let base_name = mod_name.rsplit(['/', '\\']).next().unwrap_or(mod_name);
    let full_name = format!("C:\\Windows\\System32\\{base_name}");
    let full_u16: Vec<u16> = full_name
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let base_u16: Vec<u16> = base_name
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    unsafe {
        let wu64 = |p: *mut u8, off: usize, v: u64| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
        };
        let wu32 = |p: *mut u8, off: usize, v: u32| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
        };
        let wu16 = |p: *mut u8, off: usize, v: u16| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
        };
        let full_buf = e.add(0x200) as *mut u16;
        for (i, &u) in full_u16.iter().enumerate().take(256) {
            *full_buf.add(i) = u;
        }
        let base_buf = e.add(0x500) as *mut u16;
        for (i, &u) in base_u16.iter().enumerate().take(256) {
            *base_buf.add(i) = u;
        }
        wu64(e, 0x30, base as u64);
        wu64(
            e,
            0x38,
            if meta.entry_rva != 0 {
                base as u64 + meta.entry_rva as u64
            } else {
                0
            },
        );
        wu32(e, 0x40, meta.size_of_image);
        // FullDllName UNICODE_STRING at +0x48
        wu16(e, 0x48, ((full_u16.len() - 1) * 2) as u16);
        wu16(e, 0x4A, (full_u16.len() * 2) as u16);
        wu64(e, 0x50, full_buf as u64);
        // BaseDllName UNICODE_STRING at +0x58
        wu16(e, 0x58, ((base_u16.len() - 1) * 2) as u16);
        wu16(e, 0x5A, (base_u16.len() * 2) as u16);
        wu64(e, 0x60, base_buf as u64);
        wu32(e, 0x68, 0x0004_0004); // Flags
        wu16(e, 0x6C, 0xFFFF); // ObsoleteLoadCount

        // Insert into the 3 doubly-linked LIST_ENTRY lists in PEB_LDR_DATA
        for (head_off, link_off) in [(0x10usize, 0x00usize), (0x20, 0x10), (0x30, 0x20)] {
            let head = ldr.add(head_off) as *mut u64;
            let node = e.add(link_off) as *mut u64;
            let blink = *head.add(1) as *mut u64;
            *node = head as u64; // Flink = head
            *node.add(1) = blink as u64; // Blink = old tail
            *blink = node as u64; // old tail Flink = node
            *head.add(1) = node as u64; // head Blink = node
        }
    }
}

fn find_export_in_loaded(dll_name: &str, sym: ImportSymbol<'_>, depth: usize) -> Option<u64> {
    if depth > 12 {
        return None;
    }
    let fwd_target: Option<(String, String)> = {
        let state = LOADER.lock().ok()?;
        let m = state
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(dll_name))?;
        let img = unsafe { core::slice::from_raw_parts(m.base, m.meta.size_of_image as usize) };
        let res = match sym {
            ImportSymbol::Name(s) => find_export(img, &m.meta, s).ok()??,
            ImportSymbol::Ordinal(ord) => find_export_by_ordinal(img, &m.meta, ord).ok()??,
        };
        match res {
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
    if let Some(ord_str) = target_sym.strip_prefix('#')
        && let Ok(ord) = ord_str.parse::<u16>()
    {
        resolve_symbol(&target_dll, ImportSymbol::Ordinal(ord), depth + 1)
    } else {
        resolve_symbol(&target_dll, ImportSymbol::Name(&target_sym), depth + 1)
    }
}

fn resolve_symbol(dll: &str, sym: ImportSymbol<'_>, depth: usize) -> Option<u64> {
    let full_win = FULL_WINDOWS_MODE.load(Ordering::Acquire) != 0;

    // Resolve Windows API-set virtual DLLs (api-ms-win-* / ext-ms-win-*) via real apisetschema.dll
    let resolved_dll_owned: Option<String> = if full_win { resolve_apiset(dll) } else { None };
    let eff_dll = resolved_dll_owned.as_deref().unwrap_or(dll);
    let lower = eff_dll.to_ascii_lowercase();

    // 1. In Full Windows OS mode, load EVERY non-hardware real Windows DLL from --sysroot
    //    (ntdll, kernelbase, kernel32, ucrtbase, msvcrt, advapi32, crypt32, dwrite, ole32, ...)
    if full_win && !is_hardware_bridge_dll(&lower) {
        if let Some(addr) = find_export_in_loaded(eff_dll, sym, depth) {
            return Some(addr);
        }
        let already_loaded = LOADER.lock().ok().is_some_and(|st| {
            st.modules
                .iter()
                .any(|m| m.name.eq_ignore_ascii_case(eff_dll))
        });
        if !already_loaded
            && let Some(dll_path) = find_dll_path(eff_dll)
            && let Some(pstr) = dll_path.to_str()
            && load_pe_module_deferred(pstr, eff_dll).is_ok()
            && let Some(addr) = find_export_in_loaded(eff_dll, sym, depth)
        {
            return Some(addr);
        }
    }

    // 2. Winsock / MSWSOCK (including ordinal imports like WS2_32!#115)
    if let Some(addr) = ws2::resolve_ws2_shim(eff_dll, sym) {
        return Some(addr);
    }
    // Ordinal imports on SHELL32 / OLEAUT32 / WINSPOOL
    if let ImportSymbol::Ordinal(ord) = sym
        && let Some(addr) = advapi32::resolve_ordinal_shim(eff_dll, ord)
    {
        return Some(addr);
    }

    let sym_name = match sym {
        ImportSymbol::Name(s) => s,
        ImportSymbol::Ordinal(_) => return None,
    };

    // 3. Always prefer real Windows ISO `ntdll.dll` from --sysroot when available
    if lower == "ntdll.dll" || lower.starts_with("api-ms-win-core-rtlsupport-") {
        if let Some(addr) = find_export_in_loaded("ntdll.dll", sym, depth) {
            return Some(addr);
        }
        if let Some(dll_path) = find_in_sysroot("ntdll.dll")
            && let Some(pstr) = dll_path.to_str()
            && load_pe_module(pstr, "ntdll.dll").is_ok()
            && let Some(addr) = find_export_in_loaded("ntdll.dll", sym, depth)
        {
            return Some(addr);
        }
    }

    // 4. Clean-room built-in shims (hardware bridges + zero-sysroot fallback)
    if eff_dll.eq_ignore_ascii_case("ntdll.dll") {
        match sym_name {
            "RtlCaptureStackBackTrace" => {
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
            "RtlNtStatusToDosError" => {
                extern "win64" fn ntdll_status_to_dos(st: i32) -> u32 {
                    if st == 0 { 0 } else { 1 }
                }
                return Some(ntdll_status_to_dos as *const () as usize as u64);
            }
            "RtlGetUnloadEventTraceEx" => {
                extern "win64" fn ntdll_unload_trace(
                    _a: *mut *mut u32,
                    _b: *mut *mut u32,
                    _c: *mut *mut c_void,
                ) {
                }
                return Some(ntdll_unload_trace as *const () as usize as u64);
            }
            "RtlInitUnicodeString" => {
                unsafe extern "win64" fn rtl_init_ustr(dest: *mut u8, src: *const u16) {
                    if dest.is_null() {
                        return;
                    }
                    let mut len: usize = 0;
                    if !src.is_null() {
                        while len < 32766 && unsafe { *src.add(len) } != 0 {
                            len += 1;
                        }
                    }
                    let bytes = (len * 2) as u16;
                    let max_bytes = if src.is_null() {
                        0
                    } else {
                        bytes.saturating_add(2)
                    };
                    unsafe {
                        ptr::copy_nonoverlapping(bytes.to_le_bytes().as_ptr(), dest, 2);
                        ptr::copy_nonoverlapping(max_bytes.to_le_bytes().as_ptr(), dest.add(2), 2);
                        ptr::copy_nonoverlapping(
                            (src as u64).to_le_bytes().as_ptr(),
                            dest.add(8),
                            8,
                        );
                    }
                }
                return Some(rtl_init_ustr as *const () as usize as u64);
            }
            "RtlFreeUnicodeString" => {
                extern "win64" fn rtl_free_ustr(_u: *mut u8) {}
                return Some(rtl_free_ustr as *const () as usize as u64);
            }
            "RtlGetLastNtStatus" => {
                extern "win64" fn rtl_last_nt_status() -> i32 {
                    0
                }
                return Some(rtl_last_nt_status as *const () as usize as u64);
            }
            "NtCreateKey"
            | "NtDeleteKey"
            | "NtOpenKeyEx"
            | "NtQueryInformationThread"
            | "NtQueryObject"
            | "NtQueryValueKey"
            | "NtSetValueKey"
            | "RtlFormatCurrentUserKeyPath" => {
                extern "win64" fn ntdll_not_found() -> i32 {
                    0xC000_0034u32 as i32 // STATUS_OBJECT_NAME_NOT_FOUND
                }
                return Some(ntdll_not_found as *const () as usize as u64);
            }
            _ => {}
        }
    }
    if let Some(addr) = win32::resolve_win32_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = user32::resolve_user32_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = gdi32::resolve_gdi32_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = dxgi::resolve_dxgi_d3d11_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = vulkan::resolve_vulkan_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = wasapi::resolve_wasapi_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = advapi32::resolve_advapi_shell_shim(eff_dll, sym_name) {
        return Some(addr);
    }
    if let Some(addr) = msvcrt::resolve_msvcrt_shim(eff_dll, sym_name) {
        return Some(addr);
    }

    // 5. Fallback to other real DLLs in --sysroot / exe dir
    let is_shimmed_core = !full_win
        && (matches!(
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
        ) || lower.starts_with("api-ms-win-core-"));
    if !is_shimmed_core {
        if let Some(addr) = find_export_in_loaded(eff_dll, sym, depth) {
            return Some(addr);
        }
        if let Some(dll_path) = find_dll_path(eff_dll)
            && let Some(pstr) = dll_path.to_str()
            && load_pe_dll_with_init(pstr, eff_dll).is_ok()
            && let Some(addr) = find_export_in_loaded(eff_dll, sym, depth)
        {
            return Some(addr);
        }
    }

    if ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        return stubs::alloc_stub(eff_dll, sym_name);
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

fn dyn_find_loaded_cb(name: &str) -> Option<u64> {
    let norm = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.dll")
    };
    let base_name = norm.rsplit(['/', '\\']).next().unwrap_or(&norm);
    if let Ok(st) = LOADER.lock()
        && let Some(m) = st
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(base_name))
    {
        return Some(m.base as u64);
    }
    let lower = base_name.to_ascii_lowercase();
    let canonical: Option<&'static str> = match lower.as_str() {
        "kernel32.dll" | "kernelbase.dll" => Some("kernel32.dll"),
        "user32.dll" => Some("user32.dll"),
        "gdi32.dll" => Some("gdi32.dll"),
        "advapi32.dll" => Some("advapi32.dll"),
        "shell32.dll" => Some("shell32.dll"),
        "ws2_32.dll" => Some("ws2_32.dll"),
        "msvcrt.dll" | "ucrtbase.dll" => Some("msvcrt.dll"),
        "ntdll.dll" => Some("ntdll.dll"),
        _ => None,
    };
    canonical.and_then(get_or_alloc_synthetic_hmodule)
}

fn dyn_load_cb(name: &str) -> Option<u64> {
    let norm = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.dll")
    };
    let resolved_owned = if FULL_WINDOWS_MODE.load(Ordering::Acquire) != 0 {
        resolve_apiset(&norm)
    } else {
        None
    };
    let eff = resolved_owned.as_deref().unwrap_or(&norm);
    let lower = eff.to_ascii_lowercase();
    if let Ok(st) = LOADER.lock()
        && let Some(m) = st.modules.iter().find(|m| m.name.eq_ignore_ascii_case(eff))
    {
        return Some(m.base as u64);
    }
    if FULL_WINDOWS_MODE.load(Ordering::Acquire) != 0
        && !is_hardware_bridge_dll(&lower)
        && let Some(p) = find_dll_path(eff)
        && let Some(pstr) = p.to_str()
        && let Ok((base, _)) = load_pe_dll_with_init(pstr, eff)
    {
        stubs::finalize_wx();
        return Some(base as u64);
    }
    // Load real Windows ISO ntdll.dll if present; for built-in shimmed Win32 DLLs
    // return a mapped minimal PE32+ header so GetProcAddress uses our shims cleanly.
    if lower == "ntdll.dll"
        && let Some(p) = find_in_sysroot(eff)
        && let Some(pstr) = p.to_str()
        && let Ok((base, _)) = load_pe_module(pstr, eff)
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
        "dwrite.dll" => Some("dwrite.dll"),
        "vulkan-1.dll" => Some("vulkan-1.dll"),
        "hid.dll" => Some("hid.dll"),
        "imagehlp.dll" => Some("imagehlp.dll"),
        "dbghelp.dll" => Some("dbghelp.dll"),
        "winspool.drv" => Some("winspool.drv"),
        "dhcpcsvc.dll" => Some("dhcpcsvc.dll"),
        "api-ms-win-shcore-scaling-l1-1-1.dll" | "shcore.dll" => Some("shcore.dll"),
        _ => None,
    };
    if let Some(c) = canonical {
        return get_or_alloc_synthetic_hmodule(c);
    }
    if let Some(p) = find_dll_path(&norm)
        && let Some(pstr) = p.to_str()
        && let Ok((base, _)) = load_pe_dll_with_init(pstr, &norm)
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
    let imp = if let Some(ord_str) = sym.strip_prefix('#')
        && let Ok(ord) = ord_str.parse::<u16>()
    {
        ImportSymbol::Ordinal(ord)
    } else {
        ImportSymbol::Name(sym)
    };
    let addr = find_export_in_loaded(&mod_name, imp, 0);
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
    link_module_into_peb_ldr(mod_name, base as *mut u8, &meta);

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
        let mut p = PROT_READ;
        if (s.characteristics & PE_SCN_MEM_EXECUTE) != 0 {
            p |= PROT_EXEC;
        }
        if (s.characteristics & PE_SCN_MEM_WRITE) != 0 {
            p |= PROT_WRITE;
        }
        for slot in &mut page_prot[first_pg..last_pg] {
            *slot |= p;
        }
    })
    .map_err(|e| format!("section protect '{path}': {e:?}"))?;
    for (pg, &prot) in page_prot.iter().enumerate() {
        unsafe { mprotect((base as usize + pg * 4096) as *mut c_void, 4096, prot) };
    }

    Ok((base as *mut u8, meta))
}

fn init_module_tls(image_base: *mut u8, meta: &PeMeta) -> Vec<u64> {
    let mut tls_callbacks = Vec::new();
    let img_slice = unsafe { core::slice::from_raw_parts(image_base, meta.size_of_image as usize) };
    let Ok(Some(tls)) = parse_tls_directory(img_slice, meta) else {
        return tls_callbacks;
    };
    let tls_idx = NEXT_TLS_INDEX.fetch_add(1, Ordering::AcqRel);
    if tls_idx >= 512 {
        return tls_callbacks;
    }
    let raw_len = tls
        .end_address_of_raw_data
        .saturating_sub(tls.start_address_of_raw_data) as usize;
    let total_len = raw_len
        .saturating_add(tls.size_of_zero_fill as usize)
        .max(64);
    let aligned = (total_len.max(4096) + 4095) & !4095;
    let tls_buf = unsafe {
        mmap(
            ptr::null_mut(),
            aligned,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if tls_buf == MAP_FAILED {
        return tls_callbacks;
    }
    let tls_buf = tls_buf as *mut u8;
    let img_start = image_base as u64;
    let img_end = img_start + meta.size_of_image as u64;
    let mut tmpl_copy = vec![0u8; raw_len];
    if raw_len > 0
        && tls.start_address_of_raw_data >= img_start
        && tls.end_address_of_raw_data <= img_end
    {
        unsafe {
            ptr::copy_nonoverlapping(tls.start_address_of_raw_data as *const u8, tls_buf, raw_len);
            ptr::copy_nonoverlapping(
                tls.start_address_of_raw_data as *const u8,
                tmpl_copy.as_mut_ptr(),
                raw_len,
            );
        }
    }
    if let Ok(mut g) = TLS_TEMPLATES.lock() {
        g.push((tls_idx, tmpl_copy, total_len));
    }
    let tls_arr = MAIN_TLS_ARRAY_ADDR.load(Ordering::Acquire) as *mut u8;
    unsafe {
        if !tls_arr.is_null() {
            ptr::copy_nonoverlapping(
                (tls_buf as u64).to_le_bytes().as_ptr(),
                tls_arr.add((tls_idx as usize) * 8),
                8,
            );
        }
        if tls.address_of_index >= img_start && tls.address_of_index + 4 <= img_end {
            *(tls.address_of_index as *mut u32) = tls_idx;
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
            "[gbexec] initialized PE TLS slot={tls_idx} (raw={raw_len}B, zero={}B, callbacks={})",
            tls.size_of_zero_fill,
            tls_callbacks.len()
        );
    }
    tls_callbacks
}

fn load_pe_module_deferred(path: &str, mod_name: &str) -> Result<(*mut u8, PeMeta), String> {
    let base_name = mod_name.rsplit(['/', '\\']).next().unwrap_or(mod_name);
    let (base, meta) = load_pe_module(path, base_name)?;
    stubs::finalize_wx();
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || FULL_WINDOWS_MODE.load(Ordering::Relaxed) != 0
    {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] mapped Windows PE '{base_name}' (base=0x{:x}, entry=+0x{:x})",
            base as usize,
            meta.entry_rva
        );
    }
    if !base_name.eq_ignore_ascii_case("ntdll.dll")
        && let Ok(mut q) = PENDING_DLL_INITS.lock()
    {
        q.push((base_name.to_string(), base as u64, meta));
    }
    Ok((base, meta))
}

fn run_pending_dll_inits() {
    let items: Vec<(String, u64, PeMeta)> = PENDING_DLL_INITS
        .lock()
        .map(|mut q| core::mem::take(&mut *q))
        .unwrap_or_default();
    for (name, base, meta) in items {
        let tls_cbs = init_module_tls(base as *mut u8, &meta);
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec] DllMain('{name}', DLL_PROCESS_ATTACH) base=0x{base:x}"
            );
        }
        let prev = sud_swap(SUD_BLOCK);
        for cb in tls_cbs {
            let f: extern "win64" fn(u64, u32, u64) = unsafe { core::mem::transmute(cb) };
            f(base, 1, 0);
        }
        if meta.entry_rva != 0 {
            let ep = unsafe { (base as *mut u8).add(meta.entry_rva as usize) };
            let dll_main: extern "win64" fn(u64, u32, u64) -> i32 =
                unsafe { core::mem::transmute(ep) };
            let _ = dll_main(base, 1, 0);
        }
        sud_set(prev);
    }
}

fn load_pe_dll_with_init(path: &str, mod_name: &str) -> Result<(*mut u8, PeMeta), String> {
    let base_name = mod_name.rsplit(['/', '\\']).next().unwrap_or(mod_name);
    let (base, meta) = load_pe_module(path, base_name)?;
    stubs::finalize_wx();
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || ALLOW_STUBS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec] loaded PE DLL '{base_name}' (base=0x{:x}, entry=+0x{:x})",
            base as usize,
            meta.entry_rva
        );
    }
    let tls_cbs = init_module_tls(base, &meta);
    let prev = sud_swap(SUD_BLOCK);
    for cb in tls_cbs {
        let f: extern "win64" fn(u64, u32, u64) = unsafe { core::mem::transmute(cb) };
        f(base as u64, 1, 0);
    }
    if meta.entry_rva != 0 {
        let ep = unsafe { base.add(meta.entry_rva as usize) };
        let dll_main: extern "win64" fn(u64, u32, u64) -> i32 = unsafe { core::mem::transmute(ep) };
        let _ = dll_main(base as u64, 1, 0);
    }
    sud_set(prev);
    Ok((base, meta))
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
        let write_u64 = |off: usize, v: u64| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), base.add(off), 8);
        };
        write_u32(0x0004, 0x0100_0000); // TickCountMultiplier (1.0 ms per tick)
        // SystemTime (KSYSTEM_TIME at +0x0014: LowPart, High1Time, High2Time)
        let now_ft = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_nanos() / 100) as u64 + 116_444_736_000_000_000)
            .unwrap_or(133_800_000_000_000_000);
        write_u32(0x0014, now_ft as u32);
        write_u32(0x0018, (now_ft >> 32) as u32);
        write_u32(0x001C, (now_ft >> 32) as u32);
        // NtSystemRoot (UTF-16LE at +0x0030): "C:\Windows"
        let root_u16: Vec<u16> = "C:\\Windows\0".encode_utf16().collect();
        for (i, &u) in root_u16.iter().enumerate() {
            ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), base.add(0x0030 + i * 2), 2);
        }
        write_u32(0x0260, 26300); // NtBuildNumber
        write_u32(0x0264, 1); // NtProductType = NtProductWinNt
        *base.add(0x0268) = 1; // ProductTypeIsValid = TRUE
        write_u32(0x026C, 10); // NtMajorVersion
        write_u32(0x0270, 0); // NtMinorVersion
        // ProcessorFeatures[64] at +0x0274 (SSE, SSE2, SSE3, CompareExchange128, XSAVE, AVX)
        for idx in [6usize, 10, 13, 14, 17, 23] {
            *base.add(0x0274 + idx) = 1;
        }
        write_u32(0x02D0, 0x0000_0110); // SuiteMask = VER_SUITE_SINGLEUSERTS | VER_SUITE_TERMINAL
        // CyclesPerYield (u16 at +0x02D6): ntdll!RtlBackoff divides by this on lock contention!
        ptr::copy_nonoverlapping(10u16.to_le_bytes().as_ptr(), base.add(0x02D6), 2);
        write_u32(0x02D8, 1); // ActiveConsoleId (matches kernel GB_PS_INTERACTIVE_SESSION)
        write_u32(0x02E8, runtime::host_total_pages()); // NumberOfPhysicalPages for GlobalMemoryStatusEx
        // SharedDataFlags at +0x02F0: bit 8 = DbgMultiSessionSku (read by ntdll!RtlIsMultiSessionSku)
        write_u32(0x02F0, 0x0000_0100);
        write_u64(0x0300, 10_000_000); // QpcFrequency = 10 MHz
        write_u32(0x0308, 0);
        write_u32(0x03C0, runtime::host_cpu_count()); // ActiveProcessorCount
    }
    // Keep KUSER_SHARED_DATA clocks synchronized with the kernel's CLOCK_BOOTTIME
    // (driver_host.c:gb_kuser_update_times) so InterruptTime / TickCount / NtSetTimer2
    // agree across user space and glassbone.ko.
    let sync_kuser_times = || {
        let base = KUSER_SHARED_DATA_ADDR as *const u8;
        let write_ksystem_time = |off: usize, val: u64| unsafe {
            let lo = &*(base.add(off) as *const AtomicU32);
            let hi1 = &*(base.add(off + 4) as *const AtomicU32);
            let hi2 = &*(base.add(off + 8) as *const AtomicU32);
            let hi = (val / 0x1_0000_0000u64) as u32;
            hi2.store(hi, Ordering::Release);
            lo.store(val as u32, Ordering::Release);
            hi1.store(hi, Ordering::Release);
        };
        let boot_ns = unsafe { boottime_ns() };
        let ticks_100ns = boot_ns / 100;
        let boot_ms = boot_ns / 1_000_000;
        let now_ft = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_nanos() / 100) as u64 + 116_444_736_000_000_000)
            .unwrap_or(133_800_000_000_000_000);
        write_ksystem_time(0x0008, ticks_100ns); // InterruptTime
        write_ksystem_time(0x0014, now_ft); // SystemTime
        write_ksystem_time(0x0320, boot_ms); // TickCount (1.0 ms/tick)
        unsafe {
            (*(base as *const AtomicU32)).store(boot_ms as u32, Ordering::Release);
            // KUSER_SHARED_DATA+0x03B0 is InterruptTimeBias (subtracted by
            // RtlQueryUnbiasedInterruptTime = InterruptTime - InterruptTimeBias).
            // Must remain 0 so UnbiasedInterruptTime advances with InterruptTime.
            (*(base.add(0x03B0) as *const core::sync::atomic::AtomicU64))
                .store(0, Ordering::Release);
        }
    };
    sync_kuser_times();
    let _ = std::thread::Builder::new()
        .name("gb-kuser-clock".into())
        .spawn(move || {
            loop {
                sync_kuser_times();
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
    Ok(())
}

fn setup_early_teb_peb() -> Result<*mut u8, String> {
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

    let teb = alloc_low32_pages(0x3000, 0, PROT_READ | PROT_WRITE)
        .ok_or_else(|| "mmap low32 TEB64+TEB32 failed".to_string())?;
    let peb = alloc_pages(4096)?;
    let ldr = alloc_pages(4096)?;
    let params = alloc_pages(65536)?;
    let env_blk = alloc_pages(65536)?;
    let heaps_arr = alloc_pages(4096)?;
    let tls_array = alloc_pages(4096)?;
    MAIN_TLS_ARRAY_ADDR.store(tls_array as u64, Ordering::Release);
    MAIN_LDR_ADDR.store(ldr as u64, Ordering::Release);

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

        // Initialize PEB_LDR_DATA with empty circular doubly-linked lists
        write_u32(ldr, 0x00, 0x58); // Length
        *ldr.add(0x04) = 1; // Initialized = TRUE
        for head_off in [0x10usize, 0x20, 0x30] {
            let head = ldr.add(head_off) as u64;
            write_u64(ldr, head_off, head);
            write_u64(ldr, head_off + 8, head);
        }

        // Populate RTL_USER_PROCESS_PARAMETERS strings & environment
        write_u32(params, 0x00, 65536); // MaximumLength
        write_u32(params, 0x04, 65536); // Length
        write_u32(params, 0x08, 1); // RTL_USER_PROC_PARAMS_NORMALIZED
        write_u64(params, 0x20, GB_STD_INPUT_HANDLE);
        write_u64(params, 0x28, GB_STD_OUTPUT_HANDLE);
        write_u64(params, 0x30, GB_STD_ERROR_HANDLE);

        let write_ustr = |dst_off: usize, str_off: usize, txt: &str| {
            let units: Vec<u16> = txt.encode_utf16().chain(core::iter::once(0)).collect();
            let sbuf = params.add(str_off) as *mut u16;
            for (i, &u) in units.iter().enumerate() {
                *sbuf.add(i) = u;
            }
            write_u16(params, dst_off, ((units.len() - 1) * 2) as u16);
            write_u16(params, dst_off + 2, (units.len() * 2) as u16);
            write_u64(params, dst_off + 8, sbuf as u64);
        };
        let exe_win = MAIN_EXE_PATH
            .lock()
            .map(|s| nt_syscalls::host_path_to_windows_dos(&s))
            .unwrap_or_else(|_| "Z:\\app.exe".into());
        let cmdline = if let Ok(raw_cmd) = env::var("GLASSBONE_WIN_CMDLINE")
            && !raw_cmd.is_empty()
        {
            raw_cmd
        } else {
            PROCESS_ARGS
                .lock()
                .map(|v| {
                    v.iter()
                        .enumerate()
                        .map(|(idx, a)| {
                            if idx == 0 && a.starts_with('/') {
                                let w = nt_syscalls::host_path_to_windows_dos(a);
                                format!("\"{w}\"")
                            } else if a.contains(' ') && !a.contains('"') {
                                format!("\"{a}\"")
                            } else {
                                a.clone()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_else(|_| exe_win.clone())
        };
        let cwd_win = env::current_dir()
            .ok()
            .and_then(|p| {
                p.to_str().map(|s| {
                    let mut w = nt_syscalls::host_path_to_windows_dos(s);
                    if !w.ends_with('\\') {
                        w.push('\\');
                    }
                    w
                })
            })
            .unwrap_or_else(|| "C:\\Windows\\System32\\".into());
        write_ustr(0x38, 0x1000, &cwd_win); // CurrentDirectory.DosPath
        write_ustr(0x50, 0x1400, "C:\\Windows\\System32;C:\\Windows"); // DllPath
        write_ustr(0x60, 0x1800, &exe_win); // ImagePathName
        write_ustr(0x70, 0x1C00, &cmdline); // CommandLine
        write_u32(params, 0xA4, 1); // WindowFlags = STARTF_USESHOWWINDOW
        write_u32(params, 0xA8, 1); // ShowWindowFlags = SW_SHOWNORMAL
        write_ustr(0xB0, 0xE000, &exe_win); // WindowTitle
        let desktop_info = env::var("GLASSBONE_WIN_DESKTOP")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let is_session0 = env::var("GLASSBONE_SESSION_ID")
                    .ok()
                    .map(|s| s.trim() == "0")
                    .unwrap_or(false);
                if is_session0 {
                    None
                } else {
                    Some("WinSta0\\Default".to_string())
                }
            });
        if let Some(ref desk) = desktop_info {
            write_ustr(0xC0, 0xF000, desk); // DesktopInfo
        }

        // UTF-16LE environment block (inherit parent Windows environment when spawned via NtCreateUserProcess)
        let mut epos = 0usize;
        let eptr = env_blk as *mut u16;
        let inherited_env = env::var("GLASSBONE_WIN_ENV_FILE")
            .ok()
            .filter(|p| !p.is_empty())
            .and_then(|p| {
                let data = std::fs::read(&p).ok();
                let _ = std::fs::remove_file(&p);
                data
            });
        if let Some(raw_env) = inherited_env
            && raw_env.len() >= 4
        {
            let max_bytes = raw_env.len().min(65532) & !1;
            ptr::copy_nonoverlapping(raw_env.as_ptr(), env_blk, max_bytes);
            epos = max_bytes / 2;
            // Ensure double-NUL termination
            if epos < 32767 {
                *eptr.add(epos) = 0;
                *eptr.add(epos + 1) = 0;
            }
        } else {
            let state_base = env::var("XDG_STATE_HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    env::var("HOME")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .map(|h| format!("{h}/.local/state"))
                })
                .unwrap_or_else(|| "/tmp".to_string());
            let prof_linux = format!("{state_base}/glassbone/profile");
            let _ = std::fs::create_dir_all(format!("{prof_linux}/AppData/Local/Temp"));
            let _ = std::fs::create_dir_all(format!("{prof_linux}/AppData/Roaming"));
            let prof_win = format!("Z:{}", prof_linux.replace('/', "\\"));
            let win_username = env::var("USERNAME")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let is_sys = env::var("GLASSBONE_TOKEN")
                        .ok()
                        .map(|s| s.eq_ignore_ascii_case("system"))
                        .unwrap_or(false);
                    if is_sys {
                        "SYSTEM".to_string()
                    } else {
                        "glassbone".to_string()
                    }
                });
            let mut env_entries = vec![
                String::from("SystemRoot=C:\\Windows"),
                String::from("windir=C:\\Windows"),
                String::from("SystemDrive=C:"),
                String::from("COMPUTERNAME=GLASSBONE"),
                format!("USERNAME={win_username}"),
                format!("USERPROFILE={prof_win}"),
                format!("LOCALAPPDATA={prof_win}\\AppData\\Local"),
                format!("APPDATA={prof_win}\\AppData\\Roaming"),
                String::from("TEMP=Z:\\tmp"),
                String::from("TMP=Z:\\tmp"),
                String::from("PATH=C:\\Windows\\System32;C:\\Windows"),
            ];
            // Inherit all host/parent environment variables generically (just like POSIX/NT process
            // inheritance), keeping the Windows-specific base keys above authoritative.
            let reserved = [
                "systemroot",
                "windir",
                "systemdrive",
                "computername",
                "username",
                "userprofile",
                "localappdata",
                "appdata",
                "temp",
                "tmp",
                "path",
            ];
            let mut total_u16: usize = env_entries
                .iter()
                .map(|s| s.encode_utf16().count() + 1)
                .sum();
            for (k, v) in env::vars() {
                let kl = k.to_ascii_lowercase();
                if k.is_empty() || k.contains('=') || reserved.iter().any(|&r| r == kl) {
                    continue;
                }
                let entry = format!("{k}={v}");
                let need = entry.encode_utf16().count() + 1;
                if total_u16 + need + 1 >= 32760 {
                    break;
                }
                total_u16 += need;
                env_entries.push(entry);
            }
            for kv in &env_entries {
                for u in kv.encode_utf16().chain(core::iter::once(0)) {
                    *eptr.add(epos) = u;
                    epos += 1;
                }
            }
            *eptr.add(epos) = 0;
        }
        write_u64(params, 0x80, env_blk as u64);
        write_u64(params, 0x3F0, ((epos + 1) * 2) as u64);

        write_u64(peb, 0x10, 0);
        write_u64(peb, 0x18, ldr as u64);
        write_u64(peb, 0x20, params as u64);
        write_u64(peb, 0x30, 0); // ProcessHeap (populated by RtlCreateHeap in full mode)
        let ncpu = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4);
        write_u32(peb, 0xB8, ncpu); // NumberOfProcessors
        write_u64(peb, 0xC0, (-25_920_000_000_000i64) as u64); // CriticalSectionTimeout (-30d in 100ns)
        write_u32(peb, 0xE8, 0); // NumberOfHeaps
        write_u32(peb, 0xEC, 16); // MaximumNumberOfHeaps
        write_u64(peb, 0xF0, heaps_arr as u64); // ProcessHeaps
        write_u32(peb, 0x118, 10);
        write_u32(peb, 0x11C, 0);
        write_u16(peb, 0x120, 26300);
        write_u32(peb, 0x124, 2); // OSPlatformId = VER_PLATFORM_WIN32_NT
        write_u32(peb, 0x2C0, process_session_id()); // SessionId

        let main_pid = runtime::current_win_pid();
        let main_tid = runtime::current_win_tid();
        write_u64(teb, 0x08, stack_base);
        write_u64(teb, 0x10, stack_limit);
        write_u64(teb, 0x30, teb as u64);
        write_u64(teb, 0x40, main_pid as u64);
        write_u64(teb, 0x48, main_tid as u64);
        write_u64(teb, 0x58, tls_array as u64);
        write_u64(teb, 0x60, peb as u64);
        MAIN_TEB_ADDR.store(teb as u64, Ordering::Release);
        MAIN_PEB_ADDR.store(peb as u64, Ordering::Release);
        nt_syscalls::set_peb_address(peb as u64);
        nt_syscalls::register_thread_teb(main_tid, teb as u64);

        if syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, teb as u64) != 0 {
            return Err(format!(
                "arch_prctl(ARCH_SET_GS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(peb)
}

fn spawn_win32_thread_cb(start_addr: u64, param: u64, suspended: bool) -> Option<(u64, u32)> {
    use std::sync::{Arc, Condvar};
    if start_addr == 0 {
        return None;
    }
    let tid_ready = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
    let tid_ready_c = Arc::clone(&tid_ready);
    let done = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
    let done_c = Arc::clone(&done);
    let gate = Arc::new((Mutex::new(suspended), Condvar::new()));
    let gate_c = Arc::clone(&gate);
    let peb_addr = MAIN_PEB_ADDR.load(Ordering::Acquire);
    let tls_tmpls = TLS_TEMPLATES
        .lock()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();

    let handle_id = win32::register_thread_waiter(Arc::clone(&done), Arc::clone(&gate));

    let full_win = FULL_WINDOWS_MODE.load(Ordering::Acquire) != 0;

    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            install_thread_altstack();
            // Unblock SIGSYS/crash signals in case this thread was spawned from inside
            // gb_sigsys_handler (clone() inherits the caller's blocked signal mask!).
            let empty_mask: u64 = 0;
            unsafe {
                syscall(
                    SYS_RT_SIGPROCMASK,
                    2i64, // SIG_SETMASK
                    &empty_mask as *const u64,
                    0usize,
                    8usize,
                );
            }
            // Keep per-thread SUD selector alive for the entire lifetime of this thread.
            let local_sel = Box::new(core::sync::atomic::AtomicU8::new(SUD_ALLOW));
            if full_win {
                let restorer_start = gb_sigreturn_restorer as *const () as usize as u64;
                let restorer_len = (gb_sigreturn_restorer_end as *const () as usize
                    - restorer_start as usize) as u64;
                let sel_ptr = (&*local_sel as *const core::sync::atomic::AtomicU8) as u64;
                set_thread_sud_ptr(&*local_sel as *const core::sync::atomic::AtomicU8);
                unsafe {
                    prctl(
                        PR_SET_SYSCALL_USER_DISPATCH,
                        PR_SYS_DISPATCH_ON,
                        restorer_start,
                        restorer_len,
                        sel_ptr,
                    );
                }
                mark_sud_active_on_current_thread(true);
            } else {
                // Standalone zero-sysroot worker threads run Win32 shims directly
                unsafe {
                    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
                }
                mark_sud_active_on_current_thread(false);
            }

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

            let wow64 = WOW64_MODE.load(Ordering::Acquire) != 0;
            let teb = if wow64 {
                alloc_low32_pages(0x4000, 0, PROT_READ | PROT_WRITE).unwrap_or(ptr::null_mut())
            } else {
                alloc_pg(8192)
            };
            let tls_arr = if full_win {
                ptr::null_mut()
            } else {
                alloc_pg(4096)
            };
            if !teb.is_null() && (full_win || !tls_arr.is_null()) {
                if !full_win {
                    for (tls_idx, raw, total) in &tls_tmpls {
                        let tbuf = alloc_pg(*total);
                        if !tbuf.is_null() {
                            unsafe {
                                if !raw.is_empty() {
                                    ptr::copy_nonoverlapping(raw.as_ptr(), tbuf, raw.len());
                                }
                                ptr::copy_nonoverlapping(
                                    (tbuf as u64).to_le_bytes().as_ptr(),
                                    tls_arr.add((*tls_idx as usize) * 8),
                                    8,
                                );
                            }
                        }
                    }
                }
                let sp_probe = 0u64;
                let cur_sp = (&sp_probe as *const u64) as u64;
                let stack_base = (cur_sp + 0x1_0000) & !0xFFF;
                let stack_limit = cur_sp.saturating_sub(0x18_0000) & !0xFFF;
                let tid = runtime::current_win_tid();
                win32::register_thread_tid(tid, Arc::clone(&done_c));
                nt_syscalls::register_thread_teb(tid, teb as u64);
                nt_syscalls::register_thread_done(tid, Arc::clone(&done_c), Arc::clone(&gate_c));
                unsafe {
                    let wu64 = |off: usize, v: u64| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), teb.add(off), 8);
                    };
                    wu64(0x08, stack_base);
                    wu64(0x10, stack_limit);
                    wu64(0x30, teb as u64);
                    wu64(0x40, runtime::current_win_pid() as u64);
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
                {
                    let (lock, cvar) = &*gate_c;
                    if let Ok(mut s) = lock.lock() {
                        while *s {
                            s = match cvar.wait(s) {
                                Ok(v) => v,
                                Err(_) => break,
                            };
                        }
                    }
                }
                if full_win {
                    let ldr_init = LDR_INIT_THUNK_ADDR.load(Ordering::Acquire);
                    let nt_base = NTDLL_BASE_ADDR.load(Ordering::Acquire);
                    let rtl_start = RTL_USER_THREAD_START_ADDR.load(Ordering::Acquire);
                    if ldr_init != 0 && nt_base != 0 && rtl_start != 0 {
                        let ctx_mem = alloc_pg(4096);
                        let stk_mem = alloc_pg(2 * 1024 * 1024) as u64;
                        if !ctx_mem.is_null() && stk_mem != 0 {
                            let stk_base = stk_mem + 2 * 1024 * 1024;
                            let stk_top = (stk_base - 0x88) & !0xF;
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    stk_base.to_le_bytes().as_ptr(),
                                    teb.add(0x08),
                                    8,
                                );
                                ptr::copy_nonoverlapping(
                                    stk_mem.to_le_bytes().as_ptr(),
                                    teb.add(0x10),
                                    8,
                                );
                                let w32 = |off: usize, v: u32| {
                                    ptr::copy_nonoverlapping(
                                        v.to_le_bytes().as_ptr(),
                                        ctx_mem.add(off),
                                        4,
                                    );
                                };
                                let w64 = |off: usize, v: u64| {
                                    ptr::copy_nonoverlapping(
                                        v.to_le_bytes().as_ptr(),
                                        ctx_mem.add(off),
                                        8,
                                    );
                                };
                                w32(0x30, 0x0010_0003);
                                w64(0x80, start_addr); // Rcx = StartRoutine
                                w64(0x88, param); // Rdx = Argument
                                w64(0x98, stk_top - 8); // Rsp
                                w64(0xF8, rtl_start); // Rip = RtlUserThreadStart
                                // Apply any NtSetContextThread overrides written while suspended
                                if let Some(saved) = nt_syscalls::take_pending_thread_ctx64(tid)
                                    && saved.len() >= 0x4D0
                                {
                                    let r64s = |off: usize| -> u64 {
                                        u64::from_le_bytes([
                                            saved[off],
                                            saved[off + 1],
                                            saved[off + 2],
                                            saved[off + 3],
                                            saved[off + 4],
                                            saved[off + 5],
                                            saved[off + 6],
                                            saved[off + 7],
                                        ])
                                    };
                                    let s_rcx = r64s(0x80);
                                    let s_rdx = r64s(0x88);
                                    let s_rip = r64s(0xF8);
                                    let s_rsp = r64s(0x98);
                                    if s_rcx != 0 {
                                        w64(0x80, s_rcx);
                                    }
                                    if s_rdx != 0 {
                                        w64(0x88, s_rdx);
                                    }
                                    if s_rip != 0 {
                                        w64(0xF8, s_rip);
                                    }
                                    if s_rsp != 0 {
                                        w64(0x98, s_rsp);
                                    }
                                }
                            }
                            let mut worker_wow_fs_sel: u16 = 0;
                            if wow64 {
                                let teb32 = unsafe { teb.add(0x2000) };
                                let peb32 = nt_syscalls::get_peb32_address() as u32;
                                let pid = runtime::current_win_pid();
                                if let (Some(stk32_mem), Some(cpu_area)) = (
                                    alloc_low32_pages(0x10_0000, 0, PROT_READ | PROT_WRITE),
                                    alloc_low32_pages(0x1000, 0, PROT_READ | PROT_WRITE),
                                ) {
                                    let bridge_stk = alloc_pg(1024 * 1024) as u64;
                                    let stk32_base = (stk32_mem as u32).wrapping_add(0x10_0000);
                                    let stk32_limit = stk32_mem as u32;
                                    let sel = alloc_teb32_ldt(teb32 as u32).unwrap_or(0);
                                    worker_wow_fs_sel = sel;
                                    let rtl32_start = NTDLL32_RTL_USER_THREAD_START_ADDR
                                        .load(Ordering::Acquire)
                                        as u32;
                                    let linux_fs = rdfsbase_raw();
                                    unsafe {
                                        let w32p = |p: *mut u8, off: usize, v: u32| {
                                            ptr::copy_nonoverlapping(
                                                v.to_le_bytes().as_ptr(),
                                                p.add(off),
                                                4,
                                            );
                                        };
                                        let w64p = |p: *mut u8, off: usize, v: u64| {
                                            ptr::copy_nonoverlapping(
                                                v.to_le_bytes().as_ptr(),
                                                p.add(off),
                                                8,
                                            );
                                        };
                                        // WOW64_CPURESERVED header
                                        ptr::copy_nonoverlapping(
                                            0x014Cu16.to_le_bytes().as_ptr(),
                                            cpu_area.add(2),
                                            2,
                                        );
                                        // Initial WOW64_CONTEXT at cpu_area + 4
                                        let ctx32 = cpu_area.add(4);
                                        w32p(ctx32, 0x00, 0x0001_003F); // CONTEXT_i386 | FULL | FP | EXT
                                        // x87 WOW64_FLOATING_SAVE_AREA (+0x1C): masked CW, empty TW
                                        w32p(ctx32, 0x1C, 0x027F); // ControlWord
                                        w32p(ctx32, 0x24, 0xFFFF); // TagWord (all empty)
                                        w32p(ctx32, 0x8C, 0x2B); // SegGs
                                        w32p(ctx32, 0x90, sel as u32); // SegFs
                                        w32p(ctx32, 0x94, 0x2B); // SegEs
                                        w32p(ctx32, 0x98, 0x2B); // SegDs
                                        w32p(ctx32, 0xA4, param as u32); // Ebx = Argument
                                        w32p(ctx32, 0xB0, start_addr as u32); // Eax = StartRoutine
                                        w32p(ctx32, 0xB8, rtl32_start); // Eip = ntdll32!RtlUserThreadStart
                                        w32p(ctx32, 0xBC, 0x23); // SegCs
                                        w32p(ctx32, 0xC0, 0x202); // EFlags
                                        w32p(ctx32, 0xC4, stk32_base.wrapping_sub(0x40)); // Esp
                                        w32p(ctx32, 0xC8, 0x2B); // SegSs
                                        // FXSAVE ExtendedRegisters (+0xCC): FCW=0x027F, MXCSR=0x1F80
                                        w32p(ctx32, 0xCC, 0x027F);
                                        w32p(ctx32, 0xCC + 0x18, 0x1F80);
                                        w32p(ctx32, 0xCC + 0x1C, 0xFFFF);

                                        // TEB32
                                        w32p(teb32, 0x00, 0xFFFF_FFFF);
                                        w32p(teb32, 0x04, stk32_base);
                                        w32p(teb32, 0x08, stk32_limit);
                                        w32p(teb32, 0x18, teb32 as u32);
                                        w32p(teb32, 0x20, pid);
                                        w32p(teb32, 0x24, tid);
                                        w32p(teb32, 0x30, peb32);
                                        w32p(teb32, 0xFDC, (-0x2000i32) as u32);

                                        // TEB64 WoW64 linkage & bridge stack slots
                                        w64p(teb, 0x00, teb32 as u64);
                                        w64p(teb, 0x1488, cpu_area as u64);
                                        w32p(teb, 0x180C, 0x2000u32);
                                        w64p(teb, TEB64_LINUX_FS_OFF, linux_fs);
                                        w64p(teb, TEB64_WOW32_FS_SEL_OFF, sel as u64);
                                        if bridge_stk != 0 {
                                            w64p(
                                                teb,
                                                TEB64_BRIDGE_RSP_OFF,
                                                (bridge_stk + 1024 * 1024 - 0x40) & !0xF,
                                            );
                                        }
                                    }
                                }
                            }
                            // Leak local_sel because NtTerminateThread exits the thread via SYS_EXIT
                            let _ = Box::leak(local_sel);
                            let ldr_rsp = (stk_base - 0x4000) & !0xF;
                            sud_set(SUD_BLOCK);
                            if worker_wow_fs_sel != 0 {
                                write_fs_sel(worker_wow_fs_sel);
                            }
                            unsafe {
                                core::arch::asm!(
                                    "mov rsp, {sp}",
                                    "sub rsp, 0x20",
                                    "call {entry}",
                                    "ud2",
                                    sp = in(reg) ldr_rsp,
                                    entry = in(reg) ldr_init,
                                    in("rcx") ctx_mem as u64,
                                    in("rdx") nt_base,
                                    in("r8") 0u64,
                                    options(noreturn)
                                );
                            }
                        }
                    }
                }
                if full_win {
                    sud_set(SUD_BLOCK);
                }
                let entry: extern "win64" fn(u64) -> u32 =
                    unsafe { core::mem::transmute(start_addr) };
                let exit_code = entry(param);
                if full_win {
                    sud_set(SUD_ALLOW);
                    unsafe {
                        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
                    }
                    set_thread_sud_ptr(ptr::null());
                    mark_sud_active_on_current_thread(false);
                }
                nt_syscalls::unregister_thread_teb(tid);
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
    // Allow child/sibling gbexec processes of the same UID to use pidfd_getfd()
    // for cross-process Windows DuplicateHandle() under Linux Yama ptrace_scope=1.
    unsafe {
        const SYS_PRCTL: i64 = 157;
        const PR_SET_PTRACER: i64 = 0x5961_6d61;
        syscall(SYS_PRCTL, PR_SET_PTRACER, -1i64, 0i64, 0i64, 0i64);

        // Raise soft RLIMIT_NOFILE (default 1024 on many Linux desktops) so
        // multi-process Chromium/Steam and modern games never exhaust FDs.
        const SYS_PRLIMIT64: i64 = 302;
        const RLIMIT_NOFILE: i64 = 7;
        #[repr(C)]
        struct RLimit64 {
            cur: u64,
            max: u64,
        }
        let mut lim = RLimit64 { cur: 0, max: 0 };
        if syscall(
            SYS_PRLIMIT64,
            0i64,
            RLIMIT_NOFILE,
            0i64,
            &mut lim as *mut RLimit64 as i64,
            0i64,
        ) == 0
        {
            let target = lim.max.min(65536);
            if lim.cur < target {
                lim.cur = target;
                let _ = syscall(
                    SYS_PRLIMIT64,
                    0i64,
                    RLIMIT_NOFILE,
                    &lim as *const RLimit64 as i64,
                    0i64,
                    0i64,
                );
            }
        }
    }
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

    // GLASSBONE_TRACE_DIR: a traced process (and its traced children) writes its diagnostics
    // to <dir>/<pid>-<image>.log instead of the shared stderr.
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && let Some(dir) = env::var_os("GLASSBONE_TRACE_DIR").filter(|d| !d.is_empty())
    {
        const SYS_DUP2: i64 = 33;
        const STDERR_FD: i64 = 2;
        let image = exe.rsplit(['/', '\\']).next().unwrap_or("image");
        let path = PathBuf::from(&dir).join(format!("{}-{image}.log", std::process::id()));
        match fs::File::create(&path) {
            Ok(f) => unsafe {
                syscall(
                    SYS_DUP2,
                    i64::from(std::os::fd::AsRawFd::as_raw_fd(&f)),
                    STDERR_FD,
                );
            },
            Err(e) => eprintln!("[gbexec] trace file {}: {e}", path.display()),
        }
    }

    if let Ok(mut guard) = PROCESS_ARGS.lock() {
        *guard = guest_args;
    }
    if let Ok(mut guard) = MAIN_EXE_PATH.lock() {
        *guard = exe.clone();
    }
    // Set Linux task->comm to the Windows executable basename (max 15 bytes, matching
    // NT EPROCESS.ImageFileName[15]) so kernel ZwQuerySystemInformation(SystemProcessInformation),
    // PsGetProcessImageFileName, and ProcessImageFileName report the real Windows .exe name.
    if let Some(fname) = exe.rsplit(['/', '\\']).next().filter(|s| !s.is_empty()) {
        let mut comm = [0u8; 16];
        let n = fname.len().min(15);
        comm[..n].copy_from_slice(&fname.as_bytes()[..n]);
        unsafe {
            const SYS_PRCTL: i64 = 157;
            const PR_SET_NAME: i64 = 15;
            syscall(
                SYS_PRCTL,
                PR_SET_NAME,
                comm.as_ptr() as i64,
                0i64,
                0i64,
                0i64,
            );
        }
    }
    register_dyn_loader(dyn_load_cb, dyn_find_loaded_cb, dyn_proc_cb);
    register_thread_spawner(spawn_win32_thread_cb);
    {
        use std::sync::{Arc, Condvar};
        let main_tid = runtime::current_win_tid();
        let main_done = Arc::new((Mutex::new(None::<u32>), Condvar::new()));
        let main_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let _main_h = win32::register_thread_waiter(Arc::clone(&main_done), main_gate);
        win32::register_thread_tid(main_tid, main_done);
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
    nt_syscalls::init_inherited_handles();

    // Install crash handler and TEB/PEB/TLS BEFORE loading PE modules so
    // static DLL dependencies (`tier0_s64.dll`, `vstdlib_s64.dll`, `libcef.dll`)
    // have live `%gs`, PE TLS slots, and crash diagnostics during DllMain.
    install_thread_altstack();
    let crash_sa = KernelSigAction {
        handler: gb_crash_entry,
        flags: SA_SIGINFO | SA_RESTORER | SA_ONSTACK,
        restorer: gb_sigreturn_restorer,
        mask: 0,
    };
    for sig in [SIGSEGV, SIGILL, SIGBUS, SIGFPE, 5] {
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
    let usr1_sa = KernelSigAction {
        handler: gb_sigusr1_handler,
        flags: SA_SIGINFO | SA_RESTORER | SA_RESTART,
        restorer: gb_sigreturn_restorer,
        mask: 0,
    };
    let usr2_sa = KernelSigAction {
        handler: gb_sigusr2_handler,
        flags: SA_SIGINFO | SA_RESTORER | SA_RESTART,
        restorer: gb_sigreturn_restorer,
        mask: 0,
    };
    unsafe {
        syscall(
            SYS_RT_SIGACTION,
            10i32, // SIGUSR1
            &usr1_sa as *const KernelSigAction,
            0usize,
            8usize,
        );
        syscall(
            SYS_RT_SIGACTION,
            12i32, // SIGUSR2
            &usr2_sa as *const KernelSigAction,
            0usize,
            8usize,
        );
    }

    let peb = match setup_early_teb_peb() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("gbexec: {e}");
            return ExitCode::FAILURE;
        }
    };
    load_apiset_and_nls(peb);

    // Unblock SIGSYS/crash signals in case this child process was spawned via
    // NtCreateUserProcess from inside a parent's gb_sigsys_handler (execve preserves
    // the caller's blocked signal mask!).
    {
        let empty_mask: u64 = 0;
        unsafe {
            syscall(
                SYS_RT_SIGPROCMASK,
                2i64, // SIG_SETMASK
                &empty_mask as *const u64,
                0usize,
                8usize,
            );
        }
    }

    // Install SIGSYS + Syscall User Dispatch (starting in SUD_ALLOW) BEFORE
    // loading/initializing real Windows System32 DLLs so ntdll/kernelbase/kernel32
    // DllMain can trap real NT syscalls cleanly.
    let ksa = KernelSigAction {
        handler: gb_sigsys_entry,
        flags: SA_SIGINFO | SA_RESTORER | SA_NODEFER,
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
    set_thread_sud_ptr(&SUD_SELECTOR as *const core::sync::atomic::AtomicU8);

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
    mark_sud_active_on_current_thread(true);
    sud_set(SUD_ALLOW);

    // In Full Windows OS mode, boot like the real Windows NT kernel:
    // map the target PE image + unmodified Microsoft ntdll.dll, leave PEB->Ldr
    // and PEB->ProcessHeap NULL, and hand control to ntdll!LdrInitializeThunk.
    if FULL_WINDOWS_MODE.load(Ordering::Acquire) != 0
        && let Some(ntdll_p) = find_in_sysroot("ntdll.dll")
        && let Some(ntdll_str) = ntdll_p.to_str()
    {
        let map_raw_pe = |p: &str, name: &str| -> Result<(*mut u8, PeMeta), String> {
            let raw = fs::read(p).map_err(|e| format!("read '{p}': {e}"))?;
            let meta = validate_any(&raw).map_err(|e| format!("invalid PE '{p}': {e:?}"))?;
            let aligned = ((meta.size_of_image as usize) + 0xFFFF) & !0xFFFF;
            let base = if meta.is_pe32 {
                alloc_low32_pages(
                    aligned,
                    meta.preferred_base as usize,
                    PROT_READ | PROT_WRITE,
                )
                .map(|ptr| ptr as *mut c_void)
                .unwrap_or(MAP_FAILED)
            } else {
                unsafe {
                    mmap(
                        meta.preferred_base as *mut c_void,
                        aligned,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                }
            };
            if base == MAP_FAILED {
                return Err(format!("mmap failed for '{p}'"));
            }
            let img = unsafe {
                core::slice::from_raw_parts_mut(base as *mut u8, meta.size_of_image as usize)
            };
            map_sections(&raw, &meta, img).map_err(|e| format!("map_sections '{p}': {e:?}"))?;
            apply_relocations(img, &meta, base as u64)
                .map_err(|e| format!("relocations '{p}': {e:?}"))?;
            if let Ok(mut st) = LOADER.lock() {
                st.modules.push(LoadedModule {
                    name: name.to_string(),
                    base: base as *mut u8,
                    meta,
                });
            }
            let win_p = if name.eq_ignore_ascii_case("ntdll32.dll") {
                "\\Device\\HarddiskVolume1\\Windows\\SysWOW64\\ntdll.dll".to_string()
            } else {
                format!(
                    "\\Device\\HarddiskVolume1\\Windows\\System32\\{}",
                    name.rsplit(['/', '\\']).next().unwrap_or(name)
                )
            };
            nt_syscalls::register_image_range(base as u64, aligned as u64, win_p);
            if name.eq_ignore_ascii_case("ntdll.dll") {
                scan_ntdll_ssns(img, &meta);
            }
            let num_pages = aligned / 4096;
            let mut page_prot = vec![PROT_READ; num_pages];
            for_each_section(img, &meta, |s| {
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
                let mut p = PROT_READ;
                if (s.characteristics & PE_SCN_MEM_EXECUTE) != 0 {
                    p |= PROT_EXEC;
                }
                if (s.characteristics & PE_SCN_MEM_WRITE) != 0 {
                    p |= PROT_WRITE;
                }
                for slot in &mut page_prot[first_pg..last_pg] {
                    *slot |= p;
                }
            })
            .map_err(|e| format!("section protect '{p}': {e:?}"))?;
            for (pg, &prot) in page_prot.iter().enumerate() {
                unsafe { mprotect((base as usize + pg * 4096) as *mut c_void, 4096, prot) };
            }
            Ok((base as *mut u8, meta))
        };

        let (exe_base, exe_meta) = match map_raw_pe(&exe, &exe) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("gbexec: {e}");
                return ExitCode::FAILURE;
            }
        };
        let (nt_base, nt_meta) = match map_raw_pe(ntdll_str, "ntdll.dll") {
            Ok(v) => v,
            Err(e) => {
                eprintln!("gbexec: {e}");
                return ExitCode::FAILURE;
            }
        };
        MAIN_IMAGE_BASE.store(exe_base as u64, Ordering::Release);
        diag_break::arm(&exe, exe_base as u64, u64::from(exe_meta.size_of_image));
        diag_break::arm(
            "ntdll.dll",
            nt_base as u64,
            u64::from(nt_meta.size_of_image),
        );
        unsafe {
            ptr::copy_nonoverlapping((exe_base as u64).to_le_bytes().as_ptr(), peb.add(0x10), 8);
            // Leave PEB->Ldr NULL so real ntdll!LdrpInitializeProcess builds its own authentic Ldr!
            ptr::copy_nonoverlapping(0u64.to_le_bytes().as_ptr(), peb.add(0x18), 8);
        }
        install_process_activation_context(peb, exe_base, &exe_meta);

        if let Some(ldr_init) =
            find_export_in_loaded("ntdll.dll", ImportSymbol::Name("LdrInitializeThunk"), 0)
        {
            let rtl_start =
                find_export_in_loaded("ntdll.dll", ImportSymbol::Name("RtlUserThreadStart"), 0)
                    .unwrap_or(exe_base as u64 + exe_meta.entry_rva as u64);
            NTDLL_BASE_ADDR.store(nt_base as u64, Ordering::Release);
            LDR_INIT_THUNK_ADDR.store(ldr_init, Ordering::Release);
            RTL_USER_THREAD_START_ADDR.store(rtl_start, Ordering::Release);
            if let Some(ki_exc) = find_export_in_loaded(
                "ntdll.dll",
                ImportSymbol::Name("KiUserExceptionDispatcher"),
                0,
            ) {
                KI_USER_EXC_DISP_ADDR.store(ki_exc, Ordering::Release);
            }
            if let Some(ki_cb) = find_export_in_loaded(
                "ntdll.dll",
                ImportSymbol::Name("KiUserCallbackDispatcher"),
                0,
            ) {
                KI_USER_CALLBACK_DISP_ADDR.store(ki_cb, Ordering::Release);
            }
            if let Some(rtl_alloc) =
                find_export_in_loaded("ntdll.dll", ImportSymbol::Name("RtlAllocateHeap"), 0)
            {
                NTDLL_RTL_ALLOCATE_HEAP_ADDR.store(rtl_alloc, Ordering::Release);
            }
            let ctx_mem = unsafe {
                mmap(
                    ptr::null_mut(),
                    4096,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                )
            } as *mut u8;
            let stk_mem = if exe_meta.is_pe32 {
                // Microsoft's wow64.dll (e.g. whNtSetInformationFile) allocates scratch buffers
                // from WOW64_TLS_TEMPLIST on the 64-bit stack and zero-extends 32-bit pointers
                // (`mov %ebx, %eax`), so the WoW64 64-bit stack MUST live below 4 GB.
                alloc_low32_pages(2 * 1024 * 1024, 0, PROT_READ | PROT_WRITE)
                    .map(|p| p as u64)
                    .unwrap_or(0)
            } else {
                unsafe {
                    mmap(
                        ptr::null_mut(),
                        2 * 1024 * 1024,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    ) as u64
                }
            };
            let stk_base = stk_mem + 2 * 1024 * 1024;
            let stk_top = (stk_base - 0x88) & !0xF;
            // Point TEB StackBase/StackLimit to the real 2MB Windows stack so __chkstk works!
            // Leave TEB->ThreadLocalStoragePointer (+0x58) NULL so real ntdll!LdrpAllocateTls
            // initializes and manages the authentic Windows TLS vector!
            let teb_ptr = MAIN_TEB_ADDR.load(Ordering::Acquire) as *mut u8;
            if !teb_ptr.is_null() {
                unsafe {
                    ptr::copy_nonoverlapping(stk_base.to_le_bytes().as_ptr(), teb_ptr.add(0x08), 8);
                    ptr::copy_nonoverlapping(stk_mem.to_le_bytes().as_ptr(), teb_ptr.add(0x10), 8);
                    ptr::copy_nonoverlapping(0u64.to_le_bytes().as_ptr(), teb_ptr.add(0x58), 8);
                }
            }
            unsafe {
                let mut params_b = [0u8; 8];
                ptr::copy_nonoverlapping(peb.add(0x20), params_b.as_mut_ptr(), 8);
                let params_p = u64::from_le_bytes(params_b) as *mut u8;
                if !params_p.is_null() {
                    ptr::copy_nonoverlapping(
                        nt_syscalls::NT_STDIN_HANDLE.to_le_bytes().as_ptr(),
                        params_p.add(0x20),
                        8,
                    );
                    ptr::copy_nonoverlapping(
                        nt_syscalls::NT_STDOUT_HANDLE.to_le_bytes().as_ptr(),
                        params_p.add(0x28),
                        8,
                    );
                    ptr::copy_nonoverlapping(
                        nt_syscalls::NT_STDERR_HANDLE.to_le_bytes().as_ptr(),
                        params_p.add(0x30),
                        8,
                    );
                }
            }
            let exe_entry = exe_base as u64 + exe_meta.entry_rva as u64;
            unsafe {
                let w32 = |off: usize, v: u32| {
                    ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), ctx_mem.add(off), 4);
                };
                let w64 = |off: usize, v: u64| {
                    ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), ctx_mem.add(off), 8);
                };
                w32(0x30, 0x0010_0003); // ContextFlags = CONTEXT_AMD64 | CONTROL | INTEGER
                w64(0x80, exe_entry); // Rcx = entry point
                w64(0x88, peb as u64); // Rdx = PEB
                w64(0x98, stk_top - 8); // Rsp
                w64(0xF8, rtl_start); // Rip = RtlUserThreadStart
            }
            let mut wow_fs_sel: u16 = 0;
            if exe_meta.is_pe32 {
                let Some(peb32) = alloc_low32_pages(0x1000, 0, PROT_READ | PROT_WRITE) else {
                    eprintln!("gbexec: failed to allocate low32 PEB32");
                    return ExitCode::FAILURE;
                };
                let Some(params32) = alloc_low32_pages(0x1_0000, 0, PROT_READ | PROT_WRITE) else {
                    eprintln!("gbexec: failed to allocate low32 RTL_USER_PROCESS_PARAMETERS32");
                    return ExitCode::FAILURE;
                };
                let Some(env32) = alloc_low32_pages(0x1_0000, 0, PROT_READ | PROT_WRITE) else {
                    eprintln!("gbexec: failed to allocate low32 env32");
                    return ExitCode::FAILURE;
                };
                let Some(heaps32) = alloc_low32_pages(0x1000, 0, PROT_READ | PROT_WRITE) else {
                    eprintln!("gbexec: failed to allocate low32 heaps32");
                    return ExitCode::FAILURE;
                };
                let Some(stk32_mem) = alloc_low32_pages(0x20_0000, 0, PROT_READ | PROT_WRITE)
                else {
                    eprintln!("gbexec: failed to allocate low32 32-bit stack");
                    return ExitCode::FAILURE;
                };
                let stk32_base = (stk32_mem as u32).wrapping_add(0x20_0000);
                let stk32_limit = stk32_mem as u32;
                let Some(cpu_area) = alloc_low32_pages(0x1000, 0, PROT_READ | PROT_WRITE) else {
                    eprintln!("gbexec: failed to allocate WOW64_CPURESERVED");
                    return ExitCode::FAILURE;
                };
                unsafe {
                    // WOW64_CPURESERVED: Flags(+0)=0, Machine(+2)=0x014C (IMAGE_FILE_MACHINE_I386)
                    ptr::copy_nonoverlapping(0x014Cu16.to_le_bytes().as_ptr(), cpu_area.add(2), 2);
                }
                let teb32 = unsafe { teb_ptr.add(0x2000) };
                let main_tid = runtime::current_win_tid();
                let main_pid = runtime::current_win_pid();
                unsafe {
                    let r64 = |p: *const u8, off: usize| -> u64 {
                        let mut b = [0u8; 8];
                        ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 8);
                        u64::from_le_bytes(b)
                    };
                    let w16 = |p: *mut u8, off: usize, v: u16| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
                    };
                    let w32 = |p: *mut u8, off: usize, v: u32| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
                    };
                    let w64 = |p: *mut u8, off: usize, v: u64| {
                        ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
                    };
                    // Populate RTL_USER_PROCESS_PARAMETERS32 (x86 layout)
                    w32(params32, 0x00, 0x1_0000); // MaximumLength
                    w32(params32, 0x04, 0x1_0000); // Length
                    w32(params32, 0x08, 1); // RTL_USER_PROC_PARAMS_NORMALIZED
                    w32(params32, 0x18, nt_syscalls::NT_STDIN_HANDLE as u32);
                    w32(params32, 0x1C, nt_syscalls::NT_STDOUT_HANDLE as u32);
                    w32(params32, 0x20, nt_syscalls::NT_STDERR_HANDLE as u32);
                    let write_ustr32 = |dst_off: usize, str_off: usize, txt: &str| {
                        let units: Vec<u16> =
                            txt.encode_utf16().chain(core::iter::once(0)).collect();
                        let sbuf = params32.add(str_off) as *mut u16;
                        for (i, &u) in units.iter().enumerate() {
                            *sbuf.add(i) = u;
                        }
                        w16(params32, dst_off, ((units.len() - 1) * 2) as u16);
                        w16(params32, dst_off + 2, (units.len() * 2) as u16);
                        w32(params32, dst_off + 4, sbuf as u32);
                    };
                    let exe_win32 = MAIN_EXE_PATH
                        .lock()
                        .map(|s| nt_syscalls::host_path_to_windows_dos(&s))
                        .unwrap_or_else(|_| "Z:\\app.exe".into());
                    let cmdline32 = PROCESS_ARGS
                        .lock()
                        .map(|v| {
                            v.iter()
                                .enumerate()
                                .map(|(idx, a)| {
                                    if idx == 0 && a.starts_with('/') {
                                        let w = nt_syscalls::host_path_to_windows_dos(a);
                                        format!("\"{w}\"")
                                    } else if a.contains(' ') && !a.contains('"') {
                                        format!("\"{a}\"")
                                    } else {
                                        a.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_else(|_| exe_win32.clone());
                    let cwd_win32 = env::current_dir()
                        .ok()
                        .and_then(|p| {
                            p.to_str().map(|s| {
                                let mut w = nt_syscalls::host_path_to_windows_dos(s);
                                if !w.ends_with('\\') {
                                    w.push('\\');
                                }
                                w
                            })
                        })
                        .unwrap_or_else(|| "C:\\Windows\\SysWOW64\\".into());
                    write_ustr32(0x24, 0x1000, &cwd_win32); // CurrentDirectory.DosPath
                    write_ustr32(0x30, 0x1400, "C:\\Windows\\SysWOW64;C:\\Windows"); // DllPath
                    write_ustr32(0x38, 0x1800, &exe_win32); // ImagePathName
                    write_ustr32(0x40, 0x1C00, &cmdline32); // CommandLine
                    w32(params32, 0x68, 1); // WindowFlags = STARTF_USESHOWWINDOW
                    w32(params32, 0x6C, 1); // ShowWindowFlags = SW_SHOWNORMAL
                    write_ustr32(0x70, 0xE000, &exe_win32); // WindowTitle
                    let desktop_info32 = env::var("GLASSBONE_WIN_DESKTOP")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            let is_session0 = env::var("GLASSBONE_SESSION_ID")
                                .ok()
                                .map(|s| s.trim() == "0")
                                .unwrap_or(false);
                            if is_session0 {
                                None
                            } else {
                                Some("WinSta0\\Default".to_string())
                            }
                        });
                    if let Some(ref desk) = desktop_info32 {
                        write_ustr32(0x78, 0xF000, desk); // DesktopInfo
                    }
                    let env64_ptr = r64(r64(peb, 0x20) as *const u8, 0x80) as *const u8;
                    let env64_sz = (r64(r64(peb, 0x20) as *const u8, 0x3F0) as usize).min(0xFFFC);
                    if !env64_ptr.is_null() && env64_sz >= 4 {
                        ptr::copy_nonoverlapping(env64_ptr, env32, env64_sz);
                        w32(params32, 0x48, env32 as u32);
                        w32(params32, 0x290, env64_sz as u32);
                    } else {
                        let env_entries32 = [
                            "SystemRoot=C:\\Windows",
                            "windir=C:\\Windows",
                            "SystemDrive=C:",
                            "COMPUTERNAME=GLASSBONE",
                            "USERNAME=glassbone",
                            "TEMP=Z:\\tmp",
                            "TMP=Z:\\tmp",
                            "PATH=C:\\Windows\\SysWOW64;C:\\Windows",
                        ];
                        let mut epos32 = 0usize;
                        let eptr32 = env32 as *mut u16;
                        for kv in env_entries32 {
                            for u in kv.encode_utf16().chain(core::iter::once(0)) {
                                *eptr32.add(epos32) = u;
                                epos32 += 1;
                            }
                        }
                        *eptr32.add(epos32) = 0;
                        w32(params32, 0x48, env32 as u32);
                        w32(params32, 0x290, ((epos32 + 1) * 2) as u32);
                    }

                    // Populate PEB32 (Windows 11 x86 layout)
                    w32(peb32, 0x08, exe_base as u32); // ImageBaseAddress
                    w32(peb32, 0x0C, 0); // Ldr (populated by SysWOW64\ntdll.dll)
                    w32(peb32, 0x10, params32 as u32); // ProcessParameters
                    w32(peb32, 0x38, r64(peb, 0x68) as u32); // ApiSetMap
                    w32(peb32, 0x58, r64(peb, 0xA0) as u32); // AnsiCodePageData
                    w32(peb32, 0x5C, r64(peb, 0xA8) as u32); // OemCodePageData
                    w32(peb32, 0x60, r64(peb, 0xB0) as u32); // UnicodeCaseTableData
                    w32(peb32, 0x64, runtime::host_cpu_count()); // NumberOfProcessors
                    w64(peb32, 0x70, (-25_920_000_000_000i64) as u64); // CriticalSectionTimeout
                    w32(peb32, 0x88, 0); // NumberOfHeaps
                    w32(peb32, 0x8C, 16); // MaximumNumberOfHeaps
                    w32(peb32, 0x90, heaps32 as u32); // ProcessHeaps
                    w32(peb32, 0xA4, 10); // OSMajorVersion
                    w32(peb32, 0xA8, 0); // OSMinorVersion
                    w16(peb32, 0xAC, 26100); // OSBuildNumber
                    w32(peb32, 0xB0, 2); // OSPlatformId
                    w32(peb32, 0x1D4, process_session_id()); // SessionId
                    // Initialize PEB32+0x254 circular LIST_ENTRY32 (used by ntdll32 threadpool workers)
                    let tp_head = (peb32 as u32).wrapping_add(0x254);
                    w32(peb32, 0x254, tp_head);
                    w32(peb32, 0x258, tp_head);

                    // Populate TEB32 (contiguous at TEB64 + 0x2000)
                    w32(teb32, 0x00, 0xFFFF_FFFF); // NtTib.ExceptionList
                    w32(teb32, 0x04, stk32_base); // NtTib.StackBase
                    w32(teb32, 0x08, stk32_limit); // NtTib.StackLimit
                    w32(teb32, 0x18, teb32 as u32); // NtTib.Self
                    w32(teb32, 0x20, main_pid); // ClientId.UniqueProcess
                    w32(teb32, 0x24, main_tid); // ClientId.UniqueThread
                    w32(teb32, 0x30, peb32 as u32); // ProcessEnvironmentBlock
                    w32(teb32, 0xFDC, (-0x2000i32) as u32); // WowTebOffset (TEB64 - TEB32, Win11 x86 TEB32+0xFDC)

                    // Link TEB64 <-> TEB32 and WOW64_TLS_CPURESERVED (TlsSlots[1] @ +0x1488)
                    w64(teb_ptr, 0x00, teb32 as u64); // TEB64.NtTib.ExceptionList = TEB32
                    w64(teb_ptr, 0x1488, cpu_area as u64); // WOW64_TLS_CPURESERVED
                    w32(teb_ptr, 0x180C, 0x2000u32); // TEB64.WowTebOffset = +0x2000
                    let linux_fs = rdfsbase_raw();
                    w64(teb_ptr, TEB64_LINUX_FS_OFF, linux_fs);
                }
                let Some(sel) = alloc_teb32_ldt(teb32 as u32) else {
                    eprintln!("gbexec: modify_ldt for TEB32 failed");
                    return ExitCode::FAILURE;
                };
                wow_fs_sel = sel;
                let bridge_stk_mem = unsafe {
                    mmap(
                        ptr::null_mut(),
                        1024 * 1024,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                } as u64;
                unsafe {
                    ptr::copy_nonoverlapping(
                        (sel as u64).to_le_bytes().as_ptr(),
                        teb_ptr.add(TEB64_WOW32_FS_SEL_OFF),
                        8,
                    );
                    if bridge_stk_mem != MAP_FAILED as u64 {
                        let btop = (bridge_stk_mem + 1024 * 1024 - 0x40) & !0xF;
                        ptr::copy_nonoverlapping(
                            btop.to_le_bytes().as_ptr(),
                            teb_ptr.add(TEB64_BRIDGE_RSP_OFF),
                            8,
                        );
                    }
                }
                wow64_bridge::ensure_trampolines();
                // Map genuine 32-bit SysWOW64\ntdll.dll below 2GB and populate 64-bit
                // ntdll!LdrSystemDllInitBlock.Wow64SharedInformation[] (just like ntoskrnl).
                if let Some(sysroot_dir) = LOADER.lock().ok().and_then(|s| s.sysroot.clone())
                    && let Some(win_dir) = sysroot_dir.parent()
                    && let Some(nt32_path) = find_in_dir_ci(&win_dir.join("SysWOW64"), "ntdll.dll")
                    && let Some(nt32_str) = nt32_path.to_str()
                    && let Ok((nt32_base, nt32_meta)) = map_raw_pe(nt32_str, "ntdll32.dll")
                {
                    let nt32_slice = unsafe {
                        core::slice::from_raw_parts(nt32_base, nt32_meta.size_of_image as usize)
                    };
                    let exp32 = |sym: &str| -> u64 {
                        match find_export(nt32_slice, &nt32_meta, sym) {
                            Ok(Some(ExportTarget::Rva(rva))) => nt32_base as u64 + rva as u64,
                            _ => 0,
                        }
                    };
                    let shared: [u64; 12] = [
                        exp32("LdrInitializeThunk"),
                        exp32("KiUserExceptionDispatcher"),
                        exp32("KiUserApcDispatcher"),
                        exp32("KiUserCallbackDispatcher"),
                        exp32("ExpInterlockedPopEntrySListFault"),
                        exp32("ExpInterlockedPopEntrySListResume"),
                        nt32_base as u64, // [6] (+0x48): SharedNtdll32BaseAddress
                        exp32("LdrSystemDllInitBlock"),
                        exp32("RtlUserThreadStart"),
                        exp32("RtlpQueryProcessDebugInformationRemote"),
                        exp32("EtwpNotificationThread"),
                        0,
                    ];
                    if let Some(init_blk) = find_export_in_loaded(
                        "ntdll.dll",
                        ImportSymbol::Name("LdrSystemDllInitBlock"),
                        0,
                    ) {
                        let pg = (init_blk as usize) & !4095;
                        unsafe {
                            mprotect(pg as *mut c_void, 8192, PROT_READ | PROT_WRITE);
                            let dst = init_blk as *mut u8;
                            ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), dst, 4);
                            for (idx, &val) in shared.iter().enumerate() {
                                ptr::copy_nonoverlapping(
                                    val.to_le_bytes().as_ptr(),
                                    dst.add(0x18 + idx * 8),
                                    8,
                                );
                            }
                        }
                    }
                    let wow64_trans = exp32("Wow64Transition");
                    if wow64_trans != 0 {
                        runtime::NTDLL32_WOW64_TRANSITION_VA.store(wow64_trans, Ordering::Release);
                    }
                    let rtl_alloc32 = exp32("RtlAllocateHeap");
                    if rtl_alloc32 != 0 {
                        NTDLL32_RTL_ALLOCATE_HEAP_ADDR.store(rtl_alloc32 as u32, Ordering::Release);
                    }
                    if shared[1] != 0 {
                        NTDLL32_KI_USER_EXC_DISP_ADDR.store(shared[1], Ordering::Release);
                    }
                    if shared[8] != 0 {
                        NTDLL32_RTL_USER_THREAD_START_ADDR.store(shared[8], Ordering::Release);
                    }
                    eprintln!(
                        "[gbexec-wow64] mapped 32-bit SysWOW64\\ntdll.dll @ 0x{:x} (LdrInitializeThunk=0x{:x}, Wow64Transition=0x{:x})",
                        nt32_base as u64, shared[0], wow64_trans
                    );
                    // Populate initial WOW64_CONTEXT at cpu_area + 0x04 (just like ntoskrnl!PsInitializeWow64Thread)
                    unsafe {
                        let ctx32 = cpu_area.add(4);
                        let w32c = |off: usize, v: u32| {
                            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), ctx32.add(off), 4);
                        };
                        w32c(0x00, 0x0001_003F); // ContextFlags = CONTEXT_i386 | FULL | FP | EXT
                        w32c(0x1C, 0x027F); // FloatSave.ControlWord (all x87 exceptions masked)
                        w32c(0x24, 0xFFFF); // FloatSave.TagWord (all 8 x87 regs empty)
                        w32c(0x8C, 0x2B); // SegGs
                        w32c(0x90, sel as u32); // SegFs (LDT selector for TEB32)
                        w32c(0x94, 0x2B); // SegEs
                        w32c(0x98, 0x2B); // SegDs
                        w32c(0xA4, peb32 as u32); // Ebx = PEB32
                        w32c(0xB0, exe_entry as u32); // Eax = 32-bit exe entry point
                        w32c(0xB8, shared[8] as u32); // Eip = ntdll32!RtlUserThreadStart
                        w32c(0xBC, 0x23); // SegCs = __USER32_CS
                        w32c(0xC0, 0x202); // EFlags
                        w32c(0xC4, stk32_base.wrapping_sub(0x40)); // Esp (top of 32-bit stack)
                        w32c(0xC8, 0x2B); // SegSs = __USER_DS
                        // FXSAVE ExtendedRegisters (+0xCC): FCW=0x027F, MXCSR=0x1F80
                        w32c(0xCC, 0x027F);
                        w32c(0xCC + 0x18, 0x1F80);
                        w32c(0xCC + 0x1C, 0xFFFF);
                    }
                }
                nt_syscalls::set_peb32_address(peb32 as u64);
                WOW64_MODE.store(1, Ordering::Release);
                eprintln!(
                    "[gbexec-wow64] initialized 32-bit WoW64 environment (PEB32=0x{:x}, TEB32=0x{:x}, FS=0x{:x}, stk32=0x{:x}..0x{:x})",
                    peb32 as u64, teb32 as u64, sel, stk32_limit, stk32_base
                );
            }
            {
                let sid = process_session_id();
                let mut reg = glassbone_uapi::GbRegisterProcess {
                    peb_addr: peb as u64,
                    wow64_peb_addr: nt_syscalls::get_peb32_address(),
                    image_base: exe_base as u64,
                    image_size: exe_meta.size_of_image,
                    flags: u32::from(exe_meta.is_pe32)
                        | glassbone_uapi::GB_PROC_FLAG_HAS_SESSION
                        | (sid & glassbone_uapi::GB_PROC_SESSION_MASK)
                            .wrapping_shl(glassbone_uapi::GB_PROC_SESSION_SHIFT),
                    image_path: [0u8; glassbone_uapi::GLASSBONE_MAX_WIN_PATH],
                    command_line: [0u8; glassbone_uapi::GLASSBONE_MAX_WIN_PATH],
                };
                let nt_img_path = nt_syscalls::nt_image_path_for_host(&exe);
                glassbone_uapi::copy_str_to_fixed(&mut reg.image_path, &nt_img_path);
                let cmdline_str = PROCESS_ARGS
                    .lock()
                    .map(|g| g.join(" "))
                    .unwrap_or_else(|_| exe.clone());
                glassbone_uapi::copy_str_to_fixed(&mut reg.command_line, &cmdline_str);
                let gb_fd = GB_FD.load(Ordering::Acquire);
                if gb_fd >= 0 {
                    unsafe {
                        let _ = runtime::ioctl(
                            gb_fd,
                            glassbone_uapi::GLASSBONE_IOC_REGISTER_PROCESS,
                            &reg,
                        );
                    }
                }
            }
            // Before any Windows code: other processes (LSA) may allocate memory here.
            remote_vm::init_own_arena(exe_meta.is_pe32);
            if env::var("GLASSBONE_START_SUSPENDED").as_deref() == Ok("1") {
                unsafe {
                    runtime::syscall(
                        62, /* SYS_kill */
                        runtime::getpid() as i64,
                        19, /* SIGSTOP */
                    );
                }
            }
            eprintln!(
                "[gbexec] booting real Windows 11 ntdll!LdrInitializeThunk (ntdll=0x{:x}, exe=0x{:x}, entry=+0x{:x}, mode={})",
                nt_base as u64,
                exe_base as u64,
                exe_meta.entry_rva,
                if exe_meta.is_pe32 {
                    "WoW64/PE32"
                } else {
                    "Native/PE32+"
                }
            );
            let ldr_rsp = (stk_base - 0x4000) & !0xF;
            sud_set(SUD_BLOCK);
            if wow_fs_sel != 0 {
                write_fs_sel(wow_fs_sel);
            }
            unsafe {
                core::arch::asm!(
                    "mov rsp, {sp}",
                    "sub rsp, 0x20",
                    "call {entry}",
                    "ud2",
                    sp = in(reg) ldr_rsp,
                    entry = in(reg) ldr_init,
                    in("rcx") ctx_mem as u64,
                    in("rdx") nt_base as u64,
                    in("r8") 0u64,
                    options(noreturn)
                );
            }
        }
    }

    let (base, meta) = match load_pe_module(&exe, &exe) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("gbexec: {e}");
            return ExitCode::FAILURE;
        }
    };
    MAIN_IMAGE_BASE.store(base as u64, Ordering::Release);
    unsafe {
        ptr::copy_nonoverlapping((base as u64).to_le_bytes().as_ptr(), peb.add(0x10), 8);
    }
    let tls_callbacks = init_module_tls(base, &meta);

    stubs::finalize_wx();
    if ALLOW_STUBS.load(Ordering::Relaxed) != 0 || FULL_WINDOWS_MODE.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec] loaded '{}' (base=0x{:x}, entry=+0x{:x}, active stubs={})",
            exe,
            base as usize,
            meta.entry_rva,
            stubs::stub_count()
        );
    }

    run_pending_dll_inits();

    let entry_addr = unsafe { base.add(meta.entry_rva as usize) };
    let entry: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_addr) };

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
