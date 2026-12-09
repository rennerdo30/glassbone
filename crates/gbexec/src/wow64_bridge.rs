//! 32-bit WoW64 Heaven's Gate (`CS=0x23 <-> CS=0x33`) hardware bridge and `WndProc`
//! callback trampoline for Glassbone.
//!
//! Allows unmodified 32-bit x86 Windows PE32 binaries (World of Warcraft 3.3.5a, Battle.net,
//! `SysWOW64` DLLs) to call Glassbone's pure-Rust Wayland (`user32`), GDI (`gdi32`), Mesa
//! EGL OpenGL (`opengl32`), and POSIX Winsock (`ws2_32`/`mswsock`/`iphlpapi`) bridges at
//! native hardware speed with full arbitrary re-entrancy (`32 -> 64 -> 32 WndProc -> 64`).

use crate::gdi32::WinRect;
use crate::opengl32::{self, GlSig};
use crate::runtime::{
    PROT_EXEC, PROT_READ, PROT_WRITE, SUD_BLOCK, SudGuard, alloc_low32_pages, mprotect, munmap,
    read_ansi_cstr, sud_set, sud_swap,
};
use crate::{d3dkmt, gdi32, user32, ws2};
use core::arch::global_asm;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use glassbone_pe::ImportSymbol;
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::Mutex;

#[unsafe(no_mangle)]
static WOW64_BRIDGE_RETURN32_VA: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
static WOW64_CB_RET32_VA: AtomicU32 = AtomicU32::new(0);
static WOW64_BRIDGE_ENTRY32_VA: AtomicU32 = AtomicU32::new(0);

global_asm!(
    ".text",
    ".p2align 4",
    ".globl gb_wow64_bridge_entry64",
    "gb_wow64_bridge_entry64:",
    "  mov r10d, esp",
    "  mov r11, qword ptr gs:[0x1F90]",
    "  mov rsp, r11",
    "  and rsp, -16",
    "  push r11",
    "  mov rax, qword ptr gs:[0x1F98]",
    "  push rax",
    "  xor eax, eax",
    "  mov ax, fs",
    "  push rax",
    "  push r10",
    "  mov rax, qword ptr gs:[0x1FA8]",
    "  push rax",
    "  mov rax, qword ptr gs:[0x1FB0]",
    "  push rax",
    "  mov rax, qword ptr gs:[0x1FB8]",
    "  push rax",
    "  mov rax, qword ptr gs:[0x1FC0]",
    "  push rax",
    "  mov qword ptr gs:[0x1FA8], r12",
    "  mov qword ptr gs:[0x1FB0], r13",
    "  mov qword ptr gs:[0x1FB8], r14",
    "  mov qword ptr gs:[0x1FC0], r15",
    "  lea rax, [r10 - 0x40]",
    "  and rax, -16",
    "  mov qword ptr gs:[0x1F98], rax",
    "  mov rax, qword ptr gs:[0x1F80]",
    "  test rax, rax",
    "  jz 1f",
    "  wrfsbase rax",
    "1:",
    "  mov edi, dword ptr [r10 + 20]",
    "  lea rsi, [r10 + 28]",
    "  call gb_wow64_bridge_dispatch",
    "  mov r8, rax",
    "  pop rax",
    "  mov qword ptr gs:[0x1FC0], rax",
    "  pop rax",
    "  mov qword ptr gs:[0x1FB8], rax",
    "  pop rax",
    "  mov qword ptr gs:[0x1FB0], rax",
    "  pop rax",
    "  mov qword ptr gs:[0x1FA8], rax",
    "  pop r10",
    "  pop rcx",
    "  pop rdx",
    "  mov qword ptr gs:[0x1F98], rdx",
    "  pop r11",
    "  mov qword ptr gs:[0x1F90], r11",
    "  test cx, cx",
    "  jz 2f",
    "  mov fs, cx",
    "2:",
    "  mov eax, r8d",
    "  mov rdx, r8",
    "  shr rdx, 32",
    "  mov rsp, r10",
    "  push 0x23",
    "  mov r9d, dword ptr [rip + WOW64_BRIDGE_RETURN32_VA]",
    "  push r9",
    "  .byte 0x48, 0xCB", // retfq -> CS=0x23, RIP=WOW64_BRIDGE_RETURN32_VA, RSP=r10
    "",
    ".p2align 4",
    ".globl gb_wow64_call_stdcall4_asm",
    "gb_wow64_call_stdcall4_asm:",
    "  push rbx",
    "  push rbp",
    "  push r12",
    "  push r13",
    "  push r14",
    "  push r15",
    "  mov rax, qword ptr gs:[0x1F90]",
    "  push rax",
    "  mov rax, qword ptr gs:[0x1FA0]",
    "  push rax",
    "  mov qword ptr gs:[0x1FA0], rsp",
    "  lea rax, [rsp - 0x40]",
    "  and rax, -16",
    "  mov qword ptr gs:[0x1F90], rax",
    "  mov r10, qword ptr gs:[0x1F98]",
    "  test r10, r10",
    "  jnz 3f",
    "  mov rax, qword ptr gs:[0x00]",
    "  mov r10d, dword ptr [rax + 4]",
    "  sub r10, 0x1000",
    "3:",
    "  sub r10, 20",
    "  mov dword ptr [r10 + 16], r8d",
    "  mov dword ptr [r10 + 12], ecx",
    "  mov dword ptr [r10 + 8], edx",
    "  mov dword ptr [r10 + 4], esi",
    "  mov r9d, dword ptr [rip + WOW64_CB_RET32_VA]",
    "  mov dword ptr [r10 + 0], r9d",
    "  mov ax, word ptr gs:[0x1F88]",
    "  test ax, ax",
    "  jz 4f",
    "  mov fs, ax",
    "4:",
    "  mov r12, qword ptr gs:[0x1FA8]",
    "  mov r13, qword ptr gs:[0x1FB0]",
    "  mov r14, qword ptr gs:[0x1FB8]",
    "  mov r15, qword ptr gs:[0x1FC0]",
    "  mov rsp, r10",
    "  push 0x23",
    "  mov eax, edi",
    "  push rax",
    "  .byte 0x48, 0xCB", // retfq -> CS=0x23, EIP=proc32, ESP=r10
    "",
    ".p2align 4",
    ".globl gb_wow64_cb_ret64",
    "gb_wow64_cb_ret64:",
    "  mov r8d, eax",
    "  mov rax, qword ptr gs:[0x1F80]",
    "  test rax, rax",
    "  jz 5f",
    "  wrfsbase rax",
    "5:",
    "  mov rsp, qword ptr gs:[0x1FA0]",
    "  pop rax",
    "  mov qword ptr gs:[0x1FA0], rax",
    "  pop rax",
    "  mov qword ptr gs:[0x1F90], rax",
    "  pop r15",
    "  pop r14",
    "  pop r13",
    "  pop r12",
    "  pop rbp",
    "  pop rbx",
    "  mov eax, r8d",
    "  ret",
);

unsafe extern "C" {
    fn gb_wow64_bridge_entry64();
    fn gb_wow64_call_stdcall4_asm(proc32: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> i32;
    fn gb_wow64_cb_ret64();
}

/// Ensure the `< 2 GB` 32<->64 Heaven's Gate trampoline page is allocated and executable,
/// returning the 32-bit address of `WOW64_BRIDGE_ENTRY_32`.
pub fn ensure_trampolines() -> u32 {
    let existing = WOW64_BRIDGE_ENTRY32_VA.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let Some(page) = alloc_low32_pages(4096, 0, PROT_READ | PROT_WRITE) else {
        return 0;
    };
    let base = page as u32;
    let entry64_va = base + 0x40;
    let return32_va = base + 0x20;
    let cb_ret32_va = base + 0x60;
    let cb_ret64_va = base + 0x70;
    let rust_entry64 = gb_wow64_bridge_entry64 as *const () as usize as u64;
    let rust_cb_ret64 = gb_wow64_cb_ret64 as *const () as usize as u64;

    unsafe {
        // +0x00 (32-bit CS=0x23): push ebp; push ebx; push esi; push edi; jmp far 0x0033:entry64_va
        let mut e32 = [0u8; 11];
        e32[0] = 0x55;
        e32[1] = 0x53;
        e32[2] = 0x56;
        e32[3] = 0x57;
        e32[4] = 0xEA;
        e32[5..9].copy_from_slice(&entry64_va.to_le_bytes());
        e32[9] = 0x33;
        e32[10] = 0x00;
        ptr::copy_nonoverlapping(e32.as_ptr(), page, e32.len());

        // +0x20 (32-bit CS=0x23): stdcall/cdecl return preserving edx:eax
        let r32: [u8; 21] = [
            0x8B, 0x4C, 0x24, 0x10, // mov ecx, [esp + 16] (arg_bytes)
            0x8B, 0x74, 0x24, 0x18, // mov esi, [esp + 24] (ret_addr32)
            0x89, 0x74, 0x0C, 0x18, // mov [esp + ecx + 24], esi
            0x5F, // pop edi
            0x5E, // pop esi
            0x5B, // pop ebx
            0x5D, // pop ebp
            0x8D, 0x64, 0x0C, 0x08, // lea esp, [esp + ecx + 8]
            0xC3, // ret
        ];
        ptr::copy_nonoverlapping(r32.as_ptr(), page.add(0x20), r32.len());

        // +0x40 (64-bit CS=0x33): mov rax, gb_wow64_bridge_entry64; jmp rax
        let mut e64 = [0u8; 12];
        e64[0] = 0x48;
        e64[1] = 0xB8;
        e64[2..10].copy_from_slice(&rust_entry64.to_le_bytes());
        e64[10] = 0xFF;
        e64[11] = 0xE0;
        ptr::copy_nonoverlapping(e64.as_ptr(), page.add(0x40), e64.len());

        // +0x60 (32-bit CS=0x23): callback return -> jmp far 0x0033:cb_ret64_va
        let mut c32 = [0u8; 7];
        c32[0] = 0xEA;
        c32[1..5].copy_from_slice(&cb_ret64_va.to_le_bytes());
        c32[5] = 0x33;
        c32[6] = 0x00;
        ptr::copy_nonoverlapping(c32.as_ptr(), page.add(0x60), c32.len());

        // +0x70 (64-bit CS=0x33): mov rcx, gb_wow64_cb_ret64; jmp rcx (preserves eax!)
        let mut c64 = [0u8; 12];
        c64[0] = 0x48;
        c64[1] = 0xB9;
        c64[2..10].copy_from_slice(&rust_cb_ret64.to_le_bytes());
        c64[10] = 0xFF;
        c64[11] = 0xE1;
        ptr::copy_nonoverlapping(c64.as_ptr(), page.add(0x70), c64.len());

        mprotect(page as *mut c_void, 4096, PROT_READ | PROT_EXEC);
    }

    WOW64_BRIDGE_RETURN32_VA.store(return32_va, Ordering::Release);
    WOW64_CB_RET32_VA.store(cb_ret32_va, Ordering::Release);
    WOW64_BRIDGE_ENTRY32_VA.store(base, Ordering::Release);
    base
}

/// Call a 32-bit x86 `stdcall` 4-arg callback (`WndProc`, `MonitorEnumProc`) from 64-bit Rust.
pub fn call_win32_stdcall4(proc32: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> isize {
    if proc32 == 0 {
        return 0;
    }
    ensure_trampolines();
    let prev = sud_swap(SUD_BLOCK);
    let ret = unsafe { gb_wow64_call_stdcall4_asm(proc32, a0, a1, a2, a3) };
    sud_set(prev);
    ret as isize
}

/// Write a 16-byte 32-bit Heaven's Gate stub at `dst` (living at virtual address `stub_va`).
pub fn write_wow64_stub(dst: &mut [u8], stub_va: u32, bridge_id: u32, arg_bytes: u16) {
    let entry32 = ensure_trampolines();
    if dst.len() < 16 || entry32 == 0 {
        return;
    }
    let rel = entry32.wrapping_sub(stub_va.wrapping_add(15)) as i32;
    dst[0] = 0x68;
    dst[1..5].copy_from_slice(&bridge_id.to_le_bytes());
    dst[5] = 0x68;
    dst[6..10].copy_from_slice(&(arg_bytes as u32).to_le_bytes());
    dst[10] = 0xE9;
    dst[11..15].copy_from_slice(&rel.to_le_bytes());
    dst[15] = 0x90;
}

/* ---------------- Dynamic `< 2 GB` Stub Arena & Low32 Scratch ---------------- */

struct DynamicStubArena {
    base: *mut u8,
    used: usize,
    cap: usize,
    wgl_procs: HashMap<String, u32>,
    scratch_page: *mut u8,
}
unsafe impl Send for DynamicStubArena {}

static STUB_ARENA: Mutex<Option<DynamicStubArena>> = Mutex::new(None);

fn with_arena<R>(f: impl FnOnce(&mut DynamicStubArena) -> R) -> R {
    let mut g = STUB_ARENA.lock().unwrap_or_else(|e| e.into_inner());
    let a = g.get_or_insert_with(|| {
        let base = alloc_low32_pages(65536, 0, PROT_READ | PROT_WRITE | PROT_EXEC)
            .unwrap_or(ptr::null_mut());
        let scratch = alloc_low32_pages(4096, 0, PROT_READ | PROT_WRITE).unwrap_or(ptr::null_mut());
        DynamicStubArena {
            base,
            used: 0,
            cap: if base.is_null() { 0 } else { 65536 },
            wgl_procs: HashMap::new(),
            scratch_page: scratch,
        }
    });
    f(a)
}

pub fn scratch_rect_low32(r: WinRect) -> Option<u32> {
    with_arena(|a| {
        if a.scratch_page.is_null() {
            return None;
        }
        unsafe {
            ptr::write(a.scratch_page as *mut WinRect, r);
        }
        Some(a.scratch_page as u32)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn scratch_create_struct32(
    lp_param: u32,
    h_inst: u32,
    h_menu: u32,
    h_parent: u32,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    name: u32,
    class: u32,
    ex_style: u32,
) -> u32 {
    with_arena(|a| {
        if a.scratch_page.is_null() {
            return 0;
        }
        let dst = unsafe { a.scratch_page.add(64) };
        let fields: [u32; 12] = [
            lp_param,
            h_inst,
            h_menu,
            h_parent,
            cy as u32,
            cx as u32,
            y as u32,
            x as u32,
            style as u32,
            name,
            class,
            ex_style,
        ];
        unsafe {
            for (i, &v) in fields.iter().enumerate() {
                ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
            }
        }
        dst as u32
    })
}

pub fn scratch_window_pos32(
    hwnd: u32,
    insert_after: u32,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> u32 {
    with_arena(|a| {
        if a.scratch_page.is_null() {
            return 0;
        }
        let dst = unsafe { a.scratch_page.add(128) };
        let fields: [u32; 7] = [
            hwnd,
            insert_after,
            x as u32,
            y as u32,
            cx as u32,
            cy as u32,
            flags,
        ];
        unsafe {
            for (i, &v) in fields.iter().enumerate() {
                ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
            }
        }
        dst as u32
    })
}

fn alloc_dynamic_stub(bridge_id: u32, arg_bytes: u16) -> u32 {
    with_arena(|a| {
        if a.base.is_null() || a.used + 16 > a.cap {
            return 0;
        }
        let off = a.used;
        a.used += 16;
        let va = (a.base as u32).wrapping_add(off as u32);
        let slice = unsafe { core::slice::from_raw_parts_mut(a.base.add(off), 16) };
        write_wow64_stub(slice, va, bridge_id, arg_bytes);
        va
    })
}

/* ---------------- Bridge Registry & Action Table ---------------- */

#[derive(Clone, Copy)]
enum SpecialOp {
    RegisterClassExA,
    RegisterClassExW,
    RegisterClassA,
    RegisterClassW,
    GetMessageA,
    GetMessageW,
    PeekMessageA,
    PeekMessageW,
    TranslateMessage,
    DispatchMessageA,
    DispatchMessageW,
    IsDialogMessageA,
    IsDialogMessageW,
    BeginPaint,
    EndPaint,
    MonitorFromPoint,
    WindowFromPoint,
    ChildWindowFromPoint,
    ChildWindowFromPointEx,
    MsgWaitForMultipleObjects,
    MsgWaitForMultipleObjectsEx,
    SendMessageTimeout,
    CreateDIBSection,
    GetObject,
    WsprintfA,
    WsaStartup,
    WsaSelect,
    WsaFdIsSet,
    WsaInetNtoa,
    WsaGetHostByName,
    WsaGetAddrInfoA,
    WsaGetAddrInfoW,
    WsaFreeAddrInfo,
    WsaWaitForMultipleEvents,
    UmdOpenAdapter,
    UmdAdapterCb(u8),
    UmdDeviceCb(u8),
}

#[derive(Clone)]
enum BridgeAction {
    OpenGl {
        name: String,
        sig: GlSig,
    },
    D3dKmt {
        name: String,
    },
    Dpapi {
        name: String,
    },
    SspiCli {
        name: String,
    },
    Win64Forward {
        target: u64,
        nargs: u8,
        sign_mask: u16,
    },
    Special(SpecialOp),
    RetZero,
    RetOne,
}

static BRIDGE_TABLE: Mutex<Vec<(String, BridgeAction)>> = Mutex::new(Vec::new());

fn register_action(label: String, act: BridgeAction) -> u32 {
    let mut g = BRIDGE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let id = g.len() as u32;
    g.push((label, act));
    id
}

/// Resolve a 32-bit OpenGL extension function via `wglGetProcAddress` and return a `< 2 GB`
/// callable x86 `stdcall` Heaven's Gate stub address.
pub fn wgl_get_proc_address_32(name: &str) -> u32 {
    if name.is_empty() {
        return 0;
    }
    let cached = with_arena(|a| a.wgl_procs.get(name).copied());
    if let Some(va) = cached {
        return va;
    }
    let Some(sig) = opengl32::gl_signature(name) else {
        return 0;
    };
    if !matches!(sig, GlSig::Special(_)) && opengl32::lookup_linux_gl_proc(name).is_null() {
        return 0;
    }
    let id = register_action(
        format!("opengl32!{name}"),
        BridgeAction::OpenGl {
            name: name.to_string(),
            sig,
        },
    );
    let stub_va = alloc_dynamic_stub(id, sig.arg_bytes());
    if stub_va != 0 {
        with_arena(|a| {
            a.wgl_procs.insert(name.to_string(), stub_va);
        });
    }
    stub_va
}

/// Return `(nargs, sign_mask)` for known `user32` / `gdi32` / `ws2_32` / `mswsock` / `iphlpapi`
/// exports that can forward directly to Glassbone's existing `extern "win64"` shims.
fn known_win32_sig(dll_lower: &str, sym: ImportSymbol<'_>) -> Option<(u8, u16)> {
    let name = match sym {
        ImportSymbol::Name(s) => s,
        ImportSymbol::Ordinal(ord) if dll_lower == "ws2_32.dll" => match ord {
            1 => "accept",
            2 => "bind",
            3 => "closesocket",
            4 => "connect",
            5 => "getpeername",
            6 => "getsockname",
            7 => "getsockopt",
            8 => "htonl",
            9 => "htons",
            10 => "ioctlsocket",
            11 => "inet_addr",
            12 => "inet_ntoa",
            13 => "listen",
            14 => "ntohl",
            15 => "ntohs",
            16 => "recv",
            17 => "recvfrom",
            18 => "select",
            19 => "send",
            20 => "sendto",
            21 => "setsockopt",
            22 => "shutdown",
            23 => "socket",
            52 => "gethostbyname",
            57 => "gethostname",
            111 => "WSAGetLastError",
            112 => "WSASetLastError",
            115 => "WSAStartup",
            116 => "WSACleanup",
            151 => "__WSAFDIsSet",
            _ => return None,
        },
        _ => return None,
    };

    // sign_mask bit `k` = sign-extend 32-bit arg `k` as `i32` before passing to win64 shim.
    let s = match (dll_lower, name) {
        // USER32
        (
            "user32.dll",
            "GetForegroundWindow"
            | "GetActiveWindow"
            | "GetDesktopWindow"
            | "GetFocus"
            | "GetCapture"
            | "ReleaseCapture"
            | "CloseClipboard"
            | "EmptyClipboard"
            | "GetDoubleClickTime"
            | "GetMessagePos"
            | "GetMessageTime"
            | "GetMessageExtraInfo"
            | "GetCursor"
            | "GetProcessWindowStation"
            | "GetClipboardSequenceNumber"
            | "GetThreadDpiAwarenessContext"
            | "IsProcessDPIAware"
            | "SetProcessDPIAware"
            | "CreatePopupMenu"
            | "GetDialogBaseUnits",
        ) => (0, 0),
        (
            "user32.dll",
            "GetParent"
            | "OpenClipboard"
            | "SetCapture"
            | "MessageBeep"
            | "GetKeyState"
            | "GetAsyncKeyState"
            | "GetKeyboardLayout"
            | "GetKeyboardState"
            | "GetCursorPos"
            | "GetCursorInfo"
            | "VkKeyScanA"
            | "IsIconic"
            | "IsZoomed"
            | "PostQuitMessage"
            | "SetFocus"
            | "SetForegroundWindow"
            | "IsWindow"
            | "IsWindowVisible"
            | "IsWindowEnabled"
            | "IsWindowUnicode"
            | "GetDlgCtrlID"
            | "SetCursor"
            | "ShowCursor"
            | "ClipCursor"
            | "GetClipCursor"
            | "DestroyWindow"
            | "UpdateWindow"
            | "GetDC"
            | "DestroyIcon"
            | "CopyIcon"
            | "DestroyCursor"
            | "DestroyMenu"
            | "CloseDesktop"
            | "GetMenu"
            | "AllowSetForegroundWindow"
            | "GetSystemMetrics"
            | "RegisterWindowMessageA"
            | "RegisterWindowMessageW"
            | "RegisterClipboardFormatA"
            | "RegisterClipboardFormatW"
            | "GetWindowTextLengthA"
            | "GetWindowTextLengthW"
            | "GetClipboardData"
            | "IsClipboardFormatAvailable"
            | "EnumClipboardFormats"
            | "TrackMouseEvent"
            | "FlashWindowEx"
            | "UnhookWindowsHookEx"
            | "UnhookWinEvent"
            | "GetQueueStatus"
            | "SetThreadDpiAwarenessContext"
            | "GetWindowDpiAwarenessContext"
            | "GetAwarenessFromDpiAwarenessContext"
            | "SetProcessDpiAwarenessContext"
            | "EnableNonClientDpiScaling"
            | "GetDpiForWindow"
            | "IsValidDpiAwarenessContext"
            | "User32InitializeImmEntryTable"
            | "SetRectEmpty"
            | "IsRectEmpty"
            | "CharLowerA"
            | "CharLowerW"
            | "CharUpperA"
            | "CharUpperW"
            | "CharNextA"
            | "CharNextW"
            | "IsCharAlphaA"
            | "IsCharAlphaW"
            | "IsCharAlphaNumericA"
            | "IsCharAlphaNumericW"
            | "IsCharLowerA"
            | "IsCharLowerW"
            | "IsCharUpperA"
            | "IsCharUpperW",
        ) => (1, 0),
        (
            "user32.dll",
            "ShowWindow"
            | "ClientToScreen"
            | "ScreenToClient"
            | "InvertRect"
            | "CharLowerBuffA"
            | "CharLowerBuffW"
            | "CharUpperBuffA"
            | "CharUpperBuffW"
            | "CharPrevA"
            | "CharPrevW"
            | "KillTimer"
            | "MapVirtualKeyA"
            | "MapVirtualKeyW"
            | "LoadBitmapA"
            | "LoadBitmapW"
            | "LoadCursorA"
            | "LoadCursorW"
            | "LoadIconA"
            | "LoadIconW"
            | "GetClientRect"
            | "GetWindowRect"
            | "GetWindowPlacement"
            | "ReleaseDC"
            | "UnregisterClassA"
            | "UnregisterClassW"
            | "GetMonitorInfoA"
            | "GetMonitorInfoW"
            | "MonitorFromWindow"
            | "MonitorFromRect"
            | "SetParent"
            | "GetAncestor"
            | "GetWindow"
            | "SetWindowTextA"
            | "SetWindowTextW"
            | "GetWindowThreadProcessId"
            | "EnableWindow"
            | "SetClipboardData"
            | "GetWindowInfo"
            | "ValidateRect"
            | "GetClassWord"
            | "VkKeyScanExA"
            | "FindWindowA"
            | "FindWindowW"
            | "AreDpiAwarenessContextsEqual"
            | "MapDialogRect"
            | "EnumWindows"
            | "ExitWindowsEx"
            | "InitializeTouchInjection"
            | "InjectTouchInput"
            | "RemovePropW"
            | "GetPropW"
            | "GetClassLongPtrA"
            | "GetClassLongA"
            | "GetClassLongW"
            | "WaitForInputIdle"
            | "ChangeDisplaySettingsA"
            | "ChangeDisplaySettingsW"
            | "CopyRect"
            | "EqualRect",
        ) => (2, 0),
        (
            "user32.dll",
            "GetWindowLongA" | "GetWindowLongW" | "GetWindowLongPtrA" | "GetWindowLongPtrW"
            | "EndDialog" | "GetDlgItem" | "IsDlgButtonChecked",
        ) => (2, 0b10), // arg1 signed i32!
        ("user32.dll", "SetCursorPos") => (2, 0b11), // x, y signed i32!
        (
            "user32.dll",
            "FillRect"
            | "SendInput"
            | "EnumDisplaySettingsA"
            | "EnumDisplaySettingsW"
            | "InvalidateRect"
            | "GetUpdateRect"
            | "GetClassNameA"
            | "GetClassNameW"
            | "GetWindowTextA"
            | "GetWindowTextW"
            | "AdjustWindowRect"
            | "OffsetRect"
            | "InflateRect"
            | "PtInRect"
            | "IntersectRect"
            | "UnionRect"
            | "MapVirtualKeyExA"
            | "MapVirtualKeyExW"
            | "SetWindowRgn"
            | "AttachThreadInput"
            | "RegisterRawInputDevices"
            | "GetRegisteredRawInputDevices"
            | "GetRawInputDeviceList"
            | "GetRawInputBuffer"
            | "DeleteMenu"
            | "EnableMenuItem"
            | "CheckMenuItem"
            | "SetPropW"
            | "GetClipboardFormatNameA"
            | "TranslateAcceleratorA"
            | "TranslateAcceleratorW"
            | "SetClassLongPtrA"
            | "SetClassLongA"
            | "SetClassLongW"
            | "EnumChildWindows"
            | "EnumDesktopWindows"
            | "OpenInputDesktop"
            | "GetNextDlgTabItem"
            | "GetNextDlgGroupItem"
            | "CharNextExA",
        ) => (3, 0),
        (
            "user32.dll",
            "SetWindowLongA" | "SetWindowLongW" | "SetWindowLongPtrA" | "SetWindowLongPtrW"
            | "SetDlgItemTextA" | "SetDlgItemTextW" | "CheckDlgButton" | "DefRawInputProc",
        ) => (3, 0b10), // arg1 signed i32!
        (
            "user32.dll",
            "SystemParametersInfoA"
            | "SystemParametersInfoW"
            | "PostMessageA"
            | "PostMessageW"
            | "SendMessageA"
            | "SendMessageW"
            | "SendNotifyMessageA"
            | "PostThreadMessageA"
            | "PostThreadMessageW"
            | "DefWindowProcA"
            | "DefWindowProcW"
            | "DefDlgProcA"
            | "DefDlgProcW"
            | "SetTimer"
            | "MessageBoxA"
            | "MessageBoxW"
            | "LoadStringA"
            | "LoadStringW"
            | "MapWindowPoints"
            | "EnumDisplayDevicesA"
            | "EnumDisplayDevicesW"
            | "CharPrevExA"
            | "EnumDisplaySettingsExA"
            | "EnumDisplaySettingsExW"
            | "EnumDisplayMonitors"
            | "AdjustWindowRectEx"
            | "RedrawWindow"
            | "SetLayeredWindowAttributes"
            | "FindWindowExW"
            | "GetRawInputDeviceInfoA"
            | "GetRawInputDeviceInfoW"
            | "CallNextHookEx"
            | "SetWindowsHookExW"
            | "SetMenuItemInfoW"
            | "GetMenuItemInfoW"
            | "keybd_event"
            | "CreateIconFromResource",
        ) => (4, 0),
        ("user32.dll", "GetDlgItemInt" | "SetDlgItemInt") => (4, 0b10),
        ("user32.dll", "GetDlgItemTextA" | "GetDlgItemTextW") => (4, 0b1010),
        ("user32.dll", "CheckRadioButton") => (4, 0b1110),
        (
            "user32.dll",
            "DrawTextA"
            | "DrawTextW"
            | "CallWindowProcA"
            | "CallWindowProcW"
            | "SetCoalescableTimer"
            | "CreateDialogParamA"
            | "CreateDialogParamW"
            | "CreateDialogIndirectParamA"
            | "CreateDialogIndirectParamW"
            | "DialogBoxParamA"
            | "DialogBoxParamW"
            | "DialogBoxIndirectParamA"
            | "DialogBoxIndirectParamW"
            | "ChangeDisplaySettingsExA"
            | "ChangeDisplaySettingsExW"
            | "InsertMenuW"
            | "AdjustWindowRectExForDpi"
            | "GetUserObjectInformationW"
            | "CopyImage"
            | "SetRect"
            | "GetRawInputData",
        ) => (5, 0),
        ("user32.dll", "SendDlgItemMessageA" | "SendDlgItemMessageW") => (5, 0b10),
        (
            "user32.dll",
            "DrawTextExA"
            | "DrawTextExW"
            | "LoadImageA"
            | "LoadImageW"
            | "MoveWindow"
            | "ToUnicode"
            | "OpenDesktopA"
            | "DwmGetDxSharedSurface",
        ) => (6, 0),
        ("user32.dll", "SetWindowPos") => (7, 0b0011_1110), // insert_after, x, y, cx, cy signed
        ("user32.dll", "ToUnicodeEx" | "CreateIconFromResourceEx") => (7, 0),
        ("user32.dll", "UpdateLayeredWindow") => (9, 0),
        ("user32.dll", "CreateWindowExA" | "CreateWindowExW") => (12, 0b0000_1111_0000), // x,y,w,h signed

        // GDI32
        ("gdi32.dll", "GdiFlush" | "GdiEntry13") => (0, 0),
        (
            "gdi32.dll",
            "GetStockObject"
            | "DeleteObject"
            | "GetPixelFormat"
            | "DeleteDC"
            | "CreateCompatibleDC"
            | "CreateSolidBrush"
            | "CreateFontIndirectA"
            | "CreateFontIndirectW"
            | "SwapBuffers"
            | "CreateRectRgnIndirect"
            | "RemoveFontMemResourceEx"
            | "AddFontResourceA"
            | "RemoveFontResourceA",
        ) => (1, 0),
        (
            "gdi32.dll",
            "ChoosePixelFormat" | "SelectObject" | "SetBkColor" | "SetBkMode" | "SetTextColor"
            | "GetDeviceGammaRamp" | "SetDeviceGammaRamp" | "SelectClipRgn" | "SetMapMode"
            | "GetDeviceCaps" | "GetCurrentObject" | "SetDCBrushColor" | "GetClipBox" | "GetRgnBox"
            | "GetViewportOrgEx" | "SetTextAlign" | "SetStretchBltMode" | "GetTextMetricsA"
            | "GetTextMetricsW" | "RectInRegion",
        ) => (2, 0),
        (
            "gdi32.dll",
            "TranslateCharsetInfo"
            | "SetPixelFormat"
            | "CreatePen"
            | "CreateCompatibleBitmap"
            | "GetObjectA"
            | "GetObjectW"
            | "AddFontResourceExA"
            | "OffsetRgn"
            | "PtInRegion"
            | "Polyline"
            | "GetBitmapBits"
            | "GetICMProfileW",
        ) => (3, 0),
        (
            "gdi32.dll",
            "DescribePixelFormat"
            | "OffsetViewportOrgEx"
            | "SetViewportOrgEx"
            | "CreateRectRgn"
            | "SetBrushOrgEx"
            | "MoveToEx"
            | "SetPixel"
            | "GetTextExtentPoint32A"
            | "GetTextExtentPoint32W"
            | "CombineRgn"
            | "GetCharABCWidthsW"
            | "AddFontMemResourceEx"
            | "CreateDCW"
            | "CreateDCA"
            | "CreateICW"
            | "CreateICA",
        ) => (4, 0),
        ("gdi32.dll", "CreateBitmap" | "Rectangle" | "SetRectRgn" | "TextOutA" | "TextOutW") => {
            (5, 0)
        }
        ("gdi32.dll", "GetDIBits") => (7, 0),
        ("gdi32.dll", "ExtTextOutA" | "ExtTextOutW") => (8, 0),
        ("gdi32.dll", "BitBlt") => (9, 0),
        ("gdi32.dll", "StretchBlt" | "GdiAlphaBlend" | "GdiTransparentBlt") => (11, 0),
        ("gdi32.dll", "SetDIBitsToDevice") => (12, 0),
        ("gdi32.dll", "StretchDIBits") => (13, 0),
        ("gdi32.dll", "CreateFontA" | "CreateFontW") => (14, 0),

        // WS2_32
        ("ws2_32.dll", "WSACleanup" | "WSAGetLastError" | "WSACreateEvent") => (0, 0),
        (
            "ws2_32.dll",
            "WSACancelAsyncRequest"
            | "closesocket"
            | "htons"
            | "htonl"
            | "ntohs"
            | "ntohl"
            | "inet_addr"
            | "WSASetLastError"
            | "WSACloseEvent"
            | "WSASetEvent"
            | "WSAResetEvent"
            | "freeaddrinfo"
            | "FreeAddrInfoW"
            | "FreeAddrInfoEx"
            | "FreeAddrInfoExW",
        ) => (1, 0),
        ("ws2_32.dll", "listen" | "shutdown" | "gethostname" | "GetHostNameW") => (2, 0),
        (
            "ws2_32.dll",
            "accept"
            | "bind"
            | "connect"
            | "getsockname"
            | "getpeername"
            | "socket"
            | "ioctlsocket"
            | "WSAEventSelect"
            | "WSAEnumNetworkEvents"
            | "WSAPoll",
        ) => (3, 0),
        ("ws2_32.dll", "send" | "recv" | "inet_ntop" | "getaddrinfo" | "GetAddrInfoW") => (4, 0),
        (
            "ws2_32.dll",
            "setsockopt" | "getsockopt" | "WSAWaitForMultipleEvents" | "WSAGetOverlappedResult",
        ) => (5, 0),
        ("ws2_32.dll", "sendto" | "recvfrom" | "WSASocketA" | "WSASocketW") => (6, 0),
        ("ws2_32.dll", "WSASend" | "WSARecv") => (7, 0),
        ("ws2_32.dll", "WSASendTo" | "WSARecvFrom" | "WSAIoctl") => (9, 0),
        ("ws2_32.dll", "WSAAsyncGetHostByName") => (5, 0),
        // IPHLPAPI / MSWSOCK
        ("iphlpapi.dll", "FreeMibTable") => (1, 0),
        (
            "iphlpapi.dll",
            "GetBestInterface" | "GetBestInterfaceEx" | "GetIfTable2" | "NotifyAddrChange",
        ) => (2, 0),
        (
            "iphlpapi.dll",
            "GetAdaptersInfo" | "GetIfTable" | "GetTcpTable" | "GetTcpTable2" | "GetBestRoute",
        ) => (3, 0),
        ("iphlpapi.dll", "GetAdaptersAddresses") => (5, 0),
        ("iphlpapi.dll", "GetExtendedTcpTable") => (6, 0),
        _ => return None,
    };
    Some(s)
}

/// Register a PE32 hardware-bridge DLL export and return `(bridge_id, arg_bytes)`.
pub fn register_pe32_export(
    dll_name: &str,
    sym: ImportSymbol<'_>,
    fallback_arg_bytes: u16,
) -> (u32, u16) {
    let lower = dll_name.to_ascii_lowercase();
    let label = match sym {
        ImportSymbol::Name(s) => format!("{lower}!{s}"),
        ImportSymbol::Ordinal(o) => format!("{lower}!#{o}"),
    };

    // 1. OpenGL32.dll -> native Mesa EGL OpenGL 4.3 bridge
    if lower == "opengl32.dll" {
        if let ImportSymbol::Name(name) = sym
            && let Some(sig) = opengl32::gl_signature(name)
        {
            let id = register_action(
                label,
                BridgeAction::OpenGl {
                    name: name.to_string(),
                    sig,
                },
            );
            return (id, sig.arg_bytes());
        }
        return (
            register_action(label, BridgeAction::RetZero),
            fallback_arg_bytes,
        );
    }

    // 1b. GDI32 WDDM D3DKMT* kernel ABI -> Glassbone WDDM kernel bridge
    if lower == "gdi32.dll"
        && let ImportSymbol::Name(name) = sym
        && name.starts_with("D3DKMT")
    {
        let ab = if fallback_arg_bytes != 0 {
            fallback_arg_bytes
        } else {
            4
        };
        let id = register_action(
            label,
            BridgeAction::D3dKmt {
                name: name.to_string(),
            },
        );
        return (id, ab);
    }

    // 1c. Glassbone clean-room WDDM User-Mode Display Driver (glassbone_umd32.dll)
    if lower == "glassbone_umd32.dll"
        && let ImportSymbol::Name(name) = sym
    {
        if name == "OpenAdapter" {
            return (
                register_action(label, BridgeAction::Special(SpecialOp::UmdOpenAdapter)),
                4,
            );
        }
        return (register_action(label, BridgeAction::RetZero), 4);
    }

    // 1d. Clean-room DPAPI LSASS RPC boundary (SysWOW64\dpapi.dll)
    if lower == "dpapi.dll"
        && let ImportSymbol::Name(name) = sym
    {
        let ab = match name {
            "CryptProtectDataNoUI" | "CryptUnprotectDataNoUI" => 36,
            "CryptProtectMemory" | "CryptUnprotectMemory" => 12,
            "CryptUpdateProtectedState" | "iCryptIdentifyProtection" => 20,
            "CryptResetMachineCredentials" => 4,
            _ => fallback_arg_bytes,
        };
        return (
            register_action(
                label,
                BridgeAction::Dpapi {
                    name: name.to_string(),
                },
            ),
            ab,
        );
    }

    // 1e. Clean-room SSPI / Schannel LSASS RPC boundary (SysWOW64\sspicli.dll)
    if lower == "sspicli.dll"
        && let ImportSymbol::Name(name) = sym
    {
        let ab = crate::sspicli::sspicli_stdcall_arg_bytes(name).unwrap_or(fallback_arg_bytes);
        return (
            register_action(
                label,
                BridgeAction::SspiCli {
                    name: name.to_string(),
                },
            ),
            ab,
        );
    }

    // 2. Special 32-bit struct-adapting or pointer-returning APIs
    let name_opt = match sym {
        ImportSymbol::Name(s) => Some(s),
        ImportSymbol::Ordinal(12) if lower == "ws2_32.dll" => Some("inet_ntoa"),
        ImportSymbol::Ordinal(18) if lower == "ws2_32.dll" => Some("select"),
        ImportSymbol::Ordinal(52) if lower == "ws2_32.dll" => Some("gethostbyname"),
        ImportSymbol::Ordinal(115) if lower == "ws2_32.dll" => Some("WSAStartup"),
        ImportSymbol::Ordinal(151) if lower == "ws2_32.dll" => Some("__WSAFDIsSet"),
        _ => None,
    };
    if let Some(name) = name_opt {
        let special: Option<(SpecialOp, u16)> = match (lower.as_str(), name) {
            ("user32.dll", "RegisterClassExA") => Some((SpecialOp::RegisterClassExA, 4)),
            ("user32.dll", "RegisterClassExW") => Some((SpecialOp::RegisterClassExW, 4)),
            ("user32.dll", "RegisterClassA") => Some((SpecialOp::RegisterClassA, 4)),
            ("user32.dll", "RegisterClassW") => Some((SpecialOp::RegisterClassW, 4)),
            ("user32.dll", "GetMessageA") => Some((SpecialOp::GetMessageA, 16)),
            ("user32.dll", "GetMessageW") => Some((SpecialOp::GetMessageW, 16)),
            ("user32.dll", "PeekMessageA") => Some((SpecialOp::PeekMessageA, 20)),
            ("user32.dll", "PeekMessageW") => Some((SpecialOp::PeekMessageW, 20)),
            ("user32.dll", "TranslateMessage") => Some((SpecialOp::TranslateMessage, 4)),
            ("user32.dll", "DispatchMessageA") => Some((SpecialOp::DispatchMessageA, 4)),
            ("user32.dll", "DispatchMessageW") => Some((SpecialOp::DispatchMessageW, 4)),
            ("user32.dll", "IsDialogMessageA") => Some((SpecialOp::IsDialogMessageA, 8)),
            ("user32.dll", "IsDialogMessageW") => Some((SpecialOp::IsDialogMessageW, 8)),
            ("user32.dll", "BeginPaint") => Some((SpecialOp::BeginPaint, 8)),
            ("user32.dll", "EndPaint") => Some((SpecialOp::EndPaint, 8)),
            ("user32.dll", "MonitorFromPoint") => Some((SpecialOp::MonitorFromPoint, 12)),
            ("user32.dll", "WindowFromPoint") => Some((SpecialOp::WindowFromPoint, 8)),
            ("user32.dll", "ChildWindowFromPoint") => Some((SpecialOp::ChildWindowFromPoint, 12)),
            ("user32.dll", "ChildWindowFromPointEx") => {
                Some((SpecialOp::ChildWindowFromPointEx, 16))
            }
            ("user32.dll", "MsgWaitForMultipleObjects") => {
                Some((SpecialOp::MsgWaitForMultipleObjects, 20))
            }
            ("user32.dll", "MsgWaitForMultipleObjectsEx") => {
                Some((SpecialOp::MsgWaitForMultipleObjectsEx, 20))
            }
            ("user32.dll", "SendMessageTimeoutA" | "SendMessageTimeoutW") => {
                Some((SpecialOp::SendMessageTimeout, 28))
            }
            // cdecl: caller cleans stack -> arg_bytes = 0!
            ("user32.dll", "wsprintfA") => Some((SpecialOp::WsprintfA, 0)),
            ("gdi32.dll", "CreateDIBSection") => Some((SpecialOp::CreateDIBSection, 24)),
            ("gdi32.dll", "GetObjectA" | "GetObjectW") => Some((SpecialOp::GetObject, 12)),
            ("ws2_32.dll", "WSAStartup") => Some((SpecialOp::WsaStartup, 8)),
            ("ws2_32.dll", "select") => Some((SpecialOp::WsaSelect, 20)),
            ("ws2_32.dll", "__WSAFDIsSet") => Some((SpecialOp::WsaFdIsSet, 8)),
            ("ws2_32.dll", "inet_ntoa") => Some((SpecialOp::WsaInetNtoa, 4)),
            ("ws2_32.dll", "gethostbyname") => Some((SpecialOp::WsaGetHostByName, 4)),
            ("ws2_32.dll", "getaddrinfo") => Some((SpecialOp::WsaGetAddrInfoA, 16)),
            ("ws2_32.dll", "GetAddrInfoW") => Some((SpecialOp::WsaGetAddrInfoW, 16)),
            ("ws2_32.dll", "freeaddrinfo" | "FreeAddrInfoW") => {
                Some((SpecialOp::WsaFreeAddrInfo, 4))
            }
            ("ws2_32.dll", "WSAWaitForMultipleEvents") => {
                Some((SpecialOp::WsaWaitForMultipleEvents, 20))
            }
            _ => None,
        };
        if let Some((op, ab)) = special {
            return (register_action(label, BridgeAction::Special(op)), ab);
        }
    }

    // 3. Direct forwarding to existing pure-Rust `extern "win64"` shims
    let target = ws2::resolve_ws2_shim(dll_name, sym).or_else(|| match sym {
        ImportSymbol::Name(s) => user32::resolve_user32_shim(dll_name, s)
            .or_else(|| gdi32::resolve_gdi32_shim(dll_name, s)),
        _ => None,
    });
    if let Some(t) = target
        && let Some((nargs, sign_mask)) = known_win32_sig(&lower, sym)
    {
        let id = register_action(
            label,
            BridgeAction::Win64Forward {
                target: t,
                nargs,
                sign_mask,
            },
        );
        return (id, (nargs as u16) * 4);
    }

    // 4. Safe fallback using original Microsoft PE32 epilogue `arg_bytes`
    let act = if let Some((nargs, _)) = known_win32_sig(&lower, sym) {
        return (
            register_action(label, BridgeAction::RetZero),
            (nargs as u16) * 4,
        );
    } else if matches!(name_opt, Some("WSAAsyncGetHostByName")) {
        BridgeAction::RetOne
    } else {
        BridgeAction::RetZero
    };
    (register_action(label, act), fallback_arg_bytes)
}

/* ---------------- Special 32-bit Struct Adapters ---------------- */

#[repr(C)]
struct WndClassEx32 {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: u32,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: u32,
    h_icon: u32,
    h_cursor: u32,
    hbr_background: u32,
    lpsz_menu_name: u32,
    lpsz_class_name: u32,
    h_icon_sm: u32,
}

#[repr(C)]
struct WndClass32 {
    style: u32,
    lpfn_wnd_proc: u32,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: u32,
    h_icon: u32,
    h_cursor: u32,
    hbr_background: u32,
    lpsz_menu_name: u32,
    lpsz_class_name: u32,
}

#[repr(C)]
struct WndClassEx64 {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u8,
    lpsz_class_name: *const u8,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Msg32 {
    hwnd: u32,
    message: u32,
    wparam: u32,
    lparam: i32,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Msg64 {
    hwnd: *mut c_void,
    message: u32,
    _pad0: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
    _pad1: u32,
}

#[repr(C)]
struct PaintStruct32 {
    hdc: u32,
    f_erase: i32,
    rc_paint: WinRect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct PaintStruct64 {
    hdc: *mut c_void,
    f_erase: i32,
    rc_paint: WinRect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct FdSet32 {
    fd_count: u32,
    fd_array: [u32; 64],
}

#[repr(C)]
struct FdSet64 {
    fd_count: u32,
    _pad: u32,
    fd_array: [u64; 64],
}

unsafe fn call_win64_raw(target: u64, a: &[usize]) -> u64 {
    unsafe {
        match a.len() {
            0 => core::mem::transmute::<u64, extern "win64" fn() -> usize>(target)() as u64,
            1 => {
                core::mem::transmute::<u64, extern "win64" fn(usize) -> usize>(target)(a[0]) as u64
            }
            2 => core::mem::transmute::<u64, extern "win64" fn(usize, usize) -> usize>(target)(
                a[0], a[1],
            ) as u64,
            3 => core::mem::transmute::<u64, extern "win64" fn(usize, usize, usize) -> usize>(
                target,
            )(a[0], a[1], a[2]) as u64,
            4 => {
                core::mem::transmute::<u64, extern "win64" fn(usize, usize, usize, usize) -> usize>(
                    target,
                )(a[0], a[1], a[2], a[3]) as u64
            }
            5 => core::mem::transmute::<
                u64,
                extern "win64" fn(usize, usize, usize, usize, usize) -> usize,
            >(target)(a[0], a[1], a[2], a[3], a[4]) as u64,
            6 => core::mem::transmute::<
                u64,
                extern "win64" fn(usize, usize, usize, usize, usize, usize) -> usize,
            >(target)(a[0], a[1], a[2], a[3], a[4], a[5]) as u64,
            7 => core::mem::transmute::<
                u64,
                extern "win64" fn(usize, usize, usize, usize, usize, usize, usize) -> usize,
            >(target)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]) as u64,
            8 => core::mem::transmute::<
                u64,
                extern "win64" fn(usize, usize, usize, usize, usize, usize, usize, usize) -> usize,
            >(target)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]) as u64,
            9 => core::mem::transmute::<
                u64,
                extern "win64" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(target)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]) as u64,
            11 => core::mem::transmute::<
                u64,
                extern "win64" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(target)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10],
            ) as u64,
            12 => core::mem::transmute::<
                u64,
                extern "win64" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(target)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            ) as u64,
            13 => core::mem::transmute::<
                u64,
                extern "win64" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(target)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
            ) as u64,
            14 => core::mem::transmute::<
                u64,
                extern "win64" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize,
            >(target)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
                a[13],
            ) as u64,
            _ => 0,
        }
    }
}

unsafe fn run_wsprintf_a(args: *const u32) -> u64 {
    let dst = unsafe { *args as *mut u8 };
    let fmt_ptr = unsafe { *args.add(1) as *const u8 };
    if dst.is_null() || fmt_ptr.is_null() {
        return 0;
    }
    let fmt = unsafe { read_ansi_cstr(fmt_ptr, 1024) };
    let bytes = fmt.as_bytes();
    let mut out = Vec::<u8>::with_capacity(bytes.len() + 64);
    let mut i = 0usize;
    let mut arg_i = 2usize;
    while i < bytes.len() && out.len() < 1023 {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let mut zero_pad = false;
        if bytes[i] == b'0' {
            zero_pad = true;
            i += 1;
        }
        let mut width = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            width = width * 10 + (bytes[i] - b'0') as usize;
            i += 1;
        }
        // Skip length modifiers ('l', 'h', 'I')
        while i < bytes.len() && matches!(bytes[i], b'l' | b'h' | b'I') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let v = unsafe { *args.add(arg_i) };
        arg_i += 1;
        let formatted = match spec {
            b'd' | b'i' => {
                let s = format!("{}", v as i32);
                if width > s.len() {
                    let pad = if zero_pad { '0' } else { ' ' };
                    format!("{}{}", pad.to_string().repeat(width - s.len()), s)
                } else {
                    s
                }
            }
            b'u' => {
                let s = format!("{v}");
                if width > s.len() {
                    let pad = if zero_pad { '0' } else { ' ' };
                    format!("{}{}", pad.to_string().repeat(width - s.len()), s)
                } else {
                    s
                }
            }
            b'x' | b'p' => {
                let s = format!("{v:x}");
                if width > s.len() {
                    let pad = if zero_pad { '0' } else { ' ' };
                    format!("{}{}", pad.to_string().repeat(width - s.len()), s)
                } else {
                    s
                }
            }
            b'X' => {
                let s = format!("{v:X}");
                if width > s.len() {
                    let pad = if zero_pad { '0' } else { ' ' };
                    format!("{}{}", pad.to_string().repeat(width - s.len()), s)
                } else {
                    s
                }
            }
            b'c' => ((v & 0xFF) as u8 as char).to_string(),
            b's' => {
                if v == 0 {
                    "(null)".to_string()
                } else {
                    unsafe { read_ansi_cstr(v as usize as *const u8, 1024) }
                }
            }
            _ => String::new(),
        };
        for &b in formatted.as_bytes() {
            if out.len() < 1023 {
                out.push(b);
            }
        }
    }
    let n = out.len();
    unsafe {
        ptr::copy_nonoverlapping(out.as_ptr(), dst, n);
        *dst.add(n) = 0;
    }
    n as u64
}

static ADDRINFO32_PAGES: Mutex<Option<std::collections::HashSet<u32>>> = Mutex::new(None);

unsafe fn read_utf16_cstr32(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    for i in 0..max_chars {
        let u = unsafe { *ptr.add(i) };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

unsafe fn dispatch_special(op: SpecialOp, args: *const u32) -> u64 {
    let u = |i: usize| -> u32 { unsafe { *args.add(i) } };
    let a = |i: usize| -> usize { unsafe { *args.add(i) as usize } };

    match op {
        SpecialOp::RegisterClassExA | SpecialOp::RegisterClassExW => {
            let p32 = a(0) as *const WndClassEx32;
            if p32.is_null() {
                return 0;
            }
            let r = unsafe { &*p32 };
            let wc64 = WndClassEx64 {
                cb_size: core::mem::size_of::<WndClassEx64>() as u32,
                style: r.style,
                lpfn_wnd_proc: r.lpfn_wnd_proc as usize,
                cb_cls_extra: r.cb_cls_extra,
                cb_wnd_extra: r.cb_wnd_extra,
                h_instance: r.h_instance as usize as *mut c_void,
                h_icon: r.h_icon as usize as *mut c_void,
                h_cursor: r.h_cursor as usize as *mut c_void,
                hbr_background: r.hbr_background as usize as *mut c_void,
                lpsz_menu_name: r.lpsz_menu_name as usize as *const u8,
                lpsz_class_name: r.lpsz_class_name as usize as *const u8,
                h_icon_sm: r.h_icon_sm as usize as *mut c_void,
            };
            let sym = if matches!(op, SpecialOp::RegisterClassExA) {
                "RegisterClassExA"
            } else {
                "RegisterClassExW"
            };
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", sym) {
                unsafe { call_win64_raw(t, &[&wc64 as *const WndClassEx64 as usize]) }
            } else {
                0
            }
        }
        SpecialOp::RegisterClassA | SpecialOp::RegisterClassW => {
            let p32 = a(0) as *const WndClass32;
            if p32.is_null() {
                return 0;
            }
            let r = unsafe { &*p32 };
            let wc64 = WndClassEx64 {
                cb_size: core::mem::size_of::<WndClassEx64>() as u32,
                style: r.style,
                lpfn_wnd_proc: r.lpfn_wnd_proc as usize,
                cb_cls_extra: r.cb_cls_extra,
                cb_wnd_extra: r.cb_wnd_extra,
                h_instance: r.h_instance as usize as *mut c_void,
                h_icon: r.h_icon as usize as *mut c_void,
                h_cursor: r.h_cursor as usize as *mut c_void,
                hbr_background: r.hbr_background as usize as *mut c_void,
                lpsz_menu_name: r.lpsz_menu_name as usize as *const u8,
                lpsz_class_name: r.lpsz_class_name as usize as *const u8,
                h_icon_sm: ptr::null_mut(),
            };
            let sym = if matches!(op, SpecialOp::RegisterClassA) {
                "RegisterClassExA"
            } else {
                "RegisterClassExW"
            };
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", sym) {
                unsafe { call_win64_raw(t, &[&wc64 as *const WndClassEx64 as usize]) }
            } else {
                0
            }
        }
        SpecialOp::GetMessageA | SpecialOp::GetMessageW => {
            let p32 = a(0) as *mut Msg32;
            let mut m64 = Msg64 {
                hwnd: ptr::null_mut(),
                message: 0,
                _pad0: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            };
            let Some(t) = user32::resolve_user32_shim("USER32.dll", "GetMessageW") else {
                return 0;
            };
            let ret =
                unsafe { call_win64_raw(t, &[&mut m64 as *mut Msg64 as usize, a(1), a(2), a(3)]) };
            if !p32.is_null() {
                unsafe {
                    *p32 = Msg32 {
                        hwnd: m64.hwnd as u32,
                        message: m64.message,
                        wparam: m64.wparam as u32,
                        lparam: m64.lparam as i32,
                        time: m64.time,
                        pt_x: m64.pt_x,
                        pt_y: m64.pt_y,
                    };
                }
            }
            ret
        }
        SpecialOp::PeekMessageA | SpecialOp::PeekMessageW => {
            let p32 = a(0) as *mut Msg32;
            let mut m64 = Msg64 {
                hwnd: ptr::null_mut(),
                message: 0,
                _pad0: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                _pad1: 0,
            };
            let Some(t) = user32::resolve_user32_shim("USER32.dll", "PeekMessageW") else {
                return 0;
            };
            let ret = unsafe {
                call_win64_raw(
                    t,
                    &[&mut m64 as *mut Msg64 as usize, a(1), a(2), a(3), a(4)],
                )
            };
            if ret != 0 && !p32.is_null() {
                unsafe {
                    *p32 = Msg32 {
                        hwnd: m64.hwnd as u32,
                        message: m64.message,
                        wparam: m64.wparam as u32,
                        lparam: m64.lparam as i32,
                        time: m64.time,
                        pt_x: m64.pt_x,
                        pt_y: m64.pt_y,
                    };
                }
            }
            ret
        }
        SpecialOp::TranslateMessage | SpecialOp::DispatchMessageA | SpecialOp::DispatchMessageW => {
            let p32 = a(0) as *const Msg32;
            if p32.is_null() {
                return 0;
            }
            let r = unsafe { *p32 };
            let m64 = Msg64 {
                hwnd: r.hwnd as usize as *mut c_void,
                message: r.message,
                _pad0: 0,
                wparam: r.wparam as usize,
                lparam: r.lparam as isize,
                time: r.time,
                pt_x: r.pt_x,
                pt_y: r.pt_y,
                _pad1: 0,
            };
            let sym = if matches!(op, SpecialOp::TranslateMessage) {
                "TranslateMessage"
            } else {
                "DispatchMessageW"
            };
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", sym) {
                unsafe { call_win64_raw(t, &[&m64 as *const Msg64 as usize]) }
            } else {
                0
            }
        }
        SpecialOp::IsDialogMessageA | SpecialOp::IsDialogMessageW => {
            let p32 = a(1) as *const Msg32;
            if p32.is_null() {
                return 0;
            }
            let r = unsafe { *p32 };
            let m64 = Msg64 {
                hwnd: r.hwnd as usize as *mut c_void,
                message: r.message,
                _pad0: 0,
                wparam: r.wparam as usize,
                lparam: r.lparam as isize,
                time: r.time,
                pt_x: r.pt_x,
                pt_y: r.pt_y,
                _pad1: 0,
            };
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", "IsDialogMessageW") {
                unsafe { call_win64_raw(t, &[a(0), &m64 as *const Msg64 as usize]) }
            } else {
                0
            }
        }
        SpecialOp::BeginPaint => {
            let p32 = a(1) as *mut PaintStruct32;
            let mut ps64 = PaintStruct64 {
                hdc: ptr::null_mut(),
                f_erase: 0,
                rc_paint: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                f_restore: 0,
                f_inc_update: 0,
                rgb_reserved: [0; 32],
            };
            let Some(t) = user32::resolve_user32_shim("USER32.dll", "BeginPaint") else {
                return 0;
            };
            let ret =
                unsafe { call_win64_raw(t, &[a(0), &mut ps64 as *mut PaintStruct64 as usize]) };
            if !p32.is_null() {
                unsafe {
                    (*p32).hdc = ps64.hdc as u32;
                    (*p32).f_erase = ps64.f_erase;
                    (*p32).rc_paint = ps64.rc_paint;
                    (*p32).f_restore = ps64.f_restore;
                    (*p32).f_inc_update = ps64.f_inc_update;
                }
            }
            ret
        }
        SpecialOp::EndPaint => {
            let Some(t) = user32::resolve_user32_shim("USER32.dll", "EndPaint") else {
                return 1;
            };
            let mut ps64 = PaintStruct64 {
                hdc: a(0) as *mut c_void,
                f_erase: 0,
                rc_paint: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                f_restore: 0,
                f_inc_update: 0,
                rgb_reserved: [0; 32],
            };
            unsafe { call_win64_raw(t, &[a(0), &mut ps64 as *mut PaintStruct64 as usize]) }
        }
        SpecialOp::MonitorFromPoint => {
            let packed = (u(0) as u64) | (u(1) as u64).wrapping_shl(32);
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", "MonitorFromPoint") {
                unsafe { call_win64_raw(t, &[packed as usize, a(2)]) }
            } else {
                0x3000_0001
            }
        }
        SpecialOp::WindowFromPoint => {
            let packed = (u(0) as u64) | (u(1) as u64).wrapping_shl(32);
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", "WindowFromPoint") {
                unsafe { call_win64_raw(t, &[packed as usize]) }
            } else {
                0
            }
        }
        SpecialOp::ChildWindowFromPoint | SpecialOp::ChildWindowFromPointEx => {
            let packed = (u(1) as u64) | (u(2) as u64).wrapping_shl(32);
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", "ChildWindowFromPoint") {
                unsafe { call_win64_raw(t, &[a(0), packed as usize]) }
            } else {
                a(0) as u64
            }
        }
        SpecialOp::MsgWaitForMultipleObjects | SpecialOp::MsgWaitForMultipleObjectsEx => {
            let count = (u(0) as usize).min(64);
            let src = a(1) as *const u32;
            let mut wide = [0usize; 64];
            if !src.is_null() {
                for (i, slot) in wide.iter_mut().enumerate().take(count) {
                    *slot = unsafe { *src.add(i) as usize };
                }
            }
            let ptr_arg = if count > 0 && !src.is_null() {
                wide.as_ptr() as usize
            } else {
                0
            };
            let sym = if matches!(op, SpecialOp::MsgWaitForMultipleObjects) {
                "MsgWaitForMultipleObjects"
            } else {
                "MsgWaitForMultipleObjectsEx"
            };
            if let Some(t) = user32::resolve_user32_shim("USER32.dll", sym) {
                unsafe { call_win64_raw(t, &[count, ptr_arg, a(2), a(3), a(4)]) }
            } else {
                0
            }
        }
        SpecialOp::SendMessageTimeout => {
            let mut res64 = 0usize;
            let Some(t) = user32::resolve_user32_shim("USER32.dll", "SendMessageTimeoutW") else {
                return 0;
            };
            let ret = unsafe {
                call_win64_raw(
                    t,
                    &[
                        a(0),
                        a(1),
                        a(2),
                        a(3),
                        a(4),
                        a(5),
                        &mut res64 as *mut usize as usize,
                    ],
                )
            };
            let out32 = a(6) as *mut u32;
            if !out32.is_null() {
                unsafe { *out32 = res64 as u32 };
            }
            ret
        }
        SpecialOp::CreateDIBSection => {
            let mut bits64: *mut c_void = ptr::null_mut();
            let Some(t) = gdi32::resolve_gdi32_shim("GDI32.dll", "CreateDIBSection") else {
                return 0;
            };
            let ret = unsafe {
                call_win64_raw(
                    t,
                    &[
                        a(0),
                        a(1),
                        a(2),
                        &mut bits64 as *mut *mut c_void as usize,
                        a(4),
                        a(5),
                    ],
                )
            };
            let ppv32 = a(3) as *mut u32;
            if !ppv32.is_null() {
                unsafe { *ppv32 = bits64 as u32 };
            }
            ret
        }
        SpecialOp::GetObject => {
            let h = a(0) as *mut c_void;
            let cb = u(1) as i32;
            let dst = a(2) as *mut u8;
            if let Some(gdi32::GdiObject::Bitmap { w, h: bh, bits, .. }) = gdi32::lookup_obj(h) {
                if dst.is_null() {
                    return 24;
                }
                if cb >= 24 {
                    unsafe {
                        ptr::write_bytes(dst, 0, 24);
                        ptr::copy_nonoverlapping((w as i32).to_le_bytes().as_ptr(), dst.add(4), 4);
                        ptr::copy_nonoverlapping((bh as i32).to_le_bytes().as_ptr(), dst.add(8), 4);
                        ptr::copy_nonoverlapping(
                            ((w * 4) as i32).to_le_bytes().as_ptr(),
                            dst.add(12),
                            4,
                        );
                        ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), dst.add(16), 2);
                        ptr::copy_nonoverlapping(32u16.to_le_bytes().as_ptr(), dst.add(18), 2);
                        ptr::copy_nonoverlapping(
                            (bits as u32).to_le_bytes().as_ptr(),
                            dst.add(20),
                            4,
                        );
                    }
                    return 24;
                }
            }
            if let Some(t) = gdi32::resolve_gdi32_shim("GDI32.dll", "GetObjectW") {
                unsafe { call_win64_raw(t, &[a(0), a(1), a(2)]) }
            } else {
                0
            }
        }
        SpecialOp::WsprintfA => unsafe { run_wsprintf_a(args) },
        SpecialOp::WsaStartup => {
            let ver = u(0) as u16;
            let out = a(1) as *mut u8;
            if !out.is_null() {
                unsafe {
                    ptr::write_bytes(out, 0, 400);
                    ptr::copy_nonoverlapping(ver.to_le_bytes().as_ptr(), out, 2);
                    ptr::copy_nonoverlapping(0x0202u16.to_le_bytes().as_ptr(), out.add(2), 2);
                    let desc = b"Glassbone WinSock 2.2\0";
                    ptr::copy_nonoverlapping(desc.as_ptr(), out.add(4), desc.len());
                    let stat = b"Running\0";
                    ptr::copy_nonoverlapping(stat.as_ptr(), out.add(261), stat.len());
                    ptr::copy_nonoverlapping(32767u16.to_le_bytes().as_ptr(), out.add(388), 2);
                    ptr::copy_nonoverlapping(65467u16.to_le_bytes().as_ptr(), out.add(390), 2);
                }
            }
            0
        }
        SpecialOp::WsaSelect => {
            let mut r64 = FdSet64 {
                fd_count: 0,
                _pad: 0,
                fd_array: [0; 64],
            };
            let mut w64 = FdSet64 {
                fd_count: 0,
                _pad: 0,
                fd_array: [0; 64],
            };
            let mut e64 = FdSet64 {
                fd_count: 0,
                _pad: 0,
                fd_array: [0; 64],
            };
            let load32 = |p: usize, dst: &mut FdSet64| -> usize {
                if p == 0 {
                    return 0;
                }
                let s = unsafe { &*(p as *const FdSet32) };
                let n = (s.fd_count as usize).min(64);
                dst.fd_count = n as u32;
                for i in 0..n {
                    dst.fd_array[i] = s.fd_array[i] as u64;
                }
                dst as *mut FdSet64 as usize
            };
            let store32 = |p: usize, src: &FdSet64| {
                if p == 0 {
                    return;
                }
                let d = unsafe { &mut *(p as *mut FdSet32) };
                let n = (src.fd_count as usize).min(64);
                d.fd_count = n as u32;
                for i in 0..n {
                    d.fd_array[i] = src.fd_array[i] as u32;
                }
            };
            let rp = load32(a(1), &mut r64);
            let wp = load32(a(2), &mut w64);
            let ep = load32(a(3), &mut e64);
            let Some(t) = ws2::resolve_ws2_shim("WS2_32.dll", ImportSymbol::Name("select")) else {
                return 0;
            };
            let ret = unsafe { call_win64_raw(t, &[a(0), rp, wp, ep, a(4)]) };
            store32(a(1), &r64);
            store32(a(2), &w64);
            store32(a(3), &e64);
            ret
        }
        SpecialOp::WsaFdIsSet => {
            let sock = u(0);
            let p = a(1) as *const FdSet32;
            if p.is_null() {
                return 0;
            }
            let s = unsafe { &*p };
            let n = (s.fd_count as usize).min(64);
            for &fd in s.fd_array.iter().take(n) {
                if fd == sock {
                    return 1;
                }
            }
            0
        }
        SpecialOp::WsaInetNtoa => {
            let ip = u(0).to_le_bytes();
            let txt = format!("{}.{}.{}.{}\0", ip[0], ip[1], ip[2], ip[3]);
            with_arena(|ar| {
                if ar.scratch_page.is_null() {
                    return 0;
                }
                let dst = unsafe { ar.scratch_page.add(256) };
                unsafe { ptr::copy_nonoverlapping(txt.as_ptr(), dst, txt.len()) };
                dst as u32 as u64
            })
        }
        SpecialOp::WsaGetHostByName => {
            let name_ptr = a(0) as *const u8;
            if name_ptr.is_null() {
                return 0;
            }
            let host = unsafe { read_ansi_cstr(name_ptr, 256) };
            let ipv4 = format!("{host}:80")
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| {
                    it.find_map(|sa| match sa {
                        std::net::SocketAddr::V4(v4) => Some(v4.ip().octets()),
                        _ => None,
                    })
                });
            let Some(octets) = ipv4 else {
                return 0;
            };
            with_arena(|ar| {
                if ar.scratch_page.is_null() {
                    return 0;
                }
                // Layout inside scratch_page + 512:
                // +0   hostent32 (20 bytes): h_name(u32), h_aliases(u32), h_addrtype(i16=2), h_length(i16=4), h_addr_list(u32)
                // +32  aliases ptr array [0]
                // +40  addr_list ptr array [addr_va, 0]
                // +48  4-byte IPv4 octets
                // +64  hostname C string
                unsafe {
                    let base = ar.scratch_page.add(512);
                    ptr::write_bytes(base, 0, 384);
                    let bva = base as u32;
                    let name_bytes = host.as_bytes();
                    let nlen = name_bytes.len().min(250);
                    ptr::copy_nonoverlapping(name_bytes.as_ptr(), base.add(64), nlen);
                    *base.add(64 + nlen) = 0;
                    ptr::copy_nonoverlapping(octets.as_ptr(), base.add(48), 4);
                    ptr::copy_nonoverlapping((bva + 48).to_le_bytes().as_ptr(), base.add(40), 4);
                    // hostent32
                    ptr::copy_nonoverlapping((bva + 64).to_le_bytes().as_ptr(), base, 4);
                    ptr::copy_nonoverlapping((bva + 32).to_le_bytes().as_ptr(), base.add(4), 4);
                    ptr::copy_nonoverlapping(2i16.to_le_bytes().as_ptr(), base.add(8), 2);
                    ptr::copy_nonoverlapping(4i16.to_le_bytes().as_ptr(), base.add(10), 2);
                    ptr::copy_nonoverlapping((bva + 40).to_le_bytes().as_ptr(), base.add(12), 4);
                    bva as u64
                }
            })
        }
        SpecialOp::WsaGetAddrInfoA | SpecialOp::WsaGetAddrInfoW => {
            #[repr(C)]
            struct WinAddrInfo32 {
                ai_flags: i32,
                ai_family: i32,
                ai_socktype: i32,
                ai_protocol: i32,
                ai_addrlen: u32,
                ai_canonname: u32,
                ai_addr: u32,
                ai_next: u32,
            }
            let wide = matches!(op, SpecialOp::WsaGetAddrInfoW);
            let res_ptr = a(3) as *mut u32;
            if res_ptr.is_null() {
                return 10022; // WSAEINVAL
            }
            unsafe { *res_ptr = 0 };
            let node_s = if a(0) != 0 {
                Some(if wide {
                    unsafe { read_utf16_cstr32(a(0) as *const u16, 512) }
                } else {
                    unsafe { read_ansi_cstr(a(0) as *const u8, 512) }
                })
            } else {
                None
            };
            let svc_s = if a(1) != 0 {
                Some(if wide {
                    unsafe { read_utf16_cstr32(a(1) as *const u16, 128) }
                } else {
                    unsafe { read_ansi_cstr(a(1) as *const u8, 128) }
                })
            } else {
                None
            };
            let (fam, st, pr) = if a(2) != 0 {
                let h = unsafe { &*(a(2) as *const WinAddrInfo32) };
                (h.ai_family, h.ai_socktype, h.ai_protocol)
            } else {
                (0, 0, 0)
            };
            let Some(records) =
                ws2::resolve_addrinfo_records(node_s.as_deref(), svc_s.as_deref(), fam, st, pr)
            else {
                return 11001; // WSAHOST_NOT_FOUND
            };
            let Some(page) = alloc_low32_pages(4096, 0, PROT_READ | PROT_WRITE) else {
                return 8; // WSA_NOT_ENOUGH_MEMORY
            };
            let base_va = page as u32;
            unsafe { ptr::write_bytes(page, 0, 4096) };
            let mut off = 0usize;
            let mut prev_node: *mut WinAddrInfo32 = ptr::null_mut();
            let mut head_va = 0u32;
            for (flags, wfam, socktype, proto, sa) in &records {
                let alen = sa.len().min(128);
                let need = 32 + ((alen + 7) & !7);
                if off + need > 4096 {
                    break;
                }
                let node_va = base_va + off as u32;
                let node_ptr = unsafe { page.add(off) as *mut WinAddrInfo32 };
                let sa_off = off + 32;
                let sa_va = if alen > 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(sa.as_ptr(), page.add(sa_off), alen);
                    }
                    base_va + sa_off as u32
                } else {
                    0
                };
                unsafe {
                    (*node_ptr).ai_flags = *flags;
                    (*node_ptr).ai_family = *wfam;
                    (*node_ptr).ai_socktype = *socktype;
                    (*node_ptr).ai_protocol = *proto;
                    (*node_ptr).ai_addrlen = alen as u32;
                    (*node_ptr).ai_canonname = 0;
                    (*node_ptr).ai_addr = sa_va;
                    (*node_ptr).ai_next = 0;
                }
                if head_va == 0 {
                    head_va = node_va;
                } else if !prev_node.is_null() {
                    unsafe { (*prev_node).ai_next = node_va };
                }
                prev_node = node_ptr;
                off += need;
            }
            if head_va == 0 {
                unsafe { munmap(page as *mut c_void, 4096) };
                return 11001;
            }
            if let Ok(mut g) = ADDRINFO32_PAGES.lock() {
                g.get_or_insert_with(std::collections::HashSet::new)
                    .insert(base_va);
            }
            unsafe { *res_ptr = head_va };
            0
        }
        SpecialOp::WsaFreeAddrInfo => {
            let va = u(0);
            let owned = ADDRINFO32_PAGES
                .lock()
                .ok()
                .and_then(|mut g| g.as_mut().map(|s| s.remove(&va)))
                .unwrap_or(false);
            if owned {
                unsafe { munmap(va as usize as *mut c_void, 4096) };
            }
            0
        }
        SpecialOp::WsaWaitForMultipleEvents => {
            let count = u(0);
            let events32 = a(1) as *const u32;
            let wait_all = u(2) != 0;
            let timeout = u(3);
            if events32.is_null() || count == 0 {
                return 0xFFFF_FFFF;
            }
            let n = (count as usize).min(64);
            let mut h64 = [0u64; 64];
            for (i, slot) in h64.iter_mut().enumerate().take(n) {
                *slot = unsafe { *events32.add(i) } as u64;
            }
            crate::nt_syscalls::wait_multiple_events(&h64[..n], wait_all, timeout) as u64
        }
        SpecialOp::UmdOpenAdapter => unsafe {
            d3dkmt::umd_open_adapter_32(args, |name, kind, ab| {
                let id = register_action(
                    name.to_string(),
                    BridgeAction::Special(SpecialOp::UmdAdapterCb(kind)),
                );
                alloc_dynamic_stub(id, ab)
            })
        },
        SpecialOp::UmdAdapterCb(kind) => unsafe {
            d3dkmt::umd_adapter_cb_32(kind, args, |name, slot, ab| {
                let id = register_action(
                    name.to_string(),
                    BridgeAction::Special(SpecialOp::UmdDeviceCb(slot)),
                );
                alloc_dynamic_stub(id, ab)
            })
        },
        SpecialOp::UmdDeviceCb(slot) => unsafe { crate::wddm_d3d9::umd_device_cb_32(slot, args) },
    }
}

/* ---------------- Central Rust 64-bit Dispatch Entrypoint ---------------- */

#[unsafe(no_mangle)]
unsafe extern "C" fn gb_wow64_bridge_dispatch(bridge_id: u32, args32: *const u32) -> u64 {
    let _g = SudGuard::enter();
    let entry = {
        let tbl = BRIDGE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        tbl.get(bridge_id as usize).cloned()
    };
    let Some((label, act)) = entry else {
        return 0;
    };
    let trace = crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0;
    let ret = match act {
        BridgeAction::OpenGl { name, sig } => unsafe {
            opengl32::dispatch_wow64_gl(&name, sig, args32)
        },
        BridgeAction::D3dKmt { name } => unsafe { d3dkmt::dispatch_d3dkmt_32(&name, args32) },
        BridgeAction::Dpapi { name } => unsafe { crate::dpapi::dispatch_dpapi_32(&name, args32) },
        BridgeAction::SspiCli { name } => unsafe {
            crate::sspicli::dispatch_sspicli_32(&name, args32, |fn_name, ab| {
                let id = register_action(
                    format!("sspicli.dll!{fn_name}"),
                    BridgeAction::SspiCli {
                        name: fn_name.to_string(),
                    },
                );
                alloc_dynamic_stub(id, ab)
            })
        },
        BridgeAction::Win64Forward {
            target,
            nargs,
            sign_mask,
        } => {
            let n = (nargs as usize).min(14);
            let mut vals = [0usize; 14];
            for (i, slot) in vals.iter_mut().enumerate().take(n) {
                let raw = unsafe { *args32.add(i) };
                *slot = if (sign_mask & (1u16.wrapping_shl(i as u32))) != 0 {
                    (raw as i32) as isize as usize
                } else {
                    raw as usize
                };
            }
            unsafe { call_win64_raw(target, &vals[..n]) }
        }
        BridgeAction::Special(op) => unsafe { dispatch_special(op, args32) },
        BridgeAction::RetOne => 1,
        BridgeAction::RetZero => 0,
    };
    if trace {
        let a0 = unsafe { *args32 };
        let a1 = unsafe { *args32.add(1) };
        eprintln!("[gbexec-w32] {label}(a0=0x{a0:x}, a1=0x{a1:x}) -> 0x{ret:x}");
    }
    ret
}
