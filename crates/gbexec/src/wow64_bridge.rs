//! Cross-mode callback plumbing for the 32-bit WDDM user-mode driver only.
use crate::d3dkmt;
use crate::runtime::{
    PROT_EXEC, PROT_READ, PROT_WRITE, SUD_BLOCK, SudGuard, alloc_low32_pages, mprotect, sud_set,
    sud_swap,
};
use core::arch::global_asm;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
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
}
unsafe impl Send for DynamicStubArena {}

static STUB_ARENA: Mutex<Option<DynamicStubArena>> = Mutex::new(None);

fn with_arena<R>(f: impl FnOnce(&mut DynamicStubArena) -> R) -> R {
    let mut g = STUB_ARENA.lock().unwrap_or_else(|e| e.into_inner());
    let a = g.get_or_insert_with(|| {
        let base = alloc_low32_pages(65536, 0, PROT_READ | PROT_WRITE | PROT_EXEC)
            .unwrap_or(ptr::null_mut());
        DynamicStubArena {
            base,
            used: 0,
            cap: if base.is_null() { 0 } else { 65536 },
        }
    });
    f(a)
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

#[derive(Clone, Copy)]
enum DriverCall {
    Open,
    Adapter(u8),
    Device(u8),
}

static DRIVER_CALLS: Mutex<Vec<DriverCall>> = Mutex::new(Vec::new());

fn register(call: DriverCall) -> u32 {
    let mut calls = DRIVER_CALLS.lock().unwrap_or_else(|e| e.into_inner());
    let id = calls.len() as u32;
    calls.push(call);
    id
}

pub fn bind_adapter(slot: &mut [u8]) -> Option<()> {
    let va = u32::try_from(slot.as_ptr() as usize).ok()?;
    if ensure_trampolines() == 0 || slot.len() < 16 {
        return None;
    }
    write_wow64_stub(slot, va, register(DriverCall::Open), 4);
    Some(())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn gb_wow64_bridge_dispatch(id: u32, args: *const u32) -> u64 {
    let _g = SudGuard::enter();
    let call = DRIVER_CALLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id as usize)
        .copied();
    match call {
        Some(DriverCall::Open) => unsafe {
            d3dkmt::umd_open_adapter_32(args, |_, kind, ab| {
                alloc_dynamic_stub(register(DriverCall::Adapter(kind)), ab)
            })
        },
        Some(DriverCall::Adapter(kind)) => unsafe {
            d3dkmt::umd_adapter_cb_32(kind, args, |_, slot, ab| {
                alloc_dynamic_stub(register(DriverCall::Device(slot)), ab)
            })
        },
        Some(DriverCall::Device(slot)) => unsafe { crate::wddm_d3d9::umd_device_cb_32(slot, args) },
        None => 0x80070057,
    }
}
