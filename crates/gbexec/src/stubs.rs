//! W^X dynamic x86_64 `win64` stub trampoline generator (`--allow-stubs`).
//!
//! When bringing up large real-world Windows binaries (e.g. `steam.exe`), any
//! unimplemented Win32 import can be bound to a unique 32-byte trampoline that
//! logs the exact `DLL!Symbol` + arguments at call time and returns 0 cleanly
//! without corrupting `win64` callee-saved registers.

use crate::runtime::{
    MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, SudGuard, mmap,
    mprotect,
};
use core::ffi::c_void;
use core::ptr;
use std::io::Write;
use std::sync::Mutex;

const STUB_SLAB_BYTES: usize = 64 * 1024;
const STUB_STRIDE: usize = 32;
const MAX_STUBS: usize = STUB_SLAB_BYTES / STUB_STRIDE;

struct StubEntry {
    name: String,
    calls: u64,
}

struct StubSlab {
    base: *mut u8,
    entries: Vec<StubEntry>,
    finalized: bool,
}
unsafe impl Send for StubSlab {}

static SLAB: Mutex<Option<StubSlab>> = Mutex::new(None);

extern "win64" fn gb_stub_dispatch(stub_id: u32, a0: u64, a1: u64, a2: u64) -> u64 {
    let _g = SudGuard::enter();
    let msg = if let Ok(mut guard) = SLAB.lock()
        && let Some(slab) = guard.as_mut()
        && let Some(entry) = slab.entries.get_mut(stub_id as usize)
    {
        entry.calls += 1;
        if entry.calls <= 3 {
            Some(format!(
                "[gbexec:STUB] {} (a0=0x{a0:x}, a1=0x{a1:x}, a2=0x{a2:x}) -> 0\n",
                entry.name
            ))
        } else {
            None
        }
    } else {
        None
    };

    if let Some(m) = msg {
        let _ = std::io::stderr().write_all(m.as_bytes());
    }
    0
}

/// Allocate a unique 32-byte x86_64 `win64` stub trampoline for `dll!sym`.
pub fn alloc_stub(dll: &str, sym: &str) -> Option<u64> {
    let mut guard = SLAB.lock().ok()?;
    let slab = guard.get_or_insert_with(|| {
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                STUB_SLAB_BYTES,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        let base = if p == MAP_FAILED {
            ptr::null_mut()
        } else {
            p as *mut u8
        };
        StubSlab {
            base,
            entries: Vec::new(),
            finalized: false,
        }
    });

    if slab.base.is_null() || slab.entries.len() >= MAX_STUBS {
        return None;
    }

    // If slab was already made RX (during dynamic LoadLibrary), temporarily allow writes
    if slab.finalized {
        unsafe {
            mprotect(
                slab.base as *mut c_void,
                STUB_SLAB_BYTES,
                PROT_READ | PROT_WRITE,
            )
        };
        slab.finalized = false;
    }

    let id = slab.entries.len() as u32;
    slab.entries.push(StubEntry {
        name: format!("{dll}!{sym}"),
        calls: 0,
    });

    let slot = unsafe { slab.base.add((id as usize) * STUB_STRIDE) };
    let target = (gb_stub_dispatch as *const () as usize) as u64;

    // Emit 26-byte win64-preserving trampoline:
    //   mov r9, r8               (4D 89 C1)
    //   mov r8, rdx              (49 89 D0)
    //   mov rdx, rcx             (48 89 CA)
    //   mov ecx, <id:u32>        (B9 xx xx xx xx)
    //   mov rax, <target:u64>    (48 B8 <8 bytes>)
    //   jmp rax                  (FF E0)
    let mut code = [0xCCu8; STUB_STRIDE];
    code[0..3].copy_from_slice(&[0x4D, 0x89, 0xC1]);
    code[3..6].copy_from_slice(&[0x49, 0x89, 0xD0]);
    code[6..9].copy_from_slice(&[0x48, 0x89, 0xCA]);
    code[9] = 0xB9;
    code[10..14].copy_from_slice(&id.to_le_bytes());
    code[14..16].copy_from_slice(&[0x48, 0xB8]);
    code[16..24].copy_from_slice(&target.to_le_bytes());
    code[24..26].copy_from_slice(&[0xFF, 0xE0]);

    unsafe {
        ptr::copy_nonoverlapping(code.as_ptr(), slot, STUB_STRIDE);
    }

    Some(slot as u64)
}

/// Transition the stub slab to strict W^X (`PROT_READ | PROT_EXEC`).
pub fn finalize_wx() {
    if let Ok(mut guard) = SLAB.lock()
        && let Some(slab) = guard.as_mut()
        && !slab.base.is_null()
        && !slab.finalized
    {
        unsafe {
            mprotect(
                slab.base as *mut c_void,
                STUB_SLAB_BYTES,
                PROT_READ | PROT_EXEC,
            )
        };
        slab.finalized = true;
    }
}

pub fn stub_count() -> usize {
    SLAB.lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.entries.len()))
        .unwrap_or(0)
}
