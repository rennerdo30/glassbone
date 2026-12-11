//! One-shot diagnostic breakpoints: `GLASSBONE_BREAK=lsasrv.dll+0xb6a24,ntdll.dll+0x1234`.
//!
//! When a listed module is mapped, gbexec puts an `int3` at each address. The first hit
//! prints the registers and a stack scan to stderr, restores the original byte and resumes
//! at the same instruction, so the program runs on unchanged. Diagnostics only: nothing is
//! armed without the variable.

use super::{
    PROT_EXEC, PROT_READ, PROT_WRITE, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14,
    REG_R15, REG_RAX, REG_RBP, REG_RBX, REG_RCX, REG_RDI, REG_RDX, REG_RIP, REG_RSI, REG_RSP,
    UContext, mprotect, scan_stack_frames,
};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use std::io::Write;
use std::sync::OnceLock;

const MAX_BREAKPOINTS: usize = 32;
const INT3: u8 = 0xCC;
const PAGE: u64 = 4096;
/// Slot value: address in the low 56 bits, original byte in the top 8 (0 = free).
static SLOTS: [AtomicU64; MAX_BREAKPOINTS] = [const { AtomicU64::new(0) }; MAX_BREAKPOINTS];
const ADDR_MASK: u64 = (1 << 56) - 1;
const ORIG_SHIFT: u32 = 56;

/// `(lowercase module name, rva)` pairs from `GLASSBONE_BREAK`.
fn requested() -> &'static [(String, u64)] {
    static REQ: OnceLock<Vec<(String, u64)>> = OnceLock::new();
    REQ.get_or_init(|| {
        std::env::var("GLASSBONE_BREAK")
            .map(|v| parse(&v))
            .unwrap_or_default()
    })
}

fn parse(spec: &str) -> Vec<(String, u64)> {
    spec.split(',')
        .filter_map(|item| {
            let (module, rva) = item.trim().split_once('+')?;
            let rva = u64::from_str_radix(rva.trim().trim_start_matches("0x"), 16).ok()?;
            Some((module.trim().to_ascii_lowercase(), rva))
        })
        .collect()
}

/// Write one byte into a code page (made writable for the store, then read+execute again).
fn poke(addr: u64, byte: u8) {
    let page = (addr & !(PAGE - 1)) as *mut c_void;
    unsafe {
        mprotect(page, PAGE as usize, PROT_READ | PROT_WRITE | PROT_EXEC);
        *(addr as *mut u8) = byte;
        mprotect(page, PAGE as usize, PROT_READ | PROT_EXEC);
    }
}

/// Arm the breakpoints requested for `module` now mapped at `base` (`size` bytes).
pub(crate) fn arm(module: &str, base: u64, size: u64) {
    let req = requested();
    if req.is_empty() {
        return;
    }
    let module = module.rsplit(['\\', '/']).next().unwrap_or(module);
    for (m, rva) in req {
        if !m.eq_ignore_ascii_case(module) || *rva >= size {
            continue;
        }
        let addr = base + rva;
        let Some(slot) = SLOTS.iter().find(|s| s.load(Ordering::Acquire) == 0) else {
            return;
        };
        let orig = unsafe { *(addr as *const u8) };
        slot.store(addr | (u64::from(orig) << ORIG_SHIFT), Ordering::Release);
        poke(addr, INT3);
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-break] armed {m}+{rva:#x} at {addr:#x}"
        );
    }
}

/// Handle a SIGTRAP whose `int3` sits at `addr`; false when it is not one of ours.
pub(crate) fn hit(addr: u64, uc: &mut UContext) -> bool {
    let Some(slot) = SLOTS
        .iter()
        .find(|s| s.load(Ordering::Acquire) & ADDR_MASK == addr && addr != 0)
    else {
        return false;
    };
    let v = slot.swap(0, Ordering::AcqRel);
    poke(addr, (v >> ORIG_SHIFT) as u8);
    let g = &mut uc.uc_mcontext.gregs;
    g[REG_RIP] = addr as i64;
    let r = |i: usize| g[i] as u64;
    let _ = writeln!(
        std::io::stderr(),
        "[gbexec-break] hit {addr:#x}: rax={:#x} rcx={:#x} rdx={:#x} rbx={:#x} rsp={:#x} rbp={:#x} rsi={:#x} rdi={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} bt=[{}]",
        r(REG_RAX),
        r(REG_RCX),
        r(REG_RDX),
        r(REG_RBX),
        r(REG_RSP),
        r(REG_RBP),
        r(REG_RSI),
        r(REG_RDI),
        r(REG_R8),
        r(REG_R9),
        r(REG_R10),
        r(REG_R11),
        r(REG_R12),
        r(REG_R13),
        r(REG_R14),
        r(REG_R15),
        scan_stack_frames(r(REG_RSP)).join(", ")
    );
    true
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn parses_module_plus_rva_lists() {
        assert_eq!(
            parse("LSASRV.dll+0xb6a24, ntdll.dll+1f0"),
            vec![
                ("lsasrv.dll".to_string(), 0xb6a24),
                ("ntdll.dll".to_string(), 0x1f0)
            ]
        );
        assert!(parse("nonsense").is_empty());
    }
}
