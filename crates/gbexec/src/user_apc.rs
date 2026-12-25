//! Enters user APCs on the way back to user mode, as the NT kernel does: a frame with the
//! interrupted context goes on the stack and the real `ntdll!KiUserApcDispatcher` runs the
//! routine. It ends with `NtContinueEx`, which restores the context and tests for the next APC.
//! The queue belongs to `glassbone.ko`, which reports when one is due.

use crate::{
    REG_EFL, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RAX,
    REG_RBP, REG_RBX, REG_RCX, REG_RDI, REG_RDX, REG_RIP, REG_RSI, REG_RSP, UContext, runtime,
};
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use glassbone_uapi::{GB_USER_APC_TEST_ALERT, GbUserApc};

/// The frame `KiUserApcDispatcher` and its unwind data expect: a CONTEXT whose home slots hold
/// the APC, KCONTINUE_ARGUMENT for `NtContinueEx`, and the x64 machine frame.
const FRAME_CONTINUE: usize = 0x4F0;
const FRAME_MACHINE: usize = 0x530;
const FRAME_SIZE: usize = 0x558;

const CONTEXT_FLAGS: usize = 0x30;
const CONTEXT_MXCSR: usize = 0x34;
const CONTEXT_SEG_CS: usize = 0x38;
const CONTEXT_SEG_SS: usize = 0x42;
const CONTEXT_EFLAGS: usize = 0x44;
const CONTEXT_FLOAT_SAVE: usize = 0x100;
/// CONTEXT_AMD64 | CONTROL | INTEGER | FLOATING_POINT
const CONTEXT_FULL: u32 = 0x0010_000B;
const CONTEXT_REGISTERS: [(usize, usize); 17] = [
    (0x78, REG_RAX),
    (0x80, REG_RCX),
    (0x88, REG_RDX),
    (0x90, REG_RBX),
    (0x98, REG_RSP),
    (0xA0, REG_RBP),
    (0xA8, REG_RSI),
    (0xB0, REG_RDI),
    (0xB8, REG_R8),
    (0xC0, REG_R9),
    (0xC8, REG_R10),
    (0xD0, REG_R11),
    (0xD8, REG_R12),
    (0xE0, REG_R13),
    (0xE8, REG_R14),
    (0xF0, REG_R15),
    (0xF8, REG_RIP),
];

const KCONTINUE_RESUME: u32 = 1;
const KCONTINUE_FLAG_TEST_ALERT: u32 = 1;

const USER_CS: u16 = 0x33;
const USER_SS: u16 = 0x2B;
const EFL_TRAP_AND_DIRECTION: i64 = 0x500;

const FXSAVE_SIZE: usize = 512;
const FXSAVE_MXCSR: usize = 0x18;
/// The part of the signal frame's register image that must survive: FXSAVE, header, AVX.
const LIVE_XSAVE_SIZE: u64 = 0x340;
const RED_ZONE: u64 = 128;
/// Stack the signal handler may still use before it returns.
const HANDLER_RESERVE: u64 = 0x4000;
const PAGE: u64 = 0x1000;

static DISPATCHER: AtomicU64 = AtomicU64::new(0);

/// `ntdll!KiUserApcDispatcher`; APCs stay queued until it is known.
pub fn set_dispatcher(address: u64) {
    DISPATCHER.store(address, Ordering::Release);
}

/// Whether an `NtContinue`/`NtContinueEx` caller asks to test for a queued APC. The second
/// argument is a BOOLEAN or, for `NtContinueEx`, may point to a KCONTINUE_ARGUMENT.
pub fn continue_tests_alert(service: &str, argument: u64) -> bool {
    if service == "NtContinueEx" && argument > 0xFF {
        let flags = unsafe { ptr::read_unaligned((argument + 4) as *const u32) };
        return flags & KCONTINUE_FLAG_TEST_ALERT != 0;
    }
    argument & 0xFF != 0
}

/// Redirects the interrupted thread into the APC that is due, if there is one. The registers
/// in `uc` must already be what the system call returns.
pub fn deliver(uc: &mut UContext) {
    if !runtime::take_user_apc_due() {
        return;
    }
    let dispatcher = DISPATCHER.load(Ordering::Acquire);
    if dispatcher == 0 {
        return;
    }
    let Some(apc) = runtime::take_user_apc() else {
        return;
    };
    let mut float_save = [0u8; FXSAVE_SIZE];
    if !uc.uc_mcontext.fpregs.is_null() {
        unsafe {
            ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs, float_save.as_mut_ptr(), FXSAVE_SIZE);
        }
    }
    let frame = build_frame(&uc.uc_mcontext.gregs, &float_save, &apc);
    let address = frame_address(uc);
    unsafe { ptr::copy_nonoverlapping(frame.as_ptr(), address as *mut u8, FRAME_SIZE) };
    let gregs = &mut uc.uc_mcontext.gregs;
    gregs[REG_RSP] = address as i64;
    gregs[REG_RIP] = dispatcher as i64;
    gregs[REG_EFL] &= !EFL_TRAP_AND_DIRECTION;
}

fn build_frame(
    gregs: &[i64; 23],
    float_save: &[u8; FXSAVE_SIZE],
    apc: &GbUserApc,
) -> [u8; FRAME_SIZE] {
    let mut frame = [0u8; FRAME_SIZE];
    let mut put = |offset: usize, bytes: &[u8]| {
        frame[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    // P1Home..P4Home: the routine's three arguments, then the routine.
    for (slot, value) in [apc.args[0], apc.args[1], apc.args[2], apc.routine]
        .iter()
        .enumerate()
    {
        put(slot * 8, &value.to_le_bytes());
    }
    put(CONTEXT_FLAGS, &CONTEXT_FULL.to_le_bytes());
    put(CONTEXT_MXCSR, &float_save[FXSAVE_MXCSR..FXSAVE_MXCSR + 4]);
    put(CONTEXT_SEG_CS, &USER_CS.to_le_bytes());
    put(CONTEXT_SEG_SS, &USER_SS.to_le_bytes());
    put(CONTEXT_EFLAGS, &(gregs[REG_EFL] as u32).to_le_bytes());
    for (offset, register) in CONTEXT_REGISTERS {
        put(offset, &gregs[register].to_le_bytes());
    }
    put(CONTEXT_FLOAT_SAVE, float_save);

    let test_alert = if apc.flags & GB_USER_APC_TEST_ALERT != 0 {
        KCONTINUE_FLAG_TEST_ALERT
    } else {
        0
    };
    put(FRAME_CONTINUE, &KCONTINUE_RESUME.to_le_bytes());
    put(FRAME_CONTINUE + 4, &test_alert.to_le_bytes());

    let machine = [
        gregs[REG_RIP] as u64,
        u64::from(USER_CS),
        gregs[REG_EFL] as u64,
        gregs[REG_RSP] as u64,
        u64::from(USER_SS),
    ];
    for (slot, value) in machine.iter().enumerate() {
        put(FRAME_MACHINE + slot * 8, &value.to_le_bytes());
    }
    frame
}

/// Where the frame goes: below the red zone of the interrupted code. System calls are served
/// on the same stack, so when the live signal frame reaches that far up (CPUs with a small
/// register image) the frame goes below everything the handler still uses instead.
fn frame_address(uc: &UContext) -> u64 {
    let size = FRAME_SIZE as u64;
    let context = ptr::from_ref(uc) as u64 + size_of::<UContext>() as u64;
    let registers = uc.uc_mcontext.fpregs as u64 + LIVE_XSAVE_SIZE;
    let rsp = uc.uc_mcontext.gregs[REG_RSP] as u64;
    let near = (rsp - RED_ZONE - size) & !0xF;
    if near >= context.max(registers) {
        return near;
    }
    let here = 0u8;
    let handler = ptr::from_ref(&here) as u64;
    let far = (handler - HANDLER_RESERVE - size) & !0xF;
    // The stack grows one guard page at a time.
    let mut page = handler & !(PAGE - 1);
    while page > far {
        page -= PAGE;
        unsafe { ptr::read_volatile(page as *const u8) };
    }
    far
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at<const N: usize>(frame: &[u8], offset: usize) -> [u8; N] {
        frame[offset..offset + N].try_into().unwrap()
    }

    #[test]
    fn frame_matches_the_dispatcher() {
        let mut gregs = [0i64; 23];
        for (value, register) in gregs.iter_mut().enumerate() {
            *register = 0x1000 + value as i64;
        }
        let mut float_save = [0u8; FXSAVE_SIZE];
        float_save[FXSAVE_MXCSR..FXSAVE_MXCSR + 4].copy_from_slice(&0x1F80u32.to_le_bytes());
        let apc = GbUserApc {
            flags: GB_USER_APC_TEST_ALERT,
            routine: 0xAAAA,
            args: [1, 2, 3],
            ..Default::default()
        };
        let frame = build_frame(&gregs, &float_save, &apc);

        // KiUserApcDispatcher: rcx, rdx, r8 from the first three slots, the routine from the fourth.
        for (slot, value) in [1u64, 2, 3, 0xAAAA].iter().enumerate() {
            assert_eq!(u64::from_le_bytes(at(&frame, slot * 8)), *value);
        }
        assert_eq!(i64::from_le_bytes(at(&frame, 0x78)), gregs[REG_RAX]);
        assert_eq!(i64::from_le_bytes(at(&frame, 0x98)), gregs[REG_RSP]);
        assert_eq!(i64::from_le_bytes(at(&frame, 0xF8)), gregs[REG_RIP]);
        assert_eq!(u32::from_le_bytes(at(&frame, 0x34)), 0x1F80);
        assert_eq!(u32::from_le_bytes(at(&frame, 0x118)), 0x1F80);
        // Its unwind data: ALLOC_LARGE 0x530, then the machine frame (rip, cs, eflags, rsp, ss).
        assert_eq!(i64::from_le_bytes(at(&frame, 0x530)), gregs[REG_RIP]);
        assert_eq!(i64::from_le_bytes(at(&frame, 0x548)), gregs[REG_RSP]);
        let argument = frame[FRAME_CONTINUE..].as_ptr() as u64;
        assert!(continue_tests_alert("NtContinueEx", argument));
        assert!(!continue_tests_alert("NtContinueEx", 0));
        assert!(continue_tests_alert("NtContinue", 1));
    }

    #[test]
    fn special_apcs_do_not_test_for_ordinary_ones() {
        let frame = build_frame(&[0; 23], &[0; FXSAVE_SIZE], &GbUserApc::default());
        let argument = frame[FRAME_CONTINUE..].as_ptr() as u64;
        assert!(!continue_tests_alert("NtContinueEx", argument));
    }
}
