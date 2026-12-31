// SPDX-License-Identifier: GPL-2.0-only
//! The stacks of Windows threads, and the one on which their system calls run.
//!
//! As in Windows 11, a stack is reserved memory whose top is committed, with
//! guard pages below. The first touch of a guard page commits it and moves the
//! guard down. The lowest page is never committed: when the guard would get
//! there, the thread gets `STATUS_STACK_OVERFLOW` and the rest of the stack to
//! deal with it. The sizes come from the program's header or from whoever
//! creates the thread.
//!
//! Windows runs system calls on a stack of the kernel. Here they run in the
//! loader, on a signal stack of their own ([`HostStack`]): a program's stack may
//! be small, or nearly used up.

use crate::runtime::{
    self, GB_FD, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE, WOW64_MODE, mmap,
    mprotect, munmap, syscall,
};
use core::arch::naked_asm;
use core::cell::Cell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::sync::Mutex;

const PAGE: usize = 0x1000;
const GRANULARITY: usize = 0x1_0000;
const MEGABYTE: usize = 0x10_0000;

const PAGE_READWRITE: u32 = 0x04;
const PAGE_GUARD: u32 = 0x100;

const GUARD_64: usize = 3 * PAGE;
const GUARD_32: usize = 2 * PAGE;

/// The 64-bit stack of each thread of a 32-bit program, on which `wow64.dll` runs
pub const WOW64_STACK: Size = Size {
    commit: 0x8000,
    reserve: 0x4_0000,
};

/// Below each 64-bit stack, unknown to Windows: Windows code calls the display driver directly, and the Linux
/// libraries behind it need more than some programs give their threads.
const HOST_ROOM: usize = MEGABYTE;

/// Fields that the kernel fills in when it learns of a thread (`gb_ps_fill_teb`) and that are the same in both
/// TEBs of a 32-bit program's thread: where they are in each
const SHARED_FIELDS: [(usize, usize); 4] = [
    (0x20, 0x10),    // NtTib.Version
    (0x108, 0xC4),   // CurrentLocale
    (0x2E8, 0x1D0),  // TxFsContext
    (0x1744, 0xF74), // CurrentIdealProcessor
];
const TEB32_STATIC_STRING: usize = 0xBF8;
const TEB32_STATIC_BUFFER: usize = 0xC00;
const TEB32_STATIC_BYTES: u16 = 261 * 2;

const TEB_BASE: usize = 0x08;
const TEB_LIMIT: usize = 0x10;
const TEB_START: usize = 0x1478;
const TEB_GUARANTEED: usize = 0x1748;
const TEB32_BASE: usize = 0x04;
const TEB32_LIMIT: usize = 0x08;
const TEB32_START: usize = 0xE0C;
const TEB32_GUARANTEED: usize = 0xF78;
/// The TEB of the 32-bit side follows the 64-bit one.
const TEB32_AT: usize = 0x2000;

fn round_up(value: usize, unit: usize) -> usize {
    value.saturating_add(unit - 1) & !(unit - 1)
}

/// How much of a stack is committed at first and how large it can get. 0: as the program's header says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub commit: usize,
    pub reserve: usize,
}

static IMAGE_COMMIT: AtomicUsize = AtomicUsize::new(PAGE);
static IMAGE_RESERVE: AtomicUsize = AtomicUsize::new(MEGABYTE);

/// Takes the sizes from the header of the mapped program.
///
/// # Safety
/// `image` is the base of a mapped PE image.
pub unsafe fn set_image_sizes(image: *const u8) {
    const NT_HEADERS_AT: usize = 0x3c;
    const OPTIONAL_HEADER: usize = 0x18;
    const STACK_RESERVE: usize = 72;
    const PE32: u16 = 0x10b;
    let (commit, reserve) = unsafe {
        let nt = ptr::read_unaligned(image.add(NT_HEADERS_AT).cast::<u32>()) as usize;
        let optional = image.add(nt + OPTIONAL_HEADER);
        let sizes = optional.add(STACK_RESERVE);
        if ptr::read_unaligned(optional.cast::<u16>()) == PE32 {
            let sizes = ptr::read_unaligned(sizes.cast::<[u32; 2]>());
            (sizes[1] as usize, sizes[0] as usize)
        } else {
            let sizes = ptr::read_unaligned(sizes.cast::<[u64; 2]>());
            (sizes[1] as usize, sizes[0] as usize)
        }
    };
    IMAGE_COMMIT.store(commit, Ordering::Release);
    IMAGE_RESERVE.store(reserve, Ordering::Release);
}

impl Size {
    fn resolved(self, image: Size) -> Size {
        let pick = |own: usize, default: usize| if own == 0 { default } else { own };
        let commit = round_up(pick(self.commit, image.commit).max(1), PAGE);
        let mut reserve = pick(self.reserve, image.reserve);
        if commit >= reserve {
            reserve = round_up(commit, MEGABYTE);
        }
        Size {
            commit,
            reserve: round_up(reserve, GRANULARITY),
        }
    }

    /// The guard has to fit above the lowest page.
    fn guard(self, guard: usize) -> usize {
        if self.commit.saturating_add(guard) < self.reserve {
            guard
        } else {
            0
        }
    }
}

// ---- Memory ----

type Ranges = BTreeMap<usize, (usize, u32)>;
/// Guard pages: their end, and the rights that the first touch brings back
static GUARDS: Mutex<Ranges> = Mutex::new(BTreeMap::new());
/// Stacks with a [`HOST_ROOM`] below
static ROOMS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// The fault handler asks for it, too. Nobody who has it runs on a stack that can fault, so it is always
/// another thread that has it, and soon gives it back.
fn guards() -> std::sync::MutexGuard<'static, Ranges> {
    GUARDS.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn set_guards(base: usize, len: usize, protect: u32) {
    let end = base.saturating_add(len);
    let mut guards = guards();
    runtime::cut_ranges(&mut guards, base, end, |_, _| {});
    if protect & PAGE_GUARD != 0 {
        guards.insert(base, (end, protect & 0xff));
    }
}

fn guard_at(page: usize) -> Option<(usize, u32)> {
    let guards = guards();
    let (_, &(end, rights)) = guards.range(..=page).next_back()?;
    (page < end).then_some((end, rights))
}

/// The rights behind the guard page at `page`, if there is one
pub fn guard_rights(page: usize) -> Option<u32> {
    guard_at(page).map(|(_, rights)| rights)
}

fn commit(from: usize, to: usize) {
    if from >= to {
        return;
    }
    set_guards(from, to - from, 0);
    unsafe { mprotect(from as *mut _, to - from, PROT_READ | PROT_WRITE) };
    runtime::report_commit(from, to - from, PAGE_READWRITE);
}

fn guard(from: usize, to: usize) {
    if from >= to {
        return;
    }
    unsafe { mprotect(from as *mut _, to - from, 0) };
    set_guards(from, to - from, PAGE_READWRITE | PAGE_GUARD);
    runtime::report_commit(from, to - from, PAGE_READWRITE | PAGE_GUARD);
}

/// Address space for a stack, also for one that ntdll makes itself (fibers). Nothing of it is committed.
pub fn reserve(size: usize) -> Option<usize> {
    let size = round_up(size.max(GRANULARITY), GRANULARITY);
    let low = WOW64_MODE.load(Ordering::Relaxed) != 0;
    let room = if low { 0 } else { HOST_ROOM };
    let start = if low {
        runtime::alloc_low32_pages(size, 0, 0)? as usize
    } else {
        let total = size.checked_add(room + GRANULARITY)?;
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                total,
                0,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == MAP_FAILED {
            return None;
        }
        let raw = raw as usize;
        let first = round_up(raw, GRANULARITY);
        let end = first + room + size;
        unsafe {
            if first > raw {
                munmap(raw as *mut _, first - raw);
            }
            if raw + total > end {
                munmap(end as *mut _, raw + total - end);
            }
        }
        first + room
    };
    if !runtime::track_stack(start, size, PAGE_READWRITE) {
        unsafe { munmap((start - room) as *mut _, size + room) };
        return None;
    }
    if room != 0 {
        ROOMS.lock().unwrap_or_else(|e| e.into_inner()).push(start);
    }
    Some(start)
}

/// The memory at `start` was released: what belongs to it goes as well.
pub fn released(start: usize) {
    let mut rooms = ROOMS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(at) = rooms.iter().position(|&room| room == start) {
        rooms.swap_remove(at);
        unsafe { munmap((start - HOST_ROOM) as *mut _, HOST_ROOM) };
    }
}

pub struct Stack {
    pub start: usize,
    pub base: usize,
    /// The lowest committed address, as in the TEB
    pub limit: usize,
}

static KEEP: AtomicBool = AtomicBool::new(false);

/// The program ends: the stacks of its other threads stay, as in Windows. A thread that waited for a condition
/// variable leaves its wait block there, and libraries still wake their threads when they are told of the end.
pub fn keep_all() {
    KEEP.store(true, Ordering::Release);
}

impl Stack {
    /// `narrow`: for 32-bit code
    pub fn new(size: Size, narrow: bool) -> Option<Stack> {
        let size = size.resolved(Size {
            commit: IMAGE_COMMIT.load(Ordering::Acquire),
            reserve: IMAGE_RESERVE.load(Ordering::Acquire),
        });
        let start = reserve(size.reserve)?;
        let base = start + size.reserve;
        let limit = base - size.commit;
        commit(limit, base);
        guard(
            limit - size.guard(if narrow { GUARD_32 } else { GUARD_64 }),
            limit,
        );
        Some(Stack { start, base, limit })
    }

    /// Gives the thread's TEB the stack's addresses.
    ///
    /// # Safety
    /// `teb` is a TEB, of 32 bits if `narrow`.
    pub unsafe fn describe(&self, teb: *mut u8, narrow: bool) {
        unsafe {
            if narrow {
                for (at, value) in [
                    (TEB32_BASE, self.base),
                    (TEB32_LIMIT, self.limit),
                    (TEB32_START, self.start),
                ] {
                    ptr::write_unaligned(teb.add(at).cast::<u32>(), value as u32);
                }
            } else {
                for (at, value) in [
                    (TEB_BASE, self.base),
                    (TEB_LIMIT, self.limit),
                    (TEB_START, self.start),
                ] {
                    ptr::write_unaligned(teb.add(at).cast::<u64>(), value as u64);
                }
            }
        }
    }

    /// Fills in the TEB for the 32-bit side, which lies behind the 64-bit one, for a thread that has this stack
    /// there.
    ///
    /// # Safety
    /// `teb` is the registered 64-bit TEB of a thread of a 32-bit program, with room behind it.
    pub unsafe fn describe_narrow_side(&self, teb: *mut u8, peb32: u32, pid: u32, tid: u32) {
        const NO_EXCEPTION_HANDLER: u32 = u32::MAX;
        unsafe {
            let teb32 = teb.add(TEB32_AT);
            let put =
                |at: usize, value: u32| ptr::write_unaligned(teb32.add(at).cast::<u32>(), value);
            put(0x00, NO_EXCEPTION_HANDLER);
            self.describe(teb32, true);
            put(0x18, teb32 as u32); // NtTib.Self
            for at in [0x20, 0x6B4] {
                put(at, pid); // ClientId, RealClientId
                put(at + 4, tid);
            }
            put(0x30, peb32);
            put(0xFDC, (TEB32_AT as u32).wrapping_neg()); // WowTebOffset
            put(TEB32_STATIC_STRING, u32::from(TEB32_STATIC_BYTES) << 16);
            put(
                TEB32_STATIC_STRING + 4,
                (teb32 as usize + TEB32_STATIC_BUFFER) as u32,
            );
            for (wide, narrow) in SHARED_FIELDS {
                put(narrow, ptr::read_unaligned(teb.add(wide).cast::<u32>()));
            }
        }
    }

    /// The thread has ended. The program may have released or replaced the memory itself.
    pub fn free(self) {
        if !KEEP.load(Ordering::Acquire) {
            runtime::release_stack(self.start, self.base - self.start);
        }
    }
}

/// Where a new thread begins on its stack: the stack pointer for `RtlUserThreadStart`, the CONTEXT with it and the
/// other registers, and below that the stack pointer for `LdrInitializeThunk`. All of it is in the topmost page.
pub fn first_frames(base: usize) -> (u64, *mut u8, u64) {
    const HOME_SPACE: usize = 0x88;
    const CONTEXT_SIZE: usize = 0x4D0;
    let top = (base - HOME_SPACE) & !0xF;
    let context = (top - 0x40 - CONTEXT_SIZE) & !0xF;
    ((top - 8) as u64, context as *mut u8, context as u64)
}

// ---- Faults ----

/// What became of the access to a page that was not there
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It can be repeated.
    Grown,
    /// `STATUS_STACK_OVERFLOW`
    Overflow,
    /// `STATUS_GUARD_PAGE_VIOLATION`: a guard page that is not of the thread's own stack
    Guard,
}

/// The stack of the calling thread that a page belongs to
#[derive(Clone, Copy)]
struct Own {
    start: usize,
    limit: usize,
    guard: usize,
    limit_at: usize,
    narrow: bool,
}

fn guard_size(default: usize, guaranteed: usize) -> usize {
    if guaranteed == 0 {
        default
    } else {
        default.max(round_up(guaranteed, PAGE) + PAGE)
    }
}

fn own_stack(page: usize, host: bool) -> Option<Own> {
    let teb = runtime::current_teb() as usize;
    if teb < GRANULARITY {
        return None;
    }
    let wide = |at: usize| unsafe { ptr::read_unaligned((teb + at) as *const u64) } as usize;
    let (start, base) = (wide(TEB_START), wide(TEB_BASE));
    let low = WOW64_MODE.load(Ordering::Relaxed) != 0;
    let room = if host && !low { HOST_ROOM } else { 0 };
    if start != 0 && (start.saturating_sub(room)..base).contains(&page) {
        let guaranteed = unsafe { ptr::read_unaligned((teb + TEB_GUARANTEED) as *const u32) };
        return Some(Own {
            start,
            limit: wide(TEB_LIMIT),
            guard: guard_size(GUARD_64, guaranteed as usize),
            limit_at: teb + TEB_LIMIT,
            narrow: false,
        });
    }
    if !low {
        return None;
    }
    let teb32 = teb + TEB32_AT;
    let half = |at: usize| unsafe { ptr::read_unaligned((teb32 + at) as *const u32) } as usize;
    let (start, base) = (half(TEB32_START), half(TEB32_BASE));
    (start != 0 && (start..base).contains(&page)).then(|| Own {
        start,
        limit: half(TEB32_LIMIT),
        guard: guard_size(GUARD_32, half(TEB32_GUARANTEED)),
        limit_at: teb32 + TEB32_LIMIT,
        narrow: true,
    })
}

/// What a touch of `page` does to the stack from `start`: the lowest page that is committed now, the new guard, and
/// whether that was the last of the stack. `guard` is the size of the guard.
fn growth(start: usize, page: usize, guard: usize) -> (usize, core::ops::Range<usize>, bool) {
    let first = start + PAGE;
    if page < first + guard {
        (first, first..first, true)
    } else {
        (page, page - guard..page, false)
    }
}

/// `host`: the loader's own code did it, which may also go beyond the guard.
pub fn fault(address: usize, host: bool) -> Option<Fault> {
    let page = address & !(PAGE - 1);
    if page < GRANULARITY {
        return None;
    }
    let hit = guard_at(page);
    let own = own_stack(page, host);
    let Some(own) = own.filter(|own| hit.is_some() || (host && page < own.limit)) else {
        let (_, rights) = hit?;
        set_guards(page, PAGE, 0);
        unsafe { mprotect(page as *mut _, PAGE, runtime::host_protection(rights)) };
        runtime::report_protection(page, PAGE, rights);
        return Some(if host { Fault::Grown } else { Fault::Guard });
    };
    let end = hit.map_or(own.limit, |(end, _)| end);
    let (limit, guard_pages, last) = growth(own.start, page, own.guard);
    if page < own.start + PAGE {
        // Only the loader gets here: the pages that Windows does not know, and the lowest one.
        unsafe {
            mprotect(
                page as *mut _,
                own.start + PAGE - page,
                PROT_READ | PROT_WRITE,
            )
        };
    }
    commit(limit, end);
    guard(guard_pages.start, guard_pages.end);
    unsafe {
        if own.narrow {
            ptr::write_unaligned(own.limit_at as *mut u32, limit as u32);
        } else {
            ptr::write_unaligned(own.limit_at as *mut u64, limit as u64);
        }
    }
    Some(if last && !host {
        Fault::Overflow
    } else {
        Fault::Grown
    })
}

/// Lets a signal handler that cannot fault itself write `size` bytes below `top` on the thread's own stack.
pub fn make_room(top: usize, size: usize) {
    let last = top.saturating_sub(size) & !(PAGE - 1);
    let mut page = top.saturating_sub(1) & !(PAGE - 1);
    while page >= last && page >= GRANULARITY {
        if own_stack(page, true).is_some_and(|own| page < own.limit) || guard_at(page).is_some() {
            fault(page, true);
        }
        page -= PAGE;
    }
}

// ---- The stack for system calls and other signals ----

const HOST_STACK: usize = MEGABYTE;
const SYS_SIGALTSTACK: i64 = 131;
const SS_DISABLE: i32 = 2;

#[repr(C)]
struct SignalStack {
    sp: *mut core::ffi::c_void,
    flags: i32,
    _pad: i32,
    size: usize,
}

pub struct HostStack(usize);

impl HostStack {
    /// Every signal of the calling thread is handled there from now on.
    pub fn install() -> Option<HostStack> {
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;
        let rights = PROT_READ | PROT_WRITE;
        let memory = unsafe { mmap(ptr::null_mut(), HOST_STACK, rights, flags, -1, 0) };
        if memory == MAP_FAILED {
            return None;
        }
        // The end of it is a crash, not somebody else's memory.
        unsafe { mprotect(memory, PAGE, 0) };
        let stack = SignalStack {
            sp: unsafe { memory.byte_add(PAGE) },
            flags: 0,
            _pad: 0,
            size: HOST_STACK - PAGE,
        };
        let done = unsafe { syscall(SYS_SIGALTSTACK, &stack as *const SignalStack, 0usize) } == 0;
        let host = HostStack(memory as usize);
        if !done {
            host.remove();
            return None;
        }
        Some(host)
    }

    /// Not from a signal handler
    pub fn remove(self) {
        let none = SignalStack {
            sp: ptr::null_mut(),
            flags: SS_DISABLE,
            _pad: 0,
            size: 0,
        };
        unsafe {
            syscall(SYS_SIGALTSTACK, &none as *const SignalStack, 0usize);
            munmap(self.0 as *mut _, HOST_STACK);
        }
    }
}

// ---- Into Windows code and back ----

thread_local! {
    /// Where the thread goes on when its Windows part has ended; 0 for the first thread, which has nowhere to go
    static RETURN_TO: Cell<usize> = const { Cell::new(0) };
}

/// The x87 unit of a Windows thread computes with 53 bits, that of a Linux thread with 64.
pub const FIRST_CONTROL_WORD: i32 = 0x27F;

#[unsafe(naked)]
unsafe extern "sysv64" fn enter(
    _saved: *mut usize,
    _entry: usize,
    _context: usize,
    _ntdll: usize,
    _stack: usize,
    _fs: u16,
) {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        // Thread-local variables of the loader are out of reach from here on. The compiler does not know that,
        // so this cannot be done any earlier.
        "test r9w, r9w",
        "jz 2f",
        "mov fs, r9w",
        "2:",
        "mov rsp, r8",
        "sub rsp, 0x20",
        "mov dword ptr [rsp], {control}",
        "fninit",
        "fldcw [rsp]",
        "mov rax, rsi",
        // LdrInitializeThunk(context, ntdll), with the calling convention of Windows
        "xchg rcx, rdx",
        "xor r8d, r8d",
        "call rax",
        "ud2",
        control = const FIRST_CONTROL_WORD,
    );
}

#[unsafe(naked)]
unsafe extern "sysv64" fn back(_saved: usize) -> ! {
    naked_asm!(
        "mov rsp, rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    );
}

/// Runs a Windows thread from `LdrInitializeThunk` on until it ends.
///
/// # Safety
/// The addresses are those of a prepared thread, `stack` is on its Windows stack. The caller has set the thread's
/// system call dispatch to "block" and does nothing afterwards that needs the state from before. `fs` is the selector
/// of the 32-bit TEB in a 32-bit program, or 0.
pub unsafe fn run(entry: usize, context: usize, ntdll: usize, stack: usize, fs: u16) {
    let saved = RETURN_TO.with(Cell::as_ptr);
    unsafe { enter(saved, entry, context, ntdll, stack, fs) };
    RETURN_TO.set(0);
}

/// The Windows part of the calling thread is over: goes back to [`run`]. Returns if there is no way back.
pub fn leave() {
    const SYS_RT_SIGPROCMASK: i64 = 14;
    const SIG_SETMASK: i64 = 2;
    // Nothing may interrupt the thread any more but its own mistakes.
    const ILL: u64 = 1 << 3;
    const TRAP: u64 = 1 << 4;
    const BUS: u64 = 1 << 6;
    const FPE: u64 = 1 << 7;
    const SEGV: u64 = 1 << 10;
    let to = RETURN_TO.get();
    if to == 0 || GB_FD.load(Ordering::Acquire) < 0 {
        return;
    }
    let blocked = !(ILL | TRAP | BUS | FPE | SEGV);
    unsafe {
        syscall(
            SYS_RT_SIGPROCMASK,
            SIG_SETMASK,
            &blocked as *const u64,
            0usize,
            8usize,
        );
        back(to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMAGE: Size = Size {
        commit: 0x1000,
        reserve: 0x10_0000,
    };

    /// What Windows 11 makes of the sizes given to `NtCreateThreadEx`
    #[test]
    fn sizes_are_rounded_as_windows_does() {
        for (commit, reserve, committed, reserved) in [
            (0, 0, 0x1000, 0x10_0000),
            (0x4_0000, 0, 0x4_0000, 0x10_0000),
            (0x10_0000, 0, 0x10_0000, 0x10_0000),
            (0x11_9000, 0, 0x11_9000, 0x20_0000),
            (0x30_0000, 0, 0x30_0000, 0x30_0000),
            (0, 0x1_0000, 0x1000, 0x1_0000),
            (0, 0x1000, 0x1000, 0x10_0000),
            (0, 0x80_0000, 0x1000, 0x80_0000),
            (0, 100 * 1024, 0x1000, 0x2_0000),
            (0x1_0000, 0x1_0000, 0x1_0000, 0x10_0000),
            (0x2_0000, 0x1_0000, 0x2_0000, 0x10_0000),
            (1, 0, 0x1000, 0x10_0000),
        ] {
            let size = Size { commit, reserve }.resolved(IMAGE);
            assert_eq!(
                size,
                Size {
                    commit: committed,
                    reserve: reserved
                }
            );
        }
        let guard = |commit| {
            Size {
                commit,
                reserve: 0x10_0000,
            }
            .guard(GUARD_64)
        };
        assert_eq!(guard(0xF_C000), GUARD_64); // cmd.exe
        assert_eq!(guard(0xF_F000), 0);
        assert_eq!(guard(0x10_0000), 0);
    }

    #[test]
    fn the_guard_moves_down_and_stops_above_the_lowest_page() {
        let start = 0x100_0000;
        let page = |n: usize| start + n * PAGE;
        assert_eq!(
            growth(start, page(200), GUARD_64),
            (page(200), page(197)..page(200), false)
        );
        assert_eq!(
            growth(start, page(4), GUARD_64),
            (page(4), page(1)..page(4), false)
        );
        // Overflow at the third page of a 64-bit stack, at the second of a 32-bit one
        assert_eq!(
            growth(start, page(3), GUARD_64),
            (page(1), page(1)..page(1), true)
        );
        assert!(!growth(start, page(3), GUARD_32).2);
        assert!(growth(start, page(2), GUARD_32).2);
        // SetThreadStackGuarantee(0x4000): five pages
        assert_eq!(guard_size(GUARD_64, 0x4000), 5 * PAGE);
        assert_eq!(guard_size(GUARD_32, 0x4000), 5 * PAGE);
        assert_eq!(guard_size(GUARD_64, 0), GUARD_64);
        assert!(growth(start, page(5), 5 * PAGE).2);
        assert!(!growth(start, page(6), 5 * PAGE).2);
    }

    #[test]
    fn a_thread_comes_back_from_the_other_stack() {
        extern "win64" fn thread(context: usize, ntdll: usize, zero: usize) {
            assert_eq!((context, ntdll, zero), (0x11, 0x22, 0));
            unsafe { back(RETURN_TO.get()) }
        }
        let mut stack = vec![0u8; 0x1_0000];
        let top = (stack.as_mut_ptr() as usize + stack.len()) & !0xF;
        let entry = thread as *const () as usize;
        unsafe { run(entry, 0x11, 0x22, top, 0) };
        assert_eq!(RETURN_TO.get(), 0);
    }
}
