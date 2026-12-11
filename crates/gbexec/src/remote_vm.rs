//! Virtual memory one process allocates in another (NtAllocateVirtualMemory and
//! NtFreeVirtualMemory with a foreign process handle; KsecDD's ALLOC_VM / FREE_VM).
//!
//! Windows' memory manager can commit pages in any process. Linux processes cannot map
//! memory into each other, so every gbexec process maps a shared arena at startup
//! (`/dev/shm/gb_rvm_<pid>`, sparse) and other processes allocate pages from it: the
//! address is valid in the owner at once, and the allocator writes the data with
//! NtWriteVirtualMemory (process_vm_writev) or through its own mapping of the arena.
//! LSA hands every caller its results this way.
//!
//! Layout: one header page { magic, owner base, size, lock } and a page bitmap, then the
//! allocatable pages. Bitmap bit set = page in use; a run's first page also records the
//! run length so a free needs only the address.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::runtime::{MAP_FAILED, PROT_READ, PROT_WRITE, mmap};

const ARENA_SIZE: usize = 64 << 20;
const PAGE: usize = 4096;
const PAGES: usize = ARENA_SIZE / PAGE;
const MAGIC: u64 = 0x4742_5256_4D41_524E; // "GBRVMARN"
const HDR_MAGIC: usize = 0x00;
const HDR_OWNER_BASE: usize = 0x08;
const HDR_SIZE: usize = 0x10;
const HDR_LOCK: usize = 0x18;
const BITMAP_OFF: usize = 0x40;
/// Run lengths (u32 per page), after the bitmap.
const RUNS_OFF: usize = BITMAP_OFF + PAGES / 8;
/// Pages holding the header, bitmap and run table.
const META_PAGES: usize = (RUNS_OFF + PAGES * 4).div_ceil(PAGE);
const MAP_SHARED: i32 = 0x01;
const MAP_32BIT: i32 = 0x40;
const OWNER_WAIT: Duration = Duration::from_secs(2);
const OWNER_POLL: Duration = Duration::from_millis(5);

pub const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
pub const STATUS_PROCESS_IS_TERMINATING: i32 = 0xC000_010Au32 as i32;
pub const STATUS_MEMORY_NOT_ALLOCATED: i32 = 0xC000_00A0u32 as i32;

/// This process's own arena base (0 until mapped).
static OWN_BASE: AtomicU64 = AtomicU64::new(0);
/// Arenas of other processes mapped here: pid -> local base.
fn peers() -> &'static Mutex<HashMap<i32, usize>> {
    static PEERS: OnceLock<Mutex<HashMap<i32, usize>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn arena_path(pid: i32) -> String {
    format!("/dev/shm/gb_rvm_{pid}")
}

fn map_file(file: &std::fs::File, low32: bool) -> Option<usize> {
    let flags = MAP_SHARED | if low32 { MAP_32BIT } else { 0 };
    let p = unsafe {
        mmap(
            core::ptr::null_mut(),
            ARENA_SIZE,
            PROT_READ | PROT_WRITE,
            flags,
            file.as_raw_fd(),
            0,
        )
    };
    (p != MAP_FAILED).then_some(p as usize)
}

fn hdr_u64(base: usize, off: usize) -> &'static AtomicU64 {
    unsafe { &*((base + off) as *const AtomicU64) }
}

fn lock(base: usize) -> &'static AtomicU32 {
    unsafe { &*((base + HDR_LOCK) as *const AtomicU32) }
}

/// Map this process's arena; `low32` keeps it below 2 GiB for 32-bit (WoW64) code.
pub fn init_own_arena(low32: bool) {
    let pid = std::process::id() as i32;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(arena_path(pid))
    else {
        return;
    };
    if file.set_len(ARENA_SIZE as u64).is_err() {
        return;
    }
    let Some(base) = map_file(&file, low32) else {
        return;
    };
    hdr_u64(base, HDR_OWNER_BASE).store(base as u64, Ordering::Relaxed);
    hdr_u64(base, HDR_SIZE).store(ARENA_SIZE as u64, Ordering::Relaxed);
    hdr_u64(base, HDR_MAGIC).store(MAGIC, Ordering::Release);
    OWN_BASE.store(base as u64, Ordering::Release);
}

/// Remove this process's arena file (the mapping lives until the process ends).
pub fn remove_own_arena() {
    if OWN_BASE.load(Ordering::Acquire) != 0 {
        let _ = std::fs::remove_file(arena_path(std::process::id() as i32));
    }
}

/// Local base of `pid`'s arena, mapping it on first use. The owner maps its arena at
/// startup; a process created a moment ago gets a short grace period.
fn peer_base(pid: i32) -> Option<usize> {
    if let Some(&b) = peers().lock().ok()?.get(&pid) {
        return Some(b);
    }
    let deadline = Instant::now() + OWNER_WAIT;
    let base = loop {
        if let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(arena_path(pid))
            && let Some(b) = map_file(&file, false)
        {
            if hdr_u64(b, HDR_MAGIC).load(Ordering::Acquire) == MAGIC {
                break b;
            }
            unsafe { crate::runtime::munmap(b as *mut core::ffi::c_void, ARENA_SIZE) };
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(OWNER_POLL);
    };
    peers().lock().ok()?.insert(pid, base);
    Some(base)
}

struct ArenaLock(usize);
impl ArenaLock {
    fn take(base: usize) -> Self {
        while lock(base)
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self(base)
    }
}
impl Drop for ArenaLock {
    fn drop(&mut self) {
        lock(self.0).store(0, Ordering::Release);
    }
}

fn bit(base: usize, page: usize) -> bool {
    let byte = unsafe { *((base + BITMAP_OFF + page / 8) as *const u8) };
    byte & (1 << (page % 8)) != 0
}

fn set_bit(base: usize, page: usize, on: bool) {
    let p = (base + BITMAP_OFF + page / 8) as *mut u8;
    unsafe {
        if on {
            *p |= 1 << (page % 8);
        } else {
            *p &= !(1 << (page % 8));
        }
    }
}

fn run_len(base: usize, page: usize) -> &'static mut u32 {
    unsafe { &mut *((base + RUNS_OFF + page * 4) as *mut u32) }
}

/// Allocate `size` bytes (zeroed, read/write) in the arena mapped locally at `base`.
/// Returns the offset of the run.
fn alloc_in(base: usize, size: usize) -> Option<usize> {
    let pages = size.div_ceil(PAGE).max(1);
    let _g = ArenaLock::take(base);
    let mut start = META_PAGES;
    while start + pages <= PAGES {
        match (start..start + pages).find(|&p| bit(base, p)) {
            Some(used) => start = used + 1,
            None => {
                for p in start..start + pages {
                    set_bit(base, p, true);
                }
                *run_len(base, start) = pages as u32;
                let off = start * PAGE;
                unsafe { core::ptr::write_bytes((base + off) as *mut u8, 0, pages * PAGE) };
                return Some(off);
            }
        }
    }
    None
}

/// Free the run starting at `off` in the arena mapped locally at `base`.
fn free_in(base: usize, off: usize) -> bool {
    if !off.is_multiple_of(PAGE) || off / PAGE < META_PAGES || off >= ARENA_SIZE {
        return false;
    }
    let page = off / PAGE;
    let _g = ArenaLock::take(base);
    let pages = *run_len(base, page) as usize;
    if pages == 0 || !bit(base, page) {
        return false;
    }
    for p in page..(page + pages).min(PAGES) {
        set_bit(base, p, false);
    }
    *run_len(base, page) = 0;
    true
}

/// NtAllocateVirtualMemory in process `pid`: the owner's address of a zeroed run.
pub fn alloc(pid: i32, size: usize) -> Result<(u64, usize), i32> {
    if size == 0 || size > ARENA_SIZE {
        return Err(STATUS_NO_MEMORY);
    }
    let base = peer_base(pid).ok_or(STATUS_PROCESS_IS_TERMINATING)?;
    let owner = hdr_u64(base, HDR_OWNER_BASE).load(Ordering::Acquire);
    let off = alloc_in(base, size).ok_or(STATUS_NO_MEMORY)?;
    Ok((owner + off as u64, size.div_ceil(PAGE) * PAGE))
}

/// NtFreeVirtualMemory(MEM_RELEASE) in process `pid` for an arena address.
pub fn free(pid: i32, addr: u64) -> i32 {
    let Some(base) = peer_base(pid) else {
        return STATUS_PROCESS_IS_TERMINATING;
    };
    let owner = hdr_u64(base, HDR_OWNER_BASE).load(Ordering::Acquire);
    match addr.checked_sub(owner) {
        Some(off) if free_in(base, off as usize) => 0,
        _ => STATUS_MEMORY_NOT_ALLOCATED,
    }
}

/// The owner frees memory another process allocated for it (e.g. LsaFreeReturnBuffer):
/// true when `addr` was an arena run.
pub fn free_own(addr: u64) -> bool {
    let base = OWN_BASE.load(Ordering::Acquire) as usize;
    if base == 0 || addr < base as u64 || addr >= (base + ARENA_SIZE) as u64 {
        return false;
    }
    free_in(base, (addr - base as u64) as usize)
}

/// Whether `addr` lies in this process's arena.
pub fn in_own_arena(addr: u64) -> bool {
    let base = OWN_BASE.load(Ordering::Acquire);
    base != 0 && addr >= base && addr < base + ARENA_SIZE as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anon_arena() -> usize {
        let p = unsafe {
            mmap(
                core::ptr::null_mut(),
                ARENA_SIZE,
                PROT_READ | PROT_WRITE,
                0x22, // MAP_PRIVATE | MAP_ANONYMOUS
                -1,
                0,
            )
        };
        assert_ne!(p, MAP_FAILED);
        p as usize
    }

    #[test]
    fn runs_allocate_after_the_metadata_and_free_by_address() {
        let base = anon_arena();
        let a = alloc_in(base, 100).unwrap();
        let b = alloc_in(base, 3 * PAGE).unwrap();
        assert_eq!(a, META_PAGES * PAGE);
        assert_eq!(b, a + PAGE);
        assert!(free_in(base, a));
        assert!(!free_in(base, a), "double free");
        assert_eq!(alloc_in(base, PAGE).unwrap(), a, "freed page is reused");
        assert!(free_in(base, b));
        assert!(alloc_in(base, ARENA_SIZE).is_none());
        unsafe { crate::runtime::munmap(base as *mut core::ffi::c_void, ARENA_SIZE) };
    }
}
