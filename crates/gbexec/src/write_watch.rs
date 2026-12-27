// SPDX-License-Identifier: GPL-2.0-only
//! Memory with `MEM_WRITE_WATCH`: which of its pages were written since the program last asked. The garbage collector
//! of .NET works with it.
//!
//! Linux keeps the record. `userfaultfd` with asynchronous write protection (Linux 6.7) lets the first write to a
//! protected page through and only removes the protection, `PAGEMAP_SCAN` returns the pages without it and protects
//! them again in one step. A page that was never touched counts as unwritten, and the first touch as a write, even if
//! it only reads. It is the same on Windows 11.

use crate::runtime::{cut_ranges, ioctl, syscall};
use glassbone_uapi::{STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, OnceLock};

const PAGE: usize = 0x1000;

const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
const STATUS_INVALID_PARAMETER_1: i32 = 0xC000_00EFu32 as i32;
const STATUS_INVALID_PARAMETER_2: i32 = 0xC000_00F0u32 as i32;
const STATUS_INVALID_PARAMETER_4: i32 = 0xC000_00F2u32 as i32;
const STATUS_INVALID_PARAMETER_5: i32 = 0xC000_00F3u32 as i32;
const WRITE_WATCH_FLAG_RESET: u32 = 1;

const SYS_USERFAULTFD: i64 = 323;
const O_CLOEXEC: i32 = 0o2_000_000;
const O_NONBLOCK: i32 = 0o4_000;
/// Allowed without privileges. Writes by the kernel are seen as well: nobody has to handle their faults.
const UFFD_USER_MODE_ONLY: i32 = 1;
const UFFD_API: u64 = 0xAA;
const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 13;
const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;
const UFFDIO_API: u64 = 0xC018_AA3F;
const UFFDIO_REGISTER: u64 = 0xC020_AA00;
const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;

const PAGEMAP_SCAN: u64 = 0xC060_6610;
const PM_SCAN_WP_MATCHING: u64 = 1 << 0;
const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;
const PAGE_IS_WRITTEN: u64 = 1 << 1;
/// Without one of these a page was never touched. Linux calls it written as well, because it is not protected.
const PAGE_IS_PRESENT: u64 = 1 << 3;
const PAGE_IS_SWAPPED: u64 = 1 << 4;

#[repr(C)]
struct UffdApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct UffdRegister {
    start: u64,
    len: u64,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Default)]
struct ScanArg {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Region {
    start: u64,
    end: u64,
    categories: u64,
}

struct Watch {
    faults: OwnedFd,
    pagemap: File,
}

fn watch() -> Option<&'static Watch> {
    static WATCH: OnceLock<Option<Watch>> = OnceLock::new();
    WATCH
        .get_or_init(|| {
            let flags = O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY;
            let fd = unsafe { syscall(SYS_USERFAULTFD, i64::from(flags)) };
            if fd < 0 {
                return None;
            }
            let faults = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            let mut api = UffdApi {
                api: UFFD_API,
                features: UFFD_FEATURE_WP_ASYNC | UFFD_FEATURE_WP_UNPOPULATED,
                ioctls: 0,
            };
            if unsafe { ioctl(faults.as_raw_fd(), UFFDIO_API, &mut api) } != 0 {
                return None;
            }
            let pagemap = File::open("/proc/self/pagemap").ok()?;
            Some(Watch { faults, pagemap })
        })
        .as_ref()
}

/// The watched reservations: base and end
static WATCHED: Mutex<BTreeMap<usize, (usize, u32)>> = Mutex::new(BTreeMap::new());

fn watched(base: usize, end: usize) -> bool {
    WATCHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .range(..=base)
        .next_back()
        .is_some_and(|(_, &(limit, _))| end <= limit)
}

/// Begins to watch a new reservation. False if this Linux cannot do it.
pub fn begin(base: usize, len: usize) -> bool {
    let Some(watch) = watch() else {
        return false;
    };
    let mut register = UffdRegister {
        start: base as u64,
        len: len as u64,
        mode: UFFDIO_REGISTER_MODE_WP,
        ioctls: 0,
    };
    if unsafe { ioctl(watch.faults.as_raw_fd(), UFFDIO_REGISTER, &mut register) } != 0 {
        return false;
    }
    WATCHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(base, (base + len, 0));
    true
}

/// The memory was released.
pub fn end(base: usize, len: usize) {
    let mut map = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
    if !map.is_empty() {
        cut_ranges(&mut map, base, base.saturating_add(len), |_, _| {});
    }
}

/// Passes on up to `room` written pages of the range, in order. `reset`: they count as unwritten from now on.
fn scan(
    base: usize,
    end: usize,
    reset: bool,
    room: usize,
    mut page: impl FnMut(usize),
) -> Option<usize> {
    let watch = watch()?;
    let mut regions = [Region::default(); 128];
    let mut at = base;
    let mut count = 0;
    while at < end && count < room {
        let mut arg = ScanArg {
            size: size_of::<ScanArg>() as u64,
            flags: PM_SCAN_CHECK_WPASYNC | if reset { PM_SCAN_WP_MATCHING } else { 0 },
            start: at as u64,
            end: end as u64,
            vec: regions.as_mut_ptr() as u64,
            vec_len: regions.len() as u64,
            max_pages: (room - count) as u64,
            category_mask: PAGE_IS_WRITTEN,
            category_anyof_mask: PAGE_IS_PRESENT | PAGE_IS_SWAPPED,
            return_mask: PAGE_IS_WRITTEN,
            ..Default::default()
        };
        let found = unsafe { ioctl(watch.pagemap.as_raw_fd(), PAGEMAP_SCAN, &mut arg) };
        let found = regions.get(..usize::try_from(found).ok()?)?;
        for region in found {
            for address in (region.start as usize..region.end as usize).step_by(PAGE) {
                page(address);
                count += 1;
            }
        }
        let next = arg.walk_end as usize;
        if next <= at {
            return None;
        }
        at = next;
    }
    Some(count)
}

/// The pages count as unwritten from now on.
pub fn forget(base: usize, len: usize) {
    let end = base.saturating_add(len);
    if watched(base, end) {
        let _ = scan(base, end, true, usize::MAX, |_| {});
    }
}

fn pages(base: u64, size: u64) -> Option<(usize, usize)> {
    let end = base.checked_add(size)?.checked_add(PAGE as u64 - 1)? as usize & !(PAGE - 1);
    let base = base as usize & !(PAGE - 1);
    watched(base, end).then_some((base, end))
}

/// `NtGetWriteWatch(ProcessHandle, Flags, BaseAddress, RegionSize, Addresses, Entries, Granularity)`
///
/// # Safety
/// The arguments are those of the system call: the last three point to memory of the program.
pub unsafe fn get(args: &[u64; 11], own: bool) -> i32 {
    if !own {
        return STATUS_NOT_SUPPORTED;
    }
    let (flags, addresses, entries, granularity) = (
        args[1] as u32,
        args[4] as *mut u64,
        args[5] as *mut u64,
        args[6] as *mut u32,
    );
    if flags & !WRITE_WATCH_FLAG_RESET != 0 {
        return STATUS_INVALID_PARAMETER_2;
    }
    if args[3] == 0 {
        return STATUS_INVALID_PARAMETER_4;
    }
    if addresses.is_null() || entries.is_null() || granularity.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let room = unsafe { entries.read_unaligned() } as usize;
    if room == 0 {
        return STATUS_INVALID_PARAMETER_5;
    }
    let Some((base, end)) = pages(args[2], args[3]) else {
        return STATUS_INVALID_PARAMETER_1;
    };
    let mut next = addresses;
    let reset = flags & WRITE_WATCH_FLAG_RESET != 0;
    let count = scan(base, end, reset, room, |page| unsafe {
        next.write_unaligned(page as u64);
        next = next.add(1);
    });
    let Some(count) = count else {
        return STATUS_NOT_SUPPORTED;
    };
    unsafe {
        entries.write_unaligned(count as u64);
        granularity.write_unaligned(PAGE as u32);
    }
    STATUS_SUCCESS
}

/// `NtResetWriteWatch(ProcessHandle, BaseAddress, RegionSize)`
pub fn reset(args: &[u64; 11], own: bool) -> i32 {
    if !own {
        return STATUS_NOT_SUPPORTED;
    }
    let Some((base, end)) = pages(args[1], args[2]).filter(|(base, end)| base < end) else {
        return STATUS_INVALID_PARAMETER_1;
    };
    match scan(base, end, true, usize::MAX, |_| {}) {
        Some(_) => STATUS_SUCCESS,
        None => STATUS_NOT_SUPPORTED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, mmap, munmap};

    #[test]
    fn written_pages_are_reported_once() {
        const PAGES: usize = 16;
        let rights = PROT_READ | PROT_WRITE;
        let len = PAGES * PAGE;
        let memory = unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                rights,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        } as usize;
        if !begin(memory, len) {
            eprintln!("this Linux cannot watch writes");
            return;
        }
        let ask = |flags: u64, room: u64| {
            let (mut found, mut count, mut unit) = ([0u64; PAGES], room, 0u32);
            let args = [
                u64::MAX,
                flags,
                memory as u64,
                len as u64,
                found.as_mut_ptr() as u64,
                &mut count as *mut u64 as u64,
                &mut unit as *mut u32 as u64,
                0,
                0,
                0,
                0,
            ];
            assert_eq!(unsafe { get(&args, true) }, STATUS_SUCCESS);
            assert_eq!(unit, PAGE as u32);
            found[..count as usize]
                .iter()
                .map(|page| (*page as usize - memory) / PAGE)
                .collect::<Vec<_>>()
        };
        let write = |page: usize| unsafe {
            ((memory + page * PAGE + 5) as *mut u8).write_volatile(1);
        };
        assert_eq!(ask(0, 16), []);
        for page in [3, 5, 6, 15] {
            write(page);
        }
        assert_eq!(ask(0, 16), [3, 5, 6, 15]);
        assert_eq!(ask(1, 2), [3, 5]);
        assert_eq!(ask(0, 16), [6, 15]);
        write(3);
        forget(memory + 6 * PAGE, PAGE);
        assert_eq!(ask(1, 16), [3, 15]);
        assert_eq!(ask(0, 16), []);
        end(memory, len);
        assert!(!watched(memory, memory + PAGE));
        unsafe { munmap(memory as *mut _, len) };
    }
}
