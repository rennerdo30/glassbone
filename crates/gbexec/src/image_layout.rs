//! Program images that all programs share (docs/KERNEL.md, stage K7a).
//!
//! `glassbone.ko` lays an image out once and relocates it once. A program maps that
//! layout copy on write, so only the pages it changes cost memory of their own.

use std::ffi::c_void;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::Ordering;

use glassbone_pe::PeMeta;

use crate::runtime::{
    GB_FD, MAP_ANONYMOUS, MAP_FAILED, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_EXEC,
    PROT_READ, PROT_WRITE, ioctl, mmap, mprotect, munmap,
};

const PAGE: usize = 4096;
/// Windows places every view on a multiple of this.
const GRANULARITY: usize = 0x1_0000;

pub struct ImageLayout {
    fd: OwnedFd,
    base: usize,
    size: usize,
    pub file_size: u32,
}

impl ImageLayout {
    /// The layout of a file that a program has open, at the address all programs use.
    pub fn of_handle(file: u64) -> Option<Self> {
        Self::request(glassbone_uapi::GbImageLayout {
            file_handle: file,
            ..Default::default()
        })
        .ok()
    }

    /// The image file itself, to read. A program that starts another one may only have the right to execute it.
    pub fn file_of_handle(file: u64) -> Result<File, i32> {
        Self::request(glassbone_uapi::GbImageLayout {
            file_handle: file,
            flags: glassbone_uapi::GB_IMAGE_LAYOUT_FILE,
            ..Default::default()
        })
        .map(|image| File::from(image.fd))
    }

    /// The layout behind an image section and the NT path of its file. `None` for all other sections; an error if
    /// the handle does not allow a view with this protection.
    pub fn of_section(section: u64, protect: u32) -> Result<Option<(Self, String)>, i32> {
        const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
        const STATUS_INVALID_PAGE_PROTECTION: i32 = 0xC000_0045u32 as i32;
        let mut name = [0u8; glassbone_uapi::GLASSBONE_MAX_WIN_PATH];
        let layout = match Self::request(glassbone_uapi::GbImageLayout {
            file_handle: section,
            flags: glassbone_uapi::GB_IMAGE_LAYOUT_SECTION,
            name: name.as_mut_ptr() as u64,
            name_room: name.len() as u32,
            protect,
            ..Default::default()
        }) {
            Ok(layout) => layout,
            Err(st @ (STATUS_ACCESS_DENIED | STATUS_INVALID_PAGE_PROTECTION)) => return Err(st),
            Err(_) => return Ok(None),
        };
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        Ok(Some((
            layout,
            String::from_utf8_lossy(&name[..end]).into_owned(),
        )))
    }

    /// The layout of a file at the address the file asks for.
    pub fn at_preferred_base(file: &File) -> Option<Self> {
        Self::request(glassbone_uapi::GbImageLayout {
            file_fd: file.as_raw_fd(),
            flags: glassbone_uapi::GB_IMAGE_LAYOUT_PREFERRED,
            ..Default::default()
        })
        .ok()
    }

    /// An error when the kernel has no layout for the file. The caller then lays out a copy.
    fn request(mut layout: glassbone_uapi::GbImageLayout) -> Result<Self, i32> {
        let device = GB_FD.load(Ordering::Acquire);
        if device < 0
            || unsafe {
                ioctl(
                    device,
                    glassbone_uapi::GLASSBONE_IOC_IMAGE_LAYOUT,
                    &mut layout,
                )
            } != 0
            || layout.status < 0
            || layout.fd < 0
        {
            return Err(layout.status);
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(layout.fd) },
            base: layout.base as usize,
            size: (layout.size as usize).next_multiple_of(PAGE),
            file_size: layout.file_size,
        })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// Whether a 32-bit pointer reaches the address that all programs use.
    pub fn is_low(&self) -> bool {
        self.base >> 32 == 0
    }

    fn map_at(&self, address: usize, flags: i32) -> Option<*mut c_void> {
        let mapped = unsafe {
            mmap(
                address as *mut c_void,
                self.size,
                PROT_READ,
                MAP_PRIVATE | flags,
                self.fd.as_raw_fd(),
                0,
            )
        };
        (mapped != MAP_FAILED).then_some(mapped)
    }

    /// Looks at the image without leaving it mapped.
    pub fn inspect<T>(&self, look: impl FnOnce(&[u8]) -> T) -> Option<T> {
        let mapped = self.map_at(0, 0)?;
        let result = look(unsafe { core::slice::from_raw_parts(mapped.cast::<u8>(), self.size) });
        unsafe { munmap(mapped, self.size) };
        Some(result)
    }

    /// Maps the image read-only at its base.
    pub fn map_at_base(&self) -> Option<*mut c_void> {
        let mapped = self.map_at(self.base, MAP_FIXED_NOREPLACE)?;
        if mapped as usize != self.base {
            unsafe { munmap(mapped, self.size) };
            return None;
        }
        Some(mapped)
    }

    /// Maps the image read-only where a 32-bit pointer reaches it.
    pub fn map_low(&self) -> Option<*mut c_void> {
        let start = crate::runtime::alloc_low32_pages(self.size, 0, 0)? as usize;
        let mapped = self.map_at(start, MAP_FIXED);
        let reserved = self.size.next_multiple_of(GRANULARITY);
        let kept = if mapped.is_some() { self.size } else { 0 };
        if reserved > kept {
            unsafe { munmap((start + kept) as *mut c_void, reserved - kept) };
        }
        mapped
    }

    /// Maps the image read-only at its base or, when that is taken, somewhere else.
    pub fn map(&self) -> Option<*mut c_void> {
        if let Some(mapped) = self.map_at_base() {
            return Some(mapped);
        }
        let reserved = self.size + GRANULARITY;
        let start = unsafe {
            mmap(
                ptr::null_mut(),
                reserved,
                0,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if start == MAP_FAILED {
            return None;
        }
        let start = start as usize;
        let address = start.next_multiple_of(GRANULARITY);
        let mapped = self.map_at(address, MAP_FIXED);
        let end = address + if mapped.is_some() { self.size } else { 0 };
        unsafe {
            if address > start {
                munmap(start as *mut c_void, address - start);
            }
            if start + reserved > end {
                munmap(end as *mut c_void, start + reserved - end);
            }
        }
        mapped
    }
}

/// The access every page of a laid out image gets from its section table.
pub fn page_access(image: &[u8], meta: &PeMeta, pages: usize) -> Option<Vec<i32>> {
    let mut access = vec![PROT_READ; pages];
    glassbone_pe::for_each_section(image, meta, |s| {
        let size = if s.virtual_size != 0 {
            s.virtual_size
        } else {
            s.raw_size
        };
        if size == 0 || s.virtual_address >= meta.size_of_image {
            return;
        }
        let first = s.virtual_address as usize / PAGE;
        let last = (s.virtual_address as usize + size as usize)
            .div_ceil(PAGE)
            .min(pages);
        let mut protection = PROT_READ;
        if s.characteristics & glassbone_pe::PE_SCN_MEM_EXECUTE != 0 {
            protection |= PROT_EXEC;
        }
        if s.characteristics & glassbone_pe::PE_SCN_MEM_WRITE != 0 {
            protection |= PROT_WRITE;
        }
        for page in &mut access[first..last] {
            *page |= protection;
        }
    })
    .ok()?;
    Some(access)
}

/// Applies the access page by page, with one call for every run of equal pages.
pub fn protect(base: usize, access: &[i32]) -> bool {
    let mut first = 0;
    for run in access.chunk_by(|a, b| a == b) {
        let start = (base + first * PAGE) as *mut c_void;
        if unsafe { mprotect(start, run.len() * PAGE, run[0]) } != 0 {
            return false;
        }
        first += run.len();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_is_applied_in_runs() {
        const PAGES: usize = 5;
        let memory = unsafe {
            mmap(
                ptr::null_mut(),
                PAGES * PAGE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(memory, MAP_FAILED);
        let writable = PROT_READ | PROT_WRITE;
        let access = [PROT_READ, PROT_READ, writable, writable, PROT_READ];
        assert!(protect(memory as usize, &access));
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let start = memory as usize + 2 * PAGE;
        let line = maps
            .lines()
            .find(|l| l.starts_with(&format!("{start:x}-")))
            .expect("the writable run is a mapping of its own");
        assert!(line.starts_with(&format!("{start:x}-{:x} rw-p", start + 2 * PAGE)));
        unsafe { munmap(memory, PAGES * PAGE) };
    }
}
