//! Pure clean-room, zero-copy Windows NT Registry Hive (`regf`) reader.
//!
//! Maps unmodified Windows `System32\config\{SOFTWARE, SYSTEM, DEFAULT}` hives
//! read-only into memory so `NtOpenKey` / `NtQueryValueKey` / `NtEnumerateKey` /
//! `NtEnumerateValueKey` serve authentic Windows CLSIDs, KnownFolders, NLS tables,
//! TimeZones, and Crypto Providers directly from the user's Windows ISO.

use crate::runtime::{MAP_FAILED, MAP_PRIVATE, PROT_READ, mmap, munmap};
use core::ffi::c_void;
use core::ptr;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;

const HBASE_BLOCK_SIZE: usize = 0x1000;

pub struct RegfHive {
    ptr: *const u8,
    len: usize,
    root_cell: u32,
}

unsafe impl Send for RegfHive {}
unsafe impl Sync for RegfHive {}

impl Drop for RegfHive {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe { munmap(self.ptr as *mut c_void, self.len) };
        }
    }
}

impl RegfHive {
    pub fn open(path: &Path) -> Option<Self> {
        let f = File::open(path).ok()?;
        let len = f.metadata().ok()?.len() as usize;
        if len < HBASE_BLOCK_SIZE + 64 {
            return None;
        }
        let mapped = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ,
                MAP_PRIVATE,
                f.as_raw_fd(),
                0,
            )
        };
        if mapped == MAP_FAILED {
            return None;
        }
        let ptr = mapped as *const u8;
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        if &bytes[0..4] != b"regf" {
            unsafe { munmap(mapped, len) };
            return None;
        }
        let root_cell = u32::from_le_bytes([bytes[0x24], bytes[0x25], bytes[0x26], bytes[0x27]]);
        Some(Self {
            ptr,
            len,
            root_cell,
        })
    }

    #[inline]
    fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn cell(&self, cell_off: u32) -> Option<&[u8]> {
        if cell_off == u32::MAX {
            return None;
        }
        let abs = HBASE_BLOCK_SIZE.checked_add(cell_off as usize)?;
        let b = self.bytes();
        let hdr = b.get(abs..abs + 4)?;
        let raw_sz = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let sz = raw_sz.unsigned_abs() as usize;
        if sz < 4 || abs.checked_add(sz)? > b.len() {
            return None;
        }
        Some(&b[abs + 4..abs + sz])
    }

    fn read_u16(b: &[u8], off: usize) -> Option<u16> {
        let s = b.get(off..off + 2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(b: &[u8], off: usize) -> Option<u32> {
        let s = b.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn decode_name(raw: &[u8], is_ascii: bool) -> String {
        if is_ascii {
            raw.iter().map(|&c| c as char).collect()
        } else {
            let mut u = Vec::with_capacity(raw.len() / 2);
            for ch in raw.as_chunks::<2>().0 {
                u.push(u16::from_le_bytes([ch[0], ch[1]]));
            }
            String::from_utf16_lossy(&u)
        }
    }

    fn nk_name(&self, cell_off: u32) -> Option<String> {
        let c = self.cell(cell_off)?;
        if c.get(0..2) != Some(b"nk") {
            return None;
        }
        let flags = Self::read_u16(c, 0x02)?;
        let nlen = Self::read_u16(c, 0x48)? as usize;
        let raw = c.get(0x4C..0x4C + nlen)?;
        Some(Self::decode_name(raw, (flags & 0x20) != 0))
    }

    fn collect_subkey_cells(&self, list_off: u32, out: &mut Vec<u32>, depth: usize) {
        if depth > 4 || list_off == u32::MAX {
            return;
        }
        let Some(c) = self.cell(list_off) else {
            return;
        };
        let Some(sig) = c.get(0..2) else {
            return;
        };
        let count = Self::read_u16(c, 2).unwrap_or(0) as usize;
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count {
                    if let Some(sub) = Self::read_u32(c, 4 + i * 8) {
                        out.push(sub);
                    }
                }
            }
            b"li" => {
                for i in 0..count {
                    if let Some(sub) = Self::read_u32(c, 4 + i * 4) {
                        out.push(sub);
                    }
                }
            }
            b"ri" => {
                for i in 0..count {
                    if let Some(sub_list) = Self::read_u32(c, 4 + i * 4) {
                        self.collect_subkey_cells(sub_list, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// Resolve a relative key path (e.g. `"Microsoft\\Windows\\CurrentVersion"`) to an `nk` cell offset.
    pub fn find_key(&self, rel_path: &str) -> Option<u32> {
        let mut cur = self.root_cell;
        for comp in rel_path.split('\\').filter(|s| !s.is_empty()) {
            let c = self.cell(cur)?;
            if c.get(0..2) != Some(b"nk") {
                return None;
            }
            let num_sub = Self::read_u32(c, 0x14)?;
            let list_off = Self::read_u32(c, 0x1C)?;
            if num_sub == 0 || list_off == u32::MAX {
                return None;
            }
            let mut subs = Vec::with_capacity((num_sub as usize).min(4096));
            self.collect_subkey_cells(list_off, &mut subs, 0);
            let mut found = None;
            for sub in subs {
                if let Some(name) = self.nk_name(sub)
                    && name.eq_ignore_ascii_case(comp)
                {
                    found = Some(sub);
                    break;
                }
            }
            cur = found?;
        }
        Some(cur)
    }

    pub fn subkey_name_at(&self, nk_cell: u32, index: usize) -> Option<String> {
        let c = self.cell(nk_cell)?;
        if c.get(0..2) != Some(b"nk") {
            return None;
        }
        let num_sub = Self::read_u32(c, 0x14)? as usize;
        if index >= num_sub {
            return None;
        }
        let list_off = Self::read_u32(c, 0x1C)?;
        let mut subs = Vec::with_capacity(num_sub.min(4096));
        self.collect_subkey_cells(list_off, &mut subs, 0);
        let sub_cell = *subs.get(index)?;
        self.nk_name(sub_cell)
    }

    fn read_vk(&self, vk_cell: u32) -> Option<(String, u32, Vec<u8>)> {
        let c = self.cell(vk_cell)?;
        if c.get(0..2) != Some(b"vk") {
            return None;
        }
        let nlen = Self::read_u16(c, 0x02)? as usize;
        let raw_dlen = Self::read_u32(c, 0x04)?;
        let data_off = Self::read_u32(c, 0x08)?;
        let data_type = Self::read_u32(c, 0x0C)?;
        let flags = Self::read_u16(c, 0x10)?;
        let name = if nlen == 0 {
            String::new()
        } else {
            let raw = c.get(0x14..0x14 + nlen)?;
            Self::decode_name(raw, (flags & 0x01) != 0)
        };
        let is_inline = (raw_dlen & 0x8000_0000) != 0;
        let dlen = (raw_dlen & 0x7FFF_FFFF) as usize;
        let data = if dlen == 0 {
            Vec::new()
        } else if is_inline {
            let b = data_off.to_le_bytes();
            b[..dlen.min(4)].to_vec()
        } else if let Some(dc) = self.cell(data_off) {
            if dlen > 16344 && dc.get(0..2) == Some(b"db") {
                let seg_cnt = Self::read_u16(dc, 2).unwrap_or(0) as usize;
                let seg_list_off = Self::read_u32(dc, 4).unwrap_or(u32::MAX);
                let mut out = Vec::with_capacity(dlen.min(1 << 20));
                if let Some(sl) = self.cell(seg_list_off) {
                    for i in 0..seg_cnt {
                        if out.len() >= dlen {
                            break;
                        }
                        if let Some(chunk_off) = Self::read_u32(sl, i * 4)
                            && let Some(chunk) = self.cell(chunk_off)
                        {
                            let take = (dlen - out.len()).min(chunk.len());
                            out.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
                out
            } else {
                dc[..dlen.min(dc.len())].to_vec()
            }
        } else {
            Vec::new()
        };
        Some((name, data_type, data))
    }

    pub fn query_value(&self, nk_cell: u32, val_name: &str) -> Option<(u32, Vec<u8>)> {
        let c = self.cell(nk_cell)?;
        if c.get(0..2) != Some(b"nk") {
            return None;
        }
        let num_vals = Self::read_u32(c, 0x24)? as usize;
        let val_list_off = Self::read_u32(c, 0x28)?;
        if num_vals == 0 || val_list_off == u32::MAX {
            return None;
        }
        let vl = self.cell(val_list_off)?;
        for i in 0..num_vals {
            let vk_off = Self::read_u32(vl, i * 4)?;
            if let Some((name, ty, data)) = self.read_vk(vk_off)
                && name.eq_ignore_ascii_case(val_name)
            {
                return Some((ty, data));
            }
        }
        None
    }

    pub fn value_at(&self, nk_cell: u32, index: usize) -> Option<(String, u32, Vec<u8>)> {
        let c = self.cell(nk_cell)?;
        if c.get(0..2) != Some(b"nk") {
            return None;
        }
        let num_vals = Self::read_u32(c, 0x24)? as usize;
        if index >= num_vals {
            return None;
        }
        let val_list_off = Self::read_u32(c, 0x28)?;
        let vl = self.cell(val_list_off)?;
        let vk_off = Self::read_u32(vl, index * 4)?;
        self.read_vk(vk_off)
    }

    /// The key's class name (UTF-16 code units). LSA derives its boot key from the class
    /// names of `Control\Lsa\{JD,Skew1,GBG,Data}`.
    pub fn class_name(&self, nk_cell: u32) -> Vec<u16> {
        const NK_CLASS_OFFSET: usize = 0x30;
        const NK_CLASS_LENGTH: usize = 0x4A;
        const NO_CELL: u32 = u32::MAX;
        let Some(c) = self.cell(nk_cell) else {
            return Vec::new();
        };
        if c.get(0..2) != Some(b"nk") {
            return Vec::new();
        }
        let off = Self::read_u32(c, NK_CLASS_OFFSET).unwrap_or(NO_CELL);
        let len = usize::from(Self::read_u16(c, NK_CLASS_LENGTH).unwrap_or(0));
        if off == NO_CELL || len == 0 {
            return Vec::new();
        }
        self.cell(off)
            .and_then(|cls| cls.get(..len))
            .map(|raw| {
                raw.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|ch| u16::from_le_bytes(*ch))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn key_counts(&self, nk_cell: u32) -> (u32, u32) {
        let Some(c) = self.cell(nk_cell) else {
            return (0, 0);
        };
        if c.get(0..2) != Some(b"nk") {
            return (0, 0);
        }
        let sub = Self::read_u32(c, 0x14).unwrap_or(0);
        let vals = Self::read_u32(c, 0x24).unwrap_or(0);
        (sub, vals)
    }
}
