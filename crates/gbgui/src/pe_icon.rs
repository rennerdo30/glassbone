//! Read-only PE inspection for the launcher: machine type (x64 / x86) and the
//! primary `RT_GROUP_ICON` → `RT_ICON` DIB, decoded to a premultiplied image.
//! Same approach as `gbexec::wayland::extract_pe_icon_argb`.

use crate::gfx::Image;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const PE32PLUS_MAGIC: u16 = 0x20b;
const MAX_ICON_FILE_BYTES: u64 = 512 * 1024 * 1024;
const PREFERRED_ICON_PX: i32 = 64;
/// Offset of `Subsystem` in both PE32 and PE32+ optional headers.
const OPT_SUBSYSTEM: usize = 68;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X64,
    X86,
    Other,
}

fn le16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn le32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub struct PeInfo {
    pub arch: Arch,
    /// `IMAGE_SUBSYSTEM_WINDOWS_CUI` (console program).
    pub console: bool,
}

/// Machine type and subsystem from the PE headers (reads only the first 4 KiB).
pub fn pe_info(path: &str) -> Option<PeInfo> {
    let mut f = File::open(path).ok()?;
    let mut head = vec![0u8; 4096];
    let n = f.read(&mut head).ok()?;
    head.truncate(n);
    if head.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = le32(&head, 0x3c)? as usize;
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let arch = match le16(&head, pe + 4)? {
        IMAGE_FILE_MACHINE_AMD64 => Arch::X64,
        IMAGE_FILE_MACHINE_I386 => Arch::X86,
        _ => Arch::Other,
    };
    let subsystem = le16(&head, pe + 24 + OPT_SUBSYSTEM).unwrap_or(0);
    Some(PeInfo {
        arch,
        console: subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI,
    })
}

struct Pe {
    data: Vec<u8>,
    secs: Vec<(usize, usize, usize)>,
    rsrc: usize,
}

impl Pe {
    fn off(&self, rva: usize) -> Option<usize> {
        self.secs
            .iter()
            .find(|&&(va, sz, _)| rva >= va && rva < va + sz)
            .map(|&(va, _, raw)| raw + (rva - va))
            .filter(|&o| o < self.data.len())
    }

    fn entries(&self, dir: usize) -> Vec<(u32, bool, usize)> {
        let d = &self.data;
        let (Some(nn), Some(ni)) = (le16(d, dir + 12), le16(d, dir + 14)) else {
            return Vec::new();
        };
        (0..(nn as usize + ni as usize))
            .filter_map(|i| {
                let e = dir + 16 + i * 8;
                let id = le32(d, e)?;
                let raw = le32(d, e + 4)?;
                Some((id, raw & 0x8000_0000 != 0, (raw & 0x7fff_ffff) as usize))
            })
            .collect()
    }

    fn leaf(&self, entry: usize) -> Option<&[u8]> {
        let eo = self.rsrc + entry;
        let rva = le32(&self.data, eo)? as usize;
        let size = le32(&self.data, eo + 4)? as usize;
        let o = self.off(rva)?;
        self.data.get(o..o + size)
    }

    /// First data leaf under a name/id directory entry (language level).
    fn first_leaf(&self, sub: usize) -> Option<&[u8]> {
        let (_, is_dir, lang) = *self.entries(self.rsrc + sub).first()?;
        if is_dir { None } else { self.leaf(lang) }
    }
}

fn load_pe(path: &str) -> Option<Pe> {
    let mut f = File::open(path).ok()?;
    let len = f.seek(SeekFrom::End(0)).ok()?;
    if len > MAX_ICON_FILE_BYTES {
        return None;
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut data = Vec::with_capacity(len as usize);
    f.read_to_end(&mut data).ok()?;
    if data.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = le32(&data, 0x3c)? as usize;
    if data.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = le16(&data, pe + 6)? as usize;
    let optsz = le16(&data, pe + 20)? as usize;
    let opt = pe + 24;
    let dd = if le16(&data, opt)? == PE32PLUS_MAGIC {
        opt + 112
    } else {
        opt + 96
    };
    let rsrc_rva = le32(&data, dd + 16)? as usize;
    if rsrc_rva == 0 {
        return None;
    }
    let mut secs = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let o = opt + optsz + i * 40;
        let vsz = le32(&data, o + 8)? as usize;
        let va = le32(&data, o + 12)? as usize;
        let rsz = le32(&data, o + 16)? as usize;
        let raw = le32(&data, o + 20)? as usize;
        secs.push((va, vsz.max(rsz), raw));
    }
    let mut p = Pe {
        data,
        secs,
        rsrc: 0,
    };
    p.rsrc = p.off(rsrc_rva)?;
    Some(p)
}

/// Decode the executable's primary icon (best uncompressed DIB near 64 px).
pub fn load_icon(path: &str) -> Option<Image> {
    let pe = load_pe(path)?;
    let mut icons: HashMap<u32, &[u8]> = HashMap::new();
    let mut group: Vec<u32> = Vec::new();
    for (ty, is_dir, sub) in pe.entries(pe.rsrc) {
        if !is_dir {
            continue;
        }
        if ty == RT_ICON {
            for (id, d2, sub2) in pe.entries(pe.rsrc + sub) {
                if d2 && let Some(b) = pe.first_leaf(sub2) {
                    icons.insert(id, b);
                }
            }
        } else if ty == RT_GROUP_ICON && group.is_empty() {
            for (_, d2, sub2) in pe.entries(pe.rsrc + sub) {
                if !d2 {
                    continue;
                }
                if let Some(b) = pe.first_leaf(sub2) {
                    let count = le16(b, 4).unwrap_or(0) as usize;
                    group = (0..count)
                        .filter_map(|i| le16(b, 6 + i * 14 + 12).map(u32::from))
                        .collect();
                    break;
                }
            }
        }
    }
    let candidates: Vec<&[u8]> = if group.is_empty() {
        icons.values().copied().collect()
    } else {
        group
            .iter()
            .filter_map(|id| icons.get(id).copied())
            .collect()
    };
    let mut best: Option<(i32, &[u8])> = None;
    for raw in candidates {
        let Some((w, bpp)) = dib_info(raw) else {
            continue;
        };
        let score = -(w - PREFERRED_ICON_PX).abs() * 2
            + if bpp == 32 { 40 } else { 0 }
            + if w >= PREFERRED_ICON_PX { 1 } else { 0 };
        if best.is_none_or(|(s, _)| score > s) {
            best = Some((score, raw));
        }
    }
    decode_dib(best?.1)
}

fn dib_info(raw: &[u8]) -> Option<(i32, u16)> {
    if raw.starts_with(b"\x89PNG") {
        return None;
    }
    let hdr = le32(raw, 0)? as usize;
    let w = le32(raw, 4)? as i32;
    let bpp = le16(raw, 14)?;
    let comp = le32(raw, 16)?;
    (hdr >= 40 && comp == 0 && w > 0 && w <= 256 && (bpp == 32 || bpp == 24)).then_some((w, bpp))
}

fn decode_dib(raw: &[u8]) -> Option<Image> {
    let hdr = le32(raw, 0)? as usize;
    let w = le32(raw, 4)? as usize;
    let h = (le32(raw, 8)? as i32 / 2).max(1) as usize;
    let bpp = le16(raw, 14)? as usize;
    let row_bytes = (w * bpp).div_ceil(32) * 4;
    let xor = hdr;
    let and = xor + row_bytes * h;
    let and_stride = w.div_ceil(32) * 4;
    let has_and = and + and_stride * h <= raw.len();
    if and > raw.len() {
        return None;
    }
    let masked = |x: usize, sy: usize| -> bool {
        has_and && raw[and + sy * and_stride + x / 8] & (0x80 >> (x % 8)) != 0
    };
    let any_alpha = bpp == 32
        && (0..w * h).any(|i| {
            let (x, y) = (i % w, i / w);
            raw[xor + y * row_bytes + x * 4 + 3] != 0
        });
    let mut px = vec![0u32; w * h];
    for y in 0..h {
        let sy = h - 1 - y;
        let row = &raw[xor + sy * row_bytes..xor + (sy + 1) * row_bytes];
        for x in 0..w {
            let (b, g, r, a) = if bpp == 32 {
                let a = if any_alpha {
                    row[x * 4 + 3] as u32
                } else if masked(x, sy) {
                    0
                } else {
                    255
                };
                (
                    row[x * 4] as u32,
                    row[x * 4 + 1] as u32,
                    row[x * 4 + 2] as u32,
                    a,
                )
            } else {
                let a = if masked(x, sy) { 0 } else { 255 };
                (
                    row[x * 3] as u32,
                    row[x * 3 + 1] as u32,
                    row[x * 3 + 2] as u32,
                    a,
                )
            };
            let pm = |c: u32| (c * a + 127) / 255;
            px[y * w + x] = (a << 24) | (pm(r) << 16) | (pm(g) << 8) | pm(b);
        }
    }
    Some(Image {
        w: w as u32,
        h: h as u32,
        px,
    })
}
