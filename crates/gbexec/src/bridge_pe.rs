//! In-memory PE32+ (AMD64) hardware-bridge DLL patcher.
//!
//! In Full Windows OS Mode, real Microsoft `ntdll!LdrInitializeThunk` loads all ~3,200+
//! non-hardware Windows System32 DLLs unmodified from the Windows ISO (`kernel32`,
//! `KernelBase`, `ucrtbase`, `advapi32`, `crypt32`, `ole32`, `oleaut32`, `combase`,
//! `dwrite`, `shell32`, `winhttp`, `wininet`, `rpcrt4`, etc.).
//!
//! For the narrow Linux hardware-boundary DLLs (`user32.dll`, `gdi32.dll`, `ws2_32.dll`,
//! `dxgi.dll`, `d3d11.dll`, `vulkan-1.dll`), this module takes the real mapped Windows PE
//! image (preserving authentic Microsoft headers, `.rsrc`, `.pdata`, `LOAD_CONFIG`, and
//! Export Table), clears its Import/Reloc/DelayImport directories, patches `DllMain` to
//! `mov eax, 1; ret`, and redirects every exported function into a 16-byte absolute
//! trampoline pointing directly to Glassbone's pure-Rust Wayland / GDI / Vulkan / DXGI /
//! POSIX-socket implementation.

use crate::{dxgi, gdi32, user32, vulkan, ws2};
use glassbone_pe::{ImportSymbol, PE_DIR_EXPORT, PE_DIR_IMPORT, PE_SCN_MEM_EXECUTE, PeMeta};
use std::collections::HashMap;

pub fn is_bridge_dll_name(lower_basename: &str) -> bool {
    matches!(
        lower_basename,
        "user32.dll"
            | "gdi32.dll"
            | "ws2_32.dll"
            | "mswsock.dll"
            | "iphlpapi.dll"
            | "dxgi.dll"
            | "d3d11.dll"
            | "vulkan-1.dll"
    )
}

extern "win64" fn bridge_default_ret_zero() -> usize {
    0
}

fn resolve_bridge_target(dll_name: &str, sym: ImportSymbol<'_>) -> u64 {
    if let Some(a) = ws2::resolve_ws2_shim(dll_name, sym) {
        return a;
    }
    if let ImportSymbol::Name(s) = sym {
        if let Some(a) = user32::resolve_user32_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = gdi32::resolve_gdi32_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = dxgi::resolve_dxgi_d3d11_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = vulkan::resolve_vulkan_shim(dll_name, s) {
            return a;
        }
    }
    bridge_default_ret_zero as *const () as usize as u64
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_cstr(b: &[u8], off: usize) -> Option<&str> {
    let tail = b.get(off..)?;
    let max = tail.len().min(256);
    let end = tail[..max].iter().position(|&c| c == 0)?;
    core::str::from_utf8(&tail[..end]).ok()
}

/// Patch a mapped real Windows hardware-boundary PE image in-place so all of its
/// exports trampoline directly into Glassbone's pure-Rust Linux hardware bridges.
pub fn patch_mapped_bridge_pe(dll_name: &str, img: &mut [u8], meta: &PeMeta) -> bool {
    let dd_base = meta.opt_offset + 112;
    let Some(exp_rva) = read_u32_le(img, dd_base + PE_DIR_EXPORT * 8) else {
        return false;
    };
    let Some(exp_sz) = read_u32_le(img, dd_base + PE_DIR_EXPORT * 8 + 4) else {
        return false;
    };
    if exp_rva == 0 || exp_sz < 40 {
        return false;
    }

    // Locate the first executable section (`.text`) to host DllMain + 16-byte trampolines.
    let mut text_rva: u32 = 0;
    let mut text_sz: u32 = 0;
    let _ = glassbone_pe::for_each_section(img, meta, |s| {
        if text_rva == 0 && (s.characteristics & PE_SCN_MEM_EXECUTE) != 0 {
            text_rva = s.virtual_address;
            text_sz = if s.virtual_size != 0 {
                s.virtual_size
            } else {
                s.raw_size
            };
        }
    });
    if text_rva == 0 || text_sz < 64 {
        return false;
    }

    let er = exp_rva as usize;
    let Some(ord_base) = read_u32_le(img, er + 16) else {
        return false;
    };
    let Some(num_funcs_raw) = read_u32_le(img, er + 20) else {
        return false;
    };
    let Some(num_names_raw) = read_u32_le(img, er + 24) else {
        return false;
    };
    let Some(addr_funcs) = read_u32_le(img, er + 28) else {
        return false;
    };
    let Some(addr_names) = read_u32_le(img, er + 32) else {
        return false;
    };
    let Some(addr_ords) = read_u32_le(img, er + 36) else {
        return false;
    };

    let num_funcs = num_funcs_raw as usize;
    let num_names = num_names_raw as usize;
    let mut idx_to_name: HashMap<usize, String> = HashMap::with_capacity(num_names);
    for i in 0..num_names {
        if let Some(nrva) = read_u32_le(img, addr_names as usize + i * 4)
            && let Some(oi) = read_u16_le(img, addr_ords as usize + i * 2)
            && let Some(name) = read_cstr(img, nrva as usize)
        {
            idx_to_name
                .entry(oi as usize)
                .or_insert_with(|| name.to_string());
        }
    }

    // Clear Import (1) and DelayImport (13) only; preserve authentic headers, LoadConfig, and BaseReloc.
    for dir_idx in [PE_DIR_IMPORT, 13] {
        if dir_idx < meta.num_data_dirs as usize {
            let off = dd_base + dir_idx * 8;
            if off + 8 <= img.len() {
                img[off..off + 8].fill(0);
            }
        }
    }

    // Patch EntryPoint (`DllMain`) to `mov eax, 1; ret` at `text_rva`
    let ep_off = text_rva as usize;
    if ep_off + 16 > img.len() {
        return false;
    }
    img[ep_off..ep_off + 6].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    img[meta.opt_offset + 16..meta.opt_offset + 20].copy_from_slice(&text_rva.to_le_bytes());

    // Redirect every export in the real Export Address Table into a 16-byte trampoline in `.text`
    let max_slots = ((text_sz as usize).saturating_sub(16)) / 16;
    let patch_count = num_funcs.min(max_slots);
    for i in 0..patch_count {
        let eat_off = addr_funcs as usize + i * 4;
        if eat_off + 4 > img.len() {
            break;
        }
        let orig_rva = read_u32_le(img, eat_off).unwrap_or(0);
        if orig_rva == 0 {
            continue;
        }
        let ord = (ord_base as usize + i) as u16;
        let target = if let Some(name) = idx_to_name.get(&i) {
            let a = resolve_bridge_target(dll_name, ImportSymbol::Name(name));
            if a == bridge_default_ret_zero as *const () as usize as u64 {
                resolve_bridge_target(dll_name, ImportSymbol::Ordinal(ord))
            } else {
                a
            }
        } else {
            resolve_bridge_target(dll_name, ImportSymbol::Ordinal(ord))
        };
        let stub_rva = text_rva + 16 + (i as u32) * 16;
        let s = stub_rva as usize;
        if s + 16 > img.len() {
            break;
        }
        img[s] = 0x48;
        img[s + 1] = 0xB8;
        img[s + 2..s + 10].copy_from_slice(&target.to_le_bytes());
        img[s + 10] = 0xFF;
        img[s + 11] = 0xE0;
        img[s + 12..s + 16].copy_from_slice(&[0x90; 4]);
        img[eat_off..eat_off + 4].copy_from_slice(&stub_rva.to_le_bytes());
    }
    true
}
