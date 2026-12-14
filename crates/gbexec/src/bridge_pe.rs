//! In-memory PE32+ (AMD64) hardware-bridge DLL patcher.
//!
//! In Full Windows OS Mode, real Microsoft `ntdll!LdrInitializeThunk` loads all ~3,200+
//! non-hardware Windows System32 DLLs unmodified from the Windows ISO (`kernel32`,
//! `KernelBase`, `ucrtbase`, `advapi32`, `crypt32`, `ole32`, `oleaut32`, `combase`,
//! `dwrite`, `shell32`, `winhttp`, `wininet`, `rpcrt4`, etc.).
//!
//! For the narrow Linux hardware-boundary DLLs (`user32.dll`, `gdi32.dll`, `ws2_32.dll`,
//! `mswsock.dll`, `iphlpapi.dll`, `opengl32.dll`, `vulkan-1.dll`, `dpapi.dll`, and
//! Glassbone's WDDM user-mode display drivers `glassbone_umd32.dll` / `glassbone_umd64.dll`),
//! this module takes the real mapped Windows PE image (preserving authentic Microsoft headers,
//! `.rsrc`, `.pdata`, `LOAD_CONFIG`, and Export Table), clears its Import/Reloc/DelayImport
//! directories, patches `DllMain` to `mov eax, 1; ret`, and redirects every exported function
//! into a 16-byte absolute trampoline pointing directly to Glassbone's pure-Rust Linux
//! hardware bridge. Microsoft's `dxgi.dll`, `d3d11.dll`, `d3d9.dll`, and `D3DCompiler_47.dll`
//! run 100% unmodified on top of `gdi32!D3DKMT*` and `glassbone_umd*.dll`.

use crate::{d3dkmt, dpapi, gdi32, opengl32, sspicli, user32, vulkan, wasapi, wow64_bridge, ws2};
use glassbone_pe::{ImportSymbol, PE_DIR_EXPORT, PE_DIR_IMPORT, PE_SCN_MEM_EXECUTE, PeMeta};
use std::collections::HashMap;

pub fn is_bridge_dll_name(lower_basename: &str) -> bool {
    // GLASSBONE_NO_BRIDGE=ws2_32.dll,mswsock.dll keeps those real Windows DLLs unpatched
    // (the bridges are debt to retire; this runs the real binary against the kernel side).
    static UNBRIDGED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let unbridged = UNBRIDGED.get_or_init(|| {
        std::env::var("GLASSBONE_NO_BRIDGE")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    });
    if unbridged.iter().any(|n| n == lower_basename) {
        return false;
    }
    if matches!(
        lower_basename,
        "user32.dll" | "gdi32.dll" | "gdi32full.dll" | "win32u.dll"
    ) && crate::runtime::kernel_win32k_active()
    {
        return false;
    }
    matches!(
        lower_basename,
        "user32.dll"
            | "gdi32.dll"
            | "ws2_32.dll"
            | "mswsock.dll"
            | "iphlpapi.dll"
            | "opengl32.dll"
            | "glassbone_umd32.dll"
            | "glassbone_umd64.dll"
            | "glassbone_nlm64.dll"
            | "glassbone_audio64.dll"
            | "vulkan-1.dll"
            | "dpapi.dll"
            | "sspicli.dll"
    )
}

/// Adapt `wow64cpu.dll`'s 64->32 transition for Linux's GDT/LDT layout:
/// Linux uses `GS_BASE` (`arch_prctl`) for `TEB64` and a per-thread LDT `FS` selector for `TEB32`
/// (instead of Windows's hardcoded GDT `0x53` selector, which `#GP`s on Linux, and `mov gs, 0x2b`,
/// which zeros `GS_BASE` on Linux). NOP those two segment-register reloads so `GS_BASE` and LDT `FS`
/// stay intact across hardware `0x33 <-> 0x23` transitions.
pub fn patch_wow64cpu_linux_segments(img: &mut [u8]) -> usize {
    let mut patched = 0usize;
    let gs_pat: [u8; 11] = [
        0xB9, 0x2B, 0x00, 0x00, 0x00, // mov ecx, 0x2b
        0x8E, 0xD9, // mov ds, cx
        0x8E, 0xC1, // mov es, cx
        0x8E, 0xE9, // mov gs, cx  -> NOP
    ];
    let fs_pat: [u8; 9] = [
        0x41, 0xB8, 0x53, 0x00, 0x00, 0x00, // mov r8d, 0x53
        0x41, 0x8E, 0xE0, // mov fs, r8w -> NOP
    ];
    for i in 0..img.len().saturating_sub(gs_pat.len()) {
        if img[i..i + gs_pat.len()] == gs_pat {
            img[i + 9] = 0x90;
            img[i + 10] = 0x90;
            patched += 1;
        }
    }
    for i in 0..img.len().saturating_sub(fs_pat.len()) {
        if img[i..i + fs_pat.len()] == fs_pat {
            img[i + 6] = 0x90;
            img[i + 7] = 0x90;
            img[i + 8] = 0x90;
            patched += 1;
        }
    }
    patched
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
        if let Some(a) = d3dkmt::resolve_d3dkmt_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = opengl32::resolve_opengl32_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = vulkan::resolve_vulkan_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = dpapi::resolve_dpapi_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = sspicli::resolve_sspicli_shim(dll_name, s) {
            return a;
        }
        if let Some(a) = wasapi::resolve_wasapi_shim(dll_name, s) {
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

/// Scan original x86 PE32 machine code at `rva` (following 1-hop `E9`/`EB` jmp) to find
/// its `ret imm16` (`C2 lo hi`) stdcall stack cleanup size for safe unimplemented fallbacks.
fn detect_x86_stdcall_bytes(img: &[u8], start_rva: usize) -> u16 {
    let mut cur = start_rva;
    for _ in 0..2 {
        if cur >= img.len() {
            return 0;
        }
        // Skip hotpatch `mov edi, edi` (8B FF)
        if img.get(cur..cur + 2) == Some(&[0x8B, 0xFF]) {
            cur += 2;
        }
        if cur + 5 <= img.len() && img[cur] == 0xE9 {
            let rel = i32::from_le_bytes([img[cur + 1], img[cur + 2], img[cur + 3], img[cur + 4]]);
            let next = (cur as isize + 5 + rel as isize) as usize;
            if next < img.len() {
                cur = next;
                continue;
            }
        }
        break;
    }
    let end = (cur + 96).min(img.len());
    for i in cur..end {
        if img[i] == 0xC2 && i + 3 <= img.len() {
            let imm = u16::from_le_bytes([img[i + 1], img[i + 2]]);
            if imm <= 64 && imm.is_multiple_of(4) {
                return imm;
            }
        }
        if img[i] == 0xC3 {
            return 0;
        }
    }
    0
}

/// Patch a mapped real Windows hardware-boundary PE image in-place so all of its
/// exports trampoline directly into Glassbone's pure-Rust Linux hardware bridges.
/// Supports both PE32+ (AMD64) and PE32 (x86 WoW64 Heaven's Gate) images.
pub fn patch_mapped_bridge_pe(dll_name: &str, img: &mut [u8], meta: &PeMeta) -> bool {
    let dd_base = meta.opt_offset + meta.data_dir_offset;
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

    // For PE32 images, pre-scan original x86 stdcall stack sizes BEFORE overwriting `.text`.
    let max_slots = ((text_sz as usize).saturating_sub(16)) / 16;
    let patch_count = num_funcs.min(max_slots);
    let mut detected_arg_bytes: Vec<u16> = if meta.is_pe32 {
        let mut v = vec![0u16; patch_count];
        for (i, slot) in v.iter_mut().enumerate() {
            let eat_off = addr_funcs as usize + i * 4;
            if let Some(orig_rva) = read_u32_le(img, eat_off)
                && orig_rva != 0
                && !(orig_rva >= exp_rva && orig_rva < exp_rva.saturating_add(exp_sz))
            {
                *slot = detect_x86_stdcall_bytes(img, orig_rva as usize);
            }
        }
        v
    } else {
        Vec::new()
    };

    // Collect read-only data directories that may live inside `.text` on Win11 PE32 images
    // (Export, Debug, LoadConfig, IAT) so our trampoline stubs never overwrite them.
    let mut reserved: Vec<(u32, u32)> = Vec::new();
    for dir_idx in [PE_DIR_EXPORT, 6usize, 10, 12] {
        if dir_idx < meta.num_data_dirs as usize {
            let off = dd_base + dir_idx * 8;
            if let (Some(rva), Some(sz)) = (read_u32_le(img, off), read_u32_le(img, off + 4))
                && rva != 0
                && sz != 0
            {
                reserved.push((rva, rva.saturating_add(sz)));
            }
        }
    }
    let next_free_slot = |mut rva: u32, len: u32| -> u32 {
        loop {
            let mut bumped = false;
            for &(rs, re) in &reserved {
                if rva < re && rva.saturating_add(len) > rs {
                    rva = (re + 15) & !15;
                    bumped = true;
                }
            }
            if !bumped {
                return rva;
            }
        }
    };

    // Clear Import (1) and DelayImport (13) only; preserve authentic headers, LoadConfig, Debug,
    // and BaseReloc (we filter out only BaseReloc entries targeting our `.text` stubs below so
    // ntdll32 still relocates LoadConfig/SEHandlerTable/SecurityCookie cleanly!).
    for dir_idx in [PE_DIR_IMPORT, 13] {
        if dir_idx < meta.num_data_dirs as usize {
            let off = dd_base + dir_idx * 8;
            if off + 8 <= img.len() {
                img[off..off + 8].fill(0);
            }
        }
    }

    // Patch EntryPoint (`DllMain`) at first free 16-byte slot in `.text`:
    //   PE32+: `mov eax, 1; ret`
    //   PE32:  `mov eax, 1; ret 12` (stdcall 3 args)
    let ep_rva = next_free_slot(text_rva, 16);
    let ep_off = ep_rva as usize;
    if ep_off + 16 > img.len() {
        return false;
    }
    if meta.is_pe32 {
        img[ep_off..ep_off + 8].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00]);
    } else {
        img[ep_off..ep_off + 6].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    }
    img[meta.opt_offset + 16..meta.opt_offset + 20].copy_from_slice(&ep_rva.to_le_bytes());

    let img_base_va = img.as_ptr() as usize;
    let text_end = text_rva.saturating_add(text_sz);
    let mut next_stub_rva = ep_rva + 16;
    let mut patched_ranges: Vec<(u32, u32)> = vec![(ep_rva, ep_rva + 16)];
    // Redirect every export in the real Export Address Table into a 16-byte trampoline in `.text`
    for i in 0..patch_count {
        let eat_off = addr_funcs as usize + i * 4;
        if eat_off + 4 > img.len() {
            break;
        }
        let orig_rva = read_u32_le(img, eat_off).unwrap_or(0);
        if orig_rva == 0 {
            continue;
        }
        next_stub_rva = next_free_slot(next_stub_rva, 16);
        if next_stub_rva.saturating_add(16) > text_end {
            break;
        }
        let ord = (ord_base as usize + i) as u16;
        let stub_rva = next_stub_rva;
        next_stub_rva = next_stub_rva.saturating_add(16);
        patched_ranges.push((stub_rva, stub_rva + 16));
        let s = stub_rva as usize;
        if s + 16 > img.len() {
            break;
        }
        if meta.is_pe32 {
            let fallback_ab = detected_arg_bytes.get_mut(i).map(|x| *x).unwrap_or(0);
            let sym = if let Some(name) = idx_to_name.get(&i) {
                ImportSymbol::Name(name.as_str())
            } else {
                ImportSymbol::Ordinal(ord)
            };
            let (bridge_id, arg_bytes) =
                wow64_bridge::register_pe32_export(dll_name, sym, fallback_ab);
            let stub_va = (img_base_va as u32).wrapping_add(stub_rva);
            wow64_bridge::write_wow64_stub(&mut img[s..s + 16], stub_va, bridge_id, arg_bytes);
            img[eat_off..eat_off + 4].copy_from_slice(&stub_rva.to_le_bytes());
        } else {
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
            img[s] = 0x48;
            img[s + 1] = 0xB8;
            img[s + 2..s + 10].copy_from_slice(&target.to_le_bytes());
            img[s + 10] = 0xFF;
            img[s + 11] = 0xE0;
            img[s + 12..s + 16].copy_from_slice(&[0x90; 4]);
            img[eat_off..eat_off + 4].copy_from_slice(&stub_rva.to_le_bytes());
        }
    }

    // For PE32 images, neutralize only BaseReloc entries that overlap our patched `.text` stubs
    // (converting them to IMAGE_REL_BASED_ABSOLUTE = 0) while leaving LoadConfig/SEH/.data relocs intact.
    if meta.is_pe32 {
        let rel_dir = dd_base + 5 * 8;
        if let (Some(rel_rva), Some(rel_sz)) =
            (read_u32_le(img, rel_dir), read_u32_le(img, rel_dir + 4))
            && rel_rva != 0
            && rel_sz >= 8
        {
            let mut pos = rel_rva as usize;
            let end = (pos + rel_sz as usize).min(img.len());
            while pos + 8 <= end {
                let page_rva = read_u32_le(img, pos).unwrap_or(0);
                let blk_sz = read_u32_le(img, pos + 4).unwrap_or(0) as usize;
                if blk_sz < 8 || pos + blk_sz > end {
                    break;
                }
                let mut epos = pos + 8;
                while epos + 2 <= pos + blk_sz {
                    let entry = read_u16_le(img, epos).unwrap_or(0);
                    if (entry >> 12) != 0 {
                        let target_rva = page_rva.wrapping_add((entry & 0x0FFF) as u32);
                        let hits_stub = patched_ranges
                            .iter()
                            .any(|&(rs, re)| target_rva + 4 > rs && target_rva < re);
                        if hits_stub {
                            img[epos] = 0;
                            img[epos + 1] = 0;
                        }
                    }
                    epos += 2;
                }
                pos += blk_sz;
            }
        }
    }
    true
}
