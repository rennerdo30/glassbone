//! Glassbone user-mode display drivers. Windows handles D3DKMT through win32k.
use core::ptr;
use glassbone_display::{DisplayFile, image};
use std::sync::{Mutex, atomic::Ordering};

const E_NOTIMPL: u32 = 0x8000_4001;

const UMD_ADAPTER_HANDLE: u32 = 0x4100_0001;

/// Supported D3D9 pixel formats reported by `GetCaps(D3DDDICAPS_GETFORMATDATA)`.
/// `(D3DFORMAT, D3DFORMAT_OP_* flags)`:
/// - `0x0000_0001`: TEXTURE, `0x0000_0002`: VOLUMETEXTURE, `0x0000_0004`: CUBETEXTURE
/// - `0x0000_0008`: OFFSCREEN_RENDERTARGET, `0x0000_0010`: SAME_FORMAT_RENDERTARGET
/// - `0x0000_0040`: ZSTENCIL, `0x0000_0080`: ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH
/// - `0x0000_0400`: DISPLAYMODE, `0x0000_0800`: 3DACCELERATION
/// - `0x0000_4000`: OFFSCREENPLAIN, `0x0000_8000`: SRGBREAD
/// - `0x0008_0000`: MEMBEROFGROUP_ARGB, `0x0010_0000`: SRGBWRITE
/// - `0x0040_0000`: AUTOGENMIPMAP, `0x0080_0000`: VERTEXTEXTURE
const D3D9_FORMAT_OPS: &[(u32, u32)] = &[
    // X8R8G8B8 (non-alpha primary display mode + 3D accel + RT + texture)
    (22, 0x00D8_CC1F),
    // A8R8G8B8 (alpha format: RT + texture, no DISPLAYMODE/3DACCELERATION)
    (21, 0x00D8_C01F),
    // R5G6B5 (non-alpha 16-bit display mode + 3D accel)
    (23, 0x00D8_CC1F),
    // X1R5G5B5 (no DISPLAYMODE when R5G6B5 is reported as display mode)
    (24, 0x0058_C01F),
    // A1R5G5B5 (alpha format: no DISPLAYMODE/3DACCELERATION)
    (25, 0x0058_C01F),
    // A4R4G4B4 (alpha format: no DISPLAYMODE/3DACCELERATION/MEMBEROFGROUP_ARGB)
    (26, 0x0050_C01F),
    // A8
    (28, 0x0040_4007),
    // L8
    (50, 0x0040_4007),
    // A8L8
    (51, 0x0040_4007),
    // D24S8 (depth/stencil)
    (75, 0x0000_00C0),
    // D24X8 (depth)
    (77, 0x0000_00C0),
    // D16 (depth)
    (80, 0x0000_00C0),
    // DXT1 (compressed texture)
    (0x3154_5844, 0x0040_C007),
    // DXT3
    (0x3354_5844, 0x0040_C007),
    // DXT5
    (0x3554_5844, 0x0040_C007),
    // R16F
    (111, 0x00C0_401F),
    // G16R16F
    (112, 0x00C0_401F),
    // A16B16G16R16F
    (113, 0x00C0_401F),
    // R32F
    (114, 0x00C0_401F),
    // A32B32G32R32F
    (116, 0x00C0_401F),
];

struct WddmState {
    umd_get_caps_va: u32,
    umd_create_device_va: u32,
    umd_close_adapter_va: u32,
}

static WDDM_STATE: Mutex<Option<WddmState>> = Mutex::new(None);
fn with_wddm<R>(f: impl FnOnce(&mut WddmState) -> R) -> R {
    let mut g = WDDM_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| WddmState {
        umd_get_caps_va: 0,
        umd_create_device_va: 0,
        umd_close_adapter_va: 0,
    });
    f(st)
}

fn fill_d3dcaps9(out: *mut u8, sz: usize) {
    if out.is_null() || sz < 304 {
        return;
    }
    unsafe {
        ptr::write_bytes(out, 0, sz);
        let w32 = |off: usize, v: u32| {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), out.add(off), 4);
        };
        let wf32 = |off: usize, v: f32| {
            ptr::copy_nonoverlapping(v.to_bits().to_le_bytes().as_ptr(), out.add(off), 4);
        };
        w32(0, 1); // DeviceType = D3DDEVTYPE_HAL
        w32(4, 0); // AdapterOrdinal
        w32(8, 0x0002_0000); // Caps (READ_SCANLINE)
        w32(12, 0x2002_0000); // Caps2 (DYNAMICTEXTURES | CANAUTOGENMIPMAP)
        w32(16, 0x0000_03A0); // Caps3
        w32(20, 0x8000_0001); // PresentationIntervals (ONE | IMMEDIATE)
        w32(24, 0x0000_0001); // CursorCaps
        w32(28, 0x001B_BEF0); // DevCaps (HWTRANSFORMANDLIGHT | PUREDEVICE | HWRATERIZATION | TEXTURESYSTEMMEMORY)
        w32(32, 0x000F_FFF2); // PrimitiveMiscCaps (has 0x868F2, clears forbidden bit 0x4 LINEPATTERNREP)
        w32(36, 0x0773_2191); // RasterCaps
        w32(40, 0x0000_00FF); // ZCmpCaps
        w32(44, 0x0000_3FFF); // SrcBlendCaps
        w32(48, 0x0000_3FFF); // DestBlendCaps
        w32(52, 0x0000_00FF); // AlphaCmpCaps
        w32(56, 0x0008_4208); // ShadeCaps
        w32(60, 0x0001_EC45); // TextureCaps
        w32(64, 0x0303_0700); // TextureFilterCaps
        w32(68, 0x0303_0700); // CubeTextureFilterCaps
        w32(72, 0x0303_0700); // VolumeTextureFilterCaps
        w32(76, 0x0000_003F); // TextureAddressCaps
        w32(80, 0x0000_003F); // VolumeTextureAddressCaps
        w32(84, 0x0000_001F); // LineCaps
        w32(88, 8192); // MaxTextureWidth
        w32(92, 8192); // MaxTextureHeight
        w32(96, 2048); // MaxVolumeExtent
        w32(100, 8192); // MaxTextureRepeat
        w32(104, 8192); // MaxTextureAspectRatio
        w32(108, 16); // MaxAnisotropy
        wf32(112, 1e10); // MaxVertexW
        wf32(116, -32768.0); // GuardBandLeft
        wf32(120, -32768.0); // GuardBandTop
        wf32(124, 32768.0); // GuardBandRight
        wf32(128, 32768.0); // GuardBandBottom
        wf32(132, 0.0); // ExtentsAdjust
        w32(136, 0x0000_01FF); // StencilCaps
        w32(140, 0x0018_0008); // FVFCaps
        w32(144, 0x03FF_FFFF); // TextureOpCaps
        w32(148, 8); // MaxTextureBlendStages
        w32(152, 8); // MaxSimultaneousTextures
        w32(156, 0x0000_013B); // VertexProcessingCaps
        w32(160, 8); // MaxActiveLights
        w32(164, 6); // MaxUserClipPlanes
        w32(168, 4); // MaxVertexBlendMatrices
        w32(172, 255); // MaxVertexBlendMatrixIndex
        wf32(176, 64.0); // MaxPointSize
        w32(180, 0x00FF_FFFF); // MaxPrimitiveCount
        w32(184, 0x00FF_FFFF); // MaxVertexIndex
        w32(188, 16); // MaxStreams
        w32(192, 256); // MaxStreamStride
        w32(196, 0xFFFE_0300); // VertexShaderVersion 3.0
        w32(200, 256); // MaxVertexShaderConst
        w32(204, 0xFFFF_0300); // PixelShaderVersion 3.0
        wf32(208, 65536.0); // PixelShader1xMaxValue
        w32(212, 0x0000_0051); // DevCaps2
        wf32(216, 1.0); // MaxNpatchTessellationLevel
        w32(224, 0); // MasterAdapterOrdinal
        w32(228, 0); // AdapterOrdinalInGroup
        w32(232, 1); // NumberOfAdaptersInGroup
        w32(236, 0x0000_03FF); // DeclTypes
        w32(240, 4); // NumSimultaneousRTs
        w32(244, 0x0300_0300); // StretchRectFilterCaps
        w32(248, 0x0000_0003); // VS20Caps.Caps
        w32(252, 24); // VS20Caps.DynamicFlowControlDepth
        w32(256, 32); // VS20Caps.NumTemps
        w32(260, 4); // VS20Caps.StaticFlowControlDepth
        w32(264, 0x0000_001F); // PS20Caps.Caps
        w32(268, 24); // PS20Caps.DynamicFlowControlDepth
        w32(272, 32); // PS20Caps.NumTemps
        w32(276, 4); // PS20Caps.StaticFlowControlDepth
        w32(280, 512); // PS20Caps.NumInstructionSlots
        w32(284, 0x0300_0300); // VertexTextureFilterCaps
        w32(288, 512); // MaxVShaderInstructionsExecuted
        w32(292, 512); // MaxPShaderInstructionsExecuted
        w32(296, 512); // MaxVertexShader30InstructionSlots
        w32(300, 512); // MaxPixelShader30InstructionSlots
    }
}

/// `HRESULT APIENTRY OpenAdapter(D3DDDIARG_OPENADAPTER* pOpenData)` (32-bit WoW64).
pub unsafe fn umd_open_adapter_32(
    args: *const u32,
    alloc_cb: impl Fn(&str, u8, u16) -> u32,
) -> u64 {
    let p = unsafe { *args as usize } as *mut u8;
    if p.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let funcs_va = unsafe { *(p.add(16) as *const u32) };
    let (get_caps_va, create_dev_va, close_va) = with_wddm(|st| {
        if st.umd_get_caps_va == 0 {
            st.umd_get_caps_va = alloc_cb("glassbone_umd32!GetCaps", 1, 8);
            st.umd_create_device_va = alloc_cb("glassbone_umd32!CreateDevice", 2, 8);
            st.umd_close_adapter_va = alloc_cb("glassbone_umd32!CloseAdapter", 3, 4);
        }
        (
            st.umd_get_caps_va,
            st.umd_create_device_va,
            st.umd_close_adapter_va,
        )
    });
    unsafe {
        // pOpenData->hAdapter = UMD_ADAPTER_HANDLE
        ptr::copy_nonoverlapping(UMD_ADAPTER_HANDLE.to_le_bytes().as_ptr(), p, 4);
        // pOpenData->pAdapterFuncs->{pfnGetCaps, pfnCreateDevice, pfnCloseAdapter}
        if funcs_va != 0 {
            let f = funcs_va as *mut u32;
            *f = get_caps_va;
            *f.add(1) = create_dev_va;
            *f.add(2) = close_va;
        }
        // pOpenData->DriverVersion = D3D_UMD_INTERFACE_VERSION_WIN7 (0x0000_3004)
        ptr::copy_nonoverlapping(0x0000_3004u32.to_le_bytes().as_ptr(), p.add(20), 4);
    }
    eprintln!(
        "[glassbone-wddm] glassbone_umd32!OpenAdapter -> hAdapter=0x{UMD_ADAPTER_HANDLE:x} (GetCaps=0x{get_caps_va:x})"
    );
    0 // S_OK
}

/// Dispatch UMD adapter callbacks (`1 = GetCaps`, `2 = CreateDevice`, `3 = CloseAdapter`).
pub unsafe fn umd_adapter_cb_32(
    kind: u8,
    args: *const u32,
    alloc_dev_cb: impl Fn(&str, u8, u16) -> u32,
) -> u64 {
    match kind {
        1 => {
            // GetCaps(hAdapter, const D3DDDIARG_GETCAPS* pData)
            let p = unsafe { *args.add(1) as usize } as *const u8;
            if p.is_null() {
                return 0x8007_0057;
            }
            let cap_type = unsafe { *(p as *const u32) };
            let out_va = unsafe { *(p.add(8) as *const u32) };
            let out_sz = unsafe { *(p.add(12) as *const u32) } as usize;
            let out = out_va as *mut u8;
            let hr = match cap_type {
                // D3DDDICAPS_GETD3D9D3DCAPS (13, sizeof(D3DCAPS9) = 304)
                13 => {
                    fill_d3dcaps9(out, out_sz);
                    0
                }
                // D3DDDICAPS_GETFORMATCOUNT (3)
                3 => {
                    if !out.is_null() && out_sz >= 4 {
                        unsafe {
                            ptr::copy_nonoverlapping(
                                (D3D9_FORMAT_OPS.len() as u32).to_le_bytes().as_ptr(),
                                out,
                                4,
                            )
                        };
                    }
                    0
                }
                // D3DDDICAPS_GETFORMATDATA (4): array of FORMATOP (16 bytes each)
                4 => {
                    if !out.is_null() {
                        let stride = if D3D9_FORMAT_OPS.is_empty() {
                            16
                        } else {
                            (out_sz / D3D9_FORMAT_OPS.len()).max(16)
                        };
                        unsafe { ptr::write_bytes(out, 0, out_sz) };
                        for (i, &(fmt, ops)) in D3D9_FORMAT_OPS.iter().enumerate() {
                            let off = i * stride;
                            if off + 16 <= out_sz {
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        fmt.to_le_bytes().as_ptr(),
                                        out.add(off),
                                        4,
                                    );
                                    ptr::copy_nonoverlapping(
                                        ops.to_le_bytes().as_ptr(),
                                        out.add(off + 4),
                                        4,
                                    );
                                    // FlipMsTypes (+8, u32) & BltMsTypes (+12, u32)
                                    ptr::copy_nonoverlapping(
                                        0u32.to_le_bytes().as_ptr(),
                                        out.add(off + 8),
                                        4,
                                    );
                                    ptr::copy_nonoverlapping(
                                        0u32.to_le_bytes().as_ptr(),
                                        out.add(off + 12),
                                        4,
                                    );
                                }
                            }
                        }
                    }
                    0
                }
                // D3DDDICAPS_GETMULTISAMPLEQUALITYLEVELS (5)
                5 => {
                    if !out.is_null() && out_sz >= 4 {
                        unsafe { ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out, 4) };
                    }
                    0
                }
                // D3DDDICAPS_GETD3DQUERYCOUNT (6)
                6 => {
                    if !out.is_null() && out_sz >= 4 {
                        unsafe { ptr::copy_nonoverlapping(5u32.to_le_bytes().as_ptr(), out, 4) };
                    }
                    0
                }
                // D3DDDICAPS_GETD3DQUERYDATA (7): EVENT(8), OCCLUSION(9), TIMESTAMP(10),
                // TIMESTAMPDISJOINT(11), TIMESTAMPFREQ(12) — d3d9.dll requires all 3 timestamp
                // queries together or it disables HAL.
                7 => {
                    if !out.is_null() {
                        let qs = [8u32, 9, 10, 11, 12];
                        for (i, &q) in qs.iter().enumerate() {
                            if i * 4 + 4 <= out_sz {
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        q.to_le_bytes().as_ptr(),
                                        out.add(i * 4),
                                        4,
                                    )
                                };
                            }
                        }
                    }
                    0
                }
                // D3DDDICAPS_GETD3D9D3DCAPS2 / Extended / Overlay / Video / ContentProtection
                _ => {
                    if !out.is_null() && out_sz > 0 {
                        unsafe { ptr::write_bytes(out, 0, out_sz) };
                    }
                    E_NOTIMPL
                }
            };
            if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                eprintln!(
                    "[glassbone-wddm] glassbone_umd32!GetCaps(type={cap_type}, sz={out_sz}) -> 0x{hr:08x}"
                );
            }
            hr as u64
        }
        2 => unsafe { crate::wddm_d3d9::umd_create_device_32(args, alloc_dev_cb) },
        3 => 0, // CloseAdapter -> S_OK
        _ => E_NOTIMPL as u64,
    }
}

/// The display drivers for programs. `gbctl boot` puts their files into Windows' folder.
const GENERATED: [DisplayFile; 4] = [
    DisplayFile::Program64,
    DisplayFile::Program32,
    DisplayFile::Vulkan64,
    DisplayFile::Vulkan32,
];

/// Whether an image is one of the display drivers that Glassbone generates. Each program needs its own copy of the image,
/// because bind_generated_driver() writes this program's addresses into it.
pub fn is_generated_driver(name: &str) -> bool {
    GENERATED
        .iter()
        .any(|driver| name.eq_ignore_ascii_case(driver.name()))
}

/// The image of a display driver as this loader makes it, laid out and relocated to the address in the header of `mapped`
fn laid_out_like(raw: &[u8], mapped: &[u8]) -> Option<Vec<u8>> {
    let meta = glassbone_pe::validate_any(raw).ok()?;
    let there = glassbone_pe::validate_any(mapped).ok()?;
    let mut image = vec![0u8; meta.size_of_image as usize];
    glassbone_pe::map_sections(raw, &meta, &mut image).ok()?;
    glassbone_pe::apply_relocations(&mut image, &meta, there.preferred_base).ok()?;
    let header = u32::from_le_bytes(image.get(0x3C..0x40)?.try_into().ok()?) as usize;
    let field = if meta.is_pe32 {
        header + 0x34..header + 0x38
    } else {
        header + 0x30..header + 0x38
    };
    let base = there.preferred_base.to_le_bytes();
    let length = field.len();
    image.get_mut(field)?.copy_from_slice(&base[..length]);
    Some(image)
}

/// Writes the addresses that the generated display drivers call into the view of one of them. No other image gets
/// any, whatever its name is.
pub fn bind_generated_driver(name: &str, mapped: &mut [u8]) -> Result<(), i32> {
    const INVALID_IMAGE: i32 = 0xc000007b_u32 as i32;
    let Some(&driver) = GENERATED.iter().find(|driver| driver.name() == name) else {
        return Ok(());
    };
    if laid_out_like(&image(driver), mapped).as_deref() != Some(&*mapped) {
        return Err(INVALID_IMAGE);
    }
    if driver == DisplayFile::Vulkan32 {
        for (index, function) in crate::vulkan::exports32().into_iter().enumerate() {
            let slot = mapped
                .get_mut(0x1000 + index * 0x20..0x1010 + index * 0x20)
                .ok_or(INVALID_IMAGE)?;
            crate::wow64_bridge::jump_to(slot, function).ok_or(INVALID_IMAGE)?;
        }
        return Ok(());
    }
    if driver == DisplayFile::Program32 {
        let slot = mapped.get_mut(0x1000..0x1010).ok_or(INVALID_IMAGE)?;
        return crate::wow64_bridge::bind_adapter(slot).ok_or(INVALID_IMAGE);
    }
    let entries = if driver == DisplayFile::Vulkan64 {
        crate::vulkan::exports()
    } else {
        [
            0, // Direct3D 9 for 64-bit programs
            crate::wddm_d3d11::umd_open_adapter_10 as *const () as usize,
            crate::wddm_d3d11::umd_open_adapter_10_2 as *const () as usize,
        ]
    };
    let slots = mapped.get_mut(0x1000..0x1060).ok_or(INVALID_IMAGE)?;
    let slots = slots.as_chunks_mut::<32>().0.iter_mut();
    for (slot, entry) in slots.zip(entries).filter(|(_, entry)| *entry != 0) {
        slot[..2].copy_from_slice(&[0x48, 0xb8]);
        slot[2..10].copy_from_slice(&entry.to_le_bytes());
        slot[10..12].copy_from_slice(&[0xff, 0xe0]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_generated_drivers_are_bound() {
        let pe = image(DisplayFile::Program64);
        let meta = glassbone_pe::validate(&pe).expect("glassbone_umd64.dll must be valid PE32+");
        assert!(!meta.is_pe32);
        let mut mapped = vec![0u8; meta.size_of_image as usize];
        glassbone_pe::map_sections(&pe, &meta, &mut mapped).expect("sections must map");
        assert!(
            glassbone_pe::find_export(&mapped, &meta, "OpenAdapter10_2")
                .unwrap()
                .is_some()
        );
        assert!(
            glassbone_pe::find_export(&mapped, &meta, "OpenAdapter10")
                .unwrap()
                .is_some()
        );
        let original = mapped.clone();
        bind_generated_driver("gdi32.dll", &mut mapped).unwrap();
        assert_eq!(mapped, original);
        let mut other = mapped.clone();
        other[0x1000] ^= 1;
        assert!(bind_generated_driver("glassbone_umd64.dll", &mut other).is_err());
        assert!(bind_generated_driver("glassbone_umd32.dll", &mut mapped).is_err());
        assert!(bind_generated_driver("glassbone_umd64.dll", &mut [0; 32]).is_err());
        assert_eq!(mapped, original);
        bind_generated_driver("glassbone_umd64.dll", &mut mapped).unwrap();
        assert_ne!(mapped[0x1020..0x1060], original[0x1020..0x1060]);
        assert_eq!(mapped[..0x1020], original[..0x1020]);
        assert_eq!(mapped[0x1060..], original[0x1060..]);
    }
}
