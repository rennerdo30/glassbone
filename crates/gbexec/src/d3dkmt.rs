//! Glassbone user-mode display drivers. Windows handles D3DKMT through win32k.
use core::ptr;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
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

fn build_vs_version_info() -> Vec<u8> {
    fn push_u16(b: &mut Vec<u8>, v: u16) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(b: &mut Vec<u8>, v: u32) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn align4(b: &mut Vec<u8>) {
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
    }
    fn make_node(
        key: &str,
        wtype: u16,
        val: &[u8],
        val_len_field: u16,
        children: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        push_u16(&mut b, 0); // wLength placeholder
        push_u16(&mut b, val_len_field);
        push_u16(&mut b, wtype);
        for ch in key.encode_utf16().chain(core::iter::once(0)) {
            push_u16(&mut b, ch);
        }
        align4(&mut b);
        b.extend_from_slice(val);
        for c in children {
            align4(&mut b);
            b.extend_from_slice(c);
        }
        let len = b.len() as u16;
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b
    }
    fn make_str(key: &str, val: &str) -> Vec<u8> {
        let mut v = Vec::new();
        let mut units = 0u16;
        for ch in val.encode_utf16().chain(core::iter::once(0)) {
            push_u16(&mut v, ch);
            units += 1;
        }
        make_node(key, 1, &v, units, &[])
    }

    let mut fi = Vec::with_capacity(52);
    push_u32(&mut fi, 0xFEEF_04BD); // dwSignature
    push_u32(&mut fi, 0x0001_0000); // dwStrucVersion
    push_u32(&mut fi, 0x001E_0000); // dwFileVersionMS (30.0)
    push_u32(&mut fi, 0x0001_0000); // dwFileVersionLS (1.0)
    push_u32(&mut fi, 0x001E_0000); // dwProductVersionMS
    push_u32(&mut fi, 0x0001_0000); // dwProductVersionLS
    push_u32(&mut fi, 0x3F); // dwFileFlagsMask
    push_u32(&mut fi, 0); // dwFileFlags
    push_u32(&mut fi, 0x0004_0004); // VOS_NT_WINDOWS32
    push_u32(&mut fi, 3); // VFT_DRV
    push_u32(&mut fi, 4); // VFT2_DRV_DISPLAY
    push_u32(&mut fi, 0); // dwFileDateMS
    push_u32(&mut fi, 0); // dwFileDateLS

    let prod = make_str("ProductName", "Glassbone WDDM Driver");
    let desc = make_str("FileDescription", "Glassbone WDDM Display Driver");
    let str_tbl = make_node("040904b0", 1, &[], 0, &[prod, desc]);
    let sfi = make_node("StringFileInfo", 1, &[], 0, &[str_tbl]);

    let trans_val = [0x09u8, 0x04, 0xB0, 0x04]; // lang=0x0409, codepage=0x04B0
    let trans = make_node("Translation", 0, &trans_val, 4, &[]);
    let vfi = make_node("VarFileInfo", 1, &[], 0, &[trans]);

    make_node("VS_VERSION_INFO", 0, &fi, fi.len() as u16, &[sfi, vfi])
}

pub fn build_glassbone_umd_pe32() -> Vec<u8> {
    // 0x0000..0x0400: DOS + PE32 headers + 3 sections (.text @ 0x1000, .rdata @ 0x2000, .rsrc @ 0x3000)
    // 0x0400..0x0600: .text (raw 0x200, virtual 0x1000) -> 4 exported stubs + DllMain
    // 0x0600..0x0800: .rdata (raw 0x200, virtual 0x2000) -> Export Directory + BaseReloc
    // 0x0800..0x0C00: .rsrc (raw 0x400, virtual 0x3000) -> RT_VERSION (VS_VERSION_INFO)
    let mut img = vec![0u8; 0xC00];
    let w16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    let w32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };

    let vs_blob = build_vs_version_info();
    let rsrc_size = (0x60 + vs_blob.len()) as u32;

    // DOS header
    img[0] = b'M';
    img[1] = b'Z';
    w32(&mut img, 0x3C, 0x80); // e_lfanew = 0x80

    // PE signature + COFF header @ 0x80
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    w16(&mut img, 0x84, 0x014C); // IMAGE_FILE_MACHINE_I386
    w16(&mut img, 0x86, 3); // NumberOfSections
    w32(&mut img, 0x88, 0x6700_0000); // TimeDateStamp
    w16(&mut img, 0x94, 0xE0); // SizeOfOptionalHeader (PE32 = 224)
    w16(&mut img, 0x96, 0x2102); // EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL

    // Optional Header (PE32) @ 0x98
    let opt = 0x98;
    w16(&mut img, opt, 0x010B); // PE32 magic
    img[opt + 2] = 14; // MajorLinkerVersion
    w32(&mut img, opt + 4, 0x1000); // SizeOfCode
    w32(&mut img, opt + 8, 0x2000); // SizeOfInitializedData
    w32(&mut img, opt + 16, 0x1080); // AddressOfEntryPoint (DllMain)
    w32(&mut img, opt + 20, 0x1000); // BaseOfCode
    w32(&mut img, opt + 24, 0x2000); // BaseOfData
    w32(&mut img, opt + 28, 0x1000_0000); // ImageBase
    w32(&mut img, opt + 32, 0x1000); // SectionAlignment
    w32(&mut img, opt + 36, 0x200); // FileAlignment
    w16(&mut img, opt + 40, 6); // MajorOperatingSystemVersion (6.0 — avoids Win8.1+ mandatory /GS LoadConfig cookie)
    w16(&mut img, opt + 48, 6); // MajorSubsystemVersion (6.0)
    w32(&mut img, opt + 56, 0x4000); // SizeOfImage
    w32(&mut img, opt + 60, 0x400); // SizeOfHeaders
    w16(&mut img, opt + 68, 2); // Subsystem = WINDOWS_GUI
    w16(&mut img, opt + 70, 0x0140); // DYNAMIC_BASE | NX_COMPAT
    w32(&mut img, opt + 72, 0x100000); // SizeOfStackReserve
    w32(&mut img, opt + 76, 0x1000); // SizeOfStackCommit
    w32(&mut img, opt + 80, 0x100000); // SizeOfHeapReserve
    w32(&mut img, opt + 84, 0x1000); // SizeOfHeapCommit
    w32(&mut img, opt + 92, 16); // NumberOfRvaAndSizes
    // Export Directory @ DataDirectory[0] (opt + 96)
    w32(&mut img, opt + 96, 0x2000); // Export RVA
    w32(&mut img, opt + 100, 0x140); // Export Size
    // Resource Directory @ DataDirectory[2] (opt + 96 + 2*8 = opt + 112)
    w32(&mut img, opt + 112, 0x3000); // Resource RVA
    w32(&mut img, opt + 116, rsrc_size); // Resource Size
    // Base Relocation Directory @ DataDirectory[5] (opt + 96 + 5*8 = opt + 136)
    w32(&mut img, opt + 136, 0x2180); // BaseReloc RVA
    w32(&mut img, opt + 140, 12); // BaseReloc Size (valid block with 2 ABSOLUTE pad entries)

    // Section Headers @ 0x98 + 0xE0 = 0x178
    let sec0 = 0x178;
    img[sec0..sec0 + 5].copy_from_slice(b".text");
    w32(&mut img, sec0 + 8, 0x200); // VirtualSize
    w32(&mut img, sec0 + 12, 0x1000); // VirtualAddress
    w32(&mut img, sec0 + 16, 0x200); // SizeOfRawData
    w32(&mut img, sec0 + 20, 0x400); // PointerToRawData
    w32(&mut img, sec0 + 36, 0x6000_0020); // CODE | EXECUTE | READ

    let sec1 = sec0 + 40;
    img[sec1..sec1 + 6].copy_from_slice(b".rdata");
    w32(&mut img, sec1 + 8, 0x200); // VirtualSize
    w32(&mut img, sec1 + 12, 0x2000); // VirtualAddress
    w32(&mut img, sec1 + 16, 0x200); // SizeOfRawData
    w32(&mut img, sec1 + 20, 0x600); // PointerToRawData
    w32(&mut img, sec1 + 36, 0x4000_0040); // INITIALIZED_DATA | READ

    let sec2 = sec1 + 40;
    img[sec2..sec2 + 5].copy_from_slice(b".rsrc");
    w32(&mut img, sec2 + 8, rsrc_size); // VirtualSize
    w32(&mut img, sec2 + 12, 0x3000); // VirtualAddress
    w32(&mut img, sec2 + 16, 0x400); // SizeOfRawData
    w32(&mut img, sec2 + 20, 0x800); // PointerToRawData
    w32(&mut img, sec2 + 36, 0x4000_0040); // INITIALIZED_DATA | READ

    // .text @ file 0x400 (RVA 0x1000)
    for k in 0..4usize {
        let p = 0x400 + k * 0x20;
        img[p] = 0xB8;
        w32(&mut img, p + 1, E_NOTIMPL);
        img[p + 5] = 0xC2;
        w16(&mut img, p + 6, 4);
    }
    // DllMain @ RVA 0x1080 (file 0x480): mov eax, 1; ret 12
    let dm = 0x480;
    img[dm] = 0xB8;
    w32(&mut img, dm + 1, 1);
    img[dm + 5] = 0xC2;
    w16(&mut img, dm + 6, 12);

    // .rdata @ file 0x600 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY (40 bytes)
    let exp = 0x600;
    let names = [
        b"OpenAdapter\0".as_slice(),
        b"OpenAdapter10\0".as_slice(),
        b"OpenAdapter10_2\0".as_slice(),
        b"OpenAdapter12\0".as_slice(),
    ];
    let dll_name_rva = 0x2080u32;
    let eat_rva = 0x2030u32;
    let ent_rva = 0x2040u32;
    let eot_rva = 0x2050u32;

    w32(&mut img, exp + 12, dll_name_rva);
    w32(&mut img, exp + 16, 1); // Base ordinal
    w32(&mut img, exp + 20, 4); // NumberOfFunctions
    w32(&mut img, exp + 24, 4); // NumberOfNames
    w32(&mut img, exp + 28, eat_rva);
    w32(&mut img, exp + 32, ent_rva);
    w32(&mut img, exp + 36, eot_rva);

    let dll_str = b"glassbone_umd32.dll\0";
    img[0x680..0x680 + dll_str.len()].copy_from_slice(dll_str);
    let mut str_cur = 0x6A0usize;
    for (i, n) in names.iter().enumerate() {
        w32(&mut img, 0x630 + i * 4, 0x1000 + (i as u32) * 0x20);
        let nrva = 0x2000 + (str_cur - 0x600) as u32;
        w32(&mut img, 0x640 + i * 4, nrva);
        w16(&mut img, 0x650 + i * 2, i as u16);
        img[str_cur..str_cur + n.len()].copy_from_slice(n);
        str_cur += n.len();
    }
    // Valid IMAGE_BASE_RELOCATION block @ file 0x780 (RVA 0x2180): 2x IMAGE_REL_BASED_ABSOLUTE (0)
    w32(&mut img, 0x780, 0x1000);
    w32(&mut img, 0x784, 12);
    w32(&mut img, 0x788, 0);

    // .rsrc @ file 0x800 (RVA 0x3000): RT_VERSION(16) -> ID(1) -> Lang(0x0409) -> VS_VERSION_INFO
    let r = 0x800usize;
    w16(&mut img, r + 14, 1);
    w32(&mut img, r + 16, 16); // RT_VERSION
    w32(&mut img, r + 20, 0x8000_0018);
    w16(&mut img, r + 0x18 + 14, 1);
    w32(&mut img, r + 0x18 + 16, 1);
    w32(&mut img, r + 0x18 + 20, 0x8000_0030);
    w16(&mut img, r + 0x30 + 14, 1);
    w32(&mut img, r + 0x30 + 16, 0x0409);
    w32(&mut img, r + 0x30 + 20, 0x0000_0048);
    w32(&mut img, r + 0x48, 0x3060);
    w32(&mut img, r + 0x48 + 4, vs_blob.len() as u32);
    let end = (r + 0x60 + vs_blob.len()).min(img.len());
    img[r + 0x60..end].copy_from_slice(&vs_blob[..end - (r + 0x60)]);
    img
}

/// Build a minimal, valid clean-room Windows PE32+ (AMD64) DLL (`glassbone_umd64.dll`)
/// exporting `OpenAdapter`, `OpenAdapter10`, `OpenAdapter10_2`, and `OpenAdapter12`.
/// When the process maps this generated image, the driver binds its DDI exports
/// directly into Glassbone's pure-Rust WDDM D3D11 UMD (`wddm_d3d11.rs`).
pub fn build_glassbone_umd_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0xC00];
    let w16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    let w32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let w64 = |buf: &mut [u8], off: usize, v: u64| {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };

    let vs_blob = build_vs_version_info();
    let rsrc_size = (0x60 + vs_blob.len()) as u32;

    // DOS header
    img[0] = b'M';
    img[1] = b'Z';
    w32(&mut img, 0x3C, 0x80);

    // PE signature + COFF header @ 0x80
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    w16(&mut img, 0x84, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    w16(&mut img, 0x86, 3); // NumberOfSections
    w32(&mut img, 0x88, 0x6700_0000);
    w16(&mut img, 0x94, 0xF0); // SizeOfOptionalHeader (PE32+ = 240)
    w16(&mut img, 0x96, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    // Optional Header (PE32+) @ 0x98
    let opt = 0x98;
    w16(&mut img, opt, 0x020B); // PE32+ magic
    img[opt + 2] = 14;
    w32(&mut img, opt + 4, 0x1000); // SizeOfCode
    w32(&mut img, opt + 8, 0x2000); // SizeOfInitializedData
    w32(&mut img, opt + 16, 0x1080); // AddressOfEntryPoint (DllMain)
    w32(&mut img, opt + 20, 0x1000); // BaseOfCode
    w64(&mut img, opt + 24, 0x0000_0001_8000_0000); // ImageBase
    w32(&mut img, opt + 32, 0x1000); // SectionAlignment
    w32(&mut img, opt + 36, 0x200); // FileAlignment
    w16(&mut img, opt + 40, 6); // MajorOperatingSystemVersion
    w16(&mut img, opt + 48, 6); // MajorSubsystemVersion
    w32(&mut img, opt + 56, 0x4000); // SizeOfImage
    w32(&mut img, opt + 60, 0x400); // SizeOfHeaders
    w16(&mut img, opt + 68, 2); // Subsystem = WINDOWS_GUI
    w16(&mut img, opt + 70, 0x0160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
    w64(&mut img, opt + 72, 0x10_0000); // SizeOfStackReserve
    w64(&mut img, opt + 80, 0x1000); // SizeOfStackCommit
    w64(&mut img, opt + 88, 0x10_0000); // SizeOfHeapReserve
    w64(&mut img, opt + 96, 0x1000); // SizeOfHeapCommit
    w32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes
    // DataDirectory starts at opt + 112 for PE32+
    w32(&mut img, opt + 112, 0x2000); // Export RVA
    w32(&mut img, opt + 116, 0x140); // Export Size
    w32(&mut img, opt + 112 + 2 * 8, 0x3000); // Resource RVA
    w32(&mut img, opt + 116 + 2 * 8, rsrc_size); // Resource Size
    w32(&mut img, opt + 112 + 5 * 8, 0x2180); // BaseReloc RVA
    w32(&mut img, opt + 116 + 5 * 8, 12); // BaseReloc Size

    // Section Headers @ 0x98 + 0xF0 = 0x188
    let sec0 = 0x188;
    img[sec0..sec0 + 5].copy_from_slice(b".text");
    w32(&mut img, sec0 + 8, 0x200);
    w32(&mut img, sec0 + 12, 0x1000);
    w32(&mut img, sec0 + 16, 0x200);
    w32(&mut img, sec0 + 20, 0x400);
    w32(&mut img, sec0 + 36, 0x6000_0020);

    let sec1 = sec0 + 40;
    img[sec1..sec1 + 6].copy_from_slice(b".rdata");
    w32(&mut img, sec1 + 8, 0x200);
    w32(&mut img, sec1 + 12, 0x2000);
    w32(&mut img, sec1 + 16, 0x200);
    w32(&mut img, sec1 + 20, 0x600);
    w32(&mut img, sec1 + 36, 0x4000_0040);

    let sec2 = sec1 + 40;
    img[sec2..sec2 + 5].copy_from_slice(b".rsrc");
    w32(&mut img, sec2 + 8, rsrc_size);
    w32(&mut img, sec2 + 12, 0x3000);
    w32(&mut img, sec2 + 16, 0x400);
    w32(&mut img, sec2 + 20, 0x800);
    w32(&mut img, sec2 + 36, 0x4000_0040);

    // The process-local DDI bindings are installed only after verifying this exact template.
    for k in 0..4usize {
        let p = 0x400 + k * 0x20;
        img[p] = 0xB8;
        w32(&mut img, p + 1, E_NOTIMPL);
        img[p + 5] = 0xC3;
    }
    // DllMain @ RVA 0x1080 (file 0x480): mov eax, 1; ret
    let dm = 0x480;
    img[dm] = 0xB8;
    w32(&mut img, dm + 1, 1);
    img[dm + 5] = 0xC3;

    // .rdata @ file 0x600 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY
    let exp = 0x600;
    let names = [
        b"OpenAdapter\0".as_slice(),
        b"OpenAdapter10\0".as_slice(),
        b"OpenAdapter10_2\0".as_slice(),
        b"OpenAdapter12\0".as_slice(),
    ];
    w32(&mut img, exp + 12, 0x2080); // DLL name RVA
    w32(&mut img, exp + 16, 1); // Base ordinal
    w32(&mut img, exp + 20, 4); // NumberOfFunctions
    w32(&mut img, exp + 24, 4); // NumberOfNames
    w32(&mut img, exp + 28, 0x2030); // EAT RVA
    w32(&mut img, exp + 32, 0x2040); // ENT RVA
    w32(&mut img, exp + 36, 0x2050); // EOT RVA

    let dll_str = b"glassbone_umd64.dll\0";
    img[0x680..0x680 + dll_str.len()].copy_from_slice(dll_str);
    let mut str_cur = 0x6A0usize;
    for (i, n) in names.iter().enumerate() {
        w32(&mut img, 0x630 + i * 4, 0x1000 + (i as u32) * 0x20);
        let nrva = 0x2000 + (str_cur - 0x600) as u32;
        w32(&mut img, 0x640 + i * 4, nrva);
        w16(&mut img, 0x650 + i * 2, i as u16);
        img[str_cur..str_cur + n.len()].copy_from_slice(n);
        str_cur += n.len();
    }
    w32(&mut img, 0x780, 0x1000);
    w32(&mut img, 0x784, 12);
    w32(&mut img, 0x788, 0);

    // .rsrc @ file 0x800 (RVA 0x3000): RT_VERSION(16) -> ID(1) -> Lang(0x0409)
    let r = 0x800usize;
    w16(&mut img, r + 14, 1);
    w32(&mut img, r + 16, 16);
    w32(&mut img, r + 20, 0x8000_0018);
    w16(&mut img, r + 0x18 + 14, 1);
    w32(&mut img, r + 0x18 + 16, 1);
    w32(&mut img, r + 0x18 + 20, 0x8000_0030);
    w16(&mut img, r + 0x30 + 14, 1);
    w32(&mut img, r + 0x30 + 16, 0x0409);
    w32(&mut img, r + 0x30 + 20, 0x0000_0048);
    w32(&mut img, r + 0x48, 0x3060);
    w32(&mut img, r + 0x48 + 4, vs_blob.len() as u32);
    let end = (r + 0x60 + vs_blob.len()).min(img.len());
    img[r + 0x60..end].copy_from_slice(&vs_blob[..end - (r + 0x60)]);
    img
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

// Hold sealed PE files for the lifetime of this loader. The kernel File
// implementation delegates these two driver names to the PE loader.
struct DriverImage {
    name: &'static str,
    build: fn() -> Vec<u8>,
    file: OnceLock<Option<File>>,
}

static DRIVER_IMAGES: [DriverImage; 2] = [
    DriverImage {
        name: "glassbone_umd32.dll",
        build: build_glassbone_umd_pe32,
        file: OnceLock::new(),
    },
    DriverImage {
        name: "glassbone_umd64.dll",
        build: build_glassbone_umd_pe64,
        file: OnceLock::new(),
    },
];

impl DriverImage {
    fn create(&self) -> Option<File> {
        use std::io::Write;
        unsafe extern "C" {
            fn memfd_create(name: *const core::ffi::c_char, flags: u32) -> i32;
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        const MFD_CLOEXEC: u32 = 1;
        const MFD_ALLOW_SEALING: u32 = 2;
        const F_ADD_SEALS: i32 = 1033;
        const SEAL_WRITE_GROW_SHRINK_AND_SEAL: i32 = 0x0f;
        let fd =
            unsafe { memfd_create(c"glassbone-umd".as_ptr(), MFD_CLOEXEC | MFD_ALLOW_SEALING) };
        if fd < 0 {
            return None;
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&(self.build)()).ok()?;
        if unsafe { fcntl(fd, F_ADD_SEALS, SEAL_WRITE_GROW_SHRINK_AND_SEAL) } != 0 {
            return None;
        }
        Some(file)
    }

    fn path(&self) -> Option<PathBuf> {
        let fd = self.file.get()?.as_ref()?.as_raw_fd();
        Some(PathBuf::from(format!("/proc/thread-self/fd/{fd}")))
    }
}

pub fn driver_path(leaf: &str) -> Option<PathBuf> {
    let driver = DRIVER_IMAGES
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(leaf))?;
    driver.file.get_or_init(|| driver.create());
    // A failed creation must not resolve a filesystem image under this name.
    Some(
        driver
            .path()
            .unwrap_or_else(|| PathBuf::from("/proc/thread-self/fd/-1")),
    )
}

pub fn driver_name(path: &Path) -> Option<&'static str> {
    DRIVER_IMAGES
        .iter()
        .find(|d| d.path().as_deref() == Some(path))
        .map(|d| d.name)
}

/// Whether an image is one of the display drivers this loader generates. Each program gets its
/// own copy of them, because bind_generated_driver() writes this program's addresses into it.
pub fn is_generated_driver(name: &str) -> bool {
    DRIVER_IMAGES
        .iter()
        .any(|driver| name.eq_ignore_ascii_case(driver.name))
}

/// Only our reproducible WDDM templates may bind host entry points. Never
/// interpret a third-party image's export names as a request for callbacks.
pub fn bind_generated_driver(name: &str, raw: &[u8], mapped: &mut [u8]) -> Result<(), i32> {
    const INVALID_IMAGE: i32 = 0xc000007b_u32 as i32;
    match name {
        "glassbone_umd64.dll" if raw == build_glassbone_umd_pe64() => {
            let entries = [
                crate::wddm_d3d11::umd_open_adapter_10 as *const () as usize,
                crate::wddm_d3d11::umd_open_adapter_10_2 as *const () as usize,
            ];
            let slots = mapped.get_mut(0x1020..0x1060).ok_or(INVALID_IMAGE)?;
            for (slot, entry) in slots.as_chunks_mut::<32>().0.iter_mut().zip(entries) {
                slot[..2].copy_from_slice(&[0x48, 0xb8]);
                slot[2..10].copy_from_slice(&entry.to_le_bytes());
                slot[10..12].copy_from_slice(&[0xff, 0xe0]);
            }
        }
        "glassbone_umd32.dll" if raw == build_glassbone_umd_pe32() => {
            let slot = mapped.get_mut(0x1000..0x1010).ok_or(INVALID_IMAGE)?;
            crate::wow64_bridge::bind_adapter(slot).ok_or(INVALID_IMAGE)?;
        }
        "glassbone_umd32.dll" | "glassbone_umd64.dll" => return Err(INVALID_IMAGE),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_driver_files_are_sealed_and_process_local() {
        use std::io::Write;
        for image in &DRIVER_IMAGES {
            let path = driver_path(image.name).unwrap();
            assert_eq!(
                driver_path(&image.name.to_ascii_uppercase()),
                Some(path.clone())
            );
            assert_eq!(driver_name(&path), Some(image.name));
            assert_eq!(std::fs::read(&path).unwrap(), (image.build)());
            assert!(
                File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|mut f| f.write_all(b"x"))
                    .is_err()
            );
            assert_eq!(driver_path(image.name).unwrap(), path);
        }
        assert!(driver_path("my_glassbone_umd64.dll").is_none());
        assert!(driver_path("mmdevapi.dll").is_none());
    }

    #[test]
    fn builds_valid_pe64_umd_with_open_adapter_exports() {
        let pe = build_glassbone_umd_pe64();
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
        bind_generated_driver("gdi32.dll", &pe, &mut mapped).unwrap();
        assert_eq!(mapped, original);
        let mut other = pe.clone();
        other[0x400] ^= 1;
        assert!(bind_generated_driver("glassbone_umd64.dll", &other, &mut mapped).is_err());
        assert!(bind_generated_driver("glassbone_umd32.dll", &pe, &mut mapped).is_err());
        assert!(bind_generated_driver("glassbone_umd64.dll", &pe, &mut [0; 32]).is_err());
        assert_eq!(mapped, original);
        bind_generated_driver("glassbone_umd64.dll", &pe, &mut mapped).unwrap();
        assert_ne!(mapped[0x1020..0x1060], original[0x1020..0x1060]);
        assert_eq!(mapped[..0x1020], original[..0x1020]);
        assert_eq!(mapped[0x1060..], original[0x1060..]);
    }
}
