//! The files of Glassbone's display driver, as Windows sees them.
//!
//! Windows wants to load a driver from a file: `dxgkrnl.sys` looks at `gbwddm.sys`, and `d3d9.dll` and `d3d11.dll` load
//! `glassbone_umd32.dll` or `glassbone_umd64.dll` into every program that draws, and `vulkan-1.dll` loads `glassbone_vk64.dll` or
//! `glassbone_vk32.dll`.
//! The drivers themselves are in `glassbone.ko` and in `gbexec`. These files only have what Windows reads: a version, and exports that say "not implemented" until the loader
//! has put the addresses of its own functions there.
//!
//! `gbctl boot` puts the files into Windows' folder. The loader compares what a program has loaded with what is made here.

/// One of the files
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayFile {
    /// For 64-bit programs
    Program64,
    /// For 32-bit programs
    Program32,
    /// Vulkan for 64-bit programs
    Vulkan64,
    /// Vulkan for 32-bit programs
    Vulkan32,
    /// The driver in the kernel
    Kernel,
}

impl DisplayFile {
    pub const ALL: [Self; 5] = [
        Self::Program64,
        Self::Program32,
        Self::Vulkan64,
        Self::Vulkan32,
        Self::Kernel,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Program64 => "glassbone_umd64.dll",
            Self::Program32 => "glassbone_umd32.dll",
            Self::Vulkan64 => "glassbone_vk64.dll",
            Self::Vulkan32 => "glassbone_vk32.dll",
            Self::Kernel => "gbwddm.sys",
        }
    }

    /// The folders below `Windows` that have the file
    pub fn folders(self) -> &'static [&'static str] {
        match self {
            Self::Program64 | Self::Vulkan64 => &["System32"],
            Self::Program32 => &["System32", "SysWOW64"],
            Self::Vulkan32 => &["SysWOW64"],
            Self::Kernel => &["System32/drivers"],
        }
    }

    /// The functions that others call, in the order of their names
    fn exports(self) -> &'static [&'static str] {
        match self {
            Self::Vulkan64 | Self::Vulkan32 => &[
                "vk_icdGetInstanceProcAddr",
                "vk_icdGetPhysicalDeviceProcAddr",
                "vk_icdNegotiateLoaderICDInterfaceVersion",
            ],
            _ => &[
                "OpenAdapter",
                "OpenAdapter10",
                "OpenAdapter10_2",
                "OpenAdapter12",
            ],
        }
    }

    fn is_32_bit(self) -> bool {
        matches!(self, Self::Program32 | Self::Vulkan32)
    }
}

/// How `vulkan-1.dll` learns about the drivers: folder, name and text of two files. Their names are in the registry with the
/// graphics card.
pub fn vulkan_manifests() -> [(&'static str, String, String); 2] {
    [
        ("System32", DisplayFile::Vulkan64),
        ("SysWOW64", DisplayFile::Vulkan32),
    ]
    .map(|(folder, file)| {
        let name = file.name();
        let text = format!(
            r#"{{
    "file_format_version": "1.0.0",
    "ICD": {{
        "library_path": ".\\{name}",
        "api_version": "1.4.0"
    }}
}}
"#
        );
        (folder, name.replace(".dll", ".json"), text)
    })
}

const E_NOTIMPL: u32 = 0x8000_4001;
const FILE_SIZE: usize = 0xC00;
const HEADER: usize = 0x80; // of the PE file
const OPTIONAL_HEADER: usize = HEADER + 24;

/// Where the sections are in the file and in memory
const TEXT: (usize, u32) = (0x400, 0x1000);
const DATA: (usize, u32) = (0x600, 0x2000);
const RESOURCES: (usize, u32) = (0x800, 0x3000);
const SECTION_BYTES: u32 = 0x200;
const RESOURCE_BYTES: u32 = 0x400;
/// Each export has so much room; the entry point is behind them.
const EXPORT_BYTES: usize = 0x20;
const VERSION_AT: usize = 0x60; // in the resources

struct Image(Vec<u8>);

impl Image {
    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn u16(&mut self, at: usize, value: u16) {
        self.put(at, &value.to_le_bytes());
    }
    fn u32(&mut self, at: usize, value: u32) {
        self.put(at, &value.to_le_bytes());
    }
    fn u64(&mut self, at: usize, value: u64) {
        self.put(at, &value.to_le_bytes());
    }
}

/// An entry of a version resource: its length, that of its value, whether it is text, the key, the value, and what is below
fn version_entry(
    key: &str,
    is_text: bool,
    value: &[u8],
    length: usize,
    below: &[Vec<u8>],
) -> Vec<u8> {
    let align = |bytes: &mut Vec<u8>| bytes.resize(bytes.len().next_multiple_of(4), 0);
    let mut entry = vec![0; 2];
    entry.extend((length as u16).to_le_bytes());
    entry.extend(u16::from(is_text).to_le_bytes());
    entry.extend(wide(key));
    align(&mut entry);
    entry.extend(value);
    for part in below {
        align(&mut entry);
        entry.extend(part);
    }
    let bytes = entry.len() as u16;
    entry[..2].copy_from_slice(&bytes.to_le_bytes());
    entry
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn version_text(key: &str, value: &str) -> Vec<u8> {
    version_entry(key, true, &wide(value), value.len() + 1, &[])
}

fn version(major: u32) -> Vec<u8> {
    let number = [major << 16, 0x0001_0000];
    let fixed: Vec<u8> = [
        0xFEEF_04BD, // signature
        0x0001_0000, // version of this structure
        number[0],   // of the file
        number[1],
        number[0], // of the product
        number[1],
        0x3F, // which flags are valid
        0,
        0x0004_0004, // VOS_NT_WINDOWS32
        3,           // VFT_DRV
        4,           // VFT2_DRV_DISPLAY
        0,
        0,
    ]
    .iter()
    .flat_map(|word: &u32| word.to_le_bytes())
    .collect();
    let texts = [
        version_text("ProductName", "Glassbone WDDM Driver"),
        version_text("FileDescription", "Glassbone WDDM Display Driver"),
    ];
    let table = version_entry("040904b0", true, &[], 0, &texts);
    let language = version_entry("Translation", false, &[0x09, 0x04, 0xB0, 0x04], 4, &[]);
    version_entry(
        "VS_VERSION_INFO",
        false,
        &fixed,
        fixed.len(),
        &[
            version_entry("StringFileInfo", true, &[], 0, &[table]),
            version_entry("VarFileInfo", true, &[], 0, &[language]),
        ],
    )
}

/// The bytes of a file
pub fn image(file: DisplayFile) -> Vec<u8> {
    let narrow = file.is_32_bit();
    let exports = file.exports();
    let kernel = file == DisplayFile::Kernel;
    let version = version(if kernel { 32 } else { 30 });
    let resource_size = (VERSION_AT + version.len()) as u32;
    let mut img = Image(vec![0; FILE_SIZE]);

    img.put(0, b"MZ");
    img.u32(0x3C, HEADER as u32);
    img.put(HEADER, b"PE\0\0");
    img.u16(HEADER + 4, if narrow { 0x014C } else { 0x8664 });
    img.u16(HEADER + 6, 3); // sections
    img.u32(HEADER + 8, 0x6700_0000); // a time
    let optional_size = if narrow { 0xE0 } else { 0xF0 };
    img.u16(HEADER + 20, optional_size);
    // EXECUTABLE_IMAGE and 32BIT_MACHINE or LARGE_ADDRESS_AWARE, and DLL
    img.u16(
        HEADER + 22,
        if kernel {
            0x0022
        } else if narrow {
            0x2102
        } else {
            0x2022
        },
    );

    let opt = OPTIONAL_HEADER;
    img.u16(opt, if narrow { 0x010B } else { 0x020B });
    img.0[opt + 2] = 14; // the linker
    img.u32(opt + 4, 0x1000); // code
    img.u32(opt + 8, 0x2000); // data
    img.u32(opt + 16, TEXT.1 + (exports.len() * EXPORT_BYTES) as u32); // entry point
    img.u32(opt + 20, TEXT.1);
    if narrow {
        img.u32(opt + 24, DATA.1);
        img.u32(opt + 28, 0x1000_0000); // address
    } else {
        img.u64(opt + 24, 0x1_8000_0000);
    }
    img.u32(opt + 32, 0x1000); // alignment in memory
    img.u32(opt + 36, 0x200); // and in the file
    // Windows 6.0: from 8.1 on it wants a security cookie.
    img.u16(opt + 40, 6);
    img.u16(opt + 48, 6);
    img.u32(opt + 56, 0x4000); // in memory
    img.u32(opt + 60, TEXT.0 as u32); // headers
    img.u16(opt + 68, if kernel { 1 } else { 2 }); // NATIVE or WINDOWS_GUI
    img.u16(opt + 70, if narrow { 0x0140 } else { 0x0160 }); // DYNAMIC_BASE, NX_COMPAT, HIGH_ENTROPY_VA
    for (i, size) in [0x10_0000u32, 0x1000, 0x10_0000, 0x1000]
        .into_iter()
        .enumerate()
    {
        if narrow {
            img.u32(opt + 72 + i * 4, size);
        } else {
            img.u64(opt + 72 + i * 8, size.into());
        }
    }
    let directories = opt + if narrow { 96 } else { 112 };
    img.u32(directories - 4, 16);
    for (index, at, size) in [
        (0, DATA.1, 0x140),
        (2, RESOURCES.1, resource_size),
        (5, DATA.1 + 0x180, 12), // relocations
    ] {
        img.u32(directories + index * 8, at);
        img.u32(directories + index * 8 + 4, size);
    }

    let sections = opt + usize::from(optional_size);
    const CODE: u32 = 0x6000_0020; // and it runs
    const READ_ONLY: u32 = 0x4000_0040;
    for (i, (name, size, place, bytes, kind)) in [
        (".text", SECTION_BYTES, TEXT, SECTION_BYTES, CODE),
        (".rdata", SECTION_BYTES, DATA, SECTION_BYTES, READ_ONLY),
        (".rsrc", resource_size, RESOURCES, RESOURCE_BYTES, READ_ONLY),
    ]
    .into_iter()
    .enumerate()
    {
        let at = sections + i * 40;
        img.put(at, name.as_bytes());
        img.u32(at + 8, size);
        img.u32(at + 12, place.1);
        img.u32(at + 16, bytes);
        img.u32(at + 20, place.0 as u32);
        img.u32(at + 36, kind);
    }

    // mov eax, value; ret. A 32-bit function takes its arguments off the stack.
    let mut function = |at: usize, value: u32, arguments: u16| {
        img.0[at] = 0xB8;
        img.u32(at + 1, value);
        if narrow {
            img.0[at + 5] = 0xC2;
            img.u16(at + 6, arguments);
        } else {
            img.0[at + 5] = 0xC3;
        }
    };
    for (i, name) in exports.iter().enumerate() {
        // The functions of Vulkan that find others take two arguments.
        let arguments = if name.ends_with("ProcAddr") { 8 } else { 4 };
        function(TEXT.0 + i * EXPORT_BYTES, E_NOTIMPL, arguments);
    }
    function(TEXT.0 + exports.len() * EXPORT_BYTES, 1, 12);

    // The export directory: name, first ordinal, how many, and the three tables
    let data = DATA.0;
    for (i, value) in [
        DATA.1 + 0x80,
        1,
        exports.len() as u32,
        exports.len() as u32,
        DATA.1 + 0x30,
        DATA.1 + 0x40,
        DATA.1 + 0x50,
    ]
    .into_iter()
    .enumerate()
    {
        img.u32(data + 12 + i * 4, value);
    }
    img.put(data + 0x80, file.name().as_bytes());
    let mut text = 0xA0;
    for (i, name) in exports.iter().enumerate() {
        img.u32(data + 0x30 + i * 4, TEXT.1 + (i * EXPORT_BYTES) as u32);
        img.u32(data + 0x40 + i * 4, DATA.1 + text as u32);
        img.u16(data + 0x50 + i * 2, i as u16);
        img.put(data + text, name.as_bytes());
        text += name.len() + 1;
    }
    img.u32(data + 0x180, TEXT.1); // one block of relocations without any
    img.u32(data + 0x184, 12);

    // Three levels, each with one entry: RT_VERSION, its number, the language
    let resources = RESOURCES.0;
    const SUBFOLDER: u32 = 0x8000_0000;
    for (i, (id, next)) in [
        (16, SUBFOLDER | 0x18),
        (1, SUBFOLDER | 0x30),
        (0x0409, 0x48),
    ]
    .into_iter()
    .enumerate()
    {
        let at = resources + i * 0x18;
        img.u16(at + 14, 1);
        img.u32(at + 16, id);
        img.u32(at + 20, next);
    }
    img.u32(resources + 0x48, RESOURCES.1 + VERSION_AT as u32);
    img.u32(resources + 0x4C, version.len() as u32);
    img.put(resources + VERSION_AT, &version);
    img.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_images_with_exports_and_a_version() {
        for file in DisplayFile::ALL {
            let raw = image(file);
            let meta = glassbone_pe::validate_any(&raw).unwrap();
            assert_eq!(meta.is_pe32, file.name().ends_with("32.dll"));
            let mut mapped = vec![0u8; meta.size_of_image as usize];
            glassbone_pe::map_sections(&raw, &meta, &mut mapped).unwrap();
            for name in file.exports() {
                let found = glassbone_pe::find_export(&mapped, &meta, name).unwrap();
                assert!(found.is_some(), "{name} in {}", file.name());
            }
            let text = wide("Glassbone WDDM Display Driver");
            assert!(raw.windows(text.len()).any(|part| part == text));
        }
    }
}
