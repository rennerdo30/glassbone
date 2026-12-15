//! Clean-room, `#![no_std]`-ready PE32+ (PE64) validator, section mapper,
//! base relocation engine, IAT resolver, and export table lookup.

#![no_std]

#[cfg(test)]
extern crate std;

pub const PE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
pub const PE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
pub const PE_MACHINE_I386: u16 = 0x014C;
pub const PE_MACHINE_AMD64: u16 = 0x8664;
pub const PE_OPT_MAGIC_PE32: u16 = 0x010B;
pub const PE_OPT_MAGIC_PE32PLUS: u16 = 0x020B;

pub const PE_DIR_EXPORT: usize = 0;
pub const PE_DIR_IMPORT: usize = 1;
pub const PE_DIR_BASERELOC: usize = 5;
pub const PE_DIR_TLS: usize = 9;

pub const PE_REL_BASED_ABSOLUTE: u16 = 0;
pub const PE_REL_BASED_HIGHLOW: u16 = 3;
pub const PE_REL_BASED_DIR64: u16 = 10;

pub const PE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const PE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const PE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const PE_ORDINAL_FLAG32: u32 = 0x8000_0000;
pub const PE_ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    NotPe64,
    OutOfBounds,
    UnsupportedReloc(u16),
    OrdinalImportUnsupported,
    MissingImport,
}

#[derive(Debug, Clone, Copy)]
pub struct PeMeta {
    pub is_pe32: bool,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_rva: u32,
    pub preferred_base: u64,
    pub subsystem: u16,
    pub subsystem_major_version: u16,
    pub subsystem_minor_version: u16,
    pub num_sections: u16,
    pub sections_offset: usize,
    pub opt_offset: usize,
    pub data_dir_offset: usize,
    pub num_data_dirs: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct SectionInfo {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, PeError> {
    let b = buf.get(off..off + 2).ok_or(PeError::OutOfBounds)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, PeError> {
    let b = buf.get(off..off + 4).ok_or(PeError::OutOfBounds)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, PeError> {
    let b = buf.get(off..off + 8).ok_or(PeError::OutOfBounds)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_cstr(buf: &[u8], rva: usize) -> Result<&str, PeError> {
    let tail = buf.get(rva..).ok_or(PeError::OutOfBounds)?;
    let max_scan = tail.len().min(256);
    let end = tail[..max_scan]
        .iter()
        .position(|&b| b == 0)
        .ok_or(PeError::OutOfBounds)?;
    core::str::from_utf8(&tail[..end]).map_err(|_| PeError::OutOfBounds)
}

fn data_dir(buf: &[u8], meta: &PeMeta, index: usize) -> Result<(u32, u32), PeError> {
    if index >= meta.num_data_dirs as usize {
        return Ok((0, 0));
    }
    let off = meta.opt_offset + meta.data_dir_offset + index * 8;
    Ok((read_u32(buf, off)?, read_u32(buf, off + 4)?))
}

fn read_section(buf: &[u8], meta: &PeMeta, idx: u16) -> Result<SectionInfo, PeError> {
    let off = meta.sections_offset + (idx as usize) * 40;
    Ok(SectionInfo {
        virtual_size: read_u32(buf, off + 8)?,
        virtual_address: read_u32(buf, off + 12)?,
        raw_size: read_u32(buf, off + 16)?,
        raw_offset: read_u32(buf, off + 20)?,
        characteristics: read_u32(buf, off + 36)?,
    })
}

/// Validate a raw PE32+ (AMD64) binary and return parsed metadata.
pub fn validate(raw: &[u8]) -> Result<PeMeta, PeError> {
    let meta = validate_any(raw)?;
    if meta.is_pe32 {
        return Err(PeError::NotPe64);
    }
    Ok(meta)
}

/// Validate either a PE32+ (AMD64) or PE32 (x86 / WoW64) binary and return parsed metadata.
pub fn validate_any(raw: &[u8]) -> Result<PeMeta, PeError> {
    const MAX_PE_BYTES: usize = 512 * 1024 * 1024;
    if raw.len() < 64 || raw.len() > MAX_PE_BYTES {
        return Err(PeError::NotPe64);
    }
    if read_u16(raw, 0)? != PE_DOS_SIGNATURE {
        return Err(PeError::NotPe64);
    }
    let nt_off = read_u32(raw, 60)? as usize;
    if read_u32(raw, nt_off).map_err(|_| PeError::NotPe64)? != PE_NT_SIGNATURE {
        return Err(PeError::NotPe64);
    }

    let fh_off = nt_off + 4;
    let machine = read_u16(raw, fh_off)?;
    let num_sections = read_u16(raw, fh_off + 2)?;
    let opt_size = read_u16(raw, fh_off + 16)? as usize;
    let opt_off = fh_off + 20;

    let (is_pe32, data_dir_offset, preferred_base, num_data_dirs) = match machine {
        PE_MACHINE_AMD64 => {
            if num_sections == 0 || num_sections > 96 || opt_size < 112 {
                return Err(PeError::NotPe64);
            }
            if read_u16(raw, opt_off)? != PE_OPT_MAGIC_PE32PLUS {
                return Err(PeError::NotPe64);
            }
            (
                false,
                112usize,
                read_u64(raw, opt_off + 24)?,
                read_u32(raw, opt_off + 108)?,
            )
        }
        PE_MACHINE_I386 => {
            if num_sections == 0 || num_sections > 96 || opt_size < 96 {
                return Err(PeError::NotPe64);
            }
            if read_u16(raw, opt_off)? != PE_OPT_MAGIC_PE32 {
                return Err(PeError::NotPe64);
            }
            (
                true,
                96usize,
                read_u32(raw, opt_off + 28)? as u64,
                read_u32(raw, opt_off + 92)?,
            )
        }
        _ => return Err(PeError::NotPe64),
    };

    let entry_rva = read_u32(raw, opt_off + 16)?;
    let size_of_image = read_u32(raw, opt_off + 56)?;
    let size_of_headers = read_u32(raw, opt_off + 60)?;
    let subsystem = read_u16(raw, opt_off + 68)?;
    let sections_offset = opt_off + opt_size;

    if size_of_image == 0
        || size_of_image < size_of_headers
        || (size_of_image as usize) > MAX_PE_BYTES
        || (size_of_headers as usize) > raw.len()
        || entry_rva >= size_of_image
    {
        return Err(PeError::OutOfBounds);
    }
    let sec_table_end = sections_offset
        .checked_add((num_sections as usize) * 40)
        .ok_or(PeError::OutOfBounds)?;
    if sec_table_end > raw.len() {
        return Err(PeError::OutOfBounds);
    }

    let meta = PeMeta {
        is_pe32,
        size_of_image,
        size_of_headers,
        entry_rva,
        preferred_base,
        subsystem,
        subsystem_major_version: read_u16(raw, opt_off + 48)?,
        subsystem_minor_version: read_u16(raw, opt_off + 50)?,
        num_sections,
        sections_offset,
        opt_offset: opt_off,
        data_dir_offset,
        num_data_dirs,
    };

    for i in 0..num_sections {
        let s = read_section(raw, &meta, i)?;
        let vsize = if s.virtual_size != 0 {
            s.virtual_size
        } else {
            s.raw_size
        };
        if s.raw_size > 0 {
            let raw_end = (s.raw_offset as usize)
                .checked_add(s.raw_size as usize)
                .ok_or(PeError::OutOfBounds)?;
            if raw_end > raw.len() {
                return Err(PeError::OutOfBounds);
            }
            let img_end = (s.virtual_address as usize)
                .checked_add(s.raw_size as usize)
                .ok_or(PeError::OutOfBounds)?;
            if img_end > size_of_image as usize {
                return Err(PeError::OutOfBounds);
            }
        }
        let virt_end = (s.virtual_address as usize)
            .checked_add(vsize as usize)
            .ok_or(PeError::OutOfBounds)?;
        if virt_end > size_of_image as usize {
            return Err(PeError::OutOfBounds);
        }
    }

    Ok(meta)
}

/// Copy PE headers and raw sections into a zeroed virtual image buffer.
pub fn map_sections(raw: &[u8], meta: &PeMeta, image: &mut [u8]) -> Result<(), PeError> {
    if image.len() < meta.size_of_image as usize {
        return Err(PeError::OutOfBounds);
    }
    image[..meta.size_of_image as usize].fill(0);
    let hdr_len = meta.size_of_headers as usize;
    image[..hdr_len].copy_from_slice(&raw[..hdr_len]);

    for i in 0..meta.num_sections {
        let s = read_section(raw, meta, i)?;
        if s.raw_size == 0 {
            continue;
        }
        let src_start = s.raw_offset as usize;
        let dst_start = s.virtual_address as usize;
        let len = s.raw_size as usize;
        image[dst_start..dst_start + len].copy_from_slice(&raw[src_start..src_start + len]);
    }
    Ok(())
}

/// Iterate section headers of a mapped PE image (for applying strict W^X protections).
pub fn for_each_section<F>(image: &[u8], meta: &PeMeta, mut f: F) -> Result<(), PeError>
where
    F: FnMut(SectionInfo),
{
    for i in 0..meta.num_sections {
        f(read_section(image, meta, i)?);
    }
    Ok(())
}

/// Apply `.reloc` base relocations against the runtime load address.
pub fn apply_relocations(
    image: &mut [u8],
    meta: &PeMeta,
    runtime_base: u64,
) -> Result<(), PeError> {
    let delta = runtime_base.wrapping_sub(meta.preferred_base);
    if delta == 0 {
        return Ok(());
    }
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_BASERELOC)?;
    if dir_rva == 0 || dir_size == 0 {
        return Ok(());
    }
    let start = dir_rva as usize;
    let end = start
        .checked_add(dir_size as usize)
        .ok_or(PeError::OutOfBounds)?;
    if end > image.len() {
        return Err(PeError::OutOfBounds);
    }

    let mut cursor = start;
    while cursor + 8 <= end {
        let page_rva = read_u32(image, cursor)?;
        let blk_size = read_u32(image, cursor + 4)? as usize;
        if blk_size == 0 {
            break;
        }
        if blk_size < 8 || cursor + blk_size > end {
            return Err(PeError::OutOfBounds);
        }
        let count = (blk_size - 8) / 2;
        for i in 0..count {
            let entry = read_u16(image, cursor + 8 + i * 2)?;
            let kind = entry >> 12;
            let off = (entry & 0x0FFF) as usize;
            if kind == PE_REL_BASED_ABSOLUTE {
                continue;
            }
            let target = (page_rva as usize)
                .checked_add(off)
                .ok_or(PeError::OutOfBounds)?;
            match kind {
                PE_REL_BASED_DIR64 => {
                    let v = read_u64(image, target)?.wrapping_add(delta);
                    image[target..target + 8].copy_from_slice(&v.to_le_bytes());
                }
                PE_REL_BASED_HIGHLOW => {
                    let v = read_u32(image, target)?.wrapping_add(delta as u32);
                    image[target..target + 4].copy_from_slice(&v.to_le_bytes());
                }
                other => return Err(PeError::UnsupportedReloc(other)),
            }
        }
        cursor += blk_size;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSymbol<'a> {
    Name(&'a str),
    Ordinal(u16),
}

/// Walk the Import Directory and patch every IAT entry via `resolver(dll, symbol)`.
pub fn resolve_imports<F>(image: &mut [u8], meta: &PeMeta, mut resolver: F) -> Result<(), PeError>
where
    F: FnMut(&str, ImportSymbol<'_>) -> Option<u64>,
{
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_IMPORT)?;
    if dir_rva == 0 || dir_size == 0 {
        return Ok(());
    }
    let start = dir_rva as usize;
    let end = start
        .checked_add(dir_size as usize)
        .ok_or(PeError::OutOfBounds)?;
    if end > image.len() {
        return Err(PeError::OutOfBounds);
    }

    let mut desc_off = start;
    while desc_off + 20 <= end {
        let orig_ft = read_u32(image, desc_off)?;
        let name_rva = read_u32(image, desc_off + 12)?;
        let first_thunk = read_u32(image, desc_off + 16)?;
        if orig_ft == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if first_thunk == 0 {
            return Err(PeError::OutOfBounds);
        }

        // Copy module name onto stack to avoid aliasing mutable image slice
        let mut mod_buf = [0u8; 256];
        let mod_len = {
            let s = read_cstr(image, name_rva as usize)?;
            let n = s.len().min(mod_buf.len() - 1);
            mod_buf[..n].copy_from_slice(&s.as_bytes()[..n]);
            n
        };
        let mod_name =
            core::str::from_utf8(&mod_buf[..mod_len]).map_err(|_| PeError::OutOfBounds)?;

        let ilt_rva = if orig_ft != 0 { orig_ft } else { first_thunk } as usize;
        let iat_rva = first_thunk as usize;

        let mut idx = 0usize;
        if meta.is_pe32 {
            loop {
                let ilt_off = ilt_rva + idx * 4;
                let iat_off = iat_rva + idx * 4;
                let thunk = read_u32(image, ilt_off)?;
                if thunk == 0 {
                    break;
                }
                let addr = if (thunk & PE_ORDINAL_FLAG32) != 0 {
                    let ord = (thunk & 0xFFFF) as u16;
                    resolver(mod_name, ImportSymbol::Ordinal(ord)).ok_or(PeError::MissingImport)?
                } else {
                    let mut sym_buf = [0u8; 256];
                    let sym_len = {
                        let s = read_cstr(image, (thunk as usize) + 2)?;
                        let n = s.len().min(sym_buf.len() - 1);
                        sym_buf[..n].copy_from_slice(&s.as_bytes()[..n]);
                        n
                    };
                    let sym_name = core::str::from_utf8(&sym_buf[..sym_len])
                        .map_err(|_| PeError::OutOfBounds)?;
                    resolver(mod_name, ImportSymbol::Name(sym_name))
                        .ok_or(PeError::MissingImport)?
                };
                let slot = image
                    .get_mut(iat_off..iat_off + 4)
                    .ok_or(PeError::OutOfBounds)?;
                slot.copy_from_slice(&(addr as u32).to_le_bytes());
                idx += 1;
            }
        } else {
            loop {
                let ilt_off = ilt_rva + idx * 8;
                let iat_off = iat_rva + idx * 8;
                let thunk = read_u64(image, ilt_off)?;
                if thunk == 0 {
                    break;
                }
                let addr = if (thunk & PE_ORDINAL_FLAG64) != 0 {
                    let ord = (thunk & 0xFFFF) as u16;
                    resolver(mod_name, ImportSymbol::Ordinal(ord)).ok_or(PeError::MissingImport)?
                } else {
                    let mut sym_buf = [0u8; 256];
                    let sym_len = {
                        let s = read_cstr(image, (thunk as usize) + 2)?;
                        let n = s.len().min(sym_buf.len() - 1);
                        sym_buf[..n].copy_from_slice(&s.as_bytes()[..n]);
                        n
                    };
                    let sym_name = core::str::from_utf8(&sym_buf[..sym_len])
                        .map_err(|_| PeError::OutOfBounds)?;
                    resolver(mod_name, ImportSymbol::Name(sym_name))
                        .ok_or(PeError::MissingImport)?
                };

                let slot = image
                    .get_mut(iat_off..iat_off + 8)
                    .ok_or(PeError::OutOfBounds)?;
                slot.copy_from_slice(&addr.to_le_bytes());
                idx += 1;
            }
        }

        desc_off += 20;
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportTarget<'a> {
    Rva(u32),
    Forwarder(&'a str),
}

/// Resolve an exported symbol (RVA or forwarder string) from a mapped PE64 DLL.
pub fn find_export<'a>(
    image: &'a [u8],
    meta: &PeMeta,
    symbol: &str,
) -> Result<Option<ExportTarget<'a>>, PeError> {
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_EXPORT)?;
    if dir_rva == 0 || dir_size < 40 {
        return Ok(None);
    }
    let exp_off = dir_rva as usize;
    let num_funcs = read_u32(image, exp_off + 20)? as usize;
    let num_names = read_u32(image, exp_off + 24)? as usize;
    let addr_funcs = read_u32(image, exp_off + 28)? as usize;
    let addr_names = read_u32(image, exp_off + 32)? as usize;
    let addr_ords = read_u32(image, exp_off + 36)? as usize;

    for i in 0..num_names {
        let name_rva = read_u32(image, addr_names + i * 4)? as usize;
        if read_cstr(image, name_rva)? != symbol {
            continue;
        }
        let ord = read_u16(image, addr_ords + i * 2)? as usize;
        if ord >= num_funcs {
            return Ok(None);
        }
        let func_rva = read_u32(image, addr_funcs + ord * 4)?;
        if func_rva >= dir_rva && func_rva < dir_rva + dir_size {
            let fwd = read_cstr(image, func_rva as usize)?;
            return Ok(Some(ExportTarget::Forwarder(fwd)));
        }
        if func_rva >= meta.size_of_image {
            return Err(PeError::OutOfBounds);
        }
        return Ok(Some(ExportTarget::Rva(func_rva)));
    }
    Ok(None)
}

/// Resolve an exported symbol RVA (ignoring forwarders) from a mapped PE64 DLL.
pub fn find_export_rva(image: &[u8], meta: &PeMeta, symbol: &str) -> Result<Option<u32>, PeError> {
    match find_export(image, meta, symbol)? {
        Some(ExportTarget::Rva(rva)) => Ok(Some(rva)),
        _ => Ok(None),
    }
}

/// Iterate every named non-forwarded export in a mapped PE64 DLL.
pub fn for_each_export<F>(image: &[u8], meta: &PeMeta, mut f: F) -> Result<(), PeError>
where
    F: FnMut(&str, u32),
{
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_EXPORT)?;
    if dir_rva == 0 || dir_size < 40 {
        return Ok(());
    }
    let exp_off = dir_rva as usize;
    let num_funcs = read_u32(image, exp_off + 20)? as usize;
    let num_names = read_u32(image, exp_off + 24)? as usize;
    let addr_funcs = read_u32(image, exp_off + 28)? as usize;
    let addr_names = read_u32(image, exp_off + 32)? as usize;
    let addr_ords = read_u32(image, exp_off + 36)? as usize;

    for i in 0..num_names {
        let name_rva = read_u32(image, addr_names + i * 4)? as usize;
        let Ok(name) = read_cstr(image, name_rva) else {
            continue;
        };
        let ord = read_u16(image, addr_ords + i * 2)? as usize;
        if ord >= num_funcs {
            continue;
        }
        let func_rva = read_u32(image, addr_funcs + ord * 4)?;
        if func_rva >= dir_rva && func_rva < dir_rva + dir_size {
            continue;
        }
        if func_rva < meta.size_of_image {
            f(name, func_rva);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsDirectory {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
}

/// Parse the PE TLS Directory (`IMAGE_DIRECTORY_ENTRY_TLS`, index 9)
/// from a mapped (and relocated) PE32 or PE32+ image.
pub fn parse_tls_directory(image: &[u8], meta: &PeMeta) -> Result<Option<TlsDirectory>, PeError> {
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_TLS)?;
    if meta.is_pe32 {
        if dir_rva == 0 || dir_size < 24 {
            return Ok(None);
        }
        let off = dir_rva as usize;
        if off.checked_add(24).is_none_or(|end| end > image.len()) {
            return Err(PeError::OutOfBounds);
        }
        return Ok(Some(TlsDirectory {
            start_address_of_raw_data: read_u32(image, off)? as u64,
            end_address_of_raw_data: read_u32(image, off + 4)? as u64,
            address_of_index: read_u32(image, off + 8)? as u64,
            address_of_callbacks: read_u32(image, off + 12)? as u64,
            size_of_zero_fill: read_u32(image, off + 16)?,
            characteristics: read_u32(image, off + 20)?,
        }));
    }
    if dir_rva == 0 || dir_size < 40 {
        return Ok(None);
    }
    let off = dir_rva as usize;
    if off.checked_add(40).is_none_or(|end| end > image.len()) {
        return Err(PeError::OutOfBounds);
    }
    Ok(Some(TlsDirectory {
        start_address_of_raw_data: read_u64(image, off)?,
        end_address_of_raw_data: read_u64(image, off + 8)?,
        address_of_index: read_u64(image, off + 16)?,
        address_of_callbacks: read_u64(image, off + 24)?,
        size_of_zero_fill: read_u32(image, off + 32)?,
        characteristics: read_u32(image, off + 36)?,
    }))
}

/// Find a section by its 8-byte ASCII name (e.g. `b".apiset"` or `b".pdata"`).
pub fn find_section_by_name(
    image: &[u8],
    meta: &PeMeta,
    name: &[u8],
) -> Result<Option<SectionInfo>, PeError> {
    for i in 0..meta.num_sections {
        let off = meta.sections_offset + (i as usize) * 40;
        let raw_name = image.get(off..off + 8).ok_or(PeError::OutOfBounds)?;
        let len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        if &raw_name[..len] == name {
            return Ok(Some(read_section(image, meta, i)?));
        }
    }
    Ok(None)
}

/// Resolve an exported symbol by ordinal from a mapped PE64 DLL.
pub fn find_export_by_ordinal<'a>(
    image: &'a [u8],
    meta: &PeMeta,
    ordinal: u16,
) -> Result<Option<ExportTarget<'a>>, PeError> {
    let (dir_rva, dir_size) = data_dir(image, meta, PE_DIR_EXPORT)?;
    if dir_rva == 0 || dir_size < 40 {
        return Ok(None);
    }
    let exp_off = dir_rva as usize;
    let ord_base = read_u32(image, exp_off + 16)?;
    let num_funcs = read_u32(image, exp_off + 20)? as usize;
    let addr_funcs = read_u32(image, exp_off + 28)? as usize;
    if (ordinal as u32) < ord_base {
        return Ok(None);
    }
    let idx = (ordinal as u32 - ord_base) as usize;
    if idx >= num_funcs {
        return Ok(None);
    }
    let func_rva = read_u32(image, addr_funcs + idx * 4)?;
    if func_rva == 0 {
        return Ok(None);
    }
    if func_rva >= dir_rva && func_rva < dir_rva + dir_size {
        let fwd = read_cstr(image, func_rva as usize)?;
        return Ok(Some(ExportTarget::Forwarder(fwd)));
    }
    if func_rva >= meta.size_of_image {
        return Err(PeError::OutOfBounds);
    }
    Ok(Some(ExportTarget::Rva(func_rva)))
}

/// Iterate every entry in a Windows 10/11 API Set Schema v6 `.apiset` section,
/// yielding `(api_name_utf16le_bytes, hashed_len_bytes, default_host_utf16le_bytes)`.
pub fn for_each_apiset_v6<'a, F>(section: &'a [u8], mut f: F) -> Result<(), PeError>
where
    F: FnMut(&'a [u8], usize, &'a [u8]),
{
    if section.len() < 28 {
        return Err(PeError::OutOfBounds);
    }
    let version = read_u32(section, 0)?;
    if version != 6 {
        return Err(PeError::NotPe64);
    }
    let count = read_u32(section, 12)? as usize;
    let entry_off = read_u32(section, 16)? as usize;

    for i in 0..count {
        let e = entry_off.checked_add(i * 24).ok_or(PeError::OutOfBounds)?;
        if e + 24 > section.len() {
            return Err(PeError::OutOfBounds);
        }
        let name_off = read_u32(section, e + 4)? as usize;
        let name_len = read_u32(section, e + 8)? as usize;
        let hashed_len = read_u32(section, e + 12)? as usize;
        let val_off = read_u32(section, e + 16)? as usize;
        let val_cnt = read_u32(section, e + 20)? as usize;
        let name_bytes = section
            .get(name_off..name_off.saturating_add(name_len))
            .ok_or(PeError::OutOfBounds)?;
        if val_cnt == 0 {
            continue;
        }
        // Entry 0 (NameLength == 0) is the default host DLL; scan for it if >1.
        let mut chosen_off = val_off;
        for j in 0..val_cnt {
            let v = val_off.checked_add(j * 20).ok_or(PeError::OutOfBounds)?;
            if v + 20 > section.len() {
                break;
            }
            let alias_len = read_u32(section, v + 8)?;
            if alias_len == 0 {
                chosen_off = v;
                break;
            }
        }
        if chosen_off + 20 > section.len() {
            continue;
        }
        let host_off = read_u32(section, chosen_off + 12)? as usize;
        let host_len = read_u32(section, chosen_off + 16)? as usize;
        let host_bytes = section
            .get(host_off..host_off.saturating_add(host_len))
            .ok_or(PeError::OutOfBounds)?;
        f(name_bytes, hashed_len.min(name_len), host_bytes);
    }
    Ok(())
}

/// Inspect an x86_64 Windows `ntdll.dll` stub at `rva` for the standard
/// `mov r10, rcx; mov eax, <ssn>` prologue (`4C 8B D1 B8 <u32>`) and return `<ssn>`.
pub fn parse_ntdll_syscall_stub(image: &[u8], rva: u32) -> Option<u32> {
    let off = rva as usize;
    let bytes = image.get(off..off + 8)?;
    if bytes[0] == 0x4C && bytes[1] == 0x8B && bytes[2] == 0xD1 && bytes[3] == 0xB8 {
        Some(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn build_synthetic_pe64() -> std::vec::Vec<u8> {
        let mut raw = vec![0u8; 0x600];
        raw[0..2].copy_from_slice(&PE_DOS_SIGNATURE.to_le_bytes());
        raw[60..64].copy_from_slice(&0x80u32.to_le_bytes());

        raw[0x80..0x84].copy_from_slice(&PE_NT_SIGNATURE.to_le_bytes());
        raw[0x84..0x86].copy_from_slice(&PE_MACHINE_AMD64.to_le_bytes());
        raw[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        raw[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader

        let opt = 0x98;
        raw[opt..opt + 2].copy_from_slice(&PE_OPT_MAGIC_PE32PLUS.to_le_bytes());
        raw[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // Entry
        raw[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes()); // ImageBase
        raw[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        raw[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        raw[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes()); // Subsystem
        raw[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumRvaAndSizes

        // DataDir[IMPORT] = RVA 0x2020, size 40
        raw[opt + 112 + 8..opt + 112 + 12].copy_from_slice(&0x2020u32.to_le_bytes());
        raw[opt + 112 + 12..opt + 112 + 16].copy_from_slice(&40u32.to_le_bytes());
        // DataDir[BASERELOC] = RVA 0x2000, size 12
        raw[opt + 112 + 40..opt + 112 + 44].copy_from_slice(&0x2000u32.to_le_bytes());
        raw[opt + 112 + 44..opt + 112 + 48].copy_from_slice(&12u32.to_le_bytes());

        // Section 0: .text at RVA 0x1000, raw 0x200
        let s0 = opt + 240;
        raw[s0..s0 + 5].copy_from_slice(b".text");
        raw[s0 + 8..s0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        raw[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[s0 + 16..s0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        raw[s0 + 20..s0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
        raw[s0 + 36..s0 + 40]
            .copy_from_slice(&(PE_SCN_MEM_EXECUTE | PE_SCN_MEM_READ).to_le_bytes());
        // DIR64 pointer at RVA 0x1010 (raw 0x210)
        raw[0x210..0x218].copy_from_slice(&0x140001050u64.to_le_bytes());

        // Section 1: .rdata at RVA 0x2000, raw 0x400
        let s1 = s0 + 40;
        raw[s1..s1 + 6].copy_from_slice(b".rdata");
        raw[s1 + 8..s1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        raw[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        raw[s1 + 16..s1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        raw[s1 + 20..s1 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        raw[s1 + 36..s1 + 40].copy_from_slice(&(PE_SCN_MEM_READ | PE_SCN_MEM_WRITE).to_le_bytes());

        // Relocation block at raw 0x400 (RVA 0x2000)
        raw[0x400..0x404].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[0x404..0x408].copy_from_slice(&12u32.to_le_bytes());
        let rel = (PE_REL_BASED_DIR64 << 12) | 0x010;
        raw[0x408..0x40A].copy_from_slice(&rel.to_le_bytes());

        // Import descriptor at raw 0x420 (RVA 0x2020)
        raw[0x420..0x424].copy_from_slice(&0x2060u32.to_le_bytes()); // OriginalFirstThunk
        raw[0x420 + 12..0x420 + 16].copy_from_slice(&0x20A0u32.to_le_bytes()); // Name
        raw[0x420 + 16..0x420 + 20].copy_from_slice(&0x2070u32.to_le_bytes()); // FirstThunk
        raw[0x460..0x468].copy_from_slice(&0x2080u64.to_le_bytes()); // ILT[0]
        raw[0x470..0x478].copy_from_slice(&0x2080u64.to_le_bytes()); // IAT[0]
        raw[0x482..0x48B].copy_from_slice(b"DbgPrint\0");
        raw[0x4A0..0x4AD].copy_from_slice(b"ntoskrnl.exe\0");

        raw
    }

    #[test]
    fn rejects_garbage() {
        let bad = vec![0xAAu8; 512];
        assert_eq!(validate(&bad).unwrap_err(), PeError::NotPe64);
    }

    #[test]
    fn validates_maps_relocates_and_resolves_imports() {
        let raw = build_synthetic_pe64();
        let meta = validate(&raw).expect("valid PE64");
        assert_eq!(meta.size_of_image, 0x3000);
        assert_eq!(meta.entry_rva, 0x1000);

        let mut img = vec![0u8; meta.size_of_image as usize];
        map_sections(&raw, &meta, &mut img).expect("map sections");

        apply_relocations(&mut img, &meta, 0xFFFF_C900_0010_0000).expect("relocate");
        let relocated = read_u64(&img, 0x1010).unwrap();
        assert_eq!(relocated, 0xFFFF_C900_0010_1050);

        let mut calls = 0;
        resolve_imports(&mut img, &meta, |dll, sym| {
            calls += 1;
            if dll == "ntoskrnl.exe" && sym == ImportSymbol::Name("DbgPrint") {
                Some(0xDEAD_BEEF_CAFE_BABE)
            } else {
                None
            }
        })
        .expect("resolve imports");
        assert_eq!(calls, 1);
        assert_eq!(read_u64(&img, 0x2070).unwrap(), 0xDEAD_BEEF_CAFE_BABE);

        // Ordinal import support (e.g., WS2_32!#115 = WSAStartup)
        let ord_thunk = PE_ORDINAL_FLAG64 | 115u64;
        img[0x2060..0x2068].copy_from_slice(&ord_thunk.to_le_bytes());
        resolve_imports(&mut img, &meta, |_, sym| {
            if sym == ImportSymbol::Ordinal(115) {
                Some(0x1122_3344_5566_7788)
            } else {
                None
            }
        })
        .expect("resolve ordinal import");
        assert_eq!(read_u64(&img, 0x2070).unwrap(), 0x1122_3344_5566_7788);

        // Missing import detected cleanly
        img[0x2060..0x2068].copy_from_slice(&0x2080u64.to_le_bytes());
        img[0x2082..0x208B].copy_from_slice(b"Missing!\0");
        assert_eq!(
            resolve_imports(&mut img, &meta, |_, _| None).unwrap_err(),
            PeError::MissingImport
        );
    }

    #[test]
    fn parses_windows_ntdll_syscall_stub() {
        // Real x64 Windows ntdll.dll NtWriteFile prologue: mov r10, rcx; mov eax, 0x08
        let stub = [
            0x4Cu8, 0x8B, 0xD1, 0xB8, 0x08, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
        ];
        assert_eq!(parse_ntdll_syscall_stub(&stub, 0), Some(0x0008));

        let non_stub = [0x55u8, 0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0x90];
        assert_eq!(parse_ntdll_syscall_stub(&non_stub, 0), None);
    }

    #[test]
    fn parses_tls_directory_when_present() {
        let mut raw = build_synthetic_pe64();
        let opt = 0x98;
        // DataDir[TLS] (index 9) = RVA 0x20C0, size 40
        raw[opt + 112 + 9 * 8..opt + 112 + 9 * 8 + 4].copy_from_slice(&0x20C0u32.to_le_bytes());
        raw[opt + 112 + 9 * 8 + 4..opt + 112 + 9 * 8 + 8].copy_from_slice(&40u32.to_le_bytes());
        // Section 1 raw starts at 0x400 -> RVA 0x2000, so RVA 0x20C0 -> raw 0x4C0
        raw[0x4C0..0x4C8].copy_from_slice(&0x140002100u64.to_le_bytes()); // Start
        raw[0x4C8..0x4D0].copy_from_slice(&0x140002140u64.to_le_bytes()); // End
        raw[0x4D0..0x4D8].copy_from_slice(&0x140002180u64.to_le_bytes()); // AddressOfIndex
        raw[0x4D8..0x4E0].copy_from_slice(&0x140002190u64.to_le_bytes()); // AddressOfCallBacks
        raw[0x4E0..0x4E4].copy_from_slice(&16u32.to_le_bytes()); // SizeOfZeroFill

        let meta = validate(&raw).expect("valid PE64");
        let mut img = vec![0u8; meta.size_of_image as usize];
        map_sections(&raw, &meta, &mut img).expect("map");
        let tls = parse_tls_directory(&img, &meta)
            .expect("parse tls")
            .expect("some tls");
        assert_eq!(tls.start_address_of_raw_data, 0x140002100);
        assert_eq!(tls.end_address_of_raw_data, 0x140002140);
        assert_eq!(tls.address_of_index, 0x140002180);
        assert_eq!(tls.address_of_callbacks, 0x140002190);
        assert_eq!(tls.size_of_zero_fill, 16);
    }
}
