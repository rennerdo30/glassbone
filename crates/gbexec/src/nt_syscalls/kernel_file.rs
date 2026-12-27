//! Kernel File objects and I/O system calls served by `glassbone.ko`
//! (docs/KERNEL.md, stage K7b).
//!
//! Regular filesystem files and directories live as real `File` Object Manager
//! objects (`IoFileObjectType`, `_FILE_OBJECT` layout at offset 0) in
//! `glassbone.ko` (`GB_HANDLE_KIND_KERNEL`), backed by Linux VFS `struct file *`.
//! Named pipes (`nt_pipe.c`) and the null device are File objects of the
//! kernel as well. Ring-0 driver devices and the two Glassbone WDDM drivers
//! use their specialized handlers in `gbexec`.

use super::{
    IoStatusBlock, ObjectAttributes, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, console,
    find_glassbone_driver_device, kernel_security, kernel_sync, read_obj_attr_path,
};
use crate::runtime::{TRACE_SYSCALLS, kernel_service, kernel_service_call};
use core::sync::atomic::Ordering;
use std::io::Write;

const FILE_STANDARD_INFORMATION: u32 = 5;
const STATUS_KERNEL_APC: i32 = 0x0000_0100;
const CREATE_NAMED_PIPE_ARGS: usize = 14;

/// Whether the running kernel exposes the K7b File system services.
pub fn is_available() -> bool {
    kernel_service("NtCreateFile").is_some()
}

/// A call that a Linux signal took out of its wait is made again: the kernel kept the request.
fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    loop {
        let status = kernel_service_call(id, args);
        if status != STATUS_KERNEL_APC {
            return Some(status);
        }
    }
}

/// The full NT path of an open file, `\Device\HarddiskVolume1\...`, empty when it has none.
pub fn name(file_h: u64) -> String {
    const OBJECT_NAME_INFORMATION: u64 = 1;
    const UNICODE_STRING_SIZE: usize = 16; // the characters follow it
    let mut buffer = vec![0u8; 2048];
    let mut args = [0u64; 11];
    args[0] = file_h;
    args[1] = OBJECT_NAME_INFORMATION;
    args[2] = buffer.as_mut_ptr() as u64;
    args[3] = buffer.len() as u64;
    if call_kernel("NtQueryObject", &args) != Some(STATUS_SUCCESS) {
        return String::new();
    }
    let bytes = usize::from(u16::from_le_bytes([buffer[0], buffer[1]]));
    let end = UNICODE_STRING_SIZE + bytes.min(buffer.len() - UNICODE_STRING_SIZE);
    let units: Vec<u16> = buffer[UNICODE_STRING_SIZE..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Reads the full file contents and NT path from a kernel `File` handle using
/// standard NT services (`NtQueryInformationFile` + `NtReadFile`), used by
/// `NtCreateSection(SEC_IMAGE)` for images that programs do not share.
pub fn read_entire_file_and_name(file_h: u64) -> Result<(Vec<u8>, String), i32> {
    if !is_available() || !kernel_sync::is_kernel_handle(file_h) {
        return Err(super::STATUS_INVALID_HANDLE);
    }

    // 1. Query FileStandardInformation (24 bytes) for EndOfFile + Directory flag
    let mut iosb = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut std_buf = [0u8; 24];
    let mut qargs = [0u64; 11];
    qargs[0] = file_h;
    qargs[1] = (&mut iosb as *mut IoStatusBlock) as u64;
    qargs[2] = std_buf.as_mut_ptr() as u64;
    qargs[3] = std_buf.len() as u64;
    qargs[4] = u64::from(FILE_STANDARD_INFORMATION);
    let status = call_kernel("NtQueryInformationFile", &qargs).ok_or(STATUS_NOT_IMPLEMENTED)?;
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let eof = i64::from_le_bytes(std_buf[8..16].try_into().unwrap());
    if std_buf[21] != 0 {
        return Err(0xc000_0020_u32 as i32);
    } // STATUS_INVALID_FILE_FOR_SECTION
    if eof <= 0 {
        return Err(0xc000_011e_u32 as i32);
    } // STATUS_MAPPED_FILE_SIZE_ZERO
    if eof > 512 * 1024 * 1024 {
        return Err(0xc000_0040_u32 as i32);
    } // STATUS_SECTION_TOO_BIG
    let total = eof as usize;

    // 2. Its NT path
    let win_path = name(file_h);

    // 3. Read entire file starting at offset 0 in chunks (without disturbing small reads)
    let mut raw = vec![0u8; total];
    let mut pos = 0usize;
    while pos < total {
        let mut off = pos as i64;
        let chunk = (total - pos).min(8 * 1024 * 1024);
        let mut rargs = [0u64; 11];
        rargs[0] = file_h;
        rargs[4] = (&mut iosb as *mut IoStatusBlock) as u64;
        rargs[5] = unsafe { raw.as_mut_ptr().add(pos) } as u64;
        rargs[6] = chunk as u64;
        rargs[7] = (&mut off as *mut i64) as u64;
        let st = call_kernel("NtReadFile", &rargs).ok_or(STATUS_NOT_IMPLEMENTED)?;
        if st != STATUS_SUCCESS {
            return Err(st);
        }
        if iosb.information == 0 || iosb.information > chunk {
            return Err(super::STATUS_END_OF_FILE);
        }
        pos += iosb.information;
    }
    Ok((raw, win_path))
}

fn should_skip_kernel_open(oa_ptr: u64) -> bool {
    let oa = oa_ptr as *const ObjectAttributes;
    if oa.is_null() {
        return true;
    }
    let (root_h, raw_name) = read_obj_attr_path(oa);
    // Relative opens against a handle of gbexec stay there.
    if root_h != 0 && !kernel_sync::is_kernel_handle(root_h) {
        return true;
    }
    // Ring-0 driver devices registered via IoCreateDevice stay on the IRP driver-device path.
    if !raw_name.is_empty() && find_glassbone_driver_device(&raw_name).is_some() {
        return true;
    }
    false
}

/// Dispatches Stage K7b File system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtCreateFile" | "NtOpenFile" => {
            if should_skip_kernel_open(args[2]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let (rh, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-file] kernel {name}(root={rh:#x} '{raw}') -> {:#x}",
                    st as u32
                );
            }
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            Some(st)
        }
        "NtQueryAttributesFile" | "NtQueryFullAttributesFile" | "NtDeleteFile" => {
            if should_skip_kernel_open(args[0]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let (rh, raw) = read_obj_attr_path(args[0] as *const ObjectAttributes);
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-file] kernel {name}(root={rh:#x} '{raw}') -> {:#x}",
                    st as u32
                );
            }
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            Some(st)
        }
        "NtReadFile"
        | "NtWriteFile"
        | "NtCopyFileChunk"
        | "NtReadFileScatter"
        | "NtWriteFileGather"
        | "NtQueryInformationFile"
        | "NtSetInformationFile"
        | "NtFlushBuffersFile"
        | "NtFlushBuffersFileEx"
        | "NtQueryDirectoryFile"
        | "NtQueryDirectoryFileEx"
        | "NtCancelIoFile"
        | "NtCancelIoFileEx"
        | "NtLockFile"
        | "NtUnlockFile" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtDeviceIoControlFile" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let status = call_kernel(name, args)?;
            // The kernel has seen that this is the server's file of a console.
            if args[5] as u32 == console::LAUNCH_SERVER && status == STATUS_SUCCESS {
                return Some(console::launch_console_server(args[0], args[6]));
            }
            Some(status)
        }
        "NtCreateNamedPipeFile" => Some(kernel_security::call_with_stack_args(
            name,
            args,
            CREATE_NAMED_PIPE_ARGS,
        )),
        // Devices and volumes are still served here: the kernel says so for their handles.
        "NtFsControlFile" | "NtQueryVolumeInformationFile" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args).filter(|st| *st != STATUS_NOT_IMPLEMENTED)
        }
        _ => None,
    }
}
