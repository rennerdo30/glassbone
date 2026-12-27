//! The start of `conhost.exe` for a new console.
//!
//! In Windows the console driver starts it when a program asks for that
//! (`IOCTL_CONDRV_LAUNCH_SERVER` at `\Device\ConDrv\Server`). Here programs are
//! started by `gbexec` only, so the program that wants the console does it, with
//! the same data: its own process parameters, the token it has, and a command
//! line that names the handle of the server's file.

use super::creation;
use super::{STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use crate::runtime::{WOW64_MODE, kernel_close_handle, kernel_service, kernel_service_call_slice};
use crate::startup;
use core::sync::atomic::Ordering;

pub const LAUNCH_SERVER: u32 = 0x0050_0037;

const IMAGE: &str = r"\SystemRoot\System32\Conhost.exe";
const IMAGE_PATH_NAME: usize = 0x60;
const COMMAND_LINE: usize = 0x70;
const CONSOLE_HANDLE: usize = 0x10;
const CURRENT_PROCESS: u64 = u64::MAX;
const OBJ_INHERIT: u64 = 2;
const DUPLICATE_SAME_ACCESS: u64 = 2;
const MAXIMUM_ALLOWED: u64 = 0x0200_0000;
const PS_ATTRIBUTE_IMAGE_NAME: u64 = 0x2_0005;
const PS_ATTRIBUTE_HANDLE_LIST: u64 = 0x2_000b;

struct Handle(u64);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            kernel_close_handle(self.0);
        }
    }
}

/// A copy of the server's handle that the new program gets under the same number.
fn inheritable(server: u64) -> Result<Handle, i32> {
    let mut copy = Handle(0);
    let id = kernel_service("NtDuplicateObject").ok_or(super::STATUS_NOT_IMPLEMENTED)?;
    let status = kernel_service_call_slice(
        id,
        &[
            CURRENT_PROCESS,
            server,
            CURRENT_PROCESS,
            &mut copy.0 as *mut u64 as u64,
            0,
            OBJ_INHERIT,
            DUPLICATE_SAME_ACCESS,
        ],
    );
    if status == STATUS_SUCCESS {
        Ok(copy)
    } else {
        Err(status)
    }
}

fn unicode_string(block: &mut [u8], offset: usize, text: &[u16]) -> Result<(), i32> {
    let bytes = u16::try_from(text.len() * 2).map_err(|_| STATUS_INVALID_PARAMETER)?;
    block[offset..offset + 2].copy_from_slice(&bytes.to_le_bytes());
    block[offset + 2..offset + 4].copy_from_slice(&bytes.to_le_bytes());
    block[offset + 8..offset + 16].copy_from_slice(&(text.as_ptr() as u64).to_le_bytes());
    Ok(())
}

fn launch(server: u64, parameters: u64) -> Result<(), i32> {
    let mut block = if WOW64_MODE.load(Ordering::Relaxed) == 0 {
        creation::read::<{ startup::SIZE64 }>(parameters)?
    } else {
        startup::widen(&creation::read::<{ startup::SIZE32 }>(parameters)?)
    };
    let console = inheritable(server)?;
    let image = creation::parameters_string(&block, IMAGE_PATH_NAME)?;
    let command: Vec<u16> = format!("{image} {:#x}", console.0).encode_utf16().collect();
    unicode_string(&mut block, COMMAND_LINE, &command)?;
    // The server has no console itself.
    block[CONSOLE_HANDLE..CONSOLE_HANDLE + 8].fill(0);

    let image: Vec<u16> = IMAGE.encode_utf16().collect();
    let attributes = [
        8 + 2 * 32,
        PS_ATTRIBUTE_IMAGE_NAME,
        image.len() as u64 * 2,
        image.as_ptr() as u64,
        0,
        PS_ATTRIBUTE_HANDLE_LIST,
        8,
        &console.0 as *const u64 as u64,
        0,
    ];
    let (mut process, mut thread) = (Handle(0), Handle(0));
    let status = creation::nt_create_user_process(&[
        &mut process.0 as *mut u64 as u64,
        &mut thread.0 as *mut u64 as u64,
        MAXIMUM_ALLOWED,
        MAXIMUM_ALLOWED,
        0,
        0,
        0,
        0,
        block.as_ptr() as u64,
        0,
        attributes.as_ptr() as u64,
    ]);
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}

/// `parameters` is the `RTL_USER_PROCESS_PARAMETERS` that kernelbase made for the server.
pub fn launch_console_server(server: u64, parameters: u64) -> i32 {
    match launch(server, parameters) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => {
            crate::runtime::log_process_event(&format!(
                "no server for its console: {status:#010x}"
            ));
            status
        }
    }
}
