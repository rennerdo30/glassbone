//! The start of `conhost.exe` for a new console.
//!
//! In Windows the console driver starts it when a program asks for that
//! (`IOCTL_CONDRV_LAUNCH_SERVER` at `\Device\ConDrv\Server`). Here programs are
//! started by `gbexec` only, so the program that wants the console does it, with
//! the same data: its own process parameters, the token it has, and a command
//! line that names the handle of the server's file.

use super::ask_kernel;
use super::creation;
use super::{STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use crate::runtime::kernel_close_handle;
use crate::startup;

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

pub(crate) struct Handle(pub(crate) u64);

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
    let status = ask_kernel(
        "NtDuplicateObject",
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

/// Starts a `conhost.exe` with these parameters, which inherits exactly these handles. The answer is its number.
pub(crate) fn start_host(block: &[u8], handles: &[u64]) -> Result<u32, i32> {
    const PROCESS_BASIC_INFORMATION: u64 = 0;
    const UNIQUE_PROCESS_ID: usize = 4;
    let image: Vec<u16> = IMAGE.encode_utf16().collect();
    let attributes = [
        8 + 2 * 32,
        PS_ATTRIBUTE_IMAGE_NAME,
        image.len() as u64 * 2,
        image.as_ptr() as u64,
        0,
        PS_ATTRIBUTE_HANDLE_LIST,
        size_of_val(handles) as u64,
        handles.as_ptr() as u64,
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
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let mut basic = [0u64; 6];
    ask_kernel(
        "NtQueryInformationProcess",
        &[
            process.0,
            PROCESS_BASIC_INFORMATION,
            basic.as_mut_ptr() as u64,
            size_of_val(&basic) as u64,
            0,
        ],
    );
    Ok(basic[UNIQUE_PROCESS_ID] as u32)
}

fn launch(server: u64, parameters: u64) -> Result<(), i32> {
    // For a 32-bit program wow64.dll asks, also with 64-bit parameters.
    let mut block = creation::read::<{ startup::SIZE64 }>(parameters)?;
    let console = inheritable(server)?;
    let image = creation::parameters_string(&block, IMAGE_PATH_NAME)?;
    let command: Vec<u16> = format!("{image} {:#x}", console.0).encode_utf16().collect();
    unicode_string(&mut block, COMMAND_LINE, &command)?;
    // The server has no console itself.
    block[CONSOLE_HANDLE..CONSOLE_HANDLE + 8].fill(0);

    start_host(&block, &[console.0]).map(drop)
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
