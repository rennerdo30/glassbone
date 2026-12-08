//! Clean-room `extern "win64"` Winsock (`WS2_32.dll` / `MSWSOCK.dll`) shims
//! backed directly by native Linux POSIX syscalls.

use crate::runtime::{SudGuard, gethostname, write_wide_cstr};
use core::ffi::c_void;
use glassbone_pe::ImportSymbol;

unsafe extern "win64" fn ws2_wsa_startup(version_requested: u16, wsa_data: *mut u8) -> i32 {
    if !wsa_data.is_null() {
        unsafe {
            core::ptr::write_bytes(wsa_data, 0, 408);
            let ver = version_requested.to_le_bytes();
            *wsa_data = ver[0];
            *wsa_data.add(1) = ver[1];
            *wsa_data.add(2) = 2;
            *wsa_data.add(3) = 2;
        }
    }
    0
}

extern "win64" fn ws2_wsa_cleanup() -> i32 {
    0
}

extern "win64" fn ws2_wsa_get_last_error() -> i32 {
    0
}

unsafe extern "win64" fn ws2_get_host_name_w(name: *mut u16, namelen: i32) -> i32 {
    let _g = SudGuard::enter();
    if name.is_null() || namelen <= 0 {
        return -1;
    }
    let mut buf = [0u8; 256];
    if unsafe { gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        return -1;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let host = core::str::from_utf8(&buf[..end]).unwrap_or("linux");
    unsafe { write_wide_cstr(name, namelen as usize, host) };
    0
}

extern "win64" fn mswsock_get_socket_error_message_w(
    _err: u32,
    _buf: *mut u16,
    _len: u32,
    _res: *mut c_void,
) -> u32 {
    0
}

pub fn resolve_ws2_shim(dll: &str, sym: ImportSymbol<'_>) -> Option<u64> {
    if dll.eq_ignore_ascii_case("WS2_32.dll") {
        let addr: usize = match sym {
            ImportSymbol::Ordinal(115) | ImportSymbol::Name("WSAStartup") => {
                ws2_wsa_startup as *const () as usize
            }
            ImportSymbol::Ordinal(116) | ImportSymbol::Name("WSACleanup") => {
                ws2_wsa_cleanup as *const () as usize
            }
            ImportSymbol::Ordinal(111) | ImportSymbol::Name("WSAGetLastError") => {
                ws2_wsa_get_last_error as *const () as usize
            }
            ImportSymbol::Name("GetHostNameW") => ws2_get_host_name_w as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("MSWSOCK.dll")
        && sym == ImportSymbol::Name("GetSocketErrorMessageW")
    {
        return Some(mswsock_get_socket_error_message_w as *const () as usize as u64);
    }

    None
}
