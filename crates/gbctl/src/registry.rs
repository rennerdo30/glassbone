//! Writes to the registry of Windows, through the kernel module as a program of Windows does.

use crate::ioctl;
use glassbone_uapi::{
    GB_HANDLE_OP_CLOSE, GB_SERVICE_NAME_MAX, GLASSBONE_IOC_HANDLE, GLASSBONE_IOC_SERVICE_CALL,
    GLASSBONE_IOC_SERVICE_LOOKUP, GbHandleOp, GbServiceCall, GbServiceLookup, copy_str_to_fixed,
    fixed_bytes_to_str,
};
use std::ffi::c_void;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::ptr::null_mut;

const KEY_SET_VALUE: u64 = 0x2;
const KEY_CREATE_SUB_KEY: u64 = 0x4;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const REG_SZ: u64 = 1;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: u64,
    name: *const UnicodeString,
    attributes: u32,
    security: *const c_void,
    quality: *const c_void,
}

pub struct Registry<'a> {
    device: &'a File,
    create_key: u32,
    set_value: u32,
}

impl<'a> Registry<'a> {
    pub fn new(device: &'a File) -> Result<Self, String> {
        Ok(Self {
            device,
            create_key: find_service(device, "NtCreateKey")?,
            set_value: find_service(device, "NtSetValueKey")?,
        })
    }

    fn call(&self, service: u32, args: &[u64], what: &str) -> Result<(), String> {
        let mut request = GbServiceCall {
            service,
            ..Default::default()
        };
        request.args[..args.len()].copy_from_slice(args);
        let rc = unsafe {
            ioctl(
                self.device.as_raw_fd(),
                GLASSBONE_IOC_SERVICE_CALL,
                &mut request,
            )
        };
        if rc < 0 {
            return Err(format!("{what}: {}", std::io::Error::last_os_error()));
        }
        if request.nt_status < 0 {
            return Err(format!(
                "{what}: NTSTATUS=0x{:08x}",
                request.nt_status as u32
            ));
        }
        Ok(())
    }

    pub fn close(&self, key: u64) -> Result<(), String> {
        let mut request = GbHandleOp {
            op: GB_HANDLE_OP_CLOSE,
            handle: key,
            ..Default::default()
        };
        let rc = unsafe { ioctl(self.device.as_raw_fd(), GLASSBONE_IOC_HANDLE, &mut request) };
        if rc < 0 || request.nt_status < 0 {
            return Err(format!(
                "closing a key: NTSTATUS=0x{:08x}",
                request.nt_status as u32
            ));
        }
        Ok(())
    }

    /// The parent has to be there already.
    pub fn open_or_create(&self, path: &str) -> Result<u64, String> {
        let wide: Vec<u16> = path.encode_utf16().collect();
        let name = unicode_string(&wide)?;
        let attributes = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root: 0,
            name: &raw const name,
            attributes: OBJ_CASE_INSENSITIVE,
            security: null_mut(),
            quality: null_mut(),
        };
        let mut key = 0u64;
        let args = [
            &raw mut key as u64,
            KEY_SET_VALUE | KEY_CREATE_SUB_KEY,
            &raw const attributes as u64,
            0, /* title index */
            0, /* class */
            0, /* options: the key stays */
            0, /* disposition */
        ];
        self.call(self.create_key, &args, path)?;
        Ok(key)
    }

    pub fn write_text(&self, path: &str, value: &str, text: &str) -> Result<(), String> {
        let key = self.open_or_create(path)?;
        let wide: Vec<u16> = value.encode_utf16().collect();
        let name = unicode_string(&wide)?;
        let data: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let args = [
            key,
            &raw const name as u64,
            0, /* title index */
            REG_SZ,
            data.as_ptr() as u64,
            size_of_val(data.as_slice()) as u64,
        ];
        let written = self.call(self.set_value, &args, path);
        self.close(key)?;
        written
    }
}

fn unicode_string(text: &[u16]) -> Result<UnicodeString, String> {
    let length = u16::try_from(size_of_val(text)).map_err(|_| "registry name too long")?;
    Ok(UnicodeString {
        length,
        maximum_length: length,
        buffer: text.as_ptr(),
    })
}

fn find_service(device: &File, name: &str) -> Result<u32, String> {
    let mut request = GbServiceLookup {
        name: [0; GB_SERVICE_NAME_MAX],
        service: -1,
        reserved: 0,
    };
    copy_str_to_fixed(&mut request.name, name);
    let rc = unsafe {
        ioctl(
            device.as_raw_fd(),
            GLASSBONE_IOC_SERVICE_LOOKUP,
            &mut request,
        )
    };
    u32::try_from(request.service)
        .ok()
        .filter(|_| rc == 0)
        .ok_or_else(|| format!("the kernel has no {}", fixed_bytes_to_str(&request.name)))
}
