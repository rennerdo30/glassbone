//! Registry system calls served by the kernel's configuration manager (docs/KERNEL.md, K5).
//!
//! When glassbone.ko booted on the installation this process runs from, the machine's and the
//! users' keys live in the kernel: opens and creates of those paths, and every call on a handle
//! of the kernel's (its handle table tells), go there. A user's hives are there once the real
//! profile service has loaded them at logon. Two areas stay with gbexec: the keys of the users
//! that only exist for programs started without a Windows session, and the root certificates
//! gbexec publishes from the Linux trust store.

use super::{ObjectAttributes, read_unicode_string};
use crate::runtime::{kernel_boot_root, kernel_handle_kind, kernel_service, kernel_service_call};
use glassbone_uapi::GB_HANDLE_KIND_KERNEL;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Key paths (lower case) the kernel serves.
const KERNEL_PREFIXES: [&str; 2] = [
    "\\registry\\machine",
    "\\registry\\a", // hives of programs (RegLoadAppKey)
];
const USERS: &str = "\\registry\\user";
/// Users of programs that run without a Windows session. Nobody loads a hive for them.
const STANDALONE_USERS: [&str; 2] = ["s-1-5-21-0-0-0-1000", "s-1-5-21-1000-1000-1000-1001"];
/// `<sid>_Classes` holds what `HKEY_CURRENT_USER\Software\Classes` links to.
const CLASSES_SUFFIX: &str = "_classes";
/// Below the kernel's keys, but published by gbexec (the Linux trust store).
const GBEXEC_EXCEPTIONS: [&str; 1] =
    ["\\registry\\machine\\software\\microsoft\\systemcertificates\\root\\certificates"];

/// A process launched from a Windows installation needs that installation's
/// mounted machine hives. Never substitute a second, process-local registry.
pub fn init(windows_root: &Path) -> Result<(), String> {
    ACTIVE.store(false, Ordering::Release);
    let Some(booted) = kernel_boot_root() else {
        return Err("glassbone.ko needs all five boot hives (gbctl boot)".into());
    };
    match (
        Path::new(&booted).canonicalize(),
        windows_root.canonicalize(),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return Err("the Windows installation does not match the kernel boot root".into()),
    }
    ACTIVE.store(true, Ordering::Release);
    eprintln!("[gbexec-reg] machine keys served by glassbone.ko ({booted})");
    Ok(())
}

fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// Whether this process itself runs as a user without a session.
fn is_standalone() -> bool {
    const CURRENT_PROCESS_TOKEN: u64 = -4i64 as u64;
    static STANDALONE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *STANDALONE.get_or_init(|| {
        super::kernel_security::read_token_data(CURRENT_PROCESS_TOKEN)
            .is_none_or(|t| t.user == super::token::DEFAULT_USER_SID)
    })
}

fn is_kernel_path(name: &str, standalone: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    let p = lower.trim_end_matches('\\');
    if under(p, USERS) {
        let user = p[USERS.len()..]
            .trim_start_matches('\\')
            .split('\\')
            .next()
            .unwrap_or_default();
        // The list of users itself: the kernel's has no standalone ones.
        return if user.is_empty() {
            !standalone
        } else {
            !STANDALONE_USERS.contains(&user.strip_suffix(CLASSES_SUFFIX).unwrap_or(user))
        };
    }
    KERNEL_PREFIXES.iter().any(|k| under(p, k)) && !GBEXEC_EXCEPTIONS.iter().any(|e| under(p, e))
}

/// A handle to a kernel object: opened here, inherited or duplicated into this process.
/// Pseudo handles (predefined HKEY values) never reach the kernel.
fn is_kernel_key(h: u64) -> bool {
    h != 0 && kernel_handle_kind(h) == GB_HANDLE_KIND_KERNEL
}

/// Whether the kernel serves this registry system call.
pub fn routes(name: &str, args: &[u64; 11]) -> bool {
    if !ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    match name {
        "NtLoadKey"
        | "NtLoadKey2"
        | "NtLoadKeyEx"
        | "NtLoadKey3"
        | "NtUnloadKey"
        | "NtUnloadKey2"
        | "NtUnloadKeyEx"
        | "NtCreateTransaction"
        | "NtOpenTransaction"
        | "NtCommitTransaction"
        | "NtRollbackTransaction"
        | "NtQueryInformationTransaction"
        | "NtSetInformationTransaction"
        | "NtCreateRegistryTransaction"
        | "NtOpenRegistryTransaction"
        | "NtCommitRegistryTransaction"
        | "NtRollbackRegistryTransaction" => true,
        "NtOpenKey"
        | "NtOpenKeyEx"
        | "NtCreateKey"
        | "NtOpenKeyTransacted"
        | "NtOpenKeyTransactedEx"
        | "NtCreateKeyTransacted" => {
            let oa = args[2] as *const ObjectAttributes;
            if oa.is_null() {
                return false;
            }
            let a = unsafe { &*oa };
            if a.root_directory != 0 {
                return is_kernel_key(a.root_directory);
            }
            read_unicode_string(a.object_name).is_some_and(|n| is_kernel_path(&n, is_standalone()))
        }
        _ => is_kernel_key(args[0]),
    }
}

fn trace_registry_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("GLASSBONE_TRACE_REG")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// The start of a registry value for the trace: a string, a number or the first bytes.
fn trace_data(kind: u32, data: *const u8, len: usize) -> String {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const SHOWN_BYTES: usize = 160;
    if data.is_null() {
        return String::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len.min(SHOWN_BYTES)) };
    if matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&c| c != 0)
            .collect();
        return format!(" = {:?}", String::from_utf16_lossy(&units));
    }
    match bytes {
        [a, b, c, d] => format!(" = {:#x}", u32::from_le_bytes([*a, *b, *c, *d])),
        _ => format!(
            " = type {kind} {len} bytes {:02x?}",
            &bytes[..bytes.len().min(16)]
        ),
    }
}

/// Runs the system call in the kernel.
pub fn call(name: &str, args: &[u64; 11]) -> i32 {
    const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let status = kernel_service_call(id, args);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        if trace_registry_enabled() {
            let what = match name {
                "NtOpenKey" | "NtOpenKeyEx" | "NtCreateKey" if args[2] != 0 => {
                    let a = unsafe { &*(args[2] as *const ObjectAttributes) };
                    let opened = if status >= 0 && args[0] != 0 {
                        unsafe { *(args[0] as *const u64) }
                    } else {
                        0
                    };
                    format!(
                        "root={:#x} '{}' h={opened:#x}",
                        a.root_directory,
                        read_unicode_string(a.object_name).unwrap_or_default()
                    )
                }
                "NtQueryValueKey" | "NtSetValueKey" | "NtDeleteValueKey" => {
                    const KEY_VALUE_PARTIAL: u64 = 2;
                    let data = if name == "NtSetValueKey" {
                        trace_data(
                            args[3] as u32,
                            args[4] as *const u8,
                            args[5] as u32 as usize,
                        )
                    } else if name == "NtQueryValueKey"
                        && status == 0
                        && args[2] == KEY_VALUE_PARTIAL
                    {
                        // KEY_VALUE_PARTIAL_INFORMATION: TitleIndex, Type, DataLength, Data
                        let info = args[3] as *const u32;
                        let (kind, len) = unsafe { (*info.add(1), *info.add(2)) };
                        trace_data(kind, unsafe { info.add(3) }.cast(), len as usize)
                    } else {
                        String::new()
                    };
                    format!(
                        "h={:#x} '{}'{data}",
                        args[0],
                        read_unicode_string(args[1] as *const _).unwrap_or_default()
                    )
                }
                _ => format!("h={:#x} {:#x}", args[0], args[1]),
            };
            eprintln!("[gbexec-reg] kernel {name}({what}) -> {:#x}", status as u32);
        } else {
            match name {
                "NtOpenKey" | "NtOpenKeyEx" | "NtCreateKey" if args[2] != 0 => {
                    let a = unsafe { &*(args[2] as *const ObjectAttributes) };
                    let s = read_unicode_string(a.object_name).unwrap_or_default();
                    let low = s.to_ascii_lowercase();
                    if low.contains("mmdevices")
                        || low.contains("gbaudio")
                        || low.contains("render")
                    {
                        let out_h = if status >= 0 && args[0] != 0 {
                            unsafe { *(args[0] as *const u64) }
                        } else {
                            0
                        };
                        eprintln!(
                            "[gbexec-mmdev] {name}(root={:#x}, '{s}') -> h={out_h:#x} st={:#x}",
                            a.root_directory, status as u32
                        );
                    }
                }
                "NtSetValueKey" => {
                    let v = read_unicode_string(args[1] as *const _).unwrap_or_default();
                    if v.eq_ignore_ascii_case("DeviceState") {
                        let dval = if args[4] != 0 && args[5] >= 4 {
                            unsafe { *(args[4] as *const u32) }
                        } else {
                            0xDEAD_BEEF
                        };
                        eprintln!(
                            "[gbexec-mmdev] NtSetValueKey(h={:#x}, '{v}', type={}, val={:#x}) -> st={:#x}",
                            args[0], args[3], dval, status as u32
                        );
                    }
                }
                "NtQueryValueKey" => {
                    let v = read_unicode_string(args[1] as *const _).unwrap_or_default();
                    if v.eq_ignore_ascii_case("DeviceState") {
                        let dval = if status == 0 && args[3] != 0 && args[4] >= 16 {
                            let base = args[3] as *const u32;
                            unsafe {
                                let class = args[2] as u32;
                                if class == 2 {
                                    // KeyValuePartialInformation: TitleIndex(0), Type(4), DataLength(8), Data(12)
                                    *base.add(3)
                                } else {
                                    *base.add(2)
                                }
                            }
                        } else {
                            0xDEAD_BEEF
                        };
                        eprintln!(
                            "[gbexec-mmdev] NtQueryValueKey(h={:#x}, '{v}', cls={}, val={:#x}) -> st={:#x}",
                            args[0], args[2], dval, status as u32
                        );
                    }
                }
                _ => {}
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::is_kernel_path;

    #[test]
    fn real_users_live_in_the_kernel() {
        for (path, in_kernel) in [
            (r"\Registry\Machine\Software", true),
            (r"\Registry\MachineX", false),
            (
                r"\Registry\Machine\Software\Microsoft\SystemCertificates\Root\Certificates\1",
                false,
            ),
            (r"\REGISTRY\USER\.DEFAULT\Environment", true),
            (r"\Registry\User\S-1-5-18_Classes", true),
            (r"\Registry\User\S-1-5-21-1-2-3-1000\Software", true),
            (r"\Registry\User\S-1-5-21-1-2-3-1000_Classes\CLSID", true),
            (r"\Registry\User\S-1-5-21-1000-1000-1000-1001", false),
            (
                r"\Registry\User\S-1-5-21-1000-1000-1000-1001_Classes",
                false,
            ),
            (r"\Registry\User\S-1-5-21-0-0-0-1000\Software", false),
        ] {
            assert_eq!(is_kernel_path(path, false), in_kernel, "{path}");
            assert_eq!(is_kernel_path(path, true), in_kernel, "{path}");
        }
        assert!(is_kernel_path(r"\Registry\User\", false));
        assert!(!is_kernel_path(r"\Registry\User", true));
    }
}
