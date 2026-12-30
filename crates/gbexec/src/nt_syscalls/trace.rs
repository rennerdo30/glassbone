//! What a trace (`GLASSBONE_TRACE_SYSCALLS`, `--trace`) says about a system call besides its number.

use super::services::Args;
use super::*;
use core::sync::atomic::AtomicU32;

/// Which argument is the `OBJECT_ATTRIBUTES` with the name of what is opened
fn object_attributes(name: &str) -> Option<usize> {
    match name {
        "NtQueryAttributesFile" | "NtQueryFullAttributesFile" | "NtDeleteFile" => Some(0),
        "NtAlpcCreatePort" | "NtCreatePort" | "NtCreateWaitablePort" | "NtAlpcConnectPortEx" => {
            Some(1)
        }
        "NtCreateFile" | "NtOpenFile" | "NtCreateNamedPipeFile" => Some(2),
        "NtOpenKey"
        | "NtOpenKeyEx"
        | "NtCreateKey"
        | "NtOpenKeyTransacted"
        | "NtOpenKeyTransactedEx"
        | "NtCreateKeyTransacted" => Some(2),
        "NtCreateSection" | "NtCreateSectionEx" | "NtOpenSection" => Some(2),
        "NtCreateEvent" | "NtOpenEvent" | "NtCreateMutant" | "NtOpenMutant"
        | "NtCreateSemaphore" | "NtOpenSemaphore" | "NtCreateTimer" | "NtOpenTimer" => Some(2),
        "NtOpenDirectoryObject"
        | "NtCreateDirectoryObject"
        | "NtCreateDirectoryObjectEx"
        | "NtOpenSymbolicLinkObject"
        | "NtCreateSymbolicLinkObject"
        | "NtOpenSession" => Some(2),
        _ => None,
    }
}

/// Which argument is a name by itself
fn plain_name(name: &str) -> Option<usize> {
    match name {
        "NtQueryLicenseValue" | "NtQuerySecurityPolicy" => Some(0),
        "NtQueryValueKey" | "NtSetValueKey" | "NtDeleteValueKey" => Some(1),
        "NtAlpcConnectPort" | "NtConnectPort" | "NtSecureConnectPort" => Some(1),
        _ => None,
    }
}

/// The start of a registry value: a string, a number or the first bytes
fn value_text(kind: u32, data: &[u8]) -> String {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const SHOWN: usize = 160;
    const SHOWN_BYTES: usize = 16;
    if matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        let units: Vec<u16> = data[..data.len().min(SHOWN)]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .take_while(|&unit| unit != 0)
            .collect();
        return format!("{:?}", String::from_utf16_lossy(&units));
    }
    match data {
        [a, b, c, d] => format!("{:#x}", u32::from_le_bytes([*a, *b, *c, *d])),
        _ => format!(
            "type {kind}, {} bytes {:02x?}",
            data.len(),
            &data[..data.len().min(SHOWN_BYTES)]
        ),
    }
}

/// The value that `NtSetValueKey` got or `NtQueryValueKey` gave
fn registry_value(name: &str, args: &Args, status: i32) -> Option<String> {
    const KEY_VALUE_PARTIAL: u64 = 2;
    const LONGEST: usize = 4096;
    let (kind, data, length) = match name {
        "NtSetValueKey" => (args[3] as u32, args[4], args[5] as u32 as usize),
        "NtQueryValueKey" if status == STATUS_SUCCESS && args[2] == KEY_VALUE_PARTIAL => {
            // KEY_VALUE_PARTIAL_INFORMATION: TitleIndex, Type, DataLength, Data
            let head = creation::read::<12>(args[3]).ok()?;
            let word = |o: usize| u32::from_le_bytes(head[o..o + 4].try_into().unwrap());
            (word(4), args[3] + 12, word(8) as usize)
        }
        _ => return None,
    };
    if data == 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data as *const u8, length.min(LONGEST)) };
    Some(value_text(kind, bytes))
}

/// The logger of a call about a trace session: its name, the GUID of the provider and the mode of the log file
/// (`WMI_LOGGER_INFORMATION`, as sechost.dll fills it)
fn event_logger(args: &Args) -> Option<String> {
    const LOGGER_FUNCTIONS: std::ops::RangeInclusive<u64> = 1..=7;
    const SHORTEST: u64 = 0xa0;
    const GUID: u64 = 0x18;
    const LOG_FILE_MODE: u64 = 0x40;
    const LOGGER_NAME: u64 = 0x90;
    if !LOGGER_FUNCTIONS.contains(&args[0]) || args[1] == 0 || args[2] < SHORTEST {
        return None;
    }
    let guid = creation::read::<16>(args[1] + GUID).ok()?;
    let mode = u32::from_le_bytes(creation::read::<4>(args[1] + LOG_FILE_MODE).ok()?);
    let guid: String = guid.iter().map(|b| format!("{b:02x}")).collect();
    let logger = read_unicode_string((args[1] + LOGGER_NAME) as *const UnicodeString)?;
    Some(format!(
        "function {} of logger '{logger}', guid={guid}, mode={mode:#x}",
        args[0]
    ))
}

fn errors_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_TRACE_ERRORS").is_some())
}

/// Programs ask for the size of an answer, for the next entry of a list, and for what need not be there all the time.
fn is_expected(status: i32, name: &str) -> bool {
    matches!(
        status as u32,
        0x8000_0005 // STATUS_BUFFER_OVERFLOW
            | 0x8000_0006 // STATUS_NO_MORE_FILES
            | 0x8000_001A // STATUS_NO_MORE_ENTRIES
            | 0xC000_0004 // STATUS_INFO_LENGTH_MISMATCH
            | 0xC000_0023 // STATUS_BUFFER_TOO_SMALL
    ) || (status == STATUS_OBJECT_NAME_NOT_FOUND
        && matches!(
            name,
            "NtOpenKey"
                | "NtOpenKeyEx"
                | "NtQueryValueKey"
                | "NtQueryAttributesFile"
                | "NtQueryFullAttributesFile"
                | "NtQueryInformationByName"
                | "NtOpenFile"
                | "NtCreateFile"
        ))
}

/// The first bytes of memory of the program; text of 16-bit characters is shown as such
fn bytes_text(address: u64, length: u64) -> String {
    const SHOWN: usize = 96;
    let Ok(data) = creation::read::<SHOWN>(address).or_else(|_| {
        let mut start = [0u8; SHOWN];
        creation::read::<16>(address).map(|first| {
            start[..16].copy_from_slice(&first);
            start
        })
    }) else {
        return "-".into();
    };
    let data = &data[..SHOWN.min(length as usize)];
    let mut out = String::new();
    let mut at = 0;
    while at < data.len() {
        let units: Vec<u16> = data[at..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .take_while(|unit| (0x20..0x7f).contains(unit))
            .collect();
        if units.len() > 3 {
            out.push_str(&format!("{:?} ", String::from_utf16_lossy(&units)));
            at += units.len() * 2;
        } else {
            let word = &data[at..data.len().min(at + 4)];
            let hex: Vec<String> = word.iter().rev().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!("{} ", hex.concat()));
            at += 4;
        }
    }
    out.trim_end().to_string()
}

/// `NtDeviceIoControlFile` and `NtFsControlFile`: (.., IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, ..Length)
fn device_request(args: &Args) -> String {
    format!(
        "h={:#x} code={:#010x} in={} [{}] out={} [{}]",
        args[0],
        args[5] as u32,
        args[7] as u32,
        bytes_text(args[6], u64::from(args[7] as u32)),
        args[9] as u32,
        bytes_text(args[8], u64::from(args[9] as u32)),
    )
}

/// `NtTraceControl`: (FunctionCode, InBuffer, InBufferLen, OutBuffer, OutBufferLen, ReturnLength)
fn trace_request(args: &Args) -> String {
    format!(
        "function {} in={} [{}] out={} [{}]",
        args[0] as u32,
        args[2] as u32,
        bytes_text(args[1], u64::from(args[2] as u32)),
        args[4] as u32,
        bytes_text(args[3], u64::from(args[4] as u32)),
    )
}

/// What `NtQueryKey` and `NtEnumerateKey` tell about a key: its name, or the numbers of `KEY_FULL_INFORMATION`
fn key_text(class: u32, info: u64) -> Option<String> {
    const LONGEST: usize = 512;
    let word = |at: u64| creation::read::<4>(info + at).map(u32::from_le_bytes).ok();
    let (length, at) = match class {
        0 => (word(0x0C)?, 0x10),
        1 => (word(0x14)?, 0x18),
        2 => {
            return Some(format!(
                "{} keys, longest {}, {} values, longest {}, most data {}",
                word(0x14)?,
                word(0x18)?,
                word(0x20)?,
                word(0x24)?,
                word(0x28)?
            ));
        }
        3 => (word(0)?, 4),
        _ => return None,
    };
    let text = unsafe {
        std::slice::from_raw_parts((info + at) as *const u8, (length as usize).min(LONGEST))
    };
    let units: Vec<u16> = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .collect();
    Some(format!("'{}'", String::from_utf16_lossy(&units)))
}

/// `NtWaitForMultipleObjects`: (Count, Handles, WaitType, Alertable, Timeout). The status says which one it was.
fn waited_for(args: &Args) -> String {
    const SHOWN: u64 = 8;
    let handles: Vec<String> = (0..(args[0] as u32 as u64).min(SHOWN))
        .map_while(|i| creation::read::<8>(args[1] + i * 8).ok())
        .map(|h| format!("{:#x}", u64::from_le_bytes(h)))
        .collect();
    let kind = if args[2] as u32 == 0 {
        "all of"
    } else {
        "one of"
    };
    format!("{kind} {}", handles.join(" "))
}

pub fn answered(name: &str, args: &Args, status: i32) {
    if errors_enabled() && status < 0 && !is_expected(status, name) {
        eprintln!(
            "[gbexec-err] {name}(a0={:#x}, a1={:#x}, a2={:#x}) -> {:#010x}",
            args[0], args[1], args[2], status as u32
        );
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let what = if let Some(at) = object_attributes(name) {
        let (root, text) = read_obj_attr_path(args[at] as *const ObjectAttributes);
        format!("root={root:#x} '{text}'")
    } else if let Some(at) = plain_name(name) {
        let text = read_unicode_string(args[at] as *const UnicodeString).unwrap_or_default();
        match registry_value(name, args, status) {
            Some(value) => format!("h={:#x} '{text}' = {value}", args[0]),
            None => format!("h={:#x} '{text}'", args[0]),
        }
    } else if matches!(name, "NtDeviceIoControlFile" | "NtFsControlFile") {
        device_request(args)
    } else if name == "NtTraceControl" {
        event_logger(args).unwrap_or_else(|| trace_request(args))
    } else if name == "NtQuerySystemInformation" && status < 0 {
        let length = u64::from(args[2] as u32);
        format!(
            "class {:#x}, {length}: [{}]",
            args[0],
            bytes_text(args[1], length)
        )
    } else if name == "NtWaitForMultipleObjects" {
        waited_for(args)
    } else if name == "NtQueryKey" && status == STATUS_SUCCESS {
        let told = key_text(args[1] as u32, args[2]).unwrap_or_default();
        format!("h={:#x} class {} = {told}", args[0], args[1] as u32)
    } else if name == "NtEnumerateKey" && status == STATUS_SUCCESS {
        let told = key_text(args[2] as u32, args[3]).unwrap_or_default();
        format!("h={:#x} number {} = {told}", args[0], args[1] as u32)
    } else {
        return;
    };
    // The handle that such a call gives is always written to its first argument.
    let handle =
        if status >= 0 && args[0] > 0xFFFF && object_attributes(name).is_some_and(|at| at > 0) {
            creation::read::<8>(args[0]).map_or_else(
                |_| String::new(),
                |h| format!(" h={:#x}", u64::from_le_bytes(h)),
            )
        } else {
            String::new()
        };
    eprintln!(
        "[gbexec-nt]   {name}({what}){handle} -> {:#x}",
        status as u32
    );
}

/// Nobody answers this call yet.
pub fn unknown(name: &str, args: &Args) {
    const TOLD: u32 = 64;
    static COUNT: AtomicU32 = AtomicU32::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) < TOLD || TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-nt] UNHANDLED {name} (a0={:#x}, a1={:#x})",
            args[0], args[1]
        );
    }
}
