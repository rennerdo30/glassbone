//! Generic Windows NT 10.0 / 11 native syscall engine for real unmodified `ntdll.dll`
//! and full Windows `System32` DLL stacks.
//!
//! When `gbexec` loads real Microsoft `ntdll.dll` from `--sysroot`, every `Nt*` export
//! is scanned dynamically for its runtime SSN (`mov r10, rcx; mov eax, <ssn>`), so this
//! dispatcher works across Windows builds without hardcoded syscall numbers.

use crate::runtime::{
    _exit, GB_FD, MAIN_EXE_PATH, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE,
    TRACE_SYSCALLS, WOW64_MODE, getpid, handle_nt_alloc_vm, handle_nt_alloc_vm_ex,
    handle_nt_free_vm, handle_nt_protect_vm, invoke_kernel_nt_syscall, ioctl, is_guard_page,
    lookup_vm_reservation, mmap, munmap, syscall,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use glassbone_uapi::{
    GB_IRP_OP_CLOSE, GB_IRP_OP_CREATE, GB_IRP_OP_IOCTL, GB_IRP_OP_READ, GB_IRP_OP_WRITE,
    GB_SCMD_MAGIC, GB_SCMD_OP_DEVICE_IOCTL, GB_SCMD_OP_LOAD_DRIVER, GB_SCMD_OP_UNLOAD_DRIVER,
    GB_SCMD_VERSION, GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE,
    GLASSBONE_IOC_DEVICE_IOCTL, GLASSBONE_IOC_LIST_DRIVERS, GLASSBONE_IOC_LOAD_DRIVER,
    GLASSBONE_IOC_UNLOAD_DRIVER, GLASSBONE_MAX_IOCTL_BUF, GLASSBONE_MAX_NAME,
    GLASSBONE_SCMD_SOCK_PATH, GbDeviceIoctl, GbDriverInfo, GbListDrivers, GbLoadDriver,
    GbScmdReqHeader, GbScmdRespHeader, GbUnloadDriver, NT_SSN_DELAY_EXECUTION,
    NT_SSN_QUERY_PERFORMANCE_COUNTER, STATUS_INSUFFICIENT_RESOURCES, copy_str_to_fixed,
    fixed_bytes_to_str, gb_irp_pack_flags,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod alpc;
mod kernel_alpc;
mod kernel_file;
mod kernel_iocp;
mod kernel_ps;
mod kernel_registry;
mod kernel_section;
mod kernel_security;
mod kernel_sync;
mod kernel_wnf;
mod token;

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_WAIT_0: i32 = 0;
pub const STATUS_TIMEOUT: i32 = 0x0000_0102;
pub const STATUS_IMAGE_NOT_AT_BASE: i32 = 0x4000_0003;
pub const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
pub const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
pub const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
pub const STATUS_PIPE_BROKEN: i32 = 0xC000_014Bu32 as i32;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
pub const STATUS_HANDLE_NOT_CLOSABLE: i32 = 0xC000_0235u32 as i32;
/// OBJECT_INFORMATION_CLASS values used by NtQueryObject / NtSetInformationObject.
const OBJECT_BASIC_INFORMATION_CLASS: u32 = 0;
const OBJECT_HANDLE_FLAG_INFORMATION_CLASS: u32 = 4;
/// sizeof(OBJECT_HANDLE_FLAG_INFORMATION) = { BOOLEAN Inherit; BOOLEAN ProtectFromClose; }
const OBJECT_HANDLE_FLAG_INFO_LEN: usize = 2;
/// sizeof(OBJECT_BASIC_INFORMATION) on x64.
const OBJECT_BASIC_INFO_LEN: usize = 56;
/// Internal handle-flag bits (match kernel32 HANDLE_FLAG_INHERIT / HANDLE_FLAG_PROTECT_FROM_CLOSE).
const HANDLE_FLAG_INHERIT: u8 = 0x1;
const HANDLE_FLAG_PROTECT_FROM_CLOSE: u8 = 0x2;
/// OBJECT_BASIC_INFORMATION.Attributes bits.
const OBJ_PROTECT_CLOSE_ATTR: u32 = 0x1;
const OBJ_INHERIT_ATTR: u32 = 0x2;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
pub const STATUS_END_OF_FILE: i32 = 0xC000_0011u32 as i32;
pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
pub const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;

pub const NT_STDIN_HANDLE: u64 = 0x0001_0004;
pub const NT_STDOUT_HANDLE: u64 = 0x0001_0008;
pub const NT_STDERR_HANDLE: u64 = 0x0001_000C;

#[inline]
fn matches_std_handle(h: u64, std_h: u64) -> bool {
    h == std_h || (h as i32 as i64 as u64 == h && (h as u32) == (std_h as u32))
}

const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
const NT_HANDLE_BASE: u64 = 0x0002_0000;
const SYS_GETTID: i64 = 186;
const SYS_EXIT: i64 = 60;
const SYS_DUP: i64 = 32;
const SYS_FTRUNCATE: i64 = 77;
const SYS_CLOSE: i64 = 3;
const MAP_SHARED: i32 = 0x01;

static WINDOWS_ROOT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static NEXT_NT_HANDLE: AtomicU64 = AtomicU64::new(NT_HANDLE_BASE);
static NEXT_LUID: AtomicU64 = AtomicU64::new(0x1000);
static PEB_ADDRESS: AtomicU64 = AtomicU64::new(0);
static PEB32_ADDRESS: AtomicU64 = AtomicU64::new(0);

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn decode_base64_pem_body(body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in body.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn load_linux_root_certs_into_registry(st: &mut NtState) -> usize {
    let mut pem = String::new();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(s) = std::fs::read_to_string(path)
            && !s.is_empty()
        {
            pem = s;
            break;
        }
    }
    if pem.is_empty() {
        return 0;
    }
    let base_key =
        "\\registry\\machine\\software\\microsoft\\systemcertificates\\root\\certificates";
    let mut count = 0usize;
    let mut rest = pem.as_str();
    while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after_begin = &rest[begin + 27..];
        let Some(end) = after_begin.find("-----END CERTIFICATE-----") else {
            break;
        };
        let der = decode_base64_pem_body(&after_begin[..end]);
        rest = &after_begin[end + 25..];
        if der.len() < 32 {
            continue;
        }
        let digest = sha1_digest(&der);
        let mut thumb = String::with_capacity(40);
        for b in digest {
            let _ = core::fmt::Write::write_fmt(&mut thumb, format_args!("{b:02X}"));
        }
        // Windows CERT_SYSTEM_STORE serialized Blob:
        // [prop_id=3 (SHA1), reserved=1, len=20, sha1[20]]
        // [prop_id=32 (CERT_CERT_PROP_ID), reserved=1, len=der.len(), der[..]]
        let mut blob = Vec::with_capacity(12 + 20 + 12 + der.len());
        blob.extend_from_slice(&3u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&20u32.to_le_bytes());
        blob.extend_from_slice(&digest);
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&(der.len() as u32).to_le_bytes());
        blob.extend_from_slice(&der);

        let sub_lower = format!("{base_key}\\{}", thumb.to_ascii_lowercase());
        st.reg_values
            .insert((sub_lower, "blob".to_string()), (3, blob)); // REG_BINARY
        let subs = st.reg_subkeys.entry(base_key.to_string()).or_default();
        if !subs.iter().any(|s| s.eq_ignore_ascii_case(&thumb)) {
            subs.push(thumb);
            count += 1;
        }
    }
    count
}

/// `\Registry\Machine` (HKLM) in handle-name form.
const MACHINE_KEY: &str = "\\registry\\machine";

pub fn set_windows_root(root: PathBuf) {
    let cfg = root.join("System32").join("config");
    let sw = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SOFTWARE"));
    let sys = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SYSTEM"));
    let def = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "DEFAULT"));
    // The kernel's configuration manager also mounts the SAM and SECURITY hives under
    // \Registry\Machine at boot (LSA's policy database and the account database).
    let sam = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SAM"));
    let security = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SECURITY"));
    let loaded_cnt = [
        sw.is_some(),
        sys.is_some(),
        def.is_some(),
        sam.is_some(),
        security.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    let ca_cnt = with_nt(|st| {
        let machine = st.reg_subkeys.entry(MACHINE_KEY.to_string()).or_default();
        for (name, present) in [
            ("SAM", sam.is_some()),
            ("SECURITY", security.is_some()),
            ("SOFTWARE", sw.is_some()),
            ("SYSTEM", sys.is_some()),
        ] {
            if present && !machine.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                machine.push(name.to_string());
            }
        }
        st.hive_software = sw;
        st.hive_system = sys;
        st.hive_default = def;
        st.hive_sam = sam;
        st.hive_security = security;
        load_linux_root_certs_into_registry(st)
    });
    if loaded_cnt > 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-reg] mounted {loaded_cnt} real Windows 11 registry hives (SOFTWARE/SYSTEM/DEFAULT/SAM/SECURITY) + {ca_cnt} Linux Root CAs"
        );
    }
    // The kernel serves the machine keys when it booted on this installation (K5)
    kernel_registry::init(&root);
    // Establish the process's kernel primary token when glassbone.ko provides K4
    kernel_security::init();
    if let Ok(mut g) = WINDOWS_ROOT_DIR.lock() {
        *g = Some(root);
    }
}

pub fn set_peb_address(peb: u64) {
    PEB_ADDRESS.store(peb, Ordering::Release);
}

pub fn get_peb_address() -> u64 {
    PEB_ADDRESS.load(Ordering::Acquire)
}

pub fn set_peb32_address(peb32: u64) {
    PEB32_ADDRESS.store(peb32, Ordering::Release);
}

pub fn get_peb32_address() -> u64 {
    PEB32_ADDRESS.load(Ordering::Acquire)
}

pub fn register_image_range(base: u64, size: u64, win_path: String) {
    with_nt(|st| {
        st.image_ranges.push((base, size, win_path));
    });
}

pub fn register_thread_teb(tid: u32, teb: u64) {
    with_nt(|st| {
        if !st.thread_tebs.iter().any(|(t, _)| *t == tid) {
            st.thread_tebs.push((tid, teb));
        }
    });
}

pub fn unregister_thread_teb(tid: u32) {
    with_nt(|st| {
        st.thread_tebs.retain(|(t, _)| *t != tid);
        st.thread_sync.remove(&tid);
        st.thread_dr.remove(&tid);
        st.thread_ctx64.remove(&tid);
        st.thread_wow64_ctx.remove(&tid);
    });
}

/// Resolve a thread handle (`-2` / `NtCurrentThread`, or `NtObject::Thread`) into
/// `(tid, is_current_thread)`.
pub fn resolve_thread_handle_tid(h: u64) -> Option<(u32, bool)> {
    let cur_tid = crate::runtime::current_win_tid();
    if h == u64::MAX - 1 || h == 0xFFFF_FFFE {
        return Some((cur_tid, true));
    }
    let tid = if let Some(tid) = kernel_ps::kernel_thread_tid(h) {
        tid
    } else {
        with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::Thread { tid, .. }) => Some(*tid),
            _ => None,
        })?
    };
    Some((tid, tid == cur_tid))
}

pub fn get_thread_dr(tid: u32) -> [u64; 6] {
    with_nt(|st| st.thread_dr.get(&tid).copied().unwrap_or([0u64; 6]))
}

pub fn save_thread_ctx64(tid: u32, ctx_bytes: &[u8]) {
    if ctx_bytes.len() < 0x4D0 {
        return;
    }
    with_nt(|st| {
        st.thread_ctx64.insert(tid, ctx_bytes[..0x4D0].to_vec());
    });
}

pub fn take_pending_thread_ctx64(tid: u32) -> Option<Vec<u8>> {
    with_nt(|st| st.thread_ctx64.get(&tid).cloned())
}

/// Populate a 64-bit `CONTEXT` (0x4D0 bytes) for another thread from saved `thread_ctx64`,
/// `thread_wow64_ctx`, `thread_tebs`, and `thread_dr`.
pub fn get_remote_thread_ctx64(tid: u32, dst: *mut u8, req_flags: u32) -> i32 {
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (saved64, saved32, teb_opt, drs) = with_nt(|st| {
        let s64 = st.thread_ctx64.get(&tid).cloned();
        let s32 = st.thread_wow64_ctx.get(&tid).cloned();
        let teb = st
            .thread_tebs
            .iter()
            .find(|(t, _)| *t == tid)
            .map(|(_, addr)| *addr);
        let dr = st.thread_dr.get(&tid).copied().unwrap_or([0u64; 6]);
        (s64, s32, teb, dr)
    });
    let mut buf = if let Some(s) = saved64
        && s.len() >= 0x4D0
    {
        s[..0x4D0].to_vec()
    } else {
        let mut b = vec![0u8; 0x4D0];
        // Safe defaults: segments, EFlags=0x202, MXCSR=0x1F80, stack from TEB64 if known
        b[0x34..0x38].copy_from_slice(&0x1F80u32.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&0x0033u16.to_le_bytes()); // SegCs
        b[0x3A..0x3C].copy_from_slice(&0x002Bu16.to_le_bytes()); // SegDs
        b[0x3C..0x3E].copy_from_slice(&0x002Bu16.to_le_bytes()); // SegEs
        b[0x3E..0x40].copy_from_slice(&0x0053u16.to_le_bytes()); // SegFs
        b[0x40..0x42].copy_from_slice(&0x002Bu16.to_le_bytes()); // SegGs
        b[0x42..0x44].copy_from_slice(&0x002Bu16.to_le_bytes()); // SegSs
        b[0x44..0x48].copy_from_slice(&0x0000_0202u32.to_le_bytes()); // EFlags
        b[0x100..0x102].copy_from_slice(&0x027Fu16.to_le_bytes()); // FltSave.ControlWord
        b[0x118..0x11C].copy_from_slice(&0x1F80u32.to_le_bytes()); // FltSave.MxCsr
        if let Some(teb64) = teb_opt
            && teb64 > 0x10000
        {
            let stk_base = unsafe { *((teb64 as usize + 0x08) as *const u64) };
            if stk_base > 0x10000 {
                b[0x98..0xA0].copy_from_slice(&stk_base.saturating_sub(0x80).to_le_bytes());
            }
        }
        // If WoW64 context exists, project 32-bit GPRs/EIP/ESP into 64-bit slots as well
        if let Some(c32) = saved32
            && c32.len() >= 0xCC
        {
            let r32 = |off: usize| {
                u32::from_le_bytes([c32[off], c32[off + 1], c32[off + 2], c32[off + 3]]) as u64
            };
            b[0xB0..0xB8].copy_from_slice(&r32(0x9C).to_le_bytes()); // Rdi
            b[0xA8..0xB0].copy_from_slice(&r32(0xA0).to_le_bytes()); // Rsi
            b[0x90..0x98].copy_from_slice(&r32(0xA4).to_le_bytes()); // Rbx
            b[0x88..0x90].copy_from_slice(&r32(0xA8).to_le_bytes()); // Rdx
            b[0x80..0x88].copy_from_slice(&r32(0xAC).to_le_bytes()); // Rcx
            b[0x78..0x80].copy_from_slice(&r32(0xB0).to_le_bytes()); // Rax
            b[0xA0..0xA8].copy_from_slice(&r32(0xB4).to_le_bytes()); // Rbp
            b[0xF8..0x100].copy_from_slice(&r32(0xB8).to_le_bytes()); // Rip
            b[0x44..0x48].copy_from_slice(&(r32(0xC0) as u32).to_le_bytes()); // EFlags
            b[0x98..0xA0].copy_from_slice(&r32(0xC4).to_le_bytes()); // Rsp
        }
        b
    };

    // Always write requested ContextFlags back
    buf[0x30..0x34].copy_from_slice(&(req_flags | 0x0010_0000).to_le_bytes());
    if (req_flags & 0x10) != 0 {
        // CONTEXT_DEBUG_REGISTERS
        buf[0x48..0x50].copy_from_slice(&drs[0].to_le_bytes());
        buf[0x50..0x58].copy_from_slice(&drs[1].to_le_bytes());
        buf[0x58..0x60].copy_from_slice(&drs[2].to_le_bytes());
        buf[0x60..0x68].copy_from_slice(&drs[3].to_le_bytes());
        buf[0x68..0x70].copy_from_slice(&drs[4].to_le_bytes());
        buf[0x70..0x78].copy_from_slice(&drs[5].to_le_bytes());
    }
    unsafe {
        ptr::copy_nonoverlapping(buf.as_ptr(), dst, 0x4D0);
    }
    STATUS_SUCCESS
}

/// Merge a 64-bit `CONTEXT` (0x4D0 bytes) into a remote thread's saved context & DR0-DR7.
pub fn set_remote_thread_ctx64(tid: u32, src: *const u8, req_flags: u32) -> i32 {
    if src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let src_slice = unsafe { core::slice::from_raw_parts(src, 0x4D0) };
    with_nt(|st| {
        if (req_flags & 0x10) != 0 {
            let r64 = |off: usize| -> u64 {
                u64::from_le_bytes([
                    src_slice[off],
                    src_slice[off + 1],
                    src_slice[off + 2],
                    src_slice[off + 3],
                    src_slice[off + 4],
                    src_slice[off + 5],
                    src_slice[off + 6],
                    src_slice[off + 7],
                ])
            };
            st.thread_dr.insert(
                tid,
                [
                    r64(0x48),
                    r64(0x50),
                    r64(0x58),
                    r64(0x60),
                    r64(0x68),
                    r64(0x70),
                ],
            );
        }
        let entry = st
            .thread_ctx64
            .entry(tid)
            .or_insert_with(|| vec![0u8; 0x4D0]);
        if entry.len() < 0x4D0 {
            entry.resize(0x4D0, 0);
        }
        entry[0x30..0x34].copy_from_slice(&src_slice[0x30..0x34]);
        if (req_flags & 0x01) != 0 {
            // CONTEXT_CONTROL: SegCs, SegSs, EFlags, Rsp, Rip
            entry[0x38..0x3A].copy_from_slice(&src_slice[0x38..0x3A]);
            entry[0x42..0x44].copy_from_slice(&src_slice[0x42..0x44]);
            entry[0x44..0x48].copy_from_slice(&src_slice[0x44..0x48]);
            entry[0x98..0xA0].copy_from_slice(&src_slice[0x98..0xA0]);
            entry[0xF8..0x100].copy_from_slice(&src_slice[0xF8..0x100]);
        }
        if (req_flags & 0x02) != 0 {
            // CONTEXT_INTEGER: Rax..R15 (0x78..0xF8, preserving Rsp if control not set)
            entry[0x78..0x98].copy_from_slice(&src_slice[0x78..0x98]);
            entry[0xA0..0xF8].copy_from_slice(&src_slice[0xA0..0xF8]);
        }
        if (req_flags & 0x04) != 0 {
            // CONTEXT_SEGMENTS
            entry[0x3A..0x42].copy_from_slice(&src_slice[0x3A..0x42]);
        }
        if (req_flags & 0x08) != 0 {
            // CONTEXT_FLOATING_POINT: MxCsr + FXSAVE (512 bytes including XMM0-XMM15)
            entry[0x34..0x38].copy_from_slice(&src_slice[0x34..0x38]);
            entry[0x100..0x300].copy_from_slice(&src_slice[0x100..0x300]);
        }
        if (req_flags & 0x10) != 0 {
            entry[0x48..0x78].copy_from_slice(&src_slice[0x48..0x78]);
        }
    });
    STATUS_SUCCESS
}

pub fn register_thread_done(
    tid: u32,
    done: Arc<(Mutex<Option<u32>>, Condvar)>,
    gate: Arc<(Mutex<bool>, Condvar)>,
) {
    with_nt(|st| {
        st.thread_sync.insert(tid, (done, gate));
    });
}

pub fn find_image_for_addr(addr: u64) -> Option<(String, u64, u64)> {
    let g = NT_STATE.try_lock().ok()?;
    let st = g.as_ref()?;
    for (start, sz, path) in &st.image_ranges {
        if addr >= *start && addr < *start + *sz {
            let short = path.rsplit('\\').next().unwrap_or(path).to_string();
            return Some((short, *start, *sz));
        }
    }
    None
}

/// Look up an exported function address from an already-mapped Windows PE image
/// (e.g. `crypt32.dll` -> `CertCreateCertificateContext`), matching the requested bitness.
pub fn find_loaded_image_export(
    dll_basename_lower: &str,
    sym: &str,
    want_pe32: bool,
) -> Option<usize> {
    let candidates: Vec<(u64, u64)> = {
        let g = NT_STATE.lock().ok()?;
        let st = g.as_ref()?;
        st.image_ranges
            .iter()
            .filter(|(_, _, path)| {
                path.rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|b| b.eq_ignore_ascii_case(dll_basename_lower))
            })
            .map(|(start, sz, _)| (*start, *sz))
            .collect()
    };
    let expected_magic: u16 = if want_pe32 { 0x010B } else { 0x020B };
    for (base_u64, size_u64) in candidates {
        let base = base_u64 as usize;
        let size = size_u64 as usize;
        if base == 0 || size < 0x100 {
            continue;
        }
        let img = unsafe { core::slice::from_raw_parts(base as *const u8, size) };
        if img.get(0..2) != Some(b"MZ") {
            continue;
        }
        let e_lfanew = u32::from_le_bytes(img.get(0x3C..0x40)?.try_into().ok()?) as usize;
        if img.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
            continue;
        }
        let opt_off = e_lfanew + 24;
        let magic = u16::from_le_bytes(img.get(opt_off..opt_off + 2)?.try_into().ok()?);
        if magic != expected_magic {
            continue;
        }
        let dd_off = if want_pe32 {
            opt_off + 96
        } else {
            opt_off + 112
        };
        let exp_rva = u32::from_le_bytes(img.get(dd_off..dd_off + 4)?.try_into().ok()?) as usize;
        let exp_sz = u32::from_le_bytes(img.get(dd_off + 4..dd_off + 8)?.try_into().ok()?) as usize;
        if exp_rva == 0 || exp_rva + 40 > size {
            continue;
        }
        let num_names =
            u32::from_le_bytes(img.get(exp_rva + 24..exp_rva + 28)?.try_into().ok()?) as usize;
        let funcs_rva =
            u32::from_le_bytes(img.get(exp_rva + 28..exp_rva + 32)?.try_into().ok()?) as usize;
        let names_rva =
            u32::from_le_bytes(img.get(exp_rva + 32..exp_rva + 36)?.try_into().ok()?) as usize;
        let ords_rva =
            u32::from_le_bytes(img.get(exp_rva + 36..exp_rva + 40)?.try_into().ok()?) as usize;
        let sym_bytes = sym.as_bytes();
        for i in 0..num_names {
            let nrva_off = names_rva.checked_add(i * 4)?;
            let nrva =
                u32::from_le_bytes(img.get(nrva_off..nrva_off + 4)?.try_into().ok()?) as usize;
            let tail = img.get(nrva..)?;
            let max = tail.len().min(256);
            let nul = tail[..max].iter().position(|&c| c == 0)?;
            if &tail[..nul] == sym_bytes {
                let ord_off = ords_rva.checked_add(i * 2)?;
                let ord_idx =
                    u16::from_le_bytes(img.get(ord_off..ord_off + 2)?.try_into().ok()?) as usize;
                let fn_off = funcs_rva.checked_add(ord_idx * 4)?;
                let fn_rva =
                    u32::from_le_bytes(img.get(fn_off..fn_off + 4)?.try_into().ok()?) as usize;
                if fn_rva == 0 || (fn_rva >= exp_rva && fn_rva < exp_rva + exp_sz) {
                    return None;
                }
                return Some(base + fn_rva);
            }
        }
    }
    None
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _pad0: u32,
    root_directory: u64,
    object_name: *const UnicodeString,
    attributes: u32,
    _pad1: u32,
    security_descriptor: *const c_void,
    security_qos: *const c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

type LocalIocpQueue = Arc<(Mutex<VecDeque<(u64, u64, i32, usize)>>, Condvar)>;

#[derive(Clone)]
pub(crate) enum IocpQueue {
    Kernel(u64),
    Local(LocalIocpQueue),
}

struct WorkerFactoryState {
    iocp: LocalIocpQueue,
    start_routine: u64,
    start_param: u64,
    max_threads: u32,
    spawned_threads: AtomicU32,
    pending_releases: AtomicU32,
    shutdown: AtomicBool,
}

#[derive(Clone)]
struct WaitAssoc {
    pkt_h: u64,
    iocp: IocpQueue,
    key_ctx: u64,
    apc_ctx: u64,
    status: i32,
    info: usize,
}

struct TimerState {
    signaled: bool,
    due: Option<Instant>,
    period: Option<Duration>,
}

impl TimerState {
    fn new() -> Self {
        Self {
            signaled: false,
            due: None,
            period: None,
        }
    }

    fn is_ready_now(&mut self, now: Instant) -> bool {
        if self.signaled {
            return true;
        }
        if let Some(due) = self.due
            && now >= due
        {
            self.signaled = true;
            if let Some(p) = self.period {
                let mut next = due + p;
                if next <= now {
                    next = now + p;
                }
                self.due = Some(next);
            } else {
                self.due = None;
            }
            return true;
        }
        false
    }

    fn try_consume(&mut self, manual_reset: bool, now: Instant) -> bool {
        if self.is_ready_now(now) {
            if !manual_reset {
                self.signaled = false;
            }
            true
        } else {
            false
        }
    }
}

fn nt_due_time_to_instant(val: i64) -> Instant {
    let now = Instant::now();
    if val == 0 {
        now
    } else if val < 0 {
        let ticks = (-val) as u64;
        now + Duration::from_nanos(ticks.saturating_mul(100))
    } else {
        let ft_now = current_filetime();
        let diff = (val as u64).saturating_sub(ft_now);
        now + Duration::from_nanos(diff.saturating_mul(100))
    }
}

#[repr(C)]
struct PipePollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    #[link_name = "poll"]
    fn posix_pipe_poll(fds: *mut PipePollFd, nfds: u64, timeout: i32) -> i32;
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Native AF_UNIX listener supporting both `SOCK_STREAM` (`FILE_PIPE_BYTE_STREAM_TYPE`)
/// and `SOCK_SEQPACKET` (`FILE_PIPE_MESSAGE_TYPE`) without mutating `O_NONBLOCK` on shared fds.
struct UnixPipeListener {
    file: File,
    message_type: bool,
    accept_mu: Mutex<()>,
}

impl UnixPipeListener {
    fn bind(path: &Path, message_type: bool) -> Result<Self, i32> {
        const SYS_SOCKET: i64 = 41;
        const SYS_BIND: i64 = 49;
        const SYS_LISTEN: i64 = 50;
        const AF_UNIX: i64 = 1;
        const SOCK_STREAM: i64 = 1;
        const SOCK_SEQPACKET: i64 = 5;
        const SOCK_CLOEXEC: i64 = 0x80000;

        let path_bytes = path.as_os_str().as_encoded_bytes();
        if path_bytes.is_empty() || path_bytes.len() >= 108 {
            return Err(36); // ENAMETOOLONG
        }
        let sock_ty = if message_type {
            SOCK_SEQPACKET
        } else {
            SOCK_STREAM
        };
        let fd = unsafe { syscall(SYS_SOCKET, AF_UNIX, sock_ty | SOCK_CLOEXEC, 0i64) };
        if fd < 0 {
            return Err(last_errno());
        }
        let file = unsafe { File::from_raw_fd(fd as i32) };
        let mut addr = [0u8; 110];
        addr[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        addr[2..2 + path_bytes.len()].copy_from_slice(path_bytes);
        let addr_len = (2 + path_bytes.len() + 1) as i64;
        let rc = unsafe {
            syscall(
                SYS_BIND,
                file.as_raw_fd() as i64,
                addr.as_ptr() as i64,
                addr_len,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        let rc = unsafe { syscall(SYS_LISTEN, file.as_raw_fd() as i64, 64i64) };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok(Self {
            file,
            message_type,
            accept_mu: Mutex::new(()),
        })
    }

    fn as_raw_fd(&self) -> i32 {
        self.file.as_raw_fd()
    }

    fn is_message_type(&self) -> bool {
        self.message_type
    }

    fn has_pending_client(&self) -> bool {
        let mut pfd = PipePollFd {
            fd: self.file.as_raw_fd(),
            events: 1, // POLLIN
            revents: 0,
        };
        unsafe { posix_pipe_poll(&mut pfd, 1, 0) > 0 && (pfd.revents & 1) != 0 }
    }

    fn accept_blocking(&self) -> Result<File, i32> {
        const SYS_ACCEPT4: i64 = 288;
        const SOCK_CLOEXEC: i64 = 0x80000;
        loop {
            let rc = unsafe {
                syscall(
                    SYS_ACCEPT4,
                    self.file.as_raw_fd() as i64,
                    0i64,
                    0i64,
                    SOCK_CLOEXEC,
                )
            };
            if rc < 0 {
                let err = last_errno();
                if err == 4 {
                    continue;
                }
                return Err(err);
            }
            return Ok(unsafe { File::from_raw_fd(rc as i32) });
        }
    }

    fn accept_nonblocking(&self) -> Result<File, i32> {
        const SYS_ACCEPT4: i64 = 288;
        const SOCK_NONBLOCK: i64 = 0x800;
        const SOCK_CLOEXEC: i64 = 0x80000;
        const SYS_FCNTL: i64 = 72;
        const F_GETFL: i64 = 3;
        const F_SETFL: i64 = 4;
        let _guard = self.accept_mu.lock().unwrap_or_else(|e| e.into_inner());
        if !self.has_pending_client() {
            return Err(11); // EAGAIN
        }
        let rc = unsafe {
            syscall(
                SYS_ACCEPT4,
                self.file.as_raw_fd() as i64,
                0i64,
                0i64,
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        let fd = rc as i32;
        // Clear O_NONBLOCK on the accepted client fd so synchronous reads block normally.
        let fl = unsafe { syscall(SYS_FCNTL, fd as i64, F_GETFL, 0i64) };
        if fl >= 0 {
            unsafe { syscall(SYS_FCNTL, fd as i64, F_SETFL, fl & !SOCK_NONBLOCK) };
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Connects to an AF_UNIX named pipe socket, automatically negotiating `SOCK_STREAM`
/// or `SOCK_SEQPACKET` (retrying on `EPROTOTYPE`). Returns `(file, is_message_type)`.
fn connect_unix_pipe(path: &Path) -> Result<(File, bool), i32> {
    const SYS_SOCKET: i64 = 41;
    const SYS_CONNECT: i64 = 42;
    const AF_UNIX: i64 = 1;
    const SOCK_STREAM: i64 = 1;
    const SOCK_SEQPACKET: i64 = 5;
    const SOCK_CLOEXEC: i64 = 0x80000;
    const EPROTOTYPE: i32 = 91;

    let path_bytes = path.as_os_str().as_encoded_bytes();
    if path_bytes.is_empty() || path_bytes.len() >= 108 {
        return Err(36);
    }
    let mut addr = [0u8; 110];
    addr[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    addr[2..2 + path_bytes.len()].copy_from_slice(path_bytes);
    let addr_len = (2 + path_bytes.len() + 1) as i64;

    for (sock_ty, is_msg) in [(SOCK_STREAM, false), (SOCK_SEQPACKET, true)] {
        let fd = unsafe { syscall(SYS_SOCKET, AF_UNIX, sock_ty | SOCK_CLOEXEC, 0i64) };
        if fd < 0 {
            return Err(last_errno());
        }
        let file = unsafe { File::from_raw_fd(fd as i32) };
        let rc = unsafe {
            syscall(
                SYS_CONNECT,
                file.as_raw_fd() as i64,
                addr.as_ptr() as i64,
                addr_len,
            )
        };
        if rc == 0 {
            return Ok((file, is_msg));
        }
        let err = last_errno();
        if err == EPROTOTYPE && !is_msg {
            continue;
        }
        return Err(err);
    }
    Err(EPROTOTYPE)
}

fn is_seqpacket_socket(fd: i32) -> bool {
    const SYS_GETSOCKOPT: i64 = 55;
    const SOL_SOCKET: i64 = 1;
    const SO_TYPE: i64 = 3;
    const SOCK_SEQPACKET: i32 = 5;
    let mut ty: i32 = 0;
    let mut optlen: u32 = 4;
    let rc = unsafe {
        syscall(
            SYS_GETSOCKOPT,
            fd as i64,
            SOL_SOCKET,
            SO_TYPE,
            &mut ty as *mut i32 as i64,
            &mut optlen as *mut u32 as i64,
        )
    };
    rc == 0 && ty == SOCK_SEQPACKET
}

/// Reads from a `SOCK_SEQPACKET` named pipe while preserving exact Windows NT message
/// boundaries and `STATUS_BUFFER_OVERFLOW` (`ERROR_MORE_DATA`) remainder semantics.
fn read_seqpacket_pipe(
    fd: i32,
    rem_slot: &Arc<Mutex<Vec<u8>>>,
    read_mode: u32,
    nonblocking: bool,
    dst: *mut u8,
    len: usize,
    eof_status: i32,
) -> Result<(i32, usize), i32> {
    const SYS_RECVFROM: i64 = 45;
    const MSG_PEEK: i64 = 0x2;
    const MSG_TRUNC: i64 = 0x20;
    const MSG_DONTWAIT: i64 = 0x40;

    if let Ok(mut rem) = rem_slot.lock()
        && !rem.is_empty()
    {
        let take = len.min(rem.len());
        if take > 0 {
            unsafe { ptr::copy_nonoverlapping(rem.as_ptr(), dst, take) };
            rem.drain(..take);
        }
        let st = if !rem.is_empty() && read_mode == 1 {
            STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        return Ok((st, take));
    }

    let nb_flag = if nonblocking { MSG_DONTWAIT } else { 0 };
    let mut dummy = [0u8; 1];
    let peek_len = loop {
        let rc = unsafe {
            syscall(
                SYS_RECVFROM,
                fd as i64,
                dummy.as_mut_ptr() as i64,
                1i64,
                MSG_PEEK | MSG_TRUNC | nb_flag,
                0i64,
                0i64,
            )
        };
        if rc < 0 && last_errno() == 4 && !nonblocking {
            continue;
        }
        break rc;
    };
    if peek_len < 0 {
        let err = last_errno();
        if nonblocking && (err == 11 || err == 4) {
            return Err(err);
        }
        return Ok((eof_status, 0));
    }
    if peek_len == 0 {
        let mut pfd = PipePollFd {
            fd,
            events: 1, // POLLIN
            revents: 0,
        };
        let pr = unsafe { posix_pipe_poll(&mut pfd, 1, 0) };
        if pr > 0 && (pfd.revents & 0x10) != 0 && (pfd.revents & 1) == 0 {
            return Ok((eof_status, 0));
        }
        let got = unsafe {
            syscall(
                SYS_RECVFROM,
                fd as i64,
                dummy.as_mut_ptr() as i64,
                0i64,
                MSG_DONTWAIT,
                0i64,
                0i64,
            )
        };
        if got == 0 && (pfd.revents & 0x10) != 0 {
            return Ok((eof_status, 0));
        }
        return Ok((STATUS_SUCCESS, 0));
    }

    let msg_len = peek_len as usize;
    if msg_len <= len {
        let got = loop {
            let rc = unsafe {
                syscall(
                    SYS_RECVFROM,
                    fd as i64,
                    dst as i64,
                    len as i64,
                    nb_flag,
                    0i64,
                    0i64,
                )
            };
            if rc < 0 && last_errno() == 4 && !nonblocking {
                continue;
            }
            break rc;
        };
        if got < 0 {
            let err = last_errno();
            if nonblocking && (err == 11 || err == 4) {
                return Err(err);
            }
            return Ok((eof_status, 0));
        }
        if got == 0 && len > 0 {
            return Ok((eof_status, 0));
        }
        return Ok((STATUS_SUCCESS, got as usize));
    }

    let mut full = vec![0u8; msg_len];
    let got = loop {
        let rc = unsafe {
            syscall(
                SYS_RECVFROM,
                fd as i64,
                full.as_mut_ptr() as i64,
                full.len() as i64,
                nb_flag,
                0i64,
                0i64,
            )
        };
        if rc < 0 && last_errno() == 4 && !nonblocking {
            continue;
        }
        break rc;
    };
    if got < 0 {
        let err = last_errno();
        if nonblocking && (err == 11 || err == 4) {
            return Err(err);
        }
        return Ok((eof_status, 0));
    }
    let got = got as usize;
    if got == 0 && len > 0 {
        return Ok((eof_status, 0));
    }
    let take = len.min(got);
    if take > 0 {
        unsafe { ptr::copy_nonoverlapping(full.as_ptr(), dst, take) };
    }
    if got > take {
        if let Ok(mut rem) = rem_slot.lock() {
            rem.extend_from_slice(&full[take..got]);
        }
        let st = if read_mode == 1 {
            STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        return Ok((st, take));
    }
    Ok((STATUS_SUCCESS, take))
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

enum PendingAsyncKind {
    Read {
        dup_fd: i32,
        eof_status: i32,
        pipe_rem: Option<Arc<Mutex<Vec<u8>>>>,
        pipe_read_mode: u32,
    },
    AcceptOnly {
        listener: Arc<UnixPipeListener>,
        stream_slot: Arc<Mutex<Option<File>>>,
        listener_fd: i32,
    },
    AcceptAndRead {
        listener: Arc<UnixPipeListener>,
        stream_slot: Arc<Mutex<Option<File>>>,
        listener_fd: i32,
        eof_status: i32,
        pipe_rem: Option<Arc<Mutex<Vec<u8>>>>,
        pipe_read_mode: u32,
    },
}

impl PendingAsyncKind {
    fn watched_fd(&self) -> i32 {
        match self {
            Self::Read { dup_fd, .. } => *dup_fd,
            Self::AcceptOnly { listener_fd, .. } => *listener_fd,
            Self::AcceptAndRead { listener_fd, .. } => *listener_fd,
        }
    }
}

struct PendingAsyncOp {
    token: u64,
    handle: u64,
    iocp: Option<IocpQueue>,
    key: u64,
    apc_ctx: u64,
    apc_routine: u64,
    caller_tid: u32,
    ev_h: u64,
    iosb_addr: usize,
    buf_addr: usize,
    len: usize,
    kind: PendingAsyncKind,
}

#[allow(clippy::too_many_arguments)]
fn complete_pending_fields(
    handle: u64,
    iocp: Option<&IocpQueue>,
    key: u64,
    apc_ctx: u64,
    apc_routine: u64,
    caller_tid: u32,
    ev_h: u64,
    iosb_addr: usize,
    st_v: i32,
    n: usize,
) {
    write_iosb(iosb_addr as *mut IoStatusBlock, st_v, n);
    signal_nt_event_handle(ev_h);
    signal_file_object_event(handle);
    if let Some(iocp) = iocp
        && apc_ctx != 0
    {
        post_iocp_and_wake(iocp, (key, apc_ctx, st_v, n));
    } else if apc_routine != 0 && caller_tid != 0 {
        queue_user_apc(
            caller_tid,
            UserApc {
                routine: apc_routine,
                arg1: apc_ctx,
                arg2: iosb_addr as u64,
                arg3: 0,
            },
        );
    }
}

fn complete_pending_op(op: &PendingAsyncOp, st_v: i32, n: usize) {
    complete_pending_fields(
        op.handle,
        op.iocp.as_ref(),
        op.key,
        op.apc_ctx,
        op.apc_routine,
        op.caller_tid,
        op.ev_h,
        op.iosb_addr,
        st_v,
        n,
    );
}

fn reset_file_object_event(h: u64) {
    let ev = with_nt(|st| {
        Arc::clone(
            st.file_events
                .entry(h)
                .or_insert_with(|| Arc::new((Mutex::new(true), Condvar::new()))),
        )
    });
    if let Ok(mut g) = ev.0.lock() {
        *g = false;
    }
}

fn signal_file_object_event(h: u64) {
    let ev_opt = with_nt(|st| st.file_events.get(&h).cloned());
    if let Some(ev) = ev_opt
        && let Ok(mut g) = ev.0.lock()
    {
        *g = true;
        ev.1.notify_all();
    }
}

struct IocpReactorState {
    ops: HashMap<u64, PendingAsyncOp>,
    by_handle: HashMap<u64, Vec<u64>>,
}

struct IocpAsyncReactor {
    epfd: i32,
    next_token: AtomicU64,
    state: Mutex<IocpReactorState>,
}

static IOCP_REACTOR: OnceLock<Arc<IocpAsyncReactor>> = OnceLock::new();

impl IocpAsyncReactor {
    const SYS_READ: i64 = 0;
    const SYS_RECVFROM: i64 = 45;
    const SYS_EPOLL_WAIT: i64 = 232;
    const SYS_EPOLL_CTL: i64 = 233;
    const SYS_EPOLL_CREATE1: i64 = 291;
    const EPOLL_CLOEXEC: i64 = 0x8_0000;
    const EPOLL_CTL_ADD: i64 = 1;
    const EPOLL_CTL_DEL: i64 = 2;
    const EPOLL_CTL_MOD: i64 = 3;
    const EPOLLIN: u32 = 0x001;
    const EPOLLERR: u32 = 0x008;
    const EPOLLHUP: u32 = 0x010;
    const EPOLLRDHUP: u32 = 0x2000;
    const EPOLLONESHOT: u32 = 0x4000_0000;
    const MSG_DONTWAIT: i64 = 0x40;
    const STATUS_CANCELLED: i32 = 0xC000_0120u32 as i32;

    fn global() -> &'static Arc<Self> {
        IOCP_REACTOR.get_or_init(|| {
            let epfd = unsafe { syscall(Self::SYS_EPOLL_CREATE1, Self::EPOLL_CLOEXEC) as i32 };
            let reactor = Arc::new(Self {
                epfd,
                next_token: AtomicU64::new(1),
                state: Mutex::new(IocpReactorState {
                    ops: HashMap::new(),
                    by_handle: HashMap::new(),
                }),
            });
            let bg = Arc::clone(&reactor);
            let _ = std::thread::Builder::new()
                .name("gb-iocp-epoll".into())
                .spawn(move || bg.worker_loop());
            reactor
        })
    }

    fn epoll_add(&self, fd: i32, token: u64) -> i64 {
        let mut ev = EpollEvent {
            events: Self::EPOLLIN | Self::EPOLLRDHUP | Self::EPOLLONESHOT,
            data: token,
        };
        unsafe {
            syscall(
                Self::SYS_EPOLL_CTL,
                self.epfd as i64,
                Self::EPOLL_CTL_ADD,
                fd as i64,
                &mut ev as *mut EpollEvent as i64,
            )
        }
    }

    fn epoll_rearm(&self, fd: i32, token: u64) -> i64 {
        let mut ev = EpollEvent {
            events: Self::EPOLLIN | Self::EPOLLRDHUP | Self::EPOLLONESHOT,
            data: token,
        };
        unsafe {
            syscall(
                Self::SYS_EPOLL_CTL,
                self.epfd as i64,
                Self::EPOLL_CTL_MOD,
                fd as i64,
                &mut ev as *mut EpollEvent as i64,
            )
        }
    }

    fn epoll_del_and_close(&self, fd: i32) {
        if fd >= 0 {
            if self.epfd >= 0 {
                unsafe {
                    syscall(
                        Self::SYS_EPOLL_CTL,
                        self.epfd as i64,
                        Self::EPOLL_CTL_DEL,
                        fd as i64,
                        0i64,
                    );
                }
            }
            unsafe { syscall(SYS_CLOSE, fd) };
        }
    }

    fn submit(&self, mut op: PendingAsyncOp) {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        op.token = token;
        let fd = op.kind.watched_fd();
        let handle = op.handle;
        let added = {
            let mut st = self.state.lock().unwrap();
            if self.epfd >= 0 && self.epoll_add(fd, token) == 0 {
                st.ops.insert(token, op);
                st.by_handle.entry(handle).or_default().push(token);
                return;
            }
            op
        };
        // Fallback if epoll_ctl refused this fd (e.g. non-pollable fd): finish inline.
        self.finish_ready_op(added, Self::EPOLLIN);
    }

    fn cancel_handle(&self, handle: u64, iosb_filter: Option<usize>, post_cancelled: bool) {
        let cancelled: Vec<PendingAsyncOp> = {
            let mut st = self.state.lock().unwrap();
            let mut out = Vec::new();
            if let Some(tokens) = st.by_handle.remove(&handle) {
                let mut keep = Vec::new();
                for t in tokens {
                    let matches = match (iosb_filter, st.ops.get(&t)) {
                        (Some(f), Some(op)) => op.iosb_addr == f,
                        (None, Some(_)) => true,
                        _ => false,
                    };
                    if matches {
                        if let Some(op) = st.ops.remove(&t) {
                            let fd = op.kind.watched_fd();
                            self.epoll_del_and_close(fd);
                            out.push(op);
                        }
                    } else {
                        keep.push(t);
                    }
                }
                if !keep.is_empty() {
                    st.by_handle.insert(handle, keep);
                }
            }
            out
        };
        if post_cancelled {
            for op in cancelled {
                complete_pending_op(&op, Self::STATUS_CANCELLED, 0);
            }
        }
    }

    fn reinsert_or_drop(&self, op: PendingAsyncOp) {
        let still_open = with_nt(|st| st.handles.contains_key(&op.handle));
        let fd = op.kind.watched_fd();
        if !still_open {
            self.epoll_del_and_close(fd);
            return;
        }
        let token = op.token;
        let handle = op.handle;
        let mut st = self.state.lock().unwrap();
        if self.epoll_rearm(fd, token) == 0 {
            st.ops.insert(token, op);
            st.by_handle.entry(handle).or_default().push(token);
        } else {
            self.epoll_del_and_close(fd);
        }
    }

    fn try_read_nonblocking(fd: i32, dst: *mut u8, len: usize) -> i64 {
        let rc = unsafe {
            syscall(
                Self::SYS_RECVFROM,
                fd as i64,
                dst as i64,
                len as i64,
                Self::MSG_DONTWAIT,
                0i64,
                0i64,
            )
        };
        if rc < 0 && last_errno() == 88 {
            // ENOTSOCK (e.g. pipe2): epoll already told us it's readable.
            unsafe { syscall(Self::SYS_READ, fd as i64, dst as i64, len as i64) }
        } else {
            rc
        }
    }

    fn finish_ready_op(&self, op: PendingAsyncOp, revents: u32) {
        match op.kind {
            PendingAsyncKind::Read {
                dup_fd,
                eof_status,
                pipe_rem,
                pipe_read_mode,
            } => {
                if let Some(ref rem_slot) = pipe_rem
                    && is_seqpacket_socket(dup_fd)
                {
                    match read_seqpacket_pipe(
                        dup_fd,
                        rem_slot,
                        pipe_read_mode,
                        true,
                        op.buf_addr as *mut u8,
                        op.len,
                        eof_status,
                    ) {
                        Err(_)
                            if (revents & (Self::EPOLLHUP | Self::EPOLLERR | Self::EPOLLRDHUP))
                                == 0 =>
                        {
                            self.reinsert_or_drop(PendingAsyncOp {
                                kind: PendingAsyncKind::Read {
                                    dup_fd,
                                    eof_status,
                                    pipe_rem,
                                    pipe_read_mode,
                                },
                                ..op
                            });
                            return;
                        }
                        Err(_) => {
                            self.epoll_del_and_close(dup_fd);
                            if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                                eprintln!(
                                    "[gbexec-pipe] ASYNC READ DONE pid={} h={:#x} -> st={:#x} n=0",
                                    std::process::id(),
                                    op.handle,
                                    eof_status as u32
                                );
                            }
                            complete_pending_fields(
                                op.handle,
                                op.iocp.as_ref(),
                                op.key,
                                op.apc_ctx,
                                op.apc_routine,
                                op.caller_tid,
                                op.ev_h,
                                op.iosb_addr,
                                eof_status,
                                0,
                            );
                            return;
                        }
                        Ok((st_v, n)) => {
                            self.epoll_del_and_close(dup_fd);
                            if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                                eprintln!(
                                    "[gbexec-pipe] ASYNC READ DONE pid={} h={:#x} -> st={:#x} n={n}",
                                    std::process::id(),
                                    op.handle,
                                    st_v as u32
                                );
                            }
                            complete_pending_fields(
                                op.handle,
                                op.iocp.as_ref(),
                                op.key,
                                op.apc_ctx,
                                op.apc_routine,
                                op.caller_tid,
                                op.ev_h,
                                op.iosb_addr,
                                st_v,
                                n,
                            );
                            return;
                        }
                    }
                }
                let mut tmp = vec![0u8; op.len.min(65536)];
                let (dst_ptr, read_len) = if op.len <= tmp.len() {
                    (tmp.as_mut_ptr(), op.len)
                } else {
                    (op.buf_addr as *mut u8, op.len)
                };
                let rc = Self::try_read_nonblocking(dup_fd, dst_ptr, read_len);
                if rc < 0
                    && matches!(last_errno(), 11 | 4)
                    && (revents & (Self::EPOLLHUP | Self::EPOLLERR | Self::EPOLLRDHUP)) == 0
                {
                    // Spurious wakeup on still-open socket: re-arm without dropping fd.
                    self.reinsert_or_drop(PendingAsyncOp {
                        kind: PendingAsyncKind::Read {
                            dup_fd,
                            eof_status,
                            pipe_rem,
                            pipe_read_mode,
                        },
                        ..op
                    });
                    return;
                }
                self.epoll_del_and_close(dup_fd);
                let (st_v, n) = if rc > 0 {
                    (STATUS_SUCCESS, rc as usize)
                } else if rc == 0 && op.len == 0 {
                    (STATUS_SUCCESS, 0)
                } else {
                    (eof_status, 0)
                };
                if n > 0 && op.len <= tmp.len() {
                    unsafe {
                        ptr::copy_nonoverlapping(tmp.as_ptr(), op.buf_addr as *mut u8, n);
                    }
                }
                complete_pending_fields(
                    op.handle,
                    op.iocp.as_ref(),
                    op.key,
                    op.apc_ctx,
                    op.apc_routine,
                    op.caller_tid,
                    op.ev_h,
                    op.iosb_addr,
                    st_v,
                    n,
                );
            }
            PendingAsyncKind::AcceptOnly {
                listener,
                stream_slot,
                listener_fd,
            } => {
                let accept_res = {
                    let mut g = stream_slot.lock().unwrap();
                    if g.is_some() {
                        Ok(())
                    } else {
                        match listener.accept_nonblocking() {
                            Ok(f) => {
                                *g = Some(f);
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                match accept_res {
                    Err(11) | Err(4) => {
                        self.reinsert_or_drop(PendingAsyncOp {
                            kind: PendingAsyncKind::AcceptOnly {
                                listener,
                                stream_slot,
                                listener_fd,
                            },
                            ..op
                        });
                    }
                    Ok(()) => {
                        self.epoll_del_and_close(listener_fd);
                        if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                            eprintln!(
                                "[gbexec-pipe] ASYNC ACCEPT DONE pid={} h={:#x} -> st=0x0",
                                std::process::id(),
                                op.handle
                            );
                        }
                        complete_pending_fields(
                            op.handle,
                            op.iocp.as_ref(),
                            op.key,
                            op.apc_ctx,
                            op.apc_routine,
                            op.caller_tid,
                            op.ev_h,
                            op.iosb_addr,
                            STATUS_SUCCESS,
                            0,
                        );
                    }
                    Err(_) => {
                        self.epoll_del_and_close(listener_fd);
                        complete_pending_fields(
                            op.handle,
                            op.iocp.as_ref(),
                            op.key,
                            op.apc_ctx,
                            op.apc_routine,
                            op.caller_tid,
                            op.ev_h,
                            op.iosb_addr,
                            0xC000_014Bu32 as i32,
                            0,
                        );
                    }
                }
            }
            PendingAsyncKind::AcceptAndRead {
                listener,
                stream_slot,
                listener_fd,
                eof_status,
                pipe_rem,
                pipe_read_mode,
            } => {
                let accepted_dup = {
                    let mut g = stream_slot.lock().unwrap();
                    if g.is_none() {
                        match listener.accept_nonblocking() {
                            Ok(f) => {
                                *g = Some(f);
                            }
                            Err(11) | Err(4) => {
                                drop(g);
                                self.reinsert_or_drop(PendingAsyncOp {
                                    kind: PendingAsyncKind::AcceptAndRead {
                                        listener,
                                        stream_slot,
                                        listener_fd,
                                        eof_status,
                                        pipe_rem,
                                        pipe_read_mode,
                                    },
                                    ..op
                                });
                                return;
                            }
                            Err(_) => {}
                        }
                    }
                    g.as_ref()
                        .map(|f| unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 })
                        .unwrap_or(-1)
                };
                self.epoll_del_and_close(listener_fd);
                if accepted_dup < 0 {
                    complete_pending_fields(
                        op.handle,
                        op.iocp.as_ref(),
                        op.key,
                        op.apc_ctx,
                        op.apc_routine,
                        op.caller_tid,
                        op.ev_h,
                        op.iosb_addr,
                        eof_status,
                        0,
                    );
                    return;
                }
                if fd_has_input_now(accepted_dup) {
                    self.finish_ready_op(
                        PendingAsyncOp {
                            kind: PendingAsyncKind::Read {
                                dup_fd: accepted_dup,
                                eof_status,
                                pipe_rem,
                                pipe_read_mode,
                            },
                            ..op
                        },
                        Self::EPOLLIN,
                    );
                } else if with_nt(|st| st.handles.contains_key(&op.handle)) {
                    self.submit(PendingAsyncOp {
                        kind: PendingAsyncKind::Read {
                            dup_fd: accepted_dup,
                            eof_status,
                            pipe_rem,
                            pipe_read_mode,
                        },
                        ..op
                    });
                } else {
                    unsafe { syscall(SYS_CLOSE, accepted_dup) };
                }
            }
        }
    }

    fn worker_loop(&self) {
        if self.epfd < 0 {
            return;
        }
        let mut events = [EpollEvent { events: 0, data: 0 }; 64];
        loop {
            let n = unsafe {
                syscall(
                    Self::SYS_EPOLL_WAIT,
                    self.epfd as i64,
                    events.as_mut_ptr() as i64,
                    events.len() as i64,
                    -1i64,
                )
            };
            if n < 0 {
                if last_errno() == 4 {
                    continue; // EINTR
                }
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            for ev in &events[..(n as usize)] {
                let revents = ev.events;
                let token = ev.data;
                let taken = {
                    let mut st = self.state.lock().unwrap();
                    if let Some(op) = st.ops.remove(&token) {
                        if let Some(v) = st.by_handle.get_mut(&op.handle) {
                            v.retain(|&t| t != token);
                            if v.is_empty() {
                                st.by_handle.remove(&op.handle);
                            }
                        }
                        Some(op)
                    } else {
                        None
                    }
                };
                if let Some(op) = taken {
                    self.finish_ready_op(op, revents);
                }
            }
        }
    }
}

enum NtObject {
    File {
        file: Option<File>,
        path: PathBuf,
        is_dir: bool,
        dir_entries: Vec<PathBuf>,
        dir_cursor: usize,
        dir_scanned: bool,
    },
    Section {
        fd: Option<i32>,
        size: usize,
        readonly: bool,
        fixed_base: u64,
    },
    ImageSection {
        raw: Vec<u8>,
        meta: glassbone_pe::PeMeta,
        win_path: String,
    },
    Event {
        state: Arc<(Mutex<bool>, Condvar)>,
        manual_reset: bool,
        shm_ptr: usize, // non-zero *mut AtomicU32 in /dev/shm for cross-process named events
    },
    Mutant {
        state: Arc<(Mutex<(u32, u32)>, Condvar)>,
        shm_ptr: usize, // non-zero 64-byte /dev/shm layout: [owner_tid, count, creator_pid, owner_pid]
    },
    Semaphore {
        state: Arc<(Mutex<(i32, i32)>, Condvar)>,
    },
    Timer {
        state: Arc<(Mutex<TimerState>, Condvar)>,
        manual_reset: bool,
    },
    RegKey {
        path: String,
    },
    Token {
        impersonation: bool,
        data: Arc<TokenData>,
    },
    Directory,
    NamedDirectory(String),
    SymLink(String),
    IoCompletion {
        queue: LocalIocpQueue,
    },
    WorkerFactory {
        wf: Arc<WorkerFactoryState>,
    },
    WaitCompletionPacket {
        target_h: Option<u64>,
        iocp: Option<IocpQueue>,
        apc_ctx: u64,
        associated: bool,
    },
    KsecDD,
    DeviceApi,
    NullDev,
    DriverDevice {
        device_name: String,
        file_id: Arc<u32>,
        overlapped: bool,
    },
    ScmAlpcPort {
        iocp: Arc<Mutex<Option<(IocpQueue, u64)>>>,
        pending_replies: AlpcPendingReplies,
        start_sent: Arc<std::sync::atomic::AtomicBool>,
    },
    /// Cross-process ALPC port (connection, server or client communication port).
    AlpcPort(Arc<alpc::AlpcPort>),
    NamedPipeRoot {
        dir_entries: Vec<String>,
        dir_cursor: usize,
        dir_scanned: bool,
    },
    NamedPipeServer {
        listener: Arc<UnixPipeListener>,
        stream: Arc<Mutex<Option<File>>>,
        path: PathBuf,
        overlapped: bool,
    },
    Process {
        child: Arc<Mutex<Option<std::process::Child>>>,
        pid: u32,
    },
    Thread {
        tid: u32,
        done: Arc<(Mutex<Option<u32>>, Condvar)>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    },
    DebugObject {
        flags: u32,
    },
}

impl NtObject {
    /// The Windows object type name (`ObjectTypeInformation.TypeName`).
    fn type_name(&self) -> &'static str {
        match self {
            Self::File { .. }
            | Self::KsecDD
            | Self::DeviceApi
            | Self::NullDev
            | Self::DriverDevice { .. }
            | Self::NamedPipeRoot { .. }
            | Self::NamedPipeServer { .. } => "File",
            Self::Section { .. } | Self::ImageSection { .. } => "Section",
            Self::Event { .. } => "Event",
            Self::Mutant { .. } => "Mutant",
            Self::Semaphore { .. } => "Semaphore",
            Self::Timer { .. } => "Timer",
            Self::RegKey { .. } => "Key",
            Self::Token { .. } => "Token",
            Self::Directory | Self::NamedDirectory(_) => "Directory",
            Self::SymLink(_) => "SymbolicLink",
            Self::IoCompletion { .. } => "IoCompletion",
            Self::WorkerFactory { .. } => "TpWorkerFactory",
            Self::WaitCompletionPacket { .. } => "WaitCompletionPacket",
            Self::ScmAlpcPort { .. } | Self::AlpcPort(_) => "ALPC Port",
            Self::Process { .. } => "Process",
            Self::Thread { .. } => "Thread",
            Self::DebugObject { .. } => "DebugObject",
        }
    }

    fn clone_for_dup(&self) -> Self {
        match self {
            Self::File {
                file, path, is_dir, ..
            } => Self::File {
                file: file.as_ref().and_then(|f| f.try_clone().ok()),
                path: path.clone(),
                is_dir: *is_dir,
                dir_entries: Vec::new(),
                dir_cursor: 0,
                dir_scanned: false,
            },
            Self::Section {
                fd,
                size,
                readonly,
                fixed_base,
            } => Self::Section {
                fd: fd.and_then(|d| {
                    let n = unsafe { syscall(SYS_DUP, d) } as i32;
                    (n >= 0).then_some(n)
                }),
                size: *size,
                readonly: *readonly,
                fixed_base: *fixed_base,
            },
            Self::ImageSection {
                raw,
                meta,
                win_path,
            } => Self::ImageSection {
                raw: raw.clone(),
                meta: *meta,
                win_path: win_path.clone(),
            },
            Self::Event {
                state,
                manual_reset,
                shm_ptr,
            } => Self::Event {
                state: Arc::clone(state),
                manual_reset: *manual_reset,
                shm_ptr: *shm_ptr,
            },
            Self::Mutant { state, shm_ptr } => Self::Mutant {
                state: Arc::clone(state),
                shm_ptr: *shm_ptr,
            },
            Self::Semaphore { state } => Self::Semaphore {
                state: Arc::clone(state),
            },
            Self::Timer {
                state,
                manual_reset,
            } => Self::Timer {
                state: Arc::clone(state),
                manual_reset: *manual_reset,
            },
            Self::RegKey { path } => Self::RegKey { path: path.clone() },
            Self::Token {
                impersonation,
                data,
            } => Self::Token {
                impersonation: *impersonation,
                data: Arc::clone(data),
            },
            Self::Directory => Self::Directory,
            Self::NamedDirectory(s) => Self::NamedDirectory(s.clone()),
            Self::SymLink(s) => Self::SymLink(s.clone()),
            Self::IoCompletion { queue } => Self::IoCompletion {
                queue: Arc::clone(queue),
            },
            Self::WorkerFactory { wf } => Self::WorkerFactory { wf: Arc::clone(wf) },
            Self::WaitCompletionPacket {
                target_h,
                iocp,
                apc_ctx,
                associated,
            } => Self::WaitCompletionPacket {
                target_h: *target_h,
                iocp: iocp.clone(),
                apc_ctx: *apc_ctx,
                associated: *associated,
            },
            Self::KsecDD => Self::KsecDD,
            Self::DeviceApi => Self::DeviceApi,
            Self::NullDev => Self::NullDev,
            Self::DriverDevice {
                device_name,
                file_id,
                overlapped,
            } => Self::DriverDevice {
                device_name: device_name.clone(),
                file_id: Arc::clone(file_id),
                overlapped: *overlapped,
            },
            Self::ScmAlpcPort {
                iocp,
                pending_replies,
                start_sent,
            } => Self::ScmAlpcPort {
                iocp: Arc::clone(iocp),
                pending_replies: Arc::clone(pending_replies),
                start_sent: Arc::clone(start_sent),
            },
            Self::AlpcPort(p) => Self::AlpcPort(Arc::clone(p)),
            Self::NamedPipeRoot {
                dir_entries,
                dir_cursor,
                dir_scanned,
            } => Self::NamedPipeRoot {
                dir_entries: dir_entries.clone(),
                dir_cursor: *dir_cursor,
                dir_scanned: *dir_scanned,
            },
            Self::NamedPipeServer {
                listener,
                stream,
                path,
                overlapped,
            } => Self::NamedPipeServer {
                listener: Arc::clone(listener),
                stream: Arc::clone(stream),
                path: path.clone(),
                overlapped: *overlapped,
            },
            Self::Process { child, pid } => Self::Process {
                child: Arc::clone(child),
                pid: *pid,
            },
            Self::Thread { tid, done, gate } => Self::Thread {
                tid: *tid,
                done: Arc::clone(done),
                gate: Arc::clone(gate),
            },
            Self::DebugObject { flags } => Self::DebugObject { flags: *flags },
        }
    }
}

type ThreadSyncPair = (
    Arc<(Mutex<Option<u32>>, Condvar)>,
    Arc<(Mutex<bool>, Condvar)>,
);

#[derive(Clone)]
struct ScmServiceEntry {
    name: String,
    display_name: String,
    image_path: String,
    service_type: u32,
    start_type: u32,
    current_state: u32, // 1=STOPPED, 4=RUNNING
    pid: Option<u32>,
}

#[derive(Clone, Copy)]
struct UserApc {
    routine: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
}

#[derive(Clone)]
enum ScmHandleKind {
    Manager,
    Service(String), // lowercase service name
}

#[inline]
fn norm_nt_handle(h: u64) -> u64 {
    // Windows NT kernel ExMapHandleToPointer ignores the bottom 2 tag bits on all real
    // handle-table entries (4-byte stride). KernelBase uses bit 1 (h | 2) to tag merged
    // HKEY_CLASSES_ROOT handles before passing them back to NtOpenKeyEx/NtQueryValueKey/NtQueryKey.
    if (NT_HANDLE_BASE..0x7FFF_0000).contains(&h) {
        h & !3
    } else {
        h
    }
}

struct HandleTable(HashMap<u64, NtObject>);

impl HandleTable {
    fn new() -> Self {
        Self(HashMap::new())
    }
    fn get(&self, h: &u64) -> Option<&NtObject> {
        self.0.get(&norm_nt_handle(*h))
    }
    fn get_mut(&mut self, h: &u64) -> Option<&mut NtObject> {
        self.0.get_mut(&norm_nt_handle(*h))
    }
    fn insert(&mut self, h: u64, obj: NtObject) -> Option<NtObject> {
        self.0.insert(norm_nt_handle(h), obj)
    }
    fn remove(&mut self, h: &u64) -> Option<NtObject> {
        self.0.remove(&norm_nt_handle(*h))
    }
    fn contains_key(&self, h: &u64) -> bool {
        self.0.contains_key(&norm_nt_handle(*h))
    }
    fn keys(&self) -> std::collections::hash_map::Keys<'_, u64, NtObject> {
        self.0.keys()
    }
}

struct NtState {
    handles: HandleTable,
    named_events: HashMap<String, u64>,
    named_mutants: HashMap<String, u64>,
    named_semaphores: HashMap<String, u64>,
    named_sections: HashMap<String, u64>,
    mapped_views: HashMap<usize, usize>,
    image_ranges: Vec<(u64, u64, String)>,
    csr_shared_base: u64,
    csr_static_data_arr: u64,
    dbwin_buf: u64,
    dbwin_data_ready_h: u64,
    hive_software: Option<crate::regf::RegfHive>,
    hive_system: Option<crate::regf::RegfHive>,
    hive_default: Option<crate::regf::RegfHive>,
    hive_sam: Option<crate::regf::RegfHive>,
    hive_security: Option<crate::regf::RegfHive>,
    reg_values: HashMap<(String, String), (u32, Vec<u8>)>,
    persisted_reg: RegOverlay,
    /// Registry journal read position: (inode, bytes consumed, records consumed).
    persisted_reg_pos: Option<(u64, u64, usize)>,
    reg_subkeys: HashMap<String, Vec<String>>,
    wnf_states: HashMap<u64, (u32, Vec<u8>)>,
    thread_alerts: HashMap<u32, Arc<(Mutex<bool>, Condvar)>>,
    thread_apcs: HashMap<u32, VecDeque<UserApc>>,
    keyed_waiters: HashMap<usize, Arc<(Mutex<bool>, Condvar)>>,
    thread_tebs: Vec<(u32, u64)>,
    thread_wow64_ctx: HashMap<u32, Vec<u8>>,
    thread_ctx64: HashMap<u32, Vec<u8>>,
    thread_dr: HashMap<u32, [u64; 6]>,
    thread_sync: HashMap<u32, ThreadSyncPair>,
    event_wait_packets: HashMap<u64, Vec<WaitAssoc>>,
    iocp_factories: HashMap<usize, Arc<WorkerFactoryState>>,
    file_iocps: HashMap<u64, (IocpQueue, u64)>,
    file_iocp_modes: HashMap<u64, u8>,
    section_paths: HashMap<u64, String>,
    exported_sections: HashSet<String>,
    event_paths: HashMap<u64, (String, bool)>,
    mutant_paths: HashMap<u64, String>,
    evpool_base: usize,
    remote_evpools: HashMap<u32, usize>,
    exported_fds: Vec<i32>,
    scm_services: HashMap<String, ScmServiceEntry>,
    scm_handles: HashMap<u32, ScmHandleKind>,
    scm_next_id: u32,
    scm_alpc_bindings: HashMap<u32, [u8; 16]>,
    scm_alpc_next_ctx: u32,
    thread_exec_state: HashMap<u32, u32>,
    pipe_listeners: HashMap<PathBuf, std::sync::Weak<UnixPipeListener>>,
    pipe_modes: HashMap<u64, (u32, u32)>,
    pipe_msg_rem: HashMap<u64, Arc<Mutex<Vec<u8>>>>,
    overlapped_files: HashSet<u64>,
    file_events: HashMap<u64, Arc<(Mutex<bool>, Condvar)>>,
    /// Per-handle OBJECT_HANDLE_FLAG_INFORMATION bits (HANDLE_FLAG_INHERIT /
    /// HANDLE_FLAG_PROTECT_FROM_CLOSE), keyed by normalized handle value.
    handle_flags: HashMap<u64, u8>,
}

impl NtState {
    fn new() -> Self {
        let mut reg_values: HashMap<(String, String), (u32, Vec<u8>)> = HashMap::new();
        let put_sz =
            |m: &mut HashMap<(String, String), (u32, Vec<u8>)>, k: &str, v: &str, s: &str| {
                let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
                for u in s.encode_utf16().chain(core::iter::once(0u16)) {
                    bytes.extend_from_slice(&u.to_le_bytes());
                }
                m.insert((k.to_ascii_lowercase(), v.to_ascii_lowercase()), (1, bytes));
            };
        let put_dw =
            |m: &mut HashMap<(String, String), (u32, Vec<u8>)>, k: &str, v: &str, d: u32| {
                m.insert(
                    (k.to_ascii_lowercase(), v.to_ascii_lowercase()),
                    (4, d.to_le_bytes().to_vec()),
                );
            };
        let cv = "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion";
        put_sz(&mut reg_values, cv, "CurrentVersion", "6.3");
        put_sz(&mut reg_values, cv, "CurrentBuild", "26300");
        put_sz(&mut reg_values, cv, "CurrentBuildNumber", "26300");
        put_sz(&mut reg_values, cv, "ProductName", "Windows 11 Pro");
        put_sz(&mut reg_values, cv, "SystemRoot", "C:\\Windows");
        put_dw(&mut reg_values, cv, "CurrentMajorVersionNumber", 10);
        put_dw(&mut reg_values, cv, "CurrentMinorVersionNumber", 0);

        let cp = "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\codepage";
        put_sz(&mut reg_values, cp, "ACP", "1252");
        put_sz(&mut reg_values, cp, "OEMCP", "437");
        put_sz(&mut reg_values, cp, "MACCP", "10000");

        // Derive a stable Windows MachineGuid from Linux /etc/machine-id
        let mid_hex: String = std::fs::read_to_string("/etc/machine-id")
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(32)
            .collect();
        let machine_guid = if mid_hex.len() == 32 {
            format!(
                "{}-{}-{}-{}-{}",
                &mid_hex[0..8],
                &mid_hex[8..12],
                &mid_hex[12..16],
                &mid_hex[16..20],
                &mid_hex[20..32]
            )
        } else {
            String::from("6a4e9b20-4c1d-4e8a-9f31-7b2c5d8e0a14")
        };
        let crypto = "\\registry\\machine\\software\\microsoft\\cryptography";
        put_sz(&mut reg_values, crypto, "MachineGuid", &machine_guid);

        // Register Glassbone's Linux-backed Network List Manager (netprofm OS service)
        // provider for CLSID_NetworkListManager so unmodified combase.dll activates
        // INetworkListManager backed by real Linux /proc/net/route + getifaddrs state.
        let nlm_inproc = "\\registry\\machine\\software\\classes\\clsid\\{dcb00c01-570f-4a9b-8d69-199fdba5723b}\\inprocserver32";
        put_sz(
            &mut reg_values,
            nlm_inproc,
            "",
            "C:\\Windows\\System32\\glassbone_nlm64.dll",
        );
        put_sz(&mut reg_values, nlm_inproc, "ThreadingModel", "Both");

        // Register Glassbone's PipeWire/PulseAudio-backed Core Audio / WASAPI provider
        // for CLSID_MMDeviceEnumerator so unmodified combase.dll activates IMMDeviceEnumerator.
        let audio_inproc = "\\registry\\machine\\software\\classes\\clsid\\{bcde0395-e52f-467c-8e3d-c4579291692e}\\inprocserver32";
        put_sz(
            &mut reg_values,
            audio_inproc,
            "",
            "C:\\Windows\\System32\\glassbone_audio64.dll",
        );
        put_sz(&mut reg_values, audio_inproc, "ThreadingModel", "Both");

        let profile_linux = user_reg_path()
            .parent()
            .map(|p| p.join("profile"))
            .unwrap_or_else(|| PathBuf::from("/tmp/glassbone-profile"));
        let local_app = profile_linux.join("AppData").join("Local");
        let roaming_app = profile_linux.join("AppData").join("Roaming");
        let docs_dir = profile_linux.join("Documents");
        let _ = std::fs::create_dir_all(local_app.join("Temp"));
        let _ = std::fs::create_dir_all(&roaming_app);
        let _ = std::fs::create_dir_all(&docs_dir);
        let to_win = |p: &Path| format!("Z:{}", p.to_string_lossy().replace('/', "\\"));
        let prof_w = to_win(&profile_linux);
        let local_w = to_win(&local_app);
        let roaming_w = to_win(&roaming_app);
        let docs_w = to_win(&docs_dir);
        let put_expand_sz = |map: &mut HashMap<(String, String), (u32, Vec<u8>)>,
                             key: &str,
                             name: &str,
                             val: &str| {
            let mut bytes = Vec::with_capacity((val.len() + 1) * 2);
            for u in val.encode_utf16().chain(core::iter::once(0)) {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            map.insert(
                (key.to_ascii_lowercase(), name.to_ascii_lowercase()),
                (2, bytes), // REG_EXPAND_SZ
            );
        };
        for sid in ["s-1-5-21-0-0-0-1000", "s-1-5-21-1000-1000-1000-1001"] {
            let pk = format!(
                "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\profilelist\\{sid}"
            );
            put_expand_sz(&mut reg_values, &pk, "ProfileImagePath", &prof_w);
            put_dw(&mut reg_values, &pk, "Flags", 0);
            put_dw(&mut reg_values, &pk, "State", 0);
        }
        for base in [
            "\\registry\\user\\.default\\software\\microsoft\\windows\\currentversion\\explorer",
            "\\registry\\user\\s-1-5-21-0-0-0-1000\\software\\microsoft\\windows\\currentversion\\explorer",
            "\\registry\\user\\s-1-5-21-1000-1000-1000-1001\\software\\microsoft\\windows\\currentversion\\explorer",
        ] {
            let sf = format!("{base}\\shell folders");
            put_sz(&mut reg_values, &sf, "Local AppData", &local_w);
            put_sz(&mut reg_values, &sf, "AppData", &roaming_w);
            put_sz(&mut reg_values, &sf, "Personal", &docs_w);
            let usf = format!("{base}\\user shell folders");
            put_expand_sz(&mut reg_values, &usf, "Local AppData", &local_w);
            put_expand_sz(&mut reg_values, &usf, "AppData", &roaming_w);
            put_expand_sz(&mut reg_values, &usf, "Personal", &docs_w);
        }

        Self {
            handles: HandleTable::new(),
            named_events: HashMap::new(),
            named_mutants: HashMap::new(),
            named_semaphores: HashMap::new(),
            named_sections: HashMap::new(),
            mapped_views: HashMap::new(),
            image_ranges: Vec::new(),
            csr_shared_base: 0,
            csr_static_data_arr: 0,
            dbwin_buf: 0,
            dbwin_data_ready_h: 0,
            hive_software: None,
            hive_system: None,
            hive_default: None,
            hive_sam: None,
            hive_security: None,
            reg_values,
            persisted_reg: RegOverlay::default(),
            persisted_reg_pos: None,
            reg_subkeys: HashMap::new(),
            wnf_states: HashMap::new(),
            thread_alerts: HashMap::new(),
            thread_apcs: HashMap::new(),
            keyed_waiters: HashMap::new(),
            thread_tebs: Vec::new(),
            thread_wow64_ctx: HashMap::new(),
            thread_ctx64: HashMap::new(),
            thread_dr: HashMap::new(),
            thread_sync: HashMap::new(),
            event_wait_packets: HashMap::new(),
            iocp_factories: HashMap::new(),
            file_iocps: HashMap::new(),
            file_iocp_modes: HashMap::new(),
            section_paths: HashMap::new(),
            exported_sections: HashSet::new(),
            event_paths: HashMap::new(),
            mutant_paths: HashMap::new(),
            evpool_base: 0,
            remote_evpools: HashMap::new(),
            exported_fds: Vec::new(),
            scm_services: HashMap::new(),
            scm_handles: HashMap::new(),
            scm_next_id: 1,
            scm_alpc_bindings: HashMap::new(),
            scm_alpc_next_ctx: 0,
            thread_exec_state: HashMap::new(),
            pipe_listeners: HashMap::new(),
            pipe_modes: HashMap::new(),
            pipe_msg_rem: HashMap::new(),
            overlapped_files: HashSet::new(),
            file_events: HashMap::new(),
            handle_flags: HashMap::new(),
        }
    }
}

static NT_STATE: Mutex<Option<NtState>> = Mutex::new(None);

fn with_nt<R>(f: impl FnOnce(&mut NtState) -> R) -> R {
    let mut g = NT_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(NtState::new);
    f(st)
}

static NEXT_REMOTE_HANDLE_SEQ: AtomicU64 = AtomicU64::new(1);

const EVPOOL_SLOTS: usize = 262_144;
const EVPOOL_SLOT_BYTES: usize = 64;
const EVPOOL_MAGIC: u32 = 0x4556_4E54; // "EVNT"

fn ensure_local_evpool(st: &mut NtState) -> usize {
    if st.evpool_base != 0 {
        return st.evpool_base;
    }
    let pid = unsafe { getpid() as u32 };
    let path = format!("/dev/shm/gb_evpool_{pid}");
    let Ok(f) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
    else {
        return 0;
    };
    let total = (EVPOOL_SLOTS * EVPOOL_SLOT_BYTES) as i64;
    let fd = f.as_raw_fd();
    let _ = unsafe { syscall(SYS_FTRUNCATE, fd, total) };
    let mem = unsafe {
        mmap(
            ptr::null_mut(),
            total as usize,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            0,
        )
    };
    if mem == MAP_FAILED {
        return 0;
    }
    st.evpool_base = mem as usize;
    st.evpool_base
}

fn open_remote_evpool(st: &mut NtState, src_pid: u32) -> Option<usize> {
    if let Some(&base) = st.remote_evpools.get(&src_pid) {
        return Some(base);
    }
    let path = format!("/dev/shm/gb_evpool_{src_pid}");
    let f = OpenOptions::new().read(true).write(true).open(&path).ok()?;
    let total = EVPOOL_SLOTS * EVPOOL_SLOT_BYTES;
    let mem = unsafe {
        mmap(
            ptr::null_mut(),
            total,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            f.as_raw_fd(),
            0,
        )
    };
    if mem == MAP_FAILED {
        return None;
    }
    let base = mem as usize;
    st.remote_evpools.insert(src_pid, base);
    Some(base)
}

fn publish_htab(h: u64, content: &str) {
    let pid = unsafe { getpid() as u32 };
    let idx_path = format!("/dev/shm/gb_htab_{pid}_{h:x}");
    let _ = std::fs::write(&idx_path, content);
}

fn publish_section_htab(h: u64, shm_path: &str, size: usize, readonly: bool) {
    let content = format!(
        "sec_path {shm_path} {size:x} {}",
        if readonly { 1 } else { 0 }
    );
    publish_htab(h, &content);
}

fn sanitize_shm_name(prefix: &str, name: &str) -> String {
    let mut path = String::from(prefix);
    for ch in name.chars().take(160) {
        path.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ch
        } else {
            '_'
        });
    }
    path
}

fn import_handle_from_spec(spec: &str) -> Option<(NtObject, Option<String>)> {
    let parts: Vec<&str> = spec.trim().split(' ').collect();
    match parts.first().copied()? {
        "sec_path" if parts.len() >= 4 => {
            let path = parts[1].to_string();
            let size = usize::from_str_radix(parts[2], 16).ok()?;
            let readonly = parts[3] == "1";
            let f = OpenOptions::new()
                .read(true)
                .write(!readonly)
                .open(&path)
                .ok()?;
            let fd = f.into_raw_fd();
            Some((
                NtObject::Section {
                    fd: Some(fd),
                    size,
                    readonly,
                    fixed_base: 0,
                },
                Some(path),
            ))
        }
        "file_fd" if parts.len() >= 3 => {
            const SYS_PIDFD_OPEN: i64 = 434;
            const SYS_PIDFD_GETFD: i64 = 438;
            let src_pid: i64 = parts[1].parse().ok()?;
            let src_fd: i64 = parts[2].parse().ok()?;
            let pfd = unsafe { syscall(SYS_PIDFD_OPEN, src_pid, 0i64) as i32 };
            let local_fd = if pfd >= 0 {
                let got = unsafe { syscall(SYS_PIDFD_GETFD, pfd as i64, src_fd, 0i64) as i32 };
                unsafe { syscall(SYS_CLOSE, pfd) };
                got
            } else {
                -1
            };
            if local_fd >= 0 {
                Some((
                    NtObject::File {
                        file: Some(unsafe { File::from_raw_fd(local_fd) }),
                        path: PathBuf::from("/tmp/gb_dup_fd"),
                        is_dir: false,
                        dir_entries: Vec::new(),
                        dir_cursor: 0,
                        dir_scanned: false,
                    },
                    None,
                ))
            } else {
                None
            }
        }
        "ev_path" if parts.len() >= 3 => {
            let path = parts[1];
            let manual = parts[2] == "1";
            let f = OpenOptions::new().read(true).write(true).open(path).ok()?;
            let mem = unsafe {
                mmap(
                    ptr::null_mut(),
                    64,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                )
            };
            if mem == MAP_FAILED {
                return None;
            }
            Some((
                NtObject::Event {
                    state: Arc::new((Mutex::new(false), Condvar::new())),
                    manual_reset: manual,
                    shm_ptr: mem as usize,
                },
                None,
            ))
        }
        "ev_pool" if parts.len() >= 4 => {
            let src_pid: u32 = parts[1].parse().ok()?;
            let idx: usize = parts[2].parse().ok()?;
            let manual = parts[3] == "1";
            if idx >= EVPOOL_SLOTS {
                return None;
            }
            let base = with_nt(|st| open_remote_evpool(st, src_pid))?;
            Some((
                NtObject::Event {
                    state: Arc::new((Mutex::new(false), Condvar::new())),
                    manual_reset: manual,
                    shm_ptr: base + idx * EVPOOL_SLOT_BYTES,
                },
                None,
            ))
        }
        "mtx_path" if parts.len() >= 2 => {
            let path = parts[1];
            let f = OpenOptions::new().read(true).write(true).open(path).ok()?;
            let mem = unsafe {
                mmap(
                    ptr::null_mut(),
                    64,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                )
            };
            if mem == MAP_FAILED {
                return None;
            }
            Some((
                NtObject::Mutant {
                    state: Arc::new((Mutex::new((0, 0)), Condvar::new())),
                    shm_ptr: mem as usize,
                },
                None,
            ))
        }
        "proc" if parts.len() >= 2 => {
            let pid: u32 = parts[1].parse().ok()?;
            Some((
                NtObject::Process {
                    child: Arc::new(Mutex::new(None)),
                    pid,
                },
                None,
            ))
        }
        "tok" if parts.len() >= 3 => Some((
            NtObject::Token {
                impersonation: parts[1] == "1",
                data: Arc::new(TokenData::from_spec(&parts[2..].join(" "))?),
            },
            None,
        )),
        _ => None,
    }
}

/// Values the kernel hands out for gbexec objects; the win32 tables use their own ranges above.
const KERNEL_HANDLE_RANGE: std::ops::Range<u64> = NT_HANDLE_BASE..0x2000_0000;

/// Takes over a handle another process duplicated into this one: the kernel reserved its
/// value in our table, the source left the object's description in /dev/shm.
fn ensure_remote_handle_imported(h: u64) {
    if !KERNEL_HANDLE_RANGE.contains(&h) {
        return;
    }
    let already = with_nt(|st| st.handles.contains_key(&h));
    if already {
        return;
    }
    let pid = unsafe { getpid() as u32 };
    let dup_path = format!("/dev/shm/gb_dup_{pid}_{h:x}");
    let Ok(spec) = std::fs::read_to_string(&dup_path) else {
        return;
    };
    let _ = std::fs::remove_file(&dup_path);
    if let Some((obj, sec_path)) = import_handle_from_spec(&spec) {
        if let (NtObject::Section { size, readonly, .. }, Some(sp)) = (&obj, &sec_path) {
            publish_section_htab(h, sp, *size, *readonly);
        }
        with_nt(|st| {
            st.handles.insert(h, obj);
            if let Some(sp) = sec_path {
                st.section_paths.insert(h, sp);
            }
        });
    }
}

/// A handle for an object gbexec implements. The kernel owns the process's handle values
/// (docs/KERNEL.md, K1); without the kernel (unit tests) gbexec counts them itself.
fn alloc_handle(obj: NtObject) -> u64 {
    let h = crate::runtime::kernel_reserve_handle(0, false)
        .unwrap_or_else(|| NEXT_NT_HANDLE.fetch_add(4, Ordering::Relaxed));
    with_nt(|st| {
        st.handles.insert(h, obj);
    });
    h
}

fn read_unicode_string(us: *const UnicodeString) -> Option<String> {
    if us.is_null() {
        return None;
    }
    let u = unsafe { &*us };
    if u.buffer.is_null() || u.length == 0 {
        return Some(String::new());
    }
    let chars = ((u.length as usize) / 2).min(4096);
    let slice = unsafe { core::slice::from_raw_parts(u.buffer, chars) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

/// Traces an NtTraceControl logger call (start, stop, query, update, flush): the session
/// name, provider GUID and log file mode of its WMI_LOGGER_INFORMATION (sechost's
/// EtwpCopyPropertiesToInfo layout).
fn trace_etw_logger_call(args: &[u64; 11], status: i32) {
    const ETW_LOGGER_FUNCTIONS: std::ops::RangeInclusive<u64> = 1..=5;
    const INFO_MIN: u64 = 0xa0;
    const INFO_GUID: usize = 0x18;
    const INFO_LOG_FILE_MODE: usize = 0x40;
    const INFO_LOGGER_NAME: usize = 0x90;
    let (function, info, in_len) = (args[0], args[1] as *const u8, args[2]);
    if !ETW_LOGGER_FUNCTIONS.contains(&function) || info.is_null() || in_len < INFO_MIN {
        return;
    }
    let (guid, mode, logger) = unsafe {
        (
            core::ptr::read_unaligned(info.add(INFO_GUID) as *const [u8; 16]),
            core::ptr::read_unaligned(info.add(INFO_LOG_FILE_MODE) as *const u32),
            read_unicode_string(info.add(INFO_LOGGER_NAME) as *const UnicodeString),
        )
    };
    let guid: String = guid.iter().map(|b| format!("{b:02x}")).collect();
    let _ = writeln!(
        std::io::stderr(),
        "[gbexec-nt] NtTraceControl(fn={function}, logger='{}', guid={guid}, mode={mode:#x}, len={in_len:#x}) -> {status:#x}",
        logger.unwrap_or_default()
    );
}

/// CNG interfaces under which the system configuration lists `function`
/// (`Control\Cryptography\Configuration\Local\Default\<interface>\<function>`), as cng.sys
/// resolves providers. Empty when the function is not configured or no hive is mounted.
fn cng_function_interfaces(function: &str) -> Vec<u32> {
    const CNG_DEFAULT_CONTEXT: &str = "\\registry\\machine\\system\\currentcontrolset\\control\\cryptography\\configuration\\local\\default";
    const CNG_INTERFACES: std::ops::RangeInclusive<u32> = 1..=8;
    let function = function.to_ascii_lowercase();
    with_nt(|st| {
        CNG_INTERFACES
            .filter(|i| {
                resolve_hive_key(st, &format!("{CNG_DEFAULT_CONTEXT}\\{i:08x}\\{function}"))
                    .is_some()
            })
            .collect()
    })
}

/// Access check with audit alarm, under gbexec's token model (as `NtAccessCheck`: the caller
/// holds every right). Generic rights are mapped through the object's GENERIC_MAPPING and
/// MAXIMUM_ALLOWED becomes the mapping's GenericAll. No audit is generated.
fn srm_access_check_audit(
    desired: u32,
    mapping: *const u32,
    granted: *mut u32,
    status: *mut i32,
    generate_on_close: *mut u8,
) -> i32 {
    const GENERIC_BITS: [u32; 4] = [0x8000_0000, 0x4000_0000, 0x2000_0000, 0x1000_0000];
    const GENERIC_ALL_INDEX: usize = 3;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const FULL_STANDARD_AND_SPECIFIC: u32 = 0x001F_0FFF;
    let map: Option<[u32; 4]> = (!mapping.is_null())
        .then(|| core::array::from_fn(|i| unsafe { ptr::read_unaligned(mapping.add(i)) }));
    let mut access = desired;
    if let Some(m) = map {
        for (bit, mapped) in GENERIC_BITS.iter().zip(m) {
            if access & bit != 0 {
                access = (access & !bit) | mapped;
            }
        }
    }
    if access & MAXIMUM_ALLOWED != 0 {
        access &= !MAXIMUM_ALLOWED;
        access |= map.map_or(FULL_STANDARD_AND_SPECIFIC, |m| m[GENERIC_ALL_INDEX]);
    }
    if granted.is_null() || status.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        *granted = access;
        *status = STATUS_SUCCESS;
        if !generate_on_close.is_null() {
            *generate_on_close = 0;
        }
    }
    STATUS_SUCCESS
}

/// `GLASSBONE_DBGPRINT`: enable the kernel debug filter so DbgPrint(Ex) text reaches stderr
/// (the role a kernel debugger plays on Windows).
pub fn dbgprint_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_DBGPRINT").is_some())
}

/// The one volume device gbexec exposes; C: and Z: (the Linux root) both live on it.
const VOLUME_DEVICE: &str = "\\Device\\HarddiskVolume1";

/// Symbolic links of the object manager namespace and their targets. Names that are
/// not links fail like they do on Windows: device objects with a type mismatch, the
/// rest (for example drive letters that do not exist) as not found.
fn symlink_target(name: &str) -> Result<String, i32> {
    const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xC000_0024u32 as i32;
    const DOS_DEVICE_PREFIXES: [&str; 3] = ["\\??\\", "\\dosdevices\\", "\\global??\\"];
    const DRIVE_LINKS: [&str; 3] = ["c:", "z:", "harddiskvolume1"];
    let lower = name.trim_end_matches('\\').to_ascii_lowercase();
    match lower.as_str() {
        "\\knowndlls\\knowndllpath" => return Ok("C:\\Windows\\System32".into()),
        "\\knowndlls32\\knowndllpath" => return Ok("C:\\Windows\\SysWOW64".into()),
        "\\systemroot" => return Ok(format!("{VOLUME_DEVICE}\\Windows")),
        "\\dosdevices" => return Ok("\\??".into()),
        _ => {}
    }
    if let Some(dev) = DOS_DEVICE_PREFIXES
        .iter()
        .find_map(|p| lower.strip_prefix(p))
        && DRIVE_LINKS.contains(&dev)
    {
        return Ok(VOLUME_DEVICE.into());
    }
    if lower.starts_with("\\device\\") {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    Err(STATUS_OBJECT_NAME_NOT_FOUND)
}

fn read_obj_attr_path(oa: *const ObjectAttributes) -> (u64, String) {
    if oa.is_null() {
        return (0, String::new());
    }
    let a = unsafe { &*oa };
    let name = read_unicode_string(a.object_name).unwrap_or_default();
    (a.root_directory, name)
}

fn write_iosb(iosb: *mut IoStatusBlock, status: i32, info: usize) {
    if !iosb.is_null() {
        // In WoW64 processes, async syscalls (NtReadFile/NtWriteFile/NtFsControlFile) may pass
        // the 32-bit caller's IO_STATUS_BLOCK32 (8 bytes) directly, whereas wow64.dll thunks for
        // synchronous syscalls allocate a 64-bit IO_STATUS_BLOCK (16 bytes) on the 64-bit stack
        // (which can also live below 4 GB). Check TEB64.StackLimit..StackBase so 64-bit stack
        // IOSBs always get full 16-byte writes while 32-bit IOSBs never clobber adjacent data.
        let addr = iosb as usize;
        if WOW64_MODE.load(Ordering::Relaxed) != 0 && addr < 0x1_0000_0000 {
            let (sbase, slim): (u64, u64);
            unsafe {
                core::arch::asm!(
                    "mov {}, gs:[0x08]",
                    "mov {}, gs:[0x10]",
                    out(reg) sbase,
                    out(reg) slim,
                    options(nostack, readonly, preserves_flags)
                );
            }
            let on_64bit_stack = sbase > slim && (addr as u64) >= slim && (addr as u64) < sbase;
            if !on_64bit_stack {
                let p32 = iosb as *mut u32;
                unsafe {
                    ptr::write_unaligned(p32, status as u32);
                    ptr::write_unaligned(p32.add(1), info as u32);
                }
                return;
            }
        }
        unsafe {
            (*iosb).status = (status as u32) as usize;
            (*iosb).information = info;
        }
    }
}

fn current_filetime() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_nanos() / 100) as u64 + WINDOWS_EPOCH_DIFF_100NS
}

fn unix_secs_to_filetime(secs: i64) -> u64 {
    if secs <= 0 {
        WINDOWS_EPOCH_DIFF_100NS
    } else {
        (secs as u64)
            .saturating_mul(10_000_000)
            .saturating_add(WINDOWS_EPOCH_DIFF_100NS)
    }
}

fn resolve_ci_path(base: &Path, rel: &str) -> PathBuf {
    let mut cur = base.to_path_buf();
    for comp in rel.split(['\\', '/']).filter(|c| !c.is_empty()) {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            cur.pop();
            continue;
        }
        let direct = cur.join(comp);
        if direct.exists() {
            cur = direct;
            continue;
        }
        if let Ok(rd) = std::fs::read_dir(&cur) {
            let mut matched = None;
            for ent in rd.flatten() {
                if let Some(n) = ent.file_name().to_str()
                    && n.eq_ignore_ascii_case(comp)
                {
                    matched = Some(ent.path());
                    break;
                }
            }
            if let Some(m) = matched {
                cur = m;
                continue;
            }
        }
        cur = direct;
    }
    cur
}

#[inline]
fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, pfx: &str) -> Option<&'a str> {
    debug_assert!(pfx.is_ascii());
    let head = s.as_bytes().get(..pfx.len())?;
    if head.eq_ignore_ascii_case(pfx.as_bytes()) {
        // Because `pfx` is pure ASCII and matched byte-for-byte, `pfx.len()`
        // is guaranteed to fall on a UTF-8 char boundary in `s`.
        Some(&s[pfx.len()..])
    } else {
        None
    }
}

/// Convert an NT object path (`\??\C:\Windows\...`, `\SystemRoot\...`, `\??\Z:\...`, etc.)
/// into a host Linux `PathBuf`, resolving `C:\Windows\*` directly into the extracted Windows ISO sysroot.
/// Linux directory backing the writable `C:` drive.
fn drive_c_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/glassbone/drive_c")
}

/// Win32 name of a host file as Windows code sees it: the sysroot is `C:\Windows`, the
/// writable drive_c is `C:\`, and the rest of the Linux tree is `Z:\`.
fn host_path_to_win32(host: &str, windows_root: Option<&Path>, drive_c: &Path) -> String {
    let strip = |root: &Path| -> Option<String> {
        let r = root.to_string_lossy();
        let r = r.trim_end_matches('/');
        let rest = host.get(r.len()..)?;
        (host[..r.len()].eq_ignore_ascii_case(r) && (rest.is_empty() || rest.starts_with('/')))
            .then(|| rest.replace('/', "\\"))
    };
    if let Some(rest) = windows_root.and_then(strip) {
        return format!("C:\\Windows{rest}");
    }
    if let Some(rest) = strip(drive_c) {
        return format!("C:{}", if rest.is_empty() { "\\" } else { &rest });
    }
    format!("Z:{}", host.replace('/', "\\"))
}

/// Public wrapper translating a Linux host path to its canonical Win32 DOS path
/// (`C:\Windows\...` for the Windows sysroot, `C:\...` for drive_c, `Z:\...` otherwise).
pub fn host_path_to_windows_dos(host: &str) -> String {
    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
    let dc = drive_c_dir();
    host_path_to_win32(host, win_root.as_deref(), &dc)
}

/// `%SystemRoot%` subtrees Windows writes at run time. The sysroot is a read-only image,
/// so these live under `drive_c\Windows` instead. `System32\Microsoft\Protect` holds the
/// DPAPI master keys lsass creates for SYSTEM.
const WRITABLE_WINDOWS_DIRS: [&str; 2] = ["Temp", "System32\\Microsoft\\Protect"];

/// The writable subtree `sub` (a path below `C:\Windows`) lies in, if any.
fn writable_windows_dir(sub: &str) -> Option<&'static str> {
    let sub = sub.replace('/', "\\");
    WRITABLE_WINDOWS_DIRS.into_iter().find(|d| {
        sub.get(..d.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(d))
            && matches!(sub.as_bytes().get(d.len()), None | Some(b'\\'))
    })
}

/// Resolve `sub` (a path below `C:\Windows`) against the sysroot or its writable overlay.
fn resolve_windows_subpath(win_root: &Path, sub: &str) -> PathBuf {
    if let Some(dir) = writable_windows_dir(sub) {
        let overlay = drive_c_dir().join("Windows");
        let _ = std::fs::create_dir_all(overlay.join(dir.replace('\\', "/")));
        return resolve_ci_path(&overlay, sub);
    }
    resolve_ci_path(win_root, sub)
}

pub fn nt_path_to_linux(root_handle: u64, raw: &str) -> PathBuf {
    let raw_lc = raw.to_ascii_lowercase();
    if raw_lc.ends_with("glassbone_umd32.dll") {
        let p = PathBuf::from("/tmp/glassbone_umd32.dll");
        if !p.exists() {
            let _ = std::fs::write(&p, crate::d3dkmt::build_glassbone_umd_pe32());
        }
        return p;
    }
    if raw_lc.ends_with("glassbone_umd64.dll") {
        let p = PathBuf::from("/tmp/glassbone_umd64.dll");
        if !p.exists() {
            let _ = std::fs::write(&p, crate::d3dkmt::build_glassbone_umd_pe64());
        }
        return p;
    }
    if raw_lc.ends_with("glassbone_nlm64.dll") {
        let p = PathBuf::from("/tmp/glassbone_nlm64.dll");
        if !p.exists() {
            let _ = std::fs::write(&p, crate::ws2::build_glassbone_nlm_pe64());
        }
        return p;
    }
    if raw_lc.ends_with("glassbone_audio64.dll") {
        let p = PathBuf::from("/tmp/glassbone_audio64.dll");
        if !p.exists() {
            let _ = std::fs::write(&p, crate::wasapi::build_glassbone_audio_pe64());
        }
        return p;
    }

    if root_handle >= NT_HANDLE_BASE {
        let base_opt = with_nt(|st| match st.handles.get(&root_handle) {
            Some(NtObject::File { path, .. }) => Some(path.clone()),
            _ => None,
        });
        if let Some(base) = base_opt {
            return resolve_ci_path(&base, raw);
        }
    }

    let mut s = raw.trim();
    for pfx in ["\\??\\", "\\\\?\\", "\\DosDevices\\", "\\Global??\\"] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(s, pfx) {
            s = rest;
            break;
        }
    }

    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());

    // Handle NT volume device paths: \Device\HarddiskVolume1\... (returned by
    // NtQueryVirtualMemory(MemoryMappedFilenameInformation) and ProcessImageFileName).
    if let Some(after_pfx) = strip_prefix_ignore_ascii_case(s, "\\Device\\HarddiskVolume") {
        let rest = match after_pfx.find(['\\', '/']) {
            Some(idx) => after_pfx[idx + 1..].trim_start_matches(['\\', '/']),
            None => "",
        };
        if let Some(after_win) = strip_prefix_ignore_ascii_case(rest, "Windows")
            && (after_win.is_empty() || matches!(after_win.as_bytes()[0], b'\\' | b'/'))
            && let Some(ref wr) = win_root
        {
            let sub = after_win.trim_start_matches(['\\', '/']);
            return resolve_windows_subpath(wr, sub);
        }
        let linux_cand = resolve_ci_path(Path::new("/"), rest);
        if linux_cand.exists() {
            return linux_cand;
        }
        if let Some(wr_parent) = win_root.as_ref().and_then(|p| p.parent()) {
            let c_cand = resolve_ci_path(wr_parent, rest);
            if c_cand.exists() {
                return c_cand;
            }
        }
        return linux_cand;
    }

    if let Some(after_sysroot) = strip_prefix_ignore_ascii_case(s, "\\SystemRoot") {
        let rest = after_sysroot.trim_start_matches(['\\', '/']);
        if let Some(wr) = win_root {
            return resolve_windows_subpath(&wr, rest);
        }
    }
    if let Some(after_cwin) = strip_prefix_ignore_ascii_case(s, "C:\\Windows") {
        let rest = after_cwin.trim_start_matches(['\\', '/']);
        if let Some(wr) = win_root {
            return resolve_windows_subpath(&wr, rest);
        }
    }
    if s.len() >= 2 && s.as_bytes()[1] == b':' {
        let drive = s.as_bytes()[0].to_ascii_uppercase();
        let rest = s[2..].trim_start_matches(['\\', '/']);
        if drive == b'C' || drive == b'X' {
            if let Some(after_win) = strip_prefix_ignore_ascii_case(rest, "Windows")
                && (after_win.is_empty() || matches!(after_win.as_bytes()[0], b'\\' | b'/'))
                && let Some(ref wr) = win_root
            {
                let sub = after_win.trim_start_matches(['\\', '/']);
                return resolve_windows_subpath(wr, sub);
            }
            if let Some(wr_parent) = win_root.as_ref().and_then(|p| p.parent()) {
                let sys_cand = resolve_ci_path(wr_parent, rest);
                if sys_cand.exists() {
                    return sys_cand;
                }
            }
            let drive_c = drive_c_dir();
            let _ = std::fs::create_dir_all(&drive_c);
            return resolve_ci_path(&drive_c, rest);
        }
        return resolve_ci_path(Path::new("/"), rest);
    }

    if s.starts_with('/') {
        return resolve_ci_path(Path::new("/"), s.trim_start_matches('/'));
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
    resolve_ci_path(&cwd, s)
}

fn read_timeout_ms(timeout_ptr: u64) -> Option<Duration> {
    if timeout_ptr == 0 {
        return None;
    }
    let val = unsafe { *(timeout_ptr as *const i64) };
    if val == 0 {
        return Some(Duration::from_millis(0));
    }
    if val < 0 {
        let ticks = (-val) as u64; // 100ns units
        Some(Duration::from_nanos(ticks.saturating_mul(100)))
    } else {
        let now = current_filetime();
        let diff = (val as u64).saturating_sub(now);
        Some(Duration::from_nanos(diff.saturating_mul(100)))
    }
}

fn nt_create_or_open_file(args: &[u64; 11], is_create: bool) -> i32 {
    let out_handle = args[0] as *mut u64;
    let desired_access = args[1] as u32;
    let oa = args[2] as *const ObjectAttributes;
    let iosb = args[3] as *mut IoStatusBlock;
    let create_disp = if is_create { args[7] as u32 } else { 1 }; // FILE_OPEN
    let create_opts = if is_create {
        args[8] as u32
    } else {
        args[5] as u32
    };

    let (root_h, raw_name) = read_obj_attr_path(oa);
    if diag_net_on()
        && let Some(dev_tail) = strip_prefix_ignore_ascii_case(&raw_name, "\\device\\")
        && strip_prefix_ignore_ascii_case(dev_tail, "harddisk").is_none()
    {
        let _ = writeln!(std::io::stderr(), "[gbexec-dev] open('{raw_name}')");
    }
    if raw_name.eq_ignore_ascii_case("\\Device\\ConDrv")
        || raw_name
            .to_ascii_lowercase()
            .starts_with("\\device\\condrv\\")
        || raw_name.eq_ignore_ascii_case("CONOUT$")
        || raw_name.eq_ignore_ascii_case("CONIN$")
        || matches_std_handle(root_h, GB_STD_OUTPUT_HANDLE)
        || matches_std_handle(root_h, GB_STD_INPUT_HANDLE)
        || matches_std_handle(root_h, GB_STD_ERROR_HANDLE)
    {
        let con_h = if raw_name.to_ascii_lowercase().contains("input")
            || raw_name.eq_ignore_ascii_case("CONIN$")
        {
            GB_STD_INPUT_HANDLE
        } else {
            GB_STD_OUTPUT_HANDLE
        };
        if !out_handle.is_null() {
            unsafe { *out_handle = con_h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    if raw_name.eq_ignore_ascii_case("\\Device\\KsecDD")
        || raw_name.eq_ignore_ascii_case("\\Device\\CNG")
    {
        let h = alloc_handle(NtObject::KsecDD);
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    if raw_name
        .to_ascii_lowercase()
        .starts_with("\\device\\deviceapi")
    {
        let h = alloc_handle(NtObject::DeviceApi);
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    if raw_name.eq_ignore_ascii_case("\\Device\\Null") || raw_name.eq_ignore_ascii_case("NUL") {
        let h = alloc_handle(NtObject::NullDev);
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    // Kernel driver device open (\??\<DriverDevice> or \Device\<DriverDevice>) registered
    // in `glassbone.ko` via `IoCreateDevice` / `NtLoadDriver`.
    if let Some(drv_dev) = find_glassbone_driver_device(&raw_name) {
        let (st_v, file_id) = invoke_glassbone_driver_irp(
            &drv_dev,
            GB_IRP_OP_CREATE,
            0,
            0,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
        );
        if st_v < 0 {
            write_iosb(iosb, st_v, 0);
            return st_v;
        }
        let overlapped = (create_opts & 0x30) == 0;
        if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
            eprintln!(
                "[gbexec-drv] CREATE '{}' fid={} ovl={} opts={:#x} -> st={:#x}",
                drv_dev, file_id, overlapped, create_opts, st_v as u32
            );
        }
        let h = alloc_handle(NtObject::DriverDevice {
            device_name: drv_dev,
            file_id: Arc::new(file_id as u32),
            overlapped,
        });
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, st_v, 1);
        return st_v;
    }

    // Windows Named Pipe File System (NPFS) root and directory open/create:
    // \Device\NamedPipe\, \Device\NamedPipe\Sessions\...\AppContainerNamedObjects, etc.
    let lower_name = raw_name.to_ascii_lowercase();
    let trimmed_npfs = lower_name.trim_end_matches('\\');
    let is_npfs_dir = (create_opts & 0x0000_0001) != 0
        && (trimmed_npfs.starts_with("\\device\\namedpipe\\")
            || trimmed_npfs.starts_with("\\??\\pipe\\")
            || trimmed_npfs.starts_with("\\dosdevices\\pipe\\")
            || trimmed_npfs.starts_with("\\global??\\pipe\\"));
    if trimmed_npfs == "\\device\\namedpipe"
        || trimmed_npfs == "\\??\\pipe"
        || trimmed_npfs == "\\dosdevices\\pipe"
        || trimmed_npfs == "\\global??\\pipe"
        || trimmed_npfs == "\\\\.\\pipe"
        || is_npfs_dir
    {
        let h = alloc_handle(NtObject::NamedPipeRoot {
            dir_entries: Vec::new(),
            dir_cursor: 0,
            dir_scanned: false,
        });
        if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
            eprintln!("[gbexec-pipe] OPEN NPFS ROOT '{raw_name}' -> h={h:#x}");
        }
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    // Anonymous / relative pipe client open via RootDirectory:
    // KernelBase!CreatePipe calls NtOpenFile(&hWrite, ..., OA(root=hRead, name=""), ...)
    // where hRead is the NamedPipeServer returned by NtCreateNamedPipeFile.
    if root_h != 0 {
        let root_pipe_info = with_nt(|st| match st.handles.get(&root_h) {
            Some(NtObject::NamedPipeServer {
                listener,
                stream,
                path,
                ..
            }) => Some((
                true,
                Some((Arc::clone(listener), Arc::clone(stream))),
                path.clone(),
            )),
            Some(NtObject::NamedPipeRoot { .. }) => Some((false, None, PathBuf::new())),
            _ => None,
        });
        if let Some((is_srv, srv_pair, srv_path)) = root_pipe_info {
            let connect_path = if is_srv && raw_name.is_empty() {
                Some(srv_path)
            } else if !is_srv && !raw_name.is_empty() {
                named_pipe_socket_path(&format!(
                    "\\Device\\NamedPipe\\{}",
                    raw_name.trim_start_matches('\\')
                ))
            } else {
                None
            };
            if let Some(sock_path) = connect_path {
                if let Ok((f, is_msg_pipe)) = connect_unix_pipe(&sock_path) {
                    // For anonymous CreatePipe (opening client end via server root handle),
                    // immediately accept the server end so both ends are connected right away.
                    if let Some((listener, stream_slot)) = srv_pair
                        && let Ok(mut g) = stream_slot.lock()
                        && g.is_none()
                        && let Ok(accepted) = listener.accept_nonblocking()
                    {
                        *g = Some(accepted);
                    }
                    let h = alloc_handle(NtObject::File {
                        file: Some(f),
                        path: sock_path,
                        is_dir: false,
                        dir_entries: Vec::new(),
                        dir_cursor: 0,
                        dir_scanned: false,
                    });
                    let client_ovl = (create_opts & 0x30) == 0;
                    if is_msg_pipe || client_ovl {
                        with_nt(|st| {
                            if is_msg_pipe {
                                st.pipe_modes.insert(h, (0, 0));
                                st.pipe_msg_rem.insert(h, Arc::new(Mutex::new(Vec::new())));
                            }
                            if client_ovl {
                                st.overlapped_files.insert(h);
                            }
                        });
                    }
                    if !out_handle.is_null() {
                        unsafe { *out_handle = h };
                    }
                    write_iosb(iosb, STATUS_SUCCESS, 1);
                    return STATUS_SUCCESS;
                }
                write_iosb(iosb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
        }
    }

    // Windows Named Pipe client open: \??\PIPE\<name>, \DosDevices\pipe\<name>,
    // \Global??\pipe\<name>, \Device\NamedPipe\<name>, or \\.\pipe\<name>
    if let Some(sock_path) = named_pipe_socket_path(&raw_name) {
        if let Ok((f, is_msg_pipe)) = connect_unix_pipe(&sock_path) {
            if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                eprintln!(
                    "[gbexec-pipe] CLIENT OPEN '{}' -> '{}' OK (msg_type={})",
                    raw_name,
                    sock_path.display(),
                    is_msg_pipe
                );
            }
            let h = alloc_handle(NtObject::File {
                file: Some(f),
                path: sock_path,
                is_dir: false,
                dir_entries: Vec::new(),
                dir_cursor: 0,
                dir_scanned: false,
            });
            let client_ovl = (create_opts & 0x30) == 0;
            if is_msg_pipe || client_ovl {
                with_nt(|st| {
                    if is_msg_pipe {
                        // Windows NT opens client pipe handles in BYTE_STREAM read mode until
                        // SetNamedPipeHandleState / NtSetInformationFile(FilePipeInformation).
                        st.pipe_modes.insert(h, (0, 0));
                        st.pipe_msg_rem.insert(h, Arc::new(Mutex::new(Vec::new())));
                    }
                    if client_ovl {
                        st.overlapped_files.insert(h);
                    }
                });
            }
            if !out_handle.is_null() {
                unsafe { *out_handle = h };
            }
            write_iosb(iosb, STATUS_SUCCESS, 1);
            return STATUS_SUCCESS;
        }
        // Built-in SCM control pipe (\??\pipe\ntsvcs or \??\pipe\net\NtControlPipe<N>)
        // used by real Windows 11 sechost.dll!StartServiceCtrlDispatcherW.
        let low_pipe = raw_name.to_ascii_lowercase();
        if (low_pipe.ends_with("\\ntsvcs") || low_pipe.contains("ntcontrolpipe"))
            && let Some(f) = open_builtin_scm_control_pipe(&raw_name)
        {
            let h = alloc_handle(NtObject::File {
                file: Some(f),
                path: sock_path,
                is_dir: false,
                dir_entries: Vec::new(),
                dir_cursor: 0,
                dir_scanned: false,
            });
            if !out_handle.is_null() {
                unsafe { *out_handle = h };
            }
            write_iosb(iosb, STATUS_SUCCESS, 1);
            return STATUS_SUCCESS;
        }
        write_iosb(iosb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    let linux_path = nt_path_to_linux(root_h, &raw_name);
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] {}('{}' -> '{}', access={desired_access:#x}, disp={create_disp}, opts={create_opts:#x})",
            if is_create {
                "NtCreateFile"
            } else {
                "NtOpenFile"
            },
            raw_name,
            linux_path.display()
        );
    }

    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    let want_dir = (create_opts & FILE_DIRECTORY_FILE) != 0;
    let exists = linux_path.exists();
    let is_dir_existing = linux_path.is_dir();

    if want_dir || is_dir_existing {
        if !exists {
            if create_disp == 2 || create_disp == 3 || create_disp == 5 {
                if std::fs::create_dir_all(&linux_path).is_err() {
                    write_iosb(iosb, STATUS_OBJECT_PATH_NOT_FOUND, 0);
                    return STATUS_OBJECT_PATH_NOT_FOUND;
                }
            } else {
                write_iosb(iosb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
        }
        let h = alloc_handle(NtObject::File {
            file: None,
            path: linux_path,
            is_dir: true,
            dir_entries: Vec::new(),
            dir_cursor: 0,
            dir_scanned: false,
        });
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, if exists { 1 } else { 2 });
        return STATUS_SUCCESS;
    }

    let want_write = (desired_access & 0x5000_0006) != 0 || create_disp != 1;
    let mut oo = OpenOptions::new();
    oo.read(true);
    match create_disp {
        0 => {
            // FILE_SUPERSEDE
            oo.write(true).create(true).truncate(true);
        }
        1 => {
            // FILE_OPEN
            if want_write {
                oo.write(true);
            }
        }
        2 => {
            // FILE_CREATE
            oo.write(true).create_new(true);
        }
        3 => {
            // FILE_OPEN_IF
            oo.write(true).create(true);
        }
        4 => {
            // FILE_OVERWRITE
            oo.write(true).truncate(true);
        }
        5 => {
            // FILE_OVERWRITE_IF
            oo.write(true).create(true).truncate(true);
        }
        _ => {
            oo.read(true);
        }
    }

    let file = match oo.open(&linux_path) {
        Ok(f) => f,
        Err(_) if create_disp == 1 && want_write => {
            match OpenOptions::new().read(true).open(&linux_path) {
                Ok(f) => f,
                Err(_) => {
                    if trace_files_enabled() {
                        eprintln!(
                            "[gbexec-file] OPEN FAIL '{}' -> '{}' (NOT_FOUND)",
                            raw_name,
                            linux_path.display()
                        );
                    }
                    write_iosb(iosb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }
        }
        Err(e) => {
            let st = if e.kind() == std::io::ErrorKind::AlreadyExists {
                STATUS_OBJECT_NAME_COLLISION
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            };
            if trace_files_enabled() {
                eprintln!(
                    "[gbexec-file] OPEN FAIL '{}' -> '{}' (st={:#x})",
                    raw_name,
                    linux_path.display(),
                    st as u32
                );
            }
            write_iosb(iosb, st, 0);
            return st;
        }
    };

    if trace_files_enabled() {
        let low = raw_name.to_ascii_lowercase();
        if trace_files_verbose()
            || low.ends_with(".dll")
            || low.ends_with(".sys")
            || low.contains("battleye")
            || low.contains("beclient")
            || low.contains("pipe")
        {
            eprintln!(
                "[gbexec-file] OPEN OK '{}' -> '{}'",
                raw_name,
                linux_path.display()
            );
        }
    }

    let h = alloc_handle(NtObject::File {
        file: Some(file),
        path: linux_path,
        is_dir: false,
        dir_entries: Vec::new(),
        dir_cursor: 0,
        dir_scanned: false,
    });
    if !out_handle.is_null() {
        unsafe { *out_handle = h };
    }
    write_iosb(iosb, STATUS_SUCCESS, if exists { 1 } else { 2 });
    STATUS_SUCCESS
}

fn extract_named_pipe_leaf(raw_name: &str) -> Option<&str> {
    for pfx in [
        "\\??\\pipe\\",
        "\\dosdevices\\pipe\\",
        "\\global??\\pipe\\",
        "\\device\\namedpipe\\",
        "\\\\.\\pipe\\",
    ] {
        if raw_name.len() > pfx.len()
            && raw_name
                .as_bytes()
                .get(..pfx.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(pfx.as_bytes()))
        {
            let rest = &raw_name[pfx.len()..];
            if !rest.is_empty() {
                return Some(rest);
            }
        }
    }
    None
}

fn named_pipe_socket_path(raw_name: &str) -> Option<PathBuf> {
    let rest = extract_named_pipe_leaf(raw_name)?.to_ascii_lowercase();
    let mut path = String::from("/tmp/gb_ntpipe_");
    for ch in rest.chars().take(80) {
        path.push(
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                ch
            } else {
                '_'
            },
        );
    }
    Some(PathBuf::from(path))
}

fn nt_create_named_pipe_file(args: &[u64; 11]) -> i32 {
    let out_handle = args[0] as *mut u64;
    let oa = args[2] as *const ObjectAttributes;
    let iosb = args[3] as *mut IoStatusBlock;
    let (root_h, raw_name) = read_obj_attr_path(oa);
    let mut orig_pipe_name: Option<String> = None;
    let sock_path = if raw_name.is_empty() {
        let seq = NEXT_REMOTE_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!("/tmp/gb_ntpipe_anon_{}_{seq}", unsafe { getpid() }))
    } else if let Some(p) = named_pipe_socket_path(&raw_name) {
        orig_pipe_name = extract_named_pipe_leaf(&raw_name).map(|s| s.to_string());
        p
    } else {
        let is_npfs_root = root_h != 0
            && with_nt(|st| {
                matches!(
                    st.handles.get(&root_h),
                    Some(NtObject::NamedPipeRoot { .. })
                )
            });
        if is_npfs_root {
            let leaf = raw_name.trim_start_matches('\\');
            if !leaf.is_empty() {
                orig_pipe_name = Some(leaf.to_string());
            }
            named_pipe_socket_path(&format!("\\Device\\NamedPipe\\{leaf}")).unwrap_or_else(|| {
                let seq = NEXT_REMOTE_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
                PathBuf::from(format!("/tmp/gb_ntpipe_anon_{}_{seq}", unsafe { getpid() }))
            })
        } else {
            let seq = NEXT_REMOTE_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
            PathBuf::from(format!("/tmp/gb_ntpipe_anon_{}_{seq}", unsafe { getpid() }))
        }
    };
    if let Some(orig) = orig_pipe_name
        && let Some(fname) = sock_path.file_name().and_then(|s| s.to_str())
        && let Some(suffix) = fname.strip_prefix("gb_ntpipe_")
    {
        let _ = std::fs::write(format!("/tmp/gb_ntpipe_name_{suffix}"), orig.as_bytes());
    }
    let create_options = args[6] as u32;
    let named_pipe_type = args[7] as u32;
    let read_mode = args[8] as u32;
    let completion_mode = args[9] as u32;
    let is_message_type = named_pipe_type != 0;
    // Multi-instance Windows NPFS semantics: multiple CreateNamedPipe calls for the
    // same pipe name share a single underlying listening endpoint so a second instance
    // never unlinks/steals the socket from an instance already waiting in ConnectNamedPipe.
    let existing_listener =
        with_nt(|st| st.pipe_listeners.get(&sock_path).and_then(|w| w.upgrade()));
    let listener = if let Some(l) = existing_listener {
        l
    } else {
        let _ = std::fs::remove_file(&sock_path);
        let Ok(l) = UnixPipeListener::bind(&sock_path, is_message_type) else {
            write_iosb(iosb, STATUS_ACCESS_DENIED, 0);
            return STATUS_ACCESS_DENIED;
        };
        let arc_l = Arc::new(l);
        with_nt(|st| {
            st.pipe_listeners
                .insert(sock_path.clone(), Arc::downgrade(&arc_l));
        });
        arc_l
    };
    let overlapped = (create_options & 0x30) == 0;
    let h = alloc_handle(NtObject::NamedPipeServer {
        listener,
        stream: Arc::new(Mutex::new(None)),
        path: sock_path.clone(),
        overlapped,
    });
    with_nt(|st| {
        st.pipe_modes.insert(h, (read_mode, completion_mode));
        if is_message_type {
            st.pipe_msg_rem.insert(h, Arc::new(Mutex::new(Vec::new())));
        }
    });
    if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
        eprintln!(
            "[gbexec-pipe] CREATE '{}' -> '{}' h={h:#x} type={named_pipe_type} read_mode={read_mode} comp_mode={completion_mode} ovl={overlapped}",
            raw_name,
            sock_path.display()
        );
    }
    if !out_handle.is_null() {
        unsafe { *out_handle = h };
    }
    write_iosb(iosb, STATUS_SUCCESS, 2); // FILE_CREATED
    STATUS_SUCCESS
}

fn fire_wait_packets(h: u64) {
    let assocs = with_nt(|st| st.event_wait_packets.remove(&h).unwrap_or_default());
    for a in assocs {
        post_iocp_and_wake(&a.iocp, (a.key_ctx, a.apc_ctx, a.status, a.info));
    }
}

fn signal_nt_event_handle(ev_h: u64) {
    if ev_h == 0 {
        return;
    }
    if kernel_sync::is_kernel_handle(ev_h) {
        kernel_sync::set_event(ev_h);
        fire_wait_packets(ev_h);
        return;
    }
    let ev_opt = with_nt(|st| match st.handles.get(&ev_h) {
        Some(NtObject::Event {
            state,
            manual_reset,
            shm_ptr,
        }) => Some((Arc::clone(state), *manual_reset, *shm_ptr)),
        _ => None,
    });
    if let Some((state, manual, shm_ptr)) = ev_opt {
        if shm_ptr != 0 {
            shm_event_set(shm_ptr);
        } else if let Ok(mut g) = state.0.lock() {
            *g = true;
            if manual {
                state.1.notify_all();
            } else {
                state.1.notify_one();
            }
        }
    }
}

fn fd_has_input_now(fd: i32) -> bool {
    const SYS_POLL: i64 = 7;
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let mut pfd = PollFd {
        fd,
        events: 0x0001, // POLLIN
        revents: 0,
    };
    let rc = unsafe { syscall(SYS_POLL, &mut pfd as *mut PollFd as i64, 1i64, 0i64) };
    rc > 0 && (pfd.revents & 0x0019) != 0 // POLLIN | POLLERR | POLLHUP
}

fn nt_read_file(args: &[u64; 11]) -> i32 {
    const STATUS_PENDING: i32 = 0x0000_0103;
    let h = args[0];
    ensure_remote_handle_imported(h);
    let ev_h = args[1];
    let apc_routine = args[2];
    let apc_ctx = args[3];
    let iosb = args[4] as *mut IoStatusBlock;
    let buf = args[5] as *mut u8;
    let len = (args[6] as u32) as usize;
    let byte_off_ptr = args[7] as *const i64;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if matches_std_handle(h, GB_STD_INPUT_HANDLE) || h == NT_STDIN_HANDLE {
        let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        let n = std::io::stdin().read(slice).unwrap_or(0);
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    const STATUS_PIPE_BROKEN: i32 = 0xC000_014Bu32 as i32;
    let iocp_opt = with_nt(|st| st.file_iocps.get(&h).cloned());
    let iocp_modes = with_nt(|st| st.file_iocp_modes.get(&h).copied().unwrap_or(0));
    let drv_dev_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::DriverDevice {
            device_name,
            file_id,
            overlapped,
        }) => Some((device_name.clone(), **file_id, *overlapped)),
        _ => None,
    });
    if let Some((dev_name, file_id, overlapped)) = drv_dev_opt {
        if overlapped && (ev_h != 0 || iocp_opt.is_some()) {
            if ev_h != 0 {
                reset_event(ev_h);
            }
            write_iosb(iosb, STATUS_PENDING, 0);
            let iosb_addr = iosb as usize;
            let buf_addr = buf as usize;
            if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                eprintln!(
                    "[gbexec-drv] ASYNC READ '{}' fid={} len={} ev={:#x} iocp={}",
                    dev_name,
                    file_id,
                    len,
                    ev_h,
                    iocp_opt.is_some()
                );
            }
            let _ = std::thread::Builder::new()
                .name("gb-drv-read".into())
                .spawn(move || {
                    let (st_v, n) = invoke_glassbone_driver_irp(
                        &dev_name,
                        GB_IRP_OP_READ,
                        file_id,
                        0,
                        buf_addr as *const u8,
                        len,
                        buf_addr as *mut u8,
                        len,
                    );
                    if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                        eprintln!(
                            "[gbexec-drv] ASYNC READ DONE '{}' fid={} len={} -> st={:#x} n={}",
                            dev_name, file_id, len, st_v as u32, n
                        );
                    }
                    write_iosb(iosb_addr as *mut IoStatusBlock, st_v, n);
                    signal_nt_event_handle(ev_h);
                    if st_v >= 0
                        && let Some((iocp, key)) = iocp_opt
                        && apc_ctx != 0
                    {
                        post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, n));
                    }
                });
            return STATUS_PENDING;
        }
        let (st_v, n) = invoke_glassbone_driver_irp(
            &dev_name,
            GB_IRP_OP_READ,
            file_id,
            0,
            buf as *const u8,
            len,
            buf,
            len,
        );
        if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
            eprintln!(
                "[gbexec-drv] READ '{}' fid={} len={} ovl={} ev={:#x} -> st={:#x} n={}",
                dev_name, file_id, len, overlapped, ev_h, st_v as u32, n
            );
        }
        write_iosb(iosb, st_v, n);
        signal_nt_event_handle(ev_h);
        if st_v >= 0 {
            if let Some((iocp, key)) = iocp_opt
                && apc_ctx != 0
                && (iocp_modes & 1) == 0
            {
                post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, n));
            } else if apc_routine != 0 {
                let cur_tid = crate::runtime::current_win_tid();
                queue_user_apc(
                    cur_tid,
                    UserApc {
                        routine: apc_routine,
                        arg1: apc_ctx,
                        arg2: iosb as u64,
                        arg3: 0,
                    },
                );
            }
        }
        return st_v;
    }
    let pipe_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::NamedPipeServer {
            listener,
            stream,
            overlapped,
            ..
        }) => Some((Arc::clone(listener), Arc::clone(stream), *overlapped)),
        _ => None,
    });
    let is_file_overlapped = with_nt(|st| st.overlapped_files.contains(&h));
    let is_overlapped = pipe_opt.as_ref().is_some_and(|(_, _, ovl)| *ovl) || is_file_overlapped;
    let is_pipe = pipe_opt.is_some()
        || with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::File { file, path, .. }) => {
                let p = path.to_string_lossy();
                p.contains("gb_ntpipe_")
                    || p.contains("gb_pipe_")
                    || file.as_ref().is_some_and(|f| {
                        f.metadata().ok().is_some_and(|m| {
                            let ft = m.mode() & 0o170000;
                            ft == 0o140000 || ft == 0o010000
                        })
                    })
            }
            _ => false,
        });
    let use_async = iocp_opt.is_some() || (is_overlapped && is_pipe);
    if use_async {
        if ev_h != 0 {
            reset_event(ev_h);
        }
        reset_file_object_event(h);
    }
    let caller_tid = if apc_routine != 0 {
        crate::runtime::current_win_tid()
    } else {
        0
    };
    let eof_status = if is_pipe {
        STATUS_PIPE_BROKEN
    } else {
        STATUS_END_OF_FILE
    };
    let (pipe_read_mode, pipe_comp_mode, pipe_rem_opt) = with_nt(|st| {
        let (rm, cm) = st.pipe_modes.get(&h).copied().unwrap_or((0, 0));
        let rem = st.pipe_msg_rem.get(&h).cloned();
        (rm, cm, rem)
    });
    let dup_fd = if let Some((listener, stream_slot, _)) = pipe_opt {
        let mut g = stream_slot.lock().unwrap();
        if g.is_none() {
            let accept_res = if use_async {
                listener.accept_nonblocking()
            } else {
                listener.accept_blocking()
            };
            if let Ok(accepted) = accept_res {
                *g = Some(accepted);
            } else {
                if use_async {
                    drop(g);
                    // Async accept + read on NamedPipeServer via single epoll reactor
                    let listener_fd = unsafe { syscall(SYS_DUP, listener.as_raw_fd()) as i32 };
                    if listener_fd < 0 {
                        return STATUS_INVALID_HANDLE;
                    }
                    let (iocp_q, key) = match iocp_opt {
                        Some((q, k)) => (Some(q), k),
                        None => (None, 0),
                    };
                    write_iosb(iosb, STATUS_PENDING, 0);
                    IocpAsyncReactor::global().submit(PendingAsyncOp {
                        token: 0,
                        handle: h,
                        iocp: iocp_q,
                        key,
                        apc_ctx,
                        apc_routine,
                        caller_tid,
                        ev_h,
                        iosb_addr: iosb as usize,
                        buf_addr: buf as usize,
                        len,
                        kind: PendingAsyncKind::AcceptAndRead {
                            listener,
                            stream_slot,
                            listener_fd,
                            eof_status,
                            pipe_rem: pipe_rem_opt.clone(),
                            pipe_read_mode,
                        },
                    });
                    return STATUS_PENDING;
                }
                return STATUS_INVALID_HANDLE;
            }
        }
        g.as_ref()
            .map(|f| unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 })
            .unwrap_or(-1)
    } else {
        with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::File { file: Some(f), .. }) => unsafe {
                syscall(SYS_DUP, f.as_raw_fd()) as i32
            },
            _ => -1,
        })
    };
    if dup_fd < 0 {
        return STATUS_INVALID_HANDLE;
    }

    let is_seq_pipe = is_pipe && is_seqpacket_socket(dup_fd);
    let seq_rem_slot = if is_seq_pipe {
        Some(pipe_rem_opt.unwrap_or_else(|| {
            with_nt(|st| {
                Arc::clone(
                    st.pipe_msg_rem
                        .entry(h)
                        .or_insert_with(|| Arc::new(Mutex::new(Vec::new()))),
                )
            })
        }))
    } else {
        None
    };
    let has_buffered_rem = seq_rem_slot
        .as_ref()
        .is_some_and(|r| r.lock().is_ok_and(|v| !v.is_empty()));

    // If bound to an IOCP or opened overlapped on a pipe/socket and no data is immediately
    // readable, perform true NT async I/O via our single epoll reactor (zero per-read OS threads).
    if use_async {
        if !has_buffered_rem && !fd_has_input_now(dup_fd) {
            let (iocp_q, key) = match iocp_opt {
                Some((q, k)) => (Some(q), k),
                None => (None, 0),
            };
            if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() && is_pipe {
                eprintln!(
                    "[gbexec-pipe] ASYNC READ PENDING pid={} h={h:#x} len={len} ev={ev_h:#x}",
                    std::process::id()
                );
            }
            write_iosb(iosb, STATUS_PENDING, 0);
            IocpAsyncReactor::global().submit(PendingAsyncOp {
                token: 0,
                handle: h,
                iocp: iocp_q,
                key,
                apc_ctx,
                apc_routine,
                caller_tid,
                ev_h,
                iosb_addr: iosb as usize,
                buf_addr: buf as usize,
                len,
                kind: PendingAsyncKind::Read {
                    dup_fd,
                    eof_status,
                    pipe_rem: seq_rem_slot,
                    pipe_read_mode,
                },
            });
            return STATUS_PENDING;
        }
        let (st_v, n) = if let Some(ref rem_slot) = seq_rem_slot {
            let res =
                read_seqpacket_pipe(dup_fd, rem_slot, pipe_read_mode, true, buf, len, eof_status);
            unsafe { syscall(SYS_CLOSE, dup_fd) };
            let pair = res.unwrap_or((eof_status, 0));
            if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                eprintln!(
                    "[gbexec-pipe] READ(imm) pid={} h={h:#x} len={len} -> st={:#x} n={}",
                    std::process::id(),
                    pair.0 as u32,
                    pair.1
                );
            }
            pair
        } else {
            let mut f = unsafe { File::from_raw_fd(dup_fd) };
            let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
            let res = if !byte_off_ptr.is_null() {
                let off = unsafe { *byte_off_ptr };
                if off >= 0 {
                    match f.read_at(slice, off as u64) {
                        Err(e) if e.raw_os_error() == Some(29) => f.read(slice), // ESPIPE
                        other => other,
                    }
                } else {
                    f.read(slice)
                }
            } else {
                f.read(slice)
            };
            match res {
                Ok(0) if len > 0 => (eof_status, 0),
                Ok(n) => (STATUS_SUCCESS, n),
                Err(_) => (eof_status, 0),
            }
        };
        write_iosb(iosb, st_v, n);
        signal_file_object_event(h);
        if st_v >= 0 || st_v == STATUS_BUFFER_OVERFLOW {
            signal_nt_event_handle(ev_h);
            // Windows NT contract: synchronous failure NEVER posts to IOCP; synchronous success
            // (and STATUS_BUFFER_OVERFLOW warning) posts unless FILE_SKIP_COMPLETION_PORT_ON_SUCCESS.
            if let Some((iocp, key)) = iocp_opt {
                if apc_ctx != 0 && (iocp_modes & 1) == 0 {
                    post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, n));
                }
            } else if apc_routine != 0 && caller_tid != 0 {
                queue_user_apc(
                    caller_tid,
                    UserApc {
                        routine: apc_routine,
                        arg1: apc_ctx,
                        arg2: iosb as u64,
                        arg3: 0,
                    },
                );
            }
        }
        return st_v;
    }

    // Synchronous read WITHOUT holding the global NT_STATE lock!
    let (st_v, n) = if let Some(ref rem_slot) = seq_rem_slot {
        let nowait = pipe_comp_mode != 0;
        let res = read_seqpacket_pipe(
            dup_fd,
            rem_slot,
            pipe_read_mode,
            nowait,
            buf,
            len,
            eof_status,
        );
        unsafe { syscall(SYS_CLOSE, dup_fd) };
        let (st_v, n) = match res {
            Ok(pair) => pair,
            Err(_) => (0xC000_00D9u32 as i32, 0), // STATUS_PIPE_EMPTY
        };
        if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
            eprintln!(
                "[gbexec-pipe] READ pid={} h={h:#x} len={len} -> st={:#x} n={n}",
                std::process::id(),
                st_v as u32
            );
        }
        (st_v, n)
    } else {
        let mut f = unsafe { File::from_raw_fd(dup_fd) };
        let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        let res = if !byte_off_ptr.is_null() {
            let off = unsafe { *byte_off_ptr };
            if off >= 0 {
                match f.read_at(slice, off as u64) {
                    Err(e) if e.raw_os_error() == Some(29) => f.read(slice), // ESPIPE
                    other => other,
                }
            } else {
                f.read(slice)
            }
        } else {
            f.read(slice)
        };
        match res {
            Ok(0) if len > 0 => (eof_status, 0),
            Ok(n) => (STATUS_SUCCESS, n),
            Err(_) => (eof_status, 0),
        }
    };
    write_iosb(iosb, st_v, n);
    signal_nt_event_handle(ev_h);
    if (st_v >= 0 || st_v == STATUS_BUFFER_OVERFLOW) && apc_routine != 0 {
        let cur_tid = crate::runtime::current_win_tid();
        queue_user_apc(
            cur_tid,
            UserApc {
                routine: apc_routine,
                arg1: apc_ctx,
                arg2: iosb as u64,
                arg3: 0,
            },
        );
    }
    st_v
}

fn nt_write_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    ensure_remote_handle_imported(h);
    let ev_h = args[1];
    let apc_routine = args[2];
    let apc_ctx = args[3];
    let iosb = args[4] as *mut IoStatusBlock;
    let buf = args[5] as *const u8;
    let len = (args[6] as u32) as usize;
    let byte_off_ptr = args[7] as *const i64;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    if matches_std_handle(h, GB_STD_OUTPUT_HANDLE) || h == NT_STDOUT_HANDLE {
        let n = std::io::stdout().write(slice).unwrap_or(0);
        let _ = std::io::stdout().flush();
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    if matches_std_handle(h, GB_STD_ERROR_HANDLE) || h == NT_STDERR_HANDLE {
        let n = std::io::stderr().write(slice).unwrap_or(0);
        let _ = std::io::stderr().flush();
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    let iocp_opt = with_nt(|st| st.file_iocps.get(&h).cloned());
    let drv_dev_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::DriverDevice {
            device_name,
            file_id,
            overlapped,
        }) => Some((device_name.clone(), **file_id, *overlapped)),
        _ => None,
    });
    if let Some((dev_name, file_id, overlapped)) = drv_dev_opt {
        let (st_v, n) = invoke_glassbone_driver_irp(
            &dev_name,
            GB_IRP_OP_WRITE,
            file_id,
            0,
            buf,
            len,
            ptr::null_mut(),
            0,
        );
        if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
            eprintln!(
                "[gbexec-drv] WRITE '{}' fid={} len={} ovl={} ev={:#x} -> st={:#x} n={}",
                dev_name, file_id, len, overlapped, ev_h, st_v as u32, n
            );
        }
        let iocp_modes = with_nt(|st| st.file_iocp_modes.get(&h).copied().unwrap_or(0));
        write_iosb(iosb, st_v, n);
        signal_nt_event_handle(ev_h);
        if st_v >= 0 {
            if let Some((iocp, key)) = iocp_opt
                && apc_ctx != 0
                && (iocp_modes & 1) == 0
            {
                post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, n));
            } else if apc_routine != 0 {
                let cur_tid = crate::runtime::current_win_tid();
                queue_user_apc(
                    cur_tid,
                    UserApc {
                        routine: apc_routine,
                        arg1: apc_ctx,
                        arg2: iosb as u64,
                        arg3: 0,
                    },
                );
            }
        }
        return st_v;
    }
    let pipe_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::NamedPipeServer {
            listener, stream, ..
        }) => Some((Arc::clone(listener), Arc::clone(stream))),
        _ => None,
    });
    let dup_fd = if let Some((listener, stream_slot)) = pipe_opt {
        let mut g = stream_slot.lock().unwrap();
        if g.is_none()
            && let Ok(accepted) = listener.accept_blocking()
        {
            *g = Some(accepted);
        }
        g.as_ref()
            .map(|f| unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 })
            .unwrap_or(-1)
    } else {
        with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::File { file: Some(f), .. }) => unsafe {
                syscall(SYS_DUP, f.as_raw_fd()) as i32
            },
            _ => -1,
        })
    };
    if dup_fd < 0 {
        return STATUS_INVALID_HANDLE;
    }
    let mut f = unsafe { File::from_raw_fd(dup_fd) };
    let (st_v, n) = if is_seqpacket_socket(f.as_raw_fd()) {
        const SYS_SENDTO: i64 = 44;
        const MSG_NOSIGNAL: i64 = 0x4000;
        let rc = loop {
            let r = unsafe {
                syscall(
                    SYS_SENDTO,
                    f.as_raw_fd() as i64,
                    buf as i64,
                    len as i64,
                    MSG_NOSIGNAL,
                    0i64,
                    0i64,
                )
            };
            if r < 0 && last_errno() == 4 {
                continue;
            }
            break r;
        };
        let (st_v, n) = if rc >= 0 {
            (STATUS_SUCCESS, rc as usize)
        } else if matches!(last_errno(), 32 | 104) {
            (STATUS_PIPE_BROKEN, 0)
        } else {
            (STATUS_ACCESS_DENIED, 0)
        };
        if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
            eprintln!(
                "[gbexec-pipe] WRITE pid={} h={h:#x} len={len} -> st={:#x} n={n}",
                std::process::id(),
                st_v as u32
            );
        }
        (st_v, n)
    } else {
        let res = if !byte_off_ptr.is_null() {
            let off = unsafe { *byte_off_ptr };
            if off >= 0 {
                match f.write_at(slice, off as u64) {
                    Err(e) if e.raw_os_error() == Some(29) => f.write(slice), // ESPIPE
                    other => other,
                }
            } else if off == -1 {
                let _ = f.seek(SeekFrom::End(0));
                f.write(slice)
            } else {
                f.write(slice)
            }
        } else {
            f.write(slice)
        };
        match res {
            Ok(n) => (STATUS_SUCCESS, n),
            Err(e) if matches!(e.raw_os_error(), Some(32) | Some(104)) => (STATUS_PIPE_BROKEN, 0),
            Err(_) => (STATUS_ACCESS_DENIED, 0),
        }
    };
    let iocp_modes = with_nt(|st| st.file_iocp_modes.get(&h).copied().unwrap_or(0));
    write_iosb(iosb, st_v, n);
    signal_nt_event_handle(ev_h);
    if st_v >= 0
        && let Some((iocp, key)) = iocp_opt
        && apc_ctx != 0
        && (iocp_modes & 1) == 0
    {
        post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, n));
    } else if st_v >= 0 && apc_routine != 0 {
        let cur_tid = crate::runtime::current_win_tid();
        queue_user_apc(
            cur_tid,
            UserApc {
                routine: apc_routine,
                arg1: apc_ctx,
                arg2: iosb as u64,
                arg3: 0,
            },
        );
    }
    st_v
}

fn nt_query_information_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    ensure_remote_handle_imported(h);
    let iosb = args[1] as *mut IoStatusBlock;
    let buf = args[2] as *mut u8;
    let len = (args[3] as u32) as usize;
    let class = args[4] as u32;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    with_nt(|st| {
        let pipe_info_opt = match st.handles.get(&h) {
            Some(NtObject::NamedPipeServer { listener, .. }) => {
                Some((true, listener.is_message_type()))
            }
            Some(NtObject::File { file, path, .. })
                if matches!(class, 23 | 24)
                    && (path.to_string_lossy().contains("gb_ntpipe_")
                        || path.to_string_lossy().contains("gb_pipe_")) =>
            {
                let is_msg = file
                    .as_ref()
                    .is_some_and(|f| is_seqpacket_socket(f.as_raw_fd()));
                Some((false, is_msg))
            }
            _ => None,
        };
        if let Some((is_server, is_msg_type)) = pipe_info_opt {
            let (read_mode, comp_mode) = st.pipe_modes.get(&h).copied().unwrap_or((0, 0));
            unsafe { ptr::write_bytes(buf, 0, len) };
            let out_n = match class {
                23 if len >= 8 => {
                    // FilePipeInformation: +0 ReadMode, +4 CompletionMode
                    unsafe {
                        ptr::copy_nonoverlapping(read_mode.to_le_bytes().as_ptr(), buf, 4);
                        ptr::copy_nonoverlapping(comp_mode.to_le_bytes().as_ptr(), buf.add(4), 4);
                    }
                    8
                }
                24 if len >= 40 => {
                    // FilePipeLocalInformation:
                    // +0 NamedPipeType (0=byte, 1=message)
                    // +4 NamedPipeConfiguration (2=full-duplex)
                    // +8 MaximumInstances (255), +12 CurrentInstances (1)
                    // +16 InboundQuota (65536), +20 ReadDataAvailable
                    // +24 OutboundQuota (65536), +28 WriteQuotaAvailable (65536)
                    // +32 NamedPipeState (3=connected), +36 NamedPipeEnd (0=client, 1=server)
                    unsafe {
                        ptr::copy_nonoverlapping(
                            u32::from(is_msg_type).to_le_bytes().as_ptr(),
                            buf,
                            4,
                        );
                        ptr::copy_nonoverlapping(2u32.to_le_bytes().as_ptr(), buf.add(4), 4);
                        ptr::copy_nonoverlapping(255u32.to_le_bytes().as_ptr(), buf.add(8), 4);
                        ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(12), 4);
                        ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), buf.add(16), 4);
                        ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), buf.add(24), 4);
                        ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), buf.add(28), 4);
                        ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), buf.add(32), 4);
                        ptr::copy_nonoverlapping(
                            u32::from(is_server).to_le_bytes().as_ptr(),
                            buf.add(36),
                            4,
                        );
                    }
                    40
                }
                _ => len.min(24),
            };
            write_iosb(iosb, STATUS_SUCCESS, out_n);
            return STATUS_SUCCESS;
        }
        let Some(NtObject::File {
            file, path, is_dir, ..
        }) = st.handles.get_mut(&h)
        else {
            return STATUS_INVALID_HANDLE;
        };
        let meta = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .or_else(|| std::fs::metadata(&*path).ok());
        let file_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta
            .as_ref()
            .map(|m| unix_secs_to_filetime(m.mtime()))
            .unwrap_or_else(current_filetime);
        let attrs: u32 = if *is_dir { 0x10 } else { 0x80 };

        unsafe { ptr::write_bytes(buf, 0, len) };
        match class {
            4 => {
                // FileBasicInformation (40 bytes)
                if len < 40 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf, 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(32), 4);
                }
                write_iosb(iosb, STATUS_SUCCESS, 40);
                STATUS_SUCCESS
            }
            5 => {
                // FileStandardInformation (24 bytes)
                if len < 24 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let alloc = (file_size + 4095) & !4095;
                unsafe {
                    ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf, 8);
                    ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(8), 8);
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(16), 4);
                    *buf.add(21) = u8::from(*is_dir);
                }
                write_iosb(iosb, STATUS_SUCCESS, 24);
                STATUS_SUCCESS
            }
            6 => {
                // FileInternalInformation (8 bytes: inode)
                if len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let ino = meta.as_ref().map(|m| m.ino()).unwrap_or(1);
                unsafe { ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf, 8) };
                write_iosb(iosb, STATUS_SUCCESS, 8);
                STATUS_SUCCESS
            }
            18 => {
                // FileAllInformation: Basic(40) + Standard(24) + Internal(8) + Ea(4) + Access(4)
                // + Position(8) + Mode(4) + Alignment(4) + Name(4 + bytes) = 100 + name_bytes
                if len < 96 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let alloc = (file_size + 4095) & !4095;
                let ino = meta.as_ref().map(|m| m.ino()).unwrap_or(1);
                let pos = file
                    .as_mut()
                    .and_then(|f| f.stream_position().ok())
                    .unwrap_or(0);
                unsafe {
                    // FILE_BASIC_INFORMATION @ 0x00
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf, 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(32), 4);
                    // FILE_STANDARD_INFORMATION @ 0x28 (40)
                    ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(40), 8);
                    ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(48), 8);
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(56), 4);
                    *buf.add(61) = u8::from(*is_dir);
                    // FILE_INTERNAL_INFORMATION @ 0x40 (64)
                    ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf.add(64), 8);
                    // FILE_POSITION_INFORMATION @ 0x50 (80)
                    ptr::copy_nonoverlapping(pos.to_le_bytes().as_ptr(), buf.add(80), 8);
                }
                let mut written = 96usize;
                if len >= 100 {
                    let s = format!(
                        "\\{}",
                        path.to_string_lossy()
                            .trim_start_matches('/')
                            .replace('/', "\\")
                    );
                    let units: Vec<u16> = s.encode_utf16().collect();
                    let byte_len = (units.len() * 2) as u32;
                    unsafe {
                        ptr::copy_nonoverlapping(byte_len.to_le_bytes().as_ptr(), buf.add(96), 4);
                    }
                    let max_u = (len - 100) / 2;
                    let copy_u = units.len().min(max_u);
                    for (i, &u) in units[..copy_u].iter().enumerate() {
                        unsafe {
                            ptr::copy_nonoverlapping(
                                u.to_le_bytes().as_ptr(),
                                buf.add(100 + i * 2),
                                2,
                            );
                        }
                    }
                    written = 100 + copy_u * 2;
                    if copy_u < units.len() {
                        write_iosb(iosb, STATUS_BUFFER_OVERFLOW, written);
                        return STATUS_BUFFER_OVERFLOW;
                    }
                }
                write_iosb(iosb, STATUS_SUCCESS, written);
                STATUS_SUCCESS
            }
            68 => {
                // FileStatInformation (72 bytes)
                if len < 72 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let alloc = (file_size + 4095) & !4095;
                let ino = meta.as_ref().map(|m| m.ino()).unwrap_or(1);
                unsafe {
                    ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf, 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(32), 8);
                    ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(40), 8);
                    ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(48), 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(56), 4);
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(64), 4);
                }
                write_iosb(iosb, STATUS_SUCCESS, 72);
                STATUS_SUCCESS
            }
            14 => {
                // FilePositionInformation (8 bytes)
                if len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let pos = file
                    .as_mut()
                    .and_then(|f| f.stream_position().ok())
                    .unwrap_or(0);
                unsafe { ptr::copy_nonoverlapping(pos.to_le_bytes().as_ptr(), buf, 8) };
                write_iosb(iosb, STATUS_SUCCESS, 8);
                STATUS_SUCCESS
            }
            9 => {
                // FileNameInformation
                let s = format!(
                    "\\{}",
                    path.to_string_lossy()
                        .trim_start_matches('/')
                        .replace('/', "\\")
                );
                let units: Vec<u16> = s.encode_utf16().collect();
                let byte_len = (units.len() * 2) as u32;
                if len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe { ptr::copy_nonoverlapping(byte_len.to_le_bytes().as_ptr(), buf, 4) };
                let max_u = (len - 4) / 2;
                let copy_u = units.len().min(max_u);
                for (i, &u) in units[..copy_u].iter().enumerate() {
                    unsafe {
                        ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), buf.add(4 + i * 2), 2);
                    }
                }
                let st_code = if copy_u < units.len() {
                    STATUS_BUFFER_OVERFLOW
                } else {
                    STATUS_SUCCESS
                };
                write_iosb(iosb, st_code, 4 + copy_u * 2);
                st_code
            }
            34 => {
                // FileNetworkOpenInformation (56 bytes)
                if len < 56 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let alloc = (file_size + 4095) & !4095;
                unsafe {
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf, 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                    ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(32), 8);
                    ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(40), 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(48), 4);
                }
                write_iosb(iosb, STATUS_SUCCESS, 56);
                STATUS_SUCCESS
            }
            35 => {
                // FileAttributeTagInformation (8 bytes)
                if len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe { ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf, 4) };
                write_iosb(iosb, STATUS_SUCCESS, 8);
                STATUS_SUCCESS
            }
            _ => {
                write_iosb(iosb, STATUS_SUCCESS, len.min(8));
                STATUS_SUCCESS
            }
        }
    })
}

fn nt_set_information_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    ensure_remote_handle_imported(h);
    let iosb = args[1] as *mut IoStatusBlock;
    let buf = args[2] as *const u8;
    let len = (args[3] as u32) as usize;
    let class = args[4] as u32;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if class == 23 && len >= 8 {
        // FilePipeInformation (23): +0 ReadMode (0=BYTE, 1=MESSAGE), +4 CompletionMode (0=QUEUE, 1=COMPLETE)
        let read_mode = unsafe { ptr::read_unaligned(buf as *const u32) };
        let comp_mode = unsafe { ptr::read_unaligned(buf.add(4) as *const u32) };
        with_nt(|st| {
            st.pipe_modes.insert(h, (read_mode, comp_mode));
        });
        if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
            eprintln!(
                "[gbexec-pipe] SET FilePipeInformation(h={h:#x}, read_mode={read_mode}, comp_mode={comp_mode})"
            );
        }
        write_iosb(iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    if class == 41 && len >= 1 {
        // FileIoCompletionNotificationInformation (41):
        // bit 0 = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
        let flags = unsafe { *buf };
        with_nt(|st| {
            st.file_iocp_modes.insert(h, flags);
        });
        write_iosb(iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    if (class == 30 || class == 61) && len >= 16 {
        // FileCompletionInformation (30) / FileReplaceCompletionInformation (61):
        // +0x00 HANDLE Port, +0x08 PVOID Key
        let mut port_b = [0u8; 8];
        let mut key_b = [0u8; 8];
        unsafe {
            ptr::copy_nonoverlapping(buf, port_b.as_mut_ptr(), 8);
            ptr::copy_nonoverlapping(buf.add(8), key_b.as_mut_ptr(), 8);
        }
        let port_h = u64::from_le_bytes(port_b);
        let key = u64::from_le_bytes(key_b);
        let iocp_q = if port_h == 0 {
            None
        } else {
            lookup_iocp_handle(port_h)
        };
        with_nt(|st| {
            if port_h == 0 {
                st.file_iocps.remove(&h);
            } else if let Some(q) = iocp_q {
                st.file_iocps.insert(h, (q, key));
            }
        });
        write_iosb(iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    if class == 10 || class == 65 {
        // FileRenameInformation / FileRenameInformationEx:
        // +0x00 ReplaceIfExists/Flags, +0x08 RootDirectory, +0x10 FileNameLength (bytes), +0x14 FileName[]
        if len < 20 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let mut root_b = [0u8; 8];
        let mut nlen_b = [0u8; 4];
        unsafe {
            ptr::copy_nonoverlapping(buf.add(8), root_b.as_mut_ptr(), 8);
            ptr::copy_nonoverlapping(buf.add(16), nlen_b.as_mut_ptr(), 4);
        }
        let root_dir = u64::from_le_bytes(root_b);
        let name_bytes = (u32::from_le_bytes(nlen_b) as usize).min(len.saturating_sub(20));
        let units =
            unsafe { core::slice::from_raw_parts(buf.add(20) as *const u16, name_bytes / 2) };
        let raw_dst = String::from_utf16_lossy(units);
        let dst_path = nt_path_to_linux(root_dir, &raw_dst);
        let src_path = with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::File { path, .. }) => Some(path.clone()),
            _ => None,
        });
        let Some(src) = src_path else {
            return STATUS_INVALID_HANDLE;
        };
        if let Some(parent) = dst_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::rename(&src, &dst_path).is_err() {
            // Cross-device or existing dir fallback: copy + remove
            if std::fs::copy(&src, &dst_path).is_ok() {
                let _ = std::fs::remove_file(&src);
            } else {
                write_iosb(iosb, STATUS_ACCESS_DENIED, 0);
                return STATUS_ACCESS_DENIED;
            }
        }
        with_nt(|st| {
            if let Some(NtObject::File { path, .. }) = st.handles.get_mut(&h) {
                *path = dst_path;
            }
        });
        write_iosb(iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    with_nt(|st| {
        let Some(NtObject::File { file, path, .. }) = st.handles.get_mut(&h) else {
            return STATUS_INVALID_HANDLE;
        };
        match class {
            14 if len >= 8 => {
                // FilePositionInformation
                let pos = unsafe { *(buf as *const u64) };
                if let Some(f) = file.as_mut() {
                    let _ = f.seek(SeekFrom::Start(pos));
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                STATUS_SUCCESS
            }
            20 if len >= 8 => {
                // FileEndOfFileInformation
                let sz = unsafe { *(buf as *const u64) };
                if let Some(f) = file.as_mut() {
                    let _ = f.set_len(sz);
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                STATUS_SUCCESS
            }
            13 if len >= 1 => {
                // FileDispositionInformation
                if unsafe { *buf } != 0 {
                    let _ = std::fs::remove_file(&*path).or_else(|_| std::fs::remove_dir(&*path));
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                STATUS_SUCCESS
            }
            64 if len >= 4 => {
                // FileDispositionInformationEx (bit 0 = FILE_DISPOSITION_DELETE)
                let flags = unsafe { *(buf as *const u32) };
                if (flags & 1) != 0 {
                    let _ = std::fs::remove_file(&*path).or_else(|_| std::fs::remove_dir(&*path));
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                STATUS_SUCCESS
            }
            _ => {
                write_iosb(iosb, STATUS_SUCCESS, 0);
                STATUS_SUCCESS
            }
        }
    })
}

fn stable_volume_serial(vol_path: Option<&PathBuf>) -> u32 {
    static MACHINE_HASH: OnceLock<u32> = OnceLock::new();
    let base = *MACHINE_HASH.get_or_init(|| {
        let mid = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
        let mut h = 0x811c_9dc5u32;
        for b in mid.bytes().filter(|b| !b.is_ascii_whitespace()) {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        if h == 0 { 0x1234_5678 } else { h }
    });
    // Distinguish C:\ (sysroot / drive_c) vs Z:\ (Linux root) deterministically without
    // depending on Linux's boot-order-dependent anonymous st_dev minor numbers.
    let salt: u32 = match vol_path.and_then(|p| p.to_str()) {
        Some(s) if s.contains("glassbone-sysroot") || s.contains("drive_c") => 0x4300_0001,
        _ => 0x5A00_0002,
    };
    base ^ salt
}

fn trace_files_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_TRACE_FILES").is_some())
}

fn trace_files_verbose() -> bool {
    static VERBOSE: OnceLock<bool> = OnceLock::new();
    *VERBOSE.get_or_init(|| std::env::var("GLASSBONE_TRACE_FILES").is_ok_and(|v| v == "2"))
}

fn trace_errors_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_TRACE_ERRORS").is_some())
}

fn nt_query_information_by_name(args: &[u64; 11]) -> i32 {
    let oa = args[0] as *const ObjectAttributes;
    let iosb = args[1] as *mut IoStatusBlock;
    let buf = args[2] as *mut u8;
    let len = (args[3] as u32) as usize;
    let class = args[4] as u32;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (root_h, raw) = read_obj_attr_path(oa);
    let path = nt_path_to_linux(root_h, &raw);
    let Ok(meta) = std::fs::metadata(&path) else {
        write_iosb(iosb, STATUS_OBJECT_NAME_NOT_FOUND, 0);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let mtime = unix_secs_to_filetime(meta.mtime());
    let attrs: u32 = if meta.is_dir() { 0x10 } else { 0x80 };
    let file_size = meta.len();
    let alloc = (file_size + 4095) & !4095;
    let ino = meta.ino();
    match class {
        4 => {
            // FileBasicInformation (40 bytes)
            if len < 40 {
                write_iosb(iosb, STATUS_INFO_LENGTH_MISMATCH, 0);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 40);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf, 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(32), 4);
            }
            write_iosb(iosb, STATUS_SUCCESS, 40);
            STATUS_SUCCESS
        }
        68 => {
            // FileStatInformation (72 bytes)
            if len < 72 {
                write_iosb(iosb, STATUS_INFO_LENGTH_MISMATCH, 0);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 72);
                ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf, 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(32), 8);
                ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(40), 8);
                ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(48), 8);
                ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(56), 4);
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(64), 4);
                ptr::copy_nonoverlapping(0x001F_01FFu32.to_le_bytes().as_ptr(), buf.add(68), 4);
            }
            write_iosb(iosb, STATUS_SUCCESS, 72);
            STATUS_SUCCESS
        }
        70 => {
            // FileStatLxInformation (100 bytes)
            if len < 100 {
                write_iosb(iosb, STATUS_INFO_LENGTH_MISMATCH, 0);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 100);
                ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf, 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(32), 8);
                ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(40), 8);
                ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(48), 8);
                ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(56), 4);
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf.add(64), 4);
                ptr::copy_nonoverlapping(0x001F_01FFu32.to_le_bytes().as_ptr(), buf.add(68), 4);
                ptr::copy_nonoverlapping(meta.uid().to_le_bytes().as_ptr(), buf.add(76), 4);
                ptr::copy_nonoverlapping(meta.gid().to_le_bytes().as_ptr(), buf.add(80), 4);
                ptr::copy_nonoverlapping(meta.mode().to_le_bytes().as_ptr(), buf.add(84), 4);
            }
            write_iosb(iosb, STATUS_SUCCESS, 100);
            STATUS_SUCCESS
        }
        76 => {
            // FileStatBasicInformation (64 bytes)
            if len < 64 {
                write_iosb(iosb, STATUS_INFO_LENGTH_MISMATCH, 0);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 64);
                ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), buf, 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(32), 8);
                ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), buf.add(40), 8);
                ptr::copy_nonoverlapping(file_size.to_le_bytes().as_ptr(), buf.add(48), 8);
                ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(56), 4);
            }
            write_iosb(iosb, STATUS_SUCCESS, 64);
            STATUS_SUCCESS
        }
        _ => {
            write_iosb(iosb, STATUS_INVALID_INFO_CLASS, 0);
            STATUS_INVALID_INFO_CLASS
        }
    }
}

fn nt_query_attributes_file(args: &[u64; 11], full: bool) -> i32 {
    let oa = args[0] as *const ObjectAttributes;
    let out = args[1] as *mut u8;
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (root_h, raw) = read_obj_attr_path(oa);
    let path = nt_path_to_linux(root_h, &raw);
    let meta = std::fs::metadata(&path);
    if trace_files_enabled() {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-file] QATTR '{raw}' (root={root_h:#x}) -> '{}' {}",
            path.display(),
            if meta.is_ok() { "OK" } else { "NOT_FOUND" }
        );
    }
    let Ok(meta) = meta else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let mtime = unix_secs_to_filetime(meta.mtime());
    let attrs: u32 = if meta.is_dir() { 0x10 } else { 0x80 };
    let fsize = meta.len();
    let alloc = (fsize + 4095) & !4095;
    unsafe {
        ptr::write_bytes(out, 0, if full { 56 } else { 40 });
        ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), out.add(16), 8);
        ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), out.add(24), 8);
        if full {
            ptr::copy_nonoverlapping(alloc.to_le_bytes().as_ptr(), out.add(32), 8);
            ptr::copy_nonoverlapping(fsize.to_le_bytes().as_ptr(), out.add(40), 8);
            ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), out.add(48), 4);
        } else {
            ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), out.add(32), 4);
        }
    }
    STATUS_SUCCESS
}

fn win_wildcard_match(pattern: &str, name: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" || pattern == "<\"<" {
        return true;
    }
    let p: Vec<u8> = pattern.to_ascii_lowercase().into_bytes();
    let s: Vec<u8> = name.to_ascii_lowercase().into_bytes();
    let plen = p.len();
    let slen = s.len();
    let last_dot = s.iter().rposition(|&c| c == b'.');

    // Exact Windows NT FsRtlIsNameInExpression / MS-FSA 2.1.4.4 DP matcher:
    //   '*' : 0+ any characters
    //   '?' : any 1 character
    //   '<' (DOS_STAR): 0+ characters, stopping before the final '.' in name
    //   '>' (DOS_QM)  : 1 character != '.', or 0 chars before '.' or at end
    //   '"' (DOS_DOT) : literal '.', or 0 chars before '.' or at end
    let mut next_row = vec![false; slen + 1];
    let mut cur_row = vec![false; slen + 1];
    next_row[slen] = true;

    for i in (0..plen).rev() {
        cur_row.fill(false);
        let pc = p[i];
        for j in (0..=slen).rev() {
            cur_row[j] = match pc {
                b'*' => next_row[j] || (j < slen && cur_row[j + 1]),
                b'<' => {
                    next_row[j]
                        || (j < slen
                            && (s[j] != b'.' || last_dot.is_some_and(|ld| j < ld))
                            && cur_row[j + 1])
                }
                b'"' => {
                    if j == slen {
                        next_row[j]
                    } else if s[j] == b'.' {
                        next_row[j + 1] || next_row[j]
                    } else {
                        false
                    }
                }
                b'>' => {
                    if j == slen || s[j] == b'.' {
                        next_row[j]
                    } else {
                        next_row[j + 1]
                    }
                }
                b'?' => j < slen && next_row[j + 1],
                c => j < slen && s[j] == c && next_row[j + 1],
            };
        }
        core::mem::swap(&mut cur_row, &mut next_row);
    }
    next_row[0]
}

fn nt_query_directory_file(args: &[u64; 11], is_ex: bool) -> i32 {
    let h = args[0];
    let ev_h = args[1];
    let iosb = args[4] as *mut IoStatusBlock;
    let buf = args[5] as *mut u8;
    let len = (args[6] as u32) as usize;
    let class = args[7] as u32;
    let (return_single, restart) = if is_ex {
        let flags = args[8] as u32;
        ((flags & 2) != 0, (flags & 1) != 0)
    } else {
        ((args[8] & 0xFF) != 0, (args[10] & 0xFF) != 0)
    };
    let pattern = read_unicode_string(args[9] as *const UnicodeString).unwrap_or_default();
    if buf.is_null() || len < 16 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let status = with_nt(|st| {
        if let Some(NtObject::NamedPipeRoot {
            dir_entries,
            dir_cursor,
            dir_scanned,
        }) = st.handles.get_mut(&h)
        {
            let first_scan = restart || !*dir_scanned;
            if first_scan {
                dir_entries.clear();
                *dir_cursor = 0;
                *dir_scanned = true;
                if let Ok(rd) = std::fs::read_dir("/tmp") {
                    for ent in rd.flatten() {
                        let ep = ent.path();
                        let Some(fname) = ep.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        let Some(suffix) = fname.strip_prefix("gb_ntpipe_") else {
                            continue;
                        };
                        if suffix.starts_with("anon_") || suffix.starts_with("name_") {
                            continue;
                        }
                        let is_sock =
                            std::fs::metadata(&ep).is_ok_and(|m| (m.mode() & 0o170000) == 0o140000);
                        if !is_sock {
                            continue;
                        }
                        let display_name =
                            std::fs::read_to_string(format!("/tmp/gb_ntpipe_name_{suffix}"))
                                .ok()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| suffix.to_string());
                        if win_wildcard_match(&pattern, &display_name) {
                            dir_entries.push(display_name);
                        }
                    }
                }
                dir_entries.sort();
                if trace_files_enabled() || std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                    eprintln!(
                        "[gbexec-pipe] QDIR NPFS pat='{}' class={} single={} -> {} pipes ({:?})",
                        pattern,
                        class,
                        return_single,
                        dir_entries.len(),
                        &dir_entries[..dir_entries.len().min(8)]
                    );
                }
            }
            if *dir_cursor >= dir_entries.len() {
                let st_code = if first_scan && dir_entries.is_empty() {
                    STATUS_NO_SUCH_FILE
                } else {
                    STATUS_NO_MORE_FILES
                };
                write_iosb(iosb, st_code, 0);
                return st_code;
            }
            let hdr_off = match class {
                1 => 64,
                2 => 68,
                3 => 94,
                12 => 12,
                37 => 104,
                38 => 80,
                60 => 88,
                63 => 114,
                _ => 94,
            };
            let mut offset = 0usize;
            let mut prev_entry_off: Option<usize> = None;
            let mut wrote_any = false;
            let now = current_filetime();
            while *dir_cursor < dir_entries.len() {
                let entry_off = if wrote_any { (offset + 7) & !7 } else { 0 };
                let name = &dir_entries[*dir_cursor];
                let units: Vec<u16> = name.encode_utf16().collect();
                let need = hdr_off + units.len() * 2;
                if entry_off + need > len {
                    if !wrote_any {
                        return STATUS_BUFFER_OVERFLOW;
                    }
                    break;
                }
                if let Some(prev) = prev_entry_off {
                    let delta = (entry_off - prev) as u32;
                    unsafe {
                        ptr::copy_nonoverlapping(delta.to_le_bytes().as_ptr(), buf.add(prev), 4);
                    }
                }
                unsafe {
                    let dst = buf.add(entry_off);
                    ptr::write_bytes(dst, 0, need);
                    if class == 12 {
                        ptr::copy_nonoverlapping(
                            ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                            dst.add(8),
                            4,
                        );
                    } else {
                        ptr::copy_nonoverlapping(now.to_le_bytes().as_ptr(), dst.add(8), 8);
                        ptr::copy_nonoverlapping(now.to_le_bytes().as_ptr(), dst.add(16), 8);
                        ptr::copy_nonoverlapping(now.to_le_bytes().as_ptr(), dst.add(24), 8);
                        ptr::copy_nonoverlapping(now.to_le_bytes().as_ptr(), dst.add(32), 8);
                        // Real NPFS sets EndOfFile = active instances (1), AllocationSize = max instances (255), Attrs = FILE_ATTRIBUTE_NORMAL (0x80)
                        ptr::copy_nonoverlapping(1u64.to_le_bytes().as_ptr(), dst.add(40), 8);
                        ptr::copy_nonoverlapping(255u64.to_le_bytes().as_ptr(), dst.add(48), 8);
                        ptr::copy_nonoverlapping(0x80u32.to_le_bytes().as_ptr(), dst.add(56), 4);
                        ptr::copy_nonoverlapping(
                            ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                            dst.add(60),
                            4,
                        );
                    }
                    for (i, &u) in units.iter().enumerate() {
                        ptr::copy_nonoverlapping(
                            u.to_le_bytes().as_ptr(),
                            dst.add(hdr_off + i * 2),
                            2,
                        );
                    }
                }
                prev_entry_off = Some(entry_off);
                offset = entry_off + need;
                wrote_any = true;
                *dir_cursor += 1;
                if return_single {
                    break;
                }
            }
            write_iosb(iosb, STATUS_SUCCESS, offset);
            return STATUS_SUCCESS;
        }
        let Some(NtObject::File {
            path,
            dir_entries,
            dir_cursor,
            dir_scanned,
            ..
        }) = st.handles.get_mut(&h)
        else {
            return STATUS_INVALID_HANDLE;
        };
        let first_scan = restart || !*dir_scanned;
        if first_scan {
            dir_entries.clear();
            *dir_cursor = 0;
            *dir_scanned = true;
            if let Ok(rd) = std::fs::read_dir(&*path) {
                for ent in rd.flatten() {
                    let ep = ent.path();
                    let fname = ep.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if win_wildcard_match(&pattern, fname) {
                        dir_entries.push(ep);
                    }
                }
            }
            if trace_files_enabled() {
                eprintln!(
                    "[gbexec-file] QDIR '{}' pat='{}' class={} single={} -> {} entries",
                    path.display(),
                    pattern,
                    class,
                    return_single,
                    dir_entries.len()
                );
            }
        }
        if *dir_cursor >= dir_entries.len() {
            let st_code = if first_scan && dir_entries.is_empty() {
                STATUS_NO_SUCH_FILE
            } else {
                STATUS_NO_MORE_FILES
            };
            write_iosb(iosb, st_code, 0);
            return st_code;
        }
        let hdr_off = match class {
            1 => 64,   // FileDirectoryInformation
            2 => 68,   // FileFullDirectoryInformation
            3 => 94,   // FileBothDirectoryInformation
            12 => 12,  // FileNamesInformation
            37 => 104, // FileIdBothDirectoryInformation
            38 => 80,  // FileIdFullDirectoryInformation
            60 => 88,  // FileIdExtdDirectoryInformation
            63 => 114, // FileIdExtdBothDirectoryInformation
            _ => 94,
        };
        let mut offset = 0usize;
        let mut prev_entry_off: Option<usize> = None;
        let mut wrote_any = false;
        while *dir_cursor < dir_entries.len() {
            let entry_off = if wrote_any { (offset + 7) & !7 } else { 0 };
            let ent = &dir_entries[*dir_cursor];
            let name = ent.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let units: Vec<u16> = name.encode_utf16().collect();
            let need = hdr_off + units.len() * 2;
            if entry_off + need > len {
                if !wrote_any {
                    return STATUS_BUFFER_OVERFLOW;
                }
                break;
            }
            if let Some(prev) = prev_entry_off {
                let delta = (entry_off - prev) as u32;
                unsafe {
                    ptr::copy_nonoverlapping(delta.to_le_bytes().as_ptr(), buf.add(prev), 4);
                }
            }
            let meta = std::fs::metadata(ent).ok();
            let fsize = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let alloc_sz = (fsize + 4095) & !4095;
            let mtime = meta
                .as_ref()
                .map(|m| unix_secs_to_filetime(m.mtime()))
                .unwrap_or_else(current_filetime);
            let ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
            let attrs: u32 = if meta.as_ref().is_some_and(|m| m.is_dir()) {
                0x10
            } else {
                0x80
            };
            unsafe {
                let dst = buf.add(entry_off);
                ptr::write_bytes(dst, 0, need);
                if class == 12 {
                    ptr::copy_nonoverlapping(
                        ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                        dst.add(8),
                        4,
                    );
                } else {
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), dst.add(8), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), dst.add(16), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), dst.add(24), 8);
                    ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), dst.add(32), 8);
                    ptr::copy_nonoverlapping(fsize.to_le_bytes().as_ptr(), dst.add(40), 8);
                    ptr::copy_nonoverlapping(alloc_sz.to_le_bytes().as_ptr(), dst.add(48), 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), dst.add(56), 4);
                    ptr::copy_nonoverlapping(
                        ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                        dst.add(60),
                        4,
                    );
                    match class {
                        37 => {
                            ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), dst.add(96), 8);
                        }
                        38 | 60 | 63 => {
                            ptr::copy_nonoverlapping(ino.to_le_bytes().as_ptr(), dst.add(72), 8);
                        }
                        _ => {}
                    }
                }
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), dst.add(hdr_off + i * 2), 2);
                }
            }
            prev_entry_off = Some(entry_off);
            offset = entry_off + need;
            wrote_any = true;
            *dir_cursor += 1;
            if return_single {
                break;
            }
        }
        write_iosb(iosb, STATUS_SUCCESS, offset);
        STATUS_SUCCESS
    });
    if ev_h != 0 {
        let _ = set_event(ev_h);
    }
    status
}

fn nt_create_section(args: &[u64; 11]) -> i32 {
    let out_h = args[0] as *mut u64;
    let oa = args[2] as *const ObjectAttributes;
    let max_sz_ptr = args[3] as *const u64;
    let prot = args[4] as u32;
    let alloc_attrs = args[5] as u32;
    let file_h = args[6];
    let (_, raw_name) = read_obj_attr_path(oa);
    let name_opt = if raw_name.is_empty() {
        None
    } else {
        Some(raw_name.clone())
    };
    let req_sz = if max_sz_ptr.is_null() {
        0usize
    } else {
        (unsafe { *max_sz_ptr }) as usize
    };
    let readonly = (prot & 0xFF) == 0x02;
    const SEC_IMAGE: u32 = 0x0100_0000;

    if (alloc_attrs & SEC_IMAGE) != 0 && file_h != 0 {
        let image_src = if kernel_sync::is_kernel_handle(file_h) {
            kernel_file::read_entire_file_and_name(file_h).map(|(raw, win_path)| {
                let disp = win_path.clone();
                (raw, win_path, disp)
            })
        } else if file_h >= NT_HANDLE_BASE {
            with_nt(|st| match st.handles.get(&file_h) {
                Some(NtObject::File { path, .. }) => Some(path.clone()),
                _ => None,
            })
            .and_then(|p| {
                let raw = std::fs::read(&p).ok()?;
                let win_path = format!(
                    "\\Device\\HarddiskVolume1\\{}",
                    p.to_string_lossy()
                        .trim_start_matches('/')
                        .replace('/', "\\")
                );
                let disp = p.display().to_string();
                Some((raw, win_path, disp))
            })
        } else {
            None
        };
        if let Some((raw, win_path, disp)) = image_src
            && let Ok(meta) = glassbone_pe::validate_any(&raw)
        {
            // Reject PE images containing kernel-encrypted Warbird DRM code sections (`?g_Encry`),
            // which require proprietary ntoskrnl/clipsp kernel decryption (`NtQuerySystemInformation(0xB9)`).
            let mut has_warbird = false;
            for si in 0..(meta.num_sections as usize) {
                let off = meta.sections_offset + si * 40;
                if let Some(sec_name) = raw.get(off..off + 8)
                    && sec_name.starts_with(b"?g_Encry")
                {
                    has_warbird = true;
                    break;
                }
            }
            if has_warbird {
                return STATUS_NOT_SUPPORTED;
            }
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtCreateSection(SEC_IMAGE, '{}', size_of_image={:#x})",
                    disp,
                    meta.size_of_image
                );
            }
            let h = alloc_handle(NtObject::ImageSection {
                raw,
                meta,
                win_path,
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            return STATUS_SUCCESS;
        }
        return STATUS_INVALID_PARAMETER;
    }

    const STATUS_OBJECT_NAME_EXISTS: i32 = 0x4000_0000;
    let mut shm_path_opt: Option<String> = None;
    let mut fd_opt = None;
    let mut final_sz = req_sz.max(4096);
    let mut already_existed = false;
    if file_h >= NT_HANDLE_BASE {
        let info = with_nt(|st| {
            if let Some(NtObject::File { file: Some(f), .. }) = st.handles.get(&file_h) {
                let flen = f.metadata().ok().map(|m| m.len() as usize).unwrap_or(0);
                let dup = unsafe { syscall(SYS_DUP, f.as_raw_fd()) } as i32;
                if dup >= 0 {
                    return Some((dup, flen));
                }
            }
            None
        });
        if let Some((dup, flen)) = info {
            final_sz = if req_sz == 0 { flen.max(4096) } else { req_sz };
            if !readonly && final_sz > flen {
                let _ = unsafe { syscall(SYS_FTRUNCATE, dup, final_sz) };
            }
            fd_opt = Some(dup);
        }
    } else if let Some(ref n) = name_opt {
        let mut shm = String::from("/dev/shm/gb_ntsec_");
        for ch in n.chars().take(160) {
            shm.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            });
        }
        already_existed = Path::new(&shm).exists();
        if let Ok(f) = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&shm)
        {
            let cur_len = f.metadata().ok().map(|m| m.len() as usize).unwrap_or(0);
            let fd = f.into_raw_fd();
            if !already_existed || cur_len < final_sz {
                let _ = unsafe { syscall(SYS_FTRUNCATE, fd, final_sz) };
            } else {
                final_sz = cur_len;
            }
            fd_opt = Some(fd);
            shm_path_opt = Some(shm);
        }
    } else {
        // Anonymous pagefile-backed section: back with a /dev/shm file so it can be shared,
        // inherited across NtCreateUserProcess, AND cross-process NtDuplicateObject'd in
        // both directions (parent<->child) even under yama.ptrace_scope=1.
        let pid = unsafe { getpid() as u32 };
        let seq = NEXT_REMOTE_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
        let shm = format!("/dev/shm/gb_ntsec_anon_{pid}_{seq}");
        if let Ok(f) = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&shm)
        {
            let fd = f.into_raw_fd();
            let _ = unsafe { syscall(SYS_FTRUNCATE, fd, final_sz) };
            fd_opt = Some(fd);
            shm_path_opt = Some(shm);
        }
    }

    let h = alloc_handle(NtObject::Section {
        fd: fd_opt,
        size: final_sz,
        readonly,
        fixed_base: 0,
    });
    if let Some(ref sp) = shm_path_opt {
        publish_section_htab(h, sp, final_sz, readonly);
        with_nt(|st| {
            st.section_paths.insert(h, sp.clone());
        });
    }
    if let Some(n) = name_opt {
        with_nt(|st| {
            st.named_sections.insert(n.to_ascii_lowercase(), h);
        });
    }
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    if already_existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

fn nt_map_view_of_section(args: &[u64; 11]) -> i32 {
    let sec_h = args[0];
    ensure_remote_handle_imported(sec_h);
    let base_ptr = args[2] as *mut u64;
    let off_ptr = args[5] as *const u64;
    let view_sz_ptr = args[6] as *mut usize;
    let prot_win = args[9] as u32;

    let img_opt = with_nt(|st| {
        if let Some(NtObject::ImageSection {
            raw,
            meta,
            win_path,
        }) = st.handles.get(&sec_h)
        {
            Some((raw.clone(), *meta, win_path.clone()))
        } else {
            None
        }
    });
    if let Some((raw, meta, win_path)) = img_opt {
        let aligned = ((meta.size_of_image as usize) + 0xFFFF) & !0xFFFF;
        let base_name = win_path.rsplit('\\').next().unwrap_or("").to_string();
        let lower_base = base_name.to_ascii_lowercase();
        // Windows MmMapViewOfSection always maps SEC_IMAGE on a 64KB boundary.
        // 32-bit PE32 images AND wow64cpu.dll (which hosts the 32-bit Wow64Transition far-jmp stub)
        // MUST be mapped strictly below 2GB so 32-bit code can call them via 32-bit pointers.
        let need_low32 = meta.is_pe32 || lower_base == "wow64cpu.dll";
        let mapped = if need_low32 {
            let Some(p) = crate::runtime::alloc_low32_pages(
                aligned,
                meta.preferred_base as usize,
                PROT_READ | PROT_WRITE,
            ) else {
                return STATUS_ACCESS_DENIED;
            };
            p as *mut c_void
        } else {
            let raw_map = unsafe {
                mmap(
                    meta.preferred_base as *mut c_void,
                    aligned + 0x10000,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw_map == MAP_FAILED {
                return STATUS_ACCESS_DENIED;
            }
            let raw_addr = raw_map as usize;
            let aligned_addr = (raw_addr + 0xFFFF) & !0xFFFF;
            if aligned_addr > raw_addr {
                unsafe { munmap(raw_map, aligned_addr - raw_addr) };
            }
            let tail_start = aligned_addr + aligned;
            let tail_end = raw_addr + aligned + 0x10000;
            if tail_end > tail_start {
                unsafe { munmap(tail_start as *mut c_void, tail_end - tail_start) };
            }
            aligned_addr as *mut c_void
        };
        let img = unsafe {
            core::slice::from_raw_parts_mut(mapped as *mut u8, meta.size_of_image as usize)
        };
        if glassbone_pe::map_sections(&raw, &meta, img).is_err() {
            unsafe { munmap(mapped, aligned) };
            return STATUS_INVALID_PARAMETER;
        }
        if crate::bridge_pe::is_bridge_dll_name(&lower_base)
            && crate::bridge_pe::patch_mapped_bridge_pe(&base_name, img, &meta)
        {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-bridge] bridged real Windows '{}' ({}) -> Linux Wayland/GL/Vulkan/POSIX at 0x{:x}",
                base_name,
                if meta.is_pe32 { "PE32/WoW64" } else { "PE32+" },
                mapped as u64
            );
        } else if !meta.is_pe32 && lower_base == "win32u.dll" {
            crate::scan_syscall_stubs("win32u.dll", img, &meta);
        } else if !meta.is_pe32 && lower_base == "wow64cpu.dll" {
            let n = crate::bridge_pe::patch_wow64cpu_linux_segments(img);
            // Wire wow64cpu.dll's 32->64 Heaven's Gate stub (`push 0x33; push eax; call +0; ...`)
            // into 32-bit SysWOW64\ntdll.dll!Wow64Transition.
            let bop_pat: [u8; 8] = [0x6A, 0x33, 0x50, 0xE8, 0x00, 0x00, 0x00, 0x00];
            let mut bop_va = 0u32;
            for i in 0..img.len().saturating_sub(bop_pat.len()) {
                if img[i..i + bop_pat.len()] == bop_pat {
                    bop_va = (mapped as usize + i) as u32;
                    break;
                }
            }
            let trans_va = crate::runtime::NTDLL32_WOW64_TRANSITION_VA.load(Ordering::Acquire);
            if bop_va != 0 && trans_va != 0 {
                let pg = (trans_va as usize) & !4095;
                unsafe {
                    crate::runtime::mprotect(pg as *mut c_void, 4096, PROT_READ | PROT_WRITE);
                    ptr::copy_nonoverlapping(bop_va.to_le_bytes().as_ptr(), trans_va as *mut u8, 4);
                }
            }
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-wow64] adapted wow64cpu.dll for Linux GDT/LDT ({n} seg patches, Wow64Transition=0x{bop_va:x}) @ 0x{:x}",
                mapped as u64
            );
        }
        // Apply per-section W^X protections (ntdll LdrpRelocateImage calls NtProtectVirtualMemory if needed)
        let num_pages = aligned / 4096;
        let mut page_prot = vec![PROT_READ; num_pages];
        let _ = glassbone_pe::for_each_section(img, &meta, |s| {
            let vsize = if s.virtual_size != 0 {
                s.virtual_size
            } else {
                s.raw_size
            };
            if vsize == 0 || s.virtual_address >= meta.size_of_image {
                return;
            }
            let first_pg = (s.virtual_address as usize) / 4096;
            let last_pg = ((s.virtual_address as usize) + (vsize as usize))
                .div_ceil(4096)
                .min(num_pages);
            let mut p = PROT_READ;
            if (s.characteristics & glassbone_pe::PE_SCN_MEM_EXECUTE) != 0 {
                p |= crate::runtime::PROT_EXEC;
            }
            if (s.characteristics & glassbone_pe::PE_SCN_MEM_WRITE) != 0 {
                p |= PROT_WRITE;
            }
            for slot in &mut page_prot[first_pg..last_pg] {
                *slot |= p;
            }
        });
        for (pg, &p) in page_prot.iter().enumerate() {
            unsafe {
                crate::runtime::mprotect((mapped as usize + pg * 4096) as *mut c_void, 4096, p)
            };
        }
        with_nt(|st| {
            st.mapped_views.insert(mapped as usize, aligned);
            st.image_ranges
                .push((mapped as u64, aligned as u64, win_path.clone()));
        });
        crate::diag_break::arm(&base_name, mapped as u64, aligned as u64);
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-nt] MappedImage('{base_name}' @ 0x{:x}, size={:#x})",
                mapped as u64,
                aligned
            );
        }
        if !base_ptr.is_null() {
            unsafe { *base_ptr = mapped as u64 };
        }
        if !view_sz_ptr.is_null() {
            unsafe { *view_sz_ptr = aligned };
        }
        const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: i32 = 0x4000_000E;
        if meta.is_pe32 && crate::runtime::WOW64_MODE.load(Ordering::Relaxed) == 0 {
            return STATUS_IMAGE_MACHINE_TYPE_MISMATCH;
        }
        if (mapped as u64) != meta.preferred_base {
            return STATUS_IMAGE_NOT_AT_BASE;
        }
        return STATUS_SUCCESS;
    }

    let info = with_nt(|st| {
        if let Some(NtObject::Section {
            fd,
            size,
            readonly,
            fixed_base,
        }) = st.handles.get(&sec_h)
        {
            Some((*fd, *size, *readonly, *fixed_base))
        } else {
            None
        }
    });
    let Some((fd_opt, sec_sz, readonly, fixed_base)) = info else {
        return STATUS_INVALID_HANDLE;
    };
    if fixed_base != 0 {
        if !base_ptr.is_null() {
            unsafe { *base_ptr = fixed_base };
        }
        if !view_sz_ptr.is_null() {
            unsafe { *view_sz_ptr = sec_sz };
        }
        return STATUS_SUCCESS;
    }
    let off = if off_ptr.is_null() {
        0usize
    } else {
        (unsafe { *off_ptr }) as usize
    };
    let req_len = if view_sz_ptr.is_null() {
        0
    } else {
        unsafe { *view_sz_ptr }
    };
    let len = if req_len == 0 {
        sec_sz.saturating_sub(off).max(4096)
    } else {
        req_len
    };
    let aligned = (len + 4095) & !4095;
    let want_w = !readonly && matches!(prot_win & 0xFF, 0x04 | 0x08 | 0x40 | 0x80);
    let prot = if want_w {
        PROT_READ | PROT_WRITE
    } else {
        PROT_READ
    };
    let req_base = if !base_ptr.is_null() {
        (unsafe { *base_ptr }) as usize
    } else {
        0
    };
    let zero_bits = args[3];
    let fixed_flag = if req_base != 0 {
        crate::runtime::MAP_FIXED
    } else if zero_bits != 0 {
        crate::runtime::MAP_32BIT
    } else {
        0
    };
    let mapped = if req_base == 0 && zero_bits == 0 {
        // Windows NT guarantees 64KB (dwAllocationGranularity) alignment for all mapped views.
        let raw_rsv = unsafe {
            mmap(
                ptr::null_mut(),
                aligned + 0x10000,
                0,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw_rsv == MAP_FAILED {
            return STATUS_ACCESS_DENIED;
        }
        let raw_addr = raw_rsv as usize;
        let aligned_addr = (raw_addr + 0xFFFF) & !0xFFFF;
        if aligned_addr > raw_addr {
            unsafe { munmap(raw_rsv, aligned_addr - raw_addr) };
        }
        let tail_start = aligned_addr + aligned;
        let tail_end = raw_addr + aligned + 0x10000;
        if tail_end > tail_start {
            unsafe { munmap(tail_start as *mut c_void, tail_end - tail_start) };
        }
        let m = if let Some(fd) = fd_opt {
            let flags = (if (prot_win & 0xFF) == 0x08 {
                MAP_PRIVATE
            } else {
                MAP_SHARED
            }) | crate::runtime::MAP_FIXED;
            unsafe {
                mmap(
                    aligned_addr as *mut c_void,
                    aligned,
                    prot,
                    flags,
                    fd,
                    off as i64,
                )
            }
        } else {
            unsafe {
                mmap(
                    aligned_addr as *mut c_void,
                    aligned,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | crate::runtime::MAP_FIXED,
                    -1,
                    0,
                )
            }
        };
        if m == MAP_FAILED {
            unsafe { munmap(aligned_addr as *mut c_void, aligned) };
        }
        m
    } else if let Some(fd) = fd_opt {
        let flags = (if (prot_win & 0xFF) == 0x08 {
            MAP_PRIVATE
        } else {
            MAP_SHARED
        }) | fixed_flag;
        unsafe {
            mmap(
                req_base as *mut c_void,
                aligned,
                prot,
                flags,
                fd,
                off as i64,
            )
        }
    } else {
        unsafe {
            mmap(
                req_base as *mut c_void,
                aligned,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | fixed_flag,
                -1,
                0,
            )
        }
    };
    if mapped == MAP_FAILED {
        return STATUS_ACCESS_DENIED;
    }
    if req_base != 0 {
        crate::runtime::untrack_vm_range(mapped as usize, aligned);
    }
    with_nt(|st| {
        st.mapped_views.insert(mapped as usize, aligned);
    });
    if !base_ptr.is_null() {
        unsafe { *base_ptr = mapped as u64 };
    }
    if !view_sz_ptr.is_null() {
        unsafe { *view_sz_ptr = aligned };
    }
    STATUS_SUCCESS
}

fn nt_unmap_view_of_section(args: &[u64; 11], is_ex: bool) -> i32 {
    let proc_h = args[0];
    if proc_h != u64::MAX && proc_h != 0xFFFF_FFFF && proc_h != 0 {
        return STATUS_SUCCESS;
    }
    let base = args[1] as usize;
    let flags = if is_ex { args[2] as u32 } else { 0 };
    let (sz_opt, img_name) = with_nt(|st| {
        let mut name = None;
        if let Some(pos) = st
            .image_ranges
            .iter()
            .position(|(s, _, _)| *s == base as u64)
        {
            name = Some(st.image_ranges.remove(pos).2);
        }
        (st.mapped_views.remove(&base), name)
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && let Some(ref n) = img_name
    {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] UnmapImage('{n}' @ 0x{base:x})"
        );
    }
    if let Some(sz) = sz_opt {
        const MEM_PRESERVE_PLACEHOLDER: u32 = 0x0000_0002;
        if (flags & MEM_PRESERVE_PLACEHOLDER) != 0 {
            let _ = unsafe {
                mmap(
                    base as *mut c_void,
                    sz,
                    0,
                    MAP_PRIVATE | MAP_ANONYMOUS | crate::runtime::MAP_FIXED,
                    -1,
                    0,
                )
            };
            crate::runtime::track_vm_reservation(base, sz);
        } else {
            unsafe { munmap(base as *mut c_void, sz) };
        }
    }
    STATUS_SUCCESS
}

fn nt_query_virtual_memory(args: &[u64; 11]) -> i32 {
    let base = args[1] & !0xFFF;
    let class = args[2] as u32;
    let out = args[3] as *mut u8;
    let len = args[4] as usize;
    let ret_len = args[5] as *mut usize;
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-vm] QueryVM(base={:#x}, class={class}, len={len})",
            args[1]
        );
    }
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let img_match = with_nt(|st| {
        st.image_ranges
            .iter()
            .find(|(s, sz, _)| args[1] >= *s && args[1] < *s + *sz)
            .cloned()
    });

    if class == 6 || class == 14 {
        // MemoryImageInformation (6) / MemoryImageExtensionInformation (14) (24 bytes)
        if !ret_len.is_null() {
            unsafe { *ret_len = 24 };
        }
        if len < 24 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let Some((ib, isz, _)) = img_match else {
            return STATUS_INVALID_PARAMETER;
        };
        unsafe {
            ptr::write_bytes(out, 0, 24);
            ptr::copy_nonoverlapping(ib.to_le_bytes().as_ptr(), out, 8);
            ptr::copy_nonoverlapping(isz.to_le_bytes().as_ptr(), out.add(8), 8);
        }
        return STATUS_SUCCESS;
    }
    if class == 2 {
        // MemoryMappedFilenameInformation (UNICODE_STRING + UTF-16LE buffer)
        let Some((_, _, wpath)) = img_match else {
            return STATUS_INVALID_PARAMETER;
        };
        let units: Vec<u16> = wpath.encode_utf16().chain(core::iter::once(0)).collect();
        let need = 16 + units.len() * 2;
        if !ret_len.is_null() {
            unsafe { *ret_len = need };
        }
        if len < need {
            return STATUS_BUFFER_OVERFLOW;
        }
        let blen = ((units.len() - 1) * 2) as u16;
        let mlen = (units.len() * 2) as u16;
        unsafe {
            let sptr = out.add(16) as u64;
            ptr::copy_nonoverlapping(blen.to_le_bytes().as_ptr(), out, 2);
            ptr::copy_nonoverlapping(mlen.to_le_bytes().as_ptr(), out.add(2), 2);
            ptr::copy_nonoverlapping(sptr.to_le_bytes().as_ptr(), out.add(8), 8);
            for (i, &u) in units.iter().enumerate() {
                ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(16 + i * 2), 2);
            }
        }
        return STATUS_SUCCESS;
    }
    if class == 3 {
        // MemoryRegionInformation (48 bytes on x64):
        // +0x00 AllocationBase, +0x08 AllocationProtect, +0x0C RegionType (bit0=Private, bit1=Mapped, bit2=Image),
        // +0x10 RegionSize, +0x18 CommitSize
        if !ret_len.is_null() {
            unsafe { *ret_len = 48 };
        }
        if len < 48 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let (alloc_base, alloc_prot, region_type, region_size, commit_size) =
            if let Some((ib, isz, _)) = img_match {
                (ib, 0x80u32, 0x04u32, isz, isz)
            } else if let Some((rb, rlen, rprot, _, _)) = lookup_vm_reservation(base as usize) {
                (
                    rb as u64,
                    rprot.max(0x04),
                    0x01u32,
                    rlen as u64,
                    rlen as u64,
                )
            } else {
                let mv = with_nt(|st| {
                    st.mapped_views
                        .iter()
                        .find(|&(&s, &sz)| {
                            (base as usize) >= s && (base as usize) < s.saturating_add(sz)
                        })
                        .map(|(&s, &sz)| (s as u64, sz as u64))
                });
                if let Some((ms, msz)) = mv {
                    (ms, 0x04u32, 0x02u32, msz, msz)
                } else {
                    return STATUS_INVALID_PARAMETER;
                }
            };
        unsafe {
            ptr::write_bytes(out, 0, 48);
            ptr::copy_nonoverlapping(alloc_base.to_le_bytes().as_ptr(), out, 8);
            ptr::copy_nonoverlapping(alloc_prot.to_le_bytes().as_ptr(), out.add(8), 4);
            ptr::copy_nonoverlapping(region_type.to_le_bytes().as_ptr(), out.add(12), 4);
            ptr::copy_nonoverlapping(region_size.to_le_bytes().as_ptr(), out.add(16), 8);
            ptr::copy_nonoverlapping(commit_size.to_le_bytes().as_ptr(), out.add(24), 8);
        }
        return STATUS_SUCCESS;
    }
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if len < 48 {
        if !ret_len.is_null() {
            unsafe { *ret_len = 48 };
        }
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    const USER_MAX_ADDR: u64 = 0x7FFF_FFFE_0000;
    if base >= USER_MAX_ADDR {
        return STATUS_INVALID_PARAMETER;
    }

    let mapped_match = with_nt(|st| {
        st.mapped_views
            .iter()
            .find(|&(&s, &sz)| (base as usize) >= s && (base as usize) < s.saturating_add(sz))
            .map(|(&s, &sz)| (s as u64, sz as u64))
    });
    let res_match = lookup_vm_reservation(base as usize);

    // Parse /proc/self/maps + VM_RESERVATIONS + IMAGE_RANGES + mapped_views for accurate
    // Windows MEMORY_BASIC_INFORMATION (including exact MEM_FREE gap sizes).
    let region_base = base;
    let mut alloc_base = 0u64;
    let mut alloc_protect = 0u32;
    let mut region_size = USER_MAX_ADDR.saturating_sub(base).max(0x1000);
    let mut state = 0x10000u32; // MEM_FREE
    let mut protect = 0x01u32; // PAGE_NOACCESS
    let mut mem_type = 0u32;

    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else {
                continue;
            };
            let Some(perms) = parts.next() else {
                continue;
            };
            let _off = parts.next();
            let _dev = parts.next();
            let _ino = parts.next();
            let backing_path = parts.next().unwrap_or("");
            let Some((s_hex, e_hex)) = range.split_once('-') else {
                continue;
            };
            let Ok(start) = u64::from_str_radix(s_hex, 16) else {
                continue;
            };
            let Ok(end) = u64::from_str_radix(e_hex, 16) else {
                continue;
            };
            if start > base {
                region_size = start.min(USER_MAX_ADDR).saturating_sub(base).max(0x1000);
                alloc_base = 0;
                alloc_protect = 0;
                state = 0x10000; // MEM_FREE
                protect = 0x01; // PAGE_NOACCESS
                mem_type = 0;
                break;
            }
            if base >= start && base < end {
                let r = perms.contains('r');
                let w = perms.contains('w');
                let x = perms.contains('x');
                let linux_prot = match (r, w, x) {
                    (_, true, true) => 0x40,      // PAGE_EXECUTE_READWRITE
                    (_, false, true) => 0x20,     // PAGE_EXECUTE_READ
                    (_, true, false) => 0x04,     // PAGE_READWRITE
                    (true, false, false) => 0x02, // PAGE_READONLY
                    _ => 0x01,                    // PAGE_NOACCESS
                };
                let mut reg_end = end;
                if let Some((img_s, img_sz, _)) = img_match {
                    alloc_base = img_s;
                    alloc_protect = 0x80; // PAGE_EXECUTE_WRITECOPY
                    state = 0x1000; // MEM_COMMIT
                    protect = linux_prot;
                    mem_type = 0x100_0000; // MEM_IMAGE
                    reg_end = reg_end.min(img_s.saturating_add(img_sz));
                } else if let Some((rb, _rlen, rprot, is_committed, run_end)) = res_match {
                    alloc_base = rb as u64;
                    alloc_protect = if rprot != 0 { rprot } else { 0x04 };
                    mem_type = 0x20000; // MEM_PRIVATE
                    reg_end = reg_end.min(run_end as u64);
                    if is_committed {
                        state = 0x1000; // MEM_COMMIT
                        protect = linux_prot;
                    } else {
                        state = 0x2000; // MEM_RESERVE
                        protect = 0;
                    }
                } else if let Some((ms, msz)) = mapped_match {
                    alloc_base = ms;
                    alloc_protect = linux_prot;
                    state = 0x1000; // MEM_COMMIT
                    protect = linux_prot;
                    mem_type = 0x40000; // MEM_MAPPED
                    reg_end = reg_end.min(ms.saturating_add(msz));
                } else {
                    alloc_base = start;
                    alloc_protect = linux_prot;
                    state = 0x1000; // MEM_COMMIT
                    protect = linux_prot;
                    let is_mapped = perms.contains('s')
                        || (!backing_path.is_empty() && !backing_path.starts_with('['));
                    mem_type = if is_mapped { 0x40000 } else { 0x20000 };
                }
                if state == 0x1000 && is_guard_page(base as usize) {
                    protect = 0x104; // PAGE_READWRITE | PAGE_GUARD
                    let mut g_end = base.saturating_add(0x1000);
                    while g_end < reg_end && is_guard_page(g_end as usize) {
                        g_end = g_end.saturating_add(0x1000);
                    }
                    reg_end = g_end;
                }
                region_size = reg_end.saturating_sub(base).max(0x1000);
                break;
            }
        }
    }
    unsafe {
        ptr::write_bytes(out, 0, 48);
        ptr::copy_nonoverlapping(region_base.to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping(alloc_base.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(alloc_protect.to_le_bytes().as_ptr(), out.add(16), 4);
        ptr::copy_nonoverlapping(region_size.to_le_bytes().as_ptr(), out.add(24), 8);
        ptr::copy_nonoverlapping(state.to_le_bytes().as_ptr(), out.add(32), 4);
        ptr::copy_nonoverlapping(protect.to_le_bytes().as_ptr(), out.add(36), 4);
        ptr::copy_nonoverlapping(mem_type.to_le_bytes().as_ptr(), out.add(40), 4);
    }
    if !ret_len.is_null() {
        unsafe { *ret_len = 48 };
    }
    STATUS_SUCCESS
}

fn resolve_hive_key<'a>(
    st: &'a NtState,
    full_lower: &str,
) -> Option<(&'a crate::regf::RegfHive, u32)> {
    let p = full_lower.trim_end_matches('\\');
    if st.persisted_reg.hive_masked(p) {
        return None; // deleted by NtDeleteKey
    }
    for (prefix, hive) in [
        ("\\registry\\machine\\sam", st.hive_sam.as_ref()),
        ("\\registry\\machine\\security", st.hive_security.as_ref()),
    ] {
        if let Some(rest) = p.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with('\\'))
        {
            let hive = hive?;
            return Some((hive, hive.find_key(rest.trim_start_matches('\\'))?));
        }
    }
    if let Some(rest) = p.strip_prefix("\\registry\\machine\\software") {
        let hive = st.hive_software.as_ref()?;
        let rel = rest.trim_start_matches('\\');
        return Some((hive, hive.find_key(rel)?));
    }
    if let Some(rest) = p.strip_prefix("\\registry\\machine\\system") {
        let hive = st.hive_system.as_ref()?;
        let rel = rest.trim_start_matches('\\');
        let mapped = if let Some(after) = rel.strip_prefix("currentcontrolset") {
            format!("controlset001{after}")
        } else {
            rel.to_string()
        };
        return Some((hive, hive.find_key(&mapped)?));
    }
    if let Some(rest) = p.strip_prefix("\\registry\\user\\") {
        let hive = st.hive_default.as_ref()?;
        // Strip SID or ".default" first segment
        let rel = match rest.find('\\') {
            Some(pos) => &rest[pos + 1..],
            None => "",
        };
        return Some((hive, hive.find_key(rel)?));
    }
    None
}

fn nt_open_or_create_key(args: &[u64; 11], is_create: bool) -> i32 {
    let out_h = args[0] as *mut u64;
    let oa = args[2] as *const ObjectAttributes;
    let (root_h, raw) = read_obj_attr_path(oa);
    let prefix = if root_h >= NT_HANDLE_BASE {
        with_nt(|st| match st.handles.get(&root_h) {
            Some(NtObject::RegKey { path }) => path.clone(),
            _ => String::new(),
        })
    } else {
        String::new()
    };
    let full = if prefix.is_empty() {
        raw.trim_end_matches('\\').to_string()
    } else if raw.is_empty() {
        prefix.trim_end_matches('\\').to_string()
    } else {
        format!(
            "{}\\{}",
            prefix.trim_end_matches('\\'),
            raw.trim_matches('\\')
        )
    };
    let full_lower = full.to_ascii_lowercase();
    if diag_net_on()
        && full_lower.contains("\\clsid\\{")
        && !full_lower.contains("\\inproc")
        && !full_lower.contains("\\treatas")
    {
        let _ = writeln!(std::io::stderr(), "[gbexec-clsid] {full_lower}");
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-reg] {}('{}')",
            if is_create {
                "NtCreateKey"
            } else {
                "NtOpenKey"
            },
            full_lower
        );
    }
    const REG_CREATED_NEW_KEY: u32 = 1;
    const REG_OPENED_EXISTING_KEY: u32 = 2;
    let key_path = full_lower.trim_end_matches('\\').to_string();
    let existed = with_nt(|st| reg_key_exists(st, &key_path));
    if !is_create && !existed {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if is_create && !existed {
        // NtCreateKey(.., TitleIndex, Class, ..): the class is fixed when the key is created.
        // LSA keeps its boot key in the class names of Control\Lsa\{JD,Skew1,GBG,Data}.
        let class: Vec<u16> = read_unicode_string(args[4] as *const UnicodeString)
            .unwrap_or_default()
            .encode_utf16()
            .collect();
        with_nt(|st| persist_reg_create_key(st, &key_path, &class));
    }
    let h = alloc_handle(NtObject::RegKey { path: full_lower });
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    if is_create && args[6] != 0 {
        let disposition = if existed {
            REG_OPENED_EXISTING_KEY
        } else {
            REG_CREATED_NEW_KEY
        };
        unsafe { *(args[6] as *mut u32) = disposition };
    }
    STATUS_SUCCESS
}

fn nt_query_value_key(args: &[u64; 11]) -> i32 {
    let key_h = args[0];
    let val_name = read_unicode_string(args[1] as *const UnicodeString)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let class = args[2] as u32;
    let out = args[3] as *mut u8;
    let len = (args[4] as u32) as usize;
    let res_len = args[5] as *mut u32;

    let found = with_nt(|st| {
        let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
            return None;
        };
        let p = path.trim_end_matches('\\').to_string();
        sync_persisted_user_reg(st);
        if let Some(v) = st.persisted_reg.get(&p, &val_name) {
            return Some(v.clone());
        }
        if let Some(v) = st.reg_values.get(&(p.clone(), val_name.clone())) {
            return Some(v.clone());
        }
        if let Some((hive, nk)) = resolve_hive_key(st, &p) {
            return hive.query_value(nk, &val_name);
        }
        None
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let kpath = with_nt(|st| match st.handles.get(&key_h) {
            Some(NtObject::RegKey { path }) => path.clone(),
            _ => String::new(),
        });
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-reg] NtQueryValueKey('{kpath}', '{val_name}') -> {}",
            if found.is_some() { "OK" } else { "NOT_FOUND" }
        );
    }
    let Some((ty, data)) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    match class {
        2 => {
            // KeyValuePartialInformation (12 + data.len())
            let need = 12 + data.len();
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < 12 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), out, 4);
                ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), out.add(4), 4);
                ptr::copy_nonoverlapping((data.len() as u32).to_le_bytes().as_ptr(), out.add(8), 4);
            }
            if len < need {
                let avail = len - 12;
                if avail > 0 {
                    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out.add(12), avail) };
                }
                return STATUS_BUFFER_OVERFLOW;
            }
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), out.add(12), data.len());
            }
            STATUS_SUCCESS
        }
        1 => {
            // KeyValueFullInformation (20 + data.len())
            let need = 20 + data.len();
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, 20);
                ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), out.add(4), 4);
                ptr::copy_nonoverlapping(20u32.to_le_bytes().as_ptr(), out.add(8), 4);
                ptr::copy_nonoverlapping(
                    (data.len() as u32).to_le_bytes().as_ptr(),
                    out.add(12),
                    4,
                );
                ptr::copy_nonoverlapping(data.as_ptr(), out.add(20), data.len());
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

fn collect_reg_subkeys(st: &mut NtState, p: &str) -> Vec<String> {
    sync_persisted_user_reg(st);
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some((hive, nk)) = resolve_hive_key(st, p) {
        let (s, _) = hive.key_counts(nk);
        for i in 0..(s as usize) {
            if let Some(name) = hive.subkey_name_at(nk, i) {
                let lo = name.to_ascii_lowercase();
                if !st.persisted_reg.masked.is_empty()
                    && st.persisted_reg.hive_masked(&format!("{p}\\{lo}"))
                {
                    continue; // deleted; listed again below if it was re-created
                }
                if seen.insert(lo) {
                    out.push(name);
                }
            }
        }
    }
    if let Some(subs) = st.reg_subkeys.get(p) {
        for name in subs {
            let lo = name.to_ascii_lowercase();
            if seen.insert(lo) {
                out.push(name.clone());
            }
        }
    }
    for child in st.persisted_reg.subkeys(p) {
        if seen.insert(child.to_ascii_lowercase()) {
            out.push(child.clone());
        }
    }
    let prefix = format!("{p}\\");
    for (k, _) in st.reg_values.keys() {
        if let Some(rest) = k.strip_prefix(&prefix)
            && let Some(child) = rest.split('\\').next()
            && !child.is_empty()
            && seen.insert(child.to_ascii_lowercase())
        {
            out.push(child.to_string());
        }
    }
    out
}

fn collect_reg_values(st: &mut NtState, p: &str) -> Vec<(String, u32, Vec<u8>)> {
    sync_persisted_user_reg(st);
    let mut out: Vec<(String, u32, Vec<u8>)> = Vec::new();
    let mut idx_by_name: HashMap<String, usize> = HashMap::new();
    if let Some((hive, nk)) = resolve_hive_key(st, p) {
        let (_, vcnt) = hive.key_counts(nk);
        for i in 0..(vcnt as usize) {
            if let Some((name, ty, data)) = hive.value_at(nk, i) {
                let lo = name.to_ascii_lowercase();
                idx_by_name.insert(lo, out.len());
                out.push((name, ty, data));
            }
        }
    }
    let local = st
        .reg_values
        .iter()
        .filter(|((k, _), _)| k == p)
        .map(|((_, vn), d)| (vn, d));
    for (vn, (ty, d)) in st.persisted_reg.values_of(p).chain(local) {
        let lo = vn.to_ascii_lowercase();
        if let Some(&pos) = idx_by_name.get(&lo) {
            out[pos] = (vn.clone(), *ty, d.clone());
        } else {
            idx_by_name.insert(lo, out.len());
            out.push((vn.clone(), *ty, d.clone()));
        }
    }
    out
}

fn nt_enumerate_key(args: &[u64; 11]) -> i32 {
    let key_h = args[0];
    let index = (args[1] as u32) as usize;
    let class = args[2] as u32;
    let out = args[3] as *mut u8;
    let len = (args[4] as u32) as usize;
    let res_len = args[5] as *mut u32;
    let name_opt = with_nt(|st| {
        let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
            return None;
        };
        let p = path.trim_end_matches('\\').to_string();
        let subs = collect_reg_subkeys(st, &p);
        subs.get(index).cloned()
    });
    let Some(name) = name_opt else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let units: Vec<u16> = name.encode_utf16().collect();
    let nbytes = units.len() * 2;
    match class {
        0 => {
            // KeyBasicInformation: LastWriteTime(8), TitleIndex(4), NameLength(4), Name[]
            let need = 16 + nbytes;
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, 16);
                ptr::copy_nonoverlapping((nbytes as u32).to_le_bytes().as_ptr(), out.add(12), 4);
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(16 + i * 2), 2);
                }
            }
            STATUS_SUCCESS
        }
        1 => {
            // KeyNodeInformation: 24 + Name[]
            let need = 24 + nbytes;
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, 24);
                ptr::copy_nonoverlapping((nbytes as u32).to_le_bytes().as_ptr(), out.add(20), 4);
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(24 + i * 2), 2);
                }
            }
            STATUS_SUCCESS
        }
        _ => STATUS_NO_MORE_ENTRIES,
    }
}

fn nt_enumerate_value_key(args: &[u64; 11]) -> i32 {
    let key_h = args[0];
    let index = (args[1] as u32) as usize;
    let class = args[2] as u32;
    let out = args[3] as *mut u8;
    let len = (args[4] as u32) as usize;
    let res_len = args[5] as *mut u32;
    let val_opt = with_nt(|st| {
        let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
            return None;
        };
        let p = path.trim_end_matches('\\').to_string();
        let vals = collect_reg_values(st, &p);
        vals.get(index).cloned()
    });
    let Some((name, ty, data)) = val_opt else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let units: Vec<u16> = name.encode_utf16().collect();
    let nbytes = units.len() * 2;
    match class {
        0 => {
            // KeyValueBasicInformation: TitleIndex(4), Type(4), NameLength(4), Name[]
            let need = 12 + nbytes;
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, 12);
                ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), out.add(4), 4);
                ptr::copy_nonoverlapping((nbytes as u32).to_le_bytes().as_ptr(), out.add(8), 4);
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(12 + i * 2), 2);
                }
            }
            STATUS_SUCCESS
        }
        1 => {
            // KeyValueFullInformation: 20 + Name[] + Data[]
            let data_off = (20 + nbytes + 3) & !3;
            let need = data_off + data.len();
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, data_off);
                ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), out.add(4), 4);
                ptr::copy_nonoverlapping((data_off as u32).to_le_bytes().as_ptr(), out.add(8), 4);
                ptr::copy_nonoverlapping(
                    (data.len() as u32).to_le_bytes().as_ptr(),
                    out.add(12),
                    4,
                );
                ptr::copy_nonoverlapping((nbytes as u32).to_le_bytes().as_ptr(), out.add(16), 4);
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(20 + i * 2), 2);
                }
                ptr::copy_nonoverlapping(data.as_ptr(), out.add(data_off), data.len());
            }
            STATUS_SUCCESS
        }
        2 => {
            // KeyValuePartialInformation: 12 + Data[]
            let need = 12 + data.len();
            if !res_len.is_null() {
                unsafe { *res_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, 12);
                ptr::copy_nonoverlapping(ty.to_le_bytes().as_ptr(), out.add(4), 4);
                ptr::copy_nonoverlapping((data.len() as u32).to_le_bytes().as_ptr(), out.add(8), 4);
                ptr::copy_nonoverlapping(data.as_ptr(), out.add(12), data.len());
            }
            STATUS_SUCCESS
        }
        _ => STATUS_NO_MORE_ENTRIES,
    }
}

fn user_reg_path() -> PathBuf {
    #[cfg(test)]
    {
        std::env::temp_dir().join(format!(
            "glassbone_test_user_reg_{}.bin",
            std::process::id()
        ))
    }
    #[cfg(not(test))]
    {
        let base = std::env::var("XDG_STATE_HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".local/state"))
            })
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        base.join("glassbone").join("user_reg.bin")
    }
}

// ---- persisted registry journal ----
//
// `user_reg.bin` is "GBREG001" followed by records {klen, vlen, type, dlen, key, value, data}.
// Writers append one record per change (later records win); a deletion appends a tombstone.
// Key creation and key deletion are records with reserved types and an empty value name.
// Readers apply only bytes they have not seen yet, keyed by inode. When dead records dominate,
// the journal is compacted under an exclusive lock and replaced by rename (new inode).

const REG_JOURNAL_MAGIC: &[u8; 8] = b"GBREG001";
const REG_RECORD_HEADER_LEN: usize = 16;
/// Record type marking a deleted value.
const REG_TOMBSTONE_TYPE: u32 = u32::MAX;
/// Record type for NtCreateKey of a new key; data is its class name (UTF-16LE, may be empty).
const REG_KEY_CREATE_TYPE: u32 = u32::MAX - 1;
/// Record type for NtDeleteKey.
const REG_KEY_DELETE_TYPE: u32 = u32::MAX - 2;
/// Compact once the journal holds this many more records than live values...
const REG_COMPACT_MIN_DEAD: usize = 4096;
/// ...and dead records outnumber live ones.
const REG_COMPACT_DEAD_RATIO: usize = 1;
const SYS_FLOCK: i64 = 73;
const LOCK_SH: i64 = 1;
const LOCK_EX: i64 = 2;

/// Persisted registry values with indexes for key existence, per-key values and subkeys,
/// so lookups stay O(1) when the overlay holds hundreds of thousands of values.
/// Key paths are the lower-case NT paths used as handle names.
#[derive(Default)]
struct RegOverlay {
    values: HashMap<(String, String), (u32, Vec<u8>)>,
    /// key path -> value names stored under it
    by_key: HashMap<String, HashSet<String>>,
    /// key path -> direct child key names (every ancestor of a stored key is indexed)
    children: HashMap<String, HashSet<String>>,
    /// Keys created by NtCreateKey -> class name (UTF-16, may be empty).
    created: HashMap<String, Vec<u16>>,
    /// Canonical paths of deleted keys: the read-only hive's copy is hidden from then on,
    /// even when the key is created again.
    masked: HashSet<String>,
}

/// Canonical spelling for hive masks: `CurrentControlSet` is the link to `ControlSet001`.
fn canonical_reg_path(p: &str) -> String {
    const CCS: &str = "\\registry\\machine\\system\\currentcontrolset";
    const CS1: &str = "\\registry\\machine\\system\\controlset001";
    match p.strip_prefix(CCS) {
        Some(rest) if rest.is_empty() || rest.starts_with('\\') => format!("{CS1}{rest}"),
        _ => p.to_string(),
    }
}

impl RegOverlay {
    /// Record `key` under each ancestor's child set.
    fn index_ancestors(&mut self, key: &str) {
        let mut path = key;
        while let Some(i) = path.rfind('\\') {
            let (parent, child) = (&path[..i], &path[i + 1..]);
            if parent.is_empty() {
                break;
            }
            let set = self.children.entry(parent.to_string()).or_default();
            if !set.insert(child.to_string()) {
                break; // ancestors above are already indexed
            }
            path = parent;
        }
    }

    /// NtCreateKey made `key` (it exists without values from now on).
    fn create_key(&mut self, key: String, class: Vec<u16>) {
        self.index_ancestors(&key);
        self.created.insert(key, class);
    }

    /// NtDeleteKey: drop the key's values and class, unlink it from its parent and hide
    /// the hive's copy of it.
    fn delete_key(&mut self, key: &str) {
        for val in self.by_key.remove(key).unwrap_or_default() {
            self.values.remove(&(key.to_string(), val));
        }
        self.created.remove(key);
        self.children.remove(key);
        if let Some(i) = key.rfind('\\')
            && let Some(set) = self.children.get_mut(&key[..i])
        {
            set.remove(&key[i + 1..]);
        }
        self.masked.insert(canonical_reg_path(key));
    }

    /// The hive's copy of `key` was deleted (directly or with an ancestor).
    fn hive_masked(&self, key: &str) -> bool {
        if self.masked.is_empty() {
            return false;
        }
        let canon = canonical_reg_path(key);
        let mut path = canon.as_str();
        loop {
            if self.masked.contains(path) {
                return true;
            }
            match path.rfind('\\') {
                Some(i) if i > 0 => path = &path[..i],
                _ => return false,
            }
        }
    }

    /// Class of a key created through the overlay (the hive's class does not apply).
    fn class_of(&self, key: &str) -> Option<&Vec<u16>> {
        self.created.get(key)
    }

    fn get(&self, key: &str, val: &str) -> Option<&(u32, Vec<u8>)> {
        self.values.get(&(key.to_string(), val.to_string()))
    }

    fn contains(&self, key: &str, val: &str) -> bool {
        self.get(key, val).is_some()
    }

    fn insert(&mut self, key: String, val: String, ty: u32, data: Vec<u8>) {
        if !self.by_key.contains_key(&key) {
            self.index_ancestors(&key);
        }
        self.by_key
            .entry(key.clone())
            .or_default()
            .insert(val.clone());
        self.values.insert((key, val), (ty, data));
    }

    fn remove(&mut self, key: &str, val: &str) {
        if self
            .values
            .remove(&(key.to_string(), val.to_string()))
            .is_some()
            && let Some(set) = self.by_key.get_mut(key)
        {
            set.remove(val);
        }
    }

    fn clear(&mut self) {
        self.values.clear();
        self.by_key.clear();
        self.children.clear();
        self.created.clear();
        self.masked.clear();
    }

    /// Live journal records: values, created keys and deletion masks.
    fn len(&self) -> usize {
        self.values.len() + self.created.len() + self.masked.len()
    }

    /// The key holds values, was created, or has stored descendants.
    fn key_exists(&self, key: &str) -> bool {
        self.by_key.contains_key(key)
            || self.children.contains_key(key)
            || self.created.contains_key(key)
    }

    fn subkeys<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a String> + 'a {
        self.children.get(key).into_iter().flatten()
    }

    fn values_of<'a>(
        &'a self,
        key: &'a str,
    ) -> impl Iterator<Item = (&'a String, &'a (u32, Vec<u8>))> + 'a {
        self.by_key
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(move |v| {
                self.values
                    .get_key_value(&(key.to_string(), v.clone()))
                    .map(|((_, name), d)| (name, d))
            })
    }

    fn iter(&self) -> impl Iterator<Item = (&(String, String), &(u32, Vec<u8>))> {
        self.values.iter()
    }
}

fn reg_record(key: &str, val: &str, ty: u32, data: &[u8]) -> Vec<u8> {
    let (kb, vb) = (key.as_bytes(), val.as_bytes());
    let mut out = Vec::with_capacity(REG_RECORD_HEADER_LEN + kb.len() + vb.len() + data.len());
    out.extend_from_slice(&(kb.len() as u32).to_le_bytes());
    out.extend_from_slice(&(vb.len() as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(kb);
    out.extend_from_slice(vb);
    out.extend_from_slice(data);
    out
}

/// Apply complete records from `buf` to `map`; returns (bytes consumed, records applied).
fn apply_reg_records(buf: &[u8], map: &mut RegOverlay) -> (usize, usize) {
    let u32_at = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().expect("4 bytes")) as usize;
    let (mut off, mut n) = (0usize, 0usize);
    while off + REG_RECORD_HEADER_LEN <= buf.len() {
        let (klen, vlen, ty, dlen) = (
            u32_at(off),
            u32_at(off + 4),
            u32_at(off + 8) as u32,
            u32_at(off + 12),
        );
        let body = off + REG_RECORD_HEADER_LEN;
        let Some(end) = body
            .checked_add(klen)
            .and_then(|x| x.checked_add(vlen))
            .and_then(|x| x.checked_add(dlen))
            .filter(|&e| e <= buf.len())
        else {
            break; // incomplete tail: another process is mid-append
        };
        let k = String::from_utf8_lossy(&buf[body..body + klen]).into_owned();
        let v = String::from_utf8_lossy(&buf[body + klen..body + klen + vlen]).into_owned();
        if ty == REG_TOMBSTONE_TYPE {
            map.remove(&k, &v);
        } else if ty == REG_KEY_CREATE_TYPE {
            let units = buf[body + klen + vlen..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|ch| u16::from_le_bytes(*ch))
                .collect();
            map.create_key(k, units);
        } else if ty == REG_KEY_DELETE_TYPE {
            map.delete_key(&k);
        } else {
            map.insert(k, v, ty, buf[body + klen + vlen..end].to_vec());
        }
        off = end;
        n += 1;
    }
    (off, n)
}

/// Run `f` while holding a shared or exclusive lock on the journal's lock file.
fn with_reg_lock<R>(exclusive: bool, f: impl FnOnce() -> R) -> R {
    let lock_path = user_reg_path().with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lock_path)
        .ok();
    if let Some(l) = &lock {
        let op = if exclusive { LOCK_EX } else { LOCK_SH };
        unsafe { syscall(SYS_FLOCK, i64::from(l.as_raw_fd()), op) };
    }
    f() // the lock is released when `lock` is dropped (fd closed)
}

fn sync_persisted_user_reg(st: &mut NtState) {
    let path = user_reg_path();
    let Ok(meta) = std::fs::metadata(&path) else {
        return;
    };
    let (ino, len) = (meta.ino(), meta.len());
    let (start, base_records) = match st.persisted_reg_pos {
        Some((i, pos, _)) if i == ino && pos == len => return,
        Some((i, pos, recs)) if i == ino && pos < len => (pos, recs),
        _ => (0, 0),
    };
    let Ok(mut f) = File::open(&path) else {
        return;
    };
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_err() || f.read_to_end(&mut buf).is_err() {
        return;
    }
    let body_start = if start == 0 {
        if buf.len() < REG_JOURNAL_MAGIC.len()
            || &buf[..REG_JOURNAL_MAGIC.len()] != REG_JOURNAL_MAGIC
        {
            return;
        }
        st.persisted_reg.clear();
        REG_JOURNAL_MAGIC.len()
    } else {
        0
    };
    let (used, recs) = apply_reg_records(&buf[body_start..], &mut st.persisted_reg);
    st.persisted_reg_pos = Some((ino, start + (body_start + used) as u64, base_records + recs));
}

/// Rewrite the journal with only live values (caller holds the exclusive lock).
fn compact_persisted_user_reg(st: &mut NtState) {
    let path = user_reg_path();
    st.persisted_reg_pos = None;
    sync_persisted_user_reg(st);
    // Masks first: replaying a deletion after a re-creation would undo the re-creation.
    let mut out = REG_JOURNAL_MAGIC.to_vec();
    for k in &st.persisted_reg.masked {
        out.extend_from_slice(&reg_record(k, "", REG_KEY_DELETE_TYPE, &[]));
    }
    for (k, class) in &st.persisted_reg.created {
        out.extend_from_slice(&reg_record(
            k,
            "",
            REG_KEY_CREATE_TYPE,
            &utf16_le_bytes(class),
        ));
    }
    for ((k, v), (ty, d)) in st.persisted_reg.iter() {
        out.extend_from_slice(&reg_record(k, v, *ty, d));
    }
    let pid = unsafe { getpid() as u32 };
    let tmp = path.with_extension(format!("bin.{pid}.tmp"));
    if std::fs::write(&tmp, &out).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
        st.persisted_reg_pos = std::fs::metadata(&path)
            .ok()
            .map(|m| (m.ino(), m.len(), st.persisted_reg.len()));
    }
}

/// Append one change to the journal and apply it locally.
fn append_persisted_user_reg(st: &mut NtState, key: &str, val: &str, ty: u32, data: &[u8]) {
    let path = user_reg_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let journal_missing = || {
        std::fs::metadata(&path)
            .map(|m| m.len() == 0)
            .unwrap_or(true)
    };
    if journal_missing() {
        with_reg_lock(true, || {
            if journal_missing() {
                let _ = std::fs::write(&path, REG_JOURNAL_MAGIC);
            }
        });
    }
    let rec = reg_record(key, val, ty, data);
    with_reg_lock(false, || {
        if let Ok(mut f) = OpenOptions::new().append(true).open(&path) {
            // One O_APPEND write per record keeps concurrent appenders from interleaving.
            let _ = f.write_all(&rec);
        }
    });
    sync_persisted_user_reg(st);
    let recs = st.persisted_reg_pos.map(|(_, _, r)| r).unwrap_or(0);
    let dead = recs.saturating_sub(st.persisted_reg.len());
    if dead >= REG_COMPACT_MIN_DEAD && dead > st.persisted_reg.len() * REG_COMPACT_DEAD_RATIO {
        with_reg_lock(true, || compact_persisted_user_reg(st));
    }
}

fn persist_reg_set(st: &mut NtState, key: &str, val: &str, ty: u32, data: &[u8]) {
    append_persisted_user_reg(st, key, val, ty, data);
}

fn persist_reg_delete(st: &mut NtState, key: &str, val: &str) {
    append_persisted_user_reg(st, key, val, REG_TOMBSTONE_TYPE, &[]);
}

fn persist_reg_create_key(st: &mut NtState, key: &str, class: &[u16]) {
    append_persisted_user_reg(st, key, "", REG_KEY_CREATE_TYPE, &utf16_le_bytes(class));
}

/// NtDeleteKey: a key with subkeys cannot be deleted; hive roots never.
fn nt_delete_key(key_h: u64) -> i32 {
    const STATUS_CANNOT_DELETE: i32 = 0xC000_0121u32 as i32;
    const HIVE_ROOTS: [&str; 9] = [
        "\\registry",
        "\\registry\\machine",
        "\\registry\\machine\\software",
        "\\registry\\machine\\system",
        "\\registry\\machine\\sam",
        "\\registry\\machine\\security",
        "\\registry\\user",
        "\\registry\\user\\.default",
        "\\registry\\machine\\system\\currentcontrolset",
    ];
    with_nt(|st| {
        let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
            return STATUS_INVALID_HANDLE;
        };
        let p = path.trim_end_matches('\\').to_string();
        if HIVE_ROOTS.contains(&p.as_str()) || !collect_reg_subkeys(st, &p).is_empty() {
            return STATUS_CANNOT_DELETE;
        }
        append_persisted_user_reg(st, &p, "", REG_KEY_DELETE_TYPE, &[]);
        st.reg_values.retain(|(k, _), _| k != &p);
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(std::io::stderr(), "[gbexec-reg] NtDeleteKey('{p}')");
        }
        STATUS_SUCCESS
    })
}

fn utf16_le_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

/// The key exists in a mounted hive, the persisted overlay, or the in-memory values.
fn reg_key_exists(st: &mut NtState, path: &str) -> bool {
    let p = path.trim_end_matches('\\');
    if matches!(
        p,
        "\\registry"
            | "\\registry\\machine"
            | "\\registry\\machine\\software"
            | "\\registry\\machine\\system"
            | "\\registry\\machine\\system\\currentcontrolset"
            | "\\registry\\user"
            | "\\registry\\user\\.default"
    ) {
        return true;
    }
    if resolve_hive_key(st, p).is_some() {
        return true;
    }
    sync_persisted_user_reg(st);
    if st.persisted_reg.key_exists(p) {
        return true;
    }
    let prefix = format!("{p}\\");
    st.reg_values
        .keys()
        .any(|(k, _)| k == p || k.starts_with(&prefix))
}

fn nt_set_value_key(args: &[u64; 11]) -> i32 {
    let key_h = args[0];
    let val_name = read_unicode_string(args[1] as *const UnicodeString)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ty = args[3] as u32;
    let data_ptr = args[4] as *const u8;
    let data_len = ((args[5] as u32) as usize).min(1 << 20);
    let data = if data_ptr.is_null() || data_len == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(data_ptr, data_len) }.to_vec()
    };
    with_nt(|st| {
        if let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) {
            let p = path.trim_end_matches('\\').to_string();
            persist_reg_set(st, &p, &val_name, ty, &data);
            st.reg_values.insert((p, val_name), (ty, data));
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        }
    })
}

fn nt_delete_value_key(args: &[u64; 11]) -> i32 {
    let key_h = args[0];
    let val_name = read_unicode_string(args[1] as *const UnicodeString)
        .unwrap_or_default()
        .to_ascii_lowercase();
    with_nt(|st| {
        if let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) {
            let p = path.trim_end_matches('\\').to_string();
            sync_persisted_user_reg(st);
            st.reg_values.remove(&(p.clone(), val_name.clone()));
            if st.persisted_reg.contains(&p, &val_name) {
                persist_reg_delete(st, &p, &val_name);
            }
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        }
    })
}

fn nt_query_system_information(args: &[u64; 11]) -> i32 {
    let class = args[0] as u32;
    let out = args[1] as *mut u8;
    let len = args[2] as usize;
    let ret_len = args[3] as *mut u32;
    match class {
        0 | 0x3E => {
            // SYSTEM_BASIC_INFORMATION / SystemEmulationBasicInformation (64 bytes on x64)
            if !ret_len.is_null() {
                unsafe { *ret_len = 64 };
            }
            if out.is_null() || len < 64 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(out, 0, 64);
                ptr::copy_nonoverlapping(156_250u32.to_le_bytes().as_ptr(), out.add(0x04), 4); // TimerResolution
                ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), out.add(0x08), 4); // PageSize
                let phys_pages = crate::runtime::host_total_pages();
                let ncpu = crate::runtime::host_cpu_count();
                let mask = crate::runtime::host_cpu_affinity_mask();
                ptr::copy_nonoverlapping(phys_pages.to_le_bytes().as_ptr(), out.add(0x0C), 4); // NumberOfPhysicalPages
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(0x10), 4); // LowestPhysicalPageNumber
                ptr::copy_nonoverlapping(phys_pages.to_le_bytes().as_ptr(), out.add(0x14), 4); // HighestPhysicalPageNumber
                ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), out.add(0x18), 4); // AllocationGranularity
                ptr::copy_nonoverlapping(0x10000u64.to_le_bytes().as_ptr(), out.add(0x20), 8); // MinimumUserModeAddress
                ptr::copy_nonoverlapping(
                    0x7FFF_FFFE_FFFFu64.to_le_bytes().as_ptr(),
                    out.add(0x28),
                    8,
                ); // MaximumUserModeAddress
                ptr::copy_nonoverlapping(mask.to_le_bytes().as_ptr(), out.add(0x30), 8); // ActiveProcessorsAffinityMask
                *out.add(0x38) = ncpu as u8; // NumberOfProcessors
            }
            STATUS_SUCCESS
        }
        0x23 => {
            // SystemKernelDebuggerInformation (2 bytes):
            // byte 0 = KernelDebuggerEnabled (0), byte 1 = KernelDebuggerNotPresent (1)
            if !ret_len.is_null() {
                unsafe { *ret_len = 2 };
            }
            if out.is_null() || len < 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                *out = 0;
                *out.add(1) = 1;
            }
            STATUS_SUCCESS
        }
        0x67 => {
            // SystemCodeIntegrityInformation (8 bytes):
            // +0x00 Length = 8, +0x04 CodeIntegrityOptions = CODEINTEGRITY_OPTION_ENABLED (0x01)
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if out.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), out, 4);
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(4), 4);
            }
            STATUS_SUCCESS
        }
        1 => {
            // SystemProcessorInformation (12 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 12 };
            }
            if out.is_null() || len < 12 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(out, 0, 12);
                ptr::copy_nonoverlapping(9u16.to_le_bytes().as_ptr(), out, 2); // PROCESSOR_ARCHITECTURE_AMD64
                ptr::copy_nonoverlapping(6u16.to_le_bytes().as_ptr(), out.add(2), 2);
            }
            STATUS_SUCCESS
        }
        2 => {
            // SystemPerformanceInformation (344 bytes on x64): feeds GlobalMemoryStatusEx
            const SZ: usize = 344;
            if !ret_len.is_null() {
                unsafe { *ret_len = SZ as u32 };
            }
            if out.is_null() || len < 64 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let n = len.min(SZ);
            let mem = crate::runtime::host_mem_info();
            let avail_pages = (mem.available_bytes / 4096).min(u32::MAX as u64) as u32;
            let commit_pages = (mem.committed_bytes / 4096).min(u32::MAX as u64) as u32;
            let limit_pages = (mem.commit_limit_bytes / 4096).min(u32::MAX as u64) as u32;
            unsafe {
                ptr::write_bytes(out, 0, n);
                // +0x30 AvailablePages, +0x34 CommittedPages, +0x38 CommitLimit, +0x3C PeakCommitment
                ptr::copy_nonoverlapping(avail_pages.to_le_bytes().as_ptr(), out.add(0x30), 4);
                ptr::copy_nonoverlapping(commit_pages.to_le_bytes().as_ptr(), out.add(0x34), 4);
                ptr::copy_nonoverlapping(limit_pages.to_le_bytes().as_ptr(), out.add(0x38), 4);
                ptr::copy_nonoverlapping(commit_pages.to_le_bytes().as_ptr(), out.add(0x3C), 4);
            }
            STATUS_SUCCESS
        }
        3 => {
            // SystemTimeOfDayInformation (48 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 48 };
            }
            if out.is_null() || len < 48 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let now = current_filetime();
            unsafe {
                ptr::write_bytes(out, 0, 48);
                ptr::copy_nonoverlapping(
                    now.saturating_sub(600_000_000).to_le_bytes().as_ptr(),
                    out,
                    8,
                );
                ptr::copy_nonoverlapping(now.to_le_bytes().as_ptr(), out.add(8), 8);
            }
            STATUS_SUCCESS
        }
        5 => {
            // SystemProcessInformation: real running process tree from /proc
            // Feeds real Windows 11 kernel32!CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS).
            const STRUCT_SZ: usize = 256; // sizeof(SYSTEM_PROCESS_INFORMATION) on x64
            let mut procs: Vec<(u64, u64, Vec<u16>)> = Vec::new();
            if let Ok(rd) = std::fs::read_dir("/proc") {
                for ent in rd.flatten() {
                    let fname = ent.file_name();
                    let Some(ps) = fname.to_str() else { continue };
                    let Ok(pid) = ps.parse::<u64>() else { continue };
                    let ppid = std::fs::read_to_string(ent.path().join("status"))
                        .ok()
                        .and_then(|s| {
                            s.lines().find_map(|l| {
                                l.strip_prefix("PPid:")
                                    .and_then(|v| v.trim().parse::<u64>().ok())
                            })
                        })
                        .unwrap_or(0);
                    let img_name = std::fs::read(ent.path().join("cmdline"))
                        .ok()
                        .and_then(|bytes| {
                            bytes.split(|&b| b == 0).find_map(|arg| {
                                let s = core::str::from_utf8(arg).ok()?;
                                if s.to_ascii_lowercase().ends_with(".exe") {
                                    let base = s.rsplit(['/', '\\']).next().unwrap_or(s);
                                    Some(base.to_string())
                                } else {
                                    None
                                }
                            })
                        })
                        .or_else(|| {
                            std::fs::read_to_string(ent.path().join("comm"))
                                .ok()
                                .map(|s| s.trim().to_string())
                        })
                        .unwrap_or_else(|| "process".into());
                    let u16s: Vec<u16> =
                        img_name.encode_utf16().chain(core::iter::once(0)).collect();
                    procs.push((pid, ppid, u16s));
                }
            }
            let mut total = 0usize;
            for (_, _, u16s) in &procs {
                total += (STRUCT_SZ + u16s.len() * 2 + 7) & !7;
            }
            let total = total.max(STRUCT_SZ);
            if !ret_len.is_null() {
                unsafe { *ret_len = total as u32 };
            }
            if out.is_null() || len < total {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_bytes(out, 0, total) };
            let mut off = 0usize;
            for (idx, (pid, ppid, u16s)) in procs.iter().enumerate() {
                let entry_sz = (STRUCT_SZ + u16s.len() * 2 + 7) & !7;
                let is_last = idx + 1 == procs.len();
                let next_off = if is_last { 0u32 } else { entry_sz as u32 };
                let str_bytes = ((u16s.len() - 1) * 2) as u16;
                let max_bytes = (u16s.len() * 2) as u16;
                unsafe {
                    let p = out.add(off);
                    let str_ptr = p.add(STRUCT_SZ) as u64;
                    ptr::copy_nonoverlapping(next_off.to_le_bytes().as_ptr(), p, 4);
                    ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), p.add(0x04), 4); // NumberOfThreads
                    ptr::copy_nonoverlapping(str_bytes.to_le_bytes().as_ptr(), p.add(0x38), 2);
                    ptr::copy_nonoverlapping(max_bytes.to_le_bytes().as_ptr(), p.add(0x3A), 2);
                    ptr::copy_nonoverlapping(str_ptr.to_le_bytes().as_ptr(), p.add(0x40), 8);
                    ptr::copy_nonoverlapping(8i32.to_le_bytes().as_ptr(), p.add(0x48), 4); // BasePriority
                    let win_pid = if *pid == 1 { 4u64 } else { *pid << 2 };
                    let win_ppid = if *ppid == 0 {
                        0u64
                    } else if *ppid == 1 {
                        4u64
                    } else {
                        *ppid << 2
                    };
                    ptr::copy_nonoverlapping(win_pid.to_le_bytes().as_ptr(), p.add(0x50), 8); // UniqueProcessId
                    ptr::copy_nonoverlapping(win_ppid.to_le_bytes().as_ptr(), p.add(0x58), 8); // InheritedFromUniqueProcessId
                    ptr::copy_nonoverlapping(64u32.to_le_bytes().as_ptr(), p.add(0x60), 4); // HandleCount
                    ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(0x64), 4); // SessionId
                    for (i, &u) in u16s.iter().enumerate() {
                        ptr::copy_nonoverlapping(
                            u.to_le_bytes().as_ptr(),
                            p.add(STRUCT_SZ + i * 2),
                            2,
                        );
                    }
                }
                off += entry_sz;
            }
            STATUS_SUCCESS
        }
        0x49 => {
            // SystemLogicalProcessorInformation (class 73): feeds KernelBase!GetLogicalProcessorInformation.
            // Each SYSTEM_LOGICAL_PROCESSOR_INFORMATION entry is 32 bytes on x64:
            //   +0x00 ProcessorMask (u64), +0x08 Relationship (u32), +0x10 union (16 bytes)
            let ncpu = crate::runtime::host_cpu_count() as usize;
            let all_mask: u64 = crate::runtime::host_cpu_affinity_mask();
            // Emit: ncpu cores + ncpu L1I + ncpu L1D + ncpu L2 + 1 L3 + 1 NumaNode + 1 Package
            let mut recs: Vec<[u8; 32]> = Vec::with_capacity(ncpu * 4 + 3);
            for i in 0..ncpu {
                let mask = 1u64.wrapping_shl(i as u32);
                // RelationProcessorCore (0)
                let mut core_r = [0u8; 32];
                core_r[0..8].copy_from_slice(&mask.to_le_bytes());
                core_r[8..12].copy_from_slice(&0u32.to_le_bytes());
                recs.push(core_r);
                // L1 Instruction cache (RelationCache = 2, Level=1, Assoc=8, Line=64, Size=32KB, Type=1)
                let mut l1i = [0u8; 32];
                l1i[0..8].copy_from_slice(&mask.to_le_bytes());
                l1i[8..12].copy_from_slice(&2u32.to_le_bytes());
                l1i[16] = 1;
                l1i[17] = 8;
                l1i[18..20].copy_from_slice(&64u16.to_le_bytes());
                l1i[20..24].copy_from_slice(&(32 * 1024u32).to_le_bytes());
                l1i[24..28].copy_from_slice(&1u32.to_le_bytes());
                recs.push(l1i);
                // L1 Data cache (Level=1, Assoc=8, Line=64, Size=32KB, Type=2)
                let mut l1d = l1i;
                l1d[24..28].copy_from_slice(&2u32.to_le_bytes());
                recs.push(l1d);
                // L2 Unified cache (Level=2, Assoc=8, Line=64, Size=256KB, Type=0)
                let mut l2 = [0u8; 32];
                l2[0..8].copy_from_slice(&mask.to_le_bytes());
                l2[8..12].copy_from_slice(&2u32.to_le_bytes());
                l2[16] = 2;
                l2[17] = 8;
                l2[18..20].copy_from_slice(&64u16.to_le_bytes());
                l2[20..24].copy_from_slice(&(256 * 1024u32).to_le_bytes());
                l2[24..28].copy_from_slice(&0u32.to_le_bytes());
                recs.push(l2);
            }
            // Shared L3 Unified cache (Level=3, Assoc=16, Line=64, Size=8MB, Type=0)
            let mut l3 = [0u8; 32];
            l3[0..8].copy_from_slice(&all_mask.to_le_bytes());
            l3[8..12].copy_from_slice(&2u32.to_le_bytes());
            l3[16] = 3;
            l3[17] = 16;
            l3[18..20].copy_from_slice(&64u16.to_le_bytes());
            l3[20..24].copy_from_slice(&(8 * 1024 * 1024u32).to_le_bytes());
            l3[24..28].copy_from_slice(&0u32.to_le_bytes());
            recs.push(l3);
            // RelationNumaNode (1)
            let mut numa = [0u8; 32];
            numa[0..8].copy_from_slice(&all_mask.to_le_bytes());
            numa[8..12].copy_from_slice(&1u32.to_le_bytes());
            recs.push(numa);
            // RelationProcessorPackage (3)
            let mut pkg = [0u8; 32];
            pkg[0..8].copy_from_slice(&all_mask.to_le_bytes());
            pkg[8..12].copy_from_slice(&3u32.to_le_bytes());
            recs.push(pkg);

            let needed = recs.len() * 32;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if out.is_null() || len < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            for (idx, rec) in recs.iter().enumerate() {
                unsafe {
                    ptr::copy_nonoverlapping(rec.as_ptr(), out.add(idx * 32), 32);
                }
            }
            STATUS_SUCCESS
        }
        0xB6 => {
            // SystemMemoryUsageInformation (56 bytes on Win11 x64): feeds KernelBase!GlobalMemoryStatusEx
            // +0x00 TotalPhysicalBytes, +0x08 AvailableBytes, +0x10 ResidentAvailableBytes,
            // +0x18 CommittedBytes, +0x20 SharedCommittedBytes, +0x28 CommitLimitBytes, +0x30 PeakCommitmentBytes
            const SZ: usize = 56;
            if !ret_len.is_null() {
                unsafe { *ret_len = SZ as u32 };
            }
            if out.is_null() || len < SZ {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mem = crate::runtime::host_mem_info();
            let total_phys: u64 = mem.total_bytes;
            let avail_phys: u64 = mem.available_bytes;
            let committed: u64 = mem.committed_bytes;
            let shared: u64 = mem.shared_bytes;
            let commit_limit: u64 = mem.commit_limit_bytes;
            unsafe {
                ptr::write_bytes(out, 0, SZ);
                ptr::copy_nonoverlapping(total_phys.to_le_bytes().as_ptr(), out, 8);
                ptr::copy_nonoverlapping(avail_phys.to_le_bytes().as_ptr(), out.add(0x08), 8);
                ptr::copy_nonoverlapping(avail_phys.to_le_bytes().as_ptr(), out.add(0x10), 8);
                ptr::copy_nonoverlapping(committed.to_le_bytes().as_ptr(), out.add(0x18), 8);
                ptr::copy_nonoverlapping(shared.to_le_bytes().as_ptr(), out.add(0x20), 8);
                ptr::copy_nonoverlapping(commit_limit.to_le_bytes().as_ptr(), out.add(0x28), 8);
                ptr::copy_nonoverlapping(committed.to_le_bytes().as_ptr(), out.add(0x30), 8);
            }
            STATUS_SUCCESS
        }
        0xB9 => STATUS_INVALID_INFO_CLASS, // SystemWarbird encrypted code-block decrypt (unsupported)
        _ => {
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len.min(64)) };
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = len.min(64) as u32 };
            }
            STATUS_SUCCESS
        }
    }
}

pub fn record_process_exit_code(pid: u32, code: u32) {
    if pid == 0 {
        return;
    }
    let path = format!("/dev/shm/gb_exit_{pid}");
    let _ = std::fs::write(&path, code.to_le_bytes());
    if pid == std::process::id() {
        // This process is exiting: nobody may allocate in it any more.
        crate::remote_vm::remove_own_arena();
    }
}

fn read_process_exit_code(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let path = format!("/dev/shm/gb_exit_{pid}");
    let bytes = std::fs::read(&path).ok()?;
    if bytes.len() >= 4 {
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else {
        None
    }
}

fn clear_process_exit_code(pid: u32) {
    if pid != 0 {
        let _ = std::fs::remove_file(format!("/dev/shm/gb_exit_{pid}"));
    }
}

fn nt_query_information_process(args: &[u64; 11]) -> i32 {
    let proc_h = args[0];
    ensure_remote_handle_imported(proc_h);
    let class = args[1] as u32;
    let out = args[2] as *mut u8;
    let len = args[3] as usize;
    let ret_len = args[4] as *mut u32;
    // Authentic NT ProbeForWrite validation on user-mode output pointers:
    // invalid/unmapped non-null pointers (e.g., ret_len = 0x1) return STATUS_ACCESS_VIOLATION
    // before modifying *out.
    const MM_USER_PROBE_MIN: usize = 0x1_0000;
    const MM_USER_PROBE_MAX: usize = 0x0000_7FFF_FFFF_0000;
    if !ret_len.is_null() {
        let addr = ret_len as usize;
        if !(MM_USER_PROBE_MIN..MM_USER_PROBE_MAX).contains(&addr) {
            return 0xC000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
    }
    if !out.is_null() {
        let addr = out as usize;
        if !(MM_USER_PROBE_MIN..MM_USER_PROBE_MAX).contains(&addr) {
            return 0xC000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
    } else if len > 0 {
        return 0xC000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    match class {
        0 => {
            // ProcessBasicInformation (48 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 48 };
            }
            if out.is_null() || len < 48 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let peb = PEB_ADDRESS.load(Ordering::Acquire);
            let child_info = with_nt(|st| match st.handles.get(&proc_h) {
                Some(NtObject::Process { child, pid }) => Some((Arc::clone(child), *pid)),
                _ => None,
            });
            let (exit_st, pid, ppid) = if let Some((ch, pid)) = child_info {
                let st = if let Ok(mut g) = ch.lock()
                    && let Some(c) = g.as_mut()
                {
                    match c.try_wait() {
                        Ok(Some(es)) => {
                            if let Some(full_code) = read_process_exit_code(pid) {
                                full_code
                            } else if let Some(code) = es.code() {
                                code as u32
                            } else {
                                match es.signal() {
                                    Some(11 | 7) => 0xC000_0005u32, // STATUS_ACCESS_VIOLATION
                                    Some(4) => 0xC000_001Du32,      // STATUS_ILLEGAL_INSTRUCTION
                                    Some(6) => 0xC000_0409u32,      // STATUS_STACK_BUFFER_OVERRUN
                                    _ => 0xC000_0001u32,            // STATUS_UNSUCCESSFUL
                                }
                            }
                        }
                        _ => 259u32, // STILL_ACTIVE
                    }
                } else if pid_is_alive_non_zombie(pid) {
                    259u32 // STILL_ACTIVE
                } else {
                    read_process_exit_code(pid).unwrap_or(0)
                };
                let pp = std::fs::read_to_string(format!("/proc/{pid}/status"))
                    .ok()
                    .and_then(|s| {
                        s.lines().find_map(|l| {
                            l.strip_prefix("PPid:")
                                .and_then(|v| v.trim().parse::<u64>().ok())
                        })
                    })
                    .unwrap_or(0);
                (st, pid as u64, pp)
            } else {
                let my_pid = unsafe { getpid() } as u64;
                let pp = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|s| {
                        s.lines().find_map(|l| {
                            l.strip_prefix("PPid:")
                                .and_then(|v| v.trim().parse::<u64>().ok())
                        })
                    })
                    .unwrap_or(0);
                (259u32, my_pid, pp)
            };
            let win_pid = if pid == 1 { 4u64 } else { pid << 2 };
            let win_ppid = if ppid == 0 {
                0u64
            } else if ppid == 1 {
                4u64
            } else {
                ppid << 2
            };
            unsafe {
                ptr::write_bytes(out, 0, 48);
                ptr::copy_nonoverlapping(exit_st.to_le_bytes().as_ptr(), out, 4);
                ptr::copy_nonoverlapping(peb.to_le_bytes().as_ptr(), out.add(8), 8);
                ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out.add(16), 8);
                ptr::copy_nonoverlapping(win_pid.to_le_bytes().as_ptr(), out.add(32), 8);
                ptr::copy_nonoverlapping(win_ppid.to_le_bytes().as_ptr(), out.add(40), 8);
            }
            STATUS_SUCCESS
        }
        7 => {
            // ProcessDebugPort (8 bytes = 0: no kernel debugger attached)
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let init_val = if !out.is_null() && len >= 8 {
                    unsafe { ptr::read_unaligned(out as *const u64) }
                } else {
                    0
                };
                eprintln!(
                    "[gbexec-nt] ProcessDebugPort(h=0x{proc_h:x}, out=0x{:x}, len={len}, ret_len=0x{:x}, init=0x{init_val:x}) -> 0",
                    out as usize, ret_len as usize
                );
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if out.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_bytes(out, 0, 8) };
            STATUS_SUCCESS
        }
        30 => {
            // ProcessDebugObjectHandle (0x1E): authentic Windows 10/11 ntoskrnl requires
            // len == sizeof(HANDLE) (8), zeroes *ProcessInformation, then writes
            // *ReturnLength = sizeof(HANDLE) (8) AFTER *ProcessInformation (even when
            // out == ret_len!), and returns STATUS_PORT_NOT_SET (0xC0000353).
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let init_val = if !out.is_null() && len >= 8 {
                    unsafe { ptr::read_unaligned(out as *const u64) }
                } else {
                    0
                };
                eprintln!(
                    "[gbexec-nt] ProcessDebugObjectHandle(h=0x{proc_h:x}, out=0x{:x}, len={len}, ret_len=0x{:x}, init=0x{init_val:x}) -> STATUS_PORT_NOT_SET",
                    out as usize, ret_len as usize
                );
            }
            if out.is_null() || len != 8 {
                if !ret_len.is_null() {
                    unsafe { *ret_len = 8 };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_bytes(out, 0, 8) };
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            0xC000_0353u32 as i32 // STATUS_PORT_NOT_SET
        }
        31 => {
            // ProcessDebugFlags (0x1F): 4 bytes; bit 0 (NoDebugInherit = 1) means NOT being debugged.
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if out.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        26 => {
            // ProcessWow64Information (8 bytes = PEB32 address for WoW64 processes, 0 for native 64-bit)
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if out.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let peb32 = PEB32_ADDRESS.load(Ordering::Acquire);
            unsafe { ptr::copy_nonoverlapping(peb32.to_le_bytes().as_ptr(), out, 8) };
            STATUS_SUCCESS
        }
        24 => {
            // ProcessSessionInformation (4 bytes, matching PEB->SessionId)
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if out.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let sid = crate::process_session_id();
            unsafe { ptr::copy_nonoverlapping(sid.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        45 => {
            // ProcessGroupInformation (class 0x2D): array of USHORT processor group numbers ([0])
            if !ret_len.is_null() {
                unsafe { *ret_len = 2 };
            }
            if out.is_null() || len < 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::copy_nonoverlapping(0u16.to_le_bytes().as_ptr(), out, 2) };
            STATUS_SUCCESS
        }
        36 => {
            // ProcessCookie (4 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if out.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::copy_nonoverlapping(0x5A3C_9E17u32.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        27 | 43 => {
            // ProcessImageFileName / ProcessImageFileNameWin32 (UNICODE_STRING + buffer)
            let target_pid = if proc_h == u64::MAX || proc_h == 0 {
                None
            } else {
                with_nt(|st| match st.handles.get(&proc_h) {
                    Some(NtObject::Process { pid, .. }) => Some(*pid),
                    _ => None,
                })
            };
            let linux_exe = if let Some(pid) = target_pid {
                std::fs::read(format!("/proc/{pid}/cmdline"))
                    .ok()
                    .and_then(|bytes| {
                        bytes.split(|&b| b == 0).find_map(|arg| {
                            let s = core::str::from_utf8(arg).ok()?;
                            let low = s.to_ascii_lowercase();
                            if low.ends_with(".exe") {
                                Some(s.to_string())
                            } else {
                                None
                            }
                        })
                    })
                    .unwrap_or_else(|| "/app.exe".into())
            } else {
                MAIN_EXE_PATH
                    .lock()
                    .map(|s| s.clone())
                    .unwrap_or_else(|_| "/app.exe".into())
            };
            let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
            let win32 = host_path_to_win32(&linux_exe, win_root.as_deref(), &drive_c_dir());
            let p = if class == 27 {
                // The NT name: both drives live on the one volume device.
                format!("{VOLUME_DEVICE}{}", &win32[2..])
            } else {
                win32
            };
            let units: Vec<u16> = p.encode_utf16().chain(core::iter::once(0)).collect();
            let need = 16 + units.len() * 2;
            if !ret_len.is_null() {
                unsafe { *ret_len = need as u32 };
            }
            if out.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let str_bytes = ((units.len() - 1) * 2) as u16;
            let max_bytes = (units.len() * 2) as u16;
            unsafe {
                let buf_ptr = out.add(16) as u64;
                ptr::copy_nonoverlapping(str_bytes.to_le_bytes().as_ptr(), out, 2);
                ptr::copy_nonoverlapping(max_bytes.to_le_bytes().as_ptr(), out.add(2), 2);
                ptr::copy_nonoverlapping(buf_ptr.to_le_bytes().as_ptr(), out.add(8), 8);
                for (i, &u) in units.iter().enumerate() {
                    ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(16 + i * 2), 2);
                }
            }
            STATUS_SUCCESS
        }
        _ => {
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = len as u32 };
            }
            STATUS_SUCCESS
        }
    }
}

/// Notification events the NT kernel creates during boot, with their initial state.
/// (`\SECURITY` events come from security initialization; the memory-condition events from
/// the memory manager, which reports ample free memory.)
const KERNEL_NAMED_EVENTS: [(&str, bool); 12] = [
    ("\\security\\lsa_authentication_initialized", false),
    // Set once a hard-error port is registered (csrss); none is, so it stays clear.
    ("\\kernelobjects\\systemerrorportready", false),
    ("\\kernelobjects\\lowmemorycondition", false),
    ("\\kernelobjects\\highmemorycondition", true),
    ("\\kernelobjects\\lowpagedpoolcondition", false),
    ("\\kernelobjects\\highpagedpoolcondition", true),
    ("\\kernelobjects\\lownonpagedpoolcondition", false),
    ("\\kernelobjects\\highnonpagedpoolcondition", true),
    ("\\kernelobjects\\lowcommitcondition", false),
    ("\\kernelobjects\\highcommitcondition", true),
    ("\\kernelobjects\\maximumcommitcondition", false),
    ("\\kernelobjects\\physicalmemorychange", false),
];

/// Initial state if `lower` (a lower-case object path) names a kernel-created event.
fn kernel_named_event(lower: &str) -> Option<bool> {
    KERNEL_NAMED_EVENTS
        .iter()
        .find(|(name, _)| *name == lower)
        .map(|(_, initial)| *initial)
}

fn open_shm_named_event(
    name: &str,
    create: bool,
    manual: bool,
    initial: bool,
) -> Option<(usize, bool, bool)> {
    let mut path = String::from("/dev/shm/gb_ntev_");
    for ch in name.chars().take(160) {
        path.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ch
        } else {
            '_'
        });
    }
    let mut existed = Path::new(&path).exists();
    if create && existed {
        // Check if existing file belongs to a dead process; if so, recreate cleanly.
        if let Ok(bytes) = std::fs::read(&path)
            && bytes.len() >= 12
        {
            let owner = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
            if owner != 0 && !Path::new(&format!("/proc/{owner}")).exists() {
                let _ = std::fs::remove_file(&path);
                existed = false;
            }
        }
    }
    let f = if create {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .ok()?
    } else {
        OpenOptions::new().read(true).write(true).open(&path).ok()?
    };
    let fd = f.as_raw_fd();
    if create && !existed {
        let _ = unsafe { syscall(SYS_FTRUNCATE, fd, 64) };
    }
    let mem = unsafe {
        mmap(
            ptr::null_mut(),
            64,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            0,
        )
    };
    if mem == MAP_FAILED {
        return None;
    }
    let manual_atom = unsafe { &*((mem as *const u8).add(4) as *const AtomicU32) };
    let owner_atom = unsafe { &*((mem as *const u8).add(8) as *const AtomicU32) };
    if create && !existed {
        manual_atom.store(u32::from(manual), Ordering::Release);
        owner_atom.store(unsafe { getpid() as u32 }, Ordering::Release);
        if initial {
            unsafe { (*(mem as *const AtomicU32)).store(1, Ordering::Release) };
        }
        Some((mem as usize, manual, false))
    } else {
        let owner_pid = owner_atom.load(Ordering::Acquire);
        if !create && owner_pid != 0 && !Path::new(&format!("/proc/{owner_pid}")).exists() {
            unsafe { munmap(mem, 64) };
            let _ = std::fs::remove_file(&path);
            return None;
        }
        let is_manual = manual_atom.load(Ordering::Acquire) != 0;
        Some((mem as usize, is_manual, existed))
    }
}

fn shm_event_set(shm_ptr: usize) {
    const SYS_FUTEX: i64 = 202;
    const FUTEX_WAKE: i64 = 1;
    if shm_ptr != 0 {
        unsafe {
            (*(shm_ptr as *const AtomicU32)).store(1, Ordering::Release);
            syscall(
                SYS_FUTEX,
                shm_ptr as i64,
                FUTEX_WAKE,
                i32::MAX as i64,
                0,
                0,
                0,
            );
        }
    }
}

fn shm_event_reset(shm_ptr: usize) {
    if shm_ptr != 0 {
        unsafe { (*(shm_ptr as *const AtomicU32)).store(0, Ordering::Release) };
    }
}

fn shm_event_is_set(shm_ptr: usize) -> bool {
    shm_ptr != 0 && unsafe { (*(shm_ptr as *const AtomicU32)).load(Ordering::Acquire) != 0 }
}

/// Converts a Linux host executable path into its NT `\Device\HarddiskVolume1\...`
/// image path using the active Windows root directory.
pub fn nt_image_path_for_host(host: &str) -> String {
    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
    let win32 = host_path_to_win32(host, win_root.as_deref(), &drive_c_dir());
    if win32.len() >= 2 && win32.as_bytes()[1] == b':' {
        format!("{VOLUME_DEVICE}{}", &win32[2..])
    } else {
        format!("{VOLUME_DEVICE}\\{}", win32.trim_start_matches('\\'))
    }
}

/// The Linux pid a process handle names: the pseudo handle (and the legacy 0) is this
/// process, a Process object its target.
pub(crate) fn process_handle_pid(h: u64) -> Option<i32> {
    const CURRENT_PROCESS: u64 = u64::MAX;
    const CURRENT_PROCESS_32: u64 = 0xFFFF_FFFF;
    if h == 0 || h == CURRENT_PROCESS || h == CURRENT_PROCESS_32 {
        return Some(unsafe { getpid() });
    }
    if h < NT_HANDLE_BASE {
        return kernel_ps::kernel_process_pid(h)
            .and_then(crate::runtime::linux_pid_from_win)
            .map(|p| p as i32);
    }
    if let Some(win_pid) = kernel_ps::kernel_process_pid(h) {
        return crate::runtime::linux_pid_from_win(win_pid).map(|p| p as i32);
    }
    with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Process { pid, .. }) => Some(*pid as i32),
        _ => None,
    })
}

/// Whether `h` names this process (the pseudo handle or an opened handle to itself).
pub(crate) fn process_handle_is_current(h: u64) -> bool {
    process_handle_pid(h) == Some(unsafe { getpid() })
}

/// Copy `len` bytes from this process's `src` to `dst` in process `pid`.
fn write_process_memory(pid: i32, dst: *mut u8, src: *const u8, len: usize) -> i32 {
    const SYS_PROCESS_VM_WRITEV: i64 = 311;
    const STATUS_PARTIAL_COPY: i32 = 0x8000_000Du32 as i32;
    #[repr(C)]
    struct Iovec {
        base: *const u8,
        len: usize,
    }
    if len == 0 {
        return STATUS_SUCCESS;
    }
    if pid == unsafe { getpid() } {
        unsafe { ptr::copy_nonoverlapping(src, dst, len) };
        return STATUS_SUCCESS;
    }
    let local = Iovec { base: src, len };
    let remote = Iovec { base: dst, len };
    let n = unsafe {
        syscall(
            SYS_PROCESS_VM_WRITEV,
            i64::from(pid),
            &local as *const Iovec as i64,
            1i64,
            &remote as *const Iovec as i64,
            1i64,
            0i64,
        )
    };
    if n == len as i64 {
        STATUS_SUCCESS
    } else {
        STATUS_PARTIAL_COPY
    }
}

/// KsecDD's client-memory ioctls, which lsasrv uses to hand results to its callers:
/// IOCTL_KSEC_ALLOC_VM { HANDLE Process; ULONG Size } -> PVOID,
/// IOCTL_KSEC_FREE_VM { HANDLE Process; PVOID Address },
/// IOCTL_KSEC_COPY_VM { HANDLE Process; PVOID Client; PVOID Local; ULONG Size; ULONG ToClient }.
/// Another process's memory comes from its remote-VM arena (see `remote_vm`).
fn ksec_client_vm_ioctl(code: u32, input: &[u8], out: *mut u8, out_len: usize) -> i32 {
    const IOCTL_KSEC_ALLOC_VM: u32 = 0x0039_004C;
    const IOCTL_KSEC_FREE_VM: u32 = 0x0039_0050;
    const IOCTL_KSEC_COPY_VM: u32 = 0x0039_0054;
    const MEM_COMMIT_RESERVE: u64 = 0x3000;
    const MEM_RELEASE: u64 = 0x8000;
    const PAGE_READWRITE: u64 = 0x04;
    const CURRENT_PROCESS: u64 = u64::MAX;
    let u64_at = |o: usize| {
        input
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    let u32_at = |o: usize| {
        input
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let Some(proc_h) = u64_at(0) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(pid) = process_handle_pid(proc_h) else {
        return STATUS_INVALID_HANDLE;
    };
    let is_self = pid == unsafe { getpid() };
    match code {
        IOCTL_KSEC_ALLOC_VM => {
            let (Some(size), true) = (u32_at(8), out_len >= 8 && !out.is_null()) else {
                return STATUS_INVALID_PARAMETER;
            };
            if !is_self {
                return match crate::remote_vm::alloc(pid, size as usize) {
                    Ok((addr, _)) => {
                        unsafe { ptr::write_unaligned(out as *mut u64, addr) };
                        STATUS_SUCCESS
                    }
                    Err(st) => st,
                };
            }
            let mut base = 0u64;
            let mut sz = u64::from(size);
            let mut a = [0u64; 11];
            a[0] = CURRENT_PROCESS;
            a[1] = (&mut base as *mut u64) as u64;
            a[3] = (&mut sz as *mut u64) as u64;
            a[4] = MEM_COMMIT_RESERVE;
            a[5] = PAGE_READWRITE;
            let st = unsafe { crate::runtime::handle_nt_alloc_vm(&a) };
            if st == STATUS_SUCCESS {
                unsafe { ptr::write_unaligned(out as *mut u64, base) };
            }
            st
        }
        IOCTL_KSEC_FREE_VM => {
            let Some(addr) = u64_at(8) else {
                return STATUS_INVALID_PARAMETER;
            };
            if !is_self {
                return crate::remote_vm::free(pid, addr);
            }
            let mut base = addr;
            let mut sz = 0u64;
            let mut a = [0u64; 11];
            a[0] = CURRENT_PROCESS;
            a[1] = (&mut base as *mut u64) as u64;
            a[2] = (&mut sz as *mut u64) as u64;
            a[3] = MEM_RELEASE;
            unsafe { crate::runtime::handle_nt_free_vm(&a) }
        }
        IOCTL_KSEC_COPY_VM => {
            let (Some(client), Some(local), Some(size), Some(to_client)) =
                (u64_at(8), u64_at(16), u32_at(24), u32_at(28))
            else {
                return STATUS_INVALID_PARAMETER;
            };
            if client == 0 || local == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            if to_client != 0 {
                write_process_memory(pid, client as *mut u8, local as *const u8, size as usize)
            } else if is_self {
                unsafe {
                    ptr::copy_nonoverlapping(client as *const u8, local as *mut u8, size as usize)
                };
                STATUS_SUCCESS
            } else {
                STATUS_NOT_SUPPORTED
            }
        }
        _ => STATUS_NOT_SUPPORTED,
    }
}

/// OBJECT_TYPE_INFORMATION (0x68 bytes) followed by the type name it points to. Callers ask
/// with a zero-length buffer first and expect STATUS_INFO_LENGTH_MISMATCH plus the size.
fn write_object_type_information(name: &str, out: *mut u8, len: usize, ret: *mut u32) -> i32 {
    const OBJECT_TYPE_INFORMATION_LEN: usize = 0x68;
    const NAME_ALIGN: usize = 8;
    let wide: Vec<u16> = name.encode_utf16().collect();
    let name_bytes = wide.len() * 2;
    let need = (OBJECT_TYPE_INFORMATION_LEN + name_bytes + 2).next_multiple_of(NAME_ALIGN);
    if !ret.is_null() {
        unsafe { *ret = need as u32 };
    }
    if out.is_null() || len < need {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    unsafe {
        ptr::write_bytes(out, 0, need);
        let buf = out.add(OBJECT_TYPE_INFORMATION_LEN);
        ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, buf, name_bytes);
        // UNICODE_STRING { Length, MaximumLength, Buffer }
        ptr::write_unaligned(out as *mut u16, name_bytes as u16);
        ptr::write_unaligned(out.add(2) as *mut u16, (name_bytes + 2) as u16);
        ptr::write_unaligned(out.add(8) as *mut u64, buf as u64);
    }
    STATUS_SUCCESS
}

/// NtQueryEvent(EventBasicInformation): EVENT_BASIC_INFORMATION { EventType, EventState }.
fn nt_query_event(h: u64, class: u32, out: *mut u8, len: u64, ret: *mut u32) -> i32 {
    const EVENT_BASIC_INFORMATION: u32 = 0;
    const EVENT_BASIC_INFORMATION_LEN: usize = 8;
    const NOTIFICATION_EVENT: u32 = 0;
    const SYNCHRONIZATION_EVENT: u32 = 1;
    const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xC000_0024u32 as i32;
    if class != EVENT_BASIC_INFORMATION {
        return STATUS_INVALID_INFO_CLASS;
    }
    if (len as usize) < EVENT_BASIC_INFORMATION_LEN {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    ensure_remote_handle_imported(h);
    let info = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Event {
            state,
            manual_reset,
            shm_ptr,
        }) => {
            let signaled = if *shm_ptr != 0 {
                shm_event_is_set(*shm_ptr)
            } else {
                state.0.lock().map(|g| *g).unwrap_or(false)
            };
            Some((*manual_reset, signaled))
        }
        _ => None,
    });
    let Some((manual_reset, signaled)) = info else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let kind = if manual_reset {
        NOTIFICATION_EVENT
    } else {
        SYNCHRONIZATION_EVENT
    };
    unsafe {
        ptr::write_unaligned(out as *mut u32, kind);
        ptr::write_unaligned(out.add(4) as *mut i32, i32::from(signaled));
        if !ret.is_null() {
            *ret = EVENT_BASIC_INFORMATION_LEN as u32;
        }
    }
    STATUS_SUCCESS
}

fn shm_event_try_consume(shm_ptr: usize, manual: bool) -> bool {
    if shm_ptr == 0 {
        return false;
    }
    let atom = unsafe { &*(shm_ptr as *const AtomicU32) };
    if manual {
        atom.load(Ordering::Acquire) != 0
    } else {
        atom.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

fn open_shm_named_mutant(name: &str, create: bool, initial: bool) -> Option<(usize, bool)> {
    let mut path = String::from("/dev/shm/gb_ntmtx_");
    for ch in name.chars().take(160) {
        path.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ch
        } else {
            '_'
        });
    }
    let mut existed = Path::new(&path).exists();
    if create
        && existed
        && let Ok(bytes) = std::fs::read(&path)
    {
        if bytes.len() < 64 {
            let _ = std::fs::remove_file(&path);
            existed = false;
        } else {
            let creator = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
            if creator != 0 && !Path::new(&format!("/proc/{creator}")).exists() {
                let _ = std::fs::remove_file(&path);
                existed = false;
            }
        }
    }
    let f = if create {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .ok()?
    } else {
        OpenOptions::new().read(true).write(true).open(&path).ok()?
    };
    let fd = f.as_raw_fd();
    if create && !existed {
        let _ = unsafe { syscall(SYS_FTRUNCATE, fd, 64) };
    }
    let mem = unsafe {
        mmap(
            ptr::null_mut(),
            64,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            0,
        )
    };
    if mem == MAP_FAILED {
        return None;
    }
    let owner_tid = unsafe { &*(mem as *const AtomicU32) };
    let count = unsafe { &*((mem as *const u8).add(4) as *const AtomicU32) };
    let creator_pid = unsafe { &*((mem as *const u8).add(8) as *const AtomicU32) };
    let owner_pid = unsafe { &*((mem as *const u8).add(12) as *const AtomicU32) };
    if create && !existed {
        let pid = unsafe { getpid() as u32 };
        creator_pid.store(pid, Ordering::Release);
        if initial {
            let tid = unsafe { syscall(SYS_GETTID) as u32 };
            count.store(1, Ordering::Release);
            owner_pid.store(pid, Ordering::Release);
            owner_tid.store(tid, Ordering::Release);
        }
        Some((mem as usize, false))
    } else {
        let cpid = creator_pid.load(Ordering::Acquire);
        if !create && cpid != 0 && !Path::new(&format!("/proc/{cpid}")).exists() {
            unsafe { munmap(mem, 64) };
            let _ = std::fs::remove_file(&path);
            return None;
        }
        Some((mem as usize, existed))
    }
}

fn shm_mutant_try_acquire(shm_ptr: usize, cur_tid: u32, consume: bool) -> bool {
    if shm_ptr == 0 {
        return true;
    }
    let owner_tid = unsafe { &*(shm_ptr as *const AtomicU32) };
    let count = unsafe { &*((shm_ptr as *const u8).add(4) as *const AtomicU32) };
    let owner_pid = unsafe { &*((shm_ptr as *const u8).add(12) as *const AtomicU32) };
    loop {
        let cur = owner_tid.load(Ordering::Acquire);
        if cur == cur_tid {
            if consume {
                count.fetch_add(1, Ordering::AcqRel);
            }
            return true;
        }
        if cur == 0 {
            if !consume {
                return true;
            }
            if owner_tid
                .compare_exchange(0, cur_tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let pid = unsafe { getpid() as u32 };
                owner_pid.store(pid, Ordering::Release);
                count.store(1, Ordering::Release);
                return true;
            }
            continue;
        }
        // Abandoned-mutex recovery if owning process died
        let opid = owner_pid.load(Ordering::Acquire);
        if opid != 0
            && !Path::new(&format!("/proc/{opid}")).exists()
            && owner_tid
                .compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            count.store(0, Ordering::Release);
            owner_pid.store(0, Ordering::Release);
            continue;
        }
        return false;
    }
}

fn shm_mutant_wait(shm_ptr: usize, cur_tid: u32, deadline: Option<Instant>) -> i32 {
    const SYS_FUTEX: i64 = 202;
    const FUTEX_WAIT: i64 = 0;
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    let owner_tid = unsafe { &*(shm_ptr as *const AtomicU32) };
    loop {
        if shm_mutant_try_acquire(shm_ptr, cur_tid, true) {
            return STATUS_WAIT_0;
        }
        let observed = owner_tid.load(Ordering::Acquire);
        if observed == 0 || observed == cur_tid {
            continue;
        }
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return STATUS_TIMEOUT;
            }
            let step = rem.min(Duration::from_millis(20));
            let ts = Timespec {
                tv_sec: step.as_secs() as i64,
                tv_nsec: step.subsec_nanos() as i64,
            };
            unsafe {
                syscall(
                    SYS_FUTEX,
                    shm_ptr as i64,
                    FUTEX_WAIT,
                    observed as i64,
                    &ts as *const Timespec as i64,
                    0,
                    0,
                );
            }
        } else {
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 20_000_000,
            };
            unsafe {
                syscall(
                    SYS_FUTEX,
                    shm_ptr as i64,
                    FUTEX_WAIT,
                    observed as i64,
                    &ts as *const Timespec as i64,
                    0,
                    0,
                );
            }
        }
    }
}

fn shm_mutant_release(shm_ptr: usize, cur_tid: u32) {
    const SYS_FUTEX: i64 = 202;
    const FUTEX_WAKE: i64 = 1;
    if shm_ptr == 0 {
        return;
    }
    let owner_tid = unsafe { &*(shm_ptr as *const AtomicU32) };
    let count = unsafe { &*((shm_ptr as *const u8).add(4) as *const AtomicU32) };
    let owner_pid = unsafe { &*((shm_ptr as *const u8).add(12) as *const AtomicU32) };
    if owner_tid.load(Ordering::Acquire) == cur_tid {
        let prev = count.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            count.store(0, Ordering::Release);
            owner_pid.store(0, Ordering::Release);
            owner_tid.store(0, Ordering::Release);
            unsafe {
                syscall(SYS_FUTEX, shm_ptr as i64, FUTEX_WAKE, 1, 0, 0, 0);
            }
        }
    }
}

fn shm_event_wait(shm_ptr: usize, manual: bool, deadline: Option<Instant>) -> i32 {
    const SYS_FUTEX: i64 = 202;
    const FUTEX_WAIT: i64 = 0;
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    let atom = unsafe { &*(shm_ptr as *const AtomicU32) };
    loop {
        if atom.load(Ordering::Acquire) != 0 {
            if manual {
                return STATUS_WAIT_0;
            }
            if atom
                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return STATUS_WAIT_0;
            }
            continue;
        }
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return STATUS_TIMEOUT;
            }
            let ts = Timespec {
                tv_sec: rem.as_secs() as i64,
                tv_nsec: rem.subsec_nanos() as i64,
            };
            unsafe {
                syscall(
                    SYS_FUTEX,
                    shm_ptr as i64,
                    FUTEX_WAIT,
                    0i64,
                    &ts as *const Timespec as i64,
                    0,
                    0,
                );
            }
        } else {
            unsafe {
                syscall(SYS_FUTEX, shm_ptr as i64, FUTEX_WAIT, 0i64, 0, 0, 0);
            }
        }
    }
}

const STATUS_USER_APC: i32 = 0x0000_00C0;

fn queue_user_apc(tid: u32, apc: UserApc) {
    if apc.routine == 0 {
        return;
    }
    with_nt(|st| {
        st.thread_apcs.entry(tid).or_default().push_back(apc);
    });
}

fn has_pending_user_apcs() -> bool {
    let tid = crate::runtime::current_win_tid();
    with_nt(|st| st.thread_apcs.get(&tid).is_some_and(|q| !q.is_empty()))
}

fn deliver_pending_user_apcs() -> bool {
    let tid = crate::runtime::current_win_tid();
    let batch: Vec<UserApc> = with_nt(|st| {
        st.thread_apcs
            .get_mut(&tid)
            .map(|q| q.drain(..).collect())
            .unwrap_or_default()
    });
    if batch.is_empty() {
        return false;
    }
    for apc in batch {
        if apc.routine != 0 {
            let f: extern "win64" fn(u64, u64, u64) =
                unsafe { core::mem::transmute(apc.routine as usize) };
            crate::runtime::sud_set(crate::runtime::SUD_BLOCK);
            f(apc.arg1, apc.arg2, apc.arg3);
            crate::runtime::sud_set(crate::runtime::SUD_ALLOW);
        }
    }
    true
}

fn nt_wait_for_single_object(args: &[u64; 11]) -> i32 {
    let h = args[0];
    let alertable = (args[1] & 0xFF) != 0;
    if kernel_sync::is_kernel_handle(h) {
        return kernel_sync::wait_single(args);
    }
    ensure_remote_handle_imported(h);
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let timeout = read_timeout_ms(args[2]);
    let deadline = timeout.map(|d| Instant::now() + d);

    let proc_child = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Process { child, pid }) => Some((Arc::clone(child), *pid)),
        _ => None,
    });
    if let Some((ch, pid)) = proc_child {
        loop {
            let done = if let Ok(mut g) = ch.lock()
                && let Some(c) = g.as_mut()
            {
                matches!(c.try_wait(), Ok(Some(_)))
            } else {
                !pid_is_alive_non_zombie(pid)
            };
            if done {
                return STATUS_WAIT_0;
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return STATUS_TIMEOUT;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let timer_obj = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Timer {
            state,
            manual_reset,
        }) => Some((Arc::clone(state), *manual_reset)),
        _ => None,
    });
    if let Some((timer_arc, manual)) = timer_obj {
        let (lock, cvar) = &*timer_arc;
        let mut t = lock.lock().unwrap();
        loop {
            let now = Instant::now();
            if t.try_consume(manual, now) {
                return STATUS_WAIT_0;
            }
            let wait_target = match (t.due, deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            if let Some(target) = wait_target {
                let rem = target.saturating_duration_since(now);
                if rem.is_zero() {
                    if let Some(dl) = deadline
                        && now >= dl
                        && !t.try_consume(manual, Instant::now())
                    {
                        return STATUS_TIMEOUT;
                    }
                    continue;
                }
                let (g, _) = cvar.wait_timeout(t, rem).unwrap();
                t = g;
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                    && !t.try_consume(manual, Instant::now())
                {
                    return STATUS_TIMEOUT;
                }
            } else {
                t = cvar.wait(t).unwrap();
            }
        }
    }

    let obj_kind = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Event {
            state,
            manual_reset,
            shm_ptr,
        }) => Some((
            0u8,
            Some(Arc::clone(state)),
            None,
            None,
            None,
            *manual_reset,
            *shm_ptr,
        )),
        Some(NtObject::Mutant { state, shm_ptr }) => Some((
            1u8,
            None,
            Some(Arc::clone(state)),
            None,
            None,
            false,
            *shm_ptr,
        )),
        Some(NtObject::Semaphore { state, .. }) => {
            Some((2u8, None, None, Some(Arc::clone(state)), None, false, 0))
        }
        Some(NtObject::Thread { done, .. }) => {
            Some((3u8, None, None, None, Some(Arc::clone(done)), false, 0))
        }
        Some(
            NtObject::File { .. }
            | NtObject::NamedPipeServer { .. }
            | NtObject::DriverDevice { .. },
        ) => st
            .file_events
            .get(&h)
            .map(|ev| (0u8, Some(Arc::clone(ev)), None, None, None, true, 0)),
        _ => None,
    });
    let Some((kind, ev, mut_s, sem_s, thr_d, manual, shm_ptr)) = obj_kind else {
        return STATUS_WAIT_0;
    };
    match kind {
        0 => {
            if shm_ptr != 0 {
                return shm_event_wait(shm_ptr, manual, deadline);
            }
            let (lock, cvar) = &*ev.unwrap();
            let mut sig = lock.lock().unwrap();
            while !*sig {
                if alertable && has_pending_user_apcs() {
                    drop(sig);
                    let _ = deliver_pending_user_apcs();
                    return STATUS_USER_APC;
                }
                let slice = if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    if alertable {
                        rem.min(Duration::from_millis(5))
                    } else {
                        rem
                    }
                } else if alertable {
                    Duration::from_millis(5)
                } else {
                    sig = cvar.wait(sig).unwrap();
                    continue;
                };
                let (g, _) = cvar.wait_timeout(sig, slice).unwrap();
                sig = g;
            }
            if !manual {
                *sig = false;
            }
            STATUS_WAIT_0
        }
        1 => {
            let tid = unsafe { syscall(SYS_GETTID) as u32 };
            if shm_ptr != 0 {
                return shm_mutant_wait(shm_ptr, tid, deadline);
            }
            let (lock, cvar) = &*mut_s.unwrap();
            let mut s = lock.lock().unwrap();
            while s.1 > 0 && s.0 != tid {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(s, rem).unwrap();
                    s = g;
                } else {
                    s = cvar.wait(s).unwrap();
                }
            }
            s.0 = tid;
            s.1 += 1;
            STATUS_WAIT_0
        }
        2 => {
            let (lock, cvar) = &*sem_s.unwrap();
            let mut s = lock.lock().unwrap();
            while s.0 <= 0 {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(s, rem).unwrap();
                    s = g;
                } else {
                    s = cvar.wait(s).unwrap();
                }
            }
            s.0 -= 1;
            STATUS_WAIT_0
        }
        3 => {
            let (lock, cvar) = &*thr_d.unwrap();
            let mut s = lock.lock().unwrap();
            while s.is_none() {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(s, rem).unwrap();
                    s = g;
                } else {
                    s = cvar.wait(s).unwrap();
                }
            }
            STATUS_WAIT_0
        }
        _ => STATUS_WAIT_0,
    }
}

fn nt_wait_for_multiple_objects(args: &[u64; 11]) -> i32 {
    let count = (args[0] as u32).min(64) as usize;
    let handles_ptr = args[1] as *const u64;
    let wait_all = (args[2] as u32) == 0;
    let alertable = (args[3] & 0xFF) != 0;
    let timeout = read_timeout_ms(args[4]);
    if count == 0 || handles_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let mut handles = Vec::with_capacity(count);
    for i in 0..count {
        let h = unsafe { *handles_ptr.add(i) };
        handles.push(h);
    }
    if handles.iter().all(|&h| kernel_sync::is_kernel_handle(h)) {
        return kernel_sync::wait_multiple(args);
    }
    for &h in &handles {
        if !kernel_sync::is_kernel_handle(h) {
            ensure_remote_handle_imported(h);
        }
    }
    let deadline = timeout.map(|d| Instant::now() + d);
    let cur_tid = unsafe { syscall(SYS_GETTID) as u32 };

    loop {
        let mut all_ready = true;
        let mut first_ready: Option<usize> = None;
        let mut first_ev: Option<Arc<(Mutex<bool>, Condvar)>> = None;

        for (idx, &h) in handles.iter().enumerate() {
            let ready = if kernel_sync::is_kernel_handle(h) {
                if wait_all {
                    kernel_sync::is_signaled_non_consuming(h)
                } else {
                    kernel_sync::try_wait_single(h)
                }
            } else {
                with_nt(|st| match st.handles.get(&h) {
                    Some(NtObject::Event {
                        state,
                        manual_reset,
                        shm_ptr,
                    }) => {
                        if *shm_ptr != 0 {
                            if wait_all {
                                shm_event_is_set(*shm_ptr)
                            } else {
                                shm_event_try_consume(*shm_ptr, *manual_reset)
                            }
                        } else {
                            if first_ev.is_none() {
                                first_ev = Some(Arc::clone(state));
                            }
                            if let Ok(mut g) = state.0.lock() {
                                if *g {
                                    if !wait_all && !*manual_reset {
                                        *g = false;
                                    }
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                    }
                    Some(NtObject::Mutant { state, shm_ptr }) => {
                        if *shm_ptr != 0 {
                            shm_mutant_try_acquire(*shm_ptr, cur_tid, !wait_all)
                        } else if let Ok(mut g) = state.0.lock() {
                            if g.1 == 0 || g.0 == cur_tid {
                                if !wait_all {
                                    g.0 = cur_tid;
                                    g.1 += 1;
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                    Some(NtObject::Semaphore { state }) => {
                        if let Ok(mut g) = state.0.lock() {
                            if g.0 > 0 {
                                if !wait_all {
                                    g.0 -= 1;
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                    Some(NtObject::Timer {
                        state,
                        manual_reset,
                    }) => {
                        if let Ok(mut g) = state.0.lock() {
                            let now = Instant::now();
                            if wait_all {
                                g.is_ready_now(now)
                            } else {
                                g.try_consume(*manual_reset, now)
                            }
                        } else {
                            false
                        }
                    }
                    Some(NtObject::Thread { done, .. }) => done.0.lock().is_ok_and(|g| g.is_some()),
                    Some(NtObject::Process { child, pid }) => {
                        if let Ok(mut g) = child.lock()
                            && let Some(c) = g.as_mut()
                        {
                            matches!(c.try_wait(), Ok(Some(_)))
                        } else {
                            !pid_is_alive_non_zombie(*pid)
                        }
                    }
                    Some(
                        NtObject::File { .. }
                        | NtObject::NamedPipeServer { .. }
                        | NtObject::DriverDevice { .. },
                    ) => {
                        if let Some(ev) = st.file_events.get(&h) {
                            if first_ev.is_none() {
                                first_ev = Some(Arc::clone(ev));
                            }
                            ev.0.lock().is_ok_and(|g| *g)
                        } else {
                            true
                        }
                    }
                    _ => true,
                })
            };
            if ready {
                if !wait_all {
                    return STATUS_WAIT_0 + idx as i32;
                }
                if first_ready.is_none() {
                    first_ready = Some(idx);
                }
            } else {
                all_ready = false;
            }
        }

        if wait_all && all_ready {
            // Consume auto-reset events / mutants / semaphores when WaitAll succeeds
            for &h in &handles {
                if kernel_sync::is_kernel_handle(h) {
                    let _ = kernel_sync::try_wait_single(h);
                    continue;
                }
                with_nt(|st| match st.handles.get(&h) {
                    Some(NtObject::Event {
                        state,
                        manual_reset: false,
                        shm_ptr,
                    }) => {
                        if *shm_ptr != 0 {
                            shm_event_reset(*shm_ptr);
                        } else if let Ok(mut g) = state.0.lock() {
                            *g = false;
                        }
                    }
                    Some(NtObject::Mutant { state, shm_ptr }) => {
                        if *shm_ptr != 0 {
                            let _ = shm_mutant_try_acquire(*shm_ptr, cur_tid, true);
                        } else if let Ok(mut g) = state.0.lock() {
                            g.0 = cur_tid;
                            g.1 += 1;
                        }
                    }
                    Some(NtObject::Semaphore { state }) => {
                        if let Ok(mut g) = state.0.lock()
                            && g.0 > 0
                        {
                            g.0 -= 1;
                        }
                    }
                    Some(NtObject::Timer {
                        state,
                        manual_reset: false,
                    }) => {
                        if let Ok(mut g) = state.0.lock() {
                            g.signaled = false;
                        }
                    }
                    _ => {}
                });
            }
            return STATUS_WAIT_0;
        }

        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return STATUS_TIMEOUT;
            }
            let step = rem.min(Duration::from_millis(2));
            if let Some(ev) = first_ev {
                if let Ok(g) = ev.0.lock()
                    && !*g
                {
                    let _ = ev.1.wait_timeout(g, step);
                }
            } else {
                std::thread::sleep(step);
            }
        } else if let Some(ev) = first_ev {
            if let Ok(g) = ev.0.lock()
                && !*g
            {
                let _ = ev.1.wait_timeout(g, Duration::from_millis(2));
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn nt_wait_alert_by_tid(args: &[u64; 11]) -> i32 {
    const STATUS_ALERTED: i32 = 0x0000_0101;
    let tid = crate::runtime::current_win_tid();
    let timeout = read_timeout_ms(args[1]);
    let entry = with_nt(|st| {
        st.thread_alerts
            .entry(tid)
            .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
            .clone()
    });
    let (lock, cvar) = &*entry;
    let mut alerted = lock.lock().unwrap();
    if *alerted {
        *alerted = false;
        return STATUS_ALERTED;
    }
    if let Some(d) = timeout {
        if d.is_zero() {
            return STATUS_TIMEOUT;
        }
        let (mut g, _) = cvar.wait_timeout(alerted, d).unwrap();
        if *g {
            *g = false;
            STATUS_ALERTED
        } else {
            STATUS_TIMEOUT
        }
    } else {
        while !*alerted {
            alerted = cvar.wait(alerted).unwrap();
        }
        *alerted = false;
        STATUS_ALERTED
    }
}

fn nt_alert_by_tid(args: &[u64; 11]) -> i32 {
    let tid = args[0] as u32;
    let entry = with_nt(|st| {
        st.thread_alerts
            .entry(tid)
            .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
            .clone()
    });
    let (lock, cvar) = &*entry;
    if let Ok(mut g) = lock.lock() {
        *g = true;
        cvar.notify_one();
    }
    STATUS_SUCCESS
}

fn ensure_csr_shared_section() -> (u64, u64) {
    with_nt(|st| {
        if st.csr_shared_base != 0 {
            return (st.csr_shared_base, st.csr_static_data_arr);
        }
        let mem = crate::runtime::alloc_low32_pages(64 * 1024, 0, PROT_READ | PROT_WRITE)
            .map(|p| p as *mut c_void)
            .unwrap_or(MAP_FAILED);
        if mem == MAP_FAILED {
            return (0, 0);
        }
        let base = mem as *mut u8;
        // Layout inside 64KB CSR shared section:
        // +0x0000: PVOID ReadOnlyStaticServerData[8] (index 1 = BASE_STATIC_SERVER_DATA)
        // +0x0100: BASE_STATIC_SERVER_DATA
        // +0x1000..: UTF-16LE strings
        let arr_ptr = base as u64;
        let bssd = unsafe { base.add(0x100) };
        unsafe {
            let wu64 = |p: *mut u8, off: usize, v: u64| {
                ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
            };
            let wu16 = |p: *mut u8, off: usize, v: u16| {
                ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
            };
            wu64(base, 0x08, bssd as u64); // ReadOnlyStaticServerData[1] = BASE_STATIC_SERVER_DATA

            let write_us = |dst_off: usize, str_off: usize, txt: &str| {
                let units: Vec<u16> = txt.encode_utf16().chain(core::iter::once(0)).collect();
                let sbuf = base.add(str_off) as *mut u16;
                for (i, &u) in units.iter().enumerate() {
                    *sbuf.add(i) = u;
                }
                wu16(bssd, dst_off, ((units.len() - 1) * 2) as u16);
                wu16(bssd, dst_off + 2, (units.len() * 2) as u16);
                wu64(bssd, dst_off + 8, sbuf as u64);
            };
            write_us(0x00, 0x1000, "C:\\Windows"); // WindowsDirectory
            write_us(0x10, 0x1200, "C:\\Windows\\System32"); // WindowsSystemDirectory
            write_us(0x20, 0x1400, "\\Sessions\\1\\BaseNamedObjects"); // NamedObjectDirectory
            write_us(0x30, 0x1600, "C:\\Windows\\SysWOW64"); // WindowsSys32x86Directory
            // BSSD+0x170: kernel32!BaseDllInitialize relocates this pointer (via +0x9e8) into a
            // global read during CreateProcess/CheckElevationEnabled; point it to a valid zeroed
            // block inside the CSR shared section so 32-bit/64-bit kernel32 never dereferences NULL.
            wu64(bssd, 0x170, (base as u64) + 0x1800);
            // Windows 11 KernelBase relocates BSSD UNICODE_STRING buffers by
            // (bssd - bssd[0x9e8] - PEB[0x380] + PEB[0x88]), so store bssd at +0x9e8 -> delta == 0!
            wu64(bssd, 0x9E8, bssd as u64);
            // Also populate 32-bit ReadOnlyStaticServerData32[8] at base + 0x2000 for WoW64 PEB32
            let arr32 = base.add(0x2000);
            ptr::copy_nonoverlapping((bssd as u32).to_le_bytes().as_ptr(), arr32.add(4), 4);
        }
        // Also populate PEB->ReadOnlySharedMemoryBase (+0x88), ReadOnlyStaticServerData (+0x98),
        // and CsrServerReadOnlySharedMemoryBase (+0x380)
        let peb = PEB_ADDRESS.load(Ordering::Acquire) as *mut u8;
        if !peb.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(arr_ptr.to_le_bytes().as_ptr(), peb.add(0x88), 8);
                ptr::copy_nonoverlapping(arr_ptr.to_le_bytes().as_ptr(), peb.add(0x98), 8);
                ptr::copy_nonoverlapping(arr_ptr.to_le_bytes().as_ptr(), peb.add(0x380), 8);
            }
        }
        let peb32 = PEB32_ADDRESS.load(Ordering::Acquire) as *mut u8;
        if !peb32.is_null() {
            let arr32_u32 = (arr_ptr + 0x2000) as u32;
            unsafe {
                ptr::copy_nonoverlapping(
                    (arr_ptr as u32).to_le_bytes().as_ptr(),
                    peb32.add(0x4C),
                    4,
                );
                ptr::copy_nonoverlapping(arr32_u32.to_le_bytes().as_ptr(), peb32.add(0x54), 4);
                // Note: PEB32+0x250..0x25C is TppWorkerListLock/TppWorkerListHead — do NOT overwrite it!
                ptr::copy_nonoverlapping(
                    (arr_ptr as u32).to_le_bytes().as_ptr(),
                    peb32.add(0x260),
                    4,
                );
            }
        }
        st.csr_shared_base = arr_ptr;
        st.csr_static_data_arr = arr_ptr;
        (arr_ptr, arr_ptr)
    })
}

fn nt_connect_port(args: &[u64; 11], secure: bool) -> i32 {
    let out_port = args[0] as *mut u64;
    let client_view = args[3] as *mut u8;
    let server_view = (if secure { args[5] } else { args[4] }) as *mut u8;
    let max_msg_len = (if secure { args[6] } else { args[5] }) as *mut u32;
    let conn_info = (if secure { args[7] } else { args[6] }) as *mut u8;

    let (csr_base, csr_static) = ensure_csr_shared_section();

    // Map the client's PORT_VIEW buffer so CsrCaptureMessageBuffer works cleanly
    if !client_view.is_null() {
        let mut sz_b = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(client_view.add(0x18), sz_b.as_mut_ptr(), 8) };
        let view_sz = (u64::from_le_bytes(sz_b) as usize).clamp(4096, 1024 * 1024);
        let mapped = crate::runtime::alloc_low32_pages(view_sz, 0, PROT_READ | PROT_WRITE)
            .map(|p| p as *mut c_void)
            .unwrap_or(MAP_FAILED);
        if mapped != MAP_FAILED {
            let addr = mapped as u64;
            unsafe {
                ptr::copy_nonoverlapping(
                    (view_sz as u64).to_le_bytes().as_ptr(),
                    client_view.add(0x18),
                    8,
                );
                ptr::copy_nonoverlapping(addr.to_le_bytes().as_ptr(), client_view.add(0x20), 8);
                ptr::copy_nonoverlapping(addr.to_le_bytes().as_ptr(), client_view.add(0x28), 8);
            }
        }
    }
    if !server_view.is_null() {
        unsafe {
            ptr::copy_nonoverlapping(
                (64u64 * 1024).to_le_bytes().as_ptr(),
                server_view.add(0x08),
                8,
            );
            ptr::copy_nonoverlapping(csr_base.to_le_bytes().as_ptr(), server_view.add(0x10), 8);
        }
    }
    if !max_msg_len.is_null() {
        unsafe { *max_msg_len = 0x200 };
    }
    if !conn_info.is_null() && csr_base != 0 {
        // CSR_API_CONNECTINFO (Windows 11 x64):
        // +0x00: SharedSectionBase, +0x08: SharedStaticServerData, +0x10: SharedSectionHeap
        unsafe {
            ptr::copy_nonoverlapping(csr_base.to_le_bytes().as_ptr(), conn_info, 8);
            ptr::copy_nonoverlapping(csr_static.to_le_bytes().as_ptr(), conn_info.add(0x08), 8);
            ptr::copy_nonoverlapping(csr_base.to_le_bytes().as_ptr(), conn_info.add(0x10), 8);
            ptr::copy_nonoverlapping(csr_base.to_le_bytes().as_ptr(), conn_info.add(0x18), 8);
        }
    }
    let port_h = alloc_handle(NtObject::Directory);
    if !out_port.is_null() {
        unsafe { *out_port = port_h };
    }
    STATUS_SUCCESS
}

fn nt_request_wait_reply_port(args: &[u64; 11]) -> i32 {
    let req = args[1] as *const u8;
    let rep = args[2] as *mut u8;
    if !req.is_null() && !rep.is_null() && req != rep {
        // Copy 40-byte PORT_MESSAGE header + zero ReturnValue at +0x38
        unsafe {
            ptr::copy_nonoverlapping(req, rep, 40);
            ptr::write_bytes(rep.add(40), 0, 32);
        }
    } else if !rep.is_null() {
        // In-place CSR_API_MSG: clear ReturnValue at +0x38 (x64 PORT_MESSAGE is 0x28 + ApiNumber/etc)
        unsafe { ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), rep.add(0x38), 4) };
    }
    STATUS_SUCCESS
}

fn nt_set_information_process(args: &[u64; 11]) -> i32 {
    let class = args[1] as u32;
    let info = args[2] as *mut u8;
    let len = args[3] as usize;
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 && class == 0x28 {
        let mut preview = [0u64; 2];
        if !info.is_null() {
            if len >= 8 {
                preview[0] = unsafe { ptr::read_unaligned(info as *const u64) };
            }
            if len >= 16 {
                preview[1] = unsafe { ptr::read_unaligned(info.add(8) as *const u64) };
            }
        }
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] ProcessInstrumentationCallback(h=0x{:x}, info=0x{:x}, len={len}, q0=0x{:x}, q1=0x{:x})",
            args[0],
            info as usize,
            preview[0],
            preview[1]
        );
    }
    if class == 0x29 {
        // ProcessThreadStackAllocation (41 / 0x29):
        // Used by ntdll!RtlCreateUserStack (CreateFiber / CreateThread).
        // Supports both PROCESS_STACK_ALLOCATION_INFORMATION (24 bytes: ReserveSize@0, ZeroBits@8, StackBase@16)
        // and PROCESS_STACK_ALLOCATION_INFORMATION_EX (40 bytes: 16-byte header + AllocInfo@16).
        if info.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let alloc_off = if len == 24 {
            0usize
        } else if len >= 40 {
            16usize
        } else {
            return STATUS_INFO_LENGTH_MISMATCH;
        };
        let mut sz_bytes = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(info.add(alloc_off), sz_bytes.as_mut_ptr(), 8) };
        let reserve_size = u64::from_le_bytes(sz_bytes) as usize;
        let Some(base) = crate::runtime::reserve_user_stack(reserve_size) else {
            return 0xC000_009Au32 as i32; // STATUS_INSUFFICIENT_RESOURCES
        };
        unsafe {
            ptr::copy_nonoverlapping(base.to_le_bytes().as_ptr(), info.add(alloc_off + 16), 8);
        }
        return STATUS_SUCCESS;
    }
    if class != 0x23 {
        // Non-TLS process info classes (e.g., ProcessCookie, ProcessDynamicFunctionTable)
        return STATUS_SUCCESS;
    }
    // ProcessTlsInformation (35 / 0x23):
    // struct PROCESS_TLS_INFORMATION {
    //   ULONG Reserved;       // +0x00
    //   ULONG OperationType;  // +0x04 (0 = ReplaceIndex, 1 = ReplaceVector)
    //   ULONG ThreadDataCount;// +0x08
    //   ULONG TlsIndex_or_PrevCount; // +0x0C
    //   THREAD_TLS_INFORMATION ThreadData[ThreadDataCount]; // +0x10 (24 bytes each: Flags@0, NewTlsData@8, ThreadId@16)
    // }
    if info.is_null() || len < 16 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let read_u32 = |p: *const u8, off: usize| -> u32 {
        let mut b = [0u8; 4];
        unsafe { ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 4) };
        u32::from_le_bytes(b)
    };
    let read_u64 = |p: *const u8, off: usize| -> u64 {
        let mut b = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 8) };
        u64::from_le_bytes(b)
    };
    let write_u32 = |p: *mut u8, off: usize, v: u32| {
        unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4) };
    };
    let write_u64 = |p: *mut u8, off: usize, v: u64| {
        unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8) };
    };

    let op = read_u32(info, 0x04);
    let count = read_u32(info, 0x08) as usize;
    let idx_or_prev = read_u32(info, 0x0C) as usize;
    if len < 16 + count * 24 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let mut tebs = with_nt(|st| st.thread_tebs.clone());
    // Prefer the calling thread first so if a newly spawned worker thread has not yet
    // bumped ntdll's LdrpActiveThreadCount, the caller and initialized threads still
    // receive the new TLS vector/index within the caller's ThreadData[count] buffer.
    let cur_tid = crate::runtime::current_win_tid();
    tebs.sort_by_key(|&(tid, _)| if tid == cur_tid { 0u8 } else { 1u8 });
    let apply_n = count.min(tebs.len());
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] ProcessTlsInformation(op={op}, count={count}, idx_or_prev={idx_or_prev}, live_threads={}, apply={apply_n})",
            tebs.len()
        );
    }
    let wow64 = crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0;
    for (i, &(tid, teb_addr)) in tebs.iter().take(apply_n).enumerate() {
        let entry = unsafe { info.add(16 + i * 24) };
        let new_val = read_u64(entry, 0x08);
        let teb = teb_addr as *mut u8;
        let teb32_addr = if wow64 { read_u64(teb, 0x00) } else { 0 };
        let is_wow32 = wow64 && teb32_addr != 0 && new_val < 0x1_0000_0000;
        if is_wow32 {
            let teb32 = teb32_addr as *mut u8;
            let cur_vec = read_u32(teb32, 0x2C) as u64;
            if op == 0 {
                if cur_vec != 0 {
                    let slot_ptr = (cur_vec as *mut u32).wrapping_add(idx_or_prev);
                    let old_val = unsafe { *slot_ptr } as u64;
                    unsafe { *slot_ptr = new_val as u32 };
                    write_u32(entry, 0x00, 1);
                    write_u64(entry, 0x08, old_val);
                    write_u64(entry, 0x10, tid as u64);
                } else {
                    // Leave entry+0x08 (NewTlsData) intact so ntdll frees the unused block.
                    write_u32(entry, 0x00, 0);
                    write_u64(entry, 0x10, 0);
                }
            } else if op == 1 {
                if cur_vec != 0 && new_val != 0 && idx_or_prev > 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            cur_vec as *const u8,
                            new_val as *mut u8,
                            idx_or_prev * 4,
                        );
                    }
                }
                write_u32(teb32, 0x2C, new_val as u32);
                write_u32(entry, 0x00, 1);
                write_u64(entry, 0x08, cur_vec);
                write_u64(entry, 0x10, tid as u64);
            }
            continue;
        }
        let cur_vec = read_u64(teb, 0x58);
        if op == 0 {
            // ProcessTlsReplaceIndex
            if cur_vec != 0 {
                let slot_ptr = (cur_vec as *mut u64).wrapping_add(idx_or_prev);
                let old_val = unsafe { *slot_ptr };
                unsafe { *slot_ptr = new_val };
                write_u32(entry, 0x00, 1);
                write_u64(entry, 0x08, old_val);
                write_u64(entry, 0x10, tid as u64);
            } else {
                // Leave entry+0x08 (NewTlsData) intact so ntdll frees the unused block.
                write_u32(entry, 0x00, 0);
                write_u64(entry, 0x10, 0);
            }
        } else if op == 1 {
            // ProcessTlsReplaceVector
            if cur_vec != 0 && new_val != 0 && idx_or_prev > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        cur_vec as *const u8,
                        new_val as *mut u8,
                        idx_or_prev * 8,
                    );
                }
            }
            write_u64(teb, 0x58, new_val);
            write_u32(entry, 0x00, 1);
            write_u64(entry, 0x08, cur_vec);
            write_u64(entry, 0x10, tid as u64);
        }
    }
    // Mark extra unused entries as not applied while keeping entry+0x08 (NewTlsData)
    // intact so ntdll can free its pre-allocated TLS blocks without a NULL dereference.
    for i in apply_n..count {
        let entry = unsafe { info.add(16 + i * 24) };
        write_u32(entry, 0x00, 0);
        write_u64(entry, 0x10, 0);
    }
    STATUS_SUCCESS
}

use token::{TokenData, process_token};

/// This process's user SID (TokenUser), for the places that report "who is calling".
fn write_user_sid(dst: *mut u8) -> usize {
    let t = process_token();
    unsafe { ptr::copy_nonoverlapping(t.user.as_ptr(), dst, t.user.len()) };
    t.user.len()
}

/// The token behind a handle: a kernel Token object (K4), a legacy token object,
/// else (pseudo handles such as NtCurrentProcessToken) this process's token.
fn token_data_for_handle(h: u64) -> Arc<TokenData> {
    if kernel_security::is_available()
        && kernel_sync::is_kernel_handle(h)
        && let Some(data) = kernel_security::read_token_data(h)
    {
        return Arc::new(data);
    }
    ensure_remote_handle_imported(h);
    with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::Token { data, .. }) => Some(Arc::clone(data)),
        _ => None,
    })
    .unwrap_or_else(process_token)
}

const TOKEN_PRIVILEGES_CLASS: u32 = 3;
const TOKEN_STATISTICS_CLASS: u32 = 10;

/// TOKEN_GROUPS { GroupCount; SID_AND_ATTRIBUTES[] (16 bytes) } followed by the SIDs.
fn write_token_groups(t: &TokenData, out: *mut u8, len: usize, ret: *mut u32) -> i32 {
    const ARRAY_OFF: usize = 8;
    const ENTRY_LEN: usize = 16;
    let sids_off = ARRAY_OFF + t.groups.len() * ENTRY_LEN;
    let req = sids_off + t.groups.iter().map(|(s, _)| s.len()).sum::<usize>();
    if !ret.is_null() {
        unsafe { *ret = req as u32 };
    }
    if out.is_null() || len < req {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::write_bytes(out, 0, req);
        ptr::write_unaligned(out as *mut u32, t.groups.len() as u32);
        let mut sid_at = sids_off;
        for (i, (sid, attrs)) in t.groups.iter().enumerate() {
            let e = out.add(ARRAY_OFF + i * ENTRY_LEN);
            ptr::write_unaligned(e as *mut u64, out.add(sid_at) as u64);
            ptr::write_unaligned(e.add(8) as *mut u32, *attrs);
            ptr::copy_nonoverlapping(sid.as_ptr(), out.add(sid_at), sid.len());
            sid_at += sid.len();
        }
    }
    STATUS_SUCCESS
}

/// TOKEN_PRIVILEGES { PrivilegeCount; LUID_AND_ATTRIBUTES[] (12 bytes each) }.
fn write_token_privileges(t: &TokenData, out: *mut u8, len: usize, ret: *mut u32) -> i32 {
    const ENTRY_LEN: usize = 12;
    let req = 4 + t.privileges.len() * ENTRY_LEN;
    if !ret.is_null() {
        unsafe { *ret = req as u32 };
    }
    if out.is_null() || len < req {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::write_unaligned(out as *mut u32, t.privileges.len() as u32);
        for (i, &(luid, attrs)) in t.privileges.iter().enumerate() {
            let e = out.add(4 + i * ENTRY_LEN);
            ptr::write_unaligned(e as *mut u64, luid);
            ptr::write_unaligned(e.add(8) as *mut u32, attrs);
        }
    }
    STATUS_SUCCESS
}

/// TOKEN_STATISTICS: the logon session (AuthenticationId) is what LSA keys callers by.
fn write_token_statistics(
    t: &TokenData,
    impersonation: bool,
    out: *mut u8,
    len: usize,
    ret: *mut u32,
) -> i32 {
    const TOKEN_STATISTICS_LEN: usize = 56;
    const TOKEN_ID: u64 = 0x0001_0001;
    const TOKEN_PRIMARY: u32 = 1;
    const TOKEN_IMPERSONATION: u32 = 2;
    const SECURITY_IMPERSONATION: u32 = 2;
    const DYNAMIC_CHARGED: u32 = 0x1000;
    if !ret.is_null() {
        unsafe { *ret = TOKEN_STATISTICS_LEN as u32 };
    }
    if out.is_null() || len < TOKEN_STATISTICS_LEN {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let (kind, level) = if impersonation {
        (TOKEN_IMPERSONATION, SECURITY_IMPERSONATION)
    } else {
        (TOKEN_PRIMARY, 0)
    };
    unsafe {
        ptr::write_bytes(out, 0, TOKEN_STATISTICS_LEN);
        ptr::write_unaligned(out as *mut u64, TOKEN_ID); // TokenId
        ptr::write_unaligned(out.add(8) as *mut u64, t.auth_id); // AuthenticationId
        ptr::write_unaligned(out.add(16) as *mut i64, i64::MAX); // ExpirationTime
        ptr::write_unaligned(out.add(24) as *mut u32, kind);
        ptr::write_unaligned(out.add(28) as *mut u32, level);
        ptr::write_unaligned(out.add(32) as *mut u32, DYNAMIC_CHARGED);
        ptr::write_unaligned(out.add(40) as *mut u32, t.groups.len() as u32);
        ptr::write_unaligned(out.add(44) as *mut u32, t.privileges.len() as u32);
    }
    STATUS_SUCCESS
}
/// A `{ PSID, ... }` token structure of `header` bytes followed by the SID it points to.
fn write_token_sid_struct(
    out: *mut u8,
    len: usize,
    ret: *mut u32,
    header: usize,
    sid: &[u8],
) -> i32 {
    let req = header + sid.len();
    if !ret.is_null() {
        unsafe { *ret = req as u32 };
    }
    if out.is_null() || len < req {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::write_bytes(out, 0, header);
        let sid_ptr = out.add(header);
        ptr::copy_nonoverlapping((sid_ptr as u64).to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping(sid.as_ptr(), sid_ptr, sid.len());
    }
    STATUS_SUCCESS
}

fn nt_query_information_token(args: &[u64; 11]) -> i32 {
    let tok_h = args[0];
    let class = args[1] as u32;
    let out = args[2] as *mut u8;
    let len = (args[3] as u32) as usize;
    let ret = args[4] as *mut u32;
    let t = token_data_for_handle(tok_h);
    let is_imp = with_nt(|st| {
        matches!(
            st.handles.get(&tok_h),
            Some(NtObject::Token {
                impersonation: true,
                ..
            })
        )
    });
    match class {
        1 => {
            // TokenUser: TOKEN_USER { SID_AND_ATTRIBUTES } (16B) + SID
            const TOKEN_USER_LEN: usize = 16;
            write_token_sid_struct(out, len, ret, TOKEN_USER_LEN, &t.user)
        }
        2 => write_token_groups(&t, out, len, ret),
        4 | 5 => {
            // TokenOwner / TokenPrimaryGroup: PSID (8B) + SID
            const TOKEN_OWNER: u32 = 4;
            const TOKEN_OWNER_LEN: usize = 8;
            let sid = if class == TOKEN_OWNER {
                &t.owner
            } else {
                &t.primary_group
            };
            write_token_sid_struct(out, len, ret, TOKEN_OWNER_LEN, sid)
        }
        6 => {
            // TokenDefaultDacl: PACL (8B) + valid empty 8B ACL = 16B
            let req = 16usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, req);
                let acl_ptr = out.add(8);
                ptr::copy_nonoverlapping((acl_ptr as u64).to_le_bytes().as_ptr(), out, 8);
                *acl_ptr = 2; // ACL_REVISION
                ptr::copy_nonoverlapping(8u16.to_le_bytes().as_ptr(), acl_ptr.add(2), 2);
            }
            STATUS_SUCCESS
        }
        TOKEN_PRIVILEGES_CLASS => write_token_privileges(&t, out, len, ret),
        TOKEN_STATISTICS_CLASS => write_token_statistics(&t, is_imp, out, len, ret),
        8 | 9 => {
            // TokenType (1=Primary, 2=Impersonation) / TokenImpersonationLevel (2=SecurityImpersonation)
            let req = 4usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let val: u32 = if class == 8 {
                if is_imp { 2 } else { 1 }
            } else {
                2 // SecurityImpersonation
            };
            unsafe { ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        12 | 18 | 20 => {
            // TokenSessionId, TokenElevationType (2=TokenElevationTypeFull), TokenElevation (1=Elevated)
            const TOKEN_SESSION_ID: u32 = 12;
            const TOKEN_ELEVATION_TYPE: u32 = 18;
            let req = 4usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let val: u32 = match class {
                TOKEN_SESSION_ID => t.session_id,
                TOKEN_ELEVATION_TYPE => 2,
                _ => 1,
            };
            unsafe { ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        25 => {
            // TokenIntegrityLevel: TOKEN_MANDATORY_LABEL (16B) + S-1-16-<level> (12B) = 28B
            let req = 28usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, req);
                let sid_ptr = out.add(16);
                ptr::copy_nonoverlapping((sid_ptr as u64).to_le_bytes().as_ptr(), out, 8);
                ptr::copy_nonoverlapping(0x60u32.to_le_bytes().as_ptr(), out.add(8), 4);
                let rid = t.integrity_rid();
                let mut label_sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0];
                label_sid[8..12].copy_from_slice(&rid.to_le_bytes());
                ptr::copy_nonoverlapping(label_sid.as_ptr(), sid_ptr, label_sid.len());
            }
            STATUS_SUCCESS
        }
        29 | 31 => {
            // TokenIsAppContainer (0), TokenAppContainerSid (NULL)
            let req = if class == 29 { 4usize } else { 8usize };
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe { ptr::write_bytes(out, 0, req) };
            STATUS_SUCCESS
        }
        44 => {
            // TokenProcessTrustLevel (0x2C): PSID TrustLevelSid (8 bytes on x64 = NULL)
            let req = 8usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe { ptr::write_bytes(out, 0, req) };
            STATUS_SUCCESS
        }
        _ => {
            if out.is_null() && len == 0 {
                if !ret.is_null() {
                    unsafe { *ret = 8 };
                }
                return STATUS_BUFFER_TOO_SMALL;
            }
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
            }
            if !ret.is_null() {
                unsafe { *ret = len.min(32) as u32 };
            }
            STATUS_SUCCESS
        }
    }
}

fn parse_windows_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for c in cmdline.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            ' ' | '\t' if !in_quotes => {
                if has_token {
                    args.push(core::mem::take(&mut cur));
                    has_token = false;
                }
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

pub fn map_section_for_dib(sec_h: u64, offset: usize, bytes: usize) -> Option<*mut c_void> {
    if sec_h == 0 || bytes == 0 {
        return None;
    }
    ensure_remote_handle_imported(sec_h);
    let info = with_nt(|st| match st.handles.get(&sec_h) {
        Some(NtObject::Section {
            fd: Some(fd),
            size,
            readonly,
            ..
        }) => Some((*fd, *size, *readonly)),
        _ => None,
    })?;
    let (fd, sec_sz, readonly) = info;
    let map_len = ((bytes.max(4096)) + 4095) & !4095;
    if !readonly && offset.saturating_add(map_len) > sec_sz {
        let _ = unsafe { syscall(SYS_FTRUNCATE, fd, offset.saturating_add(map_len)) };
    }
    let page_off = offset & !4095;
    let delta = offset - page_off;
    let prot = if readonly {
        PROT_READ
    } else {
        PROT_READ | PROT_WRITE
    };
    let mapped = unsafe {
        mmap(
            ptr::null_mut(),
            map_len + delta,
            prot,
            MAP_SHARED,
            fd,
            page_off as i64,
        )
    };
    if mapped == MAP_FAILED {
        None
    } else {
        Some(unsafe { (mapped as *mut u8).add(delta) as *mut c_void })
    }
}

pub fn poll_nt_handles_ready(handles: &[u64]) -> Option<usize> {
    let cur_tid = unsafe { syscall(SYS_GETTID) as u32 };
    for (idx, &h) in handles.iter().enumerate() {
        if kernel_sync::is_kernel_handle(h) {
            if kernel_sync::try_wait_single(h) {
                return Some(idx);
            }
            continue;
        }
        ensure_remote_handle_imported(h);
        let ready = with_nt(|st| match st.handles.get(&h) {
            Some(NtObject::Event {
                state,
                manual_reset,
                shm_ptr,
            }) => {
                if *shm_ptr != 0 {
                    shm_event_try_consume(*shm_ptr, *manual_reset)
                } else if let Ok(mut g) = state.0.lock() {
                    if *g {
                        if !*manual_reset {
                            *g = false;
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            Some(NtObject::Mutant { state, shm_ptr }) => {
                if *shm_ptr != 0 {
                    shm_mutant_try_acquire(*shm_ptr, cur_tid, true)
                } else if let Ok(mut g) = state.0.lock() {
                    if g.1 == 0 || g.0 == cur_tid {
                        g.0 = cur_tid;
                        g.1 += 1;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            Some(NtObject::Semaphore { state }) => {
                if let Ok(mut g) = state.0.lock() {
                    if g.0 > 0 {
                        g.0 -= 1;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            Some(NtObject::Thread { done, .. }) => done.0.lock().is_ok_and(|g| g.is_some()),
            Some(NtObject::Process { child, pid }) => {
                if let Ok(mut g) = child.lock()
                    && let Some(c) = g.as_mut()
                {
                    matches!(c.try_wait(), Ok(Some(_)))
                } else {
                    !pid_is_alive_non_zombie(*pid)
                }
            }
            _ => false,
        });
        if ready {
            return Some(idx);
        }
    }
    None
}

pub fn init_inherited_handles() {
    let Ok(spec) = std::env::var("GLASSBONE_INHERIT_HANDLES") else {
        return;
    };
    if spec.is_empty() {
        return;
    }
    let mut max_h = NT_HANDLE_BASE;
    for entry in spec.split(',') {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() < 3 {
            continue;
        }
        let Ok(h) = u64::from_str_radix(parts[0], 16) else {
            continue;
        };
        let Ok(fd) = parts[2].parse::<i32>() else {
            continue;
        };
        if fd < 0 {
            continue;
        }
        let obj = match parts[1] {
            "file" => NtObject::File {
                file: Some(unsafe { File::from_raw_fd(fd) }),
                path: PathBuf::from("/tmp/gb_inherited_fd"),
                is_dir: false,
                dir_entries: Vec::new(),
                dir_cursor: 0,
                dir_scanned: false,
            },
            "sec" => {
                let size = parts
                    .get(3)
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                    .unwrap_or(4096);
                let readonly = parts.get(4).is_some_and(|s| *s == "1");
                NtObject::Section {
                    fd: Some(fd),
                    size,
                    readonly,
                    fixed_base: 0,
                }
            }
            _ => continue,
        };
        // Inherited handles keep their values, in the kernel's table too
        if crate::runtime::kernel_reserve_handle(h, true).is_none()
            && GB_FD.load(Ordering::Acquire) >= 0
        {
            eprintln!("gbexec: inherited handle {h:#x} is taken in the kernel table");
            continue;
        }
        with_nt(|st| {
            st.handles.insert(h, obj);
        });
        if h >= max_h {
            max_h = h + 4;
        }
    }
    NEXT_NT_HANDLE.fetch_max(max_h, Ordering::AcqRel);
}

fn nt_create_user_process(args: &[u64; 11]) -> i32 {
    let out_proc = args[0] as *mut u64;
    let out_thread = args[1] as *mut u64;
    let proc_flags = args[6] as u32;
    let thread_flags = args[7] as u32;
    let start_suspended = (thread_flags & 1) != 0;
    let params = args[8] as *const u8;
    let create_info = args[9] as *mut u8;
    let attr_list = args[10] as *const u8;

    let mut image_nt = String::new();
    let mut client_id_out: *mut u8 = ptr::null_mut();
    let mut image_info_out: (*mut u8, usize) = (ptr::null_mut(), 0);
    let mut explicit_inherit: Vec<u64> = Vec::new();
    const PS_ATTRIBUTE_TOKEN_NUMBER: u64 = 0x0002;
    const PS_ATTRIBUTE_SECURITY_CAPABILITIES_NUMBER: u64 = 0x0009;
    let mut child_token: Option<Arc<TokenData>> = None;
    let mut child_token_handle: Option<u64> = None;
    let mut sec_caps: Option<(u64, u64, u32)> = None; // (AppContainerSid, Capabilities, CapabilityCount)

    if !attr_list.is_null() {
        let mut total_b = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(attr_list, total_b.as_mut_ptr(), 8) };
        let total_len = usize::from_le_bytes(total_b);
        let mut off = 8usize;
        while off + 32 <= total_len && off < 4096 {
            let mut attr_b = [0u8; 8];
            let mut sz_b = [0u8; 8];
            let mut val_b = [0u8; 8];
            unsafe {
                ptr::copy_nonoverlapping(attr_list.add(off), attr_b.as_mut_ptr(), 8);
                ptr::copy_nonoverlapping(attr_list.add(off + 8), sz_b.as_mut_ptr(), 8);
                ptr::copy_nonoverlapping(attr_list.add(off + 16), val_b.as_mut_ptr(), 8);
            }
            let attr_id = u64::from_le_bytes(attr_b);
            let sz = usize::from_le_bytes(sz_b);
            let val_ptr = u64::from_le_bytes(val_b);
            if attr_id == 0x20005 && val_ptr != 0 && sz >= 2 {
                // PS_ATTRIBUTE_IMAGE_NAME: UTF-16LE buffer
                let units = unsafe { core::slice::from_raw_parts(val_ptr as *const u16, sz / 2) };
                let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
                image_nt = String::from_utf16_lossy(&units[..end]);
            } else if attr_id == 0x10003 && val_ptr != 0 && sz >= 16 {
                client_id_out = val_ptr as *mut u8;
            } else if (attr_id & 0xFFFF) == 0x0006 && val_ptr != 0 && sz >= 64 {
                // PS_ATTRIBUTE_IMAGE_INFO (SECTION_IMAGE_INFORMATION)
                image_info_out = (val_ptr as *mut u8, sz);
            } else if (attr_id & 0xFFFF) == PS_ATTRIBUTE_TOKEN_NUMBER && val_ptr != 0 {
                // PS_ATTRIBUTE_TOKEN (CreateProcessAsUser): the child's primary token.
                child_token_handle = Some(val_ptr);
                child_token = Some(token_data_for_handle(val_ptr));
            } else if (attr_id & 0xFFFF) == PS_ATTRIBUTE_SECURITY_CAPABILITIES_NUMBER
                && val_ptr != 0
                && sz >= 24
            {
                // PS_ATTRIBUTE_SECURITY_CAPABILITIES: SECURITY_CAPABILITIES { AppContainerSid, Capabilities, CapabilityCount, Reserved }
                let mut sc_b = [0u8; 24];
                unsafe { ptr::copy_nonoverlapping(val_ptr as *const u8, sc_b.as_mut_ptr(), 24) };
                let ac_sid = u64::from_le_bytes(sc_b[0..8].try_into().unwrap());
                let caps_ptr = u64::from_le_bytes(sc_b[8..16].try_into().unwrap());
                let cap_cnt = u32::from_le_bytes(sc_b[16..20].try_into().unwrap());
                if ac_sid != 0 {
                    sec_caps = Some((ac_sid, caps_ptr, cap_cnt));
                }
            } else if (attr_id & 0xFFFF) == 0x000B && val_ptr != 0 && sz >= 8 {
                // PS_ATTRIBUTE_HANDLE_LIST (PsAttributeHandleList = 11): array of HANDLE values to inherit
                let count = (sz / 8).min(64);
                let slice = unsafe { core::slice::from_raw_parts(val_ptr as *const u64, count) };
                explicit_inherit.extend_from_slice(slice);
            }
            off += 32;
        }
    }

    let mut cmdline = String::new();
    let mut cur_dir = String::new();
    let mut desktop_info = String::new();
    let mut win_env_bytes: Option<Vec<u8>> = None;
    if !params.is_null() {
        let cur_us = unsafe { params.add(0x38) as *const UnicodeString };
        let img_us = unsafe { params.add(0x60) as *const UnicodeString };
        let cmd_us = unsafe { params.add(0x70) as *const UnicodeString };
        let desk_us = unsafe { params.add(0xC0) as *const UnicodeString };
        cur_dir = read_unicode_string(cur_us).unwrap_or_default();
        if image_nt.is_empty() {
            image_nt = read_unicode_string(img_us).unwrap_or_default();
        }
        cmdline = read_unicode_string(cmd_us).unwrap_or_default();
        desktop_info = read_unicode_string(desk_us).unwrap_or_default();
        let mut env_ptr_b = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(params.add(0x80), env_ptr_b.as_mut_ptr(), 8) };
        let env_ptr = u64::from_le_bytes(env_ptr_b) as *const u16;
        if !env_ptr.is_null() {
            // Scan UTF-16LE double-NUL-terminated environment block (capped at 32766 u16s = ~64 KiB).
            let mut units: Vec<u16> = Vec::new();
            let mut i = 0usize;
            while i < 32766 {
                let c = unsafe { *env_ptr.add(i) };
                units.push(c);
                i += 1;
                if c == 0 {
                    let next = unsafe { *env_ptr.add(i) };
                    if next == 0 {
                        units.push(0);
                        break;
                    }
                }
            }
            if units.len() >= 2 {
                let mut raw = Vec::with_capacity(units.len() * 2);
                for u in units {
                    raw.extend_from_slice(&u.to_le_bytes());
                }
                win_env_bytes = Some(raw);
            }
        }
    }

    let linux_exe = nt_path_to_linux(0, &image_nt);
    let lower_exe = linux_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] NtCreateUserProcess('{}' -> '{}', cmd='{}', inherit={})",
            image_nt,
            linux_exe.display(),
            cmdline,
            explicit_inherit.len()
        );
    }

    if lower_exe == "werfault.exe" || lower_exe == "werfaultsecure.exe" {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if !linux_exe.is_file() {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    let mut cmd = std::process::Command::new("/proc/self/exe");
    if let Some(wr) = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone()) {
        cmd.arg("--sysroot").arg(wr.join("System32"));
    }
    // A traced process's children are traced from their first system call
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        cmd.arg("--trace");
    }
    cmd.arg(&linux_exe);
    let parsed = parse_windows_cmdline(&cmdline);
    if parsed.len() > 1 {
        for arg in &parsed[1..] {
            cmd.arg(arg);
        }
    }
    if !cmdline.is_empty() {
        cmd.env("GLASSBONE_WIN_CMDLINE", &cmdline);
    } else {
        cmd.env_remove("GLASSBONE_WIN_CMDLINE");
    }
    if !desktop_info.is_empty() {
        cmd.env("GLASSBONE_WIN_DESKTOP", &desktop_info);
    } else {
        cmd.env_remove("GLASSBONE_WIN_DESKTOP");
    }
    // If PS_ATTRIBUTE_SECURITY_CAPABILITIES requested an AppContainer child,
    // derive a real Ring-0 LowBox token via NtCreateLowBoxToken.
    let mut owned_lowbox_tok: Option<u64> = None;
    let mut direct_kernel_tok: Option<u64> = child_token_handle
        .filter(|&h| kernel_security::is_available() && kernel_sync::is_kernel_handle(h));
    if let Some((ac_sid, caps_ptr, cap_cnt)) = sec_caps
        && let Some(lb_svc) = crate::runtime::kernel_service("NtCreateLowBoxToken")
    {
        let base_tok = direct_kernel_tok.unwrap_or(u64::MAX - 3); // CurrentProcessToken (-4)
        let mut lb_h: u64 = 0;
        let lb_args: [u64; 11] = [
            &mut lb_h as *mut u64 as u64,
            base_tok,
            0x000F_01FF, // TOKEN_ALL_ACCESS
            0,
            ac_sid,
            u64::from(cap_cnt),
            caps_ptr,
            0,
            0,
            0,
            0,
        ];
        if crate::runtime::kernel_service_call(lb_svc, &lb_args) == STATUS_SUCCESS && lb_h != 0 {
            owned_lowbox_tok = Some(lb_h);
            direct_kernel_tok = Some(lb_h);
        }
    }

    // The child's primary token: when we have a real Ring-0 kernel token handle
    // (explicit PS_ATTRIBUTE_TOKEN or derived LowBox token), attach it directly to
    // the child's EPROCESS via kernel_set_process_token before LdrInitializeThunk so
    // AppContainer/LowBox metadata and capabilities are preserved losslessly.
    let attach_tok_via_stop = direct_kernel_tok.is_some();
    if let Some(tok_h) = direct_kernel_tok {
        cmd.env_remove("GLASSBONE_TOKEN_SPEC");
        cmd.env_remove("GLASSBONE_TOKEN");
        if let Some(q_id) = crate::runtime::kernel_service("NtQueryInformationToken") {
            let mut sid_val: u32 = 0;
            let mut ret_len: u32 = 0;
            let mut qargs = [0u64; 11];
            qargs[0] = tok_h;
            qargs[1] = 12; // TokenSessionId
            qargs[2] = &mut sid_val as *mut u32 as u64;
            qargs[3] = 4;
            qargs[4] = &mut ret_len as *mut u32 as u64;
            if crate::runtime::kernel_service_call(q_id, &qargs) == STATUS_SUCCESS {
                cmd.env("GLASSBONE_SESSION_ID", sid_val.to_string());
            }
        }
    } else if let Some(token) = child_token {
        cmd.env("GLASSBONE_TOKEN_SPEC", token.to_spec());
    } else if kernel_security::is_available() {
        cmd.env_remove("GLASSBONE_TOKEN_SPEC");
        cmd.env_remove("GLASSBONE_TOKEN");
    } else {
        cmd.env("GLASSBONE_TOKEN_SPEC", process_token().to_spec());
    }
    if let Some(ref raw_env) = win_env_bytes {
        let my_pid = unsafe { getpid() as u32 };
        let seq = NEXT_REMOTE_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
        let env_file = format!("/dev/shm/gb_wenv_{my_pid}_{seq}");
        if std::fs::write(&env_file, raw_env).is_ok() {
            cmd.env("GLASSBONE_WIN_ENV_FILE", &env_file);
        } else {
            cmd.env_remove("GLASSBONE_WIN_ENV_FILE");
        }
    } else {
        cmd.env_remove("GLASSBONE_WIN_ENV_FILE");
    }

    // Inherit requested Windows handles across execve via dup() (which clears FD_CLOEXEC)
    let mut dup_fds: Vec<i32> = Vec::new();
    let mut inherit_specs: Vec<String> = Vec::new();
    let want_inherit = !explicit_inherit.is_empty() || (proc_flags & 0x04) != 0;
    if want_inherit {
        let cand_handles: Vec<u64> = if !explicit_inherit.is_empty() {
            explicit_inherit
        } else {
            with_nt(|st| st.handles.keys().copied().collect())
        };
        for h in cand_handles {
            let entry = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::File { file: Some(f), .. }) => {
                    Some((0u8, f.as_raw_fd(), 0usize, false))
                }
                Some(NtObject::Section {
                    fd: Some(fd),
                    size,
                    readonly,
                    ..
                }) => Some((1u8, *fd, *size, *readonly)),
                _ => None,
            });
            if let Some((kind, raw_fd, size, ro)) = entry {
                let nfd = unsafe { syscall(SYS_DUP, raw_fd) as i32 };
                if nfd >= 0 {
                    dup_fds.push(nfd);
                    if kind == 0 {
                        inherit_specs.push(format!("{h:x}:file:{nfd}"));
                    } else {
                        inherit_specs.push(format!(
                            "{h:x}:sec:{nfd}:{size:x}:{}",
                            if ro { 1 } else { 0 }
                        ));
                    }
                }
            }
        }
    }
    if !inherit_specs.is_empty() {
        cmd.env("GLASSBONE_INHERIT_HANDLES", inherit_specs.join(","));
    } else {
        cmd.env_remove("GLASSBONE_INHERIT_HANDLES");
    }

    if start_suspended || attach_tok_via_stop {
        cmd.env("GLASSBONE_START_SUSPENDED", "1");
    } else {
        cmd.env_remove("GLASSBONE_START_SUSPENDED");
    }
    if !cur_dir.is_empty() {
        let ldir = nt_path_to_linux(0, &cur_dir);
        if ldir.is_dir() {
            cmd.current_dir(ldir);
        }
    }

    let spawn_res = cmd.spawn();
    for fd in dup_fds {
        unsafe { syscall(SYS_CLOSE, fd) };
    }
    let Ok(child) = spawn_res else {
        if let Some(lb_h) = owned_lowbox_tok {
            let _ = crate::runtime::kernel_close_handle(lb_h);
        }
        return STATUS_UNSUCCESSFUL;
    };
    let pid = child.id();
    clear_process_exit_code(pid);
    if start_suspended || attach_tok_via_stop {
        let stat_path = format!("/proc/{pid}/stat");
        for _ in 0..600 {
            if let Ok(s) = std::fs::read_to_string(&stat_path)
                && let Some(rp) = s.rfind(')')
            {
                let st_ch = s[rp + 1..].trim_start();
                if st_ch.starts_with('T') || st_ch.starts_with('Z') || st_ch.starts_with('X') {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    let win_pid_for_tok = crate::runtime::win_cid_from_linux(pid);
    if let Some(tok_h) = direct_kernel_tok {
        let _ = crate::runtime::kernel_set_process_token(win_pid_for_tok, tok_h);
    }
    if let Some(lb_h) = owned_lowbox_tok {
        let _ = crate::runtime::kernel_close_handle(lb_h);
    }
    if attach_tok_via_stop && !start_suspended {
        unsafe {
            crate::runtime::syscall(62 /* SYS_kill */, pid as i64, 18 /* SIGCONT */);
        }
    }
    if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
        eprintln!(
            "[gbexec-proc] parent={} spawned child={} exe='{}' cmd='{}' proc_flags=0x{:x}",
            std::process::id(),
            pid,
            linux_exe.display(),
            cmdline,
            proc_flags
        );
    }
    let shared_child = Arc::new(Mutex::new(Some(child)));
    let win_pid = crate::runtime::win_cid_from_linux(pid);
    let proc_h = {
        let mut kh = 0u64;
        let cid: [u64; 2] = [win_pid as u64, 0];
        let opened = crate::runtime::kernel_service("NtOpenProcess").is_some_and(|svc| {
            crate::runtime::kernel_service_call_slice(
                svc,
                &[
                    &mut kh as *mut u64 as u64,
                    0x001F_0FFF, // PROCESS_ALL_ACCESS
                    0,
                    cid.as_ptr() as u64,
                ],
            ) == STATUS_SUCCESS
                && kh != 0
        });
        if opened {
            with_nt(|st| {
                st.handles.insert(
                    kh,
                    NtObject::Process {
                        child: Arc::clone(&shared_child),
                        pid,
                    },
                );
            });
            kh
        } else {
            alloc_handle(NtObject::Process {
                child: Arc::clone(&shared_child),
                pid,
            })
        }
    };
    let thread_h = {
        let mut kh = 0u64;
        let cid: [u64; 2] = [win_pid as u64, win_pid as u64];
        let opened = crate::runtime::kernel_service("NtOpenThread").is_some_and(|svc| {
            crate::runtime::kernel_service_call_slice(
                svc,
                &[
                    &mut kh as *mut u64 as u64,
                    0x001F_03FF, // THREAD_ALL_ACCESS
                    0,
                    cid.as_ptr() as u64,
                ],
            ) == STATUS_SUCCESS
                && kh != 0
        });
        let tobj = NtObject::Thread {
            tid: win_pid,
            done: Arc::new((Mutex::new(None::<u32>), Condvar::new())),
            gate: Arc::new((Mutex::new(start_suspended), Condvar::new())),
        };
        if opened {
            with_nt(|st| {
                st.handles.insert(kh, tobj);
            });
            kh
        } else {
            alloc_handle(tobj)
        }
    };
    if !out_proc.is_null() {
        unsafe { *out_proc = proc_h };
    }
    if !out_thread.is_null() {
        unsafe { *out_thread = thread_h };
    }
    if !client_id_out.is_null() {
        unsafe {
            ptr::copy_nonoverlapping((win_pid as u64).to_le_bytes().as_ptr(), client_id_out, 8);
            ptr::copy_nonoverlapping(
                (win_pid as u64).to_le_bytes().as_ptr(),
                client_id_out.add(8),
                8,
            );
        }
    }
    if !image_info_out.0.is_null() && image_info_out.1 >= 64 {
        // Populate SECTION_IMAGE_INFORMATION (SubSystemType=GUI(2), Machine=AMD64(0x8664))
        let dst = image_info_out.0;
        let subsys: u32 = std::fs::read(&linux_exe)
            .ok()
            .and_then(|b| {
                let pe = u32::from_le_bytes(b.get(0x3C..0x40)?.try_into().ok()?) as usize;
                let ss = u16::from_le_bytes(b.get(pe + 24 + 68..pe + 24 + 70)?.try_into().ok()?);
                Some(ss as u32)
            })
            .unwrap_or(2);
        unsafe {
            ptr::write_bytes(dst, 0, image_info_out.1);
            ptr::copy_nonoverlapping(0x0001_4000_1000_u64.to_le_bytes().as_ptr(), dst, 8); // TransferAddress
            ptr::copy_nonoverlapping(0x0010_0000u64.to_le_bytes().as_ptr(), dst.add(0x10), 8); // MaxStack
            ptr::copy_nonoverlapping(0x0001_0000u64.to_le_bytes().as_ptr(), dst.add(0x18), 8); // CommitStack
            ptr::copy_nonoverlapping(subsys.to_le_bytes().as_ptr(), dst.add(0x20), 4); // SubSystemType
            ptr::copy_nonoverlapping(10u16.to_le_bytes().as_ptr(), dst.add(0x26), 2); // SubSystemMajor
            ptr::copy_nonoverlapping(10u16.to_le_bytes().as_ptr(), dst.add(0x28), 2); // OsMajor
            ptr::copy_nonoverlapping(0x0022u16.to_le_bytes().as_ptr(), dst.add(0x2C), 2); // ImageCharacteristics
            ptr::copy_nonoverlapping(0x8160u16.to_le_bytes().as_ptr(), dst.add(0x2E), 2); // DllCharacteristics
            ptr::copy_nonoverlapping(0x8664u16.to_le_bytes().as_ptr(), dst.add(0x30), 2); // Machine = AMD64
            *dst.add(0x32) = 1; // ImageContainsCode
        }
    }
    if !create_info.is_null() {
        // Query the child's live PEB and RTL_USER_PROCESS_PARAMETERS addresses from
        // glassbone.ko so CreateProcessInternalW / basesrv.dll / sxssrv.dll receive
        // authentic SuccessState.PebAddressNative (+0x38) and UserProcessParametersNative (+0x28).
        let mut child_peb = 0u64;
        let mut child_upp = 0u64;
        if let Some(q_svc) = crate::runtime::kernel_service("NtQueryInformationProcess") {
            let mut pbi = [0u64; 6];
            for attempt in 0..40 {
                let mut ret_len = 0u32;
                let st = crate::runtime::kernel_service_call_slice(
                    q_svc,
                    &[
                        proc_h,
                        0, // ProcessBasicInformation
                        pbi.as_mut_ptr() as u64,
                        48,
                        &mut ret_len as *mut u32 as u64,
                    ],
                );
                if st == STATUS_SUCCESS && pbi[1] != 0 {
                    child_peb = pbi[1];
                    break;
                }
                if start_suspended && attempt >= 4 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        if child_peb != 0
            && let Some(r_svc) = crate::runtime::kernel_service("NtReadVirtualMemory")
        {
            let mut xfer = 0u64;
            let _ = crate::runtime::kernel_service_call_slice(
                r_svc,
                &[
                    proc_h,
                    child_peb + 0x20, // PEB.ProcessParameters
                    &mut child_upp as *mut u64 as u64,
                    8,
                    &mut xfer as *mut u64 as u64,
                ],
            );
        }
        // Open real kernel FileHandle (+0x18) and SectionHandle (+0x20) for the child
        // image in the caller's handle table so CreateProcessInternalW / basesrv.dll /
        // sxssrv.dll can duplicate and inspect the image's embedded WinSxS manifest.
        let mut child_file_h = 0u64;
        let mut child_sec_h = 0u64;
        if !image_nt.is_empty()
            && let Some(open_svc) = crate::runtime::kernel_service("NtOpenFile")
        {
            let mut utf16: Vec<u16> = image_nt.encode_utf16().collect();
            utf16.push(0);
            let byte_len = ((utf16.len() - 1) * 2) as u16;
            let max_len = (utf16.len() * 2) as u16;
            #[repr(C)]
            struct Ustr {
                len: u16,
                max: u16,
                pad: u32,
                buf: u64,
            }
            #[repr(C)]
            struct ObjAttr {
                len: u32,
                pad0: u32,
                root: u64,
                name: u64,
                attrs: u32,
                pad1: u32,
                sd: u64,
                qos: u64,
            }
            let us = Ustr {
                len: byte_len,
                max: max_len,
                pad: 0,
                buf: utf16.as_ptr() as u64,
            };
            let oa = ObjAttr {
                len: 48,
                pad0: 0,
                root: 0,
                name: &us as *const Ustr as u64,
                attrs: 0x40, // OBJ_CASE_INSENSITIVE
                pad1: 0,
                sd: 0,
                qos: 0,
            };
            let mut iosb = [0u64; 2];
            let st = crate::runtime::kernel_service_call_slice(
                open_svc,
                &[
                    &mut child_file_h as *mut u64 as u64,
                    0x0012_0089, // SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_DATA
                    &oa as *const ObjAttr as u64,
                    iosb.as_mut_ptr() as u64,
                    0x7,  // FILE_SHARE_READ | WRITE | DELETE
                    0x60, // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
                ],
            );
            if st != STATUS_SUCCESS {
                child_file_h = 0;
            }
        }
        if child_file_h != 0
            && let Some(sec_svc) = crate::runtime::kernel_service("NtCreateSection")
        {
            let st = crate::runtime::kernel_service_call_slice(
                sec_svc,
                &[
                    &mut child_sec_h as *mut u64 as u64,
                    0x000F_001F, // SECTION_ALL_ACCESS
                    0,
                    0,
                    0x02,        // PAGE_READONLY
                    0x0800_0000, // SEC_COMMIT
                    child_file_h,
                ],
            );
            if st != STATUS_SUCCESS {
                child_sec_h = 0;
            }
        }
        // Zero the PS_CREATE_INFO union (+0x08..Size) so InitState.InitFlags does
        // not bleed into SuccessState.OutputFlags (e.g. ProtectedProcess bit 0),
        // then populate State = PsCreateSuccess (6), FileHandle, SectionHandle,
        // UserProcessParametersNative, and PebAddressNative.
        unsafe {
            let mut sz_b = [0u8; 8];
            ptr::copy_nonoverlapping(create_info, sz_b.as_mut_ptr(), 8);
            let ci_sz = (u64::from_le_bytes(sz_b) as usize).clamp(16, 0x58);
            ptr::write_bytes(create_info.add(0x08), 0, ci_sz - 0x08);
            ptr::copy_nonoverlapping(6u32.to_le_bytes().as_ptr(), create_info.add(0x08), 4);
            if ci_sz >= 0x20 {
                ptr::copy_nonoverlapping(
                    child_file_h.to_le_bytes().as_ptr(),
                    create_info.add(0x18),
                    8,
                );
            }
            if ci_sz >= 0x28 {
                ptr::copy_nonoverlapping(
                    child_sec_h.to_le_bytes().as_ptr(),
                    create_info.add(0x20),
                    8,
                );
            }
            if ci_sz >= 0x30 {
                ptr::copy_nonoverlapping(
                    child_upp.to_le_bytes().as_ptr(),
                    create_info.add(0x28),
                    8,
                );
            }
            if ci_sz >= 0x40 {
                ptr::copy_nonoverlapping(
                    child_peb.to_le_bytes().as_ptr(),
                    create_info.add(0x38),
                    8,
                );
            }
        }
    }
    STATUS_SUCCESS
}

/// `NtWaitForWorkViaWorkerFactory`'s fifth argument, WORKER_FACTORY_DEFERRED_WORK: work the
/// kernel does for the worker before it waits. ntdll fills it from
/// `TpCallbackSendAlpcMessageOnCompletion`; rpcrt4 sends its LRPC replies this way, so a
/// dropped deferred send leaves the RPC client waiting forever.
fn run_worker_factory_deferred_work(deferred: u64) {
    const DW_ALPC_SEND_MESSAGE: usize = 0x00;
    const DW_ALPC_SEND_MESSAGE_PORT: usize = 0x08;
    const DW_ALPC_SEND_MESSAGE_FLAGS: usize = 0x10;
    const DW_FLAGS: usize = 0x14;
    const DW_FLAG_ALPC_SEND: u32 = 0x1;
    if deferred == 0 {
        return;
    }
    let p = deferred as *const u8;
    let flags = unsafe { ptr::read_unaligned(p.add(DW_FLAGS) as *const u32) };
    if flags & DW_FLAG_ALPC_SEND == 0 {
        return;
    }
    let msg = unsafe { ptr::read_unaligned(p.add(DW_ALPC_SEND_MESSAGE) as *const u64) };
    let port = unsafe { ptr::read_unaligned(p.add(DW_ALPC_SEND_MESSAGE_PORT) as *const u64) };
    let send_flags =
        unsafe { ptr::read_unaligned(p.add(DW_ALPC_SEND_MESSAGE_FLAGS) as *const u32) };
    if msg == 0 {
        return;
    }
    let mut a = [0u64; 11];
    a[0] = port;
    a[1] = u64::from(send_flags);
    a[2] = msg;
    let st = if kernel_alpc::is_available() && kernel_sync::is_kernel_handle(port) {
        kernel_alpc::send_wait_receive(&a)
    } else if alpc::is_port(port) {
        alpc::send_wait_receive(&a)
    } else {
        return;
    };
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || st != STATUS_SUCCESS {
        eprintln!(
            "[gbexec-nt] worker factory deferred ALPC send (port={port:#x}, flags={send_flags:#x}) -> {st:#x}"
        );
    }
}

fn maybe_spawn_wf_worker(wf: &Arc<WorkerFactoryState>) {
    if wf.shutdown.load(Ordering::Acquire) || wf.start_routine == 0 {
        return;
    }
    let cap = wf.max_threads.clamp(1, 4);
    let cur = wf.spawned_threads.load(Ordering::Acquire);
    if cur < cap
        && wf
            .spawned_threads
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-nt] WorkerFactory spawning TppWorkerThread #{}/{} (start={:#x}, param={:#x})",
                cur + 1,
                cap,
                wf.start_routine,
                wf.start_param
            );
        }
        let _ = crate::runtime::spawn_win32_thread(wf.start_routine, wf.start_param, false);
    }
}

pub(crate) fn lookup_iocp_handle(h: u64) -> Option<IocpQueue> {
    if kernel_sync::is_kernel_handle(h) {
        return Some(IocpQueue::Kernel(h));
    }
    with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::IoCompletion { queue }) => Some(IocpQueue::Local(Arc::clone(queue))),
        _ => None,
    })
}

pub(crate) fn has_legacy_wait_packet_assoc(pkt_h: u64) -> bool {
    with_nt(|st| {
        st.event_wait_packets
            .values()
            .any(|v| v.iter().any(|a| a.pkt_h == pkt_h))
    })
}

fn post_iocp_and_wake(iocp: &IocpQueue, pkt: (u64, u64, i32, usize)) {
    match iocp {
        IocpQueue::Kernel(h) => {
            let _ = kernel_iocp::post_packet(*h, pkt.0, pkt.1, pkt.2, pkt.3);
        }
        IocpQueue::Local(q) => {
            {
                let (lock, cvar) = &**q;
                if let Ok(mut guard) = lock.lock() {
                    guard.push_back(pkt);
                    cvar.notify_one();
                }
            }
            let key = Arc::as_ptr(q) as usize;
            let wf_opt = with_nt(|st| st.iocp_factories.get(&key).cloned());
            if let Some(wf) = wf_opt {
                maybe_spawn_wf_worker(&wf);
            }
        }
    }
}

/// Dispatch any trapped Windows NT `syscall` by its dynamically scanned `ntdll.dll` export name.
pub fn dispatch_nt_syscall(name: &str, raw_ssn: u32, args: &[u64; 11]) -> i32 {
    let st = dispatch_nt_syscall_inner(name, raw_ssn, args);
    if trace_errors_enabled() && st < 0 {
        let u = st as u32;
        // Skip routine probe/enumeration/query-size statuses to keep trace readable.
        let benign = matches!(
            u,
            0x8000_0005 // STATUS_BUFFER_OVERFLOW
            | 0x8000_0006 // STATUS_NO_MORE_FILES
            | 0x8000_001A // STATUS_NO_MORE_ENTRIES
            | 0xC000_0004 // STATUS_INFO_LENGTH_MISMATCH
            | 0xC000_0023 // STATUS_BUFFER_TOO_SMALL
        ) || (u == 0xC000_0034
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
            ));
        if !benign {
            eprintln!(
                "[gbexec-err] {name}(a0={:#x}, a1={:#x}, a2={:#x}) -> {u:#010x}",
                args[0], args[1], args[2]
            );
        }
    }
    st
}

fn dispatch_nt_syscall_inner(name: &str, raw_ssn: u32, args: &[u64; 11]) -> i32 {
    if !crate::runtime::kernel_win32k_active()
        && let Some(st) = crate::d3dkmt::dispatch_nt_gdi_dddi(name, args)
    {
        return st;
    }
    if kernel_security::routes(name, args) {
        return kernel_security::call(name, args);
    }
    if let Some(st) = kernel_ps::try_dispatch(name, args) {
        return st;
    }
    if let Some(st) = kernel_wnf::try_dispatch(name, args) {
        return st;
    }
    if let Some(st) = kernel_iocp::try_dispatch(name, args) {
        return st;
    }
    if let Some(st) = kernel_alpc::try_dispatch(name, args) {
        return st;
    }
    if let Some(st) = kernel_section::try_dispatch(name, args) {
        return st;
    }
    if let Some(st) = kernel_file::try_dispatch(name, args) {
        return st;
    }
    match name {
        // ---- Virtual Memory ----
        "NtAllocateVirtualMemory" => unsafe { handle_nt_alloc_vm(args) },
        "NtAllocateVirtualMemoryEx" => {
            let mut mapped_args = [0u64; 11];
            mapped_args[0] = args[0]; // ProcessHandle
            mapped_args[1] = args[1]; // BaseAddress
            mapped_args[2] = 0; // ZeroBits
            mapped_args[3] = args[2]; // RegionSize
            mapped_args[4] = args[3]; // AllocationType
            mapped_args[5] = args[4]; // PageProtection
            let mut req_align = 0x10000usize;
            let mut range_lo = 0usize;
            let mut range_hi = 0usize;
            let ext_params = args[5] as *const u8;
            let ext_count = (args[6] as u32) as usize;
            if !ext_params.is_null() && ext_count <= 16 {
                for i in 0..ext_count {
                    let ep = unsafe { ext_params.add(i * 16) };
                    let mut ty_b = [0u8; 8];
                    let mut ptr_b = [0u8; 8];
                    unsafe {
                        ptr::copy_nonoverlapping(ep, ty_b.as_mut_ptr(), 8);
                        ptr::copy_nonoverlapping(ep.add(8), ptr_b.as_mut_ptr(), 8);
                    }
                    let param_type = u64::from_le_bytes(ty_b) & 0xFF;
                    if param_type == 1 {
                        // MemExtendedParameterAddressRequirements -> MEM_ADDRESS_REQUIREMENTS
                        // (+0x00 LowestStartingAddress, +0x08 HighestEndingAddress, +0x10 Alignment)
                        let req_p = u64::from_le_bytes(ptr_b) as *const u8;
                        if !req_p.is_null() {
                            let mut lo_b = [0u8; 8];
                            let mut hi_b = [0u8; 8];
                            let mut al_b = [0u8; 8];
                            unsafe {
                                ptr::copy_nonoverlapping(req_p, lo_b.as_mut_ptr(), 8);
                                ptr::copy_nonoverlapping(req_p.add(0x08), hi_b.as_mut_ptr(), 8);
                                ptr::copy_nonoverlapping(req_p.add(0x10), al_b.as_mut_ptr(), 8);
                            }
                            let lo = u64::from_le_bytes(lo_b) as usize;
                            let hi = u64::from_le_bytes(hi_b) as usize;
                            if lo != 0 {
                                range_lo = lo;
                            }
                            if hi != 0 {
                                range_hi = hi;
                                if hi <= 0xFFFF_FFFF && lo == 0 {
                                    mapped_args[2] = 0x7FFF_FFFF;
                                }
                            }
                            let al = usize::from_le_bytes(al_b);
                            if al.is_power_of_two() && al > req_align {
                                req_align = al;
                            }
                        }
                    }
                }
            }
            unsafe { handle_nt_alloc_vm_ex(&mapped_args, req_align, range_lo, range_hi) }
        }
        "NtFreeVirtualMemory" => unsafe { handle_nt_free_vm(args) },
        "NtProtectVirtualMemory" => unsafe { handle_nt_protect_vm(args) },
        "NtQueryVirtualMemory" => nt_query_virtual_memory(args),
        "NtFlushInstructionCache"
        | "NtFlushVirtualMemory"
        | "NtLockVirtualMemory"
        | "NtUnlockVirtualMemory"
        | "NtSetInformationVirtualMemory" => STATUS_SUCCESS,

        // ---- Sections / Memory Mapping ----
        "NtCreateSection" | "NtCreateSectionEx" => nt_create_section(args),
        "NtOpenSection" => {
            let out_h = args[0] as *mut u64;
            let (root_h, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let root_name = with_nt(|st| match st.handles.get(&root_h) {
                Some(NtObject::NamedDirectory(s)) => s.clone(),
                _ => String::new(),
            });
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtOpenSection(root='{root_name}', '{raw}')"
                );
            }
            let lower = raw.to_ascii_lowercase();
            let root_lower = root_name.to_ascii_lowercase();
            // Genuine Windows 11 WoW64: \KnownDlls32\<dll> resolves directly to SysWOW64\<dll> SEC_IMAGE
            let known32_dll = if root_lower.contains("knowndlls32") {
                Some(raw.trim_start_matches('\\'))
            } else if lower.starts_with("\\knowndlls32\\") {
                Some(&raw["\\knowndlls32\\".len()..])
            } else {
                None
            };
            if let Some(dll_name) = known32_dll
                && !dll_name.is_empty()
                && let Some(wr) = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone())
            {
                let p = resolve_ci_path(&wr, &format!("SysWOW64\\{dll_name}"));
                if let Ok(file_raw) = std::fs::read(&p)
                    && let Ok(meta) = glassbone_pe::validate_any(&file_raw)
                {
                    let win_path =
                        format!("\\Device\\HarddiskVolume1\\Windows\\SysWOW64\\{dll_name}");
                    let h = alloc_handle(NtObject::ImageSection {
                        raw: file_raw,
                        meta,
                        win_path,
                    });
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    return STATUS_SUCCESS;
                }
            }
            let existing = with_nt(|st| {
                let eh = st.named_sections.get(&lower).copied()?;
                st.handles.get(&eh).map(NtObject::clone_for_dup)
            });
            if let Some(cloned) = existing {
                let nh = alloc_handle(cloned);
                if !out_h.is_null() {
                    unsafe { *out_h = nh };
                }
                return STATUS_SUCCESS;
            }
            if lower.contains("dbwin_buffer")
                && (TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
                    || std::env::var_os("GLASSBONE_DBWIN").is_some())
            {
                let mem = unsafe {
                    mmap(
                        ptr::null_mut(),
                        4096,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if mem != MAP_FAILED {
                    let base = mem as u64;
                    let h = alloc_handle(NtObject::Section {
                        fd: None,
                        size: 4096,
                        readonly: false,
                        fixed_base: base,
                    });
                    with_nt(|st| {
                        st.named_sections.insert(lower.clone(), h);
                        st.dbwin_buf = base;
                    });
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    return STATUS_SUCCESS;
                }
            }
            if lower.contains("windows_shell_global_counters") {
                let shm = "/dev/shm/gb_ntsec_windows_shell_global_counters";
                if let Ok(f) = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(shm)
                {
                    let fd = f.into_raw_fd();
                    let _ = unsafe { syscall(SYS_FTRUNCATE, fd, 4096) };
                    let h = alloc_handle(NtObject::Section {
                        fd: Some(fd),
                        size: 4096,
                        readonly: false,
                        fixed_base: 0,
                    });
                    with_nt(|st| {
                        st.named_sections.insert(lower.clone(), h);
                        st.section_paths.insert(h, shm.to_string());
                    });
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    return STATUS_SUCCESS;
                }
            }
            if lower.contains("sharedsection") {
                let (csr_base, _) = ensure_csr_shared_section();
                let h = alloc_handle(NtObject::Section {
                    fd: None,
                    size: 64 * 1024,
                    readonly: false,
                    fixed_base: csr_base,
                });
                with_nt(|st| {
                    st.named_sections.insert(lower, h);
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                return STATUS_SUCCESS;
            }
            // Cross-process named sections backed by /dev/shm/gb_ntsec_*
            let mut shm = String::from("/dev/shm/gb_ntsec_");
            for ch in raw.chars().take(160) {
                shm.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    ch
                } else {
                    '_'
                });
            }
            if let Ok(f) = OpenOptions::new().read(true).write(true).open(&shm) {
                let flen = f.metadata().ok().map(|m| m.len() as usize).unwrap_or(4096);
                let fd = f.into_raw_fd();
                let h = alloc_handle(NtObject::Section {
                    fd: Some(fd),
                    size: flen.max(4096),
                    readonly: false,
                    fixed_base: 0,
                });
                publish_section_htab(h, &shm, flen.max(4096), false);
                with_nt(|st| {
                    st.named_sections.insert(lower, h);
                    st.section_paths.insert(h, shm);
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                return STATUS_SUCCESS;
            }
            if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
                let set = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
                if let Ok(mut g) = set.lock()
                    && g.len() < 32
                    && g.insert(format!("{root_name}|{raw}"))
                {
                    eprintln!(
                        "[gbexec-sec] pid={} NtOpenSection(root='{}', '{}') -> NOT_FOUND",
                        std::process::id(),
                        root_name,
                        raw
                    );
                }
            }
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtMapViewOfSection" => nt_map_view_of_section(args),
        "NtMapViewOfSectionEx" => {
            let mut mapped = [0u64; 11];
            mapped[0] = args[0]; // SectionHandle
            mapped[1] = args[1]; // ProcessHandle
            mapped[2] = args[2]; // BaseAddress
            mapped[5] = args[3]; // SectionOffset
            mapped[6] = args[4]; // ViewSize
            mapped[8] = args[5]; // AllocationType
            mapped[9] = args[6]; // Win32Protect
            nt_map_view_of_section(&mapped)
        }
        "NtUnmapViewOfSection" => nt_unmap_view_of_section(args, false),
        "NtUnmapViewOfSectionEx" => nt_unmap_view_of_section(args, true),
        "NtQuerySection" => {
            let sec_h = args[0];
            ensure_remote_handle_imported(sec_h);
            let class = args[1] as u32;
            let out = args[2] as *mut u8;
            let len = args[3] as usize;
            let ret = args[4] as *mut usize;
            if out.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let meta_opt = with_nt(|st| match st.handles.get(&sec_h) {
                Some(NtObject::ImageSection { meta, .. }) => Some(*meta),
                _ => None,
            });
            if class == 0 && len >= 24 {
                // SECTION_BASIC_INFORMATION (x64): BaseAddress(+0), AllocationAttributes(+8), MaximumSize(+16)
                let (base_addr, attrs, max_sz) = with_nt(|st| match st.handles.get(&sec_h) {
                    Some(NtObject::Section {
                        size, fixed_base, ..
                    }) => (*fixed_base, 0x0800_0000u32, *size as u64), // SEC_COMMIT
                    Some(NtObject::ImageSection { raw, .. }) => {
                        (0u64, 0x0100_0000u32, raw.len() as u64) // SEC_IMAGE
                    }
                    _ => (0u64, 0x0800_0000u32, 0u64),
                });
                unsafe {
                    ptr::write_bytes(out, 0, 24);
                    ptr::copy_nonoverlapping(base_addr.to_le_bytes().as_ptr(), out, 8);
                    ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), out.add(8), 4);
                    ptr::copy_nonoverlapping(max_sz.to_le_bytes().as_ptr(), out.add(16), 8);
                }
                if !ret.is_null() {
                    unsafe { *ret = 24 };
                }
                STATUS_SUCCESS
            } else if class == 1 && len >= 64 {
                unsafe { ptr::write_bytes(out, 0, 64) };
                if let Some(m) = meta_opt {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (m.entry_rva as u64).to_le_bytes().as_ptr(),
                            out,
                            8,
                        );
                        ptr::copy_nonoverlapping(
                            (2u64 * 1024 * 1024).to_le_bytes().as_ptr(),
                            out.add(16),
                            8,
                        );
                        ptr::copy_nonoverlapping(
                            (64u64 * 1024).to_le_bytes().as_ptr(),
                            out.add(24),
                            8,
                        );
                        ptr::copy_nonoverlapping(
                            (m.subsystem as u32).to_le_bytes().as_ptr(),
                            out.add(32),
                            4,
                        );
                        // +0x2C: ImageCharacteristics (IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL)
                        ptr::copy_nonoverlapping(0x2102u16.to_le_bytes().as_ptr(), out.add(44), 2);
                        // +0x30: Machine (0x014C = i386, 0x8664 = AMD64)
                        let mach: u16 = if m.is_pe32 { 0x014C } else { 0x8664 };
                        ptr::copy_nonoverlapping(mach.to_le_bytes().as_ptr(), out.add(48), 2);
                        // +0x32: ImageContainsCode = 1
                        *out.add(50) = 1;
                        // +0x38: ImageFileSize
                        ptr::copy_nonoverlapping(
                            m.size_of_image.to_le_bytes().as_ptr(),
                            out.add(56),
                            4,
                        );
                    }
                }
                if !ret.is_null() {
                    unsafe { *ret = 64 };
                }
                STATUS_SUCCESS
            } else {
                unsafe { ptr::write_bytes(out, 0, len.min(32)) };
                if !ret.is_null() {
                    unsafe { *ret = len.min(32) };
                }
                STATUS_SUCCESS
            }
        }

        // ---- Files / Directories ----
        "NtCreateFile" => nt_create_or_open_file(args, true),
        "NtOpenFile" => nt_create_or_open_file(args, false),
        "NtCreateNamedPipeFile" => nt_create_named_pipe_file(args),
        "NtReadFile" => nt_read_file(args),
        "NtWriteFile" => nt_write_file(args),
        "NtCopyFileChunk" => {
            const SYS_PREAD64: i64 = 17;
            const SYS_PWRITE64: i64 = 18;
            let src_h = args[0];
            let dst_h = args[1];
            let ev_h = args[2];
            let iosb = args[3] as *mut IoStatusBlock;
            let length = (args[4] as u32) as usize;
            let src_off_ptr = args[5] as *const i64;
            let dst_off_ptr = args[6] as *const i64;
            let (src_fd, dst_fd) = with_nt(|st| {
                let s = match st.handles.get(&src_h) {
                    Some(NtObject::File { file: Some(f), .. }) => Some(f.as_raw_fd()),
                    _ => None,
                };
                let d = match st.handles.get(&dst_h) {
                    Some(NtObject::File { file: Some(f), .. }) => Some(f.as_raw_fd()),
                    _ => None,
                };
                (s, d)
            });
            let (Some(sfd), Some(dfd)) = (src_fd, dst_fd) else {
                write_iosb(iosb, STATUS_INVALID_HANDLE, 0);
                signal_nt_event_handle(ev_h);
                return STATUS_INVALID_HANDLE;
            };
            let mut src_off = if !src_off_ptr.is_null() {
                unsafe { *src_off_ptr }
            } else {
                0
            };
            let mut dst_off = if !dst_off_ptr.is_null() {
                unsafe { *dst_off_ptr }
            } else {
                0
            };
            if src_off < 0 || dst_off < 0 {
                write_iosb(iosb, STATUS_INVALID_PARAMETER, 0);
                signal_nt_event_handle(ev_h);
                return STATUS_INVALID_PARAMETER;
            }
            let mut buf = vec![0u8; length.clamp(1, 65536)];
            let mut copied = 0usize;
            while copied < length {
                let want = (length - copied).min(buf.len());
                let n = unsafe { syscall(SYS_PREAD64, sfd, buf.as_mut_ptr(), want, src_off) };
                if n < 0 {
                    write_iosb(iosb, STATUS_UNSUCCESSFUL, copied);
                    signal_nt_event_handle(ev_h);
                    return STATUS_UNSUCCESSFUL;
                }
                if n == 0 {
                    break;
                }
                let got = n as usize;
                let mut woff = 0usize;
                while woff < got {
                    let wn = unsafe {
                        syscall(
                            SYS_PWRITE64,
                            dfd,
                            buf.as_ptr().add(woff),
                            got - woff,
                            dst_off + woff as i64,
                        )
                    };
                    if wn <= 0 {
                        write_iosb(iosb, STATUS_UNSUCCESSFUL, copied + woff);
                        signal_nt_event_handle(ev_h);
                        return STATUS_UNSUCCESSFUL;
                    }
                    woff += wn as usize;
                }
                copied += got;
                src_off += got as i64;
                dst_off += got as i64;
                if got < want {
                    break;
                }
            }
            let st = if copied == 0 && length > 0 {
                STATUS_END_OF_FILE
            } else {
                STATUS_SUCCESS
            };
            write_iosb(iosb, st, copied);
            signal_nt_event_handle(ev_h);
            st
        }
        "NtQueryInformationFile" => nt_query_information_file(args),
        "NtSetInformationFile" => nt_set_information_file(args),
        "NtQueryAttributesFile" => nt_query_attributes_file(args, false),
        "NtQueryFullAttributesFile" => nt_query_attributes_file(args, true),
        "NtQueryInformationByName" => nt_query_information_by_name(args),
        "NtQueryDirectoryFile" => nt_query_directory_file(args, false),
        "NtQueryDirectoryFileEx" => nt_query_directory_file(args, true),
        "NtQueryVolumeInformationFile" => {
            let h = args[0];
            ensure_remote_handle_imported(h);
            let iosb = args[1] as *mut IoStatusBlock;
            let buf = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let class = args[4] as u32;
            let (is_pipe_h, vol_path, vol_fd, vol_dev) = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::NamedPipeServer { .. } | NtObject::NamedPipeRoot { .. }) => {
                    (true, None, None, 0u64)
                }
                Some(NtObject::File { file, path, .. }) => {
                    let p = path.to_string_lossy();
                    let meta = file
                        .as_ref()
                        .and_then(|f| f.metadata().ok())
                        .or_else(|| std::fs::metadata(path).ok());
                    let is_p = p.contains("gb_ntpipe_")
                        || p.contains("gb_pipe_")
                        || meta.as_ref().is_some_and(|m| {
                            let ft = m.mode() & 0o170000;
                            ft == 0o140000 || ft == 0o010000
                        });
                    let dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                    let fd = file.as_ref().map(|f| f.as_raw_fd());
                    (is_p, Some(path.clone()), fd, dev)
                }
                _ => (false, None, None, 0u64),
            });
            let query_statfs = || -> (i64, i64, i64) {
                #[repr(C)]
                struct LinuxStatfs {
                    f_type: i64,
                    f_bsize: i64,
                    f_blocks: u64,
                    f_bfree: u64,
                    f_bavail: u64,
                    f_files: u64,
                    f_ffree: u64,
                    f_fsid: [i32; 2],
                    f_namelen: i64,
                    f_frsize: i64,
                    f_flags: i64,
                    f_spare: [i64; 4],
                }
                const SYS_STATFS: i64 = 137;
                const SYS_FSTATFS: i64 = 138;
                let mut stfs = core::mem::MaybeUninit::<LinuxStatfs>::zeroed();
                let mut ok = false;
                if let Some(fd) = vol_fd {
                    ok = unsafe { syscall(SYS_FSTATFS, fd, stfs.as_mut_ptr()) } == 0;
                }
                if !ok {
                    let mut p = vol_path.clone().unwrap_or_else(|| PathBuf::from("/"));
                    while !p.exists() {
                        if !p.pop() {
                            p = PathBuf::from("/");
                            break;
                        }
                    }
                    if let Ok(cstr) = std::ffi::CString::new(p.to_string_lossy().as_bytes()) {
                        ok = unsafe { syscall(SYS_STATFS, cstr.as_ptr(), stfs.as_mut_ptr()) } == 0;
                    }
                }
                if ok {
                    let s = unsafe { stfs.assume_init() };
                    let bsz = if s.f_frsize > 0 {
                        s.f_frsize as u64
                    } else {
                        s.f_bsize.max(4096) as u64
                    };
                    let total = ((s.f_blocks as u128 * bsz as u128) / 4096).max(1) as i64;
                    let avail = ((s.f_bavail as u128 * bsz as u128) / 4096) as i64;
                    let free = ((s.f_bfree as u128 * bsz as u128) / 4096) as i64;
                    (total, avail, free)
                } else {
                    (50 * 1024 * 1024, 25 * 1024 * 1024, 25 * 1024 * 1024)
                }
            };
            let mut written = len.min(32);
            if !buf.is_null() && len > 0 {
                unsafe { ptr::write_bytes(buf, 0, len) };
                match class {
                    1 if len >= 18 => {
                        // FileFsVolumeInformation: VolumeCreationTime(8), VolumeSerialNumber(4), VolumeLabelLength(4), SupportsObjects(1)
                        let _ = vol_dev;
                        let serial = stable_volume_serial(vol_path.as_ref());
                        unsafe {
                            ptr::copy_nonoverlapping(serial.to_le_bytes().as_ptr(), buf.add(8), 4);
                        }
                        written = 18;
                    }
                    3 if len >= 24 => {
                        // FileFsSizeInformation (8 * 512 = 4096B/cluster)
                        let (total, avail, _) = query_statfs();
                        unsafe {
                            ptr::copy_nonoverlapping(total.to_le_bytes().as_ptr(), buf, 8);
                            ptr::copy_nonoverlapping(avail.to_le_bytes().as_ptr(), buf.add(8), 8);
                            ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), buf.add(16), 4);
                            ptr::copy_nonoverlapping(512u32.to_le_bytes().as_ptr(), buf.add(20), 4);
                        }
                        written = 24;
                    }
                    7 if len >= 32 => {
                        // FileFsFullSizeInformation (8 * 512 = 4096B/cluster)
                        let (total, avail, free) = query_statfs();
                        unsafe {
                            ptr::copy_nonoverlapping(total.to_le_bytes().as_ptr(), buf, 8);
                            ptr::copy_nonoverlapping(avail.to_le_bytes().as_ptr(), buf.add(8), 8);
                            ptr::copy_nonoverlapping(free.to_le_bytes().as_ptr(), buf.add(16), 8);
                            ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), buf.add(24), 4);
                            ptr::copy_nonoverlapping(512u32.to_le_bytes().as_ptr(), buf.add(28), 4);
                        }
                        written = 32;
                    }
                    4 if len >= 8 => {
                        // FileFsDeviceInformation: FILE_DEVICE_NAMED_PIPE (0x11) or FILE_DEVICE_DISK (7)
                        let dev_type: u32 = if is_pipe_h { 0x11 } else { 7 };
                        unsafe {
                            ptr::copy_nonoverlapping(dev_type.to_le_bytes().as_ptr(), buf, 4)
                        };
                        written = 8;
                    }
                    5 if len >= 16 => {
                        // FileFsAttributeInformation: NTFS, max component 255
                        let fs_name: [u16; 4] =
                            [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16];
                        unsafe {
                            ptr::copy_nonoverlapping(0x0000_000Fu32.to_le_bytes().as_ptr(), buf, 4);
                            ptr::copy_nonoverlapping(255u32.to_le_bytes().as_ptr(), buf.add(4), 4);
                            ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), buf.add(8), 4);
                            for (i, &u) in fs_name.iter().enumerate() {
                                if 12 + i * 2 + 2 <= len {
                                    ptr::copy_nonoverlapping(
                                        u.to_le_bytes().as_ptr(),
                                        buf.add(12 + i * 2),
                                        2,
                                    );
                                }
                            }
                        }
                        written = 20.min(len);
                    }
                    _ => {}
                }
            }
            write_iosb(iosb, STATUS_SUCCESS, written);
            STATUS_SUCCESS
        }
        "NtFlushBuffersFile" | "NtFlushBuffersFileEx" => STATUS_SUCCESS,
        "NtCancelIoFile" => {
            let h = args[0];
            let out_iosb = args[1] as *mut IoStatusBlock;
            IocpAsyncReactor::global().cancel_handle(h, None, true);
            crate::ws2::cancel_socket_io(h as i32, None);
            write_iosb(out_iosb, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        "NtCancelIoFileEx" => {
            let h = args[0];
            let target_iosb = if args[1] != 0 {
                Some(args[1] as usize)
            } else {
                None
            };
            let out_iosb = args[2] as *mut IoStatusBlock;
            IocpAsyncReactor::global().cancel_handle(h, target_iosb, true);
            crate::ws2::cancel_socket_io(h as i32, target_iosb);
            write_iosb(out_iosb, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        "NtLockFile" => {
            write_iosb(args[4] as *mut IoStatusBlock, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        "NtUnlockFile" => {
            write_iosb(args[1] as *mut IoStatusBlock, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        "NtNotifyChangeDirectoryFile" | "NtNotifyChangeDirectoryFileEx" => STATUS_NOT_SUPPORTED,
        "NtDeviceIoControlFile" | "NtFsControlFile" => {
            let h = args[0];
            ensure_remote_handle_imported(h);
            let iosb = args[4] as *mut IoStatusBlock;
            let ioctl_code = args[5] as u32;
            let in_buf = args[6] as *const u8;
            let in_len = (args[7] as u32) as usize;
            let out_buf = args[8] as *mut u8;
            let out_len = (args[9] as u32) as usize;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] {name}(h=0x{h:x}, ioctl=0x{ioctl_code:x}, in={in_len}, out={out_len})"
                );
            }
            if matches_std_handle(h, GB_STD_OUTPUT_HANDLE)
                || matches_std_handle(h, GB_STD_INPUT_HANDLE)
                || matches_std_handle(h, GB_STD_ERROR_HANDLE)
            {
                write_iosb(iosb, STATUS_SUCCESS, 0);
                return STATUS_SUCCESS;
            }
            if ioctl_code == 0x0011_400C {
                // FSCTL_PIPE_PEEK (PeekNamedPipe) on either NamedPipeServer or client/dup pipe File
                const SYS_IOCTL: i64 = 16;
                const FIONREAD: i64 = 0x541B;
                const SYS_RECVFROM: i64 = 45;
                const MSG_PEEK_DONTWAIT: i64 = 0x42; // MSG_PEEK(0x2) | MSG_DONTWAIT(0x40)
                const MSG_PEEK_TRUNC_DONTWAIT: i64 = 0x62; // MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT
                let (fd_opt, rem_opt) = with_nt(|st| {
                    let rem = st.pipe_msg_rem.get(&h).cloned();
                    let fd = match st.handles.get(&h) {
                        Some(NtObject::NamedPipeServer {
                            listener, stream, ..
                        }) => {
                            if let Ok(mut g) = stream.lock() {
                                if g.is_none()
                                    && let Ok(accepted) = listener.accept_nonblocking()
                                {
                                    *g = Some(accepted);
                                }
                                g.as_ref().map(|f| f.as_raw_fd())
                            } else {
                                None
                            }
                        }
                        Some(NtObject::File { file: Some(f), .. }) => Some(f.as_raw_fd()),
                        _ => None,
                    };
                    (fd, rem)
                });
                let Some(fd) = fd_opt else {
                    write_iosb(iosb, STATUS_INVALID_HANDLE, 0);
                    return STATUS_INVALID_HANDLE;
                };
                if out_buf.is_null() || out_len < 16 {
                    write_iosb(iosb, STATUS_INFO_LENGTH_MISMATCH, 16);
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let mut avail: i32 = 0;
                unsafe {
                    syscall(
                        SYS_IOCTL,
                        fd as i64,
                        FIONREAD,
                        &mut avail as *mut i32 as i64,
                    )
                };
                let sock_avail = avail.max(0) as u32;
                let rem_snapshot = rem_opt
                    .as_ref()
                    .and_then(|r| r.lock().ok().map(|v| v.clone()))
                    .unwrap_or_default();
                let mut avail_u32 = sock_avail.saturating_add(rem_snapshot.len() as u32);
                let mut msg_len_u32 = avail_u32;
                let mut peeked = 0usize;
                if !rem_snapshot.is_empty() {
                    msg_len_u32 = rem_snapshot.len() as u32;
                    if out_len > 16 {
                        let want = (out_len - 16).min(rem_snapshot.len());
                        unsafe {
                            ptr::copy_nonoverlapping(rem_snapshot.as_ptr(), out_buf.add(16), want);
                        }
                        peeked = want;
                    }
                } else if is_seqpacket_socket(fd) {
                    let mut dummy = [0u8; 1];
                    let next_len = unsafe {
                        syscall(
                            SYS_RECVFROM,
                            fd as i64,
                            dummy.as_mut_ptr() as i64,
                            1i64,
                            MSG_PEEK_TRUNC_DONTWAIT,
                            0i64,
                            0i64,
                        )
                    };
                    if next_len > 0 {
                        msg_len_u32 = next_len as u32;
                        avail_u32 = avail_u32.max(msg_len_u32);
                        if out_len > 16 {
                            let want = (out_len - 16).min(msg_len_u32 as usize);
                            let got = unsafe {
                                syscall(
                                    SYS_RECVFROM,
                                    fd as i64,
                                    out_buf.add(16) as i64,
                                    want as i64,
                                    MSG_PEEK_DONTWAIT,
                                    0i64,
                                    0i64,
                                )
                            };
                            if got > 0 {
                                peeked = got as usize;
                            }
                        }
                    } else {
                        msg_len_u32 = 0;
                    }
                } else if out_len > 16 && avail_u32 > 0 {
                    let want = (out_len - 16).min(avail_u32 as usize);
                    let got = unsafe {
                        syscall(
                            SYS_RECVFROM,
                            fd as i64,
                            out_buf.add(16) as i64,
                            want as i64,
                            MSG_PEEK_DONTWAIT,
                            0i64,
                            0i64,
                        )
                    };
                    if got > 0 {
                        peeked = got as usize;
                    }
                }
                unsafe {
                    ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), out_buf, 4); // FILE_PIPE_CONNECTED_STATE
                    ptr::copy_nonoverlapping(avail_u32.to_le_bytes().as_ptr(), out_buf.add(4), 4);
                    ptr::copy_nonoverlapping(
                        u32::from(avail_u32 > 0).to_le_bytes().as_ptr(),
                        out_buf.add(8),
                        4,
                    );
                    ptr::copy_nonoverlapping(
                        msg_len_u32.to_le_bytes().as_ptr(),
                        out_buf.add(12),
                        4,
                    );
                }
                write_iosb(iosb, STATUS_SUCCESS, 16 + peeked);
                return STATUS_SUCCESS;
            }
            if ioctl_code == 0x0011_C017 {
                // FSCTL_PIPE_TRANSCEIVE (TransactNamedPipe): write in_buf then read reply into out_buf
                const SYS_SENDTO: i64 = 44;
                const MSG_NOSIGNAL: i64 = 0x4000;
                let (dup_fd, pipe_read_mode, rem_opt) = with_nt(|st| {
                    let (rm, _) = st.pipe_modes.get(&h).copied().unwrap_or((1, 0));
                    let rem = st.pipe_msg_rem.get(&h).cloned();
                    let dfd = match st.handles.get(&h) {
                        Some(NtObject::NamedPipeServer { stream, .. }) => stream
                            .lock()
                            .ok()
                            .and_then(|g| {
                                g.as_ref()
                                    .map(|f| unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 })
                            })
                            .unwrap_or(-1),
                        Some(NtObject::File { file: Some(f), .. }) => unsafe {
                            syscall(SYS_DUP, f.as_raw_fd()) as i32
                        },
                        _ => -1,
                    };
                    (dfd, rm, rem)
                });
                if dup_fd < 0 {
                    write_iosb(iosb, STATUS_INVALID_HANDLE, 0);
                    return STATUS_INVALID_HANDLE;
                }
                if !in_buf.is_null() && in_len > 0 {
                    let wrc = unsafe {
                        syscall(
                            SYS_SENDTO,
                            dup_fd as i64,
                            in_buf as i64,
                            in_len as i64,
                            MSG_NOSIGNAL,
                            0i64,
                            0i64,
                        )
                    };
                    if wrc < 0 {
                        unsafe { syscall(SYS_CLOSE, dup_fd) };
                        write_iosb(iosb, STATUS_PIPE_BROKEN, 0);
                        return STATUS_PIPE_BROKEN;
                    }
                }
                let (st_v, n) = if out_buf.is_null() || out_len == 0 {
                    (STATUS_SUCCESS, 0)
                } else if is_seqpacket_socket(dup_fd) {
                    let rem_slot = rem_opt.unwrap_or_else(|| {
                        with_nt(|st| {
                            Arc::clone(
                                st.pipe_msg_rem
                                    .entry(h)
                                    .or_insert_with(|| Arc::new(Mutex::new(Vec::new()))),
                            )
                        })
                    });
                    read_seqpacket_pipe(
                        dup_fd,
                        &rem_slot,
                        pipe_read_mode.max(1),
                        false,
                        out_buf,
                        out_len,
                        STATUS_PIPE_BROKEN,
                    )
                    .unwrap_or((STATUS_PIPE_BROKEN, 0))
                } else {
                    let mut f = unsafe { File::from_raw_fd(dup_fd) };
                    let slice = unsafe { core::slice::from_raw_parts_mut(out_buf, out_len) };
                    let pair = match f.read(slice) {
                        Ok(0) => (STATUS_PIPE_BROKEN, 0),
                        Ok(n) => (STATUS_SUCCESS, n),
                        Err(_) => (STATUS_PIPE_BROKEN, 0),
                    };
                    std::mem::forget(f);
                    pair
                };
                unsafe { syscall(SYS_CLOSE, dup_fd) };
                if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                    eprintln!(
                        "[gbexec-pipe] FSCTL_PIPE_TRANSCEIVE(h={h:#x}, in={in_len}, out={out_len}) -> st={:#x} n={n}",
                        st_v as u32
                    );
                }
                write_iosb(iosb, st_v, n);
                let ev_h = args[1];
                if ev_h != 0 {
                    signal_nt_event_handle(ev_h);
                }
                return st_v;
            }
            if ioctl_code == 0x0011_0018 {
                // FSCTL_PIPE_WAIT (WaitNamedPipeW) on NamedPipeRoot:
                // FILE_PIPE_WAIT_FOR_BUFFER: +0 Timeout(i64), +8 NameLength(u32), +12 TimeoutSpecified(u8), +14 Name[WCHAR]
                let is_npfs_root = with_nt(|st| {
                    matches!(st.handles.get(&h), Some(NtObject::NamedPipeRoot { .. }))
                });
                if is_npfs_root && !in_buf.is_null() && in_len >= 16 {
                    let timeout_100ns = unsafe { ptr::read_unaligned(in_buf as *const i64) };
                    let name_bytes =
                        unsafe { ptr::read_unaligned(in_buf.add(8) as *const u32) } as usize;
                    let timeout_spec = unsafe { *in_buf.add(12) } != 0;
                    let max_bytes = in_len.saturating_sub(14);
                    let u16_cnt = (name_bytes.min(max_bytes)) / 2;
                    let mut units = Vec::with_capacity(u16_cnt);
                    for i in 0..u16_cnt {
                        units.push(unsafe {
                            ptr::read_unaligned(in_buf.add(14 + i * 2) as *const u16)
                        });
                    }
                    let pipe_leaf = String::from_utf16_lossy(&units);
                    let sock_path = named_pipe_socket_path(&format!(
                        "\\Device\\NamedPipe\\{}",
                        pipe_leaf.trim_start_matches('\\')
                    ));
                    let wait_ms: u64 = if timeout_spec && timeout_100ns < 0 {
                        ((-timeout_100ns) as u64 / 10_000).min(5_000)
                    } else if timeout_spec && timeout_100ns == 0 {
                        0
                    } else {
                        200
                    };
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
                    let mut exists = false;
                    if let Some(ref sp) = sock_path {
                        loop {
                            if sp.exists() {
                                exists = true;
                                break;
                            }
                            if std::time::Instant::now() >= deadline {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                    }
                    let st_code = if exists {
                        STATUS_SUCCESS
                    } else {
                        STATUS_OBJECT_NAME_NOT_FOUND
                    };
                    if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                        eprintln!(
                            "[gbexec-pipe] FSCTL_PIPE_WAIT(pipe='{}', wait_ms={}) -> {:#x}",
                            pipe_leaf, wait_ms, st_code as u32
                        );
                    }
                    write_iosb(iosb, st_code, 0);
                    let ev_h = args[1];
                    if ev_h != 0 {
                        signal_nt_event_handle(ev_h);
                    }
                    return st_code;
                }
            }
            let pipe_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::NamedPipeServer {
                    listener,
                    stream,
                    overlapped,
                    ..
                }) => Some((Arc::clone(listener), Arc::clone(stream), *overlapped)),
                _ => None,
            });
            if let Some((listener, stream_slot, overlapped)) = pipe_opt {
                if ioctl_code == 0x0011_0004 {
                    // FSCTL_PIPE_DISCONNECT (DisconnectNamedPipe)
                    IocpAsyncReactor::global().cancel_handle(h, None, true);
                    if let Ok(mut g) = stream_slot.lock() {
                        *g = None;
                    }
                    if let Some(rem) = with_nt(|st| st.pipe_msg_rem.get(&h).cloned())
                        && let Ok(mut v) = rem.lock()
                    {
                        v.clear();
                    }
                    if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                        eprintln!(
                            "[gbexec-pipe] FSCTL_PIPE_DISCONNECT pid={} h={h:#x}",
                            std::process::id()
                        );
                    }
                    write_iosb(iosb, STATUS_SUCCESS, 0);
                    let ev_h = args[1];
                    if ev_h != 0 {
                        signal_nt_event_handle(ev_h);
                    }
                    return STATUS_SUCCESS;
                }
                if ioctl_code == 0x0011_0008 {
                    // FSCTL_PIPE_LISTEN (ConnectNamedPipe): true NT overlapped vs sync semantics.
                    const STATUS_PENDING: i32 = 0x0000_0103;
                    const STATUS_PIPE_CONNECTED: i32 = 0xC000_00B2u32 as i32;
                    let ev_h = args[1];
                    let apc_routine = args[2];
                    let apc_ctx = args[3];
                    let iocp_opt = with_nt(|st| st.file_iocps.get(&h).cloned());
                    let use_async = overlapped || iocp_opt.is_some();
                    if ev_h != 0 {
                        reset_event(ev_h);
                    }
                    if use_async {
                        reset_file_object_event(h);
                    }
                    if stream_slot.lock().is_ok_and(|g| g.is_some()) {
                        write_iosb(iosb, STATUS_PIPE_CONNECTED, 0);
                        signal_file_object_event(h);
                        if ev_h != 0 {
                            signal_nt_event_handle(ev_h);
                        }
                        return STATUS_PIPE_CONNECTED;
                    }
                    if use_async {
                        match listener.accept_nonblocking() {
                            Ok(accepted) => {
                                if let Ok(mut g) = stream_slot.lock() {
                                    *g = Some(accepted);
                                }
                                if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                                    eprintln!(
                                        "[gbexec-pipe] FSCTL_PIPE_LISTEN(h={h:#x}, ev={ev_h:#x}) ACCEPTED IMMEDIATELY"
                                    );
                                }
                                write_iosb(iosb, STATUS_PIPE_CONNECTED, 0);
                                signal_file_object_event(h);
                                if ev_h != 0 {
                                    signal_nt_event_handle(ev_h);
                                }
                                return STATUS_PIPE_CONNECTED;
                            }
                            Err(11) | Err(4) => {
                                let listener_fd =
                                    unsafe { syscall(SYS_DUP, listener.as_raw_fd()) as i32 };
                                if listener_fd < 0 {
                                    return STATUS_INVALID_HANDLE;
                                }
                                let (iocp_q, key) = match iocp_opt {
                                    Some((q, k)) => (Some(q), k),
                                    None => (None, 0),
                                };
                                let caller_tid = if apc_routine != 0 {
                                    crate::runtime::current_win_tid()
                                } else {
                                    0
                                };
                                if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                                    eprintln!(
                                        "[gbexec-pipe] FSCTL_PIPE_LISTEN(h={h:#x}, ev={ev_h:#x}) PENDING"
                                    );
                                }
                                write_iosb(iosb, STATUS_PENDING, 0);
                                IocpAsyncReactor::global().submit(PendingAsyncOp {
                                    token: 0,
                                    handle: h,
                                    iocp: iocp_q,
                                    key,
                                    apc_ctx,
                                    apc_routine,
                                    caller_tid,
                                    ev_h,
                                    iosb_addr: iosb as usize,
                                    buf_addr: 0,
                                    len: 0,
                                    kind: PendingAsyncKind::AcceptOnly {
                                        listener,
                                        stream_slot,
                                        listener_fd,
                                    },
                                });
                                return STATUS_PENDING;
                            }
                            Err(_) => {
                                write_iosb(iosb, 0xC000_014Bu32 as i32, 0);
                                return 0xC000_014Bu32 as i32;
                            }
                        }
                    }
                    if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                        eprintln!("[gbexec-pipe] FSCTL_PIPE_LISTEN(h={h:#x}, sync, ev={ev_h:#x})");
                    }
                    if let Ok(accepted) = listener.accept_blocking()
                        && let Ok(mut g) = stream_slot.lock()
                    {
                        *g = Some(accepted);
                    }
                    if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                        eprintln!("[gbexec-pipe] FSCTL_PIPE_LISTEN(h={h:#x}) ACCEPTED (sync)");
                    }
                    write_iosb(iosb, STATUS_SUCCESS, 0);
                    if ev_h != 0 {
                        signal_nt_event_handle(ev_h);
                    }
                    return STATUS_SUCCESS;
                }
                if std::env::var_os("GLASSBONE_TRACE_PIPE").is_some() {
                    eprintln!(
                        "[gbexec-pipe] FSCTL_PIPE other ioctl={ioctl_code:#x} h={h:#x} in={in_len} out={out_len}"
                    );
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                let ev_h = args[1];
                if ev_h != 0 {
                    signal_nt_event_handle(ev_h);
                }
                return STATUS_SUCCESS;
            }
            let drv_dev_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::DriverDevice {
                    device_name,
                    file_id,
                    overlapped,
                }) => Some((device_name.clone(), **file_id, *overlapped)),
                _ => None,
            });
            if let Some((dev_name, file_id, overlapped)) = drv_dev_opt {
                let ev_h = args[1];
                let apc_ctx = args[3];
                let iocp_opt = with_nt(|st| st.file_iocps.get(&h).cloned());
                if overlapped && (ev_h != 0 || iocp_opt.is_some()) {
                    const STATUS_PENDING: i32 = 0x0000_0103;
                    if ev_h != 0 {
                        reset_event(ev_h);
                    }
                    write_iosb(iosb, STATUS_PENDING, 0);
                    let in_copy = if !in_buf.is_null() && in_len > 0 {
                        unsafe { core::slice::from_raw_parts(in_buf, in_len) }.to_vec()
                    } else {
                        Vec::new()
                    };
                    let iosb_addr = iosb as usize;
                    let out_addr = out_buf as usize;
                    if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                        eprintln!(
                            "[gbexec-drv] ASYNC IOCTL '{}' fid={} code={:#x} in={} out={} ev={:#x}",
                            dev_name, file_id, ioctl_code, in_len, out_len, ev_h
                        );
                    }
                    let _ = std::thread::Builder::new()
                        .name("gb-drv-ioctl".into())
                        .spawn(move || {
                            let (st_v, bytes_ret) = invoke_glassbone_driver_irp(
                                &dev_name,
                                GB_IRP_OP_IOCTL,
                                file_id,
                                ioctl_code,
                                if in_copy.is_empty() {
                                    ptr::null()
                                } else {
                                    in_copy.as_ptr()
                                },
                                in_copy.len(),
                                out_addr as *mut u8,
                                out_len,
                            );
                            if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                                eprintln!(
                                    "[gbexec-drv] ASYNC IOCTL DONE '{}' fid={} code={:#x} -> st={:#x} n={}",
                                    dev_name, file_id, ioctl_code, st_v as u32, bytes_ret
                                );
                            }
                            write_iosb(iosb_addr as *mut IoStatusBlock, st_v, bytes_ret);
                            signal_nt_event_handle(ev_h);
                            if st_v >= 0
                                && let Some((iocp, key)) = iocp_opt
                                && apc_ctx != 0
                            {
                                post_iocp_and_wake(&iocp, (key, apc_ctx, st_v, bytes_ret));
                            }
                        });
                    return STATUS_PENDING;
                }
                let (st_v, bytes_ret) = invoke_glassbone_driver_irp(
                    &dev_name,
                    GB_IRP_OP_IOCTL,
                    file_id,
                    ioctl_code,
                    in_buf,
                    in_len,
                    out_buf,
                    out_len,
                );
                if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                    eprintln!(
                        "[gbexec-drv] IOCTL '{}' fid={} code={:#x} in={} out={} ovl={} ev={:#x} -> st={:#x} n={}",
                        dev_name,
                        file_id,
                        ioctl_code,
                        in_len,
                        out_len,
                        overlapped,
                        ev_h,
                        st_v as u32,
                        bytes_ret
                    );
                }
                write_iosb(iosb, st_v, bytes_ret);
                if ev_h != 0 {
                    signal_nt_event_handle(ev_h);
                }
                return st_v;
            }
            let is_devapi = with_nt(|st| matches!(st.handles.get(&h), Some(NtObject::DeviceApi)));
            if is_devapi {
                // \Device\DeviceApi\CMApi (cfgmgr32.dll / setupapi.dll):
                // Reply buffer header: +0x00 cbSize (u32), +0x04 NTSTATUS.
                // Returning STATUS_NO_MORE_ENTRIES / STATUS_NOT_FOUND cleanly ends
                // CM_Enumerate_Classes instead of looping 2^32 times on ERROR_NOT_SUPPORTED.
                if !out_buf.is_null() && out_len >= 8 {
                    unsafe {
                        ptr::write_bytes(out_buf, 0, out_len);
                        ptr::copy_nonoverlapping(
                            (out_len as u32).to_le_bytes().as_ptr(),
                            out_buf,
                            4,
                        );
                        let reply_status: u32 = if ioctl_code == 0x0047_080B {
                            0x8000_001A // STATUS_NO_MORE_ENTRIES -> CR_NO_SUCH_VALUE
                        } else {
                            0xC000_0225 // STATUS_NOT_FOUND -> CR_NO_SUCH_VALUE
                        };
                        ptr::copy_nonoverlapping(
                            reply_status.to_le_bytes().as_ptr(),
                            out_buf.add(4),
                            4,
                        );
                    }
                    write_iosb(iosb, STATUS_SUCCESS, out_len);
                    return STATUS_SUCCESS;
                }
                write_iosb(iosb, STATUS_NO_MORE_ENTRIES, 0);
                return STATUS_NO_MORE_ENTRIES;
            }
            let is_ksec = with_nt(|st| matches!(st.handles.get(&h), Some(NtObject::KsecDD)));
            if is_ksec {
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let mut hdr = [0u32; 14];
                    if !in_buf.is_null() {
                        for (i, slot) in hdr.iter_mut().enumerate() {
                            if (i + 1) * 4 <= in_len {
                                let mut b = [0u8; 4];
                                unsafe {
                                    ptr::copy_nonoverlapping(in_buf.add(i * 4), b.as_mut_ptr(), 4);
                                }
                                *slot = u32::from_le_bytes(b);
                            }
                        }
                    }
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-nt] KsecDD ioctl={ioctl_code:#x} in={in_len} out={out_len} hdr={hdr:#x?}"
                    );
                }
                match ioctl_code {
                    // IOCTL_KSEC_RNG / IOCTL_KSEC_RNG_REKEY -> Linux /dev/urandom
                    0x0039_0004 | 0x0039_0008 | 0x0039_000C | 0x0039_0010 => {
                        if !out_buf.is_null() && out_len > 0 {
                            let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, out_len) };
                            if let Ok(mut f) = File::open("/dev/urandom") {
                                let _ = f.read_exact(dst);
                            } else {
                                for (i, b) in dst.iter_mut().enumerate() {
                                    *b = ((i.wrapping_mul(131) ^ 0xA5) & 0xFF) as u8;
                                }
                            }
                        }
                        write_iosb(iosb, STATUS_SUCCESS, out_len);
                        return STATUS_SUCCESS;
                    }
                    // IOCTL_KSEC_CNG_DISPATCH (0x00390400): CNG configuration provider resolution
                    0x0039_0400 => {
                        let func_code = if !in_buf.is_null() && in_len >= 8 {
                            let mut b = [0u8; 4];
                            unsafe { ptr::copy_nonoverlapping(in_buf.add(4), b.as_mut_ptr(), 4) };
                            u32::from_le_bytes(b)
                        } else {
                            0
                        };
                        if func_code == 0x0002_0000 {
                            // BCryptResolveProviders: serialize CRYPT_PROVIDER_REFS -> bcryptprimitives.dll
                            // Input layout (x64): +0x10 dwInterface, +0x18 pszFunction offset (u64),
                            // +0x28 dwMode, +0x2C dwInterface (alt/enum).
                            let mut func_name = String::from("RNG");
                            if !in_buf.is_null() && in_len >= 48 {
                                let raw_in = unsafe { core::slice::from_raw_parts(in_buf, in_len) };
                                if let Some(s) = parse_ksec_cng_func_name(raw_in) {
                                    func_name = s;
                                }
                            }
                            let mut req_iface = 0u32;
                            if !in_buf.is_null() && in_len >= 20 {
                                let mut b = [0u8; 4];
                                unsafe {
                                    ptr::copy_nonoverlapping(in_buf.add(0x10), b.as_mut_ptr(), 4);
                                }
                                let v = u32::from_le_bytes(b);
                                if (1..=8).contains(&v) {
                                    req_iface = v;
                                }
                            }
                            let configured = if req_iface == 0 {
                                cng_function_interfaces(&func_name)
                            } else {
                                Vec::new()
                            };
                            let ifaces: &[u32] = if req_iface != 0 {
                                match req_iface {
                                    1 => &[1],
                                    2 => &[2],
                                    3 => &[3],
                                    4 => &[4],
                                    5 => &[5],
                                    6 => &[6],
                                    7 => &[7],
                                    _ => &[6],
                                }
                            } else if !configured.is_empty() {
                                &configured
                            } else {
                                let up = func_name.to_ascii_uppercase();
                                if up.starts_with("SHA") || up.starts_with("MD") {
                                    &[2] // BCRYPT_HASH_INTERFACE
                                } else if up.starts_with("AES")
                                    || up.starts_with("3DES")
                                    || up.starts_with("DES")
                                    || up.starts_with("RC4")
                                    || up.contains("CHACHA")
                                {
                                    &[1] // BCRYPT_CIPHER_INTERFACE
                                } else if up == "RSA" {
                                    &[3] // BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE (used for RSA encrypt & verify)
                                } else if up.starts_with("ECDH") || up == "DH" {
                                    &[4] // BCRYPT_SECRET_AGREEMENT_INTERFACE
                                } else if up.starts_with("ECDSA") || up == "DSA" {
                                    &[5] // BCRYPT_SIGNATURE_INTERFACE
                                } else if up.contains("KDF") || up.contains("SP800") {
                                    &[7] // BCRYPT_KEY_DERIVATION_INTERFACE
                                } else {
                                    &[6] // BCRYPT_RNG_INTERFACE
                                }
                            };
                            let fn_u16: Vec<u16> = func_name
                                .encode_utf16()
                                .chain(core::iter::once(0))
                                .collect();
                            let prov_u16: Vec<u16> = "Microsoft Primitive Provider"
                                .encode_utf16()
                                .chain(core::iter::once(0))
                                .collect();
                            let img_u16: Vec<u16> = "bcryptprimitives.dll"
                                .encode_utf16()
                                .chain(core::iter::once(0))
                                .collect();
                            let n_prov = ifaces.len();
                            let off_arr: usize = 0x10;
                            let off_prefs: usize = off_arr + n_prov * 8;
                            let off_imgrefs: usize = off_prefs + n_prov * 0x38;
                            let off_fn: usize = off_imgrefs + n_prov * 0x10;
                            let off_prov: usize = off_fn + ((fn_u16.len() * 2 + 7) & !7);
                            let off_img: usize = off_prov + ((prov_u16.len() * 2 + 7) & !7);
                            let total_sz = off_img + img_u16.len() * 2;
                            if out_buf.is_null() || out_len < total_sz {
                                write_iosb(iosb, STATUS_BUFFER_TOO_SMALL, total_sz);
                                return STATUS_BUFFER_TOO_SMALL;
                            }
                            unsafe {
                                ptr::write_bytes(out_buf, 0, total_sz);
                                let wu32 = |o: usize, v: u32| {
                                    ptr::copy_nonoverlapping(
                                        v.to_le_bytes().as_ptr(),
                                        out_buf.add(o),
                                        4,
                                    );
                                };
                                let wu64 = |o: usize, v: u64| {
                                    ptr::copy_nonoverlapping(
                                        v.to_le_bytes().as_ptr(),
                                        out_buf.add(o),
                                        8,
                                    );
                                };
                                let wstr = |o: usize, s: &[u16]| {
                                    for (i, &ch) in s.iter().enumerate() {
                                        ptr::copy_nonoverlapping(
                                            ch.to_le_bytes().as_ptr(),
                                            out_buf.add(o + i * 2),
                                            2,
                                        );
                                    }
                                };
                                // CRYPT_PROVIDER_REFS @ 0x00
                                wu32(0x00, n_prov as u32);
                                wu64(0x08, off_arr as u64);
                                for (idx, &iface) in ifaces.iter().enumerate() {
                                    let p_off = off_prefs + idx * 0x38;
                                    let img_off = off_imgrefs + idx * 0x10;
                                    wu64(off_arr + idx * 8, p_off as u64);
                                    wu32(p_off, iface); // dwInterface
                                    wu64(p_off + 0x08, off_fn as u64); // pszFunction
                                    wu64(p_off + 0x10, off_prov as u64); // pszProvider
                                    wu32(p_off + 0x18, 0); // cProperties
                                    wu64(p_off + 0x20, u64::MAX); // rgpProperties = NULL
                                    wu64(p_off + 0x28, img_off as u64); // pUM (unique per entry!)
                                    wu64(p_off + 0x30, u64::MAX); // pKM = NULL
                                    // Dedicated CRYPT_IMAGE_REF per provider entry (bcrypt relocates in-place!)
                                    wu64(img_off, off_img as u64);
                                    wu32(img_off + 0x08, 0);
                                }
                                wstr(off_fn, &fn_u16);
                                wstr(off_prov, &prov_u16);
                                wstr(off_img, &img_u16);
                            }
                            write_iosb(iosb, STATUS_SUCCESS, total_sz);
                            return STATUS_SUCCESS;
                        }
                        // Other CNG queries (e.g. FIPS mode / context property): return zeroed cleanly
                        if !out_buf.is_null() && out_len > 0 {
                            unsafe { ptr::write_bytes(out_buf, 0, out_len) };
                        }
                        write_iosb(iosb, STATUS_SUCCESS, out_len);
                        return STATUS_SUCCESS;
                    }
                    // IOCTL_KSEC_ALLOC_VM / FREE_VM / COPY_VM
                    0x0039_004C | 0x0039_0050 | 0x0039_0054 => {
                        let input = if in_buf.is_null() {
                            &[][..]
                        } else {
                            unsafe { core::slice::from_raw_parts(in_buf, in_len) }
                        };
                        let st = ksec_client_vm_ioctl(ioctl_code, input, out_buf, out_len);
                        let written = if st == STATUS_SUCCESS && ioctl_code == 0x0039_004C {
                            8
                        } else {
                            0
                        };
                        write_iosb(iosb, st, written);
                        return st;
                    }
                    // IOCTL_KSEC_ENCRYPT_MEMORY* / DECRYPT_MEMORY*
                    0x0039_0014 | 0x0039_0018 | 0x0039_001C | 0x0039_0020 | 0x0039_0024
                    | 0x0039_0028 => {
                        let n = in_len.min(out_len);
                        if !in_buf.is_null() && !out_buf.is_null() && n > 0 && in_buf != out_buf {
                            unsafe { ptr::copy_nonoverlapping(in_buf, out_buf, n) };
                        }
                        write_iosb(iosb, STATUS_SUCCESS, n);
                        return STATUS_SUCCESS;
                    }
                    _ => {
                        if !out_buf.is_null() && out_len > 0 {
                            unsafe { ptr::write_bytes(out_buf, 0, out_len) };
                        }
                        write_iosb(iosb, STATUS_SUCCESS, out_len);
                        return STATUS_SUCCESS;
                    }
                }
            }
            if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                eprintln!(
                    "[gbexec-nt] NtDeviceIoControlFile UNHANDLED h=0x{h:x} ioctl=0x{:x} in={in_len} out={out_len} -> STATUS_NOT_SUPPORTED",
                    args[5] as u32
                );
            }
            write_iosb(iosb, STATUS_NOT_SUPPORTED, 0);
            STATUS_NOT_SUPPORTED
        }

        // ---- Handles ----
        "NtQueryDefaultLocale" => {
            // (UserProfile: BOOLEAN, DefaultLocaleId: LCID*)
            let user = (args[0] & 0xFF) != 0;
            let out = args[1] as *mut u32;
            if out.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            unsafe { *out = default_locale_id(user) };
            STATUS_SUCCESS
        }
        "NtRaiseException" => {
            let er = args[0] as *const u8;
            let ctx = args[1] as *const u8;
            if !er.is_null() {
                let code = unsafe { *(er as *const u32) };
                let flags = unsafe { *(er.add(4) as *const u32) };
                let addr = unsafe { *(er.add(16) as *const u64) };
                let nparams = unsafe { *(er.add(24) as *const u32) }.min(15) as usize;
                let mod_str = find_image_for_addr(addr)
                    .map(|(n, b, _)| format!("{n}+0x{:x}", addr - b))
                    .unwrap_or_else(|| format!("0x{addr:x}"));
                let fc = args[2] & 0xFF;
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtRaiseException(code=0x{code:08x}, flags=0x{flags:x}, first_chance={fc}, addr={mod_str})"
                );
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    if nparams > 0 {
                        let _ = write!(std::io::stderr(), "[gbexec-nt]   exc_params:");
                        for i in 0..nparams {
                            let pv = unsafe { *(er.add(32 + i * 8) as *const u64) };
                            let _ = write!(std::io::stderr(), " p[{i}]=0x{pv:x}");
                        }
                        let _ = writeln!(std::io::stderr());
                    }
                    if !ctx.is_null() {
                        let r64 = |off: usize| -> u64 {
                            unsafe { ptr::read_unaligned(ctx.add(off) as *const u64) }
                        };
                        let efl = unsafe { ptr::read_unaligned(ctx.add(0x44) as *const u32) };
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt]   RAX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x} RBX=0x{:016x}",
                            r64(0x78),
                            r64(0x80),
                            r64(0x88),
                            r64(0x90),
                        );
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt]   RSP=0x{:016x} RBP=0x{:016x} RSI=0x{:016x} RDI=0x{:016x}",
                            r64(0x98),
                            r64(0xA0),
                            r64(0xA8),
                            r64(0xB0),
                        );
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt]   R8 =0x{:016x} R9 =0x{:016x} R10=0x{:016x} R11=0x{:016x}",
                            r64(0xB8),
                            r64(0xC0),
                            r64(0xC8),
                            r64(0xD0),
                        );
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt]   R12=0x{:016x} R13=0x{:016x} R14=0x{:016x} R15=0x{:016x} RIP=0x{:016x} EFL=0x{efl:x}",
                            r64(0xD8),
                            r64(0xE0),
                            r64(0xE8),
                            r64(0xF0),
                            r64(0xF8),
                        );
                    }
                    if let Some((_, start, sz)) = find_image_for_addr(addr) {
                        let pre = addr.saturating_sub(start).min(16) as usize;
                        let avail = (start + sz - addr).min(32) as usize;
                        let pre_bytes = unsafe {
                            core::slice::from_raw_parts((addr - pre as u64) as *const u8, pre)
                        };
                        let bytes =
                            unsafe { core::slice::from_raw_parts(addr as *const u8, avail) };
                        let _ = write!(std::io::stderr(), "[gbexec-nt]   code [-{pre}..+0]:");
                        for b in pre_bytes {
                            let _ = write!(std::io::stderr(), " {b:02x}");
                        }
                        let _ = write!(std::io::stderr(), " | @RIP:");
                        for b in bytes {
                            let _ = write!(std::io::stderr(), " {b:02x}");
                        }
                        let _ = writeln!(std::io::stderr());
                    }
                }
                if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
                    let teb32: u64;
                    let cpu_area: u64;
                    unsafe {
                        core::arch::asm!(
                            "mov {}, gs:[0x00]",
                            "mov {}, gs:[0x1488]",
                            out(reg) teb32,
                            out(reg) cpu_area,
                            options(nostack, readonly)
                        );
                    }
                    if teb32 > 0x10000 && cpu_area > 0x10000 {
                        let ex_list = unsafe { *(teb32 as usize as *const u32) };
                        let sbase = unsafe { *((teb32 as usize + 4) as *const u32) };
                        let slim = unsafe { *((teb32 as usize + 8) as *const u32) };
                        let esp32 = unsafe { *((cpu_area as usize + 4 + 0xC4) as *const u32) };
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt] wow64 TEB32 ex_list=0x{ex_list:x} stack=0x{slim:x}..0x{sbase:x} esp32=0x{esp32:x}"
                        );
                    }
                }
            }
            std::process::exit(128)
        }
        "NtClose" => {
            let h = args[0];
            // Authentic ObCloseHandle: a handle marked HANDLE_FLAG_PROTECT_FROM_CLOSE stays
            // open and the call fails; otherwise its flag entry dies with the handle.
            let protected = with_nt(|st| {
                let key = norm_nt_handle(h);
                let flags = st.handle_flags.get(&key).copied().unwrap_or(0);
                if flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
                    true
                } else {
                    st.handle_flags.remove(&key);
                    false
                }
            });
            if protected {
                return STATUS_HANDLE_NOT_CLOSABLE;
            }
            ensure_remote_handle_imported(h);
            let pid = unsafe { getpid() as u32 };
            let _ = std::fs::remove_file(format!("/dev/shm/gb_htab_{pid}_{h:x}"));
            // Cancel and close only our reactor's private dup_fd(s) for this handle
            // BEFORE removing the handle from NT_STATE so the socket closes cleanly
            // without touching any unrelated FDs.
            IocpAsyncReactor::global().cancel_handle(h, None, false);
            let existed = with_nt(|st| {
                if let Some(NtObject::WaitCompletionPacket {
                    target_h: Some(th), ..
                }) = st.handles.get(&h)
                {
                    let th = *th;
                    if let Some(vec) = st.event_wait_packets.get_mut(&th) {
                        vec.retain(|a| a.pkt_h != h);
                    }
                }
                st.event_wait_packets.remove(&h);
                st.file_iocps.remove(&h);
                st.file_iocp_modes.remove(&h);
                st.pipe_modes.remove(&h);
                st.pipe_msg_rem.remove(&h);
                st.overlapped_files.remove(&h);
                if let Some(ev) = st.file_events.remove(&h)
                    && let Ok(mut g) = ev.0.lock()
                {
                    *g = true;
                    ev.1.notify_all();
                }
                if let Some(sp) = st.section_paths.remove(&h)
                    && sp.starts_with("/dev/shm/gb_ntsec_anon_")
                    && !st.section_paths.values().any(|other| other == &sp)
                {
                    let my_pfx = format!("/dev/shm/gb_ntsec_anon_{pid}_");
                    let owner_closed = format!("{sp}.oc");
                    let peer_closed = format!("{sp}.pc");
                    if sp.starts_with(&my_pfx) {
                        if !st.exported_sections.contains(&sp) {
                            let _ = std::fs::remove_file(&sp);
                        } else if Path::new(&peer_closed).exists() {
                            let _ = std::fs::remove_file(&sp);
                            let _ = std::fs::remove_file(&peer_closed);
                        } else {
                            let _ = std::fs::write(&owner_closed, b"");
                        }
                    } else if Path::new(&owner_closed).exists() {
                        let _ = std::fs::remove_file(&sp);
                        let _ = std::fs::remove_file(&owner_closed);
                    } else {
                        let _ = std::fs::write(&peer_closed, b"");
                    }
                }
                st.event_paths.remove(&h);
                st.mutant_paths.remove(&h);
                st.named_sections.retain(|_, v| *v != h);
                st.named_events.retain(|_, v| *v != h);
                st.named_mutants.retain(|_, v| *v != h);
                st.named_semaphores.retain(|_, v| *v != h);
                if st.evpool_base != 0 && h >= NT_HANDLE_BASE {
                    let idx = ((h - NT_HANDLE_BASE) / 4) as usize;
                    if idx < EVPOOL_SLOTS {
                        let slot = st.evpool_base + idx * EVPOOL_SLOT_BYTES;
                        unsafe {
                            (*((slot + 8) as *const AtomicU32)).store(0, Ordering::Release);
                        }
                    }
                }
                let removed = st.handles.remove(&h);
                let existed = removed.is_some();
                let mut closed_drv: Option<(String, u32)> = None;
                match removed {
                    Some(NtObject::Section { fd: Some(fd), .. }) => {
                        unsafe { syscall(SYS_CLOSE, fd) };
                    }
                    Some(NtObject::DriverDevice {
                        device_name,
                        file_id,
                        ..
                    }) if Arc::strong_count(&file_id) == 1 => {
                        closed_drv = Some((device_name, *file_id));
                    }
                    _ => {}
                }
                (existed, closed_drv)
            });
            let (existed, closed_drv) = existed;
            // The handle's entry in the kernel's table goes with it
            let existed = crate::runtime::kernel_close_handle(h).is_some() || existed;
            if let Some((dev_name, file_id)) = closed_drv {
                let _ = invoke_glassbone_driver_irp(
                    &dev_name,
                    GB_IRP_OP_CLOSE,
                    file_id,
                    0,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                );
            }
            // Authentic NT ObCloseHandle: unknown/invalid handles (e.g. 0xdeadc0de) return
            // STATUS_INVALID_HANDLE rather than STATUS_SUCCESS.
            let is_std = matches_std_handle(h, NT_STDIN_HANDLE)
                || matches_std_handle(h, NT_STDOUT_HANDLE)
                || matches_std_handle(h, NT_STDERR_HANDLE)
                || h == GB_STD_INPUT_HANDLE
                || h == GB_STD_OUTPUT_HANDLE
                || h == GB_STD_ERROR_HANDLE;
            if is_std || existed {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_HANDLE
            }
        }
        "NtDuplicateObject" => {
            let src_proc = args[0];
            let src = args[1];
            let dst_proc = args[2];
            let dst = args[3] as *mut u64;
            let desired_access = args[4] as u32;
            let options = args[6] as u32;
            const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
            const SECTION_MAP_WRITE: u32 = 0x0002;
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const GENERIC_ALL: u32 = 0x1000_0000;
            let my_pid = unsafe { getpid() as u32 };
            let resolve_proc_pid = |ph: u64| -> Option<u32> {
                if ph == u64::MAX || ph == 0 {
                    Some(my_pid)
                } else if let Some(win_pid) = kernel_ps::kernel_process_pid(ph) {
                    crate::runtime::linux_pid_from_win(win_pid)
                } else {
                    with_nt(|st| match st.handles.get(&ph) {
                        Some(NtObject::Process { pid, .. }) => Some(*pid),
                        _ => None,
                    })
                }
            };
            let src_pid = resolve_proc_pid(src_proc).unwrap_or(my_pid);
            let dst_pid = resolve_proc_pid(dst_proc).unwrap_or(my_pid);

            // Kernel objects are duplicated by the kernel's object manager, out of this
            // process or another one; it declines handles of objects gbexec implements.
            // (Pseudo handles of the current process and thread stay with gbexec.)
            if src != u64::MAX && src != u64::MAX - 1 {
                const OBJ_INHERIT: u64 = 0x2;
                let request = crate::runtime::KernelDuplicate {
                    source_pid: if src_pid == my_pid {
                        0
                    } else {
                        crate::runtime::win_cid_from_linux(src_pid)
                    },
                    handle: src,
                    // No target process (only DUPLICATE_CLOSE_SOURCE has an effect): the
                    // duplicate lands here and is closed again below
                    target_pid: if dst_pid == my_pid || dst_proc == 0 {
                        0
                    } else {
                        crate::runtime::win_cid_from_linux(dst_pid)
                    },
                    access: desired_access,
                    inherit: (args[5] & OBJ_INHERIT) != 0,
                    options,
                };
                match crate::runtime::kernel_duplicate_handle(&request) {
                    Some(Ok(h)) if dst_proc == 0 => {
                        crate::runtime::kernel_close_handle(h);
                        return STATUS_SUCCESS;
                    }
                    Some(Ok(h)) => {
                        if !dst.is_null() {
                            unsafe { *dst = h };
                        }
                        return STATUS_SUCCESS;
                    }
                    Some(Err(status)) => return status,
                    None => {}
                }
            }

            if src_pid == my_pid {
                ensure_remote_handle_imported(src);
            }

            // Pull a handle from another process into ours (e.g. Browser pulling Renderer SHM, Steam ConnectPipe)
            if src_pid != my_pid {
                let htab_p = format!("/dev/shm/gb_htab_{src_pid}_{src:x}");
                let dup_p = format!("/dev/shm/gb_dup_{src_pid}_{src:x}");
                let my_dup_p = format!("/dev/shm/gb_dup_{my_pid}_{src:x}");
                let spec_opt = std::fs::read_to_string(&htab_p)
                    .ok()
                    .or_else(|| std::fs::read_to_string(&dup_p).ok())
                    .or_else(|| std::fs::read_to_string(&my_dup_p).ok());
                let imported_pair = if let Some(spec) = spec_opt {
                    import_handle_from_spec(&spec)
                } else if src == u64::MAX {
                    Some((
                        NtObject::Process {
                            child: Arc::new(Mutex::new(None)),
                            pid: src_pid,
                        },
                        None,
                    ))
                } else if src >= NT_HANDLE_BASE {
                    let idx = ((src - NT_HANDLE_BASE) / 4) as usize;
                    if idx < EVPOOL_SLOTS {
                        with_nt(|st| open_remote_evpool(st, src_pid)).and_then(|base| {
                            let slot = base + idx * EVPOOL_SLOT_BYTES;
                            let magic = unsafe {
                                (*((slot + 8) as *const AtomicU32)).load(Ordering::Acquire)
                            };
                            if magic == EVPOOL_MAGIC {
                                let manual = unsafe {
                                    (*((slot + 4) as *const AtomicU32)).load(Ordering::Acquire) != 0
                                };
                                Some((
                                    NtObject::Event {
                                        state: Arc::new((Mutex::new(false), Condvar::new())),
                                        manual_reset: manual,
                                        shm_ptr: slot,
                                    },
                                    None,
                                ))
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                let Some((mut imported, sec_path)) = imported_pair else {
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        eprintln!(
                            "[gbexec-dup] PULL FAIL my_pid={my_pid} src_proc={src_proc:#x}(pid={src_pid}) dst_proc={dst_proc:#x}(pid={dst_pid}) src={src:#x}"
                        );
                    }
                    return STATUS_INVALID_HANDLE;
                };
                if let NtObject::Section {
                    ref mut readonly, ..
                } = imported
                    && (options & DUPLICATE_SAME_ACCESS) == 0
                {
                    let wants_write =
                        (desired_access & (SECTION_MAP_WRITE | GENERIC_WRITE | GENERIC_ALL)) != 0;
                    if *readonly && wants_write {
                        if let NtObject::Section { fd: Some(fd), .. } = imported {
                            unsafe { syscall(SYS_CLOSE, fd) };
                        }
                        return STATUS_ACCESS_DENIED;
                    }
                    if !*readonly && !wants_write && desired_access != 0 {
                        *readonly = true;
                    }
                }
                if dst_pid == my_pid {
                    let new_h = alloc_handle(imported);
                    if let Some(sp) = sec_path {
                        if let Some((sz, ro)) = with_nt(|st| match st.handles.get(&new_h) {
                            Some(NtObject::Section { size, readonly, .. }) => {
                                Some((*size, *readonly))
                            }
                            _ => None,
                        }) {
                            publish_section_htab(new_h, &sp, sz, ro);
                        }
                        with_nt(|st| {
                            st.section_paths.insert(new_h, sp);
                        });
                    }
                    if !dst.is_null() {
                        unsafe { *dst = new_h };
                    }
                    return STATUS_SUCCESS;
                }
            }

            // Push a handle from our process into another process (e.g. Browser -> Mojo child)
            if src_pid == my_pid && dst_pid != my_pid {
                let export_spec: Option<String> = with_nt(|st| match st.handles.get(&src) {
                    Some(NtObject::Section { size, readonly, .. }) => {
                        let mut ro = *readonly;
                        if (options & DUPLICATE_SAME_ACCESS) == 0 {
                            let wants_write = (desired_access
                                & (SECTION_MAP_WRITE | GENERIC_WRITE | GENERIC_ALL))
                                != 0;
                            if ro && wants_write {
                                return Some(String::from("DENY"));
                            }
                            if !ro && !wants_write && desired_access != 0 {
                                ro = true;
                            }
                        }
                        st.section_paths.get(&src).cloned().map(|sp| {
                            st.exported_sections.insert(sp.clone());
                            format!("sec_path {sp} {:x} {}", *size, if ro { 1 } else { 0 })
                        })
                    }
                    Some(NtObject::File { file: Some(f), .. }) => {
                        let dfd = unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 };
                        if dfd >= 0 {
                            st.exported_fds.push(dfd);
                            Some(format!("file_fd {my_pid} {dfd}"))
                        } else {
                            None
                        }
                    }
                    Some(NtObject::NamedPipeServer {
                        listener, stream, ..
                    }) => {
                        if let Ok(mut g) = stream.lock() {
                            if g.is_none()
                                && let Ok(accepted) = listener.accept_nonblocking()
                            {
                                *g = Some(accepted);
                            }
                            if let Some(ref f) = *g {
                                let dfd = unsafe { syscall(SYS_DUP, f.as_raw_fd()) as i32 };
                                if dfd >= 0 {
                                    st.exported_fds.push(dfd);
                                    Some(format!("file_fd {my_pid} {dfd}"))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    Some(NtObject::Event {
                        manual_reset,
                        shm_ptr,
                        ..
                    }) => {
                        if let Some((ep, m)) = st.event_paths.get(&src) {
                            Some(format!("ev_path {ep} {}", if *m { 1 } else { 0 }))
                        } else if *shm_ptr != 0
                            && st.evpool_base != 0
                            && *shm_ptr >= st.evpool_base
                            && *shm_ptr < st.evpool_base + EVPOOL_SLOTS * EVPOOL_SLOT_BYTES
                        {
                            let idx = (*shm_ptr - st.evpool_base) / EVPOOL_SLOT_BYTES;
                            Some(format!(
                                "ev_pool {my_pid} {idx} {}",
                                if *manual_reset { 1 } else { 0 }
                            ))
                        } else {
                            None
                        }
                    }
                    Some(NtObject::Mutant { .. }) => {
                        st.mutant_paths.get(&src).map(|mp| format!("mtx_path {mp}"))
                    }
                    Some(NtObject::Process { pid, .. }) => Some(format!("proc {pid}")),
                    Some(NtObject::Token {
                        impersonation,
                        data,
                    }) => Some(format!(
                        "tok {} {}",
                        u8::from(*impersonation),
                        data.to_spec()
                    )),
                    None if src == u64::MAX => Some(format!("proc {my_pid}")),
                    _ => None,
                });
                match export_spec.as_deref() {
                    Some("DENY") => return STATUS_ACCESS_DENIED,
                    Some(spec) => {
                        // The kernel picks the value in the target's handle table
                        let Some(remote_h) = crate::runtime::kernel_reserve_handle_in(
                            crate::runtime::win_cid_from_linux(dst_pid),
                        ) else {
                            return STATUS_INSUFFICIENT_RESOURCES;
                        };
                        let dup_path = format!("/dev/shm/gb_dup_{dst_pid}_{remote_h:x}");
                        let _ = std::fs::write(&dup_path, spec);
                        if (options & 1) != 0 {
                            crate::runtime::kernel_close_handle(src);
                            with_nt(|st| {
                                st.section_paths.remove(&src);
                                if let Some(NtObject::Section { fd: Some(fd), .. }) =
                                    st.handles.remove(&src)
                                {
                                    unsafe { syscall(SYS_CLOSE, fd) };
                                }
                            });
                        }
                        if !dst.is_null() {
                            unsafe { *dst = remote_h };
                        }
                        return STATUS_SUCCESS;
                    }
                    None => {
                        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                            eprintln!(
                                "[gbexec-dup] PUSH UNEXPORTED my_pid={my_pid} dst_pid={dst_pid} src={src:#x}"
                            );
                        }
                    }
                }
            }

            let sec_path_copy = with_nt(|st| st.section_paths.get(&src).cloned());
            let new_h = if src == u64::MAX - 1 {
                // NtCurrentThread (-2) -> allocate a real waitable Thread handle
                let tid = crate::runtime::current_win_tid();
                let (done, gate) = with_nt(|st| {
                    st.thread_sync
                        .entry(tid)
                        .or_insert_with(|| {
                            (
                                Arc::new((Mutex::new(None::<u32>), Condvar::new())),
                                Arc::new((Mutex::new(false), Condvar::new())),
                            )
                        })
                        .clone()
                });
                alloc_handle(NtObject::Thread { tid, done, gate })
            } else if src == u64::MAX {
                // NtCurrentProcess (-1)
                alloc_handle(NtObject::Directory)
            } else if let Some(mut cloned) =
                with_nt(|st| st.handles.get(&src).map(|o| o.clone_for_dup()))
            {
                // Enforce Windows NT Section read-only access downgrade/denial
                // (required by Chromium PlatformSharedMemoryRegion::Take security checks).
                if let NtObject::Section {
                    ref mut readonly, ..
                } = cloned
                    && (options & DUPLICATE_SAME_ACCESS) == 0
                {
                    let wants_write =
                        (desired_access & (SECTION_MAP_WRITE | GENERIC_WRITE | GENERIC_ALL)) != 0;
                    if *readonly && wants_write {
                        if let NtObject::Section { fd: Some(fd), .. } = cloned {
                            unsafe { syscall(SYS_CLOSE, fd) };
                        }
                        return STATUS_ACCESS_DENIED;
                    }
                    if !*readonly && !wants_write && desired_access != 0 {
                        *readonly = true;
                    }
                }
                if (options & 1) != 0 {
                    // DUPLICATE_CLOSE_SOURCE
                    let _ = std::fs::remove_file(format!("/dev/shm/gb_htab_{my_pid}_{src:x}"));
                    with_nt(|st| {
                        st.section_paths.remove(&src);
                        if let Some(NtObject::Section { fd: Some(fd), .. }) =
                            st.handles.remove(&src)
                        {
                            unsafe { syscall(SYS_CLOSE, fd) };
                        }
                    });
                }
                let nh = alloc_handle(cloned);
                if let Some(sp) = sec_path_copy {
                    if let Some((sz, ro)) = with_nt(|st| match st.handles.get(&nh) {
                        Some(NtObject::Section { size, readonly, .. }) => Some((*size, *readonly)),
                        _ => None,
                    }) {
                        publish_section_htab(nh, &sp, sz, ro);
                    }
                    with_nt(|st| {
                        st.section_paths.insert(nh, sp);
                    });
                }
                nh
            } else if matches_std_handle(src, GB_STD_INPUT_HANDLE)
                || matches_std_handle(src, GB_STD_OUTPUT_HANDLE)
                || matches_std_handle(src, GB_STD_ERROR_HANDLE)
                || src == NT_STDIN_HANDLE
                || src == NT_STDOUT_HANDLE
                || src == NT_STDERR_HANDLE
            {
                src
            } else {
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    eprintln!(
                        "[gbexec-dup] LOCAL FAIL my_pid={my_pid} src_proc={src_proc:#x}(pid={src_pid}) dst_proc={dst_proc:#x}(pid={dst_pid}) src={src:#x}"
                    );
                }
                return STATUS_INVALID_HANDLE;
            };
            if !dst.is_null() {
                unsafe { *dst = new_h };
            }
            STATUS_SUCCESS
        }
        "NtQueryObject" if kernel_sync::routes(name, args) => kernel_sync::call(name, args),
        "NtQueryObject" => {
            let h = args[0];
            let class = args[1] as u32;
            let out = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut u32;
            let flags = with_nt(|st| {
                st.handle_flags
                    .get(&norm_nt_handle(h))
                    .copied()
                    .unwrap_or(0)
            });
            if class == OBJECT_HANDLE_FLAG_INFORMATION_CLASS {
                if !ret.is_null() {
                    unsafe { *ret = OBJECT_HANDLE_FLAG_INFO_LEN as u32 };
                }
                if out.is_null() || len < OBJECT_HANDLE_FLAG_INFO_LEN {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    *out = u8::from(flags & HANDLE_FLAG_INHERIT != 0);
                    *out.add(1) = u8::from(flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0);
                }
                return STATUS_SUCCESS;
            }
            const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;
            const CURRENT_PROCESS: u64 = u64::MAX;
            const CURRENT_THREAD: u64 = u64::MAX - 1;
            if class == OBJECT_TYPE_INFORMATION_CLASS {
                let type_name = match h {
                    CURRENT_PROCESS => Some("Process"),
                    CURRENT_THREAD => Some("Thread"),
                    _ => {
                        ensure_remote_handle_imported(h);
                        with_nt(|st| st.handles.get(&h).map(NtObject::type_name))
                    }
                };
                if let Some(name) = type_name {
                    return write_object_type_information(name, out, len, ret);
                }
            }
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
            }
            if class == OBJECT_BASIC_INFORMATION_CLASS && !out.is_null() && len >= 4 {
                let mut attrs = 0u32;
                if flags & HANDLE_FLAG_INHERIT != 0 {
                    attrs |= OBJ_INHERIT_ATTR;
                }
                if flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
                    attrs |= OBJ_PROTECT_CLOSE_ATTR;
                }
                unsafe { (out as *mut u32).write_unaligned(attrs) };
            }
            if !ret.is_null() {
                unsafe { *ret = len.min(OBJECT_BASIC_INFO_LEN) as u32 };
            }
            STATUS_SUCCESS
        }

        // ---- Debug Objects ----
        "NtCreateDebugObject" => {
            let out_h = args[0] as *mut u64;
            let flags = args[3] as u32;
            if out_h.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let h = alloc_handle(NtObject::DebugObject { flags });
            unsafe { *out_h = h };
            STATUS_SUCCESS
        }
        "NtSetInformationDebugObject" => {
            let dbg_h = args[0];
            let info_class = args[1] as u32;
            let info_ptr = args[2] as *const u32;
            let info_len = args[3] as usize;
            let ret_len = args[4] as *mut u32;
            let valid = with_nt(|st| {
                if let Some(NtObject::DebugObject { flags }) = st.handles.get_mut(&dbg_h) {
                    if info_class == 1 && !info_ptr.is_null() && info_len >= 4 {
                        *flags = unsafe { *info_ptr };
                    }
                    true
                } else {
                    false
                }
            });
            if !valid {
                return STATUS_INVALID_HANDLE;
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = info_len.min(4) as u32 };
            }
            STATUS_SUCCESS
        }
        "NtRemoveProcessDebug" => 0xC000_0353u32 as i32, // STATUS_PORT_NOT_SET

        // ---- Sync Objects ----
        // ---- Dispatcher objects and waits (stage K2) ----
        "NtCreateEvent"
        | "NtOpenEvent"
        | "NtSetEvent"
        | "NtResetEvent"
        | "NtClearEvent"
        | "NtPulseEvent"
        | "NtQueryEvent"
        | "NtCreateMutant"
        | "NtOpenMutant"
        | "NtReleaseMutant"
        | "NtQueryMutant"
        | "NtCreateSemaphore"
        | "NtOpenSemaphore"
        | "NtReleaseSemaphore"
        | "NtQuerySemaphore"
        | "NtCreateTimer"
        | "NtCreateTimer2"
        | "NtCreateIRTimer"
        | "NtOpenTimer"
        | "NtSetTimer"
        | "NtSetTimerEx"
        | "NtSetTimer2"
        | "NtSetIRTimer"
        | "NtCancelTimer"
        | "NtCancelTimer2"
        | "NtQueryTimer"
        | "NtSignalAndWaitForSingleObject"
        | "NtDelayExecution"
            if kernel_sync::routes(name, args) =>
        {
            let st = kernel_sync::call(name, args);
            if st >= 0
                && matches!(
                    name,
                    "NtSetEvent"
                        | "NtPulseEvent"
                        | "NtReleaseSemaphore"
                        | "NtReleaseMutant"
                        | "NtSignalAndWaitForSingleObject"
                )
            {
                fire_wait_packets(args[0]);
            }
            st
        }
        "NtCreateEvent" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let manual = args[3] == 0; // NotificationEvent == 0
            let initial = (args[4] & 0xFF) != 0;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 && !raw.is_empty() {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtCreateEvent('{raw}', manual={manual}, initial={initial})"
                );
            }
            const STATUS_OBJECT_NAME_EXISTS: i32 = 0x4000_0000;
            let name = if raw.is_empty() { None } else { Some(raw) };
            let (shm_ptr, eff_manual, existed) = name
                .as_deref()
                .and_then(|n| open_shm_named_event(n, true, manual, initial))
                .unwrap_or((0, manual, false));
            let h = alloc_handle(NtObject::Event {
                state: Arc::new((Mutex::new(initial), Condvar::new())),
                manual_reset: eff_manual,
                shm_ptr,
            });
            if let Some(n) = name {
                let ep = sanitize_shm_name("/dev/shm/gb_ntev_", &n);
                publish_htab(
                    h,
                    &format!("ev_path {ep} {}", if eff_manual { 1 } else { 0 }),
                );
                with_nt(|st| {
                    st.named_events.insert(n.to_ascii_lowercase(), h);
                    st.event_paths.insert(h, (ep, eff_manual));
                });
            } else if h >= NT_HANDLE_BASE {
                let idx = ((h - NT_HANDLE_BASE) / 4) as usize;
                if idx < EVPOOL_SLOTS {
                    with_nt(|st| {
                        let base = ensure_local_evpool(st);
                        if base != 0 {
                            let slot = base + idx * EVPOOL_SLOT_BYTES;
                            unsafe {
                                (*(slot as *const AtomicU32))
                                    .store(u32::from(initial), Ordering::Release);
                                (*((slot + 4) as *const AtomicU32))
                                    .store(u32::from(eff_manual), Ordering::Release);
                                (*((slot + 8) as *const AtomicU32))
                                    .store(EVPOOL_MAGIC, Ordering::Release);
                            }
                            if let Some(NtObject::Event { shm_ptr, .. }) = st.handles.get_mut(&h) {
                                *shm_ptr = slot;
                            }
                        }
                    });
                }
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if existed {
                STATUS_OBJECT_NAME_EXISTS
            } else {
                STATUS_SUCCESS
            }
        }
        "NtOpenEvent" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || trace_errors_enabled() {
                let _ = writeln!(std::io::stderr(), "[gbexec-nt] NtOpenEvent('{raw}')");
            }
            let lower = raw.to_ascii_lowercase();
            let existing = with_nt(|st| {
                let eh = st.named_events.get(&lower).copied()?;
                st.handles.get(&eh).map(NtObject::clone_for_dup)
            });
            if let Some(cloned) = existing {
                let nh = alloc_handle(cloned);
                if !out_h.is_null() {
                    unsafe { *out_h = nh };
                }
                STATUS_SUCCESS
            } else if lower.contains("dbwin_buffer_ready")
                && (TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
                    || std::env::var_os("GLASSBONE_DBWIN").is_some())
            {
                let h = alloc_handle(NtObject::Event {
                    state: Arc::new((Mutex::new(true), Condvar::new())),
                    manual_reset: true,
                    shm_ptr: 0,
                });
                with_nt(|st| {
                    st.named_events.insert(lower, h);
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                STATUS_SUCCESS
            } else if lower.contains("dbwin_data_ready")
                && (TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
                    || std::env::var_os("GLASSBONE_DBWIN").is_some())
            {
                let h = alloc_handle(NtObject::Event {
                    state: Arc::new((Mutex::new(false), Condvar::new())),
                    manual_reset: false,
                    shm_ptr: 0,
                });
                with_nt(|st| {
                    st.named_events.insert(lower, h);
                    st.dbwin_data_ready_h = h;
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                STATUS_SUCCESS
            } else if let Some((shm_ptr, manual_reset, _)) = match kernel_named_event(&lower) {
                // Created by the kernel at boot: materialize the shared object on first open.
                // Owner 0 marks it permanent (it never dies with an opener).
                Some(initial) => open_shm_named_event(&raw, true, true, initial).inspect(|ev| {
                    const SHM_EVENT_OWNER_OFF: usize = 8;
                    let owner = unsafe { &*((ev.0 + SHM_EVENT_OWNER_OFF) as *const AtomicU32) };
                    owner.store(0, Ordering::Release);
                }),
                None => open_shm_named_event(&raw, false, false, false),
            } {
                // Cross-process named event created by another Glassbone process
                let h = alloc_handle(NtObject::Event {
                    state: Arc::new((Mutex::new(false), Condvar::new())),
                    manual_reset,
                    shm_ptr,
                });
                let ep = sanitize_shm_name("/dev/shm/gb_ntev_", &raw);
                publish_htab(
                    h,
                    &format!("ev_path {ep} {}", if manual_reset { 1 } else { 0 }),
                );
                with_nt(|st| {
                    st.named_events.insert(lower, h);
                    st.event_paths.insert(h, (ep, manual_reset));
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtSetEvent" => {
            let h = args[0];
            ensure_remote_handle_imported(h);
            let prev = args[1] as *mut i32;
            let (assocs, dbwin_ptr, shm_ptr) = with_nt(|st| {
                let dbp = if st.dbwin_data_ready_h != 0 && h == st.dbwin_data_ready_h {
                    st.dbwin_buf
                } else {
                    0
                };
                let mut sp = 0usize;
                if let Some(NtObject::Event { state, shm_ptr, .. }) = st.handles.get(&h) {
                    sp = *shm_ptr;
                    let (lock, cvar) = &**state;
                    if let Ok(mut g) = lock.lock() {
                        if !prev.is_null() {
                            let was = if sp != 0 { shm_event_is_set(sp) } else { *g };
                            unsafe { *prev = i32::from(was) };
                        }
                        *g = true;
                        cvar.notify_all();
                    }
                }
                (
                    st.event_wait_packets.remove(&h).unwrap_or_default(),
                    dbp,
                    sp,
                )
            });
            if shm_ptr != 0 {
                shm_event_set(shm_ptr);
            }
            if dbwin_ptr != 0 {
                let msg =
                    unsafe { crate::runtime::read_ansi_cstr((dbwin_ptr + 4) as *const u8, 4000) };
                let _ = writeln!(std::io::stderr(), "[OutputDebugString] {}", msg.trim_end());
            }
            for a in assocs {
                post_iocp_and_wake(&a.iocp, (a.key_ctx, a.apc_ctx, a.status, a.info));
            }
            STATUS_SUCCESS
        }
        "NtResetEvent" | "NtClearEvent" => {
            let h = args[0];
            ensure_remote_handle_imported(h);
            with_nt(|st| {
                if let Some(NtObject::Event { state, shm_ptr, .. }) = st.handles.get(&h) {
                    if *shm_ptr != 0 {
                        shm_event_reset(*shm_ptr);
                    }
                    let (lock, _) = &**state;
                    if let Ok(mut g) = lock.lock() {
                        *g = false;
                    }
                }
            });
            STATUS_SUCCESS
        }
        "NtCreateMutant" => {
            const STATUS_OBJECT_NAME_EXISTS: i32 = 0x4000_0000;
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let initial = (args[3] & 0xFF) != 0;
            let tid = if initial {
                unsafe { syscall(SYS_GETTID) as u32 }
            } else {
                0
            };
            let (shm_ptr, existed) = if !raw.is_empty() {
                open_shm_named_mutant(&raw, true, initial).unwrap_or((0, false))
            } else {
                (0, false)
            };
            let name = if raw.is_empty() { None } else { Some(raw) };
            let h = alloc_handle(NtObject::Mutant {
                state: Arc::new((Mutex::new((tid, u32::from(initial))), Condvar::new())),
                shm_ptr,
            });
            if let Some(n) = name {
                let mp = sanitize_shm_name("/dev/shm/gb_ntmtx_", &n);
                publish_htab(h, &format!("mtx_path {mp}"));
                with_nt(|st| {
                    st.named_mutants.insert(n.to_ascii_lowercase(), h);
                    st.mutant_paths.insert(h, mp);
                });
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if existed {
                STATUS_OBJECT_NAME_EXISTS
            } else {
                STATUS_SUCCESS
            }
        }
        "NtOpenMutant" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let lower = raw.to_ascii_lowercase();
            let existing = with_nt(|st| {
                let eh = st.named_mutants.get(&lower).copied()?;
                st.handles.get(&eh).map(NtObject::clone_for_dup)
            });
            if let Some(cloned) = existing {
                let nh = alloc_handle(cloned);
                if !out_h.is_null() {
                    unsafe { *out_h = nh };
                }
                return STATUS_SUCCESS;
            }
            if let Some((shm_ptr, _)) = open_shm_named_mutant(&raw, false, false) {
                let h = alloc_handle(NtObject::Mutant {
                    state: Arc::new((Mutex::new((0, 0)), Condvar::new())),
                    shm_ptr,
                });
                let mp = sanitize_shm_name("/dev/shm/gb_ntmtx_", &raw);
                publish_htab(h, &format!("mtx_path {mp}"));
                with_nt(|st| {
                    st.named_mutants.insert(lower, h);
                    st.mutant_paths.insert(h, mp);
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                return STATUS_SUCCESS;
            }
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtReleaseMutant" => {
            let h = args[0];
            ensure_remote_handle_imported(h);
            let cur_tid = unsafe { syscall(SYS_GETTID) as u32 };
            let shm_ptr = with_nt(|st| {
                if let Some(NtObject::Mutant { state, shm_ptr }) = st.handles.get(&h) {
                    if *shm_ptr != 0 {
                        return *shm_ptr;
                    }
                    let (lock, cvar) = &**state;
                    if let Ok(mut g) = lock.lock()
                        && g.1 > 0
                    {
                        g.1 -= 1;
                        if g.1 == 0 {
                            g.0 = 0;
                            cvar.notify_one();
                        }
                    }
                }
                0
            });
            if shm_ptr != 0 {
                shm_mutant_release(shm_ptr, cur_tid);
            }
            STATUS_SUCCESS
        }
        "NtCreateSemaphore" => {
            const STATUS_OBJECT_NAME_EXISTS: i32 = 0x4000_0000;
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let init = args[3] as i32;
            let max = args[4] as i32;
            if !raw.is_empty() {
                let lower = raw.to_ascii_lowercase();
                let existing = with_nt(|st| {
                    let sh = st.named_semaphores.get(&lower).copied()?;
                    st.handles.get(&sh).map(NtObject::clone_for_dup)
                });
                if let Some(cloned) = existing {
                    let nh = alloc_handle(cloned);
                    if !out_h.is_null() {
                        unsafe { *out_h = nh };
                    }
                    return STATUS_OBJECT_NAME_EXISTS;
                }
            }
            let h = alloc_handle(NtObject::Semaphore {
                state: Arc::new((Mutex::new((init, max.max(1))), Condvar::new())),
            });
            if !raw.is_empty() {
                with_nt(|st| {
                    st.named_semaphores.insert(raw.to_ascii_lowercase(), h);
                });
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtReleaseSemaphore" => {
            let h = args[0];
            let cnt = args[1] as i32;
            let prev_ptr = args[2] as *mut i32;
            let prev_opt = with_nt(|st| {
                if let Some(NtObject::Semaphore { state, .. }) = st.handles.get(&h) {
                    let (lock, cvar) = &**state;
                    if let Ok(mut g) = lock.lock() {
                        let prev = g.0;
                        g.0 = (g.0 + cnt).min(g.1);
                        cvar.notify_all();
                        return Some(prev);
                    }
                }
                None
            });
            if let Some(prev) = prev_opt
                && !prev_ptr.is_null()
            {
                unsafe { *prev_ptr = prev };
            }
            STATUS_SUCCESS
        }
        "NtCreateKeyedEvent" => {
            let out_h = args[0] as *mut u64;
            let h = alloc_handle(NtObject::Directory);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtWaitForKeyedEvent" => {
            let key = args[1] as usize;
            let timeout = read_timeout_ms(args[3]);
            let entry = with_nt(|st| {
                st.keyed_waiters
                    .entry(key)
                    .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
                    .clone()
            });
            let (lock, cvar) = &*entry;
            let mut ready = lock.lock().unwrap();
            if *ready {
                *ready = false;
                return STATUS_SUCCESS;
            }
            if let Some(d) = timeout {
                let (mut g, _) = cvar.wait_timeout(ready, d).unwrap();
                if *g {
                    *g = false;
                    STATUS_SUCCESS
                } else {
                    STATUS_TIMEOUT
                }
            } else {
                while !*ready {
                    ready = cvar.wait(ready).unwrap();
                }
                *ready = false;
                STATUS_SUCCESS
            }
        }
        "NtReleaseKeyedEvent" => {
            let key = args[1] as usize;
            let entry = with_nt(|st| {
                st.keyed_waiters
                    .entry(key)
                    .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
                    .clone()
            });
            let (lock, cvar) = &*entry;
            if let Ok(mut g) = lock.lock() {
                *g = true;
                cvar.notify_one();
            }
            STATUS_SUCCESS
        }
        "NtWaitForAlertByThreadId" => nt_wait_alert_by_tid(args),
        "NtAlertThreadByThreadId" | "NtAlertThreadByThreadIdEx" => nt_alert_by_tid(args),
        "NtWaitForSingleObject" => nt_wait_for_single_object(args),
        "NtWaitForMultipleObjects" => nt_wait_for_multiple_objects(args),
        "NtWaitForMultipleObjects32" => {
            let count = (args[0] as u32).min(64) as usize;
            let handles32_ptr = (args[1] as u32) as *const u32;
            if count == 0 || handles32_ptr.is_null() {
                STATUS_INVALID_PARAMETER
            } else {
                let mut wide = [0u64; 64];
                for (i, slot) in wide.iter_mut().enumerate().take(count) {
                    let h32 = unsafe { *handles32_ptr.add(i) };
                    *slot = if (h32 as i32) < 0 {
                        (h32 as i32) as i64 as u64
                    } else {
                        h32 as u64
                    };
                }
                let mut fwd = *args;
                fwd[0] = count as u64;
                fwd[1] = wide.as_ptr() as u64;
                nt_wait_for_multiple_objects(&fwd)
            }
        }
        "NtCreateIoCompletion" => {
            let out_h = args[0] as *mut u64;
            let queue = Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
            let h = alloc_handle(NtObject::IoCompletion { queue });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtSetIoCompletion" => {
            let h = args[0];
            let key_ctx = args[1];
            let apc_ctx = args[2];
            let st_val = args[3] as i32;
            let info = args[4] as usize;
            let q_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::IoCompletion { queue }) => Some(Arc::clone(queue)),
                _ => None,
            });
            if let Some(q) = q_opt {
                post_iocp_and_wake(&IocpQueue::Local(q), (key_ctx, apc_ctx, st_val, info));
            }
            STATUS_SUCCESS
        }
        "NtRemoveIoCompletion" => {
            let h = args[0];
            let out_key = args[1] as *mut u64;
            let out_apc = args[2] as *mut u64;
            let iosb = args[3] as *mut IoStatusBlock;
            let timeout = read_timeout_ms(args[4]);
            let q_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::IoCompletion { queue }) => Some(Arc::clone(queue)),
                _ => None,
            });
            let Some(q) = q_opt else {
                return STATUS_INVALID_HANDLE;
            };
            let (lock, cvar) = &*q;
            let mut guard = lock.lock().unwrap();
            let deadline = timeout.map(|d| Instant::now() + d);
            while guard.is_empty() {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(guard, rem).unwrap();
                    guard = g;
                } else {
                    guard = cvar.wait(guard).unwrap();
                }
            }
            if let Some((k, a, st_v, inf)) = guard.pop_front() {
                if !out_key.is_null() {
                    unsafe { *out_key = k };
                }
                if !out_apc.is_null() {
                    unsafe { *out_apc = a };
                }
                write_iosb(iosb, st_v, inf);
            }
            STATUS_SUCCESS
        }
        "NtRemoveIoCompletionEx" => {
            let h = args[0];
            let out_arr = args[1] as *mut u8;
            let count = (args[2] as u32).max(1) as usize;
            let out_num = args[3] as *mut u32;
            let timeout = read_timeout_ms(args[4]);
            let q_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::IoCompletion { queue }) => Some(Arc::clone(queue)),
                _ => None,
            });
            let Some(q) = q_opt else {
                return STATUS_INVALID_HANDLE;
            };
            let (lock, cvar) = &*q;
            let mut guard = lock.lock().unwrap();
            let deadline = timeout.map(|d| Instant::now() + d);
            while guard.is_empty() {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        if !out_num.is_null() {
                            unsafe { *out_num = 0 };
                        }
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(guard, rem).unwrap();
                    guard = g;
                } else {
                    guard = cvar.wait(guard).unwrap();
                }
            }
            let mut n = 0usize;
            while n < count
                && let Some((k, a, st_v, inf)) = guard.pop_front()
            {
                if !out_arr.is_null() {
                    let entry = unsafe { out_arr.add(n * 32) };
                    unsafe {
                        ptr::write_bytes(entry, 0, 32);
                        ptr::copy_nonoverlapping(k.to_le_bytes().as_ptr(), entry, 8);
                        ptr::copy_nonoverlapping(a.to_le_bytes().as_ptr(), entry.add(8), 8);
                        ptr::copy_nonoverlapping(st_v.to_le_bytes().as_ptr(), entry.add(16), 4);
                        ptr::copy_nonoverlapping(
                            (inf as u64).to_le_bytes().as_ptr(),
                            entry.add(24),
                            8,
                        );
                    }
                }
                n += 1;
            }
            if !out_num.is_null() {
                unsafe { *out_num = n as u32 };
            }
            STATUS_SUCCESS
        }

        // ---- Registry ----
        "NtOpenKey"
        | "NtOpenKeyEx"
        | "NtCreateKey"
        | "NtQueryValueKey"
        | "NtSetValueKey"
        | "NtDeleteValueKey"
        | "NtDeleteKey"
        | "NtEnumerateKey"
        | "NtEnumerateValueKey"
        | "NtQueryKey"
        | "NtFlushKey"
        | "NtLoadKey"
        | "NtLoadKey2"
        | "NtLoadKeyEx"
        | "NtLoadKey3"
        | "NtUnloadKey"
        | "NtUnloadKey2"
        | "NtUnloadKeyEx"
        | "NtCreateRegistryTransaction"
        | "NtOpenRegistryTransaction"
        | "NtCommitRegistryTransaction"
        | "NtRollbackRegistryTransaction"
        | "NtOpenKeyTransacted"
        | "NtOpenKeyTransactedEx"
        | "NtCreateKeyTransacted"
            if kernel_registry::routes(name, args) =>
        {
            kernel_registry::call(name, args)
        }
        "NtAllocateReserveObject" => {
            if let Some(id) = crate::runtime::kernel_service(name) {
                crate::runtime::kernel_service_call(id, args)
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        "NtOpenKey" | "NtOpenKeyEx" => nt_open_or_create_key(args, false),
        "NtCreateKey" => nt_open_or_create_key(args, true),
        "NtQueryValueKey" => nt_query_value_key(args),
        "NtSetValueKey" => nt_set_value_key(args),
        "NtDeleteValueKey" => nt_delete_value_key(args),
        "NtDeleteKey" => nt_delete_key(args[0]),
        "NtNotifyChangeKey" | "NtNotifyChangeMultipleKeys" => {
            // Asynchronous registry watch must reset its Event and return STATUS_PENDING
            // until a change occurs; returning STATUS_SUCCESS causes Win32 threadpools to spin.
            const STATUS_PENDING: i32 = 0x0000_0103;
            let ev_h = if name == "NtNotifyChangeKey" {
                args[1]
            } else {
                args[3]
            };
            if ev_h != 0 {
                if kernel_sync::is_kernel_handle(ev_h) {
                    kernel_sync::reset_event(ev_h);
                } else {
                    with_nt(|st| {
                        if let Some(NtObject::Event { state, shm_ptr, .. }) = st.handles.get(&ev_h)
                        {
                            if *shm_ptr != 0 {
                                shm_event_reset(*shm_ptr);
                            } else if let Ok(mut g) = state.0.lock() {
                                *g = false;
                            }
                        }
                    });
                }
            }
            let async_flag = if name == "NtNotifyChangeKey" {
                args[9] != 0
            } else {
                true
            };
            if async_flag {
                // On real Windows NT, STATUS_PENDING leaves IoStatusBlock untouched until the
                // notification actually completes (never clobber an async caller's IOSB early).
                STATUS_PENDING
            } else {
                STATUS_NOT_SUPPORTED
            }
        }
        "NtEnumerateKey" => nt_enumerate_key(args),
        "NtEnumerateValueKey" => nt_enumerate_value_key(args),
        "NtQueryKey" => {
            let key_h = args[0];
            let class = args[1] as u32;
            let out = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut u32;
            let (sub_cnt, val_cnt, key_path, class_units) = with_nt(|st| {
                let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
                    return (0, 0, String::new(), Vec::new());
                };
                let p = path.trim_end_matches('\\').to_string();
                let s = collect_reg_subkeys(st, &p).len() as u32;
                let v = collect_reg_values(st, &p).len() as u32;
                sync_persisted_user_reg(st);
                let cls = match st.persisted_reg.class_of(&p) {
                    Some(c) => c.clone(),
                    None => resolve_hive_key(st, &p)
                        .map(|(hive, nk)| hive.class_name(nk))
                        .unwrap_or_default(),
                };
                (s, v, p, cls)
            });
            // KEY_BASIC/NODE/FULL_INFORMATION: names and class data follow fixed headers.
            const KEY_BASIC_INFORMATION: u32 = 0;
            const KEY_NODE_INFORMATION: u32 = 1;
            const KEY_FULL_INFORMATION: u32 = 2;
            const KEY_BASIC_HEADER: usize = 16;
            const KEY_NODE_HEADER: usize = 24;
            const KEY_FULL_HEADER: usize = 44;
            const MAX_NAME_BYTES: u32 = 512;
            const MAX_VALUE_DATA: u32 = 4096;
            const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
            if matches!(
                class,
                KEY_BASIC_INFORMATION | KEY_NODE_INFORMATION | KEY_FULL_INFORMATION
            ) {
                let leaf: Vec<u8> = key_path
                    .rsplit('\\')
                    .next()
                    .unwrap_or("")
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let cls: Vec<u8> = class_units.iter().flat_map(|u| u.to_le_bytes()).collect();
                let mut rec = Vec::new();
                match class {
                    KEY_BASIC_INFORMATION => {
                        rec.resize(KEY_BASIC_HEADER, 0);
                        rec[12..16].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
                        rec.extend_from_slice(&leaf);
                    }
                    KEY_NODE_INFORMATION => {
                        rec.resize(KEY_NODE_HEADER, 0);
                        let class_off = KEY_NODE_HEADER + leaf.len();
                        rec[12..16].copy_from_slice(&(class_off as u32).to_le_bytes());
                        rec[16..20].copy_from_slice(&(cls.len() as u32).to_le_bytes());
                        rec[20..24].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
                        rec.extend_from_slice(&leaf);
                        rec.extend_from_slice(&cls);
                    }
                    _ => {
                        rec.resize(KEY_FULL_HEADER, 0);
                        rec[12..16].copy_from_slice(&(KEY_FULL_HEADER as u32).to_le_bytes());
                        rec[16..20].copy_from_slice(&(cls.len() as u32).to_le_bytes());
                        rec[20..24].copy_from_slice(&sub_cnt.to_le_bytes());
                        rec[24..28].copy_from_slice(&MAX_NAME_BYTES.to_le_bytes());
                        rec[28..32].copy_from_slice(&(cls.len() as u32).to_le_bytes());
                        rec[32..36].copy_from_slice(&val_cnt.to_le_bytes());
                        rec[36..40].copy_from_slice(&MAX_NAME_BYTES.to_le_bytes());
                        rec[40..44].copy_from_slice(&MAX_VALUE_DATA.to_le_bytes());
                        rec.extend_from_slice(&cls);
                    }
                }
                let header = match class {
                    KEY_BASIC_INFORMATION => KEY_BASIC_HEADER,
                    KEY_NODE_INFORMATION => KEY_NODE_HEADER,
                    _ => KEY_FULL_HEADER,
                };
                if !ret.is_null() {
                    unsafe { *ret = rec.len() as u32 };
                }
                if out.is_null() || len < header {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                let n = rec.len().min(len);
                unsafe { ptr::copy_nonoverlapping(rec.as_ptr(), out, n) };
                return if n < rec.len() {
                    STATUS_BUFFER_OVERFLOW
                } else {
                    STATUS_SUCCESS
                };
            }
            if class == 3 {
                // KeyNameInformation: NameLength(4), Name[]
                let units: Vec<u16> = key_path.encode_utf16().collect();
                let nbytes = units.len() * 2;
                let need = 4 + nbytes;
                if !ret.is_null() {
                    unsafe { *ret = need as u32 };
                }
                if out.is_null() || len < need {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                unsafe {
                    ptr::copy_nonoverlapping((nbytes as u32).to_le_bytes().as_ptr(), out, 4);
                    for (i, &u) in units.iter().enumerate() {
                        ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), out.add(4 + i * 2), 2);
                    }
                }
                return STATUS_SUCCESS;
            }
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
                if class == 4 && len >= 40 {
                    // KeyCachedInformation: SubKeys(+12), MaxNameLen(+16), Values(+20), MaxValueNameLen(+24), MaxValueDataLen(+28), NameLength(+32)
                    let name_len = (key_path.rsplit('\\').next().unwrap_or("").len() * 2) as u32;
                    unsafe {
                        ptr::copy_nonoverlapping(sub_cnt.to_le_bytes().as_ptr(), out.add(12), 4);
                        ptr::copy_nonoverlapping(256u32.to_le_bytes().as_ptr(), out.add(16), 4);
                        ptr::copy_nonoverlapping(val_cnt.to_le_bytes().as_ptr(), out.add(20), 4);
                        ptr::copy_nonoverlapping(256u32.to_le_bytes().as_ptr(), out.add(24), 4);
                        ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), out.add(28), 4);
                        ptr::copy_nonoverlapping(name_len.to_le_bytes().as_ptr(), out.add(32), 4);
                    }
                }
            }
            if !ret.is_null() {
                unsafe { *ret = len.min(44) as u32 };
            }
            STATUS_SUCCESS
        }

        // ---- System / Process / Thread / Time / Security ----
        "NtQuerySystemInformation" => nt_query_system_information(args),
        "NtQuerySystemInformationEx" => {
            let class = args[0] as u32;
            let in_buf = args[1] as *const u8;
            let in_len = (args[2] as u32) as usize;
            let out = args[3] as *mut u8;
            let len = (args[4] as u32) as usize;
            let ret_len = args[5] as *mut u32;
            if class == 0x6B {
                // SystemLogicalProcessorInformationEx:
                // InputBuffer contains LOGICAL_PROCESSOR_RELATIONSHIP (u32):
                //   0=Core, 1=NumaNode, 2=Cache, 3=Package, 4=Group, 0xFFFF=RelationAll.
                let rel = if !in_buf.is_null() && in_len >= 4 {
                    let mut b = [0u8; 4];
                    unsafe { ptr::copy_nonoverlapping(in_buf, b.as_mut_ptr(), 4) };
                    u32::from_le_bytes(b)
                } else {
                    4
                };
                let ncpu = crate::runtime::host_cpu_count() as usize;
                let all_mask: u64 = crate::runtime::host_cpu_affinity_mask();
                let mut blob: Vec<u8> = Vec::new();
                let push_core = |buf: &mut Vec<u8>| {
                    for i in 0..ncpu {
                        let mut rec = [0u8; 48];
                        rec[0..4].copy_from_slice(&0u32.to_le_bytes()); // RelationProcessorCore
                        rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                        rec[30..32].copy_from_slice(&1u16.to_le_bytes()); // GroupCount = 1
                        rec[32..40].copy_from_slice(&1u64.wrapping_shl(i as u32).to_le_bytes());
                        buf.extend_from_slice(&rec);
                    }
                };
                let push_numa = |buf: &mut Vec<u8>| {
                    let mut rec = [0u8; 48];
                    rec[0..4].copy_from_slice(&1u32.to_le_bytes()); // RelationNumaNode
                    rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                    rec[32..40].copy_from_slice(&all_mask.to_le_bytes());
                    buf.extend_from_slice(&rec);
                };
                let push_cache = |buf: &mut Vec<u8>| {
                    // CACHE_RELATIONSHIP: 48 bytes (+0 rel=2, +4 sz=48, +8 level, +9 assoc, +10 line, +12 cacheSize, +16 type, +32 GroupMask)
                    for i in 0..ncpu {
                        let mask = 1u64.wrapping_shl(i as u32);
                        for (lvl, assoc, csz, cty) in [
                            (1u8, 8u8, 32 * 1024u32, 1u32),
                            (1u8, 8u8, 32 * 1024u32, 2u32),
                            (2u8, 8u8, 256 * 1024u32, 0u32),
                        ] {
                            let mut rec = [0u8; 48];
                            rec[0..4].copy_from_slice(&2u32.to_le_bytes());
                            rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                            rec[8] = lvl;
                            rec[9] = assoc;
                            rec[10..12].copy_from_slice(&64u16.to_le_bytes());
                            rec[12..16].copy_from_slice(&csz.to_le_bytes());
                            rec[16..20].copy_from_slice(&cty.to_le_bytes());
                            rec[32..40].copy_from_slice(&mask.to_le_bytes());
                            buf.extend_from_slice(&rec);
                        }
                    }
                    let mut l3 = [0u8; 48];
                    l3[0..4].copy_from_slice(&2u32.to_le_bytes());
                    l3[4..8].copy_from_slice(&48u32.to_le_bytes());
                    l3[8] = 3;
                    l3[9] = 16;
                    l3[10..12].copy_from_slice(&64u16.to_le_bytes());
                    l3[12..16].copy_from_slice(&(8 * 1024 * 1024u32).to_le_bytes());
                    l3[32..40].copy_from_slice(&all_mask.to_le_bytes());
                    buf.extend_from_slice(&l3);
                };
                let push_pkg = |buf: &mut Vec<u8>| {
                    let mut rec = [0u8; 48];
                    rec[0..4].copy_from_slice(&3u32.to_le_bytes()); // RelationProcessorPackage
                    rec[4..8].copy_from_slice(&48u32.to_le_bytes());
                    rec[30..32].copy_from_slice(&1u16.to_le_bytes());
                    rec[32..40].copy_from_slice(&all_mask.to_le_bytes());
                    buf.extend_from_slice(&rec);
                };
                let push_group = |buf: &mut Vec<u8>| {
                    let mut rec = [0u8; 80];
                    rec[0..4].copy_from_slice(&4u32.to_le_bytes()); // RelationGroup
                    rec[4..8].copy_from_slice(&80u32.to_le_bytes());
                    rec[8..10].copy_from_slice(&1u16.to_le_bytes());
                    rec[10..12].copy_from_slice(&1u16.to_le_bytes());
                    rec[32] = ncpu as u8;
                    rec[33] = ncpu as u8;
                    rec[72..80].copy_from_slice(&all_mask.to_le_bytes());
                    buf.extend_from_slice(&rec);
                };
                match rel {
                    0 => push_core(&mut blob),
                    1 => push_numa(&mut blob),
                    2 => push_cache(&mut blob),
                    3 => push_pkg(&mut blob),
                    0xFFFF => {
                        push_core(&mut blob);
                        push_cache(&mut blob);
                        push_numa(&mut blob);
                        push_pkg(&mut blob);
                        push_group(&mut blob);
                    }
                    _ => push_group(&mut blob),
                }
                let needed = blob.len();
                if !ret_len.is_null() {
                    unsafe { *ret_len = needed as u32 };
                }
                if out.is_null() || len < needed {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    ptr::copy_nonoverlapping(blob.as_ptr(), out, needed);
                }
                STATUS_SUCCESS
            } else if class == 0xB5 || class == 0xE6 {
                // SystemSupportedProcessorArchitectures (181) /
                // SystemSupportedProcessorArchitectures2 (230):
                // InputBuffer (8 bytes for 0xE6) holds HANDLE ProcessHandle.
                // Output is an array of u32 SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION
                // entries terminated by 0:
                //   bits  0..15: IMAGE_FILE_MACHINE_* (0x8664 = AMD64, 0x014C = I386)
                //   bit  16 (0x010000): KernelMode
                //   bit  17 (0x020000): UserMode
                //   bit  18 (0x040000): Native
                //   bit  19 (0x080000): Process
                //   bit  20 (0x100000): WoW64Container
                let mut is_wow64 = false;
                if !in_buf.is_null() && in_len >= 8 {
                    let mut hb = [0u8; 8];
                    unsafe { ptr::copy_nonoverlapping(in_buf, hb.as_mut_ptr(), 8) };
                    let h = u64::from_le_bytes(hb);
                    if h == 0 || h == u64::MAX {
                        is_wow64 = crate::WOW64_MODE.load(Ordering::Acquire) != 0;
                    } else if let Some(q_svc) =
                        crate::runtime::kernel_service("NtQueryInformationProcess")
                    {
                        let mut wow64_peb = 0u64;
                        let mut rlen = 0u32;
                        let st = crate::runtime::kernel_service_call_slice(
                            q_svc,
                            &[
                                h,
                                26, // ProcessWow64Information
                                &mut wow64_peb as *mut u64 as u64,
                                8,
                                &mut rlen as *mut u32 as u64,
                            ],
                        );
                        if st == STATUS_SUCCESS && wow64_peb != 0 {
                            is_wow64 = true;
                        }
                    }
                }
                let entries: [u32; 3] = if is_wow64 {
                    [0x0007_8664, 0x001A_014C, 0]
                } else {
                    [0x000F_8664, 0x0002_014C, 0]
                };
                let needed = entries.len() * 4;
                if !ret_len.is_null() {
                    unsafe { *ret_len = needed as u32 };
                }
                if out.is_null() || len < needed {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                unsafe {
                    ptr::copy_nonoverlapping(entries.as_ptr() as *const u8, out, needed);
                }
                STATUS_SUCCESS
            } else {
                let mut sub = [0u64; 11];
                sub[0] = args[0];
                sub[1] = args[3];
                sub[2] = (args[4] as u32) as u64;
                sub[3] = args[5];
                nt_query_system_information(&sub)
            }
        }
        "NtQueryInformationProcess" => nt_query_information_process(args),
        "NtSetInformationProcess" => nt_set_information_process(args),
        "NtSetInformationThread" => {
            let h = args[0];
            let class = args[1] as u32;
            let info = args[2] as *const u8;
            let len = (args[3] as u32) as usize;
            if class == 0x1D && !info.is_null() && len > 0 && len <= 4096 {
                // ThreadWow64Context (29 / 0x1D): store per-thread WOW64_CONTEXT AND
                // update the live WOW64_CPURESERVED context at TEB64->TlsSlots[1] + 4
                // so wow64cpu!BTCpuSimulate immediately resumes at the new 32-bit Eip/Esp (NtContinue!).
                let target_tid = with_nt(|st| match st.handles.get(&h) {
                    Some(NtObject::Thread { tid, .. }) => *tid,
                    _ => crate::runtime::current_win_tid(),
                });
                let data = unsafe { core::slice::from_raw_parts(info, len) }.to_vec();
                let teb_opt = with_nt(|st| {
                    st.thread_wow64_ctx.insert(target_tid, data.clone());
                    st.thread_tebs
                        .iter()
                        .find(|(t, _)| *t == target_tid)
                        .map(|(_, teb)| *teb)
                });
                if let Some(teb64) = teb_opt
                    && teb64 != 0
                {
                    let mut ca_b = [0u8; 8];
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (teb64 as *const u8).add(0x1488),
                            ca_b.as_mut_ptr(),
                            8,
                        );
                    }
                    let ca = u64::from_le_bytes(ca_b);
                    if ca != 0 {
                        let n = len.min(0x2CC);
                        unsafe {
                            ptr::copy_nonoverlapping(data.as_ptr(), (ca as *mut u8).add(4), n);
                        }
                    }
                }
            }
            STATUS_SUCCESS
        }
        "NtTestAlert" => {
            let _ = deliver_pending_user_apcs();
            STATUS_SUCCESS
        }
        "NtQueueApcThread" | "NtQueueApcThreadEx" | "NtQueueApcThreadEx2" => {
            let h = args[0];
            let (routine, a1, a2, a3) = match name {
                "NtQueueApcThread" => (args[1], args[2], args[3], args[4]),
                "NtQueueApcThreadEx" => (args[2], args[3], args[4], args[5]),
                _ => (args[3], args[4], args[5], args[6]),
            };
            let target_tid = if h == u64::MAX - 1 || h == 0 {
                crate::runtime::current_win_tid()
            } else {
                with_nt(|st| match st.handles.get(&h) {
                    Some(NtObject::Thread { tid, .. }) => *tid,
                    _ => 0,
                })
            };
            if target_tid != 0 && routine != 0 {
                queue_user_apc(
                    target_tid,
                    UserApc {
                        routine,
                        arg1: a1,
                        arg2: a2,
                        arg3: a3,
                    },
                );
            }
            STATUS_SUCCESS
        }
        "NtSetInformationObject" => {
            let h = args[0];
            let class = args[1] as u32;
            let info = args[2] as *const u8;
            let len = (args[3] as u32) as usize;
            if class != OBJECT_HANDLE_FLAG_INFORMATION_CLASS {
                return STATUS_SUCCESS;
            }
            if info.is_null() || len < OBJECT_HANDLE_FLAG_INFO_LEN {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let (inherit, protect) = unsafe { (*info != 0, *info.add(1) != 0) };
            let mut flags = 0u8;
            if inherit {
                flags |= HANDLE_FLAG_INHERIT;
            }
            if protect {
                flags |= HANDLE_FLAG_PROTECT_FROM_CLOSE;
            }
            with_nt(|st| {
                let key = norm_nt_handle(h);
                if flags == 0 {
                    st.handle_flags.remove(&key);
                } else {
                    st.handle_flags.insert(key, flags);
                }
            });
            STATUS_SUCCESS
        }
        "NtYieldExecution" | "NtGetCurrentProcessorNumber" => STATUS_SUCCESS,
        "NtQueryInformationThread" => {
            let h = args[0];
            let class = args[1] as u32;
            let out = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut u32;
            let (target_tid, exit_status) = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Thread { tid, done, .. }) => {
                    let st_code = done.0.lock().ok().and_then(|g| *g).unwrap_or(0x0000_0103); // STATUS_PENDING (STILL_ACTIVE = 259)
                    (*tid, st_code)
                }
                _ => (crate::runtime::current_win_tid(), 0x0000_0103),
            });
            if class == 0x1D && !out.is_null() && len > 0 {
                // ThreadWow64Context (29 / 0x1D): return stored WOW64_CONTEXT (or live cpu_area + 4)
                let saved = with_nt(|st| st.thread_wow64_ctx.get(&target_tid).cloned());
                if let Some(buf) = saved {
                    let n = len.min(buf.len());
                    unsafe {
                        ptr::copy_nonoverlapping(buf.as_ptr(), out, n);
                    }
                    if !ret.is_null() {
                        unsafe { *ret = n as u32 };
                    }
                    return STATUS_SUCCESS;
                }
                let teb_opt = with_nt(|st| {
                    st.thread_tebs
                        .iter()
                        .find(|(t, _)| *t == target_tid)
                        .map(|(_, teb)| *teb)
                });
                if let Some(teb64) = teb_opt
                    && teb64 != 0
                {
                    let mut ca_b = [0u8; 8];
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (teb64 as *const u8).add(0x1488),
                            ca_b.as_mut_ptr(),
                            8,
                        );
                    }
                    let ca = u64::from_le_bytes(ca_b);
                    if ca != 0 {
                        let n = len.min(0x2CC);
                        unsafe {
                            ptr::copy_nonoverlapping((ca as *const u8).add(4), out, n);
                        }
                        if !ret.is_null() {
                            unsafe { *ret = n as u32 };
                        }
                        return STATUS_SUCCESS;
                    }
                }
            }
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
                if class == 0 && len >= 48 {
                    // THREAD_BASIC_INFORMATION: ExitStatus(+0), TebBase(+8), UniqueProcess(+16), UniqueThread(+24)
                    let pid = crate::runtime::current_win_pid() as u64;
                    let teb64 = with_nt(|st| {
                        st.thread_tebs
                            .iter()
                            .find(|(t, _)| *t == target_tid)
                            .map(|(_, teb)| *teb)
                            .unwrap_or(0)
                    });
                    unsafe {
                        ptr::copy_nonoverlapping(exit_status.to_le_bytes().as_ptr(), out, 4);
                        ptr::copy_nonoverlapping(teb64.to_le_bytes().as_ptr(), out.add(8), 8);
                        ptr::copy_nonoverlapping(pid.to_le_bytes().as_ptr(), out.add(16), 8);
                        ptr::copy_nonoverlapping(
                            (target_tid as u64).to_le_bytes().as_ptr(),
                            out.add(24),
                            8,
                        );
                    }
                } else if class == 9 && len >= 8 {
                    // ThreadQuerySetWin32StartAddress (9): return main image entry point if available
                    let peb = PEB_ADDRESS.load(Ordering::Acquire);
                    let mut start_va = 0x1_4000_1000u64;
                    if peb != 0 {
                        let base = unsafe { ptr::read_unaligned((peb + 0x10) as *const u64) };
                        if base != 0 {
                            let e_lfanew =
                                unsafe { ptr::read_unaligned((base + 0x3C) as *const u32) } as u64;
                            let ep_rva = unsafe {
                                ptr::read_unaligned((base + e_lfanew + 0x28) as *const u32)
                            } as u64;
                            start_va = base.wrapping_add(ep_rva);
                        }
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(start_va.to_le_bytes().as_ptr(), out, 8);
                    }
                }
            }
            if !ret.is_null() {
                unsafe { *ret = len.min(48) as u32 };
            }
            STATUS_SUCCESS
        }
        "NtQueryPerformanceCounter" => {
            invoke_kernel_nt_syscall(NT_SSN_QUERY_PERFORMANCE_COUNTER, *args)
        }
        "NtQuerySystemTime" => {
            let out = args[0] as *mut u64;
            if !out.is_null() {
                unsafe { *out = current_filetime() };
            }
            STATUS_SUCCESS
        }
        "NtQueryTimerResolution" => {
            let max_r = args[0] as *mut u32;
            let min_r = args[1] as *mut u32;
            let cur_r = args[2] as *mut u32;
            if !max_r.is_null() {
                unsafe { *max_r = 156_250 }; // 15.625 ms in 100ns units
            }
            if !min_r.is_null() {
                unsafe { *min_r = 5_000 }; // 0.5 ms
            }
            if !cur_r.is_null() {
                unsafe { *cur_r = 156_250 };
            }
            STATUS_SUCCESS
        }
        "NtSetTimerResolution" => {
            let desired = args[0] as u32;
            let cur_r = args[2] as *mut u32;
            if !cur_r.is_null() {
                unsafe { *cur_r = desired.clamp(5_000, 156_250) };
            }
            STATUS_SUCCESS
        }
        "NtGetCurrentProcessorNumberEx" => {
            let out = args[0] as *mut u32;
            if !out.is_null() {
                unsafe { *out = 0 };
            }
            STATUS_SUCCESS
        }
        "NtDelayExecution" => {
            let alertable = (args[0] & 0xFF) != 0;
            if alertable && deliver_pending_user_apcs() {
                STATUS_USER_APC
            } else {
                let st = invoke_kernel_nt_syscall(NT_SSN_DELAY_EXECUTION, *args);
                if alertable && deliver_pending_user_apcs() {
                    STATUS_USER_APC
                } else {
                    st
                }
            }
        }
        "NtTerminateProcess" => {
            const SYS_KILL: i64 = 62;
            let code = args[1] as u32;
            if args[0] == 0 || args[0] == u64::MAX {
                let my_pid = unsafe { getpid() as u32 };
                record_process_exit_code(my_pid, code);
                if code != 0 && TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-nt] NtTerminateProcess(pid={my_pid}, h={:#x}, code=0x{code:08x} ({code}))",
                        args[0]
                    );
                }
                unsafe { _exit(args[1] as i32) };
            }
            ensure_remote_handle_imported(args[0]);
            let proc_opt = with_nt(|st| match st.handles.get(&args[0]) {
                Some(NtObject::Process { child, pid }) => Some((Arc::clone(child), *pid)),
                _ => None,
            });
            if let Some((ch, pid)) = proc_opt {
                record_process_exit_code(pid, code);
                let mut killed = false;
                if let Ok(mut g) = ch.lock()
                    && let Some(c) = g.as_mut()
                {
                    let _ = c.kill();
                    killed = true;
                }
                if !killed && pid != 0 {
                    unsafe { syscall(SYS_KILL, pid as i64, 9i64) };
                }
            }
            STATUS_SUCCESS
        }
        "NtTerminateThread" => {
            let h = args[0];
            let exit_code = args[1] as u32;
            let cur_tid = crate::runtime::current_win_tid();
            if h == 0 || h == u64::MAX - 1 {
                // Windows ends the process with its last thread only; the main thread may
                // exit early (lsass does after init). Linux keeps the process alive while
                // any thread runs, so the main thread can leave with SYS_exit too.
                let others_alive = with_nt(|st| st.thread_tebs.iter().any(|(t, _)| *t != cur_tid));
                if !others_alive {
                    record_process_exit_code(unsafe { getpid() as u32 }, exit_code);
                    unsafe { _exit(exit_code as i32) };
                }
                let done_opt =
                    with_nt(|st| st.thread_sync.get(&cur_tid).map(|(d, _)| Arc::clone(d)));
                if let Some(done) = done_opt {
                    let (lock, cvar) = &*done;
                    if let Ok(mut g) = lock.lock() {
                        *g = Some(exit_code);
                        cvar.notify_all();
                    }
                }
                unregister_thread_teb(cur_tid);
                unsafe {
                    crate::runtime::prctl(59, 0, 0, 0, 0);
                    syscall(SYS_EXIT, 0i64);
                }
            }
            STATUS_SUCCESS
        }
        // Another process's token is not known here; its handle reports this process's.
        // Threads do not track impersonation yet: a thread token is the process token.
        "NtOpenProcessToken"
        | "NtOpenProcessTokenEx"
        | "NtOpenThreadToken"
        | "NtOpenThreadTokenEx" => {
            let out_idx = match name {
                "NtOpenProcessToken" => 2,
                "NtOpenProcessTokenEx" | "NtOpenThreadToken" => 3,
                _ => 4,
            };
            let out_h = args[out_idx] as *mut u64;
            let h = alloc_handle(NtObject::Token {
                impersonation: name.starts_with("NtOpenThread"),
                data: process_token(),
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtDuplicateToken" => {
            // (ExistingToken, DesiredAccess, ObjectAttributes, EffectiveOnly, TokenType
            //  (1=Primary, 2=Impersonation), NewTokenHandle): same identity, new type.
            let is_imp = (args[4] as u32) != 1;
            let out_h = args[5] as *mut u64;
            let h = alloc_handle(NtObject::Token {
                impersonation: is_imp,
                data: token_data_for_handle(args[0]),
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        // NtCreateToken(TokenHandle, DesiredAccess, ObjectAttributes, Type, AuthenticationId,
        //   ExpirationTime, User, Groups, Privileges, Owner, PrimaryGroup, DefaultDacl, Source)
        // NtCreateTokenEx(..., Privileges, UserAttributes, DeviceAttributes, DeviceGroups,
        //   MandatoryPolicy, Owner, PrimaryGroup, DefaultDacl, Source): LSA builds logon tokens.
        "NtCreateToken" | "NtCreateTokenEx" => {
            const TOKEN_PRIMARY: u32 = 1;
            let (owner_idx, pgroup_idx) = if name == "NtCreateToken" {
                (9, 10)
            } else {
                (13, 14)
            };
            let stack_or_reg = |i: usize| {
                if i < args.len() {
                    args[i]
                } else {
                    crate::nt_syscall_stack_arg(i)
                }
            };
            let data = unsafe {
                token::from_create_args(
                    args[4] as *const u8,
                    args[6] as *const u8,
                    args[7] as *const u8,
                    args[8] as *const u8,
                    stack_or_reg(owner_idx) as *const u8,
                    stack_or_reg(pgroup_idx) as *const u8,
                )
            };
            let Some(data) = data else {
                return STATUS_INVALID_PARAMETER;
            };
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-tok] {name}(user={}, logon={:#x}, groups={}, privileges={})",
                    data.user.len(),
                    data.auth_id,
                    data.groups.len(),
                    data.privileges.len()
                );
            }
            let h = alloc_handle(NtObject::Token {
                impersonation: args[3] as u32 != TOKEN_PRIMARY,
                data: Arc::new(data),
            });
            let out_h = args[0] as *mut u64;
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenSemaphore" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || trace_errors_enabled() {
                let _ = writeln!(std::io::stderr(), "[gbexec-nt] NtOpenSemaphore('{raw}')");
            }
            let lower = raw.to_ascii_lowercase();
            let existing = with_nt(|st| {
                let sh = st.named_semaphores.get(&lower).copied()?;
                st.handles.get(&sh).map(NtObject::clone_for_dup)
            });
            if let Some(cloned) = existing {
                let nh = alloc_handle(cloned);
                if !out_h.is_null() {
                    unsafe { *out_h = nh };
                }
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        // License values are the kernel's (glassbone.ko, nt_license.c: the installation's
        // ProductPolicy).
        "NtQueryLicenseValue" => {
            let status = match crate::runtime::kernel_service(name) {
                Some(id) => crate::runtime::kernel_service_call(id, args),
                None => STATUS_OBJECT_NAME_NOT_FOUND,
            };
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let value = read_unicode_string(args[0] as *const UnicodeString);
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtQueryLicenseValue('{}') -> {status:#x}",
                    value.unwrap_or_default()
                );
            }
            status
        }
        "NtQueryMultipleValueKey" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtQueryInstallUILanguage" | "NtQueryDefaultUILanguage" => {
            // The kernel reads these from Control\Nls\Language at boot: InstallLanguage is the
            // language Windows was installed in, Default the system UI language.
            let out = args[0] as *mut u16;
            if out.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let value = if name == "NtQueryInstallUILanguage" {
                "installlanguage"
            } else {
                "default"
            };
            unsafe { *out = nls_language_id(value) };
            STATUS_SUCCESS
        }
        "NtIsUILanguageComitted" => STATUS_SUCCESS,
        // Registry changes are appended to the journal as they happen, so a flush has nothing
        // left to write.
        "NtFlushKey" => STATUS_SUCCESS,
        "NtFlushProcessWriteBuffers" => {
            core::sync::atomic::fence(Ordering::SeqCst);
            STATUS_SUCCESS
        }
        "NtGetMUIRegistryInfo" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtQuerySecurityAttributesToken" => {
            // (TokenHandle, Attributes, NumberOfAttributes, Buffer, Length, ReturnLength)
            // When querying specific attribute names (e.g. WIN://SYSAPPID in windows.storage.dll
            // SHGetKnownFolderPath), real Windows NT returns STATUS_NOT_FOUND (0xC0000225) if
            // absent (NOT STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034, which aborts known-folder lookup).
            const STATUS_NOT_FOUND: i32 = 0xC000_0225u32 as i32;
            let num_attrs = args[2] as u32;
            let buf = args[3] as *mut u8;
            let len = args[4] as u32;
            let ret_len = args[5] as *mut u32;
            if num_attrs == 0 {
                if !ret_len.is_null() {
                    unsafe { *ret_len = 16 };
                }
                if buf.is_null() || len < 16 {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                unsafe {
                    ptr::write_bytes(buf, 0, 16);
                    ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), buf, 2); // Version = 1
                }
                STATUS_SUCCESS
            } else {
                if !ret_len.is_null() {
                    unsafe { *ret_len = 0 };
                }
                STATUS_NOT_FOUND
            }
        }
        "NtAccessCheck" => {
            // (SecurityDescriptor, ClientToken, DesiredAccess, GenericMapping,
            //  PrivilegeSet, PrivilegeSetLength, GrantedAccess, AccessStatus)
            let desired = args[2] as u32;
            let priv_set = args[4] as *mut u32;
            let priv_len = args[5] as *mut u32;
            let granted = args[6] as *mut u32;
            let access_st = args[7] as *mut i32;
            if !priv_set.is_null() {
                unsafe { *priv_set = 0 }; // PrivilegeCount = 0
            }
            if !priv_len.is_null() {
                unsafe { *priv_len = 20 }; // sizeof(PRIVILEGE_SET)
            }
            if !granted.is_null() {
                unsafe {
                    *granted = if desired != 0 { desired } else { 0x001F_0FFF };
                }
            }
            if !access_st.is_null() {
                unsafe { *access_st = STATUS_SUCCESS };
            }
            STATUS_SUCCESS
        }
        // (SubsystemName, HandleId, GenerateOnClose): the SRM writes a close audit only when
        // the open asked for one; no audit policy is active, so there is nothing to record.
        // Audit-only services: gbexec keeps no security audit log.
        "NtCloseObjectAuditAlarm" | "NtPrivilegedServiceAuditAlarm" => STATUS_SUCCESS,
        "NtQueryEvent" => nt_query_event(
            args[0],
            args[1] as u32,
            args[2] as *mut u8,
            args[3],
            args[4] as *mut u32,
        ),
        // (SubsystemName, HandleId, ObjectTypeName, ObjectName, SecurityDescriptor,
        //  DesiredAccess, GenericMapping, ObjectCreation, GrantedAccess, AccessStatus,
        //  GenerateOnClose)
        "NtAccessCheckAndAuditAlarm" => srm_access_check_audit(
            args[5] as u32,
            args[6] as *const u32,
            args[8] as *mut u32,
            args[9] as *mut i32,
            args[10] as *mut u8,
        ),
        // (SubsystemName, HandleId, ObjectTypeName, ObjectName, SecurityDescriptor,
        //  PrincipalSelfSid, DesiredAccess, AuditType, Flags, ObjectTypeList,
        //  ObjectTypeListLength, GenericMapping, ObjectCreation, GrantedAccess, AccessStatus,
        //  GenerateOnClose)
        "NtAccessCheckByTypeAndAuditAlarm" => srm_access_check_audit(
            args[6] as u32,
            crate::nt_syscall_stack_arg(11) as *const u32,
            crate::nt_syscall_stack_arg(13) as *mut u32,
            crate::nt_syscall_stack_arg(14) as *mut i32,
            crate::nt_syscall_stack_arg(15) as *mut u8,
        ),
        "NtPrivilegeCheck" => {
            // (ClientToken, RequiredPrivileges: PRIVILEGE_SET*, Result: BOOLEAN*)
            // Same token model as NtAccessCheck: the caller holds every privilege, so each
            // requested one is marked used for access and the check passes.
            const PRIVILEGE_SET_HEADER_LEN: usize = 8;
            const LUID_AND_ATTRIBUTES_LEN: usize = 12;
            const LUID_LEN: usize = 8;
            const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;
            const MAX_PRIVILEGES: usize = 64;
            let set = args[1] as *mut u8;
            let result = args[2] as *mut u8;
            if set.is_null() || result.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let count =
                (unsafe { ptr::read_unaligned(set as *const u32) } as usize).min(MAX_PRIVILEGES);
            for i in 0..count {
                let attr = unsafe {
                    set.add(PRIVILEGE_SET_HEADER_LEN + i * LUID_AND_ATTRIBUTES_LEN + LUID_LEN)
                } as *mut u32;
                unsafe {
                    ptr::write_unaligned(
                        attr,
                        ptr::read_unaligned(attr) | SE_PRIVILEGE_USED_FOR_ACCESS,
                    )
                };
            }
            unsafe { *result = 1 };
            STATUS_SUCCESS
        }
        "NtManageHotPatch" => STATUS_NOT_SUPPORTED,
        "NtQueryWnfStateData" => {
            // NtQueryWnfStateData(StateName, TypeId, ExplicitScope, ChangeStamp, Buffer, BufferSize)
            let name_ptr = args[0] as *const u64;
            let stamp_ptr = args[3] as *mut u32;
            let buf_ptr = args[4] as *mut u8;
            let sz_ptr = args[5] as *mut u32;
            let state_name = if !name_ptr.is_null() {
                unsafe { ptr::read_unaligned(name_ptr) }
            } else {
                0
            };
            let cap = if !sz_ptr.is_null() {
                unsafe { *sz_ptr as usize }
            } else {
                0
            };
            let entry = with_nt(|st| st.wnf_states.get(&state_name).cloned());
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || diag_net_on() {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-wnf] NtQueryWnfStateData(name=0x{state_name:016x}, cap={cap}) -> found={}",
                    entry.is_some()
                );
            }
            if let Some((stamp, data)) = entry {
                if !stamp_ptr.is_null() {
                    unsafe { *stamp_ptr = stamp };
                }
                if !sz_ptr.is_null() {
                    unsafe { *sz_ptr = data.len() as u32 };
                }
                if buf_ptr.is_null() || cap < data.len() {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                if !data.is_empty() {
                    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf_ptr, data.len()) };
                }
            } else {
                if !stamp_ptr.is_null() {
                    unsafe { *stamp_ptr = 0 };
                }
                if !sz_ptr.is_null() {
                    unsafe { *sz_ptr = 0 };
                }
            }
            STATUS_SUCCESS
        }
        "NtUpdateWnfStateData" => {
            // NtUpdateWnfStateData(StateName, Buffer, Length, TypeId, ExplicitScope, MatchingChangeStamp, CheckStamp)
            let name_ptr = args[0] as *const u64;
            let buf_ptr = args[1] as *const u8;
            let len = (args[2] as u32) as usize;
            if !name_ptr.is_null() {
                let state_name = unsafe { ptr::read_unaligned(name_ptr) };
                let data = if !buf_ptr.is_null() && len > 0 {
                    unsafe { core::slice::from_raw_parts(buf_ptr, len.min(65536)) }.to_vec()
                } else {
                    Vec::new()
                };
                with_nt(|st| {
                    let e = st.wnf_states.entry(state_name).or_insert((0, Vec::new()));
                    e.0 = e.0.wrapping_add(1).max(1);
                    e.1 = data;
                });
            }
            STATUS_SUCCESS
        }
        "NtCreateWnfStateName" => {
            // (StateName*, NameLifetime, DataScope, PersistData, TypeId, MaximumStateSize,
            //  SecurityDescriptor): a new name with Windows' layout (version 1, lifetime,
            //  scope, unique sequence) and its XOR key; the sequence starts from the pid so
            //  names from different processes never collide.
            const WNF_STATE_KEY: u64 = 0x41C6_4E6D_A3BC_0074;
            const WNF_VERSION: u64 = 1;
            const LIFETIME_SHIFT: u32 = 4;
            const SCOPE_SHIFT: u32 = 6;
            const PERMANENT_SHIFT: u32 = 10;
            const SEQUENCE_SHIFT: u32 = 11;
            const LIFETIME_MASK: u64 = 0x3;
            const SCOPE_MASK: u64 = 0xF;
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let out = args[0] as *mut u64;
            if out.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let seq =
                (u64::from(std::process::id()) << 20) | SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let name = WNF_VERSION
                | ((args[1] & LIFETIME_MASK) << LIFETIME_SHIFT)
                | ((args[2] & SCOPE_MASK) << SCOPE_SHIFT)
                | (u64::from(args[3] & 0xFF != 0) << PERMANENT_SHIFT)
                | (seq << SEQUENCE_SHIFT);
            unsafe { ptr::write_unaligned(out, name ^ WNF_STATE_KEY) };
            STATUS_SUCCESS
        }
        "NtDeleteWnfStateName" | "NtDeleteWnfStateData" => {
            // NtDeleteWnfStateName(StateName*) / NtDeleteWnfStateData(StateName*,
            // ExplicitScope): drop the name's data. ntoskrnl!ExpWnfDeleteStateData frees the
            // data without touching the change stamp or notifying subscribers, so a later
            // query sees no data and stamp 0, as for a name never written.
            let name_ptr = args[0] as *const u64;
            if name_ptr.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let state_name = unsafe { ptr::read_unaligned(name_ptr) };
            with_nt(|st| st.wnf_states.remove(&state_name));
            STATUS_SUCCESS
        }
        "NtSetInformationKey"
        | "NtSubscribeWnfStateChange"
        | "NtUnsubscribeWnfStateChange"
        | "NtApphelpCacheControl" => STATUS_SUCCESS,
        "NtAddAtom" | "NtAddAtomEx" => {
            let out_atom = args[2] as *mut u16;
            static NEXT_ATOM: AtomicU32 = AtomicU32::new(0xC001);
            let a = (NEXT_ATOM.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
            if !out_atom.is_null() {
                unsafe { *out_atom = a.max(0xC000) };
            }
            STATUS_SUCCESS
        }
        "NtFindAtom" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtDeleteAtom" => STATUS_SUCCESS,
        "NtReadVirtualMemory" => {
            const SYS_PROCESS_VM_READV: i64 = 310;
            #[repr(C)]
            struct Iovec {
                base: *mut c_void,
                len: usize,
            }
            let proc_h = args[0];
            let base = args[1] as *mut c_void;
            let buf = args[2] as *mut c_void;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut usize;
            let target_pid = if proc_h == 0 || proc_h == u64::MAX {
                Some(unsafe { getpid() })
            } else {
                with_nt(|st| match st.handles.get(&proc_h) {
                    Some(NtObject::Process { pid, .. }) => Some(*pid as i32),
                    _ => None,
                })
            };
            if let Some(pid) = target_pid
                && !base.is_null()
                && !buf.is_null()
            {
                let local = Iovec { base: buf, len };
                let remote = Iovec { base, len };
                let n = unsafe {
                    syscall(
                        SYS_PROCESS_VM_READV,
                        pid as i64,
                        &local as *const Iovec as i64,
                        1i64,
                        &remote as *const Iovec as i64,
                        1i64,
                        0i64,
                    )
                };
                if n >= 0 {
                    if !ret.is_null() {
                        unsafe { *ret = n as usize };
                    }
                    STATUS_SUCCESS
                } else {
                    if !ret.is_null() {
                        unsafe { *ret = 0 };
                    }
                    0x8000_000Du32 as i32 // STATUS_PARTIAL_COPY
                }
            } else {
                STATUS_ACCESS_DENIED
            }
        }
        "NtWriteVirtualMemory" => {
            let base = args[1] as *mut u8;
            let buf = args[2] as *const u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut usize;
            let Some(pid) = process_handle_pid(args[0]) else {
                return STATUS_ACCESS_DENIED;
            };
            if base.is_null() || buf.is_null() {
                return STATUS_ACCESS_DENIED;
            }
            let st = write_process_memory(pid, base, buf, len);
            if !ret.is_null() {
                unsafe { *ret = if st == STATUS_SUCCESS { len } else { 0 } };
            }
            st
        }
        "NtPowerInformation" => {
            let level = args[0] as u32;
            let out = args[3] as *mut u8;
            let out_len = (args[4] as u32) as usize;
            if !out.is_null() && out_len > 0 {
                unsafe { ptr::write_bytes(out, 0, out_len) };
                if level == 11 {
                    // ProcessorInformation: array of 24-byte PROCESSOR_POWER_INFORMATION structs
                    let n = out_len / 24;
                    for i in 0..n {
                        let p = unsafe { out.add(i * 24) };
                        unsafe {
                            ptr::copy_nonoverlapping((i as u32).to_le_bytes().as_ptr(), p, 4);
                            ptr::copy_nonoverlapping(3200u32.to_le_bytes().as_ptr(), p.add(4), 4);
                            ptr::copy_nonoverlapping(3200u32.to_le_bytes().as_ptr(), p.add(8), 4);
                            ptr::copy_nonoverlapping(3200u32.to_le_bytes().as_ptr(), p.add(12), 4);
                            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(16), 4);
                            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(20), 4);
                        }
                    }
                }
            }
            STATUS_SUCCESS
        }
        "NtQueryInformationToken" => nt_query_information_token(args),
        "NtSetInformationToken" => {
            // (TokenHandle, Class, Info, Length): LSA places logon tokens in their session.
            const TOKEN_SESSION_ID: u32 = 12;
            if args[1] as u32 == TOKEN_SESSION_ID && args[2] != 0 && args[3] >= 4 {
                let session = unsafe { ptr::read_unaligned(args[2] as *const u32) };
                with_nt(|st| {
                    if let Some(NtObject::Token { data, .. }) = st.handles.get_mut(&args[0]) {
                        let mut d = (**data).clone();
                        d.session_id = session;
                        *data = Arc::new(d);
                    }
                });
            }
            STATUS_SUCCESS
        }
        "NtAdjustPrivilegesToken" => STATUS_SUCCESS,
        "NtAdjustGroupsToken" => {
            // (TokenHandle, ResetToDefault, NewState: TOKEN_GROUPS, BufferLength,
            //  PreviousState, ReturnLength): enable or disable the named groups.
            const EMPTY_TOKEN_GROUPS_LEN: u32 = 8;
            let changes = unsafe { token::group_changes(args[2] as *const u8) };
            let reset = args[1] & 0xFF != 0;
            with_nt(|st| {
                if let Some(NtObject::Token { data, .. }) = st.handles.get_mut(&args[0]) {
                    let mut d = (**data).clone();
                    d.adjust_groups(reset, &changes);
                    *data = Arc::new(d);
                }
            });
            // Previous state is reported as "no groups changed".
            if args[4] != 0 && args[3] >= u64::from(EMPTY_TOKEN_GROUPS_LEN) {
                unsafe { ptr::write_bytes(args[4] as *mut u8, 0, EMPTY_TOKEN_GROUPS_LEN as usize) };
            }
            if args[5] != 0 {
                unsafe { *(args[5] as *mut u32) = EMPTY_TOKEN_GROUPS_LEN };
            }
            STATUS_SUCCESS
        }
        "NtAllocateLocallyUniqueId" => {
            let out = args[0] as *mut u64;
            if !out.is_null() {
                unsafe { *out = NEXT_LUID.fetch_add(1, Ordering::Relaxed) };
            }
            STATUS_SUCCESS
        }
        "NtOpenDirectoryObject" | "NtCreateDirectoryObject" | "NtCreateDirectoryObjectEx" => {
            if let Some(id) = crate::runtime::kernel_service(name) {
                let st = crate::runtime::kernel_service_call(id, args);
                let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
                let low = raw.to_ascii_lowercase();
                // KnownDlls / KnownDlls32 remain virtual in gbexec; all real kernel
                // namespaces (\Sessions, \BaseNamedObjects, \Device, etc.) must return
                // the real kernel status (e.g. OBJECT_NAME_NOT_FOUND so AppContainer
                // directory creation proceeds with NtCreateDirectoryObjectEx).
                let allow_legacy =
                    name == "NtOpenDirectoryObject" && low.starts_with("\\knowndlls");
                if st >= 0 || !allow_legacy {
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-ob] kernel {name}('{raw}') -> {st:#x}"
                        );
                    }
                    return st;
                }
            }
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(std::io::stderr(), "[gbexec-ob] {name}('{raw}')");
            }
            let h = alloc_handle(NtObject::NamedDirectory(raw));
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtQueryDirectoryObject" => {
            const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
            let legacy_dir = with_nt(|st| match st.handles.get(&args[0]) {
                Some(NtObject::NamedDirectory(s)) => Some(s.clone()),
                _ => None,
            });
            if legacy_dir.is_none()
                && let Some(id) = crate::runtime::kernel_service(name)
            {
                return crate::runtime::kernel_service_call(id, args);
            }
            let Some(dir) = legacy_dir else {
                return STATUS_INVALID_HANDLE;
            };
            let context = args[5] as *mut u32;
            let ret_len = args[6] as *mut u32;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-ob] NtQueryDirectoryObject('{dir}')"
                );
            }
            unsafe {
                if !context.is_null() {
                    *context = 0;
                }
                if !ret_len.is_null() {
                    *ret_len = 0;
                }
            }
            STATUS_NO_MORE_ENTRIES
        }
        "NtCreateSymbolicLinkObject" => match crate::runtime::kernel_service(name) {
            Some(id) => {
                let st = crate::runtime::kernel_service_call(id, args);
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-ob] kernel NtCreateSymbolicLinkObject('{raw}') -> {st:#x}"
                    );
                }
                st
            }
            None => STATUS_NOT_IMPLEMENTED,
        },
        "NtOpenSymbolicLinkObject" => {
            if let Some(id) = crate::runtime::kernel_service(name) {
                let st = crate::runtime::kernel_service_call(id, args);
                if st >= 0 {
                    return st;
                }
            }
            let out_h = args[0] as *mut u64;
            let (root_h, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let root_name = with_nt(|st| match st.handles.get(&root_h) {
                Some(NtObject::NamedDirectory(s)) => s.clone(),
                _ => String::new(),
            });
            let full = if root_name.is_empty() {
                raw
            } else {
                format!("{root_name}\\{raw}")
            };
            let resolved = symlink_target(&full);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-ob] NtOpenSymbolicLinkObject('{full}') -> {resolved:x?}"
                );
            }
            if let Err(status) = resolved {
                return status;
            }
            let h = alloc_handle(NtObject::SymLink(full));
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtQuerySymbolicLinkObject" => {
            let h = args[0];
            let legacy = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::SymLink(s)) => Some(s.clone()),
                _ => None,
            });
            if legacy.is_none()
                && let Some(id) = crate::runtime::kernel_service(name)
            {
                return crate::runtime::kernel_service_call(id, args);
            }
            let out = args[1] as *mut UnicodeString;
            let ret_len = args[2] as *mut u32;
            let link_name = legacy.unwrap_or_default();
            let Ok(target) = symlink_target(&link_name) else {
                return STATUS_INVALID_HANDLE;
            };
            let units: Vec<u16> = target.encode_utf16().collect();
            let byte_len = (units.len() * 2) as u32;
            if !ret_len.is_null() {
                unsafe { *ret_len = byte_len + 2 };
            }
            if !out.is_null() {
                let u = unsafe { &mut *out };
                let max_u = (u.maximum_length as usize) / 2;
                let n = units.len().min(max_u);
                if !u.buffer.is_null() {
                    let dst = u.buffer as *mut u16;
                    for (i, &ch) in units[..n].iter().enumerate() {
                        unsafe { *dst.add(i) = ch };
                    }
                    if n < max_u {
                        unsafe { *dst.add(n) = 0 };
                    }
                }
                u.length = (n * 2) as u16;
            }
            STATUS_SUCCESS
        }
        "NtCreateUserProcess" => nt_create_user_process(args),
        "NtOpenProcess" => {
            let out_h = args[0] as *mut u64;
            let cid = args[3] as *const u64;
            let pid = if !cid.is_null() {
                let raw_cid = unsafe { *cid as u32 };
                let Some(linux_pid) = crate::runtime::linux_pid_from_win(raw_cid) else {
                    return STATUS_INVALID_PARAMETER;
                };
                linux_pid
            } else {
                unsafe { getpid() as u32 }
            };
            if pid == 0 || !Path::new(&format!("/proc/{pid}")).exists() {
                if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                    eprintln!(
                        "[gbexec-proc] pid={} NtOpenProcess(target={pid}) -> INVALID_PARAMETER",
                        std::process::id()
                    );
                }
                return STATUS_INVALID_PARAMETER;
            }
            let h = alloc_handle(NtObject::Process {
                child: Arc::new(Mutex::new(None)),
                pid,
            });
            if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                eprintln!(
                    "[gbexec-proc] pid={} NtOpenProcess(target={pid}) -> h={h:#x}",
                    std::process::id()
                );
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtQueryInformationJobObject" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtCreateJobObject" => {
            let out_h = args[0] as *mut u64;
            let h = alloc_handle(NtObject::Directory);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtAssignProcessToJobObject" | "NtSetInformationJobObject" => STATUS_SUCCESS,
        "NtGetContextThread" => {
            let h = args[0];
            let dst = args[1] as *mut u8;
            if dst.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some((tid, _)) = resolve_thread_handle_tid(h) else {
                return STATUS_INVALID_HANDLE;
            };
            let req_flags = unsafe { ptr::read_unaligned(dst.add(0x30) as *const u32) };
            get_remote_thread_ctx64(tid, dst, req_flags)
        }
        "NtSetContextThread" => {
            let h = args[0];
            let src = args[1] as *const u8;
            if src.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some((tid, _)) = resolve_thread_handle_tid(h) else {
                return STATUS_INVALID_HANDLE;
            };
            let req_flags = unsafe { ptr::read_unaligned(src.add(0x30) as *const u32) };
            set_remote_thread_ctx64(tid, src, req_flags)
        }
        "NtSetSystemInformation" | "NtQueryWnfStateNameInformation" => STATUS_SUCCESS,
        "NtQuerySecurityPolicy" => {
            if diag_net_on() || TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let pol = read_unicode_string(args[0] as *const UnicodeString).unwrap_or_default();
                let key = read_unicode_string(args[1] as *const UnicodeString).unwrap_or_default();
                let val = read_unicode_string(args[2] as *const UnicodeString).unwrap_or_default();
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtQuerySecurityPolicy(policy='{pol}', key='{key}', val='{val}') -> STATUS_NOT_FOUND"
                );
            }
            0xC000_0225u32 as i32 // STATUS_NOT_FOUND (no WDAC/AppLocker security policy configured)
        }
        "NtRaiseHardError" => {
            let err_status = args[0] as u32;
            let nparams = (args[1] as u32).min(8) as usize;
            let pmask = args[2] as u32;
            let params = args[3] as *const u64;
            let mut msg = format!(
                "[gbexec-nt] NtRaiseHardError(status={err_status:#x}, nparams={nparams}, mask={pmask:#x}"
            );
            if !params.is_null() {
                for i in 0..nparams {
                    let pv = unsafe { *params.add(i) };
                    if (pmask & (1u32.wrapping_shl(i as u32))) != 0 && pv > 0x10000 {
                        let s = read_unicode_string(pv as *const UnicodeString).unwrap_or_default();
                        msg.push_str(&format!(", p[{i}]='{s}'"));
                    } else {
                        msg.push_str(&format!(", p[{i}]={pv:#x}"));
                    }
                }
            }
            msg.push(')');
            let _ = writeln!(std::io::stderr(), "{msg}");
            if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
                let cpu_area: u64;
                unsafe {
                    core::arch::asm!("mov {}, gs:[0x1488]", out(reg) cpu_area, options(nostack, readonly));
                }
                if cpu_area > 0x10000 {
                    let esp32 = unsafe { *((cpu_area as usize + 4 + 0xC4) as *const u32) };
                    let eip32 = unsafe { *((cpu_area as usize + 4 + 0xB8) as *const u32) };
                    let mut stk = format!(
                        "[gbexec-nt] wow64 HardError eip=0x{eip32:x} esp=0x{esp32:x} stk=["
                    );
                    if esp32 > 0x10000 {
                        for k in 0..16usize {
                            let v = unsafe { *((esp32 as usize + k * 4) as *const u32) };
                            if k > 0 {
                                stk.push(',');
                            }
                            stk.push_str(&format!("0x{v:x}"));
                        }
                    }
                    stk.push(']');
                    let _ = writeln!(std::io::stderr(), "{stk}");
                }
            }
            STATUS_SUCCESS
        }
        "NtCreateThreadEx" => {
            let out_h = args[0] as *mut u64;
            let start = args[4];
            let param = args[5];
            let flags = args[6] as u32;
            let attr_list = args[10] as *const u8;
            let suspended = (flags & 1) != 0;
            if let Some((_w32_h, tid)) = crate::runtime::spawn_win32_thread(start, param, suspended)
            {
                let (done, gate) = with_nt(|st| {
                    st.thread_sync.get(&tid).cloned().unwrap_or_else(|| {
                        (
                            Arc::new((Mutex::new(None::<u32>), Condvar::new())),
                            Arc::new((Mutex::new(false), Condvar::new())),
                        )
                    })
                });
                // Populate PS_ATTRIBUTE_CLIENT_ID (0x10003) if requested by CreateRemoteThreadEx
                if !attr_list.is_null() {
                    let mut total_b = [0u8; 8];
                    unsafe { ptr::copy_nonoverlapping(attr_list, total_b.as_mut_ptr(), 8) };
                    let total_len = usize::from_le_bytes(total_b);
                    let mut off = 8usize;
                    while off + 32 <= total_len && off < 4096 {
                        let mut attr_b = [0u8; 8];
                        let mut sz_b = [0u8; 8];
                        let mut val_b = [0u8; 8];
                        unsafe {
                            ptr::copy_nonoverlapping(attr_list.add(off), attr_b.as_mut_ptr(), 8);
                            ptr::copy_nonoverlapping(attr_list.add(off + 8), sz_b.as_mut_ptr(), 8);
                            ptr::copy_nonoverlapping(
                                attr_list.add(off + 16),
                                val_b.as_mut_ptr(),
                                8,
                            );
                        }
                        let attr_id = u64::from_le_bytes(attr_b);
                        let sz = usize::from_le_bytes(sz_b);
                        let val_ptr = u64::from_le_bytes(val_b) as *mut u8;
                        const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 0x10004;
                        if attr_id == PS_ATTRIBUTE_TEB_ADDRESS && !val_ptr.is_null() && sz >= 8 {
                            // CreateRemoteThreadEx copies per-thread state into the new TEB.
                            let teb = with_nt(|st| {
                                st.thread_tebs
                                    .iter()
                                    .find(|(t, _)| *t == tid)
                                    .map(|(_, teb)| *teb)
                                    .unwrap_or(0)
                            });
                            unsafe { ptr::write_unaligned(val_ptr as *mut u64, teb) };
                        }
                        if attr_id == 0x10003 && !val_ptr.is_null() && sz >= 16 {
                            let pid = crate::runtime::current_win_pid() as u64;
                            unsafe {
                                ptr::copy_nonoverlapping(pid.to_le_bytes().as_ptr(), val_ptr, 8);
                                ptr::copy_nonoverlapping(
                                    (tid as u64).to_le_bytes().as_ptr(),
                                    val_ptr.add(8),
                                    8,
                                );
                            }
                        }
                        off += 32;
                    }
                }
                let h = alloc_handle(NtObject::Thread { tid, done, gate });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                STATUS_SUCCESS
            } else {
                STATUS_NOT_SUPPORTED
            }
        }
        "NtOpenThread" => {
            let out_h = args[0] as *mut u64;
            let cid = args[3] as *const u64;
            let tid = if !cid.is_null() {
                unsafe { *cid.add(1) as u32 }
            } else {
                crate::runtime::current_win_tid()
            };
            let (done, gate) = with_nt(|st| {
                st.thread_sync.get(&tid).cloned().unwrap_or_else(|| {
                    (
                        Arc::new((Mutex::new(None::<u32>), Condvar::new())),
                        Arc::new((Mutex::new(false), Condvar::new())),
                    )
                })
            });
            let h = alloc_handle(NtObject::Thread { tid, done, gate });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtGetNextThread" => {
            let proc_h = args[0];
            let prev_thread_h = args[1];
            let out_h = args[5] as *mut u64;
            if out_h.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let target_pid = if proc_h == 0 || proc_h == u64::MAX {
                unsafe { getpid() as u32 }
            } else {
                let Some(p) = with_nt(|st| match st.handles.get(&proc_h) {
                    Some(NtObject::Process { pid, .. }) => Some(*pid),
                    _ => None,
                }) else {
                    return STATUS_INVALID_HANDLE;
                };
                p
            };
            let prev_tid = if prev_thread_h == 0 {
                None
            } else {
                match with_nt(|st| match st.handles.get(&prev_thread_h) {
                    Some(NtObject::Thread { tid, .. }) => Some(*tid),
                    _ => None,
                }) {
                    Some(t) => Some(t),
                    None => return STATUS_INVALID_HANDLE,
                }
            };
            let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{target_pid}/task"))
                .ok()
                .map(|rd| {
                    rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
                        .map(crate::runtime::win_cid_from_linux)
                        .collect()
                })
                .unwrap_or_default();
            tids.sort_unstable();
            let next_tid = match prev_tid {
                None => tids.first().copied(),
                Some(pt) => tids.into_iter().find(|&t| t > pt),
            };
            let Some(tid) = next_tid else {
                return STATUS_NO_MORE_ENTRIES;
            };
            let (done, gate) = with_nt(|st| {
                st.thread_sync.get(&tid).cloned().unwrap_or_else(|| {
                    (
                        Arc::new((Mutex::new(None::<u32>), Condvar::new())),
                        Arc::new((Mutex::new(false), Condvar::new())),
                    )
                })
            });
            let h = alloc_handle(NtObject::Thread { tid, done, gate });
            unsafe { *out_h = h };
            STATUS_SUCCESS
        }
        // Returns TRUE when DbgPrintEx output for (ComponentId, Level) is enabled.
        "NtQueryDebugFilterState" => i32::from(dbgprint_enabled()),
        "NtResumeThread" => {
            let h = args[0];
            let prev = args[1] as *mut u32;
            let gate_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Thread { tid, gate, .. }) => Some((*tid, Arc::clone(gate))),
                _ => None,
            });
            let mut was_susp = 0u32;
            if let Some((tid, gate)) = gate_opt {
                let (lock, cvar) = &*gate;
                if let Ok(mut s) = lock.lock()
                    && *s
                {
                    was_susp = 1;
                    *s = false;
                    cvar.notify_all();
                    let my_pid = unsafe { getpid() as u32 };
                    if let Some(linux_tid) = crate::runtime::linux_pid_from_win(tid)
                        && linux_tid != my_pid
                    {
                        unsafe {
                            syscall(
                                62, /* SYS_kill */
                                linux_tid as i64,
                                18, /* SIGCONT */
                            );
                        }
                    }
                }
            }
            if !prev.is_null() {
                unsafe { *prev = was_susp };
            }
            STATUS_SUCCESS
        }
        "NtSuspendThread" => {
            let prev = args[1] as *mut u32;
            if !prev.is_null() {
                unsafe { *prev = 0 };
            }
            STATUS_SUCCESS
        }
        "NtQuerySecurityObject" => {
            let out = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let needed = args[4] as *mut u32;
            // Valid 48-byte self-relative SECURITY_DESCRIPTOR with NULL DACL (allow all, not empty deny-all):
            // +0x00 header (20B), +0x14 Owner/Group SID (28B), Dacl offset = 0 (NULL DACL).
            const SD_LEN: usize = 48;
            if !needed.is_null() {
                unsafe { *needed = SD_LEN as u32 };
            }
            if out.is_null() || len < SD_LEN {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, SD_LEN);
                *out = 1; // Revision = SECURITY_DESCRIPTOR_REVISION
                ptr::copy_nonoverlapping(0x8004u16.to_le_bytes().as_ptr(), out.add(2), 2); // SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL)
                ptr::copy_nonoverlapping(20u32.to_le_bytes().as_ptr(), out.add(4), 4); // Owner offset
                ptr::copy_nonoverlapping(20u32.to_le_bytes().as_ptr(), out.add(8), 4); // Group offset
                write_user_sid(out.add(20));
            }
            STATUS_SUCCESS
        }
        "NtSetSecurityObject" | "NtTraceEvent" | "NtSetWnfProcessNotificationEvent" => {
            STATUS_SUCCESS
        }
        "NtTraceControl" => {
            // Event tracing is the kernel's (glassbone.ko, nt_etw.c): provider registration,
            // notification events, activity ids.
            if let Some(id) = crate::runtime::kernel_service(name) {
                let status = crate::runtime::kernel_service_call(id, args);
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    trace_etw_logger_call(args, status);
                }
                return status;
            }
            // Without the kernel: EtwRegisterSecurityProvider only (LSA's audit subsystem)
            const ETW_REGISTER_SECURITY_PROVIDER: u64 = 0x18;
            if args[0] == ETW_REGISTER_SECURITY_PROVIDER {
                STATUS_SUCCESS
            } else {
                STATUS_NOT_SUPPORTED
            }
        }
        // The Plug and Play manager is the kernel's (glassbone.ko, driver_host.c).
        "NtSerializeBoot" => match crate::runtime::kernel_service(name) {
            Some(id) => crate::runtime::kernel_service_call(id, args),
            None => STATUS_NOT_IMPLEMENTED,
        },
        "NtConnectPort" => nt_connect_port(args, false),
        "NtSecureConnectPort" => nt_connect_port(args, true),
        "NtRequestWaitReplyPort" => nt_request_wait_reply_port(args),
        "NtInitializeNlsFiles" => {
            let out_base = args[0] as *mut u64;
            let out_lcid = args[1] as *mut u32;
            let wr = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
            let path = wr.map(|r| resolve_ci_path(&r.join("System32"), "locale.nls"));
            if let Some(p) = path
                && let Ok(data) = std::fs::read(&p)
                && !data.is_empty()
            {
                let aligned = (data.len() + 4095) & !4095;
                let mem = crate::runtime::alloc_low32_pages(aligned, 0, PROT_READ | PROT_WRITE)
                    .map(|p| p as *mut c_void)
                    .unwrap_or(MAP_FAILED);
                if mem != MAP_FAILED {
                    unsafe {
                        ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
                        crate::runtime::mprotect(mem, aligned, PROT_READ);
                        if !out_base.is_null() {
                            *out_base = mem as u64;
                        }
                        if !out_lcid.is_null() {
                            *out_lcid = 0x0409;
                        }
                    }
                    return STATUS_SUCCESS;
                }
            }
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtGetNlsSectionPtr" => {
            let sec_type = args[0] as u32;
            let cp = args[1] as u32;
            let out_ptr = args[3] as *mut u64;
            let out_sz = args[4] as *mut u32;
            let fname = if sec_type == 11 {
                format!("c_{cp}.nls")
            } else {
                "l_intl.nls".to_string()
            };
            let wr = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());
            let path = wr.map(|r| resolve_ci_path(&r.join("System32"), &fname));
            if let Some(p) = path
                && let Ok(data) = std::fs::read(&p)
                && !data.is_empty()
            {
                let aligned = (data.len() + 4095) & !4095;
                let mem = crate::runtime::alloc_low32_pages(aligned, 0, PROT_READ | PROT_WRITE)
                    .map(|p| p as *mut c_void)
                    .unwrap_or(MAP_FAILED);
                if mem != MAP_FAILED {
                    unsafe {
                        ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
                        crate::runtime::mprotect(mem, aligned, PROT_READ);
                        if !out_ptr.is_null() {
                            *out_ptr = mem as u64;
                        }
                        if !out_sz.is_null() {
                            *out_sz = data.len() as u32;
                        }
                    }
                    return STATUS_SUCCESS;
                }
            }
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtLoadDriver" => {
            let svc_path = read_unicode_string(args[0] as *const UnicodeString).unwrap_or_default();
            load_driver_by_service_path(&svc_path)
        }
        "NtUnloadDriver" => {
            let svc_path = read_unicode_string(args[0] as *const UnicodeString).unwrap_or_default();
            unload_driver_by_service_path(&svc_path)
        }
        "NtAlpcConnectPort" => {
            let out_port = args[0] as *mut u64;
            let name = read_unicode_string(args[1] as *const UnicodeString)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if name.contains("apiport") || name.contains("sbapiport") {
                let h = alloc_handle(NtObject::Directory);
                if !out_port.is_null() {
                    unsafe { *out_port = h };
                }
                STATUS_SUCCESS
            } else if name.contains("ntsvcs") {
                // A real services.exe owns \RPC Control\ntsvcs when it runs; the built-in
                // SCM (debt) only stands in when there is none.
                if let Some(st) = alpc::connect_port(args) {
                    return st;
                }
                let h = alloc_handle(NtObject::ScmAlpcPort {
                    iocp: Arc::new(Mutex::new(None)),
                    pending_replies: Arc::new(Mutex::new(VecDeque::new())),
                    start_sent: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                });
                if !out_port.is_null() {
                    unsafe { *out_port = h };
                }
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-scm] NtAlpcConnectPort('{name}') -> handle={h:#x}"
                    );
                }
                STATUS_SUCCESS
            } else if let Some(st) = alpc::connect_port(args) {
                st
            } else {
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || diag_net_on() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-alpc] NtAlpcConnectPort('{name}') -> NOT_FOUND"
                    );
                }
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtAlpcConnectPortEx" => {
            let out_port = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[1] as *const ObjectAttributes);
            let name = raw.to_ascii_lowercase();
            if name.contains("apiport") || name.contains("sbapiport") {
                let h = alloc_handle(NtObject::Directory);
                if !out_port.is_null() {
                    unsafe { *out_port = h };
                }
                STATUS_SUCCESS
            } else if name.contains("ntsvcs") {
                // Real services.exe first; the built-in SCM (debt) only without one.
                if let Some(st) = alpc::connect_port_ex(args) {
                    return st;
                }
                let h = alloc_handle(NtObject::ScmAlpcPort {
                    iocp: Arc::new(Mutex::new(None)),
                    pending_replies: Arc::new(Mutex::new(VecDeque::new())),
                    start_sent: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                });
                if !out_port.is_null() {
                    unsafe { *out_port = h };
                }
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-scm] NtAlpcConnectPortEx('{name}') -> handle={h:#x}"
                    );
                }
                STATUS_SUCCESS
            } else if let Some(st) = alpc::connect_port_ex(args) {
                st
            } else {
                if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || diag_net_on() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-alpc] NtAlpcConnectPortEx('{name}') -> NOT_FOUND"
                    );
                }
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtAlpcCreatePort" => alpc::create_port(args),
        "NtAlpcAcceptConnectPort" => alpc::accept_connect_port(args),
        "NtAlpcCreatePortSection" => alpc::create_port_section(args),
        "NtAlpcCreateSectionView" => alpc::create_section_view(args),
        "NtAlpcCreateSecurityContext" => alpc::create_security_context(args),
        "NtAlpcOpenSenderProcess" => alpc::open_sender_process(args),
        "NtAlpcOpenSenderThread" => alpc::open_sender_thread(args),
        "NtAlpcQueryInformationMessage" => alpc::query_information_message(args),
        "NtAlpcDeleteSecurityContext"
        | "NtAlpcRevokeSecurityContext"
        | "NtAlpcImpersonateClientOfPort"
        | "NtAlpcImpersonateClientContainerOfPort"
        | "NtAlpcCancelMessage" => STATUS_SUCCESS,
        "NtAlpcCreateResourceReserve" => {
            // NtAlpcCreateResourceReserve(PortHandle, Flags, MessageSize, ResourceId)
            static NEXT_ALPC_RES: AtomicU64 = AtomicU64::new(0x100);
            let out_id = args[3] as *mut u64;
            if !out_id.is_null() {
                let id = NEXT_ALPC_RES.fetch_add(1, Ordering::Relaxed);
                unsafe { *out_id = id };
            }
            STATUS_SUCCESS
        }
        "NtAlpcDeleteResourceReserve" => STATUS_SUCCESS,
        "NtAlpcSetInformation" => {
            // NtAlpcSetInformation(PortHandle, PortInformationClass, PortInformation, Length)
            let port_h = args[0];
            let info_class = args[1] as u32;
            let info_buf = args[2] as *const u8;
            let info_len = (args[3] as u32) as usize;
            if alpc::is_port(port_h) {
                return alpc::set_information(args);
            }
            if info_class == 2 && !info_buf.is_null() && info_len >= 16 {
                // ALPC_PORT_ASSOCIATE_COMPLETION_PORT:
                //   +0x00 PVOID CompletionKey; +0x08 HANDLE CompletionPort;
                let comp_key = unsafe { ptr::read_unaligned(info_buf as *const u64) };
                let comp_port = unsafe { ptr::read_unaligned(info_buf.add(8) as *const u64) };
                let iocp_q = lookup_iocp_handle(comp_port);
                let alpc_slot = with_nt(|st| match st.handles.get(&port_h) {
                    Some(NtObject::ScmAlpcPort { iocp, .. }) => Some(Arc::clone(iocp)),
                    _ => None,
                });
                let pair = (iocp_q, alpc_slot);
                if let (Some(q), Some(slot)) = pair
                    && let Ok(mut g) = slot.lock()
                {
                    *g = Some((q, comp_key));
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-scm] NtAlpcSetInformation(AssociateCompletionPort port={port_h:#x}, iocp={comp_port:#x}, key={comp_key:#x})"
                        );
                    }
                }
            }
            STATUS_SUCCESS
        }
        "NtAlpcQueryInformation" => alpc::query_information(args),
        "NtAlpcDisconnectPort" => alpc::disconnect_port(args),
        "NtAlpcDeleteSectionView" => alpc::delete_section_view(args),
        "NtAlpcDeletePortSection" => alpc::delete_port_section(args),
        "NtAlpcSendWaitReceivePort" => {
            let port_h = args[0];
            if alpc::is_port(port_h) {
                return alpc::send_wait_receive(args);
            }
            let send_msg = args[2] as *const u8;
            let send_attr = args[3] as *const u8;
            let recv_msg = args[4] as *mut u8;
            let buf_len_ptr = args[5] as *mut usize;
            let recv_attr = args[6] as *mut u8;
            let scm_port = with_nt(|st| match st.handles.get(&port_h) {
                Some(NtObject::ScmAlpcPort {
                    iocp,
                    pending_replies,
                    start_sent,
                }) => Some((
                    Arc::clone(iocp),
                    Arc::clone(pending_replies),
                    Arc::clone(start_sent),
                )),
                _ => None,
            });
            if let Some((iocp_slot, pending_replies, start_sent)) = scm_port {
                return handle_scm_alpc_message(
                    send_msg,
                    send_attr,
                    recv_msg,
                    buf_len_ptr,
                    recv_attr,
                    &iocp_slot,
                    &pending_replies,
                    &start_sent,
                );
            }
            if !recv_msg.is_null() {
                if !send_msg.is_null() && send_msg != recv_msg {
                    unsafe {
                        ptr::copy_nonoverlapping(send_msg, recv_msg, 40);
                        ptr::write_bytes(recv_msg.add(40), 0, 32);
                    }
                } else {
                    let api_num = unsafe { *(recv_msg.add(0x30) as *const u32) };
                    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[gbexec-nt] NtAlpcSendWaitReceivePort CSR api_num=0x{api_num:08x}"
                        );
                    }
                    // BaseSrvSxsCreateActivationContext (server 1, api 0x10..0x20):
                    // Returning STATUS_SUCCESS with an empty ActivationContextData pointer makes
                    // ntdll!RtlCreateActivationContext abort LoadLibrary (e.g. libpyrowave-shared-1.dll).
                    // Returning STATUS_SXS_SECTION_NOT_FOUND lets LdrpLoadDll continue cleanly.
                    let ret_st: u32 = if api_num == 0x0001_001e {
                        0xC000_0089 // STATUS_RESOURCE_DATA_NOT_FOUND
                    } else {
                        0
                    };
                    unsafe {
                        ptr::copy_nonoverlapping(
                            ret_st.to_le_bytes().as_ptr(),
                            recv_msg.add(0x34),
                            4,
                        )
                    };
                }
            }
            STATUS_SUCCESS
        }
        "NtCreateWaitCompletionPacket" => {
            let out_h = args[0] as *mut u64;
            let h = alloc_handle(NtObject::WaitCompletionPacket {
                target_h: None,
                iocp: None,
                apc_ctx: 0,
                associated: false,
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtAssociateWaitCompletionPacket" => {
            let pkt_h = args[0];
            let iocp_h = args[1];
            let target_h = args[2];
            let key_ctx = args[3];
            let apc_ctx = args[4];
            let io_st = args[5] as i32;
            let io_inf = args[6] as usize;
            let out_sig = args[7] as *mut u8;
            let kernel_sig =
                kernel_sync::is_kernel_handle(target_h) && kernel_sync::try_wait_single(target_h);
            let iocp_resolved = lookup_iocp_handle(iocp_h);
            let (iocp_opt, already_sig) = with_nt(|st| {
                let iocp = iocp_resolved.clone();
                let signaled = kernel_sig
                    || match st.handles.get(&target_h) {
                        Some(NtObject::Event {
                            state,
                            manual_reset,
                            shm_ptr,
                        }) => {
                            if *shm_ptr != 0 {
                                if shm_event_is_set(*shm_ptr) {
                                    if !*manual_reset {
                                        shm_event_reset(*shm_ptr);
                                    }
                                    true
                                } else {
                                    false
                                }
                            } else if let Ok(mut g) = state.0.lock() {
                                if *g {
                                    if !*manual_reset {
                                        *g = false;
                                    }
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };
                if let Some(NtObject::WaitCompletionPacket {
                    target_h: t,
                    iocp: pi,
                    apc_ctx: pa,
                    associated,
                }) = st.handles.get_mut(&pkt_h)
                {
                    *t = Some(target_h);
                    *pi = iocp.clone();
                    *pa = apc_ctx;
                    *associated = true;
                }
                if !signaled && let Some(ref q) = iocp {
                    st.event_wait_packets
                        .entry(target_h)
                        .or_default()
                        .push(WaitAssoc {
                            pkt_h,
                            iocp: q.clone(),
                            key_ctx,
                            apc_ctx,
                            status: io_st,
                            info: io_inf,
                        });
                }
                (iocp, signaled)
            });
            if !out_sig.is_null() {
                unsafe { *out_sig = u8::from(already_sig) };
            }
            if already_sig && let Some(q) = iocp_opt {
                post_iocp_and_wake(&q, (key_ctx, apc_ctx, io_st, io_inf));
            }
            STATUS_SUCCESS
        }
        "NtCancelWaitCompletionPacket" => {
            let pkt_h = args[0];
            let remove_sig = (args[1] & 0xFF) != 0;
            let (was_assoc, removed_pending_wait, iocp_opt, apc) = with_nt(|st| {
                let (tgt, iocp, apc, was_assoc) = match st.handles.get_mut(&pkt_h) {
                    Some(NtObject::WaitCompletionPacket {
                        target_h,
                        iocp,
                        apc_ctx,
                        associated,
                    }) => {
                        let wa = *associated;
                        *associated = false;
                        (target_h.take(), iocp.take(), *apc_ctx, wa)
                    }
                    _ => (None, None, 0, false),
                };
                let mut removed_wait = false;
                if let Some(th) = tgt
                    && let Some(vec) = st.event_wait_packets.get_mut(&th)
                {
                    let before = vec.len();
                    vec.retain(|a| a.pkt_h != pkt_h);
                    removed_wait = vec.len() < before;
                } else {
                    for vec in st.event_wait_packets.values_mut() {
                        let before = vec.len();
                        vec.retain(|a| a.pkt_h != pkt_h);
                        if vec.len() < before {
                            removed_wait = true;
                        }
                    }
                }
                (was_assoc || removed_wait, removed_wait, iocp, apc)
            });
            if !was_assoc {
                return 0xC000_0120u32 as i32; // STATUS_CANCELLED (not associated)
            }
            if removed_pending_wait {
                return STATUS_SUCCESS;
            }
            if remove_sig
                && let Some(IocpQueue::Local(q)) = iocp_opt
                && let Ok(mut guard) = q.0.lock()
                && let Some(pos) = guard.iter().position(|(_, a, _, _)| *a == apc)
            {
                guard.remove(pos);
                return STATUS_SUCCESS;
            }
            // Packet was already popped by a worker thread — tell ntdll!TppWait to wait
            // before freeing the TP_WAIT object!
            0x0000_0103 // STATUS_PENDING
        }
        "NtCreateWorkerFactory" => {
            let out_h = args[0] as *mut u64;
            let iocp_h = args[3];
            let start_routine = args[5];
            let start_param = args[6];
            let max_threads = (args[7] as u32).max(4);
            let iocp = with_nt(|st| match st.handles.get(&iocp_h) {
                Some(NtObject::IoCompletion { queue }) => Arc::clone(queue),
                _ => Arc::new((Mutex::new(VecDeque::new()), Condvar::new())),
            });
            let wf = Arc::new(WorkerFactoryState {
                iocp: Arc::clone(&iocp),
                start_routine,
                start_param,
                max_threads,
                spawned_threads: AtomicU32::new(0),
                pending_releases: AtomicU32::new(0),
                shutdown: AtomicBool::new(false),
            });
            with_nt(|st| {
                st.iocp_factories
                    .insert(Arc::as_ptr(&iocp) as usize, Arc::clone(&wf));
            });
            let h = alloc_handle(NtObject::WorkerFactory { wf });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtReleaseWorkerFactoryWorker" => {
            let wf_h = args[0];
            let wf_opt = with_nt(|st| match st.handles.get(&wf_h) {
                Some(NtObject::WorkerFactory { wf }) => Some(Arc::clone(wf)),
                _ => None,
            });
            if let Some(wf) = wf_opt {
                wf.pending_releases.fetch_add(1, Ordering::AcqRel);
                let (lock, cvar) = &*wf.iocp;
                if let Ok(_g) = lock.lock() {
                    cvar.notify_one();
                }
                maybe_spawn_wf_worker(&wf);
            }
            STATUS_SUCCESS
        }
        "NtWaitForWorkViaWorkerFactory" => {
            let wf_h = args[0];
            let out_pkts = args[1] as *mut u8;
            let max_cnt = (args[2] as u32).max(1) as usize;
            let out_ret = args[3] as *mut u32;
            let wf_opt = with_nt(|st| match st.handles.get(&wf_h) {
                Some(NtObject::WorkerFactory { wf }) => Some(Arc::clone(wf)),
                _ => None,
            });
            let Some(wf) = wf_opt else {
                return STATUS_INVALID_HANDLE;
            };
            run_worker_factory_deferred_work(args[4]);
            let (lock, cvar) = &*wf.iocp;
            let mut guard = lock.lock().unwrap();
            loop {
                if wf.shutdown.load(Ordering::Acquire) {
                    if !out_ret.is_null() {
                        unsafe { *out_ret = 0 };
                    }
                    return STATUS_TIMEOUT;
                }
                if !guard.is_empty() {
                    let mut n = 0usize;
                    while n < max_cnt
                        && let Some((k, a, st_v, inf)) = guard.pop_front()
                    {
                        if !out_pkts.is_null() {
                            let entry = unsafe { out_pkts.add(n * 32) };
                            unsafe {
                                ptr::write_bytes(entry, 0, 32);
                                ptr::copy_nonoverlapping(k.to_le_bytes().as_ptr(), entry, 8);
                                ptr::copy_nonoverlapping(a.to_le_bytes().as_ptr(), entry.add(8), 8);
                                ptr::copy_nonoverlapping(
                                    st_v.to_le_bytes().as_ptr(),
                                    entry.add(16),
                                    4,
                                );
                                ptr::copy_nonoverlapping(
                                    (inf as u64).to_le_bytes().as_ptr(),
                                    entry.add(24),
                                    8,
                                );
                            }
                        }
                        n += 1;
                    }
                    if !out_ret.is_null() {
                        unsafe { *out_ret = n as u32 };
                    }
                    return STATUS_SUCCESS;
                }
                if wf.pending_releases.load(Ordering::Acquire) > 0 {
                    wf.pending_releases.fetch_sub(1, Ordering::AcqRel);
                    // Return 1 zeroed mini-packet (KeyContext == 0) so TppWorkerThread
                    // jumps to its user-mode TP_POOL task queue drain path.
                    if !out_pkts.is_null() {
                        unsafe { ptr::write_bytes(out_pkts, 0, 32) };
                    }
                    if !out_ret.is_null() {
                        unsafe { *out_ret = 1 };
                    }
                    return STATUS_SUCCESS;
                }
                let (g, _) = cvar
                    .wait_timeout(guard, Duration::from_millis(250))
                    .unwrap();
                guard = g;
            }
        }
        "NtShutdownWorkerFactory" => {
            let wf_h = args[0];
            let wf_opt = with_nt(|st| match st.handles.get(&wf_h) {
                Some(NtObject::WorkerFactory { wf }) => Some(Arc::clone(wf)),
                _ => None,
            });
            if let Some(wf) = wf_opt {
                wf.shutdown.store(true, Ordering::Release);
                let (lock, cvar) = &*wf.iocp;
                if let Ok(_g) = lock.lock() {
                    cvar.notify_all();
                }
            }
            STATUS_SUCCESS
        }
        "NtCreateTimer" => {
            let out_h = args[0] as *mut u64;
            let timer_type = args[3] as u32; // 0 = NotificationTimer (manual), 1 = SynchronizationTimer (auto)
            let h = alloc_handle(NtObject::Timer {
                state: Arc::new((Mutex::new(TimerState::new()), Condvar::new())),
                manual_reset: timer_type == 0,
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtCreateTimer2" => {
            let out_h = args[0] as *mut u64;
            let attrs = args[3] as u32;
            let h = alloc_handle(NtObject::Timer {
                state: Arc::new((Mutex::new(TimerState::new()), Condvar::new())),
                manual_reset: (attrs & 0x8000_0000) == 0,
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtSetTimer" => {
            let h = args[0];
            let due_ptr = args[1] as *const i64;
            let period_ms = args[5] as i32;
            let prev_ptr = args[6] as *mut u8;
            if due_ptr.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let due_val = unsafe { *due_ptr };
            let due_inst = nt_due_time_to_instant(due_val);
            let period = (period_ms > 0).then(|| Duration::from_millis(period_ms as u64));
            let timer_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Timer { state, .. }) => Some(Arc::clone(state)),
                _ => None,
            });
            if let Some(t_arc) = timer_opt {
                let (lock, cvar) = &*t_arc;
                let mut t = lock.lock().unwrap();
                let was = t.signaled;
                t.signaled = false;
                t.due = Some(due_inst);
                t.period = period;
                if !prev_ptr.is_null() {
                    unsafe { *prev_ptr = u8::from(was) };
                }
                cvar.notify_all();
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_HANDLE
            }
        }
        "NtSetTimerEx" => {
            let h = args[0];
            let info_class = args[1] as u32;
            let info_ptr = args[2] as *const u8;
            let info_len = args[3] as u32;
            let timer_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Timer { state, .. }) => Some(Arc::clone(state)),
                _ => None,
            });
            let Some(t_arc) = timer_opt else {
                return STATUS_INVALID_HANDLE;
            };
            if info_class == 0 && !info_ptr.is_null() && info_len >= 0x28 {
                let due_val = unsafe { ptr::read_unaligned(info_ptr as *const i64) };
                let period_ms = unsafe { ptr::read_unaligned(info_ptr.add(0x20) as *const u32) };
                let prev_ptr = if info_len >= 0x30 {
                    unsafe { ptr::read_unaligned(info_ptr.add(0x28) as *const u64) as *mut u8 }
                } else {
                    ptr::null_mut()
                };
                let due_inst = nt_due_time_to_instant(due_val);
                let period = (period_ms > 0).then(|| Duration::from_millis(period_ms as u64));
                let (lock, cvar) = &*t_arc;
                let mut t = lock.lock().unwrap();
                let was = t.signaled;
                t.signaled = false;
                t.due = Some(due_inst);
                t.period = period;
                if !prev_ptr.is_null() {
                    unsafe { *prev_ptr = u8::from(was) };
                }
                cvar.notify_all();
            }
            STATUS_SUCCESS
        }
        "NtSetTimer2" => {
            let h = args[0];
            let due_ptr = args[1] as *const i64;
            let period_ptr = args[2] as *const i64;
            if due_ptr.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let due_val = unsafe { *due_ptr };
            let due_inst = nt_due_time_to_instant(due_val);
            let period = if !period_ptr.is_null() {
                let p = unsafe { *period_ptr };
                if p > 0 {
                    Some(Duration::from_nanos((p as u64).saturating_mul(100)))
                } else {
                    None
                }
            } else {
                None
            };
            let timer_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Timer { state, .. }) => Some(Arc::clone(state)),
                _ => None,
            });
            if let Some(t_arc) = timer_opt {
                let (lock, cvar) = &*t_arc;
                let mut t = lock.lock().unwrap();
                t.signaled = false;
                t.due = Some(due_inst);
                t.period = period;
                cvar.notify_all();
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_HANDLE
            }
        }
        "NtCancelTimer" | "NtCancelTimer2" => {
            let h = args[0];
            let prev_ptr = args[1] as *mut u8;
            let timer_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Timer { state, .. }) => Some(Arc::clone(state)),
                _ => None,
            });
            if let Some(t_arc) = timer_opt {
                let (lock, cvar) = &*t_arc;
                let mut t = lock.lock().unwrap();
                let was = t.signaled;
                t.due = None;
                t.period = None;
                if !prev_ptr.is_null() {
                    unsafe { *prev_ptr = u8::from(was) };
                }
                cvar.notify_all();
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_HANDLE
            }
        }
        "NtQueryTimer" => {
            let h = args[0];
            let out_ptr = args[2] as *mut u8;
            let out_len = args[3] as usize;
            let ret_len = args[4] as *mut u32;
            let timer_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Timer { state, .. }) => Some(Arc::clone(state)),
                _ => None,
            });
            if let Some(t_arc) = timer_opt {
                let (lock, _) = &*t_arc;
                let mut t = lock.lock().unwrap();
                let now = Instant::now();
                let ready = t.is_ready_now(now);
                let rem_100ns = t
                    .due
                    .map(|d| (d.saturating_duration_since(now).as_nanos() / 100) as i64)
                    .unwrap_or(0);
                if !out_ptr.is_null() && out_len >= 16 {
                    unsafe {
                        ptr::write_unaligned(out_ptr as *mut i64, rem_100ns);
                        *out_ptr.add(8) = u8::from(ready);
                    }
                }
                if !ret_len.is_null() {
                    unsafe { *ret_len = 16 };
                }
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_HANDLE
            }
        }
        "NtDCompositionGetFrameStatistics" => {
            let stats_ptr = args[0] as *mut u8;
            if !stats_ptr.is_null() {
                const FREQ: u64 = 10_000_000;
                const FRAME_TICKS: u64 = FREQ / 60; // 166_666 ticks (16.666ms)
                let now_ticks = (SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    / 100) as u64;
                let last_frame = (now_ticks / FRAME_TICKS) * FRAME_TICKS;
                let next_frame = last_frame + FRAME_TICKS;
                unsafe {
                    ptr::write_unaligned(stats_ptr as *mut u64, last_frame);
                    ptr::write_unaligned(stats_ptr.add(8) as *mut u32, 60);
                    ptr::write_unaligned(stats_ptr.add(12) as *mut u32, 1);
                    ptr::write_unaligned(stats_ptr.add(16) as *mut u64, now_ticks);
                    ptr::write_unaligned(stats_ptr.add(24) as *mut u64, FREQ);
                    ptr::write_unaligned(stats_ptr.add(32) as *mut u64, next_frame);
                }
            }
            STATUS_SUCCESS
        }
        "NtSetInformationWorkerFactory" => {
            let wf_h = args[0];
            let class = args[1] as u32;
            let info = args[2] as *const u32;
            if class == 4 && !info.is_null() && unsafe { *info } > 0 {
                let wf_opt = with_nt(|st| match st.handles.get(&wf_h) {
                    Some(NtObject::WorkerFactory { wf }) => Some(Arc::clone(wf)),
                    _ => None,
                });
                if let Some(wf) = wf_opt {
                    maybe_spawn_wf_worker(&wf);
                }
            }
            STATUS_SUCCESS
        }
        "NtWorkerFactoryWorkerReady" | "NtQueryInformationWorkerFactory" => STATUS_SUCCESS,
        "NtSetThreadExecutionState" => {
            let new_flags = args[0] as u32;
            let prev_ptr = args[1] as *mut u32;
            let tid = unsafe { syscall(SYS_GETTID) as u32 };
            let prev = with_nt(|st| {
                let entry = st.thread_exec_state.entry(tid).or_insert(0x8000_0000);
                let old = *entry;
                if (new_flags & 0x8000_0000) != 0 {
                    *entry = new_flags;
                }
                old
            });
            if !prev_ptr.is_null() {
                unsafe { ptr::write_unaligned(prev_ptr, prev) };
            }
            STATUS_SUCCESS
        }
        "NtAreMappedFilesTheSame" => {
            let addr1 = args[0];
            let addr2 = args[1];
            if addr1 == 0 || addr2 == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            let norm_mapped_path = |raw: &str| -> String {
                let s = raw.replace('/', "\\");
                let stripped = s
                    .strip_prefix("\\??\\")
                    .or_else(|| s.strip_prefix("\\\\?\\"))
                    .or_else(|| s.strip_prefix("\\Device\\HarddiskVolume1\\"))
                    .unwrap_or(&s);
                stripped.to_ascii_lowercase()
            };
            let same = with_nt(|st| {
                let find_img = |a: u64| -> Option<&str> {
                    st.image_ranges
                        .iter()
                        .find(|(base, sz, _)| a >= *base && a < base.saturating_add(*sz))
                        .map(|(_, _, p)| p.as_str())
                };
                if let (Some(p1), Some(p2)) = (find_img(addr1), find_img(addr2)) {
                    if norm_mapped_path(p1) == norm_mapped_path(p2) {
                        return true;
                    }
                    let l1 = nt_path_to_linux(0, p1);
                    let l2 = nt_path_to_linux(0, p2);
                    if l1 == l2 {
                        return true;
                    }
                    if let (Ok(m1), Ok(m2)) = (std::fs::metadata(&l1), std::fs::metadata(&l2)) {
                        return m1.dev() == m2.dev() && m1.ino() == m2.ino();
                    }
                    return false;
                }
                let find_view = |a: u64| -> Option<usize> {
                    let au = a as usize;
                    st.mapped_views
                        .iter()
                        .find(|&(&base, &len)| au >= base && au < base.saturating_add(len))
                        .map(|(&base, _)| base)
                };
                if let (Some(b1), Some(b2)) = (find_view(addr1), find_view(addr2)) {
                    return b1 == b2;
                }
                false
            });
            if same {
                STATUS_SUCCESS
            } else {
                0xC000_00D4u32 as i32 // STATUS_NOT_SAME_DEVICE
            }
        }
        _ => {
            static UNHANDLED_COUNT: AtomicU32 = AtomicU32::new(0);
            if UNHANDLED_COUNT.fetch_add(1, Ordering::Relaxed) < 64
                || TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] UNHANDLED {name} (ssn=0x{raw_ssn:04x}, a0={:#x}, a1={:#x})",
                    args[0],
                    args[1]
                );
            }
            STATUS_NOT_IMPLEMENTED
        }
    }
}

pub fn create_manual_event() -> u64 {
    alloc_handle(NtObject::Event {
        state: Arc::new((Mutex::new(false), Condvar::new())),
        manual_reset: true,
        shm_ptr: 0,
    })
}

pub fn set_event(h: u64) -> bool {
    if h == 0 {
        return false;
    }
    if kernel_sync::is_kernel_handle(h) {
        let ok = kernel_sync::set_event(h);
        fire_wait_packets(h);
        return ok;
    }
    ensure_remote_handle_imported(h);
    let (found, assocs, shm_ptr) = with_nt(|st| {
        let mut ok = false;
        let mut sp = 0usize;
        if let Some(NtObject::Event { state, shm_ptr, .. }) = st.handles.get(&h) {
            ok = true;
            sp = *shm_ptr;
            let (lock, cvar) = &**state;
            if let Ok(mut g) = lock.lock() {
                *g = true;
                cvar.notify_all();
            }
        }
        (ok, st.event_wait_packets.remove(&h).unwrap_or_default(), sp)
    });
    if shm_ptr != 0 {
        shm_event_set(shm_ptr);
    }
    for a in assocs {
        post_iocp_and_wake(&a.iocp, (a.key_ctx, a.apc_ctx, a.status, a.info));
    }
    found
}

pub fn reset_event(h: u64) -> bool {
    if h == 0 {
        return false;
    }
    if kernel_sync::is_kernel_handle(h) {
        return kernel_sync::reset_event(h);
    }
    ensure_remote_handle_imported(h);
    with_nt(|st| {
        if let Some(NtObject::Event { state, shm_ptr, .. }) = st.handles.get(&h) {
            if *shm_ptr != 0 {
                shm_event_reset(*shm_ptr);
            }
            let (lock, _) = &**state;
            if let Ok(mut g) = lock.lock() {
                *g = false;
            }
            true
        } else {
            false
        }
    })
}

pub fn close_event(h: u64) -> bool {
    if h == 0 {
        return false;
    }
    with_nt(|st| {
        st.event_wait_packets.remove(&h);
        st.handles.remove(&h).is_some()
    })
}

pub fn wait_multiple_events(handles: &[u64], wait_all: bool, timeout_ms: u32) -> u32 {
    if handles.is_empty() {
        return 0xFFFF_FFFF;
    }
    let mut rel_100ns: i64 = -(timeout_ms as i64) * 10_000;
    let timeout_ptr = if timeout_ms == u32::MAX {
        0u64
    } else {
        (&mut rel_100ns as *mut i64) as u64
    };
    let args = [
        handles.len() as u64,
        handles.as_ptr() as u64,
        u64::from(!wait_all), // WaitType: 0 = WaitAll, 1 = WaitAny
        0,                    // Alertable
        timeout_ptr,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let st = nt_wait_for_multiple_objects(&args);
    if st == STATUS_TIMEOUT {
        0x0000_0102 // WAIT_TIMEOUT
    } else if st >= 0 {
        st as u32
    } else {
        0xFFFF_FFFF // WAIT_FAILED
    }
}

pub fn post_socket_iocp(sock: u64, ovl_ptr: u64, status: i32, bytes: usize, sync_success: bool) {
    if ovl_ptr == 0 {
        return;
    }
    let info = with_nt(|st| {
        let iocp = st.file_iocps.get(&sock).cloned()?;
        let modes = st.file_iocp_modes.get(&sock).copied().unwrap_or(0);
        Some((iocp, modes))
    });
    if let Some(((q, key), modes)) = info {
        if sync_success && (modes & 1) != 0 {
            return; // FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
        }
        post_iocp_and_wake(&q, (key, ovl_ptr, status, bytes));
    }
}

/* ---------------- Kernel Driver Bridge (NtLoadDriver / /dev/glassbone) ---------------- */

fn decode_utf16le_bytes(data: &[u8]) -> String {
    let mut units = Vec::with_capacity(data.len() / 2);
    for chunk in data.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(core::iter::once(0u16)) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn normalize_service_reg_key(raw_path: &str) -> (String, String) {
    let trimmed = raw_path.trim().trim_end_matches('\\');
    let svc_name = trimmed.rsplit('\\').next().unwrap_or(trimmed).to_string();
    let lower = trimmed.to_ascii_lowercase();
    let key = if lower.starts_with("\\registry\\") {
        lower.replace("\\controlset001\\", "\\currentcontrolset\\")
    } else {
        format!(
            "\\registry\\machine\\system\\currentcontrolset\\services\\{}",
            svc_name.to_ascii_lowercase()
        )
    };
    (key, svc_name)
}

fn read_reg_value_raw(key_lower: &str, val_lower: &str) -> Option<(u32, Vec<u8>)> {
    with_nt(|st| {
        sync_persisted_user_reg(st);
        let p = key_lower.trim_end_matches('\\').to_string();
        let v = val_lower.to_string();
        if let Some(found) = st.persisted_reg.get(&p, &v) {
            return Some(found.clone());
        }
        if let Some(found) = st.reg_values.get(&(p.clone(), v.clone())) {
            return Some(found.clone());
        }
        if let Some((hive, nk)) = resolve_hive_key(st, &p) {
            return hive.query_value(nk, &v);
        }
        None
    })
}

fn read_reg_string(key_lower: &str, val_lower: &str) -> Option<String> {
    let (_, data) = read_reg_value_raw(key_lower, val_lower)?;
    let s = decode_utf16le_bytes(&data);
    if s.is_empty() { None } else { Some(s) }
}

/// Used only when the registry has no usable value (en-US).
const FALLBACK_LANGID: u16 = 0x0409;

/// A LANGID from `Control\Nls\Language` (hex string such as "0809"), as the kernel reads it.
fn nls_language_id(value: &str) -> u16 {
    const NLS_LANGUAGE_KEY: &str =
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\language";
    read_reg_string(NLS_LANGUAGE_KEY, value)
        .and_then(|s| u16::from_str_radix(s.trim(), 16).ok())
        .unwrap_or(FALLBACK_LANGID)
}

/// The system locale (`Control\Nls\Locale` default value) or the user's locale
/// (`Control Panel\International\Locale`), both hex LCID strings.
fn default_locale_id(user: bool) -> u32 {
    const SYSTEM_LOCALE_KEY: &str =
        "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\locale";
    const USER_LOCALE_KEY: &str = "\\registry\\user\\.default\\control panel\\international";
    let raw = if user {
        read_reg_string(USER_LOCALE_KEY, "locale")
    } else {
        read_reg_string(SYSTEM_LOCALE_KEY, "")
    };
    raw.and_then(|s| u32::from_str_radix(s.trim(), 16).ok())
        .unwrap_or(u32::from(FALLBACK_LANGID))
}

fn read_reg_dword(key_lower: &str, val_lower: &str) -> Option<u32> {
    let (_, data) = read_reg_value_raw(key_lower, val_lower)?;
    if data.len() >= 4 {
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    } else {
        None
    }
}

fn expand_driver_image_path(image_path: &str, svc_name: &str) -> PathBuf {
    let mut s = image_path.trim().trim_matches('"').to_string();
    // Expand %SystemRoot% / %windir% case-insensitively
    let lower = s.to_ascii_lowercase();
    if let Some(idx) = lower.find("%systemroot%") {
        s.replace_range(idx..idx + 12, "C:\\Windows");
    } else if let Some(idx) = lower.find("%windir%") {
        s.replace_range(idx..idx + 8, "C:\\Windows");
    }
    let low2 = s.to_ascii_lowercase();
    if low2.starts_with("system32\\") || low2.starts_with("system32/") {
        s = format!("C:\\Windows\\{s}");
    }
    let cand = nt_path_to_linux(0, &s);
    if cand.is_file() {
        return cand;
    }
    if let Some(wr) = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone()) {
        let fallback = resolve_ci_path(&wr, &format!("System32\\drivers\\{svc_name}.sys"));
        if fallback.is_file() {
            return fallback;
        }
    }
    cand
}

fn scmd_rpc_at(
    sock_path: &str,
    op: u16,
    flags: u32,
    name: &str,
    payload: &[u8],
    ioctl_code: u32,
    out_len: u32,
) -> Option<(GbScmdRespHeader, String, Vec<u8>)> {
    let mut stream = UnixStream::connect(sock_path).ok()?;
    if op != GB_SCMD_OP_DEVICE_IOCTL {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let hdr = GbScmdReqHeader {
        magic: GB_SCMD_MAGIC,
        version: GB_SCMD_VERSION,
        op,
        flags,
        name_len: name.len() as u32,
        payload_len: payload.len() as u32,
        ioctl_code,
        out_len,
    };
    stream.write_all(&hdr.to_le_bytes()).ok()?;
    if !name.is_empty() {
        stream.write_all(name.as_bytes()).ok()?;
    }
    if !payload.is_empty() {
        stream.write_all(payload).ok()?;
    }
    stream.flush().ok()?;

    let mut rbuf = [0u8; GbScmdRespHeader::SIZE];
    stream.read_exact(&mut rbuf).ok()?;
    let resp = GbScmdRespHeader::from_le_bytes(&rbuf);
    if resp.magic != GB_SCMD_MAGIC {
        return None;
    }
    let dev_len = (resp.dev_name_len as usize).min(GLASSBONE_MAX_NAME);
    let mut dev_bytes = vec![0u8; dev_len];
    if dev_len > 0 {
        stream.read_exact(&mut dev_bytes).ok()?;
    }
    let out_bytes_len = (resp.out_bytes as usize).min(GLASSBONE_MAX_IOCTL_BUF);
    let mut out_bytes = vec![0u8; out_bytes_len];
    if out_bytes_len > 0 {
        stream.read_exact(&mut out_bytes).ok()?;
    }
    let dev_name = String::from_utf8_lossy(&dev_bytes).into_owned();
    Some((resp, dev_name, out_bytes))
}

fn scmd_rpc_flags(
    op: u16,
    flags: u32,
    name: &str,
    payload: &[u8],
    ioctl_code: u32,
    out_len: u32,
) -> Option<(GbScmdRespHeader, String, Vec<u8>)> {
    let sock = std::env::var("GLASSBONE_SCMD_SOCK")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GLASSBONE_SCMD_SOCK_PATH.to_string());
    scmd_rpc_at(&sock, op, flags, name, payload, ioctl_code, out_len)
}

fn scmd_rpc(
    op: u16,
    name: &str,
    payload: &[u8],
    ioctl_code: u32,
    out_len: u32,
) -> Option<(GbScmdRespHeader, String, Vec<u8>)> {
    scmd_rpc_flags(op, 0, name, payload, ioctl_code, out_len)
}

fn map_load_driver_errno(errno: i32, nt_status: i32) -> i32 {
    const STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061u32 as i32;
    const STATUS_INVALID_IMAGE_FORMAT: i32 = 0xC000_007Bu32 as i32;
    const STATUS_IMAGE_ALREADY_LOADED: i32 = 0xC000_010Eu32 as i32;
    match errno {
        17 /* EEXIST */ => STATUS_IMAGE_ALREADY_LOADED,
        1 /* EPERM */ | 13 /* EACCES */ => STATUS_PRIVILEGE_NOT_HELD,
        8 /* ENOEXEC */ | 22 /* EINVAL */ => STATUS_INVALID_IMAGE_FORMAT,
        5 /* EIO */ if nt_status != 0 => nt_status,
        _ => STATUS_UNSUCCESSFUL,
    }
}

fn load_driver_by_service_path(service_reg_path: &str) -> i32 {
    const STATUS_INVALID_IMAGE_FORMAT: i32 = 0xC000_007Bu32 as i32;

    if service_reg_path.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let (key_lower, svc_name) = normalize_service_reg_key(service_reg_path);
    if svc_name.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let image_path = read_reg_string(&key_lower, "imagepath")
        .or_else(|| {
            with_nt(|st| {
                st.scm_services
                    .get(&svc_name.to_ascii_lowercase())
                    .map(|e| e.image_path.clone())
            })
        })
        .unwrap_or_else(|| format!("\\SystemRoot\\System32\\drivers\\{svc_name}.sys"));
    let linux_path = expand_driver_image_path(&image_path, &svc_name);
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-drv] NtLoadDriver('{service_reg_path}' -> svc='{svc_name}', image='{image_path}' -> '{}')",
            linux_path.display()
        );
    }
    let Ok(raw) = std::fs::read(&linux_path) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if raw.is_empty() || raw.len() > glassbone_uapi::GLASSBONE_MAX_IMAGE_SZ {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    let fd = GB_FD.load(Ordering::Acquire);
    let (direct_errno, direct_nt_status) = if fd >= 0 {
        let mut req = GbLoadDriver {
            name: [0u8; GLASSBONE_MAX_NAME],
            image_ptr: raw.as_ptr() as u64,
            image_size: raw.len() as u32,
            flags: 0,
            nt_status: 0,
            driver_id: 0,
            device_name: [0u8; GLASSBONE_MAX_NAME],
        };
        copy_str_to_fixed(&mut req.name, &svc_name);
        let rc = unsafe { ioctl(fd, GLASSBONE_IOC_LOAD_DRIVER, &mut req) };
        if rc == 0 {
            let dev = fixed_bytes_to_str(&req.device_name);
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-drv] loaded PE64 driver '{svc_name}' into glassbone.ko (id={}, device='{dev}', status={:#x})",
                req.driver_id,
                req.nt_status as u32
            );
            return req.nt_status;
        }
        (
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            req.nt_status,
        )
    } else {
        (1 /* EPERM */, 0)
    };

    // Unprivileged callers delegate to the privileged SCM driver-loader daemon (gbscmd),
    // mirroring Windows' services.exe (NT AUTHORITY\SYSTEM) boundary.
    if matches!(direct_errno, 1 | 13)
        && let Ok(abs_path) = fs_canonical_or_abs(&linux_path)
        && let Some((resp, dev, _)) =
            scmd_rpc(GB_SCMD_OP_LOAD_DRIVER, &svc_name, abs_path.as_bytes(), 0, 0)
    {
        if resp.errno == 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-drv] loaded PE64 driver '{svc_name}' via gbscmd (id={}, device='{dev}', status={:#x})",
                resp.driver_id,
                resp.nt_status as u32
            );
            return resp.nt_status;
        }
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-drv] gbscmd LOAD_DRIVER('{svc_name}', {}B from '{}') failed errno={} nt_status={:#x}",
            raw.len(),
            linux_path.display(),
            resp.errno,
            resp.nt_status as u32
        );
        return map_load_driver_errno(resp.errno, resp.nt_status);
    }

    let _ = writeln!(
        std::io::stderr(),
        "[gbexec-drv] GLASSBONE_IOC_LOAD_DRIVER('{svc_name}', {}B from '{}') failed errno={direct_errno} nt_status={:#x}",
        raw.len(),
        linux_path.display(),
        direct_nt_status as u32
    );
    map_load_driver_errno(direct_errno, direct_nt_status)
}

fn fs_canonical_or_abs(p: &Path) -> std::io::Result<String> {
    if p.is_absolute() {
        Ok(p.to_string_lossy().into_owned())
    } else {
        Ok(std::env::current_dir()?
            .join(p)
            .to_string_lossy()
            .into_owned())
    }
}

fn unload_driver_by_service_path(service_reg_path: &str) -> i32 {
    const STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061u32 as i32;
    if service_reg_path.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let (_, svc_name) = normalize_service_reg_key(service_reg_path);
    if svc_name.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let fd = GB_FD.load(Ordering::Acquire);
    let direct_errno = if fd >= 0 {
        let mut req = GbUnloadDriver {
            name: [0u8; GLASSBONE_MAX_NAME],
        };
        copy_str_to_fixed(&mut req.name, &svc_name);
        let rc = unsafe { ioctl(fd, GLASSBONE_IOC_UNLOAD_DRIVER, &req) };
        if rc == 0 {
            return STATUS_SUCCESS;
        }
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        1 /* EPERM */
    };
    if matches!(direct_errno, 1 | 13)
        && let Some((resp, _, _)) = scmd_rpc(GB_SCMD_OP_UNLOAD_DRIVER, &svc_name, &[], 0, 0)
    {
        return match resp.errno {
            0 => STATUS_SUCCESS,
            2 /* ENOENT */ => STATUS_OBJECT_NAME_NOT_FOUND,
            1 | 13 => STATUS_PRIVILEGE_NOT_HELD,
            _ => STATUS_UNSUCCESSFUL,
        };
    }
    match direct_errno {
        2 /* ENOENT */ => STATUS_OBJECT_NAME_NOT_FOUND,
        1 | 13 => STATUS_PRIVILEGE_NOT_HELD,
        _ => STATUS_UNSUCCESSFUL,
    }
}

fn extract_nt_device_leaf(raw_name: &str) -> Option<&str> {
    let s = raw_name.trim().trim_end_matches('\\');
    for pfx in [
        "\\Device\\",
        "\\??\\",
        "\\\\.\\",
        "\\DosDevices\\",
        "\\Global??\\",
    ] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(s, pfx)
            && !rest.is_empty()
        {
            // Skip drive letters (`C:\...`) and pipes (`PIPE\...`) and sub-paths with backslashes
            if (rest.len() >= 2 && rest.as_bytes()[1] == b':')
                || strip_prefix_ignore_ascii_case(rest, "pipe").is_some()
                || strip_prefix_ignore_ascii_case(rest, "namedpipe").is_some()
                || strip_prefix_ignore_ascii_case(rest, "harddiskvolume").is_some()
                || rest.contains('\\')
            {
                return None;
            }
            return Some(rest);
        }
    }
    None
}

fn find_glassbone_driver_device(raw_name: &str) -> Option<String> {
    let leaf = extract_nt_device_leaf(raw_name)?;
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let empty_info = GbDriverInfo {
        driver_id: 0,
        image_size: 0,
        image_base: 0,
        entry_point: 0,
        alloc_count: 0,
        flags: 0,
        name: [0u8; GLASSBONE_MAX_NAME],
        device_name: [0u8; GLASSBONE_MAX_NAME],
    };
    let mut list = GbListDrivers {
        count: glassbone_uapi::GLASSBONE_MAX_DRIVERS as u32,
        reserved: 0,
        drivers: [empty_info; glassbone_uapi::GLASSBONE_MAX_DRIVERS],
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_LIST_DRIVERS, &mut list) };
    if rc != 0 {
        return None;
    }
    let n = (list.count as usize).min(glassbone_uapi::GLASSBONE_MAX_DRIVERS);
    let wanted_full = format!("\\Device\\{leaf}");
    for drv in &list.drivers[..n] {
        let dev = fixed_bytes_to_str(&drv.device_name);
        if dev.is_empty() {
            continue;
        }
        let dev_leaf = dev.rsplit('\\').next().unwrap_or(dev);
        if dev.eq_ignore_ascii_case(&wanted_full)
            || dev.eq_ignore_ascii_case(raw_name)
            || dev_leaf.eq_ignore_ascii_case(leaf)
        {
            return Some(dev.to_string());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn invoke_glassbone_driver_irp(
    device_name: &str,
    irp_op: u32,
    file_id: u32,
    ioctl_code: u32,
    in_buf: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_len: usize,
) -> (i32, usize) {
    const STATUS_DEVICE_DOES_NOT_EXIST: i32 = 0xC000_00C0u32 as i32;
    let fd = GB_FD.load(Ordering::Acquire);
    let clamped_in = in_len.min(GLASSBONE_MAX_IOCTL_BUF);
    let clamped_out = out_len.min(GLASSBONE_MAX_IOCTL_BUF);
    let packed_flags = gb_irp_pack_flags(irp_op, file_id);
    let direct_errno = if fd >= 0 {
        let mut req = GbDeviceIoctl {
            device_name: [0u8; GLASSBONE_MAX_NAME],
            ioctl_code,
            in_len: clamped_in as u32,
            in_ptr: if clamped_in > 0 && !in_buf.is_null() {
                in_buf as u64
            } else {
                0
            },
            out_len: clamped_out as u32,
            bytes_returned: 0,
            out_ptr: if clamped_out > 0 && !out_buf.is_null() {
                out_buf as u64
            } else {
                0
            },
            nt_status: 0,
            reserved: packed_flags,
        };
        copy_str_to_fixed(&mut req.device_name, device_name);
        let rc = unsafe { ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &mut req) };
        if rc == 0 {
            return (req.nt_status, req.bytes_returned as usize);
        }
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        1 /* EPERM */
    };

    if matches!(direct_errno, 1 | 13) {
        let in_slice = if clamped_in > 0 && !in_buf.is_null() {
            unsafe { core::slice::from_raw_parts(in_buf, clamped_in) }
        } else {
            &[]
        };
        if let Some((resp, _, out_bytes)) = scmd_rpc_flags(
            GB_SCMD_OP_DEVICE_IOCTL,
            packed_flags,
            device_name,
            in_slice,
            ioctl_code,
            clamped_out as u32,
        ) {
            if resp.errno == 0 {
                let n = out_bytes.len().min(clamped_out);
                if n > 0 && !out_buf.is_null() {
                    unsafe { ptr::copy_nonoverlapping(out_bytes.as_ptr(), out_buf, n) };
                }
                let info = if resp.driver_id != 0 {
                    resp.driver_id as usize
                } else {
                    n
                };
                return (resp.nt_status, info);
            }
            let st = match resp.errno {
                2 /* ENOENT */ => STATUS_DEVICE_DOES_NOT_EXIST,
                1 | 13 => STATUS_ACCESS_DENIED,
                95 /* EOPNOTSUPP */ => STATUS_NOT_SUPPORTED,
                _ => STATUS_UNSUCCESSFUL,
            };
            return (st, 0);
        }
    }

    let st = match direct_errno {
        2 /* ENOENT */ => STATUS_DEVICE_DOES_NOT_EXIST,
        1 | 13 => STATUS_ACCESS_DENIED,
        95 /* EOPNOTSUPP */ => STATUS_NOT_SUPPORTED,
        _ => STATUS_UNSUCCESSFUL,
    };
    (st, 0)
}

/* ---------------- Clean-Room Windows SCM ALPC Boundary (\RPC Control\ntsvcs) ---------------- */

fn persist_scm_service_to_registry(entry: &ScmServiceEntry) {
    let key = format!(
        "\\registry\\machine\\system\\currentcontrolset\\services\\{}",
        entry.name.to_ascii_lowercase()
    );
    let parent = "\\registry\\machine\\system\\currentcontrolset\\services".to_string();
    let img_bytes = encode_utf16le_nul(&entry.image_path);
    let disp_bytes = encode_utf16le_nul(&entry.display_name);
    with_nt(|st| {
        sync_persisted_user_reg(st);
        let subs = st.reg_subkeys.entry(parent).or_default();
        if !subs.iter().any(|s| s.eq_ignore_ascii_case(&entry.name)) {
            subs.push(entry.name.clone());
        }
        let pairs: [(&str, u32, Vec<u8>); 4] = [
            ("imagepath", 2, img_bytes),
            ("displayname", 1, disp_bytes),
            ("type", 4, entry.service_type.to_le_bytes().to_vec()),
            ("start", 4, entry.start_type.to_le_bytes().to_vec()),
        ];
        for (vname, vty, vdata) in pairs {
            persist_reg_set(st, &key, vname, vty, &vdata);
            st.reg_values
                .insert((key.clone(), vname.to_string()), (vty, vdata));
        }
    });
}

fn scm_service_state_path(svc_name: &str) -> PathBuf {
    let clean: String = svc_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    PathBuf::from(format!("/tmp/gb_scm_svc_{clean}.state"))
}

fn write_scm_service_state(svc_name: &str, pid: u32, state: u32) {
    let _ = std::fs::write(scm_service_state_path(svc_name), format!("{pid} {state}\n"));
}

fn clear_scm_service_state(svc_name: &str) {
    let _ = std::fs::remove_file(scm_service_state_path(svc_name));
}

fn pid_is_alive_non_zombie(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(rparen) = stat.rfind(')') else {
        return false;
    };
    let state_ch = stat[rparen + 1..].trim_start().chars().next();
    !matches!(state_ch, None | Some('Z' | 'X' | 'x'))
}

fn is_glassbone_driver_loaded(svc_name: &str) -> bool {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return false;
    }
    let empty_info = GbDriverInfo {
        driver_id: 0,
        image_size: 0,
        image_base: 0,
        entry_point: 0,
        alloc_count: 0,
        flags: 0,
        name: [0u8; GLASSBONE_MAX_NAME],
        device_name: [0u8; GLASSBONE_MAX_NAME],
    };
    let mut list = GbListDrivers {
        count: glassbone_uapi::GLASSBONE_MAX_DRIVERS as u32,
        reserved: 0,
        drivers: [empty_info; glassbone_uapi::GLASSBONE_MAX_DRIVERS],
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_LIST_DRIVERS, &mut list) };
    if rc != 0 {
        return false;
    }
    let n = (list.count as usize).min(glassbone_uapi::GLASSBONE_MAX_DRIVERS);
    for drv in &list.drivers[..n] {
        let name = fixed_bytes_to_str(&drv.name);
        if name.eq_ignore_ascii_case(svc_name) {
            return true;
        }
    }
    false
}

fn refresh_live_scm_service_state(entry: &mut ScmServiceEntry) {
    if (entry.service_type & 0x03) != 0 {
        if is_glassbone_driver_loaded(&entry.name) {
            entry.current_state = 4; // SERVICE_RUNNING
        } else {
            entry.current_state = 1; // SERVICE_STOPPED
        }
        return;
    }
    let path = scm_service_state_path(&entry.name);
    if let Ok(text) = std::fs::read_to_string(&path) {
        let mut parts = text.split_whitespace();
        if let (Some(pid_s), Some(st_s)) = (parts.next(), parts.next())
            && let (Ok(pid), Ok(state)) = (pid_s.parse::<u32>(), st_s.parse::<u32>())
        {
            if pid_is_alive_non_zombie(pid) {
                entry.pid = Some(pid);
                entry.current_state = state;
                return;
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    if let Some(pid) = entry.pid
        && !pid_is_alive_non_zombie(pid)
    {
        entry.pid = None;
        entry.current_state = 1;
    }
}

fn lookup_or_load_scm_service(svc_name: &str) -> Option<ScmServiceEntry> {
    let lower = svc_name.to_ascii_lowercase();
    if let Some(mut existing) = with_nt(|st| st.scm_services.get(&lower).cloned()) {
        refresh_live_scm_service_state(&mut existing);
        with_nt(|st| {
            st.scm_services.insert(lower, existing.clone());
        });
        return Some(existing);
    }
    let key = format!("\\registry\\machine\\system\\currentcontrolset\\services\\{lower}");
    let image_path = read_reg_string(&key, "imagepath")?;
    let display_name = read_reg_string(&key, "displayname").unwrap_or_else(|| svc_name.to_string());
    let service_type = read_reg_dword(&key, "type").unwrap_or(0x10);
    let start_type = read_reg_dword(&key, "start").unwrap_or(3);
    let mut entry = ScmServiceEntry {
        name: svc_name.to_string(),
        display_name,
        image_path,
        service_type,
        start_type,
        current_state: 1, // SERVICE_STOPPED
        pid: None,
    };
    refresh_live_scm_service_state(&mut entry);
    with_nt(|st| {
        st.scm_services.insert(lower, entry.clone());
    });
    Some(entry)
}

fn alloc_scm_ctx_handle(kind: ScmHandleKind) -> [u8; 20] {
    let id = with_nt(|st| {
        let id = st.scm_next_id.max(1);
        st.scm_next_id = id.wrapping_add(1).max(1);
        st.scm_handles.insert(id, kind);
        id
    });
    let mut h = [0u8; 20];
    // Context handle UUID: deterministic non-zero tag + 4-byte handle ID
    h[4..8].copy_from_slice(&id.to_le_bytes());
    h[8..12].copy_from_slice(&0x5343_4D31u32.to_le_bytes()); // "SCM1"
    h[12..16].copy_from_slice(&0x4742_4E54u32.to_le_bytes()); // "GBNT"
    h
}

fn parse_scm_ctx_handle(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 20 {
        return None;
    }
    let id = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if id == 0 { None } else { Some(id) }
}

fn ndr_read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    *off = (*off + 3) & !3;
    if *off + 4 > buf.len() {
        return None;
    }
    let v = u32::from_le_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
    *off += 4;
    Some(v)
}

fn ndr_read_conformant_wstr(buf: &[u8], off: &mut usize) -> Option<String> {
    let _max_cnt = ndr_read_u32(buf, off)?;
    let _offset = ndr_read_u32(buf, off)?;
    let actual_cnt = ndr_read_u32(buf, off)? as usize;
    let byte_len = actual_cnt.checked_mul(2)?;
    if *off + byte_len > buf.len() {
        return None;
    }
    let s = decode_utf16le_bytes(&buf[*off..*off + byte_len]);
    *off += byte_len;
    *off = (*off + 3) & !3;
    Some(s)
}

fn ndr_read_unique_wstr(buf: &[u8], off: &mut usize) -> Option<Option<String>> {
    let referent = ndr_read_u32(buf, off)?;
    if referent == 0 {
        return Some(None);
    }
    Some(Some(ndr_read_conformant_wstr(buf, off)?))
}

fn ndr_read_conformant_astr(buf: &[u8], off: &mut usize) -> Option<String> {
    let _max_cnt = ndr_read_u32(buf, off)?;
    let _offset = ndr_read_u32(buf, off)?;
    let actual_cnt = ndr_read_u32(buf, off)? as usize;
    if *off + actual_cnt > buf.len() {
        return None;
    }
    let raw = &buf[*off..*off + actual_cnt];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..end]).into_owned();
    *off += actual_cnt;
    *off = (*off + 3) & !3;
    Some(s)
}

fn ndr_read_unique_astr(buf: &[u8], off: &mut usize) -> Option<Option<String>> {
    let referent = ndr_read_u32(buf, off)?;
    if referent == 0 {
        return Some(None);
    }
    Some(Some(ndr_read_conformant_astr(buf, off)?))
}

fn ndr_skip_unique_bytes(buf: &[u8], off: &mut usize) -> Option<()> {
    let referent = ndr_read_u32(buf, off)?;
    if referent == 0 {
        return Some(());
    }
    let max_cnt = ndr_read_u32(buf, off)? as usize;
    if *off + max_cnt > buf.len() {
        return None;
    }
    *off += max_cnt;
    *off = (*off + 3) & !3;
    Some(())
}

fn ndr_write_conformant_wstr(out: &mut Vec<u8>, s: &str) {
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let cnt = units.len() as u32;
    out.extend_from_slice(&cnt.to_le_bytes()); // MaxCount
    out.extend_from_slice(&0u32.to_le_bytes()); // Offset
    out.extend_from_slice(&cnt.to_le_bytes()); // ActualCount
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    while (out.len() & 3) != 0 {
        out.push(0);
    }
}

fn open_builtin_scm_control_pipe(pipe_name: &str) -> Option<File> {
    let (client, mut server) = UnixStream::pair().ok()?;
    let svc_name = std::env::var("GLASSBONE_SCM_SERVICE_NAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            MAIN_EXE_PATH
                .lock()
                .ok()
                .and_then(|p| {
                    Path::new(p.as_str())
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| "Service".to_string())
        });
    let pipe_owned = pipe_name.to_string();
    let trace = TRACE_SYSCALLS.load(Ordering::Relaxed) != 0;
    if trace {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-scm] opened built-in SCM control pipe '{pipe_owned}' for service '{svc_name}'"
        );
    }
    let _ = std::thread::Builder::new()
        .name("gb-scm-ctrl-pipe".into())
        .spawn(move || {
            // Wait for initial handshake bytes (PID DWORD from sechost.dll!ScConnectControlPipe),
            // then send a SERVICE_CONTROL_START_OWN packet containing the service name.
            let _ = server.set_read_timeout(Some(Duration::from_millis(250)));
            let mut hs = [0u8; 64];
            if let Ok(n) = server.read(&mut hs)
                && n > 0
                && trace
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-scm] ctrl-pipe '{pipe_owned}' rx {n}B: {:02x?}",
                    &hs[..n.min(16)]
                );
            }
            // Build Windows CTRL_MSG_HEADER + UTF-16LE service name for SERVICE_CONTROL_START_OWN
            let name_u16: Vec<u16> = svc_name.encode_utf16().chain(core::iter::once(0)).collect();
            let name_bytes = name_u16.len() * 2;
            let hdr_len = 0x20usize;
            let total_len = (hdr_len + name_bytes + 3) & !3;
            let mut pkt = vec![0u8; total_len];
            pkt[0x00..0x04].copy_from_slice(&(total_len as u32).to_le_bytes()); // Count
            pkt[0x04..0x08].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // OpCode = START_OWN
            pkt[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes()); // NumCmdArgs
            pkt[0x0C..0x10].copy_from_slice(&(hdr_len as u32).to_le_bytes()); // ServiceNameOffset
            pkt[0x10..0x14].copy_from_slice(&(hdr_len as u32).to_le_bytes()); // ArgvOffset
            pkt[0x18..0x20].copy_from_slice(&0x0000_0001u64.to_le_bytes()); // hServiceStatus
            for (i, u) in name_u16.iter().enumerate() {
                pkt[hdr_len + i * 2..hdr_len + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            let _ = server.write_all(&pkt);
            let _ = server.flush();
            // Keep server end open so StartServiceCtrlDispatcherW stays connected until process exit
            let _ = server.set_read_timeout(None);
            let mut sink = [0u8; 256];
            while let Ok(n) = server.read(&mut sink) {
                if n == 0 {
                    break;
                }
                if trace {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-scm] ctrl-pipe '{pipe_owned}' reply {n}B: {:02x?}",
                        &sink[..n.min(16)]
                    );
                }
            }
        });
    Some(unsafe { File::from_raw_fd(client.into_raw_fd()) })
}

fn spawn_scm_user_service(entry: &ScmServiceEntry, extra_args: &[String]) -> Result<u32, u32> {
    let parsed = parse_windows_cmdline(&entry.image_path);
    let Some(exe_win) = parsed.first() else {
        return Err(2); // ERROR_FILE_NOT_FOUND
    };
    let linux_exe = nt_path_to_linux(0, exe_win);
    if !linux_exe.is_file() {
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-scm] RStartService('{}'): binary '{}' -> '{}' not found",
                entry.name,
                exe_win,
                linux_exe.display()
            );
        }
        return Err(2); // ERROR_FILE_NOT_FOUND
    }
    let mut cmd = std::process::Command::new("/proc/self/exe");
    if let Some(wr) = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone()) {
        cmd.arg("--sysroot").arg(wr.join("System32"));
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        cmd.arg("--trace");
    }
    cmd.arg(&linux_exe);
    for a in parsed.iter().skip(1) {
        cmd.arg(a);
    }
    for a in extra_args {
        cmd.arg(a);
    }
    cmd.env("GLASSBONE_SCM_SERVICE_NAME", &entry.name);
    cmd.env("GLASSBONE_SERVICE_NAME", &entry.name);
    if !entry.image_path.is_empty() {
        let mut full_cmd = entry.image_path.clone();
        for a in extra_args {
            full_cmd.push(' ');
            if a.contains(' ') && !a.contains('"') {
                full_cmd.push('"');
                full_cmd.push_str(a);
                full_cmd.push('"');
            } else {
                full_cmd.push_str(a);
            }
        }
        cmd.env("GLASSBONE_WIN_CMDLINE", full_cmd);
    }
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            clear_process_exit_code(pid);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-scm] spawned user-mode service '{}' ('{}') pid={pid}",
                    entry.name,
                    linux_exe.display()
                );
            }
            Ok(pid)
        }
        Err(_) => Err(31), // ERROR_GEN_FAILURE
    }
}

fn ntstatus_to_win32_scm(st: i32) -> u32 {
    if st >= 0 {
        return 0; // ERROR_SUCCESS
    }
    match st as u32 {
        0xC000_0034 | 0xC000_000F => 2, // ERROR_FILE_NOT_FOUND
        0xC000_003A => 3,               // ERROR_PATH_NOT_FOUND
        0xC000_0022 | 0xC000_0061 => 5, // ERROR_ACCESS_DENIED
        0xC000_000D => 87,              // ERROR_INVALID_PARAMETER
        0xC000_010E => 1056,            // ERROR_SERVICE_ALREADY_RUNNING
        0xC000_007B => 193,             // ERROR_BAD_EXE_FORMAT
        _ => 31,                        // ERROR_GEN_FAILURE
    }
}

fn build_service_status_bytes(svc_type: u32, state: u32) -> [u8; 28] {
    let mut out = [0u8; 28];
    out[0..4].copy_from_slice(&svc_type.to_le_bytes()); // dwServiceType
    out[4..8].copy_from_slice(&state.to_le_bytes()); // dwCurrentState
    out[8..12].copy_from_slice(&1u32.to_le_bytes()); // dwControlsAccepted (SERVICE_ACCEPT_STOP)
    out
}

fn dispatch_scmr_opnum(opnum: u32, stub: &[u8]) -> Vec<u8> {
    let mut reply = Vec::new();
    match opnum {
        0 => {
            // RCloseServiceHandle([in, out] LPSC_RPC_HANDLE hSCObject) -> DWORD
            if let Some(id) = parse_scm_ctx_handle(stub) {
                with_nt(|st| {
                    st.scm_handles.remove(&id);
                });
            }
            reply.extend_from_slice(&[0u8; 20]); // NULL out handle
            reply.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS
        }
        7 => {
            // RSetServiceStatus(hServiceStatus[20], lpServiceStatus[28]) -> DWORD
            let mut off = 20usize;
            let _svc_type = ndr_read_u32(stub, &mut off).unwrap_or(0);
            let new_state = ndr_read_u32(stub, &mut off).unwrap_or(4);
            if let Some(id) = parse_scm_ctx_handle(stub) {
                let svc_name_opt = with_nt(|st| {
                    if let Some(ScmHandleKind::Service(name)) = st.scm_handles.get(&id).cloned() {
                        if let Some(e) = st.scm_services.get_mut(&name) {
                            e.current_state = new_state;
                        }
                        Some(name)
                    } else {
                        None
                    }
                });
                if let Some(name) = svc_name_opt {
                    if new_state == 1 {
                        clear_scm_service_state(&name);
                    } else {
                        write_scm_service_state(&name, unsafe { getpid() as u32 }, new_state);
                    }
                }
            }
            reply.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS
        }
        11 => {
            // RChangeServiceConfigW(hService[20], dwServiceType, dwStartType, dwErrorControl,
            //   lpBinaryPathName(unique wstr), lpLoadOrderGroup(unique wstr), lpdwTagId(unique u32),
            //   lpDependencies(unique bytes), dwDependSize, lpServiceStartName(unique wstr),
            //   lpPassword(unique bytes), dwPwSize, lpDisplayName(unique wstr))
            // -> [out] lpdwTagId(unique u32), DWORD
            let svc_key = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => Some(name.clone()),
                    _ => None,
                })
            });
            let mut off = 20usize;
            let new_type = ndr_read_u32(stub, &mut off).unwrap_or(u32::MAX);
            let new_start = ndr_read_u32(stub, &mut off).unwrap_or(u32::MAX);
            let _new_err = ndr_read_u32(stub, &mut off).unwrap_or(u32::MAX);
            let new_bin = ndr_read_unique_wstr(stub, &mut off).flatten();
            let _load_grp = ndr_read_unique_wstr(stub, &mut off);
            if let Some(tag_ref) = ndr_read_u32(stub, &mut off)
                && tag_ref != 0
            {
                let _ = ndr_read_u32(stub, &mut off);
            }
            let _ = ndr_skip_unique_bytes(stub, &mut off);
            let _dep_sz = ndr_read_u32(stub, &mut off);
            let _start_name = ndr_read_unique_wstr(stub, &mut off);
            let _ = ndr_skip_unique_bytes(stub, &mut off);
            let _pw_sz = ndr_read_u32(stub, &mut off);
            let new_disp = ndr_read_unique_wstr(stub, &mut off).flatten();

            if let Some(key) = svc_key {
                let updated = with_nt(|st| {
                    if let Some(e) = st.scm_services.get_mut(&key) {
                        if new_type != u32::MAX {
                            e.service_type = new_type;
                        }
                        if new_start != u32::MAX {
                            e.start_type = new_start;
                        }
                        if let Some(bp) = new_bin {
                            e.image_path = bp;
                        }
                        if let Some(dn) = new_disp {
                            e.display_name = dn;
                        }
                        Some(e.clone())
                    } else {
                        None
                    }
                });
                if let Some(entry) = updated {
                    persist_scm_service_to_registry(&entry);
                    reply.extend_from_slice(&0u32.to_le_bytes()); // lpdwTagId = NULL
                    reply.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS
                } else {
                    reply.extend_from_slice(&0u32.to_le_bytes());
                    reply.extend_from_slice(&1060u32.to_le_bytes()); // ERROR_SERVICE_DOES_NOT_EXIST
                }
            } else {
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&6u32.to_le_bytes()); // ERROR_INVALID_HANDLE
            }
        }
        15 | 27 | 64 => {
            // ROpenSCManagerW (15) / ROpenSCManagerA (27) / ROpenSCManager2 (64)
            // -> [out] SC_RPC_HANDLE (20B) + DWORD (0)
            let h = alloc_scm_ctx_handle(ScmHandleKind::Manager);
            reply.extend_from_slice(&h);
            reply.extend_from_slice(&0u32.to_le_bytes());
        }
        54 => {
            // ScmOpenServiceForStatus: (hSCManager[20], lpServiceName, flags)
            // -> [out] SC_RPC_HANDLE (20B) + DWORD (0)
            let mut off = 20usize;
            let name =
                ndr_read_conformant_wstr(stub, &mut off).unwrap_or_else(|| "service".to_string());
            let h = alloc_scm_ctx_handle(ScmHandleKind::Service(name.to_ascii_lowercase()));
            reply.extend_from_slice(&h);
            reply.extend_from_slice(&0u32.to_le_bytes());
        }
        16 | 28 | 65 => {
            // ROpenServiceW (16) / ROpenServiceA (28) / ROpenService2 (65)
            // (hSCManager[20], lpServiceName(conformant wstr/astr), dwDesiredAccess)
            let mut off = 20usize;
            let name = if opnum == 28 {
                ndr_read_conformant_astr(stub, &mut off).unwrap_or_default()
            } else {
                ndr_read_conformant_wstr(stub, &mut off).unwrap_or_default()
            };
            if lookup_or_load_scm_service(&name).is_some() {
                let h = alloc_scm_ctx_handle(ScmHandleKind::Service(name.to_ascii_lowercase()));
                reply.extend_from_slice(&h);
                reply.extend_from_slice(&0u32.to_le_bytes());
            } else {
                reply.extend_from_slice(&[0u8; 20]);
                reply.extend_from_slice(&1060u32.to_le_bytes()); // ERROR_SERVICE_DOES_NOT_EXIST
            }
        }
        17 => {
            // RQueryServiceConfigW(hService[20], cbBufSize)
            // -> [out] QUERY_SERVICE_CONFIGW (NDR struct), pcbBytesNeeded(u32), DWORD
            let mut off = 20usize;
            let cb_buf = ndr_read_u32(stub, &mut off).unwrap_or(0) as usize;
            let svc_opt = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => st.scm_services.get(name).cloned(),
                    _ => None,
                })
            });
            if let Some(entry) = svc_opt {
                let start_acct = "LocalSystem";
                let str_bytes = (entry.image_path.encode_utf16().count() + 1) * 2
                    + (start_acct.encode_utf16().count() + 1) * 2
                    + (entry.display_name.encode_utf16().count() + 1) * 2;
                // sizeof(QUERY_SERVICE_CONFIGW) on x64 is 64 bytes
                let bytes_needed = 64 + str_bytes;
                if cb_buf < bytes_needed {
                    // Empty NDR QUERY_SERVICE_CONFIGW (36B of zeros) + pcbBytesNeeded + ERROR_INSUFFICIENT_BUFFER (122)
                    reply.extend_from_slice(&[0u8; 36]);
                    reply.extend_from_slice(&(bytes_needed as u32).to_le_bytes());
                    reply.extend_from_slice(&122u32.to_le_bytes());
                } else {
                    reply.extend_from_slice(&entry.service_type.to_le_bytes()); // dwServiceType
                    reply.extend_from_slice(&entry.start_type.to_le_bytes()); // dwStartType
                    reply.extend_from_slice(&1u32.to_le_bytes()); // dwErrorControl = SERVICE_ERROR_NORMAL
                    reply.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // lpBinaryPathName ptr
                    reply.extend_from_slice(&0u32.to_le_bytes()); // lpLoadOrderGroup = NULL
                    reply.extend_from_slice(&0u32.to_le_bytes()); // dwTagId = 0
                    reply.extend_from_slice(&0u32.to_le_bytes()); // lpDependencies = NULL
                    reply.extend_from_slice(&0x0002_0004u32.to_le_bytes()); // lpServiceStartName ptr
                    reply.extend_from_slice(&0x0002_0008u32.to_le_bytes()); // lpDisplayName ptr
                    ndr_write_conformant_wstr(&mut reply, &entry.image_path);
                    ndr_write_conformant_wstr(&mut reply, start_acct);
                    ndr_write_conformant_wstr(&mut reply, &entry.display_name);
                    reply.extend_from_slice(&(bytes_needed as u32).to_le_bytes()); // pcbBytesNeeded
                    reply.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS
                }
            } else {
                reply.extend_from_slice(&[0u8; 36]);
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&6u32.to_le_bytes()); // ERROR_INVALID_HANDLE
            }
        }
        12 | 24 | 60 => {
            // RCreateServiceW (12) / RCreateServiceA (24) / RCreateWowService (60):
            //   hSCManager[20], lpServiceName(wstr/astr), lpDisplayName(unique wstr/astr),
            //   dwDesiredAccess(u32), dwServiceType(u32), dwStartType(u32), dwErrorControl(u32),
            //   lpBinaryPathName(wstr/astr), ...
            let is_ansi = opnum == 24;
            let mut off = 20usize;
            let svc_name = if is_ansi {
                ndr_read_conformant_astr(stub, &mut off).unwrap_or_default()
            } else {
                ndr_read_conformant_wstr(stub, &mut off).unwrap_or_default()
            };
            let disp_name = if is_ansi {
                ndr_read_unique_astr(stub, &mut off)
                    .flatten()
                    .unwrap_or_else(|| svc_name.clone())
            } else {
                ndr_read_unique_wstr(stub, &mut off)
                    .flatten()
                    .unwrap_or_else(|| svc_name.clone())
            };
            let _desired = ndr_read_u32(stub, &mut off).unwrap_or(0);
            let svc_type = ndr_read_u32(stub, &mut off).unwrap_or(0x10);
            let start_type = ndr_read_u32(stub, &mut off).unwrap_or(3);
            let _err_ctrl = ndr_read_u32(stub, &mut off).unwrap_or(1);
            let bin_path = if is_ansi {
                ndr_read_conformant_astr(stub, &mut off).unwrap_or_default()
            } else {
                ndr_read_conformant_wstr(stub, &mut off).unwrap_or_default()
            };
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-scm] CreateService(opnum={opnum}, name='{svc_name}', disp='{disp_name}', type=0x{svc_type:x}, start={start_type}, bin='{bin_path}')"
                );
            }
            if svc_name.is_empty() {
                reply.extend_from_slice(&0u32.to_le_bytes()); // lpdwTagId (unique ptr = NULL)
                reply.extend_from_slice(&[0u8; 20]);
                reply.extend_from_slice(&87u32.to_le_bytes()); // ERROR_INVALID_PARAMETER
            } else {
                let entry = ScmServiceEntry {
                    name: svc_name.clone(),
                    display_name: disp_name,
                    image_path: bin_path,
                    service_type: svc_type,
                    start_type,
                    current_state: 1, // SERVICE_STOPPED
                    pid: None,
                };
                persist_scm_service_to_registry(&entry);
                let lower = svc_name.to_ascii_lowercase();
                with_nt(|st| {
                    st.scm_services.insert(lower.clone(), entry);
                });
                let h = alloc_scm_ctx_handle(ScmHandleKind::Service(lower));
                reply.extend_from_slice(&0u32.to_le_bytes()); // lpdwTagId = NULL
                reply.extend_from_slice(&h);
                reply.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        19 | 31 => {
            // RStartServiceW (19) / RStartServiceA (31): hService[20], argc, argv
            let is_ansi = opnum == 31;
            let mut off = 20usize;
            let argc = ndr_read_u32(stub, &mut off).unwrap_or(0).min(32) as usize;
            let mut extra_args = Vec::new();
            if argc > 0
                && let Some(arr_ref) = ndr_read_u32(stub, &mut off)
                && arr_ref != 0
                && let Some(max_cnt) = ndr_read_u32(stub, &mut off)
            {
                let cnt = (max_cnt as usize).min(argc);
                let mut refs = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    refs.push(ndr_read_u32(stub, &mut off).unwrap_or(0));
                }
                for r in refs {
                    if r != 0 {
                        let arg_opt = if is_ansi {
                            ndr_read_conformant_astr(stub, &mut off)
                        } else {
                            ndr_read_conformant_wstr(stub, &mut off)
                        };
                        if let Some(a) = arg_opt {
                            extra_args.push(a);
                        }
                    }
                }
            }
            let svc_opt = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => st.scm_services.get(name).cloned(),
                    _ => None,
                })
            });
            let win_err = if let Some(mut entry) = svc_opt {
                refresh_live_scm_service_state(&mut entry);
                if (entry.service_type & 0x03) != 0 {
                    // SERVICE_KERNEL_DRIVER (1) or SERVICE_FILE_SYSTEM_DRIVER (2) -> real NtLoadDriver!
                    let nt_st = load_driver_by_service_path(&entry.name);
                    let err = ntstatus_to_win32_scm(nt_st);
                    if err == 0 || err == 1056 {
                        with_nt(|st| {
                            if let Some(e) =
                                st.scm_services.get_mut(&entry.name.to_ascii_lowercase())
                            {
                                e.current_state = 4; // SERVICE_RUNNING
                            }
                        });
                    }
                    err
                } else if entry.current_state == 4 && entry.pid.is_some_and(pid_is_alive_non_zombie)
                {
                    1056 // ERROR_SERVICE_ALREADY_RUNNING
                } else if !entry.image_path.is_empty() {
                    // SERVICE_WIN32_OWN_PROCESS (0x10) / SHARE_PROCESS (0x20): spawn via /proc/self/exe
                    match spawn_scm_user_service(&entry, &extra_args) {
                        Ok(pid) => {
                            write_scm_service_state(&entry.name, pid, 4);
                            with_nt(|st| {
                                if let Some(e) =
                                    st.scm_services.get_mut(&entry.name.to_ascii_lowercase())
                                {
                                    e.current_state = 4; // SERVICE_RUNNING
                                    e.pid = Some(pid);
                                }
                            });
                            0
                        }
                        Err(err) => err,
                    }
                } else {
                    with_nt(|st| {
                        if let Some(e) = st.scm_services.get_mut(&entry.name.to_ascii_lowercase()) {
                            e.current_state = 4; // SERVICE_RUNNING
                        }
                    });
                    0
                }
            } else {
                6 // ERROR_INVALID_HANDLE
            };
            reply.extend_from_slice(&win_err.to_le_bytes());
        }
        1 => {
            // RControlService(hService[20], dwControl) -> [out] SERVICE_STATUS[28] + DWORD
            let mut off = 20usize;
            let ctrl = ndr_read_u32(stub, &mut off).unwrap_or(0);
            let svc_opt = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => st.scm_services.get(name).cloned(),
                    _ => None,
                })
            });
            if let Some(mut entry) = svc_opt {
                if ctrl == 1 {
                    // SERVICE_CONTROL_STOP
                    if (entry.service_type & 0x03) != 0 {
                        let _ = unload_driver_by_service_path(&entry.name);
                    } else {
                        clear_scm_service_state(&entry.name);
                    }
                    entry.current_state = 1; // SERVICE_STOPPED
                    with_nt(|st| {
                        if let Some(e) = st.scm_services.get_mut(&entry.name.to_ascii_lowercase()) {
                            e.current_state = 1;
                            e.pid = None;
                        }
                    });
                }
                reply.extend_from_slice(&build_service_status_bytes(
                    entry.service_type,
                    entry.current_state,
                ));
                reply.extend_from_slice(&0u32.to_le_bytes());
            } else {
                reply.extend_from_slice(&[0u8; 28]);
                reply.extend_from_slice(&6u32.to_le_bytes());
            }
        }
        2 => {
            // RDeleteService(hService[20]) -> DWORD
            if let Some(id) = parse_scm_ctx_handle(stub) {
                with_nt(|st| {
                    if let Some(ScmHandleKind::Service(name)) = st.scm_handles.get(&id).cloned() {
                        st.scm_services.remove(&name);
                    }
                });
                reply.extend_from_slice(&0u32.to_le_bytes());
            } else {
                reply.extend_from_slice(&6u32.to_le_bytes());
            }
        }
        6 => {
            // RQueryServiceStatus(hService[20]) -> [out] SERVICE_STATUS[28] + DWORD
            let svc_opt = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => st.scm_services.get(name).cloned(),
                    _ => None,
                })
            });
            if let Some(mut entry) = svc_opt {
                refresh_live_scm_service_state(&mut entry);
                if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                    eprintln!(
                        "[gbexec-scm] QueryServiceStatus('{}', pid={}) -> state={} svc_pid={:?}",
                        entry.name,
                        std::process::id(),
                        entry.current_state,
                        entry.pid
                    );
                }
                reply.extend_from_slice(&build_service_status_bytes(
                    entry.service_type,
                    entry.current_state,
                ));
                reply.extend_from_slice(&0u32.to_le_bytes());
            } else {
                reply.extend_from_slice(&[0u8; 28]);
                reply.extend_from_slice(&6u32.to_le_bytes());
            }
        }
        40 => {
            // RQueryServiceStatusEx(hService[20], InfoLevel, cbBufSize) -> conformant byte[36], pcbBytesNeeded, DWORD
            let svc_opt = parse_scm_ctx_handle(stub).and_then(|id| {
                with_nt(|st| match st.scm_handles.get(&id) {
                    Some(ScmHandleKind::Service(name)) => st.scm_services.get(name).cloned(),
                    _ => None,
                })
            });
            if let Some(mut entry) = svc_opt {
                refresh_live_scm_service_state(&mut entry);
                if std::env::var_os("GLASSBONE_TRACE_DRV").is_some() {
                    eprintln!(
                        "[gbexec-scm] QueryServiceStatusEx('{}', pid={}) -> state={} svc_pid={:?}",
                        entry.name,
                        std::process::id(),
                        entry.current_state,
                        entry.pid
                    );
                }
                let mut ssp = [0u8; 36];
                ssp[..28].copy_from_slice(&build_service_status_bytes(
                    entry.service_type,
                    entry.current_state,
                ));
                let pid = entry
                    .pid
                    .map(crate::runtime::win_cid_from_linux)
                    .unwrap_or(0);
                ssp[28..32].copy_from_slice(&pid.to_le_bytes());
                reply.extend_from_slice(&36u32.to_le_bytes()); // conformant array size
                reply.extend_from_slice(&ssp);
                reply.extend_from_slice(&36u32.to_le_bytes()); // pcbBytesNeeded
                reply.extend_from_slice(&0u32.to_le_bytes()); // ERROR_SUCCESS
            } else {
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&6u32.to_le_bytes());
            }
        }
        _ => {
            reply.extend_from_slice(&120u32.to_le_bytes()); // ERROR_CALL_NOT_IMPLEMENTED
        }
    }
    reply
}

fn diag_net_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GLASSBONE_TRACE_WS2").is_some())
}

fn build_scm_start_control_ndr() -> Vec<u8> {
    // sechost.dll a2c45f7c-7d32-46ad-96f5-adafb486be74 opnum=1 (ScmReadControlMessage):
    //   [out] LPWSTR *ServiceName (FC_UP -> FC_C_WSTRING)
    //   [out] CONTROL_MESSAGE (48B struct, align 8):
    //     +0x00 ControlCode = 0x51 (SERVICE_CONTROL_START_OWN)
    //     +0x04 pad(4)
    //     +0x08 ServiceStatusHandle (u64) = 1
    //     +0x10..+0x20 4x u32 = 0
    //     +0x20 UnionDiscriminator (u32) = 0 -> arm 0 (FC_UP NULL = 0u32)
    //   [out, ret] DWORD = 0 (ERROR_SUCCESS)
    let svc_name = std::env::var("GLASSBONE_SERVICE_NAME").unwrap_or_else(|_| {
        std::env::args()
            .next_back()
            .and_then(|p| {
                std::path::Path::new(&p)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Service".to_string())
    });
    let mut wchars: Vec<u16> = svc_name.encode_utf16().collect();
    wchars.push(0);
    let count = wchars.len() as u32;

    let mut out = Vec::with_capacity(128);
    // Param 2: unique pointer referent ID + conformant wide string
    out.extend_from_slice(&0x0002_0000u32.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes()); // MaxCount
    out.extend_from_slice(&0u32.to_le_bytes()); // Offset
    out.extend_from_slice(&count.to_le_bytes()); // ActualCount
    for ch in &wchars {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    // Param 3: CONTROL_MESSAGE (align 8)
    out.extend_from_slice(&0x51u32.to_le_bytes()); // +0x00 ControlCode = SERVICE_CONTROL_START_OWN
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x04 pad for u64
    out.extend_from_slice(&1u64.to_le_bytes()); // +0x08 ServiceStatusHandle
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x10
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x14
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x18
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x1C
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x20 switch_is field (0)
    out.extend_from_slice(&0u32.to_le_bytes()); // union switch_is on wire (0)
    out.extend_from_slice(&0u32.to_le_bytes()); // arm 0: FC_UP = NULL
    // Return DWORD = ERROR_SUCCESS (0)
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[inline]
fn alpc_context_attr_offset(alloc_attrs: u32) -> usize {
    // ALPC_CONTEXT_ATTR (PortContext +0x00, MessageContext +0x08); callers check the bit.
    const ALPC_MESSAGE_CONTEXT_ATTRIBUTE: u32 = 0x2000_0000;
    const ALPC_ATTR_HEADER_LEN: usize = 8;
    alpc::attr_offset(alloc_attrs, ALPC_MESSAGE_CONTEXT_ATTRIBUTE).unwrap_or(ALPC_ATTR_HEADER_LEN)
}

type AlpcPendingReplies = Arc<Mutex<VecDeque<(Vec<u8>, u64)>>>;

#[allow(clippy::too_many_arguments)]
fn handle_scm_alpc_message(
    send_msg: *const u8,
    send_attr: *const u8,
    recv_msg: *mut u8,
    buf_len_ptr: *mut usize,
    recv_attr: *mut u8,
    iocp_slot: &Arc<Mutex<Option<(IocpQueue, u64)>>>,
    pending_replies: &AlpcPendingReplies,
    start_sent: &Arc<std::sync::atomic::AtomicBool>,
) -> i32 {
    // Async receive path (called by rpcrt4 threadpool worker after IOCP completion)
    if send_msg.is_null() {
        if recv_msg.is_null() {
            return STATUS_SUCCESS;
        }
        let max_recv = if !buf_len_ptr.is_null() {
            unsafe { *buf_len_ptr }
        } else {
            4096
        };
        let msg_opt = pending_replies.lock().ok().and_then(|mut q| q.pop_front());
        let Some((msg, msg_ctx)) = msg_opt else {
            return 0x0000_0103; // STATUS_PENDING
        };
        let copy_n = msg.len().min(max_recv);
        unsafe {
            ptr::copy_nonoverlapping(msg.as_ptr(), recv_msg, copy_n);
        }
        if !buf_len_ptr.is_null() {
            unsafe { *buf_len_ptr = copy_n };
        }
        if !recv_attr.is_null() {
            let alloc_attrs = unsafe { ptr::read_unaligned(recv_attr as *const u32) };
            if (alloc_attrs & 0x2000_0000) != 0 {
                let ctx_off = alpc_context_attr_offset(alloc_attrs);
                unsafe {
                    let valid = ptr::read_unaligned(recv_attr.add(4) as *const u32);
                    ptr::write_unaligned(recv_attr.add(4) as *mut u32, valid | 0x2000_0000);
                    ptr::write_bytes(recv_attr.add(ctx_off), 0, 0x20);
                    ptr::write_unaligned(recv_attr.add(ctx_off + 8) as *mut u64, msg_ctx);
                }
            }
        }
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-scm] ALPC async recv delivered {copy_n} bytes (msg_ctx={msg_ctx:#x})"
            );
        }
        return STATUS_SUCCESS;
    }

    let send_msg_ctx = if !send_attr.is_null() {
        let alloc_attrs = unsafe { ptr::read_unaligned(send_attr as *const u32) };
        let valid_attrs = unsafe { ptr::read_unaligned(send_attr.add(4) as *const u32) };
        if (valid_attrs & 0x2000_0000) != 0 {
            let ctx_off = alpc_context_attr_offset(alloc_attrs);
            unsafe { ptr::read_unaligned(send_attr.add(ctx_off + 8) as *const u64) }
        } else {
            0
        }
    } else {
        0
    };

    let send_data_len = unsafe { ptr::read_unaligned(send_msg as *const u16) } as usize;
    let send_total_len = unsafe { ptr::read_unaligned(send_msg.add(2) as *const u16) } as usize;
    let max_recv = if !recv_msg.is_null() && !buf_len_ptr.is_null() {
        unsafe { *buf_len_ptr }
    } else {
        4096
    };
    let payload_len = send_data_len
        .min(send_total_len.saturating_sub(40))
        .min(4096);
    let payload = unsafe { core::slice::from_raw_parts(send_msg.add(40), payload_len) };
    let msg_type = if payload.len() >= 8 {
        u64::from_le_bytes([
            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
            payload[7],
        ])
    } else {
        u64::MAX
    };
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-scm] ALPC msg_type={msg_type} data_len={send_data_len} total_len={send_total_len} async={}",
            recv_msg.is_null()
        );
    }

    // Build 40-byte PORT_MESSAGE reply header + body
    let mut header = [0u8; 40];
    unsafe {
        ptr::copy_nonoverlapping(send_msg, header.as_mut_ptr(), 40);
    }
    header[4..6].copy_from_slice(&2u16.to_le_bytes()); // LPC_REPLY

    let mut reply_body: Option<Vec<u8>> = None;
    match msg_type {
        1 => {
            // Windows 10/11 ALPC LRPC_BIND_MESSAGE (lmtBind = 1, 72-byte body):
            let mut iface_uuid = [0u8; 16];
            if payload.len() >= 0x1C {
                iface_uuid.copy_from_slice(&payload[0x0C..0x1C]);
            }
            let ctx_id = with_nt(|st| {
                let id = st.scm_alpc_next_ctx;
                st.scm_alpc_next_ctx = id.saturating_add(1);
                st.scm_alpc_bindings.insert(id, iface_uuid);
                id
            });
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let d1 = u32::from_le_bytes([
                    iface_uuid[0],
                    iface_uuid[1],
                    iface_uuid[2],
                    iface_uuid[3],
                ]);
                let d2 = u16::from_le_bytes([iface_uuid[4], iface_uuid[5]]);
                let d3 = u16::from_le_bytes([iface_uuid[6], iface_uuid[7]]);
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-scm] ALPC lmtBind ctx_id={ctx_id} uuid={d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    iface_uuid[8],
                    iface_uuid[9],
                    iface_uuid[10],
                    iface_uuid[11],
                    iface_uuid[12],
                    iface_uuid[13],
                    iface_uuid[14],
                    iface_uuid[15],
                );
                let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
                let _ = writeln!(std::io::stderr(), "[gbexec-scm] ALPC lmtBind payload={hex}");
            }
            let ack_len = payload_len.max(72).min(max_recv.saturating_sub(40));
            let mut body = vec![0u8; ack_len];
            let copy_n = payload_len.min(ack_len);
            body[..copy_n].copy_from_slice(&payload[..copy_n]);
            body[0..8].copy_from_slice(&1u64.to_le_bytes()); // lmtBind / BindAck
            if ack_len >= 12 {
                body[8..12].copy_from_slice(&0u32.to_le_bytes()); // BindStatus = RPC_S_OK
            }
            if ack_len >= 0x40 {
                body[0x3C..0x40].copy_from_slice(&ctx_id.to_le_bytes()); // ContextId
            }
            // +0x20: transfer syntaxes offered (bit 0 = NDR20, bit 1 = NDR64). These stubs are
            // NDR20, so accept only that one when the client offers several.
            const BIND_SYNTAX_MASK_OFF: usize = 0x20;
            const SYNTAX_NDR20: u32 = 0x1;
            if ack_len >= BIND_SYNTAX_MASK_OFF + 4 {
                let offered = u32::from_le_bytes(
                    body[BIND_SYNTAX_MASK_OFF..BIND_SYNTAX_MASK_OFF + 4]
                        .try_into()
                        .expect("4 bytes"),
                );
                if offered & SYNTAX_NDR20 != 0 {
                    body[BIND_SYNTAX_MASK_OFF..BIND_SYNTAX_MASK_OFF + 4]
                        .copy_from_slice(&SYNTAX_NDR20.to_le_bytes());
                }
            }
            reply_body = Some(body);
        }
        0 => {
            // Windows 10/11 ALPC LRPC_REQUEST_MESSAGE (lmtRequest = 0):
            let flags = if payload.len() >= 12 {
                u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]])
            } else {
                0
            };
            let call_id = if payload.len() >= 16 {
                u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]])
            } else {
                0
            };
            let binding_id = if payload.len() >= 20 {
                u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]])
            } else {
                1
            };
            let proc_num = if payload.len() >= 24 {
                u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]])
            } else {
                0
            };
            // Windows 10/11 LRPC_REQUEST_MESSAGE header is 64 bytes (0x40) after PORT_MESSAGE
            // (for both 32-bit WoW64 and 64-bit rpcrt4.dll).
            let stub_off = if payload.len() >= 64 {
                64usize
            } else if (flags & 1) != 0 {
                40usize
            } else {
                24usize
            };
            let stub = if stub_off < payload.len() {
                &payload[stub_off..]
            } else {
                &[]
            };
            const SCMR_UUID: [u8; 16] = [
                0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0x00,
                0x10, 0x03,
            ];
            // sechost.dll Service Control Dispatcher interface: a2c45f7c-7d32-46ad-96f5-adafb486be74
            const SCM_CTRL_UUID: [u8; 16] = [
                0x7c, 0x5f, 0xc4, 0xa2, 0x32, 0x7d, 0xad, 0x46, 0x96, 0xf5, 0xad, 0xaf, 0xb4, 0x86,
                0xbe, 0x74,
            ];
            let bound_uuid = with_nt(|st| {
                st.scm_alpc_bindings
                    .get(&binding_id)
                    .copied()
                    .unwrap_or(SCMR_UUID)
            });
            let is_scmr = bound_uuid == SCMR_UUID || bound_uuid == [0u8; 16];
            let is_scm_ctrl = bound_uuid == SCM_CTRL_UUID;
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                if is_scmr {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-scm] MS-SCMR opnum={proc_num} bind={binding_id} call_id={call_id} stub_len={}",
                        stub.len()
                    );
                } else {
                    let hex_preview: String = stub
                        .iter()
                        .take(64)
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let _ = writeln!(
                        std::io::stderr(),
                        "[gbexec-scm] AUX-RPC opnum={proc_num} bind={binding_id} call_id={call_id} stub_len={} hex=[{hex_preview}]",
                        stub.len()
                    );
                }
            }
            let ndr_opt: Option<Vec<u8>> = if is_scmr {
                Some(dispatch_scmr_opnum(proc_num, stub))
            } else if is_scm_ctrl {
                match proc_num {
                    0 => {
                        // ScmRegisterServiceCtrlDispatcher: [out] 20B CONTEXT_HANDLE + DWORD status=0
                        let mut out = Vec::with_capacity(24);
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out.extend_from_slice(&0x5343_4d01u32.to_le_bytes());
                        out.extend_from_slice(&[
                            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                        ]);
                        out.extend_from_slice(&0u32.to_le_bytes());
                        Some(out)
                    }
                    1 => {
                        // ScmReadControlMessage: deliver SERVICE_CONTROL_START_OWN once, then stay pending
                        if !start_sent.swap(true, Ordering::AcqRel) {
                            Some(build_scm_start_control_ndr())
                        } else {
                            None
                        }
                    }
                    2 => {
                        // ScmCloseServiceCtrlDispatcher: [in,out] 20B zeroed CONTEXT_HANDLE + DWORD status=0
                        let mut out = vec![0u8; 24];
                        out[20..24].copy_from_slice(&0u32.to_le_bytes());
                        Some(out)
                    }
                    _ => Some(0u32.to_le_bytes().to_vec()),
                }
            } else {
                Some(0u32.to_le_bytes().to_vec())
            };
            if let Some(ndr_reply) = ndr_opt {
                let resp_data_len = (24 + ndr_reply.len()).min(max_recv.saturating_sub(40));
                let mut body = vec![0u8; resp_data_len];
                body[0..8].copy_from_slice(&3u64.to_le_bytes()); // lmtResponse
                body[8..12].copy_from_slice(&0u32.to_le_bytes()); // Flags
                body[12..16].copy_from_slice(&call_id.to_le_bytes()); // CallId
                let copy_n = ndr_reply.len().min(resp_data_len.saturating_sub(24));
                if copy_n > 0 {
                    body[24..24 + copy_n].copy_from_slice(&ndr_reply[..copy_n]);
                }
                reply_body = Some(body);
            }
        }
        _ => {
            let fault_len = 16usize.min(max_recv.saturating_sub(40));
            let mut body = vec![0u8; fault_len];
            body[0..8].copy_from_slice(&2u64.to_le_bytes()); // lmtFault
            if fault_len >= 12 {
                body[8..12].copy_from_slice(&1726u32.to_le_bytes()); // RPC_S_CALL_FAILED
            }
            reply_body = Some(body);
        }
    }

    let Some(body) = reply_body else {
        // Pending async call (e.g., 2nd ScmReadControlMessage waiting for stop/shutdown)
        return STATUS_SUCCESS;
    };
    let data_len = body.len();
    let total_len = 40 + data_len;
    header[0..2].copy_from_slice(&(data_len as u16).to_le_bytes());
    header[2..4].copy_from_slice(&(total_len as u16).to_le_bytes());

    if recv_msg.is_null() {
        // Async send: queue full PORT_MESSAGE reply and notify associated IOCP
        let mut full = Vec::with_capacity(total_len);
        full.extend_from_slice(&header);
        full.extend_from_slice(&body);
        if let Ok(mut q) = pending_replies.lock() {
            q.push_back((full, send_msg_ctx));
        }
        if let Ok(g) = iocp_slot.lock()
            && let Some((ref iocp_q, comp_key)) = *g
        {
            post_iocp_and_wake(iocp_q, (comp_key, 0, STATUS_SUCCESS, total_len));
        }
        return STATUS_SUCCESS;
    }

    let copy_body = data_len.min(max_recv.saturating_sub(40));
    unsafe {
        ptr::copy_nonoverlapping(header.as_ptr(), recv_msg, 40);
        if copy_body > 0 {
            ptr::copy_nonoverlapping(body.as_ptr(), recv_msg.add(40), copy_body);
        }
    }
    if !buf_len_ptr.is_null() {
        unsafe { *buf_len_ptr = 40 + copy_body };
    }
    STATUS_SUCCESS
}

/// Parse the optional UTF-16LE `pszFunction` offset from a KsecDD `IOCTL_KSEC_CNG_DISPATCH`
/// (`0x00390400`, func `0x00020000` / `BCryptResolveProviders`) request buffer.
/// Windows encodes `NULL` string pointers as `u64::MAX` (`0xFFFF_FFFF_FFFF_FFFF`); checked
/// arithmetic ensures `u64::MAX` never wraps past the bounds check.
fn parse_ksec_cng_func_name(in_buf: &[u8]) -> Option<String> {
    if in_buf.len() < 48 {
        return None;
    }
    let fn_off_u64 = u64::from_le_bytes(in_buf[0x18..0x20].try_into().ok()?);
    let fn_off = usize::try_from(fn_off_u64).ok()?;
    if fn_off < 48 || fn_off.checked_add(2).is_none_or(|end| end > in_buf.len()) {
        return None;
    }
    let tail = &in_buf[fn_off..];
    let mut units = Vec::with_capacity(tail.len() / 2);
    for &chunk in tail.as_chunks::<2>().0 {
        let ch = u16::from_le_bytes(chunk);
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    let s = String::from_utf16_lossy(&units);
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(test)]
mod nt_core_tests {
    use super::*;

    #[test]
    fn harddisk_volume_path_translates_windows_root() {
        let p = nt_path_to_linux(0, "\\Device\\HarddiskVolume1\\var\\tmp");
        assert_eq!(p, PathBuf::from("/var/tmp"));
    }

    #[test]
    fn extract_device_leaf_filters_drives_and_pipes() {
        assert_eq!(extract_nt_device_leaf("\\??\\BEDaisy"), Some("BEDaisy"));
        assert_eq!(
            extract_nt_device_leaf("\\Device\\GlassboneSample"),
            Some("GlassboneSample")
        );
        assert_eq!(extract_nt_device_leaf("\\??\\C:\\Windows\\ntdll.dll"), None);
        assert_eq!(extract_nt_device_leaf("\\??\\PIPE\\svcctl"), None);
        assert_eq!(
            extract_nt_device_leaf("\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll"),
            None
        );
    }

    #[test]
    fn service_reg_key_normalizes_controlset() {
        let (k, name) = normalize_service_reg_key(
            "\\Registry\\Machine\\System\\ControlSet001\\Services\\BEDaisy",
        );
        assert_eq!(name, "BEDaisy");
        assert_eq!(
            k,
            "\\registry\\machine\\system\\currentcontrolset\\services\\bedaisy"
        );
    }

    #[test]
    fn process_debug_object_handle_matches_ntoskrnl_semantics() {
        // Case 1: out == ret_len -> zeros 8 bytes then writes *ret_len = 8, returns STATUS_PORT_NOT_SET
        let mut shared: u64 = 0xDEAD_BEEF_1234_5678;
        let ptr_u64 = (&mut shared as *mut u64) as u64;
        let args = [u64::MAX, 0x1E, ptr_u64, 8, ptr_u64, 0, 0, 0, 0, 0, 0];
        let st = nt_query_information_process(&args);
        assert_eq!(st as u32, 0xC000_0353);
        assert_eq!(shared, 8);

        // Case 2: invalid unmapped ret_len = 0x1 -> STATUS_ACCESS_VIOLATION without modifying *out
        let mut out_val: u64 = 0x99C4_3D6C_9E69;
        let out_ptr = (&mut out_val as *mut u64) as u64;
        let args2 = [u64::MAX, 0x1E, out_ptr, 8, 1, 0, 0, 0, 0, 0, 0];
        let st2 = nt_query_information_process(&args2);
        assert_eq!(st2 as u32, 0xC000_0005);
        assert_eq!(out_val, 0x99C4_3D6C_9E69);

        // Case 3: NtClose on an unknown handle (0xdeadc0de) returns STATUS_INVALID_HANDLE
        let close_args = [0xDEAD_C0DE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            dispatch_nt_syscall("NtClose", 0x0F, &close_args),
            STATUS_INVALID_HANDLE
        );
    }

    #[test]
    fn scmr_create_ansi_change_and_query_config_roundtrip() {
        fn push_astr(buf: &mut Vec<u8>, s: &str) {
            while (buf.len() & 3) != 0 {
                buf.push(0);
            }
            let cnt = (s.len() + 1) as u32;
            buf.extend_from_slice(&cnt.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&cnt.to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            while (buf.len() & 3) != 0 {
                buf.push(0);
            }
        }

        // OpenSCManagerW -> manager handle
        let mgr_reply = dispatch_scmr_opnum(15, &[]);
        assert_eq!(u32::from_le_bytes(mgr_reply[20..24].try_into().unwrap()), 0);
        let mgr_h = &mgr_reply[0..20];

        // RCreateServiceA (opnum=24)
        let mut stub = Vec::new();
        stub.extend_from_slice(mgr_h);
        push_astr(&mut stub, "GbUnitSvc");
        stub.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // disp referent
        push_astr(&mut stub, "Glassbone Unit Svc");
        stub.extend_from_slice(&0xF01FFu32.to_le_bytes()); // desired access
        stub.extend_from_slice(&0x10u32.to_le_bytes()); // SERVICE_WIN32_OWN_PROCESS
        stub.extend_from_slice(&3u32.to_le_bytes()); // SERVICE_DEMAND_START
        stub.extend_from_slice(&1u32.to_le_bytes()); // SERVICE_ERROR_NORMAL
        push_astr(&mut stub, "Z:\\tmp\\gb_unit_svc.exe");
        let create_reply = dispatch_scmr_opnum(24, &stub);
        assert_eq!(
            u32::from_le_bytes(create_reply[24..28].try_into().unwrap()),
            0
        );
        let svc_h = &create_reply[4..24];

        // ROpenServiceA (opnum=28)
        let mut open_stub = Vec::new();
        open_stub.extend_from_slice(mgr_h);
        push_astr(&mut open_stub, "GbUnitSvc");
        open_stub.extend_from_slice(&0xF01FFu32.to_le_bytes());
        let open_reply = dispatch_scmr_opnum(28, &open_stub);
        assert_eq!(
            u32::from_le_bytes(open_reply[20..24].try_into().unwrap()),
            0
        );

        // RChangeServiceConfigW (opnum=11): update binary path and start type
        let mut chg_stub = Vec::new();
        chg_stub.extend_from_slice(svc_h);
        chg_stub.extend_from_slice(&u32::MAX.to_le_bytes()); // service_type = NO_CHANGE
        chg_stub.extend_from_slice(&2u32.to_le_bytes()); // start_type = AUTO_START
        chg_stub.extend_from_slice(&u32::MAX.to_le_bytes()); // error_control = NO_CHANGE
        chg_stub.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // lpBinaryPathName ptr
        ndr_write_conformant_wstr(&mut chg_stub, "Z:\\tmp\\gb_unit_svc_v2.exe");
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpLoadOrderGroup = NULL
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpdwTagId = NULL
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpDependencies = NULL
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // dwDependSize = 0
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpServiceStartName = NULL
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpPassword = NULL
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // dwPwSize = 0
        chg_stub.extend_from_slice(&0u32.to_le_bytes()); // lpDisplayName = NULL
        let chg_reply = dispatch_scmr_opnum(11, &chg_stub);
        assert_eq!(u32::from_le_bytes(chg_reply[4..8].try_into().unwrap()), 0);

        // RQueryServiceConfigW (opnum=17) with small buffer -> ERROR_INSUFFICIENT_BUFFER (122)
        let mut q_small = Vec::new();
        q_small.extend_from_slice(svc_h);
        q_small.extend_from_slice(&32u32.to_le_bytes());
        let q_small_reply = dispatch_scmr_opnum(17, &q_small);
        let needed = u32::from_le_bytes(q_small_reply[36..40].try_into().unwrap());
        let err_small = u32::from_le_bytes(q_small_reply[40..44].try_into().unwrap());
        assert_eq!(err_small, 122);
        assert!(needed > 64);

        // RQueryServiceConfigW (opnum=17) with sufficient buffer -> ERROR_SUCCESS (0)
        let mut q_ok = Vec::new();
        q_ok.extend_from_slice(svc_h);
        q_ok.extend_from_slice(&needed.to_le_bytes());
        let q_ok_reply = dispatch_scmr_opnum(17, &q_ok);
        let n = q_ok_reply.len();
        assert_eq!(
            u32::from_le_bytes(q_ok_reply[n - 4..n].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(q_ok_reply[0..4].try_into().unwrap()),
            0x10
        );
        assert_eq!(u32::from_le_bytes(q_ok_reply[4..8].try_into().unwrap()), 2);
        let mut off = 36usize;
        let got_path = ndr_read_conformant_wstr(&q_ok_reply, &mut off).unwrap();
        assert_eq!(got_path, "Z:\\tmp\\gb_unit_svc_v2.exe");
    }

    #[test]
    fn create_and_close_debug_object_roundtrip() {
        let mut h = 0u64;
        let mut args = [0u64; 11];
        args[0] = (&mut h as *mut u64) as u64;
        args[1] = 0x1F_000F;
        args[3] = 1;
        let st = dispatch_nt_syscall("NtCreateDebugObject", 0, &args);
        assert_eq!(st, STATUS_SUCCESS);
        assert_ne!(h, 0);

        let flags = 0u32;
        let mut ret_len = 0u32;
        let mut set_args = [0u64; 11];
        set_args[0] = h;
        set_args[1] = 1;
        set_args[2] = (&flags as *const u32) as u64;
        set_args[3] = 4;
        set_args[4] = (&mut ret_len as *mut u32) as u64;
        let st_set = dispatch_nt_syscall("NtSetInformationDebugObject", 0, &set_args);
        assert_eq!(st_set, STATUS_SUCCESS);
        assert_eq!(ret_len, 4);

        let mut close_args = [0u64; 11];
        close_args[0] = h;
        assert_eq!(
            dispatch_nt_syscall("NtClose", 0, &close_args),
            STATUS_SUCCESS
        );
        // Closing again or setting info on a closed DebugObject handle fails cleanly
        set_args[4] = 0;
        assert_eq!(
            dispatch_nt_syscall("NtSetInformationDebugObject", 0, &set_args),
            STATUS_INVALID_HANDLE
        );
    }

    #[test]
    fn registry_journal_records_skip_torn_tails() {
        let mut buf = reg_record("k", "v", 1, b"data");
        let whole = buf.len();
        buf.extend_from_slice(&reg_record("k", "w", 1, b"more")[..10]);
        let mut map = RegOverlay::default();
        assert_eq!(apply_reg_records(&buf, &mut map), (whole, 1));
        assert_eq!(map.get("k", "v"), Some(&(1, b"data".to_vec())));
    }

    #[test]
    fn ksec_client_vm_ioctls_allocate_copy_and_free_in_this_process() {
        const CURRENT_PROCESS: u64 = u64::MAX;
        const ALLOC_VM: u32 = 0x0039_004C;
        const FREE_VM: u32 = 0x0039_0050;
        const COPY_VM: u32 = 0x0039_0054;
        const SIZE: u32 = 64;
        assert!(process_handle_is_current(CURRENT_PROCESS));

        let mut alloc_in = Vec::new();
        alloc_in.extend_from_slice(&CURRENT_PROCESS.to_le_bytes());
        alloc_in.extend_from_slice(&SIZE.to_le_bytes());
        alloc_in.extend_from_slice(&0u32.to_le_bytes());
        let mut addr = 0u64;
        assert_eq!(
            ksec_client_vm_ioctl(ALLOC_VM, &alloc_in, (&mut addr as *mut u64).cast(), 8),
            STATUS_SUCCESS
        );
        assert_ne!(addr, 0);

        let local = *b"lsa hands this to its caller";
        let mut copy_in = Vec::new();
        copy_in.extend_from_slice(&CURRENT_PROCESS.to_le_bytes());
        copy_in.extend_from_slice(&addr.to_le_bytes());
        copy_in.extend_from_slice(&(local.as_ptr() as u64).to_le_bytes());
        copy_in.extend_from_slice(&(local.len() as u32).to_le_bytes());
        copy_in.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            ksec_client_vm_ioctl(COPY_VM, &copy_in, ptr::null_mut(), 0),
            STATUS_SUCCESS
        );
        let copied = unsafe { std::slice::from_raw_parts(addr as *const u8, local.len()) };
        assert_eq!(copied, &local);

        let mut free_in = Vec::new();
        free_in.extend_from_slice(&CURRENT_PROCESS.to_le_bytes());
        free_in.extend_from_slice(&addr.to_le_bytes());
        assert_eq!(
            ksec_client_vm_ioctl(FREE_VM, &free_in, ptr::null_mut(), 0),
            STATUS_SUCCESS
        );
    }

    #[test]
    fn writable_windows_subtrees_match_whole_components() {
        assert_eq!(writable_windows_dir("temp\\x.tmp"), Some("Temp"));
        assert_eq!(writable_windows_dir("Temp"), Some("Temp"));
        assert_eq!(writable_windows_dir("Templates"), None);
        assert_eq!(
            writable_windows_dir("system32/microsoft/protect/S-1-5-18/User"),
            Some("System32\\Microsoft\\Protect")
        );
        assert_eq!(writable_windows_dir("System32\\Microsoft"), None);
        assert_eq!(writable_windows_dir("System32\\kernel32.dll"), None);
    }

    #[test]
    fn query_event_reports_type_and_state() {
        const NOTIFICATION_EVENT: u64 = 0;
        let mut h = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut h as *mut u64) as u64;
        a[3] = NOTIFICATION_EVENT;
        assert_eq!(dispatch_nt_syscall("NtCreateEvent", 0, &a), STATUS_SUCCESS);
        let query = |h: u64| {
            let mut info = [0u32; 2];
            let mut got = 0u32;
            let mut a = [0u64; 11];
            a[0] = h;
            a[2] = info.as_mut_ptr() as u64;
            a[3] = 8;
            a[4] = (&mut got as *mut u32) as u64;
            let st = dispatch_nt_syscall("NtQueryEvent", 0, &a);
            (st, info, got)
        };
        assert_eq!(query(h), (STATUS_SUCCESS, [0, 0], 8));
        let mut a = [0u64; 11];
        a[0] = h;
        assert_eq!(dispatch_nt_syscall("NtSetEvent", 0, &a), STATUS_SUCCESS);
        assert_eq!(query(h), (STATUS_SUCCESS, [0, 1], 8));

        // ObjectTypeInformation: size probe first, then the "Event" type name.
        const OBJECT_TYPE_INFORMATION: u64 = 2;
        let mut need = 0u32;
        let mut q = [0u64; 11];
        q[0] = h;
        q[1] = OBJECT_TYPE_INFORMATION;
        q[4] = (&mut need as *mut u32) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtQueryObject", 0, &q),
            STATUS_INFO_LENGTH_MISMATCH
        );
        let mut buf = vec![0u8; need as usize];
        q[2] = buf.as_mut_ptr() as u64;
        q[3] = u64::from(need);
        assert_eq!(dispatch_nt_syscall("NtQueryObject", 0, &q), STATUS_SUCCESS);
        let name_len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
        let name_ptr = u64::from_le_bytes(buf[8..16].try_into().unwrap()) as *const u16;
        let name = unsafe { std::slice::from_raw_parts(name_ptr, name_len / 2) };
        assert_eq!(String::from_utf16_lossy(name), "Event");

        assert_eq!(dispatch_nt_syscall("NtClose", 0, &a), STATUS_SUCCESS);
    }

    #[test]
    fn token_queries_report_the_handle_token() {
        let system = token::TokenData::local_system();
        let mut buf = [0u8; 64];
        let mut need = 0u32;
        assert_eq!(
            write_token_sid_struct(ptr::null_mut(), 0, &mut need, 16, &system.user),
            STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(need, 28);
        assert_eq!(
            write_token_sid_struct(buf.as_mut_ptr(), buf.len(), &mut need, 16, &system.user),
            STATUS_SUCCESS
        );
        let sid_ptr = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        assert_eq!(sid_ptr, buf.as_ptr() as u64 + 16);
        assert_eq!(&buf[16..28], system.user.as_slice());
        // Tests run without GLASSBONE_TOKEN: the interactive user.
        assert!(!process_token().is_local_system());

        // A created token's identity is what a query on its handle returns.
        let h = alloc_handle(NtObject::Token {
            impersonation: false,
            data: Arc::new(system.clone()),
        });
        let query = |class: u32| {
            let mut out = vec![0u8; 1024];
            let mut got = 0u32;
            let mut a = [0u64; 11];
            a[0] = h;
            a[1] = u64::from(class);
            a[2] = out.as_mut_ptr() as u64;
            a[3] = out.len() as u64;
            a[4] = (&mut got as *mut u32) as u64;
            assert_eq!(nt_query_information_token(&a), STATUS_SUCCESS);
            out.truncate(got as usize);
            out
        };
        assert_eq!(&query(1)[16..28], system.user.as_slice());
        let groups = query(2);
        assert_eq!(
            u32::from_le_bytes(groups[0..4].try_into().unwrap()) as usize,
            system.groups.len()
        );
        let privs = query(TOKEN_PRIVILEGES_CLASS);
        assert_eq!(
            u32::from_le_bytes(privs[0..4].try_into().unwrap()) as usize,
            system.privileges.len()
        );
        let stats = query(TOKEN_STATISTICS_CLASS);
        assert_eq!(
            u64::from_le_bytes(stats[8..16].try_into().unwrap()),
            token::SYSTEM_LOGON_LUID
        );

        // Cross-process duplication carries the identity in a "tok" spec.
        let spec = format!("tok 0 {}", system.to_spec());
        let (obj, _) = import_handle_from_spec(&spec).unwrap();
        assert!(matches!(obj, NtObject::Token { data, impersonation: false } if *data == system));
        let mut a = [0u64; 11];
        a[0] = h;
        assert_eq!(dispatch_nt_syscall("NtClose", 0, &a), STATUS_SUCCESS);
    }

    #[test]
    fn host_paths_map_to_the_drives_windows_code_sees() {
        let root = Path::new("/srv/sysroot/Windows");
        let drive_c = Path::new("/home/u/.local/state/glassbone/drive_c");
        assert_eq!(
            host_path_to_win32(
                "/srv/sysroot/Windows/System32/lsass.exe",
                Some(root),
                drive_c
            ),
            "C:\\Windows\\System32\\lsass.exe"
        );
        assert_eq!(
            host_path_to_win32(
                "/srv/sysroot/windows/system32/lsass.exe",
                Some(root),
                drive_c
            ),
            "C:\\Windows\\system32\\lsass.exe"
        );
        assert_eq!(
            host_path_to_win32(
                "/home/u/.local/state/glassbone/drive_c/Program Files/app.exe",
                Some(root),
                drive_c
            ),
            "C:\\Program Files\\app.exe"
        );
        assert_eq!(
            host_path_to_win32("/srv/sysroot/WindowsApps/x.exe", Some(root), drive_c),
            "Z:\\srv\\sysroot\\WindowsApps\\x.exe"
        );
        assert_eq!(
            host_path_to_win32("/opt/steam/steam.exe", None, drive_c),
            "Z:\\opt\\steam\\steam.exe"
        );
    }

    #[test]
    fn symlinks_resolve_existing_drives_and_reject_devices() {
        assert_eq!(
            symlink_target("\\DosDevices\\C:"),
            Ok(VOLUME_DEVICE.to_string())
        );
        assert_eq!(symlink_target("\\??\\Z:"), Ok(VOLUME_DEVICE.to_string()));
        assert_eq!(
            symlink_target("\\KnownDlls\\KnownDllPath"),
            Ok("C:\\Windows\\System32".to_string())
        );
        assert_eq!(
            symlink_target("\\DosDevices\\Q:"),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );
        // A device is not a link: following C: ends at the volume instead of looping.
        assert_eq!(symlink_target(VOLUME_DEVICE), Err(0xC000_0024u32 as i32));
    }

    #[test]
    fn registry_journal_keeps_key_class_names() {
        let key = "\\registry\\machine\\system\\controlset001\\control\\lsa\\jd";
        let class: Vec<u16> = "1a2b3c4d".encode_utf16().collect();
        let buf = reg_record(key, "", REG_KEY_CREATE_TYPE, &utf16_le_bytes(&class));
        let mut map = RegOverlay::default();
        assert_eq!(apply_reg_records(&buf, &mut map), (buf.len(), 1));
        assert_eq!(map.class_of(key), Some(&class));
        assert!(map.key_exists(key));
        assert!(
            map.subkeys("\\registry\\machine\\system\\controlset001\\control\\lsa")
                .any(|c| c == "jd")
        );
        assert!(
            map.values_of(key).next().is_none(),
            "a class is not a value"
        );
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn registry_journal_delete_masks_hive_and_recreate_keeps_new_class() {
        let lsa = "\\registry\\machine\\system\\currentcontrolset\\control\\lsa";
        let jd = format!("{lsa}\\jd");
        let class: Vec<u16> = "5c2a6a45".encode_utf16().collect();
        let mut buf = reg_record(&jd, "lookup", 3, b"old");
        buf.extend(reg_record(&jd, "", REG_KEY_DELETE_TYPE, &[]));
        let mut map = RegOverlay::default();
        apply_reg_records(&buf, &mut map);
        assert!(!map.key_exists(&jd));
        assert!(map.get(&jd, "lookup").is_none());
        assert!(!map.subkeys(lsa).any(|c| c == "jd"));
        // The hive copy is hidden under either spelling of the control set.
        assert!(map.hive_masked("\\registry\\machine\\system\\controlset001\\control\\lsa\\jd"));
        assert!(map.hive_masked(&format!("{jd}\\child")));
        assert!(!map.hive_masked(lsa));

        let again = reg_record(&jd, "", REG_KEY_CREATE_TYPE, &utf16_le_bytes(&class));
        apply_reg_records(&again, &mut map);
        assert!(map.key_exists(&jd));
        assert_eq!(map.class_of(&jd), Some(&class));
        assert!(
            map.hive_masked(&jd),
            "a re-created key does not show the old hive data"
        );
    }

    #[test]
    fn registry_overlay_indexes_keys_subkeys_and_values() {
        let mut o = RegOverlay::default();
        o.insert(
            "\\registry\\machine\\software\\vendor\\app".into(),
            "path".into(),
            1,
            b"x".to_vec(),
        );
        o.insert(
            "\\registry\\machine\\software\\vendor\\tool".into(),
            "".into(),
            4,
            vec![1, 0, 0, 0],
        );
        assert!(o.key_exists("\\registry\\machine\\software\\vendor"));
        assert!(o.key_exists("\\registry\\machine\\software\\vendor\\app"));
        assert!(!o.key_exists("\\registry\\machine\\software\\other"));
        let mut subs: Vec<&String> = o.subkeys("\\registry\\machine\\software\\vendor").collect();
        subs.sort();
        assert_eq!(subs, ["app", "tool"]);
        let vals: Vec<&String> = o
            .values_of("\\registry\\machine\\software\\vendor\\app")
            .map(|(n, _)| n)
            .collect();
        assert_eq!(vals, ["path"]);
        o.remove("\\registry\\machine\\software\\vendor\\app", "path");
        assert_eq!(
            o.values_of("\\registry\\machine\\software\\vendor\\app")
                .count(),
            0
        );
        assert_eq!(o.len(), 1);
    }

    #[test]
    fn registry_journal_appends_and_replays_other_writers() {
        let key = format!(
            "\\registry\\machine\\software\\gbtest_journal_{}",
            std::process::id()
        );
        let path = user_reg_path();
        with_nt(|st| persist_reg_set(st, &key, "a", 1, b"one"));
        let before = std::fs::read(&path).unwrap();
        with_nt(|st| persist_reg_set(st, &key, "a", 1, b"two"));
        let after = std::fs::read(&path).unwrap();
        // Appended, not rewritten: the earlier bytes are untouched.
        assert!(after.len() > before.len());
        assert_eq!(&after[..before.len()], &before[..]);

        // Another process appends a record; our next sync picks up only the new tail.
        let other = reg_record(&key, "b", 4, &7u32.to_le_bytes());
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&other)
            .unwrap();
        with_nt(|st| {
            sync_persisted_user_reg(st);
            let a = st.persisted_reg.get(&key, "a").cloned();
            let b = st.persisted_reg.get(&key, "b").cloned();
            assert_eq!(a, Some((1, b"two".to_vec())));
            assert_eq!(b, Some((4, 7u32.to_le_bytes().to_vec())));
        });

        // Deletion is a tombstone that a fresh reader honours.
        with_nt(|st| persist_reg_delete(st, &key, "a"));
        let raw = std::fs::read(&path).unwrap();
        let mut fresh = RegOverlay::default();
        apply_reg_records(&raw[REG_JOURNAL_MAGIC.len()..], &mut fresh);
        assert!(!fresh.contains(&key, "a"));
        assert!(fresh.contains(&key, "b"));
    }

    #[test]
    fn handle_flag_protect_from_close_roundtrip() {
        let mut h = 0u64;
        let mut args = [0u64; 11];
        args[0] = (&mut h as *mut u64) as u64;
        args[1] = 0x1F_000F;
        assert_eq!(
            dispatch_nt_syscall("NtCreateDebugObject", 0, &args),
            STATUS_SUCCESS
        );

        let query = |h: u64| -> (i32, [u8; 2], u32) {
            let mut info = [0xAAu8; 2];
            let mut ret_len = 0u32;
            let mut q = [0u64; 11];
            q[0] = h;
            q[1] = OBJECT_HANDLE_FLAG_INFORMATION_CLASS as u64;
            q[2] = info.as_mut_ptr() as u64;
            q[3] = info.len() as u64;
            q[4] = (&mut ret_len as *mut u32) as u64;
            (dispatch_nt_syscall("NtQueryObject", 0, &q), info, ret_len)
        };
        let set = |h: u64, info: [u8; 2]| -> i32 {
            let mut s = [0u64; 11];
            s[0] = h;
            s[1] = OBJECT_HANDLE_FLAG_INFORMATION_CLASS as u64;
            s[2] = info.as_ptr() as u64;
            s[3] = info.len() as u64;
            dispatch_nt_syscall("NtSetInformationObject", 0, &s)
        };

        assert_eq!(query(h), (STATUS_SUCCESS, [0, 0], 2));
        assert_eq!(set(h, [0, 1]), STATUS_SUCCESS);
        assert_eq!(query(h), (STATUS_SUCCESS, [0, 1], 2));

        let mut close_args = [0u64; 11];
        close_args[0] = h;
        assert_eq!(
            dispatch_nt_syscall("NtClose", 0, &close_args),
            STATUS_HANDLE_NOT_CLOSABLE
        );
        // Still open: flags are intact; clearing protection lets the close succeed.
        assert_eq!(query(h), (STATUS_SUCCESS, [0, 1], 2));
        assert_eq!(set(h, [1, 0]), STATUS_SUCCESS);
        assert_eq!(query(h), (STATUS_SUCCESS, [1, 0], 2));
        assert_eq!(
            dispatch_nt_syscall("NtClose", 0, &close_args),
            STATUS_SUCCESS
        );
        assert_eq!(query(h), (STATUS_SUCCESS, [0, 0], 2));
    }

    #[test]
    fn scmd_rpc_delegates_load_ioctl_and_unload() {
        let sock_path = std::env::temp_dir().join(format!(
            "gbexec_scmd_client_test_{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            for expected_op in [
                GB_SCMD_OP_LOAD_DRIVER,
                GB_SCMD_OP_DEVICE_IOCTL,
                GB_SCMD_OP_UNLOAD_DRIVER,
            ] {
                let (mut s, _) = listener.accept().unwrap();
                let mut hb = [0u8; GbScmdReqHeader::SIZE];
                s.read_exact(&mut hb).unwrap();
                let req = GbScmdReqHeader::from_le_bytes(&hb);
                assert_eq!(req.magic, GB_SCMD_MAGIC);
                assert_eq!(req.version, GB_SCMD_VERSION);
                assert_eq!(req.op, expected_op);
                let mut name = vec![0u8; req.name_len as usize];
                s.read_exact(&mut name).unwrap();
                let mut payload = vec![0u8; req.payload_len as usize];
                if !payload.is_empty() {
                    s.read_exact(&mut payload).unwrap();
                }
                let (dev, out): (&str, Vec<u8>) = match expected_op {
                    GB_SCMD_OP_LOAD_DRIVER => ("\\Device\\MockDrv", Vec::new()),
                    GB_SCMD_OP_DEVICE_IOCTL => ("", payload),
                    _ => ("", Vec::new()),
                };
                let resp = GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: STATUS_SUCCESS,
                    driver_id: 7,
                    dev_name_len: dev.len() as u32,
                    out_bytes: out.len() as u32,
                };
                s.write_all(&resp.to_le_bytes()).unwrap();
                s.write_all(dev.as_bytes()).unwrap();
                s.write_all(&out).unwrap();
            }
        });

        let sock_s = sock_path.to_string_lossy().into_owned();
        let (r1, dev, _) = scmd_rpc_at(
            &sock_s,
            GB_SCMD_OP_LOAD_DRIVER,
            0,
            "MockDrv",
            b"/tmp/mock.sys",
            0,
            0,
        )
        .unwrap();
        assert_eq!(r1.errno, 0);
        assert_eq!(r1.driver_id, 7);
        assert_eq!(dev, "\\Device\\MockDrv");

        let (r2, _, out) = scmd_rpc_at(
            &sock_s,
            GB_SCMD_OP_DEVICE_IOCTL,
            gb_irp_pack_flags(GB_IRP_OP_IOCTL, 3),
            "MockDrv",
            b"HELLO",
            0x22_2004,
            16,
        )
        .unwrap();
        assert_eq!(r2.errno, 0);
        assert_eq!(out, b"HELLO");

        let (r3, _, _) =
            scmd_rpc_at(&sock_s, GB_SCMD_OP_UNLOAD_DRIVER, 0, "MockDrv", &[], 0, 0).unwrap();
        assert_eq!(r3.errno, 0);

        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn nt_wildcard_matches_dos_dot_star_and_qm() {
        // KernelBase!FindFirstFileExW("*.pkg") passes '<"pkg' (DOS_STAR + DOS_DOT + "pkg").
        assert!(win_wildcard_match("<\"pkg", "w64_battery_056f_0.pkg"));
        assert!(win_wildcard_match("<\"pkg", "foo.bar.pkg"));
        assert!(!win_wildcard_match("<\"pkg", "foo_pkg"));
        assert!(!win_wildcard_match("<\"pkg", "w64_battery_056f_0.txt"));
        assert!(win_wildcard_match("*.pkg", "w64_battery_056f_0.pkg"));
        assert!(win_wildcard_match("<\"<", "readme"));
        assert!(win_wildcard_match("<\"<", "a.b"));
        assert!(win_wildcard_match("foo\"", "foo"));
        assert!(win_wildcard_match("foo\"", "foo."));
        assert!(!win_wildcard_match("foo\"", "foo.txt"));
        assert!(win_wildcard_match("foo>>>.txt", "foo.txt"));
        assert!(win_wildcard_match("foo>>>.txt", "foo12.txt"));
        assert!(!win_wildcard_match("foo>>>.txt", "foo1234.txt"));
    }

    #[test]
    fn named_pipe_socket_path_handles_dosdevices_and_global() {
        assert_eq!(
            named_pipe_socket_path("\\DosDevices\\pipe\\BattlEye"),
            Some(PathBuf::from("/tmp/gb_ntpipe_battleye"))
        );
        assert_eq!(
            named_pipe_socket_path("\\Global??\\pipe\\BattlEye"),
            Some(PathBuf::from("/tmp/gb_ntpipe_battleye"))
        );
        assert_eq!(
            named_pipe_socket_path("\\??\\PIPE\\BattlEye"),
            Some(PathBuf::from("/tmp/gb_ntpipe_battleye"))
        );
        assert_eq!(
            named_pipe_socket_path("\\Device\\NamedPipe\\BattlEye"),
            Some(PathBuf::from("/tmp/gb_ntpipe_battleye"))
        );
    }

    #[test]
    fn seqpacket_named_pipe_preserves_messages_and_short_read_remainder() {
        let sock_path =
            std::env::temp_dir().join(format!("gb_ntpipe_seq_test_{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixPipeListener::bind(&sock_path, true).expect("bind seqpacket");
        let (client, is_msg) = connect_unix_pipe(&sock_path).expect("connect seqpacket");
        assert!(is_msg);
        assert!(is_seqpacket_socket(client.as_raw_fd()));
        let server = listener.accept_nonblocking().expect("accept seqpacket");
        assert!(is_seqpacket_socket(server.as_raw_fd()));

        // Send two back-to-back messages before the reader reads either.
        let mut cw = client;
        cw.write_all(b"HELLO").unwrap();
        cw.write_all(b"WORLD123").unwrap();

        let rem = Arc::new(Mutex::new(Vec::new()));
        let mut buf = [0u8; 64];

        // First read gets ONLY the first message ("HELLO"), never merged with "WORLD123".
        let (st1, n1) = read_seqpacket_pipe(
            server.as_raw_fd(),
            &rem,
            1,
            false,
            buf.as_mut_ptr(),
            buf.len(),
            STATUS_PIPE_BROKEN,
        )
        .unwrap();
        assert_eq!(st1, STATUS_SUCCESS);
        assert_eq!(&buf[..n1], b"HELLO");

        // Short read (3 bytes) on second message ("WORLD123") returns STATUS_BUFFER_OVERFLOW
        // and preserves the remaining 5 bytes for the next read.
        let mut short = [0u8; 3];
        let (st2, n2) = read_seqpacket_pipe(
            server.as_raw_fd(),
            &rem,
            1,
            false,
            short.as_mut_ptr(),
            short.len(),
            STATUS_PIPE_BROKEN,
        )
        .unwrap();
        assert_eq!(st2, STATUS_BUFFER_OVERFLOW);
        assert_eq!(&short[..n2], b"WOR");

        let (st3, n3) = read_seqpacket_pipe(
            server.as_raw_fd(),
            &rem,
            1,
            false,
            buf.as_mut_ptr(),
            buf.len(),
            STATUS_PIPE_BROKEN,
        )
        .unwrap();
        assert_eq!(st3, STATUS_SUCCESS);
        assert_eq!(&buf[..n3], b"LD123");

        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn ksec_cng_func_name_handles_null_sentinel_and_utf16_offset() {
        // NULL pszFunction is encoded as u64::MAX (0xFFFF_FFFF_FFFF_FFFF) in KsecDD 0x390400.
        let mut null_req = vec![0u8; 48];
        null_req[0x00..0x04].copy_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        null_req[0x04..0x08].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        null_req[0x10..0x14].copy_from_slice(&6u32.to_le_bytes());
        null_req[0x18..0x20].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse_ksec_cng_func_name(&null_req), None);

        // Explicit UTF-16LE function name at offset 0x30.
        let mut sha_req = vec![0u8; 48];
        sha_req[0x18..0x20].copy_from_slice(&48u64.to_le_bytes());
        for ch in "SHA256\0".encode_utf16() {
            sha_req.extend_from_slice(&ch.to_le_bytes());
        }
        assert_eq!(
            parse_ksec_cng_func_name(&sha_req).as_deref(),
            Some("SHA256")
        );
    }

    #[test]
    fn nt_device_leaf_and_path_translation_handle_multibyte_utf8_without_panicking() {
        // Multi-byte UTF-8 where ASCII prefix lengths (4, 8, 10, 11, 12, 22) land mid-character.
        assert_eq!(extract_nt_device_leaf("abcdef蝮xyz"), None);
        assert_eq!(extract_nt_device_leaf("\\??\\蝮"), Some("蝮"));
        assert_eq!(
            extract_nt_device_leaf("\\Device\\BattlEye"),
            Some("BattlEye")
        );
        assert_eq!(extract_nt_device_leaf("\\Device\\PIPE\\foo"), None);
        assert_eq!(extract_nt_device_leaf("蝮蝮蝮蝮蝮蝮蝮蝮"), None);
        let _ = nt_path_to_linux(0, "abcdef蝮xyz");
        let _ = nt_path_to_linux(0, "蝮蝮蝮蝮蝮蝮蝮蝮");
        let _ = nt_path_to_linux(0, "\\Device\\HarddiskVolume1\\蝮test");
    }

    #[test]
    fn overlapped_named_pipe_read_without_iocp_pends_and_signals_event() {
        let sock_path =
            std::env::temp_dir().join(format!("gb_ntpipe_ovl_ev_test_{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = Arc::new(UnixPipeListener::bind(&sock_path, true).expect("bind seqpacket"));
        let (mut client, is_msg) = connect_unix_pipe(&sock_path).expect("connect seqpacket");
        assert!(is_msg);
        let server_stream = listener.accept_nonblocking().expect("accept");

        let pipe_h = alloc_handle(NtObject::NamedPipeServer {
            listener,
            stream: Arc::new(Mutex::new(Some(server_stream))),
            path: sock_path.clone(),
            overlapped: true,
        });
        with_nt(|st| {
            st.pipe_modes.insert(pipe_h, (1, 0));
            st.pipe_msg_rem
                .insert(pipe_h, Arc::new(Mutex::new(Vec::new())));
        });
        let ev_state = Arc::new((Mutex::new(true), Condvar::new()));
        let ev_h = alloc_handle(NtObject::Event {
            state: Arc::clone(&ev_state),
            manual_reset: true,
            shm_ptr: 0,
        });

        let mut iosb = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut buf = [0u8; 64];
        let mut args = [0u64; 11];
        args[0] = pipe_h;
        args[1] = ev_h;
        args[4] = &mut iosb as *mut IoStatusBlock as u64;
        args[5] = buf.as_mut_ptr() as u64;
        args[6] = buf.len() as u64;

        // With no client data yet, overlapped NtReadFile must return STATUS_PENDING
        // and reset the manual-reset event rather than blocking the calling thread.
        let st = nt_read_file(&args);
        assert_eq!(st, 0x0000_0103); // STATUS_PENDING
        assert!(!*ev_state.0.lock().unwrap());

        // Client writes a message; epoll reactor must complete IOSB and signal ev_h.
        client.write_all(b"ASYNC_OK").unwrap();
        let mut g = ev_state.0.lock().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !*g {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for overlapped pipe event"
            );
            let (ng, _) = ev_state.1.wait_timeout(g, rem).unwrap();
            g = ng;
        }
        drop(g);
        assert_eq!(iosb.status, STATUS_SUCCESS as usize);
        assert_eq!(iosb.information, 8);
        assert_eq!(&buf[..8], b"ASYNC_OK");

        IocpAsyncReactor::global().cancel_handle(pipe_h, None, false);
        with_nt(|st| {
            st.handles.remove(&pipe_h);
            st.handles.remove(&ev_h);
            st.pipe_modes.remove(&pipe_h);
            st.pipe_msg_rem.remove(&pipe_h);
        });
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn scm_live_service_state_syncs_across_processes() {
        let svc = format!("gb_test_svc_{}", std::process::id());
        let my_pid = std::process::id();
        write_scm_service_state(&svc, my_pid, 4);
        let mut entry = ScmServiceEntry {
            name: svc.clone(),
            display_name: svc.clone(),
            image_path: "C:\\Windows\\System32\\svchost.exe".into(),
            service_type: 0x10,
            start_type: 3,
            current_state: 1,
            pid: None,
        };
        refresh_live_scm_service_state(&mut entry);
        assert_eq!(entry.current_state, 4);
        assert_eq!(entry.pid, Some(my_pid));

        clear_scm_service_state(&svc);
        entry.pid = Some(999_999_999);
        refresh_live_scm_service_state(&mut entry);
        assert_eq!(entry.current_state, 1);
        assert_eq!(entry.pid, None);
    }

    #[test]
    fn process_exit_code_preserves_full_32bit_dword() {
        let fake_pid = 0x7FFF_0000u32 | (std::process::id() & 0xFFFF);
        clear_process_exit_code(fake_pid);
        assert_eq!(read_process_exit_code(fake_pid), None);

        // Full 32-bit Windows exit codes (e.g. child PID 5700 = 0x1644, which Linux _exit truncates to 68).
        record_process_exit_code(fake_pid, 5700);
        assert_eq!(read_process_exit_code(fake_pid), Some(5700));

        record_process_exit_code(fake_pid, 0xC000_0005);
        assert_eq!(read_process_exit_code(fake_pid), Some(0xC000_0005));

        clear_process_exit_code(fake_pid);
    }
}
