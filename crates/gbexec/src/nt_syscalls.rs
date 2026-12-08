//! Generic Windows NT 10.0 / 11 native syscall engine for real unmodified `ntdll.dll`
//! and full Windows `System32` DLL stacks.
//!
//! When `gbexec` loads real Microsoft `ntdll.dll` from `--sysroot`, every `Nt*` export
//! is scanned dynamically for its runtime SSN (`mov r10, rcx; mov eax, <ssn>`), so this
//! dispatcher works across Windows builds without hardcoded syscall numbers.

use crate::runtime::{
    _exit, MAIN_EXE_PATH, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE,
    TRACE_SYSCALLS, getpid, handle_nt_alloc_vm, handle_nt_alloc_vm_aligned, handle_nt_free_vm,
    handle_nt_protect_vm, invoke_kernel_nt_syscall, mmap, munmap, syscall,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use glassbone_uapi::{
    GB_STD_ERROR_HANDLE, GB_STD_INPUT_HANDLE, GB_STD_OUTPUT_HANDLE, NT_SSN_DELAY_EXECUTION,
    NT_SSN_QUERY_PERFORMANCE_COUNTER,
};
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_WAIT_0: i32 = 0;
pub const STATUS_TIMEOUT: i32 = 0x0000_0102;
pub const STATUS_IMAGE_NOT_AT_BASE: i32 = 0x4000_0003;
pub const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
pub const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
pub const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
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

pub fn set_windows_root(root: PathBuf) {
    let cfg = root.join("System32").join("config");
    let sw = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SOFTWARE"));
    let sys = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "SYSTEM"));
    let def = crate::regf::RegfHive::open(&resolve_ci_path(&cfg, "DEFAULT"));
    let loaded_cnt =
        usize::from(sw.is_some()) + usize::from(sys.is_some()) + usize::from(def.is_some());
    let ca_cnt = with_nt(|st| {
        st.hive_software = sw;
        st.hive_system = sys;
        st.hive_default = def;
        load_linux_root_certs_into_registry(st)
    });
    if loaded_cnt > 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-reg] mounted {loaded_cnt} real Windows 11 registry hives (SOFTWARE/SYSTEM/DEFAULT) + {ca_cnt} Linux Root CAs"
        );
    }
    if let Ok(mut g) = WINDOWS_ROOT_DIR.lock() {
        *g = Some(root);
    }
}

pub fn set_peb_address(peb: u64) {
    PEB_ADDRESS.store(peb, Ordering::Release);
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
    });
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

type IocpQueue = Arc<(Mutex<VecDeque<(u64, u64, i32, usize)>>, Condvar)>;

struct WorkerFactoryState {
    iocp: IocpQueue,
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
    },
    Semaphore {
        state: Arc<(Mutex<(i32, i32)>, Condvar)>,
    },
    RegKey {
        path: String,
    },
    Token,
    Directory,
    SymLink(String),
    IoCompletion {
        queue: IocpQueue,
    },
    WorkerFactory {
        wf: Arc<WorkerFactoryState>,
    },
    WaitCompletionPacket {
        target_h: Option<u64>,
        iocp: Option<IocpQueue>,
        apc_ctx: u64,
    },
    KsecDD,
    NullDev,
    NamedPipeServer {
        listener: Arc<UnixListener>,
        stream: Arc<Mutex<Option<File>>>,
        path: PathBuf,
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
}

impl NtObject {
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
            Self::Mutant { state } => Self::Mutant {
                state: Arc::clone(state),
            },
            Self::Semaphore { state } => Self::Semaphore {
                state: Arc::clone(state),
            },
            Self::RegKey { path } => Self::RegKey { path: path.clone() },
            Self::Token => Self::Token,
            Self::Directory => Self::Directory,
            Self::SymLink(s) => Self::SymLink(s.clone()),
            Self::IoCompletion { queue } => Self::IoCompletion {
                queue: Arc::clone(queue),
            },
            Self::WorkerFactory { wf } => Self::WorkerFactory { wf: Arc::clone(wf) },
            Self::WaitCompletionPacket {
                target_h,
                iocp,
                apc_ctx,
            } => Self::WaitCompletionPacket {
                target_h: *target_h,
                iocp: iocp.as_ref().map(Arc::clone),
                apc_ctx: *apc_ctx,
            },
            Self::KsecDD => Self::KsecDD,
            Self::NullDev => Self::NullDev,
            Self::NamedPipeServer {
                listener,
                stream,
                path,
            } => Self::NamedPipeServer {
                listener: Arc::clone(listener),
                stream: Arc::clone(stream),
                path: path.clone(),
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
        }
    }
}

type ThreadSyncPair = (
    Arc<(Mutex<Option<u32>>, Condvar)>,
    Arc<(Mutex<bool>, Condvar)>,
);

struct NtState {
    handles: HashMap<u64, NtObject>,
    named_events: HashMap<String, u64>,
    named_mutants: HashMap<String, u64>,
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
    reg_values: HashMap<(String, String), (u32, Vec<u8>)>,
    reg_subkeys: HashMap<String, Vec<String>>,
    thread_alerts: HashMap<u32, Arc<(Mutex<bool>, Condvar)>>,
    keyed_waiters: HashMap<usize, Arc<(Mutex<bool>, Condvar)>>,
    thread_tebs: Vec<(u32, u64)>,
    thread_sync: HashMap<u32, ThreadSyncPair>,
    event_wait_packets: HashMap<u64, Vec<WaitAssoc>>,
    iocp_factories: HashMap<usize, Arc<WorkerFactoryState>>,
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

        let lang = "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\language";
        put_sz(&mut reg_values, lang, "Default", "0409");
        put_sz(&mut reg_values, lang, "InstallLanguage", "0409");

        Self {
            handles: HashMap::new(),
            named_events: HashMap::new(),
            named_mutants: HashMap::new(),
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
            reg_values,
            reg_subkeys: HashMap::new(),
            thread_alerts: HashMap::new(),
            keyed_waiters: HashMap::new(),
            thread_tebs: Vec::new(),
            thread_sync: HashMap::new(),
            event_wait_packets: HashMap::new(),
            iocp_factories: HashMap::new(),
        }
    }
}

static NT_STATE: Mutex<Option<NtState>> = Mutex::new(None);

fn with_nt<R>(f: impl FnOnce(&mut NtState) -> R) -> R {
    let mut g = NT_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(NtState::new);
    f(st)
}

fn alloc_handle(obj: NtObject) -> u64 {
    let h = NEXT_NT_HANDLE.fetch_add(4, Ordering::Relaxed);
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
    Some(String::from_utf16_lossy(slice))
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

/// Convert an NT object path (`\??\C:\Windows\...`, `\SystemRoot\...`, `\??\Z:\...`, etc.)
/// into a host Linux `PathBuf`, resolving `C:\Windows\*` directly into the extracted Windows ISO sysroot.
pub fn nt_path_to_linux(root_handle: u64, raw: &str) -> PathBuf {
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
        if s.len() >= pfx.len() && s[..pfx.len()].eq_ignore_ascii_case(pfx) {
            s = &s[pfx.len()..];
            break;
        }
    }

    let win_root = WINDOWS_ROOT_DIR.lock().ok().and_then(|g| g.clone());

    if s.len() >= 11 && s[..11].eq_ignore_ascii_case("\\SystemRoot") {
        let rest = s[11..].trim_start_matches(['\\', '/']);
        if let Some(wr) = win_root {
            return resolve_ci_path(&wr, rest);
        }
    }
    if s.len() >= 10 && s[..10].eq_ignore_ascii_case("C:\\Windows") {
        let rest = s[10..].trim_start_matches(['\\', '/']);
        if let Some(wr) = win_root {
            return resolve_ci_path(&wr, rest);
        }
    }
    if s.len() >= 2 && s.as_bytes()[1] == b':' {
        let drive = s.as_bytes()[0].to_ascii_uppercase();
        let rest = s[2..].trim_start_matches(['\\', '/']);
        if drive == b'C'
            && let Some(wr) = win_root.as_ref().and_then(|p| p.parent())
        {
            return resolve_ci_path(wr, rest);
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
    if raw_name.eq_ignore_ascii_case("\\Device\\ConDrv")
        || raw_name
            .to_ascii_lowercase()
            .starts_with("\\device\\condrv\\")
        || raw_name.eq_ignore_ascii_case("CONOUT$")
        || raw_name.eq_ignore_ascii_case("CONIN$")
        || root_h == GB_STD_OUTPUT_HANDLE
        || root_h == GB_STD_INPUT_HANDLE
        || root_h == GB_STD_ERROR_HANDLE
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

    if raw_name.eq_ignore_ascii_case("\\Device\\Null")
        || raw_name.eq_ignore_ascii_case("NUL")
        || raw_name
            .to_ascii_lowercase()
            .starts_with("\\device\\deviceapi")
    {
        let h = alloc_handle(NtObject::NullDev);
        if !out_handle.is_null() {
            unsafe { *out_handle = h };
        }
        write_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }

    // Windows Named Pipe client open: \??\PIPE\<name> or \Device\NamedPipe\<name>
    if let Some(sock_path) = named_pipe_socket_path(&raw_name) {
        if let Ok(stream) = UnixStream::connect(&sock_path) {
            let f = unsafe { File::from_raw_fd(stream.into_raw_fd()) };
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

    let want_write = (desired_access & 0x4000_0002) != 0 || create_disp != 1;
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
            write_iosb(iosb, st, 0);
            return st;
        }
    };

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

fn named_pipe_socket_path(raw_name: &str) -> Option<PathBuf> {
    let lower = raw_name.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("\\??\\pipe\\") {
        r
    } else if let Some(r) = lower.strip_prefix("\\device\\namedpipe\\") {
        r
    } else {
        lower.strip_prefix("\\\\.\\pipe\\")?
    };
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
    let (_, raw_name) = read_obj_attr_path(oa);
    let sock_path = named_pipe_socket_path(&raw_name)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/gb_ntpipe_anon_{}", unsafe { getpid() })));
    let _ = std::fs::remove_file(&sock_path);
    let Ok(listener) = UnixListener::bind(&sock_path) else {
        write_iosb(iosb, STATUS_ACCESS_DENIED, 0);
        return STATUS_ACCESS_DENIED;
    };
    let h = alloc_handle(NtObject::NamedPipeServer {
        listener: Arc::new(listener),
        stream: Arc::new(Mutex::new(None)),
        path: sock_path,
    });
    if !out_handle.is_null() {
        unsafe { *out_handle = h };
    }
    write_iosb(iosb, STATUS_SUCCESS, 2); // FILE_CREATED
    STATUS_SUCCESS
}

fn nt_read_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    let iosb = args[4] as *mut IoStatusBlock;
    let buf = args[5] as *mut u8;
    let len = (args[6] as u32) as usize;
    let byte_off_ptr = args[7] as *const i64;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if h == GB_STD_INPUT_HANDLE || h == NT_STDIN_HANDLE {
        let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        let n = std::io::stdin().read(slice).unwrap_or(0);
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    let pipe_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::NamedPipeServer {
            listener, stream, ..
        }) => Some((Arc::clone(listener), Arc::clone(stream))),
        _ => None,
    });
    if let Some((listener, stream_slot)) = pipe_opt {
        let mut g = stream_slot.lock().unwrap();
        if g.is_none()
            && let Ok((s, _)) = listener.accept()
        {
            *g = Some(unsafe { File::from_raw_fd(s.into_raw_fd()) });
        }
        if let Some(f) = g.as_mut() {
            let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
            return match f.read(slice) {
                Ok(0) if len > 0 => {
                    write_iosb(iosb, STATUS_END_OF_FILE, 0);
                    STATUS_END_OF_FILE
                }
                Ok(n) => {
                    write_iosb(iosb, STATUS_SUCCESS, n);
                    STATUS_SUCCESS
                }
                Err(_) => {
                    write_iosb(iosb, STATUS_END_OF_FILE, 0);
                    STATUS_END_OF_FILE
                }
            };
        }
        return STATUS_INVALID_HANDLE;
    }
    with_nt(|st| {
        let Some(NtObject::File { file: Some(f), .. }) = st.handles.get_mut(&h) else {
            return STATUS_INVALID_HANDLE;
        };
        if !byte_off_ptr.is_null() {
            let off = unsafe { *byte_off_ptr };
            if off >= 0 {
                let _ = f.seek(SeekFrom::Start(off as u64));
            }
        }
        let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        match f.read(slice) {
            Ok(0) if len > 0 => {
                write_iosb(iosb, STATUS_END_OF_FILE, 0);
                STATUS_END_OF_FILE
            }
            Ok(n) => {
                write_iosb(iosb, STATUS_SUCCESS, n);
                STATUS_SUCCESS
            }
            Err(_) => {
                write_iosb(iosb, STATUS_END_OF_FILE, 0);
                STATUS_END_OF_FILE
            }
        }
    })
}

fn nt_write_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    let iosb = args[4] as *mut IoStatusBlock;
    let buf = args[5] as *const u8;
    let len = (args[6] as u32) as usize;
    let byte_off_ptr = args[7] as *const i64;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    if h == GB_STD_OUTPUT_HANDLE || h == NT_STDOUT_HANDLE {
        let n = std::io::stdout().write(slice).unwrap_or(0);
        let _ = std::io::stdout().flush();
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    if h == GB_STD_ERROR_HANDLE || h == NT_STDERR_HANDLE {
        let n = std::io::stderr().write(slice).unwrap_or(0);
        let _ = std::io::stderr().flush();
        write_iosb(iosb, STATUS_SUCCESS, n);
        return STATUS_SUCCESS;
    }
    let pipe_opt = with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::NamedPipeServer {
            listener, stream, ..
        }) => Some((Arc::clone(listener), Arc::clone(stream))),
        _ => None,
    });
    if let Some((listener, stream_slot)) = pipe_opt {
        let mut g = stream_slot.lock().unwrap();
        if g.is_none()
            && let Ok((s, _)) = listener.accept()
        {
            *g = Some(unsafe { File::from_raw_fd(s.into_raw_fd()) });
        }
        if let Some(f) = g.as_mut() {
            return match f.write(slice) {
                Ok(n) => {
                    write_iosb(iosb, STATUS_SUCCESS, n);
                    STATUS_SUCCESS
                }
                Err(_) => STATUS_ACCESS_DENIED,
            };
        }
        return STATUS_INVALID_HANDLE;
    }
    with_nt(|st| {
        let Some(NtObject::File { file: Some(f), .. }) = st.handles.get_mut(&h) else {
            return STATUS_INVALID_HANDLE;
        };
        if !byte_off_ptr.is_null() {
            let off = unsafe { *byte_off_ptr };
            if off >= 0 {
                let _ = f.seek(SeekFrom::Start(off as u64));
            } else if off == -1 {
                let _ = f.seek(SeekFrom::End(0));
            }
        }
        match f.write(slice) {
            Ok(n) => {
                write_iosb(iosb, STATUS_SUCCESS, n);
                STATUS_SUCCESS
            }
            Err(_) => STATUS_ACCESS_DENIED,
        }
    })
}

fn nt_query_information_file(args: &[u64; 11]) -> i32 {
    let h = args[0];
    let iosb = args[1] as *mut IoStatusBlock;
    let buf = args[2] as *mut u8;
    let len = (args[3] as u32) as usize;
    let class = args[4] as u32;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    with_nt(|st| {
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
    let iosb = args[1] as *mut IoStatusBlock;
    let buf = args[2] as *const u8;
    let len = (args[3] as u32) as usize;
    let class = args[4] as u32;
    if buf.is_null() {
        return STATUS_INVALID_PARAMETER;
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

fn nt_query_attributes_file(args: &[u64; 11], full: bool) -> i32 {
    let oa = args[0] as *const ObjectAttributes;
    let out = args[1] as *mut u8;
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (root_h, raw) = read_obj_attr_path(oa);
    let path = nt_path_to_linux(root_h, &raw);
    let Ok(meta) = std::fs::metadata(&path) else {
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
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    let p: Vec<u8> = pattern.to_ascii_lowercase().into_bytes();
    let s: Vec<u8> = name.to_ascii_lowercase().into_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (None::<usize>, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == b'>' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && (p[pi] == b'*' || p[pi] == b'<') {
            star_p = Some(pi);
            star_s = si;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && (p[pi] == b'*' || p[pi] == b'<' || p[pi] == b'"') {
        pi += 1;
    }
    pi == p.len()
}

fn nt_query_directory_file(args: &[u64; 11], is_ex: bool) -> i32 {
    let h = args[0];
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
    if buf.is_null() || len < 64 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    with_nt(|st| {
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
        let ent = &dir_entries[*dir_cursor];
        *dir_cursor += 1;
        let name = ent.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let units: Vec<u16> = name.encode_utf16().collect();
        let meta = std::fs::metadata(ent).ok();
        let fsize = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta
            .as_ref()
            .map(|m| unix_secs_to_filetime(m.mtime()))
            .unwrap_or_else(current_filetime);
        let attrs: u32 = if meta.as_ref().is_some_and(|m| m.is_dir()) {
            0x10
        } else {
            0x80
        };
        let hdr_off = match class {
            1 => 64,   // FileDirectoryInformation
            2 => 68,   // FileFullDirectoryInformation
            3 => 94,   // FileBothDirectoryInformation
            37 => 104, // FileIdBothDirectoryInformation
            12 => 12,  // FileNamesInformation
            _ => 94,
        };
        let need = hdr_off + units.len() * 2;
        if len < need {
            return STATUS_BUFFER_OVERFLOW;
        }
        unsafe {
            ptr::write_bytes(buf, 0, need);
            if class == 12 {
                ptr::copy_nonoverlapping(
                    ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                    buf.add(8),
                    4,
                );
            } else {
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(8), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(16), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(24), 8);
                ptr::copy_nonoverlapping(mtime.to_le_bytes().as_ptr(), buf.add(32), 8);
                ptr::copy_nonoverlapping(fsize.to_le_bytes().as_ptr(), buf.add(40), 8);
                ptr::copy_nonoverlapping(fsize.to_le_bytes().as_ptr(), buf.add(48), 8);
                ptr::copy_nonoverlapping(attrs.to_le_bytes().as_ptr(), buf.add(56), 4);
                ptr::copy_nonoverlapping(
                    ((units.len() * 2) as u32).to_le_bytes().as_ptr(),
                    buf.add(60),
                    4,
                );
            }
            for (i, &u) in units.iter().enumerate() {
                ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), buf.add(hdr_off + i * 2), 2);
            }
        }
        let _ = return_single;
        write_iosb(iosb, STATUS_SUCCESS, need);
        STATUS_SUCCESS
    })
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

    if (alloc_attrs & SEC_IMAGE) != 0 && file_h >= NT_HANDLE_BASE {
        let path_opt = with_nt(|st| match st.handles.get(&file_h) {
            Some(NtObject::File { path, .. }) => Some(path.clone()),
            _ => None,
        });
        if let Some(p) = path_opt
            && let Ok(raw) = std::fs::read(&p)
            && let Ok(meta) = glassbone_pe::validate(&raw)
        {
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] NtCreateSection(SEC_IMAGE, '{}', size_of_image={:#x})",
                    p.display(),
                    meta.size_of_image
                );
            }
            let win_path = format!(
                "\\Device\\HarddiskVolume1\\{}",
                p.to_string_lossy()
                    .trim_start_matches('/')
                    .replace('/', "\\")
            );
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

    let mut fd_opt = None;
    let mut final_sz = req_sz.max(4096);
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
        if let Ok(f) = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&shm)
        {
            let fd = f.into_raw_fd();
            let _ = unsafe { syscall(SYS_FTRUNCATE, fd, final_sz) };
            fd_opt = Some(fd);
        }
    }

    let h = alloc_handle(NtObject::Section {
        fd: fd_opt,
        size: final_sz,
        readonly,
        fixed_base: 0,
    });
    if let Some(n) = name_opt {
        with_nt(|st| {
            st.named_sections.insert(n.to_ascii_lowercase(), h);
        });
    }
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    STATUS_SUCCESS
}

fn nt_map_view_of_section(args: &[u64; 11]) -> i32 {
    let sec_h = args[0];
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
        // Windows MmMapViewOfSection always maps SEC_IMAGE on a 64KB boundary.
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
        let mapped = aligned_addr as *mut c_void;
        let img = unsafe {
            core::slice::from_raw_parts_mut(mapped as *mut u8, meta.size_of_image as usize)
        };
        if glassbone_pe::map_sections(&raw, &meta, img).is_err() {
            unsafe { munmap(mapped, aligned) };
            return STATUS_INVALID_PARAMETER;
        }
        let base_name = win_path.rsplit('\\').next().unwrap_or("").to_string();
        let lower_base = base_name.to_ascii_lowercase();
        if crate::bridge_pe::is_bridge_dll_name(&lower_base)
            && crate::bridge_pe::patch_mapped_bridge_pe(&base_name, img, &meta)
        {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-bridge] bridged real Windows '{base_name}' -> Linux Wayland/Vulkan/POSIX at 0x{:x}",
                mapped as u64
            );
        } else if lower_base == "win32u.dll" {
            crate::scan_syscall_stubs("win32u.dll", img, &meta);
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
            for slot in &mut page_prot[first_pg..last_pg] {
                if (s.characteristics & glassbone_pe::PE_SCN_MEM_EXECUTE) != 0 {
                    *slot = PROT_READ | crate::runtime::PROT_EXEC;
                } else if (s.characteristics & glassbone_pe::PE_SCN_MEM_WRITE) != 0
                    && (*slot & crate::runtime::PROT_EXEC) == 0
                {
                    *slot = PROT_READ | PROT_WRITE;
                }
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
    let fixed_flag = if req_base != 0 {
        crate::runtime::MAP_FIXED
    } else {
        0
    };
    let mapped = if let Some(fd) = fd_opt {
        let flags = (if want_w { MAP_SHARED } else { MAP_PRIVATE }) | fixed_flag;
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

fn nt_unmap_view_of_section(args: &[u64; 11]) -> i32 {
    let base = args[1] as usize;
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
        unsafe { munmap(base as *mut c_void, sz) };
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
    if class != 0 || len < 48 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    // Parse /proc/self/maps to return accurate MEMORY_BASIC_INFORMATION
    let mut region_base = base;
    let mut alloc_base = img_match.as_ref().map(|(s, _, _)| *s).unwrap_or(base);
    let mut region_size = 0x1000u64;
    let mut state = 0x10000u32; // MEM_FREE
    let mut protect = 0x01u32; // PAGE_NOACCESS
    let mut mem_type = if img_match.is_some() {
        0x100_0000u32
    } else {
        0u32
    };
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else {
                continue;
            };
            let Some(perms) = parts.next() else {
                continue;
            };
            let Some((s_hex, e_hex)) = range.split_once('-') else {
                continue;
            };
            let Ok(start) = u64::from_str_radix(s_hex, 16) else {
                continue;
            };
            let Ok(end) = u64::from_str_radix(e_hex, 16) else {
                continue;
            };
            if base >= start && base < end {
                region_base = base;
                if img_match.is_none() {
                    alloc_base = start;
                }
                region_size = end - base;
                state = 0x1000; // MEM_COMMIT
                let r = perms.contains('r');
                let w = perms.contains('w');
                let x = perms.contains('x');
                protect = match (r, w, x) {
                    (_, true, true) => 0x40,
                    (_, false, true) => 0x20,
                    (_, true, false) => 0x04,
                    (true, false, false) => 0x02,
                    _ => 0x01,
                };
                if mem_type == 0 {
                    mem_type = 0x20000; // MEM_PRIVATE
                }
                break;
            }
        }
    }
    unsafe {
        ptr::write_bytes(out, 0, 48);
        ptr::copy_nonoverlapping(region_base.to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping(alloc_base.to_le_bytes().as_ptr(), out.add(8), 8);
        ptr::copy_nonoverlapping(protect.to_le_bytes().as_ptr(), out.add(16), 4);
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
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 && full_lower.contains("cert") {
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
    if !is_create {
        let ok = with_nt(|st| {
            let p = full_lower.trim_end_matches('\\');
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
            st.reg_values
                .keys()
                .any(|(k, _)| k == p || k.starts_with(&format!("{p}\\")))
        });
        if !ok {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    }
    let h = alloc_handle(NtObject::RegKey { path: full_lower });
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    if is_create && args[6] != 0 {
        unsafe { *(args[6] as *mut u32) = 1 }; // REG_CREATED_NEW_KEY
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
        if let Some(v) = st.reg_values.get(&(p.clone(), val_name.clone())) {
            return Some(v.clone());
        }
        if let Some((hive, nk)) = resolve_hive_key(st, &p) {
            return hive.query_value(nk, &val_name);
        }
        None
    });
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
        let hive_cnt = if let Some((hive, nk)) = resolve_hive_key(st, &p) {
            let (s, _) = hive.key_counts(nk);
            if index < s as usize {
                return hive.subkey_name_at(nk, index);
            }
            s as usize
        } else {
            0
        };
        st.reg_subkeys
            .get(&p)
            .and_then(|v| v.get(index.saturating_sub(hive_cnt)))
            .cloned()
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
        if let Some((hive, nk)) = resolve_hive_key(st, &p)
            && let Some(v) = hive.value_at(nk, index)
        {
            return Some(v);
        }
        st.reg_values
            .iter()
            .filter(|((k, _), _)| k == &p)
            .nth(index)
            .map(|((_, vn), (ty, d))| (vn.clone(), *ty, d.clone()))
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
            let p = path.clone();
            st.reg_values.insert((p, val_name), (ty, data));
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
                ptr::copy_nonoverlapping((1024u32 * 1024).to_le_bytes().as_ptr(), out.add(0x0C), 4); // NumberOfPhysicalPages (4GB)
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(0x10), 4); // LowestPhysicalPageNumber
                ptr::copy_nonoverlapping((1024u32 * 1024).to_le_bytes().as_ptr(), out.add(0x14), 4); // HighestPhysicalPageNumber
                ptr::copy_nonoverlapping(65536u32.to_le_bytes().as_ptr(), out.add(0x18), 4); // AllocationGranularity
                ptr::copy_nonoverlapping(0x10000u64.to_le_bytes().as_ptr(), out.add(0x20), 8); // MinimumUserModeAddress
                ptr::copy_nonoverlapping(
                    0x7FFF_FFFE_FFFFu64.to_le_bytes().as_ptr(),
                    out.add(0x28),
                    8,
                ); // MaximumUserModeAddress
                ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out.add(0x30), 8); // ActiveProcessorsAffinityMask
                *out.add(0x38) = 4; // NumberOfProcessors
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

fn nt_query_information_process(args: &[u64; 11]) -> i32 {
    let proc_h = args[0];
    let class = args[1] as u32;
    let out = args[2] as *mut u8;
    let len = args[3] as usize;
    let ret_len = args[4] as *mut u32;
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
            let (exit_st, pid) = if let Some((ch, pid)) = child_info {
                let st = if let Ok(mut g) = ch.lock()
                    && let Some(c) = g.as_mut()
                {
                    match c.try_wait() {
                        Ok(Some(es)) => es.code().unwrap_or(0) as u32,
                        _ => 259u32, // STILL_ACTIVE
                    }
                } else if Path::new(&format!("/proc/{pid}")).exists() {
                    259u32 // STILL_ACTIVE
                } else {
                    0u32
                };
                (st, pid as u64)
            } else {
                (259u32, unsafe { getpid() } as u64)
            };
            unsafe {
                ptr::write_bytes(out, 0, 48);
                ptr::copy_nonoverlapping(exit_st.to_le_bytes().as_ptr(), out, 4);
                ptr::copy_nonoverlapping(peb.to_le_bytes().as_ptr(), out.add(8), 8);
                ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out.add(16), 8);
                ptr::copy_nonoverlapping(pid.to_le_bytes().as_ptr(), out.add(32), 8);
            }
            STATUS_SUCCESS
        }
        7 | 26 => {
            // ProcessDebugPort / ProcessWow64Information (8 bytes = 0)
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if out.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_bytes(out, 0, 8) };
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
            let p = MAIN_EXE_PATH
                .lock()
                .map(|s| format!("Z:{}", s.replace('/', "\\")))
                .unwrap_or_else(|_| "Z:\\app.exe".into());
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

fn open_shm_named_event(name: &str, create: bool, initial: bool) -> Option<usize> {
    let mut path = String::from("/dev/shm/gb_ntev_");
    for ch in name.chars().take(160) {
        path.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ch
        } else {
            '_'
        });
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
    if create {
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
    if create && initial {
        unsafe { (*(mem as *const AtomicU32)).store(1, Ordering::Release) };
    }
    Some(mem as usize)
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

fn nt_wait_for_single_object(args: &[u64; 11]) -> i32 {
    let h = args[0];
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
                !Path::new(&format!("/proc/{pid}")).exists()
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
        Some(NtObject::Mutant { state, .. }) => {
            Some((1u8, None, Some(Arc::clone(state)), None, None, false, 0))
        }
        Some(NtObject::Semaphore { state, .. }) => {
            Some((2u8, None, None, Some(Arc::clone(state)), None, false, 0))
        }
        Some(NtObject::Thread { done, .. }) => {
            Some((3u8, None, None, None, Some(Arc::clone(done)), false, 0))
        }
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
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return STATUS_TIMEOUT;
                    }
                    let (g, _) = cvar.wait_timeout(sig, rem).unwrap();
                    sig = g;
                } else {
                    sig = cvar.wait(sig).unwrap();
                }
            }
            if !manual {
                *sig = false;
            }
            STATUS_WAIT_0
        }
        1 => {
            let tid = unsafe { syscall(SYS_GETTID) as u32 };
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
    let timeout = read_timeout_ms(args[4]);
    if count == 0 || handles_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut handles = Vec::with_capacity(count);
    for i in 0..count {
        handles.push(unsafe { *handles_ptr.add(i) });
    }
    let deadline = timeout.map(|d| Instant::now() + d);
    let cur_tid = unsafe { syscall(SYS_GETTID) as u32 };

    loop {
        let mut all_ready = true;
        let mut first_ready: Option<usize> = None;
        let mut first_ev: Option<Arc<(Mutex<bool>, Condvar)>> = None;

        for (idx, &h) in handles.iter().enumerate() {
            let ready = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Event {
                    state,
                    manual_reset,
                    shm_ptr,
                }) => {
                    if *shm_ptr != 0 {
                        if shm_event_is_set(*shm_ptr) {
                            if !wait_all && !*manual_reset {
                                shm_event_reset(*shm_ptr);
                            }
                            true
                        } else {
                            false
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
                Some(NtObject::Mutant { state }) => {
                    if let Ok(mut g) = state.0.lock() {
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
                Some(NtObject::Thread { done, .. }) => done.0.lock().is_ok_and(|g| g.is_some()),
                Some(NtObject::Process { child, .. }) => {
                    if let Ok(mut g) = child.lock()
                        && let Some(c) = g.as_mut()
                    {
                        matches!(c.try_wait(), Ok(Some(_)))
                    } else {
                        true
                    }
                }
                _ => true,
            });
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
                    Some(NtObject::Mutant { state }) => {
                        if let Ok(mut g) = state.0.lock() {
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
    let tid = unsafe { syscall(SYS_GETTID) as u32 };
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
        return STATUS_SUCCESS;
    }
    if let Some(d) = timeout {
        if d.is_zero() {
            return STATUS_TIMEOUT;
        }
        let (mut g, _) = cvar.wait_timeout(alerted, d).unwrap();
        if *g {
            *g = false;
            STATUS_SUCCESS
        } else {
            STATUS_TIMEOUT
        }
    } else {
        while !*alerted {
            alerted = cvar.wait(alerted).unwrap();
        }
        *alerted = false;
        STATUS_SUCCESS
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
        let mem = unsafe {
            mmap(
                ptr::null_mut(),
                64 * 1024,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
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
            // Windows 11 KernelBase relocates BSSD UNICODE_STRING buffers by
            // (bssd - bssd[0x9e8] - PEB[0x380] + PEB[0x88]), so store bssd at +0x9e8 -> delta == 0!
            wu64(bssd, 0x9E8, bssd as u64);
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
        let mapped = unsafe {
            mmap(
                ptr::null_mut(),
                view_sz,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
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
    let tebs = with_nt(|st| st.thread_tebs.clone());
    if count < tebs.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] ProcessTlsInformation(op={op}, count={count}, idx_or_prev={idx_or_prev}, live_threads={})",
            tebs.len()
        );
    }
    for (i, &(tid, teb_addr)) in tebs.iter().enumerate() {
        let entry = unsafe { info.add(16 + i * 24) };
        let new_val = read_u64(entry, 0x08);
        let teb = teb_addr as *mut u8;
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
                write_u32(entry, 0x00, 0);
                write_u64(entry, 0x08, 0);
                write_u64(entry, 0x10, tid as u64);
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
    // Zero out any extra unused entries
    for i in tebs.len()..count {
        let entry = unsafe { info.add(16 + i * 24) };
        write_u32(entry, 0x00, 0);
        write_u64(entry, 0x08, 0);
        write_u64(entry, 0x10, 0);
    }
    STATUS_SUCCESS
}

fn write_user_sid(dst: *mut u8) -> usize {
    // S-1-5-21-1000-1000-1000-1001 (28 bytes: Revision=1, SubAuthCount=5, Authority=5, 5*u32)
    let sid: [u8; 28] = [
        1, 5, 0, 0, 0, 0, 0, 5, // S-1-5 (SECURITY_NT_AUTHORITY)
        21, 0, 0, 0, // 21 (SECURITY_NT_NON_UNIQUE)
        0xE8, 0x03, 0, 0, // 1000
        0xE8, 0x03, 0, 0, // 1000
        0xE8, 0x03, 0, 0, // 1000
        0xE9, 0x03, 0, 0, // 1001
    ];
    unsafe { ptr::copy_nonoverlapping(sid.as_ptr(), dst, sid.len()) };
    sid.len()
}

fn nt_query_information_token(args: &[u64; 11]) -> i32 {
    let class = args[1] as u32;
    let out = args[2] as *mut u8;
    let len = args[3] as usize;
    let ret = args[4] as *mut u32;
    match class {
        1 => {
            // TokenUser: TOKEN_USER (16B) + SID (28B) = 44B
            let req = 44usize;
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
                write_user_sid(sid_ptr);
            }
            STATUS_SUCCESS
        }
        2 => {
            // TokenGroups: GroupCount = 0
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
        4 | 5 => {
            // TokenOwner / TokenPrimaryGroup: PSID (8B) + SID (28B) = 36B
            let req = 36usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(out, 0, req);
                let sid_ptr = out.add(8);
                ptr::copy_nonoverlapping((sid_ptr as u64).to_le_bytes().as_ptr(), out, 8);
                write_user_sid(sid_ptr);
            }
            STATUS_SUCCESS
        }
        12 | 18 | 20 => {
            // TokenSessionId (1), TokenElevationType (1=Default), TokenElevation (1)
            let req = 4usize;
            if !ret.is_null() {
                unsafe { *ret = req as u32 };
            }
            if out.is_null() || len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe { ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out, 4) };
            STATUS_SUCCESS
        }
        25 => {
            // TokenIntegrityLevel: TOKEN_MANDATORY_LABEL (16B) + S-1-16-8192 (12B) = 28B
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
                let med_sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0];
                ptr::copy_nonoverlapping(med_sid.as_ptr(), sid_ptr, med_sid.len());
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
        _ => {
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

fn nt_create_user_process(args: &[u64; 11]) -> i32 {
    let out_proc = args[0] as *mut u64;
    let out_thread = args[1] as *mut u64;
    let params = args[8] as *const u8;
    let create_info = args[9] as *mut u8;
    let attr_list = args[10] as *const u8;

    let mut image_nt = String::new();
    let mut client_id_out: *mut u8 = ptr::null_mut();
    let mut image_info_out: (*mut u8, usize) = (ptr::null_mut(), 0);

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
            }
            off += 32;
        }
    }

    let mut cmdline = String::new();
    let mut cur_dir = String::new();
    if !params.is_null() {
        let cur_us = unsafe { params.add(0x38) as *const UnicodeString };
        let img_us = unsafe { params.add(0x60) as *const UnicodeString };
        let cmd_us = unsafe { params.add(0x70) as *const UnicodeString };
        cur_dir = read_unicode_string(cur_us).unwrap_or_default();
        if image_nt.is_empty() {
            image_nt = read_unicode_string(img_us).unwrap_or_default();
        }
        cmdline = read_unicode_string(cmd_us).unwrap_or_default();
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
            "[gbexec-nt] NtCreateUserProcess('{}' -> '{}', cmd='{}')",
            image_nt,
            linux_exe.display(),
            cmdline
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
    cmd.arg(&linux_exe);
    let parsed = parse_windows_cmdline(&cmdline);
    if parsed.len() > 1 {
        for arg in &parsed[1..] {
            cmd.arg(arg);
        }
    }
    if !cur_dir.is_empty() {
        let ldir = nt_path_to_linux(0, &cur_dir);
        if ldir.is_dir() {
            cmd.current_dir(ldir);
        }
    }

    let Ok(child) = cmd.spawn() else {
        return STATUS_UNSUCCESSFUL;
    };
    let pid = child.id();
    let shared_child = Arc::new(Mutex::new(Some(child)));
    let proc_h = alloc_handle(NtObject::Process {
        child: Arc::clone(&shared_child),
        pid,
    });
    let thread_h = alloc_handle(NtObject::Thread {
        tid: pid,
        done: Arc::new((Mutex::new(None::<u32>), Condvar::new())),
        gate: Arc::new((Mutex::new(false), Condvar::new())),
    });
    if !out_proc.is_null() {
        unsafe { *out_proc = proc_h };
    }
    if !out_thread.is_null() {
        unsafe { *out_thread = thread_h };
    }
    if !client_id_out.is_null() {
        unsafe {
            ptr::copy_nonoverlapping((pid as u64).to_le_bytes().as_ptr(), client_id_out, 8);
            ptr::copy_nonoverlapping((pid as u64).to_le_bytes().as_ptr(), client_id_out.add(8), 8);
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
        // PS_CREATE_INFO.State = PsCreateSuccess (6) at +0x08
        unsafe {
            ptr::copy_nonoverlapping(6u32.to_le_bytes().as_ptr(), create_info.add(0x08), 4);
        }
    }
    STATUS_SUCCESS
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

fn post_iocp_and_wake(iocp: &IocpQueue, pkt: (u64, u64, i32, usize)) {
    {
        let (lock, cvar) = &**iocp;
        if let Ok(mut q) = lock.lock() {
            q.push_back(pkt);
            cvar.notify_one();
        }
    }
    let key = Arc::as_ptr(iocp) as usize;
    let wf_opt = with_nt(|st| st.iocp_factories.get(&key).cloned());
    if let Some(wf) = wf_opt {
        maybe_spawn_wf_worker(&wf);
    }
}

/// Dispatch any trapped Windows NT `syscall` by its dynamically scanned `ntdll.dll` export name.
pub fn dispatch_nt_syscall(name: &str, raw_ssn: u32, args: &[u64; 11]) -> i32 {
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
                        // MemExtendedParameterAddressRequirements -> MEM_ADDRESS_REQUIREMENTS (+0x10 = Alignment)
                        let req_p = u64::from_le_bytes(ptr_b) as *const u8;
                        if !req_p.is_null() {
                            let mut al_b = [0u8; 8];
                            unsafe {
                                ptr::copy_nonoverlapping(req_p.add(0x10), al_b.as_mut_ptr(), 8)
                            };
                            let al = usize::from_le_bytes(al_b);
                            if al.is_power_of_two() && al > req_align {
                                req_align = al;
                            }
                        }
                    }
                }
            }
            unsafe { handle_nt_alloc_vm_aligned(&mapped_args, req_align) }
        }
        "NtFreeVirtualMemory" => unsafe { handle_nt_free_vm(args) },
        "NtProtectVirtualMemory" => unsafe { handle_nt_protect_vm(args) },
        "NtQueryVirtualMemory" => nt_query_virtual_memory(args),
        "NtFlushInstructionCache"
        | "NtFlushVirtualMemory"
        | "NtLockVirtualMemory"
        | "NtUnlockVirtualMemory" => STATUS_SUCCESS,

        // ---- Sections / Memory Mapping ----
        "NtCreateSection" | "NtCreateSectionEx" => nt_create_section(args),
        "NtOpenSection" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(std::io::stderr(), "[gbexec-nt] NtOpenSection('{raw}')");
            }
            let lower = raw.to_ascii_lowercase();
            if let Some(h) = with_nt(|st| st.named_sections.get(&lower).copied()) {
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                return STATUS_SUCCESS;
            }
            if lower.contains("dbwin_buffer") && TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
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
                with_nt(|st| {
                    st.named_sections.insert(lower, h);
                });
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                return STATUS_SUCCESS;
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
        "NtUnmapViewOfSection" | "NtUnmapViewOfSectionEx" => nt_unmap_view_of_section(args),
        "NtQuerySection" => {
            let sec_h = args[0];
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
            if class == 1 && len >= 64 {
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
                        ptr::copy_nonoverlapping(0x8664u16.to_le_bytes().as_ptr(), out.add(52), 2);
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
        "NtQueryInformationFile" => nt_query_information_file(args),
        "NtSetInformationFile" => nt_set_information_file(args),
        "NtQueryAttributesFile" => nt_query_attributes_file(args, false),
        "NtQueryFullAttributesFile" => nt_query_attributes_file(args, true),
        "NtQueryDirectoryFile" => nt_query_directory_file(args, false),
        "NtQueryDirectoryFileEx" => nt_query_directory_file(args, true),
        "NtQueryVolumeInformationFile" => {
            let iosb = args[1] as *mut IoStatusBlock;
            let buf = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let class = args[4] as u32;
            let mut written = len.min(32);
            if !buf.is_null() && len > 0 {
                unsafe { ptr::write_bytes(buf, 0, len) };
                match class {
                    1 if len >= 18 => {
                        // FileFsVolumeInformation: VolumeCreationTime(8), VolumeSerialNumber(4), VolumeLabelLength(4), SupportsObjects(1)
                        unsafe {
                            ptr::copy_nonoverlapping(
                                0x1234_5678u32.to_le_bytes().as_ptr(),
                                buf.add(8),
                                4,
                            );
                        }
                        written = 18;
                    }
                    3 if len >= 24 => {
                        // FileFsSizeInformation: 200GB total, 100GB free (8 * 512 = 4096B/cluster)
                        let total: i64 = 50 * 1024 * 1024;
                        let avail: i64 = 25 * 1024 * 1024;
                        unsafe {
                            ptr::copy_nonoverlapping(total.to_le_bytes().as_ptr(), buf, 8);
                            ptr::copy_nonoverlapping(avail.to_le_bytes().as_ptr(), buf.add(8), 8);
                            ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), buf.add(16), 4);
                            ptr::copy_nonoverlapping(512u32.to_le_bytes().as_ptr(), buf.add(20), 4);
                        }
                        written = 24;
                    }
                    7 if len >= 32 => {
                        // FileFsFullSizeInformation: 200GB total, 100GB free
                        let total: i64 = 50 * 1024 * 1024;
                        let avail: i64 = 25 * 1024 * 1024;
                        unsafe {
                            ptr::copy_nonoverlapping(total.to_le_bytes().as_ptr(), buf, 8);
                            ptr::copy_nonoverlapping(avail.to_le_bytes().as_ptr(), buf.add(8), 8);
                            ptr::copy_nonoverlapping(avail.to_le_bytes().as_ptr(), buf.add(16), 8);
                            ptr::copy_nonoverlapping(8u32.to_le_bytes().as_ptr(), buf.add(24), 4);
                            ptr::copy_nonoverlapping(512u32.to_le_bytes().as_ptr(), buf.add(28), 4);
                        }
                        written = 32;
                    }
                    4 if len >= 8 => {
                        // FileFsDeviceInformation: FILE_DEVICE_DISK (7)
                        unsafe { ptr::copy_nonoverlapping(7u32.to_le_bytes().as_ptr(), buf, 4) };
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
        "NtFlushBuffersFile" | "NtFlushBuffersFileEx" | "NtCancelIoFile" | "NtCancelIoFileEx" => {
            STATUS_SUCCESS
        }
        "NtDeviceIoControlFile" | "NtFsControlFile" => {
            let h = args[0];
            let iosb = args[4] as *mut IoStatusBlock;
            let ioctl_code = args[5] as u32;
            let in_buf = args[6] as *const u8;
            let in_len = (args[7] as u32) as usize;
            let out_buf = args[8] as *mut u8;
            let out_len = (args[9] as u32) as usize;
            if h == GB_STD_OUTPUT_HANDLE || h == GB_STD_INPUT_HANDLE || h == GB_STD_ERROR_HANDLE {
                write_iosb(iosb, STATUS_SUCCESS, 0);
                return STATUS_SUCCESS;
            }
            let pipe_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::NamedPipeServer {
                    listener, stream, ..
                }) => Some((Arc::clone(listener), Arc::clone(stream))),
                _ => None,
            });
            if let Some((listener, stream_slot)) = pipe_opt {
                if ioctl_code == 0x0011_0008 {
                    // FSCTL_PIPE_LISTEN (ConnectNamedPipe)
                    if let Ok((s, _)) = listener.accept()
                        && let Ok(mut g) = stream_slot.lock()
                    {
                        *g = Some(unsafe { File::from_raw_fd(s.into_raw_fd()) });
                    }
                }
                write_iosb(iosb, STATUS_SUCCESS, 0);
                return STATUS_SUCCESS;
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
                                let mut fn_off_b = [0u8; 8];
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        in_buf.add(0x18),
                                        fn_off_b.as_mut_ptr(),
                                        8,
                                    );
                                }
                                let fn_off = u64::from_le_bytes(fn_off_b) as usize;
                                if fn_off >= 48 && fn_off + 2 <= in_len {
                                    let units = unsafe {
                                        core::slice::from_raw_parts(
                                            in_buf.add(fn_off) as *const u16,
                                            (in_len - fn_off) / 2,
                                        )
                                    };
                                    let end =
                                        units.iter().position(|&c| c == 0).unwrap_or(units.len());
                                    let s = String::from_utf16_lossy(&units[..end]);
                                    if !s.is_empty() {
                                        func_name = s;
                                    }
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
            write_iosb(iosb, STATUS_NOT_SUPPORTED, 0);
            STATUS_NOT_SUPPORTED
        }

        // ---- Handles ----
        "NtClose" => {
            let h = args[0];
            with_nt(|st| {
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
                if let Some(NtObject::Section { fd: Some(fd), .. }) = st.handles.remove(&h) {
                    unsafe { syscall(SYS_CLOSE, fd) };
                }
            });
            STATUS_SUCCESS
        }
        "NtDuplicateObject" => {
            let src = args[1];
            let dst = args[3] as *mut u64;
            let options = args[6] as u32;
            let new_h = if src == u64::MAX - 1 {
                // NtCurrentThread (-2) -> allocate a real waitable Thread handle
                let tid = unsafe { syscall(SYS_GETTID) as u32 };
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
            } else if let Some(cloned) =
                with_nt(|st| st.handles.get(&src).map(|o| o.clone_for_dup()))
            {
                if (options & 1) != 0 {
                    // DUPLICATE_CLOSE_SOURCE
                    with_nt(|st| {
                        if let Some(NtObject::Section { fd: Some(fd), .. }) =
                            st.handles.remove(&src)
                        {
                            unsafe { syscall(SYS_CLOSE, fd) };
                        }
                    });
                }
                alloc_handle(cloned)
            } else {
                src
            };
            if !dst.is_null() {
                unsafe { *dst = new_h };
            }
            STATUS_SUCCESS
        }
        "NtQueryObject" => {
            let out = args[2] as *mut u8;
            let len = args[3] as usize;
            let ret = args[4] as *mut u32;
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
            }
            if !ret.is_null() {
                unsafe { *ret = len.min(56) as u32 };
            }
            STATUS_SUCCESS
        }

        // ---- Sync Objects ----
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
            let name = if raw.is_empty() { None } else { Some(raw) };
            let shm_ptr = name
                .as_deref()
                .and_then(|n| open_shm_named_event(n, true, initial))
                .unwrap_or(0);
            let h = alloc_handle(NtObject::Event {
                state: Arc::new((Mutex::new(initial), Condvar::new())),
                manual_reset: manual,
                shm_ptr,
            });
            if let Some(n) = name {
                with_nt(|st| {
                    st.named_events.insert(n.to_ascii_lowercase(), h);
                });
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenEvent" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                let _ = writeln!(std::io::stderr(), "[gbexec-nt] NtOpenEvent('{raw}')");
            }
            let lower = raw.to_ascii_lowercase();
            if let Some(h) = with_nt(|st| st.named_events.get(&lower).copied()) {
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                STATUS_SUCCESS
            } else if lower.contains("dbwin_buffer_ready")
                && TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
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
                && TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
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
            } else if lower.contains("svcctrlstartevent")
                || lower.contains("sc_autostartcomplete")
                || lower.contains("system_ready")
            {
                // Standard Windows OS boot-complete kernel events (signaled once OS is up)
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
            } else if let Some(shm_ptr) = open_shm_named_event(&raw, false, false) {
                // Cross-process named event created by another Glassbone process
                let h = alloc_handle(NtObject::Event {
                    state: Arc::new((Mutex::new(false), Condvar::new())),
                    manual_reset: false,
                    shm_ptr,
                });
                with_nt(|st| {
                    st.named_events.insert(lower, h);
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
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let initial = (args[3] & 0xFF) != 0;
            let tid = if initial {
                unsafe { syscall(SYS_GETTID) as u32 }
            } else {
                0
            };
            let name = if raw.is_empty() { None } else { Some(raw) };
            let h = alloc_handle(NtObject::Mutant {
                state: Arc::new((Mutex::new((tid, u32::from(initial))), Condvar::new())),
            });
            if let Some(n) = name {
                with_nt(|st| {
                    st.named_mutants.insert(n.to_ascii_lowercase(), h);
                });
            }
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtReleaseMutant" => {
            let h = args[0];
            with_nt(|st| {
                if let Some(NtObject::Mutant { state, .. }) = st.handles.get(&h) {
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
            });
            STATUS_SUCCESS
        }
        "NtCreateSemaphore" => {
            let out_h = args[0] as *mut u64;
            let init = args[3] as i32;
            let max = args[4] as i32;
            let h = alloc_handle(NtObject::Semaphore {
                state: Arc::new((Mutex::new((init, max.max(1))), Condvar::new())),
            });
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtReleaseSemaphore" => {
            let h = args[0];
            let cnt = args[1] as i32;
            with_nt(|st| {
                if let Some(NtObject::Semaphore { state, .. }) = st.handles.get(&h) {
                    let (lock, cvar) = &**state;
                    if let Ok(mut g) = lock.lock() {
                        g.0 = (g.0 + cnt).min(g.1);
                        cvar.notify_all();
                    }
                }
            });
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
                post_iocp_and_wake(&q, (key_ctx, apc_ctx, st_val, info));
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
        "NtOpenKey" | "NtOpenKeyEx" => nt_open_or_create_key(args, false),
        "NtCreateKey" => nt_open_or_create_key(args, true),
        "NtQueryValueKey" => nt_query_value_key(args),
        "NtSetValueKey" => nt_set_value_key(args),
        "NtDeleteKey" | "NtDeleteValueKey" | "NtNotifyChangeKey" => STATUS_SUCCESS,
        "NtEnumerateKey" => nt_enumerate_key(args),
        "NtEnumerateValueKey" => nt_enumerate_value_key(args),
        "NtQueryKey" => {
            let key_h = args[0];
            let class = args[1] as u32;
            let out = args[2] as *mut u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut u32;
            let (sub_cnt, val_cnt, key_path) = with_nt(|st| {
                let Some(NtObject::RegKey { path }) = st.handles.get(&key_h) else {
                    return (0, 0, String::new());
                };
                let p = path.trim_end_matches('\\').to_string();
                let extra_subs = st.reg_subkeys.get(&p).map_or(0, |v| v.len() as u32);
                let extra_vals = st.reg_values.keys().filter(|(k, _)| k == &p).count() as u32;
                if let Some((hive, nk)) = resolve_hive_key(st, &p) {
                    let (s, v) = hive.key_counts(nk);
                    (s + extra_subs, v + extra_vals, p)
                } else {
                    (extra_subs, extra_vals, p)
                }
            });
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
                if class == 2 && len >= 44 {
                    // KeyFullInformation: SubKeys(+20), MaxNameLen(+24), Values(+32), MaxValueNameLen(+36), MaxValueDataLen(+40)
                    unsafe {
                        ptr::copy_nonoverlapping(sub_cnt.to_le_bytes().as_ptr(), out.add(20), 4);
                        ptr::copy_nonoverlapping(256u32.to_le_bytes().as_ptr(), out.add(24), 4);
                        ptr::copy_nonoverlapping(val_cnt.to_le_bytes().as_ptr(), out.add(32), 4);
                        ptr::copy_nonoverlapping(256u32.to_le_bytes().as_ptr(), out.add(36), 4);
                        ptr::copy_nonoverlapping(4096u32.to_le_bytes().as_ptr(), out.add(40), 4);
                    }
                } else if class == 4 && len >= 40 {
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
            let out = args[3] as *mut u8;
            let len = args[4] as usize;
            let ret_len = args[5] as *mut u32;
            if class == 0x6B {
                // SystemLogicalProcessorInformationEx (RelationGroup = 72 bytes)
                if !ret_len.is_null() {
                    unsafe { *ret_len = 72 };
                }
                if out.is_null() || len < 72 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    ptr::write_bytes(out, 0, 72);
                    ptr::copy_nonoverlapping(4u32.to_le_bytes().as_ptr(), out, 4); // RelationGroup
                    ptr::copy_nonoverlapping(72u32.to_le_bytes().as_ptr(), out.add(4), 4); // Size
                    ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), out.add(8), 2); // MaxGroupCount
                    ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), out.add(10), 2); // ActiveGroupCount
                    *out.add(32) = 4; // GroupInfo[0].MaximumProcessorCount
                    *out.add(33) = 4; // GroupInfo[0].ActiveProcessorCount
                    ptr::copy_nonoverlapping(0xFu64.to_le_bytes().as_ptr(), out.add(64), 8); // ActiveProcessorMask
                }
                STATUS_SUCCESS
            } else {
                let mut sub = [0u64; 11];
                sub[0] = args[0];
                sub[1] = args[3];
                sub[2] = args[4];
                sub[3] = args[5];
                nt_query_system_information(&sub)
            }
        }
        "NtQueryInformationProcess" => nt_query_information_process(args),
        "NtSetInformationProcess" => nt_set_information_process(args),
        "NtSetInformationThread"
        | "NtSetInformationObject"
        | "NtTestAlert"
        | "NtYieldExecution" => STATUS_SUCCESS,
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
                _ => (unsafe { syscall(SYS_GETTID) as u32 }, 0x0000_0103),
            });
            if !out.is_null() && len > 0 {
                unsafe { ptr::write_bytes(out, 0, len) };
                if class == 0 && len >= 48 {
                    // THREAD_BASIC_INFORMATION: ExitStatus(+0), TebBase(+8), UniqueProcess(+16), UniqueThread(+24)
                    let pid = unsafe { getpid() } as u64;
                    unsafe {
                        ptr::copy_nonoverlapping(exit_status.to_le_bytes().as_ptr(), out, 4);
                        ptr::copy_nonoverlapping(pid.to_le_bytes().as_ptr(), out.add(16), 8);
                        ptr::copy_nonoverlapping(
                            (target_tid as u64).to_le_bytes().as_ptr(),
                            out.add(24),
                            8,
                        );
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
        "NtDelayExecution" => invoke_kernel_nt_syscall(NT_SSN_DELAY_EXECUTION, *args),
        "NtTerminateProcess" => {
            if args[0] == 0 || args[0] == u64::MAX {
                unsafe { _exit(args[1] as i32) };
            }
            let child_opt = with_nt(|st| match st.handles.get(&args[0]) {
                Some(NtObject::Process { child, .. }) => Some(Arc::clone(child)),
                _ => None,
            });
            if let Some(ch) = child_opt
                && let Ok(mut g) = ch.lock()
                && let Some(c) = g.as_mut()
            {
                let _ = c.kill();
            }
            STATUS_SUCCESS
        }
        "NtTerminateThread" => {
            let h = args[0];
            let exit_code = args[1] as u32;
            let cur_tid = unsafe { syscall(SYS_GETTID) as u32 };
            let main_pid = unsafe { getpid() as u32 };
            if (h == 0 || h == u64::MAX - 1) && cur_tid != main_pid {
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
        "NtOpenProcessToken" => {
            let out_h = args[2] as *mut u64;
            let h = alloc_handle(NtObject::Token);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenProcessTokenEx" | "NtOpenThreadToken" => {
            let out_h = args[3] as *mut u64;
            let h = alloc_handle(NtObject::Token);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenThreadTokenEx" => {
            let out_h = args[4] as *mut u64;
            let h = alloc_handle(NtObject::Token);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtDuplicateToken" => {
            let out_h = args[5] as *mut u64;
            let h = alloc_handle(NtObject::Token);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenSemaphore" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtQueryLicenseValue" | "NtQueryMultipleValueKey" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtQueryInstallUILanguage" => {
            let out = args[0] as *mut u16;
            if !out.is_null() {
                unsafe { *out = 0x0409 };
            }
            STATUS_SUCCESS
        }
        "NtIsUILanguageComitted" => STATUS_SUCCESS,
        "NtGetMUIRegistryInfo" | "NtQuerySecurityAttributesToken" => STATUS_OBJECT_NAME_NOT_FOUND,
        "NtAccessCheck" => {
            let granted = args[5] as *mut u32;
            let access_st = args[6] as *mut i32;
            if !granted.is_null() {
                unsafe { *granted = 0x001F_0FFF };
            }
            if !access_st.is_null() {
                unsafe { *access_st = STATUS_SUCCESS };
            }
            STATUS_SUCCESS
        }
        "NtManageHotPatch" => STATUS_NOT_SUPPORTED,
        "NtSetInformationKey"
        | "NtQueryWnfStateData"
        | "NtUpdateWnfStateData"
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
            let proc_h = args[0];
            let base = args[1] as *mut u8;
            let buf = args[2] as *const u8;
            let len = (args[3] as u32) as usize;
            let ret = args[4] as *mut usize;
            if (proc_h == 0 || proc_h == u64::MAX) && !base.is_null() && !buf.is_null() {
                if len > 0 {
                    unsafe { ptr::copy_nonoverlapping(buf, base, len) };
                }
                if !ret.is_null() {
                    unsafe { *ret = len };
                }
                STATUS_SUCCESS
            } else {
                STATUS_ACCESS_DENIED
            }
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
        "NtAllocateLocallyUniqueId" => {
            let out = args[0] as *mut u64;
            if !out.is_null() {
                unsafe { *out = NEXT_LUID.fetch_add(1, Ordering::Relaxed) };
            }
            STATUS_SUCCESS
        }
        "NtOpenDirectoryObject" => {
            let out_h = args[0] as *mut u64;
            let h = alloc_handle(NtObject::Directory);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtOpenSymbolicLinkObject" => {
            let out_h = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let h = alloc_handle(NtObject::SymLink(raw));
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            STATUS_SUCCESS
        }
        "NtQuerySymbolicLinkObject" => {
            let h = args[0];
            let out = args[1] as *mut UnicodeString;
            let ret_len = args[2] as *mut u32;
            let link_name = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::SymLink(s)) => s.clone(),
                _ => String::new(),
            });
            let target = if link_name.to_ascii_lowercase().contains("knowndllpath") {
                "C:\\Windows\\System32"
            } else {
                "\\Device\\HarddiskVolume1"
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
                unsafe { *cid as u32 }
            } else {
                unsafe { getpid() as u32 }
            };
            if pid == 0 || !Path::new(&format!("/proc/{pid}")).exists() {
                return STATUS_INVALID_PARAMETER;
            }
            let h = alloc_handle(NtObject::Process {
                child: Arc::new(Mutex::new(None)),
                pid,
            });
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
        "NtAssignProcessToJobObject" | "NtSetInformationJobObject" | "NtGetContextThread" => {
            STATUS_SUCCESS
        }
        "NtSetSystemInformation" | "NtQueryWnfStateNameInformation" | "NtRaiseHardError" => {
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
                        if attr_id == 0x10003 && !val_ptr.is_null() && sz >= 16 {
                            let pid = unsafe { getpid() } as u64;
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
                unsafe { syscall(SYS_GETTID) as u32 }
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
        "NtQueryDebugFilterState" => STATUS_SUCCESS,
        "NtResumeThread" => {
            let h = args[0];
            let prev = args[1] as *mut u32;
            let gate_opt = with_nt(|st| match st.handles.get(&h) {
                Some(NtObject::Thread { gate, .. }) => Some(Arc::clone(gate)),
                _ => None,
            });
            let mut was_susp = 0u32;
            if let Some(gate) = gate_opt {
                let (lock, cvar) = &*gate;
                if let Ok(mut s) = lock.lock()
                    && *s
                {
                    was_susp = 1;
                    *s = false;
                    cvar.notify_all();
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
        "NtQuerySecurityObject"
        | "NtSetSecurityObject"
        | "NtTraceEvent"
        | "NtSetWnfProcessNotificationEvent" => STATUS_SUCCESS,
        "NtTraceControl" => STATUS_NOT_SUPPORTED,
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
                let mem = unsafe {
                    mmap(
                        ptr::null_mut(),
                        aligned,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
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
                let mem = unsafe {
                    mmap(
                        ptr::null_mut(),
                        aligned,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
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
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtAlpcConnectPortEx" => {
            let out_port = args[0] as *mut u64;
            let (_, raw) = read_obj_attr_path(args[2] as *const ObjectAttributes);
            let name = raw.to_ascii_lowercase();
            if name.contains("apiport") || name.contains("sbapiport") {
                let h = alloc_handle(NtObject::Directory);
                if !out_port.is_null() {
                    unsafe { *out_port = h };
                }
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtAlpcSendWaitReceivePort" => {
            let send_msg = args[2] as *const u8;
            let recv_msg = args[4] as *mut u8;
            if !recv_msg.is_null() {
                if !send_msg.is_null() && send_msg != recv_msg {
                    unsafe {
                        ptr::copy_nonoverlapping(send_msg, recv_msg, 40);
                        ptr::write_bytes(recv_msg.add(40), 0, 32);
                    }
                } else {
                    // Clear CSR_API_MSG ReturnValue at +0x38
                    unsafe {
                        ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), recv_msg.add(0x38), 4)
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
            let (iocp_opt, already_sig) = with_nt(|st| {
                let iocp = match st.handles.get(&iocp_h) {
                    Some(NtObject::IoCompletion { queue }) => Some(Arc::clone(queue)),
                    _ => None,
                };
                let signaled = match st.handles.get(&target_h) {
                    Some(NtObject::Event { state, .. }) => {
                        state.0.lock().map(|g| *g).unwrap_or(false)
                    }
                    _ => false,
                };
                if let Some(NtObject::WaitCompletionPacket {
                    target_h: t,
                    iocp: pi,
                    apc_ctx: pa,
                }) = st.handles.get_mut(&pkt_h)
                {
                    *t = Some(target_h);
                    *pi = iocp.as_ref().map(Arc::clone);
                    *pa = apc_ctx;
                }
                if !signaled && let Some(ref q) = iocp {
                    st.event_wait_packets
                        .entry(target_h)
                        .or_default()
                        .push(WaitAssoc {
                            pkt_h,
                            iocp: Arc::clone(q),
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
            let (iocp_opt, apc) = with_nt(|st| {
                let (tgt, iocp, apc) = match st.handles.get_mut(&pkt_h) {
                    Some(NtObject::WaitCompletionPacket {
                        target_h,
                        iocp,
                        apc_ctx,
                    }) => (target_h.take(), iocp.take(), *apc_ctx),
                    _ => (None, None, 0),
                };
                if let Some(th) = tgt
                    && let Some(vec) = st.event_wait_packets.get_mut(&th)
                {
                    vec.retain(|a| a.pkt_h != pkt_h);
                }
                (iocp, apc)
            });
            if remove_sig
                && let Some(q) = iocp_opt
                && let Ok(mut guard) = q.0.lock()
                && let Some(pos) = guard.iter().position(|(_, a, _, _)| *a == apc)
            {
                guard.remove(pos);
            }
            STATUS_SUCCESS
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
        "NtCreateTimer" | "NtCreateTimer2" => {
            let out_h = args[0] as *mut u64;
            let h = alloc_handle(NtObject::Directory);
            if !out_h.is_null() {
                unsafe { *out_h = h };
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
        "NtWorkerFactoryWorkerReady"
        | "NtQueryInformationWorkerFactory"
        | "NtSetTimer"
        | "NtSetTimer2"
        | "NtCancelTimer"
        | "NtCancelTimer2" => STATUS_SUCCESS,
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
