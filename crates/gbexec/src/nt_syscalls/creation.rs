//! Host side of NtCreateUserProcess. The kernel owns the primary token,
//! session and initial suspension. No Windows code may run until the child
//! has registered its image and the parent has collected the startup data.
use super::*;
use glassbone_uapi::{
    GB_HANDLE_OP_ADOPT_CHILD, GB_HANDLE_OP_FINISH_CHILD, GB_HANDLE_OP_PREPARE_CHILD,
    GB_HANDLE_OP_PREPARE_INHERIT, GLASSBONE_IOC_HANDLE, GbChildHandles, GbChildInheritance,
    GbHandleOp,
};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn memfd_create(name: *const core::ffi::c_char, flags: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}

const F_SETFD: i32 = 2;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_ADD_SEALS: i32 = 1033;
const F_GET_SEALS: i32 = 1034;
const ALL_SEALS: i32 = 15; // WRITE | GROW | SHRINK | SEAL
const ENV_LIMIT: usize = 65532;
const INVALID_IMAGE: i32 = 0xc000_007bu32 as i32;
const THREAD_IS_TERMINATING: i32 = 0xC000_004Bu32 as i32;
const ACCESS_VIOLATION: i32 = 0xc000_0005u32 as i32;

/// Whether another Windows program made this process
pub(crate) fn is_created() -> bool {
    std::env::var_os("GLASSBONE_CHILD_FD").is_some()
}

pub(super) fn handle_op(op: &mut GbHandleOp) -> Result<(), i32> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 || unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, op as *mut _) } != 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if op.nt_status < 0 {
        return Err(op.nt_status);
    }
    Ok(())
}

fn duplicate(fd: i32) -> Result<File, i32> {
    let copy = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3i32) };
    if copy < 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(unsafe { File::from_raw_fd(copy) })
}

fn owned_file(fd: i32) -> Result<File, i32> {
    if fd < 0 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if fd < 3 { duplicate(fd) } else { Ok(file) }
}

fn environment_file(data: &[u8]) -> Result<File, i32> {
    if !valid_environment(data) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    sealed_file(data)
}

fn sealed_file(data: &[u8]) -> Result<File, i32> {
    // MFD_CLOEXEC | MFD_ALLOW_SEALING. Keep private environment data out
    // of the filesystem and the launcher command line.
    let mut file = owned_file(unsafe { memfd_create(c"gb-parameters".as_ptr(), 3) })?;
    file.write_all(data)
        .and_then(|()| std::io::Seek::rewind(&mut file))
        .map_err(|_| STATUS_UNSUCCESSFUL)?;
    if unsafe { fcntl(file.as_raw_fd(), F_ADD_SEALS, ALL_SEALS) } != 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(file)
}

fn valid_environment(data: &[u8]) -> bool {
    data.len() <= ENV_LIMIT && data.len().is_multiple_of(2) && data.ends_with(&[0; 4])
}

fn inherited_fd(value: &str) -> Result<i32, i32> {
    let fd = value.parse::<i32>().map_err(|_| STATUS_INVALID_HANDLE)?;
    if fd < 3 || fd == GB_FD.load(Ordering::Acquire) || unsafe { fcntl(fd, F_SETFD, 1i32) } != 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(fd)
}

pub(crate) fn adopt() -> Result<Option<u32>, i32> {
    let Some(value) = std::env::var_os("GLASSBONE_CHILD_FD") else {
        return Ok(None);
    };
    let fd = inherited_fd(value.to_str().ok_or(STATUS_INVALID_HANDLE)?)?;
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_ADOPT_CHILD,
        handle: fd as u64,
        ..Default::default()
    };
    handle_op(&mut op)?;
    // On success the kernel has authenticated the descriptor and parent.
    drop(unsafe { File::from_raw_fd(fd) });
    Ok(Some(op.kind))
}

fn inherited_blob(key: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
    let Some(value) = std::env::var_os(key) else {
        return Ok(None);
    };
    let fd = inherited_fd(value.to_str().unwrap_or_default())
        .map_err(|_| "invalid inherited descriptor")?;
    if !crate::is_created_child() || unsafe { fcntl(fd, F_GET_SEALS) } != ALL_SEALS {
        return Err("unsealed inherited descriptor".into());
    }
    let mut data = Vec::new();
    let file = unsafe { File::from_raw_fd(fd) };
    file.take((limit + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read inherited descriptor")?;
    if data.len() > limit {
        return Err("oversized inherited descriptor".into());
    }
    Ok(Some(data))
}

pub(crate) fn parameters() -> Result<Option<crate::startup::Parameters>, String> {
    inherited_blob("GLASSBONE_PARAMETERS_FD", crate::startup::CAPACITY)?
        .map(|data| {
            crate::startup::Parameters::decode(&data)
                .ok_or_else(|| "invalid inherited process parameters".into())
        })
        .transpose()
}

pub(crate) fn environment() -> Result<Option<Vec<u8>>, String> {
    let Some(data) = inherited_blob("GLASSBONE_WIN_ENV_FD", ENV_LIMIT)? else {
        return Ok(None);
    };
    if !valid_environment(&data) {
        return Err("invalid inherited environment".into());
    }
    Ok(Some(data))
}

/// A program that is to run as the system itself, not as the child of another Windows program. The kernel decides whether
/// it may.
pub(super) fn become_system() -> Result<(), i32> {
    if crate::is_created_child() {
        return Ok(());
    }
    if std::env::var_os("GLASSBONE_TOKEN_SPEC").is_some() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let initial = std::env::var("GLASSBONE_BOOT_PROCESS").as_deref() == Ok("1");
    if std::env::var("GLASSBONE_TOKEN").is_ok_and(|v| v.eq_ignore_ascii_case("system")) {
        let mut op = GbHandleOp {
            op: glassbone_uapi::GB_HANDLE_OP_SYSTEM_PROCESS,
            kind: crate::process_session_id(),
            options: u32::from(initial),
            ..Default::default()
        };
        handle_op(&mut op)?;
        return Ok(());
    }
    if initial {
        Err(STATUS_INVALID_PARAMETER)
    } else {
        Ok(())
    }
}

/// Waits until somebody is signed in to Windows. Before that the desktop belongs to the programs of the sign-in, and one that
/// comes too early would be in their way.
pub(crate) fn await_sign_in() -> Result<(), &'static str> {
    const STATUS_NO_SUCH_LOGON_SESSION: i32 = 0xC000_005Fu32 as i32;
    const PATIENCE: Duration = Duration::from_secs(120);
    const PAUSE: Duration = Duration::from_millis(50);
    let start = Instant::now();
    let mut told = false;
    loop {
        let session = crate::chosen_session().or_else(crate::console_session);
        let mut op = GbHandleOp {
            op: glassbone_uapi::GB_HANDLE_OP_JOIN_USER,
            kind: session.unwrap_or(u32::MAX),
            ..Default::default()
        };
        match handle_op(&mut op) {
            Ok(()) => {
                crate::choose_session(op.kind);
                return Ok(());
            }
            Err(STATUS_NO_SUCH_LOGON_SESSION) if !super::has_server(0) => {
                return Err("Windows was shut down");
            }
            Err(STATUS_NO_SUCH_LOGON_SESSION) if start.elapsed() < PATIENCE => {}
            Err(STATUS_NO_SUCH_LOGON_SESSION) => return Err("nobody is signed in to Windows"),
            Err(_) => {
                return Err(
                    "Windows runs for another user of Linux. Start it with: gbctl start --user <name>",
                );
            }
        }
        if !told && start.elapsed() > Duration::from_secs(1) {
            eprintln!("gbexec: waiting until somebody is signed in to Windows");
            told = true;
        }
        std::thread::sleep(PAUSE);
    }
}

/// A program that Linux starts becomes one of the user who is signed in to Windows. The answer is the environment that this user's
/// programs have. Without a sign-in, or for a user of Linux who has nothing to do with it, the program stays on its own.
pub(crate) fn join_user() -> Option<Vec<u16>> {
    let mut environment = vec![0u16; ENV_LIMIT / 2];
    let mut op = GbHandleOp {
        op: glassbone_uapi::GB_HANDLE_OP_JOIN_USER,
        kind: crate::process_session_id(),
        handle: environment.as_mut_ptr() as u64,
        options: ENV_LIMIT as u32,
        ..Default::default()
    };
    handle_op(&mut op).ok()?;
    environment.truncate(op.access as usize / 2);
    (!environment.is_empty()).then_some(environment)
}

fn spawn(
    cmd: &mut Command,
    program: Option<i32>,
    attr: &Attributes,
    flags: u32,
    protection: u8,
    env: Option<&[u8]>,
    parameters: Option<&[u8]>,
) -> Result<Child, i32> {
    let (token, parent, selected) = (attr.token, attr.parent, &attr.handles);
    let inherit = flags & 4 != 0 || !selected.is_empty();
    let prepare = || -> Result<File, i32> {
        let request = GbChildInheritance {
            token,
            handles: if selected.is_empty() {
                0
            } else {
                selected.as_ptr() as u64
            },
            count: u32::try_from(selected.len()).map_err(|_| STATUS_INVALID_PARAMETER)?,
            reserved: 0,
        };
        let mut op = GbHandleOp {
            op: if inherit {
                GB_HANDLE_OP_PREPARE_INHERIT
            } else {
                GB_HANDLE_OP_PREPARE_CHILD
            },
            handle: if inherit {
                &request as *const _ as u64
            } else {
                token
            },
            options: flags,
            access: u32::from(protection),
            parent,
            ..Default::default()
        };
        if let Err(st) = handle_op(&mut op) {
            if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                eprintln!(
                    "[gbexec-proc] prepare_child failed (token={token:#x}, flags={flags:#x}, status={:#x})",
                    st as u32
                );
            }
            return Err(st);
        }
        owned_file(i32::try_from(op.handle).map_err(|_| STATUS_INVALID_HANDLE)?)
    };
    cmd.env_remove("GLASSBONE_TOKEN_SPEC")
        .env_remove("GLASSBONE_TOKEN")
        .env_remove("GLASSBONE_BOOT_PROCESS")
        .env_remove("GLASSBONE_SESSION_ID")
        .env_remove("GLASSBONE_PARAMETERS_FD")
        .env_remove("GLASSBONE_WIN_ENV_FD");
    let mut transfer = Vec::new();
    if let Some(raw) = parameters {
        let file = sealed_file(raw)?;
        cmd.env("GLASSBONE_PARAMETERS_FD", file.as_raw_fd().to_string());
        transfer.push(file);
    }
    if let Some(raw) = env {
        let file = environment_file(raw)?;
        cmd.env("GLASSBONE_WIN_ENV_FD", file.as_raw_fd().to_string());
        transfer.push(file);
    }
    let ticket = prepare()?;
    cmd.env("GLASSBONE_CHILD_FD", ticket.as_raw_fd().to_string());
    transfer.push(ticket);
    // `program` is the file of the program, which its path names by this number.
    // No allocation or locks after fork. Only this child may inherit our
    // copies. A concurrently launching child sees every copy as CLOEXEC.
    unsafe {
        cmd.pre_exec(move || {
            for fd in transfer.iter().map(File::as_raw_fd).chain(program) {
                if fcntl(fd, F_SETFD, 0i32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd.spawn().map_err(|e| match e.raw_os_error() {
        Some(9) => STATUS_INVALID_HANDLE,
        _ => STATUS_UNSUCCESSFUL,
    })
}

// Use the kernel's fault-checked access to the caller's buffer. A malformed
// NT pointer must not unwind a live creation or terminate the calling thread.
#[repr(C)]
struct IoVec {
    base: u64,
    len: usize,
}

fn transfer(address: u64, local: u64, len: usize, write: bool) -> Result<(), i32> {
    if len == 0 {
        return Ok(());
    }
    const SYS_PROCESS_VM_READV: i64 = 310;
    const SYS_PROCESS_VM_WRITEV: i64 = 311;
    let caller = IoVec { base: address, len };
    let private = IoVec { base: local, len };
    let n = unsafe {
        syscall(
            if write {
                SYS_PROCESS_VM_WRITEV
            } else {
                SYS_PROCESS_VM_READV
            },
            // process_vm_* resolves the exact Linux task. The thread group
            // leader can already be a zombie with no mm while this thread
            // is servicing an NT call. Keep the caller's actual identity.
            crate::runtime::linux_tid(),
            &private,
            1usize,
            &caller,
            1usize,
            0usize,
        )
    };
    if n == len as i64 {
        Ok(())
    } else {
        Err(ACCESS_VIOLATION)
    }
}

pub(crate) fn read<const N: usize>(address: u64) -> Result<[u8; N], i32> {
    let mut value = [0u8; N];
    transfer(address, value.as_mut_ptr() as u64, N, false)?;
    Ok(value)
}

pub(super) fn write(address: u64, bytes: &[u8]) -> Result<(), i32> {
    transfer(address, bytes.as_ptr() as u64, bytes.len(), true)
}

fn word(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
}

fn string(address: u64, bytes: usize) -> Result<String, i32> {
    if bytes > u16::MAX as usize || !bytes.is_multiple_of(2) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut units = vec![0u16; bytes / 2];
    transfer(address, units.as_mut_ptr() as u64, bytes, false)?;
    if units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(String::from_utf16_lossy(&units))
}

pub(super) fn parameters_string(bytes: &[u8], offset: usize) -> Result<String, i32> {
    let len = u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap());
    string(word(bytes, offset + 8), len as usize)
}

fn read_environment(address: u64) -> Result<Option<Vec<u8>>, i32> {
    if address == 0 {
        return Ok(None);
    }
    if address & 1 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut data = Vec::new();
    while data.len() < ENV_LIMIT {
        let start = data.len();
        let ptr = address.checked_add(start as u64).ok_or(ACCESS_VIOLATION)?;
        let len = (4096 - (ptr as usize & 4095)).min(ENV_LIMIT - start);
        data.resize(start + len, 0);
        transfer(ptr, data[start..].as_mut_ptr() as u64, len, false)?;
        for i in (start.saturating_sub(2)..data.len() - 2).step_by(2) {
            if data[i..i + 4] == [0; 4] {
                data.truncate(i + 4);
                return Ok(Some(data));
            }
        }
    }
    Err(STATUS_INVALID_PARAMETER)
}

/// `PsAttributeParentProcess`: the process that the new one belongs to and inherits from (`nt_child.c`)
const PS_ATTRIBUTE_PARENT_PROCESS: u64 = 0;
/// `PsAttributeJobList`: the jobs a process joins before its first instruction.
const PS_ATTRIBUTE_JOB_LIST: u64 = 19;
const JOB_LIST_LIMIT: usize = 4096;
/// `PsAttributeStdHandleInfo`: a pointer to PS_STD_HANDLE_INFO, see [`standard_subsystem`].
const PS_ATTRIBUTE_STD_HANDLE_INFO: u64 = 10;
/// `PsAttributeProtectionLevel`: a PS_PROTECTION byte, in the attribute itself.
const PS_ATTRIBUTE_PROTECTION_LEVEL: u64 = 17;
/// `PROCESS_CREATE_FLAGS_PROTECTED_PROCESS`
const CREATE_PROTECTED: u32 = 0x40;
/// PS_PROTECTION: the type in the low bits, 1 for "light" and 2 for full protection
const PROTECTION_TYPE: u8 = 7;
const PROTECTED_FULL: u8 = 2;
/// Asked for with the flag alone: Authenticode, full
const PROTECTED_AUTHENTICODE: u8 = 0x12;
/// PS_CREATE_INFO.InitFlags: WriteOutputOnExit and DetectManifest
const PS_CREATE_WRITE_OUTPUT: u32 = 1;
const PS_CREATE_DETECT_MANIFEST: u32 = 2;
/// PS_CREATE_INFO.OutputFlags of a new process
const PS_CREATED_PROTECTED: u32 = 0x01;
const PS_CREATED_MANIFEST: u32 = 0x08;
const PS_CREATED_PROTECTED_LIGHT: u32 = 0x10;
const STATUS_INVALID_IMAGE_HASH: i32 = 0xc000_0428u32 as i32;

/// Programs in System32 that Windows always protects (ntoskrnl!SeMsMinTCBList).
const PROTECTED_IMAGES: [(&str, u8); 12] = [
    ("smss.exe", 0x61),
    ("werfaultsecure.exe", 0x62),
    ("csrss.exe", 0x61),
    ("services.exe", 0x61),
    ("sppsvc.exe", 0x52),
    ("genvalobj.exe", 0x52),
    ("wininit.exe", 0x61),
    ("securityhealthservice.exe", 0x51),
    ("sgrm/sgrmbroker.exe", 0x62),
    ("sihclient.exe", 0x51),
    ("azshci/hcisvc.exe", 0x61),
    ("fclip.exe", 0x51),
];

/// The protection of a new process, 0 for none. What the creator asks for comes first, then
/// the kernel's own list. The flag alone asks for Authenticode.
///
/// Windows also verifies that the image's signature reaches the level. We cannot check signatures
/// yet; only programs of the installation itself get a protection.
fn protection(exe: &Path, windows: &Path, flags: u32, asked: Option<u8>) -> Result<u8, i32> {
    let flagged = flags & CREATE_PROTECTED != 0;
    let lower = |p: &Path| p.to_string_lossy().to_ascii_lowercase();
    let listed = lower(exe)
        .strip_prefix(&format!("{}/system32/", lower(windows)))
        .and_then(|name| PROTECTED_IMAGES.iter().find(|(n, _)| *n == name))
        .map(|&(_, level)| level);
    let level = asked
        .or(listed)
        .unwrap_or(if flagged { PROTECTED_AUTHENTICODE } else { 0 });
    let installed = windows.parent().is_some_and(|root| exe.starts_with(root));
    if level != 0 && !installed {
        return Err(STATUS_INVALID_IMAGE_HASH);
    }
    Ok(level)
}

/// PS_STD_HANDLE_INFO: how to treat the standard handles (2 bits), which of them are pseudo handles (3 bits), then
/// the subsystem of the programs that get them. Returns this subsystem if the creator wants copies made.
fn standard_subsystem(info: [u8; 8]) -> Result<Option<u32>, i32> {
    const HOW: u32 = 3;
    const ON_REQUEST: u32 = 1;
    const ALWAYS: u32 = 2;
    const PSEUDO: u32 = 7 << 2;
    let flags = u32::from_le_bytes([info[0], info[1], info[2], info[3]]);
    let subsystem = u32::from_le_bytes([info[4], info[5], info[6], info[7]]);
    if flags & PSEUDO != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    match flags & HOW {
        ON_REQUEST => Ok(Some(subsystem)),
        how if how <= ALWAYS => Ok(None), // Windows copies none for "always" either
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

#[derive(Default)]
struct Attributes {
    image: String,
    parent: u64,
    token: u64,
    error_mode: Option<u32>,
    handles: Vec<u64>,
    jobs: Vec<u64>,
    client: (u64, u64),
    image_info: (u64, u64),
    protection: Option<u8>,
    standard: Option<u32>,
}

impl Attributes {
    fn capture(list: u64) -> Result<Self, i32> {
        let mut result = Self::default();
        if list == 0 {
            return Ok(result);
        }
        let size = u64::from_le_bytes(read(list)?);
        if !(8..=4096).contains(&size) || !(size - 8).is_multiple_of(32) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut seen = std::collections::HashSet::new();
        for offset in (8..size).step_by(32) {
            let slot = read::<32>(list.checked_add(offset).ok_or(ACCESS_VIOLATION)?)?;
            let id = word(&slot, 0) & 0xffff;
            let n = word(&slot, 8) as usize;
            let value = word(&slot, 16);
            let used = word(&slot, 24);
            if matches!(
                id,
                PS_ATTRIBUTE_PARENT_PROCESS | 2 | 3 | 5 | 6 | 9..=11 | PS_ATTRIBUTE_JOB_LIST
            ) && !seen.insert(id)
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            match id {
                PS_ATTRIBUTE_PARENT_PROCESS if n == 8 && value != 0 => result.parent = value,
                2 if n == 8 && value != 0 => result.token = value,
                3 if n >= 16 && value != 0 => result.client = (value, used),
                5 if n >= 2 && value != 0 => result.image = string(value, n)?,
                6 if n >= 64 && value != 0 => result.image_info = (value, used),
                // PsAttributeErrorMode is a scalar. AppContainer membership
                // comes from the validated primary token, never this value.
                9 if n == 4 => result.error_mode = Some(value as u32),
                PS_ATTRIBUTE_PROTECTION_LEVEL if n == 1 => result.protection = Some(value as u8),
                PS_ATTRIBUTE_STD_HANDLE_INFO if n == 8 => {
                    result.standard = standard_subsystem(read(value)?)?;
                }
                11 if (8..=8 * 1024 * 1024).contains(&n) && n.is_multiple_of(8) => {
                    result.handles.resize(n / 8, 0);
                    transfer(value, result.handles.as_mut_ptr() as u64, n, false)?;
                }
                PS_ATTRIBUTE_JOB_LIST
                    if (8..=JOB_LIST_LIMIT).contains(&n) && n.is_multiple_of(8) =>
                {
                    result.jobs.resize(n / 8, 0);
                    transfer(value, result.jobs.as_mut_ptr() as u64, n, false)?;
                }
                PS_ATTRIBUTE_PARENT_PROCESS
                | 2
                | 3
                | 5
                | 6
                | 9..=11
                | PS_ATTRIBUTE_PROTECTION_LEVEL
                | PS_ATTRIBUTE_JOB_LIST => {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                _ => {}
            }
        }
        Ok(result)
    }
}

pub(super) fn call(name: &'static str, args: &[u64]) -> Result<(), i32> {
    let id = crate::runtime::kernel_service(name).ok_or(STATUS_NOT_IMPLEMENTED)?;
    let status = crate::runtime::kernel_service_call(id, args);
    if status == STATUS_SUCCESS {
        return Ok(());
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[gbexec-proc] {name} failed during creation ({status:#x})");
    }
    Err(if status < 0 {
        status
    } else {
        STATUS_UNSUCCESSFUL
    })
}

pub(super) struct PendingHandle(pub(super) u64);

impl PendingHandle {
    pub(super) fn open(name: &'static str, args: &mut [u64]) -> Result<Self, i32> {
        let mut h = Self(0);
        args[0] = &mut h.0 as *mut u64 as u64;
        call(name, args)?;
        if h.0 == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(h)
    }
    fn publish(mut self) -> u64 {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PendingHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            crate::runtime::kernel_close_handle(self.0);
        }
    }
}

// Only process creation owns Linux wait rights. Windows handle lifetime,
// waits and the full NT status are independent of reaping the host child.
// Keep unpublished children private to PendingChild until publication.
static PUBLISHED: Mutex<Vec<Child>> = Mutex::new(Vec::new());
static CHILD_CHANGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn child_changed() {
    CHILD_CHANGE.store(true, Ordering::Release);
}

fn track_child(child: Child) {
    PUBLISHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(child);
    // SIGCHLD can precede publication.
    child_changed();
}

pub(super) fn reap_children() {
    if !CHILD_CHANGE.swap(false, Ordering::AcqRel) {
        return;
    }
    let Ok(mut children) = PUBLISHED.try_lock() else {
        child_changed();
        return;
    };
    children.retain_mut(|child| match child.try_wait() {
        Ok(Some(_)) => false,
        Ok(None) => true,
        Err(e) if e.raw_os_error() == Some(10) => false, // ECHILD
        Err(_) => {
            child_changed();
            true
        }
    });
}

struct PendingChild(Option<Child>);

impl Drop for PendingChild {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0
            && matches!(child.try_wait(), Ok(None))
        {
            // This is the unreaped Child returned by our own spawn. The
            // kernel wait is killable even if no one else has its handle.
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(2);
            while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// A path without `.` and `..`. The first `root` parts stay: a drive, or a server and what it shares.
fn without_dots(path: &str, root: usize) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('\\') {
        match part {
            "." => {}
            ".." => parts.truncate(parts.len().saturating_sub(1).max(root)),
            _ => parts.push(part),
        }
    }
    parts.join("\\")
}

/// The NT form of a name for Windows
fn nt_name(name: &str) -> String {
    let name = name.replace('/', "\\");
    for whole in [r"\??\", r"\\?\"] {
        if let Some(rest) = name.strip_prefix(whole) {
            return format!(r"\??\{rest}");
        }
    }
    match name.strip_prefix(r"\\") {
        Some(rest) => format!(r"\??\UNC\{}", without_dots(rest, 2)),
        None => format!(r"\??\{}", without_dots(&name, 1)),
    }
}

/// And back
fn dos_name(image: &str) -> String {
    let name = image.strip_prefix(r"\??\").unwrap_or(image);
    match name.strip_prefix(r"UNC\") {
        Some(rest) if name.len() < image.len() => format!(r"\\{rest}"),
        _ => name.to_string(),
    }
}

/// The program of this process when Linux has no name for its file, which is the case on a network share. The loader opens it by
/// `path`, a descriptor of this process.
struct Nameless {
    path: String,
    dos: String,
    nt: String,
}

static NAMELESS: std::sync::OnceLock<Nameless> = std::sync::OnceLock::new();

/// The names for Windows of the program that the loader knows as `path`: as Win32 has them, and as NT has them
pub(super) fn names_of(path: &str) -> Option<(&'static str, &'static str)> {
    let program = NAMELESS.get().filter(|program| program.path == path)?;
    Some((&program.dos, &program.nt))
}

const PROGRAM_NAMES: &str = "GLASSBONE_PROGRAM_NAMES";

/// Takes over the file that the creator of this process has opened for it.
pub(crate) fn adopt_program(path: &str) -> Result<(), i32> {
    let Some(names) = std::env::var_os(PROGRAM_NAMES) else {
        return Ok(());
    };
    unsafe { std::env::remove_var(PROGRAM_NAMES) };
    let names = names.to_str().and_then(|names| names.split_once('\n'));
    let (Some((dos, nt)), Some(fd)) = (names, path.strip_prefix("/proc/self/fd/")) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    inherited_fd(fd)?;
    let _ = NAMELESS.set(Nameless {
        path: path.to_string(),
        dos: dos.to_string(),
        nt: nt.to_string(),
    });
    Ok(())
}

/// The file of a program: under the name that it has for Linux, or else open
struct ProgramFile {
    path: PathBuf,
    open: Option<(PendingHandle, File, Nameless)>,
}

/// All rules about names and links are the kernel's.
fn program_file(image: &str) -> Result<ProgramFile, i32> {
    let handle = open_image(image, SYNCHRONIZE_AND_EXECUTE)?;
    let (file, nt) = ImageLayout::file_of_handle(handle.0)?;
    let path = std::fs::read_link(format!("/proc/thread-self/fd/{}", file.as_raw_fd()))
        .map_err(|_| STATUS_OBJECT_NAME_NOT_FOUND)?;
    if path.exists() {
        return Ok(ProgramFile { path, open: None });
    }
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let names = Nameless {
        path: path.clone(),
        dos: dos_name(image),
        nt,
    };
    Ok(ProgramFile {
        path: path.into(),
        open: Some((handle, file, names)),
    })
}

/// Where the loader finds the program that somebody names as in Windows. It stays open when it has no name for Linux.
pub(crate) fn path_of_program(name: &str) -> Option<String> {
    let program = program_file(&nt_name(name)).ok()?;
    if let Some((handle, file, names)) = program.open {
        NAMELESS.set(names).ok()?;
        std::mem::forget((handle, file));
    }
    program.path.into_os_string().into_string().ok()
}

const SYNCHRONIZE_AND_EXECUTE: u32 = 0x0010_0020;

/// The file has the rights to run it, and those that the creator asks for on top.
fn image_handles(image: &str, more: u32) -> Result<(PendingHandle, PendingHandle), i32> {
    const READ: u32 = 0x0012_0089;
    let source = open_image(image, READ)?; // the kernel's own on Windows
    let section = PendingHandle::open(
        "NtCreateSection",
        &mut [0, 0x000f_001f, 0, 0, 2, 0x0100_0000, source.0],
    )?;
    Ok((open_image(image, SYNCHRONIZE_AND_EXECUTE | more)?, section))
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

/// Opens an object of the kernel by its name; `open` gets the address of the OBJECT_ATTRIBUTES.
pub(super) fn by_name(
    path: &str,
    open: impl FnOnce(u64) -> Result<PendingHandle, i32>,
) -> Result<PendingHandle, i32> {
    let units: Vec<u16> = path.encode_utf16().collect();
    let n = u16::try_from(units.len() * 2).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let name = glassbone_uapi::UnicodeString {
        length: n,
        maximum_length: n,
        buffer: units.as_ptr() as u64,
        ..Default::default()
    };
    let oa = glassbone_uapi::ObjectAttributes {
        length: 48,
        object_name: &name as *const _ as u64,
        attributes: 0x40,
        ..Default::default()
    };
    open(&oa as *const _ as u64)
}

fn open_image(image: &str, access: u32) -> Result<PendingHandle, i32> {
    let mut iosb = [0u64; 2];
    by_name(image, |attributes| {
        PendingHandle::open(
            "NtOpenFile",
            &mut [
                0,
                u64::from(access),
                attributes,
                iosb.as_mut_ptr() as u64,
                7,
                0x60,
            ],
        )
    })
}

fn read_child(process: u64, address: u64, buf: &mut [u8]) -> Option<()> {
    let mut bytes = 0u64;
    call(
        "NtReadVirtualMemory",
        &[
            process,
            address,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            &mut bytes as *mut u64 as u64,
        ],
    )
    .ok()?;
    (bytes as usize == buf.len()).then_some(())
}

/// Locates the process manifest (RT_MANIFEST, CREATEPROCESS_MANIFEST_RESOURCE_ID, first
/// language) in the child's mapped image, as ntoskrnl reports it in
/// PS_CREATE_INFO.SuccessState. The creator hands it to csrss, which builds
/// PEB->ActivationContextData. Returns the child VA and size.
fn process_manifest(process: u64, peb: u64) -> Option<(u64, u32)> {
    const RT_MANIFEST: u32 = 24;
    const SUBDIR: u32 = 0x8000_0000;
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let mut base = [0u8; 8];
    read_child(process, peb.checked_add(0x10)?, &mut base)?;
    let base = u64::from_le_bytes(base);
    let mut dos = [0u8; 0x40];
    read_child(process, base, &mut dos)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let mut nt = [0u8; 0xa0];
    read_child(
        process,
        base.checked_add(u64::from(u32_at(&dos, 0x3c)))?,
        &mut nt,
    )?;
    if &nt[..4] != b"PE\0\0" {
        return None;
    }
    let (count_off, dirs_off) = match u16_at(&nt, 0x18) {
        0x10b => (0x18 + 0x5c, 0x18 + 0x60),
        0x20b => (0x18 + 0x6c, 0x18 + 0x70),
        _ => return None,
    };
    if u32_at(&nt, count_off) <= 2 {
        return None;
    }
    let image_size = u64::from(u32_at(&nt, 0x18 + 0x38));
    let rsrc = u64::from(u32_at(&nt, dirs_off + 2 * 8));
    if rsrc == 0 || rsrc >= image_size {
        return None;
    }
    // IMAGE_RESOURCE_DIRECTORY followed by named entries, then id entries.
    let entries = |dir: u32| -> Option<Vec<(u32, u32)>> {
        let at = base + rsrc + u64::from(dir);
        let mut hdr = [0u8; 16];
        read_child(process, at, &mut hdr)?;
        let n = usize::from(u16_at(&hdr, 12)) + usize::from(u16_at(&hdr, 14));
        let mut raw = vec![0u8; n.min(4096) * 8];
        read_child(process, at + 16, &mut raw)?;
        Some(
            raw.as_chunks::<8>()
                .0
                .iter()
                .map(|e| (u32_at(e, 0), u32_at(e, 4)))
                .collect(),
        )
    };
    let subdir = |list: Vec<(u32, u32)>, id: u32| {
        list.into_iter()
            .find(|&(name, off)| name == id && off & SUBDIR != 0)
            .map(|(_, off)| off & !SUBDIR)
    };
    let names = subdir(entries(0)?, RT_MANIFEST)?;
    let langs = subdir(entries(names)?, 1)?;
    let (_, leaf) = *entries(langs)?.first()?;
    if leaf & SUBDIR != 0 {
        return None;
    }
    let mut data = [0u8; 8];
    read_child(process, base + rsrc + u64::from(leaf), &mut data)?;
    let (rva, size) = (u64::from(u32_at(&data, 0)), u32_at(&data, 4));
    if size == 0 || rva.checked_add(u64::from(size))? > image_size {
        return None;
    }
    Some((base + rva, size))
}

fn write_child(process: u64, address: u64, data: &[u8]) -> Result<(), i32> {
    call(
        "NtWriteVirtualMemory",
        &[process, address, data.as_ptr() as u64, data.len() as u64, 0],
    )
}

/// ConsoleHandle, StandardInput, StandardOutput and StandardError in RTL_USER_PROCESS_PARAMETERS
const HANDLE_FIELDS64: [u64; 4] = [0x10, 0x20, 0x28, 0x30];
const HANDLE_FIELDS32: [u64; 4] = [0x10, 0x18, 0x1c, 0x20];

/// The console and the standard handles that a new process finds in its parameters, from what its creator put
/// there. `own`: the standard handles of the creator, if the new process is to have copies of them. `copy` duplicates
/// a handle of the creator into the new process.
fn child_handles(
    given: [u64; 4],
    console_program: bool,
    own: Option<[u64; 3]>,
    mut copy: impl FnMut(u64) -> Option<u64>,
) -> [u64; 4] {
    // Negative numbers are pseudo handles, or tell the program what to do about a console.
    let mut copy = |h: u64| (h as i64 > 0).then(|| copy(h)).flatten();
    let [console, standard @ ..] = given;
    let console = console_program
        .then(|| copy(console))
        .flatten()
        .unwrap_or(console);
    let [input, output, error] = match own {
        Some(own) => own.map(|h| copy(h).unwrap_or(0)),
        None => standard,
    };
    [console, input, output, error]
}

/// `StandardInput`, `StandardOutput` and `StandardError` of this program. A 32-bit one changes its own copy of the
/// parameters.
fn own_standard_handles() -> Result<[u64; 3], i32> {
    let narrow = get_peb32_address();
    let mut handles = [0u64; 3];
    if narrow != 0 {
        let parameters = u64::from(u32::from_le_bytes(read(narrow + 0x10)?));
        for (h, field) in handles.iter_mut().zip(&HANDLE_FIELDS32[1..]) {
            *h = u64::from(u32::from_le_bytes(read(parameters + field)?));
        }
    } else {
        let parameters = u64::from_le_bytes(read(crate::own_peb() + 0x20)?);
        for (h, field) in handles.iter_mut().zip(&HANDLE_FIELDS64[1..]) {
            *h = u64::from_le_bytes(read(parameters + field)?);
        }
    }
    Ok(handles)
}

/// Gives the suspended child its console and its standard handles.
fn hand_over_handles(
    cid_ptr: u64,
    peb: u64,
    inherits: bool,
    subsystem: u32,
    standard: Option<u32>,
) -> Result<(), i32> {
    const CONSOLE_PROGRAM: u32 = 3;
    const DUPLICATE_SAME_ACCESS: u64 = 2;
    // PROCESS_VM_OPERATION | VM_READ | VM_WRITE | DUP_HANDLE | QUERY_LIMITED_INFORMATION | QUERY_INFORMATION
    let process = PendingHandle::open("NtOpenProcess", &mut [0, 0x1478, 0, cid_ptr])?;
    let mut pointer = [0u8; 8];
    read_child(process.0, peb + 0x20, &mut pointer).ok_or(INVALID_IMAGE)?;
    let parameters = u64::from_le_bytes(pointer);
    let mut given = [0u64; 4];
    for (value, field) in given.iter_mut().zip(HANDLE_FIELDS64) {
        read_child(process.0, parameters + field, &mut pointer).ok_or(INVALID_IMAGE)?;
        *value = u64::from_le_bytes(pointer);
    }
    let own = if !inherits && standard == Some(subsystem) {
        Some(own_standard_handles()?)
    } else {
        None
    };
    let result = child_handles(given, subsystem == CONSOLE_PROGRAM, own, |h| {
        let mut copied = 0u64;
        call(
            "NtDuplicateObject",
            &[
                u64::MAX,
                h,
                process.0,
                &mut copied as *mut u64 as u64,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ],
        )
        .is_ok()
        .then_some(copied)
    });
    if result == given {
        return Ok(());
    }
    for (value, field) in result.iter().zip(HANDLE_FIELDS64) {
        write_child(process.0, parameters + field, &value.to_le_bytes())?;
    }
    let mut peb32 = 0u64;
    call(
        "NtQueryInformationProcess",
        &[process.0, 26, &mut peb32 as *mut u64 as u64, 8, 0],
    )?;
    if peb32 != 0 {
        let mut pointer = [0u8; 4];
        read_child(process.0, peb32 + 0x10, &mut pointer).ok_or(INVALID_IMAGE)?;
        for (value, field) in result.iter().zip(HANDLE_FIELDS32) {
            write_child(
                process.0,
                u64::from(u32::from_le_bytes(pointer)) + field,
                &(*value as u32).to_le_bytes(),
            )?;
        }
    }
    Ok(())
}

fn output(attr: (u64, u64), data: &[u8]) -> Result<(), i32> {
    if attr.0 != 0 {
        write(attr.0, data)?;
        if attr.1 != 0 {
            write(attr.1, &(data.len() as u64).to_le_bytes())?;
        }
    }
    Ok(())
}

/// Ends the making of the child: the kernel gives the creator the handles that it asked for, with the rights that the
/// child's protection leaves it.
fn finish(pid: u32, a: &[u64; 11]) -> Result<(PendingHandle, PendingHandle), i32> {
    let mut handles = GbChildHandles {
        process_access: a[2] as u32,
        thread_access: a[3] as u32,
        process_attributes: a[4],
        thread_attributes: a[5],
        ..Default::default()
    };
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_FINISH_CHILD,
        handle: &mut handles as *mut GbChildHandles as u64,
        target_pid: pid,
        ..Default::default()
    };
    handle_op(&mut op)?;
    Ok((
        PendingHandle(handles.process),
        PendingHandle(handles.thread),
    ))
}

fn create(a: &[u64; 11]) -> Result<(), i32> {
    if a[0] == 0 || a[1] == 0 {
        return Err(ACCESS_VIOLATION);
    }
    let flags = a[6] as u32;
    let mut attr = Attributes::capture(a[10])?;
    let mut cmdline = String::new();
    let mut captured = None;
    let mut env = None;
    if a[8] != 0 {
        let params = read::<{ crate::startup::SIZE64 }>(a[8])?;
        if attr.image.is_empty() {
            attr.image = parameters_string(&params, 0x60)?;
        }
        cmdline = parameters_string(&params, 0x70)?;
        // Rebase all strings in the child. Do not carry over any parent
        // addresses, including CurrentDirectory.Handle and environment data.
        let mut fields = std::array::from_fn(|_| Vec::new());
        for (dest, off) in fields.iter_mut().zip(crate::startup::STRINGS64) {
            let n = u16::from_le_bytes([params[off], params[off + 1]]) as usize;
            let capacity = u16::from_le_bytes([params[off + 2], params[off + 3]]) as usize;
            if n > capacity || !n.is_multiple_of(2) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            dest.resize(n / 2, 0u16);
            if n != 0 {
                transfer(word(&params, off + 8), dest.as_mut_ptr() as u64, n, false)?;
            }
        }
        let at = crate::startup::RUNTIME_DATA64;
        let mut runtime = vec![0u8; usize::from(u16::from_le_bytes([params[at], params[at + 1]]))];
        if !runtime.is_empty() {
            let len = runtime.len();
            transfer(
                word(&params, at + 8),
                runtime.as_mut_ptr() as u64,
                len,
                false,
            )?;
        }
        captured = Some(
            crate::startup::Parameters::capture(&params, fields, runtime)
                .encode()
                .map_err(|_| STATUS_INVALID_PARAMETER)?,
        );
        env = read_environment(word(&params, 0x80))?;
    }
    if attr.image.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let program = program_file(&attr.image)?;
    let exe = &program.path;
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-nt] NtCreateUserProcess('{}' -> '{}', flags={flags:#x}, selected={}, token={:#x})",
            attr.image,
            exe.display(),
            attr.handles.len(),
            attr.token
        );
    }
    let mut find_manifest = false;
    let handles = if a[9] != 0 {
        let input = read::<24>(a[9])?;
        if word(&input, 0) != 0x58 || word(&input, 8) as u32 != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let wanted = word(&input, 16);
        find_manifest = wanted as u32 & PS_CREATE_DETECT_MANIFEST != 0;
        if wanted as u32 & PS_CREATE_WRITE_OUTPUT != 0 {
            Some(image_handles(&attr.image, (wanted >> 32) as u32)?)
        } else {
            None
        }
    } else {
        None
    };

    let mut cmd = Command::new("/proc/self/exe");
    let root = WINDOWS_ROOT_DIR
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    cmd.arg("--sysroot").arg(root.join("System32"));
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        cmd.arg("--trace");
    }
    cmd.arg(exe)
        .args(parse_windows_cmdline(&cmdline).into_iter().skip(1));
    cmd.env_remove("GLASSBONE_WIN_CMDLINE")
        .env_remove("GLASSBONE_WIN_DESKTOP");
    let given = program.open.as_ref().map(|(_, file, names)| {
        cmd.env(PROGRAM_NAMES, format!("{}\n{}", names.dos, names.nt));
        file.as_raw_fd()
    });
    let level = protection(exe, &root, flags, attr.protection)?;
    if level != 0 {
        eprintln!(
            "[gbexec-proc] {} starts protected, level {level:#x}",
            exe.file_name().unwrap_or_default().to_string_lossy()
        );
    }
    let child = spawn(
        &mut cmd,
        given,
        &attr,
        flags,
        level,
        env.as_deref(),
        captured.as_deref(),
    )?;
    drop(cmd);
    let pid = child.id();
    let mut pending = PendingChild(Some(child));
    let id = crate::runtime::win_cid_from_linux(pid) as u64;
    let cid = [id, id];
    let cid_ptr = cid.as_ptr() as u64;

    // Hold private, minimal grants while the child is unpublished. The handles
    // that the creator gets come from the kernel when the child is complete.
    let thread = PendingHandle::open("NtOpenThread", &mut [0, 0x42, 0, cid_ptr])?;
    match crate::runtime::kernel_await_start(thread.0) {
        STATUS_SUCCESS => {}
        THREAD_IS_TERMINATING => return Err(INVALID_IMAGE),
        status => {
            eprintln!("[gbexec-proc] child {pid} did not start ({status:#x})");
            return Err(status);
        }
    }
    let process = PendingHandle::open("NtOpenProcess", &mut [0, 0x610, 0, cid_ptr])?;
    if !attr.jobs.is_empty() {
        // PROCESS_SET_QUOTA | PROCESS_TERMINATE
        let member = PendingHandle::open("NtOpenProcess", &mut [0, 0x101, 0, cid_ptr])?;
        for &job in &attr.jobs {
            call("NtAssignProcessToJobObject", &[job, member.0])?;
        }
    }
    let mut basic = [0u64; 6];
    call(
        "NtQueryInformationProcess",
        &[process.0, 0, basic.as_mut_ptr() as u64, 48, 0],
    )?;
    let peb = basic[1];
    if peb == 0 || basic[4] != id {
        return Err(INVALID_IMAGE);
    }
    if let Some(mode) = attr.error_mode {
        call(
            "NtSetInformationProcess",
            &[process.0, 12, &mode as *const u32 as u64, 4],
        )?;
    }
    let mut image_info = [0u8; 64];
    call(
        "NtQueryInformationProcess",
        &[process.0, 37, image_info.as_mut_ptr() as u64, 64, 0],
    )?;
    output(attr.image_info, &image_info)?;
    if a[8] != 0 {
        let subsystem = u32::from_le_bytes(image_info[0x20..0x24].try_into().unwrap());
        hand_over_handles(cid_ptr, peb, flags & 4 != 0, subsystem, attr.standard)?;
    }
    if let Some((file, section)) = &handles {
        let mut upp = 0u64;
        let mut bytes = 0u64;
        call(
            "NtReadVirtualMemory",
            &[
                process.0,
                peb.checked_add(0x20).ok_or(INVALID_IMAGE)?,
                &mut upp as *mut u64 as u64,
                8,
                &mut bytes as *mut u64 as u64,
            ],
        )?;
        if bytes != 8 || upp == 0 {
            return Err(INVALID_IMAGE);
        }
        // The creator rewrites the child's ProcessParameters->Flags from
        // CurrentParameterFlags (e.g. | RTL_USER_PROC_APP_MANIFEST_PRESENT), so it
        // must carry the child's actual flags, including PARAMS_NORMALIZED.
        let mut flags = [0u8; 4];
        read_child(process.0, upp + 8, &mut flags).ok_or(INVALID_IMAGE)?;
        let mut peb32 = 0u64;
        call(
            "NtQueryInformationProcess",
            &[process.0, 26, &mut peb32 as *mut u64 as u64, 8, 0],
        )?;
        let mut upp32 = [0u8; 4];
        if peb32 != 0 {
            read_child(process.0, peb32 + 0x10, &mut upp32).ok_or(INVALID_IMAGE)?;
        }
        let (manifest, manifest_size) = find_manifest
            .then(|| process_manifest(process.0, peb))
            .flatten()
            .unwrap_or((0, 0));
        // OutputFlags: kernelbase leaves a protected child alone.
        let mut output = match level & PROTECTION_TYPE {
            0 => 0,
            PROTECTED_FULL => PS_CREATED_PROTECTED,
            _ => PS_CREATED_PROTECTED | PS_CREATED_PROTECTED_LIGHT,
        };
        // `success` holds PS_CREATE_INFO from +0x08 (State) through +0x58.
        let mut success = [0u8; 0x50];
        success[..4].copy_from_slice(&6u32.to_le_bytes()); // PsCreateSuccess
        success[0x28..0x2c].copy_from_slice(&upp32); // UserProcessParametersWow64
        success[0x2c..0x30].copy_from_slice(&flags); // CurrentParameterFlags
        success[0x38..0x3c].copy_from_slice(&(peb32 as u32).to_le_bytes()); // PebAddressWow64
        if manifest_size != 0 {
            output |= PS_CREATED_MANIFEST;
            success[0x48..0x4c].copy_from_slice(&manifest_size.to_le_bytes()); // ManifestSize
        }
        success[0x08..0x0c].copy_from_slice(&output.to_le_bytes());
        for (offset, value) in [
            (0x18, file.0),
            (0x20, section.0),
            (0x28, upp),
            (0x38, peb),
            (0x48, manifest),
        ] {
            success[offset - 8..offset].copy_from_slice(&value.to_le_bytes());
        }
        write(a[9] + 8, &success)?;
    }
    let (proc_out, thread_out) = finish(pid, a)?;
    let mut client = [0u8; 16];
    client[..8].copy_from_slice(&id.to_le_bytes());
    client[8..].copy_from_slice(&id.to_le_bytes());
    output(attr.client, &client)?;
    write(a[0], &proc_out.0.to_le_bytes())?;
    write(a[1], &thread_out.0.to_le_bytes())?;
    if a[7] & 1 == 0 {
        call("NtResumeThread", &[thread.0, 0])?;
    }
    if let Some((file, section)) = handles {
        file.publish();
        section.publish();
    }
    proc_out.publish();
    thread_out.publish();
    if let Some(child) = pending.0.take() {
        track_child(child);
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-proc] parent={} spawned child={} exe='{}' proc_flags=0x{:x}",
            std::process::id(),
            pid,
            exe.display(),
            flags
        );
    }
    Ok(())
}

pub(super) fn nt_create_user_process(args: &[u64; 11]) -> i32 {
    match create(args) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_programs_go_both_ways() {
        for (dos, nt) in [
            (r"C:\a\b.exe", r"\??\C:\a\b.exe"),
            (r"\\server\share\b.exe", r"\??\UNC\server\share\b.exe"),
        ] {
            assert_eq!(nt_name(dos), nt);
            assert_eq!(dos_name(nt), dos);
        }
        assert_eq!(nt_name("C:/a"), r"\??\C:\a");
        assert_eq!(nt_name(r"C:\.\a\..\..\b\.\c"), r"\??\C:\b\c");
        assert_eq!(nt_name(r"\\server\share\..\a"), r"\??\UNC\server\share\a");
        assert_eq!(nt_name(r"\\?\C:\a"), r"\??\C:\a");
        assert_eq!(dos_name(r"\Device\x"), r"\Device\x");
    }

    #[test]
    fn environment_is_private_sealed_and_double_terminated() {
        let valid = [97, 0, 61, 0, 98, 0, 0, 0, 0, 0];
        let mut f = environment_file(&valid).unwrap();
        assert!(f.write_all(b"x").is_err());
        assert_eq!(unsafe { fcntl(f.as_raw_fd(), 1) } & 1, 1);
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        assert_eq!(data, valid);
        assert!(environment_file(&valid[..8]).is_err());
        assert!(environment_file(&[0; ENV_LIMIT + 2]).is_err());
        assert_eq!(
            read_environment(valid.as_ptr() as u64).unwrap().unwrap(),
            valid
        );
    }

    #[test]
    fn invalid_pointers_and_duplicate_tokens_do_not_launch_children() {
        assert_eq!(read::<8>(1), Err(ACCESS_VIOLATION));
        assert_eq!(write(1, &[0; 8]), Err(ACCESS_VIOLATION));
        let attrs = [72u64, 0x60002, 8, 12, 0, 0x60002, 8, 16, 0];
        assert!(matches!(
            Attributes::capture(attrs.as_ptr() as u64),
            Err(STATUS_INVALID_PARAMETER)
        ));
        assert!(matches!(Attributes::capture(1), Err(ACCESS_VIOLATION)));
    }

    #[test]
    fn console_and_standard_handles_go_to_console_programs() {
        // The new process numbers its handles on its own; 0x48 is not one of the creator's.
        let take = |given, console, own| {
            child_handles(given, console, own, |h| (h != 0x48).then_some(h + 0x1000))
        };
        let own = Some([0x44u64, 0x48, 0x4c]);
        assert_eq!(
            take([0x40, 0, 0, 0], true, own),
            [0x1040, 0x1044, 0, 0x104c]
        );
        assert_eq!(take([0x40, 0, 0, 0], true, None), [0x1040, 0, 0, 0]);
        let handed_down = [0x40, 0x44, 0x48, 0x4c];
        assert_eq!(take(handed_down, true, None), [0x1040, 0x44, 0x48, 0x4c]);
        assert_eq!(take(handed_down, false, None), handed_down);
        // Nothing, this process and this thread are not handles that can be copied.
        let odd = Some([0, u64::MAX, u64::MAX - 1]);
        assert_eq!(take([0x48, 0, 0, 0], true, odd), [0x48, 0, 0, 0]);
        let new_console = [u64::MAX - 1, 0, 0, 0];
        assert_eq!(take(new_console, true, None), new_console);

        let info = |flags: u32, subsystem: u32| {
            let raw = (u64::from(subsystem) << 32 | u64::from(flags)).to_le_bytes();
            standard_subsystem(raw)
        };
        assert_eq!(info(1, 3), Ok(Some(3)));
        assert_eq!(info(0, 3), Ok(None));
        assert_eq!(info(2, 3), Ok(None));
        assert_eq!(info(0x20, 3), Ok(None));
        assert_eq!(info(3, 3), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(info(5, 3), Err(STATUS_NOT_SUPPORTED));
        let raw = [1u32, 3];
        let attrs = [40u64, 0x2000a, 8, raw.as_ptr() as u64, 0];
        let parsed = Attributes::capture(attrs.as_ptr() as u64).unwrap();
        assert_eq!(parsed.standard, Some(3));
        let short = [40u64, 0x2000a, 4, raw.as_ptr() as u64, 0];
        assert!(matches!(
            Attributes::capture(short.as_ptr() as u64),
            Err(STATUS_INVALID_PARAMETER)
        ));
    }

    #[test]
    fn parent_is_captured() {
        let attrs = [40u64, 0x60000, 8, 0x1234, 0];
        let parsed = Attributes::capture(attrs.as_ptr() as u64).unwrap();
        assert_eq!(parsed.parent, 0x1234);
        let none = [40u64, 0x60000, 8, 0, 0];
        assert!(matches!(
            Attributes::capture(none.as_ptr() as u64),
            Err(STATUS_INVALID_PARAMETER)
        ));
    }

    #[test]
    fn job_list_is_captured() {
        let jobs = [0x20u64, 0x24];
        let attrs = [40u64, 0x20013, 16, jobs.as_ptr() as u64, 0];
        let parsed = Attributes::capture(attrs.as_ptr() as u64).unwrap();
        assert_eq!(parsed.jobs, jobs);
        let odd = [40u64, 0x20013, 12, jobs.as_ptr() as u64, 0];
        assert!(matches!(
            Attributes::capture(odd.as_ptr() as u64),
            Err(STATUS_INVALID_PARAMETER)
        ));
    }

    #[test]
    fn protection_follows_the_creator_then_the_list() {
        let windows = Path::new("/w/Windows");
        let level = |exe: &str, flags, asked| protection(Path::new(exe), windows, flags, asked);
        assert_eq!(level("/w/Windows/System32/csrss.exe", 0, None), Ok(0x61));
        assert_eq!(level("/w/Windows/System32/Services.exe", 0, None), Ok(0x61));
        assert_eq!(level("/w/Windows/System32/svchost.exe", 0, None), Ok(0));
        assert_eq!(
            level("/w/Windows/System32/svchost.exe", 0x40, Some(0x51)),
            Ok(0x51)
        );
        // Full protection from the list needs no flag either
        assert_eq!(level("/w/Windows/System32/sppsvc.exe", 0, None), Ok(0x52));
        assert_eq!(
            level("/w/Windows/System32/sppsvc.exe", 0x40, None),
            Ok(0x52)
        );
        assert_eq!(level("/w/Windows/notepad.exe", 0x40, None), Ok(0x12));
        // The names count in System32 only, and nothing outside the installation is protected
        assert_eq!(level("/w/Windows/csrss.exe", 0, None), Ok(0));
        assert_eq!(
            level("/home/csrss.exe", 0x40, None),
            Err(STATUS_INVALID_IMAGE_HASH)
        );
        let attrs = [40u64, 0x60011, 1, 0x51, 0];
        let parsed = Attributes::capture(attrs.as_ptr() as u64).unwrap();
        assert_eq!(parsed.protection, Some(0x51));
    }

    #[test]
    fn error_mode_is_a_scalar_not_a_pointer() {
        let attrs = [40u64, 0x20009, 4, 3, 0];
        let parsed = Attributes::capture(attrs.as_ptr() as u64).unwrap();
        assert_eq!(parsed.error_mode, Some(3));
        assert_eq!(parsed.token, 0);
    }
}
