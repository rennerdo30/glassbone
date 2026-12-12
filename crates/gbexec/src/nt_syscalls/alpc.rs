//! Clean-room cross-process ALPC (Advanced Local Procedure Call) ports.
//!
//! An NT ALPC connection port is a kernel object other processes connect to by name
//! (`\RPC Control\<endpoint>` for LRPC). Glassbone keeps the NT object semantics inside
//! each process and carries messages between processes over Unix stream sockets:
//!
//! * `NtAlpcCreatePort` binds `/tmp/gb_alpc/<name>` and accepts connections.
//! * `NtAlpcConnectPort(Ex)` connects, sends the connection message and blocks until the
//!   server calls `NtAlpcAcceptConnectPort`.
//! * Every client message arrives in the server's connection-port queue (as on Windows),
//!   tagged with the `PortContext` the server chose when it accepted that client.
//! * Synchronous requests block the sender until the receiver replies with the request's
//!   `MessageId`; asynchronous replies land in the sender's port queue.
//! * Queued messages post a completion packet to an associated I/O completion port, which
//!   is how the rpcrt4 thread pool drives LRPC servers and asynchronous clients.
//!
//! Large payloads travel in section views backed by unlinked `/dev/shm` files; a message
//! carries its section's descriptor (SCM_RIGHTS), so the view outlives the sender's handle.

use super::{
    IocpQueue, NtObject, ObjectAttributes, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    STATUS_TIMEOUT, SYS_GETTID, UnicodeString, alloc_handle, dispatch_nt_syscall,
    post_iocp_and_wake, read_obj_attr_path, read_timeout_ms, read_unicode_string, with_nt,
};
use crate::runtime::{
    MAP_FAILED, PROT_READ, PROT_WRITE, TRACE_SYSCALLS, getpid, mmap, munmap, syscall,
};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

// ---- NT ABI constants ----

/// sizeof(PORT_MESSAGE) on x64.
const PORT_MESSAGE_LEN: usize = 0x28;
const PM_DATA_LENGTH: usize = 0x00;
const PM_TOTAL_LENGTH: usize = 0x02;
const PM_TYPE: usize = 0x04;
const PM_DATA_INFO_OFFSET: usize = 0x06;
const PM_UNIQUE_PROCESS: usize = 0x08;
const PM_UNIQUE_THREAD: usize = 0x10;
const PM_MESSAGE_ID: usize = 0x18;
const PM_CALLBACK_ID: usize = 0x20;
/// PORT_MESSAGE lengths are CSHORT, so a message never exceeds this.
const MAX_PORT_MESSAGE_TOTAL: usize = 0xFFFF;

const LPC_REQUEST: u16 = 1;
const LPC_REPLY: u16 = 2;
const LPC_DATAGRAM: u16 = 3;
const LPC_PORT_CLOSED: u16 = 5;
const LPC_CONNECTION_REQUEST: u16 = 10;
const LPC_TYPE_MASK: u16 = 0xFF;
/// Set on received messages the receiver must answer with a reply.
const LPC_CONTINUATION_REQUIRED: u16 = 0x2000;

const ALPC_MSGFLG_SYNC_REQUEST: u32 = 0x0002_0000;

const ALPC_MESSAGE_SECURITY_ATTRIBUTE: u32 = 0x8000_0000;
const ALPC_MESSAGE_VIEW_ATTRIBUTE: u32 = 0x4000_0000;
const ALPC_MESSAGE_CONTEXT_ATTRIBUTE: u32 = 0x2000_0000;
const ALPC_MESSAGE_HANDLE_ATTRIBUTE: u32 = 0x1000_0000;
const ALPC_MESSAGE_TOKEN_ATTRIBUTE: u32 = 0x0800_0000;
const ALPC_MESSAGE_DIRECT_ATTRIBUTE: u32 = 0x0400_0000;
const ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE: u32 = 0x0200_0000;
/// ALPC_MESSAGE_ATTRIBUTES header: AllocatedAttributes + ValidAttributes.
const ALPC_ATTR_HEADER_LEN: usize = 8;
/// Attribute blob sizes on x64, in buffer order (matches ntdll!AlpcGetHeaderSize).
const ALPC_ATTR_LAYOUT: [(u32, usize); 7] = [
    (ALPC_MESSAGE_SECURITY_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_VIEW_ATTRIBUTE, 0x20),
    (ALPC_MESSAGE_CONTEXT_ATTRIBUTE, 0x20),
    (ALPC_MESSAGE_HANDLE_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_TOKEN_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_DIRECT_ATTRIBUTE, 0x08),
    (ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE, 0x08),
];
// ALPC_CONTEXT_ATTR fields
const CTX_PORT_CONTEXT: usize = 0x00;
const CTX_MESSAGE_CONTEXT: usize = 0x08;
const CTX_SEQUENCE: usize = 0x10;
const CTX_MESSAGE_ID: usize = 0x14;
const CTX_CALLBACK_ID: usize = 0x18;
const CTX_LEN: usize = 0x20;
// ALPC_DATA_VIEW_ATTR fields
const VIEW_FLAGS: usize = 0x00;
const VIEW_SECTION_HANDLE: usize = 0x08;
const VIEW_BASE: usize = 0x10;
const VIEW_SIZE: usize = 0x18;
// ALPC_SECURITY_ATTR.ContextHandle
const SECURITY_CONTEXT_HANDLE: usize = 0x10;
// ALPC_PORT_ASSOCIATE_COMPLETION_PORT
const ASSOC_COMPLETION_KEY: usize = 0x00;
const ASSOC_COMPLETION_PORT: usize = 0x08;
const ASSOC_LEN: usize = 0x10;

/// ALPC_PORT_INFORMATION_CLASS values.
const ALPC_BASIC_INFORMATION: u32 = 0;
const ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION: u32 = 2;
/// ALPC_BASIC_INFORMATION { ULONG Flags; ULONG SequenceNo; PVOID PortContext; }
const ALPC_BASIC_INFO_LEN: usize = 0x10;

const STATUS_PORT_DISCONNECTED: i32 = 0xC000_0037u32 as i32;
const STATUS_PORT_CONNECTION_REFUSED: i32 = 0xC000_0041u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
const STATUS_REPLY_MESSAGE_MISMATCH: i32 = 0xC000_021Fu32 as i32;
const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
const STATUS_INVALID_VIEW_SIZE: i32 = 0xC000_001Fu32 as i32;

// ---- transport constants ----

const SOCKET_DIR: &str = "/tmp/gb_alpc";
/// sockaddr_un.sun_path holds 108 bytes including the terminator.
const MAX_SOCKET_PATH: usize = 107;
const SECTION_DIR: &str = "/dev/shm";
/// Port sections are rounded up to whole pages.
const PAGE_SIZE: usize = 0x1000;
/// Upper bound for a single transport frame (message data plus view path).
const MAX_FRAME_LEN: usize = 1 << 20;
const FRAME_HEADER_LEN: usize = 44;
const FRAME_CONNECT: u8 = 1;
const FRAME_ACCEPT: u8 = 2;
const FRAME_REJECT: u8 = 3;
const FRAME_MESSAGE: u8 = 4;
const FRAME_REPLY: u8 = 5;
/// Frame flag: the sender waits for (or expects) a reply.
const FRAME_FLAG_NEEDS_REPLY: u8 = 0x1;
const MAP_SHARED: i32 = 0x01;
const SYS_SHUTDOWN: i64 = 48;
const SHUT_RDWR: i64 = 2;

fn trace_on() -> bool {
    TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        || std::env::var_os("GLASSBONE_TRACE_ALPC").is_some()
}

macro_rules! alpc_trace {
    ($($arg:tt)*) => {
        if trace_on() {
            let _ = writeln!(std::io::stderr(), "[gbexec-alpc] {}", format!($($arg)*));
        }
    };
}

/// GLASSBONE_TRACE_ALPC_DATA=<n>: the first n bytes of every sent message, in hex.
fn trace_data(msg_id: u32, data: &[u8]) {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    let limit = *LIMIT.get_or_init(|| {
        std::env::var("GLASSBONE_TRACE_ALPC_DATA")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    });
    if limit == 0 {
        return;
    }
    let hex: String = data
        .iter()
        .take(limit)
        .map(|b| format!("{b:02x}"))
        .collect();
    let _ = writeln!(
        std::io::stderr(),
        "[gbexec-alpc] data (msg_id={msg_id}, {} bytes): {hex}",
        data.len()
    );
}

fn current_ids() -> (u32, u32) {
    let pid = unsafe { getpid() } as u32;
    let tid = unsafe { syscall(SYS_GETTID) } as u32;
    (pid, tid)
}

// ---- message attributes ----

/// Byte offset of `flag`'s blob inside an ALPC_MESSAGE_ATTRIBUTES buffer whose
/// AllocatedAttributes is `allocated` (same rule as ntdll!AlpcGetMessageAttribute).
pub(super) fn attr_offset(allocated: u32, flag: u32) -> Option<usize> {
    if allocated & flag == 0 {
        return None;
    }
    let mut off = ALPC_ATTR_HEADER_LEN;
    for (bit, len) in ALPC_ATTR_LAYOUT {
        if bit == flag {
            return Some(off);
        }
        if allocated & bit != 0 {
            off += len;
        }
    }
    None
}

unsafe fn rd_u16(p: *const u8, off: usize) -> u16 {
    unsafe { ptr::read_unaligned(p.add(off) as *const u16) }
}
unsafe fn rd_u32(p: *const u8, off: usize) -> u32 {
    unsafe { ptr::read_unaligned(p.add(off) as *const u32) }
}
unsafe fn rd_u64(p: *const u8, off: usize) -> u64 {
    unsafe { ptr::read_unaligned(p.add(off) as *const u64) }
}
unsafe fn wr_u16(p: *mut u8, off: usize, v: u16) {
    unsafe { ptr::write_unaligned(p.add(off) as *mut u16, v) }
}
unsafe fn wr_u32(p: *mut u8, off: usize, v: u32) {
    unsafe { ptr::write_unaligned(p.add(off) as *mut u32, v) }
}
unsafe fn wr_u64(p: *mut u8, off: usize, v: u64) {
    unsafe { ptr::write_unaligned(p.add(off) as *mut u64, v) }
}

/// Attributes a sender attached to a message (only those valid in the send buffer).
#[derive(Default)]
struct SendAttrs {
    message_context: Option<u64>,
    view: Option<(u64, u64)>, // (ViewBase, ViewSize) in the sender
}

fn read_send_attrs(attr: *const u8) -> SendAttrs {
    let mut out = SendAttrs::default();
    if attr.is_null() {
        return out;
    }
    let (allocated, valid) = unsafe { (rd_u32(attr, 0), rd_u32(attr, 4)) };
    if valid & ALPC_MESSAGE_CONTEXT_ATTRIBUTE != 0
        && let Some(off) = attr_offset(allocated, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
    {
        out.message_context = Some(unsafe { rd_u64(attr, off + CTX_MESSAGE_CONTEXT) });
    }
    if valid & ALPC_MESSAGE_VIEW_ATTRIBUTE != 0
        && let Some(off) = attr_offset(allocated, ALPC_MESSAGE_VIEW_ATTRIBUTE)
    {
        let base = unsafe { rd_u64(attr, off + VIEW_BASE) };
        let size = unsafe { rd_u64(attr, off + VIEW_SIZE) };
        if base != 0 {
            out.view = Some((base, size));
        }
    }
    if valid & ALPC_MESSAGE_HANDLE_ATTRIBUTE != 0 {
        alpc_trace!("handle attribute on send is not transferred yet");
    }
    out
}

// ---- shared section views ----

/// A view of a shared section as carried between processes.
///
/// A message holds a reference to its section, as on Windows: the sender may delete its
/// port section right after sending (rpcrt4 does for large replies), so the backing file
/// travels as a descriptor (SCM_RIGHTS) next to the frame. `path` names it for traces and
/// is the fallback when no descriptor came along.
#[derive(Clone, Debug)]
struct ViewRef {
    path: String,
    offset: u64,
    size: u64,
    fd: Option<Arc<OwnedFd>>,
}

impl PartialEq for ViewRef {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.offset == other.offset && self.size == other.size
    }
}

impl Eq for ViewRef {}

struct SectionInfo {
    path: String,
    size: usize,
    fd: Arc<OwnedFd>,
}

struct ViewInfo {
    path: String,
    /// Offset of `base` within the backing file.
    offset: u64,
    size: usize,
    /// Start and length of the underlying mmap (page aligned).
    map_base: u64,
    map_len: usize,
    fd: Arc<OwnedFd>,
}

/// Open a section's backing file read/write.
fn open_section_file(path: &str) -> Option<Arc<OwnedFd>> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .ok()
        .map(|f| Arc::new(OwnedFd::from(f)))
}

/// Map `size` bytes of `fd` at `offset` shared read/write; returns (base, map_base, map_len).
fn map_shared(fd: &OwnedFd, offset: u64, size: usize) -> Option<(u64, u64, usize)> {
    let page = PAGE_SIZE as u64;
    let aligned = offset & !(page - 1);
    let delta = (offset - aligned) as usize;
    let map_len = (delta + size).div_ceil(PAGE_SIZE) * PAGE_SIZE;
    let p = unsafe {
        mmap(
            ptr::null_mut(),
            map_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd.as_raw_fd(),
            aligned as i64,
        )
    };
    if p == MAP_FAILED {
        return None;
    }
    let map_base = p as u64;
    Some((map_base + delta as u64, map_base, map_len))
}

// ---- transport ----

#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct Frame {
    kind: u8,
    flags: u8,
    msg_type: u16,
    pid: u32,
    tid: u32,
    msg_id: u32,
    callback_id: u32,
    data: Vec<u8>,
    view: Option<ViewRef>,
}

impl Frame {
    fn encode(&self) -> Vec<u8> {
        let path = self.view.as_ref().map(|v| v.path.as_bytes()).unwrap_or(&[]);
        let body_len = FRAME_HEADER_LEN + self.data.len() + path.len();
        let mut out = Vec::with_capacity(4 + body_len);
        out.extend_from_slice(&(body_len as u32).to_le_bytes());
        out.push(self.kind);
        out.push(self.flags);
        out.extend_from_slice(&self.msg_type.to_le_bytes());
        out.extend_from_slice(&self.pid.to_le_bytes());
        out.extend_from_slice(&self.tid.to_le_bytes());
        out.extend_from_slice(&self.msg_id.to_le_bytes());
        out.extend_from_slice(&self.callback_id.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let (off, size) = self
            .view
            .as_ref()
            .map(|v| (v.offset, v.size))
            .unwrap_or((0, 0));
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&self.data);
        out.extend_from_slice(path);
        out
    }

    fn decode(body: &[u8]) -> Option<Self> {
        if body.len() < FRAME_HEADER_LEN {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().unwrap());
        let data_len = u32_at(20) as usize;
        let path_len = u16::from_le_bytes([body[24], body[25]]) as usize;
        if FRAME_HEADER_LEN + data_len + path_len != body.len() {
            return None;
        }
        let data = body[FRAME_HEADER_LEN..FRAME_HEADER_LEN + data_len].to_vec();
        let view = (path_len > 0).then(|| ViewRef {
            path: String::from_utf8_lossy(&body[FRAME_HEADER_LEN + data_len..]).into_owned(),
            offset: u64_at(28),
            size: u64_at(36),
            fd: None,
        });
        Some(Self {
            kind: body[0],
            flags: body[1],
            msg_type: u16::from_le_bytes([body[2], body[3]]),
            pid: u32_at(4),
            tid: u32_at(8),
            msg_id: u32_at(12),
            callback_id: u32_at(16),
            data,
            view,
        })
    }
}

// Descriptor passing (x86_64 Linux ABI).

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    name_len: u32,
    iov: *mut IoVec,
    iov_len: usize,
    control: *mut c_void,
    control_len: usize,
    flags: i32,
}

/// struct cmsghdr { size_t cmsg_len; int cmsg_level; int cmsg_type; }
const CMSG_HDR_LEN: usize = 16;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
const MSG_NOSIGNAL: i32 = 0x4000;
const EINTR: i32 = 4;
const SYS_SENDMSG: i64 = 46;
const SYS_RECVMSG: i64 = 47;
/// Room for a few descriptors; a frame carries at most one, extras are closed.
const CMSG_BUF_LEN: usize = 64;

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Write `bytes` to the stream with `fd` attached to its first byte.
fn send_with_fd(stream: &mut UnixStream, bytes: &[u8], fd: &OwnedFd) -> bool {
    let mut control = [0u64; CMSG_BUF_LEN / 8];
    let cbytes = control.as_mut_ptr().cast::<u8>();
    let raw = fd.as_raw_fd();
    unsafe {
        ptr::write_unaligned(cbytes.cast::<usize>(), CMSG_HDR_LEN + 4);
        ptr::write_unaligned(cbytes.add(8).cast::<i32>(), SOL_SOCKET);
        ptr::write_unaligned(cbytes.add(12).cast::<i32>(), SCM_RIGHTS);
        ptr::write_unaligned(cbytes.add(CMSG_HDR_LEN).cast::<i32>(), raw);
    }
    let mut iov = IoVec {
        base: bytes.as_ptr() as *mut c_void,
        len: bytes.len(),
    };
    let msg = MsgHdr {
        name: ptr::null_mut(),
        name_len: 0,
        iov: &mut iov,
        iov_len: 1,
        control: cbytes.cast(),
        // CMSG_SPACE(sizeof(int)) on x86_64.
        control_len: (CMSG_HDR_LEN + 4).div_ceil(8) * 8,
        flags: 0,
    };
    let sent = loop {
        let n = unsafe {
            syscall(
                SYS_SENDMSG,
                i64::from(stream.as_raw_fd()),
                &msg as *const MsgHdr,
                i64::from(MSG_NOSIGNAL),
            )
        };
        if n >= 0 {
            break n as usize;
        }
        if last_errno() != EINTR {
            return false;
        }
    };
    // The descriptor went with the first chunk; the rest is plain stream data.
    sent >= bytes.len() || stream.write_all(&bytes[sent..]).is_ok()
}

/// Fill `buf` from the stream, keeping a descriptor that arrives with the data.
fn recv_exact_with_fd(stream: &UnixStream, buf: &mut [u8]) -> Option<Option<OwnedFd>> {
    let mut got = 0usize;
    let mut fd: Option<OwnedFd> = None;
    while got < buf.len() {
        let mut control = [0u64; CMSG_BUF_LEN / 8];
        let mut iov = IoVec {
            base: unsafe { buf.as_mut_ptr().add(got) }.cast(),
            len: buf.len() - got,
        };
        let mut msg = MsgHdr {
            name: ptr::null_mut(),
            name_len: 0,
            iov: &mut iov,
            iov_len: 1,
            control: control.as_mut_ptr().cast(),
            control_len: CMSG_BUF_LEN,
            flags: 0,
        };
        let n = unsafe {
            syscall(
                SYS_RECVMSG,
                i64::from(stream.as_raw_fd()),
                &mut msg as *mut MsgHdr,
                i64::from(MSG_CMSG_CLOEXEC),
            )
        };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return None;
        }
        if n == 0 {
            return None;
        }
        got += n as usize;
        // Walk the control messages; keep the first descriptor, close any others.
        let cbytes = control.as_ptr().cast::<u8>();
        let mut off = 0usize;
        while off + CMSG_HDR_LEN <= msg.control_len {
            let (len, level, kind) = unsafe {
                (
                    ptr::read_unaligned(cbytes.add(off).cast::<usize>()),
                    ptr::read_unaligned(cbytes.add(off + 8).cast::<i32>()),
                    ptr::read_unaligned(cbytes.add(off + 12).cast::<i32>()),
                )
            };
            if len < CMSG_HDR_LEN || off + len > msg.control_len {
                break;
            }
            if level == SOL_SOCKET && kind == SCM_RIGHTS {
                for i in 0..(len - CMSG_HDR_LEN) / 4 {
                    let raw = unsafe {
                        ptr::read_unaligned(cbytes.add(off + CMSG_HDR_LEN + i * 4).cast::<i32>())
                    };
                    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                    if fd.is_none() {
                        fd = Some(owned);
                    }
                }
            }
            off += len.div_ceil(8) * 8;
        }
    }
    Some(fd)
}

fn read_frame(rd: &mut UnixStream) -> Option<Frame> {
    let mut len_buf = [0u8; 4];
    // A frame's descriptor is attached to its first byte (see `send_with_fd`).
    let fd = recv_exact_with_fd(rd, &mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return None;
    }
    let mut body = vec![0u8; len];
    rd.read_exact(&mut body).ok()?;
    let mut f = Frame::decode(&body)?;
    if let (Some(v), Some(fd)) = (f.view.as_mut(), fd) {
        v.fd = Some(Arc::new(fd));
    }
    Some(f)
}

/// Normalized object-manager key for a port name (`rpc control\<endpoint>` for LRPC).
fn port_key(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    const RPC_CONTROL: &str = "\\rpc control\\";
    if let Some(i) = lower.rfind(RPC_CONTROL) {
        let rest = &lower[i + RPC_CONTROL.len()..];
        return (!rest.is_empty()).then(|| format!("rpc control\\{rest}"));
    }
    Some(lower.trim_start_matches('\\').to_string())
}

fn socket_path(key: &str) -> PathBuf {
    let mut leaf: String = key
        .chars()
        .map(|c| match c {
            '\\' => '!',
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') => c,
            _ => '_',
        })
        .collect();
    if SOCKET_DIR.len() + 1 + leaf.len() > MAX_SOCKET_PATH {
        // FNV-1a keeps long names unique within the sun_path limit.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        leaf = format!("h{h:016x}");
    }
    Path::new(SOCKET_DIR).join(leaf)
}

// ---- port queues ----

struct InMsg {
    /// Value for PORT_MESSAGE.u2.s2.Type.
    msg_type: u16,
    data: Vec<u8>,
    pid: u32,
    tid: u32,
    /// MessageId in this process (assigned on arrival).
    msg_id: u32,
    callback_id: u32,
    /// Connection the message came through (None for locally generated notices).
    conn_id: u64,
    port_context: u64,
    message_context: u64,
    view: Option<ViewRef>,
}

#[derive(Default)]
struct Inbox {
    q: Mutex<VecDeque<InMsg>>,
    cv: Condvar,
    iocp: Mutex<Option<(IocpQueue, u64)>>,
}

impl Inbox {
    fn push(&self, m: InMsg) {
        let total = PORT_MESSAGE_LEN + m.data.len();
        if let Ok(mut q) = self.q.lock() {
            q.push_back(m);
            self.cv.notify_all();
        }
        self.post_completion(total);
    }

    fn post_completion(&self, total: usize) {
        let target = self.iocp.lock().ok().and_then(|g| g.clone());
        if let Some((q, key)) = target {
            post_iocp_and_wake(&q, (key, 0, STATUS_SUCCESS, total));
        }
    }

    /// Dequeue the first message accepted by `want`, waiting up to `timeout`.
    fn pop_matching(
        &self,
        want: &dyn Fn(&InMsg) -> bool,
        max_total: usize,
        timeout: Option<Duration>,
    ) -> Result<InMsg, (i32, usize)> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let Ok(mut q) = self.q.lock() else {
            return Err((STATUS_NO_MEMORY, 0));
        };
        loop {
            if let Some(i) = q.iter().position(want) {
                let need = PORT_MESSAGE_LEN + q[i].data.len();
                if need > max_total {
                    return Err((STATUS_BUFFER_TOO_SMALL, need));
                }
                return Ok(q.remove(i).expect("index from position"));
            }
            match deadline {
                None => q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner()),
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Err((STATUS_TIMEOUT, 0));
                    }
                    q = self
                        .cv
                        .wait_timeout(q, d - now)
                        .map(|r| r.0)
                        .unwrap_or_else(|e| e.into_inner().0);
                }
            }
        }
    }
}

// ---- connections ----

enum ConnectOutcome {
    Accepted { data: Vec<u8>, pid: u32, tid: u32 },
    Rejected,
    Lost,
}

struct Conn {
    id: u64,
    writer: Mutex<UnixStream>,
    /// Queue unsolicited messages from the peer land in.
    inbox: Arc<Inbox>,
    port_context: AtomicU64,
    established: AtomicBool,
    alive: AtomicBool,
    /// Set when this side closed the connection (no PORT_CLOSED notice to ourselves).
    closed_locally: AtomicBool,
    peer_pid: AtomicU32,
    peer_tid: AtomicU32,
    connect_outcome: (Mutex<Option<ConnectOutcome>>, Condvar),
}

impl Conn {
    fn new(stream: &UnixStream, inbox: Arc<Inbox>) -> std::io::Result<Arc<Self>> {
        static NEXT_CONN: AtomicU64 = AtomicU64::new(1);
        Ok(Arc::new(Self {
            id: NEXT_CONN.fetch_add(1, Ordering::Relaxed),
            writer: Mutex::new(stream.try_clone()?),
            inbox,
            port_context: AtomicU64::new(0),
            established: AtomicBool::new(false),
            alive: AtomicBool::new(true),
            closed_locally: AtomicBool::new(false),
            peer_pid: AtomicU32::new(0),
            peer_tid: AtomicU32::new(0),
            connect_outcome: (Mutex::new(None), Condvar::new()),
        }))
    }

    fn send(&self, f: &Frame) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let bytes = f.encode();
        let fd = f.view.as_ref().and_then(|v| v.fd.clone());
        self.writer
            .lock()
            .map(|mut w| match &fd {
                Some(fd) => send_with_fd(&mut w, &bytes, fd),
                None => w.write_all(&bytes).is_ok(),
            })
            .unwrap_or(false)
    }

    fn close_local(&self) {
        self.closed_locally.store(true, Ordering::Release);
        if let Ok(w) = self.writer.lock() {
            unsafe { syscall(SYS_SHUTDOWN, i64::from(w.as_raw_fd()), SHUT_RDWR) };
        }
    }

    fn spawn_reader(self: &Arc<Self>, mut rd: UnixStream) {
        let conn = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("gb-alpc-conn".into())
            .spawn(move || {
                while let Some(f) = read_frame(&mut rd) {
                    conn.handle_frame(f);
                }
                conn.on_lost();
            });
    }

    fn handle_frame(self: &Arc<Self>, f: Frame) {
        match f.kind {
            FRAME_CONNECT => {
                self.peer_pid.store(f.pid, Ordering::Relaxed);
                self.peer_tid.store(f.tid, Ordering::Relaxed);
                let id = with_alpc(|g| {
                    let id = g.alloc_id();
                    g.pending_connects.insert(id, Arc::clone(self));
                    id
                });
                alpc_trace!(
                    "connection request from pid={} (conn={}, msg_id={id}, {} bytes)",
                    f.pid,
                    self.id,
                    f.data.len()
                );
                self.inbox.push(InMsg {
                    msg_type: LPC_CONNECTION_REQUEST,
                    data: f.data,
                    pid: f.pid,
                    tid: f.tid,
                    msg_id: id,
                    callback_id: 0,
                    conn_id: self.id,
                    port_context: 0,
                    message_context: 0,
                    view: None,
                });
            }
            FRAME_ACCEPT | FRAME_REJECT => {
                let outcome = if f.kind == FRAME_ACCEPT {
                    self.peer_pid.store(f.pid, Ordering::Relaxed);
                    self.peer_tid.store(f.tid, Ordering::Relaxed);
                    self.established.store(true, Ordering::Release);
                    ConnectOutcome::Accepted {
                        data: f.data,
                        pid: f.pid,
                        tid: f.tid,
                    }
                } else {
                    ConnectOutcome::Rejected
                };
                let (lock, cv) = &self.connect_outcome;
                if let Ok(mut g) = lock.lock() {
                    *g = Some(outcome);
                    cv.notify_all();
                }
            }
            FRAME_MESSAGE => {
                let needs_reply = f.flags & FRAME_FLAG_NEEDS_REPLY != 0;
                let id = with_alpc(|g| {
                    let id = g.alloc_id();
                    if needs_reply {
                        g.awaiting_reply.insert(id, (Arc::clone(self), f.msg_id));
                    }
                    id
                });
                let msg_type = if needs_reply {
                    LPC_REQUEST | LPC_CONTINUATION_REQUIRED
                } else {
                    LPC_DATAGRAM
                };
                self.inbox.push(InMsg {
                    msg_type,
                    data: f.data,
                    pid: f.pid,
                    tid: f.tid,
                    msg_id: id,
                    callback_id: f.callback_id,
                    conn_id: self.id,
                    port_context: self.port_context.load(Ordering::Relaxed),
                    message_context: 0,
                    view: f.view,
                });
            }
            FRAME_REPLY => {
                let (waiter, msg_ctx) = with_alpc(|g| {
                    (
                        g.sync_waiters.remove(&f.msg_id).map(|(_, slot)| slot),
                        g.sent_contexts.remove(&f.msg_id).unwrap_or(0),
                    )
                });
                let reply = InMsg {
                    msg_type: LPC_REPLY,
                    data: f.data,
                    pid: f.pid,
                    tid: f.tid,
                    msg_id: f.msg_id,
                    callback_id: f.callback_id,
                    conn_id: self.id,
                    port_context: self.port_context.load(Ordering::Relaxed),
                    message_context: msg_ctx,
                    view: f.view,
                };
                match waiter {
                    Some(slot) => slot.fill(Ok(reply)),
                    None => self.inbox.push(reply),
                }
            }
            other => alpc_trace!("conn {}: unknown frame kind {other}", self.id),
        }
    }

    fn on_lost(self: &Arc<Self>) {
        self.alive.store(false, Ordering::Release);
        let id = self.id;
        let waiters: Vec<Arc<ReplySlot>> = with_alpc(|g| {
            g.awaiting_reply.retain(|_, (c, _)| c.id != id);
            g.pending_connects.retain(|_, c| c.id != id);
            let ids: Vec<u32> = g
                .sync_waiters
                .iter()
                .filter(|(_, (cid, _))| *cid == id)
                .map(|(k, _)| *k)
                .collect();
            ids.iter()
                .filter_map(|k| g.sync_waiters.remove(k).map(|(_, s)| s))
                .collect()
        });
        for w in waiters {
            w.fill(Err(STATUS_PORT_DISCONNECTED));
        }
        {
            let (lock, cv) = &self.connect_outcome;
            if let Ok(mut g) = lock.lock()
                && g.is_none()
            {
                *g = Some(ConnectOutcome::Lost);
                cv.notify_all();
            }
        }
        if self.established.load(Ordering::Acquire) && !self.closed_locally.load(Ordering::Acquire)
        {
            alpc_trace!("conn {id}: peer closed");
            let msg_id = with_alpc(|g| g.alloc_id());
            self.inbox.push(InMsg {
                msg_type: LPC_PORT_CLOSED,
                data: Vec::new(),
                pid: self.peer_pid.load(Ordering::Relaxed),
                tid: self.peer_tid.load(Ordering::Relaxed),
                msg_id,
                callback_id: 0,
                conn_id: id,
                port_context: self.port_context.load(Ordering::Relaxed),
                message_context: 0,
                view: None,
            });
        }
    }
}

/// Completion slot for one synchronous request.
#[derive(Default)]
struct ReplySlot {
    v: Mutex<Option<Result<InMsg, i32>>>,
    cv: Condvar,
}

impl ReplySlot {
    fn fill(&self, r: Result<InMsg, i32>) {
        if let Ok(mut g) = self.v.lock() {
            *g = Some(r);
            self.cv.notify_all();
        }
    }

    fn wait(&self, timeout: Option<Duration>) -> Option<Result<InMsg, i32>> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut g = self.v.lock().ok()?;
        loop {
            if let Some(r) = g.take() {
                return Some(r);
            }
            match deadline {
                None => g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner()),
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return None;
                    }
                    g = self
                        .cv
                        .wait_timeout(g, d - now)
                        .map(|r| r.0)
                        .unwrap_or_else(|e| e.into_inner().0);
                }
            }
        }
    }
}

// ---- per-process ALPC state ----

#[derive(Default)]
struct AlpcGlobal {
    next_id: u32,
    /// Received requests awaiting our reply: local MessageId -> (connection, sender's id).
    awaiting_reply: HashMap<u32, (Arc<Conn>, u32)>,
    /// Connection requests awaiting NtAlpcAcceptConnectPort.
    pending_connects: HashMap<u32, Arc<Conn>>,
    /// Our synchronous requests: MessageId -> (connection id, slot).
    sync_waiters: HashMap<u32, (u64, Arc<ReplySlot>)>,
    /// MessageContext attached to our outstanding asynchronous requests.
    sent_contexts: HashMap<u32, u64>,
    sections: HashMap<u64, SectionInfo>,
    next_section: u64,
    views: HashMap<u64, ViewInfo>,
    next_security_context: u64,
}

impl AlpcGlobal {
    fn alloc_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        self.next_id
    }

    /// Find the view containing `base` (as passed by a sender).
    fn view_ref(&self, base: u64, size: u64) -> Option<ViewRef> {
        self.views.iter().find_map(|(&vb, v)| {
            let end = vb + v.size as u64;
            (base >= vb && base < end).then(|| ViewRef {
                path: v.path.clone(),
                offset: v.offset + (base - vb),
                size: if size == 0 { end - base } else { size },
                fd: Some(Arc::clone(&v.fd)),
            })
        })
    }
}

fn with_alpc<R>(f: impl FnOnce(&mut AlpcGlobal) -> R) -> R {
    static ALPC: OnceLock<Mutex<AlpcGlobal>> = OnceLock::new();
    let m = ALPC.get_or_init(|| Mutex::new(AlpcGlobal::default()));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

// ---- port objects ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortKind {
    Connection,
    ServerCommunication,
    ClientCommunication,
}

struct Listener {
    fd: i32,
    path: PathBuf,
    closed: AtomicBool,
}

/// The NT object behind an ALPC port handle.
pub(super) struct AlpcPort {
    kind: PortKind,
    inbox: Arc<Inbox>,
    conn: Option<Arc<Conn>>,
    listener: Option<Arc<Listener>>,
    context: AtomicU64,
    sequence: AtomicU32,
}

impl Drop for AlpcPort {
    fn drop(&mut self) {
        if let Some(l) = &self.listener {
            l.closed.store(true, Ordering::Release);
            unsafe { syscall(SYS_SHUTDOWN, i64::from(l.fd), SHUT_RDWR) };
            let _ = std::fs::remove_file(&l.path);
        }
        if let Some(c) = &self.conn {
            c.close_local();
        }
    }
}

fn port_of(h: u64) -> Option<Arc<AlpcPort>> {
    with_nt(|st| match st.handles.get(&h) {
        Some(NtObject::AlpcPort(p)) => Some(Arc::clone(p)),
        _ => None,
    })
}

/// True when `h` is a Glassbone ALPC port handle (as opposed to the built-in CSR/SCM ports).
pub(super) fn is_port(h: u64) -> bool {
    port_of(h).is_some()
}

/// The port namespace is shared by every user's processes, like `/tmp` itself.
const SOCKET_DIR_MODE: u32 = 0o1777;

fn ensure_socket_dir() {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::create_dir_all(SOCKET_DIR).is_ok()
        && let Ok(meta) = std::fs::metadata(SOCKET_DIR)
        && meta.permissions().mode() & 0o7777 != SOCKET_DIR_MODE
    {
        let _ =
            std::fs::set_permissions(SOCKET_DIR, std::fs::Permissions::from_mode(SOCKET_DIR_MODE));
    }
}

fn bind_listener(path: &Path) -> Result<UnixListener, i32> {
    ensure_socket_dir();
    match UnixListener::bind(path) {
        Ok(l) => Ok(l),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            // A live server owns the name; a stale socket file from a dead one is reclaimed.
            if UnixStream::connect(path).is_ok() {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            let _ = std::fs::remove_file(path);
            UnixListener::bind(path).map_err(|_| STATUS_OBJECT_NAME_COLLISION)
        }
        Err(_) => Err(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

fn spawn_acceptor(listener: UnixListener, meta: Arc<Listener>, inbox: Arc<Inbox>) {
    let _ = std::thread::Builder::new()
        .name("gb-alpc-listen".into())
        .spawn(move || {
            for stream in listener.incoming() {
                if meta.closed.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                if let Ok(conn) = Conn::new(&stream, Arc::clone(&inbox)) {
                    conn.spawn_reader(stream);
                }
            }
        });
}

// ---- syscalls ----

/// NtAlpcCreatePort(PortHandle, ObjectAttributes, PortAttributes)
pub(super) fn create_port(args: &[u64; 11]) -> i32 {
    let out_h = args[0] as *mut u64;
    if out_h.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (_, raw) = read_obj_attr_path(args[1] as *const ObjectAttributes);
    let inbox = Arc::new(Inbox::default());
    let listener = match port_key(&raw) {
        Some(key) => {
            let path = socket_path(&key);
            let l = match bind_listener(&path) {
                Ok(l) => l,
                Err(st) => {
                    alpc_trace!("NtAlpcCreatePort('{raw}') -> {st:#x}");
                    return st;
                }
            };
            let meta = Arc::new(Listener {
                fd: l.as_raw_fd(),
                path,
                closed: AtomicBool::new(false),
            });
            spawn_acceptor(l, Arc::clone(&meta), Arc::clone(&inbox));
            Some(meta)
        }
        None => None,
    };
    let h = alloc_handle(NtObject::AlpcPort(Arc::new(AlpcPort {
        kind: PortKind::Connection,
        inbox,
        conn: None,
        listener,
        context: AtomicU64::new(0),
        sequence: AtomicU32::new(0),
    })));
    unsafe { *out_h = h };
    alpc_trace!("NtAlpcCreatePort('{raw}') -> handle={h:#x}");
    STATUS_SUCCESS
}

/// Connect to a named Glassbone ALPC port. Returns None when no such port exists so the
/// caller can fall back to the built-in system ports.
fn connect_by_name(name: &str, args: &[u64; 11]) -> Option<i32> {
    let key = port_key(name)?;
    let path = socket_path(&key);
    let kernel_port = |key: &str| kernel_srm::ensure_port(key) || kernel_power::ensure_port(key);
    if !path.exists() && !kernel_port(&key) {
        return None;
    }
    let out_h = args[0] as *mut u64;
    let conn_msg = args[6] as *mut u8;
    let buf_len = args[7] as *mut usize;
    let timeout = read_timeout_ms(args[10]);
    let stream = match UnixStream::connect(&path) {
        Ok(s) => s,
        Err(_) => {
            // Stale socket from a dead server; kernel-owned ports are re-created here.
            let _ = std::fs::remove_file(&path);
            if !kernel_port(&key) {
                return None;
            }
            UnixStream::connect(&path).ok()?
        }
    };
    let inbox = Arc::new(Inbox::default());
    let Ok(conn) = Conn::new(&stream, Arc::clone(&inbox)) else {
        return Some(STATUS_NO_MEMORY);
    };
    let Ok(rd) = stream.try_clone() else {
        return Some(STATUS_NO_MEMORY);
    };
    conn.spawn_reader(rd);

    let data = if conn_msg.is_null() {
        Vec::new()
    } else {
        let dl = unsafe { rd_u16(conn_msg, PM_DATA_LENGTH) } as usize;
        unsafe { core::slice::from_raw_parts(conn_msg.add(PORT_MESSAGE_LEN), dl) }.to_vec()
    };
    let (pid, tid) = current_ids();
    if !conn.send(&Frame {
        kind: FRAME_CONNECT,
        pid,
        tid,
        data,
        ..Frame::default()
    }) {
        return Some(STATUS_PORT_CONNECTION_REFUSED);
    }

    let outcome = {
        let (lock, cv) = &conn.connect_outcome;
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(o) = g.take() {
                break Some(o);
            }
            match deadline {
                None => g = cv.wait(g).unwrap_or_else(|e| e.into_inner()),
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        break None;
                    }
                    g = cv
                        .wait_timeout(g, d - now)
                        .map(|r| r.0)
                        .unwrap_or_else(|e| e.into_inner().0);
                }
            }
        }
    };
    let (reply, spid, stid) = match outcome {
        Some(ConnectOutcome::Accepted { data, pid, tid }) => (data, pid, tid),
        Some(ConnectOutcome::Rejected) | Some(ConnectOutcome::Lost) => {
            conn.close_local();
            alpc_trace!("connect '{key}' -> refused");
            return Some(STATUS_PORT_CONNECTION_REFUSED);
        }
        None => {
            conn.close_local();
            return Some(STATUS_TIMEOUT);
        }
    };
    if !conn_msg.is_null() {
        let cap = if buf_len.is_null() {
            PORT_MESSAGE_LEN + reply.len()
        } else {
            unsafe { *buf_len }
        };
        let n = reply.len().min(cap.saturating_sub(PORT_MESSAGE_LEN));
        unsafe {
            write_header(conn_msg, n, LPC_REPLY, spid, stid, 0, 0);
            ptr::copy_nonoverlapping(reply.as_ptr(), conn_msg.add(PORT_MESSAGE_LEN), n);
        }
        if !buf_len.is_null() {
            unsafe { *buf_len = PORT_MESSAGE_LEN + n };
        }
    }
    let h = alloc_handle(NtObject::AlpcPort(Arc::new(AlpcPort {
        kind: PortKind::ClientCommunication,
        inbox,
        conn: Some(conn),
        listener: None,
        context: AtomicU64::new(0),
        sequence: AtomicU32::new(0),
    })));
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    alpc_trace!("connect '{key}' -> handle={h:#x} (server pid={spid})");
    Some(STATUS_SUCCESS)
}

/// NtAlpcConnectPort: PortName is a UNICODE_STRING.
pub(super) fn connect_port(args: &[u64; 11]) -> Option<i32> {
    let name = read_unicode_string(args[1] as *const UnicodeString).unwrap_or_default();
    connect_by_name(&name, args)
}

/// NtAlpcConnectPortEx: the connection port is named by OBJECT_ATTRIBUTES.
pub(super) fn connect_port_ex(args: &[u64; 11]) -> Option<i32> {
    let (_, name) = read_obj_attr_path(args[1] as *const ObjectAttributes);
    connect_by_name(&name, args)
}

/// NtAlpcAcceptConnectPort(PortHandle, ConnectionPortHandle, Flags, ObjectAttributes,
///     PortAttributes, PortContext, ConnectionRequest, ConnectionMessageAttributes, Accept)
pub(super) fn accept_connect_port(args: &[u64; 11]) -> i32 {
    let out_h = args[0] as *mut u64;
    let port_context = args[5];
    let request = args[6] as *const u8;
    let accept = (args[8] & 0xFF) != 0;
    if request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(listen_port) = port_of(args[1]) else {
        return STATUS_INVALID_HANDLE;
    };
    let msg_id = unsafe { rd_u32(request, PM_MESSAGE_ID) };
    let Some(conn) = with_alpc(|g| g.pending_connects.remove(&msg_id)) else {
        return STATUS_REPLY_MESSAGE_MISMATCH;
    };
    let data_len = unsafe { rd_u16(request, PM_DATA_LENGTH) } as usize;
    let data =
        unsafe { core::slice::from_raw_parts(request.add(PORT_MESSAGE_LEN), data_len) }.to_vec();
    let (pid, tid) = current_ids();
    if !accept {
        conn.send(&Frame {
            kind: FRAME_REJECT,
            pid,
            tid,
            data,
            ..Frame::default()
        });
        conn.close_local();
        if !out_h.is_null() {
            unsafe { *out_h = 0 };
        }
        return STATUS_SUCCESS;
    }
    conn.port_context.store(port_context, Ordering::Relaxed);
    conn.established.store(true, Ordering::Release);
    let h = alloc_handle(NtObject::AlpcPort(Arc::new(AlpcPort {
        kind: PortKind::ServerCommunication,
        inbox: Arc::clone(&listen_port.inbox),
        conn: Some(Arc::clone(&conn)),
        listener: None,
        context: AtomicU64::new(port_context),
        sequence: AtomicU32::new(0),
    })));
    if !conn.send(&Frame {
        kind: FRAME_ACCEPT,
        pid,
        tid,
        data,
        ..Frame::default()
    }) {
        alpc_trace!("accept msg_id={msg_id}: client already gone");
    }
    if !out_h.is_null() {
        unsafe { *out_h = h };
    }
    alpc_trace!(
        "accept msg_id={msg_id} conn={} ctx={port_context:#x} -> handle={h:#x}",
        conn.id
    );
    STATUS_SUCCESS
}

/// Write a PORT_MESSAGE header for `data_len` bytes of payload.
unsafe fn write_header(
    msg: *mut u8,
    data_len: usize,
    msg_type: u16,
    pid: u32,
    tid: u32,
    msg_id: u32,
    callback_id: u32,
) {
    unsafe {
        ptr::write_bytes(msg, 0, PORT_MESSAGE_LEN);
        wr_u16(msg, PM_DATA_LENGTH, data_len as u16);
        wr_u16(msg, PM_TOTAL_LENGTH, (PORT_MESSAGE_LEN + data_len) as u16);
        wr_u16(msg, PM_TYPE, msg_type);
        wr_u16(msg, PM_DATA_INFO_OFFSET, 0);
        wr_u64(msg, PM_UNIQUE_PROCESS, u64::from(pid));
        wr_u64(msg, PM_UNIQUE_THREAD, u64::from(tid));
        wr_u32(msg, PM_MESSAGE_ID, msg_id);
        wr_u32(msg, PM_CALLBACK_ID, callback_id);
    }
}

/// Copy a received message (header, payload, attributes) into the caller's buffers.
fn deliver(
    port: &AlpcPort,
    m: InMsg,
    recv_msg: *mut u8,
    buf_len: *mut usize,
    recv_attr: *mut u8,
) -> i32 {
    unsafe {
        write_header(
            recv_msg,
            m.data.len(),
            m.msg_type,
            m.pid,
            m.tid,
            m.msg_id,
            m.callback_id,
        );
        ptr::copy_nonoverlapping(
            m.data.as_ptr(),
            recv_msg.add(PORT_MESSAGE_LEN),
            m.data.len(),
        );
    }
    if !buf_len.is_null() {
        unsafe { *buf_len = PORT_MESSAGE_LEN + m.data.len() };
    }
    if recv_attr.is_null() {
        return STATUS_SUCCESS;
    }
    let allocated = unsafe { rd_u32(recv_attr, 0) };
    let mut valid = 0u32;
    if let Some(off) = attr_offset(allocated, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
        let seq = port
            .sequence
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        unsafe {
            ptr::write_bytes(recv_attr.add(off), 0, CTX_LEN);
            wr_u64(recv_attr, off + CTX_PORT_CONTEXT, m.port_context);
            wr_u64(recv_attr, off + CTX_MESSAGE_CONTEXT, m.message_context);
            wr_u32(recv_attr, off + CTX_SEQUENCE, seq);
            wr_u32(recv_attr, off + CTX_MESSAGE_ID, m.msg_id);
            wr_u32(recv_attr, off + CTX_CALLBACK_ID, m.callback_id);
        }
        valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
    }
    if let (Some(off), Some(v)) = (attr_offset(allocated, ALPC_MESSAGE_VIEW_ATTRIBUTE), &m.view) {
        let mapped =
            v.fd.clone()
                .or_else(|| open_section_file(&v.path))
                .and_then(|fd| map_shared(&fd, v.offset, v.size as usize).map(|m| (m, fd)));
        if let Some(((base, map_base, map_len), fd)) = mapped {
            with_alpc(|g| {
                g.views.insert(
                    base,
                    ViewInfo {
                        path: v.path.clone(),
                        offset: v.offset,
                        size: v.size as usize,
                        map_base,
                        map_len,
                        fd,
                    },
                )
            });
            unsafe {
                wr_u32(recv_attr, off + VIEW_FLAGS, 0);
                wr_u64(recv_attr, off + VIEW_SECTION_HANDLE, 0);
                wr_u64(recv_attr, off + VIEW_BASE, base);
                wr_u64(recv_attr, off + VIEW_SIZE, v.size);
            }
            valid |= ALPC_MESSAGE_VIEW_ATTRIBUTE;
        } else {
            alpc_trace!("could not map view '{}' for msg_id={}", v.path, m.msg_id);
        }
    }
    unsafe { wr_u32(recv_attr, 4, valid) };
    STATUS_SUCCESS
}

/// NtAlpcSendWaitReceivePort(PortHandle, Flags, SendMessage, SendMessageAttributes,
///     ReceiveMessage, BufferLength, ReceiveMessageAttributes, Timeout)
pub(super) fn send_wait_receive(args: &[u64; 11]) -> i32 {
    let Some(port) = port_of(args[0]) else {
        return STATUS_INVALID_HANDLE;
    };
    let flags = args[1] as u32;
    let send_msg = args[2] as *const u8;
    let send_attr = args[3] as *const u8;
    let recv_msg = args[4] as *mut u8;
    let buf_len = args[5] as *mut usize;
    let recv_attr = args[6] as *mut u8;
    let timeout = read_timeout_ms(args[7]);
    let max_total = if buf_len.is_null() {
        MAX_PORT_MESSAGE_TOTAL
    } else {
        unsafe { *buf_len }
    };

    if !send_msg.is_null() {
        let data_len = unsafe { rd_u16(send_msg, PM_DATA_LENGTH) } as usize;
        let msg_type = unsafe { rd_u16(send_msg, PM_TYPE) };
        let msg_id = unsafe { rd_u32(send_msg, PM_MESSAGE_ID) };
        let callback_id = unsafe { rd_u32(send_msg, PM_CALLBACK_ID) };
        let data = unsafe { core::slice::from_raw_parts(send_msg.add(PORT_MESSAGE_LEN), data_len) }
            .to_vec();
        let attrs = read_send_attrs(send_attr);
        trace_data(msg_id, &data);
        let view = attrs
            .view
            .and_then(|(base, size)| with_alpc(|g| g.view_ref(base, size)));
        let (pid, tid) = current_ids();

        let reply_route = if msg_id != 0 {
            with_alpc(|g| g.awaiting_reply.remove(&msg_id))
        } else {
            None
        };
        if let Some((conn, remote_id)) = reply_route {
            // A reply to a request we received.
            let ok = conn.send(&Frame {
                kind: FRAME_REPLY,
                pid,
                tid,
                msg_id: remote_id,
                callback_id,
                data,
                view,
                ..Frame::default()
            });
            alpc_trace!("reply msg_id={msg_id} -> remote {remote_id} ({data_len} bytes, ok={ok})");
            if !ok {
                return STATUS_PORT_DISCONNECTED;
            }
        } else {
            let Some(conn) = port.conn.as_ref() else {
                alpc_trace!("send on connection port without a reply target (msg_id={msg_id})");
                return STATUS_REPLY_MESSAGE_MISMATCH;
            };
            let sync = flags & ALPC_MSGFLG_SYNC_REQUEST != 0;
            let needs_reply = sync || (msg_type & LPC_TYPE_MASK) != LPC_DATAGRAM;
            let slot = Arc::new(ReplySlot::default());
            let new_id = with_alpc(|g| {
                let id = g.alloc_id();
                if sync {
                    g.sync_waiters.insert(id, (conn.id, Arc::clone(&slot)));
                } else if needs_reply {
                    g.sent_contexts
                        .insert(id, attrs.message_context.unwrap_or(0));
                }
                id
            });
            let ok = conn.send(&Frame {
                kind: FRAME_MESSAGE,
                flags: if needs_reply {
                    FRAME_FLAG_NEEDS_REPLY
                } else {
                    0
                },
                msg_type,
                pid,
                tid,
                msg_id: new_id,
                callback_id,
                data,
                view,
            });
            alpc_trace!(
                "send msg_id={new_id} conn={} sync={sync} needs_reply={needs_reply} ({data_len} bytes, ok={ok})",
                conn.id
            );
            if !ok {
                with_alpc(|g| {
                    g.sync_waiters.remove(&new_id);
                    g.sent_contexts.remove(&new_id);
                });
                return STATUS_PORT_DISCONNECTED;
            }
            if sync {
                if recv_msg.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                return match slot.wait(timeout) {
                    Some(Ok(mut reply)) => {
                        reply.message_context = attrs.message_context.unwrap_or(0);
                        if PORT_MESSAGE_LEN + reply.data.len() > max_total {
                            if !buf_len.is_null() {
                                unsafe { *buf_len = PORT_MESSAGE_LEN + reply.data.len() };
                            }
                            return STATUS_BUFFER_TOO_SMALL;
                        }
                        deliver(&port, reply, recv_msg, buf_len, recv_attr)
                    }
                    Some(Err(st)) => st,
                    None => {
                        with_alpc(|g| g.sync_waiters.remove(&new_id));
                        STATUS_TIMEOUT
                    }
                };
            }
        }
    }

    if recv_msg.is_null() {
        return STATUS_SUCCESS;
    }
    // Server communication ports share the connection port's queue; receive only their client.
    let only_conn = (port.kind == PortKind::ServerCommunication)
        .then(|| port.conn.as_ref().map(|c| c.id))
        .flatten();
    let want = move |m: &InMsg| only_conn.is_none_or(|id| m.conn_id == id);
    match port.inbox.pop_matching(&want, max_total, timeout) {
        Ok(m) => deliver(&port, m, recv_msg, buf_len, recv_attr),
        Err((st, need)) => {
            if st == STATUS_BUFFER_TOO_SMALL && !buf_len.is_null() {
                unsafe { *buf_len = need };
            }
            st
        }
    }
}

/// NtAlpcSetInformation for Glassbone ports (completion-port association).
pub(super) fn set_information(args: &[u64; 11]) -> i32 {
    let Some(port) = port_of(args[0]) else {
        return STATUS_INVALID_HANDLE;
    };
    let class = args[1] as u32;
    let buf = args[2] as *const u8;
    let len = (args[3] as u32) as usize;
    if class != ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION {
        return STATUS_SUCCESS;
    }
    if buf.is_null() || len < ASSOC_LEN {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { rd_u64(buf, ASSOC_COMPLETION_KEY) };
    let iocp_h = unsafe { rd_u64(buf, ASSOC_COMPLETION_PORT) };
    let Some(q) = with_nt(|st| match st.handles.get(&iocp_h) {
        Some(NtObject::IoCompletion { queue }) => Some(Arc::clone(queue)),
        _ => None,
    }) else {
        return STATUS_INVALID_HANDLE;
    };
    if let Ok(mut g) = port.inbox.iocp.lock() {
        *g = Some((q, key));
    }
    // Messages that arrived before the association still need a completion each.
    let queued: Vec<usize> = port
        .inbox
        .q
        .lock()
        .map(|q| q.iter().map(|m| PORT_MESSAGE_LEN + m.data.len()).collect())
        .unwrap_or_default();
    for total in queued {
        port.inbox.post_completion(total);
    }
    alpc_trace!(
        "associate port={:#x} iocp={iocp_h:#x} key={key:#x}",
        args[0]
    );
    STATUS_SUCCESS
}

/// NtAlpcQueryInformation(PortHandle, Class, Buffer, Length, ReturnLength)
pub(super) fn query_information(args: &[u64; 11]) -> i32 {
    let class = args[1] as u32;
    let buf = args[2] as *mut u8;
    let len = (args[3] as u32) as usize;
    let ret = args[4] as *mut u32;
    let Some(port) = port_of(args[0]) else {
        return STATUS_SUCCESS;
    };
    if class != ALPC_BASIC_INFORMATION {
        return STATUS_NOT_SUPPORTED;
    }
    if !ret.is_null() {
        unsafe { *ret = ALPC_BASIC_INFO_LEN as u32 };
    }
    if buf.is_null() || len < ALPC_BASIC_INFO_LEN {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::write_bytes(buf, 0, ALPC_BASIC_INFO_LEN);
        wr_u32(buf, 4, port.sequence.load(Ordering::Relaxed));
        wr_u64(buf, 8, port.context.load(Ordering::Relaxed));
    }
    STATUS_SUCCESS
}

/// NtAlpcQueryInformationMessage(PortHandle, PortMessage, MessageInformationClass,
///     MessageInformation, Length, ReturnLength): facts about a received message's sender.
/// The sender's user SID is reported as this process's TokenUser: right for the calls
/// within one process and between processes of the same identity (the system processes
/// among themselves), not yet for a user process calling a LocalSystem server. Tokens are
/// never modified.
pub(super) fn query_information_message(args: &[u64; 11]) -> i32 {
    const ALPC_MESSAGE_SID_INFORMATION: u32 = 0;
    const ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION: u32 = 1;
    const USER_SID_MAX_LEN: usize = 68; // SECURITY_MAX_SID_SIZE
    const LUID_LEN: usize = 8;
    const UNMODIFIED_TOKEN_ID: u64 = 0;
    let class = args[2] as u32;
    let buf = args[3] as *mut u8;
    let len = (args[4] as u32) as usize;
    let ret = args[5] as *mut u32;
    alpc_trace!(
        "NtAlpcQueryInformationMessage(port={:#x}, class={class}, len={len})",
        args[0]
    );
    let need = match class {
        ALPC_MESSAGE_SID_INFORMATION => {
            let mut sid = [0u8; USER_SID_MAX_LEN];
            let n = super::write_user_sid(sid.as_mut_ptr());
            if !buf.is_null() && len >= n {
                unsafe { ptr::copy_nonoverlapping(sid.as_ptr(), buf, n) };
            }
            n
        }
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            if !buf.is_null() && len >= LUID_LEN {
                unsafe { wr_u64(buf, 0, UNMODIFIED_TOKEN_ID) };
            }
            LUID_LEN
        }
        _ => return STATUS_NOT_SUPPORTED,
    };
    if !ret.is_null() {
        unsafe { *ret = need as u32 };
    }
    if buf.is_null() || len < need {
        return STATUS_BUFFER_TOO_SMALL;
    }
    STATUS_SUCCESS
}

/// NtAlpcDisconnectPort(PortHandle, Flags)
pub(super) fn disconnect_port(args: &[u64; 11]) -> i32 {
    if let Some(port) = port_of(args[0])
        && let Some(c) = &port.conn
    {
        c.close_local();
    }
    STATUS_SUCCESS
}

/// NtAlpcCreatePortSection(PortHandle, Flags, SectionHandle, SectionSize,
///     AlpcSectionHandle, ActualSectionSize)
pub(super) fn create_port_section(args: &[u64; 11]) -> i32 {
    let nt_section = args[2];
    let size = args[3] as usize;
    let out_h = args[4] as *mut u64;
    let out_size = args[5] as *mut usize;
    if out_h.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (path, size, fd) = if nt_section != 0 {
        let known = with_nt(|st| st.section_paths.get(&nt_section).cloned());
        let Some(p) = known else {
            alpc_trace!("port section over unnamed NT section {nt_section:#x} unsupported");
            return STATUS_NOT_SUPPORTED;
        };
        let len = std::fs::metadata(&p)
            .map(|m| m.len() as usize)
            .unwrap_or(size);
        let Some(fd) = open_section_file(&p) else {
            return STATUS_NO_MEMORY;
        };
        (p, if size == 0 { len } else { size.min(len) }, fd)
    } else {
        if size == 0 {
            return STATUS_INVALID_VIEW_SIZE;
        }
        static NEXT_FILE: AtomicU64 = AtomicU64::new(1);
        let (pid, _) = current_ids();
        let p = format!(
            "{SECTION_DIR}/gb_alpcsec_{pid}_{}",
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        );
        let rounded = size.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)
            .and_then(|f| f.set_len(rounded as u64).map(|()| f));
        // The section lives on in descriptors (ours, views, messages in flight); without a
        // name nothing is left in /dev/shm when processes exit.
        let _ = std::fs::remove_file(&p);
        let Ok(file) = file else {
            return STATUS_NO_MEMORY;
        };
        (p, rounded, Arc::new(OwnedFd::from(file)))
    };
    let h = with_alpc(|g| {
        g.next_section += 1;
        let h = g.next_section;
        g.sections.insert(h, SectionInfo { path, size, fd });
        h
    });
    unsafe { *out_h = h };
    if !out_size.is_null() {
        unsafe { *out_size = size };
    }
    STATUS_SUCCESS
}

/// NtAlpcCreateSectionView(PortHandle, Flags, ViewAttributes)
pub(super) fn create_section_view(args: &[u64; 11]) -> i32 {
    let view = args[2] as *mut u8;
    if view.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let sec_h = unsafe { rd_u64(view, VIEW_SECTION_HANDLE) };
    let want = unsafe { rd_u64(view, VIEW_SIZE) } as usize;
    let Some((path, sec_size, fd)) = with_alpc(|g| {
        g.sections
            .get(&sec_h)
            .map(|s| (s.path.clone(), s.size, Arc::clone(&s.fd)))
    }) else {
        return STATUS_INVALID_HANDLE;
    };
    let size = if want == 0 {
        sec_size
    } else {
        want.min(sec_size)
    };
    let Some((base, map_base, map_len)) = map_shared(&fd, 0, size) else {
        return STATUS_NO_MEMORY;
    };
    with_alpc(|g| {
        g.views.insert(
            base,
            ViewInfo {
                path,
                offset: 0,
                size,
                map_base,
                map_len,
                fd,
            },
        )
    });
    unsafe {
        wr_u64(view, VIEW_BASE, base);
        wr_u64(view, VIEW_SIZE, size as u64);
    }
    STATUS_SUCCESS
}

/// NtAlpcDeleteSectionView(PortHandle, Flags, ViewBase)
pub(super) fn delete_section_view(args: &[u64; 11]) -> i32 {
    let base = args[2];
    match with_alpc(|g| g.views.remove(&base)) {
        Some(v) => {
            unsafe { munmap(v.map_base as *mut c_void, v.map_len) };
            STATUS_SUCCESS
        }
        None => STATUS_SUCCESS,
    }
}

/// NtAlpcDeletePortSection(PortHandle, Flags, SectionHandle)
pub(super) fn delete_port_section(args: &[u64; 11]) -> i32 {
    // Views and messages in flight hold their own references to the backing file.
    with_alpc(|g| g.sections.remove(&args[2]));
    STATUS_SUCCESS
}

/// NtAlpcCreateSecurityContext(PortHandle, Flags, SecurityAttribute)
pub(super) fn create_security_context(args: &[u64; 11]) -> i32 {
    let attr = args[2] as *mut u8;
    if attr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let h = with_alpc(|g| {
        g.next_security_context += 1;
        g.next_security_context
    });
    unsafe { wr_u64(attr, SECURITY_CONTEXT_HANDLE, h) };
    STATUS_SUCCESS
}

/// NtAlpcOpenSenderProcess(ProcessHandle, PortHandle, PortMessage, Flags, DesiredAccess,
///     ObjectAttributes): open the process named by the message's ClientId.
pub(super) fn open_sender_process(args: &[u64; 11]) -> i32 {
    let msg = args[2] as *const u8;
    if msg.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let client_id: [u64; 2] = unsafe { [rd_u64(msg, PM_UNIQUE_PROCESS), 0] };
    let mut a = [0u64; 11];
    a[0] = args[0];
    a[1] = args[4];
    a[2] = args[5];
    a[3] = client_id.as_ptr() as u64;
    dispatch_nt_syscall("NtOpenProcess", 0, &a)
}

/// NtAlpcOpenSenderThread(ThreadHandle, PortHandle, PortMessage, Flags, DesiredAccess,
///     ObjectAttributes): open the thread named by the message's ClientId.
pub(super) fn open_sender_thread(args: &[u64; 11]) -> i32 {
    let msg = args[2] as *const u8;
    if msg.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let client_id: [u64; 2] = unsafe {
        [
            rd_u64(msg, PM_UNIQUE_PROCESS),
            rd_u64(msg, PM_UNIQUE_THREAD),
        ]
    };
    let mut a = [0u64; 11];
    a[0] = args[0];
    a[1] = args[4];
    a[2] = args[5];
    a[3] = client_id.as_ptr() as u64;
    dispatch_nt_syscall("NtOpenThread", 0, &a)
}

/// Accept a pending connection request on a port this process serves internally.
fn accept_internal(msg_id: u32, port_context: u64) -> bool {
    let Some(conn) = with_alpc(|g| g.pending_connects.remove(&msg_id)) else {
        return false;
    };
    conn.port_context.store(port_context, Ordering::Relaxed);
    conn.established.store(true, Ordering::Release);
    let (pid, tid) = current_ids();
    conn.send(&Frame {
        kind: FRAME_ACCEPT,
        pid,
        tid,
        ..Frame::default()
    })
}

/// Reply to a request received on a port this process serves internally.
fn reply_internal(msg_id: u32, data: Vec<u8>) -> bool {
    let Some((conn, remote_id)) = with_alpc(|g| g.awaiting_reply.remove(&msg_id)) else {
        return false;
    };
    let (pid, tid) = current_ids();
    conn.send(&Frame {
        kind: FRAME_REPLY,
        pid,
        tid,
        msg_id: remote_id,
        data,
        ..Frame::default()
    })
}

/// Kernel-owned ALPC ports. The Security Reference Monitor (part of ntoskrnl) serves
/// `\SeRmCommandPort` for LSA and connects back to LSA's `\SeLsaCommandPort`. Glassbone's
/// kernel emulation runs inside each process, so the first process that connects (lsass)
/// hosts the SRM server.
mod kernel_srm {
    use super::*;

    /// Object-manager key of `\SeRmCommandPort`.
    const SRM_PORT_KEY: &str = "sermcommandport";
    /// LSA's command port, which the SRM connects to once LSA has connected.
    const LSA_COMMAND_PORT: &str = "\\SeLsaCommandPort";
    /// RM_COMMAND_MESSAGE body starts with the command number.
    const RM_COMMAND_NUMBER_LEN: usize = 4;
    const STATUS_SUCCESS_U32: u32 = 0;
    /// Attempts (and spacing) for the SRM's connection back to LSA.
    const CONNECT_BACK_ATTEMPTS: u32 = 50;
    const CONNECT_BACK_RETRY: Duration = Duration::from_millis(100);

    static SERVER: OnceLock<Option<Arc<AlpcPort>>> = OnceLock::new();

    /// Start the SRM port if `key` names it. Returns whether the port is now served here.
    pub(super) fn ensure_port(key: &str) -> bool {
        key == SRM_PORT_KEY && SERVER.get_or_init(start).is_some()
    }

    fn start() -> Option<Arc<AlpcPort>> {
        let path = socket_path(SRM_PORT_KEY);
        let listener = bind_listener(&path).ok()?;
        let inbox = Arc::new(Inbox::default());
        let meta = Arc::new(Listener {
            fd: listener.as_raw_fd(),
            path,
            closed: AtomicBool::new(false),
        });
        spawn_acceptor(listener, Arc::clone(&meta), Arc::clone(&inbox));
        let port = Arc::new(AlpcPort {
            kind: PortKind::Connection,
            inbox,
            conn: None,
            listener: Some(meta),
            context: AtomicU64::new(0),
            sequence: AtomicU32::new(0),
        });
        let served = Arc::clone(&port);
        std::thread::Builder::new()
            .name("gb-kernel-srm".into())
            .spawn(move || serve(&served))
            .ok()?;
        alpc_trace!("kernel: serving \\SeRmCommandPort");
        Some(port)
    }

    fn serve(port: &AlpcPort) {
        let any = |_: &InMsg| true;
        let connected_back = AtomicBool::new(false);
        loop {
            let Ok(m) = port.inbox.pop_matching(&any, MAX_PORT_MESSAGE_TOTAL, None) else {
                continue;
            };
            match m.msg_type & LPC_TYPE_MASK {
                LPC_CONNECTION_REQUEST => {
                    let ok = accept_internal(m.msg_id, 0);
                    alpc_trace!("kernel SRM: accepted LSA (pid {}) ok={ok}", m.pid);
                    if ok && !connected_back.swap(true, Ordering::AcqRel) {
                        let _ = std::thread::Builder::new()
                            .name("gb-kernel-srm-lsa".into())
                            .spawn(connect_to_lsa);
                    }
                }
                LPC_REQUEST => {
                    let command = m
                        .data
                        .get(..RM_COMMAND_NUMBER_LEN)
                        .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
                        .unwrap_or(0);
                    alpc_trace!("kernel SRM: command {command} ({} bytes)", m.data.len());
                    reply_internal(m.msg_id, STATUS_SUCCESS_U32.to_le_bytes().to_vec());
                }
                _ => {}
            }
        }
    }

    /// The SRM's connection to LSA's command port (kept open for the process lifetime).
    fn connect_to_lsa() {
        for _ in 0..CONNECT_BACK_ATTEMPTS {
            let mut h = 0u64;
            let name: Vec<u16> = LSA_COMMAND_PORT.encode_utf16().collect();
            let us = UnicodeString {
                length: (name.len() * 2) as u16,
                maximum_length: (name.len() * 2) as u16,
                _pad: 0,
                buffer: name.as_ptr(),
            };
            let mut args = [0u64; 11];
            args[0] = (&mut h as *mut u64) as u64;
            args[1] = (&us as *const UnicodeString) as u64;
            let st = connect_port(&args).unwrap_or(STATUS_OBJECT_NAME_NOT_FOUND);
            alpc_trace!("kernel SRM: connect to \\SeLsaCommandPort -> {st:#x}");
            if st == STATUS_SUCCESS {
                return;
            }
            std::thread::sleep(CONNECT_BACK_RETRY);
        }
    }
}

/// The kernel Power Manager's `\PowerPort`. The user-mode power service (umpo.dll in
/// svchost) connects to it and sends its power messages there; the kernel sends power
/// notifications back. Glassbone's machine has no power transitions to report, so the
/// kernel side accepts the connection and acknowledges requests. Like the SRM port, it is
/// served by the first process that connects.
mod kernel_power {
    use super::*;

    const POWER_PORT_KEY: &str = "powerport";
    const STATUS_SUCCESS_U32: u32 = 0;

    static SERVER: OnceLock<Option<Arc<AlpcPort>>> = OnceLock::new();

    /// Start the power port if `key` names it. Returns whether the port is now served here.
    pub(super) fn ensure_port(key: &str) -> bool {
        key == POWER_PORT_KEY && SERVER.get_or_init(start).is_some()
    }

    fn start() -> Option<Arc<AlpcPort>> {
        let path = socket_path(POWER_PORT_KEY);
        let listener = bind_listener(&path).ok()?;
        let inbox = Arc::new(Inbox::default());
        let meta = Arc::new(Listener {
            fd: listener.as_raw_fd(),
            path,
            closed: AtomicBool::new(false),
        });
        spawn_acceptor(listener, Arc::clone(&meta), Arc::clone(&inbox));
        let port = Arc::new(AlpcPort {
            kind: PortKind::Connection,
            inbox,
            conn: None,
            listener: Some(meta),
            context: AtomicU64::new(0),
            sequence: AtomicU32::new(0),
        });
        let served = Arc::clone(&port);
        std::thread::Builder::new()
            .name("gb-kernel-power".into())
            .spawn(move || serve(&served))
            .ok()?;
        alpc_trace!("kernel: serving \\PowerPort");
        Some(port)
    }

    fn serve(port: &AlpcPort) {
        let any = |_: &InMsg| true;
        loop {
            let Ok(m) = port.inbox.pop_matching(&any, MAX_PORT_MESSAGE_TOTAL, None) else {
                continue;
            };
            match m.msg_type & LPC_TYPE_MASK {
                LPC_CONNECTION_REQUEST => {
                    let ok = accept_internal(m.msg_id, 0);
                    alpc_trace!("kernel power: accepted pid {} ok={ok}", m.pid);
                }
                LPC_REQUEST => {
                    reply_internal(m.msg_id, STATUS_SUCCESS_U32.to_le_bytes().to_vec());
                }
                _ => alpc_trace!("kernel power: message ({} bytes)", m.data.len()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BUF: usize = 0x400;
    const TIMEOUT_100NS_PER_MS: i64 = 10_000;
    const TEST_TIMEOUT_MS: i64 = 5_000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    struct Oa {
        _name: Vec<u16>,
        us: Box<UnicodeString>,
        oa: Box<ObjectAttributes>,
    }

    fn oa(name: &str) -> Oa {
        let w = wide(name);
        let us = Box::new(UnicodeString {
            length: (w.len() * 2) as u16,
            maximum_length: (w.len() * 2) as u16,
            _pad: 0,
            buffer: w.as_ptr(),
        });
        let oa = Box::new(ObjectAttributes {
            length: core::mem::size_of::<ObjectAttributes>() as u32,
            _pad0: 0,
            root_directory: 0,
            object_name: &*us,
            attributes: 0,
            _pad1: 0,
            security_descriptor: ptr::null(),
            security_qos: ptr::null(),
        });
        Oa { _name: w, us, oa }
    }

    fn unique_name(tag: &str) -> String {
        static SEQ: AtomicU32 = AtomicU32::new(1);
        format!(
            "\\RPC Control\\gbtest_{}_{}_{}",
            std::process::id(),
            tag,
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn msg_with(data: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; PORT_MESSAGE_LEN + data.len()];
        m[0..2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        m[2..4].copy_from_slice(&((PORT_MESSAGE_LEN + data.len()) as u16).to_le_bytes());
        m[PORT_MESSAGE_LEN..].copy_from_slice(data);
        m
    }

    fn payload(m: &[u8]) -> &[u8] {
        let dl = u16::from_le_bytes([m[0], m[1]]) as usize;
        &m[PORT_MESSAGE_LEN..PORT_MESSAGE_LEN + dl]
    }

    fn msg_type(m: &[u8]) -> u16 {
        u16::from_le_bytes([m[4], m[5]])
    }

    fn msg_id(m: &[u8]) -> u32 {
        u32::from_le_bytes(m[0x18..0x1C].try_into().unwrap())
    }

    /// Context-only ALPC_MESSAGE_ATTRIBUTES buffer.
    fn ctx_attrs() -> Vec<u8> {
        let mut a = vec![0u8; ALPC_ATTR_HEADER_LEN + CTX_LEN];
        a[0..4].copy_from_slice(&ALPC_MESSAGE_CONTEXT_ATTRIBUTE.to_le_bytes());
        a
    }

    fn timeout() -> Box<i64> {
        Box::new(-TEST_TIMEOUT_MS * TIMEOUT_100NS_PER_MS)
    }

    fn create(name: &str) -> u64 {
        let o = oa(name);
        let mut h = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut h as *mut u64) as u64;
        a[1] = (&*o.oa as *const ObjectAttributes) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcCreatePort", 0, &a),
            STATUS_SUCCESS
        );
        assert!(is_port(h));
        h
    }

    /// Server side: receive one message on `port` into a fresh buffer.
    fn recv(port: u64, attrs: Option<&mut Vec<u8>>) -> (i32, Vec<u8>) {
        let mut buf = vec![0u8; TEST_BUF];
        let mut len = buf.len();
        let t = timeout();
        let mut a = [0u64; 11];
        a[0] = port;
        a[4] = buf.as_mut_ptr() as u64;
        a[5] = (&mut len as *mut usize) as u64;
        a[6] = attrs.map(|v| v.as_mut_ptr() as u64).unwrap_or(0);
        a[7] = (&*t as *const i64) as u64;
        let st = dispatch_nt_syscall("NtAlpcSendWaitReceivePort", 0, &a);
        buf.truncate(len.min(TEST_BUF));
        (st, buf)
    }

    fn send(port: u64, flags: u32, m: &mut [u8], reply: Option<&mut Vec<u8>>) -> i32 {
        let t = timeout();
        let mut len = TEST_BUF;
        let mut a = [0u64; 11];
        a[0] = port;
        a[1] = u64::from(flags);
        a[2] = m.as_mut_ptr() as u64;
        if let Some(r) = reply {
            r.resize(TEST_BUF, 0);
            a[4] = r.as_mut_ptr() as u64;
            a[5] = (&mut len as *mut usize) as u64;
        }
        a[7] = (&*t as *const i64) as u64;
        dispatch_nt_syscall("NtAlpcSendWaitReceivePort", 0, &a)
    }

    fn close(h: u64) {
        let mut a = [0u64; 11];
        a[0] = h;
        assert_eq!(dispatch_nt_syscall("NtClose", 0, &a), STATUS_SUCCESS);
    }

    /// Client connect on a helper thread; returns (status, port handle, reply payload).
    fn spawn_connect(
        name: String,
        hello: &'static [u8],
    ) -> std::thread::JoinHandle<(i32, u64, Vec<u8>)> {
        std::thread::spawn(move || {
            let o = oa(&name);
            let mut h = 0u64;
            let mut m = msg_with(hello);
            m.resize(TEST_BUF, 0);
            let mut len = TEST_BUF;
            let t = timeout();
            let mut a = [0u64; 11];
            a[0] = (&mut h as *mut u64) as u64;
            a[1] = (&*o.us as *const UnicodeString) as u64;
            a[6] = m.as_mut_ptr() as u64;
            a[7] = (&mut len as *mut usize) as u64;
            a[10] = (&*t as *const i64) as u64;
            let st = dispatch_nt_syscall("NtAlpcConnectPort", 0, &a);
            (st, h, payload(&m).to_vec())
        })
    }

    fn accept(listen: u64, request: &[u8], ctx: u64, yes: bool) -> u64 {
        let mut h = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut h as *mut u64) as u64;
        a[1] = listen;
        a[5] = ctx;
        a[6] = request.as_ptr() as u64;
        a[8] = u64::from(yes);
        assert_eq!(
            dispatch_nt_syscall("NtAlpcAcceptConnectPort", 0, &a),
            STATUS_SUCCESS
        );
        h
    }

    #[test]
    fn attribute_offsets_match_ntdll_layout() {
        let all = ALPC_ATTR_LAYOUT.iter().fold(0, |acc, (b, _)| acc | b);
        assert_eq!(
            attr_offset(all, ALPC_MESSAGE_SECURITY_ATTRIBUTE),
            Some(0x08)
        );
        assert_eq!(attr_offset(all, ALPC_MESSAGE_VIEW_ATTRIBUTE), Some(0x20));
        assert_eq!(attr_offset(all, ALPC_MESSAGE_CONTEXT_ATTRIBUTE), Some(0x40));
        assert_eq!(attr_offset(all, ALPC_MESSAGE_HANDLE_ATTRIBUTE), Some(0x60));
        assert_eq!(attr_offset(all, ALPC_MESSAGE_TOKEN_ATTRIBUTE), Some(0x78));
        assert_eq!(attr_offset(all, ALPC_MESSAGE_DIRECT_ATTRIBUTE), Some(0x90));
        assert_eq!(
            attr_offset(
                ALPC_MESSAGE_VIEW_ATTRIBUTE | ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                ALPC_MESSAGE_CONTEXT_ATTRIBUTE
            ),
            Some(0x28)
        );
        assert_eq!(
            attr_offset(ALPC_MESSAGE_VIEW_ATTRIBUTE, ALPC_MESSAGE_CONTEXT_ATTRIBUTE),
            None
        );
    }

    #[test]
    fn frames_roundtrip_with_and_without_view() {
        let f = Frame {
            kind: FRAME_MESSAGE,
            flags: FRAME_FLAG_NEEDS_REPLY,
            msg_type: 7,
            pid: 11,
            tid: 12,
            msg_id: 13,
            callback_id: 14,
            data: b"abc".to_vec(),
            view: Some(ViewRef {
                path: "/dev/shm/x".into(),
                offset: 0x1000,
                size: 0x2000,
                fd: None,
            }),
        };
        let enc = f.encode();
        assert_eq!(Frame::decode(&enc[4..]), Some(f.clone()));
        let plain = Frame { view: None, ..f };
        let enc = plain.encode();
        assert_eq!(Frame::decode(&enc[4..]), Some(plain));
    }

    #[test]
    fn view_survives_its_section_name_between_frames() {
        // The sender deletes its section (the file name) right after sending, as rpcrt4
        // does for large replies; the receiver maps the view through the passed descriptor.
        let path = std::env::temp_dir().join(format!("gb_alpc_fdtest_{}", unsafe { getpid() }));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let mut page = vec![0u8; PAGE_SIZE];
        page[..5].copy_from_slice(b"reply");
        file.write_all(&page).unwrap();
        std::fs::remove_file(&path).unwrap();
        let with_view = Frame {
            kind: FRAME_REPLY,
            msg_id: 3,
            data: b"hdr".to_vec(),
            view: Some(ViewRef {
                path: path.display().to_string(),
                offset: 0,
                size: PAGE_SIZE as u64,
                fd: Some(Arc::new(OwnedFd::from(file))),
            }),
            ..Frame::default()
        };
        let plain = Frame {
            kind: FRAME_MESSAGE,
            msg_id: 4,
            data: b"next".to_vec(),
            ..Frame::default()
        };
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let fd = with_view.view.as_ref().and_then(|v| v.fd.clone()).unwrap();
        assert!(send_with_fd(&mut tx, &with_view.encode(), &fd));
        drop(fd);
        tx.write_all(&plain.encode()).unwrap();
        drop(with_view);

        let got = read_frame(&mut rx).unwrap();
        let v = got.view.as_ref().unwrap();
        let fd = v.fd.clone().expect("descriptor travels with the frame");
        let (base, map_base, map_len) = map_shared(&fd, v.offset, v.size as usize).unwrap();
        let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, 5) };
        assert_eq!(bytes, b"reply");
        unsafe { munmap(map_base as *mut c_void, map_len) };

        let next = read_frame(&mut rx).unwrap();
        assert_eq!(next, plain);
        assert!(next.view.is_none());
    }

    #[test]
    fn port_names_normalize_rpc_control_and_fit_sun_path() {
        assert_eq!(
            port_key("\\RPC Control\\C2RClientAPI_Server_System16").as_deref(),
            Some("rpc control\\c2rclientapi_server_system16")
        );
        assert_eq!(
            port_key("\\Sessions\\1\\RPC Control\\OLE123").as_deref(),
            Some("rpc control\\ole123")
        );
        assert_eq!(port_key(""), None);
        let long = format!("rpc control\\{}", "x".repeat(200));
        assert!(socket_path(&long).as_os_str().len() <= MAX_SOCKET_PATH);
    }

    #[test]
    fn connect_accept_sync_request_and_reply() {
        let name = unique_name("sync");
        let listen = create(&name);
        let client = spawn_connect(name.clone(), b"hello");

        let mut attrs = ctx_attrs();
        let (st, req) = recv(listen, Some(&mut attrs));
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(msg_type(&req) & LPC_TYPE_MASK, LPC_CONNECTION_REQUEST);
        assert_eq!(payload(&req), b"hello");
        let mut answer = req.clone();
        answer[PORT_MESSAGE_LEN..PORT_MESSAGE_LEN + 5].copy_from_slice(b"HELLO");
        let server_comm = accept(listen, &answer, 0xC0FFEE, true);
        let (cst, client_port, cdata) = client.join().unwrap();
        assert_eq!(cst, STATUS_SUCCESS);
        assert_eq!(cdata, b"HELLO");

        let caller = std::thread::spawn(move || {
            let mut m = msg_with(b"ping");
            let mut reply = Vec::new();
            let st = send(
                client_port,
                ALPC_MSGFLG_SYNC_REQUEST,
                &mut m,
                Some(&mut reply),
            );
            (st, reply)
        });
        let mut attrs = ctx_attrs();
        let (st, req) = recv(listen, Some(&mut attrs));
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(payload(&req), b"ping");
        assert_ne!(msg_type(&req) & LPC_CONTINUATION_REQUIRED, 0);
        let ctx_off = attr_offset(
            ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
            ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
        )
        .unwrap();
        let port_ctx = u64::from_le_bytes(attrs[ctx_off..ctx_off + 8].try_into().unwrap());
        assert_eq!(port_ctx, 0xC0FFEE);

        let mut rep = msg_with(b"pong");
        rep[0x18..0x1C].copy_from_slice(&msg_id(&req).to_le_bytes());
        assert_eq!(send(listen, 0, &mut rep, None), STATUS_SUCCESS);
        let (st, reply) = caller.join().unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(msg_type(&reply), LPC_REPLY);
        assert_eq!(payload(&reply), b"pong");

        close(client_port);
        let (st, closed) = recv(listen, None);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(msg_type(&closed), LPC_PORT_CLOSED);
        close(server_comm);
        close(listen);
    }

    /// rpcrt4 replies from thread-pool callbacks through TpCallbackSendAlpcMessageOnCompletion:
    /// the reply rides in WORKER_FACTORY_DEFERRED_WORK on the worker's next wait.
    #[test]
    fn worker_factory_wait_sends_deferred_reply() {
        const DEFERRED_WORK_LEN: usize = 0x18;
        const DEFERRED_ALPC_SEND: u32 = 0x1;
        let name = unique_name("deferred");
        let listen = create(&name);
        let client = spawn_connect(name.clone(), b"");
        let (_, req) = recv(listen, None);
        let server_comm = accept(listen, &req, 0, true);
        let (_, client_port, _) = client.join().unwrap();

        let caller = std::thread::spawn(move || {
            let mut m = msg_with(b"call");
            let mut reply = Vec::new();
            let st = send(
                client_port,
                ALPC_MSGFLG_SYNC_REQUEST,
                &mut m,
                Some(&mut reply),
            );
            (st, reply)
        });
        let (st, req) = recv(listen, None);
        assert_eq!(st, STATUS_SUCCESS);

        let mut iocp = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut iocp as *mut u64) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtCreateIoCompletion", 0, &a),
            STATUS_SUCCESS
        );
        let mut wf = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut wf as *mut u64) as u64;
        a[3] = iocp;
        assert_eq!(
            dispatch_nt_syscall("NtCreateWorkerFactory", 0, &a),
            STATUS_SUCCESS
        );
        // A pending release makes the wait return at once.
        let mut a = [0u64; 11];
        a[0] = wf;
        dispatch_nt_syscall("NtReleaseWorkerFactoryWorker", 0, &a);

        let mut rep = msg_with(b"done");
        rep[0x18..0x1C].copy_from_slice(&msg_id(&req).to_le_bytes());
        let mut dw = [0u8; DEFERRED_WORK_LEN];
        dw[0..8].copy_from_slice(&(rep.as_ptr() as u64).to_le_bytes());
        dw[8..16].copy_from_slice(&listen.to_le_bytes());
        dw[0x14..0x18].copy_from_slice(&DEFERRED_ALPC_SEND.to_le_bytes());
        let mut packets = [0u8; 32];
        let mut got = 0u32;
        let mut a = [0u64; 11];
        a[0] = wf;
        a[1] = packets.as_mut_ptr() as u64;
        a[2] = 1;
        a[3] = (&mut got as *mut u32) as u64;
        a[4] = dw.as_ptr() as u64;
        assert_eq!(
            dispatch_nt_syscall("NtWaitForWorkViaWorkerFactory", 0, &a),
            STATUS_SUCCESS
        );

        let (st, reply) = caller.join().unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(payload(&reply), b"done");
        for h in [wf, iocp, client_port, server_comm, listen] {
            close(h);
        }
    }

    #[test]
    fn rejected_connection_and_missing_port() {
        let name = unique_name("reject");
        let listen = create(&name);
        let client = spawn_connect(name.clone(), b"no");
        let (st, req) = recv(listen, None);
        assert_eq!(st, STATUS_SUCCESS);
        accept(listen, &req, 0, false);
        let (cst, _, _) = client.join().unwrap();
        assert_eq!(cst, STATUS_PORT_CONNECTION_REFUSED);
        close(listen);

        let gone = spawn_connect(unique_name("missing"), b"x");
        // No such port: the caller falls back to the built-in ports and reports NOT_FOUND.
        assert_eq!(gone.join().unwrap().0, STATUS_OBJECT_NAME_NOT_FOUND);
    }

    #[test]
    fn async_request_completes_through_io_completion_port() {
        let name = unique_name("iocp");
        let listen = create(&name);
        let client = spawn_connect(name.clone(), b"");
        let (_, req) = recv(listen, None);
        let server_comm = accept(listen, &req, 7, true);
        let (_, client_port, _) = client.join().unwrap();

        // Associate the client's port with an I/O completion port.
        let mut iocp = 0u64;
        let mut a = [0u64; 11];
        a[0] = (&mut iocp as *mut u64) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtCreateIoCompletion", 0, &a),
            STATUS_SUCCESS
        );
        let assoc: [u64; 2] = [0x5151, iocp];
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[1] = u64::from(ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION);
        a[2] = assoc.as_ptr() as u64;
        a[3] = ASSOC_LEN as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcSetInformation", 0, &a),
            STATUS_SUCCESS
        );

        // Asynchronous request carrying a message context.
        let mut m = msg_with(b"async");
        let mut sattr = ctx_attrs();
        sattr[4..8].copy_from_slice(&ALPC_MESSAGE_CONTEXT_ATTRIBUTE.to_le_bytes());
        let off = ALPC_ATTR_HEADER_LEN;
        sattr[off + CTX_MESSAGE_CONTEXT..off + CTX_MESSAGE_CONTEXT + 8]
            .copy_from_slice(&0xABCDu64.to_le_bytes());
        let t = timeout();
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[2] = m.as_mut_ptr() as u64;
        a[3] = sattr.as_ptr() as u64;
        a[7] = (&*t as *const i64) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcSendWaitReceivePort", 0, &a),
            STATUS_SUCCESS
        );

        let (st, req) = recv(listen, None);
        assert_eq!(st, STATUS_SUCCESS);
        let mut rep = msg_with(b"done");
        rep[0x18..0x1C].copy_from_slice(&msg_id(&req).to_le_bytes());
        assert_eq!(send(server_comm, 0, &mut rep, None), STATUS_SUCCESS);

        // The completion packet carries the association key.
        let (mut key, mut apc) = (0u64, 0u64);
        let mut iosb = [0u64; 2];
        let t = timeout();
        let mut a = [0u64; 11];
        a[0] = iocp;
        a[1] = (&mut key as *mut u64) as u64;
        a[2] = (&mut apc as *mut u64) as u64;
        a[3] = iosb.as_mut_ptr() as u64;
        a[4] = (&*t as *const i64) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtRemoveIoCompletion", 0, &a),
            STATUS_SUCCESS
        );
        assert_eq!(key, 0x5151);

        let mut rattr = ctx_attrs();
        let (st, reply) = recv(client_port, Some(&mut rattr));
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(msg_type(&reply), LPC_REPLY);
        assert_eq!(payload(&reply), b"done");
        let mctx = u64::from_le_bytes(
            rattr[off + CTX_MESSAGE_CONTEXT..off + CTX_MESSAGE_CONTEXT + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(mctx, 0xABCD);

        close(client_port);
        close(server_comm);
        close(listen);
        close(iocp);
    }

    #[test]
    fn section_view_payload_is_shared_with_receiver() {
        let name = unique_name("view");
        let listen = create(&name);
        let client = spawn_connect(name.clone(), b"");
        let (_, req) = recv(listen, None);
        let server_comm = accept(listen, &req, 0, true);
        let (_, client_port, _) = client.join().unwrap();

        let mut sec = 0u64;
        let mut actual = 0usize;
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[3] = 0x3000;
        a[4] = (&mut sec as *mut u64) as u64;
        a[5] = (&mut actual as *mut usize) as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcCreatePortSection", 0, &a),
            STATUS_SUCCESS
        );
        assert_eq!(actual, 0x3000);
        let mut view = [0u8; 0x20];
        view[VIEW_SECTION_HANDLE..VIEW_SECTION_HANDLE + 8].copy_from_slice(&sec.to_le_bytes());
        view[VIEW_SIZE..VIEW_SIZE + 8].copy_from_slice(&0x3000u64.to_le_bytes());
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[2] = view.as_mut_ptr() as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcCreateSectionView", 0, &a),
            STATUS_SUCCESS
        );
        let base = u64::from_le_bytes(view[VIEW_BASE..VIEW_BASE + 8].try_into().unwrap());
        unsafe { ptr::copy_nonoverlapping(b"big payload".as_ptr(), base as *mut u8, 11) };

        // Datagram with a view attribute.
        let mut m = msg_with(b"v");
        m[4..6].copy_from_slice(&LPC_DATAGRAM.to_le_bytes());
        let mut sattr = [0u8; ALPC_ATTR_HEADER_LEN + 0x20];
        sattr[0..4].copy_from_slice(&ALPC_MESSAGE_VIEW_ATTRIBUTE.to_le_bytes());
        sattr[4..8].copy_from_slice(&ALPC_MESSAGE_VIEW_ATTRIBUTE.to_le_bytes());
        sattr[8 + VIEW_BASE..8 + VIEW_BASE + 8].copy_from_slice(&base.to_le_bytes());
        sattr[8 + VIEW_SIZE..8 + VIEW_SIZE + 8].copy_from_slice(&0x3000u64.to_le_bytes());
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[2] = m.as_mut_ptr() as u64;
        a[3] = sattr.as_ptr() as u64;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcSendWaitReceivePort", 0, &a),
            STATUS_SUCCESS
        );

        let mut rattr = vec![0u8; ALPC_ATTR_HEADER_LEN + 0x20];
        rattr[0..4].copy_from_slice(&ALPC_MESSAGE_VIEW_ATTRIBUTE.to_le_bytes());
        let (st, got) = recv(listen, Some(&mut rattr));
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(msg_type(&got), LPC_DATAGRAM);
        let valid = u32::from_le_bytes(rattr[4..8].try_into().unwrap());
        assert_ne!(valid & ALPC_MESSAGE_VIEW_ATTRIBUTE, 0);
        let rbase = u64::from_le_bytes(rattr[8 + VIEW_BASE..8 + VIEW_BASE + 8].try_into().unwrap());
        let seen = unsafe { core::slice::from_raw_parts(rbase as *const u8, 11) };
        assert_eq!(seen, b"big payload");

        for (h, b) in [(server_comm, rbase), (client_port, base)] {
            let mut a = [0u64; 11];
            a[0] = h;
            a[2] = b;
            assert_eq!(
                dispatch_nt_syscall("NtAlpcDeleteSectionView", 0, &a),
                STATUS_SUCCESS
            );
        }
        let mut a = [0u64; 11];
        a[0] = client_port;
        a[2] = sec;
        assert_eq!(
            dispatch_nt_syscall("NtAlpcDeletePortSection", 0, &a),
            STATUS_SUCCESS
        );
        close(client_port);
        close(server_comm);
        close(listen);
    }
}
