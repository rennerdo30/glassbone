//! Clean-room `extern "win64"` Winsock (`WS2_32.dll` / `MSWSOCK.dll`) shims
//! backed directly by native Linux POSIX syscalls.

use crate::runtime::{SudGuard, gethostname, write_wide_cstr};
use core::cell::Cell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use glassbone_pe::ImportSymbol;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Once, OnceLock};

thread_local! {
    static LAST_WSA_ERR: Cell<i32> = const { Cell::new(0) };
}
static WS2_TRACE_COUNT: AtomicI32 = AtomicI32::new(0);

fn set_wsa_err(e: i32) {
    LAST_WSA_ERR.with(|c| c.set(e));
}

fn get_wsa_err() -> i32 {
    LAST_WSA_ERR.with(Cell::get)
}

#[derive(Clone, Copy)]
struct WsaWatch {
    event: u64,
    mask: i32,
    fired: i32,
    connect_called: bool,
}

static WSA_WATCHES: OnceLock<Mutex<HashMap<i32, WsaWatch>>> = OnceLock::new();
static WSA_POLL_THREAD: Once = Once::new();

struct PendingSocketOp {
    ovl_addr: usize,
    cancel_efd: i32,
    cancelled: Arc<AtomicBool>,
}

static PENDING_SOCK_OPS: OnceLock<Mutex<HashMap<i32, Vec<PendingSocketOp>>>> = OnceLock::new();

fn pending_sock_ops() -> &'static Mutex<HashMap<i32, Vec<PendingSocketOp>>> {
    PENDING_SOCK_OPS.get_or_init(|| Mutex::new(HashMap::new()))
}

const SYS_WRITE: i64 = 1;
const SYS_CLOSE: i64 = 3;
const SYS_DUP: i64 = 32;
const SYS_DUP2: i64 = 33;
const SYS_EVENTFD2: i64 = 290;
const EFD_NONBLOCK_CLOEXEC: i32 = 0o4000 | 0o2000000;
const NT_STATUS_CANCELLED: i32 = 0xC000_0120u32 as i32;
const NT_STATUS_CONNECTION_RESET: i32 = 0xC000_020Du32 as i32;
const NT_STATUS_CONNECTION_REFUSED: i32 = 0xC000_0236u32 as i32;

struct PendingSocketOpGuard {
    sock_fd: i32,
    cancel_efd: i32,
    cancelled: Arc<AtomicBool>,
}

impl PendingSocketOpGuard {
    fn register(sock_fd: i32, ovl_addr: usize) -> Option<Self> {
        let cancel_efd =
            unsafe { crate::runtime::syscall(SYS_EVENTFD2, 0u32, EFD_NONBLOCK_CLOEXEC) as i32 };
        if cancel_efd < 0 {
            return None;
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut g = pending_sock_ops().lock().unwrap_or_else(|e| e.into_inner());
        g.entry(sock_fd).or_default().push(PendingSocketOp {
            ovl_addr,
            cancel_efd,
            cancelled: Arc::clone(&cancelled),
        });
        Some(Self {
            sock_fd,
            cancel_efd,
            cancelled,
        })
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Block indefinitely until `dup_fd` reports an event or this operation is cancelled.
    /// Returns `Ok(revents)` on socket readiness/error, or `Err(())` when cancelled.
    fn wait_ready(&self, dup_fd: i32, events: i16) -> Result<i16, ()> {
        loop {
            if self.is_cancelled() {
                return Err(());
            }
            let mut pfds = [
                PollFd {
                    fd: dup_fd,
                    events,
                    revents: 0,
                },
                PollFd {
                    fd: self.cancel_efd,
                    events: 0x0001, // POLLIN
                    revents: 0,
                },
            ];
            let rc = unsafe { posix_poll(pfds.as_mut_ptr(), 2, -1) };
            if self.is_cancelled() || (pfds[1].revents & 0x0001) != 0 {
                return Err(());
            }
            if rc < 0 {
                let err = unsafe { *errno_location() };
                if err == 4 {
                    continue; // EINTR
                }
                return Ok(0x0008); // POLLERR
            }
            if pfds[0].revents != 0 {
                return Ok(pfds[0].revents);
            }
        }
    }
}

impl Drop for PendingSocketOpGuard {
    fn drop(&mut self) {
        {
            let mut g = pending_sock_ops().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ops) = g.get_mut(&self.sock_fd) {
                ops.retain(|op| op.cancel_efd != self.cancel_efd);
                if ops.is_empty() {
                    g.remove(&self.sock_fd);
                }
            }
        }
        unsafe {
            crate::runtime::syscall(SYS_CLOSE, self.cancel_efd);
        }
    }
}

/// Cancel pending overlapped Winsock I/O operations on `sock_fd` (called from
/// `closesocket`, `NtCancelIoFile`, and `NtCancelIoFileEx`).
pub fn cancel_socket_io(sock_fd: i32, ovl_filter: Option<usize>) {
    let g = pending_sock_ops().lock().unwrap_or_else(|e| e.into_inner());
    let Some(ops) = g.get(&sock_fd) else {
        return;
    };
    let one: u64 = 1;
    for op in ops {
        if ovl_filter.is_none_or(|target| op.ovl_addr == target) {
            op.cancelled.store(true, Ordering::Release);
            unsafe {
                crate::runtime::syscall(
                    SYS_WRITE,
                    op.cancel_efd,
                    &one as *const u64,
                    core::mem::size_of::<u64>(),
                );
            }
        }
    }
}

fn posix_errno_to_nt_socket_status(err: i32) -> i32 {
    match err {
        111 => NT_STATUS_CONNECTION_REFUSED,          // ECONNREFUSED
        104 | 32 | 103 => NT_STATUS_CONNECTION_RESET, // ECONNRESET / EPIPE / ECONNABORTED
        125 => NT_STATUS_CANCELLED,                   // ECANCELED
        _ => NT_STATUS_CONNECTION_RESET,
    }
}

fn complete_overlapped_socket_op(s: u64, ovl_addr: usize, status: i32, bytes: usize) {
    let o = ovl_addr as *mut WinOverlapped;
    unsafe {
        (*o).internal_high = bytes;
        (*o).internal = (status as u32) as usize;
        let ev = (*o).h_event;
        if (ev & !1) != 0 {
            crate::nt_syscalls::set_event(ev & !1);
        }
        if (ev & 1) == 0 {
            crate::nt_syscalls::post_socket_iocp(s, ovl_addr as u64, status, bytes, false);
        }
    }
}

fn local_hostname_string() -> Option<String> {
    let mut buf = [0u8; 256];
    if unsafe { gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = core::str::from_utf8(&buf[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn is_local_hostname_query(node: Option<&str>, local_host: Option<&str>) -> bool {
    let Some(n) = node else {
        return false;
    };
    let trimmed = n.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let Some(lh) = local_host else {
        return false;
    };
    let lh_clean = lh.trim().trim_end_matches('.');
    trimmed.eq_ignore_ascii_case(lh_clean)
}

fn local_non_loopback_ipv4s() -> Vec<[u8; 4]> {
    let mut ips = Vec::new();
    for a in collect_linux_adapters(2) {
        if !a.is_loopback && a.is_up {
            for (af, sa, _) in &a.addrs {
                if *af == 2 && sa.len() >= 8 {
                    let ip = [sa[4], sa[5], sa[6], sa[7]];
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    ips
}

fn parse_service_port(svc: Option<&str>) -> u16 {
    let Some(s) = svc else {
        return 0;
    };
    s.trim().parse::<u16>().unwrap_or(0)
}

fn make_ipv4_sockaddr_bytes(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut sa = vec![0u8; 16];
    sa[0] = 2; // AF_INET
    sa[1] = 0;
    let p = port.to_be_bytes();
    sa[2] = p[0];
    sa[3] = p[1];
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn is_loopback_ipv4_sockaddr(sa: &[u8]) -> bool {
    sa.len() >= 8 && u16::from_le_bytes([sa[0], sa[1]]) == 2 && sa[4] == 127
}

fn wsa_watches() -> &'static Mutex<HashMap<i32, WsaWatch>> {
    WSA_WATCHES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ensure_wsa_poll_thread() {
    WSA_POLL_THREAD.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("gb-wsa-poll".into())
            .spawn(|| {
                loop {
                    let snapshot: Vec<(i32, u64, i32)> = {
                        let g = wsa_watches().lock().unwrap();
                        g.iter()
                            .filter_map(|(&fd, w)| {
                                let mut rem = w.mask & !w.fired;
                                if !w.connect_called {
                                    rem &= !0x10; // do not poll FD_CONNECT before connect() is called
                                }
                                if rem != 0 && w.event != 0 {
                                    Some((fd, w.event, rem))
                                } else {
                                    None
                                }
                            })
                            .collect()
                    };
                    if snapshot.is_empty() {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    let mut pfds: Vec<PollFd> = snapshot
                        .iter()
                        .map(|&(fd, _, rem)| {
                            let mut ev = 0i16;
                            if (rem & (0x01 | 0x08 | 0x20)) != 0 {
                                ev |= 0x0001; // POLLIN
                            }
                            if (rem & (0x02 | 0x10)) != 0 {
                                ev |= 0x0004; // POLLOUT
                            }
                            if (rem & 0x04) != 0 {
                                ev |= 0x0002; // POLLPRI
                            }
                            PollFd {
                                fd,
                                events: ev,
                                revents: 0,
                            }
                        })
                        .collect();
                    let rc = unsafe { posix_poll(pfds.as_mut_ptr(), pfds.len() as u64, 5) };
                    if rc <= 0 {
                        continue;
                    }
                    let mut to_signal: Vec<u64> = Vec::new();
                    {
                        let mut g = wsa_watches().lock().unwrap();
                        for (idx, p) in pfds.iter().enumerate() {
                            if p.revents == 0 {
                                continue;
                            }
                            let (fd, ev_h, rem) = snapshot[idx];
                            if (p.revents & 0x0020) != 0 {
                                // POLLNVAL: socket closed
                                g.remove(&fd);
                                continue;
                            }
                            let mut trig = 0i32;
                            if (p.revents & (0x0001 | 0x0010 | 0x0008)) != 0 {
                                trig |= rem & (0x01 | 0x08 | 0x20);
                            }
                            if (p.revents & (0x0004 | 0x0008 | 0x0010)) != 0 {
                                trig |= rem & (0x02 | 0x10);
                            }
                            if (p.revents & 0x0002) != 0 {
                                trig |= rem & 0x04;
                            }
                            if trig != 0 {
                                if let Some(w) = g.get_mut(&fd) {
                                    w.fired |= trig;
                                }
                                to_signal.push(ev_h);
                            }
                        }
                    }
                    for ev_h in to_signal {
                        crate::nt_syscalls::set_event(ev_h);
                    }
                }
            });
    });
}

#[repr(C)]
struct WinOverlapped {
    internal: usize,
    internal_high: usize,
    offset: u64,
    h_event: u64,
}

#[repr(C)]
struct WinWsaNetworkEvents {
    l_network_events: i32,
    i_error_code: [i32; 10],
}

static TRACE_WS2_ENV: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

fn ws2_trace_on() -> bool {
    if *TRACE_WS2_ENV.get_or_init(|| std::env::var_os("GLASSBONE_TRACE_WS2").is_some()) {
        return WS2_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 400;
    }
    crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && WS2_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 60
}

unsafe extern "C" {
    #[link_name = "socket"]
    fn posix_socket(domain: i32, ty: i32, proto: i32) -> i32;
    #[link_name = "close"]
    fn posix_close(fd: i32) -> i32;
    #[link_name = "bind"]
    fn posix_bind(fd: i32, addr: *const c_void, len: u32) -> i32;
    #[link_name = "listen"]
    fn posix_listen(fd: i32, backlog: i32) -> i32;
    #[link_name = "accept"]
    fn posix_accept(fd: i32, addr: *mut c_void, len: *mut u32) -> i32;
    #[link_name = "getpeername"]
    fn posix_getpeername(fd: i32, addr: *mut c_void, len: *mut u32) -> i32;
    #[link_name = "send"]
    fn posix_send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    #[link_name = "recv"]
    fn posix_recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    #[link_name = "sendto"]
    fn posix_sendto(
        fd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    #[link_name = "recvfrom"]
    fn posix_recvfrom(
        fd: i32,
        buf: *mut c_void,
        len: usize,
        flags: i32,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    #[link_name = "getsockname"]
    fn posix_getsockname(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    #[link_name = "getsockopt"]
    fn posix_getsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> i32;
    #[link_name = "setsockopt"]
    fn posix_setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const c_void,
        optlen: u32,
    ) -> i32;
    #[link_name = "shutdown"]
    fn posix_shutdown(fd: i32, how: i32) -> i32;
    #[link_name = "ioctl"]
    fn posix_ioctl(fd: i32, req: u64, ...) -> i32;
    #[link_name = "poll"]
    fn posix_poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    #[link_name = "__errno_location"]
    fn errno_location() -> *mut i32;
    #[link_name = "getaddrinfo"]
    fn posix_getaddrinfo(
        node: *const u8,
        service: *const u8,
        hints: *const LinuxAddrInfo,
        res: *mut *mut LinuxAddrInfo,
    ) -> i32;
    #[link_name = "freeaddrinfo"]
    fn posix_freeaddrinfo(res: *mut LinuxAddrInfo);
    #[link_name = "getifaddrs"]
    fn posix_getifaddrs(ifap: *mut *mut LinuxIfAddrs) -> i32;
    #[link_name = "freeifaddrs"]
    fn posix_freeifaddrs(ifa: *mut LinuxIfAddrs);
}

#[repr(C)]
struct LinuxIfAddrs {
    ifa_next: *mut LinuxIfAddrs,
    ifa_name: *const u8,
    ifa_flags: u32,
    _pad: u32,
    ifa_addr: *const u8,
    ifa_netmask: *const u8,
    ifa_ifu: *const u8,
    ifa_data: *mut c_void,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct WinFdSet {
    fd_count: u32,
    _pad: u32,
    fd_array: [u64; 64],
}

#[repr(C)]
struct WinTimeVal {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
struct WsaBuf {
    len: u32,
    _pad: u32,
    buf: *mut u8,
}

fn posix_errno_to_wsa(err: i32) -> i32 {
    match err {
        0 => 0,
        9 => 10038,        // EBADF -> WSAENOTSOCK
        11 | 115 => 10035, // EAGAIN / EWOULDBLOCK / EINPROGRESS -> WSAEWOULDBLOCK
        22 => 10022,       // EINVAL -> WSAEINVAL
        32 => 10054,       // EPIPE -> WSAECONNRESET
        98 => 10048,       // EADDRINUSE -> WSAEADDRINUSE
        99 => 10049,       // EADDRNOTAVAIL -> WSAEADDRNOTAVAIL
        101 => 10051,      // ENETUNREACH
        103 => 10053,      // ECONNABORTED
        104 => 10054,      // ECONNRESET
        106 => 10056,      // EISCONN
        107 => 10057,      // ENOTCONN
        110 => 10060,      // ETIMEDOUT
        111 => 10061,      // ECONNREFUSED
        113 => 10065,      // EHOSTUNREACH
        114 => 10037,      // EALREADY
        _ => 10050,
    }
}

#[repr(C)]
struct LinuxAddrInfo {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    _pad: u32,
    ai_addr: *mut u8,
    ai_canonname: *mut u8,
    ai_next: *mut LinuxAddrInfo,
}

#[repr(C)]
struct WinAddrInfoA {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: usize,
    ai_canonname: *mut u8,
    ai_addr: *mut u8,
    ai_next: *mut WinAddrInfoA,
}

#[repr(C)]
struct WinAddrInfoExW {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: usize,
    ai_canonname: *mut u16,
    ai_addr: *mut u8,
    ai_blob: *mut c_void,
    ai_bloblen: usize,
    ai_provider: *mut c_void,
    ai_next: *mut WinAddrInfoExW,
}

const FIONBIO: u64 = 0x5421;

unsafe extern "win64" fn ws2_wsa_startup(version_requested: u16, wsa_data: *mut u8) -> i32 {
    if !wsa_data.is_null() {
        unsafe {
            core::ptr::write_bytes(wsa_data, 0, 408);
            let ver = version_requested.to_le_bytes();
            *wsa_data = ver[0];
            *wsa_data.add(1) = ver[1];
            *wsa_data.add(2) = 2;
            *wsa_data.add(3) = 2;
            // On _WIN64, WSADATA puts iMaxSockets (+0x04) and iMaxUdpDg (+0x06) before
            // lpVendorInfo (+0x08), szDescription (+0x10), and szSystemStatus (+0x111).
            // Windows ws2_32 fills these for Winsock 1.x callers (e.g. kerberos.dll checks
            // iMaxSockets >= 1 after WSAStartup(0x0101)).
            if (version_requested & 0xFF) < 2 {
                core::ptr::write_unaligned(wsa_data.add(4) as *mut u16, 32767);
                core::ptr::write_unaligned(wsa_data.add(6) as *mut u16, 65467);
            }
            let desc = b"WinSock 2.0";
            core::ptr::copy_nonoverlapping(desc.as_ptr(), wsa_data.add(0x10), desc.len());
            let stat = b"Running";
            core::ptr::copy_nonoverlapping(stat.as_ptr(), wsa_data.add(0x111), stat.len());
        }
    }
    0
}

extern "win64" fn ws2_wsa_cleanup() -> i32 {
    0
}

extern "win64" fn ws2_wsa_get_last_error() -> i32 {
    let e = get_wsa_err();
    if ws2_trace_on() {
        let _g = SudGuard::enter();
        eprintln!("[gbexec-ws2] WSAGetLastError() -> {e}");
    }
    e
}

extern "win64" fn ws2_wsa_set_last_error(err: i32) {
    set_wsa_err(err);
}

extern "win64" fn ws2_socket(af: i32, ty: i32, proto: i32) -> u64 {
    let _g = SudGuard::enter();
    let linux_af = match af {
        2 => 2,   // AF_INET
        23 => 10, // AF_INET6
        other => other,
    };
    let fd = unsafe { posix_socket(linux_af, ty, proto) };
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] socket(af={af}, ty={ty}, proto={proto}) -> {fd}");
    }
    if fd < 0 {
        set_wsa_err(10047);
        u64::MAX
    } else {
        fd as u64
    }
}

extern "win64" fn ws2_closesocket(s: u64) -> i32 {
    let _g = SudGuard::enter();
    let fd = s as i32;
    cancel_socket_io(fd, None);
    if let Ok(mut g) = wsa_watches().lock() {
        g.remove(&fd);
    }
    unsafe { posix_close(fd) }
}

unsafe extern "win64" fn ws2_bind(s: u64, name: *const c_void, namelen: i32) -> i32 {
    let _g = SudGuard::enter();
    let mut tmp = [0u8; 128];
    let n = (namelen.max(0) as usize).min(tmp.len());
    if !name.is_null() && n >= 2 {
        unsafe { core::ptr::copy_nonoverlapping(name as *const u8, tmp.as_mut_ptr(), n) };
        let fam = u16::from_le_bytes([tmp[0], tmp[1]]);
        if fam == 23 {
            let lf = 10u16.to_le_bytes();
            tmp[0] = lf[0];
            tmp[1] = lf[1];
        }
    }
    let rc = unsafe { posix_bind(s as i32, tmp.as_ptr() as *const c_void, n as u32) };
    if rc < 0 {
        let err = unsafe { *errno_location() };
        set_wsa_err(posix_errno_to_wsa(err));
    }
    rc
}

unsafe extern "win64" fn ws2_connect(s: u64, name: *const c_void, namelen: i32) -> i32 {
    let _g = SudGuard::enter();
    let mut tmp = [0u8; 128];
    let n = (namelen.max(0) as usize).min(tmp.len());
    if !name.is_null() && n >= 2 {
        unsafe { core::ptr::copy_nonoverlapping(name as *const u8, tmp.as_mut_ptr(), n) };
        let fam = u16::from_le_bytes([tmp[0], tmp[1]]);
        if fam == 23 {
            let lf = 10u16.to_le_bytes();
            tmp[0] = lf[0];
            tmp[1] = lf[1];
        }
    }
    const SYS_CONNECT: i64 = 42;
    let rc = unsafe { crate::runtime::syscall(SYS_CONNECT, s as i32, tmp.as_ptr(), n as u32) };
    if let Ok(mut g) = wsa_watches().lock()
        && let Some(w) = g.get_mut(&(s as i32))
    {
        w.connect_called = true;
        w.fired &= !0x10;
    }
    let tid = unsafe { crate::runtime::syscall(186) };
    if rc < 0 {
        let err = unsafe { *errno_location() };
        let wsa = posix_errno_to_wsa(err);
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || ws2_trace_on() {
            eprintln!("[gbexec-ws2] connect(tid={tid}, fd={s}) -> -1 errno={err} wsa={wsa}");
        }
        set_wsa_err(wsa);
        -1
    } else {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 || ws2_trace_on() {
            eprintln!("[gbexec-ws2] connect(tid={tid}, fd={s}) -> OK");
        }
        set_wsa_err(0);
        0
    }
}

unsafe extern "win64" fn ws2_connect_ex(
    s: u64,
    name: *const c_void,
    namelen: i32,
    send_buf: *const c_void,
    send_len: u32,
    bytes_sent: *mut u32,
    ovl: *mut WinOverlapped,
) -> i32 {
    let _g = SudGuard::enter();
    let rc = unsafe { ws2_connect(s, name, namelen) };
    if rc == 0 {
        let mut sent = 0u32;
        if !send_buf.is_null() && send_len > 0 {
            let n = unsafe { posix_send(s as i32, send_buf, send_len as usize, 0) };
            if n > 0 {
                sent = n as u32;
            }
        }
        if !bytes_sent.is_null() {
            unsafe { *bytes_sent = sent };
        }
        if !ovl.is_null() {
            unsafe {
                (*ovl).internal = 0;
                (*ovl).internal_high = sent as usize;
                let ev = (*ovl).h_event;
                if (ev & !1) != 0 {
                    crate::nt_syscalls::set_event(ev & !1);
                }
                if (ev & 1) == 0 {
                    crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, sent as usize, true);
                }
            }
        }
        return 1;
    }
    if get_wsa_err() == 10035 && !ovl.is_null() {
        // WSAEWOULDBLOCK on ConnectEx -> complete asynchronously via IOCP/event
        unsafe {
            (*ovl).internal = 0x103; // STATUS_PENDING
            (*ovl).internal_high = 0;
            let ev = (*ovl).h_event & !1;
            if ev != 0 {
                crate::nt_syscalls::reset_event(ev);
            }
        }
        let dup_fd = unsafe { crate::runtime::syscall(SYS_DUP, s as i32) as i32 };
        let ovl_addr = ovl as usize;
        let sb_addr = send_buf as usize;
        if dup_fd >= 0 {
            let guard = PendingSocketOpGuard::register(s as i32, ovl_addr);
            let _ = std::thread::Builder::new()
                .name("gb-wsa-connex".into())
                .spawn(move || {
                    let wait_res = match &guard {
                        Some(g) => g.wait_ready(dup_fd, 0x0004), // POLLOUT
                        None => {
                            let mut pfd = PollFd {
                                fd: dup_fd,
                                events: 0x0004,
                                revents: 0,
                            };
                            let _ = unsafe { posix_poll(&mut pfd, 1, -1) };
                            Ok(pfd.revents)
                        }
                    };
                    let (status, sent) = if wait_res.is_err() {
                        (NT_STATUS_CANCELLED, 0usize)
                    } else {
                        let mut lerr: i32 = 0;
                        let mut llen: u32 = 4;
                        let _ = unsafe {
                            posix_getsockopt(
                                dup_fd,
                                1,
                                4,
                                (&mut lerr as *mut i32) as *mut c_void,
                                &mut llen,
                            )
                        };
                        if lerr == 0 {
                            let mut sent = 0usize;
                            if sb_addr != 0 && send_len > 0 {
                                let n = unsafe {
                                    posix_send(
                                        dup_fd,
                                        sb_addr as *const c_void,
                                        send_len as usize,
                                        0x4000,
                                    )
                                };
                                if n > 0 {
                                    sent = n as usize;
                                }
                            }
                            (0i32, sent)
                        } else {
                            (posix_errno_to_nt_socket_status(lerr), 0usize)
                        }
                    };
                    drop(guard);
                    unsafe { crate::runtime::syscall(SYS_CLOSE, dup_fd) };
                    complete_overlapped_socket_op(s, ovl_addr, status, sent);
                });
        }
        set_wsa_err(997); // WSA_IO_PENDING
        return 0;
    }
    0
}

fn fill_acceptex_addrs(
    accept_fd: i32,
    out_buf: *mut u8,
    recv_len: usize,
    local_len: usize,
    remote_len: usize,
) {
    if out_buf.is_null() {
        return;
    }
    let fix_fam = |buf: &mut [u8]| {
        if buf.len() >= 2 && u16::from_le_bytes([buf[0], buf[1]]) == 10 {
            let wf = 23u16.to_le_bytes();
            buf[0] = wf[0];
            buf[1] = wf[1];
        }
    };
    if local_len >= 16 {
        let mut lbuf = [0u8; 128];
        let mut llen = lbuf.len().min(local_len) as u32;
        if unsafe { posix_getsockname(accept_fd, lbuf.as_mut_ptr() as *mut c_void, &mut llen) } == 0
        {
            fix_fam(&mut lbuf);
            let copy_n = (llen as usize).min(local_len);
            unsafe {
                core::ptr::write_bytes(out_buf.add(recv_len), 0, local_len);
                core::ptr::copy_nonoverlapping(lbuf.as_ptr(), out_buf.add(recv_len), copy_n);
            }
        }
    }
    if remote_len >= 16 {
        let mut rbuf = [0u8; 128];
        let mut rlen = rbuf.len().min(remote_len) as u32;
        if unsafe { posix_getpeername(accept_fd, rbuf.as_mut_ptr() as *mut c_void, &mut rlen) } == 0
        {
            fix_fam(&mut rbuf);
            let copy_n = (rlen as usize).min(remote_len);
            unsafe {
                core::ptr::write_bytes(out_buf.add(recv_len + local_len), 0, remote_len);
                core::ptr::copy_nonoverlapping(
                    rbuf.as_ptr(),
                    out_buf.add(recv_len + local_len),
                    copy_n,
                );
            }
        }
    }
}

unsafe extern "win64" fn ws2_accept_ex(
    listen_sock: u64,
    accept_sock: u64,
    out_buf: *mut u8,
    recv_len: u32,
    local_len: u32,
    remote_len: u32,
    bytes_recvd: *mut u32,
    ovl: *mut WinOverlapped,
) -> i32 {
    let _g = SudGuard::enter();
    const MSG_DONTWAIT: i32 = 0x40;

    if ovl.is_null() {
        set_wsa_err(10022);
        return 0;
    }

    // Check if an incoming connection is already queued on listen_sock
    let mut pfd = PollFd {
        fd: listen_sock as i32,
        events: 0x0001, // POLLIN
        revents: 0,
    };
    let ready = unsafe { posix_poll(&mut pfd, 1, 0) };
    if ready > 0 && (pfd.revents & 0x0001) != 0 {
        let accepted = unsafe {
            posix_accept(
                listen_sock as i32,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if accepted >= 0 {
            unsafe {
                crate::runtime::syscall(SYS_DUP2, accepted, accept_sock as i32);
                crate::runtime::syscall(SYS_CLOSE, accepted);
            }
            let mut got = 0usize;
            if recv_len > 0 && !out_buf.is_null() {
                let n = unsafe {
                    posix_recv(
                        accept_sock as i32,
                        out_buf as *mut c_void,
                        recv_len as usize,
                        MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    got = n as usize;
                }
            }
            fill_acceptex_addrs(
                accept_sock as i32,
                out_buf,
                recv_len as usize,
                local_len as usize,
                remote_len as usize,
            );
            if !bytes_recvd.is_null() {
                unsafe { *bytes_recvd = got as u32 };
            }
            unsafe {
                (*ovl).internal = 0;
                (*ovl).internal_high = got;
                let ev = (*ovl).h_event;
                if (ev & !1) != 0 {
                    crate::nt_syscalls::set_event(ev & !1);
                }
                if (ev & 1) == 0 {
                    crate::nt_syscalls::post_socket_iocp(listen_sock, ovl as u64, 0, got, true);
                }
            }
            return 1;
        }
    }

    // Async pending AcceptEx: wait in background thread and post to listen_sock's IOCP
    unsafe {
        (*ovl).internal = 0x103; // STATUS_PENDING
        (*ovl).internal_high = 0;
        let ev = (*ovl).h_event & !1;
        if ev != 0 {
            crate::nt_syscalls::reset_event(ev);
        }
    }
    let dup_listen = unsafe { crate::runtime::syscall(SYS_DUP, listen_sock as i32) as i32 };
    if dup_listen < 0 {
        set_wsa_err(10038);
        return 0;
    }
    let out_addr = out_buf as usize;
    let ovl_addr = ovl as usize;
    let guard = PendingSocketOpGuard::register(listen_sock as i32, ovl_addr);
    let _ = std::thread::Builder::new()
        .name("gb-wsa-acceptex".into())
        .spawn(move || {
            let mut accepted = -1i32;
            loop {
                let wait_res = match &guard {
                    Some(g) => g.wait_ready(dup_listen, 0x0001),
                    None => {
                        let mut lp = PollFd {
                            fd: dup_listen,
                            events: 0x0001,
                            revents: 0,
                        };
                        let _ = unsafe { posix_poll(&mut lp, 1, -1) };
                        Ok(lp.revents)
                    }
                };
                let Ok(revents) = wait_res else {
                    break;
                };
                if (revents & (0x0020 | 0x0008 | 0x0010)) != 0 {
                    break;
                }
                if (revents & 0x0001) != 0 {
                    accepted = unsafe {
                        posix_accept(dup_listen, core::ptr::null_mut(), core::ptr::null_mut())
                    };
                    if accepted >= 0 {
                        break;
                    }
                    let err = unsafe { *errno_location() };
                    if err != 11 && err != 4 {
                        break;
                    }
                }
            }
            unsafe { crate::runtime::syscall(SYS_CLOSE, dup_listen) };
            let (status, got) = if accepted >= 0 {
                unsafe {
                    crate::runtime::syscall(SYS_DUP2, accepted, accept_sock as i32);
                    crate::runtime::syscall(SYS_CLOSE, accepted);
                }
                let mut nbytes = 0usize;
                let mut cancelled = false;
                if recv_len > 0 && out_addr != 0 {
                    loop {
                        let w = match &guard {
                            Some(g) => g.wait_ready(accept_sock as i32, 0x0001),
                            None => {
                                let mut rp = PollFd {
                                    fd: accept_sock as i32,
                                    events: 0x0001,
                                    revents: 0,
                                };
                                let _ = unsafe { posix_poll(&mut rp, 1, -1) };
                                Ok(rp.revents)
                            }
                        };
                        if w.is_err() {
                            cancelled = true;
                            break;
                        }
                        let n = unsafe {
                            posix_recv(
                                accept_sock as i32,
                                out_addr as *mut c_void,
                                recv_len as usize,
                                MSG_DONTWAIT,
                            )
                        };
                        if n >= 0 {
                            nbytes = n as usize;
                            break;
                        }
                        let err = unsafe { *errno_location() };
                        if err == 11 || err == 4 {
                            continue;
                        }
                        break;
                    }
                }
                if cancelled {
                    (NT_STATUS_CANCELLED, 0usize)
                } else {
                    fill_acceptex_addrs(
                        accept_sock as i32,
                        out_addr as *mut u8,
                        recv_len as usize,
                        local_len as usize,
                        remote_len as usize,
                    );
                    (0i32, nbytes)
                }
            } else {
                (NT_STATUS_CANCELLED, 0usize)
            };
            drop(guard);
            complete_overlapped_socket_op(listen_sock, ovl_addr, status, got);
        });
    set_wsa_err(997); // WSA_IO_PENDING
    0
}

unsafe extern "win64" fn ws2_get_accept_ex_sockaddrs(
    out_buf: *mut u8,
    recv_len: u32,
    local_len: u32,
    _remote_len: u32,
    local_sa: *mut *mut u8,
    local_sa_len: *mut i32,
    remote_sa: *mut *mut u8,
    remote_sa_len: *mut i32,
) {
    if out_buf.is_null() {
        return;
    }
    let lptr = unsafe { out_buf.add(recv_len as usize) };
    let rptr = unsafe { out_buf.add(recv_len as usize + local_len as usize) };
    let sa_sz = |p: *const u8| -> i32 {
        let fam = unsafe { u16::from_le_bytes([*p, *p.add(1)]) };
        if fam == 23 { 28 } else { 16 }
    };
    if !local_sa.is_null() {
        unsafe { *local_sa = lptr };
    }
    if !local_sa_len.is_null() {
        unsafe { *local_sa_len = sa_sz(lptr) };
    }
    if !remote_sa.is_null() {
        unsafe { *remote_sa = rptr };
    }
    if !remote_sa_len.is_null() {
        unsafe { *remote_sa_len = sa_sz(rptr) };
    }
}

unsafe extern "win64" fn ws2_disconnect_ex(
    s: u64,
    ovl: *mut WinOverlapped,
    _flags: u32,
    _reserved: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let _ = unsafe { posix_shutdown(s as i32, 2) };
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = 0;
            let ev = (*ovl).h_event;
            if (ev & !1) != 0 {
                crate::nt_syscalls::set_event(ev & !1);
            }
            if (ev & 1) == 0 {
                crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, 0, true);
            }
        }
    }
    1
}

extern "win64" fn ws2_ext_stub(a0: u64, a1: u64, _a2: u64, _a3: u64) -> i32 {
    if ws2_trace_on() {
        let _g = SudGuard::enter();
        eprintln!("[gbexec-ws2] ws2_ext_stub(a0={a0:#x}, a1={a1:#x})");
    }
    set_wsa_err(10057);
    0
}

unsafe extern "win64" fn ws2_wsa_ioctl(
    s: u64,
    code: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    bytes_ret: *mut u32,
    _ovl: *mut c_void,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] WSAIoctl(s={s}, code=0x{code:08x}, in_len={in_len}, out_len={out_len})"
        );
    }
    // FIONREAD (0x4004667F)
    if code == 0x4004_667F && !out_buf.is_null() && out_len >= 4 {
        let mut avail: i32 = 0;
        let rc = unsafe { posix_ioctl(s as i32, 0x541B, &mut avail as *mut i32) };
        if rc == 0 {
            unsafe {
                *(out_buf as *mut u32) = avail.max(0) as u32;
                if !bytes_ret.is_null() {
                    *bytes_ret = 4;
                }
            }
            return 0;
        }
    }
    // SIO_GET_EXTENSION_FUNCTION_POINTER (0xC8000006)
    if code == 0xC800_0006 && !out_buf.is_null() && out_len >= 8 {
        const WSAID_ACCEPTEX: [u8; 16] = [
            0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
            0xa1, 0x92,
        ];
        const WSAID_GETACCEPTEXSOCKADDRS: [u8; 16] = [
            0xf2, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
            0xa1, 0x92,
        ];
        const WSAID_CONNECTEX: [u8; 16] = [
            0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74,
            0x06, 0x3e,
        ];
        const WSAID_DISCONNECTEX: [u8; 16] = [
            0x11, 0x2e, 0xda, 0x7f, 0x30, 0x86, 0x6f, 0x43, 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee,
            0xc1, 0x57,
        ];
        const WSAID_WSARECVMSG: [u8; 16] = [
            0xc8, 0xd7, 0x89, 0xf6, 0x1f, 0x6f, 0x6b, 0x43, 0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51,
            0xc3, 0x22,
        ];
        const WSAID_WSASENDMSG: [u8; 16] = [
            0x12, 0xe7, 0x41, 0xa4, 0x4f, 0x75, 0xca, 0x43, 0x84, 0xa7, 0x0d, 0x44, 0x4d, 0x56,
            0x2d, 0x9e,
        ];
        let fn_ptr = if !in_buf.is_null() && in_len >= 16 {
            let guid = unsafe { core::slice::from_raw_parts(in_buf as *const u8, 16) };
            if guid == WSAID_ACCEPTEX {
                ws2_accept_ex as *const () as usize as u64
            } else if guid == WSAID_GETACCEPTEXSOCKADDRS {
                ws2_get_accept_ex_sockaddrs as *const () as usize as u64
            } else if guid == WSAID_CONNECTEX {
                ws2_connect_ex as *const () as usize as u64
            } else if guid == WSAID_DISCONNECTEX {
                ws2_disconnect_ex as *const () as usize as u64
            } else if guid == WSAID_WSARECVMSG {
                ws2_wsa_recv_msg as *const () as usize as u64
            } else if guid == WSAID_WSASENDMSG {
                ws2_wsa_send_msg as *const () as usize as u64
            } else {
                ws2_ext_stub as *const () as usize as u64
            }
        } else {
            ws2_ext_stub as *const () as usize as u64
        };
        unsafe {
            *(out_buf as *mut u64) = fn_ptr;
            if !bytes_ret.is_null() {
                *bytes_ret = 8;
            }
        }
        return 0;
    }
    // SIO_GET_INTERFACE_LIST (0x4004747F): array of INTERFACE_INFO (76 bytes each)
    if code == 0x4004_747F && !out_buf.is_null() {
        const IFINFO_SZ: usize = 76; // u32 iiFlags + 3 * sockaddr_gen (24 bytes each)
        let adapters = collect_linux_adapters(2);
        let mut count = 0usize;
        for a in &adapters {
            for (af, sa, _) in &a.addrs {
                if *af == 2 && sa.len() >= 16 && (count + 1) * IFINFO_SZ <= out_len as usize {
                    let p = unsafe { (out_buf as *mut u8).add(count * IFINFO_SZ) };
                    unsafe { core::ptr::write_bytes(p, 0, IFINFO_SZ) };
                    let mut flags: u32 = 0;
                    if a.is_up {
                        flags |= 0x01; // IFF_UP
                    }
                    if a.is_loopback {
                        flags |= 0x04; // IFF_LOOPBACK
                    } else {
                        flags |= 0x02 | 0x10; // IFF_BROADCAST | IFF_MULTICAST
                    }
                    unsafe {
                        core::ptr::copy_nonoverlapping(flags.to_le_bytes().as_ptr(), p, 4);
                        core::ptr::copy_nonoverlapping(sa.as_ptr(), p.add(4), 16); // iiAddress
                        let bcast = if a.is_loopback {
                            make_sockaddr_in([127, 255, 255, 255])
                        } else {
                            make_sockaddr_in([sa[4], sa[5], sa[6], 255])
                        };
                        core::ptr::copy_nonoverlapping(bcast.as_ptr(), p.add(28), 16); // iiBroadcastAddress
                        let mask = if a.is_loopback {
                            make_sockaddr_in([255, 0, 0, 0])
                        } else {
                            make_sockaddr_in([255, 255, 255, 0])
                        };
                        core::ptr::copy_nonoverlapping(mask.as_ptr(), p.add(52), 16); // iiNetmask
                    }
                    count += 1;
                }
            }
        }
        if !bytes_ret.is_null() {
            unsafe { *bytes_ret = (count * IFINFO_SZ) as u32 };
        }
        return 0;
    }
    // SIO_ADDRESS_LIST_QUERY (0x48000016): SOCKET_ADDRESS_LIST
    if code == 0x4800_0016 {
        let adapters = collect_linux_adapters(2);
        let mut addrs: Vec<Vec<u8>> = Vec::new();
        for a in &adapters {
            if !a.is_loopback && a.is_up {
                for (af, sa, _) in &a.addrs {
                    if *af == 2 && sa.len() >= 16 {
                        addrs.push(sa.clone());
                    }
                }
            }
        }
        let header_sz = 8 + addrs.len() * 16; // INT iAddressCount + 4 pad + SOCKET_ADDRESS[N] (16B each)
        let need = header_sz + addrs.len() * 16;
        if !bytes_ret.is_null() {
            unsafe { *bytes_ret = need as u32 };
        }
        if out_buf.is_null() || (out_len as usize) < need {
            set_wsa_err(10014); // WSAEFAULT
            return -1;
        }
        let out_p = out_buf as *mut u8;
        unsafe {
            core::ptr::write_bytes(out_p, 0, need);
            *(out_p as *mut i32) = addrs.len() as i32;
            for (i, sa) in addrs.iter().enumerate() {
                let sa_off = header_sz + i * 16;
                core::ptr::copy_nonoverlapping(sa.as_ptr(), out_p.add(sa_off), 16);
                let sa_ptr = out_p.add(sa_off) as u64;
                let ent = out_p.add(8 + i * 16);
                core::ptr::copy_nonoverlapping(sa_ptr.to_le_bytes().as_ptr(), ent, 8);
                core::ptr::copy_nonoverlapping(16i32.to_le_bytes().as_ptr(), ent.add(8), 4);
            }
        }
        return 0;
    }
    // SIO_ROUTING_INTERFACE_QUERY (0xC8000014)
    if code == 0xC800_0014 && !out_buf.is_null() && out_len >= 16 {
        let adapters = collect_linux_adapters(2);
        let sa = adapters
            .iter()
            .find(|a| !a.is_loopback && a.is_up)
            .and_then(|a| a.addrs.iter().find(|(af, _, _)| *af == 2))
            .map(|(_, s, _)| s.clone())
            .unwrap_or_else(|| make_sockaddr_in([127, 0, 0, 1]).to_vec());
        let n = sa.len().min(out_len as usize);
        unsafe { core::ptr::copy_nonoverlapping(sa.as_ptr(), out_buf as *mut u8, n) };
        if !bytes_ret.is_null() {
            unsafe { *bytes_ret = n as u32 };
        }
        return 0;
    }
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] WSAIoctl(s={s}, code=0x{code:08x}, in_len={in_len}, out_len={out_len}) -> 0"
        );
    }
    if !bytes_ret.is_null() {
        unsafe { *bytes_ret = 0 };
    }
    0
}

extern "win64" fn ws2_wsa_socket_w(
    af: i32,
    ty: i32,
    proto: i32,
    _info: *mut c_void,
    _group: u32,
    _flags: u32,
) -> u64 {
    ws2_socket(af, ty, proto)
}

unsafe extern "win64" fn ws2_wsa_send(
    s: u64,
    bufs: *const WsaBuf,
    cnt: u32,
    sent_out: *mut u32,
    flags: u32,
    ovl: *mut WinOverlapped,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        return 0;
    }
    const MSG_DONTWAIT: i32 = 0x40;
    const MSG_NOSIGNAL: i32 = 0x4000;
    let mut total = 0u32;
    let send_flags = (flags as i32) | MSG_NOSIGNAL | if !ovl.is_null() { MSG_DONTWAIT } else { 0 };
    let mut pending_start_idx: Option<usize> = None;
    for i in 0..(cnt.min(16) as usize) {
        let b = unsafe { &*bufs.add(i) };
        if b.buf.is_null() || b.len == 0 {
            continue;
        }
        let n = unsafe { posix_send(s as i32, b.buf as *const c_void, b.len as usize, send_flags) };
        if n < 0 {
            let err = unsafe { *errno_location() };
            if err == 11 {
                if let Ok(mut g) = wsa_watches().lock()
                    && let Some(w) = g.get_mut(&(s as i32))
                {
                    w.fired &= !0x02; // re-arm FD_WRITE
                }
                if total == 0 && !ovl.is_null() {
                    pending_start_idx = Some(i);
                    break;
                }
            }
            set_wsa_err(posix_errno_to_wsa(err));
            if total > 0 {
                break;
            }
            return -1;
        }
        total = total.saturating_add(n as u32);
    }
    if let Some(start_idx) = pending_start_idx {
        // Async OVERLAPPED WSASend: flatten remaining buffers and wait indefinitely (cancellable)
        let mut data = Vec::new();
        for i in start_idx..(cnt.min(64) as usize) {
            let b = unsafe { &*bufs.add(i) };
            if !b.buf.is_null() && b.len > 0 {
                data.extend_from_slice(unsafe {
                    core::slice::from_raw_parts(b.buf, b.len as usize)
                });
            }
        }
        unsafe {
            (*ovl).internal = 0x103; // STATUS_PENDING
            (*ovl).internal_high = 0;
            let ev = (*ovl).h_event & !1;
            if ev != 0 {
                crate::nt_syscalls::reset_event(ev);
            }
        }
        let dup_fd = unsafe { crate::runtime::syscall(SYS_DUP, s as i32) as i32 };
        let ovl_addr = ovl as usize;
        if dup_fd >= 0 {
            let guard = PendingSocketOpGuard::register(s as i32, ovl_addr);
            let _ = std::thread::Builder::new()
                .name("gb-wsa-send".into())
                .spawn(move || {
                    let (status, bytes) = loop {
                        let wait_res = match &guard {
                            Some(g) => g.wait_ready(dup_fd, 0x0004), // POLLOUT
                            None => {
                                let mut pfd = PollFd {
                                    fd: dup_fd,
                                    events: 0x0004,
                                    revents: 0,
                                };
                                let _ = unsafe { posix_poll(&mut pfd, 1, -1) };
                                Ok(pfd.revents)
                            }
                        };
                        if wait_res.is_err() {
                            break (NT_STATUS_CANCELLED, 0usize);
                        }
                        let n = unsafe {
                            posix_send(
                                dup_fd,
                                data.as_ptr() as *const c_void,
                                data.len(),
                                MSG_NOSIGNAL | MSG_DONTWAIT,
                            )
                        };
                        if n >= 0 {
                            break (0i32, n as usize);
                        }
                        let err = unsafe { *errno_location() };
                        if err == 11 || err == 4 {
                            continue;
                        }
                        break (posix_errno_to_nt_socket_status(err), 0usize);
                    };
                    drop(guard);
                    unsafe { crate::runtime::syscall(SYS_CLOSE, dup_fd) };
                    complete_overlapped_socket_op(s, ovl_addr, status, bytes);
                });
        }
        set_wsa_err(997); // WSA_IO_PENDING
        return -1;
    }
    if !sent_out.is_null() {
        unsafe { *sent_out = total };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = total as usize;
            let ev = (*ovl).h_event;
            if (ev & !1) != 0 {
                crate::nt_syscalls::set_event(ev & !1);
            }
            if (ev & 1) == 0 {
                crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, total as usize, true);
            }
        }
    }
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] WSASend(fd={s}, cnt={cnt}) -> {total}");
    }
    0
}

unsafe extern "win64" fn ws2_wsa_recv(
    s: u64,
    bufs: *const WsaBuf,
    cnt: u32,
    recvd_out: *mut u32,
    _flags: *mut u32,
    ovl: *mut WinOverlapped,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        if !recvd_out.is_null() {
            unsafe { *recvd_out = 0 };
        }
        return 0;
    }
    let mut slices: Vec<(usize, usize)> = Vec::new();
    let mut total_cap = 0usize;
    for i in 0..(cnt.min(64) as usize) {
        let b = unsafe { &*bufs.add(i) };
        if !b.buf.is_null() && b.len > 0 {
            slices.push((b.buf as usize, b.len as usize));
            total_cap = total_cap.saturating_add(b.len as usize);
        }
    }
    if slices.is_empty() || total_cap == 0 {
        if !recvd_out.is_null() {
            unsafe { *recvd_out = 0 };
        }
        return 0;
    }
    let recv_into_slices = |fd: i32, rflags: i32, sl: &[(usize, usize)], cap: usize| -> isize {
        if sl.len() == 1 {
            unsafe { posix_recv(fd, sl[0].0 as *mut c_void, sl[0].1, rflags) }
        } else {
            let mut tmp = vec![0u8; cap];
            let n = unsafe { posix_recv(fd, tmp.as_mut_ptr() as *mut c_void, cap, rflags) };
            if n > 0 {
                let mut rem = n as usize;
                let mut off = 0usize;
                for &(addr, len) in sl {
                    if rem == 0 {
                        break;
                    }
                    let take = rem.min(len);
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            tmp.as_ptr().add(off),
                            addr as *mut u8,
                            take,
                        );
                    }
                    off += take;
                    rem -= take;
                }
            }
            n
        }
    };
    const MSG_DONTWAIT: i32 = 0x40;
    let rflags = if !ovl.is_null() { MSG_DONTWAIT } else { 0 };
    let n = recv_into_slices(s as i32, rflags, &slices, total_cap);
    if n < 0 {
        let err = unsafe { *errno_location() };
        if err == 11 {
            if let Ok(mut g) = wsa_watches().lock()
                && let Some(w) = g.get_mut(&(s as i32))
            {
                w.fired &= !0x01; // re-arm FD_READ
            }
            if !ovl.is_null() {
                // Async OVERLAPPED WSARecv: wait indefinitely (cancellable on closesocket/CancelIoEx)
                unsafe {
                    (*ovl).internal = 0x103; // STATUS_PENDING
                    (*ovl).internal_high = 0;
                    let ev = (*ovl).h_event & !1;
                    if ev != 0 {
                        crate::nt_syscalls::reset_event(ev);
                    }
                }
                let dup_fd = unsafe { crate::runtime::syscall(SYS_DUP, s as i32) as i32 };
                let ovl_addr = ovl as usize;
                if dup_fd >= 0 {
                    let guard = PendingSocketOpGuard::register(s as i32, ovl_addr);
                    let _ = std::thread::Builder::new()
                        .name("gb-wsa-recv".into())
                        .spawn(move || {
                            let (status, bytes) = loop {
                                let wait_res = match &guard {
                                    Some(g) => g.wait_ready(dup_fd, 0x0001), // POLLIN
                                    None => {
                                        let mut pfd = PollFd {
                                            fd: dup_fd,
                                            events: 0x0001,
                                            revents: 0,
                                        };
                                        let _ = unsafe { posix_poll(&mut pfd, 1, -1) };
                                        Ok(pfd.revents)
                                    }
                                };
                                if wait_res.is_err() {
                                    break (NT_STATUS_CANCELLED, 0usize);
                                }
                                let got =
                                    recv_into_slices(dup_fd, MSG_DONTWAIT, &slices, total_cap);
                                if got >= 0 {
                                    break (0i32, got as usize);
                                }
                                let err = unsafe { *errno_location() };
                                if err == 11 || err == 4 {
                                    continue;
                                }
                                break (posix_errno_to_nt_socket_status(err), 0usize);
                            };
                            drop(guard);
                            unsafe { crate::runtime::syscall(SYS_CLOSE, dup_fd) };
                            complete_overlapped_socket_op(s, ovl_addr, status, bytes);
                        });
                }
                set_wsa_err(997); // WSA_IO_PENDING
                return -1;
            }
        }
        set_wsa_err(posix_errno_to_wsa(err));
        return -1;
    }
    if !recvd_out.is_null() {
        unsafe { *recvd_out = n as u32 };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = n as usize;
            let ev = (*ovl).h_event;
            if (ev & !1) != 0 {
                crate::nt_syscalls::set_event(ev & !1);
            }
            if (ev & 1) == 0 {
                crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, n as usize, true);
            }
        }
    }
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] WSARecv(fd={s}) -> {n}");
    }
    0
}

unsafe extern "win64" fn ws2_wsa_get_overlapped_result(
    _s: u64,
    ovl: *mut WinOverlapped,
    transfer: *mut u32,
    f_wait: i32,
    flags: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if ovl.is_null() {
        set_wsa_err(10022);
        return 0;
    }
    let mut internal = unsafe { core::ptr::read_volatile(&(*ovl).internal) };
    if internal == 0x103 {
        if f_wait == 0 {
            set_wsa_err(996); // WSA_IO_INCOMPLETE
            return 0;
        }
        let ev = unsafe { core::ptr::read_volatile(&(*ovl).h_event) } & !1;
        loop {
            internal = unsafe { core::ptr::read_volatile(&(*ovl).internal) };
            if internal != 0x103 {
                break;
            }
            if ev != 0 {
                let _ = crate::nt_syscalls::wait_multiple_events(&[ev], false, 50);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }
    let bytes = unsafe { core::ptr::read_volatile(&(*ovl).internal_high) };
    if !transfer.is_null() {
        unsafe { *transfer = bytes as u32 };
    }
    if !flags.is_null() {
        unsafe { *flags = 0 };
    }
    let st = internal as i32;
    if st < 0 {
        let wsa = if st == NT_STATUS_CANCELLED {
            995 // WSA_OPERATION_ABORTED
        } else if st == NT_STATUS_CONNECTION_REFUSED {
            10061 // WSAECONNREFUSED
        } else {
            10054 // WSAECONNRESET
        };
        set_wsa_err(wsa);
        0
    } else {
        1
    }
}

#[repr(C)]
struct WinPollFd {
    fd: u64,
    events: i16,
    revents: i16,
    _pad: i32,
}

unsafe extern "win64" fn ws2_wsa_poll(fds: *mut WinPollFd, nfds: u32, timeout: i32) -> i32 {
    let _g = SudGuard::enter();
    if fds.is_null() || nfds == 0 {
        return 0;
    }
    let n = (nfds as usize).min(256);
    let mut pfds = Vec::with_capacity(n);
    for i in 0..n {
        let wf = unsafe { &*fds.add(i) };
        let mut ev = 0i16;
        if (wf.events & 0x0300) != 0 {
            ev |= 0x0001; // POLLRDNORM/POLLRDBAND -> POLLIN
        }
        if (wf.events & 0x0010) != 0 {
            ev |= 0x0004; // POLLWRNORM -> POLLOUT
        }
        if (wf.events & 0x0400) != 0 {
            ev |= 0x0002; // POLLPRI
        }
        pfds.push(PollFd {
            fd: wf.fd as i32,
            events: ev,
            revents: 0,
        });
    }
    let rc = unsafe { posix_poll(pfds.as_mut_ptr(), pfds.len() as u64, timeout) };
    if rc < 0 {
        set_wsa_err(posix_errno_to_wsa(unsafe { *errno_location() }));
        return -1;
    }
    for (i, p) in pfds.iter().enumerate() {
        let mut rev = 0i16;
        if (p.revents & 0x0001) != 0 {
            rev |= 0x0100; // POLLRDNORM
        }
        if (p.revents & 0x0004) != 0 {
            rev |= 0x0010; // POLLWRNORM
        }
        if (p.revents & 0x0008) != 0 {
            rev |= 0x0001; // POLLERR
        }
        if (p.revents & 0x0010) != 0 {
            rev |= 0x0002; // POLLHUP
        }
        if (p.revents & 0x0020) != 0 {
            rev |= 0x0004; // POLLNVAL
        }
        unsafe { (*fds.add(i)).revents = rev };
    }
    rc
}

extern "win64" fn ws2_wsa_create_event() -> *mut c_void {
    let _g = SudGuard::enter();
    crate::nt_syscalls::create_manual_event() as usize as *mut c_void
}

extern "win64" fn ws2_wsa_close_event(h: u64) -> i32 {
    let _g = SudGuard::enter();
    i32::from(crate::nt_syscalls::close_event(h))
}

extern "win64" fn ws2_wsa_set_event(h: u64) -> i32 {
    let _g = SudGuard::enter();
    i32::from(crate::nt_syscalls::set_event(h))
}

extern "win64" fn ws2_wsa_reset_event(h: u64) -> i32 {
    let _g = SudGuard::enter();
    i32::from(crate::nt_syscalls::reset_event(h))
}

extern "win64" fn ws2_wsa_event_select(s: u64, h_event: u64, network_events: i32) -> i32 {
    let _g = SudGuard::enter();
    let fd = s as i32;
    let mut nb: i32 = 1;
    unsafe { posix_ioctl(fd, FIONBIO, &mut nb as *mut i32) };
    if h_event == 0 || network_events == 0 {
        if let Ok(mut g) = wsa_watches().lock() {
            g.remove(&fd);
        }
        return 0;
    }
    ensure_wsa_poll_thread();
    if let Ok(mut g) = wsa_watches().lock() {
        g.insert(
            fd,
            WsaWatch {
                event: h_event,
                mask: network_events,
                fired: 0,
                connect_called: false,
            },
        );
    }
    0
}

unsafe extern "win64" fn ws2_wsa_enum_network_events(
    s: u64,
    h_event: u64,
    out: *mut WinWsaNetworkEvents,
) -> i32 {
    let _g = SudGuard::enter();
    if h_event != 0 {
        crate::nt_syscalls::reset_event(h_event);
    }
    if out.is_null() {
        return 0;
    }
    unsafe {
        (*out).l_network_events = 0;
        (*out).i_error_code = [0; 10];
    }
    let fd = s as i32;
    let (mask, fired) = {
        let g = wsa_watches().lock().unwrap();
        g.get(&fd)
            .map(|w| (w.mask, w.fired))
            .unwrap_or((0x3F, 0x3F))
    };
    let mut pfd = PollFd {
        fd,
        events: 0x0001 | 0x0004 | 0x0002,
        revents: 0,
    };
    let _ = unsafe { posix_poll(&mut pfd, 1, 0) };
    let mut lerr: i32 = 0;
    let mut llen: u32 = 4;
    let _ =
        unsafe { posix_getsockopt(fd, 1, 4, (&mut lerr as *mut i32) as *mut c_void, &mut llen) };
    let wsa_err = if lerr == 0 {
        0
    } else {
        posix_errno_to_wsa(lerr)
    };
    let mut avail: i32 = 0;
    let _ = unsafe { posix_ioctl(fd, 0x541B, &mut avail as *mut i32) };

    let mut evs = 0i32;
    let mut clear_connect = false;
    if (mask & 0x10) != 0 && (pfd.revents & (0x0004 | 0x0008 | 0x0010)) != 0 {
        // FD_CONNECT (bit 4)
        evs |= 0x10;
        unsafe { (*out).i_error_code[4] = wsa_err };
        clear_connect = true;
    }
    if (mask & 0x08) != 0 && (pfd.revents & 0x0001) != 0 {
        // FD_ACCEPT (bit 3)
        evs |= 0x08;
    }
    if (mask & 0x01) != 0 && (pfd.revents & 0x0001) != 0 {
        if avail > 0 {
            evs |= 0x01; // FD_READ
        } else if (mask & 0x20) != 0 {
            evs |= 0x20; // FD_CLOSE (EOF)
            unsafe { (*out).i_error_code[5] = wsa_err };
        }
    }
    if (mask & 0x20) != 0 && (pfd.revents & (0x0010 | 0x0008)) != 0 {
        evs |= 0x20; // FD_CLOSE
        unsafe { (*out).i_error_code[5] = wsa_err };
    }
    if (mask & 0x02) != 0
        && (pfd.revents & 0x0004) != 0
        && ((fired & 0x02) != 0 || clear_connect)
        && wsa_err == 0
    {
        evs |= 0x02; // FD_WRITE
    }
    unsafe { (*out).l_network_events = evs };

    if let Ok(mut g) = wsa_watches().lock()
        && let Some(w) = g.get_mut(&fd)
    {
        if clear_connect {
            w.mask &= !0x10;
            w.fired &= !0x10;
        }
        w.fired &= !(0x01 | 0x08 | 0x20);
    }
    0
}

unsafe extern "win64" fn ws2_wsa_wait_for_multiple_events(
    count: u32,
    events: *const u64,
    wait_all: i32,
    timeout: u32,
    _alertable: i32,
) -> u32 {
    let _g = SudGuard::enter();
    if events.is_null() || count == 0 {
        return 0xFFFF_FFFF;
    }
    let slice = unsafe { core::slice::from_raw_parts(events, (count as usize).min(64)) };
    crate::nt_syscalls::wait_multiple_events(slice, wait_all != 0, timeout)
}

extern "win64" fn ws2_inet_addr(cp: *const u8) -> u32 {
    let _g = SudGuard::enter();
    let s = unsafe { crate::runtime::read_ansi_cstr(cp, 64) };
    let parts: Vec<u8> = s.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() == 4 {
        u32::from_le_bytes([parts[0], parts[1], parts[2], parts[3]])
    } else {
        u32::MAX
    }
}

extern "win64" fn ws2_wsa_ret_zero(_a: u64) -> i32 {
    0
}

unsafe extern "win64" fn ws2_send(s: u64, buf: *const c_void, len: i32, flags: i32) -> i32 {
    let _g = SudGuard::enter();
    let n = unsafe { posix_send(s as i32, buf, len.max(0) as usize, flags | 0x4000) };
    if n < 0 {
        let err = unsafe { *errno_location() };
        if err == 11
            && let Ok(mut g) = wsa_watches().lock()
            && let Some(w) = g.get_mut(&(s as i32))
        {
            w.fired &= !0x02;
        }
        let wsa = posix_errno_to_wsa(err);
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[gbexec-ws2] send(fd={s}, len={len}) -> -1 errno={err} wsa={wsa}");
        }
        set_wsa_err(wsa);
        -1
    } else {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[gbexec-ws2] send(fd={s}, len={len}) -> {n}");
        }
        n as i32
    }
}

unsafe extern "win64" fn ws2_recv(s: u64, buf: *mut c_void, len: i32, flags: i32) -> i32 {
    let _g = SudGuard::enter();
    let n = unsafe { posix_recv(s as i32, buf, len.max(0) as usize, flags) };
    if n < 0 {
        let err = unsafe { *errno_location() };
        if err == 11
            && let Ok(mut g) = wsa_watches().lock()
            && let Some(w) = g.get_mut(&(s as i32))
        {
            w.fired &= !0x01;
        }
        let wsa = posix_errno_to_wsa(err);
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[gbexec-ws2] recv(fd={s}, len={len}) -> -1 errno={err} wsa={wsa}");
        }
        set_wsa_err(wsa);
        -1
    } else {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[gbexec-ws2] recv(fd={s}, len={len}) -> {n}");
        }
        n as i32
    }
}

unsafe extern "win64" fn ws2_sendto(
    s: u64,
    buf: *const c_void,
    len: i32,
    flags: i32,
    to: *const c_void,
    tolen: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let mut tmp = [0u8; 128];
    let (to_ptr, to_len) = if !to.is_null() && tolen >= 2 {
        let copy_len = (tolen as usize).min(tmp.len());
        unsafe { core::ptr::copy_nonoverlapping(to as *const u8, tmp.as_mut_ptr(), copy_len) };
        let fam = u16::from_le_bytes([tmp[0], tmp[1]]);
        if fam == 23 {
            let lf = 10u16.to_le_bytes();
            tmp[0] = lf[0];
            tmp[1] = lf[1];
        }
        (tmp.as_ptr() as *const c_void, copy_len as u32)
    } else {
        (to, tolen.max(0) as u32)
    };
    const MSG_NOSIGNAL: i32 = 0x4000;
    let n = unsafe {
        posix_sendto(
            s as i32,
            buf,
            len.max(0) as usize,
            flags | MSG_NOSIGNAL,
            to_ptr,
            to_len,
        )
    };
    if n < 0 {
        let err = unsafe { *errno_location() };
        if err == 11
            && let Ok(mut g) = wsa_watches().lock()
            && let Some(w) = g.get_mut(&(s as i32))
        {
            w.fired &= !0x02;
        }
        set_wsa_err(posix_errno_to_wsa(err));
        -1
    } else {
        n as i32
    }
}

unsafe extern "win64" fn ws2_recvfrom(
    s: u64,
    buf: *mut c_void,
    len: i32,
    flags: i32,
    from: *mut c_void,
    fromlen: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    let n = unsafe {
        posix_recvfrom(
            s as i32,
            buf,
            len.max(0) as usize,
            flags,
            from,
            fromlen as *mut u32,
        )
    };
    if n < 0 {
        let err = unsafe { *errno_location() };
        if err == 11
            && let Ok(mut g) = wsa_watches().lock()
            && let Some(w) = g.get_mut(&(s as i32))
        {
            w.fired &= !0x01;
        }
        set_wsa_err(posix_errno_to_wsa(err));
        -1
    } else {
        if !from.is_null() {
            let b = from as *mut u8;
            let fam = unsafe { u16::from_le_bytes([*b, *b.add(1)]) };
            if fam == 10 {
                let wf = 23u16.to_le_bytes();
                unsafe {
                    *b = wf[0];
                    *b.add(1) = wf[1];
                }
            }
        }
        n as i32
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn ws2_wsa_send_to(
    s: u64,
    bufs: *const WsaBuf,
    cnt: u32,
    sent_out: *mut u32,
    flags: u32,
    to: *const c_void,
    tolen: i32,
    ovl: *mut WinOverlapped,
    comp: *mut c_void,
) -> i32 {
    if to.is_null() || tolen <= 0 {
        return unsafe { ws2_wsa_send(s, bufs, cnt, sent_out, flags, ovl, comp) };
    }
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        if !sent_out.is_null() {
            unsafe { *sent_out = 0 };
        }
        return 0;
    }
    let mut flat = Vec::new();
    for i in 0..(cnt.min(64) as usize) {
        let b = unsafe { &*bufs.add(i) };
        if !b.buf.is_null() && b.len > 0 {
            flat.extend_from_slice(unsafe { core::slice::from_raw_parts(b.buf, b.len as usize) });
        }
    }
    let rc = unsafe {
        ws2_sendto(
            s,
            flat.as_ptr() as *const c_void,
            flat.len() as i32,
            flags as i32,
            to,
            tolen,
        )
    };
    if rc < 0 {
        return -1;
    }
    if !sent_out.is_null() {
        unsafe { *sent_out = rc as u32 };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = rc as usize;
            let ev = (*ovl).h_event;
            if (ev & !1) != 0 {
                crate::nt_syscalls::set_event(ev & !1);
            }
            if (ev & 1) == 0 {
                crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, rc as usize, true);
            }
        }
    }
    0
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn ws2_wsa_recv_from(
    s: u64,
    bufs: *const WsaBuf,
    cnt: u32,
    recvd_out: *mut u32,
    flags: *mut u32,
    from: *mut c_void,
    fromlen: *mut i32,
    ovl: *mut WinOverlapped,
    comp: *mut c_void,
) -> i32 {
    if from.is_null() || fromlen.is_null() {
        return unsafe { ws2_wsa_recv(s, bufs, cnt, recvd_out, flags, ovl, comp) };
    }
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        if !recvd_out.is_null() {
            unsafe { *recvd_out = 0 };
        }
        return 0;
    }
    let b = unsafe { &*bufs };
    if b.buf.is_null() || b.len == 0 {
        if !recvd_out.is_null() {
            unsafe { *recvd_out = 0 };
        }
        return 0;
    }
    const MSG_DONTWAIT: i32 = 0x40;
    let in_flags = if !flags.is_null() {
        unsafe { *flags as i32 }
    } else {
        0
    };
    let rflags = in_flags | if !ovl.is_null() { MSG_DONTWAIT } else { 0 };
    let rc = unsafe { ws2_recvfrom(s, b.buf as *mut c_void, b.len as i32, rflags, from, fromlen) };
    if rc < 0 {
        let wsa = ws2_wsa_get_last_error();
        if wsa == 10035 && !ovl.is_null() {
            unsafe {
                (*ovl).internal = 0x103;
                (*ovl).internal_high = 0;
                let ev = (*ovl).h_event & !1;
                if ev != 0 {
                    crate::nt_syscalls::reset_event(ev);
                }
            }
            let dup_fd = unsafe { crate::runtime::syscall(SYS_DUP, s as i32) as i32 };
            let buf_addr = b.buf as usize;
            let buf_len = b.len as usize;
            let from_addr = from as usize;
            let fromlen_addr = fromlen as usize;
            let ovl_addr = ovl as usize;
            if dup_fd >= 0 {
                let guard = PendingSocketOpGuard::register(s as i32, ovl_addr);
                let _ = std::thread::Builder::new()
                    .name("gb-wsa-recvfrom".into())
                    .spawn(move || {
                        let (status, bytes) = loop {
                            let wait_res = match &guard {
                                Some(g) => g.wait_ready(dup_fd, 0x0001), // POLLIN
                                None => {
                                    let mut pfd = PollFd {
                                        fd: dup_fd,
                                        events: 0x0001,
                                        revents: 0,
                                    };
                                    let _ = unsafe { posix_poll(&mut pfd, 1, -1) };
                                    Ok(pfd.revents)
                                }
                            };
                            if wait_res.is_err() {
                                break (NT_STATUS_CANCELLED, 0usize);
                            }
                            let got = unsafe {
                                posix_recvfrom(
                                    dup_fd,
                                    buf_addr as *mut c_void,
                                    buf_len,
                                    MSG_DONTWAIT,
                                    from_addr as *mut c_void,
                                    fromlen_addr as *mut u32,
                                )
                            };
                            if got >= 0 {
                                if from_addr != 0 {
                                    let fb = from_addr as *mut u8;
                                    let fam = unsafe { u16::from_le_bytes([*fb, *fb.add(1)]) };
                                    if fam == 10 {
                                        let wf = 23u16.to_le_bytes();
                                        unsafe {
                                            *fb = wf[0];
                                            *fb.add(1) = wf[1];
                                        }
                                    }
                                }
                                break (0i32, got as usize);
                            }
                            let err = unsafe { *errno_location() };
                            if err == 11 || err == 4 {
                                continue;
                            }
                            break (posix_errno_to_nt_socket_status(err), 0usize);
                        };
                        drop(guard);
                        unsafe { crate::runtime::syscall(SYS_CLOSE, dup_fd) };
                        complete_overlapped_socket_op(s, ovl_addr, status, bytes);
                    });
            }
            set_wsa_err(997); // WSA_IO_PENDING
        }
        return -1;
    }
    if !recvd_out.is_null() {
        unsafe { *recvd_out = rc as u32 };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = rc as usize;
            let ev = (*ovl).h_event;
            if (ev & !1) != 0 {
                crate::nt_syscalls::set_event(ev & !1);
            }
            if (ev & 1) == 0 {
                crate::nt_syscalls::post_socket_iocp(s, ovl as u64, 0, rc as usize, true);
            }
        }
    }
    0
}

unsafe extern "win64" fn ws2_getsockname(s: u64, name: *mut c_void, namelen: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    let rc = unsafe { posix_getsockname(s as i32, name, namelen as *mut u32) };
    if rc == 0 && !name.is_null() {
        let b = name as *mut u8;
        let fam = unsafe { u16::from_le_bytes([*b, *b.add(1)]) };
        if fam == 10 {
            let wf = 23u16.to_le_bytes();
            unsafe {
                *b = wf[0];
                *b.add(1) = wf[1];
            }
        }
    }
    rc
}

extern "win64" fn ws2_listen(s: u64, backlog: i32) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_listen(s as i32, backlog) }
}

unsafe extern "win64" fn ws2_accept(s: u64, addr: *mut c_void, len: *mut i32) -> u64 {
    let _g = SudGuard::enter();
    let fd = unsafe { posix_accept(s as i32, addr, len as *mut u32) };
    if fd < 0 {
        set_wsa_err(posix_errno_to_wsa(unsafe { *errno_location() }));
        u64::MAX
    } else {
        if !addr.is_null() {
            let b = addr as *mut u8;
            let fam = unsafe { u16::from_le_bytes([*b, *b.add(1)]) };
            if fam == 10 {
                let wf = 23u16.to_le_bytes();
                unsafe {
                    *b = wf[0];
                    *b.add(1) = wf[1];
                }
            }
        }
        fd as u64
    }
}

unsafe extern "win64" fn ws2_getpeername(s: u64, addr: *mut c_void, len: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    let rc = unsafe { posix_getpeername(s as i32, addr, len as *mut u32) };
    if rc == 0 && !addr.is_null() {
        let b = addr as *mut u8;
        let fam = unsafe { u16::from_le_bytes([*b, *b.add(1)]) };
        if fam == 10 {
            let wf = 23u16.to_le_bytes();
            unsafe {
                *b = wf[0];
                *b.add(1) = wf[1];
            }
        }
    }
    rc
}

extern "win64" fn ws2_shutdown(s: u64, how: i32) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_shutdown(s as i32, how) }
}

unsafe extern "win64" fn ws2_ioctlsocket(s: u64, cmd: i32, argp: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if !argp.is_null() {
        match cmd as u32 {
            0x8004_667E => {
                // FIONBIO
                let mut nb = unsafe { *argp as i32 };
                return unsafe { posix_ioctl(s as i32, FIONBIO, &mut nb as *mut i32) };
            }
            0x4004_667F => {
                // FIONREAD
                let mut avail: i32 = 0;
                let rc = unsafe { posix_ioctl(s as i32, 0x541B, &mut avail as *mut i32) };
                if rc == 0 {
                    unsafe { *argp = avail.max(0) as u32 };
                }
                return rc;
            }
            _ => {}
        }
    }
    0
}

unsafe extern "win64" fn ws2_setsockopt(
    s: u64,
    level: i32,
    optname: i32,
    optval: *const c_void,
    optlen: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if optval.is_null() || optlen <= 0 {
        return 0;
    }
    let mapped = match (level, optname) {
        (0xFFFF, 0x0004) => Some((1, 2)), // SOL_SOCKET, SO_REUSEADDR
        (0xFFFF, 0x0008) => Some((1, 9)), // SOL_SOCKET, SO_KEEPALIVE
        (0xFFFF, 0x0020) => Some((1, 6)), // SOL_SOCKET, SO_BROADCAST
        (0xFFFF, 0x1001) => Some((1, 7)), // SOL_SOCKET, SO_SNDBUF
        (0xFFFF, 0x1002) => Some((1, 8)), // SOL_SOCKET, SO_RCVBUF
        (6, 1) => Some((6, 1)),           // IPPROTO_TCP, TCP_NODELAY
        (41, 27) => Some((41, 26)),       // IPPROTO_IPV6, IPV6_V6ONLY
        _ => None,
    };
    if let Some((l_lvl, l_opt)) = mapped {
        let _ = unsafe { posix_setsockopt(s as i32, l_lvl, l_opt, optval, optlen as u32) };
    }
    0
}

unsafe extern "win64" fn ws2_getsockopt(
    s: u64,
    level: i32,
    optname: i32,
    optval: *mut c_void,
    optlen: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    // Win32 SOL_SOCKET (0xFFFF) + SO_ERROR (0x1007) -> Linux SOL_SOCKET (1) + SO_ERROR (4)
    if level == 0xFFFF && optname == 0x1007 && !optval.is_null() && !optlen.is_null() {
        let mut lerr: i32 = 0;
        let mut llen: u32 = 4;
        let rc = unsafe {
            posix_getsockopt(
                s as i32,
                1,
                4,
                (&mut lerr as *mut i32) as *mut c_void,
                &mut llen,
            )
        };
        if rc == 0 {
            let wsa = if lerr == 0 {
                0
            } else {
                posix_errno_to_wsa(lerr)
            };
            unsafe {
                *(optval as *mut i32) = wsa;
                *optlen = 4;
            }
            return 0;
        }
    }
    if level == 0xFFFF && !optval.is_null() && !optlen.is_null() {
        let l_opt = match optname {
            0x1001 => Some(7), // SO_SNDBUF
            0x1002 => Some(8), // SO_RCVBUF
            0x1008 => Some(3), // SO_TYPE
            _ => None,
        };
        if let Some(lo) = l_opt {
            let mut llen = unsafe { *optlen as u32 };
            let rc = unsafe { posix_getsockopt(s as i32, 1, lo, optval, &mut llen) };
            if rc == 0 {
                unsafe { *optlen = llen as i32 };
                return 0;
            }
        }
    }
    0
}

extern "win64" fn ws2_htons(v: u16) -> u16 {
    v.to_be()
}

extern "win64" fn ws2_htonl(v: u32) -> u32 {
    v.to_be()
}

unsafe extern "win64" fn ws2_select(
    _nfds: i32,
    rfds: *mut WinFdSet,
    wfds: *mut WinFdSet,
    efds: *mut WinFdSet,
    timeout: *const WinTimeVal,
) -> i32 {
    let _g = SudGuard::enter();
    let mut pfds: Vec<PollFd> = Vec::new();
    let mut add_set = |set: *mut WinFdSet, ev: i16| {
        if set.is_null() {
            return;
        }
        let cnt = (unsafe { (*set).fd_count } as usize).min(64);
        for i in 0..cnt {
            let fd = unsafe { (*set).fd_array[i] } as i32;
            if let Some(p) = pfds.iter_mut().find(|p| p.fd == fd) {
                p.events |= ev;
            } else {
                pfds.push(PollFd {
                    fd,
                    events: ev,
                    revents: 0,
                });
            }
        }
    };
    add_set(rfds, 0x0001);
    add_set(wfds, 0x0004);
    add_set(efds, 0x0002);

    let ms = if timeout.is_null() {
        100
    } else {
        let tv = unsafe { &*timeout };
        (tv.tv_sec.saturating_mul(1000) + tv.tv_usec / 1000).clamp(0, 1000)
    };
    if pfds.is_empty() {
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms.min(50) as u64));
        }
        return 0;
    }
    let rc = unsafe { posix_poll(pfds.as_mut_ptr(), pfds.len() as u64, ms) };
    if ws2_trace_on() {
        let desc: Vec<String> = pfds
            .iter()
            .map(|p| format!("fd={}(ev={:#x},rev={:#x})", p.fd, p.events, p.revents))
            .collect();
        eprintln!(
            "[gbexec-ws2] select(ms={ms}, fds=[{}]) -> rc={rc}",
            desc.join(", ")
        );
    }
    if rc <= 0 {
        for set in [rfds, wfds, efds] {
            if !set.is_null() {
                unsafe { (*set).fd_count = 0 };
            }
        }
        return rc;
    }
    let mut ready = 0i32;
    let mut filter_set = |set: *mut WinFdSet, mask: i16| {
        if set.is_null() {
            return;
        }
        let cnt = (unsafe { (*set).fd_count } as usize).min(64);
        let mut out_cnt = 0usize;
        for i in 0..cnt {
            let fd = unsafe { (*set).fd_array[i] };
            if pfds
                .iter()
                .any(|p| p.fd == fd as i32 && (p.revents & mask) != 0)
            {
                unsafe { (*set).fd_array[out_cnt] = fd };
                out_cnt += 1;
                ready += 1;
            }
        }
        unsafe { (*set).fd_count = out_cnt as u32 };
    };
    filter_set(rfds, 0x0001 | 0x0010 | 0x0008);
    filter_set(wfds, 0x0004 | 0x0008);
    filter_set(efds, 0x0002 | 0x0008);
    ready
}

unsafe extern "win64" fn ws2_fd_is_set(fd: u64, set: *const WinFdSet) -> i32 {
    if set.is_null() {
        return 0;
    }
    let cnt = (unsafe { (*set).fd_count } as usize).min(64);
    let mut found = 0i32;
    for i in 0..cnt {
        if unsafe { (*set).fd_array[i] } == fd {
            found = 1;
            break;
        }
    }
    if ws2_trace_on() {
        let _g = SudGuard::enter();
        eprintln!("[gbexec-ws2] __WSAFDIsSet(fd={fd}, cnt={cnt}) -> {found}");
    }
    found
}

unsafe extern "win64" fn ws2_getaddrinfo(
    node: *const u8,
    svc: *const u8,
    hints: *const WinAddrInfoA,
    res: *mut *mut WinAddrInfoA,
) -> i32 {
    let _g = SudGuard::enter();
    if res.is_null() {
        return 10022;
    }
    unsafe { *res = core::ptr::null_mut() };
    let node_s = if node.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_ansi_cstr(node, 512) })
    };
    let svc_s = if svc.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_ansi_cstr(svc, 128) })
    };
    let (fam, st, pr) = if !hints.is_null() {
        let h = unsafe { &*hints };
        (h.ai_family, h.ai_socktype, h.ai_protocol)
    } else {
        (0, 0, 0)
    };
    let records = resolve_addrinfo_records(node_s.as_deref(), svc_s.as_deref(), fam, st, pr);
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] getaddrinfo({node_s:?}, {svc_s:?}, fam={fam}) -> count={}",
            records.as_ref().map_or(0, Vec::len)
        );
    }
    let Some(records) = records else {
        return 11001; // WSAHOST_NOT_FOUND
    };

    let mut head: *mut WinAddrInfoA = core::ptr::null_mut();
    let mut tail: *mut WinAddrInfoA = core::ptr::null_mut();
    for (ai_flags, win_fam, ai_socktype, ai_protocol, sa) in records {
        let win_node = crate::runtime::heap_alloc(core::mem::size_of::<WinAddrInfoA>(), true)
            as *mut WinAddrInfoA;
        if win_node.is_null() {
            break;
        }
        let alen = sa.len();
        let addr_copy = if alen >= 2 {
            let buf = crate::runtime::heap_alloc(alen, true) as *mut u8;
            if !buf.is_null() {
                unsafe { core::ptr::copy_nonoverlapping(sa.as_ptr(), buf, alen) };
            }
            buf
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            (*win_node).ai_flags = ai_flags;
            (*win_node).ai_family = win_fam;
            (*win_node).ai_socktype = ai_socktype;
            (*win_node).ai_protocol = ai_protocol;
            (*win_node).ai_addrlen = alen;
            (*win_node).ai_canonname = core::ptr::null_mut();
            (*win_node).ai_addr = addr_copy;
            (*win_node).ai_next = core::ptr::null_mut();
        }
        if head.is_null() {
            head = win_node;
        } else {
            unsafe { (*tail).ai_next = win_node };
        }
        tail = win_node;
    }
    unsafe { *res = head };
    0
}

unsafe extern "win64" fn ws2_freeaddrinfo(mut res: *mut WinAddrInfoA) {
    let _g = SudGuard::enter();
    while !res.is_null() {
        let next = unsafe { (*res).ai_next };
        let addr = unsafe { (*res).ai_addr };
        let canon = unsafe { (*res).ai_canonname };
        if !addr.is_null() {
            let _ = crate::runtime::heap_free(addr as *mut c_void);
        }
        if !canon.is_null() {
            let _ = crate::runtime::heap_free(canon as *mut c_void);
        }
        let _ = crate::runtime::heap_free(res as *mut c_void);
        res = next;
    }
}

fn alloc_wide_from_str(s: &str) -> *mut u16 {
    let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let ptr = crate::runtime::heap_alloc(units.len() * 2, true) as *mut u16;
    if !ptr.is_null() {
        for (i, &u) in units.iter().enumerate() {
            unsafe { *ptr.add(i) = u };
        }
    }
    ptr
}

fn run_posix_getaddrinfo_utf8(
    node_str: Option<&str>,
    svc_str: Option<&str>,
    family: i32,
    socktype: i32,
    protocol: i32,
) -> *mut LinuxAddrInfo {
    let node_c = node_str.map(|s| {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    });
    let svc_c = svc_str.map(|s| {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    });
    let l_hints = LinuxAddrInfo {
        ai_flags: 0,
        ai_family: match family {
            23 => 10,
            other => other,
        },
        ai_socktype: socktype,
        ai_protocol: protocol,
        ai_addrlen: 0,
        _pad: 0,
        ai_addr: core::ptr::null_mut(),
        ai_canonname: core::ptr::null_mut(),
        ai_next: core::ptr::null_mut(),
    };
    let mut raw_res: *mut LinuxAddrInfo = core::ptr::null_mut();
    let rc = unsafe {
        posix_getaddrinfo(
            node_c.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            svc_c.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            &l_hints,
            &mut raw_res,
        )
    };
    if rc != 0 {
        core::ptr::null_mut()
    } else {
        raw_res
    }
}

pub(crate) type AddrInfoRecord = (i32, i32, i32, i32, Vec<u8>);

pub(crate) fn resolve_addrinfo_records(
    node_str: Option<&str>,
    svc_str: Option<&str>,
    family: i32,
    socktype: i32,
    protocol: i32,
) -> Option<Vec<AddrInfoRecord>> {
    let raw_res = run_posix_getaddrinfo_utf8(node_str, svc_str, family, socktype, protocol);
    let mut out = Vec::new();
    if !raw_res.is_null() {
        let mut cur = raw_res;
        while !cur.is_null() {
            let c = unsafe { &*cur };
            let alen = (c.ai_addrlen as usize).min(128);
            let mut sa = vec![0u8; alen];
            if !c.ai_addr.is_null() && alen >= 2 {
                unsafe { core::ptr::copy_nonoverlapping(c.ai_addr, sa.as_mut_ptr(), alen) };
                let fam = u16::from_le_bytes([sa[0], sa[1]]);
                if fam == 10 {
                    let wf = 23u16.to_le_bytes();
                    sa[0] = wf[0];
                    sa[1] = wf[1];
                }
            }
            let win_fam = if c.ai_family == 10 { 23 } else { c.ai_family };
            out.push((c.ai_flags, win_fam, c.ai_socktype, c.ai_protocol, sa));
            cur = c.ai_next;
        }
        unsafe { posix_freeaddrinfo(raw_res) };
    }
    // On Windows, resolving the local machine's hostname (or "") returns the active
    // non-loopback interface addresses rather than Linux's `/etc/hosts` 127.0.1.1 entry.
    let local_host = local_hostname_string();
    if is_local_hostname_query(node_str, local_host.as_deref()) && (family == 0 || family == 2) {
        let has_non_lo_v4 = out
            .iter()
            .any(|(_, f, _, _, sa)| *f == 2 && !is_loopback_ipv4_sockaddr(sa));
        if !has_non_lo_v4 {
            let non_lo = local_non_loopback_ipv4s();
            if !non_lo.is_empty() {
                let port = out
                    .iter()
                    .find_map(|(_, f, _, _, sa)| {
                        if *f == 2 && sa.len() >= 4 {
                            Some(u16::from_be_bytes([sa[2], sa[3]]))
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| parse_service_port(svc_str));
                let (st, pr) = out
                    .first()
                    .map(|&(_, _, s, p, _)| (s, p))
                    .unwrap_or((socktype, protocol));
                out.retain(|(_, f, _, _, sa)| !(*f == 2 && is_loopback_ipv4_sockaddr(sa)));
                let mut front: Vec<AddrInfoRecord> = non_lo
                    .into_iter()
                    .map(|ip| (0, 2, st, pr, make_ipv4_sockaddr_bytes(ip, port)))
                    .collect();
                front.append(&mut out);
                out = front;
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

unsafe extern "win64" fn ws2_getaddrinfo_w(
    node: *const u16,
    svc: *const u16,
    hints: *const WinAddrInfoA,
    res: *mut *mut WinAddrInfoA,
) -> i32 {
    let _g = SudGuard::enter();
    if res.is_null() {
        return 10022;
    }
    unsafe { *res = core::ptr::null_mut() };
    let node_s = if node.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_wide_cstr(node, 512) })
    };
    let svc_s = if svc.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_wide_cstr(svc, 128) })
    };
    let (fam, st, pr) = if !hints.is_null() {
        let h = unsafe { &*hints };
        (h.ai_family, h.ai_socktype, h.ai_protocol)
    } else {
        (0, 0, 0)
    };
    let records = resolve_addrinfo_records(node_s.as_deref(), svc_s.as_deref(), fam, st, pr);
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] GetAddrInfoW({node_s:?}, {svc_s:?}, fam={fam}) -> count={}",
            records.as_ref().map_or(0, Vec::len)
        );
    }
    let Some(records) = records else {
        set_wsa_err(11001);
        return 11001;
    };
    let mut head: *mut WinAddrInfoA = core::ptr::null_mut();
    let mut tail: *mut WinAddrInfoA = core::ptr::null_mut();
    for (ai_flags, win_fam, ai_socktype, ai_protocol, sa) in records {
        let win_node = crate::runtime::heap_alloc(core::mem::size_of::<WinAddrInfoA>(), true)
            as *mut WinAddrInfoA;
        if win_node.is_null() {
            break;
        }
        let alen = sa.len();
        let addr_copy = if alen >= 2 {
            let buf = crate::runtime::heap_alloc(alen, true) as *mut u8;
            if !buf.is_null() {
                unsafe { core::ptr::copy_nonoverlapping(sa.as_ptr(), buf, alen) };
            }
            buf
        } else {
            core::ptr::null_mut()
        };
        let canon = if head.is_null() {
            node_s
                .as_deref()
                .map(|s| alloc_wide_from_str(s) as *mut u8)
                .unwrap_or(core::ptr::null_mut())
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            (*win_node).ai_flags = ai_flags;
            (*win_node).ai_family = win_fam;
            (*win_node).ai_socktype = ai_socktype;
            (*win_node).ai_protocol = ai_protocol;
            (*win_node).ai_addrlen = alen;
            (*win_node).ai_canonname = canon;
            (*win_node).ai_addr = addr_copy;
            (*win_node).ai_next = core::ptr::null_mut();
        }
        if head.is_null() {
            head = win_node;
        } else {
            unsafe { (*tail).ai_next = win_node };
        }
        tail = win_node;
    }
    unsafe { *res = head };
    0
}

unsafe extern "win64" fn ws2_getaddrinfo_ex_w(
    node: *const u16,
    svc: *const u16,
    _namespace: u32,
    _nsp_id: *const c_void,
    hints: *const WinAddrInfoExW,
    res: *mut *mut WinAddrInfoExW,
    _timeout: *const c_void,
    _ovl: *mut c_void,
    _comp: *const c_void,
    _handle: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if res.is_null() {
        return 10022;
    }
    unsafe { *res = core::ptr::null_mut() };
    let node_s = if node.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_wide_cstr(node, 512) })
    };
    let svc_s = if svc.is_null() {
        None
    } else {
        Some(unsafe { crate::runtime::read_wide_cstr(svc, 128) })
    };
    let (fam, st, pr) = if !hints.is_null() {
        let h = unsafe { &*hints };
        (h.ai_family, h.ai_socktype, h.ai_protocol)
    } else {
        (0, 0, 0)
    };
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] GetAddrInfoExW(node={:?}, svc={:?}, fam={fam})",
            node_s, svc_s
        );
    }
    let records = resolve_addrinfo_records(node_s.as_deref(), svc_s.as_deref(), fam, st, pr);
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] GetAddrInfoExW({node_s:?}, {svc_s:?}, fam={fam}) -> count={}",
            records.as_ref().map_or(0, Vec::len)
        );
    }
    let Some(records) = records else {
        set_wsa_err(11001);
        return 11001;
    };
    let mut head: *mut WinAddrInfoExW = core::ptr::null_mut();
    let mut tail: *mut WinAddrInfoExW = core::ptr::null_mut();
    for (ai_flags, win_fam, ai_socktype, ai_protocol, sa) in records {
        let win_node = crate::runtime::heap_alloc(core::mem::size_of::<WinAddrInfoExW>(), true)
            as *mut WinAddrInfoExW;
        if win_node.is_null() {
            break;
        }
        let alen = sa.len();
        let addr_copy = if alen >= 2 {
            let buf = crate::runtime::heap_alloc(alen, true) as *mut u8;
            if !buf.is_null() {
                unsafe { core::ptr::copy_nonoverlapping(sa.as_ptr(), buf, alen) };
            }
            buf
        } else {
            core::ptr::null_mut()
        };
        let canon = if head.is_null() {
            node_s
                .as_deref()
                .map(alloc_wide_from_str)
                .unwrap_or(core::ptr::null_mut())
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            (*win_node).ai_flags = ai_flags;
            (*win_node).ai_family = win_fam;
            (*win_node).ai_socktype = ai_socktype;
            (*win_node).ai_protocol = ai_protocol;
            (*win_node).ai_addrlen = alen;
            (*win_node).ai_canonname = canon;
            (*win_node).ai_addr = addr_copy;
            (*win_node).ai_blob = core::ptr::null_mut();
            (*win_node).ai_bloblen = 0;
            (*win_node).ai_provider = core::ptr::null_mut();
            (*win_node).ai_next = core::ptr::null_mut();
        }
        if head.is_null() {
            head = win_node;
        } else {
            unsafe { (*tail).ai_next = win_node };
        }
        tail = win_node;
    }
    unsafe { *res = head };
    0
}

unsafe extern "win64" fn ws2_freeaddrinfo_ex_w(mut res: *mut WinAddrInfoExW) {
    let _g = SudGuard::enter();
    while !res.is_null() {
        let next = unsafe { (*res).ai_next };
        let addr = unsafe { (*res).ai_addr };
        let canon = unsafe { (*res).ai_canonname };
        if !addr.is_null() {
            let _ = crate::runtime::heap_free(addr as *mut c_void);
        }
        if !canon.is_null() {
            let _ = crate::runtime::heap_free(canon as *mut c_void);
        }
        let _ = crate::runtime::heap_free(res as *mut c_void);
        res = next;
    }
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

unsafe extern "win64" fn ws2_inet_ntop(
    family: i32,
    addr: *const u8,
    dst: *mut u8,
    size: usize,
) -> *const u8 {
    let _g = SudGuard::enter();
    if addr.is_null() || dst.is_null() || size == 0 {
        return core::ptr::null();
    }
    let s = if family == 2 {
        // AF_INET
        let b = unsafe { core::slice::from_raw_parts(addr, 4) };
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    } else if family == 23 {
        // AF_INET6
        let b = unsafe { core::slice::from_raw_parts(addr, 16) };
        let mut parts = Vec::with_capacity(8);
        for i in 0..8 {
            let w = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
            parts.push(format!("{w:x}"));
        }
        parts.join(":")
    } else {
        return core::ptr::null();
    };
    let bytes = s.as_bytes();
    if bytes.len() + 1 > size {
        return core::ptr::null();
    }
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    dst
}

unsafe extern "win64" fn ws2_inet_pton(family: i32, src: *const u8, dst: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if src.is_null() || dst.is_null() {
        set_wsa_err(10014);
        return -1;
    }
    let s = unsafe { crate::runtime::read_ansi_cstr(src, 128) };
    if family == 2 {
        if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
            unsafe { core::ptr::copy_nonoverlapping(ip.octets().as_ptr(), dst, 4) };
            return 1;
        }
        return 0;
    }
    if family == 23 {
        if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
            unsafe { core::ptr::copy_nonoverlapping(ip.octets().as_ptr(), dst, 16) };
            return 1;
        }
        return 0;
    }
    set_wsa_err(10047); // WSAEAFNOSUPPORT
    -1
}

unsafe extern "win64" fn ws2_inet_ntoa(in_addr: u32) -> *const u8 {
    let _g = SudGuard::enter();
    let b = in_addr.to_ne_bytes();
    let s = format!("{}.{}.{}.{}\0", b[0], b[1], b[2], b[3]);
    static NTOA_BUF: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);
    let mut g = NTOA_BUF.lock().unwrap_or_else(|e| e.into_inner());
    let n = s.len().min(31);
    g[..n].copy_from_slice(&s.as_bytes()[..n]);
    g[n] = 0;
    // Leak-free static pointer backed by a fixed static buffer
    static mut NTOA_OUT: [u8; 32] = [0u8; 32];
    unsafe {
        core::ptr::copy_nonoverlapping(
            g.as_ptr(),
            core::ptr::addr_of_mut!(NTOA_OUT) as *mut u8,
            32,
        );
        core::ptr::addr_of!(NTOA_OUT) as *const u8
    }
}

unsafe extern "win64" fn ws2_gethostname_a(name: *mut u8, namelen: i32) -> i32 {
    let _g = SudGuard::enter();
    if name.is_null() || namelen <= 0 {
        set_wsa_err(10014);
        return -1;
    }
    let mut buf = [0u8; 256];
    if unsafe { gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        set_wsa_err(10014);
        return -1;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if end + 1 > namelen as usize {
        set_wsa_err(10014);
        return -1;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), name, end);
        *name.add(end) = 0;
    }
    0
}

#[repr(C)]
struct WinHostEnt {
    h_name: *mut u8,
    h_aliases: *mut *mut u8,
    h_addrtype: i16,
    h_length: i16,
    h_addr_list: *mut *mut u8,
}

unsafe extern "win64" fn ws2_gethostbyname(name: *const u8) -> *mut WinHostEnt {
    let _g = SudGuard::enter();
    let host = if name.is_null() {
        let mut buf = [0u8; 256];
        if unsafe { gethostname(buf.as_mut_ptr(), buf.len() - 1) } == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(0);
            String::from_utf8_lossy(&buf[..end]).into_owned()
        } else {
            "localhost".to_string()
        }
    } else {
        unsafe { crate::runtime::read_ansi_cstr(name, 256) }
    };
    let local_host = local_hostname_string();
    let mut ips: Vec<[u8; 4]> = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        ips.push(ip.octets());
    } else if name.is_null() || is_local_hostname_query(Some(&host), local_host.as_deref()) {
        ips = local_non_loopback_ipv4s();
    }
    if ips.is_empty()
        && let Ok(iter) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 0))
    {
        for sa in iter {
            if let std::net::SocketAddr::V4(v4) = sa {
                let o = v4.ip().octets();
                if !ips.contains(&o) {
                    ips.push(o);
                }
            }
        }
    }
    if ips.is_empty() {
        ips = local_non_loopback_ipv4s();
    }
    if ips.is_empty() {
        set_wsa_err(11001); // WSAHOST_NOT_FOUND
        return core::ptr::null_mut();
    }
    // Allocate a self-contained WinHostEnt blob on the process heap
    let n_ips = ips.len().min(16);
    let total = 64 + 256 + 16 + (n_ips + 1) * 8 + n_ips * 4;
    let mem = crate::runtime::heap_alloc(total, true) as *mut u8;
    if mem.is_null() {
        return core::ptr::null_mut();
    }
    unsafe {
        let name_p = mem.add(64);
        let hbytes = host.as_bytes();
        let nlen = hbytes.len().min(255);
        core::ptr::copy_nonoverlapping(hbytes.as_ptr(), name_p, nlen);
        let aliases_p = mem.add(320) as *mut *mut u8;
        let addr_list_p = mem.add(336) as *mut *mut u8;
        let addr_data_p = mem.add(336 + (n_ips + 1) * 8);
        for (i, ip) in ips.iter().take(n_ips).enumerate() {
            let dst_ip = addr_data_p.add(i * 4);
            core::ptr::copy_nonoverlapping(ip.as_ptr(), dst_ip, 4);
            *addr_list_p.add(i) = dst_ip;
        }
        let ent = mem as *mut WinHostEnt;
        (*ent).h_name = name_p;
        (*ent).h_aliases = aliases_p;
        (*ent).h_addrtype = 2; // AF_INET
        (*ent).h_length = 4;
        (*ent).h_addr_list = addr_list_p;
        ent
    }
}

unsafe extern "win64" fn ws2_wsa_send_msg(
    s: u64,
    msg: *const u8,
    flags: u32,
    sent_out: *mut u32,
    ovl: *mut WinOverlapped,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if msg.is_null() {
        set_wsa_err(10014);
        return -1;
    }
    // WSAMSG (x64): +0 name(8), +8 namelen(4), +16 lpBuffers(8), +24 dwBufferCount(4)
    let name = unsafe { *(msg as *const *const c_void) };
    let namelen = unsafe { *(msg.add(8) as *const i32) };
    let bufs = unsafe { *(msg.add(16) as *const *const WsaBuf) };
    let cnt = unsafe { *(msg.add(24) as *const u32) };
    let mut flat = Vec::new();
    if !bufs.is_null() {
        for i in 0..(cnt as usize).min(64) {
            let b = unsafe { &*bufs.add(i) };
            if !b.buf.is_null() && b.len > 0 {
                flat.extend_from_slice(unsafe {
                    core::slice::from_raw_parts(b.buf, b.len as usize)
                });
            }
        }
    }
    let rc = if !name.is_null() && namelen > 0 {
        unsafe {
            ws2_sendto(
                s,
                flat.as_ptr() as *const c_void,
                flat.len() as i32,
                flags as i32,
                name,
                namelen,
            )
        }
    } else {
        unsafe {
            ws2_send(
                s,
                flat.as_ptr() as *const c_void,
                flat.len() as i32,
                flags as i32,
            )
        }
    };
    if rc < 0 {
        return -1;
    }
    if !sent_out.is_null() {
        unsafe { *sent_out = rc as u32 };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = rc as usize;
            if (*ovl).h_event != 0 {
                crate::nt_syscalls::set_event((*ovl).h_event);
            }
        }
    }
    0
}

unsafe extern "win64" fn ws2_wsa_recv_msg(
    s: u64,
    msg: *mut u8,
    recvd_out: *mut u32,
    ovl: *mut WinOverlapped,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if msg.is_null() {
        set_wsa_err(10014);
        return -1;
    }
    let name = unsafe { *(msg as *const *mut c_void) };
    let namelen_ptr = unsafe { msg.add(8) as *mut i32 };
    let bufs = unsafe { *(msg.add(16) as *const *const WsaBuf) };
    let cnt = unsafe { *(msg.add(24) as *const u32) };
    if bufs.is_null() || cnt == 0 {
        if !recvd_out.is_null() {
            unsafe { *recvd_out = 0 };
        }
        return 0;
    }
    let b0 = unsafe { &*bufs };
    let rc = if !name.is_null() {
        unsafe {
            ws2_recvfrom(
                s,
                b0.buf as *mut c_void,
                b0.len as i32,
                0,
                name,
                namelen_ptr,
            )
        }
    } else {
        unsafe { ws2_recv(s, b0.buf as *mut c_void, b0.len as i32, 0) }
    };
    if rc < 0 {
        return -1;
    }
    if !recvd_out.is_null() {
        unsafe { *recvd_out = rc as u32 };
    }
    if !ovl.is_null() {
        unsafe {
            (*ovl).internal = 0;
            (*ovl).internal_high = rc as usize;
            if (*ovl).h_event != 0 {
                crate::nt_syscalls::set_event((*ovl).h_event);
            }
        }
    }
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
            ImportSymbol::Ordinal(1) | ImportSymbol::Name("accept") => {
                ws2_accept as *const () as usize
            }
            ImportSymbol::Ordinal(2) | ImportSymbol::Name("bind") => ws2_bind as *const () as usize,
            ImportSymbol::Ordinal(3) | ImportSymbol::Name("closesocket") => {
                ws2_closesocket as *const () as usize
            }
            ImportSymbol::Ordinal(4) | ImportSymbol::Name("connect") => {
                ws2_connect as *const () as usize
            }
            ImportSymbol::Ordinal(5) | ImportSymbol::Name("getpeername") => {
                ws2_getpeername as *const () as usize
            }
            ImportSymbol::Ordinal(13) | ImportSymbol::Name("listen") => {
                ws2_listen as *const () as usize
            }
            ImportSymbol::Ordinal(6) | ImportSymbol::Name("getsockname") => {
                ws2_getsockname as *const () as usize
            }
            ImportSymbol::Ordinal(7) | ImportSymbol::Name("getsockopt") => {
                ws2_getsockopt as *const () as usize
            }
            ImportSymbol::Ordinal(8)
            | ImportSymbol::Ordinal(14)
            | ImportSymbol::Name("htonl")
            | ImportSymbol::Name("ntohl") => ws2_htonl as *const () as usize,
            ImportSymbol::Ordinal(9)
            | ImportSymbol::Ordinal(15)
            | ImportSymbol::Name("htons")
            | ImportSymbol::Name("ntohs") => ws2_htons as *const () as usize,
            ImportSymbol::Ordinal(10) | ImportSymbol::Name("ioctlsocket") => {
                ws2_ioctlsocket as *const () as usize
            }
            ImportSymbol::Ordinal(11) | ImportSymbol::Name("inet_addr") => {
                ws2_inet_addr as *const () as usize
            }
            ImportSymbol::Ordinal(12) | ImportSymbol::Name("inet_ntoa") => {
                ws2_inet_ntoa as *const () as usize
            }
            ImportSymbol::Ordinal(151) | ImportSymbol::Name("__WSAFDIsSet") => {
                ws2_fd_is_set as *const () as usize
            }
            ImportSymbol::Ordinal(16) | ImportSymbol::Name("recv") => {
                ws2_recv as *const () as usize
            }
            ImportSymbol::Ordinal(17) | ImportSymbol::Name("recvfrom") => {
                ws2_recvfrom as *const () as usize
            }
            ImportSymbol::Ordinal(18) | ImportSymbol::Name("select") => {
                ws2_select as *const () as usize
            }
            ImportSymbol::Ordinal(19) | ImportSymbol::Name("send") => {
                ws2_send as *const () as usize
            }
            ImportSymbol::Ordinal(20) | ImportSymbol::Name("sendto") => {
                ws2_sendto as *const () as usize
            }
            ImportSymbol::Ordinal(21) | ImportSymbol::Name("setsockopt") => {
                ws2_setsockopt as *const () as usize
            }
            ImportSymbol::Ordinal(22) | ImportSymbol::Name("shutdown") => {
                ws2_shutdown as *const () as usize
            }
            ImportSymbol::Ordinal(23) | ImportSymbol::Name("socket") => {
                ws2_socket as *const () as usize
            }
            ImportSymbol::Ordinal(111) | ImportSymbol::Name("WSAGetLastError") => {
                ws2_wsa_get_last_error as *const () as usize
            }
            ImportSymbol::Ordinal(112) | ImportSymbol::Name("WSASetLastError") => {
                ws2_wsa_set_last_error as *const () as usize
            }
            ImportSymbol::Ordinal(115) | ImportSymbol::Name("WSAStartup") => {
                ws2_wsa_startup as *const () as usize
            }
            ImportSymbol::Ordinal(116) | ImportSymbol::Name("WSACleanup") => {
                ws2_wsa_cleanup as *const () as usize
            }
            ImportSymbol::Name("WSAIoctl") => ws2_wsa_ioctl as *const () as usize,
            ImportSymbol::Name("WSASocketW") | ImportSymbol::Name("WSASocketA") => {
                ws2_wsa_socket_w as *const () as usize
            }
            ImportSymbol::Name("WSASend") => ws2_wsa_send as *const () as usize,
            ImportSymbol::Name("WSASendTo") => ws2_wsa_send_to as *const () as usize,
            ImportSymbol::Name("WSARecv") => ws2_wsa_recv as *const () as usize,
            ImportSymbol::Name("WSARecvFrom") => ws2_wsa_recv_from as *const () as usize,
            ImportSymbol::Name("WSAPoll") => ws2_wsa_poll as *const () as usize,
            ImportSymbol::Name("WSACreateEvent") => ws2_wsa_create_event as *const () as usize,
            ImportSymbol::Name("WSACloseEvent") => ws2_wsa_close_event as *const () as usize,
            ImportSymbol::Name("WSASetEvent") => ws2_wsa_set_event as *const () as usize,
            ImportSymbol::Name("WSAResetEvent") => ws2_wsa_reset_event as *const () as usize,
            ImportSymbol::Name("WSAEventSelect") => ws2_wsa_event_select as *const () as usize,
            ImportSymbol::Name("WSAEnumNetworkEvents") => {
                ws2_wsa_enum_network_events as *const () as usize
            }
            ImportSymbol::Name("WSAWaitForMultipleEvents") => {
                ws2_wsa_wait_for_multiple_events as *const () as usize
            }
            ImportSymbol::Name("WSAGetOverlappedResult") => {
                ws2_wsa_get_overlapped_result as *const () as usize
            }
            ImportSymbol::Name("WSASendMsg") => ws2_wsa_send_msg as *const () as usize,
            ImportSymbol::Name("WSARecvMsg") => ws2_wsa_recv_msg as *const () as usize,
            ImportSymbol::Ordinal(52) | ImportSymbol::Name("gethostbyname") => {
                ws2_gethostbyname as *const () as usize
            }
            ImportSymbol::Ordinal(57) | ImportSymbol::Name("gethostname") => {
                ws2_gethostname_a as *const () as usize
            }
            ImportSymbol::Name("WSADuplicateSocketW")
            | ImportSymbol::Name("WSAEnumNameSpaceProvidersW")
            | ImportSymbol::Name("WSALookupServiceBeginW")
            | ImportSymbol::Name("WSALookupServiceEnd")
            | ImportSymbol::Name("WSALookupServiceNextW")
            | ImportSymbol::Name("WSASetServiceW")
            | ImportSymbol::Name("WSCEnumProtocols")
            | ImportSymbol::Name("WSCGetProviderPath") => ws2_wsa_ret_zero as *const () as usize,
            ImportSymbol::Name("inet_ntop") => ws2_inet_ntop as *const () as usize,
            ImportSymbol::Name("inet_pton") => ws2_inet_pton as *const () as usize,
            ImportSymbol::Name("getaddrinfo") => ws2_getaddrinfo as *const () as usize,
            ImportSymbol::Name("GetAddrInfoW") => ws2_getaddrinfo_w as *const () as usize,
            ImportSymbol::Name("GetAddrInfoExW") => ws2_getaddrinfo_ex_w as *const () as usize,
            ImportSymbol::Name("freeaddrinfo") | ImportSymbol::Name("FreeAddrInfoW") => {
                ws2_freeaddrinfo as *const () as usize
            }
            ImportSymbol::Name("FreeAddrInfoExW") | ImportSymbol::Name("FreeAddrInfoEx") => {
                ws2_freeaddrinfo_ex_w as *const () as usize
            }
            ImportSymbol::Name("GetHostNameW") => ws2_get_host_name_w as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("glassbone_nlm64.dll") {
        let addr: usize = match sym {
            ImportSymbol::Name("DllGetClassObject") => {
                nlm_dll_get_class_object as *const () as usize
            }
            ImportSymbol::Name("DllCanUnloadNow") => nlm_dll_can_unload_now as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("WSOCK32.dll") {
        return Some(ws2_wsa_ret_zero as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("MSWSOCK.dll") {
        let addr: usize = match sym {
            ImportSymbol::Name("AcceptEx") => ws2_accept_ex as *const () as usize,
            ImportSymbol::Name("GetAcceptExSockaddrs") => {
                ws2_get_accept_ex_sockaddrs as *const () as usize
            }
            ImportSymbol::Name("ConnectEx") => ws2_connect_ex as *const () as usize,
            ImportSymbol::Name("DisconnectEx") => ws2_disconnect_ex as *const () as usize,
            _ => mswsock_get_socket_error_message_w as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("IPHLPAPI.dll") {
        let addr: usize = match sym {
            ImportSymbol::Name("GetExtendedTcpTable") => {
                iphlp_get_extended_tcp_table as *const () as usize
            }
            ImportSymbol::Name("GetTcpTable") | ImportSymbol::Name("GetTcpTable2") => {
                iphlp_get_tcp_table as *const () as usize
            }
            ImportSymbol::Name("GetAdaptersAddresses") => {
                iphlp_get_adapters_addresses as *const () as usize
            }
            ImportSymbol::Name("GetAdaptersInfo") => iphlp_get_adapters_info as *const () as usize,
            ImportSymbol::Name("GetBestInterface") | ImportSymbol::Name("GetBestInterfaceEx") => {
                iphlp_get_best_interface as *const () as usize
            }
            ImportSymbol::Name("GetBestRoute") => iphlp_get_best_route as *const () as usize,
            ImportSymbol::Name("GetIfTable") => iphlp_get_if_table as *const () as usize,
            ImportSymbol::Name("GetIfTable2") => iphlp_get_if_table2 as *const () as usize,
            ImportSymbol::Name("FreeMibTable") => iphlp_free_mib_table as *const () as usize,
            ImportSymbol::Name("NotifyAddrChange")
            | ImportSymbol::Name("NotifyIpInterfaceChange")
            | ImportSymbol::Name("NotifyRouteChange2") => {
                iphlp_notify_pending as *const () as usize
            }
            ImportSymbol::Name("CancelMibChangeNotify2") => ws2_wsa_ret_zero as *const () as usize,
            _ => ws2_wsa_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    None
}

fn build_socket_inode_pid_map() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(proc_rd) = std::fs::read_dir("/proc") else {
        return map;
    };
    for ent in proc_rd.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        let Ok(fd_rd) = std::fs::read_dir(ent.path().join("fd")) else {
            continue;
        };
        for fde in fd_rd.flatten() {
            if let Ok(link) = std::fs::read_link(fde.path())
                && let Some(ls) = link.to_str()
                && let Some(rest) = ls.strip_prefix("socket:[")
                && let Some(num) = rest.strip_suffix(']')
                && let Ok(ino) = num.parse::<u64>()
            {
                map.entry(ino).or_insert(pid);
            }
        }
    }
    map
}

fn linux_tcp_state_to_win(st: u32) -> u32 {
    match st {
        0x01 => 5,  // ESTABLISHED -> MIB_TCP_STATE_ESTAB
        0x02 => 3,  // SYN_SENT -> MIB_TCP_STATE_SYN_SENT
        0x03 => 4,  // SYN_RECV -> MIB_TCP_STATE_SYN_RCVD
        0x04 => 6,  // FIN_WAIT1 -> MIB_TCP_STATE_FIN_WAIT1
        0x05 => 7,  // FIN_WAIT2 -> MIB_TCP_STATE_FIN_WAIT2
        0x06 => 11, // TIME_WAIT -> MIB_TCP_STATE_TIME_WAIT
        0x07 => 1,  // CLOSE -> MIB_TCP_STATE_CLOSED
        0x08 => 8,  // CLOSE_WAIT -> MIB_TCP_STATE_CLOSE_WAIT
        0x09 => 10, // LAST_ACK -> MIB_TCP_STATE_LAST_ACK
        0x0A => 2,  // LISTEN -> MIB_TCP_STATE_LISTEN
        0x0B => 9,  // CLOSING -> MIB_TCP_STATE_CLOSING
        _ => 1,
    }
}

fn read_proc_net_tcp_rows(need_pid: bool) -> Vec<(u32, u32, u32, u32, u32, u32)> {
    let mut rows = Vec::new();
    let Ok(txt) = std::fs::read_to_string("/proc/net/tcp") else {
        return rows;
    };
    let ino_map = if need_pid {
        build_socket_inode_pid_map()
    } else {
        HashMap::new()
    };
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((lip_s, lport_s)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((rip_s, rport_s)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(lip) = u32::from_str_radix(lip_s, 16) else {
            continue;
        };
        let Ok(lport_h) = u16::from_str_radix(lport_s, 16) else {
            continue;
        };
        let Ok(rip) = u32::from_str_radix(rip_s, 16) else {
            continue;
        };
        let Ok(rport_h) = u16::from_str_radix(rport_s, 16) else {
            continue;
        };
        let Ok(st_hex) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let ino = cols[9].parse::<u64>().unwrap_or(0);
        let pid = ino_map.get(&ino).copied().unwrap_or(0);
        let win_st = linux_tcp_state_to_win(st_hex);
        let lport_net = u32::from(lport_h.to_be());
        let rport_net = u32::from(rport_h.to_be());
        rows.push((win_st, lip, lport_net, rip, rport_net, pid));
    }
    rows
}

unsafe extern "win64" fn iphlp_get_extended_tcp_table(
    table: *mut u8,
    size_ptr: *mut u32,
    _order: i32,
    af: u32,
    table_class: u32,
    _reserved: u32,
) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetIfTable()");
    }
    if size_ptr.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    if af != 2 {
        // AF_INET6 or other: return empty table cleanly
        let need = 4u32;
        if table.is_null() || unsafe { *size_ptr } < need {
            unsafe { *size_ptr = need };
            return 122; // ERROR_INSUFFICIENT_BUFFER
        }
        unsafe {
            *(table as *mut u32) = 0;
            *size_ptr = need;
        }
        return 0;
    }
    let need_pid = table_class >= 3;
    let all_rows = read_proc_net_tcp_rows(need_pid);
    let filtered: Vec<_> = all_rows
        .into_iter()
        .filter(|r| match table_class % 3 {
            0 => r.0 == 2, // LISTENER
            1 => r.0 != 2, // CONNECTIONS
            _ => true,     // ALL
        })
        .collect();
    let row_sz: usize = match table_class {
        0..=2 => 20,  // MIB_TCPROW
        3..=5 => 24,  // MIB_TCPROW_OWNER_PID
        6..=8 => 160, // MIB_TCPROW_OWNER_MODULE
        _ => 24,
    };
    let need = (4 + filtered.len() * row_sz) as u32;
    if table.is_null() || unsafe { *size_ptr } < need {
        unsafe { *size_ptr = need };
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    unsafe {
        core::ptr::write_bytes(table, 0, need as usize);
        *(table as *mut u32) = filtered.len() as u32;
        for (i, &(st, lip, lp, rip, rp, pid)) in filtered.iter().enumerate() {
            let p = table.add(4 + i * row_sz);
            core::ptr::copy_nonoverlapping(st.to_le_bytes().as_ptr(), p, 4);
            core::ptr::copy_nonoverlapping(lip.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(lp.to_le_bytes().as_ptr(), p.add(8), 4);
            core::ptr::copy_nonoverlapping(rip.to_le_bytes().as_ptr(), p.add(12), 4);
            core::ptr::copy_nonoverlapping(rp.to_le_bytes().as_ptr(), p.add(16), 4);
            if row_sz >= 24 {
                let win_pid = if pid == 0 {
                    0
                } else if pid == 1 {
                    4
                } else {
                    crate::runtime::win_cid_from_linux(pid)
                };
                core::ptr::copy_nonoverlapping(win_pid.to_le_bytes().as_ptr(), p.add(20), 4);
            }
        }
        *size_ptr = need;
    }
    0
}

unsafe extern "win64" fn iphlp_get_tcp_table(
    table: *mut u8,
    size_ptr: *mut u32,
    order: i32,
) -> u32 {
    unsafe { iphlp_get_extended_tcp_table(table, size_ptr, order, 2, 2, 0) }
}

struct LinuxAdapterInfo {
    name: String,
    if_index: u32,
    is_loopback: bool,
    is_up: bool,
    mac: [u8; 6],
    addrs: Vec<(u16, Vec<u8>, u8)>, // (win_af, sockaddr_bytes, prefix_len)
}

fn read_linux_iface_mac(name: &str, fallback_idx: u32) -> [u8; 6] {
    if let Ok(txt) = std::fs::read_to_string(format!("/sys/class/net/{name}/address")) {
        let mut mac = [0u8; 6];
        let mut count = 0usize;
        for part in txt.trim().split(':') {
            if count < 6
                && let Ok(b) = u8::from_str_radix(part, 16)
            {
                mac[count] = b;
                count += 1;
            }
        }
        if count == 6 && mac.iter().any(|&b| b != 0) {
            return mac;
        }
    }
    [0x02u8, 0x42, 0xAC, 0x11, 0x00, (fallback_idx as u8) | 1]
}

fn read_linux_default_gateway() -> Option<(String, [u8; 4])> {
    let txt = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        // Default route: dest == 0, RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if dest == 0 && (flags & 0x3) == 0x3 && gw != 0 {
            // /proc/net/route stores IPv4 in host-endian uint32 of network-byte-order bytes
            return Some((cols[0].to_string(), gw.to_ne_bytes()));
        }
    }
    None
}

fn read_linux_dns_servers() -> Vec<[u8; 4]> {
    let mut out = Vec::new();
    let Ok(txt) = std::fs::read_to_string("/etc/resolv.conf") else {
        return out;
    };
    for line in txt.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        let Some(ip_str) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
            let octets = ip.octets();
            if !out.contains(&octets) {
                out.push(octets);
            }
        }
    }
    out
}

fn collect_linux_adapters(req_family: u32) -> Vec<LinuxAdapterInfo> {
    let mut map: Vec<LinuxAdapterInfo> = Vec::new();
    let mut head: *mut LinuxIfAddrs = core::ptr::null_mut();
    if unsafe { posix_getifaddrs(&mut head) } != 0 || head.is_null() {
        return map;
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { crate::runtime::read_ansi_cstr(ifa.ifa_name, 64) };
            let fam = unsafe { u16::from_le_bytes([*ifa.ifa_addr, *ifa.ifa_addr.add(1)]) };
            let (win_af, sa_len, prefix_len) = match fam {
                2 if req_family == 0 || req_family == 2 => (2u16, 16usize, 24u8),
                10 if req_family == 0 || req_family == 23 => (23u16, 28usize, 64u8),
                _ => (0u16, 0usize, 0u8),
            };
            if win_af != 0 {
                let mut sa = unsafe { core::slice::from_raw_parts(ifa.ifa_addr, sa_len) }.to_vec();
                let wf = win_af.to_le_bytes();
                sa[0] = wf[0];
                sa[1] = wf[1];
                let is_lo = (ifa.ifa_flags & 0x8) != 0 || name == "lo";
                let is_up = (ifa.ifa_flags & 0x1) != 0;
                if let Some(existing) = map.iter_mut().find(|a| a.name == name) {
                    existing.addrs.push((
                        win_af,
                        sa,
                        if is_lo && win_af == 2 { 8 } else { prefix_len },
                    ));
                } else {
                    let idx = (map.len() + 1) as u32;
                    let mac = if is_lo {
                        [0u8; 6]
                    } else {
                        read_linux_iface_mac(&name, idx)
                    };
                    map.push(LinuxAdapterInfo {
                        name,
                        if_index: idx,
                        is_loopback: is_lo,
                        is_up,
                        mac,
                        addrs: vec![(
                            win_af,
                            sa,
                            if is_lo && win_af == 2 { 8 } else { prefix_len },
                        )],
                    });
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { posix_freeifaddrs(head) };
    // Sort non-loopback UP interfaces ahead of loopback and reassign stable 1-based indices
    map.sort_by_key(|a| (a.is_loopback, !a.is_up));
    for (i, a) in map.iter_mut().enumerate() {
        a.if_index = (i + 1) as u32;
    }
    map
}

fn make_sockaddr_in(ip: [u8; 4]) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    sa[4..8].copy_from_slice(&ip);
    sa
}

unsafe extern "win64" fn iphlp_get_adapters_addresses(
    family: u32,
    _flags: u32,
    _reserved: *mut c_void,
    out_buf: *mut u8,
    size_ptr: *mut u32,
) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetIfTable()");
    }
    if size_ptr.is_null() {
        return 87;
    }
    let adapters = collect_linux_adapters(family);
    let default_gw = read_linux_default_gateway();
    let dns_servers = read_linux_dns_servers();
    const ADAPTER_SZ: usize = 448;
    const UNICAST_SZ: usize = 64;
    const ADDR_NODE_SZ: usize = 32; // IP_ADAPTER_DNS_SERVER_ADDRESS_XP / IP_ADAPTER_GATEWAY_ADDRESS_LH
    let mut need = 0usize;
    for a in &adapters {
        need += ADAPTER_SZ;
        need += (a.name.len() + 1 + 7) & !7; // ASCII AdapterName
        need += ((a.name.len() + 1) * 2 + 7) & !7; // UTF-16 FriendlyName
        need += 64; // UTF-16 Description + empty DnsSuffix
        for (_, sa, _) in &a.addrs {
            need += UNICAST_SZ + ((sa.len() + 7) & !7);
        }
        if !a.is_loopback && a.is_up {
            need += dns_servers.len() * (ADDR_NODE_SZ + 16);
            if default_gw
                .as_ref()
                .is_some_and(|(iface, _)| iface == &a.name)
            {
                need += ADDR_NODE_SZ + 16;
            }
        }
    }
    let need = need.max(64);
    let avail = unsafe { *size_ptr as usize };
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] GetAdaptersAddresses(fam={family}, flags=0x{_flags:x}, buf={out_buf:?}, avail={avail}, need={need}, n_adapters={})",
            adapters.len()
        );
    }
    if out_buf.is_null() || avail < need {
        unsafe { *size_ptr = need as u32 };
        return 111; // ERROR_BUFFER_OVERFLOW
    }
    if adapters.is_empty() {
        unsafe { *size_ptr = 0 };
        return 232; // ERROR_NO_DATA
    }
    unsafe { core::ptr::write_bytes(out_buf, 0, need) };
    let mut cursor = 0usize;
    let mut prev_adapter_off: Option<usize> = None;
    for a in &adapters {
        let base_off = cursor;
        cursor += ADAPTER_SZ;
        if let Some(po) = prev_adapter_off {
            let next_ptr = unsafe { out_buf.add(base_off) } as u64;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    next_ptr.to_le_bytes().as_ptr(),
                    out_buf.add(po + 0x08),
                    8,
                );
            }
        }
        prev_adapter_off = Some(base_off);

        let name_off = cursor;
        cursor += (a.name.len() + 1 + 7) & !7;
        unsafe {
            core::ptr::copy_nonoverlapping(a.name.as_ptr(), out_buf.add(name_off), a.name.len());
        }

        let friendly_off = cursor;
        let f_u16: Vec<u16> = a.name.encode_utf16().chain(core::iter::once(0)).collect();
        cursor += (f_u16.len() * 2 + 7) & !7;
        for (i, &u) in f_u16.iter().enumerate() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    u.to_le_bytes().as_ptr(),
                    out_buf.add(friendly_off + i * 2),
                    2,
                );
            }
        }

        let desc_off = cursor;
        let dns_off = cursor + 56;
        cursor += 64;
        let d_u16: Vec<u16> = "Glassbone NIC"
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        for (i, &u) in d_u16.iter().enumerate() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    u.to_le_bytes().as_ptr(),
                    out_buf.add(desc_off + i * 2),
                    2,
                );
            }
        }

        let mut first_uni_ptr = 0u64;
        let mut prev_uni_off: Option<usize> = None;
        let mut has_v4 = false;
        let mut has_v6 = false;
        for (af, sa, prefix) in &a.addrs {
            if *af == 2 {
                has_v4 = true;
            } else if *af == 23 {
                has_v6 = true;
            }
            let u_off = cursor;
            cursor += UNICAST_SZ;
            let sa_off = cursor;
            cursor += (sa.len() + 7) & !7;
            unsafe {
                core::ptr::copy_nonoverlapping(sa.as_ptr(), out_buf.add(sa_off), sa.len());
                let up = out_buf.add(u_off);
                core::ptr::copy_nonoverlapping((UNICAST_SZ as u32).to_le_bytes().as_ptr(), up, 4);
                let sa_ptr = out_buf.add(sa_off) as u64;
                core::ptr::copy_nonoverlapping(sa_ptr.to_le_bytes().as_ptr(), up.add(0x10), 8);
                core::ptr::copy_nonoverlapping(
                    (sa.len() as i32).to_le_bytes().as_ptr(),
                    up.add(0x18),
                    4,
                );
                core::ptr::copy_nonoverlapping(1i32.to_le_bytes().as_ptr(), up.add(0x20), 4);
                core::ptr::copy_nonoverlapping(1i32.to_le_bytes().as_ptr(), up.add(0x24), 4);
                core::ptr::copy_nonoverlapping(4i32.to_le_bytes().as_ptr(), up.add(0x28), 4);
                core::ptr::copy_nonoverlapping(u32::MAX.to_le_bytes().as_ptr(), up.add(0x2C), 4);
                core::ptr::copy_nonoverlapping(u32::MAX.to_le_bytes().as_ptr(), up.add(0x30), 4);
                core::ptr::copy_nonoverlapping(u32::MAX.to_le_bytes().as_ptr(), up.add(0x34), 4);
                *up.add(0x38) = *prefix;
            }
            let u_ptr = unsafe { out_buf.add(u_off) } as u64;
            if first_uni_ptr == 0 {
                first_uni_ptr = u_ptr;
            }
            if let Some(pu) = prev_uni_off {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        u_ptr.to_le_bytes().as_ptr(),
                        out_buf.add(pu + 0x08),
                        8,
                    );
                }
            }
            prev_uni_off = Some(u_off);
        }

        // Chain DNS server addresses (+0x30) and default gateway (+0x128) for non-loopback UP adapters
        let mut first_dns_ptr = 0u64;
        let mut first_gw_ptr = 0u64;
        if !a.is_loopback && a.is_up {
            let mut prev_dns_off: Option<usize> = None;
            for &ip in &dns_servers {
                let d_off = cursor;
                cursor += ADDR_NODE_SZ;
                let sa_off = cursor;
                cursor += 16;
                let sa = make_sockaddr_in(ip);
                unsafe {
                    core::ptr::copy_nonoverlapping(sa.as_ptr(), out_buf.add(sa_off), 16);
                    let dp = out_buf.add(d_off);
                    core::ptr::copy_nonoverlapping(
                        (ADDR_NODE_SZ as u32).to_le_bytes().as_ptr(),
                        dp,
                        4,
                    );
                    let sa_ptr = out_buf.add(sa_off) as u64;
                    core::ptr::copy_nonoverlapping(sa_ptr.to_le_bytes().as_ptr(), dp.add(0x10), 8);
                    core::ptr::copy_nonoverlapping(16i32.to_le_bytes().as_ptr(), dp.add(0x18), 4);
                }
                let d_ptr = unsafe { out_buf.add(d_off) } as u64;
                if first_dns_ptr == 0 {
                    first_dns_ptr = d_ptr;
                }
                if let Some(pd) = prev_dns_off {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            d_ptr.to_le_bytes().as_ptr(),
                            out_buf.add(pd + 0x08),
                            8,
                        );
                    }
                }
                prev_dns_off = Some(d_off);
            }
            if let Some((ref gw_if, gw_ip)) = default_gw
                && gw_if == &a.name
            {
                let g_off = cursor;
                cursor += ADDR_NODE_SZ;
                let sa_off = cursor;
                cursor += 16;
                let sa = make_sockaddr_in(gw_ip);
                unsafe {
                    core::ptr::copy_nonoverlapping(sa.as_ptr(), out_buf.add(sa_off), 16);
                    let gp = out_buf.add(g_off);
                    core::ptr::copy_nonoverlapping(
                        (ADDR_NODE_SZ as u32).to_le_bytes().as_ptr(),
                        gp,
                        4,
                    );
                    let sa_ptr = out_buf.add(sa_off) as u64;
                    core::ptr::copy_nonoverlapping(sa_ptr.to_le_bytes().as_ptr(), gp.add(0x10), 8);
                    core::ptr::copy_nonoverlapping(16i32.to_le_bytes().as_ptr(), gp.add(0x18), 4);
                }
                first_gw_ptr = unsafe { out_buf.add(g_off) } as u64;
            }
        }

        unsafe {
            let ap = out_buf.add(base_off);
            core::ptr::copy_nonoverlapping((ADAPTER_SZ as u32).to_le_bytes().as_ptr(), ap, 4);
            core::ptr::copy_nonoverlapping(a.if_index.to_le_bytes().as_ptr(), ap.add(0x04), 4);
            let name_ptr = out_buf.add(name_off) as u64;
            core::ptr::copy_nonoverlapping(name_ptr.to_le_bytes().as_ptr(), ap.add(0x10), 8);
            core::ptr::copy_nonoverlapping(first_uni_ptr.to_le_bytes().as_ptr(), ap.add(0x18), 8);
            core::ptr::copy_nonoverlapping(first_dns_ptr.to_le_bytes().as_ptr(), ap.add(0x30), 8);
            let dns_ptr = out_buf.add(dns_off) as u64;
            let desc_ptr = out_buf.add(desc_off) as u64;
            let fri_ptr = out_buf.add(friendly_off) as u64;
            core::ptr::copy_nonoverlapping(dns_ptr.to_le_bytes().as_ptr(), ap.add(0x38), 8);
            core::ptr::copy_nonoverlapping(desc_ptr.to_le_bytes().as_ptr(), ap.add(0x40), 8);
            core::ptr::copy_nonoverlapping(fri_ptr.to_le_bytes().as_ptr(), ap.add(0x48), 8);
            core::ptr::copy_nonoverlapping(a.mac.as_ptr(), ap.add(0x50), 6);
            let mac_len: u32 = if a.is_loopback { 0 } else { 6 };
            core::ptr::copy_nonoverlapping(mac_len.to_le_bytes().as_ptr(), ap.add(0x58), 4);
            let mut adapter_flags: u32 = 0;
            if !a.is_loopback {
                adapter_flags |= 0x04; // IP_ADAPTER_DHCP_ENABLED
            }
            if has_v4 {
                adapter_flags |= 0x80; // IP_ADAPTER_IPV4_ENABLED
            }
            if has_v6 {
                adapter_flags |= 0x100; // IP_ADAPTER_IPV6_ENABLED
            }
            core::ptr::copy_nonoverlapping(adapter_flags.to_le_bytes().as_ptr(), ap.add(0x5C), 4);
            core::ptr::copy_nonoverlapping(1500u32.to_le_bytes().as_ptr(), ap.add(0x60), 4);
            let if_type: u32 = if a.is_loopback { 24 } else { 6 };
            core::ptr::copy_nonoverlapping(if_type.to_le_bytes().as_ptr(), ap.add(0x64), 4);
            let oper: u32 = if a.is_up { 1 } else { 2 };
            core::ptr::copy_nonoverlapping(oper.to_le_bytes().as_ptr(), ap.add(0x68), 4);
            core::ptr::copy_nonoverlapping(a.if_index.to_le_bytes().as_ptr(), ap.add(0x6C), 4);
            // IP_ADAPTER_ADDRESSES_LH fields (x64 Vista+):
            // +0xB8 TransmitLinkSpeed(8), +0xC0 ReceiveLinkSpeed(8),
            // +0xD0 FirstGatewayAddress(8), +0xD8 Ipv4Metric(4), +0xDC Ipv6Metric(4),
            // +0xE0 Luid(8), +0x10C ConnectionType(4)
            let link_speed: u64 = 1_000_000_000;
            core::ptr::copy_nonoverlapping(link_speed.to_le_bytes().as_ptr(), ap.add(0xB8), 8);
            core::ptr::copy_nonoverlapping(link_speed.to_le_bytes().as_ptr(), ap.add(0xC0), 8);
            core::ptr::copy_nonoverlapping(first_gw_ptr.to_le_bytes().as_ptr(), ap.add(0xD0), 8);
            core::ptr::copy_nonoverlapping(25u32.to_le_bytes().as_ptr(), ap.add(0xD8), 4);
            core::ptr::copy_nonoverlapping(25u32.to_le_bytes().as_ptr(), ap.add(0xDC), 4);
            let luid: u64 = ((if_type as u64) << 48) | (a.if_index as u64);
            core::ptr::copy_nonoverlapping(luid.to_le_bytes().as_ptr(), ap.add(0xE0), 8);
            core::ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), ap.add(0xF8), 4); // CompartmentId = NET_IF_COMPARTMENT_ID_PRIMARY
            let mut net_guid = [0u8; 16];
            net_guid[0..4].copy_from_slice(&a.if_index.to_le_bytes());
            net_guid[4..10].copy_from_slice(&a.mac);
            net_guid[15] = 1;
            core::ptr::copy_nonoverlapping(net_guid.as_ptr(), ap.add(0xFC), 16); // NetworkGuid
            core::ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), ap.add(0x10C), 4); // NET_IF_CONNECTION_DEDICATED
        }
    }
    unsafe { *size_ptr = cursor as u32 };
    0
}

unsafe extern "win64" fn iphlp_get_adapters_info(buf: *mut u8, size_ptr: *mut u32) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetIfTable()");
    }
    if size_ptr.is_null() {
        return 87;
    }
    let adapters: Vec<LinuxAdapterInfo> = collect_linux_adapters(2)
        .into_iter()
        .filter(|a| !a.is_loopback && a.is_up)
        .collect();
    if adapters.is_empty() {
        unsafe { *size_ptr = 0 };
        return 232; // ERROR_NO_DATA
    }
    // sizeof(IP_ADAPTER_INFO) on x64 is 704 bytes (0x2C0)
    const INFO_SZ: usize = 704;
    let need = adapters.len() * INFO_SZ;
    if ws2_trace_on() {
        eprintln!(
            "[gbexec-ws2] GetAdaptersInfo(buf={buf:?}, avail={}, need={need}, n={})",
            unsafe { *size_ptr },
            adapters.len()
        );
    }
    if buf.is_null() || (unsafe { *size_ptr } as usize) < need {
        unsafe { *size_ptr = need as u32 };
        return 111; // ERROR_BUFFER_OVERFLOW
    }
    let default_gw = read_linux_default_gateway();
    unsafe { core::ptr::write_bytes(buf, 0, need) };
    for (i, a) in adapters.iter().enumerate() {
        let p = unsafe { buf.add(i * INFO_SZ) };
        unsafe {
            if i + 1 < adapters.len() {
                let next_ptr = buf.add((i + 1) * INFO_SZ) as u64;
                core::ptr::copy_nonoverlapping(next_ptr.to_le_bytes().as_ptr(), p, 8);
            }
            // +0x0C AdapterName[260]
            let nlen = a.name.len().min(259);
            core::ptr::copy_nonoverlapping(a.name.as_ptr(), p.add(0x0C), nlen);
            // +0x110 Description[132]
            let desc = b"Glassbone NIC";
            core::ptr::copy_nonoverlapping(desc.as_ptr(), p.add(0x110), desc.len());
            // +0x194 AddressLength(4), +0x198 Address[8], +0x1A0 Index(4), +0x1A4 Type(4), +0x1A8 DhcpEnabled(4)
            core::ptr::copy_nonoverlapping(6u32.to_le_bytes().as_ptr(), p.add(0x194), 4);
            core::ptr::copy_nonoverlapping(a.mac.as_ptr(), p.add(0x198), 6);
            core::ptr::copy_nonoverlapping(a.if_index.to_le_bytes().as_ptr(), p.add(0x1A0), 4);
            core::ptr::copy_nonoverlapping(6u32.to_le_bytes().as_ptr(), p.add(0x1A4), 4); // MIB_IF_TYPE_ETHERNET
            core::ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(0x1A8), 4);
            // +0x1B8 IpAddressList (IP_ADDR_STRING: Next(8), IpAddress[16], IpMask[16], Context(4) = 48B)
            if let Some((_, sa, _)) = a.addrs.iter().find(|(af, _, _)| *af == 2)
                && sa.len() >= 8
            {
                let ip_s = format!("{}.{}.{}.{}", sa[4], sa[5], sa[6], sa[7]);
                let ip_b = ip_s.as_bytes();
                core::ptr::copy_nonoverlapping(ip_b.as_ptr(), p.add(0x1C0), ip_b.len().min(15));
                let mask_b = b"255.255.255.0";
                core::ptr::copy_nonoverlapping(mask_b.as_ptr(), p.add(0x1D0), mask_b.len());
            }
            // +0x1E8 GatewayList (IP_ADDR_STRING)
            if let Some((ref gw_if, gw_ip)) = default_gw
                && gw_if == &a.name
            {
                let gw_s = format!("{}.{}.{}.{}", gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3]);
                let gw_b = gw_s.as_bytes();
                core::ptr::copy_nonoverlapping(gw_b.as_ptr(), p.add(0x1F0), gw_b.len().min(15));
            }
        }
    }
    unsafe { *size_ptr = need as u32 };
    0
}

unsafe extern "win64" fn iphlp_get_best_interface(_dst: u64, out_idx: *mut u32) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetBestInterface(dst=0x{_dst:x})");
    }
    let adapters = collect_linux_adapters(0);
    let default_gw = read_linux_default_gateway();
    let best = default_gw
        .as_ref()
        .and_then(|(iface, _)| adapters.iter().find(|a| &a.name == iface))
        .or_else(|| adapters.iter().find(|a| !a.is_loopback && a.is_up))
        .or_else(|| adapters.first())
        .map(|a| a.if_index)
        .unwrap_or(1);
    if !out_idx.is_null() {
        unsafe { *out_idx = best };
    }
    0
}

unsafe extern "win64" fn iphlp_get_best_route(_dst: u32, _src: u32, out_row: *mut u8) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetBestRoute(dst=0x{_dst:x}, src=0x{_src:x})");
    }
    if !out_row.is_null() {
        unsafe { core::ptr::write_bytes(out_row, 0, 56) };
        let adapters = collect_linux_adapters(2);
        let default_gw = read_linux_default_gateway();
        let best_idx = default_gw
            .as_ref()
            .and_then(|(iface, _)| adapters.iter().find(|a| &a.name == iface))
            .or_else(|| adapters.iter().find(|a| !a.is_loopback && a.is_up))
            .map(|a| a.if_index)
            .unwrap_or(1);
        let gw_u32 = default_gw
            .as_ref()
            .map(|(_, ip)| u32::from_ne_bytes(*ip))
            .unwrap_or(0);
        unsafe {
            // MIB_IPFORWARDROW: +0x0C dwForwardNextHop, +0x10 dwForwardIfIndex,
            // +0x14 dwForwardType=4 (INDIRECT), +0x18 dwForwardProto=3 (NETMGMT), +0x24 dwForwardMetric1=100
            core::ptr::copy_nonoverlapping(gw_u32.to_le_bytes().as_ptr(), out_row.add(0x0C), 4);
            core::ptr::copy_nonoverlapping(best_idx.to_le_bytes().as_ptr(), out_row.add(0x10), 4);
            core::ptr::copy_nonoverlapping(4u32.to_le_bytes().as_ptr(), out_row.add(0x14), 4);
            core::ptr::copy_nonoverlapping(3u32.to_le_bytes().as_ptr(), out_row.add(0x18), 4);
            core::ptr::copy_nonoverlapping(100u32.to_le_bytes().as_ptr(), out_row.add(0x24), 4);
        }
    }
    0
}

unsafe extern "win64" fn iphlp_get_if_table(
    table: *mut u8,
    size_ptr: *mut u32,
    _order: i32,
) -> u32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-ws2] GetIfTable()");
    }
    if size_ptr.is_null() {
        return 87;
    }
    let adapters = collect_linux_adapters(0);
    // sizeof(MIB_IFROW) == 860 bytes
    const ROW_SZ: usize = 860;
    let need = (4 + adapters.len() * ROW_SZ) as u32;
    if table.is_null() || unsafe { *size_ptr } < need {
        unsafe { *size_ptr = need };
        return 122; // ERROR_INSUFFICIENT_BUFFER
    }
    unsafe {
        core::ptr::write_bytes(table, 0, need as usize);
        *(table as *mut u32) = adapters.len() as u32;
        for (i, a) in adapters.iter().enumerate() {
            let p = table.add(4 + i * ROW_SZ);
            // +0x000 wszName[256] (512B), +0x200 dwIndex, +0x204 dwType, +0x208 dwMtu,
            // +0x20C dwSpeed, +0x210 dwPhysAddrLen, +0x214 bPhysAddr[8],
            // +0x21C dwAdminStatus=1, +0x220 dwOperStatus (5=OPERATIONAL, 0=NON_OPERATIONAL)
            let wname: Vec<u16> = a.name.encode_utf16().take(255).collect();
            for (j, &u) in wname.iter().enumerate() {
                core::ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), p.add(j * 2), 2);
            }
            let if_type: u32 = if a.is_loopback { 24 } else { 6 };
            core::ptr::copy_nonoverlapping(a.if_index.to_le_bytes().as_ptr(), p.add(0x200), 4);
            core::ptr::copy_nonoverlapping(if_type.to_le_bytes().as_ptr(), p.add(0x204), 4);
            core::ptr::copy_nonoverlapping(1500u32.to_le_bytes().as_ptr(), p.add(0x208), 4);
            core::ptr::copy_nonoverlapping(
                1_000_000_000u32.to_le_bytes().as_ptr(),
                p.add(0x20C),
                4,
            );
            let plen: u32 = if a.is_loopback { 0 } else { 6 };
            core::ptr::copy_nonoverlapping(plen.to_le_bytes().as_ptr(), p.add(0x210), 4);
            core::ptr::copy_nonoverlapping(a.mac.as_ptr(), p.add(0x214), 6);
            core::ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(0x21C), 4);
            let oper: u32 = if a.is_up { 5 } else { 0 };
            core::ptr::copy_nonoverlapping(oper.to_le_bytes().as_ptr(), p.add(0x220), 4);
        }
        *size_ptr = need;
    }
    0
}

unsafe extern "win64" fn iphlp_get_if_table2(table_ptr: *mut *mut u8) -> u32 {
    let _g = SudGuard::enter();
    if table_ptr.is_null() {
        return 87;
    }
    let adapters = collect_linux_adapters(0);
    // MIB_IF_TABLE2: NumEntries(u32) + 4B pad + Table[N] of MIB_IF_ROW2 (1352 bytes each)
    const ROW2_SZ: usize = 1352;
    let total = 8 + adapters.len() * ROW2_SZ;
    let mem = crate::runtime::heap_alloc(total.max(16), true) as *mut u8;
    if mem.is_null() {
        return 8; // ERROR_NOT_ENOUGH_MEMORY
    }
    unsafe {
        *(mem as *mut u32) = adapters.len() as u32;
        for (i, a) in adapters.iter().enumerate() {
            let p = mem.add(8 + i * ROW2_SZ);
            let if_type: u32 = if a.is_loopback { 24 } else { 6 };
            let luid: u64 = ((if_type as u64) << 48) | (a.if_index as u64);
            // +0x000 InterfaceLuid(8), +0x008 InterfaceIndex(4), +0x00C InterfaceGuid(16),
            // +0x01C Alias[257](514B), +0x21E Description[257](514B),
            // +0x420 PhysicalAddressLength(4), +0x424 PhysicalAddress[32],
            // +0x444 PermanentPhysicalAddress[32], +0x464 Mtu(4), +0x468 Type(4),
            // +0x46C TunnelType(4), +0x470 MediaType(4), +0x474 PhysicalMediumType(4),
            // +0x478 AccessType(4), +0x47C DirectionType(4), +0x480 Flags(1),
            // +0x484 OperStatus(4), +0x488 AdminStatus(4), +0x48C MediaConnectState(4),
            // +0x4A0 TransmitLinkSpeed(8), +0x4A8 ReceiveLinkSpeed(8)
            core::ptr::copy_nonoverlapping(luid.to_le_bytes().as_ptr(), p, 8);
            core::ptr::copy_nonoverlapping(a.if_index.to_le_bytes().as_ptr(), p.add(0x008), 4);
            let wname: Vec<u16> = a.name.encode_utf16().take(256).collect();
            for (j, &u) in wname.iter().enumerate() {
                core::ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), p.add(0x01C + j * 2), 2);
                core::ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), p.add(0x21E + j * 2), 2);
            }
            let plen: u32 = if a.is_loopback { 0 } else { 6 };
            core::ptr::copy_nonoverlapping(plen.to_le_bytes().as_ptr(), p.add(0x420), 4);
            core::ptr::copy_nonoverlapping(a.mac.as_ptr(), p.add(0x424), 6);
            core::ptr::copy_nonoverlapping(a.mac.as_ptr(), p.add(0x444), 6);
            core::ptr::copy_nonoverlapping(1500u32.to_le_bytes().as_ptr(), p.add(0x464), 4);
            core::ptr::copy_nonoverlapping(if_type.to_le_bytes().as_ptr(), p.add(0x468), 4);
            let oper: u32 = if a.is_up { 1 } else { 2 }; // IfOperStatusUp = 1
            core::ptr::copy_nonoverlapping(oper.to_le_bytes().as_ptr(), p.add(0x484), 4);
            core::ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), p.add(0x488), 4); // NET_IF_ADMIN_STATUS_UP
            let conn: u32 = if a.is_up { 1 } else { 2 }; // MediaConnectStateConnected = 1
            core::ptr::copy_nonoverlapping(conn.to_le_bytes().as_ptr(), p.add(0x48C), 4);
            let speed: u64 = 1_000_000_000;
            core::ptr::copy_nonoverlapping(speed.to_le_bytes().as_ptr(), p.add(0x4A0), 8);
            core::ptr::copy_nonoverlapping(speed.to_le_bytes().as_ptr(), p.add(0x4A8), 8);
        }
        *table_ptr = mem;
    }
    0
}

unsafe extern "win64" fn iphlp_free_mib_table(mem: *mut c_void) {
    let _g = SudGuard::enter();
    if !mem.is_null() {
        let _ = crate::runtime::heap_free(mem);
    }
}

extern "win64" fn iphlp_notify_pending() -> u32 {
    997 // ERROR_IO_PENDING
}

// ---------------------------------------------------------------------------
// Linux-backed Windows Network List Manager (netprofm OS service provider)
// Loaded via unmodified combase.dll as C:\Windows\System32\glassbone_nlm64.dll
// for CLSID_NetworkListManager {DCB00C01-570F-4A9B-8D69-199FDBA5723B}.
// ---------------------------------------------------------------------------

/// Build a minimal, valid clean-room PE32+ DLL (`glassbone_nlm64.dll`) exporting
/// `DllGetClassObject` and `DllCanUnloadNow` for `bridge_pe.rs`.
pub fn build_glassbone_nlm_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0x800];
    let w16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

    img[0] = b'M';
    img[1] = b'Z';
    w32(&mut img, 0x3C, 0x80);
    let pe = 0x80;
    img[pe..pe + 4].copy_from_slice(b"PE\0\0");
    w16(&mut img, pe + 4, 0x8664); // AMD64
    w16(&mut img, pe + 6, 2); // 2 sections (.text, .rdata)
    w32(&mut img, pe + 8, 0x6700_0000); // non-zero TimeDateStamp
    w16(&mut img, pe + 20, 0xF0); // SizeOfOptionalHeader
    w16(&mut img, pe + 22, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = pe + 24;
    w16(&mut img, opt, 0x020B); // PE32+
    img[opt + 2] = 14;
    w32(&mut img, opt + 4, 0x1000); // SizeOfCode
    w32(&mut img, opt + 8, 0x1000); // SizeOfInitializedData
    w32(&mut img, opt + 16, 0x1040); // AddressOfEntryPoint (DllMain)
    w32(&mut img, opt + 20, 0x1000); // BaseOfCode
    w64(&mut img, opt + 24, 0x1_8000_0000); // ImageBase
    w32(&mut img, opt + 32, 0x1000); // SectionAlignment
    w32(&mut img, opt + 36, 0x200); // FileAlignment
    w16(&mut img, opt + 40, 6); // MajorOSVersion
    w16(&mut img, opt + 48, 6); // MajorSubsystemVersion
    w32(&mut img, opt + 56, 0x3000); // SizeOfImage
    w32(&mut img, opt + 60, 0x400); // SizeOfHeaders
    w16(&mut img, opt + 68, 2); // WINDOWS_GUI
    w16(&mut img, opt + 70, 0x0160); // DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA
    w64(&mut img, opt + 72, 0x10_0000);
    w64(&mut img, opt + 80, 0x1000);
    w64(&mut img, opt + 88, 0x10_0000);
    w64(&mut img, opt + 96, 0x1000);
    w32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes
    w32(&mut img, opt + 112, 0x2000); // Export RVA
    w32(&mut img, opt + 116, 0x140); // Export Size
    w32(&mut img, opt + 112 + 5 * 8, 0x2180); // BaseReloc RVA
    w32(&mut img, opt + 116 + 5 * 8, 12); // BaseReloc Size

    let sec0 = 0x188;
    img[sec0..sec0 + 5].copy_from_slice(b".text");
    w32(&mut img, sec0 + 8, 0x200);
    w32(&mut img, sec0 + 12, 0x1000);
    w32(&mut img, sec0 + 16, 0x200);
    w32(&mut img, sec0 + 20, 0x400);
    w32(&mut img, sec0 + 36, 0x6000_0020);

    let sec1 = sec0 + 40;
    img[sec1..sec1 + 6].copy_from_slice(b".rdata");
    w32(&mut img, sec1 + 8, 0x200);
    w32(&mut img, sec1 + 12, 0x2000);
    w32(&mut img, sec1 + 16, 0x200);
    w32(&mut img, sec1 + 20, 0x600);
    w32(&mut img, sec1 + 36, 0x4000_0040);

    // .text @ file 0x400: 2 export stubs + DllMain @ +0x40
    for k in 0..2usize {
        let p = 0x400 + k * 0x20;
        img[p] = 0xB8;
        w32(&mut img, p + 1, 0x8000_4001); // E_NOTIMPL before bridge_pe patches
        img[p + 5] = 0xC3;
    }
    img[0x440] = 0xB8;
    w32(&mut img, 0x441, 1);
    img[0x445] = 0xC3;

    // .rdata @ file 0x600 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY
    // Sorted alphabetically for binary-search GetProcAddress!
    let names = [
        b"DllCanUnloadNow\0".as_slice(),
        b"DllGetClassObject\0".as_slice(),
    ];
    w32(&mut img, 0x600 + 12, 0x2080); // DLL name RVA
    w32(&mut img, 0x600 + 16, 1); // Base ordinal
    w32(&mut img, 0x600 + 20, 2); // NumberOfFunctions
    w32(&mut img, 0x600 + 24, 2); // NumberOfNames
    w32(&mut img, 0x600 + 28, 0x2030); // EAT RVA
    w32(&mut img, 0x600 + 32, 0x2040); // ENT RVA
    w32(&mut img, 0x600 + 36, 0x2050); // EOT RVA
    let dll_str = b"glassbone_nlm64.dll\0";
    img[0x680..0x680 + dll_str.len()].copy_from_slice(dll_str);
    let mut cur = 0x6A0usize;
    for (i, n) in names.iter().enumerate() {
        w32(&mut img, 0x630 + i * 4, 0x1000 + (i as u32) * 0x20);
        w32(&mut img, 0x640 + i * 4, 0x2000 + (cur - 0x600) as u32);
        w16(&mut img, 0x650 + i * 2, i as u16);
        img[cur..cur + n.len()].copy_from_slice(n);
        cur += n.len();
    }
    // Minimal BaseReloc block @ RVA 0x2180 (file 0x780) so ntdll!LdrRelocateImage accepts any load address
    w32(&mut img, 0x780, 0x1000);
    w32(&mut img, 0x784, 12);
    w32(&mut img, 0x788, 0);
    img
}

const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_ICLASSFACTORY: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_IDISPATCH: [u8; 16] = [
    0x00, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
// {DCB00000-570F-4A9B-8D69-199FDBA5723B}
const IID_INETWORKLISTMANAGER: [u8; 16] = [
    0x00, 0x00, 0xb0, 0xdc, 0x0f, 0x57, 0x9b, 0x4a, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b,
];
// {B196B284-B1B1-101A-9E6E-00DD0112296E}
const IID_ICONNECTIONPOINTCONTAINER: [u8; 16] = [
    0x84, 0xb2, 0x96, 0xb1, 0xb1, 0xb1, 0x1a, 0x10, 0x9e, 0x6e, 0x00, 0xdd, 0x01, 0x12, 0x29, 0x6e,
];
// {B196B286-B1B1-101A-9E6E-00DD0112296E}
const IID_ICONNECTIONPOINT: [u8; 16] = [
    0x86, 0xb2, 0x96, 0xb1, 0xb1, 0xb1, 0x1a, 0x10, 0x9e, 0x6e, 0x00, 0xdd, 0x01, 0x12, 0x29, 0x6e,
];
// {DCB00001-570F-4A9B-8D69-199FDBA5723B}
const IID_INETWORKLISTMANAGEREVENTS: [u8; 16] = [
    0x01, 0x00, 0xb0, 0xdc, 0x0f, 0x57, 0x9b, 0x4a, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b,
];

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

#[repr(transparent)]
struct SyncPtr(*const c_void);
unsafe impl Sync for SyncPtr {}

#[repr(C)]
struct ComObject {
    vtable: *const SyncPtr,
}

unsafe impl Sync for ComObject {}

extern "win64" fn com_addref(_this: *mut c_void) -> u32 {
    2
}
extern "win64" fn com_release(_this: *mut c_void) -> u32 {
    1
}
extern "win64" fn com_ret_notimpl(_this: *mut c_void) -> i32 {
    E_NOTIMPL
}
extern "win64" fn com_ret_ok(_this: *mut c_void) -> i32 {
    S_OK
}

// --- IEnumNetworks / IEnumNetworkConnections (empty enumerator) ---
unsafe extern "win64" fn nlm_enum_qi(
    this: *mut c_void,
    _riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe { *ppv = this };
    S_OK
}
unsafe extern "win64" fn nlm_enum_next(
    _this: *mut c_void,
    _celt: u32,
    _rgelt: *mut *mut c_void,
    fetched: *mut u32,
) -> i32 {
    if !fetched.is_null() {
        unsafe { *fetched = 0 };
    }
    S_FALSE
}

static NLM_ENUM_VTBL: [SyncPtr; 12] = [
    SyncPtr(nlm_enum_qi as *const c_void),
    SyncPtr(com_addref as *const c_void),
    SyncPtr(com_release as *const c_void),
    SyncPtr(com_ret_notimpl as *const c_void), // GetTypeInfoCount
    SyncPtr(com_ret_notimpl as *const c_void), // GetTypeInfo
    SyncPtr(com_ret_notimpl as *const c_void), // GetIDsOfNames
    SyncPtr(com_ret_notimpl as *const c_void), // Invoke
    SyncPtr(com_ret_notimpl as *const c_void), // get__NewEnum
    SyncPtr(nlm_enum_next as *const c_void),   // Next
    SyncPtr(com_ret_ok as *const c_void),      // Skip
    SyncPtr(com_ret_ok as *const c_void),      // Reset
    SyncPtr(com_ret_notimpl as *const c_void), // Clone
];
static NLM_ENUM_OBJ: ComObject = ComObject {
    vtable: NLM_ENUM_VTBL.as_ptr(),
};

// --- IConnectionPoint ---
unsafe extern "win64" fn nlm_cp_qi(
    _this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_ICONNECTIONPOINT {
        unsafe { *ppv = &NLM_CP_OBJ as *const ComObject as *mut c_void };
        S_OK
    } else {
        unsafe { *ppv = core::ptr::null_mut() };
        E_NOINTERFACE
    }
}
unsafe extern "win64" fn nlm_cp_get_iid(_this: *mut c_void, out: *mut [u8; 16]) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = IID_INETWORKLISTMANAGEREVENTS };
    S_OK
}
unsafe extern "win64" fn nlm_cp_get_cpc(_this: *mut c_void, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe { *ppv = &NLM_CPC_OBJ as *const ComObject as *mut c_void };
    S_OK
}
unsafe extern "win64" fn nlm_cp_advise(
    _this: *mut c_void,
    _sink: *mut c_void,
    cookie: *mut u32,
) -> i32 {
    static NEXT_COOKIE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    if !cookie.is_null() {
        unsafe { *cookie = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed) };
    }
    S_OK
}
extern "win64" fn nlm_cp_unadvise(_this: *mut c_void, _cookie: u32) -> i32 {
    S_OK
}

static NLM_CP_VTBL: [SyncPtr; 8] = [
    SyncPtr(nlm_cp_qi as *const c_void),
    SyncPtr(com_addref as *const c_void),
    SyncPtr(com_release as *const c_void),
    SyncPtr(nlm_cp_get_iid as *const c_void),
    SyncPtr(nlm_cp_get_cpc as *const c_void),
    SyncPtr(nlm_cp_advise as *const c_void),
    SyncPtr(nlm_cp_unadvise as *const c_void),
    SyncPtr(com_ret_notimpl as *const c_void),
];
static NLM_CP_OBJ: ComObject = ComObject {
    vtable: NLM_CP_VTBL.as_ptr(),
};

// --- IConnectionPointContainer ---
unsafe extern "win64" fn nlm_cpc_find_cp(
    _this: *mut c_void,
    _riid: *const [u8; 16],
    pp_cp: *mut *mut c_void,
) -> i32 {
    if pp_cp.is_null() {
        return E_POINTER;
    }
    unsafe { *pp_cp = &NLM_CP_OBJ as *const ComObject as *mut c_void };
    S_OK
}
static NLM_CPC_VTBL: [SyncPtr; 5] = [
    SyncPtr(nlm_qi as *const c_void),
    SyncPtr(com_addref as *const c_void),
    SyncPtr(com_release as *const c_void),
    SyncPtr(com_ret_notimpl as *const c_void), // EnumConnectionPoints
    SyncPtr(nlm_cpc_find_cp as *const c_void), // FindConnectionPoint
];
static NLM_CPC_OBJ: ComObject = ComObject {
    vtable: NLM_CPC_VTBL.as_ptr(),
};

// --- INetworkListManager ---
unsafe extern "win64" fn nlm_qi(
    _this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IDISPATCH || g == IID_INETWORKLISTMANAGER {
        unsafe { *ppv = &NLM_OBJ as *const ComObject as *mut c_void };
        S_OK
    } else if g == IID_ICONNECTIONPOINTCONTAINER {
        unsafe { *ppv = &NLM_CPC_OBJ as *const ComObject as *mut c_void };
        S_OK
    } else {
        unsafe { *ppv = core::ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn nlm_get_networks(
    _this: *mut c_void,
    _flags: u32,
    pp_enum: *mut *mut c_void,
) -> i32 {
    if pp_enum.is_null() {
        return E_POINTER;
    }
    unsafe { *pp_enum = &NLM_ENUM_OBJ as *const ComObject as *mut c_void };
    S_OK
}

unsafe extern "win64" fn nlm_get_connections(_this: *mut c_void, pp_enum: *mut *mut c_void) -> i32 {
    if pp_enum.is_null() {
        return E_POINTER;
    }
    unsafe { *pp_enum = &NLM_ENUM_OBJ as *const ComObject as *mut c_void };
    S_OK
}

unsafe extern "win64" fn nlm_is_connected_to_internet(_this: *mut c_void, out: *mut i16) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return E_POINTER;
    }
    let online = read_linux_default_gateway().is_some();
    if ws2_trace_on() {
        eprintln!("[gbexec-nlm] INetworkListManager::get_IsConnectedToInternet() -> {online}");
    }
    unsafe { *out = if online { -1 } else { 0 } }; // VARIANT_TRUE / VARIANT_FALSE
    S_OK
}

unsafe extern "win64" fn nlm_is_connected(_this: *mut c_void, out: *mut i16) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return E_POINTER;
    }
    let up = collect_linux_adapters(0)
        .iter()
        .any(|a| !a.is_loopback && a.is_up);
    if ws2_trace_on() {
        eprintln!("[gbexec-nlm] INetworkListManager::get_IsConnected() -> {up}");
    }
    unsafe { *out = if up { -1 } else { 0 } };
    S_OK
}

unsafe extern "win64" fn nlm_get_connectivity(_this: *mut c_void, out: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return E_POINTER;
    }
    let has_gw = read_linux_default_gateway().is_some();
    let has_up = collect_linux_adapters(0)
        .iter()
        .any(|a| !a.is_loopback && a.is_up);
    // NLM_CONNECTIVITY_IPV4_SUBNET(0x10) | LOCALNETWORK(0x20) | INTERNET(0x40)
    let flags: u32 = if has_gw {
        0x0070
    } else if has_up {
        0x0030
    } else {
        0
    };
    if ws2_trace_on() {
        eprintln!("[gbexec-nlm] INetworkListManager::GetConnectivity() -> 0x{flags:04x}");
    }
    unsafe { *out = flags };
    S_OK
}

static NLM_VTBL: [SyncPtr; 16] = [
    SyncPtr(nlm_qi as *const c_void),
    SyncPtr(com_addref as *const c_void),
    SyncPtr(com_release as *const c_void),
    SyncPtr(com_ret_notimpl as *const c_void), // GetTypeInfoCount
    SyncPtr(com_ret_notimpl as *const c_void), // GetTypeInfo
    SyncPtr(com_ret_notimpl as *const c_void), // GetIDsOfNames
    SyncPtr(com_ret_notimpl as *const c_void), // Invoke
    SyncPtr(nlm_get_networks as *const c_void), // GetNetworks
    SyncPtr(com_ret_notimpl as *const c_void), // GetNetwork
    SyncPtr(nlm_get_connections as *const c_void), // GetNetworkConnections
    SyncPtr(com_ret_notimpl as *const c_void), // GetNetworkConnection
    SyncPtr(nlm_is_connected_to_internet as *const c_void), // get_IsConnectedToInternet
    SyncPtr(nlm_is_connected as *const c_void), // get_IsConnected
    SyncPtr(nlm_get_connectivity as *const c_void), // GetConnectivity
    SyncPtr(com_ret_ok as *const c_void),      // SetSimulatedProfileInfo
    SyncPtr(com_ret_ok as *const c_void),      // ClearSimulatedProfileInfo
];
static NLM_OBJ: ComObject = ComObject {
    vtable: NLM_VTBL.as_ptr(),
};

// --- IClassFactory ---
unsafe extern "win64" fn nlm_cf_qi(
    _this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_ICLASSFACTORY {
        unsafe { *ppv = &NLM_CF_OBJ as *const ComObject as *mut c_void };
        S_OK
    } else {
        unsafe { *ppv = core::ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn nlm_cf_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if !outer.is_null() {
        return 0x8004_0110u32 as i32; // CLASS_E_NOAGGREGATION
    }
    unsafe { nlm_qi(core::ptr::null_mut(), riid, ppv) }
}

extern "win64" fn nlm_cf_lock_server(_this: *mut c_void, _lock: i32) -> i32 {
    S_OK
}

static NLM_CF_VTBL: [SyncPtr; 5] = [
    SyncPtr(nlm_cf_qi as *const c_void),
    SyncPtr(com_addref as *const c_void),
    SyncPtr(com_release as *const c_void),
    SyncPtr(nlm_cf_create_instance as *const c_void),
    SyncPtr(nlm_cf_lock_server as *const c_void),
];
static NLM_CF_OBJ: ComObject = ComObject {
    vtable: NLM_CF_VTBL.as_ptr(),
};

unsafe extern "win64" fn nlm_dll_get_class_object(
    _rclsid: *const [u8; 16],
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ws2_trace_on() {
        eprintln!("[gbexec-nlm] glassbone_nlm64!DllGetClassObject() -> S_OK");
    }
    unsafe { nlm_cf_qi(core::ptr::null_mut(), riid, ppv) }
}

extern "win64" fn nlm_dll_can_unload_now() -> i32 {
    S_FALSE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_hostname_query_matches_empty_and_hostname_case_insensitively() {
        assert!(is_local_hostname_query(Some(""), Some("glassbone")));
        assert!(is_local_hostname_query(
            Some("GLASSBONE"),
            Some("glassbone")
        ));
        assert!(is_local_hostname_query(
            Some("glassbone."),
            Some("glassbone")
        ));
        assert!(!is_local_hostname_query(
            Some("localhost"),
            Some("glassbone")
        ));
        assert!(!is_local_hostname_query(
            Some("example.com"),
            Some("glassbone")
        ));
        assert!(!is_local_hostname_query(None, Some("glassbone")));
    }

    #[test]
    fn loopback_ipv4_sockaddr_detection() {
        assert!(is_loopback_ipv4_sockaddr(&make_ipv4_sockaddr_bytes(
            [127, 0, 1, 1],
            7500
        )));
        assert!(is_loopback_ipv4_sockaddr(&make_ipv4_sockaddr_bytes(
            [127, 0, 0, 1],
            0
        )));
        assert!(!is_loopback_ipv4_sockaddr(&make_ipv4_sockaddr_bytes(
            [10, 0, 2, 15],
            7500
        )));
    }

    #[test]
    fn pending_socket_op_wakes_immediately_on_cancel() {
        let mut fds = [-1i32; 2];
        const SYS_PIPE2: i64 = 293;
        let rc = unsafe { crate::runtime::syscall(SYS_PIPE2, fds.as_mut_ptr(), 0o4000i32) };
        assert_eq!(rc, 0);
        let rfd = fds[0];
        let wfd = fds[1];
        let guard = PendingSocketOpGuard::register(rfd, 0x1234).expect("register eventfd");
        let t = std::thread::spawn(move || {
            let res = guard.wait_ready(rfd, 0x0001);
            drop(guard);
            res
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        cancel_socket_io(rfd, Some(0x1234));
        let res = t.join().expect("join wait thread");
        assert!(res.is_err(), "expected cancellation to wake wait_ready");
        unsafe {
            crate::runtime::syscall(SYS_CLOSE, rfd);
            crate::runtime::syscall(SYS_CLOSE, wfd);
        }
    }
}
