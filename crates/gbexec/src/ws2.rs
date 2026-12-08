//! Clean-room `extern "win64"` Winsock (`WS2_32.dll` / `MSWSOCK.dll`) shims
//! backed directly by native Linux POSIX syscalls.

use crate::runtime::{SudGuard, gethostname, write_wide_cstr};
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use glassbone_pe::ImportSymbol;

static LAST_WSA_ERR: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" {
    #[link_name = "socket"]
    fn posix_socket(domain: i32, ty: i32, proto: i32) -> i32;
    #[link_name = "close"]
    fn posix_close(fd: i32) -> i32;
    #[link_name = "bind"]
    fn posix_bind(fd: i32, addr: *const c_void, len: u32) -> i32;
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
        11 | 115 => 10035, // EAGAIN / EWOULDBLOCK / EINPROGRESS -> WSAEWOULDBLOCK
        111 => 10061,      // ECONNREFUSED
        104 => 10054,      // ECONNRESET
        101 => 10051,      // ENETUNREACH
        110 => 10060,      // ETIMEDOUT
        106 => 10056,      // EISCONN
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
        }
    }
    0
}

extern "win64" fn ws2_wsa_cleanup() -> i32 {
    0
}

extern "win64" fn ws2_wsa_get_last_error() -> i32 {
    LAST_WSA_ERR.load(Ordering::Relaxed)
}

extern "win64" fn ws2_wsa_set_last_error(err: i32) {
    LAST_WSA_ERR.store(err, Ordering::Relaxed);
}

extern "win64" fn ws2_socket(af: i32, ty: i32, proto: i32) -> u64 {
    let _g = SudGuard::enter();
    let linux_af = match af {
        2 => 2,   // AF_INET
        23 => 10, // AF_INET6
        other => other,
    };
    let fd = unsafe { posix_socket(linux_af, ty, proto) };
    if fd < 0 {
        LAST_WSA_ERR.store(10047, Ordering::Relaxed);
        u64::MAX
    } else {
        fd as u64
    }
}

extern "win64" fn ws2_closesocket(s: u64) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_close(s as i32) }
}

unsafe extern "win64" fn ws2_bind(s: u64, name: *const c_void, namelen: i32) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_bind(s as i32, name, namelen as u32) }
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
    if rc < 0 {
        LAST_WSA_ERR.store(posix_errno_to_wsa((-rc) as i32), Ordering::Relaxed);
        -1
    } else {
        LAST_WSA_ERR.store(0, Ordering::Relaxed);
        0
    }
}

extern "win64" fn ws2_ext_stub(_a0: u64, _a1: u64, _a2: u64, _a3: u64) -> i32 {
    LAST_WSA_ERR.store(10057, Ordering::Relaxed);
    0
}

unsafe extern "win64" fn ws2_wsa_ioctl(
    _s: u64,
    code: u32,
    _in_buf: *const c_void,
    _in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    bytes_ret: *mut u32,
    _ovl: *mut c_void,
    _comp: *mut c_void,
) -> i32 {
    // SIO_GET_EXTENSION_FUNCTION_POINTER (0xC8000006)
    if code == 0xC800_0006 && !out_buf.is_null() && out_len >= 8 {
        let fn_ptr = ws2_ext_stub as *const () as usize as u64;
        unsafe {
            *(out_buf as *mut u64) = fn_ptr;
            if !bytes_ret.is_null() {
                *bytes_ret = 8;
            }
        }
        return 0;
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
    _ovl: *mut c_void,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        return 0;
    }
    let mut total = 0u32;
    for i in 0..(cnt.min(16) as usize) {
        let b = unsafe { &*bufs.add(i) };
        if b.buf.is_null() || b.len == 0 {
            continue;
        }
        let n = unsafe {
            posix_send(
                s as i32,
                b.buf as *const c_void,
                b.len as usize,
                flags as i32,
            )
        };
        if n < 0 {
            let err = unsafe { *errno_location() };
            LAST_WSA_ERR.store(posix_errno_to_wsa(err), Ordering::Relaxed);
            if total > 0 {
                break;
            }
            return -1;
        }
        total = total.saturating_add(n as u32);
    }
    if !sent_out.is_null() {
        unsafe { *sent_out = total };
    }
    0
}

unsafe extern "win64" fn ws2_wsa_recv(
    s: u64,
    bufs: *const WsaBuf,
    cnt: u32,
    recvd_out: *mut u32,
    _flags: *mut u32,
    _ovl: *mut c_void,
    _comp: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if bufs.is_null() || cnt == 0 {
        return 0;
    }
    let b = unsafe { &*bufs };
    if b.buf.is_null() || b.len == 0 {
        return 0;
    }
    let n = unsafe { posix_recv(s as i32, b.buf as *mut c_void, b.len as usize, 0) };
    if n < 0 {
        let err = unsafe { *errno_location() };
        LAST_WSA_ERR.store(posix_errno_to_wsa(err), Ordering::Relaxed);
        return -1;
    }
    if !recvd_out.is_null() {
        unsafe { *recvd_out = n as u32 };
    }
    0
}

extern "win64" fn ws2_wsa_poll(_fds: *mut c_void, _nfds: u32, _timeout: i32) -> i32 {
    0
}

extern "win64" fn ws2_wsa_create_event() -> *mut c_void {
    0x2FFF_0001usize as *mut c_void
}

extern "win64" fn ws2_wsa_ret_one(_a: u64) -> i32 {
    1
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
    let n = unsafe { posix_send(s as i32, buf, len.max(0) as usize, flags) };
    if n < 0 {
        LAST_WSA_ERR.store(
            posix_errno_to_wsa(unsafe { *errno_location() }),
            Ordering::Relaxed,
        );
        -1
    } else {
        n as i32
    }
}

unsafe extern "win64" fn ws2_recv(s: u64, buf: *mut c_void, len: i32, flags: i32) -> i32 {
    let _g = SudGuard::enter();
    let n = unsafe { posix_recv(s as i32, buf, len.max(0) as usize, flags) };
    if n < 0 {
        LAST_WSA_ERR.store(
            posix_errno_to_wsa(unsafe { *errno_location() }),
            Ordering::Relaxed,
        );
        -1
    } else {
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
    unsafe { posix_sendto(s as i32, buf, len.max(0) as usize, flags, to, tolen as u32) as i32 }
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
    unsafe {
        posix_recvfrom(
            s as i32,
            buf,
            len.max(0) as usize,
            flags,
            from,
            fromlen as *mut u32,
        ) as i32
    }
}

unsafe extern "win64" fn ws2_getsockname(s: u64, name: *mut c_void, namelen: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_getsockname(s as i32, name, namelen as *mut u32) }
}

extern "win64" fn ws2_shutdown(s: u64, how: i32) -> i32 {
    let _g = SudGuard::enter();
    unsafe { posix_shutdown(s as i32, how) }
}

unsafe extern "win64" fn ws2_ioctlsocket(s: u64, cmd: i32, argp: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if (cmd as u32) == 0x8004_667E && !argp.is_null() {
        let mut nb = unsafe { *argp as i32 };
        return unsafe { posix_ioctl(s as i32, FIONBIO, &mut nb as *mut i32) };
    }
    0
}

extern "win64" fn ws2_setsockopt(
    _s: u64,
    _level: i32,
    _optname: i32,
    _optval: *const c_void,
    _optlen: i32,
) -> i32 {
    0
}

extern "win64" fn ws2_getsockopt(
    _s: u64,
    _level: i32,
    _optname: i32,
    _optval: *mut c_void,
    _optlen: *mut i32,
) -> i32 {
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
    for i in 0..cnt {
        if unsafe { (*set).fd_array[i] } == fd {
            return 1;
        }
    }
    0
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
    let mut l_hints = LinuxAddrInfo {
        ai_flags: 0,
        ai_family: 0,
        ai_socktype: 0,
        ai_protocol: 0,
        ai_addrlen: 0,
        _pad: 0,
        ai_addr: core::ptr::null_mut(),
        ai_canonname: core::ptr::null_mut(),
        ai_next: core::ptr::null_mut(),
    };
    let l_hints_ptr = if !hints.is_null() {
        let h = unsafe { &*hints };
        l_hints.ai_family = match h.ai_family {
            23 => 10,
            other => other,
        };
        l_hints.ai_socktype = h.ai_socktype;
        l_hints.ai_protocol = h.ai_protocol;
        &l_hints as *const LinuxAddrInfo
    } else {
        core::ptr::null()
    };

    let mut raw_res: *mut LinuxAddrInfo = core::ptr::null_mut();
    let rc = unsafe { posix_getaddrinfo(node, svc, l_hints_ptr, &mut raw_res) };
    if rc != 0 || raw_res.is_null() {
        return 11001; // WSAHOST_NOT_FOUND
    }

    let mut head: *mut WinAddrInfoA = core::ptr::null_mut();
    let mut tail: *mut WinAddrInfoA = core::ptr::null_mut();
    let mut cur = raw_res;
    while !cur.is_null() {
        let c = unsafe { &*cur };
        let alen = (c.ai_addrlen as usize).min(128);
        let win_node = crate::runtime::heap_alloc(core::mem::size_of::<WinAddrInfoA>(), true)
            as *mut WinAddrInfoA;
        if win_node.is_null() {
            break;
        }
        let addr_copy = if !c.ai_addr.is_null() && alen >= 2 {
            let buf = crate::runtime::heap_alloc(alen, true) as *mut u8;
            if !buf.is_null() {
                unsafe {
                    core::ptr::copy_nonoverlapping(c.ai_addr, buf, alen);
                    let fam = u16::from_le_bytes([*buf, *buf.add(1)]);
                    if fam == 10 {
                        let wf = 23u16.to_le_bytes();
                        *buf = wf[0];
                        *buf.add(1) = wf[1];
                    }
                }
            }
            buf
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            (*win_node).ai_flags = c.ai_flags;
            (*win_node).ai_family = if c.ai_family == 10 { 23 } else { c.ai_family };
            (*win_node).ai_socktype = c.ai_socktype;
            (*win_node).ai_protocol = c.ai_protocol;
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
        cur = c.ai_next;
    }
    unsafe { posix_freeaddrinfo(raw_res) };
    unsafe { *res = head };
    0
}

unsafe extern "win64" fn ws2_freeaddrinfo(mut res: *mut WinAddrInfoA) {
    let _g = SudGuard::enter();
    while !res.is_null() {
        let next = unsafe { (*res).ai_next };
        let addr = unsafe { (*res).ai_addr };
        if !addr.is_null() {
            let _ = crate::runtime::heap_free(addr as *mut c_void);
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
            ImportSymbol::Ordinal(2) | ImportSymbol::Name("bind") => ws2_bind as *const () as usize,
            ImportSymbol::Ordinal(3) | ImportSymbol::Name("closesocket") => {
                ws2_closesocket as *const () as usize
            }
            ImportSymbol::Ordinal(4) | ImportSymbol::Name("connect") => {
                ws2_connect as *const () as usize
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
            ImportSymbol::Name("WSASend") | ImportSymbol::Name("WSASendTo") => {
                ws2_wsa_send as *const () as usize
            }
            ImportSymbol::Name("WSARecv") | ImportSymbol::Name("WSARecvFrom") => {
                ws2_wsa_recv as *const () as usize
            }
            ImportSymbol::Name("WSAPoll") => ws2_wsa_poll as *const () as usize,
            ImportSymbol::Name("WSACreateEvent") => ws2_wsa_create_event as *const () as usize,
            ImportSymbol::Name("WSACloseEvent")
            | ImportSymbol::Name("WSASetEvent")
            | ImportSymbol::Name("WSAResetEvent") => ws2_wsa_ret_one as *const () as usize,
            ImportSymbol::Name("WSAEventSelect") | ImportSymbol::Name("WSAEnumNetworkEvents") => {
                ws2_wsa_ret_zero as *const () as usize
            }
            ImportSymbol::Name("getaddrinfo") | ImportSymbol::Name("GetAddrInfoW") => {
                ws2_getaddrinfo as *const () as usize
            }
            ImportSymbol::Name("freeaddrinfo") | ImportSymbol::Name("FreeAddrInfoW") => {
                ws2_freeaddrinfo as *const () as usize
            }
            ImportSymbol::Name("GetHostNameW") => ws2_get_host_name_w as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("WSOCK32.dll") {
        return Some(ws2_wsa_ret_zero as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("MSWSOCK.dll")
        && sym == ImportSymbol::Name("GetSocketErrorMessageW")
    {
        return Some(mswsock_get_socket_error_message_w as *const () as usize as u64);
    }

    None
}
