//! Glassbone Privileged SCM Driver-Loader Daemon (`gbscmd`).
//!
//! Mirrors Windows' `services.exe` (`NT AUTHORITY\SYSTEM`) privilege boundary:
//! unprivileged `gbexec` processes send kernel driver load/unload and device IOCTL
//! requests over `/run/glassbone/scmd.sock`. `gbscmd` audits peer credentials
//! (`SO_PEERCRED`), validates PE32+ `.sys` driver images, and issues the privileged
//! `GLASSBONE_IOC_*` ioctls to `/dev/glassbone` with `CAP_SYS_MODULE`/`CAP_SYS_ADMIN`.

use core::ffi::{c_char, c_int, c_ulong, c_void};
use glassbone_uapi::{
    GB_IRP_OP_CREATE, GB_IRP_OP_MASK, GB_IRP_OP_WRITE, GB_SCMD_MAGIC, GB_SCMD_OP_DEVICE_IOCTL,
    GB_SCMD_OP_LOAD_DRIVER, GB_SCMD_OP_PING, GB_SCMD_OP_UNLOAD_DRIVER, GB_SCMD_VERSION,
    GLASSBONE_IOC_DEVICE_IOCTL, GLASSBONE_IOC_LOAD_DRIVER, GLASSBONE_IOC_UNLOAD_DRIVER,
    GLASSBONE_MAX_IMAGE_SZ, GLASSBONE_MAX_IOCTL_BUF, GLASSBONE_MAX_NAME, GLASSBONE_SCMD_MAX_PATH,
    GLASSBONE_SCMD_SOCK_PATH, GbDeviceIoctl, GbLoadDriver, GbScmdReqHeader, GbScmdRespHeader,
    GbUnloadDriver, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
    copy_str_to_fixed, fixed_bytes_to_str,
};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;
const O_NOFOLLOW: c_int = 0x20000;
const EBADMSG: i32 = 74;
const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const ENOEXEC: i32 = 8;
const ENOTSUP: i32 = 95;
const EIO: i32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

unsafe extern "C" {
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn chmod(path: *const c_char, mode: u32) -> c_int;
}

struct DaemonConfig {
    socket_path: PathBuf,
    device_path: PathBuf,
    socket_mode: u32,
    dry_run: bool,
}

struct DeviceBackend {
    device_path: PathBuf,
    dry_run: bool,
    dev_file: Mutex<Option<File>>,
}

impl DeviceBackend {
    fn new(device_path: PathBuf, dry_run: bool) -> Self {
        Self {
            device_path,
            dry_run,
            dev_file: Mutex::new(None),
        }
    }

    fn with_dev_fd<R>(&self, f: impl FnOnce(c_int) -> R) -> Result<R, i32> {
        let fd = {
            let mut guard = self.dev_file.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.device_path)
                {
                    Ok(file) => *guard = Some(file),
                    Err(e) => return Err(e.raw_os_error().unwrap_or(ENOENT)),
                }
            }
            guard.as_ref().unwrap().as_raw_fd()
        };
        Ok(f(fd))
    }

    fn handle_load_driver(
        &self,
        peer: UCred,
        name: &str,
        image_path: &str,
    ) -> (GbScmdRespHeader, String) {
        if name.is_empty() || name.len() >= GLASSBONE_MAX_NAME || image_path.is_empty() {
            return (err_resp(EINVAL, STATUS_INVALID_PARAMETER), String::new());
        }
        let path = Path::new(image_path);
        if !path.is_absolute() {
            eprintln!(
                "[gbscmd] uid={} pid={} rejected non-absolute driver path '{}'",
                peer.uid, peer.pid, image_path
            );
            return (err_resp(EINVAL, STATUS_INVALID_PARAMETER), String::new());
        }
        // Open without following final symlink and verify regular file size before reading.
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => f,
            Err(e) => {
                let err = e.raw_os_error().unwrap_or(ENOENT);
                eprintln!(
                    "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' open('{}') failed errno={}",
                    peer.uid, peer.pid, name, image_path, err
                );
                return (err_resp(err, STATUS_UNSUCCESSFUL), String::new());
            }
        };
        let meta = match file.metadata() {
            Ok(m) if m.is_file() => m,
            _ => {
                return (err_resp(EINVAL, STATUS_INVALID_PARAMETER), String::new());
            }
        };
        let len = meta.len() as usize;
        if len == 0 || len > GLASSBONE_MAX_IMAGE_SZ {
            eprintln!(
                "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' invalid image size {}B",
                peer.uid, peer.pid, name, len
            );
            return (err_resp(ENOEXEC, STATUS_INVALID_PARAMETER), String::new());
        }
        let mut raw = Vec::with_capacity(len);
        if let Err(e) = file.read_to_end(&mut raw) {
            return (
                err_resp(e.raw_os_error().unwrap_or(EIO), STATUS_UNSUCCESSFUL),
                String::new(),
            );
        }
        let pe_meta = match glassbone_pe::validate(&raw) {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' rejected invalid PE64 '{}': {:?}",
                    peer.uid, peer.pid, name, image_path, e
                );
                return (err_resp(ENOEXEC, STATUS_INVALID_PARAMETER), String::new());
            }
        };

        if self.dry_run {
            eprintln!(
                "[gbscmd] uid={} pid={} DRY-RUN LOAD_DRIVER '{}' ({}B, img={:#x}, entry=+{:#x}, sections={}) -> OK",
                peer.uid,
                peer.pid,
                name,
                raw.len(),
                pe_meta.size_of_image,
                pe_meta.entry_rva,
                pe_meta.num_sections
            );
            let dev = format!("\\Device\\{name}");
            let resp = GbScmdRespHeader {
                magic: GB_SCMD_MAGIC,
                errno: 0,
                nt_status: STATUS_SUCCESS,
                driver_id: 1,
                dev_name_len: dev.len() as u32,
                out_bytes: 0,
            };
            return (resp, dev);
        }

        let mut req = GbLoadDriver {
            name: [0u8; GLASSBONE_MAX_NAME],
            image_ptr: raw.as_ptr() as u64,
            image_size: raw.len() as u32,
            flags: 0,
            nt_status: 0,
            driver_id: 0,
            device_name: [0u8; GLASSBONE_MAX_NAME],
        };
        copy_str_to_fixed(&mut req.name, name);

        let res = self.with_dev_fd(|fd| {
            let rc = unsafe { ioctl(fd, GLASSBONE_IOC_LOAD_DRIVER as c_ulong, &mut req) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().raw_os_error().unwrap_or(EIO))
            }
        });
        match res {
            Ok(Ok(())) => {
                let dev = fixed_bytes_to_str(&req.device_name).to_string();
                eprintln!(
                    "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' ({}B from '{}') -> OK id={} device='{}' status={:#x}",
                    peer.uid,
                    peer.pid,
                    name,
                    raw.len(),
                    image_path,
                    req.driver_id,
                    dev,
                    req.nt_status as u32
                );
                let resp = GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: req.nt_status,
                    driver_id: req.driver_id,
                    dev_name_len: dev.len() as u32,
                    out_bytes: 0,
                };
                (resp, dev)
            }
            Ok(Err(errno)) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' ({}B from '{}') -> FAIL errno={} nt_status={:#x}",
                    peer.uid,
                    peer.pid,
                    name,
                    raw.len(),
                    image_path,
                    errno,
                    req.nt_status as u32
                );
                (err_resp(errno, req.nt_status), String::new())
            }
            Err(errno) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} LOAD_DRIVER '{}' cannot open '{}': errno={}",
                    peer.uid,
                    peer.pid,
                    name,
                    self.device_path.display(),
                    errno
                );
                (err_resp(errno, STATUS_UNSUCCESSFUL), String::new())
            }
        }
    }

    fn handle_unload_driver(&self, peer: UCred, name: &str) -> GbScmdRespHeader {
        if name.is_empty() || name.len() >= GLASSBONE_MAX_NAME {
            return err_resp(EINVAL, STATUS_INVALID_PARAMETER);
        }
        if self.dry_run {
            eprintln!(
                "[gbscmd] uid={} pid={} DRY-RUN UNLOAD_DRIVER '{}' -> OK",
                peer.uid, peer.pid, name
            );
            return GbScmdRespHeader {
                magic: GB_SCMD_MAGIC,
                errno: 0,
                nt_status: STATUS_SUCCESS,
                driver_id: 0,
                dev_name_len: 0,
                out_bytes: 0,
            };
        }
        let mut req = GbUnloadDriver {
            name: [0u8; GLASSBONE_MAX_NAME],
        };
        copy_str_to_fixed(&mut req.name, name);
        let res = self.with_dev_fd(|fd| {
            let rc = unsafe { ioctl(fd, GLASSBONE_IOC_UNLOAD_DRIVER as c_ulong, &req) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().raw_os_error().unwrap_or(EIO))
            }
        });
        match res {
            Ok(Ok(())) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} UNLOAD_DRIVER '{}' -> OK",
                    peer.uid, peer.pid, name
                );
                GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: STATUS_SUCCESS,
                    driver_id: 0,
                    dev_name_len: 0,
                    out_bytes: 0,
                }
            }
            Ok(Err(errno)) | Err(errno) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} UNLOAD_DRIVER '{}' -> FAIL errno={}",
                    peer.uid, peer.pid, name, errno
                );
                err_resp(errno, STATUS_UNSUCCESSFUL)
            }
        }
    }

    fn handle_device_ioctl(
        &self,
        peer: UCred,
        device_name: &str,
        irp_flags: u32,
        ioctl_code: u32,
        in_buf: &[u8],
        out_len: usize,
    ) -> (GbScmdRespHeader, Vec<u8>) {
        if device_name.is_empty()
            || device_name.len() >= GLASSBONE_MAX_NAME
            || in_buf.len() > GLASSBONE_MAX_IOCTL_BUF
            || out_len > GLASSBONE_MAX_IOCTL_BUF
        {
            return (err_resp(EINVAL, STATUS_INVALID_PARAMETER), Vec::new());
        }
        let irp_op = irp_flags & GB_IRP_OP_MASK;
        if self.dry_run {
            if irp_op == GB_IRP_OP_CREATE {
                let resp = GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: STATUS_SUCCESS,
                    driver_id: 1, // synthetic file_id
                    dev_name_len: 0,
                    out_bytes: 0,
                };
                return (resp, Vec::new());
            }
            if irp_op == GB_IRP_OP_WRITE {
                let resp = GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: STATUS_SUCCESS,
                    driver_id: in_buf.len() as u32,
                    dev_name_len: 0,
                    out_bytes: 0,
                };
                return (resp, Vec::new());
            }
            let echo = in_buf.iter().take(out_len).copied().collect::<Vec<u8>>();
            let resp = GbScmdRespHeader {
                magic: GB_SCMD_MAGIC,
                errno: 0,
                nt_status: STATUS_SUCCESS,
                driver_id: echo.len() as u32,
                dev_name_len: 0,
                out_bytes: echo.len() as u32,
            };
            return (resp, echo);
        }
        let mut out_buf = vec![0u8; out_len];
        let mut req = GbDeviceIoctl {
            device_name: [0u8; GLASSBONE_MAX_NAME],
            ioctl_code,
            in_len: in_buf.len() as u32,
            in_ptr: if in_buf.is_empty() {
                0
            } else {
                in_buf.as_ptr() as u64
            },
            out_len: out_len as u32,
            bytes_returned: 0,
            out_ptr: if out_buf.is_empty() {
                0
            } else {
                out_buf.as_mut_ptr() as u64
            },
            nt_status: 0,
            reserved: irp_flags,
        };
        copy_str_to_fixed(&mut req.device_name, device_name);
        let res = self.with_dev_fd(|fd| {
            let rc = unsafe { ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL as c_ulong, &mut req) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().raw_os_error().unwrap_or(EIO))
            }
        });
        match res {
            Ok(Ok(())) => {
                let wire_out = (req.bytes_returned as usize).min(out_buf.len());
                out_buf.truncate(wire_out);
                let resp = GbScmdRespHeader {
                    magic: GB_SCMD_MAGIC,
                    errno: 0,
                    nt_status: req.nt_status,
                    driver_id: req.bytes_returned,
                    dev_name_len: 0,
                    out_bytes: wire_out as u32,
                };
                (resp, out_buf)
            }
            Ok(Err(errno)) | Err(errno) => {
                eprintln!(
                    "[gbscmd] uid={} pid={} DEVICE_IRP(op={}) '{}' code={:#x} -> FAIL errno={}",
                    peer.uid, peer.pid, irp_op, device_name, ioctl_code, errno
                );
                (err_resp(errno, req.nt_status), Vec::new())
            }
        }
    }
}

fn err_resp(errno: i32, nt_status: i32) -> GbScmdRespHeader {
    GbScmdRespHeader {
        magic: GB_SCMD_MAGIC,
        errno,
        nt_status,
        driver_id: 0,
        dev_name_len: 0,
        out_bytes: 0,
    }
}

fn read_peer_cred(stream: &UnixStream) -> UCred {
    let mut cred = UCred::default();
    let mut len = core::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred) as *mut c_void,
            &mut len,
        )
    };
    if rc == 0 { cred } else { UCred::default() }
}

fn handle_client(mut stream: UnixStream, backend: &DeviceBackend) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let peer = read_peer_cred(&stream);

    let mut hdr_buf = [0u8; GbScmdReqHeader::SIZE];
    if stream.read_exact(&mut hdr_buf).is_err() {
        return;
    }
    let req = GbScmdReqHeader::from_le_bytes(&hdr_buf);
    if req.magic != GB_SCMD_MAGIC || req.version != GB_SCMD_VERSION {
        let _ = write_response(
            &mut stream,
            &err_resp(EBADMSG, STATUS_INVALID_PARAMETER),
            "",
            &[],
        );
        return;
    }

    let name_len = req.name_len as usize;
    let payload_len = req.payload_len as usize;
    let max_payload = match req.op {
        GB_SCMD_OP_LOAD_DRIVER => GLASSBONE_SCMD_MAX_PATH,
        GB_SCMD_OP_DEVICE_IOCTL => GLASSBONE_MAX_IOCTL_BUF,
        _ => 0,
    };
    if name_len > GLASSBONE_MAX_NAME || payload_len > max_payload {
        let _ = write_response(
            &mut stream,
            &err_resp(EINVAL, STATUS_INVALID_PARAMETER),
            "",
            &[],
        );
        return;
    }

    let mut name_bytes = vec![0u8; name_len];
    if name_len > 0 && stream.read_exact(&mut name_bytes).is_err() {
        return;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 && stream.read_exact(&mut payload).is_err() {
        return;
    }

    let name = match core::str::from_utf8(&name_bytes) {
        Ok(s) => s.trim_end_matches('\0'),
        Err(_) => {
            let _ = write_response(
                &mut stream,
                &err_resp(EINVAL, STATUS_INVALID_PARAMETER),
                "",
                &[],
            );
            return;
        }
    };

    match req.op {
        GB_SCMD_OP_PING => {
            let resp = GbScmdRespHeader {
                magic: GB_SCMD_MAGIC,
                errno: 0,
                nt_status: STATUS_SUCCESS,
                driver_id: 0,
                dev_name_len: 0,
                out_bytes: 0,
            };
            let _ = write_response(&mut stream, &resp, "", &[]);
        }
        GB_SCMD_OP_LOAD_DRIVER => {
            let path = match core::str::from_utf8(&payload) {
                Ok(s) => s.trim_end_matches('\0'),
                Err(_) => {
                    let _ = write_response(
                        &mut stream,
                        &err_resp(EINVAL, STATUS_INVALID_PARAMETER),
                        "",
                        &[],
                    );
                    return;
                }
            };
            let (resp, dev_name) = backend.handle_load_driver(peer, name, path);
            let _ = write_response(&mut stream, &resp, &dev_name, &[]);
        }
        GB_SCMD_OP_UNLOAD_DRIVER => {
            let resp = backend.handle_unload_driver(peer, name);
            let _ = write_response(&mut stream, &resp, "", &[]);
        }
        GB_SCMD_OP_DEVICE_IOCTL => {
            let (resp, out) = backend.handle_device_ioctl(
                peer,
                name,
                req.flags,
                req.ioctl_code,
                &payload,
                req.out_len as usize,
            );
            let _ = write_response(&mut stream, &resp, "", &out);
        }
        _ => {
            let _ = write_response(
                &mut stream,
                &err_resp(ENOTSUP, STATUS_UNSUCCESSFUL),
                "",
                &[],
            );
        }
    }
}

fn write_response(
    stream: &mut UnixStream,
    hdr: &GbScmdRespHeader,
    dev_name: &str,
    out_buf: &[u8],
) -> io::Result<()> {
    stream.write_all(&hdr.to_le_bytes())?;
    if !dev_name.is_empty() {
        stream.write_all(dev_name.as_bytes())?;
    }
    if !out_buf.is_empty() {
        stream.write_all(out_buf)?;
    }
    stream.flush()
}

fn parse_args() -> DaemonConfig {
    let mut socket_path = PathBuf::from(
        env::var("GLASSBONE_SCMD_SOCK").unwrap_or_else(|_| GLASSBONE_SCMD_SOCK_PATH.to_string()),
    );
    let mut device_path = PathBuf::from("/dev/glassbone");
    let mut socket_mode = 0o666u32;
    let mut dry_run = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(p) = args.next() {
                    socket_path = PathBuf::from(p);
                }
            }
            "--device" => {
                if let Some(p) = args.next() {
                    device_path = PathBuf::from(p);
                }
            }
            "--mode" => {
                if let Some(m) = args.next()
                    && let Ok(parsed) = u32::from_str_radix(m.trim_start_matches("0o"), 8)
                {
                    socket_mode = parsed & 0o777;
                }
            }
            "--dry-run" => {
                dry_run = true;
            }
            "-h" | "--help" => {
                eprintln!(
                    "Usage: gbscmd [--socket PATH] [--device /dev/glassbone] [--mode 0666] [--dry-run]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("[gbscmd] unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    DaemonConfig {
        socket_path,
        device_path,
        socket_mode,
        dry_run,
    }
}

fn bind_listener(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    if let Ok(cpath) = CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            chmod(cpath.as_ptr(), mode);
        }
    }
    Ok(listener)
}

fn main() {
    let cfg = parse_args();
    let listener = match bind_listener(&cfg.socket_path, cfg.socket_mode) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "[gbscmd] failed to bind '{}': {e}",
                cfg.socket_path.display()
            );
            std::process::exit(1);
        }
    };
    eprintln!(
        "[gbscmd] listening on '{}' (mode=0o{:o}, device='{}', dry_run={})",
        cfg.socket_path.display(),
        cfg.socket_mode,
        cfg.device_path.display(),
        cfg.dry_run
    );

    let backend = Arc::new(DeviceBackend::new(cfg.device_path, cfg.dry_run));
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let be = Arc::clone(&backend);
                std::thread::spawn(move || handle_client(stream, &be));
            }
            Err(e) => {
                eprintln!("[gbscmd] accept error: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn unique_sock(tag: &str) -> PathBuf {
        static SEQ: AtomicU32 = AtomicU32::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("gbscmd_test_{}_{}_{}", std::process::id(), tag, n))
            .join("scmd.sock")
    }

    fn build_minimal_pe64() -> Vec<u8> {
        let mut raw = vec![0u8; 0x1000];
        raw[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes()); // MZ
        let nt_off = 0x80usize;
        raw[60..64].copy_from_slice(&(nt_off as u32).to_le_bytes());
        raw[nt_off..nt_off + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes()); // PE\0\0
        let fh = nt_off + 4;
        raw[fh..fh + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        raw[fh + 2..fh + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        raw[fh + 16..fh + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = fh + 20;
        raw[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        raw[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        raw[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
        raw[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        raw[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        raw[opt + 68..opt + 70].copy_from_slice(&1u16.to_le_bytes()); // Native subsystem
        raw[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        let sec = opt + 240;
        raw[sec..sec + 5].copy_from_slice(b".text");
        raw[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        raw[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        raw[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        raw[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        raw[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|R|X
        raw[0x200] = 0xC3; // ret
        raw
    }

    fn send_req(
        sock: &Path,
        hdr: GbScmdReqHeader,
        name: &str,
        payload: &[u8],
    ) -> (GbScmdRespHeader, String, Vec<u8>) {
        let mut s = UnixStream::connect(sock).unwrap();
        s.write_all(&hdr.to_le_bytes()).unwrap();
        s.write_all(name.as_bytes()).unwrap();
        s.write_all(payload).unwrap();
        s.flush().unwrap();
        let mut rb = [0u8; GbScmdRespHeader::SIZE];
        s.read_exact(&mut rb).unwrap();
        let resp = GbScmdRespHeader::from_le_bytes(&rb);
        let mut dev = vec![0u8; resp.dev_name_len as usize];
        if !dev.is_empty() {
            s.read_exact(&mut dev).unwrap();
        }
        let mut out = vec![0u8; resp.out_bytes as usize];
        if !out.is_empty() {
            s.read_exact(&mut out).unwrap();
        }
        (resp, String::from_utf8_lossy(&dev).into_owned(), out)
    }

    #[test]
    fn dry_run_ping_load_ioctl_unload_and_validation() {
        let sock = unique_sock("roundtrip");
        let listener = bind_listener(&sock, 0o600).unwrap();
        let backend = Arc::new(DeviceBackend::new(PathBuf::from("/dev/null"), true));
        let be = Arc::clone(&backend);
        let srv = std::thread::spawn(move || {
            for _ in 0..5 {
                let (stream, _) = listener.accept().unwrap();
                handle_client(stream, &be);
            }
        });

        // 1. Ping
        let (r_ping, _, _) = send_req(
            &sock,
            GbScmdReqHeader {
                magic: GB_SCMD_MAGIC,
                version: GB_SCMD_VERSION,
                op: GB_SCMD_OP_PING,
                ..Default::default()
            },
            "",
            &[],
        );
        assert_eq!(r_ping.errno, 0);
        assert_eq!(r_ping.nt_status, STATUS_SUCCESS);

        // 2. Reject invalid non-PE image
        let bad_path = std::env::temp_dir().join(format!("gbscmd_bad_{}.sys", std::process::id()));
        fs::write(&bad_path, b"not a pe file").unwrap();
        let bad_s = bad_path.to_string_lossy().into_owned();
        let (r_bad, _, _) = send_req(
            &sock,
            GbScmdReqHeader {
                magic: GB_SCMD_MAGIC,
                version: GB_SCMD_VERSION,
                op: GB_SCMD_OP_LOAD_DRIVER,
                name_len: 6,
                payload_len: bad_s.len() as u32,
                ..Default::default()
            },
            "BadDrv",
            bad_s.as_bytes(),
        );
        assert_eq!(r_bad.errno, ENOEXEC);
        let _ = fs::remove_file(&bad_path);

        // 3. Accept valid PE64 image in dry-run mode
        let ok_path = std::env::temp_dir().join(format!("gbscmd_ok_{}.sys", std::process::id()));
        fs::write(&ok_path, build_minimal_pe64()).unwrap();
        let ok_s = ok_path.to_string_lossy().into_owned();
        let (r_ok, dev, _) = send_req(
            &sock,
            GbScmdReqHeader {
                magic: GB_SCMD_MAGIC,
                version: GB_SCMD_VERSION,
                op: GB_SCMD_OP_LOAD_DRIVER,
                name_len: 7,
                payload_len: ok_s.len() as u32,
                ..Default::default()
            },
            "TestDrv",
            ok_s.as_bytes(),
        );
        assert_eq!(r_ok.errno, 0);
        assert_eq!(r_ok.nt_status, STATUS_SUCCESS);
        assert_eq!(dev, "\\Device\\TestDrv");
        let _ = fs::remove_file(&ok_path);

        // 4. Device IOCTL round-trip
        let (r_io, _, out) = send_req(
            &sock,
            GbScmdReqHeader {
                magic: GB_SCMD_MAGIC,
                version: GB_SCMD_VERSION,
                op: GB_SCMD_OP_DEVICE_IOCTL,
                name_len: 7,
                payload_len: 4,
                ioctl_code: 0x22_2000,
                out_len: 8,
                ..Default::default()
            },
            "TestDrv",
            b"PING",
        );
        assert_eq!(r_io.errno, 0);
        assert_eq!(out, b"PING");

        // 5. Unload driver
        let (r_un, _, _) = send_req(
            &sock,
            GbScmdReqHeader {
                magic: GB_SCMD_MAGIC,
                version: GB_SCMD_VERSION,
                op: GB_SCMD_OP_UNLOAD_DRIVER,
                name_len: 7,
                ..Default::default()
            },
            "TestDrv",
            &[],
        );
        assert_eq!(r_un.errno, 0);

        srv.join().unwrap();
        let _ = fs::remove_file(&sock);
        if let Some(parent) = sock.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}
