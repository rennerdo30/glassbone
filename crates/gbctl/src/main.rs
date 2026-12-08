//! `gbctl`: Rust control CLI for Glassbone (`/dev/glassbone` + `binfmt_misc`).

use glassbone_uapi::{
    GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_DEVICE_IOCTL, GLASSBONE_IOC_LIST_DRIVERS,
    GLASSBONE_IOC_LOAD_DRIVER, GLASSBONE_IOC_UNLOAD_DRIVER, GLASSBONE_MAX_DRIVERS,
    GLASSBONE_MAX_IMAGE_SZ, GbDeviceIoctl, GbDriverInfo, GbListDrivers, GbLoadDriver,
    GbUnloadDriver, copy_str_to_fixed, fixed_bytes_to_str,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::ExitCode;

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

fn usage(prog: &str) {
    eprintln!(
        "usage:\n\
         \x20 {prog} load <driver.sys> [name]\n\
         \x20 {prog} unload <driver-or-device-name>\n\
         \x20 {prog} list\n\
         \x20 {prog} ioctl <device-name> <hex-code> [payload]\n\
         \x20 {prog} register-binfmt <path-to-gbexec>\n\
         \x20 {prog} unregister-binfmt"
    );
}

fn open_gb() -> Result<fs::File, String> {
    let path = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("open {path}: {e} (is glassbone.ko loaded?)"))
}

fn cmd_load(path: &str, custom_name: Option<&str>) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if bytes.is_empty() || bytes.len() > GLASSBONE_MAX_IMAGE_SZ {
        return Err(format!("invalid .sys image size: {} bytes", bytes.len()));
    }

    let name = custom_name.unwrap_or_else(|| {
        Path::new(path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("driver.sys")
    });

    let mut req = GbLoadDriver {
        name: [0; 128],
        image_ptr: bytes.as_ptr() as u64,
        image_size: bytes.len() as u32,
        flags: 0,
        nt_status: 0,
        driver_id: 0,
        device_name: [0; 128],
    };
    copy_str_to_fixed(&mut req.name, name);

    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_LOAD_DRIVER, &mut req) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "load failed: {err} (NTSTATUS=0x{:08x})",
            req.nt_status as u32
        ));
    }

    let dev = fixed_bytes_to_str(&req.device_name);
    println!(
        "loaded driver #{} '{}' -> NTSTATUS=0x{:08x} device='{}'",
        req.driver_id,
        fixed_bytes_to_str(&req.name),
        req.nt_status as u32,
        if dev.is_empty() { "(none)" } else { dev }
    );
    Ok(())
}

fn cmd_unload(name: &str) -> Result<(), String> {
    let mut req = GbUnloadDriver { name: [0; 128] };
    copy_str_to_fixed(&mut req.name, name);

    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_UNLOAD_DRIVER, &req) };
    if rc < 0 {
        return Err(format!(
            "unload failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    println!("unloaded '{name}'");
    Ok(())
}

fn cmd_list() -> Result<(), String> {
    let zero_drv = GbDriverInfo {
        driver_id: 0,
        image_size: 0,
        image_base: 0,
        entry_point: 0,
        alloc_count: 0,
        flags: 0,
        name: [0; 128],
        device_name: [0; 128],
    };
    let mut resp = GbListDrivers {
        count: GLASSBONE_MAX_DRIVERS as u32,
        reserved: 0,
        drivers: [zero_drv; GLASSBONE_MAX_DRIVERS],
    };

    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_LIST_DRIVERS, &mut resp) };
    if rc < 0 {
        return Err(format!("list failed: {}", std::io::Error::last_os_error()));
    }

    if resp.count == 0 {
        println!("no Windows drivers loaded");
        return Ok(());
    }

    println!(
        "{:<4} {:<20} {:<26} {:<18} {:<8} ALLOCS",
        "ID", "DRIVER", "NT DEVICE", "IMAGE BASE", "SIZE"
    );
    for d in &resp.drivers[..resp.count as usize] {
        let dev = fixed_bytes_to_str(&d.device_name);
        println!(
            "{:<4} {:<20} {:<26} 0x{:016x} {:<8} {}",
            d.driver_id,
            fixed_bytes_to_str(&d.name),
            if dev.is_empty() { "-" } else { dev },
            d.image_base,
            d.image_size,
            d.alloc_count
        );
    }
    Ok(())
}

fn parse_u32(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex '{s}': {e}"))
    } else {
        s.parse::<u32>()
            .map_err(|e| format!("invalid u32 '{s}': {e}"))
    }
}

fn cmd_ioctl(device: &str, code_str: &str, payload: Option<&str>) -> Result<(), String> {
    let code = parse_u32(code_str)?;
    let mut in_bytes = payload.map(|p| {
        let mut v = p.as_bytes().to_vec();
        v.push(0);
        v
    });
    let mut out_buf = vec![0u8; 4096];

    let mut req = GbDeviceIoctl {
        device_name: [0; 128],
        ioctl_code: code,
        in_len: in_bytes.as_ref().map_or(0, |v| v.len() as u32),
        in_ptr: in_bytes.as_mut().map_or(0, |v| v.as_ptr() as u64),
        out_len: (out_buf.len() - 1) as u32,
        bytes_returned: 0,
        out_ptr: out_buf.as_mut_ptr() as u64,
        nt_status: 0,
        reserved: 0,
    };
    copy_str_to_fixed(&mut req.device_name, device);

    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_DEVICE_IOCTL, &mut req) };
    if rc < 0 {
        return Err(format!("ioctl failed: {}", std::io::Error::last_os_error()));
    }

    println!(
        "NTSTATUS=0x{:08x} bytes={}",
        req.nt_status as u32, req.bytes_returned
    );
    if req.bytes_returned > 0 {
        let end = (req.bytes_returned as usize).min(out_buf.len());
        let reply = fixed_bytes_to_str(&out_buf[..end]);
        println!("reply: {reply}");
    }
    Ok(())
}

fn cmd_register_binfmt(gbexec_path: &str) -> Result<(), String> {
    let abs =
        fs::canonicalize(gbexec_path).map_err(|e| format!("canonicalize {gbexec_path}: {e}"))?;
    let entry = "/proc/sys/fs/binfmt_misc/glassbone_pe";
    if Path::new(entry).exists() {
        let _ = fs::write(entry, "-1");
    }
    let reg = format!(":glassbone_pe:M::MZ::{}:", abs.display());
    fs::write("/proc/sys/fs/binfmt_misc/register", &reg)
        .map_err(|e| format!("register binfmt_misc: {e}"))?;
    println!("registered binfmt_misc MZ handler -> {}", abs.display());
    Ok(())
}

fn cmd_unregister_binfmt() -> Result<(), String> {
    let entry = "/proc/sys/fs/binfmt_misc/glassbone_pe";
    if Path::new(entry).exists() {
        fs::write(entry, "-1").map_err(|e| format!("unregister binfmt_misc: {e}"))?;
    }
    println!("unregistered binfmt_misc glassbone_pe");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("gbctl");
    if args.len() < 2 {
        usage(prog);
        return ExitCode::from(2);
    }

    let res = match args[1].as_str() {
        "load" if args.len() >= 3 => cmd_load(&args[2], args.get(3).map(String::as_str)),
        "unload" if args.len() >= 3 => cmd_unload(&args[2]),
        "list" => cmd_list(),
        "ioctl" if args.len() >= 4 => {
            cmd_ioctl(&args[2], &args[3], args.get(4).map(String::as_str))
        }
        "register-binfmt" if args.len() >= 3 => cmd_register_binfmt(&args[2]),
        "unregister-binfmt" => cmd_unregister_binfmt(),
        _ => {
            usage(prog);
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gbctl: {e}");
            ExitCode::FAILURE
        }
    }
}
