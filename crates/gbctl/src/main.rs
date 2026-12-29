//! `gbctl`: Rust control CLI for Glassbone (`/dev/glassbone` + `binfmt_misc`).

mod attributes;
mod display;
mod drive;
mod firstboot;
mod hives;
mod module;
mod network;
mod presenter;
mod registry;
mod seamless;
mod session;
mod sysimage;
mod wim;

use glassbone_uapi::{
    GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_BOOT, GLASSBONE_IOC_DEVICE_IOCTL,
    GLASSBONE_IOC_LIST_DRIVERS, GLASSBONE_IOC_LOAD_DRIVER, GLASSBONE_IOC_REGISTER_WDDM_GPU,
    GLASSBONE_IOC_UNLOAD_DRIVER, GLASSBONE_MAX_DRIVERS, GLASSBONE_MAX_IMAGE_SZ,
    GLASSBONE_MAX_WIN_PATH, GbBoot, GbDeviceIoctl, GbDriverInfo, GbListDrivers, GbLoadDriver,
    GbUnloadDriver, copy_str_to_fixed, fixed_bytes_to_str,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

fn usage(prog: &str) {
    eprintln!(
        "usage:\n\
         \x20 {prog} load <driver.sys> [name]\n\
         \x20 {prog} unload <driver-or-device-name>\n\
         \x20 {prog} list\n\
         \x20 {prog} start <Windows-dir> [--user <Linux-user>] [--changes <dir>]\n\
         \x20 {prog} stop\n\
         \x20 {prog} boot <Windows-dir> [--changes <dir>] [--import-journal <user_reg.bin>] [--drivers]\n\
         \x20 {prog} mount <Windows-dir> [--changes <dir>]\n\
         \x20 {prog} unmount\n\
         \x20 {prog} network\n\
         \x20 {prog} ioctl <device-name> <hex-code> [payload]\n\
         \x20 {prog} import-iso <windows.iso|install.wim> <dest-sysroot> [--index N] [--full]\n\
         \x20 {prog} import-iso <windows.iso|install.wim> <dest-drive-root> --image [--index N]\n\
         \x20 {prog} import-attributes <windows.iso|install.wim> <drive-root> [--index N]\n\
         \x20 {prog} set-system-drive <Windows-dir>\n\
         \x20 {prog} load-system-image <System32-dir> <image.sys> [--with <runtime-loaded.sys>]...\n\
         \x20 {prog} init-gpu\n\
         \x20 {prog} display [--info | --dump-ppm <file.ppm> | --desktop | --require-windows]\n\
         \x20                [--once] [--events] [--stop-on-eof] [--fps N] [--title <str>]\n\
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

#[derive(Debug, Default, PartialEq)]
struct BootOptions<'a> {
    /// The folder for what programs change on drive C:
    changes: Option<&'a str>,
    journal: Option<&'a str>,
    drivers: bool,
}

fn boot_options(args: &[String]) -> Result<BootOptions<'_>, String> {
    let mut options = BootOptions::default();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let place = match arg {
            "--drivers" if !options.drivers => {
                options.drivers = true;
                continue;
            }
            "--import-journal" if options.journal.is_none() => &mut options.journal,
            "--changes" if options.changes.is_none() => &mut options.changes,
            _ => return Err(format!("unknown or duplicate boot option '{arg}'")),
        };
        let path = args
            .next()
            .filter(|p| !p.is_empty() && !p.starts_with("--") && p.len() < GLASSBONE_MAX_WIN_PATH)
            .ok_or_else(|| format!("{arg} needs a path within the kernel path limit"))?;
        *place = Some(path);
    }
    Ok(options)
}

/// Shows drive C: in Linux without starting the kernel on it.
fn cmd_mount(windows_dir: &str, args: &[String]) -> Result<(), String> {
    let options = boot_options(args)?;
    if options.drivers || options.journal.is_some() {
        return Err("mount only takes --changes".into());
    }
    let windows = drive::put_together(Path::new(windows_dir), options.changes.map(Path::new))?;
    println!("{}", windows.display());
    Ok(())
}

/// Starts Windows: the kernel with the drivers, and then the session manager. Comes back when Windows has ended. When it is to
/// start again after that, it does.
fn cmd_start(windows_dir: &str, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let user = match args.iter().position(|arg| arg == "--user") {
        Some(at) if at + 1 < args.len() => args.drain(at..at + 2).next_back(),
        Some(_) => return Err("--user needs a user of Linux".into()),
        None => None,
    };
    if !args.iter().any(|arg| arg == "--drivers") {
        args.push("--drivers".into());
    }
    if boot_options(&args)?.journal.is_some() {
        return Err("start does not take --import-journal".into());
    }
    loop {
        module::make_new()?;
        let windows = cmd_boot(windows_dir, &args)?;
        session::set_owner(user.as_deref())?;
        let end = session::run_session_manager(&windows);
        // The kernel ends the session manager with all the others.
        match module::windows()? {
            Some(module::Windows::Restarts) => println!("Windows starts again"),
            Some(module::Windows::Ended) => return Ok(()),
            _ => return end,
        }
    }
}

/// Put drive C: together, load the installation's machine hives, then optionally start its native drivers.
/// The answer is the Windows folder on drive C:.
fn cmd_boot(windows_dir: &str, args: &[String]) -> Result<PathBuf, String> {
    let BootOptions {
        changes,
        journal: import_journal,
        drivers,
    } = boot_options(args)?;
    if windows_dir.is_empty() || windows_dir.starts_with("--") {
        return Err("boot requires a Windows directory".into());
    }
    let windows = drive::put_together(Path::new(windows_dir), changes.map(Path::new))?;
    let windows_dir = windows
        .to_str()
        .filter(|path| path.len() < GLASSBONE_MAX_WIN_PATH)
        .ok_or("the path of drive C: is not one for the kernel")?;
    let mut req = GbBoot {
        system_root: [0; GLASSBONE_MAX_WIN_PATH],
        import_journal: [0; GLASSBONE_MAX_WIN_PATH],
        nt_status: 0,
        hives_loaded: 0,
        records_replayed: 0,
        records_imported: 0,
    };
    copy_str_to_fixed(&mut req.system_root, windows_dir);
    if let Some(j) = import_journal {
        copy_str_to_fixed(&mut req.import_journal, j);
    }
    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_BOOT, &mut req) };
    if rc < 0 {
        return Err(format!("boot failed: {}", std::io::Error::last_os_error()));
    }
    let active = fixed_bytes_to_str(&req.system_root);
    let same = matches!(
        (Path::new(windows_dir).canonicalize(), Path::new(active).canonicalize()),
        (Ok(a), Ok(b)) if a == b
    );
    // The kernel reports an existing installation with STATUS_OBJECT_NAME_COLLISION.
    if !matches!(req.nt_status as u32, 0 | 0xc0000035) || !same || req.hives_loaded == 0 {
        return Err(format!(
            "boot of {windows_dir} failed (NTSTATUS=0x{:08x}, {} hives, active path '{active}')",
            req.nt_status as u32, req.hives_loaded
        ));
    }
    if req.nt_status != 0 && import_journal.is_some() {
        return Err("installation already booted, journal was not imported".into());
    }
    if drivers && req.hives_loaded != 5 {
        return Err(format!(
            "boot --drivers requires all five system hives, found {} on {active}",
            req.hives_loaded
        ));
    }
    println!(
        "booted on {windows_dir}: {} registry hives, {} journal records, {} imported \
         (NTSTATUS=0x{:08x})",
        req.hives_loaded, req.records_replayed, req.records_imported, req.nt_status as u32
    );
    firstboot::prepare(&file)?;
    // Windows starts without a network too, only without names.
    if let Err(e) = network::enter_name_servers(&file) {
        eprintln!("warning: Windows does not know the name servers: {e}");
    }
    if drivers {
        let system32 = Path::new(active).join("System32");
        sysimage::boot_drivers(&system32)
            .and_then(|()| cmd_init_gpu())
            .map_err(|e| format!("driver startup incomplete on {active}: {e}"))?;
    }
    Ok(windows)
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

const EMPTY_DRIVER: GbDriverInfo = GbDriverInfo {
    driver_id: 0,
    image_size: 0,
    image_base: 0,
    entry_point: 0,
    alloc_count: 0,
    flags: 0,
    name: [0; 128],
    device_name: [0; 128],
};

fn list_drivers() -> Result<Vec<GbDriverInfo>, String> {
    let mut resp = GbListDrivers {
        count: GLASSBONE_MAX_DRIVERS as u32,
        reserved: 0,
        drivers: [EMPTY_DRIVER; GLASSBONE_MAX_DRIVERS],
    };

    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_LIST_DRIVERS, &mut resp) };
    if rc < 0 {
        return Err(format!("list failed: {}", std::io::Error::last_os_error()));
    }

    let Some(drivers) = resp.drivers.get(..resp.count as usize) else {
        return Err(format!(
            "list returned an invalid driver count ({})",
            resp.count
        ));
    };
    Ok(drivers.to_vec())
}

fn cmd_list() -> Result<(), String> {
    let drivers = list_drivers()?;
    if drivers.is_empty() {
        println!("no Windows drivers loaded");
        return Ok(());
    }

    println!(
        "{:<4} {:<20} {:<26} {:<18} {:<8} ALLOCS INIT",
        "ID", "DRIVER", "NT DEVICE", "IMAGE BASE", "SIZE"
    );
    for d in &drivers {
        let dev = fixed_bytes_to_str(&d.device_name);
        let base = if d.image_base == 0 {
            "(restricted)".to_string()
        } else {
            format!("0x{:016x}", d.image_base)
        };
        println!(
            "{:<4} {:<20} {:<26} {:<18} {:<8} {:<6} {}",
            d.driver_id,
            fixed_bytes_to_str(&d.name),
            if dev.is_empty() { "-" } else { dev },
            base,
            d.image_size,
            d.alloc_count,
            sysimage::driver_state(d)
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

/// `import-iso`: take Windows from the user's own installation media.
///
/// Default: the System32 DLLs (core set, or every DLL with `--full`) into `<dest>/System32`.
/// `--image`: apply the complete Windows image (the whole drive: Windows with its setup
/// programs and registry hives, Program Files, ProgramData, Users) into `<dest>`, so the
/// image can finish its own setup under glassbone. The sysroot is then `<dest>/Windows`.
fn cmd_import_iso(src: &str, dest: &str, extra: &[String]) -> Result<(), String> {
    let mut index = "1".to_string();
    let mut full = false;
    let mut image = false;
    let mut i = 0;
    while i < extra.len() {
        match extra[i].as_str() {
            "--index" if i + 1 < extra.len() => {
                index = extra[i + 1].clone();
                i += 2;
            }
            "--full" => {
                full = true;
                i += 1;
            }
            "--image" => {
                image = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let src_path = Path::new(src);
    if !src_path.exists() {
        return Err(format!("source not found: {src}"));
    }
    let out_sys32 = Path::new(dest).join("System32");
    let out_dir = if image {
        PathBuf::from(dest)
    } else {
        out_sys32.clone()
    };
    fs::create_dir_all(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;

    with_wim(src_path, |wim_path| {
        let tool = if image { "wimapply" } else { "wimextract" };
        let mut cmd = Command::new(tool);
        cmd.arg(wim_path).arg(&index);
        if image {
            // The whole image, as Windows setup lays it onto the system drive.
            cmd.arg(&out_dir).arg("--no-acls");
        } else {
            if full {
                cmd.arg("/Windows/System32/*.dll");
            } else {
                cmd.args([
                    "/Windows/System32/ntdll.dll",
                    "/Windows/System32/kernelbase.dll",
                    "/Windows/System32/KernelBase.dll",
                    "/Windows/System32/kernel32.dll",
                    "/Windows/System32/ucrtbase.dll",
                    "/Windows/System32/msvcrt.dll",
                ]);
            }
            cmd.arg(format!("--dest-dir={}", out_dir.display()))
                .arg("--no-acls")
                .arg("--nullglob");
        }
        let status = cmd
            .status()
            .map_err(|e| format!("failed to run {tool} (install wimlib): {e}"))?;
        if !status.success() {
            return Err(format!("{tool} exited with {status}"));
        }
        if image {
            attributes::apply(wim_path, &index, &out_dir)?;
        }
        Ok(())
    })?;

    if image {
        hives::set_system_drive(&out_dir.join("Windows"))?;
        let sysroot = out_dir.join("Windows").join("System32");
        println!(
            "applied the Windows image -> {} (use GLASSBONE_SYSROOT={})",
            out_dir.display(),
            sysroot.display()
        );
    } else {
        println!(
            "imported Windows System32 DLLs -> {} (use GLASSBONE_SYSROOT={})",
            out_sys32.display(),
            out_sys32.display()
        );
    }
    Ok(())
}

/// Runs `work` with the image file, which can be on an installation medium.
fn with_wim<T>(source: &Path, work: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    let is_iso = source
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("iso"));
    if !is_iso {
        return work(source);
    }
    let mnt = PathBuf::from(format!("/tmp/gb-iso-{}", std::process::id()));
    fs::create_dir_all(&mnt).map_err(|e| format!("create mountpoint: {e}"))?;
    let mounted = Command::new("mount")
        .args(["-o", "loop,ro"])
        .arg(source)
        .arg(&mnt)
        .status()
        .map_err(|e| format!("mount ISO failed: {e}"));
    let result = match mounted {
        Ok(status) if status.success() => {
            let result = [
                "sources/install.wim",
                "sources/install.esd",
                "SOURCES/INSTALL.WIM",
                "SOURCES/INSTALL.ESD",
            ]
            .iter()
            .map(|name| mnt.join(name))
            .find(|p| p.exists())
            .ok_or_else(|| "no sources/install.wim or install.esd found inside ISO".to_string())
            .and_then(|wim| work(&wim));
            let _ = Command::new("umount").arg(&mnt).status();
            result
        }
        Ok(_) => Err("mount -o loop,ro failed (run as root)".into()),
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir(&mnt);
    result
}

/// The attributes of the files in an image that was applied without `import-iso --image`. The module must not run yet.
fn cmd_import_attributes(src: &str, root: &str, extra: &[String]) -> Result<(), String> {
    let index = match extra {
        [option, n, ..] if option == "--index" => n.as_str(),
        _ => "1",
    };
    let found = with_wim(Path::new(src), |wim| {
        attributes::apply(wim, index, Path::new(root))
    })?;
    println!("{found} files and folders have their attributes");
    Ok(())
}

/// The registry of an image that was applied without `import-iso --image`
fn cmd_set_system_drive(windows_dir: &str) -> Result<(), String> {
    let changed = hives::set_system_drive(Path::new(windows_dir))?;
    println!("{changed} paths in the registry now name drive C:");
    Ok(())
}

fn cmd_init_gpu() -> Result<(), String> {
    let file = open_gb()?;
    let rc = unsafe { ioctl(file.as_raw_fd(), GLASSBONE_IOC_REGISTER_WDDM_GPU, 0usize) };
    if rc < 0 {
        return Err(format!(
            "init-gpu failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    println!("WDDM GPU adapter (1AF4:1050) is registered with dxgkrnl.sys");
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
        "boot" if args.len() >= 3 => cmd_boot(&args[2], &args[3..]).map(drop),
        "start" if args.len() >= 3 => cmd_start(&args[2], &args[3..]),
        "stop" => session::stop(),
        "mount" if args.len() >= 3 => cmd_mount(&args[2], &args[3..]),
        "unmount" => drive::unmount(),
        "network" => open_gb().and_then(|device| network::enter_name_servers(&device)),
        "ioctl" if args.len() >= 4 => {
            cmd_ioctl(&args[2], &args[3], args.get(4).map(String::as_str))
        }
        "import-iso" if args.len() >= 4 => cmd_import_iso(&args[2], &args[3], &args[4..]),
        "import-attributes" if args.len() >= 4 => {
            cmd_import_attributes(&args[2], &args[3], &args[4..])
        }
        "load-system-image" if args.len() >= 4 => {
            sysimage::cmd_load_system_image(&args[2], &args[3], &args[4..])
        }
        "set-system-drive" if args.len() >= 3 => cmd_set_system_drive(&args[2]),
        "init-gpu" => cmd_init_gpu(),
        "display" => display::cmd_display(&args[2..]),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_drivers_is_opt_in_and_composes_with_journal_import() {
        let options = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
            boot_options(&args).map(|o| {
                (
                    o.changes.map(str::to_owned),
                    o.journal.map(str::to_owned),
                    o.drivers,
                )
            })
        };
        let journal = Some("user_reg.bin".to_owned());
        assert_eq!(options(&[]), Ok((None, None, false)));
        assert_eq!(options(&["--drivers"]), Ok((None, None, true)));
        assert_eq!(
            options(&["--import-journal", "user_reg.bin"]),
            Ok((None, journal.clone(), false))
        );
        for args in [
            &[
                "--drivers",
                "--import-journal",
                "user_reg.bin",
                "--changes",
                "/c",
            ],
            &[
                "--changes",
                "/c",
                "--import-journal",
                "user_reg.bin",
                "--drivers",
            ],
        ] {
            assert_eq!(
                options(args),
                Ok((Some("/c".into()), journal.clone(), true))
            );
        }
    }

    #[test]
    fn boot_rejects_ambiguous_options_before_mutating_state() {
        for args in [
            &["--drive"][..],
            &["--drivers", "--drivers"],
            &["--import-journal"],
            &["--import-journal", "--drivers"],
            &["--changes"],
            &["--changes", "/a", "--changes", "/b"],
            &["--import-journal", "a", "--import-journal", "b"],
        ] {
            let values = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            assert!(boot_options(&values).is_err());
        }
    }
}
