//! System probes for the dashboard (module, binfmt_misc, sysroot, graphics),
//! Ring-0 driver management through `/dev/glassbone`, and privileged actions
//! that go through `pkexec` (polkit) when the UI runs unprivileged.

use crate::sys;
use crate::{log_debug, log_info};
use glassbone_uapi::{
    GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_LIST_DRIVERS, GLASSBONE_IOC_LOAD_DRIVER,
    GLASSBONE_IOC_UNLOAD_DRIVER, GLASSBONE_MAX_DRIVERS, GLASSBONE_MAX_IMAGE_SZ, GLASSBONE_MAX_NAME,
    GbDriverInfo, GbListDrivers, GbLoadDriver, GbUnloadDriver, copy_str_to_fixed,
    fixed_bytes_to_str,
};
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MODULE_NAME: &str = "glassbone";
pub const BINFMT_DIR: &str = "/proc/sys/fs/binfmt_misc";
/// Entry name registered by `gbctl register-binfmt`.
pub const BINFMT_ENTRY: &str = "glassbone_pe";
const MZ_MAGIC_HEX: &str = "4d5a";
const REGISTRY_HIVES: [&str; 5] = ["SOFTWARE", "SYSTEM", "DEFAULT", "SAM", "SECURITY"];
/// Hives gbexec mounts today (see `gbexec/src/regf.rs`).
pub const REQUIRED_HIVES: [&str; 3] = ["SOFTWARE", "SYSTEM", "DEFAULT"];

const SYSROOT_CANDIDATES: [&str; 3] = [
    "/var/glassbone/glassbone-sysroot/Windows",
    "/opt/glassbone/sysroot/Windows",
    "/usr/local/share/glassbone/sysroot/Windows",
];
const GBEXEC_CANDIDATES: [&str; 3] = [
    "/var/tmp/gb-target/release/gbexec",
    "/usr/local/bin/gbexec",
    "/usr/bin/gbexec",
];
const GBCTL_CANDIDATES: [&str; 3] = [
    "/var/tmp/gb-target/release/gbctl",
    "/usr/local/bin/gbctl",
    "/usr/bin/gbctl",
];
const REPO_CANDIDATES: [&str; 2] = ["/var/glassbone/glassbone", "/opt/glassbone"];
const PKEXEC: &str = "/usr/bin/pkexec";

#[derive(Clone, Default)]
pub struct Paths {
    pub sysroot: Option<PathBuf>,
    pub gbexec: Option<PathBuf>,
    pub gbctl: Option<PathBuf>,
    pub repo: Option<PathBuf>,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var(var)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn first_existing(cands: &[&str]) -> Option<PathBuf> {
    cands.iter().map(PathBuf::from).find(|p| p.exists())
}

fn sibling_of_self(name: &str) -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let p = me.parent()?.join(name);
    p.exists().then_some(p)
}

fn in_path(name: &str) -> Option<PathBuf> {
    std::env::var("PATH")
        .ok()?
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

impl Paths {
    pub fn detect() -> Paths {
        let sysroot = env_path("GLASSBONE_SYSROOT")
            .map(|p| {
                // gbexec's convention points at System32; the UI wants the Windows dir.
                if p.file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case("System32"))
                {
                    p.parent().map(Path::to_path_buf).unwrap_or(p)
                } else {
                    p
                }
            })
            .or_else(|| first_existing(&SYSROOT_CANDIDATES));
        let gbexec = env_path("GLASSBONE_GBEXEC")
            .or_else(|| sibling_of_self("gbexec"))
            .or_else(|| first_existing(&GBEXEC_CANDIDATES))
            .or_else(|| in_path("gbexec"));
        let gbctl = env_path("GLASSBONE_GBCTL")
            .or_else(|| sibling_of_self("gbctl"))
            .or_else(|| first_existing(&GBCTL_CANDIDATES))
            .or_else(|| in_path("gbctl"));
        let repo = env_path("GLASSBONE_ROOT").or_else(|| first_existing(&REPO_CANDIDATES));
        let p = Paths {
            sysroot,
            gbexec,
            gbctl,
            repo,
        };
        let show = |o: &Option<PathBuf>| {
            o.as_ref()
                .map_or_else(|| "(not found)".to_string(), |p| p.display().to_string())
        };
        log_info!("sysroot: {}", show(&p.sysroot));
        log_info!("gbexec: {}  gbctl: {}", show(&p.gbexec), show(&p.gbctl));
        log_info!("repository: {}", show(&p.repo));
        p
    }

    pub fn system32(&self) -> Option<PathBuf> {
        self.sysroot.as_ref().map(|s| s.join("System32"))
    }

    pub fn module_ko(&self) -> Option<PathBuf> {
        self.repo
            .as_ref()
            .map(|r| r.join("kernel/glassbone.ko"))
            .filter(|p| p.exists())
    }

    pub fn sample_driver(&self) -> Option<PathBuf> {
        self.repo
            .as_ref()
            .map(|r| r.join("samples/hello_drv/hello_drv.sys"))
            .filter(|p| p.exists())
    }
}

#[derive(Clone, Default)]
pub struct ModuleStatus {
    pub loaded: bool,
    pub version: Option<String>,
    pub device: bool,
    pub device_rw: bool,
}

#[derive(Clone)]
pub struct BinfmtEntry {
    pub name: String,
    pub enabled: bool,
    pub interpreter: String,
}

#[derive(Clone, Default)]
pub struct BinfmtStatus {
    pub mounted: bool,
    pub glassbone: Option<BinfmtEntry>,
    pub other_mz: Vec<BinfmtEntry>,
}

#[derive(Clone, Default)]
pub struct SysrootStatus {
    pub path: Option<PathBuf>,
    pub system32_dlls: usize,
    pub syswow64_dlls: usize,
    pub has_ntdll: bool,
    pub has_wow64_ntdll: bool,
    pub hives: Vec<(String, bool)>,
}

#[derive(Clone, Default)]
pub struct GpuStatus {
    pub session: String,
    pub desktop: String,
    pub gpu_name: String,
    pub kernel_driver: String,
    pub render_node: Option<String>,
    pub mesa_version: Option<String>,
    pub egl: bool,
    pub vulkan_loader: bool,
    pub vulkan_icds: Vec<String>,
    pub d3dkmt_bridge: bool,
}

#[derive(Clone)]
pub struct DriverRow {
    pub id: u32,
    pub name: String,
    pub device: String,
    pub base: u64,
    pub size: u32,
    pub allocs: u32,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub module: ModuleStatus,
    pub binfmt: BinfmtStatus,
    pub drivers: Vec<DriverRow>,
    pub drivers_err: Option<String>,
    pub sysroot: Option<SysrootStatus>,
    pub gpu: Option<GpuStatus>,
}

fn read_trim(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

pub fn module_status() -> ModuleStatus {
    let base = Path::new("/sys/module").join(MODULE_NAME);
    let dev = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
    ModuleStatus {
        loaded: base.exists(),
        version: read_trim(base.join("version")),
        device: Path::new(dev).exists(),
        device_rw: OpenOptions::new().read(true).write(true).open(dev).is_ok(),
    }
}

fn parse_binfmt(name: &str, text: &str) -> (BinfmtEntry, Option<String>) {
    let mut interp = String::new();
    let mut magic = None;
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("interpreter ") {
            interp = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("magic ") {
            magic = Some(v.trim().to_string());
        }
    }
    (
        BinfmtEntry {
            name: name.to_string(),
            enabled: text.lines().next().is_some_and(|l| l.trim() == "enabled"),
            interpreter: interp,
        },
        magic,
    )
}

pub fn binfmt_status() -> BinfmtStatus {
    let mut st = BinfmtStatus {
        mounted: Path::new(BINFMT_DIR).join("register").exists(),
        ..Default::default()
    };
    let Ok(rd) = fs::read_dir(BINFMT_DIR) else {
        return st;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "register" || name == "status" {
            continue;
        }
        let Ok(text) = fs::read_to_string(e.path()) else {
            continue;
        };
        let (entry, magic) = parse_binfmt(&name, &text);
        if name == BINFMT_ENTRY {
            st.glassbone = Some(entry);
        } else if magic
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(MZ_MAGIC_HEX))
        {
            st.other_mz.push(entry);
        }
    }
    st
}

fn count_dlls(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name();
                    let n = n.to_string_lossy();
                    n.len() > 4 && n[n.len() - 4..].eq_ignore_ascii_case(".dll")
                })
                .count()
        })
        .unwrap_or(0)
}

pub fn sysroot_status(paths: &Paths) -> SysrootStatus {
    let Some(root) = paths.sysroot.clone() else {
        return SysrootStatus::default();
    };
    let s32 = root.join("System32");
    let wow = root.join("SysWOW64");
    let cfg = s32.join("config");
    let hives = REGISTRY_HIVES
        .iter()
        .map(|h| (h.to_string(), cfg.join(h).is_file()))
        .collect();
    SysrootStatus {
        system32_dlls: count_dlls(&s32),
        syswow64_dlls: count_dlls(&wow),
        has_ntdll: s32.join("ntdll.dll").is_file(),
        has_wow64_ntdll: wow.join("ntdll.dll").is_file(),
        hives,
        path: Some(root),
    }
}

fn pci_name(vendor: &str, device: &str) -> String {
    let v = vendor.trim_start_matches("0x").to_ascii_lowercase();
    let d = device.trim_start_matches("0x").to_ascii_lowercase();
    let vendor_name = match v.as_str() {
        "1af4" if d == "1050" => return "Virtio GPU (virgl / Venus)".into(),
        "1af4" => "Red Hat Virtio",
        "10de" => "NVIDIA",
        "1002" => "AMD",
        "8086" => "Intel",
        "1234" => "QEMU Standard VGA",
        "15ad" => "VMware SVGA",
        _ => "",
    };
    if vendor_name.is_empty() {
        format!("PCI {v}:{d}")
    } else {
        format!("{vendor_name} ({v}:{d})")
    }
}

fn link_name(p: &Path) -> Option<String> {
    fs::read_link(p)
        .ok()
        .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
}

pub fn gpu_status(paths: &Paths) -> GpuStatus {
    let mut g = GpuStatus {
        session: std::env::var("WAYLAND_DISPLAY").unwrap_or_default(),
        desktop: std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        d3dkmt_bridge: paths.gbexec.is_some(),
        ..Default::default()
    };
    if let Ok(rd) = fs::read_dir("/sys/class/drm") {
        let mut names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for n in &names {
            if n.starts_with("renderD") && g.render_node.is_none() {
                g.render_node = Some(format!("/dev/dri/{n}"));
            }
        }
        if let Some(card) = names
            .iter()
            .find(|n| n.starts_with("card") && !n.contains('-'))
        {
            let dev = Path::new("/sys/class/drm").join(card).join("device");
            let vendor = read_trim(dev.join("vendor")).unwrap_or_default();
            let device = read_trim(dev.join("device")).unwrap_or_default();
            g.gpu_name = pci_name(&vendor, &device);
            let mut drv = link_name(&dev.join("driver")).unwrap_or_default();
            if drv == "virtio-pci"
                && let Ok(rd) = fs::read_dir(&dev)
            {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().starts_with("virtio")
                        && let Some(d) = link_name(&e.path().join("driver"))
                    {
                        drv = d;
                    }
                }
            }
            g.kernel_driver = drv;
        }
    }
    for libdir in ["/usr/lib", "/usr/lib64", "/usr/lib/x86_64-linux-gnu"] {
        if let Ok(rd) = fs::read_dir(libdir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(v) = n
                    .strip_prefix("libgallium-")
                    .and_then(|r| r.strip_suffix(".so"))
                {
                    g.mesa_version = Some(v.split('-').next().unwrap_or(v).to_string());
                }
            }
        }
        let lib = Path::new(libdir);
        g.egl |= lib.join("libEGL.so.1").exists();
        g.vulkan_loader |= lib.join("libvulkan.so.1").exists();
    }
    for dir in ["/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"] {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let label = match n.split(['_', '.']).next().unwrap_or("") {
                    "radeon" => "RADV",
                    "intel" => "ANV",
                    "lvp" => "lavapipe",
                    "virtio" => "Venus",
                    "nvidia" => "NVIDIA",
                    "nouveau" => "NVK",
                    other => other,
                }
                .to_string();
                if !label.is_empty() && !g.vulkan_icds.contains(&label) {
                    g.vulkan_icds.push(label);
                }
            }
        }
    }
    g
}

fn open_dev() -> Result<fs::File, String> {
    let dev = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev)
        .map_err(|e| format!("{dev}: {e}"))
}

pub fn list_drivers() -> Result<Vec<DriverRow>, String> {
    let f = open_dev()?;
    let zero = GbDriverInfo {
        driver_id: 0,
        image_size: 0,
        image_base: 0,
        entry_point: 0,
        alloc_count: 0,
        flags: 0,
        name: [0; GLASSBONE_MAX_NAME],
        device_name: [0; GLASSBONE_MAX_NAME],
    };
    let mut resp = Box::new(GbListDrivers {
        count: GLASSBONE_MAX_DRIVERS as u32,
        reserved: 0,
        drivers: [zero; GLASSBONE_MAX_DRIVERS],
    });
    let rc = unsafe {
        sys::ioctl(
            f.as_raw_fd(),
            GLASSBONE_IOC_LIST_DRIVERS,
            &mut *resp as *mut GbListDrivers,
        )
    };
    if rc < 0 {
        return Err(format!("LIST_DRIVERS: {}", std::io::Error::last_os_error()));
    }
    let n = (resp.count as usize).min(GLASSBONE_MAX_DRIVERS);
    Ok(resp.drivers[..n]
        .iter()
        .map(|d| DriverRow {
            id: d.driver_id,
            name: fixed_bytes_to_str(&d.name).to_string(),
            device: fixed_bytes_to_str(&d.device_name).to_string(),
            base: d.image_base,
            size: d.image_size,
            allocs: d.alloc_count,
        })
        .collect())
}

/// Load a `.sys` image into Ring 0. Returns a human readable result line.
pub fn load_driver(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.is_empty() || bytes.len() > GLASSBONE_MAX_IMAGE_SZ {
        return Err(format!("invalid .sys image size: {} bytes", bytes.len()));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "driver.sys".into());
    let mut req = GbLoadDriver {
        name: [0; GLASSBONE_MAX_NAME],
        image_ptr: bytes.as_ptr() as u64,
        image_size: bytes.len() as u32,
        flags: 0,
        nt_status: 0,
        driver_id: 0,
        device_name: [0; GLASSBONE_MAX_NAME],
    };
    copy_str_to_fixed(&mut req.name, &name);
    let f = open_dev()?;
    let rc = unsafe {
        sys::ioctl(
            f.as_raw_fd(),
            GLASSBONE_IOC_LOAD_DRIVER,
            &mut req as *mut GbLoadDriver,
        )
    };
    if rc < 0 {
        return Err(format!(
            "load failed: {} (NTSTATUS 0x{:08x})",
            std::io::Error::last_os_error(),
            req.nt_status as u32
        ));
    }
    let dev = fixed_bytes_to_str(&req.device_name);
    Ok(format!(
        "Loaded {} as driver #{} ({})",
        fixed_bytes_to_str(&req.name),
        req.driver_id,
        if dev.is_empty() {
            format!("NTSTATUS 0x{:08x}", req.nt_status as u32)
        } else {
            dev.to_string()
        }
    ))
}

pub fn unload_driver(name: &str) -> Result<String, String> {
    let mut req = GbUnloadDriver {
        name: [0; GLASSBONE_MAX_NAME],
    };
    copy_str_to_fixed(&mut req.name, name);
    let f = open_dev()?;
    let rc = unsafe {
        sys::ioctl(
            f.as_raw_fd(),
            GLASSBONE_IOC_UNLOAD_DRIVER,
            &req as *const GbUnloadDriver,
        )
    };
    if rc < 0 {
        return Err(format!(
            "unload '{name}' failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(format!("Unloaded {name}"))
}

pub fn is_root() -> bool {
    unsafe { sys::geteuid() == 0 }
}

/// Run `argv` as root (directly when already root, else through `pkexec`).
/// Blocking: call from a worker thread.
pub fn run_privileged(argv: &[String]) -> Result<String, String> {
    let mut cmd = if is_root() {
        let mut c = Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    } else {
        if !Path::new(PKEXEC).exists() {
            return Err("pkexec (polkit) is not installed; run the action as root".into());
        }
        let mut c = Command::new(PKEXEC);
        c.args(argv);
        c
    };
    log_debug!("privileged: {argv:?}");
    let out = cmd.output().map_err(|e| format!("{}: {e}", argv[0]))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(text)
    } else {
        let code = out.status.code().unwrap_or(-1);
        // pkexec: 126 = not authorized, 127 = dismissed or failed (varies by agent).
        Err(match code {
            126 | 127 => "Administrator authorization was cancelled or failed".to_string(),
            _ if text.is_empty() => format!("exit code {code}"),
            _ => text,
        })
    }
}

/// Kernel ring buffer (unprivileged when `kernel.dmesg_restrict = 0`).
pub fn read_dmesg(privileged: bool) -> Result<String, String> {
    let argv = vec![
        "/usr/bin/dmesg".to_string(),
        "--color=never".to_string(),
        "--time-format=ctime".to_string(),
    ];
    if privileged {
        return run_privileged(&argv);
    }
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}
