//! `gbctl load-system-image`: load a real Windows kernel image with its import closure.
//!
//! This is the boot loader's half of `MmLoadSystemImage`: find the image and, recursively,
//! every image it imports in the Windows installation's System32 (or System32\drivers),
//! map API-set names to their host module with the installation's `apisetschema.dll`, and
//! hand the set to glassbone.ko for binding and the requested entry points.
//! Only the NT kernel and HAL are not loaded from disk: glassbone.ko emulates them.

use glassbone_pe::{
    ImportSymbol, find_section_by_name, for_each_apiset_v6, map_sections, resolve_imports, validate,
};
use glassbone_uapi::{
    GB_DRIVER_DLL_INITIALIZED, GB_DRIVER_ENTRY_SUCCEEDED, GB_DRIVER_INIT_FAILED,
    GB_IMAGE_CALL_DLL_INITIALIZE, GB_IMAGE_CALL_DRIVER_ENTRY, GLASSBONE_IOC_LOAD_IMAGE_SET,
    GLASSBONE_MAX_IMAGE_ALIASES, GLASSBONE_MAX_IMAGE_REPORT, GLASSBONE_MAX_IMAGE_SET, GbDriverInfo,
    GbImageAlias, GbImageSetEntry, GbLoadImageSet, copy_str_to_fixed, fixed_bytes_to_str,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Modules glassbone.ko provides itself (the NT kernel and HAL).
const EMULATED_MODULES: [&str; 6] = [
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "hal.dll",
    "halmacpi.dll",
    "kdcom.dll",
    "ntkrnlpa.exe",
];

/// API set name -> host module, from the installation's apisetschema.dll.
struct ApiSets {
    /// (hashed name prefix, lowercase, without ".dll"; host module)
    entries: Vec<(String, String)>,
}

impl ApiSets {
    fn load(system32: &Path) -> Result<Self, String> {
        let path = system32.join("apisetschema.dll");
        let raw = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let image =
            map_image(&raw).ok_or_else(|| format!("{} is not a PE image", path.display()))?;
        let meta = validate(&raw).map_err(|e| format!("apisetschema.dll: {e:?}"))?;
        let sec = find_section_by_name(&image, &meta, b".apiset")
            .map_err(|e| format!("apisetschema.dll: {e:?}"))?
            .ok_or("apisetschema.dll has no .apiset section")?;
        let start = sec.virtual_address as usize;
        let data = image
            .get(start..start + sec.virtual_size as usize)
            .ok_or("apisetschema.dll: .apiset out of range")?;
        let mut entries = Vec::new();
        for_each_apiset_v6(data, |name, hashed_len, host| {
            entries.push((utf16_lower(&name[..hashed_len]), utf16_lower(host)));
        })
        .map_err(|e| format!("apisetschema.dll: {e:?}"))?;
        Ok(Self { entries })
    }

    /// The host of an API-set import name ("ext-ms-...-l1-1-0.dll"), if it is one; an empty
    /// host means the installation has no implementation of that extension.
    fn host(&self, module: &str) -> Option<&str> {
        let lower = module.to_ascii_lowercase();
        if !(lower.starts_with("api-") || lower.starts_with("ext-")) {
            return None;
        }
        let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
        // The schema hashes the name up to its last hyphen (the minor version).
        let hashed = stem.rsplit_once('-').map_or(stem, |(h, _)| h);
        self.entries
            .iter()
            .find(|(name, _)| name == hashed)
            .map(|(_, host)| host.as_str())
    }
}

fn utf16_lower(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units).to_ascii_lowercase()
}

/// The image mapped at its section RVAs (for walking the import directory).
fn map_image(raw: &[u8]) -> Option<Vec<u8>> {
    let meta = validate(raw).ok()?;
    let mut image = vec![0u8; meta.size_of_image as usize];
    map_sections(raw, &meta, &mut image).ok()?;
    Some(image)
}

/// Module names an image imports.
fn imported_modules(raw: &[u8]) -> Result<Vec<String>, String> {
    let meta = validate(raw).map_err(|e| format!("{e:?}"))?;
    let mut image = map_image(raw).ok_or("cannot map image")?;
    let mut modules: Vec<String> = Vec::new();
    resolve_imports(&mut image, &meta, |module, _sym: ImportSymbol<'_>| {
        if !modules.iter().any(|m| m.eq_ignore_ascii_case(module)) {
            modules.push(module.to_string());
        }
        Some(0)
    })
    .map_err(|e| format!("{e:?}"))?;
    Ok(modules)
}

/// Case-insensitive lookup in System32 and System32\drivers, as the kernel loader searches.
struct ImageDirs {
    files: HashMap<String, PathBuf>,
}

impl ImageDirs {
    fn scan(system32: &Path) -> Result<Self, String> {
        let mut files = HashMap::new();
        // Lowest priority: DriverStore\FileRepository\* (inbox WDDM drivers like BasicDisplay.sys, BasicRender.sys).
        let repo = system32.join("DriverStore").join("FileRepository");
        if let Ok(rd) = fs::read_dir(&repo) {
            for pkg in rd.flatten() {
                if let Ok(inner) = fs::read_dir(pkg.path()) {
                    for ent in inner.flatten() {
                        if let Some(name) = ent.file_name().to_str() {
                            let low = name.to_ascii_lowercase();
                            if low.ends_with(".sys") || low.ends_with(".dll") {
                                files.entry(low).or_insert_with(|| ent.path());
                            }
                        }
                    }
                }
            }
        }
        // drivers next, then System32, so a System32 file of the same name wins.
        for dir in [system32.join("drivers"), system32.to_path_buf()] {
            let rd = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
            for ent in rd.flatten() {
                if let Some(name) = ent.file_name().to_str() {
                    files.insert(name.to_ascii_lowercase(), ent.path());
                }
            }
        }
        Ok(Self { files })
    }

    fn find(&self, module: &str) -> Option<&PathBuf> {
        self.files.get(&module.to_ascii_lowercase())
    }
}

struct Closure {
    /// Dependencies first, the root image last: (module name, file bytes).
    order: Vec<(String, Vec<u8>)>,
    aliases: Vec<(String, String)>,
    not_found: Vec<String>,
}

fn collect(
    module: &str,
    dirs: &ImageDirs,
    apisets: &ApiSets,
    seen: &mut HashSet<String>,
    out: &mut Closure,
) -> Result<(), String> {
    let key = module.to_ascii_lowercase();
    if !seen.insert(key.clone()) {
        return Ok(());
    }
    let Some(path) = dirs.find(module) else {
        out.not_found.push(module.to_string());
        return Ok(());
    };
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    for import in imported_modules(&raw).map_err(|e| format!("{module}: {e}"))? {
        let target = match apisets.host(&import) {
            Some(host) => {
                if !out
                    .aliases
                    .iter()
                    .any(|(f, _)| f.eq_ignore_ascii_case(&import))
                {
                    out.aliases.push((import.clone(), host.to_string()));
                }
                if host.is_empty() {
                    // glassbone.ko binds an absent extension to a not-supported stub.
                    continue;
                }
                host.to_string()
            }
            None => import,
        };
        if EMULATED_MODULES
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&target))
        {
            continue;
        }
        collect(&target, dirs, apisets, seen, out)?;
    }
    let disk_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&key)
        .to_string();
    out.order.push((disk_name, raw));
    Ok(())
}

// Each group has one DriverEntry. The extra images are mapped for the
// driver to load at run time. A mapping is never proof of initialization.
const BOOT_DRIVERS: &[(&str, &[&str])] = &[
    // Performance counters; drivers register theirs when they start
    ("pcw.sys", &[]),
    ("cng.sys", &[]),
    ("ksecdd.sys", &[]),
    // The sign-in packages for drivers (NTLM, Kerberos, TLS), which the client of network shares uses
    ("ksecpkg.sys", &[]),
    // The tables of the mainboard for WMI, and what kind of computer this is
    ("mssmbios.sys", &[]),
    (
        "win32k.sys",
        &[
            "win32kfull.sys",
            "win32kbase_rs.sys",
            "dxgmms2.sys",
            "dxgmms1.sys",
            "cdd.dll",
        ],
    ),
    ("WdfLdr.sys", &["Wdf01000.sys"]),
    ("CEA.sys", &[]),
    // The application compatibility cache behind NtApphelpCacheControl
    ("ahcache.sys", &[]),
    // \PdcPort is served by glassbone.ko's clean-room Ring-0 Power Manager
    // (which yields automatically if pdc.sys is explicitly loaded).
    ("monitor.sys", &[]),
    ("BasicDisplay.sys", &[]),
    ("BasicRender.sys", &[]),
    // Network interfaces and, in NETIO.SYS, the engine that filters connections
    ("NDIS.SYS", &["fwpkclnt.sys"]),
    // Names like \\server\share: it knows which network file system has a server
    ("mup.sys", &[]),
];

/// Libraries for tcpip.sys, whose place glassbone.ko has: nothing else that is loaded here imports them.
const LIBRARIES: &[&str] = &["fwpkclnt.sys"];

fn is_library(name: &str) -> bool {
    LIBRARIES.iter().any(|l| l.eq_ignore_ascii_case(name))
}

pub fn driver_state(d: &GbDriverInfo) -> &'static str {
    if d.flags & GB_DRIVER_INIT_FAILED != 0 {
        "initialization failed"
    } else if d.flags & GB_DRIVER_ENTRY_SUCCEEDED != 0 {
        "DriverEntry succeeded"
    } else if d.flags & GB_DRIVER_DLL_INITIALIZED != 0 {
        "DllInitialize succeeded"
    } else {
        "mapped"
    }
}

fn listed<'a>(live: &'a [GbDriverInfo], name: &str) -> Result<Option<&'a GbDriverInfo>, String> {
    let mut rows = live
        .iter()
        .filter(|d| fixed_bytes_to_str(&d.name).eq_ignore_ascii_case(name));
    let row = rows.next();
    if rows.next().is_some() {
        return Err(format!("{name} has conflicting live driver records"));
    }
    if row.is_some_and(|d| d.flags & GB_DRIVER_INIT_FAILED != 0) {
        return Err(format!(
            "{name} is still mapped after a failed initialization"
        ));
    }
    Ok(row)
}

fn started(live: &[GbDriverInfo], image: &str, with: &[&str]) -> Result<bool, String> {
    let Some(root) = listed(live, image)? else {
        return Ok(false);
    };
    if root.flags & GB_DRIVER_ENTRY_SUCCEEDED == 0 {
        return Ok(false);
    }
    for extra in with {
        if listed(live, extra)?.is_none() {
            return Err(format!(
                "{image} has already started without {extra} mapped"
            ));
        }
    }
    let actual = fixed_bytes_to_str(&root.device_name);
    for (driver, expected) in [
        ("cng.sys", r"\Device\CNG"),
        ("ksecdd.sys", r"\Device\KsecDD"),
    ] {
        if image.eq_ignore_ascii_case(driver) && !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "{image} did not expose {expected} (reported '{actual}')"
            ));
        }
    }
    Ok(true)
}

pub fn boot_drivers(system32: &Path) -> Result<(), String> {
    load_groups(system32, BOOT_DRIVERS)
}

pub fn cmd_load_system_image(system32: &str, image: &str, args: &[String]) -> Result<(), String> {
    let mut with = Vec::new();
    for pair in args.chunks(2) {
        if pair.len() != 2 || pair[0] != "--with" || pair[1].is_empty() || pair[1].starts_with("--")
        {
            return Err("expected --with <runtime image>".into());
        }
        with.push(pair[1].as_str());
    }
    load_groups(Path::new(system32), &[(image, &with)])
}

fn load_groups(system32: &Path, groups: &[(&str, &[&str])]) -> Result<(), String> {
    let mut live = crate::list_drivers()?;
    let mut pending = Vec::new();
    for &(image, with) in groups {
        if started(&live, image, with)? {
            println!("{image}: reusing successful DriverEntry");
        } else {
            pending.push((image, with));
        }
    }
    if pending.is_empty() {
        return Ok(());
    }
    let apisets = ApiSets::load(system32)?;
    let dirs = ImageDirs::scan(system32)?;
    // Detect a partial installation before making any additional images resident.
    for &(image, with) in &pending {
        for name in std::iter::once(image).chain(with.iter().copied()) {
            if listed(&live, name)?.is_none() && dirs.find(name).is_none() {
                return Err(format!(
                    "{image} requires {name}, missing from {}",
                    system32.display()
                ));
            }
        }
    }
    for (image, with) in pending {
        if started(&live, image, with)? {
            println!("{image}: reusing successful DriverEntry");
            continue;
        }
        live =
            load_group(&dirs, &apisets, image, with, &live).map_err(|e| format!("{image}: {e}"))?;
        if !started(&live, image, with)? {
            return Err(format!(
                "{image}: no successful DriverEntry in the live driver list"
            ));
        }
    }
    Ok(())
}

fn load_group(
    dirs: &ImageDirs,
    apisets: &ApiSets,
    image: &str,
    with: &[&str],
    live: &[GbDriverInfo],
) -> Result<Vec<GbDriverInfo>, String> {
    let mut closure = Closure {
        order: Vec::new(),
        aliases: Vec::new(),
        not_found: Vec::new(),
    };
    // Resolve resident imports in the kernel. Submit a mapped-only root again
    // so the kernel can call its DriverEntry without mapping a second copy.
    let mut seen: HashSet<String> = live
        .iter()
        .filter(|d| d.flags & GB_DRIVER_INIT_FAILED == 0)
        .map(|d| fixed_bytes_to_str(&d.name).to_ascii_lowercase())
        .collect();
    seen.remove(&image.to_ascii_lowercase());
    for extra in with {
        collect(extra, dirs, apisets, &mut seen, &mut closure)?;
    }
    collect(image, dirs, apisets, &mut seen, &mut closure)?;
    if !closure
        .order
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(image))
    {
        return Err("cannot find the root driver to start".into());
    }
    for (name, _) in &closure.order {
        listed(live, name)?;
    }
    let runtime_loaded: HashSet<String> = with.iter().map(|w| w.to_ascii_lowercase()).collect();
    for m in &closure.not_found {
        listed(live, m)?;
        eprintln!("not found in the installation: {m}");
    }
    if closure.order.len() > GLASSBONE_MAX_IMAGE_SET
        || closure.aliases.len() > GLASSBONE_MAX_IMAGE_ALIASES
    {
        return Err(format!(
            "closure too large: {} images, {} API-set aliases",
            closure.order.len(),
            closure.aliases.len()
        ));
    }
    let root = image.to_ascii_lowercase();
    let mut entries: Vec<GbImageSetEntry> = closure
        .order
        .iter()
        .map(|(name, raw)| {
            let mut e = GbImageSetEntry {
                name: [0; 128],
                image_ptr: raw.as_ptr() as u64,
                image_size: raw.len() as u32,
                // The root is started; images loaded because they are imported get
                // DllInitialize, as MmLoadSystemImage does; run-time loaded ones nothing.
                flags: if name.eq_ignore_ascii_case(&root) {
                    GB_IMAGE_CALL_DRIVER_ENTRY
                } else if runtime_loaded.contains(&name.to_ascii_lowercase()) && !is_library(name) {
                    0
                } else {
                    GB_IMAGE_CALL_DLL_INITIALIZE
                },
                nt_status: 0,
                reserved: 0,
            };
            copy_str_to_fixed(&mut e.name, name);
            e
        })
        .collect();
    let aliases: Vec<GbImageAlias> = closure
        .aliases
        .iter()
        .map(|(from, to)| {
            let mut a = GbImageAlias {
                from: [0; 128],
                to: [0; 128],
            };
            copy_str_to_fixed(&mut a.from, from);
            copy_str_to_fixed(&mut a.to, to);
            a
        })
        .collect();
    let mut report = vec![0u8; GLASSBONE_MAX_IMAGE_REPORT];
    let mut req = GbLoadImageSet {
        entries_ptr: entries.as_mut_ptr() as u64,
        aliases_ptr: aliases.as_ptr() as u64,
        report_ptr: report.as_mut_ptr() as u64,
        entry_count: entries.len() as u32,
        failed_index: -1,
        alias_count: aliases.len() as u32,
        report_len: report.len() as u32,
        ..GbLoadImageSet::default()
    };
    println!(
        "loading {} images ({} API-set aliases): {}",
        entries.len(),
        aliases.len(),
        closure
            .order
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let dev = crate::open_gb()?;
    let rc = unsafe {
        crate::ioctl(
            dev.as_raw_fd(),
            GLASSBONE_IOC_LOAD_IMAGE_SET,
            &mut req as *mut GbLoadImageSet,
        )
    };
    if rc != 0 {
        return Err(format!(
            "GLASSBONE_IOC_LOAD_IMAGE_SET failed: {} (image index {})",
            std::io::Error::last_os_error(),
            req.failed_index
        ));
    }
    if req.missing_count > 0 {
        let text = String::from_utf8_lossy(
            report
                .get(..req.report_used as usize)
                .ok_or("invalid kernel report length")?,
        );
        print!("{text}");
        return Err(format!(
            "{} imports cannot be bound yet; nothing was loaded",
            req.missing_count
        ));
    }
    for (index, e) in entries.iter().enumerate() {
        if req.failed_index == index as i32 || e.nt_status < 0 {
            return Err(format!(
                "{} initialization failed (NTSTATUS 0x{:08x}). Published images may remain mapped",
                fixed_bytes_to_str(&e.name),
                e.nt_status as u32
            ));
        }
    }
    if req.failed_index != -1 {
        return Err(format!("invalid failed image index {}", req.failed_index));
    }
    let live = crate::list_drivers()?;
    for e in &entries {
        let name = fixed_bytes_to_str(&e.name);
        let d =
            listed(&live, name)?.ok_or_else(|| format!("{name} missing from live driver list"))?;
        println!("{name}: {}", driver_state(d));
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(image: &str, device: &str, flags: u32) -> GbDriverInfo {
        let mut d = GbDriverInfo {
            flags,
            ..GbDriverInfo::EMPTY
        };
        copy_str_to_fixed(&mut d.name, image);
        copy_str_to_fixed(&mut d.device_name, device);
        d
    }

    #[test]
    fn boot_reuse_requires_successful_driver_entry() {
        let image = "monitor.sys";
        assert_eq!(started(&[], image, &[]), Ok(false));
        for flags in [0, GB_DRIVER_DLL_INITIALIZED] {
            let d = row(image, "", flags);
            assert_eq!(started(&[d], image, &[]), Ok(false));
            assert_ne!(driver_state(&d), "DriverEntry succeeded");
        }
        let d = row(image, "", GB_DRIVER_ENTRY_SUCCEEDED);
        assert_eq!(started(&[d], image, &[]), Ok(true));
        assert!(started(&[d, d], image, &[]).is_err());
        let failed = row(image, "", GB_DRIVER_INIT_FAILED | GB_DRIVER_ENTRY_SUCCEEDED);
        assert!(started(&[failed], image, &[]).is_err());
        assert_eq!(driver_state(&failed), "initialization failed");
    }

    #[test]
    fn boot_checks_the_device_on_its_own_driver() {
        let cng = row("CNG.SYS", r"\Device\CNG", GB_DRIVER_ENTRY_SUCCEEDED);
        let ksec = row("ksecdd.sys", r"\DEVICE\ksecDD", GB_DRIVER_ENTRY_SUCCEEDED);
        for image in ["cng.sys", "KsecDD.sys"] {
            assert_eq!(started(&[cng, ksec], image, &[]), Ok(true));
        }
        for bad in ["", r"\\Device\\CNG", r"\Device\CNG2", r"\Device\KsecDD"] {
            let wrong = row("cng.sys", bad, GB_DRIVER_ENTRY_SUCCEEDED);
            assert!(started(&[wrong, ksec], "cng.sys", &[]).is_err());
        }
        let wrong = row("ksecdd.sys", r"\Device\CNG", GB_DRIVER_ENTRY_SUCCEEDED);
        assert!(started(&[wrong, cng], "ksecdd.sys", &[]).is_err());
    }

    #[test]
    fn boot_requires_runtime_images_without_claiming_they_started() {
        let root = row("WdfLdr.sys", "", GB_DRIVER_ENTRY_SUCCEEDED);
        let extra = row("Wdf01000.sys", "", 0);
        let with = &["Wdf01000.sys"];
        assert!(started(&[root], "WdfLdr.sys", with).is_err());
        assert_eq!(started(&[root, extra], "WdfLdr.sys", with), Ok(true));
        assert_eq!(started(&[root, extra], "Wdf01000.sys", &[]), Ok(false));
        assert_eq!(driver_state(&extra), "mapped");
        let failed = row("Wdf01000.sys", "", GB_DRIVER_INIT_FAILED);
        assert!(started(&[root, failed], "WdfLdr.sys", with).is_err());
    }

    #[test]
    fn api_set_names_match_on_the_hashed_prefix() {
        let sets = ApiSets {
            entries: vec![
                (
                    "ext-ms-win-core-win32k-dxgk-l1-1".into(),
                    "dxgkrnl.sys".into(),
                ),
                ("ext-ms-win-empty-l1-1".into(), String::new()),
            ],
        };
        assert_eq!(
            sets.host("EXT-MS-WIN-CORE-WIN32K-DXGK-L1-1-0.dll"),
            Some("dxgkrnl.sys")
        );
        assert_eq!(
            sets.host("ext-ms-win-core-win32k-dxgk-l1-1-3.dll"),
            Some("dxgkrnl.sys")
        );
        assert_eq!(sets.host("ext-ms-win-empty-l1-1-0.dll"), Some(""));
        assert_eq!(sets.host("ntoskrnl.exe"), None);
    }
}
