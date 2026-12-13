//! `gbctl load-system-image`: load a real Windows kernel image with its import closure.
//!
//! This is the boot loader's half of `MmLoadSystemImage`: find the image and, recursively,
//! every image it imports in the Windows installation's System32 (or System32\drivers),
//! map API-set names to their host module with the installation's `apisetschema.dll`, and
//! hand the set to glassbone.ko, which binds all imports and initializes the images.
//! Only the NT kernel and HAL are not loaded from disk: glassbone.ko emulates them.

use glassbone_pe::{
    ImportSymbol, find_section_by_name, for_each_apiset_v6, map_sections, resolve_imports, validate,
};
use glassbone_uapi::{
    GB_IMAGE_CALL_DLL_INITIALIZE, GB_IMAGE_CALL_DRIVER_ENTRY, GLASSBONE_IOC_LOAD_IMAGE_SET,
    GLASSBONE_MAX_IMAGE_ALIASES, GLASSBONE_MAX_IMAGE_REPORT, GLASSBONE_MAX_IMAGE_SET, GbImageAlias,
    GbImageSetEntry, GbLoadImageSet, copy_str_to_fixed,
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

/// `image` is started (DriverEntry). `with` names images its driver loads itself at run
/// time (win32k.sys loads win32kbase.sys and win32kfull.sys through
/// SystemLoadGdiDriverInformation and runs their entry points): they join the set, mapped
/// and bound but not initialized, so that request finds them loaded.
pub fn cmd_load_system_image(system32: &str, image: &str, with: &[String]) -> Result<(), String> {
    let system32 = Path::new(system32);
    let apisets = ApiSets::load(system32)?;
    let dirs = ImageDirs::scan(system32)?;
    let mut closure = Closure {
        order: Vec::new(),
        aliases: Vec::new(),
        not_found: Vec::new(),
    };
    let mut seen = HashSet::new();
    for extra in with {
        collect(extra, &dirs, &apisets, &mut seen, &mut closure)?;
    }
    collect(image, &dirs, &apisets, &mut seen, &mut closure)?;
    let runtime_loaded: HashSet<String> = with.iter().map(|w| w.to_ascii_lowercase()).collect();
    for m in &closure.not_found {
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
                } else if runtime_loaded.contains(&name.to_ascii_lowercase()) {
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
            "GLASSBONE_IOC_LOAD_IMAGE_SET failed: {} (failed image index {})",
            std::io::Error::last_os_error(),
            req.failed_index
        ));
    }
    if req.missing_count > 0 {
        let text = String::from_utf8_lossy(&report[..req.report_used as usize]);
        print!("{text}");
        return Err(format!(
            "{} imports cannot be bound yet; nothing was loaded",
            req.missing_count
        ));
    }
    for e in &entries {
        let name = glassbone_uapi::fixed_bytes_to_str(&e.name);
        println!("{name}: initialization status 0x{:08x}", e.nt_status as u32);
    }
    if req.failed_index >= 0 {
        return Err(format!(
            "initialization of image {} failed",
            req.failed_index
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
