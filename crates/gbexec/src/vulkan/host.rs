// SPDX-License-Identifier: GPL-2.0-only
//! The Vulkan driver of Linux that does the work.
//!
//! It is loaded without the Vulkan loader of Linux: the first word of each object belongs to the loader, and here that is the one
//! of Windows. So Windows programs get the objects of the driver as they are.

use super::{Handle, ProcAddr, VK_SUCCESS};
use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr;
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const RTLD_NOW: c_int = 2;
/// The interface between loader and driver: 5 is the first with Vulkan 1.1 and is enough.
const INTERFACE: u32 = 5;

unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

pub struct Host {
    get_instance_proc: ProcAddr,
    get_physical_device_proc: Option<ProcAddr>,
}

/// What kind a graphics card is, and how much somebody wants to have it
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Other,
    Processor,
    Virtual,
    Integrated,
    Discrete,
}

impl Kind {
    fn from_number(number: u32) -> Self {
        match number {
            1 => Self::Integrated,
            2 => Self::Discrete,
            3 => Self::Virtual,
            4 => Self::Processor,
            _ => Self::Other,
        }
    }
}

/// Null when Linux has no Vulkan
pub fn host() -> Option<&'static Host> {
    static HOST: OnceLock<Option<Host>> = OnceLock::new();
    HOST.get_or_init(|| {
        let found = choose();
        if found.is_none() {
            eprintln!("[glassbone-vulkan] Linux has no Vulkan driver for this computer");
        }
        found
    })
    .as_ref()
}

fn choose() -> Option<Host> {
    let present = card_makers();
    let (likely, others): (Vec<_>, Vec<_>) = manifests()
        .into_iter()
        .partition(|file| is_for(file, &present));
    // The others include the driver that computes everything on the processor and is large.
    [likely, others].into_iter().find_map(|files| {
        files
            .iter()
            .filter_map(|file| Host::load(file))
            .filter_map(|host| Some((host.best_kind()?, host)))
            .max_by_key(|(kind, _)| *kind)
            .map(|(_, host)| host)
    })
}

/// The vendor numbers of the graphics cards
fn card_makers() -> BTreeSet<u32> {
    let cards = fs::read_dir("/sys/class/drm").into_iter().flatten();
    cards
        .flatten()
        .filter_map(|card| fs::read_to_string(card.path().join("device/vendor")).ok())
        .filter_map(|text| u32::from_str_radix(text.trim().strip_prefix("0x")?, 16).ok())
        .collect()
}

fn is_for(manifest: &Path, makers: &BTreeSet<u32>) -> bool {
    const DRIVERS: [(u32, &[&str]); 4] = [
        (0x1002, &["radeon", "amd"]),
        (0x8086, &["intel"]),
        (0x10DE, &["nvidia", "nouveau"]),
        (0x1AF4, &["virtio", "gfxstream"]),
    ];
    let name = manifest.file_name().unwrap_or_default().to_string_lossy();
    DRIVERS
        .iter()
        .filter(|(maker, _)| makers.contains(maker))
        .any(|(_, names)| names.iter().any(|part| name.contains(part)))
}

/// The files that name the drivers, as the loader of Linux looks for them
fn manifests() -> Vec<PathBuf> {
    let variable = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    let chosen = variable("VK_DRIVER_FILES").or_else(|| variable("VK_ICD_FILENAMES"));
    if let Some(files) = chosen {
        return std::env::split_paths(&files).collect();
    }
    let home = |rest: &str| variable("HOME").map(|home| PathBuf::from(home).join(rest));
    let list = |name: &str, usual: &str| {
        std::env::split_paths(&variable(name).unwrap_or_else(|| usual.into())).collect::<Vec<_>>()
    };
    let folders = [
        variable("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home(".config"))
            .into_iter()
            .collect(),
        list("XDG_CONFIG_DIRS", "/etc/xdg"),
        vec!["/etc".into()],
        variable("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home(".local/share"))
            .into_iter()
            .collect(),
        list("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
    ];
    let mut files: Vec<PathBuf> = folders
        .into_iter()
        .flatten()
        .filter_map(|folder: PathBuf| fs::read_dir(folder.join("vulkan/icd.d")).ok())
        .flat_map(|entries| {
            let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
            paths.sort();
            paths
        })
        .filter(|path| path.extension() == Some(OsStr::new("json")))
        .collect();
    let mut seen = BTreeSet::new();
    files.retain(|path| seen.insert(path.clone()));
    files
}

/// The value of `library_path` in such a file
fn library_path(manifest: &str) -> Option<String> {
    let (_, rest) = manifest.split_once("\"library_path\"")?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let mut chars = rest.strip_prefix('"')?.chars();
    let mut path = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(path),
            '\\' => path.push(chars.next()?),
            c => path.push(c),
        }
    }
}

impl Host {
    fn load(manifest: &Path) -> Option<Self> {
        let name = library_path(&fs::read_to_string(manifest).ok()?)?;
        // A name without a folder is one for the search of the system.
        let name = if name.contains('/') {
            manifest
                .parent()?
                .join(name)
                .into_os_string()
                .into_string()
                .ok()?
        } else {
            name
        };
        let name = CString::new(name).ok()?;
        let library = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        if library.is_null() {
            return None; // for another kind of processor, for example
        }
        let find = |name: &CStr| {
            let at = unsafe { dlsym(library, name.as_ptr()) };
            (!at.is_null()).then_some(at)
        };
        let negotiate = find(c"vk_icdNegotiateLoaderICDInterfaceVersion")?;
        let negotiate: extern "C" fn(*mut u32) -> i32 = unsafe { core::mem::transmute(negotiate) };
        let mut version = INTERFACE;
        if negotiate(&mut version) != VK_SUCCESS || version < INTERFACE {
            return None;
        }
        let as_function = |at| unsafe { core::mem::transmute::<*mut c_void, ProcAddr>(at) };
        Some(Self {
            get_instance_proc: as_function(find(c"vk_icdGetInstanceProcAddr")?),
            get_physical_device_proc: find(c"vk_icdGetPhysicalDeviceProcAddr").map(as_function),
        })
    }

    /// The address of a function of the driver, 0 if it has none of that name
    pub fn function(&self, instance: Handle, name: &CStr) -> usize {
        (self.get_instance_proc)(instance, name.as_ptr())
    }

    pub fn physical_device_function(&self, instance: Handle, name: &CStr) -> usize {
        self.get_physical_device_proc
            .map_or(0, |find| find(instance, name.as_ptr()))
    }

    /// The function `name` as one of the type `T`
    ///
    /// # Safety
    /// `T` is the type of a pointer to this function.
    pub unsafe fn typed<T: Copy>(&self, instance: Handle, name: &CStr) -> Option<T> {
        const { assert!(size_of::<T>() == size_of::<usize>()) };
        let at = self.function(instance, name);
        (at != 0).then(|| unsafe { core::mem::transmute_copy(&at) })
    }

    /// The best card that this driver has
    fn best_kind(&self) -> Option<Kind> {
        type Create = extern "C" fn(*const InstanceInfo, *const c_void, *mut Handle) -> i32;
        type Destroy = extern "C" fn(Handle, *const c_void);
        let info = InstanceInfo::default();
        let mut instance = 0;
        let create: Create = unsafe { self.typed(0, c"vkCreateInstance") }?;
        if create(&info, ptr::null(), &mut instance) != VK_SUCCESS {
            return None;
        }
        let best = self.card(instance).map(|(_, kind)| kind);
        if let Some(destroy) = unsafe { self.typed::<Destroy>(instance, c"vkDestroyInstance") } {
            destroy(instance, ptr::null());
        }
        best
    }

    /// The one graphics card that Windows sees, everywhere the same: the best one, and of equal ones the first.
    pub fn card(&self, instance: Handle) -> Option<(Handle, Kind)> {
        type Enumerate = extern "C" fn(Handle, *mut u32, *mut Handle) -> i32;
        type Properties = extern "C" fn(Handle, *mut [u32; 206]);
        const DEVICE_TYPE: usize = 4;
        let enumerate: Enumerate = unsafe { self.typed(instance, c"vkEnumeratePhysicalDevices") }?;
        let properties: Properties =
            unsafe { self.typed(instance, c"vkGetPhysicalDeviceProperties") }?;
        let mut count = 0;
        enumerate(instance, &mut count, ptr::null_mut());
        let mut cards = vec![0; count as usize];
        enumerate(instance, &mut count, cards.as_mut_ptr());
        cards.truncate(count as usize);
        let kind = |card: Handle| {
            let mut words = [0; 206]; // VkPhysicalDeviceProperties
            properties(card, &mut words);
            Kind::from_number(words[DEVICE_TYPE])
        };
        cards
            .into_iter()
            .map(|card| (card, kind(card)))
            .rev()
            .max_by_key(|(_, kind)| *kind)
    }
}

/// VkInstanceCreateInfo
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InstanceInfo {
    pub kind: u32,
    pub next: *const c_void,
    pub flags: u32,
    pub application: *const c_void,
    pub layer_count: u32,
    pub layers: *const *const c_char,
    pub extension_count: u32,
    pub extensions: *const *const c_char,
}

impl Default for InstanceInfo {
    fn default() -> Self {
        Self {
            kind: 1,
            next: ptr::null(),
            flags: 0,
            application: ptr::null(),
            layer_count: 0,
            layers: ptr::null(),
            extension_count: 0,
            extensions: ptr::null(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_library_is_found_in_the_manifest() {
        let text = r#"{ "ICD": { "api_version": "1.4", "library_path" : "/usr/lib/a\"b.so" } }"#;
        assert_eq!(library_path(text).as_deref(), Some("/usr/lib/a\"b.so"));
        assert_eq!(library_path(r#"{ "library_path": "cut"#), None);
        assert_eq!(library_path("{}"), None);
    }

    #[test]
    fn drivers_belong_to_the_cards_of_their_makers() {
        let file = Path::new("/usr/share/vulkan/icd.d/radeon_icd.x86_64.json");
        assert!(is_for(file, &BTreeSet::from([0x8086, 0x1002])));
        assert!(!is_for(file, &BTreeSet::from([0x8086])));
        assert!(!is_for(
            Path::new("lvp_icd.json"),
            &BTreeSet::from([0x8086])
        ));
    }

    #[test]
    fn a_card_of_its_own_is_better_than_one_in_the_processor() {
        let kinds = [4, 3, 1, 2].map(Kind::from_number);
        assert!(kinds.is_sorted());
        assert!(Kind::from_number(0) < kinds[0]);
    }
}
