//! A Windows image file (`install.wim`), read with wimlib's library. It is loaded when it is needed, so that `gbctl` also builds
//! and runs where it is not installed; `wimapply`, which unpacks the image, comes with it.

use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

const LIBRARY: &CStr = c"libwim.so.15";
const LOAD_NOW: c_int = 2; // RTLD_NOW
const RECURSIVE: c_int = 1; // WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE
/// From 1601 to 1970, in units of 100 ns
const FILETIME_OF_1970: i64 = 116_444_736_000_000_000;

#[repr(C)]
struct Time {
    seconds: i64,
    nanoseconds: i64,
}

/// The start of `struct wimlib_dir_entry`
#[repr(C)]
struct RawEntry {
    name: *const c_char,
    dos_name: *const c_char,
    full_path: *const c_char,
    depth: usize,
    security: *const c_char,
    security_size: usize,
    attributes: u32,
    reparse_tag: u32,
    links: u32,
    named_streams: u32,
    hard_link_group: u64,
    created: Time,
}

/// The start of `struct wimlib_wim_info`, with more room than it takes
#[repr(C, align(8))]
struct RawInfo {
    id: [u8; 16],
    images: u32,
    rest: [u8; 236],
}

/// What the image knows of one file or folder
pub struct Entry<'a> {
    /// From the top of the image, with `/`
    pub path: &'a Path,
    pub attributes: u32,
    /// Of a link and the like; else 0
    pub reparse_tag: u32,
    /// As Windows counts: in units of 100 ns since 1601
    pub created: u64,
}

/// One of the images in the file: an edition of Windows
#[derive(Clone, Debug, PartialEq)]
pub struct Image {
    /// The first one has 1.
    pub number: u32,
    /// "Windows 11 Pro"
    pub name: String,
    /// "Professional": the same in every language
    pub edition: String,
    /// "en-US"
    pub language: String,
    /// What it takes on a disk
    pub bytes: u64,
}

type Visit<'a> = dyn FnMut(Entry) + 'a;
type Callback = extern "C" fn(*const RawEntry, *mut c_void) -> c_int;
type Open = unsafe extern "C" fn(*const c_char, c_int, *mut *mut c_void) -> c_int;
type Info = unsafe extern "C" fn(*mut c_void, *mut RawInfo) -> c_int;
type Property = unsafe extern "C" fn(*const c_void, c_int, *const c_char) -> *const c_char;
type Iterate =
    unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, Callback, *mut c_void) -> c_int;
type Free = unsafe extern "C" fn(*mut c_void);
type ErrorText = unsafe extern "C" fn(c_int) -> *const c_char;

unsafe extern "C" {
    fn dlopen(name: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

/// A function of the library as the type that the caller names
unsafe fn function<F: Copy>(library: *mut c_void, name: &CStr) -> Result<F, String> {
    let found = unsafe { dlsym(library, name.as_ptr()) };
    if found.is_null() {
        return Err(format!("wimlib has no {}", name.to_string_lossy()));
    }
    assert_eq!(size_of::<F>(), size_of::<*mut c_void>());
    Ok(unsafe { std::mem::transmute_copy(&found) })
}

fn as_filetime(time: &Time) -> u64 {
    u64::try_from(time.seconds * 10_000_000 + time.nanoseconds / 100 + FILETIME_OF_1970)
        .unwrap_or(0)
}

extern "C" fn visit_raw(entry: *const RawEntry, context: *mut c_void) -> c_int {
    let (entry, visit) = unsafe { (&*entry, &mut *context.cast::<&mut Visit>()) };
    let path = unsafe { CStr::from_ptr(entry.full_path) };
    visit(Entry {
        path: Path::new(OsStr::from_bytes(path.to_bytes())),
        attributes: entry.attributes,
        reparse_tag: entry.reparse_tag,
        created: as_filetime(&entry.created),
    });
    0
}

pub struct Wim {
    path: PathBuf,
    library: *mut c_void,
    opened: *mut c_void,
}

impl Wim {
    pub fn open(path: &Path) -> Result<Self, String> {
        let library = unsafe { dlopen(LIBRARY.as_ptr(), LOAD_NOW) };
        if library.is_null() {
            return Err("libwim.so.15 is not there (install wimlib)".into());
        }
        let mut wim = Self {
            path: path.to_path_buf(),
            library,
            opened: null_mut(),
        };
        let file = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let open: Open = unsafe { function(library, c"wimlib_open_wim")? };
        let code = unsafe { open(file.as_ptr(), 0, &raw mut wim.opened) };
        wim.check(code)?;
        Ok(wim)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn check(&self, code: c_int) -> Result<(), String> {
        if code == 0 {
            return Ok(());
        }
        let text: ErrorText = unsafe { function(self.library, c"wimlib_get_error_string")? };
        let text = unsafe { CStr::from_ptr(text(code)) };
        Err(format!(
            "{}: {}",
            self.path.display(),
            text.to_string_lossy()
        ))
    }

    fn property(&self, image: u32, name: &CStr) -> Result<String, String> {
        let property: Property = unsafe { function(self.library, c"wimlib_get_image_property")? };
        let text = unsafe { property(self.opened, image as c_int, name.as_ptr()) };
        if text.is_null() {
            return Ok(String::new());
        }
        let text = unsafe { CStr::from_ptr(text) };
        Ok(text.to_string_lossy().into_owned())
    }

    pub fn images(&self) -> Result<Vec<Image>, String> {
        let mut info = RawInfo {
            id: [0; 16],
            images: 0,
            rest: [0; 236],
        };
        let get: Info = unsafe { function(self.library, c"wimlib_get_wim_info")? };
        self.check(unsafe { get(self.opened, &mut info) })?;
        (1..=info.images)
            .map(|number| {
                let bytes =
                    |name| Ok::<u64, String>(self.property(number, name)?.parse().unwrap_or(0));
                Ok(Image {
                    number,
                    name: self.property(number, c"NAME")?,
                    edition: self.property(number, c"WINDOWS/EDITIONID")?,
                    language: self.property(number, c"WINDOWS/LANGUAGES/DEFAULT")?,
                    bytes: bytes(c"TOTALBYTES")?.saturating_sub(bytes(c"HARDLINKBYTES")?),
                })
            })
            .collect()
    }

    /// Shows `visit` every file and folder of an image.
    pub fn for_each(&self, image: u32, mut visit: &mut Visit) -> Result<(), String> {
        let iterate: Iterate = unsafe { function(self.library, c"wimlib_iterate_dir_tree")? };
        let context = (&raw mut visit).cast::<c_void>();
        self.check(unsafe {
            iterate(
                self.opened,
                image as c_int,
                c"/".as_ptr(),
                RECURSIVE,
                visit_raw,
                context,
            )
        })
    }
}

impl Drop for Wim {
    fn drop(&mut self) {
        if let Ok(free) = unsafe { function::<Free>(self.library, c"wimlib_free") } {
            unsafe { free(self.opened) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_counted_from_1601() {
        let time = Time {
            seconds: 1_711_956_413,
            nanoseconds: 511_220_400,
        };
        assert_eq!(as_filetime(&time), 133_564_300_135_112_204);
        assert_eq!(
            as_filetime(&Time {
                seconds: -20_000_000_000,
                nanoseconds: 0
            }),
            0
        );
    }
}
