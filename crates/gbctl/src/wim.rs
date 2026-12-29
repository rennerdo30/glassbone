//! The entries of a Windows image file, read with wimlib's library. It is loaded when it is needed, so that `gbctl` also builds
//! and runs where it is not installed; `wimapply`, which unpacks the image, comes with it.

use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const LIBRARY: &CStr = c"libwim.so.15";
const LOAD_NOW: c_int = 2; // RTLD_NOW
const RECURSIVE: c_int = 1; // WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE
const NO_IMAGE: c_int = 0;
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

/// What the image knows of one file or folder
pub struct Entry<'a> {
    /// From the top of the image, with `/`
    pub path: &'a Path,
    pub attributes: u32,
    /// As Windows counts: in units of 100 ns since 1601
    pub created: u64,
}

type Visit<'a> = dyn FnMut(Entry) + 'a;
type Callback = extern "C" fn(*const RawEntry, *mut c_void) -> c_int;
type Open = unsafe extern "C" fn(*const c_char, c_int, *mut *mut c_void) -> c_int;
type Resolve = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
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
        created: as_filetime(&entry.created),
    });
    0
}

/// Shows `visit` every file and folder of the image `index` (its number or its name) in the file `wim`.
pub fn for_each(wim: &Path, index: &str, visit: &mut Visit) -> Result<(), String> {
    let file = CString::new(wim.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let index = CString::new(index).map_err(|e| e.to_string())?;
    let library = unsafe { dlopen(LIBRARY.as_ptr(), LOAD_NOW) };
    if library.is_null() {
        return Err("libwim.so.15 is not there (install wimlib)".into());
    }
    let (open, resolve, iterate, free, text): (Open, Resolve, Iterate, Free, ErrorText) = unsafe {
        (
            function(library, c"wimlib_open_wim")?,
            function(library, c"wimlib_resolve_image")?,
            function(library, c"wimlib_iterate_dir_tree")?,
            function(library, c"wimlib_free")?,
            function(library, c"wimlib_get_error_string")?,
        )
    };
    let check = |code: c_int| {
        if code == 0 {
            return Ok(());
        }
        let text = unsafe { CStr::from_ptr(text(code)) };
        Err(format!("{}: {}", wim.display(), text.to_string_lossy()))
    };
    let mut opened = std::ptr::null_mut();
    check(unsafe { open(file.as_ptr(), 0, &mut opened) })?;
    let image = unsafe { resolve(opened, index.as_ptr()) };
    let result = if image == NO_IMAGE {
        Err(format!("{} has no image {index:?}", wim.display()))
    } else {
        let mut visit = visit;
        let context = (&raw mut visit).cast::<c_void>();
        check(unsafe { iterate(opened, image, c"/".as_ptr(), RECURSIVE, visit_raw, context) })
    };
    unsafe { free(opened) };
    result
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
