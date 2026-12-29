//! The attributes of the files in a Windows image: hidden, system, read-only.
//!
//! `wimapply` leaves them out on Linux. The image knows them, and here they are stored where the kernel looks for those of every
//! other file (`nt_file_attrs.c`): in the file itself. Nearly all files have the usual attributes ("archive", a folder none) and
//! stay as they are. The folders of the others get a mark, so that the kernel does not have to ask for each file.
//!
//! The time at which a file was made is lost as well. Only the catalogs get it back, the lists of signatures: Windows has a
//! database of them with these times, and reads thousands of files again when one is another. That takes minutes.

use crate::drive::c_path;
use crate::links;
use crate::wim::{Entry, Wim};
use std::ffi::{CString, c_char, c_int, c_void};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const ATTRIBUTES: &str = "user.glassbone.attrs";
const REPARSE: &str = "user.glassbone.reparse";
const MARK: &str = "user.glassbone.unusual";
/// Of the folder with all changes: the folders below have their marks.
const MARKED: &str = "user.glassbone.marked";

/// The catalogs are below this folder of the image.
const CATALOGS: &str = "/Windows/System32/CatRoot";

const READ_ONLY: u32 = 0x0001;
const HIDDEN: u32 = 0x0002;
const SYSTEM: u32 = 0x0004;
const FOLDER: u32 = 0x0010;
const ARCHIVE: u32 = 0x0020;
const NORMAL: u32 = 0x0080;
const NOT_INDEXED: u32 = 0x2000;
/// What a file on Linux can have; the rest says how Windows stored the data
const KEPT: u32 = READ_ONLY | HIDDEN | SYSTEM | ARCHIVE | NORMAL | NOT_INDEXED;

unsafe extern "C" {
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: c_int,
    ) -> c_int;
    fn lgetxattr(
        path: *const c_char,
        name: *const c_char,
        value: *mut c_void,
        size: usize,
    ) -> isize;
}

/// What the file has to say about itself, if anything
fn unusual(attributes: u32) -> Option<u32> {
    let kept = attributes & KEPT;
    let usual = if attributes & FOLDER != 0 { 0 } else { ARCHIVE };
    (kept != usual && kept != 0).then_some(kept)
}

/// What has to be stored with a file: its attributes, and when it was made; 0 stands for what Linux says
fn remembered(entry: &Entry) -> Option<(u32, u64)> {
    let attributes = unusual(entry.attributes).unwrap_or(0);
    let is_catalog = entry.attributes & FOLDER == 0 && entry.path.starts_with(CATALOGS);
    let created = if is_catalog { entry.created } else { 0 };
    (attributes != 0 || created != 0).then_some((attributes, created))
}

fn store(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let c_path = c_path(path)?;
    let c_name = CString::new(name)?;
    let rc = unsafe {
        setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn has(path: &Path, name: &str) -> io::Result<bool> {
    let c_path = c_path(path)?;
    let c_name = CString::new(name)?;
    Ok(unsafe { lgetxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) } >= 0)
}

/// Before there were marks for all folders, the kernel asked every file outside of the image.
pub fn mark_folders_once(root: &Path) -> io::Result<()> {
    if has(root, MARKED)? {
        return Ok(());
    }
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let mut unusual = false;
        for entry in fs::read_dir(&folder)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if !kind.is_dir() && !kind.is_file() {
                continue;
            }
            let path = entry.path();
            unusual |= has(&path, ATTRIBUTES)? || has(&path, REPARSE)?;
            if kind.is_dir() {
                folders.push(path);
            }
        }
        if unusual {
            store(&folder, MARK, b"1")?;
        }
    }
    store(root, MARKED, b"1")
}

/// `struct gb_file_dos` of the kernel
fn stored_form(attributes: u32, created: u64) -> [u8; 16] {
    let mut form = [0; 16];
    form[..4].copy_from_slice(&attributes.to_le_bytes());
    form[8..].copy_from_slice(&created.to_le_bytes());
    form
}

/// Gives the files below `root` the attributes they have in the image; how many are unusual.
pub fn apply(wim: &Wim, image: u32, root: &Path) -> Result<usize, String> {
    let mut list: Vec<(PathBuf, u32, u64)> = Vec::new();
    let mut linked: Vec<(PathBuf, u32, bool)> = Vec::new();
    wim.for_each(image, &mut |entry| {
        if links::is_link(entry.reparse_tag) {
            let is_folder = entry.attributes & FOLDER != 0;
            linked.push((entry.path.to_path_buf(), entry.reparse_tag, is_folder));
        }
        if let Some((attributes, created)) = remembered(&entry) {
            list.push((entry.path.to_path_buf(), attributes, created));
        }
    })?;
    let below_root = |name: &Path| root.join(name.strip_prefix("/").unwrap_or(name));
    for (name, tag, is_folder) in &linked {
        let path = below_root(name);
        let say = |e: io::Error| format!("{}: {e}", path.display());
        if !path.is_symlink() {
            continue;
        }
        if let Some(data) = links::replace(&path, *tag, *is_folder).map_err(say)? {
            store(&path, REPARSE, &data).map_err(say)?;
            if let Some(folder) = path.parent() {
                store(folder, MARK, b"1").map_err(say)?;
            }
        }
    }
    let mut done = 0;
    for (name, attributes, created) in &list {
        let path = below_root(name);
        // Links have no attributes of their own on Linux; a file can be missing by choice.
        if path.is_symlink() || !path.exists() {
            continue;
        }
        let say = |e: io::Error| format!("{}: {e}", path.display());
        store(&path, ATTRIBUTES, &stored_form(*attributes, *created)).map_err(say)?;
        if let Some(folder) = path.parent() {
            store(folder, MARK, b"1").map_err(say)?;
        }
        done += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(path: &str, attributes: u32) -> Option<(u32, u64)> {
        remembered(&Entry {
            path: Path::new(path),
            attributes,
            reparse_tag: 0,
            created: 77,
        })
    }

    #[test]
    fn only_unusual_files_are_stored() {
        let desktop = "/Users/Public/Desktop/desktop.ini";
        let kept = HIDDEN | SYSTEM | ARCHIVE;
        assert_eq!(stored(desktop, 0x26), Some((kept, 0)));
        let hidden_folder = Some((READ_ONLY | HIDDEN, 0));
        assert_eq!(stored("/Users/Default", 0x13), hidden_folder);
        assert_eq!(stored("/Windows/a.dll", 0x20), None);
        assert_eq!(stored("/Windows/Fonts", 0x10), None);
    }

    #[test]
    fn catalogs_keep_their_time() {
        assert_eq!(
            stored("/Windows/System32/CatRoot/{F7}/a.cat", 0x20),
            Some((0, 77))
        );
        assert_eq!(stored("/Windows/System32/CatRoot/{F7}", 0x10), None);
        assert_eq!(stored("/Windows/System32/catroot2/a.log", 0x20), None);
    }

    #[test]
    fn how_the_data_is_stored_does_not_matter() {
        assert_eq!(unusual(0x820), None, "a compressed file");
        assert_eq!(unusual(0x10), None, "a folder");
        assert_eq!(unusual(0x80), Some(NORMAL), "a file without any attribute");
        assert_eq!(unusual(0x2416), Some(NOT_INDEXED | SYSTEM | HIDDEN));
    }

    #[test]
    fn the_kernel_reads_sixteen_bytes() {
        let form = stored_form(0x26, 0x0102);
        assert_eq!(form[..8], [0x26, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(form[8..], [2, 1, 0, 0, 0, 0, 0, 0]);
    }
}
