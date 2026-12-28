//! The attributes of the files in a Windows image: hidden, system, read-only.
//!
//! `wimapply` leaves them out on Linux. The image knows them, `wimdir --detailed` lists them, and here they are stored where
//! the kernel looks for those of every other file (`nt_file.c`): in the file itself. Nearly all files have the usual
//! attributes ("archive", a folder none) and stay as they are. The folders of the others get a mark, so that the kernel does
//! not have to ask for each file.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io::{self, BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};

const ATTRIBUTES: &str = "user.glassbone.attrs";
const MARK: &str = "user.glassbone.unusual";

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
}

/// What the file has to say about itself, if anything
fn unusual(attributes: u32) -> Option<u32> {
    let kept = attributes & KEPT;
    let usual = if attributes & FOLDER != 0 { 0 } else { ARCHIVE };
    (kept != usual && kept != 0).then_some(kept)
}

/// The files of a `wimdir --detailed` list whose attributes are not the usual ones
fn read_list(list: impl BufRead) -> io::Result<Vec<(String, u32)>> {
    let mut found = Vec::new();
    let mut path = String::new();
    for line in list.lines() {
        let line = line?;
        let Some((what, value)) = line.split_once(" = ") else {
            continue;
        };
        match what.trim_end() {
            "Full Path" => path = value.trim_matches('"').to_string(),
            "Attributes" => {
                let bits = value.trim().trim_start_matches("0x");
                let bits = u32::from_str_radix(bits, 16).map_err(io::Error::other)?;
                if let Some(kept) = unusual(bits) {
                    found.push((path.clone(), kept));
                }
            }
            _ => {}
        }
    }
    Ok(found)
}

fn store(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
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

/// `struct gb_file_dos` of the kernel: the attributes, and no time of creation
fn stored_form(attributes: u32) -> [u8; 16] {
    let mut form = [0; 16];
    form[..4].copy_from_slice(&attributes.to_le_bytes());
    form
}

/// Gives the files below `root` the attributes they have in the image; how many are unusual.
pub fn apply(wim: &Path, index: &str, root: &Path) -> Result<usize, String> {
    let mut child = Command::new("wimdir")
        .arg(wim)
        .arg(index)
        .arg("--detailed")
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run wimdir (install wimlib): {e}"))?;
    let output = child.stdout.take().ok_or("wimdir has no output")?;
    let list = read_list(BufReader::new(output)).map_err(|e| format!("wimdir: {e}"))?;
    let status = child.wait().map_err(|e| format!("wimdir: {e}"))?;
    if !status.success() {
        return Err(format!("wimdir exited with {status}"));
    }
    let mut done = 0;
    for (name, attributes) in &list {
        let path = root.join(name.trim_start_matches('/'));
        // Links have no attributes of their own on Linux; a file can be missing by choice.
        if path.is_symlink() || !path.exists() {
            continue;
        }
        let say = |e: io::Error| format!("{}: {e}", path.display());
        store(&path, ATTRIBUTES, &stored_form(*attributes)).map_err(say)?;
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

    const LIST: &str = r#"----------------------------------------------------------------------------
Full Path           = "/Users/Public/Desktop/desktop.ini"
Short Name          = ""
Attributes          = 0x00000026
    FILE_ATTRIBUTE_HIDDEN is set
Creation Time       = Mon Apr 01 07:26:11 2024 UTC
----------------------------------------------------------------------------
Full Path           = "/Users/Default"
Attributes          = 0x00000013
----------------------------------------------------------------------------
Full Path           = "/Windows/a = b.dll"
Attributes          = 0x00000020
----------------------------------------------------------------------------
Full Path           = "/Windows/Fonts"
Attributes          = 0x00000010
"#;

    #[test]
    fn only_unusual_files_are_found() {
        let found = read_list(LIST.as_bytes()).unwrap();
        let expected = [
            (
                "/Users/Public/Desktop/desktop.ini",
                HIDDEN | SYSTEM | ARCHIVE,
            ),
            ("/Users/Default", READ_ONLY | HIDDEN),
        ];
        let expected: Vec<_> = expected.map(|(p, a)| (p.to_string(), a)).into();
        assert_eq!(found, expected);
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
        assert_eq!(stored_form(0x26)[..4], [0x26, 0, 0, 0]);
        assert_eq!(stored_form(0x26)[4..], [0; 12]);
    }
}
