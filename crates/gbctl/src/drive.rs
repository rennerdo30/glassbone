//! Drive C: of Windows.
//!
//! The installation of Windows stays as it is. What programs change is kept in a folder of its own, and overlayfs of Linux shows
//! both as one. The kernel module only sees the result. In front of the installation is a third layer with the files of
//! Glassbone's display driver, which Windows wants to load like any other.

use crate::attributes;
use glassbone_display::{DisplayFile, image};
use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const DRIVE: &str = "/run/glassbone/c";
const OWN_FILES: &str = "/run/glassbone/files";
const CHANGES: &str = "/var/lib/glassbone/changes";
/// `overlayfs` needs an empty folder next to the changes for its work.
const WORK_SUFFIX: &str = ".work";
const MOUNTS: &str = "/proc/self/mounts";
const MNT_DETACH: c_int = 2;

/// Folders that Setup makes when Windows is installed, and that services expect
const FOLDERS: [&str; 8] = [
    "Temp",
    "Logs",
    "Registration",
    "ServiceProfiles",
    "System32/Microsoft/Protect",
    "System32/winevt/Logs",
    "System32/LogFiles",
    "System32/config/systemprofile",
];

unsafe extern "C" {
    fn mount(
        source: *const c_char,
        target: *const c_char,
        kind: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
}

fn say<'a>(what: &'a str, path: &'a Path) -> impl Fn(io::Error) -> String + 'a {
    move |e| format!("{what} {}: {e}", path.display())
}

/// A name in a folder, spelled as it is there. Windows does not care about upper and lower case.
fn spelled(folder: &Path, name: &str) -> PathBuf {
    let exact = folder.join(name);
    if exact.exists() {
        return exact;
    }
    let found = fs::read_dir(folder).ok().and_then(|entries| {
        entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .find(|entry| {
                entry
                    .to_str()
                    .is_some_and(|entry| entry.eq_ignore_ascii_case(name))
            })
    });
    found.map_or(exact, |name| folder.join(name))
}

fn spelled_path(folder: &Path, path: &str) -> PathBuf {
    path.split('/')
        .fold(folder.to_path_buf(), |at, name| spelled(&at, name))
}

/// In the options of a mount, commas separate them and colons the layers.
fn escaped(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{} is no UTF-8", path.display()))?;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | ':' | ',') {
            out.push('\\');
        }
        out.push(c);
    }
    Ok(out)
}

fn options(image: &Path, changes: &Path, work: &Path) -> Result<String, String> {
    // Without xino a folder is listed without a look at each file. redirect_dir: folders of the installation can be renamed.
    // With an index the changes would only ever fit these very layers, and one of them is made anew at each start.
    Ok(format!(
        "lowerdir={}:{},upperdir={},workdir={},xino=off,redirect_dir=on,index=off",
        escaped(Path::new(OWN_FILES))?,
        escaped(image)?,
        escaped(changes)?,
        escaped(work)?
    ))
}

/// The options of what is mounted at the drive, if anything is. Blanks and the like are octal numbers there.
fn mounted(mounts: &str) -> Option<&str> {
    mounts
        .lines()
        .rev()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| fields.get(1) == Some(&DRIVE))
        .and_then(|fields| fields.get(3).copied())
}

/// Whether the drive that is there has the same installation and the same changes
fn is_same(there: &str, image: &Path, changes: &Path) -> Result<bool, String> {
    let layers = format!(",lowerdir={OWN_FILES}:{},", escaped(image)?);
    let upper = format!(",upperdir={},", escaped(changes)?);
    let there = format!(",{there},");
    Ok(there.contains(&layers) && there.contains(&upper))
}

fn write_own_files(image_root: &Path, windows: &Path) -> Result<(), String> {
    for file in DisplayFile::ALL {
        for folder in file.folders() {
            let there = spelled_path(windows, folder);
            let below = there
                .strip_prefix(image_root)
                .map_err(|e| format!("{}: {e}", there.display()))?;
            let own = Path::new(OWN_FILES).join(below);
            fs::create_dir_all(&own).map_err(say("make", &own))?;
            let path = own.join(file.name());
            fs::write(&path, image(file)).map_err(say("write", &path))?;
        }
    }
    Ok(())
}

pub fn unmount() -> Result<(), String> {
    let target = CString::new(DRIVE).expect("no zero in it");
    while fs::read_to_string(MOUNTS).is_ok_and(|mounts| mounted(&mounts).is_some()) {
        if unsafe { umount2(target.as_ptr(), MNT_DETACH) } != 0 {
            return Err(say("unmount", Path::new(DRIVE))(io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Puts drive C: together. `windows` is the Windows folder of the installation; the answer is the one to boot on.
pub fn put_together(windows: &Path, changes: Option<&Path>) -> Result<PathBuf, String> {
    let windows = windows
        .canonicalize()
        .map_err(say("no Windows folder at", windows))?;
    if windows.starts_with(DRIVE) {
        return Ok(windows);
    }
    let (Some(image_root), Some(name)) = (windows.parent(), windows.file_name()) else {
        return Err(format!("{} is no Windows folder", windows.display()));
    };
    let changes = changes.unwrap_or(Path::new(CHANGES));
    let mut work = changes.as_os_str().to_owned();
    work.push(WORK_SUFFIX);
    let work = PathBuf::from(work);
    let drive = Path::new(DRIVE);
    for folder in [changes, &work, drive] {
        fs::create_dir_all(folder).map_err(say("make", folder))?;
    }
    let changes = changes.canonicalize().map_err(say("open", changes))?;
    let result = drive.join(name);

    let mounts = fs::read_to_string(MOUNTS).map_err(say("read", Path::new(MOUNTS)))?;
    if let Some(there) = mounted(&mounts) {
        if is_same(there, image_root, &changes)? {
            return Ok(result);
        }
        unmount()?;
    }
    write_own_files(image_root, &windows)?;
    attributes::mark_folders_once(&changes).map_err(say("read the attributes below", &changes))?;

    let kind = c"overlay";
    let target = CString::new(DRIVE).expect("no zero in it");
    let options = CString::new(options(image_root, &changes, &work)?)
        .map_err(|e| format!("{}: {e}", changes.display()))?;
    let rc = unsafe {
        mount(
            kind.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            0,
            options.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "cannot put drive C: together from {} and {}: {}",
            image_root.display(),
            changes.display(),
            io::Error::last_os_error()
        ));
    }
    for folder in FOLDERS {
        let path = spelled_path(&result, folder);
        fs::create_dir_all(&path).map_err(say("make", &path))?;
    }
    Ok(result)
}

/// Bytes of a path for functions of C
pub(crate) fn c_path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_with_special_characters_stay_apart() {
        let all = options(
            Path::new("/srv/win: 11"),
            Path::new("/home/a,b/c"),
            Path::new("/home/a,b/c.work"),
        )
        .unwrap();
        assert!(
            all.starts_with(r"lowerdir=/run/glassbone/files:/srv/win\: 11,upperdir=/home/a\,b/c,")
        );
        assert!(all.contains(r",workdir=/home/a\,b/c.work,"));
    }

    #[test]
    fn the_last_mount_counts() {
        let mounts = "overlay /run/glassbone/c overlay rw,lowerdir=/a,upperdir=/b 0 0\n\
                      tmpfs /tmp tmpfs rw 0 0\n\
                      overlay /run/glassbone/c overlay rw,relatime,lowerdir=/run/glassbone/files:/srv/w,upperdir=/c,workdir=/c.work 0 0\n";
        let there = mounted(mounts).unwrap();
        assert!(is_same(there, Path::new("/srv/w"), Path::new("/c")).unwrap());
        assert!(!is_same(there, Path::new("/srv"), Path::new("/c")).unwrap());
        assert!(!is_same(there, Path::new("/srv/w"), Path::new("/c.work")).unwrap());
        assert_eq!(mounted("tmpfs /tmp tmpfs rw 0 0\n"), None);
    }
}
