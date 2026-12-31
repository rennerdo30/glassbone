//! Drive C: of Windows.
//!
//! The installation of Windows stays as it is. What programs change is kept in a folder of its own, and overlayfs of Linux shows
//! both as one. The kernel module only sees the result. In front of the installation is a third layer with the files of
//! Glassbone's display driver, which Windows wants to load like any other.

use crate::attributes;
use glassbone_display::{DisplayFile, image, vulkan_manifests};
use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const DRIVE: &str = "/run/glassbone/c";
const OWN_FILES: &str = "/run/glassbone/files";
/// Only for some installations, see [`forgets_its_files`]
const IMAGE: &str = "/run/glassbone/image";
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
    fn statfs(path: *const c_char, answer: *mut [u64; 15]) -> c_int;
}

/// overlayfs notes at each file that it copies which one it was, by a handle of the file system below. That of FUSE, which is also
/// a shared folder of a virtual machine or NTFS by ntfs-3g, only means something as long as the file system stays mounted. Later it
/// can be another file, and then overlayfs mixes them up. For an overlay below there are no such handles.
fn forgets_its_files(image: &Path) -> io::Result<bool> {
    const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
    let mut answer = [0; 15];
    if unsafe { statfs(c_path(image)?.as_ptr(), &mut answer) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(answer[0] == FUSE_SUPER_MAGIC)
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

/// The folders below the changes, the first one on top
fn lower_layers(image: &Path, between: bool) -> Result<String, String> {
    if between {
        return Ok(IMAGE.to_string());
    }
    Ok(format!("{OWN_FILES}:{}", escaped(image)?))
}

fn options(lower: &str, changes: &Path, work: &Path) -> Result<String, String> {
    // Without xino a folder is listed without a look at each file. redirect_dir: folders of the installation can be renamed.
    // With an index the changes would only ever fit these very layers, and one of them is made anew at each start.
    Ok(format!(
        "lowerdir={lower},upperdir={},workdir={},xino=off,redirect_dir=on,index=off",
        escaped(changes)?,
        escaped(work)?
    ))
}

/// The options of what is mounted at a folder, if anything is. Blanks and the like are octal numbers there.
fn mounted<'a>(mounts: &'a str, at: &str) -> Option<&'a str> {
    mounts
        .lines()
        .rev()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| fields.get(1) == Some(&at))
        .and_then(|fields| fields.get(3).copied())
}

/// Whether the drive that is there has the same installation and the same changes
fn is_same(mounts: &str, image: &Path, between: bool, changes: &Path) -> Result<bool, String> {
    let has = |at: &str, option: &str| {
        mounted(mounts, at)
            .is_some_and(|there| format!(",{there},").contains(&format!(",{option},")))
    };
    Ok(has(
        DRIVE,
        &format!("lowerdir={}", lower_layers(image, between)?),
    ) && has(DRIVE, &format!("upperdir={}", escaped(changes)?))
        && (!between || has(IMAGE, &format!("lowerdir={}", lower_layers(image, false)?))))
}

fn mount_overlay(at: &Path, options: &str) -> Result<(), String> {
    const MS_RDONLY: c_ulong = 1;
    let kind = c"overlay";
    let flags = if options.contains("upperdir=") {
        0
    } else {
        MS_RDONLY
    };
    let target = c_path(at).map_err(say("mount at", at))?;
    let text = CString::new(options).map_err(|e| format!("{options}: {e}"))?;
    let rc = unsafe {
        mount(
            kind.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            text.as_ptr().cast(),
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(format!(
            "cannot put {} together ({options}): {e}",
            at.display()
        ));
    }
    Ok(())
}

fn write_own_files(image_root: &Path, windows: &Path) -> Result<(), String> {
    // Without those of an earlier start: a driver that is gone would still be found.
    match fs::remove_dir_all(OWN_FILES) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(say("empty", Path::new(OWN_FILES))(e));
        }
        _ => {}
    }
    let write = |folder: &str, name: &str, bytes: &[u8]| {
        let there = spelled_path(windows, folder);
        let below = there
            .strip_prefix(image_root)
            .map_err(|e| format!("{}: {e}", there.display()))?;
        let own = Path::new(OWN_FILES).join(below);
        fs::create_dir_all(&own).map_err(say("make", &own))?;
        let path = own.join(name);
        fs::write(&path, bytes).map_err(say("write", &path))
    };
    for file in DisplayFile::ALL {
        for folder in file.folders() {
            write(folder, file.name(), &image(file))?;
        }
    }
    for (folder, name, text) in vulkan_manifests() {
        write(folder, &name, text.as_bytes())?;
    }
    for (name, path) in direct3d_drivers() {
        // Those for 32-bit programs have it in their names.
        let folder = match name.ends_with("_32.dll") {
            true => "SysWOW64",
            false => "System32",
        };
        write(folder, &name, &fs::read(&path).map_err(say("read", &path))?)?;
    }
    Ok(())
}

/// The drivers for Direct3D 11 and 12 on Vulkan, in a folder beside this program or where a package puts them
fn direct3d_drivers() -> Vec<(String, PathBuf)> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("direct3d")));
    let folders = beside
        .into_iter()
        .chain([PathBuf::from("/usr/lib/glassbone/direct3d")]);
    let Some(entries) = folders
        .filter_map(|folder| fs::read_dir(folder).ok())
        .next()
    else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        .filter(|(name, _)| name.ends_with(".dll"))
        .collect()
}

pub fn unmount() -> Result<(), String> {
    for at in [DRIVE, IMAGE] {
        let target = CString::new(at).expect("no zero in it");
        while fs::read_to_string(MOUNTS).is_ok_and(|mounts| mounted(&mounts, at).is_some()) {
            if unsafe { umount2(target.as_ptr(), MNT_DETACH) } != 0 {
                return Err(say("unmount", Path::new(at))(io::Error::last_os_error()));
            }
        }
    }
    Ok(())
}

/// How much fits into a folder still
pub fn free_room(folder: &Path) -> Result<u64, String> {
    const BLOCK_SIZE: usize = 1;
    const FREE_BLOCKS: usize = 4;
    let mut answer = [0; 15];
    let path = c_path(folder).map_err(say("look at", folder))?;
    if unsafe { statfs(path.as_ptr(), &mut answer) } != 0 {
        return Err(say("look at", folder)(io::Error::last_os_error()));
    }
    Ok(answer[BLOCK_SIZE] * answer[FREE_BLOCKS])
}

/// Whether drive C: has this file
pub fn has(path: &str) -> bool {
    spelled_path(Path::new(DRIVE), path).is_file()
}

/// A program of Windows on drive C:, by its path below the Windows folder
pub fn program(path: &str) -> Result<PathBuf, String> {
    let program = spelled_path(&spelled(Path::new(DRIVE), "Windows"), path);
    if program.is_file() {
        Ok(program)
    } else {
        Err(format!("{} is missing", program.display()))
    }
}

/// Where drive C: keeps what Windows writes: the folder that somebody named, or that of the drive that is there already
pub fn changes_folder(named: Option<&Path>) -> PathBuf {
    let mounts = fs::read_to_string(MOUNTS).unwrap_or_default();
    named
        .map(Path::to_path_buf)
        .or_else(|| upper_folder(&mounts))
        .unwrap_or_else(|| CHANGES.into())
}

fn upper_folder(mounts: &str) -> Option<PathBuf> {
    mounted(mounts, DRIVE)?
        .split(',')
        .find_map(|option| option.strip_prefix("upperdir="))
        .map(PathBuf::from)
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
    for folder in [changes, &work, drive, Path::new(IMAGE)] {
        fs::create_dir_all(folder).map_err(say("make", folder))?;
    }
    let changes = changes.canonicalize().map_err(say("open", changes))?;
    let result = drive.join(name);

    let between = forgets_its_files(image_root).map_err(say("look at", image_root))?;
    let mounts = fs::read_to_string(MOUNTS).map_err(say("read", Path::new(MOUNTS)))?;
    if is_same(&mounts, image_root, between, &changes)? {
        return Ok(result);
    }
    unmount()?;
    write_own_files(image_root, &windows)?;
    attributes::mark_folders_once(&changes).map_err(say("read the attributes below", &changes))?;

    if between {
        let layers = lower_layers(image_root, false)?;
        mount_overlay(Path::new(IMAGE), &format!("lowerdir={layers},xino=off"))?;
    }
    let lower = lower_layers(image_root, between)?;
    mount_overlay(drive, &options(&lower, &changes, &work)?)?;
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

/// What Windows calls a file of Linux: on drive C:, or on Z:, which shows all of Linux
pub fn windows_name(path: &Path) -> Option<String> {
    let (letter, rest) = match path.strip_prefix(DRIVE) {
        Ok(rest) => ('C', rest),
        Err(_) => ('Z', path.strip_prefix("/").ok()?),
    };
    let rest = rest.to_str()?.replace('/', "\\");
    Some(format!("{letter}:\\{rest}"))
}

/// The entry of a folder that Windows means: large and small letters are the same there.
fn entry(folder: &Path, name: &str) -> PathBuf {
    let exact = folder.join(name);
    if exact.symlink_metadata().is_ok() {
        return exact;
    }
    let small = name.to_lowercase();
    let mut entries = fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .find(|e| e.file_name().to_string_lossy().to_lowercase() == small)
        .map_or(exact, |e| e.path())
}

/// Where a file of Windows is in Linux. Other drives are only known to Windows.
pub fn linux_path(name: &str) -> Option<PathBuf> {
    let name = name.strip_prefix(r"\\?\").unwrap_or(name);
    let (drive, rest) = name.split_once(':')?;
    let root = match drive {
        "C" | "c" => DRIVE,
        "Z" | "z" => "/",
        _ => return None,
    };
    let parts = rest.split('\\').filter(|part| !part.is_empty());
    Some(parts.fold(PathBuf::from(root), |folder, part| entry(&folder, part)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_have_a_name_in_windows_and_a_path_in_linux() {
        for (path, name) in [
            ("/run/glassbone/c/Users/a b", r"C:\Users\a b"),
            ("/home/tom/x", r"Z:\home\tom\x"),
            ("/", "Z:\\"),
        ] {
            assert_eq!(windows_name(Path::new(path)).as_deref(), Some(name));
            assert_eq!(linux_path(name), Some(PathBuf::from(path)));
        }
        assert_eq!(windows_name(Path::new("x")), None);
        assert_eq!(linux_path(r"D:\x"), None);
        assert_eq!(linux_path(r"\\?\z:\PROC\Self\"), Some("/proc/self".into()));
    }

    #[test]
    fn a_drive_says_where_its_changes_are() {
        let mounts = "tmpfs /run tmpfs rw 0 0\n\
                      overlay /run/glassbone/c overlay rw,lowerdir=/a:/b,upperdir=/home/tom/c,workdir=/w 0 0\n";
        assert_eq!(upper_folder(mounts), Some("/home/tom/c".into()));
        assert_eq!(upper_folder("tmpfs /run tmpfs rw 0 0"), None);
    }

    #[test]
    fn layers_with_special_characters_stay_apart() {
        let all = options(
            &lower_layers(Path::new("/srv/win: 11"), false).unwrap(),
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
    fn a_layer_in_between_belongs_to_one_installation() {
        let mounts = "overlay /run/glassbone/image overlay ro,lowerdir=/run/glassbone/files:/srv/w,xino=off 0 0\n\
                      overlay /run/glassbone/c overlay rw,lowerdir=/run/glassbone/image,upperdir=/c,workdir=/c.work 0 0\n";
        let same = |image: &str, between: bool| {
            is_same(mounts, Path::new(image), between, Path::new("/c")).unwrap()
        };
        assert!(same("/srv/w", true));
        assert!(!same("/srv/x", true));
        assert!(!same("/srv/w", false));
    }

    #[test]
    fn the_last_mount_counts() {
        let mounts = "overlay /run/glassbone/c overlay rw,lowerdir=/a,upperdir=/b 0 0\n\
                      tmpfs /tmp tmpfs rw 0 0\n\
                      overlay /run/glassbone/c overlay rw,relatime,lowerdir=/run/glassbone/files:/srv/w,upperdir=/c,workdir=/c.work 0 0\n";
        let same = |image: &str, changes: &str| {
            is_same(mounts, Path::new(image), false, Path::new(changes)).unwrap()
        };
        assert!(same("/srv/w", "/c"));
        assert!(!same("/srv", "/c"));
        assert!(!same("/srv/w", "/c.work"));
        assert_eq!(mounted("tmpfs /tmp tmpfs rw 0 0\n", DRIVE), None);
    }
}
