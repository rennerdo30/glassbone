//! The kernel module, as Linux sees it.
//!
//! Windows runs once in a loaded module, like on a computer that was switched on. For a restart the module is loaded anew.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const NAME: &str = "glassbone";
/// The module of Linux that ours uses: the names of computers for Windows' drivers
const NEEDS: &str = "dns_resolver";
const FILE: &str = "glassbone.ko";
const RELEASE: &str = "/proc/sys/kernel/osrelease";
/// See `kernel/nt_shutdown.c`
const WINDOWS: &str = "/sys/module/glassbone/parameters/windows";

/// The programs of Windows have been told to end, but one may still write something to the disk.
const TIME_TO_END: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_millis(50);

/// What Windows does in the module
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Windows {
    NotStarted,
    Running,
    Ended,
    /// It ended and is to be started again.
    Restarts,
}

fn meaning(word: &str) -> Option<Windows> {
    match word.trim() {
        "not started" => Some(Windows::NotStarted),
        "running" => Some(Windows::Running),
        "ended" => Some(Windows::Ended),
        "restart" => Some(Windows::Restarts),
        _ => None,
    }
}

/// Nothing if the module is not loaded
pub fn windows() -> Result<Option<Windows>, String> {
    match fs::read_to_string(WINDOWS) {
        Ok(word) => meaning(&word)
            .map(Some)
            .ok_or_else(|| format!("{WINDOWS}: '{}' means nothing here", word.trim())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{WINDOWS}: {e}")),
    }
}

/// Where the installer puts the module when `/lib/modules` cannot be written, and next to `gbctl` for tests
fn own_places(gbctl: &Path, release: &str) -> Vec<PathBuf> {
    let mut places = vec![gbctl.with_file_name(FILE)];
    if let Some(prefix) = gbctl.parent().and_then(Path::parent) {
        places.push(prefix.join("lib").join(NAME).join(release).join(FILE));
    }
    places
}

fn load() -> Result<(), String> {
    let gbctl = env::current_exe().map_err(|e| format!("where is gbctl? {e}"))?;
    let release = fs::read_to_string(RELEASE).map_err(|e| format!("{RELEASE}: {e}"))?;
    let mut command = match own_places(&gbctl, release.trim())
        .into_iter()
        .find(|place| place.is_file())
    {
        Some(file) => {
            // `insmod` does not look for what a module needs. Whatever is missing, it says itself.
            let _ = Command::new("modprobe")
                .args(["-q", NEEDS])
                .stdin(Stdio::null())
                .status();
            let mut command = Command::new("insmod");
            command.arg(file);
            command
        }
        None => {
            let mut command = Command::new("modprobe");
            command.arg(NAME);
            command
        }
    };
    let status = command
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("the kernel module cannot be loaded: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the kernel module cannot be loaded: {status}"))
    }
}

/// Waits until nobody uses the module any more.
fn unload() -> Result<(), String> {
    let until = Instant::now() + TIME_TO_END;
    loop {
        let out = Command::new("rmmod")
            .arg(NAME)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("the kernel module cannot be unloaded: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(format!(
                "the kernel module is still in use: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        sleep(STEP);
    }
}

/// Afterwards the module is loaded and Windows has not run in it.
pub fn make_new() -> Result<(), String> {
    match windows()? {
        Some(Windows::NotStarted) => return Ok(()),
        Some(Windows::Running) => return Err("Windows is running already".into()),
        Some(Windows::Ended | Windows::Restarts) => unload()?,
        None => {}
    }
    load()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_says_what_windows_does() {
        assert_eq!(meaning("not started\n"), Some(Windows::NotStarted));
        assert_eq!(meaning("restart\n"), Some(Windows::Restarts));
        assert_eq!(meaning("something\n"), None);
    }

    #[test]
    fn the_module_is_next_to_gbctl_or_below_its_prefix() {
        let places = own_places(Path::new("/usr/local/bin/gbctl"), "7.3.11-arch1-2");
        assert_eq!(places[0], Path::new("/usr/local/bin/glassbone.ko"));
        assert_eq!(
            places[1],
            Path::new("/usr/local/lib/glassbone/7.3.11-arch1-2/glassbone.ko")
        );
    }
}
