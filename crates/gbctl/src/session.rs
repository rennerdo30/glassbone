//! The start of Windows itself.
//!
//! The kernel starts one program, the session manager `smss.exe`. It starts everything else: `csrss.exe`, the services, the
//! sign-in and the desktop. `gbctl` waits for its end, so a service manager of Linux sees Windows as one service.

use crate::{display, drive, module};
use std::env;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
    fn geteuid() -> u32;
}

/// As the boot loader of Windows starts it
const COMMAND_LINE: &str = r"\SystemRoot\System32\smss.exe";

/// `gbexec` is installed next to `gbctl`.
fn loader() -> Result<PathBuf, String> {
    let own = env::current_exe().map_err(|e| format!("where is gbctl? {e}"))?;
    let loader = own.with_file_name("gbexec");
    if loader.is_file() {
        Ok(loader)
    } else {
        Err(format!("{} is missing", loader.display()))
    }
}

const OWNER: &str = "/sys/module/glassbone/parameters/owner";
const ACCOUNTS: &str = "/etc/passwd";

/// The number of a user of Linux, whose name or number this is
fn user_number(user: &str, accounts: &str) -> Option<u32> {
    user.parse().ok().or_else(|| {
        accounts.lines().find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some(user))
                .then(|| fields.nth(1)?.parse().ok())
                .flatten()
        })
    })
}

/// Programs that this user of Linux starts run as the one who is signed in to Windows. Without a name it is who called `sudo`.
pub fn set_owner(user: Option<&str>) -> Result<(), String> {
    let caller = env::var("SUDO_UID").ok();
    let Some(user) = user.or(caller.as_deref()) else {
        return Ok(());
    };
    let accounts = std::fs::read_to_string(ACCOUNTS).map_err(|e| format!("{ACCOUNTS}: {e}"))?;
    let number = user_number(user, &accounts).ok_or_else(|| format!("there is no user {user}"))?;
    std::fs::write(OWNER, number.to_string()).map_err(|e| format!("{OWNER}: {e}"))
}

/// Comes back when Windows has ended. `windows` is the folder that the kernel was started on.
pub fn run_session_manager(windows: &Path) -> Result<(), String> {
    let system32 = windows.join("System32");
    let mut command = Command::new(loader()?);
    command
        .arg(system32.join("smss.exe"))
        .current_dir(&system32)
        .env("GLASSBONE_TOKEN", "system")
        .env("GLASSBONE_BOOT_PROCESS", "1")
        .env("GLASSBONE_SESSION_ID", "0")
        .env("GLASSBONE_WIN_CMDLINE", COMMAND_LINE);
    // Windows does not go on without the one who started it.
    unsafe {
        command.pre_exec(|| {
            const PR_SET_PDEATHSIG: i32 = 1;
            const SIGKILL: u64 = 9;
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            Ok(())
        });
    }
    let status = command
        .status()
        .map_err(|e| format!("the session manager does not start: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the session manager ended: {status}"))
    }
}

/// Programs get a while to save what they have open, and services as well.
const TIME_TO_STOP: Duration = Duration::from_secs(90);
const STEP: Duration = Duration::from_millis(100);

/// Asks Windows to shut down, as its own program does, and waits for the end. Whoever is signed in may do that, as with the start
/// menu of Windows; the service does it as the system.
pub fn stop() -> Result<(), String> {
    if module::windows()? != Some(module::Windows::Running) {
        println!("Windows is not running");
        return Ok(());
    }
    let shutdown = drive::program("System32/shutdown.exe")?;
    let mut command = Command::new(loader()?);
    command
        .arg(&shutdown)
        .args(["/s", "/f", "/t", "0"])
        .env("GLASSBONE_QUIET", "1")
        .stdin(Stdio::null());
    let is_root = unsafe { geteuid() } == 0;
    if is_root {
        command
            .env("GLASSBONE_TOKEN", "system")
            .env("GLASSBONE_SESSION_ID", "1");
    }
    let status = command
        .status()
        .map_err(|e| format!("{} does not start: {e}", shutdown.display()))?;
    if !is_root && !status.success() {
        return Err(format!(
            "Windows does not shut down for this user ({status}). Try: sudo gbctl stop"
        ));
    }
    let until = Instant::now() + TIME_TO_STOP;
    while module::windows()? == Some(module::Windows::Running) {
        // A program that ended with an error may still have been heard: only time tells.
        if Instant::now() >= until {
            return Err(format!("Windows is still running ({status})"));
        }
        sleep(STEP);
    }
    Ok(())
}

/// The desktop of Windows in a window, for the menu of the Linux desktop. Starts Windows if it does not run yet: the service asks
/// for the rights that this takes.
pub fn open() -> Result<(), String> {
    const SERVICE: &str = "glassbone.service";
    if module::windows()? != Some(module::Windows::Running) {
        let status = Command::new("systemctl")
            .args(["start", SERVICE])
            .status()
            .map_err(|e| format!("systemctl does not start: {e}"))?;
        if !status.success() {
            return Err(format!("{SERVICE} does not start: {status}"));
        }
        display::wait_for_windows()?;
    }
    display::show(true, false, display::USUAL_FPS, "Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_have_names_and_numbers() {
        let accounts = "root:x:0:0::/root:/bin/bash\ntom:x:1000:1000:Tom:/home/tom:/bin/fish\n";
        assert_eq!(user_number("tom", accounts), Some(1000));
        assert_eq!(user_number("1001", accounts), Some(1001));
        assert_eq!(user_number("to", accounts), None);
    }
}
