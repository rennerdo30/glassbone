//! What is missing on drive C: before Windows sets itself up.
//!
//! `install.wim` has no files to start a computer from, and no list of what can be started (the BCD store). Usually the
//! installation program makes both with `bcdboot.exe` before the first start. Here Windows does it itself: its Setup runs the
//! programs that this key names before anything else.

use crate::drive;
use crate::registry::Registry;
use std::fs::File;

const STORE: &str = "EFI/Microsoft/Boot/BCD";
const KEYS: [&str; 2] = [
    r"\Registry\Machine\SYSTEM\Setup\FirstBoot",
    r"\Registry\Machine\SYSTEM\Setup\FirstBoot\PreSysprep",
];
const PROGRAM: &str = r"C:\Windows\System32\bcdboot.exe C:\Windows /s C: /f UEFI";

/// To be called when the registry is there and nothing of Windows runs yet
pub fn prepare(device: &File) -> Result<(), String> {
    if drive::has(STORE) {
        return Ok(());
    }
    let registry = Registry::new(device)?;
    for key in KEYS {
        let key = registry.open_or_create(key)?;
        registry.close(key)?;
    }
    registry.write_text(KEYS[1], "1", PROGRAM)
}
