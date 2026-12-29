// SPDX-License-Identifier: GPL-2.0-only
//! Construct the process parameter blocks before ntdll starts. Only values
//! travel between processes. All string pointers refer to the child's memory.

/// `CurrentDirectory`, `DllPath`, `ImagePathName`, `CommandLine`, `WindowTitle`, `DesktopInfo`, `ShellInfo`
pub const STRINGS64: [usize; 7] = [0x38, 0x50, 0x60, 0x70, 0xb0, 0xc0, 0xd0];
const STRINGS32: [usize; 7] = [0x24, 0x30, 0x38, 0x40, 0x70, 0x78, 0x80];
pub const RUNTIME_DATA64: usize = 0xe0;
/// How much of `RTL_USER_PROCESS_PARAMETERS` says how a program starts, up to `RuntimeData`
/// What only makes sense for programs of Linux. The rest of the variables goes to Windows programs, too: `NAME=value gbexec ...`
const LINUX_ONLY: [&str; 22] = [
    "_",
    "path",
    "home",
    "pwd",
    "oldpwd",
    "shell",
    "shlvl",
    "user",
    "logname",
    "mail",
    "term",
    "colorterm",
    "terminfo",
    "ls_colors",
    "lang",
    "language",
    "display",
    "manpath",
    "infopath",
    "windowid",
    "journal_stream",
    "invocation_id",
];
const LINUX_ONLY_PREFIXES: [&str; 9] = [
    "glassbone_",
    "lc_",
    "xdg_",
    "dbus_",
    "wayland_",
    "systemd_",
    "memory_pressure_",
    "ssh_",
    "sudo_",
];

fn is_for_windows(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.is_empty()
        && !LINUX_ONLY.contains(&name.as_str())
        && !LINUX_ONLY_PREFIXES
            .iter()
            .any(|start| name.starts_with(start))
}

/// The environment of a Windows program with the variables of Linux that it does not have yet. Both are blocks of UTF-16 with a
/// zero behind each entry and one more at the end; Windows wants the entries sorted without regard to upper and lower case.
pub fn merge_environment(own: &[u16], linux: impl Iterator<Item = (String, String)>) -> Vec<u16> {
    let name_of = |entry: &str| -> String {
        let end = entry.char_indices().skip(1).find(|(_, c)| *c == '=');
        entry[..end.map_or(entry.len(), |(at, _)| at)].to_uppercase()
    };
    let mut entries: Vec<(String, String)> = own
        .split(|unit| *unit == 0)
        .take_while(|entry| !entry.is_empty())
        .map(String::from_utf16_lossy)
        .map(|entry| (name_of(&entry), entry))
        .collect();
    for (name, value) in linux {
        let key = name.to_uppercase();
        if is_for_windows(&name) && entries.iter().all(|(there, _)| *there != key) {
            entries.push((key, format!("{name}={value}")));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block: Vec<u16> = Vec::new();
    for (_, entry) in entries {
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub const SIZE64: usize = 0xf0;
/// `RTL_USER_PROCESS_PARAMETERS.ConsoleHandle`: a console that nobody sees (`CONSOLE_CREATE_NO_WINDOW`)
pub const CONSOLE_WITHOUT_WINDOW: u64 = -3i64 as u64;
/// `RTL_USER_PROCESS_PARAMETERS.ConsoleFlags` of a program that a terminal starts: `ConsoleHandle` is a reference to a pseudo
/// console, and the program takes its standard handles from there. As measured on Windows 11; bit 0 ignores Ctrl+C.
pub const CONSOLE_OF_A_TERMINAL: u32 = 6;
/// Where `WindowFlags` is in [`Parameters::window`]
const WINDOW_FLAGS: std::ops::Range<usize> = 0xa4 - 0x88..0xa8 - 0x88;
const RUNTIME_DATA32: usize = 0x88;
const HEADER: usize = 0x1000;
/// The current folder may change to any other of up to 260 characters without a new buffer.
const FOLDER_ROOM: usize = 520;
pub const CAPACITY: usize = HEADER + (STRINGS64.len() + 1) * 65536;
const STARTF_USESTDHANDLES: u32 = 0x100;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parameters {
    // Flags, debug flags, console and standard handles. Omit CurrentDirectory.Handle.
    handles: [u8; 0x30],
    // StartingX through ShowWindowFlags, inclusive.
    window: [u8; 0x24],
    strings: [Vec<u16>; 7],
    // What the C runtime of the creator says to that of the child: the files it hands down.
    runtime: Vec<u8>,
}

fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes a `UNICODE_STRING` whose text is at `cursor` of the same block.
fn put_string(
    out: &mut [u8],
    off: usize,
    len: usize,
    room: usize,
    cursor: usize,
    wow: bool,
) -> Result<(), &'static str> {
    let addr = out.as_ptr() as usize + cursor;
    let len = u16::try_from(len).map_err(|_| "process string too long")?;
    let room = u16::try_from(room).map_err(|_| "process string too long")?;
    out[off..off + 2].copy_from_slice(&len.to_le_bytes());
    out[off + 2..off + 4].copy_from_slice(&room.to_le_bytes());
    if wow {
        let addr = u32::try_from(addr).map_err(|_| "WoW64 parameters above 4 GiB")?;
        put32(out, off + 4, addr);
    } else {
        out[off + 8..off + 16].copy_from_slice(&(addr as u64).to_le_bytes());
    }
    Ok(())
}

impl Parameters {
    pub fn launcher(cwd: &str, image: &str, command: &str, desktop: &str, detached: bool) -> Self {
        let mut headers = [0u8; 0xac];
        put32(&mut headers, 8, 1);
        if detached {
            headers[0x10..0x18].copy_from_slice(&u64::MAX.to_le_bytes());
        }
        put32(&mut headers, 0xa4, 1); // STARTF_USESHOWWINDOW
        put32(&mut headers, 0xa8, 1);
        Self::capture(
            &headers,
            [
                cwd,
                r"C:\Windows\System32;C:\Windows",
                image,
                command,
                image,
                desktop,
                "",
            ]
            .map(|s| s.encode_utf16().collect()),
            Vec::new(),
        )
    }

    pub fn capture(params: &[u8], strings: [Vec<u16>; 7], runtime: Vec<u8>) -> Self {
        let mut handles: [u8; 0x30] = params[8..0x38].try_into().unwrap();
        handles[0] |= 1; // RTL_USER_PROC_PARAMS_NORMALIZED after relocation
        handles[0x14..0x18].fill(0); // ABI padding
        Self {
            handles,
            window: params[0x88..0xac].try_into().unwrap(),
            strings,
            runtime,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let mut data = Vec::from(self.handles);
        data.extend_from_slice(&self.window);
        for s in &self.strings {
            if s.len() >= 32767 {
                return Err("process string too long");
            }
            data.extend_from_slice(&(s.len() as u16).to_le_bytes());
            data.extend(s.iter().flat_map(|w| w.to_le_bytes()));
        }
        let len = u16::try_from(self.runtime.len()).map_err(|_| "runtime data too long")?;
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&self.runtime);
        Ok(data)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let (handles, data) = data.split_at_checked(0x30)?;
        let (window, mut data) = data.split_at_checked(0x24)?;
        let mut strings = std::array::from_fn(|_| Vec::new());
        for text in &mut strings {
            let (n, rest) = data.split_at_checked(2)?;
            let len = u16::from_le_bytes([n[0], n[1]]) as usize;
            if len >= 32767 {
                return None;
            }
            let (bytes, rest) = rest.split_at_checked(len * 2)?;
            text.extend(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|w| u16::from_le_bytes([w[0], w[1]])),
            );
            data = rest;
        }
        let (n, runtime) = data.split_at_checked(2)?;
        if runtime.len() != usize::from(u16::from_le_bytes([n[0], n[1]])) || (handles[0] & 1) == 0 {
            return None;
        }
        Some(Self {
            handles: handles.try_into().ok()?,
            window: window.try_into().ok()?,
            strings,
            runtime: runtime.to_vec(),
        })
    }

    /// `RTL_USER_PROCESS_PARAMETERS.ConsoleHandle`
    pub fn set_console(&mut self, console: u64) {
        self.handles[8..0x10].copy_from_slice(&console.to_le_bytes());
    }

    /// The program takes these instead of those of its console.
    pub fn set_stdio(&mut self, handles: [u64; 3]) {
        let flags = u32::from_le_bytes(self.window[WINDOW_FLAGS].try_into().unwrap());
        self.window[WINDOW_FLAGS].copy_from_slice(&(flags | STARTF_USESTDHANDLES).to_le_bytes());
        for (dst, h) in self.handles[0x18..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(handles)
        {
            dst.copy_from_slice(&h.to_le_bytes());
        }
    }

    pub fn populate(&self, out: &mut [u8], wow: bool) -> Result<(), &'static str> {
        if out.len() < CAPACITY {
            return Err("short process parameter block");
        }
        let offsets = if wow {
            out[8..0x10].copy_from_slice(&self.handles[..8]);
            for (dst, src) in [
                (0x10, 8),
                (0x14, 0x10),
                (0x18, 0x18),
                (0x1c, 0x20),
                (0x20, 0x28),
            ] {
                out[dst..dst + 4].copy_from_slice(&self.handles[src..src + 4]);
            }
            out[0x4c..0x70].copy_from_slice(&self.window);
            STRINGS32
        } else {
            out[8..0x38].copy_from_slice(&self.handles);
            out[0x88..0xac].copy_from_slice(&self.window);
            STRINGS64
        };
        let mut cursor = HEADER;
        for (i, (off, s)) in offsets.into_iter().zip(&self.strings).enumerate() {
            let least = if i == 0 { FOLDER_ROOM } else { 0 };
            if s.is_empty() && least == 0 {
                continue;
            }
            let len = s
                .len()
                .checked_mul(2)
                .filter(|n| *n <= 65532)
                .ok_or("process string too long")?;
            let room = least.max(len + 2);
            put_string(out, off, len, room, cursor, wow)?;
            for (word, value) in out[cursor..cursor + len]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(s)
            {
                word.copy_from_slice(&value.to_le_bytes());
            }
            out[cursor + len..cursor + room].fill(0);
            cursor = (cursor + room).next_multiple_of(8);
        }
        if !self.runtime.is_empty() {
            let len = self.runtime.len();
            let off = if wow { RUNTIME_DATA32 } else { RUNTIME_DATA64 };
            put_string(out, off, len, len, cursor, wow)?;
            out[cursor..cursor + len].copy_from_slice(&self.runtime);
            cursor = (cursor + len).next_multiple_of(8);
        }
        put32(out, 0, cursor as u32);
        put32(out, 4, cursor as u32);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_adds_its_variables_and_changes_none() {
        let own: Vec<u16> = "=C:=C:\\\0Path=C:\\Windows\0TEMP=C:\\Temp\0\0"
            .encode_utf16()
            .collect();
        let linux = [
            ("temp", "/tmp"),
            ("Answer", "42"),
            ("HOME", "/home/x"),
            ("XDG_RUNTIME_DIR", "/run"),
            ("PATH", "/bin"),
        ];
        let merged = merge_environment(
            &own,
            linux
                .into_iter()
                .map(|(n, v)| (n.to_string(), v.to_string())),
        );
        assert_eq!(
            String::from_utf16(&merged).unwrap(),
            "=C:=C:\\\0Answer=42\0Path=C:\\Windows\0TEMP=C:\\Temp\0\0"
        );
    }

    #[test]
    fn captured_values_survive_relocation_and_long_unicode_arguments() {
        let mut p = Parameters::launcher("C:\\", "app.exe", &"猫".repeat(30000), "Sta\\Desk", true);
        p.set_stdio([4, 8, 12]);
        let bytes = p.encode().unwrap();
        assert_eq!(Parameters::decode(&bytes).as_ref(), Some(&p));
        let mut block = vec![0; CAPACITY];
        p.populate(&mut block, false).unwrap();
        let read = |off: usize| u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        assert_eq!(read(0x10), u64::MAX);
        assert_eq!(read(0x28), 8);
        assert_ne!(block[0xa5] & 1, 0);
        let cmd = (read(0x78) as usize) - block.as_ptr() as usize;
        let title = (read(0xb8) as usize) - block.as_ptr() as usize;
        assert!(title >= cmd + 60002);
        assert_eq!(&block[cmd + 60000..cmd + 60002], &[0, 0]);
        assert_eq!(&block[title..title + 4], b"a\0p\0");
    }

    #[test]
    fn the_current_folder_has_room_for_any_other_and_runtime_data_is_handed_down() {
        let mut p = Parameters::launcher("C:\\", "app.exe", "app", "", false);
        p.runtime = vec![1, 0, 0, 0, 7]; // an odd number of bytes is usual
        let mut block = vec![0; CAPACITY];
        let p = Parameters::decode(&p.encode().unwrap()).unwrap();
        p.populate(&mut block, false).unwrap();
        let word = |off: usize| usize::from(u16::from_le_bytes([block[off], block[off + 1]]));
        let at = |off: usize| {
            u64::from_le_bytes(block[off..off + 8].try_into().unwrap()) as usize
                - block.as_ptr() as usize
        };
        assert_eq!((word(0x38), word(0x3a)), (6, 520));
        assert!(at(0x58) >= at(0x40) + 520);
        assert_eq!((word(0xe0), word(0xe2)), (5, 5));
        assert_eq!(&block[at(0xe8)..at(0xe8) + 5], &[1, 0, 0, 0, 7]);
    }

    #[test]
    fn reject_truncated_or_oversize_parameters() {
        let mut p = Parameters::launcher("C:\\", "app.exe", "hello", "", false);
        let mut data = p.encode().unwrap();
        for n in 0..data.len() {
            assert!(Parameters::decode(&data[..n]).is_none());
        }
        data.push(1);
        assert!(Parameters::decode(&data).is_none());
        p.strings[3] = vec![1; 32767];
        assert!(p.encode().is_err());
        assert!(p.populate(&mut vec![0; CAPACITY], false).is_err());
    }
}
