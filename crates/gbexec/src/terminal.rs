//! Programs of Windows that somebody starts in Linux.
//!
//! In Windows a program is always started by another one, whose `CreateProcess` does a lot for it: it finds the manifest of the
//! program, looks for known problems with it, and asks for more rights if it needs them. So `gbexec` does not become the program
//! that it is given but `cmd.exe`, and that starts it ([`starter`]). `cmd.exe` also knows what to do with documents and scripts,
//! waits for the end and hands the exit code on.
//!
//! In front of it is a process that stays a program of Linux ([`attend`]). When that is told to end, the programs behind it end.
//!
//! # Console programs in a terminal
//!
//! In Windows a terminal is a program: Windows Terminal, or the SSH server. It starts `conhost.exe --headless`, which keeps the
//! screen of the console as always, but instead of drawing it talks to the terminal with escape sequences, and gets keys and
//! the size of the window from it. That is a pseudo console (`src/winconpty` in <https://github.com/microsoft/terminal>).
//!
//! Here the terminal is the one that `gbexec` was started in. The process of Linux switches it to raw input, tells `conhost.exe`
//! about its size, waits for the end of both programs, and puts everything back. Its child starts `conhost.exe` with the terminal
//! as input and output before it becomes `cmd.exe` ([`open_console`]).

use crate::nt_syscalls::{Handle, ask_kernel, creation, handle_of_host, start_host};
use crate::runtime::linux_pid_from_win;
use crate::startup;
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitCode, ExitStatus};
use std::sync::OnceLock;
use std::time::Duration;

/// The child of [`attend`] finds this.
const ATTENDED: &str = "GLASSBONE_ATTENDED";
/// What `cmd.exe` runs. It takes it from there after it has looked at its command line, so no character in it means anything.
const COMMAND: &str = "GBEXEC_COMMAND";
/// Tells the child its two pipes: the one with the news from the terminal, and the one for the number of `conhost.exe`.
const PIPES: &str = "GLASSBONE_TERMINAL_FDS";
/// Programs that a user of Linux starts do not mix their output with what the loader has to say.
const QUIET: &str = "GLASSBONE_QUIET";

/// How long `conhost.exe` may take to write what is left once the program has ended
const LAST_WORDS: Duration = Duration::from_secs(3);

/* ---- The side of Linux ---- */

const TIOCGWINSZ: u64 = 0x5413;
const TCSAFLUSH: i32 = 2;
const SYS_PRCTL: i64 = 157;
const PR_SET_CHILD_SUBREAPER: i64 = 36;
const SYS_PIDFD_OPEN: i64 = 434;
const SFD_CLOEXEC: i32 = 0o2000000;
const F_SETFD: i32 = 2;
const POLLIN: i16 = 1;
const SIG_SETMASK: i32 = 2;
const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGQUIT: i32 = 3;
const SIGTERM: i32 = 15;
const SIGWINCH: i32 = 28;
/// `struct termios` of the C library
type Termios = [u32; 15];
/// `sigset_t` of the C library
type SignalSet = [u64; 16];

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn tcgetattr(fd: i32, settings: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, when: i32, settings: *const Termios) -> i32;
    fn cfmakeraw(settings: *mut Termios);
    fn poll(fds: *mut PollFd, count: u64, milliseconds: i32) -> i32;
    fn signalfd(fd: i32, mask: *const SignalSet, flags: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    fn syscall(number: i64, ...) -> i64;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}

/// For this program and those that it starts. At the very start, before there are other threads.
pub fn be_quiet() {
    unsafe { std::env::set_var(QUIET, "1") };
}

pub fn is_quiet() -> bool {
    static QUIETLY: OnceLock<bool> = OnceLock::new();
    *QUIETLY.get_or_init(|| std::env::var_os(QUIET).is_some())
}

/// The subsystem that the header of a program names. What is wrong with a file is for the loader to say.
fn subsystem(header: &[u8]) -> Option<u16> {
    const HEADER_AT: usize = 0x3c; // IMAGE_DOS_HEADER.e_lfanew
    const SUBSYSTEM_AT: usize = 24 + 68; // the same place for 32 and 64 bit
    let at = u32::from_le_bytes(*header.get(HEADER_AT..)?.first_chunk()?) as usize;
    let signature = header.get(at..)?;
    let field = signature.get(SUBSYSTEM_AT..)?.first_chunk()?;
    signature
        .starts_with(b"PE\0\0")
        .then(|| u16::from_le_bytes(*field))
}

const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;

fn subsystem_of(path: &str) -> Option<u16> {
    const HEADER_BYTES: u64 = 4096;
    let mut header = Vec::new();
    File::open(path)
        .and_then(|file| file.take(HEADER_BYTES).read_to_end(&mut header))
        .ok()?;
    subsystem(&header)
}

/// Whether it is a program for Windows, or a script or document, and not a program for the kernel alone, as `smss.exe` is
pub fn needs_windows(path: &str) -> bool {
    std::path::Path::new(path).is_file()
        && matches!(
            subsystem_of(path),
            None | Some(IMAGE_SUBSYSTEM_WINDOWS_GUI | IMAGE_SUBSYSTEM_WINDOWS_CUI)
        )
}

/// The two pipes, if this process is a Windows program with a terminal
static GIVEN: OnceLock<Option<[i32; 2]>> = OnceLock::new();
static IS_ATTENDED: OnceLock<bool> = OnceLock::new();

/// At the very start, before there are other threads: this is for this program and not for those that it starts.
pub fn take_over() {
    IS_ATTENDED.get_or_init(|| {
        let there = std::env::var_os(ATTENDED).is_some();
        unsafe { std::env::remove_var(ATTENDED) };
        there
    });
    GIVEN.get_or_init(|| {
        let value = std::env::var(PIPES).ok()?;
        unsafe { std::env::remove_var(PIPES) };
        let (signals, number) = value.split_once(',')?;
        let pipes = [signals.parse().ok()?, number.parse().ok()?];
        for fd in pipes {
            const FD_CLOEXEC: i32 = 1;
            unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
        }
        Some(pipes)
    });
}

/// Whether this program gets its console from [`open_console`]
pub fn has_console() -> bool {
    GIVEN.get().is_some_and(Option::is_some)
}

/// Whether this is the child of [`attend`]
pub fn is_attended() -> bool {
    IS_ATTENDED.get().is_some_and(|there| *there)
}

/// Whether the program, or what opens the document, needs no console
pub fn is_window_program(path: &str) -> bool {
    let is_script = [".bat", ".cmd"].iter().any(|end| {
        path.len() > end.len()
            && path.is_char_boundary(path.len() - end.len())
            && path[path.len() - end.len()..].eq_ignore_ascii_case(end)
    });
    !is_script && subsystem_of(path) != Some(IMAGE_SUBSYSTEM_WINDOWS_CUI)
}

fn wants_a_terminal(exe: &str) -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && !is_window_program(exe)
}

/// One argument, so that `CommandLineToArgvW` finds it as it was
fn quoted(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        return argument.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in argument.chars() {
        if c == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes + 1));
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', backslashes));
    out.push('"');
    out
}

/// The command line of a program. `cmd.exe` reads its own as typed text, in which quotes stay as they are.
pub fn command_of(program: &str, arguments: &[String]) -> String {
    let is_cmd = program
        .rsplit('\\')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("cmd.exe"));
    std::iter::once(format!("\"{program}\""))
        .chain(arguments.iter().map(|argument| {
            if is_cmd && argument.contains('"') {
                argument.clone()
            } else {
                quoted(argument)
            }
        }))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `cmd.exe` in place of the program, with what it is to start in its environment. `None`: the command is too long for it.
pub fn starter(program: &str, arguments: &[String]) -> Option<[&'static str; 5]> {
    const MOST_CHARACTERS: usize = 8191;
    let command = command_of(program, arguments);
    if command.encode_utf16().count() > MOST_CHARACTERS {
        return None;
    }
    unsafe { std::env::set_var(COMMAND, command) };
    // No AutoRun of the registry, and !names! of variables count.
    Some([
        r"C:\Windows\System32\cmd.exe",
        "/d",
        "/v:on",
        "/c",
        "!GBEXEC_COMMAND!",
    ])
}

/// The terminal as it was, which comes back at the end
struct RawInput(Option<Termios>);

impl RawInput {
    fn new() -> Self {
        let mut before: Termios = [0; 15];
        if unsafe { tcgetattr(0, &mut before) } != 0 {
            return Self(None);
        }
        let mut raw = before;
        unsafe {
            cfmakeraw(&mut raw);
            tcsetattr(0, TCSAFLUSH, &raw);
        }
        Self(Some(before))
    }
}

impl Drop for RawInput {
    fn drop(&mut self) {
        if let Some(before) = &self.0 {
            unsafe { tcsetattr(0, TCSAFLUSH, before) };
        }
    }
}

/// Columns and rows
fn window_size() -> Option<(u16, u16)> {
    let mut size = [0u16; 4];
    let known = unsafe { ioctl(1, TIOCGWINSZ, &mut size) } == 0 && size[0] != 0 && size[1] != 0;
    known.then_some((size[1], size[0]))
}

/// What `conhost.exe` reads at its signal pipe: `ResizeWindow`, columns, rows
fn resize_message((columns, rows): (u16, u16)) -> [u8; 6] {
    const RESIZE_WINDOW: u16 = 8;
    let mut message = [0; 6];
    for (bytes, word) in
        message
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip([RESIZE_WINDOW, columns, rows])
    {
        *bytes = word.to_le_bytes();
    }
    message
}

fn signals(which: &[i32]) -> SignalSet {
    let mut set = [0; 16];
    for signal in which {
        set[0] |= 1 << (signal - 1);
    }
    set
}

fn process_file(pid: i32) -> Option<File> {
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0i32) };
    i32::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .map(|fd| unsafe { File::from_raw_fd(fd) })
}

/// Which of the files has something to read; none when the time is over
fn ready<const N: usize>(files: [&File; N], patience: Option<Duration>) -> [bool; N] {
    let mut fds = files.map(|file| PollFd {
        fd: file.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    });
    let milliseconds = patience.map_or(-1, |p| p.as_millis() as i32);
    unsafe { poll(fds.as_mut_ptr(), N as u64, milliseconds) };
    fds.map(|fd| fd.revents != 0)
}

/// The processes that this one and its children have started
fn descendants(of: i32) -> Vec<i32> {
    let parents: Vec<(i32, i32)> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let pid = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // <pid> (<name>) <state> <parent>: the name can have blanks and brackets
            let parent = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?;
            Some((pid, parent.parse().ok()?))
        })
        .collect();
    let mut found = vec![of];
    let mut at = 0;
    while at < found.len() {
        found.extend(
            parents
                .iter()
                .filter(|(_, parent)| *parent == found[at])
                .map(|(pid, _)| *pid)
                .collect::<Vec<_>>(),
        );
        at += 1;
    }
    found
}

/// Until the program has ended: tells `conhost.exe` about the window, and that it is closed when somebody ends us. Without a
/// console the programs end with us.
fn follow(
    child: &mut Child,
    news: &File,
    mut to_console: Option<File>,
) -> std::io::Result<ExitStatus> {
    let Some(process) = process_file(child.id() as i32) else {
        return child.wait();
    };
    loop {
        let [ended, signal] = ready([&process, news], None);
        if ended {
            return child.wait(); // and the pipe closes: the console is over
        }
        if !signal {
            continue;
        }
        let mut info = [0u8; 128]; // struct signalfd_siginfo
        let mut from = news;
        if from.read(&mut info)? < 4 {
            continue;
        }
        if i32::from_le_bytes([info[0], info[1], info[2], info[3]]) != SIGWINCH {
            if to_console.take().is_none() {
                for pid in descendants(child.id() as i32) {
                    unsafe { kill(pid, SIGTERM) };
                }
            }
        } else if let (Some(pipe), Some(size)) = (&mut to_console, window_size()) {
            let _ = pipe.write_all(&resize_message(size));
        }
    }
}

fn exit_code(status: ExitStatus) -> ExitCode {
    const KILLED: u8 = 128;
    match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(code as u8),
        (None, Some(signal)) => ExitCode::from(KILLED + signal as u8),
        _ => ExitCode::FAILURE,
    }
}

fn run(with_terminal: bool) -> std::io::Result<ExitCode> {
    let (for_console, to_console) = std::io::pipe()?;
    let (mut from_child, for_child) = std::io::pipe()?;
    let ours = signals(&[SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH]);
    let mut before: SignalSet = [0; 16];
    let news = unsafe {
        pthread_sigmask(SIG_SETMASK, &ours, &mut before);
        // conhost.exe is the child of a child. It comes to us when that one ends.
        syscall(SYS_PRCTL, PR_SET_CHILD_SUBREAPER, 1i64, 0i64, 0i64, 0i64);
        signalfd(-1, &ours, SFD_CLOEXEC)
    };
    if news < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let news = unsafe { File::from_raw_fd(news) };

    let handed_down = [for_console.as_raw_fd(), for_child.as_raw_fd()];
    let mut command = Command::new("/proc/self/exe");
    command.args(std::env::args_os().skip(1)).env(ATTENDED, "1");
    if with_terminal {
        command.env(PIPES, format!("{},{}", handed_down[0], handed_down[1]));
    }
    unsafe {
        command.pre_exec(move || {
            pthread_sigmask(SIG_SETMASK, &before, std::ptr::null_mut());
            for fd in handed_down.into_iter().filter(|_| with_terminal) {
                if fcntl(fd, F_SETFD, 0i32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let raw = with_terminal.then(RawInput::new);
    let mut child = command.spawn()?;
    drop((for_console, for_child));

    let to_console = unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(to_console)) };
    let status = follow(&mut child, &news, with_terminal.then_some(to_console))?;

    // The last of the output is still on its way through conhost.exe.
    let mut pid = [0u8; 4];
    if from_child.read_exact(&mut pid).is_ok() {
        let pid = i32::from_le_bytes(pid);
        if let Some(console) = process_file(pid) {
            ready([&console], Some(LAST_WORDS));
            const WNOHANG: i32 = 1;
            unsafe { waitpid(pid, std::ptr::null_mut(), WNOHANG) };
        }
    }
    drop(raw);
    Ok(exit_code(status))
}

/// Starts the program in a process of its own, and is its terminal if it needs one.
pub fn attend(exe: &str) -> ExitCode {
    run(wants_a_terminal(exe)).unwrap_or_else(|e| {
        eprintln!("gbexec: {exe} does not start: {e}");
        ExitCode::FAILURE
    })
}

/* ---- The side of Windows ---- */

const OBJ_INHERIT: u32 = 2;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const GENERIC_ALL: u64 = 0x1000_0000;
/// GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
const READ_WRITE: u64 = 0xC010_0000;
const SHARE_ALL: u64 = 7;
const SYNCHRONOUS_IO_NONALERT: u64 = 0x20;

const CONSOLE_HOST: &str = r"C:\Windows\System32\conhost.exe";

/* RTL_USER_PROCESS_PARAMETERS */
const CONSOLE_HANDLE: usize = 0x10;
const STANDARD_HANDLES: usize = 0x20;
const IMAGE_PATH_NAME: usize = 0x60;
const COMMAND_LINE: usize = 0x70;
const WINDOW_FLAGS: usize = 0xa4;
const STARTF_USESTDHANDLES: u32 = 0x100;

/// A file of the console driver, which `conhost.exe` can inherit
fn open(root: u64, name: &str, access: u64, options: u64) -> Result<Handle, i32> {
    let text: Vec<u16> = name.encode_utf16().collect();
    let bytes = (text.len() * 2) as u16;
    let name = glassbone_uapi::UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: text.as_ptr() as u64,
        ..Default::default()
    };
    let attributes = glassbone_uapi::ObjectAttributes {
        length: size_of::<glassbone_uapi::ObjectAttributes>() as u32,
        root_directory: root,
        object_name: &name as *const _ as u64,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_INHERIT,
        ..Default::default()
    };
    let mut handle = Handle(0);
    let mut status_block = [0u64; 2];
    match ask_kernel(
        "NtOpenFile",
        &[
            &mut handle.0 as *mut u64 as u64,
            access,
            &attributes as *const _ as u64,
            status_block.as_mut_ptr() as u64,
            SHARE_ALL,
            options,
        ],
    ) {
        0.. => Ok(handle),
        status => Err(status),
    }
}

fn command_line(
    size: Option<(u16, u16)>,
    asks_for_cursor: bool,
    signal: u64,
    server: u64,
) -> String {
    const USUAL_SIZE: (u16, u16) = (80, 25);
    let (columns, rows) = size.unwrap_or(USUAL_SIZE);
    // Without this it takes the whole window and begins at its top.
    let cursor = if asks_for_cursor {
        "--inheritcursor "
    } else {
        ""
    };
    format!(
        "{CONSOLE_HOST} --headless {cursor}--width {columns} --height {rows} --signal {signal:#x} --server {server:#x}"
    )
}

fn put(block: &mut [u8], offset: usize, value: u64) {
    block[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_string(block: &mut [u8], offset: usize, text: &[u16]) {
    let bytes = (text.len() as u64) * 2;
    put(block, offset, bytes | bytes << 16);
    put(block, offset + 8, text.as_ptr() as u64);
}

/// Starts `conhost.exe` at the terminal. The answer is the handle that belongs into the program's parameters: with it the
/// program connects to this console instead of asking for a new one. `parameters` are those of this program.
fn start_console(signals: File, parameters: u64) -> Result<(u64, u32), i32> {
    let server = open(0, r"\Device\ConDrv\Server", GENERIC_ALL, 0)?;
    let reference = open(server.0, r"\Reference", READ_WRITE, SYNCHRONOUS_IO_NONALERT)?;
    let of_linux = |fd| handle_of_host(fd).map(Handle);
    let (input, output) = (of_linux(0)?, of_linux(1)?);
    let signal = of_linux(signals.as_raw_fd())?;

    let mut block = creation::read::<{ startup::SIZE64 }>(parameters)?;
    // What cannot place its cursor cannot say where it is either.
    let asks_for_cursor = std::env::var("TERM").is_ok_and(|kind| kind != "dumb");
    let command: Vec<u16> = command_line(window_size(), asks_for_cursor, signal.0, server.0)
        .encode_utf16()
        .collect();
    let image: Vec<u16> = CONSOLE_HOST.encode_utf16().collect();
    put(&mut block, CONSOLE_HANDLE, 0);
    for (i, handle) in [&input, &output, &output].into_iter().enumerate() {
        put(&mut block, STANDARD_HANDLES + 8 * i, handle.0);
    }
    put_string(&mut block, IMAGE_PATH_NAME, &image);
    put_string(&mut block, COMMAND_LINE, &command);
    let flags = u32::from_le_bytes(block[WINDOW_FLAGS..WINDOW_FLAGS + 4].try_into().unwrap());
    block[WINDOW_FLAGS..WINDOW_FLAGS + 4]
        .copy_from_slice(&(flags | STARTF_USESTDHANDLES).to_le_bytes());

    let pid = start_host(&block, &[server.0, input.0, output.0, signal.0])?;
    let handle = reference.0;
    std::mem::forget(reference); // the program has it from now on
    Ok((handle, pid))
}

/// The console of this program, when it was started in a terminal.
pub fn open_console(parameters: u64) -> Option<u64> {
    let [signals, mut number] = GIVEN
        .get()
        .copied()
        .flatten()?
        .map(|fd| unsafe { File::from_raw_fd(fd) });
    match start_console(signals, parameters) {
        Ok((console, pid)) => {
            let pid = linux_pid_from_win(pid).unwrap_or(0);
            let _ = number.write_all(&pid.to_le_bytes());
            Some(console)
        }
        Err(status) => {
            eprintln!("gbexec: Windows has no console for this terminal ({status:#010x})");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conhost_gets_the_size_and_its_handles() {
        assert_eq!(
            command_line(Some((120, 40)), true, 0x24, 0x18),
            r"C:\Windows\System32\conhost.exe --headless --inheritcursor --width 120 --height 40 --signal 0x24 --server 0x18"
        );
        assert!(command_line(None, false, 4, 8).contains("--headless --width 80 --height 25 "));
    }

    #[test]
    fn arguments_arrive_as_they_were() {
        for (argument, line) in [
            ("plain", "plain"),
            ("", "\"\""),
            ("two words", "\"two words\""),
            (r"C:\dir\", r"C:\dir\"),
            (r"C:\my dir\", r#""C:\my dir\\""#),
            (r#"say "hi""#, r#""say \"hi\"""#),
            (r#"a\"b"#, r#""a\\\"b""#),
        ] {
            assert_eq!(quoted(argument), line);
        }
        let typed = [r#"dir "C:\my dir""#.to_string(), "two words".to_string()];
        assert_eq!(
            command_of(r"C:\Windows\System32\CMD.exe", &typed),
            r#""C:\Windows\System32\CMD.exe" dir "C:\my dir" "two words""#
        );
        assert_eq!(
            command_of(r"C:\tool.exe", &typed),
            r#""C:\tool.exe" "dir \"C:\my dir\"" "two words""#
        );
    }

    #[test]
    fn a_new_size_is_columns_before_rows() {
        assert_eq!(resize_message((120, 40)), [8, 0, 120, 0, 40, 0]);
    }

    #[test]
    fn the_header_says_what_kind_of_program_it_is() {
        let mut header = vec![0u8; 0x200];
        assert_eq!(subsystem(&header), None);
        header[0x3c] = 0x80;
        header[0x80..0x84].copy_from_slice(b"PE\0\0");
        header[0x80 + 92] = 3;
        assert_eq!(subsystem(&header), Some(3));
        header[0x3e] = 1; // far behind the end
        assert_eq!(subsystem(&header), None);
    }

    #[test]
    fn signals_are_counted_from_one() {
        assert_eq!(signals(&[SIGHUP, SIGWINCH])[0], 1 | 1 << 27);
    }
}
