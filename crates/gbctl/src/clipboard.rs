//! One clipboard for Linux and Windows.
//!
//! Each side only tells the other what there is. The contents go over when somebody pastes, as they do between programs of Wayland
//! and between those of Windows. On the side of Windows only a program on the desktop can use the clipboard, so there is a small one
//! (`programs/clipboard`), an ordinary program that uses the ordinary functions. It ends with its input.

use crate::drive;
use crate::wayland::{Wire, push_str, read_str, read_u32};
use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

pub const INTERFACE: &str = "wl_data_device_manager";
/// Version 3 is the one with the actions of dragging.
pub const VERSION: u32 = 3;
const PROGRAM: &str = "clipboard.exe";
/// Larger contents are not taken.
const MOST_BYTES: u64 = 1 << 29;
const RETRY: Duration = Duration::from_secs(5);

/// What can be in a clipboard. The numbers are those of `programs/clipboard/clipboard.c`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum What {
    Text = 1,
    Html = 2,
    RichText = 3,
    /// As a PNG file
    Picture = 4,
    /// The names of files, one in a line
    Files = 5,
    /// The owner asks not to keep it: a password
    Secret = 6,
}

const URI_LIST: &str = "text/uri-list";
/// What the file managers of GNOME and its relatives look for
const COPIED_FILES: &str = "x-special/gnome-copied-files";

impl What {
    const ALL: [Self; 6] = [
        Self::Text,
        Self::Html,
        Self::RichText,
        Self::Picture,
        Self::Files,
        Self::Secret,
    ];

    fn from_number(number: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|what| *what as u32 == number)
    }

    /// Its names in Linux, the best one first
    fn types(self) -> &'static [&'static str] {
        match self {
            Self::Text => &[
                "text/plain;charset=utf-8",
                "UTF8_STRING",
                "text/plain",
                "TEXT",
                "STRING",
            ],
            Self::Html => &["text/html"],
            Self::RichText => &["text/rtf", "application/rtf"],
            Self::Picture => &["image/png"],
            Self::Files => &[URI_LIST, COPIED_FILES],
            Self::Secret => &["x-kde-passwordManagerHint"],
        }
    }

    fn of_type(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|what| what.types().contains(&name))
    }

    fn to_windows(self, data: Vec<u8>) -> Vec<u8> {
        match self {
            Self::Text => lines_to_windows(&data),
            Self::Html => html_to_windows(&String::from_utf8_lossy(&data)),
            Self::Files => files_to_windows(&String::from_utf8_lossy(&data)),
            Self::RichText | Self::Picture | Self::Secret => data,
        }
    }

    fn to_linux(self, data: Vec<u8>, type_name: &str) -> Vec<u8> {
        match self {
            Self::Text => lines_to_linux(&data),
            Self::Html => html_to_linux(&data),
            Self::Files => files_to_linux(&String::from_utf8_lossy(&data), type_name),
            Self::Secret => b"secret".to_vec(),
            Self::RichText | Self::Picture => data,
        }
    }
}

// ---- Contents

fn lines_to_windows(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 32);
    let mut before = 0;
    for &byte in text {
        if byte == b'\n' && before != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        before = byte;
    }
    out
}

fn lines_to_linux(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.iter().copied().peekable();
    while let Some(byte) = rest.next() {
        if byte != b'\r' || rest.peek() != Some(&b'\n') {
            out.push(byte);
        }
    }
    out
}

const FRAGMENT: &str = "<!--StartFragment-->";
const FRAGMENT_END: &str = "<!--EndFragment-->";

/// The place behind an opening tag and the one before its end tag, if both are there
fn inside(html: &str, tag: &str) -> Option<(usize, usize)> {
    let small = html.to_ascii_lowercase();
    let open = small.find(&format!("<{tag}"))?;
    let start = open + small[open..].find('>')? + 1;
    let end = small.rfind(&format!("</{tag}>"))?;
    (start <= end).then_some((start, end))
}

/// The "HTML Format" of Windows says first at which byte the document and the copied part of it begin and end.
fn html_to_windows(html: &str) -> Vec<u8> {
    const ENTRIES: [&str; 4] = ["StartHTML", "EndHTML", "StartFragment", "EndFragment"];
    let (before, part, behind) = match inside(html, "body") {
        Some((start, end)) => (&html[..start], &html[start..end], &html[end..]),
        None => ("<html><body>", html, "</body></html>"),
    };
    let document = format!("{before}{FRAGMENT}{part}{FRAGMENT_END}{behind}");
    let header = |at: [usize; 4]| {
        let mut text = String::from("Version:0.9\r\n");
        for (name, place) in ENTRIES.iter().zip(at) {
            let _ = write!(text, "{name}:{place:010}\r\n");
        }
        text
    };
    let start = header([0; 4]).len();
    let part_at = start + before.len() + FRAGMENT.len();
    let places = [start, start + document.len(), part_at, part_at + part.len()];
    (header(places) + &document).into_bytes()
}

/// Programs of Linux need to be told that the letters are UTF-8.
fn html_to_linux(data: &[u8]) -> Vec<u8> {
    const LETTERS: &[u8] =
        b"<meta http-equiv=\"content-type\" content=\"text/html; charset=utf-8\">";
    let head = String::from_utf8_lossy(&data[..data.len().min(512)]).into_owned();
    let entry = |name: &str| -> Option<usize> {
        let line = head.lines().find_map(|line| line.strip_prefix(name))?;
        line.trim().parse().ok()
    };
    let part = |start, end| data.get(entry(start)?..entry(end)?);
    let html = part("StartHTML:", "EndHTML:")
        .or_else(|| part("StartFragment:", "EndFragment:"))
        .unwrap_or_default();
    [LETTERS, html].concat()
}

/// The path behind `file://`, with its `%20`
fn path_of_uri(uri: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let path = uri.strip_prefix("file://")?;
    let path = path.strip_prefix("localhost").unwrap_or(path);
    let mut bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    while let Some((&first, rest)) = bytes.split_first() {
        let code = (first == b'%')
            .then(|| rest.get(..2))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(code.unwrap_or(first));
        bytes = if code.is_some() { &rest[2..] } else { rest };
    }
    (out.first() == Some(&b'/')).then(|| std::ffi::OsString::from_vec(out).into())
}

fn uri_part(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/-_.~!$&'()*+,;=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn files_to_windows(list: &str) -> Vec<u8> {
    let files: Vec<String> = list
        .lines()
        .filter_map(|line| path_of_uri(line.trim_end()))
        .filter_map(|path| drive::windows_name(&path))
        .collect();
    files.join("\n").into_bytes()
}

/// A folder on another computer has a name in Linux as well: `smb://`.
fn uri_of_windows(name: &str) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    if let Some(share) = name.strip_prefix(r"\\").filter(|n| !n.starts_with('?')) {
        return Some(format!(
            "smb://{}",
            uri_part(share.replace('\\', "/").as_bytes())
        ));
    }
    let path = drive::linux_path(name)?;
    Some(format!("file://{}", uri_part(path.as_os_str().as_bytes())))
}

fn files_to_linux(list: &str, type_name: &str) -> Vec<u8> {
    let uris: Vec<String> = list.lines().filter_map(uri_of_windows).collect();
    if type_name == COPIED_FILES {
        return format!("copy\n{}", uris.join("\n")).into_bytes();
    }
    uris.iter()
        .map(|uri| format!("{uri}\r\n"))
        .collect::<String>()
        .into_bytes()
}

// ---- The program in Windows

const HAVE: u32 = 1;
const WANT: u32 = 2;
const DATA: u32 = 3;
const HEAD: usize = 16;

/// Four numbers and what follows: the kind, what it is about, the number of the question, and how many bytes follow.
/// `HAVE` is followed by a list of `What`.
#[derive(Debug, PartialEq)]
struct Message {
    kind: u32,
    what: u32,
    number: u32,
    data: Vec<u8>,
}

impl Message {
    fn have(list: &[What]) -> Self {
        Self {
            kind: HAVE,
            what: 0,
            number: 0,
            data: list
                .iter()
                .flat_map(|what| (*what as u32).to_le_bytes())
                .collect(),
        }
    }

    fn list(&self) -> Vec<What> {
        let numbers = self.data.as_chunks::<4>().0.iter();
        numbers
            .filter_map(|n| What::from_number(u32::from_le_bytes(*n)))
            .collect()
    }

    fn write(&self, to: &mut impl Write) -> io::Result<()> {
        let mut head = [0u8; HEAD];
        let words = [self.kind, self.what, self.number, self.data.len() as u32];
        for (place, word) in head.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *place = word.to_le_bytes();
        }
        to.write_all(&head)?;
        to.write_all(&self.data)?;
        to.flush()
    }

    fn read(from: &mut impl Read) -> io::Result<Self> {
        let mut head = [0u8; HEAD];
        from.read_exact(&mut head)?;
        let word = |i: usize| u32::from_le_bytes(head.as_chunks::<4>().0[i]);
        let size = u64::from(word(3));
        if size > MOST_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = Vec::new();
        if from.take(size).read_to_end(&mut data)? as u64 != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(Self {
            kind: word(0),
            what: word(1),
            number: word(2),
            data,
        })
    }
}

/// Somebody in Linux who wants to paste, and by what name it asked
struct Asker {
    what: What,
    type_name: String,
    to: OwnedFd,
}

struct Windows {
    child: Child,
    to: Sender<Message>,
    from: Receiver<Message>,
    askers: HashMap<u32, Asker>,
    last_number: u32,
}

/// Installed programs are in `libexec`, those of a build next to `gbctl`.
fn program() -> Option<PathBuf> {
    let own = env::current_exe().ok()?;
    let folder = own.parent()?;
    [
        folder.join("../libexec/glassbone").join(PROGRAM),
        folder.join(PROGRAM),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

impl Windows {
    fn start(program: &Path) -> io::Result<Self> {
        let loader = env::current_exe()?.with_file_name("gbexec");
        let mut child = Command::new(loader)
            .arg(program)
            .env("GLASSBONE_DIRECT", "1")
            .env("GLASSBONE_QUIET", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input = child.stdin.take().expect("a pipe");
        let mut output = child.stdout.take().expect("a pipe");
        let (to, messages) = mpsc::channel::<Message>();
        // The window does not wait until the program has taken a message.
        thread::spawn(move || {
            for message in messages {
                if message.write(&mut input).is_err() {
                    return;
                }
            }
        });
        let (sender, from) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(message) = Message::read(&mut output) {
                if sender.send(message).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            to,
            from,
            askers: HashMap::new(),
            last_number: 0,
        })
    }

    /// When the program is gone, `has_ended` shows it.
    fn tell(&self, message: Message) {
        let _ = self.to.send(message);
    }

    fn has_ended(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Windows {
    fn drop(&mut self) {
        // It ends when its input does.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- Wayland

/* Requests */
const CREATE_SOURCE: u16 = 0;
const GET_DEVICE: u16 = 1;
const SET_SELECTION: u16 = 1;
const SOURCE_OFFER: u16 = 0;
const SOURCE_DESTROY: u16 = 1;
const OFFER_RECEIVE: u16 = 1;
const OFFER_DESTROY: u16 = 2;

pub struct Clipboard {
    manager: u32,
    device: u32,
    /// What programs of Linux offer, by the numbers of the offers
    offers: HashMap<u32, Vec<String>>,
    /// The offer that is in the clipboard, and the one that somebody drags over the window
    current: Option<u32>,
    dragged: Option<u32>,
    /// What we offer
    source: Option<u32>,
    /// Tells our own offer from those of others
    mark: String,
    /// The types of what came last from Linux
    last: Vec<String>,
    /// Windows has something new, and Linux does not know it yet: only the window with the keyboard may tell.
    news: Option<Vec<What>>,
    /// The number of the last thing somebody did at the keyboard, as long as the window has it
    serial: Option<u32>,
    windows: Option<Windows>,
    try_at: Instant,
}

impl Default for Clipboard {
    fn default() -> Self {
        Self {
            manager: 0,
            device: 0,
            offers: HashMap::new(),
            current: None,
            dragged: None,
            source: None,
            mark: format!("application/x-glassbone-{}", std::process::id()),
            last: Vec::new(),
            news: None,
            serial: None,
            windows: None,
            try_at: Instant::now(),
        }
    }
}

impl Clipboard {
    /// The compositor has a clipboard for each seat.
    pub fn attach(&mut self, wire: &mut Wire, manager: u32, seat: u32) -> Result<(), String> {
        if manager == 0 || seat == 0 {
            return Ok(());
        }
        self.manager = manager;
        self.device = wire.new_id();
        wire.send(manager, GET_DEVICE, &[self.device, seat], None)
    }

    /// The window has the keyboard, and this is the number of the latest event. `None`: it has lost it.
    pub fn focus(&mut self, serial: Option<u32>) {
        self.serial = serial;
    }

    /// Somebody has clicked into a window that has the keyboard.
    pub fn clicked(&mut self, serial: u32) {
        self.serial = self.serial.map(|_| serial);
    }

    /// False when the event is for somebody else.
    pub fn event(
        &mut self,
        wire: &mut Wire,
        sender: u32,
        opcode: u16,
        payload: &[u8],
    ) -> Result<bool, String> {
        if self.device == 0 {
            return Ok(false);
        }
        if sender == self.device {
            let number = |at| read_u32(payload, at).filter(|&id| id != 0);
            match opcode {
                // data_offer(id): its types follow
                0 => {
                    self.offers.extend(number(0).map(|id| (id, Vec::new())));
                }
                // enter(serial, surface, x, y, id)
                1 => self.dragged = number(16),
                // leave, drop
                2 | 4 => {
                    let gone = self.dragged.take();
                    self.forget(wire, gone)?;
                }
                // selection(id)
                5 => self.linux_has(wire, number(0))?,
                _ => {}
            }
            return Ok(true);
        }
        if let Some(types) = self.offers.get_mut(&sender) {
            if opcode == 0 {
                types.extend(read_str(payload, 0).map(|(name, _)| name));
            }
            return Ok(true);
        }
        if opcode == 1 && self.is_source_event(sender, payload) {
            // send(type, descriptor)
            let to = wire.take_file();
            if let (Some((type_name, _)), Some(to)) = (read_str(payload, 0), to) {
                self.ask_windows(type_name, to);
            }
            return Ok(true);
        }
        if Some(sender) == self.source {
            if opcode == 2 {
                // cancelled: somebody else has the clipboard now
                self.source = None;
                wire.send(sender, SOURCE_DESTROY, &[], None)?;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn is_source_event(&self, sender: u32, payload: &[u8]) -> bool {
        Some(sender) == self.source && !payload.is_empty()
    }

    fn forget(&mut self, wire: &Wire, offer: Option<u32>) -> Result<(), String> {
        match offer.filter(|id| self.offers.remove(id).is_some()) {
            Some(id) => wire.send(id, OFFER_DESTROY, &[], None),
            None => Ok(()),
        }
    }

    /// The compositor says what is in the clipboard when that changes, and each time before the window gets the keyboard.
    fn linux_has(&mut self, wire: &Wire, offer: Option<u32>) -> Result<(), String> {
        let before = std::mem::replace(&mut self.current, offer);
        if before != offer {
            self.forget(wire, before)?;
        }
        let types = offer.and_then(|id| self.offers.get(&id));
        let types = types.cloned().unwrap_or_default();
        if types.contains(&self.mark) {
            return Ok(());
        }
        // What Windows got while the window was not in front is newer than what was there before that.
        if self.news.is_some() && types == self.last {
            return Ok(());
        }
        self.news = None;
        self.last = types;
        self.tell_windows();
        Ok(())
    }

    fn tell_windows(&self) {
        let Some(windows) = &self.windows else {
            return;
        };
        let list: Vec<What> = What::ALL
            .into_iter()
            .filter(|what| self.type_of(*what).is_some())
            .collect();
        windows.tell(Message::have(&list));
    }

    /// By what name Linux offers it
    fn type_of(&self, what: What) -> Option<&'static str> {
        let has = |name: &&&str| self.last.iter().any(|t| t == **name);
        what.types().iter().find(has).copied()
    }

    fn tell_linux(&mut self, wire: &mut Wire) -> Result<(), String> {
        let (Some(serial), true) = (self.serial, self.device != 0) else {
            return Ok(());
        };
        let Some(list) = self.news.take() else {
            return Ok(());
        };
        if list.is_empty() {
            return match self.source {
                Some(_) => wire.send(self.device, SET_SELECTION, &[0, serial], None),
                None => Ok(()),
            };
        }
        let source = wire.new_id();
        wire.send(self.manager, CREATE_SOURCE, &[source], None)?;
        let types = list.iter().flat_map(|what| what.types()).copied();
        for name in types.chain([self.mark.as_str()]) {
            let mut words = Vec::new();
            push_str(&mut words, name);
            wire.send(source, SOURCE_OFFER, &words, None)?;
        }
        if let Some(old) = self.source.replace(source) {
            wire.send(old, SOURCE_DESTROY, &[], None)?;
        }
        wire.send(self.device, SET_SELECTION, &[source, serial], None)
    }

    fn ask_windows(&mut self, type_name: String, to: OwnedFd) {
        let (Some(what), Some(windows)) = (What::of_type(&type_name), &mut self.windows) else {
            return; // Whoever asked gets nothing.
        };
        windows.last_number += 1;
        let number = windows.last_number;
        windows.askers.insert(
            number,
            Asker {
                what,
                type_name,
                to,
            },
        );
        windows.tell(Message {
            kind: WANT,
            what: what as u32,
            number,
            data: Vec::new(),
        });
    }

    fn ask_linux(&self, wire: &Wire, what: u32, number: u32) -> Result<(), String> {
        let Some(windows) = &self.windows else {
            return Ok(());
        };
        let answer = move |data| Message {
            kind: DATA,
            what,
            number,
            data,
        };
        let known = What::from_number(what).and_then(|w| Some((w, self.type_of(w)?)));
        let (Some((what, name)), Some(offer)) = (known, self.current) else {
            windows.tell(answer(Vec::new()));
            return Ok(());
        };
        let (from, to) = io::pipe().map_err(|e| format!("a pipe for the clipboard: {e}"))?;
        let mut words = Vec::new();
        push_str(&mut words, name);
        wire.send(offer, OFFER_RECEIVE, &words, Some(to.as_raw_fd()))?;
        drop(to);
        let to = windows.to.clone();
        thread::spawn(move || {
            let mut data = Vec::new();
            let read = from.take(MOST_BYTES + 1).read_to_end(&mut data);
            if read.is_err() || data.len() as u64 > MOST_BYTES {
                data.clear();
            }
            let _ = to.send(answer(what.to_windows(data)));
        });
        Ok(())
    }

    /// Goes on with what has come from Windows. The window calls it again and again.
    pub fn turn(&mut self, wire: &mut Wire) -> Result<(), String> {
        if self.device == 0 {
            return Ok(());
        }
        self.look_after_program();
        while let Some(message) = self.windows.as_ref().and_then(|w| w.from.try_recv().ok()) {
            match message.kind {
                HAVE => self.news = Some(message.list()),
                WANT => self.ask_linux(wire, message.what, message.number)?,
                DATA => {
                    let windows = self.windows.as_mut();
                    if let Some(asker) = windows.and_then(|w| w.askers.remove(&message.number)) {
                        thread::spawn(move || {
                            let data = asker.what.to_linux(message.data, &asker.type_name);
                            // It may have changed its mind.
                            let _ = File::from(asker.to).write_all(&data);
                        });
                    }
                }
                _ => {}
            }
        }
        self.tell_linux(wire)
    }

    fn look_after_program(&mut self) {
        if self.windows.as_mut().is_some_and(Windows::has_ended) {
            self.windows = None;
            self.try_at = Instant::now() + RETRY;
        }
        if self.windows.is_none() && Instant::now() >= self.try_at {
            self.try_at = Instant::now() + RETRY;
            self.windows = program().and_then(|path| Windows::start(&path).ok());
            if !self.last.is_empty() {
                self.tell_windows();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_end_as_each_side_wants_them() {
        assert_eq!(lines_to_windows(b"a\nb\r\nc\n"), b"a\r\nb\r\nc\r\n");
        assert_eq!(lines_to_linux(b"a\r\nb\rc\n\r\n"), b"a\nb\rc\n\n");
    }

    fn entry(all: &str, name: &str) -> usize {
        let line = all.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.parse().unwrap()
    }

    #[test]
    fn html_says_where_its_parts_are() {
        for (html, part) in [
            ("<b>\u{e4}</b>", "<b>\u{e4}</b>"),
            ("<HTML><Body class=x>hi</body></HTML>", "hi"),
        ] {
            let all = String::from_utf8(html_to_windows(html)).unwrap();
            let fragment = &all[entry(&all, "StartFragment:")..entry(&all, "EndFragment:")];
            assert_eq!(fragment, part);
            let document = &all[entry(&all, "StartHTML:")..entry(&all, "EndHTML:")];
            assert!(document.to_ascii_lowercase().starts_with("<html><body"));
            assert!(document.to_ascii_lowercase().ends_with("</body></html>"));
            let back = String::from_utf8(html_to_linux(all.as_bytes())).unwrap();
            assert!(back.starts_with("<meta ") && back.ends_with(document));
        }
    }

    #[test]
    fn html_without_a_document_gives_its_part() {
        let text = "Version:1.0\r\nStartHTML:-1\r\nEndHTML:-1\r\nStartFragment:0000000089\r\nEndFragment:0000000091\r\n";
        let all = format!("{text}hi");
        assert!(html_to_linux(all.as_bytes()).ends_with(b"utf-8\">hi"));
        assert!(html_to_linux(b"nonsense").ends_with(b"utf-8\">"));
    }

    #[test]
    fn files_have_a_name_on_each_side() {
        let linux = "# comment\r\nfile:///home/tom/a%20b%25.txt\r\nhttp://x.org/\r\n";
        assert_eq!(files_to_windows(linux), br"Z:\home\tom\a b%.txt");
        assert_eq!(
            files_to_linux("Z:\\tmp\\\u{e4} #\n\\\\srv\\my share\\x", URI_LIST),
            b"file:///tmp/%C3%A4%20%23\r\nsmb://srv/my%20share/x\r\n"
        );
        assert_eq!(
            files_to_linux("Z:\\tmp\\a", COPIED_FILES),
            b"copy\nfile:///tmp/a"
        );
    }

    #[test]
    fn a_message_is_read_as_it_was_written() {
        let message = Message {
            kind: DATA,
            what: What::Text as u32,
            number: 7,
            data: b"abc".to_vec(),
        };
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        Message::have(&[What::Files, What::Text])
            .write(&mut bytes)
            .unwrap();
        let mut rest = bytes.as_slice();
        assert_eq!(Message::read(&mut rest).unwrap(), message);
        let have = Message::read(&mut rest).unwrap();
        assert_eq!(have.list(), [What::Files, What::Text]);
        assert!(Message::read(&mut rest).is_err());
        assert!(Message::read(&mut &bytes[..HEAD + 1]).is_err());
    }

    #[test]
    fn a_type_of_linux_belongs_to_one_thing() {
        let all: Vec<&str> = What::ALL.iter().flat_map(|w| w.types()).copied().collect();
        for (i, name) in all.iter().enumerate() {
            assert!(!all[..i].contains(name));
            assert!(What::of_type(name).is_some());
        }
        assert_eq!(What::of_type("image/jpeg"), None);
    }
}
