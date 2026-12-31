//! The connection to a Wayland compositor: requests out, events in, both with descriptors.

use std::collections::VecDeque;
use std::env;
use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

pub const DISPLAY: u32 = 1;

const POLLIN: i16 = 0x0001;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const MSG_NOSIGNAL: c_int = 0x4000;
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
const CMSG_HEADER: usize = 16;
const HEADER: usize = 8;
const MOST_FILES: usize = 28; // what a compositor sends at once

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    name_len: u32,
    iov: *mut IoVec,
    iov_len: usize,
    control: *mut c_void,
    control_len: usize,
    flags: c_int,
}

unsafe extern "C" {
    fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: c_int) -> c_int;
}

/// Whether there is something to read, or nothing will ever come any more. The bits that `poll` gives back
pub fn poll_for_input(fd: c_int, timeout_ms: c_int) -> io::Result<i16> {
    let mut one = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    match unsafe { poll(&mut one, 1, timeout_ms) } {
        0 => Ok(0),
        n if n > 0 => Ok(one.revents),
        _ => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(0),
            e => Err(e),
        },
    }
}

/// Waits until one of two descriptors has something, or for this long. Which one it is does not matter.
fn wait_for_either(fds: [c_int; 2], timeout_ms: c_int) -> io::Result<()> {
    let mut both = fds.map(|fd| PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    });
    if unsafe { poll(both.as_mut_ptr(), 2, timeout_ms) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// How long an answer of the compositor may take. One that draws on a busy graphics card needs seconds; one that has
/// ended closes the connection, which is noticed at once.
pub const PATIENCE: Duration = Duration::from_secs(60);

pub fn remaining_ms(deadline: Instant) -> Result<c_int, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("timed out waiting for a Wayland response".into());
    }
    Ok(remaining.as_millis().max(1) as c_int)
}

pub struct Event {
    pub sender: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

pub fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_ne_bytes(bytes.try_into().ok()?))
}

/// The bytes of an array, or of a string with its end, and where the next argument begins
pub fn read_array(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = read_u32(data, at)? as usize;
    let start = at + 4;
    let bytes = data.get(start..start.checked_add(len)?)?;
    Some((bytes, start + len.next_multiple_of(4)))
}

pub fn read_str(data: &[u8], at: usize) -> Option<(String, usize)> {
    let (raw, next) = read_array(data, at)?;
    let text = raw.strip_suffix(&[0]).unwrap_or(raw);
    Some((String::from_utf8_lossy(text).into_owned(), next))
}

pub fn push_str(out: &mut Vec<u32>, s: &str) {
    out.push(s.len() as u32 + 1);
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    out.extend(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_ne_bytes(*c)),
    );
}

pub struct Wire {
    stream: UnixStream,
    next_id: u32,
    unread: Vec<u8>,
    read: usize,
    files: VecDeque<OwnedFd>,
}

impl Wire {
    pub fn connect() -> Result<Self, String> {
        let display = env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".to_string());
        let path = if display.starts_with('/') {
            PathBuf::from(&display)
        } else {
            let runtime = env::var("XDG_RUNTIME_DIR")
                .map_err(|_| "XDG_RUNTIME_DIR is not set (no Wayland session)".to_string())?;
            PathBuf::from(runtime).join(&display)
        };
        let stream = UnixStream::connect(&path)
            .map_err(|e| format!("connect Wayland socket {}: {e}", path.display()))?;
        Self::over(stream)
    }

    fn over(stream: UnixStream) -> Result<Self, String> {
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| format!("set Wayland socket timeout: {e}"))?;
        Ok(Self {
            stream,
            next_id: DISPLAY + 1,
            unread: Vec::with_capacity(8192),
            read: 0,
            files: VecDeque::new(),
        })
    }

    pub fn new_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn send(
        &self,
        object: u32,
        opcode: u16,
        payload: &[u32],
        file: Option<c_int>,
    ) -> Result<(), String> {
        let bytes = (HEADER + payload.len() * 4) as u32;
        let mut words = Vec::with_capacity(2 + payload.len());
        words.extend([object, bytes << 16 | u32::from(opcode)]);
        words.extend_from_slice(payload);
        let mut part = IoVec {
            base: words.as_mut_ptr().cast(),
            len: bytes as usize,
        };
        // As u64, because the header has to be aligned
        let mut control = [0u64; (CMSG_HEADER + 8) / 8];
        control[0] = (CMSG_HEADER + 4) as u64;
        control[1] = (SCM_RIGHTS as u64) << 32 | SOL_SOCKET as u64;
        control[2] = u64::from(file.unwrap_or(-1) as u32);
        let msg = MsgHdr {
            name: ptr::null_mut(),
            name_len: 0,
            iov: &mut part,
            iov_len: 1,
            control: file.map_or(ptr::null_mut(), |_| control.as_mut_ptr().cast()),
            control_len: file.map_or(0, |_| size_of_val(&control)),
            flags: 0,
        };
        let sent = unsafe { sendmsg(self.stream.as_raw_fd(), &msg, MSG_NOSIGNAL) };
        if sent < 0 {
            return Err(format!("wayland sendmsg: {}", io::Error::last_os_error()));
        }
        if sent as usize != bytes as usize {
            return Err("short Wayland request".into());
        }
        Ok(())
    }

    /// Waits for something of the compositor or of another descriptor.
    pub fn wait_with(&self, other: c_int, timeout_ms: c_int) -> Result<(), String> {
        wait_for_either([self.stream.as_raw_fd(), other], timeout_ms)
            .map_err(|e| format!("poll: {e}"))
    }

    /// Takes what the compositor has sent, or waits for it.
    pub fn receive(&mut self, timeout_ms: c_int) -> Result<(), String> {
        let ready = poll_for_input(self.stream.as_raw_fd(), timeout_ms)
            .map_err(|e| format!("wayland poll: {e}"))?;
        if ready == 0 {
            return Ok(());
        }
        if ready & POLLIN == 0 {
            return Err(format!(
                "Wayland socket closed or failed (poll flags {ready:#x})"
            ));
        }
        let mut bytes = [0u8; 4096];
        let mut part = IoVec {
            base: bytes.as_mut_ptr().cast(),
            len: bytes.len(),
        };
        let mut control = [0u64; (CMSG_HEADER + MOST_FILES * 4) / 8];
        let mut msg = MsgHdr {
            name: ptr::null_mut(),
            name_len: 0,
            iov: &mut part,
            iov_len: 1,
            control: control.as_mut_ptr().cast(),
            control_len: size_of_val(&control),
            flags: 0,
        };
        let got = unsafe { recvmsg(self.stream.as_raw_fd(), &mut msg, MSG_CMSG_CLOEXEC) };
        if got < 0 {
            return Err(format!("wayland recvmsg: {}", io::Error::last_os_error()));
        }
        if got == 0 {
            return Err("Wayland compositor disconnected".into());
        }
        // A compositor sends one message with descriptors at a time.
        let is_files = control[1] == (SCM_RIGHTS as u64) << 32 | SOL_SOCKET as u64;
        let len = (control[0] as usize).min(msg.control_len);
        if is_files && len > CMSG_HEADER {
            for i in 0..(len - CMSG_HEADER) / 4 {
                let fd = (control[2 + i / 2] >> (32 * (i % 2))) as u32 as c_int;
                self.files.push_back(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
        self.unread.drain(..self.read);
        self.read = 0;
        self.unread.extend_from_slice(&bytes[..got as usize]);
        Ok(())
    }

    pub fn next_event(&mut self) -> Result<Option<Event>, String> {
        let unread = &self.unread[self.read..];
        let Some((sender, size_and_opcode)) = read_u32(unread, 0).zip(read_u32(unread, 4)) else {
            return Ok(None);
        };
        let size = (size_and_opcode >> 16) as usize;
        if size < HEADER || !size.is_multiple_of(4) {
            return Err("invalid Wayland event length".into());
        }
        let Some(payload) = unread.get(HEADER..size) else {
            return Ok(None);
        };
        let event = Event {
            sender,
            opcode: size_and_opcode as u16,
            payload: payload.to_vec(),
        };
        self.read += size;
        Ok(Some(event))
    }

    /// The descriptor that belongs to an event. Every event that has one has to take it, else the next one gets the wrong one.
    pub fn take_file(&mut self) -> Option<OwnedFd> {
        self.files.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};

    fn pair() -> (Wire, Wire) {
        let (a, b) = UnixStream::pair().unwrap();
        (Wire::over(a).unwrap(), Wire::over(b).unwrap())
    }

    #[test]
    fn a_message_arrives_as_it_was_sent() {
        let (here, mut there) = pair();
        let mut words = vec![7];
        push_str(&mut words, "abc");
        push_str(&mut words, "");
        here.send(19, 3, &words, None).unwrap();
        there.receive(100).unwrap();
        let event = there.next_event().unwrap().unwrap();
        assert_eq!((event.sender, event.opcode), (19, 3));
        assert_eq!(read_u32(&event.payload, 0), Some(7));
        let (text, next) = read_str(&event.payload, 4).unwrap();
        assert_eq!(text, "abc");
        assert_eq!(read_str(&event.payload, next).unwrap().0, "");
        assert!(there.next_event().unwrap().is_none());
        assert!(there.take_file().is_none());
    }

    #[test]
    fn descriptors_come_along_in_order() {
        let (here, mut there) = pair();
        let pipes = [io::pipe().unwrap(), io::pipe().unwrap()];
        for (i, (_, writer)) in pipes.iter().enumerate() {
            here.send(5, 1, &[i as u32], Some(writer.as_raw_fd()))
                .unwrap();
        }
        for (i, (mut reader, writer)) in pipes.into_iter().enumerate() {
            drop(writer);
            while there.files.is_empty() {
                there.receive(100).unwrap();
            }
            let mut file = File::from(there.take_file().unwrap());
            file.write_all(&[i as u8]).unwrap();
            drop(file);
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            assert_eq!(all, [i as u8]);
        }
    }

    #[test]
    fn a_message_in_two_parts_is_one() {
        let (here, mut there) = pair();
        (&here.stream).write_all(&9u32.to_ne_bytes()).unwrap();
        there.receive(100).unwrap();
        assert!(there.next_event().unwrap().is_none());
        (&here.stream)
            .write_all(&[12u32 << 16 | 2, 42].map(u32::to_ne_bytes).concat())
            .unwrap();
        there.receive(100).unwrap();
        let event = there.next_event().unwrap().unwrap();
        assert_eq!((event.sender, event.opcode), (9, 2));
        assert_eq!(event.payload, 42u32.to_ne_bytes());
    }

    #[test]
    fn a_compositor_that_goes_is_not_one_that_is_silent() {
        let (here, mut there) = pair();
        there.receive(0).unwrap();
        drop(here);
        assert!(there.receive(100).is_err());
        assert!(remaining_ms(Instant::now() - Duration::from_secs(1)).is_err());
    }
}
