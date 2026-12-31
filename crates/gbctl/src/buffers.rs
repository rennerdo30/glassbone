//! Memory of Linux' graphics driver in a window, without a copy: `zwp_linux_dmabuf_v1` of Wayland.
//!
//! A compositor says which formats and layouts it takes, and answers for each memory whether it could open it. It holds a buffer from
//! the moment it is shown until it says so.

use crate::wayland::{Wire, read_u32};
use glassbone_uapi::GbScreenPicture;
use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, OwnedFd};

pub const INTERFACE: &str = "zwp_linux_dmabuf_v1";
/// The last version that names its formats one by one
pub const VERSION: u32 = 3;

/// Windows shows two or three in turn. More are from before a change of the size.
const MOST: usize = 6;

struct Buffer {
    memory: u64,
    size: (u32, u32),
    id: u32,
    is_held: bool,
}

#[derive(Debug, PartialEq)]
enum Answer {
    Waiting,
    Buffer(u32),
    Refused,
}

#[derive(Default)]
pub struct Buffers {
    manager: u32,
    layouts: BTreeSet<(u32, u64)>,
    buffers: Vec<Buffer>,
    asked: Option<(u32, Answer)>,
    /// The compositor could not open a picture of this format and layout.
    refused: BTreeSet<(u32, u64)>,
}

impl Buffers {
    pub fn is_known(&self) -> bool {
        self.manager != 0
    }

    pub fn attach(&mut self, manager: u32) {
        self.manager = manager;
    }

    /// Whether the compositor probably shows such a picture
    pub fn takes(&self, picture: &GbScreenPicture) -> bool {
        let layout = (picture.format, picture.modifier);
        picture.file >= 0 && self.layouts.contains(&layout) && !self.refused.contains(&layout)
    }

    /// Whether the event was one of these objects
    pub fn event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> bool {
        if sender == self.manager && self.manager != 0 {
            // modifier(format, high half, low half). The other event names formats without a layout.
            if let (1, Some(format), Some(high), Some(low)) = (
                opcode,
                read_u32(payload, 0),
                read_u32(payload, 4),
                read_u32(payload, 8),
            ) {
                self.layouts
                    .insert((format, u64::from(high) << 32 | u64::from(low)));
            }
            return true;
        }
        if let Some((params, answer)) = &mut self.asked
            && *params == sender
        {
            *answer = match (opcode, read_u32(payload, 0)) {
                (0, Some(id)) => Answer::Buffer(id), // created(buffer)
                _ => Answer::Refused,                // failed()
            };
            return true;
        }
        let released = self.buffers.iter_mut().find(|buffer| buffer.id == sender);
        if let Some(buffer) = released {
            buffer.is_held = false;
            return true;
        }
        false
    }

    /// The buffer that shows this memory, if there is one already
    pub fn find(&self, picture: &GbScreenPicture) -> Option<u32> {
        let size = (picture.width, picture.height);
        self.buffers
            .iter()
            .find(|buffer| buffer.memory == picture.memory && buffer.size == size)
            .map(|buffer| buffer.id)
    }

    /// Asks for a buffer. `answer` has it after the compositor has answered.
    pub fn ask(
        &mut self,
        wire: &mut Wire,
        picture: &GbScreenPicture,
        file: &OwnedFd,
    ) -> Result<(), String> {
        let params = wire.new_id();
        // zwp_linux_dmabuf_v1::create_params(id)
        wire.send(self.manager, 1, &[params], None)?;
        // zwp_linux_buffer_params_v1::add(file, plane, offset, pitch, layout high, layout low)
        let plane = [
            0,
            picture.offset,
            picture.pitch,
            (picture.modifier >> 32) as u32,
            picture.modifier as u32,
        ];
        wire.send(params, 1, &plane, Some(file.as_raw_fd()))?;
        // create(width, height, format, flags)
        let picture = [picture.width, picture.height, picture.format, 0];
        wire.send(params, 2, &picture, None)?;
        self.asked = Some((params, Answer::Waiting));
        Ok(())
    }

    pub fn is_answered(&self) -> bool {
        !matches!(self.asked, Some((_, Answer::Waiting)))
    }

    pub fn answer(
        &mut self,
        wire: &Wire,
        picture: &GbScreenPicture,
    ) -> Result<Option<u32>, String> {
        let Some((params, answer)) = self.asked.take() else {
            return Ok(None);
        };
        wire.send(params, 0, &[], None)?; // destroy()
        let Answer::Buffer(id) = answer else {
            self.refused.insert((picture.format, picture.modifier));
            return Ok(None);
        };
        self.buffers.push(Buffer {
            memory: picture.memory,
            size: (picture.width, picture.height),
            id,
            is_held: false,
        });
        self.forget_old(wire)?;
        Ok(Some(id))
    }

    fn forget_old(&mut self, wire: &Wire) -> Result<(), String> {
        while self.buffers.len() > MOST
            && let Some(at) = self.buffers.iter().position(|buffer| !buffer.is_held)
        {
            // wl_buffer::destroy()
            wire.send(self.buffers.remove(at).id, 0, &[], None)?;
        }
        Ok(())
    }

    /// The compositor reads this buffer from now on.
    pub fn is_shown(&mut self, id: u32) {
        if let Some(buffer) = self.buffers.iter_mut().find(|buffer| buffer.id == id) {
            buffer.is_held = true;
        }
    }

    /// Whether the compositor reads no picture but this one
    pub fn is_alone(&self, id: u32) -> bool {
        self.buffers
            .iter()
            .all(|buffer| buffer.id == id || !buffer.is_held)
    }

    pub fn end(&mut self, wire: &Wire) -> Result<(), String> {
        self.buffers
            .drain(..)
            .try_for_each(|buffer| wire.send(buffer.id, 0, &[], None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINEAR: (u32, u64) = (0x3432_5258, 0);

    fn picture(memory: u64) -> GbScreenPicture {
        GbScreenPicture {
            memory,
            format: LINEAR.0,
            modifier: LINEAR.1,
            file: 5,
            width: 4,
            height: 3,
            ..Default::default()
        }
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    fn known() -> Buffers {
        let mut buffers = Buffers::default();
        buffers.attach(9);
        assert!(buffers.event(9, 1, &words(&[LINEAR.0, 0, 0])));
        buffers
    }

    #[test]
    fn only_what_the_compositor_named_goes_to_it() {
        let mut buffers = known();
        assert!(buffers.takes(&picture(1)));
        assert!(!buffers.takes(&GbScreenPicture {
            modifier: 1 << 56,
            ..picture(1)
        }));
        assert!(!buffers.takes(&GbScreenPicture {
            file: -1,
            ..picture(1)
        }));
        buffers.event(9, 1, &words(&[LINEAR.0, 1 << 24, 2]));
        assert!(buffers.layouts.contains(&(LINEAR.0, 1 << 56 | 2)));
        assert!(!buffers.event(10, 0, &[]), "not one of ours");
    }

    #[test]
    fn a_buffer_is_held_until_the_compositor_gives_it_back() {
        let mut buffers = known();
        for id in [20, 21] {
            buffers.buffers.push(Buffer {
                memory: id.into(),
                size: (4, 3),
                id,
                is_held: false,
            });
        }
        assert_eq!(buffers.find(&picture(21)), Some(21));
        assert_eq!(buffers.find(&picture(22)), None);
        buffers.is_shown(20);
        assert!(buffers.is_alone(20) && !buffers.is_alone(21));
        assert!(buffers.event(20, 0, &[]));
        assert!(buffers.is_alone(21));
    }

    #[test]
    fn a_refusal_is_an_answer() {
        let mut buffers = known();
        buffers.asked = Some((30, Answer::Waiting));
        assert!(!buffers.is_answered());
        assert!(buffers.event(30, 1, &[]));
        assert!(buffers.is_answered());
        assert_eq!(buffers.asked, Some((30, Answer::Refused)));
    }
}
