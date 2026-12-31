//! The mouse while Windows shows no pointer. A game turns its view with it then, and the edge of the window must not stop that. So the
//! compositor holds the pointer where it is (`zwp_pointer_constraints_v1`) and says how far the mouse has moved
//! (`zwp_relative_pointer_manager_v1`).
//!
//! A pen or the mouse of a virtual machine has places only. It is not held, or nobody would hear of it again, and the way between two
//! places counts as moved.

use crate::wayland::{Wire, read_u32};

pub const LOCKS: &str = "zwp_pointer_constraints_v1";
pub const MOVES: &str = "zwp_relative_pointer_manager_v1";

/// Wayland counts in 256ths.
const PARTS: i32 = 256;

#[derive(Default)]
pub struct MouseLook {
    locks: u32,
    moves: u32,
    /// `zwp_relative_pointer_v1`
    mouse: u32,
    /// `zwp_locked_pointer_v1`
    lock: u32,
    is_held: bool,
    is_on: bool,
    has_moved: bool,
    /// What Windows has not got yet
    parts: [i32; 2],
    /// Since the last `wl_pointer::frame`: there was another place, and a move
    place_came: bool,
    move_came: bool,
    /// The device that somebody uses says how far it moves.
    knows_moves: bool,
}

impl MouseLook {
    pub fn has(&self, interface: &str) -> bool {
        (if interface == LOCKS {
            self.locks
        } else {
            self.moves
        }) != 0
    }

    pub fn attach(&mut self, interface: &str, id: u32) {
        *(if interface == LOCKS {
            &mut self.locks
        } else {
            &mut self.moves
        }) = id;
    }

    pub fn is_on(&self) -> bool {
        self.is_on
    }

    /// Whether the compositor holds the pointer
    pub fn is_held(&self) -> bool {
        self.is_held
    }

    /// Whether Windows has heard of moves since the beginning
    pub fn has_moved(&self) -> bool {
        self.has_moved
    }

    /// Whether the event was one of these objects
    pub fn event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> bool {
        if sender == 0 {
            return false;
        }
        if sender == self.lock {
            self.is_held = opcode == 0; // locked, unlocked
            return true;
        }
        if sender != self.mouse {
            return false;
        }
        // relative_motion(two halves of the time, dx, dy, and both as the mouse says it). Windows makes a fast mouse faster by itself.
        if let (Some(dx), Some(dy)) = (read_u32(payload, 16), read_u32(payload, 20)) {
            self.move_came |= dx | dy != 0;
            if self.is_held {
                self.add([dx as i32, dy as i32]);
            }
        }
        true
    }

    /// The pointer is at another place, so many dots away.
    pub fn pointer_moved(&mut self, (dx, dy): (i32, i32)) {
        self.place_came = true;
        if self.is_on {
            self.add([dx, dy].map(|dots| dots.saturating_mul(PARTS)));
        }
    }

    /// `wl_pointer::frame`: what came belongs together.
    pub fn complete(&mut self) {
        if self.place_came {
            self.knows_moves = self.move_came;
        }
        (self.place_came, self.move_came) = (false, false);
    }

    fn add(&mut self, parts: [i32; 2]) {
        for (sum, more) in self.parts.iter_mut().zip(parts) {
            *sum = sum.saturating_add(more);
        }
    }

    /// What Windows gets of it
    pub fn take_steps(&mut self) -> Option<(i32, i32)> {
        let [dx, dy] = self.parts.map(|parts| parts / PARTS);
        self.parts = self.parts.map(|parts| parts % PARTS);
        let is_step = dx | dy != 0;
        self.has_moved |= is_step;
        is_step.then_some((dx, dy))
    }

    pub fn begin(&mut self, wire: &mut Wire, surface: u32, pointer: u32) -> Result<(), String> {
        const AGAIN_AND_AGAIN: u32 = 2; // whenever the window has the focus
        self.is_on = true;
        if self.lock != 0 || self.locks == 0 || !self.knows_moves || pointer == 0 {
            return Ok(());
        }
        self.lock = wire.new_id();
        // zwp_pointer_constraints_v1::lock_pointer(new id, surface, pointer, everywhere, lifetime)
        wire.send(
            self.locks,
            1,
            &[self.lock, surface, pointer, 0, AGAIN_AND_AGAIN],
            None,
        )
    }

    /// Windows shows its pointer again, at this place of the window.
    pub fn end(&mut self, wire: &Wire, surface: u32, place: [u32; 2]) -> Result<(), String> {
        if self.lock != 0 {
            if self.is_held {
                // zwp_locked_pointer_v1::set_cursor_position_hint, which counts from wl_surface::commit on
                wire.send(self.lock, 1, &place, None)?;
                wire.send(surface, 6, &[], None)?;
            }
            wire.send(self.lock, 0, &[], None)?;
        }
        self.lock = 0;
        self.parts = [0; 2];
        (self.is_on, self.is_held, self.has_moved) = (false, false, false);
        Ok(())
    }

    /// Asks for the moves of the mouse, once.
    pub fn listen(&mut self, wire: &mut Wire, pointer: u32) -> Result<(), String> {
        if self.moves == 0 || self.mouse != 0 || pointer == 0 {
            return Ok(());
        }
        self.mouse = wire.new_id();
        // zwp_relative_pointer_manager_v1::get_relative_pointer(new id, pointer)
        wire.send(self.moves, 1, &[self.mouse, pointer], None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn motion(dx: i32, dy: i32) -> Vec<u8> {
        [0, 0, 7 * PARTS, 7 * PARTS, dx, dy]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect()
    }

    fn look() -> MouseLook {
        MouseLook {
            mouse: 5,
            lock: 6,
            is_on: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_held_mouse_counts_whole_steps_and_keeps_the_rest() {
        let mut look = look();
        assert!(look.event(5, 0, &motion(PARTS, 0)));
        assert_eq!(look.take_steps(), None, "nobody holds it yet");
        assert!(look.event(6, 0, &[]));
        look.event(5, 0, &motion(PARTS + PARTS / 2, -PARTS / 2));
        assert_eq!(look.take_steps(), Some((1, 0)));
        look.event(5, 0, &motion(PARTS / 2, -PARTS / 2));
        assert_eq!(look.take_steps(), Some((1, -1)));
        assert_eq!(look.take_steps(), None);
        assert!(!look.event(7, 0, &[]));
        assert!(!MouseLook::default().event(0, 0, &[]));
    }

    #[test]
    fn places_count_as_moves_while_nobody_holds_the_mouse() {
        let mut look = look();
        look.pointer_moved((3, -4));
        assert_eq!(look.take_steps(), Some((3, -4)));
        assert!(look.has_moved());
        look.is_on = false;
        look.pointer_moved((3, -4));
        assert_eq!(look.take_steps(), None);
    }

    #[test]
    fn only_a_mouse_that_says_how_far_it_moves_can_be_held() {
        let mut look = look();
        look.pointer_moved((1, 1));
        look.complete();
        assert!(!look.knows_moves);
        look.event(5, 0, &motion(PARTS, 0));
        look.pointer_moved((1, 0));
        look.complete();
        assert!(look.knows_moves);
        look.complete();
        assert!(look.knows_moves, "nothing has moved");
    }
}
