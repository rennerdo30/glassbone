//! The screens of Linux, and how many pictures the one with the window shows.
//!
//! Windows believes that its monitor is the window. Games that wait for the monitor are as fast as it says.

use crate::wayland::read_u32;

pub const INTERFACE: &str = "wl_output";

struct Screen {
    /// Its number among the globals of the compositor
    name: u32,
    id: u32,
    /// Pictures in 1000 seconds; 0: unknown
    refresh: u32,
    has_window: bool,
}

#[derive(Default)]
pub struct Screens(Vec<Screen>);

impl Screens {
    pub fn add(&mut self, name: u32, id: u32) {
        self.0.push(Screen {
            name,
            id,
            refresh: 0,
            has_window: false,
        });
    }

    pub fn remove(&mut self, name: u32) {
        self.0.retain(|screen| screen.name != name);
    }

    /// Whether this was an event of a screen
    pub fn event(&mut self, sender: u32, opcode: u16, payload: &[u8]) -> bool {
        const MODE: u16 = 1; // mode(flags, width, height, refresh)
        const CURRENT: u32 = 1;
        let Some(screen) = self.0.iter_mut().find(|screen| screen.id == sender) else {
            return false;
        };
        if opcode == MODE
            && read_u32(payload, 0).is_some_and(|flags| flags & CURRENT != 0)
            && let Some(refresh) = read_u32(payload, 12)
        {
            screen.refresh = refresh;
        }
        true
    }

    /// An event of the window's surface: enter(output) or leave(output)
    pub fn window(&mut self, opcode: u16, payload: &[u8]) {
        let id = read_u32(payload, 0);
        if let Some(screen) = self.0.iter_mut().find(|screen| Some(screen.id) == id) {
            match opcode {
                0 => screen.has_window = true,
                1 => screen.has_window = false,
                _ => {}
            }
        }
    }

    /// Pictures in 1000 seconds on the fastest screen that has a part of the window; 0: unknown
    pub fn refresh(&self) -> u32 {
        let with_window = self.0.iter().filter(|screen| screen.has_window);
        with_window.map(|screen| screen.refresh).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    #[test]
    fn the_fastest_screen_with_the_window_counts() {
        let mut screens = Screens::default();
        screens.add(1, 10);
        screens.add(2, 20);
        assert!(screens.event(10, 1, &words(&[3, 1920, 1080, 59_951])));
        assert!(screens.event(20, 1, &words(&[1, 2560, 1440, 143_912])));
        assert!(screens.event(20, 1, &words(&[0, 1024, 768, 200_000]))); // could be, but is not
        assert!(!screens.event(30, 1, &words(&[1, 1, 1, 1])));
        assert_eq!(screens.refresh(), 0);
        screens.window(0, &words(&[10]));
        assert_eq!(screens.refresh(), 59_951);
        screens.window(0, &words(&[20]));
        assert_eq!(screens.refresh(), 143_912);
        screens.window(1, &words(&[20]));
        assert_eq!(screens.refresh(), 59_951);
        screens.remove(1);
        assert_eq!(screens.refresh(), 0);
    }
}
