//! The full screen, where Windows gets every key.
//!
//! The desktop of Linux keeps some keys for itself, such as the Windows key and Alt+Tab. In a window that is right, or nobody would get
//! out of it with the keyboard. In the full screen they belong to Windows (`zwp_keyboard_shortcuts_inhibit_manager_v1`). Some desktops
//! ask first. Ctrl+Alt+Enter always goes there and back.

use crate::wayland::Wire;

pub const KEYS: &str = "zwp_keyboard_shortcuts_inhibit_manager_v1";

#[derive(Default)]
pub struct FullScreen {
    pub manager: u32,
    /// `zwp_keyboard_shortcuts_inhibitor_v1`, as long as all keys come here
    inhibitor: u32,
}

impl FullScreen {
    /// The window is like this now.
    pub fn follow(
        &mut self,
        wire: &mut Wire,
        is_full: bool,
        surface: u32,
        seat: u32,
    ) -> Result<(), String> {
        if self.manager == 0 || seat == 0 || is_full == (self.inhibitor != 0) {
            return Ok(());
        }
        if is_full {
            self.inhibitor = wire.new_id();
            // inhibit_shortcuts(new id, surface, seat)
            let keys = [self.inhibitor, surface, seat];
            wire.send(self.manager, 1, &keys, None)
        } else {
            // destroy()
            wire.send(std::mem::take(&mut self.inhibitor), 0, &[], None)
        }
    }
}

/// Asks the window manager for the other of the two.
pub fn toggle(wire: &Wire, toplevel: u32, is_full: bool) -> Result<(), String> {
    if is_full {
        wire.send(toplevel, 12, &[], None) // xdg_toplevel::unset_fullscreen
    } else {
        wire.send(toplevel, 11, &[0], None) // xdg_toplevel::set_fullscreen(any output)
    }
}
