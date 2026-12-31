//! The frame of the window where the compositor draws none (GNOME).
//!
//! The buttons sit in the empty strip above the page. The rest of the strip moves the window, its edges change its size.

use crate::gfx::{Color, R};
use crate::icons::Icon;
use crate::ui::{Ui, id, theme};
use crate::wl::CursorShape;

/// In logical units
const STRIP: f32 = 30.0;
const EDGE: f32 = 5.0;
/// So much of an edge belongs to the corner
const CORNER: f32 = 18.0;
const BUTTON: f32 = 22.0;
const BUTTON_TOP: f32 = 7.0;
const BUTTON_STEP: f32 = 30.0;
const ROUND: f32 = 10.0;

/// `xdg_toplevel::resize_edge`
const TOP: u32 = 1;
const BOTTOM: u32 = 2;
const LEFT: u32 = 4;
const RIGHT: u32 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Minimize,
    Maximize,
    Close,
}

/// What somebody takes hold of who presses the button of the mouse here
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grip {
    Strip,
    Edges(u32),
}

impl Grip {
    pub fn cursor(self) -> CursorShape {
        match self {
            Grip::Strip => CursorShape::Default,
            Grip::Edges(TOP | BOTTOM) => CursorShape::ResizeNs,
            Grip::Edges(LEFT | RIGHT) => CursorShape::ResizeEw,
            Grip::Edges(e) if e == TOP | LEFT || e == BOTTOM | RIGHT => CursorShape::ResizeNwse,
            Grip::Edges(_) => CursorShape::ResizeNesw,
        }
    }
}

const BUTTONS: [(&str, Icon, Action); 3] = [
    ("window-close", Icon::Cross, Action::Close),
    ("window-maximize", Icon::Maximize, Action::Maximize),
    ("window-minimize", Icon::Minimize, Action::Minimize),
];

/// The place of a button, from the right, in a window of this width. `p` turns logical units into those of the width.
fn button_rect(width: f32, i: usize, p: impl Fn(f32) -> f32) -> R {
    let left = width - p(12.0 + BUTTON + i as f32 * BUTTON_STEP);
    R::new(left, p(BUTTON_TOP), p(BUTTON), p(BUTTON))
}

/// The grip at a place of a window, both in logical units
pub fn grip_at(size: (f32, f32), at: (f32, f32), is_maximized: bool) -> Option<Grip> {
    let side = |at: f32, length: f32, low: u32, high: u32, reach: f32| {
        if at < reach {
            low
        } else if at >= length - reach {
            high
        } else {
            0
        }
    };
    let across = |reach: f32| side(at.0, size.0, LEFT, RIGHT, reach);
    let along = |reach: f32| side(at.1, size.1, TOP, BOTTOM, reach);
    let edges = match (across(EDGE), along(EDGE)) {
        _ if is_maximized => 0,
        (0, 0) => 0,
        (0, end) => end | across(CORNER),
        (side, 0) => side | along(CORNER),
        (side, end) => side | end,
    };
    if edges != 0 {
        return Some(Grip::Edges(edges));
    }
    let is_button = (0..BUTTONS.len()).any(|i| button_rect(size.0, i, |v| v).contains(at.0, at.1));
    (at.1 < STRIP && !is_button).then_some(Grip::Strip)
}

pub fn buttons(ui: &mut Ui, width: f32) -> Option<Action> {
    let mut action = None;
    for (i, (name, icon, does)) in BUTTONS.into_iter().enumerate() {
        let r = button_rect(width, i, |v| ui.p(v));
        let (hot, held, clicked) = ui.interact(id(name), r);
        let light = match (hot, held) {
            (true, true) => 0.22,
            (true, false) => 0.15,
            _ => 0.07,
        };
        ui.fill(r, r.h / 2.0, Color::hex(0xffffff).alpha(light));
        ui.icon(icon, r.cx(), r.cy(), ui.p(14.0), theme::TEXT);
        if clicked {
            action = Some(does);
        }
    }
    action
}

/// Cuts the corners off a finished picture. Its colours are multiplied by alpha.
pub fn round_corners(pixels: &mut [u32], (width, height): (u32, u32), scale: f32) {
    let radius = ROUND * scale;
    let reach = (radius.ceil() as u32).min(width / 2).min(height / 2);
    for y in 0..reach {
        for x in 0..reach {
            let (dx, dy) = (radius - x as f32 - 0.5, radius - y as f32 - 0.5);
            let there = (radius - (dx * dx + dy * dy).sqrt() + 0.5).clamp(0.0, 1.0);
            if there == 1.0 {
                continue;
            }
            for (x, y) in [
                (x, y),
                (width - 1 - x, y),
                (x, height - 1 - y),
                (width - 1 - x, height - 1 - y),
            ] {
                let pixel = &mut pixels[(y * width + x) as usize];
                *pixel = u32::from_ne_bytes(pixel.to_ne_bytes().map(|c| (c as f32 * there) as u8));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_press_moves_the_window_or_changes_its_size() {
        let at = |x: f32, y: f32| grip_at((1000.0, 700.0), (x, y), false);
        assert_eq!(at(400.0, 15.0), Some(Grip::Strip));
        assert_eq!(at(400.0, 40.0), None, "belongs to the page");
        assert_eq!(at(400.0, 1.0), Some(Grip::Edges(TOP)));
        assert_eq!(at(998.0, 300.0), Some(Grip::Edges(RIGHT)));
        assert_eq!(at(998.0, 690.0), Some(Grip::Edges(RIGHT | BOTTOM)));
        assert_eq!(at(10.0, 1.0), Some(Grip::Edges(LEFT | TOP)));
        assert_eq!(at(977.0, 18.0), None, "the cross");
        assert_eq!(at(963.0, 18.0), Some(Grip::Strip), "between two buttons");
        let maximized = grip_at((1000.0, 700.0), (400.0, 1.0), true);
        assert_eq!(maximized, Some(Grip::Strip));
    }

    #[test]
    fn corners_are_cut() {
        let mut pixels = vec![u32::MAX; 100 * 60];
        round_corners(&mut pixels, (100, 60), 1.0);
        for corner in [0, 99, 59 * 100, 59 * 100 + 99] {
            assert_eq!(pixels[corner], 0);
        }
        assert_eq!(pixels[50], u32::MAX);
        assert_eq!(pixels[30 * 100], u32::MAX);
    }
}
