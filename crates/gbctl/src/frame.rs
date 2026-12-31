//! The frame of the window where the compositor does not draw one (GNOME): a bar with the usual buttons, and a rim to change the size.
//!
//! Both are surfaces of their own beside that of the screen, so the screen of Windows still goes to the compositor without a copy.
//! The rim cannot be seen. It lies below the others and sticks out on all sides.

use crate::display::{ShmSlot, shm_buffer};
use crate::wayland::{Wire, read_array, read_u32};

pub const PARTS: &str = "wl_subcompositor";
pub const SHAPES: &str = "wp_cursor_shape_manager_v1";

/// In units of the compositor
const BAR: u32 = 36;
const RIM: u32 = 8;
/// So much of an edge belongs to the corner
const CORNER: u32 = 16;
const BUTTON_STEP: f32 = 36.0;
const BUTTON_RADIUS: f32 = 12.0;
const BUTTON_EDGE: f32 = 24.0; // the middle of the last one, from the right
const ROUND: f32 = 12.0;

const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const BUTTON_LEFT: u32 = 0x110;
const BUTTON_RIGHT: u32 = 0x111;
const DOUBLE_CLICK_MS: u32 = 400;

/// `xdg_toplevel::state`
const MAXIMIZED: u32 = 1;
const FULLSCREEN: u32 = 2;
const ACTIVATED: u32 = 4;

/// `xdg_toplevel::resize_edge`
const TOP: u32 = 1;
const BOTTOM: u32 = 2;
const LEFT: u32 = 4;
const RIGHT: u32 = 8;

/// `wp_cursor_shape_device_v1::shape`
const SHAPE_DEFAULT: u32 = 1;
const SHAPE_NS: u32 = 27;
const SHAPE_EW: u32 = 26;
const SHAPE_NESW: u32 = 28;
const SHAPE_NWSE: u32 = 29;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Button {
    Minimize,
    Maximize,
    Close,
}

/// From the right
const BUTTONS: [Button; 3] = [Button::Close, Button::Maximize, Button::Minimize];

/// The button at this place of a bar of this width
fn button_at(width: u32, x: f32, y: f32) -> Option<Button> {
    let middle = BAR as f32 / 2.0;
    BUTTONS.into_iter().enumerate().find_map(|(i, button)| {
        let dx = x - (width as f32 - BUTTON_EDGE - i as f32 * BUTTON_STEP);
        let dy = y - middle;
        (dx * dx + dy * dy <= BUTTON_RADIUS * BUTTON_RADIUS).then_some(button)
    })
}

/// The edges that somebody pulls at this place of the rim. `size` is that of the window with its bar.
fn edges_at((width, height): (u32, u32), x: f32, y: f32) -> u32 {
    let along = |at: f32, length: u32, low: u32, high: u32, reach: f32| {
        let (rim, end) = (RIM as f32, (length + RIM) as f32);
        if at < rim + reach {
            low
        } else if at >= end - reach {
            high
        } else {
            0
        }
    };
    let sides = along(x, width, LEFT, RIGHT, 0.0);
    let ends = along(y, height, TOP, BOTTOM, 0.0);
    let corner = CORNER as f32;
    match (sides, ends) {
        (0, 0) => 0,
        (0, ends) => ends | along(x, width, LEFT, RIGHT, corner),
        (sides, 0) => sides | along(y, height, TOP, BOTTOM, corner),
        (sides, ends) => sides | ends,
    }
}

fn shape_of(edges: u32) -> u32 {
    match edges {
        TOP | BOTTOM => SHAPE_NS,
        LEFT | RIGHT => SHAPE_EW,
        e if e == TOP | RIGHT || e == BOTTOM | LEFT => SHAPE_NESW,
        0 => SHAPE_DEFAULT,
        _ => SHAPE_NWSE,
    }
}

/// How the bar looks
#[derive(Clone, Copy, Debug, PartialEq)]
struct Look {
    is_active: bool,
    is_maximized: bool,
    hot: Option<Button>,
    pressed: Option<Button>,
}

/// Whether a sign covers a place, from the middle of its button
fn sign(button: Button, is_maximized: bool, x: f32, y: f32) -> bool {
    const HALF: f32 = 4.5;
    const LINE: f32 = 0.75;
    let outline = |x: f32, y: f32, half: f32| {
        let far = x.abs().max(y.abs());
        (half - 2.0 * LINE..=half).contains(&far)
    };
    match button {
        Button::Minimize => x.abs() <= HALF && (y - HALF + LINE).abs() <= LINE,
        Button::Maximize if !is_maximized => outline(x, y, HALF),
        Button::Maximize => {
            let front = (x + 1.0, y - 1.0);
            let behind = (x - 1.5, y + 1.5);
            outline(front.0, front.1, HALF - 1.0)
                || outline(behind.0, behind.1, HALF - 1.0)
                    && front.0.abs().max(front.1.abs()) > HALF - 1.0
        }
        Button::Close => {
            let near = (x - y).abs().min((x + y).abs()) <= LINE * std::f32::consts::SQRT_2;
            near && x.abs().max(y.abs()) <= HALF
        }
    }
}

/// Draws a bar of `width` units with `dots` for each. Blue, green, red, alpha, multiplied by alpha
fn paint(pixels: &mut [u8], (wide, high): (u32, u32), width: u32, look: Look) {
    const FINE: usize = 4; // places per dot and direction
    let bar = if look.is_active { 0x30 } else { 0x24 };
    let dots = high as f32 / BAR as f32;
    let first_button = width as f32 - BUTTON_EDGE - BUTTONS.len() as f32 * BUTTON_STEP;
    for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (column, row) = (i as u32 % wide, i as u32 / wide);
        let (x, y) = (column as f32 / dots, row as f32 / dots);
        let is_round = !look.is_maximized && y < ROUND && (x < ROUND || x + ROUND > width as f32);
        if !is_round && x < first_button {
            *pixel = [bar, bar, bar, 255];
            continue;
        }
        let (mut light, mut there) = (0, 0);
        for place in 0..FINE * FINE {
            let part = |n: usize| (n as f32 + 0.5) / FINE as f32 / dots;
            let (x, y) = (x + part(place % FINE), y + part(place / FINE));
            if !look.is_maximized {
                let dx = (ROUND - x).max(x - (width as f32 - ROUND)).max(0.0);
                let dy = (ROUND - y).max(0.0);
                if dx * dx + dy * dy > ROUND * ROUND {
                    continue;
                }
            }
            there += 1;
            light += u32::from(match button_at(width, x, y) {
                None => bar,
                Some(button) => {
                    let at = BUTTONS.iter().position(|b| *b == button).unwrap_or(0) as f32;
                    let middle = width as f32 - BUTTON_EDGE - at * BUTTON_STEP;
                    if sign(button, look.is_maximized, x - middle, y - BAR as f32 / 2.0) {
                        if look.is_active { 0xff } else { 0x90 }
                    } else if look.hot == Some(button) {
                        let is_down = look.pressed == Some(button);
                        bar + if is_down { 0x38 } else { 0x28 }
                    } else {
                        bar + 0x18
                    }
                }
            });
        }
        let all = (FINE * FINE) as u32;
        let grey = (light / all) as u8;
        *pixel = [grey, grey, grey, (there * 255 / all) as u8];
    }
}

/// A surface beside that of the screen
#[derive(Default)]
struct Part {
    surface: u32,
    subsurface: u32,
    viewport: u32,
    /// The picture, and the one before, which may still be shown
    slots: [Option<ShmSlot>; 2],
}

impl Part {
    fn new(wire: &mut Wire, globals: &Globals, screen: u32) -> Result<Part, String> {
        let part = Part {
            surface: wire.new_id(),
            subsurface: wire.new_id(),
            viewport: wire.new_id(),
            slots: [None, None],
        };
        // wl_compositor::create_surface, wl_subcompositor::get_subsurface(id, surface, parent), wp_viewporter::get_viewport
        wire.send(globals.compositor, 0, &[part.surface], None)?;
        let ids = [part.subsurface, part.surface, screen];
        wire.send(globals.subcompositor, 1, &ids, None)?;
        wire.send(globals.viewporter, 1, &[part.viewport, part.surface], None)?;
        // wl_subsurface::set_desync: a button lights up without a new picture of the screen
        wire.send(part.subsurface, 5, &[], None)?;
        Ok(part)
    }

    /// Where it is, seen from the screen
    fn place(&self, wire: &Wire, x: i32, y: i32) -> Result<(), String> {
        wire.send(self.subsurface, 1, &[x as u32, y as u32], None)
    }

    fn show(
        &mut self,
        wire: &mut Wire,
        shm: u32,
        dots: (u32, u32),
        size: (u32, u32),
        paint: impl FnOnce(&mut [u8]),
    ) -> Result<(), String> {
        let mut slot = ShmSlot::new(dots.0 as usize * dots.1 as usize * 4)?;
        paint(slot.as_mut_slice());
        shm_buffer(wire, shm, &mut slot, dots.0, dots.1, WL_SHM_FORMAT_ARGB8888)?;
        // wp_viewport::set_destination, wl_surface::attach, damage, commit
        wire.send(self.viewport, 2, &[size.0, size.1], None)?;
        wire.send(self.surface, 1, &[slot.buffer_id, 0, 0], None)?;
        wire.send(self.surface, 2, &[0, 0, size.0, size.1], None)?;
        wire.send(self.surface, 6, &[], None)?;
        self.slots.swap(0, 1);
        if let Some(old) = self.slots[1].replace(slot) {
            old.destroy(wire)?;
        }
        Ok(())
    }

    fn hide(&self, wire: &Wire) -> Result<(), String> {
        wire.send(self.surface, 1, &[0, 0, 0], None)?;
        wire.send(self.surface, 6, &[], None)
    }
}

/// What the compositor offers, and the objects of the window
#[derive(Clone, Copy, Default)]
pub struct Globals {
    pub compositor: u32,
    pub subcompositor: u32,
    pub viewporter: u32,
    pub shm: u32,
    pub seat: u32,
    pub toplevel: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Under {
    Bar,
    Rim,
}

/// Without `begin` there is no frame, and everything here does nothing.
#[derive(Default)]
pub struct Frame {
    pub subcompositor: u32,
    pub shapes: u32,
    shape_device: u32,
    globals: Globals,
    bar: Part,
    rim: Part,
    exists: bool,
    is_active: bool,
    is_maximized: bool,
    is_fullscreen: bool,
    /// The screen in units of the compositor, and the dots for its bar
    screen: (u32, u32),
    dots: (u32, u32),
    drawn: Option<(Look, (u32, u32))>,
    under: Option<Under>,
    at: (f32, f32),
    entered: u32,
    pressed: Option<Button>,
    clicked_at: Option<u32>,
    pub wants_to_close: bool,
}

impl Frame {
    /// The compositor draws no frame. `screen` is the surface that has the screen.
    pub fn begin(&mut self, wire: &mut Wire, globals: Globals, screen: u32) -> Result<(), String> {
        if self.subcompositor == 0 || globals.viewporter == 0 {
            return Ok(());
        }
        self.globals = Globals {
            subcompositor: self.subcompositor,
            ..globals
        };
        self.rim = Part::new(wire, &self.globals, screen)?;
        // wl_subsurface::place_below(sibling)
        wire.send(self.rim.subsurface, 3, &[screen], None)?;
        self.bar = Part::new(wire, &self.globals, screen)?;
        self.exists = true;
        self.is_active = true;
        Ok(())
    }

    /// How much of the window's height is not screen
    pub fn height(&self) -> u32 {
        if self.exists && !self.is_fullscreen {
            BAR
        } else {
            0
        }
    }

    /// The states of `xdg_toplevel::configure`. The size in the same event counts with them.
    pub fn configure(&mut self, payload: &[u8]) {
        let states = read_array(payload, 8).map_or(&[][..], |(states, _)| states);
        let has = |state: u32| states.as_chunks().0.contains(&state.to_ne_bytes());
        self.is_active = has(ACTIVATED);
        self.is_maximized = has(MAXIMIZED);
        self.is_fullscreen = has(FULLSCREEN);
    }

    pub fn is_fullscreen(&self) -> bool {
        self.is_fullscreen
    }

    /// The screen has this size now. Counts with the next picture of it.
    pub fn arrange(
        &mut self,
        wire: &Wire,
        xdg_surface: u32,
        screen: (u32, u32),
        to_dots: impl Fn((u32, u32)) -> (u32, u32),
    ) -> Result<(), String> {
        if !self.exists {
            return Ok(());
        }
        self.screen = screen;
        self.dots = to_dots((screen.0, BAR));
        self.drawn = None;
        let bar = self.height();
        let above = -(bar as i32);
        self.bar.place(wire, 0, above)?;
        self.rim.place(wire, -(RIM as i32), above - RIM as i32)?;
        // xdg_surface::set_window_geometry(x, y, width, height)
        let geometry = [0, above as u32, screen.0, screen.1 + bar];
        wire.send(xdg_surface, 3, &geometry, None)
    }

    fn look(&self) -> Look {
        let hot = (self.under == Some(Under::Bar))
            .then(|| button_at(self.screen.0, self.at.0, self.at.1))
            .flatten();
        Look {
            is_active: self.is_active,
            is_maximized: self.is_maximized,
            hot,
            pressed: self.pressed,
        }
    }

    /// Draws what is different.
    pub fn draw(&mut self, wire: &mut Wire) -> Result<(), String> {
        let look = self.look();
        if !self.exists || self.drawn == Some((look, self.dots)) || self.screen.0 == 0 {
            return Ok(());
        }
        let is_first = self.drawn.is_none();
        self.drawn = Some((look, self.dots));
        if self.is_fullscreen {
            self.bar.hide(wire)?;
            return self.rim.hide(wire);
        }
        let (shm, dots, width) = (self.globals.shm, self.dots, self.screen.0);
        self.bar.show(wire, shm, dots, (width, BAR), |pixels| {
            paint(pixels, dots, width, look)
        })?;
        if self.is_maximized {
            return self.rim.hide(wire);
        }
        if is_first {
            let size = (width + 2 * RIM, self.screen.1 + BAR + 2 * RIM);
            self.rim.show(wire, shm, (1, 1), size, |_| {})?;
        }
        Ok(())
    }

    /// Something of `wl_pointer`. False: it belongs to the screen.
    pub fn pointer(
        &mut self,
        wire: &mut Wire,
        pointer: u32,
        opcode: u16,
        payload: &[u8],
    ) -> Result<bool, String> {
        if !self.exists {
            return Ok(false);
        }
        let word = |at: usize| read_u32(payload, at).unwrap_or(0);
        let place = |at: usize| word(at) as i32 as f32 / 256.0;
        match opcode {
            0 => {
                // enter(serial, surface, x, y)
                self.under = match word(4) {
                    surface if surface == self.bar.surface => Some(Under::Bar),
                    surface if surface == self.rim.surface => Some(Under::Rim),
                    _ => None,
                };
                if self.under.is_none() {
                    return Ok(false);
                }
                self.entered = word(0);
                self.at = (place(8), place(12));
                if self.shapes != 0 && self.shape_device == 0 {
                    self.shape_device = wire.new_id();
                    // wp_cursor_shape_manager_v1::get_pointer(id, pointer)
                    wire.send(self.shapes, 1, &[self.shape_device, pointer], None)?;
                }
                self.show_shape(wire)?;
            }
            _ if self.under.is_none() => return Ok(false),
            1 => {
                self.under = None;
                self.pressed = None;
            }
            2 => {
                // motion(time, x, y)
                self.at = (place(4), place(8));
                self.show_shape(wire)?;
            }
            3 => self.click(wire, word(0), word(4), word(8), word(12) == 1)?,
            _ => {}
        }
        Ok(true)
    }

    fn edges(&self) -> u32 {
        if self.under != Some(Under::Rim) {
            return 0;
        }
        edges_at((self.screen.0, self.screen.1 + BAR), self.at.0, self.at.1)
    }

    fn show_shape(&self, wire: &Wire) -> Result<(), String> {
        if self.shape_device == 0 {
            return Ok(());
        }
        // wp_cursor_shape_device_v1::set_shape(serial, shape)
        let shape = [self.entered, shape_of(self.edges())];
        wire.send(self.shape_device, 1, &shape, None)
    }

    /// The mouse is on the frame, and the compositor has no pointers to choose from.
    pub fn lacks_pointer(&self) -> bool {
        self.under.is_some() && self.shape_device == 0
    }

    fn click(
        &mut self,
        wire: &Wire,
        serial: u32,
        time: u32,
        button: u32,
        is_down: bool,
    ) -> Result<(), String> {
        let Globals { seat, toplevel, .. } = self.globals;
        if self.under == Some(Under::Rim) {
            let edges = self.edges();
            if button == BUTTON_LEFT && is_down && edges != 0 {
                // xdg_toplevel::resize(seat, serial, edges)
                wire.send(toplevel, 6, &[seat, serial, edges], None)?;
            }
            return Ok(());
        }
        let here = button_at(self.screen.0, self.at.0, self.at.1);
        match (button, is_down, here) {
            (BUTTON_LEFT, true, None) => {
                let is_double = self
                    .clicked_at
                    .is_some_and(|before| time.wrapping_sub(before) <= DOUBLE_CLICK_MS);
                self.clicked_at = (!is_double).then_some(time);
                if is_double {
                    self.toggle_maximized(wire)
                } else {
                    // xdg_toplevel::move(seat, serial)
                    wire.send(toplevel, 5, &[seat, serial], None)
                }
            }
            (BUTTON_LEFT, true, _) => {
                self.pressed = here;
                Ok(())
            }
            (BUTTON_LEFT, false, _) => {
                let pressed = self.pressed.take();
                match pressed.filter(|_| pressed == here) {
                    Some(Button::Close) => self.wants_to_close = true,
                    Some(Button::Maximize) => self.toggle_maximized(wire)?,
                    // xdg_toplevel::set_minimized()
                    Some(Button::Minimize) => wire.send(toplevel, 13, &[], None)?,
                    None => {}
                }
                Ok(())
            }
            (BUTTON_RIGHT, true, None) => {
                // xdg_toplevel::show_window_menu(seat, serial, x, y), seen from the window
                let at = [self.at.0 as i32, self.at.1 as i32 - BAR as i32].map(|n| n as u32);
                wire.send(toplevel, 4, &[seat, serial, at[0], at[1]], None)
            }
            _ => Ok(()),
        }
    }

    fn toggle_maximized(&self, wire: &Wire) -> Result<(), String> {
        // xdg_toplevel::set_maximized(), unset_maximized()
        let request = if self.is_maximized { 10 } else { 9 };
        wire.send(self.globals.toplevel, request, &[], None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buttons_are_where_they_are_drawn() {
        let middle = BAR as f32 / 2.0;
        assert_eq!(button_at(800, 800.0 - 24.0, middle), Some(Button::Close));
        assert_eq!(button_at(800, 800.0 - 60.0, middle), Some(Button::Maximize));
        assert_eq!(button_at(800, 800.0 - 96.0, middle), Some(Button::Minimize));
        assert_eq!(button_at(800, 800.0 - 42.0, middle), None, "between two");
        assert_eq!(button_at(800, 10.0, middle), None);
    }

    #[test]
    fn corners_reach_further_than_the_rim() {
        let at = |x: f32, y: f32| edges_at((100, 80), x, y);
        assert_eq!(at(50.0, 2.0), TOP);
        assert_eq!(at(50.0, 90.0), BOTTOM);
        assert_eq!(at(2.0, 45.0), LEFT);
        assert_eq!(at(110.0, 45.0), RIGHT);
        assert_eq!(at(2.0, 2.0), TOP | LEFT);
        assert_eq!(at(20.0, 2.0), TOP | LEFT);
        assert_eq!(at(110.0, 80.0), BOTTOM | RIGHT);
        assert_eq!(at(50.0, 45.0), 0);
        assert_eq!(shape_of(TOP | LEFT), SHAPE_NWSE);
        assert_eq!(shape_of(BOTTOM | LEFT), SHAPE_NESW);
        assert_eq!(shape_of(LEFT), SHAPE_EW);
    }

    #[test]
    fn a_state_decides_whether_there_is_a_bar() {
        let mut frame = Frame {
            exists: true,
            ..Default::default()
        };
        let event = |states: &[u32]| -> Vec<u8> {
            let mut words = vec![800, 600, states.len() as u32 * 4];
            words.extend(states);
            words.iter().flat_map(|word| word.to_ne_bytes()).collect()
        };
        frame.configure(&event(&[ACTIVATED, MAXIMIZED]));
        assert!(frame.is_active && frame.is_maximized && !frame.is_fullscreen);
        assert_eq!(frame.height(), BAR);
        frame.configure(&event(&[FULLSCREEN]));
        assert!(!frame.is_active && !frame.is_maximized);
        assert_eq!(frame.height(), 0);
        assert_eq!(Frame::default().height(), 0, "the compositor has one");
    }

    #[test]
    fn the_bar_is_round_and_its_buttons_can_be_seen() {
        let look = Look {
            is_active: true,
            is_maximized: false,
            hot: Some(Button::Close),
            pressed: None,
        };
        let size = (400, BAR * 2);
        let mut pixels = vec![0; (size.0 * size.1 * 4) as usize];
        paint(&mut pixels, size, 200, look);
        let at = |x: u32, y: u32| pixels.as_chunks::<4>().0[(y * size.0 + x) as usize];
        assert_eq!(at(0, 0), [0, 0, 0, 0]);
        assert_eq!(at(399, 0)[3], 0);
        assert_eq!(at(100, 0), [0x30, 0x30, 0x30, 255]);
        assert_eq!(at(0, 71)[3], 255, "straight below");
        assert_eq!(at(352, 36), [0xff; 4], "the middle of the cross");
        assert_eq!(at(352, 20), [0x58, 0x58, 0x58, 255], "lit up");
        assert_eq!(at(280, 36), [0x48, 0x48, 0x48, 255]);
        paint(
            &mut pixels,
            size,
            200,
            Look {
                is_maximized: true,
                ..look
            },
        );
        assert_eq!(pixels[3], 255, "no corners at the edge of the screen");
    }
}
