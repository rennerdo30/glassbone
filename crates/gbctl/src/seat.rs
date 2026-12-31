//! What somebody does with the keyboard and the mouse of Linux, in the words of those of Windows.
//!
//! Windows' own drivers send scan codes of the first set, with the prefixes E0 and E1 as flags. The kernel repeats a key that is held.

use crate::wayland::{read_array, read_u32};
use glassbone_uapi::{
    GB_INPUT_KIND_KEYBOARD, GB_KEY_BREAK, GB_KEY_E0, GB_KEY_E1, GB_KEY_MAKE, GB_LOCK_CAPS,
    GB_LOCK_NUM, GB_MOUSE_BUTTON_4_DOWN, GB_MOUSE_BUTTON_5_DOWN, GB_MOUSE_HWHEEL,
    GB_MOUSE_LEFT_BUTTON_DOWN, GB_MOUSE_MIDDLE_BUTTON_DOWN, GB_MOUSE_RIGHT_BUTTON_DOWN,
    GB_MOUSE_WHEEL, GbInputEvent,
};
use std::time::{Duration, Instant};

/// The version of `wl_seat` that this knows. From 8 on the wheel tells parts of its steps.
pub const VERSION: u32 = 8;

/* Numbers of keys in Linux */
const ENTER: u32 = 28;
const LEFT_CTRL: u32 = 29;
const LEFT_SHIFT: u32 = 42;
const RIGHT_SHIFT: u32 = 54;
const LEFT_ALT: u32 = 56;
const CAPS_LOCK: u32 = 58;
const NUM_LOCK: u32 = 69;
const RIGHT_CTRL: u32 = 97;
const PRINT: u32 = 99;
const RIGHT_ALT: u32 = 100;
const PAUSE: u32 = 119;
const LEFT_WIN: u32 = 125;
const RIGHT_WIN: u32 = 126;

const CTRL_CODE: u16 = 0x1D;
const NUM_LOCK_CODE: u16 = 0x45;
const SCROLL_LOCK_CODE: u16 = 0x46;
const ALT_PRINT_CODE: u16 = 0x54;

/// The scan code of a key and its prefix. The table is Microsoft's, "Keyboard Input Overview".
fn scan_code(key: u32) -> Option<(u16, u16)> {
    let plain = |code| Some((code, 0));
    let extended = |code| Some((code, GB_KEY_E0));
    match key {
        // Linux took the numbers of its keys from this set.
        1..=83 | 86..=88 => plain(key as u16),
        85 => plain(0x76),                             // Zenkaku/Hankaku
        89 => plain(0x73),  // the key left of the right Shift in Japan and Brazil
        90 => plain(0x78),  // Katakana
        91 => plain(0x77),  // Hiragana
        92 => plain(0x79),  // Henkan
        93 => plain(0x70),  // Katakana/Hiragana
        94 => plain(0x7B),  // Muhenkan
        95 => plain(0x5C),  // the comma of Japanese number pads
        117 => plain(0x59), // = of the number pad
        121 => plain(0x7E), // the comma of Brazilian number pads
        122 => plain(0x72), // Hangul
        123 => plain(0x71), // Hanja
        124 => plain(0x7D), // Yen
        183..=193 => plain((key - 183) as u16 + 0x64), // F13 to F23
        194 => plain(0x76), // F24
        96 => extended(0x1C), // Enter of the number pad
        RIGHT_CTRL => extended(0x1D),
        98 => extended(0x35), // / of the number pad
        PRINT => extended(0x37),
        RIGHT_ALT => extended(0x38),
        102 => extended(0x47), // Home
        103 => extended(0x48), // up
        104 => extended(0x49), // Page Up
        105 => extended(0x4B), // left
        106 => extended(0x4D), // right
        107 => extended(0x4F), // End
        108 => extended(0x50), // down
        109 => extended(0x51), // Page Down
        110 => extended(0x52), // Insert
        111 => extended(0x53), // Delete
        113 => extended(0x20), // mute
        114 => extended(0x2E), // less volume
        115 => extended(0x30), // more volume
        LEFT_WIN => extended(0x5B),
        RIGHT_WIN => extended(0x5C),
        127 | 139 => extended(0x5D), // menu
        128 => extended(0x68),       // stop loading
        140 => extended(0x21),       // calculator
        144 | 157 => extended(0x6B), // files, this computer
        155 | 215 => extended(0x6C), // mail
        156 => extended(0x66),       // bookmarks
        158 => extended(0x6A),       // back
        159 => extended(0x69),       // forward
        163 => extended(0x19),       // next track
        164 | 207 => extended(0x22), // play and pause
        165 => extended(0x10),       // previous track
        166 => extended(0x24),       // stop playing
        171 | 226 => extended(0x6D), // media player
        172 => extended(0x32),       // home page
        173 => extended(0x67),       // load again
        217 => extended(0x65),       // search
        _ => None,
    }
}

/// The number of an event of `wl_keyboard`, which a request has to name that somebody wants because of it. `Some(None)`: the window
/// has lost the keyboard, and with it the right to such requests.
pub fn serial(opcode: u16, payload: &[u8]) -> Option<Option<u32>> {
    match opcode {
        1 | 3 => Some(read_u32(payload, 0)), // enter, key
        2 => Some(None),                     // leave
        _ => None,
    }
}

fn packet(make_code: u16, flags: u16) -> GbInputEvent {
    GbInputEvent {
        kind: GB_INPUT_KIND_KEYBOARD,
        flags,
        make_code,
        ..Default::default()
    }
}

fn tap(code: u16, prefix: u16) -> [GbInputEvent; 2] {
    [GB_KEY_MAKE, GB_KEY_BREAK].map(|way| packet(code, prefix | way))
}

/// The keyboard, from the events of `wl_keyboard`
#[derive(Default)]
pub struct Keyboard {
    has_focus: bool,
    /// What Windows believes to be down
    down: Vec<u32>,
    /// The locks of Linux as `GB_LOCK_*`, and since when Windows has had no chance to follow
    locks: u32,
    compare_from: Option<Instant>,
    asked_for_full_screen: bool,
}

impl Keyboard {
    /// How long Windows may take to switch a light after its key was pressed
    const TIME_TO_FOLLOW: Duration = Duration::from_millis(300);

    /// Handles an event, and says what Windows gets to know of it. `keymap` has a descriptor, which the caller drops.
    pub fn event(&mut self, opcode: u16, payload: &[u8]) -> Vec<GbInputEvent> {
        match opcode {
            // enter(serial, surface, keys)
            1 => {
                self.has_focus = true;
                let (keys, _) = read_array(payload, 8).unwrap_or_default();
                let held = keys.as_chunks::<4>().0.iter();
                // Alt and the Windows key are not told: when they come up without another key, they open a menu.
                held.map(|key| u32::from_ne_bytes(*key))
                    .filter(|key| [LEFT_CTRL, RIGHT_CTRL, LEFT_SHIFT, RIGHT_SHIFT].contains(key))
                    .flat_map(|key| self.press(key))
                    .collect()
            }
            // leave(serial, surface)
            2 => self.leave(),
            // key(serial, time, key, state)
            3 => match (read_u32(payload, 8), read_u32(payload, 12)) {
                (Some(key), Some(1)) => self.press(key),
                (Some(key), Some(0)) => self.lift(key),
                _ => Vec::new(),
            },
            // modifiers(serial, depressed, latched, locked, group)
            4 => {
                const LOCK: u32 = 1 << 1;
                const MOD2: u32 = 1 << 4;
                let locked = read_u32(payload, 12).unwrap_or(0);
                let light = |modifier, light| if locked & modifier != 0 { light } else { 0 };
                self.locks = light(LOCK, GB_LOCK_CAPS) | light(MOD2, GB_LOCK_NUM);
                self.compare_from = Some(Instant::now() + Self::TIME_TO_FOLLOW);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn is_down(&self, keys: &[u32]) -> bool {
        self.down.iter().any(|key| keys.contains(key))
    }

    /// Whether somebody pressed Ctrl+Alt+Enter since the last question
    pub fn asks_for_full_screen(&mut self) -> bool {
        std::mem::take(&mut self.asked_for_full_screen)
    }

    fn press(&mut self, key: u32) -> Vec<GbInputEvent> {
        if key == ENTER
            && self.is_down(&[LEFT_CTRL, RIGHT_CTRL])
            && self.is_down(&[LEFT_ALT, RIGHT_ALT])
        {
            self.asked_for_full_screen = true;
            return Vec::new();
        }
        if key == PAUSE {
            // It comes up at once. With Ctrl it is another key.
            return if self.is_down(&[LEFT_CTRL, RIGHT_CTRL]) {
                tap(SCROLL_LOCK_CODE, GB_KEY_E0).to_vec()
            } else {
                [GB_KEY_MAKE, GB_KEY_BREAK]
                    .into_iter()
                    .flat_map(|way| {
                        [
                            packet(CTRL_CODE, GB_KEY_E1 | way),
                            packet(NUM_LOCK_CODE, way),
                        ]
                    })
                    .collect()
            };
        }
        if key == PRINT && self.is_down(&[LEFT_ALT, RIGHT_ALT]) {
            return tap(ALT_PRINT_CODE, 0).to_vec();
        }
        let Some((code, prefix)) = scan_code(key) else {
            return Vec::new();
        };
        if !self.down.contains(&key) {
            self.down.push(key);
        }
        vec![packet(code, prefix | GB_KEY_MAKE)]
    }

    fn lift(&mut self, key: u32) -> Vec<GbInputEvent> {
        let Some(at) = self.down.iter().position(|&held| held == key) else {
            return Vec::new();
        };
        self.down.remove(at);
        scan_code(key)
            .map(|(code, prefix)| packet(code, prefix | GB_KEY_BREAK))
            .into_iter()
            .collect()
    }

    /// Another window has the keyboard now. Nobody will say when the keys come up, so they do it now.
    pub fn leave(&mut self) -> Vec<GbInputEvent> {
        self.has_focus = false;
        self.compare_from = None;
        // Alt+Tab goes to Linux, and Windows would only see Alt, which alone opens the menu of a window.
        let opens_menu = self.is_down(&[LEFT_ALT, RIGHT_ALT, LEFT_WIN, RIGHT_WIN]);
        let mut out = Vec::new();
        if opens_menu && !self.is_down(&[LEFT_CTRL, RIGHT_CTRL]) {
            out.extend(tap(CTRL_CODE, 0));
        }
        while let Some(&key) = self.down.last() {
            out.extend(self.lift(key));
        }
        out
    }

    /// Num Lock and Caps Lock are as in Linux. `lights`: what Windows has now, `GB_LOCK_*`
    pub fn compare_locks(&mut self, lights: u32) -> Vec<GbInputEvent> {
        if !self.has_focus || self.is_down(&[CAPS_LOCK, NUM_LOCK]) {
            return Vec::new();
        }
        if self.compare_from.is_none_or(|from| Instant::now() < from) {
            return Vec::new();
        }
        self.compare_from = None;
        [(GB_LOCK_CAPS, CAPS_LOCK), (GB_LOCK_NUM, NUM_LOCK)]
            .into_iter()
            .filter(|(light, _)| (lights ^ self.locks) & light != 0)
            .flat_map(|(_, key)| tap(key as u16, 0))
            .collect()
    }
}

/// One direction of the wheel, between two frames
#[derive(Default)]
struct Turn {
    /// In 120ths of a step
    parts: i32,
    /// The way that a finger went, with 8 bits behind the point, and of a wheel that does not count its steps
    way: i32,
    is_counted: bool,
}

impl Turn {
    const PARTS: i32 = 120;
    /// So long is a part when nobody counts steps. A step is 15 units of the compositor then.
    const WAY_OF_A_PART: i32 = (15 << 8) / Self::PARTS;

    fn take(&mut self) -> i16 {
        if self.is_counted {
            self.way = 0;
        } else {
            self.parts += self.way / Self::WAY_OF_A_PART;
            self.way %= Self::WAY_OF_A_PART;
        }
        self.is_counted = false;
        std::mem::take(&mut self.parts).clamp(i16::MIN.into(), i16::MAX.into()) as i16
    }
}

/// The buttons and the wheel, from the events of `wl_pointer`
#[derive(Default)]
pub struct Mouse {
    down: u16,
    turns: [Turn; 2],
}

impl Mouse {
    /// The bit of a button, or 0. A button that is up already does not come up again.
    pub fn button(&mut self, button: u32, is_down: bool) -> u16 {
        let bit = match button {
            0x110 => GB_MOUSE_LEFT_BUTTON_DOWN,
            0x111 => GB_MOUSE_RIGHT_BUTTON_DOWN,
            0x112 => GB_MOUSE_MIDDLE_BUTTON_DOWN,
            0x113 | 0x116 => GB_MOUSE_BUTTON_4_DOWN, // back
            0x114 | 0x115 => GB_MOUSE_BUTTON_5_DOWN, // forward
            _ => return 0,
        };
        if is_down {
            self.down |= bit;
            return bit;
        }
        let was_down = self.down & bit;
        self.down &= !bit;
        was_down << 1
    }

    /// The mouse has left the window, and nobody will say when its buttons come up.
    pub fn leave(&mut self) -> u16 {
        std::mem::take(&mut self.down) << 1
    }

    /// `axis`, `axis_discrete` and `axis_value120`
    pub fn turn(&mut self, opcode: u16, payload: &[u8]) {
        let at = if opcode == 4 { 4 } else { 0 };
        let (Some(axis), Some(value)) = (read_u32(payload, at), read_u32(payload, at + 4)) else {
            return;
        };
        let (Some(turn), value) = (self.turns.get_mut(axis as usize), value as i32) else {
            return;
        };
        match opcode {
            4 => turn.way = turn.way.saturating_add(value),
            8 => {
                turn.parts = turn.parts.saturating_add(value.saturating_mul(Turn::PARTS));
                turn.is_counted = true;
            }
            9 => {
                turn.parts = turn.parts.saturating_add(value);
                turn.is_counted = true;
            }
            _ => {}
        }
    }

    /// What Windows gets of it: which wheel, and how far. Down is less than 0 there, and right is more.
    pub fn turned(&mut self) -> impl Iterator<Item = (u16, i16)> + use<> {
        let [down, right] = &mut self.turns;
        [
            (GB_MOUSE_WHEEL, down.take().saturating_neg()),
            (GB_MOUSE_HWHEEL, right.take()),
        ]
        .into_iter()
        .filter(|&(_, far)| far != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_ne_bytes()).collect()
    }

    fn short(events: Vec<GbInputEvent>) -> Vec<(u16, u16)> {
        events.iter().map(|e| (e.make_code, e.flags)).collect()
    }

    fn key(keyboard: &mut Keyboard, key: u32, is_down: bool) -> Vec<(u16, u16)> {
        short(keyboard.event(3, &words(&[0, 0, key, is_down.into()])))
    }

    #[test]
    fn keys_have_the_codes_of_a_keyboard_of_windows() {
        let mut k = Keyboard::default();
        assert_eq!(key(&mut k, 30, true), [(0x1E, GB_KEY_MAKE)]);
        assert_eq!(key(&mut k, 30, false), [(0x1E, GB_KEY_BREAK)]);
        assert_eq!(key(&mut k, 111, true), [(0x53, GB_KEY_E0)]);
        assert_eq!(key(&mut k, 111, false), [(0x53, GB_KEY_E0 | GB_KEY_BREAK)]);
        assert_eq!(key(&mut k, 193, true), [(0x6E, GB_KEY_MAKE)]);
        assert_eq!(key(&mut k, 500, true), []);
        assert_eq!(key(&mut k, 500, false), []);
    }

    #[test]
    fn pause_comes_up_at_once_and_is_break_with_ctrl() {
        let mut k = Keyboard::default();
        let pause = [
            (0x1D, GB_KEY_E1),
            (0x45, 0),
            (0x1D, GB_KEY_E1 | GB_KEY_BREAK),
            (0x45, GB_KEY_BREAK),
        ];
        assert_eq!(key(&mut k, PAUSE, true), pause);
        assert_eq!(key(&mut k, PAUSE, false), []);
        key(&mut k, LEFT_CTRL, true);
        let broken = [(0x46, GB_KEY_E0), (0x46, GB_KEY_E0 | GB_KEY_BREAK)];
        assert_eq!(key(&mut k, PAUSE, true), broken);
    }

    #[test]
    fn ctrl_alt_enter_is_not_for_windows() {
        let mut k = Keyboard::default();
        assert_eq!(key(&mut k, ENTER, true), [(0x1C, GB_KEY_MAKE)]);
        assert_eq!(key(&mut k, ENTER, false), [(0x1C, GB_KEY_BREAK)]);
        key(&mut k, LEFT_CTRL, true);
        key(&mut k, LEFT_ALT, true);
        assert!(!k.asks_for_full_screen());
        assert_eq!(key(&mut k, ENTER, true), []);
        assert_eq!(key(&mut k, ENTER, false), []);
        assert!(k.asks_for_full_screen());
        assert!(!k.asks_for_full_screen(), "once");
    }

    #[test]
    fn a_window_that_loses_the_keyboard_holds_no_key() {
        let mut k = Keyboard::default();
        key(&mut k, 30, true);
        assert_eq!(short(k.event(2, &words(&[0, 0]))), [(0x1E, GB_KEY_BREAK)]);
        assert_eq!(key(&mut k, 30, false), [], "it is up already");
        key(&mut k, LEFT_ALT, true);
        assert_eq!(
            short(k.leave()),
            [
                (0x1D, GB_KEY_MAKE),
                (0x1D, GB_KEY_BREAK),
                (0x38, GB_KEY_BREAK)
            ],
            "Alt alone would open the menu"
        );
    }

    #[test]
    fn a_window_that_gets_the_keyboard_knows_of_ctrl_and_shift() {
        let mut k = Keyboard::default();
        let enter = words(&[0, 0, 12, LEFT_ALT, LEFT_SHIFT, 30]);
        assert_eq!(short(k.event(1, &enter)), [(0x2A, GB_KEY_MAKE)]);
        assert_eq!(key(&mut k, LEFT_ALT, false), []);
        assert_eq!(key(&mut k, LEFT_SHIFT, false), [(0x2A, GB_KEY_BREAK)]);
    }

    #[test]
    fn locks_follow_linux_after_a_moment() {
        let mut k = Keyboard::default();
        k.event(1, &words(&[0, 0, 0]));
        k.event(4, &words(&[0, 0, 0, 1 << 4, 0]));
        assert_eq!(short(k.compare_locks(GB_LOCK_CAPS)), []);
        let later = |k: &mut Keyboard| k.compare_from = Some(Instant::now());
        later(&mut k);
        assert_eq!(
            short(k.compare_locks(GB_LOCK_CAPS)),
            [
                (0x3A, GB_KEY_MAKE),
                (0x3A, GB_KEY_BREAK),
                (0x45, GB_KEY_MAKE),
                (0x45, GB_KEY_BREAK)
            ]
        );
        assert_eq!(short(k.compare_locks(0)), [], "only once");
        later(&mut k);
        assert_eq!(short(k.compare_locks(GB_LOCK_NUM)), []);
        later(&mut k);
        key(&mut k, NUM_LOCK, true);
        assert_eq!(short(k.compare_locks(0)), [], "it is just being pressed");
    }

    #[test]
    fn the_wheel_counts_steps_and_parts_of_them() {
        let mut m = Mouse::default();
        m.turn(4, &words(&[0, 0, 10 << 8]));
        m.turn(8, &words(&[0, 1]));
        assert_eq!(m.turned().collect::<Vec<_>>(), [(GB_MOUSE_WHEEL, -120)]);
        m.turn(4, &words(&[0, 0, (-10i32 << 8) as u32]));
        m.turn(9, &words(&[0, -30i32 as u32]));
        m.turn(9, &words(&[1, 120]));
        assert_eq!(
            m.turned().collect::<Vec<_>>(),
            [(GB_MOUSE_WHEEL, 30), (GB_MOUSE_HWHEEL, 120)]
        );
        assert_eq!(m.turned().count(), 0);
    }

    #[test]
    fn a_slow_finger_moves_the_wheel_too() {
        let mut m = Mouse::default();
        let mut all = 0;
        for _ in 0..48 {
            m.turn(4, &words(&[0, 0, 20])); // less than one part
            all += m.turned().map(|(_, far)| i32::from(far)).sum::<i32>();
        }
        assert_eq!(all, -30);
    }

    #[test]
    fn a_button_comes_up_once() {
        let mut m = Mouse::default();
        assert_eq!(m.button(0x110, true), 0x0001);
        assert_eq!(m.button(0x110, false), 0x0002);
        assert_eq!(m.button(0x110, false), 0);
        assert_eq!(m.button(0x112, true), 0x0010);
        assert_eq!(m.leave(), 0x0020);
        assert_eq!(m.button(0x112, false), 0);
    }
}
