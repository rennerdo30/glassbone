//! Immediate-mode widget layer: theme, input state, hit-testing, buttons,
//! text fields, toggles, segmented controls, pills and scroll views.
//!
//! Every input event runs a "dry" pass (layout + hit-testing, no pixels) so
//! clicks are resolved against exactly what is on screen; the visible frame is
//! then painted once per batch of events.

use crate::font::Font;
use crate::gfx::{Canvas, Color, R};
use crate::icons::{self, Icon};
use crate::wl::CursorShape;
use crate::xkb::{KeyInfo, keysym};
use std::collections::HashMap;

pub mod theme {
    use crate::gfx::Color;
    pub const BG_TOP: Color = Color::hex(0x0d121c);
    pub const BG_BOTTOM: Color = Color::hex(0x101726);
    pub const SIDEBAR_GLASS: Color = Color::hexa(0x0a0e17, 214);
    pub const SIDEBAR_SOLID: Color = Color::hex(0x0a0e17);
    pub const SIDEBAR_EDGE: Color = Color::hexa(0xffffff, 16);
    pub const CARD: Color = Color::hex(0x151c2a);
    pub const CARD_TOP: Color = Color::hex(0x182032);
    pub const CARD_BORDER: Color = Color::hexa(0xffffff, 18);
    pub const CARD_SHADOW: Color = Color::hexa(0x000000, 90);
    pub const ROW_ALT: Color = Color::hexa(0xffffff, 6);
    pub const HOVER: Color = Color::hexa(0xffffff, 12);
    pub const PRESS: Color = Color::hexa(0xffffff, 20);
    pub const FIELD: Color = Color::hex(0x0e1420);
    pub const FIELD_BORDER: Color = Color::hexa(0xffffff, 26);
    pub const TEXT: Color = Color::hex(0xe8edf7);
    pub const TEXT_DIM: Color = Color::hex(0x9aa6bd);
    pub const TEXT_FAINT: Color = Color::hex(0x637089);
    pub const ACCENT: Color = Color::hex(0x3daee9);
    pub const ACCENT_2: Color = Color::hex(0x7c6cf0);
    pub const SUCCESS: Color = Color::hex(0x34d399);
    pub const WARNING: Color = Color::hex(0xfbbf24);
    pub const DANGER: Color = Color::hex(0xf87171);
    pub const NEUTRAL: Color = Color::hex(0x8792a8);
}

pub type Id = u64;

pub fn id(s: &str) -> Id {
    // FNV-1a: stable, cheap, no dependency.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn idn(s: &str, n: u64) -> Id {
    id(s) ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[derive(Default)]
pub struct Input {
    pub mouse: (f32, f32),
    pub mouse_in: bool,
    pub down: bool,
    pub pressed: bool,
    pub released: bool,
    pub right_pressed: bool,
    pub scroll: f32,
    pub keys: Vec<KeyInfo>,
    pub paste: Option<String>,
}

impl Input {
    pub fn clear_transient(&mut self) {
        self.pressed = false;
        self.released = false;
        self.right_pressed = false;
        self.scroll = 0.0;
        self.keys.clear();
        self.paste = None;
    }
}

/// Persistent widget state owned by the application across frames.
#[derive(Default)]
pub struct UiState {
    pub active: Option<Id>,
    pub focus: Option<Id>,
    pub scroll: HashMap<Id, f32>,
    /// Maximum offset per scroll view from the previous pass (for clamping jumps).
    pub scroll_max: HashMap<Id, f32>,
    pub scroll_drag: Option<(Id, f32, f32)>,
    pub wants_copy: Option<String>,
    pub wants_paste: bool,
    pub caret_visible: bool,
}

#[derive(Default, Clone)]
pub struct TextField {
    pub text: String,
    pub caret: usize,
    pub select_all: bool,
    pub scroll_x: f32,
}

impl TextField {
    pub fn with(text: &str) -> TextField {
        TextField {
            text: text.to_string(),
            caret: text.len(),
            select_all: false,
            scroll_x: 0.0,
        }
    }
    pub fn set(&mut self, text: &str) {
        self.text = text.to_string();
        self.caret = self.text.len();
        self.select_all = false;
    }
    fn insert(&mut self, s: &str) {
        if self.select_all {
            self.text.clear();
            self.caret = 0;
            self.select_all = false;
        }
        let clean: String = s.chars().filter(|c| !c.is_control()).collect();
        self.text.insert_str(self.caret, &clean);
        self.caret += clean.len();
    }
    fn prev_boundary(&self) -> usize {
        self.text[..self.caret]
            .char_indices()
            .last()
            .map_or(0, |(i, _)| i)
    }
    fn next_boundary(&self) -> usize {
        self.text[self.caret..]
            .chars()
            .next()
            .map_or(self.caret, |c| self.caret + c.len_utf8())
    }
}

#[derive(Default)]
pub struct FieldResponse {
    pub changed: bool,
    pub submitted: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Btn {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Neutral,
    Info,
}

impl Tone {
    pub fn color(self) -> Color {
        match self {
            Tone::Good => theme::SUCCESS,
            Tone::Warn => theme::WARNING,
            Tone::Bad => theme::DANGER,
            Tone::Neutral => theme::NEUTRAL,
            Tone::Info => theme::ACCENT,
        }
    }
}

pub struct Ui<'a, 'b> {
    pub c: &'a mut Canvas<'b>,
    pub inp: &'a mut Input,
    pub st: &'a mut UiState,
    pub s: f32,
    pub dry: bool,
    /// Compositor blurs behind translucent areas.
    pub glass: bool,
    pub cursor: CursorShape,
    hovered_scroll: Option<Id>,
    /// Set when a widget consumed the press this pass (so background clicks can unfocus).
    press_consumed: bool,
}

impl<'a, 'b> Ui<'a, 'b> {
    pub fn new(
        c: &'a mut Canvas<'b>,
        inp: &'a mut Input,
        st: &'a mut UiState,
        s: f32,
        dry: bool,
    ) -> Self {
        Ui {
            c,
            inp,
            st,
            s,
            dry,
            glass: false,
            cursor: CursorShape::Default,
            hovered_scroll: None,
            press_consumed: false,
        }
    }

    /// Logical → physical.
    #[inline]
    pub fn p(&self, v: f32) -> f32 {
        (v * self.s).round()
    }

    pub fn px(&self, logical_font: f32) -> u32 {
        (logical_font * self.s).round().max(6.0) as u32
    }

    pub fn hover(&self, r: R) -> bool {
        self.inp.mouse_in
            && r.contains(self.inp.mouse.0, self.inp.mouse.1)
            && self.c.clip().contains(self.inp.mouse.0, self.inp.mouse.1)
    }

    /// Core click behaviour: returns (hovered, held, clicked).
    pub fn interact(&mut self, wid: Id, r: R) -> (bool, bool, bool) {
        let hot = self.hover(r);
        if hot && self.inp.pressed {
            self.st.active = Some(wid);
            self.press_consumed = true;
        }
        let held = self.st.active == Some(wid) && self.inp.down;
        let mut clicked = false;
        if self.inp.released && self.st.active == Some(wid) {
            clicked = hot;
            self.st.active = None;
        }
        if hot {
            self.cursor = CursorShape::Pointer;
        }
        (hot, held, clicked)
    }

    /// Call after building the frame: clears focus when clicking empty space.
    pub fn finish(&mut self) {
        if self.inp.pressed && !self.press_consumed {
            self.st.focus = None;
        }
        if self.inp.released {
            self.st.active = None;
            self.st.scroll_drag = None;
        }
    }

    // ---- painting helpers (no-ops in dry passes) ----

    pub fn fill(&mut self, r: R, rad: f32, c: Color) {
        if !self.dry {
            self.c.rrect(r, rad, c);
        }
    }

    pub fn border(&mut self, r: R, rad: f32, w: f32, c: Color) {
        if !self.dry {
            self.c.rrect_border(r, rad, w, c);
        }
    }

    pub fn icon(&mut self, ic: Icon, cx: f32, cy: f32, size: f32, c: Color) {
        if !self.dry {
            icons::draw(self.c, ic, cx, cy, size, c);
        }
    }

    /// Text vertically centred in `r`, left aligned.
    pub fn label(&mut self, font: Font, size: f32, r: R, t: &str, c: Color) -> f32 {
        let px = self.px(size);
        if self.dry {
            return self.c.measure(font, px, t);
        }
        self.c.text_in(font, px, r, t, c)
    }

    /// Text that is shortened with an ellipsis to fit `r.w`.
    pub fn label_fit(&mut self, font: Font, size: f32, r: R, t: &str, c: Color, middle: bool) {
        let px = self.px(size);
        if self.dry {
            return;
        }
        let s = self.c.ellipsize(font, px, t, r.w, middle);
        self.c.text_in(font, px, r, &s, c);
    }

    pub fn label_right(&mut self, font: Font, size: f32, r: R, t: &str, c: Color) {
        let w = self.measure(font, size, t);
        self.label(font, size, R::new(r.right() - w, r.y, w, r.h), t, c);
    }

    pub fn label_center(&mut self, font: Font, size: f32, r: R, t: &str, c: Color) {
        let w = self.measure(font, size, t);
        self.label(font, size, R::new(r.cx() - w * 0.5, r.y, w, r.h), t, c);
    }

    pub fn measure(&mut self, font: Font, size: f32, t: &str) -> f32 {
        let px = self.px(size);
        self.c.measure(font, px, t)
    }

    // ---- composite widgets ----

    pub fn card(&mut self, r: R) {
        if self.dry {
            return;
        }
        let rad = self.p(14.0);
        self.c.shadow(
            R::new(r.x, r.y + self.p(6.0), r.w, r.h),
            rad,
            self.p(18.0),
            theme::CARD_SHADOW,
        );
        self.c.rrect_vgrad(r, rad, theme::CARD_TOP, theme::CARD);
        self.c
            .rrect_border(r, rad, self.p(1.0).max(1.0), theme::CARD_BORDER);
    }

    /// Card header: title + optional subtitle; returns the remaining body rect.
    pub fn card_header(
        &mut self,
        r: R,
        icon: Option<Icon>,
        title: &str,
        subtitle: Option<&str>,
    ) -> R {
        let pad = self.p(20.0);
        let mut x = r.x + pad;
        let hy = r.y + self.p(18.0);
        let hh = self.p(24.0);
        if let Some(ic) = icon {
            let box_r = R::new(x, hy - self.p(2.0), self.p(28.0), self.p(28.0));
            self.fill(box_r, self.p(8.0), theme::ACCENT.alpha(0.14));
            self.icon(ic, box_r.cx(), box_r.cy(), self.p(16.0), theme::ACCENT);
            x += self.p(38.0);
        }
        self.label(
            Font::Semibold,
            14.5,
            R::new(x, hy, r.w, hh),
            title,
            theme::TEXT,
        );
        let mut body_y = hy + hh + self.p(12.0);
        if let Some(sub) = subtitle {
            let sr = R::new(
                r.x + pad,
                hy + hh + self.p(2.0),
                r.w - 2.0 * pad,
                self.p(18.0),
            );
            self.label_fit(Font::Regular, 12.5, sr, sub, theme::TEXT_DIM, false);
            body_y += self.p(16.0);
        }
        R::new(
            r.x + pad,
            body_y,
            r.w - 2.0 * pad,
            (r.bottom() - body_y - pad).max(0.0),
        )
    }

    pub fn button(&mut self, wid: Id, r: R, label: &str, icon: Option<Icon>, kind: Btn) -> bool {
        self.button_ex(wid, r, label, icon, kind, true)
    }

    pub fn button_ex(
        &mut self,
        wid: Id,
        r: R,
        label: &str,
        icon: Option<Icon>,
        kind: Btn,
        enabled: bool,
    ) -> bool {
        let (hot, held, clicked) = if enabled {
            self.interact(wid, r)
        } else {
            (false, false, false)
        };
        if !enabled && self.hover(r) {
            self.cursor = CursorShape::Default;
        }
        let rad = self.p(9.0);
        if !self.dry {
            let k = if held {
                0.85
            } else if hot {
                1.12
            } else {
                1.0
            };
            let dim = if enabled { 1.0 } else { 0.45 };
            match kind {
                Btn::Primary => {
                    let a = scale_color(theme::ACCENT, k).alpha(dim);
                    let b = scale_color(theme::ACCENT_2, k).alpha(dim);
                    if enabled {
                        self.c.shadow(
                            R::new(r.x, r.y + self.p(3.0), r.w, r.h),
                            rad,
                            self.p(10.0),
                            theme::ACCENT.alpha(0.25),
                        );
                    }
                    let (x0, w) = (r.x, r.w.max(1.0));
                    self.c
                        .sdf(r, &|x, y| crate::gfx::sd_rrect(x, y, &r, rad), &|x, _| {
                            a.lerp(b, (x - x0) / w)
                        });
                }
                Btn::Secondary => {
                    let base = Color::hexa(
                        0xffffff,
                        if held {
                            22
                        } else if hot {
                            18
                        } else {
                            11
                        },
                    )
                    .alpha(dim);
                    self.c.rrect(r, rad, base);
                    self.c
                        .rrect_border(r, rad, 1.0, Color::hexa(0xffffff, 20).alpha(dim));
                }
                Btn::Ghost => {
                    if hot || held {
                        self.c
                            .rrect(r, rad, if held { theme::PRESS } else { theme::HOVER });
                    }
                }
                Btn::Danger => {
                    let base = theme::DANGER.alpha(
                        if held {
                            0.30
                        } else if hot {
                            0.24
                        } else {
                            0.15
                        } * dim,
                    );
                    self.c.rrect(r, rad, base);
                    self.c
                        .rrect_border(r, rad, 1.0, theme::DANGER.alpha(0.35 * dim));
                }
            }
        }
        let fg = match kind {
            Btn::Primary => Color::hex(0xffffff),
            Btn::Danger => Color::hex(0xfecaca),
            _ => theme::TEXT,
        }
        .alpha(if enabled { 1.0 } else { 0.5 });
        let font_sz = 13.0;
        let tw = if label.is_empty() {
            0.0
        } else {
            self.measure(Font::Medium, font_sz, label)
        };
        let isz = self.p(16.0);
        let gap = if icon.is_some() && !label.is_empty() {
            self.p(8.0)
        } else {
            0.0
        };
        let total = tw + gap + if icon.is_some() { isz } else { 0.0 };
        let mut x = r.cx() - total * 0.5;
        if let Some(ic) = icon {
            self.icon(ic, x + isz * 0.5, r.cy(), isz, fg);
            x += isz + gap;
        }
        if !label.is_empty() {
            self.label(Font::Medium, font_sz, R::new(x, r.y, tw, r.h), label, fg);
        }
        clicked
    }

    /// Width a button needs for its label and icon.
    pub fn button_width(&mut self, label: &str, icon: bool) -> f32 {
        let tw = if label.is_empty() {
            0.0
        } else {
            self.measure(Font::Medium, 13.0, label)
        };
        let iw = if icon {
            self.p(16.0) + if label.is_empty() { 0.0 } else { self.p(8.0) }
        } else {
            0.0
        };
        tw + iw + self.p(if label.is_empty() { 20.0 } else { 32.0 })
    }

    pub fn pill(&mut self, x: f32, cy: f32, text: &str, tone: Tone) -> f32 {
        let fs = 11.5;
        let tw = self.measure(Font::Semibold, fs, text);
        let h = self.p(22.0);
        let dot = self.p(6.0);
        let w = tw + dot + self.p(24.0);
        let r = R::new(x, cy - h * 0.5, w, h);
        let col = tone.color();
        if !self.dry {
            self.c.rrect(r, h * 0.5, col.alpha(0.14));
            self.c.rrect_border(r, h * 0.5, 1.0, col.alpha(0.30));
            self.c
                .circle(r.x + self.p(10.0) + dot * 0.5, r.cy(), dot * 0.5, col);
        }
        self.label(
            Font::Semibold,
            fs,
            R::new(r.x + self.p(14.0) + dot, r.y, tw, h),
            text,
            col.lerp(Color::hex(0xffffff), 0.25),
        );
        w
    }

    /// Small neutral tag (e.g. "x64").
    pub fn tag(&mut self, x: f32, cy: f32, text: &str, col: Color) -> f32 {
        let fs = 11.0;
        let tw = self.measure(Font::Semibold, fs, text);
        let h = self.p(20.0);
        let w = tw + self.p(14.0);
        let r = R::new(x, cy - h * 0.5, w, h);
        self.fill(r, self.p(6.0), col.alpha(0.16));
        self.label(
            Font::Semibold,
            fs,
            R::new(r.x + self.p(7.0), r.y, tw, h),
            text,
            col.lerp(Color::hex(0xffffff), 0.3),
        );
        w
    }

    pub fn toggle(&mut self, wid: Id, r: R, on: &mut bool, label: &str) -> bool {
        let (hot, _, clicked) = self.interact(wid, r);
        if clicked {
            *on = !*on;
        }
        let tw = self.p(34.0);
        let th = self.p(20.0);
        let tr = R::new(r.x, r.cy() - th * 0.5, tw, th);
        if !self.dry {
            let bg = if *on {
                theme::ACCENT
            } else {
                Color::hexa(0xffffff, if hot { 40 } else { 28 })
            };
            self.c.rrect(tr, th * 0.5, bg);
            let kx = if *on {
                tr.right() - th * 0.5
            } else {
                tr.x + th * 0.5
            };
            self.c
                .circle(kx, tr.cy(), th * 0.5 - self.p(3.0), Color::hex(0xffffff));
        }
        self.label(
            Font::Regular,
            13.0,
            R::new(tr.right() + self.p(10.0), r.y, r.w, r.h),
            label,
            theme::TEXT,
        );
        clicked
    }

    pub fn segmented(&mut self, wid: Id, r: R, options: &[&str], sel: &mut usize) -> bool {
        let rad = self.p(9.0);
        self.fill(r, rad, theme::FIELD);
        self.border(r, rad, 1.0, theme::FIELD_BORDER);
        let n = options.len().max(1) as f32;
        let seg_w = (r.w - self.p(6.0)) / n;
        let mut changed = false;
        for (i, opt) in options.iter().enumerate() {
            let sr = R::new(
                r.x + self.p(3.0) + seg_w * i as f32,
                r.y + self.p(3.0),
                seg_w,
                r.h - self.p(6.0),
            );
            let (hot, _, clicked) = self.interact(idn("seg", wid ^ i as u64), sr);
            if clicked && *sel != i {
                *sel = i;
                changed = true;
            }
            let active = *sel == i;
            if active {
                self.fill(sr, self.p(7.0), theme::ACCENT.alpha(0.22));
                self.border(sr, self.p(7.0), 1.0, theme::ACCENT.alpha(0.45));
            } else if hot {
                self.fill(sr, self.p(7.0), theme::HOVER);
            }
            let col = if active { theme::TEXT } else { theme::TEXT_DIM };
            self.label_center(Font::Medium, 12.5, sr, opt, col);
        }
        changed
    }

    pub fn text_field(
        &mut self,
        wid: Id,
        r: R,
        f: &mut TextField,
        placeholder: &str,
        mono: bool,
    ) -> FieldResponse {
        let mut resp = FieldResponse::default();
        let hot = self.hover(r);
        if hot {
            self.cursor = CursorShape::Text;
        }
        let font = if mono { Font::Mono } else { Font::Regular };
        let fs = 13.0;
        let px = self.px(fs);
        let pad = self.p(12.0);
        let inner_w = (r.w - 2.0 * pad).max(1.0);
        if hot && self.inp.pressed {
            self.press_consumed = true;
            self.st.focus = Some(wid);
            f.select_all = false;
            // Place caret at the click position.
            let local = self.inp.mouse.0 - (r.x + pad) + f.scroll_x;
            let pos = self.c.fonts.char_positions(font, px, &f.text);
            f.caret = pos
                .iter()
                .min_by(|a, b| (a.1 - local).abs().total_cmp(&(b.1 - local).abs()))
                .map_or(f.text.len(), |p| p.0);
        }
        let focused = self.st.focus == Some(wid);
        if focused {
            let keys = std::mem::take(&mut self.inp.keys);
            let mut rest = Vec::new();
            for k in keys {
                let lower = k.sym | 0x20;
                if k.ctrl && lower == b'a' as u32 {
                    f.select_all = true;
                    f.caret = f.text.len();
                } else if k.ctrl && lower == b'c' as u32 {
                    self.st.wants_copy = Some(f.text.clone());
                } else if k.ctrl && lower == b'v' as u32 {
                    self.st.wants_paste = true;
                } else if k.ctrl && lower == b'x' as u32 {
                    self.st.wants_copy = Some(f.text.clone());
                    f.set("");
                    resp.changed = true;
                } else if k.sym == keysym::BACKSPACE {
                    if f.select_all {
                        f.set("");
                    } else if f.caret > 0 {
                        let p = f.prev_boundary();
                        f.text.replace_range(p..f.caret, "");
                        f.caret = p;
                    }
                    resp.changed = true;
                } else if k.sym == keysym::DELETE {
                    if f.select_all {
                        f.set("");
                    } else if f.caret < f.text.len() {
                        let n = f.next_boundary();
                        f.text.replace_range(f.caret..n, "");
                    }
                    resp.changed = true;
                } else if k.sym == keysym::LEFT {
                    f.select_all = false;
                    f.caret = f.prev_boundary();
                } else if k.sym == keysym::RIGHT {
                    f.select_all = false;
                    f.caret = f.next_boundary();
                } else if k.sym == keysym::HOME {
                    f.select_all = false;
                    f.caret = 0;
                } else if k.sym == keysym::END {
                    f.select_all = false;
                    f.caret = f.text.len();
                } else if k.sym == keysym::RETURN || k.sym == keysym::KP_ENTER {
                    resp.submitted = true;
                } else if k.sym == keysym::ESCAPE {
                    self.st.focus = None;
                } else if !k.ctrl && !k.text.is_empty() && !k.text.chars().any(|c| c.is_control()) {
                    f.insert(&k.text);
                    resp.changed = true;
                } else {
                    rest.push(k);
                }
            }
            self.inp.keys = rest;
            if let Some(p) = self.inp.paste.take() {
                let line = p.lines().next().unwrap_or("").to_string();
                f.insert(&line);
                resp.changed = true;
            }
        }
        // Keep the caret visible.
        let caret_x = self
            .c
            .fonts
            .char_positions(font, px, &f.text[..f.caret.min(f.text.len())])
            .last()
            .map_or(0.0, |p| p.1);
        if caret_x - f.scroll_x > inner_w {
            f.scroll_x = caret_x - inner_w;
        } else if caret_x < f.scroll_x {
            f.scroll_x = caret_x;
        }
        let full_w = self.c.measure(font, px, &f.text);
        if full_w - f.scroll_x < inner_w {
            f.scroll_x = (full_w - inner_w).max(0.0);
        }
        if !self.dry {
            let rad = self.p(9.0);
            self.c.rrect(r, rad, theme::FIELD);
            let bc = if focused {
                theme::ACCENT.alpha(0.85)
            } else if hot {
                Color::hexa(0xffffff, 40)
            } else {
                theme::FIELD_BORDER
            };
            if focused {
                self.c.rrect_border(
                    r.inset(-self.p(2.0)),
                    rad + self.p(2.0),
                    self.p(2.0),
                    theme::ACCENT.alpha(0.18),
                );
            }
            self.c.rrect_border(r, rad, 1.0, bc);
            let tr = R::new(r.x + pad, r.y, inner_w, r.h);
            self.c.push_clip(tr);
            if f.text.is_empty() {
                self.c
                    .text_in(Font::Regular, px, tr, placeholder, theme::TEXT_FAINT);
            } else {
                let m = self.c.fonts.metrics(font, px);
                let base = tr.cy() + (m.ascent - m.descent) * 0.5;
                if f.select_all && focused {
                    let sw = (full_w - f.scroll_x).min(inner_w);
                    let sh = m.ascent + m.descent + self.p(4.0);
                    self.c.rrect(
                        R::new(tr.x, tr.cy() - sh * 0.5, sw, sh),
                        self.p(3.0),
                        theme::ACCENT.alpha(0.35),
                    );
                }
                self.c
                    .text(font, px, tr.x - f.scroll_x, base, &f.text, theme::TEXT);
            }
            if focused && self.st.caret_visible {
                let m = self.c.fonts.metrics(font, px);
                let ch = (m.ascent + m.descent).max(self.p(14.0));
                let cx = (tr.x + caret_x - f.scroll_x).round();
                self.c.fill_rect(
                    R::new(cx, tr.cy() - ch * 0.5, self.p(1.5).max(1.0), ch),
                    theme::ACCENT,
                );
            }
            self.c.pop_clip();
        }
        resp
    }

    /// Begin a vertical scroll view; returns the current offset (physical px).
    pub fn scroll_begin(&mut self, wid: Id, view: R) -> f32 {
        if self.hover(view) {
            self.hovered_scroll = Some(wid);
        }
        self.c.push_clip(view);
        let off = *self.st.scroll.get(&wid).unwrap_or(&0.0);
        match self.st.scroll_max.get(&wid) {
            Some(max) => off.clamp(0.0, *max),
            None => off.max(0.0),
        }
    }

    /// End a scroll view: apply wheel/drag, clamp to content and draw the scrollbar.
    pub fn scroll_end(&mut self, wid: Id, view: R, content_h: f32) {
        self.c.pop_clip();
        let max = (content_h - view.h).max(0.0);
        let mut off = *self.st.scroll.get(&wid).unwrap_or(&0.0);
        if self.hovered_scroll == Some(wid) && self.inp.scroll != 0.0 {
            off += self.inp.scroll * self.s * 2.2;
            self.inp.scroll = 0.0;
        }
        if max > 0.0 {
            let track = R::new(
                view.right() - self.p(8.0),
                view.y + self.p(4.0),
                self.p(5.0),
                view.h - self.p(8.0),
            );
            let th = (track.h * view.h / content_h).max(self.p(28.0));
            let ty = track.y + (track.h - th) * (off / max).clamp(0.0, 1.0);
            let thumb = R::new(track.x, ty, track.w, th);
            let grab = R::new(
                track.x - self.p(4.0),
                track.y,
                track.w + self.p(8.0),
                track.h,
            );
            let hot = self.hover(grab);
            if hot && self.inp.pressed {
                self.press_consumed = true;
                self.st.scroll_drag = Some((wid, self.inp.mouse.1, off));
            }
            if let Some((did, start_y, start_off)) = self.st.scroll_drag
                && did == wid
                && self.inp.down
            {
                let dy = self.inp.mouse.1 - start_y;
                off = start_off + dy * max / (track.h - th).max(1.0);
            }
            if !self.dry {
                let dragging = self.st.scroll_drag.is_some_and(|d| d.0 == wid);
                let a = if dragging {
                    120
                } else if hot {
                    90
                } else {
                    50
                };
                self.c.rrect(thumb, track.w * 0.5, Color::hexa(0xffffff, a));
            }
        }
        off = off.clamp(0.0, max);
        self.st.scroll.insert(wid, off);
        self.st.scroll_max.insert(wid, max);
    }

    pub fn scroll_to_end(&mut self, wid: Id) {
        self.st.scroll.insert(wid, f32::MAX);
    }

    pub fn divider(&mut self, x: f32, y: f32, w: f32) {
        if !self.dry {
            self.c
                .fill_rect(R::new(x, y, w, 1.0), Color::hexa(0xffffff, 14));
        }
    }
}

fn scale_color(c: Color, k: f32) -> Color {
    let f = |v: u8| (v as f32 * k).round().clamp(0.0, 255.0) as u8;
    Color {
        r: f(c.r),
        g: f(c.g),
        b: f(c.b),
        a: c.a,
    }
}
