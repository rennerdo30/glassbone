//! `gbgui`: Glassbone Control Center, a native Wayland desktop UI for
//! `glassbone.ko`, `gbexec` and `gbctl`. Pure Rust, zero crates.io dependencies;
//! FreeType and xkbcommon are loaded at runtime with `dlopen`.

mod app;
mod applog;
mod apps;
mod font;
mod gfx;
mod icons;
mod pe_icon;
mod procs;
mod strings;
mod sys;
mod system;
mod ui;
mod view_apps;
mod view_dash;
mod view_drivers;
mod view_logs;
mod view_shell;
mod window_frame;
mod wl;
mod xkb;

use app::{App, Page};
use font::Fonts;
use gfx::Canvas;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use ui::{Input, Ui, UiState};
use window_frame::{Action, Grip};
use wl::{Event, Window};
use xkb::{Keyboard, keysym};

const APP_ID: &str = "glassbone-ui";
const DEFAULT_SIZE: (u32, u32) = (1200, 780);
const MIN_SIZE: (u32, u32) = (900, 600);
const BUTTON_LEFT: u32 = 0x110;
const BUTTON_RIGHT: u32 = 0x111;
const DOUBLE_CLICK: Duration = Duration::from_millis(400);
const CARET_BLINK: Duration = Duration::from_millis(530);
const IDLE_WAIT_MS: i32 = 1000;
const DEFAULT_REPEAT_RATE: i32 = 25;
const DEFAULT_REPEAT_DELAY: i32 = 600;
/// Keyboard scrolling: fraction of the window per PageUp/PageDown, logical px per arrow.
const PAGE_STEP: f32 = 0.8;
const LINE_STEP: f32 = 48.0;

struct Repeat {
    key: u32,
    next: Instant,
}

fn usage() {
    println!(
        "{}\n\nusage: gbgui [--page dashboard|apps|drivers|logs]\n\n\
         environment:\n  GLASSBONE_SYSROOT  Windows sysroot (Windows/ or Windows/System32)\n  \
         GLASSBONE_GBEXEC   path to gbexec\n  GLASSBONE_GBCTL    path to gbctl\n  \
         GLASSBONE_ROOT     repository root (kernel/glassbone.ko, samples/)\n  \
         GBGUI_LOG          error|warn|info|debug|trace (default info)",
        strings::APP_TITLE
    );
}

fn main() -> ExitCode {
    let mut page = Page::Dashboard;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--page" if i + 1 < args.len() => {
                if let Some(p) = Page::parse(&args[i + 1]) {
                    page = p;
                }
                i += 1;
            }
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("gbgui {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("gbgui: unknown argument '{other}'");
                usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    applog::init();
    log_info!(
        "Glassbone Control Center {} starting",
        env!("CARGO_PKG_VERSION")
    );
    let mut fonts = Fonts::new();
    if !fonts.available() {
        log_error!(
            "no fonts available; install freetype2 and a TrueType font (Inter or Noto Sans)"
        );
        return ExitCode::FAILURE;
    }
    let mut win = match Window::open(
        strings::APP_TITLE,
        APP_ID,
        DEFAULT_SIZE.0,
        DEFAULT_SIZE.1,
        MIN_SIZE,
    ) {
        Ok(w) => w,
        Err(e) => {
            log_error!("cannot open a Wayland window: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut kb = Keyboard::new();
    let mut app = App::new(system::Paths::detect(), page);
    let mut input = Input::default();
    let mut st = UiState {
        caret_visible: true,
        ..Default::default()
    };
    let mut dirty = true;
    let mut repeat: Option<Repeat> = None;
    let mut repeat_rate = DEFAULT_REPEAT_RATE;
    let mut repeat_delay = DEFAULT_REPEAT_DELAY;
    let mut caret_flip = Instant::now() + CARET_BLINK;
    let mut cursor = wl::CursorShape::Default;
    let mut strip_pressed: Option<Instant> = None;

    while win.alive {
        // Wait for compositor events, timers, or the next status refresh.
        let mut wait = IDLE_WAIT_MS;
        let now = Instant::now();
        if st.focus.is_some() {
            wait = wait.min(caret_flip.saturating_duration_since(now).as_millis() as i32);
        }
        if let Some(r) = &repeat {
            wait = wait.min(r.next.saturating_duration_since(now).as_millis() as i32);
        }
        if win.paste_pending() || !app.toasts.is_empty() || app.procs.running_count() > 0 {
            wait = wait.min(250);
        }
        if dirty && !win.can_render() {
            wait = wait.min(16);
        }
        win.dispatch(wait.max(0));

        let mut close = false;
        while let Some(ev) = win.events.pop_front() {
            let s = win.scale() as f32;
            match ev {
                Event::Configure | Event::ScaleChanged => dirty = true,
                Event::CloseRequested => close = true,
                Event::PointerEnter { x, y } | Event::PointerMotion { x, y } => {
                    input.mouse = (x as f32 * s, y as f32 * s);
                    input.mouse_in = true;
                    dirty = true;
                }
                Event::PointerLeave => {
                    input.mouse_in = false;
                    dirty = true;
                }
                Event::PointerButton { button, pressed } => {
                    let grip = grip(&win, &input).filter(|_| pressed);
                    if button == BUTTON_RIGHT && grip == Some(Grip::Strip) {
                        win.show_menu((input.mouse.0 / s) as i32, (input.mouse.1 / s) as i32);
                    } else if button != BUTTON_LEFT {
                        continue;
                    } else if let Some(Grip::Edges(edges)) = grip {
                        win.start_resize(edges);
                    } else if grip == Some(Grip::Strip) {
                        let now = Instant::now();
                        let is_double = strip_pressed.is_some_and(|t| now - t < DOUBLE_CLICK);
                        strip_pressed = (!is_double).then_some(now);
                        if is_double {
                            win.toggle_maximized();
                        } else {
                            win.start_move();
                        }
                    } else {
                        input.down = pressed;
                        if pressed {
                            input.pressed = true;
                        } else {
                            input.released = true;
                        }
                        dry_pass(&mut app, &mut win, &mut fonts, &mut input, &mut st);
                        dirty = true;
                    }
                }
                Event::Scroll { dy } => {
                    input.scroll += dy as f32;
                    dry_pass(&mut app, &mut win, &mut fonts, &mut input, &mut st);
                    dirty = true;
                }
                Event::KeyboardFocus(f) => {
                    if !f {
                        repeat = None;
                    }
                    dirty = true;
                }
                Event::Keymap { fd, size } => kb.set_keymap(fd, size),
                Event::Modifiers {
                    depressed,
                    latched,
                    locked,
                    group,
                } => kb.update_modifiers(depressed, latched, locked, group),
                Event::RepeatInfo { rate, delay } => {
                    repeat_rate = rate;
                    repeat_delay = delay;
                }
                Event::Key { key, pressed } => {
                    if pressed {
                        let info = kb.translate(key);
                        if repeat_rate > 0 && is_repeatable(&info) {
                            repeat = Some(Repeat {
                                key,
                                next: Instant::now()
                                    + Duration::from_millis(repeat_delay.max(0) as u64),
                            });
                        } else {
                            repeat = None;
                        }
                        handle_key(&mut app, &mut win, &mut fonts, &mut input, &mut st, info);
                        dirty = true;
                    } else if repeat.as_ref().is_some_and(|r| r.key == key) {
                        repeat = None;
                    }
                }
                Event::Paste(text) => {
                    input.paste = Some(text);
                    dry_pass(&mut app, &mut win, &mut fonts, &mut input, &mut st);
                    dirty = true;
                }
            }
        }
        if close {
            log_info!("window closed; launched programs keep running");
            break;
        }
        if let Some(r) = repeat.as_mut()
            && Instant::now() >= r.next
        {
            r.next = Instant::now() + Duration::from_millis((1000 / repeat_rate.max(1)) as u64);
            let info = kb.translate(r.key);
            handle_key(&mut app, &mut win, &mut fonts, &mut input, &mut st, info);
            dirty = true;
        }
        if st.focus.is_some() && Instant::now() >= caret_flip {
            st.caret_visible = !st.caret_visible;
            caret_flip = Instant::now() + CARET_BLINK;
            dirty = true;
        }
        if app.tick() {
            dirty = true;
        }
        if let Some(text) = st.wants_copy.take() {
            win.copy_to_clipboard(text);
        }
        if std::mem::take(&mut st.wants_paste) {
            win.request_paste();
        }
        if dirty && win.can_render() {
            let s = win.scale() as f32;
            let glass = win.has_blur();
            let mut shape = cursor;
            let own_frame = win.own_frame();
            let grip = grip(&win, &input);
            let rendered = win.render(|px, w, h| {
                let mut canvas = Canvas::new(px, w, h, &mut fonts);
                let mut ui = Ui::new(&mut canvas, &mut input, &mut st, s, false);
                ui.glass = glass;
                view_shell::frame(&mut app, &mut ui, w as f32, h as f32);
                if own_frame.is_some() {
                    window_frame::buttons(&mut ui, w as f32);
                }
                ui.finish();
                shape = grip.map_or(ui.cursor, Grip::cursor);
                if own_frame == Some(false) {
                    window_frame::round_corners(px, (w, h), s);
                }
            });
            if rendered {
                dirty = false;
                if shape != cursor {
                    cursor = shape;
                    win.set_cursor(shape);
                }
            }
        }
    }
    ExitCode::SUCCESS
}

fn is_repeatable(k: &xkb::KeyInfo) -> bool {
    matches!(
        k.sym,
        keysym::BACKSPACE
            | keysym::DELETE
            | keysym::LEFT
            | keysym::RIGHT
            | keysym::UP
            | keysym::DOWN
            | keysym::PAGE_UP
            | keysym::PAGE_DOWN
    ) || (!k.ctrl && !k.text.is_empty())
}

/// What the mouse would take hold of, where the window has its own frame
fn grip(win: &Window, input: &Input) -> Option<Grip> {
    let is_maximized = win.own_frame()?;
    let s = win.scale() as f32;
    let at = (input.mouse.0 / s, input.mouse.1 / s);
    let size = (win.logical_w as f32, win.logical_h as f32);
    window_frame::grip_at(size, at, is_maximized).filter(|_| input.mouse_in)
}

/// Resolve one input event against the current layout without painting.
fn dry_pass(
    app: &mut App,
    win: &mut Window,
    fonts: &mut Fonts,
    input: &mut Input,
    st: &mut UiState,
) {
    let (w, h) = win.physical_size();
    let s = win.scale() as f32;
    let mut action = None;
    {
        let mut canvas = Canvas::new_dry(w, h, fonts);
        let mut ui = Ui::new(&mut canvas, input, st, s, true);
        view_shell::frame(app, &mut ui, w as f32, h as f32);
        if win.own_frame().is_some() {
            action = window_frame::buttons(&mut ui, w as f32);
        }
        ui.finish();
    }
    input.clear_transient();
    match action {
        Some(Action::Close) => win.events.push_back(Event::CloseRequested),
        Some(Action::Maximize) => win.toggle_maximized(),
        Some(Action::Minimize) => win.minimize(),
        None => {}
    }
    if let Some(text) = st.wants_copy.take() {
        win.copy_to_clipboard(text);
    }
    if std::mem::take(&mut st.wants_paste) {
        win.request_paste();
    }
}

fn handle_key(
    app: &mut App,
    win: &mut Window,
    fonts: &mut Fonts,
    input: &mut Input,
    st: &mut UiState,
    info: xkb::KeyInfo,
) {
    st.caret_visible = true;
    let lower = info.sym | 0x20;
    // Global shortcuts first (not while typing plain text into a field).
    if info.ctrl && (b'1' as u32..=b'4' as u32).contains(&info.sym) {
        app.page = Page::ALL[(info.sym - b'1' as u32) as usize];
        return;
    }
    if info.sym == keysym::F5 {
        app.refresh(true);
        app.rediscover_apps();
        return;
    }
    if info.ctrl && lower == b'f' as u32 {
        app.page = Page::Logs;
        st.focus = Some(ui::id("field-filter"));
        return;
    }
    if info.sym == keysym::ESCAPE && app.picker.is_some() {
        app.picker = None;
        return;
    }
    if info.ctrl && lower == b'l' as u32 {
        app.page = Page::Apps;
        app.focus_exe = true;
        return;
    }
    if st.focus.is_some() {
        input.keys.push(info);
        dry_pass(app, win, fonts, input, st);
        return;
    }
    let (_, h) = win.physical_size();
    let page_id = match app.page {
        Page::Dashboard => "scroll-dash",
        Page::Apps => "scroll-apps",
        Page::Drivers => "scroll-drivers",
        Page::Logs => "log-pane",
    };
    let step = match info.sym {
        keysym::PAGE_DOWN => Some(h as f32 * PAGE_STEP),
        keysym::PAGE_UP => Some(-(h as f32) * PAGE_STEP),
        keysym::DOWN => Some(LINE_STEP * win.scale() as f32),
        keysym::UP => Some(-LINE_STEP * win.scale() as f32),
        keysym::HOME => Some(f32::MIN),
        keysym::END => Some(f32::MAX),
        _ => None,
    };
    if let Some(d) = step {
        let sid = ui::id(page_id);
        let cur = *st.scroll.get(&sid).unwrap_or(&0.0);
        let next = if d == f32::MIN {
            0.0
        } else if d == f32::MAX {
            f32::MAX
        } else {
            (cur + d).max(0.0)
        };
        st.scroll.insert(sid, next);
        if app.page == Page::Logs {
            app.follow = d == f32::MAX;
        }
        return;
    }
    if info.sym == keysym::TAB || info.sym == keysym::ISO_LEFT_TAB {
        let i = Page::ALL.iter().position(|p| *p == app.page).unwrap_or(0);
        let n = Page::ALL.len();
        app.page = Page::ALL[if info.shift {
            (i + n - 1) % n
        } else {
            (i + 1) % n
        }];
    }
}
