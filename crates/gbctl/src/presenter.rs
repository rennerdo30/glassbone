//! Optional JSON lines for the live display consumer. A frame event requires
//! the compositor's wl_callback.done. It is not a DWM or scan-out counter.
//! Keep fields closed over known literals and numbers, never titles or input data.

use glassbone_uapi::{GB_INPUT_KIND_KEYBOARD, GB_MOUSE_HWHEEL, GB_MOUSE_WHEEL, GbInputEvent};
use std::fmt;
use std::io::Write;
use std::time::{Duration, Instant};

pub(crate) struct Events<'a> {
    out: Option<&'a mut dyn Write>,
    started: Instant,
    last_probe: Instant,
    pub mode: &'static str,
    pub stop_on_eof: bool,
}

impl<'a> Events<'a> {
    pub fn new(out: Option<&'a mut dyn Write>, mode: &'static str) -> Self {
        let started = Instant::now();
        Self {
            out,
            started,
            last_probe: started,
            mode,
            stop_on_eof: false,
        }
    }

    pub fn enabled(&self) -> bool {
        self.out.is_some()
    }

    pub fn record(
        &mut self,
        event: &'static str,
        fields: fmt::Arguments<'_>,
    ) -> Result<(), String> {
        if let Some(out) = self.out.as_mut() {
            writeln!(
                out,
                r#"{{"event":"{event}","ms":{},"mode":"{}",{fields}}}"#,
                self.started.elapsed().as_millis(),
                self.mode
            )
            .and_then(|_| out.flush())
            .map_err(|e| format!("write display event: {e}"))?;
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        fb: &crate::display::MappedFb,
        publisher_pid: u32,
        once: bool,
    ) -> Result<bool, String> {
        if once && self.started.elapsed() >= Duration::from_secs(8) {
            return Err("no visible Wayland frame callback within 8 seconds".into());
        }
        if self.last_probe.elapsed() >= Duration::from_secs(1) {
            fb.check_live()?;
            self.last_probe = Instant::now();
            self.record(
                "heartbeat",
                format_args!(r#""publisher_pid":{publisher_pid}"#),
            )?;
        }
        if self.stop_on_eof {
            return crate::display::stdin_closed();
        }
        Ok(false)
    }
}

/// Visible pixels exclude all higher windows and the area outside the framebuffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct View {
    pub pid: u32,
    pub hwnd: u64,
    pub flags: u32,
    pub width: u32,
    pub height: u32,
    pub visible_pixels: u64,
    pub nonzero_pixels: u64,
}

impl fmt::Display for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            concat!(
                r#""pid":{},"hwnd":{},"flags":{},"width":{},"height":{},"#,
                r#""visible_pixels":{},"nonzero_pixels":{}"#
            ),
            self.pid,
            self.hwnd,
            self.flags,
            self.width,
            self.height,
            self.visible_pixels,
            self.nonzero_pixels
        )
    }
}

#[derive(Default)]
pub(crate) struct Frames {
    current: Option<View>,
    in_flight: Option<View>,
    previous: Vec<u8>,
    frames: u64,
    updates: u64,
}

impl Frames {
    pub fn observe(&mut self, events: &mut Events<'_>, view: View) -> Result<bool, String> {
        if self.current.replace(view).is_some_and(|p| p == view) {
            return Ok(false);
        }
        events.record("window", format_args!("{view}"))?;
        Ok(true)
    }

    // Compare the exact committed RGB bytes, ignoring pitch padding. A fresh
    // surface has no prior content, so its first frame establishes a baseline.
    pub fn submit(&mut self, events: &Events<'_>, pixels: &[u8], stride: usize) {
        let view = self.current.expect("view before commit");
        debug_assert!(self.in_flight.is_none());
        self.in_flight = Some(view);
        self.frames += 1;
        if !events.enabled() {
            return;
        }
        let row_size = view.width as usize * 4;
        let size = row_size * view.height as usize;
        let mut changed = self.previous.len() != size;
        self.previous.resize(size, 0);
        for (dst, src) in self
            .previous
            .chunks_exact_mut(row_size)
            .zip(pixels.chunks_exact(stride))
        {
            let row = &src[..row_size];
            if dst != row {
                dst.copy_from_slice(row);
                changed = true;
            }
        }
        if self.frames > 1 && changed {
            self.updates += 1;
        }
    }

    pub fn complete(&mut self, events: &mut Events<'_>) -> Result<bool, String> {
        let Some(view) = self.in_flight.take() else {
            return Ok(false);
        };
        // A late callback must not undo a newer minimize, resize or occlusion.
        if !self.current.is_some_and(|current| current == view) {
            return Ok(false);
        }
        events.record(
            "frame",
            format_args!(
                r#"{view},"frames":{},"updates":{}"#,
                self.frames, self.updates
            ),
        )?;
        Ok(view.visible_pixels > 0)
    }

    // The target identifies the Wayland input source. delivered means an NT
    // input read completed immediately, otherwise the driver queued the packet.
    // Include in-flight submissions so later callbacks cannot imply a response.
    pub fn input(&self, events: &mut Events<'_>, ev: GbInputEvent) -> Result<(), String> {
        let view = self.current.expect("view before input");
        let (kind, action) = if ev.kind == GB_INPUT_KIND_KEYBOARD {
            ("keyboard", "key")
        } else if ev.button_flags & (GB_MOUSE_WHEEL | GB_MOUSE_HWHEEL) != 0 {
            ("mouse", "wheel")
        } else if ev.button_flags != 0 {
            ("mouse", "button")
        } else {
            ("mouse", "motion")
        };
        events.record(
            "input",
            format_args!(
                concat!(
                    r#""pid":{},"hwnd":{},"kind":"{}","action":"{}","#,
                    r#""delivered":{},"frames":{},"updates":{}"#
                ),
                view.pid,
                view.hwnd,
                kind,
                action,
                ev.delivered != 0,
                self.frames,
                self.updates
            ),
        )
    }
}

#[cfg(test)]
mod presenter_tests {
    use super::*;

    fn sample() -> View {
        View {
            pid: 48,
            hwnd: 123,
            flags: 16,
            width: 1,
            height: 2,
            visible_pixels: 2,
            nonzero_pixels: 1,
        }
    }

    #[test]
    fn events_distinguish_acknowledgement_content_and_pending_input() {
        let mut bytes = Vec::new();
        let mut events = Events::new(Some(&mut bytes), "windows");
        let mut f = Frames::default();
        let mut pixels = [0u8; 16];
        pixels[8] = 1;
        assert!(f.observe(&mut events, sample()).unwrap());
        assert!(!f.observe(&mut events, sample()).unwrap());
        assert!(!f.complete(&mut events).unwrap());
        f.submit(&events, &pixels, 8);
        assert!(f.complete(&mut events).unwrap());
        assert!(!f.complete(&mut events).unwrap());

        // A change confined to row padding is not visible content.
        pixels[4] = 50;
        f.submit(&events, &pixels, 8);
        assert!(f.complete(&mut events).unwrap());
        pixels[8] = 3;
        f.submit(&events, &pixels, 8);
        f.input(
            &mut events,
            GbInputEvent {
                kind: GB_INPUT_KIND_KEYBOARD,
                make_code: 172,
                delivered: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(f.complete(&mut events).unwrap());
        f.submit(&events, &pixels, 8); // no callback for this last submission
        let text = String::from_utf8(bytes).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].starts_with(r#"{"event":"window","ms":"#));
        assert!(lines[0].ends_with(r#""mode":"windows","pid":48,"hwnd":123,"flags":16,"width":1,"height":2,"visible_pixels":2,"nonzero_pixels":1}"#));
        assert!(lines[1].ends_with(r#""frames":1,"updates":0}"#));
        assert!(lines[2].ends_with(r#""frames":2,"updates":0}"#));
        assert!(lines[3].contains(r#""event":"input""#));
        assert!(lines[3].ends_with(
            r#""kind":"keyboard","action":"key","delivered":true,"frames":3,"updates":1}"#
        ));
        assert!(!lines[3].contains("make_code"));
        assert!(lines[4].contains(r#""event":"frame""#));
        assert!(lines[4].ends_with(r#""frames":3,"updates":1}"#));
    }

    #[test]
    fn hidden_frame_cannot_satisfy_once_or_inherit_later_visibility() {
        let mut events = Events::new(None, "windows");
        let mut f = Frames::default();
        let hidden = View {
            visible_pixels: 0,
            nonzero_pixels: 0,
            ..sample()
        };
        f.observe(&mut events, hidden).unwrap();
        f.submit(&events, &[0; 8], 4);
        f.observe(&mut events, sample()).unwrap();
        assert!(!f.complete(&mut events).unwrap());
        f.submit(&events, &[0; 8], 4);
        assert!(f.complete(&mut events).unwrap());
        f.submit(&events, &[0; 8], 4);
        f.observe(&mut events, hidden).unwrap();
        assert!(!f.complete(&mut events).unwrap());
        assert!(
            f.previous.is_empty(),
            "disabled logging must not retain pixel copies"
        );
    }

    #[test]
    fn nonzero_pixel_change_emits_window_before_frame() {
        let mut bytes = Vec::new();
        let mut events = Events::new(Some(&mut bytes), "windows");
        let mut f = Frames::default();
        let mut pixels = [0u8; 8];
        pixels[0] = 1;
        assert!(f.observe(&mut events, sample()).unwrap());
        f.submit(&events, &pixels, 4);
        assert!(f.complete(&mut events).unwrap());

        let updated = View {
            nonzero_pixels: 2,
            ..sample()
        };
        assert!(f.observe(&mut events, updated).unwrap());
        pixels[4] = 2;
        f.submit(&events, &pixels, 4);
        assert!(f.complete(&mut events).unwrap());

        // An in-flight frame captured before a nonzero_pixels change must be dropped.
        f.submit(&events, &pixels, 4);
        let next = View {
            nonzero_pixels: 1,
            ..sample()
        };
        assert!(f.observe(&mut events, next).unwrap());
        assert!(!f.complete(&mut events).unwrap());

        let text = String::from_utf8(bytes).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[2].contains(r#""event":"window""#));
        assert!(lines[2].contains(r#""nonzero_pixels":2"#));
        assert!(lines[3].contains(r#""event":"frame""#));
        assert!(lines[3].contains(r#""nonzero_pixels":2"#));
        assert!(lines[3].ends_with(r#""frames":2,"updates":1}"#));
        assert!(lines[4].contains(r#""event":"window""#));
        assert!(lines[4].contains(r#""nonzero_pixels":1"#));
    }

    #[test]
    fn event_stream_failure_is_fatal() {
        let mut out = &mut [0u8; 2][..];
        let mut events = Events::new(Some(&mut out), "desktop");
        assert!(
            events
                .record("connected", format_args!(r#""publisher_pid":0"#))
                .is_err()
        );
    }
}
