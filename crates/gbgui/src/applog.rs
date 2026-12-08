//! Leveled application logging to stderr, a rotating file under
//! `$XDG_STATE_HOME/glassbone/gbgui.log`, and an in-memory ring buffer that the
//! Logs view shows as the "Activity" source.
//!
//! Level is chosen with `GBGUI_LOG=error|warn|info|debug|trace` (default `info`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ACTIVITY_LINES: usize = 2000;
const SECS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

impl Level {
    pub fn tag(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            "trace" => Some(Level::Trace),
            _ => None,
        }
    }
}

struct Logger {
    level: Level,
    file: Option<File>,
    activity: VecDeque<String>,
    activity_gen: u64,
}

static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

pub fn state_dir() -> PathBuf {
    if let Ok(s) = std::env::var("XDG_STATE_HOME")
        && !s.is_empty()
    {
        return PathBuf::from(s).join("glassbone");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/glassbone")
}

pub fn init() {
    let level = std::env::var("GBGUI_LOG")
        .ok()
        .and_then(|s| Level::parse(&s))
        .unwrap_or(Level::Info);
    let dir = state_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("gbgui.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_FILE_BYTES) {
        let _ = fs::rename(&path, dir.join("gbgui.log.1"));
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok();
    if let Ok(mut g) = LOGGER.lock() {
        *g = Some(Logger {
            level,
            file,
            activity: VecDeque::new(),
            activity_gen: 0,
        });
    }
}

#[repr(C)]
struct Tm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const core::ffi::c_char,
}

unsafe extern "C" {
    fn localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm;
}

/// Local wall-clock time as `HH:MM:SS` (via glibc `localtime_r`).
pub fn clock_hms() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: core::ptr::null(),
    };
    if unsafe { localtime_r(&now, &mut tm) }.is_null() {
        let s = now.rem_euclid(SECS_PER_DAY);
        return format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60);
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn log(level: Level, msg: &str) {
    let Ok(mut g) = LOGGER.lock() else { return };
    let Some(lg) = g.as_mut() else {
        eprintln!("[gbgui] {}: {msg}", level.tag());
        return;
    };
    if level > lg.level {
        return;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    eprintln!("[gbgui] {:<5} {msg}", level.tag());
    if let Some(f) = lg.file.as_mut() {
        let _ = writeln!(f, "{ts} {:<5} {msg}", level.tag());
    }
    if level <= Level::Info {
        lg.activity
            .push_back(format!("{} {:<5} {msg}", clock_hms(), level.tag()));
        while lg.activity.len() > MAX_ACTIVITY_LINES {
            lg.activity.pop_front();
        }
        lg.activity_gen += 1;
    }
}

/// Snapshot of the activity ring buffer plus a generation counter that changes
/// whenever a new line is appended. Returns `None` if nothing changed.
pub fn activity_snapshot(since_gen: u64) -> Option<(u64, Vec<String>)> {
    let g = LOGGER.lock().ok()?;
    let lg = g.as_ref()?;
    if lg.activity_gen == since_gen {
        return None;
    }
    Some((lg.activity_gen, lg.activity.iter().cloned().collect()))
}

pub fn clear_activity() {
    if let Ok(mut g) = LOGGER.lock()
        && let Some(lg) = g.as_mut()
    {
        lg.activity.clear();
        lg.activity_gen += 1;
    }
}

#[macro_export]
macro_rules! log_error { ($($t:tt)*) => { $crate::applog::log($crate::applog::Level::Error, &format!($($t)*)) } }
#[macro_export]
macro_rules! log_warn { ($($t:tt)*) => { $crate::applog::log($crate::applog::Level::Warn, &format!($($t)*)) } }
#[macro_export]
macro_rules! log_info { ($($t:tt)*) => { $crate::applog::log($crate::applog::Level::Info, &format!($($t)*)) } }
#[macro_export]
macro_rules! log_debug { ($($t:tt)*) => { $crate::applog::log($crate::applog::Level::Debug, &format!($($t)*)) } }
