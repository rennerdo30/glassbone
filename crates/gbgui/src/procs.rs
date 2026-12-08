//! Detached `gbexec` process management with live log capture, plus discovery
//! of gbexec processes started elsewhere (wrapper scripts, terminals).

use crate::sys;
use crate::{log_info, log_warn};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const GBEXEC_COMM: &str = "gbexec";
const STOP_GRACE: Duration = Duration::from_secs(3);
const MAX_EXITED_KEPT: usize = 12;
const MAX_LOG_LINES: usize = 20_000;
const MAX_READ_CHUNK: u64 = 4 * 1024 * 1024;
const MAX_LOG_FILES: usize = 40;
const CLOCK_TICKS_PER_SEC: f64 = 100.0;
const TERMINALS: [&str; 3] = ["/usr/bin/konsole", "/usr/bin/kgx", "/usr/bin/xterm"];

pub struct LaunchSpec {
    pub title: String,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub in_terminal: bool,
}

pub struct Proc {
    pub pid: i32,
    pub name: String,
    pub cmdline: String,
    pub log: Option<PathBuf>,
    pub started: Instant,
    pub external: bool,
    pub exit: Option<String>,
    child: Option<Child>,
    stop_sent: Option<Instant>,
}

impl Proc {
    pub fn running(&self) -> bool {
        self.exit.is_none()
    }

    pub fn stopping(&self) -> bool {
        self.running() && self.stop_sent.is_some()
    }
}

pub struct LogTail {
    pub path: PathBuf,
    offset: u64,
    partial: String,
    pub lines: VecDeque<String>,
    pub generation: u64,
}

impl LogTail {
    pub fn new(path: PathBuf) -> LogTail {
        LogTail {
            path,
            offset: 0,
            partial: String::new(),
            lines: VecDeque::new(),
            generation: 0,
        }
    }

    /// Read newly appended bytes; returns true if lines were added.
    pub fn poll(&mut self) -> bool {
        let Ok(mut f) = File::open(&self.path) else {
            return false;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            self.offset = 0;
            self.partial.clear();
            self.lines.clear();
        }
        if len == self.offset {
            return false;
        }
        // Skip ahead on huge logs so the UI only reads the tail.
        if len - self.offset > MAX_READ_CHUNK {
            self.offset = len - MAX_READ_CHUNK;
            self.partial.clear();
        }
        if f.seek(SeekFrom::Start(self.offset)).is_err() {
            return false;
        }
        let mut buf = Vec::with_capacity((len - self.offset) as usize);
        let n = f.take(len - self.offset).read_to_end(&mut buf).unwrap_or(0);
        self.offset += n as u64;
        self.partial.push_str(&String::from_utf8_lossy(&buf[..n]));
        let mut added = false;
        while let Some(pos) = self.partial.find('\n') {
            let line: String = self.partial.drain(..=pos).collect();
            let line = line.trim_end_matches(['\n', '\r']);
            self.lines.push_back(strip_ansi(line));
            added = true;
        }
        while self.lines.len() > MAX_LOG_LINES {
            self.lines.pop_front();
        }
        if added {
            self.generation += 1;
        }
        added
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if c == '\t' {
            out.push_str("    ");
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub struct Procs {
    pub list: Vec<Proc>,
    logs_dir: PathBuf,
}

fn terminal() -> Option<&'static str> {
    TERMINALS.iter().copied().find(|t| Path::new(t).exists())
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

impl Procs {
    pub fn new(state_dir: &Path) -> Procs {
        let logs_dir = state_dir.join("logs");
        let _ = fs::create_dir_all(&logs_dir);
        prune_logs(&logs_dir);
        Procs {
            list: Vec::new(),
            logs_dir,
        }
    }

    pub fn launch(&mut self, spec: LaunchSpec) -> Result<i32, String> {
        let Some(program) = spec.argv.first() else {
            return Err("empty command".into());
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let log_path = self
            .logs_dir
            .join(format!("{stamp}-{}.log", slug(&spec.title)));
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("{}: {e}", log_path.display()))?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;

        let (mut cmd, in_term) = match (spec.in_terminal, terminal()) {
            (true, Some(term)) => {
                let mut c = Command::new(term);
                let script = "\"$@\" 2>&1 | tee -a \"$GB_LOG\"; printf '\\n[process exited, press Enter to close] '; read _";
                c.arg("-e")
                    .arg("/bin/sh")
                    .arg("-c")
                    .arg(script)
                    .arg("sh")
                    .args(&spec.argv);
                c.env("GB_LOG", &log_path);
                (c, true)
            }
            _ => {
                let mut c = Command::new(program);
                c.args(&spec.argv[1..]);
                (c, false)
            }
        };
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .process_group(0);
        let child = cmd.spawn().map_err(|e| format!("{program}: {e}"))?;
        let pid = child.id() as i32;
        log_info!(
            "launched '{}' pid {pid}{} -> {}",
            spec.title,
            if in_term { " (terminal)" } else { "" },
            log_path.display()
        );
        self.list.push(Proc {
            pid,
            name: spec.title,
            cmdline: spec.argv.join(" "),
            log: Some(log_path),
            started: Instant::now(),
            external: false,
            exit: None,
            child: Some(child),
            stop_sent: None,
        });
        Ok(pid)
    }

    pub fn stop(&mut self, pid: i32) {
        let Some(p) = self.list.iter_mut().find(|p| p.pid == pid && p.running()) else {
            return;
        };
        // Our children lead their own process group; external ones get a plain signal.
        let target = if p.external { pid } else { -pid };
        if sys::send_signal(target, sys::SIGTERM) || sys::send_signal(pid, sys::SIGTERM) {
            log_info!("sent SIGTERM to '{}' (pid {pid})", p.name);
        } else {
            log_warn!(
                "could not signal pid {pid}: {}",
                std::io::Error::last_os_error()
            );
        }
        p.stop_sent = Some(Instant::now());
    }

    pub fn dismiss_exited(&mut self) {
        self.list.retain(|p| p.running());
    }

    /// Reap children, escalate stuck stops, and merge external gbexec processes.
    pub fn refresh(&mut self) -> bool {
        let mut changed = false;
        for p in &mut self.list {
            if !p.running() {
                continue;
            }
            if let Some(child) = p.child.as_mut() {
                if let Ok(Some(st)) = child.try_wait() {
                    p.exit = Some(match st.code() {
                        Some(c) => format!("exit {c}"),
                        None => "killed".to_string(),
                    });
                    log_info!(
                        "'{}' (pid {}) ended: {}",
                        p.name,
                        p.pid,
                        p.exit.as_deref().unwrap_or("")
                    );
                    changed = true;
                    continue;
                }
            } else if !sys::pid_alive(p.pid) {
                p.exit = Some("ended".into());
                changed = true;
                continue;
            }
            if let Some(t) = p.stop_sent
                && t.elapsed() > STOP_GRACE
            {
                let target = if p.external { p.pid } else { -p.pid };
                sys::send_signal(target, sys::SIGKILL);
                log_warn!("'{}' (pid {}) ignored SIGTERM; sent SIGKILL", p.name, p.pid);
                p.stop_sent = None;
            }
        }
        for (pid, name, cmdline, log, age) in scan_external() {
            if self.list.iter().any(|p| p.pid == pid) {
                continue;
            }
            // Children we launched through a wrapper also show up here; that is fine.
            self.list.push(Proc {
                pid,
                name,
                cmdline,
                log,
                started: Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
                external: true,
                exit: None,
                child: None,
                stop_sent: None,
            });
            changed = true;
        }
        let exited: Vec<usize> = self
            .list
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.running())
            .map(|(i, _)| i)
            .collect();
        if exited.len() > MAX_EXITED_KEPT {
            let drop_n = exited.len() - MAX_EXITED_KEPT;
            let mut removed = 0;
            self.list.retain(|p| {
                if !p.running() && removed < drop_n {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
        }
        changed
    }

    pub fn running_count(&self) -> usize {
        self.list.iter().filter(|p| p.running()).count()
    }
}

fn prune_logs(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    if files.len() <= MAX_LOG_FILES {
        return;
    }
    files.sort();
    for f in &files[..files.len() - MAX_LOG_FILES] {
        let _ = fs::remove_file(f);
    }
}

fn uptime_secs() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0.0)
}

/// Running `gbexec` processes: (pid, display name, cmdline, stdout log file, age).
fn scan_external() -> Vec<(i32, String, String, Option<PathBuf>, Duration)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return out;
    };
    let up = uptime_secs();
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let base = e.path();
        if fs::read_to_string(base.join("comm"))
            .map(|c| c.trim() != GBEXEC_COMM)
            .unwrap_or(true)
        {
            continue;
        }
        let raw = fs::read(base.join("cmdline")).unwrap_or_default();
        let argv: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let exe = argv
            .iter()
            .find(|a| a.len() > 4 && a[a.len() - 4..].eq_ignore_ascii_case(".exe"))
            .cloned()
            .unwrap_or_else(|| argv.first().cloned().unwrap_or_default());
        let name = Path::new(&exe)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| GBEXEC_COMM.into());
        let log = fs::read_link(base.join("fd/1"))
            .ok()
            .filter(|p| p.is_absolute() && p.is_file());
        let start_ticks: f64 = fs::read_to_string(base.join("stat"))
            .ok()
            .and_then(|s| s.rsplit_once(')').map(|(_, r)| r.to_string()))
            .and_then(|r| r.split_whitespace().nth(19).and_then(|v| v.parse().ok()))
            .unwrap_or(0.0);
        let age = (up - start_ticks / CLOCK_TICKS_PER_SEC).max(0.0);
        out.push((pid, name, argv.join(" "), log, Duration::from_secs_f64(age)));
    }
    out
}
