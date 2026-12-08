//! Windows application discovery for the launcher: glassbone desktop shortcuts,
//! well-known apps in app folders, built-in tools from the imported sysroot,
//! and user-added custom entries (`~/.config/glassbone/apps.conf`).

use crate::pe_icon::{self, Arch};
use crate::system::Paths;
use crate::{log_debug, log_warn};
use std::fs;
use std::path::{Path, PathBuf};

const APPS_CONF: &str = "apps.conf";
const MAX_SCRIPT_BYTES: u64 = 64 * 1024;
const SCAN_DEPTH: usize = 2;
const APP_DIR_CANDIDATES: [&str; 3] = [
    "/var/glassbone/glassbone-steam-win11",
    "/var/glassbone/glassbone-steam",
    "/var/tmp/steam-win11",
];
/// Known executables worth listing when found in an app folder.
const WELL_KNOWN: [(&str, &str); 6] = [
    ("steam.exe", "Steam"),
    ("wow.exe", "World of Warcraft"),
    ("battle.net.exe", "Battle.net"),
    ("epicgameslauncher.exe", "Epic Games Launcher"),
    ("gog galaxy.exe", "GOG Galaxy"),
    ("eadesktop.exe", "EA app"),
];
/// Built-in Windows tools (relative to the sysroot), with display names.
const SYSTEM_TOOLS: [(&str, &str); 6] = [
    ("System32/cmd.exe", "Command Prompt"),
    ("SysWOW64/cmd.exe", "Command Prompt (32-bit)"),
    ("System32/notepad.exe", "Notepad"),
    ("SysWOW64/notepad.exe", "Notepad (32-bit)"),
    ("System32/winver.exe", "About Windows"),
    ("System32/whoami.exe", "whoami"),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Shortcut,
    Discovered,
    System,
    Custom,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gfx {
    Auto,
    OpenGl,
    Direct3d,
}

impl Gfx {
    pub fn from_index(i: usize) -> Gfx {
        match i {
            1 => Gfx::OpenGl,
            2 => Gfx::Direct3d,
            _ => Gfx::Auto,
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Gfx::Auto => "auto",
            Gfx::OpenGl => "opengl",
            Gfx::Direct3d => "d3d",
        }
    }
    fn parse(s: &str) -> Gfx {
        match s {
            "opengl" => Gfx::OpenGl,
            "d3d" => Gfx::Direct3d,
            _ => Gfx::Auto,
        }
    }
}

/// Engine switch appended for OpenGL mode (understood by e.g. WoW and Source titles).
pub const OPENGL_SWITCH: &str = "-opengl";

#[derive(Clone)]
pub struct App {
    pub name: String,
    /// The Windows executable (for icon, arch and direct launch).
    pub exe: PathBuf,
    /// Linux launcher command from a desktop shortcut (wrapper script), if any.
    pub launcher: Option<Vec<String>>,
    pub args: String,
    pub gfx: Gfx,
    pub source: Source,
    pub arch: Option<Arch>,
    pub console: bool,
}

impl App {
    pub fn key(&self) -> String {
        self.exe.to_string_lossy().to_ascii_lowercase()
    }
}

fn config_dir() -> PathBuf {
    if let Ok(s) = std::env::var("XDG_CONFIG_HOME")
        && !s.is_empty()
    {
        return PathBuf::from(s).join("glassbone");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".config/glassbone")
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
}

fn with_meta(mut a: App) -> App {
    if let Some(info) = pe_icon::pe_info(&a.exe.to_string_lossy()) {
        a.arch = Some(info.arch);
        a.console = info.console;
    }
    a
}

/// Split a desktop-entry `Exec=` value into argv (handles simple double quotes,
/// drops `%f`-style field codes).
fn split_exec(exec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in exec.chars() {
        match ch {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.retain(|a| !(a.len() == 2 && a.starts_with('%')));
    out
}

/// Find the Windows `.exe` a launcher refers to: either an argv entry or a path
/// inside a small wrapper shell script.
fn exe_from_launcher(argv: &[String]) -> Option<PathBuf> {
    let is_exe = |s: &str| s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".exe");
    if let Some(a) = argv.iter().find(|a| is_exe(a)) {
        return Some(PathBuf::from(a));
    }
    let script = Path::new(argv.first()?);
    if fs::metadata(script).ok()?.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    let text = fs::read_to_string(script).ok()?;
    text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .find(|t| t.starts_with('/') && is_exe(t))
        .map(PathBuf::from)
}

fn desktop_shortcuts(out: &mut Vec<App>) {
    let dirs = [
        home().join(".local/share/applications"),
        home().join("Desktop"),
    ];
    for d in dirs {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if p.extension().is_none_or(|e| e != "desktop") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            let mut name = None;
            let mut exec = None;
            for l in text.lines() {
                if let Some(v) = l.strip_prefix("Name=") {
                    name.get_or_insert(v.trim().to_string());
                } else if let Some(v) = l.strip_prefix("Exec=") {
                    exec.get_or_insert(v.trim().to_string());
                }
            }
            let (Some(name), Some(exec)) = (name, exec) else {
                continue;
            };
            if !(exec.contains("glassbone") || exec.contains("gbexec"))
                || exec.contains("glassbone-ui")
            {
                continue;
            }
            let argv = split_exec(&exec);
            let Some(exe) = exe_from_launcher(&argv) else {
                log_debug!("shortcut {} has no resolvable .exe", p.display());
                continue;
            };
            let key = exe.to_string_lossy().to_ascii_lowercase();
            if out.iter().any(|a| a.key() == key) {
                continue;
            }
            let clean = name.trim_end_matches(" (Glassbone)").to_string();
            out.push(with_meta(App {
                name: clean,
                exe,
                launcher: Some(argv),
                args: String::new(),
                gfx: Gfx::Auto,
                source: Source::Shortcut,
                arch: None,
                console: false,
            }));
        }
    }
}

fn scan_dir(dir: &Path, depth: usize, out: &mut Vec<App>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if ft.is_dir() && depth > 0 {
            scan_dir(&e.path(), depth - 1, out);
        } else if ft.is_file()
            && let Some((_, label)) = WELL_KNOWN.iter().find(|(n, _)| *n == name)
        {
            out.push(with_meta(App {
                name: label.to_string(),
                exe: e.path(),
                launcher: None,
                args: String::new(),
                gfx: Gfx::Auto,
                source: Source::Discovered,
                arch: None,
                console: false,
            }));
        }
    }
}

fn custom_apps() -> Vec<App> {
    let Ok(text) = fs::read_to_string(config_dir().join(APPS_CONF)) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split('\t');
            let name = f.next()?.to_string();
            let exe = PathBuf::from(f.next()?);
            let args = f.next().unwrap_or("").to_string();
            let gfx = Gfx::parse(f.next().unwrap_or("auto"));
            Some(with_meta(App {
                name,
                exe,
                launcher: None,
                args,
                gfx,
                source: Source::Custom,
                arch: None,
                console: false,
            }))
        })
        .collect()
}

pub fn save_custom(apps: &[App]) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut text =
        String::from("# Glassbone Control Center custom apps: name<TAB>exe<TAB>args<TAB>gfx\n");
    for a in apps.iter().filter(|a| a.source == Source::Custom) {
        let clean = |s: &str| s.replace(['\t', '\n'], " ");
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            clean(&a.name),
            clean(&a.exe.to_string_lossy()),
            clean(&a.args),
            a.gfx.tag()
        ));
    }
    let path = dir.join(APPS_CONF);
    fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn custom_from_path(exe: &Path, args: &str, gfx: Gfx) -> App {
    let stem = exe
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Application".into());
    with_meta(App {
        name: stem,
        exe: exe.to_path_buf(),
        launcher: None,
        args: args.to_string(),
        gfx,
        source: Source::Custom,
        arch: None,
        console: false,
    })
}

/// Full discovery pass (blocking file system work: run on a worker thread).
pub fn discover(paths: &Paths) -> Vec<App> {
    let mut out: Vec<App> = Vec::new();
    desktop_shortcuts(&mut out);
    let mut found = Vec::new();
    let mut roots: Vec<PathBuf> = APP_DIR_CANDIDATES.iter().map(PathBuf::from).collect();
    roots.push(home().join("Windows"));
    roots.push(home().join(".local/share/glassbone/apps"));
    for r in roots.iter().filter(|r| r.is_dir()) {
        scan_dir(r, SCAN_DEPTH, &mut found);
    }
    // Skip discovered apps already covered by a shortcut with the same file name.
    for a in found {
        let fname = a
            .exe
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase());
        let dup = out.iter().any(|o| {
            o.exe
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                == fname
                || o.key() == a.key()
        });
        if !dup {
            out.push(a);
        }
    }
    if let Some(root) = &paths.sysroot {
        for (rel, name) in SYSTEM_TOOLS {
            let exe = root.join(rel);
            if exe.is_file() {
                out.push(with_meta(App {
                    name: name.to_string(),
                    exe,
                    launcher: None,
                    args: String::new(),
                    gfx: Gfx::Auto,
                    source: Source::System,
                    arch: None,
                    console: false,
                }));
            }
        }
    } else {
        log_warn!("no Windows sysroot found; system tools are not listed");
    }
    out.extend(custom_apps());
    out
}

/// Final argv for launching `exe` through gbexec.
pub fn effective_args(args: &str, gfx: Gfx) -> Vec<String> {
    let mut v: Vec<String> = split_exec(args);
    match gfx {
        Gfx::OpenGl => {
            if !v.iter().any(|a| a.eq_ignore_ascii_case(OPENGL_SWITCH)) {
                v.push(OPENGL_SWITCH.to_string());
            }
        }
        Gfx::Direct3d => v.retain(|a| !a.eq_ignore_ascii_case(OPENGL_SWITCH)),
        Gfx::Auto => {}
    }
    v
}
