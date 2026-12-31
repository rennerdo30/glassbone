//! Application state, background jobs and actions. Drawing lives in `view_*`.

use crate::apps::{self, App as WinApp, Gfx, Source};
use crate::gfx::Image;
use crate::procs::{LaunchSpec, LogTail, Procs};
use crate::strings as tr;
use crate::system::{self, Paths, Snapshot};
use crate::ui::{TextField, Tone};
use crate::{applog, log_error, log_info, log_warn, pe_icon};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

const FAST_REFRESH: Duration = Duration::from_secs(2);
const HEAVY_REFRESH: Duration = Duration::from_secs(30);
const TOAST_TIME: Duration = Duration::from_secs(5);
const MAX_TOASTS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Dashboard,
    Apps,
    Drivers,
    Logs,
}

impl Page {
    pub const ALL: [Page; 4] = [Page::Dashboard, Page::Apps, Page::Drivers, Page::Logs];
    pub fn parse(s: &str) -> Option<Page> {
        match s {
            "dashboard" => Some(Page::Dashboard),
            "apps" | "applications" => Some(Page::Apps),
            "drivers" => Some(Page::Drivers),
            "logs" => Some(Page::Logs),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum LogSource {
    Activity,
    Kernel,
    Process(PathBuf),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PickKind {
    Exe,
    Sys,
}

pub struct Picker {
    pub kind: PickKind,
    pub dir: PathBuf,
    pub entries: Vec<(String, bool)>,
    pub error: Option<String>,
}

pub struct Toast {
    pub text: String,
    pub tone: Tone,
    pub until: Instant,
}

pub enum Job {
    Snapshot(Box<Snapshot>),
    Apps(Vec<WinApp>),
    Icon(String, Option<Image>),
    Action(&'static str, Result<String, String>),
    Kernel(Result<String, String>),
}

pub struct App {
    pub page: Page,
    pub paths: Paths,
    pub snap: Snapshot,
    pub snap_loaded: bool,
    pub apps: Vec<WinApp>,
    pub apps_loaded: bool,
    pub icons: HashMap<String, Image>,
    pub procs: Procs,
    pub tails: HashMap<PathBuf, LogTail>,
    pub activity: Vec<String>,
    activity_gen: u64,
    pub kernel_log: Option<Vec<String>>,
    pub kernel_err: Option<String>,
    pub busy: HashSet<&'static str>,
    pub toasts: Vec<Toast>,
    pub exe_field: TextField,
    pub args_field: TextField,
    pub gfx_sel: usize,
    pub trace: bool,
    pub in_terminal: bool,
    pub sys_field: TextField,
    pub filter_field: TextField,
    pub log_source: LogSource,
    pub follow: bool,
    pub only_glassbone: bool,
    pub picker: Option<Picker>,
    pub focus_exe: bool,
    tx: Sender<Job>,
    rx: Receiver<Job>,
    fast_inflight: bool,
    last_fast: Instant,
    last_heavy: Instant,
    pub now: Instant,
}

impl App {
    pub fn new(paths: Paths, page: Page) -> App {
        let (tx, rx) = channel();
        let sample = paths
            .sample_driver()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut app = App {
            page,
            snap: Snapshot::default(),
            snap_loaded: false,
            apps: Vec::new(),
            apps_loaded: false,
            icons: HashMap::new(),
            procs: Procs::new(&applog::state_dir()),
            tails: HashMap::new(),
            activity: Vec::new(),
            activity_gen: 0,
            kernel_log: None,
            kernel_err: None,
            busy: HashSet::new(),
            toasts: Vec::new(),
            exe_field: TextField::default(),
            args_field: TextField::default(),
            gfx_sel: 0,
            trace: false,
            in_terminal: false,
            sys_field: TextField::with(&sample),
            filter_field: TextField::default(),
            log_source: LogSource::Activity,
            follow: true,
            only_glassbone: true,
            picker: None,
            focus_exe: false,
            tx,
            rx,
            fast_inflight: false,
            last_fast: Instant::now() - FAST_REFRESH,
            last_heavy: Instant::now() - HEAVY_REFRESH,
            now: Instant::now(),
            paths,
        };
        app.refresh(true);
        app.rediscover_apps();
        app.procs.refresh();
        app
    }

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.toasts.push(Toast {
            text: text.into(),
            tone,
            until: Instant::now() + TOAST_TIME,
        });
        while self.toasts.len() > MAX_TOASTS {
            self.toasts.remove(0);
        }
    }

    /// Kick off a background status probe; `heavy` also rescans sysroot and GPU.
    pub fn refresh(&mut self, heavy: bool) {
        if self.fast_inflight {
            return;
        }
        self.fast_inflight = true;
        self.last_fast = Instant::now();
        if heavy {
            self.last_heavy = Instant::now();
        }
        let tx = self.tx.clone();
        let paths = self.paths.clone();
        std::thread::spawn(move || {
            let (drivers, drivers_err) = match system::list_drivers() {
                Ok(d) => (d, None),
                Err(e) => (Vec::new(), Some(e)),
            };
            let snap = Snapshot {
                module: system::module_status(),
                binfmt: system::binfmt_status(),
                drivers,
                drivers_err,
                sysroot: heavy.then(|| system::sysroot_status(&paths)),
                gpu: heavy.then(|| system::gpu_status(&paths)),
            };
            let _ = tx.send(Job::Snapshot(Box::new(snap)));
        });
    }

    pub fn rediscover_apps(&mut self) {
        let tx = self.tx.clone();
        let paths = self.paths.clone();
        std::thread::spawn(move || {
            let list = apps::discover(&paths);
            let keys: Vec<(String, PathBuf)> =
                list.iter().map(|a| (a.key(), a.exe.clone())).collect();
            let _ = tx.send(Job::Apps(list));
            for (key, exe) in keys {
                let img = pe_icon::load_icon(&exe.to_string_lossy());
                if tx.send(Job::Icon(key, img)).is_err() {
                    break;
                }
            }
        });
    }

    fn spawn_action(
        &mut self,
        key: &'static str,
        f: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        if !self.busy.insert(key) {
            return;
        }
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Job::Action(key, f()));
        });
    }

    /// Periodic work; returns true when something visible changed.
    pub fn tick(&mut self) -> bool {
        self.now = Instant::now();
        let mut changed = false;
        while let Ok(job) = self.rx.try_recv() {
            changed = true;
            match job {
                Job::Snapshot(s) => {
                    let s = *s;
                    self.snap.module = s.module;
                    self.snap.binfmt = s.binfmt;
                    self.snap.drivers = s.drivers;
                    self.snap.drivers_err = s.drivers_err;
                    if s.sysroot.is_some() {
                        self.snap.sysroot = s.sysroot;
                    }
                    if s.gpu.is_some() {
                        self.snap.gpu = s.gpu;
                    }
                    self.snap_loaded = true;
                    self.fast_inflight = false;
                }
                Job::Apps(list) => {
                    self.apps = list;
                    self.apps_loaded = true;
                }
                Job::Icon(key, img) => {
                    if let Some(img) = img {
                        self.icons.insert(key, img);
                    }
                }
                Job::Action(key, res) => {
                    self.busy.remove(key);
                    match res {
                        Ok(msg) => {
                            log_info!("{key}: {}", if msg.is_empty() { "ok" } else { &msg });
                            let line = msg.lines().last().unwrap_or("").to_string();
                            self.toast(
                                if line.is_empty() {
                                    key.to_string()
                                } else {
                                    line
                                },
                                Tone::Good,
                            );
                        }
                        Err(e) => {
                            log_error!("{key}: {e}");
                            self.toast(e, Tone::Bad);
                        }
                    }
                    self.refresh(key.contains("module"));
                }
                Job::Kernel(res) => {
                    self.busy.remove("kernel-log");
                    match res {
                        Ok(text) => {
                            self.kernel_log = Some(text.lines().map(str::to_string).collect());
                            self.kernel_err = None;
                        }
                        Err(e) => {
                            log_warn!("kernel log: {e}");
                            self.kernel_err = Some(e);
                        }
                    }
                }
            }
        }
        if !self.fast_inflight && self.last_fast.elapsed() >= FAST_REFRESH {
            self.refresh(self.last_heavy.elapsed() >= HEAVY_REFRESH);
        }
        if self.procs.refresh() {
            changed = true;
        }
        // Tail logs of all known processes so switching sources is instant.
        for p in &self.procs.list {
            if let Some(path) = &p.log {
                self.tails
                    .entry(path.clone())
                    .or_insert_with(|| LogTail::new(path.clone()));
            }
        }
        for t in self.tails.values_mut() {
            if t.poll() && self.page == Page::Logs {
                changed = true;
            }
        }
        if let Some((g, lines)) = applog::activity_snapshot(self.activity_gen) {
            self.activity_gen = g;
            self.activity = lines;
            changed = true;
        }
        let before = self.toasts.len();
        let now = self.now;
        self.toasts.retain(|t| t.until > now);
        changed |= before != self.toasts.len();
        changed
    }

    // ---- actions ----

    pub fn register_binfmt(&mut self) {
        let (Some(gbctl), Some(gbexec)) = (self.paths.gbctl.clone(), self.paths.gbexec.clone())
        else {
            self.toast(tr::TOAST_NO_GBCTL, Tone::Bad);
            return;
        };
        self.spawn_action("binfmt", move || {
            // Mount binfmt_misc first if needed, then register through gbctl.
            let script = "mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc none /proc/sys/fs/binfmt_misc; exec \"$1\" register-binfmt \"$2\"";
            system::run_privileged(&[
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "sh".into(),
                gbctl.to_string_lossy().into_owned(),
                gbexec.to_string_lossy().into_owned(),
            ])
        });
    }

    pub fn unregister_binfmt(&mut self) {
        let Some(gbctl) = self.paths.gbctl.clone() else {
            self.toast(tr::TOAST_NO_GBCTL, Tone::Bad);
            return;
        };
        self.spawn_action("binfmt", move || {
            system::run_privileged(&[
                gbctl.to_string_lossy().into_owned(),
                "unregister-binfmt".into(),
            ])
        });
    }

    pub fn load_module(&mut self) {
        let ko = self.paths.module_ko().unwrap_or_default();
        self.spawn_action("module", move || {
            // Installed, or built only. insmod does not look for what a module needs.
            system::run_privileged(&[
                "/bin/sh".into(),
                "-c".into(),
                "modprobe -q glassbone && exit; modprobe -q dns_resolver; exec insmod \"$0\""
                    .into(),
                ko.to_string_lossy().into_owned(),
            ])
            .map(|o| {
                if o.is_empty() {
                    "glassbone.ko loaded".into()
                } else {
                    o
                }
            })
        });
    }

    pub fn unload_module(&mut self) {
        self.spawn_action("module", || {
            system::run_privileged(&["/usr/bin/rmmod".into(), system::MODULE_NAME.into()]).map(
                |o| {
                    if o.is_empty() {
                        "glassbone.ko unloaded".into()
                    } else {
                        o
                    }
                },
            )
        });
    }

    pub fn load_driver(&mut self, path: &str) {
        let p = PathBuf::from(path.trim());
        if !p.is_file() {
            self.toast(tr::fill(tr::TOAST_NO_FILE, &[path]), Tone::Bad);
            return;
        }
        if system::is_root() {
            self.spawn_action("driver", move || system::load_driver(&p));
        } else {
            let Some(gbctl) = self.paths.gbctl.clone() else {
                self.toast(tr::TOAST_NO_GBCTL, Tone::Bad);
                return;
            };
            self.spawn_action("driver", move || {
                system::run_privileged(&[
                    gbctl.to_string_lossy().into_owned(),
                    "load".into(),
                    p.to_string_lossy().into_owned(),
                ])
            });
        }
    }

    pub fn unload_driver(&mut self, name: String) {
        if system::is_root() {
            self.spawn_action("driver", move || system::unload_driver(&name));
        } else {
            let Some(gbctl) = self.paths.gbctl.clone() else {
                self.toast(tr::TOAST_NO_GBCTL, Tone::Bad);
                return;
            };
            self.spawn_action("driver", move || {
                system::run_privileged(&[
                    gbctl.to_string_lossy().into_owned(),
                    "unload".into(),
                    name,
                ])
            });
        }
    }

    pub fn read_kernel_log(&mut self, privileged: bool) {
        if !self.busy.insert("kernel-log") {
            return;
        }
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let mut res = system::read_dmesg(false);
            if res.is_err() && privileged {
                res = system::read_dmesg(true);
            }
            let _ = tx.send(Job::Kernel(res));
        });
    }

    fn gbexec_argv(&self, exe: &Path, args: &[String]) -> Option<Vec<String>> {
        let gbexec = self.paths.gbexec.as_ref()?;
        let mut v = vec![gbexec.to_string_lossy().into_owned()];
        if self.trace {
            v.push("--trace".into());
        }
        v.push(exe.to_string_lossy().into_owned());
        v.extend(args.iter().cloned());
        Some(v)
    }

    fn start(&mut self, title: String, argv: Vec<String>, cwd: Option<PathBuf>, terminal: bool) {
        match self.procs.launch(LaunchSpec {
            title: title.clone(),
            argv,
            cwd,
            in_terminal: terminal,
        }) {
            Ok(pid) => {
                self.toast(
                    tr::fill(tr::TOAST_LAUNCHED, &[&title, &pid.to_string()]),
                    Tone::Good,
                );
                if let Some(p) = self.procs.list.iter().find(|p| p.pid == pid)
                    && let Some(log) = &p.log
                {
                    self.tails.insert(log.clone(), LogTail::new(log.clone()));
                }
            }
            Err(e) => {
                log_error!("launch {title}: {e}");
                self.toast(e, Tone::Bad);
            }
        }
    }

    /// The desktop of Windows in a window. Windows starts if it does not run yet.
    pub fn open_windows(&mut self) {
        let Some(gbctl) = self.paths.gbctl.clone() else {
            self.toast(tr::TOAST_NO_GBCTL, Tone::Bad);
            return;
        };
        let argv = vec![gbctl.to_string_lossy().into_owned(), "open".into()];
        self.start(tr::WINDOWS.into(), argv, None, false);
    }

    /// Launch the program described by the "Run" card.
    pub fn launch_from_fields(&mut self) {
        let exe = PathBuf::from(self.exe_field.text.trim());
        if !exe.is_file() {
            self.toast(
                tr::fill(tr::TOAST_NO_FILE, &[&exe.to_string_lossy()]),
                Tone::Bad,
            );
            return;
        }
        let args = apps::effective_args(&self.args_field.text, Gfx::from_index(self.gfx_sel));
        let Some(argv) = self.gbexec_argv(&exe, &args) else {
            self.toast(tr::TOAST_NO_GBEXEC, Tone::Bad);
            return;
        };
        let console = pe_icon::pe_info(&exe.to_string_lossy()).is_some_and(|i| i.console);
        let title = exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.start(
            title,
            argv,
            exe.parent().map(Path::to_path_buf),
            self.in_terminal || console,
        );
    }

    pub fn launch_app(&mut self, idx: usize) {
        let Some(a) = self.apps.get(idx).cloned() else {
            return;
        };
        if let Some(launcher) = &a.launcher {
            self.start(
                a.name.clone(),
                launcher.clone(),
                a.exe.parent().map(Path::to_path_buf),
                false,
            );
            return;
        }
        let args = apps::effective_args(&a.args, a.gfx);
        let Some(argv) = self.gbexec_argv(&a.exe, &args) else {
            self.toast(tr::TOAST_NO_GBEXEC, Tone::Bad);
            return;
        };
        self.start(
            a.name.clone(),
            argv,
            a.exe.parent().map(Path::to_path_buf),
            a.console || self.in_terminal,
        );
    }

    pub fn save_custom_from_fields(&mut self) {
        let exe = PathBuf::from(self.exe_field.text.trim());
        if !exe.is_file() {
            self.toast(
                tr::fill(tr::TOAST_NO_FILE, &[&exe.to_string_lossy()]),
                Tone::Bad,
            );
            return;
        }
        let a = apps::custom_from_path(&exe, &self.args_field.text, Gfx::from_index(self.gfx_sel));
        let key = a.key();
        let name = a.name.clone();
        self.apps
            .retain(|x| !(x.source == Source::Custom && x.key() == key));
        self.apps.push(a);
        match apps::save_custom(&self.apps) {
            Ok(()) => {
                self.toast(tr::fill(tr::TOAST_SAVED, &[&name]), Tone::Good);
                if let Some(img) = pe_icon::load_icon(&exe.to_string_lossy()) {
                    self.icons.insert(key, img);
                }
            }
            Err(e) => self.toast(e, Tone::Bad),
        }
    }

    pub fn remove_custom(&mut self, idx: usize) {
        if self
            .apps
            .get(idx)
            .is_some_and(|a| a.source == Source::Custom)
        {
            self.apps.remove(idx);
            if let Err(e) = apps::save_custom(&self.apps) {
                self.toast(e, Tone::Bad);
            }
        }
    }

    // ---- file picker ----

    pub fn open_picker(&mut self, kind: PickKind) {
        let current = match kind {
            PickKind::Exe => self.exe_field.text.clone(),
            PickKind::Sys => self.sys_field.text.clone(),
        };
        let start = Path::new(current.trim())
            .parent()
            .filter(|p| p.is_dir())
            .map(Path::to_path_buf)
            .or_else(|| match kind {
                PickKind::Exe => self.paths.sysroot.clone(),
                PickKind::Sys => self.paths.repo.as_ref().map(|r| r.join("samples")),
            })
            .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into())));
        self.picker = Some(Picker {
            kind,
            dir: PathBuf::new(),
            entries: Vec::new(),
            error: None,
        });
        self.picker_cd(start);
    }

    pub fn picker_cd(&mut self, dir: PathBuf) {
        let Some(p) = self.picker.as_mut() else {
            return;
        };
        let ext = match p.kind {
            PickKind::Exe => ".exe",
            PickKind::Sys => ".sys",
        };
        match std::fs::read_dir(&dir) {
            Ok(rd) => {
                let mut v: Vec<(String, bool)> = rd
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.') {
                            return None;
                        }
                        let is_dir = e.path().is_dir();
                        let matches =
                            name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(ext);
                        (is_dir || matches).then_some((name, is_dir))
                    })
                    .collect();
                v.sort_by(|a, b| {
                    b.1.cmp(&a.1)
                        .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
                });
                p.entries = v;
                p.error = None;
                p.dir = dir;
            }
            Err(e) => p.error = Some(format!("{}: {e}", dir.display())),
        }
    }

    pub fn picker_choose(&mut self, name: &str, is_dir: bool) {
        let Some(p) = self.picker.as_ref() else {
            return;
        };
        let path = p.dir.join(name);
        if is_dir {
            self.picker_cd(path);
            return;
        }
        let s = path.to_string_lossy().into_owned();
        match p.kind {
            PickKind::Exe => self.exe_field.set(&s),
            PickKind::Sys => self.sys_field.set(&s),
        }
        self.picker = None;
    }

    // ---- logs ----

    /// Lines of the current log source (unfiltered).
    pub fn source_lines(&self) -> Vec<&str> {
        match &self.log_source {
            LogSource::Activity => self.activity.iter().map(String::as_str).collect(),
            LogSource::Kernel => self
                .kernel_log
                .as_ref()
                .map(|v| {
                    v.iter()
                        .filter(|l| {
                            !self.only_glassbone || l.to_ascii_lowercase().contains("glassbone")
                        })
                        .map(String::as_str)
                        .collect()
                })
                .unwrap_or_default(),
            LogSource::Process(p) => self
                .tails
                .get(p)
                .map(|t| t.lines.iter().map(String::as_str).collect())
                .unwrap_or_default(),
        }
    }

    pub fn clear_source(&mut self) {
        match &self.log_source {
            LogSource::Activity => applog::clear_activity(),
            LogSource::Kernel => self.kernel_log = Some(Vec::new()),
            LogSource::Process(p) => {
                if let Some(t) = self.tails.get_mut(p) {
                    t.lines.clear();
                    t.generation += 1;
                }
            }
        }
    }
}
