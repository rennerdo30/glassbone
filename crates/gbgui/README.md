# gbgui: Glassbone Control Center

Native Wayland desktop UI for Glassbone. Pure Rust with zero crates.io
dependencies: it speaks the Wayland wire protocol directly and loads FreeType
(`libfreetype.so.6`) and xkbcommon (`libxkbcommon.so.0`) at runtime with `dlopen`.

## Pages

| Page | What it does |
| --- | --- |
| Dashboard | `glassbone.ko` state and version, `binfmt_misc` MZ handlers, sysroot DLL counts and registry hives, GPU / Mesa / Vulkan / D3DKMT bridge, quick actions |
| Applications | Run any `.exe` through `gbexec` (arguments, OpenGL/Direct3D switch, syscall trace, terminal for console programs), app library from Glassbone shortcuts, detected apps and sysroot tools, live process table with Stop |
| Kernel drivers | Load `.sys` images into Ring 0 and unload them, live driver table from `/dev/glassbone` |
| Logs & telemetry | Live `gbexec` output per process, kernel log (`dmesg`, filtered to glassbone), UI activity; filter, follow, copy, clear |

Programs are started detached in their own process group; their output is
captured to `$XDG_STATE_HOME/glassbone/logs/`. Actions that need root
(`binfmt_misc`, `insmod`/`rmmod`, restricted `dmesg`) go through `pkexec`.

## Wayland support

`xdg_wm_base` v4, server-side decorations (`zxdg_decoration_manager_v1`),
fractional scaling (`wp_fractional_scale_manager_v1` + `wp_viewporter`) with an
integer `wl_output` fallback, `wp_cursor_shape_manager_v1`, clipboard copy and
paste (`wl_data_device_manager`), and KWin blur behind the sidebar when offered.

## Keyboard

`Ctrl+1`..`Ctrl+4` switch pages, `Tab` / `Shift+Tab` cycle pages, `Ctrl+L`
focuses the program path, `Ctrl+F` the log filter, `F5` refreshes,
`PageUp`/`PageDown`/`Home`/`End` and arrows scroll.

## Configuration

| Variable | Meaning |
| --- | --- |
| `GLASSBONE_SYSROOT` | Windows sysroot (`.../Windows` or `.../Windows/System32`) |
| `GLASSBONE_GBEXEC`, `GLASSBONE_GBCTL` | Paths to the tools (default: next to `gbgui`, the build dir, or `PATH`) |
| `GLASSBONE_ROOT` | Repository root (for `kernel/glassbone.ko` and `samples/`) |
| `GBGUI_LOG` | `error`, `warn`, `info` (default), `debug` or `trace` |

Custom library entries are stored in `$XDG_CONFIG_HOME/glassbone/apps.conf`.
The UI log is `$XDG_STATE_HOME/glassbone/gbgui.log`.

## Install

```sh
cargo build --release --offline -p gbgui
sudo crates/gbgui/data/install.sh <user> target/release/gbgui
```

This installs `/usr/local/bin/glassbone-ui`, the app launcher entry, the icon,
and a shortcut in `~/Desktop`.
