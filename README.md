<div align="center">

<img src="crates/gbgui/data/glassbone.svg" width="96" alt="Glassbone logo">

# Glassbone

**Run Windows `.exe` programs and `.sys` kernel drivers natively on Linux — no VM, no Wine.**

A clean-room Windows NT 10.0 / 11 compatibility layer built as a loadable Linux kernel module (`glassbone.ko`), a pure-Rust user-mode runtime and a native Wayland control center.

[![CI](https://github.com/rennerdo30/glassbone/actions/workflows/ci.yml/badge.svg)](https://github.com/rennerdo30/glassbone/actions/workflows/ci.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-blue.svg)](LICENSE)
![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-informational)
![Kernel module: C](https://img.shields.io/badge/kernel-C%20%2B%20Kbuild-555)
![Userspace: Rust, zero crates.io deps](https://img.shields.io/badge/userspace-Rust%20%C2%B7%20zero%20deps-orange)
![Status: experimental](https://img.shields.io/badge/status-experimental-yellow)

[Install](#install) · [Quick start](#quick-start) · [Screenshots](#glassbone-control-center) · [How it works](#how-it-works) · [Status](#status) · [Building from source](#building-from-source)

<img src="docs/images/control-center-dashboard.png" alt="Glassbone Control Center dashboard: glassbone.ko loaded, binfmt_misc registered, 3,300 Windows DLLs in the sysroot and one Windows driver running in Ring 0" width="860">

</div>

> [!WARNING]
> Glassbone is experimental research software. It loads a kernel module and can run third-party Windows drivers in **Ring 0**: a bug there can crash your machine. Use a test system or a machine you are happy to reboot.

## Why Glassbone

- **Zero virtualization.** Windows code runs directly on your CPU as ordinary Linux processes and kernel code. No KVM, no hypervisor, no guest OS.
- **Real Windows user mode.** Bring your own Windows 10/11 ISO: the unmodified Microsoft `ntdll.dll`, `kernelbase.dll`, `kernel32.dll`, `d3d11.dll` and friends run against Glassbone's NT syscall layer. Glassbone does not replace them the way Wine does.
- **Windows drivers in Linux Ring 0.** Unmodified x86_64 `.sys` drivers are mapped, relocated and linked against a clean-room `ntoskrnl`/HAL (over 1,700 functions) with the exact Microsoft x64 ABI, and receive real IRPs.
- **Native desktop integration.** `./program.exe` just works through `binfmt_misc`. Win32 windows become native Wayland windows, Direct3D/OpenGL go to Mesa and Vulkan, audio goes to PipeWire.
- **Clean room.** Written from scratch against public NT 10.0 ABIs. No ReactOS code, no Microsoft headers or binaries in this repository.

## Install

One command on any recent x86_64 distribution (Arch, Debian/Ubuntu, Fedora, openSUSE):

```sh
curl -fsSL https://raw.githubusercontent.com/rennerdo30/glassbone/main/install.sh | bash
```

Run it as your normal user; it asks for `sudo` when it needs to. The installer:

1. installs the build dependencies (compiler, kernel headers, DKMS, Rust ≥ 1.85 via your distro or rustup, MinGW-w64 for the samples),
2. clones the source to `/opt/glassbone` and builds `glassbone.ko` and the Rust tools,
3. installs the module with **DKMS** (rebuilt automatically on kernel updates) and loads it at boot,
4. installs `gbexec`, `gbctl`, `gbscmd` and the **Glassbone Control Center** (`glassbone-ui`, with an app-menu entry) into `/usr/local`,
5. registers a persistent `binfmt_misc` handler so Windows `.exe` files run directly.

Import the DLLs from your own Windows 10/11 image in the same step (needs `wimlib`):

```sh
curl -fsSL https://raw.githubusercontent.com/rennerdo30/glassbone/main/install.sh | bash -s -- --iso ~/Downloads/Win11_24H2.iso
```

<details>
<summary><b>Installer options</b></summary>

| Option | What it does |
| --- | --- |
| `--iso FILE` | Install Windows 11 from your own ISO or `install.wim` into `/usr/local/share/glassbone/sysroot`. It takes about 20 GB, and 10 more have to be free |
| `--edition NAME` | With `--iso`: which edition, as `gbctl editions FILE` lists them (default: Pro) |
| `--user NAME` | With `--iso`: the user in Windows (default: your name in Linux) |
| `--prefix DIR` | Install prefix (default `/usr/local`) |
| `--src DIR` | Where to clone the source (default `/opt/glassbone`) |
| `--ref REF` | Branch or tag to install (default `main`) |
| `--kernel KVER` | Build the module for another installed kernel |
| `--with-scmd` | Enable the `gbscmd` service so Windows programs can install their own drivers. It exposes driver loading to every local user, so only use it on trusted machines |
| `--no-deps` | Don't touch distro packages (bring your own toolchain and headers) |
| `--no-dkms` | Install the module for the running kernel only |
| `--no-module`, `--no-binfmt`, `--no-gui`, `--no-samples`, `--no-autoload` | Skip that part |

From a clone, run `./install.sh [options]` instead; it builds that checkout.

</details>

**Requirements:** x86_64 CPU, Linux 5.11 or newer (developed on 6.x/7.x), a Wayland session for GUI programs. **Secure Boot** blocks unsigned modules: enroll a MOK key for DKMS signing or turn Secure Boot off. On **immutable systems** (SteamOS, Fedora Atomic) where `/lib/modules` is read-only, the installer keeps the module under the prefix and loads it with a `glassbone-module.service` unit instead.

**Uninstall:** `glassbone-uninstall` removes the module, tools, launcher, `binfmt_misc` entry and config. Your imported Windows and what programs changed on drive C: are kept unless you add `--purge`.

## Quick start

```sh
# Windows on its desktop, in a window: also "Windows" in the app menu. The first time, Windows sets itself up like on a new PC.
# That takes some minutes. The user, the region, the keyboard and the time zone are those of your Linux.
gbctl open
# Without the window. The installation stays as it is; what Windows and programs change is kept in /var/lib/glassbone/changes
sudo systemctl start glassbone
sudo systemctl stop glassbone           # shuts Windows down in order
# Run Windows programs straight from the shell (binfmt_misc) or explicitly
./hello.exe
gbexec app.exe
# Programs of Windows by their name, as in its own console
gbexec notepad
# Console programs use the terminal, also with keys, colours and Ctrl+C, and their output goes into pipes and files
gbexec 'C:\Windows\System32\cmd.exe'
gbexec 'C:\Windows\System32\ipconfig.exe' | grep IPv4

# Load an unmodified Windows driver into Ring 0 and talk to it
sudo gbctl load /opt/glassbone/samples/hello_drv/hello_drv.sys
gbctl list
/opt/glassbone/samples/hello_app/hello_nt.exe     # NtDeviceIoControlFile -> hello_drv.sys

# Install Windows later: run the installer again with --iso. By hand into another folder, and started from there:
gbctl editions Win11.iso
sudo gbctl import-iso Win11.iso /srv/windows --edition Home --user anna
sudo gbctl start /srv/windows/Windows --changes /srv/windows-changes

# Or do all of it from the desktop
glassbone-ui
```

Output of the bundled sample right after `install.sh` (Linux 7.3):

```text
$ ./samples/hello_app/hello_nt.exe
=== hello_nt.exe (Native x86_64 Windows PE64, Zero VM, Zero Wine) ===
  TEB gs:[0x30] = 0x0000000018000000  PEB gs:[0x60] = 0x00007efdfe4a1000  NT 10.0 build 26300
  NtQuerySystemInformation -> status=0x0000000000000000 cpus=4 page_size=4096 phys_pages=1512954
  NtQueryPerformanceCounter -> ticks=611931819 freq=10000000 Hz
  NtAllocateVirtualMemory -> status=0x0000000000000000 base=0x00007efdfe470000 size=8192
  NtCreateFile(\Device\GlassboneHello) -> status=0x0000000000000000 handle=0x0000000000000100
  NtDeviceIoControlFile -> status=0x0000000000000000 reply="hello_drv.sys [Ring0 NT10 #1]: direct NT syscall from hello_nt.exe!"
```

## Glassbone Control Center

`glassbone-ui` is a native Wayland desktop app written in pure Rust: it speaks the Wayland wire protocol directly and loads only FreeType and xkbcommon at runtime. It shows the live state of `glassbone.ko`, `binfmt_misc`, your Windows sysroot and the graphics stack. You can launch programs (with OpenGL/Direct3D selection and syscall tracing), load and unload Ring-0 drivers, and follow `gbexec` and kernel logs. Actions that need root go through polkit. See [`crates/gbgui`](crates/gbgui/README.md).

| Applications | Kernel drivers |
| --- | --- |
| <img src="docs/images/control-center-apps.png" alt="Applications page with the app library listing Command Prompt, Notepad and other Windows tools from the imported sysroot" width="420"> | <img src="docs/images/control-center-drivers.png" alt="Kernel drivers page with hello_drv.sys loaded in Ring 0 behind \Device\GlassboneHello" width="420"> |

<details>
<summary>Logs &amp; telemetry</summary>

<img src="docs/images/control-center-logs.png" alt="Logs and telemetry page with Control Center activity log" width="640">

</details>

## How it works

```text
  Windows PE64 .exe  ──  real System32 DLLs from your ISO (ntdll, kernelbase, user32, d3d11, ...)
         │  launched by binfmt_misc → gbexec (Rust): PE loader, TEB/PEB on %gs, WoW64 for 32-bit
         │  every `syscall` in ntdll traps via PR_SET_SYSCALL_USER_DISPATCH
  ───────┼──────────────────────────────────────────────────────────────── Ring 3 / Ring 0
         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │                          glassbone.ko                            │
  │  ┌───────────────────────────┐    ┌───────────────────────────┐  │
  │  │ NT 10.0 executive         │    │ Ring-0 PE64 driver host   │  │
  │  │ objects, handles, sync,   │    │ relocs / IAT / ms_abi,    │  │
  │  │ files, sections, registry │    │ 1,700+ ntoskrnl/HAL       │  │
  │  │ D3DKMT / WDDM kernel ABI  │    │ exports, WDM IRP dispatch │  │
  │  └─────────────┬─────────────┘    └─────────────┬─────────────┘  │
  └────────────────┼────────────────────────────────┼────────────────┘
                   ▼                                ▼
     Linux kernel: MM, VFS, threads, DRM, USB/HID — Wayland, Mesa/Vulkan, PipeWire
```

**Applications, Windows DLLs and system processes come from the Windows installation.**
Glassbone implements kernel services and drivers. The loader still contains some NT
object and syscall implementations that must move to the module. See the
[native execution rules and remaining work](docs/NATIVE.md).

## Status

Tried with Windows 11 (build 26300) in a virtual machine with a real graphics card behind it. It has not run on many computers yet.

| Area | State |
| --- | --- |
| Installation | `install.sh --iso` unpacks Windows from its ISO, and the first start sets it up without questions. Restart and shutdown work. |
| Desktop | Explorer, taskbar, Start menu, notifications, calendar, quick settings, Settings, Task Manager, Disk Management and most administrative tools. The window can have any size and is sharp at scales such as 150 %. |
| Keyboard, mouse and clipboard | The keys go through as on a real keyboard, and Num Lock and Caps Lock follow Linux. Text, web pages, pictures and files are copied from Linux and pasted in Windows, and the other way round. |
| Programs | Tried: Firefox, Edge, LibreOffice, VLC, 7-Zip, Notepad++, Git for Windows, Python. Steam starts up to its sign-in window. |
| 32-bit programs | Run with Windows' own WoW64 libraries. |
| Graphics | Direct3D 9 to 11 for the desktop and simple programs, on the graphics card through OpenGL of Mesa. Games and other large 3D scenes fail. Drivers for Direct3D 9 to 12 and OpenGL 4.6 on Vulkan run such scenes in the lab, for 64- and 32-bit programs, and are to follow. Vulkan programs draw with the Vulkan driver of Linux. Windows and its programs see the name and memory of the real card. |
| Sound | Loudspeakers and microphone, through PipeWire or PulseAudio, with the volume controls of Windows. Linux records only while a program in Windows listens. |
| Network | Connections of programs use Linux' network. Windows shows it as connected. Shared folders of other computers (SMB) open in Explorer and in programs; tried with Samba only. Folders that Linux has mounted are on drive Z:. |
| Services | Windows' own service manager starts them. They run in the original program files. |
| Drivers | Many of Windows' own kernel drivers run inside `glassbone.ko`, for example `win32k` and `dxgkrnl`. Drivers for USB and HID devices are not connected to Linux yet. |

What does not work:

- Apps from the Microsoft Store, activation, and what depends on them: the search of the taskbar and the new context menu of the desktop. Their
  checks go through an encrypted interface of Windows' kernel, which Glassbone does not imitate.
- Sharing folders of this Windows with other computers.
- Games with an anti-cheat driver, and whatever else wants to look into the kernel.

Application and game compatibility is experimental.

## Building from source

Requirements: kernel headers for your running kernel, `gcc`, `make`, Rust ≥ 1.85 and, for the clipboard and the samples, `x86_64-w64-mingw32-gcc`.

```sh
git clone https://github.com/rennerdo30/glassbone.git && cd glassbone
make module tools programs sample   # glassbone.ko, Rust tools, the clipboard program, sample .exe/.sys
cargo test --workspace          # host unit tests
sudo modprobe dns_resolver && sudo insmod kernel/glassbone.ko
sudo ./target/release/gbctl register-binfmt "$PWD/target/release/gbexec"
./samples/hello_app/hello_nt.exe
```

Or install your working copy with `./install.sh`. The Rust workspace has **zero crates.io dependencies** and builds offline.

<details>
<summary><b>Repository layout</b></summary>

| Path | Description |
| --- | --- |
| [`kernel/`](kernel) | Portable out-of-tree Linux kernel module `glassbone.ko`: NT executive, syscall table, Ring-0 PE loader and driver host |
| [`include/`](include) | Shared C UAPI header for the `/dev/glassbone` ioctls |
| [`crates/glassbone-uapi`](crates/glassbone-uapi) | `#![no_std]` Rust UAPI structs, ioctl codes and NT 10.0 syscall numbers |
| [`crates/glassbone-pe`](crates/glassbone-pe) | `#![no_std]` PE32/PE32+ loader: sections, relocations, imports, exports |
| [`crates/glassbone-display`](crates/glassbone-display) | The files of Glassbone's display driver that Windows loads |
| [`crates/gbexec`](crates/gbexec) | PE loader, syscall dispatch and Glassbone WDDM drivers |
| [`crates/gbctl`](crates/gbctl) | CLI: load/unload/list drivers, send ioctls, import Windows ISOs, manage `binfmt_misc` |
| [`crates/gbscmd`](crates/gbscmd) | Privileged Service Control Manager daemon that loads Ring-0 drivers for Windows programs |
| [`crates/gbgui`](crates/gbgui) | Glassbone Control Center, the native Wayland desktop UI |
| [`programs/`](programs) | Ordinary Windows programs that `gbctl` starts in Windows: `clipboard.exe` for copy and paste |
| [`samples/`](samples) | Real Windows binaries built with MinGW-w64: `hello_drv.sys`, `hello_nt.exe`, `hello_win32.exe`, `hello_ntdll.exe`, `hello_gui.exe`, `hello_dxgi.exe` |
| [`packaging/`](packaging) | DKMS config and the `gbscmd` systemd unit |
| [`install.sh`](install.sh), [`scripts/uninstall.sh`](scripts/uninstall.sh) | One-command installer and uninstaller |
| [`docs/`](docs) | Architecture notes and NT 10.0 ABI details |

</details>

## Contributing

Issues and pull requests are welcome. Please keep to the project rules:

- **Zero virtualization.** No KVM, hypervisors or VM-based execution.
- **Clean room.** Never copy or derive from ReactOS or Microsoft proprietary headers or binaries.
- **Rust for userspace.** Userspace stays in the zero-dependency Rust workspace, and the kernel module stays portable across Linux 6.x/7.x distributions.
- **Keep Windows DLLs unmodified.** Bridge at the kernel/driver boundary instead.

CI builds `glassbone.ko`, the Rust workspace (`fmt`, `clippy -D warnings`, tests) and the MinGW samples on every push.

## Legal

Glassbone is an independent open-source clean-room research project. It is not affiliated with or endorsed by Microsoft Corporation or the Linux Foundation. Windows is a trademark of Microsoft Corporation. This repository contains no proprietary operating system binaries, ISOs or headers; you supply your own licensed Windows image.

## License

[GNU General Public License v2.0 only](LICENSE) (`GPL-2.0-only`).
