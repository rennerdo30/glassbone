<div align="center">

<img src="crates/gbgui/data/glassbone.svg" width="96" alt="Glassbone logo">

# Glassbone

**The real Windows 11, its desktop and its programs, running on the Linux kernel. No virtual machine, no Wine.**

[![CI](https://github.com/rennerdo30/glassbone/actions/workflows/ci.yml/badge.svg)](https://github.com/rennerdo30/glassbone/actions/workflows/ci.yml)
[![Kernels](https://github.com/rennerdo30/glassbone/actions/workflows/kernels.yml/badge.svg)](https://github.com/rennerdo30/glassbone/actions/workflows/kernels.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-blue.svg)](LICENSE)
![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-informational)
![Status: experimental](https://img.shields.io/badge/status-experimental-yellow)

[What it is](#what-it-is) · [From the ISO to the desktop](#from-the-iso-to-the-desktop) · [What works](#what-works) · [When something goes wrong](#when-something-goes-wrong) · [How it works](#how-it-works) · [Building](#building-from-source)

<img src="docs/images/desktop.png" alt="The desktop of Windows 11 with its Start menu open, in a window on the GNOME desktop of Ubuntu" width="900">

</div>

## What it is

Glassbone is a second kernel interface for Linux. Its kernel module, `glassbone.ko`, offers what the kernel of Windows 11 offers, and the
rest is Windows itself: you bring an ISO from Microsoft, and its own files run, unchanged, as processes of Linux. The session manager starts
the services, the services start the sign-in, and the sign-in starts Explorer, as on a PC.

| | Wine, Proton | A virtual machine | Glassbone |
| --- | --- | --- | --- |
| What a program talks to | Wine's own versions of Windows' libraries | Windows with its own kernel | Windows' own libraries and services, on a kernel module in Linux |
| Runs on | The Linux kernel | A simulated computer | The Linux kernel |
| Memory and processors | Shared with Linux | Set aside for the machine | Shared with Linux |
| Needs a Windows image | No | Yes | Yes |
| How far it is | Used every day by many people | Used every day by many people | An experiment |

> [!WARNING]
> Glassbone is experimental. It loads a large kernel module, and drivers of Windows run inside of the Linux kernel. A mistake there can crash
> the computer, and what is not saved is lost. Windows' services run with the rights of `root`. Use a computer or a virtual machine that you
> can do without, and keep nothing in this Windows that you have nowhere else.

## From the ISO to the desktop

This is the whole way, from nothing to a Windows desktop with programs on it. It was written down on a new Ubuntu 26.04 with GNOME, with the times it
took in a virtual machine with 8 processors and 6 GB of memory.

### 1. What you need

| | |
| --- | --- |
| Processor | x86_64 |
| Memory | 8 GB. It was written down with 6 GB, which is enough but not much |
| Disk | 30 GB free: about 20 GB for Windows, the rest while it is installed |
| Linux | Kernel 6.8 or newer, with `systemd`. Built on every change for Ubuntu, Debian, Fedora, openSUSE, AlmaLinux and Arch |
| Desktop | A Wayland session. GNOME and KDE Plasma were tried |
| Secure Boot | Off, or a key of your own for the module, see [below](#when-something-goes-wrong) |
| Windows | An ISO of Windows 11 for x64, from [Microsoft's download page](https://www.microsoft.com/software-download/windows11). Tried with build 26300. You need a licence for it, as for any other computer |

### 2. Install

Run this as your normal user, with the path of your ISO. It asks for your password when it needs `sudo`.

```sh
curl -fsSL https://raw.githubusercontent.com/rennerdo30/glassbone/main/install.sh | bash -s -- --iso ~/Downloads/Win11.iso
```

The installer fetches the compiler, the headers of your kernel and Rust, builds Glassbone, and unpacks Windows from the ISO. It takes your
name, language, keyboard and time zone from Linux and says so:

```text
==> Windows 11 Pro (en-US): user anna, computer UBUNTU, region en-US, keyboard 0409:00000409, time zone Eastern Standard Time
```

This took about 5 minutes. If your ISO has several editions, `--edition Home` picks one; `gbctl editions Win11.iso` lists them. When it is ready, the
last lines are:

```text
Start Windows: gbctl open (or 'Windows' in your app menu)
The first start takes some minutes, and Windows restarts once or twice.
```

### 3. The first start

```sh
gbctl open
```

The same is behind **Windows** in your app menu. Linux asks for your password, because this starts a service of the system, and a window opens.
In it you see what a new PC shows: the logo, "Getting ready", a restart, "This might take a few minutes", and then the desktop with the Start menu
open. This took 3 minutes and 20 seconds, and there is nothing to answer: your user is there already, without a password in Windows, and signed in.

For the first minutes Windows still sets up things in the background, so the first windows open slowly.

### 4. Use the desktop

- **The window** has any size you give it, and the screen of Windows follows. <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>Enter</kbd> makes it a full screen
  and back. There, Windows gets all keys, also the Windows key; GNOME asks once whether it may.
- **The clipboard** is shared. Copy in Linux, paste in Windows, and the other way round: text, pictures and files.
- **Your files of Linux** are on drive `Z:`, your documents for example in `Z:\home\anna\Documents`. Programs read and write there with your rights.
- **The network** is that of Linux, so Edge works at once. Sound goes to the loudspeakers of Linux.

<p align="center"><img src="docs/images/clipboard.png" alt="Text copied between the text editor of GNOME and Notepad++ in Windows" width="720"></p>

### 5. Install a program for Windows

As on a PC. For Notepad++, for example:

1. Open **Edge** in the taskbar, go to [notepad-plus-plus.org](https://notepad-plus-plus.org/downloads/) and download the installer.
2. Click on **Open file**. Windows asks whether the program may change something. Say **Yes**.
3. Click through the installer. The program is in the Start menu then.

| | |
| --- | --- |
| <img src="docs/images/permission.png" alt="User Account Control asks whether Notepad++ may make changes" width="420"> | <img src="docs/images/installing.png" alt="The installer of Notepad++ copies its files" width="420"> |

What you have downloaded in Linux you start from there. This is the installer of 7-Zip, a 32-bit program, in a terminal of Ubuntu:

```sh
cd ~/Downloads
chmod +x 7z2607.exe
./7z2607.exe
```

And this is a file from the documents of Ubuntu in Notepad++:

<p align="center"><img src="docs/images/notepad.png" alt="Notepad++ in Windows shows the file Z:\home\anna\Documents\list.md" width="720"></p>

### 6. Every day

| | |
| --- | --- |
| Open the desktop | **Windows** in the app menu, **Open Windows** in the Control Center, or `gbctl open`. If Windows does not run yet, Linux asks for your password, and the start takes about 30 seconds |
| Close the window | Windows goes on, with everything that is open. Open it again and you are back |
| End Windows | Start menu > Power > **Shut down**, or `gbctl stop`. This takes about 10 seconds |
| Start Windows together with Linux | `sudo systemctl enable glassbone` |
| Where things are | Windows is in `/usr/local/share/glassbone/sysroot` and never changes. All changes, your programs and files among them, are in `/var/lib/glassbone/changes` |

## What works

Tried with Windows 11 (build 26300) in virtual machines with a real graphics card behind them. It has not run on many computers yet.

| Area | State |
| --- | --- |
| Installation | `install.sh --iso` unpacks Windows, and the first start sets it up without questions. Restart and shutdown work. |
| Desktop | Explorer, taskbar, Start menu, notifications, calendar, quick settings, Settings, Task Manager, Disk Management and most administrative tools. The window can have any size and is sharp at scales such as 150 %. |
| Keyboard, mouse, clipboard | The keys go through as on a real keyboard. Games can turn their view with the mouse. Text, web pages, pictures and files are copied in Linux and pasted in Windows, and the other way round. |
| Game controllers | Every gamepad that Linux knows is an Xbox 360 controller in Windows, with its motors, for 64- and 32-bit games. It can be connected at any time. Tried with virtual gamepads only. When one is connected, Windows shows a message that the Game Bar cannot be opened; close it. |
| Programs | Tried: Firefox, Edge, LibreOffice, VLC, 7-Zip, Notepad++, Git for Windows, Python. Steam starts up to its sign-in window. |
| 32-bit programs | Run with Windows' own WoW64 libraries. |
| Graphics | The desktop and simple Direct3D 9 to 11 programs run on the graphics card, through OpenGL of Mesa. Games and other large 3D scenes fail so far. Vulkan programs use the Vulkan driver of Linux. |
| Sound | Loudspeakers and microphone, through PipeWire or PulseAudio, with the volume controls of Windows. Linux records only while a program in Windows listens. |
| Network | Programs use the network of Linux. Shared folders of other computers (SMB) open in Explorer and in programs; tried with Samba only. |
| Drivers | Many of Windows' own kernel drivers run inside `glassbone.ko`, for example `win32k` and `dxgkrnl`, and simple ones of others. The Device Manager can switch their devices off and on and restart them. Real USB devices are not connected to Windows yet. |

**Next:** drivers for Direct3D 9 to 12 and OpenGL 4.6 that draw with Vulkan. In the lab they run large scenes in 64- and 32-bit programs at the speed of
the card. They are not part of Glassbone yet.

What does not work:

- **Apps from the Microsoft Store, activation, printing**, and what depends on them: the search of the taskbar and the new context menu of the
  desktop. Their checks go through an encrypted interface of Windows' kernel, which Glassbone does not imitate.
- **Games with an anti-cheat driver**, and whatever else wants to look into the kernel.
- **Other USB devices**, and what an Xbox 360 controller does not have: steering wheels, flight sticks, gyroscopes. Windows sees the keyboard, the
  mouse, the gamepads, the drives, the sound and the network of Linux.
- **Sharing folders** of this Windows with other computers.

## When something goes wrong

| What you see | What to do |
| --- | --- |
| `could not load glassbone.ko` | Usually Secure Boot, which refuses modules without a known signature. Turn it off in the firmware, or let DKMS sign: `sudo mokutil --import /var/lib/dkms/mok.pub` (Ubuntu: `/var/lib/shim-signed/mok/MOK.der`), restart, and confirm the key on the blue screen. Then run the installer again. |
| `could not install: … linux-headers-…` | The headers for the running kernel are gone from the package server because there is a newer kernel. Update, restart, and run the installer again. |
| `DKMS build failed` | `/var/lib/dkms/glassbone/*/build/make.log` has the reason. Please [open an issue](https://github.com/rennerdo30/glassbone/issues) with its last lines and the output of `uname -r`. |
| No window, or `gbctl open` ends with an error | `journalctl -u glassbone -b` is the log of Windows' start, `sudo dmesg` that of the module. The window needs a Wayland session: `echo $XDG_SESSION_TYPE`. |
| A program does not start | `gbexec 'C:\path\program.exe'` in a terminal shows the reason in most cases. |
| 32-bit programs end at once | The kernel needs `CONFIG_MODIFY_LDT_SYSCALL=y`. Some hardened kernels leave it out. |
| The Windows key opens the menu of Linux | In a window your desktop keeps this key. In full screen, <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>Enter</kbd>, Windows gets it. |
| `./program.exe` starts Wine | Both have registered `.exe` files. Use `gbexec program.exe`, or remove the other entry. |
| You want to begin again | `gbctl stop`, then delete `/var/lib/glassbone/changes`. The next start sets up a new Windows. **Everything that you had in this Windows is gone then.** |

## Command line and Control Center

```sh
# Windows
gbctl open                              # start it if necessary, and show its desktop
sudo systemctl start glassbone          # start it without a window
sudo systemctl stop glassbone           # shut it down in order
sudo systemctl enable glassbone         # start it together with Linux

# Programs, from a terminal of Linux
./hello.exe                             # any file, through binfmt_misc
gbexec notepad                          # by name, as in the console of Windows
gbexec 'C:\Windows\System32\ipconfig.exe' | grep IPv4

# Drivers
sudo gbctl load driver.sys              # into the kernel of Linux
gbctl list
sudo gbctl unload driver.sys

# A second Windows in another folder
gbctl editions Win11.iso
sudo gbctl import-iso Win11.iso /srv/windows --edition Home --user anna
sudo gbctl start /srv/windows/Windows --changes /srv/windows-changes
```

A program of Windows without a window runs in the terminal of Linux, with keys, colours and exit code. This is the real command prompt:

<p align="center"><img src="docs/images/terminal.png" alt="The command prompt of Windows 11 in the terminal of Ubuntu lists the files on drive C:" width="720"></p>

The **Glassbone Control Center** (`glassbone-ui`, also in your app menu) shows the state of the module, of Windows and of the graphics, starts
programs, loads drivers and follows the logs. What needs the rights of `root` asks for your password. More in
[`crates/gbgui`](crates/gbgui/README.md).

| Dashboard | Applications |
| --- | --- |
| <img src="docs/images/control-center-dashboard.png" alt="Dashboard of the Control Center: the module is loaded, Windows is installed, one driver runs" width="420"> | <img src="docs/images/control-center-apps.png" alt="Applications page with programs of Windows, such as Command Prompt and Notepad" width="420"> |

<details>
<summary><b>All options of the installer</b></summary>

| Option | What it does |
| --- | --- |
| `--iso FILE` | Install Windows 11 from your own ISO or `install.wim` into `/usr/local/share/glassbone/sysroot`. Can be given later, too: run the installer again |
| `--edition NAME` | With `--iso`: which edition, as `gbctl editions FILE` lists them (default: Pro) |
| `--user NAME` | With `--iso`: the user in Windows (default: your name in Linux) |
| `--prefix DIR` | Where programs go (default `/usr/local`) |
| `--src DIR` | Where the source goes (default `/opt/glassbone`) |
| `--ref REF` | Branch or tag to install (default `main`) |
| `--kernel KVER` | Build the module for another installed kernel |
| `--with-scmd` | Enable the `gbscmd` service so Windows programs can install their own drivers. Every local user can load drivers then, so only use it on a machine that you trust |
| `--no-deps` | Do not touch packages of the distribution; you provide the compiler and the headers |
| `--no-dkms` | Install the module for the running kernel only |
| `--no-module`, `--no-autoload`, `--no-binfmt`, `--no-gui`, `--no-samples` | Skip that part |

On systems with a read-only `/lib/modules` (SteamOS, Fedora Atomic) the module stays under the prefix, and `glassbone-module.service` loads it.

</details>

### Update and uninstall

Run the installer again without `--iso` to update. Windows stays as it is.

`glassbone-uninstall` removes everything except for Windows and your files in it. `glassbone-uninstall --purge` removes these, too.

## How it works

```text
   smss.exe → csrss.exe, wininit.exe → services.exe, lsass.exe          The files from your ISO, unchanged.
              winlogon.exe → explorer.exe → your programs               Each is a process of Linux.
   ═════════════════════════════════════════════════════ system calls
   glassbone.ko    objects, processes, memory, files, registry,
                   security, drivers of Windows (win32k, dxgkrnl, ...)
   ─────────────────────────────────────────────────────────────────
   Linux           processor time, memory, file systems, network, graphics card, sound
```

A library of Windows asks its kernel with the instruction `syscall`. Linux turns this into a signal, the loader `gbexec` takes it, and `glassbone.ko`
does what the kernel of Windows would do, with what Linux has. Everything above this line is Microsoft's own code from your ISO. Drivers of
Windows find about 2,150 functions of its kernel in the module and run there at full speed.

- [How Glassbone works](docs/ARCHITECTURE.md): the parts and how they fit together
- [The NT kernel in `glassbone.ko`](docs/KERNEL.md): every area in detail
- [Windows and graphics](docs/WIN32K.md): the real `win32k` drivers
- [What Glassbone may imitate, and what not](docs/NATIVE.md)

## Building from source

You need the headers of your kernel, `gcc`, `make`, Rust 1.88 or newer and, for the clipboard and the samples, `x86_64-w64-mingw32-gcc`. There are no
other packages to download: the Rust part has no dependencies.

```sh
git clone https://github.com/rennerdo30/glassbone.git && cd glassbone
./install.sh                            # build and install this copy
```

Or without installing:

```sh
make module tools programs sample       # glassbone.ko, the tools, the clipboard program, the samples
cargo test --workspace
sudo modprobe dns_resolver && sudo insmod kernel/glassbone.ko
sudo ./target/release/gbctl register-binfmt "$PWD/target/release/gbexec"
./samples/hello_app/hello_nt.exe        # a program that asks the kernel directly, without Windows
```

<details>
<summary><b>What is where</b></summary>

| Path | |
| --- | --- |
| [`kernel/`](kernel) | The kernel module, in C |
| [`include/`](include), [`crates/glassbone-uapi`](crates/glassbone-uapi) | The interface of the module, for C and Rust |
| [`crates/gbexec`](crates/gbexec) | The loader of programs, and Glassbone's graphics drivers for Windows |
| [`crates/gbctl`](crates/gbctl) | The command line: unpacks ISOs, starts Windows, shows its screen, loads drivers |
| [`crates/gbgui`](crates/gbgui) | The Control Center |
| [`crates/gbscmd`](crates/gbscmd) | Optional service that lets programs of Windows install drivers |
| [`crates/glassbone-pe`](crates/glassbone-pe), [`crates/glassbone-display`](crates/glassbone-display) | Reading `.exe` files; the files of the graphics driver |
| [`programs/`](programs) | A small program that runs in Windows, for copy and paste |
| [`samples/`](samples) | Example programs and drivers, and the tests: each with the output of a real Windows to compare with |
| [`packaging/`](packaging), [`scripts/`](scripts) | DKMS, systemd, uninstaller |

</details>

## Contributing

Reports of what works and what does not are very welcome, above all from real computers: distribution, `uname -r`, graphics card, and what you did.
For changes, please keep to these rules:

- **Only the kernel.** Files of Windows are never replaced or changed. What is missing is added in `glassbone.ko`.
- **Clean room.** Nothing from ReactOS, and nothing from Microsoft's code, headers or binaries.
- **No virtual machine**, no hypervisor.
- **Rust for everything outside of the kernel**, without dependencies.

Every push is built and tested, with the kernels of eight distributions.

## Legal

Glassbone is an independent project. It is not affiliated with or endorsed by Microsoft Corporation or the Linux Foundation. Windows is a trademark
of Microsoft Corporation. This repository contains no files of Windows; you bring your own licensed copy.

## License

[GNU General Public License v2.0 only](LICENSE) (`GPL-2.0-only`)
