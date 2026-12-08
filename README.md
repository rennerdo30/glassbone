# Glassbone

> Clean-room, zero-virtualization Windows NT 10.0/11 compatibility layer for Linux (`glassbone.ko`) — native `.exe` execution **and** native `.sys` drivers directly on the Linux kernel.

**Glassbone** is an experimental, from-scratch Linux kernel module exploring how far native x86_64 Windows execution can be pushed directly on Linux — **with zero hypervisors, zero KVM, zero virtual machines, zero Wine, and zero ReactOS code.**

```text
  Linux Userspace / Native Windows PE64 .exe (via binfmt_misc / gbctl)
         │  Real Windows ISO System32 DLLs (ntdll, kernelbase, ...)
         │  NT 10.0 syscalls (direct kernel trap) & /dev/glassbone
  ───────┼────────────────────────────────────────────────── Ring 3 / Ring 0
         ▼
  ┌────────────────────────────────────────────────────────┐
  │                     glassbone.ko                       │
  │  ┌──────────────────┐      ┌────────────────────────┐  │
  │  │ In-Kernel NT 10  │      │   Ring-0 PE64 Loader   │  │
  │  │ Executive        │      │  (relocs / IAT / ABI)  │  │
  │  │ • Object Manager │      └───────────┬────────────┘  │
  │  │ • Handles / Sync │                  │ MS_ABI        │
  │  │ • NT Syscalls    │      ┌───────────▼────────────┐  │
  │  │ • PEB / TEB      │      │ Loaded Windows .sys    │  │
  │  └────────┬─────────┘      │ Drivers (WDM/USB/HID)  │  │
  │           │                └───────────┬────────────┘  │
  └───────────┼────────────────────────────┼───────────────┘
              ▼                            ▼
          Linux Kernel (MM, VFS, Threads, USB, HID, DRM/Wayland)
```

## Two Co-Equal Goals

1. **Native Windows `.exe` Execution (No VM, No Wine)**
   - Run real x86_64 Windows PE64 executables directly as Linux processes, backed by an in-kernel NT 10.0 executive (Object Manager, handles, virtual memory, sync, Registry, NT syscalls).
   - Bring-Your-Own-Windows-ISO: mount your own Windows ISO (`install.wim`) so real Microsoft user-mode DLLs (`ntdll.dll`, `kernelbase.dll`, `kernel32.dll`, etc.) run natively against Glassbone's NT syscall layer, bridging display/GPU directly to Wayland + Vulkan.
2. **Native Windows `.sys` Drivers in Linux Ring 0 (No VM)**
   - Load unmodified x86_64 PE64 `.sys` kernel drivers directly into Linux Ring 0, resolve `ntoskrnl.exe` / WDM / KMDF imports with exact Microsoft x64 ABI (`ms_abi`), and bridge IRPs directly to Linux's USB/HID/PCI subsystems (e.g., Windows-only gaming headsets, keyboards, mice, audio interfaces).

## Principles

- **Zero virtualization:** No KVM, no hypervisor, no VM runtime. Everything executes natively on the Linux kernel.
- **Clean-room NT 10.0 / Windows 11:** Built from scratch targeting modern x86_64 NT 10.0 ABIs. Zero ReactOS code, zero proprietary binaries shipped.
- **Any Linux distro:** Ships as a portable out-of-tree loadable Linux kernel module (`glassbone.ko`).

## Roadmap

1. **Milestone 1 — Ring-0 PE64 Loader & NT 10.0 Kernel Core** *(verified live on Linux 7.3)*
   - PE32+ (PE64) parser, section mapper, base relocation engine, IAT/export resolver, strict W^X page protections, `MS_ABI` call boundary, tracked NT pool allocator, NT device/IRP dispatcher.
   - Proves real x86_64 Windows `.sys` binary execution (`hello_drv.sys`) + IOCTLs live inside Linux Ring 0 with zero kernel warnings.
2. **Milestone 2 — Native Windows `.exe` Execution (Zero-VM, Zero-Wine)** *(verified live on Linux 7.3)*
   - User-mode PE64 `.exe`/`.dll` loader (`gbexec`) + `binfmt_misc` `MZ` handler + real x86_64 `PEB`/`TEB` on `%gs` (`ARCH_SET_GS`).
   - Direct raw Windows NT 10.0 `syscall` interception via Linux `PR_SET_SYSCALL_USER_DISPATCH` → `glassbone.ko` in-kernel NT executive (`NtCreateFile`, `NtReadFile`, `NtWriteFile`, `NtDeviceIoControlFile`, `NtClose`, `NtQuerySystemInformation`, `NtQueryPerformanceCounter`, `NtDelayExecution`, `NtAllocateVirtualMemory`, `NtTerminateProcess`).
   - Proved end-to-end: real Windows `hello_nt.exe` and `hello_win32.exe` launched directly via `./hello_nt.exe`, talking through `glassbone.ko` straight to `hello_drv.sys` in Linux Ring 0.
3. **Milestone 3 — Zero-Dep Rust Workspace, Real Windows 11 `ntdll.dll` & First Unmodified Windows 11 `.exe`** *(verified live on Linux 7.3)*
   - Zero-external-dependency Rust workspace (`glassbone-uapi`, `glassbone-pe`, `gbctl`, `gbexec`) + `gbctl import-iso` (`wimextract` Windows ISO importer).
   - Maps real x64 `KUSER_SHARED_DATA` (`0x7FFE0000`), resolves forwarded exports, ordinal imports (`ImportSymbol::Ordinal`), and API Sets, and dynamically scans all 489+ syscall stubs out of real Windows 10/11 `ntdll.dll` at load time.
   - Proved end-to-end:
     - `hello_ntdll.exe` executes **real Microsoft Windows 11 24H2 `ntdll.dll` (`10.0.26100`)** natively on Linux — calling `ntdll!RtlGetNtVersionNumbers`, `ntdll!RtlInitUnicodeString`, `ntdll!NtCreateFile`, and `ntdll!NtDeviceIoControlFile` straight through `glassbone.ko` into `hello_drv.sys` in Linux Ring 0.
     - **Unmodified Microsoft Windows 11 24H2 `hostname.exe`** (all 52 imports across `msvcrt`, `WS2_32` ordinal `#115`, `api-ms-win-core-*`, and real `ntdll.dll`) runs directly on Linux `7.3.7-arch1-1`, prints the Linux host's hostname, and exits `0` — zero VM, zero Wine.
4. **Milestone 4 — Native Windows GUI on Linux Wayland (`USER32` + `GDI32` → `wl_shm` / `xdg_toplevel`)** *(verified live on KWin Wayland)*
   - Zero-dependency pure-Rust Wayland wire client ([crates/gbexec/src/wayland.rs](crates/gbexec/src/wayland.rs)) using Unix sockets + `memfd_create` + `SCM_RIGHTS` + `xdg-shell` + `wl_seat` keyboard/pointer input.
   - Clean-room Win32 `USER32.dll` window/message loop ([crates/gbexec/src/user32.rs](crates/gbexec/src/user32.rs)) and `GDI32.dll` software renderer ([crates/gbexec/src/gdi32.rs](crates/gbexec/src/gdi32.rs)).
   - Proved end-to-end: genuine `IMAGE_SUBSYSTEM_WINDOWS_GUI` PE64 `hello_gui.exe` opens a live native window on KDE KWin Wayland, queries `WS2_32!GetHostNameW` and `hello_drv.sys` in Linux Ring 0 via `glassbone.ko`, and renders the live status with zero VM and zero Wine.
5. **Milestone 5 — USB/HID `.sys` Driver Bridge, More Unmodified Windows Binaries & Vulkan/DX12** *(next)*
   - Translate Windows USB/HID IRPs & URBs to Linux `usbcore`/`hid` for real Windows peripheral drivers, expand Win32/`PEB.Ldr` coverage for `sort.exe`/`cmd.exe`, and bridge DirectX to native Linux Vulkan.

## Repository Layout

| Path | Description |
| --- | --- |
| `kernel/` | Portable Linux kernel module (`glassbone.ko`) |
| `include/` | Shared C UAPI header (`/dev/glassbone` IOCTLs) |
| `crates/glassbone-uapi/` | `#![no_std]` Rust UAPI structs, IOCTL codes, and NT 10.0 SSNs |
| `crates/glassbone-pe/` | `#![no_std]` safe Rust PE32+ (PE64) loader, relocation, IAT & export engine |
| `crates/gbctl/` | Rust CLI for loading/unloading `.sys` drivers and managing `binfmt_misc` |
| `crates/gbexec/` | Pure-Rust zero-VM, zero-Wine PE64 `.exe`/`.dll` runner (`TEB`/`PEB` + `PR_SET_SYSCALL_USER_DISPATCH`) |
| `samples/hello_drv/` | Real x86_64 Windows `.sys` test driver (built with `x86_64-w64-mingw32-gcc`) |
| `samples/hello_app/` | Real x86_64 Windows `.exe` apps (`hello_nt.exe` raw NT syscalls + `hello_win32.exe` `kernel32.dll`) |
| `docs/` | Architecture notes and NT 10.0 ABI specs |

## Quick Build (Linux x86_64)

Requires Linux kernel headers, `gcc`, `make`, Rust (`rustc`/`cargo`), and `x86_64-w64-mingw32-gcc`:

```sh
make all
sudo insmod kernel/glassbone.ko
sudo ./target/release/gbctl load samples/hello_drv/hello_drv.sys
sudo ./target/release/gbctl register-binfmt ./target/release/gbexec
./samples/hello_app/hello_nt.exe
./samples/hello_app/hello_win32.exe
sudo ./target/release/gbctl unload '\Device\GlassboneHello'
sudo ./target/release/gbctl unregister-binfmt
sudo rmmod glassbone
```

## Legal & Disclaimer

Glassbone is an independent open-source clean-room research project, not affiliated with or endorsed by Microsoft Corporation or the Linux Foundation. No proprietary operating system binaries, ISOs, or headers are included in this repository.

## License

Licensed under the **GNU General Public License v2.0** (`GPL-2.0-only`). See [LICENSE](LICENSE).
