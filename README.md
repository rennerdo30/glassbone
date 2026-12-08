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

1. **Milestone 1 — Ring-0 PE64 Loader & NT 10.0 Kernel Core** *(live now)*
   - PE32+ (PE64) parser, section mapper, base relocation engine, IAT resolver, `MS_ABI` call boundary, tracked NT pool allocator, NT device/IRP dispatcher.
   - Proves real x86_64 Windows `.sys` binary execution (`hello_drv.sys`) + IOCTLs live inside Linux Ring 0.
2. **Milestone 2 — Native Windows `.exe` Execution (Zero-VM, Zero-Wine)** *(next up!)*
   - PE64 user-mode image loader (`gbctl exec` + `binfmt_misc` `MZ` handler), `PEB`/`TEB` setup (`%gs` base), and direct NT 10.0 syscall interception (`PR_SET_SYSCALL_USER_DISPATCH` / kernel trap).
   - Core NT 10.0 syscalls in `glassbone.ko` (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateFile`, `NtReadFile`, `NtWriteFile`, `NtClose`, `NtTerminateProcess`, `NtQuerySystemInformation`, `NtDelayExecution`).
   - Run real native Windows `.exe` binaries and user-supplied Windows ISO `ntdll.dll` / `kernelbase.dll` directly on Linux.
3. **Milestone 3 — USB & HID `.sys` Driver Bridge**
   - Translate Windows USB/HID IRPs & URBs directly to Linux `usbcore` / `hid` so real Windows peripheral drivers talk to hardware.
4. **Milestone 4 — GUI & Graphics Bridge (`win32u` → Wayland + Vulkan)**
   - Bridge Windows GUI / DirectX apps directly to native Linux Wayland surfaces and Vulkan GPUs with zero virtualization.

## Repository Layout

| Path | Description |
| --- | --- |
| `kernel/` | Loadable Linux kernel module (`glassbone.ko`) |
| `include/` | Shared UAPI headers (`/dev/glassbone` IOCTLs) |
| `tools/gbctl/` | CLI tool for loading/running Windows drivers and executables |
| `samples/hello_drv/` | Real x86_64 Windows `.sys` test driver (built with `x86_64-w64-mingw32-gcc`) |
| `tests/` | Fast host-side unit tests for the PE64 parser and relocation engine |
| `docs/` | Architecture notes and NT 10.0 ABI specs |

## Quick Build (Linux x86_64)

Requires Linux kernel headers, `gcc`, `make`, and `x86_64-w64-mingw32-gcc`:

```sh
make all
sudo insmod kernel/glassbone.ko
sudo ./tools/gbctl/gbctl load samples/hello_drv/hello_drv.sys
sudo ./tools/gbctl/gbctl list
sudo ./tools/gbctl/gbctl ioctl '\Device\GlassboneHello' 0x222000 "ping from linux"
sudo ./tools/gbctl/gbctl unload '\Device\GlassboneHello'
sudo rmmod glassbone
```

## Legal & Disclaimer

Glassbone is an independent open-source clean-room research project, not affiliated with or endorsed by Microsoft Corporation or the Linux Foundation. No proprietary operating system binaries, ISOs, or headers are included in this repository.

## License

Licensed under the **GNU General Public License v2.0** (`GPL-2.0-only`). See [LICENSE](LICENSE).
