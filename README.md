# Glassbone

> Clean-room, zero-virtualization NT 10.0 compatibility layer as a loadable Linux kernel module (`glassbone.ko`).

**Glassbone** is an experimental, from-scratch Linux kernel module exploring how far native x86_64 Windows driver and executable compatibility can be pushed directly inside Linux Ring 0 — **with zero hypervisors, zero KVM, zero virtual machines, and zero ReactOS code.**

```text
  Linux Userspace (gbctl / native apps)
           │  /dev/glassbone (IOCTL)
  ─────────┼───────────────────────────────────────── Ring 3 / Ring 0
           ▼
  ┌─────────────────────────────────────────────────┐
  │                 glassbone.ko                    │
  │  ┌──────────────┐  ┌─────────────────────────┐  │
  │  │ PE64 Loader  │  │ Clean-room NT 10.0 ABI  │  │
  │  │ (relocs/IAT) │──│ ntoskrnl / WDM / KMDF   │  │
  │  └──────────────┘  └───────────┬─────────────┘  │
  │                                │ MS_ABI bridge  │
  │                 ┌──────────────▼──────────────┐ │
  │                 │  Loaded Windows .sys driver │ │
  │                 └──────────────┬──────────────┘ │
  │                                │ IRP <-> Linux  │
  └────────────────────────────────┼────────────────┘
                                   ▼
                     Linux Kernel (USB, HID, Memory, Locks)
```

## Principles

- **Zero virtualization:** No KVM, no QEMU runtime, no hypervisor. Everything executes natively on the Linux kernel.
- **Modern NT 10.0 clean-room:** Built from scratch targeting modern x86_64 Windows 10/11 ABIs (`ExAllocatePool2`, WDM/KMDF, USB/HID). No legacy ReactOS code.
- **Any Linux distro:** Ships as an out-of-tree loadable kernel module (`glassbone.ko`). No custom kernel fork required to get started.
- **Fast, verifiable milestones:** Every stage compiles a real PE64 binary and proves it end-to-end on a live Linux kernel.

## Milestones

1. **Milestone 1 — Ring-0 PE64 `.sys` Driver Loader & IOCTL Bridge** *(in progress)*
   - Parse PE32+ (PE64) `.sys` images, map sections with proper permissions (`RX`/`RW`/`RO`), apply base relocations, and resolve `ntoskrnl.exe` imports.
   - Invoke `DriverEntry` with the Microsoft x64 ABI (`__attribute__((ms_abi))`).
   - Support `IoCreateDevice`, `IoDeleteDevice`, `IoCompleteRequest`, `ExAllocatePool2`, `ExFreePoolWithTag`, `KeInitializeSpinLock`, `DbgPrint`, and `MajorFunction[IRP_MJ_DEVICE_CONTROL]`.
   - Load a real MinGW-compiled x86_64 Windows `.sys` driver via `gbctl` and exchange live IOCTL payloads with it inside Linux Ring 0.
2. **Milestone 2 — USB & HID Driver Bridge**
   - Translate Windows USB/HID IRPs & URBs directly to Linux's native `usbcore` / `hid` subsystems so real Windows peripheral drivers can talk to hardware.
3. **Milestone 3 — Native NT 10.0 User-Mode Process Execution**
   - Intercept NT syscalls directly in kernel space and execute real x86_64 PE64 executables against user-supplied system DLLs without a hypervisor.

## Repository Layout

| Path | Description |
| --- | --- |
| `kernel/` | Loadable Linux kernel module (`glassbone.ko`) |
| `include/` | Shared UAPI headers (`/dev/glassbone` IOCTLs) |
| `tools/gbctl/` | CLI control tool for loading, unloading, listing, and calling `.sys` drivers |
| `samples/hello_drv/` | Real x86_64 Windows `.sys` test driver (built with `x86_64-w64-mingw32-gcc`) |
| `tests/` | Fast host-side unit tests for the PE64 parser and relocation engine |
| `docs/` | Architecture notes and ABI coverage matrix |

## Quick Build (Linux x86_64)

Requires Linux kernel headers, `gcc`, `make`, and `x86_64-w64-mingw32-gcc` (for the sample `.sys` driver):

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

Glassbone is an independent open-source clean-room research project, not affiliated with or endorsed by Microsoft Corporation or the Linux Foundation. No proprietary operating system binaries or headers are included in this repository.

## License

Licensed under the **GNU General Public License v2.0** (`GPL-2.0-only`). See [LICENSE](LICENSE).
