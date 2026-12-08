# Glassbone Repository Rules

Public repository: `https://github.com/rennerdo30/glassbone` (GPL-2.0-only).

## Hard Architectural Rules (Owner)
1. **Zero virtualization:** Glassbone runs natively on the Linux kernel as a loadable kernel module (`glassbone.ko`). Never introduce KVM, hypervisors, or VM-based execution into Glassbone's runtime architecture.
2. **No ReactOS code:** Clean-room NT 10.0 / Windows 10 & 11 x86_64 implementation from scratch. Never copy, vendor, or derive from ReactOS or Microsoft proprietary headers/binaries.
3. **Rust everywhere possible:** All userspace tools, PE64 loader/parser (`glassbone-pe`), UAPI crate (`glassbone-uapi`), `gbctl`, and `gbexec` live in the zero-external-dependency Rust workspace (`crates/`). Keep `kernel/glassbone.ko` portable across modern Linux 6.x/7.x distros (and adopt Rust-for-Linux incrementally where `CONFIG_RUST=y` stays portable).
4. **Crazy fast iteration times:** Never re-run an OS installer for kernel dev. Use the frozen `glassbone-rust` Qorral base snapshot + disposable copy-on-write overlays + `virtiofs` live host share + `CARGO_TARGET_DIR=/tmp/gb-target` so edit → build → `insmod` → test completes in seconds.
5. **Preserve unmodified Windows DLLs; bridge only at the kernel/driver boundary:** Never drift into Wine's model of replacing Windows user-space runtimes or dropping in third-party translation DLLs (e.g., DXVK/vkd3d). Keep real Windows ISO DLLs (`ntdll`, `kernel32`, `d3d9`, `d3d11`, `d3d12`, `dxgi`, `combase`, etc.) unmodified whenever possible, and implement the authentic OS/kernel/driver boundary underneath them (`glassbone.ko`, NT/`win32u` `D3DKMT` syscalls, and clean-room Rust Glassbone drivers/UMDs backed by Linux Wayland/DRM/Mesa/Vulkan).

## Public Repository Hygiene
- Never commit private paths, local machine paths, credentials, or third-party proprietary binaries/ISOs.
- Commit with the repo's public identity (`rennerdo30`), with no AI trailers.
- CI runs on GitHub-hosted runners (`ubuntu-latest`) building `glassbone.ko`, `gbctl`, host unit tests, and the MinGW PE64 sample `.sys` driver.
