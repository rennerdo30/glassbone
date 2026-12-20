# Glassbone Repository Rules

Public repository: `https://github.com/rennerdo30/glassbone` (GPL-2.0-only).

## Hard Architectural Rules (Owner)
1. **Zero virtualization:** Glassbone runs natively on the Linux kernel as a loadable kernel module (`glassbone.ko`). Never introduce KVM, hypervisors, or VM-based execution into Glassbone's runtime architecture.
2. **No ReactOS code:** Clean-room NT 10.0 / Windows 10 & 11 x86_64 implementation from scratch. Never copy, vendor, or derive from ReactOS or Microsoft proprietary headers/binaries.
3. **Rust everywhere possible:** All userspace tools, PE64 loader/parser (`glassbone-pe`), UAPI crate (`glassbone-uapi`), `gbctl`, and `gbexec` live in the zero-external-dependency Rust workspace (`crates/`). Keep `kernel/glassbone.ko` portable across modern Linux 6.x/7.x distros (and adopt Rust-for-Linux incrementally where `CONFIG_RUST=y` stays portable).
4. **Crazy fast iteration times:** Never re-run an OS installer for kernel dev. Use the frozen `glassbone-rust` Qorral base snapshot + disposable copy-on-write overlays + `virtiofs` live host share + `CARGO_TARGET_DIR=/tmp/gb-target` so edit → build → `insmod` → test completes in seconds.
5. **Only kernel mode is emulated. All of user mode is the real Windows binary (hard rule, owner 2026-12-10, no exceptions without asking):**
   - Glassbone implements exactly what Windows implements in kernel mode: `ntoskrnl` NT syscalls, `win32k` (`win32u` syscalls), kernel objects (ALPC, sections, events, object manager, I/O manager, registry/configuration manager, security reference monitor), and drivers (including clean-room Glassbone display/audio/network drivers and UMDs behind the real Windows driver interfaces, backed by Linux Wayland/DRM/Mesa/Vulkan).
   - Never reimplement, fake, stub, shim, patch, bridge or replace any user-mode Windows component. That covers DLLs (`ntdll`, `kernel32`, `user32`, `gdi32`, `ws2_32`, `combase`, `rpcrt4`, `sspicli`, `d3d*`, `dxgi`, ...), third-party translation layers (Wine-style runtimes, DXVK, vkd3d), and system processes and their RPC interfaces (`smss`, `csrss`, `wininit`, `services.exe`/SCM, `lsass`, and `svchost` services such as RpcSs, RpcEptMapper and DcomLaunch). No in-process fakes of a system process's ALPC/RPC endpoint.
   - When an app needs a user-mode component, run the real binary from the sysroot under `gbexec`, exactly as Windows would start it. When it does not work, implement the kernel feature it is missing. A user-mode workaround is never the fix.
   - If a real component seemingly cannot run, stop and ask the owner before writing any user-mode substitute.
   - **Existing violations are debt, not precedent.** Do not extend them; replace each with the real component when you work in that area: the DLL bridges in `gbexec` (`user32`, `gdi32`, `ws2_32`, `mswsock`, `iphlpapi`, `opengl32`, `dpapi`, `sspicli`), the in-process SCM and CSR ALPC ports, the `lsarpc` scaffold, and the activation-context builder that stands in for `csrss`/`sxssrv`.

## Kernel & VM Debugging Discipline
- **Two-Strike Offline Audit Gate:** Never run more than 2 consecutive Qorral VM debug runs for the same failure without stopping to audit all related kernel/UMD/WDK struct layouts, flags, and captured logs offline in one cohesive batch.
- **Trace-Tool First:** Run `python3 scripts/gb_trace_tool.py summary|frames|diff <log>` on captured `gbexec --trace` logs instead of writing throwaway one-off log scrapers.
- **Observability-Before-Boot:** Before booting a diagnostic VM, verify every boundary call on the suspect path emits compact single-line traces (gated on `TRACE_SYSCALLS` / `gb_trace_session`), and strip all temporary diagnostic traces before CI/commit.
- **Event-Driven Readiness Over Blind Sleeps:** Wait on explicit readiness signals (log/event/window state) instead of fixed `sleep()` calls that race DWM/session startup.

## Public Repository Hygiene
- Never commit private paths, local machine paths, credentials, or third-party proprietary binaries/ISOs.
- Commit with the repo's public identity (`rennerdo30`), with no AI trailers.
- CI runs on GitHub-hosted runners (`ubuntu-latest`) building `glassbone.ko`, `gbctl`, host unit tests, and the MinGW PE64 sample `.sys` driver.
