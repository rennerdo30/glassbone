# Glassbone Repository Rules

Public repository: `https://github.com/rennerdo30/glassbone` (GPL-2.0-only).

## Hard Architectural Rules (Owner)
1. **Zero virtualization:** Glassbone runs natively on the Linux kernel as a loadable kernel module (`glassbone.ko`). Never introduce KVM, hypervisors, or VM-based execution into Glassbone's runtime architecture.
2. **No ReactOS code:** Clean-room NT 10.0 / Windows 10 & 11 x86_64 implementation from scratch. Never copy, vendor, or derive from ReactOS or Microsoft proprietary headers/binaries.
3. **Any Linux distro:** Keep Glassbone as a portable out-of-tree Linux kernel module (`Kbuild`) with clean `#ifdef` guards across modern Linux kernel versions (6.x/7.x).
4. **Crazy fast iteration times:** Never re-run an OS installer for kernel dev. Use a frozen VM base snapshot + disposable copy-on-write overlays + `virtiofs` live host share so edit → build → `insmod` → test completes in seconds.

## Public Repository Hygiene
- Never commit private paths, local machine paths, credentials, or third-party proprietary binaries/ISOs.
- Commit with the repo's public identity (`rennerdo30`), with no AI trailers.
- CI runs on GitHub-hosted runners (`ubuntu-latest`) building `glassbone.ko`, `gbctl`, host unit tests, and the MinGW PE64 sample `.sys` driver.
