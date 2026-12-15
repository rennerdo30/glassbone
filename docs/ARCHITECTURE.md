# Glassbone Architecture

> See [Native Windows execution](NATIVE.md) for the current boundary and acceptance
> criteria. Earlier milestones describe their original test configurations.

Glassbone is a clean-room, zero-virtualization NT 10.0/11 compatibility layer implemented as a loadable x86_64 Linux kernel module (`glassbone.ko`). It has **two co-equal pillars**:

1. **Native Windows `.exe` Execution (Zero-VM, Zero-Wine):** Run real x86_64 Windows PE64 executables directly as Linux processes against an in-kernel NT 10.0 executive, using user-supplied Windows ISO `System32` DLLs (`ntdll.dll`, `kernelbase.dll`, `kernel32.dll`, etc.).
2. **Native Windows `.sys` Drivers in Linux Ring 0 (Zero-VM):** Load unmodified x86_64 PE64 `.sys` kernel drivers into Linux Ring 0 with exact Microsoft x64 ABI (`ms_abi`) and bridge IRPs directly to Linux's USB/HID/PCI subsystems.

## Core Design Principles

1. **Zero Virtualization**
   Windows `.exe` processes and `.sys` drivers execute directly on the host CPU inside the Linux kernel / Linux task model — never inside a hypervisor or virtual machine.
2. **Clean-Room NT 10.0 ABI (No ReactOS)**
   All structures (`PEB`, `TEB`, `UNICODE_STRING`, `DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `IO_STACK_LOCATION`, `OBJECT_ATTRIBUTES`, etc.) are implemented clean-room targeting modern x86_64 NT 10.0/11 ABIs with explicit field offsets and static assertions.
3. **Strict Calling Convention Boundary (`MS_ABI` <-> `SysV_ABI`)**
   - Linux x86_64 kernel code uses the System V AMD64 ABI (`rdi, rsi, rdx, rcx, r8, r9`, no shadow space).
   - Windows x86_64 `.sys` drivers and `.exe` code use the Microsoft x64 ABI (`rcx, rdx, r8, r9`, 32-byte home/shadow space, `rsi`/`rdi`/`xmm6-xmm15` callee-saved).
   - Every function crossing the boundary is explicitly annotated with `__attribute__((ms_abi))`.

## Milestone 1: Ring-0 PE64 `.sys` Driver Loader

- **`kernel/pe_loader.c`**: Validates DOS (`MZ`) + NT (`PE\0\0`) + PE32+ (`0x020B`) + AMD64 (`0x8664`), maps sections, applies `.reloc` (`DIR64`/`HIGHLOW`), and resolves `ntoskrnl.exe` / `HAL.dll` imports into the IAT.
- **`kernel/nt_exports.c`**: Clean-room `MS_ABI` implementations of `DbgPrint`, `DbgPrintEx`, `ExAllocatePool2`, `ExAllocatePoolWithTag`, `ExFreePool`, `ExFreePoolWithTag`, `RtlInitUnicodeString`, `RtlCopyMemory`, `RtlZeroMemory`, `RtlCompareMemory`, `KeInitializeSpinLock`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeInitializeEvent`, `KeSetEvent`, `KeClearEvent`, `IoCreateDevice`, `IoDeleteDevice`, `IoCreateSymbolicLink`, `IoDeleteSymbolicLink`, `IoCompleteRequest`.
- **`kernel/driver_host.c`**: Allocates executable kernel memory for loaded `.sys` images, invokes `DriverEntry`, manages NT devices (`\Device\...`), dispatches `IRP_MJ_DEVICE_CONTROL`, and cleanly invokes `DriverUnload` + reclaims any leaked pool allocations.
- **`tools/gbctl/`**: Userspace CLI over `/dev/glassbone`.
- **`samples/hello_drv/`**: Genuine x86_64 PE64 Windows `.sys` kernel driver compiled with `x86_64-w64-mingw32-gcc`.

## Milestone 2: Native Windows `.exe` Execution (Zero-VM, Zero-Wine)

- **Shared PE64 Engine**: Reuses Glassbone's PE32+ loader to map `.exe` and dependent `.dll` images into a native Linux process address space (`mmap` with proper `R`/`RW`/`RX` page protections, `.reloc`, IAT + export table resolution).
- **TEB / PEB & `%gs` Segment**: Initializes real x86_64 `PEB` and per-thread `TEB` (with `arch_prctl(ARCH_SET_GS)` so `gs:[0x30]` = `TEB` and `gs:[0x60]` = `PEB`, matching real Windows x64 ABI).
- **Direct NT 10.0 Syscall Bridge**:
  - Uses Linux's `PR_SET_SYSCALL_USER_DISPATCH` (zero VM, zero ptrace overhead!) so any `syscall` instruction executed inside Windows `ntdll.dll` / PE64 code traps cleanly and dispatches straight into `glassbone.ko`'s in-kernel NT 10.0 syscall table (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateFile`, `NtReadFile`, `NtWriteFile`, `NtClose`, `NtTerminateProcess`, `NtQuerySystemInformation`, `NtDelayExecution`, etc.).
- **Bring-Your-Own-Windows-ISO**:
  - Users mount or extract `System32` from their own Windows ISO (`install.wim`). Glassbone loads real Microsoft user-mode DLLs directly against its in-kernel NT 10.0 executive, starting with native PE64 console `.exe` binaries and climbing toward full desktop applications.
- **`binfmt_misc` Integration**: Registers `MZ` magic so `./app.exe` launches natively from any shell or file manager.

## Milestone 3 & 4: Hardware Drivers & Native GUI

- **Milestone 3 (USB/HID `.sys` Bridge)**: Translates Windows USB/HID IRPs & URBs to Linux `usbcore`/`hid` for Windows-only gaming peripherals.
- **Milestone 4 (`win32u` → Wayland + Vulkan)**: Bridges Windows GUI and DirectX directly to native Linux Wayland surfaces and Vulkan GPUs.
