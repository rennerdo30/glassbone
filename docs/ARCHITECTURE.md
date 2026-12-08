# Glassbone Architecture

Glassbone is a clean-room, zero-virtualization NT 10.0 compatibility layer implemented as a loadable x86_64 Linux kernel module (`glassbone.ko`).

## Core Design Principles

1. **Zero Virtualization**
   Windows `.sys` drivers and (in later milestones) PE64 userland binaries execute directly on the host CPU inside the Linux kernel / Linux task model — never inside a hypervisor or virtual machine.
2. **Clean-Room NT 10.0 ABI**
   All structures (`UNICODE_STRING`, `DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `IO_STACK_LOCATION`, `MDL`, etc.) are defined from publicly documented x86_64 NT 10.0 ABIs with explicit field offsets and static size/alignment assertions.
3. **Strict Calling Convention Boundary (`MS_ABI` <-> `SysV_ABI`)**
   - Linux x86_64 kernel code uses the System V AMD64 ABI (`rdi, rsi, rdx, rcx, r8, r9`, no shadow space).
   - Windows x86_64 `.sys` drivers use the Microsoft x64 ABI (`rcx, rdx, r8, r9`, 32-byte home/shadow space, `rsi`/`rdi`/`xmm6-xmm15` callee-saved).
   - Every function exported to a loaded `.sys` driver, and every function pointer called into a `.sys` driver (`DriverEntry`, `DriverUnload`, `MajorFunction[*]`), is explicitly annotated with `__attribute__((ms_abi))`.
4. **Memory Safety & W^X**
   - PE64 sections are loaded into kernel executable/data allocations with page-aligned sections.
   - Base relocations (`IMAGE_REL_BASED_DIR64`, `IMAGE_REL_BASED_HIGHLOW`) are applied against the actual runtime base address before executing `DriverEntry`.
   - Every allocation made by a driver through `ExAllocatePool2` / `ExAllocatePoolWithTag` is tracked per-driver so unloading cleanly detects leaks and frees resources safely.

## Milestone 1: Ring-0 PE64 `.sys` Driver Loader

### Components
- **`kernel/pe_loader.c`**:
  - Validates DOS (`MZ`) + NT (`PE\0\0`) + Optional Header (`0x020B`, PE32+) + Machine (`0x8664`, AMD64).
  - Maps headers and sections into a contiguous virtual image buffer (`SizeOfImage`) using executable kernel memory (`vmalloc_exec` / `execmem_alloc` via Linux kernel version compatibility shim).
  - Applies `.reloc` base relocations (`IMAGE_DIRECTORY_ENTRY_BASERELOC`).
  - Walks the Import Directory (`IMAGE_DIRECTORY_ENTRY_IMPORT`) and resolves symbols from `ntoskrnl.exe` / `HAL.dll` into the driver's IAT.
- **`kernel/nt_exports.c`**:
  - Clean-room x86_64 `MS_ABI` implementations of core NT 10.0 kernel APIs:
    - Logging: `DbgPrint`, `DbgPrintEx`, `vDbgPrintEx`
    - Pool memory: `ExAllocatePool2`, `ExAllocatePoolWithTag`, `ExFreePool`, `ExFreePoolWithTag`
    - Strings & memory: `RtlInitUnicodeString`, `RtlCopyMemory`, `RtlZeroMemory`, `RtlCompareMemory`
    - Synchronization: `KeInitializeSpinLock`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeInitializeEvent`, `KeSetEvent`, `KeClearEvent`
    - I/O Manager: `IoCreateDevice`, `IoDeleteDevice`, `IoCreateSymbolicLink`, `IoDeleteSymbolicLink`, `IoCompleteRequest`
    - Security cookie / CRT helpers: `__chkstk`, `__security_check_cookie`
- **`kernel/driver_host.c`**:
  - Allocates `DRIVER_OBJECT`, invokes `DriverEntry(DriverObject, RegistryPath)`.
  - Maintains a registry of active devices (`\Device\...`) and dispatches synchronous `IRP_MJ_CREATE`, `IRP_MJ_DEVICE_CONTROL`, and `IRP_MJ_CLOSE` requests from `/dev/glassbone` IOCTLs.
  - Invokes `DriverUnload` on unload and cleans up devices, allocations, and executable mappings.
- **`tools/gbctl/`**:
  - Userspace CLI over `/dev/glassbone`: `load`, `unload`, `list`, `ioctl`.
- **`samples/hello_drv/`**:
  - Genuine PE64 Windows `.sys` kernel driver compiled with `x86_64-w64-mingw32-gcc` (standard `-shared -nostdlib -e DriverEntry --subsystem=native`).
  - Demonstrates `DbgPrint`, `ExAllocatePool2`, `IoCreateDevice`, `MajorFunction[IRP_MJ_DEVICE_CONTROL]`, `IoCompleteRequest`, and `DriverUnload` executing natively inside Linux Ring 0.
