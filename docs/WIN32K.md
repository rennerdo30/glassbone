# Windowing and graphics: the real win32k in glassbone.ko

> See [Native Windows execution](NATIVE.md) for the current boundary and acceptance
> criteria. Earlier milestones describe their original test configurations.

Owner decision (2026-12-11): GUI programs run on Microsoft's real kernel-mode window
manager and graphics drivers. Glassbone emulates only the NT kernel underneath them.
The user32/gdi32 bridges in gbexec are debt and are retired as this lands.

## What runs where

| Layer | Binary | Source |
|---|---|---|
| User mode | user32, gdi32, gdi32full, win32u, the application | the imported Windows image, unmodified |
| Session drivers | win32k.sys, win32kbase.sys, win32kfull.sys | the image, loaded by glassbone.ko's `.sys` host |
| Graphics kernel | dxgkrnl.sys (hosts the `ext-ms-win-core-win32k-*` API sets), display driver | the image |
| Helpers | watchdog.sys, hidparse.sys, msrpc.sys, cng.sys, WppRecorder.sys, werkernel.sys, wmilib.sys, ksecdd.sys | the image |
| NT kernel | ntoskrnl/HAL exports, sessions, W32 callouts, user-mode callbacks | glassbone.ko (emulated) |

The win32k drivers need 321 ntoskrnl/HAL functions glassbone.ko does not export yet
(measured on build 26100/26300 with `drvgap.py`); everything else they import comes from
the real drivers of the set.

## How Windows does it, and the glassbone equivalent

1. **Loading.** smss calls `NtSetSystemInformation(SystemExtendServiceTableInformation,
   "\SystemRoot\System32\win32k.sys")`. MmLoadSystemImage loads the image and, recursively,
   every image it imports (cycles allowed: win32kbase and win32k.sys import each other),
   resolving `ext-ms-*` API sets through the API set schema, calls `DllInitialize` of
   export drivers, then win32k's DriverEntry. Boot drivers (cng, dxgkrnl, ...) are already
   loaded with their own DriverEntry.
   *Glassbone:* glassbone.ko gets a module loader with the same rules: map all images of
   the dependency closure first, then resolve imports against loaded images, API set hosts
   (parsed from the image's `apisetschema.dll`) and the emulated ntoskrnl, report every
   unresolved import at once.
2. **System service table.** win32k registers its service table
   (`KeAddSystemServiceTable` / the W32 service descriptor). User32's `NtUser*`/`NtGdi*`
   syscalls (numbers 0x1000+) go there. *Glassbone:* gbexec forwards those syscalls to
   glassbone.ko, which calls the real table entry in the calling thread's context.
3. **Process and thread callouts.** `PsEstablishWin32Callouts` gives the kernel win32k's
   process/thread init routines; the first win32k syscall of a thread converts it to a
   GUI thread (`PsConvertToGuiThread`). *Glassbone:* emulated EPROCESS/ETHREAD per Linux
   task with the Win32Process/Win32Thread slots win32k uses.
4. **Shared memory.** win32k maps its shared section and the desktop heap into every GUI
   process (user32 reads window and class structures there through `ulClientDelta`).
   *Glassbone:* session-space views backed by shared pages mapped into the client.
5. **User-mode callbacks.** win32k calls user32 (`KeUserModeCallback` ->
   `KiUserCallbackDispatcher` -> `NtCallbackReturn`). *Glassbone:* the ioctl that carries
   a win32k syscall returns to gbexec with a callback request; gbexec runs the callback in
   the same thread and resumes the kernel side with its result.
6. **Display.** win32k draws through dxgkrnl and a display driver onto the framebuffer.
   *Glassbone:* the display driver's framebuffer is presented on Wayland.

## Milestones

1. **Done** — Driver-set loader in glassbone.ko (closure loading, cross-image imports, API sets,
   complete unresolved-import report).
2. **Done** — The missing ntoskrnl/HAL exports (`kernel/nt_win32k_rt.c`, `kernel/nt_win32k_exports.c`,
   `kernel/win64_call.S`), Session-0 `DriverEntry`/`DllInitialize` execution, `ZwLoadDriver`
   dispatch for pre-loaded dependency drivers, and clean reverse/kthread teardown on `rmmod`.
   All 13 images of the Windows 11 `win32k.sys` closure (`msrpc.sys`, `ksecdd.sys`,
   `werkernel.sys`, `watchdog.sys`, `wmilib.sys`, `dxgkrnl.sys`, `wpprecorder.sys`,
   `symcryptk.dll`, `cng.sys`, `win32k.sys`, `hidparse.sys`, `win32kbase.sys`, `win32kfull.sys`)
   bind with **0 unresolved imports**; `msrpc.sys`, `wmilib.sys`, `wpprecorder.sys`, `hidparse.sys`,
   `dxgkrnl.sys` (creating `\Device\DxgKrnl`), and `win32k.sys` (establishing Win32 callouts)
   all initialize with `STATUS_SUCCESS` (`0x00000000`) and unload cleanly on `rmmod glassbone`.
3. **Done** — Real `cng.sys` (`\Device\CNG`, CSPRNG boot entropy via `SystemBootEntropyInformation`)
   + full 14-image `win32k` bring-up (`win32k.sys`, `win32kbase.sys`, `win32kfull.sys`,
   `win32kbase_rs.sys`) returning `STATUS_SUCCESS`; `Win32kKernelExportsSet` (v1.5, 8 `Kf*`
   callbacks) and `Win32kSystemTableAdd` registering both real W32 SSDTs (`W32pServiceTable` and
   `W32pServiceTableFilter`, 1,499 entries, `0x1000..0x15da`); `GLASSBONE_IOC_W32_SYSCALL` with
   SMAP-safe user-access Win64 varargs dispatch, automatic GUI process/thread conversion and
   teardown via `W32CalloutDispatch` (`ProcessCallout`/`ThreadCallout`), shmem-shared user/session
   section views (`GdiSharedHandleTable` mapped into `PEB+0xf8` by real `GdiProcessCallout`),
   user-mode `ZwAllocateVirtualMemory` + `ObOpenObjectByPointer` for K2 OB objects, and `gbexec`
   `0x1000+` syscall forwarding. Verified with `samples/w32_services`, which later releases of win32k no longer let in without csrss.exe and which is gone (live `NtGdiInit`,
   `NtGdiCreateSolidBrush`, `NtGdiCreateBitmap`, `NtGdiDeleteObjectApp`, `NtUserGetThreadState`)
   and unmodified Windows 11 `win32u.dll` under `gbexec`.
4. **Done** — Full 18-driver Win32k + WDDM closure (`cng.sys`, `win32k.sys`, `win32kbase.sys`,
   `win32kfull.sys`, `win32kbase_rs.sys`, `dxgkrnl.sys`, `dxgmms2.sys`, `cdd.dll`,
   `BasicDisplay.sys`, `BasicRender.sys`) with PnP `AddDevice`/`IRP_MN_START_DEVICE` and
   `NtUserInitialize` (`0x14a9`) returning `STATUS_SUCCESS`; live unmodified Windows 11
   `csrss.exe` + `csrsrv.dll` + `basesrv.dll` + `winsrv.dll` + `winsrvext.dll` creating
   `\Windows\ApiPort` and `\Windows\SbApiPort`, attaching sessions (`SbCreateSession`), and
   connecting unmodified `user32.dll` + `gdi32.dll` + `gdi32full.dll` + `win32u.dll` via
   `CsrClientConnectToServer` -> `NtUserProcessConnect`; full `KeUserModeCallback` ->
   `ntdll!KiUserCallbackDispatcher` -> `PEB->KernelCallbackTable` -> `NtCallbackReturn`
   round-trip over the workers of `kernel/nt_worker.c` with clean abort/unwind on exit and `rmmod`
   (each worker runs the drivers on its own 96 KB stack, because a Linux thread has only 16 KB);
   real `WindowStation` (`WinSta0`), `Desktop` (`Default`, mapped desktop heap into client
   processes, `#32769` desktop window and `HWND_MESSAGE`), `RawInputThread`, `DesktopThread`,
   `IoCompletion`/`QueueObject` dispatcher waking, `ObFindHandleForObject`, and `KDPC` x64 ABI
   alignment. Verified live on Linux 7.3.8 with unmodified Windows 11 `user32.dll`/`gdi32.dll`:
   `GetSystemMetrics` (`1024x768`), `CreateSolidBrush`, `CreateRectRgn`/`GetRgnBox`,
   `CreateCompatibleDC`, `CreateWindowStationW`/`SetProcessWindowStation`,
   `CreateDesktopW`/`SetThreadDesktop`, `RegisterClassExW`, `CreateWindowExW` (`WM_NCCREATE` +
   `WM_CREATE` via `KeUserModeCallback`), `SendMessageW`, `GetWindowRect`,
   `PostMessageW`/`GetMessageW`/`DispatchMessageW`/`PostQuitMessage`, `DestroyWindow`
   (`WM_DESTROY`), all 13 `samples/*_services` suites, 2x live 7/7 Windows 11 service chains,
   and clean `rmmod glassbone` with zero warnings or kernel oopses.
5. **Done** — Full 19-driver Win32k + WDDM display closure (`cng.sys`, `win32k.sys`,
   `win32kbase.sys`, `win32kfull.sys`, `win32kbase_rs.sys`, `dxgkrnl.sys`, `dxgmms2.sys`,
   `cdd.dll`, `WdfLdr.sys`, `Wdf01000.sys`, `CEA.sys`, `monitor.sys`, `BasicDisplay.sys`,
   `BasicRender.sys`) with authentic PnP `IRP_MN_DEVICE_ENUMERATED` (`0x19`) child PDO
   bring-up, `BasicDisplay.sys` + `monitor.sys` + `cdd.dll` attached to a `1280x720x32`
   (`B8G8R8X8`) kernel framebuffer (`QueryDisplayConfig`: `paths=1 modes=2 flags=0x1`,
   `1280x720@64Hz 32bpp`, `GetSystemMetrics` `1280x720`, `ScreenDC` `1280x720x32`),
   `ZwManagePartition` class 0 real RAM backing, `PsCreateSystemThread` `ProcessHandle`
   session targeting, `ObReferenceObjectByName` K2 object-manager lookup, authentic
   `\Sessions\1\BaseNamedObjects` / `\Sessions\BNOLINKS` (`Global`/`Local`/`Session`)
   kernel symlinks, `RTL_USER_PROCESS_PARAMETERS.DesktopInfo` (`WinSta0\Default`)
   propagation in `gbexec` for multi-process Session 1 apps, and `GdiFlushUserBatch` (`W32CalloutDispatch` callout `7` when `TEB->GdiBatchCount` at
   `TEB+0x1740` is non-zero, matching `ntoskrnl!KiSystemCall64`) so batched GDI drawing
   flushes cleanly. Zero-copy framebuffer UAPI (`GLASSBONE_IOC_GET_FB_INFO` + `/dev/glassbone`
   `.mmap`) and zero-dependency pure-Rust Wayland presenter (`gbctl display [--info | --dump-ppm | --once]`)
   presenting live unmodified Windows 11 `WS_OVERLAPPEDWINDOW` + `WM_PAINT` output on KDE
   Plasma Wayland with opaque `XRGB8888` conversion. Verified live on Linux 7.3.8: visual
   KDE Plasma Wayland capture with pixel-exact multi-color `WM_PAINT` `FillRect` bars and
   Windows window chrome, `cargo fmt`/`clippy`/`test`, all 13 `samples/*_services` suites,
   Milestone 4 (`test_user32.exe`, `test_win32k_window.exe`) + Milestone 5 (`probe_disp.exe`,
   `m5_demo3.exe`, `gbctl display --once`), 2x live 7/7 Windows 11 service chains, and clean
   `rmmod glassbone` with zero warnings or kernel oopses.
6. **Done** — Authentic Ring-0 input devices + unmodified Windows 11 `fontdrvhost.exe` (UMFD)
   ClearType TrueType text rasterization + interactive Wayland `wl_seat` input. Added clean-room
   Ring-0 `\Device\PointerClass0` (`GUID_DEVINTERFACE_MOUSE`) and `\Device\KeyboardClass0`
   (`GUID_DEVINTERFACE_KEYBOARD`) class devices (`kernel/nt_input.c`, `kernel/nt_input.h`) with
   `IRP_MJ_PNP` `TargetDeviceRelation`, WDK-exact `MOUSE_ATTRIBUTES` (12 B) / `KEYBOARD_ATTRIBUTES`
   (28 B) / typematic / LED IOCTLs, `DEVPKEY_Device_*` PnP properties, async `ZwReadFile` I/O
   completion APC delivery (`rimInputApc`) across both `KernelMode` and `UserMode` waits
   (`kernel/nt_ke.c`, `kernel/nt_iocp.c`), real `hrtimer`-backed kernel `ZwCreateTimer` /
   `ZwOpenTimer` / `ZwSetTimer` / `ZwCancelTimer` (`ExTimerObjectType`) so `CMouseSensor` and
   `CKeyboardSensor` initialize cleanly inside `RawInputThread`, and `GLASSBONE_IOC_INJECT_INPUT`
   wired to `gbctl display`'s zero-dependency Wayland `wl_seat` (`wl_pointer` + `wl_keyboard`
   evdev-to-PS/2 Set-1 scancode translation). Enabled unmodified Windows 11 `fontdrvhost.exe`
   (UMFD) session bring-up (`NtUserRegisterLogonProcess` + `NtGdiExtEscape(0x13)` + `AddFontResourceW`
   for `segoeui.ttf`) with crisp ClearType Segoe UI text rendering. Verified live on Linux 7.3.8:
   KDE Plasma Wayland desktop capture with unmodified Windows 11 `win32k` + `fontdrvhost.exe`
   ClearType Segoe UI window receiving live `WM_MOUSEMOVE`, `WM_LBUTTONDOWN`/`WM_LBUTTONUP`,
   `WM_MOUSEWHEEL`, and live Wayland `wl_seat` `WM_KEYDOWN`/`WM_CHAR` keystrokes, 0 kmod/objtool
   warnings, `cargo fmt`/`clippy`/`test` (93/93), all 13 `samples/*_services` suites, 2x live 7/7
   Windows 11 service chains, and clean `rmmod glassbone` (`TAINT=12288`, zero warnings/oopses).
7. **Done** — Automatic Ring-0 `win32k` routing (retiring legacy `gbexec` `user32.dll`/`gdi32.dll`
   bridges whenever `win32k.sys` is loaded in `glassbone.ko`), seamless rootless per-HWND Wayland
   presentation (`crates/gbctl/src/seamless.rs`, `samples/seamless_host/seamless_host.c`,
   `GB_WM_*` shared-memory protocol in `glassbone-uapi`) so hosted Windows applications render
   directly on KDE Plasma Wayland as borderless `xdg_toplevel` surfaces and anchored `xdg_popup`
   menus/tooltips while using only standard unmodified Win32 APIs and remaining unaware of Linux
   presentation. Added real x64 SEH `_local_unwind` (`kernel/win64_call.S`,
   `kernel/nt_win32k_exports.c`) walking PE `.pdata` `UNWIND_INFO`/`C_SCOPE_TABLE` `__finally`
   handlers with SMAP preservation, exact 7-argument Windows 11 `ObWaitForMultipleObjects` ABI,
   Ring-0 `NtImpersonateThread` (`kernel/nt_se.c`), Ring-0
   `NtQueryVirtualMemory(MemoryMappedFilenameInformation = 2)` (`kernel/nt_section.c`),
   `NtQueryInformationProcess(ProcessConsoleHostProcess = 49, ProcessSequenceNumber = 92)`
   (`kernel/nt_ps_svc.c`), `w32_callout_done` tracking (`kernel/nt_ps.c`, `kernel/nt_win32k_rt.c`),
   cross-process `CREATE_SUSPENDED`/`NtResumeThread`, WinSxS `<dependentAssembly>` +
   `SECTION_WINDOW_CLASS_REDIRECTION` (`crates/gbexec/src/actctx.rs`), canonical `C:\Windows\...`
   DOS process paths + `(st_dev, st_ino)` `NtAreMappedFilesTheSame`, and `ProcessTlsInformation`
   preservation of unapplied entries. Verified live on Linux 7.3.8: 0 kmod/modpost/objtool
   warnings, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace` (94/94), 13/13 `samples/*_services` kernel suites, 2x live 7/7
   Windows 11 service chains (`DcomLaunch`, `DeviceInstall`, `PlugPlay`, `Power`, `RpcEptMapper`,
   `RpcSs`, `SystemEventsBroker`), unmodified `winlogon.exe` Session-1 bring-up through `csrss1`
   + `NtGdiInit2` + `uxinit.dll` -> `\Sessions\1\Windows\ThemeSection`, 4 simultaneous unmodified
   Windows 11 inbox GUI apps (`regedit.exe`, `notepad.exe`, `charmap.exe`, `winver.exe`) live
   rootlessly on KDE Plasma Wayland with zero ghosting and clean `rmmod glassbone` (`RC=0`,
   `TAINT=12288`, zero kernel warnings/oopses).
8. **Done** — Authentic 4-byte-aligned `PspCidTable` PID/TID allocation (`win_cid = linux_pid << 2`,
   System = `4`), full `basesrv.dll!BaseSrvCreateProcess` + `csrsrv.dll!CsrCreateProcess` +
   `sxssrv.dll` child-process creation under live `csrss0` + `csrss1`, live unmodified Windows 11
   `Themes` service (`themeservice.dll`, `4  RUNNING`) + `UXInit.dll` + `uxtheme.dll` +
   `Aero.msstyles` modern visual styles rendered rootlessly on KDE Plasma Wayland, and native
   Ring-0 kernel ALPC (`msrpc.sys`) + Session-1 `winlogon.exe` bring-up. Added 64-byte
   `PROCESS_EXTENDED_BASIC_INFORMATION` and full Ring-0 `NtSetInformationProcess` /
   `NtQueryInformationProcess` attribute classes (`kernel/nt_ps.h`, `kernel/nt_ps.c`,
   `kernel/nt_ps_svc.c`), cross-process `NtMapViewOfSection*` / `NtUnmapViewOfSection*` /
   `NtQueryVirtualMemory` (`kernel/nt_section.c`), `PS_CREATE_INFO` `SuccessState` population
   and `NtQuerySystemInformationEx(0xB5/0xE6)` (`crates/gbexec/src/nt_syscalls.rs`),
   `MmMapViewInSessionSpaceEx` / `MmMapViewInSystemSpaceEx` 64 KiB section-offset support
   (`kernel/nt_section.c`, `kernel/nt_win32k_rt.c`), full dual-mode (user + kernel `vmap`) Ring-0
   `ZwAlpc*` bridge (`kernel/nt_alpc.c`, `kernel/nt_win32k_exports.c`) with clean `gb_alpc_quiesce`
   + `gb_iocp_quiesce` kthread teardown (`kernel/nt_iocp.c`, `kernel/nt_exports.c`), canonical
   `\Device\HarddiskVolume1\...` `ObQueryNameString` file-object path reporting (`kernel/nt_file.c`),
   and `--enable-themes` (`UXInit.dll`) in `samples/seamless_host/seamless_host.c`. Verified live
   on Linux 7.3.8: 0 kmod/modpost/objtool/BTF warnings, `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (94/94),
   13/13 `samples/*_services` kernel suites (including live `w32_services`, 60/60 `ps_services`,
   36/36 `section_services`), 2x consecutive live 7/7 Windows 11 service chains, unmodified
   Windows 11 `winlogon.exe` passing `NtUserRegisterLogonProcess -> 1` (over real Ring-0
   `msrpc.sys` ALPC) + `NtUserCreateWindowStation("WinSta0")` + `NtUserCreateDesktopEx("Winlogon", "Default")`
   + `NtUserSwitchDesktop -> 1`, unmodified Windows 11 `Themes` (`4  RUNNING`) + `UXInit.dll`
   creating 1,296 `Aero.msstyles` session-mapped DIB sections + `NtUserRegisterUserApiHook -> 1` +
   `NtUserLoadUserApiHook -> uxtheme.dll -> 1` + `\Sessions\1\Windows\ThemeSection`, live rootless
   KDE Plasma Wayland capture of modern Windows 11 visual styles in unmodified `winver.exe` and
   `charmap.exe`, and clean `rmmod glassbone` (`RC=0`, `TAINT=12288`, 0 kernel warnings/oopses).
9. **Done** — Ring-0 AppContainer/LowBox security & dynamic profile hives + native Ring-0 WDDM
   D3D11 rendering, swapchain presentation, and `dwm.exe` compositor bring-up with zero user-mode
   graphics bridges. Implemented Ring-0 `NtCreateLowBoxToken`, `NtImpersonateAnonymousToken`,
   `NtAccessCheckByTypeResultList*`, `NtQuerySecurityObject`/`NtSetSecurityObject` (per-object
   self-relative SDs in `kernel/nt_ob.c`), `NtSetUuidSeed`, shadow directory lookup in
   `NtCreateDirectoryObjectEx`, `NtFilterToken` restricted-SID retention, complete
   `NtQueryInformationToken`/`SeQueryInformationToken`/`NtSetInformationToken` AppContainer &
   LowBox classes (`kernel/nt_se.c`), `PS_ATTRIBUTE_SECURITY_CAPABILITIES` kernel-token attachment
   (`crates/gbexec/src/nt_syscalls.rs`), dynamic `NtLoadKey*`/`NtUnloadKey*` hive mount/unmount
   with `HKU\S-1-5-18 -> .DEFAULT` aliasing (`kernel/nt_cm.c`), and kernel namespace directories
   (`\RPC Control`, `\DriverStore\Nodes`, `\Sessions\{0,1}\AppContainerNamedObjects`,
   `\Sessions\BNOLINKS`). For Ring-0 WDDM D3D11 & `dwm.exe`: backed `MmAllocatePagesForMdlEx`
   with `shmem_file_setup` + `vmap` + exact PFN arrays and implemented `UserMode`
   `MmMapLockedPagesSpecifyCache`/`MmUnmapLockedPages` (`vm_mmap`/`vm_munmap`), wired
   `ZwAllocateVirtualMemoryEx` to user VMAs, isolated per-adapter display registry keys
   (`\0000`/`\0001`), backed `KeQueryPriorityThread`/`KeSetPriorityThread`/`KeSetBasePriorityThread`
   by real `KTHREAD.Priority`/`BasePriority` (unblocking `dxgmms2.sys` `VidSchWorkerThread`),
   tracked active DPC context for `KeIsExecutingDpc`, enabled SMAP `STAC`/`CLAC` across
   `KeStackAttachProcess`/`KeUnstackDetachProcess` and `ProbeForRead`/`ProbeForWrite`/wait exports
   (`kernel/win64_call.S`, `kernel/nt_exports.c`, `kernel/win_fpu.c`), added bounds-checked
   `copy_from_kernel_nofault` PE `.rsrc` parsing (`kernel/nt_win32k_rt.c`), and gated legacy
   `gbexec` `d3dkmt` off whenever kernel `win32k.sys` is active. Verified live on Linux 7.3.8:
   0 kmod/modpost/objtool/BTF warnings, `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (94/94),
   13/13 `samples/*_services` kernel suites (62/62 `se_services`, `NtLoadKey`/`NtUnloadKey` +
   `S-1-5-18` in `cm_services`), 2x consecutive live 7/7 Windows 11 service chains (`DcomLaunch`,
   `PlugPlay`, `Power`, `RpcEptMapper`, `RpcSs`, `Themes`, `ProfSvc` — all `4  RUNNING`),
   unmodified `winlogon.exe` natively spawning `fontdrvhost.exe` (UMFD) with a Ring-0 LowBox token,
   unmodified `dxgi.dll` + `d3d11.dll` + `d3d10warp.dll` over real Ring-0 `dxgkrnl.sys` +
   `dxgmms2.sys` + `BasicRender.sys` + `BasicDisplay.sys` + `cdd.dll` enumerating `\\.\DISPLAY1`
   (`1280x720`), passing both `WARP` and `HARDWARE` D3D11 11.0 offscreen render + staging readback
   (`RGBA=(64,128,192,255)`), active-desktop `IDXGISwapChain::Present(0, 0) -> S_OK` with exact
   `ScreenDC` pixel verification (`RGB(31,140,230)`) and live KDE Plasma Wayland presentation
   (`nonzero_pixels=352000`), unmodified `dwm.exe` (`Window Manager\DWM-1`) passing `NtAccessCheck`,
   `NtUserRegisterSessionPort -> 1`, and `NtDCompositionCreateConnection -> 0x0`, and clean
   `rmmod glassbone` (`RC=0`, `TAINT=12288`, 0 kernel warnings/oopses).
10. **Done** — Clean-room Ring-0 WDDM 1.2 Hardware GPU Miniport (`\Driver\gbwddm`) behind real
    `dxgkrnl.sys` + `dxgmms1.sys` + `cdd.dll` + `win32k.sys`, Ring-0 `NtAllocateReserveObject` &
    Registry Transactions, ALPC connection-port self-posting & orphan-reply hardening, 8/8 live
    Windows 11 services (`CoreMessagingRegistrar` `4  RUNNING`), and unmodified `dwm.exe`
    (`Window Manager\DWM-1`) advancing through `CoreMessagingRegistrar` ALPC into `dwmcore.dll` /
    `NtTokenManagerThread` / `NtKSTInitialize`. Added clean-room Ring-0 WDDM 1.2 miniport
    (`kernel/nt_wddm.c`, `kernel/nt_wddm.h`, `GLASSBONE_IOC_REGISTER_WDDM_GPU`, `gbctl init-gpu`)
    exposing PCI VirtIO 1.0 GPU (`1AF4:1050`) via `IOCTL_VIDEO_DDI_INITIALIZE`, `DxgkDdiAddDevice`,
    `DxgkDdiStartDevice`, `DxgkDdiQueryAdapterInfo` (`DRIVERCAPS`, `QUERYSEGMENT3`),
    `DxgkDdiGetStandardAllocationDriverData`, `DxgkDdiCreateAllocation` / `OpenAllocation` /
    `DescribeAllocation`, `DxgkDdiPresent` (with `D3DDDI_PATCHLOCATIONLIST` Src/Dst references),
    `DxgkDdiBuildPagingBuffer` (`MAP_APERTURE_SEGMENT` MDL KVA tracking via `gb_nt_mdl_map_kernel`),
    and `DxgkDdiSubmitCommand` (executing Src->Dst surface blits before `DxgkCbNotifyInterrupt` +
    `DxgkCbQueueDpc`). Wired `glassbone_umd64.dll` (`crates/gbexec/src/wddm_d3d11.rs`) to invoke
    authentic WDDM UMD kernel thunks (`pfnCreateContextCb` / `pfnAllocateCb` / `pfnLockCb` /
    `pfnUnlockCb` / `pDXGIBaseCallbacks->pfnPresentCb`) directly into Ring-0 `dxgkrnl.sys` when
    `win32k.sys` is active. Added Ring-0 `NtAllocateReserveObject` (`UserApcReserve` /
    `IoCompletionReserve` in `kernel/nt_ob.c`), Ring-0 `NtCreateRegistryTransaction` /
    `NtOpenRegistryTransaction` / `NtCommitRegistryTransaction` / `NtRollbackRegistryTransaction` /
    `NtOpenKeyTransacted*` / `NtCreateKeyTransacted` (`kernel/nt_cm.c`), and authentic ALPC
    connection-port self-posting (`MessageId == 0`, non-sync) plus orphan `LPC_REPLY` rejection in
    `kernel/nt_alpc.c`. Verified live on Linux 7.3.8: 0 kmod/modpost/objtool/BTF warnings,
    `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
    `cargo test --workspace` (94/94), 13/13 `samples/*_services` kernel suites (including new
    `NtAllocateReserveObject` checks in `ob_services`, registry transaction checks in `cm_services`,
    and 26/26 `alpc_services` with connection-port self-post), 2x consecutive live 8/8 Windows 11
    service chains (`DcomLaunch`, `PlugPlay`, `Power`, `RpcEptMapper`, `RpcSs`, `Themes`, `ProfSvc`,
    `CoreMessagingRegistrar` — all `4  RUNNING`), unmodified `dxgi.dll` + `d3d11.dll` +
    `D3DCompiler_47.dll` compiling SM 5.0 HLSL (`vs_5_0` + `ps_5_0`) and rendering on hardware GPU
    `Glassbone VirtIO-GPU (1AF4:1050)` -> Mesa OpenGL 4.3 (`virgl (AMD Radeon RX 9070 XT)`) ->
    `dxgkrnl.sys` -> `\Driver\gbwddm` -> `cdd.dll` -> `win32k.sys` with bit-exact
    `ScreenDC(400,300) = RGB(127,64,64)` and full `640x480` framebuffer coverage
    (`nonzero_pixels=307200`), unmodified `dwm.exe` (`Window Manager\DWM-1`) completing
    `CoreMessagingRegistrar` ALPC (`4  RUNNING`), loading `dwmcore.dll` / `avrt.dll`, enumerating
    `\Driver\gbwddm` (`NtGdiDdDDIEnumAdapters2 -> 0x0`), and reaching `NtTokenManagerThread` +
    `NtKSTInitialize -> 0x0`, and clean `rmmod glassbone` (`RC=0`, `TAINT=12288`, 0 kernel
    warnings/oopses).
11. **Done** — Live unmodified `dwm.exe` (`dwmcore.dll` + `uDWM.dll` + `dwmghost.dll` + `ism.dll` +
    `CoreUIComponents.dll`) DirectComposition frame cycle on `\Driver\gbwddm` + `win32k.sys`, 10/10
    live Windows 11 services (`StateRepository` & `EventLog` `4  RUNNING`), Ring-0 `apisetschema.dll`
    v6 loader, ETW AutoLogger boot init, waitable `IoCompletion` & `ALPC Port` dispatcher objects,
    `LPC_KERNELMODE_MESSAGE` (`0x8000`) & exact x64 ALPC message attribute sizing, Ring-0
    `NtCreateTimer2` / `NtSetTimer2` / `NtCancelTimer2` / `NtCreateIRTimer` / `NtSetIRTimer` with
    synchronized `KUSER_SHARED_DATA` clocks (`InterruptTimeBias = 0`), Ring-0 Object Manager drive
    symlink & `<image_root>`/`drive_c` VFS overlay (`\GLOBAL??\X:` -> `\Device\HarddiskVolume1`),
    and deadlock-free `ExAcquireFastResource*` teardown (`gb_fast_res_release_current` +
    `gb_fast_res_wq`). Added Ring-0 `apisetschema.dll` v6 parsing during `gb_cm_boot`
    (`kernel/driver_host.c`, `kernel/nt_win32k_exports.c`) enabling `RtlIsApiSetImplemented` and
    `PsQueryCurrentApiSetSchema` (`NtKSTInitialize -> 0x1`); added `gb_etw_boot` (`kernel/nt_etw.c`)
    starting all `Start=1` AutoLogger sessions from `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger`
    (unblocking `EventLog`); added `\GLOBAL??\<L>:` drive-symlink lookup and image-root VFS
    read-fallback/CoW in `kernel/nt_ob.c` & `kernel/nt_file.c` (unblocking `StateRepository`); made
    `IoCompletion` and `ALPC Port` waitable dispatcher objects in `kernel/nt_ke_obj.c`,
    `kernel/nt_iocp.c`, and `kernel/nt_alpc.c` (plus Session-0 `\BaseNamedObjects\` alias lookup,
    `GB_LPC_KERNELMODE_MESSAGE`, and exact x64 `AlpcGetHeaderSize` attribute sizes so
    `win32kbase.sys` passes `AlpcInitializeMessageAttribute` and `CoreMessagingRegistrar` accepts
    the kernel MIT ALPC connection); implemented Ring-0 `NtCreateTimer2` / `NtSetTimer2` /
    `NtCancelTimer2` / `NtCreateIRTimer` / `NtSetIRTimer` (`kernel/nt_ke_obj.c`,
    `kernel/nt_services.c`, `crates/gbexec/src/nt_syscalls/kernel_sync.rs`) and fixed
    `KUSER_SHARED_DATA+0x03B0` (`InterruptTimeBias = 0`) in `crates/gbexec/src/main.rs`; and made
    `rt_ExAcquireFastResourceExclusive` / `Shared` unwind- and unload-safe in `kernel/nt_win32k_rt.c`.
    Verified live on Linux 7.3.8: 0 kmod/modpost/objtool/BTF warnings, `cargo fmt --all -- --check`,
    `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
    `cargo build --release --workspace`, 13/13 `samples/*_services` kernel suites (including new
    `NtCreateTimer2`/`NtSetTimer2`/`NtCancelTimer2`/`NtCreateIRTimer`/`NtSetIRTimer` checks in
    `ke_services` and waitable `IoCompletion` + `ALPC Port` + `WaitCompletionPacket(ALPC Port)`
    checks in `iocp_services`, 45/45), 2x consecutive live 10/10 Windows 11 service chains
    (`DcomLaunch`, `PlugPlay`, `Power`, `RpcEptMapper`, `RpcSs`, `Themes`, `ProfSvc`,
    `CoreMessagingRegistrar`, `StateRepository`, `EventLog` — all `4  RUNNING`, `WIN32_EXIT_CODE=0`),
    unmodified `dwm.exe` (`Window Manager\DWM-1`) passing `NtKSTInitialize -> 0x1`,
    `NtMITSetInputCallbacks`, and `NtTokenManagerThread -> 0x0`, completing a full live
    DirectComposition frame cycle (`NtDCompositionBeginFrame` -> `NtDCompositionGetConnectionBatch` ->
    `NtDCompositionGetFrameLegacyTokens` -> `NtDCompositionGetFrameSurfaceUpdates` ->
    `NtDCompositionConfirmFrame -> 0x0`) and staying alive (`DWM_ALIVE=YES`), and 2x consecutive
    clean `rmmod glassbone` (`RC=0`, `TAINT=12288`, 0 kernel warnings/oopses).
12. **Done** — 13/13 live Windows 11 services (`DispBrokerDesktopSvc`, `DeviceInstall`,
    `SystemEventsBroker`, `PlugPlay`, `Power`, `DcomLaunch`, `RpcEptMapper`, `RpcSs`, `ProfSvc`,
    `CoreMessagingRegistrar`, `Themes`, `EventLog`, `StateRepository` — all `4  RUNNING`),
    unmodified `dwm.exe` (`Window Manager\DWM-1`) completing `NtMITSetInputCallbacks -> 0x1`,
    `NtUserDwmKernelStartup -> 0x1`, `NtDxgkDispMgrOperation -> 0x0`, and full DirectComposition
    surface/lock cycles (`NtCreateCompositionSurfaceHandle`, `NtBindCompositionSurface`,
    `NtGdiDdDDIConfigureSharedResource`, `NtGdiDdDDIShareObjects`, `NtGdiDdDDILock -> 0x0`), and
    complete Ring-0 MDL PFN + zero-copy cross-process `MmMapLockedPagesSpecifyCache(UserMode)`.
    Implemented Ring-0 `AlpcPortCallbackInformation` (class `9`) with async `ExNotifyCallback`
    and non-blocking callback-port receives (`kernel/nt_alpc.c`, `kernel/nt_exports.c`,
    `kernel/nt_exports.h`) eliminating the `UserCrit` deadlock during `NtMITSetInputCallbacks`;
    enabled `ALPC_MSGFLG_SYNC_REQUEST` on connection ports (`kernel/nt_alpc.c`) so `dwm.exe`
    passes `NtUserDwmKernelStartup`; implemented Ring-0 `\Device\DeviceApi\{CMApi,CMNotify}` +
    `gb_svc_NtDeviceIoControlFile` (`kernel/nt_file.c`, `kernel/nt_services.c`,
    `crates/gbexec/src/nt_syscalls/kernel_file.rs`) backed by Ring-0 `gb_dev_ifaces`
    (`gb_pnp_query_device_interfaces_utf16`) and waitable `KEVENT` notification handles; set
    authentic `KUSER_SHARED_DATA` `SharedDataFlags` (`DbgMultiSessionSku` bit 8 at `+0x2F0 = 0x100`)
    and Windows 11 version/product fields (`kernel/driver_host.c`, `kernel/nt_win32k_exports.c`,
    `crates/gbexec/src/main.rs`) aligning `DispBroker.dll` and `dxgkrnl.sys` on
    `\Sessions\1\Windows\DispBrokerPort` (unblocking `DispBrokerDesktopSvc` and
    `NtDxgkDispMgrOperation`); added `ACCESS_ALLOWED/DENIED_CALLBACK_OBJECT_ACE_TYPE` (`11`/`12`)
    evaluation in `gb_se_eval_access` (`kernel/nt_se.c`); seeded authentic
    `\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0..N-1` boot keys (`~MHz`,
    `ProcessorNameString`, `VendorIdentifier`, `Identifier`, `FeatureSet`) from live CPU metadata
    in `gb_cm_seed_hardware_keys` (`kernel/nt_cm.c`); and upgraded Ring-0 MDL PFN tracking
    (`MmProbeAndLockPages`, `MmProbeAndLockProcessPages`, `MmBuildMdlForNonPagedPool`,
    `IoBuildPartialMdl`) plus `remap_pfn_range`-backed `anon_inode` zero-copy cross-process
    `MmMapLockedPagesSpecifyCache(UserMode)` (`kernel/nt_exports.c`). Verified live on Linux 7.3.8:
    0 kmod/modpost/objtool/BTF warnings, `cargo fmt --all -- --check`,
    `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (94/94),
    `cargo build --release --workspace`, 13/13 `samples/*_services` kernel suites (including new
    Milestone 12 tests: `alpc_services` 29/29, `file_services` 39/39, `se_services` 64/64,
    `cm_services` 0 failures), 2x consecutive live 13/13 Windows 11 service chains (`4  RUNNING`,
    `WIN32_EXIT_CODE=0`), 2x consecutive live unmodified `dwm.exe` (`DWM_ALIVE=YES`,
    `NtUserDwmKernelStartup -> 0x1`, `NtDxgkDispMgrOperation -> 0x0`, 225–705 DirectComposition
    commits and 7–8 confirmed frames per run), and 2x consecutive clean `rmmod glassbone` (`RC=0`,
    `TAINT=12288`, 0 kernel warnings/oopses).
13. **Next** — Unblock live active-app composition inside `dwm.exe` (fix `dwmcore`/`uDWM`
    `0xc00001ad` on active window creation and `NtGdiDdDDISetVidPnSourceOwner` `0xc0000022`),
    unblock remaining core services (`BrokerInfrastructure`, `UserManager`, `LSM`), and implement
    zero-copy DMA-BUF/VirtIO-GPU command submission in `\Driver\gbwddm`.
