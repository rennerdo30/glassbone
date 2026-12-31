# How Glassbone works

Windows is a kernel, `ntoskrnl.exe`, and everything above it: services, the sign-in, libraries such as `kernel32.dll`, and programs. What is
above the kernel reaches it only through system calls. Glassbone leaves all of that as it is and answers these calls inside of Linux.

```text
   smss.exe → csrss.exe, wininit.exe → services.exe, lsass.exe          The files from your ISO, unchanged.
              winlogon.exe → explorer.exe → your programs               Each is a process of Linux.
   ─────────────────────────────────────────────────────────────────
   gbexec      starts a program: maps it and ntdll.dll, prepares its
               memory and first thread, and hands system calls on
   ═════════════════════════════════════════════════════ system calls
   glassbone.ko
     executive     objects, handles, processes, threads, waits,
                   memory, files, registry, security, ALPC, ETW, ...
     functions     what drivers call: ntoskrnl, HAL and others
     drivers       from your ISO: win32kbase.sys, win32kfull.sys,
                   dxgkrnl.sys, mrxsmb.sys, http.sys, ...
   ─────────────────────────────────────────────────────────────────
   Linux           processor time, memory, file systems, network, graphics card, sound
```

## The parts

| Part | Where | What it does |
| --- | --- | --- |
| Kernel module | [`kernel/`](../kernel) (C) | The kernel of Windows, and the place where drivers of Windows run |
| Loader | [`crates/gbexec`](../crates/gbexec) (Rust) | Starts one program for Windows. Linux calls it for every `.exe` file through `binfmt_misc` |
| Command line | [`crates/gbctl`](../crates/gbctl) (Rust) | Unpacks the ISO, puts drive C: together, starts and stops Windows, shows its screen |
| Control Center | [`crates/gbgui`](../crates/gbgui) (Rust) | The same with a window |
| Interface | [`include/`](../include), [`crates/glassbone-uapi`](../crates/glassbone-uapi) | What the module and the other parts say to each other, over `/dev/glassbone` |

## A system call

A library of Windows puts a number into a register and executes `syscall`, as Linux programs do, only with other numbers. Linux has a switch for
that, [Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html): a `syscall` from outside of the loader becomes a
signal instead of a call. The loader takes it, and gives the call to the module in the same thread. The module does the work with what Linux has
and returns a status as Windows defines it. Which number is which call is read from the `ntdll.dll` of your Windows, so another build does not
need another Glassbone.

32-bit programs use Windows' own translation (WoW64). It ends in the same 64-bit system calls.

## Drivers

`glassbone.ko` loads a `.sys` file as Windows does: it maps the sections, connects the imports to its own functions and calls `DriverEntry`. The
code then runs in the kernel of Linux, at full speed and with full rights. Functions of Windows and Linux take their arguments in different
registers, so all that drivers can call follows the convention of Windows (`__attribute__((ms_abi))`). An exception in a driver is handled with
the tables that the compiler has put into its file (`kernel/seh.c`).

Windows draws its windows in the kernel, with `win32kbase.sys` and `win32kfull.sys`. These are the original ones, too, see
[WIN32K.md](WIN32K.md).

## Drive C:

`gbctl import-iso` unpacks Windows from the ISO into a folder. This folder is never changed afterwards. `gbctl start` puts drive C: together from
it and a second folder for everything that Windows and programs write (overlayfs), so it is always clear what has changed, and deleting the
second folder gives a new Windows. Drive Z: is the whole Linux.

## The screen, the sound and the network

- **Screen.** The module is a graphics card for Windows. The finished picture goes to the window of `gbctl` on the desktop of Linux as a buffer of
  the real card, without a copy where the card can do it. Direct3D and OpenGL are drawn by drivers of Glassbone that use Mesa and Vulkan.
- **Keyboard, mouse, clipboard.** From the same window. The keys arrive as those of a keyboard, the clipboard is passed on by a small
  program that runs in Windows.
- **Sound.** Windows' own audio service mixes; its output is a stream of PipeWire or PulseAudio.
- **Network.** Sockets of programs are sockets of Linux.

## Rules

- **Only the kernel is imitated.** No library, service or program of Windows is replaced or changed. What is missing is added in the kernel. See
  [NATIVE.md](NATIVE.md).
- **No virtual machine.** Programs and drivers run directly on the processor, as part of Linux.
- **Clean room.** Everything is written from public documentation and from what Windows does when it is asked. No code of Microsoft or
  ReactOS.
- **What is unknown is an error.** A call that nobody has written yet returns `STATUS_NOT_IMPLEMENTED` and leaves a line in the log. It does not
  pretend.

[KERNEL.md](KERNEL.md) describes the module in detail, topic by topic: how each area works, and how it was compared with Windows.
