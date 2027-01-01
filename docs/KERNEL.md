# One NT kernel: glassbone.ko

> See [Native Windows execution](NATIVE.md) for the current boundary and acceptance
> criteria. Earlier milestones describe their original test configurations.

Owner decision (2026-12-12): all NT kernel state lives in `glassbone.ko`. Before that the
kernel was split in two. `gbexec` emulated the executive per process in user space and shared
its state between processes through files and `/dev/shm`; `glassbone.ko` hosted real Windows
drivers with its own, separate objects. Real drivers such as win32k call `Ob*`, `Zw*` and
`Se*` on the very state user programs use, so the split could not stay. The last of the old
half left `gbexec` on 2026-12-29.

## Target

| Component | Role |
|---|---|
| `glassbone.ko` | The NT kernel: object manager, per-process handle tables, object namespace, dispatcher objects and waits, processes and threads, tokens and access checks, registry, ALPC, WNF, I/O completion and worker factories, sections, the I/O manager with real and emulated drivers. |
| `gbexec` | Process loader (maps the image and ntdll, builds PEB/TEB) and the system call trap (Syscall User Dispatch). It forwards every NT system call to the kernel and implements no kernel object of its own. Linux-specific services the kernel needs from user space (Wayland display, audio devices) stay where Linux puts them. |

System calls reach the kernel through `GLASSBONE_IOC_SERVICE_CALL` in the calling thread's
context, so `current` is the calling Windows thread, as on Windows. The names of the calls and
their numbers in this version of Windows are read from the stubs of the image's `ntdll.dll`.

### The part of the loader

`crates/gbexec/src/nt_syscalls/services.rs` decides once for every number who answers: a service of
the kernel, one of the few functions of the loader, or nobody (`STATUS_NOT_IMPLEMENTED`, and a line
in the log). The loader has a part where something has to happen inside of the program itself: its
memory, the views of images, its threads, its end, and the start of other programs. The list is in
`own_part`, and `tests/test_native_boundary.py` fails when it grows. Even there the kernel checks the
request and has the object; no handle, name or state is the loader's.

What a program gets from Linux as its input, output and errors are files of the kernel, too
(`GB_HANDLE_OP_HOST_FILE`): a handle for the descriptor, which children inherit like any other.

A program that runs without Windows, `gbexec program.exe` in a terminal, has no `smss.exe` that makes
`\KnownDlls`. The loader asks the kernel for this folder and the link in it, for as long as such a
program runs.

### Calls that Linux interrupts

Linux takes a thread out of its wait to handle a signal, for example when a child ends, or to stop it
before the computer sleeps. A service returns `STATUS_KERNEL_APC` then, Linux handles the signal and
makes the call again (`-ERESTARTNOINTR`). The program does not notice: `struct gb_service_memory`
(`nt_services.h`) keeps with the thread what the call had done. A relative timeout goes on from where it
was, `NtSignalAndWaitForSingleObject` does not signal twice, and a message is not sent again, its
sender finds the answer that has come meanwhile. `samples/interrupted_calls` sends a signal every
three milliseconds. An attempt to connect to a port is given up and begins anew.

Only a thread that somebody ends leaves its call for good; the loader asks why and ends it.

## Kernel objects

Every object has a real `_OBJECT_HEADER` (0x30 bytes in front of the body) and belongs to
an `_OBJECT_TYPE` with its `OBJECT_TYPE_INITIALIZER` procedures. Drivers create types and
objects with `ObCreateObjectType`, `ObCreateObject`, `ObInsertObject`; the kernel's own
types (Process, Thread, Event, Key, Token, ALPC Port, Desktop, ...) use the same code.
Handles are entries of the owning process's handle table (System's table for kernel
handles), so a handle win32k creates in a GUI process is an ordinary handle of that
process and `NtClose`, `NtDuplicateObject` and `NtQueryObject` work on it. Their values are
small, and the one that was closed last is the next new one, as on Windows. Whoever closes
a handle twice hits another object, so the kernel must never give a program a number for a
handle that is none.

A driver that inserts an object without asking for a handle keeps its reference when the object has
a name or its type requires security, as in ntoskrnl; for any other object the reference is gone
afterwards. win32k's table of activation objects depends on it.

### Objects that belong to win32k

Window stations, desktops, and the objects of the compositor, of CoreMessaging, of app activation and of the raw input manager are in
the object manager, but only win32k knows what they are (`nt_win32k_objects.c`). It hears when a handle is opened, before and after one is
closed, and when an object ends. All of this goes to the one function that win32k registers, with a number for each event. The numbers and
the blocks are in the public symbols of `NetAdapterCx.sys`. win32k has lists of these objects: when one ended without a word, the next
one was linked to freed memory.

win32k looks at the data of the session that the current process is in. When somebody of another session closes the last handle,
`csrss.exe` of the right session is the current process for this call.

## Migration stages

All of them are done. Each one moved one area into the kernel.

1. **K1: object manager.** Object headers, types, reference counts, handle tables per
   process, the namespace (directories, symbolic links, `\??`, `\Sessions\<n>`; a directory below the names of a session
   belongs to that session, any other to the session of who made it, and only who has `SeCreateGlobalPrivilege` makes
   sections and links in those of another session),
   `NtClose`/`NtDuplicateObject`/`NtQueryObject`, `Ob*` exports.
2. **K2: dispatcher objects and waits.** Events, mutants, semaphores, timers, keyed events,
   `NtWaitFor*Object(s)`, `NtSignalAndWaitForSingleObject`, APC delivery.
3. **K3: processes and threads.** `NtCreateUserProcess`, `NtCreateThreadEx`, terminate,
   query/set information, the existing `_EPROCESS`/`_ETHREAD` objects become the only ones.
4. **K4: security.** Token objects, privileges, access checks,
   impersonation; `Se*` exports work on the same tokens.
5. **K5: registry.** The configuration manager with the image's hives; `Zw*Key` from drivers
   and `Nt*Key` from programs reach the same keys.
6. **K6: ALPC, WNF, I/O completion, worker factories.**
7. **K7: sections and files.** Section objects, mapped views, the file objects of the I/O
   manager.

The win32k milestones (`docs/WIN32K.md`) continue on top: the `Ob*`, `Ps*`, `Se*` and `Zw*`
routines win32k imports are the kernel's own.

### The first start, the end and the restart

An installation from `install.wim` is set up by Windows itself, as on a new PC: `setupcl.exe` gives it an identity, then
`windeploy.exe` and `setup.exe` prepare devices, services and packages ("Getting ready"), Windows restarts, and `msoobe.exe` creates
the account and signs in for the first time. Nothing of that is ours. What it needs from around it:

- An answer file (`C:\Windows\Panther\unattend.xml`) says what a person would be asked. `gbctl import-iso` writes it: the user, the
  region, the keyboard and the time zone are those of Linux. It has to skip the welcome pages
  (`SkipMachineOOBE`, `SkipUserOOBE`): they are an app like those from the Store, which does not start here (see
  `NtQueryLicenseValue` below). Without these two lines Setup tries it twice, and shows "Why did my PC restart?" then.
- The files to start a computer from, and the list of what can be started (the BCD store). Usually the installation program makes
  them with `bcdboot.exe` before the first start. `gbctl start` lets Setup do it: it names the program in the registry key
  `SYSTEM\Setup\FirstBoot\PreSysprep`, whose commands `windeploy.exe` runs before anything else.
- Windows asks which entry of that list was started, and where from (`nt_bootcfg.c`). It is always the default one, and the disk is
  `multi(0)disk(0)rdisk(0)partition(1)`, which is a link to `\Device\HarddiskVolume1` in `\ArcName`. `\Device\Harddisk0` has the
  usual links, too. The boot entries of the real firmware are not shown, and cannot be changed: `bcdboot.exe` would correct them.
- The driver database (`nt_driverdb.c`), in the hives `SYSTEM` and `DRIVERS`: packages of drivers, their INF files and other files, and the
  ids of devices with the INF files that know them. Each has properties as Windows gives them out (`samples/driver_database`).
  The installation of a driver writes them: the service `DeviceInstall` starts `drvinst.exe`, which makes the package, sets its properties
  and publishes it. The print service installs "Microsoft Print to PDF" that way at the first start. Names of values that only this
  database has, and that were not seen anywhere, are our own (`Property48`).
- The list of all links of drive C:, `\$Extend\$Reparse` (`nt_reparse_index.c`). Linux has no such list, so it is made by going
  through all folders. `setupcl.exe` reads it once. That takes seconds, and more than a minute on a shared folder of a virtual machine.

`NtShutdownSystem` (`nt_shutdown.c`) is the last step of a shutdown. By then `winlogon.exe`, `csrss.exe` and `services.exe` have ended the
programs and services. The kernel tells the drivers that asked for it, writes the registry to the disk, and ends what is left. The computer
stays on: it belongs to Linux. The parameter `windows` of the module says "restart" or "ended" then. `gbctl start` reads it, and for a
restart it loads the module anew, so nothing is left of the Windows before. `gbctl stop` runs Windows' own `shutdown.exe`, and the service of
Linux does that, too, before the computer is switched off. There are no sleep states.

### The end of a session

When a whole session ends, all its programs are killed at once. win32k runs its input and its desktops on threads that `csrss.exe`
has given it, and these never leave their loop, because on a PC they run until Windows ends. They stay until the other programs of
the session are cleaned up and are thrown away then, without waiting. The same happens to a call that was told that its thread is
gone and asks for the next event a thousand times.

What win32k knows about these threads and about their csrss is not cleaned up. It still looks at an input thread when it cleans up
csrss, there are two of them in session 0, and which one it takes is chance: with any order it sometimes read memory that was free
already. Windows does not take a session apart like a program either, it throws the memory of the session away. Here this memory is
free when the drivers are unloaded.

Every sign-in begins a new session. Signing out ends the old one in this order:

- win32k ends its font helper, `fontdrvhost.exe`, before it forgets it. A driver may end every program of Windows
  (`gb_ps_validate_for_driver`), but nothing else that runs in Linux.
- win32k hears about the end of window stations and desktops until `csrss.exe` is cleaned up, and waits for them on a thread of its own.
  After that nobody is asked any more. A thread of win32k that still waits in the name of this session sleeps until the module leaves
  (`gb_serves_ended_session`). It must not be ended there: `dxgkrnl.sys` has timers and links of its lists on the stacks of such threads.
- `csrss.exe` comes last. It waits until win32k has cleaned up every other program of the session and the drivers have heard of their
  ends (`gb_w32_exit_begins`). Before that `dxgkrnl.sys` took graphics memory away that another program was still giving back.
- `smss.exe` ends `csrss.exe` of the first session one to two minutes later. That is a timer of Windows; nobody has to wait for it.

A program that is started from Linux belongs to the session on the screen (`ActiveConsoleId` in the shared page). While one session goes
and the next one comes there is none, and the loader waits. `gbctl stop` works on the sign-in screen, too.

The module leaves only when every ended program is cleaned up, because closing the handles of a program calls the drivers. Until then
every device stays.

Open: once in six times the first program of the new session waited for 70 s in its first window call, and everybody else for it. The
sign-in screen comes late then, and `gbctl stop` gives up. What it waits for is not known yet.

### The end of a program with windows

Windows ends a program in a fixed order; Linux reports the ends of its threads in any order, and the
last ones after the program itself is gone. `nt_win32k_rt.c` makes the order: win32k cleans up each
window thread, then once the process, then the exit callbacks of the drivers run, then the handles
are closed. Win32k takes the process data away first and lets GDI and `dxgkrnl` clean up after that,
so an empty `Win32Process` does not mean that it is done.

A thread is signaled after its own cleanup, too, and only then its mutexes count as abandoned and `csrss.exe` hears of its end.
Whoever waits for a thread may rely on its windows being gone. Drivers do so as well: `cdd.dll` watches the thread it draws for, and
stopped the kernel with a breakpoint when that thread was signaled before win32k had told `cdd.dll` that it goes.

win32k has lists of what a thread has locked on the stack of its driver call, and goes through them when it cleans the thread up. So
the stack of a call that was thrown away stays with the thread object, and the worker gets another one.

### The end of a program

- `ExitProcess` first asks the kernel to end the other threads (`NtTerminateProcess` without a handle). Each of them leaves its wait,
  also one in a window call, goes back to the loader and ends itself there. Then `ntdll.dll` tells the DLLs. This takes about a
  millisecond. A thread that cannot end, for example in a driver, holds it up for ten seconds, and the log names it.
- After that the process still works, with one thread: it changes the rights of its pages, reads and allocates, but gets no new threads.
- The stacks and TEBs of these other threads stay until the process is gone. That of a thread that ends alone, or by
  `TerminateThread`, is freed at once. Libraries wake their threads when they hear of the end, and the wait block of a thread that
  waited for a condition variable is on its stack.
  Others can read its memory and end it, and the status of whoever ends it last counts. Measured on Windows 11; `samples/ps_terminate`.
- The process is signaled last, when its windows and handles are gone. Who has waited for it can delete its files.
- Nobody's end is a success by mistake: a crash or a kill that nobody announced gets the status that fits the signal of Linux.
- The port that a thread was registered with, or else the exception port of its process, gets `LPC_CLIENT_DIED`. `csrss.exe` has each
  program open until it hears that.
- `NtQueryObject` counts the objects of each type, processes and threads as well, and `NtQuerySystemInformation` lists the handles of all
  programs. `samples/ps_terminate` uses both to see that nothing stays behind.
- Not done: a program without the rights to write somewhere gets an error, not a place of its own (`VirtualStore`). The token only
  remembers that the program wants it. win32k does not learn the limits that a job sets for windows and the clipboard.

### The threads that drivers run on

On Windows a driver runs on the thread of the program that called it. A thread of Linux cannot do that: its stack is too small, it
cannot change to the memory of another program (`KeStackAttachProcess`), and it dies at once when somebody kills it. So a program's
thread hands every call into a driver to a worker (`nt_worker.c`), which stands for it: `PsGetCurrentThread` is the thread of the
program, and its memory is there.

- The thread waits until the driver has returned, also when it is killed meanwhile. As on Windows it ends after that. Its waits for
  the user end at once with `STATUS_USER_APC`. Waits in kernel mode and for locks are never cut short: an event for such a wait is
  often on the driver's stack.
- There is no limit to the number of calls. A window call can last as long as its program, because it waits for messages.
- Each worker has a stack of 96 KB. So do the threads that drivers make themselves, and work items run on workers, too.
- A worker belongs to one processor, and a call takes a worker of the processor it is made on. The caller sleeps meanwhile, so the
  call and its return are two switches between threads there. With a worker anywhere, each of them woke up another processor: a
  small window call took 130 microseconds in a virtual machine and takes 10 now. Installers make such calls for every file.
  Both stay there until the call is over: the caller with `migrate_disable()`, because Linux would wake it up on a processor that has
  nothing to do, and the worker comes along when the program has moved during a callback (`gb_call_follow`).
- Drivers start and end on a thread of the system process. win32k's start for a new session is in the name of its first program.
- A window call is special: win32k can call a function of the program in the middle, and the program can end there
  (see "The end of a program with windows").
- A driver that runs on a program's thread after all is a mistake here, and the kernel log says so once.
- Some things of Linux only the program itself has, its open files for example. The worker asks the waiting thread to do that
  (`gb_call_at_home`).
- When a session ends, some workers of `dxgkrnl` wait for a thread of `csrss.exe` that is gone. On a PC the whole system ends with it.
  Such a wait ends after a second without an answer. Not at once: the same workers wait for each other for some milliseconds, and one
  of them frees memory after that.

### Locks of drivers

`nt_ex_lock.c` has spin locks, fast mutexes, push locks and rundown protection, and `nt_ex_resource.c` the two kinds of resources.

- Taking a lock cannot fail, because no driver checks that.
- Everything about a lock is in the driver's own memory. There is no list of them here, so nothing is left behind when a driver
  frees it.
- Who waits looks again for a microsecond, then sleeps until the lock is given back.
- A push lock uses the bits of Windows, because drivers have the short way through these functions in their own code.
- A spin lock does not keep Linux from giving the processor to somebody else, so the others let the owner run from time to time.
- Each thread remembers which locks its driver has. That is only for a stack that is thrown away: an exception that nobody
  handles, or a window call that does not end 10 seconds after its program.
- `samples/driver_locks` uses every kind from eight threads at the same time, and kills programs in the middle of that. The test
  build `KCFLAGS=-DGB_TEST_GUARD_UNWIND` throws stacks away.

### Interrupt levels, DPCs and timers

- **IRQL (`nt_ke_dpc.c`).** At `DISPATCH_LEVEL` a driver has its processor for itself: no DPC and no other driver at that level runs
  there. Drivers have data for each processor and use it without a lock. Linux may still take the processor away for something that
  is not a driver, because functions of the kernel may sleep. The thread stays on its processor meanwhile and has its mutex.
- **DPCs.** Each processor has a thread for them. The queue is made of the driver's own `KDPC`s, so queueing cannot fail. A driver can
  choose the processor and the importance, take a DPC out again, wait for all of them, or call one routine on all processors.
- **Affinity.** `KeSetSystemAffinityThreadEx` and its relatives move the thread before they return, at `DISPATCH_LEVEL` when the level
  is lowered.
- **Timers (`nt_ke_timer.c`).** A timer is only the driver's `KTIMER`, in lists by the time it is due, and one high-resolution timer of
  Linux rings for the first of them. A driver may free it as soon as it is not set any more, also in its DPC. Times of day follow
  the clock when somebody sets it. `ExAllocateTimer` gives the same with a few fields more.
- **APCs (`nt_ke_apc.c`).** A kernel APC runs on its thread as soon as that can: in the middle of a wait, which goes on after that,
  when a driver lowers the IRQL or leaves a critical region, or when its program is interrupted with the signal for pauses. The
  end of a driver's own request is such an APC. For a user APC the driver's kernel routine runs first and may change it. A driver hears
  of those that never ran because their thread ended.
- `samples/driver_services` tests all this.
- Not done: interrupts of devices. `IoConnectInterruptEx` says so.

### Exceptions in drivers

`__try`, `__except` and `__finally` work in drivers as on Windows (`seh.c`, `seh_entry.S`). An
exception comes from `ExRaiseStatus` and its relatives, from `ProbeForRead` and
`ProbeForWrite`, or from a fault: a probe on Linux' `fixup_exception` sends faults of driver
code at user addresses to our dispatcher. It unwinds with the driver's own `.pdata`. win32k
depends on this, because programs end while it still writes to their memory.

- An exception nobody handles ends the driver call and gives back the locks that this call has taken.
- A bad kernel address stays a kernel bug, as on Windows.
- A page that is only not there yet is no exception. Linux brings it in for kernel code, but it
  does not wait when another thread changes the memory map at that moment. A probe on
  `lock_mm_and_find_vma` (`win_fpu.c`) makes it wait during driver calls (`samples/driver_memory`).
- Our own functions cannot be unwound. An exception does not get from a driver through the
  kernel into another driver call further out.
- `samples/seh_drv` tests it with the code of Microsoft's compiler.

### Device requests

A device request goes to the driver's `FastIoDeviceControl` first, with the caller's own buffers.
When the driver has none or declines, the request becomes an IRP. Some requests exist only on the
fast path: lsass gives memory to protected processes through ksecdd's. `samples/driver_io` tests
both ways.

A loaded driver has a named object, `\Driver\<name>`, or `\FileSystem\<name>` if the registry calls it one. The service
manager looks there before it says whether a driver runs, and calls it stopped with error 31 otherwise. Drivers whose
work glassbone.ko does itself, such as `Null`, `mountmgr`, `disk` or `Npfs`, have such an object, too.

A program's file on the device of a driver is a File object of the kernel like any other (`nt_devfile.c`).
Drivers count on that: `pcw.sys` takes such a file by its handle, looks up the completion port that the program
bound to it (`CompletionContext`) and sends its messages there. The driver hears of the last handle's end.

- A driver may keep a request for as long as it likes. lsass leaves one with `ksecdd` until the kernel wants something
  from it. The program hears of the end as with a pipe: status block, event or file, completion port, APC. With a
  synchronous file its call lasts that long.
- `IoCancelIrp` calls the driver's cancel routine, and `IoCsq*` (`nt_csq.c`) are the queues that make use of it, so
  `NtCancelIoFileEx` works for requests that a driver keeps.
- Direct I/O gives the driver the program's own pages. `ksecdd` encrypts in place: with a copy that began empty no
  password was right. `METHOD_NEITHER` carries the program's own pointers.
- What a driver refuses at once leaves the status block of the program as it was.
- How a file announces the end of a request (`FileIoCompletionNotificationInformation`) is for every kind of file. As
  on Windows 11 modes are only ever added, and a synchronous file refuses them (`samples/null_device`).
- `samples/device_requests` tests all this with a driver that keeps requests.
- A driver that is asked to open its device gets the caller's token and rights (`ACCESS_STATE`) and may refuse. The
  extended attributes of the open are in the request's system buffer: programs tell `http.sys` this way what they want.
- A driver may read and write the memory of the program whose request it works on, with every kind of request.
- A name can go on behind the name of a device: the rest is in the File object, and the driver makes of it what it wants.
  This is how file systems work, see "File systems of drivers".
- `gbctl` and the tests can talk to a device without a Windows process (`GLASSBONE_IOC_DEVICE_IOCTL`). Only a program that
  somebody ends leaves such a request; the driver keeps it as long as it likes.

The end of a request, of whatever kind, is in the program's memory when the program can know of it: `NtCancelIoFile` and
`NtClose` return after the status has been written. A thread that ends takes its requests along, except those without an
event whose end goes to a completion port (`samples/thread_requests`). Programs free the memory right after that.

A driver can bring its own packet for a completion port (`IoAllocateMiniCompletionPacket`), so that sending cannot
fail for lack of memory. When a thread has taken the packet, the driver's routine is called and may use it again.
The layout of the packet is fixed: `pcw.sys` writes the context for its routine into it.

### Requests between drivers

A driver sends a request to another one with `IoCallDriver`, or uses a service such as `ZwDeviceIoControlFile` (`nt_io_irp.c`).

- The dispatch routine runs at once, on the thread of whoever sent the request. A request that waits for its end waits as long as it
  takes. After 15 seconds the log says which driver has it.
- A program that opens a device can be killed while the driver has the request. It is cancelled then.
- A status block that a driver gives to a `ZwXxx` service lies in the driver's memory, often on its stack. It is written when the
  service returns. An asynchronous service writes it at its end, too, except `ZwNotifyChangeKey`: drivers of Windows pass
  a stack address there that is long gone when the key changes.
- A device answers only the control codes that it knows. The others get `STATUS_INVALID_DEVICE_REQUEST`. A made-up success is no way
  out: win32k asks the keyboard to tell it about a change, and an answer at once made it ask again without end.

### Memory in requests

An MDL (`nt_mdl.c`) describes pages for a driver. All that is known about it is in the MDL itself, as on Windows.

- `MmProbeAndLockPages` holds the pages of a program or finds those of the kernel. It raises an exception when that
  fails, and drivers have a `__try` around it.
- `MmUnlockPages` lets go of the pages, and only that. `IoFreeMdl` just frees the description.
- Each mapping has an address of its own. A mapping in a program is ordinary memory of that program, also for Linux.

### Drivers on demand

The service manager starts a driver with `NtLoadDriver` when a service needs one (`nt_driver_load.c`). The registry says
where its file is. Images that it imports and that are not loaded yet are loaded first, in the order in which they depend
on each other. The firewall gets `mpsdrv.sys` this way.

- A driver that needs a function we do not have is not loaded, with `c0000263` as on Windows. The kernel log names the
  missing functions.
- `NtUnloadDriver` works for drivers that have an unload routine.
- Both need the privilege to load drivers.
- `http.sys` runs, and with it the print spooler. A program that uses it (`httpapi.dll`) answers requests of Windows and
  of Linux. `nt_server_exports.c` has the functions that only servers in the kernel need. Its questions about signing in
  (`LsaLogonUser` and its family) go to `ksecdd.sys`, as on Windows.
- `KeRegisterProcessorChangeCallback` tells a driver about the processors that are already there. `http.sys` counts them
  this way.
- Not done: starting drivers that nobody asks for by their load order group, and checking signatures.

#### Text for drivers

`_vsnprintf`, `_vsnwprintf` and their family come from an old C library with its own habits: a text that fits exactly has
no 0 at its end, `%p` has 16 big digits, `%Z` takes a text with its length, and an unknown letter stands for itself.
Drivers count on this; the web server's date had a 0 in it with other rules. `nt_format.h` has these rules, and
`tests/test_format.c` compares 276 cases with Windows 11. How drivers read addresses and host names is compared the same
way (`tests/test_address_text.c`, `tests/test_host_names.c`). Not done: floating point numbers.

### Events of drivers (WMI)

A driver announces an event with `IoWMIWriteEvent`, for example that a network card has come. Services open the event by
its GUID on `\Device\WMIDataDevice` (`nt_wmi.c`), get a handle to an object of the type `WmiGuid`, and leave a request
with the device until something happens. The codes and the layouts are measured on Windows 11.

- The registry (`Control\WMI\Security`) says who may open which event, with a default for those it does not name.
- What happens while nobody asks waits for the next request, up to 256 events. Until then the object itself is signaled:
  `Winmgmt` lets its thread pool wait for it and ends when that is impossible.
- The wait ends with `c0000008` when one of the handles is closed.
- `samples/device_requests` has a driver that announces events.
- A driver hears when the first program listens to its event and when the last one stops.
- Not done: drivers that listen themselves, and the requests of 32-bit programs.

### Data of drivers (WMI)

Windows knows the mainboard, the monitor or a counter of a network card through data that a driver offers under a GUID. The
driver tells that a device has some (`IoWMIRegistrationControl`), and is asked which (`IRP_MN_REGINFO_EX`): blocks, each with
instances that have names. `nt_wmi_data.c` keeps the list and turns the questions of programs into requests to the driver, as
the Windows Driver Kit describes them. Most drivers let the original `WMILIB.SYS` answer.

- The requests of `wmiclnt.dll` on `\Device\WMIDataDevice`: open a block, all of it, one instance, several blocks at once,
  change an instance or an item, call a method, the list of blocks, and where the descriptions of the classes are. The service
  `Winmgmt` needs that list, or it knows no class such as `WmiMonitorID`. Codes and layouts are measured on Windows 11.
- A driver may register before it can answer. It is asked by a worker a little later, or when a program wants something first.
- The kernel is such a driver itself (`nt_wmi_own.c`): it offers the SMBIOS table. The original `mssmbios.sys` reads it, writes
  the hardware ids of the computer and describes the class for WMI.
- `samples/machine_data` compares the questions with Windows 11, `samples/device_requests` has a driver with data.
- Not done: telling programs that a driver with new classes has come.

### The computer

`nt_machine.c` has what Windows knows about the computer. `GetSystemFirmwareTable` gives the tables of Linux: those of ACPI, and
SMBIOS from `/sys/firmware/dmi`. The kernel describes the processors and the kind of the computer in
`HARDWARE\DESCRIPTION\System` at the start, and in its key `BIOS` the makers and models that SMBIOS tells. Not done: the memory of a BIOS
(`FIRM`) and the table of tables (`XSDT`).

### Disks

`gbctl boot` looks at the disks of Linux (`disks.rs`: sysfs and the table of partitions) and tells the kernel (`GLASSBONE_IOC_SET_DISK`).
`nt_disk.c` makes a device of each: `\\.\PhysicalDrive0` with the class "DiskDrive" and the interface that programs look for. Drive C: is
a volume on the partition with the changes, found through encryption and LVM. Drive Z: is all of Linux and says that it is on no disk, like a
volume on dynamic disks.

- Each question has its sizes and errors from Windows 11 (`samples/disk_queries`). What is read and written comes from Linux at the
  moment of the question.
- Nobody gets at the sectors: opening a disk is for questions only. Tools that divide or format disks cannot do that here.
- For Windows the partition of drive C: is one of its data partitions, whatever type Linux gave it. Windows makes no volume of any other
  type, and Disk Management would show a drive C: that lies nowhere. The table on the disk stays as it is.
- Windows' disk service (`vds.exe`, for Disk Management and `diskpart`) first asks `\Device\VolMgrControl` about sets of several disks. There
  are none. Without that device it shows no disk at all.
- Who opens a volume only for questions (attributes, waiting, reading the security) gets the device without its file system: size, label and
  requests to the file system are refused, as on Windows (`samples/volume_info`).
- Not done: disks that are plugged in later, names by the pages of the manufacturer (properties 2, 3 and 5), the health of a disk, and volumes
  for the partitions that Windows does not use.

### Performance counters

The original `pcw.sys` runs in the driver host and does the work: queries, instances, and the counters that
programs offer themselves. It gives the kernel five functions through a kernel extension. `nt_pcw.c` offers what
ntoskrnl itself offers on Windows: "Processor Information", "Process V2" and "FileSystem Disk Activity". Task Manager
and Edge need them. Not done: the kernel's sets for event tracing, synchronization and thermal zones.

### Devices that a driver reports

A bus driver reports the devices that are connected to it. dxgkrnl does it for the monitors, and the original drivers of gamepads for
their parts. `nt_pnp.c` asks for these children, reads their ids, names them (`nt_devnode.c`) and starts the drivers that fit, for a
monitor the original `monitor.sys`. The name is the instance path, `DISPLAY\GBN1050\1&a4c23889&0&UID256`. The paths of the device's
interfaces and its registry key come from it. All of this happens on one thread, one device after the other, so no device goes while
it starts.

**The driver.** Every driver package that Windows brings along is prepared in its database of drivers, `HKLM\DRIVERS`. `nt_driver_pick.c`
looks there for the ids of the device, takes the package that fits best, by the ranks that Microsoft documents, and writes what it says
to the registry. Then the lower filters, the driver and the upper filters attach. This needs no program. Packages that are not
prepared are left to setup, as on Windows: the device gets problem 1 (not configured), the service DeviceInstall hears about it, installs the package
and asks for a new start of the device. On a new Windows a gamepad is ready about one second after it was connected for the first time.

A device that its bus no longer reports has been pulled out, and what was connected to it as well. Each of them gets
`IRP_MN_SURPRISE_REMOVAL`, the lower ones first, and leaves the tree and the list of interfaces; programs no longer find it, and the
next device can have its name. `IRP_MN_REMOVE_DEVICE` follows when nobody has it open any more (`ReferenceCount` of the device), and
with that the drivers delete their devices. The test is `samples/driver_devices`. It happens all the time: every new size of the
window is a new monitor. As long as the old ones stayed, their names were in the tree several times, and a program that goes from one
device to the next (games do, to find gamepads) never came to its end.

- The request for the children passes every driver of the graphics card, then its bus device in
  `nt_wddm.c`. A bus device leaves the status of a request that it does not know alone. Otherwise the
  answers of the drivers above it are lost.
- The shell places app windows by the path of their monitor. Without one the Start menu stays hidden.
  `samples/monitor_names` tests the names inside a session.

**Stop, start and remove.** The Device Manager and `pnputil` can switch such a device off and on, restart it, remove it and look for it
again. The order is that of Windows 11, measured in a virtual machine:

1. What is connected to the device comes first, the device itself last. For each of them the programs that have it open and asked to hear
   about it may close it, or refuse. An answer may take 30 seconds.
2. Then the drivers are asked, those that have it open and its own (`IRP_MN_QUERY_REMOVE_DEVICE`).
3. Whoever still has one of them open now has 5 seconds to close it. After that everything is taken back (`IRP_MN_CANCEL_REMOVE_DEVICE`)
   and the caller hears which device is in use.
4. The interfaces go, the device gets `IRP_MN_REMOVE_DEVICE`, and the programs hear that it is gone. Its name and its settings stay, except
   after an uninstall.

Two rules follow from that on Windows, too: the USB device of a gamepad cannot be switched off while the desktop reads it, and who
removes a device and looks for it again has it back.

**Who hears about it.** Drivers register with `IoRegisterPlugPlayNotification` (`nt_pnp_notify.c`), programs with
`CM_Register_Notification` or `RegisterDeviceNotification` (`nt_cmnotify.c`). `cfgmgr32.dll` opens `\Device\DeviceApi\CMNotify` for each
registration, gets the name of a WNF state and fetches the notices when it changes. What is in them, and in which order they come, is as
measured:

| | Notices |
| --- | --- |
| A device comes | device found, its interfaces, device started; for its children the same |
| It is pulled out | who has it open: removal complete; then the interfaces and "device removed", the children first |
| It is stopped in order | who has it open: may it go? (answer), removal pending (answer); then the interfaces go |
| A program refuses | nobody hears more; the caller gets the name of the program |

After each change the state `WNF_PNPA_DEVNODES_CHANGED` gets a new stamp. From it all windows get `WM_DEVICECHANGE`.

- Setup, `SetupDi*` and `CM_*` are requests to `\Device\DeviceApi\CMApi` (`nt_cmapi.c`). 32-bit programs send them with addresses and handles
  of four bytes, and `requests[]` there says for each request which fields these are.
- `samples/driver_devices`, `samples/cm_notify` and `samples/device_requests` are the tests.
- Not done: devices that programs make with `SwDeviceCreate` cannot be switched off or removed yet; they are kept apart, in `nt_devquery.c`.
  A device that is uninstalled while it runs stops at once; Windows lets it run until the next start. The devices of
  `Enum\ROOT`, and `CM_Create_DevNode`.

### Gamepads

Every gamepad that Linux knows is an Xbox 360 controller for Windows, because games expect one. `nt_gamepad.c` is a listener of Linux'
input devices and a USB bus with such controllers on it. All above is of Microsoft: `xusb22.sys` makes a device for XInput and one for
DirectInput, raw input and WinMM from each. So a pad works in every kind of program, in 64 and 32 bit, and can be pulled out and
connected again while a game runs.

- `nt_pad_rules.h` says which button and which axis of Linux is which of the controller (`tests/test_pad_rules.c`). Pads by Sony and
  Nintendo have their buttons in the same place as on the Xbox controller, not with the same letter.
- The motors work if the pad has some for Linux (`FF_RUMBLE`).
- Linux keeps its pad: programs of Linux see it at the same time.
- Windows uses a pad only for the window that is in front.
- When a pad is connected, the Game Bar of Windows wants to open. It is an app from the Store and cannot start here, and so Windows shows
  a message about it. No setting of Windows prevents that.
- Not done: wheels, joysticks and pads with more than Xbox 360 controllers have (gyroscopes, touch pads, paddles), and their lights. Tried
  with virtual pads of Linux (`uinput`) only.

### The graphics card

Windows' own graphics kernel, `dxgkrnl.sys`, runs as it is. Like every graphics card, this one needs a driver in two halves: one in
the kernel (`nt_wddm.c`) and DLLs that Windows loads into the programs. Linux' driver does the drawing. So the DLLs give the drawing
to Linux from inside of the program, and the kernel half keeps what Windows wants to decide: which pictures exist, who may open them,
and which one is on the screen.

**Vulkan.** `glassbone_vk64.dll` is the driver that `vulkan-1.dll` finds through the registry, and it has no code. The functions are in
`crates/gbexec/src/vulkan`: they hand the calls to the Vulkan driver of Linux. The structures of Vulkan are the same for 64-bit programs
of both systems, so nearly every function goes over as it is and only the registers change. Nobody can pause or end a thread that is in
the driver of Linux, so a wait there has parts of 100 ms, and between two of them the thread can be stopped (`pause_point`).

32-bit programs load `glassbone_vk32.dll` and get functions that enter 64-bit code and call those for 64-bit programs (`program32.rs`).
Structures with addresses, sizes or objects are different there. `layouts.rs` says how; `scripts/vulkan_layouts.py` makes it from
Khronos' description of Vulkan (`vk.xml`). Copies in the 64-bit form are made for the time of a call. The program gets small objects for
those of the driver, whose addresses do not fit into 32 bits. Memory of the card has to appear below 4 GB, so the driver needs
`VK_EXT_map_memory_placed`. Not there for such programs: the extensions for video. Mesa's driver for virtual machines (Venus) shows
memory only once: it ignores that a program unmaps it, and gives the old address the next time. There the place stays taken until the
memory is freed (`shows_once`).

The loader runs on a stack of its own there. A callback of the kernel does not work on it, because Windows knows only the stack that it
gave the thread. So a thread of the driver makes its first graphics call through 32-bit code of Windows (`begin_thread`). For the others
the numbers of the calls are read from `win32u.dll`, which 32-bit programs do not load in its 64-bit form.

The windows are ours (`surface.rs`), because the driver knows only those of Linux. A program draws into ordinary images. When it shows
one, the card copies it into memory that the processor can read, and a thread of the swapchain gives that to the desktop as every
Windows driver does: with `D3DKMTPresent` for the window (`screen.rs`). The kernel half copies it from there. It also turns the colours
around if the program has red first. Mapped memory of the card that the processor may not cache makes this copy a thousand times slower.
A copy of more than 300 ms is a line in the kernel log: after two seconds Windows believes that the card hangs and starts it again.
In a virtual machine the firmware can forbid it for the whole card (`/proc/mtrr`: an "uncachable" range over the window of the card).

**OpenGL.** `opengl32.dll` asks `dxgkrnl.sys` for the DLL of the driver, and that reads the registry key of the graphics driver
(`nt_wddm_card.c`). 32-bit programs have values of their own there, also for the version and the flags: with the version 0 Windows loads
the driver and does not use it. In the lab the driver is Mesa's for Windows (`mesa_opengl.dll`), which draws with Vulkan (zink) and so
with `glassbone_vk64.dll`. It is not part of Glassbone yet. Without it programs get the OpenGL 1.1 of Windows, on the processor.

`vulkan-1.dll` itself is not a part of Windows. Drivers bring it along, or the program has its own. Glassbone takes one from the folder
with the Direct3D drivers, see below.

**Two models.** The kernel half speaks WDDM 1.3 with the Direct3D DLLs of Glassbone, which draw with OpenGL. When DLLs are installed that
need the newer model (`gb_wddm_second`), it speaks WDDM 2.0. Then

- each process has its own addresses on the graphics card, and Windows keeps the page tables (`nt_wddm_mmu.c`). Linux does the real
  addressing of the card, so nobody reads these tables.
- a picture that programs share or that is shown is memory of Linux' driver (`nt_wddm_linux.c`). The DLL creates an allocation of
  Windows and names the memory as a dma-buf. The allocation holds it, and whoever may open the allocation gets a file for the same memory.

- a driver says for a new picture which directions of the screen it can have, and that its one engine needs no others.

The DLLs for the newer model are not part of Glassbone yet. Tried in the lab are those of the Venera project, with a small change: Windows'
own `d3d11.dll` and `d3d12.dll` call them, they use DXVK and vkd3d-proton, and those call `glassbone_vk64.dll`. The desktop and 3D scenes
of Direct3D 11 and 12 run on them. `gbctl` takes them from a folder `direct3d` beside it. When it is not there, everything is as before.

**What Windows knows about the card** (`nt_wddm_card.c`). Games look at the maker, the name and the memory of the card, and choose their
settings by them. So `gbctl` asks the Vulkan driver of Linux while Windows starts (`gbctl graphics-card`, in a process of its own: a
driver may hang) and tells the kernel before the graphics driver starts (`GLASSBONE_IOC_SET_GRAPHICS_CARD`). Then

- `dxgkrnl.sys` reads the maker's numbers on the PCI bus, so DXGI and Direct3D report them. In a virtual machine they are those of the
  real card, not of the virtual one.
- the memory of the card is one more segment. Windows only counts it: the pictures of Windows are memory of Linux' driver, which finds
  its own place for them.
- the registry and the device manager have the name. The version of the driver is higher than those of the makers, because some games
  refuse old drivers. The DLLs of a Direct3D driver need the same version in their files: with the numbers of a maker and no version
  Windows takes them for a very old driver of that maker, and windows of Direct3D 9 fail.
- the card counts for the times of its work as fast as it really does (`DxgkDdiCalibrateGpuClock`). Its counter is not compared with
  the clock of the processor, so a program that lays both kinds of times over each other gets a wrong picture.

The hardware id stays our own. With that of the real card Windows Update would install the driver of its maker, which finds no card.
Of several cards the first one with memory of its own is the one. Without an answer of the driver it is "Glassbone graphics".

**A trap for such drivers.** `D3DKMTPresent` holds the lock of its device while it waits for the desktop to take earlier pictures, for up to
two seconds. A picture is taken when its drawing is done. So a thread that reports this to Windows
(`D3DKMTSignalSynchronizationObjectFromCpu`) needs a device of its own, or both wait for each other.

### The screen and the mouse pointer

The graphics driver (`nt_wddm.c`) has one connector with one monitor, and the monitor is as large as the window in which Linux shows the
desktop. When that window gets another size, `gbctl display` says so (`GLASSBONE_IOC_SET_SCREEN_SIZE`). The driver reports that the
monitor was pulled out and another one plugged in; Windows reads its description and switches to its size. The size and the rate
are in the serial number of the monitor, so Windows keeps settings for each of them, as for monitors that are used in turns. Other
modes, chosen in the Settings, work as well; the window shows them in its middle.

The monitor also has the rate of the screen on which Linux shows the window (`refresh` of the same request, from the `wl_output` the
window is on). A monitor that is faster than 60 Hz offers every size with its own rate and with 60. The rate has to agree in
four places: the monitor's description (EDID), the target modes, the vertical interrupts, and what `DxgkDdiDescribeAllocation` answers
for a surface. When only the last one is wrong, the desktop manager shows nothing at all and no call fails.

On a screen with high resolution the window has the dots of the screen and not what Linux enlarges (`wp_fractional_scale_v1` and
`wp_viewporter` in `gbctl display`). The monitor's description then says how close the dots are, and Windows chooses the scale: 144 dots
per inch are 150 %, 192 are 200 %. Two rules of Windows matter there. A monitor of 34 inches and more counts as a television and gets
300 %, so a window at 100 % does not tell its size. And a scale that leaves too little room is not offered: a window with 1708 x 1200
dots gets 150 % at most. Not done: the scale for programs in windows of their own (`gbctl display` without `--desktop`).

The picture (`nt_boot_screen.c`) is memory of the kernel that `gbctl` maps. It has the size of the current mode
(`GLASSBONE_IOC_GET_FB_INFO`) and is another piece of memory after a switch. Windows tells the driver whenever it changes the
surface that is shown or shows another one, so the picture is copied then and never by the clock. Each new picture has a new number;
the window takes only those. The mouse pointer is not in it: Windows gives its shape to
the driver (`nt_pointer.c`), and `gbctl` makes it the pointer of its window (`GLASSBONE_IOC_GET_POINTER`), so it moves without delay.
With the newer model of the graphics driver nobody copies the picture. Direct3D draws it into memory of Linux' driver, and `gbctl` gets
that memory as a file (`GLASSBONE_IOC_GET_SCREEN`) and hands it to the compositor (`zwp_linux_dmabuf_v1`). Windows draws in the memory that
was shown before as soon as the driver reports the new picture as visible, so `gbctl` says when the compositor has taken it
(`GLASSBONE_IOC_SCREEN_SHOWN`). When no window is open, or it does not answer, 100 ms are the limit. A compositor that cannot take such
memory, a window with another size and the pictures of tests get a copy that Linux' Vulkan driver makes (`readback.rs`).

Pixels that invert the screen are black with a white edge there. Not done: a program that moves the pointer by itself.

A game that turns its view with the mouse hides the pointer. As long as Windows shows none, `gbctl` sends how far the mouse has moved and
not where it is (`mouse_look.rs`), and the compositor holds the pointer in the window (`zwp_pointer_constraints_v1`), so the view turns
on where the window ends. When Windows shows the pointer again, that of Linux begins where Windows has it.

GNOME gives a window no frame (it has no `zxdg_decoration_manager_v1`). `gbctl` then draws a bar with the usual buttons and an unseen rim
to pull at (`frame.rs`). Both are surfaces of their own beside the screen's (`wl_subcompositor`), so the screen still goes to the
compositor without a copy. The Control Center draws its buttons into its own picture (`window_frame.rs`).

### The keyboard and the mouse buttons

`gbctl` sends what somebody does in its window as events of a keyboard and a mouse (`GLASSBONE_IOC_INJECT_INPUT`), and
`nt_input.c` answers the reads of win32k with them. The keys go by their place on the keyboard, so the layout is that of Windows.

- A held key comes again and again. Real keyboards do that, and win32k does not do it for them. The module repeats the last key
  that went down at the speed that Windows sets (`IOCTL_KEYBOARD_SET_TYPEMATIC`).
- What is down comes up when the window loses the keyboard or closes. `gbctl` knows what it has pressed; when it ends without a
  word, the module releases the keys and buttons of the file that it had open. Alt or a Windows key alone would open a menu when it
  comes up, so Ctrl goes down and up before that.
- Num Lock and Caps Lock are two states, one in Linux and one in Windows. Windows switches the lights of its keyboard
  (`IOCTL_KEYBOARD_SET_INDICATORS`), and `gbctl` reads them (`gb_fb_info.locks`). When they differ from those of Linux, it presses
  the key. It looks after a change in Linux and when the window gets the keyboard.
- The wheel counts in parts of a step, as Windows does.
- The desktop of Linux keeps some keys, such as the Windows key and Alt+Tab. In the full screen Windows gets them, too
  (`zwp_keyboard_shortcuts_inhibit_manager_v1`, `full_screen.rs`). Ctrl+Alt+Enter goes there and back, and Windows never sees it.

### Copy and paste

Only a program on the desktop can use the clipboard of Windows. `gbctl display` starts a small one, `programs/clipboard`. It uses the
documented functions of `user32.dll` and replaces nothing of Windows; without it everything works but the exchange with Linux.

- Each side tells the other only what kinds of contents there are. Contents go over when somebody pastes: the program puts formats
  without data into the clipboard and gives the data when Windows asks (`WM_RENDERFORMAT`). A large picture costs nothing until then.
- Text, HTML, RTF, pictures (PNG, and a bitmap for older programs) and lists of files. The names of files are translated: `C:` is
  below `/run/glassbone/c`, and all of Linux is on drive `Z:`. The file itself is not copied before the paste.
- What a password manager marks as secret keeps its mark, so the clipboard history of Windows does not store it. The other way
  round, KDE's clipboard does not.
- A Wayland compositor takes contents only from the window with the keyboard, and only for something that was typed or clicked
  there. What a program copies while the window is in the background goes over when the window gets the keyboard.
- Not done: dragging between the windows of Linux and Windows.

### Functions for drivers

`ntoskrnl.exe` and `hal.dll` are one set of about 1,700 functions. They are in files by topic, each with a table of its own at the end:
`nt_ex_pool.c`, `nt_ex_lock.c`, `nt_ke_time.c`, `nt_ke_timer.c`, `nt_ke_dpc.c`, `nt_ke_apc.c`, `nt_ke_wait.c`, `nt_ke_cpu.c`, `nt_mm_driver.c`, `nt_mdl.c`, `nt_ps_driver.c`, `nt_ob_driver.c`,
`nt_se_driver.c`, `nt_io_irp.c`, `nt_io_pnp.c`, `nt_zw_driver.c`, `nt_callbacks.c`, `nt_rtl_text.c`, `nt_rtl_data.c`, `nt_feature.c`,
`nt_fsrtl.c`, and those of the subsystems. `nt_exports.c` puts all tables into one index by name. The module does not start when two
files offer the same function. What these files share is in `nt_exports_internal.h`. Each topic cleans up what a driver leaves behind
(`gb_..._forget`), and `nt_exports.c` has the order of start and end.

- What a driver registers belongs to the driver that has the routine, not to the one that makes the call: `mrxsmb.sys` registers
  functions of others. Memory from the pool stays when a driver goes, as on Windows, and the log says how much.
- A work item is off the queue while its routine runs. The routine can throw it away or use it again.

### Services for drivers

- A driver calls a service as `ZwXxx`. That is the same function that serves the programs (`nt_zw.c`, one list of names), called with the
  previous mode set to KernelMode. `nt_caller.h` takes the place of Linux' functions for user memory in the files with services: an
  address of a program goes to those, an address of the kernel is good only when the kernel calls. Handles of the kernel are good
  then, and nobody checks rights and privileges. A driver that calls `NtXxx` leaves the mode as it is, so the program is checked
  whose system call led there. Some services still have a function of their own for drivers: opening files and devices, sections,
  virtual memory, waiting, and ports.
- There is one handle table for each process and one for the kernel, for drivers as well. What a program passes to a driver has to be
  its own handle, with the rights that the driver asks for. A driver gets a handle of the kernel when it asks for one
  (`OBJ_KERNEL_HANDLE`), and otherwise one of the process for which it works.
- `ZwCreateFile` looks for a file first and then for a device of a driver, and its status is final.
- An IRP can carry more than its fixed part: the activity it belongs to, extra create parameters, and a priority (`nt_irp_ext.c`).
- What opening a file says about a name that leads to none comes from the object namespace (`gb_ob_path_status`): no backslash in
  front, no such name, no such folder on the way, an object of another kind. "." and ".." are no names, `kernel32.dll` resolves them.
- A kernel thread has an empty root since Linux 7. Whoever looks up a path where Windows code can lead asks for the real one
  (`nt_root.h`).
- With the module's parameter `trace_session` the log has every service that refused a driver (`glassbone[zw]`) and every file that a
  driver could not open.
- Checks of versions, access lists, descriptors and SIDs follow rules without any state (`nt_fact_rules.h`).
  `tests/test_fact_rules.c` asks Windows and our code the same 214 questions.
- A descriptor that a program passes to a driver is copied first (`SeCaptureSecurityDescriptor`), and `ObCheckObjectAccess` looks at
  the security of the object: a user who lists the desktops of the window station does not see the one of the sign-in.
- Only `ntoskrnl.exe` and `hal.dll` are ours. Every other module that a driver imports from has to be the real one. `NDIS.SYS` is, and
  `FLTMGR.SYS` does not load yet: it needs 93 functions for file systems, and files do not pass drivers here. So drivers that filter
  files do not start.
- `nt_not_built.c` lists what drivers can ask for and nothing stands behind. They get `STATUS_NOT_SUPPORTED`, and the log says it once.
- Not done: thread and handle callbacks are accepted and never called. A driver that asks for the registry
  key of its state gets none (`IoOpenDriverRegistryKey`), because it is not documented where Windows has it.

### Priorities

A thread has a rank from 1 to 31: that of its process and up to two more or less, or one that a driver or a privileged program sets.
Programs are told the difference, not the rank (`samples/thread_priority`). `gb_ps_apply_priority` makes a nice value of the rank, from
19 for the lowest over 0 for a normal program (8) to -20. Windows lets a thread wait as long as one of a higher rank wants to run,
Linux gives it a smaller part. No thread becomes a real-time thread of Linux. Programs of Linux that ask the kernel something keep
their own nice value.

### Sound

`nt_audio.c` is the sound card of Windows: a WaveRT device with a volume control, for which the audio service makes its loudspeakers.
Mixing, formats and effects are done by the audio engine of Windows (`audiodg.exe`). It writes into a ring buffer of some 20 ms, piece
by piece, and tells the number of each piece that is ready (`KSPROPERTY_RTAUDIO_SETWRITEPACKET`).

- At this moment the piece goes into a store in `nt_sound.c`. `gbctl display`, which runs in the session of the user, takes it from
  there (`GLASSBONE_IOC_READ_SOUND`) and plays it with PipeWire or PulseAudio (`crates/gbctl/src/sound.rs`). The volume control of
  Windows is applied there. With two windows open only one of them is heard.
- The card is patient. A real one goes on when the computer is busy, and old samples are heard again. This one begins with a piece
  when it has been written, and catches up afterwards. The queue in front of the real card, 60 ms, covers the time.
- Two clocks never agree. The listener measures how long its queue is, and the card of Windows runs up to half a percent faster or
  slower. Nothing is stretched or left out.
- The audio service plays nothing before the power manager has said that it may (`WNF_PO_STANDBY_AUDIO_POLICY`). `nt_power_settings.c`
  tells this and the other states that Windows always has; `samples/power_states` compares them.
- `mmcss.sys`, the original, raises the threads of sound and video. A program opens `\Device\MMCSS\MmThread` for that: a driver can
  have names below its device, and finds the rest of the name in the file object. What a program sends along as extended attributes
  is the driver's business, only file systems look at the names in there.
- The microphone is a second pair of filters on the same card and the same thing in the other direction. `gbctl display` records from the
  microphone that is chosen in the session (`microphone.rs`) and gives it to the kernel (`GLASSBONE_IOC_GIVE_SOUND`). It records only
  while a program in Windows listens, and the desktop of Linux shows that somebody does. A piece is complete when its time has come and
  its samples have; without any there is silence in time.
- `samples/sound_card` is Windows and Linux at the same time and has a number in every sample: none is lost, in both directions, also
  when one side is busy for a moment.
- Not done: more than two channels, and a card of its own for each program.

### What every program gets from the system

Windows makes sections of the API set, the code pages, the table of upper and lower case and `ntdll.dll` once and shows them to each
program. Here the kernel has a file for each (`nt_system_data.c`): the tables in memory, sealed, so that nobody can change them for the
others. `gbexec` gets a descriptor and maps it, also for `NtGetNlsSectionPtr` and `NtInitializeNlsFiles`.

- The code pages are those of the installation (`Control\Nls\CodePage`).
- Nobody lists `System32` for this any more. That took most of the time of a program start, because it has thousands of names.
- The creator of a program sleeps until the first thread is held at its start (`GB_HANDLE_OP_AWAIT_START`).
- The list of leap seconds is there, too. It is empty: there was none since Windows knows them. The time service needs it.
- `samples/locale_time` reads the tables.
- The clock belongs to Linux, and nobody in Windows sets it. The time service runs and can say how far the clock is off. The event that
  it leaves with the kernel (`nt_time_slip.c`) is set when the computer has slept. Not done: times of arrival for its packets.

### Languages, regions and the time zone

- The kernel has the languages and regions for programs and drivers (`nt_locale.c`): those of the system from `Control\Nls`, and for
  each session those of its user, which win32k sets at the sign-in. A list of preferred languages is not looked at yet.
- The time zone comes from `Control\TimeZoneInformation` (`nt_time_zone.c`). The kernel works out which half of the year it is and
  writes the difference from UTC to the page that all programs read. `GetLocalTime` takes it from there. It looks again when the zone
  changes, at the next change between summer and winter, and at least once an hour, because the clock can be set.
- `samples/locale_time` sets zones of both halves of the world and compares with the C library.

### K5: the configuration manager

- Hives are loaded the way the kernel loads them at boot: SYSTEM, SOFTWARE, SAM, SECURITY
  and DEFAULT from `\SystemRoot\System32\Config` of the booted installation, mounted under
  `\REGISTRY\MACHINE` and `\REGISTRY\USER\.DEFAULT`; user hives arrive through `NtLoadKey`.
- Keys are objects of type `Key`; `Nt*Key` from programs and `Zw*Key` from drivers use the
  same keys, including `CurrentControlSet` and the other registry links.
- Changes are kept in the kernel and persisted; the journal gbexec kept so far
  (`user_reg.bin`) is imported once so existing state (e.g. lsass's policy database) is not
  lost.
- `gbctl boot` starts the kernel on an installation; `gbctl start` also starts Windows itself, by its first program
  `smss.exe`. The installer makes a service of that.
- The registry is that of the booted installation; a program from another one is refused. A program
  without a Windows session has no hive of its user, and gets `\REGISTRY\USER\.DEFAULT` from
  `ntdll.dll`, as on Windows.
- `NtSetInformationKey` keeps the marks that `kernelbase.dll` puts on its handles. The time and the
  flags of a key cannot be changed yet.
- Renaming a key (`NtRenameKey`) copies everything below it to the new name and deletes the old one, because the hives
  are never written to. The log has both as one record. Open handles follow (`gb_cm_move_objects`), and so does who waits
  for changes. The setup program of Office gives its registry the final name this way. Not done: in a transaction.
- The journal (`cm_journal.c`, "GBREG002") and the logs of hives have the same form: records with a mark and a checksum. A
  damaged record costs what it says and nothing behind it. A file that is no journal, or that cannot be read, ends the start of
  Windows: with half of its registry it would go on from old settings. Files of the first version are read and written anew.
- Changes go into memory, and a kernel worker writes them a few milliseconds later, in order, so nobody waits for the disk while
  the registry is locked. `NtFlushKey` waits until they are on the disk, and says so when that fails. After an error the worker
  tries again, and when changes were lost it writes the whole state. It does that, too, when most of the file is void.
- What a key means is found out once: a key object keeps its place in the hive, until some key or hive goes away
  (`gb_cm_generation`). Lists are made once for each change of them: the subkeys sorted as Windows has them, and the values in
  the order in which they were made. A changed value keeps its place, so programs can change values while they go through them.
- Subkeys in a hive file are sorted by name, so a key is found, or found missing, by halving its list. Only where a list is damaged is
  every entry looked at.
- A handle can do what it was opened for, call by call as on Windows 11 (`registry_files` has the table). Writing the value that
  is there already changes nothing: the key keeps its time and nobody is told. Deleting a deleted key is a success.
- `NtNotifyChangeKey`: the first request on a key object says for good of which changes it wants to hear. A change while nobody
  waits is remembered, and the next request ends at once. A change looks only at the objects of the key and of those above it.
  Not done: the second key of `NtNotifyChangeMultipleKeys`.
- Names of values can have 16,383 characters, a value 16 MB, and a key's whole path 1,959 characters.
- Users' hives and others that are loaded later (`NtLoadKey`): the real profile service loads
  them at logon. Until they are unloaded, their changes are in a log next to the file
  (`NTUSER.DAT.gblog`). Unloading writes a complete new version beside the file
  (`NTUSER.DAT.gbnew`), then puts it in place and removes both. When the machine stops in
  between, the next load finishes the work. A hive with open keys is unloaded only by force.
  Hives of the read-only Windows image have no log: their changes stay in the journal.
- App hives (`RegLoadAppKey`): a file mounted under `\REGISTRY\A` for as long as somebody has
  a key of it open. Nobody opens it by name, a second load of the file returns the same key,
  and a missing file becomes a new hive. Its changes are not journaled; they go into the file
  when the last handle is closed.
- `NtSaveKeyEx` writes a key as a hive file, version 1.3 or 1.5 (`cm_hive_write.c`). The test
  `registry_files` leaves its files behind, and real Windows can load them: Windows checks more
  than our reader does, for example that every segment of a big value has its full size.
- Every key has a security descriptor: its own, from the hive or from `NtSetSecurityObject`, or,
  for keys from before this was kept, that of the next key above. A new key takes the
  inheritable entries of its parent and the owner and group of its creator; CREATOR OWNER entries
  become entries for that owner. All keys of an app hive have the security of its root and nobody
  changes it. Descriptors are journaled, logged and saved like values. `registry_files` compares
  them with those of Windows 11. They are not enforced yet: opening a key is not checked against
  them.

### Transactions

A transaction (`nt_tm.c`) bundles changes to the registry: nobody else sees them before the commit, and
all of them take effect or none. Windows' package manager, the search service and the task scheduler rely
on it. The rules are measured on Windows 11, and `samples/transactions` checks them.

- There are full transactions (`NtCreateTransaction`: an id, a time limit, a description, and an end to wait
  for) and light ones for the registry only (`NtCreateRegistryTransaction`). Keys work the same in both.
- What a transaction changes is in a layer of its own above the registry's changes (`cm_overlay.c`). A key
  handle that was opened in a transaction finds keys there first, and so do handles opened below it. The rest
  is what everybody sees, at that moment. The layer also keeps the changes in order; the commit repeats them.
- Conflicts are per key. A change made outside takes place and ends each transaction that has changed the same
  key (its values, its security, or by deleting it). A transaction that wants to change a key another one has
  changed is refused. New subkeys are in nobody's way, but the same one can only be created once.
- A transaction also ends when its last handle is closed or its time is over. Handles to its keys are dead
  after the end.
- A commit is one record in the journal or in the log of a hive. When the machine stops while it is written,
  none of the changes counts, and the rest of the record is cut off at the next start.
- Unloading a hive ends the transactions that changed it.
- Not done: files take no part in transactions, and there are no transaction managers, resource managers and
  enlistments, with which programs would take part themselves.

### K2: the dispatcher

- `nt_ke.c` implements the NT kernel dispatcher: wait blocks linked directly onto each
  object's `DISPATCHER_HEADER.WaitListHead`, serialized under one leaf dispatcher spinlock
  for atomic `WaitAll`, with real Linux sleeping (`schedule()` / `schedule_hrtimeout_range`)
  and `sched_process_exit` tracepoint hooks in `nt_ps.c` that signal exiting processes/threads
  and abandon owned mutants (`STATUS_ABANDONED_WAIT_0`). All Ring-0 `Ke*` dispatcher exports
  in `nt_exports.c` delegate to it.
- `nt_ke_obj.c` registers real Object Manager types (`Event`, `Mutant`, `Semaphore`, `Timer`
  backed by Linux `hrtimer`) and exposes their NT system services (`NtCreate*/NtOpen*/NtQuery*`,
  `NtSet/Reset/Clear/PulseEvent`, `NtReleaseMutant`, `NtReleaseSemaphore`, `NtSet/CancelTimer`,
  `NtWaitForSingleObject`, `NtWaitForMultipleObjects`, `NtSignalAndWaitForSingleObject`,
  `NtDelayExecution`), alongside `NtQueryObject` (`Basic`, `Name`, `Type`) in `nt_ob.c`.
- Keyed events and debug objects are in `nt_small_svc.c`, with the services that have little behind them: the resolution of timers,
  `NtSetThreadExecutionState`, debug filters, locked memory, audits. `samples/small_services` has the answers of Windows 11. Not
  done: debugging a program (a debug object never gets an event), and the piece with all languages of the registry that
  `NtGetMUIRegistryInfo` gives; `ntdll.dll` reads the registry itself then.
- User APCs: `nt_ke.c` owns each thread's queue (`NtQueueApcThread[Ex[2]]`, `NtTestAlert`, timer
  APCs, file completion routines), for threads of any process. A queued APC ends alertable waits,
  delays, completion port waits and win32k message waits with `STATUS_USER_APC`, before a ready
  object or packet is looked at. Every call reports whether an APC is due; `gbexec` then takes it
  (`GLASSBONE_IOC_USER_APC`) and enters the real `ntdll!KiUserApcDispatcher` (`user_apc.rs`), which
  continues through `NtContinueEx` and so runs the next one. Special user APCs run at the next
  return to user mode. `QUEUE_USER_APC_CALLBACK_DATA_CONTEXT` is refused.
- Alerts by thread id (`NtWaitForAlertByThreadId`, `NtAlertThreadByThreadId[Ex]`,
  `NtAlertMultipleThreadByThreadId`): every lock, condition variable and address wait of `ntdll`
  sleeps on them. Each thread remembers one alert and is woken alone, without a common lock:
  hundreds of pool threads of one service may wait at the same time.

### K3: processes and threads

- `nt_ps.c` registers real Object Manager types `Process` (`PsProcessType`) and `Thread`
  (`PsThreadType`) with standard `PROCESS_GENERIC_MAPPING` / `THREAD_GENERIC_MAPPING` and
  exports them directly to Ring-0 drivers (`nt_exports.c`). The layout-exact `_EPROCESS` and
  `_ETHREAD` structures now carry a matching 0x30-byte `_OBJECT_HEADER` and participate
  natively in `nt_ob.c` handle tables (`NtClose`, `NtDuplicateObject`, `NtQueryObject`),
  `nt_ke_obj.c` waits (`NtWaitForSingleObject` / `NtWaitForMultipleObjects` woken on exit by
  the `sched_process_exit` tracepoint), and `nt_se.c` token operations (`NtOpenProcessToken`,
  `NtOpenThreadToken`, `NtSetInformationProcess(ProcessAccessToken)`,
  `NtSetInformationThread(ThreadImpersonationToken)`).
- `nt_ps_svc.c` implements the NT process & thread system services directly against kernel
  `_EPROCESS` / `_ETHREAD` objects: `NtOpenProcess`, `NtOpenThread`, `NtTerminateProcess`
  (cross-process termination with 32-bit `ExitStatus` propagation), `NtQueryInformationProcess`
  (`Basic`, `Times`, `DebugPort`, `HandleCount`, `Session`, `Wow64`, `ImageFileName`,
  `ImageFileNameWin32`, `DebugObjectHandle`, `DebugFlags`, `Cookie`, `Protection`,
  `Subsystem`), `NtSetInformationProcess` (`ProcessAccessToken`), `NtQueryInformationThread`
  (`Basic`, `Times`, `Win32StartAddress`, `IsIoPending`, `IsTerminated`,
  `ThreadNameInformation`), `NtSetInformationThread` (`Priority`, `BasePriority`,
  `ImpersonationToken`, `Win32StartAddress`, `IdealProcessor`, `HideFromDebugger`,
  `ThreadNameInformation`), `NtGetNextProcess`, `NtGetNextThread`, `NtReadVirtualMemory`, and
  `NtWriteVirtualMemory` (backed by `access_process_vm` with handle access-mask enforcement).

A process object belongs to one program: after another `exec()` it is worth nothing, whoever has a handle. But the process that
creates another one opens it before that has run its program. It knows that `exec()` is through when a pipe closes, and Linux
counts the `exec()` only after that. So the object goes along with the program until a thread has become one of Windows. Without
that rule a parent on a fast computer sometimes got "access denied" for its own child, and one start in fifty failed.

#### Kinds of information about processes and threads

`nt_ps_svc.c` has the usual kinds, `nt_info_classes.c` all others that Windows 11 knows. Each one has the answer that
was measured there, also when that is a refusal (`samples/info_classes`, 357 lines). None says "success" without doing
anything: a loader that did so hid that a freed TLS slot kept its value in other threads.

- What a program sets is kept and can be asked for. Affinities are real: the Linux thread gets them, and a new thread
  gets those of its process.
- `ThreadZeroTlsCell` clears the slot in every thread of the program, also of a 32-bit one.
- Only kept, without effect: priorities of input and output and of memory pages, power throttling, and boosts.

#### Pausing threads

`NtSuspendThread`, the registers of other threads and `NtTerminateThread` for another thread are one mechanism
(`nt_pause.c`). A thread has to stand still in its own code, never in the loader, where it may hold a lock.

- `gbexec` does all its work for a Windows thread in signal handlers, and these block `GB_PAUSE_SIGNAL`. Linux delivers
  the signal at the moment the thread is back in Windows code. All registers are in the signal frame then. The handler
  waits in the kernel, and sigreturn loads what others have changed in the frame meanwhile.
- A thread that waits in a system call counts as paused: it cannot get back to its code before the signal. Its registers
  are in the frame of the system call. New ones are kept until it comes by, because its wait may end at any moment.
- The display driver of the loader is called without a system call. A thread that is in there stops when it comes out.
- A thread that somebody ends stops the same way and then ends itself. Its wait in a system service or a window call is
  cut short.
- A thread that is created suspended waits in the kernel, whoever created it. The CONTEXT with which it will begin is in
  its memory (`GB_HANDLE_OP_FIRST_CONTEXT`), and `NtSetContextThread` changes it there.
- `ThreadWow64Context` of a thread in 32-bit code comes from the signal frame, too (`nt_context32.c`). In 64-bit code
  `wow64cpu.dll` has saved the 32-bit registers itself, and the kernel reads and writes that area, also of the calling
  thread and of one that has not started. Windows copies the parts that are asked for without a look at the values. A
  32-bit program that handles an exception needs this for its own thread.
- `samples/thread_pause` plays the part of the loader and tests all this. Under load a pause with a look at the registers
  takes 17 us, on Windows 11 14 us. Not done: hardware breakpoints in the debug registers.

#### Protected processes

A process carries the `PS_PROTECTION` byte that Windows gives it: what its creator asks for
(`PsAttributeProtectionLevel`), or the level from the kernel's own list (smss, csrss, wininit,
services and a few more). The service manager asks for the level in `LaunchProtected`. The License
Service, for example, ends at once when it is not protected.

- `gb_ps_check_protection` holds the access rules of Windows 11: who may open whom, and which
  rights nobody below gets. They apply to opening processes and threads, to walking over them and
  to handles that are passed on. The process that started a protected one may still end it.
- `gbexec` finds the level when it starts a program, the kernel keeps it and hands it to the
  child. The kernel writes it into the PEB as well (`nt_peb.c`), with two more things that libraries look up there instead of asking for
  the token: whether the program is part of a package and whether it is an app in a container. Another bit says that it is in a job, and
  comes when that happens. COM leaves the identity of an app out of its answers when its PEB does not tell, and nobody can reach the
  app then (`samples/ps_child`).
- The creator gets the handles of a new process from `GB_HANDLE_OP_FINISH_CHILD`. Whoever asks for as many rights as
  possible gets what the protection leaves, and may always end the child (`0x103901` and `0x101c03` for `sppsvc.exe`
  under `services.exe`). Rights that are asked for by name and that the protection takes make the creation fail. Before
  this call the child is open to its creator, because the creator's loader completes it. Windows does that in the kernel.
- The token of a protected process carries the matching trust level (`S-1-19-512-4096` for a light
  Windows process). `ntdll` refuses to write a trust label into a descriptor without it.
- Not checked yet: the image's signature. Windows gives a level only to images signed for it. We
  give it only to programs inside the Windows installation.
- Linux is outside of this. Its root user can read every process.
- `samples/ps_child` tests the rules.

#### A parent that is not the creator

`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` names the process that a new one belongs to (`nt_child.c`). Appinfo starts programs
with more rights that way, for the program that asked. Token, handles, jobs, priority class and error mode come from the
parent then; environment, parameters and standard handles from the creator, whom csrss still asks for
(`ProcessConsoleHostProcess`). win32k looks at the parent, too: a new window may only come to the front if the parent of
its program had that right. Without this Task Manager and the question of UAC opened behind other windows. Not done: the
processor mask, which no process has yet.

#### A thread that cannot have windows

win32k refuses new window threads while the user signs out (`STATUS_DLL_INIT_FAILED_LOGOFF`). A window call has no status to say so:
one answers with a handle, another with a number. For this win32k has one byte for each of its calls, right behind the table of its
services: 0 and -1 are the answer, 1 stands for `STATUS_INVALID_SYSTEM_SERVICE`. `gb_w32_refusal` looks there. `gdi32.dll` then does
not load, and a program that is started during the sign-out ends before its own code runs. With the status as an answer such programs
went on with a window class and an atom that do not exist, crashed, and held the sign-out up with an error message.

#### Shell programs

Only a shell program may put windows into the bands above normal windows, where the taskbar and
the Start menu live. win32k decides that: the program needs an `.imrsiv` section, at least medium
integrity, and the kernel must say that it is signed as a part of Windows (flag 2 of the process
callout, `PsConvertToGuiThread` in Windows).

- `gb_w32_is_windows_program` gives the flag. Like above, it does not check the signature yet: a
  program inside the Windows installation counts.

#### Jobs

Windows runs every app from a package in a job of its own, and stops the app by freezing the job.
`nt_ps.c` has the membership, `nt_job.c` the information classes beyond the limits. Lengths,
statuses and defaults were measured on Windows 11; `samples/job_services` tests them.

- A frozen program stands still through the signals of Linux job control (`SIGSTOP`, `SIGCONT`). A
  program can neither catch nor see them, its suspend counts stay as they are, and ending it works.
  With nested jobs it runs only when none of them is frozen.
- Usage is what Linux counts for the members. What a member used between the last question and its
  end is not in the sum.
- Kept without an effect, because Linux decides these things: background mode, virtual timers, I/O
  and priority limits, energy tracking, and the request to swap a frozen job out.
- A job counts the messages it sends to its completion port. The thread pool of ntdll takes the port away,
  asks for the number and frees its memory after as many messages. While the answer was always 0, the
  service host of DCOM crashed some minutes after it had begun to watch background tasks.
- Not done yet: the counters behind the wake channel stay 0, so nothing wakes a frozen app by
  itself. A socket call that waits while its program is frozen ends with `STATUS_CANCELLED`.

#### Application compatibility cache

`NtApphelpCacheControl` goes to the original `ahcache.sys`, as on Windows: `nt_ahc.c` opens
`\Device\ahcache` and sends the caller's request on. `gbctl boot --drivers` starts the driver. It looks
programs up in the compatibility database and maps the table of quirks into a process. No app from a
package starts without that table.

- The driver reads and writes the program's memory itself (`METHOD_NEITHER`). Such a request runs
  with access to that memory, and a wrong pointer ends in the driver's exception handler.
- Drivers find a file's volume in its File object (`nt_volume.c`) and its full name through
  `IoQueryFileDosDeviceName`. Notifications about loaded images carry the File object as well.
- Not done: the question for a hardware id (class 9) is refused.

#### Package identity for drivers

Whoever starts an app writes its package into the security attributes of the app's token. Drivers read it
from there through `RtlQueryPackageIdentity`, `RtlQueryPackageClaims`, `PsQueryProcessAttributesByToken`
and `SeSecurityAttributePresent` (`nt_package.c`). win32k asks before it creates an app's window: only
apps from a package get a `CoreWindow` in the window bands of the shell.

- `WIN://SYSAPPID` holds the package's full name, the app's id and the id of a dynamic start.
- `WIN://PKG` is one number: flags, and where the package comes from.
- A token without `WIN://SYSAPPID` belongs to no package (`STATUS_NOT_FOUND`).

### K4: security and tokens

- `nt_se.c` registers the Object Manager `Token` type (`SeTokenObjectType`) with standard
  `TOKEN_GENERIC_MAPPING` and full NT token state (user/owner/primary group/integrity SIDs,
  group and privilege arrays, default DACL, logon session `AuthenticationId`, session id,
  elevation/restriction flags, token source, and per-token `rw_semaphore` locking).
- **Programs that Linux starts** (`gb_se_join_user`): on Windows a program that somebody starts is a child of the desktop.
  For one that comes from Linux the first process of the signed-in user takes that place: the program gets a copy of its
  token, its session and its environment. That is for root and for the one user of Linux that the module parameter
  `owner` names (`gbctl start --user`); everybody can open the device, and any other user gets a token without rights.
  Its programs run as that user of Linux. The services of Windows are root's, and with `CAP_SYS_PTRACE` they can open the memory and
  the threads of these programs, as `csrss.exe` has to for each one that starts. The other way round Linux' rules hold, whatever a
  handle allows (`gb_ps_validate_user_target`).
  `gbexec` waits until somebody is signed in: a program on the desktop before that keeps the sign-in from making it.
  To Linux, drive C: belongs to who started the kernel (`gb_on_drive_of`), and on Z: a program is the user of Linux that
  started it. What Windows itself starts runs as root in Linux so far, with everything that follows from that: the owner
  should be somebody who may use `sudo`.
- `nt_ps.c` stores each process's referenced primary token (inherited across child process
  creation) and each thread's referenced impersonation token, level, and flags, releasing
  references cleanly on exit and module unload.
- Ring-0 `PsReferencePrimaryToken`, `PsDereferencePrimaryToken`, `PsReferenceImpersonationToken`,
  `PsDereferenceImpersonationToken`, `PsRevertToSelf`, `PsRevertThreadToSelf`,
  `SeCaptureSubjectContext[Ex]`, `SeReleaseSubjectContext`, `SeSinglePrivilegeCheck`,
  `SePrivilegeCheck`, `SeQueryAuthenticationIdToken`, `SeQueryInformationToken`,
  `SeTokenIsAdmin`, `SeTokenType`, and `SeAccessCheck` delegate directly to `nt_se.c`.
- System services in `nt_se.c` implement `NtOpenProcessToken[Ex]`, `NtOpenThreadToken[Ex]`
  (returning `STATUS_NO_TOKEN` when not impersonating), pseudo token handles (`-4`/`-5`/`-6`),
  `NtCreateToken[Ex]`, `NtDuplicateToken`, `NtFilterToken`, `NtQueryInformationToken` (matching
  Windows 11 26100 `_TOKEN_INFORMATION_CLASS`), `NtSetInformationToken`,
  `NtAdjustPrivilegesToken`, `NtAdjustGroupsToken`, `NtPrivilegeCheck`, `NtCompareTokens`,
  `NtAccessCheck`, `NtAccessCheckByType`, `NtAccessCheckAndAuditAlarm`,
  `NtAccessCheckByTypeAndAuditAlarm` (real self-relative/absolute `SECURITY_DESCRIPTOR` and
  ALLOW/DENY DACL evaluation with owner rights, `GENERIC_MAPPING`, and `MAXIMUM_ALLOWED`),
  `NtPrivilegedServiceAuditAlarm`, `NtQuerySecurityAttributesToken`,
  `NtSetInformationThread(ThreadImpersonationToken)`, and
  `NtSetInformationProcess(ProcessAccessToken)`.
- Tokens keep security attributes (`nt_se_attr.c`): named numbers, strings, SIDs or bytes. The
  service manager marks the tokens of per-user services with one, packages put their identity
  there. Changing them needs `SeTcbPrivilege`; a change happens completely or not at all. Copies of
  a token share the list. A new process gets the inheritable ones and its own `TSA://ProcUnique`.
  Conditional ACEs find them as local attributes, and after them the only attribute of the system
  itself, `WIN://ISMULTISESSIONSKU`. `samples/se_services` checks the answers as measured on
  Windows.

#### Security for drivers

A driver's descriptors are in kernel memory. `ObGetObjectSecurity`, `ObSetSecurityObjectByPointer`, `ZwSetSecurityObject`,
`SeAssignSecurity`, `ObAssignSecurity` and their relatives work on the same descriptors as the calls of programs. win32k
makes those of window stations and desktops with them: a new desktop inherits from its window station.
`SeAccessCheckFromState` takes a description of a token instead of the token, as `NETIO.SYS` keeps it with a filter.

#### The security of tokens

A token is an object with a security descriptor of its own (`gb_se_secure_token`, `samples/token_security`):

- One that a program makes or copies gets the descriptor in the caller's attributes, else the default list of the
  *caller*. The token of a new process gets the default list of the *token itself*, so a service that runs as another
  user can open its own token. Without a list of its own, administrators may always look at the token.
- Opening the token of a process or thread is checked against that list, and so is a duplicate handle with more rights.
- A thread that acts for a client gets a new copy each time it opens the client's token. Its own user, the client,
  administrators and the system may do everything with it, and so may the package of a client in an app container: the
  print dialog opens such a copy while it acts for the app (`samples/pipe_services`).
- The access list of a program may have unused room behind its last entry. New entries go right behind the last one.

#### Audits

Services write audits about the clients they act for. Whether they may (`SeAuditPrivilege`) is asked of the *process*,
never of the client (`gb_se_may_audit`). That holds for the calls that check and log in one, too, and these work only
while the thread acts for somebody (`STATUS_NO_IMPERSONATION_TOKEN`). When the client was asked, the print spooler
refused every printer to ordinary users. The log itself is not kept. `samples/privileged_calls`, `samples/se_services`.

`NtQuerySecurityObject` and `NtSetSecurityObject` need the rights on the handle: READ_CONTROL to read, WRITE_DAC and
WRITE_OWNER to change, ACCESS_SYSTEM_SECURITY for the audit list.

### K6: WNF, I/O completion, worker factories, and ALPC

- **K6a — Windows Notification Facility (`nt_wnf.c`):** System-, session-, and process-scoped
  state store with monotonic `ChangeStamp` and optional CAS (`MatchingChangeStamp`),
  cross-process subscriptions, process notification event registration
  (`NtSetWnfProcessNotificationEvent` accepting K2 kernel `Event` handles), and
  `NtGetCompleteWnfStateSubscription` writing the exact 48-byte Windows 11 26100
  `_WNF_DELIVERY_DESCRIPTOR` with inline payload at `StateDataOffset = 0x30` and the fired
  event mask (`WNF_STATE_DATA_CHANGED`).
- **K6b — I/O completion, wait completion packets, and worker factories (`nt_iocp.c`):**
  Registers real Object Manager types `IoCompletion`, `WaitCompletionPacket`, and
  `TpWorkerFactory`. `WaitCompletionPacket` embeds an IRQ-safe inline wait block directly in
  `nt_ke.c` (`gb_iocp_on_object_signaled` + `gb_ke_try_consume`) so any kernel Event, Timer,
  Process, Thread, Mutant, or Semaphore signal posts directly to the target `IoCompletion`
  port. `TpWorkerFactory` coordinates thread-pool queues, `MinThreads` / `MaxThreads`, and
  `NtWaitForWorkViaWorkerFactory` (including deferred ALPC sends). A packet wakes one thread, the one that began to
  wait last, as in Windows. One that leaves without taking anything wakes the next if there is still
  a packet. When every packet woke all threads of a port, that was most of the time of a start.
- **K6c — Advanced Local Procedure Call (`nt_alpc.c`):** Registers the real Object Manager
  `ALPC Port` type and implements all 23 `NtAlpc*` system services directly in kernel memory
  with zero Unix domain sockets (`/tmp/gb_alpc` is no longer created): named connection ports,
  client/server communication ports, connection handshakes, synchronous requests, asynchronous
  requests/replies, datagrams, direct completion posting to K6b kernel `IoCompletion` ports,
  shmem-backed port sections and section views (`shmem_file_setup` + `vm_mmap`/`vm_munmap`
  with page-aligned sub-page view offsets), real Ring-0 sender token impersonation
  (`NtAlpcImpersonateClientOfPort`), `NtAlpcOpenSenderProcess`, `NtAlpcOpenSenderThread`,
  `NtAlpcQueryInformationMessage` (sender user SID), and the built-in kernel Security
  Reference Monitor (`\SeRmCommandPort` <-> `\SeLsaCommandPort`) and Power Manager
  (`\PowerPort`) ports.
  Every message a port gets has a number and one completion packet, and `AlpcBasicInformation`
  tells the port's last number. `rpcrt4` frees a port's memory after that many completions, so
  the two must never differ: not for disconnects, closes, refused connections or canceled
  requests (`samples/alpc_counts` compares all of them with Windows 11). The number is final when
  a disconnect returns: what the other end does at the same moment is counted before that, or never.
  The service host of DCOM crashed otherwise.
  A sender finds the message id and callback id of its message in the context attribute it
  sent, before the receiver can see the message and before a synchronous call waits.
  `rpcrt4` sleeps until they are there before it cancels a call: without them a canceled
  COM call never returns.
  Named ports are objects of the namespace. An app from a package needs that: `CreateProcess`
  gives it an `RPC Control` directory of its own with the system's directory in its shadow, and
  `rpcrt4` looks for every service there (`samples/alpc_names`).
  `NtAlpcSetInformation` answers every class as Windows 11 does, but for one: completion lists
  (class 6) are refused. With them a busy `rpcrt4` server reads its messages from shared memory.
  It goes on without them when it hears that they do not exist. An empty "success" made the
  server wait at a list that nobody fills, and all its clients with it.
  The port calls from before ALPC (`NtCreatePort`, `NtAcceptConnectPort`, `NtReplyPort`, ...) are the same ports with other manners:
  the call says what a message is, not its header, and a receiver gets the bare type without the flags of ALPC. The link tracking
  service compares the whole type, so it never saw the connection that should end its worker, and hung whenever it was stopped.
  `samples/old_ports` compares them with Windows 11. Not done: sections that go along with an accepted connection, and
  `NtReplyWaitReplyPort`.
  Memory that goes along with a message belongs to the port at which it was received. It stays when the connection ends, until
  the process takes it away or closes that port, and while the process has the message, taking it away only marks it.
  `csrss.exe` depends on that: every program shares memory with it, and it takes that away some time after the program has ended.
  Glassbone once let it go with the connection. Then the next program could get the same address, `csrss.exe` took away the wrong
  memory, and one program in a hundred did not start on a busy computer (`samples/port_views`, compared with Windows 11).
  A kernel callback of a port (class 9) runs in the process that sent the message, as in Windows:
  win32k finds the input thread of the DWM by the session of that process.
  Not done: completion lists, and a port does not check who may connect to it.

### The network

`\Device\Nsi` tells programs about cards, addresses and routes: `iphlpapi` and the services that watch
the network ask it. `nt_nsi.c` makes its tables from what Linux tells over netlink (`nt_netinfo.c`), at
the moment of the question. The layouts and the refusals are measured on Windows 11;
`samples/network_info` compares the tables with Linux.

- The key of a card is made of its type and its Linux number. The loopback card has number 0, as on Windows.
- Settings that Linux does not have are those of a new installation of Windows.
- The best way to an address (table 0 of the ip modules, behind `GetBestInterfaceEx` and `GetBestRoute2`)
  comes from Linux itself: netlink is asked where a packet would go. The DNS client strikes out every name
  server to which this finds no way.
- Name servers are no matter of the kernel. `gbctl boot` (and `gbctl network`, when they change) writes those
  of `/etc/resolv.conf` into the registry, as an administrator would do it for each card with a way out.
- Linux does not tell the speed of a card here: every Ethernet card has 1 Gbit/s.
- Programs wait for a change of a table, as on Windows; netlink tells when to wake them.
- A program that wants to hear about every change registers with the service `nsi`, and only this service
  may register with the device. For each entry that came, went or changed, the kernel calls the service, which
  tells the programs. What changed comes from comparing the network with how it was the last time; counters
  and lifetimes that run down are no change. `samples/network_changes` plays the service.
- An echo request, as `ping` makes it, is an entry that a program adds to table 4 of an ip module (`nt_icmp.c`). The
  kernel sends it with a raw socket of its own and puts the data that comes back into the program's buffer. All the
  rest, or the error of a router, is a change of that entry, which the service `nsi` passes on. Options of IPv4
  packets (`ping -r`) are not done.
- These calls are local RPC (`nt_lrpc.c`, on Windows `msrpc.sys`): the kernel asks the endpoint mapper for
  the port of an interface, connects, binds, and sends its parameters in NDR. The layouts are measured
  between `rpcrt4` and `rpcrt4` on Windows 11. Parameters and answers have to fit into one message.
- The tables of TCP connections and UDP ports have the sockets of Windows programs (`gb_afd_snapshot`), with the
  program that made them. Programs look up there who connects to them. Sockets of Linux are not in them.
- The neighbours (`GetIpNetTable2`) and what went through each card are those of Linux. `ResolveIpNetEntry2` makes Linux
  ask the network for the neighbour and waits for its answer, five seconds at most. `samples/network_neighbours` compares
  this with Windows 11.
- Services keep a few things with a card, for example whether its network is a public one and whether the internet can be
  reached through it. The kernel remembers them until it is unloaded. Administrators, LocalService and NetworkService may
  write them. What belongs to Linux, such as the metric or the MTU, cannot be changed from here and is refused.
- Each card is a device of the class "Net" as well (`nt_netcard.c`). The original service `NetSetupSvc` finds and installs it as on
  Windows: it gives the card a name ("Ethernet") and the number in its LUID, and the tables take both from its notes below
  `Control\NetworkSetup2`. A user may change the name. A card is the same one as long as Linux gives it the same name. The first
  program that asks for network adapters starts the service; until then the card has its Linux name.
- Above each card is an entry for the scheduler of its packets, which Linux has as well. On Windows something is always there,
  and `netprofm` finds a card only when there is: without it Settings says "Not connected".
- The table of ports that programs have, with those that are bound and not connected (state 100).
- `Wcmsvc` (connections) and `iphlpsvc` (IP helper) run with this.
- A program can reserve ports and gets a number for them (`nt_afd_ports.c`). Only a socket that shows this number can be
  bound to them. Programs of Linux know nothing of it: if one of them has the port already it cannot be reserved, but
  nothing keeps them away afterwards.
- Drivers ask for the same tables through `NETIO.SYS`, which finds ours in its registrar (`nt_nsi_driver.c`). On Windows
  `tcpip.sys` has them.
- Not done: other changes to the network, multicast addresses, and paths (`GetIpPathTable`). A driver that wants to hear of
  changes is registered and never called, and the cards are missing where `NDIS.SYS` answers.

#### Sockets for drivers

Drivers with a server or a client in the kernel use Winsock Kernel (WSK), a documented interface (`wsk.h`). On Windows
`afd.sys` offers it; here `nt_wsk.c` does, with sockets of Linux. So a web server on `http.sys` can be
reached like any other of this computer.

- A driver finds the interface through the registrar of the real `NETIO.SYS`. This one takes it only from a module whose
  name is `afd.sys`, so the list of loaded modules has our own code for sockets under this name.
- Each socket has two workers, one for each direction of the data. They do everything that may take time, and the incoming
  one calls the driver's event functions one after the other. The driver's calls only leave their request in a queue, so they
  work at every level.
- A driver may wait where it hears of the end of a request. The client for shares asks for its own address when a connection
  stands, and waits for the answer right there. So whatever Linux knows at once (addresses, options, binding) is answered in
  the call itself.
- Names of computers (`WskGetAddressInfo`, `nt_wsk_names.c`) come from Linux, by the way its own network file systems have: the
  module `dns_resolver` asks a program of the package keyutils. So our module needs that one, and `insmod` does not load it by
  itself. An address as text needs nobody.
- Settings for IPsec are taken and refused where a driver insists on them: there is no IPsec here.
- Events for new connections, received data, and the end of a connection, the inspection of a connection before it is
  taken, and the requests that ask for these things instead.
- Received data is lent to the driver, which may keep it for a while (`STATUS_PENDING`, `WskRelease`). After 1 MB of it
  the socket waits.
- `samples/kernel_sockets` has a driver with two servers and a client, and talks to it with sockets of Linux.
- Not done: datagrams, the name of an address, who may connect to a socket (security descriptors), news about the list of
  transports, and TDI. A driver that waits for received data where it hears that a connection stands would wait forever.

#### Network shares

`\\server\share` works with Windows' own drivers: `mup.sys` finds out who knows a server, `rdbss.sys` has what all file systems of
the network have in common, and `mrxsmb.sys` with `mrxsmb20.sys` speaks SMB 2 and 3. The service `LanmanWorkstation` starts them,
except `mup.sys`, which `gbctl` loads with the first drivers. Glassbone has nothing that knows SMB. It only offers what these
drivers expect of the kernel: sockets, the cache, requests, locks.

- Explorer opens a share, `net use` gives it a letter, and programs start from there. `samples/kernel_sockets` tests the sockets;
  the rest was tried with Samba on the same computer.
- `\??\UNC` leads to MUP. A file system of the network tells the kernel its name (`FsRtlRegisterUncProvider`), and the kernel
  tells MUP by a request that is measured with the real one (`nt_unc.c`).
- Signing in needs `ksecdd.sys` with `ksecpkg.sys`: with the second one missing no server was good enough.
- Not done: the other direction. The server (`srvnet.sys`, `srv2.sys`) and DFS (`dfsc.sys`) lack 21 functions, so nobody can
  open a folder of this Windows from outside, and Explorer calls every folder shared. A server that does not exist gives
  "The specified network name is no longer available" where Windows says that it does not find the path.

#### The filter engine

The Base Filtering Engine (`BFE`), the service that the firewall, IPsec and others build on, needs Windows' own filter
engine in the kernel. It is in `NETIO.SYS`, and that is what runs here, with `NDIS.SYS`, on which it depends, and
`fwpkclnt.sys`. `gbctl` loads the three after the graphics drivers.

- `tcpip.sys` does not run, because the network is Linux'. `nt_wfp.c` has its four devices and hands the requests for the
  engine to the functions of the real drivers. There are no IPsec keys here and none can be added.
- `nt_net_exports.c` has the kernel functions that only these drivers need. NDIS never gets a network card, so what
  concerns cards says that it is not supported.
- Not done: asking the engine about connections. Filters are stored, but nothing is blocked. The triggers of VPN
  connections, and the numbers under which tcpip.sys knows tokens and connections.

### K7: sections, mapped views, and files

- **K7a — Sections and mapped views (`nt_section.c`):** Registers the real Object Manager
  `Section` type (`MmSectionObjectType`, exported directly to Ring-0 drivers alongside
  `LpcPortObjectType` -> `gb_alpc_port_type`) and implements anonymous, named pagefile-backed
  (over kernel shmem `shmem_file_setup` with automatic unlink when the last handle closes so
  leftover shared sections such as `rpcss`'s ROT hint table never leak across runs), and
  file-backed data sections (over real K7b kernel `File` handles). Exposes
  `NtCreateSection[Ex]` (what may be a program file is in `nt_image.c`: measured with the broken files of
  `samples/image_rules`; sections follow each other in memory without gaps, their places in the file are rounded down to
  512 bytes, and sizes need not be a multiple of the alignment), `NtOpenSection`, `NtMapViewOfSection[Ex]` (64KB allocation
  granularity via `vm_mmap`/`vm_munmap`, `PAGE_WRITECOPY` via `MAP_PRIVATE`),
  `NtUnmapViewOfSection[Ex]` (including `MEM_PRESERVE_PLACEHOLDER` and interior-address
  unmap; a view for a 32-bit program is below 4 GB, also that of a 64-bit program file), `NtQuerySection`, `NtExtendSection` (`vfs_truncate`), `NtAreMappedFilesTheSame`,
  and `NtQueryVirtualMemory` (`MemoryBasicInformation` and `MemoryRegionInformation`) for
  kernel-mapped views. `NtProtectVirtualMemory` applies the measured rules for every process:
  shared writing and executing need a view that was mapped with these rights, while
  `PAGE_WRITECOPY` works on any view and maps the pages again with `MAP_PRIVATE`, so a write
  never reaches the file (database engines keep their page cache this way). `gbexec` keeps
  only the guard page record that its fault handler needs. What the query calls one region is measured too
  (`samples/memory_regions`, and `samples/image_regions` for program files, which only a Windows program under `gbexec`
  can map): it goes on over all pages of the allocation that have the same rights, no matter in how many pieces Linux
  keeps them (start code of programs unlocks one region and then writes all over it). A page that is copied on write is
  `PAGE_WRITECOPY` until it is written and `PAGE_READWRITE` from then on, also after its protection was changed and
  changed back. With `PAGE_READWRITE` again, pages of a shared view that were not written belong to the section again.
  Missing: pages of a `SEC_RESERVE` section count as committed from the start. Connects directly into `NtAlpcCreatePortSection`
  (`gb_section_ref_file`), wires `MmCreateSection` / `MmMapViewInSystemSpace` /
  `MmMapViewInSessionSpace` / `MmUnmapViewInSystemSpace`, and cleans per-process view records
  in `gb_ps_teardown_handles`.
- **K7b — File objects and I/O (`nt_file.c`):** Registers the real Object Manager `File` type
  (`IoFileObjectType`) whose body starts with the layout-exact x64 `_FILE_OBJECT` (`0xD8`
  bytes) backed by Linux VFS `struct file *`. Where its files are is told below. Exposes `NtCreateFile`, `NtOpenFile`, `NtReadFile`,
  `NtWriteFile`, `NtCopyFileChunk`, `NtQueryInformationFile`, `NtSetInformationFile` (including `vfs_truncate`
  and K6b `FileCompletionInformation` IOCP posting), `NtFlushBuffersFile[Ex]`,
  `NtQueryDirectoryFile[Ex]`, `NtQueryAttributesFile`, `NtQueryFullAttributesFile`, and
  `NtDeleteFile`, `NtDeviceIoControlFile`, `NtFsControlFile`, `NtLockFile` and
  `NtUnlockFile` (`nt_lock.c`; reads and writes respect the locks), `NtReadFileScatter` and
  `NtWriteFileGather`, and delegates Ring-0 `ZwCreateFile`/`ZwReadFile`/`ZwWriteFile`/
  `ZwQueryInformationFile` to the same kernel objects. `NtCreatePagingFile` (`nt_pagefile.c`)
  makes the file and reports it, but Linux alone decides where pages go. A file or folder
  keeps its security descriptor in the extended attribute `user.glassbone.sd`, from its
  creation or from `NtSetSecurityObject`. Descriptors are not inherited from the folder above
  yet, and opening a file does not check them.
  Only a file that waits (`FILE_SYNCHRONOUS_IO_*`) has a position and makes one transfer after the other; those of the
  others go on side by side. What is written to the end of a file is added in one step, also when several programs do it.
  Opens of the same file respect each other's share mode, and a file that is deleted while others
  have it open stays until the last of them closes it (at once with POSIX semantics). What a mapped
  view forbids is not checked yet.
  DOS attributes and the time of creation are in `user.glassbone.attrs`, the other times in the file
  itself. A file without this has the archive attribute, a folder none. Nearly all files are like that, so a folder
  with a file that is not has a mark (`user.glassbone.unusual`, `nt_file_attrs.c`), and only its files are asked. Whatever
  makes a file different marks its folder first: attributes, reparse data, a move into another folder, a second name.
  `gbctl import-iso` stores the attributes of about 2,000 files of the image that have others the same way. An image that
  is there already gets them with `gbctl import-attributes`. Linux cannot set the time of the last change, so that one of
  `FileBasicInformation` is ignored.
  An open file has two names, as in Windows: `FileNameInformation` is its place on the volume, and
  the object's name has the volume's device in front of it. Both show the case of the disk.
  `GetFinalPathNameByHandle` needs them to fit together.
  The top folder of a volume is called `\`; the volume itself has no name on it and refuses the question.
  The number of a file is that of Linux. A folder on overlayfs has none that lasts, and a file with several names would get
  another one with its first change, so the number of a folder comes from its name, and as soon as a program makes, moves
  or changes one of these, it is kept with it (`user.glassbone.id`, `gb_file_number`).
  Names are UTF-8 on the disk (`nt_nls.c`). Half a surrogate pair, which Windows allows, is written like
  any other character, and bytes of a Linux file that are no UTF-8 are shown as U+DC80 to U+DCFF, so
  that every name comes back as it was; the few that would not are refused. Upper and lower case come
  from `l_intl.nls` of the installation, for files, registry keys and the `Rtl` functions alike.
  Wildcards follow `RtlIsNameInExpression`, and a folder is listed in the order of NTFS.
  What a program deletes with its last handle is remembered as the directory entry, not as a path: the
  handles of a program that ends are closed by a worker, for which paths can mean something else.
  Reparse points (`FSCTL_SET_REPARSE_POINT` and the others) are in `user.glassbone.reparse`: tag
  and data for whoever handles the tag, for example app execution aliases, which `CreateProcess`
  resolves when opening one is answered with `STATUS_IO_REPARSE_TAG_NOT_HANDLED`. Junctions and
  symbolic links are followed (`nt_lookup.c`, `nt_links.c`, `samples/file_links`). A link is one to a file or one to a
  folder; the request and what it leads to have to agree with that, and a file or folder that is made through a link is
  of its kind. Linux programs see an empty file or folder. Links of the Linux file system are followed by Linux and are
  none to Windows programs.
  Extended attributes (`NtSetEaFile`, `nt_file_ea.c`) are a list in `user.glassbone.ea`, in the form in which programs see
  it. Most file systems of Linux keep less than the 64 KB of NTFS. `samples/file_attributes` has all rules, measured.
- **Drives and names (`nt_lookup.c`).** Drive C: is the folder around the Windows folder that the kernel was started on,
  drive Z: is all of Linux as the program sees it. `gbctl boot` puts C: together with overlayfs of Linux, at
  `/run/glassbone/c`: the installation, which nothing ever changes, on top of it what programs change (`--changes`, by
  default `/var/lib/glassbone/changes`), and between them the files of Glassbone's display driver, which Windows loads
  like any other (`crates/glassbone-display`; their folder is made anew at each start, so the changes must not be tied to
  it: `index=off`). The kernel only sees the result. It once looked for each file in two places and copied on its own; the
  copies, the marks for deleted files and the listing of both folders were mistakes that Linux does not make.
  Drive letters are links in `\??` (`nt_dos_names.c`, `samples/dos_names`). That is no folder of its own: each sign-in has one,
  `\Sessions\0\DosDevices\<number>`, with `\GLOBAL??` behind it for the names that everybody has. C: and Z: are there; a letter
  that a user gives to a folder (`subst`) is only theirs. The drives of a process (`ProcessDeviceMap`) are what these folders say.
  A name is followed folder by folder, never as a path of Linux from the top. First the letters, `\SystemRoot` and other links
  of the object namespace are replaced, then each name is looked up in its folder. Names are case-insensitive: an index of
  the folder's names (`nt_dirindex.c`) knows how a name is spelled, and that there is none, which is what programs ask for
  most of the time. It is made once and follows the changes that Linux tells about (fsnotify). Only on file systems that others
  change too it holds as long as the times of the folder are the same.
  `samples/image_files` changes, deletes and moves files of the installation. Things of overlayfs that matter here:
  - Memory that maps a file belongs to the file underneath, `vma->vm_file` is not the one that was opened
    (`gb_sec_is_mapped`).
  - A change of a file with several names gives it a copy; the other names keep the old content. Windows' own servicing
    does not write into such files, it replaces them.
  - A program that mapped a file of the installation to read it does not see what others write to it afterwards.
  - It notes at each copy which file it was, by a handle of the file system below. Those of FUSE mean another file after
    the next mount. For an installation on FUSE (a shared folder of a virtual machine, NTFS by ntfs-3g) `gbctl` puts a
    read-only overlay in between, which has no handles.
- **Named pipes (`nt_pipe.c`)** are File objects of the kernel, so a program can hand them to a child or
  another process, and they work between programs of any session. What every call answers was measured
  on Windows 11 and is in `samples/pipe_services`; `samples/pipe_waits` has the waits when threads and
  processes come and go. A pipe is a name with instances; an instance has a server's end, a client's end
  and two queues. A queue holds data nobody has read or reads that wait. What does not fit the quota
  belongs to a write that waits, but it can be read like the rest. Things that are easy to get wrong:
  - A client gets the first instance that is free, whether or not somebody listens. An end that was
    opened neither for reading nor for writing only keeps the name: `rpcrt4` makes one of these first.
  - `NtFsControlFile` on an asynchronous handle answers `STATUS_PENDING` even when it is done; the outcome
    is in the status block. Only `FSCTL_PIPE_LISTEN`, reads and writes answer directly, and what is refused
    leaves the status block alone.
  - The completion port is the one the file has when the request *ends*.
  - A server can act as its client only after it has read something from it.
  - `LOCAL\` is a folder of its own for an app container and an ordinary name for all others. Names from
    `Services\Npfs\Aliases` lead to the pipe they stand for.
  - A pipe has one security descriptor for all its instances. A client that wants to write asks for the right to make instances
    as well (they are the same bit), and gets it whatever the descriptor says. Most services rely on that.
  - Not done: `FSCTL_PIPE_ASSIGN_EVENT`, and attributes that a server in the kernel sets.

  A thread that waits on a synchronous handle and gets a Linux signal leaves the kernel with
  `STATUS_KERNEL_APC`; its request stays, and the same call, made again, waits on (`gb_io_request_resumed`).
  Locks and `\Device\Nsi` wait in the same way. `/sys/module/glassbone/parameters/pipes` shows the pipes that
  have a client, what is unread and who waits.
- **Sockets (`nt_afd.c`)** are File objects of `\Device\Afd` around a socket of Linux, which programs never see
  as a descriptor. `ws2_32.dll` and `mswsock.dll` are the originals; the module answers their requests.
  `samples/socket_services` has about 400 of them with the answers of Windows 11, `samples/socket_waits` what
  threads, ports, cancelling and load add. A request is tried at once; what would block waits at the socket and
  is finished by a worker, whether or not the thread that asked is still there. Easy to get wrong:
  - Fields that a request does not use hold rubbish, so they must not be checked.
  - Polls (`select`, `WSAPoll`, and the event loops of many programs) can run over a file without a socket: any
    name below `\Device\Afd`, opened without extended attributes. A poll whose time is over ends with
    `STATUS_TIMEOUT`, one that must not wait with success and no sockets.
  - A connect over such a file belongs to the socket and to the file: closing or cancelling either ends it.
  - A port is taken while a program is bound to it, but not by accepted or old connections. `SO_REUSEADDR` of
    Linux means something else (`afd_bind_linux`).
  - UDP sockets hear that nobody listens at a port even without a fixed peer. That takes `IP_RECVERR`, and
    the copies that Linux keeps have to be thrown away.
  - Windows does not ask for which access a socket's handle was opened.
  - `winhttp.dll` asks which address of a name to try first (`nt_afd_sort.c`) and gives up when that fails.
    Addresses without a way go last, and the list is empty if there is no way to any of them.
  - Not done: changes of routes and addresses are never told (`SIO_ADDRESS_LIST_CHANGE`), raw sockets are not
    tested, `TransmitFile`, Bluetooth and Hyper-V sockets.
- **Requests of 32-bit programs (`nt_wow64.c`).** `wow64.dll` translates the arguments of a call, but not the
  structures that a device request points to: they come with pointers and handles of 4 bytes, and a driver has
  to know that (`IoIs32bitProcess`). Sockets and `\Device\Nsi` describe these structures by their fields.
  - The status block of a 32-bit program has 8 bytes. A call gets a 64-bit one from `wow64.dll`, on a stack that
    is gone when the request ends later, with the address of the program's own block in it. For handles that do
    not wait the kernel therefore writes the program's block itself, at the end of the call, too. `wow64.dll`
    copies its own only if somebody wrote it.
  - `\Device\Nsi` names the size of the 64-bit structure as used, even to a 32-bit program, and does not find the
    wait that such a program wants to cancel.
  - Event tracing (`NtTraceControl`): the structures are the same, but the program has two `ntdll.dll`. Each one has
    its own event and its own queue for notifications (`gb_etw_queue_of_caller`).
  - Messages of ports (`samples/alpc_attributes`): the receiver's buffer only gets the attributes that a message
    has. The 32-bit `rpcrt4.dll` asks for more of them than its buffer has room for. Whoever accepts a connection
    gets only 4 bytes of the handle: `wow64.dll` passes the program's own pointer on, and behind it `rpcrt4.dll`
    keeps the address object of the connection. A message with the 32-bit layout has 0x1000 in its type. Services
    without a layout flag (`NtAlpcImpersonateClientOfPort`, `NtAlpcQueryInformationMessage`) go by that.
  - Memory that the kernel maps into such a program has to be at a low address (`gb_wow64_map_flag`).
  - `samples/wow64_requests` has all of this with the answers of Windows 11 to a 32-bit program.
- What a program below the level "medium" creates gets a label with its level, or it could not write to its own pipe: files, pipes,
  and other objects that have a name, a given security or a type that needs one (folders, jobs). The pages of a browser run like
  this. Nobody below "low" may create a pipe. `samples/integrity_labels` compares this with Windows 11.
- One function decides who gets which rights to an object (`gb_se_decide` in `nt_se.c`), for programs, drivers and the kernel's own
  checks. `samples/access_rights` compares about 200 cases with Windows 11:
  - An app in a container gets the rights that both its user and the app itself have: its package, one of its capabilities or "all
    application packages" has to be on the list. Entries that deny something to the app do not count, and no list means no access.
    Its level counts as medium, so only labels above that keep it out.
  - A program below the level of an object never writes to it. Whether it may read and execute depends on the label.
  - A token with a second list of SIDs (`NtFilterToken`) needs both lists to agree, or only for writing if it was made that way. The
    owner's own rights count if the owner is on the second list.
  - A server that works for an app sees the app's rights in the copy of its token.
  - The token of an app keeps two privileges and has no group "all application packages". `CheckTokenMembershipEx` finds that out from
    the kind of the token, and gives a wrong answer when the group is there.
- Processes, threads, tokens and jobs always have an integrity label (`gb_se_usual_label`,
  `samples/se_services`). Browsers look for it and do not expect that there is none.
- A File object has an event that ends of requests set, so programs can wait for the handle itself.
- The null device is a File object, too (`samples/null_device`).
- `NtCreateFile` refuses rights, options, sharing and attributes that do not go together before it looks for the
  file (`samples/open_options`). A synchronous file needs the right to wait, for example.
  `FILE_CONTAINS_EXTENDED_CREATE_INFORMATION` puts a structure in place of the extended attributes, which then are
  in it. `CopyFile` says that way that it opens the source or the target of a copy. Without the structure the option
  is refused.
- A handle that does not wait has to say where it reads and writes, except for a pipe. One that may only append does
  that whatever it says (`samples/file_positions`).
- There are two volumes (`nt_volume.c`): C: is `\Device\HarddiskVolume1`, and Z:, the Linux file system, is
  `\Device\HarddiskVolume2`. Programs translate between letter, device and GUID through the mount manager
  (`nt_mountmgr.c`), for example the service that asks for administrator rights.
- What is asked about a volume (`nt_volume_info.c`, `samples/volume_info`) is answered as for NTFS on Windows 11, with the
  sizes of the Linux file system. It claims only what works here: hard links, reparse points, POSIX renames and access
  lists, but no streams, compression, quotas or transactions. The serial number comes from `/etc/machine-id`.
- Another name (`nt_rename.c`, `gb_file_rename_buf`, `samples/file_rename`) is a rename in Linux, so the file stays the
  same one, and all who have it open get the new name.
  - A folder keeps its name while anything in it is open, whatever that handle shares.
  - A file that is open is only replaced with POSIX semantics, and if everybody lets others delete it. A folder is only
    replaced that way, and has to be empty.
  - What is in the Windows image is copied first. The original stays visible, because the image is not changed.
- One more name for a file (`CreateHardLink`) is a hard link in Linux. It needs no rights to the file. What has the
  name already goes under the conditions of a rename. The setup program of Office makes thousands of them.
- Changes in folders (`nt_folder_watch.c`, `samples/folder_watch`): `NtNotifyChangeDirectoryFile` listens to Linux's
  fsnotify, so Explorer also sees what Linux programs do.
  - The first question of a handle decides the filter, whether folders below count, and how much is kept between two
    questions. More than that is answered with STATUS_NOTIFY_ENUM_DIR: look yourself.
  - A new name in the same folder is told as a pair in one answer, into another folder as removed and added.
  - Linux tells every write. A program hears of the first one, and of the rest when the file is closed.
  - One call of Windows can be several changes for Linux, or one that Windows does not have (the archive attribute, a file
    of the image that is copied to the drive). `gb_folder_meaning_begin` says what the thread's changes mean.
  - Not told: that the time of a folder changes because of what happens inside. NTFS tells that at some later time.
  - The thread pool waits for the handle of the folder with a wait completion packet, which works for all files.
- Console windows (`nt_condrv.c`, `samples/console_driver`): the driver only stands between programs and the
  console's server, which is the real `conhost.exe`. It has no idea of a screen or a keyboard.
  - A program that needs a console opens `\Server` and has the driver start `conhost.exe` with that handle
    (`gbexec` does the start, `nt_syscalls/console.rs`). It then connects through a `\Reference` to the server.
    Each `WriteConsole` is a message that the server reads, answers and completes.
  - `\Input` and `\Output` belong to no console. A request goes to the console of the program that makes it, so
    standard handles can be handed down.
  - The server's process is the one that hands over the event, not the one that made the file. csrss compares the
    two before it does anything about Ctrl+C.
  - The server waits for its next message at the file itself. Requests that are over at once do not signal it.
  - 32-bit programs describe their buffers as 64-bit programs do. The upper half of a size can be anything.
  - When the last reference and connection are gone, the server gets the messages that are left and then
    STATUS_PIPE_DISCONNECTED. That is how `conhost.exe` learns that it can go. Handles for input and output do not
    count, and nobody can connect to such a server again.
  - A new program gets a copy of its creator's console handle, and of the creator's standard handles if it does
    not inherit any (`child_handles` in `nt_syscalls/creation.rs`).
  - In a terminal of Linux the console is a pseudo console, as Windows Terminal and the SSH server make one
    (`crates/gbexec/src/terminal.rs`): the real `conhost.exe --headless` has the terminal as its input and output. Such
    a program finds 6 in `ConsoleFlags`; without that it does not take its standard handles from the console. A
    terminal is a serial port for Windows (`gb_file_host_device`). `kernelbase` closes the handle of a console device
    that the program is not connected to.
  - What somebody starts from Linux is started by the original `cmd.exe`, with the real `CreateProcess`. So a program gets its manifest
    and the question for more rights, and batch files and documents work. `GLASSBONE_DIRECT=1` starts the program itself, for a look at it.
- `NtCreateThreadEx` with another process (`nt_thread.c`): only a task of a process can give it another Linux
  thread. The one that starts the threads of worker factories does it, and the new thread waits in the kernel
  until its creator has a handle to it. csrss needs this for Ctrl+C, debuggers to break in.

- `\Device\DeviceApi\CMApi` (`nt_cmapi.c`) answers `cfgmgr32.dll`, and with it the Device Manager and all setup programs.
  - Devices are those of drivers and those that programs make with `SwDeviceCreate`. Both hang in one tree and have one status, which
    is set when a device gets its name (`nt_devnode.c`). It says whether a device can be switched off or unplugged, and whether the
    Device Manager leaves it out. The rules come from the devices of a Windows 11 computer.
  - The properties of a class of devices are values of its key in the registry, `Control\Class`, or lie below its key `Properties`.
  - `samples/file_services` walks through the tree and compares the answers with those of Windows 11.
  - Not done: changing the properties of classes; the built-in devices have no drivers of Windows.
- `\Device\DeviceApi\Dev\Query` (`nt_devquery.c`) answers `DevGetObjects`, `DevGetObjectProperties`
  and `DevCreateObjectQuery*` of `cfgmgr32.dll`. A request is about all objects of a type, one object
  or a list of objects. An object that exists is reported with every requested property, an empty one
  if it does not have it; one that does not exist is left out, and `cfgmgr32` makes "not found" of
  that. Requests always have 32-bit pointers, replies those of the program. `samples/device_query`
  has the exchange as measured on Windows 11.

- The stacks of threads (`crates/gbexec/src/stacks.rs`) are reserved memory with a committed top and guard pages
  below, with the sizes from the program's header or from the creator. The first touch of a guard page moves the
  guard down; above the lowest page the thread gets `STATUS_STACK_OVERFLOW`. .NET commits parts of its stacks
  itself and does not start without that. Measured on Windows 11 for 64 and 32 bit.
  - System calls and signals run on a stack of the loader. They ran on the program's, which may be nearly full.
  - A thread that ends goes back to where it began and gives up its stacks. Its TEB is kept by the kernel until
    win32k has cleaned up and then given to a new thread (`GB_HANDLE_OP_TAKE_TEB`).
  - The loader writes stack, ids and PEB into a TEB. The rest of what Windows' kernel puts there comes from the
    module when the thread registers (`gb_ps_fill_teb`, compared with Windows 11 by `samples/thread_block`): region,
    second id, file view, ideal processor, structure version and the static string. user32's functions for 8-bit
    texts write their UTF-16 there: without it `EnumDisplaySettingsA` found no mode, and Direct3D 9 no device. So a
    registered TEB has two pages, also in a test.
- The pages of an image view have the protection that the image's section table says. What a program asks for only
  decides which rights the section's handle needs (`samples/section_image`). .NET asks for "no access".
- `MEM_WRITE_WATCH` (`crates/gbexec/src/write_watch.rs`): Linux keeps the record of written pages, with
  `userfaultfd` and `PAGEMAP_SCAN`. The garbage collector of .NET needs it.

- What a program has mapped is kept per program and by address (`struct gb_sec_space` in `nt_section.c`), with the
  sum of what it has committed. As on Windows 11, that is private memory that is committed, whatever its protection,
  views that are copied on write, in full, and the page tables. A section of the page file counts as shared for the
  program that made it, until the section ends. Memory that Linux takes away without a word counts no more: the
  MMU notifier takes it out of the sum.
- `NtQueryInformationProcess` and the process list tell the same numbers, from `gb_ps_usage` and `gb_ps_memory`:
  time, faults and I/O of all threads, those that have ended too, and at the end of a program what it had used and
  the most memory that it had (`samples/process_memory`). The first entry of the list is the idle time of each
  processor, and the threads of `System` are those of the Linux kernel.
- Behind the threads of each program the list has a block with its disk use, context switches, processor cycles and
  shared memory (classes 5 and 57). Task Manager's list of apps is empty without it. Class 88 tells the file of a
  program by its number (`samples/ps_query`).
- The commit limit is what is committed plus what there is to back more, because Linux promises more memory than it
  has. Task Manager warns of little memory near the limit, and that is then so.

- All programs share the pages of an image (`nt_image.c`). A DLL that allows it is relocated once, to
  an address from an area that is reserved for this in every program, and its header names that
  address, as on Windows. `gbexec` maps the layout copy on write (`GLASSBONE_IOC_IMAGE_LAYOUT`), so a
  program only pays for the pages it changes; when the address is taken it maps the layout elsewhere
  and answers `STATUS_IMAGE_NOT_AT_BASE`, and `ntdll` relocates that view.
  - The layout is a file in a file system without a mount point (`nt_image_pages.c`). A page of it is
    made when somebody touches it: read from the image file, put where the section table wants it,
    relocated. Linux drops pages again that nobody uses. Of a browser's DLL most is never read.
  - 32-bit DLLs are in the area where Windows has them, 0x50000000 to 0x78000000, and so is
    `wow64cpu.dll`, because `smss.exe` asks for that (section attribute 0x100000). Other memory of a
    32-bit program stays below as long as there is room. When the address is taken, `gbexec`
    relocates the view of that program.
  - Layouts are told apart by the file's identity and time stamps, so a replaced DLL gets a new one
    while running programs keep the old one. One that nobody uses any more goes away after a minute,
    at the next new layout.
  - Nobody can write to a file that runs, replace or delete it (`gb_file_check_running`,
    `samples/section_image`); it can get another name.
  - The section is an object of the kernel (`gb_section_loader_image`), so a program can pass it on:
    Edge opens the DLLs that its sandboxed processes may not open themselves. It can have a name:
    `smss.exe` fills `\KnownDlls` and `\KnownDlls32`. `gbexec` still maps it, because it applies the
    protections and reports the module. The display drivers `gbexec` generates are its own.
  Some DLLs of Windows (`mf.dll`) have a few pieces of encrypted code, `?g_Encry`, that only the
  kernel of Microsoft decrypts. They are mapped as they are in the file; calling one fails.

### File systems of drivers

A file can belong to the file system of a driver, like those of the network. Then the services for files make one request of each
call (`nt_fsfile.c`), and everything else is up to the driver.

- **Pages** (`nt_stream.c`): the pages of such a file are in a file system of Linux without a mount point, one file there for each
  file of the driver. Linux finds pages, reads ahead, writes later and maps them; what it misses it gets from the driver by paging
  requests. The cache manager for drivers (`CcXxx`, `nt_cache.c`) and sections work on the same pages. So a program that maps a
  file and one that writes to it see the same.
- **Locks**: a file system takes its locks before the lock of a page. Whoever begins with pages, like the late writer or a section
  that is made, asks the driver for its locks first (`nt_fsreq.c`), and keeps the file open until it has given them back.
- `FsRtlXxx` are the helpers for file systems: locks of byte ranges (`nt_fsrtl_lock.c`), names with wildcards, what filters hang on
  files (`nt_fsrtl_misc.c`), and who may open a file together with whom (`nt_io_share.c`).
- **Programs** start from there, too. Linux has no path for the file, so the program that starts another one hands over the open
  file and its two names, the one of Windows and the one of the kernel (`GLASSBONE_PROGRAM_NAMES`).
- Not done: nobody gets an opportunistic lock (`nt_fsrtl_oplock.c`), and the driver does not hear how far the late writer has
  written (the valid data length).

### Memory that a driver holds

A driver can secure memory of a program (`MmSecureVirtualMemory`, `nt_secure.c`); win32k does it with the pixels of bitmaps. Until it
lets go, the program cannot free or unmap this memory, and not make it read-only: `STATUS_INVALID_PAGE_PROTECTION`. gbexec asks the
kernel before it frees memory of its own process. The hold ends with the process.

### Feature switches

Windows ships many functions that are off until a switch in the registry turns them on (`Control\FeatureManagement`, several thousand
of them). `nt_feature.c` reads them at the start and hands them to every program: `ntdll.dll` gets read-only sections with the tables
(`SystemFeatureConfigurationSectionInformation`) and looks there. It only does that when the change stamp in the shared data page is not
zero. Without it a program runs as if all of these functions were off: the quick settings did not open, because `sihost.exe` did not
start `ShellHost.exe`, and the Start menu was an older one.

- A feature can have several switches. The one with the highest priority counts.
- Features are in groups. A member goes along with its group, or depends on it and is off when the group is off. The rule is in
  `nt_feature_rules.h`; `tests/test_feature_rules.c` has the cases of a real Windows 11 (2167 features of 73 kinds).
- An administrator can change the present state. Programs and drivers hear of it. The state of the next start is what the registry has,
  and the tools write into that themselves.
- `samples/feature_switches` compares the system calls with Windows 11.
- Not done: counting how often features are used, and the state after a failed start (`LastKnownGood`).

### Event tracing

`NtTraceControl` is the kernel's (`nt_etw.c`): provider registration creates
`EtwRegistration` objects (EventRegister), providers set their traits once per
registration (TraceLogging providers do right after registering; the Local Session Manager
stops when that fails), each process registers its notification event once, activity ids are created, LSA's security provider is
accepted, and up to 63 sessions can be started, stopped, asked, changed and flushed. Windows' own tools work with them: `logman`
starts and stops sessions, `tracerpt` shows them live and reads their files. Windows 11 reads the files, too.

What a session collects goes through its buffers (`nt_etw_collect.c`). A buffer is handed out when it is full, when the session is
flushed or ended, and after the flush time, one second for a session with readers. Then it goes

- to the readers (`nt_etw_reader.c`). As long as there are none the session keeps the last ones.
- into the log file (`nt_etw_log.c`, `samples/etw_log`): one that grows up to a limit, a circular one, one that goes on behind what is
  there, or a new file each time one is full. The first buffer is a header. The number of buffers and the end of the session are
  written into it when the file is closed, also when Windows shuts down.
- nowhere, if the session only collects. It keeps the newest ones and writes them into a file when it is told to.

A session with a file can become one for readers. An update adds or takes away the readers; "convert to real time" also completes the
file and lets go of it. Windows' telemetry service begins with a file, works off what older files have, and then converts. It ends
itself when that is refused.

An event is written the way the reader's libraries expect it (`nt_etw_event.c`): behind its header come what a TraceLogging provider
says about its fields, the activity it belongs to, and what the session asked for in addition, such as the user and the Windows session.
Events of the older kinds (`TraceEvent`, WPP) have headers of their own.

Each session and provider has a security descriptor (`Control\WMI\Security`, or the default one there). It says who may start,
stop, ask and read a session.

Not done: numbered files and the most files of a boot session, call stacks, the key of an app's process, and the check whether a program
may enable a certain provider.

At boot the kernel starts the sessions below `Control\WMI\Autologger` and enables the providers
they list, several hundred for the event log alone. A provider learns from the answer to its registration, and
through a notification when it changes later, the sum of what all sessions want from it: the highest level, any of
their keywords, the demands common to all. An event goes to each session that wants its level and keyword. An event
without a keyword goes to every session of the provider that did not refuse such events (`EVENT_ENABLE_PROPERTY_IGNORE_KEYWORD_0`).
A session that ends wants nothing any more. This is what fills the logs of the event viewer: the
event log service reads its sessions through `EtwRealtimeConnect`.
A reader is told of a buffer only when its list was empty before. It takes the whole list at once, and one that is woken up for nothing
takes that for the end of the session: with a signal for each buffer the event log stopped shortly after its start.
`CloseTrace` disconnects the reader from another thread. The kernel sets the reader's second event then, which makes `ProcessTrace`
return. Without it services such as the diagnostic policy service never stopped, and each shutdown waited for them.

A session keeps the list of providers it does not want from a group, and whether it wants the events
about program files of providers. Neither has an effect yet: there are no groups of providers, and
these events are not made.

A reader gives the kernel memory for the buffers and a bit map of it. One bit is one page, not one
buffer: a buffer takes, and the reader returns, as many bits as its data needs pages. The reader
links the buffers it holds inside of their headers, so a page in use must never be written again.

- Notifications (`nt_etw_notify.c`, `samples/etw_notices`): a program sends a block of up to 64 kB to all who registered for a GUID.
  Sessions tell the providers what they want this way, but programs also use it to talk to each other (`EtwSendNotification`), for
  example about sound and performance counters. Registrations for sessions (types 2 and 3) only hear about sessions, all others
  only the rest.
  - `EtwReceiveNotification` fetches one after the other from the program's queue, the newest registration first. The status is
    `STATUS_MORE_ENTRIES` while others wait. Its header has the number that the program gave its registration, by which `ntdll.dll`
    finds the function to call, and how many receivers have yet to fetch it.
  - A question gives the sender a handle of the type `EtwRegistration`, at which it waits for the answers. The receivers hear the
    number of the question, 0 to 3, instead of the timeout. More than four open questions do not fit into a registration: when no
    receiver has room, the sender gets `STATUS_UNSUCCESSFUL`.
  - An answer names the registration and the number of the question. `STATUS_WMI_GUID_DISCONNECTED`: the sender does not wait any
    more. When a registration goes, what it has not fetched goes too, and each open question gets a header of the type 1.
- Drivers are providers as well (`nt_etw_drivers.c`). A session switches them on like programs, a worker tells the driver in its
  callback, and `EtwEventEnabled` knows which events are wanted. An event may be written at any IRQL: it is put together on the
  spot, and a worker hands it to the sessions. `samples/etw_services` does this with `samples/hello_drv`. Related activities and the
  descriptions that TraceLogging adds to its events are left out, for programs too.

### Other executive services

- `NtQueryLicenseValue` (`nt_license.c`) answers from the booted installation's license
  policy, the `ProductPolicy` value of `ProductOptions`, cached at the first query: exact
  names in a sorted index, as ntoskrnl's `SLQueryLicenseValueInternal`. The names ntoskrnl
  answers from kernel providers (expiration date and similar) are not cached values and are
  not found here. The second route, `SystemPolicyInformation`, is an opaque message to the
  policy store of `clipsp.sys`; that driver does not run here, so nothing is found there
  either and callers use their defaults. That has consequences, and they stay: the deployment service asks there
  whether a package from the Store is intact before each start, takes the answer for a no, and marks the package
  (`RemediationReason` 6), so apps from the Store do not start. Packages of Windows itself, Settings for example, and
  those that somebody signed himself are not asked about and run. The print spooler asks there before each job
(`StartDocPrinter`) and refuses it with error 13: printers and drivers can be installed, the print dialog lists them, but
no page comes out. Programs that write PDF files by themselves are not affected. "About Windows" has no logo, and `Win32_OperatingSystem`
  no name. Explorer has a thread that ends then and is started again
  at once, 1500 times a second. Such a thread, and no other one, waits a second for the answer.
- The power manager (`nt_power.c`, `samples/power_levels`) has one table of answers for programs and drivers. What it says comes from
  Linux (`nt_power_facts.c`): batteries and mains, the speed of the processors, laptop or desktop, when the computer slept. When it
  sleeps is Linux' decision, so Windows is told that it cannot. Power settings (`nt_power_settings.c`) are either such a state or
  what the registry has for the active scheme: a policy, else the user's choice, else the default. A question that has no answer
  gets an error and a line in the kernel log. It once got zeros, and drivers had a table of invented settings.
  A battery is also a device (`nt_battery.c`), which answers the `IOCTL_BATTERY_*` requests of the SDK and lets a program wait
  for another status. Linux' module `test_power` makes one for tests. The kernel's own devices, this one, the keyboard and the
  mouse, are described by `gb_devnode_make_own()`.
  Not done: telling programs that a setting in the registry has changed, and Explorer's battery icon. Explorer asks the device and
  gets the right answers, but the tray also watches the WNF state 0x41c6013da3bdc875. It has 4 bytes, 0 on a computer without a
  battery, and is in no public list. A Windows in a virtual machine with a battery would show what belongs there.
- Power requests (`nt_power_request.c`): programs say with them that the computer has to stay awake, or the screen on
  (`PowerCreateRequest`, `SetThreadExecutionState`), and others can ask for the sum. Linux does not hear of them yet.
- `NtAllocateUuids` (`nt_uuid.c`) hands out pieces of a millisecond, and never one of the future: `rpcrt4.dll` asks again then.
- `NtSerializeBoot` (`driver_host.c`) returns at once: ntoskrnl waits until Plug and Play has
  enumerated the system devices, and the driver host has no enumeration in flight once user
  mode runs. Its SeTcbPrivilege check waits for K4.
- A trust label in a descriptor says how much a process has to be protected to change an object. Windows' deployment
  service gives one to the folder of a package after it has checked its signature. Only a process with at least that
  trust can set it (`samples/trust_labels`). Not done: opening a file does not look at it, as at the other rights.
- Firmware variables (`nt_firmware.c`) are those of the machine, for programs with SeSystemEnvironmentPrivilege. They can
  be read but not changed: they belong to the Linux system. Text for the boot screen goes to the kernel log.
- `NtGetCachedSigningLevel` and `NtSetCachedSigningLevel` answer as for a volume that keeps no levels (ReFS on Windows
  11), so the caller checks the signature itself. `samples/privileged_calls` has these and the audit calls.
