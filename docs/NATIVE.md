# Native Windows execution

The compatibility boundary is the NT kernel and its driver interfaces. Applications,
Windows DLLs, logon and service processes must be the original Windows programs. A
missing kernel feature belongs in the executive or driver that provides it.

## What is enforced

* An ordinary imported executable needs the Windows loader in the selected System32
  directory. The only image path without a Windows installation is the import-free
  native syscall path. Its success establishes only the calls the program exercised.
* The Windows loader owns DLL loading and activation. There are no local replacements
  for Win32, CRT, COM, graphics APIs, cryptography, sockets or audio libraries.
  The kernel receives ALPC connection requests. No local CSR or SCM responder
  answers for a missing process.
* Two Glassbone display drivers implement Windows driver entry points. `gbctl boot`
  puts their PE images into the driver folders of drive C:. Binding checks the exact
  driver name, original bytes and destination range. Windows DLLs do not get
  these callbacks. The D3D11 presentation count advances on a successful Windows
  callback. Visible pixels and correct input require separate verification.
* The optional window observer attaches to an existing desktop. It cannot create
  a desktop, become the logon process or start a font or theme session.
* CI checks common replacement mechanisms in production source and the presenter.
  The checks target known failure modes. They cannot prove what arbitrary new
  code does. Review image writes, import resolution, service dispatch and driver
  registration when changing those paths.

## What still needs work

The destination described in [KERNEL.md](KERNEL.md) is one NT executive.
The loader still handles parts of process startup, virtual memory, registry,
PE section mapping, object names, synchronization, I/O and the WoW64 transition.
Reaching the Windows loader does not prove that these implementations meet NT
semantics. Some unimplemented system calls still have overly broad success
paths. Unsupported operations need accurate status codes and focused tests.

For full system testing use a disposable guest with a read-only copy of a
legitimately obtained Windows installation. Start the kernel on it with
gbctl boot, which leaves the installation as it is. Start the real session
manager and check its children, real service status, hard errors and kernel
diagnostics. Treat direct process launches as diagnostics. A zero exit code
can follow a fatal NT hard error.

A desktop run needs simultaneous live applications, DWM progress, visible
distinct windows, input effects, and clean teardown. A rendered frame alone
does not establish networking, audio or performance. Historical screenshots
and runs with now-retired helpers are not acceptance evidence for this path.
