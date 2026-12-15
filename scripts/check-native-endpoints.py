#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Winsock and WASAPI separately in a disposable Linux guest with systemd.

Build with make -C samples/native_endpoints first. Use an already booted Glassbone
installation. Only the two clients and a temporary IPv4 loopback peer are started.
Opening a render buffer does not establish playback or audible output.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid


PROBES = {"network": ("winsock_echo.exe", {"ws2_32.dll"}),
          "audio": ("wasapi_render.exe", {"mmdevapi.dll", "audioses.dll"})}
LIMIT = 16 * 1024 * 1024
MESSAGE = re.compile(rb"GBEP ([a-z]+\.[a-z]+) ([0-9a-f]{8}) ([0-9a-f]{8})")
MAPPED = re.compile(rb"^\[gbexec-nt\] MappedImage\('([a-z0-9_]+\.dll)' @ 0x", re.I | re.M)
BOOT = re.compile(rb"^\[gbexec\] booting real Windows 11 ntdll!LdrInitializeThunk "
                  rb"\([^\n]*mode=Native/PE32\+\)$", re.M)
HARD_ERROR = re.compile(rb"^\[gbexec-nt\] NtRaiseHardError *\((?:status=|[^)\n]*?a0=)(0x[\da-fA-F]+)", re.M)
NT_CALL = re.compile(rb"^\[gbexec-nt\] (Nt[A-Za-z0-9_]+) \(ssn=0x", re.M)


def verdict(kind, status, output, trace, echoed):
    """Console results alone, successful exits and historical traces cannot pass."""
    images = {m.decode("ascii").lower() for m in MAPPED.findall(trace)}
    missing = sorted(PROBES[kind][1] - images)
    booted = bool(BOOT.search(trace))
    error = HARD_ERROR.search(trace)
    fatal = bool(error or b"[gbexec] CRASH" in trace or re.search(
        rb"^(?:thread '[^\n]* panicked at |thread caused non-unwinding panic|fatal runtime error:)", trace, re.M))
    result = dict(exit=status, real_loader=booted, missing_images=missing, fatal=fatal)
    if error:
        result["hard_error"] = f"0x{int(error[1], 16) & 0xffffffff:08x}"
    calls = NT_CALL.findall(trace[-65536:])
    if calls:
        result["last_call"] = calls[-1].decode("ascii")
    rows = []
    for line in output.splitlines():
        match = MESSAGE.fullmatch(line)
        if not match:
            return dict(result, passed=False, reason="invalid sample response")
        name, code, value = match.groups()
        rows.append((name.decode("ascii"), int(code, 16), int(value, 16)))
    if rows:
        result.update(stage=rows[-1][0], code=f"0x{rows[-1][1]:08x}")
    if kind == "network":
        result.update(echo_verified=echoed)
        complete = echoed and rows == [("winsock.echo", 0, 32)]
    else:
        count = rows[0][2] if rows and rows[0][:2] == ("audio.active", 0) else None
        frames = rows[-1][2] if rows and rows[-1][:2] == ("audio.render", 0) else None
        result.update(active_endpoints=count, render_buffer_frames=frames)
        complete = len(rows) == 2 and bool(count) and bool(frames)
    result["passed"] = status == 0 and booted and not fatal and not missing and complete
    return result


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("loopback peer deadline")
    return seconds


def exchange(peer, deadline):
    challenge = os.urandom(32)
    peer.settimeout(remaining(deadline))
    peer.sendall(challenge)
    response = bytearray()
    while len(response) < len(challenge):
        peer.settimeout(remaining(deadline))
        chunk = peer.recv(len(challenge) - len(response))
        if not chunk:
            return False
        response.extend(chunk)
    if response != challenge:
        return False
    peer.settimeout(remaining(deadline))
    peer.sendall(b"\x06")
    return True


def serve(listener, launcher, deadline):
    while launcher.poll() is None:
        listener.settimeout(min(0.1, remaining(deadline)))
        try:
            peer, address = listener.accept()
        except socket.timeout:
            continue
        with peer:
            return address[0] == "127.0.0.1" and exchange(peer, deadline)
    return False


def command(args, image, folder, unit):
    # Register the PID before exec. The unit owns its entire cgroup and a second,
    # independent timeout even if the observer exits unexpectedly.
    wrapper = ("import os,sys; f=open(sys.argv[1],'x'); f.write(str(os.getpid())); "
               "f.close(); os.execv(sys.argv[2],sys.argv[2:])")
    return ["systemd-run", "--collect", "--quiet", "--wait", "--pipe", "--service-type=exec",
            f"--unit={unit}", f"--working-directory={args.sysroot}",
            "-p", "IPAddressDeny=any", "-p", "IPAddressAllow=localhost",
            "-p", "TasksMax=64", "-p", "MemoryMax=512M", "-p", "TimeoutStopSec=2",
            "-p", "LimitCORE=0", "-p", "UMask=0077", "-p", f"LimitFSIZE={LIMIT}",
            "-p", f"RuntimeMaxSec={args.timeout}", "-E", f"GLASSBONE_TRACE_DIR={folder}",
            sys.executable, "-I", "-S", "-c", wrapper, str(folder / "pid"),
            str(args.gbexec), "--sysroot", str(args.sysroot), "--trace", "--detached", str(args.samples / image)]


def capture(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size >= limit or info.st_nlink != 1:
            raise ValueError("unexpected or truncated probe output")
        return stream.read(limit)


def trace_folder(args, kind, result, stack):
    options = dict(prefix=f"gb-{kind}-", dir=args.trace_parent)
    if args.keep_traces:
        folder = Path(tempfile.mkdtemp(**options)).resolve()
        result["private_traces"] = str(folder)
        return folder
    return Path(stack.enter_context(tempfile.TemporaryDirectory(**options))).resolve()


def run(args, kind, result):
    image = PROBES[kind][0]
    if not (args.samples / image).is_file():
        raise ValueError(f"missing sample {image}")
    with ExitStack() as stack:
        folder = trace_folder(args, kind, result, stack)
        result["unit"] = "gb-endpoint-" + uuid.uuid4().hex
        argv = command(args, image, folder, result["unit"])
        echoed = False
        if kind == "network":
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            argv.append(str(listener.getsockname()[1]))

        deadline = time.monotonic() + args.timeout
        with (folder / "stdout").open("xb") as output:
            launcher = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output,
                                        stderr=subprocess.DEVNULL)
            result["launcher_pid"] = launcher.pid
            try:
                if kind == "network":
                    try:
                        echoed = serve(listener, launcher, deadline)
                    except OSError as error:
                        result["peer_error"] = type(error).__name__
            finally:
                try:
                    status = launcher.wait(timeout=max(1, deadline + 5 - time.monotonic()))
                except subprocess.TimeoutExpired:
                    launcher.kill()
                    launcher.wait(timeout=2)
                    raise
        result["exit"] = status
        if not (folder / "pid").exists():
            raise ValueError("isolated unit failed before exec")
        pid = int(capture(folder / "pid", 32))
        result["pid"] = pid
        output = capture(folder / "stdout", 4096)
        trace = capture(folder / f"{pid}-{image}.log", LIMIT)
        result.update(verdict(kind, status, output, trace, echoed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gbexec", type=Path, required=True)
    parser.add_argument("--sysroot", type=Path, required=True, help="real Windows/System32 directory")
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=15, help="seconds per probe")
    parser.add_argument("--trace-parent", type=Path, help="parent for private per-probe directories")
    parser.add_argument("--keep-traces", action="store_true", help="retain private diagnostics in the guest")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 120:
        parser.error("timeout must be 1 to 120 seconds")
    try:
        if not Path("/sys/module/glassbone").is_dir() or not stat.S_ISCHR(Path("/dev/glassbone").stat().st_mode):
            raise ValueError("load glassbone.ko with the matching Windows installation first")
        args.gbexec = args.gbexec.resolve(strict=True)
        args.sysroot = args.sysroot.resolve(strict=True)
        args.samples = args.samples.resolve(strict=True)
    except (ValueError, OSError) as error:
        print(json.dumps(dict(passed=False, reason=str(error))))
        return 1
    results = {}
    for kind in PROBES:
        result = results[kind] = {"passed": False}
        try:
            run(args, kind, result)
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            result["reason"] = "unit timeout" if isinstance(error, subprocess.TimeoutExpired) else str(error)
    passed = all(r["passed"] for r in results.values())
    print(json.dumps(dict(passed=passed, **results)))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
