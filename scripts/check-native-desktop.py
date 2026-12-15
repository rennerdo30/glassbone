#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe an existing Glassbone desktop inside one isolated Linux test guest.

Run with access to Wayland, /proc and /dev/kmsg. Pass Linux PIDs in one tree,
including an already running seamless_host publisher. Start DWM with gbexec
--trace and GLASSBONE_TRACE_DIR. Once awaiting_input appears, interact with
each window in a way that changes its contents without closing or resizing it.
Only the presenter is started and stopped here. No keystrokes or titles are logged.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time


class Failure(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Failure(message)


def number(record, field):
    value = record.get(field)
    require(type(value) is int and value >= 0, f"invalid {field}")
    return value


class Desktop:
    def __init__(self, winver, regedit):
        # The publisher gets Windows client IDs via GetWindowThreadProcessId.
        self.apps = {winver << 2: "winver", regedit << 2: "regedit"}
        self.publisher = None
        self.ms = -1
        self.windows = {}
        self.views = {}
        self.pending = {}
        self.changed = {}
        self.epoch = 0
        self.complete = False
        self.stopping = self.stopped = False

    @property
    def ready(self):
        return len(self.windows) == 2

    def evidence(self):
        return {self.apps[pid]: dict(linux_pid=pid >> 2, hwnd=hwnd, frames=frames,
                                    updates=updates, visible_pixels=self.views[hwnd][2],
                                    nonzero_pixels=self.views[hwnd][3], response_ms=self.changed.get(pid))
                for pid, (hwnd, frames, updates, _) in self.windows.items()}

    def remove(self, pid):
        self.windows.pop(pid)
        self.pending.clear()
        self.changed.clear()
        self.complete = False

    def accept(self, record):
        require(isinstance(record, dict) and record.get("mode") == "windows", "bad presenter mode")
        ms, event = number(record, "ms"), record.get("event")
        require(ms >= self.ms and not self.stopped, "out-of-order presenter stream")
        self.ms = ms
        if event == "connected":
            cid = number(record, "publisher_pid")
            require(not self.publisher and cid >= 8 and cid % 4 == 0, "bad publisher identity")
            self.publisher = cid >> 2
            return
        require(self.publisher, "presenter did not connect")
        if event == "disconnected":
            require(self.stopping and record.get("ok") is True, "presenter disconnected")
            self.stopped = True
            return
        if event == "heartbeat":
            require(number(record, "publisher_pid") == self.publisher << 2, "publisher changed")
            self.complete = self.ready and len(self.changed) == 2
            return
        if event == "capture_failed":
            require(number(record, "pid") not in self.apps, "target window capture failed")
            return
        require(event in ("window", "window_removed", "input", "frame"), "unknown presenter event")
        pid, hwnd = number(record, "pid"), number(record, "hwnd")
        if event in ("window", "window_removed"):
            self.views.pop(hwnd, None)
            for owner, window in list(self.windows.items()):
                if hwnd == window[0] and owner != pid:
                    self.remove(owner)
        if pid not in self.apps or not hwnd:
            return
        previous = self.windows.get(pid)
        if event == "input":
            if not previous or previous[0] != hwnd:
                return
            if self.ready and record.get("delivered") is True and record.get("action") in (
                    "key", "button", "wheel"):
                # Include submissions still awaiting wl_surface.frame callbacks.
                frames, updates = number(record, "frames"), number(record, "updates")
                require(frames >= previous[1] and updates >= previous[2], "stale input counters")
                if pid not in self.pending or ms - self.pending[pid][3] > 2000:
                    self.pending[pid] = frames, updates, previous[3], ms
            return
        eligible = False
        if event != "window_removed":
            size = number(record, "width"), number(record, "height")
            visible = number(record, "visible_pixels")
            nonzero = number(record, "nonzero_pixels")
            require(nonzero <= visible <= size[0] * size[1], "bad visible area")
            # Ignore popups, iconic windows and tool palettes.
            flags = number(record, "flags")
            eligible = nonzero and not flags & (1 | 2 | 8)
            view = pid, size, visible, nonzero, flags
            if event == "window":
                self.views[hwnd] = view
            elif self.views.get(hwnd) != view:
                # An older submission may complete after occlusion or destruction.
                return
        if previous and previous[0] != hwnd:
            return
        if not eligible:
            if previous:
                self.remove(pid)
            return
        if event == "window":
            if previous and size != previous[3]:
                self.pending.pop(pid, None)
                self.changed.pop(pid, None)
                self.complete = False
            return
        frames, updates = number(record, "frames"), number(record, "updates")
        require(frames > updates, "invalid frame counters")
        if previous:
            require(frames > previous[1] and updates >= previous[2], "stale frame counters")
        self.windows[pid] = hwnd, frames, updates, size
        if not previous and self.ready:
            self.epoch += 1
        if pid in self.pending:
            before, baseline, old_size, sent = self.pending[pid]
            if size != old_size or ms - sent > 2000:
                del self.pending[pid]
            elif frames > before and updates > baseline:
                self.changed.setdefault(pid, ms - sent)


def identity(pid):
    # stat starts with a parenthesized comm that may itself contain ')' or spaces.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[-1].split()
    require(len(fields) > 19 and fields[0] in (b"R", b"S", b"D", b"I"), f"PID {pid} inactive")
    return int(fields[1]), int(fields[19])


def check_tree(pid, original, root):
    require(identity(pid) == original, f"PID {pid} reused or reparented")
    seen = set()
    while pid != root:
        require(pid > 1 and pid not in seen, "process outside the selected tree")
        seen.add(pid)
        pid, _ = identity(pid)


def loader_image(argv):
    operands = iter(argv)
    root = None
    for item in operands:
        if item == "--sysroot":
            root = next(operands, None)
        elif item != "--trace":
            require(root and not item.startswith("--"), "unsupported loader arguments")
            return root, item
    raise Failure("missing executable operand")


def check_image(pid, name, args):
    proc = Path(f"/proc/{pid}")
    require((proc / "exe").samefile(args.gbexec), f"{name} is not using the selected gbexec")
    cwd = proc / "cwd"
    # Only the executable operand counts. A target name in an argument proves nothing.
    with (proc / "cmdline").open("rb") as f:
        argv = [os.fsdecode(x) for x in f.read(16384).split(b"\0")[1:-1]]
    root, image = loader_image(argv)
    require((cwd / root).samefile(args.sysroot), f"wrong {name} sysroot")
    path = cwd / image
    require(path.name.lower() == name and path.is_file(), f"wrong {name} image")
    if name != "seamless_host.exe":
        require(path.parent.samefile(args.sysroot) or
                (name == "regedit.exe" and path.parent.samefile(args.sysroot.parent)),
                f"{name} outside the Windows installation")


PRESENT = re.compile(rb"\[gbexec-w32\] NtGdiDdDDIPresent \(ssn=0x[0-9a-f]+, a0=0x[0-9a-f]+, "
                     rb"a1=0x[0-9a-f]+\) -> 0x0(?: \(post-cb\))?")


class DwmTrace:
    def __init__(self, stream):
        self.stream = stream
        self.reset()

    def reset(self):
        self.stream.seek(0, os.SEEK_END)
        self.tail = b""
        self.count = 0

    def read(self):
        chunk = self.stream.read(1 << 20)
        require(len(chunk) < 1 << 20, "DWM trace reader fell behind")
        lines = (self.tail + chunk).split(b"\n")
        self.tail = lines.pop()
        require(len(self.tail) < 65536, "oversized DWM trace line")
        for line in lines:
            require(not (line.startswith(b"thread '") and b" panicked at " in line)
                    and not line.startswith((b"thread caused non-unwinding panic", b"fatal runtime error:")),
                    "DWM loader runtime panic")
            require(not line.startswith((b"[gbexec] CRASH", b"[gbexec-nt] NtRaiseHardError")),
                    "DWM reported a crash or NT hard error")
            if PRESENT.fullmatch(line):
                self.count += 1
        return self.count


def check_record(record):
    header, separator, text = record.partition(b";")
    require(separator, "invalid kernel log record")
    severity = int(header.split(b",", 1)[0]) & 7
    if (re.search(rb"\b(?:BUG:|Oops:|WARNING: CPU:|kernel panic|general protection fault)", text, re.I)
            or re.search(rb"gbwddm: (?:DMA fault|interrupt dispatch failed)", text, re.I)
            or (b"glassbone" in text.lower() and (severity <= 3 or re.search(
                rb"driver bug|bugcheck|driver fault|unhandled exception", text, re.I)))):
        raise Failure("new kernel or driver failure during desktop observation")


def drain_kernel(fd):
    try:
        for _ in range(2048):
            check_record(os.read(fd, 65536))
    except BlockingIOError:
        return
    raise Failure("kernel log reader fell behind")


def report(status, **fields):
    print(json.dumps({"status": status, **fields}), flush=True)


def monitor(proc, desktop, trace, verify, kmsg, deadline):
    epoch, tail, next_check = 0, b"", 0.0
    report("started", presenter_pid=proc.pid)
    while time.monotonic() < deadline:
        if time.monotonic() >= next_check:
            verify()
            next_check = time.monotonic() + 0.1
        trace.read()
        drain_kernel(kmsg)
        if select.select([proc.stdout], [], [], 0.1)[0]:
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                require(desktop.stopped and not tail and proc.wait(timeout=2) == 0,
                        "presenter exited without a clean disconnect")
                verify()
                trace.read()
                drain_kernel(kmsg)
                require(desktop.complete, "lost overlap before disconnect")
                report("passed", dwm_presents=trace.count, windows=desktop.evidence(),
                       publisher_pid=desktop.publisher, presenter_pid=proc.pid)
                return
            lines = (tail + data).split(b"\n")
            tail = lines.pop()
            require(len(tail) <= 4096, "oversized presenter line")
            for line in lines:
                record = json.loads(line)
                desktop.accept(record)
                if record["event"] == "connected":
                    verify()
                if desktop.epoch != epoch:
                    epoch = desktop.epoch
                    trace.reset()
                    report("awaiting_input", windows=desktop.evidence())
        if not desktop.stopping:
            require(proc.poll() is None, "presenter exited early")
            if desktop.complete and trace.count >= 2:
                desktop.stopping = True
                proc.stdin.close()
                deadline = time.monotonic() + 3
    missing = [app for pid, app in desktop.apps.items() if pid not in desktop.changed]
    raise Failure(f"timeout. visible={len(desktop.windows)}, awaiting={missing}, "
                  f"DWM presents={trace.count}, stopping={desktop.stopping}")

def observe(args):
    roles = {args.dwm_pid: "dwm.exe", args.winver_pid: "winver.exe", args.regedit_pid: "regedit.exe"}
    require(len(roles) == 3 and args.root_pid not in roles and min(*roles, args.root_pid) > 1,
            "supply four distinct Linux PIDs below init")
    desktop = Desktop(args.winver_pid, args.regedit_pid)
    with ExitStack() as handles:
        pinned = {}
        poll = select.poll()

        def verify_processes():
            if desktop.publisher:
                pid = desktop.publisher
                require(pid not in (args.root_pid, *roles) or roles.get(pid) == "seamless_host.exe",
                        "invalid publisher PID")
                roles[pid] = "seamless_host.exe"
            for pid in [args.root_pid, *roles]:
                if pid not in pinned:
                    fd = os.pidfd_open(pid)
                    handles.callback(os.close, fd)
                    poll.register(fd, select.POLLIN)
                    pinned[pid] = identity(pid)
                check_tree(pid, pinned[pid], args.root_pid)
                if pid in roles:
                    check_image(pid, roles[pid], args)
            require(not poll.poll(0), "a monitored process exited")

        verify_processes()
        trace_fd = Path(f"/proc/{args.dwm_pid}/fd/2")
        require(Path(os.readlink(trace_fd)).name.lower() == f"{args.dwm_pid}-dwm.exe.log"
                and stat.S_ISREG(trace_fd.stat().st_mode), "need DWM --trace with GLASSBONE_TRACE_DIR")
        stream = handles.enter_context(trace_fd.open("rb", buffering=0))
        trace = DwmTrace(stream)

        def verify():
            verify_processes()
            current = trace_fd.stat()
            require(os.path.samestat(os.fstat(stream.fileno()), current)
                    and current.st_size >= stream.tell(), "DWM trace changed or truncated")

        kmsg = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
        handles.callback(os.close, kmsg)
        os.lseek(kmsg, 0, os.SEEK_END)
        deadline = time.monotonic() + args.timeout
        proc = subprocess.Popen([args.gbctl, "display", "--events", "--require-windows", "--stop-on-eof"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            monitor(proc, desktop, trace, verify, kmsg, deadline)
        finally:
            proc.stdin.close()
            proc.stdout.close()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("gbctl", "gbexec", "sysroot"):
        parser.add_argument("--" + field, required=True, type=Path,
                            help="System32 directory" if field == "sysroot" else "executable path")
    for role in ("root", "dwm", "winver", "regedit"):
        parser.add_argument(f"--{role}-pid", required=True, type=int)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 180:
        parser.error("timeout must be 1 to 180 seconds")
    try:
        args.gbctl = args.gbctl.resolve(strict=True)
        args.sysroot = args.sysroot.resolve(strict=True)
        observe(args)
    except (Failure, OSError, ValueError, subprocess.TimeoutExpired) as error:
        report("failed", reason=str(error))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
