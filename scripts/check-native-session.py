#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the installed Session Manager after booting the kernel and loading drivers.

A passing result requires a live session 0 tree (CSRSS, Wininit, Services,
LSASS) and session 1 pair (CSRSS, Winlogon) executing NT calls together.
With --scm-probe, all 16 services must also report running
through Windows SCM, with live service hosts verified in the same boot tree.
With --endpoint-samples, require the independent Winsock echo and WASAPI render
buffer probes as well. These start once both verified CSRSS processes are live.
Run inside a disposable Linux guest with systemd, cgroup v2 and /dev/kmsg access.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from typing import NamedTuple


SERVICES = ("RpcEptMapper", "RpcSs", "DcomLaunch", "Power", "PlugPlay", "DeviceInstall",
            "ProfSvc", "CoreMessagingRegistrar", "Themes", "EventLog", "StateRepository",
            "DispBrokerDesktopSvc", "SystemEventsBroker", "LSM", "UserManager", "BrokerInfrastructure")
IMAGES = {"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
          "winlogon.exe", "dwm.exe", "fontdrvhost.exe", "autochk.exe", "setupcl.exe"}
CRITICAL = {"csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe"}
LIMIT = 48 * 1024 * 1024
PROC = Path("/proc")
BOOT = b"[gbexec] booting real Windows 11 ntdll!LdrInitializeThunk"
REGISTER = re.compile(rb"\[gbexec-proc\] registering session=([0-9]{1,10}) suspended=(true|false)")
SPAWN = re.compile(rb"\[gbexec-proc\] parent=([0-9]+) spawned child=([0-9]+) exe='(.+)' proc_flags=0x[0-9a-f]+")
EXIT = re.compile(rb"\[gbexec-nt\] NtTerminateProcess\(pid=(\d{1,10}), h=0x[\da-f]{1,16}, "
                  rb"code=(0x[\da-f]{8}) \((\d{1,10})\)\)")
DISPATCH = re.compile(rb"\[gbexec-nt\] (Nt\w+) \(ssn=0x[\da-f]+, a0=(0x[\da-f]+), a1=(0x[\da-f]+)\)")
NT_STATUS = re.compile(rb"\[gbexec-nt\] ssn=0x[\da-f]+ -> status=(0x[\da-f]+)")
HARD_ERROR = re.compile(rb"\[gbexec-nt\] NtRaiseHardError\s*\((?:status=|[^)]*?a0=)(0x[\da-fA-F]+)")
HEADER = struct.Struct("<4s7I")
ROW = struct.Struct("<32s8I")
PACKET_SIZE = HEADER.size + len(SERVICES) * ROW.size
STATES = ("unknown", "stopped", "start_pending", "stop_pending", "running",
          "continue_pending", "pause_pending", "paused")


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def open_capture(path):
    require(stat.S_ISREG(path.lstat().st_mode), "unexpected capture file")
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, os.O_RDONLY | flags), "rb", buffering=0)


def check_kernel(fd):
    # The read position was moved to the end before the unit was started.
    for _ in range(2048):
        try:
            record = os.read(fd, 65536)
        except BlockingIOError:
            return
        header, sep, text = record.partition(b";")
        require(sep, "invalid kernel log")
        severity = int(header.split(b",")[0]) & 7
        if (re.search(rb"\b(?:BUG:|Oops:|WARNING: CPU:|kernel panic|general protection fault)", text, re.I)
                or re.search(rb"gbwddm: (?:DMA fault|interrupt dispatch failed)", text, re.I)
                or b"glassbone" in text.lower() and (severity <= 3 or re.search(
                    rb"driver bug|bugcheck|driver fault|unhandled exception", text, re.I))):
            raise Failure("new kernel or driver failure")
    raise Failure("kernel log reader fell behind")


class Trace:
    """Scan private trace files once, including files of already exited children."""
    def __init__(self, path):
        self.path = path
        self.identity = None
        self.position = 0
        self.tail = b""
        self.boot = self.executing = False
        self.session = self.suspended = self.nt_exit = self.last_status = None
        self.binding = self.last_verified_worker_tid = None
        self.spawns = {}

    def diagnostic(self):
        return dict(session=self.session, suspended_at_registration=self.suspended, ntdll=self.boot,
                    last_verified_worker_tid=self.last_verified_worker_tid,
                    nt_calls=self.executing, nt_exit=None if self.nt_exit is None else f"{self.nt_exit:#010x}",
                    last_nt_status=None if self.last_status is None else f"{self.last_status:#010x}")

    def confirmed(self, sid, child):
        return self.boot and self.executing and self.session == sid and self.suspended is child

    def observe(self, line, sysroot):
        if b"NtRaiseHardError" in line and b"[gbexec-nt]" in line:
            match = HARD_ERROR.search(line)
            status = f" {int(match[1], 16) & 0xffffffff:#010x}" if match else ""
            raise Failure(f"NT hard error{status}")
        if ((line.startswith(b"thread '") and b" panicked at " in line)
                or line.startswith((b"thread caused non-unwinding panic", b"fatal runtime error:"))):
            raise Failure("gbexec runtime panic")
        if b"[gbexec] CRASH" in line:
            raise Failure("Windows process crashed")
        dispatch = DISPATCH.fullmatch(line) if line.startswith(b"[gbexec-nt] Nt") else None
        if line.startswith(BOOT):
            self.boot = True
        elif self.boot and dispatch:
            self.executing = True
        if line.startswith(b"[gbexec-proc]"):
            if match := REGISTER.fullmatch(line):
                require(self.session is None and not self.boot, "unexpected registration")
                self.session, self.suspended = int(match[1]), match[2] == b"true"
            elif match := SPAWN.fullmatch(line):
                require(int(match[1]) == int(self.path.name.partition("-")[0]), "wrong spawn trace")
                image = Path(os.fsdecode(match[3]))
                if image.parent == sysroot and image.name.lower() in IMAGES:
                    child = int(match[2])
                    require(child not in self.spawns, "reused child PID")
                    self.spawns[child] = image.name.lower()
        elif match := EXIT.fullmatch(line):
            # gbexec emits this only on a kernel EXIT_GROUP disposition,
            # including for a real self handle. A dispatched call can fail,
            # target another process or merely start peer rundown.
            require(int(match[1]) == int(self.path.name.partition("-")[0]), "wrong exit trace")
            status = int(match[2], 16)
            require(status == int(match[3]), "inconsistent NT exit status")
            require(self.nt_exit in (None, status), "conflicting NT exit status")
            self.nt_exit = status
        elif match := NT_STATUS.fullmatch(line):
            self.last_status = int(match[1], 16) & 0xffffffff

    def scan(self, budget, sysroot=None):
        with open_capture(self.path) as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unexpected trace file")
            if self.identity is None:
                self.identity = info
            require(os.path.samestat(info, self.identity) and info.st_size >= self.position,
                    "trace replaced or truncated")
            amount = info.st_size - self.position
            require(info.st_size < LIMIT and amount <= budget, "trace budget exhausted")
            stream.seek(self.position)
            while stream.tell() < info.st_size:
                data = stream.read(min(65536, info.st_size - stream.tell()))
                require(data, "short trace read")
                lines = (self.tail + data).split(b"\n")
                self.tail = lines.pop()
                require(len(self.tail) <= 65536, "oversized trace line")
                for line in lines:
                    self.observe(line, sysroot)
            self.position = info.st_size
            return budget - amount


class Process(NamedTuple):
    pid: int
    parent: int
    ticks: int
    image: str
    service: str = ""


def task_stat(proc):
    raw = (proc / "stat").read_bytes()
    fields = raw.rsplit(b") ", 1)[-1].split()
    require(raw.startswith(proc.name.encode() + b" (") and len(fields) > 19, "malformed process stat")
    if fields[0] not in (b"R", b"S", b"D", b"I", b"Z"):
        raise ProcessLookupError
    return fields[0], int(fields[1]), int(fields[19])


def inspect_image(proc, name, trace, args, unit):
    require((proc / "exe").samefile(args.gbexec), "wrong native loader")
    require(f"0::/system.slice/{unit}" in (proc / "cgroup").read_text().splitlines(),
            "process outside the launched unit")
    require(os.path.samestat((proc / "fd/2").stat(), trace.identity), "wrong process trace")
    with (proc / "cmdline").open("rb") as stream:
        raw = stream.read(65537)
    if not raw:
        raise ProcessLookupError
    require(len(raw) <= 65536 and raw.endswith(b"\0"), "truncated loader arguments")
    argv = raw.split(b"\0")[1:-1]
    # gbexec creates each child with these exact leading operands. Names later
    # in the command line do not identify the executable.
    require(len(argv) >= 4 and argv[0] == b"--sysroot" and argv[2] == b"--trace",
            "unexpected loader arguments")
    cwd = proc / "cwd"
    directory = cwd.stat()
    require(stat.S_ISDIR(directory.st_mode), "missing working directory")
    cwd_str = os.fspath(cwd)
    root_s = os.path.join(cwd_str, os.fsdecode(argv[1]))
    image_s = os.path.join(cwd_str, os.fsdecode(argv[3]))
    resolved_s = os.path.realpath(image_s)
    sysroot_s = os.fspath(args.sysroot)
    require(os.path.samefile(root_s, sysroot_s)
            and os.path.basename(image_s).lower() == name and os.path.isfile(image_s)
            and os.path.basename(resolved_s).lower() == name
            and os.path.samefile(os.path.dirname(resolved_s), sysroot_s),
            "wrong installation or image")
    service = ""
    if name == "svchost.exe":
        for flag, value in zip(argv[4:], argv[5:]):
            if flag.lower() == b"-s":
                service = next((s for s in SERVICES if s.lower().encode() == value.lower()), "")
                break
    # Compare the original command line without keeping it in reports or memory.
    return service, (directory.st_dev, directory.st_ino, hashlib.sha256(raw).digest())


def inspect(pid, name, trace, args, unit, pidfd=None):
    proc = PROC / str(pid)
    state, parent, start = task_stat(proc)
    if state != b"Z":
        try:
            service, binding = inspect_image(proc, name, trace, args, unit)
        except (FileNotFoundError, ProcessLookupError):
            if task_stat(proc)[0] != b"Z":
                raise
        else:
            state, new_parent, new_start = task_stat(proc)
            require(new_start == start and new_parent in (parent, 1), "process identity changed during inspection")
            if state != b"Z":
                trace.binding = (start, binding)
                return Process(pid, parent, start, name, service)

    # NtTerminateThread can leave only the group leader a zombie. A process
    # pidfd covers the whole group. Match a live sibling against the identity
    # established before the leader lost its mm, cwd and file descriptors.
    if pidfd is None or trace.binding is None or select.select([pidfd], [], [], 0)[0]:
        raise ProcessLookupError
    require(trace.binding[0] == start, "group leader PID changed")
    for task in (proc / "task").iterdir():
        if task.name == proc.name or not task.name.isdigit():
            continue
        try:
            state, owner, birth = task_stat(task)
            if state == b"Z":
                continue
            ids = dict(line.split(b":", 1) for line in (task / "status").read_bytes().splitlines()
                       if line.startswith((b"Tgid:", b"Pid:", b"PPid:")))
            reported_parent = int(ids.get(b"PPid", -1))
            require(int(ids.get(b"Tgid", -1)) == pid and int(ids.get(b"Pid", -1)) == int(task.name)
                    and birth >= start, "wrong worker identity")
            service, binding = inspect_image(task, name, trace, args, unit)
            require((start, binding) == trace.binding, "worker loader identity changed")
            state, new_owner, new_birth = task_stat(task)
            if state == b"Z":
                continue
            group, new_parent, new_start = task_stat(proc)
            # The temporary SMSS can retire between any two reads. The only
            # valid transition in the ordered parent samples is adoption by PID 1.
            lineage = (parent, owner, reported_parent, new_owner, new_parent)
            require(group == b"Z" and new_start == start and new_birth == birth
                    and all(after in (before, 1) for before, after in zip(lineage, lineage[1:])),
                    "worker identity changed during inspection")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if select.select([pidfd], [], [], 0)[0]:
            raise ProcessLookupError
        trace.last_verified_worker_tid = int(task.name)
        return Process(pid, parent, start, name, service)
    raise ProcessLookupError


class Session:
    def __init__(self, folder, unit):
        self.folder, self.unit = folder, unit
        self.root = self.pidfd = None
        self.pins = {}
        self.seen, self.live, self.traces = {}, {}, {}
        self.remaining = 96 * 1024 * 1024
        self.stable = None
        self.attempts = []
        self.scm = None
        self.endpoints = None

    def scan(self, args, final=False):
        if self.root is None and (self.folder / "root.pid").exists():
            with open_capture(self.folder / "root.pid") as stream:
                text = stream.read(11)
            if text:
                require(text.isdigit() and len(text) <= 10, "invalid startup PID")
                self.root = int(text)
                require(1 < self.root < 2**31, "invalid startup PID")
        observed = {}
        for path in self.folder.iterdir():
            if path.name == "root.pid":
                continue
            match = re.fullmatch(r"([1-9][0-9]{0,9})-(.+)\.log", path.name)
            require(match and len(self.traces) < 256, "unexpected trace set")
            pid, name = int(match[1]), match[2].lower()
            require(1 < pid < 2**31, "invalid trace PID")
            trace = self.traces.setdefault(pid, Trace(path))
            require(trace.path == path, "trace PID reused")
            try:
                self.remaining = trace.scan(self.remaining, args.sysroot)
            except Failure as exc:
                raise Failure(f"PID {pid} {exc}") from exc
            if final:
                require(b"NtRaiseHardError" not in trace.tail and b"[gbexec] CRASH" not in trace.tail,
                        "unfinished fatal diagnostic")
                continue
            # A child can spend its whole overlap with its creator suspended
            # in the kernel, before it has entered ntdll.
            if name not in IMAGES or not trace.position:
                continue
            try:
                observed[pid] = inspect(pid, name, trace, args, self.unit, self.pins.get(pid))
            except (FileNotFoundError, ProcessLookupError):
                continue
        require(all(t.path.exists() for t in self.traces.values()), "trace disappeared")
        if final:
            self.check_exits(final=True)
            return
        self.record(observed)
        for pid, p in list(self.live.items()):
            if pid in self.pins or (p.image != "smss.exe" and p.image not in CRITICAL):
                continue
            try:
                fd = os.pidfd_open(pid)
                try:
                    current = inspect(pid, p.image, self.traces[pid], args, self.unit, fd)
                    require(current in (p, p._replace(parent=1)), "process PID changed")
                except BaseException:
                    os.close(fd)
                    raise
            except (FileNotFoundError, ProcessLookupError):
                self.live.pop(pid)
                continue
            self.pins[pid] = fd
            if pid == self.root:
                self.pidfd = fd
        if self.pins:
            dead = select.select(list(self.pins.values()), [], [], 0)[0]
            for pid, fd in self.pins.items():
                if fd in dead:
                    self.live.pop(pid, None)
        # A process can write its final status between the initial read and
        # the /proc sample. Preserve all 32 bits even on a Linux exit of zero.
        for pid in self.seen.keys() - self.live.keys():
            if self.critical(pid):
                self.remaining = self.traces[pid].scan(self.remaining, args.sysroot)
        self.check_exits()

    def critical(self, pid):
        return pid == self.root or self.seen[pid].image in CRITICAL

    def check_exits(self, final=False):
        for pid, trace in self.traces.items():
            if trace.nt_exit is None:
                continue
            name = trace.path.stem.partition("-")[2].lower()
            if pid in self.seen and self.critical(pid):
                label = self.seen[pid].image
            elif pid not in self.seen and name in CRITICAL and trace.nt_exit >= 0x400:
                label = f"unverified {name} trace"
            else:
                continue
            raise Failure(f"{label} PID {pid} session {trace.session} exited with NT status {trace.nt_exit:#010x}")
        if not final:
            for pid in self.seen.keys() - self.live.keys():
                if self.critical(pid):
                    raise Failure(f"{self.seen[pid].image} PID {pid} session {self.traces[pid].session} exited")

    def record(self, observed):
        # Preserve the original parent when Linux adopts a child of a retired
        # session manager. If the parent retired between samples, require its
        # previously verified trace to explicitly identify this PID and image.
        self.live = {}
        for pid, process in observed.items():
            if pid in self.seen:
                old = self.seen[pid]
                if process != old:
                    fd = self.pins.get(old.parent)
                    retired = old.parent not in observed or fd is not None and select.select([fd], [], [], 0)[0]
                    require(retired and process == old._replace(parent=1), "PID reused or reparented")
                self.live[pid] = old
            elif pid == self.root:
                require(process.image == "smss.exe" and process.parent == 1, "unexpected session root")
                self.live[pid] = process
            elif process.image in ("csrss.exe", "wininit.exe", "winlogon.exe") and process.parent not in observed:
                child = self.traces.get(pid)
                if not child or not child.suspended or child.session is None:
                    continue
                parents = [p.pid for p in self.seen.values()
                           if p.parent == self.root and p.image == "smss.exe" and p.ticks <= process.ticks
                           and p.pid not in observed and process.parent in (1, p.pid)
                           and self.traces[p.pid].confirmed(child.session, True)
                           and self.traces[p.pid].spawns.get(pid) == process.image]
                require(len(parents) <= 1, "ambiguous retired parent")
                if parents:
                    self.live[pid] = process._replace(parent=parents[0])
        while True:
            children = {pid: p for pid, p in observed.items() if pid not in self.live
                        and p.parent in self.live and self.live[p.parent].ticks <= p.ticks}
            if not children:
                break
            self.live.update(children)
        self.seen.update(self.live)

    def active(self, sid):
        return {pid: p for pid, p in self.live.items() if self.traces[pid].confirmed(sid, pid != self.root)
                and self.traces[pid].nt_exit is None}

    def managers(self, sid):
        return (p.pid for p in self.seen.values() if p.parent == self.root and p.image == "smss.exe"
                and self.traces[p.pid].confirmed(sid, True))

    def client_servers(self):
        """Require one pinned CSRSS per session, each from this SMSS's own branch."""
        if self.pidfd is None or self.pins.get(self.root) != self.pidfd or self.root not in self.active(0):
            return None
        clients = []
        for sid in (0, 1):
            owners = set(self.managers(sid))
            matches = [p.pid for p in self.active(sid).values() if p.image == "csrss.exe" and p.parent in owners]
            if len(matches) != 1 or matches[0] not in self.pins:
                return None
            clients.append(matches[0])
        if select.select([self.pidfd, *(self.pins[p] for p in clients)], [], [], 0)[0]:
            return None
        return tuple(clients)

    def ready(self, now):
        def pairs(sid, active, image):
            for manager in self.managers(sid):
                children = {c.image: c.pid for c in active.values() if c.parent == manager}
                if image in children and "csrss.exe" in children:
                    yield children[image], children["csrss.exe"]

        system = self.active(0)
        interactive = next(pairs(1, self.active(1), "winlogon.exe"), None)
        if interactive and self.root in system:
            for init, csr in pairs(0, system, "wininit.exe"):
                children = {p.image: p.pid for p in system.values() if p.parent == init}
                if not {"services.exe", "lsass.exe"}.issubset(children):
                    continue
                group = (self.root, init, csr, children["services.exe"], children["lsass.exe"], *interactive)
                if self.stable is None or group != self.stable[0]:
                    self.stable = group, now
                return now - self.stable[1] >= 0.5
        self.stable = None
        return False

    def report(self):
        services = {s: "unknown" for s in SERVICES}
        for p in self.live.values():
            if (p.service and self.traces[p.pid].executing and p.parent in self.live
                    and self.live[p.parent].image == "services.exe"):
                services[p.service] = "host_argument_observed"
        # Files left by short-lived processes give diagnostic hints only.
        # Never upgrade an image name from a filename to live identity evidence.
        unverified = []
        for pid, trace in self.traces.items():
            if pid not in self.seen and pid not in self.attempts:
                name = trace.path.stem.partition("-")[2].lower()
                unverified.append(dict(pid=pid, image=name if name in IMAGES else "other", **trace.diagnostic()))
        processes = [dict(p._asdict(), live_at_sample=p.pid in self.live,
                          **self.traces[p.pid].diagnostic()) for p in self.seen.values()]
        if self.attempts:
            services = self.scm["states"] if self.scm else dict.fromkeys(SERVICES, "unknown")
        return dict(root_pid=self.root, processes=processes, unverified_traces=unverified,
                    services=services, trace_count=len(self.traces), probe_pids=self.attempts,
                    scm={k: v for k, v in self.scm.items() if k != "states"} if self.scm else None,
                    **({"endpoints": self.endpoints} if self.endpoints is not None else {}))


def decode_scm(data, pid, before, after, manager):
    """Accept only one complete snapshot from this invocation of the Windows client."""
    require(len(data) == PACKET_SIZE, "incomplete or oversized SCM reply")
    magic, size, count, cid, sid, session_err, manager_err, close_err = HEADER.unpack_from(data)
    require((magic, size, count) == (b"SCM1", PACKET_SIZE, len(SERVICES)), "unknown SCM record format")
    require(cid == pid << 2, "SCM probe PID mismatch")
    require(manager in before and before[manager] == after.get(manager)
            and before[manager].image == "services.exe", "SCM process changed")
    states = dict.fromkeys(SERVICES, "unknown")
    errors, hosts, exits, dedicated = {}, {}, {}, set()
    result = dict(states=states, host_pids=hosts, errors=errors, win32_exit=exits,
                  session=sid, session_error=session_err, manager_error=manager_err,
                  close_error=close_err, verified=0)
    for index, name in enumerate(SERVICES):
        label, opened, queried, state, kind, code, host_cid, host_sid, host_error = ROW.unpack_from(
            data, HEADER.size + index * ROW.size)
        require(label == name.encode().ljust(32, b"\0"), "wrong service list in SCM reply")
        if session_err or sid or manager_err:
            continue
        if opened or queried:
            errors[name] = {"open": opened} if opened else {"query": queried}
            continue
        require(0 < state < len(STATES), "invalid service state")
        if code:
            exits[name] = code
        if STATES[state] != "running":
            states[name] = STATES[state]
            continue
        host = host_cid >> 2
        prior = before.get(host)
        if host_error:
            errors[name] = {"session": host_error}
        elif host_sid != 0 or (kind & 0x30) not in (0x10, 0x20, 0x30):  # Win10/11 split-svchost reports SERVICE_WIN32 (0x30)
            errors[name] = "wrong session or service type"
        elif (host_cid & 3 or host <= 1 or not prior or prior != after.get(host)
              or prior.parent != manager or prior.image != "svchost.exe"
              or (prior.service and prior.service != name)):
            errors[name] = "host identity unverified"
        else:
            require(host not in dedicated and not (kind & 0x10 and host in hosts.values()),
                    "contradictory exclusive service host")
            if kind & 0x10:
                dedicated.add(host)
            hosts[name] = host
            states[name] = "running"
    result["verified"] = len(hosts)
    return result


def query_scm(args, session, launcher, kmsg, deadline):
    # This observer is a separate read-only client of the same installation.
    # Never inherit a Windows child's startup descriptors or command line.
    env = dict(PATH=os.defpath, LC_ALL="C.UTF-8", GLASSBONE_SESSION_ID="0",
               GLASSBONE_TOKEN="system", GLASSBONE_TRACE_DIR=str(session.folder))
    group = session.stable[0]
    before = session.active(0)
    session.scm = None
    command_line = [args.gbexec, "--sysroot", args.sysroot, "--trace", "--detached", args.scm_probe]
    child = subprocess.Popen(command_line, cwd=args.sysroot, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    session.attempts.append(child.pid)
    output = bytearray()
    try:
        os.set_blocking(child.stdout.fileno(), False)
        while True:
            rc = child.poll()
            output.extend(child.stdout.read(PACKET_SIZE + 1) or b"")
            require(len(output) <= PACKET_SIZE, "oversized SCM reply")
            session.scan(args)
            check_kernel(kmsg)
            now = time.monotonic()
            require(now < deadline, "SCM probe timed out")
            require(launcher.poll() is None and session.ready(now) and session.stable[0] == group,
                    "boot tree changed during SCM query")
            if rc is not None:
                break
            select.select([kmsg], [], [], 0.025)
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.kill()
            child.wait(timeout=2)
    require(rc in (0, 1), "SCM probe exited abnormally")
    trace = session.traces.get(child.pid)
    require(trace and trace.confirmed(0, False) and trace.nt_exit in (None, rc)
            and trace.path.name == f"{child.pid}-{args.scm_probe.name}.log",
            "SCM client has no matching native trace")
    session.scm = decode_scm(output, child.pid, before, session.active(0), group[3])
    session.scm["exit"] = rc
    return rc == 0 and not session.scm["close_error"] and session.scm["verified"] == len(SERVICES)


def command(args, session):
    # Record the main PID before exec. Only the real loader starts Windows children.
    wrapper = ("import os,sys; f=open(sys.argv[1],'x'); f.write(str(os.getpid())); "
               "f.close(); os.execv(sys.argv[2],sys.argv[2:])")
    return ["systemd-run", "--collect", "--quiet", "--wait", "--pipe", "--service-type=exec",
            f"--unit={session.unit}", f"--working-directory={args.sysroot}",
            "-p", "TasksMax=1024", "-p", "MemoryMax=4G", "-p", "TimeoutStopSec=2",
            "-p", "UMask=0077", "-p", "LimitCORE=0", "-p", f"LimitFSIZE={LIMIT}",
            "-p", f"RuntimeMaxSec={args.timeout + 2}", "-E", "GLASSBONE_TOKEN=system",
            "-E", "GLASSBONE_BOOT_PROCESS=1", "-E", "GLASSBONE_SESSION_ID=0", "-E", r"GLASSBONE_WIN_CMDLINE=\SystemRoot\System32\smss.exe",
            "-E", f"GLASSBONE_TRACE_DIR={session.folder}", sys.executable, "-I", "-S", "-c",
            wrapper, str(session.folder / "root.pid"), str(args.gbexec), "--sysroot",
            str(args.sysroot), "--trace", str(args.sysroot / "smss.exe")]


def endpoint_runner():
    # Reuse the standalone verifier, including real-loader checks, loopback
    # challenge, private trace directories and isolated transient units.
    path = Path(__file__).resolve().with_name("check-native-endpoints.py")
    return runpy.run_path(str(path))["run"]


def run_endpoint(run, options, kind, result):
    try:
        run(options, kind, result)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result.update(passed=False, reason=type(exc).__name__)


class EndpointChecks:
    def __init__(self, session):
        self.pool = self.servers = None
        self.jobs = []
        session.endpoints = self.report = dict(passed=False, csrss_pids=[],
                                               network=dict(passed=False), audio=dict(passed=False))

    def observe(self, args, session, deadline):
        servers = session.client_servers()
        if self.servers is not None:
            require(servers == self.servers, "CSRSS identity changed during endpoint verification")
            return
        timeout = min(15, int(deadline - time.monotonic()))
        if servers is None or timeout < 1:
            return
        self.servers = servers
        self.report.update(csrss_pids=list(servers), timeout=timeout)
        options = argparse.Namespace(gbexec=args.gbexec, sysroot=args.sysroot, timeout=timeout,
                                     samples=args.endpoint_samples, trace_parent=args.trace_parent,
                                     keep_traces=args.keep_traces)
        run = endpoint_runner()
        self.pool = ThreadPoolExecutor(max_workers=2)
        for kind in ("network", "audio"):
            self.jobs.append(self.pool.submit(run_endpoint, run, options, kind, self.report[kind]))

    def collected(self):
        if len(self.jobs) != 2 or any(not job.done() for job in self.jobs):
            return False
        for job in self.jobs:
            job.result()
        self.report["passed"] = all(self.report[k]["passed"] for k in ("network", "audio"))
        return True

    def finish(self):
        if self.pool is not None:
            # Let the two bounded runners reap their exact launcher children
            # and finish collecting evidence even after the boot tree fails.
            self.pool.shutdown(wait=True)
            self.collected()


def monitor(args, session, launcher, kmsg, deadline):
    probes = EndpointChecks(session) if getattr(args, "endpoint_samples", None) else None
    try:
        monitor_tree(args, session, launcher, kmsg, deadline, probes)
    finally:
        if probes:
            probes.finish()


def monitor_tree(args, session, launcher, kmsg, deadline, probes):
    next_probe = 0
    waiting_for_probes = False
    while time.monotonic() < deadline:
        session.scan(args)
        check_kernel(kmsg)
        if launcher.poll() is not None:
            session.scan(args, final=True)
            raise Failure("session unit exited before the boot tree stabilized")
        if probes:
            probes.observe(args, session, deadline)
        now = time.monotonic()
        completed = not probes or probes.collected()
        if (now < deadline and session.ready(now) and now >= next_probe
                and (completed or not waiting_for_probes)):
            if not args.scm_probe or query_scm(args, session, launcher, kmsg, deadline):
                if completed:
                    if probes:
                        # A client can exit during the final SCM round trip.
                        # Recheck the actual process pins before accepting it.
                        require(probes.servers == session.client_servers(),
                                "CSRSS identity lost during endpoint verification")
                        require(probes.report["passed"], "native endpoint verification failed")
                    return
                # Do not repeatedly poll a healthy SCM while the clients run.
                # Obtain one fresh service snapshot once both have finished.
                waiting_for_probes = True
            else:
                # SCM can be up before the last auto-start service. Keep observing
                # the same boot between samples and never combine separate replies.
                now = time.monotonic()
                delay = min(2 ** (len(session.attempts) - 1), (deadline - now) / 2)
                require(len(session.attempts) < 7 and delay > 0.5, "SCM verification incomplete")
                next_probe = now + delay
        select.select([kmsg], [], [], 0.025)
    # Preserve failures written during the last poll, without allowing a late pass.
    session.scan(args)
    check_kernel(kmsg)
    if waiting_for_probes and probes and not probes.collected():
        raise Failure("native endpoint verification incomplete at deadline")
    raise Failure("SCM verification incomplete" if session.attempts else "native boot tree incomplete at deadline")


def settle_launcher(launcher, deadline, result):
    try:
        result["launcher_exit"] = launcher.wait(timeout=max(5, deadline - time.monotonic() + 6))
    except subprocess.TimeoutExpired:
        launcher.kill()
        launcher.wait(timeout=2)
        raise Failure("transient unit failed to settle")


def run(args, session, result):
    with ExitStack() as cleanup:
        kmsg = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
        cleanup.callback(os.close, kmsg)
        os.lseek(kmsg, 0, os.SEEK_END)
        deadline = time.monotonic() + args.timeout
        launcher = subprocess.Popen(command(args, session), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result["launcher_pid"] = launcher.pid
        # Drain last, including faults during endpoint collection and
        # teardown when a critical process has already failed.
        cleanup.callback(check_kernel, kmsg)
        stopped = False
        try:
            monitor(args, session, launcher, kmsg, deadline)
        finally:
            # Terminate only this verified root. Its private unit owns the task
            # group and has its own deadline even if the observer itself dies.
            for fd in set(session.pins.values()) | {session.pidfd}:
                if fd is not None:
                    cleanup.callback(os.close, fd)
            try:
                if session.pidfd is not None:
                    signal.pidfd_send_signal(session.pidfd, signal.SIGTERM)
                    stopped = True
            except ProcessLookupError:
                pass
            finally:
                settle_launcher(launcher, deadline, result)
        session.scan(args, final=True)
        require(stopped, "session manager exited before teardown")
        require(result["launcher_exit"] in (0, -signal.SIGTERM, 128 + signal.SIGTERM),
                "unexpected exit during session teardown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gbexec", type=Path, required=True)
    parser.add_argument("--sysroot", type=Path, required=True, help="Windows/System32")
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--trace-parent", type=Path)
    parser.add_argument("--scm-probe", type=Path, metavar="SCM_STATUS.EXE",
                        help="require all 16 running services using the read-only samples/scm_status PE")
    parser.add_argument("--endpoint-samples", type=Path, metavar="DIR",
                        help="require both compiled native_endpoints probes, up to 15s each in parallel")
    parser.add_argument("--keep-traces", action="store_true", help="retain private diagnostics in the guest")
    args = parser.parse_args()
    if not 2 <= args.timeout <= 90:
        parser.error("timeout must be 2 to 90 seconds")
    args.gbexec, args.sysroot = args.gbexec.resolve(), args.sysroot.resolve()
    if not args.gbexec.is_file() or not (args.sysroot / "smss.exe").is_file():
        parser.error("missing loader or session manager")
    if args.scm_probe:
        args.scm_probe = args.scm_probe.resolve()
        if not args.scm_probe.is_file() or args.scm_probe.name.lower() in IMAGES:
            parser.error("supply a distinct compiled SCM status probe")
    if args.endpoint_samples:
        args.endpoint_samples = args.endpoint_samples.resolve()
        if not all((args.endpoint_samples / name).is_file() for name in ("winsock_echo.exe", "wasapi_render.exe")):
            parser.error("supply a directory with both compiled native_endpoints probes")
    folder = Path(tempfile.mkdtemp(prefix="gb-session-", dir=args.trace_parent)).resolve()
    session = Session(folder, f"gb-session-{uuid.uuid4().hex}.service")
    result = {"status": "failed", "unit": session.unit}
    try:
        run(args, session, result)
        result["status"] = "services_running" if args.scm_probe else "boot_tree_live"
    except Failure as exc:
        result["reason"] = str(exc)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        result["reason"] = type(exc).__name__
    finally:
        if args.keep_traces:
            result["private_traces"] = str(folder)
        else:
            shutil.rmtree(folder)
    print(json.dumps(result | session.report()), flush=True)
    return int(result["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
