# SPDX-License-Identifier: GPL-2.0-only
"""Focused session evidence checks. No service, guest or Windows application is started."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-native-session.py"
SPEC = importlib.util.spec_from_file_location("check_session", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)
CALL = b"[gbexec-nt] NtCreateUserProcess (ssn=0x12, a0=0x0, a1=0x2)\n"
P = check.Process


def tree():
    return {
        11: P(11, 1, 100, "smss.exe"),
        12: P(12, 11, 110, "smss.exe"),
        13: P(13, 12, 120, "csrss.exe"),
        14: P(14, 12, 130, "wininit.exe"),
        15: P(15, 14, 140, "services.exe"),
        16: P(16, 14, 145, "lsass.exe"),
        17: P(17, 15, 150, "svchost.exe", "RpcSs"),
        18: P(18, 11, 115, "smss.exe"),
        19: P(19, 18, 120, "csrss.exe"),
        21: P(21, 18, 130, "winlogon.exe"),
    }


def traces():
    result = {}
    for pid, p in tree().items():
        trace = check.Trace(Path(f"{pid}-{p.image}.log"))
        trace.session = int(pid in (18, 19, 21))
        trace.suspended = pid != 11
        trace.boot = trace.executing = True
        result[pid] = trace
    return result


class SessionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.args = argparse.Namespace(gbexec=self.folder / "gbexec", sysroot=self.folder / "System32",
                                       timeout=20, scm_probe=None)
        self.session = check.Session(self.folder, "gb-abc.service")
        self.session.root = 11
        self.traces = traces()

    def start(self, observed):
        self.session.traces = self.traces
        self.session.record(observed)

    def test_stable_native_tree_does_not_infer_service_status(self):
        self.start(tree())
        self.assertFalse(self.session.ready(0))
        self.assertFalse(self.session.ready(0.49))
        self.assertTrue(self.session.ready(0.5))
        result = self.session.report()
        self.assertEqual(result["services"]["RpcSs"], "host_argument_observed")
        self.assertEqual(result["services"]["LSM"], "unknown")
        self.assertEqual(len(result["services"]), 16)
        self.assertNotIn("endpoints", result)
        self.assertNotIn("running", json.dumps(result).lower())

    def test_retired_session_manager_needs_a_witnessed_parent_edge(self):
        orphaned = tree()
        del orphaned[12]
        for pid in (13, 14):
            orphaned[pid] = orphaned[pid]._replace(parent=1)
        self.start(orphaned)
        self.assertFalse(self.session.ready(1))
        self.assertFalse(self.session.ready(2))
        self.session.record(tree())
        self.session.record(orphaned)
        self.assertFalse(self.session.ready(3))
        self.assertTrue(self.session.ready(4))
        self.assertEqual(self.session.live[14].parent, 12)
        self.assertNotIn(12, self.session.live)

    def test_no_merge_across_branches_or_foreign_processes(self):
        for pid, parent in ((13, 11), (15, 11), (16, 999), (12, 15)):
            with self.subTest(pid=pid, parent=parent):
                seen = tree()
                seen[pid] = seen[pid]._replace(parent=parent)
                session = check.Session(self.folder, "test.service")
                session.root = 11
                session.traces = self.traces
                session.record(seen)
                self.assertFalse(session.ready(1))
                self.assertFalse(session.ready(2))

    def test_pid_reuse_and_wrong_parent(self):
        self.start(tree())
        for process in (tree()[14]._replace(ticks=999), tree()[14]._replace(parent=1)):
            with self.assertRaisesRegex(check.Failure, "reused or reparented"):
                self.session.record(tree() | {14: process})

    def test_manager_retires_between_parent_and_child_samples(self):
        self.start(tree())
        self.session.pins[12] = 112
        with patch.object(check.select, "select", return_value=([112], [], [])):
            self.session.record(tree() | {14: tree()[14]._replace(parent=1)})
        self.assertEqual(self.session.live[14].parent, 12)

    def test_interactive_pair_and_both_reported_sessions_are_required(self):
        for missing in (18, 19, 21):
            current = tree()
            del current[missing]
            session = check.Session(self.folder, "gb-test.service")
            session.root, session.traces = 11, traces()
            session.record(current)
            self.assertFalse(session.ready(0))
            self.assertFalse(session.ready(1))
        self.start(tree())
        for pid in (11, 12, 13, 14, 15, 16, 18, 19, 21):
            old = self.traces[pid].session
            self.traces[pid].session = 1 - old
            self.assertFalse(self.session.ready(2), pid)
            self.assertFalse(self.session.ready(3), pid)
            self.traces[pid].session = old
        self.traces[21].session = None
        self.assertFalse(self.session.ready(4))
        self.assertFalse(self.session.ready(5))

    def test_child_identity_is_seen_during_registration_without_granting_readiness(self):
        path = self.folder / "14-wininit.exe.log"
        path.write_bytes(b"[gbexec-proc] registering session=0 suspended=true\n")
        manager = self.folder / "12-smss.exe.log"
        manager.write_bytes(check.BOOT + b"\n" + CALL)
        (self.folder / "11-smss.exe.log").write_bytes(check.BOOT + b"\n" + CALL)
        with patch.object(check, "inspect", side_effect=lambda pid, *a: tree()[pid]), \
                patch.object(check.os, "pidfd_open", return_value=23, create=True), \
                patch.object(check.select, "select", return_value=([], [], [])):
            self.session.scan(self.args)
        self.assertEqual(self.session.live[14].parent, 12)
        self.assertEqual(self.session.traces[14].session, 0)
        self.assertFalse(self.session.traces[14].executing)
        self.assertFalse(self.session.ready(5))
        self.assertFalse(self.session.ready(6))

    def test_retired_smss_can_supply_a_missed_edge_only_from_its_own_verified_spawn(self):
        def recover(*, sysroot=None, sid=0, target=14, exe="wininit.exe", ticks=130, anchored=True):
            session = check.Session(self.folder, "gb-abc.service")
            session.root, session.traces = 11, traces()
            session.record({pid: tree()[pid] for pid in ((11, 12) if anchored else (11,))})
            manager = session.traces[12]
            manager.observe(b"[gbexec-proc] parent=12 spawned child=" + str(target).encode() +
                            b" exe='" + os.fsencode((sysroot or self.args.sysroot) / exe) +
                            b"' proc_flags=0xc4", self.args.sysroot)
            manager.nt_exit = 0
            session.traces[14].session = sid
            session.record({11: tree()[11], 14: tree()[14]._replace(parent=1, ticks=ticks)})
            session.check_exits()
            return session

        self.assertEqual(recover().live[14], tree()[14])
        for fields in ({"sysroot": self.folder}, {"sid": 1}, {"target": 13}, {"exe": "csrss.exe"},
                       {"ticks": 100}, {"anchored": False}):
            with self.subTest(**fields):
                self.assertNotIn(14, recover(**fields).seen)
        with self.assertRaisesRegex(check.Failure, "wrong spawn trace"):
            self.traces[12].observe(b"[gbexec-proc] parent=99 spawned child=14 exe='/a' proc_flags=0x0",
                                    self.args.sysroot)

    def test_pidfd_signalled_during_inspection_collects_late_nt_exit(self):
        for pid in (11, 12, 14):
            (self.folder / self.traces[pid].path).write_bytes(
                b"[gbexec-proc] registering session=0 suspended=" +
                (b"false" if pid == 11 else b"true") + b"\n" + check.BOOT + b"\n" + CALL)
        path = self.folder / "14-wininit.exe.log"

        def lost(*args):
            with path.open("ab") as stream:
                stream.write(b"[gbexec-nt] NtTerminateProcess(pid=14, h=0x120, code=0x00000400 (1024))\n")
            return [114], [], []

        with patch.object(check, "inspect", side_effect=lambda pid, *a: tree()[pid]), \
                patch.object(check.os, "pidfd_open", side_effect=lambda pid: 100 + pid, create=True), \
                patch.object(check.select, "select", side_effect=lost), \
                self.assertRaisesRegex(check.Failure, "wininit.exe PID 14 session 0.*0x00000400"):
            self.session.scan(self.args)
        self.assertNotIn(14, self.session.live)
        self.assertEqual(self.session.traces[14].nt_exit, 0x400)

    def test_two_session_replay_preserves_edges_across_registration_and_adoption(self):
        live = tree()
        logs = {}
        for pid, trace in self.traces.items():
            logs[pid] = self.folder / trace.path
            logs[pid].write_bytes(
                f"[gbexec-proc] registering session={trace.session} suspended={str(trace.suspended).lower()}\n".encode()
                + (check.BOOT + b"\n" + CALL if pid in (11, 12, 18) else b""))

        def inspect(pid, *args):
            if pid not in live:
                raise ProcessLookupError
            return live[pid]

        with patch.object(check, "inspect", side_effect=inspect), \
                patch.object(check.os, "pidfd_open", side_effect=lambda pid: 100 + pid, create=True), \
                patch.object(check.select, "select", return_value=([], [], [])) as poll:
            self.session.scan(self.args)
            self.assertFalse(self.session.ready(0))
            for pid in (12, 18):
                del live[pid]
                with logs[pid].open("ab") as stream:
                    stream.write(f"[gbexec-nt] NtTerminateProcess(pid={pid}, h=0x0, code=0x00000000 (0))\n".encode())
            for pid in (13, 14, 19, 21):
                live[pid] = live[pid]._replace(parent=1)
            for pid in live.keys() - {11}:
                with logs[pid].open("ab") as stream:
                    stream.write(check.BOOT + b"\n" + CALL)
            poll.return_value = ([112, 118], [], [])
            self.session.scan(self.args)
            self.assertFalse(self.session.ready(1))
            self.session.scan(self.args)
            self.assertTrue(self.session.ready(1.5))
            self.assertEqual(self.session.live[21].parent, 18)
            self.assertEqual(self.session.live[14].parent, 12)
            with logs[21].open("ab") as stream:
                stream.write(b"[gbexec-nt] NtTerminateProcess(pid=21, h=0x0, code=0x00000400 (1024))\n")
            del live[21]
            with self.assertRaisesRegex(check.Failure, "winlogon.exe PID 21 session 1.*0x00000400"):
                self.session.scan(self.args)
            status = {row["pid"]: row for row in self.session.report()["processes"]}
            self.assertEqual(status[21]["nt_exit"], "0x00000400")
            self.assertEqual(status[12]["nt_exit"], "0x00000000")
            self.assertFalse(status[18]["live_at_sample"])

    def test_temporary_smss_loss_is_expected_but_critical_loss_always_fails(self):
        self.start(tree())
        for pid in (12, 18):
            del self.session.live[pid]
            self.traces[pid].nt_exit = 0
        self.session.check_exits()
        self.assertFalse(self.session.ready(0))
        self.assertTrue(self.session.ready(1))
        for pid in (11, 13, 14, 15, 16, 19, 21):
            process = self.session.live.pop(pid)
            with self.assertRaisesRegex(check.Failure, f"PID {pid} session .* exited"):
                self.session.check_exits()
            self.session.live[pid] = process
            self.traces[pid].nt_exit = 0
            with self.assertRaisesRegex(check.Failure, "0x00000000"):
                self.session.check_exits()
            self.traces[pid].nt_exit = None

    def test_last_status_and_remote_termination_do_not_prove_self_exit(self):
        trace = self.traces[14]
        trace.observe(b"[gbexec-nt] ssn=0x0010 -> status=0xc0000022", None)
        trace.observe(b"[gbexec-nt] NtTerminateProcess (ssn=0x002c, a0=0x10, a1=0x400)", None)
        trace.observe(b"[gbexec-nt] NtTerminateThread (ssn=0x0053, a0=0x0, a1=0x400)", None)
        self.assertIsNone(trace.nt_exit)
        self.assertEqual(trace.diagnostic()["last_nt_status"], "0xc0000022")
        trace.observe(b"[gbexec-nt] NtTerminateProcess (ssn=0x002c, a0=0x0, a1=0xffffffffc000021a)", None)
        trace.observe(b"[gbexec-nt] NtTerminateProcess (ssn=0x002c, a0=0xffffffffffffffff, a1=0x0)", None)
        self.assertIsNone(trace.nt_exit)
        trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=14, h=0x120, code=0xc000021a (3221226010))", None)
        self.assertEqual(trace.diagnostic()["nt_exit"], "0xc000021a")
        with self.assertRaisesRegex(check.Failure, "wrong exit trace"):
            trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=99, h=0x0, code=0x00000400 (1024))", None)
        with self.assertRaisesRegex(check.Failure, "conflicting NT exit"):
            trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=14, h=0x0, code=0x00000400 (1024))", None)
        with self.assertRaisesRegex(check.Failure, "inconsistent NT exit"):
            trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=14, h=0x0, code=0x00000400 (0))", None)

    def test_rundown_dispatch_and_incomplete_exit_lines_do_not_end_a_live_process(self):
        self.start(tree())
        trace = self.traces[15]
        trace.observe(b"[gbexec-nt] NtTerminateProcess (ssn=0x002c, a0=0x0, a1=0x103)", None)
        trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=15, h=0x0, code=0x00000103 (259", None)
        self.session.check_exits()
        self.assertIsNone(trace.nt_exit)
        self.assertIn(15, self.session.active(0))
        trace.observe(b"[gbexec-nt] NtTerminateProcess(pid=15, h=0x14, code=0x00000103 (259))", None)
        with self.assertRaisesRegex(check.Failure, "services.exe PID 15.*0x00000103"):
            self.session.check_exits()

    def test_unverified_exits_are_diagnostic_and_keep_full_32bit_code(self):
        path = self.folder / "44-winlogon.exe.log"
        path.write_bytes(b"[gbexec-proc] registering session=1 suspended=true\n" +
                         check.BOOT + b"\n" + CALL +
                         b"[gbexec-nt] NtTerminateProcess(pid=44, h=0xffffffffffffffff, code=0x00000400 (1024))\n")
        with self.assertRaisesRegex(check.Failure, "unverified winlogon.exe trace.*0x00000400"):
            self.session.scan(self.args, final=True)
        summary = self.session.report()
        self.assertEqual(summary["processes"], [])
        self.assertEqual(summary["unverified_traces"][0]["session"], 1)
        self.assertEqual(summary["unverified_traces"][0]["nt_exit"], "0x00000400")

    def test_critical_loss_outranks_truncated_linux_exit(self):
        self.start(tree())
        for pid in (14, 21):
            with self.subTest(pid=pid):
                self.traces[pid].nt_exit = 0x400
                with self.assertRaisesRegex(check.Failure, "0x00000400"):
                    self.session.check_exits()
                self.traces[pid].nt_exit = None

    def test_a_stalled_or_missing_process_breaks_continuity(self):
        self.start(tree())
        self.assertFalse(self.session.ready(0))
        self.traces[16].executing = False
        self.assertFalse(self.session.ready(2))
        self.traces[16].executing = True
        self.assertFalse(self.session.ready(3))
        self.session.record({p: node for p, node in tree().items() if p != 15})
        self.assertFalse(self.session.ready(4))
        self.session.record(tree())
        self.assertFalse(self.session.ready(5))
        self.assertTrue(self.session.ready(6))

    def test_split_trace_requires_post_loader_call(self):
        path = self.folder / "11-smss.exe.log"
        path.write_bytes(CALL + check.BOOT[:15])
        trace = check.Trace(path)
        remaining = trace.scan(1024)
        self.assertFalse(trace.executing)
        with path.open("ab") as stream:
            stream.write(check.BOOT[15:] + b" (ntdll=0x123)\n" + CALL)
        self.assertEqual(trace.scan(remaining), 1024 - path.stat().st_size)
        self.assertTrue(trace.executing)

    def test_incomplete_dispatch_or_registration_does_not_count(self):
        trace = check.Trace(self.folder / "11-smss.exe.log")
        trace.observe(check.BOOT, None)
        trace.observe(b"[gbexec-nt] NtCreateFile (ssn=", None)
        self.assertFalse(trace.executing)
        self.start(tree())
        for pid in (11, 12, 14, 19, 21):
            self.traces[pid].suspended = None
            self.assertFalse(self.session.ready(0))
            self.assertFalse(self.session.ready(1))
            self.traces[pid].suspended = pid != 11

    def test_reject_truncation_and_budget_overruns(self):
        path = self.folder / "11-smss.exe.log"
        path.write_bytes(CALL)
        with self.assertRaisesRegex(check.Failure, "budget"):
            check.Trace(path).scan(5)
        trace = check.Trace(path)
        trace.scan(1024)
        path.write_bytes(b"")
        with self.assertRaisesRegex(check.Failure, "truncated"):
            trace.scan(1024)

    def test_crash_or_hard_error_even_in_exited_helper(self):
        for text, expected in (
            (b"[gbexec-nt] NtRaiseHardError(status=0xc000021a, p[0]='private')", "0xc000021a"),
            (b"[gbexec-nt] NtRaiseHardError (ssn=0x5, a0=0xffffffffd0000409)", "0xd0000409"),
            (b"[gbexec] CRASH pid=20 sig=11 private", "crashed"),
            (b"thread 'main' (20) panicked at private.rs:34:18:", "runtime panic"),
            (b"thread caused non-unwinding panic. aborting.", "runtime panic"),
            (b"fatal runtime error: private", "runtime panic"),
        ):
            session = check.Session(self.folder, "test.service")
            (self.folder / "20-extra.exe.log").write_bytes(text + b"\n")
            with self.assertRaisesRegex(check.Failure, expected) as raised:
                session.scan(self.args)
            self.assertNotIn("private", str(raised.exception))

    def test_zero_launcher_exit_is_not_readiness(self):
        launcher = Mock(pid=55)
        launcher.poll.return_value = 0
        with patch.object(check, "check_kernel"), self.assertRaisesRegex(check.Failure, "unit exited"):
            check.monitor(self.args, self.session, launcher, 42, check.time.monotonic() + 3)

    def test_filenames_alone_are_diagnostics_and_keep_service_state_unknown(self):
        for pid, name in ((123, "services.exe"), (124, "svchost.exe"), (125, "private.exe")):
            (self.folder / f"{pid}-{name}.log").write_bytes(check.BOOT + b"\n" + CALL)
        self.session.scan(self.args, final=True)
        summary = self.session.report()
        self.assertEqual(summary["processes"], [])
        self.assertEqual({p["image"] for p in summary["unverified_traces"]},
                         {"services.exe", "svchost.exe", "other"})
        self.assertEqual(set(summary["services"].values()), {"unknown"})
        self.assertNotIn("private", json.dumps(summary))

    def test_invalid_pid_or_reparented_root_cannot_bind(self):
        session = check.Session(self.folder, "test.service")
        (self.folder / "root.pid").write_bytes(b"12345678900")
        with self.assertRaisesRegex(check.Failure, "invalid startup PID"):
            session.scan(self.args)
        with self.assertRaisesRegex(check.Failure, "unexpected session root"):
            self.session.record({11: tree()[11]._replace(parent=12)})

    def test_fatal_marker_after_last_poll(self):
        (self.folder / "11-smss.exe.log").write_bytes(b"[gbexec-nt] NtRaiseHardError(")
        with self.assertRaisesRegex(check.Failure, "unfinished fatal"):
            self.session.scan(self.args, final=True)

    def test_late_critical_exit_at_deadline_is_not_a_timeout(self):
        (self.folder / "21-winlogon.exe.log").write_bytes(
            b"[gbexec-proc] registering session=1 suspended=true\n" +
            b"[gbexec-nt] NtTerminateProcess(pid=21, h=0x0, code=0x00000400 (1024))\n")
        with patch.object(check, "check_kernel"), patch.object(check, "inspect", side_effect=ProcessLookupError), \
                self.assertRaisesRegex(check.Failure, "0x00000400"):
            check.monitor(self.args, self.session, Mock(), 42, check.time.monotonic() - 1)

    def test_driver_diagnostics_never_echo_the_message(self):
        for line in (b"WARNING: CPU: 0 PID: 7", b"gbwddm: interrupt dispatch failed", b"gbwddm: DMA fault",
                     b"glassbone: driver invoked KeBugCheckEx", b"BUG: kernel exception"):
            with patch.object(check.os, "read", return_value=b"6,12,1234,-;" + line):
                with self.assertRaisesRegex(check.Failure, "^new kernel or driver failure$"):
                    check.check_kernel(4)
        with patch.object(check.os, "read", side_effect=[b"6,2,1,-;glassbone: booted", BlockingIOError]):
            check.check_kernel(4)

    def test_launcher_is_isolated_and_bounded(self):
        command = check.command(self.args, self.session)
        self.assertTrue({"--collect", "--pipe", "--wait", "UMask=0077", "RuntimeMaxSec=22",
                         "LimitCORE=0", "TimeoutStopSec=2", "TasksMax=1024", "MemoryMax=4G",
                         "GLASSBONE_SESSION_ID=0", "GLASSBONE_BOOT_PROCESS=1", "GLASSBONE_TOKEN=system"}.issubset(command))
        self.assertEqual(command[-5:], [str(self.args.gbexec), "--sysroot", str(self.args.sysroot),
                                        "--trace", str(self.args.sysroot / "smss.exe")])

    def test_pidfd_change_aborts_without_signalling_new_owner(self):
        path = self.folder / "11-smss.exe.log"
        path.write_bytes(check.BOOT + b"\n" + CALL)
        changed = tree()[11]._replace(ticks=1000)
        with patch.object(check, "inspect", side_effect=[tree()[11], changed]), \
                patch.object(check.os, "pidfd_open", return_value=22, create=True), \
                patch.object(check.os, "close") as close:
            with self.assertRaisesRegex(check.Failure, "PID changed"):
                self.session.scan(self.args)
            close.assert_called_once_with(22)
            self.assertIsNone(self.session.pidfd)

    def test_signal_uses_only_pinned_root_and_rechecks_tail(self):
        self.session.pidfd = 77
        self.session.pins = {11: 77, 12: 78, 14: 79}
        launcher = Mock(pid=101)
        launcher.wait.return_value = 0
        result = {}
        order = []
        with patch.object(check, "check_kernel") as kernel, \
                patch.object(check.os, "open", return_value=44), patch.object(check.os, "lseek"), \
                patch.object(check.os, "O_NONBLOCK", 0, create=True), patch.object(check.os, "close") as close, \
                patch.object(check.subprocess, "Popen", return_value=launcher), patch.object(check, "monitor"), \
                patch.object(self.session, "scan") as scan, \
                patch.object(check.signal, "pidfd_send_signal", create=True) as stop:
            scan.side_effect = lambda *a, **kw: order.append("tail")
            kernel.side_effect = lambda fd: order.append("kernel")
            check.run(self.args, self.session, result)
            stop.assert_called_once_with(77, signal.SIGTERM)
            self.assertCountEqual([entry.args[0] for entry in close.call_args_list], [44, 77, 78, 79])
            scan.assert_called_once_with(self.args, final=True)
            kernel.assert_called_once_with(44)
            self.assertEqual(order, ["tail", "kernel"])
            self.assertEqual(result, {"launcher_pid": 101, "launcher_exit": 0})

    def test_kernel_fault_during_teardown_survives_earlier_boot_failure(self):
        self.session.pidfd = 77
        self.session.pins = {11: 77}
        launcher = Mock(pid=101)
        launcher.wait.return_value = 0
        with patch.object(check, "check_kernel", side_effect=check.Failure("driver failure")), \
                patch.object(check.os, "open", return_value=44), patch.object(check.os, "lseek"), \
                patch.object(check.os, "O_NONBLOCK", 0, create=True), patch.object(check.os, "close"), \
                patch.object(check.subprocess, "Popen", return_value=launcher), \
                patch.object(check, "monitor", side_effect=check.Failure("tree incomplete")), \
                patch.object(check.signal, "pidfd_send_signal", create=True) as stop, \
                self.assertRaisesRegex(check.Failure, "driver failure"):
            check.run(self.args, self.session, {})
        stop.assert_called_once_with(77, signal.SIGTERM)
        launcher.kill.assert_not_called()

    def test_early_exit_racing_teardown_cannot_pass(self):
        self.session.pidfd = 77
        launcher = Mock(pid=101)
        launcher.wait.return_value = 0
        with patch.object(check, "check_kernel"), patch.object(check.os, "open", return_value=44), \
                patch.object(check.os, "lseek"), patch.object(check.os, "O_NONBLOCK", 0, create=True), \
                patch.object(check.os, "close"), patch.object(check.subprocess, "Popen", return_value=launcher), \
                patch.object(check, "monitor"), patch.object(self.session, "scan"), \
                patch.object(check.signal, "pidfd_send_signal", side_effect=ProcessLookupError, create=True):
            with self.assertRaisesRegex(check.Failure, "exited before teardown"):
                check.run(self.args, self.session, {})

    def test_denied_pidfd_signal_cannot_skip_reaping_the_launcher(self):
        self.session.pidfd = 77
        self.session.pins = {11: 77, 13: 78}
        launcher = Mock(pid=101)
        with patch.object(check, "check_kernel") as kernel, \
                patch.object(check.os, "open", return_value=44), patch.object(check.os, "lseek"), \
                patch.object(check.os, "O_NONBLOCK", 0, create=True), patch.object(check.os, "close") as close, \
                patch.object(check.subprocess, "Popen", return_value=launcher), patch.object(check, "monitor"), \
                patch.object(check.signal, "pidfd_send_signal", side_effect=PermissionError, create=True), \
                self.assertRaises(PermissionError):
            check.run(self.args, self.session, {})
        launcher.wait.assert_called_once()
        self.assertGreater(launcher.wait.call_args.kwargs["timeout"], 0)
        self.assertCountEqual([call.args[0] for call in close.call_args_list], [44, 77, 78])
        kernel.assert_called_once_with(44)

    def test_argv_and_installation_must_match_trace_and_cgroup(self):
        proc = self.folder / "17"
        (proc / "fd").mkdir(parents=True)
        (proc / "cwd").mkdir()
        self.args.gbexec.touch()
        os.link(self.args.gbexec, proc / "exe")
        (proc / "fd/2").touch()
        trace = Mock(identity=(proc / "fd/2").stat())
        (proc / "stat").write_text("17 (a) name) S 15 " + "0 " * 17 + "150")
        (proc / "cgroup").write_text("0::/system.slice/gb-abc.service\n")
        self.args.sysroot.mkdir()
        image = self.args.sysroot / "svchost.exe"
        image.touch()
        other = self.folder / "svchost.exe"
        other.touch()

        def inspect(root, exe, *extra):
            argv = ["gbexec", "--sysroot", root, "--trace", exe, *extra]
            (proc / "cmdline").write_bytes(b"\0".join(map(os.fsencode, argv)) + b"\0")
            with patch.object(check, "PROC", self.folder):
                return check.inspect(17, "svchost.exe", trace, self.args, self.session.unit)

        self.assertEqual(inspect(self.args.sysroot, image, "-s", "rpcss"), tree()[17])
        self.assertEqual(inspect(self.args.sysroot, image, "-k", "rpcss").service, "")
        for root, exe in ((self.folder, image), (self.args.sysroot, other), (self.args.sysroot, self.args.gbexec)):
            with self.assertRaises(check.Failure):
                inspect(root, exe, image)
        (proc / "cgroup").write_text("0::/system.slice/foreign.service\n")
        with self.assertRaisesRegex(check.Failure, "outside"):
            inspect(self.args.sysroot, image)


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.args = argparse.Namespace(gbexec=Path("gbexec"), sysroot=Path("System32"), timeout=20,
                                       scm_probe=None, endpoint_samples=Path("endpoint samples"),
                                       keep_traces=True, trace_parent=Path("private"))
        self.session = check.Session(Path("session"), "test.service")
        self.session.root, self.session.traces = 11, traces()
        self.session.record(tree())
        self.session.pins = {pid: 100 + pid for pid in tree()}
        self.session.pidfd = self.session.pins[11]
        self.session.ready(check.time.monotonic() - 1)
        self.launcher = Mock(pid=80)
        self.launcher.poll.return_value = None

    def test_only_a_live_pinned_pair_from_the_same_boot_can_start_probes(self):
        with patch.object(check.select, "select", return_value=([], [], [])) as poll:
            self.assertEqual(self.session.client_servers(), (13, 19))
            for pid in (11, 13, 19):
                pin = self.session.pins.pop(pid)
                self.assertIsNone(self.session.client_servers())
                self.session.pins[pid] = pin
                process = self.session.live.pop(pid)
                self.assertIsNone(self.session.client_servers())
                self.session.live[pid] = process
            for pid in (11, 12, 13, 18, 19):
                trace = self.session.traces[pid]
                trace.executing = False
                self.assertIsNone(self.session.client_servers())
                trace.executing = True
            self.session.live[19] = tree()[19]._replace(parent=12)
            self.assertIsNone(self.session.client_servers())
            self.session.live[19] = tree()[19]
            self.session.live.pop(18)  # Authenticated temporary SMSS may have retired.
            self.assertEqual(self.session.client_servers(), (13, 19))
            poll.return_value = ([119], [], [])
            self.assertIsNone(self.session.client_servers())

    def observe(self, run, scan=None, scm=None):
        def poll(readable, _write, _except, timeout):
            if timeout:
                check.time.sleep(0.002)
            return [], [], []

        with patch.object(check, "endpoint_runner", return_value=run), \
                patch.object(check, "check_kernel"), \
                patch.object(check, "query_scm", scm or Mock(return_value=True)), \
                patch.object(self.session, "scan", side_effect=scan), \
                patch.object(check.select, "select", side_effect=poll):
            check.monitor(self.args, self.session, self.launcher, 42, check.time.monotonic() + 5)

    def test_both_probes_use_the_same_installation_but_separate_ownership(self):
        calls = {}
        paired = threading.Barrier(2, timeout=2)

        def run(options, kind, result):
            calls[kind] = options
            paired.wait()
            result.update(passed=True, launcher_pid=301 if kind == "audio" else 302, unit="unit-" + kind)

        self.observe(run)
        endpoints = self.session.report()["endpoints"]
        self.assertTrue(endpoints["passed"])
        self.assertEqual(endpoints["csrss_pids"], [13, 19])
        self.assertEqual(set(calls), {"audio", "network"})
        for kind, options in calls.items():
            self.assertEqual(options.samples, self.args.endpoint_samples)
            self.assertEqual(options.gbexec, self.args.gbexec)
            self.assertEqual(options.sysroot, self.args.sysroot)
            self.assertEqual(options.trace_parent, self.args.trace_parent)
            self.assertTrue(options.keep_traces)
            self.assertIn(options.timeout, range(1, 6))
            self.assertEqual(endpoints[kind]["unit"], "unit-" + kind)
        self.assertEqual(self.session.report()["probe_pids"], [])
        self.launcher.kill.assert_not_called()

    def test_adjacent_verifier_rejects_missing_samples_before_launch(self):
        run = check.endpoint_runner()
        with tempfile.TemporaryDirectory() as directory, patch.object(check.subprocess, "Popen") as start:
            self.args.samples = Path(directory)
            for kind, image in (("network", "winsock_echo.exe"), ("audio", "wasapi_render.exe")):
                with self.assertRaisesRegex(ValueError, image):
                    run(self.args, kind, {})
        start.assert_not_called()

    def test_cli_rejects_incomplete_probe_directory_before_starting_smss(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(check, "run") as boot:
            root = Path(directory)
            for name in ("gbexec", "smss.exe", "winsock_echo.exe"):
                (root / name).touch()
            argv = [str(SCRIPT), "--gbexec", str(root / "gbexec"), "--sysroot", str(root),
                    "--trace-parent", str(root), "--endpoint-samples", str(root)]
            with patch.object(check.sys, "argv", argv), patch.object(check.sys, "stderr"), \
                    self.assertRaises(SystemExit) as err:
                check.main()
            self.assertEqual(err.exception.code, 2)
            boot.assert_not_called()
            (root / "wasapi_render.exe").touch()
            boot.side_effect = check.Failure("stop after argument validation")
            with patch.object(check.sys, "argv", argv), patch("builtins.print"):
                self.assertEqual(check.main(), 1)
            self.assertEqual(boot.call_args.args[0].endpoint_samples, root.resolve())

    def test_failed_audio_cannot_pass_with_a_live_boot_tree_or_scm(self):
        self.args.scm_probe = Path("scm_status.exe")
        scm = Mock(return_value=True)

        def run(options, kind, result):
            if kind == "audio":
                raise check.subprocess.TimeoutExpired("private launch args", options.timeout)
            result.update(passed=True, echo_verified=True)

        with self.assertRaisesRegex(check.Failure, "endpoint"):
            self.observe(run, scm=scm)
        self.assertTrue(scm.called)
        endpoints = self.session.report()["endpoints"]
        self.assertFalse(endpoints["passed"])
        self.assertTrue(endpoints["network"]["echo_verified"])
        self.assertFalse(endpoints["audio"]["passed"])
        self.assertNotIn("private", json.dumps(endpoints))

    def test_evidence_survives_later_boot_failure_before_scm_ready(self):
        self.session.live.pop(15)
        release = threading.Event()

        def run(options, kind, result):
            self.assertTrue(release.wait(2))
            result.update(passed=kind == "network", pid=302 if kind == "network" else 303)

        def scan(args):
            if getattr(self.session, "endpoints", {}).get("csrss_pids"):
                release.set()
                raise check.Failure("services.exe exited")

        with self.assertRaisesRegex(check.Failure, "services.exe exited"):
            self.observe(run, scan=scan)
        endpoints = self.session.report()["endpoints"]
        self.assertTrue(endpoints["network"]["passed"])
        self.assertEqual(endpoints["audio"]["pid"], 303)
        self.assertFalse(endpoints["passed"])
        self.assertEqual(self.session.report()["services"]["RpcSs"], "unknown")

    def test_missing_session_prevents_launch(self):
        self.session.live.pop(19)
        self.launcher.poll.side_effect = [None, 1]
        run = Mock()
        with self.assertRaisesRegex(check.Failure, "unit exited"):
            self.observe(run)
        run.assert_not_called()
        self.assertFalse(self.session.report()["endpoints"]["passed"])

    def test_recheck_scm_after_pending_probes_and_never_relaunch_them(self):
        self.args.scm_probe = Path("scm_status.exe")
        release = threading.Event()
        launched = []

        def run(options, kind, result):
            launched.append(kind)
            result.update(passed=release.wait(2))

        def query(*args):
            if release.is_set():
                raise check.Failure("changed service host")
            release.set()
            return True

        with self.assertRaisesRegex(check.Failure, "changed service host"):
            self.observe(run, scm=query)
        self.assertCountEqual(launched, ["network", "audio"])
        self.assertTrue(self.session.report()["endpoints"]["passed"])

    def test_a_new_csrss_cannot_inherit_an_earlier_probe(self):
        self.session.live.pop(15)
        run = Mock()

        def scan(args):
            if self.session.endpoints["csrss_pids"]:
                self.session.live.pop(19)
                replacement = tree()[19]._replace(pid=25)
                self.session.live[25] = self.session.seen[25] = replacement
                self.session.traces[25] = traces()[19]
                self.session.pins[25] = 125

        with self.assertRaisesRegex(check.Failure, "CSRSS identity"):
            self.observe(run, scan=scan)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(self.session.report()["endpoints"]["csrss_pids"], [13, 19])

    def test_lost_csrss_pin_during_last_scm_query_cannot_pass(self):
        self.args.scm_probe = Path("scm_status.exe")

        def run(options, kind, result):
            result.update(passed=True)

        def query(*args):
            if self.session.endpoints["passed"]:
                self.session.pins.pop(19)
            return True

        with self.assertRaisesRegex(check.Failure, "CSRSS|boot tree"):
            self.observe(run, scm=query)


class WorkerTests(unittest.TestCase):
    """Model a pinned CSRSS thread group whose initial thread has called SYS_exit."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.proc = self.folder / "proc" / "13"
        self.worker = self.proc / "task" / "35"
        self.args = argparse.Namespace(gbexec=self.folder / "gbexec", sysroot=self.folder / "System32")
        self.args.gbexec.touch()
        self.args.sysroot.mkdir()
        image = self.args.sysroot / "csrss.exe"
        image.touch()
        self.trace = traces()[13]
        self.trace.path = self.folder / "logs" / "13-csrss.exe.log"
        self.trace.path.parent.mkdir()
        self.trace.path.write_bytes(check.BOOT + b"\n" + CALL)
        self.trace.identity = self.trace.path.stat()
        self.unit = "gb-abc.service"
        self.pin = 113
        argv = [self.args.gbexec, "--sysroot", self.args.sysroot, "--trace", image]
        for task in (self.proc, self.worker):
            (task / "fd").mkdir(parents=True)
            os.link(self.args.gbexec, task / "exe")
            os.link(self.trace.path, task / "fd/2")
            (task / "cmdline").write_bytes(b"\0".join(map(os.fsencode, argv)) + b"\0")
            (task / "cgroup").write_text("0::/system.slice/gb-abc.service\n")
        self.stat(self.proc, "S", 120)
        self.stat(self.worker, "S", 141)
        self.status()
        self.cwd = self.args.sysroot
        # Imitate procfs cwd links without requiring Windows symlink privileges.
        original = Path.stat

        def proc_stat(path, *a, **kwargs):
            if path.name == "cwd":
                path = self.args.sysroot if path.parent == self.proc else self.cwd
            return original(path, *a, **kwargs)

        for item in (patch.object(check, "PROC", self.folder / "proc"), patch.object(Path, "stat", proc_stat)):
            item.start()
            self.addCleanup(item.stop)
        select = patch.object(check.select, "select", return_value=([], [], []))
        self.poll = select.start()
        self.addCleanup(select.stop)
        self.assertEqual(check.inspect(13, "csrss.exe", self.trace, self.args, self.unit), tree()[13])
        self.stat(self.proc, "Z", 120)
        (self.proc / "exe").unlink()
        (self.proc / "fd/2").unlink()
        (self.proc / "cmdline").write_bytes(b"")

    @staticmethod
    def stat(task, state, ticks, parent=12):
        (task / "stat").write_text(f"{task.name} (c)srss.exe) {state} {parent} " + "0 " * 17 + str(ticks))

    def status(self, tgid=13, tid=35, parent=12):
        (self.worker / "status").write_text(f"Name:\tcsrss.exe\nTgid:\t{tgid}\nPid:\t{tid}\nPPid:\t{parent}\n")

    def inspect(self, fd=113):
        return check.inspect(13, "csrss.exe", self.trace, self.args, self.unit, fd)

    def test_last_worker_proves_group_lifetime_without_changing_identity(self):
        self.trace.observe(b"[gbexec-nt] NtTerminateThread (ssn=0x53, a0=0x0, a1=0x0)", None)
        self.assertEqual(self.inspect(), tree()[13])
        self.assertEqual(self.trace.diagnostic()["last_verified_worker_tid"], 35)
        self.assertIsNone(self.trace.nt_exit)
        self.stat(self.proc, "Z", 120, parent=1)
        self.stat(self.worker, "S", 141, parent=1)
        self.status(parent=1)
        self.assertEqual(self.inspect(), tree()[13]._replace(parent=1))

    def test_zombie_needs_live_group_pin_and_matching_leader(self):
        with self.assertRaises(ProcessLookupError):
            self.inspect(None)
        self.poll.return_value = ([self.pin], [], [])
        with self.assertRaises(ProcessLookupError):
            self.inspect()
        self.poll.return_value = ([], [], [])
        self.stat(self.proc, "Z", 122)
        with self.assertRaises(check.Failure):
            self.inspect()

    def test_worker_requires_matching_group_parent_tid_and_lifetime(self):
        for fields in ({"tgid": 15}, {"tid": 40}, {"parent": 33}):
            self.status(**fields)
            with self.subTest(**fields), self.assertRaises(check.Failure):
                self.inspect()
        self.status()
        for parent, ticks in ((32, 141), (12, 110)):
            self.stat(self.worker, "S", ticks, parent=parent)
            with self.assertRaises(check.Failure):
                self.inspect()
        self.stat(self.worker, "Z", 141)
        with self.assertRaises(ProcessLookupError):
            self.inspect()

    def test_worker_requires_identical_loader_installation_argv_trace_cwd_cgroup(self):
        self.cwd = self.folder
        with self.assertRaises(check.Failure):
            self.inspect()
        self.cwd = self.args.sysroot
        for entry, bad in (("cmdline", (self.worker / "cmdline").read_bytes() + b"extra\0"),
                           ("cgroup", b"0::/system.slice/some-other.service\n"),
                           ("exe", b"foreign"), ("fd/2", b"other trace")):
            file = self.worker / entry
            saved = file.with_name(file.name + ".saved")
            file.rename(saved)
            file.write_bytes(bad)
            with self.subTest(entry=entry), self.assertRaises(check.Failure):
                self.inspect()
            file.unlink()
            saved.rename(file)

    def test_worker_disappearing_mid_sample_never_proves_liveness(self):
        self.poll.side_effect = [([], [], []), ([self.pin], [], [])]
        with self.assertRaises(ProcessLookupError):
            self.inspect()

    def test_session_preserves_pin_across_worker_turnover_then_detects_last_exit(self):
        session = check.Session(self.trace.path.parent, self.unit)
        session.root, session.pins[13] = 11, self.pin
        session.traces[13], session.seen[13] = self.trace, tree()[13]
        self.trace.position = self.trace.path.stat().st_size
        # The fixture's fd links are hard links. Their inode matches the log,
        # but their link count cannot serve as a private guest log.
        with patch.object(self.trace, "scan", side_effect=lambda remaining, *a: remaining), \
                patch.object(check.os, "pidfd_open", create=True) as reopen:
            session.scan(self.args)
            self.assertEqual(session.live[13], tree()[13])
            old = self.worker
            self.worker = old.with_name("36")
            old.rename(self.worker)
            old.mkdir()
            self.stat(old, "Z", 141)
            self.stat(self.worker, "S", 152)
            self.status(tid=36)
            session.scan(self.args)
            self.assertEqual(session.live[13], tree()[13])
            self.assertEqual(session.report()["processes"][0]["last_verified_worker_tid"], 36)
            self.stat(self.worker, "Z", 152)
            with self.assertRaisesRegex(check.Failure, "csrss.exe PID 13 session 0 exited"):
                session.scan(self.args)
            reopen.assert_not_called()

    def test_group_or_worker_reuse_during_inspection_is_rejected(self):
        actual = check.inspect_image
        for changed in (self.proc, self.worker):
            self.stat(self.proc, "Z", 120)
            self.stat(self.worker, "S", 141)

            def inspect_image(*args):
                result = actual(*args)
                self.stat(changed, "Z" if changed == self.proc else "S", 200)
                return result

            with patch.object(check, "inspect_image", side_effect=inspect_image), \
                    self.assertRaisesRegex(check.Failure, "identity changed"):
                self.inspect()

    def test_temporary_parent_retires_during_the_worker_sample(self):
        actual = check.task_stat

        def adoption(task):
            snapshot = actual(task)
            if task == self.worker:
                self.stat(self.proc, "Z", 120, parent=1)
                self.stat(self.worker, "S", 141, parent=1)
                self.status(parent=1)
            return snapshot

        with patch.object(check, "task_stat", side_effect=adoption):
            self.assertEqual(self.inspect(), tree()[13])

    def test_early_leader_exit_requires_a_previously_verified_binding(self):
        self.trace.binding = None
        with self.assertRaises(ProcessLookupError):
            self.inspect()


def packet(*, pid=20, sid=0, session_error=0, manager_error=0, close_error=0, rows=None):
    data = check.HEADER.pack(b"SCM1", 1056, 16, pid << 2, sid, session_error, manager_error, close_error)
    for name in check.SERVICES:
        # Default to one verified shared service host.
        fields = dict(label=name.encode(), opened=0, queried=0, state=4, kind=0x20,
                      code=0, host=17 << 2, session=0, session_error=0)
        fields.update((rows or {}).get(name, {}))
        data += check.ROW.pack(*fields.values())
    return data


class ScmTests(unittest.TestCase):
    def setUp(self):
        self.live = tree()
        self.live[17] = self.live[17]._replace(service="")
        self.session = check.Session(Path("."), "test.service")
        self.session.root = 11
        self.session.record(self.live)
        self.session.traces = traces()
        probe = self.session.traces[20] = check.Trace(Path("20-scm_status.exe.log"))
        probe.boot = probe.executing = True
        probe.session, probe.suspended = 0, False
        self.session.ready(check.time.monotonic() - 1)
        self.args = argparse.Namespace(gbexec=Path("gbexec"), sysroot=Path("System32"),
                                       scm_probe=Path("scm_status.exe"))

    def decode(self, data, after=None):
        return check.decode_scm(data, 20, self.live, self.live if after is None else after, 15)

    def test_c_probe_is_query_only_and_matches_the_protocol(self):
        source = (SCRIPT.parents[1] / "samples/scm_status/scm_status.c").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'L"(\w+)"', source), list(check.SERVICES))
        self.assertIn("OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)", source)
        self.assertIn("OpenServiceW(manager, name, SERVICE_QUERY_STATUS)", source)
        self.assertIn("QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO", source)
        self.assertNotRegex(source, r"\b(?:StartService|ControlService|CreateService|ChangeServiceConfig|DeleteService)")
        self.assertEqual(check.PACKET_SIZE, 1056)

    def test_all_services_need_direct_confirmed_replies(self):
        result = self.decode(packet())
        self.assertEqual(result["verified"], 16)
        self.assertEqual(result["states"], dict.fromkeys(check.SERVICES, "running"))
        self.assertEqual(result["host_pids"], dict.fromkeys(check.SERVICES, 17))
        self.assertEqual(result["errors"], {})

    def test_api_errors_pending_and_stopped_are_distinct(self):
        result = self.decode(packet(rows={
            "LSM": {"opened": 1060}, "RpcSs": {"queried": 5},
            "Power": {"state": 1, "code": 1067}, "Themes": {"state": 2},
            "UserManager": {"session_error": 87},
        }))
        self.assertEqual(result["verified"], 11)
        self.assertEqual(result["errors"]["LSM"], {"open": 1060})
        self.assertEqual(result["errors"]["RpcSs"], {"query": 5})
        self.assertEqual(result["errors"]["UserManager"], {"session": 87})
        self.assertEqual(result["states"]["Power"], "stopped")
        self.assertEqual(result["win32_exit"]["Power"], 1067)
        self.assertEqual(result["states"]["Themes"], "start_pending")
        self.assertNotIn("Themes", result["host_pids"])

    def test_wrong_observer_session_or_unavailable_manager_never_count(self):
        for fields in [{"sid": 1}, {"sid": 0xffffffff}, {"session_error": 5}, {"manager_error": 1722}]:
            result = self.decode(packet(**fields))
            self.assertEqual(result["verified"], 0)
            self.assertEqual(set(result["states"].values()), {"unknown"})

    def test_truncated_stale_or_contradictory_data_is_rejected(self):
        for data in (packet()[:-1], packet() + b"\0", packet(pid=19),
                     packet(rows={"Power": {"label": b"LSM"}}),
                     packet(rows={"Power": {"state": 99}}),
                     packet(rows={"Power": {"kind": 0x10}})):
            with self.assertRaises(check.Failure):
                self.decode(data)

    def test_host_pid_and_session_require_continuity_in_this_tree(self):
        for fields in [{"host": 0}, {"host": 4}, {"host": 69}, {"host": 999 << 2},
                       {"host": 15 << 2}, {"kind": 1}, {"session": 1}]:
            result = self.decode(packet(rows={"Power": fields}))
            self.assertEqual(result["states"]["Power"], "unknown")
            self.assertEqual(result["verified"], 15)
        for changed in [self.live[17]._replace(ticks=999), self.live[17]._replace(parent=1)]:
            self.assertEqual(self.decode(packet(), self.live | {17: changed})["verified"], 0)
        self.assertEqual(self.decode(packet(), {15: self.live[15]})["verified"], 0)
        with self.assertRaisesRegex(check.Failure, "SCM process changed"):
            self.decode(packet(), self.live | {15: self.live[15]._replace(ticks=999)})
        self.live[17] = self.live[17]._replace(service="RpcSs")
        self.assertEqual(self.decode(packet())["host_pids"], {"RpcSs": 17})

    def test_split_svchost_service_win32_type_requires_dedicated_host(self):
        self.live[22] = P(22, 15, 160, "svchost.exe", "Themes")
        result = self.decode(packet(rows={"Themes": {"kind": 0x30, "host": 22 << 2}}))
        self.assertEqual(result["verified"], 16)
        self.assertEqual(result["states"]["Themes"], "running")
        self.assertEqual(result["host_pids"]["Themes"], 22)
        self.assertEqual(result["errors"], {})

        # Two services claiming the same host PID with split-svchost type 0x30 must fail.
        self.live[22] = P(22, 15, 160, "svchost.exe", "")
        with self.assertRaisesRegex(check.Failure, "contradictory exclusive service host"):
            self.decode(packet(rows={
                "Themes": {"kind": 0x30, "host": 22 << 2},
                "ProfSvc": {"kind": 0x30, "host": 22 << 2},
            }))

        # Sharing an existing 0x20 host PID with a 0x30 service must also fail.
        with self.assertRaisesRegex(check.Failure, "contradictory exclusive service host"):
            self.decode(packet(rows={"Themes": {"kind": 0x30, "host": 17 << 2}}))

        # Non-Win32 service types (0 and 1) remain rejected.
        for bad_kind in (0, 1):
            res = self.decode(packet(rows={"Themes": {"kind": bad_kind, "host": 22 << 2}}))
            self.assertEqual(res["states"]["Themes"], "unknown")
            self.assertEqual(res["errors"]["Themes"], "wrong session or service type")
            self.assertEqual(res["verified"], 15)

    def query(self, data, rc=0):
        self.child = Mock(pid=20)
        self.child.poll.side_effect = [None, rc, rc]
        self.child.stdout.read.side_effect = [data[:300], data[300:]]
        launcher = Mock()
        launcher.poll.return_value = None
        with patch.object(check.subprocess, "Popen", return_value=self.child) as popen, \
                patch.object(check.os, "set_blocking"), patch.object(self.session, "scan"), \
                patch.object(check, "check_kernel"), patch.object(check.select, "select"):
            success = check.query_scm(self.args, self.session, launcher, 42, check.time.monotonic() + 3)
            self.assertEqual(popen.call_args.args[0], [self.args.gbexec, "--sysroot", self.args.sysroot,
                                                      "--trace", "--detached", self.args.scm_probe])
            self.assertEqual(popen.call_args.kwargs["env"]["GLASSBONE_SESSION_ID"], "0")
            return success

    def test_query_accepts_a_single_complete_packet_with_native_trace(self):
        self.assertTrue(self.query(packet()))
        self.assertEqual(self.session.report()["probe_pids"], [20])
        self.assertEqual(self.session.report()["unverified_traces"], [])
        self.assertEqual(self.session.report()["scm"]["verified"], 16)
        self.child.kill.assert_not_called()

    def test_no_carryover_across_partial_snapshots(self):
        self.assertFalse(self.query(packet(rows={"LSM": {"state": 2}})))
        self.assertFalse(self.query(packet(rows={"UserManager": {"state": 2}})))
        self.assertEqual(self.session.report()["scm"]["verified"], 15)
        self.assertEqual(self.session.report()["services"]["UserManager"], "start_pending")
        with self.assertRaisesRegex(check.Failure, "incomplete"):
            self.query(packet()[:120])
        self.assertIsNone(self.session.report()["scm"])
        self.assertEqual(set(self.session.report()["services"].values()), {"unknown"})

    def test_query_requires_clean_process_exit_and_trace(self):
        self.assertFalse(self.query(packet(), rc=1))
        self.assertFalse(self.query(packet(close_error=6)))
        with self.assertRaisesRegex(check.Failure, "abnormally"):
            self.query(packet(), rc=2)
        self.session.traces[20].executing = False
        with self.assertRaisesRegex(check.Failure, "native trace"):
            self.query(packet())

    def test_session_trace_must_agree_with_probe_and_host_reply(self):
        self.session.traces[17].session = 1
        self.assertFalse(self.query(packet()))
        self.assertEqual(self.session.scm["verified"], 0)
        self.session.traces[17].session = 0
        self.session.traces[20].session = 1
        with self.assertRaisesRegex(check.Failure, "native trace"):
            self.query(packet())

    def test_changed_session_aborts_only_the_owned_client(self):
        self.session.live.pop(16)
        with self.assertRaisesRegex(check.Failure, "tree changed"):
            self.query(packet(), rc=None)
        self.child.kill.assert_called_once_with()
        self.child.wait.assert_called_once_with(timeout=2)


if __name__ == "__main__":
    unittest.main()
