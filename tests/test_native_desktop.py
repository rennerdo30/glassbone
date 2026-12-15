# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the desktop evidence rules without starting applications or a presenter."""

import importlib.util
import io
import json
import time
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-native-desktop.py"
SPEC = importlib.util.spec_from_file_location("check_desktop", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)

PRESENT = b"[gbexec-w32] NtGdiDdDDIPresent (ssn=0x1234, a0=0x1, a1=0x2) -> 0x0\n"


class DesktopEvidence(unittest.TestCase):
    def setUp(self):
        self.desktop = check.Desktop(41, 42)
        self.lines = []
        self.ms = 0
        self.meta = {}
        self.send("connected", publisher_pid=80)

    def send(self, event, **fields):
        self.ms += 1
        data = dict(event=event, mode="windows", ms=self.ms, **fields)
        self.lines.append(json.dumps(data).encode() + b"\n")
        self.desktop.accept(data)

    def frame(self, pid, index=1, **changes):
        fields = dict(pid=pid << 2, hwnd=100 + pid, frames=index, updates=index - 1,
                      width=100, height=80, visible_pixels=4000, nonzero_pixels=2000, flags=0)
        fields.update(changes)
        metadata = {k: v for k, v in fields.items() if k not in ("frames", "updates")}
        if self.meta.get(fields["hwnd"]) != metadata:
            self.send("window", **metadata)
            self.meta[fields["hwnd"]] = metadata
        self.send("frame", **fields)

    def action(self, pid, **changes):
        fields = dict(pid=pid << 2, hwnd=100 + pid, frames=1, updates=0,
                      kind="keyboard", action="key", delivered=True)
        self.send("input", **(fields | changes))

    def both(self):
        self.frame(41)
        self.frame(42)
        self.assertTrue(self.desktop.ready)

    def test_live_progress_requires_both_inputs_and_fresh_heartbeat(self):
        self.both()
        self.action(41)
        self.frame(41, 2)
        self.send("heartbeat", publisher_pid=80)
        self.assertFalse(self.desktop.complete)
        self.action(42)
        self.frame(42, 2)
        self.assertFalse(self.desktop.complete)
        self.send("heartbeat", publisher_pid=80)
        self.assertTrue(self.desktop.complete)
        self.assertEqual(self.desktop.evidence()["winver"]["response_ms"], 1)
        self.assertEqual(self.desktop.evidence()["regedit"]["visible_pixels"], 4000)

    def test_reject_wrong_pid_and_occluded_blank_or_ineligible_windows(self):
        self.frame(41)
        self.frame(43)
        self.frame(42, hwnd=110, visible_pixels=0, nonzero_pixels=0)
        self.frame(42, hwnd=111, nonzero_pixels=0)
        for flags in (1, 2, 8):
            self.frame(42, hwnd=120 + flags, flags=flags)
        self.assertFalse(self.desktop.ready)
        self.send("frame", pid=42, hwnd=142, frames=1, updates=0, flags=0, width=16,
                  height=16, visible_pixels=256, nonzero_pixels=128)
        self.assertFalse(self.desktop.ready)

    def test_no_stale_static_or_inflight_response(self):
        self.both()
        self.action(41, frames=2, updates=1)
        self.frame(41, 2)
        self.frame(41, 3, updates=1)
        self.action(42, delivered=False)
        self.frame(42, 2)
        self.send("heartbeat", publisher_pid=80)
        self.assertFalse(self.desktop.changed)
        self.frame(41, 4, updates=2)
        self.assertEqual(len(self.desktop.changed), 1)

    def test_no_mixing_windows_or_epochs(self):
        self.frame(41)
        self.action(41)
        self.frame(42)
        self.frame(41, 2)
        self.action(42)
        self.frame(42, 2, hwnd=888)
        self.assertFalse(self.desktop.changed)
        self.action(41, frames=2, updates=1)
        self.frame(41, 3)
        self.assertTrue(self.desktop.changed)
        self.send("window_removed", pid=42 << 2, hwnd=142)
        self.assertFalse(self.desktop.ready)
        self.assertFalse(self.desktop.changed)

    def test_reject_bad_metadata_stale_publisher_and_premature_exit(self):
        self.both()
        with self.assertRaises(check.Failure):
            self.send("heartbeat", publisher_pid=88)
        with self.assertRaises(check.Failure):
            self.frame(41, 2, updates=True)
        with self.assertRaises(check.Failure):
            self.frame(42, 2, visible_pixels=10000)
        with self.assertRaises(check.Failure):
            self.send("disconnected", ok=True)

    def test_late_callback_cannot_resurrect_a_hidden_or_removed_window(self):
        self.both()
        self.send("window", **(self.meta[141] | dict(visible_pixels=0, nonzero_pixels=0)))
        self.send("frame", **self.meta[141], frames=2, updates=1)
        self.assertFalse(self.desktop.ready)
        self.send("window", **self.meta[141])
        self.send("frame", **self.meta[141], frames=3, updates=1)
        self.assertTrue(self.desktop.ready)
        self.send("window_removed", pid=41 << 2, hwnd=141)
        self.send("frame", **self.meta[141], frames=4, updates=2)
        self.assertFalse(self.desktop.ready)

    def test_ignore_old_inputs_resize_and_motion(self):
        self.both()
        self.action(41)
        self.action(42, action="motion")
        self.ms += 5000
        self.frame(41, 2)
        self.frame(42, 2)
        self.action(41, frames=2, updates=1)
        self.frame(41, 3, width=101)
        self.assertFalse(self.desktop.changed)

    def test_reject_foreign_command_and_loader_options(self):
        valid = ["--sysroot", "/win/System32", "--trace", "/win/System32/winver.exe"]
        self.assertEqual(check.loader_image(valid), ("/win/System32", "/win/System32/winver.exe"))
        foreign = ["--sysroot", "/win/System32", "/tmp/other.exe", *valid]
        self.assertEqual(check.loader_image(foreign), ("/win/System32", "/tmp/other.exe"))
        for invalid in (["--other", *valid], ["--sysroot"], [valid[-1]], []):
            with self.assertRaises(check.Failure):
                check.loader_image(invalid)

    def test_dwm_rejects_loader_aborts_and_dispatched_hard_errors(self):
        for line in (b"thread 'main' (20) panicked at private.rs:42:",
                     b"thread caused non-unwinding panic. aborting.",
                     b"fatal runtime error: private",
                     b"[gbexec-nt] NtRaiseHardError (ssn=0x1234, a0=0xc000021a)"):
            with self.subTest(line=line), self.assertRaises(check.Failure):
                stream = io.BytesIO()
                reader = check.DwmTrace(stream)
                stream.write(PRESENT + line + b"\n")
                stream.seek(0)
                reader.read()

    def test_dwm_trace_skips_history_and_counts_only_completed_successes(self):
        trace = io.BytesIO(PRESENT * 5)
        trace.seek(0, 2)
        buf = check.DwmTrace(trace)
        self.assertEqual(buf.read(), 0)

        def append(data):
            pos = trace.tell()
            trace.seek(0, 2)
            trace.write(data)
            trace.seek(pos)
            return buf.read()

        self.assertEqual(append(PRESENT.replace(b" -> 0x0", b" -> 0xc0000001")), 0)
        self.assertEqual(append(PRESENT.replace(b"Present ", b"PresentHistory ")), 0)
        self.assertEqual(append(PRESENT[:-1]), 0)
        self.assertEqual(append(b"\n" + PRESENT), 2)
        self.assertEqual(append(PRESENT + b"partial"), 3)
        buf.reset()
        self.assertEqual(append(b" line\n"), 0)
        with self.assertRaises(check.Failure):
            append(b"[gbexec-nt] NtRaiseHardError(status=0xc000021a, nparams=1)\n")

    def test_capture_errors_and_unacknowledged_shutdown(self):
        self.send("capture_failed", pid=900, hwnd=1)
        with self.assertRaises(check.Failure):
            self.send("capture_failed", pid=41 << 2, hwnd=141)
        self.desktop.stopping = True
        with self.assertRaises(check.Failure):
            self.send("disconnected", ok=False)
        self.send("disconnected", ok=True)
        self.assertTrue(self.desktop.stopped)
        with self.assertRaises(check.Failure):
            self.send("heartbeat", publisher_pid=80)

    def test_framed_stream_and_owned_shutdown(self):
        self.both()
        opened = b"".join(self.lines)
        self.lines.clear()
        for pid in (41, 42):
            self.action(pid)
            self.frame(pid, 2)
        self.send("heartbeat", publisher_pid=80)
        self.desktop.stopping = True
        self.send("disconnected", ok=True)
        closing = self.lines[-1]

        def exercise(presents=2, status=0, end=closing, dwm_exits=False):
            stream = io.BytesIO(PRESENT * 6)
            trace = check.DwmTrace(stream)
            proc = Mock(pid=90, stdin=io.BytesIO())
            proc.wait.return_value = status
            proc.poll.return_value = None
            desktop = check.Desktop(41, 42)

            def verify():
                if dwm_exits and desktop.stopped:
                    raise check.Failure("DWM exited")

            def packets():
                yield opened[:17]
                yield opened[17:]
                position = stream.tell()
                stream.write(PRESENT * presents)
                stream.seek(position)
                yield b"".join(self.lines[:-2])
                yield self.lines[-2]
                yield end
                yield b""

            with patch.object(check.select, "select", return_value=([1], [], [])), \
                    patch.object(check.os, "read", side_effect=packets()), \
                    patch.object(check, "drain_kernel"), patch.object(check, "report") as report:
                check.monitor(proc, desktop, trace, verify, 3, time.monotonic() + 2)
                self.assertTrue(proc.stdin.closed)
                self.assertEqual(report.call_args.args[0], "passed")
                self.assertEqual(report.call_args.kwargs["dwm_presents"], 2)

        exercise()
        for invalid in (dict(presents=1), dict(status=1), dict(end=b""), dict(dwm_exits=True)):
            with self.subTest(invalid=invalid), self.assertRaises(check.Failure):
                exercise(**invalid)

    def test_kernel_diagnostics(self):
        check.check_record(b"6,12,345,-;glassbone: gbwddm: CreateContext(node=0)\n")
        for data in (b"BUG: kernel NULL pointer dereference", b"glassbone: DRIVER BUG",
                     b"gbwddm: DMA fault", b"glassbone: gbwddm: interrupt dispatch failed",
                     b"glassbone: KeBugCheckEx(0x1)", b"WARNING: CPU: 1 PID: 10"):
            with self.subTest(data=data), self.assertRaises(check.Failure):
                check.check_record(b"6,13,345,-;" + data)

    def test_exited_or_reused_dwm_and_wrong_tree_fail(self):
        table = {41: (12, 200), 12: (6, 100), 6: (1, 10)}
        with patch.object(check, "identity", side_effect=table.__getitem__):
            check.check_tree(41, (12, 200), 6)
            with self.assertRaises(check.Failure):
                check.check_tree(41, (12, 200), 7)
            table[41] = (12, 300)
            with self.assertRaises(check.Failure):
                check.check_tree(41, (12, 200), 6)
            with patch.object(check, "identity", side_effect=ProcessLookupError):
                with self.assertRaises((OSError, check.Failure)):
                    check.check_tree(41, (12, 200), 6)


if __name__ == "__main__":
    unittest.main()
