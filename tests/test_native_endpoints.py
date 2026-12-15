# SPDX-License-Identifier: GPL-2.0-only
"""Check endpoint verdicts and both sides of the loopback protocol in isolation."""

import importlib.util
from pathlib import Path
import socket
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-native-endpoints.py"
SPEC = importlib.util.spec_from_file_location("check_endpoints", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

BOOT = b"[gbexec] booting real Windows 11 ntdll!LdrInitializeThunk (mode=Native/PE32+)\n"
WS = BOOT + b"[gbexec-nt] MappedImage('WS2_32.dll' @ 0x1, size=0x40)\n"
AUDIO = (BOOT + b"[gbexec-nt] MappedImage('MMDevAPI.dll' @ 0x1, size=0x80)\n"
         b"[gbexec-nt] MappedImage('AudioSes.dll' @ 0x2, size=0x40)\n")
ECHO = b"GBEP winsock.echo 00000000 00000020\n"
ACTIVE = b"GBEP audio.active 00000000 00000002\n"
OPEN = b"GBEP audio.render 00000000 00000100\n"


class Endpoints(unittest.TestCase):
    def test_both_native_paths(self):
        net = probe.verdict("network", 0, ECHO, WS, True)
        audio = probe.verdict("audio", 0, ACTIVE + OPEN, AUDIO, False)
        self.assertTrue(net["passed"])
        self.assertTrue(audio["passed"])
        self.assertEqual(audio["active_endpoints"], 2)
        self.assertEqual(audio["render_buffer_frames"], 256)

    def test_absent_real_loader_or_mapping_wrong_exit_and_hard_error(self):
        for trace in (BOOT, WS.replace(BOOT, b""), WS + b"[gbexec] CRASH\n",
                      WS + b"thread 'main' (10) panicked at private.rs:32:1:\n",
                      WS + b"[gbexec-nt] NtRaiseHardError(status=0xc0000003)\n"):
            with self.subTest(trace=trace):
                self.assertFalse(probe.verdict("network", 0, ECHO, trace, True)["passed"])
        self.assertFalse(probe.verdict("network", 1, ECHO, WS, True)["passed"])
        self.assertFalse(probe.verdict("network", 0, ECHO, WS, False)["passed"])

    def test_diagnostics_exclude_private_arguments_and_wow64_loader(self):
        trace = (WS + b"[gbexec-nt] NtOpenFile (ssn=0x0033, a0=0x1, a1=0x2)\n"
                 b"[gbexec-nt] NtRaiseHardError(status=0xc0000135)\n")
        failure = probe.verdict("network", 0, ECHO, trace, True)
        self.assertFalse(failure["passed"])
        self.assertEqual(failure["last_call"], "NtOpenFile")
        self.assertEqual(failure["hard_error"], "0xc0000135")
        self.assertNotIn("a0=", str(failure))
        foreign = WS.replace(b"Native/PE32+", b"WoW64/PE32")
        self.assertFalse(probe.verdict("network", 0, ECHO, foreign, True)["passed"])

    def test_worker_has_its_own_limits_and_restricted_network(self):
        directory = Path("/sample directory")
        args = SimpleNamespace(sysroot=directory / "System32", gbexec=directory / "gbexec",
                               samples=directory, timeout=8)
        argv = probe.command(args, "winsock_echo.exe", directory, "test")
        for constraint in ("IPAddressDeny=any", "IPAddressAllow=localhost",
                           "RuntimeMaxSec=8", "TimeoutStopSec=2", "LimitCORE=0"):
            self.assertIn(constraint, argv)
        self.assertEqual(argv[-6:], [str(args.gbexec), "--sysroot", str(args.sysroot), "--trace", "--detached",
                                    str(directory / "winsock_echo.exe")])

    def test_private_trace_retention_is_opt_in(self):
        result, stack = {}, Mock()
        parent = Path("private")
        args = SimpleNamespace(keep_traces=False, trace_parent=parent)
        with patch.object(probe.tempfile, "TemporaryDirectory") as temporary:
            stack.enter_context.return_value = str(parent / "ephemeral")
            folder = probe.trace_folder(args, "network", result, stack)
            temporary.assert_called_once_with(prefix="gb-network-", dir=parent)
            stack.enter_context.assert_called_once_with(temporary.return_value)
            self.assertEqual(folder, (parent / "ephemeral").resolve())
            self.assertEqual(result, {})
        args.keep_traces = True
        with patch.object(probe.tempfile, "mkdtemp", return_value=str(parent / "retained")) as keep:
            folder = probe.trace_folder(args, "audio", result, stack)
            keep.assert_called_once_with(prefix="gb-audio-", dir=parent)
            self.assertEqual(result["private_traces"], str(folder))

    def test_no_empty_replayed_or_malformed_results(self):
        for output in (b"", ECHO * 2, ECHO[:-4], ECHO + b"extra\n", ECHO.replace(b"20", b"00")):
            with self.subTest(output=output):
                self.assertFalse(probe.verdict("network", 0, output, WS, True)["passed"])

    def test_enumeration_does_not_count_as_rendering(self):
        for output in (OPEN, ACTIVE, OPEN + ACTIVE, ACTIVE.replace(b"02", b"00") + OPEN,
                       ACTIVE + OPEN.replace(b"0100", b"0000")):
            self.assertFalse(probe.verdict("audio", 0, output, AUDIO, False)["passed"])
        partial = probe.verdict("audio", 1, ACTIVE + b"GBEP audio.initialize 88890004 00000000\n",
                                AUDIO, False)
        self.assertEqual(partial["active_endpoints"], 2)
        self.assertFalse(partial["passed"])
        self.assertEqual(partial["stage"], "audio.initialize")

    def test_local_peer_requires_all_bytes_before_acknowledging(self):
        challenge = bytes(range(32))
        for reply in (challenge, challenge[:-1], challenge[::-1]):
            client, server = socket.socketpair()
            with client, server, patch.object(probe.os, "urandom", return_value=challenge):
                client.settimeout(1)
                client.sendall(reply)
                client.shutdown(socket.SHUT_WR)
                echoed = probe.exchange(server, time.monotonic() + 1)
                server.shutdown(socket.SHUT_WR)
                with client.makefile("rb") as reader:
                    self.assertEqual(reader.read(), challenge + (b"\x06" if echoed else b""))
                self.assertEqual(echoed, reply == challenge)


if __name__ == "__main__":
    unittest.main()
