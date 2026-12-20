"""Unit tests for scripts/gb_trace_tool.py using synthetic in-memory/temp fixtures."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import gb_trace_tool as tool  # noqa: E402


SYNTHETIC_LOG_A = """\
[glassbone-d3d11] glassbone_umd64!OpenAdapter10_2(iface=0x000b0000, ver=0x000b0001, rt_adp=0x10) -> S_OK
[glassbone-d3d11] CreateDevice(iface=0x000b0000, ver=0x000b0001) -> dev_id=0x1 (rt=0x11, rt_adp=0x10, kt=0, dxgi_cb=0) dwmcore
[glassbone-d3d11] CreateDevice(iface=0x000b0000, ver=0x000b0001) -> dev_id=0x2 (rt=0x12, rt_adp=0x10, kt=0, dxgi_cb=0) uDWM
[glassbone-d3d11] GetCaps(type=12, sz=16) -> 0x80004001
[glassbone-wddm] glassbone_umd32!GetCaps(type=9, sz=8) -> 0x80004005
[gbexec-nt] NtOpenFile (ssn=0x0033, a0=0x1, a1=0x2)
[gbexec-nt] ssn=0x0033 -> status=0xc0000034
[gbexec-nt] ssn=0x0033 -> status=0xc0000034
[gbexec-nt] ssn=0x0099 -> status=0xc0000002
[glassbone-d3d11] CreateResource primary_desc: flags=0x1 vidpn=0 want_primary=false opt=true fmt=87 bind=0x28 misc=0x2
[glassbone-d3d11] AllocateCb(res=0x10) -> 0x00000000
[gbexec-w32] NtGdiDdDDISetVidPnSourceOwner (ssn=0x1201, a0=0x1) -> 0x0
[glassbone-d3d11] dxgi_ddi_set_display_mode(res=0x10, sub=0, alloc=0x1) -> 0x00000000
[glassbone-d3d11] ddi_create_rtv(dev=0x1, id=0x1, res=0x10, fmt=87, rtv_cnt=1)
[glassbone-d3d11] ddi_create_rtv(dev=0x1, id=0x2, res=0x11, fmt=87, rtv_cnt=2)
[glassbone-d3d11] ddi_create_srv(dev=0x1, id=0x3, res=0x10, fmt=87, srv_cnt=1)
[glassbone-d3d11] ddi_create_rtv(dev=0x2, id=0x4, res=0x20, fmt=87, rtv_cnt=1)
[gbexec-alpc] NtAlpcConnectPort('\\Windows\\ApiPort\\DwmApiPort') -> h=0x44 st=0x0
[gbexec-alpc] Accept(listen=0x44, accept=1) -> h=0x48 st=0x0
[glassbone-d3d11] dxgi_ddi_present(dev=0x2, src=0x20[1], dst=0x21[0], ctx=0x1, flg=0x0, int=0)
[gbexec-w32] NtGdiDdDDIPresent (ssn=0x1210, a0=0x1) -> 0x0
[glassbone-d3d11] dxgi_ddi_present submit -> 0x00000000
[gbexec-alpc] SWR(h=0x48, flg=0x0, s=1(t=0x1,id=10), r=1(t=0x2,id=10,dl=16 [40000048 00000001])) -> 0x0
[gbexec-alpc] SWR(h=0x48, flg=0x0, s=1(t=0x1,id=11), r=1(t=0x2,id=11,dl=16 [4000009e 00000000])) -> 0x0
[gbexec-alpc] SWR(h=0x48, flg=0x0, s=1(t=0x1,id=12), r=1(t=0x2,id=12,dl=16 [8000000a 00000000])) -> 0x0
[gbexec-alpc] SWR(h=0x99, flg=0x0, s=1(t=0x1,id=13), r=1(t=0x2,id=13,dl=16 [40000026 00000000])) -> 0x0
[gbexec-w32] NtDCompositionBeginFrame (ssn=0x1042, a0=0x10, a1=[
    0x1,
    0x2,
], a2=[
    0x3,
]) -> 0x0
[glassbone-d3d11] ddi_open_resource(dev=0x1, res=0x30, num_allocs=1, h_alloc=0x5, h_km_res=0x6, priv_sz=4, alloc_priv_sz=4, parsed=true)
[gbexec-w32] NtDCompositionGetFrameLegacyTokens (ssn=0x1044, a0=[
    0x1,
    0x0,
], a1=[
    0x2,
    0x0,
], a2=[], a2_raw=0x0, a3=0x0) -> 0x0
[gbexec-w32] NtDCompositionGetFrameSurfaceUpdates (ssn=0x1045, a0=[0x3], a1=[0x4], a2=[0x5], a2_raw=0x100, a3=0x0) -> 0x0
[gbexec-w32] NtGdiDdDDIGetDeviceState (ssn=0x1205, stype=1, v0=0x0, v1=0x0) -> 0x0
[gbexec-w32] NtUserDisplayConfigGetDeviceInfo (ssn=0x1300, d=[0x1,0x0,0x0,0x0,0x0,0x0,0x0,0x0]) -> 0x0
[glassbone-d3d11] dxgi_ddi_get_mpo_caps(vidpn=0, max_planes=1, num_groups=0) -> S_OK
[gbexec-w32] NtGdiDdDDIQueryAdapterInfo (ssn=0x1202, type=23, sz=16, out=[0x1,0x0,0x0,0x0]) -> 0x0
[glassbone-d3d11] ddi_clear_rtv
[glassbone-d3d11] ddi_draw(v=3)
[glassbone-d3d11] ddi_draw_indexed(dev=0x1, idx=6)
[glassbone-d3d11] dxgi_ddi_present1(dev=0x1, surfs=1, ph=0x10, dst=0x20, ctx=0x1, flg=0x0, int=0)
[glassbone-d3d11] ddi_flush(dev=0x1, res=1, rtv=1, srv=1, sh=1, draws=2, clears=1, pres=1)
[gbexec-w32] NtDCompositionConfirmFrame (ssn=0x1043, a0=0x10, a1=[0x1], a2=[]) -> 0x0
[gbexec-w32] NtDCompositionBeginFrame (ssn=0x1042, a0=0x10, a1=[0x2], a2=[0x0]) -> 0x0
[gbexec-w32] NtGdiDdDDIPresent (ssn=0x1210, a0=0x2) -> 0xc0000001
[gbexec-w32] NtDCompositionConfirmFrame (ssn=0x1043, a0=0x10, a1=[0x2], a2=[]) -> 0x0
"""

SYNTHETIC_LOG_B = """\
[glassbone-d3d11] glassbone_umd64!OpenAdapter10_2(iface=0x000b0000, ver=0x000b0001, rt_adp=0x10) -> S_OK
[glassbone-d3d11] CreateDevice(iface=0x000b0000, ver=0x000b0001) -> dev_id=0x1 (rt=0x11, rt_adp=0x10, kt=0, dxgi_cb=0) dwmcore
[glassbone-d3d11] CreateDevice(iface=0x000b0000, ver=0x000b0001) -> dev_id=0x2 (rt=0x12, rt_adp=0x10, kt=0, dxgi_cb=0) uDWM
[glassbone-d3d11] CreateResource primary_desc: flags=0x0 vidpn=0 want_primary=true opt=false fmt=87 bind=0x28 misc=0x2
[glassbone-d3d11] AllocateCb(res=0x10) -> 0x80004005
[gbexec-alpc] NtAlpcConnectPort('\\Windows\\ApiPort\\DwmApiPort') -> h=0x44 st=0x0
[gbexec-alpc] SWR(h=0x44, flg=0x0, s=1(t=0x1,id=10), r=1(t=0x2,id=10,dl=16 [40000048 00000001])) -> 0x0
[gbexec-alpc] SWR(h=0x44, flg=0x0, s=1(t=0x1,id=11), r=1(t=0x2,id=11,dl=16 [4000002f 00000000])) -> 0x0
[glassbone-d3d11] dxgi_ddi_present(dev=0x2, src=0x20[1], dst=0x21[0], ctx=0x1, flg=0x0, int=0)
[glassbone-d3d11] dxgi_ddi_present submit -> 0x00000000
"""


class GbTraceToolTests(unittest.TestCase):
    def test_multiline_record_joining(self):
        recs = list(tool.iter_records(SYNTHETIC_LOG_A.splitlines()))
        begin = [r for r in recs if "NtDCompositionBeginFrame" in r.text][0]
        self.assertIn("a1=[0x1, 0x2]", begin.text)
        self.assertIn("a2=[0x3]", begin.text)
        self.assertTrue(begin.text.endswith("-> 0x0"))
        self.assertLess(begin.line, begin.end_line)

        legacy = [r for r in recs if "NtDCompositionGetFrameLegacyTokens" in r.text][0]
        self.assertIn("a0=[0x1, 0x0]", legacy.text)
        self.assertIn("a1=[0x2, 0x0]", legacy.text)
        self.assertTrue(legacy.text.endswith("-> 0x0"))

    def test_summary_digest_and_per_device_present_attribution(self):
        summary = tool.parse_trace(SYNTHETIC_LOG_A.splitlines())
        self.assertEqual(len(summary.adapters), 1)
        self.assertEqual(summary.device_order, ["0x1", "0x2"])
        self.assertEqual(summary.devices["0x1"].role, "dwmcore")
        self.assertEqual(summary.devices["0x2"].role, "uDWM")

        # Status tracking: E_NOTIMPL, E_FAIL, NTSTATUS grouped by syscall name.
        self.assertEqual(summary.e_notimpl_count, 1)
        self.assertEqual(summary.e_fail_count, 1)
        self.assertEqual(summary.nonzero_statuses["NtOpenFile -> 0xc0000034"], 2)
        self.assertEqual(summary.nonzero_statuses["ssn=0x99 -> 0xc0000002"], 1)
        self.assertEqual(summary.nonzero_statuses["NtGdiDdDDIPresent -> 0xc0000001"], 1)
        self.assertEqual(len(summary.nonzero_get_caps), 2)

        # Primary desc, AllocateCb, mode, and views.
        self.assertEqual(len(summary.primary_descs), 1)
        self.assertEqual(summary.primary_descs[0].flags, "0x1")
        self.assertEqual(summary.primary_descs[0].want_primary, "false")
        self.assertEqual(summary.primary_descs[0].opt, "true")
        self.assertEqual(summary.primary_descs[0].alloc_cb, "0x00000000")
        self.assertEqual(summary.set_vidpn_owner_count, 1)
        self.assertEqual(summary.set_display_mode_count, 1)
        self.assertEqual(summary.rtv_by_dev["0x1"], 2)
        self.assertEqual(summary.rtv_by_dev["0x2"], 1)
        self.assertEqual(summary.srv_by_dev["0x1"], 1)

        # Per-device present attribution.
        self.assertEqual(summary.present_by_dev["0x2"], 1)
        self.assertEqual(summary.present1_by_dev["0x1"], 1)
        self.assertEqual(summary.kmt_present_by_dev["0x2"], 1)
        self.assertEqual(summary.kmt_present_unattributed, 1)
        self.assertEqual(summary.kmt_present_total, 2)

        # DwmApiPort milestones ignore unrelated handle 0x99.
        self.assertEqual(
            [m.opcode for m in summary.dwm_milestones],
            ["40000048", "4000009e", "8000000a"],
        )

        # Frames summary.
        self.assertEqual(len(summary.frames), 2)
        text = tool.format_summary(summary)
        self.assertIn("0x2(uDWM) first Present", text)
        self.assertIn("BEFORE 40000048", text)
        self.assertIn("zero_draw_and_present=1", text)
        self.assertIn("unattributed=1", text)

    def test_frames_table(self):
        summary = tool.parse_trace(SYNTHETIC_LOG_A.splitlines())
        f0, f1 = summary.frames
        self.assertEqual(f0.opened_res, ["0x30"])
        self.assertEqual(f0.legacy_tokens, ["a0=[0x1, 0x0] a1=[0x2, 0x0]->0x0"])
        self.assertEqual(f0.surface_updates, ["a0=[0x3] a1=[0x4] a2=[0x5]->0x0"])
        self.assertEqual(f0.get_device_state, 1)
        self.assertEqual(f0.display_config, 1)
        self.assertEqual(f0.mpo, 1)
        self.assertEqual(f0.qai23, 1)
        self.assertEqual(f0.clears, 1)
        self.assertEqual(f0.draws, 2)
        self.assertEqual(f0.presents, 1)
        self.assertEqual(f0.flushes, 1)
        self.assertTrue(f0.closed)

        self.assertEqual(f1.draws, 0)
        self.assertEqual(f1.presents, 0)
        self.assertTrue(f1.closed)

        table = tool.format_frames(summary)
        self.assertIn("0x30", table)
        self.assertIn("a0=[0x1, 0x0]", table)
        self.assertIn("a2=[0x5]", table)

    def test_diff_detects_first_divergence_and_identical(self):
        sum_a = tool.parse_trace(SYNTHETIC_LOG_A.splitlines())
        sum_b = tool.parse_trace(SYNTHETIC_LOG_B.splitlines())
        diff_out = tool.format_diff(sum_a, sum_b, "a.log", "b.log")
        self.assertIn("FIRST DIVERGENCE: milestone[1]: A=('4000009e', '0x00000000') vs B=('4000002f', '0x00000000')", diff_out)
        self.assertIn("Present vs 40000048: A=present_before_40000048 B=present_after_40000048", diff_out)
        self.assertIn("SetDisplayMode: A=1 B=0 (delta=-1)", diff_out)
        self.assertIn("CreateRTV: A=3 B=0 (delta=-3)", diff_out)
        self.assertIn("NtOpenFile -> 0xc0000034", diff_out)

        same_out = tool.format_diff(sum_a, sum_a, "a.log", "a.log")
        self.assertIn("FIRST DIVERGENCE: none (structurally identical)", same_out)

    def test_first_40000048_prefers_handle_verified_milestone(self):
        lines = [
            "[glassbone-d3d11] CreateDevice(iface=0x000b0000, ver=0x000b0001) -> dev_id=0x2 (rt=0x12, rt_adp=0x10, kt=0, dxgi_cb=0) uDWM",
            "[gbexec-alpc] SWR(h=0x11, flg=0x0, s=1(t=0x1,id=1), r=1(t=0x2,id=1,dl=16 [40000048 00000000])) -> 0x0",
            "[glassbone-d3d11] dxgi_ddi_present(dev=0x2, src=0x20[1], dst=0x21[0], ctx=0x1, flg=0x0, int=0)",
            "[gbexec-alpc] NtAlpcConnectPort('\\Windows\\ApiPort\\DwmApiPort') -> h=0x44 st=0x0",
            "[gbexec-alpc] SWR(h=0x44, flg=0x0, s=1(t=0x1,id=2), r=1(t=0x2,id=2,dl=16 [40000048 00000001])) -> 0x0",
        ]
        summary = tool.parse_trace(lines)
        self.assertEqual(tool._first_40000048_line(summary), 5)
        text = tool.format_summary(summary)
        self.assertIn("BEFORE 40000048 (L5)", text)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "a.log"
            log_b = Path(tmp) / "b.log"
            log_a.write_text(SYNTHETIC_LOG_A, encoding="utf-8")
            log_b.write_text(SYNTHETIC_LOG_B, encoding="utf-8")

            for argv in (
                ["summary", str(log_a)],
                ["frames", str(log_a)],
                ["diff", str(log_a), str(log_b)],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = tool.main(argv)
                self.assertEqual(rc, 0, argv)
                self.assertTrue(buf.getvalue().strip())

            err = io.StringIO()
            with redirect_stderr(err):
                rc = tool.main(["summary", str(Path(tmp) / "does_not_exist.log")])
            self.assertNotEqual(rc, 0)
            self.assertIn("not found", err.getvalue())


if __name__ == "__main__":
    unittest.main()
