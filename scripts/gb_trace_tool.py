#!/usr/bin/env python3
"""Structured analyzer for Glassbone gbexec/WDDM/win32k trace logs.

Usage:
    python3 scripts/gb_trace_tool.py summary <log>
    python3 scripts/gb_trace_tool.py frames <log>
    python3 scripts/gb_trace_tool.py diff <log_a> <log_b>
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
import re
import sys
from typing import Iterable, List, Optional, Tuple


# Key DwmApiPort ALPC message opcodes tracked for milestone ordering.
DWM_MILESTONE_OPCODES = (
    "40000048",
    "4000009e",
    "40000026",
    "8000000a",
    "4000000f",
    "4000002f",
    "40000011",
)
DWM_MILESTONE_SET = frozenset(DWM_MILESTONE_OPCODES)

NAMED_STATUSES = {
    "S_OK": 0x0,
    "E_NOTIMPL": 0x80004001,
    "E_FAIL": 0x80004005,
    "E_INVALIDARG": 0x80070057,
    "STATUS_NOT_SUPPORTED": 0xC00000BB,
    "STATUS_NOT_IMPLEMENTED": 0xC0000002,
}

# Record prefixes emitted by gbexec and clean-room UMDs.
_PREFIX_RE = re.compile(r"^\[(?:gbexec-(?:nt|w32|alpc)|glassbone-(?:d3d11|wddm))\]")
_WS_RE = re.compile(r"\s+")

# Structured matchers.
_OPEN_ADAPTER_RE = re.compile(
    r"OpenAdapter10_2\([^)]*iface=(0x[0-9a-fA-F]+)[^)]*ver=(0x[0-9a-fA-F]+)"
    r"(?:[^)]*rt_adp=(0x[0-9a-fA-F]+))?"
)
_CREATE_DEVICE_RE = re.compile(
    r"CreateDevice\(iface=(0x[0-9a-fA-F]+),\s*ver=(0x[0-9a-fA-F]+)\)\s*->\s*dev_id=(0x[0-9a-fA-F]+)"
)
_GET_CAPS_RE = re.compile(
    r"GetCaps\(type=([^,)]+),\s*sz=([^)]+)\)\s*->\s*(0x[0-9a-fA-F]+|[A-Z_]+)"
)
_NT_ENTRY_RE = re.compile(r"^\[gbexec-nt\]\s+([A-Za-z0-9_]+)\s+\(ssn=(0x[0-9a-fA-F]+)")
_NT_STATUS_RE = re.compile(
    r"^\[gbexec-nt\]\s+ssn=(0x[0-9a-fA-F]+)\s*->\s*status=(0x[0-9a-fA-F]+)"
)
_W32_NAME_RE = re.compile(r"^\[gbexec-w32\]\s+([A-Za-z0-9_]+)\s*\(")
_ALPC_PORT_RE = re.compile(
    r"^\[gbexec-alpc\]\s+([A-Za-z0-9_]+)\('([^']*)'\)\s*->\s*h=(0x[0-9a-fA-F]+)\s+st=(0x[0-9a-fA-F]+)"
)
_ALPC_ACCEPT_RE = re.compile(
    r"^\[gbexec-alpc\]\s+Accept\(listen=(0x[0-9a-fA-F]+),[^)]*\)\s*->\s*h=(0x[0-9a-fA-F]+)\s+st=(0x[0-9a-fA-F]+)"
)
_ALPC_SWR_RE = re.compile(
    r"^\[gbexec-alpc\]\s+SWR\(h=(0x[0-9a-fA-F]+)(?:.*\[([^\]]*)\])?.*\)\s*->\s*(0x[0-9a-fA-F]+)"
)
_TRAILING_STATUS_RE = re.compile(
    r"->\s*(0x[0-9a-fA-F]+|S_OK|E_NOTIMPL|E_FAIL|E_INVALIDARG|STATUS_NOT_SUPPORTED|STATUS_NOT_IMPLEMENTED)\b"
)
_DEV_FIELD_RE = re.compile(r"\b(?:dev|dev_id)=(0x[0-9a-fA-F]+)")
_PRIMARY_DESC_RE = re.compile(
    r"CreateResource\s+primary_desc:\s*(.+)$"
)
_KV_RE = re.compile(r"([a-zA-Z_][a-zA-Z0-9_]*)=(0x[0-9a-fA-F]+|true|false|[A-Za-z0-9_]+)")
_ALLOCATE_CB_RE = re.compile(
    r"\b(?:pfn)?AllocateCb\b.*?(?:->\s*(0x[0-9a-fA-F]+|S_OK|E_NOTIMPL|E_FAIL|E_INVALIDARG))?$"
)
_SET_VIDPN_OWNER_RE = re.compile(r"\b(?:NtGdiDdDDISetVidPnSourceOwner|SetVidPnSourceOwner)\b")
_SET_DISPLAY_MODE_RE = re.compile(
    r"\b(?:dxgi_ddi_set_display_mode|NtGdiDdDDISetDisplayMode)\b"
)
_CREATE_RTV_RE = re.compile(r"\bddi_create_rtv\(dev=(0x[0-9a-fA-F]+)")
_CREATE_SRV_RE = re.compile(r"\bddi_create_srv\(dev=(0x[0-9a-fA-F]+)")
_OPEN_RES_RE = re.compile(r"\bddi_open_resource\(dev=(0x[0-9a-fA-F]+),\s*res=(0x[0-9a-fA-F]+)")
_CLEAR_RE = re.compile(r"\b(?:ddi_clear_rtv|ddi_clear_view)\b")
_DRAW_RE = re.compile(
    r"\bddi_draw(?:_instanced|_indexed|_indexed_instanced)?\b"
)
_FLUSH_RE = re.compile(r"\bddi_flush\b")
_PRESENT_ENTRY_RE = re.compile(
    r"\bdxgi_ddi_present\((?!null\b|ctx=0\b|no-w32k\b)dev=(0x[0-9a-fA-F]+)"
)
_PRESENT_SUBMIT_RE = re.compile(r"\bdxgi_ddi_present\s+submit\s*->")
_PRESENT1_ENTRY_RE = re.compile(
    r"\bdxgi_ddi_present1\((?!null\b)dev=(0x[0-9a-fA-F]+)"
)
_KMT_PRESENT_RE = re.compile(r"\bNtGdiDdDDIPresent\b")
_BEGIN_FRAME_RE = re.compile(r"\bNtDCompositionBeginFrame\b")
_CONFIRM_FRAME_RE = re.compile(r"\bNtDCompositionConfirmFrame\b")
_LEGACY_TOKENS_RE = re.compile(
    r"NtDCompositionGetFrameLegacyTokens\s*\((.+?)\)\s*->\s*(0x[0-9a-fA-F]+)"
)
_SURFACE_UPDATES_RE = re.compile(
    r"NtDCompositionGetFrameSurfaceUpdates\s*\((.+?)\)\s*->\s*(0x[0-9a-fA-F]+)"
)
_GET_DEVICE_STATE_RE = re.compile(r"\bNtGdiDdDDIGetDeviceState\b")
_DISPLAY_CONFIG_RE = re.compile(r"\bNtUserDisplayConfigGetDeviceInfo\b")
_MPO_RE = re.compile(
    r"\b(?:NtGdiDdDDIGetMultiPlaneOverlayCaps|dxgi_ddi_get_mpo_caps|NtGdiDdDDIGetPostCompositionCaps)\b"
)
_QAI_RE = re.compile(r"\bNtGdiDdDDIQueryAdapterInfo\b.*?\btype=(\d+)")
_UDWM_TAG_RE = re.compile(r"\budwm\b", re.IGNORECASE)
_DWMCORE_TAG_RE = re.compile(r"\bdwmcore\b", re.IGNORECASE)


@dataclass
class TraceRecord:
    line: int
    end_line: int
    text: str


@dataclass
class AdapterInfo:
    line: int
    iface: str
    ver: str
    rt_adp: str = ""


@dataclass
class DeviceInfo:
    line: int
    dev_id: str
    iface: str
    ver: str
    role: str = ""


@dataclass
class PrimaryDesc:
    line: int
    flags: str = "?"
    vidpn: str = "?"
    want_primary: str = "?"
    opt: str = "n/a"
    fmt: str = "?"
    bind: str = "?"
    misc: str = "?"
    alloc_cb: Optional[str] = None


@dataclass
class DwmMilestone:
    line: int
    opcode: str
    status: str
    handle: str
    handle_verified: bool


@dataclass
class FrameSpan:
    index: int
    start_line: int
    end_line: int
    closed: bool = False
    opened_res: List[str] = field(default_factory=list)
    legacy_tokens: List[str] = field(default_factory=list)
    surface_updates: List[str] = field(default_factory=list)
    get_device_state: int = 0
    display_config: int = 0
    mpo: int = 0
    qai23: int = 0
    clears: int = 0
    draws: int = 0
    presents: int = 0
    flushes: int = 0


@dataclass
class TraceSummary:
    adapters: List[AdapterInfo] = field(default_factory=list)
    devices: Dict[str, DeviceInfo] = field(default_factory=dict)
    device_order: List[str] = field(default_factory=list)
    nonzero_get_caps: Counter[str] = field(default_factory=Counter)
    e_notimpl_count: int = 0
    e_fail_count: int = 0
    nonzero_statuses: Counter[str] = field(default_factory=Counter)
    primary_descs: List[PrimaryDesc] = field(default_factory=list)
    allocate_cbs: List[Tuple[int, str]] = field(default_factory=list)
    set_vidpn_owner_count: int = 0
    set_vidpn_owner_nonzero: int = 0
    set_display_mode_count: int = 0
    set_display_mode_nonzero: int = 0
    rtv_by_dev: Counter[str] = field(default_factory=Counter)
    srv_by_dev: Counter[str] = field(default_factory=Counter)
    present_by_dev: Counter[str] = field(default_factory=Counter)
    present1_by_dev: Counter[str] = field(default_factory=Counter)
    kmt_present_by_dev: Counter[str] = field(default_factory=Counter)
    kmt_present_unattributed: int = 0
    kmt_present_total: int = 0
    first_present_line_by_dev: Dict[str, int] = field(default_factory=dict)
    dwm_milestones: List[DwmMilestone] = field(default_factory=list)
    frames: List[FrameSpan] = field(default_factory=list)


def _norm_hex(val: str) -> str:
    return hex(int(val, 16))


def _norm_opcode(token: str) -> str:
    raw = token.lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    return raw.zfill(8)


def _parse_status_value(token: str) -> Optional[int]:
    if token in NAMED_STATUSES:
        return NAMED_STATUSES[token]
    if token.lower().startswith("0x"):
        try:
            return int(token, 16)
        except ValueError:
            return None
    return None


def _balance_delta(text: str) -> Tuple[int, int]:
    """Return (paren_delta, bracket_delta) for a line."""
    return (
        text.count("(") - text.count(")"),
        text.count("[") - text.count("]"),
    )


def _compact_joined(parts: List[str]) -> str:
    joined = " ".join(p.strip() for p in parts if p.strip())
    joined = _WS_RE.sub(" ", joined)
    joined = re.sub(r"\[\s+", "[", joined)
    joined = re.sub(r"\s+\]", "]", joined)
    joined = re.sub(r",\s*\]", "]", joined)
    joined = re.sub(r"\(\s+", "(", joined)
    joined = re.sub(r"\s+\)", ")", joined)
    return joined.strip()


def iter_records(lines: Iterable[str]) -> Iterable[TraceRecord]:
    """Join multi-line Rust {:#x?} entries into single logical TraceRecords."""
    buf: List[str] = []
    start_line = 0
    last_line = 0
    paren_depth = 0
    bracket_depth = 0

    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.rstrip("\r\n")
        if buf:
            if _PREFIX_RE.match(line) and not line.lstrip().startswith(("]", ")")):
                yield TraceRecord(start_line, last_line, _compact_joined(buf))
                buf = []
                paren_depth = 0
                bracket_depth = 0
            else:
                buf.append(line)
                last_line = line_no
                dp, db = _balance_delta(line)
                paren_depth += dp
                bracket_depth += db
                if paren_depth <= 0 and bracket_depth <= 0:
                    yield TraceRecord(start_line, last_line, _compact_joined(buf))
                    buf = []
                    paren_depth = 0
                    bracket_depth = 0
                continue

        if _PREFIX_RE.match(line):
            dp, db = _balance_delta(line)
            if dp > 0 or db > 0:
                buf = [line]
                start_line = line_no
                last_line = line_no
                paren_depth = dp
                bracket_depth = db
                continue
        yield TraceRecord(line_no, line_no, line.strip())

    if buf:
        yield TraceRecord(start_line, last_line, _compact_joined(buf))


def _compact_raw_arg(args_text: str, key: str) -> Optional[str]:
    m = re.search(rf"\b{key}=(\[[^\]]*\]|0x[0-9a-fA-F]+)", args_text)
    if not m:
        return None
    return m.group(1)


def _format_frame_outputs(args_text: str, include_a2: bool) -> str:
    parts: List[str] = []
    for k in ("a0", "a1", "a2") if include_a2 else ("a0", "a1"):
        val = _compact_raw_arg(args_text, k)
        if val is not None:
            parts.append(f"{k}={val}")
    return " ".join(parts) if parts else "-"


def parse_trace(lines: Iterable[str]) -> TraceSummary:
    summary = TraceSummary()
    last_nt_by_ssn: Dict[str, str] = {}
    dwm_handles: set[str] = set()
    active_present_dev: Optional[str] = None
    active_frame: Optional[FrameSpan] = None
    pending_primary: Optional[PrimaryDesc] = None

    for rec in iter_records(lines):
        text = rec.text
        ln = rec.line

        if _BEGIN_FRAME_RE.search(text):
            active_present_dev = None
            if active_frame is not None:
                active_frame.end_line = ln - 1
                summary.frames.append(active_frame)
            active_frame = FrameSpan(
                index=len(summary.frames) + 1,
                start_line=ln,
                end_line=rec.end_line,
            )

        # Adapter / device discovery.
        m = _OPEN_ADAPTER_RE.search(text)
        if m:
            summary.adapters.append(
                AdapterInfo(
                    line=ln,
                    iface=_norm_hex(m.group(1)),
                    ver=_norm_hex(m.group(2)),
                    rt_adp=_norm_hex(m.group(3)) if m.group(3) else "",
                )
            )

        m = _CREATE_DEVICE_RE.search(text)
        if m:
            dev_id = _norm_hex(m.group(3))
            role = ""
            if _UDWM_TAG_RE.search(text):
                role = "uDWM"
            elif _DWMCORE_TAG_RE.search(text):
                role = "dwmcore"
            info = DeviceInfo(
                line=ln,
                dev_id=dev_id,
                iface=_norm_hex(m.group(1)),
                ver=_norm_hex(m.group(2)),
                role=role,
            )
            if dev_id not in summary.devices:
                summary.device_order.append(dev_id)
            summary.devices[dev_id] = info
        else:
            dm = _DEV_FIELD_RE.search(text)
            if dm:
                dev_id = _norm_hex(dm.group(1))
                if dev_id in summary.devices and not summary.devices[dev_id].role:
                    if _UDWM_TAG_RE.search(text):
                        summary.devices[dev_id].role = "uDWM"
                    elif _DWMCORE_TAG_RE.search(text):
                        summary.devices[dev_id].role = "dwmcore"

        # NT syscall entry tracking + status returns.
        m = _NT_ENTRY_RE.match(text)
        if m:
            last_nt_by_ssn[_norm_hex(m.group(2))] = m.group(1)

        m = _NT_STATUS_RE.match(text)
        if m:
            ssn = _norm_hex(m.group(1))
            st_val = _parse_status_value(m.group(2))
            if st_val is not None and st_val != 0:
                nt_name = last_nt_by_ssn.get(ssn, f"ssn={ssn}")
                label = f"{nt_name} -> 0x{st_val:08x}"
                summary.nonzero_statuses[label] += 1
                if st_val == 0x80004001:
                    summary.e_notimpl_count += 1
                elif st_val == 0x80004005:
                    summary.e_fail_count += 1

        # GetCaps (D3D11 / UMD32).
        m = _GET_CAPS_RE.search(text)
        if m:
            cap_type, cap_sz, hr_tok = m.group(1).strip(), m.group(2).strip(), m.group(3)
            st_val = _parse_status_value(hr_tok)
            if st_val is not None and st_val != 0:
                summary.nonzero_get_caps[f"type={cap_type} sz={cap_sz} -> 0x{st_val:08x}"] += 1
                summary.nonzero_statuses[f"GetCaps(type={cap_type}) -> 0x{st_val:08x}"] += 1
                if st_val == 0x80004001:
                    summary.e_notimpl_count += 1
                elif st_val == 0x80004005:
                    summary.e_fail_count += 1

        # ALPC port tracking and DwmApiPort milestones.
        m = _ALPC_PORT_RE.match(text)
        if m:
            op_name, port_name, handle_raw, st_raw = m.groups()
            handle = _norm_hex(handle_raw)
            st_val = _parse_status_value(st_raw)
            if "dwmapiport" in port_name.lower() and st_val == 0:
                dwm_handles.add(handle)
            if st_val is not None and st_val != 0:
                summary.nonzero_statuses[f"ALPC:{op_name} -> 0x{st_val:08x}"] += 1
                if st_val == 0x80004001:
                    summary.e_notimpl_count += 1
                elif st_val == 0x80004005:
                    summary.e_fail_count += 1

        m = _ALPC_ACCEPT_RE.match(text)
        if m:
            listen_h = _norm_hex(m.group(1))
            accept_h = _norm_hex(m.group(2))
            st_val = _parse_status_value(m.group(3))
            if listen_h in dwm_handles and st_val == 0:
                dwm_handles.add(accept_h)
            if st_val is not None and st_val != 0:
                summary.nonzero_statuses[f"ALPC:Accept -> 0x{st_val:08x}"] += 1

        m = _ALPC_SWR_RE.match(text)
        if m:
            handle = _norm_hex(m.group(1))
            words_str = m.group(2) or ""
            st_val = _parse_status_value(m.group(3))
            st_fmt = f"0x{st_val:08x}" if st_val is not None else m.group(3)
            if st_val is not None and st_val != 0:
                summary.nonzero_statuses[f"ALPC:SWR -> {st_fmt}"] += 1
                if st_val == 0x80004001:
                    summary.e_notimpl_count += 1
                elif st_val == 0x80004005:
                    summary.e_fail_count += 1
            if words_str:
                first_word = _norm_opcode(words_str.split()[0])
                if first_word in DWM_MILESTONE_SET:
                    is_dwm_h = handle in dwm_handles
                    if is_dwm_h or not dwm_handles:
                        summary.dwm_milestones.append(
                            DwmMilestone(
                                line=ln,
                                opcode=first_word,
                                status=st_fmt,
                                handle=handle,
                                handle_verified=is_dwm_h,
                            )
                        )
        elif "dwmapiport" in text.lower():
            for op in DWM_MILESTONE_OPCODES:
                if re.search(rf"\b(?:0x)?{op}\b", text, re.IGNORECASE):
                    sm = _TRAILING_STATUS_RE.search(text)
                    st_val = _parse_status_value(sm.group(1)) if sm else None
                    st_fmt = f"0x{st_val:08x}" if st_val is not None else (sm.group(1) if sm else "?")
                    summary.dwm_milestones.append(
                        DwmMilestone(
                            line=ln,
                            opcode=op,
                            status=st_fmt,
                            handle="?",
                            handle_verified=True,
                        )
                    )
                    break

        # Generic non-zero status collection for w32k and UMD lines (avoid double-counting).
        if not _GET_CAPS_RE.search(text) and not text.startswith(("[gbexec-nt]", "[gbexec-alpc]")):
            sm = _TRAILING_STATUS_RE.search(text)
            if sm and "KeUserModeCallback" not in text:
                st_val = _parse_status_value(sm.group(1))
                if st_val is not None and st_val != 0:
                    w32m = _W32_NAME_RE.match(text)
                    if w32m:
                        nm = w32m.group(1)
                        is_diag_api = nm.startswith(("NtGdiDdDDI", "NtDComposition"))
                        if is_diag_api or st_val >= 0x80000000 or st_val in (0x102, 0x103):
                            summary.nonzero_statuses[f"{nm} -> 0x{st_val:08x}"] += 1
                            if st_val == 0x80004001:
                                summary.e_notimpl_count += 1
                            elif st_val == 0x80004005:
                                summary.e_fail_count += 1
                    else:
                        tag_m = re.search(r"\]\s+([A-Za-z0-9_!]+)", text)
                        nm = tag_m.group(1) if tag_m else "status"
                        if st_val >= 0x80000000 or st_val in (0x102, 0x103):
                            summary.nonzero_statuses[f"{nm} -> 0x{st_val:08x}"] += 1
                            if st_val == 0x80004001:
                                summary.e_notimpl_count += 1
                            elif st_val == 0x80004005:
                                summary.e_fail_count += 1

        # CreateResource primary_desc & AllocateCb.
        m = _PRIMARY_DESC_RE.search(text)
        if m:
            kv = dict(_KV_RE.findall(m.group(1)))
            pd = PrimaryDesc(
                line=ln,
                flags=kv.get("flags", "?"),
                vidpn=kv.get("vidpn", "?"),
                want_primary=kv.get("want_primary", "?"),
                opt=kv.get("opt", "n/a"),
                fmt=kv.get("fmt", "?"),
                bind=kv.get("bind", "?"),
                misc=kv.get("misc", "?"),
            )
            summary.primary_descs.append(pd)
            pending_primary = pd
        elif _ALLOCATE_CB_RE.search(text):
            sm = _TRAILING_STATUS_RE.search(text)
            res_str = sm.group(1) if sm else "seen"
            summary.allocate_cbs.append((ln, res_str))
            if pending_primary is not None and pending_primary.alloc_cb is None:
                pending_primary.alloc_cb = res_str
                pending_primary = None

        if _SET_VIDPN_OWNER_RE.search(text):
            summary.set_vidpn_owner_count += 1
            sm = _TRAILING_STATUS_RE.search(text)
            st_val = _parse_status_value(sm.group(1)) if sm else None
            if st_val is not None and st_val != 0:
                summary.set_vidpn_owner_nonzero += 1

        if _SET_DISPLAY_MODE_RE.search(text):
            summary.set_display_mode_count += 1
            sm = _TRAILING_STATUS_RE.search(text)
            st_val = _parse_status_value(sm.group(1)) if sm else None
            if st_val is not None and st_val != 0:
                summary.set_display_mode_nonzero += 1

        # RTV / SRV counts per device.
        m = _CREATE_RTV_RE.search(text)
        if m:
            summary.rtv_by_dev[_norm_hex(m.group(1))] += 1
        m = _CREATE_SRV_RE.search(text)
        if m:
            summary.srv_by_dev[_norm_hex(m.group(1))] += 1

        # Present breakdown by device.
        m = _PRESENT_ENTRY_RE.search(text)
        if m:
            dev_id = _norm_hex(m.group(1))
            summary.present_by_dev[dev_id] += 1
            summary.first_present_line_by_dev.setdefault(dev_id, ln)
            active_present_dev = dev_id
            if active_frame is not None:
                active_frame.presents += 1
        elif _PRESENT_SUBMIT_RE.search(text):
            active_present_dev = None

        m = _PRESENT1_ENTRY_RE.search(text)
        if m:
            dev_id = _norm_hex(m.group(1))
            summary.present1_by_dev[dev_id] += 1
            summary.first_present_line_by_dev.setdefault(dev_id, ln)
            active_present_dev = dev_id
            if active_frame is not None:
                active_frame.presents += 1

        if _KMT_PRESENT_RE.search(text):
            summary.kmt_present_total += 1
            dm = _DEV_FIELD_RE.search(text)
            if dm:
                summary.kmt_present_by_dev[_norm_hex(dm.group(1))] += 1
            elif active_present_dev is not None:
                summary.kmt_present_by_dev[active_present_dev] += 1
                active_present_dev = None
            else:
                summary.kmt_present_unattributed += 1

        # Per-frame metrics.
        if active_frame is not None:
            active_frame.end_line = rec.end_line
            m = _OPEN_RES_RE.search(text)
            if m:
                active_frame.opened_res.append(_norm_hex(m.group(2)))
            m = _LEGACY_TOKENS_RE.search(text)
            if m:
                active_frame.legacy_tokens.append(
                    f"{_format_frame_outputs(m.group(1), False)}->{m.group(2)}"
                )
            m = _SURFACE_UPDATES_RE.search(text)
            if m:
                active_frame.surface_updates.append(
                    f"{_format_frame_outputs(m.group(1), True)}->{m.group(2)}"
                )
            if _GET_DEVICE_STATE_RE.search(text):
                active_frame.get_device_state += 1
            if _DISPLAY_CONFIG_RE.search(text):
                active_frame.display_config += 1
            if _MPO_RE.search(text):
                active_frame.mpo += 1
            m = _QAI_RE.search(text)
            if m and m.group(1) == "23":
                active_frame.qai23 += 1
            if _CLEAR_RE.search(text):
                active_frame.clears += 1
            if _DRAW_RE.search(text):
                active_frame.draws += 1
            if _FLUSH_RE.search(text):
                active_frame.flushes += 1
                active_present_dev = None
            if _CONFIRM_FRAME_RE.search(text):
                active_frame.closed = True
                active_frame.end_line = rec.end_line
                summary.frames.append(active_frame)
                active_frame = None
                active_present_dev = None

    if active_frame is not None:
        summary.frames.append(active_frame)

    return summary


def _dev_label(summary: TraceSummary, dev_id: str) -> str:
    info = summary.devices.get(dev_id)
    if info and info.role:
        return f"{dev_id}({info.role})"
    return dev_id


def _first_40000048_line(summary: TraceSummary) -> Optional[int]:
    unverified: Optional[int] = None
    for ms in summary.dwm_milestones:
        if ms.opcode == "40000048":
            if ms.handle_verified:
                return ms.line
            if unverified is None:
                unverified = ms.line
    return unverified


def _present_vs_40000048(summary: TraceSummary) -> List[str]:
    line_48 = _first_40000048_line(summary)
    if not summary.first_present_line_by_dev:
        if line_48 is not None:
            return [f"no Present observed (40000048 at L{line_48})"]
        return ["no Present and no 40000048 observed"]

    lines: List[str] = []
    # Prefer explicitly tagged uDWM devices first, then all others in first-present order.
    ordered_devs = sorted(
        summary.first_present_line_by_dev.items(),
        key=lambda kv: (0 if (summary.devices.get(kv[0]) and summary.devices[kv[0]].role == "uDWM") else 1, kv[1]),
    )
    for dev_id, p_line in ordered_devs:
        lbl = _dev_label(summary, dev_id)
        if line_48 is None:
            lines.append(f"{lbl} first Present at L{p_line} (40000048 absent)")
        elif p_line < line_48:
            lines.append(f"{lbl} first Present at L{p_line} BEFORE 40000048 (L{line_48})")
        else:
            lines.append(f"{lbl} first Present at L{p_line} AFTER 40000048 (L{line_48})")
    return lines


def format_summary(summary: TraceSummary) -> str:
    out: List[str] = []

    out.append("== Devices ==")
    if summary.adapters:
        for adp in summary.adapters:
            rt = f" rt_adp={adp.rt_adp}" if adp.rt_adp else ""
            out.append(f"  OpenAdapter10_2 L{adp.line}: iface={adp.iface} ver={adp.ver}{rt}")
    else:
        out.append("  OpenAdapter10_2: none")
    if summary.device_order:
        for dev_id in summary.device_order:
            d = summary.devices[dev_id]
            role = f" role={d.role}" if d.role else ""
            out.append(f"  CreateDevice L{d.line}: dev_id={d.dev_id} iface={d.iface} ver={d.ver}{role}")
    else:
        out.append("  CreateDevice: none")

    out.append("== Errors & Statuses ==")
    out.append(
        f"  E_NOTIMPL (0x80004001): {summary.e_notimpl_count} | "
        f"E_FAIL (0x80004005): {summary.e_fail_count}"
    )
    if summary.nonzero_get_caps:
        out.append("  Non-zero GetCaps:")
        for key, cnt in summary.nonzero_get_caps.most_common():
            out.append(f"    {cnt:4d}x {key}")
    else:
        out.append("  Non-zero GetCaps: none")
    out.append("  Top 20 non-zero statuses:")
    if summary.nonzero_statuses:
        for key, cnt in summary.nonzero_statuses.most_common(20):
            out.append(f"    {cnt:4d}x {key}")
    else:
        out.append("    none")

    out.append("== Primary & Mode / Views ==")
    out.append(f"  primary_desc count: {len(summary.primary_descs)}")
    for pd in summary.primary_descs:
        cb = f" AllocateCb={pd.alloc_cb}" if pd.alloc_cb is not None else ""
        out.append(
            f"    L{pd.line}: flags={pd.flags} vidpn={pd.vidpn} want_primary={pd.want_primary} "
            f"opt={pd.opt} fmt={pd.fmt} bind={pd.bind} misc={pd.misc}{cb}"
        )
    if summary.allocate_cbs and not any(pd.alloc_cb for pd in summary.primary_descs):
        out.append(f"  AllocateCb calls: {len(summary.allocate_cbs)}")
    out.append(
        f"  SetVidPnSourceOwner: {summary.set_vidpn_owner_count} "
        f"(nonzero={summary.set_vidpn_owner_nonzero})"
    )
    out.append(
        f"  SetDisplayMode: {summary.set_display_mode_count} "
        f"(nonzero={summary.set_display_mode_nonzero})"
    )
    all_view_devs = sorted(set(summary.rtv_by_dev) | set(summary.srv_by_dev) | set(summary.device_order))
    if all_view_devs:
        for dev_id in all_view_devs:
            out.append(
                f"  Views {_dev_label(summary, dev_id)}: "
                f"RTV={summary.rtv_by_dev[dev_id]} SRV={summary.srv_by_dev[dev_id]}"
            )
    else:
        out.append("  Views: none")

    out.append("== Presents (by device) ==")
    pres_devs = sorted(
        set(summary.present_by_dev)
        | set(summary.present1_by_dev)
        | set(summary.kmt_present_by_dev)
        | set(summary.device_order)
    )
    for dev_id in pres_devs:
        out.append(
            f"  {_dev_label(summary, dev_id)}: "
            f"dxgi_ddi_present={summary.present_by_dev[dev_id]} "
            f"dxgi_ddi_present1={summary.present1_by_dev[dev_id]} "
            f"NtGdiDdDDIPresent={summary.kmt_present_by_dev[dev_id]}"
        )
    out.append(
        f"  NtGdiDdDDIPresent total={summary.kmt_present_total} "
        f"unattributed={summary.kmt_present_unattributed}"
    )

    out.append("== DwmApiPort Milestones ==")
    if summary.dwm_milestones:
        for ms in summary.dwm_milestones:
            tag = "" if ms.handle_verified else " [unverified-handle]"
            out.append(f"  L{ms.line}: {ms.opcode} -> {ms.status} (h={ms.handle}){tag}")
    else:
        out.append("  none")
    for line in _present_vs_40000048(summary):
        out.append(f"  Order: {line}")

    out.append("== Frames ==")
    empty_frames = sum(1 for f in summary.frames if f.draws == 0 and f.presents == 0)
    unclosed = sum(1 for f in summary.frames if not f.closed)
    out.append(
        f"  BeginFrame..ConfirmFrame count: {len(summary.frames)} "
        f"(zero_draw_and_present={empty_frames}, unclosed={unclosed})"
    )
    return "\n".join(out)


def format_frames(summary: TraceSummary) -> str:
    if not summary.frames:
        return "No BeginFrame..ConfirmFrame spans found."
    out = [
        "IDX | LINES     | OPENED_RES | LEGACY_TOKENS | SURFACE_UPDATES | GDS | DC | MPO | QAI23 | CLR | DRW | PRS | FLS"
    ]
    for f in summary.frames:
        span_end = str(f.end_line) if f.closed else f"{f.end_line}*"
        opened = f"{len(f.opened_res)}({','.join(f.opened_res[:3])})" if f.opened_res else "0"
        legacy = ";".join(f.legacy_tokens) if f.legacy_tokens else "-"
        surf = ";".join(f.surface_updates) if f.surface_updates else "-"
        out.append(
            f"{f.index:3d} | {f.start_line:4d}-{span_end:<4s} | {opened:<10s} | "
            f"{legacy:<13s} | {surf:<15s} | {f.get_device_state:3d} | {f.display_config:2d} | "
            f"{f.mpo:3d} | {f.qai23:5d} | {f.clears:3d} | {f.draws:3d} | {f.presents:3d} | {f.flushes:3d}"
        )
    return "\n".join(out)


def _order_signature(summary: TraceSummary) -> str:
    line_48 = _first_40000048_line(summary)
    if line_48 is None:
        return "no_40000048"
    first_udwm = None
    for dev_id, p_line in sorted(summary.first_present_line_by_dev.items(), key=lambda kv: kv[1]):
        info = summary.devices.get(dev_id)
        if info and info.role == "uDWM":
            first_udwm = p_line
            break
    if first_udwm is None and summary.first_present_line_by_dev:
        first_udwm = min(summary.first_present_line_by_dev.values())
    if first_udwm is None:
        return "no_present"
    return "present_before_40000048" if first_udwm < line_48 else "present_after_40000048"


def _dev_present_totals(summary: TraceSummary) -> Dict[str, Tuple[int, int, int]]:
    devs = sorted(
        set(summary.present_by_dev) | set(summary.present1_by_dev) | set(summary.kmt_present_by_dev)
    )
    return {
        d: (summary.present_by_dev[d], summary.present1_by_dev[d], summary.kmt_present_by_dev[d])
        for d in devs
    }


def format_diff(a: TraceSummary, b: TraceSummary, label_a: str, label_b: str) -> str:
    out: List[str] = [f"== Diff: {label_a} (A) vs {label_b} (B) =="]
    first_div: Optional[str] = None

    seq_a = [(m.opcode, m.status) for m in a.dwm_milestones]
    seq_b = [(m.opcode, m.status) for m in b.dwm_milestones]
    out.append(f"  DwmApiPort milestones: A={len(seq_a)} B={len(seq_b)}")
    if seq_a != seq_b:
        for idx in range(max(len(seq_a), len(seq_b))):
            va = seq_a[idx] if idx < len(seq_a) else None
            vb = seq_b[idx] if idx < len(seq_b) else None
            if va != vb:
                msg = f"milestone[{idx}]: A={va} vs B={vb}"
                out.append(f"    {msg}")
                if first_div is None:
                    first_div = msg
                break

    ord_a = _order_signature(a)
    ord_b = _order_signature(b)
    out.append(f"  Present vs 40000048: A={ord_a} B={ord_b}")
    if ord_a != ord_b and first_div is None:
        first_div = f"Present vs 40000048 order: A={ord_a} vs B={ord_b}"

    counters = [
        ("primary_desc", len(a.primary_descs), len(b.primary_descs)),
        ("SetDisplayMode", a.set_display_mode_count, b.set_display_mode_count),
        ("CreateRTV", sum(a.rtv_by_dev.values()), sum(b.rtv_by_dev.values())),
        ("CreateSRV", sum(a.srv_by_dev.values()), sum(b.srv_by_dev.values())),
    ]
    out.append("  Structural counts:")
    for name, ca, cb in counters:
        delta = cb - ca
        mark = "" if delta == 0 else f" (delta={delta:+d})"
        out.append(f"    {name}: A={ca} B={cb}{mark}")
        if delta != 0 and first_div is None:
            first_div = f"{name} count: A={ca} vs B={cb}"

    pres_a = _dev_present_totals(a)
    pres_b = _dev_present_totals(b)
    out.append("  Present counts by device (present, present1, NtGdiDdDDIPresent):")
    for dev in sorted(set(pres_a) | set(pres_b)):
        ta = pres_a.get(dev, (0, 0, 0))
        tb = pres_b.get(dev, (0, 0, 0))
        if ta != tb:
            out.append(f"    {dev}: A={ta} B={tb}")
            if first_div is None:
                first_div = f"Present[{dev}]: A={ta} vs B={tb}"
        else:
            out.append(f"    {dev}: A={ta} B={tb} (same)")
    if a.kmt_present_total != b.kmt_present_total:
        out.append(
            f"    NtGdiDdDDIPresent total: A={a.kmt_present_total} B={b.kmt_present_total}"
        )
        if first_div is None:
            first_div = (
                f"NtGdiDdDDIPresent total: A={a.kmt_present_total} vs B={b.kmt_present_total}"
            )

    out.append("  Non-zero status deltas:")
    all_keys = set(a.nonzero_statuses) | set(b.nonzero_statuses)
    deltas = []
    for k in all_keys:
        ca, cb = a.nonzero_statuses[k], b.nonzero_statuses[k]
        if ca != cb:
            deltas.append((abs(cb - ca), k, ca, cb))
    deltas.sort(key=lambda item: (-item[0], item[1]))
    if deltas:
        for _, k, ca, cb in deltas[:20]:
            out.append(f"    {cb - ca:+4d} (A={ca}, B={cb}) {k}")
        if first_div is None:
            _, k, ca, cb = deltas[0]
            first_div = f"status '{k}': A={ca} vs B={cb}"
    else:
        out.append("    none")

    out.insert(
        1,
        f"FIRST DIVERGENCE: {first_div if first_div is not None else 'none (structurally identical)'}",
    )
    return "\n".join(out)


def _load_summary(path_str: str) -> TraceSummary:
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundError(f"trace log not found: {path}")
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return parse_trace(fh)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize, inspect frames in, or diff Glassbone trace logs."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summary", help="Print a compact digest of a trace log.")
    p_sum.add_argument("log", help="Path to captured trace log.")

    p_frm = sub.add_parser("frames", help="Print a per-frame table for BeginFrame..ConfirmFrame spans.")
    p_frm.add_argument("log", help="Path to captured trace log.")

    p_dif = sub.add_parser("diff", help="Diff milestones, counts, presents, and status deltas between two logs.")
    p_dif.add_argument("log_a", help="Path to first (baseline) trace log.")
    p_dif.add_argument("log_b", help="Path to second (comparison) trace log.")

    args = parser.parse_args(argv)
    try:
        if args.command == "summary":
            print(format_summary(_load_summary(args.log)))
        elif args.command == "frames":
            print(format_frames(_load_summary(args.log)))
        elif args.command == "diff":
            sum_a = _load_summary(args.log_a)
            sum_b = _load_summary(args.log_b)
            print(format_diff(sum_a, sum_b, args.log_a, args.log_b))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
