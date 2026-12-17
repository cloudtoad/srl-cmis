#!/usr/bin/env python3
"""cmis: Validate OIF-CMIS 4.x/5.2 registers, build I2C transactions, and decode transceiver state.

Uses only the Python 3 standard library.

Usage modes:
  1. SR Linux CLI plugin (/etc/opt/srlinux/cli/plugins/cmis.py):
       A:leaf1# cmis 10h OutputEqPreCursorTargetRx2 1.5dB interface ethernet-1/4
       A:leaf1# cmis 0x10 0xa2 0x35 interface ethernet-1/4
       A:leaf1# show interface ethernet-1/4 cmis 10h 0xa2 0x35
       A:leaf1# info from state interface ethernet-1/1 cmis *

  2. Library imported by cmis_ndk_agent.py for declarative interface configuration.
  3. Standalone shell command:
       cmis info 10h 0xa2 0x35 --interface ethernet-1/4
       cmis 0x10 0xa2 0x35 --interface ethernet-1/4

Note: sr_cli executes plugin files in a shared global namespace. All module-level
identifiers use the _cms / _CMS / _Cms prefix, except Plugin (when loaded by sr_cli)
and public module aliases bound only when __name__ == "cmis".
"""

from __future__ import annotations

import argparse as _cms_argparse
import base64 as _cms_base64
import contextlib as _cms_contextlib
import ctypes as _cms_ctypes
import dataclasses as _cms_dataclasses
import errno as _cms_errno
import fcntl as _cms_fcntl
import glob as _cms_glob
import json as _cms_json
import os as _cms_os
import re as _cms_re
import shlex as _cms_shlex
import shutil as _cms_shutil
import signal as _cms_signal
import socket as _cms_socket
import subprocess as _cms_subprocess
import sys as _cms_sys
import time as _cms_time
import zlib as _cms_zlib
from typing import Any as _CmsAny, Callable as _CmsCallable, TypeVar as _CmsTypeVar

_CMS_VERSION = "1.0.0"
_CMS_CHIP_ADDR = 0x50
_CMS_RECORD_DIR = "/etc/opt/srlinux/cmis"
_CMS_BUS_MAP_FILE = "/etc/opt/srlinux/cmis/bus_map.json"
_CMS_HW_DETAILS_FILE = "/var/run/srlinux/devices/hw_details.json"
_CMS_WORKER_SOCK = "/var/run/srlinux/cmis.sock"
_CMS_LOCK_FILE = "/var/lock/cmis-i2c.lock"
_CMS_PYTHON = "/usr/bin/python3"
_CMS_ECHO_BIN = "/bin/echo"

_CMS_SCHEMA_CACHE: dict[str, _CmsAny] | None = None
_CmsT = _CmsTypeVar("_CmsT")

# Offset syntax:
#   0xa2 | 162 | 0x88-0x89 | 136-137 | 0xa2[7:4] | 162[7] | 0xa2.7-4 | 162.4
_CMS_OFFSET_RE = _cms_re.compile(
    r"^(0x[0-9A-Fa-f]{1,2}|\d{1,3})"
    r"(?:-(0x[0-9A-Fa-f]{1,2}|\d{1,3}))?"
    r"(?:\[([0-7])(?::([0-7]))?\]|\.([0-7])(?:-([0-7]))?)?$"
)
_CMS_FTRACE_I2C_RE = _cms_re.compile(
    r"^\s*(?P<comm>.+?)-(?P<pid>\d+)\s+\[\d+\]\s+\S+\s+(?P<ts>\d+\.\d+):\s+"
    r"(?P<event>i2c_\w+|smbus_\w+):\s+i2c-(?P<bus>\d+)\s+(?P<body>.*)$"
)
_CMS_FTRACE_ADDR_RE = _cms_re.compile(r"\ba=([0-9A-Fa-f]{2,4})\b")


@_cms_dataclasses.dataclass(frozen=True, slots=True)
class _CmsOffsetSpec:
    """Parsed register byte range and optional bit slice."""

    byte_start: int
    byte_end: int
    bit_hi: int
    bit_lo: int
    has_bits: bool


@_cms_dataclasses.dataclass(frozen=True, slots=True)
class _CmsAdvRef:
    """Parsed CMIS capability advertisement reference (`<page>h:<byte>[.<bits>]`)."""

    page: int
    byte_offset: int
    bit_spec: str


@_cms_dataclasses.dataclass(frozen=True, slots=True)
class _CmsFtraceEvent:
    """Parsed Linux tracefs `i2c_*` or `smbus_*` event header."""

    comm: str
    pid: int
    ts: float
    event: str
    bus: int
    addr: int | None
    body: str


class _CmsError(Exception):
    """Validation or execution error surfaced cleanly to CLI and NDK."""


class _CmsUnsupportedError(_CmsError):
    """Raised when the installed transceiver does not support a CMIS revision, page, or capability."""


class _CmsNotPresentError(_CmsError):
    """Raised when no transceiver acknowledges address 0x50 on the resolved hardware I2C bus."""


class _CmsBusyError(_CmsError):
    """Raised when an active CDB firmware operation (`00h:37/38 CdbIsBusy=1`) owns the optic."""


# CMIS 4.0 / 4.1 datasheet field aliases mapped to canonical CMIS 5.2 names or offsets
_CMS_CMIS4_FIELD_ALIASES: dict[str, dict[str, str]] = {
    "lower": {
        "forcelowpwr": "LowPwrRequestSW",
        "lowpwr": "LowPwrAllowRequestHW",
        "lpmode": "LowPwrRequestHW",
        "lpmodeoverride": "LowPwrAllowRequestHW",
        "swreset": "SoftwareReset",
        "modulereset": "SoftwareReset",
        "revisioncompliance": "CmisRevision",
    },
    "10h": {
        "apply_datapathinit": "0x8f",
        "apply_immediate": "0x90",
        "applydpinit": "0x8f",
        "applyimmediate": "0x90",
    },
}

# SFF-8024 Identifier codes (`00h:0x00`) for legacy non-CMIS modules
_CMS_NON_CMIS_SFF8024_IDS: dict[int, str] = {
    0x03: "SFP/SFP+/SFP28 (SFF-8472)",
    0x0B: "DWDM-SFP/SFP+",
    0x0C: "QSFP (INF-8438)",
    0x0D: "QSFP+ (SFF-8436)",
    0x11: "QSFP28 (SFF-8636)",
}

# SFF-8024 Identifier codes (`00h:0x00`) for CMIS transceivers
_CMS_CMIS_SFF8024_IDS: dict[int, str] = {
    0x18: "QSFP-DD",
    0x19: "OSFP",
    0x1A: "SFP-DD",
    0x1B: "DSFP",
    0x1C: "MiniLinkx4",
    0x1D: "MiniLinkx8",
    0x1E: "QSFP+ (CMIS)",
    0x1F: "SFP-DD (CMIS)",
    0x20: "SFP+ (CMIS)",
    0x21: "OSFP-XD",
    0x22: "ELSFP",
    0x23: "CDFPx4",
    0x24: "CDFPx8",
    0x25: "CDFPx16",
}

_CMS_MODULE_STATES: dict[int, str] = {
    0: "N/A",
    1: "LowPwr",
    2: "PwrUp",
    3: "Ready",
    4: "PwrDn",
    5: "Fault",
}

_CMS_CMIS_YANG_FORM_FACTORS: frozenset[str] = frozenset({
    "osfp", "qsfpdd", "qsfp-dd", "qsfp-cmis", "sfp-cmis",
    "sfpdd", "sfp-dd", "qsfp56", "osfp-xd", "dsfp", "elsfp",
})


def _cms_parse_ftrace_i2c_line(line: str) -> _CmsFtraceEvent | None:
    """Parse one Linux tracefs `i2c_*` or `smbus_*` line into a structured event."""
    match = _CMS_FTRACE_I2C_RE.match(line)
    if not match:
        return None
    body = match.group("body")
    addr_match = _CMS_FTRACE_ADDR_RE.search(body)
    addr = int(addr_match.group(1), 16) if addr_match else None
    return _CmsFtraceEvent(
        comm=match.group("comm").strip(),
        pid=int(match.group("pid")),
        ts=float(match.group("ts")),
        event=match.group("event"),
        bus=int(match.group("bus")),
        addr=addr,
        body=body.strip(),
    )


def _cms_parse_cmis_rev(rev_tok: _CmsAny) -> tuple[int, int] | None:
    """Parse CMIS revision token (`4.0`, `4.1`, `5.2`, `0x40`, `(4, 0)`) to `(major, minor)` or `None`."""
    if rev_tok is None:
        return None
    if isinstance(rev_tok, tuple) and len(rev_tok) == 2:
        return int(rev_tok[0]), int(rev_tok[1])
    if isinstance(rev_tok, int):
        return (rev_tok >> 4) & 0x0F, rev_tok & 0x0F
    s = str(rev_tok).strip().lower()
    if not s or s == "auto":
        return None
    if s.startswith("0x"):
        b = int(s, 16)
        return (b >> 4) & 0x0F, b & 0x0F
    m = _cms_re.match(r"^(\d+)(?:\.(\d+))?$", s)
    if m:
        maj = int(m.group(1))
        mino = int(m.group(2)) if m.group(2) is not None else (2 if maj == 5 else 0)
        return maj, mino
    raise _CmsError(f"invalid CMIS revision '{rev_tok}' (expected e.g. 4.0, 4.1, 5.0, 5.2, or 0x40)")


def _cms_min_cmis_rev_for_target(page_key: str, field: dict[str, _CmsAny]) -> tuple[int, int]:
    """Return minimum `(major, minor)` CMIS revision required for the target page or field."""
    pk = (page_key or "").upper()
    if pk == "15H":
        return (5, 0)  # PTP Timing Characteristics requires CMIS 5.0 or later.
    if pk in ("16H", "17H", "19H"):
        return (5, 1)  # Network Path and General Flags require CMIS 5.1 or later.
    if pk in ("2CH", "2DH", "2FH"):
        return (5, 0)  # Coherent and VDM extensions require CMIS 5.0 or later.
    b0 = field.get("byte_start", 0)
    if pk == "LOWER":
        if b0 == 41:
            return (5, 0)  # 00h:41 ModuleFaultCause requires CMIS 5.0 or later.
        if b0 == 2 and field.get("bit_hi") == 6 and field.get("bit_lo") == 6:
            return (5, 0)  # 00h:2.6 SteppedConfigOnly requires CMIS 5.0 or later.
    elif pk == "10H" and b0 == 232:
        return (5, 0)  # 10h:232 OutputStatusChangedMaskRx requires CMIS 5.0 or later.
    elif pk == "11H" and b0 in (132, 133, 153, 235):
        return (5, 0)  # 11h DPInitPending fields require CMIS 5.0 or later.
    return (4, 0)


def _cms_check_cmis_rev_support(
    page_key: str,
    field: dict[str, _CmsAny],
    cmis_rev: tuple[int, int] | None,
) -> None:
    if cmis_rev is None:
        return
    if cmis_rev < (4, 0):
        raise _CmsUnsupportedError(
            f"UNSUPPORTED_BY_TRANSCEIVER: transceiver reports CMIS {cmis_rev[0]}.{cmis_rev[1]} "
            "(pre-4.0 modules are non-interoperable with CMIS 4.x/5.x)"
        )
    min_rev = _cms_min_cmis_rev_for_target(page_key, field)
    if cmis_rev < min_rev:
        raise _CmsUnsupportedError(
            f"UNSUPPORTED_BY_TRANSCEIVER: target {page_key} {field['name']} requires CMIS "
            f"{min_rev[0]}.{min_rev[1]}+, but transceiver reports CMIS {cmis_rev[0]}.{cmis_rev[1]}"
        )


def _cms_effective_value_table(
    schema: dict[str, _CmsAny],
    field: dict[str, _CmsAny],
    cmis_rev: tuple[int, int] | None = None,
) -> dict[str, _CmsAny] | None:
    """Return value table, applying the CMIS 4.x `12h` GridSpacingTx `33GHz` / `75GHz` swap when `cmis_rev` is 4.x."""
    vt_name = field.get("value_table")
    vt = schema.get("value_tables", {}).get(vt_name) if vt_name else None
    if vt and vt_name == "laser_grid_spacing" and cmis_rev is not None and cmis_rev[0] == 4:
        vals = dict(vt.get("values", {}))
        vals["6"] = {"name": "75GHz", "aliases": []}
        vals["7"] = {"name": "33GHz", "aliases": []}
        return {
            "spec_ref": "CMIS 4.x Tunable Laser Grid Spacing (code 6=75GHz, 7=33GHz; swapped in CMIS 5.0)",
            "values": vals,
            "reserved": list(vt.get("reserved", [])),
        }
    return vt


def _cms_build_platform_bus_tables() -> dict[str, dict[str, _CmsAny]]:
    """Return fixed-configuration 7220 IXR port-to-bus tables for I2C and sysfs access."""
    d2l = [
        21, 20, 23, 22, 26, 24, 25, 29, 27, 28, 31, 30, 32, 35, 34, 33,
        37, 36, 39, 38, 40, 42, 41, 43, 45, 47, 44, 46, 48, 50, 51, 49,
        53, 52, 55, 54, 56, 58, 57, 59, 60, 61, 63, 64, 62, 66, 67, 65,
        12, 13, 14, 15, 16, 17, 18, 19, 10, 11,
    ]
    d3l = [
        10, 11, 12, 13, 15, 14, 17, 16, 6, 7, 8, 9, 18, 19, 20, 21,
        22, 23, 24, 25, 34, 35, 36, 37, 26, 27, 28, 29, 30, 31, 32, 33,
        38, 39,
    ]
    h3 = {1: 46, 2: 47, **{hw + 2: 13 + hw for hw in range(1, 33)}}
    h4_32 = {**{p: p + 6 for p in range(1, 33)}, 33: 2, 34: 2}
    h4_sysfs = {
        **{
            p: f"/sys/bus/platform/drivers/pcie_udb_fpga_device/pcie_udb_fpga_device.{p - 1}/eeprom"
            for p in range(1, 33)
        },
        **{
            p: f"/sys/bus/platform/drivers/pcie_ldb_fpga_device/pcie_ldb_fpga_device.{p - 33}/eeprom"
            for p in range(33, 65)
        },
    }
    h5_32 = {
        1: 14, 2: 15, 3: 18, 4: 19, 5: 22, 6: 23, 7: 26, 8: 27,
        9: 30, 10: 31, 11: 34, 12: 35, 13: 38, 14: 39, 15: 42, 16: 43,
        17: 46, 18: 47, 19: 50, 20: 51, 21: 54, 22: 55, 23: 58, 24: 59,
        25: 62, 26: 63, 27: 66, 28: 67, 29: 70, 30: 71, 31: 74, 32: 75,
        33: 78, 34: 79,
    }
    h5_64 = {
        **h5_32,
        33: 16, 34: 17, 35: 20, 36: 21, 37: 24, 38: 25, 39: 28, 40: 29,
        41: 32, 42: 33, 43: 36, 44: 37, 45: 40, 46: 41, 47: 44, 48: 45,
        49: 48, 50: 49, 51: 52, 52: 53, 53: 56, 54: 57, 55: 60, 56: 61,
        57: 64, 58: 65, 59: 68, 60: 69, 61: 72, 62: 73, 63: 76, 64: 77,
        65: 78, 66: 79,
    }
    h5_64o = {
        **{p: p + 13 for p in range(1, 33)},
        **{p: (p + 14) if (p % 2 == 1) else (p + 12) for p in range(33, 65)},
        65: 78,
        66: 79,
    }
    t81 = {**{p: p + 2 for p in range(1, 65)}, 65: 100, 66: 101}
    return {
        "7220 IXR-D2L": {
            "aliases": ["ixr-d2l", "7220-ixr-d2l", "d2l"],
            "ports": {i + 1: b for i, b in enumerate(d2l)},
        },
        "7220 IXR-D3L": {
            "aliases": ["ixr-d3l", "7220-ixr-d3l", "d3l"],
            "ports": {i + 1: b for i, b in enumerate(d3l)},
        },
        "7220 IXR-D4": {
            "aliases": ["ixr-d4", "7220-ixr-d4", "d4"],
            "ports": {p: p + 14 for p in range(1, 37)},
        },
        "7220 IXR-D5": {
            "aliases": ["ixr-d5", "7220-ixr-d5", "7220 ixr-d5t", "ixr-d5t", "d5"],
            "ports": {p: p + 14 for p in range(1, 35)},
        },
        "7220 IXR-H3": {"aliases": ["ixr-h3", "7220-ixr-h3", "h3"], "ports": h3},
        "7220 IXR-H4": {"aliases": ["ixr-h4", "7220-ixr-h4", "h4"], "ports": {}, "sysfs_eeprom": h4_sysfs},
        "7220 IXR-H4-32D": {
            "aliases": ["ixr-h4-32d", "7220 ixr-h4-32", "ixr-h4-32", "7220-ixr-h4-32d", "h4-32d"],
            "ports": h4_32,
        },
        "7220 IXR-H5-32D": {
            "aliases": ["ixr-h5-32d", "7220 ixr-h5-32", "ixr-h5-32", "7220-ixr-h5-32d", "h5-32d"],
            "ports": h5_32,
        },
        "7220 IXR-H5-64D": {
            "aliases": ["ixr-h5-64d", "7220 ixr-h5-64", "ixr-h5-64", "7220-ixr-h5-64d", "h5-64d"],
            "ports": h5_64,
        },
        "7220 IXR-H5-64O": {
            "aliases": [
                "ixr-h5-64o",
                "7220 ixr-h5-64o-512",
                "ixr-h5-64o-512",
                "7220-ixr-h5-64o",
                "h5-64o",
                "accton_as9817_64o-r0",
            ],
            "ports": h5_64o,
        },
        "7220 IXR-H6-64O": {
            "aliases": ["7220 ixr-h6-64", "ixr-h6-64", "ixr-h6-64o", "7220-ixr-h6-64", "h6-64", "h6-64o"],
            "ports": {p: p + 4 for p in range(1, 67)},
        },
        "7220 IXR-H6-128": {
            "aliases": ["ixr-h6-128", "7220-ixr-h6-128", "h6-128"],
            "ports": {p: p + 4 for p in range(1, 130)},
        },
        "7220 IXR-S9610-36D": {
            "aliases": ["ufispace_s9610_36d", "x86_64-ufispace_s9610_36d-r0", "s9610-36d", "s9610"],
            "ports": {p: p + 3 for p in range(1, 37)},
        },
        "7220 IXR-T81-64": {"aliases": ["t81-64", "ixr-t81-64"], "ports": t81},
    }


_CMS_PLATFORM_BUS_TABLES = _cms_build_platform_bus_tables()


def _cms_match_platform_table(raw_plat: str | None) -> tuple[str | None, dict[str, _CmsAny] | None]:
    if not raw_plat:
        return None, None
    s = str(raw_plat).strip().lower()
    if not s:
        return None, None
    # 1. Exact canonical or alias match
    for canonical, entry in _CMS_PLATFORM_BUS_TABLES.items():
        if s == canonical.lower() or any(s == a.lower() for a in entry.get("aliases", [])):
            return canonical, entry
    # 2. Longest-token substring match against DMI / ONIE strings
    candidates: list[tuple[int, str, dict[str, _CmsAny]]] = []
    for canonical, entry in _CMS_PLATFORM_BUS_TABLES.items():
        needles = [canonical.lower(), *(a.lower() for a in entry.get("aliases", []))]
        for needle in needles:
            if len(needle) >= 5 and needle in s:
                candidates.append((len(needle), canonical, entry))
    if candidates:
        candidates.sort(key=lambda item: -item[0])
        return candidates[0][1], candidates[0][2]
    return None, None


def _cms_detect_platform(explicit_platform: str | None = None) -> str | None:
    """Detect Nokia 7220 IXR SKU from override, env, hw_details.json, config, DMI, or ONIE."""
    if explicit_platform and str(explicit_platform).strip().lower() not in ("", "auto"):
        return str(explicit_platform).strip()
    env_p = _cms_os.environ.get("CMIS_PLATFORM", "").strip()
    if env_p and env_p.lower() != "auto":
        return env_p
    env_hw = _cms_os.environ.get("CMIS_HW_DETAILS_FILE", "").strip()
    hw_candidates = (
        [env_hw] if env_hw else [_CMS_HW_DETAILS_FILE, "/opt/srlinux/var/run/devices/hw_details.json"]
    )
    for hw_file in hw_candidates:
        with _cms_contextlib.suppress(OSError, ValueError):
            if _cms_os.path.isfile(hw_file):
                with open(hw_file, encoding="utf-8", errors="ignore") as fh:
                    hw_data = _cms_json.load(fh)
                if isinstance(hw_data, dict):
                    cname = hw_data.get("chassis_name")
                    if isinstance(cname, str) and cname.strip() and _cms_match_platform_table(cname)[0]:
                        return cname.strip()
    for pfile in (
        "/etc/opt/srlinux/cmis/platform",
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/board_name",
    ):
        with _cms_contextlib.suppress(OSError):
            if _cms_os.path.isfile(pfile):
                with open(pfile, encoding="utf-8", errors="ignore") as fh:
                    val = fh.read().strip()
                if val and _cms_match_platform_table(val)[0]:
                    return val
    with _cms_contextlib.suppress(OSError):
        if _cms_os.path.isfile("/etc/machine.conf"):
            with open("/etc/machine.conf", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if "=" in line:
                        _, v = line.strip().split("=", 1)
                        if _cms_match_platform_table(v)[0]:
                            return v.strip()
    return None


def _cms_load_schema(schema_path: str | None = None) -> dict[str, _CmsAny]:
    global _CMS_SCHEMA_CACHE
    if _CMS_SCHEMA_CACHE is not None and schema_path is None:
        return _CMS_SCHEMA_CACHE

    candidates: list[str] = []
    if schema_path:
        candidates.append(schema_path)
    with _cms_contextlib.suppress(NameError):
        here = _cms_os.path.dirname(_cms_os.path.abspath(__file__))
        candidates.append(_cms_os.path.join(here, "cmis-05.2.schema.json"))
        candidates.append(_cms_os.path.join(_cms_os.path.dirname(here), "schemas", "cmis-05.2.schema.json"))
    candidates.extend([
        "/etc/opt/srlinux/cmis/cmis-05.2.schema.json",
        "/etc/opt/srlinux/cli/plugins/cmis-05.2.schema.json",
    ])

    for p in candidates:
        if p and _cms_os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                data: dict[str, _CmsAny] = _cms_json.load(f)
            if schema_path is None:
                _CMS_SCHEMA_CACHE = data
            return data

    if _CMS_EMBEDDED_SCHEMA_B64:
        raw = _cms_zlib.decompress(_cms_base64.b64decode(_CMS_EMBEDDED_SCHEMA_B64))
        data = _cms_json.loads(raw.decode("utf-8"))
        if schema_path is None:
            _CMS_SCHEMA_CACHE = data
        return data

    raise _CmsError("CMIS 5.2 schema not found (expected cmis-05.2.schema.json or embedded payload)")


def _cms_parse_int_token(tok: str) -> int | None:
    s = tok.strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    if s.endswith("h") and _cms_re.match(r"^[0-9a-f]{1,2}h$", s):
        return int(s[:-1], 16)
    if s.isdigit():
        return int(s, 10)
    return None


def _cms_synthesize_unlisted_page(pnum: int) -> tuple[str, dict[str, _CmsAny]]:
    """Support valid CMIS pages outside Chapter 8 tables (Custom B0h-FFh, 1Eh-1Fh, CDB EPL A0h-AFh, VDM 20h-2Bh)."""
    pkey = f"{pnum:02X}h"
    if (0x06 <= pnum <= 0x0F) or (0x1A <= pnum <= 0x1D) or pnum == 0x2E or (0x50 <= pnum <= 0x9E):
        raise _CmsError(f"CMIS page {pkey} (0x{pnum:02x}) is Reserved in OIF-CMIS-05.2 Table 8-1 and not accessible")
    if pnum == 0x05 or (0x30 <= pnum <= 0x4F):
        title = f"OIF Restricted Extension Page {pkey}"
        banked, max_banks, access = (pnum >= 0x30), (4 if pnum >= 0x30 else 1), "mixed"
    elif pnum in (0x1E, 0x1F):
        title = f"Banked Custom Vendor Page {pkey}"
        banked, max_banks, access = True, 4, "RW"
    elif 0x20 <= pnum <= 0x2B:
        title = f"VDM Descriptors / Samples / Thresholds Page {pkey}"
        banked, max_banks, access = True, 4, "RO"
    elif 0xA0 <= pnum <= 0xAF:
        title = f"CDB Extended Payload (EPL) Page {pkey}"
        banked, max_banks, access = True, 2, "RW"
    elif 0xB0 <= pnum <= 0xFF:
        title = f"Custom Vendor Page {pkey}"
        banked, max_banks, access = False, 1, "RW"
    else:
        title = f"CMIS Page {pkey}"
        banked, max_banks, access = (0x10 <= pnum <= 0x2F), (4 if 0x10 <= pnum <= 0x2F else 1), "RW"
    return pkey, {
        "page": pkey,
        "page_hex": pnum,
        "title": title,
        "aliases": [f"0x{pnum:02x}"],
        "banked": banked,
        "max_banks": max_banks,
        "access": access,
        "byte_range": [128, 255],
        "fields": [],
    }


def _cms_resolve_page(schema: dict[str, _CmsAny], page_token: str | None) -> tuple[str, dict[str, _CmsAny]]:
    """Resolve symbolic page (`lower`, `lane-config`), CMIS hex (`10h`), C hex (`0x10`), or decimal (`16` -> `10h`)."""
    if not page_token:
        raise _CmsError("missing CMIS page (e.g. lower, 00h, 10h, 0x10, 16, tunable-laser)")
    tok = str(page_token).strip()
    low = tok.lower()
    pages: dict[str, dict[str, _CmsAny]] = schema["pages"]

    # 1. Exact page key or named alias match
    for pk, pmeta in pages.items():
        if low == pk.lower() or any(low == a.lower() for a in pmeta.get("aliases", [])):
            return pk, pmeta

    # 2. Numeric hex (0x10, 10h) or decimal (16 -> 10h)
    pnum = _cms_parse_int_token(tok)
    if pnum is not None:
        if not (0 <= pnum <= 255):
            raise _CmsError(f"CMIS page number must be 0..255 (0x00..0xff), got {tok}")
        canonical = f"{pnum:02X}h"
        for pk, pmeta in pages.items():
            if pk.lower() == canonical.lower():
                return pk, pmeta
        return _cms_synthesize_unlisted_page(pnum)

    valid = ", ".join(pages)
    raise _CmsError(f"unknown CMIS page '{page_token}' (valid pages: {valid}, or 0x00..0xff / 0..255)")


def _cms_parse_offset_token(target_token: str | None) -> _CmsOffsetSpec | None:
    """Parse byte offset, range, or bit slice (e.g. `0xa2`, `162`, `0x88-0x89`, `0xa2[7:4]`, `162.7-4`)."""
    if not target_token:
        return None
    m = _CMS_OFFSET_RE.match(str(target_token).strip())
    if not m:
        return None
    b0 = int(m.group(1), 16) if m.group(1).lower().startswith("0x") else int(m.group(1), 10)
    b1 = (int(m.group(2), 16) if m.group(2).lower().startswith("0x") else int(m.group(2), 10)) if m.group(2) else b0
    if b1 < b0:
        raise _CmsError(f"invalid byte offset range '{target_token}' (end < start)")
    has_bits = False
    bit_hi, bit_lo = 7, 0
    if m.group(3) is not None:
        has_bits = True
        ba = int(m.group(3))
        bb = int(m.group(4)) if m.group(4) is not None else ba
        bit_hi, bit_lo = max(ba, bb), min(ba, bb)
    elif m.group(5) is not None:
        has_bits = True
        ba = int(m.group(5))
        bb = int(m.group(6)) if m.group(6) is not None else ba
        bit_hi, bit_lo = max(ba, bb), min(ba, bb)
    if has_bits and b1 != b0:
        raise _CmsError(
            f"bit slice '{target_token}' is only supported on a single byte offset, not a multi-byte range"
        )
    return _CmsOffsetSpec(byte_start=b0, byte_end=b1, bit_hi=bit_hi, bit_lo=bit_lo, has_bits=has_bits)


def _cms_fields_at_bytes(
    pmeta: dict[str, _CmsAny],
    b0: int,
    b1: int,
    control_set: str | None = None,
) -> list[dict[str, _CmsAny]]:
    out: list[dict[str, _CmsAny]] = []
    for f in pmeta["fields"]:
        if f["byte_end"] < b0 or f["byte_start"] > b1:
            continue
        if control_set and f.get("control_set") and f["control_set"].upper() != control_set.upper():
            continue
        out.append(f)
    out.sort(key=lambda item: (item["byte_start"], -item["bit_hi"]))
    return out


def _cms_translate_cmis4_alias(
    schema: dict[str, _CmsAny],
    page_key: str,
    pmeta: dict[str, _CmsAny],
    target_token: str,
    control_set: str | None,
) -> tuple[str, dict[str, _CmsAny], str]:
    """Translate CMIS 4.0 datasheet aliases (including `SCS1::Apply_Immediate`) to canonical targets."""
    raw_t = str(target_token).strip()
    eff_cs = control_set.upper() if control_set else None
    if "::" in raw_t:
        cs_prefix, raw_t_body = raw_t.split("::", 1)
        eff_cs = cs_prefix.strip().upper()
    else:
        raw_t_body = raw_t

    lower_alias_tbl = _CMS_CMIS4_FIELD_ALIASES["lower"]
    alias_page = "lower" if page_key in ("lower", "00h") and raw_t_body.lower() in lower_alias_tbl else page_key.lower()
    page_aliases = _CMS_CMIS4_FIELD_ALIASES.get(alias_page, {})
    if raw_t_body.lower() in page_aliases:
        mapped_tok = page_aliases[raw_t_body.lower()]
        if alias_page == "10h" and eff_cs == "SCS1":
            mapped_tok = {"0x8f": "0xb2", "0x90": "0xb3"}.get(mapped_tok, mapped_tok)
        if alias_page == "lower" and page_key == "00h":
            page_key, pmeta = "lower", schema["pages"]["lower"]
        return page_key, pmeta, mapped_tok
    return page_key, pmeta, target_token


def _cms_resolve_raw_offset_target(
    schema: dict[str, _CmsAny],
    page_key: str,
    pmeta: dict[str, _CmsAny],
    target_token: str,
    spec: _CmsOffsetSpec,
    control_set: str | None,
) -> tuple[str, dict[str, _CmsAny], dict[str, _CmsAny]]:
    """Resolve an explicit byte offset or bit slice into an exact field or annotated raw target."""
    b0, b1, bit_hi, bit_lo, has_bits = spec.byte_start, spec.byte_end, spec.bit_hi, spec.bit_lo, spec.has_bits
    if page_key == "00h" and b1 <= 127:
        page_key = "lower"
        pmeta = schema["pages"]["lower"]

    lo_bound, hi_bound = pmeta["byte_range"]
    if not (lo_bound <= b0 <= hi_bound and lo_bound <= b1 <= hi_bound):
        raise _CmsError(
            f"offset {target_token} ({b0}..{b1} / 0x{b0:02x}..0x{b1:02x}) out of bounds for page {page_key} "
            f"(valid: {lo_bound}..{hi_bound} / 0x{lo_bound:02x}..0x{hi_bound:02x})"
        )

    overlapping = _cms_fields_at_bytes(pmeta, b0, b1, control_set=control_set)
    exact = [
        f
        for f in overlapping
        if f["byte_start"] == b0 and f["byte_end"] == b1 and f["bit_hi"] == bit_hi and f["bit_lo"] == bit_lo
    ]
    if len(exact) == 1:
        matched = dict(exact[0])
        matched["addressed_as_offset"] = str(target_token)
        return page_key, pmeta, matched

    b_len = b1 - b0 + 1
    width = (b_len * 8) if b_len > 1 else (bit_hi - bit_lo + 1)
    slice_overlaps = [f for f in overlapping if not (b_len == 1 and (f["bit_hi"] < bit_lo or f["bit_lo"] > bit_hi))]
    if slice_overlaps:
        writable_sub = [f for f in slice_overlaps if f["access"] in ("RW", "WO")]
        if not writable_sub:
            access = slice_overlaps[0]["access"]
        elif all(f["access"] == "WO" for f in writable_sub):
            access = "WO"
        else:
            access = "RW"
        csets = {f.get("control_set") for f in slice_overlaps if f.get("control_set")}
        cset = sorted(csets)[0] if len(csets) == 1 else None
        adv = next((f["advertisement"] for f in slice_overlaps if f.get("advertisement")), None)
        sub_names = ", ".join(
            f"{f['name']}[{f['bit_hi']}:{f['bit_lo']}]" if f["bit_width"] < 8 else f["name"] for f in slice_overlaps
        )
        desc = f"Raw offset covering: {sub_names}"
        single_wo = any(f.get("single_byte_write_only") for f in slice_overlaps)
    else:
        access = pmeta["access"] if pmeta["access"] in ("RO", "RW", "RO/COR") else "RW"
        cset, adv = None, None
        desc = f"Raw register access at {page_key}:0x{b0:02x}"
        single_wo = False

    if b_len == 1:
        syn_name = f"0x{b0:02x}[{bit_hi}:{bit_lo}]" if has_bits else f"0x{b0:02x}"
        dtype = "BITS" if width < 8 else "U8"
    else:
        syn_name = f"0x{b0:02x}-0x{b1:02x}"
        dtype = "U16" if b_len == 2 else ("U32" if b_len == 4 else "BYTES")

    raw_field: dict[str, _CmsAny] = {
        "name": syn_name,
        "page": page_key,
        "byte_start": b0,
        "byte_end": b1,
        "byte_length": b_len,
        "bit_hi": bit_hi,
        "bit_lo": bit_lo,
        "bit_width": width,
        "access": access,
        "optionality": "Raw",
        "data_type": dtype,
        "control_set": cset,
        "advertisement": adv,
        "single_byte_write_only": single_wo,
        "value_table": None,
        "unit_scale": None,
        "addressed_as_offset": str(target_token),
        "subfields": slice_overlaps if b_len == 1 and not has_bits else [],
        "description": desc,
    }
    return page_key, pmeta, raw_field


def _cms_resolve_field(
    pmeta: dict[str, _CmsAny],
    field_token: str | None,
    control_set: str | None = None,
) -> dict[str, _CmsAny]:
    if not field_token:
        raise _CmsError(f"missing field name on page {pmeta['page']}")
    raw = field_token.strip()
    explicit_cs = control_set.upper() if control_set else None
    if "::" in raw:
        cs_part, raw = raw.split("::", 1)
        explicit_cs = cs_part.strip().upper()

    alias_tbl = _CMS_CMIS4_FIELD_ALIASES.get(pmeta["page"].lower(), {})
    if raw.lower() in alias_tbl:
        raw = alias_tbl[raw.lower()]

    matches = [f for f in pmeta["fields"] if f["name"].lower() == raw.lower()]
    if not matches:
        needle = raw.lower()
        near = sorted({f["name"] for f in pmeta["fields"] if needle in f["name"].lower()})[:8]
        hint = f" (did you mean: {', '.join(near)}?)" if near else ""
        raise _CmsError(f"unknown field '{field_token}' on page {pmeta['page']} ({pmeta['title']}){hint}")

    if len(matches) == 1:
        f = matches[0]
        if explicit_cs and f.get("control_set") and f["control_set"].upper() != explicit_cs:
            raise _CmsError(
                f"field '{f['name']}' on page {pmeta['page']} belongs to {f['control_set']}, not {explicit_cs}"
            )
        return f

    target_cs = explicit_cs or "SCS0"
    for candidate in matches:
        if (candidate.get("control_set") or "").upper() == target_cs:
            return candidate
    return matches[0]


def _cms_resolve_target(
    schema: dict[str, _CmsAny],
    page_token: str | None,
    target_token: str | None,
    control_set: str | None = None,
    is_write: bool = True,
) -> tuple[str, dict[str, _CmsAny], dict[str, _CmsAny]]:
    """Resolve `(page_token, target_token)` where `target_token` is a CMIS field name or raw offset."""
    del is_write
    page_key, pmeta = _cms_resolve_page(schema, page_token)
    if not target_token:
        raise _CmsError(f"missing field name or byte offset on page {page_key}")

    page_key, pmeta, norm_target = _cms_translate_cmis4_alias(schema, page_key, pmeta, target_token, control_set)
    parsed_off = _cms_parse_offset_token(norm_target)
    if parsed_off is not None:
        return _cms_resolve_raw_offset_target(schema, page_key, pmeta, norm_target, parsed_off, control_set)

    try:
        fld = _cms_resolve_field(pmeta, norm_target, control_set=control_set)
        return page_key, pmeta, fld
    except _CmsError:
        if page_key == "00h" and "lower" in schema["pages"]:
            with _cms_contextlib.suppress(_CmsError):
                low_meta = schema["pages"]["lower"]
                fld = _cms_resolve_field(low_meta, norm_target, control_set=control_set)
                return "lower", low_meta, fld
        raise


def _cms_resolve_bus_ext(
    interface: str | None,
    explicit_bus: int | None = None,
    explicit_platform: str | None = None,
    require_hardware: bool = False,
) -> tuple[int, str, str | None, bool]:
    """Resolve `(bus, bus_source, sysfs_eeprom_path, is_verified_hw)` for an SR Linux interface."""
    if explicit_bus is not None:
        if not (0 <= explicit_bus <= 255):
            raise _CmsError(f"I2C bus number must be in 0..255, got {explicit_bus}")
        if require_hardware:
            raise _CmsError(
                f"security policy: arbitrary I2C bus override (bus={explicit_bus}) is disabled on live hardware; "
                "target an SR Linux transceiver interface (e.g. ethernet-1/4)"
            )
        return explicit_bus, "explicit", None, False

    if not interface:
        if require_hardware:
            raise _CmsError("hardware I2C execution requires an ethernet interface or explicit bus=<N>")
        return 1, "default", None, False

    ifname = interface.strip()
    if not ifname.startswith("ethernet-"):
        raise _CmsError(
            f"interface '{ifname}' does not carry a pluggable CMIS transceiver (expected ethernet-<slot>/<port>)"
        )

    m = _cms_re.match(r"^ethernet-(\d+)/(?:m\d+/)?(\d+)(?:/(\d+))?$", ifname)
    if not m:
        raise _CmsError(f"invalid SR Linux ethernet interface name '{ifname}'")
    slot, port = int(m.group(1)), int(m.group(2))
    cage_if = f"ethernet-{slot}/{port}"

    # 1. Operator JSON override file (/etc/opt/srlinux/cmis/bus_map.json or CMIS_BUS_MAP_FILE)
    bmap_path = _cms_os.environ.get("CMIS_BUS_MAP_FILE", _CMS_BUS_MAP_FILE)
    det_plat = _cms_detect_platform(explicit_platform)
    if bmap_path and _cms_os.path.isfile(bmap_path):
        with _cms_contextlib.suppress(OSError, ValueError):
            with open(bmap_path, encoding="utf-8") as bf:
                bmap = _cms_json.load(bf)
            p_sub = bmap
            if isinstance(bmap.get("platforms"), dict) and det_plat:
                can_p, _ = _cms_match_platform_table(det_plat)
                p_sub = bmap["platforms"].get(det_plat) or (bmap["platforms"].get(can_p) if can_p else None) or bmap
            for key in (ifname, cage_if, str(port)):
                if isinstance(p_sub, dict) and key in p_sub:
                    val = p_sub[key]
                    if isinstance(val, int):
                        return val, f"bus_map:{bmap_path}", None, True
                    if isinstance(val, str) and val.startswith("/"):
                        return 0, f"bus_map:{bmap_path}", val, True

    # 2. Kernel sysfs port_name label (/sys/bus/i2c/devices/*-0050/port_name)
    for pfile in sorted(_cms_glob.glob("/sys/bus/i2c/devices/*-0050/port_name")):
        try:
            with open(pfile, encoding="utf-8") as pf:
                pname = pf.read().strip()
        except OSError:
            continue
        if pname in (ifname, cage_if, f"e{slot}-{port}", f"port{port}"):
            dev = _cms_os.path.basename(_cms_os.path.dirname(pfile))
            bus_str = dev.split("-", 1)[0]
            if bus_str.isdigit():
                return int(bus_str), f"sysfs:{pfile}", None, True

    # 3. Built-in Nokia 7220 IXR static platform tables
    if det_plat:
        can_plat, pentry = _cms_match_platform_table(det_plat)
        if pentry is None:
            if require_hardware:
                supported = ", ".join(sorted(_CMS_PLATFORM_BUS_TABLES))
                raise _CmsError(
                    f"unrecognized platform '{det_plat}' for {ifname} "
                    f"(supported 7220 IXR platforms: {supported}; or provide bus=<N> / {bmap_path})"
                )
        else:
            if slot != 1:
                raise _CmsError(f"fixed 7220 IXR platform {can_plat} only supports slot 1 (got {ifname})")
            sysfs_map = pentry.get("sysfs_eeprom", {})
            if port in sysfs_map:
                return 0, f"platform:{can_plat}", sysfs_map[port], True
            ports_map = pentry.get("ports", {})
            if port in ports_map:
                return int(ports_map[port]), f"platform:{can_plat}", None, True
            max_p = max([*ports_map, *sysfs_map, 0])
            raise _CmsError(f"port {port} ({ifname}) out of range for {can_plat} (valid ports: 1..{max_p})")

    # 4. Fail-closed on hardware execution; deterministic synthetic bus in offline echo mode
    if require_hardware:
        raise _CmsError(
            f"cannot verify hardware I2C bus for {ifname} (platform={det_plat or 'undetected'}); "
            f"specify --bus / bus=<N>, --platform, or {bmap_path}"
        )
    bus = (slot - 1) * 64 + 10 + port
    return bus, f"simulated-mux(slot={slot},port={port})", None, False


def _cms_reverse_bus_map(explicit_platform: str | None = None) -> dict[int, str]:
    """Return `{bus_int: 'ethernet-1/<port>'}` for the detected or specified 7220 IXR platform."""
    out: dict[int, str] = {}
    plat_str = _cms_detect_platform(explicit_platform=explicit_platform)
    _can, pentry = _cms_match_platform_table(plat_str)
    if pentry and pentry.get("ports"):
        for port_str, bus_num in pentry["ports"].items():
            out[int(bus_num)] = f"ethernet-1/{int(port_str)}"
    bmap_path = _cms_os.environ.get("CMIS_BUS_MAP_FILE", _CMS_BUS_MAP_FILE)
    if bmap_path and _cms_os.path.isfile(bmap_path):
        with _cms_contextlib.suppress(OSError, ValueError):
            with open(bmap_path, encoding="utf-8") as fh:
                ov = _cms_json.load(fh)
            if isinstance(ov, dict):
                for k, v in ov.items():
                    if isinstance(v, int):
                        out[int(v)] = str(k)
    return out


def _cms_normalize_cage_ifname(ifname: str | None) -> str | None:
    """Normalize an SR Linux ethernet interface name to its physical cage (`ethernet-<slot>/<port>`)."""
    if not ifname:
        return None
    m = _cms_re.match(r"^ethernet-(\d+)/(?:m\d+/)?(\d+)(?:/\d+)?$", ifname.strip())
    if not m:
        return None
    return f"ethernet-{int(m.group(1))}/{int(m.group(2))}"


def _cms_port_sort_key(ifname: str) -> tuple[int, int, str]:
    m = _cms_re.match(r"^ethernet-(\d+)/(\d+)", ifname)
    if m:
        return (int(m.group(1)), int(m.group(2)), ifname)
    return (9999, 9999, ifname)


def _cms_load_bus_map_override(det_plat: str | None) -> tuple[dict[str, dict[str, _CmsAny]], str]:
    bmap_path = _cms_os.environ.get("CMIS_BUS_MAP_FILE", _CMS_BUS_MAP_FILE)
    out: dict[str, dict[str, _CmsAny]] = {}
    if not (bmap_path and _cms_os.path.isfile(bmap_path)):
        return out, bmap_path
    with _cms_contextlib.suppress(OSError, ValueError):
        with open(bmap_path, encoding="utf-8") as bf:
            bmap = _cms_json.load(bf)
        if not isinstance(bmap, dict):
            return out, bmap_path
        p_sub = bmap
        if isinstance(bmap.get("platforms"), dict) and det_plat:
            can_p, _ = _cms_match_platform_table(det_plat)
            p_sub = bmap["platforms"].get(det_plat) or (bmap["platforms"].get(can_p) if can_p else None) or bmap
        if isinstance(p_sub, dict):
            for key, val in p_sub.items():
                kstr = str(key).strip()
                ifname = f"ethernet-1/{int(kstr)}" if kstr.isdigit() else _cms_normalize_cage_ifname(kstr)
                if not ifname:
                    continue
                if isinstance(val, int):
                    out[ifname] = {
                        "interface": ifname, "bus": int(val), "sysfs_eeprom": None,
                        "bus_source": f"bus_map:{bmap_path}", "is_verified_hw": True,
                    }
                elif isinstance(val, str) and val.startswith("/"):
                    out[ifname] = {
                        "interface": ifname, "bus": 0, "sysfs_eeprom": val,
                        "bus_source": f"bus_map:{bmap_path}", "is_verified_hw": True,
                    }
    return out, bmap_path


def _cms_enumerate_platform_ports(
    explicit_platform: str | None = None,
) -> tuple[str | None, list[dict[str, _CmsAny]]]:
    """Enumerate physical transceiver ports and hardware I2C mappings for the chassis."""
    det_plat = _cms_detect_platform(explicit_platform)
    can_plat, pentry = _cms_match_platform_table(det_plat)
    by_if: dict[str, dict[str, _CmsAny]] = {}

    if pentry is not None:
        for port, bus in pentry.get("ports", {}).items():
            ifname = f"ethernet-1/{int(port)}"
            by_if[ifname] = {
                "interface": ifname, "bus": int(bus), "sysfs_eeprom": None,
                "bus_source": f"platform:{can_plat}", "is_verified_hw": True,
            }
        for port, ep_path in pentry.get("sysfs_eeprom", {}).items():
            ifname = f"ethernet-1/{int(port)}"
            by_if[ifname] = {
                "interface": ifname, "bus": 0, "sysfs_eeprom": str(ep_path),
                "bus_source": f"platform:{can_plat}", "is_verified_hw": True,
            }

    ov_map, _ = _cms_load_bus_map_override(det_plat)
    by_if.update(ov_map)

    sysfs_patterns = ["/sys/bus/i2c/devices/*-0050/port_name"]
    if "CMIS_I2C_SYSFS_ROOT" in _cms_os.environ:
        sroot = _cms_os.environ["CMIS_I2C_SYSFS_ROOT"].rstrip("/")
        sysfs_patterns.append(f"{sroot}/i2c-*/*-0050/port_name")
    for pat in sysfs_patterns:
        for pfile in sorted(_cms_glob.glob(pat)):
            try:
                with open(pfile, encoding="utf-8") as pf:
                    pname = pf.read().strip()
            except OSError:
                continue
            ifname = _cms_normalize_cage_ifname(pname)
            if not ifname:
                m_alt = _cms_re.match(r"^(?:e(\d+)-(\d+)|port(\d+))$", pname)
                if m_alt:
                    if m_alt.group(3):
                        ifname = f"ethernet-1/{int(m_alt.group(3))}"
                    else:
                        ifname = f"ethernet-{int(m_alt.group(1))}/{int(m_alt.group(2))}"
            dev = _cms_os.path.basename(_cms_os.path.dirname(pfile))
            bus_str = dev.split("-", 1)[0]
            if ifname and bus_str.isdigit() and ifname not in by_if:
                by_if[ifname] = {
                    "interface": ifname, "bus": int(bus_str), "sysfs_eeprom": None,
                    "bus_source": f"sysfs:{pfile}", "is_verified_hw": True,
                }

    ordered = [by_if[k] for k in sorted(by_if, key=_cms_port_sort_key)]
    return (can_plat or det_plat), ordered


def _cms_resolve_bus(
    interface: str | None,
    explicit_bus: int | None = None,
    explicit_platform: str | None = None,
) -> tuple[int, str]:
    bus, bus_source, _, _ = _cms_resolve_bus_ext(
        interface, explicit_bus=explicit_bus, explicit_platform=explicit_platform, require_hardware=False
    )
    return bus, bus_source


def _cms_format_valid_values(vt: dict[str, _CmsAny]) -> str:
    return ", ".join(
        f"{k}={vt['values'][k]['name']}" for k in sorted(vt.get("values", {}), key=int)
    )


def _cms_decode_single_field_int(
    schema: dict[str, _CmsAny],
    field: dict[str, _CmsAny],
    raw_int: int,
    cmis_rev: tuple[int, int] | None = None,
) -> str:
    """Format an integer slice value using the field value table or physical unit scale."""
    vt = _cms_effective_value_table(schema, field, cmis_rev=cmis_rev)
    unit_info = field.get("unit_scale")
    width = field["bit_width"]

    val = raw_int
    if field["data_type"].startswith("S") and raw_int >= (1 << (width - 1)):
        val = raw_int - (1 << width)

    if vt:
        if str(val) in vt.get("values", {}):
            return f"{vt['values'][str(val)]['name']} (code {val} / 0x{raw_int:x})"
        if val in vt.get("reserved", []):
            return f"RESERVED (code {val} / 0x{raw_int:x} in {vt['spec_ref']})"
    if unit_info:
        return f"{val * unit_info['lsb']:g} {unit_info['unit']} (raw {val} / 0x{raw_int:x})"
    return f"{val} (0x{raw_int:x})"


def _cms_decode_byte_subfields(
    schema: dict[str, _CmsAny],
    subfields: list[dict[str, _CmsAny]],
    byte_val: int,
    check_reserved: bool = False,
    cmis_rev: tuple[int, int] | None = None,
) -> list[dict[str, _CmsAny]]:
    """Decode an 8-bit register across all overlapping CMIS bitfields."""
    decoded_parts: list[dict[str, _CmsAny]] = []
    for sf in sorted(subfields, key=lambda item: -item["bit_hi"]):
        if sf["byte_length"] != 1:
            continue
        mask = (1 << sf["bit_width"]) - 1
        slice_val = (byte_val >> sf["bit_lo"]) & mask
        vt = _cms_effective_value_table(schema, sf, cmis_rev=cmis_rev)
        if check_reserved and vt and slice_val in vt.get("reserved", []):
            valid = _cms_format_valid_values(vt)
            raise _CmsError(
                f"raw byte 0x{byte_val:02x} sets {sf['name']} [{sf['bit_hi']}:{sf['bit_lo']}] = "
                f"{slice_val} (0x{slice_val:x}), which is Reserved in {vt['spec_ref']} (valid: {valid})"
            )
        label = _cms_decode_single_field_int(schema, sf, slice_val, cmis_rev=cmis_rev)
        decoded_parts.append({
            "field": sf["name"],
            "bits": f"{sf['bit_hi']}..{sf['bit_lo']}",
            "access": sf["access"],
            "raw": slice_val,
            "decoded": label,
        })
    return decoded_parts


def _cms_encode_bytes_or_ascii(field: dict[str, _CmsAny], sval: str) -> tuple[str, str, list[int]]:
    b_len = field["byte_length"]
    if sval.lower().startswith("0x"):
        hex_body = sval[2:].replace("_", "").replace(":", "")
        if not hex_body or len(hex_body) % 2 != 0:
            raise _CmsError(f"hex byte string '{sval}' must have an even number of hex digits")
        try:
            raw_bytes = list(bytes.fromhex(hex_body))
        except ValueError as exc:
            raise _CmsError(f"invalid hex byte string '{sval}': {exc}") from exc
    else:
        raw_bytes = list(sval.encode("ascii", errors="strict"))
    if not (1 <= len(raw_bytes) <= b_len):
        raise _CmsError(f"field '{field['name']}' accepts 1..{b_len} bytes, got {len(raw_bytes)} bytes")
    hex_repr = "0x" + bytes(raw_bytes).hex()
    return hex_repr, hex_repr, raw_bytes


def _cms_parse_scaled_or_int_value(
    field: dict[str, _CmsAny],
    sval: str,
    vt: dict[str, _CmsAny] | None,
    unit_info: dict[str, _CmsAny] | None,
) -> tuple[int, str | None]:
    dtype = field["data_type"]
    width = field["bit_width"]
    is_raw_hex_or_bin = sval.lower().startswith(("0x", "0b"))

    um = _cms_re.match(r"^([+-]?\d+(?:\.\d+)?)\s*([A-Za-z]+)$", sval)
    if unit_info and um and not is_raw_hex_or_bin:
        num_f = float(um.group(1))
        u_tok = um.group(2).lower()
        alt = unit_info.get("alt_units", {})
        if u_tok not in alt:
            supported = ", ".join(sorted(alt))
            raise _CmsError(f"unknown unit '{um.group(2)}' for field '{field['name']}' (supported units: {supported})")
        ival = int(round(num_f * alt[u_tok]))
        uword = ival & ((1 << width) - 1)
        return ival, f"{ival * unit_info['lsb']:g} {unit_info['unit']} (raw {ival} / 0x{uword:x})"

    if width == 1 and vt is None and sval.lower() in ("true", "false", "enable", "disable", "on", "off"):
        return (1 if sval.lower() in ("true", "enable", "on") else 0), None

    try:
        if sval.lower().startswith("0b"):
            ival = int(sval, 2)
        elif sval.lower().startswith("0x"):
            ival = int(sval, 16)
        elif sval.lower().endswith("h") and _cms_re.match(r"^[0-9a-f]+h$", sval.lower()):
            ival = int(sval[:-1], 16)
            is_raw_hex_or_bin = True
        else:
            ival = int(sval, 10)
    except ValueError as exc:
        hint = ""
        if vt:
            hint = f" (valid names/codes: {_cms_format_valid_values(vt)})"
        elif unit_info:
            units = ", ".join(sorted(unit_info["alt_units"]))
            hint = f" (accepts integer, 0x<hex>, or unit suffix: {units})"
        raise _CmsError(f"invalid value '{sval}' for {dtype} field '{field['name']}' ({width}-bit){hint}") from exc

    # Interpret two's-complement hex or binary literals for signed fields (such as 0xfff4 -> -12 on S16).
    if dtype.startswith("S") and is_raw_hex_or_bin and 0 <= ival <= ((1 << width) - 1):
        if ival >= (1 << (width - 1)):
            ival -= 1 << width
    return ival, None


def _cms_encode_value(
    schema: dict[str, _CmsAny],
    field: dict[str, _CmsAny],
    raw_value: _CmsAny,
    cmis_rev: tuple[int, int] | None = None,
) -> tuple[str, _CmsAny, list[int]]:
    """Validate `raw_value` (enum, unit, hex, binary, or decimal) and return `(label, norm_val, byte_list)`."""
    dtype = field["data_type"]
    b_len = field["byte_length"]
    width = field["bit_width"]
    sval = str(raw_value).strip()

    vt = _cms_effective_value_table(schema, field, cmis_rev=cmis_rev)
    unit_info = field.get("unit_scale")

    resolved_from_name: tuple[str, int] | None = None
    if vt:
        ambig = vt.get("ambiguous_reject", {})
        if sval.lower() in ambig:
            raise _CmsError(f"ambiguous value '{sval}' for '{field['name']}': {ambig[sval.lower()]}")
        for code_str, vinfo in vt.get("values", {}).items():
            if sval.lower() == vinfo["name"].lower() or any(
                sval.lower() == a.lower() for a in vinfo.get("aliases", [])
            ):
                resolved_from_name = (vinfo["name"], int(code_str))
                break

    if resolved_from_name is None and dtype in ("BYTES", "ASCII") and b_len > 1:
        return _cms_encode_bytes_or_ascii(field, sval)

    if resolved_from_name is not None:
        canonical_name, ival = resolved_from_name
        scaled_label: str | None = f"{canonical_name} (code {ival} / 0x{ival & ((1 << width) - 1):x})"
    else:
        ival, scaled_label = _cms_parse_scaled_or_int_value(field, sval, vt, unit_info)

    min_v = -(1 << (width - 1)) if dtype.startswith("S") else 0
    max_v = ((1 << (width - 1)) - 1) if dtype.startswith("S") else ((1 << width) - 1)
    if not (min_v <= ival <= max_v):
        raise _CmsError(
            f"value {sval} (raw {ival}) out of range for field '{field['name']}' "
            f"({dtype}, bits {field['bit_hi']}..{field['bit_lo']}, "
            f"allowed {min_v}..{max_v} / 0x0..0x{(1 << width) - 1:x})"
        )

    if vt and ival in vt.get("reserved", []):
        valid = _cms_format_valid_values(vt)
        raise _CmsError(
            f"value {ival} (0x{ival:x}) is Reserved in {vt['spec_ref']} for field '{field['name']}' "
            f"(valid values: {valid})"
        )

    sub_summary: str | None = None
    if field.get("subfields") and b_len == 1:
        parts = _cms_decode_byte_subfields(
            schema, field["subfields"], ival & 0xFF, check_reserved=True, cmis_rev=cmis_rev
        )
        if parts:
            sub_summary = "; ".join(f"{p['field']}[{p['bits']}]={p['decoded']}" for p in parts)

    uword = ival & ((1 << width) - 1)
    if scaled_label is None:
        if sub_summary:
            scaled_label = f"0x{uword:02x} ({ival}) -> {{{sub_summary}}}"
        elif vt and str(ival) in vt.get("values", {}):
            scaled_label = f"{vt['values'][str(ival)]['name']} (code {ival} / 0x{uword:x})"
        elif unit_info:
            scaled_label = f"{ival * unit_info['lsb']:g} {unit_info['unit']} (raw {ival} / 0x{uword:x})"
        else:
            scaled_label = f"{ival} (0x{uword:x})"

    if b_len == 1:
        return scaled_label, ival, [uword]
    return scaled_label, ival, list(uword.to_bytes(b_len, byteorder="big", signed=False))


def _cms_parse_adv_ref(adv_str: str | None) -> _CmsAdvRef | None:
    if not adv_str:
        return None
    m = _cms_re.match(r"^([0-9A-Fa-f]{2})h:(\d{1,3})(?:\.([0-7](?:-[0-7])?))?$", adv_str.strip())
    if not m:
        return None
    return _CmsAdvRef(page=int(m.group(1), 16), byte_offset=int(m.group(2)), bit_spec=m.group(3) or "7-0")


def _cms_infer_single_lane(field: dict[str, _CmsAny]) -> int | None:
    if field.get("lane"):
        return int(field["lane"])
    m = _cms_re.search(r"(?:Lane|Tx|Rx)([1-8])$", field["name"])
    return int(m.group(1)) if m else None


def _cms_infer_lanes_mask(field: dict[str, _CmsAny]) -> int:
    """Return bitmask of affected lanes (`1..8` -> bits `0..7`) for ApplyImmediate / ApplyDPInit."""
    if field.get("subfields"):
        mask = 0
        for sf in field["subfields"]:
            ln = _cms_infer_single_lane(sf)
            if ln:
                mask |= 1 << (ln - 1)
        if mask:
            return mask
    ln = _cms_infer_single_lane(field)
    return (1 << (ln - 1)) if ln else 0x01


def _cms_append_page_select_step(
    add_step: _CmsCallable[[str, list[str], str], None],
    bus: int,
    chip: str,
    page_key: str,
    pmeta: dict[str, _CmsAny],
    bank: int,
    atomic_write_wording: bool,
) -> None:
    if pmeta["page_hex"] is None:
        return
    if pmeta["banked"]:
        reason = (
            f"Select Bank {bank} (0x7e) + Page {page_key} (0x7f) in one atomic I2C write (CMIS 5.2 s8.2.13)"
            if atomic_write_wording
            else f"Select Bank {bank} (0x7e) + Page {page_key} (0x7f) atomically (CMIS 5.2 s8.2.13)"
        )
        add_step("i2cset", ["-y", str(bus), chip, "0x7e", f"0x{bank:02x}", f"0x{pmeta['page_hex']:02x}", "i"], reason)
    else:
        reason = (
            f"Select unbanked Page {page_key} in PageSelect register (0x7f)"
            if atomic_write_wording
            else f"Select unbanked Page {page_key} in PageSelect (0x7f)"
        )
        add_step("i2cset", ["-y", str(bus), chip, "0x7f", f"0x{pmeta['page_hex']:02x}", "b"], reason)


def _cms_append_write_payload_steps(
    add_step: _CmsCallable[[str, list[str], str], None],
    bus: int,
    chip: str,
    page_key: str,
    field: dict[str, _CmsAny],
    encoded: list[int],
    norm_val: _CmsAny,
    val_label: str,
    precheck: bool,
) -> None:
    b_start = field["byte_start"]
    b_len = field["byte_length"]
    bit_hi, bit_lo, width = field["bit_hi"], field["bit_lo"], field["bit_width"]

    if b_len == 1 and width < 8:
        mask = ((1 << width) - 1) << bit_lo
        shifted = (encoded[0] << bit_lo) & mask
        if field["access"] == "WO" or field.get("single_byte_write_only"):
            add_step(
                "i2cset",
                ["-y", str(bus), chip, f"0x{b_start:02x}", f"0x{shifted:02x}", "b"],
                f"Write WO trigger {field['name']} = {norm_val} at {page_key}:{b_start} "
                f"(0x{b_start:02x} bit {bit_hi}..{bit_lo}, single-byte write without RMW)",
            )
            return
        if precheck:
            add_step(
                "i2cget",
                ["-y", str(bus), chip, f"0x{b_start:02x}", "b"],
                f"Read current {page_key}:{b_start} (0x{b_start:02x}) before bitfield update to inspect adjacent bits",
            )
        add_step(
            "i2cset",
            ["-y", "-m", f"0x{mask:02x}", str(bus), chip, f"0x{b_start:02x}", f"0x{shifted:02x}", "b"],
            f"Masked RMW {field['name']} = {val_label} at {page_key}:{b_start} "
            f"(0x{b_start:02x} bits {bit_hi}..{bit_lo}, mask 0x{mask:02x}, shifted 0x{shifted:02x})",
        )
        return

    if b_len == 1:
        add_step(
            "i2cset",
            ["-y", str(bus), chip, f"0x{b_start:02x}", f"0x{encoded[0]:02x}", "b"],
            f"Write full byte {field['name']} = 0x{encoded[0]:02x} at {page_key}:{b_start} (0x{b_start:02x})",
        )
        return

    for idx, bval in enumerate(encoded):
        off = b_start + idx
        add_step(
            "i2cset",
            ["-y", str(bus), chip, f"0x{off:02x}", f"0x{bval:02x}", "b"],
            f"Write {field['name']} byte [{idx + 1}/{len(encoded)}] (big-endian) = 0x{bval:02x} "
            f"at {page_key}:{off} (0x{off:02x})",
        )


def _cms_append_scs_apply_steps(
    add_step: _CmsCallable[[str, list[str], str], None],
    bus: int,
    chip: str,
    page_key: str,
    bank: int,
    field: dict[str, _CmsAny],
    apply_mode: str,
    precheck: bool,
) -> str:
    b_start = field["byte_start"]
    cset = field.get("control_set")
    is_apply_field = field["name"].startswith("Apply") or (
        page_key == "10h" and b_start in (143, 144, 176, 177, 178, 179)
    )
    eff_apply = apply_mode
    if eff_apply == "auto":
        eff_apply = "immediate" if (page_key == "10h" and cset in ("SCS0", "SCS1") and not is_apply_field) else "none"
    if eff_apply not in ("immediate", "dpinit") or page_key != "10h" or is_apply_field:
        return eff_apply

    lane_mask = _cms_infer_lanes_mask(field)
    first_lane = _cms_infer_single_lane(field) or 1
    if cset == "SCS1":
        trig_byte = 179 if eff_apply == "immediate" else 178
        trig_name = "SCS1::ApplyImmediate" if eff_apply == "immediate" else "SCS1::ApplyDPInit"
    else:
        trig_byte = 144 if eff_apply == "immediate" else 143
        trig_name = "SCS0::ApplyImmediate" if eff_apply == "immediate" else "SCS0::ApplyDPInit"
    add_step(
        "i2cset",
        ["-y", str(bus), chip, f"0x{trig_byte:02x}", f"0x{lane_mask:02x}", "b"],
        f"Strobe {trig_name} (10h:{trig_byte} / 0x{trig_byte:02x} = 0x{lane_mask:02x}, WO single-byte write) "
        "to activate staged setting",
    )
    if precheck:
        cfg_status_byte = 202 + (first_lane - 1) // 2
        add_step(
            "i2cset",
            ["-y", str(bus), chip, "0x7f", "0x11", "b"],
            f"Switch upper window to Page 11h (Bank {bank} preserved) to check ConfigStatus",
        )
        add_step(
            "i2cget",
            ["-y", str(bus), chip, f"0x{cfg_status_byte:02x}", "b"],
            f"Read ConfigStatus (11h:{cfg_status_byte} / 0x{cfg_status_byte:02x}) to confirm ConfigSuccess (0x1)",
        )
    return eff_apply


def _cms_build_write_plan(
    schema: dict[str, _CmsAny],
    page_key: str,
    pmeta: dict[str, _CmsAny],
    field: dict[str, _CmsAny],
    field_token: str | None,
    raw_value: _CmsAny,
    interface: str,
    bank: int,
    apply_mode: str,
    precheck: bool,
    parsed_rev: tuple[int, int] | None,
    bus: int,
    bus_source: str,
    sysfs_eeprom: str | None,
    is_verified_hw: bool,
    chip: str,
    steps: list[dict[str, _CmsAny]],
    add_step: _CmsCallable[[str, list[str], str], None],
) -> dict[str, _CmsAny]:
    if field["access"] not in ("RW", "WO"):
        b_start = field["byte_start"]
        raise _CmsError(
            f"target '{field['name']}' on page {page_key} "
            f"({page_key}:{b_start} / 0x{b_start:02x} bits {field['bit_hi']}..{field['bit_lo']}) "
            f"is {field['access']} (read-only) and cannot be written"
        )

    val_label, norm_val, encoded = _cms_encode_value(schema, field, raw_value, cmis_rev=parsed_rev)
    adv = _cms_parse_adv_ref(field.get("advertisement"))
    if precheck and adv is not None:
        add_step(
            "i2cset",
            ["-y", str(bus), chip, "0x7f", f"0x{adv.page:02x}", "b"],
            f"Select Page {adv.page:02X}h (Advertising) to check capability {field['advertisement']}",
        )
        add_step(
            "i2cget",
            ["-y", str(bus), chip, f"0x{adv.byte_offset:02x}", "b"],
            f"Read advertisement byte {adv.page:02X}h:{adv.byte_offset} "
            f"(0x{adv.byte_offset:02x} bits {adv.bit_spec}) gating '{field['name']}'",
        )

    _cms_append_page_select_step(add_step, bus, chip, page_key, pmeta, bank, atomic_write_wording=True)
    _cms_append_write_payload_steps(add_step, bus, chip, page_key, field, encoded, norm_val, val_label, precheck)

    b_start = field["byte_start"]
    if precheck and field["access"] == "RW" and len(encoded) <= 4:
        for idx in range(len(encoded)):
            off = b_start + idx
            add_step(
                "i2cget",
                ["-y", str(bus), chip, f"0x{off:02x}", "b"],
                f"Read back {page_key}:{off} (0x{off:02x}) to verify written value",
            )

    eff_apply = _cms_append_scs_apply_steps(add_step, bus, chip, page_key, bank, field, apply_mode, precheck)
    return {
        "operation": "write",
        "interface": interface,
        "bus": bus,
        "bus_source": bus_source,
        "sysfs_eeprom": sysfs_eeprom,
        "is_verified_hw": is_verified_hw,
        "cmis_rev": f"{parsed_rev[0]}.{parsed_rev[1]}" if parsed_rev else None,
        "field_token_input": str(field_token),
        "raw_value_input": str(raw_value),
        "precheck_enabled": bool(precheck),
        "chip_address": chip,
        "page": page_key,
        "page_title": pmeta["title"],
        "bank": bank,
        "control_set": field.get("control_set"),
        "apply_mode": eff_apply,
        "field": field,
        "value": norm_val,
        "value_label": val_label,
        "encoded_bytes": [f"0x{b:02x}" for b in encoded],
        "steps": steps,
    }


def _cms_build_plan(
    schema: dict[str, _CmsAny],
    page_token: str | None,
    field_token: str | None,
    raw_value: _CmsAny = None,
    interface: str = "ethernet-1/1",
    bank: int = 0,
    control_set: str | None = None,
    apply_mode: str = "auto",
    explicit_bus: int | None = None,
    precheck: bool = True,
    explicit_platform: str | None = None,
    cmis_rev: _CmsAny = None,
) -> dict[str, _CmsAny]:
    """Validate inputs (symbolic or raw page, offset, and value) and build an I2C execution plan."""
    is_read = raw_value is None or str(raw_value).strip().lower() in ("read", "get", "?")
    parsed_rev = _cms_parse_cmis_rev(cmis_rev)
    page_key, pmeta, field = _cms_resolve_target(
        schema, page_token, field_token, control_set=control_set, is_write=not is_read
    )
    _cms_check_cmis_rev_support(page_key, field, parsed_rev)
    bus, bus_source, sysfs_eeprom, is_verified_hw = _cms_resolve_bus_ext(
        interface, explicit_bus=explicit_bus, explicit_platform=explicit_platform, require_hardware=False
    )
    chip = f"0x{_CMS_CHIP_ADDR:02x}"

    if bank < 0 or (pmeta["banked"] and bank >= pmeta["max_banks"]) or (not pmeta["banked"] and bank != 0):
        raise _CmsError(f"invalid bank {bank} for page {page_key} (allowed: 0..{pmeta['max_banks'] - 1})")

    steps: list[dict[str, _CmsAny]] = []

    def add_step(tool: str, args_list: list[str], reason: str) -> None:
        argv = [tool, *args_list]
        steps.append({"step": len(steps) + 1, "tool": tool, "argv": argv, "command": " ".join(argv), "reason": reason})

    if precheck:
        add_step(
            "i2cget",
            ["-y", str(bus), chip, "0x03", "b"],
            "Read Lower Memory Global Status (00h:3 ModuleState bits 3-1) to verify module is ready",
        )

    if not is_read:
        return _cms_build_write_plan(
            schema, page_key, pmeta, field, field_token, raw_value, interface, bank,
            apply_mode, precheck, parsed_rev, bus, bus_source, sysfs_eeprom, is_verified_hw, chip, steps, add_step,
        )

    _cms_append_page_select_step(add_step, bus, chip, page_key, pmeta, bank, atomic_write_wording=False)
    for off in range(field["byte_start"], field["byte_end"] + 1):
        add_step(
            "i2cget",
            ["-y", str(bus), chip, f"0x{off:02x}", "b"],
            f"Read {field['name']} byte 0x{off:02x} "
            f"({page_key}:{off} bits {field['bit_hi']}..{field['bit_lo']}, {field['access']})",
        )
    return {
        "operation": "read",
        "interface": interface,
        "bus": bus,
        "bus_source": bus_source,
        "sysfs_eeprom": sysfs_eeprom,
        "is_verified_hw": is_verified_hw,
        "cmis_rev": f"{parsed_rev[0]}.{parsed_rev[1]}" if parsed_rev else None,
        "field_token_input": str(field_token),
        "precheck_enabled": bool(precheck),
        "chip_address": chip,
        "page": page_key,
        "page_title": pmeta["title"],
        "bank": bank,
        "control_set": field.get("control_set"),
        "apply_mode": "none",
        "field": field,
        "value": None,
        "value_label": "READ",
        "steps": steps,
    }


# ---------------------------------------------------------------- universal stdlib I2C hardware engine

_CMS_I2C_SLAVE = 0x0703
_CMS_I2C_FUNCS = 0x0705
_CMS_I2C_SLAVE_FORCE = 0x0706
_CMS_I2C_RDWR = 0x0707
_CMS_I2C_SMBUS = 0x0720

_CMS_I2C_M_RD = 0x0001
_CMS_I2C_SMBUS_WRITE = 0
_CMS_I2C_SMBUS_READ = 1
_CMS_I2C_SMBUS_BYTE_DATA = 2
_CMS_I2C_SMBUS_I2C_BLOCK_DATA = 8

_CMS_I2C_FUNC_I2C = 0x00000001
_CMS_I2C_FUNC_SMBUS_READ_BYTE_DATA = 0x00080000
_CMS_I2C_FUNC_SMBUS_WRITE_BYTE_DATA = 0x00100000
_CMS_I2C_FUNC_SMBUS_READ_I2C_BLOCK = 0x04000000
_CMS_I2C_FUNC_SMBUS_WRITE_I2C_BLOCK = 0x08000000
_CMS_I2C_DEFAULT_FUNCS = (
    _CMS_I2C_FUNC_SMBUS_READ_BYTE_DATA
    | _CMS_I2C_FUNC_SMBUS_WRITE_BYTE_DATA
    | _CMS_I2C_FUNC_SMBUS_READ_I2C_BLOCK
    | _CMS_I2C_FUNC_SMBUS_WRITE_I2C_BLOCK
)

_CMS_RETRYABLE_ERRNOS = {
    _cms_errno.ENXIO,
    _cms_errno.EIO,
    _cms_errno.ETIMEDOUT,
    _cms_errno.EAGAIN,
    getattr(_cms_errno, "EREMOTEIO", 121),
}


class _CmsI2cSmbusData(_cms_ctypes.Union):
    _fields_ = [
        ("byte", _cms_ctypes.c_uint8),
        ("word", _cms_ctypes.c_uint16),
        ("block", _cms_ctypes.c_uint8 * 34),
    ]


class _CmsI2cSmbusIoctlData(_cms_ctypes.Structure):
    _fields_ = [
        ("read_write", _cms_ctypes.c_uint8),
        ("command", _cms_ctypes.c_uint8),
        ("size", _cms_ctypes.c_uint32),
        ("data", _cms_ctypes.POINTER(_CmsI2cSmbusData)),
    ]


class _CmsI2cMsg(_cms_ctypes.Structure):
    _fields_ = [
        ("addr", _cms_ctypes.c_uint16),
        ("flags", _cms_ctypes.c_uint16),
        ("len", _cms_ctypes.c_uint16),
        ("buf", _cms_ctypes.POINTER(_cms_ctypes.c_uint8)),
    ]


class _CmsI2cRdwrIoctlData(_cms_ctypes.Structure):
    _fields_ = [
        ("msgs", _cms_ctypes.POINTER(_CmsI2cMsg)),
        ("nmsgs", _cms_ctypes.c_uint32),
    ]


def _cms_i2c_dev_path(bus: int | str) -> str:
    prefix = _cms_os.environ.get("CMIS_I2C_DEV_PREFIX", "/dev/i2c-")
    return f"{prefix}{int(bus)}"


def _cms_bus_sysfs_eeprom_fallback(bus: int | str) -> str | None:
    """Return kernel `24c02` sysfs eeprom path for `bus` when `i2c-dev` char nodes are absent."""
    if "CMIS_I2C_SYSFS_ROOT" not in _cms_os.environ and "CMIS_I2C_DEV_PREFIX" in _cms_os.environ:
        return None
    root = _cms_os.environ.get("CMIS_I2C_SYSFS_ROOT", "/sys/bus/i2c/devices").rstrip("/")
    b = int(bus)
    cand = f"{root}/i2c-{b}/{b}-0050/eeprom"
    return cand if _cms_os.path.exists(cand) else None


def _cms_hw_device_exists(plan: dict[str, _CmsAny]) -> bool:
    if plan.get("sysfs_eeprom"):
        return _cms_os.path.exists(plan["sysfs_eeprom"])
    if _cms_os.path.exists(_cms_i2c_dev_path(plan["bus"])):
        return True
    return _cms_bus_sysfs_eeprom_fallback(plan["bus"]) is not None


class _CmsNativeI2cSession:
    """Universal Python 3 stdlib I2C session across 7220 IXR `/dev/i2c-N` and sysfs EEPROM cages."""

    def __init__(
        self,
        bus: int,
        chip_addr: int = _CMS_CHIP_ADDR,
        sysfs_eeprom: str | None = None,
        retries: int = 5,
        retry_delay: float = 0.002,
    ) -> None:
        self.bus = int(bus)
        self.chip_addr = int(chip_addr)
        if self.chip_addr != _CMS_CHIP_ADDR:
            raise _CmsError(
                f"security policy: hardware I2C access is locked exclusively to CMIS transceiver address "
                f"0x{_CMS_CHIP_ADDR:02x} (rejected 0x{self.chip_addr:02x})"
            )
        self.sysfs_eeprom = sysfs_eeprom
        self.retries = retries
        self.retry_delay = retry_delay
        self.fd = -1
        self.funcs = _CMS_I2C_DEFAULT_FUNCS
        self._is_sysfs = bool(sysfs_eeprom)

    def __enter__(self) -> _CmsNativeI2cSession:
        if not self._is_sysfs and not _cms_os.path.exists(_cms_i2c_dev_path(self.bus)):
            fb = _cms_bus_sysfs_eeprom_fallback(self.bus)
            if fb is not None:
                self.sysfs_eeprom = fb
                self._is_sysfs = True
        target_path = self.sysfs_eeprom if self._is_sysfs else _cms_i2c_dev_path(self.bus)
        assert target_path is not None
        self.fd = _cms_os.open(target_path, _cms_os.O_RDWR)
        if not self._is_sysfs:
            funcs_val = _cms_ctypes.c_ulong(0)
            try:
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_FUNCS, funcs_val, True)
                if funcs_val.value:
                    self.funcs = int(funcs_val.value)
            except OSError:
                self.funcs = _CMS_I2C_DEFAULT_FUNCS
            _cms_fcntl.ioctl(self.fd, _CMS_I2C_SLAVE_FORCE, self.chip_addr)
        return self

    def __exit__(self, _exc_type: _CmsAny, _exc_val: _CmsAny, _exc_tb: _CmsAny) -> None:
        if self.fd >= 0:
            with _cms_contextlib.suppress(OSError):
                _cms_os.close(self.fd)
            self.fd = -1

    def _with_ack_poll(self, fn: _CmsCallable[[], _CmsT]) -> _CmsT:
        last_exc: OSError | None = None
        for attempt in range(self.retries):
            try:
                return fn()
            except OSError as exc:
                last_exc = exc
                if exc.errno in _CMS_RETRYABLE_ERRNOS and attempt + 1 < self.retries:
                    _cms_time.sleep(self.retry_delay)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def i2cget(self, reg: int, length: int = 1) -> list[int]:
        """Read `length` byte(s) starting at `reg` (`0x00..0xff`). Returns `list[int]`."""
        reg = int(reg) & 0xFF
        length = int(length)
        if self._is_sysfs:
            def _op_sys() -> list[int]:
                raw = _cms_os.pread(self.fd, length, reg)
                if len(raw) != length:
                    raise OSError(_cms_errno.EIO, f"short sysfs eeprom read at 0x{reg:02x}")
                return list(raw)
            return self._with_ack_poll(_op_sys)

        if length == 1 and (self.funcs & _CMS_I2C_FUNC_SMBUS_READ_BYTE_DATA):
            def _op_b() -> list[int]:
                data = _CmsI2cSmbusData()
                args = _CmsI2cSmbusIoctlData(
                    _CMS_I2C_SMBUS_READ, reg, _CMS_I2C_SMBUS_BYTE_DATA, _cms_ctypes.pointer(data)
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_SMBUS, args)
                return [int(data.byte)]
            return self._with_ack_poll(_op_b)

        if 1 < length <= 32 and (self.funcs & _CMS_I2C_FUNC_SMBUS_READ_I2C_BLOCK):
            def _op_blk() -> list[int]:
                data = _CmsI2cSmbusData()
                data.block[0] = length
                args = _CmsI2cSmbusIoctlData(
                    _CMS_I2C_SMBUS_READ, reg, _CMS_I2C_SMBUS_I2C_BLOCK_DATA, _cms_ctypes.pointer(data)
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_SMBUS, args)
                return [int(data.block[i + 1]) for i in range(length)]
            return self._with_ack_poll(_op_blk)

        if self.funcs & _CMS_I2C_FUNC_I2C:
            def _op_rdwr() -> list[int]:
                wbuf = (_cms_ctypes.c_uint8 * 1)(reg)
                rbuf = (_cms_ctypes.c_uint8 * length)()
                msgs = (_CmsI2cMsg * 2)(
                    _CmsI2cMsg(self.chip_addr, 0, 1, _cms_ctypes.cast(wbuf, _cms_ctypes.POINTER(_cms_ctypes.c_uint8))),
                    _CmsI2cMsg(
                        self.chip_addr,
                        _CMS_I2C_M_RD,
                        length,
                        _cms_ctypes.cast(rbuf, _cms_ctypes.POINTER(_cms_ctypes.c_uint8)),
                    ),
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_RDWR, _CmsI2cRdwrIoctlData(msgs, 2))
                return [int(rbuf[i]) for i in range(length)]
            return self._with_ack_poll(_op_rdwr)

        return [self.i2cget(reg + i, 1)[0] for i in range(length)]

    def i2cset(
        self,
        reg: int,
        values: list[int] | bytes | bytearray,
        mask: int | None = None,
        expected_page: int | None = None,
    ) -> list[int] | None:
        """Write 1 or more bytes starting at `reg` in one STOP-terminated I2C write transaction."""
        reg = int(reg) & 0xFF
        vals = [int(v) & 0xFF for v in values]
        if not vals:
            raise _CmsError("i2cset requires at least 1 byte")

        if mask is not None:
            if len(vals) != 1:
                raise _CmsError("masked RMW i2cset only applies to single-byte writes")
            m = int(mask) & 0xFF
            cur = self.i2cget(reg, 1)[0]
            if expected_page is not None and reg >= 0x80:
                if self.i2cget(0x7F, 1)[0] != (int(expected_page) & 0xFF):
                    return None
            vals = [(cur & (~m & 0xFF)) | (vals[0] & m)]

        if self._is_sysfs:
            def _op_sys() -> None:
                if _cms_os.pwrite(self.fd, bytes(vals), reg) != len(vals):
                    raise OSError(_cms_errno.EIO, f"short sysfs eeprom write at 0x{reg:02x}")
            self._with_ack_poll(_op_sys)
            return vals

        if len(vals) == 1 and (self.funcs & _CMS_I2C_FUNC_SMBUS_WRITE_BYTE_DATA):
            def _op_wb() -> None:
                data = _CmsI2cSmbusData(byte=vals[0])
                args = _CmsI2cSmbusIoctlData(
                    _CMS_I2C_SMBUS_WRITE, reg, _CMS_I2C_SMBUS_BYTE_DATA, _cms_ctypes.pointer(data)
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_SMBUS, args)
            self._with_ack_poll(_op_wb)
            return vals

        if 1 < len(vals) <= 32 and (self.funcs & _CMS_I2C_FUNC_SMBUS_WRITE_I2C_BLOCK):
            def _op_wblk() -> None:
                data = _CmsI2cSmbusData()
                data.block[0] = len(vals)
                for idx, b in enumerate(vals):
                    data.block[idx + 1] = b
                args = _CmsI2cSmbusIoctlData(
                    _CMS_I2C_SMBUS_WRITE, reg, _CMS_I2C_SMBUS_I2C_BLOCK_DATA, _cms_ctypes.pointer(data)
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_SMBUS, args)
            self._with_ack_poll(_op_wblk)
            return vals

        if self.funcs & _CMS_I2C_FUNC_I2C:
            def _op_wrdwr() -> None:
                payload = [reg, *vals]
                wbuf = (_cms_ctypes.c_uint8 * len(payload))(*payload)
                msg = _CmsI2cMsg(
                    self.chip_addr,
                    0,
                    len(payload),
                    _cms_ctypes.cast(wbuf, _cms_ctypes.POINTER(_cms_ctypes.c_uint8)),
                )
                _cms_fcntl.ioctl(self.fd, _CMS_I2C_RDWR, _CmsI2cRdwrIoctlData(_cms_ctypes.pointer(msg), 1))
            self._with_ack_poll(_op_wrdwr)
            return vals

        raise _CmsError(f"I2C bus {self.bus} adapter lacks required SMBus/I2C write support (funcs=0x{self.funcs:x})")


def _cms_parse_step_for_native(step: dict[str, _CmsAny]) -> tuple[str, int, list[int], int | None]:
    """Parse a rendered step entry into `(op, reg, vals, mask)`."""
    tool = step["tool"]
    argv = list(step["argv"])[1:]
    mask: int | None = None
    filtered: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "-y":
            i += 1
        elif tok == "-m" and i + 1 < len(argv):
            mask = int(argv[i + 1], 0)
            i += 2
        else:
            filtered.append(tok)
            i += 1
    if filtered and filtered[-1] in ("b", "i", "w"):
        filtered = filtered[:-1]
    if len(filtered) < 3:
        raise _CmsError(f"malformed rendered I2C step: {step['command']}")
    reg = int(filtered[2], 0)
    vals = [int(x, 0) for x in filtered[3:]]
    return tool, reg, vals, mask


def _cms_check_adv_byte_value(adv_ref: _CmsAdvRef, byte_val: int) -> bool:
    bit_spec = adv_ref.bit_spec
    if "-" in bit_spec:
        hi_s, lo_s = bit_spec.split("-", 1)
        hi, lo = max(int(hi_s), int(lo_s)), min(int(hi_s), int(lo_s))
    else:
        hi = lo = int(bit_spec)
    width = hi - lo + 1
    return ((byte_val >> lo) & ((1 << width) - 1)) != 0


_CMS_CONFIG_REJECT_REASONS: dict[int, str] = {
    0x2: "ConfigRejected (unknown reason)",
    0x3: "ConfigRejectedInvalidAppSel",
    0x4: "ConfigRejectedInvalidDataPath",
    0x5: "ConfigRejectedInvalidSI",
    0x6: "ConfigRejectedLanesInUse",
    0x7: "ConfigRejectedPartialDataPath",
}


def _cms_refresh_plan_bus(plan: dict[str, _CmsAny], require_hardware: bool = False) -> dict[str, _CmsAny]:
    """Re-resolve interface to hardware I2C bus in the current process context when unverified."""
    if plan.get("is_verified_hw"):
        return plan
    bus, bus_src, sysfs_ep, verified = _cms_resolve_bus_ext(
        plan.get("interface"), explicit_bus=None, require_hardware=require_hardware
    )
    if verified:
        old_bus_s = str(plan.get("bus"))
        new_bus_s = str(bus)
        plan["bus"] = bus
        plan["bus_source"] = bus_src
        plan["sysfs_eeprom"] = sysfs_ep
        plan["is_verified_hw"] = True
        for st in plan.get("steps", []):
            argv = list(st.get("argv", []))
            for idx in range(1, len(argv)):
                if argv[idx - 1] == "-m" or argv[idx] in ("-y", "-m"):
                    continue
                if argv[idx] == old_bus_s:
                    argv[idx] = new_bus_s
                break
            st["argv"] = argv
            st["command"] = " ".join(argv)
    return plan


def _cms_verify_live_module_header(
    sess: _CmsNativeI2cSession,
    plan: dict[str, _CmsAny],
) -> tuple[tuple[int, int], bool]:
    mod_id = sess.i2cget(0x00, 1)[0]
    rev_byte = sess.i2cget(0x01, 1)[0]
    mem_byte = sess.i2cget(0x02, 1)[0]
    if mod_id in _CMS_NON_CMIS_SFF8024_IDS:
        raise _CmsUnsupportedError(
            f"UNSUPPORTED_BY_TRANSCEIVER: module SFF-8024 ID 0x{mod_id:02x} "
            f"is {_CMS_NON_CMIS_SFF8024_IDS[mod_id]} (not a CMIS transceiver)"
        )
    if mod_id == 0x00 or rev_byte == 0x00:
        raise _CmsUnsupportedError(
            f"UNSUPPORTED_BY_TRANSCEIVER: invalid CMIS header (ID=0x{mod_id:02x}, CmisRevision=0x{rev_byte:02x})"
        )
    live_rev = ((rev_byte >> 4) & 0x0F, rev_byte & 0x0F)
    plan["detected_cmis_rev"] = f"{live_rev[0]}.{live_rev[1]}"
    _cms_check_cmis_rev_support(plan["page"], plan["field"], live_rev)
    is_flat_mem = (mem_byte & 0x80) != 0
    if is_flat_mem and plan["page"] not in ("lower", "00h"):
        raise _CmsUnsupportedError(
            f"UNSUPPORTED_BY_TRANSCEIVER: module is Flat-Memory (00h:2.7=1, e.g. passive copper DAC) "
            f"and has no Upper Page {plan['page']}"
        )
    return live_rev, is_flat_mem


def _cms_wait_for_cdb_idle(sess: _CmsNativeI2cSession, plan: dict[str, _CmsAny]) -> None:
    cdb1, cdb2 = sess.i2cget(0x25, 1)[0], sess.i2cget(0x26, 1)[0]
    if not ((cdb1 & 0x80) or (cdb2 & 0x80)):
        return
    for _ in range(4):
        _cms_time.sleep(0.02)
        cdb1, cdb2 = sess.i2cget(0x25, 1)[0], sess.i2cget(0x26, 1)[0]
        if not ((cdb1 & 0x80) or (cdb2 & 0x80)):
            return
    target_lbl = plan.get("interface") or f"bus-{plan['bus']}"
    raise _CmsBusyError(
        f"CDB_FIRMWARE_BUSY: transceiver CDB command/upgrade in progress on {target_lbl} "
        f"(00h:37=0x{cdb1:02x}, 00h:38=0x{cdb2:02x} CdbIsBusy=1); refusing Upper Memory write"
    )


def _cms_adapt_plan_for_live_cmis4(
    plan: dict[str, _CmsAny],
    schema_obj: dict[str, _CmsAny],
    live_rev: tuple[int, int],
) -> None:
    if not (
        plan["operation"] == "write"
        and plan["field"].get("value_table") == "laser_grid_spacing"
        and not plan.get("cmis_rev")
        and live_rev[0] == 4
        and plan.get("raw_value_input")
    ):
        return
    rebuilt = _cms_build_plan(
        schema_obj,
        plan["page"],
        plan["field"].get("addressed_as_offset") or plan["field"]["name"],
        raw_value=plan["raw_value_input"],
        interface=plan.get("interface") or "ethernet-1/1",
        bank=plan.get("bank", 0),
        control_set=plan.get("control_set"),
        apply_mode=plan.get("apply_mode", "auto"),
        explicit_bus=plan["bus"] if plan.get("bus_source") == "explicit" else None,
        precheck=any("0x03" in s["command"] for s in plan["steps"][:1]),
        cmis_rev=live_rev,
    )
    rev_tag = f"{live_rev[0]}.{live_rev[1]}"
    plan["value"] = rebuilt["value"]
    plan["value_label"] = f"{rebuilt['value_label']} [CMIS {rev_tag} auto-mapped]"
    plan["encoded_bytes"] = rebuilt["encoded_bytes"]
    plan["steps"] = rebuilt["steps"]
    plan["cmis_rev"] = rev_tag


def _cms_run_native_steps_once(
    sess: _CmsNativeI2cSession,
    plan: dict[str, _CmsAny],
    orig_7e: int,
    orig_7f: int,
    live_rev: tuple[int, int],
) -> tuple[bool, bool, int, int, list[dict[str, _CmsAny]], list[int]]:
    touched_paging = False
    drift_detected = False
    active_bank = orig_7e
    active_page = orig_7f
    results: list[dict[str, _CmsAny]] = []
    live_read_bytes: list[int] = []

    for step in plan["steps"]:
        tool, reg, vals, mask = _cms_parse_step_for_native(step)
        if tool == "i2cget":
            val = sess.i2cget(reg, 1)[0]
            if reg >= 0x80 and touched_paging and sess.i2cget(0x7F, 1)[0] != active_page:
                drift_detected = True
                break
            results.append({
                "step": step["step"],
                "tool": tool,
                "command": step["command"],
                "reason": step["reason"],
                "mode": "native",
                "executed_argv": ["native_ioctl", "get", f"0x{reg:02x}"],
                "returncode": 0,
                "stdout": f"0x{val:02x}",
                "stderr": "",
            })
            if plan["operation"] == "write" and "advertisement byte" in step["reason"]:
                adv = _cms_parse_adv_ref(plan["field"].get("advertisement"))
                if adv and not _cms_check_adv_byte_value(adv, val):
                    raise _CmsUnsupportedError(
                        f"UNSUPPORTED_BY_TRANSCEIVER: capability advertisement {plan['field']['advertisement']} "
                        f"is 0 (byte=0x{val:02x}) on CMIS {live_rev[0]}.{live_rev[1]} module"
                    )
            if plan["operation"] == "write" and "ConfigStatus" in step["reason"]:
                lane = _cms_infer_single_lane(plan["field"]) or 1
                nib = ((val >> 4) & 0x0F) if (lane % 2 == 0) else (val & 0x0F)
                if nib in _CMS_CONFIG_REJECT_REASONS:
                    raise _CmsUnsupportedError(
                        f"UNSUPPORTED_BY_TRANSCEIVER: optic rejected config on lane {lane} "
                        f"(11h ConfigStatus=0x{nib:x}: {_CMS_CONFIG_REJECT_REASONS[nib]})"
                    )
            if plan["operation"] == "read" and plan["field"]["byte_start"] <= reg <= plan["field"]["byte_end"]:
                live_read_bytes.append(val)
        elif tool == "i2cset":
            if reg == 0x7E and len(vals) >= 2:
                touched_paging = True
                active_bank, active_page = vals[0] & 0xFF, vals[1] & 0xFF
            elif reg == 0x7F and len(vals) >= 1:
                touched_paging = True
                active_page = vals[0] & 0xFF
            exp_pg = active_page if (reg >= 0x80 and touched_paging) else None
            written = sess.i2cset(reg, vals, mask=mask, expected_page=exp_pg)
            if written is None or (reg >= 0x80 and touched_paging and sess.i2cget(0x7F, 1)[0] != active_page):
                drift_detected = True
                break
            written_hex = [f"0x{b:02x}" for b in written]
            results.append({
                "step": step["step"],
                "tool": tool,
                "command": step["command"],
                "reason": step["reason"],
                "mode": "native",
                "executed_argv": ["native_ioctl", "set", f"0x{reg:02x}", *written_hex],
                "returncode": 0,
                "stdout": f"wrote {', '.join(written_hex)}",
                "stderr": "",
            })
        else:
            raise _CmsError(f"unsupported tool '{tool}' in native executor")

    return touched_paging, drift_detected, active_bank, active_page, results, live_read_bytes


def _cms_execute_native_transaction(
    plan: dict[str, _CmsAny],
    schema: dict[str, _CmsAny] | None = None,
) -> dict[str, _CmsAny]:
    """Execute a multi-step CMIS plan atomically on hardware with capability checks and page-drift recovery."""
    if plan.get("bus_source") == "explicit":
        raise _CmsError(
            f"security policy: arbitrary I2C bus override (bus={plan.get('bus')}) is disabled on live hardware; "
            "target an SR Linux transceiver interface (e.g. ethernet-1/4)"
        )
    chip_int = int(plan.get("chip_address", "0x50"), 0)
    if chip_int != _CMS_CHIP_ADDR:
        raise _CmsError(
            f"security policy: hardware I2C access is locked exclusively to CMIS transceiver address "
            f"0x{_CMS_CHIP_ADDR:02x} (rejected 0x{chip_int:02x})"
        )
    if not plan.get("is_verified_hw"):
        _cms_refresh_plan_bus(plan, require_hardware=True)

    schema_obj = schema or _cms_load_schema()
    max_drift_attempts = 3

    try:
        with _CmsNativeI2cSession(
            bus=plan["bus"], chip_addr=chip_int, sysfs_eeprom=plan.get("sysfs_eeprom")
        ) as sess:
            for drift_attempt in range(max_drift_attempts):
                try:
                    orig_7e, orig_7f = sess.i2cget(0x7E, 1)[0], sess.i2cget(0x7F, 1)[0]
                except OSError as probe_exc:
                    if probe_exc.errno in (_cms_errno.ENXIO, getattr(_cms_errno, "EREMOTEIO", 121)):
                        target_lbl = plan.get("interface") or f"bus-{plan['bus']}"
                        raise _CmsNotPresentError(
                            f"no transceiver present on {target_lbl} "
                            f"(bus {plan['bus']}, chip 0x{chip_int:02x} did not ACK)"
                        ) from probe_exc
                    raise

                touched_paging = False
                drift_detected = False
                active_bank, active_page = orig_7e, orig_7f
                results: list[dict[str, _CmsAny]] = []
                live_read_bytes: list[int] = []
                try:
                    live_rev, is_flat_mem = _cms_verify_live_module_header(sess, plan)
                    if not is_flat_mem and plan["operation"] == "write" and plan["page"] != "lower":
                        _cms_wait_for_cdb_idle(sess, plan)
                    _cms_adapt_plan_for_live_cmis4(plan, schema_obj, live_rev)
                    (
                        touched_paging,
                        drift_detected,
                        active_bank,
                        active_page,
                        results,
                        live_read_bytes,
                    ) = _cms_run_native_steps_once(sess, plan, orig_7e, orig_7f, live_rev)
                finally:
                    # Restore saved (0x7e, 0x7f) when no external drift occurred.
                    if touched_paging and not drift_detected:
                        with _cms_contextlib.suppress(OSError):
                            if orig_7e != active_bank:
                                sess.i2cset(0x7E, [orig_7e, orig_7f])
                            elif orig_7f != active_page:
                                sess.i2cset(0x7F, [orig_7f])

                if drift_detected:
                    if drift_attempt + 1 < max_drift_attempts:
                        _cms_time.sleep(0.025)
                        continue
                    raise _CmsError(
                        "I2C PageSelect (0x7f) drifted repeatedly during transaction "
                        f"(concurrent sr_device_mgr polling); aborted after {max_drift_attempts} retries"
                    )

                if plan["operation"] == "read" and live_read_bytes:
                    plan["live_read_bytes"] = live_read_bytes
                plan["execution"] = {
                    "mode": "native",
                    "timestamp": _cms_time.strftime("%Y-%m-%dT%H:%M:%SZ", _cms_time.gmtime()),
                    "step_count": len(results),
                    "all_succeeded": True,
                    "detected_cmis_rev": plan.get("detected_cmis_rev"),
                    "page_drift_retries": drift_attempt,
                    "results": results,
                }
                return plan
    except OSError as exc:
        raise _CmsError(f"native I2C error on bus {plan['bus']} ({plan.get('interface') or '-'}): {exc}") from exc
    return plan


def _cms_try_daemon_execute(plan: dict[str, _CmsAny], mode: str) -> dict[str, _CmsAny] | None:
    """Submit a hardware transaction to `cmis_ndk_agent`'s Unix-socket worker queue if listening."""
    sock_path = _cms_os.environ.get("CMIS_WORKER_SOCK", _CMS_WORKER_SOCK)
    if not sock_path or not _cms_os.path.exists(sock_path):
        return None
    s = _cms_socket.socket(_cms_socket.AF_UNIX, _cms_socket.SOCK_STREAM)
    s.settimeout(25.0)
    try:
        s.connect(sock_path)
    except OSError:
        s.close()
        return None
    try:
        req = _cms_json.dumps({"action": "execute_plan", "plan": plan, "mode": mode}) + "\n"
        s.sendall(req.encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw_resp = b"".join(chunks).decode("utf-8").strip()
        if not raw_resp:
            return None
        resp = _cms_json.loads(raw_resp.splitlines()[0])
        if not resp.get("ok"):
            err = resp.get("error", "daemon worker execution failed")
            if resp.get("unsupported"):
                raise _CmsUnsupportedError(err)
            if resp.get("not_present"):
                raise _CmsNotPresentError(err)
            if resp.get("busy"):
                raise _CmsBusyError(err)
            raise _CmsError(err)
        plan.update(resp["plan"])
        return plan
    finally:
        s.close()


def _cms_execute_with_flock(
    plan: dict[str, _CmsAny],
    schema: dict[str, _CmsAny] | None = None,
) -> dict[str, _CmsAny]:
    """Run native hardware I2C under an OS advisory flock when the daemon queue is not running."""
    lock_path = _cms_os.environ.get("CMIS_LOCK_FILE", _CMS_LOCK_FILE)
    lock_fd = -1
    try:
        lock_dir = _cms_os.path.dirname(lock_path)
        if lock_dir:
            _cms_os.makedirs(lock_dir, exist_ok=True)
        lock_fd = _cms_os.open(lock_path, _cms_os.O_CREAT | _cms_os.O_RDWR, 0o666)
        _cms_fcntl.flock(lock_fd, _cms_fcntl.LOCK_EX)
    except OSError:
        pass
    try:
        return _cms_execute_native_transaction(plan, schema=schema)
    finally:
        if lock_fd >= 0:
            with _cms_contextlib.suppress(OSError):
                _cms_fcntl.flock(lock_fd, _cms_fcntl.LOCK_UN)
                _cms_os.close(lock_fd)


def _cms_resolve_effective_mode(plan: dict[str, _CmsAny], requested_mode: str | None) -> str:
    m = (requested_mode or "auto").strip().lower()
    if m == "dry-run":
        return "echo"
    if m == "live":
        return "native"
    if m == "auto":
        return "native" if (plan.get("is_verified_hw") and _cms_hw_device_exists(plan)) else "echo"
    return m


def _cms_execute_plan(
    plan: dict[str, _CmsAny],
    mode: str = "echo",
    schema: dict[str, _CmsAny] | None = None,
    via_daemon: bool = True,
) -> dict[str, _CmsAny]:
    req_mode = (mode or "auto").strip().lower()
    if req_mode == "dry-run":
        req_mode = "echo"
    elif req_mode == "live":
        req_mode = "native"

    if req_mode not in ("auto", "native", "echo"):
        raise _CmsError(f"unknown execution mode '{mode}' (expected auto, native, echo, or dry-run)")

    if via_daemon and req_mode in ("auto", "native"):
        daemon_res = _cms_try_daemon_execute(plan, req_mode)
        if daemon_res is not None:
            return daemon_res

    eff_mode = _cms_resolve_effective_mode(plan, req_mode)
    if eff_mode == "native":
        return _cms_execute_with_flock(plan, schema=schema)

    results: list[dict[str, _CmsAny]] = []
    for step in plan["steps"]:
        if eff_mode == "echo":
            exec_argv = [_CMS_ECHO_BIN, "[cmis-exec]", step["command"]]
        else:
            raise _CmsError(f"unknown execution mode '{eff_mode}'")

        try:
            proc = _cms_subprocess.run(exec_argv, capture_output=True, text=True, timeout=5, check=False)
            rc, out, err = proc.returncode, proc.stdout.strip(), proc.stderr.strip()
        except OSError as exc:
            rc, out, err = 127, "", str(exc)

        results.append({
            "step": step["step"],
            "tool": step["tool"],
            "command": step["command"],
            "reason": step["reason"],
            "mode": eff_mode,
            "executed_argv": exec_argv,
            "returncode": rc,
            "stdout": out,
            "stderr": err,
        })

    plan["execution"] = {
        "mode": eff_mode,
        "timestamp": _cms_time.strftime("%Y-%m-%dT%H:%M:%SZ", _cms_time.gmtime()),
        "step_count": len(results),
        "all_succeeded": all(r["returncode"] == 0 for r in results),
        "results": results,
    }
    return plan


def _cms_save_record(plan: dict[str, _CmsAny]) -> str:
    _cms_os.makedirs(_CMS_RECORD_DIR, exist_ok=True)
    if_slug = (plan.get("interface") or f"bus{plan['bus']}").replace("/", "_")
    safe_name = _cms_re.sub(r"[^A-Za-z0-9_.-]+", "_", plan["field"]["name"])
    fname = f"{if_slug}-{plan['page']}-{safe_name}.json"
    fpath = _cms_os.path.join(_CMS_RECORD_DIR, fname)
    with open(fpath, "w", encoding="utf-8") as f:
        _cms_json.dump(plan, f, indent=2)
        f.write("\n")
    return fpath


def _cms_load_saved_records(interface: str | None = None) -> list[dict[str, _CmsAny]]:
    if not _cms_os.path.isdir(_CMS_RECORD_DIR):
        return []
    recs: list[dict[str, _CmsAny]] = []
    for p in sorted(_cms_glob.glob(_cms_os.path.join(_CMS_RECORD_DIR, "*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                d = _cms_json.load(f)
            if interface and d.get("interface") != interface:
                continue
            recs.append(d)
        except (OSError, ValueError):
            continue
    return recs


# ---------------------------------------------------------------- transceiver inventory (cmis list)

def _cms_classify_sff8024_header(b0: int, b1: int, b2: int, b3: int, cdb_busy: bool) -> dict[str, _CmsAny]:
    rev_maj, rev_min = (b1 >> 4) & 0x0F, b1 & 0x0F
    if b0 in _CMS_NON_CMIS_SFF8024_IDS:
        is_cmis = False
        form_factor = _CMS_NON_CMIS_SFF8024_IDS[b0]
        cmis_rev = None
    elif b0 in _CMS_CMIS_SFF8024_IDS:
        is_cmis = b1 != 0x00 and rev_maj >= 3
        form_factor = _CMS_CMIS_SFF8024_IDS[b0]
        cmis_rev = f"{rev_maj}.{rev_min}" if is_cmis else None
    else:
        is_cmis = b0 not in (0x00, 0xFF) and 3 <= rev_maj <= 6
        form_factor = f"SFF-8024(0x{b0:02x})"
        cmis_rev = f"{rev_maj}.{rev_min}" if is_cmis else None

    if is_cmis:
        is_flat = bool(b2 & 0x80)
        memory_model = "flat" if is_flat else "paged"
        st_code = (b3 >> 1) & 0x07
        module_state = _CMS_MODULE_STATES.get(st_code, f"State({st_code})")
        if cdb_busy:
            module_state = f"{module_state}/CDB"
    else:
        memory_model = "legacy"
        module_state = "present"
        cdb_busy = False
    return {
        "sff8024_id": f"0x{b0:02x}",
        "is_cmis": is_cmis,
        "form_factor": form_factor,
        "cmis_rev": cmis_rev,
        "memory_model": memory_model,
        "module_state": module_state,
        "cdb_busy": cdb_busy,
    }


def _cms_probe_port_lower_memory(port_entry: dict[str, _CmsAny]) -> tuple[bool, dict[str, _CmsAny] | None]:
    """Read unpaged Lower Memory (`0x00..0x03`, `0x25..0x26`) without touching `0x7e` or `0x7f`."""
    if not port_entry.get("is_verified_hw") or not _cms_hw_device_exists(port_entry):
        return False, None
    bus = int(port_entry["bus"])
    sysfs_ep = port_entry.get("sysfs_eeprom")
    try:
        with _CmsNativeI2cSession(
            bus=bus, chip_addr=_CMS_CHIP_ADDR, sysfs_eeprom=sysfs_ep, retries=2, retry_delay=0.002
        ) as sess:
            b0 = sess.i2cget(0x00, 1)[0]
            b1 = sess.i2cget(0x01, 1)[0]
            if b0 in (0x00, 0xFF) and b1 in (0x00, 0xFF):
                return True, None
            b2 = sess.i2cget(0x02, 1)[0]
            b3 = sess.i2cget(0x03, 1)[0]
            cdb_busy = False
            is_flat = bool(b2 & 0x80)
            is_cmis_id = b0 not in _CMS_NON_CMIS_SFF8024_IDS and ((b1 >> 4) & 0x0F) >= 3
            if is_cmis_id and not is_flat:
                with _cms_contextlib.suppress(OSError):
                    b25, b26 = sess.i2cget(0x25, 1)[0], sess.i2cget(0x26, 1)[0]
                    cdb_busy = bool((b25 & 0x80) or (b26 & 0x80))
            return True, _cms_classify_sff8024_header(b0, b1, b2, b3, cdb_busy)
    except OSError:
        return True, None


def _cms_extract_gnmi_tx_fields(tx_obj: dict[str, _CmsAny]) -> dict[str, str]:
    """Normalize transceiver state keys returned by SR Linux gNMI JSON_IETF."""
    key_map = {
        "oper-state": "oper_state", "oper_state": "oper_state",
        "form-factor": "form_factor", "form_factor": "form_factor",
        "cmis-revision": "cmis_revision", "cmis_revision": "cmis_revision",
        "vendor": "vendor",
        "vendor-part-number": "part_number", "part_number": "part_number",
        "serial-number": "serial_number", "serial_number": "serial_number",
        "ethernet-pmd": "ethernet_pmd", "ethernet_pmd": "ethernet_pmd",
        "firmware-version": "firmware_version", "firmware_version": "firmware_version",
    }
    out = {v: "" for v in key_map.values()}
    for raw_k, raw_v in tx_obj.items():
        short_k = str(raw_k).split(":")[-1]
        dst_k = key_map.get(short_k)
        if dst_k and raw_v is not None:
            out[dst_k] = str(raw_v).strip()
    return out


def _cms_store_gnmi_if_entry(
    out: dict[str, dict[str, _CmsAny]],
    raw_if: str | None,
    tx_obj: dict[str, _CmsAny],
) -> None:
    cage = _cms_normalize_cage_ifname(raw_if)
    if not cage:
        return
    if len(tx_obj) == 1:
        only_val = next(iter(tx_obj.values()))
        if isinstance(only_val, dict):
            tx_obj = only_val
    fields = _cms_extract_gnmi_tx_fields(tx_obj)
    slot = out.setdefault(cage, {})
    for k, v in fields.items():
        if v:
            slot[k] = v


def _cms_parse_gnmi_get_notifications(notifications: _CmsAny) -> dict[str, dict[str, _CmsAny]]:
    out: dict[str, dict[str, _CmsAny]] = {}
    for notif in notifications or ():
        prefix = getattr(notif, "prefix", None)
        pref_elems = list(getattr(prefix, "elem", ()) or ())
        for upd in getattr(notif, "update", ()) or ():
            path = getattr(upd, "path", None)
            elems = [*pref_elems, *(getattr(path, "elem", ()) or ())]
            path_if: str | None = None
            leaf_name = ""
            for el in elems:
                ename = str(getattr(el, "name", "")).split(":")[-1]
                keys = getattr(el, "key", {}) or {}
                if ename == "interface" and keys.get("name"):
                    path_if = str(keys["name"])
                leaf_name = ename

            val = getattr(upd, "val", None)
            raw_json = getattr(val, "json_ietf_val", b"") or getattr(val, "json_val", b"")
            if raw_json:
                with _cms_contextlib.suppress(ValueError, TypeError):
                    parsed = _cms_json.loads(
                        raw_json.decode("utf-8") if isinstance(raw_json, (bytes, bytearray)) else str(raw_json)
                    )
                    if isinstance(parsed, dict):
                        if any(str(k).split(":")[-1] == "interface" for k in parsed):
                            for k, v in parsed.items():
                                if str(k).split(":")[-1] == "interface" and isinstance(v, list):
                                    for item in v:
                                        if isinstance(item, dict) and item.get("name"):
                                            tx = next(
                                                (
                                                    iv for ik, iv in item.items()
                                                    if str(ik).split(":")[-1] == "transceiver"
                                                ),
                                                None,
                                            )
                                            if isinstance(tx, dict):
                                                _cms_store_gnmi_if_entry(out, str(item["name"]), tx)
                        elif path_if:
                            _cms_store_gnmi_if_entry(out, path_if, parsed)
                    elif path_if and leaf_name:
                        _cms_store_gnmi_if_entry(out, path_if, {leaf_name: parsed})
                continue

            str_v = getattr(val, "string_val", "")
            if str_v and path_if and leaf_name:
                _cms_store_gnmi_if_entry(out, path_if, {leaf_name: str_v})
    return out


def _cms_import_gnmi_modules() -> tuple[_CmsAny, _CmsAny, _CmsAny] | None:
    try:
        import grpc
        from gnmi import gnmi_pb2, gnmi_pb2_grpc
        return grpc, gnmi_pb2, gnmi_pb2_grpc
    except ImportError:
        extra_paths = [
            *sorted(_cms_glob.glob("/opt/srlinux/python/virtual-env/lib/python*/site-packages")),
            *sorted(_cms_glob.glob("/opt/srlinux/python/virtual-env/lib/python*/dist-packages")),
            *sorted(_cms_glob.glob("/usr/lib/python3*/dist-packages")),
            *sorted(_cms_glob.glob("/usr/lib/python3*/site-packages")),
            "/usr/lib/python3/dist-packages",
        ]
        for p in extra_paths:
            if p not in _cms_sys.path and _cms_os.path.isdir(p):
                _cms_sys.path.append(p)
        try:
            import grpc
            from gnmi import gnmi_pb2, gnmi_pb2_grpc
            return grpc, gnmi_pb2, gnmi_pb2_grpc
        except ImportError:
            return None


def _cms_fetch_gnmi_transceivers(gnmi_endpoint: str | None = None) -> dict[str, dict[str, _CmsAny]]:
    """Query SR Linux local gNMI for `/interface[name=*]/transceiver` state when available."""
    ep = gnmi_endpoint or _cms_os.environ.get("CMIS_GNMI_ENDPOINT", "").strip()
    if not ep:
        candidates = [
            "/opt/srlinux/var/run/sr_gnmi_server",
            "/opt/srlinux/var/run/sr_grpc_server_unix",
            "/opt/srlinux/var/run/sr_grpc_server",
            *sorted(_cms_glob.glob("/opt/srlinux/var/run/sr_grpc_server*")),
        ]
        sock = next((c for c in candidates if _cms_os.path.exists(c)), None)
        ep = f"unix://{sock}" if sock else ""
    elif ep.startswith("/"):
        ep = f"unix://{ep}"
    if not ep:
        return {}

    mods = _cms_import_gnmi_modules()
    if mods is None:
        return {}
    grpc, gnmi_pb2, gnmi_pb2_grpc = mods

    channel = grpc.insecure_channel(ep)
    try:
        stub = gnmi_pb2_grpc.gNMIStub(channel)
        req = gnmi_pb2.GetRequest(
            path=[
                gnmi_pb2.Path(
                    elem=[
                        gnmi_pb2.PathElem(name="interface", key={"name": "*"}),
                        gnmi_pb2.PathElem(name="transceiver"),
                    ]
                )
            ],
            type=gnmi_pb2.GetRequest.STATE,
            encoding=gnmi_pb2.JSON_IETF,
        )
        resp = stub.Get(req, timeout=3.0)
        return _cms_parse_gnmi_get_notifications(resp.notification)
    except Exception:  # noqa: BLE001
        return {}
    finally:
        with _cms_contextlib.suppress(Exception):
            channel.close()


def _cms_try_daemon_list(
    explicit_platform: str | None,
    include_all: bool,
    filter_interface: str | None,
) -> dict[str, _CmsAny] | None:
    """Query `cmis_ndk_agent` Unix socket for serialized transceiver inventory when running."""
    sock_path = _cms_os.environ.get("CMIS_WORKER_SOCK", _CMS_WORKER_SOCK)
    if not sock_path or not _cms_os.path.exists(sock_path):
        return None
    s = _cms_socket.socket(_cms_socket.AF_UNIX, _cms_socket.SOCK_STREAM)
    s.settimeout(25.0)
    try:
        s.connect(sock_path)
    except OSError:
        s.close()
        return None
    try:
        payload = {
            "action": "list_transceivers",
            "platform": explicit_platform,
            "include_all": bool(include_all),
            "interface": filter_interface,
        }
        s.sendall((_cms_json.dumps(payload) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw_resp = b"".join(chunks).decode("utf-8").strip()
        if not raw_resp:
            return None
        resp = _cms_json.loads(raw_resp.splitlines()[0])
        if not resp.get("ok"):
            raise _CmsError(resp.get("error", "daemon inventory scan failed"))
        inv = resp.get("inventory")
        return inv if isinstance(inv, dict) else None
    finally:
        s.close()


def _cms_saved_record_counts_by_port() -> dict[str, int]:
    counts: dict[str, int] = {}
    for rec in _cms_load_saved_records():
        if not isinstance(rec.get("field"), dict):
            continue
        cage = _cms_normalize_cage_ifname(rec.get("interface"))
        if cage:
            counts[cage] = counts.get(cage, 0) + 1
    return counts


def _cms_merge_port_inventory_entry(
    ifname: str,
    port_meta: dict[str, _CmsAny] | None,
    hw_checked: bool,
    hw_info: dict[str, _CmsAny] | None,
    idb_info: dict[str, _CmsAny] | None,
    cfg_count: int,
) -> dict[str, _CmsAny] | None:
    idb = idb_info or {}
    idb_oper = str(idb.get("oper_state", "")).strip()
    idb_has_optic = bool(
        idb.get("vendor")
        or idb.get("part_number")
        or idb.get("serial_number")
        or idb.get("cmis_revision")
        or (idb.get("form_factor") and idb_oper.lower() not in ("", "not-present", "empty"))
    )
    if hw_info is None and (hw_checked or not idb_has_optic):
        return None

    if hw_info is not None:
        is_cmis = bool(hw_info["is_cmis"])
        form_factor = str(idb.get("form_factor") or hw_info["form_factor"] or "-")
        cmis_rev = hw_info.get("cmis_rev") or (idb.get("cmis_revision") or None)
        memory_model = str(hw_info["memory_model"])
        module_state = str(hw_info["module_state"])
        cdb_busy = bool(hw_info["cdb_busy"])
        sff_id = hw_info["sff8024_id"]
    else:
        ff_raw = str(idb.get("form_factor") or "-")
        is_cmis = bool(idb.get("cmis_revision")) or ff_raw.strip().lower() in _CMS_CMIS_YANG_FORM_FACTORS
        form_factor = ff_raw
        cmis_rev = idb.get("cmis_revision") or None
        memory_model = "paged" if is_cmis else "legacy"
        module_state = idb_oper or "present"
        cdb_busy = False
        sff_id = None

    bus = int(port_meta["bus"]) if port_meta else 0
    sysfs_ep = port_meta.get("sysfs_eeprom") if port_meta else None
    bus_source = str(port_meta.get("bus_source", "")) if port_meta else ""
    src = "idb+i2c-lower" if (hw_info is not None and idb_has_optic) else ("i2c-lower" if hw_info else "idb")
    return {
        "interface": ifname,
        "bus": bus,
        "bus_source": bus_source,
        "sysfs_eeprom": sysfs_ep,
        "present": True,
        "is_cmis": is_cmis,
        "sff8024_id": sff_id,
        "form_factor": form_factor,
        "cmis_rev": cmis_rev,
        "memory_model": memory_model,
        "module_state": module_state,
        "cdb_busy": cdb_busy,
        "oper_state": idb_oper or "-",
        "vendor": str(idb.get("vendor") or ""),
        "part_number": str(idb.get("part_number") or ""),
        "serial_number": str(idb.get("serial_number") or ""),
        "ethernet_pmd": str(idb.get("ethernet_pmd") or ""),
        "firmware_version": str(idb.get("firmware_version") or ""),
        "configured_entries": int(cfg_count),
        "discovery_source": src,
    }


def _cms_collect_transceiver_inventory(
    explicit_platform: str | None = None,
    include_all: bool = False,
    filter_interface: str | None = None,
    via_daemon: bool = True,
    idb_map: dict[str, dict[str, _CmsAny]] | None = None,
    active_cfg_counts: dict[str, int] | None = None,
) -> dict[str, _CmsAny]:
    """Collect hybrid CMIS transceiver inventory from IDB/gNMI and unpaged Lower Memory."""
    filter_cage: str | None = None
    if filter_interface and filter_interface not in ("*", "all", "auto"):
        filter_cage = _cms_normalize_cage_ifname(filter_interface)
        if not filter_cage:
            raise _CmsError(f"invalid SR Linux ethernet interface name '{filter_interface}'")

    if via_daemon and idb_map is None and active_cfg_counts is None:
        daemon_inv = _cms_try_daemon_list(explicit_platform, include_all, filter_cage)
        if daemon_inv is not None:
            return daemon_inv

    plat_name, port_entries = _cms_enumerate_platform_ports(explicit_platform)
    eff_idb = idb_map if idb_map is not None else _cms_fetch_gnmi_transceivers()
    cfg_counts = active_cfg_counts if active_cfg_counts is not None else _cms_saved_record_counts_by_port()

    port_by_if = {p["interface"]: p for p in port_entries}
    all_ifs = sorted({*port_by_if, *eff_idb}, key=_cms_port_sort_key)
    if filter_cage:
        if filter_cage not in port_by_if and filter_cage not in eff_idb:
            bus, bsrc, sysfs_ep, ver = _cms_resolve_bus_ext(
                filter_cage, explicit_platform=explicit_platform, require_hardware=False
            )
            port_by_if[filter_cage] = {
                "interface": filter_cage, "bus": bus, "sysfs_eeprom": sysfs_ep,
                "bus_source": bsrc, "is_verified_hw": ver,
            }
            all_ifs = [filter_cage]
        else:
            all_ifs = [i for i in all_ifs if i == filter_cage]

    installed: list[dict[str, _CmsAny]] = []
    hw_ports_probed = 0
    for ifname in all_ifs:
        pmeta = port_by_if.get(ifname)
        hw_checked, hw_info = _cms_probe_port_lower_memory(pmeta) if pmeta else (False, None)
        if hw_checked:
            hw_ports_probed += 1
        merged = _cms_merge_port_inventory_entry(
            ifname, pmeta, hw_checked, hw_info, eff_idb.get(ifname), cfg_counts.get(ifname, 0)
        )
        if merged is not None:
            installed.append(merged)

    cmis_count = sum(1 for item in installed if item["is_cmis"])
    non_cmis_count = len(installed) - cmis_count
    shown = installed if include_all else [item for item in installed if item["is_cmis"]]
    sources_used = sorted({item["discovery_source"] for item in installed})
    return {
        "platform": plat_name,
        "include_all": bool(include_all),
        "filter_interface": filter_cage,
        "sources": sources_used,
        "total_ports_scanned": hw_ports_probed or len(all_ifs),
        "total_installed_count": len(installed),
        "cmis_count": cmis_count,
        "non_cmis_count": non_cmis_count,
        "hidden_non_cmis_count": 0 if include_all else non_cmis_count,
        "transceivers": shown,
    }


def _cms_render_inventory_report(inv: dict[str, _CmsAny], as_json: bool = False) -> str:
    """Render transceiver inventory as JSON or an aligned terminal table."""
    if as_json:
        return _cms_json.dumps(inv, indent=2)

    rows = inv.get("transceivers", [])
    plat = inv.get("platform") or "unknown"
    srcs = ", ".join(inv.get("sources") or []) or "none"
    hidden = int(inv.get("hidden_non_cmis_count", 0))
    scope = "All Transceivers" if inv.get("include_all") else "CMIS Transceivers"
    hidden_note = f" ({hidden} non-CMIS hidden; pass --all)" if hidden > 0 else ""
    lines = [
        "=" * 102,
        f"CMIS Transceiver Inventory : {scope} | platform={plat} | sources={srcs} | count={len(rows)}{hidden_note}",
        "=" * 102,
    ]
    if not rows:
        lines.append("  (no matching transceivers detected)")
        if hidden > 0:
            lines.append("  Pass --all (or 'cmis list all') to include non-CMIS transceivers.")
        return "\n".join(lines)

    hdr = (
        f"  {'Interface':<14} {'Bus':<5} {'FormFactor':<18} {'CMIS':<5} "
        f"{'Mem':<6} {'State':<9} {'Vendor':<14} {'Part Number':<14} {'Serial':<13} {'Cfg':>3}"
    )
    lines.extend([hdr, "  " + "-" * 98])
    for item in rows:
        if item.get("sysfs_eeprom") and not item.get("bus"):
            bus_s = "sysfs"
        else:
            bus_s = str(item["bus"]) if item.get("bus") else "-"
        cmis_s = str(item.get("cmis_rev") or "-")
        vendor_s = (item.get("vendor") or "-")[:14]
        pn_s = (item.get("part_number") or "-")[:14]
        sn_s = (item.get("serial_number") or "-")[:13]
        ff_s = (item.get("form_factor") or "-")[:18]
        st_s = (item.get("module_state") or "-")[:9]
        mem_s = (item.get("memory_model") or "-")[:6]
        lines.append(
            f"  {item['interface']:<14} {bus_s:<5} {ff_s:<18} {cmis_s:<5} "
            f"{mem_s:<6} {st_s:<9} {vendor_s:<14} {pn_s:<14} {sn_s:<13} {item['configured_entries']:>3}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------- info / show inspection and decoder

def _cms_describe_field_values(schema: dict[str, _CmsAny], page_key: str, field: dict[str, _CmsAny]) -> str:
    return _cms_build_info_report(schema, page_token=page_key, target_token=field["name"])


def _cms_render_interface_overview(
    schema: dict[str, _CmsAny],
    interface: str,
    bus: int,
    bus_source: str,
    chip: str,
    as_json: bool,
) -> str:
    saved = _cms_load_saved_records(interface=interface)
    if as_json:
        return _cms_json.dumps({
            "interface": interface,
            "bus": bus,
            "bus_source": bus_source,
            "chip_address": chip,
            "applied_records": saved,
            "pages": {
                pk: {
                    "page_hex": f"0x{pm['page_hex']:02x}" if pm["page_hex"] is not None else "lower(0x00..0x7f)",
                    "title": pm["title"],
                    "banked": pm["banked"],
                    "access": pm["access"],
                    "total_fields": len(pm["fields"]),
                    "writable_fields": sum(1 for f in pm["fields"] if f["access"] in ("RW", "WO")),
                }
                for pk, pm in schema["pages"].items()
            },
        }, indent=2)

    lines = [
        "=" * 80,
        f"CMIS 5.2 Interface Info : {interface} (i2c-bus={bus}, {bus_source}, chip={chip})",
        "=" * 80,
    ]
    if saved:
        lines.append(f"Recorded / Applied CMIS Operations on {interface} ({len(saved)}):")
        for rec in saved:
            rf = rec.get("field", {})
            ts = rec.get("execution", {}).get("timestamp", "-")
            sc = rec.get("execution", {}).get("step_count", len(rec.get("steps", [])))
            pg = str(rec.get("page", "?"))
            fname = str(rf.get("name", "?"))
            val_s = str(rec.get("value_label", rec.get("value")))
            lines.append(
                f"  - {pg:<5} {fname:<34} = {val_s:<24} ({pg}:0x{rf.get('byte_start', 0):02x}, {sc} I2C cmds @ {ts})"
            )
    else:
        lines.append(f"Recorded / Applied CMIS Operations on {interface}: (none yet)")
    lines.append("")
    lines.append(f"CMIS 5.2 Page Directory ({schema['total_pages']} pages, {schema['total_fields']} fields):")
    lines.append(f"  {'Page':<6}  {'Hex':<8}  {'Offsets':<13}  {'Banks':<7}  {'Fields(RW)':<14}  Title")
    lines.append("  " + "-" * 76)
    for pk, pm in schema["pages"].items():
        phex = f"0x{pm['page_hex']:02x}" if pm["page_hex"] is not None else "n/a"
        b0, b1 = pm["byte_range"]
        offs = f"0x{b0:02x}..0x{b1:02x}"
        bnk = f"0..{pm['max_banks'] - 1}" if pm["banked"] else "flat"
        rw = sum(1 for f in pm["fields"] if f["access"] in ("RW", "WO"))
        fcnt = f"{len(pm['fields'])} ({rw})"
        lines.append(f"  {pk:<6}  {phex:<8}  {offs:<13}  {bnk:<7}  {fcnt:<14}  {pm['title']}")
    return "\n".join(lines)


def _cms_render_page_summary(pm: dict[str, _CmsAny], pk: str, as_json: bool) -> str:
    if as_json:
        return _cms_json.dumps(pm, indent=2)
    b0, b1 = pm["byte_range"]
    phex = f"0x{pm['page_hex']:02x} ({pm['page_hex']})" if pm["page_hex"] is not None else "Lower Memory"
    bnk_s = f"Banked (0..{pm['max_banks'] - 1})" if pm["banked"] else "Unbanked"
    al_s = ", ".join(pm.get("aliases", [])) or "-"
    lines = [
        "=" * 80,
        f"CMIS 5.2 Page {pk} : {pm['title']}",
        f"  PageSelect : {phex:<16} | Byte Window : {b0}..{b1} (0x{b0:02x}..0x{b1:02x})",
        f"  Banking    : {bnk_s:<16} | Aliases     : {al_s}",
        "=" * 80,
        f"  {'Dec Offset':<13}  {'Hex Offset':<13}  {'Bits':<7}  {'Access':<6}  {'Type':<5}  Field Name",
        "  " + "-" * 76,
    ]
    for f in pm["fields"]:
        fb0, fb1 = f["byte_start"], f["byte_end"]
        dec_s = str(fb0) if fb0 == fb1 else f"{fb0}-{fb1}"
        hex_s = f"0x{fb0:02x}" if fb0 == fb1 else f"0x{fb0:02x}-0x{fb1:02x}"
        bit_s = f"{f['bit_hi']}..{f['bit_lo']}"
        cs = f"[{f['control_set']}] " if f.get("control_set") else ""
        vt = f" ({f['value_table']})" if f.get("value_table") else ""
        lines.append(
            f"  {dec_s:<13}  {hex_s:<13}  {bit_s:<7}  {f['access']:<6}  {f['data_type']:<5}  {cs}{f['name']}{vt}"
        )
    return "\n".join(lines)


def _cms_try_live_field_read(
    schema: dict[str, _CmsAny],
    read_plan: dict[str, _CmsAny],
    parsed_rev: tuple[int, int] | None,
) -> tuple[str | None, str | None, tuple[int, int] | None]:
    sock_path = _cms_os.environ.get("CMIS_WORKER_SOCK", _CMS_WORKER_SOCK)
    can_hw = (read_plan.get("is_verified_hw") and _cms_hw_device_exists(read_plan)) or (
        bool(sock_path) and _cms_os.path.exists(sock_path)
    )
    if not can_hw:
        return None, None, parsed_rev
    with _cms_contextlib.suppress(_CmsError):
        _cms_execute_plan(read_plan, mode="auto", schema=schema)
        if read_plan.get("live_read_bytes"):
            rbytes = read_plan["live_read_bytes"]
            word_val = int.from_bytes(bytes(b & 0xFF for b in rbytes), "big")
            eff_raw = f"0x{word_val:0{len(rbytes) * 2}x}"
            if read_plan.get("detected_cmis_rev"):
                parsed_rev = _cms_parse_cmis_rev(read_plan["detected_cmis_rev"])
                return eff_raw, f"live transceiver read (CMIS {read_plan['detected_cmis_rev']})", parsed_rev
            return eff_raw, "live transceiver read", parsed_rev
    return None, None, parsed_rev


def _cms_decode_info_raw_value(
    schema: dict[str, _CmsAny],
    fld: dict[str, _CmsAny],
    siblings: list[dict[str, _CmsAny]],
    eff_decode_raw: _CmsAny,
    live_source_tag: str | None,
    parsed_rev: tuple[int, int] | None,
) -> dict[str, _CmsAny]:
    sraw = str(eff_decode_raw).strip()
    try:
        if sraw.lower().startswith("0x"):
            dval = int(sraw, 16)
        elif sraw.lower().startswith("0b"):
            dval = int(sraw, 2)
        elif sraw.lower().endswith("h") and _cms_re.match(r"^[0-9a-f]+h$", sraw.lower()):
            dval = int(sraw[:-1], 16)
        else:
            dval = int(sraw, 10)
    except ValueError as exc:
        raise _CmsError(f"cannot decode raw value '{sraw}' (expected hex 0x.. or decimal integer)") from exc

    b_len = fld["byte_length"]
    width = fld["bit_width"]
    disp_input = f"{sraw} [{live_source_tag}]" if live_source_tag else sraw
    if b_len == 1 and not fld.get("subfields") and width < 8:
        sub_dec = _cms_decode_byte_subfields(schema, siblings, dval & 0xFF, check_reserved=False, cmis_rev=parsed_rev)
        slice_extracted = (dval >> fld["bit_lo"]) & ((1 << width) - 1)
        return {
            "input": disp_input,
            "as_full_byte": f"0x{dval & 0xFF:02x}",
            "target_slice_value": _cms_decode_single_field_int(schema, fld, slice_extracted, cmis_rev=parsed_rev),
            "byte_breakdown": sub_dec,
        }
    if b_len == 1 and siblings:
        return {
            "input": disp_input,
            "as_full_byte": f"0x{dval & 0xFF:02x}",
            "byte_breakdown": _cms_decode_byte_subfields(
                schema, siblings, dval & 0xFF, check_reserved=False, cmis_rev=parsed_rev
            ),
        }
    return {
        "input": disp_input,
        "decoded": _cms_decode_single_field_int(schema, fld, dval & ((1 << width) - 1), cmis_rev=parsed_rev),
    }


def _cms_render_field_info_card(
    schema: dict[str, _CmsAny],
    pk: str,
    pm: dict[str, _CmsAny],
    fld: dict[str, _CmsAny],
    siblings: list[dict[str, _CmsAny]],
    read_plan: dict[str, _CmsAny],
    decoded_info: dict[str, _CmsAny] | None,
    vt: dict[str, _CmsAny] | None,
    interface: str,
    bus: int,
    chip: str,
    bank: int,
    mask: int,
) -> str:
    fb0, fb1 = fld["byte_start"], fld["byte_end"]
    b_len, width = fld["byte_length"], fld["bit_width"]
    dec_off = str(fb0) if fb0 == fb1 else f"{fb0}..{fb1}"
    hex_off = f"0x{fb0:02x}" if fb0 == fb1 else f"0x{fb0:02x}..0x{fb1:02x}"
    phex = f"0x{pm['page_hex']:02x} ({pm['page_hex']})" if pm["page_hex"] is not None else "Lower Memory (unpaged)"
    cs_s = f" [{fld['control_set']}]" if fld.get("control_set") else ""

    lines = [
        "=" * 80,
        f"CMIS 5.2 Register Info : {pk} {fld['name']}{cs_s}",
        "=" * 80,
        f"  Page        : {pk} - {pm['title']} (PageSelect: {phex})",
        f"  Byte Offset : {dec_off} decimal | {hex_off} hex ({b_len} byte{'' if b_len == 1 else 's'})",
        f"  Bit Slice   : bits {fld['bit_hi']}..{fld['bit_lo']} "
        f"({width}-bit, mask=0x{mask:02x}, shift={fld['bit_lo']})",
        f"  Access/Type : {fld['access']} ({fld.get('optionality', '-')}) | DataType: {fld['data_type']}",
    ]
    if fld.get("advertisement"):
        lines.append(f"  Capability  : Gated by Advertisement {fld['advertisement']}")
    if fld.get("pdf_page"):
        lines.append(f"  Spec Ref    : OIF-CMIS-05.2 PDF p. {fld['pdf_page']}")
    if fld.get("description"):
        lines.append(f"  Description : {fld['description']}")

    if b_len == 1 and siblings:
        lines.extend(["", f"  Byte 0x{fb0:02x} ({fb0}) Bitfield Layout:"])
        for sf in siblings:
            marker = " <--" if (sf["name"] == fld["name"] and sf["bit_hi"] == fld["bit_hi"]) else ""
            lines.append(
                f"    [{sf['bit_hi']}:{sf['bit_lo']}] {sf['name']:<36} ({sf['access']}, {sf['data_type']}){marker}"
            )

    if vt:
        lines.extend(["", f"  Valid Values ({vt['spec_ref']}):"])
        for k in sorted(vt["values"], key=int):
            v = vt["values"][k]
            al = f" (aliases: {', '.join(v['aliases'])})" if v.get("aliases") else ""
            lines.append(f"    {k!s:>3} (0x{int(k):02x}) : {v['name']}{al}")
        if vt.get("reserved"):
            res = vt["reserved"]
            res_s = (
                f"{len(res)} codes ({min(res)}..{max(res)})"
                if len(res) > 12
                else ", ".join(f"{x}(0x{x:x})" for x in res)
            )
            lines.append(f"    Reserved   : {res_s}")

    if fld.get("unit_scale"):
        u = fld["unit_scale"]
        lines.extend([
            "",
            f"  Physical Unit Scale : 1 LSB = {u['lsb']:g} {u['unit']} "
            f"(accepts raw int, 0x<hex>, or suffix: {', '.join(sorted(u['alt_units']))})",
        ])

    lines.extend(["", f"  Direct I2C Read Sequence ({interface} -> bus {bus}, chip {chip}, bank {bank}):"])
    lines.extend(f"    {s['command']}" for s in read_plan["steps"])

    if decoded_info:
        lines.extend(["", f"  Decoded Raw Value ({decoded_info['input']}):"])
        if "target_slice_value" in decoded_info:
            lines.append(
                f"    Selected Field {fld['name']} [{fld['bit_hi']}:{fld['bit_lo']}] -> "
                f"{decoded_info['target_slice_value']}"
            )
        if "byte_breakdown" in decoded_info:
            for p in decoded_info["byte_breakdown"]:
                lines.append(f"    Byte {decoded_info['as_full_byte']} [{p['bits']}] {p['field']:<32} = {p['decoded']}")
        elif "decoded" in decoded_info:
            lines.append(f"    {fld['name']} = {decoded_info['decoded']}")
    return "\n".join(lines)


def _cms_build_info_report(
    schema: dict[str, _CmsAny],
    page_token: str | None = None,
    target_token: str | None = None,
    decode_raw: _CmsAny = None,
    interface: str = "ethernet-1/1",
    bank: int = 0,
    control_set: str | None = None,
    explicit_bus: int | None = None,
    as_json: bool = False,
    explicit_platform: str | None = None,
    cmis_rev: _CmsAny = None,
    live_read: bool = True,
) -> str:
    """Render CMIS info for an interface, a page, or a specific field or offset."""
    parsed_rev = _cms_parse_cmis_rev(cmis_rev)
    bus, bus_source = _cms_resolve_bus(interface, explicit_bus=explicit_bus, explicit_platform=explicit_platform)
    chip = f"0x{_CMS_CHIP_ADDR:02x}"

    if not page_token or str(page_token).lower() in ("all", "summary", "pages", "list-pages"):
        return _cms_render_interface_overview(schema, interface, bus, bus_source, chip, as_json)

    if not target_token or str(target_token).lower() in ("all", "list", "fields"):
        pk, pm = _cms_resolve_page(schema, page_token)
        return _cms_render_page_summary(pm, pk, as_json)

    pk, pm, fld = _cms_resolve_target(schema, page_token, target_token, control_set=control_set, is_write=False)
    fb0, fb1 = fld["byte_start"], fld["byte_end"]
    b_len, width = fld["byte_length"], fld["bit_width"]
    mask = (((1 << width) - 1) << fld["bit_lo"]) if b_len == 1 else ((1 << width) - 1)
    siblings = _cms_fields_at_bytes(pm, fb0, fb1, control_set=fld.get("control_set") or control_set)
    read_plan = _cms_build_plan(
        schema, pk, target_token, raw_value="read", interface=interface, bank=bank,
        control_set=control_set, explicit_bus=explicit_bus, precheck=False,
        explicit_platform=explicit_platform, cmis_rev=parsed_rev,
    )

    eff_decode_raw = decode_raw
    live_source_tag: str | None = None
    if eff_decode_raw is None and live_read:
        live_raw, live_tag, parsed_rev = _cms_try_live_field_read(schema, read_plan, parsed_rev)
        if live_raw is not None:
            eff_decode_raw, live_source_tag = live_raw, live_tag

    decoded_info = (
        _cms_decode_info_raw_value(schema, fld, siblings, eff_decode_raw, live_source_tag, parsed_rev)
        if eff_decode_raw is not None
        else None
    )
    vt = _cms_effective_value_table(schema, fld, cmis_rev=parsed_rev)

    if as_json:
        return _cms_json.dumps({
            "interface": interface,
            "bus": bus,
            "page": pk,
            "page_title": pm["title"],
            "field": fld,
            "mask": f"0x{mask:x}",
            "byte_siblings": siblings,
            "value_table_detail": vt,
            "i2cget_commands": [s["command"] for s in read_plan["steps"]],
            "decoded": decoded_info,
        }, indent=2)

    return _cms_render_field_info_card(
        schema, pk, pm, fld, siblings, read_plan, decoded_info, vt, interface, bus, chip, bank, mask
    )


def _cms_render_human(plan: dict[str, _CmsAny]) -> str:
    f = plan["field"]
    lines: list[str] = []
    cs_tag = f" [{f['control_set']}]" if f.get("control_set") else ""
    if f["byte_end"] != f["byte_start"]:
        loc = f"{plan['page']}:{f['byte_start']}-{f['byte_end']} (0x{f['byte_start']:02x}-0x{f['byte_end']:02x})"
    else:
        loc = f"{plan['page']}:{f['byte_start']} (0x{f['byte_start']:02x})"
    via_off = f" [via offset {f['addressed_as_offset']}]" if f.get("addressed_as_offset") else ""
    lines.append(
        f"CMIS 5.2 {plan['operation'].upper()} | interface={plan.get('interface') or '-'} "
        f"(i2c-bus={plan['bus']}, {plan['bus_source']}, chip={plan['chip_address']})"
    )
    lines.append(
        f"  Target : {plan['page']} {f['name']}{cs_tag}{via_off} "
        f"({loc}, bits {f['bit_hi']}..{f['bit_lo']}, {f['access']} {f['optionality']}, {f['data_type']})"
    )
    if plan["operation"] == "write":
        lines.append(
            f"  Value  : {plan.get('value_label', plan['value'])} -> bytes {', '.join(plan['encoded_bytes'])} "
            f"(bank={plan['bank']}, apply={plan['apply_mode']})"
        )
    if f.get("advertisement"):
        lines.append(f"  GatedBy: Advertisement {f['advertisement']}")
    lines.append("")
    exec_info = plan.get("execution", {})
    results = exec_info.get("results", [])
    wait_note = (
        f" [ddm-guard waited {exec_info['ddm_quiet_wait_ms']:.0f}ms]"
        if exec_info.get("ddm_quiet_wait_ms", 0) > 0
        else ""
    )
    plural = "" if len(results) == 1 else "s"
    lines.append(
        f"  Execution Plan ({len(results)} I2C command{plural}, mode={exec_info.get('mode', 'echo')}){wait_note}:"
    )
    for r in results:
        status = "OK" if r["returncode"] == 0 else f"RC={r['returncode']}"
        lines.append(f"    [{r['step']:02d}] {r['command']:<48}  # {r['reason']}")
        if r["stdout"]:
            lines.append(f"         -> {r['stdout']} ({status})")
        elif r["stderr"]:
            lines.append(f"         -> ERROR: {r['stderr']} ({status})")
    if plan.get("saved_to"):
        lines.extend(["", f"  Saved  : {plan['saved_to']}"])
    return "\n".join(lines)


def _cms_parse_textblob(blob: str) -> tuple[str, str, str | None, dict[str, _CmsAny]]:
    """Parse `<page> <field_or_offset> [<value>]` and optional key-value parameters."""
    tokens = _cms_shlex.split(blob)
    if len(tokens) < 2:
        raise _CmsError(f"cmis entry '{blob}' must have at least '<page> <field_or_offset> [<value>]'")
    page_tok, field_tok, rest = tokens[0], tokens[1], tokens[2:]
    val_tok: str | None = None
    opts: dict[str, _CmsAny] = {
        "bank": 0, "control_set": None, "apply_mode": "auto", "bus": None, "platform": None, "cmis_rev": None
    }

    def _apply_kv(key_raw: str, val_raw: str) -> bool:
        k = key_raw.lower()
        if k == "bank":
            opts["bank"] = int(val_raw)
        elif k in ("set", "cs", "control-set"):
            opts["control_set"] = val_raw
        elif k == "apply":
            opts["apply_mode"] = val_raw.lower()
        elif k == "bus":
            opts["bus"] = int(val_raw)
        elif k == "platform":
            opts["platform"] = val_raw
        elif k in ("rev", "cmis-rev"):
            opts["cmis_rev"] = val_raw
        else:
            return False
        return True

    idx = 0
    while idx < len(rest):
        t = rest[idx]
        if "=" in t:
            k_part, v_part = t.split("=", 1)
            if not _apply_kv(k_part, v_part):
                raise _CmsError(f"unknown option '{k_part.lower()}' in '{blob}'")
            idx += 1
        elif t.lower() in ("bank", "set", "apply", "bus", "platform", "rev", "cmis-rev") and idx + 1 < len(rest):
            _apply_kv(t, rest[idx + 1])
            idx += 2
        elif val_tok is None:
            val_tok = t
            idx += 1
        else:
            raise _CmsError(f"unexpected extra token '{t}' in '{blob}'")
    return page_tok, field_tok, val_tok, opts


def _cms_normalize_cli_argv(argv: list[str]) -> list[str]:
    """Normalize both UNIX flags (`--interface`) and `sr_cli` keywords (`interface ethernet-1/4 dry-run`)."""
    neg_val_re = _cms_re.compile(r"^-\d+(?:\.\d+)?[A-Za-z]*$")
    opts_with_arg = {
        "-i", "--interface", "-b", "--bus", "--platform", "--cmis-rev",
        "--bank", "--set", "--apply", "--mode", "--schema",
    }
    kw_to_flag = {
        "interface": "--interface", "bus": "--bus", "platform": "--platform",
        "cmis-rev": "--cmis-rev", "rev": "--cmis-rev", "bank": "--bank", "mode": "--mode", "schema": "--schema",
    }
    bool_kw_to_flag = {
        "dry-run": "--dry-run", "minimal": "--minimal", "json": "--json",
        "no-save": "--no-save", "include-all": "--all", "all-optics": "--all",
    }
    kv_key_map = {**kw_to_flag, "set": "--set", "cs": "--set", "control-set": "--set", "apply": "--apply"}

    opt_argv: list[str] = []
    pos_argv: list[str] = []
    pos_tokens: list[str] = []
    idx, n = 0, len(argv)
    while idx < n:
        tok, low = argv[idx], argv[idx].lower()
        if tok in opts_with_arg:
            opt_argv.extend(argv[idx : idx + 2])
            idx += 2 if idx + 1 < n else 1
        elif tok.startswith("-") and not neg_val_re.match(tok):
            opt_argv.append(tok)
            idx += 1
        elif "=" in tok and not tok.startswith("="):
            k_low, v_raw = tok.split("=", 1)[0].lower(), tok.split("=", 1)[1]
            if k_low in kv_key_map:
                opt_argv.extend([kv_key_map[k_low], v_raw])
            elif k_low in bool_kw_to_flag and v_raw.lower() in ("1", "true", "yes", "on"):
                opt_argv.append(bool_kw_to_flag[k_low])
            else:
                pos_tokens.append(tok)
                pos_argv.append(tok)
            idx += 1
        elif low in kw_to_flag and idx + 1 < n:
            opt_argv.extend([kw_to_flag[low], argv[idx + 1]])
            idx += 2
        elif low == "set" and idx + 1 < n and argv[idx + 1].lower() in ("scs0", "scs1"):
            opt_argv.extend(["--set", argv[idx + 1]])
            idx += 2
        elif low == "apply" and idx + 1 < n and argv[idx + 1].lower() in ("auto", "immediate", "dpinit", "none"):
            opt_argv.extend(["--apply", argv[idx + 1]])
            idx += 2
        elif low in bool_kw_to_flag:
            has_bool_arg = idx + 1 < n and argv[idx + 1].lower() in ("true", "false")
            if not has_bool_arg or argv[idx + 1].lower() == "true":
                opt_argv.append(bool_kw_to_flag[low])
            idx += 2 if has_bool_arg else 1
        elif low == "cmis" and len(pos_tokens) == 1 and pos_tokens[0].lower() in ("show", "info"):
            idx += 1
        else:
            pos_tokens.append(tok)
            pos_argv.append((" " + tok) if (len(pos_tokens) in (3, 4) and neg_val_re.match(tok)) else tok)
            idx += 1
    return opt_argv + pos_argv


def _cms_build_cli_parser() -> _cms_argparse.ArgumentParser:
    ap = _cms_argparse.ArgumentParser(
        prog="cmis",
        description=(
            "Validate CMIS 4.x/5.2 fields/offsets, inspect/decode registers, render/execute I2C sequences, "
            "or capture live I2C/CMIS traffic ('cmis shark ...'). "
            "Accepts both UNIX flags (--interface ethernet-1/4 --dry-run) and SR Linux CLI syntax "
            "(interface ethernet-1/4 dry-run)."
        ),
    )
    ap.add_argument(
        "page",
        nargs="?",
        help="CMIS page (name, 10h, 0x10, 16), 'list', 'info', 'show', 'pages', 'shark', or 'uninstall'",
    )
    ap.add_argument("field", nargs="?", help="CMIS field name or byte offset (0xa2, 162, 0xa2[7:4], 0x88-0x89)")
    ap.add_argument("value", nargs="?", help="Enum/unit name, hex/decimal value, 'info', 'values', or 'read'")
    ap.add_argument("extra", nargs="?", help="Optional raw byte value for 'cmis info <page> <target> <byte>'")
    ap.add_argument("-i", "--interface", default="ethernet-1/1", help="SR Linux port (default: ethernet-1/1)")
    ap.add_argument("-b", "--bus", type=int, default=None, help="Override I2C bus number (0..255)")
    ap.add_argument("--platform", default=None, help="7220 IXR platform SKU override")
    ap.add_argument("--cmis-rev", dest="cmis_rev", default=None, help="Target CMIS revision override (4.0|5.2)")
    ap.add_argument("--bank", type=int, default=0, help="CMIS bank number 0..3 for banked pages")
    ap.add_argument(
        "--set",
        dest="control_set",
        choices=["scs0", "scs1", "SCS0", "SCS1"],
        default=None,
        help="Staged Control Set on Page 10h/16h",
    )
    ap.add_argument(
        "--apply",
        dest="apply_mode",
        choices=["auto", "immediate", "dpinit", "none"],
        default="auto",
        help="Staged Control Set Apply trigger mode",
    )
    ap.add_argument("--minimal", action="store_true", help="Skip pre-checks and readbacks")
    ap.add_argument(
        "--mode",
        choices=["auto", "native", "echo", "dry-run", "live"],
        default="auto",
        help="Execution mode: 'auto', 'native', 'echo'/'dry-run', or 'live'",
    )
    ap.add_argument("--dry-run", action="store_true", help="Force dry-run preview mode (/bin/echo)")
    ap.add_argument("--schema", default=None, help="Path to cmis-05.2.schema.json")
    ap.add_argument("--all", dest="include_all", action="store_true", help="Include non-CMIS transceivers in list")
    ap.add_argument("--json", action="store_true", help="Output full plan or info report as JSON")
    ap.add_argument("--no-save", action="store_true", help="Do not write JSON audit record")
    return ap


def _cms_discover_sr_cli_bin() -> str | None:
    found = _cms_shutil.which("sr_cli")
    if found:
        return found
    for cand in ("/usr/local/bin/sr_cli", "/opt/srlinux/bin/sr_cli", "/usr/bin/sr_cli"):
        if _cms_os.path.isfile(cand) and _cms_os.access(cand, _cms_os.X_OK):
            return cand
    return None


def _cms_ancestor_pids() -> set[int]:
    anc: set[int] = set()
    cur = _cms_os.getpid()
    while cur > 1 and cur not in anc:
        anc.add(cur)
        try:
            with open(f"/proc/{cur}/status", encoding="utf-8", errors="ignore") as fh:
                ppid = 0
                for line in fh:
                    if line.startswith("PPid:"):
                        ppid = int(line.split(":", 1)[1].strip())
                        break
            cur = ppid
        except (OSError, ValueError):
            break
    return anc


def _cms_find_agent_pids() -> list[int]:
    excluded = _cms_ancestor_pids()
    pids: list[int] = []
    for entry in _cms_glob.glob("/proc/[0-9]*/cmdline"):
        try:
            pid = int(entry.split("/")[2])
            if pid in excluded:
                continue
            with open(entry, "rb") as fh:
                parts = [tok.decode("utf-8", errors="ignore") for tok in fh.read(4096).split(b"\x00") if tok]
            if not parts:
                continue
            exe_base = _cms_os.path.basename(parts[0]).lower()
            if exe_base.startswith("python") and any(
                _cms_os.path.basename(arg) in ("cmis_ndk_agent.py", "cmis_ndk_agent.pyc") for arg in parts[1:]
            ):
                pids.append(pid)
        except (OSError, ValueError):
            continue
    return sorted(pids)


def _cms_terminate_stray_agent_pids(wait_sec: float = 1.5) -> list[int]:
    killed: list[int] = []
    for pid in _cms_find_agent_pids():
        with _cms_contextlib.suppress(OSError):
            _cms_os.kill(pid, _cms_signal.SIGTERM)
            killed.append(pid)
    if not killed:
        return []
    deadline = _cms_time.monotonic() + max(0.1, wait_sec)
    while _cms_time.monotonic() < deadline:
        if not _cms_find_agent_pids():
            break
        _cms_time.sleep(0.05)
    return killed


def _cms_uninstall(
    *,
    root: str = "/",
    dry_run: bool = False,
    keep_config: bool = False,
    sr_cli_bin: str | None = "auto",
) -> dict[str, _CmsAny]:
    """Cleanly stop `cmis_agent`, remove committed CMIS config and installed files, and reload `app_mgr`."""
    root_abs = _cms_os.path.abspath(root or "/")
    is_live_root = root_abs == "/"
    if not dry_run and is_live_root and hasattr(_cms_os, "geteuid") and _cms_os.geteuid() != 0:
        raise _CmsError("uninstall requires root privileges in bash (run: sudo cmis uninstall)")

    def _rpath(rel: str) -> str:
        return _cms_os.path.join(root_abs, rel.lstrip("/"))

    eff_sr_cli = (_cms_discover_sr_cli_bin() if is_live_root else None) if sr_cli_bin == "auto" else sr_cli_bin
    steps: list[dict[str, _CmsAny]] = []
    warnings: list[str] = []
    config_cleaned = False
    agent_stopped = False
    app_mgr_reloaded = False

    # 1. Remove any committed `/ interface * cmis` entries while srl_cmis.yang is still loaded
    if keep_config:
        steps.append({"step": "clean_config", "status": "skipped", "detail": "--keep-config specified"})
    elif not eff_sr_cli:
        steps.append({"step": "clean_config", "status": "skipped", "detail": "sr_cli not present"})
    elif dry_run:
        steps.append({
            "step": "clean_config",
            "status": "dry-run",
            "command": f'{eff_sr_cli} -ed --timeout 15000 --post-command "commit now" -- "delete / interface * cmis *"',
        })
    else:
        try:
            probe = _cms_subprocess.run(
                [eff_sr_cli, "-d", "--timeout", "10000", "--", "info flat interface * cmis *"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            has_cmis_cfg = probe.returncode == 0 and any(
                ln.strip().startswith(("set / interface ", "/ interface "))
                for ln in (probe.stdout or "").splitlines()
            )
            if has_cmis_cfg:
                del_proc = _cms_subprocess.run(
                    [
                        eff_sr_cli,
                        "-ed",
                        "--timeout",
                        "15000",
                        "--post-command",
                        "commit now",
                        "--",
                        "delete / interface * cmis *",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=25,
                    check=False,
                )
                if del_proc.returncode == 0:
                    config_cleaned = True
                    steps.append({
                        "step": "clean_config",
                        "status": "removed",
                        "detail": "Deleted committed '/ interface * cmis *' entries from running config",
                    })
                else:
                    err_txt = (del_proc.stderr or del_proc.stdout or "").strip()
                    warnings.append(f"Failed to delete '/ interface * cmis *' via sr_cli: {err_txt}")
                    steps.append({"step": "clean_config", "status": "warning", "detail": err_txt})
            else:
                steps.append({
                    "step": "clean_config",
                    "status": "none",
                    "detail": "No committed '/ interface * cmis *' configuration present",
                })
        except (OSError, _cms_subprocess.SubprocessError) as exc:
            warnings.append(f"sr_cli config check failed: {exc}")
            steps.append({"step": "clean_config", "status": "warning", "detail": str(exc)})

    # 2. Gracefully stop cmis_agent via app_mgr (and terminate any standalone daemon processes)
    if eff_sr_cli:
        if dry_run:
            steps.append({
                "step": "stop_agent",
                "status": "dry-run",
                "command": f'{eff_sr_cli} -d --timeout 10000 -- "tools system app-management application cmis_agent stop"',
            })
        else:
            try:
                stop_proc = _cms_subprocess.run(
                    [eff_sr_cli, "-d", "--timeout", "10000", "--", "tools system app-management application cmis_agent stop"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if stop_proc.returncode == 0:
                    agent_stopped = True
                    steps.append({"step": "stop_agent", "status": "stopped", "detail": "Stopped cmis_agent via app_mgr"})
                else:
                    steps.append({
                        "step": "stop_agent",
                        "status": "not-running",
                        "detail": "cmis_agent was not active in app_mgr",
                    })
            except (OSError, _cms_subprocess.SubprocessError) as exc:
                warnings.append(f"sr_cli stop cmis_agent failed: {exc}")
                steps.append({"step": "stop_agent", "status": "warning", "detail": str(exc)})
    else:
        steps.append({"step": "stop_agent", "status": "skipped", "detail": "sr_cli not present"})

    if is_live_root and not dry_run:
        sock_p = _rpath(_CMS_WORKER_SOCK)
        wait_deadline = _cms_time.monotonic() + 1.5
        while _cms_time.monotonic() < wait_deadline and (
            _cms_os.path.lexists(sock_p) or (agent_stopped and _cms_find_agent_pids())
        ):
            _cms_time.sleep(0.05)
        stray_pids = _cms_terminate_stray_agent_pids()
        if stray_pids:
            agent_stopped = True
            steps.append({
                "step": "terminate_stray_agent",
                "status": "stopped",
                "pids": stray_pids,
                "detail": f"Sent SIGTERM to standalone cmis_ndk_agent PID(s): {stray_pids}",
            })

    # 3. Defensively tear down any residual kernel tracefs instance
    tracefs_cleaned: list[str] = []
    for rel_tdir in ("/sys/kernel/tracing/instances/cmis_agent", "/sys/kernel/debug/tracing/instances/cmis_agent"):
        tdir = _rpath(rel_tdir)
        if _cms_os.path.isdir(tdir):
            if dry_run:
                tracefs_cleaned.append(tdir)
            else:
                for rel_ctl in ("tracing_on", "events/i2c/enable", "events/smbus/enable"):
                    ctl_path = _cms_os.path.join(tdir, rel_ctl)
                    if _cms_os.path.isfile(ctl_path):
                        with _cms_contextlib.suppress(OSError):
                            with open(ctl_path, "w", encoding="utf-8") as fh:
                                fh.write("0\n")
                with _cms_contextlib.suppress(OSError):
                    _cms_os.rmdir(tdir)
                if not _cms_os.path.exists(tdir):
                    tracefs_cleaned.append(tdir)
    if tracefs_cleaned:
        steps.append({
            "step": "cleanup_tracefs",
            "status": "dry-run" if dry_run else "removed",
            "paths": tracefs_cleaned,
        })

    # 4. Remove all installed files, __pycache__ entries, audit records, socket, and lock file
    pyc_caches = sorted(_cms_glob.glob(_rpath("/etc/opt/srlinux/cli/plugins/__pycache__/cmis.*.pyc")))
    candidate_paths = [
        _rpath("/etc/opt/srlinux/appmgr/cmis_agent.yml"),
        _rpath("/etc/opt/srlinux/cli/plugins/cmis.py"),
        *pyc_caches,
        _rpath("/etc/opt/srlinux/cli/plugins/cmis-05.2.schema.json"),
        _rpath(_CMS_RECORD_DIR),
        _rpath("/usr/local/bin/cmis"),
        _rpath(_CMS_WORKER_SOCK),
        _rpath(_CMS_LOCK_FILE),
    ]
    removed_paths: list[str] = []
    absent_paths: list[str] = []
    for p in candidate_paths:
        if _cms_os.path.lexists(p):
            if dry_run:
                removed_paths.append(p)
            else:
                try:
                    if _cms_os.path.isdir(p) and not _cms_os.path.islink(p):
                        _cms_shutil.rmtree(p)
                    else:
                        _cms_os.unlink(p)
                    removed_paths.append(p)
                except OSError as exc:
                    warnings.append(f"Failed to remove {p}: {exc}")
        else:
            absent_paths.append(p)

    if not dry_run:
        plugin_pycache = _rpath("/etc/opt/srlinux/cli/plugins/__pycache__")
        if _cms_os.path.isdir(plugin_pycache):
            with _cms_contextlib.suppress(OSError):
                _cms_os.rmdir(plugin_pycache)

    steps.append({
        "step": "remove_files",
        "status": "dry-run" if dry_run else "removed",
        "removed_count": len(removed_paths),
        "paths": list(removed_paths),
    })

    # 5. Reload app_mgr so SR Linux unregisters cmis_agent and unloads srl_cmis.yang
    if eff_sr_cli:
        if dry_run:
            steps.append({
                "step": "reload_app_mgr",
                "status": "dry-run",
                "command": f'{eff_sr_cli} -d --timeout 10000 -- "tools system app-management application app_mgr reload"',
            })
        else:
            try:
                rel_proc = _cms_subprocess.run(
                    [eff_sr_cli, "-d", "--timeout", "10000", "--", "tools system app-management application app_mgr reload"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if rel_proc.returncode == 0:
                    app_mgr_reloaded = True
                    steps.append({
                        "step": "reload_app_mgr",
                        "status": "reloaded",
                        "detail": "Reloaded app_mgr (unregistered cmis_agent and srl_cmis.yang)",
                    })
                    startup_cfg = _rpath("/etc/opt/srlinux/config.json")
                    needs_startup_save = config_cleaned
                    if not needs_startup_save and not keep_config and _cms_os.path.isfile(startup_cfg):
                        with _cms_contextlib.suppress(OSError):
                            with open(startup_cfg, encoding="utf-8", errors="ignore") as fh:
                                raw_cfg = fh.read()
                            needs_startup_save = ("srl_cmis" in raw_cfg) or ("cmis_agent" in raw_cfg)
                    if needs_startup_save and not keep_config:
                        for _attempt in range(8):
                            save_proc = _cms_subprocess.run(
                                [eff_sr_cli, "-d", "--timeout", "10000", "--", "tools system configuration save"],
                                capture_output=True,
                                text=True,
                                timeout=15,
                                check=False,
                            )
                            if save_proc.returncode == 0:
                                steps.append({
                                    "step": "save_startup_config",
                                    "status": "saved",
                                    "detail": "Updated /etc/opt/srlinux/config.json after YANG unload",
                                })
                                break
                            out_comb = ((save_proc.stdout or "") + "\n" + (save_proc.stderr or "")).lower()
                            if "yang reload" in out_comb:
                                _cms_time.sleep(1.0)
                                continue
                            break
                else:
                    err_txt = (rel_proc.stderr or rel_proc.stdout or "").strip()
                    warnings.append(f"app_mgr reload returned {rel_proc.returncode}: {err_txt}")
                    steps.append({"step": "reload_app_mgr", "status": "warning", "detail": err_txt})
            except (OSError, _cms_subprocess.SubprocessError) as exc:
                warnings.append(f"sr_cli reload app_mgr failed: {exc}")
                steps.append({"step": "reload_app_mgr", "status": "warning", "detail": str(exc)})
    else:
        steps.append({"step": "reload_app_mgr", "status": "skipped", "detail": "sr_cli not present"})

    return {
        "action": "uninstall",
        "version": _CMS_VERSION,
        "root": root_abs,
        "dry_run": dry_run,
        "keep_config": keep_config,
        "config_cleaned": config_cleaned,
        "agent_stopped": agent_stopped,
        "app_mgr_reloaded": app_mgr_reloaded,
        "removed_paths": removed_paths,
        "absent_paths": absent_paths,
        "steps": steps,
        "warnings": warnings,
    }


def _cms_render_uninstall_report(res: dict[str, _CmsAny], as_json: bool = False) -> str:
    if as_json:
        return _cms_json.dumps(res, indent=2)
    hdr = "srl-cmis Uninstall (DRY-RUN PREVIEW)" if res["dry_run"] else "srl-cmis Uninstall Complete"
    lines = [f"{hdr} [root={res['root']}]"]
    for st in res["steps"]:
        name = st["step"]
        status = st["status"]
        if name == "remove_files":
            verb = "Would remove" if res["dry_run"] else "Removed"
            if res["removed_paths"]:
                lines.append(f"  - {verb} {len(res['removed_paths'])} path(s):")
                for p in res["removed_paths"]:
                    lines.append(f"      {p}")
            else:
                lines.append("  - No installed srl-cmis files found (already clean)")
        elif "command" in st:
            lines.append(f"  - [{status}] {name}: {st['command']}")
        elif "detail" in st:
            lines.append(f"  - [{status}] {name}: {st['detail']}")
        elif "paths" in st:
            lines.append(f"  - [{status}] {name}: {', '.join(st['paths'])}")
    for w in res.get("warnings", []):
        lines.append(f"  ! warning: {w}")
    if not res["dry_run"] and res["root"] == "/":
        lines.append("Note: Open a new sr_cli session to clear the in-memory CLI plugin from any existing session.")
    return "\n".join(lines)


def _cms_extract_uninstall_argv(argv: list[str]) -> list[str] | None:
    opts_with_arg = {
        "-i", "--interface", "-b", "--bus", "--platform", "--cmis-rev",
        "--bank", "--set", "--apply", "--mode", "--schema", "--root",
    }
    idx, n = 0, len(argv)
    while idx < n:
        tok = argv[idx]
        if tok in opts_with_arg:
            idx += 2 if idx + 1 < n else 1
        elif tok.startswith("-"):
            idx += 1
        else:
            if tok.lower() == "uninstall":
                return argv[:idx] + argv[idx + 1 :]
            return None
    return None


def _cms_uninstall_main(argv: list[str]) -> int:
    norm: list[str] = []
    kw_flags = {"dry-run": "--dry-run", "yes": "--yes", "keep-config": "--keep-config", "json": "--json"}
    idx, n = 0, len(argv)
    while idx < n:
        tok, low = argv[idx], argv[idx].lower()
        if low in kw_flags:
            norm.append(kw_flags[low])
            idx += 1
        elif low == "root" and idx + 1 < n:
            norm.extend(["--root", argv[idx + 1]])
            idx += 2
        else:
            norm.append(tok)
            idx += 1

    ap = _cms_argparse.ArgumentParser(
        prog="cmis uninstall",
        description="Stop cmis_agent, clean committed CMIS config, remove installed srl-cmis files, and reload app_mgr.",
    )
    ap.add_argument("-n", "--dry-run", action="store_true", help="Preview uninstall steps without modifying the system")
    ap.add_argument("-y", "--yes", action="store_true", help="Non-interactive confirmation flag (accepted for scripts)")
    ap.add_argument("--keep-config", action="store_true", help="Skip deleting '/ interface * cmis *' via sr_cli")
    ap.add_argument("--root", default="/", help="Target filesystem root directory (default: /)")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = ap.parse_args(norm)
    try:
        res = _cms_uninstall(root=args.root, dry_run=args.dry_run, keep_config=args.keep_config)
        print(_cms_render_uninstall_report(res, as_json=args.json))
        return 0
    except _CmsError as exc:
        print(f"cmis: error: {exc}", file=_cms_sys.stderr)
        return 2


def _cms_main(argv: list[str]) -> int:
    if argv and argv[0].lower() in ("shark", "i2cshark", "monitor", "sniff"):
        here = _cms_os.path.dirname(_cms_os.path.abspath(__file__))
        if here not in _cms_sys.path:
            _cms_sys.path.insert(0, here)
        import i2cshark as _cms_shark_mod
        return _cms_shark_mod.main(list(argv[1:]))

    uninstall_argv = _cms_extract_uninstall_argv(argv)
    if uninstall_argv is not None:
        return _cms_uninstall_main(uninstall_argv)

    ap = _cms_build_cli_parser()
    norm_argv = _cms_normalize_cli_argv(argv)
    args = ap.parse_args(norm_argv)
    eff_cli_mode = "echo" if args.dry_run else args.mode
    has_explicit_if = any(tok in ("-i", "--interface") for tok in norm_argv)
    filter_if = args.interface if (has_explicit_if and args.interface not in ("*", "all", "auto")) else None
    try:
        page_low = (args.page or "").lower()
        field_low = (args.field or "").strip().lower()
        val_low = (args.value or "").strip().lower()
        if page_low in ("list", "inventory", "scan"):
            inc_all = bool(args.include_all or field_low == "all")
            inv = _cms_collect_transceiver_inventory(
                explicit_platform=args.platform, include_all=inc_all, filter_interface=filter_if
            )
            print(_cms_render_inventory_report(inv, as_json=args.json))
            return 0
        if page_low in ("info", "show") and field_low in ("list", "inventory", "scan"):
            inc_all = bool(args.include_all or val_low == "all")
            inv = _cms_collect_transceiver_inventory(
                explicit_platform=args.platform, include_all=inc_all, filter_interface=filter_if
            )
            print(_cms_render_inventory_report(inv, as_json=args.json))
            return 0

        schema = _cms_load_schema(args.schema)
        if not args.page or page_low in ("info", "show"):
            print(_cms_build_info_report(
                schema,
                page_token=args.field,
                target_token=args.value.strip() if args.value else None,
                decode_raw=args.extra.strip() if args.extra else None,
                interface=args.interface,
                bank=args.bank,
                control_set=args.control_set,
                explicit_bus=args.bus,
                as_json=args.json,
                explicit_platform=args.platform,
                cmis_rev=args.cmis_rev,
                live_read=(not args.dry_run and eff_cli_mode != "echo"),
            ))
            return 0
        if page_low in ("list-pages", "pages"):
            print(_cms_build_info_report(
                schema, page_token="pages", interface=args.interface, explicit_bus=args.bus,
                as_json=args.json, explicit_platform=args.platform, cmis_rev=args.cmis_rev,
            ))
            return 0
        if not args.field or args.field.lower() in ("list", "fields", "info"):
            print(_cms_build_info_report(
                schema, page_token=args.page, target_token="list", interface=args.interface,
                bank=args.bank, control_set=args.control_set, explicit_bus=args.bus, as_json=args.json,
                explicit_platform=args.platform, cmis_rev=args.cmis_rev,
            ))
            return 0
        if args.value and args.value.strip().lower() in ("info", "values", "enums", "choices", "help", "decode"):
            print(_cms_build_info_report(
                schema, page_token=args.page, target_token=args.field,
                decode_raw=args.extra.strip() if args.extra else None, interface=args.interface,
                bank=args.bank, control_set=args.control_set, explicit_bus=args.bus, as_json=args.json,
                explicit_platform=args.platform, cmis_rev=args.cmis_rev,
                live_read=(not args.dry_run and eff_cli_mode != "echo"),
            ))
            return 0

        plan = _cms_build_plan(
            schema, args.page, args.field, raw_value=args.value, interface=args.interface,
            bank=args.bank, control_set=args.control_set, apply_mode=args.apply_mode,
            explicit_bus=args.bus, precheck=not args.minimal, explicit_platform=args.platform,
            cmis_rev=args.cmis_rev,
        )
        _cms_execute_plan(plan, mode=eff_cli_mode, schema=schema)
        if not args.no_save:
            with _cms_contextlib.suppress(OSError):
                plan["saved_to"] = _cms_save_record(plan)
        print(_cms_json.dumps(plan, indent=2) if args.json else _cms_render_human(plan))
        return 0 if plan["execution"]["all_succeeded"] else 1
    except _CmsError as exc:
        print(f"cmis: error: {exc}", file=_cms_sys.stderr)
        return 2


# Populated by tools/embed_schema.py so cmis.py deploys as one standalone file on SR Linux.
_CMS_EMBEDDED_SCHEMA_B64 = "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"  # __CMS_EMBED_MARKER__


# ---------------------------------------------------------------- sr_cli plugin

try:
    from srlinux.mgmt.cli.tools_plugin import ToolsPlugin as _CmsToolsPlugin
except ImportError:
    _CmsToolsPlugin = None

if _CmsToolsPlugin is not None and globals().get("__name__") != "__main__":
    from srlinux import child_process as _cms_child_process
    from srlinux.mgmt.cli.required_plugin import RequiredPlugin as _CmsRequiredPlugin
    from srlinux.schema.yang_models import YangModels as _CmsYangModels
    from srlinux.syntax import Syntax as _CmsSyntax

    class _CmsCliOutput:
        def __init__(self, output: _CmsAny) -> None:
            self.print = output.print
            self.print_error = output.print_error

    def _cms_extract_context_interface(state: _CmsAny, arguments: _CmsAny = None) -> str | None:
        if arguments is not None and hasattr(arguments, "get"):
            with _cms_contextlib.suppress(Exception):
                if_from_parent = arguments.get("interface", "name")
                if if_from_parent:
                    return str(if_from_parent)
            with _cms_contextlib.suppress(Exception):
                raw_if = arguments.get("interface")
                if raw_if and raw_if != "auto":
                    return str(raw_if)

        for src in (getattr(state, "line_commands", None), getattr(state, "location", None)):
            if src is None:
                continue
            p = str(getattr(src, "path", src))
            m = _cms_re.search(r"interface(?:\[name=([^\]]+)\]|/([^/\s\]]+))", p)
            if m:
                cand = (m.group(1) or m.group(2) or "").strip("'\"")
                if cand and cand != "cmis":
                    return cand
        return None

    def _cms_page_suggestions(_arg: _CmsAny, _state: _CmsAny, _arguments: _CmsAny, *_rest: _CmsAny) -> list[str]:
        try:
            schema = _cms_load_schema()
            out = ["info", "list", "pages"]
            for pk, pm in schema["pages"].items():
                out.append(pk)
                for al in pm.get("aliases", []):
                    if not al.startswith("0x"):
                        out.append(al)
                        break
            return out
        except Exception:
            return [
                "info", "list", "lower", "00h", "01h", "02h", "03h", "04h",
                "10h", "11h", "12h", "13h", "14h", "16h", "2Fh", "9Fh",
            ]

    def _cms_field_suggestions(_arg: _CmsAny, _state: _CmsAny, arguments: _CmsAny, *_rest: _CmsAny) -> list[str]:
        try:
            schema = _cms_load_schema()
            page_tok = None
            if hasattr(arguments, "get"):
                with _cms_contextlib.suppress(Exception):
                    page_tok = arguments.get("page")
            if not page_tok and _rest:
                parts = str(_rest[-1]).strip().split()
                for idx, tok in enumerate(parts):
                    if tok == "cmis" and idx + 1 < len(parts):
                        page_tok = parts[idx + 1]
                        break
            if page_tok and page_tok.lower() in ("list", "inventory", "scan"):
                return ["all"]
            if page_tok and page_tok.lower() in ("info", "show"):
                return ["list", *schema["pages"]]
            if page_tok:
                _, pm = _cms_resolve_page(schema, page_tok)
                return ["info", "list", *sorted({f["name"] for f in pm["fields"]})]
            return ["info", "list"]
        except Exception:
            return ["info", "list"]

    def _cms_value_suggestions(_arg: _CmsAny, _state: _CmsAny, arguments: _CmsAny, *_rest: _CmsAny) -> list[str]:
        try:
            schema = _cms_load_schema()
            page_tok, field_tok = None, None
            if hasattr(arguments, "get"):
                with _cms_contextlib.suppress(Exception):
                    page_tok = arguments.get("page")
                    field_tok = arguments.get("field")
            if (not page_tok or not field_tok) and _rest:
                parts = str(_rest[-1]).strip().split()
                for idx, tok in enumerate(parts):
                    if tok == "cmis":
                        if idx + 1 < len(parts):
                            page_tok = page_tok or parts[idx + 1]
                        if idx + 2 < len(parts):
                            field_tok = field_tok or parts[idx + 2]
                        break
            if page_tok and page_tok.lower() in ("info", "show") and field_tok:
                _, pm = _cms_resolve_page(schema, field_tok)
                return sorted({f["name"] for f in pm["fields"]})
            out = ["info", "read", "values"]
            if page_tok and field_tok and field_tok not in ("list", "fields", "info"):
                _, _, fld = _cms_resolve_target(schema, page_tok, field_tok, is_write=False)
                vt_name = fld.get("value_table")
                vt = schema.get("value_tables", {}).get(vt_name) if vt_name else None
                if vt and fld["access"] in ("RW", "WO"):
                    for k in sorted(vt.get("values", {}), key=int):
                        out.append(vt["values"][k]["name"])
            return out
        except Exception:
            return ["info", "read", "values"]

    def _cms_build_syntax(include_interface_arg: bool = True) -> _CmsSyntax:
        syn = _CmsSyntax(
            "cmis",
            help="Validate or inspect CMIS 5.2 registers and execute transceiver I2C transactions",
        )
        syn.add_unnamed_argument(
            "page", default="info", suggestions=_cms_page_suggestions,
            help="CMIS page (name, 10h, 0x10, 16), 'list', 'info', or 'pages'",
        )
        syn.add_unnamed_argument(
            "field", default="list", suggestions=_cms_field_suggestions,
            help="CMIS field name or byte offset (0xa2, 162, 0xa2[7:4], 0x88-0x89)",
        )
        syn.add_unnamed_argument(
            "value", default="read", suggestions=_cms_value_suggestions,
            help="Named value, physical unit, hex/decimal, 'info', 'values', or 'read'",
        )
        if include_interface_arg:
            syn.add_named_argument(
                "interface", default="auto",
                help="Target interface (e.g. ethernet-1/1; defaults to current CLI context)",
            )
        syn.add_named_argument("bank", default="0", help="Bank number 0..3 for banked pages (default: 0)")
        syn.add_named_argument(
            "set", default="scs0", choices=["scs0", "scs1"],
            help="Staged control set on Page 10h/16h (default: scs0)",
        )
        syn.add_named_argument(
            "apply", default="auto", choices=["auto", "immediate", "dpinit", "none"],
            help="Staged Control Set Apply trigger mode (default: auto)",
        )
        syn.add_named_argument("bus", default="auto", help="Explicit I2C bus number override")
        syn.add_named_argument("platform", default="auto", help="7220 IXR platform SKU override (e.g. '7220 IXR-D5')")
        syn.add_named_argument("cmis-rev", default="auto", help="CMIS revision override (e.g. 4.0, 4.1, 5.2)")
        syn.add_named_argument(
            "mode", default="auto", choices=["auto", "native", "echo", "dry-run", "live"],
            help="Execution mode: auto, native, echo, dry-run, or live",
        )
        syn.add_boolean_argument("dry-run", help="Preview rendered I2C steps via /bin/echo without touching hardware")
        syn.add_boolean_argument("minimal", help="Skip pre-checks and readbacks")
        syn.add_boolean_argument("all", help="Include non-CMIS transceivers in inventory list")
        syn.add_boolean_argument("json", help="Print full plan or info report as JSON")
        return syn

    def _cms_build_info_syntax(include_interface_arg: bool = False) -> _CmsSyntax:
        syn = _CmsSyntax(
            "cmis",
            help="Show CMIS 4.x/5.2 transceiver state, register map, valid enums/units, and live/raw byte decode",
        )
        syn.add_unnamed_argument(
            "page", default="summary", suggestions=_cms_page_suggestions,
            help="Optional CMIS page (10h, 0x10, 16, tunable-laser, 'list', or 'summary')",
        )
        syn.add_unnamed_argument(
            "field", default="all", suggestions=_cms_field_suggestions,
            help="Optional CMIS field name or byte offset (0xa2, 162, 0xa2[7:4])",
        )
        syn.add_unnamed_argument(
            "decode", default="",
            help="Optional raw byte/word (e.g. 0x35) to decode (reads live optic when omitted on hardware)",
        )
        if include_interface_arg:
            syn.add_named_argument("interface", default="auto", help="Target interface (e.g. ethernet-1/1)")
        syn.add_named_argument("bank", default="0", help="Bank number 0..3 (default: 0)")
        syn.add_named_argument("bus", default="auto", help="Explicit I2C bus number override")
        syn.add_named_argument("platform", default="auto", help="7220 IXR platform SKU override")
        syn.add_named_argument("cmis-rev", default="auto", help="CMIS revision override (e.g. 4.0, 4.1, 5.2)")
        syn.add_boolean_argument("dry-run", help="Skip live hardware readback")
        syn.add_boolean_argument("all-optics", help="Include non-CMIS transceivers in inventory list")
        syn.add_boolean_argument("json", help="Format CMIS info as JSON")
        return syn

    def _cms_cli_entry_script() -> str:
        co_fn = _cms_cli_callback.__code__.co_filename
        if co_fn and _cms_os.path.isfile(co_fn):
            return co_fn
        for cand in (
            "/etc/opt/srlinux/cmis/cmis.pyc",
            "/etc/opt/srlinux/cmis/cmis.py",
            str(globals().get("__file__") or ""),
            "/etc/opt/srlinux/cli/plugins/cmis.py",
        ):
            if cand and _cms_os.path.isfile(cand):
                return cand
        return co_fn

    def _cms_cli_callback(state: _CmsAny, output: _CmsAny, arguments: _CmsAny, **_kwargs: _CmsAny) -> _CmsAny:
        ctx_if = _cms_extract_context_interface(state, arguments)
        ifname = ctx_if or "ethernet-1/1"
        page_val = arguments.get("page") or "info"
        field_val = arguments.get("field")
        val_val = arguments.get("value")
        is_list_cmd = str(page_val).lower() in ("list", "inventory", "scan")
        entry_script = _cms_cli_entry_script()
        if str(page_val).lower() == "uninstall":
            u_cmd = [_CMS_PYTHON, "-I", entry_script, "uninstall"]
            for bool_flag in ("dry-run", "json"):
                if arguments.get(bool_flag):
                    u_cmd.append(f"--{bool_flag}")
            return _cms_child_process.run(u_cmd, output=_CmsCliOutput(output))

        cmd = [_CMS_PYTHON, "-I", entry_script, str(page_val)]
        if is_list_cmd:
            if field_val and str(field_val).lower() not in ("list", "inventory", "scan"):
                cmd.append(str(field_val))
        elif field_val and not (
            str(page_val).lower() in ("info", "show", "pages", "list-pages") and field_val == "list"
        ):
            cmd.append(str(field_val))
            if (
                val_val
                and not (str(page_val).lower() in ("info", "show") and val_val == "read")
                and field_val not in ("list", "fields", "info")
            ):
                cmd.append(str(val_val))

        if not is_list_cmd:
            cmd.extend(["--interface", ifname])
        elif ctx_if and ctx_if not in ("auto", "*"):
            cmd.extend(["--interface", ctx_if])
        cmd.extend(["--bank", str(arguments.get("bank") or "0")])
        cmd.extend(["--set", str(arguments.get("set") or "scs0"), "--apply", str(arguments.get("apply") or "auto")])
        cmd.extend(["--mode", str(arguments.get("mode") or "auto")])
        for arg_name in ("bus", "platform", "cmis-rev"):
            arg_val = arguments.get(arg_name)
            if arg_val and arg_val != "auto":
                cmd.extend([f"--{arg_name}", str(arg_val)])
        for bool_flag in ("dry-run", "minimal", "all", "json"):
            if arguments.get(bool_flag):
                cmd.append(f"--{bool_flag}")
        return _cms_child_process.run(cmd, output=_CmsCliOutput(output))

    def _cms_info_cli_callback(state: _CmsAny, output: _CmsAny, arguments: _CmsAny, **_kwargs: _CmsAny) -> _CmsAny:
        if getattr(state, "is_intermediate_command", False):
            return 0
        ctx_if = _cms_extract_context_interface(state, arguments)
        ifname = ctx_if or "ethernet-1/1"
        page_val = arguments.get("page") or "summary"
        field_val = arguments.get("field") or "all"
        dec_val = arguments.get("decode") or ""
        is_list_cmd = str(page_val).lower() in ("list", "inventory", "scan")

        cmd = [_CMS_PYTHON, "-I", _cms_cli_entry_script()]
        if is_list_cmd:
            cmd.append("list")
            if ctx_if and ctx_if not in ("auto", "*"):
                cmd.extend(["--interface", ctx_if])
        else:
            cmd.append("info")
            if page_val and page_val != "summary":
                cmd.append(str(page_val))
                if field_val and field_val != "all":
                    cmd.append(str(field_val))
                    if dec_val:
                        cmd.append(str(dec_val))
            cmd.extend(["--interface", ifname])

        cmd.extend(["--bank", str(arguments.get("bank") or "0")])
        for arg_name in ("bus", "platform", "cmis-rev"):
            arg_val = arguments.get(arg_name)
            if arg_val and arg_val != "auto":
                cmd.extend([f"--{arg_name}", str(arg_val)])
        if arguments.get("all-optics"):
            cmd.append("--all")
        for bool_flag in ("dry-run", "json"):
            if arguments.get(bool_flag):
                cmd.append(f"--{bool_flag}")
        return _cms_child_process.run(cmd, output=_CmsCliOutput(output))

    def _cms_attach_show_interface_cmd(show_mode_obj: _CmsAny) -> bool:
        if show_mode_obj is None:
            return False
        root = getattr(show_mode_obj, "root", None)
        if root is None:
            return False
        show_if = root.get_command_or_none("interface")
        if show_if is None:
            return False
        if show_if.get_command_or_none("cmis") is None:
            show_if.add_command(
                _cms_build_info_syntax(include_interface_arg=False),
                update_location=False,
                yang_models=_CmsYangModels.SrlNokia,
                callback=_cms_info_cli_callback,
            )
        return True

    class Plugin(_CmsToolsPlugin):
        def get_required_plugins(self) -> list[_CmsAny]:
            # Avoid lazy show report 'interface_reports': SR Linux delays plugins that require it.
            return [
                _CmsRequiredPlugin("tools_mode"),
                _CmsRequiredPlugin("show"),
                _CmsRequiredPlugin("info"),
            ]

        def load(self, cli: _CmsAny, **_kwargs: _CmsAny) -> None:
            for mode_name in ("running_mode", "state_mode"):
                mode_obj = getattr(cli, mode_name, None)
                if mode_obj is not None:
                    mode_obj.add_global_command(
                        _cms_build_syntax(include_interface_arg=True),
                        only_at_start_of_line=True,
                        update_location=False,
                        yang_models=_CmsYangModels.SrlNokia,
                        callback=_cms_cli_callback,
                    )
            _cms_attach_show_interface_cmd(getattr(cli, "show_mode", None))

        def on_start(self, state: _CmsAny) -> None:
            if _cms_attach_show_interface_cmd(getattr(state.command_tree, "show_mode", None)):
                return
            ps = getattr(getattr(state, "global_state", None), "plugin_starter", None)
            orig_import = getattr(ps, "import_show_reports", None)
            if ps is not None and callable(orig_import) and not getattr(ps, "_cms_wrapped_show_hook", False):
                def _cms_wrapped_import_show_reports(st: _CmsAny, *_a: _CmsAny, **_kw: _CmsAny) -> _CmsAny:
                    res = orig_import(st, *_a, **_kw)
                    _cms_attach_show_interface_cmd(getattr(st.command_tree, "show_mode", None))
                    return res

                ps.import_show_reports = _cms_wrapped_import_show_reports
                ps._cms_wrapped_show_hook = True

        def on_tools_load(self, state: _CmsAny) -> None:
            iface_cmd = state.command_tree.tools_mode.root.get_command_or_none("interface")
            if not iface_cmd:
                return
            target = iface_cmd.get_command_or_none("transceiver") or iface_cmd
            if target.get_command_or_none("cmis") is None:
                target.add_command(
                    _cms_build_syntax(include_interface_arg=False),
                    update_location=False,
                    yang_models=_CmsYangModels.SrlNokia,
                    callback=_cms_cli_callback,
                )


if globals().get("__name__") == "cmis":
    VERSION = _CMS_VERSION
    CHIP_ADDR = _CMS_CHIP_ADDR
    WORKER_SOCK = _CMS_WORKER_SOCK
    NON_CMIS_SFF8024_IDS = _CMS_NON_CMIS_SFF8024_IDS
    CMIS_SFF8024_IDS = _CMS_CMIS_SFF8024_IDS
    CmisError = _CmsError
    CmisUnsupportedError = _CmsUnsupportedError
    CmisNotPresentError = _CmsNotPresentError
    CmisBusyError = _CmsBusyError
    NativeI2cSession = _CmsNativeI2cSession
    FtraceEvent = _CmsFtraceEvent
    load_schema = _cms_load_schema
    build_plan = _cms_build_plan
    execute_plan = _cms_execute_plan
    build_info_report = _cms_build_info_report
    render_human = _cms_render_human
    parse_textblob = _cms_parse_textblob
    parse_ftrace_i2c_line = _cms_parse_ftrace_i2c_line
    resolve_bus = _cms_resolve_bus
    resolve_bus_ext = _cms_resolve_bus_ext
    reverse_bus_map = _cms_reverse_bus_map
    refresh_plan_bus = _cms_refresh_plan_bus
    resolve_effective_mode = _cms_resolve_effective_mode
    hw_device_exists = _cms_hw_device_exists
    save_record = _cms_save_record
    fields_at_bytes = _cms_fields_at_bytes
    decode_byte_subfields = _cms_decode_byte_subfields
    decode_single_field_int = _cms_decode_single_field_int
    fetch_gnmi_transceivers = _cms_fetch_gnmi_transceivers
    collect_transceiver_inventory = _cms_collect_transceiver_inventory
    render_inventory_report = _cms_render_inventory_report
    normalize_cage_ifname = _cms_normalize_cage_ifname
    uninstall = _cms_uninstall
    __all__ = [
        "VERSION", "CHIP_ADDR", "WORKER_SOCK", "NON_CMIS_SFF8024_IDS", "CMIS_SFF8024_IDS",
        "CmisError", "CmisUnsupportedError", "CmisNotPresentError", "CmisBusyError",
        "NativeI2cSession", "FtraceEvent", "load_schema", "build_plan", "execute_plan",
        "build_info_report", "render_human", "parse_textblob", "parse_ftrace_i2c_line",
        "resolve_bus", "resolve_bus_ext", "reverse_bus_map", "refresh_plan_bus",
        "resolve_effective_mode", "hw_device_exists", "save_record",
        "fields_at_bytes", "decode_byte_subfields", "decode_single_field_int",
        "fetch_gnmi_transceivers", "collect_transceiver_inventory", "render_inventory_report",
        "normalize_cage_ifname", "uninstall",
    ]


if globals().get("__name__") == "__main__":
    _cms_sys.exit(_cms_main(_cms_sys.argv[1:]))
