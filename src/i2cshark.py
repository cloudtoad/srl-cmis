#!/usr/bin/env python3
"""i2cshark.py: Passive Linux I2C/SMBus trace dissector and PCAP exporter for OIF-CMIS 4.x/5.x.

Uses only the Python 3 standard library.

Captures live kernel I2C and SMBus events from an isolated `tracefs` instance
(`/sys/kernel/tracing/instances/i2cshark_<pid>/trace_pipe`) or reads a saved trace file (`-r`).
Tracks per-bus CMIS `(0x7e BankSelect, 0x7f PageSelect)` state, decodes register payloads into
symbolic OIF-CMIS 4.x/5.2 names and values, and exports `.pcap` files (`LINKTYPE_I2C_LINUX`, DLT=209).

Examples:
  i2cshark -i ethernet-1/4
  i2cshark interface ethernet-1/4 count 25
  i2cshark --duration 15 -w /tmp/cmis_capture.pcap
  i2cshark -b 19 --all-addrs
  i2cshark -r saved_trace.txt --platform "7220 IXR-H5-64D"
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import sys
import time
from typing import Any, BinaryIO, TextIO

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import cmis  # noqa: E402

VERSION = "1.0.0"

# libpcap LINKTYPE_I2C_LINUX (DLT 209) constants supported by Wireshark packet-i2c.c.
PCAP_MAGIC_USEC = 0xA1B2C3D4
LINKTYPE_I2C_LINUX = 209
I2C_FLAG_RD = 0x00000001

_FLAGS_RE = re.compile(r"\bf=([0-9A-Fa-f]{1,4})\b")
_CMD_RE = re.compile(r"\bc=([0-9A-Fa-f]{1,4})\b")
_RET_RE = re.compile(r"\b(?:ret|res)=(-?\d+)\b")
_HEX_BRACKET_RE = re.compile(r"\[([0-9A-Fa-f]{2}(?:[- ][0-9A-Fa-f]{2})*)\]")
_SMBUS_PROTO_RE = re.compile(
    r"\b(QUICK|BYTE_DATA|BYTE|WORD_DATA|PROC_CALL|BLOCK_DATA|I2C_BLOCK_BROKEN|BLOCK_PROC_CALL|I2C_BLOCK_DATA)\b"
)


@dataclass(slots=True)
class BusDissectState:
    """Tracked CMIS paging and register-pointer state for one I2C bus."""

    bank: int = 0
    page: int = 0x00
    cmis_rev: tuple[int, int] | None = None
    pending_reg: int | None = None


class PcapI2cWriter:
    """Write standard libpcap files using `LINKTYPE_I2C_LINUX` (`DLT=209`)."""

    def __init__(self, fp: BinaryIO) -> None:
        self._fp = fp
        hdr = struct.pack("<IHHiIII", PCAP_MAGIC_USEC, 2, 4, 0, 0, 65535, LINKTYPE_I2C_LINUX)
        self._fp.write(hdr)
        self._fp.flush()
        self.packet_count = 0

    def write_i2c_frame(
        self,
        ts_sec_float: float,
        bus: int,
        addr_7bit: int,
        is_read: bool,
        data_bytes: list[int],
        flags: int = 0,
    ) -> None:
        eff_flags = int(flags) | (I2C_FLAG_RD if is_read else 0)
        pseudo_hdr = struct.pack(">BBI", int(bus) & 0x7F, 0, eff_flags)
        wire_addr = ((int(addr_7bit) & 0x7F) << 1) | (1 if is_read else 0)
        payload = bytes([wire_addr, *(b & 0xFF for b in data_bytes)])
        frame = pseudo_hdr + payload

        sec = int(ts_sec_float)
        usec = int(round((ts_sec_float - sec) * 1_000_000)) % 1_000_000
        pkt_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
        self._fp.write(pkt_hdr)
        self._fp.write(frame)
        self._fp.flush()
        self.packet_count += 1


def _non_cmis_chip_hint(addr: int) -> str:
    if 0x70 <= addr <= 0x77:
        return f"PCA954x I2C Mux (0x{addr:02x})"
    if 0x51 <= addr <= 0x57:
        return f"EEPROM/ID (0x{addr:02x})"
    if 0x48 <= addr <= 0x4F:
        return f"Temp Sensor TMP75/LM75 (0x{addr:02x})"
    if 0x58 <= addr <= 0x5F:
        return f"PSU PMBus (0x{addr:02x})"
    return f"I2C Slave 0x{addr:02x}"


class CmisBusDissector:
    """Stateful I2C/SMBus -> OIF-CMIS 4.x/5.2 protocol dissector tracking Bank, Page, and RegPtr per bus."""

    def __init__(self, schema: dict[str, Any] | None = None, platform: str | None = None) -> None:
        self.schema = schema or cmis.load_schema()
        self.bus_to_port = cmis.reverse_bus_map(explicit_platform=platform)
        self._state: dict[int, BusDissectState] = {}

    def _bus_ctx(self, bus: int) -> BusDissectState:
        if bus not in self._state:
            self._state[bus] = BusDissectState()
        return self._state[bus]

    def _port_label(self, bus: int) -> str:
        port = self.bus_to_port.get(bus)
        return f"{port} (i2c-{bus})" if port else f"i2c-{bus}"

    def _resolve_cmis_page_meta(self, page_num: int, reg: int) -> tuple[str, dict[str, Any] | None]:
        if reg < 0x80:
            return "lower", self.schema["pages"].get("lower")
        pkey = f"{page_num:02X}h"
        for k, pm in self.schema["pages"].items():
            if k.lower() == pkey.lower():
                return k, pm
        return pkey, None

    def _decode_cmis_span(
        self,
        ctx: BusDissectState,
        reg: int,
        data: list[int],
        is_write: bool,
    ) -> str:
        if not data:
            page_key, _ = self._resolve_cmis_page_meta(ctx.page, reg)
            return f"{page_key}:0x{reg:02x} (address pointer)"

        bank, page_num, rev = ctx.bank, ctx.page, ctx.cmis_rev
        notes: list[str] = []
        for idx, bval in enumerate(data):
            r = (reg + idx) & 0xFF
            if r == 0x01 and reg < 0x80 and not is_write and bval not in (0x00, 0xFF):
                ctx.cmis_rev = ((bval >> 4) & 0x0F, bval & 0x0F)
                rev = ctx.cmis_rev
            elif r == 0x7E:
                ctx.bank = bval & 0x03
                notes.append(f"BankSelect={ctx.bank}")
            elif r == 0x7F:
                ctx.page = bval & 0xFF
                pk_new, pm_new = self._resolve_cmis_page_meta(ctx.page, 0x80)
                title_s = f" ({pm_new['title']})" if pm_new else ""
                notes.append(f"PageSelect->{pk_new}{title_s}")

        if notes and reg in (0x7E, 0x7F) and len(data) <= 2:
            loc = "lower:0x7e..0x7f" if len(data) == 2 else f"lower:0x{reg:02x}"
            return f"{loc} [{', '.join(notes)}]"

        page_key, pmeta = self._resolve_cmis_page_meta(page_num, reg)
        bank_tag = f"[bank={bank}]" if (pmeta and pmeta.get("banked")) else ""
        end_reg = min(0xFF, reg + len(data) - 1)
        loc_prefix = (
            f"{page_key}{bank_tag}:0x{reg:02x}"
            if len(data) == 1
            else f"{page_key}{bank_tag}:0x{reg:02x}..0x{end_reg:02x}"
        )

        if pmeta is None:
            hex_s = " ".join(f"0x{b:02x}" for b in data[:8])
            return f"{loc_prefix} = {hex_s}"

        exact_multi = [f for f in pmeta["fields"] if f["byte_start"] == reg and f["byte_end"] == end_reg]
        if exact_multi and len(data) >= 2:
            fld = exact_multi[0]
            if fld["data_type"] == "ASCII" or "String" in fld["data_type"] or len(data) > 4:
                txt = bytes(b for b in data if 32 <= b <= 126).decode("ascii", errors="ignore").strip()
                return f'{loc_prefix} {fld["name"]} = "{txt}"'
            word = int.from_bytes(bytes(b & 0xFF for b in data), "big")
            return f"{loc_prefix} {fld['name']} = {cmis.decode_single_field_int(self.schema, fld, word, cmis_rev=rev)}"

        if len(data) == 1:
            bval = data[0] & 0xFF
            siblings = cmis.fields_at_bytes(pmeta, reg, reg)
            single_byte_sibs = [sf for sf in siblings if sf["byte_length"] == 1]
            if single_byte_sibs:
                parts = cmis.decode_byte_subfields(
                    self.schema, single_byte_sibs, bval, check_reserved=False, cmis_rev=rev
                )
                if len(parts) == 1 and parts[0]["bits"] == "7..0":
                    return f"{loc_prefix} {parts[0]['field']} = {parts[0]['decoded']}"
                summary = "; ".join(f"{p['field']}[{p['bits']}]={p['decoded']}" for p in parts)
                return f"{loc_prefix} (0x{bval:02x}) -> {summary}"
            if siblings:
                names = ", ".join(sorted({sf["name"] for sf in siblings}))
                return f"{loc_prefix} ({names}) = 0x{bval:02x}"
            return f"{loc_prefix} = 0x{bval:02x}"

        covered = cmis.fields_at_bytes(pmeta, reg, end_reg)
        if covered:
            seen_names = list(dict.fromkeys(f["name"] for f in covered))
            fld_summary = (
                f"{seen_names[0]} .. {seen_names[-1]} ({len(seen_names)} fields)"
                if len(seen_names) > 4
                else ", ".join(seen_names)
            )
            ascii_cand = bytes(b for b in data if 32 <= b <= 126).decode("ascii", errors="ignore").strip()
            if len(ascii_cand) >= max(4, len(data) // 2) and all(32 <= b <= 126 or b == 0 for b in data):
                return f'{loc_prefix} [{fld_summary}] = "{ascii_cand}"'
            hex_preview = " ".join(f"{b:02x}" for b in data[:8]) + (" ..." if len(data) > 8 else "")
            return f"{loc_prefix} [{fld_summary}] = [{hex_preview}]"

        hex_preview = " ".join(f"{b:02x}" for b in data[:8]) + (" ..." if len(data) > 8 else "")
        return f"{loc_prefix} = [{hex_preview}]"

    def _extract_wire_transfer(
        self,
        ctx: BusDissectState,
        ev: str,
        addr: int,
        flags: int,
        cmd_reg: int | None,
        raw_bytes: list[int],
        body: str,
        ts: float,
        bus: int,
        pcap_writer: PcapI2cWriter | None,
    ) -> tuple[bool, int | None, list[int]] | None:
        is_read = ev in ("i2c_reply", "smbus_reply")
        reg: int | None = None
        data_payload: list[int] = []
        pcap_bytes: list[int] = []

        if ev == "i2c_write":
            pcap_bytes = list(raw_bytes)
            if len(raw_bytes) == 1:
                if 0x70 <= addr <= 0x77:
                    data_payload = list(raw_bytes)
                else:
                    ctx.pending_reg = raw_bytes[0]
                    if pcap_writer is not None:
                        pcap_writer.write_i2c_frame(ts, bus, addr, False, pcap_bytes, flags=flags)
                    return None
            elif len(raw_bytes) >= 2:
                reg, data_payload, ctx.pending_reg = raw_bytes[0], raw_bytes[1:], None
        elif ev == "i2c_reply":
            reg = ctx.pending_reg if ctx.pending_reg is not None else 0x00
            data_payload = list(raw_bytes)
            pcap_bytes = list(raw_bytes)
            ctx.pending_reg = (reg + len(data_payload)) & 0xFF
        elif ev == "smbus_write":
            m_proto = _SMBUS_PROTO_RE.search(body)
            proto = m_proto.group(1) if m_proto else "BYTE_DATA"
            if proto == "BYTE" and cmd_reg is not None and not raw_bytes:
                if 0x70 <= addr <= 0x77:
                    data_payload, pcap_bytes = [cmd_reg], [cmd_reg]
                else:
                    ctx.pending_reg = cmd_reg
                    if pcap_writer is not None:
                        pcap_writer.write_i2c_frame(ts, bus, addr, False, [cmd_reg], flags=flags)
                    return None
            else:
                reg = cmd_reg if cmd_reg is not None else 0x00
                data_payload = list(raw_bytes)
                pcap_bytes = [reg, *data_payload]
        elif ev == "smbus_reply":
            reg = cmd_reg if cmd_reg is not None else (ctx.pending_reg or 0x00)
            data_payload = list(raw_bytes)
            pcap_bytes = list(data_payload)
        else:
            return None

        if pcap_writer is not None:
            pcap_writer.write_i2c_frame(ts, bus, addr, is_read, pcap_bytes, flags=flags)
        return is_read, reg, data_payload

    def dissect_line(
        self,
        line: str,
        bus_filter: int | None = None,
        addr_filter: int | None = None,
        pcap_writer: PcapI2cWriter | None = None,
    ) -> dict[str, Any] | None:
        parsed = cmis.parse_ftrace_i2c_line(line)
        if parsed is None or (bus_filter is not None and parsed.bus != bus_filter):
            return None
        if addr_filter is not None and parsed.addr is not None and parsed.addr != addr_filter:
            return None

        mf = _FLAGS_RE.search(parsed.body)
        flags = int(mf.group(1), 16) if mf else 0
        mc = _CMD_RE.search(parsed.body)
        cmd_reg = int(mc.group(1), 16) if mc else None
        mh = _HEX_BRACKET_RE.search(parsed.body)
        raw_bytes = [int(x, 16) for x in re.split(r"[- ]+", mh.group(1))] if mh else []
        mret = _RET_RE.search(parsed.body)
        ret_code = int(mret.group(1)) if mret else None

        ctx = self._bus_ctx(parsed.bus)
        port_lbl = self._port_label(parsed.bus)

        if parsed.event in ("i2c_result", "smbus_result"):
            if ret_code is not None and ret_code < 0:
                err_name = errno.errorcode.get(-ret_code, "ERR")
                return {
                    "ts": parsed.ts,
                    "comm": parsed.comm,
                    "pid": parsed.pid,
                    "bus": parsed.bus,
                    "interface": self.bus_to_port.get(parsed.bus),
                    "port_label": port_lbl,
                    "addr": f"0x{parsed.addr:02x}" if parsed.addr is not None else None,
                    "op": "ERROR",
                    "raw_bytes": [],
                    "decoded": f"I2C/SMBus transfer failed: ret={ret_code} (-{err_name})",
                }
            return None

        if parsed.event == "smbus_read":
            if cmd_reg is not None:
                ctx.pending_reg = cmd_reg
            return None
        if parsed.event == "i2c_read" or parsed.addr is None:
            return None

        xfer = self._extract_wire_transfer(
            ctx, parsed.event, parsed.addr, flags, cmd_reg, raw_bytes, parsed.body, parsed.ts, parsed.bus, pcap_writer
        )
        if xfer is None:
            return None
        is_read, reg, data_payload = xfer

        if parsed.addr == cmis.CHIP_ADDR and reg is not None:
            decoded = self._decode_cmis_span(ctx, reg, data_payload, is_write=not is_read)
        else:
            hex_s = " ".join(f"0x{b:02x}" for b in data_payload)
            reg_s = f"reg 0x{reg:02x} = " if reg is not None else ""
            decoded = f"{_non_cmis_chip_hint(parsed.addr)}: {reg_s}{hex_s}"

        return {
            "ts": parsed.ts,
            "comm": parsed.comm,
            "pid": parsed.pid,
            "bus": parsed.bus,
            "interface": self.bus_to_port.get(parsed.bus),
            "port_label": port_lbl,
            "addr": f"0x{parsed.addr:02x}",
            "op": "READ" if is_read else "WRITE",
            "reg": f"0x{reg:02x}" if reg is not None else None,
            "bank": ctx.bank,
            "page": f"{ctx.page:02X}h",
            "raw_bytes": [f"0x{b:02x}" for b in data_payload],
            "decoded": decoded,
        }


def format_record_human(rec: dict[str, Any]) -> str:
    actor = f"{rec['comm']}({rec['pid']})"
    addr_s = rec.get("addr") or "-"
    return (
        f"{rec['ts']:13.6f}  {actor:<22}  {rec['port_label']:<22}  "
        f"{addr_s:<4}  {rec['op']:<5}  {rec['decoded']}"
    )


def _write_sys_file(path: str, val: str) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(val + "\n")
        return True
    except OSError:
        return False


def _discover_tracefs_root() -> str | None:
    override = os.environ.get("CMIS_TRACEFS_ROOT", "").strip()
    candidates = [override] if override else ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
    return next((r for r in candidates if r and os.path.isdir(os.path.join(r, "events"))), None)


def _configure_tracefs_instance(inst_dir: str, bus_filter: int | None, addr_filter: int | None) -> bool:
    os.makedirs(inst_dir, exist_ok=True)
    _write_sys_file(os.path.join(inst_dir, "buffer_size_kb"), "256")
    enabled_any = False
    for subsys, events in (
        ("i2c", ("i2c_write", "i2c_read", "i2c_reply", "i2c_result")),
        ("smbus", ("smbus_write", "smbus_read", "smbus_reply", "smbus_result")),
    ):
        for ev in events:
            ev_dir = os.path.join(inst_dir, "events", subsys, ev)
            if not os.path.isdir(ev_dir):
                continue
            flt_parts = []
            if bus_filter is not None:
                flt_parts.append(f"adapter_nr == {bus_filter}")
            if addr_filter is not None and not (subsys == "i2c" and ev == "i2c_result"):
                flt_parts.append(f"addr == 0x{addr_filter:02x}")
            if flt_parts:
                _write_sys_file(os.path.join(ev_dir, "filter"), " && ".join(flt_parts))
            if _write_sys_file(os.path.join(ev_dir, "enable"), "1"):
                enabled_any = True
    return enabled_any


def _cleanup_tracefs_instance(inst_dir: str, fd: int) -> None:
    if fd >= 0:
        with contextlib.suppress(OSError):
            os.close(fd)
    _write_sys_file(os.path.join(inst_dir, "tracing_on"), "0")
    for subsys in ("i2c", "smbus"):
        _write_sys_file(os.path.join(inst_dir, "events", subsys, "enable"), "0")
    with contextlib.suppress(OSError):
        os.rmdir(inst_dir)


def _normalize_shark_argv(argv: list[str]) -> list[str]:
    """Allow both UNIX flags (`-i ethernet-1/4 -c 20`) and `sr_cli` keywords (`interface ethernet-1/4 count 20`)."""
    kw_map = {
        "interface": "--interface", "bus": "--bus", "addr": "--addr", "platform": "--platform",
        "count": "--count", "duration": "--duration", "pcap": "--write-pcap",
        "write-pcap": "--write-pcap", "read-trace": "--read-trace",
    }
    bool_map = {"all-addrs": "--all-addrs", "json": "--json"}
    out: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        low = tok.lower()
        if low in kw_map and i + 1 < len(argv):
            out.extend([kw_map[low], argv[i + 1]])
            i += 2
        elif low in bool_map:
            out.append(bool_map[low])
            i += 1
        elif "=" in tok and not tok.startswith("-"):
            k, v = tok.split("=", 1)
            out.extend([kw_map[k.lower()], v] if k.lower() in kw_map else [tok])
            i += 1
        else:
            out.append(tok)
            i += 1
    return out


def replay_stream(
    stream: TextIO,
    dissector: CmisBusDissector,
    bus_filter: int | None = None,
    addr_filter: int | None = 0x50,
    max_count: int = 0,
    as_json: bool = False,
    pcap_writer: PcapI2cWriter | None = None,
    out_stream: TextIO | None = None,
) -> int:
    out = sys.stdout if out_stream is None else out_stream
    emitted = 0
    for line in stream:
        rec = dissector.dissect_line(line, bus_filter=bus_filter, addr_filter=addr_filter, pcap_writer=pcap_writer)
        if rec is None:
            continue
        print(json.dumps(rec) if as_json else format_record_human(rec), file=out, flush=True)
        emitted += 1
        if 0 < max_count <= emitted:
            break
    return emitted


def run_live_capture(
    dissector: CmisBusDissector,
    bus_filter: int | None,
    addr_filter: int | None,
    max_count: int,
    duration_sec: float,
    as_json: bool,
    pcap_writer: PcapI2cWriter | None,
) -> int:
    root = _discover_tracefs_root()
    if not root:
        print(
            "i2cshark: error: Linux tracefs not mounted at /sys/kernel/tracing "
            "(run as root on the switch, or use -r <trace_file> for offline dissection)",
            file=sys.stderr,
        )
        return 2

    inst_dir = os.path.join(root, "instances", f"i2cshark_{os.getpid()}")
    stop_evt_flag = [False]

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_evt_flag[0] = True

    old_int = signal.signal(signal.SIGINT, _on_sig)
    old_term = signal.signal(signal.SIGTERM, _on_sig)
    fd = -1
    emitted = 0
    try:
        if not _configure_tracefs_instance(inst_dir, bus_filter, addr_filter):
            print(
                f"i2cshark: error: kernel i2c/smbus tracepoints not found under {inst_dir}/events/{{i2c,smbus}}",
                file=sys.stderr,
            )
            return 2

        _write_sys_file(os.path.join(inst_dir, "tracing_on"), "1")
        fd = os.open(os.path.join(inst_dir, "trace_pipe"), os.O_RDONLY | os.O_NONBLOCK)
        poller = select.poll()
        poller.register(fd, select.POLLIN)

        if not as_json:
            tgt = f"bus={bus_filter}" if bus_filter is not None else "all-buses"
            adr = f"0x{addr_filter:02x}" if addr_filter is not None else "all-addrs"
            print(
                f"i2cshark {VERSION}: capturing on {tgt}, addr={adr} via {inst_dir} (Ctrl-C to stop)...",
                file=sys.stderr,
            )
            hdr = f"{'TIMESTAMP':>13}  {'PROCESS(PID)':<22}  {'PORT/BUS':<22}  {'ADDR':<4}  {'OP':<5}  CMIS DISSECTION"
            print(hdr, flush=True)
            print("-" * 108, flush=True)

        start_t = time.monotonic()
        buf = b""
        while not stop_evt_flag[0]:
            if duration_sec > 0.0 and (time.monotonic() - start_t) >= duration_sec:
                break
            if not poller.poll(200):
                continue
            try:
                chunk = os.read(fd, 32768)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                rec = dissector.dissect_line(
                    raw_line.decode("utf-8", errors="ignore"),
                    bus_filter=bus_filter, addr_filter=addr_filter, pcap_writer=pcap_writer,
                )
                if rec is None:
                    continue
                print(json.dumps(rec) if as_json else format_record_human(rec), flush=True)
                emitted += 1
                if 0 < max_count <= emitted:
                    stop_evt_flag[0] = True
                    break
        return 0
    except PermissionError:
        print("i2cshark: error: permission denied accessing kernel tracefs (run with sudo/root)", file=sys.stderr)
        return 2
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
        _cleanup_tracefs_instance(inst_dir, fd)


def main(argv: list[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(
        prog="i2cshark",
        description="Live Linux I2C/SMBus capture, stateful OIF-CMIS 4.x/5.2 dissector, and Wireshark PCAP exporter.",
    )
    ap.add_argument("-i", "--interface", default=None, help="Filter to SR Linux interface (e.g. ethernet-1/4)")
    ap.add_argument("-b", "--bus", type=int, default=None, help="Filter to Linux I2C bus number (e.g. 19)")
    ap.add_argument("-a", "--addr", default="0x50", help="Filter to 7-bit I2C chip address (default: 0x50)")
    ap.add_argument("--all-addrs", action="store_true", help="Capture all I2C addresses (muxes, sensors, EEPROMs)")
    ap.add_argument("--platform", default=None, help="7220 IXR platform SKU override (e.g. '7220 IXR-H5-64D')")
    ap.add_argument("-c", "--count", type=int, default=0, help="Stop after N decoded transactions (0 = unlimited)")
    ap.add_argument("-d", "--duration", type=float, default=0.0, help="Stop after N seconds (0 = until Ctrl-C)")
    ap.add_argument("-w", "--write-pcap", default=None, help="Write Wireshark PCAP file (LINKTYPE_I2C_LINUX, DLT=209)")
    ap.add_argument("-r", "--read-trace", default=None, help="Replay and dissect saved trace file ('-' for stdin)")
    ap.add_argument("--json", action="store_true", help="Output dissected frames as newline-delimited JSON")
    ap.add_argument("-V", "--version", action="version", version=f"i2cshark.py {VERSION}")

    args = ap.parse_args(_normalize_shark_argv(raw_args))

    try:
        bus_filter = args.bus
        if args.interface and bus_filter is None:
            bus_filter, _src = cmis.resolve_bus(args.interface, explicit_platform=args.platform)

        addr_filter: int | None = None if args.all_addrs else int(args.addr, 0)
        dissector = CmisBusDissector(platform=args.platform)

        with contextlib.ExitStack() as stack:
            pcap_writer = PcapI2cWriter(stack.enter_context(open(args.write_pcap, "wb"))) if args.write_pcap else None
            if args.read_trace:
                if not args.json:
                    hdr = (
                        f"{'TIMESTAMP':>13}  {'PROCESS(PID)':<22}  {'PORT/BUS':<22}  "
                        f"{'ADDR':<4}  {'OP':<5}  CMIS DISSECTION"
                    )
                    print(hdr)
                    print("-" * 108)
                stream = (
                    sys.stdin
                    if args.read_trace == "-"
                    else stack.enter_context(open(args.read_trace, encoding="utf-8"))
                )
                replay_stream(
                    stream, dissector, bus_filter=bus_filter, addr_filter=addr_filter,
                    max_count=args.count, as_json=args.json, pcap_writer=pcap_writer,
                )
                return 0

            return run_live_capture(
                dissector=dissector, bus_filter=bus_filter, addr_filter=addr_filter,
                max_count=args.count, duration_sec=args.duration, as_json=args.json, pcap_writer=pcap_writer,
            )
    except cmis.CmisError as exc:
        print(f"i2cshark: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
