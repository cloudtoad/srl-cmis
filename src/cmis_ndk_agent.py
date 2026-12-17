#!/usr/bin/env python3
"""SR Linux NDK agent, serialized I2C worker queue, Unix socket server, and hot-swap manager.

Functions:
  1. Run one dedicated worker thread (`CmisWorkerEngine`) to execute I2C transactions sequentially.
  2. Expose a Unix domain socket (`/var/run/srlinux/cmis.sock`, mode 0666) with server-side validation.
  3. Subscribe to SR Linux NDK config notifications and apply committed `/interface <port> cmis` entries.
  4. Re-apply committed configuration on transceiver insertion, firmware completion, and module reset recovery.
"""

from __future__ import annotations

from collections import deque
import contextlib
from dataclasses import asdict, dataclass
import errno
import glob
import json
import logging
import os
from pathlib import Path
import queue
import re
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Iterator

def _import_sdk_protos(extra_dirs: list[str] | None = None) -> Any:
    """Import SR Linux `sdk_protos`, searching versioned dist-packages directories when needed."""
    mod: Any = None
    try:
        import sdk_protos as _sdk_protos

        mod = _sdk_protos
    except ImportError:
        candidates = [
            *(extra_dirs or []),
            *sorted(glob.glob("/opt/srlinux/python/virtual-env/lib/python*/site-packages")),
            *sorted(glob.glob("/opt/srlinux/python/virtual-env/lib/python*/dist-packages")),
            *sorted(glob.glob("/usr/lib/python3*/dist-packages")),
            *sorted(glob.glob("/usr/lib/python3*/site-packages")),
            "/opt/srlinux/usr/lib/python",
            "/usr/lib/python3/dist-packages",
        ]
        for cand in candidates:
            if cand and os.path.isdir(cand) and cand not in sys.path:
                sys.path.append(cand)
        try:
            import sdk_protos as _sdk_protos

            mod = _sdk_protos
        except ImportError:
            return None

    proto_file = getattr(mod, "__file__", None)
    if proto_file:
        proto_dir = str(Path(proto_file).resolve().parent)
        if proto_dir not in sys.path:
            sys.path.insert(0, proto_dir)
    return mod


sdk_protos = _import_sdk_protos()

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import cmis  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [cmis_ndk_agent] %(levelname)s %(message)s",
)
LOG = logging.getLogger("cmis_ndk_agent")

NDK_SOCKET = os.environ.get("CMIS_NDK_ENDPOINT", "unix:///opt/srlinux/var/run/sr_sdk_service_manager:50053")
NDK_TCP_FALLBACK = "localhost:50053"
APP_NAME = "cmis_agent"
EXEC_MODE = os.environ.get("CMIS_EXEC_MODE", "auto")
WORKER_SOCK = os.environ.get("CMIS_WORKER_SOCK", cmis.WORKER_SOCK)
HOTSWAP_POLL_SEC = float(os.environ.get("CMIS_HOTSWAP_POLL_SEC", "2.0"))
DDM_POLL_PERIOD_SEC = float(os.environ.get("CMIS_DDM_PERIOD_SEC", "60.0"))
DDM_GUARD_HALF_WINDOW_SEC = float(os.environ.get("CMIS_DDM_GUARD_SEC", "2.0"))
DDM_INFLIGHT_SETTLE_SEC = float(os.environ.get("CMIS_INFLIGHT_SETTLE_SEC", "0.10"))
DDM_MAX_ANCHOR_AGE_SEC = float(os.environ.get("CMIS_DDM_MAX_AGE_SEC", "600.0"))
GNMI_ENDPOINT_OVERRIDE = os.environ.get("CMIS_GNMI_ENDPOINT", "").strip()
TRACEFS_ROOT_OVERRIDE = os.environ.get("CMIS_TRACEFS_ROOT", "").strip()


@dataclass(frozen=True, slots=True)
class OpticIdentity:
    """Snapshot identifying the transceiver installed in a port cage."""

    mod_id: int
    rev_byte: int
    flat_bit: int
    vendor_sn: str = ""
    simulated: bool = False


SIMULATED_OPTIC = OpticIdentity(0, 0, 0, simulated=True)


@dataclass(slots=True)
class ActiveEntryRecord:
    """Tracked CMIS interface configuration entry and last evaluated state."""

    js_key: str
    bus: int | None
    state: dict[str, Any]


def parse_ftrace_i2c_line(line: str) -> dict[str, Any] | None:
    """Parse one Linux tracefs `i2c_*` or `smbus_*` line into a metadata dict."""
    ev = cmis.parse_ftrace_i2c_line(line)
    return asdict(ev) if ev is not None else None


def _extract_keys(js_path_with_keys: str, keys: list[str]) -> tuple[str | None, str | None]:
    ifname = None
    entry = None
    m_if = re.search(r'interface\{\.name==["\']?([^"\'}]+)["\']?\}', js_path_with_keys)
    if m_if:
        ifname = m_if.group(1)
    m_en = re.search(r'cmis\{\.entry=="([^"]+)"\}', js_path_with_keys)
    if m_en:
        entry = m_en.group(1)
    if len(keys) >= 2:
        ifname = ifname or keys[0].strip('"')
        entry = entry or keys[1].strip('"')
    return ifname, entry


def _format_plan_target(plan: dict[str, Any]) -> tuple[str, str, str]:
    f = plan["field"]
    if f["byte_end"] != f["byte_start"]:
        loc = (
            f"{plan['page']}:{f['byte_start']}-{f['byte_end']} "
            f"(0x{f['byte_start']:02x}-0x{f['byte_end']:02x}) bits {f['bit_hi']}..{f['bit_lo']}"
        )
    else:
        loc = f"{plan['page']}:{f['byte_start']} (0x{f['byte_start']:02x}) bits {f['bit_hi']}..{f['bit_lo']}"
    cs_tag = f" [{f['control_set']}]" if f.get("control_set") else ""
    if f.get("subfields"):
        sf_list = ", ".join(f"{sf['name']}[{sf['bit_hi']}:{sf['bit_lo']}]" for sf in f["subfields"])
        target_desc = f"{f['name']}{cs_tag} ({sf_list})"
    else:
        target_desc = f"{f['name']}{cs_tag}"
    page_desc = f"{plan['page']} - {plan['page_title']}"
    return page_desc, target_desc, loc


def _format_optic_identity(ident: OpticIdentity | None) -> str:
    if ident is None:
        return "not-present"
    if ident.simulated:
        return "simulated"
    rev_s = f"{(ident.rev_byte >> 4) & 0x0F}.{ident.rev_byte & 0x0F}"
    mem_s = "flat" if ident.flat_bit else "paged"
    sn_s = f", sn={ident.vendor_sn}" if ident.vendor_sn else ""
    return f"id=0x{ident.mod_id:02x}, rev={rev_s}, {mem_s}{sn_s}"


class DdmPhaseTracker:
    """Track active `sr_device_mgr` I2C transfers and periodic 30 s / 60 s poll phases per port."""

    def __init__(
        self,
        period_sec: float = DDM_POLL_PERIOD_SEC,
        guard_half_window_sec: float = DDM_GUARD_HALF_WINDOW_SEC,
        inflight_settle_sec: float = DDM_INFLIGHT_SETTLE_SEC,
        max_anchor_age_sec: float = DDM_MAX_ANCHOR_AGE_SEC,
        burst_coalesce_sec: float = 2.0,
    ) -> None:
        self.period_sec = float(period_sec)
        self.guard_sec = max(0.0, float(guard_half_window_sec))
        self.inflight_settle_sec = max(0.0, float(inflight_settle_sec))
        self.max_anchor_age_sec = float(max_anchor_age_sec)
        self.burst_coalesce_sec = float(burst_coalesce_sec)
        self._lock = threading.Lock()
        self._port_anchors: dict[str, float] = {}
        self._port_periods: dict[str, float] = {}
        self._port_inflight: dict[str, float] = {}
        self._bus_inflight: dict[int, float] = {}
        self._global_anchor: float | None = None
        self.connected_endpoint: str | None = None
        self.tracefs_instance_dir: str | None = None
        self.observed_ticks = 0
        self.inflight_events = 0
        self.guard_waits = 0
        self._watcher_thread: threading.Thread | None = None
        self._tracefs_thread: threading.Thread | None = None

    @staticmethod
    def _norm_port(ifname: str | None) -> str:
        if not ifname:
            return ""
        s = str(ifname).strip()
        m = re.match(r"^ethernet-(\d+)/(?:m\d+/)?(\d+)(?:/\d+)?$", s)
        return f"ethernet-{int(m.group(1))}/{int(m.group(2))}" if m else s

    def record_bus_inflight(
        self,
        bus: int | None = None,
        ifname: str | None = None,
        mono_now: float | None = None,
    ) -> None:
        """Record an active external I2C transfer and update the periodic poll phase anchor."""
        now_m = time.monotonic() if mono_now is None else float(mono_now)
        key = self._norm_port(ifname)
        if not key and bus is not None:
            key = cmis.reverse_bus_map().get(int(bus), f"bus-{int(bus)}")
        with self._lock:
            self.inflight_events += 1
            if bus is not None:
                self._bus_inflight[int(bus)] = now_m
            if key:
                self._port_inflight[key] = now_m
        self.record_ddm_tick(key or ifname, tick_mono=now_m)

    def record_ddm_tick(self, ifname: str | None, tick_mono: float | None = None) -> None:
        now_m = time.monotonic() if tick_mono is None else float(tick_mono)
        key = self._norm_port(ifname)
        with self._lock:
            if key:
                prev = self._port_anchors.get(key)
                if prev is not None and 0.0 <= (now_m - prev) < self.burst_coalesce_sec:
                    return
                if prev is not None:
                    delta = now_m - prev
                    # Detect 30.0 s DCO GetTunableStats vs 60.0 s DdmPoller interval.
                    if 24.0 <= delta <= 36.0:
                        self._port_periods[key] = 30.0
                    elif 52.0 <= delta <= 68.0:
                        self._port_periods[key] = 60.0
                self._port_anchors[key] = now_m
            if self._global_anchor is None or (now_m - self._global_anchor) >= self.burst_coalesce_sec:
                self._global_anchor = now_m
            self.observed_ticks += 1

    def _get_anchor_unlocked(self, key: str, now_m: float) -> tuple[float | None, float]:
        per = self._port_periods.get(key, self.period_sec)
        anc = self._port_anchors.get(key)
        if anc is not None and 0.0 <= (now_m - anc) <= self.max_anchor_age_sec:
            return anc, per
        if self._global_anchor is not None and 0.0 <= (now_m - self._global_anchor) <= self.max_anchor_age_sec:
            return self._global_anchor, per
        return None, per

    def is_poll_occurring(
        self,
        ifname: str | None = None,
        bus: int | None = None,
        now_mono: float | None = None,
    ) -> bool:
        """Return True if an external I2C transfer occurred within `inflight_settle_sec`."""
        if self.inflight_settle_sec <= 0.0:
            return False
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        key = self._norm_port(ifname)
        with self._lock:
            ts_list: list[float] = []
            if bus is not None and int(bus) in self._bus_inflight:
                ts_list.append(self._bus_inflight[int(bus)])
            if key and key in self._port_inflight:
                ts_list.append(self._port_inflight[key])
            if not ts_list:
                return False
            return 0.0 <= (now_m - max(ts_list)) < self.inflight_settle_sec

    def has_anchor(self, ifname: str | None = None, now_mono: float | None = None) -> bool:
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        key = self._norm_port(ifname)
        with self._lock:
            anc, _ = self._get_anchor_unlocked(key, now_m)
            return anc is not None

    def get_effective_period(self, ifname: str | None) -> float:
        key = self._norm_port(ifname)
        with self._lock:
            return self._port_periods.get(key, self.period_sec)

    def compute_wait_seconds(
        self,
        ifname: str | None,
        now_mono: float | None = None,
        bus: int | None = None,
    ) -> float:
        """Return wait duration for live bus quiet and periodic `+/- guard_sec` avoidance."""
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        key = self._norm_port(ifname)
        inflight_wait = 0.0
        periodic_wait = 0.0

        with self._lock:
            if self.inflight_settle_sec > 0.0:
                ts_candidates: list[float] = []
                if bus is not None and int(bus) in self._bus_inflight:
                    ts_candidates.append(self._bus_inflight[int(bus)])
                if key and key in self._port_inflight:
                    ts_candidates.append(self._port_inflight[key])
                if ts_candidates:
                    age = now_m - max(ts_candidates)
                    if 0.0 <= age < self.inflight_settle_sec:
                        inflight_wait = self.inflight_settle_sec - age
            anc, eff_period = self._get_anchor_unlocked(key, now_m)

        if self.guard_sec > 0.0 and eff_period > (2.0 * self.guard_sec) and anc is not None and now_m >= anc:
            phase = (now_m - anc) % eff_period
            if phase >= eff_period - self.guard_sec:
                periodic_wait = (eff_period - phase) + self.guard_sec
            elif phase < self.guard_sec:
                periodic_wait = self.guard_sec - phase

        return max(inflight_wait, periodic_wait)

    def wait_for_quiet_window(
        self,
        ifname: str | None,
        stop_evt: threading.Event | None = None,
        bus: int | None = None,
    ) -> float:
        """Pause until active transfers settle and the periodic poll guard window clears."""
        initial_wait = self.compute_wait_seconds(ifname, bus=bus)
        if initial_wait <= 0.0:
            return 0.0

        start_m = time.monotonic()
        max_wait = max(self.inflight_settle_sec, 2.0 * self.guard_sec) + 0.5
        deadline = start_m + max_wait
        eff_per = self.get_effective_period(ifname)
        LOG.info(
            "DdmPhaseTracker holding %s for ~%.2fs (live-inflight=%s, +/-%.1fs of %.0fs poll cycle)",
            ifname or (f"bus-{bus}" if bus is not None else "bus"),
            min(initial_wait, max_wait),
            self.is_poll_occurring(ifname, bus=bus),
            self.guard_sec,
            eff_per,
        )

        while True:
            now_m = time.monotonic()
            rem_cap = deadline - now_m
            rem_guard = self.compute_wait_seconds(ifname, now_mono=now_m, bus=bus)
            if rem_cap <= 0.0 or rem_guard <= 0.0:
                break
            step = min(rem_guard, rem_cap, 0.05)
            if stop_evt is not None:
                if stop_evt.wait(timeout=step):
                    break
            else:
                time.sleep(step)

        waited = max(0.0, time.monotonic() - start_m)
        if waited > 0.0:
            with self._lock:
                self.guard_waits += 1
        return waited

    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "default_period_sec": self.period_sec,
                "learned_port_periods": dict(self._port_periods),
                "guard_half_window_sec": self.guard_sec,
                "total_window_sec": self.guard_sec * 2.0,
                "inflight_settle_sec": self.inflight_settle_sec,
                "tracefs_instance": self.tracefs_instance_dir,
                "connected_gnmi_endpoint": self.connected_endpoint,
                "tracked_ports": len(self._port_anchors),
                "observed_ticks": self.observed_ticks,
                "inflight_events": self.inflight_events,
                "guard_waits": self.guard_waits,
            }

    @staticmethod
    def _discover_tracefs_root() -> str | None:
        env_ov = os.environ.get("CMIS_TRACEFS_ROOT", "").strip() or TRACEFS_ROOT_OVERRIDE
        candidates = [env_ov] if env_ov else ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        return next((root for root in candidates if root and os.path.isdir(os.path.join(root, "events"))), None)

    def ingest_ftrace_line(self, line: str, self_pid: int | None = None, mono_now: float | None = None) -> bool:
        """Process one tracefs `i2c`/`smbus` line and return True if external `0x50` activity ran."""
        parsed = cmis.parse_ftrace_i2c_line(line)
        if not parsed:
            return False
        my_pid = os.getpid() if self_pid is None else self_pid
        if parsed.pid == my_pid:
            return False
        if parsed.addr == cmis.CHIP_ADDR:
            ifname = cmis.reverse_bus_map().get(parsed.bus)
            self.record_bus_inflight(bus=parsed.bus, ifname=ifname, mono_now=mono_now)
            return True
        return False

    def start_tracefs_watcher(self, stop_evt: threading.Event, instance_name: str = "cmis_agent") -> bool:
        root = self._discover_tracefs_root()
        if not root:
            return False
        if self._tracefs_thread is not None and self._tracefs_thread.is_alive():
            return True

        inst_dir = os.path.join(root, "instances", instance_name)
        try:
            os.makedirs(inst_dir, exist_ok=True)
            self._write_sys_file(os.path.join(inst_dir, "buffer_size_kb"), "64")
            enabled_any = False
            ev_pairs = (
                ("i2c", "i2c_write"),
                ("i2c", "i2c_read"),
                ("smbus", "smbus_write"),
                ("smbus", "smbus_read"),
            )
            for subsys, ev in ev_pairs:
                ev_dir = os.path.join(inst_dir, "events", subsys, ev)
                if os.path.isdir(ev_dir):
                    self._write_sys_file(os.path.join(ev_dir, "filter"), f"addr == 0x{cmis.CHIP_ADDR:02x}")
                    if self._write_sys_file(os.path.join(ev_dir, "enable"), "1"):
                        enabled_any = True
            if not enabled_any:
                self._cleanup_tracefs_instance(inst_dir)
                return False
            self._write_sys_file(os.path.join(inst_dir, "tracing_on"), "1")
            if not os.path.exists(os.path.join(inst_dir, "trace_pipe")):
                self._cleanup_tracefs_instance(inst_dir)
                return False
        except OSError:
            self._cleanup_tracefs_instance(inst_dir)
            return False

        self.tracefs_instance_dir = inst_dir
        self._tracefs_thread = threading.Thread(
            target=self._tracefs_watch_loop, args=(inst_dir, stop_evt), name="cmis-tracefs-watcher", daemon=True
        )
        self._tracefs_thread.start()
        LOG.info("DdmPhaseTracker attached to isolated kernel tracefs %s (filter: addr==0x50)", inst_dir)
        return True

    @staticmethod
    def _write_sys_file(path: str, val: str) -> bool:
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(val + "\n")
            return True
        except OSError:
            return False

    def _cleanup_tracefs_instance(self, inst_dir: str) -> None:
        self._write_sys_file(os.path.join(inst_dir, "tracing_on"), "0")
        for subsys in ("i2c", "smbus"):
            self._write_sys_file(os.path.join(inst_dir, "events", subsys, "enable"), "0")
        with contextlib.suppress(OSError):
            os.rmdir(inst_dir)
        if self.tracefs_instance_dir == inst_dir:
            self.tracefs_instance_dir = None

    def stop(self) -> None:
        if self._tracefs_thread is not None and self._tracefs_thread.is_alive():
            self._tracefs_thread.join(timeout=1.0)
        if self.tracefs_instance_dir:
            self._cleanup_tracefs_instance(self.tracefs_instance_dir)

    def _tracefs_watch_loop(self, inst_dir: str, stop_evt: threading.Event) -> None:
        import select

        pipe_path = os.path.join(inst_dir, "trace_pipe")
        fd = -1
        buf = b""
        try:
            fd = os.open(pipe_path, os.O_RDONLY | os.O_NONBLOCK)
            poller = select.poll()
            poller.register(fd, select.POLLIN)
            while not stop_evt.is_set():
                if not poller.poll(250):
                    continue
                try:
                    chunk = os.read(fd, 16384)
                except BlockingIOError:
                    continue
                except OSError:
                    break
                if not chunk:
                    stop_evt.wait(0.05)
                    continue
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    self.ingest_ftrace_line(raw_line.decode("utf-8", errors="ignore"))
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            self._cleanup_tracefs_instance(inst_dir)

    @staticmethod
    def _discover_gnmi_unix_endpoint() -> str | None:
        if GNMI_ENDPOINT_OVERRIDE:
            return GNMI_ENDPOINT_OVERRIDE
        candidates = [
            "/opt/srlinux/var/run/sr_gnmi_server",
            "/opt/srlinux/var/run/sr_grpc_server_unix",
            "/opt/srlinux/var/run/sr_grpc_server",
        ]
        for extra in sorted(glob.glob("/opt/srlinux/var/run/sr_grpc_server*")):
            if extra not in candidates:
                candidates.append(extra)
        return next((f"unix://{sock_file}" for sock_file in candidates if os.path.exists(sock_file)), None)

    @staticmethod
    def _extract_ifname_from_gnmi(prefix: Any, path: Any) -> str | None:
        elems = [*(prefix.elem if prefix is not None else ()), *(path.elem if path is not None else ())]
        for el in elems:
            if el.name.split(":")[-1] == "interface" and el.key.get("name"):
                return str(el.key["name"])
        return None

    @staticmethod
    def _build_gnmi_subscribe_request(gnmi_pb2: Any) -> Any:
        leaf_paths = [
            [("interface", {"name": "*"}), ("transceiver", None), ("temperature", None), ("latest-value", None)],
            [("interface", {"name": "*"}), ("transceiver", None), ("voltage", None), ("latest-value", None)],
            [
                ("interface", {"name": "*"}), ("transceiver", None), ("channel", {"index": "*"}),
                ("input-power", None), ("latest-value", None),
            ],
            [
                ("interface", {"name": "*"}), ("transceiver", None), ("channel", {"index": "*"}),
                ("output-power", None), ("latest-value", None),
            ],
            [
                ("interface", {"name": "*"}), ("transceiver", None), ("channel", {"index": "*"}),
                ("laser-bias-current", None), ("latest-value", None),
            ],
        ]
        subs = [
            gnmi_pb2.Subscription(
                path=gnmi_pb2.Path(elem=[gnmi_pb2.PathElem(name=n, key=(k or {})) for n, k in spec]),
                mode=gnmi_pb2.ON_CHANGE,
            )
            for spec in leaf_paths
        ]
        return gnmi_pb2.SubscribeRequest(
            subscribe=gnmi_pb2.SubscriptionList(mode=gnmi_pb2.SubscriptionList.STREAM, subscription=subs)
        )

    def start_gnmi_watcher(self, stop_evt: threading.Event) -> None:
        if self.guard_sec <= 0.0:
            return
        if self._watcher_thread is not None and self._watcher_thread.is_alive():
            return
        self._watcher_thread = threading.Thread(
            target=self._gnmi_watch_loop, args=(stop_evt,), name="cmis-ddm-phase-watcher", daemon=True
        )
        self._watcher_thread.start()

    def _gnmi_watch_loop(self, stop_evt: threading.Event) -> None:
        try:
            import grpc
            from gnmi import gnmi_pb2, gnmi_pb2_grpc
        except ImportError:
            return

        while not stop_evt.is_set():
            endpoint = self._discover_gnmi_unix_endpoint()
            if not endpoint:
                stop_evt.wait(5.0)
                continue

            channel = grpc.insecure_channel(endpoint)
            stub = gnmi_pb2_grpc.gNMIStub(channel)
            synced = False

            def _req_iter() -> Iterator[Any]:
                yield self._build_gnmi_subscribe_request(gnmi_pb2)
                stop_evt.wait()

            try:
                for resp in stub.Subscribe(_req_iter()):
                    if stop_evt.is_set():
                        break
                    if self.connected_endpoint != endpoint:
                        self.connected_endpoint = endpoint
                        LOG.info(
                            "DdmPhaseTracker subscribed to %s (+/-%.1fs quiet-window guard active)",
                            endpoint,
                            self.guard_sec,
                        )
                    if resp.sync_response:
                        synced = True
                        continue
                    if not resp.HasField("update"):
                        continue
                    notif = resp.update
                    mono_now = time.monotonic()
                    age_s = ((time.time_ns() - notif.timestamp) / 1e9) if notif.timestamp > 0 else 0.0
                    if not synced:
                        if not (0.25 <= age_s <= self.period_sec):
                            continue
                        tick_m = mono_now - age_s
                    else:
                        tick_m = mono_now - max(0.0, min(age_s, 5.0))

                    seen_ports: set[str] = set()
                    for upd in notif.update:
                        ifn = self._extract_ifname_from_gnmi(notif.prefix, upd.path)
                        if ifn and ifn not in seen_ports:
                            seen_ports.add(ifn)
                            self.record_ddm_tick(ifn, tick_mono=tick_m)
            except Exception as exc:  # noqa: BLE001
                if self.connected_endpoint is not None:
                    LOG.debug("DdmPhaseTracker stream on %s reset: %s", endpoint, exc)
                    self.connected_endpoint = None
            finally:
                with contextlib.suppress(Exception):
                    channel.close()
            stop_evt.wait(5.0)


class CmisWorkerEngine:
    """Global FIFO task queue and dedicated I2C worker thread."""

    def __init__(self, schema: dict[str, Any] | None = None, ddm_tracker: DdmPhaseTracker | None = None) -> None:
        self.schema = schema or cmis.load_schema()
        self.ddm_tracker = ddm_tracker if ddm_tracker is not None else DdmPhaseTracker()
        self._queue: queue.Queue[tuple[Any, ...] | None] = queue.Queue()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._job_seq = 0
        self._seq_lock = threading.Lock()
        self.completed_count = 0
        self.active_workers = 0
        self.max_concurrent_observed = 0
        self.recent_jobs: deque[dict[str, Any]] = deque(maxlen=256)

    def start(self) -> CmisWorkerEngine:
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._worker_loop, name="cmis-i2c-worker", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_evt.set()
        self._queue.put(None)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def qsize(self) -> int:
        return self._queue.qsize()

    def submit(self, label: str, fn: Callable[..., Any], *args: Any, timeout: float = 15.0, **kwargs: Any) -> Any:
        with self._seq_lock:
            self._job_seq += 1
            job_id = self._job_seq
        box: dict[str, Any] = {}
        done = threading.Event()
        self._queue.put((job_id, label, fn, args, kwargs, box, done))
        if not done.wait(timeout=timeout):
            raise cmis.CmisError(f"global CMIS worker queue timed out after {timeout:.1f}s waiting for '{label}'")
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            job_id, label, fn, args, kwargs, box, done = item
            start_ns = time.monotonic_ns()
            self.active_workers += 1
            if self.active_workers > self.max_concurrent_observed:
                self.max_concurrent_observed = self.active_workers
            try:
                box["result"] = fn(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc
            finally:
                self.active_workers -= 1
                end_ns = time.monotonic_ns()
                self.completed_count += 1
                self.recent_jobs.append({
                    "job_id": job_id,
                    "label": label,
                    "start_ns": start_ns,
                    "end_ns": end_ns,
                    "ok": "error" not in box,
                })
                done.set()
                self._queue.task_done()

    def execute_plan(self, plan: dict[str, Any], mode: str = EXEC_MODE) -> dict[str, Any]:
        label = f"{plan.get('operation', 'op')}:{plan.get('interface', '-')}:{plan.get('page', '?')}"

        def _do_exec() -> dict[str, Any]:
            cmis.refresh_plan_bus(plan, require_hardware=False)
            eff_mode = cmis.resolve_effective_mode(plan, mode)
            waited_s = 0.0
            if eff_mode == "native" and plan.get("page") != "lower":
                waited_s = self.ddm_tracker.wait_for_quiet_window(
                    plan.get("interface"), stop_evt=self._stop_evt, bus=plan.get("bus")
                )
            res_plan = cmis.execute_plan(plan, mode=mode, schema=self.schema, via_daemon=False)
            if isinstance(res_plan.get("execution"), dict):
                res_plan["execution"]["ddm_quiet_wait_ms"] = round(waited_s * 1000.0, 1)
                res_plan["execution"]["ddm_phase_locked"] = self.ddm_tracker.has_anchor(plan.get("interface"))
            return res_plan

        return self.submit(label, _do_exec)

    def probe_optic_status(
        self,
        ifname: str,
        explicit_bus: int | None = None,
    ) -> tuple[OpticIdentity | None, int, bool]:
        """Read `(OpticIdentity | None, module_state_0_7, cdb_is_busy)` inside the serialized worker."""

        def _do_probe() -> tuple[OpticIdentity | None, int, bool]:
            bus, _src, sysfs_ep, verified = cmis.resolve_bus_ext(
                ifname, explicit_bus=explicit_bus, require_hardware=False
            )
            probe_plan = {"bus": bus, "sysfs_eeprom": sysfs_ep, "is_verified_hw": verified}
            if not verified or not cmis.hw_device_exists(probe_plan):
                return SIMULATED_OPTIC, 3, False

            self.ddm_tracker.wait_for_quiet_window(ifname, stop_evt=self._stop_evt, bus=bus)
            try:
                with cmis.NativeI2cSession(
                    bus=bus, chip_addr=cmis.CHIP_ADDR, sysfs_eeprom=sysfs_ep, retries=2, retry_delay=0.002
                ) as sess:
                    mod_id = sess.i2cget(0x00, 1)[0]
                    rev_byte = sess.i2cget(0x01, 1)[0]
                    mem_byte = sess.i2cget(0x02, 1)[0]
                    if mod_id in (0x00, 0xFF) and rev_byte in (0x00, 0xFF):
                        return None, 0, False

                    mod_state = (sess.i2cget(0x03, 1)[0] >> 1) & 0x07
                    flat_bit = mem_byte & 0x80
                    cdb_busy = False
                    vendor_sn = ""

                    if mod_id not in cmis.NON_CMIS_SFF8024_IDS and not flat_bit:
                        cdb1, cdb2 = sess.i2cget(0x25, 1)[0], sess.i2cget(0x26, 1)[0]
                        cdb_busy = bool((cdb1 & 0x80) or (cdb2 & 0x80))
                        # Avoid flipping 0x7f to read VendorSN while CDB firmware is busy or module is booting.
                        if not cdb_busy and mod_state in (0, 3):
                            orig_7e, orig_7f = sess.i2cget(0x7E, 1)[0], sess.i2cget(0x7F, 1)[0]
                            changed_page = False
                            try:
                                if orig_7f != 0x00:
                                    sess.i2cset(0x7F, [0x00])
                                    changed_page = True
                                sn_bytes = sess.i2cget(166, 16)
                                vendor_sn = bytes(b for b in sn_bytes if 32 <= b <= 126).decode(
                                    "ascii", errors="ignore"
                                ).strip()
                            except OSError:
                                vendor_sn = ""
                            finally:
                                if changed_page:
                                    with contextlib.suppress(OSError):
                                        if orig_7e != 0:
                                            sess.i2cset(0x7E, [orig_7e, orig_7f])
                                        else:
                                            sess.i2cset(0x7F, [orig_7f])
                    return OpticIdentity(mod_id, rev_byte, flat_bit, vendor_sn), mod_state, cdb_busy
            except OSError as exc:
                if exc.errno in (errno.ENXIO, getattr(errno, "EREMOTEIO", 121), errno.ENOENT):
                    return None, 0, False
                raise

        return self.submit(f"probe:{ifname}", _do_probe)

    def probe_optic_identity(self, ifname: str, explicit_bus: int | None = None) -> OpticIdentity | None:
        ident, _mod_state, _cdb_busy = self.probe_optic_status(ifname, explicit_bus=explicit_bus)
        return ident

    def list_transceivers(
        self,
        explicit_platform: str | None = None,
        include_all: bool = False,
        filter_interface: str | None = None,
        active_cfg_counts: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Collect transceiver inventory serialized through the worker queue with IDB state."""
        idb_map = cmis.fetch_gnmi_transceivers()

        def _do_list() -> dict[str, Any]:
            return cmis.collect_transceiver_inventory(
                explicit_platform=explicit_platform,
                include_all=include_all,
                filter_interface=filter_interface,
                via_daemon=False,
                idb_map=idb_map,
                active_cfg_counts=active_cfg_counts,
            )

        return self.submit("list_transceivers", _do_list)


class CmisUnixSocketServer:
    """Unix domain socket server (`/var/run/srlinux/cmis.sock`) fronting `CmisWorkerEngine`."""

    def __init__(
        self,
        worker: CmisWorkerEngine,
        sock_path: str = WORKER_SOCK,
        hotswap_cb: Callable[[], dict[str, Any]] | None = None,
        cfg_counts_cb: Callable[[], dict[str, int]] | None = None,
    ) -> None:
        self.worker = worker
        self.sock_path = sock_path
        self.hotswap_cb = hotswap_cb
        self.cfg_counts_cb = cfg_counts_cb
        self._srv_sock: socket.socket | None = None
        self._stop_evt = threading.Event()
        self._accept_thread: threading.Thread | None = None

    def start(self) -> bool:
        if not self.sock_path:
            return False
        parent = os.path.dirname(self.sock_path)
        try:
            if parent:
                os.makedirs(parent, exist_ok=True)
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(self.sock_path)
            with contextlib.suppress(OSError):
                os.chmod(self.sock_path, 0o666)
            srv.listen(32)
            srv.settimeout(0.5)
            self._srv_sock = srv
        except OSError as exc:
            LOG.warning("Could not bind CMIS worker Unix socket at %s: %s", self.sock_path, exc)
            return False

        self._stop_evt.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="cmis-sock-accept", daemon=True)
        self._accept_thread.start()
        LOG.info("CMIS global worker socket listening on %s", self.sock_path)
        return True

    def stop(self) -> None:
        self._stop_evt.set()
        if self._srv_sock is not None:
            with contextlib.suppress(OSError):
                self._srv_sock.close()
            self._srv_sock = None
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        if self.sock_path and os.path.exists(self.sock_path):
            with contextlib.suppress(OSError):
                os.unlink(self.sock_path)

    def _accept_loop(self) -> None:
        while not self._stop_evt.is_set():
            if self._srv_sock is None:
                break
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _dispatch_request(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action", "execute_plan")
        if action == "ping":
            return {
                "ok": True,
                "version": cmis.VERSION,
                "queue_depth": self.worker.qsize(),
                "completed_jobs": self.worker.completed_count,
                "max_concurrent_observed": self.worker.max_concurrent_observed,
                "ddm_tracker": self.worker.ddm_tracker.status_summary(),
            }
        if action == "hotswap_check":
            res = self.hotswap_cb() if self.hotswap_cb is not None else {"checked": 0}
            return {"ok": True, "hotswap": res}
        if action == "list_transceivers":
            counts = self.cfg_counts_cb() if self.cfg_counts_cb is not None else None
            inv = self.worker.list_transceivers(
                explicit_platform=req.get("platform"),
                include_all=bool(req.get("include_all", False)),
                filter_interface=req.get("interface"),
                active_cfg_counts=counts,
            )
            return {"ok": True, "inventory": inv}
        if action != "execute_plan":
            return {"ok": False, "error": f"unknown daemon action '{action}'"}

        raw_plan = req["plan"]
        if not isinstance(raw_plan, dict):
            raise cmis.CmisError("invalid plan payload")
        if raw_plan.get("bus_source") == "explicit":
            raise cmis.CmisError(
                "security policy: arbitrary I2C bus override is disabled on live hardware; "
                "target an SR Linux transceiver interface (e.g. ethernet-1/4)"
            )
        raw_chip = str(raw_plan.get("chip_address", "0x50")).strip().lower()
        if raw_chip not in ("0x50", "80"):
            raise cmis.CmisError(
                "security policy: hardware I2C access is locked exclusively to CMIS transceiver "
                f"address 0x50 (rejected {raw_chip})"
            )
        # Rebuild plan from local schema and verified bus table to prevent client injection.
        fld_obj = raw_plan.get("field") if isinstance(raw_plan.get("field"), dict) else {}
        field_tok = (
            raw_plan.get("field_token_input")
            or fld_obj.get("addressed_as_offset")
            or fld_obj.get("name")
        )
        is_read_op = str(raw_plan.get("operation", "write")).lower() == "read"
        raw_val = "read" if is_read_op else raw_plan.get("raw_value_input")
        verified_plan = cmis.build_plan(
            self.worker.schema,
            raw_plan.get("page"),
            field_tok,
            raw_value=raw_val,
            interface=raw_plan.get("interface") or "ethernet-1/1",
            bank=int(raw_plan.get("bank", 0)),
            control_set=raw_plan.get("control_set"),
            apply_mode=raw_plan.get("apply_mode", "auto"),
            explicit_bus=None,
            precheck=bool(raw_plan.get("precheck_enabled", True)),
            explicit_platform=None,
            cmis_rev=raw_plan.get("cmis_rev"),
        )
        out_plan = self.worker.execute_plan(verified_plan, mode=req.get("mode", EXEC_MODE))
        return {"ok": True, "plan": out_plan}

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(25.0)
            chunks: list[bytes] = []
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    if b"\n" in data:
                        break
                raw = b"".join(chunks).decode("utf-8").strip()
                if not raw:
                    return
                req = json.loads(raw.splitlines()[0])
                resp = self._dispatch_request(req)
            except cmis.CmisUnsupportedError as exc:
                resp = {"ok": False, "unsupported": True, "error": str(exc)}
            except cmis.CmisNotPresentError as exc:
                resp = {"ok": False, "not_present": True, "error": str(exc)}
            except cmis.CmisBusyError as exc:
                resp = {"ok": False, "busy": True, "error": str(exc)}
            except Exception as exc:  # noqa: BLE001
                resp = {"ok": False, "error": str(exc)}

            with contextlib.suppress(OSError):
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))


def _failed_entry_state(plan: dict[str, Any] | None, status: str) -> dict[str, Any]:
    page_desc, target_desc, loc = _format_plan_target(plan) if plan else ("", "", "")
    return {
        "valid": False,
        "status": status,
        "resolved_page": page_desc,
        "resolved_target": target_desc,
        "register_location": loc,
        "decoded_value": plan.get("value_label", "") if plan else "",
        "i2c_bus": plan["bus"] if plan else 0,
        "rendered_command": [s["command"] for s in plan["steps"]] if plan else [],
        "execution_output": [],
    }


def evaluate_single_entry(
    schema: dict[str, Any],
    ifname: str,
    spec: str,
    mode: str = EXEC_MODE,
    worker: CmisWorkerEngine | None = None,
    reason: str = "commit",
) -> tuple[dict[str, Any], str | None]:
    """Validate and execute one CMIS specification string for `ifname`."""
    plan: dict[str, Any] | None = None
    try:
        page_tok, field_tok, val_tok, opts = cmis.parse_textblob(spec)
        if val_tok is None:
            raise cmis.CmisError(f"config entry '{spec}' is missing <value> (expected '<page> <fieldname> <value>')")
        plan = cmis.build_plan(
            schema,
            page_tok,
            field_tok,
            raw_value=val_tok,
            interface=ifname,
            bank=opts["bank"],
            control_set=opts["control_set"],
            apply_mode=opts["apply_mode"],
            explicit_bus=opts["bus"],
            precheck=True,
            explicit_platform=opts.get("platform"),
            cmis_rev=opts.get("cmis_rev"),
        )
        if worker is not None:
            worker.execute_plan(plan, mode=mode)
        else:
            cmis.execute_plan(plan, mode=mode, schema=schema)
        with contextlib.suppress(OSError):
            cmis.save_record(plan)

        page_desc, target_desc, loc = _format_plan_target(plan)
        cmds = [s["command"] for s in plan["steps"]]
        outs = [r["stdout"] or r["stderr"] for r in plan["execution"]["results"]]
        eff_mode = plan["execution"].get("mode", mode)
        rev_note = f", CMIS {plan['detected_cmis_rev']}" if plan.get("detected_cmis_rev") else ""
        val_lbl = plan.get("value_label", str(plan["value"]))
        LOG.info(
            "Interface %s CMIS '%s' (%s) -> %d I2C steps executed (%s%s)",
            ifname, spec, reason, len(cmds), eff_mode, rev_note,
        )
        return {
            "valid": True,
            "status": f"OK ({len(cmds)} I2C commands executed in {eff_mode} mode{rev_note}; trigger={reason})",
            "resolved_page": page_desc,
            "resolved_target": target_desc,
            "register_location": loc,
            "decoded_value": f"{val_lbl} [bytes: {', '.join(plan['encoded_bytes'])}]",
            "i2c_bus": plan["bus"],
            "rendered_command": cmds,
            "execution_output": outs,
        }, None
    except cmis.CmisUnsupportedError as exc:
        err_msg = str(exc)
        if not err_msg.startswith("UNSUPPORTED_BY_TRANSCEIVER"):
            err_msg = f"UNSUPPORTED_BY_TRANSCEIVER: {err_msg}"
        LOG.warning(
            "Interface %s transceiver does not support CMIS config '%s' (%s): %s",
            ifname, spec, reason, err_msg,
        )
        return _failed_entry_state(plan, err_msg), f"[{ifname}] '{spec}': {err_msg}"
    except cmis.CmisBusyError as exc:
        err_msg = str(exc)
        LOG.warning(
            "Interface %s CDB firmware busy for CMIS config '%s' (%s); deferring until CDB completes (%s)",
            ifname, spec, reason, err_msg,
        )
        return _failed_entry_state(
            plan,
            f"DEFERRED_CDB_BUSY: {err_msg} (will re-apply automatically when CdbIsBusy clears)",
        ), None
    except cmis.CmisNotPresentError as exc:
        err_msg = str(exc)
        LOG.info(
            "Interface %s has no transceiver present for CMIS config '%s'; staged for hot-swap application (%s)",
            ifname, spec, err_msg,
        )
        return _failed_entry_state(plan, f"PENDING_TRANSCEIVER: {err_msg} (will apply on insertion)"), None
    except cmis.CmisError as exc:
        err_msg = str(exc)
        LOG.error("Interface %s CMIS validation error on '%s': %s", ifname, spec, err_msg)
        return _failed_entry_state(None, f"ERROR: {err_msg}"), f"[{ifname}] '{spec}': {err_msg}"


def evaluate_interface_cmis(
    schema: dict[str, Any],
    ifname: str,
    entries: list[str],
    mode: str = EXEC_MODE,
    worker: CmisWorkerEngine | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Batch helper used by unit tests and multi-entry inspection."""
    errors: list[str] = []
    by_entry: dict[str, dict[str, Any]] = {}
    total_cmds = 0
    ok_count = 0
    for spec in entries:
        st, err = evaluate_single_entry(schema, ifname, spec, mode=mode, worker=worker)
        by_entry[spec] = st
        if err:
            errors.append(err)
        elif st["valid"]:
            ok_count += 1
            total_cmds += len(st["rendered_command"])
    summary = (
        f"ERROR: {len(errors)}/{len(entries)} entry(s) invalid or unsupported"
        if errors
        else f"OK: {ok_count} entry(s) validated & executed ({total_cmds} I2C cmds in {mode} mode)"
    )
    return {"summary": summary, "entry": by_entry}, errors


class CmisConfigManager:
    """Track committed CMIS interface configs, apply on commit, and re-apply on optic hot-swap."""

    def __init__(
        self,
        schema: dict[str, Any],
        worker: CmisWorkerEngine,
        mode: str = EXEC_MODE,
        publish_cb: Callable[[str, dict[str, Any] | None], None] | None = None,
    ) -> None:
        self.schema = schema
        self.worker = worker
        self.mode = mode
        self.publish_cb = publish_cb
        self._lock = threading.Lock()
        self.active_entries: dict[str, dict[str, ActiveEntryRecord]] = {}
        self.optic_identities: dict[str, OpticIdentity | None] = {}
        self.ports_pending_reset_recovery: set[str] = set()
        self.ports_deferred_cdb: set[str] = set()

    def _publish(self, js_key: str, state_obj: dict[str, Any] | None) -> None:
        if self.publish_cb is not None and js_key:
            self.publish_cb(js_key, state_obj)

    def active_counts_by_port(self) -> dict[str, int]:
        """Return active configured CMIS entry counts keyed by normalized port name."""
        counts: dict[str, int] = {}
        with self._lock:
            for ifname, specs in self.active_entries.items():
                if not specs:
                    continue
                cage = cmis.normalize_cage_ifname(ifname) or ifname
                counts[cage] = counts.get(cage, 0) + len(specs)
        return counts

    def apply_commit_entry(self, ifname: str, spec: str, js_key: str = "") -> dict[str, Any]:
        _, _, _, opts = self._safe_parse_opts(spec)
        state, _ = evaluate_single_entry(
            self.schema, ifname, spec, mode=self.mode, worker=self.worker, reason="commit"
        )
        ident, mod_state, cdb_busy = self._safe_probe_status(ifname, explicit_bus=opts.get("bus"))
        with self._lock:
            self.active_entries.setdefault(ifname, {})[spec] = ActiveEntryRecord(
                js_key=js_key, bus=opts.get("bus"), state=state
            )
            self.optic_identities[ifname] = ident
            if cdb_busy or str(state.get("status", "")).startswith("DEFERRED_CDB_BUSY:"):
                self.ports_deferred_cdb.add(ifname)
            if ident is not None and not ident.simulated and mod_state in (1, 2, 4, 5):
                self.ports_pending_reset_recovery.add(ifname)
        self._publish(js_key, state)
        return state

    def delete_commit_entry(self, ifname: str | None, spec: str | None, js_key: str = "") -> None:
        with self._lock:
            if ifname and spec and ifname in self.active_entries:
                self.active_entries[ifname].pop(spec, None)
                if not self.active_entries[ifname]:
                    self.active_entries.pop(ifname, None)
                    self.optic_identities.pop(ifname, None)
                    self.ports_pending_reset_recovery.discard(ifname)
                    self.ports_deferred_cdb.discard(ifname)
            elif js_key:
                for port_name in list(self.active_entries):
                    for s_key, rec in list(self.active_entries[port_name].items()):
                        if rec.js_key == js_key:
                            self.active_entries[port_name].pop(s_key, None)
                    if not self.active_entries[port_name]:
                        self.active_entries.pop(port_name, None)
                        self.optic_identities.pop(port_name, None)
                        self.ports_pending_reset_recovery.discard(port_name)
                        self.ports_deferred_cdb.discard(port_name)
        self._publish(js_key, None)

    def _mark_port_unplugged(
        self,
        ifname: str,
        prev_ident: OpticIdentity | None,
        specs_map: dict[str, ActiveEntryRecord],
    ) -> None:
        with self._lock:
            self.optic_identities[ifname] = None
            self.ports_pending_reset_recovery.discard(ifname)
            self.ports_deferred_cdb.discard(ifname)
        LOG.info(
            "Interface %s transceiver unplugged (was %s); %d CMIS entry(s) queued for next insertion",
            ifname, _format_optic_identity(prev_ident), len(specs_map),
        )
        for spec, rec in specs_map.items():
            prev_st = rec.state
            pending_st: dict[str, Any] = {
                "valid": False,
                "status": f"PENDING_TRANSCEIVER: optic removed from {ifname} (will re-apply on insertion)",
                "resolved_page": prev_st.get("resolved_page", ""),
                "resolved_target": prev_st.get("resolved_target", ""),
                "register_location": prev_st.get("register_location", ""),
                "decoded_value": prev_st.get("decoded_value", ""),
                "i2c_bus": prev_st.get("i2c_bus", 0),
                "rendered_command": prev_st.get("rendered_command", []),
                "execution_output": [],
            }
            with self._lock:
                if ifname in self.active_entries and spec in self.active_entries[ifname]:
                    self.active_entries[ifname][spec].state = pending_st
            self._publish(rec.js_key, pending_st)

    def _reapply_port_specs(
        self,
        ifname: str,
        cur_ident: OpticIdentity,
        prev_ident: OpticIdentity | None,
        specs_map: dict[str, ActiveEntryRecord],
        was_resetting: bool,
        was_cdb_deferred: bool,
    ) -> None:
        same_module_post_cdb = (
            was_cdb_deferred
            and prev_ident is not None
            and not prev_ident.simulated
            and prev_ident.vendor_sn == ""
            and (prev_ident.mod_id, prev_ident.rev_byte, prev_ident.flat_bit)
            == (cur_ident.mod_id, cur_ident.rev_byte, cur_ident.flat_bit)
        )
        if cur_ident != prev_ident and not same_module_post_cdb:
            trigger = "hotswap"
            LOG.info(
                "Interface %s transceiver hot-swap detected (%s -> %s); re-applying %d CMIS config entry(s)",
                ifname, _format_optic_identity(prev_ident), _format_optic_identity(cur_ident), len(specs_map),
            )
        elif was_resetting:
            trigger = "post-reset"
            LOG.info(
                "Interface %s transceiver reset -> ModuleReady recovery; re-applying %d volatile CMIS entry(s)",
                ifname, len(specs_map),
            )
        else:
            trigger = "post-cdb"
            LOG.info(
                "Interface %s transceiver CDB firmware operation finished; applying %d deferred CMIS entry(s)",
                ifname, len(specs_map),
            )

        with self._lock:
            self.optic_identities[ifname] = cur_ident
            self.ports_pending_reset_recovery.discard(ifname)
            self.ports_deferred_cdb.discard(ifname)

        for spec, rec in specs_map.items():
            new_state, _ = evaluate_single_entry(
                self.schema, ifname, spec, mode=self.mode, worker=self.worker, reason=trigger
            )
            with self._lock:
                if ifname in self.active_entries and spec in self.active_entries[ifname]:
                    self.active_entries[ifname][spec].state = new_state
                if str(new_state.get("status", "")).startswith("DEFERRED_CDB_BUSY:"):
                    self.ports_deferred_cdb.add(ifname)
            self._publish(rec.js_key, new_state)

    def check_hotswaps(self) -> dict[str, Any]:
        """Poll optic identity, `ModuleState`, and `CdbIsBusy` on configured ports and re-apply."""
        with self._lock:
            snapshot = {
                ifname: (
                    dict(specs),
                    self.optic_identities.get(ifname, SIMULATED_OPTIC),
                    ifname in self.ports_pending_reset_recovery,
                    ifname in self.ports_deferred_cdb,
                )
                for ifname, specs in self.active_entries.items()
                if specs
            }

        reapplied_ports: list[str] = []
        removed_ports: list[str] = []

        for ifname, (specs_map, prev_ident, was_resetting, was_cdb_deferred) in snapshot.items():
            explicit_bus = next((rec.bus for rec in specs_map.values() if rec.bus is not None), None)
            cur_ident, mod_state, cdb_busy = self._safe_probe_status(ifname, explicit_bus=explicit_bus)
            if cur_ident == SIMULATED_OPTIC:
                continue

            if cur_ident is None:
                if prev_ident is not None:
                    removed_ports.append(ifname)
                    self._mark_port_unplugged(ifname, prev_ident, specs_map)
                continue

            if cdb_busy:
                with self._lock:
                    self.ports_deferred_cdb.add(ifname)
                continue

            if mod_state in (1, 2, 4, 5):
                if not was_resetting:
                    LOG.info(
                        "Interface %s transceiver left ModuleReady (ModuleState=%d); "
                        "will re-apply CMIS config when Ready",
                        ifname, mod_state,
                    )
                with self._lock:
                    self.ports_pending_reset_recovery.add(ifname)
                continue

            if cur_ident != prev_ident or was_resetting or was_cdb_deferred:
                reapplied_ports.append(ifname)
                self._reapply_port_specs(ifname, cur_ident, prev_ident, specs_map, was_resetting, was_cdb_deferred)

        return {"checked": len(snapshot), "reapplied_ports": reapplied_ports, "removed_ports": removed_ports}

    @staticmethod
    def _safe_parse_opts(spec: str) -> tuple[str, str, str | None, dict[str, Any]]:
        try:
            return cmis.parse_textblob(spec)
        except cmis.CmisError:
            return "", "", None, {}

    def _safe_probe_status(
        self,
        ifname: str,
        explicit_bus: int | None = None,
    ) -> tuple[OpticIdentity | None, int, bool]:
        if self.mode in ("echo", "dry-run"):
            return SIMULATED_OPTIC, 3, False
        try:
            return self.worker.probe_optic_status(ifname, explicit_bus=explicit_bus)
        except Exception as exc:  # noqa: BLE001
            LOG.debug("Optic probe on %s skipped: %s", ifname, exc)
            return SIMULATED_OPTIC, 3, False


def _to_ndk_telemetry_json(state_obj: dict[str, Any]) -> str:
    """Wrap scalar leaves in `{'value': ...}` for SR Linux NDK dynamic YANG protobuf decoding."""
    wrapped = {
        "valid": {"value": bool(state_obj["valid"])},
        "status": {"value": str(state_obj["status"])},
        "resolved_page": {"value": str(state_obj.get("resolved_page", ""))},
        "resolved_target": {"value": str(state_obj.get("resolved_target", ""))},
        "register_location": {"value": str(state_obj["register_location"])},
        "decoded_value": {"value": str(state_obj.get("decoded_value", ""))},
        "i2c_bus": {"value": int(state_obj["i2c_bus"])},
        "rendered_command": [{"value": str(c)} for c in state_obj["rendered_command"]],
        "execution_output": [{"value": str(o)} for o in state_obj["execution_output"]],
    }
    return json.dumps(wrapped)


def _connect_ndk() -> tuple[Any, list[tuple[str, str]], Any, Any, Any, Any]:
    import grpc
    from sdk_protos import config_service_pb2_grpc, sdk_service_pb2, sdk_service_pb2_grpc, telemetry_service_pb2_grpc

    metadata = [("agent_name", APP_NAME)]
    for endpoint in (NDK_SOCKET, NDK_TCP_FALLBACK):
        if endpoint.startswith("unix://"):
            sock_file = endpoint[len("unix://"):].split(":", 1)[0]
            if not os.path.exists(sock_file):
                continue
        channel = grpc.insecure_channel(endpoint)
        stub = sdk_service_pb2_grpc.SdkMgrServiceStub(channel)
        try:
            reg = sdk_service_pb2.AgentRegistrationRequest(
                agent_liveliness=10, wait_config_ack=False, auto_telemetry_state=False
            )
            resp = stub.AgentRegister(reg, metadata=metadata, timeout=5)
            LOG.info("Connected to NDK on %s (status=%s, app_id=%s)", endpoint, resp.status, resp.app_id)
            return (
                channel,
                metadata,
                stub,
                sdk_service_pb2_grpc.SdkNotificationServiceStub(channel),
                config_service_pb2_grpc.SdkMgrConfigServiceStub(channel),
                telemetry_service_pb2_grpc.SdkMgrTelemetryServiceStub(channel),
            )
        except Exception as exc:  # noqa: BLE001
            LOG.warning("NDK connect attempt on %s failed: %s", endpoint, exc)
    raise RuntimeError("Could not connect to SR Linux NDK server (ensure /system/ndk-server/admin-state is enable)")


def _wait_for_ndk(stop_evt: threading.Event) -> tuple[Any, list[tuple[str, str]], Any, Any, Any, Any] | None:
    while not stop_evt.is_set():
        try:
            return _connect_ndk()
        except Exception as exc:  # noqa: BLE001
            LOG.warning("Waiting for NDK server: %s", exc)
            stop_evt.wait(2)
    return None


def _subscribe_ndk_streams(
    sdk_stub: Any,
    metadata: list[tuple[str, str]],
    config_service_pb2: Any,
    sdk_service_pb2: Any,
) -> int:
    create_req = sdk_service_pb2.NotificationRegisterRequest(
        op=sdk_service_pb2.NotificationRegisterRequest.OPERATION_CREATE
    )
    stream_id: int = sdk_stub.NotificationRegister(create_req, metadata=metadata).stream_id
    sub_req = sdk_service_pb2.NotificationRegisterRequest(
        op=sdk_service_pb2.NotificationRegisterRequest.OPERATION_ADD_SUBSCRIPTION,
        stream_id=stream_id,
        config=config_service_pb2.ConfigSubscriptionRequest(),
    )
    sub_resp = sdk_stub.NotificationRegister(sub_req, metadata=metadata)
    LOG.info("Subscribed to NDK config stream (stream_id=%s, status=%s)", stream_id, sub_resp.status)

    with contextlib.suppress(Exception):
        from sdk_protos import interface_service_pb2  # type: ignore[attr-defined]

        port_sub = sdk_service_pb2.NotificationRegisterRequest(
            op=sdk_service_pb2.NotificationRegisterRequest.OPERATION_ADD_SUBSCRIPTION,
            stream_id=stream_id,
            port=interface_service_pb2.PortSubscriptionRequest(),
        )
        sdk_stub.NotificationRegister(port_sub, metadata=metadata)
        LOG.info("Subscribed to NDK port state stream for instant hot-swap wakeup")
    return stream_id


def _handle_ndk_notification(
    notif: Any,
    cfg_mgr: CmisConfigManager,
    hotswap_wake_evt: threading.Event,
    sdk_common_pb2: Any,
) -> None:
    if not notif.HasField("config"):
        hotswap_wake_evt.set()
        return
    cfg = notif.config
    js_key = cfg.key.js_path_with_keys
    if js_key == ".commit.end" or ".cmis" not in js_key:
        return
    ifname, spec = _extract_keys(js_key, list(cfg.key.keys))
    if not spec and cfg.data.json:
        with contextlib.suppress(ValueError):
            d = json.loads(cfg.data.json)
            spec = d.get("entry") or (d.get("cmis", {}) if isinstance(d.get("cmis"), dict) else {}).get("entry")
            if isinstance(spec, dict):
                spec = spec.get("value")
    LOG.info("ConfigNotification op=%s js_key=%s if=%s spec=%s data=%s", cfg.op, js_key, ifname, spec, cfg.data.json)

    if cfg.op == sdk_common_pb2.SDK_MGR_OPERATION_DELETE:
        cfg_mgr.delete_commit_entry(ifname, spec, js_key=js_key)
    elif spec:
        cfg_mgr.apply_commit_entry(ifname or "ethernet-1/1", spec, js_key=js_key)


def _make_telemetry_publisher(
    tel_stub: Any,
    metadata: list[tuple[str, str]],
    telemetry_service_pb2: Any,
    sdk_common_pb2: Any,
) -> Callable[[str, dict[str, Any] | None], None]:
    tel_lock = threading.Lock()

    def _publish_entry_state(js_key: str, state_obj: dict[str, Any] | None) -> None:
        if not js_key:
            return
        with tel_lock:
            if state_obj is None:
                req = telemetry_service_pb2.TelemetryDeleteRequest(
                    keys=[telemetry_service_pb2.TelemetryKey(js_path=js_key)]
                )
                tel_stub.TelemetryDelete(req, metadata=metadata)
                return
            for payload_str in (_to_ndk_telemetry_json(state_obj), json.dumps(state_obj)):
                upd_req = telemetry_service_pb2.TelemetryUpdateRequest(
                    states=[
                        telemetry_service_pb2.TelemetryInfo(
                            key=telemetry_service_pb2.TelemetryKey(js_path=js_key),
                            data=telemetry_service_pb2.TelemetryData(json_content=payload_str),
                        )
                    ]
                )
                resp = tel_stub.TelemetryAddOrUpdate(upd_req, metadata=metadata)
                if resp.status == sdk_common_pb2.SDK_MGR_STATUS_SUCCESS:
                    LOG.info("Published telemetry for %s", js_key)
                    return
                LOG.warning(
                    "TelemetryAddOrUpdate attempt (%s) -> status=%s err='%s'",
                    js_key, resp.status, resp.error_str,
                )

    return _publish_entry_state


def run_agent() -> int:
    from sdk_protos import config_service_pb2, sdk_common_pb2, sdk_service_pb2, telemetry_service_pb2

    schema = cmis.load_schema()
    stop_evt = threading.Event()
    hotswap_wake_evt = threading.Event()
    active_streams: list[Any] = []

    def _sig_handler(_signum: int, _frame: Any) -> None:
        stop_evt.set()
        hotswap_wake_evt.set()
        for stream_call in list(active_streams):
            with contextlib.suppress(Exception):
                stream_call.cancel()

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    ddm_tracker = DdmPhaseTracker()
    ddm_tracker.start_tracefs_watcher(stop_evt)
    ddm_tracker.start_gnmi_watcher(stop_evt)
    worker = CmisWorkerEngine(schema=schema, ddm_tracker=ddm_tracker).start()
    cfg_mgr_holder: list[CmisConfigManager] = []
    sock_srv = CmisUnixSocketServer(
        worker=worker,
        sock_path=WORKER_SOCK,
        hotswap_cb=lambda: cfg_mgr_holder[0].check_hotswaps() if cfg_mgr_holder else {"checked": 0},
        cfg_counts_cb=lambda: cfg_mgr_holder[0].active_counts_by_port() if cfg_mgr_holder else {},
    )
    sock_srv.start()

    try:
        conn_info = _wait_for_ndk(stop_evt)
        if conn_info is None:
            return 0
        _channel, metadata, sdk_stub, notif_stub, _cfg_stub, tel_stub = conn_info

        def _keepalive_loop() -> None:
            while not stop_evt.wait(3):
                try:
                    sdk_stub.KeepAlive(sdk_service_pb2.KeepAliveRequest(), metadata=metadata, timeout=3)
                except Exception as exc:  # noqa: BLE001
                    LOG.warning("KeepAlive failed: %s", exc)

        threading.Thread(target=_keepalive_loop, name="cmis-ndk-keepalive", daemon=True).start()
        stream_id = _subscribe_ndk_streams(sdk_stub, metadata, config_service_pb2, sdk_service_pb2)
        publish_cb = _make_telemetry_publisher(tel_stub, metadata, telemetry_service_pb2, sdk_common_pb2)
        cfg_mgr = CmisConfigManager(schema=schema, worker=worker, mode=EXEC_MODE, publish_cb=publish_cb)
        cfg_mgr_holder.append(cfg_mgr)

        def _hotswap_watcher_loop() -> None:
            while not stop_evt.is_set():
                hotswap_wake_evt.wait(timeout=HOTSWAP_POLL_SEC)
                hotswap_wake_evt.clear()
                if stop_evt.is_set():
                    break
                try:
                    cfg_mgr.check_hotswaps()
                except Exception as exc:  # noqa: BLE001
                    LOG.warning("Hot-swap scan error: %s", exc)

        threading.Thread(target=_hotswap_watcher_loop, name="cmis-hotswap-watcher", daemon=True).start()

        stream_req = sdk_service_pb2.NotificationStreamRequest(stream_id=stream_id)
        stream_call = notif_stub.NotificationStream(stream_req, metadata=metadata)
        active_streams.append(stream_call)
        try:
            if stop_evt.is_set():
                with contextlib.suppress(Exception):
                    stream_call.cancel()
            for stream_resp in stream_call:
                if stop_evt.is_set():
                    break
                for notif in stream_resp.notifications:
                    _handle_ndk_notification(notif, cfg_mgr, hotswap_wake_evt, sdk_common_pb2)
        except Exception as exc:  # noqa: BLE001
            if not stop_evt.is_set():
                LOG.exception("NotificationStream terminated: %s", exc)
                return 1
        finally:
            active_streams.clear()
            with contextlib.suppress(Exception):
                sdk_stub.AgentUnRegister(sdk_service_pb2.AgentRegistrationRequest(), metadata=metadata, timeout=2)
            with contextlib.suppress(Exception):
                _channel.close()
        return 0
    finally:
        stop_evt.set()
        sock_srv.stop()
        worker.stop()
        ddm_tracker.stop()


if __name__ == "__main__":
    raise SystemExit(run_agent())
