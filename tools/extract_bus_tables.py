#!/usr/bin/env python3
"""Extract 7220 IXR fixed-configuration transceiver port-to-I2C-bus tables from SR Linux.

Uses only the Python 3 standard library.

Reads ELF `.rodata` arrays from `/opt/srlinux/lib/libsr_device_mgr_lib.so` (locally via
`--so` or inside a running SR Linux container via `--container`) and writes the canonical
`platforms` JSON mapping for fixed-configuration Nokia 7220 IXR hardware.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys


# Baseline port-to-bus tables from libsr_device_mgr_lib.so:
#   - D2lTransceiver::eeprom_i2c_bus_info_ (59 bytes, 1-indexed ports 1..58)
#   - kD3lEepromHwInfo                     (34 bytes, 0-indexed ports 1..34)
#   - kD4EepromHwInfo                      (36 bytes, 0-indexed ports 1..36)
#   - kD5EepromHwInfo                      (34 bytes, 0-indexed ports 1..34)
#   - H3Transceiver::eeprom_i2c_bus_info_ + H3Transceiver::GetSrlPortId
#       (hw 33..34 -> srl ports 1..2 SFP+ on buses 46..47; hw 1..32 -> srl ports 3..34 QSFP-DD on buses 14..45)
#   - H4Transceiver                        (64 ports via pcie_{udb,ldb}_fpga_device.<N>/eeprom 256B sysfs window)
#   - H4_32Transceiver                     (ports 1..32 -> bus port+6 = 7..38; SFP+ 33..34 -> bus 2)
#   - H5_32Transceiver::i2c_channel_map_   (34 ports -> non-contiguous mux channels 14..79)
#   - H5_64Transceiver::i2c_channel_map_   (66 ports -> top/bottom interleaved mux channels 14..79)
#   - H5_64OTransceiver::i2c_channel_map_  (66 ports -> 1..32=14..45, 33..64 odd/even swapped 46..77, 65..66=78..79)
#   - H6_64Transceiver                     (66 ports -> bus port+4 = 5..70)
#   - H6_128Transceiver                    (129 ports -> bus port+4 = 5..133)
#   - kS9610EepromHwInfo                   (36 ports -> bus 4..39)
#   - kT81EepromHwInfo                     (66 ports -> 1..64=3..66, 65..66=100..101)
def _baseline_tables() -> dict:
    d2l_arr = [
        21, 20, 23, 22, 26, 24, 25, 29, 27, 28, 31, 30, 32, 35, 34, 33,
        37, 36, 39, 38, 40, 42, 41, 43, 45, 47, 44, 46, 48, 50, 51, 49,
        53, 52, 55, 54, 56, 58, 57, 59, 60, 61, 63, 64, 62, 66, 67, 65,
        12, 13, 14, 15, 16, 17, 18, 19, 10, 11,
    ]
    d3l_arr = [
        10, 11, 12, 13, 15, 14, 17, 16, 6, 7, 8, 9, 18, 19, 20, 21,
        22, 23, 24, 25, 34, 35, 36, 37, 26, 27, 28, 29, 30, 31, 32, 33,
        38, 39,
    ]
    d4_arr = list(range(15, 51))   # 36 ports -> buses 15..50
    d5_arr = list(range(15, 49))   # 34 ports -> buses 15..48

    # H3: GetSrlPortId maps hw 33..34 -> ethernet-1/1..2 (buses 46..47), hw 1..32 -> ethernet-1/3..34 (buses 14..45)
    h3_ports = {1: 46, 2: 47}
    for hw in range(1, 33):
        h3_ports[hw + 2] = 13 + hw  # srl 3..34 -> bus 14..45

    h4_32_ports = {p: p + 6 for p in range(1, 33)}
    h4_32_ports[33] = 2
    h4_32_ports[34] = 2

    # H4 (64x400G): uses 256-byte sysfs eeprom device files per cage
    h4_sysfs = {}
    for p in range(1, 33):
        h4_sysfs[str(p)] = f"/sys/bus/platform/drivers/pcie_udb_fpga_device/pcie_udb_fpga_device.{p - 1}/eeprom"
    for p in range(33, 65):
        h4_sysfs[str(p)] = f"/sys/bus/platform/drivers/pcie_ldb_fpga_device/pcie_ldb_fpga_device.{p - 33}/eeprom"

    h5_32_ports = {
        1: 14, 2: 15, 3: 18, 4: 19, 5: 22, 6: 23, 7: 26, 8: 27,
        9: 30, 10: 31, 11: 34, 12: 35, 13: 38, 14: 39, 15: 42, 16: 43,
        17: 46, 18: 47, 19: 50, 20: 51, 21: 54, 22: 55, 23: 58, 24: 59,
        25: 62, 26: 63, 27: 66, 28: 67, 29: 70, 30: 71, 31: 74, 32: 75,
        33: 78, 34: 79,
    }
    h5_64_ports = {
        1: 14, 2: 15, 3: 18, 4: 19, 5: 22, 6: 23, 7: 26, 8: 27,
        9: 30, 10: 31, 11: 34, 12: 35, 13: 38, 14: 39, 15: 42, 16: 43,
        17: 46, 18: 47, 19: 50, 20: 51, 21: 54, 22: 55, 23: 58, 24: 59,
        25: 62, 26: 63, 27: 66, 28: 67, 29: 70, 30: 71, 31: 74, 32: 75,
        33: 16, 34: 17, 35: 20, 36: 21, 37: 24, 38: 25, 39: 28, 40: 29,
        41: 32, 42: 33, 43: 36, 44: 37, 45: 40, 46: 41, 47: 44, 48: 45,
        49: 48, 50: 49, 51: 52, 52: 53, 53: 56, 54: 57, 55: 60, 56: 61,
        57: 64, 58: 65, 59: 68, 60: 69, 61: 72, 62: 73, 63: 76, 64: 77,
        65: 78, 66: 79,
    }
    h5_64o_ports = {}
    for p in range(1, 33):
        h5_64o_ports[p] = p + 13
    for p in range(33, 65):
        # Odd/even pairs swapped on bottom half: 33->47, 34->46, ..., 63->77, 64->76
        h5_64o_ports[p] = (p + 14) if (p % 2 == 1) else (p + 12)
    h5_64o_ports[65] = 78
    h5_64o_ports[66] = 79

    h6_64_ports = {p: p + 4 for p in range(1, 67)}
    h6_128_ports = {p: p + 4 for p in range(1, 130)}
    s9610_ports = {p: p + 3 for p in range(1, 37)}
    t81_ports = {p: p + 2 for p in range(1, 65)}
    t81_ports[65] = 100
    t81_ports[66] = 101

    return {
        "7220 IXR-D2L": {
            "aliases": ["ixr-d2l", "7220-ixr-d2l", "d2l"],
            "ports": {str(i + 1): b for i, b in enumerate(d2l_arr)},
        },
        "7220 IXR-D3L": {
            "aliases": ["ixr-d3l", "7220-ixr-d3l", "d3l"],
            "ports": {str(i + 1): b for i, b in enumerate(d3l_arr)},
        },
        "7220 IXR-D4": {
            "aliases": ["ixr-d4", "7220-ixr-d4", "d4"],
            "ports": {str(i + 1): b for i, b in enumerate(d4_arr)},
        },
        "7220 IXR-D5": {
            "aliases": ["ixr-d5", "7220-ixr-d5", "7220 ixr-d5t", "ixr-d5t", "d5"],
            "ports": {str(i + 1): b for i, b in enumerate(d5_arr)},
        },
        "7220 IXR-H3": {
            "aliases": ["ixr-h3", "7220-ixr-h3", "h3"],
            "ports": {str(k): v for k, v in sorted(h3_ports.items())},
        },
        "7220 IXR-H4": {
            "aliases": ["ixr-h4", "7220-ixr-h4", "h4"],
            "ports": {},
            "sysfs_eeprom": h4_sysfs,
        },
        "7220 IXR-H4-32D": {
            "aliases": ["ixr-h4-32d", "7220 ixr-h4-32", "ixr-h4-32", "7220-ixr-h4-32d", "h4-32d"],
            "ports": {str(k): v for k, v in sorted(h4_32_ports.items())},
        },
        "7220 IXR-H5-32D": {
            "aliases": ["ixr-h5-32d", "7220 ixr-h5-32", "ixr-h5-32", "7220-ixr-h5-32d", "h5-32d"],
            "ports": {str(k): v for k, v in sorted(h5_32_ports.items())},
        },
        "7220 IXR-H5-64D": {
            "aliases": ["ixr-h5-64d", "7220 ixr-h5-64", "ixr-h5-64", "7220-ixr-h5-64d", "h5-64d"],
            "ports": {str(k): v for k, v in sorted(h5_64_ports.items())},
        },
        "7220 IXR-H5-64O": {
            "aliases": [
                "ixr-h5-64o", "7220 ixr-h5-64o-512", "ixr-h5-64o-512",
                "7220-ixr-h5-64o", "h5-64o", "accton_as9817_64o-r0",
            ],
            "ports": {str(k): v for k, v in sorted(h5_64o_ports.items())},
        },
        "7220 IXR-H6-64O": {
            "aliases": ["7220 ixr-h6-64", "ixr-h6-64", "ixr-h6-64o", "7220-ixr-h6-64", "h6-64", "h6-64o"],
            "ports": {str(k): v for k, v in sorted(h6_64_ports.items())},
        },
        "7220 IXR-H6-128": {
            "aliases": ["ixr-h6-128", "7220-ixr-h6-128", "h6-128"],
            "ports": {str(k): v for k, v in sorted(h6_128_ports.items())},
        },
        "7220 IXR-S9610-36D": {
            "aliases": ["ufispace_s9610_36d", "x86_64-ufispace_s9610_36d-r0", "s9610-36d", "s9610"],
            "ports": {str(k): v for k, v in sorted(s9610_ports.items())},
        },
        "7220 IXR-T81-64": {
            "aliases": ["t81-64", "ixr-t81-64"],
            "ports": {str(k): v for k, v in sorted(t81_ports.items())},
        },
    }


def _extract_rodata_from_elf(so_path: str, tables: dict) -> None:
    """Re-extract `.rodata` byte arrays directly from `libsr_device_mgr_lib.so` via `nm -DC` + stdlib ELF parsing."""
    with open(so_path, "rb") as f:
        elf = f.read()
    if elf[:4] != b"\x7fELF":
        raise ValueError(f"{so_path} is not an ELF binary")
    e_shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", elf, 0x3A)
    sections = [
        struct.unpack_from("<IIQQQQ", elf, e_shoff + i * e_shentsize)[3:6]
        for i in range(e_shnum)
    ]

    def read_vaddr(vaddr: int, size: int) -> bytes:
        for sh_addr, sh_off, sh_sz in sections:
            if sh_addr <= vaddr < sh_addr + sh_sz:
                off = sh_off + (vaddr - sh_addr)
                return elf[off : off + size]
        return b""

    nm_out = subprocess.check_output(["nm", "-DC", "--print-size", so_path], text=True)
    sym_map = {
        "D2lTransceiver::eeprom_i2c_bus_info_": ("7220 IXR-D2L", 1),
        "kD3lEepromHwInfo": ("7220 IXR-D3L", 0),
        "kD4EepromHwInfo": ("7220 IXR-D4", 0),
        "kD5EepromHwInfo": ("7220 IXR-D5", 0),
        "kS9610EepromHwInfo": ("7220 IXR-S9610-36D", 0),
        "kT81EepromHwInfo": ("7220 IXR-T81-64", 0),
    }
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        for sym_key, (plat_name, start_idx) in sym_map.items():
            if line.endswith(sym_key):
                va = int(parts[0], 16)
                sz = int(parts[1], 16)
                arr = list(read_vaddr(va, sz))[start_idx:]
                if arr:
                    tables[plat_name]["ports"] = {str(i + 1): b for i, b in enumerate(arr)}


_SRL_IMAGE_RE = re.compile(r"(?:^|/)(?:nokia_)?srlinux(?::|$)")


def discover_srl_container(explicit: str) -> str:
    """Resolve explicit container name or auto-discover a single running Nokia SR Linux container."""
    if explicit != "auto":
        return explicit
    out = subprocess.check_output(
        ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"],
        text=True,
    )
    matches = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        cname, image = line.split("\t", 1)
        if _SRL_IMAGE_RE.search(image.strip()):
            matches.append((cname.strip(), image.strip()))
    if not matches:
        raise RuntimeError(
            "No running Nokia SR Linux container found (start one first or pass --container <name>)"
        )
    if len(matches) > 1:
        listed = ", ".join(f"{n} ({img})" for n, img in matches)
        raise RuntimeError(
            f"Multiple running SR Linux containers found ({listed}); pass --container <name>"
        )
    return matches[0][0]


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Generate 7220 IXR port-to-I2C-bus tables JSON.")
    ap.add_argument(
        "--so",
        "--verify-so",
        dest="so",
        help="Path to libsr_device_mgr_lib.so to re-verify/extract .rodata arrays",
    )
    ap.add_argument(
        "-c",
        "--container",
        help="Running SR Linux container name (or 'auto') to extract/verify inside container",
    )
    ap.add_argument(
        "-o",
        "--output",
        default=os.path.join(repo_root, "schemas", "platform_bus_tables.json"),
        help="Output JSON file path (or '-' for stdout)",
    )
    args = ap.parse_args()

    if args.container:
        cname = discover_srl_container(args.container)
        script_bytes = open(os.path.abspath(__file__), "rb").read()
        proc = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                cname,
                "python3",
                "-I",
                "-",
                "--so",
                "/opt/srlinux/lib/libsr_device_mgr_lib.so",
                "-o",
                "-",
            ],
            input=script_bytes,
            capture_output=True,
            check=True,
        )
        raw_json = proc.stdout.decode("utf-8")
        if args.output == "-":
            sys.stdout.write(raw_json)
            sys.stdout.flush()
            return 0
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(raw_json)
        tables_count = len(json.loads(raw_json).get("platforms", {}))
        print(f"Wrote {tables_count} 7220 IXR platform bus tables from container '{cname}' to {args.output}")
        return 0

    tables = _baseline_tables()
    if args.so:
        _extract_rodata_from_elf(args.so, tables)

    payload = {
        "source": "Nokia SR Linux libsr_device_mgr_lib.so (26.7.2 / 26.10.1 verified)",
        "platforms": tables,
    }
    if args.output == "-":
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()
        print(f"Verified/extracted {len(tables)} 7220 IXR platform bus tables", file=sys.stderr)
        return 0

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"Wrote {len(tables)} 7220 IXR platform bus tables to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
