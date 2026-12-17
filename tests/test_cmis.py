#!/usr/bin/env python3
"""Unit tests for CMIS schema extraction, validation, I2C execution, NDK agent, and i2cshark."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
for _p in (str(SRC_DIR), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cmis  # noqa: E402
import cmis_ndk_agent  # noqa: E402
import i2cshark  # noqa: E402


class TestCmisSchemaAndPlanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = cmis._cms_load_schema()

    def test_schema_coverage_and_embedded_fallback(self):
        self.assertEqual(self.schema["spec"], "OIF-CMIS-05.2")
        self.assertGreaterEqual(self.schema["total_pages"], 19)
        self.assertGreaterEqual(self.schema["total_fields"], 2300)
        self.assertGreaterEqual(self.schema["writable_fields"], 1300)

        # Force embedded zlib+base64 fallback load (single-file deployment check)
        cmis._CMS_SCHEMA_CACHE = None
        orig_isfile = cmis._cms_os.path.isfile
        try:
            cmis._cms_os.path.isfile = lambda _p: False
            embedded = cmis._cms_load_schema()
            self.assertEqual(embedded["total_fields"], self.schema["total_fields"])
        finally:
            cmis._cms_os.path.isfile = orig_isfile

    def test_lower_memory_no_page_select(self):
        plan = cmis._cms_build_plan(
            self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/1"
        )
        cmds = [s["command"] for s in plan["steps"]]
        # Lower memory (0x1a bit 4 = 0x10) must NOT touch 0x7e or 0x7f page select
        self.assertFalse(any("0x7e" in c or "0x7f" in c for c in cmds))
        self.assertIn("i2cset -y -m 0x10 11 0x50 0x1a 0x10 b", cmds)

        # WO/SC SoftwareReset (0x1a bit 3 = 0x08) must emit unmasked single-byte write without RMW
        rst = cmis._cms_build_plan(
            self.schema, "lower", "SoftwareReset", "1", interface="ethernet-1/1"
        )
        rst_cmds = [s["command"] for s in rst["steps"]]
        self.assertIn("i2cset -y 11 0x50 0x1a 0x08 b", rst_cmds)

    def test_scs0_vs_scs1_and_10_step_plan(self):
        plan0 = cmis._cms_build_plan(
            self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4"
        )
        self.assertEqual(len(plan0["steps"]), 10)
        cmds0 = [s["command"] for s in plan0["steps"]]
        # Step sequence: precheck 0x03 -> adv 01h:162 -> select bank0+10h -> get 0xa2 -> masked set 0xa2 -> readback -> apply 0x90 -> page 11h -> get 0xca
        self.assertEqual(cmds0[0], "i2cget -y 14 0x50 0x03 b")
        self.assertIn("i2cset -y 14 0x50 0x7e 0x00 0x10 i", cmds0)
        self.assertIn("i2cset -y -m 0xf0 14 0x50 0xa2 0x30 b", cmds0)
        self.assertIn("i2cset -y 14 0x50 0x90 0x02 b", cmds0)
        self.assertIn("i2cget -y 14 0x50 0xca b", cmds0)

        # SCS1 on bank 2 must target 10h:197 (0xc5) and SCS1::ApplyImmediateLane2 at 10h:179 (0xb3)
        plan1 = cmis._cms_build_plan(
            self.schema,
            "10h",
            "OutputEqPreCursorTargetRx2",
            "5",
            interface="ethernet-1/4",
            bank=2,
            control_set="scs1",
        )
        cmds1 = [s["command"] for s in plan1["steps"]]
        self.assertIn("i2cset -y 14 0x50 0x7e 0x02 0x10 i", cmds1)
        self.assertIn("i2cset -y -m 0xf0 14 0x50 0xc5 0x50 b", cmds1)
        self.assertIn("i2cset -y 14 0x50 0xb3 0x02 b", cmds1)

    def test_signed_s16_big_endian_laser_channel(self):
        plan = cmis._cms_build_plan(
            self.schema, "tunable-laser", "ChannelNumberTx1", "-12", interface="ethernet-1/2"
        )
        self.assertEqual(plan["encoded_bytes"], ["0xff", "0xf4"])
        cmds = [s["command"] for s in plan["steps"]]
        self.assertIn("i2cset -y 12 0x50 0x88 0xff b", cmds)
        self.assertIn("i2cset -y 12 0x50 0x89 0xf4 b", cmds)

    def test_multibyte_array_and_echo_execution(self):
        plan = cmis._cms_build_plan(
            self.schema, "13h", "UserPattern", "0xdeadbeefcafe01020304", interface="ethernet-1/1"
        )
        self.assertEqual(len(plan["steps"]), 12)
        cmis._cms_execute_plan(plan, mode="echo")
        self.assertTrue(plan["execution"]["all_succeeded"])
        self.assertEqual(plan["execution"]["step_count"], 12)
        self.assertTrue(plan["execution"]["results"][0]["stdout"].startswith("[cmis-exec] i2cget"))

    def test_validation_rejections(self):
        # 1. Read-only register write rejected (00h VendorName & 11h ACS::OutputEqPreCursorTargetRx2)
        with self.assertRaisesRegex(cmis._CmsError, "read-only"):
            cmis._cms_build_plan(self.schema, "00h", "VendorName", "NOKIA")
        with self.assertRaisesRegex(cmis._CmsError, "read-only"):
            cmis._cms_build_plan(self.schema, "11h", "OutputEqPreCursorTargetRx2", "3")

        # 2. Bitfield overflow rejected (4-bit nibble 0..15 given 16)
        with self.assertRaisesRegex(cmis._CmsError, "out of range"):
            cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursorTargetRx2", "16")

        # 3. Unknown field with helpful suggestion
        with self.assertRaisesRegex(cmis._CmsError, "did you mean"):
            cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursor", "3")

        # 4. Non-transceiver interface rejected
        with self.assertRaisesRegex(cmis._CmsError, "pluggable CMIS transceiver"):
            cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="lo0")

        # 5. Bank > 0 on unbanked page rejected
        with self.assertRaisesRegex(cmis._CmsError, "invalid bank"):
            cmis._cms_build_plan(self.schema, "03h", "UserByte0", "0x42", bank=1)

    def test_named_values_units_reserved_holes_and_polarity_guards(self):
        # 1. Symbolic PRBS enum name -> Pattern ID 0 (PRBS-31Q) & 12 (SSPRQ)
        p_prbs = cmis._cms_build_plan(
            self.schema, "13h", "HostSideGeneratorPatternSelectLane1", "SSPRQ", interface="ethernet-1/1"
        )
        self.assertEqual(p_prbs["value"], 12)
        self.assertIn("SSPRQ", p_prbs["value_label"])

        # 2. Coded physical units: 1.5dB -> code 3 (0x30 in bits 7-4), 75GHz -> code 7 (0x70 in bits 7-4)
        p_eq = cmis._cms_build_plan(
            self.schema, "10h", "OutputEqPreCursorTargetRx2", "1.5dB", interface="ethernet-1/4"
        )
        self.assertEqual(p_eq["value"], 3)
        self.assertIn("i2cset -y -m 0xf0 14 0x50 0xa2 0x30 b", [s["command"] for s in p_eq["steps"]])

        p_grid = cmis._cms_build_plan(
            self.schema, "12h", "GridSpacingTx1", "75GHz", interface="ethernet-1/1"
        )
        self.assertEqual(p_grid["value"], 7)
        self.assertIn("i2cset -y -m 0xf0 11 0x50 0x80 0x70 b", [s["command"] for s in p_grid["steps"]])

        # 3. Continuous scaled physical units: -1.5dBm -> S16 -150 (0xff, 0x6a); -250MHz -> S16 -250 (0xff, 0x06)
        p_pwr = cmis._cms_build_plan(
            self.schema, "12h", "TargetOutputPowerTx1", "-1.5dBm", interface="ethernet-1/1"
        )
        self.assertEqual(p_pwr["value"], -150)
        self.assertEqual(p_pwr["encoded_bytes"], ["0xff", "0x6a"])

        p_ft = cmis._cms_build_plan(
            self.schema, "12h", "FineTuningOffsetTx1", "-250MHz", interface="ethernet-1/1"
        )
        self.assertEqual(p_ft["value"], -250)
        self.assertEqual(p_ft["encoded_bytes"], ["0xff", "0x06"])

        # 4. Reject reserved values inside bitfield ranges.
        # Table 6-8: OutputAmplitudeTargetRx codes 4..14 are Reserved.
        with self.assertRaisesRegex(cmis._CmsError, "Reserved in Table 6-8"):
            cmis._cms_build_plan(self.schema, "10h", "OutputAmplitudeTargetRx1", "5")
        # Table 6-7: OutputEqPreCursorTargetRx codes 8..10 are Reserved.
        with self.assertRaisesRegex(cmis._CmsError, "Reserved in Table 6-7"):
            cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursorTargetRx2", "9")
        # Table 8-98: PRBS Pattern ID 13 is Reserved.
        with self.assertRaisesRegex(cmis._CmsError, "Reserved in Table 8-98"):
            cmis._cms_build_plan(self.schema, "13h", "HostSideGeneratorPatternSelectLane1", "13")

        # 5. Reject ambiguous enable/disable values on inverted-polarity fields.
        with self.assertRaisesRegex(cmis._CmsError, "ambiguous value 'enable'"):
            cmis._cms_build_plan(self.schema, "10h", "OutputDisableTx1", "enable")
        with self.assertRaisesRegex(cmis._CmsError, "ambiguous value 'disable'"):
            cmis._cms_build_plan(self.schema, "10h", "DPDeinitLane1", "disable")

        # Explicit polarity-safe names succeed cleanly
        p_dis = cmis._cms_build_plan(self.schema, "10h", "OutputDisableTx1", "output-disabled")
        self.assertEqual(p_dis["value"], 1)
        p_init = cmis._cms_build_plan(self.schema, "10h", "DPDeinitLane1", "initialize")
        self.assertEqual(p_init["value"], 0)

    def test_pure_stdlib_imports_only(self):
        import ast

        # Verify that standalone raw I2C scripts are not present in the repository.
        self.assertFalse((ROOT / "i2cget.py").exists(), "i2cget.py must not be present")
        self.assertFalse((ROOT / "i2cset.py").exists(), "i2cset.py must not be present")
        self.assertFalse((SRC_DIR / "i2cget.py").exists(), "src/i2cget.py must not be present")
        self.assertFalse((SRC_DIR / "i2cset.py").exists(), "src/i2cset.py must not be present")

        pure_stdlib = set(sys.stdlib_module_names)
        allowed = pure_stdlib | {
            "srlinux", "cmis", "cmis_ndk_agent", "i2cshark", "tools", "sdk_protos", "grpc", "gnmi"
        }
        for rel in (
            "src/cmis.py",
            "src/cmis_ndk_agent.py",
            "src/i2cshark.py",
            "tools/build_dist.py",
            "tools/pdf2schema.py",
            "tools/embed_schema.py",
            "tools/extract_bus_tables.py",
            "tests/test_cmis.py",
        ):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, allowed, f"Non-stdlib import '{top}' in {rel}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".")[0]
                    self.assertIn(top, allowed, f"Non-stdlib import '{top}' in {rel}")

    def test_raw_offsets_and_raw_hex_decimal_values(self):
        # 1. Hex/decimal page + bit-sliced offset matches exact CMIS schema field
        p_slice_hex = cmis._cms_build_plan(self.schema, "0x10", "0xa2[7:4]", "0x3", interface="ethernet-1/4")
        p_slice_dec = cmis._cms_build_plan(self.schema, "16", "162.7-4", "3", interface="ethernet-1/4")
        self.assertEqual(p_slice_hex["field"]["name"], "OutputEqPreCursorTargetRx2")
        self.assertEqual(p_slice_dec["field"]["name"], "OutputEqPreCursorTargetRx2")
        self.assertIn("1.5dB", p_slice_hex["value_label"])
        self.assertIn("i2cset -y -m 0xf0 14 0x50 0xa2 0x30 b", [s["command"] for s in p_slice_hex["steps"]])

        # 2. Full-byte raw offset write decodes packed bitfields and enables lanes 1 and 2 (0x03).
        p_byte = cmis._cms_build_plan(self.schema, "0x10", "0xa2", "0x35", interface="ethernet-1/4")
        cmds_byte = [s["command"] for s in p_byte["steps"]]
        self.assertIn("i2cset -y 14 0x50 0xa2 0x35 b", cmds_byte)
        self.assertIn("i2cset -y 14 0x50 0x90 0x03 b", cmds_byte)
        self.assertIn("1.5dB", p_byte["value_label"])
        self.assertIn("2.5dB", p_byte["value_label"])

        # 3. Reject full-byte raw write containing a reserved nibble (0x9 in bits 7..4).
        with self.assertRaisesRegex(cmis._CmsError, "Reserved in Table 6-7"):
            cmis._cms_build_plan(self.schema, "0x10", "0xa2", "0x95")

        # 4. Reject raw offset write to a read-only register (00h:0x81 VendorName).
        with self.assertRaisesRegex(cmis._CmsError, "read-only"):
            cmis._cms_build_plan(self.schema, "00h", "0x81", "0x41")

        # 5. Route '00h' offset < 128 to Lower Memory without PageSelect (0x7f).
        p_low = cmis._cms_build_plan(self.schema, "00h", "0x1a.4", "1", interface="ethernet-1/1")
        self.assertEqual(p_low["page"], "lower")
        self.assertEqual(p_low["field"]["name"], "LowPwrRequestSW")
        self.assertFalse(any("0x7f" in s["command"] for s in p_low["steps"]))

        # 6. Encode two's-complement hex values (-12 and -150) on S16 fields.
        p_s16 = cmis._cms_build_plan(self.schema, "18", "0x88-0x89", "0xfff4", interface="ethernet-1/2")
        self.assertEqual(p_s16["field"]["name"], "ChannelNumberTx1")
        self.assertEqual(p_s16["value"], -12)
        self.assertEqual(p_s16["encoded_bytes"], ["0xff", "0xf4"])

        p_dbm_hex = cmis._cms_build_plan(self.schema, "12h", "TargetOutputPowerTx1", "0xff6a", interface="ethernet-1/1")
        self.assertEqual(p_dbm_hex["value"], -150)
        self.assertIn("-1.5 dBm", p_dbm_hex["value_label"])

        # 7. Vendor custom page 0xb0 raw byte write succeeds; Reserved page 0x07 is rejected
        p_cust = cmis._cms_build_plan(self.schema, "0xb0", "0x80", "0x42", interface="ethernet-1/1")
        self.assertIn("i2cset -y 11 0x50 0x7f 0xb0 b", [s["command"] for s in p_cust["steps"]])
        self.assertIn("i2cset -y 11 0x50 0x80 0x42 b", [s["command"] for s in p_cust["steps"]])
        with self.assertRaisesRegex(cmis._CmsError, "Reserved in OIF-CMIS-05.2 Table 8-1"):
            cmis._cms_build_plan(self.schema, "0x07", "0x80", "0x01")

    def test_info_report_and_byte_decoder(self):
        rep_ov = cmis._cms_build_info_report(self.schema, interface="ethernet-1/4")
        self.assertIn("CMIS 5.2 Interface Info : ethernet-1/4 (i2c-bus=14", rep_ov)

        rep_dec = cmis._cms_build_info_report(
            self.schema, page_token="10h", target_token="0xa2", decode_raw="0x35", interface="ethernet-1/4"
        )
        self.assertIn("OutputEqPreCursorTargetRx2", rep_dec)
        self.assertIn("1.5dB (code 3 / 0x3)", rep_dec)
        self.assertIn("2.5dB (code 5 / 0x5)", rep_dec)

        rep_mod = cmis._cms_build_info_report(
            self.schema, page_token="lower", target_token="0x03", decode_raw="0x06", interface="ethernet-1/1"
        )
        self.assertIn("ModuleReady (code 3 / 0x3)", rep_mod)

    def test_ndk_textblob_evaluator(self):
        state, errs = cmis_ndk_agent.evaluate_interface_cmis(
            self.schema,
            "ethernet-1/1",
            [
                "10h OutputEqPreCursorTargetRx2 3",
                "12h ChannelNumberTx1 -12",
            ],
            mode="echo",
        )
        self.assertEqual(errs, [])
        self.assertTrue(state["summary"].startswith("OK: 2 entry(s)"))
        self.assertEqual(len(state["entry"]["10h OutputEqPreCursorTargetRx2 3"]["rendered_command"]), 10)

        # Invalid entry produces clean structured error
        state_bad, errs_bad = cmis_ndk_agent.evaluate_interface_cmis(
            self.schema,
            "ethernet-1/1",
            ["00h VendorName HACK"],
            mode="echo",
        )
        self.assertEqual(len(errs_bad), 1)
        self.assertFalse(state_bad["entry"]["00h VendorName HACK"]["valid"])


class VirtualCmisTransceiver:
    """In-memory banked CMIS 4.x / 5.x transceiver backing mocked /dev/i2c-N ioctls."""

    def __init__(
        self,
        mod_id: int = 0x18,  # QSFP-DD
        cmis_rev_byte: int = 0x52,  # CMIS 5.2
        flat_mem: bool = False,
        vendor_sn: str = "NOKIA-52-001",
        present: bool = True,
        funcs: int = cmis._CMS_I2C_DEFAULT_FUNCS | cmis._CMS_I2C_FUNC_I2C,
    ):
        self.lock = threading.Lock()
        self.present = present
        self.funcs = funcs
        self.lower = bytearray(128)
        self.pages: dict[tuple[int, int], bytearray] = {}
        self.transient_enxio_remaining = 0
        self.inject_drift_once_to_page: int | None = None
        self.rdwr_write_nmsgs_seen: list[int] = []
        self.atomic_7e_7f_writes = 0
        self.configure_optic(
            mod_id=mod_id,
            cmis_rev_byte=cmis_rev_byte,
            flat_mem=flat_mem,
            vendor_sn=vendor_sn,
            present=present,
        )

    def configure_optic(
        self,
        mod_id: int = 0x18,
        cmis_rev_byte: int = 0x52,
        flat_mem: bool = False,
        vendor_sn: str = "NOKIA-52-001",
        present: bool = True,
    ) -> None:
        with self.lock:
            self.present = present
            self.lower[:] = b"\x00" * 128
            self.pages.clear()
            if not present:
                return
            self.lower[0x00] = mod_id
            self.lower[0x01] = cmis_rev_byte
            self.lower[0x02] = 0x80 if flat_mem else 0x00
            self.lower[0x03] = 0x06  # ModuleReady (code 3 in bits 3..1)
            # Simulate sr_device_mgr leaving Bank=1, Page=11h selected
            self.lower[0x7E] = 0x01
            self.lower[0x7F] = 0x11

            # Page 00h Upper: VendorSN at 166..181 (0xa6..0xb5)
            p00 = self._upper(0, 0x00)
            sn_raw = vendor_sn.encode("ascii")[:16].ljust(16, b" ")
            p00[166 - 128 : 182 - 128] = sn_raw

            # Page 01h: Advertise Rx Output Eq Pre-Cursor capability at 01h:162 bits 4-3
            p01 = self._upper(0, 0x01)
            p01[162 - 128] = 0x18

            # Page 10h: Pre-populate lane-1 nibble of 0xa2 with 0x05 so masked RMW preservation is tested
            p10 = self._upper(0, 0x10)
            p10[0xA2 - 128] = 0x05

            # Page 11h: Default ConfigStatus bytes 202..205 (0xca..0xcd) = 0x11 (ConfigSuccess)
            p11 = self._upper(0, 0x11)
            for off in range(0xCA, 0xCE):
                p11[off - 128] = 0x11

    def _upper(self, bank: int, page: int) -> bytearray:
        # Unbanked pages 00h..04h ignore bank select per CMIS memory map
        eff_bank = 0 if page in (0x00, 0x01, 0x02, 0x03, 0x04) else bank
        key = (eff_bank, page)
        if key not in self.pages:
            self.pages[key] = bytearray(128)
        return self.pages[key]

    def read_reg(self, reg: int) -> int:
        reg &= 0xFF
        if reg < 0x80:
            return self.lower[reg]
        bank = self.lower[0x7E]
        page = self.lower[0x7F]
        val = self._upper(bank, page)[reg - 0x80]
        if self.inject_drift_once_to_page is not None:
            self.lower[0x7F] = self.inject_drift_once_to_page
            self.inject_drift_once_to_page = None
        return val

    def write_regs(self, start_reg: int, values: list[int]) -> None:
        if start_reg == 0x7E and len(values) == 2:
            self.atomic_7e_7f_writes += 1
        for idx, b in enumerate(values):
            r = (start_reg + idx) & 0xFF
            v = b & 0xFF
            if r < 0x80:
                self.lower[r] = v
            else:
                bank = self.lower[0x7E]
                page = self.lower[0x7F]
                self._upper(bank, page)[r - 0x80] = v
                if self.inject_drift_once_to_page is not None:
                    self.lower[0x7F] = self.inject_drift_once_to_page
                    self.inject_drift_once_to_page = None

    def handle_ioctl(self, request: int, arg):
        with self.lock:
            if request == cmis._CMS_I2C_FUNCS:
                arg.value = self.funcs
                return 0
            if request == cmis._CMS_I2C_SLAVE_FORCE or request == cmis._CMS_I2C_SLAVE:
                if int(arg) != 0x50:
                    raise OSError(errno.ENXIO, "unexpected chip addr")
                if request == cmis._CMS_I2C_SLAVE and getattr(self, "driver_busy", False):
                    raise OSError(errno.EBUSY, "Device or resource busy (bound to optoe)")
                return 0
            if not self.present:
                raise OSError(errno.ENXIO, "No such device or address (cage empty)")
            if self.transient_enxio_remaining > 0:
                self.transient_enxio_remaining -= 1
                raise OSError(errno.ENXIO, "transient EEPROM ACK-poll NACK")

            if request == cmis._CMS_I2C_SMBUS:
                reg = int(arg.command)
                sz = int(arg.size)
                rw = int(arg.read_write)
                data = arg.data.contents if bool(arg.data) else None
                if sz == 1:  # I2C_SMBUS_BYTE
                    if rw == cmis._CMS_I2C_SMBUS_READ:
                        cur_ptr = getattr(self, "_cur_reg_ptr", 0)
                        data.byte = self.read_reg(cur_ptr)
                    else:
                        self._cur_reg_ptr = reg
                    return 0
                if sz == cmis._CMS_I2C_SMBUS_BYTE_DATA:
                    if rw == cmis._CMS_I2C_SMBUS_READ:
                        data.byte = self.read_reg(reg)
                    else:
                        self.write_regs(reg, [int(data.byte)])
                    return 0
                if sz == 3:  # I2C_SMBUS_WORD_DATA
                    if rw == cmis._CMS_I2C_SMBUS_READ:
                        lo = self.read_reg(reg)
                        hi = self.read_reg(reg + 1)
                        data.word = lo | (hi << 8)
                    else:
                        w = int(data.word)
                        self.write_regs(reg, [w & 0xFF, (w >> 8) & 0xFF])
                    return 0
                if sz == cmis._CMS_I2C_SMBUS_I2C_BLOCK_DATA:
                    blen = int(data.block[0])
                    if rw == cmis._CMS_I2C_SMBUS_READ:
                        for i in range(blen):
                            data.block[i + 1] = self.read_reg(reg + i)
                    else:
                        vals = [int(data.block[i + 1]) for i in range(blen)]
                        self.write_regs(reg, vals)
                    return 0
                raise OSError(errno.EOPNOTSUPP, f"unsupported smbus size {sz}")

            if request == cmis._CMS_I2C_RDWR:
                nmsgs = int(arg.nmsgs)
                if nmsgs == 1:
                    msg0 = arg.msgs[0]
                    ln = int(msg0.len)
                    if not (int(msg0.flags) & cmis._CMS_I2C_M_RD):
                        self.rdwr_write_nmsgs_seen.append(1)
                        raw = [int(msg0.buf[i]) for i in range(ln)]
                        if ln == 1:
                            self._cur_reg_ptr = raw[0]
                        else:
                            self.write_regs(raw[0], raw[1:])
                        return 0
                    if ln == 1:
                        msg0.buf[0] = self.read_reg(getattr(self, "_cur_reg_ptr", 0))
                        return 0
                elif nmsgs == 2:
                    msg0, msg1 = arg.msgs[0], arg.msgs[1]
                    if not (int(msg0.flags) & cmis._CMS_I2C_M_RD) and (int(msg1.flags) & cmis._CMS_I2C_M_RD):
                        reg = int(msg0.buf[0])
                        ln = int(msg1.len)
                        for i in range(ln):
                            msg1.buf[i] = self.read_reg(reg + i)
                        return 0
                    self.rdwr_write_nmsgs_seen.append(nmsgs)
                raise OSError(errno.EINVAL, f"unexpected I2C_RDWR nmsgs={nmsgs}")

            raise OSError(errno.EINVAL, f"unknown ioctl 0x{request:x}")


class _MockI2cEnvironment:
    """Context manager patching cmis._cms_fcntl.ioctl and /dev/i2c-N files in a temp directory."""

    def __init__(self, buses: dict[int, VirtualCmisTransceiver], platform: str = "7220 IXR-H5-64D"):
        self.buses = buses
        self.platform = platform
        self._tmpdir: tempfile.TemporaryDirectory | None = None
        self._orig_ioctl = None
        self._orig_env: dict[str, str | None] = {}
        self._fd_to_bus: dict[int, int] = {}
        self._orig_open = None
        self._orig_close = None

    def __enter__(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="cmis-i2c-test-")
        tdir = Path(self._tmpdir.name)
        dev_prefix = str(tdir / "i2c-")
        for bus_num in self.buses:
            (tdir / f"i2c-{bus_num}").write_bytes(b"\x00")

        for k in ("CMIS_PLATFORM", "CMIS_I2C_DEV_PREFIX", "CMIS_WORKER_SOCK", "CMIS_LOCK_FILE"):
            self._orig_env[k] = os.environ.get(k)

        os.environ["CMIS_PLATFORM"] = self.platform
        os.environ["CMIS_I2C_DEV_PREFIX"] = dev_prefix
        os.environ["CMIS_WORKER_SOCK"] = str(tdir / "cmis.sock")
        os.environ["CMIS_LOCK_FILE"] = str(tdir / "cmis.lock")

        self._orig_open = cmis._cms_os.open
        self._orig_close = cmis._cms_os.close
        self._orig_ioctl = cmis._cms_fcntl.ioctl
        fd_map = self._fd_to_bus
        buses = self.buses
        orig_open = self._orig_open
        orig_close = self._orig_close
        orig_ioctl = self._orig_ioctl

        def _patched_open(path, flags, *args, **kwargs):
            fd = orig_open(path, flags, *args, **kwargs)
            sp = str(path)
            if sp.startswith(dev_prefix):
                bus_id = int(sp[len(dev_prefix) :])
                fd_map[fd] = bus_id
            return fd

        def _patched_close(fd):
            fd_map.pop(fd, None)
            return orig_close(fd)

        def _patched_ioctl(fd, req, arg=0, mutate_flag=True):
            if fd in fd_map:
                return buses[fd_map[fd]].handle_ioctl(req, arg)
            return orig_ioctl(fd, req, arg, mutate_flag)

        cmis._cms_os.open = _patched_open
        cmis._cms_os.close = _patched_close
        cmis._cms_fcntl.ioctl = _patched_ioctl
        return tdir

    def __exit__(self, exc_type, exc, tb):
        cmis._cms_os.open = self._orig_open
        cmis._cms_os.close = self._orig_close
        cmis._cms_fcntl.ioctl = self._orig_ioctl
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if self._tmpdir is not None:
            self._tmpdir.cleanup()


class TestCmisHardwareAndDaemon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = cmis._cms_load_schema()

    def test_7220_ixr_platform_bus_tables_and_fail_closed(self):
        tables_json = json.loads((ROOT / "schemas" / "platform_bus_tables.json").read_text(encoding="utf-8"))
        self.assertEqual(len(tables_json["platforms"]), 14)
        self.assertEqual(set(tables_json["platforms"].keys()), set(cmis._CMS_PLATFORM_BUS_TABLES.keys()))

        # Spot-check non-linear Nokia 7220 IXR hardware port -> I2C bus tables extracted from libsr_device_mgr_lib.so
        cases = [
            ("7220 IXR-D2L", "ethernet-1/1", 21),
            ("7220 IXR-D2L", "ethernet-1/2", 20),
            ("7220 IXR-D2L", "ethernet-1/5", 26),
            ("7220 IXR-D2L", "ethernet-1/6", 24),
            ("7220 IXR-D5", "ethernet-1/1", 15),
            ("7220 IXR-D5", "ethernet-1/34", 48),
            ("7220 IXR-H3", "ethernet-1/1", 46),  # SFP+ management optic
            ("7220 IXR-H3", "ethernet-1/3", 14),  # First QSFP-DD port
            ("7220 IXR-H5-32D", "ethernet-1/3", 18),
            ("7220 IXR-H5-64D", "ethernet-1/4", 19),
            ("7220 IXR-H5-64D", "ethernet-1/4/2", 19),  # Normalize breakout interface to physical port.
            ("7220 IXR-H5-64D", "ethernet-1/33", 16),
            ("7220 IXR-H5-64O", "ethernet-1/33", 47),  # Bottom-row odd/even swap
            ("7220 IXR-H5-64O", "ethernet-1/34", 46),
            ("7220 IXR-H6-128", "ethernet-1/1", 5),
            ("7220 IXR-H6-128", "ethernet-1/128", 132),
        ]
        for sku, port, expected_bus in cases:
            bus, src, sysfs_ep, verified = cmis._cms_resolve_bus_ext(port, explicit_platform=sku)
            self.assertEqual(bus, expected_bus, f"{sku} {port} expected bus {expected_bus}, got {bus}")
            self.assertTrue(verified)
            self.assertIsNone(sysfs_ep)
            self.assertIn(sku, src)

        # 7220 IXR-H4 uses PCIe UDB/LDB FPGA sysfs eeprom paths
        _b, src_h4, sysfs_h4, ver_h4 = cmis._cms_resolve_bus_ext("ethernet-1/33", explicit_platform="7220 IXR-H4")
        self.assertTrue(ver_h4)
        self.assertEqual(sysfs_h4, "/sys/bus/platform/drivers/pcie_ldb_fpga_device/pcie_ldb_fpga_device.0/eeprom")
        self.assertIn("7220 IXR-H4", src_h4)

        # Out-of-range port for known platform is caught immediately
        with self.assertRaisesRegex(cmis._CmsError, "out of range for 7220 IXR-D5"):
            cmis._cms_resolve_bus_ext("ethernet-1/99", explicit_platform="7220 IXR-D5")

        # Custom bus_map.json override takes priority over static platform tables
        with tempfile.TemporaryDirectory() as td:
            bmap = Path(td) / "bus_map.json"
            bmap.write_text(json.dumps({"ethernet-1/4": 77}), encoding="utf-8")
            old_bmap = cmis._CMS_BUS_MAP_FILE
            try:
                cmis._CMS_BUS_MAP_FILE = str(bmap)
                bus_ov, src_ov, _, ver_ov = cmis._cms_resolve_bus_ext(
                    "ethernet-1/4/1", explicit_platform="7220 IXR-H5-64D"
                )
                self.assertEqual(bus_ov, 77)
                self.assertTrue(ver_ov)
                self.assertIn("bus_map.json", src_ov)
            finally:
                cmis._CMS_BUS_MAP_FILE = old_bmap

        # Fail-closed safety: live native mode refuses unverified default (10 + port) guess
        unverified_plan = cmis._cms_build_plan(
            self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4"
        )
        self.assertFalse(unverified_plan["is_verified_hw"])
        with self.assertRaisesRegex(cmis._CmsError, "cannot verify hardware I2C bus"):
            cmis._cms_execute_plan(unverified_plan, mode="native", via_daemon=False)

    def test_cmis_4x_compatibility_overlay(self):
        # 1. Verify CMIS 4.x vs 5.x GridSpacingTx code mapping (33GHz <-> 75GHz).
        p5_75 = cmis._cms_build_plan(self.schema, "12h", "GridSpacingTx1", "75GHz", cmis_rev="5.2")
        p4_75 = cmis._cms_build_plan(self.schema, "12h", "GridSpacingTx1", "75GHz", cmis_rev="4.0")
        self.assertEqual(p5_75["value"], 7)
        self.assertIn("0x80 0x70 b", " | ".join(s["command"] for s in p5_75["steps"]))
        self.assertEqual(p4_75["value"], 6)
        self.assertIn("0x80 0x60 b", " | ".join(s["command"] for s in p4_75["steps"]))

        p5_33 = cmis._cms_build_plan(self.schema, "12h", "GridSpacingTx1", "33GHz", cmis_rev="5.2")
        p4_33 = cmis._cms_build_plan(self.schema, "12h", "GridSpacingTx1", "33GHz", cmis_rev="4.1")
        self.assertEqual(p5_33["value"], 6)
        self.assertEqual(p4_33["value"], 7)

        # Info decoder reflects 4.0 vs 5.2 GridSpacing meaning on raw byte 0x60
        rep4 = cmis._cms_build_info_report(
            self.schema, "12h", "GridSpacingTx1", decode_raw="0x60", cmis_rev="4.0", live_read=False
        )
        rep5 = cmis._cms_build_info_report(
            self.schema, "12h", "GridSpacingTx1", decode_raw="0x60", cmis_rev="5.2", live_read=False
        )
        self.assertIn("75GHz (code 6 / 0x6)", rep4)
        self.assertIn("33GHz (code 6 / 0x6)", rep5)

        # 2. CMIS 4.0 legacy datasheet field aliases resolve cleanly (including byte-wide SCS0/SCS1 Apply_Immediate)
        p_lp = cmis._cms_build_plan(self.schema, "lower", "ForceLowPwr", "enable", cmis_rev="4.0")
        self.assertEqual(p_lp["field"]["name"], "LowPwrRequestSW")
        p_app = cmis._cms_build_plan(self.schema, "10h", "Apply_Immediate", "0x03", cmis_rev="4.0")
        self.assertEqual(p_app["field"]["byte_start"], 0x90)
        p_app1 = cmis._cms_build_plan(
            self.schema, "10h", "Apply_Immediate", "0x03", control_set="scs1", cmis_rev="4.0"
        )
        self.assertEqual(p_app1["field"]["byte_start"], 0xB3)

        # 3. Minimum CMIS revision gating rejects 5.0/5.1 pages & registers on 4.0 optics
        with self.assertRaisesRegex(cmis._CmsUnsupportedError, r"requires CMIS 5\.1\+"):
            cmis._cms_build_plan(self.schema, "16h", "NPIDLane1", "1", cmis_rev="4.0")
        with self.assertRaisesRegex(cmis._CmsUnsupportedError, r"requires CMIS 5\.1\+"):
            cmis._cms_build_plan(self.schema, "16h", "NPIDLane1", "1", cmis_rev="5.0")
        with self.assertRaisesRegex(cmis._CmsUnsupportedError, r"requires CMIS 5\.0\+"):
            cmis._cms_build_plan(self.schema, "lower", "ModuleFaultCause", "read", cmis_rev="4.0")
        with self.assertRaisesRegex(cmis._CmsUnsupportedError, "pre-4.0"):
            cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", cmis_rev="3.0")

    def test_native_ioctl_engine_paged_transceiver_and_drift_guard(self):
        optic = VirtualCmisTransceiver(cmis_rev_byte=0x52)
        # Bus 19 = ethernet-1/4 on 7220 IXR-H5-64D
        with _MockI2cEnvironment({19: optic}, platform="7220 IXR-H5-64D"):
            # 1. Full 10-step banked Page 10h RMW + atomic [0x7e, bank, page] +ACK-poll retry + PageSelect restore
            optic.transient_enxio_remaining = 2
            plan = cmis._cms_build_plan(
                self.schema, "10h", "OutputEqPreCursorTargetRx2", "1.5dB", interface="ethernet-1/4"
            )
            self.assertEqual(plan["bus"], 19)
            self.assertTrue(plan["is_verified_hw"])
            cmis._cms_execute_plan(plan, mode="auto", schema=self.schema, via_daemon=False)

            self.assertEqual(plan["execution"]["mode"], "native")
            self.assertTrue(plan["execution"]["all_succeeded"])
            self.assertEqual(plan["execution"]["detected_cmis_rev"], "5.2")
            self.assertGreaterEqual(optic.atomic_7e_7f_writes, 1)
            # Preserve low nibble 0x05 while updating high nibble to 0x30 (0x35).
            self.assertEqual(optic._upper(0, 0x10)[0xA2 - 128], 0x35)
            # ApplyImmediate (10h:0x90) sets lane 2 bit 0x02.
            self.assertEqual(optic._upper(0, 0x10)[0x90 - 128], 0x02)
            # Bank and Page restore to (0x01, 0x11).
            self.assertEqual(optic.lower[0x7E], 0x01)
            self.assertEqual(optic.lower[0x7F], 0x11)

            # 2. Pure-I2C adapter fallback uses 1-message STOP-terminated I2C_RDWR writes.
            optic.funcs = cmis._CMS_I2C_FUNC_I2C
            plan_rdwr = cmis._cms_build_plan(
                self.schema, "12h", "ChannelNumberTx1", "-12", interface="ethernet-1/4"
            )
            cmis._cms_execute_plan(plan_rdwr, mode="native", schema=self.schema, via_daemon=False)
            self.assertEqual(optic._upper(0, 0x12)[0x88 - 128 : 0x8A - 128], bytearray([0xFF, 0xF4]))
            self.assertTrue(optic.rdwr_write_nmsgs_seen)
            self.assertTrue(all(n == 1 for n in optic.rdwr_write_nmsgs_seen))
            optic.funcs = cmis._CMS_I2C_DEFAULT_FUNCS | cmis._CMS_I2C_FUNC_I2C

            # 3. Retry cleanly when 0x7f PageSelect drifts during a transaction.
            optic.inject_drift_once_to_page = 0x11
            plan_drift = cmis._cms_build_plan(
                self.schema, "10h", "OutputEqPreCursorTargetRx2", "2.5dB", interface="ethernet-1/4"
            )
            cmis._cms_execute_plan(plan_drift, mode="native", schema=self.schema, via_daemon=False)
            self.assertEqual(plan_drift["execution"]["page_drift_retries"], 1)
            self.assertEqual(optic._upper(0, 0x10)[0xA2 - 128], 0x55)

            # 4. Adapt 75GHz from 0x70 (CMIS 5.x) to 0x60 (CMIS 4.0) on live CMIS 4.0 optics.
            optic.configure_optic(cmis_rev_byte=0x40, vendor_sn="ZR400-40")
            # CMIS 4.0 permits ConfigStatus = 0x00 (ConfigUndefined).
            optic._upper(0, 0x11)[0xCA - 128] = 0x00
            plan_40 = cmis._cms_build_plan(
                self.schema, "12h", "GridSpacingTx1", "75GHz", interface="ethernet-1/4"
            )
            # Static default encodes CMIS 5.2 (code 7); live execution remaps to CMIS 4.0 (code 6).
            self.assertEqual(plan_40["value"], 7)
            cmis._cms_execute_plan(plan_40, mode="auto", schema=self.schema, via_daemon=False)
            self.assertEqual(plan_40["value"], 6)
            self.assertEqual(optic._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x60)

            # Live readback decodes 0x60 as 75GHz for CMIS 4.0.
            live_rep = cmis._cms_build_info_report(
                self.schema, "12h", "GridSpacingTx1", interface="ethernet-1/4", live_read=True
            )
            self.assertIn("live transceiver read (CMIS 4.0)", live_rep)
            self.assertIn("75GHz (code 6 / 0x6)", live_rep)

            # 5. Zero capability advertisement aborts before modifying target register.
            optic.configure_optic(cmis_rev_byte=0x52)
            optic._upper(0, 0x01)[162 - 128] = 0x00  # Clear Rx Pre-Cursor advertisement
            plan_noadv = cmis._cms_build_plan(
                self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4"
            )
            with self.assertRaisesRegex(cmis._CmsUnsupportedError, "capability advertisement 01h:162.4-3 is 0"):
                cmis._cms_execute_plan(plan_noadv, mode="native", schema=self.schema, via_daemon=False)
            self.assertEqual(optic._upper(0, 0x10)[0xA2 - 128], 0x05)

            # 6. ConfigStatus rejection nibble (0x3 = ConfigRejectedInvalidAppSel on lane 2 -> 0x31) raises _CmsUnsupportedError
            optic.configure_optic(cmis_rev_byte=0x52)
            optic._upper(0, 0x11)[0xCA - 128] = 0x31
            plan_rej = cmis._cms_build_plan(
                self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4"
            )
            with self.assertRaisesRegex(cmis._CmsUnsupportedError, "ConfigRejectedInvalidAppSel"):
                cmis._cms_execute_plan(plan_rej, mode="native", schema=self.schema, via_daemon=False)

            # 7. Flat-Memory DAC rejects Upper Page 10h, allows Lower Memory LowPwrRequestSW
            optic.configure_optic(cmis_rev_byte=0x52, flat_mem=True)
            with self.assertRaisesRegex(cmis._CmsUnsupportedError, "Flat-Memory"):
                cmis._cms_execute_plan(
                    cmis._cms_build_plan(self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4"),
                    mode="native",
                    schema=self.schema,
                    via_daemon=False,
                )
            p_dac_low = cmis._cms_build_plan(self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/4")
            cmis._cms_execute_plan(p_dac_low, mode="native", schema=self.schema, via_daemon=False)
            self.assertEqual(optic.lower[0x1A] & 0x10, 0x10)

            # 8. Non-CMIS QSFP28 (SFF-8636, ID=0x11) rejected cleanly
            optic.configure_optic(mod_id=0x11, cmis_rev_byte=0x08)
            with self.assertRaisesRegex(cmis._CmsUnsupportedError, "QSFP28 \\(SFF-8636\\)"):
                cmis._cms_execute_plan(
                    cmis._cms_build_plan(self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/4"),
                    mode="native",
                    schema=self.schema,
                    via_daemon=False,
                )

        # 9. 256-byte sysfs eeprom backend (7220 IXR-H4 pread/pwrite path)
        with tempfile.TemporaryDirectory() as td:
            ep = Path(td) / "eeprom"
            buf = bytearray(256)
            buf[0x00] = 0x18
            buf[0x01] = 0x52
            buf[0x03] = 0x06
            ep.write_bytes(bytes(buf))
            p_sys = cmis._cms_build_plan(self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/1")
            p_sys["sysfs_eeprom"] = str(ep)
            p_sys["is_verified_hw"] = True
            cmis._cms_execute_plan(p_sys, mode="auto", schema=self.schema, via_daemon=False)
            self.assertEqual(ep.read_bytes()[0x1A] & 0x10, 0x10)

    def test_global_worker_queue_unix_socket_and_hotswap_reapply(self):
        optic1 = VirtualCmisTransceiver(cmis_rev_byte=0x52, vendor_sn="NOKIA-52-A")
        optic4 = VirtualCmisTransceiver(cmis_rev_byte=0x52, vendor_sn="NOKIA-52-B")
        # H5-64D: ethernet-1/1 -> bus 14, ethernet-1/4 -> bus 19
        with _MockI2cEnvironment({14: optic1, 19: optic4}, platform="7220 IXR-H5-64D") as tdir:
            sock_path = str(tdir / "cmis.sock")
            published: dict[str, dict | None] = {}

            worker = cmis_ndk_agent.CmisWorkerEngine(schema=self.schema).start()
            cfg_mgr = cmis_ndk_agent.CmisConfigManager(
                schema=self.schema,
                worker=worker,
                mode="auto",
                publish_cb=lambda k, st: published.__setitem__(k, st),
            )
            sock_srv = cmis_ndk_agent.CmisUnixSocketServer(
                worker=worker, sock_path=sock_path, hotswap_cb=cfg_mgr.check_hotswaps
            )
            self.assertTrue(sock_srv.start())
            try:
                # --- Part A: 8 concurrent client threads submitting overlapping CMIS jobs via Unix socket ---
                barrier = threading.Barrier(8)
                thread_errors: list[Exception] = []

                def _client_task(tid: int):
                    try:
                        barrier.wait(timeout=5.0)
                        if tid % 2 == 0:
                            pl = cmis._cms_build_plan(
                                self.schema,
                                "10h",
                                "OutputEqPreCursorTargetRx2",
                                str(tid % 8),
                                interface="ethernet-1/4",
                            )
                        else:
                            pl = cmis._cms_build_plan(
                                self.schema,
                                "12h",
                                "ChannelNumberTx1",
                                str(-10 - tid),
                                interface="ethernet-1/4",
                            )
                        cmis._cms_execute_plan(pl, mode="auto", schema=self.schema, via_daemon=True)
                        if not pl["execution"]["all_succeeded"]:
                            raise AssertionError("execution did not succeed")
                    except Exception as exc:  # noqa: BLE001
                        thread_errors.append(exc)

                threads = [threading.Thread(target=_client_task, args=(i,)) for i in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10.0)

                self.assertEqual(thread_errors, [])
                self.assertEqual(worker.max_concurrent_observed, 1)
                jobs = list(worker.recent_jobs)
                self.assertEqual(len(jobs), 8)
                for idx in range(1, len(jobs)):
                    self.assertGreaterEqual(
                        jobs[idx]["start_ns"],
                        jobs[idx - 1]["end_ns"],
                        "Jobs overlapped in worker queue",
                    )

                # Part B: Commit, optic hot-swap re-apply, and capability warning logs.
                k_grid = '.interface{.name=="ethernet-1/1"}.cmis{.entry=="12h GridSpacingTx1 75GHz"}'
                k_np = '.interface{.name=="ethernet-1/1"}.cmis{.entry=="16h NPIDLane1 3"}'

                st_grid = cfg_mgr.apply_commit_entry("ethernet-1/1", "12h GridSpacingTx1 75GHz", js_key=k_grid)
                st_np = cfg_mgr.apply_commit_entry("ethernet-1/1", "16h NPIDLane1 3", js_key=k_np)
                self.assertTrue(st_grid["valid"])
                self.assertTrue(st_np["valid"])
                self.assertEqual(optic1._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x70)  # CMIS 5.2 75GHz = 0x70.
                self.assertEqual((optic1._upper(0, 0x16)[0x80 - 128] >> 1) & 0x07, 3)

                # 1) Remove transceiver from ethernet-1/1.
                optic1.configure_optic(present=False)
                res_rm = cfg_mgr.check_hotswaps()
                self.assertEqual(res_rm["removed_ports"], ["ethernet-1/1"])
                self.assertFalse(published[k_grid]["valid"])
                self.assertTrue(published[k_grid]["status"].startswith("PENDING_TRANSCEIVER:"))

                # 2) Insert CMIS 4.0 optic: 75GHz maps to 0x60; 16h logs WARNING.
                optic1.configure_optic(cmis_rev_byte=0x40, vendor_sn="ZR400-40-SWAP")
                with self.assertLogs("cmis_ndk_agent", level="WARNING") as cm_logs:
                    res_swap40 = cfg_mgr.check_hotswaps()
                self.assertEqual(res_swap40["reapplied_ports"], ["ethernet-1/1"])
                self.assertTrue(published[k_grid]["valid"])
                self.assertIn("CMIS 4.0", published[k_grid]["status"])
                self.assertEqual(optic1._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x60)  # Remapped to CMIS 4.0 0x60.

                self.assertFalse(published[k_np]["valid"])
                self.assertTrue(published[k_np]["status"].startswith("UNSUPPORTED_BY_TRANSCEIVER:"))
                self.assertIn("requires CMIS 5.1+", published[k_np]["status"])
                self.assertTrue(any("does not support CMIS config '16h NPIDLane1 3'" in m for m in cm_logs.output))

                # 3) Insert SFF-8636 QSFP28: both entries log WARNING and report UNSUPPORTED.
                optic1.configure_optic(mod_id=0x11, cmis_rev_byte=0x08)
                with self.assertLogs("cmis_ndk_agent", level="WARNING") as cm_logs2:
                    cfg_mgr.check_hotswaps()
                self.assertFalse(published[k_grid]["valid"])
                self.assertIn("QSFP28 (SFF-8636)", published[k_grid]["status"])
                self.assertGreaterEqual(len(cm_logs2.output), 2)
            finally:
                sock_srv.stop()
                worker.stop()

    def test_ddm_phase_tracker_plus_minus_2s_guard_window(self):
        # 1. Exact +/- 2.0s (4.0s total) exclusion window math across a 60.0s DdmPoller cycle
        tr = cmis_ndk_agent.DdmPhaseTracker(
            period_sec=60.0, guard_half_window_sec=2.0, max_anchor_age_sec=600.0
        )
        # Before any DDM publish is observed, wait is 0.0s
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1000.0), 0.0)

        tr.record_ddm_tick("ethernet-1/4", tick_mono=1000.0)
        # Coalescing: sibling leaves from the same PublishXceiverMonitorInfoIdb burst (<2s) do NOT shift anchor
        tr.record_ddm_tick("ethernet-1/4", tick_mono=1000.05)

        # Post-tick +2.0s margin: [0.0s, 2.0s)
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1000.0), 2.0, places=3)
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1001.25), 0.75, places=3)
        # Breakout sub-port inherits physical port anchor
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4/2", now_mono=1001.25), 0.75, places=3)

        # Safe 56-second quiet window: [2.0s, 58.0s).
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1002.0), 0.0)
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1030.0), 0.0)
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1057.99), 0.0)

        # Pre-tick -2.0s margin: [58.0s, 60.0s).
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1058.0), 4.0, places=3)
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1059.25), 2.75, places=3)
        # Verify phase lock across subsequent 60 s cycles.
        self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1119.5), 2.5, places=3)
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1140.0), 0.0)
        # Stale anchor (>600 s) expires.
        self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1700.0), 0.0)

        # 2. Verify CmisWorkerEngine delays Upper Memory inside the guard window but runs Lower Memory immediately.
        optic4 = VirtualCmisTransceiver(cmis_rev_byte=0x52)
        with _MockI2cEnvironment({19: optic4}, platform="7220 IXR-H5-64D"):
            fast_tracker = cmis_ndk_agent.DdmPhaseTracker(
                period_sec=10.0, guard_half_window_sec=0.25, burst_coalesce_sec=0.05
            )
            worker = cmis_ndk_agent.CmisWorkerEngine(schema=self.schema, ddm_tracker=fast_tracker).start()
            try:
                # Record a DDM tick inside the [0.0s, +0.25s) post-tick guard window.
                import time as _t

                fast_tracker.record_ddm_tick("ethernet-1/4", tick_mono=_t.monotonic())
                # Lower memory (unpaged) executes with zero guard wait.
                p_low = cmis._cms_build_plan(
                    self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/4"
                )
                worker.execute_plan(p_low, mode="auto")
                self.assertEqual(p_low["execution"]["ddm_quiet_wait_ms"], 0.0)

                # Upper memory (Page 10h) waits for the remaining ~250 ms guard window.
                fast_tracker.record_ddm_tick("ethernet-1/4", tick_mono=_t.monotonic())
                p_up = cmis._cms_build_plan(
                    self.schema, "10h", "OutputEqPreCursorTargetRx2", "1.5dB", interface="ethernet-1/4"
                )
                worker.execute_plan(p_up, mode="auto")
                self.assertTrue(p_up["execution"]["ddm_phase_locked"])
                self.assertGreaterEqual(p_up["execution"]["ddm_quiet_wait_ms"], 120.0)
                self.assertIn("ddm-guard waited", cmis._cms_render_human(p_up))
            finally:
                worker.stop()

    def test_engineering_lockdown_cmis_0x50_interface_only(self):
        import socket

        optic = VirtualCmisTransceiver(cmis_rev_byte=0x52, vendor_sn="NOKIA-LOCKDOWN")
        with _MockI2cEnvironment({19: optic}, platform="7220 IXR-H5-64D") as tdir:
            # 1. Non-0x50 slave addresses (PCA9548 mux 0x70, PSU PMBus 0x58, SysEEPROM 0x53) are hard-rejected
            for forbidden_addr in (0x70, 0x58, 0x53, 0x48):
                with self.assertRaisesRegex(cmis._CmsError, "locked exclusively to CMIS transceiver address 0x50"):
                    cmis._CmsNativeI2cSession(bus=19, chip_addr=forbidden_addr)

            # 2. Explicit --bus override is allowed ONLY for offline dry-run/echo, NEVER live hardware execution
            p_bus_ov = cmis._cms_build_plan(
                self.schema, "10h", "OutputEqPreCursorTargetRx2", "3", interface="ethernet-1/4", explicit_bus=19
            )
            self.assertFalse(p_bus_ov["is_verified_hw"])
            cmis._cms_execute_plan(p_bus_ov, mode="echo", via_daemon=False)
            self.assertTrue(p_bus_ov["execution"]["all_succeeded"])
            with self.assertRaisesRegex(cmis._CmsError, "arbitrary I2C bus override"):
                cmis._cms_execute_plan(p_bus_ov, mode="native", via_daemon=False)

            # 3. Root daemon Unix socket re-validates plans server-side against forged raw client payloads
            sock_path = str(tdir / "cmis.sock")
            worker = cmis_ndk_agent.CmisWorkerEngine(schema=self.schema).start()
            srv = cmis_ndk_agent.CmisUnixSocketServer(worker=worker, sock_path=sock_path)
            self.assertTrue(srv.start())
            try:
                def raw_rpc(payload: dict) -> dict:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                        cli.connect(sock_path)
                        cli.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                        return json.loads(cli.makefile("r", encoding="utf-8").readline())

                # Attempt A: Reject chip_address 0x58 (PSU PMBus) over Unix socket.
                r_psu = raw_rpc({
                    "action": "execute_plan",
                    "mode": "native",
                    "plan": {"chip_address": "0x58", "interface": "ethernet-1/4", "page": "10h", "steps": []},
                })
                self.assertFalse(r_psu["ok"])
                self.assertIn("locked exclusively to CMIS transceiver address 0x50", r_psu["error"])

                # Attempt B: Reject explicit bus=1 override.
                r_bus = raw_rpc({
                    "action": "execute_plan",
                    "mode": "native",
                    "plan": dict(p_bus_ov),
                })
                self.assertFalse(r_bus["ok"])
                self.assertIn("arbitrary I2C bus override", r_bus["error"])

                # Attempt C: Reject write to Read-Only 00h VendorName via server rebuild.
                r_ro = raw_rpc({
                    "action": "execute_plan",
                    "mode": "native",
                    "plan": {
                        "operation": "write",
                        "interface": "ethernet-1/4",
                        "chip_address": "0x50",
                        "page": "00h",
                        "field_token_input": "VendorName",
                        "raw_value_input": "HACK",
                        "steps": [{"step": 1, "tool": "i2cset", "argv": ["i2cset", "-y", "19", "0x50", "0x81", "0x41", "b"], "command": "x", "reason": "x"}],
                    },
                })
                self.assertFalse(r_ro["ok"])
                self.assertIn("read-only", r_ro["error"])

                # Valid bit-slice write on ethernet-1/4 rebuilds server-side and succeeds via native engine
                p_ok = cmis._cms_build_plan(
                    self.schema, "0x10", "0xa2[7:4]", "0x3", interface="ethernet-1/4"
                )
                cmis._cms_execute_plan(p_ok, mode="live", schema=self.schema, via_daemon=True)
                self.assertEqual(p_ok["execution"]["mode"], "native")
                self.assertEqual(optic._upper(0, 0x10)[0xA2 - 128], 0x35)
            finally:
                srv.stop()
                worker.stop()

    def test_bytecode_and_obfuscated_dist_builder(self):
        import subprocess
        import tarfile
        from tools import build_dist

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # --- 1. Sourceless optimize=2 .pyc distribution ---
            pyc_out = td_path / "dist_pyc"
            prefix_pyc = str(pyc_out / "root/etc/opt/srlinux/cmis")
            meta_pyc = build_dist.build_distribution(pyc_out, fmt="pyc")
            self.assertTrue(Path(meta_pyc["tarball"]).is_file())

            # Verify zero .py source files inside /etc/opt/srlinux/cmis and zero i2cget/i2cset anywhere
            cmis_stage = pyc_out / "root/etc/opt/srlinux/cmis"
            self.assertEqual(list(cmis_stage.glob("*.py")), [])
            self.assertTrue((cmis_stage / "cmis.pyc").is_file())
            self.assertTrue((cmis_stage / "cmis_ndk_agent.pyc").is_file())
            self.assertTrue((cmis_stage / "i2cshark.pyc").is_file())
            self.assertTrue((cmis_stage / "uninstall.sh").is_file())
            # Verify root-only 0700 permissions on cmis_ndk_agent.pyc and 0755 on uninstall.sh in tarball.
            with tarfile.open(meta_pyc["tarball"], "r:gz") as tf:
                names = {m.name: m.mode for m in tf.getmembers()}
            self.assertEqual(names["etc/opt/srlinux/cmis/cmis_ndk_agent.pyc"] & 0o777, 0o700)
            self.assertEqual(names["etc/opt/srlinux/cmis/uninstall.sh"] & 0o777, 0o755)
            self.assertFalse(any("i2cget" in n or "i2cset" in n for n in names))

            # Execute sourceless cmis.pyc directly via python3 -I
            proc_pyc = subprocess.run(
                [
                    sys.executable, "-I", str(cmis_stage / "cmis.pyc"),
                    "10h", "OutputEqPreCursorTargetRx2", "1.5dB",
                    "interface", "ethernet-1/4", "platform", "7220 IXR-H5-64D",
                    "dry-run", "no-save", "json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(proc_pyc.stdout)["bus"], 19)

            # Simulate sr_cli's exact PluginEntryPoint.load() UTF-8 open().read() + exec() against the shim
            shim_src = build_dist.build_sr_cli_pyc_shim(str(cmis_stage / "cmis.pyc"))
            ns: dict = {}
            exec(compile(shim_src, "<sr_cli_plugin_shim>", "exec"), ns, ns)
            self.assertIn("_cms_build_plan", ns)

            # --- 2. Version-independent XOR+zlib+base85 obfuscated distribution ---
            obf_out = td_path / "dist_obf"
            build_dist.build_distribution(obf_out, fmt="obfuscated")
            obf_cmis = obf_out / "root/etc/opt/srlinux/cmis/cmis.py"
            obf_agent = obf_out / "root/etc/opt/srlinux/cmis/cmis_ndk_agent.py"
            obf_txt = obf_cmis.read_text(encoding="utf-8")
            obf_agent_txt = obf_agent.read_text(encoding="utf-8")

            # Verify sensitive internals, register names, and comments are completely absent in plain text
            for secret in ("OutputEqPreCursorTargetRx2", "I2C_SLAVE_FORCE", "DdmPhaseTracker", "CdbIsBusy"):
                self.assertNotIn(secret, obf_txt)
                self.assertNotIn(secret, obf_agent_txt)

            proc_obf = subprocess.run(
                [
                    sys.executable, "-I", str(obf_cmis),
                    "12h", "GridSpacingTx1", "75GHz",
                    "interface", "ethernet-1/1", "cmis-rev", "4.0",
                    "dry-run", "no-save", "json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(proc_obf.stdout)["value"], 6)

            # --- 3. Container auto-discovery ignores non-SR Linux containers (e.g. srl-labs/network-multitool) ---
            fake_ps = "\n".join([
                "clab-nvd-s1\tghcr.io/srl-labs/network-multitool",
                "clab-eda-frr\tquay.io/frrouting/frr:10.7.1",
                "clab-leaf1\tghcr.io/nokia/srlinux:26.10.1",
            ])
            self.assertEqual(
                build_dist._discover_running_srl_container(fake_ps),
                ("clab-leaf1", "ghcr.io/nokia/srlinux:26.10.1"),
            )
            fake_ps_reg = "srl-box\tregistry.srlinux.dev/pub/nokia_srlinux:26.10.1\n"
            self.assertEqual(
                build_dist._discover_running_srl_container(fake_ps_reg),
                ("srl-box", "registry.srlinux.dev/pub/nokia_srlinux:26.10.1"),
            )
            with self.assertRaisesRegex(RuntimeError, "No running Nokia SR Linux container"):
                build_dist._discover_running_srl_container("clab-s1\tghcr.io/srl-labs/network-multitool\n")
            with self.assertRaisesRegex(RuntimeError, "Multiple running SR Linux containers"):
                build_dist._discover_running_srl_container(
                    "srl1\tghcr.io/nokia/srlinux:26.10.1\nsrl2\tregistry.srlinux.dev/pub/nokia_srlinux:26.10.1\n"
                )

    def test_shell_cmis_accepts_sr_cli_syntax_and_unix_flags(self):
        import contextlib
        import io

        def run_cmis_shell(argv: list[str]) -> tuple[int, str]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cmis._cms_main(argv)
            return rc, out.getvalue()

        # 1. Accept sr_cli write syntax in bash without '--' flags.
        rc1, out1 = run_cmis_shell([
            "10h", "OutputEqPreCursorTargetRx2", "1.5dB",
            "interface", "ethernet-1/4", "platform", "7220 IXR-H5-64D",
            "bank", "2", "set", "scs1", "apply", "immediate", "dry-run", "no-save", "json",
        ])
        self.assertEqual(rc1, 0)
        d1 = json.loads(out1)
        self.assertEqual(d1["interface"], "ethernet-1/4")
        self.assertEqual(d1["bus"], 19)
        self.assertEqual(d1["bank"], 2)
        self.assertEqual(d1["control_set"], "SCS1")
        self.assertEqual(d1["execution"]["mode"], "echo")

        # 2. Negative physical unit + CMIS 4.0 GridSpacing using sr_cli keywords & key=val options
        rc2, out2 = run_cmis_shell([
            "12h", "GridSpacingTx1", "75GHz",
            "interface=ethernet-1/1", "platform=7220 IXR-D5", "cmis-rev", "4.0", "dry-run", "no-save", "json",
        ])
        self.assertEqual(rc2, 0)
        d2 = json.loads(out2)
        self.assertEqual(d2["bus"], 15)
        self.assertEqual(d2["value"], 6)  # CMIS 4.0 75GHz = code 6

        rc_neg, out_neg = run_cmis_shell([
            "12h", "TargetOutputPowerTx1", "-1.5dBm", "interface", "ethernet-1/1", "dry-run", "no-save", "json",
        ])
        self.assertEqual(rc_neg, 0)
        self.assertEqual(json.loads(out_neg)["value"], -150)

        # 3. `cmis show interface ethernet-1/4 cmis 10h 0xa2 0x35` & `cmis info ...` in bash
        rc3, out3 = run_cmis_shell([
            "show", "interface", "ethernet-1/4", "cmis", "10h", "0xa2", "0x35",
            "platform", "7220 IXR-H5-64D", "dry-run",
        ])
        self.assertEqual(rc3, 0)
        self.assertIn("OutputEqPreCursorTargetRx2", out3)
        self.assertIn("1.5dB (code 3 / 0x3)", out3)
        self.assertIn("bus 19", out3)

        # 4. Disambiguation: 'apply' as a WO trigger value (not followed by auto/immediate/dpinit/none)
        rc4, out4 = run_cmis_shell([
            "10h", "ApplyImmediateLane1", "apply", "interface", "ethernet-1/4", "dry-run", "no-save", "json",
        ])
        self.assertEqual(rc4, 0)
        self.assertEqual(json.loads(out4)["value"], 1)

    def test_tracefs_live_inflight_and_auto_30s_dco_period(self):
        import time as _t

        with _MockI2cEnvironment({}, platform="7220 IXR-H5-64D"):
            tr = cmis_ndk_agent.DdmPhaseTracker(
                period_sec=60.0,
                guard_half_window_sec=2.0,
                inflight_settle_sec=0.15,
                burst_coalesce_sec=2.0,
            )

            # 1. Self-PID lines and non-0x50 mux lines (0x70) are ignored
            self.assertFalse(
                tr.ingest_ftrace_line(
                    f"      cmis_agent-{os.getpid()}  [001] .... 500.100000: i2c_write: i2c-19 #0 a=050 f=0000 l=2 [7f-10]",
                    mono_now=1000.0,
                )
            )
            self.assertFalse(
                tr.ingest_ftrace_line(
                    "   sr_device_mgr-2841  [002] .... 500.100100: i2c_write: i2c-19 #0 a=070 f=0000 l=1 [08]",
                    mono_now=1000.0,
                )
            )
            self.assertFalse(tr.is_poll_occurring("ethernet-1/4", bus=19, now_mono=1000.01))

            # 2. External sr_device_mgr poll on bus 19 (ethernet-1/4 on H5-64D) triggers live in-flight flag
            self.assertTrue(
                tr.ingest_ftrace_line(
                    "   sr_device_mgr-2841  [002] .... 500.101000: i2c_write: i2c-19 #0 a=050 f=0000 l=2 [7f-11]",
                    mono_now=1000.0,
                )
            )
            self.assertTrue(tr.is_poll_occurring("ethernet-1/4", now_mono=1000.05))
            self.assertFalse(tr.is_poll_occurring("ethernet-1/4", now_mono=1000.20))

            # Mid-cycle async event (e.g. MonitorRxLos at t=1015.0 on a port whose periodic anchor is at 1000.0):
            # Periodic wait is 0.0 s, while live inflight_settle_sec (150 ms) holds Upper Memory writes.
            tr_inflight_only = cmis_ndk_agent.DdmPhaseTracker(
                period_sec=60.0,
                guard_half_window_sec=0.0,  # isolate pure live-occurring settle
                inflight_settle_sec=0.18,
            )
            tr_inflight_only.ingest_ftrace_line(
                "   sr_device_mgr-2841  [002] .... 515.000000: smbus_read: i2c-19 a=050 f=0000 c=04 BYTE_DATA",
                mono_now=2000.0,
            )
            self.assertAlmostEqual(
                tr_inflight_only.compute_wait_seconds("ethernet-1/4", now_mono=2000.05, bus=19),
                0.13,
                places=3,
            )
            self.assertEqual(
                tr_inflight_only.compute_wait_seconds("ethernet-1/4", now_mono=2000.20, bus=19),
                0.0,
            )

            # 3. Second poll 30.0 s later on bus 19 sets the 30.0 s DCO GetTunableStats cadence.
            self.assertTrue(
                tr.ingest_ftrace_line(
                    "   sr_device_mgr-2841  [002] .... 530.101000: i2c_write: i2c-19 #0 a=050 f=0000 l=2 [7f-24]",
                    mono_now=1030.0,
                )
            )
            self.assertEqual(tr.get_effective_period("ethernet-1/4"), 30.0)
            # Enforce +/- 2.0 s guard around 1060.0 s and 1090.0 s while staying open at 1045.0 s.
            self.assertEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1045.0), 0.0)
            self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1058.5), 3.5, places=3)
            self.assertAlmostEqual(tr.compute_wait_seconds("ethernet-1/4", now_mono=1089.0), 3.0, places=3)

            # Standard optic port (bus 14 = ethernet-1/1) polled 60.0 s apart locks 60.0 s.
            tr.ingest_ftrace_line(
                "   sr_device_mgr-2841  [002] .... 500.500000: i2c_write: i2c-14 #0 a=050 f=0000 l=2 [7f-11]",
                mono_now=1000.5,
            )
            tr.ingest_ftrace_line(
                "   sr_device_mgr-2841  [002] .... 560.500000: i2c_write: i2c-14 #0 a=050 f=0000 l=2 [7f-11]",
                mono_now=1060.5,
            )
            self.assertEqual(tr.get_effective_period("ethernet-1/1"), 60.0)
            self.assertEqual(tr.compute_wait_seconds("ethernet-1/1", now_mono=1090.5), 0.0)

            # 4. Simulated tracefs filesystem watcher end-to-end (filter setup + live pipe read + clean shutdown)
            with tempfile.TemporaryDirectory() as tf_root:
                os.makedirs(os.path.join(tf_root, "events"), exist_ok=True)
                inst_dir = os.path.join(tf_root, "instances", "cmis_agent")
                for subsys, ev in (("i2c", "i2c_write"), ("smbus", "smbus_read")):
                    os.makedirs(os.path.join(inst_dir, "events", subsys, ev), exist_ok=True)
                os.makedirs(os.path.join(inst_dir, "events", "i2c"), exist_ok=True)
                os.makedirs(os.path.join(inst_dir, "events", "smbus"), exist_ok=True)
                pipe_file = Path(inst_dir) / "trace_pipe"
                pipe_file.write_text(
                    "   sr_device_mgr-2841  [001] .... 600.250000: i2c_write: i2c-19 #0 a=050 f=0000 l=2 [7f-11]\n",
                    encoding="utf-8",
                )

                old_tf = os.environ.get("CMIS_TRACEFS_ROOT")
                os.environ["CMIS_TRACEFS_ROOT"] = tf_root
                stop_evt = threading.Event()
                live_tr = cmis_ndk_agent.DdmPhaseTracker(inflight_settle_sec=0.5, guard_half_window_sec=1.0)
                try:
                    self.assertTrue(live_tr.start_tracefs_watcher(stop_evt))
                    # Verify in-kernel filter `addr == 0x50` was programmed
                    flt_txt = (Path(inst_dir) / "events" / "i2c" / "i2c_write" / "filter").read_text(encoding="utf-8")
                    self.assertEqual(flt_txt.strip(), "addr == 0x50")

                    deadline = _t.monotonic() + 2.0
                    while _t.monotonic() < deadline and live_tr.inflight_events < 1:
                        _t.sleep(0.02)
                    self.assertEqual(live_tr.inflight_events, 1)
                    self.assertTrue(live_tr.is_poll_occurring("ethernet-1/4", bus=19))
                finally:
                    stop_evt.set()
                    if live_tr._tracefs_thread is not None:
                        live_tr._tracefs_thread.join(timeout=2.0)
                    if old_tf is None:
                        os.environ.pop("CMIS_TRACEFS_ROOT", None)
                    else:
                        os.environ["CMIS_TRACEFS_ROOT"] = old_tf
                self.assertEqual((Path(inst_dir) / "tracing_on").read_text(encoding="utf-8").strip(), "0")

    def test_cdb_is_busy_guard_and_post_reset_reapply(self):
        optic = VirtualCmisTransceiver(cmis_rev_byte=0x52, vendor_sn="NOKIA-CDB-RST")
        with _MockI2cEnvironment({14: optic}, platform="7220 IXR-H5-64D"):
            published: dict[str, dict | None] = {}
            worker = cmis_ndk_agent.CmisWorkerEngine(
                schema=self.schema,
                ddm_tracker=cmis_ndk_agent.DdmPhaseTracker(guard_half_window_sec=0.0, inflight_settle_sec=0.0),
            ).start()
            cfg_mgr = cmis_ndk_agent.CmisConfigManager(
                schema=self.schema,
                worker=worker,
                mode="auto",
                publish_cb=lambda k, st: published.__setitem__(k, st),
            )
            try:
                # Part A: CDB Firmware Upgrade Busy Guard (00h:37 / 0x25 bit 7 = 1).
                optic.lower[0x25] = 0x80  # Set Cdb1IsBusy = 1.
                p_up = cmis._cms_build_plan(
                    self.schema, "12h", "GridSpacingTx1", "75GHz", interface="ethernet-1/1"
                )
                with self.assertRaisesRegex(cmis._CmsBusyError, "CDB_FIRMWARE_BUSY"):
                    cmis._cms_execute_plan(p_up, mode="native", schema=self.schema, via_daemon=False)
                # Lower Memory inspection works without changing 0x7f.
                rep_low = cmis._cms_build_info_report(
                    self.schema, "lower", "CdbStatus1", interface="ethernet-1/1", live_read=True
                )
                self.assertIn("0x80", rep_low)

                # Committing while CDB is busy defers execution until CDB completes.
                k_grid = '.interface{.name=="ethernet-1/1"}.cmis{.entry=="12h GridSpacingTx1 75GHz"}'
                st_def = cfg_mgr.apply_commit_entry("ethernet-1/1", "12h GridSpacingTx1 75GHz", js_key=k_grid)
                self.assertFalse(st_def["valid"])
                self.assertTrue(st_def["status"].startswith("DEFERRED_CDB_BUSY:"))
                self.assertEqual(optic._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x00)  # Verify Page 12h is unchanged.

                # Clear Cdb1IsBusy and verify check_hotswaps applies the deferred entry.
                optic.lower[0x25] = 0x00
                res_cdb = cfg_mgr.check_hotswaps()
                self.assertEqual(res_cdb["reapplied_ports"], ["ethernet-1/1"])
                self.assertTrue(published[k_grid]["valid"])
                self.assertIn("trigger=post-cdb", published[k_grid]["status"])
                self.assertEqual(optic._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x70)

                # Part B: Software transceiver reset recovery (ModuleState LowPwr/PwrUp -> ModuleReady).
                # Module enters ModuleLowPwr (state 1) and clears volatile Upper Page 12h.
                optic.lower[0x03] = 0x02
                optic._upper(0, 0x12)[0x80 - 128] = 0x00
                res_during_rst = cfg_mgr.check_hotswaps()
                self.assertEqual(res_during_rst["reapplied_ports"], [])
                self.assertIn("ethernet-1/1", cfg_mgr.ports_pending_reset_recovery)

                # Module returns to ModuleReady (state 3) with the same serial number.
                optic.lower[0x03] = 0x06
                res_after_rst = cfg_mgr.check_hotswaps()
                self.assertEqual(res_after_rst["reapplied_ports"], ["ethernet-1/1"])
                self.assertNotIn("ethernet-1/1", cfg_mgr.ports_pending_reset_recovery)
                self.assertTrue(published[k_grid]["valid"])
                self.assertIn("trigger=post-reset", published[k_grid]["status"])
                # Verify Page 12h GridSpacingTx1 75GHz (0x70) is restored.
                self.assertEqual(optic._upper(0, 0x12)[0x80 - 128] & 0xF0, 0x70)
            finally:
                worker.stop()

    def test_i2cshark_cmis_dissector_and_wireshark_pcap_export(self):
        import contextlib
        import io
        import struct

        sample_ftrace = "\n".join([
            # 1. PCA954x mux channel select on bus 19 (0x70 -> 0x08)
            "   sr_device_mgr-2841  [002] .... 100.000100: i2c_write: i2c-19 #0 a=070 f=0000 l=1 [08]",
            # 2. sr_device_mgr reads 00h:0x01 CmisRevision = 0x40 (CMIS 4.0) via Repeated-START I2C_RDWR.
            "   sr_device_mgr-2841  [002] .... 100.000250: i2c_write: i2c-19 #0 a=050 f=0000 l=1 [01]",
            "   sr_device_mgr-2841  [002] .... 100.000260: i2c_read: i2c-19 #1 a=050 f=0001 l=1",
            "   sr_device_mgr-2841  [002] .... 100.000410: i2c_reply: i2c-19 #1 a=050 f=0001 l=1 [40]",
            # 3. sr_device_mgr selects Page 00h and reads 16-byte VendorSN (00h:0xa6..0xb5).
            "   sr_device_mgr-2841  [002] .... 100.001000: smbus_write: i2c-19 a=050 f=0000 c=7f BYTE_DATA l=1 [00]",
            "   sr_device_mgr-2841  [002] .... 100.001150: i2c_write: i2c-19 #0 a=050 f=0000 l=1 [a6]",
            "   sr_device_mgr-2841  [002] .... 100.001450: i2c_reply: i2c-19 #1 a=050 f=0001 l=16 [4e-4f-4b-49-41-2d-34-30-30-5a-52-2d-30-30-31-20]",
            # 4. cmis_ndk_agent writes [0x7e, 0x00, 0x10] bank/page select and 10h:0xa2 = 0x35.
            "         python3-3510  [001] .... 100.010000: smbus_write: i2c-19 a=050 f=0000 c=7e I2C_BLOCK_DATA l=2 [00-10]",
            "         python3-3510  [001] .... 100.010300: smbus_write: i2c-19 a=050 f=0000 c=a2 BYTE_DATA l=1 [35]",
            # 5. cmis_ndk_agent selects Page 12h and writes 0x60 (75GHz in CMIS 4.0).
            "         python3-3510  [001] .... 100.020000: i2c_write: i2c-19 #0 a=050 f=0000 l=3 [7e-00-12]",
            "         python3-3510  [001] .... 100.020300: i2c_write: i2c-19 #0 a=050 f=0000 l=2 [80-60]",
            # 6. NACK (-6 = -ENXIO) on empty port bus 21.
            "   sr_device_mgr-2841  [002] .... 100.030000: i2c_result: i2c-21 n=2 ret=-6",
        ]) + "\n"

        with tempfile.TemporaryDirectory() as td:
            trace_path = Path(td) / "sample_ftrace.txt"
            pcap_path = Path(td) / "capture.pcap"
            trace_path.write_text(sample_ftrace, encoding="utf-8")

            # Run via `cmis shark ...` CLI delegation with sr_cli keywords + --all-addrs + -w PCAP export
            human_buf = io.StringIO()
            with contextlib.redirect_stdout(human_buf):
                rc = cmis._cms_main([
                    "shark",
                    "-r", str(trace_path),
                    "-w", str(pcap_path),
                    "platform", "7220 IXR-H5-64D",
                    "all-addrs",
                ])
            self.assertEqual(rc, 0)
            out = human_buf.getvalue()

            # Verify port mapping (bus 19 -> ethernet-1/4, bus 21 -> ethernet-1/5) and symbolic CMIS decoding
            self.assertIn("ethernet-1/4 (i2c-19)", out)
            self.assertIn("PCA954x I2C Mux (0x70): 0x08", out)
            self.assertIn('VendorSN = "NOKIA-400ZR-001"', out)
            self.assertIn("BankSelect=0, PageSelect->10h", out)
            self.assertIn("OutputEqPreCursorTargetRx2[7..4]=1.5dB (code 3 / 0x3)", out)
            self.assertIn("GridSpacingTx1[7..4]=75GHz (code 6 / 0x6)", out)  # Uses CMIS 4.0 map.
            self.assertIn("ethernet-1/36 (i2c-21)", out)
            self.assertIn("ret=-6 (-ENXIO)", out)

            # Also verify `--json` + `interface ethernet-1/4` filter
            json_buf = io.StringIO()
            with contextlib.redirect_stdout(json_buf):
                rc_j = i2cshark.main([
                    "-r", str(trace_path),
                    "interface", "ethernet-1/4",
                    "platform", "7220 IXR-H5-64D",
                    "json",
                ])
            self.assertEqual(rc_j, 0)
            recs = [json.loads(line) for line in json_buf.getvalue().strip().splitlines()]
            self.assertTrue(all(r["bus"] == 19 and r["addr"] == "0x50" for r in recs))

            # Verify binary Wireshark PCAP format (LINKTYPE_I2C_LINUX / DLT=209 + packet-i2c.c wire byte)
            raw_pcap = pcap_path.read_bytes()
            magic, vmaj, vmin, _tz, _sig, snaplen, dlt = struct.unpack("<IHHiIII", raw_pcap[:24])
            self.assertEqual(magic, 0xA1B2C3D4)
            self.assertEqual((vmaj, vmin), (2, 4))
            self.assertEqual(snaplen, 65535)
            self.assertEqual(dlt, 209)  # LINKTYPE_I2C_LINUX

            # Walk packets inside the PCAP and inspect pseudo-headers & shifted 7-bit wire addresses
            off = 24
            pkts = []
            while off < len(raw_pcap):
                _ts_s, _ts_us, incl_len, orig_len = struct.unpack("<IIII", raw_pcap[off : off + 16])
                self.assertEqual(incl_len, orig_len)
                off += 16
                frame = raw_pcap[off : off + incl_len]
                off += incl_len
                bus_b, pad_b, flags_be = struct.unpack(">BBI", frame[:6])
                self.assertEqual(pad_b, 0)
                wire_addr = frame[6]
                payload = frame[7:]
                pkts.append((bus_b, flags_be, wire_addr >> 1, wire_addr & 1, payload))

            self.assertGreaterEqual(len(pkts), 8)
            # Packet 0: PCA954x mux write on bus 19 to 0x70 -> wire_addr>>1 == 0x70, rw=0, payload=b'\x08'
            self.assertEqual(pkts[0], (19, 0, 0x70, 0, b"\x08"))
            # Packet 2: CmisRevision read reply on bus 19 from 0x50 -> flags=1 (I2C_FLAG_RD), wire_addr>>1 == 0x50, rw=1, payload=b'\x40'
            self.assertEqual(pkts[2], (19, 1, 0x50, 1, b"\x40"))

    def test_h6_64_hw_details_and_24c02_sysfs_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            hw_file = td_path / "hw_details.json"
            hw_file.write_text(json.dumps({"chassis_name": "7220 IXR-H6-64", "is_singleru": True}), encoding="utf-8")

            # Simulated 24c02 256B sysfs eeprom created by H6_64Transceiver for ethernet-1/1 (bus 5).
            eeprom_dir = td_path / "i2c-5" / "5-0050"
            eeprom_dir.mkdir(parents=True)
            eeprom_path = eeprom_dir / "eeprom"
            img = bytearray(256)
            img[0x00] = 0x18  # QSFP-DD CMIS
            img[0x01] = 0x52  # CMIS 5.2
            img[0x02] = 0x00  # Paged memory
            img[0x03] = 0x06  # ModuleReady (bits 3..1 = 3)
            img[0x1A] = 0x00  # LowPwrRequestSW bit 6 = 0
            eeprom_path.write_bytes(bytes(img))

            env_keys = ("CMIS_PLATFORM", "CMIS_HW_DETAILS_FILE", "CMIS_I2C_DEV_PREFIX", "CMIS_I2C_SYSFS_ROOT")
            saved_env = {k: os.environ.get(k) for k in env_keys}
            try:
                os.environ.pop("CMIS_PLATFORM", None)
                os.environ["CMIS_HW_DETAILS_FILE"] = str(hw_file)
                os.environ["CMIS_I2C_DEV_PREFIX"] = str(td_path / "no-i2c-dev-")
                os.environ["CMIS_I2C_SYSFS_ROOT"] = str(td_path)

                for port, exp_bus in (("ethernet-1/1", 5), ("ethernet-1/64", 68), ("ethernet-1/66", 70)):
                    bus, src, _sysfs_ep, verified = cmis._cms_resolve_bus_ext(port)
                    self.assertEqual(bus, exp_bus)
                    self.assertEqual(src, "platform:7220 IXR-H6-64O")
                    self.assertTrue(verified)

                plan = cmis._cms_build_plan(self.schema, "lower", "LowPwrRequestSW", "enable", interface="ethernet-1/1")
                self.assertEqual(plan["bus"], 5)
                cmis._cms_execute_plan(plan, mode="auto", schema=self.schema, via_daemon=False)
                self.assertEqual(plan["execution"]["mode"], "native")
                self.assertTrue(plan["execution"]["all_succeeded"])
                self.assertEqual(eeprom_path.read_bytes()[0x1A] & 0x10, 0x10)
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_transceiver_inventory_list_hybrid_idb_and_unpaged_scan(self):
        # Ports on 7220 IXR-H6-64O:
        #   ethernet-1/1 -> bus 5: CMIS 5.2 QSFP-DD (with IDB metadata + 1 active CMIS config)
        #   ethernet-1/2 -> bus 6: CMIS 4.0 OSFP (unconfigured in IDB; discovered via unpaged I2C scan)
        #   ethernet-1/3 -> bus 7: CMIS 5.2 Flat-Memory passive DAC
        #   ethernet-1/4 -> bus 8: Legacy non-CMIS QSFP28 (SFF-8636, hidden by default)
        #   ethernet-1/5 -> bus 9: Empty cage (present=False, even with empty IDB stub)
        o1 = VirtualCmisTransceiver(mod_id=0x18, cmis_rev_byte=0x52, vendor_sn="SN-H6-001")
        o2 = VirtualCmisTransceiver(mod_id=0x19, cmis_rev_byte=0x40, vendor_sn="SN-H6-002")
        o3 = VirtualCmisTransceiver(mod_id=0x18, cmis_rev_byte=0x52, flat_mem=True, vendor_sn="SN-DAC-03")
        o4 = VirtualCmisTransceiver(mod_id=0x11, cmis_rev_byte=0x08, vendor_sn="SN-LEGACY-04")
        o5 = VirtualCmisTransceiver(present=False)

        regs_touched: list[int] = []
        writes_seen: list[tuple[int, list[int]]] = []
        for optic in (o1, o2, o3, o4):
            optic.lower[0x7E] = 0x02
            optic.lower[0x7F] = 0x11
            orig_read = optic.read_reg
            orig_write = optic.write_regs

            def _wrap_read(reg: int, _orig=orig_read) -> int:
                regs_touched.append(reg & 0xFF)
                return _orig(reg)

            def _wrap_write(start_reg: int, values: list[int], _orig=orig_write) -> None:
                writes_seen.append((start_reg & 0xFF, list(values)))
                return _orig(start_reg, values)

            optic.read_reg = _wrap_read  # type: ignore[method-assign]
            optic.write_regs = _wrap_write  # type: ignore[method-assign]

        fake_idb = {
            "ethernet-1/1": {
                "oper_state": "up",
                "form_factor": "QSFPDD",
                "cmis_revision": "5.2",
                "vendor": "Nokia",
                "part_number": "3HE15880AA",
                "serial_number": "SN-IDB-001",
                "ethernet_pmd": "400GBASE-DR4",
            },
            "ethernet-1/5": {
                "oper_state": "down",
            },
        }

        buses = {5: o1, 6: o2, 7: o3, 8: o4, 9: o5}
        with _MockI2cEnvironment(buses, platform="7220 IXR-H6-64O") as tdir:
            # Verify standalone hybrid inventory merges IDB and Lower Memory without reading/writing 0x7e/0x7f.
            inv = cmis._cms_collect_transceiver_inventory(
                include_all=False, via_daemon=False, idb_map=fake_idb
            )
            self.assertEqual(inv["platform"], "7220 IXR-H6-64O")
            self.assertEqual(inv["cmis_count"], 3)
            self.assertEqual(inv["non_cmis_count"], 1)
            self.assertEqual(inv["hidden_non_cmis_count"], 1)
            self.assertEqual(
                [t["interface"] for t in inv["transceivers"]],
                ["ethernet-1/1", "ethernet-1/2", "ethernet-1/3"],
            )
            self.assertEqual(writes_seen, [])
            self.assertFalse(
                any(r in (0x7E, 0x7F) or r >= 0x80 for r in regs_touched),
                f"Inventory scan must stay in Lower Memory without 0x7e/0x7f: {regs_touched}",
            )
            for optic in (o1, o2, o3, o4):
                self.assertEqual((optic.lower[0x7E], optic.lower[0x7F]), (0x02, 0x11))

            t1, t2, t3 = inv["transceivers"]
            self.assertEqual(t1["vendor"], "Nokia")
            self.assertEqual(t1["part_number"], "3HE15880AA")
            self.assertEqual(t1["serial_number"], "SN-IDB-001")
            self.assertEqual(t1["discovery_source"], "idb+i2c-lower")
            self.assertEqual(t1["memory_model"], "paged")
            self.assertEqual(t1["module_state"], "Ready")
            self.assertEqual(t2["form_factor"], "OSFP")
            self.assertEqual(t2["cmis_rev"], "4.0")
            self.assertEqual(t2["discovery_source"], "i2c-lower")
            self.assertEqual(t3["memory_model"], "flat")

            # Verify `include_all=True` includes the legacy SFF-8636 QSFP28 transceiver.
            inv_all = cmis._cms_collect_transceiver_inventory(
                include_all=True, via_daemon=False, idb_map=fake_idb
            )
            self.assertEqual(len(inv_all["transceivers"]), 4)
            self.assertEqual(inv_all["hidden_non_cmis_count"], 0)
            self.assertEqual(inv_all["transceivers"][3]["form_factor"], "QSFP28 (SFF-8636)")
            self.assertFalse(inv_all["transceivers"][3]["is_cmis"])

            # Verify CLI paths and live daemon Unix socket routing with active config counts.
            worker = cmis_ndk_agent.CmisWorkerEngine(schema=self.schema).start()
            cfg_mgr = cmis_ndk_agent.CmisConfigManager(schema=self.schema, worker=worker, mode="auto")
            cfg_mgr.apply_commit_entry("ethernet-1/1", "lower LowPwrRequestSW disable")
            sock_srv = cmis_ndk_agent.CmisUnixSocketServer(
                worker=worker,
                sock_path=str(tdir / "cmis.sock"),
                cfg_counts_cb=cfg_mgr.active_counts_by_port,
            )
            self.assertTrue(sock_srv.start())
            orig_fetch = cmis._cms_fetch_gnmi_transceivers
            try:
                cmis._cms_fetch_gnmi_transceivers = lambda _ep=None: fake_idb  # type: ignore[assignment]

                jbuf = io.StringIO()
                with contextlib.redirect_stdout(jbuf):
                    self.assertEqual(cmis._cms_main(["list", "--json"]), 0)
                parsed = json.loads(jbuf.getvalue())
                self.assertEqual(parsed["cmis_count"], 3)
                self.assertEqual(parsed["transceivers"][0]["configured_entries"], 1)

                abuf = io.StringIO()
                with contextlib.redirect_stdout(abuf):
                    self.assertEqual(cmis._cms_main(["list", "all"]), 0)
                self.assertIn("QSFP28 (SFF-8636)", abuf.getvalue())

                ibuf = io.StringIO()
                with contextlib.redirect_stdout(ibuf):
                    self.assertEqual(cmis._cms_main(["info", "list"]), 0)
                self.assertIn("ethernet-1/2", ibuf.getvalue())

                fbuf = io.StringIO()
                with contextlib.redirect_stdout(fbuf):
                    self.assertEqual(cmis._cms_main(["list", "-i", "ethernet-1/2", "--json"]), 0)
                f_parsed = json.loads(fbuf.getvalue())
                self.assertEqual([t["interface"] for t in f_parsed["transceivers"]], ["ethernet-1/2"])
            finally:
                cmis._cms_fetch_gnmi_transceivers = orig_fetch  # type: ignore[assignment]
                sock_srv.stop()
                worker.stop()

    def test_sdk_protos_system_dist_packages_discovery_26_7_2(self):
        with tempfile.TemporaryDirectory() as td:
            dist_dir = Path(td) / "usr_lib_python313_dist_packages"
            pkg_dir = dist_dir / "sdk_protos"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "__init__.py").write_text('MARKER = "26.7.2-dist-packages"\n', encoding="utf-8")

            orig_mod = sys.modules.pop("sdk_protos", None)
            orig_path = list(sys.path)
            try:
                loaded = cmis_ndk_agent._import_sdk_protos([str(dist_dir)])
                self.assertIsNotNone(loaded)
                self.assertEqual(getattr(loaded, "MARKER", None), "26.7.2-dist-packages")
                self.assertIn(str(dist_dir), sys.path)
                self.assertIn(str(pkg_dir.resolve()), sys.path)
            finally:
                sys.modules.pop("sdk_protos", None)
                if orig_mod is not None:
                    sys.modules["sdk_protos"] = orig_mod
                sys.path[:] = orig_path

    def test_uninstall_subcommand_and_posix_fallback(self):
        import subprocess
        from tools import build_dist

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Non-root safety guard on live '/' vs dry-run allowed without root
            orig_geteuid = getattr(cmis._cms_os, "geteuid", None)
            try:
                cmis._cms_os.geteuid = lambda: 1000  # type: ignore[assignment]
                with self.assertRaisesRegex(cmis._CmsError, "sudo cmis uninstall"):
                    cmis._cms_uninstall(root="/", dry_run=False)
                dry_live = cmis._cms_uninstall(root="/", dry_run=True, sr_cli_bin="/usr/local/bin/sr_cli")
                self.assertTrue(dry_live["dry_run"])
            finally:
                if orig_geteuid is not None:
                    cmis._cms_os.geteuid = orig_geteuid  # type: ignore[assignment]

            # 2. Build staged root tree + simulated runtime artifacts (pyc cache, audit record, sock, lock, tracefs)
            dist_out = td_path / "dist_pyc"
            build_dist.build_distribution(dist_out, fmt="pyc")
            stage_root = dist_out / "root"

            pycache_dir = stage_root / "etc/opt/srlinux/cli/plugins/__pycache__"
            pycache_dir.mkdir(parents=True)
            (pycache_dir / "cmis.cpython-313.pyc").write_bytes(b"pyc")
            (stage_root / "etc/opt/srlinux/cmis/ethernet-1_1-lower-LowPwrRequestSW.json").write_text("{}", encoding="utf-8")
            sock_file = stage_root / "var/run/srlinux/cmis.sock"
            sock_file.parent.mkdir(parents=True, exist_ok=True)
            sock_file.write_text("", encoding="utf-8")
            lock_file = stage_root / "var/lock/cmis-i2c.lock"
            lock_file.parent.mkdir(parents=True, exist_ok=True)
            lock_file.write_text("", encoding="utf-8")
            trace_inst = stage_root / "sys/kernel/tracing/instances/cmis_agent"
            trace_inst.mkdir(parents=True)

            # 3. CLI dry-run (including flags-before-subcommand order) leaves all files untouched
            dry_buf = io.StringIO()
            with contextlib.redirect_stdout(dry_buf):
                rc_dry = cmis._cms_main(["--dry-run", "--json", "uninstall", "--root", str(stage_root)])
            self.assertEqual(rc_dry, 0)
            dry_rep = json.loads(dry_buf.getvalue())
            self.assertTrue(dry_rep["dry_run"])
            self.assertGreaterEqual(len(dry_rep["removed_paths"]), 7)
            self.assertTrue((stage_root / "etc/opt/srlinux/cmis/cmis.pyc").is_file())

            # 4. Mock sr_cli script to verify exact command sequence (config probe -> delete+commit save -> stop -> reload)
            sr_log = td_path / "sr_cli_calls.log"
            fake_sr_cli = td_path / "fake_sr_cli.sh"
            fake_sr_cli.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{sr_log}"\n'
                'case "$*" in\n'
                '  *"info flat interface * cmis *"*)\n'
                '    echo "set / interface ethernet-1/1 cmis \\"lower LowPwrRequestSW disable\\""\n'
                '    ;;\n'
                'esac\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(fake_sr_cli, 0o755)

            res = cmis._cms_uninstall(root=str(stage_root), sr_cli_bin=str(fake_sr_cli))
            self.assertTrue(res["config_cleaned"])
            self.assertTrue(res["agent_stopped"])
            self.assertTrue(res["app_mgr_reloaded"])
            self.assertEqual(res["warnings"], [])

            logged_calls = sr_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(logged_calls), 5)
            self.assertIn("info flat interface * cmis *", logged_calls[0])
            self.assertIn("commit now", logged_calls[1])
            self.assertIn("delete / interface * cmis *", logged_calls[1])
            self.assertIn("application cmis_agent stop", logged_calls[2])
            self.assertIn("application app_mgr reload", logged_calls[3])
            self.assertIn("tools system configuration save", logged_calls[4])

            for rel in (
                "etc/opt/srlinux/appmgr/cmis_agent.yml",
                "etc/opt/srlinux/cli/plugins/cmis.py",
                "etc/opt/srlinux/cli/plugins/__pycache__",
                "etc/opt/srlinux/cmis",
                "usr/local/bin/cmis",
                "var/run/srlinux/cmis.sock",
                "var/lock/cmis-i2c.lock",
                "sys/kernel/tracing/instances/cmis_agent",
            ):
                self.assertFalse((stage_root / rel).exists(), f"{rel} should have been removed")

            # 5. Idempotent second run on already-clean root
            idem_buf = io.StringIO()
            with contextlib.redirect_stdout(idem_buf):
                rc_idem = cmis._cms_main(["uninstall", "--root", str(stage_root), "--json"])
            self.assertEqual(rc_idem, 0)
            self.assertEqual(json.loads(idem_buf.getvalue())["removed_paths"], [])

            # 6. Pure-POSIX shell fallback in packaging/uninstall.sh (when cmis.pyc is absent or mismatched)
            dist_out2 = td_path / "dist_posix"
            build_dist.build_distribution(dist_out2, fmt="pyc")
            stage_root2 = dist_out2 / "root"
            standalone_sh = td_path / "uninstall_standalone.sh"
            standalone_sh.write_bytes((ROOT / "packaging/uninstall.sh").read_bytes())
            os.chmod(standalone_sh, 0o755)
            # Remove cmis.pyc first so uninstall.sh exercises its pure-POSIX shell fallback branch
            (stage_root2 / "etc/opt/srlinux/cmis/cmis.pyc").unlink()
            proc_sh = subprocess.run(
                ["/bin/sh", str(standalone_sh), "--root", str(stage_root2)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("srl-cmis Uninstall", proc_sh.stdout)
            self.assertFalse((stage_root2 / "etc/opt/srlinux/cmis").exists())
            self.assertFalse((stage_root2 / "usr/local/bin/cmis").exists())
            self.assertFalse((stage_root2 / "etc/opt/srlinux/appmgr/cmis_agent.yml").exists())


if __name__ == "__main__":
    unittest.main()
