#!/usr/bin/env python3
"""Extract a machine-readable CMIS 5.2 register schema from OIF-CMIS-05.2.pdf.

Uses only the Python 3 standard library and `pdftotext -bbox-layout`.

Usage:
    python3 tools/pdf2schema.py /path/to/OIF-CMIS-05.2.pdf -o schemas/cmis-05.2.schema.json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# Official CMIS 5.2 Page catalog (Table 8-1 + Section 8.2 Lower Memory)
PAGES_META: dict[str, dict[str, Any]] = {
    "lower": {
        "page_hex": None,
        "title": "Lower Memory (Control and Status Essentials)",
        "aliases": ["lower-memory", "low"],
        "banked": False,
        "max_banks": 1,
        "access": "mixed",
        "byte_range": [0, 127],
        "pdf_pages": [126, 140],
    },
    "00h": {
        "page_hex": 0x00,
        "title": "Administrative Information",
        "aliases": ["0x00", "admin", "admin-info"],
        "banked": False,
        "max_banks": 1,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [141, 146],
    },
    "01h": {
        "page_hex": 0x01,
        "title": "Advertising",
        "aliases": ["0x01", "advertising", "adv"],
        "banked": False,
        "max_banks": 1,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [147, 159],
    },
    "02h": {
        "page_hex": 0x02,
        "title": "Module and Lane Thresholds",
        "aliases": ["0x02", "thresholds"],
        "banked": False,
        "max_banks": 1,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [160, 161],
    },
    "03h": {
        "page_hex": 0x03,
        "title": "User NV RAM (User EEPROM)",
        "aliases": ["0x03", "user-eeprom", "nvram"],
        "banked": False,
        "max_banks": 1,
        "access": "RW",
        "byte_range": [128, 255],
        "pdf_pages": [162, 162],
    },
    "04h": {
        "page_hex": 0x04,
        "title": "Laser Capabilities Advertising",
        "aliases": ["0x04", "laser-capabilities", "laser-adv"],
        "banked": False,
        "max_banks": 1,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [163, 164],
    },
    "10h": {
        "page_hex": 0x10,
        "title": "Lane and Data Path Configuration",
        "aliases": ["0x10", "lane-config", "dp-config"],
        "banked": True,
        "max_banks": 4,
        "access": "RW",
        "byte_range": [128, 255],
        "pdf_pages": [166, 181],
    },
    "11h": {
        "page_hex": 0x11,
        "title": "Lane and Data Path Status",
        "aliases": ["0x11", "lane-status", "dp-status"],
        "banked": True,
        "max_banks": 4,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [182, 194],
    },
    "12h": {
        "page_hex": 0x12,
        "title": "Tunable Laser Control and Status",
        "aliases": ["0x12", "tunable-laser", "laser"],
        "banked": True,
        "max_banks": 4,
        "access": "mixed",
        "byte_range": [128, 255],
        "pdf_pages": [195, 196],
    },
    "13h": {
        "page_hex": 0x13,
        "title": "Module Performance Diagnostics Control",
        "aliases": ["0x13", "diag-control", "diagnostics-control"],
        "banked": True,
        "max_banks": 4,
        "access": "RW",
        "byte_range": [128, 255],
        "pdf_pages": [197, 216],
    },
    "14h": {
        "page_hex": 0x14,
        "title": "Module Performance Diagnostics Results",
        "aliases": ["0x14", "diag-results", "diagnostics-results"],
        "banked": True,
        "max_banks": 4,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [217, 221],
    },
    "15h": {
        "page_hex": 0x15,
        "title": "Timing Characteristics",
        "aliases": ["0x15", "timing", "ptp"],
        "banked": True,
        "max_banks": 4,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [222, 222],
    },
    "16h": {
        "page_hex": 0x16,
        "title": "Network Path Control and Status",
        "aliases": ["0x16", "network-path", "np"],
        "banked": True,
        "max_banks": 4,
        "access": "mixed",
        "byte_range": [128, 255],
        "pdf_pages": [223, 234],
    },
    "17h": {
        "page_hex": 0x17,
        "title": "Flags and Masks (Network Path)",
        "aliases": ["0x17", "np-flags"],
        "banked": True,
        "max_banks": 4,
        "access": "mixed",
        "byte_range": [128, 255],
        "pdf_pages": [235, 235],
    },
    "19h": {
        "page_hex": 0x19,
        "title": "Lane and Data Path Status (Extensions)",
        "aliases": ["0x19", "lane-status-ext"],
        "banked": True,
        "max_banks": 4,
        "access": "RO",
        "byte_range": [128, 255],
        "pdf_pages": [237, 238],
    },
    "2Ch": {
        "page_hex": 0x2C,
        "title": "VDM TC FlagQuads (Threshold Crossing Flags)",
        "aliases": ["2c", "2ch", "0x2c", "vdm-flags"],
        "banked": True,
        "max_banks": 4,
        "access": "RO/COR",
        "byte_range": [128, 255],
        "pdf_pages": [245, 245],
    },
    "2Dh": {
        "page_hex": 0x2D,
        "title": "VDM MaskQuads",
        "aliases": ["2d", "2dh", "0x2d", "vdm-masks"],
        "banked": True,
        "max_banks": 4,
        "access": "RW",
        "byte_range": [128, 255],
        "pdf_pages": [246, 246],
    },
    "2Fh": {
        "page_hex": 0x2F,
        "title": "VDM Advertisements and Dynamic Control",
        "aliases": ["2f", "2fh", "0x2f", "vdm-control"],
        "banked": True,
        "max_banks": 4,
        "access": "mixed",
        "byte_range": [128, 255],
        "pdf_pages": [247, 248],
    },
    "9Fh": {
        "page_hex": 0x9F,
        "title": "CDB Command/Response with Local Payload (LPL)",
        "aliases": ["9f", "9fh", "0x9f", "cdb", "cdb-lpl"],
        "banked": True,
        "max_banks": 2,
        "access": "RW",
        "byte_range": [128, 255],
        "pdf_pages": [249, 252],
    },
}

# Authoritative CMIS 5.2 Chapter 6 & Chapter 8 Value Encoding Tables
VALUE_TABLES: dict[str, dict[str, Any]] = {
    "tx_input_eq": {
        "spec_ref": "Table 6-6 (Fixed Tx Input Equalization Codes)",
        "values": {
            "0": {"name": "0dB", "aliases": ["no-eq", "none"]},
            "1": {"name": "1dB", "aliases": []},
            "2": {"name": "2dB", "aliases": []},
            "3": {"name": "3dB", "aliases": []},
            "4": {"name": "4dB", "aliases": []},
            "5": {"name": "5dB", "aliases": []},
            "6": {"name": "6dB", "aliases": []},
            "7": {"name": "7dB", "aliases": []},
            "8": {"name": "8dB", "aliases": []},
            "9": {"name": "9dB", "aliases": []},
            "10": {"name": "10dB", "aliases": []},
            "11": {"name": "11dB", "aliases": []},
            "12": {"name": "12dB", "aliases": []},
            "13": {"name": "custom-13", "aliases": []},
            "14": {"name": "custom-14", "aliases": []},
            "15": {"name": "custom-15", "aliases": []},
        },
        "reserved": [],
    },
    "rx_output_eq_pre": {
        "spec_ref": "Table 6-7 (Rx Output Pre-Cursor Equalization Codes)",
        "values": {
            "0": {"name": "0dB", "aliases": ["0.0dB", "no-eq", "none"]},
            "1": {"name": "0.5dB", "aliases": []},
            "2": {"name": "1.0dB", "aliases": ["1dB"]},
            "3": {"name": "1.5dB", "aliases": []},
            "4": {"name": "2.0dB", "aliases": ["2dB"]},
            "5": {"name": "2.5dB", "aliases": []},
            "6": {"name": "3.0dB", "aliases": ["3dB"]},
            "7": {"name": "3.5dB", "aliases": []},
            "11": {"name": "custom-11", "aliases": []},
            "12": {"name": "custom-12", "aliases": []},
            "13": {"name": "custom-13", "aliases": []},
            "14": {"name": "custom-14", "aliases": []},
            "15": {"name": "custom-15", "aliases": []},
        },
        "reserved": [8, 9, 10],
    },
    "rx_output_eq_post": {
        "spec_ref": "Table 6-7 (Rx Output Post-Cursor Equalization Codes)",
        "values": {
            "0": {"name": "0dB", "aliases": ["no-eq", "none"]},
            "1": {"name": "1dB", "aliases": []},
            "2": {"name": "2dB", "aliases": []},
            "3": {"name": "3dB", "aliases": []},
            "4": {"name": "4dB", "aliases": []},
            "5": {"name": "5dB", "aliases": []},
            "6": {"name": "6dB", "aliases": []},
            "7": {"name": "7dB", "aliases": []},
            "11": {"name": "custom-11", "aliases": []},
            "12": {"name": "custom-12", "aliases": []},
            "13": {"name": "custom-13", "aliases": []},
            "14": {"name": "custom-14", "aliases": []},
            "15": {"name": "custom-15", "aliases": []},
        },
        "reserved": [8, 9, 10],
    },
    "rx_output_amplitude": {
        "spec_ref": "Table 6-8 (Rx Output Amplitude Codes)",
        "values": {
            "0": {"name": "100-400mV", "aliases": ["low"]},
            "1": {"name": "300-600mV", "aliases": ["med-low"]},
            "2": {"name": "400-800mV", "aliases": ["med-high"]},
            "3": {"name": "600-1200mV", "aliases": ["high"]},
            "15": {"name": "custom", "aliases": []},
        },
        "reserved": [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
    },
    "eq_recall_buffer": {
        "spec_ref": "Table 8-66 / Section 6.2.5.4 (Adaptive Tx Input Eq Recall)",
        "values": {
            "0": {"name": "do-not-recall", "aliases": ["none"]},
            "1": {"name": "buffer-1", "aliases": ["recall-1"]},
            "2": {"name": "buffer-2", "aliases": ["recall-2"]},
        },
        "reserved": [3],
    },
    "eq_store_buffer": {
        "spec_ref": "Table 8-62 / Section 6.2.5.4 (Adaptive Tx Input Eq Store)",
        "values": {
            "0": {"name": "no-action", "aliases": ["none"]},
            "1": {"name": "buffer-1", "aliases": ["store-1"]},
            "2": {"name": "buffer-2", "aliases": ["store-2"]},
        },
        "reserved": [3],
    },
    "squelch_method": {
        "spec_ref": "Table 8-11 (SquelchMethodSelect)",
        "values": {
            "0": {"name": "OMA", "aliases": []},
            "1": {"name": "Pav", "aliases": ["P_av"]},
        },
        "reserved": [],
    },
    "module_state": {
        "spec_ref": "Table 8-7 (Module State Encodings)",
        "values": {
            "1": {"name": "ModuleLowPwr", "aliases": ["low-power"]},
            "2": {"name": "ModulePwrUp", "aliases": ["power-up"]},
            "3": {"name": "ModuleReady", "aliases": ["ready"]},
            "4": {"name": "ModulePwrDn", "aliases": ["power-down"]},
            "5": {"name": "ModuleFault", "aliases": ["fault"]},
        },
        "reserved": [0, 6, 7],
    },
    "media_type": {
        "spec_ref": "Table 8-17 (Media Type Encodings)",
        "values": {
            "0": {"name": "Undefined", "aliases": []},
            "1": {"name": "MMF", "aliases": ["optical-mmf"]},
            "2": {"name": "SMF", "aliases": ["optical-smf"]},
            "3": {"name": "PassiveCopper", "aliases": ["passive-copper"]},
            "4": {"name": "ActiveCable", "aliases": ["active-cable"]},
            "5": {"name": "BASE-T", "aliases": ["base-t"]},
        },
        "reserved": list(range(6, 64)) + list(range(144, 256)),
    },
    "state_duration": {
        "spec_ref": "Table 8-43 (State Duration Encoding)",
        "values": {
            "0": {"name": "<1ms", "aliases": []},
            "1": {"name": "1-5ms", "aliases": []},
            "2": {"name": "5-10ms", "aliases": []},
            "3": {"name": "10-50ms", "aliases": []},
            "4": {"name": "50-100ms", "aliases": []},
            "5": {"name": "100-500ms", "aliases": []},
            "6": {"name": "500ms-1s", "aliases": []},
            "7": {"name": "1-5s", "aliases": []},
            "8": {"name": "5-10s", "aliases": []},
            "9": {"name": "10s-1min", "aliases": []},
            "10": {"name": "1-5min", "aliases": []},
            "11": {"name": "5-10min", "aliases": []},
            "12": {"name": "10-50min", "aliases": []},
            "13": {"name": ">=50min", "aliases": []},
        },
        "reserved": [14, 15],
    },
    "dp_state": {
        "spec_ref": "Table 8-77 (Data Path State Encoding)",
        "values": {
            "1": {"name": "DPDeactivated", "aliases": ["deactivated"]},
            "2": {"name": "DPInit", "aliases": ["init"]},
            "3": {"name": "DPDeinit", "aliases": ["deinit"]},
            "4": {"name": "DPActivated", "aliases": ["activated"]},
            "5": {"name": "DPTxTurnOn", "aliases": ["tx-turn-on"]},
            "6": {"name": "DPTxTurnOff", "aliases": ["tx-turn-off"]},
            "7": {"name": "DPInitialized", "aliases": ["initialized"]},
        },
        "reserved": [0, 8, 9, 10, 11, 12, 13, 14, 15],
    },
    "config_status": {
        "spec_ref": "Table 8-84 (Configuration Command Execution and Result Status Codes)",
        "values": {
            "0": {"name": "ConfigUndefined", "aliases": ["undefined"]},
            "1": {"name": "ConfigSuccess", "aliases": ["success"]},
            "2": {"name": "ConfigRejected", "aliases": ["rejected"]},
            "3": {"name": "ConfigRejectedInvalidAppSel", "aliases": ["invalid-appsel"]},
            "4": {"name": "ConfigRejectedInvalidDataPath", "aliases": ["invalid-datapath"]},
            "5": {"name": "ConfigRejectedInvalidSI", "aliases": ["invalid-si"]},
            "6": {"name": "ConfigRejectedLanesInUse", "aliases": ["lanes-in-use"]},
            "7": {"name": "ConfigRejectedPartialDataPath", "aliases": ["partial-datapath"]},
            "12": {"name": "ConfigInProgress", "aliases": ["in-progress"]},
        },
        "reserved": [8, 9, 10, 11, 13, 14, 15],
    },
    "laser_grid_spacing": {
        "spec_ref": "Table 8-92 (Tunable Laser Grid Spacing)",
        "values": {
            "0": {"name": "3.125GHz", "aliases": []},
            "1": {"name": "6.25GHz", "aliases": []},
            "2": {"name": "12.5GHz", "aliases": []},
            "3": {"name": "25GHz", "aliases": []},
            "4": {"name": "50GHz", "aliases": []},
            "5": {"name": "100GHz", "aliases": []},
            "6": {"name": "33GHz", "aliases": []},
            "7": {"name": "75GHz", "aliases": []},
            "15": {"name": "not-available", "aliases": ["na"]},
        },
        "reserved": [8, 9, 10, 11, 12, 13, 14],
    },
    "prbs_pattern": {
        "spec_ref": "Table 8-98 (PRBS Pattern IDs)",
        "values": {
            "0": {"name": "PRBS-31Q", "aliases": ["prbs31q"]},
            "1": {"name": "PRBS-31", "aliases": ["prbs31"]},
            "2": {"name": "PRBS-23Q", "aliases": ["prbs23q"]},
            "3": {"name": "PRBS-23", "aliases": ["prbs23"]},
            "4": {"name": "PRBS-15Q", "aliases": ["prbs15q"]},
            "5": {"name": "PRBS-15", "aliases": ["prbs15"]},
            "6": {"name": "PRBS-13Q", "aliases": ["prbs13q"]},
            "7": {"name": "PRBS-13", "aliases": ["prbs13"]},
            "8": {"name": "PRBS-9Q", "aliases": ["prbs9q"]},
            "9": {"name": "PRBS-9", "aliases": ["prbs9"]},
            "10": {"name": "PRBS-7Q", "aliases": ["prbs7q"]},
            "11": {"name": "PRBS-7", "aliases": ["prbs7"]},
            "12": {"name": "SSPRQ", "aliases": []},
            "14": {"name": "Custom", "aliases": []},
            "15": {"name": "UserPattern", "aliases": ["user-pattern"]},
        },
        "reserved": [13],
    },
    "measurement_time": {
        "spec_ref": "Table 8-110 (PRBS Measurement / Gate Time)",
        "values": {
            "0": {"name": "ungated", "aliases": ["infinite"]},
            "1": {"name": "5s", "aliases": ["5sec"]},
            "2": {"name": "10s", "aliases": ["10sec"]},
            "3": {"name": "30s", "aliases": ["30sec"]},
            "4": {"name": "60s", "aliases": ["60sec"]},
            "5": {"name": "120s", "aliases": ["120sec"]},
            "6": {"name": "300s", "aliases": ["300sec"]},
            "7": {"name": "custom", "aliases": []},
        },
        "reserved": [],
    },
    "update_period": {
        "spec_ref": "Table 8-110 (UpdatePeriodSelect)",
        "values": {
            "0": {"name": "1s", "aliases": ["1sec"]},
            "1": {"name": "5s", "aliases": ["5sec"]},
        },
        "reserved": [],
    },
    "host_gen_clock": {
        "spec_ref": "Table 8-110 (HostPRBSGeneratorClockSource)",
        "values": {
            "0": {"name": "internal", "aliases": ["internal-clock"]},
            "1": {"name": "ref-media-lane-1", "aliases": []},
            "2": {"name": "ref-media-lane-2", "aliases": []},
            "3": {"name": "ref-media-lane-3", "aliases": []},
            "4": {"name": "ref-media-lane-4", "aliases": []},
            "5": {"name": "ref-media-lane-5", "aliases": []},
            "6": {"name": "ref-media-lane-6", "aliases": []},
            "7": {"name": "ref-media-lane-7", "aliases": []},
            "8": {"name": "ref-media-lane-8", "aliases": []},
            "15": {"name": "recovered", "aliases": ["recovered-clock"]},
        },
        "reserved": [9, 10, 11, 12, 13, 14],
    },
    "media_gen_clock": {
        "spec_ref": "Table 8-110 (MediaPRBSGeneratorClockSource)",
        "values": {
            "0": {"name": "internal", "aliases": ["internal-clock"]},
            "1": {"name": "ref-clock", "aliases": ["reference"]},
            "2": {"name": "ref-host-lane-1", "aliases": []},
            "3": {"name": "ref-host-lane-2", "aliases": []},
            "4": {"name": "ref-host-lane-3", "aliases": []},
            "5": {"name": "ref-host-lane-4", "aliases": []},
            "6": {"name": "ref-host-lane-5", "aliases": []},
            "7": {"name": "ref-host-lane-6", "aliases": []},
            "8": {"name": "ref-host-lane-7", "aliases": []},
            "9": {"name": "ref-host-lane-8", "aliases": []},
            "15": {"name": "recovered", "aliases": ["recovered-clock"]},
        },
        "reserved": [10, 11, 12, 13, 14],
    },
    "prbs_checker_clock": {
        "spec_ref": "Table 8-110 (PRBSCheckerClockSource)",
        "values": {
            "0": {"name": "recovered", "aliases": ["recovered-clock"]},
            "1": {"name": "internal", "aliases": ["internal-clock"]},
            "2": {"name": "reference", "aliases": ["ref-clock"]},
        },
        "reserved": [3],
    },
    "diagnostics_selector": {
        "spec_ref": "Table 8-119 (Diagnostics Selector Options)",
        "values": {
            "0": {"name": "none", "aliases": []},
            "1": {"name": "ber", "aliases": ["realtime-ber"]},
            "2": {"name": "host-counters-1-4", "aliases": []},
            "3": {"name": "host-counters-5-8", "aliases": []},
            "4": {"name": "media-counters-1-4", "aliases": []},
            "5": {"name": "media-counters-5-8", "aliases": []},
            "6": {"name": "snr", "aliases": ["realtime-snr"]},
            "17": {"name": "gated-ber", "aliases": []},
            "18": {"name": "gated-host-counters-1-4", "aliases": []},
            "19": {"name": "gated-host-counters-5-8", "aliases": []},
            "20": {"name": "gated-media-counters-1-4", "aliases": []},
            "21": {"name": "gated-media-counters-5-8", "aliases": []},
        },
        "reserved": list(range(7, 17)) + list(range(22, 192)),
    },
    "np_state": {
        "spec_ref": "Table 8-136 (Network Path State Encoding)",
        "values": {
            "1": {"name": "NPDeactivated", "aliases": ["deactivated"]},
            "2": {"name": "NPInit", "aliases": ["init"]},
            "3": {"name": "NPDeinit", "aliases": ["deinit"]},
            "4": {"name": "NPActivated", "aliases": ["activated"]},
            "5": {"name": "NPTxTurnOn", "aliases": ["tx-turn-on"]},
            "6": {"name": "NPTxTurnOff", "aliases": ["tx-turn-off"]},
            "7": {"name": "NPInitialized", "aliases": ["initialized"]},
        },
        "reserved": [0, 8, 9, 10, 11, 12, 13, 14, 15],
    },
    "np_config_status": {
        "spec_ref": "Table 8-133 (NP Configuration Command Result Status Codes)",
        "values": {
            "0": {"name": "ConfigUndefined", "aliases": ["undefined"]},
            "1": {"name": "ConfigSuccess", "aliases": ["success"]},
            "2": {"name": "ConfigRejected", "aliases": ["rejected"]},
            "3": {"name": "ConfigRejectedInvalidAppSel", "aliases": ["invalid-appsel"]},
            "4": {"name": "ConfigRejectedInvalidNetworkPath", "aliases": ["invalid-np"]},
            "6": {"name": "ConfigRejectedLanesInUse", "aliases": ["lanes-in-use"]},
            "7": {"name": "ConfigRejectedPartialNetworkPath", "aliases": ["partial-np"]},
            "12": {"name": "ConfigInProgress", "aliases": ["in-progress"]},
        },
        "reserved": [5, 8, 9, 10, 11, 13, 14, 15],
    },
    # 1-bit polarity semantic tables.
    "bit_active_high": {
        "spec_ref": "1-bit active-high control (0=disable, 1=enable)",
        "values": {
            "0": {"name": "disable", "aliases": ["disabled", "off", "false"]},
            "1": {"name": "enable", "aliases": ["enabled", "on", "true"]},
        },
        "reserved": [],
    },
    "bit_disable_control": {
        "spec_ref": "1-bit active-high DISABLE control (0=output-enabled, 1=output-disabled)",
        "values": {
            "0": {"name": "output-enabled", "aliases": ["normal", "unblocked", "false"]},
            "1": {"name": "output-disabled", "aliases": ["disabled-state", "shut", "true"]},
        },
        "reserved": [],
        "ambiguous_reject": {
            "enable": "field is an active-high *Disable* bit (1=output-disabled, 0=output-enabled); use 'output-disabled' / 'output-enabled' or 1 / 0",
            "disable": "field is an active-high *Disable* bit (1=output-disabled, 0=output-enabled); use 'output-disabled' / 'output-enabled' or 1 / 0",
        },
    },
    "bit_deinit_control": {
        "spec_ref": "1-bit Data/Network Path Deinit control (0=initialize, 1=deinitialize)",
        "values": {
            "0": {"name": "initialize", "aliases": ["init", "false"]},
            "1": {"name": "deinitialize", "aliases": ["deinit", "true"]},
        },
        "reserved": [],
        "ambiguous_reject": {
            "enable": "field is an active-high *Deinit* bit (1=deinitialize, 0=initialize); use 'initialize' / 'deinitialize' or 0 / 1",
            "disable": "field is an active-high *Deinit* bit (1=deinitialize, 0=initialize); use 'initialize' / 'deinitialize' or 0 / 1",
        },
    },
    "bit_mask_control": {
        "spec_ref": "1-bit interrupt Mask control (0=unmasked/active, 1=masked/suppressed)",
        "values": {
            "0": {"name": "unmasked", "aliases": ["interrupt-enabled", "false"]},
            "1": {"name": "masked", "aliases": ["interrupt-suppressed", "true"]},
        },
        "reserved": [],
    },
    "bit_wo_trigger": {
        "spec_ref": "1-bit Write-Only trigger (0=no-action, 1=trigger)",
        "values": {
            "0": {"name": "no-action", "aliases": ["noop", "false"]},
            "1": {"name": "trigger", "aliases": ["apply", "fire", "true"]},
        },
        "reserved": [],
    },
}

BYTE_RE = re.compile(r"^(\d{1,3})(?:\s*[-–]\s*(\d{1,3}))?$")
BITS_RE = re.compile(r"^([0-7])(?:\s*[-–]\s*([0-7]))?$")
ADV_RE = re.compile(r"(?:Advertisement|Condition)\s*:\s*[^0-9A-Fa-f]*([0-9A-Fa-f]{2}h:\d{1,3}(?:\.[0-7](?:-[0-7])?)?)")
CS_RE = re.compile(r"\b(SCS0|SCS1|ACS)::")
DTYPE_RE = re.compile(r"\b(U8|S8|U16|S16|U32|S32|U64|F16|ASCII)\b")


def _clean(cell: str | None) -> str:
    if not cell:
        return ""
    return re.sub(r"\s+", " ", cell.replace("\u00ad", "")).strip()


def _collapse_merged_cols(rows: list[list[str | None]]) -> list[list[str]]:
    if not rows:
        return []
    hdr = rows[0]
    if None not in hdr and len(hdr) <= 5:
        return [[_clean(c) for c in r] for r in rows]
    groups: list[list[int]] = []
    for idx, h in enumerate(hdr):
        if h is not None and _clean(h) != "" or not groups:
            groups.append([idx])
        else:
            groups[-1].append(idx)
    out: list[list[str]] = []
    for r in rows:
        merged_row = []
        for g in groups:
            parts: list[str] = []
            for i in g:
                if i < len(r):
                    val = _clean(r[i])
                    if val and (not parts or val != parts[-1]):
                        parts.append(val)
            merged_row.append(" ".join(parts))
        out.append(merged_row)
    return out


def _parse_access(raw_type: str, page_default: str) -> tuple[str, str]:
    t = raw_type.upper()
    if "RO/COR" in t or "COR" in t:
        access = "RO/COR"
    elif "RW" in t:
        access = "RW"
    elif "WO" in t:
        access = "WO"
    elif "RO" in t:
        access = "RO"
    else:
        access = page_default if page_default in ("RO", "RW", "RO/COR") else "RO"

    opt = "Opt."
    for tag in ("Rqd.", "Adv.", "Cnd.", "Opt."):
        if tag.upper().rstrip(".") in t:
            opt = tag
            break
    return access, opt


def _is_reg_header(row: list[str]) -> str | None:
    if len(row) != 5:
        return None
    c0, c1, c2 = row[0].lower(), row[1].lower(), row[2].lower()
    if "offset" in c0 or "lane" in c0:
        return None
    if ("byte" in c0 or "address" in c0) and "bit" in c1 and ("name" in c2 or "field" in c2 or "register" in c2):
        return "bit5"
    if ("byte" in c0 or "address" in c0) and ("length" in c1 or "size" in c1) and ("name" in c2 or "field" in c2 or "register" in c2):
        return "len5"
    return None


def _is_continuation_data_row(row: list[str]) -> bool:
    if len(row) != 5:
        return False
    c0, c1, c2 = row[0].strip().rstrip("-–"), row[1].strip(), row[2].strip()
    if c0 != "" and not BYTE_RE.match(c0) and not c0.isdigit():
        return False
    if not BITS_RE.match(c1):
        return False
    return bool(c2)


def _clean_field_name(raw_name: str) -> str:
    name = raw_name.strip()
    if not name or name in ("-", "—", "–") or name.lower().startswith("reserved") or name.lower().startswith("custom"):
        return ""
    name = re.sub(r"\s*\([^)]*\)\s*$", "", name).strip()
    if " " in name and re.match(r"^[A-Za-z0-9_<> ]+$", name):
        name = "".join(w[:1].upper() + w[1:] for w in name.split())
    return name


def _infer_control_set(page_key: str, byte_start: int, desc: str) -> str | None:
    m = CS_RE.search(desc)
    if m:
        return m.group(1)
    if page_key == "10h":
        if 143 <= byte_start <= 177:
            return "SCS0"
        if 178 <= byte_start <= 212:
            return "SCS1"
    elif page_key == "11h":
        if 206 <= byte_start <= 234:
            return "ACS"
    elif page_key == "16h":
        if (128 <= byte_start <= 143) or byte_start in (162, 163):
            return "SCS0"
        if (144 <= byte_start <= 159) or byte_start in (164, 165):
            return "SCS1"
        if 170 <= byte_start <= 185:
            return "ACS"
    elif page_key == "19h":
        if 128 <= byte_start <= 143:
            return "ACS"
    return None


def _attach_value_semantics(entry: dict[str, Any]) -> None:
    """Attach value_table and/or unit_scale metadata based on field name, page, width, and description."""
    name = entry["name"]
    page = entry["page"]
    width = entry["bit_width"]
    access = entry["access"]

    vtable: str | None = None
    unit_info: dict[str, Any] | None = None

    # 1. Multi-bit named value / coded physical unit tables
    if name.startswith("FixedInputEqTargetTx"):
        vtable = "tx_input_eq"
    elif name.startswith("OutputEqPreCursorTargetRx"):
        vtable = "rx_output_eq_pre"
    elif name.startswith("OutputEqPostCursorTargetRx"):
        vtable = "rx_output_eq_post"
    elif name.startswith("OutputAmplitudeTargetRx"):
        vtable = "rx_output_amplitude"
    elif name.startswith("AdaptiveInputEqRecallTx"):
        vtable = "eq_recall_buffer"
    elif name.startswith("AdaptiveInputEqStoreTx"):
        vtable = "eq_store_buffer"
    elif name == "SquelchMethodSelect":
        vtable = "squelch_method"
    elif name == "ModuleState":
        vtable = "module_state"
    elif name == "MediaType":
        vtable = "media_type"
    elif "MaxDuration" in name and width == 4:
        vtable = "state_duration"
    elif name.startswith("DPStateHostLane"):
        vtable = "dp_state"
    elif name.startswith("ConfigStatusLane"):
        vtable = "config_status"
    elif name.startswith("GridSpacingTx"):
        vtable = "laser_grid_spacing"
    elif "PatternSelect" in name and page == "13h":
        vtable = "prbs_pattern"
    elif name == "MeasurementTime" and page == "13h":
        vtable = "measurement_time"
    elif name == "UpdatePeriodSelect" and page == "13h":
        vtable = "update_period"
    elif name == "HostPRBSGeneratorClockSource":
        vtable = "host_gen_clock"
    elif name == "MediaPRBSGeneratorClockSource":
        vtable = "media_gen_clock"
    elif name in ("HostPRBSCheckerClockSource", "MediaPRBSCheckerClockSource"):
        vtable = "prbs_checker_clock"
    elif name == "DiagnosticsSelector":
        vtable = "diagnostics_selector"
    elif name.startswith("NPStateHostLane"):
        vtable = "np_state"
    elif name.startswith("NPConfigStatusLane"):
        vtable = "np_config_status"
    # 2. 1-bit polarity-aware semantic tables
    elif width == 1:
        if access == "WO" or name.startswith("Apply") or name == "SoftwareReset":
            vtable = "bit_wo_trigger"
        elif "Deinit" in name:
            vtable = "bit_deinit_control"
        elif "Disable" in name:
            vtable = "bit_disable_control"
        elif "Mask" in name:
            vtable = "bit_mask_control"
        elif access == "RW":
            vtable = "bit_active_high"

    # 3. Fixed-point physical unit scaling (e.g. GHz / MHz, dBm, C, ns)
    if name.startswith("FineTuningOffsetTx") or name.startswith("CurrentLaserFrequencyTx"):
        unit_info = {"unit": "GHz", "lsb": 0.001, "alt_units": {"ghz": 1000.0, "mhz": 1.0}}
    elif name.startswith("TargetOutputPowerTx"):
        unit_info = {"unit": "dBm", "lsb": 0.01, "alt_units": {"dbm": 100.0}}
    elif name == "FineIntervalLength":
        unit_info = {"unit": "ms", "lsb": 0.1, "alt_units": {"ms": 10.0, "s": 10000.0}}

    entry["value_table"] = vtable
    entry["unit_scale"] = unit_info


def _expand_field(entry: dict[str, Any]) -> list[dict[str, Any]]:
    name = entry["name"]
    if "<n>" not in name and "<i>" not in name:
        _attach_value_semantics(entry)
        return [entry]
    token = "<n>" if "<n>" in name else "<i>"
    b0, b1 = entry["byte_start"], entry["byte_end"]
    span = b1 - b0 + 1
    bit_hi, bit_lo = entry["bit_hi"], entry["bit_lo"]

    if span == 1 and bit_hi == 7 and bit_lo == 0 and ("bit <n>-1" in entry["description"].lower() or "one bit per" in entry["description"].lower()):
        expanded = []
        for lane in range(1, 9):
            e = dict(entry)
            e["name"] = name.replace(token, str(lane))
            e["bit_hi"] = lane - 1
            e["bit_lo"] = lane - 1
            e["bit_width"] = 1
            e["data_type"] = "BITS"
            e["lane"] = lane
            e["template"] = name
            _attach_value_semantics(e)
            expanded.append(e)
        return expanded

    if span in (8, 16, 32):
        stride = span // 8
        expanded = []
        for lane in range(1, 9):
            e = dict(entry)
            e["name"] = name.replace(token, str(lane))
            e["byte_start"] = b0 + (lane - 1) * stride
            e["byte_end"] = e["byte_start"] + stride - 1
            e["byte_length"] = stride
            e["bit_width"] = (stride * 8) if stride > 1 else (bit_hi - bit_lo + 1)
            if stride == 1 and e["data_type"] == "BYTES":
                e["data_type"] = "BITS" if e["bit_width"] < 8 else "U8"
            elif stride == 2 and e["data_type"] == "BYTES":
                e["data_type"] = "U16"
            elif stride == 4 and e["data_type"] == "BYTES":
                e["data_type"] = "U32"
            e["lane"] = lane
            e["template"] = name
            _attach_value_semantics(e)
            expanded.append(e)
        return expanded

    _attach_value_semantics(entry)
    return [entry]


def _extract_pdf_tables_stdlib(pdf_path: Path, first_page: int, last_page: int) -> dict[int, list[tuple[str, list[list[str]]]]]:
    """Extract 5-column register tables per PDF page using only stdlib + pdftotext -bbox-layout."""
    xml_out = subprocess.check_output(
        ["pdftotext", "-bbox-layout", "-f", str(first_page), "-l", str(last_page), str(pdf_path), "-"],
        text=True,
    )
    xml_clean = re.sub(r'\sxmlns="[^"]+"', "", xml_out, count=1)
    root = ET.fromstring(xml_clean)
    page_els = root.findall(".//page")

    tables_by_page: dict[int, list[tuple[str, list[list[str]]]]] = {}
    active_cuts: list[float] | None = None
    active_kind: str | None = None

    for offset, pel in enumerate(page_els):
        pno = first_page + offset
        words = []
        for w in pel.findall(".//word"):
            xm = float(w.attrib["xMin"])
            ym = float(w.attrib["yMin"])
            txt = (w.text or "").strip()
            # Filter left-margin spec line numbers (xMin < 48) and top/bottom running headers/footers
            if txt and xm >= 48.0 and 52.0 <= ym <= 785.0:
                words.append((ym, xm, txt))
        words.sort()

        # Group words into visual horizontal lines (within 3.6pt yMin tolerance)
        lines: list[tuple[float, list[tuple[float, str]]]] = []
        for ym, xm, txt in words:
            if not lines or abs(ym - lines[-1][0]) > 3.6:
                lines.append((ym, [(xm, txt)]))
            else:
                lines[-1][1].append((xm, txt))

        page_tables: list[tuple[str, list[list[str]]]] = []
        cur_rows: list[list[str]] | None = None

        # If continuing an open table across a page break, check if the top lines look like table rows
        if active_cuts is not None and active_kind is not None:
            cur_rows = []
            page_tables.append((active_kind, cur_rows))

        idx = 0
        while idx < len(lines):
            ym, wl = lines[idx]
            wl.sort()
            full_line = " ".join(t for _, t in wl)
            low_toks = [t.lower().strip("()") for _, t in wl]

            # Detect caption or section heading terminating any open table
            if re.match(r"^(?:Table\s+8-\d+|8\.\d+(?:\.\d+)*\s+[A-Z])", full_line) and (wl[0][0] < 57.0 or full_line.startswith("Table 8-")):
                cur_rows = None
                active_cuts = None
                active_kind = None
                idx += 1
                continue

            # Detect 5-column register table header row
            has_byte_hdr = any(t in ("byte", "bytes", "address") for t in low_toks) and wl[0][0] < 85.0
            has_type_hdr = "type" in low_toks and any(x > 460.0 and t.lower() == "type" for x, t in wl)
            has_col1_hdr = any(t in ("bit", "bits", "length", "size") for t in low_toks)
            # Make sure next line isn't "Offset" (like Table 8-19 'Byte Offset' template table)
            next_line_str = " ".join(t for _, t in sorted(lines[idx + 1][1])) if idx + 1 < len(lines) else ""
            is_byte_offset_tmpl = "offset" in low_toks or next_line_str.lower().startswith("offset")

            if has_byte_hdr and has_type_hdr and has_col1_hdr and not is_byte_offset_tmpl:
                x_col1 = next(x for x, t in wl if t.lower().strip("()") in ("bit", "bits", "length", "size"))
                # Name column starts after col1 and before x=210
                name_cands = [x for x, t in wl if x > x_col1 + 12.0 and x < 210.0]
                x_col2 = name_cands[0] if name_cands else (x_col1 + 26.0)
                # Description column starts after name column
                desc_cands = [x for x, t in wl if x > x_col2 + 45.0 and x < 450.0]
                x_col3 = desc_cands[0] if desc_cands else 235.0
                x_col4 = next(x for x, t in wl if x > 460.0 and t.lower() == "type")

                active_cuts = [x_col1 - 6.0, x_col2 - 6.0, x_col3 - 8.0, x_col4 - 10.0]
                active_kind = "len5" if any(t in ("length", "size") for t in low_toks) else "bit5"
                cur_rows = []
                page_tables.append((active_kind, cur_rows))
                # Skip secondary header wrap line like "(bytes)" or "Name" immediately below header
                if idx + 1 < len(lines) and (lines[idx + 1][0] - ym) < 14.0:
                    nxt_wl = sorted(lines[idx + 1][1])
                    nxt_txt = " ".join(t.lower() for _, t in nxt_wl)
                    if nxt_txt in ("(bytes)", "name", "(bytes) name"):
                        idx += 1
                idx += 1
                continue

            # Non-register table headers (e.g. Overview, Encoding, Code, Lane, Pattern ID) close current table
            first_word_low = low_toks[0] if low_toks else ""
            if not has_type_hdr and first_word_low in ("encoding", "code", "lane", "pattern", "multiplex", "diagnostics", "configuration", "far", "auto"):
                cur_rows = None
                active_cuts = None
                active_kind = None
                idx += 1
                continue
            if not has_type_hdr and "subject" in low_toks and first_word_low in ("byte", "bytes", "address"):
                cur_rows = None
                active_cuts = None
                active_kind = None
                idx += 1
                continue

            # Prose paragraph at left margin (xMin ~ 53.9) outside table byte column
            if cur_rows is not None and active_cuts is not None:
                if wl[0][0] < 54.8 and not re.match(r"^\d{1,3}(?:[-–]\d{1,3})?[-–]?$", wl[0][1]):
                    # Left-aligned prose paragraph below a table
                    cur_rows = None
                    active_cuts = None
                    active_kind = None
                    idx += 1
                    continue

                cols = ["", "", "", "", ""]
                for xm, txt in wl:
                    if xm < active_cuts[0]:
                        cidx = 0
                    elif xm < active_cuts[1]:
                        cidx = 1
                    elif xm < active_cuts[2]:
                        cidx = 2
                    elif xm < active_cuts[3]:
                        cidx = 3
                    else:
                        cidx = 4
                    cols[cidx] = (cols[cidx] + " " + txt).strip() if cols[cidx] else txt
                cur_rows.append([_clean(c) for c in cols])

            idx += 1

        tables_by_page[pno] = [(k, r) for k, r in page_tables if r]
    return tables_by_page


def extract_schema(pdf_path: Path) -> dict[str, Any]:
    min_p = min(m["pdf_pages"][0] for m in PAGES_META.values())
    max_p = max(m["pdf_pages"][1] for m in PAGES_META.values())
    all_tables = _extract_pdf_tables_stdlib(pdf_path, min_p, max_p)
    pages_out: dict[str, Any] = {}

    for page_key, meta in PAGES_META.items():
        p_start, p_end = meta["pdf_pages"]
        raw_fields: list[dict[str, Any]] = []
        cur_byte_start = meta["byte_range"][0]
        cur_byte_end = cur_byte_start
        cur_type = meta["access"]

        for pno in range(p_start, p_end + 1):
            for kind, rows in all_tables.get(pno, []):
                # Pre-merge split continuation sub-rows (e.g. "152-" + "167" and multi-line descriptions)
                merged_rows: list[list[str]] = []
                for r in rows:
                    if len(r) < 5:
                        continue
                    rb, rbit, rname, rdesc, rtype = r[0], r[1], r[2], r[3], r[4]
                    if merged_rows and not rname and not rbit:
                        prev = merged_rows[-1]
                        if rb and (prev[0].endswith("-") or prev[0].endswith("–")):
                            prev[0] = (prev[0] + rb).strip()
                        elif not rb:
                            pass
                        else:
                            # New byte range with blank name (e.g. Reserved row without dash)
                            merged_rows.append([rb, rbit, rname, rdesc, rtype])
                            continue
                        if rdesc:
                            prev[3] = (prev[3] + " " + rdesc).strip()
                        if rtype:
                            prev[4] = (prev[4] + " " + rtype).strip()
                    else:
                        merged_rows.append([rb, rbit, rname, rdesc, rtype])

                for r in merged_rows:
                    c_byte, c_bit, c_name, c_desc, c_type = r[0], r[1], r[2], r[3], r[4]

                    # Extract first valid "N" or "N-M" byte range token.
                    c_byte_norm = c_byte.replace(" ", "")
                    if c_byte_norm:
                        bm = re.match(r"^(\d{1,3})(?:[-–](\d{1,3}))?", c_byte_norm)
                        if not bm:
                            continue
                        cur_byte_start = int(bm.group(1))
                        cur_byte_end = int(bm.group(2)) if bm.group(2) else cur_byte_start

                    if any(tok in c_type.upper() for tok in ("RW", "RO", "WO", "COR")):
                        cur_type = c_type
                    eff_type = c_type if any(tok in c_type.upper() for tok in ("RW", "RO", "WO", "COR")) else f"{cur_type} {c_type}"

                    fname = _clean_field_name(c_name)
                    if not fname:
                        continue

                    if kind == "len5":
                        bit_hi, bit_lo = 7, 0
                    else:
                        bitm = BITS_RE.match(c_bit.replace(" ", ""))
                        if bitm:
                            b_a = int(bitm.group(1))
                            b_b = int(bitm.group(2)) if bitm.group(2) is not None else b_a
                            bit_hi, bit_lo = max(b_a, b_b), min(b_a, b_b)
                        else:
                            bit_hi, bit_lo = 7, 0

                    lo_bound, hi_bound = meta["byte_range"]
                    if not (lo_bound <= cur_byte_start <= hi_bound):
                        continue

                    access, optionality = _parse_access(eff_type, meta["access"])
                    dtype_m = DTYPE_RE.search(c_desc)
                    byte_len = cur_byte_end - cur_byte_start + 1
                    if dtype_m:
                        dtype = dtype_m.group(1)
                    elif "ASCII" in c_desc.upper():
                        dtype = "ASCII"
                    elif byte_len == 2:
                        dtype = "U16"
                    elif byte_len == 4:
                        dtype = "U32"
                    elif byte_len > 1:
                        dtype = "BYTES"
                    else:
                        dtype = "BITS" if (bit_hi - bit_lo + 1) < 8 else "U8"

                    adv_m = ADV_RE.search(c_desc)
                    cset = _infer_control_set(page_key, cur_byte_start, c_desc)

                    entry: dict[str, Any] = {
                        "name": fname,
                        "page": page_key,
                        "byte_start": cur_byte_start,
                        "byte_end": cur_byte_end,
                        "byte_length": byte_len,
                        "bit_hi": bit_hi,
                        "bit_lo": bit_lo,
                        "bit_width": (byte_len * 8) if byte_len > 1 else (bit_hi - bit_lo + 1),
                        "access": access,
                        "optionality": optionality,
                        "data_type": dtype,
                        "control_set": cset,
                        "advertisement": adv_m.group(1) if adv_m else None,
                        "single_byte_write_only": "single-byte write" in c_desc.lower() or "single byte write" in c_desc.lower(),
                        "pdf_page": pno,
                        "description": c_desc[:400],
                    }
                    raw_fields.extend(_expand_field(entry))

        if page_key == "03h" and not raw_fields:
            raw_fields.append({
                "name": "UserEEPROM",
                "page": "03h",
                "byte_start": 128,
                "byte_end": 255,
                "byte_length": 128,
                "bit_hi": 7,
                "bit_lo": 0,
                "bit_width": 1024,
                "access": "RW",
                "optionality": "Adv.",
                "data_type": "BYTES",
                "control_set": None,
                "advertisement": "01h:142.2",
                "single_byte_write_only": False,
                "value_table": None,
                "unit_scale": None,
                "pdf_page": 162,
                "description": "Host-writable non-volatile User EEPROM (up to 8 bytes per single I2C WRITE, max 128 bytes total).",
            })
            for idx in range(128):
                raw_fields.append({
                    "name": f"UserByte{idx}",
                    "page": "03h",
                    "byte_start": 128 + idx,
                    "byte_end": 128 + idx,
                    "byte_length": 1,
                    "bit_hi": 7,
                    "bit_lo": 0,
                    "bit_width": 8,
                    "access": "RW",
                    "optionality": "Adv.",
                    "data_type": "U8",
                    "control_set": None,
                    "advertisement": "01h:142.2",
                    "single_byte_write_only": False,
                    "value_table": None,
                    "unit_scale": None,
                    "pdf_page": 162,
                    "description": f"User NV RAM byte {idx} at 03h:{128 + idx}.",
                })

        if page_key == "2Dh":
            raw_fields = []
            for inst in range(1, 257):
                b_off = 128 + (inst - 1) // 2
                is_odd = (inst % 2) == 1
                raw_fields.append({
                    "name": f"VDMMaskQuad{inst}",
                    "page": "2Dh",
                    "byte_start": b_off,
                    "byte_end": b_off,
                    "byte_length": 1,
                    "bit_hi": 7 if not is_odd else 3,
                    "bit_lo": 4 if not is_odd else 0,
                    "bit_width": 4,
                    "access": "RW",
                    "optionality": "Adv.",
                    "data_type": "BITS",
                    "control_set": None,
                    "advertisement": "01h:142.6",
                    "single_byte_write_only": False,
                    "value_table": None,
                    "unit_scale": None,
                    "pdf_page": 246,
                    "description": f"4-bit alarm/warning threshold crossing mask nibble for VDM instance {inst}.",
                })

        # Propagate shared Advertisement pointer across sibling Lane1..8 fields in the same group
        by_stem: dict[tuple[str | None, str], str] = {}
        for f in raw_fields:
            stem = re.sub(r"[1-8]$", "", f["name"])
            if f.get("advertisement"):
                by_stem[(f.get("control_set"), stem)] = f["advertisement"]
        for f in raw_fields:
            if not f.get("advertisement") and re.search(r"[1-8]$", f["name"]):
                stem = re.sub(r"[1-8]$", "", f["name"])
                if (f.get("control_set"), stem) in by_stem:
                    f["advertisement"] = by_stem[(f.get("control_set"), stem)]

        pages_out[page_key] = {
            "page": page_key,
            "page_hex": meta["page_hex"],
            "title": meta["title"],
            "aliases": meta["aliases"],
            "banked": meta["banked"],
            "max_banks": meta["max_banks"],
            "access": meta["access"],
            "byte_range": meta["byte_range"],
            "fields": raw_fields,
        }

    total_fields = sum(len(p["fields"]) for p in pages_out.values())
    writable_fields = sum(
        1 for p in pages_out.values() for f in p["fields"] if f["access"] in ("RW", "WO")
    )
    enum_fields = sum(
        1 for p in pages_out.values() for f in p["fields"] if f.get("value_table") or f.get("unit_scale")
    )
    return {
        "spec": "OIF-CMIS-05.2",
        "revision": "5.2",
        "date": "2022-04-27",
        "total_pages": len(pages_out),
        "total_fields": total_fields,
        "writable_fields": writable_fields,
        "typed_value_fields": enum_fields,
        "value_tables": VALUE_TABLES,
        "pages": pages_out,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pdf", type=Path, help="Path to OIF-CMIS-05.2.pdf")
    ap.add_argument("-o", "--output", type=Path, required=True, help="Output JSON schema path")
    args = ap.parse_args()

    schema = extract_schema(args.pdf)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(schema, indent=2) + "\n")
    print(
        f"Extracted {schema['total_fields']} fields ({schema['writable_fields']} writable, "
        f"{schema['typed_value_fields']} with named enums/units) across {schema['total_pages']} CMIS pages -> {args.output}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
