# SR Linux CMIS Integration Architecture and Hardware Design (`v1.0.0`)

## 1. Executive Summary

This document defines the architecture for configuring and inspecting OIF CMIS 4.x and 5.2 transceivers on Nokia SR Linux through three coordinated interfaces:

1. **SR Linux CLI Extension & YANG Model**: Enables `interface ethernet-X/Y cmis "<blob>"` configuration and `info cmis ...` operational commands inside `sr_cli`.
2. **Standalone `cmis` CLI (`src/cmis.py`)**: Provides dry-run and hardware execution on the Linux shell (`cmis`) and validates fields, offsets, banks, and values against the OIF-CMIS-05.2 schema.
3. **NDK Daemon (`src/cmis_ndk_agent.py`)**: Subscribes to YANG configuration and transceiver state in IDB, arbitrates `0x50` I2C writes against `sr_device_mgr` polling, applies configuration on commit and hotswap, and supports I2C trace capture via `src/i2cshark.py`.

---

## 2. Goals and Constraints

1. **Strict Scope Locking (`0x50` Only)**: No user-facing `i2cget` or `i2cset` utilities are distributed. Hardware I2C access is confined to transceivers at I2C address `0x50` on validated platform buses.
2. **Zero External Python Dependencies**: All modules use only the Python 3 standard library (`python3 -I`), apart from SR Linux built-in `srlinux` and `sdk_protos` modules on target switches.
3. **Direct Kernel `ioctl` I2C**: Reads and writes use `/dev/i2c-N` `ioctl` calls (`I2C_SLAVE_FORCE`, `I2C_RDWR`, and `I2C_SMBUS`) rather than shelling out to `i2c-tools`.
4. **Coexistence with `sr_device_mgr`**: External CMIS writes avoid electrical, mux, `CdbIsBusy`, and `PageSelect (0x7f)` collisions with `sr_device_mgr` DDM polling.
5. **Dual Input Support**: Every command accepts both CMIS field or enumeration names and explicit raw hex or decimal offsets and values.
6. **CMIS 4.x and 5.x Compatibility**: Identifies transceiver CMIS revision from lower page `00h` byte `0x01` (`CmisRevision`) and flags revision-specific fields such as Page `12h` `GridSpacingTx` (`33 GHz` / `75 GHz` bit encoding change between 4.x and 5.x).

---

## 3. System Components

| Component | File | Purpose |
| --- | --- | --- |
| CMIS Schema Engine, Shell CLI, and `sr_cli` Plugin | [src/cmis.py](../src/cmis.py) | Parses CMIS commands, encodes or decodes `00h`–`2Fh`, enforces `0x50` locking, executes `ioctl` I2C, and implements `PluginEntryPoint` |
| CMIS NDK Agent | [src/cmis_ndk_agent.py](../src/cmis_ndk_agent.py) | Worker queue daemon for IDB state tracking, `DdmPhaseTracker` poll avoidance, `CdbIsBusy` deferral, commit/hotswap apply, and telemetry |
| Kernel Trace I2C Capture | [src/i2cshark.py](../src/i2cshark.py) | Streams kernel `tracefs` `i2c_write` / `i2c_read` / `i2c_result` events and exports `DLT=209` `.pcap` files |
| CMIS 5.2 JSON Schema | [schemas/cmis-05.2.schema.json](../schemas/cmis-05.2.schema.json) | Extracted field, offset, bitmask, and enumeration definitions |
| Platform Bus Tables | [schemas/platform_bus_tables.json](../schemas/platform_bus_tables.json) | Static interface-to-I2C bus tables per Nokia SR Linux hardware platform |
| YANG Module | [packaging/yang/srl_cmis.yang](../packaging/yang/srl_cmis.yang) | SR Linux configuration and state definitions under `/interface/cmis` |
| `app_mgr` Manifest | [packaging/appmgr/cmis_agent.yml](../packaging/appmgr/cmis_agent.yml) | Daemon lifecycle configuration for SR Linux `app_mgr` (`run-as-user: root`) |
| Distribution Builder | [tools/build_dist.py](../tools/build_dist.py) | Container-backed sourceless `.pyc` compiler and smoke tester |

---

## 4. Platform Architecture and Hardware Bus Discovery

### 4.1 Platform Families

Hardware discovery in Nokia SR Linux containers identifies distinct I2C backends inside `libsr_device_mgr_lib.so`:

1. **Direct Linux I2C Platforms** (Fixed 7220 IXR D-series, H-series, E-series, and 7250 IXR-X systems):
   - Transceivers appear as `/dev/i2c-<bus_id>` devices (kernel `PCA9548` mux channels or FPGA virtual buses).
   - Both `sr_device_mgr` (`LinuxCpuI2C` and `FpgaI2C`) and the kernel `optoe` driver target EEPROM address `0x50`.
2. **Modular CPM/IMM Platforms** (7250 IXR-6/10, 7730 SXR):
   - Linecard transceivers sit behind slot-local FPGAs or chassis IPC and are excluded from direct `/dev/i2c-*` access.

### 4.2 Static Platform Bus Tables

Instead of heuristic formula derivation, [schemas/platform_bus_tables.json](../schemas/platform_bus_tables.json) provides deterministic mappings verified against `libsr_device_mgr_lib.so` by [tools/extract_bus_tables.py](../tools/extract_bus_tables.py). Each platform record maps `(slot, port)` or `ethernet-1/N` to its exact Linux `bus_id`, port range, and optical standard.

---

## 5. `sr_device_mgr` Arbitration and Hardware I2C Protocol

### 5.1 How `sr_device_mgr` Performs Transceiver I2C

Binary inspection of `/opt/srlinux/lib/libsr_device_mgr_lib.so` shows how `sr_device_mgr` accesses transceivers:

1. **Thread-Safe Bus Locking Inside `sr_device_mgr` Only**: `I2cController` owns an internal per-bus mutex across `PageRead`, `PageWrite`, and `PageWriteMulti`. Because that mutex lives in `sr_device_mgr` process memory, external user processes do not share it.
2. **CMIS Polling Cadence (`GetStats` / `ReadEeprom`)**:
   - **DDM Telemetry Polling (60 s)**: `TransceiverMgr` reads pages `00h`, `01h`, and `11h` once every 60 s per populated port inside a fast `~2 ms` burst.
   - **Tunable Laser Polling (30 s)**: Coherent ZR/ZR+ optics also trigger `GetTunableStats` reads on pages `12h` and `13h` every 30 s.
3. **Kernel `i2c-dev` Arbitration**:
   - The Linux `i2c-dev` character driver enforces a per-adapter kernel mutex (`rt_mutex` on the root I2C bus during `PCA9548` mux selection + `i2c_transfer`), preventing concurrent electrical corruption on SCL/SDA.
   - However, a user-space page switch followed immediately by a `sr_device_mgr` `PageRead` across separate `ioctl` calls creates a **CMIS `PageSelect` (`0x7f`) race** unless serialized by timing and atomic block writes.

### 5.2 Multi-Layer Collision Avoidance Strategy

1. **Atomic `0x7e..0x7f` Bank and Page Select (`I2C_RDWR` Write)**:
   Instead of issuing two separate commands to write `BankSelect (0x7e)` and `PageSelect (0x7f)`, `src/cmis.py` sets both registers in one two-byte transaction or verifies `0x7f` before upper-memory operations (`>= 0x80`).
2. **Non-Destructive Page Restoration on Reads**:
   Before any paged read (`> 00h`), the engine saves the current `0x7f` value, selects the target page, reads the target bytes, and restores the original `0x7f` page when it changed.
3. **Real-Time Bus Busy + Dual Phase-Locked DDM Window Avoidance (`DdmPhaseTracker`)**:
   - **Layer 1 (Passive `tracefs` Probe)**: Reads kernel `/sys/kernel/tracing/events/i2c/*` (`trace_pipe`) or sysfs `optoe` activity to detect an active bus transfer burst right now.
   - **Layer 2 (IDB Timestamp Phase Lock)**: Subscribes to `dev_mgr:transceiver_monitor_info` updates via gRPC/IDB and learns both the **60 s DDM period** and the **30 s tunable period** per port.
   - When the predicted next poll falls within a configurable guard window (**default +/- 2 s**, giving a 4 s exclusion zone), `cmis_ndk_agent` sleeps past the predicted boundary before starting I2C transactions.
   - After an idle startup period, the agent automatically learns phase when it observes DDM telemetry updates or live `tracefs` bursts on `0x50`.
4. **CdbIsBusy Firmware Deferral (`0x25..0x26`)**:
   Before writing CMIS upper memory, the daemon inspects lower page `00h` bytes `0x25..0x26` (`CdbStatus1/2` bit 7 `CdbIsBusy`). If the module microcontroller is executing a CDB command, the daemon defers and retries until idle.
5. **Single Worker Queue Serialization**:
   All CLI commits, `info` hardware bypasses, and hotswap jobs feed a single thread-safe `queue.Queue` worker inside `cmis_ndk_agent`, preventing concurrent callers from interleaving bank/page selections.

---

## 6. Kernel I2C Trace Capture (`cmis shark`)

`src/i2cshark.py` streams kernel trace events from `/sys/kernel/tracing/events/i2c/` (`i2c_write`, `i2c_read`, `i2c_result`):

- Decodes `PCA9548` mux switches (single-byte control write), CMIS `0x7e..0x7f` bank/page selections, and EEPROM register offsets on `0x50`.
- Prints human-readable decoded frames to stdout (`cmis shark`) or writes standard `LINKTYPE_I2C_LINUX` (`DLT=209`) `.pcap` files readable by Wireshark and `tshark`.

---

## 7. Security and Distribution Model

- **Interface Lock**: `src/cmis.py` validates every bus ID against [schemas/platform_bus_tables.json](../schemas/platform_bus_tables.json) (or sysfs `PCA9548`/port verification) and hardcodes slave address `0x50`.
- **Sourceless Packaging**: `tools/build_dist.py` builds target-matched `.pyc` (or compressed sourceless bootstrap `.pyc`) modules inside a running Nokia SR Linux container so no `.py` source files are required on production switches.
