# srl-cmis

CMIS 4.x and 5.2 transceiver management suite for Nokia SR Linux (`v1.0.0`).

`srl-cmis` exposes OIF CMIS register read and write operations through the SR Linux CLI (`info` and configuration extensions), a standalone Linux shell command (`cmis`), a background NDK daemon (`cmis_ndk_agent`), and an I2C bus capture tool (`cmis shark` / `i2cshark`).

All hardware I2C access is locked to CMIS EEPROM address `0x50` on verified transceiver port buses.

## Features

- **Full OIF-CMIS-05.2 schema**: Supports pages `00h` through `2Fh` with named fields, bitmasks, enumerations, fixed-point scales, and raw page or byte offsets.
- **Hybrid transceiver inventory (`cmis list`)**: Combines SR Linux IDB metadata with an unpaged Lower Memory scan (`0x00..0x03`, `0x25..0x26`) that never writes `0x7f`.
- **SR Linux CLI and YANG integration**: Adds `cmis` read, write, and `info cmis` commands to the SR Linux CLI via [srl_cmis.yang](packaging/yang/srl_cmis.yang).
- **Safe hardware arbitration**: `cmis_ndk_agent` monitors kernel `tracefs` I2C events, learns `sr_device_mgr` DDM poll phases, defers during active firmware `CdbIsBusy` commands, and restores drifted `PageSelect (0x7f)` state after reads.
- **Hardware I2C capture (`cmis shark`)**: Captures kernel `i2c_write`, `i2c_read`, and `i2c_result` events and writes `LINKTYPE_I2C_LINUX` (`DLT=209`) `.pcap` files for packet analysis.
- **Zero third-party dependencies**: All runtime and build scripts use the Python 3 standard library only (`python3 -I`), apart from SR Linux built-in `srlinux` and `sdk_protos` packages on target switches.
- **Sourceless distribution builds**: Compiles bytecode-only (`.pyc`) or XOR+`zlib`+`base85` obscured `.py` deployment bundles against a running Nokia SR Linux container.

## Repository Layout

| Path | Description |
| --- | --- |
| [src/cmis.py](src/cmis.py) | Standalone CLI tool, SR Linux CLI plugin, and hardware I2C engine locked to `0x50` |
| [src/cmis_ndk_agent.py](src/cmis_ndk_agent.py) | NDK daemon for I2C arbitration, commit apply, and transceiver hotswap handling |
| [src/i2cshark.py](src/i2cshark.py) | Kernel `tracefs` I2C event listener and `DLT=209` PCAP writer |
| [schemas/cmis-05.2.schema.json](schemas/cmis-05.2.schema.json) | Extracted OIF-CMIS-05.2 page, field, and enumeration schema |
| [schemas/platform_bus_tables.json](schemas/platform_bus_tables.json) | Platform interface-to-I2C bus tables extracted from SR Linux |
| [packaging/appmgr/cmis_agent.yml](packaging/appmgr/cmis_agent.yml) | SR Linux `app_mgr` daemon manifest |
| [packaging/yang/srl_cmis.yang](packaging/yang/srl_cmis.yang) | SR Linux configuration and state YANG module |
| [packaging/uninstall.sh](packaging/uninstall.sh) | Standalone POSIX shell uninstaller bundled with distributions |
| [tools/build_dist.py](tools/build_dist.py) | Distribution builder using a running SR Linux container |
| [tools/extract_bus_tables.py](tools/extract_bus_tables.py) | Extractor for SR Linux transceiver I2C bus tables |
| [tools/embed_schema.py](tools/embed_schema.py) | Schema embedder for single-file `cmis.py` deployments |
| [tools/pdf2schema.py](tools/pdf2schema.py) | OIF CMIS PDF specification parser |
| [docs/DESIGN.md](docs/DESIGN.md) | System architecture and arbitration design |
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | SR Linux NDK agent and deployment guide |
| [docs/index.html](docs/index.html) | Interactive architecture reference for `sr_device_mgr` and I2C buses |
| [tests/test_cmis.py](tests/test_cmis.py) | Unit test suite (`unittest`) |

## Prerequisites

- Python 3.8 or later (matching the target SR Linux Python minor version for `.pyc` builds).
- Docker with a running Nokia SR Linux container image (for example `registry.srlinux.dev/pub/nokia_srlinux:26.10.1`) to compile target-matched `.pyc` artifacts and verify platform bus tables.

Start a SR Linux container before building:

```bash
docker run -d --rm -u root --name srl-cmis-builder \
  --entrypoint sleep registry.srlinux.dev/pub/nokia_srlinux:26.10.1 600
```

## Build

Run the unit tests and build the sourceless `.pyc` distribution in `dist/`:

```bash
make test
make build
```

Available Make targets:

| Target | Command | Description |
| --- | --- | --- |
| `make build` | `tools/build_dist.py --format pyc --container auto` | Verify bus tables, compile sourceless `.pyc` files, and run container smoke tests |
| `make build-obfuscated` | `tools/build_dist.py --format obfuscated` | Build XOR+`zlib`+`base85` obscured loader scripts |
| `make build-local` | `tools/build_dist.py --format pyc` | Build using the host Python interpreter without a container |
| `make extract-tables` | `tools/extract_bus_tables.py` | Refresh [schemas/platform_bus_tables.json](schemas/platform_bus_tables.json) from `libsr_device_mgr_lib.so` |
| `make embed-schema` | `tools/embed_schema.py` | Embed [schemas/cmis-05.2.schema.json](schemas/cmis-05.2.schema.json) inside [src/cmis.py](src/cmis.py) |
| `make test` | `python3 -I -m unittest discover -v -s tests` | Run the offline unit test suite |
| `make serve-docs` | `python3 -m http.server -d docs 8080` | Serve the architecture reference locally on port `8080` |
| `make clean` | `rm -rf dist build` | Remove build outputs and `__pycache__` directories |

Pass `CONTAINER=<name>` to target a specific running SR Linux container:

```bash
make build CONTAINER=srl-cmis-builder
```

When finished, remove the temporary build container:

```bash
docker rm -f srl-cmis-builder
```

## Deploy to SR Linux

`make build` writes a ready-to-extract archive at `dist/srl-cmis-dist.tar.gz` (staged under `dist/root/`):

- `/etc/opt/srlinux/cmis/cmis.pyc`
- `/etc/opt/srlinux/cmis/cmis_ndk_agent.pyc`
- `/etc/opt/srlinux/cmis/i2cshark.pyc`
- `/etc/opt/srlinux/cmis/uninstall.sh`
- `/etc/opt/srlinux/cmis/yang/srl_cmis.yang`
- `/etc/opt/srlinux/cli/plugins/cmis.py` (UTF-8 bootstrap loader for `sr_cli`)
- `/etc/opt/srlinux/appmgr/cmis_agent.yml`
- `/usr/local/bin/cmis`

Extract `dist/srl-cmis-dist.tar.gz` at `/` on the target switch as `root`, then reload `app_mgr` and `sr_cli`. See [docs/TUTORIAL.md](docs/TUTORIAL.md) for step-by-step deployment instructions.

## Uninstall from SR Linux

Run `cmis uninstall` as `root` in the switch `bash` shell to remove any committed `/ interface * cmis *` configuration, gracefully stop `cmis_agent`, clean up all installed files and runtime sockets/locks, and reload `app_mgr`:

```bash
# Optional preview without modifying the switch
cmis uninstall --dry-run

# Full clean removal
sudo cmis uninstall
```

A standalone POSIX shell fallback is also installed at `/etc/opt/srlinux/cmis/uninstall.sh` (pass `--keep-config` to either command if you want to skip `sr_cli` candidate deletion).

## Usage

### Linux Shell (`cmis`)

Read, decode, or write CMIS fields on a port:

```bash
# List installed CMIS transceivers across the switch (add --all or --json)
cmis list

# Decode a full CMIS page or inspect field metadata
cmis -i ethernet-1/1 01h info

# Read a named field on hardware
cmis -i ethernet-1/1 --platform "7220 IXR-D2L" 00h ModuleState read --mode native

# Write a value in dry-run preview mode
cmis -i ethernet-1/1 --platform "7220 IXR-D2L" 10h DataPathDeinit 0xFF --dry-run

# Capture live I2C traffic to a PCAP file
cmis shark -i ethernet-1/1 -w /tmp/cmis.pcap -d 65
```

### SR Linux CLI

```text
--{ running }--[  ]--
A:leaf1# enter candidate
A:leaf1# / interface ethernet-1/1 cmis "10h Lane1LaserControl disabled"
A:leaf1# commit now

--{ running }--[  ]--
A:leaf1# info from state interface ethernet-1/1 cmis-state *
```

## Documentation

- [System Design](docs/DESIGN.md)
- [NDK Daemon and Deployment Tutorial](docs/TUTORIAL.md)
- [SR Linux `sr_device_mgr` and I2C Architecture](docs/index.html)

## License

Licensed under the BSD 3-Clause License. See [LICENSE](LICENSE).
