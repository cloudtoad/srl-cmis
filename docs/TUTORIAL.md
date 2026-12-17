# Nokia SR Linux NDK Daemon and Fleet Deployment Guide (`v1.0.0`)

This guide explains how `cmis_ndk_agent` integrates with the Nokia SR Linux NetOps Development Kit (NDK) and how to deploy sourceless `srl-cmis` `1.0.0` builds onto one or many switches.

---

## Part 1: How the NDK Daemon Works

A Nokia SR Linux NDK agent consists of three files:

1. **Manifest YAML** ([`packaging/appmgr/cmis_agent.yml`](../packaging/appmgr/cmis_agent.yml)): Instructs `sr_app_mgr` which binary to start, under which user, and when.
2. **YANG Schema** ([`packaging/yang/srl_cmis.yang`](../packaging/yang/srl_cmis.yang)): Defines configuration (`config true`) and operational state (`config false`) paths inside IDB and `sr_cli`.
3. **Daemon Process** ([`src/cmis_ndk_agent.py`](../src/cmis_ndk_agent.py)): Connects over gRPC to `sr_sdk_mgr`, receives configuration commits, arbitrates `0x50` I2C hardware operations, and publishes operational state back to IDB.

### 1. Registering the App with `sr_app_mgr`

Every NDK application requires a YAML descriptor in `/etc/opt/srlinux/appmgr/`:

```yaml
cmis_agent:
  path: /etc/opt/srlinux/cmis
  launch-command: /opt/srlinux/python/virtual-env/bin/python3 /etc/opt/srlinux/cmis/cmis_ndk_agent.pyc
  search-command: /opt/srlinux/python/virtual-env/bin/python3 /etc/opt/srlinux/cmis/cmis_ndk_agent.pyc
  run-as-user: root
  wait-for-config: No
  failure-threshold: 3
  failure-window: 600
  failure-action: 'wait=10'
  author: 'Nokia'
  yang-modules:
    names:
      - "srl_cmis"
    source-directories:
      - "/etc/opt/srlinux/cmis/yang"
      - "/opt/srlinux/models/iana"
      - "/opt/srlinux/models/ietf"
      - "/opt/srlinux/models/srl_nokia/models"
```

> [!IMPORTANT]
> **Implementation Note 1 — `run-as-user: root`:**
> Direct `/dev/i2c-<bus>` `ioctl` access and `/sys/kernel/tracing` event capture require `CAP_SYS_RAWIO` / root privileges, so `run-as-user: root` is required.

> [!NOTE]
> **Implementation Note 2 — `wait-for-config`:**
> `tools/build_dist.py` rewrites `launch-command` in `cmis_agent.yml` to point to `cmis_ndk_agent.pyc` for `.pyc` distributions. Because `cmis_ndk_agent` creates `/var/run/srlinux/cmis.sock` and subscribes via `NotificationRegister(ConfigSubscriptionRequest)` at startup, setting `wait-for-config: No` prevents blocking boot when no CMIS interface entries are configured yet.

### 2. Extending the SR Linux YANG Tree

The YANG module [`srl_cmis.yang`](../packaging/yang/srl_cmis.yang) augments `/srl_nokia-interfaces:interface` so CMIS settings sit directly under each interface:

- **Configuration list (`cmis`):** Accepts an `entry` string such as `"10h Lane1LaserControl disabled"` or `"12h 0x80 0x05"`.
- **State container (`cmis-state`):** Exposes operational status (`supported`, `valid`, `bus-id`, `cmis-revision`, `last-applied-at`, `last-error`, `ddm-phase-status`, `pending-ops`) and a decoded diagnostic list (`decoded`).

> [!NOTE]
> **Implementation Note 3 — Avoid `when` Statements on Parent Interface Types:**
> Omitting strict `when` filters on `/interface` avoids commit dependencies between optical interface provisioning order and candidate CMIS entries. [`src/cmis_ndk_agent.py`](../src/cmis_ndk_agent.py) reports unsupported platforms cleanly via `cmis-state`.

### 3. NDK Lifecycle Inside `cmis_ndk_agent.py`

1. **Locate SR Linux gRPC Bindings (`sdk_protos`)**: Checks `/opt/srlinux/python/virtual-env/lib/python3.X/site-packages`, `/opt/srlinux/usr/lib/python`, and `/usr/lib/python3/dist-packages/sdk_protos`, prepending the discovered path to `sys.path`.
2. **Register with `sr_sdk_mgr`**: Connects to `unix:///opt/srlinux/var/run/sr_sdk_service_manager:50053` (or `localhost:50053`) with metadata `[("agent_name", "cmis_agent")]`, calls `AgentRegister(agent_liveliness=10)`, and sends `KeepAlive()` every 3 seconds.
3. **Subscribe to Configuration Notifications**: Opens a notification stream with `NotificationRegister(OPERATION_CREATE)` and `ConfigSubscriptionRequest()`.
4. **Process Commits and Hotswaps**: Handles `CREATE`, `CHANGE`, and `DELETE` events from `NotificationStream`, validates CMIS commands against [`src/cmis.py`](../src/cmis.py), enqueues hardware transactions on the single-threaded `CmisWorkerEngine` queue, respects the `DdmPhaseTracker` guard window and `CdbIsBusy`, and caches active config for automatic re-application on transceiver insertion.
5. **Publish State to IDB**: Serializes operational status with `TelemetryAddOrUpdate`.

> [!TIP]
> **Implementation Note 4 — Wrap Telemetry Scalars in `{"value": ...}`:**
> `sr_sdk_mgr` unmarshals `json_content` into dynamically generated Protobuf wrapper messages (`BoolValue`, `StringValue`, `UInt32Value`). Wrapping scalar leaves as `{"valid": {"value": true}}` and leaf-lists as `[{"value": "..."}]` ensures clean rendering in `info from state` and gNMI responses.

### 4. Bridging Interactive `sr_cli` Commands to the Daemon

NDK handles declarative configuration (`interface ... cmis` and `commit`), whereas the SR Linux CLI plugin ([`src/cmis.py`](../src/cmis.py)) handles imperative operational commands (`cmis ...`, `tools interface ... cmis`, and `show interface ... cmis`).

To prevent interactive users, background hotswap tasks, and commits from racing on shared `PCA9548` I2C muxes, `cmis_ndk_agent` opens `/var/run/srlinux/cmis.sock` (`CmisUnixSocketServer`) so CLI hardware commands serialize through the same `CmisWorkerEngine` worker queue.

> [!NOTE]
> **Implementation Note 5 — SR Linux Lazy `show` Reports:**
> SR Linux delays loading `interface_reports` until the first `show` command runs. Requiring `interface_reports` at plugin load time causes `sr_cli` to defer `ToolsPlugin` registration. [`src/cmis.py`](../src/cmis.py) declares dependencies only on eager plugins (`tools_mode`, `show`, `info`) and hooks `plugin_starter.import_show_reports` inside `on_start()`.

---

## Part 2: Deploying onto One Switch vs. Many Switches

### Build Sourceless Target Artifacts (`1.0.0`)

On your build host, start a matching SR Linux container and run the build script:

```bash
docker run -d --rm -u root --name srl-cmis-builder \
  --entrypoint sleep registry.srlinux.dev/pub/nokia_srlinux:26.10.1 600

make test
make build CONTAINER=srl-cmis-builder
docker rm -f srl-cmis-builder
```

This produces `dist/srl-cmis-dist.tar.gz` and the staged tree under `dist/root/` with sourceless `.pyc` artifacts and verified bus tables. Hardware I2C execution is restricted to EEPROM address `0x50` on validated transceiver buses.

### Option A: Single Lab Switch Installation

Copy `dist/srl-cmis-dist.tar.gz` to the target SR Linux switch and extract it at `/` as `root`:

```bash
scp dist/srl-cmis-dist.tar.gz admin@switch:/tmp/srl-cmis-dist.tar.gz
ssh admin@switch

sudo tar -xzf /tmp/srl-cmis-dist.tar.gz -C /
sudo sr_cli "tools system app-management application app_mgr reload"
```

That archive installs:

- `/etc/opt/srlinux/cmis/{cmis.pyc,i2cshark.pyc,cmis_ndk_agent.pyc,uninstall.sh}`
- `/etc/opt/srlinux/cmis/yang/srl_cmis.yang`
- `/etc/opt/srlinux/cli/plugins/cmis.py`
- `/etc/opt/srlinux/appmgr/cmis_agent.yml`
- `/usr/local/bin/cmis`

### Option B: Fleet Rollout (RPM / Configuration Management / gNOI)

For multi-switch deployment:

1. **Package `dist/root/` as `srl-cmis-1.0.0-1.x86_64.rpm`** installing `/etc/opt/srlinux/cmis/`, `/etc/opt/srlinux/appmgr/cmis_agent.yml`, `/etc/opt/srlinux/cli/plugins/cmis.py`, and `/usr/local/bin/cmis`.
2. **Distribute via Ansible, Puppet, or Salt**: Push the RPM with `dnf install -y srl-cmis-1.0.0-1.x86_64.rpm`, reload `app_mgr`, and apply candidate CMIS interface configuration over gNMI.
3. **Golden Image / Container Custom Build**: Extract `dist/srl-cmis-dist.tar.gz` at `/` when building a custom SR Linux image.

### Verification Checklist on the Switch

1. **Confirm daemon health**: `show system application cmis_agent` should report `running`.
2. **Validate dry-run decode**: `cmis -i ethernet-1/1 00h CmisRevision read --dry-run`
3. **Test safe live read**: `cmis -i ethernet-1/1 00h CmisRevision read --mode native`
4. **Verify config commit and state**:

```text
--{ running }--[  ]--
A:leaf1# enter candidate
A:leaf1# / interface ethernet-1/1 cmis "10h Lane1LaserControl disabled"
A:leaf1# commit now
A:leaf1# info from state interface ethernet-1/1 cmis-state *
```

5. **Inspect kernel I2C wire activity**:

```bash
sudo cmis shark -i ethernet-1/1 -d 65 -w /tmp/cmis.pcap
```

### Uninstalling from a Switch

To cleanly remove `srl-cmis` and return the switch to stock SR Linux, run `cmis uninstall` from `bash`:

```bash
# Preview every removal step without touching config, daemons, or files
cmis uninstall --dry-run

# Delete any committed `/ interface * cmis *` config, stop cmis_agent, remove files, and reload app_mgr
sudo cmis uninstall
```

`/etc/opt/srlinux/cmis/uninstall.sh` is also bundled as a pure-POSIX shell fallback (useful across NOS upgrades where the target Python bytecode version changed).
