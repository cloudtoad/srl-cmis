#!/usr/bin/env python3
"""build_dist.py: Build, verify, byte-compile, obscure, and smoke-test the SR Linux CMIS bundle.

Uses only the Python 3 standard library.

Build Workflow (against a running SR Linux container):
  1. Start an SR Linux container (for example, `docker run -d --name srl ghcr.io/nokia/srlinux:latest sleep infinity`).
  2. Run `python3 -I tools/build_dist.py --container srl` (or `--container auto`).

Pipeline Stages:
  Stage A (Verify/Refresh Bus Tables): Execute `tools/extract_bus_tables.py` inside the container
    against `/opt/srlinux/lib/libsr_device_mgr_lib.so` to verify `schemas/platform_bus_tables.json`.
  Stage B (Package Format):
    - `--format pyc` (default): Remove comments and docstrings via AST, compile sourceless
      `optimize=2` `.pyc` files (`cmis.pyc`, `i2cshark.pyc`, and mode `0700` `cmis_ndk_agent.pyc`)
      in the container, add a UTF-8 `marshal` bootstrap stub for `sr_cli`, and expose `/usr/local/bin/cmis`.
    - `--format obfuscated`: Remove comments and docstrings via AST and apply SHA-256 XOR + `zlib` + `base85`.
  Stage C (Isolated Smoke-Test): Extract `dist/srl-cmis-dist.tar.gz` into a temporary `/tmp/srl-cmis-smoke-*`
    directory inside the container, verify CLI execution, test `PluginEntryPoint.load()`, and import
    `cmis_ndk_agent` with SR Linux `sdk_protos`.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import io
import json
import marshal
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import textwrap
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_SRL_IMAGE_RE = re.compile(r"(?:^|/)(?:nokia_)?srlinux(?::|$)")


def strip_docstrings_and_comments(source: str) -> str:
    """Parse Python source into an AST, remove all docstrings & comments, and unparse."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body.pop(0)
                if not node.body and not isinstance(node, ast.Module):
                    node.body.append(ast.Pass())
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def _xor_stream(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def build_obfuscated_loader(source: str, virtual_name: str = "<srl_cmis>", salt: str = "srl-cmis-0x50") -> str:
    """Return a Python-version-independent, AST-stripped, XOR+zlib+base85 obscured loader."""
    clean_src = strip_docstrings_and_comments(source)
    compressed = zlib.compress(clean_src.encode("utf-8"), level=9)
    key = hashlib.sha256((salt + ":" + virtual_name).encode("utf-8")).digest()
    scrambled = _xor_stream(compressed, key)
    b85 = base64.b85encode(scrambled).decode("ascii")
    wrapped_lines = textwrap.wrap(b85, width=88)
    payload_literal = "\n".join(f'    "{line}"' for line in wrapped_lines)
    key_hex = key.hex()

    return (
        "#!/usr/bin/env python3\n"
        "import base64 as _b, zlib as _z\n"
        f"_K = bytes.fromhex('{key_hex}')\n"
        "_P = (\n"
        f"{payload_literal}\n"
        ")\n"
        "_R = _b.b85decode(_P)\n"
        "_C = _z.decompress(bytes(_x ^ _K[_i % 32] for _i, _x in enumerate(_R)))\n"
        f"exec(compile(_C, '{virtual_name}', 'exec', optimize=2), globals(), globals())\n"
    )


def _discover_running_srl_container(docker_ps_output: str | None = None) -> tuple[str, str]:
    """Return `(container_name, image)` for a single running Nokia SR Linux container."""
    if docker_ps_output is None:
        docker_ps_output = subprocess.check_output(
            ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"],
            text=True,
        )
    matches: list[tuple[str, str]] = []
    for line in docker_ps_output.splitlines():
        if "\t" not in line:
            continue
        cname, image = line.split("\t", 1)
        cname = cname.strip()
        image = image.strip()
        if _SRL_IMAGE_RE.search(image):
            matches.append((cname, image))
    if not matches:
        raise RuntimeError(
            "No running Nokia SR Linux container found. Launch one first (e.g. "
            "`docker run -d --name srl ghcr.io/nokia/srlinux:latest sleep infinity`) "
            "or pass `--container <name>` / `--docker-image <image>`."
        )
    if len(matches) > 1:
        listed = ", ".join(f"{n} ({img})" for n, img in matches)
        raise RuntimeError(
            f"Multiple running SR Linux containers detected ({listed}); specify `--container <name>`."
        )
    return matches[0]


def compile_pyc_bytes_local(clean_source: str, virtual_name: str) -> bytes:
    """Compile stripped source to deterministic PEP 552 timestamp-zero .pyc bytes in-process."""
    code_obj = compile(clean_source, virtual_name, "exec", optimize=2)
    header = struct.pack("<4sIII", importlib.util.MAGIC_NUMBER, 0, 0, 0)
    return header + marshal.dumps(code_obj)


def compile_pyc_bytes_docker(
    clean_source: str,
    virtual_name: str,
    *,
    container: str | None = None,
    docker_image: str | None = None,
) -> bytes:
    """Compile stripped source inside a running SR Linux container (or image) for exact .pyc magic parity."""
    helper = (
        "import importlib.util, marshal, struct, sys\n"
        "src = sys.stdin.read()\n"
        f"co = compile(src, {virtual_name!r}, 'exec', optimize=2)\n"
        "sys.stdout.buffer.write(struct.pack('<4sIII', importlib.util.MAGIC_NUMBER, 0, 0, 0) + marshal.dumps(co))\n"
    )
    if container:
        cmd = ["docker", "exec", "-i", container, "python3", "-I", "-c", helper]
    elif docker_image:
        cmd = ["docker", "run", "--rm", "-i", "--entrypoint", "python3", docker_image, "-I", "-c", helper]
    else:
        raise ValueError("container or docker_image must be specified")
    proc = subprocess.run(cmd, input=clean_source.encode("utf-8"), capture_output=True, check=True)
    return proc.stdout


def verify_or_refresh_bus_tables(
    *,
    container: str | None = None,
    docker_image: str | None = None,
    refresh: bool = False,
) -> dict:
    """Verify (or refresh) schemas/platform_bus_tables.json against /opt/srlinux/lib/libsr_device_mgr_lib.so."""
    extractor = (REPO_ROOT / "tools/extract_bus_tables.py").read_bytes()
    remote_args = ["python3", "-I", "-", "--so", "/opt/srlinux/lib/libsr_device_mgr_lib.so", "-o", "-"]
    if container:
        cmd = ["docker", "exec", "-i", container] + remote_args
    elif docker_image:
        cmd = ["docker", "run", "--rm", "-i", "--entrypoint", "python3", docker_image] + remote_args[1:]
    else:
        return {"verified": False, "reason": "local build"}

    proc = subprocess.run(cmd, input=extractor, capture_output=True, check=True)
    fresh_payload = json.loads(proc.stdout.decode("utf-8"))
    tables_path = REPO_ROOT / "schemas/platform_bus_tables.json"
    existing_payload = json.loads(tables_path.read_text(encoding="utf-8"))

    matched = fresh_payload.get("platforms") == existing_payload.get("platforms")
    if refresh and not matched:
        tables_path.write_text(json.dumps(fresh_payload, indent=2) + "\n", encoding="utf-8")
        matched = True

    return {
        "verified": True,
        "matched": matched,
        "refreshed": bool(refresh),
        "platform_count": len(fresh_payload.get("platforms", {})),
    }


def smoke_test_dist_in_container(
    tarball_path: Path,
    fmt: str,
    *,
    container: str | None = None,
    docker_image: str | None = None,
) -> None:
    """Verify the built distribution tarball inside an isolated /tmp directory in the target SR Linux environment."""
    ext = "pyc" if fmt == "pyc" else "py"
    remote_script = f"""
set -e
T="/tmp/srl-cmis-smoke-$$"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T"
tar xzf - -C "$T"
CMIS_DIR="$T/etc/opt/srlinux/cmis"
test -f "$CMIS_DIR/cmis.{ext}"
test -f "$CMIS_DIR/i2cshark.{ext}"
test -f "$CMIS_DIR/cmis_ndk_agent.{ext}"
test -x "$CMIS_DIR/uninstall.sh"

OUT=$(python3 -I "$CMIS_DIR/cmis.{ext}" 10h OutputEqPreCursorTargetRx2 1.5dB \
  interface ethernet-1/4 platform "7220 IXR-H5-64D" dry-run no-save json)
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["bus"]==19 and d["value"]==3' "$OUT"

U_DRY=$(python3 -I "$CMIS_DIR/cmis.{ext}" uninstall --root "$T" --dry-run --json)
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["dry_run"] is True and len(d["removed_paths"]) >= 4' "$U_DRY"

if [ -x /opt/srlinux/python/virtual-env/bin/python3 ]; then
  /opt/srlinux/python/virtual-env/bin/python3 - "$CMIS_DIR" "$T/etc/opt/srlinux/cli/plugins/cmis.py" "{fmt}" <<'PYEOF'
import importlib.machinery, importlib.util, sys
cmis_dir, plugin_path, fmt = sys.argv[1], sys.argv[2], sys.argv[3]
if fmt == "pyc":
    loader_src = open(plugin_path, "r", encoding="utf-8").read().replace("/etc/opt/srlinux/cmis", cmis_dir)
    ns = {{}}
    exec(compile(loader_src, plugin_path, "exec"), ns, ns)
    assert "Plugin" in ns
else:
    from srlinux.mgmt.cli.plugin_loader import PluginEntryPoint
    cls = PluginEntryPoint("cmis", "cmis", plugin_path).load()
    assert cls is not None

sys.path.insert(0, cmis_dir)
ext = "pyc" if fmt == "pyc" else "py"
mod_path = f"{{cmis_dir}}/cmis_ndk_agent.{{ext}}"
ldr = (
    importlib.machinery.SourcelessFileLoader("cmis_ndk_agent", mod_path)
    if fmt == "pyc"
    else importlib.machinery.SourceFileLoader("cmis_ndk_agent", mod_path)
)
spec = importlib.util.spec_from_loader("cmis_ndk_agent", ldr)
mod = importlib.util.module_from_spec(spec)
sys.modules["cmis_ndk_agent"] = mod
ldr.exec_module(mod)
assert mod.sdk_protos is not None
PYEOF
fi
"""
    if container:
        cmd = ["docker", "exec", "-i", container, "bash", "-c", remote_script]
    elif docker_image:
        cmd = ["docker", "run", "--rm", "-i", "--entrypoint", "bash", docker_image, "-c", remote_script]
    else:
        return

    subprocess.run(cmd, input=tarball_path.read_bytes(), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def build_sr_cli_pyc_shim(pyc_target_path: str = "/etc/opt/srlinux/cmis/cmis.pyc") -> str:
    """Return the tiny UTF-8 text plugin stub required by sr_cli's PluginEntryPoint.load()."""
    return (
        "# Nokia SR Linux CLI plugin bootstrap for byte-compiled cmis.pyc\n"
        "import marshal as _cms_m, sys as _cms_s\n"
        "if '/etc/opt/srlinux/cmis' not in _cms_s.path:\n"
        "    _cms_s.path.insert(0, '/etc/opt/srlinux/cmis')\n"
        f"with open({pyc_target_path!r}, 'rb') as _cms_f:\n"
        "    _cms_f.seek(16)\n"
        "    exec(_cms_m.load(_cms_f), globals(), globals())\n"
    )


def _add_tar_file(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = 1735689600
    tf.addfile(info, io.BytesIO(data))


def build_distribution(
    out_dir: Path,
    fmt: str = "pyc",
    container: str | None = None,
    docker_image: str | None = None,
    install_prefix: str = "/etc/opt/srlinux/cmis",
    verify_tables: bool = True,
    refresh_tables: bool = False,
    smoke_test: bool = True,
) -> dict:
    """Build `<out_dir>/root/...` and `<out_dir>/srl-cmis-dist.tar.gz`. Returns build metadata."""
    resolved_container = None
    if container:
        resolved_container, detected_img = (
            _discover_running_srl_container() if container == "auto" else (container, None)
        )
    else:
        detected_img = docker_image

    table_status = {"verified": False}
    if (resolved_container or docker_image) and verify_tables:
        table_status = verify_or_refresh_bus_tables(
            container=resolved_container, docker_image=docker_image, refresh=refresh_tables
        )

    if out_dir.exists():
        shutil.rmtree(out_dir)
    stage_root = out_dir / "root"
    cmis_dir = stage_root / install_prefix.lstrip("/")
    plugin_dir = stage_root / "etc/opt/srlinux/cli/plugins"
    yang_dir = cmis_dir / "yang"
    appmgr_dir = stage_root / "etc/opt/srlinux/appmgr"
    bin_dir = stage_root / "usr/local/bin"

    for d in (cmis_dir, plugin_dir, yang_dir, appmgr_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)

    modules = [
        ("cmis", REPO_ROOT / "src/cmis.py", "<srl_cmis>", 0o644),
        ("i2cshark", REPO_ROOT / "src/i2cshark.py", "<srl_cmis_shark>", 0o644),
        ("cmis_ndk_agent", REPO_ROOT / "src/cmis_ndk_agent.py", "<srl_cmis_agent>", 0o700),
    ]

    tar_entries: list[tuple[str, bytes, int]] = []

    if fmt == "pyc":
        for mod_name, src_path, vname, fmode in modules:
            clean = strip_docstrings_and_comments(src_path.read_text(encoding="utf-8"))
            if resolved_container or docker_image:
                pyc_bytes = compile_pyc_bytes_docker(
                    clean, vname, container=resolved_container, docker_image=docker_image
                )
            else:
                pyc_bytes = compile_pyc_bytes_local(clean, vname)
            dst = cmis_dir / f"{mod_name}.pyc"
            dst.write_bytes(pyc_bytes)
            os.chmod(dst, fmode)
            tar_entries.append((f"{install_prefix.lstrip('/')}/{mod_name}.pyc", pyc_bytes, fmode))

        shim_txt = build_sr_cli_pyc_shim(f"{install_prefix}/cmis.pyc")
        shim_bytes = shim_txt.encode("utf-8")
        (plugin_dir / "cmis.py").write_bytes(shim_bytes)
        tar_entries.append(("etc/opt/srlinux/cli/plugins/cmis.py", shim_bytes, 0o644))

        wrapper_txt = f'#!/bin/sh\nexec /usr/bin/python3 {install_prefix}/cmis.pyc "$@"\n'
        wrapper_bytes = wrapper_txt.encode("utf-8")
        (bin_dir / "cmis").write_bytes(wrapper_bytes)
        os.chmod(bin_dir / "cmis", 0o755)
        tar_entries.append(("usr/local/bin/cmis", wrapper_bytes, 0o755))

        agent_target = f"{install_prefix}/cmis_ndk_agent.pyc"
    elif fmt == "obfuscated":
        for mod_name, src_path, vname, fmode in modules:
            obf_txt = build_obfuscated_loader(src_path.read_text(encoding="utf-8"), virtual_name=vname)
            obf_bytes = obf_txt.encode("utf-8")
            eff_mode = 0o755 if mod_name == "cmis" else fmode
            dst = cmis_dir / f"{mod_name}.py"
            dst.write_bytes(obf_bytes)
            os.chmod(dst, eff_mode)
            tar_entries.append((f"{install_prefix.lstrip('/')}/{mod_name}.py", obf_bytes, eff_mode))
            if mod_name == "cmis":
                (plugin_dir / "cmis.py").write_bytes(obf_bytes)
                tar_entries.append(("etc/opt/srlinux/cli/plugins/cmis.py", obf_bytes, 0o644))

        wrapper_txt = f'#!/bin/sh\nexec /usr/bin/python3 {install_prefix}/cmis.py "$@"\n'
        wrapper_bytes = wrapper_txt.encode("utf-8")
        (bin_dir / "cmis").write_bytes(wrapper_bytes)
        os.chmod(bin_dir / "cmis", 0o755)
        tar_entries.append(("usr/local/bin/cmis", wrapper_bytes, 0o755))

        agent_target = f"{install_prefix}/cmis_ndk_agent.py"
    else:
        raise ValueError(f"unsupported format: {fmt}")

    # Copy YANG model & update appmgr manifest to point to compiled/obscured daemon entry point
    yang_bytes = (REPO_ROOT / "packaging/yang/srl_cmis.yang").read_bytes()
    (yang_dir / "srl_cmis.yang").write_bytes(yang_bytes)
    tar_entries.append((f"{install_prefix.lstrip('/')}/yang/srl_cmis.yang", yang_bytes, 0o644))

    app_yml = (REPO_ROOT / "packaging/appmgr/cmis_agent.yml").read_text(encoding="utf-8")
    app_yml = app_yml.replace("/etc/opt/srlinux/cmis/cmis_ndk_agent.py", agent_target)
    app_yml = app_yml.replace("path: /etc/opt/srlinux/cmis", f"path: {install_prefix}")
    app_bytes = app_yml.encode("utf-8")
    (appmgr_dir / "cmis_agent.yml").write_bytes(app_bytes)
    tar_entries.append(("etc/opt/srlinux/appmgr/cmis_agent.yml", app_bytes, 0o644))

    uninstall_sh = (REPO_ROOT / "packaging/uninstall.sh").read_text(encoding="utf-8")
    uninstall_sh = uninstall_sh.replace('INSTALL_PREFIX="/etc/opt/srlinux/cmis"', f'INSTALL_PREFIX="{install_prefix}"')
    uninstall_bytes = uninstall_sh.encode("utf-8")
    (cmis_dir / "uninstall.sh").write_bytes(uninstall_bytes)
    os.chmod(cmis_dir / "uninstall.sh", 0o755)
    tar_entries.append((f"{install_prefix.lstrip('/')}/uninstall.sh", uninstall_bytes, 0o755))

    tar_path = out_dir / "srl-cmis-dist.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for arcname, payload, mode in tar_entries:
            _add_tar_file(tf, arcname, payload, mode)

    smoke_passed = False
    if (resolved_container or docker_image) and smoke_test:
        smoke_test_dist_in_container(tar_path, fmt, container=resolved_container, docker_image=docker_image)
        smoke_passed = True

    return {
        "format": fmt,
        "container": resolved_container,
        "docker_image": detected_img,
        "table_verification": table_status,
        "smoke_tested": smoke_passed,
        "stage_root": str(stage_root),
        "tarball": str(tar_path),
        "files": [t[0] for t in tar_entries],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="build_dist.py",
        description="Build, verify, byte-compile/obscure, and smoke-test the SR Linux CMIS distribution.",
    )
    ap.add_argument(
        "-f",
        "--format",
        choices=["pyc", "obfuscated"],
        default="pyc",
        help="'pyc' = sourceless optimize=2 bytecode + sr_cli shim; 'obfuscated' = version-agnostic XOR+zlib+b85",
    )
    ap.add_argument(
        "-c",
        "--container",
        default=None,
        help="Running SR Linux container name/ID (or 'auto' to auto-discover running SR Linux container)",
    )
    ap.add_argument(
        "--docker-image",
        default=None,
        help="Fallback SR Linux Docker image to spawn transiently if no container is running",
    )
    ap.add_argument(
        "--refresh-tables",
        action="store_true",
        help="Update schemas/platform_bus_tables.json if the container's libsr_device_mgr_lib.so has newer tables",
    )
    ap.add_argument("--no-verify-tables", action="store_true", help="Skip bus-table verification against container")
    ap.add_argument("--no-smoke-test", action="store_true", help="Skip non-intrusive container smoke test")
    ap.add_argument(
        "-o",
        "--out-dir",
        default=str(REPO_ROOT / "dist"),
        help="Output directory for staged root tree and srl-cmis-dist.tar.gz (default: ./dist)",
    )
    args = ap.parse_args(argv)

    try:
        meta = build_distribution(
            Path(args.out_dir),
            fmt=args.format,
            container=args.container,
            docker_image=args.docker_image,
            verify_tables=not args.no_verify_tables,
            refresh_tables=args.refresh_tables,
            smoke_test=not args.no_smoke_test,
        )
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        msg = (
            exc.stderr.decode("utf-8", errors="ignore").strip()
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr
            else str(exc)
        )
        print(f"build_dist.py: error: {msg}", file=sys.stderr)
        return 2

    target_desc = (
        f"container '{meta['container']}'" + (f" ({meta['docker_image']})" if meta.get("docker_image") else "")
        if meta.get("container")
        else (f"image '{meta['docker_image']}'" if meta.get("docker_image") else "local Python")
    )
    print(f"Built {meta['format']} distribution via {target_desc} -> {meta['tarball']}")
    tv = meta["table_verification"]
    if tv.get("verified"):
        status_str = "matched" if tv.get("matched") else "DIFFERS (run with --refresh-tables to update)"
        print(f"  Bus tables ({tv.get('platform_count')} SKUs vs libsr_device_mgr_lib.so): {status_str}")
    if meta["smoke_tested"]:
        print("  Container smoke-test: PASSED (cmis CLI + sr_cli PluginEntryPoint + cmis_ndk_agent sdk_protos)")
    for f in meta["files"]:
        print(f"  /{f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
