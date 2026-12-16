#!/usr/bin/env python3
"""Embed compressed schemas/cmis-05.2.schema.json into src/cmis.py for standalone execution."""

from __future__ import annotations

import base64
import json
import re
import sys
import zlib
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    schema_path = root / "schemas" / "cmis-05.2.schema.json"
    plugin_path = root / "src" / "cmis.py"

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    compact = json.dumps(schema, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(compact, level=9)
    b64 = base64.b64encode(compressed).decode("ascii")

    src = plugin_path.read_text(encoding="utf-8")
    new_line = f'_CMS_EMBEDDED_SCHEMA_B64 = "{b64}"  # __CMS_EMBED_MARKER__'
    updated, count = re.subn(
        r'^_CMS_EMBEDDED_SCHEMA_B64\s*=\s*"[^"]*"\s*#\s*__CMS_EMBED_MARKER__$',
        new_line,
        src,
        flags=re.M,
    )
    if count != 1:
        print("embed_schema.py: marker not found in cmis.py", file=sys.stderr)
        return 1
    plugin_path.write_text(updated, encoding="utf-8")
    plugin_path.chmod(0o755)
    print(
        f"Embedded {len(compact):,} B JSON -> {len(b64):,} B zlib+b64 into {plugin_path} "
        f"(total file size: {plugin_path.stat().st_size:,} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
