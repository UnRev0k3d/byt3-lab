#!/usr/bin/env python3
"""Built-in reference analyzer plugin: hashes, size, and magic bytes only (no spoilers)."""

from __future__ import annotations

import hashlib
import json
import stat
import sys
from pathlib import Path


def detect_magic(head: bytes) -> str:
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head.startswith(b"MZ"):
        return "PE/MZ"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    return "unknown"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: main.py <target>", file=sys.stderr)
        return 2

    target = Path(sys.argv[1])
    try:
        if not target.exists() or not stat.S_ISREG(target.stat().st_mode):
            print(f"error: not a regular file: {target}", file=sys.stderr)
            return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = 0
    head = b""

    with target.open("rb") as fh:
        while chunk := fh.read(65536):
            if not head:
                head = chunk[:16]
            size += len(chunk)
            md5.update(chunk)
            sha256.update(chunk)

    magic_kind = detect_magic(head)
    notes: list[str] = []
    if size == 0:
        notes.append("الملف فارغ (0 بايت).")
    elif size < 4:
        notes.append("الملف أقصر من 4 بايتات ولا يحمل ترويسة تنفيذية كاملة.")

    payload = {
        "kind": magic_kind,
        "hashes": {
            "md5": md5.hexdigest(),
            "sha256": sha256.hexdigest(),
        },
        "notes": notes,
        "extra": {
            "size": size,
            "magic_hex": head[:8].hex(" "),
        },
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
