"""Compile the training samples in samples/src with per-build parameters."""

from __future__ import annotations

import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "samples" / "src"

WORDS = (
    "amber", "basalt", "cedar", "delta", "ember", "falcon", "garnet", "harbor", "indigo", "juniper",
    "kestrel", "lumen", "meadow", "nimbus", "onyx", "pebble", "quartz", "raven", "saffron", "tundra",
    "umber", "violet", "walnut", "yarrow", "zephyr",
)


def word() -> str:
    return secrets.choice(WORDS)


def token(nbytes: int = 4) -> str:
    return secrets.token_hex(nbytes)


def number(low: int, high: int) -> int:
    return low + secrets.randbelow(high - low + 1)


def c_array(name: str, data: bytes) -> str:
    body = ", ".join(f"0x{b:02x}" for b in data)
    return f"static const unsigned char {name}[{len(data)}] = {{{body}}};\n"


def c_string(text: str) -> str:
    """C string literal (ASCII input only)."""
    out = []
    for ch in text:
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(f"\\{ord(ch):03o}")
    return '"' + "".join(out) + '"'


def obfuscate(text: str, key: int) -> bytes:
    """Inverse of lab_dec() in samples/src/common.h (keeps the trailing NUL)."""
    raw = text.encode("ascii") + b"\x00"
    return bytes(b ^ ((key + i * 7) & 0xFF) for i, b in enumerate(raw))


class Strings:
    """params.h fragment with obfuscated string tables sharing one random key."""

    def __init__(self) -> None:
        self.key = number(1, 255)
        self.header = f"#define PARAM_STRKEY {self.key}\n"

    def add(self, name: str, text: str) -> None:
        self.header += c_array(name, obfuscate(text, self.key))


def compile_sample(
    compiler: str,
    source: str,
    params: str,
    libs: tuple[str, ...] = (),
    resource: tuple[int, bytes] | None = None,
) -> bytes | None:
    """Compile samples/src/<source> with the given params.h; returns the binary."""
    windows = "mingw32" in Path(compiler).name
    flags = ["-O2", "-s", "-Wall", "-Wextra"]
    if source.endswith(".cpp"):
        flags.append("-std=c++17")
    if windows:
        flags.append("-static")
    with tempfile.TemporaryDirectory(prefix="byt3lab_build_") as tmp:
        work = Path(tmp)
        (work / "params.h").write_text(params, encoding="ascii")
        out = work / ("out.exe" if windows else "out")
        objects: list[str] = []
        if resource is not None:
            windres = shutil.which(compiler.replace("gcc", "windres"))
            if not windres:
                print("تنبيه: windres غير موجود؛ تم تخطي عينة تحتاج resource.", file=sys.stderr)
                return None
            res_id, payload = resource
            (work / "payload.bin").write_bytes(payload)
            (work / "res.rc").write_text(f'{res_id} RCDATA "payload.bin"\n', encoding="ascii")
            proc = subprocess.run(
                [windres, "res.rc", "-O", "coff", "-o", "res.o"],
                cwd=work, capture_output=True, timeout=30, check=False,
            )
            if proc.returncode != 0:
                print(f"تنبيه: فشل windres: {proc.stderr.decode(errors='replace')[:300]}", file=sys.stderr)
                return None
            objects.append(str(work / "res.o"))
        proc = subprocess.run(
            [compiler, *flags, "-I", str(work), str(SRC_DIR / source), *objects, "-o", str(out), *libs],
            capture_output=True, timeout=60, check=False,
        )
        if proc.returncode != 0 or not out.exists():
            print(f"تنبيه: فشل بناء {source}: {proc.stderr.decode(errors='replace')[:600]}", file=sys.stderr)
            return None
        return out.read_bytes()
