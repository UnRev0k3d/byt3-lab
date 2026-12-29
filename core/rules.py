"""Test a detection rule against the samples and against ordinary programs.

Simple stdlib format (one item per line):

    name: my_rule
    match: all            # all | any | a number N (at least N items)
    ascii: some text      # bytes of ASCII text
    wide: some text       # UTF-16LE text
    hex: 8b 45 ?? 33 c1   # bytes, ?? matches any byte

A .yar / .yara file is passed to the yara command when it is installed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from core.casebook import verdict_of
from core.config import LabConfig, load_state

# The marker every sample carries is blanked before matching: it detects the lab, not behaviour.
MARKER = b"byt3-lab training sample"


class RuleError(ValueError):
    pass


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_rule(text: str) -> tuple[str, int, list[re.Pattern[bytes]]]:
    """Return (name, how many patterns must match, patterns)."""
    name, wanted = "rule", "all"
    patterns: list[re.Pattern[bytes]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not sep or not value:
            raise RuleError(f"سطر {number}: الصيغة key: value")
        if key == "name":
            name = value
        elif key == "match":
            wanted = value.lower()
        elif key in ("ascii", "wide"):
            raw = _unquote(value).encode("utf-8" if key == "ascii" else "utf-16le")
            if len(raw) < 3:
                raise RuleError(f"سطر {number}: النص قصير جداً ليكون مؤشراً")
            patterns.append(re.compile(re.escape(raw), re.DOTALL))
        elif key == "hex":
            parts = value.split()
            if not all(re.fullmatch(r"[0-9a-fA-F]{2}|\?\?", p) for p in parts) or len(parts) < 3:
                raise RuleError(f"سطر {number}: hex يحتاج 3 بايتات على الأقل مفصولة بمسافات، و ?? لأي بايت")
            if all(p == "??" for p in parts):
                raise RuleError(f"سطر {number}: لا يمكن أن تكون كل البايتات ??")
            regex = b"".join(b"." if p == "??" else re.escape(bytes([int(p, 16)])) for p in parts)
            patterns.append(re.compile(regex, re.DOTALL))
        else:
            raise RuleError(f"سطر {number}: مفتاح غير معروف '{key}'")
    if not patterns:
        raise RuleError("القاعدة لا تحتوي أي نمط (ascii / wide / hex)")
    if wanted == "all":
        need = len(patterns)
    elif wanted == "any":
        need = 1
    elif wanted.isdigit() and 1 <= int(wanted) <= len(patterns):
        need = int(wanted)
    else:
        raise RuleError("match يجب أن يكون all أو any أو رقماً لا يتجاوز عدد الأنماط")
    return name, need, patterns


def _yara_matches(yara: str, rule: Path, data: bytes, tmp: Path) -> bool:
    target = tmp / "target.bin"
    target.write_bytes(data)
    proc = subprocess.run([yara, str(rule), str(target)], capture_output=True, text=True, timeout=20, check=False)
    if proc.returncode != 0:
        raise RuleError(f"yara: {proc.stderr.strip()[:300]}")
    return bool(proc.stdout.strip())


def test_rule(cfg: LabConfig, rule_path: Path, case_id: str | None = None) -> int:
    from core.sample_factory import load_samples_manifest

    manifest = load_samples_manifest(cfg)
    programs = {n: m for n, m in manifest.get("samples", {}).items() if m.get("program")}
    if not programs:
        print("لا توجد عينات بعد. شغّل: ./byt3lab samples build --force")
        return 2
    if not rule_path.is_file():
        print(f"خطأ: ملف القاعدة غير موجود: {rule_path}", file=sys.stderr)
        return 2
    targets: list[str] = []
    if case_id:
        case = manifest.get("cases", {}).get(case_id.lower())
        if not case:
            print(f"خطأ: قضية غير معروفة: {case_id}", file=sys.stderr)
            return 2
        targets = case["files"]

    matched: list[str] = []
    try:
        if rule_path.suffix.lower() in (".yar", ".yara"):
            yara = shutil.which("yara")
            if not yara:
                print("YARA غير مثبتة. استخدم الصيغة البسيطة (انظر docs/USAGE.ar.md) أو ثبّت yara لاحقاً.")
                return 2
            with tempfile.TemporaryDirectory(prefix="byt3lab_rule_") as tmp:
                for name, meta in programs.items():
                    data = Path(meta["path"]).read_bytes().replace(MARKER, bytes(len(MARKER)))
                    if _yara_matches(yara, rule_path.resolve(), data, Path(tmp)):
                        matched.append(name)
        else:
            _, need, patterns = parse_rule(rule_path.read_text(encoding="utf-8"))
            for name, meta in programs.items():
                data = Path(meta["path"]).read_bytes().replace(MARKER, bytes(len(MARKER)))
                if sum(1 for p in patterns if p.search(data)) >= need:
                    matched.append(name)
    except (RuleError, UnicodeDecodeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"خطأ في القاعدة: {exc}", file=sys.stderr)
        return 2

    state = load_state(cfg)
    false_positives: list[str] = []
    unknown: list[str] = []
    print(f"=== اختبار القاعدة على {len(programs)} برنامج ===")
    for name, meta in programs.items():
        cid = str(meta.get("case", ""))
        if name in targets:
            label = "الهدف"
        elif meta.get("clean"):
            label = "سليم معروف"
        elif cid.startswith("u"):
            verdict = verdict_of(manifest, state, cid)
            label = {"benign": "عادي", "suspicious": "مريب"}.get(verdict or "", "مجهول")
        else:
            label = "تمرين مستوى"
        hit = name in matched
        if hit and name not in targets and label in ("سليم معروف", "عادي"):
            false_positives.append(name)
        if hit and name not in targets and label == "مجهول":
            unknown.append(name)
        print(f"  {'MATCH' if hit else '  -  '}  {name:<32} {label}")

    if targets:
        caught = [t for t in targets if t in matched]
        print(f"\nالأهداف المكتشفة: {len(caught)}/{len(targets)} | false positives: {len(false_positives)}")
        passed = bool(caught) and not false_positives
    else:
        print(f"\nالمطابقات: {len(matched)} | false positives: {len(false_positives)}")
        passed = bool(matched) and not false_positives
    if unknown:
        print(f"تنبيه: طابقت أيضاً عينات لم تحكم عليها بعد ({', '.join(unknown)})؛ النتيجة مؤقتة.")
    print("[PASS] القاعدة تكتشف الهدف دون إنذار كاذب." if passed else "[FAIL] راجع القاعدة: لم تكتشف الهدف أو أنذرت على برنامج سليم.")
    return 0 if passed else 1
