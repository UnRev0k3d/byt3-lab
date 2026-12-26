#!/usr/bin/env python3
"""Stage 1 starter skeleton: Static Triage Tool (04 - مشروع فرز العينات الثابت).

المطلوب منك أنت كتابة منطق الدوال التي تحوي TODO خطوة بخطوة (م1 إلى م6).
الاختبار التلقائي يتم عبر:
    ./byt3lab verify triage

بعد نجاح جميع المراحل يمكنك تفعيل أداتك داخل المختبر عبر:
    ./byt3lab plugins enable stage1_triage
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator


@dataclass
class Section:
    name: str
    offset: int
    size: int
    vaddr: int
    flags: str
    entropy: float = 0.0


@dataclass
class Report:
    path: str
    kind: str = "unknown"
    hashes: dict[str, str] = field(default_factory=dict)
    entry: int | None = None
    sections: list[Section] = field(default_factory=list)
    strings: list[dict[str, object]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def compute_hashes(path: Path) -> dict[str, str]:
    """TODO (م1): احسب md5 و sha256 بالقراءة على دفعات (chunked reading)."""
    return {"md5": "", "sha256": ""}


def detect_kind(data: bytes) -> str:
    """TODO (م1): ميّز ELF و PE و unknown مع التعامل الآمن مع ملف فارغ أو < 4 بايتات."""
    return "unknown"


def parse_elf(data: bytes, report: Report) -> None:
    """TODO (م2 و م4): اقرأ ترويسة ELF (entry و machine) وجدول الأقسام والإنتروبيا."""
    return None


def parse_pe(data: bytes, report: Report) -> None:
    """TODO (م3 و م4): اقرأ e_lfanew بفحص حدود آمن ثم File/Optional Header وجدول الأقسام."""
    return None


def entropy(chunk: bytes) -> float:
    """TODO (م4): احسب إنتروبيا شانون (0.0 إلى 8.0) لمقطع بايتات."""
    return 0.0


def find_strings(data: bytes, min_len: int = 6) -> Iterator[dict[str, object]]:
    """TODO (م5): استخرج نصوص ASCII و UTF-16LE وأعد dict فيه offset و encoding و value."""
    return iter(())


def apply_rules(report: Report, file_size: int) -> None:
    """TODO (م6): طبّق قواعد الملاحظات (إنتروبيا عالية، قسم RWX، overlay، ترويسة تالفة...)."""
    return None


def analyze_file(path: Path) -> Report:
    data = path.read_bytes()
    report = Report(path=str(path))
    report.hashes = compute_hashes(path)
    report.kind = detect_kind(data)

    if report.kind.startswith("ELF"):
        parse_elf(data, report)
    elif report.kind.startswith("PE"):
        parse_pe(data, report)

    report.strings = list(find_strings(data))
    apply_rules(report, len(data))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="أداة فرز العينات الثابت — المرحلة 1")
    parser.add_argument("target", help="مسار الملف المراد فحصه (قراءة فقط)")
    parser.add_argument("--json", action="store_true", help="طباعة التقرير بصيغة JSON")
    args = parser.parse_args(argv)

    path = Path(args.target)
    if not path.exists() or not path.is_file():
        print(f"خطأ: الملف غير موجود: {path}", file=sys.stderr)
        return 2

    report = analyze_file(path)
    payload = asdict(report)
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"File  : {report.path}")
        print(f"Kind  : {report.kind} | Entry: {hex(report.entry) if report.entry is not None else '-'}")
        print(f"SHA256: {report.hashes.get('sha256', '-')}")
        print(f"Sections: {len(report.sections)} | Strings: {len(report.strings)} | Notes: {len(report.notes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
