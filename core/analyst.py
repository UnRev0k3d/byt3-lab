"""Analyst workflow for a file the learner brings: `case new` and `case check`.

The file is only read. It is never executed and never copied. `case new` records
facts a tool can know (hashes, size, type, entropy); everything else in the report
is the learner's work. `case check` looks at the shape of the report only: it
cannot tell whether a conclusion is right.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import stat
import struct
import sys
from pathlib import Path
from typing import Any

from core.config import LabConfig
from core.plugin_engine import defang_ioc
from core.sample_factory import _hashes, shannon_entropy

MARKER = "<!-- byt3lab-case:v1 -->"
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_SECTIONS = 96  # the Windows loader limit; also stops nonsense headers


# ------------------------------------------------------------ reading a file ---

def _read_target(path: Path) -> bytes | None:
    """Read a regular file into memory, or explain why not. Nothing else touches it."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            print(f"خطأ: ليس ملفاً عادياً: {path}", file=sys.stderr)
            return None
        if info.st_size > MAX_FILE_BYTES:
            print(f"خطأ: الملف أكبر من {MAX_FILE_BYTES // (1024 * 1024)} MB.", file=sys.stderr)
            return None
        return path.read_bytes()
    except FileNotFoundError:
        print(f"خطأ: الملف غير موجود: {path}", file=sys.stderr)
    except OSError as exc:
        print(f"خطأ في قراءة الملف: {exc.strerror}: {path}", file=sys.stderr)
    return None


def _section(name: str, offset: int, size: int, data: bytes, warnings: list[str]) -> dict[str, Any]:
    chunk = data[offset:offset + size] if size else b""
    if len(chunk) < size:
        warnings.append(f"القسم '{_clean(name)}' يتجاوز نهاية الملف: الملف مقطوع أو الترويسة معدّلة.")
    return {"name": name, "offset": offset, "size": size, "entropy": shannon_entropy(chunk) + 0.0}  # no "-0.0"


def _describe_pe(data: bytes) -> tuple[str, list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    sections: list[dict[str, Any]] = []
    broken = "MZ بدون ترويسة PE صالحة"
    if len(data) < 0x40:
        return broken, sections, ["الملف أقصر من ترويسة DOS."]
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew + 24 > len(data) or data[lfanew:lfanew + 4] != b"PE\x00\x00":
        return broken, sections, ["e_lfanew لا يشير إلى توقيع PE داخل الملف."]
    machine, count = struct.unpack_from("<HH", data, lfanew + 4)
    opt_size, flags = struct.unpack_from("<HH", data, lfanew + 20)
    opt = lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0] if opt + 2 <= len(data) else 0
    fmt = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, "PE (نوع optional header غير معروف)")
    arch = {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}.get(machine, f"machine 0x{machine:04x}")
    kind = f"{fmt} {'DLL' if flags & 0x2000 else 'EXE'} ({arch})"

    table = opt + opt_size
    if count > MAX_SECTIONS:
        warnings.append(f"عدد الأقسام في الترويسة غير معقول ({count}).")
        count = MAX_SECTIONS
    for index in range(count):
        entry = table + index * 40
        if entry + 40 > len(data):
            warnings.append("جدول الأقسام مقطوع.")
            break
        raw_name, _vsize, _vaddr, size, offset = struct.unpack_from("<8sIIII", data, entry)
        name = raw_name.rstrip(b"\x00").decode("latin-1")
        sections.append(_section(name, offset, size, data, warnings))
    return kind, sections, warnings


def _describe_elf(data: bytes) -> tuple[str, list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    sections: list[dict[str, Any]] = []
    broken = "ELF بترويسة ناقصة"
    if len(data) < 6 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return broken, sections, ["ترويسة ELF ناقصة أو غير صالحة."]
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    if len(data) < (64 if wide else 52):
        return broken, sections, ["الملف أقصر من ترويسة ELF."]
    kind = f"ELF{64 if wide else 32}"
    shoff = struct.unpack_from(order + ("Q" if wide else "I"), data, 0x28 if wide else 0x20)[0]
    entsize, count, strndx = struct.unpack_from(order + "HHH", data, 0x3A if wide else 0x2E)
    layout = order + ("IIQQQQ" if wide else "IIIIII")  # name, type, flags, addr, offset, size
    if not shoff or not count:
        return kind, sections, ["لا يوجد جدول أقسام (section headers)."]
    if entsize < struct.calcsize(layout) or shoff + count * entsize > len(data):
        return kind, sections, ["جدول الأقسام خارج حدود الملف: الملف مقطوع أو الترويسة معدّلة."]
    if count > MAX_SECTIONS:
        warnings.append(f"عُرض أول {MAX_SECTIONS} قسماً فقط من {count}.")
    headers = [struct.unpack_from(layout, data, shoff + i * entsize) for i in range(min(count, MAX_SECTIONS))]
    names = b""
    if strndx < len(headers):
        names = data[headers[strndx][4]:headers[strndx][4] + headers[strndx][5]]
    for name_at, sh_type, _flags, _addr, offset, size in headers[1:]:
        end = names.find(b"\x00", name_at)
        name = names[name_at:end].decode("latin-1") if end != -1 else ""
        # SHT_NOBITS (.bss) takes no space in the file.
        sections.append(_section(name, offset, 0 if sh_type == 8 else size, data, warnings))
    return kind, sections, warnings


def describe(data: bytes) -> tuple[str, list[dict[str, Any]], list[str]]:
    """(type, sections, warnings) from the headers; never raises on damaged input."""
    if not data:
        return "ملف فارغ", [], ["الملف فارغ (0 بايت): تأكد أن النسخ تم بشكل صحيح."]
    if data.startswith(b"MZ"):
        return _describe_pe(data)
    if data.startswith(b"\x7fELF"):
        return _describe_elf(data)
    if data.startswith(b"PK\x03\x04"):
        return "أرشيف ZIP (أو صيغة مبنية عليه)", [], ["هذا أرشيف: فكّه داخل الـ VM وحلّل ما بداخله."]
    return "غير معروف (ليس PE ولا ELF)", [], []


# ------------------------------------------------------------------ case new ---

def _clean(text: str) -> str:
    """Text taken from the file must not break the Markdown or fake a marker."""
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text.replace("|", "\\|").replace("`", "'").replace("<", "(").replace(">", ")")


def _shown_path(path: Path) -> str:
    """Store the location with ~ so the report does not carry the user name."""
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except (ValueError, RuntimeError):
        return str(path)


def _template(name: str, location: str, data: bytes, kind: str,
              sections: list[dict[str, Any]], warnings: list[str]) -> str:
    hashes = _hashes(data)
    if sections:
        rows = "\n".join(
            f"| `{_clean(s['name']) or '-'}` | {s['offset']} | {s['size']} | {s['entropy']:.4f} |" for s in sections)
        table = f"| القسم | offset | الحجم في الملف | الإنتروبيا |\n|---|---|---|---|\n{rows}"
    else:
        table = "لم تُقرأ أي أقسام من هذا الملف."
    notes = "".join(f"\n- تنبيه: {w}" for w in warnings)
    stored = json.dumps(location, ensure_ascii=False).replace(">", "\\u003e")
    return f"""{MARKER}
<!-- byt3lab-file: {stored} -->
# تقرير تحليل: {_clean(name)}

<!-- اكتب بكلماتك. كل ادعاء يحتاج دليلاً: ماذا رأيت، وبأي أداة.
     المؤشرات تُكتب defanged، مثل hxxp://example[.]test و 10[.]0[.]0[.]1
     قسم لا يخص تحليلك؟ اكتب فيه سطراً: لا ينطبق: السبب
     النص داخل هذه التعليقات لا يُحسب. افحص تقريرك بـ: ./byt3lab case check <هذا الملف> -->

## 1. الملخص (Summary)
<!-- يُكتب أخيراً: ما هو الملف؟ ماذا يفعل؟ ما حكمك وما مدى ثقتك؟ -->

## 2. الهوية (Identity)

| الحقل | القيمة |
|---|---|
| اسم الملف | `{_clean(name)}` |
| الحجم | {len(data)} بايت |
| النوع | {kind} |
| MD5 | `{hashes['md5']}` |
| SHA-256 | `{hashes['sha256']}` |
| إنتروبيا الملف كله | {shannon_entropy(data):.4f} |
| تاريخ بدء التقرير | {dt.date.today().isoformat()} |

## 3. النتائج الثابتة (Static findings)

<!-- auto:start -->
### الأقسام (قرأتها الأداة، وليست استنتاجك)

{table}
{notes}

الإنتروبيا القريبة من 8 قد تعني ضغطاً أو تشفيراً، وليست دليلاً وحدها.
<!-- auto:end -->

<!-- strings و imports و exports و compile time ... ما الذي يلفت نظرك ولماذا؟ -->

| الملاحظة | الدليل |
|---|---|
| | |

## 4. الفرضيات قبل التشغيل (Hypotheses before running)
<!-- اكتبها قبل أي تشغيل، ولا تعدّلها بعده: اكتب ما تغيّر في القسم 5 أو 10. -->

| الفرضية | الدليل الحالي | ما الذي يؤكدها أو ينفيها |
|---|---|---|
| | | |

## 5. الخط الزمني للتحليل الديناميكي (Dynamic timeline)
<!-- فقط داخل VM معزولة وبعد snapshot. مثال للدليل: Procmon: WriteFile على المسار كذا -->

| الوقت | الحدث | الدليل |
|---|---|---|
| | | |

## 6. ملاحظات الكود (Code notes)

| العنوان أو الدالة | ماذا تفعل | الدليل | الثقة |
|---|---|---|---|
| | | | |

## 7. المؤشرات (Indicators)
<!-- host-based: ملفات، registry، mutex. network-based: domain, ip, url (كلها defanged). -->

| النوع | القيمة | الدليل |
|---|---|---|
| | | |

## 8. قاعدة الكشف (Detection rule)
<!-- صيغة المختبر البسيطة أو YARA. هنا تُكتب القيم كما هي (بدون defang) حتى تطابق الملف. -->

```
# name: my_rule
# match: all
# ascii: ...
```

## 9. تقنيات MITRE ATT&CK (MITRE ATT&CK techniques)
<!-- فقط ما عندك عليه دليل. ID مثل T1055 أو T1547.001 من attack.mitre.org -->

| Technique ID | الاسم | الدليل |
|---|---|---|
| | | |

## 10. ما لم أعرفه بعد (What is still unknown)
<!-- أسئلة بلا إجابة، وأشياء افترضتها ولم تثبتها. -->

## 11. مصادر قارنت بها بعد الانتهاء (Sources compared afterwards)
<!-- لا تملأه ولا تفتح أي حل قبل أن تنتهي من الأقسام السابقة. -->

| المصدر | اتفقنا في | فاتني أو أخطأت في |
|---|---|---|
| | | |
"""


def new_case(cfg: LabConfig, target: Path) -> int:
    data = _read_target(target)
    if data is None:
        return 2
    resolved = target.resolve()
    kind, sections, warnings = describe(data)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", resolved.stem).strip("._")[:40] or "file"
    report = cfg.reports_dir / f"{stem}_{_hashes(data)['sha256'][:8]}.md"

    if resolved.is_relative_to(cfg.root_dir) and not resolved.is_relative_to(cfg.samples_dir):
        print("تنبيه: هذا الملف داخل مجلد المختبر. لا تحفظ ملفات حقيقية هنا حتى لا تدخل Git.")
    for warning in warnings:
        print(f"تنبيه: {warning}")
    if report.exists():
        print(f"التقرير موجود ولن يُستبدل: {report}")
        return 0
    try:
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(
            _template(resolved.name, _shown_path(resolved), data, kind, sections, warnings), encoding="utf-8")
    except OSError as exc:
        print(f"خطأ: لم أستطع كتابة التقرير: {exc.strerror}: {report}", file=sys.stderr)
        return 2
    print(f"النوع  : {kind}")
    print(f"الحجم  : {len(data)} بايت")
    print(f"SHA-256: {_hashes(data)['sha256']}")
    print(f"تم إنشاء التقرير: {report}")
    print("الملف قُرئ فقط: لم يُشغّل ولم يُنسخ.")
    print(f"بعد الكتابة: ./byt3lab case check \"{report}\"")
    return 0


# ---------------------------------------------------------------- case check ---

# key in the heading -> (label, columns that a filled row must have besides the evidence)
_SECTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "summary": ("الملخص", ()),
    "identity": ("الهوية", ()),
    "static findings": ("النتائج الثابتة", ("الملاحظة",)),
    "hypotheses before running": ("الفرضيات قبل التشغيل", ("الفرضية", "يؤكدها")),
    "dynamic timeline": ("الخط الزمني", ("الحدث",)),
    "code notes": ("ملاحظات الكود", ("ماذا تفعل",)),
    "indicators": ("المؤشرات", ("القيمة",)),
    "detection rule": ("قاعدة الكشف", ()),
    "mitre att&ck techniques": ("تقنيات MITRE ATT&CK", ("ID",)),
    "what is still unknown": ("ما لم أعرفه بعد", ()),
    "sources compared afterwards": ("مصادر المقارنة", ()),
}
_CLAIMS = ("static findings", "hypotheses before running", "dynamic timeline", "code notes",
           "indicators", "mitre att&ck techniques")

_PLACEHOLDERS = {"", "todo", "tbd", "n/a", "na", "none", "لا يوجد", "لا أعرف", "لا اعرف"}
_SKIP = re.compile(r"^\s*(?:[-*]\s*)?(?:لا ينطبق|N/A)\s*:\s*(.*)$", re.IGNORECASE)
_EVIDENCE = re.compile(r"(?:دليل|evidence)\s*\**\s*:(.*)", re.IGNORECASE | re.DOTALL)

_URL = re.compile(r"\b(?:https?|ftp)://[^\s|`<>()\"']+", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\.?\d)")
_DOMAIN = re.compile(
    r"(?<![\w.\]-])(?:[a-z0-9-]+\.)+(?:com|net|org|info|biz|ru|cn|io|xyz|top|cc|tk|me|co|us|uk|de|eg|sa|"
    r"test|invalid|example|onion)(?![\w\[-]|\.\w)", re.IGNORECASE)
_NETWORK_TYPE = re.compile(r"\b(?:domain|url|ip|ipv4|hostname|dns|c2|email)\b|^host$|دومين", re.IGNORECASE)


def _filled(value: str) -> bool:
    core = value.strip().strip("`*_ .-–—?؟…")
    return len(core) >= 2 and core.lower() not in _PLACEHOLDERS


def _cells(line: str) -> list[str]:
    parts = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())]
    if parts and not parts[0]:
        parts = parts[1:]
    if parts and not parts[-1]:
        parts = parts[:-1]
    return parts


def _split_sections(text: str) -> tuple[dict[str, list[str]], bool]:
    """Lines of each '## ' section, and whether a ``` block was left open."""
    found: dict[str, list[str]] = {}
    current = ""
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("## "):
            title = line.lower()
            current = next((key for key in _SECTIONS if f"({key})" in title), line)
            found.setdefault(current, [])
            continue
        found.setdefault(current, []).append(line)
    return found, fenced


def _parts(lines: list[str]) -> tuple[list[list[list[str]]], list[str], list[str]]:
    """(tables, text items, code lines). Indented and 'دليل:' lines join the item above."""
    tables: list[list[list[str]]] = []
    items: list[str] = []
    code: list[str] = []
    fenced = in_table = False
    for line in lines:
        bare = line.strip()
        if bare.startswith("```"):
            fenced, in_table = not fenced, False
            continue
        if fenced:
            code.append(bare)
            continue
        if bare.startswith("|"):
            if not in_table:
                tables.append([])
                in_table = True
            tables[-1].append(_cells(bare))
            continue
        in_table = False
        if not bare or bare.startswith("#") or bare in ("-", "*", "---"):
            continue
        continuation = line[0] in " \t" or re.match(r"(?:[-*]\s*)?\**(?:ال)?دليل|evidence", bare, re.IGNORECASE)
        if items and continuation:
            items[-1] += "\n" + bare
        else:
            items.append(bare)
    return tables, items, code


def _data_rows(table: list[list[str]]) -> tuple[list[str], list[list[str]]]:
    if len(table) > 1 and table[1] and all(re.fullmatch(r":?-+:?", c) for c in table[1]):
        return table[0], [r for r in table[2:] if any(r)]
    return [], [r for r in table if any(r)]


def _column(header: list[str], word: str) -> int | None:
    return next((i for i, name in enumerate(header) if word.lower() in name.lower()), None)


def _cell(row: list[str], index: int | None) -> str:
    return row[index] if index is not None and index < len(row) else ""


def _echo(text: str) -> str:
    """Quote a line of the report without printing a live indicator."""
    for pattern in (_URL, _IPV4, _DOMAIN):
        text = pattern.sub(lambda m: defang_ioc(m.group()), text)
    return text


def _check_claims(key: str, tables: list[list[list[str]]], items: list[str]) -> list[str]:
    problems: list[str] = []
    for table in tables:
        header, rows = _data_rows(table)
        if not rows:
            continue
        evidence = _column(header, "دليل")
        if evidence is None:
            evidence = _column(header, "evidence")
        if evidence is None:
            problems.append("جدول بلا صف عناوين فيه عمود 'الدليل'.")
            continue
        for number, row in enumerate(rows, start=1):
            if not _filled(_cell(row, evidence)):
                problems.append(f"صف {number}: ادعاء بلا دليل.")
            for wanted in _SECTIONS[key][1]:
                index = _column(header, wanted)
                value = _cell(row, index)
                if key == "mitre att&ck techniques":
                    value = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", value).strip("`[]* ")
                    if index is not None and not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value):
                        problems.append(f"صف {number}: Technique ID ليس بالصيغة T1234 أو T1234.001.")
                elif index is not None and not _filled(value):
                    problems.append(f"صف {number}: العمود '{header[index]}' فارغ.")
    for item in items:
        match = _EVIDENCE.search(item)
        if not (match and _filled(match.group(1))):
            first = item.splitlines()[0]
            problems.append(f"ادعاء بلا دليل: '{_echo(first)[:60]}' (ضعه في الجدول أو أضف 'دليل: ...').")
    return problems


def _check_defanged(key: str, lines: list[str]) -> list[str]:
    text = "\n".join(lines)
    live: list[str] = []
    for match in _URL.finditer(text):
        url = match.group().rstrip(".,;:")
        if "[." not in url and not re.match(r"https?://attack\.mitre\.org/", url, re.IGNORECASE):
            live.append(url)
    rest = _URL.sub(" ", text)
    live += [m.group() for m in _IPV4.finditer(rest)]
    if key == "indicators":
        live += [m.group() for m in _DOMAIN.finditer(rest)]
        tables, _items, _code = _parts(lines)
        for table in tables:
            header, rows = _data_rows(table)
            kind, value = _column(header, "النوع"), _column(header, "القيمة")
            for row in rows:
                shown = _cell(row, value).strip("`")
                if (_NETWORK_TYPE.search(_cell(row, kind).strip("`")) and re.search(r"\w\.\w", shown)
                        and "[." not in shown and not shown.lower().startswith("hxxp")):
                    if not any(part in shown for part in live):
                        live.append(shown)
    return [f"مؤشر غير defanged: اكتبه {defang_ioc(value)}" for value in dict.fromkeys(live)]


def _check_identity(lines: list[str], target: Path | None) -> list[str]:
    values: dict[str, str] = {}
    for line in lines:
        cells = _cells(line) if line.strip().startswith("|") else []
        if len(cells) >= 2:
            values[cells[0].strip("*` ").upper()] = cells[1].strip("*` ").lower()
    if not _filled(values.get("SHA-256", "")):
        return ["لا يوجد SHA-256 في جدول الهوية."]
    if target is None or not target.is_file():
        return ["لم أستطع التحقق من الـ hash: الملف غير موجود في مكانه. مرّر: --file <path>"]
    data = _read_target(target)
    if data is None:
        return ["لم أستطع قراءة الملف للتحقق من الـ hash."]
    actual = _hashes(data)
    return [f"{name} في التقرير لا يطابق الملف {target.name}."
            for name, algorithm in (("SHA-256", "sha256"), ("MD5", "md5"))
            if name in values and values[name] != actual[algorithm]]


def review_report(text: str, target: Path | None) -> tuple[list[str], list[str]]:
    """(problems, reminders) about the shape of a report."""
    visible = re.sub(r"<!-- auto:start -->.*?<!-- auto:end -->", "", text, flags=re.DOTALL)
    visible = re.sub(r"<!--.*?-->", "", visible, flags=re.DOTALL)
    sections, open_block = _split_sections(visible)
    problems: list[str] = []
    reminders: list[str] = []
    if open_block:
        problems.append("يوجد code block (```) غير مغلق.")

    for key, (label, _columns) in _SECTIONS.items():
        if key not in sections:
            problems.append(f"[{label}] القسم غير موجود (لا تغيّر عناوين الأقسام).")
            continue
        lines = sections[key]
        if key == "identity":
            problems += [f"[{label}] {p}" for p in _check_identity(lines, target)]
            continue
        tables, items, code = _parts(lines)
        reasons = [m.group(1) for m in map(_SKIP.match, items) if m]
        if reasons:
            items = [i for i in items if not _SKIP.match(i)]
            if not all(map(_filled, reasons)):
                problems.append(f"[{label}] اكتب السبب بعد 'لا ينطبق:'.")
                continue
            if not items and not any(_data_rows(t)[1] for t in tables):
                continue
        rows = any(_data_rows(t)[1] for t in tables)
        written = [c for c in code if c and not c.startswith("#")]
        found: list[str] = []
        if not (rows or items or written):
            if key == "sources compared afterwards":
                reminders.append(f"[{label}] فارغ: املأه بعد أن تنتهي من تقريرك، لا قبل ذلك.")
                continue
            found.append("قسم فارغ.")
        elif key == "detection rule":
            if not any(re.match(r"(?:ascii|wide|hex)\s*:|condition\s*:|.*\bcondition\s*:", c) for c in written):
                found.append("لا توجد قاعدة بأنماط داخل code block.")
        elif key in _CLAIMS:
            found += _check_claims(key, tables, items)
        if key not in ("detection rule", "sources compared afterwards"):
            found += _check_defanged(key, lines)
        problems += [f"[{label}] {p}" for p in found]

    other = [line for key, lines in sections.items() if key not in _SECTIONS for line in lines]
    problems += [f"[خارج الأقسام] {p}" for p in _check_defanged("", other)]
    return problems, reminders


def check_case(report: Path, file_override: Path | None = None) -> int:
    try:
        text = report.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        print(f"خطأ: التقرير غير موجود: {report}", file=sys.stderr)
        return 2
    except UnicodeDecodeError:
        print("خطأ: احفظ التقرير بترميز UTF-8.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"خطأ في قراءة التقرير: {exc.strerror}: {report}", file=sys.stderr)
        return 2
    if MARKER not in text:
        print("خطأ: هذا ليس تقريراً من 'case new' (أو حُذف السطر الأول منه).", file=sys.stderr)
        return 2

    target = file_override
    stored = re.search(r"<!-- byt3lab-file: (\".*?\") -->", text)
    if target is None and stored:
        try:
            target = Path(json.loads(stored.group(1))).expanduser()
        except (ValueError, RuntimeError):
            target = None

    problems, reminders = review_report(text, target)
    print(f"=== فحص التقرير: {report.name} ===")
    for problem in problems:
        print(f"  [ناقص] {problem}")
    for reminder in reminders:
        print(f"  [تذكير] {reminder}")
    print(f"\n{len(problems)} ملاحظة تحتاج إصلاحاً." if problems else "\nلا يوجد نقص في شكل التقرير.")
    print("هذا فحص للشكل فقط: لا يعرف هل استنتاجاتك صحيحة، ولا هل دليلك يثبت ما تقول.")
    return 1 if problems else 0
