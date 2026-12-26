"""Polyglot plugin engine (analyzer + tool) with subprocess isolation & Obsidian reports."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import re
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from core.config import LabConfig

VALID_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{1,39}$")


@dataclass(frozen=True)
class PluginSpec:
    name: str
    version: str
    role: str  # "analyzer" | "tool"
    lang: str
    stage: int
    enabled: bool
    description: str
    command: tuple[str, ...]
    build: tuple[str, ...] | None
    output_format: str  # "json" | "text"
    timeout_sec: int | None
    platforms: tuple[str, ...]
    directory: Path
    manifest_path: Path


@dataclass
class PluginRunResult:
    name: str
    lang: str
    ok: bool
    exit_code: int | None
    output_format: str
    data: dict[str, Any] | None = None
    raw_stdout: str = ""
    raw_stderr: str = ""
    error: str | None = None
    truncated: bool = False


def discover_plugins(cfg: LabConfig) -> list[PluginSpec]:
    found: list[PluginSpec] = []
    seen_names: set[str] = set()
    for base in cfg.plugin_dirs:
        if not base.exists():
            continue
        for manifest in sorted(base.glob("*/plugin.json")):
            try:
                raw = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            name = str(raw.get("name") or manifest.parent.name)
            if name in seen_names:
                continue
            role = str(raw.get("role", "analyzer")).lower()
            if role not in ("analyzer", "tool"):
                continue
            cmd = raw.get("command")
            if not isinstance(cmd, list) or not cmd:
                continue
            build_raw = raw.get("build")
            build_cmd = tuple(str(x) for x in build_raw) if isinstance(build_raw, list) and build_raw else None
            platforms_raw = raw.get("platforms", ["linux", "windows", "macos"])
            seen_names.add(name)
            found.append(
                PluginSpec(
                    name=name,
                    version=str(raw.get("version", "0.1.0")),
                    role=role,
                    lang=str(raw.get("lang", "python")).lower(),
                    stage=int(raw.get("stage", 0)),
                    enabled=bool(raw.get("enabled", True)),
                    description=str(raw.get("description", "")),
                    command=tuple(str(x) for x in cmd),
                    build=build_cmd,
                    output_format=str(raw.get("output_format", "json")).lower(),
                    timeout_sec=int(raw["timeout_sec"]) if raw.get("timeout_sec") else None,
                    platforms=tuple(str(p).lower() for p in platforms_raw),
                    directory=manifest.parent,
                    manifest_path=manifest,
                )
            )
    return sorted(found, key=lambda p: (p.stage, p.role, p.name))


def _resolve_command(plugin: PluginSpec, target: Path | None = None) -> list[str]:
    exe_ext = ".exe" if platform.system().lower() == "windows" else ""
    mapping = {
        "{python}": sys.executable,
        "{plugin_dir}": str(plugin.directory.resolve()),
        "{target}": str(target.resolve()) if target else "",
        "{exe}": exe_ext,
    }
    resolved: list[str] = []
    for part in plugin.command:
        val = part
        for token, rep in mapping.items():
            if token in val:
                val = val.replace(token, rep)
        resolved.append(val)
    return resolved


def _platform_matches(plugin: PluginSpec) -> bool:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        sys_name = "macos"
    return not plugin.platforms or sys_name in plugin.platforms


def execute_analyzer(cfg: LabConfig, plugin: PluginSpec, target: Path) -> PluginRunResult:
    """Run an analyzer plugin inside an isolated subprocess with timeout & output cap."""
    cmd = _resolve_command(plugin, target=target)
    timeout = plugin.timeout_sec or cfg.default_timeout_sec
    try:
        proc = subprocess.run(
            cmd,
            cwd=plugin.directory,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        hint = f"جرّب أولاً: ./byt3lab plugins build {plugin.name}" if plugin.build else "تأكد من وجود الأمر في PATH"
        return PluginRunResult(
            name=plugin.name,
            lang=plugin.lang,
            ok=False,
            exit_code=None,
            output_format=plugin.output_format,
            error=f"لم يُعثر على الملف التنفيذي للإضافة ({cmd[0]}). {hint}",
        )
    except subprocess.TimeoutExpired:
        return PluginRunResult(
            name=plugin.name,
            lang=plugin.lang,
            ok=False,
            exit_code=None,
            output_format=plugin.output_format,
            error=f"انتهت المهلة الزمنية ({timeout}s) — تم إيقاف الإضافة لحماية المختبر.",
        )
    except OSError as exc:
        return PluginRunResult(
            name=plugin.name,
            lang=plugin.lang,
            ok=False,
            exit_code=None,
            output_format=plugin.output_format,
            error=f"خطأ تشغيل: {exc}",
        )

    truncated = False
    raw_out_bytes = proc.stdout or b""
    raw_err_bytes = proc.stderr or b""
    if len(raw_out_bytes) > cfg.max_output_bytes:
        raw_out_bytes = raw_out_bytes[: cfg.max_output_bytes]
        truncated = True
    if len(raw_err_bytes) > cfg.max_output_bytes:
        raw_err_bytes = raw_err_bytes[: cfg.max_output_bytes]
        truncated = True

    stdout_text = raw_out_bytes.decode("utf-8", errors="replace").strip()
    stderr_text = raw_err_bytes.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        err_msg = stderr_text.splitlines()[-1] if stderr_text else f"خرجت الإضافة برمز خطأ {proc.returncode}"
        return PluginRunResult(
            name=plugin.name,
            lang=plugin.lang,
            ok=False,
            exit_code=proc.returncode,
            output_format=plugin.output_format,
            raw_stdout=stdout_text,
            raw_stderr=stderr_text,
            error=err_msg,
            truncated=truncated,
        )

    if plugin.output_format == "json":
        try:
            parsed = json.loads(stdout_text) if stdout_text else {}
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
        except json.JSONDecodeError as exc:
            return PluginRunResult(
                name=plugin.name,
                lang=plugin.lang,
                ok=False,
                exit_code=proc.returncode,
                output_format="json",
                raw_stdout=stdout_text,
                raw_stderr=stderr_text,
                error=f"مخرجات JSON غير صالحة: {exc}",
                truncated=truncated,
            )
        return PluginRunResult(
            name=plugin.name,
            lang=plugin.lang,
            ok=True,
            exit_code=proc.returncode,
            output_format="json",
            data=parsed,
            raw_stdout=stdout_text,
            raw_stderr=stderr_text,
            truncated=truncated,
        )

    return PluginRunResult(
        name=plugin.name,
        lang=plugin.lang,
        ok=True,
        exit_code=proc.returncode,
        output_format="text",
        data={"text": stdout_text},
        raw_stdout=stdout_text,
        raw_stderr=stderr_text,
        truncated=truncated,
    )


def defang_ioc(value: str) -> str:
    """Defang URLs/domains/IPs and strip control/table-breaking chars for Obsidian."""
    cleaned = re.sub(r"[\r\n\t]+", " ", value).replace("|", "\\|").replace("`", "").strip()
    out = re.sub(r"^https://", "hxxps://", cleaned, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    return out.replace(".", "[.]")


def _sanitize_yaml_str(value: str) -> str:
    return re.sub(r"[\r\n]+", " ", value).replace("\\", "\\\\").replace('"', '\\"').strip()


def _sanitize_md_cell(value: str) -> str:
    return re.sub(r"[\r\n]+", " ", value).replace("|", "\\|").replace("`", "'").strip()


def _stream_file_identity(target: Path) -> tuple[int, str, str]:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = 0
    with target.open("rb") as fh:
        while chunk := fh.read(65536):
            size += len(chunk)
            md5.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha256.hexdigest()


def aggregate_results(target: Path, results: list[PluginRunResult]) -> dict[str, Any]:
    size, md5_hex, sha256_hex = _stream_file_identity(target)
    merged: dict[str, Any] = {
        "target": str(target),
        "filename": target.name,
        "size": size,
        "hashes": {
            "md5": md5_hex,
            "sha256": sha256_hex,
        },
        "kind": "unknown",
        "entry": None,
        "sections": [],
        "strings": [],
        "imports": [],
        "iocs": [],
        "notes": [],
        "plugins": [],
    }

    for res in results:
        merged["plugins"].append(
            {
                "name": res.name,
                "lang": res.lang,
                "ok": res.ok,
                "exit_code": res.exit_code,
                "error": res.error,
                "truncated": res.truncated,
            }
        )
        if not res.ok or not res.data:
            if res.error:
                merged["notes"].append(f"[{res.name}] تعذّر التحليل: {res.error}")
            continue

        d = res.data
        if d.get("kind") and d["kind"] != "unknown":
            merged["kind"] = d["kind"]
        if d.get("entry") is not None and merged["entry"] is None:
            merged["entry"] = d["entry"]
        if isinstance(d.get("hashes"), dict):
            merged["hashes"].update({k: v for k, v in d["hashes"].items() if v})
        for key in ("sections", "strings", "imports", "iocs", "notes"):
            val = d.get(key)
            if isinstance(val, list):
                merged[key].extend(val)

    return merged


def render_obsidian_report(agg: dict[str, Any]) -> str:
    today = dt.date.today().isoformat()
    safe_yaml_name = _sanitize_yaml_str(str(agg.get("filename", "unknown")))
    safe_md_name = _sanitize_md_cell(str(agg.get("filename", "unknown")))
    sha256 = _sanitize_yaml_str(str(agg["hashes"].get("sha256", "")))
    md5 = _sanitize_md_cell(str(agg["hashes"].get("md5", "")))
    kind_md = _sanitize_md_cell(str(agg.get("kind", "unknown")))
    entry_md = _sanitize_md_cell(str(agg.get("entry", "-")))
    notes = agg.get("notes") or []
    sections = agg.get("sections") or []
    imports = agg.get("imports") or []
    strings = agg.get("strings") or []
    iocs = agg.get("iocs") or []

    sec_lines = []
    for s in sections[:20]:
        if isinstance(s, dict):
            ent = s.get("entropy", "-")
            sec_lines.append(
                f"  - `{_sanitize_md_cell(str(s.get('name', '?')))}` | offset=`{s.get('offset', '-')}` "
                f"| size=`{s.get('size', '-')}` | flags=`{_sanitize_md_cell(str(s.get('flags', '-')))}` | entropy=`{ent}`"
            )

    str_preview = []
    for item in strings[:15]:
        if isinstance(item, dict):
            val = _sanitize_md_cell(str(item.get("value", "")))
            enc = _sanitize_md_cell(str(item.get("encoding", "ascii")))
            str_preview.append(f"`{val}` ({enc})")
        else:
            str_preview.append(f"`{_sanitize_md_cell(str(item))}`")

    ioc_rows = []
    for ioc in iocs:
        if isinstance(ioc, dict):
            t = _sanitize_md_cell(str(ioc.get("type", "indicator")))
            v = defang_ioc(str(ioc.get("value", "")))
            n = _sanitize_md_cell(str(ioc.get("note", "")))
            ioc_rows.append(f"| {t} | `{v}` | {n} |")
    if not ioc_rows:
        ioc_rows.append("| | | |")

    notes_md = "\n".join(f"- {_sanitize_md_cell(str(n))}" for n in notes) if notes else "- لا توجد ملاحظات آلية بعد."
    sections_md = "\n".join(sec_lines) if sec_lines else "  - لم تُستخرج أقسام بعد."
    imports_md = ", ".join(f"`{_sanitize_md_cell(str(i))}`" for i in imports[:20]) if imports else "لم تُستخرج بعد."
    strings_md = ", ".join(str_preview) if str_preview else "لم تُستخرج بعد."

    return f"""---
title: "تحليل {safe_yaml_name}"
type: analysis
tags: [type/analysis, tool/byt3-lab]
sha256: "{sha256}"
verdict: قيد التحليل
created: {today}
---

# 🔬 تحليل: {safe_md_name}

> [!abstract] الخلاصة (تُكتب أخيراً)
> ما هي؟ ماذا تفعل؟ كيف تُكتشف؟

## 1. الهوية

| الحقل | القيمة |
|---|---|
| SHA-256 | `{sha256}` |
| MD5 | `{md5}` |
| النوع والمعمارية | `{kind_md}` |
| نقطة البداية | `{entry_md}` |
| الحجم | `{agg.get('size', 0)}` بايت |
| المصدر وتاريخ الحصول عليها | {today} (تقرير أولي عبر `byt3-lab`) |

## 2. التحليل الثابت
- [ ] النصوص اللافتة: {strings_md}
- [ ] الـ imports اللافتة: {imports_md}
- [ ] الأقسام والإنتروبيا:
{sections_md}

### ملاحظات المحللات المفعّلة
{notes_md}

## 3. الفرضيات قبل التشغيل
> [!question] ماذا أتوقع أن تفعل، وما الدليل الذي سيؤكد ذلك أو ينفيه؟
> 1.

## 4. التحليل الديناميكي

| الوقت | الحدث | الدليل |
|---|---|---|
| | | |

## 5. تحليل الكود

| العنوان | الاسم الذي أعطيته | الوظيفة | الثقة |
|---|---|---|---|
| | | | |

## 6. المؤشرات (IOCs)

| النوع | القيمة (معطّلة تلقائياً) | الملاحظة |
|---|---|---|
{chr(10).join(ioc_rows)}

## 7. ما لم أفهمه بعد
- 

## 8. ما تعلمته
- 
"""


def run_analyze(
    cfg: LabConfig,
    target: Path,
    only: list[str] | None = None,
    as_json: bool = False,
    obsidian_report: Path | None = None,
) -> int:
    if not target.exists():
        print(f"خطأ: الملف غير موجود: {target}", file=sys.stderr)
        return 2
    try:
        if not stat.S_ISREG(target.stat().st_mode):
            print(f"خطأ: الهدف ليس ملفاً عادياً: {target}", file=sys.stderr)
            return 2
    except OSError as exc:
        print(f"خطأ في قراءة خصائص الملف: {exc}", file=sys.stderr)
        return 2

    all_plugins = [p for p in discover_plugins(cfg) if p.role == "analyzer"]
    if only:
        wanted = set(only)
        selected = [p for p in all_plugins if p.name in wanted]
        missing = wanted - {p.name for p in selected}
        if missing:
            print(f"خطأ: إضافات analyzer غير موجودة: {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
    else:
        selected = [p for p in all_plugins if p.enabled and _platform_matches(p)]

    if not selected:
        print("لا توجد إضافات analyzer مفعّلة. استخدم: ./byt3lab plugins list", file=sys.stderr)
        return 1

    results = [execute_analyzer(cfg, plugin, target) for plugin in selected]
    agg = aggregate_results(target, results)

    if obsidian_report:
        obsidian_report.parent.mkdir(parents=True, exist_ok=True)
        obsidian_report.write_text(render_obsidian_report(agg), encoding="utf-8")

    if as_json:
        print(json.dumps(agg, ensure_ascii=False, indent=2))
    else:
        print(f"=== byt3-lab Analyze: {agg['filename']} ===")
        print(f"الحجم  : {agg['size']} bytes")
        print(f"النوع  : {agg['kind']} | Entry: {agg['entry']}")
        print(f"SHA-256: {agg['hashes']['sha256']}")
        print(f"MD5    : {agg['hashes']['md5']}")
        print("\nالإضافات التي عملت:")
        for p in agg["plugins"]:
            mark = "OK" if p["ok"] else "ERR"
            extra = f" — {p['error']}" if p.get("error") else ""
            print(f"  [{mark}] {p['name']} ({p['lang']}){extra}")
        if agg["sections"]:
            print(f"\nالأقسام ({len(agg['sections'])}):")
            for s in agg["sections"][:12]:
                if isinstance(s, dict):
                    print(
                        f"  - {s.get('name', '?'):<14} off={s.get('offset')} "
                        f"size={s.get('size')} flags={s.get('flags')} ent={s.get('entropy', '-')}"
                    )
        if agg["notes"]:
            print("\nالملاحظات:")
            for n in agg["notes"]:
                print(f"  - {n}")
        if obsidian_report:
            print(f"\nتم حفظ تقرير Obsidian في: {obsidian_report}")

    return 0 if all(r.ok for r in results) else 1


def run_tool_plugin(cfg: LabConfig, tool_name: str, extra_args: list[str]) -> int:
    plugins = {p.name: p for p in discover_plugins(cfg)}
    plugin = plugins.get(tool_name)
    if not plugin:
        print(f"خطأ: الإضافة غير موجودة: {tool_name}", file=sys.stderr)
        return 2
    if plugin.role != "tool":
        print(f"خطأ: الإضافة {tool_name} من نوع analyzer؛ استخدم: ./byt3lab analyze <file> --only {tool_name}", file=sys.stderr)
        return 2
    cmd = _resolve_command(plugin) + extra_args
    try:
        proc = subprocess.run(cmd, cwd=plugin.directory, check=False)
        return proc.returncode
    except FileNotFoundError:
        hint = f"جرّب أولاً: ./byt3lab plugins build {plugin.name}" if plugin.build else ""
        print(f"خطأ: تعذّر تشغيل {cmd[0]}. {hint}", file=sys.stderr)
        return 127


def list_plugins(cfg: LabConfig, as_json: bool = False) -> int:
    plugins = discover_plugins(cfg)
    if as_json:
        payload = [
            {
                **asdict(p),
                "directory": str(p.directory),
                "manifest_path": str(p.manifest_path),
            }
            for p in plugins
        ]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print("=== الإضافات المكتشفة في byt3-lab ===")
    if not plugins:
        print("لا توجد إضافات بعد. أنشئ أول إضافة عبر: ./byt3lab new-plugin <name> --lang python")
        return 0
    print(f"{'الاسم':<20} {'النوع':<10} {'اللغة':<8} {'الحالة':<10} {'المرحلة':<8} {'الوصف'}")
    print("-" * 88)
    for p in plugins:
        st = "enabled" if p.enabled else "disabled"
        stage = f"م{p.stage}" if p.stage else "-"
        print(f"{p.name:<20} {p.role:<10} {p.lang:<8} {st:<10} {stage:<8} {p.description}")
    return 0


def set_plugin_enabled(cfg: LabConfig, name: str, enabled: bool) -> int:
    plugins = {p.name: p for p in discover_plugins(cfg)}
    plugin = plugins.get(name)
    if not plugin:
        print(f"خطأ: الإضافة غير موجودة: {name}", file=sys.stderr)
        return 2
    raw = json.loads(plugin.manifest_path.read_text(encoding="utf-8"))
    raw["enabled"] = enabled
    plugin.manifest_path.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    word = "تفعيل" if enabled else "تعطيل"
    print(f"تم {word} الإضافة: {name}")
    return 0


def build_plugin(cfg: LabConfig, name: str) -> int:
    plugins = {p.name: p for p in discover_plugins(cfg)}
    plugin = plugins.get(name)
    if not plugin:
        print(f"خطأ: الإضافة غير موجودة: {name}", file=sys.stderr)
        return 2
    if not plugin.build:
        print(f"الإضافة {name} ({plugin.lang}) لا تحتاج خطوة بناء (build).")
        return 0
    print(f"بناء الإضافة {name}: {' '.join(plugin.build)}")
    try:
        proc = subprocess.run(list(plugin.build), cwd=plugin.directory, check=False)
        if proc.returncode == 0:
            print(f"نجح البناء للإضافة: {name}")
        return proc.returncode
    except FileNotFoundError as exc:
        print(f"خطأ: المترجم المطلوب غير مثبت ({exc}). راجع ./byt3lab doctor", file=sys.stderr)
        return 127


def scaffold_plugin(
    cfg: LabConfig,
    name: str,
    lang: str = "python",
    role: str = "analyzer",
    stage: int = 0,
    target_dir: str = "plugins",
) -> int:
    if not VALID_NAME_RE.match(name):
        print("خطأ: اسم الإضافة يجب أن يبدأ بحرف إنجليزي ويحوي فقط أحرفاً وأرقاماً و _ أو -.", file=sys.stderr)
        return 2

    dest = cfg.root_dir / target_dir / name
    if dest.exists():
        print(f"خطأ: المجلد موجود مسبقاً: {dest}", file=sys.stderr)
        return 2

    dest.mkdir(parents=True, exist_ok=False)
    templates = _plugin_templates(name, lang, role, stage)
    for rel_path, content in templates.items():
        fpath = dest / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")

    print(f"تم إنشاء الإضافة الجديدة في: {dest}")
    print(f"  اللغة: {lang} | النوع: {role}")
    if lang != "python":
        print(f"  للبناء: ./byt3lab plugins build {name}")
    if role == "analyzer":
        print(f"  للتجربة: ./byt3lab analyze <file> --only {name}")
    else:
        print(f"  للتشغيل: ./byt3lab run {name} -- --help")
    return 0


def _plugin_templates(name: str, lang: str, role: str, stage: int) -> dict[str, str]:
    manifest: dict[str, Any] = {
        "name": name,
        "version": "0.1.0",
        "role": role,
        "lang": lang,
        "stage": stage,
        "enabled": True,
        "description": f"إضافة {name} ({lang})",
        "output_format": "json" if role == "analyzer" else "text",
        "timeout_sec": 15,
        "platforms": ["linux", "windows", "macos"] if lang in ("python", "rust", "cpp", "c", "pascal") else ["linux"],
    }

    files: dict[str, str] = {}
    if lang == "python":
        manifest["command"] = ["{python}", "main.py", "{target}"] if role == "analyzer" else ["{python}", "main.py"]
        if role == "analyzer":
            files["main.py"] = (
                "#!/usr/bin/env python3\n"
                "import json\n"
                "import sys\n"
                "from pathlib import Path\n\n"
                "def main() -> int:\n"
                "    if len(sys.argv) < 2:\n"
                "        print('usage: main.py <target>', file=sys.stderr)\n"
                "        return 2\n"
                "    target = Path(sys.argv[1])\n"
                "    data = target.read_bytes()\n"
                "    result = {\n"
                "        'notes': [f'Analyzed {target.name} ({len(data)} bytes) with " + name + "'],\n"
                "        'extra': {'size': len(data)},\n"
                "    }\n"
                "    print(json.dumps(result, ensure_ascii=False))\n"
                "    return 0\n\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(main())\n"
            )
        else:
            files["main.py"] = (
                "#!/usr/bin/env python3\n"
                "import sys\n\n"
                "def main() -> int:\n"
                f"    print('[{name}] interactive tool args:', sys.argv[1:])\n"
                "    return 0\n\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(main())\n"
            )

    elif lang == "c":
        manifest["command"] = [f"./{name}{{exe}}", "{target}"] if role == "analyzer" else [f"./{name}{{exe}}"]
        manifest["build"] = ["gcc", "-Wall", "-Wextra", "-O2", "main.c", "-o", name]
        files["main.c"] = (
            "#include <stdio.h>\n\n"
            "int main(int argc, char **argv) {\n"
            + (
                '    if (argc < 2) { fprintf(stderr, "usage: tool <target>\\n"); return 2; }\n'
                '    FILE *f = fopen(argv[1], "rb");\n'
                '    if (!f) { fprintf(stderr, "cannot open target\\n"); return 2; }\n'
                "    fseek(f, 0, SEEK_END);\n"
                "    long sz = ftell(f);\n"
                "    fclose(f);\n"
                f'    printf("{{\\"notes\\": [\\"C analyzer {name} read %ld bytes\\"]}}\\n", sz);\n'
                if role == "analyzer"
                else f'    printf("[{name}] C tool running (argc=%d)\\n", argc);\n'
            )
            + "    return 0;\n}\n"
        )

    elif lang == "cpp":
        manifest["command"] = [f"./{name}{{exe}}", "{target}"] if role == "analyzer" else [f"./{name}{{exe}}"]
        manifest["build"] = ["g++", "-std=c++20", "-Wall", "-Wextra", "-O2", "main.cpp", "-o", name]
        files["main.cpp"] = (
            "#include <filesystem>\n#include <iostream>\n\n"
            "int main(int argc, char** argv) {\n"
            + (
                '    if (argc < 2) { std::cerr << "usage: tool <target>\\n"; return 2; }\n'
                "    std::error_code ec;\n"
                "    auto sz = std::filesystem::file_size(argv[1], ec);\n"
                '    if (ec) { std::cerr << "cannot stat target\\n"; return 2; }\n'
                f'    std::cout << "{{\\"notes\\": [\\"C++ analyzer {name} read " << sz << " bytes\\"]}}\\n";\n'
                if role == "analyzer"
                else f'    std::cout << "[{name}] C++ tool running (argc=" << argc << ")\\n";\n'
            )
            + "    return 0;\n}\n"
        )

    elif lang == "rust":
        manifest["command"] = [f"./target/release/{name}{{exe}}", "{target}"] if role == "analyzer" else [f"./target/release/{name}{{exe}}"]
        manifest["build"] = ["cargo", "build", "--release"]
        files["Cargo.toml"] = (
            f'[package]\nname = "{name.replace("-", "_")}"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[[bin]]\nname = "{name}"\npath = "src/main.rs"\n'
        )
        files["src/main.rs"] = (
            "use std::env;\n\n"
            "fn main() {\n"
            "    let args: Vec<String> = env::args().collect();\n"
            + (
                '    if args.len() < 2 { eprintln!("usage: tool <target>"); std::process::exit(2); }\n'
                '    let target = args[1].replace(\'\\\\\', "\\\\\\\\").replace(\'"\', "\\\\\\"");\n'
                '    println!("{{\\"notes\\": [\\"Rust analyzer ' + name + ' ready for {}\\"]}}", target);\n'
                if role == "analyzer"
                else f'    println!("[{name}] Rust tool running with {{:?}}", &args[1..]);\n'
            )
            + "}\n"
        )

    elif lang == "asm":
        manifest["command"] = [f"./{name}", "{target}"] if role == "analyzer" else [f"./{name}"]
        manifest["build"] = ["sh", "-c", f"nasm -f elf64 main.asm -o main.o && ld main.o -o {name}"]
        manifest["output_format"] = "text"
        files["main.asm"] = (
            "; x86-64 NASM starter plugin\n"
            "section .data\n"
            f'    msg db "[{name}] ASM plugin running", 10\n'
            "    msg_len equ $ - msg\n\n"
            "section .text\n"
            "    global _start\n"
            "_start:\n"
            "    mov rax, 1        ; sys_write\n"
            "    mov rdi, 1        ; stdout\n"
            "    lea rsi, [rel msg]\n"
            "    mov rdx, msg_len\n"
            "    syscall\n"
            "    mov rax, 60       ; sys_exit\n"
            "    xor rdi, rdi\n"
            "    syscall\n"
        )

    elif lang == "pascal":
        manifest["command"] = [f"./{name}{{exe}}", "{target}"] if role == "analyzer" else [f"./{name}{{exe}}"]
        manifest["build"] = ["fpc", "-O2", f"-o{name}", "main.pas"]
        files["main.pas"] = (
            f"program {name.replace('-', '_')};\n"
            "begin\n"
            + (
                f"  WriteLn('{{\"notes\": [\"Pascal analyzer {name} ready\"]}}');\n"
                if role == "analyzer"
                else f"  WriteLn('[{name}] Pascal tool running');\n"
            )
            + "end.\n"
        )

    files["plugin.json"] = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    return files
