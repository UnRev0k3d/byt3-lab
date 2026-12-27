"""Flexible behavioral verifier registry for my-vault projects."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from core.config import LabConfig, load_state, save_state
from core.sample_factory import generate_samples, load_samples_manifest


@dataclass
class MilestoneCheck:
    id: str
    title: str
    passed: bool
    detail: str


def _parse_int_or_hex(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip().lower()
        try:
            return int(s, 16) if s.startswith("0x") else int(s)
        except ValueError:
            return None
    return None


def _run_triage_json(
    script: Path, sample_path: Path, timeout: int
) -> tuple[bool, int | None, dict[str, Any] | None, str]:
    try:
        proc = subprocess.run(
            [sys.executable, str(script), str(sample_path), "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, None, None, f"انتهت المهلة ({timeout}s)"
    except OSError as exc:
        return False, None, None, str(exc)

    stderr = (proc.stderr or "").strip()
    stdout = (proc.stdout or "").strip()
    if "Traceback (most recent call last):" in stderr:
        return False, proc.returncode, None, f"انهار السكربت بـ traceback: {stderr.splitlines()[-1]}"

    if not stdout:
        return False, proc.returncode, None, f"لم يطبع السكربت أي JSON (exit={proc.returncode}, stderr={stderr[:120]})"

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return False, proc.returncode, None, f"مخرجات غير صالحة كـ JSON: {exc}"

    if not isinstance(data, dict):
        return False, proc.returncode, None, "يجب أن يكون ناتج --json كائن JSON (dict)"

    return True, proc.returncode, data, ""


def _extract_strings_values(data: dict[str, Any]) -> list[str]:
    raw = data.get("strings", [])
    out: list[str] = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            for k in ("value", "text", "str"):
                if isinstance(item.get(k), str):
                    out.append(item[k])
                    break
    return out


def verify_triage(cfg: LabConfig, target_override: Path | None = None) -> list[MilestoneCheck]:
    """Verify Stage 1 project (04 - مشروع فرز العينات الثابت) across milestones م1..م6."""
    script = target_override or (cfg.root_dir / "workspace" / "stage1_triage" / "triage.py")
    if not script.exists():
        return [MilestoneCheck("م0", "وجود ملف المشروع", False, f"الملف غير موجود: {script}")]

    manifest = load_samples_manifest(cfg)
    if not manifest.get("samples"):
        generate_samples(cfg, force=False)
        manifest = load_samples_manifest(cfg)

    samples = manifest["samples"]
    elf_meta = samples["safe_elf64_suspicious"]
    pe_meta = samples["safe_pe64_synthetic.exe"]
    empty_meta = samples["empty.bin"]
    tiny_meta = samples["tiny_3b.bin"]
    trunc_meta = samples["broken_truncated_100b.bin"]
    bad_pe_meta = samples["broken_bad_pe_lfanew.bin"]

    timeout = cfg.default_timeout_sec
    ok_elf, _, d_elf, err_elf = _run_triage_json(script, Path(elf_meta["path"]), timeout)
    ok_pe, _, d_pe, err_pe = _run_triage_json(script, Path(pe_meta["path"]), timeout)
    ok_empty, _, d_empty, err_empty = _run_triage_json(script, Path(empty_meta["path"]), timeout)
    ok_tiny, _, d_tiny, err_tiny = _run_triage_json(script, Path(tiny_meta["path"]), timeout)
    ok_trunc, _, d_trunc, err_trunc = _run_triage_json(script, Path(trunc_meta["path"]), timeout)
    ok_badpe, _, d_badpe, err_badpe = _run_triage_json(script, Path(bad_pe_meta["path"]), timeout)

    checks: list[MilestoneCheck] = []

    # م1: Hashes + file type detection + edge files (empty & <4 bytes)
    m1_errors: list[str] = []
    if not ok_elf or not d_elf:
        m1_errors.append(f"ELF: {err_elf}")
    else:
        hashes = d_elf.get("hashes", {})
        if hashes.get("sha256", "").lower() != elf_meta["hashes"]["sha256"]:
            m1_errors.append("SHA-256 غير مطابق لـ safe_elf64_suspicious")
        if hashes.get("md5", "").lower() != elf_meta["hashes"]["md5"]:
            m1_errors.append("MD5 غير مطابق لـ safe_elf64_suspicious")
        if "elf" not in str(d_elf.get("kind", "")).lower():
            m1_errors.append(f"النوع المتوقع ELF وظهر: {d_elf.get('kind')}")
    if not ok_pe or not d_pe or "pe" not in str(d_pe.get("kind", "")).lower():
        m1_errors.append(f"فشل تمييز PE ({err_pe or (d_pe.get('kind') if d_pe else 'no output')})")
    if not ok_empty or not ok_tiny:
        m1_errors.append(f"لم يعالج الملف الفارغ/القصير بأمان ({err_empty or err_tiny})")
    checks.append(
        MilestoneCheck(
            "م1",
            "البصمات وتمييز النوع وحالات الحافة",
            not m1_errors,
            "مطابق للبصمات والنوع والملف الفارغ والقصير" if not m1_errors else " | ".join(m1_errors),
        )
    )

    # م2: ELF header (entry point)
    m2_ok = False
    m2_detail = err_elf
    if ok_elf and d_elf:
        entry = _parse_int_or_hex(d_elf.get("entry"))
        expected_entry = int(elf_meta["entry"])
        if entry == expected_entry:
            m2_ok = True
            m2_detail = f"نقطة البداية ELF مطابقة ({hex(expected_entry)})"
        else:
            m2_detail = f"توقّع entry={hex(expected_entry)}، وظهر: {d_elf.get('entry')}"
    checks.append(MilestoneCheck("م2", "قراءة ترويسة ELF64", m2_ok, m2_detail))

    # م3: PE header + e_lfanew bounds check
    m3_errors: list[str] = []
    if not ok_pe or not d_pe:
        m3_errors.append(f"PE: {err_pe}")
    else:
        pe_entry = _parse_int_or_hex(d_pe.get("entry"))
        expected_pe_entry = int(pe_meta["entry"])
        if pe_entry != expected_pe_entry:
            m3_errors.append(f"توقّع PE entry={hex(expected_pe_entry)}، وظهر: {d_pe.get('entry')}")
    if not ok_badpe:
        m3_errors.append(f"فشل فحص حدود e_lfanew التالف: {err_badpe}")
    checks.append(
        MilestoneCheck(
            "م3",
            "قراءة ترويسة PE64 وفحص حدود e_lfanew",
            not m3_errors,
            "ترويسة PE مطابقة وفحص الحدود سليم" if not m3_errors else " | ".join(m3_errors),
        )
    )

    # م4: Sections + entropy + .bss
    m4_errors: list[str] = []
    if ok_elf and d_elf and isinstance(d_elf.get("sections"), list):
        sec_map = {
            str(s.get("name", "")): s
            for s in d_elf["sections"]
            if isinstance(s, dict) and s.get("name")
        }
        if ".text" not in sec_map or ".rwxpack" not in sec_map:
            m4_errors.append(f"الأقسام المتوقعة (.text و .rwxpack) غير موجودة في: {list(sec_map.keys())}")
        else:
            rwx_ent = sec_map[".rwxpack"].get("entropy")
            expected_ent = next(s["entropy"] for s in elf_meta["sections"] if s["name"] == ".rwxpack")
            if not isinstance(rwx_ent, (int, float)) or abs(float(rwx_ent) - float(expected_ent)) > 0.25:
                m4_errors.append(f"إنتروبيا .rwxpack المتوقعة ~{expected_ent:.2f}، وظهر: {rwx_ent}")
        if ".bss" in sec_map:
            bss_ent = sec_map[".bss"].get("entropy", 0.0)
            if isinstance(bss_ent, (int, float)) and float(bss_ent) > 0.01:
                m4_errors.append("القسم .bss من نوع NOBITS ولا يشغل بايتات في الملف (إنتروبيته 0)")
    else:
        m4_errors.append("لم تُرجع قائمة sections صالحة لعينة ELF")
    checks.append(
        MilestoneCheck(
            "م4",
            "جدول الأقسام وحساب الإنتروبيا ومعالجة .bss",
            not m4_errors,
            "الأقسام والإنتروبيا دقيقة" if not m4_errors else " | ".join(m4_errors),
        )
    )

    # م5: ASCII + UTF-16LE strings
    m5_errors: list[str] = []
    if ok_elf and d_elf:
        elf_strs = _extract_strings_values(d_elf)
        joined = "\n".join(elf_strs)
        if "telemetry.example.test" not in joined:
            m5_errors.append("لم يُعثر على نص ASCII (http://telemetry.example.test/ping)")
        if "cmd.exe" not in joined:
            m5_errors.append("لم يُعثر على نص UTF-16LE (cmd.exe /c whoami)")
    else:
        m5_errors.append(err_elf or "لا توجد مخرجات ELF")
    checks.append(
        MilestoneCheck(
            "م5",
            "استخراج نصوص ASCII و UTF-16LE",
            not m5_errors,
            "تم استخراج نصوص ASCII و UTF-16LE بنجاح" if not m5_errors else " | ".join(m5_errors),
        )
    )

    # م6: Heuristic notes + robustness against truncated files
    m6_errors: list[str] = []
    if ok_elf and d_elf:
        notes = d_elf.get("notes")
        if not isinstance(notes, list) or len(notes) == 0:
            m6_errors.append("لم تصدر ملاحظات (notes) لعينة تحوي RWX وإنتروبيا عالية وOverlay")
    else:
        m6_errors.append("لا توجد مخرجات صالحة لعينة ELF")
    if not ok_trunc:
        m6_errors.append(f"انكسر السكربت على الملف المقطوع (100 بايت): {err_trunc}")
    checks.append(
        MilestoneCheck(
            "م6",
            "قواعد الملاحظات والمتانة أمام الترويسات التالفة",
            not m6_errors,
            "الملاحظات تعمل والسكربت متين أمام الملفات التالفة" if not m6_errors else " | ".join(m6_errors),
        )
    )

    return checks


VERIFIERS: dict[str, tuple[str, Callable[[LabConfig, Path | None], list[MilestoneCheck]]]] = {
    "triage": ("المرحلة 1 — مشروع فرز العينات الثابت (Python)", verify_triage),
}


def list_verifiers() -> int:
    print("=== مُتحقّقات المشاريع والتحديات المتاحة (byt3lab verify) ===")
    for name, (desc, _) in VERIFIERS.items():
        print(f"  - {name:<14} {desc}")
    print("  - challenge      التحقق من الأعلام المستخرجة من المستويات الواقعية (lvl1..lvl5)")
    print("\nأمثلة:")
    print("  ./byt3lab verify triage")
    print("  ./byt3lab verify challenge lvl2 BYT3LAB{...}")
    return 0


def verify_challenge_answer(cfg: LabConfig, level: str, answer: str) -> int:
    manifest = load_samples_manifest(cfg)
    if not manifest.get("levels"):
        generate_samples(cfg, force=True)
        manifest = load_samples_manifest(cfg)

    key = level.strip().lower()
    if key.isdigit():
        key = f"lvl{key}"
    levels = manifest.get("levels", {})
    if key not in levels:
        print(f"خطأ: المستوى غير معروف '{level}'. المتاح: {', '.join(levels.keys())}", file=sys.stderr)
        return 2

    expected_hash = str(levels[key].get("answer_sha256", ""))
    got_hash = hashlib.sha256(answer.strip().encode("utf-8")).hexdigest()
    ok = bool(expected_hash and got_hash == expected_hash)

    state = load_state(cfg)
    solved = state.setdefault("challenges", {})
    if ok:
        solved[key] = True
        save_state(cfg, state)
        print(f"[PASS] أحسنت! العلم صحيح للمستوى {key} ({levels[key]['title']}).")
        return 0

    print(f"[FAIL] الإجابة غير مطابقة للمستوى {key}. راجع التلميح عبر: ./byt3lab samples brief {key}")
    return 1


def run_verifier(
    cfg: LabConfig,
    project: str,
    target_override: Path | None = None,
    as_json: bool = False,
) -> int:
    if project not in VERIFIERS:
        print(f"خطأ: لا يوجد مُتحقّق باسم '{project}'. المتاح: {', '.join(VERIFIERS.keys())}", file=sys.stderr)
        return 2

    desc, fn = VERIFIERS[project]
    results = fn(cfg, target_override)
    passed = sum(1 for r in results if r.passed)
    total = len(results)

    state = load_state(cfg)
    state.setdefault("verifications", {})[project] = {
        "passed": passed,
        "total": total,
        "all_passed": passed == total and total > 0,
    }
    save_state(cfg, state)

    if as_json:
        print(
            json.dumps(
                {
                    "project": project,
                    "description": desc,
                    "passed": passed,
                    "total": total,
                    "checks": [asdict(r) for r in results],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0 if passed == total else 1

    print(f"=== Verify: {project} ({desc}) ===")
    for r in results:
        badge = "PASS" if r.passed else "FAIL"
        print(f"  [{badge}] {r.id}: {r.title}")
        print(f"         -> {r.detail}")
    print(f"\nالنتيجة: {passed}/{total} مراحل ناجحة.")
    if passed == total and total > 0:
        print("أحسنت! حققت جميع مراحل المشروع. يمكنك ترقيته الآن كإضافة فعّالة داخل المختبر:")
        print("  ./byt3lab plugins enable stage1_triage")
        print("  ./byt3lab analyze samples/generated/safe_elf64_suspicious")
    return 0 if passed == total else 1
