"""Read-only progress reader for the Obsidian my-vault vault."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from core.config import LabConfig, load_state

LANG_ORDER = ("python", "c", "asm", "cpp", "rust", "pascal", "javascript")


@dataclass(frozen=True)
class NoteMeta:
    path: Path
    title: str
    lang: str
    note_type: str
    status: str
    order: int


def _parse_frontmatter(path: Path) -> dict[str, str]:
    try:
        with path.open("rb") as fh:
            text = fh.read(4096).decode("utf-8", errors="ignore")
    except OSError:
        return {}
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    meta: dict[str, str] = {}
    for line in lines[1:40]:
        if line.strip() == "---":
            break
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta


def scan_vault(vault_path: Path) -> list[NoteMeta]:
    notes: list[NoteMeta] = []
    if not vault_path.exists():
        return notes
    for md in sorted(vault_path.rglob("*.md")):
        fm = _parse_frontmatter(md)
        if "lang" not in fm or "status" not in fm:
            continue
        try:
            order = int(fm.get("order", "999"))
        except ValueError:
            order = 999
        notes.append(
            NoteMeta(
                path=md,
                title=fm.get("title", md.stem),
                lang=fm["lang"].lower(),
                note_type=fm.get("type", "lesson"),
                status=fm["status"],
                order=order,
            )
        )
    return notes


def render_status(cfg: LabConfig, as_json: bool = False) -> int:
    state = load_state(cfg)
    vault_connected = bool(cfg.vault_path and cfg.vault_path.exists())
    notes = scan_vault(cfg.vault_path) if vault_connected and cfg.vault_path else []

    by_lang: dict[str, list[NoteMeta]] = defaultdict(list)
    for note in notes:
        by_lang[note.lang].append(note)

    lang_summary: dict[str, dict[str, int]] = {}
    for lang in sorted(by_lang.keys(), key=lambda x: LANG_ORDER.index(x) if x in LANG_ORDER else 99):
        items = by_lang[lang]
        c_done = sum(1 for n in items if n.status == "منجز")
        c_act = sum(1 for n in items if n.status == "قيد التعلم")
        lang_summary[lang] = {
            "done": c_done,
            "in_progress": c_act,
            "not_started": len(items) - c_done - c_act,
            "total": len(items),
        }

    if as_json:
        payload = {
            "vault_path": str(cfg.vault_path) if cfg.vault_path else None,
            "vault_connected": vault_connected,
            "vault_total": len(notes),
            "vault_done": sum(1 for n in notes if n.status == "منجز"),
            "by_lang": lang_summary,
            "local_state": state,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print("=== byt3-lab Status (تقدمك الحالي) ===")
    if vault_connected:
        done = sum(1 for n in notes if n.status == "منجز")
        active = [n for n in notes if n.status == "قيد التعلم"]
        print(f"الخزنة : {cfg.vault_path}")
        print(f"الإنجاز: {done} / {len(notes)} ملاحظة منجزة | {len(active)} قيد التعلم")
        print()
        print(f"{'اللغة':<12} {'منجز':<8} {'قيد التعلم':<12} {'لم يبدأ':<10} {'المجموع'}")
        print("-" * 56)
        for lang, counts in lang_summary.items():
            print(
                f"{lang:<12} {counts['done']:<8} {counts['in_progress']:<12} "
                f"{counts['not_started']:<10} {counts['total']}"
            )
        if active:
            print("\nقيد التعلم حالياً في Obsidian:")
            for n in active[:6]:
                print(f"  - [{n.lang}] {n.title}")
    else:
        print("ملاحظة: خزنة Obsidian غير متصلة على هذا الجهاز (يمكن ضبط BYT3LAB_VAULT أو byt3lab.local.json).")

    drills = state.get("drills", {})
    verifs = state.get("verifications", {})
    print("\n--- حالة المختبر المحلي ---")
    print(f"تمارين الفهم (drills): {drills.get('correct', 0)}/{drills.get('attempted', 0)} صحيحة")
    from core.casebook import score
    from core.sample_factory import load_samples_manifest

    manifest = load_samples_manifest(cfg)
    if manifest.get("cases"):
        solved, clean, total = score(manifest, state)
        print(f"قضايا التحليل (case)  : {solved}/{total} محلولة، {clean} بدون تلميحات")
    if verifs:
        for proj, info in verifs.items():
            print(f"التحقق [{proj}]: {info.get('passed', 0)}/{info.get('total', 0)} مراحل ناجحة")
    else:
        print("التحقق من المشاريع   : لم يُختبر أي مشروع بعد.")

    print("\nالخطوة المقترحة الآن (المرحلة 1):")
    print("  1) جهّز عينات التدريب الآمنة: ./byt3lab samples build")
    print("  2) جرّب تمريناً سريعاً       : ./byt3lab drill --stage 1")
    print("  3) ابدأ في workspace/stage1_triage/triage.py ثم تحقق بـ: ./byt3lab verify triage")
    return 0
