"""Interactive 'Predict -> Run -> Compare' drills backed by external JSON files."""

from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass
from typing import Any

from core.config import LabConfig, load_state, save_state


@dataclass(frozen=True)
class DrillItem:
    id: str
    stage: int
    topic: str
    prompt: str
    answers: tuple[str, ...]
    explanation: str


def _normalize(text: str) -> str:
    cleaned = text.strip().lower()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def load_drills(cfg: LabConfig, stage: int | None = None) -> list[DrillItem]:
    items: list[DrillItem] = []
    if not cfg.drills_dir.exists():
        return items
    for jpath in sorted(cfg.drills_dir.glob("*.json")):
        try:
            raw: dict[str, Any] = json.loads(jpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for entry in raw.get("drills", []):
            item = DrillItem(
                id=str(entry["id"]),
                stage=int(entry.get("stage", 1)),
                topic=str(entry.get("topic", "general")),
                prompt=str(entry["prompt"]),
                answers=tuple(str(a) for a in entry.get("answers", [])),
                explanation=str(entry.get("explanation", "")),
            )
            if stage is None or item.stage == stage:
                items.append(item)
    return items


def check_answer(item: DrillItem, user_input: str) -> bool:
    norm = _normalize(user_input)
    if not norm:
        return False
    accepted = {_normalize(a) for a in item.answers}
    if norm in accepted:
        return True
    # Also accept matching numeric/hex equivalence (e.g. 0x3c == 3c)
    if norm.startswith("0x") and norm[2:] in accepted:
        return True
    if f"0x{norm}" in accepted:
        return True
    return False


def list_drills(cfg: LabConfig, stage: int | None = None) -> int:
    drills = load_drills(cfg, stage=stage)
    if not drills:
        print("لا توجد تمارين مطابقة. يمكنك إضافة ملفات JSON داخل مجلد drills/.")
        return 0
    print(f"=== التمارين المتاحة ({len(drills)}) ===")
    for d in drills:
        print(f"  [المرحلة {d.stage}] {d.id:<22} ({d.topic}) — {d.prompt}")
    return 0


def run_drill_session(cfg: LabConfig, stage: int | None = None, count: int = 3) -> int:
    drills = load_drills(cfg, stage=stage)
    if not drills:
        print("لا توجد تمارين متاحة لهذه المرحلة حالياً.")
        return 1

    chosen = random.sample(drills, k=min(max(1, count), len(drills)))
    state = load_state(cfg)
    drill_stats = state.setdefault("drills", {"attempted": 0, "correct": 0, "history": []})

    session_correct = 0
    print("=== byt3-lab Drills (توقّع أولاً قبل التشغيل) ===")
    print("اكتب q للخروج في أي وقت.\n")

    for idx, item in enumerate(chosen, start=1):
        print(f"[{idx}/{len(chosen)}] (المرحلة {item.stage} — {item.topic})")
        print(f"  {item.prompt}")
        try:
            ans = input("  توقعك > ")
        except (EOFError, KeyboardInterrupt):
            print("\nتم إنهاء الجلسة.")
            break
        if ans.strip().lower() in ("q", "quit", "exit"):
            break

        ok = check_answer(item, ans)
        drill_stats["attempted"] = int(drill_stats.get("attempted", 0)) + 1
        if ok:
            session_correct += 1
            drill_stats["correct"] = int(drill_stats.get("correct", 0)) + 1
            print("  [صحيح]")
        else:
            print(f"  [غير مطابق] الإجابة المتوقعة: {item.answers[0]}")
        print(f"  التفسير: {item.explanation}\n")

    save_state(cfg, state)
    print(f"نتيجة الجلسة: {session_correct}/{len(chosen)} | الإجمالي المحفوظ: {drill_stats['correct']}/{drill_stats['attempted']}")
    return 0
