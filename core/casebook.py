"""Case files: graded questions, hints on request, sealed explanations.

Answers are never written to the manifest as plain text: each question keeps a
salted hash (to check an answer) and a scrambled blob (to show the explanation
after solving or on explicit request). This stops accidental spoilers; it is not
protection against somebody who reads this code on purpose.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import sys
from dataclasses import dataclass
from typing import Any

from core.config import LabConfig, load_state, save_state


@dataclass
class Question:
    qid: str
    step: str
    prompt: str
    answer: str
    explain: str
    hints: tuple[str, ...] = ()
    kind: str = "text"
    gate: bool = False


@dataclass
class Case:
    cid: str
    title: str
    chapter: str
    difficulty: str
    mission: str
    tools: list[str]
    run_note: str
    files: list[str]
    questions: list[Question]


_SYNONYMS = {
    "yesno": {"yes": ("yes", "y", "نعم", "اه", "أه", "ايوه", "أيوه"), "no": ("no", "n", "لا")},
    "verdict": {
        "suspicious": ("suspicious", "malicious", "malware", "مريب", "خبيث"),
        "benign": ("benign", "normal", "clean", "عادي", "سليم"),
    },
    "action": {"delete": ("delete", "deleted", "unlink", "remove", "removed", "يحذف", "يتحذف", "حذف", "الحذف")},
    "restype": {"rcdata": ("rcdata", "rt_rcdata", "10")},
}


def normalize(kind: str, text: str) -> str:
    value = text.strip().strip("\"'`").strip()
    if kind in ("flag", "exact"):
        return value
    value = " ".join(value.lower().split())
    if kind in _SYNONYMS:
        for canonical, words in _SYNONYMS[kind].items():
            if value in words:
                return canonical
        return value
    if kind == "int":
        try:
            return str(int(value, 0))
        except ValueError:
            return value
    if kind == "hex":
        return re.sub(r"0x|\\x|[\s,:]", "", value)
    value = value.replace("[.]", ".").replace("hxxp", "http")
    if kind == "dll" and not value.endswith(".dll"):
        value += ".dll"
    return value.removesuffix("()")


def _keystream(salt: str, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"seal:{salt}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:length])


def _digest(salt: str, value: str) -> str:
    return hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()


def seal_case(case: Case) -> dict[str, Any]:
    questions = []
    for q in case.questions:
        salt = secrets.token_hex(16)
        secret = json.dumps({"answer": q.answer, "explain": q.explain}, ensure_ascii=False).encode("utf-8")
        sealed = bytes(a ^ b for a, b in zip(secret, _keystream(salt, len(secret))))
        questions.append({
            "id": q.qid, "step": q.step, "prompt": q.prompt, "kind": q.kind, "gate": q.gate,
            "hints": list(q.hints), "salt": salt, "hash": _digest(salt, normalize(q.kind, q.answer)),
            "sealed": base64.b64encode(sealed).decode("ascii"),
        })
    return {
        "id": case.cid, "title": case.title, "chapter": case.chapter, "difficulty": case.difficulty,
        "mission": case.mission, "tools": case.tools, "run_note": case.run_note, "files": case.files,
        "questions": questions,
    }


def unseal(question: dict[str, Any]) -> dict[str, str]:
    raw = base64.b64decode(question["sealed"])
    plain = bytes(a ^ b for a, b in zip(raw, _keystream(question["salt"], len(raw))))
    return json.loads(plain.decode("utf-8"))


def is_correct(question: dict[str, Any], answer: str) -> bool:
    return _digest(question["salt"], normalize(question["kind"], answer)) == question["hash"]


# ---------------------------------------------------------------- progress ---

def _progress(state: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    """Progress belongs to one build: new answers mean starting over."""
    store = state.get("cases")
    if not isinstance(store, dict) or store.get("build") != manifest.get("build_id"):
        store = {"build": manifest.get("build_id"), "progress": {}}
        state["cases"] = store
    return store["progress"]


def _entry(progress: dict[str, Any], cid: str, qid: str) -> dict[str, Any]:
    return progress.setdefault(cid, {}).setdefault(qid, {"solved": False, "revealed": False, "hints": 0})


def _done(progress: dict[str, Any], cid: str, qid: str) -> bool:
    item = progress.get(cid, {}).get(qid, {})
    return bool(item.get("solved") or item.get("revealed"))


def _locked(case: dict[str, Any], question: dict[str, Any], progress: dict[str, Any]) -> bool:
    if question["gate"]:
        return False
    return any(q["gate"] and not _done(progress, case["id"], q["id"]) for q in case["questions"])


def verdict_of(manifest: dict[str, Any], state: dict[str, Any], cid: str) -> str | None:
    """'suspicious'/'benign' only once the learner has solved or revealed it."""
    case = manifest.get("cases", {}).get(cid)
    if not case:
        return None
    progress = _progress(state, manifest)
    for q in case["questions"]:
        if q["id"] == "verdict" and _done(progress, cid, "verdict"):
            return unseal(q)["answer"]
    return None


def score(manifest: dict[str, Any], state: dict[str, Any]) -> tuple[int, int, int]:
    """(solved, solved without hints, total)."""
    progress = _progress(state, manifest)
    solved = clean = total = 0
    for cid, case in manifest.get("cases", {}).items():
        for q in case["questions"]:
            total += 1
            item = progress.get(cid, {}).get(q["id"], {})
            if item.get("solved"):
                solved += 1
                clean += not item.get("hints")
    return solved, clean, total


# ---------------------------------------------------------------- commands ---

def _load(cfg: LabConfig) -> dict[str, Any] | None:
    from core.sample_factory import load_samples_manifest

    manifest = load_samples_manifest(cfg)
    if not manifest.get("cases"):
        print("لا توجد قضايا بعد. شغّل أولاً: ./byt3lab samples build --force")
        return None
    return manifest


def _case(manifest: dict[str, Any], cid: str) -> dict[str, Any] | None:
    key = cid.strip().lower()
    if key.isdigit():
        key = f"lvl{key}"
    case = manifest["cases"].get(key)
    if case is None:
        print(f"خطأ: قضية غير معروفة '{cid}'. المتاح: {', '.join(manifest['cases'])}", file=sys.stderr)
    return case


def _question(case: dict[str, Any], qid: str) -> dict[str, Any] | None:
    for q in case["questions"]:
        if q["id"] == qid.strip().lower():
            return q
    print(f"خطأ: سؤال غير معروف '{qid}'. المتاح: {', '.join(q['id'] for q in case['questions'])}", file=sys.stderr)
    return None


def list_cases(cfg: LabConfig) -> int:
    manifest = _load(cfg)
    if manifest is None:
        return 1
    state = load_state(cfg)
    progress = _progress(state, manifest)
    print("=== القضايا (byt3lab case show <id>) ===")
    for cid, case in manifest["cases"].items():
        done = sum(1 for q in case["questions"] if progress.get(cid, {}).get(q["id"], {}).get("solved"))
        print(f"  {cid:<5} {done}/{len(case['questions'])}  {case['title']}  [{case['chapter']}]")
    solved, clean, total = score(manifest, state)
    print(f"\nالدرجة: {solved}/{total} محلولة، منها {clean} بدون تلميحات.")
    print("ترتيب مقترح: lvl1 ← u1..u5 ← lvl2..lvl5")
    return 0


def show_case(cfg: LabConfig, cid: str) -> int:
    manifest = _load(cfg)
    if manifest is None:
        return 1
    case = _case(manifest, cid)
    if case is None:
        return 2
    state = load_state(cfg)
    progress = _progress(state, manifest)
    print(f"=== [{case['id']}] {case['title']}  ({case['difficulty']}) — {case['chapter']} ===")
    print(f"المهمة : {case['mission']}")
    for name in case["files"]:
        print(f"الملف  : {cfg.samples_dir / name}")
    print(f"الأدوات: {', '.join(case['tools'])}")
    print(f"ملاحظة : {case['run_note']}")
    print("\nقبل أي سؤال: اكتب فرضيتك في التقرير (./byt3lab case report " + case["id"] + ")\n")
    hidden = 0
    for q in case["questions"]:
        if _locked(case, q, progress):
            hidden += 1
            continue
        item = progress.get(case["id"], {}).get(q["id"], {})
        mark = "✓" if item.get("solved") else ("x" if item.get("revealed") else " ")
        print(f"  [{mark}] {q['id']:<10} ({q['step']}) {q['prompt']}")
    if hidden:
        print(f"\n  {hidden} أسئلة أخرى تظهر بعد أسئلة الفرز والحكم.")
    print(f"\nالإجابة: ./byt3lab case answer {case['id']} <question> <answer>")
    print(f"تلميح  : ./byt3lab case hint {case['id']} <question>")
    print(f"الحل   : ./byt3lab case explain {case['id']} [question]   (يحرق الحل)")
    return 0


def answer_case(cfg: LabConfig, cid: str, qid: str, answer: str) -> int:
    manifest = _load(cfg)
    if manifest is None:
        return 1
    case = _case(manifest, cid)
    if case is None:
        return 2
    question = _question(case, qid)
    if question is None:
        return 2
    state = load_state(cfg)
    progress = _progress(state, manifest)
    if _locked(case, question, progress):
        print("هذا السؤال يفتح بعد أسئلة الفرز والحكم: ./byt3lab case show " + case["id"])
        return 1
    item = _entry(progress, case["id"], question["id"])
    if not is_correct(question, answer):
        save_state(cfg, state)
        print(f"[FAIL] غير مطابقة. تلميح: ./byt3lab case hint {case['id']} {question['id']}")
        return 1
    if not item["revealed"]:
        item["solved"] = True
    save_state(cfg, state)
    print("[PASS] صحيح.")
    print(f"التفسير: {unseal(question)['explain']}")
    return 0


def hint_case(cfg: LabConfig, cid: str, qid: str) -> int:
    manifest = _load(cfg)
    if manifest is None:
        return 1
    case = _case(manifest, cid)
    if case is None:
        return 2
    question = _question(case, qid)
    if question is None:
        return 2
    state = load_state(cfg)
    progress = _progress(state, manifest)
    if _locked(case, question, progress):
        print("هذا السؤال يفتح بعد أسئلة الفرز والحكم.")
        return 1
    hints = question["hints"]
    if not hints:
        print("لا يوجد تلميح لهذا السؤال.")
        return 0
    item = _entry(progress, case["id"], question["id"])
    shown = min(item["hints"] + 1, len(hints))
    item["hints"] = shown
    save_state(cfg, state)
    for number, text in enumerate(hints[:shown], start=1):
        print(f"تلميح {number}/{len(hints)}: {text}")
    return 0


def explain_case(cfg: LabConfig, cid: str, qid: str | None = None) -> int:
    manifest = _load(cfg)
    if manifest is None:
        return 1
    case = _case(manifest, cid)
    if case is None:
        return 2
    if qid:
        question = _question(case, qid)
        if question is None:
            return 2
        selected = [question]
    else:
        selected = case["questions"]
    state = load_state(cfg)
    progress = _progress(state, manifest)
    for q in selected:
        secret = unseal(q)
        item = _entry(progress, case["id"], q["id"])
        if not item["solved"]:
            item["revealed"] = True
        print(f"[{q['id']}] {q['prompt']}")
        print(f"  الإجابة: {secret['answer']}")
        print(f"  التفسير: {secret['explain']}")
    save_state(cfg, state)
    return 0


def report_case(cfg: LabConfig, cid: str) -> int:
    """Create a short report template; never overwrites the learner's text."""
    manifest = _load(cfg)
    if manifest is None:
        return 1
    case = _case(manifest, cid)
    if case is None:
        return 2
    path = cfg.reports_dir / f"{case['id']}_report.md"
    if path.exists():
        print(f"التقرير موجود ولن يُستبدل: {path}")
        return 0
    rows = []
    for name in case["files"]:
        meta = manifest["samples"].get(name, {})
        rows.append(f"| {name} | {meta.get('size', '-')} | {meta.get('hashes', {}).get('sha256', '-')} |")
    text = f"""# تقرير {case['id']}: {case['title']}

## 1. Triage
| الملف | الحجم | SHA-256 |
|---|---|---|
{chr(10).join(rows)}

النوع، imports ونصوص لافتة:

## 2. الفرضية (اكتبها قبل التشغيل)
أتوقع أنها ... والدليل الذي يؤكدها أو ينفيها ...

## 3. Static

## 4. Dynamic (الأداة، ماذا رأيت، الدليل)

## 5. المؤشرات
- host-based:
- network-based:

## 6. قاعدة الكشف ونتيجة `rule test`

## 7. الخلاصة (الحكم، الثقة، ما لم أفهمه)
"""
    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"تم إنشاء قالب التقرير: {path}")
    return 0
