"""Interactive terminal dashboard when running `byt3lab` with no subcommand."""

from __future__ import annotations

import sys
from pathlib import Path

from core import __version__
from core.config import LabConfig


def _prompt(msg: str) -> str:
    try:
        return input(msg).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return "0"


def _pause() -> None:
    try:
        input("\nاضغط Enter للعودة إلى القائمة الرئيسية...")
    except (EOFError, KeyboardInterrupt):
        print()


def run_interactive_menu(cfg: LabConfig) -> int:
    if not sys.stdin.isatty():
        print(f"byt3-lab {__version__} — استخدم ./byt3lab --help لعرض الأوامر، أو شغّله من طرفية تفاعلية لفتح القائمة.")
        return 0

    while True:
        print("\n" + "=" * 64)
        print(f"   byt3-lab v{__version__} — مختبر تحليل البرمجيات الخبيثة المحمول")
        print("=" * 64)
        print("  1) فحص البيئة والمترجمات             (doctor)")
        print("  2) عرض تقدمك من Obsidian والمختبر    (status)")
        print("  3) توليد / إعادة توليد العينات       (samples build --force)")
        print("  4) عرض قائمة العينات والمستويات      (samples list)")
        print("  5) عرض مهام المستويات الواقعية 1–5   (samples brief)")
        print("  6) تحليل ملف بالإضافات المفعّلة       (analyze)")
        print("  7) تمارين الفهم التفاعلية            (drill)")
        print("  8) التحقق من مشروع أو تحدّي          (verify)")
        print("  9) إدارة الإضافات أو إنشاء إضافة     (plugins / new-plugin)")
        print("  0) خروج")
        print("-" * 64)

        choice = _prompt("اختر رقماً [0-9] > ")
        print()

        if choice in ("0", "q", "quit", "exit"):
            print("إلى اللقاء — وتذكّر: توقّع، ثم شغّل، ثم قارن.")
            return 0

        if choice == "1":
            from core.doctor import render_doctor_report
            render_doctor_report(cfg)
            _pause()
        elif choice == "2":
            from core.vault import render_status
            render_status(cfg)
            _pause()
        elif choice == "3":
            from core.sample_factory import generate_samples
            generate_samples(cfg, force=True)
            _pause()
        elif choice == "4":
            from core.sample_factory import list_samples
            list_samples(cfg)
            _pause()
        elif choice == "5":
            from core.sample_factory import show_brief
            lvl = _prompt("أدخل رقم/اسم المستوى (مثلاً lvl2) أو اتركه فارغاً لعرض الكل > ")
            show_brief(cfg, level=lvl or None)
            _pause()
        elif choice == "6":
            from core.plugin_engine import run_analyze
            target_str = _prompt("مسار الملف (أو Enter لتحليل lvl2_config_obf_elf64 / safe_elf64_suspicious) > ")
            if not target_str:
                cand = cfg.samples_dir / "lvl2_config_obf_elf64"
                target = cand if cand.exists() else (cfg.samples_dir / "safe_elf64_suspicious")
            else:
                target = Path(target_str).expanduser()
            rep = _prompt("حفظ تقرير Obsidian؟ (أدخل مسار ملف .md أو اتركه فارغاً) > ")
            run_analyze(cfg, target, obsidian_report=Path(rep).expanduser() if rep else None)
            _pause()
        elif choice == "7":
            from core.drills import run_drill_session
            st = _prompt("المرحلة (1 أو 2 أو Enter للكل) > ")
            stage_val = int(st) if st.isdigit() else None
            run_drill_session(cfg, stage=stage_val, count=3)
            _pause()
        elif choice == "8":
            from core.verifiers import run_verifier, verify_challenge_answer
            mode = _prompt("1 = التحقق من مشروع المرحلة 1 (triage) | 2 = التحقق من حل مستوى واقعي (lvl1..lvl5) > ")
            if mode == "2":
                lvl = _prompt("اسم المستوى (lvl1 / lvl2 / lvl3 / lvl4 / lvl5) > ")
                ans = _prompt("الإجابة أو العلم الذي استخرجته > ")
                verify_challenge_answer(cfg, lvl, ans)
            else:
                run_verifier(cfg, "triage")
            _pause()
        elif choice == "9":
            from core.plugin_engine import list_plugins, scaffold_plugin
            list_plugins(cfg)
            act = _prompt("\nهل تريد إنشاء إضافة جديدة الآن؟ (y/N) > ").lower()
            if act in ("y", "yes", "نعم"):
                name = _prompt("اسم الإضافة (إنجليزي بدون مسافات) > ")
                lang = _prompt("اللغة (python/c/cpp/rust/asm/pascal) [python] > ") or "python"
                role = _prompt("النوع (analyzer/tool) [analyzer] > ") or "analyzer"
                scaffold_plugin(cfg, name=name, lang=lang, role=role)
            _pause()
        else:
            print("خيار غير معروف؛ اختر رقماً من 0 إلى 9.")
