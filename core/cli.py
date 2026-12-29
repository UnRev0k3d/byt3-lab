"""Main CLI router for byt3-lab."""

from __future__ import annotations

import argparse
from pathlib import Path

from core import __version__
from core.config import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="byt3lab",
        description="byt3-lab: مختبر عملي محمول ومنصة أدوات متعددة اللغات لتعلم تحليل البرمجيات الخبيثة.",
    )
    parser.add_argument("--version", action="version", version=f"byt3-lab {__version__}")
    parser.add_argument("--vault", default=None, help="تحديد مسار خزنة my-vault لهذا التشغيل")
    parser.add_argument("--timeout", type=int, default=None, help="مهلة تشغيل الإضافات بالثواني")

    sub = parser.add_subparsers(dest="command", required=False)

    # menu (interactive dashboard)
    sub.add_parser("menu", help="فتح القائمة التفاعلية (تُفتح تلقائياً عند تشغيل byt3lab بدون معاملات)")

    # doctor
    p_doc = sub.add_parser("doctor", help="فحص المترجمات والأدوات المثبتة على النظام")
    p_doc.add_argument("--json", action="store_true", help="إخراج النتيجة بصيغة JSON")

    # status
    p_st = sub.add_parser("status", help="عرض التقدم من خزنة Obsidian والمختبر المحلي")
    p_st.add_argument("--json", action="store_true", help="إخراج النتيجة بصيغة JSON")

    # samples
    p_smp = sub.add_parser("samples", help="توليد وإدارة عينات التدريب الآمنة والتالفة عمداً")
    smp_sub = p_smp.add_subparsers(dest="samples_action", required=True)
    p_smp_build = smp_sub.add_parser("build", help="توليد/إعادة توليد جميع عينات الاختبار الآمنة")
    p_smp_build.add_argument("--force", action="store_true", help="إعادة التوليد حتى لو كانت موجودة")
    smp_sub.add_parser("list", help="عرض العينات المولّدة وبياناتها المرجعية")
    p_smp_brief = smp_sub.add_parser("brief", help="عرض مهام وأهداف المستويات الواقعية (بدون حرق الحل)")
    p_smp_brief.add_argument("level", nargs="?", default=None, help="اسم المستوى مثل lvl1..lvl5 (اختياري)")
    smp_sub.add_parser("clean", help="حذف العينات المولّدة")

    # drill
    p_drl = sub.add_parser("drill", help="تمارين تفاعلية سريعة (توقّع ← شغّل ← قارن)")
    p_drl.add_argument("--stage", type=int, default=None, help="تصفية التمارين حسب المرحلة (مثل 1 أو 2)")
    p_drl.add_argument("--count", type=int, default=3, help="عدد الأسئلة في الجلسة (الافتراضي 3)")
    p_drl.add_argument("--list", action="store_true", help="عرض قائمة التمارين المتاحة دون تشغيل تفاعلي")

    # verify
    p_ver = sub.add_parser("verify", help="التحقق التلقائي من مشاريعك أو حلول المستويات الواقعية")
    p_ver.add_argument("project", nargs="?", default="list", help="اسم المشروع (triage) أو challenge أو list")
    p_ver.add_argument("extra", nargs="*", help="معاملات إضافية عند استخدام verify challenge <lvl> <answer>")
    p_ver.add_argument("--target", default=None, help="مسار مخصص للسكربت/الأداة المراد اختبارها")
    p_ver.add_argument("--json", action="store_true", help="إخراج نتائج التحقق بصيغة JSON")

    # case: graded analyst exercises
    p_case = sub.add_parser("case", help="قضايا تحليل بأسئلة متدرجة وتلميحات وتقرير")
    case_sub = p_case.add_subparsers(dest="case_action", required=False)
    case_sub.add_parser("list", help="عرض القضايا والدرجة")
    for action, text in (
        ("show", "عرض مهمة القضية وأسئلتها"),
        ("answer", "إجابة سؤال: case answer <id> <question> <answer>"),
        ("hint", "تلميح: case hint <id> <question>"),
        ("explain", "إظهار الحل صراحةً: case explain <id> [question]"),
        ("report", "إنشاء قالب تقرير قصير للقضية"),
    ):
        p_action = case_sub.add_parser(action, help=text)
        p_action.add_argument("case_id")
        if action in ("answer", "hint"):
            p_action.add_argument("question")
        if action == "answer":
            p_action.add_argument("answer", nargs="+")
        if action == "explain":
            p_action.add_argument("question", nargs="?", default=None)

    p_new_case = case_sub.add_parser("new", help="تقرير جديد لملف تحضره أنت (يُقرأ فقط ولا يُشغّل)")
    p_new_case.add_argument("file", help="مسار الملف، مثلاً ملف من PMA labs داخل الـ VM")
    p_check = case_sub.add_parser("check", help="ما الناقص في تقرير 'case new' (الشكل فقط)")
    p_check.add_argument("report", help="مسار تقرير Markdown")
    p_check.add_argument("--file", default=None, help="مسار الملف المحلَّل إذا نقلته من مكانه")

    # rule: detection rules
    p_rule = sub.add_parser("rule", help="اختبار قاعدة كشف على العينات والبرامج السليمة")
    rule_sub = p_rule.add_subparsers(dest="rule_action", required=True)
    p_rule_test = rule_sub.add_parser("test", help="اختبار ملف قاعدة (صيغة بسيطة أو .yar)")
    p_rule_test.add_argument("rule_file")
    p_rule_test.add_argument("--case", default=None, help="القضية التي يجب أن تكتشفها القاعدة")

    # analyze
    p_an = sub.add_parser("analyze", help="تشغيل المحللات المفعّلة (analyzer) على ملف مستهدف")
    p_an.add_argument("target", help="مسار الملف المراد تحليله (قراءة فقط)")
    p_an.add_argument("--only", action="append", default=None, help="تشغيل إضافة محددة فقط (قابل للتكرار)")
    p_an.add_argument("--json", action="store_true", help="طباعة التقرير الموحّد بصيغة JSON")
    p_an.add_argument(
        "--obsidian-report",
        default=None,
        help="حفظ تقرير Markdown مطابق لقالب 05 - قالب تحليل عينة.md",
    )

    # run (interactive/system tools)
    p_run = sub.add_parser("run", help="تشغيل أداة تفاعلية أو أداة نظام (role=tool)")
    p_run.add_argument("tool_name", help="اسم الإضافة من نوع tool")
    p_run.add_argument("tool_args", nargs=argparse.REMAINDER, help="معاملات إضافية تُمرّر للأداة")

    # plugins
    p_plg = sub.add_parser("plugins", help="إدارة الإضافات (عرض، تفعيل، تعطيل، بناء)")
    plg_sub = p_plg.add_subparsers(dest="plugins_action", required=True)
    p_plg_list = plg_sub.add_parser("list", help="عرض جميع الإضافات المكتشفة")
    p_plg_list.add_argument("--json", action="store_true", help="إخراج القائمة بصيغة JSON")
    p_plg_en = plg_sub.add_parser("enable", help="تفعيل إضافة")
    p_plg_en.add_argument("name", help="اسم الإضافة")
    p_plg_dis = plg_sub.add_parser("disable", help="تعطيل إضافة")
    p_plg_dis.add_argument("name", help="اسم الإضافة")
    p_plg_bld = plg_sub.add_parser("build", help="بناء إضافة مترجمة باستخدام أمر build في plugin.json")
    p_plg_bld.add_argument("name", help="اسم الإضافة")

    # new-plugin
    p_new = sub.add_parser("new-plugin", help="إنشاء قالب إضافة جديد لبناء أداتك الخاصة")
    p_new.add_argument("name", help="اسم الإضافة (أحرف إنجليزية وأرقام و _ أو -)")
    p_new.add_argument(
        "--lang",
        choices=("python", "c", "cpp", "rust", "asm", "pascal"),
        default="python",
        help="لغة الإضافة (الافتراضي python)",
    )
    p_new.add_argument(
        "--role",
        choices=("analyzer", "tool"),
        default="analyzer",
        help="نوع الإضافة: analyzer لتحليل الملفات، أو tool لأداة تفاعلية",
    )
    p_new.add_argument("--stage", type=int, default=0, help="رقم المرحلة المرتبطة بها (اختياري)")
    p_new.add_argument("--dir", choices=("plugins", "workspace"), default="plugins", help="مكان إنشاء الإضافة")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(vault_override=args.vault, timeout_override=args.timeout)

    if not args.command or args.command == "menu":
        from core.interactive import run_interactive_menu
        return run_interactive_menu(cfg)

    if args.command == "doctor":
        from core.doctor import render_doctor_report
        return render_doctor_report(cfg, as_json=args.json)

    if args.command == "status":
        from core.vault import render_status
        return render_status(cfg, as_json=args.json)

    if args.command == "samples":
        from core.sample_factory import clean_samples, generate_samples, list_samples, show_brief
        if args.samples_action == "build":
            return generate_samples(cfg, force=args.force)
        if args.samples_action == "list":
            return list_samples(cfg)
        if args.samples_action == "brief":
            return show_brief(cfg, level=args.level)
        return clean_samples(cfg)

    if args.command == "drill":
        from core.drills import list_drills, run_drill_session
        if args.list:
            return list_drills(cfg, stage=args.stage)
        return run_drill_session(cfg, stage=args.stage, count=args.count)

    if args.command == "verify":
        from core.verifiers import list_verifiers, run_verifier, verify_challenge_answer
        if args.project == "list":
            return list_verifiers()
        if args.project == "challenge":
            if len(args.extra) < 2:
                print("الاستخدام: ./byt3lab verify challenge <lvl1|lvl2|lvl3|lvl4|lvl5> <answer>")
                return 2
            return verify_challenge_answer(cfg, args.extra[0], " ".join(args.extra[1:]))
        target = Path(args.target).expanduser() if args.target else None
        return run_verifier(cfg, args.project, target_override=target, as_json=args.json)

    if args.command == "case":
        from core import casebook
        action = args.case_action or "list"
        if action == "new":
            from core.analyst import new_case
            return new_case(cfg, Path(args.file).expanduser())
        if action == "check":
            from core.analyst import check_case
            override = Path(args.file).expanduser() if args.file else None
            return check_case(Path(args.report).expanduser(), file_override=override)
        if action == "list":
            return casebook.list_cases(cfg)
        if action == "show":
            return casebook.show_case(cfg, args.case_id)
        if action == "answer":
            return casebook.answer_case(cfg, args.case_id, args.question, " ".join(args.answer))
        if action == "hint":
            return casebook.hint_case(cfg, args.case_id, args.question)
        if action == "explain":
            return casebook.explain_case(cfg, args.case_id, args.question)
        return casebook.report_case(cfg, args.case_id)

    if args.command == "rule":
        from core.rules import test_rule
        return test_rule(cfg, Path(args.rule_file).expanduser(), case_id=args.case)

    if args.command == "analyze":
        from core.plugin_engine import run_analyze
        report_path = Path(args.obsidian_report).expanduser() if args.obsidian_report else None
        return run_analyze(
            cfg,
            Path(args.target).expanduser(),
            only=args.only,
            as_json=args.json,
            obsidian_report=report_path,
        )

    if args.command == "run":
        from core.plugin_engine import run_tool_plugin
        extra_args = list(args.tool_args)
        if extra_args and extra_args[0] == "--":
            extra_args = extra_args[1:]
        return run_tool_plugin(cfg, args.tool_name, extra_args)

    if args.command == "plugins":
        from core.plugin_engine import build_plugin, list_plugins, set_plugin_enabled
        if args.plugins_action == "list":
            return list_plugins(cfg, as_json=args.json)
        if args.plugins_action == "enable":
            return set_plugin_enabled(cfg, args.name, True)
        if args.plugins_action == "disable":
            return set_plugin_enabled(cfg, args.name, False)
        return build_plugin(cfg, args.name)

    if args.command == "new-plugin":
        from core.plugin_engine import scaffold_plugin
        return scaffold_plugin(
            cfg,
            name=args.name,
            lang=args.lang,
            role=args.role,
            stage=args.stage,
            target_dir=args.dir,
        )

    parser.print_help()
    return 1
