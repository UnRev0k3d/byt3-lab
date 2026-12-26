"""Cross-platform toolchain & environment checker for byt3-lab."""

from __future__ import annotations

import json
import platform
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from core.config import LabConfig


@dataclass(frozen=True)
class ToolCheck:
    name: str
    stage: str
    required: bool
    purpose: str
    found_path: str | None


TOOLCHAIN_SPEC: tuple[tuple[str, str, bool, str], ...] = (
    ("python3", "المرحلة 1", True, "تشغيل المختبر ومشاريع Python"),
    ("gcc", "المرحلة 2-3", True, "ترجمة C وبناء عينات ELF الاختبارية"),
    ("nasm", "المرحلة 2-4", True, "تجميع x86-64 Assembly"),
    ("gdb", "المرحلة 2-5", True, "التنقيح وفحص المكدس والذاكرة"),
    ("readelf", "المرحلة 1-3", True, "مرجع مقارنة ترويسات وأقسام ELF"),
    ("objdump", "المرحلة 2-6", True, "تفكيك التعليمات ومقارنة PE/ELF"),
    ("strings", "المرحلة 1", True, "مرجع مقارنة استخراج النصوص"),
    ("strace", "المرحلة 3-5", False, "تتبع نداءات النظام على لينكس"),
    ("g++", "المرحلة 6", False, "مشاريع C++ وDisassembler"),
    ("cmake", "المرحلة 6", False, "بناء مشاريع C/C++ متعددة المنصات"),
    ("x86_64-w64-mingw32-gcc", "المرحلة 6", False, "ترجمة ملفات PE على لينكس"),
    ("rustc", "المرحلة 7", False, "مشاريع Rust"),
    ("cargo", "المرحلة 7", False, "إدارة وبناء حزم Rust"),
    ("fpc", "المرحلة 7", False, "مترجم Free Pascal"),
    ("podman", "النقل", False, "تشغيل حاوية المختبر بدون Docker daemon"),
    ("docker", "النقل", False, "تشغيل حاوية المختبر عبر Docker"),
    ("distrobox", "النقل", False, "نقل البيئة بسهولة بين توزيعات لينكس"),
    ("VBoxManage", "المرحلة 8", False, "إدارة الآلات الافتراضية لعينات Malware الحية"),
)


def _detect_linux_distro() -> str:
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return platform.system()
    data: dict[str, str] = {}
    for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"')
    return data.get("PRETTY_NAME") or data.get("NAME") or platform.system()


def check_environment(cfg: LabConfig) -> dict[str, object]:
    checks: list[ToolCheck] = []
    for binary, stage, required, purpose in TOOLCHAIN_SPEC:
        found = shutil.which(binary)
        if binary == "python3" and not found:
            found = sys.executable
        checks.append(
            ToolCheck(
                name=binary,
                stage=stage,
                required=required,
                purpose=purpose,
                found_path=found,
            )
        )

    vault_ok = bool(cfg.vault_path and cfg.vault_path.exists())
    return {
        "os": platform.system(),
        "arch": platform.machine(),
        "distro": _detect_linux_distro(),
        "python": sys.version.split()[0],
        "vault_path": str(cfg.vault_path) if cfg.vault_path else None,
        "vault_found": vault_ok,
        "checks": checks,
    }


def render_doctor_report(cfg: LabConfig, as_json: bool = False) -> int:
    info = check_environment(cfg)
    checks: list[ToolCheck] = info["checks"]  # type: ignore[assignment]
    missing_required = [c.name for c in checks if c.required and not c.found_path]
    missing_optional = [c.name for c in checks if not c.required and not c.found_path]

    if as_json:
        payload = {
            **info,
            "checks": [asdict(c) for c in checks],
            "missing_required": missing_required,
            "missing_optional": missing_optional,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if not missing_required else 1

    print("=== byt3-lab Doctor (فحص البيئة) ===")
    print(f"النظام       : {info['os']} ({info['arch']}) — {info['distro']}")
    print(f"Python       : {info['python']}")
    vault_status = "متصل" if info["vault_found"] else "غير موجود (اضبط BYT3LAB_VAULT أو byt3lab.local.json)"
    print(f"خزنة Obsidian: {info['vault_path']} [{vault_status}]")
    print()

    print(f"{'الأداة':<24} {'الحالة':<11} {'المرحلة':<14} {'الدور'}")
    print("-" * 84)
    for item in checks:
        if item.found_path:
            status = "[OK]"
        elif item.required:
            status = "[MISSING*]"
        else:
            status = "[optional]"
        print(f"{item.name:<24} {status:<11} {item.stage:<14} {item.purpose}")

    print()
    if missing_required:
        print(f"تنبيه: أدوات أساسية ناقصة: {', '.join(missing_required)}")
    else:
        print("ممتاز: جميع أدوات المراحل الأساسية (1–5) جاهزة للعمل Native على جهازك.")

    if missing_optional:
        print(f"أدوات اختيارية/لاحقة غير مثبتة حالياً: {', '.join(missing_optional)}")
        print()
        print("للتثبيت Native على أي توزيعة لينكس (معاينة أولاً):")
        print("  ./scripts/setup-native.sh --stage core --dry-run")
        print("أو لتشغيل نسخة الكونتينر الاختيارية عند الحاجة:")
        print("  ./scripts/container.sh build   (أو distrobox assemble create --file distrobox.ini)")

    print()
    print("تذكير أمني: Native والكونتينر للمراحل 1–7 فقط. المرحلة 8 تتطلب VM معزولة (VirtualBox / FLARE-VM / REMnux).")
    return 0 if not missing_required else 1
