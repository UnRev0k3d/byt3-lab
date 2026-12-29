"""Levels 1-5: reverse-engineering exercises built from samples/src with random answers.

All binaries are harmless: no network, no persistence, no user data. Level 4 only
transforms dummy files inside a temp folder it creates itself (--cleanup removes it).
Flags, keys and constants are generated per build, so nothing in this repository
contains a solution.
"""

from __future__ import annotations

import secrets
import shutil
from typing import Any

from core.buildkit import c_array, compile_sample, number, token, word
from core.casebook import Case, Question

Artifact = tuple[str, bytes, dict[str, Any]]


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _ror13_hash(text: str) -> int:
    h = 0
    for b in text.encode("ascii"):
        h = (((h >> 13) | (h << 19)) + b) & 0xFFFFFFFF
    return h


def _flag(level: str) -> str:
    return f"BYT3LAB{{{level}_{token(4)}}}"


def _fnv1a(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def _random_key() -> bytes:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#@%"
    return "".join(secrets.choice(alphabet) for _ in range(13)).encode("ascii")


def _key_init(key: bytes) -> str:
    """Macro that builds a stack string one byte at a time."""
    body = " ".join(f"key[{i}] = 0x{b:02x};" for i, b in enumerate(key))
    return f"#define PARAM_KEYLEN {len(key)}\n#define PARAM_KEY_INIT {body}\n"


FLAG_Q_HINT = "العلم بالصيغة BYT3LAB{...}."


def _lvl1() -> tuple[str, list[Question]]:
    flag = _flag("lvl1")
    key = bytes(number(1, 255) for _ in range(4))
    enc = bytes(b ^ key[i % 4] for i, b in enumerate(flag.encode("ascii")))
    params = c_array("k_blob", enc) + "".join(f"#define PARAM_K{i} 0x{b:02x}\n" for i, b in enumerate(key))
    checksum = 0x1337C0DE
    for b in flag.encode("ascii"):
        checksum = ((checksum * 33) ^ b) & 0xFFFFFFFF
    questions = [
        Question("visible", "triage", "هل العلم ظاهر في مخرجات strings؟ (yes/no)", "no", kind="yesno",
                 hints=("جرّب strings -a و strings -el.",),
                 explain="لا يظهر لأنه مخزّن بعد XOR. غياب النصوص لا يعني غياب المعلومة."),
        Question("key", "static", "ما مفتاح XOR (4 بايتات بترتيب تطبيقها)؟ مثال للصيغة: 11223344", key.hex(),
                 kind="hex",
                 hints=("ابحث عن حلقة فيها xor و and مع 3.",
                        "المترجم قد يكتب البايتات الأربعة كـ immediate واحد 32-bit؛ انتبه إلى little-endian."),
                 explain=f"المفتاح {key.hex()} يُطبّق دورياً (i & 3). في disassembly يظهر كقيمة "
                         f"0x{key[::-1].hex()} لأن x86 little-endian."),
        Question("checksum", "dynamic", "شغّل العينة مع --verify-sum: ما قيمة checksum؟", str(checksum), kind="int",
                 hints=("انسخ نسخة ELF لمجلد مؤقت ثم chmod +x.",
                        "بدون تشغيل: أعد تنفيذ دالة checksum بـ Python على النص المفكوك."),
                 explain=f"checksum = 0x{checksum:08x}. مطابقته لحسابك تؤكد أن فك التشفير صحيح."),
        Question("flag", "static", "فك المصفوفة المشفرة: ما العلم؟", flag, kind="flag",
                 hints=(FLAG_Q_HINT, "اقرأ البايتات من .rodata/.rdata ثم طبّق المفتاح بـ Python."),
                 explain=f"العلم: {flag} (XOR متكرر بالمفتاح {key.hex()})."),
    ]
    return params, questions


def _lvl2() -> tuple[str, list[Question]]:
    flag = _flag("lvl2")
    key = _random_key()
    host = f"{word()}-{token(2)}.invalid"
    port = number(2000, 60000)
    sleep = number(20, 300)
    path = f"/{word()}/{word()}{number(10, 99)}.php"
    config = f"host={host};port={port};campaign={flag};sleep={sleep}".encode("ascii")

    std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    shift = number(5, 60)
    alpha = std[shift:] + std[:shift]
    raw = path.encode("ascii")
    out: list[str] = []
    for i in range(0, len(raw), 3):
        chunk = raw[i:i + 3]
        value = int.from_bytes(chunk.ljust(3, b"\x00"), "big")
        quad = [alpha[(value >> s) & 0x3F] for s in (18, 12, 6, 0)]
        for p in range(3 - len(chunk)):
            quad[3 - p] = "="
        out.extend(quad)
    params = (
        c_array("enc_cfg", _rc4(key, config))
        + f'static const char custom_alpha[] = "{alpha}";\n'
        + f'static const char enc_path[] = "{"".join(out)}";\n'
        + _key_init(key)
    )
    break_hint = "في gdb: ضع breakpoint بعد دالة RC4 واقرأ الـ buffer قبل أن يُمسح."
    questions = [
        Question("key", "static", "ما مفتاح RC4 (نص)؟", key.decode(), kind="exact",
                 hints=("المفتاح لا يظهر في strings: ابحث عن سلسلة mov byte إلى المكدس.", break_hint),
                 explain=f"المفتاح {key.decode()} مبني كـ stack string بايتاً بايتاً."),
        Question("host", "indicators", "ما اسم host في الإعدادات المفكوكة؟", host,
                 hints=("عرّفت RC4 من حلقة 256 مرتين؛ الآن فك enc_cfg بـ Python.", break_hint),
                 explain=f"host = {host} (نطاق .invalid لا يعمل على الإنترنت)."),
        Question("port", "indicators", "ما رقم port؟", str(port), kind="int",
                 hints=("نفس نص الإعدادات المفكوك.",), explain=f"port = {port}."),
        Question("sleep", "static", "ما قيمة sleep؟", str(sleep), kind="int",
                 hints=("نفس نص الإعدادات المفكوك.",), explain=f"sleep = {sleep}."),
        Question("path", "indicators", "يوجد نص ثانٍ مشفر بـ Base64 غير قياسي. ما المسار بعد فكه؟", path,
                 hints=("ابحث في strings عن أبجدية من 64 حرف غير مرتبة كالمعتاد.",
                        "استخدم str.maketrans لتحويل الأبجدية إلى القياسية ثم base64.b64decode."),
                 explain=f"المسار {path}. الأبجدية القياسية مُدارة بمقدار {shift}."),
        Question("flag", "static", "ما قيمة campaign (العلم)؟", flag, kind="flag",
                 hints=(FLAG_Q_HINT, break_hint),
                 explain=f"campaign = {flag}."),
    ]
    return params, questions


# Argument-less, read-only exports that are safe to resolve and call.
_WIN_APIS = (
    "GetTickCount", "GetCurrentProcessId", "GetCurrentThreadId", "GetACP", "GetOEMCP", "GetProcessHeap",
    "GetLogicalDrives", "GetVersion", "GetConsoleCP", "GetUserDefaultLangID", "GetSystemDefaultLangID",
    "GetCurrentProcessorNumber",
)
_LIBC_APIS = (
    "getpid", "getppid", "getuid", "getgid", "geteuid", "getegid", "getpgrp", "getpagesize", "sched_yield",
    "clock", "get_nprocs", "gnu_get_libc_version",
)


def _lvl3(windows: bool, shared: dict[str, Any]) -> str:
    pool = _WIN_APIS if windows else _LIBC_APIS
    chosen = secrets.SystemRandom().sample(pool, 3)
    shared["pe_apis" if windows else "elf_apis"] = chosen
    xor, add, rot = shared["ops"]
    expected = bytearray()
    for i, b in enumerate(shared["flag"].encode("ascii")):
        v = b ^ xor
        v = (v + add + (i & 7)) & 0xFF
        v = ((v << rot) | (v >> (8 - rot))) & 0xFF
        expected.append(v)
    return (
        c_array("expected_vec", bytes(expected))
        + "".join(f"#define PARAM_H{i} 0x{_ror13_hash(name):08x}u\n" for i, name in enumerate(chosen))
        + f"#define PARAM_XOR 0x{xor:02x}u\n#define PARAM_ADD 0x{add:02x}u\n#define PARAM_ROT {rot}\n"
        + "".join(f"#define PARAM_S{i} 0x{s:x}u\n" for i, s in enumerate(shared["states"]))
    )


def _lvl3_shared() -> dict[str, Any]:
    return {
        "flag": _flag("lvl3"),
        "ops": (number(1, 255), number(1, 200), number(1, 7)),
        "states": secrets.SystemRandom().sample(range(0x10, 0xF0), 4),
    }


def _lvl3_questions(shared: dict[str, Any]) -> list[Question]:
    xor, add, rot = shared["ops"]
    how = ("احسب ROR13 لكل أسماء exports في المكتبة وقارن بالثوابت الثلاثة.",
           "على Linux: nm -D للـ libc. على Windows: اقرأ export table لـ kernel32.dll (أو x64dbg: breakpoint على call).")
    questions: list[Question] = []
    for platform_key, label, lib in (("pe_apis", "PE64", "kernel32.dll"), ("elf_apis", "ELF64", "libc.so.6")):
        apis = shared.get(platform_key)
        if not apis:
            continue
        prefix = platform_key.split("_")[0]
        for idx, ordinal in ((0, "الأول"), (2, "الثالث")):
            questions.append(Question(
                f"{prefix}_api{idx + 1}", "static",
                f"نسخة {label}: الـ hash {ordinal} في المصفوفة يقابل أي export من {lib}؟", apis[idx],
                kind="text", hints=how,
                explain=f"الترتيب في {label}: {', '.join(apis)}. لا تظهر الأسماء في strings لأن العينة "
                        "تقارن hash لكل اسم في export table.",
            ))
    questions.append(Question(
        "xor", "static", "ما ثابت XOR في أول تحويل للـ token؟ (مثال 0x1f)", str(xor), kind="int",
        hints=("تتبّع متغير الحالة (state) لمعرفة ترتيب التنفيذ لا ترتيب الكود.",),
        explain=f"XOR 0x{xor:02x} ثم ADD 0x{add:02x}+(i&7) ثم ROL {rot}. الترتيب يأتي من قيم state."))
    questions.append(Question(
        "flag", "static", "ما الـ token الذي يطبع ACCESS GRANTED؟", shared["flag"], kind="flag",
        hints=(FLAG_Q_HINT, "اعكس التحويلات بترتيب معكوس: ROR ثم طرح ثم XOR."),
        explain=f"الـ token: {shared['flag']} (ROR {rot}، طرح 0x{add:02x}+(i&7)، XOR 0x{xor:02x})."))
    return questions


def _lvl4() -> tuple[str, list[Question]]:
    flag = _flag("lvl4")
    salt = secrets.token_bytes(16)
    mask = number(1, 255)
    plain = f"PROJECT: TRAINING VAULT\nSECRET_RECOVERY_FLAG={flag}\nSTATUS: ARCHIVED\n".encode("ascii")
    params = (
        c_array("k_master_salt", salt)
        + c_array("k_vault3_masked", bytes(b ^ mask for b in plain))
        + f"#define PARAM_MASK 0x{mask:02x}u\n"
    )
    questions = [
        Question("original", "dynamic", "ماذا يحدث لملف doc_01.txt بعد تشفيره؟", "delete", kind="action",
                 hints=("انسخ العينة لمجلد مؤقت ثم chmod +x، وبعدها: strace -f -e trace=openat,unlink,unlinkat,rename,write ./lvl4_vault_sim_elf64 --simulate",),
                 explain="يُحذف (unlink) بعد كتابة doc_01.b3tx. هذا نمط ransomware: اقرأ، شفّر، احذف."),
        Question("header", "static", "كم حجم الترويسة (header) بالبايت قبل أول بايت مشفر؟", "20", kind="int",
                 hints=("قارن حجم ملف مشفر بحجم أصله، أو انظر من أين تبدأ دالة RC4 في الكتابة.",),
                 explain="20 بايتاً: magic (4) + version (2) + flags (2) + nonce (8) + الحجم الأصلي (4)."),
        Question("nonce", "static", "عند أي offset يبدأ الـ nonce داخل الملف؟", "8", kind="int",
                 hints=("قارن ملفين مشفرين بـ xxd ثم شغّل مرة أخرى وانظر ما تغيّر.",),
                 explain="offset 8 وطوله 8 بايتات، ثم الحجم الأصلي عند 16 والبيانات عند 20."),
        Question("salt", "static", "ما أول 4 بايتات من master salt؟ (hex)", salt[:4].hex(), kind="hex",
                 hints=("دالة اشتقاق المفتاح تعمل xor بين 16 بايتاً ثابتة والـ nonce.",),
                 explain=f"salt = {salt.hex()}؛ المفتاح: ((salt[i] ^ nonce[i&7]) + i*17) & 0xFF."),
        Question("flag", "static", "اكتب decryptor لملف vault_03.b3tx: ما العلم داخله؟", flag, kind="flag",
                 hints=(FLAG_Q_HINT, "تحتاج: nonce من الملف + salt من العينة + RC4."),
                 explain=f"العلم: {flag}. لم يُكتب هذا الملف كنص واضح أبداً، فلا يكفي strace."),
    ]
    return params, questions


def _lvl5() -> tuple[str, list[Question]]:
    flag = _flag("lvl5")
    key = _random_key()
    params = c_array("k_packed_payload", _rc4(key, flag.encode("ascii"))) + _key_init(key)
    digest = _fnv1a(flag.encode("ascii"))
    bypass = "في gdb: اقلب نتيجة فحص المنقّح (مثلاً set $al=0 بعد الدالة) ثم أوقف بعد RC4."
    questions = [
        Question("linux", "static", "نسخة ELF: أي حقل في /proc/self/status تفحصه العينة؟", "TracerPid",
                 hints=("strings تكفي للبداية.",), explain="TracerPid غير صفر يعني أن عملية تتتبّعها (gdb أو strace)."),
        Question("windows", "triage", "نسخة PE64: أي WinAPI تكشف المنقّح؟", "IsDebuggerPresent",
                 hints=("objdump -p وابحث في imports من KERNEL32.",),
                 explain="IsDebuggerPresent تقرأ BeingDebugged من PEB."),
        Question("traced", "dynamic", "شغّل نسخة ELF تحت strace: أي label يظهر بين القوسين؟", "decoy",
                 hints=("انسخ العينة لمجلد مؤقت ثم chmod +x، وبعدها: strace ./lvl5_antidebug_vtable_elf64",),
                 explain="strace يستخدم ptrace فيصير TracerPid غير صفر، فتسلك العينة مسار الخداع: "
                         "ما تراه في الأداة ليس دائماً السلوك الحقيقي."),
        Question("sum", "dynamic", "ما قيمة sum التي يطبعها المسار الحقيقي؟", str(digest), kind="int",
                 hints=("شغّلها بدون أي أداة تتبع.",), explain=f"sum = 0x{digest:08x} (FNV-1a للحمولة المفكوكة)."),
        Question("key", "static", "ما مفتاح RC4 للحمولة؟", key.decode(), kind="exact",
                 hints=("اتبع الدالة الافتراضية الصحيحة في vtable وابحث عن mov byte إلى المكدس.", bypass),
                 explain=f"المفتاح {key.decode()} (stack string داخل الدالة الافتراضية لكلاس payload)."),
        Question("flag", "static", "ما نص الحمولة المفكوكة (العلم)؟", flag, kind="flag",
                 hints=(FLAG_Q_HINT, bypass),
                 explain=f"العلم: {flag}. البرنامج لا يطبعه أبداً؛ يُستخرج من الذاكرة أو بفك ثابت."),
    ]
    return params, questions


# level -> (stem, source, title, chapter, difficulty, techniques, tools, mission, runnable_note)
_LEVELS: dict[str, tuple[Any, ...]] = {
    "lvl1": ("lvl1_triage", "lvl1.c", "المستوى 1: فرز ثابت و XOR بسيط", "PMA Ch1, Ch6", "مبتدئ+",
             ("ملف مجرّد محسّن (-O2 -s)", "XOR بمفتاح 4 بايتات", "استيرادات PE64 الحقيقية"),
             ("file", "strings", "objdump -d -M intel", "objdump -p"),
             "اعثر على البيانات المشفرة ومفتاحها وفك العلم.",
             "الإجابات كلها ممكنة ثابتاً؛ التشغيل للتأكيد فقط."),
    "lvl2": ("lvl2_config_obf", "lvl2.c", "المستوى 2: إعدادات مشفرة", "PMA Ch13", "متوسط",
             ("Stack Strings", "RC4", "Base64 بأبجدية غير قياسية"),
             ("strings", "objdump", "gdb", "Ghidra / Binary Ninja", "Python"),
             "استخرج إعدادات الاتصال الوهمية من العينة.",
             "البرنامج يطبع digest فقط ولا يطبع الإعدادات."),
    "lvl3": ("lvl3_dispatch", "lvl3.c", "المستوى 3: API Hashing و Control-Flow Flattening", "PMA Ch7, Ch19",
             "متوسط-متقدم",
             ("ROR13 على أسماء export table حقيقية", "Control-Flow Flattening", "حل قيود على token"),
             ("Ghidra / Binary Ninja", "gdb / x64dbg", "Python"),
             "حدد الدوال التي تحلّها العينة من hashes، ثم استخرج الـ token المقبول.",
             "PE64 يحلّ من kernel32.dll و ELF64 من libc.so.6 بدوال مختلفة."),
    "lvl4": ("lvl4_vault_sim", "lvl4.c", "المستوى 4: سلوك تشفير ملفات و Decryptor", "PMA Ch3, Ch13", "متقدم",
             ("strace / Process Monitor", "صيغة ملف مخصصة", "اشتقاق مفتاح + RC4"),
             ("strace -f", "xxd", "Ghidra / Binary Ninja", "Python"),
             "شغّلها مع --simulate (ملفات وهمية في مجلد مؤقت جديد)، ثم اكتب decryptor.",
             "تنظيف ما أنشأته: --cleanup"),
    "lvl5": ("lvl5_antidebug_vtable", "lvl5.cpp", "المستوى 5: Anti-Debugging و C++ vtable", "PMA Ch16, Ch20",
             "متقدم+",
             ("كشف المنقّح على Linux و Windows", "استدعاءات virtual عبر vtable", "مسار خداعي"),
             ("Ghidra / Binary Ninja", "gdb", "strace", "objdump"),
             "فرّق بين مسار الخداع والمسار الحقيقي واستخرج الحمولة.",
             "لا يوجد خيار يطبع الحل؛ التشغيل العادي يعطيك sum فقط."),
}


def build_realistic_suite() -> tuple[list[Artifact], dict[str, dict[str, Any]], list[Case]]:
    """Compile levels 1-5 (ELF64 + PE64) with whatever compilers are available."""
    artifacts: list[Artifact] = []
    briefs: dict[str, dict[str, Any]] = {}
    cases: list[Case] = []

    for level, spec in _LEVELS.items():
        stem, source, title, chapter, difficulty, techniques, tools, mission, note = spec
        is_cpp = source.endswith(".cpp")
        shared = _lvl3_shared() if level == "lvl3" else {}
        params, questions = "", []
        if level != "lvl3":
            params, questions = {"lvl1": _lvl1, "lvl2": _lvl2, "lvl4": _lvl4, "lvl5": _lvl5}[level]()

        files: list[str] = []
        targets = (
            (False, shutil.which("g++" if is_cpp else "gcc"), f"{stem}_elf64", "ELF64"),
            (True, shutil.which("x86_64-w64-mingw32-" + ("g++" if is_cpp else "gcc")), f"{stem}_pe64.exe", "PE64"),
        )
        for windows, compiler, filename, kind in targets:
            if not compiler:
                continue
            build_params = _lvl3(windows, shared) if level == "lvl3" else params
            libs = ("-ldl",) if level == "lvl3" and not windows else ()
            blob = compile_sample(compiler, source, build_params, libs=libs)
            if not blob:
                continue
            files.append(filename)
            artifacts.append((filename, blob, {
                "kind": kind, "level": level, "source": f"{source} (-O2 -s)", "description": title,
                "corrupted": False, "program": True, "case": level,
            }))
        if level == "lvl3":
            questions = _lvl3_questions(shared)
        if level == "lvl5":
            # Platform questions only make sense when that binary exists.
            elf = any(not f.endswith(".exe") for f in files)
            pe = any(f.endswith(".exe") for f in files)
            questions = [q for q in questions
                         if (elf or q.qid not in ("linux", "traced")) and (pe or q.qid != "windows")]

        briefs[level] = {
            "level": level, "title": title, "difficulty": difficulty, "techniques": list(techniques),
            "tools": list(tools), "mission": mission, "answer_hint": f"أسئلة متدرجة: ./byt3lab case show {level}",
            "runnable_note": note, "files": files,
        }
        if files:
            cases.append(Case(level, title, chapter, difficulty, mission, list(tools), note, files, questions))

    return artifacts, briefs, cases
