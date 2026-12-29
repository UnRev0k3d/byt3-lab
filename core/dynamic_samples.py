"""PE64 "unknown samples" for the full analyst workflow, plus a clean reference.

Which behaviour ends up as unknown_1 ... unknown_5 is shuffled on every build,
and every name/key/indicator is random. Some are suspicious simulators, some are
ordinary programs. All of them are harmless (see samples/src).
"""

from __future__ import annotations

import hashlib
import secrets
import shutil
from dataclasses import dataclass
from typing import Any

from core.buildkit import Strings, c_array, c_string, compile_sample, number, token, word
from core.casebook import Case, Question

Artifact = tuple[str, bytes, dict[str, Any]]


@dataclass
class Built:
    binary: bytes
    questions: list[Question]
    facts: dict[str, Any]


def _gate(malicious: bool, network: bool, registry: bool, child: bool, why: str) -> list[Question]:
    yn = lambda v: "yes" if v else "no"  # noqa: E731
    return [
        Question("net", "triage", "هل للعينة قدرة على الاتصال بالشبكة؟ (yes/no)", yn(network), kind="yesno",
                 gate=True, hints=("objdump -p: اقرأ أسماء الـ DLLs المستوردة وابحث عن المسؤولة عن الشبكة.",),
                 explain="الاستيرادات أول دليل على القدرات: WS2_32 تعني sockets."),
        Question("reg", "triage", "هل تكتب العينة في الـ registry؟ (yes/no)", yn(registry), kind="yesno",
                 gate=True, hints=("ابحث عن RegCreateKeyEx / RegSetValueEx في imports.",
                                   "أو راقب بـ Regshot قبل وبعد التشغيل."),
                 explain="استيرادات ADVAPI32 الخاصة بـ Reg* هي المؤشر."),
        Question("child", "triage", "هل تنشئ العينة برنامجاً تنفيذياً آخر وتشغّله؟ (yes/no)", yn(child),
                 kind="yesno", gate=True,
                 hints=("CreateProcess + Resource داخل الملف؟",
                        "انتبه: كود runtime يستورد أشياء كثيرة؛ ابحث عن CreateProcessA تحديداً."),
                 explain="CreateProcess مع FindResource/LoadResource نمط dropper."),
        Question("verdict", "verdict", "حكمك: سلوك مريب (suspicious) أم برنامج عادي (benign)؟",
                 "suspicious" if malicious else "benign", kind="verdict", gate=True,
                 hints=("لا تحكم من import واحد: انظر ماذا يُرسَل أو يُحفَظ، وهل يُخفى.",),
                 explain=why),
    ]


def _guard_note() -> str:
    return "فحص 10.10.10.x في بداية العينة هو قفل أمان المعمل، وليس من سلوكها."


def _build_beacon(cc: str, windows: bool) -> Built | None:
    host = f"{word()}-{token(2)}.test"
    uri = f"/{word()}/{word()}{number(10, 99)}.php"
    agent = f"{word().title()}Agent/{number(1, 9)}.{number(0, 9)}"
    bot = token(4)
    body_key = number(1, 255)
    interval = number(3, 7)
    strings = Strings()
    for name, value in (
        ("S_HOST", host), ("S_URI", uri), ("S_UA", agent), ("S_ID", bot), ("S_FMT", "id=%s&seq=%d&task=poll"),
        ("S_HEAD", "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/octet-stream\r\n"
                   "Content-Length: %u\r\nConnection: close\r\n\r\n%s"),
    ):
        strings.add(name, value)
    params = strings.header + f"#define PARAM_BODYKEY 0x{body_key:02x}\n#define PARAM_INTERVAL_MS {interval * 1000}u\n"
    blob = compile_sample(cc, "beacon.c", params, libs=("-lws2_32", "-liphlpapi") if windows else ())
    if not blob:
        return None
    static = "فك النصوص: ابحث عن دالة XOR بمفتاح متغير (المفتاح + i*7) وطبّقها على المصفوفات."
    dynamic = "Wireshark على REMnux مع INetSim: راقب DNS ثم HTTP. " + _guard_note()
    questions = _gate(True, True, False, False,
                      "مريب: نصوصه مشوّشة عمداً، يرسل معرّفاً داخل جسم مشفر، ويكرر الاتصال على فترات (beaconing).")
    questions += [
        Question("dll", "static", "أي DLL مسؤولة عن الـ sockets؟", "ws2_32.dll", kind="dll",
                 hints=("objdump -p",), explain="WS2_32.dll (PMA Ch7)."),
        Question("host", "indicators", "network indicator: ما اسم الـ host؟", host,
                 hints=(dynamic, static), explain=f"{host} (يظهر في DNS query وفي Host header)."),
        Question("uri", "indicators", "network indicator: ما مسار الـ URI؟", uri, kind="exact",
                 hints=(dynamic, static), explain=f"{uri}"),
        Question("ua", "indicators", "network indicator: ما قيمة User-Agent كاملة؟", agent,
                 hints=(dynamic, static), explain=f"{agent}: User-Agent غير معتاد مؤشر ممتاز (PMA Ch14)."),
        Question("count", "dynamic", "كم طلب HTTP يرسل في التشغيل الواحد؟", "3", kind="int",
                 hints=("اعرف حدود الـ loop من disassembly أو عدّها في Wireshark.",), explain="3 طلبات."),
        Question("interval", "dynamic", "كم ثانية بين كل طلب والتالي؟", str(interval), kind="int",
                 hints=("قارن توقيتات الحزم في Wireshark، أو ابحث عن Sleep.",),
                 explain=f"{interval} ثوانٍ: الانتظام الزمني مؤشر beaconing."),
        Question("bodykey", "static", "جسم الطلب مشفر ثم Base64. ما مفتاح XOR للجسم؟ (مثال 0x1f)", str(body_key),
                 kind="int", hints=("فك Base64 أولاً ثم جرّب known-plaintext: النص يبدأ بـ id=",
                                    "أو ابحث في الكود عن xor بثابت قبل دالة Base64."),
                 explain=f"0x{body_key:02x} (PMA Ch13)."),
        Question("botid", "indicators", "فك الجسم: ما قيمة id التي ترسلها؟", bot,
                 hints=("Base64 ثم XOR.", static), explain=f"id={bot}&seq=N&task=poll. القيمة ثابتة داخل هذه "
                 "العينة (لا تُجمع أي بيانات من الجهاز)."),
    ]
    return Built(blob, questions, {
        "host": host, "uri": uri, "agent": agent, "id": bot, "body_key": body_key, "interval": interval,
    })


def _build_updater(cc: str, windows: bool) -> Built | None:
    product = secrets.choice(("labnotes", "tinyreader", "deskclock", "photosort"))
    host = f"updates.{word()}-{token(2)}.test"
    uri = f"/{product}/version.txt"
    agent = f"{product.title()}-Updater/{number(1, 4)}.{number(0, 9)}"
    params = (f"#define P_HOST {c_string(host)}\n#define P_URI {c_string(uri)}\n#define P_UA {c_string(agent)}\n#define P_NAME {c_string(product)}\n")
    blob = compile_sample(cc, "updater.c", params,
                          libs=("-lws2_32", "-liphlpapi", "-ladvapi32") if windows else ())
    if not blob:
        return None
    plain = "النصوص هنا واضحة: strings تكفي، ثم أكدها في Wireshark. " + _guard_note()
    questions = _gate(False, True, True, False,
                      "برنامج عادي: يطلب ملف إصدار مرة واحدة، User-Agent يعرّف بنفسه، لا يرسل بيانات، "
                      "لا يشوّش نصوصه، ولا ينفّذ رد الخادم. وجود WS2_32 والاتصال وحدهما ليسا دليلاً.")
    questions += [
        Question("dll", "static", "أي DLL مسؤولة عن الـ sockets؟", "ws2_32.dll", kind="dll",
                 hints=("objdump -p",), explain="WS2_32.dll تستوردها البرامج السليمة أيضاً."),
        Question("host", "indicators", "network indicator: ما اسم الـ host؟", host, hints=(plain,), explain=host),
        Question("uri", "indicators", "network indicator: ما مسار الـ URI؟", uri, kind="exact",
                 hints=(plain,), explain=uri),
        Question("ua", "indicators", "network indicator: ما قيمة User-Agent كاملة؟", agent, hints=(plain,),
                 explain=agent),
        Question("count", "dynamic", "كم طلب HTTP يرسل في التشغيل الواحد؟", "1", kind="int",
                 hints=("هل توجد loop حول send؟",), explain="طلب واحد فقط."),
    ]
    return Built(blob, questions, {"host": host, "uri": uri, "agent": agent})


def _build_collector(cc: str, windows: bool) -> Built | None:
    value = f"{secrets.choice(('SysCache', 'DrvState', 'UsbMon', 'NetSvcData'))}{number(10, 99)}"
    filename = f"svchost_{token(2)}.log"
    server = f"{word()}-{token(2)}.invalid"
    cfg_key = number(1, 255)
    config = f"server={server};job={secrets.choice(('collect', 'sync', 'relay'))};every={number(30, 600)}"
    strings = Strings()
    strings.add("S_VALUE", value)
    strings.add("S_FILE", filename)
    strings.add("S_CFG", config)
    params = strings.header + f"#define PARAM_CFGKEY 0x{cfg_key:02x}\n"
    blob = compile_sample(cc, "collector.c", params, libs=("-ladvapi32",) if windows else ())
    if not blob:
        return None
    dynamic = ("Process Monitor بفلتر Process Name، و Regshot قبل وبعد. المفتاح: HKCU\\Software\\Byt3Lab.")
    static = "فك النصوص: دالة XOR بمفتاح متغير (المفتاح + i*7)."
    questions = _gate(True, False, True, False,
                      "مريب: أسماء متنكرة كمكونات ويندوز (svchost)، إعدادات مشفرة تحوي خادماً ومهمة، ونصوص "
                      "مشوّشة. في الواقع تحتاج أدلة أكثر قبل تسميتها malware.")
    questions += [
        Question("value", "indicators", "host indicator: ما اسم قيمة الـ registry؟", value,
                 hints=(dynamic, static), explain=f"HKCU\\Software\\Byt3Lab\\{value}"),
        Question("file", "indicators", "host indicator: ما اسم الملف المكتوب في المجلد المؤقت؟", filename,
                 hints=(dynamic, static),
                 explain=f"{filename} داخل %TEMP%\\byt3lab_w_*. اسم يقلّد svchost ومكانه ليس مكانه."),
        Question("cfgkey", "static", "البيانات المحفوظة مشفرة. ما مفتاح XOR لها؟ (مثال 0x1f)", str(cfg_key),
                 kind="int", hints=("known-plaintext: النص يبدأ بـ server=",), explain=f"0x{cfg_key:02x}."),
        Question("server", "indicators", "فك البيانات: ما قيمة server؟", server,
                 hints=("صدّر القيمة الثنائية من Regedit أو اقرأها من المصفوفة.", static),
                 explain=config),
        Question("autostart", "dynamic", "هل تضمن العينة تشغيلها بعد إعادة الإقلاع؟ (yes/no)", "no", kind="yesno",
                 hints=("ابحث عن Run keys أو services أو scheduled tasks.",),
                 explain="لا. عينة التدريب لا تسجل أي autostart. البرمجيات الحقيقية كثيراً ما تفعل (PMA Ch11)."),
    ]
    return Built(blob, questions, {"value": value, "filename": filename, "config": config, "cfg_key": cfg_key})


def _build_settings(cc: str, windows: bool) -> Built | None:
    value = secrets.choice(("UiSettings", "WindowState", "Preferences"))
    filename = f"{word()}_settings.ini"
    autosave = number(2, 59)
    settings = f"theme={secrets.choice(('dark', 'light'))};lang=ar;autosave={autosave}"
    params = (f"#define P_VALUE {c_string(value)}\n#define P_FILE {c_string(filename)}\n"
              f"#define P_SETTINGS {c_string(settings)}\n")
    blob = compile_sample(cc, "settings.c", params, libs=("-ladvapi32",) if windows else ())
    if not blob:
        return None
    plain = "strings ثم أكد بـ Process Monitor أو Regshot."
    questions = _gate(False, False, True, False,
                      "برنامج عادي: يحفظ إعدادات واجهة بنص واضح في مكانه، بلا شبكة وبلا تشويش. الكتابة في "
                      "الـ registry وحدها شيء تفعله أغلب البرامج.")
    questions += [
        Question("value", "indicators", "host indicator: ما اسم قيمة الـ registry؟", value, hints=(plain,),
                 explain=f"HKCU\\Software\\Byt3Lab\\{value}"),
        Question("file", "indicators", "host indicator: ما اسم الملف المكتوب في المجلد المؤقت؟", filename,
                 hints=(plain,), explain=filename),
        Question("autosave", "static", "ما قيمة autosave المحفوظة؟", str(autosave), kind="int", hints=(plain,),
                 explain=settings),
        Question("autostart", "dynamic", "هل تضمن العينة تشغيلها بعد إعادة الإقلاع؟ (yes/no)", "no", kind="yesno",
                 hints=("ابحث عن Run keys أو services أو scheduled tasks.",), explain="لا."),
    ]
    return Built(blob, questions, {"value": value, "filename": filename, "settings": settings})


def _build_dropper(cc: str, windows: bool) -> Built | None:
    exe = f"winupd_{token(2)}.exe"
    note = f"{word()}_{token(2)}.txt"
    marker = f"BYT3LAB-S2-{token(4)}"
    drop_key = number(1, 255)
    res_id = number(100, 999)

    second = Strings()
    second.add("S_NOTE", note)
    second.add("S_TOKEN", marker)
    stage2 = compile_sample(cc, "stage2.c", second.header)
    if not stage2:
        return None
    encoded = bytes(b ^ ((drop_key + i) & 0xFF) for i, b in enumerate(stage2))

    first = Strings()
    first.add("S_EXE", exe)
    first.add("S_NOTE", note)
    params = first.header + f"#define PARAM_DROPKEY 0x{drop_key:02x}\n#define PARAM_RESID {res_id}\n"
    if not windows:
        params += c_array("k_payload", encoded)
    blob = compile_sample(cc, "dropper.c", params, resource=(res_id, encoded) if windows else None)
    if not blob:
        return None
    digest = hashlib.sha256(stage2).hexdigest()
    dynamic = "Process Monitor: فلتر Process Create و WriteFile، ثم خذ نسخة من الملف قبل --cleanup."
    extract = "استخرج الـ resource بـ Resource Hacker أو PE-bear (أو objdump -s -j .rsrc) وفك XOR."
    questions = _gate(True, False, False, True,
                      "مريب: يحمل برنامجاً مشفراً داخله، يكتبه باسم يقلّد تحديث ويندوز، ثم يشغّله (dropper).")
    questions += [
        Question("restype", "static", "تحت أي resource type يُخزَّن البرنامج الثاني؟", "rcdata", kind="restype",
                 hints=("Resource Hacker / PEStudio.",), explain="RT_RCDATA (رقمه 10)."),
        Question("resid", "static", "ما رقم (ID) الـ resource؟", str(res_id), kind="int",
                 hints=("Resource Hacker، أو المعامل الثاني لـ FindResourceA.",), explain=str(res_id)),
        Question("dropkey", "static", "كل بايت مشفر بـ XOR بمفتاح يزيد مع i. ما المفتاح عند i=0؟ (مثال 0x1f)",
                 str(drop_key), kind="int",
                 hints=("أول بايتين في أي PE هما MZ: known-plaintext.",), explain=f"0x{drop_key:02x}."),
        Question("exe", "indicators", "host indicator: ما اسم الملف المُسقَط؟", exe, hints=(dynamic,), explain=exe),
        Question("sha256", "indicators", "host indicator: ما SHA-256 للملف المُسقَط؟", digest,
                 hints=(dynamic, extract), explain=f"{digest}: حلّل المرحلة الثانية كعينة مستقلة."),
        Question("note", "indicators", "ما اسم الملف النصي الذي يكتبه البرنامج الثاني؟", note,
                 hints=(dynamic, "حلّل المرحلة الثانية: نصوصها مشوشة بنفس طريقة الأولى."), explain=note),
        Question("content", "dynamic", "ما محتوى ذلك الملف النصي؟", marker, hints=(dynamic,), explain=marker),
        Question("autostart", "dynamic", "هل تضمن العينة تشغيلها بعد إعادة الإقلاع؟ (yes/no)", "no", kind="yesno",
                 hints=("ابحث عن Run keys أو services أو scheduled tasks.",), explain="لا."),
    ]
    return Built(blob, questions, {
        "exe": exe, "note": note, "content": marker, "sha256": digest, "drop_key": drop_key, "res_id": res_id,
    })


# kind -> (builder, chapters)
BUILDERS = {
    "beacon": (_build_beacon, "PMA Ch1, Ch3, Ch14"),
    "updater": (_build_updater, "PMA Ch1, Ch3, Ch14"),
    "collector": (_build_collector, "PMA Ch1, Ch3, Ch7"),
    "settings": (_build_settings, "PMA Ch1, Ch3, Ch7"),
    "dropper": (_build_dropper, "PMA Ch1, Ch3, Ch7"),
}

MISSION = ("وصلتك عينة مجهولة. اعمل كمحلل: triage ← فرضية مكتوبة ← static ← dynamic ← مؤشرات ← "
           "قاعدة كشف ← تقرير قصير. بعض العينات برامج عادية.")
RUN_NOTE = ("PE64: شغّلها فقط داخل Windows VM معزولة (Internal Network) بعد snapshot. عينات الشبكة لا تتصل إلا إذا "
            "كان للجهاز عنوان 10.10.10.x، وتتصل بـ 10.10.10.1 فقط. للتنظيف: --cleanup.")
TOOLS = ["file / strings", "objdump -p", "PEStudio", "PE-bear", "Process Monitor", "Regshot", "Wireshark",
         "INetSim", "Ghidra"]


def build_dynamic_suite() -> tuple[list[Artifact], list[Case]]:
    """Compile the shuffled PE64 unknown samples and the clean reference (needs mingw-w64)."""
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if not cc:
        return [], []
    order = list(BUILDERS)
    secrets.SystemRandom().shuffle(order)
    artifacts: list[Artifact] = []
    cases: list[Case] = []
    for index, kind in enumerate(order, start=1):
        builder, chapter = BUILDERS[kind]
        built = builder(cc, True)
        if built is None:
            continue
        cid, filename = f"u{index}", f"unknown_{index}.exe"
        title = f"عينة مجهولة رقم {index}"
        artifacts.append((filename, built.binary, {
            "kind": "PE64", "case": cid, "source": "samples/src (mingw-w64)", "description": title,
            "corrupted": False, "program": True,
        }))
        cases.append(Case(cid, title, chapter, "متوسط", MISSION, TOOLS, RUN_NOTE, [filename], built.questions))

    reference = compile_sample(cc, "clean_reference.c", "", libs=("-ladvapi32",))
    if reference:
        artifacts.append(("clean_reference.exe", reference, {
            "kind": "PE64", "source": "samples/src/clean_reference.c", "clean": True, "program": True,
            "description": "برنامج سليم معروف لاختبار الـ false positives", "corrupted": False,
        }))
    return artifacts, cases
