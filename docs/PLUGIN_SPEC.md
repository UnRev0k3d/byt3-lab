# مواصفة الإضافات وبناء أدواتك الخاصة (`PLUGIN_SPEC`)

صُمّم نظام الإضافات في `byt3-lab` بحيث تستطيع إضافة أي أداة تبنيها بنفسك بأي لغة (**Python, C, C++, Rust, x86-64 Assembly, Pascal**) خلال ثوانٍ، ودمجها في عملك اليومي في تحليل البرمجيات الخبيثة.

---

## نوعا الإضافات في `byt3-lab`

| النوع (`role`) | متى تستخدمه؟ | كيف يُشغّل؟ | أمثلة من مسارك |
|---|---|---|---|
| `analyzer` | أداة تقرأ ملفاً/عينة وتُخرج حقائق تحليلية (ثابتة غالباً) | تلقائياً ضمن `byt3lab analyze <file>` أو `--only <name>` | فرز العينات، فك تشويش النصوص، قارئ ELF، محلل PE، Disassembler، ماسح Rust |
| `tool` | أداة تفاعلية أو أداة نظام/شبكة لا تتبع نمط "ملف ← JSON" | مباشرةً عبر `byt3lab run <name> -- [args...]` | مدير العمليات، Debugger مصغر (`ptrace`)، أتمتة GDB، مراقب الشبكة |

---

## أماكن اكتشاف الإضافات

يبحث `byt3-lab` تلقائياً عن أي مجلد يحتوي على ملف `plugin.json` داخل:
1. `plugins/<name>/plugin.json` — إضافاتك المكتملة والأدوات المرجعية.
2. `workspace/<name>/plugin.json` — مشاريع التعلم قيد التطوير (تبدأ بـ `"enabled": false` حتى تنهيها وتفعّلها عبر `./byt3lab plugins enable <name>`).

---

## صيغة ملف `plugin.json`

```json
{
  "name": "my_elf_reader",
  "version": "0.1.0",
  "role": "analyzer",
  "lang": "c",
  "stage": 3,
  "enabled": true,
  "description": "قارئ ترويسة وأقسام ELF بلغة C",
  "command": ["./my_elf_reader", "{target}", "--json"],
  "build": ["gcc", "-Wall", "-Wextra", "-O2", "main.c", "-o", "my_elf_reader"],
  "output_format": "json",
  "timeout_sec": 15,
  "platforms": ["linux"]
}
```

### شرح الحقول
- `name`: معرّف فريد صغير بلا مسافات (مثل `stage1_triage` أو `xor_scanner`).
- `role`: إما `"analyzer"` أو `"tool"`.
- `lang`: لغة الأداة (`python`, `c`, `cpp`, `rust`, `asm`, `pascal`, `other`).
- `enabled`: `true` أو `false` (يمكن تبديلها عبر `byt3lab plugins enable/disable`).
- `command`: قائمة الأوامر لتشغيل الإضافة (بدون `shell=True`).
  - يُستبدل `{target}` بمسار الملف المستهدف (في `analyzer`).
  - يُستبدل `{python}` بمسار مفسر Python الحالي.
  - يُستبدل `{plugin_dir}` بمسار مجلد الإضافة.
  - يُستبدل `{exe}` بـ `.exe` تلقائياً على ويندوز، وفارغاً على لينكس/ماك.
- `build` (اختياري): قائمة أوامر لبناء الإضافة المترجمة عبر `./byt3lab plugins build <name>`.
- `output_format`: `"json"` (مفضّل لـ `analyzer` لدمجه في التقرير الموحّد) أو `"text"`.
- `platforms`: الأنظمة المدعومة (`["linux", "windows", "macos"]`).

---

## عقد المخرجات الموحّد لإضافات `analyzer` (`JSON Contract`)

عندما تكون `output_format` هي `"json"`، تطبع الإضافة على `stdout` كائن JSON اختيارياً بأي مجموعة من الحقول التالية (كل الحقول اختيارية — اطبع فقط ما تحسبه أداتك):

```json
{
  "kind": "ELF64",
  "hashes": {
    "md5": "...",
    "sha256": "..."
  },
  "entry": "0x1050",
  "sections": [
    {
      "name": ".text",
      "offset": 4096,
      "size": 512,
      "vaddr": 4096,
      "flags": "rx",
      "entropy": 6.12
    }
  ],
  "strings": [
    {
      "offset": 8192,
      "encoding": "utf-16le",
      "value": "cmd.exe"
    }
  ],
  "imports": ["LoadLibraryA", "GetProcAddress"],
  "iocs": [
    {
      "type": "url",
      "value": "http://example.test/beacon",
      "note": "مستخرج من قسم .rdata"
    }
  ],
  "notes": [
    "قسم .rwxpack قابل للكتابة والتنفيذ معاً (احتمال packer)"
  ],
  "extra": {}
}
```

> [!TIP]
> **فصل الحقائق عن الأحكام:** ضع القياسات الخام في `sections` و`hashes` و`strings`، وضع الاستنتاجات الاحتمالية في `notes`.

---

## إنشاء إضافة جديدة بأمر واحد

يوفر المختبر أمراً لإنشاء هيكل إضافة جاهز بأي لغة من لغاتك:

```bash
./byt3lab new-plugin xor_hunter --lang python --role analyzer
./byt3lab new-plugin elf_inspector --lang c --role analyzer
./byt3lab new-plugin pe_inspector --lang cpp --role analyzer
./byt3lab new-plugin fast_scanner --lang rust --role analyzer
./byt3lab new-plugin mini_dbg --lang c --role tool
```

ينشئ الأمر تلقائياً مجلداً داخل `plugins/<name>/` يحتوي على `plugin.json` + كود البداية + أمر البناء (إن كانت لغة مترجمة).
