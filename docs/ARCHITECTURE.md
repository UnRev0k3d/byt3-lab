# التصميم المعماري الداخلي (`ARCHITECTURE`)

يشرح هذا المستند البنية الداخلية لـ `byt3-lab` والقرارات الهندسية التي تضمن بقاءه بسيطاً، آمناً، وقابلاً للتوسيع بأي لغة برمجة.

---

## النظرة العامة على المكونات

```mermaid
flowchart TD
    CLI["byt3lab CLI (core/cli.py)"] --> CFG["Config & State (core/config.py)"]
    CLI --> DOC["Doctor (core/doctor.py)"]
    CLI --> VLT["Vault Reader - Read Only (core/vault.py)"]
    CLI --> SMP["Sample Factory (core/sample_factory.py)"]
    CLI --> DRL["Drills Engine (core/drills.py + drills/*.json)"]
    CLI --> VER["Verifier Registry (core/verifiers.py)"]
    CLI --> ENG["Plugin Engine (core/plugin_engine.py)"]

    ENG -->|"subprocess + timeout"| AN["Analyzer Plugins (plugins/ & workspace/)"]
    ENG -->|"subprocess"| TL["Interactive Tools (plugins/ & workspace/)"]
    AN --> REP["Report Aggregator -> JSON / Obsidian Markdown"]
    SMP --> VER
    SMP --> AN
    SMP --> BLD["Builders (core/buildkit.py + realistic_samples.py + dynamic_samples.py + samples/src)"]
    CLI --> CAS["Case Files (core/casebook.py)"]
    CLI --> RUL["Rule Test (core/rules.py)"]
    CLI --> ANL["Analyst Reports: case new / check (core/analyst.py)"]
    SMP --> CAS
    SMP --> RUL
    ANL --> MD["reports/*.md (ignored by Git)"]
```

---

## القرارات المعمارية الأساسية

### 1. صفر تبعيات خارجية للنواة (Zero-Dependency Core)
- النواة في `core/` تستخدم **مكتبة Python القياسية فقط** (`argparse`, `dataclasses`, `hashlib`, `json`, `math`, `pathlib`, `re`, `shutil`, `struct`, `subprocess`, `tempfile`, `unittest`).
- النتيجة: يعمل `byt3-lab` فوراً على أي توزيعة لينكس أو ويندوز بدون `pip install` أو مشاكل تعارض بيئات افتراضية (`venv`).

### 2. ترتيب أولوية الإعدادات (Portable Config Precedence)
لتجنب ربط المشروع باسم مستخدم أو مسار جهاز معيّن عند نقله بين التوزيعات:
1. خيارات سطر الأوامر (`--vault`, `--timeout`, ...).
2. متغيرات البيئة (`BYT3LAB_VAULT`, `BYT3LAB_TIMEOUT`).
3. ملف التخصيص المحلي غير المتتبع في Git (`byt3lab.local.json`).
4. الملف الافتراضي المحمول (`byt3lab.json` باستخدام `~` والمسارات النسبية).

### 3. عزل تشغيل الإضافات (Subprocess Isolation)
- لا يقوم `byt3-lab` باستيراد (`import`) كود الإضافات داخل العملية الرئيسية للمختبر أثناء `analyze`.
- كل إضافة (حتى لو كانت Python) تُشغَّل في **عملية فرعية مستقلة (`subprocess.run`)** بدون `shell=True`:
  - **مهلة زمنية (`timeout`):** تمنع الحلقات اللانهائية عند معالجة ترويسات مشوّهة.
  - **حد أقصى لحجم المخرجات (`max_output_bytes`):** يمنع استنزاف الذاكرة عند طباعة نصوص ضخمة.
  - **عزل الانهيارات:** إذا انهار محلل C بـ `SIGSEGV` أو رفع محلل Python استثناءً، يسجّل المحرك الخطأ في التقرير ويكمل تشغيل بقية الإضافات.
  - **عدم تنفيذ العينة إطلاقاً:** الملف المستهدف يُمرّر كمسار للقراءة فقط، ولا يُشغّل أبداً.

### 4. فصل الحقائق عن التقارير (Facts vs Presentation)
- كل إضافة `analyzer` تُخرج حقائق مهيكلة (JSON) أو نصاً خاماً.
- يقوم `Report Aggregator` في `core/plugin_engine.py` بدمج نتائج كل الإضافات المفعّلة في بنية موحّدة يمكن إخراجها بـ:
  - نص مقروء على الطرفية.
  - `--json` للأتمتة والفرز الجماعي.
  - `--obsidian-report <path>` بصيغة تطابق قالب `05 - قالب تحليل عينة.md` مع تعطيل المؤشرات (مثل تحويل `http://evil.com` إلى `hxxp://evil[.]com`).

### 5. التحقق السلوكي المرن (Behavioral Verification)
- في `core/verifiers.py` لا نفرض عليك أسماء دوال داخلية معينة أو أسلوب كود واحد.
- التحقق يختبر مشروعك كـ "صندوق أسود" عبر مخرجاته (`--json` ورمز الخروج `exit code`) على مجموعة العينات المولّدة:
  - مقارنة البصمات (`MD5` / `SHA-256`) والحجم والنوع بالحقيقة المرجعية.
  - مقارنة حقول ترويسة ELF وPE والأقسام والإنتروبيا (بهامش دقة رقمي معقول).
  - التأكد من عدم الانهيار بـ traceback عند تمرير ملف فارغ أو مقطوع أو ترويسة `e_lfanew` تالفة.

### 6. التوافق مع خزنة Obsidian
- `core/vault.py` يقرأ ملفات Markdown في خزنة Obsidian **للقراءة فقط** (`read-only`)؛ لا يعدّل ملفات خزنتك تلقائياً حتى لا يتعارض مع Sync Engine أو Obsidian.
- عند غياب الخزنة (مثلاً على جهاز أو توزيعة أخرى لم تنسخ إليها الخزنة بعد)، يعمل المختبر بالكامل دون أي أخطاء.

### 7. العينات والقضايا (Case Files)
- كود البرامج في `samples/src/`؛ و`core/buildkit.py` يترجمها مع `params.h` عشوائي لكل build، فالأسماء والمفاتيح والمؤشرات لا توجد داخل المستودع.
- `core/casebook.py` لا يكتب الإجابة كنص في الـ manifest: لكل سؤال hash بملح للتحقق ونسخة مخلوطة للشرح. الغرض منع الحرق بالصدفة، وليس حماية أمنية.
- التقدم مرتبط بـ `build_id`: إعادة التوليد تبدأ من الصفر. و`verify challenge` يستخدم سؤال `flag` نفسه.
- `core/rules.py` يمسح علامة التدريب قبل المطابقة حتى لا تكشف القاعدة المختبر بدل السلوك.

### 8. تقرير المحلل (`case new` / `case check`)
- `case new` يفتح الملف للقراءة فقط (ملف عادي، حتى 256 MB)، ولا يشغّله ولا ينسخه. قراءة جدول الأقسام (PE32 / PE32+ / ELF32 / ELF64) تفحص الحدود ولا تنهار على ملف مقطوع.
- النص القادم من الملف (اسمه وأسماء الأقسام) يُنظَّف قبل وضعه في Markdown.
- مسار الملف يُحفظ في التقرير بصيغة `~/...` ليعيد `case check` حساب الـ hash دون ظهور اسم المستخدم.
- `case check` يفحص البنية فقط: الأقسام، أعمدة الدليل، الـ defanging، والـ hash. لا يحكم على صحة المحتوى.
