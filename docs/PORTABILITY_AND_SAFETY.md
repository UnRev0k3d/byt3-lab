# دليل النقل بين التوزيعات والمنصات وقواعد الأمان

يوضح هذا الدليل كيف تنقل `byt3-lab` بسهولة بين توزيعات لينكس المختلفة (وحتى ويندوز/ماك) دون إعادة كتابة أي كود، وكيف تحافظ على الأمان عند الانتقال إلى تحليل البرمجيات الخبيثة الحقيقية.

---

## الوضع الأول: التشغيل الأصلي على لينكس (Native — الافتراضي)

لا تحتاج Docker ولا Podman لتشغيل `byt3-lab`. يكفي وجود `python3` والأدوات التي تحتاجها لمرحلتك الحالية:

```bash
git clone <your-repo-url> byt3-lab
cd byt3-lab
./byt3lab doctor
```

### عند الانتقال إلى توزيعة لينكس جديدة
يوفّر المشروع سكربت `scripts/setup-native.sh` الذي يكتشف مدير الحزم تلقائياً (`apt` / `pacman` / `dnf` / `zypper`):
- للمعاينة فقط بدون تعديل النظام:
  ```bash
  ./scripts/setup-native.sh --stage core --dry-run
  ```
- لتثبيت أدوات المراحل الأساسية (1–5) أو الكل:
  ```bash
  ./scripts/setup-native.sh --stage core
  ./scripts/setup-native.sh --stage all
  ```

### التشغيل من أي مكان في الطرفية (اختياري)
```bash
mkdir -p ~/.local/bin
ln -sf "$(pwd)/byt3lab" ~/.local/bin/byt3lab
```

### تخصيص مسار خزنة Obsidian على جهاز آخر
لا تعدّل `byt3lab.json` المتتبع في Git. اختر إحدى طريقتين:
1. متغير بيئة: `export BYT3LAB_VAULT="$HOME/path/to/my-vault"`
2. أو إنشاء ملف محلي غير متتبع: `byt3lab.local.json`:
   ```json
   {
     "vault_path": "~/my-vault/my-vault"
   }
   ```

---

## الوضع الثاني: التشغيل عبر كونتينر (اختياري عند الحاجة فقط)

إذا انتقلت إلى توزيعة جديدة أو توزيعة غير قابلة للتعديل (Immutable مثل Fedora Silverblue / Bazzite / SteamOS) أو لم ترد تثبيت `mingw-w64` و`fpc` و`nasm` على نظامك الأساسي، يمكنك تشغيل **نفس مجلد المشروع** داخل كونتينر:

### أ) عبر Distrobox (ممتاز على أي توزيعة لينكس)
```bash
distrobox assemble create --file distrobox.ini
distrobox enter byt3-lab
./byt3lab doctor
```

### ب) عبر Podman أو Docker مباشرة
```bash
./scripts/container.sh build
./scripts/container.sh run ./byt3lab doctor
./scripts/container.sh shell
```

يُربط مجلد المشروع داخل الكونتينر (`volume mount`) بحيث تبقى ملفاتك وكودك وإضافاتك محفوظة على جهازك مباشرةً بلا أي تكرار.

---

## الوضع الثالث: العمل على Windows

- نواة `byt3-lab` تعمل على Windows عبر `byt3lab.cmd` أو `python byt3lab.py`.
- أدوات التحليل الثابت المكتوبة بـ Python / Rust / C++ تعمل على النظامين.
- مشاريع المرحلة 6 الخاصة بـ **WinAPI** (العمليات والخدمات) تُبنى وتُشغّل على Windows الأصلي أو داخل VM ويندوز، بينما مشاريع `ptrace` و`/proc` خاصة بلينكس (أو WSL2).

---

## بروتوكول الأمان (الفرق بين المراحل 1–7 والمرحلة 8)

```mermaid
flowchart LR
    S1["المراحل 1–7: عينات آمنة تصنعها أنت"] --> N["Native على لينكس أو Container"]
    S8["المرحلة 8+: عينات Malware حقيقية"] --> VM["آلات افتراضية معزولة شبكياً (FLARE-VM + REMnux)"]
```

### قواعد لا تُكسر
1. **الحاويات ليست Sandbox للبرمجيات الخبيثة:** Docker وPodman وDistrobox تشارك نواة (Kernel) جهازك الأساسي؛ هي مخصصة لتوحيد المترجمات في المراحل 1–7 فقط.
2. **لا تضع عينات حية داخل Git أو Obsidian:** ملف `.gitignore` يمنع الأرشيفات تلقائياً، لكن المسؤولية الأولى تقع على عدم نسخ أي عينة حقيقية إلى هذا المجلد على جهازك الأساسي.
3. **نقل `byt3-lab` إلى مختبر المرحلة 8:** عند الوصول لتحليل عينات حقيقية (مثل RPISEC / PMA)، استنسخ `byt3-lab` داخل VM التحليل المعزولة (شبكة Internal بلا إنترنت، بدون Shared Folders) واستخدم أدواتك هناك بأمان.
4. **أداة التحليل نفسها سطح هجوم:** اختبر أدواتك دائماً على العينات التالفة (`broken_*.bin`) قبل استخدامها على عينات خارجية.
