"""5-Level Realistic Reverse Engineering & Safe Behavioral Malware-Analysis Suite.

All binaries are 100% strictly benign, self-contained, and non-weaponizable:
- Zero network activity, zero persistence, zero credential access.
- Level 4 ONLY creates and transforms 3 dummy text files inside its own newly created
  empty temporary directory (/tmp/byt3lab_sim_XXXXXX) and never accepts user paths.
- Compiled with real gcc / g++ / mingw-w64 (-O2 -s stripped) to mirror real-world
  ELF64 and PE64 disassembly in objdump, gdb, strace, Ghidra, and Binary Ninja.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class LevelSpec:
    level: str
    title: str
    difficulty: str
    techniques: tuple[str, ...]
    tools: tuple[str, ...]
    mission: str
    answer_hint: str
    answer_sha256: str
    runnable_note: str


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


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


def _c_byte_array(name: str, data: bytes) -> str:
    hex_bytes = ", ".join(f"0x{b:02x}" for b in data)
    return f"static const unsigned char {name}[{len(data)}] = {{{hex_bytes}}};"


def _djb2(text: bytes) -> int:
    h = 5381
    for b in text:
        h = ((h << 5) + h + b) & 0xFFFFFFFF
    return h


def _ror32(val: int, bits: int) -> int:
    return ((val >> bits) | ((val << (32 - bits)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _ror13_hash(text: bytes) -> int:
    h = 0
    for b in text:
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


# Canonical training answers (ONLY their SHA-256 hashes are written to manifest.json!)
_ANS_LVL1 = "BYT3LAB{lvl1_stripped_xor37}"
_ANS_LVL2 = "BYT3LAB{lvl2_rc4_stack_cfg}"
_ANS_LVL3 = "BYT3LAB{lvl3_cflow_ror13}"
_ANS_LVL4 = "BYT3LAB{lvl4_decryptor_success}"
_ANS_LVL5 = "BYT3LAB{lvl5_vtable_unpacked}"


LEVEL_SPECS: tuple[LevelSpec, ...] = (
    LevelSpec(
        level="lvl1",
        title="المستوى 1: الفرز الثابت والملفات المجرّدة (Stripped ELF64 & PE64)",
        difficulty="مبتدئ+",
        techniques=(
            "مقارنة كود غير مجرّد (-g) بمجرّد محسّن (-O2 -s)",
            "Constant Folding و Function Inlining في المترجم",
            "إخفاء نص بسيط بـ XOR متعدد البايت (لا يظهر في strings)",
            "تحليل استيرادات PE64 الحقيقية (KERNEL32.dll / msvcrt.dll)",
        ),
        tools=("file", "readelf -h/-SW", "objdump -d -M intel", "objdump -p (للـ PE64)", "strings"),
        mission="افتح lvl1_triage_elf64 أو lvl1_triage_pe64.exe في objdump أو Binary Ninja، اعثر على مصفوفة البايتات المشفرة ومفتاح XOR المتكرر، وفك العلم.",
        answer_hint="الصيغة: BYT3LAB{...}",
        answer_sha256=_sha256_text(_ANS_LVL1),
        runnable_note="ثابت أولاً؛ للتشغيل الموضعي في gdb يمكنك: chmod +x أو نسخه لمجلد مؤقت.",
    ),
    LevelSpec(
        level="lvl2",
        title="المستوى 2: تشويش الإعدادات الحقيقي (Stack Strings + RC4 + Custom Base64)",
        difficulty="متوسط",
        techniques=(
            "Stack Strings (تُبنى على المكدس بايت-بايت فتختفي من strings)",
            "خوارزمية RC4 كاملة (حلقة KSA 256 بايت + PRGA)",
            "Custom-Alphabet Base64 بأبجدية غير قياسية",
            "فك إعدادات C2 وهمية في الذاكرة دون طباعتها",
        ),
        tools=("strings", "objdump -d -M intel", "gdb / pwndbg", "Binary Ninja / Ghidra"),
        mission="اعثر على مفتاح RC4 المبني على المكدس والمصفوفة المشفرة داخل lvl2_config_obf_elf64 (أو نسخة PE64)، فك الإعدادات واستخرج قيمة campaign (العلم).",
        answer_hint="قيمة campaign داخل الإعدادات المفكوكة: BYT3LAB{...}",
        answer_sha256=_sha256_text(_ANS_LVL2),
        runnable_note="البرنامج لا يطبع الإعدادات عند التشغيل — فقط يطبع checksum؛ فكّه ثابتاً ببايثون أو اقرأ الذاكرة في gdb بعد دالة RC4.",
    ),
    LevelSpec(
        level="lvl3",
        title="المستوى 3: API-Style Hashing (DJB2 / ROR13) + Control-Flow Flattening",
        difficulty="متوسط-متقدم",
        techniques=(
            "تجزئة أسماء الدوال بـ ROR13 و DJB2 مثل Shellcode وLoaders الحقيقية",
            "جدول مؤشرات دوال (Function Pointer Dispatch Table)",
            "تسطيح تدفق التحكم (Control-Flow Flattening عبر switch state machine)",
            "تحقق متعدد المراحل على رمز إدخال (--token)",
        ),
        tools=("Binary Ninja / Ghidra", "gdb / pwndbg", "Python لحل القيود"),
        mission="تتبّع آلة الحالات المسطّحة وجدول التجزئة في lvl3_dispatch_elf64 (أو PE64) لاستخراج الرمز الصحيح الذي يقبله الخيار --token.",
        answer_hint="الرمز الصحيح الذي يطبع ACCESS GRANTED بصيغة BYT3LAB{...}",
        answer_sha256=_sha256_text(_ANS_LVL3),
        runnable_note="يمكنك اختبار الرمز الذي تستنتجه بتشغيل العينة مع --token <your_guess>.",
    ),
    LevelSpec(
        level="lvl4",
        title="المستوى 4: التحليل الديناميكي بـ strace وبناء Decryptor حقيقي (B3TX Vault Sim)",
        difficulty="متقدم",
        techniques=(
            "مراقبة نداءات النظام الفعلية بـ strace (openat, getrandom, read, write, rename, unlink)",
            "تحليل صيغة ملف مشفّر مخصصة (ترويسة B3TX + Nonce عشوائي 8 بايت + حجم أصلي)",
            "عكس دالة اشتقاق المفتاح (Master Salt + Per-File Nonce) + RC4",
            "كتابة أداة Decryptor خاصة بك لاستعادة الملفات الوهمية من .b3tx",
        ),
        tools=("strace -f", "xxd", "Binary Ninja / Ghidra", "Python (لبناء Decryptor)"),
        mission="1) انسخ lvl4_vault_sim_elf64 لـ /tmp وشغّله مع strace -f ... --simulate (آمن 100%: ينشئ مجلداً مؤقتاً فارغاً داخل /tmp ويشفّر 3 ملفات وهمية صنعها بنفسه فقط).\n2) اعكس صيغة B3TX ودالة اشتقاق المفتاح.\n3) اكتب Decryptor يفك vault_03.b3tx واستخرج العلم بداخله.",
        answer_hint="العلم الموجود داخل ملف vault_03.txt بعد فك تشفير vault_03.b3tx: BYT3LAB{...}",
        answer_sha256=_sha256_text(_ANS_LVL4),
        runnable_note="آمن تماماً: يرفض أي مسار خارجي ويعمل حصراً داخل مجلد جديد فارغ ينشئه بـ mkdtemp في /tmp.",
    ),
    LevelSpec(
        level="lvl5",
        title="المستوى 5: مضاد التنقيح (TracerPid / IsDebuggerPresent) + C++ VTable + فك حمولة",
        difficulty="متقدم+",
        techniques=(
            "كشف المنقّح على لينكس عبر قراءة TracerPid من /proc/self/status",
            "كشف المنقّح على ويندوز PE64 عبر WinAPI IsDebuggerPresent()",
            "C++ Polymorphism واستدعاء الدوال الافتراضية عبر vtable (call [rax+0x18])",
            "مسار خداعي (Decoy Class) عند اكتشاف منقّح مقابل فك الحمولة الحقيقية في الذاكرة",
        ),
        tools=("Binary Ninja / Ghidra", "gdb / pwndbg (لتجاوز TracerPid)", "objdump -d -M intel"),
        mission="افتح lvl5_antidebug_vtable_elf64 (أو نسخة PE64)، حدد كلاس الخداع مقابل الكلاس الحقيقي عبر vtable، وتجاوز فحص TracerPid في gdb أو فك الحمولة المدمجة ثابتاً لاستخراج العلم.",
        answer_hint="العلم المفكوك في الكلاس الحقيقي بصيغة BYT3LAB{...}",
        answer_sha256=_sha256_text(_ANS_LVL5),
        runnable_note="جرّب تشغيله عادياً مع --reveal ثم داخل gdb ولاحظ الفرق بسبب TracerPid!",
    ),
)


def _lvl1_source() -> str:
    key = b"\x37\x19\x5a\x2c"
    enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(_ANS_LVL1.encode("ascii")))
    return f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{_c_byte_array("k_blob", enc)}

static uint32_t fold_checksum(const unsigned char *buf, size_t len) {{
    uint32_t acc = 0x1337C0DEu;
    for (size_t i = 0; i < len; ++i) {{
        acc = (acc * 33u) ^ (uint32_t)buf[i];
    }}
    return acc;
}}

static void decode_tag(char *out, size_t len) {{
    const unsigned char k[4] = {{0x37, 0x19, 0x5a, 0x2c}};
    for (size_t i = 0; i < len; ++i) {{
        out[i] = (char)(k_blob[i] ^ k[i & 3u]);
    }}
    out[len] = '\\0';
}}

int main(int argc, char **argv) {{
    char decoded[64];
    decode_tag(decoded, sizeof(k_blob));
    uint32_t cs = fold_checksum((const unsigned char *)decoded, sizeof(k_blob));
    if (argc > 1 && strcmp(argv[1], "--verify-sum") == 0) {{
        printf("lvl1_checksum=0x%08x\\n", cs);
        return 0;
    }}
    printf("byt3-lab lvl1 ready (bytes=%zu, sum=0x%08x)\\n", sizeof(k_blob), cs);
    return 0;
}}
"""


def _lvl2_source() -> str:
    rc4_key = b"K3y!B3t3#2026"
    config_plain = (
        f"host=beacon-lab.invalid;port=8443;campaign={_ANS_LVL2};sleep=45"
    ).encode("ascii")
    config_enc = _rc4(rc4_key, config_plain)

    # Custom Base64 alphabet (rotated by 7 from standard)
    std_b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    custom_b64 = std_b64[7:] + std_b64[:7]

    def custom_b64_encode(raw: bytes) -> str:
        out = []
        for i in range(0, len(raw), 3):
            chunk = raw[i : i + 3]
            pad = 3 - len(chunk)
            val = int.from_bytes(chunk.ljust(3, b"\x00"), "big")
            for shift in (18, 12, 6, 0):
                out.append(custom_b64[(val >> shift) & 0x3F])
            for p in range(pad):
                out[-(p + 1)] = "="
        return "".join(out)

    b64_note = custom_b64_encode(b"stage2:custom-b64:telemetry-ok")
    key_init_lines = "\n".join(f"    key[{i}] = 0x{b:02x};" for i, b in enumerate(rc4_key))

    return f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{_c_byte_array("enc_cfg", config_enc)}
static const char custom_alpha[65] = "{custom_b64}";
static const char b64_marker[] = "{b64_note}";

static void rc4_crypt(const unsigned char *key, size_t klen,
                      const unsigned char *in, unsigned char *out, size_t len) {{
    unsigned char s[256];
    for (int i = 0; i < 256; ++i) s[i] = (unsigned char)i;
    unsigned int j = 0;
    for (int i = 0; i < 256; ++i) {{
        j = (j + s[i] + key[i % klen]) & 0xFFu;
        unsigned char tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
    }}
    unsigned int i = 0;
    j = 0;
    for (size_t n = 0; n < len; ++n) {{
        i = (i + 1u) & 0xFFu;
        j = (j + s[i]) & 0xFFu;
        unsigned char tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
        out[n] = in[n] ^ s[(s[i] + s[j]) & 0xFFu];
    }}
}}

static uint32_t fnv1a(const unsigned char *data, size_t len) {{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {{
        h ^= data[i];
        h *= 16777619u;
    }}
    return h;
}}

int main(void) {{
    /* Stack string key construction: volatile prevents .rodata string folding */
    volatile unsigned char key[{len(rc4_key)}];
{key_init_lines}
    unsigned char kbuf[{len(rc4_key)}];
    for (size_t i = 0; i < sizeof(kbuf); ++i) kbuf[i] = key[i];

    unsigned char plain[sizeof(enc_cfg) + 1];
    rc4_crypt(kbuf, sizeof(kbuf), enc_cfg, plain, sizeof(enc_cfg));
    plain[sizeof(enc_cfg)] = '\\0';

    uint32_t digest = fnv1a(plain, sizeof(enc_cfg));
    uint32_t alpha_sig = fnv1a((const unsigned char *)custom_alpha, 64) ^ fnv1a((const unsigned char *)b64_marker, strlen(b64_marker));
    /* Zero out decoded config after checksum (like real implants) */
    volatile unsigned char *wipe = plain;
    for (size_t i = 0; i < sizeof(plain); ++i) wipe[i] = 0;

    printf("lvl2_cfg_digest=0x%08x marker=0x%08x\\n", digest, alpha_sig);
    return 0;
}}
"""


def _lvl3_source() -> str:
    # Encoded target chunks transformed by 3 dispatched handlers
    ans = _ANS_LVL3.encode("ascii")
    # Handler transforms:
    #   stage A (ROR13 hash of "op_xor"):  x ^ 0x5A
    #   stage B (ROR13 hash of "op_add"):  (x + 0x13) & 0xFF
    #   stage C (ROR13 hash of "op_rot"):  ((x << 3) | (x >> 5)) & 0xFF
    expected = bytearray()
    for i, b in enumerate(ans):
        v = b ^ 0x5A
        v = (v + 0x13 + (i & 7)) & 0xFF
        v = ((v << 3) | (v >> 5)) & 0xFF
        expected.append(v)

    h_xor = _ror13_hash(b"op_xor")
    h_add = _ror13_hash(b"op_add")
    h_rot = _ror13_hash(b"op_rot")
    h_djb = _djb2(b"BYT3LAB_L3_GATE")

    return f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{_c_byte_array("expected_vec", bytes(expected))}

typedef uint8_t (*op_fn)(uint8_t, size_t);

static uint32_t ror13_hash(const char *s) {{
    uint32_t h = 0;
    while (*s) {{
        h = (h >> 13) | (h << 19);
        h += (uint8_t)(*s++);
    }}
    return h;
}}

static uint32_t djb2_hash(const char *s) {{
    uint32_t h = 5381u;
    while (*s) {{
        h = ((h << 5) + h) + (uint8_t)(*s++);
    }}
    return h;
}}

static uint8_t fn_xor(uint8_t b, size_t idx) {{ (void)idx; return (uint8_t)(b ^ 0x5Au); }}
static uint8_t fn_add(uint8_t b, size_t idx) {{ return (uint8_t)((b + 0x13u + (idx & 7u)) & 0xFFu); }}
static uint8_t fn_rot(uint8_t b, size_t idx) {{ (void)idx; return (uint8_t)(((b << 3) | (b >> 5)) & 0xFFu); }}

struct DispatchEntry {{
    uint32_t hash;
    op_fn fn;
}};

static const struct DispatchEntry k_table[3] = {{
    {{ 0x{h_xor:08x}u, fn_xor }},
    {{ 0x{h_add:08x}u, fn_add }},
    {{ 0x{h_rot:08x}u, fn_rot }},
}};

static op_fn resolve_api_hash(uint32_t target_hash) {{
    for (size_t i = 0; i < 3; ++i) {{
        if (k_table[i].hash == target_hash) return k_table[i].fn;
    }}
    return NULL;
}}

static int verify_token_flattened(const char *token) {{
    size_t n = strlen(token);
    if (n != sizeof(expected_vec)) return 0;

    uint8_t work[sizeof(expected_vec)];
    memcpy(work, token, n);

    /* Control-Flow Flattening state machine */
    uint32_t state = 0x11u;
    int match = 1;
    op_fn f = NULL;

    while (state != 0xFFu) {{
        switch (state) {{
            case 0x11u:
                if (djb2_hash("BYT3LAB_L3_GATE") == 0x{h_djb:08x}u) {{
                    state = 0x22u;
                }} else {{
                    state = 0xEEu;
                }}
                break;
            case 0x22u:
                f = resolve_api_hash(ror13_hash("op_xor"));
                for (size_t i = 0; i < n && f; ++i) work[i] = f(work[i], i);
                state = 0x33u;
                break;
            case 0x33u:
                f = resolve_api_hash(ror13_hash("op_add"));
                for (size_t i = 0; i < n && f; ++i) work[i] = f(work[i], i);
                state = 0x44u;
                break;
            case 0x44u:
                f = resolve_api_hash(ror13_hash("op_rot"));
                for (size_t i = 0; i < n && f; ++i) work[i] = f(work[i], i);
                state = 0x55u;
                break;
            case 0x55u:
                for (size_t i = 0; i < n; ++i) {{
                    if (work[i] != expected_vec[i]) match = 0;
                }}
                state = 0xFFu;
                break;
            default:
                match = 0;
                state = 0xFFu;
                break;
        }}
    }}
    return match;
}}

int main(int argc, char **argv) {{
    if (argc == 3 && strcmp(argv[1], "--token") == 0) {{
        if (verify_token_flattened(argv[2])) {{
            printf("ACCESS GRANTED: %s\\n", argv[2]);
            return 0;
        }}
        printf("ACCESS DENIED\\n");
        return 1;
    }}
    printf("byt3-lab lvl3 dispatch lab. Usage: --token <candidate>\\n");
    return 0;
}}
"""


def _lvl4_source() -> str:
    # Master salt embedded in binary; per-file RC4 key = derive_key(master_salt, nonce[8])
    salt = b"B3T3_M4ST3R_S4LT"
    # Hide the dummy vault_03.txt plaintext slightly with simple XOR 0x2A so strings alone
    # doesn't hand away the answer before the learner reverses B3TX & writes a decryptor!
    vault3_plain = f"PROJECT: TRAINING VAULT\nSECRET_RECOVERY_FLAG={_ANS_LVL4}\nSTATUS: ARCHIVED\n".encode("ascii")
    vault3_masked = bytes(b ^ 0x2A for b in vault3_plain)

    return f"""/* Safe self-contained behavioral file-transform training lab (lvl4).
 * SAFETY GUARANTEE: Hardcoded to ONLY create a brand-new empty temp folder
 * (/tmp/byt3lab_sim_XXXXXX on Linux, %TEMP%\\byt3lab_sim_... on Windows),
 * create 3 dummy .txt files inside it, and transform ONLY those 3 dummy files.
 * Never accepts user paths and never touches existing files.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <unistd.h>
#endif

{_c_byte_array("k_master_salt", salt)}
{_c_byte_array("k_vault3_masked", vault3_masked)}

static void derive_file_key(const uint8_t nonce[8], uint8_t out_key[16]) {{
    for (int i = 0; i < 16; ++i) {{
        uint8_t n = nonce[i & 7];
        uint8_t s = k_master_salt[i];
        out_key[i] = (uint8_t)(((s ^ n) + (uint8_t)(i * 17u)) & 0xFFu);
    }}
}}

static void rc4_stream(const uint8_t *key, size_t klen,
                       const uint8_t *in, uint8_t *out, size_t len) {{
    uint8_t s[256];
    for (int i = 0; i < 256; ++i) s[i] = (uint8_t)i;
    unsigned int j = 0;
    for (int i = 0; i < 256; ++i) {{
        j = (j + s[i] + key[i % klen]) & 0xFFu;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }}
    unsigned int i = 0;
    j = 0;
    for (size_t n = 0; n < len; ++n) {{
        i = (i + 1u) & 0xFFu;
        j = (j + s[i]) & 0xFFu;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        out[n] = in[n] ^ s[(s[i] + s[j]) & 0xFFu];
    }}
}}

static void fill_nonce(uint8_t nonce[8], uint32_t salt_idx) {{
#ifndef _WIN32
    FILE *ur = fopen("/dev/urandom", "rb");
    if (ur && fread(nonce, 1, 8, ur) == 8) {{
        fclose(ur);
        return;
    }}
    if (ur) fclose(ur);
#endif
    uint32_t seed = (uint32_t)time(NULL) ^ (salt_idx * 0x9E3779B9u);
    for (int i = 0; i < 8; ++i) {{
        seed = seed * 1664525u + 1013904223u;
        nonce[i] = (uint8_t)(seed >> 24);
    }}
}}

static int write_raw(const char *path, const uint8_t *buf, size_t len) {{
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t w = fwrite(buf, 1, len, f);
    fclose(f);
    return w == len;
}}

static int transform_dummy_file(const char *dir, const char *stem,
                                const uint8_t *plain, size_t len, uint32_t idx) {{
    char plain_path[512];
    char enc_path[512];
    snprintf(plain_path, sizeof(plain_path), "%s/%s.txt", dir, stem);
    snprintf(enc_path, sizeof(enc_path), "%s/%s.b3tx", dir, stem);

    if (!write_raw(plain_path, plain, len)) return 0;

    /* Read back dummy file (visible in strace!) */
    FILE *rf = fopen(plain_path, "rb");
    if (!rf) return 0;
    uint8_t *in_buf = (uint8_t *)malloc(len);
    uint8_t *out_buf = (uint8_t *)malloc(len);
    if (!in_buf || !out_buf) {{ free(in_buf); free(out_buf); fclose(rf); return 0; }}
    size_t r = fread(in_buf, 1, len, rf);
    fclose(rf);
    if (r != len) {{ free(in_buf); free(out_buf); return 0; }}

    uint8_t nonce[8];
    uint8_t fkey[16];
    fill_nonce(nonce, idx);
    derive_file_key(nonce, fkey);
    rc4_stream(fkey, sizeof(fkey), in_buf, out_buf, len);

    /* Custom B3TX container header (20 bytes):
     * [0..3]  "B3TX"
     * [4..5]  version = 1 (LE)
     * [6..7]  flags   = 1 (LE)
     * [8..15] nonce (8 bytes)
     * [16..19] original size (uint32 LE)
     */
    uint8_t hdr[20];
    hdr[0] = 'B'; hdr[1] = '3'; hdr[2] = 'T'; hdr[3] = 'X';
    hdr[4] = 1; hdr[5] = 0;
    hdr[6] = 1; hdr[7] = 0;
    memcpy(hdr + 8, nonce, 8);
    uint32_t sz32 = (uint32_t)len;
    hdr[16] = (uint8_t)(sz32 & 0xFFu);
    hdr[17] = (uint8_t)((sz32 >> 8) & 0xFFu);
    hdr[18] = (uint8_t)((sz32 >> 16) & 0xFFu);
    hdr[19] = (uint8_t)((sz32 >> 24) & 0xFFu);

    FILE *wf = fopen(enc_path, "wb");
    if (!wf) {{ free(in_buf); free(out_buf); return 0; }}
    fwrite(hdr, 1, sizeof(hdr), wf);
    fwrite(out_buf, 1, len, wf);
    fclose(wf);

    remove(plain_path);
    free(in_buf);
    free(out_buf);
    return 1;
}}

int main(int argc, char **argv) {{
    if (argc < 2 || strcmp(argv[1], "--simulate") != 0) {{
        printf("byt3-lab lvl4 safe behavioral vault lab.\\n");
        printf("Run with --simulate to create a fresh temp sandbox dir and transform 3 dummy files.\\n");
        return 0;
    }}

    char dir_path[256];
#ifdef _WIN32
    char tmp_root[200];
    GetTempPathA(sizeof(tmp_root), tmp_root);
    snprintf(dir_path, sizeof(dir_path), "%sbyt3lab_sim_%lu", tmp_root, (unsigned long)GetTickCount());
    if (_mkdir(dir_path) != 0) {{ fprintf(stderr, "mkdir failed\\n"); return 1; }}
#else
    strcpy(dir_path, "/tmp/byt3lab_sim_XXXXXX");
    if (!mkdtemp(dir_path)) {{ perror("mkdtemp"); return 1; }}
#endif

    const char *doc1 = "BYT3LAB DUMMY REPORT 01\\nQuarter: Q4\\nValue: 1024\\n";
    const char *doc2 = "BYT3LAB DUMMY LEDGER 02\\nAccount: LAB-009\\nBalance: 4096\\n";
    uint8_t doc3[sizeof(k_vault3_masked)];
    for (size_t i = 0; i < sizeof(k_vault3_masked); ++i) {{
        doc3[i] = (uint8_t)(k_vault3_masked[i] ^ 0x2Au);
    }}

    transform_dummy_file(dir_path, "doc_01", (const uint8_t *)doc1, strlen(doc1), 1);
    transform_dummy_file(dir_path, "ledger_02", (const uint8_t *)doc2, strlen(doc2), 2);
    transform_dummy_file(dir_path, "vault_03", doc3, sizeof(doc3), 3);

    char note_path[512];
    snprintf(note_path, sizeof(note_path), "%s/TRAINING_NOTE.txt", dir_path);
    const char *note =
        "byt3-lab Level 4 Safe Simulation Complete.\\n"
        "3 synthetic dummy files were transformed into .b3tx containers inside this temp directory.\\n"
        "Your mission: reverse the B3TX header, key derivation, and RC4 stream in Binary Ninja/Ghidra,\\n"
        "then write a decryptor to recover vault_03.b3tx!\\n";
    write_raw(note_path, (const uint8_t *)note, strlen(note));

    printf("SIMULATION_DIR=%s\\n", dir_path);
    printf("Created & transformed 3 dummy files (*.b3tx). Inspect with strace/xxd and write your decryptor!\\n");
    return 0;
}}
"""


def _lvl5_source() -> str:
    payload_key = b"VTabl3#AntiDbg!"
    payload_enc = _rc4(payload_key, _ANS_LVL5.encode("ascii"))
    key_init = "\n".join(f"        key[{i}] = 0x{b:02x};" for i, b in enumerate(payload_key))

    return f"""#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

#ifdef _WIN32
#include <windows.h>
#else
#include <fstream>
#endif

{_c_byte_array("k_packed_payload", payload_enc)}

static bool is_under_debugger() {{
#ifdef _WIN32
    return IsDebuggerPresent() != 0;
#else
    std::ifstream st("/proc/self/status");
    std::string line;
    while (std::getline(st, line)) {{
        if (line.rfind("TracerPid:", 0) == 0) {{
            int pid = std::atoi(line.c_str() + 10);
            return pid != 0;
        }}
    }}
    return false;
#endif
}}

class Stage {{
public:
    virtual ~Stage() = default;
    virtual const char* label() const = 0;         // vtable slot +0x10 (after dtor)
    virtual uint32_t tag() const = 0;              // vtable slot +0x18
    virtual std::string finalize(bool show) const = 0; // vtable slot +0x20
}};

class DecoyStage final : public Stage {{
public:
    const char* label() const override {{ return "decoy"; }}
    uint32_t tag() const override {{ return 0xDEADBEEFu; }}
    std::string finalize(bool show) const override {{
        (void)show;
        return "DEBUGGER_DETECTED_DECOY_PATH";
    }}
}};

class PayloadStage final : public Stage {{
public:
    const char* label() const override {{ return "payload"; }}
    uint32_t tag() const override {{ return 0x51A6E005u; }}
    std::string finalize(bool show) const override {{
        volatile uint8_t key[{len(payload_key)}];
{key_init}
        uint8_t s[256];
        for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
        unsigned int j = 0;
        for (int i = 0; i < 256; ++i) {{
            j = (j + s[i] + key[i % sizeof(key)]) & 0xFFu;
            uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        }}
        std::string out(sizeof(k_packed_payload), '\\0');
        unsigned int i = 0;
        j = 0;
        for (size_t n = 0; n < sizeof(k_packed_payload); ++n) {{
            i = (i + 1u) & 0xFFu;
            j = (j + s[i]) & 0xFFu;
            uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
            out[n] = static_cast<char>(k_packed_payload[n] ^ s[(s[i] + s[j]) & 0xFFu]);
        }}
        if (!show) {{
            return "UNPACKED_OK (pass --reveal or inspect memory after bypassing anti-debug)";
        }}
        return out;
    }}
}};

__attribute__((noinline))
static std::string dispatch_stage(const Stage* obj, bool show) {{
    /* Forces indirect virtual calls via vtable in stripped -O2 disassembly */
    volatile uint32_t t = obj->tag();
    (void)t;
    return obj->finalize(show);
}}

int main(int argc, char** argv) {{
    bool reveal = (argc > 1 && std::strcmp(argv[1], "--reveal") == 0);
    std::unique_ptr<Stage> stage;
    if (is_under_debugger()) {{
        stage = std::make_unique<DecoyStage>();
    }} else {{
        stage = std::make_unique<PayloadStage>();
    }}
    std::string res = dispatch_stage(stage.get(), reveal);
    std::printf("[%s] %s\\n", stage->label(), res.c_str());
    return 0;
}}
"""


def _compile_source(
    compiler: str, src_text: str, ext: str, flags: list[str], out_name: str
) -> bytes | None:
    with tempfile.TemporaryDirectory(prefix="byt3lab_real_") as tmp:
        src_file = Path(tmp) / f"main.{ext}"
        out_file = Path(tmp) / out_name
        src_file.write_text(src_text, encoding="utf-8")
        proc = subprocess.run(
            [compiler, *flags, str(src_file), "-o", str(out_file)],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not out_file.exists():
            return None
        return out_file.read_bytes()


def build_realistic_suite() -> tuple[list[tuple[str, bytes, dict[str, Any]]], dict[str, dict[str, Any]]]:
    """Compile the 5-level realistic ELF64 & PE64 suite using available compilers."""
    gcc = shutil.which("gcc")
    gpp = shutil.which("g++")
    mingw_gcc = shutil.which("x86_64-w64-mingw32-gcc")
    mingw_gpp = shutil.which("x86_64-w64-mingw32-g++")

    artifacts: list[tuple[str, bytes, dict[str, Any]]] = []
    specs_map: dict[str, dict[str, Any]] = {}

    builders: tuple[tuple[str, str, str, bool], ...] = (
        ("lvl1", "lvl1_triage", _lvl1_source(), False),
        ("lvl2", "lvl2_config_obf", _lvl2_source(), False),
        ("lvl3", "lvl3_dispatch", _lvl3_source(), False),
        ("lvl4", "lvl4_vault_sim", _lvl4_source(), False),
        ("lvl5", "lvl5_antidebug_vtable", _lvl5_source(), True),
    )

    spec_by_lvl = {s.level: s for s in LEVEL_SPECS}

    for lvl, stem, src, is_cpp in builders:
        spec = spec_by_lvl[lvl]
        built_files: list[str] = []

        # Native Linux ELF64 (-O2 -s stripped)
        linux_cc = gpp if is_cpp else gcc
        if linux_cc:
            flags = ["-std=c++17", "-O2", "-s", "-Wall", "-Wextra"] if is_cpp else ["-O2", "-s", "-Wall", "-Wextra"]
            blob = _compile_source(linux_cc, src, "cpp" if is_cpp else "c", flags, f"{stem}_elf64")
            if blob:
                fname = f"{stem}_elf64"
                built_files.append(fname)
                artifacts.append(
                    (
                        fname,
                        blob,
                        {
                            "kind": "ELF64",
                            "level": lvl,
                            "source": f"{Path(linux_cc).name} -O2 -s",
                            "description": spec.title,
                            "corrupted": False,
                        },
                    )
                )

        # Windows PE64 (-O2 -s stripped via mingw-w64)
        win_cc = mingw_gpp if is_cpp else mingw_gcc
        if win_cc:
            flags = (
                ["-std=c++17", "-O2", "-s", "-static-libgcc", "-static-libstdc++", "-Wall", "-Wextra"]
                if is_cpp
                else ["-O2", "-s", "-Wall", "-Wextra"]
            )
            blob = _compile_source(win_cc, src, "cpp" if is_cpp else "c", flags, f"{stem}_pe64.exe")
            if blob:
                fname = f"{stem}_pe64.exe"
                built_files.append(fname)
                artifacts.append(
                    (
                        fname,
                        blob,
                        {
                            "kind": "PE64",
                            "level": lvl,
                            "source": f"{Path(win_cc).name} -O2 -s",
                            "description": f"{spec.title} (نسخة PE64 لويندوز)",
                            "corrupted": False,
                        },
                    )
                )

        specs_map[lvl] = {
            "level": spec.level,
            "title": spec.title,
            "difficulty": spec.difficulty,
            "techniques": list(spec.techniques),
            "tools": list(spec.tools),
            "mission": spec.mission,
            "answer_hint": spec.answer_hint,
            "answer_sha256": spec.answer_sha256,
            "runnable_note": spec.runnable_note,
            "files": built_files,
        }

    return artifacts, specs_map
