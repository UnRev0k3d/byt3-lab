"""Safe, reproducible synthetic binary generator for byt3-lab testing and learning.

All generated files are 100% benign (non-executable data/benign hello programs)
designed to exercise binary parsing, entropy, UTF-16LE strings, XOR, and bounds checks.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import secrets
import shutil
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from core.casebook import seal_case
from core.config import LabConfig
from core.dynamic_samples import build_dynamic_suite
from core.realistic_samples import build_realistic_suite


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _make_high_entropy(length: int, seed: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(length))


def _xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def build_synthetic_elf64(
    entry: int = 0x401000,
    with_suspicious: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Craft a standards-compliant ELF64 (little-endian x86-64) entirely in Python."""
    # Section payloads
    text_data = (b"\x90" * 128) + b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05" + (b"\x90" * 119)
    rodata_parts = [
        b"byt3-lab synthetic ELF64 sample\x00",
        b"http://telemetry.example.test/ping\x00",
        b"C:\\Users\\analyst\\notes.txt\x00",
        "cmd.exe /c whoami".encode("utf-16le") + b"\x00\x00",
    ]
    rodata_data = b"".join(rodata_parts).ljust(256, b"\x00")

    sections_spec: list[dict[str, Any]] = [
        {"name": ".text", "type": 1, "flags": 0x6, "flags_str": "rx", "vaddr": 0x401000, "data": text_data},
        {"name": ".rodata", "type": 1, "flags": 0x2, "flags_str": "r", "vaddr": 0x402000, "data": rodata_data},
    ]

    if with_suspicious:
        rwx_data = _make_high_entropy(4096, seed=0xB373)
        xor_plain = b"SECRET_BEACON_CONFIG_42=http://c2.example.test/stage1"
        xor_data = _xor_bytes(xor_plain, 0x5A).ljust(128, b"\x5a")
        sections_spec.extend(
            [
                {"name": ".rwxpack", "type": 1, "flags": 0x7, "flags_str": "rwx", "vaddr": 0x403000, "data": rwx_data},
                {"name": ".xorblob", "type": 1, "flags": 0x2, "flags_str": "r", "vaddr": 0x405000, "data": xor_data},
                {"name": ".bss", "type": 8, "flags": 0x3, "flags_str": "rw", "vaddr": 0x406000, "data": b"", "nobits_size": 0x1000},
            ]
        )

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")
    name_offsets: dict[str, int] = {}
    for sec in sections_spec:
        name_offsets[sec["name"]] = len(shstrtab)
        shstrtab.extend(sec["name"].encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    # Layout: [ELF64 Ehdr: 64 bytes] [Section contents...] [Shdr table] [Optional overlay]
    ehdr_size = 64
    cursor = ehdr_size
    body = bytearray()
    sec_meta: list[dict[str, Any]] = []

    shdrs: list[bytes] = [b"\x00" * 64]  # index 0 = SHT_NULL

    for sec in sections_spec:
        is_nobits = sec["type"] == 8
        raw = sec["data"]
        file_off = cursor
        sh_size = sec.get("nobits_size", len(raw)) if is_nobits else len(raw)
        if not is_nobits:
            body.extend(raw)
            cursor += len(raw)
        shdr = struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[sec["name"]],  # sh_name
            sec["type"],                # sh_type
            sec["flags"],               # sh_flags
            sec["vaddr"],               # sh_addr
            file_off,                   # sh_offset
            sh_size,                    # sh_size
            0,                          # sh_link
            0,                          # sh_info
            16,                         # sh_addralign
            0,                          # sh_entsize
        )
        shdrs.append(shdr)
        sec_meta.append(
            {
                "name": sec["name"],
                "offset": file_off,
                "size": 0 if is_nobits else len(raw),
                "vsize": sh_size,
                "vaddr": sec["vaddr"],
                "flags": sec["flags_str"],
                "nobits": is_nobits,
                "entropy": 0.0 if is_nobits else shannon_entropy(raw),
            }
        )

    # Append .shstrtab section
    shstrtab_off = cursor
    body.extend(shstrtab)
    cursor += len(shstrtab)
    shstrndx = len(shdrs)
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            shstrtab_name_off,
            3,  # SHT_STRTAB
            0,
            0,
            shstrtab_off,
            len(shstrtab),
            0,
            0,
            1,
            0,
        )
    )
    sec_meta.append(
        {
            "name": ".shstrtab",
            "offset": shstrtab_off,
            "size": len(shstrtab),
            "vsize": len(shstrtab),
            "vaddr": 0,
            "flags": "",
            "nobits": False,
            "entropy": shannon_entropy(bytes(shstrtab)),
        }
    )

    shoff = cursor
    sh_table = b"".join(shdrs)
    overlay = (b"OVERLAY_MARKER_BYT3LAB_" + _make_high_entropy(256, seed=0x9001)) if with_suspicious else b""

    e_ident = (
        b"\x7fELF"
        b"\x02"  # ELFCLASS64
        b"\x01"  # ELFDATA2LSB
        b"\x01"  # EV_CURRENT
        b"\x00"  # ELFOSABI_NONE
        + b"\x00" * 8
    )
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,              # e_type = ET_EXEC
        62,             # e_machine = EM_X86_64
        1,              # e_version
        entry,          # e_entry
        0,              # e_phoff
        shoff,          # e_shoff
        0,              # e_flags
        64,             # e_ehsize
        56,             # e_phentsize
        0,              # e_phnum
        64,             # e_shentsize
        len(shdrs),     # e_shnum
        shstrndx,       # e_shstrndx
    )

    blob = ehdr + bytes(body) + sh_table + overlay
    meta = {
        "kind": "ELF64",
        "bits": 64,
        "endian": "little",
        "machine": 62,
        "entry": entry,
        "sections": sec_meta,
        "expected_ascii": ["http://telemetry.example.test/ping"],
        "expected_utf16le": ["cmd.exe /c whoami"],
        "has_high_entropy": with_suspicious,
        "has_rwx": with_suspicious,
        "has_overlay": bool(overlay),
        "xor_key": 0x5A if with_suspicious else None,
    }
    return blob, meta


def build_synthetic_pe64() -> tuple[bytes, dict[str, Any]]:
    """Craft a valid synthetic PE32+ (x86-64 Windows PE) entirely in Python."""
    e_lfanew = 0x80
    dos_header = bytearray(e_lfanew)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    # Section data (aligned to FileAlignment = 0x200)
    text_raw = (b"\x90" * 64 + b"\xc3").ljust(0x200, b"\x00")
    rdata_content = (
        b"byt3-lab synthetic PE32+ sample\x00"
        b"http://update.example.test/check\x00"
        + "powershell.exe -nop".encode("utf-16le")
        + b"\x00\x00"
    )
    rdata_raw = rdata_content.ljust(0x200, b"\x00")
    packed_raw = _make_high_entropy(0x1000, seed=0x5EED)

    sections = [
        {
            "name": ".text",
            "vsize": 0x100,
            "vaddr": 0x1000,
            "offset": 0x200,
            "size": len(text_raw),
            "chars": 0x60000020,  # MEM_READ | MEM_EXECUTE | CNT_CODE
            "flags": "rx",
            "data": text_raw,
        },
        {
            "name": ".rdata",
            "vsize": len(rdata_content),
            "vaddr": 0x2000,
            "offset": 0x400,
            "size": len(rdata_raw),
            "chars": 0x40000040,  # MEM_READ | CNT_INITIALIZED_DATA
            "flags": "r",
            "data": rdata_raw,
        },
        {
            "name": ".packed",
            "vsize": 0x2000,  # larger virtual size than raw size (classic packer clue)
            "vaddr": 0x3000,
            "offset": 0x600,
            "size": len(packed_raw),
            "chars": 0xE0000060,  # MEM_READ | MEM_WRITE | MEM_EXECUTE
            "flags": "rwx",
            "data": packed_raw,
        },
    ]

    pe_sig = b"PE\x00\x00"
    size_opt = 0xF0  # Standard PE32+ Optional Header size (112 + 16*8)
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,         # Machine = AMD64
        len(sections),  # NumberOfSections
        0x67000000,     # TimeDateStamp
        0,              # PointerToSymbolTable
        0,              # NumberOfSymbols
        size_opt,       # SizeOfOptionalHeader
        0x0022,         # Characteristics = EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    entry_rva = 0x1000
    opt_fixed = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x020B,         # Magic = PE32+
        14, 0,          # Linker version
        len(text_raw),  # SizeOfCode
        len(rdata_raw), # SizeOfInitializedData
        0,              # SizeOfUninitializedData
        entry_rva,      # AddressOfEntryPoint
        0x1000,         # BaseOfCode
        0x140000000,    # ImageBase
        0x1000,         # SectionAlignment
        0x200,          # FileAlignment
        6, 0,           # OS version
        0, 0,           # Image version
        6, 0,           # Subsystem version
        0,              # Win32VersionValue
        0x5000,         # SizeOfImage
        0x200,          # SizeOfHeaders
        0,              # CheckSum
        3,              # Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI
        0x8160,         # DllCharacteristics
        0x100000,       # SizeOfStackReserve
        0x1000,         # SizeOfStackCommit
        0x100000,       # SizeOfHeapReserve
        0x1000,         # SizeOfHeapCommit
        0,              # LoaderFlags
        16,             # NumberOfRvaAndSizes
    )
    data_dirs = b"\x00" * (16 * 8)
    opt_header = opt_fixed + data_dirs
    assert len(opt_header) == size_opt

    sec_table = bytearray()
    sec_meta: list[dict[str, Any]] = []
    for s in sections:
        name_bytes = s["name"].encode("ascii").ljust(8, b"\x00")[:8]
        sec_table.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name_bytes,
                s["vsize"],
                s["vaddr"],
                s["size"],
                s["offset"],
                0,
                0,
                0,
                0,
                s["chars"],
            )
        )
        sec_meta.append(
            {
                "name": s["name"],
                "offset": s["offset"],
                "size": s["size"],
                "vsize": s["vsize"],
                "vaddr": s["vaddr"],
                "flags": s["flags"],
                "entropy": shannon_entropy(s["data"]),
            }
        )

    headers = bytes(dos_header) + pe_sig + coff + opt_header + bytes(sec_table)
    assert len(headers) <= 0x200
    headers_padded = headers.ljust(0x200, b"\x00")

    overlay = b"PE_OVERLAY_BYT3LAB_" + _make_high_entropy(256, seed=0xCAFE)
    blob = headers_padded + text_raw + rdata_raw + packed_raw + overlay

    meta = {
        "kind": "PE64",
        "bits": 64,
        "endian": "little",
        "machine": 0x8664,
        "entry": entry_rva,
        "e_lfanew": e_lfanew,
        "sections": sec_meta,
        "expected_ascii": ["http://update.example.test/check"],
        "expected_utf16le": ["powershell.exe -nop"],
        "has_high_entropy": True,
        "has_rwx": True,
        "has_overlay": True,
    }
    return blob, meta


def _parse_basic_elf64_meta(blob: bytes) -> dict[str, Any]:
    e_type, machine, _ver, entry, _phoff, shoff = struct.unpack_from("<HHIQQQ", blob, 16)
    return {
        "kind": "ELF64",
        "bits": 64,
        "endian": "little",
        "e_type": e_type,
        "machine": machine,
        "entry": entry,
        "shoff": shoff,
    }


def _parse_basic_pe64_meta(blob: bytes) -> dict[str, Any]:
    lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    machine, num_sections = struct.unpack_from("<HH", blob, lfanew + 4)
    entry_rva = struct.unpack_from("<I", blob, lfanew + 24 + 16)[0]
    return {
        "kind": "PE64",
        "bits": 64,
        "endian": "little",
        "machine": machine,
        "num_sections": num_sections,
        "e_lfanew": lfanew,
        "entry": entry_rva,
    }


def _try_compile_hello(compiler_path: str, flags: list[str], out_name: str = "hello") -> bytes | None:
    src = (
        "#include <stdio.h>\n"
        "#define KEY 0x5A\n"
        "static int twice(int x) { return x * 2; }\n"
        "int main(void) {\n"
        '    puts("byt3-lab training sample");\n'
        '    printf("byt3-lab safe hello key=%d twice=%d\\n", KEY, twice(21));\n'
        "    return 0;\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory(prefix="byt3lab_smp_") as tmp:
        c_file = Path(tmp) / "hello.c"
        out_file = Path(tmp) / out_name
        c_file.write_text(src, encoding="utf-8")
        proc = subprocess.run(
            [compiler_path, *flags, str(c_file), "-o", str(out_file)],
            capture_output=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0 or not out_file.exists():
            return None
        return out_file.read_bytes()


def generate_samples(cfg: LabConfig, force: bool = False, suite: bool = True) -> int:
    """Build the samples. suite=False builds only the parser fixtures (no exercises)."""
    out_dir = cfg.samples_dir
    manifest_path = out_dir / "manifest.json"
    if manifest_path.exists() and not force and load_samples_manifest(cfg).get("cases") is not None:
        print(f"العينات موجودة مسبقاً في: {out_dir}")
        print("استخدم --force لإعادة التوليد، أو ./byt3lab samples list لعرضها.")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    gcc = shutil.which("gcc")
    manifest: dict[str, Any] = {"samples": {}}

    def write_sample(filename: str, data: bytes, info: dict[str, Any]) -> None:
        fpath = out_dir / filename
        fpath.write_bytes(data)
        try:
            os.chmod(fpath, 0o644)  # Always non-executable for safety
        except OSError:
            pass
        manifest["samples"][filename] = {
            "path": str(fpath),
            "size": len(data),
            "hashes": _hashes(data),
            **info,
        }

    # 1. safe_elf64_hello (real gcc -g if available, else synthetic)
    hello_blob = _try_compile_hello(gcc, ["-g", "-O0", "-Wall", "-Wextra"]) if gcc else None
    if hello_blob:
        write_sample(
            "safe_elf64_hello",
            hello_blob,
            {
                **_parse_basic_elf64_meta(hello_blob),
                "source": "gcc -g -O0",
                "program": True,
                "clean": True,
                "description": "ملف ELF64 مترجم فعلياً مع رموز التنقيح (-g) لمقارنته بـ readelf",
                "corrupted": False,
            },
        )
    else:
        syn_blob, syn_meta = build_synthetic_elf64(with_suspicious=False)
        write_sample(
            "safe_elf64_hello",
            syn_blob,
            {**syn_meta, "source": "synthetic", "description": "ملف ELF64 سليم مولّد ببايثون", "corrupted": False},
        )

    # 2. safe_elf64_stripped_o2
    stripped_blob = _try_compile_hello(gcc, ["-O2", "-s", "-Wall", "-Wextra"]) if gcc else None
    if stripped_blob:
        write_sample(
            "safe_elf64_stripped_o2",
            stripped_blob,
            {
                **_parse_basic_elf64_meta(stripped_blob),
                "source": "gcc -O2 -s",
                "program": True,
                "clean": True,
                "description": "نفس البرنامج بعد التحسين والتجريد (-O2 -s) لدرس المترجم",
                "corrupted": False,
            },
        )

    # 3. safe_elf64_suspicious (deterministic: RWX, high entropy, XOR, UTF-16LE, .bss, overlay)
    elf_susp, elf_meta = build_synthetic_elf64(with_suspicious=True)
    write_sample(
        "safe_elf64_suspicious",
        elf_susp,
        {
            **elf_meta,
            "source": "synthetic",
            "description": "ملف ELF64 آمن يحوي قسم RWX عالي الإنتروبيا، نصوص UTF-16LE، بيانات XOR، قسم .bss، وOverlay",
            "corrupted": False,
        },
    )

    # 4. safe_pe64_synthetic.exe (valid PE32+ built in pure Python)
    pe_blob, pe_meta = build_synthetic_pe64()
    write_sample(
        "safe_pe64_synthetic.exe",
        pe_blob,
        {
            **pe_meta,
            "source": "synthetic",
            "description": "ملف PE32+ (ويندوز 64-bit) آمن يحوي 3 أقسام، إنتروبيا عالية، نصوص UTF-16LE، وOverlay",
            "corrupted": False,
        },
    )

    # 4b. safe_pe64_hello.exe (real PE32+ compiled via mingw-w64 when installed)
    mingw = shutil.which("x86_64-w64-mingw32-gcc")
    pe_hello_blob = (
        _try_compile_hello(mingw, ["-O2", "-Wall", "-Wextra"], out_name="hello.exe")
        if mingw
        else None
    )
    if pe_hello_blob:
        write_sample(
            "safe_pe64_hello.exe",
            pe_hello_blob,
            {
                **_parse_basic_pe64_meta(pe_hello_blob),
                "source": "x86_64-w64-mingw32-gcc -O2",
                "program": True,
                "clean": True,
                "description": "ملف PE32+ (ويندوز 64-bit) مترجم فعلياً بـ mingw-w64 مع استيرادات DLL حقيقية",
                "corrupted": False,
            },
        )

    # 5. broken_truncated_100b.bin
    write_sample(
        "broken_truncated_100b.bin",
        elf_susp[:100],
        {
            "kind": "ELF64",
            "source": "synthetic-broken",
            "description": "ملف ELF مقطوع عند 100 بايت لاختبار عدم الانهيار",
            "corrupted": True,
        },
    )

    # 6. broken_bad_pe_lfanew.bin
    bad_pe = bytearray(128)
    bad_pe[0:2] = b"MZ"
    struct.pack_into("<I", bad_pe, 0x3C, 0x7FFFFFFF)
    write_sample(
        "broken_bad_pe_lfanew.bin",
        bytes(bad_pe),
        {
            "kind": "PE",
            "source": "synthetic-broken",
            "description": "ملف MZ بقيمة e_lfanew خارج حدود الملف (0x7FFFFFFF) لاختبار فحص الحدود",
            "corrupted": True,
        },
    )

    # 7 & 8. Edge cases: empty & tiny (< 4 bytes)
    write_sample(
        "empty.bin",
        b"",
        {
            "kind": "unknown",
            "source": "synthetic-edge",
            "description": "ملف فارغ (0 بايت) لاختبار حالات الحافة",
            "corrupted": True,
        },
    )
    write_sample(
        "tiny_3b.bin",
        b"\x7fEL",
        {
            "kind": "unknown",
            "source": "synthetic-edge",
            "description": "ملف من 3 بايتات فقط لاختبار الترويسة الناقصة",
            "corrupted": True,
        },
    )

    # 9. Levels 1-5 (ELF64 + PE64) and 10. unknown PE64 samples; answers are random per build.
    level_artifacts, level_briefs, level_cases = build_realistic_suite() if suite else ([], {}, [])
    unknown_artifacts, unknown_cases = build_dynamic_suite() if suite else ([], [])
    for fname, blob, info in [*level_artifacts, *unknown_artifacts]:
        extra_meta = (
            _parse_basic_elf64_meta(blob)
            if info["kind"] == "ELF64"
            else _parse_basic_pe64_meta(blob)
        )
        write_sample(fname, blob, {**extra_meta, **info})
    manifest["levels"] = level_briefs
    manifest["cases"] = {case.cid: seal_case(case) for case in [*level_cases, *unknown_cases]}
    manifest["build_id"] = secrets.token_hex(8)

    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"تم توليد {len(manifest['samples'])} ملف تدريب آمن و {len(manifest['cases'])} قضية في: {out_dir}")
    for fname, meta in manifest["samples"].items():
        print(f"  - {fname:<32} ({meta['size']:>7} bytes) [{meta['kind']}] — {meta['description']}")
    if suite and not unknown_cases:
        print("تنبيه: mingw-w64 غير متاح، فلم تُبن العينات المجهولة (PE64).")
    print("الإجابات جديدة مع كل build. ابدأ بـ: ./byt3lab case list")
    return 0


def load_samples_manifest(cfg: LabConfig) -> dict[str, Any]:
    manifest_path = cfg.samples_dir / "manifest.json"
    if not manifest_path.exists():
        return {}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # The folder may have been copied from the computer that built it (Linux to the Windows VM)
    for name, meta in manifest.get("samples", {}).items():
        meta["path"] = str(cfg.samples_dir / name)
    return manifest


def list_samples(cfg: LabConfig) -> int:
    manifest = load_samples_manifest(cfg)
    samples = manifest.get("samples", {})
    if not samples:
        print("لم تُولّد العينات بعد. شغّل: ./byt3lab samples build")
        return 0
    print(f"=== العينات الاختبارية الآمنة ({cfg.samples_dir}) ===")
    print(f"{'الملف':<32} {'الحجم':<9} {'النوع':<9} {'المستوى':<8} {'SHA-256 (أول 12)'}")
    print("-" * 78)
    for fname, meta in samples.items():
        sha = meta.get("hashes", {}).get("sha256", "")[:12]
        lvl = str(meta.get("level", "-"))
        print(f"{fname:<32} {meta.get('size', 0):<9} {meta.get('kind', '?'):<9} {lvl:<8} {sha}")
    if manifest.get("levels"):
        print("\nلعرض مهام وأهداف المستويات الواقعية (بدون حرق الحل): ./byt3lab samples brief")
    return 0


def show_brief(cfg: LabConfig, level: str | None = None) -> int:
    manifest = load_samples_manifest(cfg)
    levels = manifest.get("levels", {})
    if not levels:
        print("لم تُولّد المستويات الواقعية بعد. شغّل أولاً: ./byt3lab samples build --force")
        return 1

    if level:
        key = level.strip().lower()
        if key.isdigit():
            key = f"lvl{key}"
        if key not in levels:
            print(f"خطأ: المستوى غير موجود: {level}. المتاح: {', '.join(levels.keys())}")
            return 2
        selected = [levels[key]]
    else:
        selected = list(levels.values())

    print("=== مهام المستويات الواقعية في byt3-lab (بدون حرق الحلول) ===")
    for item in selected:
        print("\n" + "-" * 72)
        print(f"[{item['level']}] {item['title']}  ({item['difficulty']})")
        print(f"  الملفات : {', '.join(item['files']) or 'غير مترجم (تأكد من gcc/mingw-w64)'}")
        print(f"  الأدوات : {', '.join(item['tools'])}")
        print("  التقنيات:")
        for t in item["techniques"]:
            print(f"    - {t}")
        print(f"  المهمة  : {item['mission']}")
        print(f"  المطلوب : {item['answer_hint']}")
        print(f"  ملاحظة  : {item['runnable_note']}")
        print(f"  الأسئلة : ./byt3lab case show {item['level']}")
        print(f"  للتحقق  : ./byt3lab verify challenge {item['level']} <YOUR_FLAG>")
    return 0


def clean_samples(cfg: LabConfig) -> int:
    if cfg.samples_dir.exists():
        shutil.rmtree(cfg.samples_dir)
        print(f"تم حذف العينات المولّدة: {cfg.samples_dir}")
    else:
        print("لا توجد عينات مولّدة لحذفها.")
    return 0
