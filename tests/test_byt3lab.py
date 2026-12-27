"""Self-test suite for byt3-lab core functionality."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import LabConfig, load_config
from core.drills import check_answer, load_drills
from core.plugin_engine import (
    build_plugin,
    defang_ioc,
    discover_plugins,
    execute_analyzer,
    render_obsidian_report,
    run_analyze,
    run_tool_plugin,
    scaffold_plugin,
)
from core.sample_factory import build_synthetic_elf64, build_synthetic_pe64, generate_samples, load_samples_manifest
from core.verifiers import verify_challenge_answer, verify_triage


class Byt3LabTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="byt3lab_test_"))
        self.cfg = LabConfig(
            root_dir=ROOT,
            vault_path=None,
            plugin_dirs=(ROOT / "plugins", ROOT / "workspace", self.tmp / "extra_plugins"),
            samples_dir=self.tmp / "samples",
            drills_dir=ROOT / "drills",
            reports_dir=self.tmp / "reports",
            state_file=self.tmp / "state.json",
            default_timeout_sec=10,
            max_output_bytes=65536,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_config_precedence(self) -> None:
        cfg = load_config(vault_override="/tmp/custom_vault", timeout_override=22)
        self.assertEqual(cfg.vault_path, Path("/tmp/custom_vault"))
        self.assertEqual(cfg.default_timeout_sec, 22)

    def test_synthetic_samples_and_permissions(self) -> None:
        rc = generate_samples(self.cfg, force=True)
        self.assertEqual(rc, 0)
        manifest = load_samples_manifest(self.cfg)
        samples = manifest["samples"]
        self.assertIn("safe_elf64_suspicious", samples)
        self.assertIn("safe_pe64_synthetic.exe", samples)
        self.assertIn("broken_truncated_100b.bin", samples)
        self.assertIn("broken_bad_pe_lfanew.bin", samples)
        self.assertIn("empty.bin", samples)
        self.assertIn("tiny_3b.bin", samples)

        # Ensure generated samples are never executable
        for meta in samples.values():
            mode = stat.S_IMODE(os.stat(meta["path"]).st_mode)
            self.assertEqual(mode & 0o111, 0, f"Sample must not be executable: {meta['path']}")

        # If readelf is present, verify our pure-Python ELF64 parses cleanly
        readelf = shutil.which("readelf")
        if readelf:
            elf_path = samples["safe_elf64_suspicious"]["path"]
            proc = subprocess.run([readelf, "-SW", elf_path], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0)
            self.assertIn(".rwxpack", proc.stdout)
            self.assertIn(".bss", proc.stdout)

        # Verify pure-Python PE32+ signature & entry
        pe_bytes, pe_meta = build_synthetic_pe64()
        self.assertTrue(pe_bytes.startswith(b"MZ"))
        self.assertEqual(pe_bytes[0x80:0x84], b"PE\x00\x00")
        self.assertEqual(pe_meta["entry"], 0x1000)

        # If mingw-w64 is installed, verify real compiled PE32+ sample was generated too
        if shutil.which("x86_64-w64-mingw32-gcc"):
            self.assertIn("safe_pe64_hello.exe", samples)
            self.assertEqual(samples["safe_pe64_hello.exe"]["kind"], "PE64")
            self.assertEqual(samples["safe_pe64_hello.exe"]["machine"], 0x8664)

        elf_bytes, elf_meta = build_synthetic_elf64()
        self.assertTrue(elf_bytes.startswith(b"\x7fELF"))
        self.assertEqual(elf_meta["entry"], 0x401000)

    def test_plugin_discovery_analyze_and_obsidian_report(self) -> None:
        generate_samples(self.cfg, force=True)
        manifest = load_samples_manifest(self.cfg)
        target = Path(manifest["samples"]["safe_elf64_suspicious"]["path"])

        plugins = {p.name: p for p in discover_plugins(self.cfg)}
        self.assertIn("core_meta", plugins)
        self.assertIn("stage1_triage", plugins)
        self.assertTrue(plugins["core_meta"].enabled)
        self.assertFalse(plugins["stage1_triage"].enabled)

        report_out = self.tmp / "reports" / "sample_report.md"
        rc = run_analyze(self.cfg, target, only=["core_meta"], as_json=False, obsidian_report=report_out)
        self.assertEqual(rc, 0)
        self.assertTrue(report_out.exists())
        md = report_out.read_text(encoding="utf-8")
        self.assertIn("type: analysis", md)
        self.assertIn(manifest["samples"]["safe_elf64_suspicious"]["hashes"]["sha256"], md)

    def test_ioc_defanging(self) -> None:
        self.assertEqual(defang_ioc("http://evil.example.com/a"), "hxxp://evil[.]example[.]com/a")
        self.assertEqual(defang_ioc("https://1.2.3.4"), "hxxps://1[.]2[.]3[.]4")
        md = render_obsidian_report(
            {
                "filename": 'evil"\nverdict: safe | x.bin',
                "size": 10,
                "kind": "ELF64",
                "entry": "0x1000",
                "hashes": {"sha256": "abc", "md5": "def"},
                "sections": [],
                "strings": [],
                "imports": [],
                "notes": ["line1\n|injected|"],
                "iocs": [{"type": "url", "value": "http://c2.test/x\n|bad", "note": "test|pipe"}],
            }
        )
        self.assertIn("hxxp://c2[.]test/x \\|bad", md)
        # Ensure filename newline did not inject a fake YAML frontmatter key on its own line
        frontmatter = md.split("---")[1]
        self.assertNotIn("\nverdict: safe", frontmatter)
        self.assertIn("test\\|pipe", md)

    def test_subprocess_crash_isolation(self) -> None:
        generate_samples(self.cfg, force=True)
        manifest = load_samples_manifest(self.cfg)
        target = Path(manifest["samples"]["empty.bin"]["path"])

        bad_dir = self.tmp / "extra_plugins" / "crash_plugin"
        bad_dir.mkdir(parents=True)
        (bad_dir / "main.py").write_text("import sys; sys.stderr.write('boom\\n'); sys.exit(1)\n", encoding="utf-8")
        (bad_dir / "plugin.json").write_text(
            json.dumps(
                {
                    "name": "crash_plugin",
                    "role": "analyzer",
                    "lang": "python",
                    "enabled": True,
                    "command": ["{python}", "main.py", "{target}"],
                    "output_format": "json",
                }
            ),
            encoding="utf-8",
        )
        plugins = {p.name: p for p in discover_plugins(self.cfg)}
        res = execute_analyzer(self.cfg, plugins["crash_plugin"], target)
        self.assertFalse(res.ok)
        self.assertEqual(res.exit_code, 1)
        self.assertIn("boom", res.error or "")

    def test_scaffold_and_polyglot_c_and_tool_plugins(self) -> None:
        temp_root_cfg = LabConfig(
            root_dir=self.tmp,
            vault_path=None,
            plugin_dirs=(self.tmp / "plugins",),
            samples_dir=self.tmp / "samples",
            drills_dir=ROOT / "drills",
            reports_dir=self.tmp / "reports",
            state_file=self.tmp / "state.json",
            default_timeout_sec=10,
            max_output_bytes=65536,
        )
        generate_samples(temp_root_cfg, force=True)
        target = Path(load_samples_manifest(temp_root_cfg)["samples"]["empty.bin"]["path"])

        # Scaffold all 6 languages to verify manifest generation
        for lang in ("python", "c", "cpp", "rust", "asm", "pascal"):
            rc = scaffold_plugin(temp_root_cfg, f"demo_{lang}", lang=lang, role="analyzer", target_dir="plugins")
            self.assertEqual(rc, 0)
            self.assertTrue((self.tmp / "plugins" / f"demo_{lang}" / "plugin.json").exists())

        # Scaffold & execute a Python interactive tool
        rc = scaffold_plugin(temp_root_cfg, "demo_tool", lang="python", role="tool", target_dir="plugins")
        self.assertEqual(rc, 0)
        self.assertEqual(run_tool_plugin(temp_root_cfg, "demo_tool", ["--hello"]), 0)

        # Build & execute compiled analyzer plugins when toolchains are installed
        for lang, compiler in (("c", "gcc"), ("cpp", "g++"), ("rust", "cargo")):
            if shutil.which(compiler):
                pname = f"demo_{lang}"
                self.assertEqual(build_plugin(temp_root_cfg, pname), 0, f"Build failed for {pname}")
                plugins = {p.name: p for p in discover_plugins(temp_root_cfg)}
                res = execute_analyzer(temp_root_cfg, plugins[pname], target)
                self.assertTrue(res.ok, f"{lang} plugin failed: {res.error}")
                self.assertIn("notes", res.data or {})

    def test_drills_load_and_check(self) -> None:
        drills = load_drills(self.cfg)
        self.assertGreaterEqual(len(drills), 8)
        endian_drill = next(d for d in drills if d.id == "s1_endian_unpack")
        self.assertTrue(check_answer(endian_drill, "0x12345678"))
        self.assertTrue(check_answer(endian_drill, "12345678"))
        self.assertFalse(check_answer(endian_drill, "0x78563412"))

    def test_stage1_verifier_on_starter_and_mock_solution(self) -> None:
        # 1. Starter skeleton must not crash with traceback, and should fail milestones (no spoilers!)
        starter_checks = verify_triage(self.cfg)
        self.assertEqual(len(starter_checks), 6)
        self.assertTrue(any(not c.passed for c in starter_checks))

        # 2. A compliant implementation must pass all 6/6 milestones
        mock_script = self.tmp / "mock_triage.py"
        mock_script.write_text(
            textwrap.dedent(
                """\
                import hashlib, json, math, re, struct, sys
                from collections import Counter
                from pathlib import Path

                p = Path(sys.argv[1])
                data = p.read_bytes()
                res = {
                    "hashes": {"md5": hashlib.md5(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()},
                    "kind": "unknown",
                    "entry": None,
                    "sections": [],
                    "strings": [],
                    "notes": [],
                }
                def ent(b):
                    if not b: return 0.0
                    n = len(b)
                    return round(-sum((c/n)*math.log2(c/n) for c in Counter(b).values()), 4)

                if data.startswith(b"\\x7fELF") and len(data) >= 64:
                    res["kind"] = "ELF64"
                    _, _, _, entry, _, shoff = struct.unpack_from("<HHIQQQ", data, 16)
                    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
                    res["entry"] = entry
                    if shoff and shoff + shnum * shentsize <= len(data) and shstrndx < shnum:
                        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
                        str_off, str_sz = shdrs[shstrndx][4], shdrs[shstrndx][5]
                        strtab = data[str_off:str_off+str_sz] if str_off + str_sz <= len(data) else b""
                        for sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_sz, *_ in shdrs[1:]:
                            end = strtab.find(b"\\x00", sh_name)
                            name = strtab[sh_name:end].decode("ascii", "ignore") if end != -1 else ""
                            chunk = b"" if sh_type == 8 else data[sh_off:sh_off+sh_sz]
                            res["sections"].append({"name": name, "offset": sh_off, "size": 0 if sh_type == 8 else sh_sz, "vaddr": sh_addr, "entropy": ent(chunk)})
                            if ent(chunk) > 7.2:
                                res["notes"].append(f"high entropy in {name}")
                    else:
                        res["notes"].append("truncated ELF section table")
                elif data.startswith(b"MZ") and len(data) >= 64:
                    res["kind"] = "PE64"
                    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
                    if lfanew + 24 <= len(data) and data[lfanew:lfanew+4] == b"PE\\x00\\x00":
                        res["entry"] = struct.unpack_from("<I", data, lfanew + 24 + 16)[0]
                        res["notes"].append("valid PE header")
                    else:
                        res["notes"].append("invalid e_lfanew")

                for m in re.finditer(rb"[ -~]{6,}", data):
                    res["strings"].append({"offset": m.start(), "encoding": "ascii", "value": m.group().decode("ascii")})
                for m in re.finditer(rb"(?:[ -~]\\x00){6,}", data):
                    res["strings"].append({"offset": m.start(), "encoding": "utf-16le", "value": m.group().decode("utf-16le")})

                print(json.dumps(res))
                """
            ),
            encoding="utf-8",
        )
        passed_checks = verify_triage(self.cfg, target_override=mock_script)
        for c in passed_checks:
            self.assertTrue(c.passed, f"Milestone {c.id} failed on mock solution: {c.detail}")

    def test_realistic_5_levels_no_plaintext_and_behavior(self) -> None:
        generate_samples(self.cfg, force=True)
        manifest = load_samples_manifest(self.cfg)
        samples = manifest["samples"]
        levels = manifest["levels"]
        self.assertEqual(set(levels.keys()), {"lvl1", "lvl2", "lvl3", "lvl4", "lvl5"})

        # Verify ZERO plaintext flag leaks in any generated realistic binary or manifest
        manifest_text = (self.cfg.samples_dir / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn("BYT3LAB{lvl", manifest_text)

        for lvl, stem in (
            ("lvl1", "lvl1_triage"),
            ("lvl2", "lvl2_config_obf"),
            ("lvl3", "lvl3_dispatch"),
            ("lvl4", "lvl4_vault_sim"),
            ("lvl5", "lvl5_antidebug_vtable"),
        ):
            elf_name = f"{stem}_elf64"
            pe_name = f"{stem}_pe64.exe"
            if shutil.which("gcc") and shutil.which("g++"):
                self.assertIn(elf_name, samples)
                blob = Path(samples[elf_name]["path"]).read_bytes()
                self.assertNotIn(b"BYT3LAB{", blob, f"Plaintext flag leaked in {elf_name}")
            if shutil.which("x86_64-w64-mingw32-gcc") and shutil.which("x86_64-w64-mingw32-g++"):
                self.assertIn(pe_name, samples)
                blob = Path(samples[pe_name]["path"]).read_bytes()
                self.assertTrue(blob.startswith(b"MZ"))
                self.assertNotIn(b"BYT3LAB{", blob, f"Plaintext flag leaked in {pe_name}")

        # Verify Level 4 safe simulation runs in its own /tmp dir & B3TX decryptor recovers exact flag
        if "lvl4_vault_sim_elf64" in samples:
            run_copy = self.tmp / "lvl4_exec"
            shutil.copy2(samples["lvl4_vault_sim_elf64"]["path"], run_copy)
            os.chmod(run_copy, 0o755)
            proc = subprocess.run([str(run_copy), "--simulate"], capture_output=True, text=True, check=True)
            sim_dir_line = next(l for l in proc.stdout.splitlines() if l.startswith("SIMULATION_DIR="))
            sim_dir = Path(sim_dir_line.split("=", 1)[1].strip())
            try:
                self.assertTrue(str(sim_dir).startswith("/tmp/byt3lab_sim_"))
                enc_file = sim_dir / "vault_03.b3tx"
                self.assertTrue(enc_file.exists())
                raw = enc_file.read_bytes()
                self.assertEqual(raw[:4], b"B3TX")
                nonce = raw[8:16]
                ct = raw[20:]
                # Independent decryptor verification
                salt = b"B3T3_M4ST3R_S4LT"
                fkey = bytes(((salt[i] ^ nonce[i & 7]) + (i * 17)) & 0xFF for i in range(16))
                from core.realistic_samples import _rc4
                pt = _rc4(fkey, ct).decode("ascii")
                self.assertIn("BYT3LAB{lvl4_decryptor_success}", pt)
            finally:
                shutil.rmtree(sim_dir, ignore_errors=True)

        # Verify Level 5 anti-debug reveals flag normally (not under debugger) & challenge verifier works
        if "lvl5_antidebug_vtable_elf64" in samples:
            run5 = self.tmp / "lvl5_exec"
            shutil.copy2(samples["lvl5_antidebug_vtable_elf64"]["path"], run5)
            os.chmod(run5, 0o755)
            p5 = subprocess.run([str(run5), "--reveal"], capture_output=True, text=True, check=True)
            self.assertIn("[payload] BYT3LAB{lvl5_vtable_unpacked}", p5.stdout)

        self.assertEqual(verify_challenge_answer(self.cfg, "lvl4", "BYT3LAB{lvl4_decryptor_success}"), 0)
        self.assertEqual(verify_challenge_answer(self.cfg, "lvl4", "WRONG"), 1)


if __name__ == "__main__":
    unittest.main()
