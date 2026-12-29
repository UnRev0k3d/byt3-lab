"""Self-test suite for byt3-lab core functionality."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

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
from core import analyst, casebook, cli, dynamic_samples, interactive
from core.buildkit import SRC_DIR, compile_sample
from core.rules import RuleError, parse_rule, test_rule
from core.sample_factory import build_synthetic_elf64, build_synthetic_pe64, generate_samples, load_samples_manifest
from core.verifiers import verify_challenge_answer, verify_triage


def _quiet(fn, *args, **kwargs):
    """Run a CLI function, returning (result, printed text)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        result = fn(*args, **kwargs)
    return result, out.getvalue()


def _on_lab_subnet() -> bool:
    ip = shutil.which("ip")
    if not ip:
        return False
    return " 10.10.10." in subprocess.run([ip, "-4", "-o", "addr"], capture_output=True, text=True, check=False).stdout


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
        rc = generate_samples(self.cfg, force=True, suite=False)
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
            if os.name != "nt":  # Windows has no execute permission bit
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
        generate_samples(self.cfg, force=True, suite=False)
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
        generate_samples(self.cfg, force=True, suite=False)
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
        generate_samples(temp_root_cfg, force=True, suite=False)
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


def _make_cfg(tmp: Path) -> LabConfig:
    return LabConfig(
        root_dir=ROOT,
        vault_path=None,
        plugin_dirs=(ROOT / "plugins",),
        samples_dir=tmp / "samples",
        drills_dir=ROOT / "drills",
        reports_dir=tmp / "reports",
        state_file=tmp / "state.json",
        default_timeout_sec=10,
        max_output_bytes=65536,
    )


@unittest.skipUnless(shutil.which("gcc") and shutil.which("g++"), "needs gcc/g++")
class ExerciseSuiteTest(unittest.TestCase):
    """Builds the exercises once and checks them from the built binaries."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="byt3lab_suite_"))
        cls.cfg = _make_cfg(cls.tmp)
        _quiet(generate_samples, cls.cfg, force=True)
        cls.manifest = load_samples_manifest(cls.cfg)
        cls.mingw = bool(shutil.which("x86_64-w64-mingw32-gcc"))

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.cfg.state_file.unlink(missing_ok=True)

    def _secret(self, cid: str, qid: str) -> str:
        question = next(q for q in self.manifest["cases"][cid]["questions"] if q["id"] == qid)
        return casebook.unseal(question)["answer"]

    def _blob(self, name: str) -> bytes:
        return Path(self.manifest["samples"][name]["path"]).read_bytes()

    def _run(self, name: str, *args: str) -> subprocess.CompletedProcess[str]:
        copy = self.tmp / f"run_{name}"
        shutil.copy2(self.manifest["samples"][name]["path"], copy)
        os.chmod(copy, 0o755)
        return subprocess.run([str(copy), *args], capture_output=True, text=True, timeout=20, check=False)

    def test_cases_exist_and_samples_are_marked_and_not_executable(self) -> None:
        expected = {"lvl1", "lvl2", "lvl3", "lvl4", "lvl5"}
        if self.mingw:
            expected |= {"u1", "u2", "u3", "u4", "u5"}
        self.assertEqual(set(self.manifest["cases"]), expected)
        for name, meta in self.manifest["samples"].items():
            self.assertEqual(stat.S_IMODE(os.stat(meta["path"]).st_mode) & 0o111, 0, name)
            if meta.get("program"):
                self.assertIn(b"byt3-lab training sample", self._blob(name), name)

    def test_secret_answers_are_not_in_manifest_or_strings(self) -> None:
        text = (self.cfg.samples_dir / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn("BYT3LAB{lvl", text)
        secret_ids = {"flag", "key", "host", "path", "uri", "ua", "botid", "value", "file", "server",
                      "exe", "sha256", "note", "content", "pe_api1", "pe_api3", "elf_api1", "elf_api3"}
        for cid, case in self.manifest["cases"].items():
            ordinary = cid.startswith("u") and self._secret(cid, "verdict") == "benign"
            for question in case["questions"]:
                if question["id"] not in secret_ids:
                    continue
                answer = casebook.unseal(question)["answer"]
                self.assertNotIn(answer, text, f"{cid}.{question['id']} in manifest")
                if ordinary:  # reading plain strings is the exercise there
                    continue
                for name in case["files"]:
                    blob = self._blob(name)
                    self.assertNotIn(answer.encode(), blob, f"{cid}.{question['id']} in {name}")
                    self.assertNotIn(answer.encode("utf-16le"), blob, f"{cid}.{question['id']} in {name}")

    def test_answers_change_between_builds(self) -> None:
        other_tmp = self.tmp / "second"
        other = _make_cfg(other_tmp)
        _quiet(generate_samples, other, force=True)
        second = load_samples_manifest(other)
        self.assertNotEqual(second["build_id"], self.manifest["build_id"])
        for level in ("lvl1", "lvl2", "lvl3", "lvl4", "lvl5"):
            question = next(q for q in second["cases"][level]["questions"] if q["id"] == "flag")
            self.assertNotEqual(casebook.unseal(question)["answer"], self._secret(level, "flag"))

    def test_levels_need_analysis_and_answers_are_reachable(self) -> None:
        for name in ("lvl1_triage_elf64", "lvl2_config_obf_elf64", "lvl5_antidebug_vtable_elf64"):
            for args in ((), ("--reveal",)):
                self.assertNotIn("BYT3LAB{", self._run(name, *args).stdout)
        lvl1 = self._run("lvl1_triage_elf64", "--verify-sum").stdout
        self.assertIn(f"0x{int(self._secret('lvl1', 'checksum')):08x}", lvl1)
        lvl3 = self._run("lvl3_dispatch_elf64")
        self.assertIn("resolved 3/3", lvl3.stdout)
        flag = self._secret("lvl3", "flag")
        self.assertIn("ACCESS GRANTED", self._run("lvl3_dispatch_elf64", "--token", flag).stdout)
        self.assertIn("ACCESS DENIED", self._run("lvl3_dispatch_elf64", "--token", "x" * len(flag)).stdout)
        lvl5 = self._run("lvl5_antidebug_vtable_elf64").stdout
        self.assertIn(f"sum=0x{int(self._secret('lvl5', 'sum')):08x}", lvl5)

    def test_level4_simulation_decrypt_and_cleanup(self) -> None:
        proc = self._run("lvl4_vault_sim_elf64", "--simulate")
        line = next(l for l in proc.stdout.splitlines() if l.startswith("SIMULATION_DIR="))
        sim_dir = Path(line.split("=", 1)[1])
        try:
            self.assertTrue(str(sim_dir).startswith("/tmp/byt3lab_sim_"))
            raw = (sim_dir / "vault_03.b3tx").read_bytes()
            self.assertEqual(raw[:4], b"B3TX")
            # Solve like the learner: find the salt in the binary, derive the key, run RC4.
            blob = self._blob("lvl4_vault_sim_elf64")
            start = blob.index(bytes.fromhex(self._secret("lvl4", "salt")))
            salt = blob[start:start + 16]
            key = bytes(((salt[i] ^ raw[8 + (i & 7)]) + i * 17) & 0xFF for i in range(16))
            from core.realistic_samples import _rc4
            self.assertIn(self._secret("lvl4", "flag").encode(), _rc4(key, raw[20:]))
        finally:
            self._run("lvl4_vault_sim_elf64", "--cleanup")
        self.assertFalse(sim_dir.exists())

    def test_case_flow_gate_hints_explain_report_and_old_verify(self) -> None:
        flag = self._secret("lvl4", "flag")
        self.assertEqual(_quiet(verify_challenge_answer, self.cfg, "lvl4", "WRONG")[0], 1)
        self.assertEqual(_quiet(verify_challenge_answer, self.cfg, "4", flag)[0], 0)
        self.assertEqual(_quiet(verify_challenge_answer, self.cfg, "lvl9", "x")[0], 2)

        _, text = _quiet(casebook.show_case, self.cfg, "lvl1")
        self.assertNotIn(self._secret("lvl1", "flag"), text)
        self.assertEqual(_quiet(casebook.hint_case, self.cfg, "lvl1", "key")[0], 0)
        self.assertEqual(_quiet(casebook.answer_case, self.cfg, "lvl1", "key", self._secret("lvl1", "key"))[0], 0)
        _, text = _quiet(casebook.explain_case, self.cfg, "lvl1", "flag")
        self.assertIn(self._secret("lvl1", "flag"), text)
        # revealed answers do not count; hinted ones count but not as "clean"
        _quiet(casebook.answer_case, self.cfg, "lvl1", "flag", self._secret("lvl1", "flag"))
        solved, clean, _total = casebook.score(self.manifest, json.loads(self.cfg.state_file.read_text()))
        self.assertEqual((solved, clean), (2, 1))  # lvl4 flag + hinted lvl1 key

        self.assertEqual(_quiet(casebook.report_case, self.cfg, "lvl1")[0], 0)
        report = self.cfg.reports_dir / "lvl1_report.md"
        report.write_text("my notes", encoding="utf-8")
        _quiet(casebook.report_case, self.cfg, "lvl1")
        self.assertEqual(report.read_text(encoding="utf-8"), "my notes")

        if self.mingw:
            later = next(q["id"] for q in self.manifest["cases"]["u1"]["questions"] if not q["gate"])
            answer = self._secret("u1", later)
            self.assertEqual(_quiet(casebook.answer_case, self.cfg, "u1", later, answer)[0], 1)  # locked
            for gate in ("net", "reg", "child", "verdict"):
                self.assertEqual(
                    _quiet(casebook.answer_case, self.cfg, "u1", gate, self._secret("u1", gate))[0], 0)
            self.assertEqual(_quiet(casebook.answer_case, self.cfg, "u1", later, answer)[0], 0)

    def test_rules_false_positives_and_marker(self) -> None:
        rule = self.tmp / "r.rule"

        def run(text: str, case: str | None = "lvl2") -> int:
            rule.write_text(text, encoding="utf-8")
            return _quiet(test_rule, self.cfg, rule, case_id=case)[0]

        blob = self._blob("lvl2_config_obf_elf64")
        start = blob.index(b"lvl2_cfg_digest")
        self.assertEqual(run(f"ascii: {blob[start:start + 15].decode()}\n"), 0)
        self.assertEqual(run("ascii: byt3-lab training sample\n"), 1)  # marker is ignored
        self.assertEqual(run("ascii: GLIBC\n"), 1)  # also hits the clean programs
        self.assertEqual(run("hex: ?? ?? ??\n"), 2)
        for bad in ("", "ascii: ab\n", "match: 3\nascii: abc\n", "nonsense\n"):
            with self.assertRaises(RuleError):
                parse_rule(bad)


def _fill_report(text: str) -> str:
    """Fill every section of a `case new` report the way a careful learner would."""
    def put(number: str, body: str) -> None:
        nonlocal text
        start = text.index(f"\n## {number}. ")
        end = text.find("\n## ", start + 1)
        end = len(text) if end == -1 else end
        text = text[:end] + "\n\n" + body + "\n" + text[end:]

    put("1", "ملف تدريب يكتب نصاً ويتصل بعنوان hxxp://update[.]example[.]test/check")
    put("3", "| الملاحظة | الدليل |\n|---|---|\n| فيه عنوان تحديث | strings عند offset 0x400 |\n"
             "\n- قسم عالي الإنتروبيا\n  - الدليل: جدول الأقسام أعلاه")
    put("4", "| الفرضية | الدليل الحالي | ما الذي يؤكدها أو ينفيها |\n|---|---|---|\n"
             "| يتصل بالشبكة | النص في .rdata | ظهور DNS query في Wireshark |")
    put("5", "لا ينطبق: لم أشغّله، تحليل ثابت فقط")
    put("6", "| العنوان أو الدالة | ماذا تفعل | الدليل | الثقة |\n|---|---|---|---|\n"
             "| 0x1000 | ترجع فوراً | objdump: ret | عالية |")
    put("7", "| النوع | القيمة | الدليل |\n|---|---|---|\n"
             "| url | `hxxp://update[.]example[.]test/check` | strings |\n"
             "| domain | update[.]example[.]test | strings |\n| file | stage2.exe | resource |")
    put("8", "```\nname: demo\nascii: http://update.example.test/check\n```")
    put("9", "| Technique ID | الاسم | الدليل |\n|---|---|---|\n"
             "| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | نص العنوان |")
    put("10", "- لا أعرف متى يتصل.")
    return text


class AnalystWorkflowTest(unittest.TestCase):
    """`case new` and `case check` on files the learner brings; needs no compiler."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="byt3lab_case_"))
        self.cfg = _make_cfg(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _file(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def _new(self, target: Path) -> tuple[Path, str]:
        before = set(self.cfg.reports_dir.glob("*.md"))
        rc, out = _quiet(analyst.new_case, self.cfg, target)
        self.assertEqual(rc, 0, out)
        (report,) = set(self.cfg.reports_dir.glob("*.md")) - before
        return report, report.read_text(encoding="utf-8")

    def _check(self, report: Path, **kwargs) -> tuple[int, str]:
        return _quiet(analyst.check_case, report, **kwargs)

    def test_new_records_facts_and_only_reads_the_file(self) -> None:
        data, meta = build_synthetic_pe64()
        target = self._file("Lab01-01.exe", data)
        os.chmod(target, 0o444)
        before = target.stat().st_mtime_ns
        report, text = self._new(target)
        self.assertEqual(report.parent, self.cfg.reports_dir)
        for expected in (hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest(), f"{len(data)} بايت",
                         "PE32+ EXE (x86-64)"):
            self.assertIn(expected, text)
        for section in meta["sections"]:
            self.assertIn(f"| `{section['name']}` | {section['offset']} | {section['size']} | "
                          f"{section['entropy']:.4f} |", text)
        for key in analyst._SECTIONS:
            self.assertIn(f"({key})", text.lower())
        self.assertEqual((target.read_bytes(), target.stat().st_mtime_ns), (data, before))
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["Lab01-01.exe", "reports"])

        report.write_text("my notes", encoding="utf-8")
        _quiet(analyst.new_case, self.cfg, target)
        self.assertEqual(report.read_text(encoding="utf-8"), "my notes")

    def test_default_report_folder_is_ignored_by_git(self) -> None:
        self.assertEqual(load_config().reports_dir, ROOT / "reports")
        self.assertIn("reports/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())

    def test_new_handles_elf_and_pe32(self) -> None:
        elf, meta = build_synthetic_elf64()
        _kind, sections, warnings = analyst.describe(elf)
        self.assertEqual(warnings, [])
        got = {s["name"]: s["entropy"] for s in sections}
        for section in meta["sections"]:
            self.assertEqual(got[section["name"]], section["entropy"], section["name"])
        # PE32: same layout, different machine and optional header magic.
        pe = bytearray(build_synthetic_pe64()[0])
        pe[0x84:0x86] = (0x14C).to_bytes(2, "little")
        pe[0x98:0x9A] = (0x10B).to_bytes(2, "little")
        self.assertEqual(analyst.describe(bytes(pe))[0], "PE32 EXE (x86)")

    def test_new_empty_truncated_damaged_and_missing(self) -> None:
        report, text = self._new(self._file("empty.bin", b""))
        self.assertIn("ملف فارغ", text)
        self.assertIn(hashlib.sha256(b"").hexdigest(), text)

        elf, pe = build_synthetic_elf64()[0], build_synthetic_pe64()[0]
        bad_lfanew = b"MZ" + bytes(58) + (0x7FFFFFFF).to_bytes(4, "little") + bytes(64)
        for name, data in (("cut_elf", elf[:100]), ("cut_pe", pe[:0x300]), ("tiny", b"MZ"),
                           ("bad_lfanew", bad_lfanew), ("elf3", b"\x7fEL")):
            _report, text = self._new(self._file(name, data))
            self.assertIn(hashlib.sha256(data).hexdigest(), text, name)
        self.assertTrue(analyst.describe(elf[:100])[2])
        self.assertTrue(any("يتجاوز نهاية الملف" in w for w in analyst.describe(pe[:0x300])[2]))
        # No prefix of a valid file may crash the header readers.
        for blob in (elf, pe):
            for length in range(0, 700):
                analyst.describe(blob[:length])

        count = len(list(self.cfg.reports_dir.glob("*.md")))
        for target in (self.tmp / "nope.exe", self.tmp):
            rc, out = _quiet(analyst.new_case, self.cfg, target)
            self.assertEqual(rc, 2, out)
        self.assertEqual(len(list(self.cfg.reports_dir.glob("*.md"))), count)

    def test_text_from_the_file_cannot_break_the_report(self) -> None:
        pe = bytearray(build_synthetic_pe64()[0])
        table = 0x80 + 24 + 0xF0
        pe[table:table + 8] = b"<!--|`\n\x00"
        _report, text = self._new(self._file("odd.exe", bytes(pe)))
        self.assertIn("| `(!--\\|'?` |", text)

    def test_check_fresh_report_then_filled_report(self) -> None:
        report, text = self._new(self._file("a.exe", build_synthetic_pe64()[0]))
        rc, out = self._check(report)
        self.assertEqual(rc, 1)
        for label, _columns in analyst._SECTIONS.values():
            if label not in ("الهوية", "مصادر المقارنة"):
                self.assertIn(f"[{label}] قسم فارغ", out)
        self.assertIn("[تذكير] [مصادر المقارنة]", out)

        report.write_text(_fill_report(text), encoding="utf-8")
        rc, out = self._check(report)
        self.assertEqual(rc, 0, out)
        self.assertIn("لا يعرف هل استنتاجاتك صحيحة", out)

    def test_check_points_out_each_problem(self) -> None:
        target = self._file("a.exe", build_synthetic_pe64()[0])
        report, text = self._new(target)
        good = _fill_report(text)

        def expect(old: str, new: str, message: str) -> None:
            self.assertIn(old, good)
            report.write_text(good.replace(old, new), encoding="utf-8")
            rc, out = self._check(report)
            self.assertEqual(rc, 1, out)
            self.assertIn(message, out)

        expect("| strings عند offset 0x400 |", "| ? |", "[النتائج الثابتة] صف 1: ادعاء بلا دليل")
        expect("  - الدليل: جدول الأقسام أعلاه", "", "[النتائج الثابتة] ادعاء بلا دليل")
        expect("| objdump: ret |", "|  |", "[ملاحظات الكود] صف 1: ادعاء بلا دليل")
        expect("| نص العنوان |", "|  |", "[تقنيات MITRE ATT&CK] صف 1: ادعاء بلا دليل")
        expect("| ظهور DNS query في Wireshark |", "|  |", "العمود 'ما الذي يؤكدها أو ينفيها' فارغ")
        expect("[T1071.001](https://attack.mitre.org/techniques/T1071/001/)", "Web", "Technique ID")
        expect("`hxxp://update[.]example[.]test/check` |", "`http://update.example.test/check` |",
               "hxxp://update[.]example[.]test/check")
        expect("| domain | update[.]example[.]test |", "| domain | update.example.test |",
               "[المؤشرات] مؤشر غير defanged")
        expect("| domain | update[.]example[.]test |", "| domain | c2.badthing.zz |", "c2[.]badthing[.]zz")
        expect("ملف تدريب يكتب نصاً", "يتصل بـ 10.10.10.1 ويكتب نصاً", "10[.]10[.]10[.]1")
        expect("لا ينطبق: لم أشغّله، تحليل ثابت فقط", "لا ينطبق:", "[الخط الزمني] اكتب السبب")
        expect("- لا أعرف متى يتصل.", "لا ينطبق:", "[ما لم أعرفه بعد] اكتب السبب")
        expect("- قسم عالي الإنتروبيا\n  - الدليل: جدول الأقسام أعلاه", "- يتصل بـ evil.example.com. دائماً",
               "'- يتصل بـ evil[.]example[.]com. دائماً'")
        expect("ascii: http://update.example.test/check\n", "", "[قاعدة الكشف]")
        expect("## 10. ما لم أعرفه بعد (What is still unknown)", "## 10. أسئلة", "القسم غير موجود")
        expect(hashlib.sha256(target.read_bytes()).hexdigest(), "0" * 64, "SHA-256 في التقرير لا يطابق")
        expect(hashlib.md5(target.read_bytes()).hexdigest(), "0" * 32, "MD5 في التقرير لا يطابق")

    def test_check_hash_against_changed_moved_and_missing_file(self) -> None:
        data = build_synthetic_pe64()[0]
        target = self._file("a.exe", data)
        report, text = self._new(target)
        report.write_text(_fill_report(text), encoding="utf-8")

        moved = self.tmp / "moved.exe"
        target.rename(moved)
        rc, out = self._check(report)
        self.assertEqual(rc, 1)
        self.assertIn("لم أستطع التحقق", out)
        self.assertEqual(self._check(report, file_override=moved)[0], 0)

        moved.write_bytes(data[:-1])
        rc, out = self._check(report, file_override=moved)
        self.assertEqual(rc, 1)
        self.assertIn("SHA-256 في التقرير لا يطابق", out)

    def test_check_refuses_other_files(self) -> None:
        for path in (self.tmp / "none.md", self.tmp, self._file("e.md", b""),
                     self._file("n.md", b"# notes\n"), self._file("bin.md", b"\xff\xfe\x00bad")):
            self.assertEqual(self._check(path)[0], 2, path.name)
        # A report cut in half is still checked, without a traceback.
        report, text = self._new(self._file("a.exe", build_synthetic_pe64()[0]))
        report.write_text(text[:len(text) // 2], encoding="utf-8")
        self.assertEqual(self._check(report)[0], 1)

    def test_stored_path_uses_tilde_and_still_resolves(self) -> None:
        with mock.patch.dict(os.environ, {"HOME": str(self.tmp), "USERPROFILE": str(self.tmp)}):
            report, text = self._new(self._file("home.exe", build_synthetic_pe64()[0]))
            self.assertIn('byt3lab-file: "~/home.exe"', text)
            self.assertNotIn(str(self.tmp), text)
            self.assertNotIn("التحقق من الـ hash", self._check(report)[1])

    def test_cli_and_menu_routes(self) -> None:
        target = self._file("a.exe", build_synthetic_pe64()[0])
        with mock.patch.object(cli, "load_config", return_value=self.cfg):
            self.assertEqual(_quiet(cli.main, ["case", "new", str(target)])[0], 0)
            (report,) = self.cfg.reports_dir.glob("*.md")
            self.assertEqual(_quiet(cli.main, ["case", "check", str(report)])[0], 1)
            rc, out = _quiet(cli.main, ["case", "check", str(report), "--file", str(self.tmp / "no")])
            self.assertIn("التحقق من الـ hash", out)
        report.unlink()
        # menu: c -> new file (quoted, as when dragged in) -> check -> back -> exit
        typed = ["c", "7", f"'{target}'", "8", str(report), "", "0", "0"]
        with mock.patch("builtins.input", side_effect=typed), mock.patch.object(sys.stdin, "isatty", lambda: True):
            rc, out = _quiet(interactive.run_interactive_menu, self.cfg)
        self.assertEqual(rc, 0)
        self.assertTrue(report.exists())
        self.assertIn("=== فحص التقرير", out)

    def test_menu_does_not_rebuild_over_progress_without_yes(self) -> None:
        self.cfg.samples_dir.mkdir(parents=True)
        (self.cfg.samples_dir / "manifest.json").write_text('{"cases": {"lvl1": {}}}', encoding="utf-8")
        for answer, calls in (("", 0), ("n", 0), ("y", 1)):
            with mock.patch("builtins.input", side_effect=["3", answer, "", "0"]), \
                    mock.patch.object(sys.stdin, "isatty", lambda: True), \
                    mock.patch("core.sample_factory.generate_samples") as build:
                _quiet(interactive.run_interactive_menu, self.cfg)
            self.assertEqual(build.call_count, calls, answer)


class SampleSafetyTest(unittest.TestCase):
    """The sources of every sample stay inside the lab limits."""

    def test_sources_stay_inside_limits(self) -> None:
        sources = {p.name: p.read_text(encoding="utf-8") for p in SRC_DIR.iterdir()}
        everything = "\n".join(sources.values())
        for banned in ("CurrentVersion\\\\Run", "CreateService", "schtasks", "CreateRemoteThread",
                       "WriteProcessMemory", "VirtualAllocEx", "AdjustTokenPrivileges", "SetWindowsHookEx",
                       "HKEY_LOCAL_MACHINE", "system(", "popen("):
            self.assertNotIn(banned, everything)
        # The lab subnet written as a range is not an address. Only that exact text is dropped;
        # every other address still fails the check, in code or in comments.
        ips = set(re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
                             everything.replace("10.10.10.0/24", "the lab subnet")))
        self.assertEqual(ips, {"10.10.10.1"})
        for name, text in sources.items():
            if name.startswith("lvl") or name in ("beacon.c", "collector.c", "stage2.c", "dropper.c",
                                                  "updater.c", "settings.c", "clean_reference.c"):
                self.assertIn("lab_banner();", text, name)
        for name in ("beacon.c", "updater.c"):
            self.assertIn("lab_require_lab_network()", sources[name])


_LAB_SERVER = """
import socket, subprocess, sys, threading
s = socket.socket(); s.bind(("10.10.10.1", 80)); s.listen()
def serve():
    while True:
        c, _ = s.accept(); c.settimeout(2); data = c.recv(4096)
        while True:
            head, sep, body = data.partition(b"\\r\\n\\r\\n")
            length = next((int(l.split(b":")[1]) for l in head.split(b"\\r\\n") if l.startswith(b"Content-Length")), 0)
            if sep and len(body) >= length: break
            data += c.recv(4096)
        print("REQ " + data.hex(), flush=True)
        c.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 8\\r\\n\\r\\nshutdown"); c.close()
threading.Thread(target=serve, daemon=True).start()
print("RC", subprocess.run([sys.argv[1]], capture_output=True, timeout=40).returncode, flush=True)
"""


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("gcc"), "needs Linux + gcc")
class LinuxBehaviourTest(unittest.TestCase):
    """Runtime checks using Linux builds of the same portable sources (PE64 cannot run here)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="byt3lab_beh_"))
        cls.built = {}
        for kind, (builder, _chapter) in dynamic_samples.BUILDERS.items():
            result = builder(shutil.which("gcc"), False)
            assert result is not None, kind
            path = cls.tmp / kind
            path.write_bytes(result.binary)
            path.chmod(0o700)
            cls.built[kind] = (path, result.facts)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _run(self, kind: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(self.built[kind][0]), *args], capture_output=True, text=True,
                              timeout=20, check=False)

    @unittest.skipIf(_on_lab_subnet(), "this machine is on 10.10.10.0/24")
    def test_network_samples_refuse_outside_the_lab(self) -> None:
        for kind in ("beacon", "updater"):
            proc = self._run(kind)
            self.assertEqual(proc.returncode, 3, proc.stdout)
            self.assertIn("without any network activity", proc.stdout)

    def test_beacon_inside_isolated_namespace(self) -> None:
        unshare, ip = shutil.which("unshare"), shutil.which("ip")
        setup = ("{ip} link set lo up && {ip} link add lab0 type dummy && {ip} addr add 10.10.10.2/24 dev lab0 "
                 "&& {ip} addr add 10.10.10.1/32 dev lab0 && {ip} link set lab0 up").format(ip=ip)
        if not (unshare and ip) or subprocess.run(
                [unshare, "-rn", "sh", "-c", setup], capture_output=True, check=False).returncode:
            self.skipTest("unprivileged network namespaces are not available")
        path, facts = self.built["beacon"]
        proc = subprocess.run(
            [unshare, "-rn", "sh", "-c", setup + ' && exec "$0" -I -c "$1" "$2"', sys.executable,
             _LAB_SERVER, str(path)],
            capture_output=True, text=True, timeout=50, check=False)
        requests = [bytes.fromhex(l[4:]) for l in proc.stdout.splitlines() if l.startswith("REQ ")]
        self.assertEqual(len(requests), 3, proc.stdout + proc.stderr)
        head, _, body = requests[0].partition(b"\r\n\r\n")
        self.assertIn(f"POST {facts['uri']} HTTP/1.1".encode(), head)
        self.assertIn(f"Host: {facts['host']}".encode(), head)
        self.assertIn(f"User-Agent: {facts['agent']}".encode(), head)
        plain = bytes(b ^ facts["body_key"] for b in base64.b64decode(body))
        self.assertEqual(plain, f"id={facts['id']}&seq=1&task=poll".encode())
        self.assertIn("RC 0", proc.stdout)

    def test_file_samples_and_cleanup(self) -> None:
        before = set(Path("/tmp").glob("byt3lab_w_*"))
        try:
            for kind in ("collector", "settings", "dropper"):
                self.assertEqual(self._run(kind).returncode, 0)
            made = set(Path("/tmp").glob("byt3lab_w_*")) - before
            files = {p.name: p for d in made for p in d.iterdir()}
            collector, settings, dropper = (self.built[k][1] for k in ("collector", "settings", "dropper"))
            blob = files[collector["filename"]].read_bytes()
            self.assertEqual(bytes(b ^ collector["cfg_key"] for b in blob).decode(), collector["config"])
            self.assertEqual(files[settings["filename"]].read_text(), settings["settings"])
            self.assertEqual(hashlib.sha256(files[dropper["exe"]].read_bytes()).hexdigest(), dropper["sha256"])
            self.assertEqual(files[dropper["note"]].read_text(), dropper["content"])

            # The second stage does nothing when it is not inside a drop folder.
            alone = self.tmp / "alone"
            alone.mkdir()
            shutil.copy2(files[dropper["exe"]], alone / "stage2")
            proc = subprocess.run([str(alone / "stage2")], capture_output=True, text=True, check=True)
            self.assertIn("nothing written", proc.stdout)
            self.assertEqual([p.name for p in alone.iterdir()], ["stage2"])
        finally:
            for kind in ("collector", "settings", "dropper"):
                self._run(kind, "--cleanup")
        self.assertEqual(set(Path("/tmp").glob("byt3lab_w_*")) - before, set())


if __name__ == "__main__":
    unittest.main()
