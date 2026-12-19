"""End-to-end subprocess CLI, directory pairing, stress, and action.yml tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "locale_gate", *args],
        cwd=str(cwd or REPO_ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


class TestCLIEndToEnd(unittest.TestCase):
    def test_version_and_rules_commands(self) -> None:
        v = _run_cli("--version")
        self.assertEqual(v.returncode, 0)
        self.assertIn("locale-gate 0.1.0", v.stdout)

        r = _run_cli("rules", "--format", "json")
        self.assertEqual(r.returncode, 0)
        rules = json.loads(r.stdout)
        self.assertEqual(len(rules), 16)
        self.assertEqual(rules[0]["rule_id"], "LG001")
        self.assertEqual(rules[-1]["rule_id"], "LG016")

    def test_audit_all_five_output_formats_and_sarif_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sarif_path = Path(td) / "out.sarif"
            proc = _run_cli(
                "audit",
                "examples/tr.json",
                "--source",
                "examples/en.json",
                "--format",
                "json",
                "--sarif-out",
                str(sarif_path),
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["summary"]["errors"], 5)
            self.assertTrue(sarif_path.exists())
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 16)
            self.assertEqual(len(sarif["runs"][0]["results"]), 5)

            md = _run_cli("audit", "examples/tr.json", "--source", "examples/en.json", "--format", "md", "--fail-on", "never")
            self.assertEqual(md.returncode, 0)
            self.assertIn("## locale-gate Audit Report", md.stdout)
            self.assertIn("| ERROR | `LG001` |", md.stdout)

            gh = _run_cli("audit", "examples/tr.json", "--source", "examples/en.json", "--format", "github", "--fail-on", "never")
            self.assertEqual(gh.returncode, 0)
            self.assertIn("::error file=", gh.stdout)

    def test_directory_pairing_json_android_and_apple(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. JSON dir with non-locale package.json that must be skipped
            jdir = root / "locales"
            jdir.mkdir()
            (jdir / "package.json").write_text('{"name": "app", "version": "1.0.0"}', encoding="utf-8")
            (jdir / "en.json").write_text('{"hi": "Hello {name}"}', encoding="utf-8")
            (jdir / "tr.json").write_text('{"hi": "Merhaba {name}"}', encoding="utf-8")
            proc_j = _run_cli("audit", str(jdir), "--source", str(jdir / "en.json"), "--format", "json")
            self.assertEqual(proc_j.returncode, 0, proc_j.stdout)
            jdata = json.loads(proc_j.stdout)
            self.assertEqual(jdata["summary"]["files_scanned"], 1)
            self.assertEqual(jdata["summary"]["total_findings"], 0)

            # 2. Android res/ with layout/activity_main.xml that must be skipped
            res = root / "res"
            (res / "values").mkdir(parents=True)
            (res / "values-tr").mkdir(parents=True)
            (res / "layout").mkdir(parents=True)
            (res / "layout" / "activity_main.xml").write_text("<LinearLayout></LinearLayout>", encoding="utf-8")
            (res / "values" / "strings.xml").write_text('<resources><string name="ok">OK %1$s</string></resources>', encoding="utf-8")
            (res / "values-tr" / "strings.xml").write_text('<resources><string name="ok">Tamam %1$s</string></resources>', encoding="utf-8")
            proc_a = _run_cli("audit", str(res), "--source", str(res / "values" / "strings.xml"), "--format", "json")
            self.assertEqual(proc_a.returncode, 0, proc_a.stdout)
            adata = json.loads(proc_a.stdout)
            self.assertEqual(adata["summary"]["files_scanned"], 1)
            self.assertEqual(adata["summary"]["total_findings"], 0)

            # 3. Apple .lproj directory pair
            (root / "en.lproj").mkdir()
            (root / "tr.lproj").mkdir()
            (root / "en.lproj" / "Localizable.strings").write_text('"save" = "Save %@";\n', encoding="utf-8")
            (root / "tr.lproj" / "Localizable.strings").write_text('"save" = "Kaydet %@";\n', encoding="utf-8")
            proc_ios = _run_cli("audit", str(root / "tr.lproj"), "--source", str(root / "en.lproj"), "--format", "json")
            self.assertEqual(proc_ios.returncode, 0, proc_ios.stdout)
            self.assertEqual(json.loads(proc_ios.stdout)["summary"]["total_findings"], 0)

    def test_diff_and_stats_commands(self) -> None:
        d = _run_cli(
            "diff",
            "--base",
            "examples/en.json",
            "--head",
            "examples/tr.json",
            "--source",
            "examples/en.json",
            "--format",
            "json",
            "--fail-on-regression",
        )
        self.assertEqual(d.returncode, 1)
        dd = json.loads(d.stdout)
        self.assertEqual(dd["summary"]["introduced"], 5)
        self.assertEqual(dd["summary"]["resolved"], 0)

        st = _run_cli("stats", "examples/", "--source", "examples/en.json", "--format", "json")
        self.assertEqual(st.returncode, 0)
        rows = json.loads(st.stdout)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["coverage_pct"], 100.0)
        self.assertEqual(rows[0]["errors"], 5)

    def test_large_5000_key_multilingual_stress(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_obj = {f"section_{i // 100}.key_{i}": f"User {{name}} updated item #{i} at https://app.example.com/{i}" for i in range(5000)}
            tgt_obj = {f"section_{i // 100}.key_{i}": f"Kullanıcı {{name}} #{i} öğesini https://app.example.com/{i} adresinde güncelledi" for i in range(5000)}
            src_p = Path(td) / "en.json"
            tgt_p = Path(td) / "tr.json"
            src_p.write_text(json.dumps(src_obj, ensure_ascii=False, indent=2), encoding="utf-8")
            tgt_p.write_text(json.dumps(tgt_obj, ensure_ascii=False, indent=2), encoding="utf-8")

            t0 = time.monotonic()
            proc = _run_cli("audit", str(tgt_p), "--source", str(src_p), "--format", "json")
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 0, proc.stdout)
            self.assertEqual(json.loads(proc.stdout)["summary"]["total_findings"], 0)
            self.assertLess(elapsed, 3.0, f"5000-key audit took too long: {elapsed:.2f}s")

    def test_action_yml_metadata_and_runtime_simulation(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        # Marketplace description must be < 125 chars and branding present
        desc_line = [ln for ln in action_text.splitlines() if ln.startswith("description:")][0]
        desc_val = desc_line.split(":", 1)[1].strip().strip("'\"")
        self.assertLess(len(desc_val), 125)
        self.assertIn("branding:", action_text)
        self.assertIn("icon:", action_text)
        self.assertIn("color:", action_text)
        # No direct ${{ inputs.* }} inside run: block
        run_part = action_text.split("run: |", 1)[1]
        self.assertNotIn("${{ inputs.", run_part)

        # Extract embedded python script from action.yml and run it with simulated GitHub Actions env
        py_block = run_part.split("<< 'PYEOF'\n", 1)[1].split("PYEOF", 1)[0]
        # Strip leading 8 spaces of YAML indentation
        py_code = "\n".join(line[8:] if line.startswith("        ") else line for line in py_block.splitlines())

        with tempfile.TemporaryDirectory() as td:
            gh_out = Path(td) / "github_output.txt"
            sarif_file = Path(td) / "action.sarif"
            env = os.environ.copy()
            env.update({
                "PYTHONPATH": str(SRC_DIR),
                "LG_TARGET": str(REPO_ROOT / "examples" / "tr.json"),
                "LG_SOURCE": str(REPO_ROOT / "examples" / "en.json"),
                "LG_FAIL_ON": "error",
                "LG_FORMAT": "github",
                "LG_IGNORE_RULES": "",
                "LG_SARIF_OUT": str(sarif_file),
                "GITHUB_OUTPUT": str(gh_out),
            })
            res = subprocess.run([sys.executable, "-c", py_code], env=env, text=True, capture_output=True, check=False)
            self.assertEqual(res.returncode, 1)
            out_map = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
            self.assertEqual(out_map["errors"], "5")
            self.assertEqual(out_map["warnings"], "0")
            self.assertEqual(out_map["sarif-file"], str(sarif_file))
            self.assertTrue(sarif_file.exists())


if __name__ == "__main__":
    unittest.main()
