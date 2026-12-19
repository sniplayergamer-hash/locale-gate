"""Adversarial security & DoS regression tests for locale-gate."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from locale_gate.discovery import discover_locale_files
from locale_gate.icu import extract_placeholders, validate_icu
from locale_gate.models import AuditReport, Finding
from locale_gate.parsers import parse_text
from locale_gate.reporters import (
    _to_sarif_uri,
    format_github_annotations,
    format_markdown,
    format_text,
    write_output_safely,
)
from locale_gate.rules import audit_parse_result
from locale_gate.security import extract_url_hosts, inspect_html


class TestAdversarialSecurity(unittest.TestCase):
    def test_deeply_nested_json_does_not_crash_recursion(self) -> None:
        deep = '{"a":' * 1200 + '"x"' + "}" * 1200
        res = parse_text(deep, "deep.json", "json")
        self.assertTrue(res.errors)
        self.assertIn("depth", res.errors[0][1].lower())

    def test_deeply_nested_icu_does_not_crash_recursion(self) -> None:
        deep_icu = "{a, select, other {" * 80 + "ok" + "}}" * 80
        errs = validate_icu(deep_icu)
        self.assertTrue(errs)
        self.assertIn("depth", errs[0].lower())
        ph = extract_placeholders(deep_icu)
        self.assertIn("{a}", ph)

    def test_protocol_relative_and_userinfo_backslash_url_phishing_caught(self) -> None:
        src = parse_text(json.dumps({"a": 'See <a href="https://docs.example.com">docs</a>'}), "en.json", "json")
        tgt = parse_text(json.dumps({"a": 'Gör <a href="//evil-phish.example/steal">belge</a>'}), "tr.json", "json")
        ids = [f.rule_id for f in audit_parse_result(tgt, src)]
        self.assertIn("LG004", ids)
        self.assertIn("evil-phish.example", extract_url_hosts("See [docs](//evil-phish.example/x)"))
        hosts_bs = extract_url_hosts(r"Visit https://docs.example.com\@evil.example/login")
        self.assertIn("evil.example", hosts_bs)
        self.assertEqual(extract_url_hosts("https://DOCS.EXAMPLE.COM./guide"), {"docs.example.com"})

    def test_prose_percentage_does_not_false_positive_as_printf(self) -> None:
        src = parse_text(json.dumps({"promo": "Save 100% of your time — 50% off today!"}), "en.json", "json")
        tgt = parse_text(json.dumps({"promo": "Zamanınızın %100'ünü kurtarın — bugün %50 indirim!"}), "tr.json", "json")
        self.assertEqual(audit_parse_result(tgt, src), [])

    def test_android_xliff_g_namespace_no_false_positive(self) -> None:
        xml_src = '<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2"><string name="hi">Hello <xliff:g id="user">%1$s</xliff:g></string></resources>'
        xml_tgt = '<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2"><string name="hi">Merhaba <xliff:g id="user">%1$s</xliff:g></string></resources>'
        r_src = parse_text(xml_src, "values/strings.xml", "android-xml")
        r_tgt = parse_text(xml_tgt, "values-tr/strings.xml", "android-xml")
        self.assertEqual(audit_parse_result(r_tgt, r_src), [])

    def test_style_tag_and_srcdoc_xss_caught(self) -> None:
        h1 = inspect_html("<style>body{display:none}</style>")
        self.assertTrue(h1["xss_reasons"])
        h2 = inspect_html('<div style="width:expression(alert(1))">hi</div>')
        self.assertTrue(h2["xss_reasons"])
        h3 = inspect_html('<a href="&#106;avascript:alert(1)">x</a>')
        self.assertTrue(h3["xss_reasons"])

    def test_apple_strings_linear_time_10k_keys(self) -> None:
        big = "".join(f'"k_{i}" = "Değer {i}";\n' for i in range(10000))
        t0 = time.monotonic()
        res = parse_text(big, "big.strings", "apple-strings")
        dt = time.monotonic() - t0
        self.assertEqual(res.errors, [])
        self.assertEqual(len(res.entries), 10000)
        self.assertEqual(res.entries["k_9999"].line, 10000)
        self.assertLess(dt, 0.5, f"Apple .strings 10k parse took {dt:.3f}s")

    def test_redos_50kb_payloads_fast(self) -> None:
        t0 = time.monotonic()
        for payload in ("{" * 50000, "%" * 50000, "https://" + "a" * 50000, "<" + "a" * 50000):
            validate_icu(payload)
            extract_placeholders(payload)
            inspect_html(payload)
            extract_url_hosts(payload)
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_output_injection_escaping_ansi_markdown_github_and_sarif_uri(self) -> None:
        evil = Finding(
            rule_id="LG001",
            severity="error",
            file="locales/tr:1,2\n::error::INJ.json",
            line=3,
            key="k|\x1b[31m<script>",
            message="msg\r\n::warning::spoof | <b>x</b>",
        )
        rep = AuditReport(findings=[evil], files_scanned=[evil.file])
        txt = format_text(rep)
        self.assertNotIn("\x1b", txt)
        md = format_markdown(rep)
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        gh = format_github_annotations(rep)
        self.assertEqual(len(gh.splitlines()), 1)
        self.assertIn("%0A", gh)

        uri = _to_sarif_uri("../../locales/\x1b[31mtr.json")
        self.assertNotIn("\x1b", uri)
        self.assertFalse(uri.startswith(".."))

    def test_po_crlf_and_multi_flag_lines(self) -> None:
        po_crlf = '#, fuzzy\r\n#, python-format\r\nmsgid "Hi %(x)s"\r\nmsgstr "Selam %(x)s"\r\n'
        pr = parse_text(po_crlf, "crlf.po", "po")
        self.assertEqual(pr.errors, [])
        self.assertEqual(pr.entries["Hi %(x)s"].flags, ("fuzzy", "python-format"))

    def test_symlink_clobbering_and_circular_symlink_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            victim = root / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            link = root / "out.sarif"
            os.symlink(victim, link)
            with self.assertRaises(ValueError):
                write_output_safely(link, "{}")
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            sub = root / "sub"
            sub.mkdir()
            (sub / "tr.json").write_text('{"a": "b"}', encoding="utf-8")
            os.symlink(root, sub / "loop")
            files = discover_locale_files(root)
            self.assertEqual(len(files), 1)


if __name__ == "__main__":
    unittest.main()
