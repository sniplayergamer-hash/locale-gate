"""Unit tests for all 5 locale parsers and safe file decoding."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from locale_gate.parsers import detect_format, parse_file, parse_text


class TestParsers(unittest.TestCase):
    def test_detect_format(self) -> None:
        self.assertEqual(detect_format("en.json"), "json")
        self.assertEqual(detect_format("app_tr.arb"), "arb")
        self.assertEqual(detect_format("messages.po"), "po")
        self.assertEqual(detect_format("messages.pot"), "po")
        self.assertEqual(detect_format("strings.xml"), "android-xml")
        self.assertEqual(detect_format("Localizable.strings"), "apple-strings")
        self.assertIsNone(detect_format("notes.txt"))

    def test_json_nested_arrays_and_duplicates(self) -> None:
        raw = '{\n  "nav": {\n    "home": "Ana Sayfa",\n    "home": "Yinelenen",\n    "items": ["Bir", "İki"]\n  }\n}\n'
        res = parse_text(raw, "tr.json", "json")
        self.assertEqual(res.errors, [])
        self.assertEqual(len(res.duplicates), 1)
        self.assertEqual(res.duplicates[0], ("nav.home", 3, 4))
        self.assertEqual(res.entries["nav.home"].value, "Yinelenen")
        self.assertEqual(res.entries["nav.items[0]"].value, "Bir")
        self.assertEqual(res.entries["nav.items[1]"].value, "İki")

    def test_json_empty_and_invalid(self) -> None:
        self.assertTrue(parse_text("   ", "empty.json", "json").errors)
        self.assertTrue(parse_text("[1, 2, 3]", "arr.json", "json").errors)
        self.assertTrue(parse_text('{"a": ', "bad.json", "json").errors)

    def test_flutter_arb_metadata(self) -> None:
        raw = (
            '{\n'
            '  "@@locale": "tr",\n'
            '  "welcome": "Hoş geldin {userName}",\n'
            '  "@welcome": {\n'
            '    "description": "Greeting",\n'
            '    "placeholders": {"userName": {"type": "String"}}\n'
            '  }\n'
            '}\n'
        )
        res = parse_text(raw, "app_tr.arb", "arb")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.locale_hint, "tr")
        self.assertEqual(list(res.entries.keys()), ["welcome"])
        self.assertIn("placeholders", res.entries["welcome"].metadata)

    def test_po_multiline_context_plurals_and_duplicates(self) -> None:
        raw = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Language: tr\\n"\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '\n'
            '#, fuzzy, python-format\n'
            'msgctxt "nav"\n'
            'msgid "Hello "\n'
            '"%(name)s"\n'
            'msgstr "Merhaba "\n'
            '"%(name)s"\n'
            '\n'
            'msgid "%d file"\n'
            'msgid_plural "%d files"\n'
            'msgstr[0] "%d dosya"\n'
            'msgstr[1] "%d dosya"\n'
            '\n'
            'msgid "Save"\n'
            'msgstr "Kaydet"\n'
            '\n'
            'msgid "Save"\n'
            'msgstr "Kaydet Tekrar"\n'
            '\n'
            '#~ msgid "Obsolete"\n'
            '#~ msgstr "Eski"\n'
        )
        res = parse_text(raw, "tr.po", "po")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.locale_hint, "tr")
        self.assertEqual(len(res.duplicates), 1)
        self.assertEqual(res.duplicates[0][0], "Save")
        self.assertEqual(res.entries["nav\x04Hello %(name)s"].flags, ("fuzzy", "python-format"))
        self.assertEqual(res.entries["%d file[0]"].value, "%d dosya")
        self.assertEqual(res.entries["%d file[1]"].metadata["msgid"], "%d files")

    def test_android_xml_and_xxe_rejection(self) -> None:
        valid = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '  <string name="app_name" translatable="false">App</string>\n'
            '  <string name="hello">Merhaba <b>%1$s</b></string>\n'
            '  <string name="hello">Tekrar</string>\n'
            '  <plurals name="items">\n'
            '    <item quantity="one">%d öğe</item>\n'
            '    <item quantity="other">%d öğe</item>\n'
            '  </plurals>\n'
            '  <string-array name="days"><item>Pzt</item><item>Sal</item></string-array>\n'
            '</resources>\n'
        )
        res = parse_text(valid, "strings.xml", "android-xml")
        self.assertEqual(res.errors, [])
        self.assertNotIn("app_name", res.entries)
        self.assertEqual(len(res.duplicates), 1)
        self.assertEqual(res.entries["items[one]"].value, "%d öğe")
        self.assertEqual(res.entries["days[1]"].value, "Sal")

        xxe = '<!DOCTYPE lolz [<!ENTITY lol "lol">]><resources><string name="a">&lol;</string></resources>'
        res_xxe = parse_text(xxe, "evil.xml", "android-xml")
        self.assertTrue(res_xxe.errors)
        self.assertIn("DOCTYPE", res_xxe.errors[0][1])

    def test_apple_strings_comments_escapes_and_utf16(self) -> None:
        raw = (
            '/* Header comment */\n'
            '// Line comment\n'
            '"greeting" = "Merhaba \\"Dünya\\" \\U00FC";\n'
            'bare_key = "Değer\\n";\n'
            '"greeting" = "Yinelenen";\n'
        )
        res = parse_text(raw, "Localizable.strings", "apple-strings")
        self.assertEqual(res.errors, [])
        self.assertEqual(len(res.duplicates), 1)
        self.assertEqual(res.entries["bare_key"].value, "Değer\n")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Localizable.strings"
            p.write_bytes('"ok" = "Tamam";\n'.encode("utf-16"))
            res16 = parse_file(p)
            self.assertEqual(res16.errors, [])
            self.assertEqual(res16.entries["ok"].value, "Tamam")

    def test_safe_file_limits_and_nul_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nul_p = Path(td) / "bad.json"
            nul_p.write_bytes(b'{"a": "hi\x00there"}')
            res_nul = parse_file(nul_p)
            self.assertTrue(res_nul.errors)
            self.assertIn("NUL", res_nul.errors[0][1])

            big_p = Path(td) / "big.json"
            big_p.write_text('{"a": "' + ("x" * 4096) + '"}', encoding="utf-8")
            res_big = parse_file(big_p, max_file_bytes=1024)
            self.assertTrue(res_big.errors)
            self.assertIn("exceeds safe limit", res_big.errors[0][1])


if __name__ == "__main__":
    unittest.main()
