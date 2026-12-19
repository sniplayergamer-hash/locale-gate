"""Unit tests for ICU MessageFormat validator and multi-style placeholder extractor."""

from __future__ import annotations

import unittest

from locale_gate.icu import extract_placeholders, validate_icu


class TestICUAndPlaceholders(unittest.TestCase):
    def test_valid_icu_messages(self) -> None:
        valid_cases = [
            "Plain text without braces",
            "Hello {user_name}",
            "{count, plural, =0 {No items} one {# item} other {# items}}",
            "{count, plural, offset:1 =0 {Nobody} one {# person} other {# people}}",
            "{gender, select, male {He} female {She} other {They}} liked it",
            "{rank, selectordinal, one {#st} two {#nd} few {#rd} other {#th}}",
            "It''s '{not_a_placeholder}' for {user}",
            "{n, plural, one {<b>{user}</b> has 1 file} other {<b>{user}</b> has # files}}",
        ]
        for msg in valid_cases:
            with self.subTest(msg=msg):
                self.assertEqual(validate_icu(msg), [])

    def test_invalid_icu_messages(self) -> None:
        self.assertTrue(validate_icu("Hello {name"))
        self.assertTrue(validate_icu("Hello name}"))
        self.assertTrue(validate_icu("{count, plural, one {# item}}"))  # missing other
        self.assertTrue(validate_icu("{count, plural, one {# item} others {# items}}"))  # invalid selector
        self.assertTrue(validate_icu("{count, unknownfmt, other {#}}"))  # unknown keyword
        self.assertTrue(validate_icu("{ , plural, other {#}}"))  # empty arg

    def test_placeholder_extraction_all_styles(self) -> None:
        self.assertEqual(extract_placeholders("Hello {name}!"), {"{name}": 1})
        self.assertEqual(extract_placeholders("Hi {{user}} and {{role}}"), {"{{user}}": 1, "{{role}}": 1})
        self.assertEqual(extract_placeholders("%(count)d files in %(dir)s"), {"%(count)": 1, "%(dir)": 1})
        self.assertEqual(extract_placeholders("%1$s has %2$d%% done"), {"%1$s": 1, "%2$d": 1})
        self.assertEqual(extract_placeholders("Cost: ${amount} (${currency})"), {"${amount}": 1, "${currency}": 1})
        self.assertEqual(
            extract_placeholders("{count, plural, one {{user} has 1} other {{user} has #}}"),
            {"{count}": 1, "{user}": 1},
        )


if __name__ == "__main__":
    unittest.main()
