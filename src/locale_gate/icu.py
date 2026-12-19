"""ICU MessageFormat validator and multi-style placeholder extractor with depth guards."""

from __future__ import annotations

from collections import Counter
import re


CLDR_PLURAL_CATEGORIES = frozenset({"zero", "one", "two", "few", "many", "other"})
ICU_KEYWORDS = frozenset({"plural", "select", "selectordinal", "number", "date", "time", "spellout", "ordinal", "duration"})
MAX_ICU_DEPTH = 32

# Ordered placeholder patterns (linear-time, no false positives on prose percentages like "100% of" / "50% off")
_MUSTACHE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")
_PY_NAMED_PRINTF_RE = re.compile(r"%\(([A-Za-z0-9_.\-]+)\)[#0\-+]?(?:\d+|\*)?(?:\.(?:\d+|\*))?[diouxXeEfFgGcrsa]")
_PRINTF_RE = re.compile(r"(?<![\d%])%(?:(\d+)\$)?[#0\-+]?(?:\d+)?(?:\.\d+)?(?:ll|l|h)?([diouxXeEfFgGcrsa@])")
_TEMPLATE_DOLLAR_RE = re.compile(r"\$\{\s*([A-Za-z0-9_.\-]+)\s*\}")
_SIMPLE_BRACE_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_.\-]*|\d+)(?:\s*,\s*([A-Za-z]+))?(?:[^\{\}]*)\}(?!\})")


def _strip_icu_quoted_literals(text: str) -> str:
    """In ICU MessageFormat, '' is an escaped apostrophe and '...' escapes braces."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote = False
    while i < n:
        ch = text[i]
        if ch == "'":
            if i + 1 < n and text[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if not in_quote and i + 1 < n and text[i + 1] in "{}#":
                in_quote = True
                i += 1
                continue
            if in_quote:
                in_quote = False
                i += 1
                continue
            out.append(ch)
            i += 1
            continue
        if in_quote:
            out.append(" " if ch in "{}" else ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_brace_blocks(text: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Return top-level (start, end) brace spans and any balance errors."""
    errors: list[str] = []
    spans: list[tuple[int, int]] = []
    depth = 0
    start_idx = -1
    for idx, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start_idx = idx
            depth += 1
        elif ch == "}":
            if depth == 0:
                errors.append(f"unmatched closing '}}' at offset {idx}")
            else:
                depth -= 1
                if depth == 0 and start_idx != -1:
                    spans.append((start_idx, idx))
                    start_idx = -1
    if depth > 0:
        errors.append(f"unclosed '{{' ({depth} unclosed brace(s))")
    return spans, errors


def _split_top_level_commas(inner: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(inner):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(inner[start:idx])
            start = idx + 1
    parts.append(inner[start:])
    return parts


def _parse_icu_branches(body: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse selector {submessage} branches inside plural/select/selectordinal."""
    branches: list[tuple[str, str]] = []
    errors: list[str] = []
    i = 0
    n = len(body)

    while i < n:
        while i < n and body[i].isspace():
            i += 1
        if i >= n:
            break

        if body[i:].startswith("offset:"):
            j = i + 7
            while j < n and body[j].isdigit():
                j += 1
            if j == i + 7:
                errors.append("invalid ICU 'offset:' value (expected non-negative integer)")
                break
            i = j
            continue

        sel_start = i
        while i < n and not body[i].isspace() and body[i] != "{":
            i += 1
        selector = body[sel_start:i].strip()
        while i < n and body[i].isspace():
            i += 1

        if not selector:
            errors.append("missing ICU branch selector before '{'")
            break
        if i >= n or body[i] != "{":
            errors.append(f"expected '{{' after ICU branch selector '{selector}'")
            break

        depth = 0
        msg_start = i + 1
        while i < n:
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            errors.append(f"unclosed '{{' in ICU branch '{selector}'")
            break

        submsg = body[msg_start:i]
        branches.append((selector, submsg))
        i += 1

    return branches, errors


def validate_icu(text: str, _depth: int = 0) -> list[str]:
    """Validate ICU MessageFormat syntax (brace balance, plural/select/selectordinal branches)."""
    if _depth > MAX_ICU_DEPTH:
        return [f"ICU nesting depth exceeds safe limit ({MAX_ICU_DEPTH} levels)"]

    if "{" not in text and "}" not in text:
        return []

    cleaned = _MUSTACHE_RE.sub("", text)
    cleaned = _TEMPLATE_DOLLAR_RE.sub("", cleaned)
    if "{" not in cleaned and "}" not in cleaned:
        return []

    sanitized = _strip_icu_quoted_literals(cleaned)
    spans, errors = _extract_brace_blocks(sanitized)
    if errors:
        return errors

    for start, end in spans:
        inner = sanitized[start + 1 : end]
        parts = _split_top_level_commas(inner)
        if len(parts) < 2:
            continue
        arg_name = parts[0].strip()
        fmt_type = parts[1].strip().lower()
        if not arg_name:
            errors.append("empty ICU argument name before ','")
            continue
        if fmt_type not in ICU_KEYWORDS:
            errors.append(f"unknown ICU format keyword '{parts[1].strip()}' for argument '{arg_name}'")
            continue

        if fmt_type in ("plural", "select", "selectordinal"):
            if len(parts) < 3 or not parts[2].strip():
                errors.append(f"ICU '{fmt_type}' block for '{arg_name}' is missing branch definitions")
                continue
            body = ",".join(parts[2:])
            branches, b_errs = _parse_icu_branches(body)
            errors.extend(b_errs)
            if not branches:
                errors.append(f"ICU '{fmt_type}' block for '{arg_name}' defines no branches")
                continue

            selectors = [sel for sel, _ in branches]
            if "other" not in selectors:
                errors.append(f"ICU '{fmt_type}' block for '{arg_name}' is missing required 'other' branch")

            if fmt_type in ("plural", "selectordinal"):
                for sel in selectors:
                    if sel in CLDR_PLURAL_CATEGORIES:
                        continue
                    if sel.startswith("=") and len(sel) > 1 and sel[1:].isdigit():
                        continue
                    errors.append(
                        f"invalid CLDR plural selector '{sel}' in ICU '{fmt_type}' block for '{arg_name}'"
                    )

            for _, submsg in branches:
                if "{" in submsg or "}" in submsg:
                    errors.extend(validate_icu(submsg, _depth + 1))

    return errors


def extract_placeholders(text: str, _depth: int = 0) -> Counter[str]:
    """Extract normalized placeholder signatures across Mustache, printf, Python, JS ${}, and ICU/brace formats."""
    counts: Counter[str] = Counter()
    if _depth > MAX_ICU_DEPTH:
        return counts

    working = text

    for m in _MUSTACHE_RE.finditer(working):
        counts[f"{{{{{m.group(1)}}}}}"] += 1
    working = _MUSTACHE_RE.sub(" ", working)

    for m in _TEMPLATE_DOLLAR_RE.finditer(working):
        counts[f"${{{m.group(1)}}}"] += 1
    working = _TEMPLATE_DOLLAR_RE.sub(" ", working)

    for m in _PY_NAMED_PRINTF_RE.finditer(working):
        counts[f"%({m.group(1)})"] += 1
    working = _PY_NAMED_PRINTF_RE.sub(" ", working)

    no_escaped_pct = working.replace("%%", " ")
    for m in _PRINTF_RE.finditer(no_escaped_pct):
        pos = m.group(1)
        spec = m.group(2)
        if pos:
            counts[f"%{pos}${spec}"] += 1
        else:
            counts[f"%{spec}"] += 1

    sanitized = _strip_icu_quoted_literals(working)
    spans, errs = _extract_brace_blocks(sanitized)
    if not errs:
        for start, end in spans:
            inner = sanitized[start + 1 : end]
            parts = _split_top_level_commas(inner)
            arg_name = parts[0].strip()
            if arg_name and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*|\d+", arg_name):
                counts[f"{{{arg_name}}}"] += 1
            if len(parts) >= 3 and parts[1].strip().lower() in ("plural", "select", "selectordinal"):
                body = ",".join(parts[2:])
                branches, _ = _parse_icu_branches(body)
                nested_keys: set[str] = set()
                for _, submsg in branches:
                    if "{" in submsg:
                        nested_keys.update(extract_placeholders(submsg, _depth + 1).keys())
                for nk in nested_keys:
                    counts[nk] += 1
    else:
        for m in _SIMPLE_BRACE_RE.finditer(working):
            counts[f"{{{m.group(1)}}}"] += 1

    return counts
