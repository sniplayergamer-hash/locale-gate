"""Core LG001-LG016 rule engine for locale-gate."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Iterable

from .icu import extract_placeholders, validate_icu
from .models import AuditReport, DEFAULT_MAX_FILE_BYTES, Finding, LocaleEntry, ParseResult, RULES
from .parsers import parse_file
from .security import (
    detect_bidi_and_invisible,
    detect_prompt_injection_markers,
    detect_secrets,
    extract_url_hosts,
    inspect_html,
)


_SENSITIVE_ATTRS = frozenset({"href", "src", "action", "formaction", "xlink:href"})
_NO_FORMAT_FLAGS = frozenset({"no-c-format", "no-python-format", "no-python-brace-format"})


def _make_finding(
    rule_id: str,
    file: str,
    line: int,
    key: str,
    message: str,
    details: dict[str, object] | None = None,
) -> Finding:
    spec = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=spec.severity,
        file=file,
        line=max(1, int(line)),
        key=key,
        message=message,
        details=details or {},
    )


def _check_arb_declared_placeholders(
    *,
    file_path: str,
    target_entry: LocaleEntry,
    source_entry: LocaleEntry | None,
    ignore_set: set[str],
    findings: list[Finding],
) -> None:
    """Validate Flutter ARB @key.placeholders declarations against the string."""
    if "LG006" in ignore_set:
        return
    meta = target_entry.metadata or (source_entry.metadata if source_entry is not None else {})
    declared = meta.get("placeholders") if isinstance(meta, dict) else None
    if not isinstance(declared, dict) or not declared:
        return
    present = extract_placeholders(target_entry.value)
    missing = sorted(f"{{{name}}}" for name in declared if f"{{{name}}}" not in present)
    if missing:
        findings.append(
            _make_finding(
                "LG006",
                file_path,
                target_entry.line,
                target_entry.key,
                f"ARB declared placeholder(s) missing in '{target_entry.key}': {missing}",
                {"missing_arb_placeholders": missing},
            )
        )


def _check_entry_against_source(
    *,
    file_path: str,
    target_entry: LocaleEntry,
    source_value: str | None,
    source_entry: LocaleEntry | None,
    ignore_set: set[str],
    findings: list[Finding],
) -> None:
    key = target_entry.key
    line = target_entry.line
    tgt_val = target_entry.value

    # LG014: Fuzzy PO entry
    if "LG014" not in ignore_set and "fuzzy" in target_entry.flags:
        findings.append(
            _make_finding(
                "LG014",
                file_path,
                line,
                key,
                f"Entry '{key}' is marked '#, fuzzy' and needs review before release",
            )
        )

    # LG005: Leaked secret in locale value (NEVER include raw secret in message!)
    if "LG005" not in ignore_set and tgt_val:
        secret_labels = detect_secrets(tgt_val)
        if secret_labels:
            findings.append(
                _make_finding(
                    "LG005",
                    file_path,
                    line,
                    key,
                    f"Potential leaked credential ({', '.join(secret_labels)}) in '{key}' [REDACTED]",
                    {"secret_types": secret_labels},
                )
            )

    # LG003: Trojan Source BiDi / invisible Unicode Tag chars
    if "LG003" not in ignore_set and tgt_val:
        tgt_bidi = detect_bidi_and_invisible(tgt_val)
        if tgt_bidi:
            src_bidi = set(detect_bidi_and_invisible(source_value)) if source_value is not None else set()
            new_bidi = [b for b in tgt_bidi if b not in src_bidi]
            if new_bidi:
                findings.append(
                    _make_finding(
                        "LG003",
                        file_path,
                        line,
                        key,
                        f"Suspicious BiDi/invisible Unicode character(s) in '{key}': {', '.join(new_bidi)}",
                        {"characters": new_bidi},
                    )
                )

    # LG001, LG002, LG008: HTML / XSS / Tag smuggling / Tag balance
    tgt_html = inspect_html(tgt_val)
    src_html = inspect_html(source_value) if source_value is not None else None

    if "LG001" not in ignore_set:
        tgt_xss = list(tgt_html["xss_reasons"])  # type: ignore[arg-type]
        if tgt_xss:
            src_xss = set(src_html["xss_reasons"]) if src_html is not None else set()  # type: ignore[arg-type]
            new_xss = [r for r in tgt_xss if r not in src_xss]
            if new_xss:
                findings.append(
                    _make_finding(
                        "LG001",
                        file_path,
                        line,
                        key,
                        f"XSS / dangerous HTML payload in '{key}': {'; '.join(new_xss)}",
                        {"reasons": new_xss},
                    )
                )

    if "LG002" not in ignore_set and src_html is not None:
        src_tag_set = set(src_html["tags"])  # type: ignore[arg-type]
        tgt_tags: list[str] = list(tgt_html["tags"])  # type: ignore[arg-type]
        extra_tags = sorted({t for t in tgt_tags if t not in src_tag_set})
        src_attrs: set[tuple[str, str]] = set(src_html["attr_pairs"])  # type: ignore[arg-type]
        tgt_attrs: set[tuple[str, str]] = set(tgt_html["attr_pairs"])  # type: ignore[arg-type]
        extra_sens_attrs = sorted(
            f"<{t} {a}=...>"
            for (t, a) in (tgt_attrs - src_attrs)
            if a in _SENSITIVE_ATTRS
        )
        if extra_tags or extra_sens_attrs:
            parts: list[str] = []
            if extra_tags:
                parts.append("unexpected tag(s) " + ", ".join(f"<{t}>" for t in extra_tags))
            if extra_sens_attrs:
                parts.append("unexpected link/source attr(s) " + ", ".join(extra_sens_attrs))
            findings.append(
                _make_finding(
                    "LG002",
                    file_path,
                    line,
                    key,
                    f"Unauthorized HTML smuggled in '{key}': {'; '.join(parts)}",
                    {"extra_tags": extra_tags, "extra_attrs": extra_sens_attrs},
                )
            )

    if "LG008" not in ignore_set:
        tgt_bal = list(tgt_html["balance_errors"])  # type: ignore[arg-type]
        if tgt_bal:
            src_bal = list(src_html["balance_errors"]) if src_html is not None else []  # type: ignore[arg-type]
            if not src_bal:
                findings.append(
                    _make_finding(
                        "LG008",
                        file_path,
                        line,
                        key,
                        f"Malformed HTML tags in '{key}': {'; '.join(tgt_bal)}",
                        {"errors": tgt_bal},
                    )
                )

    # LG007: ICU MessageFormat syntax validation
    if "LG007" not in ignore_set and tgt_val:
        icu_errs = validate_icu(tgt_val)
        if icu_errs:
            findings.append(
                _make_finding(
                    "LG007",
                    file_path,
                    line,
                    key,
                    f"Invalid ICU MessageFormat in '{key}': {'; '.join(icu_errs)}",
                    {"errors": icu_errs},
                )
            )

    # Check ARB declared placeholders even in standalone mode
    if source_value is None:
        _check_arb_declared_placeholders(
            file_path=file_path,
            target_entry=target_entry,
            source_entry=None,
            ignore_set=ignore_set,
            findings=findings,
        )
        return

    # LG013: Empty translation for non-empty source
    if "LG013" not in ignore_set:
        if source_value.strip() and not tgt_val.strip():
            findings.append(
                _make_finding(
                    "LG013",
                    file_path,
                    line,
                    key,
                    f"Empty or whitespace-only translation for non-empty key '{key}'",
                )
            )
            return  # Skip downstream diff rules on empty translation to avoid noise

    # LG004: URL / domain substitution or unexpected URL injection
    if "LG004" not in ignore_set:
        src_hosts = extract_url_hosts(source_value)
        tgt_hosts = extract_url_hosts(tgt_val)
        unexpected_hosts = sorted(tgt_hosts - src_hosts)
        if unexpected_hosts:
            if src_hosts:
                msg = (
                    f"URL host substitution in '{key}': expected {sorted(src_hosts)}, "
                    f"found unexpected host(s) {unexpected_hosts}"
                )
            else:
                msg = f"Unexpected external URL host(s) {unexpected_hosts} introduced in '{key}'"
            findings.append(
                _make_finding(
                    "LG004",
                    file_path,
                    line,
                    key,
                    msg,
                    {"source_hosts": sorted(src_hosts), "unexpected_hosts": unexpected_hosts},
                )
            )

    # LG006: Placeholder / variable mismatch (respect PO no-*-format flags)
    if "LG006" not in ignore_set and not (_NO_FORMAT_FLAGS & set(target_entry.flags)):
        src_ph: Counter[str] = extract_placeholders(source_value)
        tgt_ph: Counter[str] = extract_placeholders(tgt_val)
        if src_ph != tgt_ph:
            missing_ph = sorted((src_ph - tgt_ph).elements())
            extra_ph = sorted((tgt_ph - src_ph).elements())
            parts = []
            if missing_ph:
                parts.append(f"missing {missing_ph}")
            if extra_ph:
                parts.append(f"unexpected {extra_ph}")
            findings.append(
                _make_finding(
                    "LG006",
                    file_path,
                    line,
                    key,
                    f"Placeholder mismatch in '{key}': {', '.join(parts)}",
                    {"missing": missing_ph, "unexpected": extra_ph},
                )
            )
        else:
            _check_arb_declared_placeholders(
                file_path=file_path,
                target_entry=target_entry,
                source_entry=source_entry,
                ignore_set=ignore_set,
                findings=findings,
            )

    # LG015: Leading / trailing newline boundary mismatch
    if "LG015" not in ignore_set and source_value and tgt_val:
        src_lead = source_value.startswith("\n")
        tgt_lead = tgt_val.startswith("\n")
        src_trail = source_value.endswith("\n")
        tgt_trail = tgt_val.endswith("\n")
        if src_lead != tgt_lead or src_trail != tgt_trail:
            findings.append(
                _make_finding(
                    "LG015",
                    file_path,
                    line,
                    key,
                    f"Leading/trailing newline boundary mismatch in '{key}'",
                )
            )

    # LG016: Extreme length explosion or prompt-injection marker absent from source
    if "LG016" not in ignore_set:
        src_prompts = set(detect_prompt_injection_markers(source_value))
        tgt_prompts = [p for p in detect_prompt_injection_markers(tgt_val) if p not in src_prompts]
        if tgt_prompts:
            findings.append(
                _make_finding(
                    "LG016",
                    file_path,
                    line,
                    key,
                    f"Prompt-injection override phrase detected in '{key}': {', '.join(tgt_prompts)}",
                    {"markers": tgt_prompts},
                )
            )
        elif len(source_value) >= 20 and len(tgt_val) > len(source_value) * 4:
            ratio = round(len(tgt_val) / len(source_value), 1)
            findings.append(
                _make_finding(
                    "LG016",
                    file_path,
                    line,
                    key,
                    f"Extreme length expansion in '{key}' ({len(tgt_val)} chars vs {len(source_value)} source chars, {ratio}x)",
                    {"source_len": len(source_value), "target_len": len(tgt_val), "ratio": ratio},
                )
            )


def audit_parse_result(
    target_res: ParseResult,
    source_res: ParseResult | None = None,
    *,
    ignore_rules: Iterable[str] = (),
) -> list[Finding]:
    """Run applicable LG001-LG016 checks on a parsed locale file (optionally against a source locale)."""
    ignore_set = {r.strip().upper() for r in ignore_rules if r.strip()}
    findings: list[Finding] = []
    file_path = target_res.path

    # LG010: File / syntax / XXE / size / NUL errors
    if "LG010" not in ignore_set:
        for line_no, err_msg in target_res.errors:
            findings.append(_make_finding("LG010", file_path, line_no, "<file>", err_msg))
        if source_res is not None:
            for line_no, err_msg in source_res.errors:
                findings.append(
                    _make_finding("LG010", source_res.path, line_no, "<file>", f"Source file error: {err_msg}")
                )

    # LG009: Duplicate keys in target
    if "LG009" not in ignore_set:
        for dup_key, first_line, dup_line in target_res.duplicates:
            findings.append(
                _make_finding(
                    "LG009",
                    file_path,
                    dup_line,
                    dup_key,
                    f"Duplicate key '{dup_key}' (first defined at line {first_line})",
                    {"first_line": first_line, "duplicate_line": dup_line},
                )
            )

    if source_res is not None:
        # Pair audit mode
        for key in source_res.ordered_keys:
            src_entry = source_res.entries[key]
            tgt_entry = target_res.entries.get(key)
            if tgt_entry is None:
                if "LG011" not in ignore_set:
                    findings.append(
                        _make_finding(
                            "LG011",
                            file_path,
                            1,
                            key,
                            f"Missing translation key '{key}' (defined in source at line {src_entry.line})",
                            {"source_line": src_entry.line},
                        )
                    )
                continue
            _check_entry_against_source(
                file_path=file_path,
                target_entry=tgt_entry,
                source_value=src_entry.value,
                source_entry=src_entry,
                ignore_set=ignore_set,
                findings=findings,
            )

        # Extra / orphan keys in target
        for key in target_res.ordered_keys:
            if key not in source_res.entries:
                tgt_entry = target_res.entries[key]
                if "LG012" not in ignore_set:
                    findings.append(
                        _make_finding(
                            "LG012",
                            file_path,
                            tgt_entry.line,
                            key,
                            f"Extra/orphan key '{key}' does not exist in source locale",
                        )
                    )
                # Still run standalone security & ICU checks on orphan keys!
                _check_entry_against_source(
                    file_path=file_path,
                    target_entry=tgt_entry,
                    source_value=None,
                    source_entry=None,
                    ignore_set=ignore_set,
                    findings=findings,
                )
    else:
        # Standalone single-file mode (PO files automatically use embedded msgid as source!)
        for key in target_res.ordered_keys:
            tgt_entry = target_res.entries[key]
            embedded_src: str | None = None
            if target_res.format_name == "po" and isinstance(tgt_entry.metadata.get("msgid"), str):
                embedded_src = tgt_entry.metadata["msgid"]
            _check_entry_against_source(
                file_path=file_path,
                target_entry=tgt_entry,
                source_value=embedded_src,
                source_entry=None,
                ignore_set=ignore_set,
                findings=findings,
            )

    return findings


def audit_pair(
    target_path: str | Path,
    source_path: str | Path,
    *,
    ignore_rules: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> AuditReport:
    """Audit a single target locale file against a source locale file."""
    src_res = parse_file(source_path, max_file_bytes=max_file_bytes)
    tgt_res = parse_file(target_path, max_file_bytes=max_file_bytes)
    findings = audit_parse_result(tgt_res, src_res, ignore_rules=ignore_rules)
    return AuditReport(
        findings=findings,
        files_scanned=[str(target_path)],
        pairs_audited=[(str(source_path), str(target_path))],
    )


def audit_file(
    target_path: str | Path,
    *,
    ignore_rules: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> AuditReport:
    """Audit a single locale file without a separate source file."""
    tgt_res = parse_file(target_path, max_file_bytes=max_file_bytes)
    findings = audit_parse_result(tgt_res, None, ignore_rules=ignore_rules)
    return AuditReport(
        findings=findings,
        files_scanned=[str(target_path)],
        pairs_audited=[],
    )
