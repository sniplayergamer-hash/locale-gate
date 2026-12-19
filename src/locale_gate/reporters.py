"""Output formatters (text, json, md, sarif 2.1.0, github) with injection escaping."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from . import __version__
from .diffing import DiffResult
from .models import AuditReport, Finding, RULES


_ANSI_AND_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _sanitize_terminal(text: str) -> str:
    """Strip C0/C1 control characters (including ANSI ESC) to prevent terminal injection."""
    return _ANSI_AND_CTRL_RE.sub("", text).replace("\r", "\\r").replace("\n", "\\n")


def _escape_markdown_cell(text: str) -> str:
    clean = _sanitize_terminal(text)
    return (
        clean.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _escape_github_command_data(text: str) -> str:
    return (
        _ANSI_AND_CTRL_RE.sub("", text)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_github_command_prop(text: str) -> str:
    return (
        _escape_github_command_data(text)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _to_sarif_uri(file_path: str) -> str:
    clean = _ANSI_AND_CTRL_RE.sub("", file_path).replace("\r", "").replace("\n", "")
    p = Path(clean)
    try:
        rel = p.resolve().relative_to(Path.cwd().resolve())
        uri = rel.as_posix()
    except (ValueError, OSError):
        uri = clean.replace("\\", "/").lstrip("/")
    while uri.startswith("../"):
        uri = uri[3:]
    return uri


def format_text(report: AuditReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        sev = f.severity.upper()
        loc = f"{_sanitize_terminal(f.file)}:{f.line}"
        key = _sanitize_terminal(f.key)
        msg = _sanitize_terminal(f.message)
        lines.append(f"[{sev}] {f.rule_id} {loc} ({key}): {msg}")
    summary = (
        f"locale-gate: scanned {len(report.files_scanned)} file(s), "
        f"{report.error_count} error(s), {report.warning_count} warning(s), {report.info_count} info"
    )
    if lines:
        lines.append("")
    lines.append(summary)
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(report: AuditReport) -> str:
    lines = [
        "## locale-gate Audit Report",
        "",
        f"- **Files scanned:** {len(report.files_scanned)}",
        f"- **Errors:** {report.error_count} | **Warnings:** {report.warning_count} | **Info:** {report.info_count}",
        "",
    ]
    if not report.findings:
        lines.append("No localization security or integrity issues found.")
        return "\n".join(lines)

    lines.extend([
        "| Severity | Rule | File:Line | Key | Message |",
        "| --- | --- | --- | --- | --- |",
    ])
    for f in report.findings:
        lines.append(
            f"| {f.severity.upper()} | `{f.rule_id}` | "
            f"`{_escape_markdown_cell(f.file)}:{f.line}` | "
            f"`{_escape_markdown_cell(f.key)}` | "
            f"{_escape_markdown_cell(f.message)} |"
        )
    return "\n".join(lines)


def format_github_annotations(report: AuditReport) -> str:
    lines: list[str] = []
    for f in report.findings:
        level = "error" if f.severity == "error" else ("warning" if f.severity == "warning" else "notice")
        f_prop = _escape_github_command_prop(f.file)
        title = _escape_github_command_prop(f"locale-gate {f.rule_id}")
        data = _escape_github_command_data(f"[{f.key}] {f.message}")
        lines.append(f"::{level} file={f_prop},line={f.line},title={title}::{data}")
    return "\n".join(lines)


def build_sarif_dict(report: AuditReport) -> dict[str, Any]:
    rules_arr: list[dict[str, Any]] = []
    for rule_id in sorted(RULES.keys()):
        spec = RULES[rule_id]
        level = "error" if spec.severity == "error" else ("warning" if spec.severity == "warning" else "note")
        rules_arr.append({
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.summary},
            "fullDescription": {"text": spec.help_text},
            "defaultConfiguration": {"level": level},
            "properties": {
                "security-severity": spec.security_severity,
                "tags": ["security", "localization", "i18n"],
            },
        })

    results_arr: list[dict[str, Any]] = []
    for f in report.findings:
        level = "error" if f.severity == "error" else ("warning" if f.severity == "warning" else "note")
        results_arr.append({
            "ruleId": f.rule_id,
            "level": level,
            "message": {"text": f"[{f.key}] {f.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _to_sarif_uri(f.file)},
                        "region": {"startLine": max(1, int(f.line))},
                    }
                }
            ],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "locale-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/sniplayergamer-hash/locale-gate",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def format_sarif(report: AuditReport) -> str:
    return json.dumps(build_sarif_dict(report), indent=2, ensure_ascii=False)


def write_output_safely(out_path: str | Path, content: str) -> None:
    """Write an output file (e.g. --sarif-out) while refusing to clobber symlinks or directories."""
    p = Path(out_path)
    if p.is_symlink():
        raise ValueError(f"Refusing to write to symlink destination: {p}")
    if p.exists() and p.is_dir():
        raise ValueError(f"Refusing to overwrite directory: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def format_diff_text(diff: DiffResult) -> str:
    lines: list[str] = []
    if diff.introduced:
        lines.append(f"Introduced ({len(diff.introduced)}):")
        for f in diff.introduced:
            lines.append(
                f"  + [{f.severity.upper()}] {f.rule_id} {_sanitize_terminal(f.file)}:{f.line} "
                f"({_sanitize_terminal(f.key)}): {_sanitize_terminal(f.message)}"
            )
    if diff.resolved:
        lines.append(f"Resolved ({len(diff.resolved)}):")
        for f in diff.resolved:
            lines.append(
                f"  - [{f.severity.upper()}] {f.rule_id} ({_sanitize_terminal(f.key)}): {_sanitize_terminal(f.message)}"
            )
    lines.append(
        f"locale-gate diff: +{len(diff.introduced)} introduced, "
        f"-{len(diff.resolved)} resolved, {len(diff.unchanged)} unchanged"
    )
    return "\n".join(lines)


def format_stats_text(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "locale-gate stats: no locale files found."
    header = f"{'File':<40} {'Fmt':<13} {'Cov':>6} {'Keys':>8} {'Fuzzy':>5} {'Err':>4} {'Warn':>4}"
    lines = [header, "-" * len(header)]
    for r in rows:
        fname = _sanitize_terminal(str(r["file"]))
        if len(fname) > 40:
            fname = "..." + fname[-37:]
        keys_str = f"{r['translated']}/{r['total_keys']}"
        lines.append(
            f"{fname:<40} {r['format']:<13} {r['coverage_pct']:>5.1f}% {keys_str:>8} "
            f"{r['fuzzy']:>5} {r['errors']:>4} {r['warnings']:>4}"
        )
    return "\n".join(lines)
