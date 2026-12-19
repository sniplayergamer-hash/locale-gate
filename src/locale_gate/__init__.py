"""locale-gate: Zero-dependency offline localization security & integrity auditor."""

from __future__ import annotations

__version__ = "0.1.0"

from .diffing import DiffResult, compute_stats, diff_paths, diff_reports
from .discovery import audit_path, discover_locale_files
from .models import AuditReport, Finding, LocaleEntry, ParseResult, RULES, RuleSpec
from .parsers import detect_format, parse_file, parse_text
from .reporters import (
    build_sarif_dict,
    format_github_annotations,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from .rules import audit_file, audit_pair, audit_parse_result

__all__ = [
    "__version__",
    "AuditReport",
    "DiffResult",
    "Finding",
    "LocaleEntry",
    "ParseResult",
    "RULES",
    "RuleSpec",
    "audit_file",
    "audit_pair",
    "audit_parse_result",
    "audit_path",
    "build_sarif_dict",
    "compute_stats",
    "detect_format",
    "diff_paths",
    "diff_reports",
    "discover_locale_files",
    "format_github_annotations",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_text",
    "parse_file",
    "parse_text",
]
