"""Command-line interface for locale-gate."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .diffing import compute_stats, diff_paths
from .discovery import audit_path
from .models import AuditReport, DEFAULT_MAX_FILE_BYTES, RULES
from .reporters import (
    format_diff_text,
    format_github_annotations,
    format_json,
    format_markdown,
    format_sarif,
    format_stats_text,
    format_text,
    write_output_safely,
)


_SEVERITY_RANK = {"info": 1, "warning": 2, "error": 3}


def _should_fail(report: AuditReport, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = _SEVERITY_RANK.get(fail_on, 3)
    return any(_SEVERITY_RANK.get(f.severity, 1) >= threshold for f in report.findings)


def _positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got '{raw}'") from exc
    if val < 1024 or val > 100 * 1024 * 1024:
        raise argparse.ArgumentTypeError("--max-file-bytes must be between 1024 and 104857600 (100 MiB)")
    return val


def _parse_ignore_rules(values: Sequence[str] | None) -> list[str]:
    if not values:
        return []
    out: list[str] = []
    for item in values:
        for part in item.split(","):
            code = part.strip().upper()
            if code:
                out.append(code)
    return out


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="locale-gate",
        description="Zero-dependency offline localization security & integrity auditor (JSON, PO, ARB, Android XML, Apple .strings).",
    )
    parser.add_argument("--version", action="version", version=f"locale-gate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Audit a locale file or directory")
    p_audit.add_argument("target", help="Target locale file or directory")
    p_audit.add_argument("-s", "--source", default=None, help="Source locale file or directory (optional)")
    p_audit.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "md", "sarif", "github"),
        default="text",
        help="Output format (default: text)",
    )
    p_audit.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "never"),
        default="error",
        help="Exit with code 1 if findings at or above this severity exist (default: error)",
    )
    p_audit.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        help="Comma-separated or repeatable rule IDs to ignore (e.g. LG012,LG014)",
    )
    p_audit.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 report to this file path")
    p_audit.add_argument(
        "--max-file-bytes",
        type=_positive_int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="Maximum locale file size in bytes (default: 10485760 = 10 MiB)",
    )

    # diff
    p_diff = sub.add_parser("diff", help="Compare findings between base and head locale files/dirs")
    p_diff.add_argument("--base", required=True, help="Base locale file or directory")
    p_diff.add_argument("--head", required=True, help="Head locale file or directory")
    p_diff.add_argument("-s", "--source", default=None, help="Source locale file or directory (optional)")
    p_diff.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format")
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 1 if any new error/warning finding was introduced in head",
    )
    p_diff.add_argument("--ignore-rule", action="append", default=[], help="Rule IDs to ignore")
    p_diff.add_argument("--max-file-bytes", type=_positive_int, default=DEFAULT_MAX_FILE_BYTES)

    # stats
    p_stats = sub.add_parser("stats", help="Show translation coverage and health summary per locale file")
    p_stats.add_argument("target", help="Target locale file or directory")
    p_stats.add_argument("-s", "--source", default=None, help="Source locale file (optional)")
    p_stats.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format")
    p_stats.add_argument("--max-file-bytes", type=_positive_int, default=DEFAULT_MAX_FILE_BYTES)

    # rules
    p_rules = sub.add_parser("rules", help="List all LG001-LG016 rules")
    p_rules.add_argument("-f", "--format", choices=("text", "json"), default="text", help="Output format")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        if args.format == "json":
            payload = [
                {
                    "rule_id": r.rule_id,
                    "name": r.name,
                    "severity": r.severity,
                    "security_severity": r.security_severity,
                    "summary": r.summary,
                }
                for r in (RULES[k] for k in sorted(RULES))
            ]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for k in sorted(RULES):
                r = RULES[k]
                print(f"{r.rule_id} [{r.severity.upper():7s}] {r.name}: {r.summary}")
        return 0

    if args.command == "audit":
        ignore = _parse_ignore_rules(args.ignore_rule)
        report = audit_path(
            args.target,
            source=args.source,
            ignore_rules=ignore,
            max_file_bytes=args.max_file_bytes,
        )
        if args.sarif_out:
            try:
                write_output_safely(args.sarif_out, format_sarif(report))
            except (ValueError, OSError) as exc:
                print(f"locale-gate error: {exc}", file=sys.stderr)
                return 2

        if args.format == "json":
            print(format_json(report))
        elif args.format == "md":
            print(format_markdown(report))
        elif args.format == "sarif":
            print(format_sarif(report))
        elif args.format == "github":
            out = format_github_annotations(report)
            if out:
                print(out)
        else:
            print(format_text(report))

        return 1 if _should_fail(report, args.fail_on) else 0

    if args.command == "diff":
        ignore = _parse_ignore_rules(args.ignore_rule)
        diff = diff_paths(
            args.base,
            args.head,
            source=args.source,
            ignore_rules=ignore,
            max_file_bytes=args.max_file_bytes,
        )
        if args.format == "json":
            print(json.dumps(diff.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(format_diff_text(diff))
        if args.fail_on_regression and any(f.severity in ("error", "warning") for f in diff.introduced):
            return 1
        return 0

    if args.command == "stats":
        rows = compute_stats(args.target, source=args.source, max_file_bytes=args.max_file_bytes)
        if args.format == "json":
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            print(format_stats_text(rows))
        return 0

    return 2
