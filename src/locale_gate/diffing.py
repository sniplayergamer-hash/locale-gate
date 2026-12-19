"""PR regression diffing and locale coverage statistics."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .discovery import audit_path, discover_locale_files
from .models import AuditReport, DEFAULT_MAX_FILE_BYTES, Finding
from .parsers import detect_format, parse_file


@dataclass
class DiffResult:
    introduced: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "introduced": len(self.introduced),
                "resolved": len(self.resolved),
                "unchanged": len(self.unchanged),
                "introduced_errors": sum(1 for f in self.introduced if f.severity == "error"),
                "introduced_warnings": sum(1 for f in self.introduced if f.severity == "warning"),
            },
            "introduced": [f.to_dict() for f in self.introduced],
            "resolved": [f.to_dict() for f in self.resolved],
            "unchanged": [f.to_dict() for f in self.unchanged],
        }


def _fingerprint(f: Finding) -> tuple[str, str, str]:
    return (f.rule_id, f.key, f.message)


def diff_reports(base_report: AuditReport, head_report: AuditReport) -> DiffResult:
    """Compare findings between base and head audit reports to isolate PR regressions."""
    base_counts: dict[tuple[str, str, str], int] = {}
    for f in base_report.findings:
        fp = _fingerprint(f)
        base_counts[fp] = base_counts.get(fp, 0) + 1

    head_counts: dict[tuple[str, str, str], int] = {}
    for f in head_report.findings:
        fp = _fingerprint(f)
        head_counts[fp] = head_counts.get(fp, 0) + 1

    introduced: list[Finding] = []
    unchanged: list[Finding] = []
    resolved: list[Finding] = []

    seen_in_head: dict[tuple[str, str, str], int] = {}
    for f in head_report.findings:
        fp = _fingerprint(f)
        seen_in_head[fp] = seen_in_head.get(fp, 0) + 1
        if seen_in_head[fp] <= base_counts.get(fp, 0):
            unchanged.append(f)
        else:
            introduced.append(f)

    seen_in_base: dict[tuple[str, str, str], int] = {}
    for f in base_report.findings:
        fp = _fingerprint(f)
        seen_in_base[fp] = seen_in_base.get(fp, 0) + 1
        if seen_in_base[fp] > head_counts.get(fp, 0):
            resolved.append(f)

    return DiffResult(introduced=introduced, resolved=resolved, unchanged=unchanged)


def diff_paths(
    base_path: str | Path,
    head_path: str | Path,
    *,
    source: str | Path | None = None,
    ignore_rules: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> DiffResult:
    base_report = audit_path(base_path, source=source, ignore_rules=ignore_rules, max_file_bytes=max_file_bytes)
    head_report = audit_path(head_path, source=source, ignore_rules=ignore_rules, max_file_bytes=max_file_bytes)
    return diff_reports(base_report, head_report)


def compute_stats(
    target: str | Path,
    *,
    source: str | Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[dict[str, Any]]:
    """Compute per-file translation coverage, fuzzy count, and error/warning counts."""
    target_path = Path(target)
    source_path = Path(source) if source is not None else None
    src_res = parse_file(source_path, max_file_bytes=max_file_bytes) if (source_path and source_path.is_file()) else None
    src_fmt = detect_format(source_path) if (source_path and source_path.is_file()) else None

    files = discover_locale_files(target_path)
    rows: list[dict[str, Any]] = []
    for f in files:
        if source_path and source_path.is_file():
            try:
                if f.resolve() == source_path.resolve():
                    continue
            except OSError:
                pass
            if src_fmt and detect_format(f) != src_fmt:
                continue

        res = parse_file(f, max_file_bytes=max_file_bytes)
        report = audit_path(f, source=source_path if (source_path and source_path.is_file()) else None, max_file_bytes=max_file_bytes)
        total_keys = len(src_res.entries) if src_res is not None else len(res.entries)
        translated = 0
        if src_res is not None:
            for k in src_res.entries:
                e = res.entries.get(k)
                if e is not None and e.value.strip():
                    translated += 1
        else:
            translated = sum(1 for e in res.entries.values() if e.value.strip())

        fuzzy_count = sum(1 for e in res.entries.values() if "fuzzy" in e.flags)
        pct = round((translated / total_keys) * 100.0, 1) if total_keys > 0 else 100.0
        rows.append({
            "file": str(f),
            "format": res.format_name,
            "total_keys": total_keys,
            "translated": translated,
            "coverage_pct": pct,
            "fuzzy": fuzzy_count,
            "errors": report.error_count,
            "warnings": report.warning_count,
        })
    return rows
