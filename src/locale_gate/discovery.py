"""Symlink-safe locale file discovery and source-to-target pairing."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

from .models import AuditReport, DEFAULT_MAX_FILE_BYTES
from .parsers import detect_format, parse_file
from .rules import audit_parse_result


SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".tox",
})

NON_LOCALE_JSON_NAMES = frozenset({
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "jsconfig.json",
    "composer.json",
    "manifest.json",
    "vercel.json",
    "deno.json",
    "bun.json",
    ".eslintrc.json",
    ".prettierrc.json",
})


def _is_candidate_dir_locale_file(entry: Path) -> bool:
    fmt = detect_format(entry)
    if fmt is None:
        return False
    low_name = entry.name.lower()
    if fmt == "json" and low_name in NON_LOCALE_JSON_NAMES:
        return False
    if fmt == "android-xml":
        parent_low = entry.parent.name.lower()
        if parent_low == "values" or parent_low.startswith("values-"):
            return True
        if "strings" in low_name or "plurals" in low_name:
            return True
        # Peek first 512 bytes for <resources to avoid flagging layout/manifest XMLs
        try:
            with entry.open("rb") as fh:
                head = fh.read(512)
            return b"<resources" in head
        except OSError:
            return False
    return True


def discover_locale_files(root: str | Path) -> list[Path]:
    """Walk a file or directory safely (guarding against circular symlinks) and return supported locale files."""
    p = Path(root)
    if p.is_file():
        return [p] if detect_format(p) is not None else []
    if not p.is_dir():
        return []

    found: list[Path] = []
    visited_dirs: set[tuple[int, int]] = set()

    def _walk(curr: Path) -> None:
        try:
            st = curr.stat()
        except OSError:
            return
        sig = (st.st_dev, st.st_ino)
        if sig in visited_dirs:
            return
        visited_dirs.add(sig)

        try:
            entries = sorted(curr.iterdir(), key=lambda x: x.name)
        except OSError:
            return

        for entry in entries:
            if entry.is_dir():
                if entry.name in SKIP_DIRS:
                    continue
                # Never follow directory symlinks to prevent traversal outside root
                if entry.is_symlink():
                    continue
                _walk(entry)
            elif entry.is_file():
                if entry.is_symlink():
                    continue
                if _is_candidate_dir_locale_file(entry):
                    found.append(entry)

    _walk(p)
    return found


def _same_resolved(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except OSError:
        return os.path.abspath(a) == os.path.abspath(b)


def audit_path(
    target: str | Path,
    *,
    source: str | Path | None = None,
    ignore_rules: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> AuditReport:
    """Audit a file or directory, pairing against a source file or source directory when provided."""
    target_path = Path(target)
    report = AuditReport()

    if not target_path.exists():
        # Delegate to parse_file to produce a clean LG010 finding
        res = parse_file(target_path, max_file_bytes=max_file_bytes)
        report.files_scanned.append(str(target_path))
        report.findings.extend(audit_parse_result(res, None, ignore_rules=ignore_rules))
        return report

    if source is None:
        files = discover_locale_files(target_path)
        for f in files:
            res = parse_file(f, max_file_bytes=max_file_bytes)
            report.files_scanned.append(str(f))
            report.findings.extend(audit_parse_result(res, None, ignore_rules=ignore_rules))
        return report

    source_path = Path(source)

    # Case 1: Single source file + single target file
    if source_path.is_file() and target_path.is_file():
        src_res = parse_file(source_path, max_file_bytes=max_file_bytes)
        tgt_res = parse_file(target_path, max_file_bytes=max_file_bytes)
        report.files_scanned.append(str(target_path))
        report.pairs_audited.append((str(source_path), str(target_path)))
        report.findings.extend(audit_parse_result(tgt_res, src_res, ignore_rules=ignore_rules))
        return report

    # Case 2: Single source file + target directory (e.g. --source locales/en.json locales/ or --source res/values/strings.xml res/)
    if source_path.is_file() and target_path.is_dir():
        src_fmt = detect_format(source_path)
        src_res = parse_file(source_path, max_file_bytes=max_file_bytes)
        files = discover_locale_files(target_path)
        for f in files:
            if _same_resolved(f, source_path):
                continue
            if src_fmt is not None and detect_format(f) != src_fmt:
                continue
            tgt_res = parse_file(f, max_file_bytes=max_file_bytes)
            report.files_scanned.append(str(f))
            report.pairs_audited.append((str(source_path), str(f)))
            report.findings.extend(audit_parse_result(tgt_res, src_res, ignore_rules=ignore_rules))
        return report

    # Case 3: Source directory + target directory (match by relative path, e.g. locales/en/common.json <-> locales/tr/common.json)
    if source_path.is_dir() and target_path.is_dir():
        src_files = discover_locale_files(source_path)
        src_by_rel = {f.relative_to(source_path): f for f in src_files}
        tgt_files = discover_locale_files(target_path)
        for f in tgt_files:
            rel = f.relative_to(target_path)
            matched_src = src_by_rel.get(rel)
            tgt_res = parse_file(f, max_file_bytes=max_file_bytes)
            report.files_scanned.append(str(f))
            if matched_src is not None:
                src_res = parse_file(matched_src, max_file_bytes=max_file_bytes)
                report.pairs_audited.append((str(matched_src), str(f)))
                report.findings.extend(audit_parse_result(tgt_res, src_res, ignore_rules=ignore_rules))
            else:
                report.findings.extend(audit_parse_result(tgt_res, None, ignore_rules=ignore_rules))
        return report

    # Fallback: source missing or incompatible
    src_res = parse_file(source_path, max_file_bytes=max_file_bytes)
    tgt_res = parse_file(target_path, max_file_bytes=max_file_bytes)
    report.files_scanned.append(str(target_path))
    report.findings.extend(audit_parse_result(tgt_res, src_res, ignore_rules=ignore_rules))
    return report
