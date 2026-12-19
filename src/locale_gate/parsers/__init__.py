"""Parser dispatch and safe file reading for locale-gate."""

from __future__ import annotations

from pathlib import Path

from ..models import DEFAULT_MAX_FILE_BYTES, ParseResult
from .android_xml import parse_android_xml_text
from .apple_strings import parse_apple_strings_text
from .json_arb import parse_json_arb_text
from .po_parser import parse_po_text


SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".json": "json",
    ".arb": "arb",
    ".po": "po",
    ".pot": "po",
    ".xml": "android-xml",
    ".strings": "apple-strings",
}


def detect_format(path: str | Path) -> str | None:
    p = Path(path)
    ext = p.suffix.lower()
    return SUPPORTED_EXTENSIONS.get(ext)


def decode_locale_bytes(raw: bytes, format_name: str) -> tuple[str | None, str | None]:
    """Safely decode raw file bytes with BOM handling and NUL-byte rejection."""
    # Apple .strings files are legitimately UTF-16LE/BE with BOM in legacy Xcode projects.
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        try:
            text = raw.decode("utf-16")
        except UnicodeDecodeError as exc:
            return None, f"Invalid UTF-16 encoding: {exc}"
        if "\x00" in text:
            return None, "File contains embedded NUL (U+0000) character"
        return text, None

    if b"\x00" in raw:
        return None, "Binary or NUL-byte (0x00) payload detected in locale file"

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return None, f"Invalid UTF-8 encoding: {exc}"

    return text, None


def parse_text(text: str, path: str, format_name: str) -> ParseResult:
    if format_name in ("json", "arb"):
        return parse_json_arb_text(text, path=path, is_arb=(format_name == "arb"))
    if format_name == "po":
        return parse_po_text(text, path=path)
    if format_name == "android-xml":
        return parse_android_xml_text(text, path=path)
    if format_name == "apple-strings":
        return parse_apple_strings_text(text, path=path)
    res = ParseResult(path=path, format_name="unknown")
    res.errors.append((1, f"Unsupported locale format: {format_name}"))
    return res


def parse_file(
    path: str | Path,
    *,
    format_name: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ParseResult:
    p = Path(path)
    fmt = format_name or detect_format(p)
    if fmt is None:
        res = ParseResult(path=str(p), format_name="unknown")
        res.errors.append((1, f"Unsupported file extension: '{p.suffix}'"))
        return res

    res = ParseResult(path=str(p), format_name=fmt)
    try:
        if not p.exists():
            res.errors.append((1, f"File does not exist: {p}"))
            return res
        if not p.is_file():
            res.errors.append((1, f"Path is not a regular file: {p}"))
            return res
        size = p.stat().st_size
        if size > max_file_bytes:
            res.errors.append(
                (1, f"File size ({size} bytes) exceeds safe limit ({max_file_bytes} bytes)")
            )
            return res
        raw = p.read_bytes()
    except OSError as exc:
        res.errors.append((1, f"Failed to read file: {exc}"))
        return res

    text, dec_err = decode_locale_bytes(raw, fmt)
    if dec_err is not None or text is None:
        res.errors.append((1, dec_err or "Failed to decode file"))
        return res

    return parse_text(text, path=str(p), format_name=fmt)
