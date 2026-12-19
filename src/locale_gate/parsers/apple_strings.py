"""Apple .strings localization file parser with O(N) line tracking, comments, escapes, and duplicate checks."""

from __future__ import annotations

from ..models import LocaleEntry, ParseResult


def _read_quoted(text: str, pos: int) -> tuple[str | None, int, str | None]:
    """Read a double-quoted string starting at text[pos] == '"'."""
    n = len(text)
    i = pos + 1
    out: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                return None, i, "Unterminated escape sequence in .strings literal"
            nxt = text[i + 1]
            if nxt == "n":
                out.append("\n")
                i += 2
            elif nxt == "r":
                out.append("\r")
                i += 2
            elif nxt == "t":
                out.append("\t")
                i += 2
            elif nxt == '"':
                out.append('"')
                i += 2
            elif nxt == "\\":
                out.append("\\")
                i += 2
            elif nxt in ("U", "u") and i + 5 < n:
                hex_part = text[i + 2 : i + 6]
                try:
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                except ValueError:
                    out.append("\\" + nxt)
                    i += 2
            else:
                out.append(nxt)
                i += 2
        elif ch == '"':
            return "".join(out), i + 1, None
        else:
            out.append(ch)
            i += 1
    return None, i, "Unterminated quoted string in .strings file"


def _skip_ws_and_comments(text: str, pos: int) -> tuple[int, str | None]:
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                return n, "Unterminated /* block comment in .strings file"
            i = end + 2
        else:
            break
    return i, None


def parse_apple_strings_text(text: str, *, path: str = "<memory>") -> ParseResult:
    result = ParseResult(path=path, format_name="apple-strings")
    n = len(text)
    pos = 0
    seen: dict[str, int] = {}
    line_no = 1
    last_counted_pos = 0

    def _advance_line(cur_pos: int) -> int:
        nonlocal line_no, last_counted_pos
        if cur_pos > last_counted_pos:
            line_no += text.count("\n", last_counted_pos, cur_pos)
            last_counted_pos = cur_pos
        return line_no

    while pos < n:
        pos, cerr = _skip_ws_and_comments(text, pos)
        if cerr:
            result.errors.append((_advance_line(pos), cerr))
            return result
        if pos >= n:
            break

        entry_line = _advance_line(pos)

        if text[pos] == '"':
            key, pos, kerr = _read_quoted(text, pos)
            if kerr or key is None:
                result.errors.append((entry_line, kerr or "Invalid key"))
                return result
        else:
            start = pos
            while pos < n and text[pos] not in ' \t\r\n=;"/':
                pos += 1
            key = text[start:pos]
            if not key:
                result.errors.append((entry_line, f"Unexpected character '{text[pos]}' in .strings file"))
                return result

        pos, cerr = _skip_ws_and_comments(text, pos)
        if cerr:
            result.errors.append((entry_line, cerr))
            return result
        if pos >= n or text[pos] != "=":
            result.errors.append((entry_line, f"Expected '=' after key '{key}' in .strings file"))
            return result
        pos += 1

        pos, cerr = _skip_ws_and_comments(text, pos)
        if cerr:
            result.errors.append((entry_line, cerr))
            return result
        if pos >= n or text[pos] != '"':
            result.errors.append((entry_line, f"Expected quoted value for key '{key}' in .strings file"))
            return result

        val, pos, verr = _read_quoted(text, pos)
        if verr or val is None:
            result.errors.append((entry_line, verr or "Invalid value"))
            return result

        pos, cerr = _skip_ws_and_comments(text, pos)
        if cerr:
            result.errors.append((entry_line, cerr))
            return result
        if pos >= n or text[pos] != ";":
            result.errors.append((entry_line, f"Expected ';' after value for key '{key}' in .strings file"))
            return result
        pos += 1

        if key in seen:
            result.duplicates.append((key, seen[key], entry_line))
        else:
            seen[key] = entry_line
            result.ordered_keys.append(key)
        result.entries[key] = LocaleEntry(key=key, value=val, line=entry_line)

    return result
