"""GNU gettext PO/POT parser with exact line tracking, flags, plurals, and duplicate checks."""

from __future__ import annotations

import re

from ..models import LocaleEntry, ParseResult


_PLURAL_STR_RE = re.compile(r'^msgstr\[(\d+)\]\s+(".*")\s*$')
_DIRECTIVE_RE = re.compile(r'^(msgctxt|msgid|msgid_plural|msgstr)\s+(".*")\s*$')
_CONTINUATION_RE = re.compile(r'^(".*")\s*$')


def _unescape_po_string(quoted: str) -> tuple[str | None, str | None]:
    if len(quoted) < 2 or quoted[0] != '"' or quoted[-1] != '"':
        return None, "Malformed quoted string literal"
    inner = quoted[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\":
            if i + 1 >= n:
                return None, "Trailing backslash in PO string literal"
            nxt = inner[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "a":
                out.append("\a")
            elif nxt == "b":
                out.append("\b")
            elif nxt == "f":
                out.append("\f")
            elif nxt == "v":
                out.append("\v")
            else:
                out.append("\\" + nxt)
            i += 2
        elif ch == '"':
            return None, "Unescaped double quote inside PO string literal"
        else:
            out.append(ch)
            i += 1
    return "".join(out), None


def parse_po_text(text: str, *, path: str = "<memory>") -> ParseResult:
    result = ParseResult(path=path, format_name="po")
    lines = text.splitlines()

    cur_flags: list[str] = []
    cur_msgctxt: list[str] | None = None
    cur_msgid: list[str] | None = None
    cur_msgid_plural: list[str] | None = None
    cur_msgstr: list[str] | None = None
    cur_msgstr_plurals: dict[int, list[str]] = {}
    cur_field: str | None = None
    cur_plural_idx: int | None = None
    cur_start_line: int | None = None
    seen_entries: dict[str, int] = {}

    def _flush() -> None:
        nonlocal cur_flags, cur_msgctxt, cur_msgid, cur_msgid_plural
        nonlocal cur_msgstr, cur_msgstr_plurals, cur_field, cur_plural_idx, cur_start_line

        if cur_msgid is None:
            cur_flags = []
            cur_msgctxt = None
            cur_msgid_plural = None
            cur_msgstr = None
            cur_msgstr_plurals = {}
            cur_field = None
            cur_plural_idx = None
            cur_start_line = None
            return

        msgid_str = "".join(cur_msgid)
        msgctxt_str = "".join(cur_msgctxt) if cur_msgctxt is not None else None
        line_no = cur_start_line or 1
        flags_tuple = tuple(cur_flags)

        # Skip PO header entry (msgid "" with no msgctxt), extracting Language hint if present.
        if msgid_str == "" and msgctxt_str is None:
            header_val = "".join(cur_msgstr or [])
            for hline in header_val.splitlines():
                if hline.lower().startswith("language:"):
                    lang = hline.split(":", 1)[1].strip()
                    if lang:
                        result.locale_hint = lang
                    break
        else:
            base_key = f"{msgctxt_str}\x04{msgid_str}" if msgctxt_str else msgid_str
            if cur_msgstr_plurals:
                for p_idx in sorted(cur_msgstr_plurals.keys()):
                    pkey = f"{base_key}[{p_idx}]"
                    if pkey in seen_entries:
                        result.duplicates.append((pkey, seen_entries[pkey], line_no))
                    else:
                        seen_entries[pkey] = line_no
                        result.ordered_keys.append(pkey)
                    src_for_entry = (
                        "".join(cur_msgid_plural) if (p_idx > 0 and cur_msgid_plural is not None) else msgid_str
                    )
                    result.entries[pkey] = LocaleEntry(
                        key=pkey,
                        value="".join(cur_msgstr_plurals[p_idx]),
                        line=line_no,
                        context=msgctxt_str,
                        plural_index=p_idx,
                        flags=flags_tuple,
                        metadata={"msgid": src_for_entry},
                    )
            else:
                if base_key in seen_entries:
                    result.duplicates.append((base_key, seen_entries[base_key], line_no))
                else:
                    seen_entries[base_key] = line_no
                    result.ordered_keys.append(base_key)
                result.entries[base_key] = LocaleEntry(
                    key=base_key,
                    value="".join(cur_msgstr or []),
                    line=line_no,
                    context=msgctxt_str,
                    flags=flags_tuple,
                    metadata={"msgid": msgid_str},
                )

        cur_flags = []
        cur_msgctxt = None
        cur_msgid = None
        cur_msgid_plural = None
        cur_msgstr = None
        cur_msgstr_plurals = {}
        cur_field = None
        cur_plural_idx = None
        cur_start_line = None

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            _flush()
            continue

        if stripped.startswith("#"):
            # Ignore obsolete entries (#~) cleanly
            if stripped.startswith("#~"):
                continue
            if stripped.startswith("#,"):
                raw_flags = stripped[2:].strip()
                for fl in raw_flags.split(","):
                    f_clean = fl.strip()
                    if f_clean:
                        cur_flags.append(f_clean)
            continue

        m_plural = _PLURAL_STR_RE.match(stripped)
        if m_plural:
            p_idx = int(m_plural.group(1))
            val, err = _unescape_po_string(m_plural.group(2))
            if err is not None or val is None:
                result.errors.append((line_no, f"PO syntax error: {err}"))
                continue
            cur_msgstr_plurals[p_idx] = [val]
            cur_field = "msgstr_plural"
            cur_plural_idx = p_idx
            continue

        m_dir = _DIRECTIVE_RE.match(stripped)
        if m_dir:
            directive, quoted = m_dir.group(1), m_dir.group(2)
            val, err = _unescape_po_string(quoted)
            if err is not None or val is None:
                result.errors.append((line_no, f"PO syntax error: {err}"))
                continue
            if directive == "msgctxt":
                if cur_msgid is not None:
                    _flush()
                cur_msgctxt = [val]
                cur_start_line = cur_start_line or line_no
                cur_field = "msgctxt"
            elif directive == "msgid":
                if cur_msgid is not None:
                    _flush()
                cur_msgid = [val]
                cur_start_line = cur_start_line or line_no
                cur_field = "msgid"
            elif directive == "msgid_plural":
                cur_msgid_plural = [val]
                cur_field = "msgid_plural"
            elif directive == "msgstr":
                cur_msgstr = [val]
                cur_field = "msgstr"
            continue

        m_cont = _CONTINUATION_RE.match(stripped)
        if m_cont and cur_field is not None:
            val, err = _unescape_po_string(m_cont.group(1))
            if err is not None or val is None:
                result.errors.append((line_no, f"PO syntax error: {err}"))
                continue
            if cur_field == "msgctxt" and cur_msgctxt is not None:
                cur_msgctxt.append(val)
            elif cur_field == "msgid" and cur_msgid is not None:
                cur_msgid.append(val)
            elif cur_field == "msgid_plural" and cur_msgid_plural is not None:
                cur_msgid_plural.append(val)
            elif cur_field == "msgstr" and cur_msgstr is not None:
                cur_msgstr.append(val)
            elif cur_field == "msgstr_plural" and cur_plural_idx is not None:
                cur_msgstr_plurals[cur_plural_idx].append(val)
            continue

        result.errors.append((line_no, f"Unrecognized PO line syntax: {stripped[:60]}"))

    _flush()
    return result
