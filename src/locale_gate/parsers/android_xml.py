"""Android strings.xml parser with strict XXE/DOCTYPE rejection and line tracking."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..models import LocaleEntry, ParseResult


_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_NAME_LINE_RE = re.compile(r'<\s*(?:string|plurals|string-array)\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']')


def _index_element_lines(text: str) -> dict[str, list[int]]:
    lines_by_name: dict[str, list[int]] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        for m in _NAME_LINE_RE.finditer(line):
            lines_by_name.setdefault(m.group(1), []).append(idx)
    return lines_by_name


def _inner_xml_text(elem: ET.Element) -> str:
    """Reconstruct inner text including inline HTML tags inside <string>."""
    parts: list[str] = []
    if elem.text:
        parts.append(elem.text)
    for child in elem:
        parts.append(ET.tostring(child, encoding="unicode"))
    return "".join(parts)


def parse_android_xml_text(text: str, *, path: str = "<memory>") -> ParseResult:
    result = ParseResult(path=path, format_name="android-xml")

    if not text.strip():
        result.errors.append((1, "Empty Android XML locale file"))
        return result

    # Strict XXE & Billion-Laughs pre-check before touching XML parser.
    m_forb = _FORBIDDEN_XML_DECL_RE.search(text)
    if m_forb:
        line_no = text.count("\n", 0, m_forb.start()) + 1
        result.errors.append(
            (line_no, "Forbidden XML <!DOCTYPE> or <!ENTITY> declaration detected (XXE/entity expansion risk)")
        )
        return result

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        line_no = exc.position[0] if getattr(exc, "position", None) else 1
        result.errors.append((line_no, f"Invalid XML syntax: {exc}"))
        return result

    if root.tag != "resources":
        result.errors.append((1, f"Expected <resources> root element, got <{root.tag}>"))
        return result

    lines_by_name = _index_element_lines(text)
    cursor: dict[str, int] = {}

    def _next_line(name: str) -> int:
        occ = lines_by_name.get(name)
        if not occ:
            return 1
        pos = cursor.get(name, 0)
        cursor[name] = pos + 1
        return occ[pos] if pos < len(occ) else occ[-1]

    seen: dict[str, int] = {}

    for child in root:
        tag = child.tag
        if tag == "string":
            name = child.attrib.get("name")
            if not name:
                result.errors.append((1, "<string> element missing required 'name' attribute"))
                continue
            if child.attrib.get("translatable", "").lower() == "false":
                continue
            line_no = _next_line(name)
            if name in seen:
                result.duplicates.append((name, seen[name], line_no))
            else:
                seen[name] = line_no
                result.ordered_keys.append(name)
            result.entries[name] = LocaleEntry(
                key=name,
                value=_inner_xml_text(child),
                line=line_no,
            )
        elif tag == "plurals":
            name = child.attrib.get("name")
            if not name:
                result.errors.append((1, "<plurals> element missing required 'name' attribute"))
                continue
            line_no = _next_line(name)
            for item in child:
                if item.tag != "item":
                    continue
                qty = item.attrib.get("quantity", "")
                pkey = f"{name}[{qty}]"
                if pkey in seen:
                    result.duplicates.append((pkey, seen[pkey], line_no))
                else:
                    seen[pkey] = line_no
                    result.ordered_keys.append(pkey)
                result.entries[pkey] = LocaleEntry(
                    key=pkey,
                    value=_inner_xml_text(item),
                    line=line_no,
                    metadata={"quantity": qty},
                )
        elif tag == "string-array":
            name = child.attrib.get("name")
            if not name:
                continue
            line_no = _next_line(name)
            idx = 0
            for item in child:
                if item.tag != "item":
                    continue
                akey = f"{name}[{idx}]"
                if akey in seen:
                    result.duplicates.append((akey, seen[akey], line_no))
                else:
                    seen[akey] = line_no
                    result.ordered_keys.append(akey)
                result.entries[akey] = LocaleEntry(
                    key=akey,
                    value=_inner_xml_text(item),
                    line=line_no,
                )
                idx += 1

    return result
