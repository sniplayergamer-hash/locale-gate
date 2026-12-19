"""JSON and Flutter ARB parser with duplicate-key detection, depth guard, and line tracking."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import LocaleEntry, ParseResult


_KEY_LINE_RE = re.compile(r'^\s*"((?:\\.|[^"\\])*)"\s*:')
MAX_JSON_DEPTH = 128


def _index_key_lines(text: str) -> dict[str, list[int]]:
    """Collect 1-based line numbers for JSON object property keys."""
    lines_by_key: dict[str, list[int]] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = _KEY_LINE_RE.match(line)
        if not m:
            continue
        raw_key = m.group(1)
        try:
            decoded_key = json.loads(f'"{raw_key}"')
        except json.JSONDecodeError:
            decoded_key = raw_key
        lines_by_key.setdefault(decoded_key, []).append(idx)
    return lines_by_key


class _DupTrackingObject:
    """Marker preserving key-value pairs in insertion order with duplicate tracking."""

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.pairs = pairs


def _unwrap_iterative(root: Any, max_depth: int = MAX_JSON_DEPTH) -> Any:
    if isinstance(root, _DupTrackingObject):
        if max_depth <= 0:
            return {}
        return {k: _unwrap_iterative(v, max_depth - 1) for k, v in root.pairs}
    if isinstance(root, list):
        if max_depth <= 0:
            return []
        return [_unwrap_iterative(v, max_depth - 1) for v in root]
    return root


def parse_json_arb_text(text: str, *, path: str = "<memory>", is_arb: bool = False) -> ParseResult:
    fmt = "arb" if is_arb else "json"
    result = ParseResult(path=path, format_name=fmt)

    if not text.strip():
        result.errors.append((1, f"Empty {fmt.upper()} locale file"))
        return result

    lines_by_key = _index_key_lines(text)
    key_cursor: dict[str, int] = {}

    def _next_line(leaf_key: str) -> int:
        occurrences = lines_by_key.get(leaf_key)
        if not occurrences:
            return 1
        pos = key_cursor.get(leaf_key, 0)
        key_cursor[leaf_key] = pos + 1
        return occurrences[pos] if pos < len(occurrences) else occurrences[-1]

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> _DupTrackingObject:
        return _DupTrackingObject(pairs)

    try:
        parsed = json.loads(text, object_pairs_hook=_pairs_hook)
    except json.JSONDecodeError as exc:
        result.errors.append((exc.lineno or 1, f"Invalid JSON syntax: {exc.msg}"))
        return result
    except RecursionError:
        result.errors.append((1, f"Excessive JSON nesting depth (exceeds parser recursion limit)"))
        return result

    if not isinstance(parsed, _DupTrackingObject):
        result.errors.append((1, f"Top-level {fmt.upper()} value must be an object"))
        return result

    arb_meta: dict[str, dict[str, Any]] = {}
    depth_exceeded = False

    # Iterative DFS to guarantee O(N) stack-safe traversal on arbitrarily nested JSON
    stack: list[tuple[_DupTrackingObject, str, int]] = [(parsed, "", 0)]
    while stack:
        obj, prefix, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            depth_exceeded = True
            continue

        seen_local: dict[str, int] = {}
        children_to_push: list[tuple[_DupTrackingObject, str, int]] = []

        for k, v in obj.pairs:
            line_no = _next_line(k)
            full_key = f"{prefix}.{k}" if prefix else k

            if k in seen_local:
                result.duplicates.append((full_key, seen_local[k], line_no))
            else:
                seen_local[k] = line_no

            if is_arb and not prefix and k.startswith("@"):
                if k == "@@locale" and isinstance(v, str):
                    result.locale_hint = v
                elif not k.startswith("@@") and isinstance(v, _DupTrackingObject):
                    arb_meta[k[1:]] = _unwrap_iterative(v)
                continue

            if isinstance(v, _DupTrackingObject):
                children_to_push.append((v, full_key, depth + 1))
            elif isinstance(v, str):
                entry = LocaleEntry(key=full_key, value=v, line=line_no)
                if full_key not in result.entries:
                    result.ordered_keys.append(full_key)
                result.entries[full_key] = entry
            elif isinstance(v, list):
                for idx, item in enumerate(v):
                    item_key = f"{full_key}[{idx}]"
                    if isinstance(item, _DupTrackingObject):
                        children_to_push.append((item, item_key, depth + 1))
                    elif isinstance(item, str):
                        entry = LocaleEntry(key=item_key, value=item, line=line_no)
                        if item_key not in result.entries:
                            result.ordered_keys.append(item_key)
                        result.entries[item_key] = entry
            elif v is None:
                entry = LocaleEntry(key=full_key, value="", line=line_no)
                if full_key not in result.entries:
                    result.ordered_keys.append(full_key)
                result.entries[full_key] = entry

        # Reverse so left-to-right document order is preserved on LIFO stack
        for child in reversed(children_to_push):
            stack.append(child)

    if depth_exceeded:
        result.errors.append((1, f"JSON nesting depth exceeds safe limit ({MAX_JSON_DEPTH} levels)"))

    if is_arb and arb_meta:
        for base_key, meta in arb_meta.items():
            if base_key in result.entries:
                result.entries[base_key].metadata = meta

    return result
