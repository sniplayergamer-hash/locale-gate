"""Security scanners for localization strings: XSS/HTML, BiDi/Unicode, URLs, and secrets."""

from __future__ import annotations

from html.parser import HTMLParser
import re
from urllib.parse import urlparse


DANGEROUS_HTML_TAGS = frozenset({
    "script",
    "iframe",
    "object",
    "embed",
    "svg",
    "math",
    "style",
    "base",
    "meta",
    "link",
    "applet",
    "template",
    "portal",
})

VOID_HTML_TAGS = frozenset({
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
})

DANGEROUS_URI_SCHEMES = ("javascript:", "vbscript:", "data:text/html", "data:image/svg+xml")

# Trojan Source BiDi override/isolate controls (not normal RTL letters!)
BIDI_CONTROL_CODEPOINTS: dict[int, str] = {
    0x202A: "LRE (U+202A)",
    0x202B: "RLE (U+202B)",
    0x202C: "PDF (U+202C)",
    0x202D: "LRO (U+202D)",
    0x202E: "RLO (U+202E)",
    0x2066: "LRI (U+2066)",
    0x2067: "RLI (U+2067)",
    0x2068: "FSI (U+2068)",
    0x2069: "PDI (U+2069)",
    0x061C: "ALM (U+061C)",
}

INVISIBLE_SUSPICIOUS_CODEPOINTS: dict[int, str] = {
    0x200B: "ZWSP (U+200B)",
    0xFEFF: "BOM/ZWNBSP (U+FEFF)",
}

# Linear-time URL matchers (include backslash so WHATWG authority confusion like https://good\@evil is caught)
_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
_PROTO_REL_ATTR_RE = re.compile(
    r"""(?:href|src|action|formaction)\s*=\s*["']\s*(//[A-Za-z0-9.\-@\\]+\.[A-Za-z]{2,}[^\s"'<>]*)""",
    re.IGNORECASE,
)
_PROTO_REL_MD_RE = re.compile(r"\]\(\s*(//[A-Za-z0-9.\-@\\]+\.[A-Za-z]{2,}[^\s\)]*)\s*\)")

# High-confidence secret patterns (linear-time, always redacted in output)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b")),
    ("Stripe Live Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,128}\b")),
    ("OpenAI / Anthropic API Key", re.compile(r"\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{20,200}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,128}\b")),
    ("Private Key PEM Header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

# Blatant prompt-injection markers (only flagged if absent from source)
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore-previous-instructions", re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.IGNORECASE)),
    ("system-prompt-override", re.compile(r"\b(?:reveal|dump|print|leak)\s+(?:the\s+|your\s+)?system\s+prompt\b", re.IGNORECASE)),
    ("role-override-tag", re.compile(r"(?:<\|\s*im_start\s*\||\[INST\]|###\s*SYSTEM\s*:)", re.IGNORECASE)),
)


class _LocaleHTMLInspector(HTMLParser):
    """Safe stdlib HTML inspector that tracks tags, dangerous attrs, URIs, and balance."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attr_pairs: set[tuple[str, str]] = set()
        self.xss_reasons: list[str] = []
        self.stack: list[str] = []
        self.balance_errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tags.append(t)
        if t in DANGEROUS_HTML_TAGS:
            self.xss_reasons.append(f"dangerous tag <{t}>")
        if t not in VOID_HTML_TAGS:
            self.stack.append(t)
        self._check_attrs(t, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tags.append(t)
        if t in DANGEROUS_HTML_TAGS:
            self.xss_reasons.append(f"dangerous tag <{t}/>")
        self._check_attrs(t, attrs)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_HTML_TAGS:
            return
        if not self.stack:
            self.balance_errors.append(f"unexpected closing tag </{t}>")
            return
        if self.stack[-1] == t:
            self.stack.pop()
            return
        if t in self.stack:
            unclosed = self.stack[-1]
            self.balance_errors.append(f"mismatched closing tag </{t}> (expected </{unclosed}>)")
            while self.stack and self.stack[-1] != t:
                self.stack.pop()
            if self.stack and self.stack[-1] == t:
                self.stack.pop()
        else:
            self.balance_errors.append(f"unmatched closing tag </{t}>")

    def _check_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for raw_name, raw_val in attrs:
            name = (raw_name or "").strip().lower()
            val = (raw_val or "").strip()
            self.attr_pairs.add((tag, name))
            if name.startswith("on") and len(name) > 2:
                self.xss_reasons.append(f"inline event handler '{name}' on <{tag}>")
            if name == "srcdoc":
                self.xss_reasons.append(f"dangerous attribute 'srcdoc' on <{tag}>")
            if name == "style":
                norm_style = re.sub(r"[\x00-\x20]+", "", val).lower()
                if "expression(" in norm_style or "javascript:" in norm_style or "url(data:" in norm_style:
                    self.xss_reasons.append(f"dangerous CSS expression/URI in style attribute on <{tag}>")
            if name in ("href", "src", "xlink:href", "action", "formaction", "data", "poster"):
                normalized = re.sub(r"[\x00-\x20]+", "", val).lower()
                for scheme in DANGEROUS_URI_SCHEMES:
                    if normalized.startswith(scheme):
                        self.xss_reasons.append(f"dangerous URI scheme '{scheme}' in {name} on <{tag}>")
                        break

    def finalize(self) -> None:
        if self.stack:
            unclosed = ", ".join(f"<{t}>" for t in reversed(self.stack))
            self.balance_errors.append(f"unclosed HTML tag(s): {unclosed}")


def inspect_html(text: str) -> dict[str, object]:
    """Inspect a string for HTML tags, XSS vectors, and tag balance."""
    low = text.lower()
    has_scheme = any(s in low for s in DANGEROUS_URI_SCHEMES)
    if "<" not in text and not has_scheme:
        return {
            "tags": [],
            "attr_pairs": set(),
            "xss_reasons": [],
            "balance_errors": [],
        }

    inspector = _LocaleHTMLInspector()
    inspector.feed(text)
    inspector.close()
    inspector.finalize()

    xss = list(inspector.xss_reasons)
    compact = re.sub(r"[\x00-\x20]+", "", text).lower()
    for scheme in DANGEROUS_URI_SCHEMES:
        if scheme in compact and not any(scheme in r for r in xss):
            xss.append(f"dangerous URI scheme '{scheme}'")

    return {
        "tags": inspector.tags,
        "attr_pairs": inspector.attr_pairs,
        "xss_reasons": xss,
        "balance_errors": inspector.balance_errors,
    }


def detect_bidi_and_invisible(text: str) -> list[str]:
    """Detect Trojan Source BiDi controls, Unicode Tag block chars, and suspicious invisible chars."""
    found: list[str] = []
    seen: set[str] = set()
    for ch in text:
        cp = ord(ch)
        label: str | None = None
        if cp in BIDI_CONTROL_CODEPOINTS:
            label = BIDI_CONTROL_CODEPOINTS[cp]
        elif 0xE0000 <= cp <= 0xE007F:
            label = f"Unicode Tag (U+{cp:04X})"
        elif cp in INVISIBLE_SUSPICIOUS_CODEPOINTS:
            label = INVISIBLE_SUSPICIOUS_CODEPOINTS[cp]
        if label and label not in seen:
            seen.add(label)
            found.append(label)
    return found


def _extract_hosts_from_url_candidate(raw_url: str) -> set[str]:
    cleaned = raw_url.rstrip(".,;:!?")
    out: set[str] = set()
    # Parse both raw and backslash-normalized forms to catch WHATWG authority confusion (https://good\@evil)
    candidates = [cleaned]
    if "\\" in cleaned:
        candidates.append(cleaned.replace("\\", "/"))
        # Also test stripping backslashes inside authority before '@' (e.g., https://good\@evil -> https://good@evil)
        scheme_sep = cleaned.find("://")
        if scheme_sep != -1:
            rest = cleaned[scheme_sep + 3 :]
            if "@" in rest:
                candidates.append(cleaned[: scheme_sep + 3] + rest.replace("\\", ""))
    for cand in candidates:
        try:
            parsed = urlparse(cand)
            if parsed.hostname:
                host = parsed.hostname.lower().rstrip(".")
                if host:
                    out.add(host)
        except ValueError:
            continue
    return out


def extract_url_hosts(text: str) -> set[str]:
    """Extract normalized lowercase hostnames from http(s) and protocol-relative //host URLs."""
    hosts: set[str] = set()
    for m in _URL_RE.finditer(text):
        hosts.update(_extract_hosts_from_url_candidate(m.group(0)))

    for pat in (_PROTO_REL_ATTR_RE, _PROTO_REL_MD_RE):
        for m in pat.finditer(text):
            hosts.update(_extract_hosts_from_url_candidate("https:" + m.group(1)))

    return hosts


def detect_secrets(text: str) -> list[str]:
    """Return high-confidence secret pattern labels (NEVER returning raw secret text)."""
    matches: list[str] = []
    for label, pat in _SECRET_PATTERNS:
        if pat.search(text):
            matches.append(label)
    return matches


def detect_prompt_injection_markers(text: str) -> list[str]:
    """Detect blatant prompt-injection override phrases."""
    hits: list[str] = []
    for label, pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return hits
