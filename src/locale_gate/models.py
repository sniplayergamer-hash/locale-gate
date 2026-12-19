"""Data models and rule registry for locale-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    severity: str  # "error" | "warning" | "info"
    security_severity: str  # SARIF numeric string e.g. "9.0"
    summary: str
    help_text: str


RULES: dict[str, RuleSpec] = {
    "LG001": RuleSpec(
        rule_id="LG001",
        name="xss-html-injection",
        severity="error",
        security_severity="9.0",
        summary="Dangerous HTML or XSS payload injected in translation",
        help_text="Translation contains <script>, <iframe>, <object>, <embed>, <svg>, inline on* event handlers, or javascript:/vbscript:/data:text/html URIs not present in source.",
    ),
    "LG002": RuleSpec(
        rule_id="LG002",
        name="unauthorized-html-tag",
        severity="error",
        security_severity="7.5",
        summary="Translation introduces HTML tags or link attributes absent in source",
        help_text="Translation adds HTML elements (such as <a>, <img>, <form>, <style>) or href/src attributes that do not appear in the source locale string.",
    ),
    "LG003": RuleSpec(
        rule_id="LG003",
        name="bidi-invisible-unicode",
        severity="error",
        security_severity="8.5",
        summary="Trojan Source BiDi control or invisible Unicode Tag characters detected",
        help_text="Text contains dangerous BiDi override/isolate characters (U+202A-U+202E, U+2066-U+2069, U+061C), Unicode Tag block characters (U+E0000-U+E007F), or unexpected zero-width characters absent from source.",
    ),
    "LG004": RuleSpec(
        rule_id="LG004",
        name="url-domain-substitution",
        severity="error",
        security_severity="8.0",
        summary="External URL host changed or unexpected URL injected in translation",
        help_text="Translation replaces a source URL's domain with a different host or introduces an external URL not present in the source string.",
    ),
    "LG005": RuleSpec(
        rule_id="LG005",
        name="leaked-secret-in-locale",
        severity="error",
        security_severity="8.5",
        summary="Potential secret, API key, or private key leaked in locale file",
        help_text="Locale string matches a high-confidence credential pattern (AWS, GitHub, Stripe, OpenAI, Anthropic, Slack, JWT, or PEM private key). Value is redacted in reports.",
    ),
    "LG006": RuleSpec(
        rule_id="LG006",
        name="placeholder-mismatch",
        severity="error",
        security_severity="6.5",
        summary="Format placeholder or interpolation variable mismatch",
        help_text="Translation drops, renames, or adds runtime placeholders ({name}, {{name}}, %(name)s, %s/%d/%1$s, ${name}) relative to the source string, risking runtime crashes.",
    ),
    "LG007": RuleSpec(
        rule_id="LG007",
        name="icu-syntax-error",
        severity="error",
        security_severity="6.0",
        summary="Invalid ICU MessageFormat syntax or plural/select block",
        help_text="ICU MessageFormat string has unbalanced braces, invalid plural/select keyword, unknown CLDR plural category, or missing required 'other' branch.",
    ),
    "LG008": RuleSpec(
        rule_id="LG008",
        name="malformed-html-tags",
        severity="error",
        security_severity="5.5",
        summary="Unbalanced or mismatched HTML tags in translation",
        help_text="Translation contains unclosed or mismatched HTML tags (e.g., <b>text</i>) that can break UI rendering.",
    ),
    "LG009": RuleSpec(
        rule_id="LG009",
        name="duplicate-key",
        severity="error",
        security_severity="5.0",
        summary="Duplicate translation key in locale file",
        help_text="The same key appears multiple times in one locale file, causing silent overwrites depending on parser order.",
    ),
    "LG010": RuleSpec(
        rule_id="LG010",
        name="malformed-or-unsafe-file",
        severity="error",
        security_severity="7.0",
        summary="Malformed syntax, XXE/DOCTYPE payload, NUL byte, or oversized locale file",
        help_text="File could not be safely parsed due to syntax errors, forbidden XML DOCTYPE/ENTITY declarations, binary NUL bytes, or exceeding the max file size limit.",
    ),
    "LG011": RuleSpec(
        rule_id="LG011",
        name="missing-translation-key",
        severity="warning",
        security_severity="3.0",
        summary="Key present in source locale is missing in target locale",
        help_text="Target locale file does not define a key that exists in the source locale.",
    ),
    "LG012": RuleSpec(
        rule_id="LG012",
        name="extra-orphan-key",
        severity="warning",
        security_severity="2.0",
        summary="Orphan key in target locale does not exist in source locale",
        help_text="Target locale defines a key that is absent from the source locale.",
    ),
    "LG013": RuleSpec(
        rule_id="LG013",
        name="empty-translation",
        severity="warning",
        security_severity="3.0",
        summary="Empty or whitespace-only translation for non-empty source string",
        help_text="Source string has visible content, but the target translation is empty or whitespace-only.",
    ),
    "LG014": RuleSpec(
        rule_id="LG014",
        name="fuzzy-po-entry",
        severity="warning",
        security_severity="2.5",
        summary="Unverified fuzzy gettext PO entry",
        help_text="Gettext PO entry carries the '#, fuzzy' flag and should be reviewed before shipping to production.",
    ),
    "LG015": RuleSpec(
        rule_id="LG015",
        name="newline-boundary-mismatch",
        severity="warning",
        security_severity="2.0",
        summary="Leading or trailing newline mismatch between source and translation",
        help_text="Source string starts or ends with a newline character that is missing or added in the target translation.",
    ),
    "LG016": RuleSpec(
        rule_id="LG016",
        name="length-or-prompt-anomaly",
        severity="info",
        security_severity="4.0",
        summary="Extreme translation length expansion or prompt-injection marker",
        help_text="Translation is more than 4x longer than a >=20-char source string or introduces LLM prompt-injection override phrases absent from source.",
    ),
}


@dataclass
class LocaleEntry:
    key: str
    value: str
    line: int = 1
    context: str | None = None
    plural_index: int | None = None
    flags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParseResult:
    path: str
    format_name: str
    entries: dict[str, LocaleEntry] = field(default_factory=dict)
    ordered_keys: list[str] = field(default_factory=list)
    duplicates: list[tuple[str, int, int]] = field(default_factory=list)  # (key, first_line, dup_line)
    errors: list[tuple[int, str]] = field(default_factory=list)  # (line, message)
    locale_hint: str | None = None


@dataclass
class Finding:
    rule_id: str
    severity: str  # "error" | "warning" | "info"
    file: str
    line: int
    key: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "key": self.key,
            "message": self.message,
        }
        if self.details:
            out["details"] = self.details
        return out


@dataclass
class AuditReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: list[str] = field(default_factory=list)
    pairs_audited: list[tuple[str, str]] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "info")

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "files_scanned": len(self.files_scanned),
                "pairs_audited": len(self.pairs_audited),
                "total_findings": len(self.findings),
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "files": self.files_scanned,
            "findings": [f.to_dict() for f in self.findings],
        }
