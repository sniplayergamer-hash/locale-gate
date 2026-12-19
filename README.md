# locale-gate

**Zero-dependency offline localization (i18n/l10n) security and integrity auditor for JSON, Flutter ARB, GNU gettext PO/POT, Android `strings.xml`, and Apple `.strings` — with SARIF 2.1.0 and a Composite GitHub Action.**

Machine translation, crowd-sourced PRs, and third-party TMS syncs routinely smuggle broken placeholders, invalid ICU plural blocks, Trojan Source BiDi characters, phishing URL domain swaps, and XSS payloads into locale files that code linters never inspect. `locale-gate` catches all 16 classes of localization security and runtime bugs offline in milliseconds using only the Python 3.10+ standard library.

## Why locale-gate?

- **Zero runtime dependencies**: Pure Python 3.10+ standard library (`0` third-party packages, `0` compiled extensions, `0` network calls).
- **Security + integrity in one pass**: Detects XSS/HTML injection, unauthorized HTML tag smuggling, Trojan Source BiDi/invisible Unicode tags, external URL domain substitution (including protocol-relative `//host` and backslash authority tricks), leaked secrets, broken ICU MessageFormat, printf/mustache/brace placeholder drift, XXE/DOCTYPE payloads, and fuzzy PO entries.
- **5 native localization formats**: Nested/flat JSON (`i18next`, `react-intl`, Next.js), Flutter ARB (respecting `@key.placeholders`), GNU gettext PO/POT (respecting `no-c-format` / `no-python-format` flags and `#, fuzzy`), Android `strings.xml` (including `<plurals>` and `<string-array>`), and Apple `.strings` (UTF-8 and UTF-16).
- **CI-first outputs**: `text`, `json`, `md`, `github` annotations, and `sarif` (SARIF 2.1.0 for GitHub Code Scanning), plus `diff` (regression gating on PRs) and `stats` (coverage & error summary).

## Installation

Install directly from GitHub (requires Python 3.10+):

```bash
pip install git+https://github.com/sniplayergamer-hash/locale-gate.git
```

Or run from a local clone without installing:

```bash
git clone https://github.com/sniplayergamer-hash/locale-gate.git
cd locale-gate
PYTHONPATH=src python3 -m locale_gate --help
```

## Quick Start

### 1. Audit a target locale against its source locale

```bash
locale-gate audit examples/tr.json -s examples/en.json
```

Actual output on the bundled `examples/tr.json` vs `examples/en.json`:

```text
[ERROR] LG006 examples/tr.json:6 (greeting): Placeholder mismatch in 'greeting': missing ['{user_name}'], unexpected ['{kullanici_adi}']
[ERROR] LG007 examples/tr.json:7 (items): Invalid ICU MessageFormat in 'items': ICU 'plural' block for 'count' is missing required 'other' branch; invalid CLDR plural selector 'others' in ICU 'plural' block for 'count'
[ERROR] LG001 examples/tr.json:8 (delete_confirm): XSS / dangerous HTML payload in 'delete_confirm': inline event handler 'onerror' on <img>
[ERROR] LG002 examples/tr.json:8 (delete_confirm): Unauthorized HTML smuggled in 'delete_confirm': unexpected tag(s) <img>; unexpected link/source attr(s) <img src=...>
[ERROR] LG004 examples/tr.json:4 (nav.docs): URL host substitution in 'nav.docs': expected ['docs.example.com'], found unexpected host(s) ['evil-phish.example']

locale-gate: scanned 1 file(s), 5 error(s), 0 warning(s), 0 info
```

### 2. Audit a standalone gettext PO file

```bash
locale-gate audit examples/messages.po
```

Actual output:

```text
[WARNING] LG015 examples/messages.po:7 (Saved %(count)d files to %(path)s\n): Leading/trailing newline boundary mismatch in 'Saved %(count)d files to %(path)s\n'
[WARNING] LG014 examples/messages.po:11 (Account settings): Entry 'Account settings' is marked '#, fuzzy' and needs review before release

locale-gate: scanned 1 file(s), 0 error(s), 2 warning(s), 0 info
```

### 3. Check translation coverage and health stats

```bash
locale-gate stats examples/tr.json -s examples/en.json
```

Actual output:

```text
File                                     Fmt              Cov     Keys Fuzzy  Err Warn
--------------------------------------------------------------------------------------
examples/tr.json                         json          100.0%      5/5     0    5    0
```

### 4. Gate PR regressions with `diff`

```bash
locale-gate diff --base base/tr.json --head head/tr.json -s examples/en.json --fail-on-regression
```

### 5. Export SARIF 2.1.0 for GitHub Code Scanning

```bash
locale-gate audit locales/ -s locales/en.json --sarif-out results.sarif --fail-on error
```

## GitHub Action Usage

`locale-gate` ships a zero-install Composite GitHub Action (`action.yml`):

```yaml
name: Locale Security Gate
on: [pull_request]

jobs:
  locale-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: sniplayergamer-hash/locale-gate@main
        id: locale_gate
        with:
          target: locales/
          source: locales/en.json
          fail-on: error
          format: github
          sarif-out: locale-gate.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.locale_gate.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.locale_gate.outputs.sarif-file }}
```

## Rules (`LG001`–`LG016`)

Run `locale-gate rules` at any time to list all rules and severities:

| Rule | Severity | Slug | What it catches |
| --- | --- | --- | --- |
| `LG001` | ERROR | `xss-html-injection` | `<script>`, `<iframe>`, `<style>`, `srcdoc`, `javascript:`/`vbscript:`/`data:text/html` URIs, inline `on*` event handlers, CSS `expression()` |
| `LG002` | ERROR | `unauthorized-html-tag` | HTML tags or link/source attributes introduced in a translation when absent in the source string |
| `LG003` | ERROR | `bidi-invisible-unicode` | Trojan Source BiDi override/isolate controls (U+202A–U+202E, U+2066–U+2069) and invisible Unicode Tag characters (U+E0000–U+E007F) |
| `LG004` | ERROR | `url-domain-substitution` | External URL host swapped or unexpected URL injected in translation (covers `https://`, protocol-relative `//host`, Markdown links, and backslash/userinfo authority tricks) |
| `LG005` | ERROR | `leaked-secret-in-locale` | Private key headers, AWS access keys, GitHub/OpenAI/Stripe/Slack tokens, and bearer secrets leaked in locale values |
| `LG006` | ERROR | `placeholder-mismatch` | Missing, renamed, or extra placeholders across `{var}`, `{{var}}`, `%(name)s`, `%s`/`%1$s`, `${var}`, `$var`, and ARB `@key.placeholders` |
| `LG007` | ERROR | `icu-syntax-error` | Unbalanced ICU braces, invalid CLDR plural selectors, missing required `other` branch, or excessive nesting |
| `LG008` | ERROR | `malformed-html-tags` | Unclosed, mismatched, or stray closing HTML tags inside translated strings |
| `LG009` | ERROR | `duplicate-key` | Duplicate keys inside JSON, ARB, PO, Android XML, or Apple `.strings` files |
| `LG010` | ERROR | `malformed-or-unsafe-file` | Invalid JSON/XML/PO/strings syntax, XML `<!DOCTYPE>`/`<!ENTITY>` (XXE), NUL bytes, excessive nesting depth, or oversized files |
| `LG011` | WARNING | `missing-translation-key` | Key present in source locale is missing in target locale |
| `LG012` | WARNING | `extra-orphan-key` | Key exists in target locale but not in source locale |
| `LG013` | WARNING | `empty-translation` | Empty or whitespace-only translation for a non-empty source string |
| `LG014` | WARNING | `fuzzy-po-entry` | Unverified `#, fuzzy` gettext PO entry |
| `LG015` | WARNING | `newline-boundary-mismatch` | Leading or trailing newline mismatch between source and translation |
| `LG016` | INFO | `length-or-prompt-anomaly` | Extreme length expansion (UI overflow risk) or suspicious prompt-injection phrases |

Use `--ignore-rule LG012,LG014` to suppress specific rules per project.

## Comparison with Existing Tools

| Tool | Runtime & Deps | Formats | Security Gate (XSS, BiDi, URL Swaps, Secrets) | ICU & Placeholder Parity | SARIF 2.1.0 & GitHub Action |
| --- | --- | --- | --- | --- | --- |
| **locale-gate** (MIT) | Python 3.10+, **0 runtime deps** | JSON, Flutter ARB, PO/POT, Android XML, Apple `.strings` | Yes (`LG001`–`LG005`, `LG010`) | Yes (`LG006`, `LG007`) | Yes (SARIF 2.1.0 + Composite Action) |
| [translate/translate](https://github.com/translate/translate) (`pofilter`, GPL-3.0) | Python 3.11+ + compiled deps (`lxml`, `unicode-segmentation-rs`) | PO, XLIFF, TMX, etc. | No dedicated XSS/BiDi/URL-phishing security gate | Partial (PO variables/XML) | No |
| [mozilla/dennis](https://github.com/mozilla/dennis) (BSD-3-Clause) | Python | PO/POT only | No (no BiDi, URL-swap, or XSS attr checks) | PO placeholders & HTML lint | No |
| [lingualdev/i18n-check](https://github.com/lingualdev/i18n-check) | Node.js | JSON, YAML | No | Key presence & type checks only | No |
| [geomatico/i18n-linter](https://github.com/geomatico/i18n-linter) | Node.js | `react-i18next` JSON | No | Key completeness wrapper | No |

## When to Use / When NOT to Use

**Use `locale-gate` when:**
- You accept community, contractor, or AI-generated translations in PRs and want an offline CI security gate before merge.
- Your app ships web (JSON), Flutter (ARB), Python/Django/GNU (PO), Android (`strings.xml`), or iOS/macOS (`.strings`) locales and you want one zero-dependency CLI + SARIF report.
- You want to catch translated variable names (`{user_name}` -> `{kullanici_adi}`), broken ICU plural blocks, phishing link swaps, or invisible BiDi characters automatically.

**Do NOT use `locale-gate` when:**
- You need machine translation, glossary enforcement, or semantic fluency/grammar scoring (use a TMS or human review).
- Your project relies exclusively on YAML, XLIFF, or Java `.properties` files (not yet supported in v0.1.0; use `translate/translate` for XLIFF or `lingualdev/i18n-check` for YAML key checks).
- You need static analysis of application source code to find untranslated hardcoded strings in JSX/Swift/Kotlin (use framework-specific ESLint/SwiftLint/Android Lint plugins).

## Development & Testing

```bash
PYTHONPATH=src python3 -W error -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
