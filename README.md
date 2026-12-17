# reproof

[![Crates.io](https://img.shields.io/crates/v/reproof.svg)](https://crates.io/crates/reproof)
[![Docs.rs](https://docs.rs/reproof/badge.svg)](https://docs.rs/reproof)
[![CI](https://github.com/omimibot/reproof/actions/workflows/ci.yml/badge.svg)](https://github.com/omimibot/reproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MSRV: 1.75](https://img.shields.io/badge/MSRV-1.75-orange.svg)](https://www.rust-lang.org)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](Cargo.toml)

**`reproof`** is a **zero-dependency, pure-Rust** static **ReDoS** (Regular Expression Denial of Service / Catastrophic Backtracking) analyzer, concrete attack witness synthesizer, deterministic backtracking VM verifier, and multi-language source scanner.

Unlike heuristic regex linters that guess from syntax alone, `reproof` only promotes a finding to `Proven` (`verified = true`) when **all three** succeed:
1. **Formal NFA Ambiguity Certificate** — Exact minterm partitioning + synchronized NFA product-graph SCC/DAG analysis detecting **EDA** (exponential ambiguity, `REDO-001`) and **IDA** (polynomial ambiguity with exact degree $O(n^d)$, `REDO-002`).
2. **Concrete Rejecting Witness Family** — Synthesizes a minimal `prefix + pump^k + suffix` family and verifies rejection for **all** $k \ge 1$ via an independent deterministic subset simulator (preventing false positives on early-matching unanchored patterns such as `(a|a)+`).
3. **Deterministic Backtracking VM Replay** — Replays the witness on an explicit-stack, step-counted backtracking NFA VM across increasing `k` values to empirically confirm exponential or degree-$d$ step growth under strict step/stack/memory budgets.

> **Safety guarantees:** `#![forbid(unsafe_code)]`, zero external crate dependencies (`std` only), never executes scanned code, never invokes host regex engines, and makes no network requests.

---

## Live Example

### Exponential ReDoS (`REDO-001`)

```console
$ reproof check '(a+)+$'
reproof  scalar-ascii-v1  mode search  max steps per input 200000
REDO-001 critical search Exponential Proven  "(a+)+$"
  Witness: "a" + "a" * k + "_"
  VM steps:  k=2 100 (Reject)  k=4 472 (Reject)  k=6 1996 (Reject)  k=8 8128 (Reject)
  Make alternatives disjoint or simplify ambiguous nested repetitions. Check captures and accepted language first. Bound input length or use a compatible linear-time engine.
Patterns: 1  Findings: 1  Candidates: 0  Diagnostics: 0
```

### Real-World Quadratic ReDoS (`REDO-002`, e.g. overlapping character classes)

```console
$ reproof check '^[a-z]+[A-Za-z0-9]*$'
reproof  scalar-ascii-v1  mode search  max steps per input 200000
REDO-002 medium search Polynomial O(n^2) Proven  "^[a-z]+[A-Za-z0-9]*$"
  Witness: "a" * k + "_"
  VM steps:  k=2 19 (Reject)  k=4 51 (Reject)  k=8 163 (Reject)  k=16 579 (Reject)  k=32 2179 (Reject)
  Remove overlap between repetitions by making their character sets disjoint or adding a delimiter. Check captures and accepted language first. Bound input length or use a compatible linear-time engine.
Patterns: 1  Findings: 1  Candidates: 0  Diagnostics: 0
```

Removing the overlap (`^[a-z][A-Za-z0-9]*$`) immediately passes with exit code `0`:

```console
$ reproof check '^[a-z][A-Za-z0-9]*$'
reproof  scalar-ascii-v1  mode search  max steps per input 200000
Patterns: 1  Findings: 0  Candidates: 0  Diagnostics: 0
```

---

## Installation

### From crates.io (recommended)

```bash
cargo install reproof
# or prebuilt binary without compiling:
cargo binstall reproof
```

### Prebuilt binaries (GitHub Releases)

Download archives for Linux (`x86_64`), macOS (`aarch64`), or Windows (`x86_64`) from [GitHub Releases](https://github.com/omimibot/reproof/releases).

### From source (GitHub)

```bash
cargo install --git https://github.com/omimibot/reproof.git
```

### As a Rust library

Add `reproof` to your `Cargo.toml` (MSRV **1.75+**, **0** transitive dependencies):

```rust
use reproof::{check_pattern, CheckOptions, Complexity, Flags, MatchMode};

fn main() {
    let options = CheckOptions {
        mode: MatchMode::Search,
        flags: Flags::default(),
        ..CheckOptions::default()
    };

    let report = check_pattern(r"^[a-z]+[A-Za-z0-9]*$", options);
    assert!(report.has_findings());

    let finding = &report.findings[0];
    assert_eq!(finding.rule_id, "REDO-002");
    assert_eq!(finding.complexity, Complexity::Polynomial { degree: 2 });
    assert!(finding.verified);

    // Materialize a concrete rejecting test input safely (bounded to LIMITS.input_scalars)
    let attack_input = finding.witness.expand(16).expect("within scalar limit");
    println!("Witness formula: {}", finding.witness.formula());
    println!("Concrete k=16 input: {attack_input:?}");
}
```

---

## CLI Usage

```text
reproof check <PATTERN> [--flags imsx] [--mode search|start|full]
              [--format text|json|sarif|html] [--max-steps N] [--strict]
              [--fail-on low|medium|high|critical] [--min-complexity poly|exp]
              [--output FILE]

reproof scan <PATHS...> [--lang auto|py|js|ts|java|rb|php|cs] [--no-ignore]
             [--format text|json|sarif|html] [--max-steps N] [--strict]
             [--fail-on low|medium|high|critical] [--min-complexity poly|exp]
             [--output FILE]
```

### Offline HTML reports

```sh
reproof check '^(a+)+$' --format html --output pattern.html
reproof scan src --format html --output report.html
```

Open the saved file in a browser. The report embeds its styles and scripts, follows
the system color scheme, and includes a light/dark toggle. Filter by complexity
or select **Verified** to hide unconfirmed candidates. Expand a result to inspect
the proof, attack input, and VM step counts. Diagnostics remain visible under
every filter. Without `--output`, HTML goes to standard output. The usual exit
codes apply even when the report is saved successfully.

### Inline suppressions

Place a directive at the start of a source comment on the pattern line or on the line immediately above it. Use the language’s usual comment syntax.

```python
# reproof:ignore[REDO-001] Input is limited to eight characters.
short_code = re.compile(r"^(a+)+$")
```

```csharp
var code = new Regex(@"^(a+)+$"); // reproof:ignore
```

```php
/* reproof:ignore[REDO-001,REDO-002] */
preg_match('/^a+a+$/', $value);
```

A bare directive suppresses all rules. A bracketed list suppresses only the listed rules. Trailing comments apply only to their own line. Suppressed findings are excluded from text, JSON, SARIF, HTML and exit status. The text summary counts them, and scan diagnostics remain visible.

Run `reproof scan . --no-ignore` to audit all patterns. Library callers can set `ScanOptions::respect_ignores` to `false`. The separate `--strict` flag hides unverified candidates.

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Completed with no findings meeting `--min-complexity` and `--fail-on` |
| `1` | At least one verified finding met or exceeded the threshold |
| `2` | CLI error, direct pattern syntax error, fatal I/O/budget error, or internal error |

> Unsupported regex constructs (such as backreferences, lookarounds, atomic groups, or possessive quantifiers) and per-pattern analysis caps are recorded as explicit skip/coverage diagnostics rather than exit-code-2 failures.

---

## Rules & Supported Languages

### Rules

| Rule ID | Name | Severity | CWE |
|---|---|---|---|
| `REDO-001` | Exponential ReDoS (EDA) | `critical` | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) |
| `REDO-002` | Polynomial ReDoS (IDA) | `medium` ($O(n^2)$) / `high` ($O(n^3+)$) | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) |

### Source Scanner Adapters

| Language | Extensions | Extracted Constructs |
|---|---|---|
| **Python** | `.py` | `re.compile`, `regex.compile`, `re.match`/`search`/`fullmatch`/`sub`/`subn`/`split`/`findall`/`finditer` with raw, normal, triple-quoted and ASCII bytes literals and `re.I`/`M`/`S`/`A`/`X` flags |
| **JavaScript / TypeScript** | `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx` | Context-aware `/pattern/flags` regex literals (distinguished from `/` division) and `new RegExp("...", "flags")` |
| **Java** | `.java` | `Pattern.compile`, `.matches`, `.replaceAll`, `.split` with Java string unescaping & `Pattern` flag constants |
| **Ruby** | `.rb` | Context-aware `/pattern/flags` literals and `Regexp.new("...")` |
| **PHP** | `.php`, `.phtml` | `preg_match`, `preg_match_all`, `preg_replace`, `preg_replace_callback`, `preg_split` and `preg_grep` |
| **C#** | `.cs` | `new Regex`, `Regex.IsMatch`, `Regex.Match`, `Regex.Matches`, `Regex.Replace` and `Regex.Split` |

PHP patterns can use single or double quotes, the delimiters `/`, `#`, `~`, `@`, `!` or `%`, and the modifiers `i`, `m`, `s` and `x`. Missing or invalid delimiters produce scan diagnostics.

C# patterns can use regular strings or verbatim strings such as `@"\d+"`. The scanner recognizes `RegexOptions.IgnoreCase`, `Multiline`, `Singleline` and `IgnorePatternWhitespace`, including combinations with `|`.

The scanner joins adjacent Python literals and strings joined by `+` in Python, Java, JavaScript, TypeScript and C#. Python bytes and text literals cannot be mixed.

Use `{,n}` for zero to *n* repetitions. Verbose mode (`--flags x` or `(?x)`) ignores unescaped ASCII whitespace and `#` comments outside character classes. The scanner recognizes Python `re.VERBOSE` or `re.X`, Java `Pattern.COMMENTS`, and Ruby `/x` or `Regexp::EXTENDED`.

Directory scanning skips symlinks and Windows junctions, ignores `.git`, `target`, `node_modules`, `.venv`, `dist`, and `build`, skips minified bundles and binary files, and reports exact 1-based Unicode scalar line/column coordinates.

---

## GitHub Code Scanning (SARIF 2.1.0)

`reproof` outputs OASIS-schema-validated **SARIF 2.1.0** with `CWE-1333` tags, `unicodeCodePoints` column positions, witness formulas, and VM step samples:

```yaml
name: ReDoS Audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  reproof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/omimibot/reproof.git
      - name: Scan repository for ReDoS
        run: reproof scan src --format sarif --output reproof.sarif
        continue-on-error: true
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reproof.sarif
```

---

## Architecture & Scope

For the complete formal specification (minterm partitioning, contextual Thompson NFA, work-counting automaton, Weideman/Allauzen-Mohri-Rastogi EDA/IDA product graphs, universal subset rejection, bounded explicit-stack VM, and resource limits), see [ARCHITECTURE.md](ARCHITECTURE.md).

**Scope notes:**
- Analysis and replay target the `scalar-ascii-v1` reference model (`\d`, `\w`, `\s`, `\b` use ASCII definitions; Unicode folding and engine-specific optimizations such as memoization or JIT cutoffs can differ across host runtimes).
- Lexical scanning extracts literal regexes and flags; dynamically constructed patterns and aliased functions are reported as coverage diagnostics rather than silently ignored.
- Zero findings does not constitute a universal safety proof across arbitrary host engines or dynamic patterns.

## License

Licensed under the [MIT License](LICENSE).
