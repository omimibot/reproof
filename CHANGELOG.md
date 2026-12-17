# Changelog

All notable changes to `reproof` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-17

### Added
- Scan PHP `preg_*` calls in `.php` and `.phtml` files and C# `Regex` constructors and static methods in `.cs` files. Use `--lang php` or `--lang cs` to override detection.
- Suppress findings with `reproof:ignore` or a rule list such as `reproof:ignore[REDO-001]`. Run `reproof scan --no-ignore` to bypass these comments.

### Changed
- `Language` gains `Php` and `CSharp`. Update exhaustive matches to handle both variants.
- `ScanOptions::respect_ignores` defaults to `true`. `ScanReport::suppressed` counts verified findings removed from the report. Update exhaustive struct literals to include the new fields.

## [0.2.0] - 2026-12-16

### Added
- Repetition bounds with an omitted minimum, such as `{,3}` for `{0,3}`.
- Verbose regex mode through `--flags x`, inline and scoped `(?x)` flags, Python `re.VERBOSE` and `re.X`, Java `Pattern.COMMENTS`, and Ruby `/x` and `Regexp::EXTENDED`.
- Python ASCII bytes patterns with `b`, `rb`, and `br` prefixes. The scanner reports non-ASCII bytes and mixed text and bytes arguments.
- Python adjacent literals and literal string concatenation with `+` in Python, Java, JavaScript, and TypeScript. Source maps retain the original locations of all parts.

### Changed
- The public `Flags` struct now includes `verbose`, which defaults to `false`. Update exhaustive struct literals to include the field.

## [0.1.0] - 2026-12-14

### Added
- Zero-dependency pure-Rust (`std` only, `#![forbid(unsafe_code)]`, MSRV 1.75) static ReDoS analyzer.
- Exact scalar minterm partitioner and contextual Thompson NFA graph builder preserving parallel edges.
- Formal ambiguity detectors for **EDA** (exponential `REDO-001`) and **IDA** (polynomial `REDO-002` with exact degree).
- Rejecting attack witness synthesizer (`prefix + pump^k + suffix`) with deterministic subset simulation and universal rejection check.
- Explicit-stack deterministic backtracking VM verifier with bounded step/frame/input budgets.
- Multi-language lexical source scanner supporting Python, JavaScript/TypeScript, Java, and Ruby with exact 1-based Unicode scalar coordinates.
- Terminal text, deterministic JSON (`schema_version: 1.0`), and OASIS SARIF 2.1.0 output formatters.
- `reproof check` and `reproof scan` CLI with `--flags`, `--mode`, `--format`, `--max-steps`, `--fail-on`, `--min-complexity`, `--strict`, and `--output`.
