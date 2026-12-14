# Changelog

All notable changes to `reproof` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
