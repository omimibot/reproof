# Contributing to `reproof`

Thank you for your interest in `reproof`!

## Design Principles

1. **Zero external dependencies**: `[dependencies]` and `[dev-dependencies]` in `Cargo.toml` must stay empty (`std` only).
2. **Memory safety**: `#![forbid(unsafe_code)]` is enforced across both the library and binary crates.
3. **MSRV 1.75**: All code and tests must compile and pass on Rust 1.75.0 as well as current stable.
4. **Proof over heuristics**: Findings promoted to `Proven` (`verified = true`) must have both a formal structural certificate and deterministic VM replay verification.
5. **Bounded execution**: Untrusted patterns or source trees must never trigger panics, stack overflow, or unbounded memory/CPU consumption.

## Local Verification Checklist

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test --all-targets
cargo test --doc
cargo package --allow-dirty
```

## Reporting False Positives / False Negatives

Please include:
- The exact regex pattern and flags (`--flags`, `--mode`) or minimal source snippet
- The output of `reproof check ... --format json`
- Expected behavior and engine dialect (Python `re`, JS `RegExp`, Java `Pattern`, Ruby `Regexp`)
