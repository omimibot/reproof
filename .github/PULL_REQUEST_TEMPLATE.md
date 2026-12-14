## Summary

- What changed and why?

## Checklist

- [ ] Zero external dependencies preserved (`Cargo.toml`)
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` passes
- [ ] `cargo test --all-targets` and `cargo test --doc` pass (including MSRV 1.75)
- [ ] Tests added for new behavior or bug fixes
