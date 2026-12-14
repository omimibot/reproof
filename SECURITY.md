# Security Policy

## Scope

`reproof` is a static analyzer and deterministic local backtracking simulator. It never executes scanned source files, never invokes external regex engines, and makes no network requests.

Security-relevant issues include:

- Denial of service (unbounded memory growth, stack overflow, infinite loops, or panics) when analyzing untrusted regular expressions or scanning untrusted directory trees.
- Path traversal or symlink-following issues during directory scanning or output writing.
- Injection or invalid escaping in terminal, JSON, or SARIF 2.1.0 outputs.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`omimibot/reproof`) or email `mikumaster@zxymiku.top` with a minimal reproduction pattern or test fixture.
