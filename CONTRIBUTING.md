# Contributing

Work on `master`. Use two-space indentation for Rust, KDL, YAML, examples,
and documentation. Run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Dependency-boundary tests assert the normal dependency closure of each crate.
The kernel and ABI crates are leaves; `fibrae-config` depends on `blake3` for
hashes and optionally on `serde`; format adapters depend only on
`fibrae-config` and their parser; the loader and manager depend on no format or
UI crate; the KDL adapter depends on no artifact or manager crate; only the
optional watcher depends on an OS-notification crate. Preserve comments unless
the behavior they describe is intentionally removed.
