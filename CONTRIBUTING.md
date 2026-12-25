# Contributing

Work on `master`. Use two-space indentation for Rust, KDL, YAML, examples,
and documentation. Run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Dependency-boundary tests assert the normal dependency closure of each crate.
The kernel and ABI crates are leaves; format adapters depend only on
`fibrae-config`; the manager depends on no format or UI crate. Preserve
comments unless the behavior they describe is intentionally removed.
