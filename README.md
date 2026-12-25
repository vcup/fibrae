# fibrae

Reusable plugin infrastructure: a generic in-process kernel, native artifact
host, signed package distribution, a complete headless plugin manager, and
format-neutral configuration tooling with lossless KDL and YAML adapters.

Fibrae ships no UI library. A management UI or CLI is an application built on
`fibrae-manager`; the repository includes headless examples.

The default branch is `master`. All authored Rust and examples use two-space
indentation. Crates are not published to crates.io.

## Crates

| Crate | Role |
|---|---|
| `fibrae` | Generic in-process plugin kernel |
| `fibrae-abi` | Artifact ID, ABI descriptor, generic hook symbols |
| `fibrae-artifacts` | Native artifact host: generations, leases, trust |
| `fibrae-config` | Format-neutral values, schemas, diagnostics, edit/store contracts |
| `fibrae-kdl` | Lossless KDL v2 documents and file store |
| `fibrae-yaml` | Lossless YAML 1.2 documents and file store |
| `fibrae-distribution` | Signed manifests, verification, immutable package store |
| `fibrae-manager` | Headless plugin manager: plans, approvals, lifecycle, history |
| `fibrae-artifacts-test-fixture` | Native fixture for tests and examples |

Dependency direction is enforced by tests: the kernel, ABI, and config layers
are leaves; format adapters depend only on `fibrae-config`; the manager has no
format or UI dependency.

## Build and test

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Headless examples:

```bash
cargo run -p fibrae-manager --example headless
cargo run -p fibrae-kdl --example edit
cargo run -p fibrae-yaml --example edit
```
