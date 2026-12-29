# fibrae

Reusable plugin infrastructure: a generic in-process kernel, a generic plugin
loader, a native artifact host with owned code handles, signed package
distribution, a direct headless manager, format-neutral configuration with a
composed configuration model, optional lossless KDL and YAML adapters, and an
optional OS file watcher.

Fibrae ships no UI library. A management UI or CLI is an application built on
`fibrae-manager`; the repository includes headless examples.

The default branch is `master`. All authored Rust, documentation, and examples
use two-space indentation. Crates are not published to crates.io and set
`publish = false`.

## Crates

| Crate | Role |
|---|---|
| `fibrae` | Generic in-process plugin kernel |
| `fibrae-abi` | Artifact identity, ABI descriptor, generic values, and versioned provider entry ABI |
| `fibrae-artifacts` | Native artifact host: code handles, trust, ABI validation |
| `fibrae-config` | Format-neutral configuration model: values, plugin registry, schemas, composition, secrets, hashes, edits |
| `fibrae-kdl` | Lossless KDL v2 documents and the KDL configuration adapter |
| `fibrae-yaml` | Lossless YAML 1.2 documents, streams, and file store |
| `fibrae-distribution` | Signed multi-plugin manifests, verification, immutable package store |
| `fibrae-loader` | Plugin loader: provider candidates, effective provider, status, reload boundaries, code-handle lifetime |
| `fibrae-manager` | Headless manager: preview, direct execute, provider selection, configuration facade, history |
| `fibrae-watcher` | Optional OS file watcher and configuration session |
| `fibrae-artifacts-test-fixture` | Native multi-plugin fixture for tests and examples |
| `fibrae-integration-tests` | Test-only cross-crate integration tests at the highest seam |

Dependency direction is enforced by tests: the kernel and ABI are
dependency-free leaves; `fibrae-config` depends on `blake3` for hashes and
optionally on `serde`; format adapters depend only on `fibrae-config` and
their parser; the loader and manager have no format or UI dependency; the KDL
adapter does not depend on artifacts or the manager. The kernel, ABI,
artifacts, distribution, loader, manager, and watcher closures contain no KDL
or YAML crate, and no crate other than the optional watcher depends on an
OS-notification crate.

## Build and test

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo doc --workspace --no-deps --locked
cargo deny check
cargo vet --locked
```

MSRV is 1.95; the pinned development toolchain is 1.98.1. CI also checks the
MSRV build, the version and publish policy, a tab-free tree, and a clean
checkout.

## Examples

Headless examples:

```bash
cargo run -p fibrae-manager --example headless
cargo build -p fibrae-artifacts-test-fixture
cargo run -p fibrae-loader --example minimal
cargo run -p fibrae-kdl --example edit
cargo run -p fibrae-yaml --example edit
```

The manager example composes a real artifact host, built-in providers, and
fixture packages (one with a dependency), and drives the lifecycle with a
minimal JSON configuration format: preview with a transient fingerprint, direct
execute with polling, provider selection, plugin enablement, configuration
apply and save, update, rollback, uninstall, and a serializable view model
showing how a future UI would consume plugin, artifact, package, declaration,
diagnostic, history, configuration, and event views. The minimal loader example
is a dynamic-only host with no business providers: it registers one dynamic
artifact, reconciles one plugin configuration, prints plugin views and status,
and releases the code handle. The adapter examples edit a commented KDL/YAML
document without reformatting it.

## Design

Decisions are recorded under [docs/adr](docs/adr/): workspace and quality
rules, generic ABI, format-neutral configuration, signed distribution,
headless manager ownership, supply-chain gates, composed configuration and
secrets, direct operations and code lifetime, multi-plugin manifests, the
provider entry ABI and loader/manager split, and the optional watcher. Domain
vocabulary is in [GLOSSARY.md](GLOSSARY.md).
