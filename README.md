# fibrae

Reusable plugin infrastructure: a generic in-process kernel, native artifact
host, signed package distribution, a complete headless plugin manager, and
format-neutral configuration tooling with lossless KDL and YAML adapters.

Fibrae ships no UI library. A management UI or CLI is an application built on
`fibrae-manager`; the repository includes headless examples.

The default branch is `master`. All authored Rust, documentation, and examples
use two-space indentation. Crates are not published to crates.io and set
`publish = false`.

## Crates

| Crate | Role |
|---|---|
| `fibrae` | Generic in-process plugin kernel |
| `fibrae-abi` | Artifact ID, ABI descriptor, generic hook symbols |
| `fibrae-artifacts` | Native artifact host: generations, leases, trust |
| `fibrae-config` | Format-neutral values, schemas, diagnostics, edit/store contracts |
| `fibrae-kdl` | Lossless KDL v2 documents and file store |
| `fibrae-yaml` | Lossless YAML 1.2 documents, streams, and file store |
| `fibrae-distribution` | Signed manifests, verification, immutable package store |
| `fibrae-manager` | Headless plugin manager: plans, approvals, lifecycle, history |
| `fibrae-artifacts-test-fixture` | Native fixture for tests and examples |

Dependency direction is enforced by tests: the kernel, ABI, and config layers
are leaves; format adapters depend only on `fibrae-config`; the manager has no
format or UI dependency. The kernel, ABI, artifacts, distribution, and manager
closures contain no KDL or YAML crate.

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
cargo run -p fibrae-kdl --example edit
cargo run -p fibrae-yaml --example edit
```

The manager example composes a real artifact host and fixture packages (one
with a dependency), runs the lifecycle with both the KDL and YAML
configuration stores, and prints source scanning, verification reports,
plans, approvals, configuration reads and plans, update, rollback, events,
snapshots, and uninstall results. It also returns a serializable view model
showing how a future UI would consume snapshots, plans, events, and history.
The adapter examples edit a commented KDL/YAML document without reformatting
it.

## Design

Decisions are recorded under [docs/adr](docs/adr/): workspace and quality
rules, generic ABI, format-neutral configuration, signed distribution,
headless manager ownership, and supply-chain gates. Domain vocabulary is in
[GLOSSARY.md](GLOSSARY.md).
