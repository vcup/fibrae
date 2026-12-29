# fibrae-loader

Generic plugin loader: provider candidates, effective provider selection,
plugin status, provider-authored reload boundaries, and code-handle lifetime.

The loader owns plugin identity and status, resolves provider candidates to an
effective provider, and reconciles plugins against effective configurations.
Built-in providers implement the in-process `Provider` trait; dynamic providers
are adapted from the versioned provider entry ABI to the same `ProviderInstance`
lifecycle. A provider owns its runtime instances and defines its reload boundary:
the loader only observes provider state and readiness, imposes no timeout, and
never blocks a reconcile waiting for a handoff to finish. The old provider and
its configuration keep serving until new and old code are both ready; a failed
reload or provider switch keeps the old provider effective.

Plugin status is `Loaded` or `NotLoaded` with a reason: Missing, Disabled,
DependencyMissing, Conflict, AbiMismatch, TrustDenied, LoadFailed,
RestartRequired, or RecoveryRequired. Several candidates with no effective
provider report Conflict; a new candidate never displaces the current effective
provider; the operator switches explicitly. Plugin dependencies and conflicts
are by plugin ID, with dependency versions satisfied by the effective
provider's artifact version. Plugin enablement is manager state; disabling
releases the effective provider and reports Disabled.

Artifact code is loaded once per (artifact ID, version) through
`fibrae-artifacts` and shared by that artifact's loaded providers. The last
holder releases the code handle. Release failure keeps the code mapped and
reports `RecoveryRequired`; `unload_artifact` and `remove_dynamic_artifact`
report whether code handles or reloads still block removal.

The crate has no configuration-format, UI, network, or Git dependency.

## Build and test

```bash
cargo test -p fibrae-loader --offline
```

## Examples

`examples/minimal.rs` is a minimal dynamic-only host: it embeds no business
providers, registers one dynamic artifact around the native test fixture,
reconciles one plugin configuration, prints plugin views and status, and
removes the artifact to release its code handle.

```bash
cargo build -p fibrae-artifacts-test-fixture
cargo run -p fibrae-loader --example minimal
```

See the crate documentation (`cargo doc -p fibrae-loader --open`) and the ADRs under `docs/adr/` for design context.
