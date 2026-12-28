# fibrae-loader

Generic plugin loader: provider candidates, effective provider selection,
plugin status, provider-authored reload boundaries, and code-handle lifetime.

The loader owns plugin identity and status, resolves provider candidates to an
effective provider, and reconciles plugins against effective configurations.
Built-in providers implement the in-process `Provider` trait; dynamic providers
are adapted from the versioned provider entry ABI to the same lifecycle. A
provider owns its runtime instances and defines its reload boundary: the loader
only observes provider state and readiness, imposes no timeout, and never
blocks a reconcile waiting for a handoff to finish.

Artifact code is loaded once per (artifact ID, version) through
`fibrae-artifacts` and shared by that artifact's loaded providers. The last
holder releases the code handle. Release failure keeps the code mapped and
reports `RecoveryRequired`.

The crate has no configuration-format, UI, network, or Git dependency.

## Build and test

```bash
cargo test -p fibrae-loader --offline
```

See the crate documentation (`cargo doc -p fibrae-loader --open`) and the ADRs under `docs/adr/` for design context.
