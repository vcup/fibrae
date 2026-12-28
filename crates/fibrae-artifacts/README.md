# fibrae-artifacts

Generic native artifact host: code handles, ABI validation, and trust.

The host owns shared-library loading, ABI validation, trust gating, and owned
code handles. `ArtifactHost::load` validates trust and ABI, loads the library,
calls the optional init hook, and returns a `CodeHandle`. Cloning a handle
keeps the code mapped; releasing or dropping the last handle runs the optional
deinit hook and closes the library. Symbols resolve through a handle without
holding the host lock. The host has no domain vocabulary.

## Build and test

```bash
cargo test -p fibrae-artifacts --offline
```

See the crate documentation (`cargo doc -p fibrae-artifacts --open`) and the ADRs under `docs/adr/` for design context.
