# fibrae-artifacts

Generic native artifact host: code handles, ABI validation, and trust.

The host owns shared-library loading, ABI validation, trust gating, and owned
code handles. `ArtifactHost::load` validates trust and ABI, loads the library,
calls the optional init hook, and returns a `CodeHandle`. Code lifetime follows
Rust ownership: cloning a handle keeps the code mapped, and releasing or
dropping the last handle runs the optional deinit hook and closes the library.
Symbols resolve through a handle without holding the host lock. Host queries
report live handle counts, loaded versions, and release failures; a failed
release leaves the code mapped and is reported until recovery. The host has no
domain vocabulary and defines no reload or handoff workflow.

## Build and test

```bash
cargo test -p fibrae-artifacts --offline
```

See the crate documentation (`cargo doc -p fibrae-artifacts --open`) and the ADRs under `docs/adr/` for design context.
