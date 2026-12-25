# fibrae-artifacts

Generic native artifact host: generations, leases, ABI validation, and trust.

fibrae-artifacts: generic native artifact host (ADR-0008).

The host owns shared-library loading, ABI validation, generations, leases,
trust gating, and best-effort release. It has no domain vocabulary: a
codec, filter, source, or output bridge plugin translates artifact entries
into its own domain catalog.

## Build and test

```bash
cargo test -p fibrae-artifacts --offline
```

See the crate documentation (`cargo doc -p fibrae-artifacts --open`) and the ADRs under `docs/adr/` for design context.
