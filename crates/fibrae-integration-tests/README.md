# fibrae-integration-tests

Test-only cross-crate integration tests at the highest seam: configuration
composition plus the KDL adapter plus the loader and manager facade plus a
real artifact host, driven by temporary configuration trees, local signed
packages, the real multi-plugin cdylib fixture, and injected file-change
notifications.

The crate has no normal dependencies and no library. Its tests exercise the
real crates together:

- `tests/kdl_manager.rs`: a temporary KDL configuration tree (version 1,
  namespace block, include, secret field) composed through
  `KdlConfigurationFormat` and the manager's configuration facade with a
  built-in provider and the fixture packages, asserting declaration chains,
  diagnostics, masked secrets, semantic hashes, structured and raw edits, and
  save-time marker correction.
- `tests/watcher_session.rs`: a `ConfigSession` over real KDL files with
  injected change notifications, applying only on a semantic change and
  keeping the old configuration on failure.
- `tests/reload_handoff.rs`: a provider reload handoff through manager
  `execute` and `poll` with the real multi-plugin fixture.
- `tests/store_never_loads_code.rs`: installs and removes a package whose
  payload is the real cdylib fixture through the package store and asserts the
  fixture was never loaded (no event-log entries).
- `tests/boundary.rs`: workspace-wide retired-vocabulary scan, boundary-test
  presence, and workspace version/publish inheritance.

It also carries the workspace-wide vocabulary enforcement and the missing
`fibrae-abi` and `fibrae-artifacts-test-fixture` boundary tests live with
their crates.

## Build and test

```bash
cargo test -p fibrae-integration-tests --offline
```
