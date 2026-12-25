# Changelog

All notable changes to fibrae are recorded here. The workspace starts at
version `0.0.0`; crates are not published.

## 0.0.0

### Added

- `fibrae`: generic in-process plugin kernel moved from around-runtime, with
  fibers, services, effects, interception, and a driver thread named
  `fibrae-driver`.
- `fibrae-abi`: dependency-free artifact identity, ABI descriptor, and hook
  symbol constants.
- `fibrae-artifacts`: native artifact host with generations, leases, trust
  policy, and ABI validation, moved from around-artifacts; the test fixture
  moved with it.
- `fibrae-config`: format-neutral values, ordered mappings, paths, schemas,
  diagnostics, redaction, transactional edits, and document/store traits.
- `fibrae-kdl`: lossless KDL v2 documents and a file store, with
  format-preserving set/insert/remove edits and explicit unsupported-shape
  reporting.
- `fibrae-yaml`: lossless YAML 1.2 documents, a multi-document stream API,
  and a file store, with format-preserving set/insert/remove/append edits.
- `fibrae-distribution`: strict signed manifests (Ed25519 over exact manifest
  bytes), blake3 payload verification, local sources, an injected fetcher
  seam, dependency resolution, and an immutable package store.
- `fibrae-manager`: headless planning, approval gates, install, update,
  activate, deactivate, rollback, uninstall, configuration, events, and
  audit history with journal recovery.
- Headless examples for the manager and both configuration adapters.
- ADRs 0001-0006, CI, cargo-deny, cargo-vet exemptions, and a committed
  `Cargo.lock`.

### Notes

- Signatures and digests establish provenance and integrity, not safety or
  sandboxing.
- There is no built-in network or Git fetcher and no archive extraction.
