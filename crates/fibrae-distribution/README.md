# fibrae-distribution

Signed package manifests, Ed25519 verification, blake3 payload digests,
local/directory sources, an injected fetcher seam, and an immutable
installed-package store. This crate never loads native code and contains no
network or Git client.

- Manifests are strict JSON with optional generic configuration schema.
- `resolve` chooses the highest satisfying version. `resolve_preferring`
  keeps an installed selection stable: the first satisfying preferred manifest
  wins (callers pass the current selection first), otherwise the highest
  satisfying candidate. Identical duplicates collapse; differing manifests for
  the same ID and version still report `ambiguous_candidate`.
- The store verifies before writing and installs atomically. Its state is
  immutable per ID/version and an identical reinstall is idempotent.
- The package store does not track activation or the selected current
  version. The manager enforces the active-removal guard; `PackageStore::remove`
  itself performs no current-version check.
