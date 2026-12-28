# fibrae-distribution

Signed package manifests, Ed25519 verification, blake3 payload digests,
local/directory sources, an injected fetcher seam, and an immutable
installed-package store. This crate never loads native code and contains no
network or Git client.

- Manifests are strict JSON at schema version 2. Artifact-level data keeps ID,
  version, ABI, payload, signature, metadata, and artifact dependencies and
  conflicts. The `plugins` list carries one `PluginManifest` per plugin: plugin
  ID, node kind, provider entry symbol, plugin schema, plugin dependencies,
  plugin conflicts, and configuration update mode (default `reload`). Version
  1 and any other schema version are rejected; the old single configuration
  schema, entry list, and optional-enhancement list are gone.
- Parsing validates schema structure, unique plugin IDs within a manifest, a
  non-empty provider entry, valid plugin dependency IDs and version
  requirements, and valid plugin conflict IDs.
- `resolve` chooses the highest satisfying version. `resolve_preferring`
  keeps an installed selection stable: the first satisfying preferred manifest
  wins (callers pass the current selection first), otherwise the highest
  satisfying candidate. Identical duplicates collapse; differing manifests for
  the same ID and version still report `ambiguous_candidate`.
- The store verifies before writing and installs atomically. Its state is
  immutable per ID/version and an identical reinstall is idempotent.
- The package store does not track activation, selection, or code handles.
  The manager enforces the active-removal guard and waits for code handles
  before removing an artifact; `PackageStore::remove` itself performs no
  current-version check.
