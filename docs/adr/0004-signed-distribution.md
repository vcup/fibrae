# ADR-0004: Signed package distribution and trust boundaries

- Status: accepted
- Date: 2026-12-26

## Context

The manager needs an offline, reviewable package format with provenance and
integrity checks. It must not gain a network or Git client, and the store
must never load native code.

## Decision

- A package is a directory containing a strict `manifest.json`, a detached
  `manifest.sig`, and one payload file. Unknown manifest fields are rejected.
- Signatures are Ed25519 over the exact manifest bytes. Verification never
  reserializes the manifest. The signature file records the algorithm, key
  ID (blake3 of the public key), public key, and signature.
- Payload integrity is blake3 plus size, checked before installation.
- Trusted keys are configured by the embedding host. The default policy
  requires a trusted signature; unsigned local packages require explicit
  policy. Signatures establish authorship and integrity, not safety or
  sandboxing.
- Sources are local package directories, local registry directories, and an
  injected `SourceFetcher` seam. There is no built-in network or Git client,
  no archive extraction, and no source is privileged. A missing fetcher
  yields a typed unsupported-source error.
- The package store is immutable, installs through atomic staging and rename,
  is idempotent for identical content, rejects conflicting reinstall,
  validates path components, rejects symlinked payloads, and locks concurrent
  writers. It does not track activation or leases; the manager removes
  packages only after retirement.

## Addendum (2026-12-26): installed-version preference and store state

- `resolve_preferring` accepts preferred manifests (normally the installed
  set, current selection first) and chooses the first satisfying preferred
  manifest before falling back to the highest satisfying candidate. This
  keeps an installed selection stable when a source also offers a newer
  version that satisfies a dependency range. Preferred order is significant;
  preferred manifests need not appear in the candidate list. Identical
  duplicates collapse, while differing manifests for one ID/version still
  report `ambiguous_candidate`.
- The store does not track activation. A removal step is guarded by the
  manager, which refuses to remove the active generation with
  `current_package` before touching the store.
