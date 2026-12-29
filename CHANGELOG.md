# Changelog

All notable changes to fibrae are recorded here. The workspace starts at
version `0.0.0`; crates are not published.

## 0.0.0 (unreleased, breaking)

This is a breaking change. The manifest schema, configuration syntax, manager
API, and artifact host lifecycle change without compatibility layers.

### Added

- `fibrae-config`: composed configuration model. A dot-separated `PluginId`
  with namespaces, node kinds (singleton, dictionary, array) and instance IDs,
  a `PluginRegistry` that rejects plugin-ID prefix and node-kind conflicts,
  plugin schemas with a default for every field, field placement, form
  metadata, secret masks, and protected markers, declaration chains with file,
  span, order, and effectiveness, effective configuration computed from
  explicit declarations plus schema defaults (never materialized as nodes),
  opaque nodes and missing plugins, the source-set and semantic blake3 hashes,
  semantic diff, structured and raw edit types, and the
  `ConfigurationFormat`/`ConfigurationCandidate` seam.
- `fibrae-config`: secret views that are masked by default and explicitly
  revealable, `SecretMask` (default keep two characters at each end, fixed
  three-character mask, whole-value mask below five characters), Keep/Set/Clear
  structured secret edits, and domain-separated secret digests in hashes.
- `fibrae-abi`: `GenericValue` with canonical length-prefixed `encode_generic`
  and `decode_generic`, `AbiString`, `ByteSlice`, `STATUS_OK`/`STATUS_ERROR`,
  `PROVIDER_ENTRY_VERSION = 1`, `ProviderEntryV1` (`load`, `configure`,
  `reload`, `observe`, `release`, `free_string`), `ProviderObservationV1` with
  new/old readiness, failed, restart-required, and recovery-required flags, and
  `ProviderEntryFn`.
- `fibrae-artifacts`: code handles. `ArtifactHost::load` validates trust and
  ABI, loads the library, runs the optional init hook, and returns an owned,
  cloneable `CodeHandle`; the code stays mapped while any handle exists and the
  last handle runs deinit and closes the library. Host queries report live
  handles, loaded versions, and release failures; symbols resolve through a
  handle without holding the host lock.
- `fibrae-artifacts-test-fixture`: multi-plugin cdylib with three provider
  entries (`fibrae_provider_v1_alpha` singleton, `fibrae_provider_v1_beta`
  dictionary, `fibrae_provider_v1_gamma` array) and configurable behavior for
  reload, configure, release, restart, and readiness thresholds.
- `fibrae-distribution`: manifest schema version 2 with a `plugins` list. Each
  plugin manifest carries plugin ID, node kind, provider entry symbol, schema,
  plugin dependencies, plugin conflicts, and update mode (default `reload`).
  Schema structure, unique plugin IDs, provider entries, and dependency,
  conflict, and version requirements are validated. Signing, verification,
  sources, resolution, and the immutable package store remain.
- `fibrae-kdl`: the KDL configuration adapter.
  `KdlConfigurationFormat` implements the configuration format trait and
  `KdlConfiguration` implements the candidate trait; `SECRET_PLACEHOLDER` is
  the reserved raw-read placeholder. It owns the `version 1` file header,
  relative/absolute and final-`*` wildcard includes with cycle diagnostics and
  a depth limit of 64, namespace blocks and `// namespace: <path>` markers,
  format-preserving structured edits, raw edits and placeholder rules, and
  semantic diff shared with composition. The existing lossless
  `KdlConfigDocument` and `KdlConfigStore` seam remains.
- `fibrae-loader`: new crate owning plugin identity, provider candidates,
  effective provider selection, `Loaded`/`NotLoaded` status with Missing,
  Disabled, DependencyMissing, Conflict, AbiMismatch, TrustDenied, LoadFailed,
  RestartRequired, and RecoveryRequired reasons, plugin dependencies and
  conflicts, provider-authored reload boundaries, and code-handle lifetime.
  Built-in providers implement the in-process `Provider`/`ProviderInstance`
  interface; dynamic providers are adapted from the provider entry ABI to the
  same lifecycle. Reloads report provider state and readiness, impose no
  timeout, and keep the old provider and configuration serving until new and
  old code are both ready; failure keeps the old configuration; release
  failure reports recovery required. One artifact's providers switch
  independently.
- `fibrae-watcher`: optional crate with a debounced OS `FileWatcher` for root
  files and included directories, and a `ConfigSession` that recomposes on
  notifications, applies only on a semantic-hash change, and keeps the old
  configuration on failure. Injected change batches make tests deterministic.
- `fibrae-manager`: direct management API. `preview` returns a read-only
  summary (artifacts, versions, signatures, trust, dependencies, conflicts, ABI,
  configuration impact, warnings) and a transient `Fingerprint`; `execute`
  validates and loads synchronously and returns an `OperationHandle` with
  `state`, `poll`, and `result`; `OperationResult` carries revision, outcome,
  artifact/package/plugin changes, per-plugin outcomes, warnings, diagnostics,
  history, and restart/recovery indicators. `Request` covers install, update,
  rollback, uninstall with cascade, provider selection, and plugin enablement.
- `fibrae-manager`: configuration facade. `compose_configuration` returns a
  candidate; validate, apply, and save are separate; apply failure leaves the
  old configuration and plugin state in place and never saves; a save failure
  does not roll back the applied runtime and reports `unsaved`.
- `fibrae-manager`: views for plugins, artifacts, packages, provider
  candidates, plugin schemas, declaration chains, diagnostics, history,
  configuration (masked effective values, hashes, chains, missing plugins), and
  configuration status. All views are serializable and transport-neutral.
- New ADRs 0007-0011: composed configuration and the secret model, direct
  manager operations and provider-owned code lifetime, multi-plugin manifest
  v2 and removed capabilities, the provider entry ABI and loader/manager split,
  and the optional watcher.
- `fibrae-integration-tests`: test-only workspace crate with the highest-seam
  integration tests: a temporary KDL configuration tree composed through the
  manager configuration facade with a built-in provider and real signed
  fixture packages, a watcher `ConfigSession` over real KDL files driven by
  injected notifications, and a provider reload handoff through manager
  `execute` and `poll`. It also scans every crate's sources and tests for
  retired vocabulary and checks every workspace crate has a boundary test.

### Changed

- `fibrae-config`: `Value::Redacted`, `Value::contains_redacted`, the old
  `Schema`/`Field`/`AdditionalFields`, and old redaction paths are removed;
  diagnostics gain file, span, plugin ID, and stable codes for version,
  include, cycle, namespace, node kind, instance, field, both-forms, secret,
  missing file, depth, placeholder, and invalid edit.
- `fibrae-artifacts`: the public lifecycle is loading, trust and ABI
  validation, code handles, and release.
- `fibrae-distribution`: the manifest carries several plugins; the single
  configuration schema, `entries`, and the capability list are removed.
- `fibrae-manager`: package operations use preview and direct execute; provider
  selection and plugin enablement are first-class requests; uninstall waits
  until no code handle remains for the artifact before removing store files.
- `fibrae-manager`: durable state keeps selections, provider choices, plugin
  enablement, history, and a recovery journal recording only the operation and
  target; state writes keep `state.json.bak`; damaged state or a damaged
  journal reports recovery required; an interrupted journal restores the backup
  and records a recovery history entry.
- `fibrae-manager`: configuration apply records history and events; a failed
  deferred reload restores the previous runtime and configuration; deferred
  operations commit durable state once, at completion.
- Boundary tests: every workspace crate has a `tests/boundary.rs`; the
  vocabulary scan covers plan/approval/confirmation/lease/generation/
  capability/redacted and optional-enhancement terms in every crate's sources
  and tests (the distribution removed-field rejection test is the only
  allowlisted occurrence). The kernel forbidden crate list includes
  `fibrae-loader` and `fibrae-watcher`; stale ADR citations in the kernel and
  artifact boundary tests are repointed to the current ADRs.

### Removed

- Plan, approval, confirmation, and persisted plan-ID APIs, `StalePlan`,
  `ConfirmationRequired`, `PluginLifecycle`, `ActivePlugin`, and
  `ActivationRequest`.
- Artifact generations and leases: `ArtifactGeneration`, `ArtifactState`,
  `ArtifactLease`, `NoPublishedGeneration`, and the prepare/publish/acquire/
  retire workflow.
- Capability IDs, capability manifests, capability lists, and optional
  enhancements.
- Old manifest schema version 1, old configuration syntax, and old manager and
  artifact APIs, with no compatibility layer.
- Redacted scalars and the old single-schema configuration model.

## 0.0.0 (initial)

### Added

- `fibrae`: generic in-process plugin kernel moved from around-runtime, with
  fibers, services, effects, interception, and a driver thread named
  `fibrae-driver`.
- `fibrae-abi`: dependency-free artifact identity, ABI descriptor, and hook
  symbol constants.
- `fibrae-artifacts`: native artifact host with trust policy and ABI
  validation, moved from around-artifacts; the test fixture moved with it.
- `fibrae-config`: format-neutral values, ordered mappings, paths, schemas,
  diagnostics, transactional edits, and document/store traits.
- `fibrae-kdl`: lossless KDL v2 documents and a file store, with
  format-preserving set/insert/remove edits and explicit unsupported-shape
  reporting, typed KDL addresses that keep node and property namespaces
  distinct, rename/append-child operations, and process-unique atomic
  temporary files for concurrent saves. Edits are verified by rendering,
  reparsing, and comparing semantic content before they commit; a source the
  AST cannot render byte-identically (for example a trailing comment after a
  child block) still reads but renders its original bytes and refuses edits.
- `fibrae-yaml`: lossless YAML 1.2 documents, a multi-document stream API,
  and a file store, with format-preserving set/insert/remove/append edits.
  Parsing pins YAML 1.2.2 Core defaults (YAML 1.1 booleans, merge keys, and
  legacy numbers stay off), invalid input returns typed parse errors, and
  saves use process-unique atomic temporary files.
- `fibrae-distribution`: strict signed manifests (Ed25519 over exact manifest
  bytes), blake3 payload verification, local sources, an injected fetcher
  seam, dependency resolution, and an immutable package store.
  `resolve_preferring` keeps an installed selection stable when a source also
  offers a newer satisfying version; preferred order is significant, identical
  duplicates collapse, and differing manifests for one ID/version still
  report ambiguity.
- `fibrae-manager`: headless install, update, rollback, uninstall,
  configuration, events, and audit history with journal recovery; damaged
  state or journals report `recovery_required` instead of being silently
  discarded; install and rollback resolve missing dependencies from configured
  sources and prefer installed versions; uninstall cascades transitively in
  reverse dependency order.
- Headless examples for the manager and both configuration adapters.
- ADRs 0001-0006, CI, cargo-deny, cargo-vet exemptions, and a committed
  `Cargo.lock`.

### Notes

- Signatures and digests establish provenance and integrity, not safety or
  sandboxing.
- There is no built-in network or Git fetcher and no archive extraction.
- History and events never contain secret values.
