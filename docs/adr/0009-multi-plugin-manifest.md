# ADR-0009: Multi-plugin manifest v2 and removed capability model

- Status: accepted
- Date: 2026-12-29

## Context

A manifest carried one configuration schema and a list of capabilities. It
could not describe several plugins in one artifact, several provider
candidates for one plugin ID, plugin-level dependencies or conflicts, or the
provider entry ABI a loader needs. Capability IDs and optional enhancements
are domain language, not generic infrastructure.
[ADR-0004](0004-signed-distribution.md)'s manifest shape is superseded by
this decision; its signing, verification, store, source, and trust decisions
remain.

## Decision

- Manifest schema version is 2; version 1 and any other version are rejected
  with no compatibility layer. Artifact-level data keeps ID, version, ABI,
  payload, signature, metadata, and artifact dependencies and conflicts. The
  plugin list is a `plugins` field of `PluginManifest` entries; the single
  configuration schema, `entries`, and the capability list are removed.
- Each `PluginManifest` carries the plugin ID, node kind, provider entry
  symbol, plugin schema, required plugin dependencies, plugin conflicts, and
  configuration update mode (default `reload`). Parsing validates schema
  structure, unique plugin IDs, a non-empty provider entry, valid plugin
  dependency IDs and version requirements, and conflict IDs.
- One artifact may contain several plugins, each with its own schema and
  provider entry. Artifact code is loaded once and its providers switch
  independently; there is no cross-plugin atomic switch and results are per
  plugin. A plugin's failure does not block unrelated plugins.
- Built-in artifacts are embedded provider sources compiled into the binary.
  They appear in the same inventory as dynamic artifacts and use the same
  descriptor, schema, provider selection, status, enablement, and lifecycle
  model, but they are not package records and have no install, update,
  rollback, or uninstall operation. Binary replacement belongs to a package
  manager or host.
- Several artifacts may provide the same plugin ID. A sole candidate becomes
  the effective provider; a new candidate never displaces the current
  effective provider; the operator selects explicitly. Several candidates
  with no effective provider report `NotLoaded(Conflict)` and list the
  candidates. There is no automatic built-in priority. Switching providers
  changes the effective provider; the old provider remains loaded while any
  runtime instance or handle refers to it, and a failed switch leaves the old
  provider effective.
- Plugin dependencies are by plugin ID and a version requirement is satisfied
  by the effective provider's artifact version. Plugin conflicts are by plugin
  ID. Artifact dependencies, artifact conflicts, artifact ABI, and artifact
  trust remain artifact-level checks. A missing required dependency reports
  `NotLoaded(DependencyMissing)`; a conflict reports `NotLoaded(Conflict)`.
- Capability IDs, capability manifests, capability sandboxes, and optional
  enhancements are removed from fibrae. Capabilities remain domain language
  and code identifiers in consumers; optionality remains a consumer concern.
