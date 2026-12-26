# fibrae domain context

- **Artifact**: a native shared library plus a verified manifest. Its identity
  is an ArtifactId; one artifact may have several installed versions.
- **Package**: an immutable manifest, signature, payload, and schema stored
  under `id/version`. A package is not active until the artifact host
  prepares and publishes a generation.
- **Store**: files and state owned by `fibrae-distribution`. It never loads
  native code.
- **Artifact host**: owns library loading, ABI validation, generations, trust
  gates, and leases. It knows no configuration format or domain.
- **Manager**: headless orchestration of discovery, trust, dependency
  resolution, install, activation, rollback, uninstall, configuration, events,
  and history. It does not include a UI. Plans are side-effect-free; a
  configuration plan validates edits through the configured store without
  saving them. Durable state keeps a previous-generation backup, and damaged
  state or a damaged journal reports `recovery_required` for an operator.
- **Config abstraction**: format-neutral values, schema, paths, diagnostics,
  edits, and store contracts. KDL and YAML are optional adapters, never core
  dependencies. A secret read yields a display-only `Value::Redacted` that
  carries no original text and cannot be written back.
- **Format-preserving edit**: a change that leaves every untouched byte of a
  document unchanged, including comments, blank lines, and whitespace.

Signatures and digests verify authorship and integrity. They do not provide a
sandbox or safety guarantee.
