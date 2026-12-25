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
  and history. It does not include a UI.
- **Config abstraction**: format-neutral values, schema, paths, diagnostics,
  edits, and store contracts. KDL and YAML are optional adapters, never core
  dependencies.
- **Format-preserving edit**: a change that leaves every untouched byte of a
  document unchanged, including comments, blank lines, and whitespace.

Signatures and digests verify authorship and integrity. They do not provide a
sandbox or safety guarantee.
