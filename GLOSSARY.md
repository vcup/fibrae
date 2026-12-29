# fibrae domain context

- **Plugin ID**: a logical plugin's dot-separated identity. Each segment starts
  with a lowercase ASCII letter and uses lowercase ASCII letters, digits, `-`,
  and `_`; no segment is `version` or `include`. The last segment names the
  plugin; preceding segments are its namespace. A KDL node name is one segment,
  so a node name containing a dot never matches a plugin ID. A plugin ID that is
  a segment-prefix of another plugin ID is rejected at registration.
- **Provider**: an implementation of a plugin ID supplied by an artifact. A
  built-in provider is embedded in the binary and implements the in-process
  `Provider` interface; a dynamic provider is supplied by an installed artifact
  and reached through the versioned provider entry ABI. A provider owns its
  runtime instances and defines its reload boundary.
- **Namespace**: the dot-separated segments before a plugin ID's final segment.
  In configuration, a namespace block groups child namespaces, plugin nodes,
  and includes; it carries no configuration of its own, takes no properties or
  arguments, and may open with the line comment `// namespace: <full path>`.
  The marker is a pure comment: reading ignores it. A structured edit corrects
  a missing or mismatched marker in the in-memory candidate, and saving writes
  the corrected text; unedited files are never rewritten.
- **Instance**: a configuration occurrence of a plugin. An explicit instance is
  declared by a plugin node; a singleton with no declaration has an implicit
  instance whose values are the schema defaults. A dictionary node's first
  positional argument is its opaque instance ID; a singleton or array node has
  no instance ID. A runtime instance is created, coordinated, and destroyed by
  the provider, never by fibrae.
- **Node kind**: how a plugin node declares instances: singleton (no instance
  ID), dictionary (first positional argument is the instance ID), or array (no
  instance ID, declaration order preserved). A plugin ID has one node kind
  across all providers; a candidate that declares a different node kind is
  rejected.
- **Declaration chain**: all declarations of one plugin ID instance in
  composition order, each with file, span, declaration order, and effectiveness.
  The last declaration of a singleton or dictionary instance is effective and
  earlier declarations are overridden; every array item is effective. Deleting
  an effective declaration reveals the previous declaration or the schema
  default.
- **Effective configuration**: the values a provider receives for a plugin ID,
  computed from explicit declarations plus schema defaults. Defaults are
  computed on read and never materialized as nodes; a singleton is one value, a
  dictionary is a map from instance ID to value, and an array is an ordered
  list. Structured reads are masked unless explicitly revealed.
- **Schema**: the plugin author's description of one plugin node's
  configuration: field types, bounds, a default for every field, documentation,
  form metadata, secret and protected markers, field placement, and the
  unknown-field policy. The schema travels in the signed manifest and is
  exposed through the management API; the effective provider's schema validates
  configuration.
- **Reload boundary**: the provider-defined intermediate states of a reload, when
  new code is ready to process work, when old code is ready to hand over work,
  and whether the operation failed. The old provider and its runtime instances
  keep serving until the provider reports both readiness conditions; fibrae
  exposes the provider's opaque state and readiness, imposes no timeout, and
  defines no work units, locks, or quiesce callbacks. A provider's configuration
  update mode is `in_place` or `reload`.
- **Code handle**: an owned, cloneable handle on loaded artifact code returned by
  the artifact host. Providers, runtime instances, and in-flight work clone it;
  the code stays mapped while any handle exists, and the last handle runs the
  optional deinit hook and closes the library. Code lifetime follows Rust
  ownership.
- **Source-set hash**: a blake3 digest over the ordered root files and their
  actual include expansion, including paths, contents, include sites, and
  repeated expansions. Watchers use it to notice file changes.
- **Semantic hash**: a blake3 digest over effective configuration (including
  schema defaults), plugin IDs, instance IDs, array order, and opaque
  declarations. It ignores comments, whitespace, and namespace-marker text, and
  hashes secret values as domain-separated digests rather than raw text. Reload
  decisions use it.
- **Artifact host**: owns native library loading, trust and ABI validation, code
  handles, and release. It knows no configuration format or domain and never
  models a code lifetime as a workflow.
- **Loader**: `fibrae-loader` owns plugin identity, provider candidates,
  effective provider selection, plugin status (`Loaded` or `NotLoaded` with a
  reason: Missing, Disabled, DependencyMissing, Conflict, AbiMismatch,
  TrustDenied, LoadFailed, RestartRequired, or RecoveryRequired), plugin
  dependencies and conflicts, provider-authored reload operations, and
  code-handle lifetime. It depends on no configuration format, UI, network
  client, or Git client.
- **Manager**: `fibrae-manager` is the headless, transport-neutral management
  API: preview, direct execute, provider selection, plugin enablement, package
  operations, the configuration facade, views, diagnostics, history, events, and
  durable state. `preview` is a read-only summary and returns a transient
  `Fingerprint`; `execute` runs directly and returns an `OperationHandle` that
  the caller polls. Durable state keeps selections, provider choices, plugin
  enablement, history, and a recovery journal recording only the operation and
  target; damaged state or a damaged journal reports recovery required. It has
  no UI, format parser, network client, or Git client.
- **Configuration candidate**: a composed configuration owned by the caller,
  produced by a `ConfigurationFormat` from ordered root files and a plugin
  registry. It exposes the composition, declaration chains, effective
  configuration, structured and raw edits, raw reads, recomposition, and save.
  Validate, apply, and save are separate operations; a failed apply leaves the
  old configuration and plugin state in place, and a failed save does not roll
  back an applied runtime.
- **Structured edit**: a format-neutral edit targeting an explicit file and
  either an existing declaration or a new one. Structured edits preserve
  untouched bytes and refuse edits that cannot preserve them; new nodes go to a
  caller-named file and fibrae never creates an include edge or chooses a main
  file.
- **Raw edit**: caller-supplied full text for one file, parsed and validated
  through the same composition and semantic diff as structured edits. Raw saves
  write the caller's text and do not rewrite comments or namespace markers.
- **Secret mask and placeholder**: ordinary reads replace a secret value with a
  mask configured by the field's `SecretMask` (default: keep two characters at
  each end, mask the middle with a fixed-length run of `*`, and mask the whole
  value when it is shorter than five characters). Raw KDL reads substitute the
  reserved placeholder `<fibrae:secret>`; saving an unmodified placeholder
  preserves the secret, and a modified placeholder is rejected unless the caller
  revealed the secret or used a structured secret edit. Structured secret edits
  are Keep, Set, and Clear. Reveal returns the raw value without fibrae
  authorization or audit; logs, errors, history, diagnostics, previews, and
  ordinary reads never contain secret values.
- **Watcher**: the optional `fibrae-watcher` crate reports debounced OS file
  changes without parsing configuration. A configuration session recomposes on
  a notification and applies only when the semantic hash changed, keeping the
  old configuration on failure. No OS-watcher dependency enters the core crates.
- **Format-preserving edit**: a change that leaves every untouched byte of a
  document unchanged, including comments, blank lines, and whitespace.

Signatures and digests verify authorship and integrity. They do not provide a
sandbox or safety guarantee.
