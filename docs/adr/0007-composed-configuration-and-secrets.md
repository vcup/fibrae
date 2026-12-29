# ADR-0007: Composed configuration and the secret model

- Status: accepted
- Date: 2026-12-29

## Context

Configuration was flat: one file, one schema, and no namespaces, plugin
instances, dictionary or array nodes, declaration chains, or cross-file
includes. Secret reads returned a display-only `Value::Redacted` scalar that
could not be written back, so a secret could be read but never edited without
bypassing the model. [ADR-0003](0003-format-neutral-config.md) established the
format-neutral value and edit contracts; its redacted-scalar addendum is
superseded by this decision.

## Decision

- `fibrae-config` owns the format-neutral configuration model: `PluginId`,
  node kinds, instances, a plugin registry, schemas with defaults, declaration
  chains, effective configuration, secret views, hashes, semantic diff, edit
  types, and the `ConfigurationFormat`/`ConfigurationCandidate` seam. It takes
  plugin descriptors and schemas as input and has no dependency on a format
  parser, the loader, artifacts, or the manager.
- A plugin ID is a dot-separated path of lowercase segments; the last segment
  names the plugin and preceding segments are its namespace. A KDL node name
  is a single segment. Node kinds are singleton, dictionary, and array: a
  dictionary node's first positional argument is its opaque instance ID; a
  singleton or array node takes no argument.
- Configuration is composed from an ordered set of root files. Include
  expansion, namespace blocks, and namespace markers are format-adapter
  concerns; composition produces declaration chains with file, span,
  declaration order, and effectiveness. The last declaration of a singleton
  or dictionary instance is effective and earlier declarations are overridden;
  array declarations are effective items in order. Unknown nodes stay opaque,
  produce no validation warning, and report missing plugins. Defaults are
  computed on read and never materialized as nodes.
- Structured edits and raw edits share parsing, validation, and semantic diff.
  Structured edits target an explicit file, preserve untouched bytes, and refuse
  edits that cannot preserve them. A structured edit corrects namespace markers
  in the in-memory candidate; saving writes the corrected text, so a file on
  disk is rewritten only when it is saved, unedited files are never rewritten,
  and raw edits never rewrite comments. Raw edits are caller-supplied full text.
  Validate, apply, and save are separate operations with no expected hash; a
  failed apply leaves the old configuration and plugin state in place, and a
  failed save does not roll back an applied runtime.
- `Value::Redacted` and the old redaction path are removed. A secret field
  must have a string schema: a masked or placeholder representation exists only
  for strings, so a non-string secret is rejected as a schema error. Secret
  reads return a masked view by default using the field's `SecretMask`; an
  explicit reveal returns the raw value, and fibrae performs no authorization,
  access control, or audit for reveal. Structured secret edits use Keep, Set, and
  Clear, so a secret can change without being read. Raw reads substitute a
  reserved placeholder; an unmodified placeholder is preserved on save, and a
  changed, removed, or newly introduced placeholder is rejected unless the
  caller revealed the secret or used a structured secret edit.
- Logs, errors, history, diagnostics, previews, and ordinary reads never
  contain secret values or complete configuration values. Source files carry
  raw file contents, so a source file or source set is not a transport view:
  its `Debug` output omits contents and it has no serde implementation. The
  source-set hash
  covers ordered roots, include expansion, file paths, contents, and repeated
  expansions. The semantic hash covers effective configuration, plugin IDs,
  instance IDs, array order, and opaque declarations, ignores comments,
  whitespace, and namespace markers, and hashes secret values as
  domain-separated blake3 digests rather than raw text.
- `fibrae-kdl` implements the format and candidate seam; `fibrae-yaml` remains
  a document and store adapter and is not extended for namespaces, includes,
  or plugin instances.
