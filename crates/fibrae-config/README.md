# fibrae-config

Format-neutral configuration model: values, plugin identity and registry,
schemas, composition, declaration chains, secrets, hashes, diagnostics, and
edit contracts. It depends on `blake3` for the source-set and semantic hashes
and has an optional `serde` feature for schemas, composition views, and edit
types. It has no format parser dependency and does not depend on the loader,
artifacts, or the manager, so composition and schema validation work without
loading artifacts. `fibrae-kdl` implements its configuration format and
candidate traits; `fibrae-yaml` implements its document and store traits.

- Values are ordered: null, bool, integer, float, string, sequence, and
  mapping. A `PluginId` is a dot-separated path of lowercase segments; the last
  segment names the plugin and preceding segments are its namespace. Node kinds
  are singleton, dictionary, and array.
- `PluginRegistry` takes `PluginRegistration` entries (plugin ID, node kind,
  schema, plugin dependencies, plugin conflicts) and rejects duplicate IDs with
  a different node kind and plugin IDs that are segment-prefixes of another
  plugin ID. It classifies a node path as an instance node, a namespace, or
  opaque; opaque nodes produce no validation warning and report missing
  plugins.
- `PluginSchema` describes one plugin node's mapping: fields with a value
  schema, a required default, documentation, secret and protected markers,
  field placement (property, child node, or either; mappings and sequences are
  child-node only), form metadata, and an unknown-field policy. `validate`
  reports diagnostics without values; `validate_structure` rejects malformed
  schemas.
- Composition turns format-neutral parsed nodes and a `SourceSet` into a
  `Composition`: declaration chains with file, span, declaration order, and
  effectiveness; diagnostics; effective configuration with schema defaults
  (computed on read and never materialized as nodes); missing plugins; the
  source-set and semantic hashes; and semantic diff. Structured edits target an
  explicit file and either an existing declaration or a new one; raw edits are
  caller-supplied full text. `ConfigurationFormat` and `ConfigurationCandidate`
  are the seam format adapters implement.
- Secret reads are masked by default with the field's `SecretMask`;
  `PluginSchema::view` returns a `SecretView` that carries the raw value only
  when explicitly revealed. Structured secret edits use Keep, Set, and Clear.
  Diagnostics, `Debug` output, and hashes never contain raw secret text; the
  semantic hash uses a domain-separated digest for secret values.
- `Hash` is a blake3 digest. The source-set hash covers ordered roots, include
  expansion, paths, contents, and repeated expansions; the semantic hash covers
  effective configuration, plugin IDs, instance IDs, array order, and opaque
  declarations, ignoring comments, whitespace, and namespace-marker text.
- `ConfigEdit` operations (set, insert, remove, append) are transactional and
  serialize with serde as `{ "edit": "set", "path": ..., "value": ... }`.
  `ConfigDocument` and object-safe `ConfigStore` let hosts and adapters work
  with any format without interpreting its syntax.
- The optional `serde` feature serializes schemas in distribution manifests,
  composition views, and edit types. Default features are empty; `blake3` is
  always a dependency.
