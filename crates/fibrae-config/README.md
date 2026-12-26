# fibrae-config

Format-neutral configuration values, schemas, origins, diagnostics, and edit
contracts. It has no format parser dependency. `fibrae-kdl` and `fibrae-yaml`
implement its document and store traits.

- Values are ordered: null, bool, integer, float, string, sequence, mapping,
  and a redacted scalar.
- A redacted scalar is display-only. `Schema::redact` replaces secret fields
  with `Value::Redacted`, which carries no original text. It serializes as
  the marker string `"<redacted>"`; a deserialized marker becomes an
  ordinary string. Format adapters reject it on write as `Unsupported`, so a
  redacted read can never be written back.
- Schema fields carry `required`, `secret`, and informational `protected`
  flags, an optional default, and a description. Validation does not enforce
  writer precedence for protected fields.
- `ConfigEdit` operations (set, insert, remove, append) are transactional and
  serialize with serde as `{ "edit": "set", "path": ..., "value": ... }`.
- `ConfigDocument` and object-safe `ConfigStore` let hosts and the manager
  work with any format without interpreting its syntax.
- The optional `serde` feature serializes generic schemas in distribution
  manifests and `ConfigEdit` in manager plans. Default features stay
  dependency-free.