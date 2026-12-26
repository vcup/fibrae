# ADR-0003: Format-neutral configuration with optional lossless adapters

- Status: accepted
- Date: 2026-12-26

## Context

Configuration tooling was tied to KDL. The manager and kernel must not know
any user configuration dialect, while hosts still need format-preserving
editing for the formats they expose.

## Decision

- `fibrae-config` defines generic values, ordered mappings, paths, schemas,
  diagnostics, redaction, transactional edits, and the `ConfigDocument`/
  `ConfigStore` traits. It has no format parser and no normal dependencies;
  serde support is an optional feature for manifest schemas.
- KDL and YAML live in separate adapters (`fibrae-kdl`, `fibrae-yaml`) that
  depend only on `fibrae-config` and their parser crate.
- Generic projection is the portable structural subset. Format-only shapes
  are preserved by the native API and reported as `Unsupported` in the
  generic projection instead of being flattened.
- Edits are transactional and format-preserving: untouched bytes, comments,
  blank lines, and line endings stay intact. Unsupported edits fail without
  changing the document.
- KDL nodes are named, so generic append is unsupported there; YAML sequences
  support append. Rename is format-specific and is not part of the generic
  edit contract.
- Around keeps its KDL-only product configuration and does not adopt these
  crates in this change.

## Addendum (2026-12-26): redacted scalars and protected fields

- A generic read redacts secret fields to a `Value::Redacted` scalar instead
  of a string. It carries no original text, serializes as the marker string
  `"<redacted>"`, and cannot be written back by either adapter (both reject
  it as `Unsupported`). A deserialized marker becomes an ordinary string.
- Schema fields carry a `protected` flag alongside `secret`. It is
  informational for hosts: validation does not enforce writer precedence.
- Both adapters reject redacted scalars on edit, and the manager's plans,
  journal, events, and history never contain configuration values.
