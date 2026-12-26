# Changelog

All notable changes to fibrae are recorded here. The workspace starts at
version `0.0.0`; crates are not published.

## 0.0.0

### Added

- `fibrae`: generic in-process plugin kernel moved from around-runtime, with
  fibers, services, effects, interception, and a driver thread named
  `fibrae-driver`.
- `fibrae-abi`: dependency-free artifact identity, ABI descriptor, and hook
  symbol constants.
- `fibrae-artifacts`: native artifact host with generations, leases, trust
  policy, and ABI validation, moved from around-artifacts; the test fixture
  moved with it.
- `fibrae-config`: format-neutral values, ordered mappings, paths, schemas,
  diagnostics, redaction, transactional edits, and document/store traits.
  Secret reads return a display-only `Value::Redacted` scalar that carries no
  original text, serializes as the marker string, and can never be written
  back; a deserialized marker is an ordinary string. Schemas carry secret and
  informational protected flags; validation does not enforce precedence.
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
- `fibrae-manager`: headless planning, approval gates, install, update,
  activate, deactivate, rollback, uninstall, configuration, events, and
  audit history with journal recovery. `plan` and `execute` cover
  configuration changes without scanning sources; `list` aliases `snapshot`;
  state writes keep a previous-generation `state.json.bak`; damaged state or
  journals report `recovery_required` instead of being silently discarded;
  activate and rollback install missing dependencies from configured sources
  and prefer installed versions; uninstall cascades transitively in reverse
  dependency order; a removal step refuses the active generation.
- Headless examples for the manager and both configuration adapters.
- ADRs 0001-0006, CI, cargo-deny, cargo-vet exemptions, and a committed
  `Cargo.lock`.

### Notes

- Signatures and digests establish provenance and integrity, not safety or
  sandboxing.
- There is no built-in network or Git fetcher and no archive extraction.
- Configuration change plans do not persist edit values in the recovery
  journal, and history and events never contain secret values.
