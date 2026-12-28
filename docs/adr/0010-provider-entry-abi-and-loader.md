# ADR-0010: Versioned provider entry ABI and the loader/manager split

- Status: accepted
- Date: 2026-12-29

## Context

Dynamic providers need a versioned entry point and opaque handles, and Rust
trait objects, `TypeId`, or domain types must never cross a dynamic ABI.
Built-in code was treated as a selectable, updatable package, and there was
no generic component between the artifact host and the manager to own plugin
identity, provider candidates, status, and provider-authored reloads.
[ADR-0002](0002-generic-abi.md) established artifact identity and hook
symbols; this decision adds the provider entry ABI and splits loader from
manager.

## Decision

- `fibrae-abi` adds `GenericValue` (null, bool, integer, float, string,
  sequence, ordered mapping) with canonical length-prefixed `encode_generic`
  and `decode_generic`, `AbiString`, `ByteSlice`, status constants,
  `PROVIDER_ENTRY_VERSION = 1`, `ProviderEntryV1`, `ProviderObservationV1`,
  and `ProviderEntryFn`. `ProviderEntryV1` is a `repr(C)` table of `load`,
  `configure`, `reload`, `observe`, `release`, and `free_string` with a
  version and size header. The manifest names the entry symbol; the loader
  checks version and size before calling any function pointer.
- Provider and runtime instance handles are opaque. Configuration crosses the
  ABI as generic values or an equivalent opaque representation; Rust trait
  objects, `TypeId`, and domain types never cross a dynamic ABI. A provider
  validates and decodes its own configuration internally. Cross-module
  contributions use explicit domain contracts, typed kernel keys, or
  versioned ABI contracts, not capability IDs.
- A provider exposes load, configuration, reload, observation, and release
  operations. Built-in providers implement the same descriptor, schema,
  status, provider selection, enablement, and lifecycle semantics through an
  in-process `Provider`/`ProviderInstance` interface; dynamic providers are
  adapted from the provider entry ABI to that same lifecycle. Dynamic plugins
  do not need to implement a Rust kernel `Plugin` trait.
- A new `fibrae-loader` crate owns plugin identity, provider candidates,
  effective provider resolution, plugin status (`Loaded` or `NotLoaded` with
  reasons Missing, Disabled, DependencyMissing, Conflict, AbiMismatch,
  TrustDenied, LoadFailed, RestartRequired, and RecoveryRequired), plugin
  dependencies and conflicts, provider-authored reload operations, diagnostics,
  and code-handle lifetime. It wraps providers and binds them to the artifact
  host and optional kernel handle. It depends on no configuration format, UI,
  network client, or Git client.
- `fibrae-manager` composes the loader and owns package selection, provider
  choices, plugin enablement, durable state, recovery journal, history, and
  the configuration facade. It is a transport-neutral Rust API with
  serializable views; it has no UI, CLI, format parser, network client, or Git
  client, and it does not implement a package manager, remote registry, or
  self-update. The loader and manager do not depend on KDL.
- `fibrae-config` takes plugin descriptors and schemas as input, so
  composition and schema validation work without loading artifacts.
  `fibrae-kdl` owns KDL parsing, include expansion, namespace-marker
  recognition and correction, format-preserving structured edits, and raw
  edits; it implements the configuration format and candidate traits and does
  not depend on artifacts or the manager. The kernel gains no dependency and
  stays consumer-agnostic.
- A full binary embeds its providers. A minimal loader loads dynamic artifacts
  and has no business providers; both use the same configuration format and
  plugin descriptors. The minimal loader is a library and example host, not a
  product binary.
- The optional OS watcher is a separate crate (ADR-0011); no OS-watcher
  dependency enters the core crates.
