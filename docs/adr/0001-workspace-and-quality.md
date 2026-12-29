# ADR-0001: Workspace, extraction, and quality rules

- Status: accepted
- Date: 2026-12-26

## Context

The kernel, generic artifact host, and their fixture started inside around.
They are consumer-agnostic and are now maintained as `fibrae`. Around pins a
revision of this repository instead of carrying copies.

## Decision

- The workspace is a multi-crate Rust repository at version `0.0.0`, edition
  2024, MSRV 1.95, on branch `master`.
- History for the kernel, artifact host, and fixture was imported with
  `git subtree split`; around's history was not rewritten.
- All authored files use two-space indentation, enforced by rustfmt and CI.
- Crates are not published to crates.io and carry no compatibility shims.
- The kernel, ABI, and generic config layers stay dependency-free. Format
  adapters, distribution, and the manager depend only on the layers named in
  the dependency tests.
- The manager is a headless library. A UI is a consumer, not a dependency.
- ADR bodies are immutable; decisions change through new ADRs or dated
  addenda.

## Addendum (2026-12-29): config layer dependencies

- [ADR-0007](0007-composed-configuration-and-secrets.md) added source-set and
  semantic hashes to `fibrae-config`, so the config layer now depends on
  `blake3` for hashing and has an optional `serde` feature for schema,
  composition, and edit serialization. The kernel and ABI crates remain
  dependency-free; `fibrae-config` has no format, runtime, or UI dependency.
  The "dependency-free" claim above applies to the kernel and ABI, not to
  `fibrae-config`.
