# ADR-0006: Supply-chain and release gates

- Status: accepted
- Date: 2026-12-26

## Context

Fibrae is consumed by around at a pinned Git revision. Its dependency
surface must be reviewable and its build must be reproducible from a clean
clone.

## Decision

- The workspace commits `Cargo.lock` and CI and local gates use `--locked`.
- All crates set `publish = false`; they are consumed from Git, not crates.io.
- `cargo-deny` checks licenses, bans, sources, and advisories.
- `cargo-vet` records the reviewed dependency set in `supply-chain/`. The
  current baseline uses explicit exemptions for the dependency set; these are
  not audits and must be replaced by real audits when capacity allows.
- CI runs formatting (including a tab check), tests, clippy with warnings
  denied, documentation, the MSRV check at 1.95, the version check, deny, and
  vet.
- MSRV is 1.95. The pinned development toolchain is 1.98.1. Dependencies
  must not raise the effective MSRV without an explicit ADR change.
