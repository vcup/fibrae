# ADR-0002: Generic ABI identity and native hook symbols

- Status: accepted
- Date: 2026-12-26

## Context

Around's artifact host and audio ABI each carried their own identity and ABI
checks. The generic layers need an identity and descriptor without any
consumer-specific C layout.

## Decision

- `fibrae-abi` is dependency-free and owns `ArtifactId`, `AbiDescriptor`,
  `AbiError`, and the optional `fibrae_artifact_init`/
  `fibrae_artifact_deinit` symbol constants.
- `ArtifactId` is a path-safe ASCII identifier of at most 128 bytes; it
  rejects empty values, `.`, `..`, path separators, control characters,
  surrounding whitespace, and any character outside letters, digits, `-`,
  `_`, and `.`.
- `AbiDescriptor` keeps the host architecture string and pointer width; it is
  not a full target triple. Consumers with their own ABI (around's audio ABI)
  wrap these checks and keep their frozen layouts and symbol names.
- `fibrae-artifacts` re-exports the identity types and uses the generic hook
  symbols. The artifact host validates the descriptor before loading.
