# ADR-0011: Optional OS watcher and configuration session

- Status: accepted
- Date: 2026-12-29

## Context

Every consumer that wanted to react to configuration file changes had to
write its own watcher. The watcher must not parse configuration or add an
OS-notification dependency to the core crates, and a file change must not
trigger a reload when the effective configuration is unchanged.

## Decision

- `fibrae-watcher` is an optional crate. Its normal dependencies are
  `fibrae-config` and `notify` with default features disabled. No other crate
  depends on `notify`, and the watcher does not depend on the manager or
  loader.
- `FileWatcher` reports debounced OS file changes (creation, modification,
  deletion, rename) for root files and directories discovered through
  includes. It reads and parses no configuration. Watched directories are
  observed recursively, so a file added to a wildcard include directory is
  reported without re-arming; unrelated paths are ignored and access events
  are not requested.
- `ConfigSession` composes a configuration format, roots, registry, current
  candidate, last applied composition, and an applier callback. It composes
  the initial configuration without applying it; on a notification it
  recomposes from scratch, compares the semantic hash, and calls the applier
  only when the hash changed. Cosmetic-only edits adopt the new candidate
  without calling the applier. A failed recomposition, validation, or apply
  keeps the old configuration in place.
- Notifications are an input to the session, so a host can drive it from the
  watcher or deterministically from a test. Watcher-triggered changes reload
  only on a semantic-hash change and keep the old configuration on failure.
  The source-set and semantic hashes are defined by `fibrae-config`
  (ADR-0007).
