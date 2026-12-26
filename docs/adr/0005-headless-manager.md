# ADR-0005: Headless manager ownership and lifecycle

- Status: accepted
- Date: 2026-12-26

## Context

A future UI or CLI needs a stable management API without making the core
depend on any UI toolkit or format. The manager must be testable with a real
native fixture and must never silently load code.

## Decision

- `fibrae-manager` is a headless library. It owns planning, approvals,
  install/update, activate/deactivate, rollback, uninstall, configuration,
  events, history, and recovery. It has no UI, CLI, format, or network
  dependency in its normal dependency closure.
- The manager owns selection (current and previous versions), durable state,
  and audit history. The immutable package store owns files and verification
  records. The artifact host owns generations, leases, and trust gates.
- The embedding host supplies a `PluginLifecycle` adapter. Activation order
  is: verify and install, prepare, publish, lifecycle activation with a
  lease, then retire the previous generation. A failed activation retires
  the failed generation and republishes the previous one when possible.
- Native loading requires explicit host approval for every plan confirmation.
  The manager cannot authenticate a human; there is no automatic approval
  path.
- The manager serializes mutations, rejects stale plans, reports reentrant
  operations as busy, never holds internal locks across callbacks, and
  recovers an interrupted operation from a journal to the previous pointer.
  Runtime activation is not persisted.
- Removal is lease-aware. A retired generation with outstanding leases is
  recorded and reported as `pending_retirement`; the manager deletes store
  files only when its leases reach zero, and `reap` completes pending
  removals idempotently. A stale plan from another manager instance on the
  same root is detected by reloading durable state under the state lock.
- The manager exposes events through an optional event sink and keeps
  history bounded on read and in durable state.

## Addendum (2026-12-26): configuration plans, recovery, and removal guard

- `plan` and `execute` cover configuration changes as a first-class request.
  A configuration plan validates the edits through the configured store and
  the installed schema without saving and without scanning package sources;
  execution applies them transactionally and emits a `configured` event and a
  `configure` history entry. The recovery journal stores only the operation
  and target for configuration, never edit values; recovery restores the
  previous state and does not replay the request.
- `list` is an alias for `snapshot`. State writes keep the previous generation
  as `state.json.bak` written atomically. A state file that cannot be parsed,
  a missing state file with a backup present, or an unparseable journal
  reports `recovery_required`; the manager does not silently load a backup or
  discard a journal. Restoring a backup is an operator action.
- Dependency resolution prefers installed manifests, current first, when they
  satisfy a requirement, otherwise the highest satisfying candidate. Activate
  and rollback install missing dependencies from configured sources and
  activate dependencies first. Uninstall refuses reverse dependents unless
  `cascade` is set; a cascade deactivates and removes every transitive
  dependent in reverse dependency order before the target, and removes every
  installed version of each affected artifact.
- A removal step refuses the active generation with `current_package` before
  touching the store, so a hand-built plan cannot delete a loaded library.
  Lease-aware retirement and `reap` remain as decided above.
- The optional kernel service adapter (`ManagerPlugin`) and compiled-in
  read-only listing are not provided in this change; the manager exposes no
  IPC command and does not auto-execute plans.
