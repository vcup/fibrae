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
