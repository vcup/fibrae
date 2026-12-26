# fibrae-manager

A complete headless plugin manager. It is a library, not a UI or CLI. A
management interface is an application that composes this crate.

- Plans are side-effect free and identify every required confirmation. Native
  activation requires an explicit host approval. `plan` covers install,
  update, activate, deactivate, rollback, uninstall, and configuration
  changes; a configuration plan validates through the configured store
  without saving and without scanning package sources.
- `list` and `snapshot` return the installed view; `inspect` returns one
  artifact. Views report current/previous versions, activation state,
  generation, leases, provenance, verification, capabilities, entries,
  dependencies, the configuration schema, pending retirement, and the last
  operation.
- The manager owns selected current/previous versions, durable state, audit
  history, and operation coordination. State writes are atomic and keep the
  previous generation as `state.json.bak`. A damaged state file or journal is
  reported as `recovery_required`; the manager never silently loads a backup
  or discards a journal. Restoring a backup is a manual operator step.
- `fibrae-distribution` owns immutable installed packages; `fibrae-artifacts`
  owns loaded generations and leases. The host supplies a `PluginLifecycle`
  adapter that must hold an artifact lease while a plugin is active.
- Dependencies are resolved over installed packages and configured sources.
  Installed selections are preferred, current first; otherwise the highest
  satisfying version wins. Activate and rollback install missing dependencies
  from configured sources and activate dependencies first. Uninstall refuses
  reverse dependents unless `cascade` is set, in which case it deactivates
  and removes every transitive dependent leaves-first, then the target. Every
  installed version of an affected artifact is removed.
- Configuration is read and written only through `fibrae-config` stores; no
  format crate is a dependency. Configuration plans and executed steps never
  put edit values in the journal, events, or history; reads return redacted
  scalars.
- `scan_sources` and `inspect` report without loading native code; `plan`
  carries resolved packages, steps, confirmations, and warnings; `execute`
  runs only an unchanged plan and emits events and bounded history.
- Removal is lease-aware and activation-aware: a removal step refuses the
  active generation (`current_package`), and a generation held by another
  lease is retired and reported as `pending_retirement`; store files are
  deleted only when `reap` observes zero leases. `reap` is idempotent.
- There is no built-in network or Git client. Local sources and an injected
  fetcher seam are supported.

See `examples/headless.rs` for a complete lifecycle with a real artifact host,
the native fixture, dependencies, and both the KDL and YAML configuration
stores. The example prints scan results, plans, approvals, reports, events,
configuration changes, update, rollback, and uninstall, and returns a
serializable view model for a future UI.
