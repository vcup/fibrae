# fibrae-manager

A complete headless plugin manager. It is a library, not a UI or CLI. A
management interface is an application that composes this crate.

- Plans are side-effect free and identify every required confirmation. Native
  activation requires an explicit host approval.
- The manager owns selected current/previous versions, durable state, audit
  history, and operation coordination.
- `fibrae-distribution` owns immutable installed packages; `fibrae-artifacts`
  owns loaded generations and leases. The host supplies a `PluginLifecycle`
  adapter that must hold an artifact lease while a plugin is active.
- Configuration is read and written only through `fibrae-config` stores; no
  format crate is a dependency.
- `scan_sources` and `inspect` report without loading native code; `plan`
  carries resolved packages, steps, confirmations, and warnings; `execute`
  runs only an unchanged plan and emits events and bounded history.
- Removal is lease-aware: a generation held by another lease is retired and
  reported as `pending_retirement`; store files are deleted only when
  `reap` observes zero leases. `reap` is idempotent.
- There is no built-in network or Git client. Local sources and an injected
  fetcher seam are supported.

See `examples/headless.rs` for a complete lifecycle with a real artifact host
and the native fixture.
