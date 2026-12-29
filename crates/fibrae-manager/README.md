# fibrae-manager

A headless plugin manager. It is a library, not a UI or CLI. A management
interface is an application that composes this crate.

- `preview(&Request)` is a read-only summary: artifacts with versions, sources,
  plugins, dependencies, conflicts, ABI state, and allowed state; packages with
  signature, signer, key ID, digests, size, and policy reasons; provider
  candidates for the affected plugins; configuration impact; and warnings. It
  returns a transient `Fingerprint` and never contains secret values or complete
  configuration values. A preview installs nothing, loads nothing, and does not
  mutate durable state.
- `execute(request, Option<Fingerprint>)` validates, resolves, installs, and
  loads synchronously, then returns an `OperationHandle`. A fingerprint that no
  longer matches durable state is rejected as `stale` without applying anything.
  `OperationHandle::state()` reports `InProgress` or `Completed`; `poll()`
  advances provider reload observations and code-handle waits, and is idempotent
  once the operation has completed. `OperationResult` carries the operation code,
  revision, outcome (`Applied` or `Failed`), artifact/package/plugin changes,
  per-plugin outcomes, warnings, diagnostics, the history entries appended by
  this operation, and restart/recovery indicators.
- `Request` covers `Install { id, version }`, `Update { id }`, `Rollback { id }`,
  `Uninstall { id, cascade }`, `SelectProvider { plugin_id, provider }`,
  `EnablePlugin { plugin_id }`, and `DisablePlugin { plugin_id }`. The serde tag
  is `operation`.
- The manager owns selected versions, previous versions, provider choices, plugin
  enablement, durable state, a recovery journal, and bounded audit history.
  `fibrae-distribution` owns immutable installed packages; `fibrae-loader` owns
  providers, effective selection, reload boundaries, and code-handle lifetime;
  `fibrae-artifacts` owns loaded code. The manager creates the loader from the
  host, built-in artifacts, and optional kernel handle supplied in
  `ManagerConfig`.
- Durable state writes are atomic and keep the previous revision as
  `state.json.bak`. The recovery journal holds only `{ operation, target }`: no
  fingerprint, configuration value, or secret. A damaged state file, with or
  without a backup, or a damaged journal reports `recovery_required`; an
  interrupted journal restores the backup and appends a `recover` history
  entry. Invalid persisted content such as an unparseable plugin ID reports
  `corrupt_state`. Runtime reload state is never persisted. History is bounded
  by `HISTORY_LIMIT`.
- Mutations are serialized. Durable-state mutations are serialized by the
  cross-manager state lock, and no in-memory manager lock is held across a
  provider callback: the loader is taken out for the duration of any call that
  invokes a provider, while views read the cached plugin, artifact, and
  registry snapshots. A reentrant call while an operation is in progress
  reports `busy`, and a second manager on the same root observes the same
  state lock.
- Deferred operations commit durable state exactly once, at completion. A
  deferred reload writes no state, no journal removal, no events, and no revision
  bump until `poll()` observes the handoff complete; a failed deferred reload
  restores the previous runtime and the previous configuration, including for a
  deferred selection, provider switch, or enablement. A failed deferred
  operation emits no success events and reports only factual package changes.
  An uninstall waits until no code handle remains for the artifact; its files
  stay in the store and the package stays listed until the wait completes. A
  failed release keeps the selection and reports `recovery_required`.
- Provider selection persists the choice and switches the effective provider
  without changing the package selection. Selecting the effective provider
  again warns and changes nothing; a provider that is not a candidate for the
  plugin is `invalid_request`; a switch that fails at load time keeps the old
  provider serving. Plugins are enabled by default; disabling releases the
  provider and its code handle while keeping the package installed.
- Dependencies are resolved over installed packages and configured sources.
  Installed selections are preferred; otherwise the highest satisfying version
  wins. Installing a package also selects its resolved dependencies. Uninstall
  refuses reverse dependents unless `cascade` is set, in which case it removes
  every transitive dependent leaves-first, then the target.
- Configuration goes through the candidate API and `fibrae-config`; no format
  crate is a dependency. `compose_configuration()` returns a `Configuration`
  wrapping the configured format's candidate; `validate_configuration` reports
  diagnostics with file, span, path, and plugin ID. `apply_configuration`
  applies a candidate to the runtime and appends history but never saves; a
  global error is rejected before anything is applied, and a failed apply leaves
  the old configuration, hashes, and plugin state in place. `save_configuration`
  requires the candidate's semantic hash to match the applied configuration; a
  save failure leaves the applied runtime alone and reports `unsaved: true`. On
  restart the configuration comes from disk. Invalid configuration for a plugin
  that is already loaded keeps the old provider serving; an invalid first load
  reports `NotLoaded(LoadFailed)` with diagnostics.
- Views: `plugin_views()`, `plugin_view()`, `artifact_views()`, `package_views()`,
  `provider_candidates()`, `plugin_schema()`, `declaration_chains()`,
  `diagnostics()`, `history()`, `history_page(limit)`, `configuration_view()`, and
  `configuration_status()`. All views are serializable and transport-neutral;
  effective configuration in `configuration_view()` is masked.
- Events are delivered to the configured `EventSink` when an operation commits.
  They carry codes, IDs, versions, and messages, and no secrets. A panicking sink
  does not poison manager state.
- There is no built-in network or Git client. Local sources and an injected
  fetcher seam are supported.

See `examples/headless.rs` for a complete lifecycle with a real artifact host,
the native fixture, dependencies, a minimal JSON configuration format, preview
with a transient fingerprint, polling, provider selection, enablement,
configuration apply/save, update, rollback, and uninstall. The example prints a
serializable view model for a future UI.
