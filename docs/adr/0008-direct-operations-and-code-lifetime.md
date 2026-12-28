# ADR-0008: Direct manager operations and provider-owned code lifetime

- Status: accepted
- Date: 2026-12-29

## Context

Every manager mutation required a stored plan ID, a read-only plan, and an
approval or confirmation step. The artifact host modeled code lifetime as
generations and leases with a cross-plugin prepare/publish/retire workflow.
That turned a lifetime question into a cross-plugin workflow and a
work-scheduling mechanism, and it could not express a seamless replacement in
which old and new code overlap or adding and removing code in one operation.
[ADR-0005](0005-headless-manager.md) and the activation and removal parts of
[ADR-0004](0004-signed-distribution.md) are superseded by this decision.

## Decision

- The public plan, approval, confirmation, and persisted plan-ID model is
  removed with no compatibility layer. `Manager::preview` returns a read-only
  summary of artifacts, versions, signatures, trust, dependencies, conflicts,
  ABI, configuration impact, and warnings, with no secret values or complete
  configuration values. `Manager::execute` executes the request directly. A
  preview also returns a transient `Fingerprint`; passing it to `execute`
  reports `stale` without applying when state changed. The fingerprint is not
  persisted and is not an operation identity.
- `execute` performs synchronous validation and immediate loading, then
  returns an `OperationHandle`. A provider reload or uninstall wait may
  continue; the caller polls the operation with no fibrae-imposed timeout.
  Operation results carry the revision, outcome, artifact/package/plugin
  changes, per-plugin outcomes, warnings, diagnostics, history, and
  restart-required or recovery-required indicators. Plugin status is `Loaded`
  or `NotLoaded` with a reason; there is no pending or activating state.
- Durable state keeps installed selections, provider choices, plugin
  enablement, history, and a recovery journal recording only the operation and
  target. The journal never stores a fingerprint, configuration value, or
  secret. State writes keep `state.json.bak`; damaged state or a damaged
  journal reports recovery required. Runtime reload state is not persisted.
- Code lifetime follows Rust ownership. `ArtifactHost::load` validates trust
  and ABI, loads dynamic code, and returns an owned, cloneable `CodeHandle`.
  Providers, runtime instances, and in-flight work clone the handle; the code
  stays mapped while any handle exists, and the last handle releases it. The
  artifact host's public lifecycle is loading, trust and ABI validation, code
  handles, and release. There is no lease API and no generation workflow: no
  prepare, publish, retire, acquire, or lease count.
- A provider defines its reload boundary: its intermediate states, when new
  code is ready to process work, when old code is ready to hand over work, and
  whether the operation failed. The old provider and its runtime instances
  continue serving until the provider reports both readiness conditions;
  fibrae exposes the opaque state and readiness and completes the operation
  when both are reported. Fibrae imposes no timeout and defines no work units,
  locks, quiesce callbacks, or work-scheduling model. Adding, removing, and
  replacing instances follows the provider's configuration update mode
  (`in_place` or `reload`).
- A failed reload or provider switch leaves the old provider effective and
  serving. A release failure leaves the old code mapped and reports recovery
  required. `RestartRequired` is reported only when the current process
  genuinely cannot replace the code. Uninstalling a dynamic artifact waits
  until no code handle for its providers remains; the store never loads code.
