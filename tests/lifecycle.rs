//! Kernel contract tests: provide/consume, lifecycle, guard, failure, realms.

#![expect(
  clippy::expect_used,
  reason = "integration tests assert on kernel results; a panic is the failure report"
)]

mod support;

use around_runtime::{
  Action, DiagnosticKind, Lifecycle, MountOptions, Realm, Runtime, RuntimeError,
};
use support::{BothConsumer, Consumer, Failing, Log, OTHER, Provider, THING};

fn mount_and_drain(
  runtime: &mut Runtime,
  plugin: around_runtime::PluginRef,
) -> around_runtime::Fiber {
  let fiber = runtime.mount(plugin).expect("mount");
  runtime.run_until_quiescent(10_000).expect("quiesce");
  fiber
}

#[test]
fn provide_and_consume() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let provider = Provider::thing("provider", "alpha", log.clone());
  let consumer = Consumer::new("consumer", log.clone());
  let provider_fiber = mount_and_drain(&mut runtime, provider);
  let consumer_fiber = mount_and_drain(&mut runtime, consumer.clone());

  let snapshot = runtime.snapshot();
  assert!(snapshot.quiescent);
  let consumer_state = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer_fiber.id())
    .expect("consumer present");
  assert_eq!(consumer_state.state, Lifecycle::Active);
  assert_eq!(
    consumer_state
      .committed
      .as_ref()
      .and_then(|view| view.get(&THING.id()))
      .copied(),
    Some(provider_fiber.id())
  );
  assert_eq!(consumer.seen(), vec!["alpha".to_owned()]);
  assert_eq!(snapshot.providers.len(), 1);
  assert_eq!(snapshot.providers[0].provider, provider_fiber.id());
  assert!(log.entries().contains(&"consumer:apply:alpha".to_owned()));
}

#[test]
fn pending_becomes_active_when_provider_mounts() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let consumer = Consumer::new("consumer", log.clone());
  let consumer_fiber = runtime.mount(consumer).expect("mount consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer_fiber.id())
    .expect("consumer present");
  assert_eq!(state.state, Lifecycle::Inactive);
  assert_eq!(state.pending, vec![THING.id()]);
  assert!(state.committed.is_none());
  assert!(state.target.is_none());

  let provider = Provider::thing("provider", "beta", log.clone());
  runtime.mount(provider).expect("mount provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer_fiber.id())
    .expect("consumer present");
  assert_eq!(state.state, Lifecycle::Active);
  assert!(state.pending.is_empty());
}

#[test]
fn provider_withdrawal_unloads_dependents_first() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let provider_fiber = mount_and_drain(
    &mut runtime,
    Provider::thing("provider", "alpha", log.clone()),
  );
  mount_and_drain(&mut runtime, Consumer::new("consumer", log.clone()));
  runtime.retire(provider_fiber).expect("retire provider");
  runtime.run_until_quiescent(10_000).expect("quiesce");

  let entries = log.entries();
  let consumer_apply = entries
    .iter()
    .position(|entry| entry == "consumer:apply:alpha")
    .expect("consumer applied");
  let consumer_unload = entries
    .iter()
    .rposition(|entry| entry == "consumer:unload:alpha")
    .expect("consumer unloaded");
  let provider_unload = entries
    .iter()
    .rposition(|entry| entry == "provider:unload")
    .expect("provider unloaded");
  assert!(consumer_apply < consumer_unload);
  assert!(consumer_unload < provider_unload);

  let snapshot = runtime.snapshot();
  assert!(
    snapshot
      .fibers
      .iter()
      .all(|fiber| fiber.id != provider_fiber.id())
  );
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|fiber| fiber.plugin == "consumer")
      .map(|fiber| fiber.state),
    Some(Lifecycle::Inactive)
  );
}

#[test]
fn provider_return_reloads_dependents() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let consumer = Consumer::new("consumer", log.clone());
  let consumer_fiber = mount_and_drain(&mut runtime, consumer.clone());
  assert!(consumer.seen().is_empty());

  let provider_fiber = mount_and_drain(
    &mut runtime,
    Provider::thing("provider", "alpha", log.clone()),
  );
  assert_eq!(consumer.seen(), vec!["alpha".to_owned()]);

  runtime.retire(provider_fiber).expect("retire provider");
  runtime.run_until_quiescent(10_000).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer_fiber.id())
    .expect("consumer present");
  assert_eq!(state.state, Lifecycle::Inactive);
  assert!(state.committed.is_none());

  mount_and_drain(
    &mut runtime,
    Provider::thing("provider2", "gamma", log.clone()),
  );
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer_fiber.id())
    .expect("consumer present");
  assert_eq!(state.state, Lifecycle::Active);
  assert_eq!(
    consumer.seen(),
    vec!["alpha".to_owned(), "gamma".to_owned()]
  );
}

#[test]
fn provider_identity_change_reloads_dependent() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let consumer = Consumer::new("consumer", log.clone());
  mount_and_drain(&mut runtime, consumer.clone());
  let first = mount_and_drain(
    &mut runtime,
    Provider::thing("provider1", "alpha", log.clone()),
  );
  assert_eq!(consumer.seen(), vec!["alpha".to_owned()]);

  runtime.retire(first).expect("retire first");
  runtime.run_until_quiescent(10_000).expect("quiesce");
  mount_and_drain(
    &mut runtime,
    Provider::thing("provider2", "alpha", log.clone()),
  );
  // Same value, different provider fiber: the dependent must reload.
  assert_eq!(
    consumer.seen(),
    vec!["alpha".to_owned(), "alpha".to_owned()]
  );
}

#[test]
fn duplicate_provision_is_rejected() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let first = runtime
    .mount(Provider::thing("provider1", "alpha", log.clone()))
    .expect("mount first");
  let error = runtime
    .mount(Provider::thing("provider2", "beta", log.clone()))
    .expect_err("duplicate provision must fail");
  assert_eq!(
    error,
    RuntimeError::DuplicateProvision {
      key: THING.id(),
      existing: first.id(),
    }
  );
  assert_eq!(runtime.snapshot().fibers.len(), 1);
}

#[test]
fn duplicate_declaration_is_rejected() {
  struct Duplicate;
  impl around_runtime::Plugin for Duplicate {
    fn descriptor(&self) -> around_runtime::PluginDescriptor {
      const DUP: &[around_runtime::KeyId] = &[THING.id(), THING.id()];
      around_runtime::PluginDescriptor::new("duplicate", DUP, &[])
    }
    fn apply(
      &self,
      _ctx: &mut around_runtime::Context<'_>,
    ) -> Result<(), around_runtime::PluginError> {
      Ok(())
    }
  }
  let mut runtime = Runtime::new(None);
  let error = runtime
    .mount(std::sync::Arc::new(Duplicate))
    .expect_err("duplicate declaration");
  assert_eq!(error, RuntimeError::DuplicateDeclaration(THING.id()));
}

#[test]
fn duplicate_binding_in_one_activation_is_rejected() {
  struct Twice;
  impl around_runtime::Plugin for Twice {
    fn descriptor(&self) -> around_runtime::PluginDescriptor {
      const PROVIDE: &[around_runtime::KeyId] = &[THING.id()];
      around_runtime::PluginDescriptor::new("twice", &[], PROVIDE)
    }
    fn apply(
      &self,
      ctx: &mut around_runtime::Context<'_>,
    ) -> Result<(), around_runtime::PluginError> {
      let value: std::sync::Arc<dyn support::Thing> =
        std::sync::Arc::new(support::NamedThing::new("a"));
      ctx.provide(&THING, value.clone(), ())?;
      ctx.provide(&THING, value, ())?;
      Ok(())
    }
  }
  let mut runtime = Runtime::new(None);
  runtime.mount(std::sync::Arc::new(Twice)).expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = &snapshot.fibers[0];
  assert_eq!(state.state, Lifecycle::Failed);
  let failure = state.failure.as_ref().expect("failure recorded");
  assert!(failure.message.contains("already bound"));
}

#[test]
fn realm_isolation_keeps_two_bindings_of_one_key() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let global = mount_and_drain(
    &mut runtime,
    Provider::thing("global", "global-value", log.clone()),
  );
  let isolated = runtime
    .mount_with(
      Provider::thing("isolated", "isolated-value", log.clone()),
      MountOptions::new().isolate(&THING, Realm::named(7)),
    )
    .expect("mount isolated provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.providers.len(), 2);
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|fiber| fiber.id == isolated.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Active)
  );

  let default_consumer = Consumer::new("default", log.clone());
  let isolated_consumer = Consumer::new("isolated", log.clone());
  mount_and_drain(&mut runtime, default_consumer.clone());
  runtime
    .mount_with(
      isolated_consumer.clone(),
      MountOptions::new().isolate(&THING, Realm::named(7)),
    )
    .expect("mount isolated consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(default_consumer.seen(), vec!["global-value".to_owned()]);
  assert_eq!(isolated_consumer.seen(), vec!["isolated-value".to_owned()]);
  assert_eq!(global.id().get(), 0);
  let extra = mount_and_drain(&mut runtime, Consumer::new("x", log.clone()));
  assert_eq!(runtime.realm_of(extra.id(), THING.id()), Realm::DIAGONAL);
  assert_eq!(runtime.realm_of(isolated.id(), THING.id()), Realm::named(7));
}

#[test]
fn isolated_consumer_does_not_see_global_provider() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  mount_and_drain(&mut runtime, Provider::thing("global", "g", log.clone()));
  let consumer = Consumer::new("isolated", log.clone());
  let fiber = runtime
    .mount_with(
      consumer.clone(),
      MountOptions::new().isolate(&THING, Realm::named(9)),
    )
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .expect("consumer present");
  assert_eq!(state.state, Lifecycle::Inactive);
  assert_eq!(state.pending, vec![THING.id()]);
  assert!(consumer.seen().is_empty());
}

#[test]
fn failed_fiber_parks_without_retry() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let failing = Failing::new("failing", log.clone());
  let fiber = runtime.mount(failing.clone()).expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(failing.attempts(), 1);
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .expect("failing present");
  assert_eq!(state.state, Lifecycle::Failed);
  assert_eq!(
    state.failure.as_ref().map(|failure| failure.kind),
    Some(around_runtime::FailureKind::Activation)
  );
  assert!(snapshot.quiescent);

  // A new provider does not retry the failed fiber.
  mount_and_drain(
    &mut runtime,
    Provider::thing("provider", "alpha", log.clone()),
  );
  runtime.step();
  assert_eq!(failing.attempts(), 1);

  // Retiring removes it; a fresh insert is a new fiber that runs again.
  runtime.retire(fiber).expect("retire");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(runtime.snapshot().fibers.iter().all(|f| f.id != fiber.id()));
}

#[test]
fn activation_error_rolls_back_partial_effects() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let plugin = support::RollbackPlugin::new(log.clone());
  let fiber = runtime.mount(plugin).expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .expect("fiber present");
  assert_eq!(state.state, Lifecycle::Failed);
  assert!(state.bindings.is_empty());
  assert!(snapshot.providers.is_empty());
  assert_eq!(
    log.entries(),
    vec![
      "rollback:first".to_owned(),
      "rollback:second".to_owned(),
      "rollback:inverse-second".to_owned(),
      "rollback:inverse-first".to_owned(),
    ]
  );
}

#[test]
fn effect_inverses_run_in_reverse_order() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(support::EffectOrderPlugin::new(log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  runtime.retire(fiber).expect("retire");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(
    log.entries(),
    vec![
      "order:first".to_owned(),
      "order:second".to_owned(),
      "order:inverse-second".to_owned(),
      "order:inverse-first".to_owned(),
    ]
  );
}

#[test]
fn activation_failure_still_runs_recorded_inverses() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(support::EffectOrderPlugin::fail_after_second(log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let entries = log.entries();
  assert_eq!(
    entries,
    vec![
      "order:first".to_owned(),
      "order:second".to_owned(),
      "order:inverse-second".to_owned(),
      "order:inverse-first".to_owned(),
    ]
  );
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.fibers[0].state, Lifecycle::Failed);
}

#[test]
fn dependencies_are_enforced() {
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(support::UndeclaredReader::new())
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .expect("present");
  assert_eq!(state.state, Lifecycle::Failed);
  assert!(
    state
      .failure
      .as_ref()
      .is_some_and(|failure| failure.message.contains("not a declared dependency"))
  );
}

#[test]
fn missing_provision_fails_activation() {
  let mut runtime = Runtime::new(None);
  runtime
    .mount(support::MissingProvision::new())
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.fibers[0].state, Lifecycle::Failed);
  assert!(
    snapshot.fibers[0]
      .failure
      .as_ref()
      .is_some_and(|failure| { failure.message.contains("not installed") })
  );
  assert!(
    snapshot
      .diagnostics
      .iter()
      .any(|diagnostic| diagnostic.kind == DiagnosticKind::MissingProvision)
  );
}

#[test]
fn panicking_plugin_is_contained() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(support::PanicPlugin::new(log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let state = snapshot
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .expect("present");
  assert_eq!(state.state, Lifecycle::Failed);
  assert_eq!(
    state.failure.as_ref().map(|failure| failure.kind),
    Some(around_runtime::FailureKind::Panic)
  );
  assert!(snapshot.quiescent);
  assert!(log.entries().contains(&"panic:inverse".to_owned()));
}

#[test]
fn dependency_cycle_is_diagnosed_and_left_pending() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let a = runtime
    .mount(support::CyclePlugin::a(log.clone()))
    .expect("mount a");
  let b = runtime
    .mount(support::CyclePlugin::b(log.clone()))
    .expect("mount b");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert!(snapshot.quiescent);
  for fiber in [a, b] {
    let state = snapshot
      .fibers
      .iter()
      .find(|entry| entry.id == fiber.id())
      .expect("present");
    assert_eq!(state.state, Lifecycle::Inactive);
  }
  assert!(
    snapshot
      .diagnostics
      .iter()
      .any(|diagnostic| diagnostic.kind == DiagnosticKind::Cycle)
  );
}

#[test]
fn both_consumer_requires_two_providers() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let consumer = BothConsumer::new("both", log.clone());
  let fiber = runtime.mount(consumer).expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|f| f.id == fiber.id())
      .map(|f| f.state),
    Some(Lifecycle::Inactive)
  );
  mount_and_drain(&mut runtime, Provider::thing("thing", "t", log.clone()));
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|f| f.id == fiber.id())
      .map(|f| f.state),
    Some(Lifecycle::Inactive)
  );
  mount_and_drain(&mut runtime, Provider::other("other", "o", log.clone()));
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|f| f.id == fiber.id())
      .map(|f| f.state),
    Some(Lifecycle::Active)
  );
  assert!(log.entries().contains(&"both:apply:t:o".to_owned()));
}

#[test]
fn trace_records_lifecycle_actions() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let trace = runtime.trace();
  assert_eq!(
    trace,
    &[
      Action::Inserted {
        fiber: fiber.id(),
        parent: None
      },
      Action::Begin { fiber: fiber.id() },
      Action::Activated { fiber: fiber.id() },
    ]
  );
}

#[test]
fn realm_of_unknown_fiber_is_diagonal() {
  let runtime = Runtime::new(None);
  assert_eq!(
    runtime.snapshot().fibers.len(),
    0,
    "a fresh runtime has no fibers"
  );
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(Provider::thing("p", "v", log))
    .expect("mount");
  let _ = OTHER;
  assert_eq!(runtime.realm_of(fiber.id(), THING.id()), Realm::DIAGONAL);
}
