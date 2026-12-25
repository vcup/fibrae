//! Interception metadata and realm inheritance tests.

#![expect(
  clippy::expect_used,
  reason = "contract tests assert on kernel results; a panic is the failure report"
)]

mod support;

use around_runtime::{Lifecycle, MountOptions, Realm, Runtime};
use support::{
  Log, Provider, RealmReporter, THING, Tag, TaggedConsumer, TaggedProvider, TaggedSpawner,
};

fn state_of(runtime: &Runtime, fiber: around_runtime::Fiber) -> Lifecycle {
  runtime
    .snapshot()
    .fibers
    .iter()
    .find(|entry| entry.id == fiber.id())
    .map(|entry| entry.state)
    .expect("fiber present")
}

#[test]
fn context_metadata_overrides_provider_metadata() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(TaggedProvider::new("value", Tag::new(1), log.clone()))
    .expect("mount provider");
  runtime.run_until_quiescent(100).expect("quiesce");

  // Without an override the provider's declared metadata is observed.
  let plain = TaggedConsumer::new("plain", log.clone());
  runtime.mount(plain.clone()).expect("mount plain consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(plain.observed(), vec![("value".to_owned(), 1)]);

  // With a context override the context wins (right-biased merge).
  let overridden = TaggedConsumer::new("overridden", log.clone());
  runtime
    .mount_with(
      overridden.clone(),
      MountOptions::new().intercept(&support::TAGGED, Tag::new(7)),
    )
    .expect("mount overridden consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(overridden.observed(), vec![("value".to_owned(), 7)]);

  // The override changes how the binding is used, not whether it exists.
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.providers.len(), 1);
  assert!(snapshot.quiescent);
}

#[test]
fn interception_is_inherited_by_children() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(TaggedProvider::new("value", Tag::new(3), log.clone()))
    .expect("mount provider");
  runtime
    .mount_with(
      TaggedSpawner::new(log.clone()),
      MountOptions::new().intercept(&support::TAGGED, Tag::new(9)),
    )
    .expect("mount spawner");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let child = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.plugin == "tagged-child")
    .expect("child mounted");
  assert_eq!(child.state, Lifecycle::Active);
  assert!(
    log
      .entries()
      .contains(&"tagged-child:apply:value:9".to_owned())
  );
}

#[test]
fn metadata_change_does_not_trigger_reload() {
  // Metadata is context state consulted on access; the target view is built
  // from provider identity and domains, so a different metadata value on the
  // provider does not change satisfaction of a consumer mounted afterwards.
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let provider = TaggedProvider::new("value", Tag::new(1), log.clone());
  runtime.mount(provider).expect("mount provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  let consumer = TaggedConsumer::new("consumer", log.clone());
  let fiber = runtime.mount(consumer.clone()).expect("mount consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(consumer.observed().len(), 1);
  let trace_len = runtime.trace().len();
  // Taking a snapshot (which reads metadata cells) triggers no lifecycle work.
  let _ = runtime.snapshot();
  assert_eq!(runtime.trace().len(), trace_len);
  assert_eq!(state_of(&runtime, fiber), Lifecycle::Active);
  assert_eq!(consumer.observed(), vec![("value".to_owned(), 1)]);
}

#[test]
fn realms_are_inherited_by_children_and_reported() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(Provider::thing("global", "global-value", log.clone()))
    .expect("mount global provider");
  runtime
    .mount_with(
      Provider::thing("isolated", "isolated-value", log.clone()),
      MountOptions::new().isolate(&THING, Realm::named(11)),
    )
    .expect("mount isolated provider");
  runtime.run_until_quiescent(100).expect("quiesce");

  // A root reporter without isolation resolves the diagonal provider.
  runtime
    .mount(RealmReporter::new(log.clone()))
    .expect("mount root reporter");
  // A reporter mounted under realm 11 resolves the isolated provider.
  runtime
    .mount_with(
      RealmReporter::new(log.clone()),
      MountOptions::new().isolate(&THING, Realm::named(11)),
    )
    .expect("mount isolated reporter");
  runtime.run_until_quiescent(100).expect("quiesce");
  let entries = log.entries();
  assert!(entries.contains(&"realm-reporter:thing:global-value:0".to_owned()));
  assert!(entries.contains(&"realm-reporter:thing:isolated-value:11".to_owned()));

  // A child of the isolated reporter inherits realm 11.
  let parent = runtime
    .mount_with(
      support::ChildRealmSpawner::new(log.clone()),
      MountOptions::new().isolate(&THING, Realm::named(11)),
    )
    .expect("mount child realm spawner");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  let child = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.parent == Some(parent.id()))
    .expect("child mounted");
  assert_eq!(child.realms.get(&THING.id()), Some(&Realm::named(11)));
  assert_eq!(child.state, Lifecycle::Active);
}
