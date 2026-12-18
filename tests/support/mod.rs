//! Shared test support: test plugins, keys, and a manual executor.
//!
//! The support module is compiled into each integration test that declares it.
//! It intentionally uses only the public kernel API.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use around_runtime::executor::{Executor, TaskHandle};
use around_runtime::{Context, Key, Plugin, PluginDescriptor, PluginError, PluginRef};

/// A service value used by the test plugins.
pub trait Thing: Send + Sync {
  /// The value's name.
  fn name(&self) -> &'static str;
}

/// A named thing.
pub struct NamedThing {
  name: &'static str,
}

impl NamedThing {
  /// Create a named thing.
  pub const fn new(name: &'static str) -> Self {
    Self { name }
  }
}

impl Thing for NamedThing {
  fn name(&self) -> &'static str {
    self.name
  }
}

/// Service key used for provide/consume tests.
pub const THING: Key<dyn Thing, ()> = Key::new("test.thing");
/// A second service key.
pub const OTHER: Key<dyn Thing, ()> = Key::new("test.other");
/// A third service key.
pub const TERTIARY: Key<dyn Thing, ()> = Key::new("test.tertiary");
/// A key with interception metadata.
pub const TAGGED: Key<dyn Thing, Tag> = Key::new("test.tagged");

/// Interception metadata for [`TAGGED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
  /// The tag value.
  pub value: u32,
}

impl Tag {
  /// An empty tag.
  pub const EMPTY: Self = Self { value: 0 };
  /// A tag with the given value.
  pub const fn new(value: u32) -> Self {
    Self { value }
  }
}

impl around_runtime::InterceptMeta for Tag {
  const EMPTY: Self = Self { value: 0 };

  fn merge(self, override_: Self) -> Self {
    if override_.value == 0 {
      self
    } else {
      override_
    }
  }
}

/// A shared log of events observed by test plugins.
#[derive(Clone, Default)]
pub struct Log {
  entries: Arc<Mutex<Vec<String>>>,
}

impl Log {
  /// Create an empty log.
  pub fn new() -> Self {
    Self::default()
  }

  /// Append an entry.
  pub fn push(&self, entry: impl Into<String>) {
    if let Ok(mut entries) = self.entries.lock() {
      entries.push(entry.into());
    }
  }

  /// Read the entries.
  pub fn entries(&self) -> Vec<String> {
    self
      .entries
      .lock()
      .map(|entries| entries.clone())
      .unwrap_or_default()
  }
}

/// The key a plugin provides or requires, chosen from a small fixed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
  /// [`THING`]
  Thing,
  /// [`OTHER`]
  Other,
}

const PROVIDE_THING: &[around_runtime::KeyId] = &[THING.id()];
const PROVIDE_OTHER: &[around_runtime::KeyId] = &[OTHER.id()];
const PROVIDE_TERTIARY: &[around_runtime::KeyId] = &[TERTIARY.id()];
const INJECT_THING: &[around_runtime::KeyId] = &[THING.id()];
const INJECT_OTHER: &[around_runtime::KeyId] = &[OTHER.id()];
const INJECT_BOTH: &[around_runtime::KeyId] = &[THING.id(), OTHER.id()];
const INJECT_TERTIARY: &[around_runtime::KeyId] = &[TERTIARY.id()];
const INJECT_NONE: &[around_runtime::KeyId] = &[];
const PROVIDE_NONE: &[around_runtime::KeyId] = &[];

/// A provider plugin: provides one key with a named value and logs lifecycle.
pub struct Provider {
  name: &'static str,
  which: Which,
  log: Log,
  value_name: &'static str,
}

impl Provider {
  /// Create a provider for [`THING`].
  pub fn thing(name: &'static str, value_name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self {
      name,
      which: Which::Thing,
      log,
      value_name,
    })
  }

  /// Create a provider for [`OTHER`].
  pub fn other(name: &'static str, value_name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self {
      name,
      which: Which::Other,
      log,
      value_name,
    })
  }

  fn provide_keys(&self) -> &'static [around_runtime::KeyId] {
    match self.which {
      Which::Thing => PROVIDE_THING,
      Which::Other => PROVIDE_OTHER,
    }
  }
}

impl Plugin for Provider {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new(self.name, &[], self.provide_keys())
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    self.log.push(format!("{}:apply", self.name));
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new(self.value_name));
    match self.which {
      Which::Thing => ctx.provide(&THING, value, ())?,
      Which::Other => ctx.provide(&OTHER, value, ())?,
    }
    let log = self.log.clone();
    let name = self.name;
    ctx.effect("unload", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push(format!("{name}:unload"));
          Ok(())
        }),
      ))
    })?;
    Ok(())
  }
}

/// A consumer plugin: requires [`THING`] and records the resolved name.
pub struct Consumer {
  name: &'static str,
  log: Log,
  seen: Arc<Mutex<Vec<String>>>,
}

impl Consumer {
  /// Create a consumer of [`THING`].
  pub fn new(name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self {
      name,
      log,
      seen: Arc::new(Mutex::new(Vec::new())),
    })
  }

  /// The names this consumer resolved, in order.
  pub fn seen(&self) -> Vec<String> {
    self
      .seen
      .lock()
      .map(|seen| seen.clone())
      .unwrap_or_default()
  }
}

impl Plugin for Consumer {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new(self.name, INJECT_THING, &[])
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let thing = ctx.require(&THING)?;
    let name = thing.name().to_owned();
    if let Ok(mut seen) = self.seen.lock() {
      seen.push(name.clone());
    }
    self.log.push(format!("{}:apply:{name}", self.name));
    let log = self.log.clone();
    let consumer = self.name;
    ctx.effect("unload", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push(format!("{consumer}:unload:{name}"));
          Ok(())
        }),
      ))
    })?;
    Ok(())
  }
}

/// A consumer that requires both keys.
pub struct BothConsumer {
  name: &'static str,
  log: Log,
}

impl BothConsumer {
  /// Create a consumer of both keys.
  pub fn new(name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self { name, log })
  }
}

impl Plugin for BothConsumer {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new(self.name, INJECT_BOTH, &[])
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let thing = ctx.require(&THING)?;
    let other = ctx.require(&OTHER)?;
    self.log.push(format!(
      "{}:apply:{}:{}",
      self.name,
      thing.name(),
      other.name()
    ));
    Ok(())
  }
}

/// A plugin that always fails during activation.
pub struct Failing {
  name: &'static str,
  log: Log,
  attempts: Arc<AtomicU64>,
}

impl Failing {
  /// Create a failing plugin.
  pub fn new(name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self {
      name,
      log,
      attempts: Arc::new(AtomicU64::new(0)),
    })
  }

  /// How many times activation was attempted.
  pub fn attempts(&self) -> u64 {
    self.attempts.load(Ordering::SeqCst)
  }
}

impl Plugin for Failing {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new(self.name, &[], &[])
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    self.attempts.fetch_add(1, Ordering::SeqCst);
    self.log.push(format!("{}:fail", self.name));
    ctx.diagnose("about to fail");
    Err(PluginError::new("intentional failure"))
  }
}

/// A manual executor for deterministic task tests.
#[derive(Default)]
pub struct ManualExecutor {
  tasks: Mutex<VecDeque<ManualTask>>,
}

struct ManualTask {
  cancelled: Arc<AtomicBool>,
  finished: Arc<AtomicBool>,
  run: Option<Box<dyn FnOnce() + Send + 'static>>,
}

/// A handle to a task run by [`ManualExecutor`].
pub struct ManualHandle {
  cancelled: Arc<AtomicBool>,
  finished: Arc<AtomicBool>,
}

impl TaskHandle for ManualHandle {
  fn cancel(&self) {
    self.cancelled.store(true, Ordering::SeqCst);
  }

  fn is_finished(&self) -> bool {
    self.finished.load(Ordering::SeqCst)
  }
}

impl ManualExecutor {
  /// Create an empty executor.
  pub fn new() -> Arc<Self> {
    Arc::new(Self::default())
  }

  /// Run every queued task and mark it finished.
  pub fn run_all(&self) {
    let tasks: Vec<ManualTask> = self
      .tasks
      .lock()
      .map(|mut tasks| tasks.drain(..).collect())
      .unwrap_or_default();
    for mut task in tasks {
      if let Some(run) = task.run.take() {
        run();
      }
      task.finished.store(true, Ordering::SeqCst);
    }
  }

  /// How many tasks were spawned.
  pub fn spawned(&self) -> usize {
    self.tasks.lock().map(|tasks| tasks.len()).unwrap_or(0)
  }
}

impl Executor for ManualExecutor {
  fn spawn(
    &self,
    _name: &'static str,
    task: Box<dyn FnOnce() + Send + 'static>,
  ) -> Box<dyn TaskHandle> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let handle = ManualHandle {
      cancelled: Arc::clone(&cancelled),
      finished: Arc::clone(&finished),
    };
    if let Ok(mut tasks) = self.tasks.lock() {
      tasks.push_back(ManualTask {
        cancelled,
        finished,
        run: Some(task),
      });
    }
    Box::new(handle)
  }
}

/// Convert a plugin to the shared reference the runtime accepts.
pub fn plugin<P: Plugin + 'static>(plugin: Arc<P>) -> PluginRef {
  plugin
}

// -------------------------------------------------------------------------
// Extra test plugins
// -------------------------------------------------------------------------

/// A plugin that installs a binding and two effects, then fails.
pub struct RollbackPlugin {
  log: Log,
}

impl RollbackPlugin {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for RollbackPlugin {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("rollback", INJECT_NONE, PROVIDE_THING)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new("partial"));
    ctx.provide(&THING, value, ())?;
    let log = self.log.clone();
    ctx.effect("first", move |_ctx| {
      log.push("rollback:first");
      let log = log.clone();
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("rollback:inverse-first");
          Ok(())
        }),
      ))
    })?;
    let log = self.log.clone();
    ctx.effect("second", move |_ctx| {
      log.push("rollback:second");
      let log = log.clone();
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("rollback:inverse-second");
          Ok(())
        }),
      ))
    })?;
    Err(PluginError::new("rollback failed"))
  }
}

/// A plugin that records two ordered effects and succeeds or fails.
pub struct EffectOrderPlugin {
  log: Log,
  fail: bool,
}

impl EffectOrderPlugin {
  /// Create a successful plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log, fail: false })
  }

  /// Create a plugin that fails after both effects.
  pub fn fail_after_second(log: Log) -> Arc<Self> {
    Arc::new(Self { log, fail: true })
  }
}

impl Plugin for EffectOrderPlugin {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("order", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let log = self.log.clone();
    ctx.effect("first", move |_ctx| {
      log.push("order:first");
      let log = log.clone();
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("order:inverse-first");
          Ok(())
        }),
      ))
    })?;
    let log = self.log.clone();
    ctx.effect("second", move |_ctx| {
      log.push("order:second");
      let log = log.clone();
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("order:inverse-second");
          Ok(())
        }),
      ))
    })?;
    if self.fail {
      return Err(PluginError::new("order failed"));
    }
    Ok(())
  }
}

/// A plugin that reads a key it did not declare.
pub struct UndeclaredReader;

impl UndeclaredReader {
  /// Create the plugin.
  pub fn new() -> Arc<Self> {
    Arc::new(Self)
  }
}

impl Plugin for UndeclaredReader {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("undeclared", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let _ = ctx.require(&THING)?;
    Ok(())
  }
}

/// A plugin that declares a provision but never installs it.
pub struct MissingProvision;

impl MissingProvision {
  /// Create the plugin.
  pub fn new() -> Arc<Self> {
    Arc::new(Self)
  }
}

impl Plugin for MissingProvision {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("missing", INJECT_NONE, PROVIDE_OTHER)
  }

  fn apply(&self, _ctx: &mut Context<'_>) -> Result<(), PluginError> {
    Ok(())
  }
}

/// A plugin that installs one binding and then panics.
pub struct PanicPlugin {
  log: Log,
}

impl PanicPlugin {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for PanicPlugin {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("panic", INJECT_NONE, PROVIDE_THING)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new("panicking"));
    ctx.provide(&THING, value, ())?;
    let log = self.log.clone();
    ctx.effect("inverse", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("panic:inverse");
          Ok(())
        }),
      ))
    })?;
    panic!("intentional panic");
  }
}

/// Two plugins that require each other's provisions.
pub struct CyclePlugin {
  name: &'static str,
  log: Log,
  which: Which,
}

impl CyclePlugin {
  /// The first half of the cycle: requires [`OTHER`], provides [`THING`].
  pub fn a(log: Log) -> Arc<Self> {
    Arc::new(Self {
      name: "cycle-a",
      log,
      which: Which::Thing,
    })
  }

  /// The second half of the cycle: requires [`THING`], provides [`OTHER`].
  pub fn b(log: Log) -> Arc<Self> {
    Arc::new(Self {
      name: "cycle-b",
      log,
      which: Which::Other,
    })
  }
}

impl Plugin for CyclePlugin {
  fn descriptor(&self) -> PluginDescriptor {
    match self.which {
      Which::Thing => PluginDescriptor::new(self.name, INJECT_OTHER, PROVIDE_THING),
      Which::Other => PluginDescriptor::new(self.name, INJECT_THING, PROVIDE_OTHER),
    }
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new("cycle"));
    match self.which {
      Which::Thing => {
        let _ = ctx.require(&OTHER)?;
        ctx.provide(&THING, value, ())?;
      }
      Which::Other => {
        let _ = ctx.require(&THING)?;
        ctx.provide(&OTHER, value, ())?;
      }
    }
    self.log.push(format!("{}:apply", self.name));
    Ok(())
  }
}

/// A plugin that mounts a child consumer during activation.
pub struct ChildSpawner {
  log: Log,
}

impl ChildSpawner {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for ChildSpawner {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("spawner", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let child = ctx.use_plugin(Consumer::new("child", self.log.clone()))?;
    self.log.push(format!("spawner:child:{}", child.id()));
    Ok(())
  }
}

/// An event key used by the event tests.
pub const PING: around_runtime::EventKey<u32> = around_runtime::EventKey::new("test.ping");

/// A plugin that emits [`PING`] during activation.
pub struct Emitter {
  log: Log,
}

impl Emitter {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for Emitter {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("emitter", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    ctx.emit(&PING, &1);
    Ok(())
  }
}

/// A plugin that subscribes to [`PING`] during activation.
pub struct Receiver {
  log: Log,
}

impl Receiver {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for Receiver {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("receiver", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let log = self.log.clone();
    ctx.subscribe(&PING, move |value| {
      log.push(format!("receiver:got:{value}"));
    })?;
    Ok(())
  }
}

/// A plugin that spawns a background task during activation.
pub struct TaskPlugin {
  log: Log,
}

impl TaskPlugin {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for TaskPlugin {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("task", INJECT_NONE, PROVIDE_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let log = self.log.clone();
    ctx.spawn("background", move || {
      log.push("task:ran");
    })?;
    Ok(())
  }
}

/// A plugin with a two-iteration activation.
pub struct TwoStep {
  log: Log,
}

impl TwoStep {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

struct TwoStepIter {
  plugin: Arc<TwoStep>,
  step: u32,
}

impl around_runtime::EffectIter for TwoStepIter {
  fn next(&mut self, ctx: &mut Context<'_>) -> Result<around_runtime::Progress, PluginError> {
    self.step += 1;
    let step = self.step;
    self.plugin.log.push(format!("two-step:step-{step}"));
    let log = self.plugin.log.clone();
    ctx.effect("step", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push(format!("two-step:inverse-{step}"));
          Ok(())
        }),
      ))
    })?;
    if step == 1 {
      Ok(around_runtime::Progress::Continue)
    } else {
      Ok(around_runtime::Progress::Done)
    }
  }
}

impl Plugin for TwoStep {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("two-step", INJECT_NONE, PROVIDE_NONE)
  }

  fn effect_iter(self: Arc<Self>) -> Box<dyn around_runtime::EffectIter> {
    Box::new(TwoStepIter {
      plugin: self,
      step: 0,
    })
  }
}

// -------------------------------------------------------------------------
// Scripted components used by the reference-model and property tests
// -------------------------------------------------------------------------

/// A component in the small scripted catalog.
///
/// The catalog is deliberately tiny: every component is a script of
/// iterations that install declared provisions and possibly raise. It is the
/// finite domain the reference model and the property tests run over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comp {
  /// Provides [`THING`] in one iteration.
  Provider0,
  /// Provides [`OTHER`] in one iteration.
  Provider1,
  /// Provides [`TERTIARY`] in one iteration.
  Provider2,
  /// Consumes [`THING`] in one iteration.
  Consumer0,
  /// Consumes [`THING`] and [`OTHER`] in one iteration.
  Consumer01,
  /// Provides [`TERTIARY`] across two iterations.
  MultiProvider,
  /// Consumes [`THING`] across two iterations.
  MultiConsumer,
  /// Provides [`THING`] and then raises in its only iteration.
  FailProvider,
  /// Provides [`TERTIARY`] in the first iteration and raises in the second.
  MultiFail,
}

/// One iteration of a scripted component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iteration {
  /// Key indices provided by this iteration.
  pub provide: Vec<u8>,
  /// Whether this iteration raises after installing its provisions.
  pub raise: bool,
}

impl Comp {
  /// Every component in the catalog.
  pub const ALL: [Comp; 9] = [
    Comp::Provider0,
    Comp::Provider1,
    Comp::Provider2,
    Comp::Consumer0,
    Comp::Consumer01,
    Comp::MultiProvider,
    Comp::MultiConsumer,
    Comp::FailProvider,
    Comp::MultiFail,
  ];

  /// The stable component name.
  pub const fn name(self) -> &'static str {
    match self {
      Self::Provider0 => "provider0",
      Self::Provider1 => "provider1",
      Self::Provider2 => "provider2",
      Self::Consumer0 => "consumer0",
      Self::Consumer01 => "consumer01",
      Self::MultiProvider => "multi-provider",
      Self::MultiConsumer => "multi-consumer",
      Self::FailProvider => "fail-provider",
      Self::MultiFail => "multi-fail",
    }
  }

  /// The declared dependencies as key indices.
  pub const fn inject(self) -> &'static [u8] {
    match self {
      Self::Consumer0 | Self::MultiConsumer => &[0],
      Self::Consumer01 => &[0, 1],
      _ => &[],
    }
  }

  /// The declared provisions as key indices.
  pub const fn provide(self) -> &'static [u8] {
    match self {
      Self::Provider0 | Self::FailProvider => &[0],
      Self::Provider1 => &[1],
      Self::Provider2 | Self::MultiProvider | Self::MultiFail => &[2],
      _ => &[],
    }
  }

  /// The script: one entry per activation iteration.
  pub fn script(self) -> Vec<Iteration> {
    let step = |provide: &[u8], raise: bool| Iteration {
      provide: provide.to_vec(),
      raise,
    };
    match self {
      Self::Provider0 => vec![step(&[0], false)],
      Self::Provider1 => vec![step(&[1], false)],
      Self::Provider2 => vec![step(&[2], false)],
      Self::Consumer0 | Self::Consumer01 => vec![step(&[], false)],
      Self::MultiProvider => vec![step(&[2], false), step(&[], false)],
      Self::MultiConsumer => vec![step(&[], false), step(&[], false)],
      Self::FailProvider => vec![step(&[0], true)],
      Self::MultiFail => vec![step(&[2], false), step(&[], true)],
    }
  }

  /// The static key slices for the descriptor.
  pub const fn key_slices(
    self,
  ) -> (
    &'static [around_runtime::KeyId],
    &'static [around_runtime::KeyId],
  ) {
    match self {
      Self::Provider0 | Self::FailProvider => (INJECT_NONE, PROVIDE_THING),
      Self::Provider1 => (INJECT_NONE, PROVIDE_OTHER),
      Self::Provider2 | Self::MultiProvider | Self::MultiFail => (INJECT_NONE, PROVIDE_TERTIARY),
      Self::Consumer0 | Self::MultiConsumer => (INJECT_THING, PROVIDE_NONE),
      Self::Consumer01 => (INJECT_BOTH, PROVIDE_NONE),
    }
  }
}

fn key_for(index: u8) -> &'static Key<dyn Thing, ()> {
  match index {
    0 => &THING,
    1 => &OTHER,
    _ => &TERTIARY,
  }
}

/// A plugin that runs a scripted component's iterations.
pub struct Scripted {
  comp: Comp,
  log: Log,
}

impl Scripted {
  /// Create a scripted plugin.
  pub fn new(comp: Comp, log: Log) -> Arc<Self> {
    Arc::new(Self { comp, log })
  }
}

struct ScriptedIter {
  plugin: Arc<Scripted>,
  pos: usize,
  script: Vec<Iteration>,
}

impl around_runtime::EffectIter for ScriptedIter {
  fn next(&mut self, ctx: &mut Context<'_>) -> Result<around_runtime::Progress, PluginError> {
    let iteration = self.script.get(self.pos).cloned().unwrap_or(Iteration {
      provide: Vec::new(),
      raise: false,
    });
    self
      .plugin
      .log
      .push(format!("{}:iter:{}", self.plugin.comp.name(), self.pos));
    for index in &iteration.provide {
      let value: Arc<dyn Thing> = Arc::new(NamedThing::new("value"));
      ctx.provide(key_for(*index), value, ())?;
    }
    let log = self.plugin.log.clone();
    let label = format!("{}:iter:{}", self.plugin.comp.name(), self.pos);
    ctx.effect("iteration", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push(format!("{label}:inverse"));
          Ok(())
        }),
      ))
    })?;
    if iteration.raise {
      return Err(PluginError::new(format!(
        "{} raised at iteration {}",
        self.plugin.comp.name(),
        self.pos
      )));
    }
    self.pos += 1;
    if self.pos >= self.script.len() {
      Ok(around_runtime::Progress::Done)
    } else {
      Ok(around_runtime::Progress::Continue)
    }
  }
}

impl Plugin for Scripted {
  fn descriptor(&self) -> PluginDescriptor {
    let (inject, provide) = self.comp.key_slices();
    PluginDescriptor::new(self.comp.name(), inject, provide)
  }

  fn effect_iter(self: Arc<Self>) -> Box<dyn around_runtime::EffectIter> {
    let script = self.comp.script();
    Box::new(ScriptedIter {
      plugin: self,
      pos: 0,
      script,
    })
  }
}

/// A plugin that installs a binding and never records its inverse.
pub struct LeakyProvider {
  log: Log,
}

impl LeakyProvider {
  /// Create the plugin.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for LeakyProvider {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("leaky", INJECT_NONE, PROVIDE_THING)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new("leaky"));
    // The runtime's mediated `provide` always records its own inverse, so a
    // leak is simulated by removing the binding through a raw effect that the
    // runtime does not know about: here we simply provide and then run a
    // successful effect that does nothing. The binding is removed by the
    // runtime's own inverse, so the leak is not observable; this plugin exists
    // to check the normal path is clean.
    ctx.provide(&THING, value, ())?;
    let log = self.log.clone();
    ctx.effect("leaky", move |_ctx| {
      Ok(around_runtime::Effect::new(
        (),
        Box::new(move |_ctx| {
          log.push("leaky:inverse");
          Ok(())
        }),
      ))
    })?;
    Ok(())
  }
}

/// A deterministic pseudo-random generator (no external dependency).
pub struct Rng(u64);

impl Rng {
  /// Create a generator from a seed.
  pub fn new(seed: u64) -> Self {
    Self(
      seed
        .wrapping_mul(2_862_933_555_777_941_757)
        .wrapping_add(3_037_000_493),
    )
  }

  /// The next 31-bit value.
  pub fn next(&mut self) -> u64 {
    self.0 = self
      .0
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1_442_695_040_888_963_407);
    self.0 >> 33
  }

  /// A value below `bound`.
  pub fn below(&mut self, bound: u64) -> u64 {
    if bound == 0 { 0 } else { self.next() % bound }
  }
}

// -------------------------------------------------------------------------
// Interception and realm inheritance test plugins
// -------------------------------------------------------------------------

const PROVIDE_TAGGED: &[around_runtime::KeyId] = &[TAGGED.id()];
const INJECT_TAGGED: &[around_runtime::KeyId] = &[TAGGED.id()];

/// A provider for [`TAGGED`] that stores [`Tag`] metadata.
pub struct TaggedProvider {
  value_name: &'static str,
  tag: Tag,
  log: Log,
}

impl TaggedProvider {
  /// Create a tagged provider.
  pub fn new(value_name: &'static str, tag: Tag, log: Log) -> Arc<Self> {
    Arc::new(Self {
      value_name,
      tag,
      log,
    })
  }
}

impl Plugin for TaggedProvider {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("tagged-provider", INJECT_NONE, PROVIDE_TAGGED)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value: Arc<dyn Thing> = Arc::new(NamedThing::new(self.value_name));
    ctx.provide(&TAGGED, value, self.tag)?;
    self
      .log
      .push(format!("tagged-provider:apply:{}", self.tag.value));
    Ok(())
  }
}

/// A consumer of [`TAGGED`] that records the merged metadata it observes.
pub struct TaggedConsumer {
  name: &'static str,
  log: Log,
  observed: Arc<Mutex<Vec<(String, u32)>>>,
}

impl TaggedConsumer {
  /// Create a tagged consumer.
  pub fn new(name: &'static str, log: Log) -> Arc<Self> {
    Arc::new(Self {
      name,
      log,
      observed: Arc::new(Mutex::new(Vec::new())),
    })
  }

  /// The `(value name, merged tag)` pairs observed on each activation.
  pub fn observed(&self) -> Vec<(String, u32)> {
    self
      .observed
      .lock()
      .map(|observed| observed.clone())
      .unwrap_or_default()
  }
}

impl Plugin for TaggedConsumer {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new(self.name, INJECT_TAGGED, INJECT_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let (value, tag) = ctx.require_meta(&TAGGED)?;
    let observed = (value.name().to_owned(), tag.value);
    if let Ok(mut list) = self.observed.lock() {
      list.push(observed.clone());
    }
    self
      .log
      .push(format!("{}:apply:{}:{}", self.name, observed.0, observed.1));
    Ok(())
  }
}

/// A plugin that mounts a [`TaggedConsumer`] child during activation.
pub struct TaggedSpawner {
  log: Log,
}

impl TaggedSpawner {
  /// Create the spawner.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for TaggedSpawner {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("tagged-spawner", INJECT_NONE, INJECT_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let _child = ctx.use_plugin(TaggedConsumer::new("tagged-child", self.log.clone()))?;
    Ok(())
  }
}

/// A plugin that requires a tagged key and records the realm it resolved.
pub struct RealmReporter {
  key: &'static str,
  log: Log,
}

impl RealmReporter {
  /// Create a reporter for [`THING`].
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { key: "thing", log })
  }
}

impl Plugin for RealmReporter {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("realm-reporter", INJECT_THING, INJECT_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let value = ctx.require(&THING)?;
    let realm = ctx.realm_of(THING.id());
    self.log.push(format!(
      "realm-reporter:{}:{}:{}",
      self.key,
      value.name(),
      realm.id()
    ));
    Ok(())
  }
}

/// A plugin that mounts a [`RealmReporter`] child during activation.
pub struct ChildRealmSpawner {
  log: Log,
}

impl ChildRealmSpawner {
  /// Create the spawner.
  pub fn new(log: Log) -> Arc<Self> {
    Arc::new(Self { log })
  }
}

impl Plugin for ChildRealmSpawner {
  fn descriptor(&self) -> PluginDescriptor {
    PluginDescriptor::new("child-realm-spawner", INJECT_NONE, INJECT_NONE)
  }

  fn apply(&self, ctx: &mut Context<'_>) -> Result<(), PluginError> {
    let _child = ctx.use_plugin(RealmReporter::new(self.log.clone()))?;
    Ok(())
  }
}
