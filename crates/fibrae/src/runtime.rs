//! The runtime driver state, lifecycle engine, and cross-thread handle.

use std::any::Any;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;

use crate::context::Context;
use crate::effect::{Frame, InvCtx, Inverse};
use crate::error::{EffectError, PluginError, RuntimeError};
use crate::event::{EventKey, EventKeyId};
use crate::executor::{Executor, TaskHandle};
use crate::fiber::{CommittedView, Failure, Fiber, FiberId, Lifecycle};
use crate::key::{InterceptMap, InterceptMeta, Key, KeyId, ServiceRef};
use crate::plugin::{EffectIter, PluginRef, Progress};
use crate::provider::{Binding, Provider};
use crate::realm::{Realm, RealmKey, RealmMap};
use crate::registration::Registration;
use crate::snapshot::{
  Action, Diagnostic, DiagnosticKind, FiberSnapshot, FlushReport, RunError, RuntimeSnapshot,
  ShutdownReport, Snapshot, StepOutcome,
};

/// The step bound the production driver applies between two commands.
///
/// The paper's progress theorem (Thm 73) bounds lifecycle steps under the
/// acyclicity, finiteness, and bounded-iteration assumptions the runtime
/// diagnoses where it can. The bound here is a host safety net: if it is
/// reached, the driver records a diagnostic instead of looping forever.
pub const DRIVER_STEP_LIMIT: usize = 1_000_000;

/// Options used to mount a fiber into a derived context.
///
/// Realms and interception metadata are context state, not kernel domain
/// concepts. A child inherits its parent's maps and overrides entries. Realms
/// are fixed at insertion (paper section 4.4); reassigning a realm on a running
/// fiber is a configuration revision (retire, remove, reinsert), not a context
/// operation.
#[derive(Clone, Default)]
pub struct MountOptions {
  pub(crate) realms: RealmMap,
  pub(crate) intercept: InterceptMap,
}

impl MountOptions {
  /// Empty options: the diagonal realm and no interception metadata.
  pub fn new() -> Self {
    Self::default()
  }

  /// Map a key to a realm for the mounted fiber and its descendants.
  pub fn isolate<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    mut self,
    key: &Key<T, M>,
    realm: Realm,
  ) -> Self {
    self.realms.insert(key.id(), realm);
    self
  }

  /// Install context-carried metadata for a key. The context's metadata is
  /// right-biased and overrides the provider's stored metadata on access.
  pub fn intercept<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    mut self,
    key: &Key<T, M>,
    meta: M,
  ) -> Self {
    self.intercept.insert(key.id(), Arc::new(meta));
    self
  }

  /// The realm overrides in these options.
  pub fn realms(&self) -> &RealmMap {
    &self.realms
  }

  /// The metadata override installed for a key, if any.
  pub fn meta<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &self,
    key: &Key<T, M>,
  ) -> Option<&M> {
    self
      .intercept
      .get(&key.id())
      .and_then(|meta| meta.downcast_ref::<M>())
  }

  fn derive(
    &self,
    parent_realms: &RealmMap,
    parent_intercept: &InterceptMap,
  ) -> (RealmMap, InterceptMap) {
    let mut realms = parent_realms.clone();
    realms.extend(self.realms.iter().map(|(key, realm)| (*key, *realm)));
    let mut intercept = parent_intercept.clone();
    intercept.extend(
      self
        .intercept
        .iter()
        .map(|(key, meta)| (*key, Arc::clone(meta))),
    );
    (realms, intercept)
  }
}

impl fmt::Debug for MountOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MountOptions")
      .field("realms", &self.realms)
      .field("intercept_keys", &self.intercept.keys().collect::<Vec<_>>())
      .finish()
  }
}

/// One fiber entry: the paper's fiber tuple, split into private fields.
struct FiberEntry {
  id: FiberId,
  parent: Option<FiberId>,
  plugin: PluginRef,
  name: &'static str,
  inject: Vec<KeyId>,
  provide: Vec<KeyId>,
  /// Declared dependencies resolved to store addresses at insertion.
  deps: Vec<RealmKey>,
  /// Declared provisions resolved to store addresses at insertion.
  provisions: Vec<RealmKey>,
  /// Effective realm map, fixed at insertion.
  realms: RealmMap,
  /// Effective interception metadata, fixed at insertion.
  intercept: InterceptMap,
  retired: bool,
  state: Lifecycle,
  committed: Option<CommittedView>,
  /// The fiber's own binding table. It persists through Unloading until
  /// L-Unload, so the witness can be evaluated over the declarations.
  table: BTreeMap<RealmKey, Binding>,
  /// The remaining activation iterator while Reloading.
  iter: Option<Box<dyn EffectIter>>,
  /// The inverse accumulator, oldest frame first. The top is the last element.
  accumulator: Vec<Frame>,
  /// The failure outcome: set when an activation raises or an inverse fails and
  /// carried through Unloading to the Failed state.
  failure: Option<Failure>,
}

/// A background task record.
struct TaskRecord {
  handle: Box<dyn TaskHandle>,
  owner: FiberId,
  cancel_requested: bool,
}

/// A type-erased event handler.
type Handler = Arc<dyn Fn(&dyn Any) + Send + Sync>;

/// One event subscriber.
struct Subscriber {
  id: Registration,
  owner: FiberId,
  handler: Handler,
}

/// What one lifecycle attempt concluded.
enum Rule {
  /// A rule was applied.
  Applied(Action),
  /// The fiber is Unloading with an unfinished task at the top of its
  /// accumulator; no productive rule applies to it.
  Waiting,
  /// No rule applies to this fiber.
  None,
}

/// The runtime: the registry, the lifecycle engine, and the effect context.
///
/// Runtime owns its state exclusively. It is not internally synchronized and
/// holds no lock while plugin code runs. Drive it on the current thread with
/// [Runtime::step] (a LocalRuntime), or hand it to a dedicated driver thread
/// with [Runtime::start] and use the returned [RuntimeHandle].
pub struct Runtime {
  fibers: BTreeMap<FiberId, FiberEntry>,
  /// Derived index of which fiber reserves each store address.
  reservations: BTreeMap<RealmKey, FiberId>,
  tasks: BTreeMap<Registration, TaskRecord>,
  subscribers: BTreeMap<EventKeyId, Vec<Subscriber>>,
  diagnostics: Vec<Diagnostic>,
  trace: Vec<Action>,
  executor: Option<Arc<dyn Executor>>,
  next_fiber: u64,
  next_token: u64,
}

/// The local, explicitly-stepped runtime used by tests and embedders.
///
/// LocalRuntime is the same type as [Runtime]: the production driver and a
/// test both call [Runtime::step], so the semantics cannot diverge. A test
/// drives the lifecycle by hand; the driver loops the same function.
pub type LocalRuntime = Runtime;

impl Runtime {
  /// Create a runtime with an optional executor for background tasks.
  pub fn new(executor: Option<Arc<dyn Executor>>) -> Self {
    Self {
      fibers: BTreeMap::new(),
      reservations: BTreeMap::new(),
      tasks: BTreeMap::new(),
      subscribers: BTreeMap::new(),
      diagnostics: Vec::new(),
      trace: Vec::new(),
      executor,
      next_fiber: 0,
      next_token: 0,
    }
  }

  /// Insert a root fiber with default mount options.
  pub fn mount(&mut self, plugin: PluginRef) -> Result<Fiber, RuntimeError> {
    self.insert(None, plugin, MountOptions::new())
  }

  /// Insert a root fiber with derived mount options.
  pub fn mount_with(
    &mut self,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, RuntimeError> {
    self.insert(None, plugin, options)
  }

  /// Insert a child fiber, inheriting its parent's realm and metadata maps.
  pub fn mount_child(&mut self, parent: Fiber, plugin: PluginRef) -> Result<Fiber, RuntimeError> {
    self.insert(Some(parent.id()), plugin, MountOptions::new())
  }

  /// Insert a child fiber with mount options derived over the parent's.
  pub fn mount_child_with(
    &mut self,
    parent: Fiber,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, RuntimeError> {
    self.insert(Some(parent.id()), plugin, options)
  }

  /// O-Retire: request that a fiber stop existing.
  ///
  /// Retirement is unconditional and sets the flag alone; the lifecycle rules
  /// carry it out. Retiring an already retired fiber is a no-op.
  pub fn retire(&mut self, fiber: Fiber) -> Result<(), RuntimeError> {
    let id = fiber.id();
    if !self.fibers.contains_key(&id) {
      return Err(RuntimeError::UnknownFiber(id));
    }
    let newly_retired = {
      let entry = self
        .fibers
        .get_mut(&id)
        .ok_or(RuntimeError::UnknownFiber(id))?;
      !std::mem::replace(&mut entry.retired, true)
    };
    if newly_retired {
      self.trace.push(Action::Retired { fiber: id });
    }
    Ok(())
  }

  /// Apply one lifecycle or removal step.
  ///
  /// The rules are tried in fiber identity order. The first enabled lifecycle
  /// rule applies; if none is enabled, the first enabled O-Remove applies; if
  /// none is enabled and some fiber is waiting on a background task, the step
  /// reports that wait. The returned action is also appended to the trace.
  pub fn step(&mut self) -> StepOutcome {
    let ids: Vec<FiberId> = self.fibers.keys().copied().collect();
    let mut waiting: Option<FiberId> = None;
    for id in &ids {
      match self.try_lifecycle(*id) {
        Rule::Applied(action) => return self.record_step(action),
        Rule::Waiting => {
          if waiting.is_none() {
            waiting = Some(*id);
          }
        }
        Rule::None => {}
      }
    }
    for id in &ids {
      if self.can_remove(*id) {
        let action = self.remove(*id);
        return self.record_step(action);
      }
    }
    if let Some(id) = waiting {
      self.request_cancel(id);
      return self.record_step(Action::UnloadWaiting { fiber: id });
    }
    StepOutcome {
      action: None,
      pending_tasks: self.draining_tasks(),
    }
  }

  /// Run lifecycle and removal steps until quiescent or `step_limit` steps
  /// have been taken.
  ///
  /// Returns the number of steps taken. `WaitingOnTasks` is returned as soon
  /// as the only remaining work is an unfinished background task.
  pub fn run_until_quiescent(&mut self, step_limit: usize) -> Result<usize, RunError> {
    let mut steps = 0;
    while !self.is_quiescent() {
      if steps >= step_limit {
        return Err(RunError::StepLimit(step_limit));
      }
      let outcome = self.step();
      steps += 1;
      match outcome.action {
        Some(Action::UnloadWaiting { .. }) => return Err(RunError::WaitingOnTasks),
        Some(_) => {}
        None => {
          if self.draining_tasks() > 0 {
            return Err(RunError::WaitingOnTasks);
          }
          return Err(RunError::Stalled);
        }
      }
    }
    Ok(steps)
  }

  /// Drain toward quiescence and report what happened.
  pub fn flush(&mut self, step_limit: usize) -> FlushReport {
    let mut steps = 0;
    while !self.is_quiescent() && steps < step_limit {
      let outcome = self.step();
      steps += 1;
      if matches!(outcome.action, Some(Action::UnloadWaiting { .. }) | None) {
        break;
      }
    }
    FlushReport {
      steps,
      quiescent: self.is_quiescent(),
      pending_tasks: self.draining_tasks(),
    }
  }

  /// Retire every fiber, drain, and report what was removed.
  ///
  /// Shutdown never blocks on a background task: if one is still running, the
  /// report has `quiescent: false` and the caller must decide how to wait.
  pub fn shutdown(&mut self, step_limit: usize) -> ShutdownReport {
    let ids: Vec<FiberId> = self.fibers.keys().copied().collect();
    for id in ids {
      let _ = self.retire(Fiber::from_id(id));
    }
    let before = self.fibers.len();
    let mut steps = 0;
    while !self.fibers.is_empty() && steps < step_limit {
      let outcome = self.step();
      steps += 1;
      if matches!(outcome.action, Some(Action::UnloadWaiting { .. }) | None) {
        break;
      }
    }
    ShutdownReport {
      steps,
      removed: before.saturating_sub(self.fibers.len()),
      quiescent: self.is_quiescent(),
    }
  }

  /// Whether no lifecycle rule and no removal is enabled and no draining task
  /// remains.
  pub fn is_quiescent(&self) -> bool {
    if self.draining_tasks() > 0 {
      return false;
    }
    for id in self.fibers.keys() {
      if self.can_remove(*id) {
        return false;
      }
      let Some(entry) = self.fibers.get(id) else {
        continue;
      };
      match entry.state {
        Lifecycle::Failed => {}
        Lifecycle::Inactive => {
          if self.target_view(*id).is_some() {
            return false;
          }
        }
        Lifecycle::Active => {
          if self.target_view(*id).as_ref() != entry.committed.as_ref() {
            return false;
          }
        }
        Lifecycle::Reloading | Lifecycle::Unloading => return false,
      }
    }
    true
  }

  /// The actions recorded so far, oldest first.
  pub fn trace(&self) -> &[Action] {
    &self.trace
  }

  /// The diagnostics recorded so far, oldest first.
  pub fn diagnostics(&self) -> &[Diagnostic] {
    &self.diagnostics
  }

  /// Take a read-only snapshot of the runtime.
  pub fn snapshot(&self) -> Snapshot {
    let mut providers = Vec::new();
    for entry in self.fibers.values() {
      if entry.state.is_active() {
        for (pair, binding) in &entry.table {
          providers.push(Provider {
            key: pair.key,
            realm: pair.realm,
            provider: binding.provider,
            binding_id: binding.id,
          });
        }
      }
    }
    providers.sort_by_key(|provider| (provider.key, provider.realm));

    let fibers = self
      .fibers
      .values()
      .map(|entry| {
        let pending = entry
          .deps
          .iter()
          .filter(|pair| {
            !self
              .reservations
              .get(pair)
              .and_then(|provider| self.fibers.get(provider))
              .map(|provider| provider.state.is_active() && provider.table.contains_key(pair))
              .unwrap_or(false)
          })
          .map(|pair| pair.key)
          .collect();
        FiberSnapshot {
          id: entry.id,
          parent: entry.parent,
          plugin: entry.name.to_owned(),
          state: entry.state,
          retired: entry.retired,
          inject: entry.inject.clone(),
          provide: entry.provide.clone(),
          committed: entry.committed.clone(),
          target: self.target_view(entry.id),
          failure: entry.failure.clone(),
          bindings: entry.table.keys().copied().collect(),
          pending,
          realms: entry.realms.clone(),
          pending_tasks: self
            .tasks
            .values()
            .filter(|task| task.owner == entry.id)
            .count(),
        }
      })
      .collect();

    RuntimeSnapshot {
      fibers,
      providers,
      diagnostics: self.diagnostics.clone(),
      pending_tasks: self.draining_tasks(),
      quiescent: self.is_quiescent(),
      trace: self.trace.clone(),
    }
  }

  /// Consume the runtime and start a dedicated driver thread.
  ///
  /// The returned handle is cloneable and may be sent to other threads. It is
  /// the only cross-thread API. A handle call from inside a plugin callback
  /// returns [RuntimeError::Reentrant] instead of deadlocking.
  pub fn start(self) -> io::Result<RuntimeHandle> {
    let (sender, receiver) = mpsc::channel();
    let running = Arc::new(AtomicBool::new(true));
    let thread_running = Arc::clone(&running);
    thread::Builder::new()
      .name("around-runtime-driver".to_owned())
      .spawn(move || driver_loop(self, receiver, thread_running))?;
    Ok(RuntimeHandle { sender, running })
  }

  // ---------------------------------------------------------------------
  // Insertion and orchestration
  // ---------------------------------------------------------------------

  fn insert(
    &mut self,
    parent: Option<FiberId>,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, RuntimeError> {
    let (parent_realms, parent_intercept) = match parent {
      Some(id) => {
        let entry = self
          .fibers
          .get(&id)
          .ok_or(RuntimeError::ParentNotFound(id))?;
        (entry.realms.clone(), entry.intercept.clone())
      }
      None => (RealmMap::new(), InterceptMap::new()),
    };

    let descriptor = {
      let plugin = Arc::clone(&plugin);
      invoke(move || plugin.descriptor())
        .map_err(|_| RuntimeError::PluginPanicked("plugin descriptor panicked".to_owned()))?
    };
    if descriptor.name.is_empty() {
      return Err(RuntimeError::InvalidDescriptor(
        "plugin name is empty".to_owned(),
      ));
    }
    let mut seen = BTreeSet::new();
    for key in descriptor.inject {
      if !seen.insert(*key) {
        return Err(RuntimeError::DuplicateDeclaration(*key));
      }
    }
    seen.clear();
    for key in descriptor.provide {
      if !seen.insert(*key) {
        return Err(RuntimeError::DuplicateDeclaration(*key));
      }
    }

    let (realms, intercept) = options.derive(&parent_realms, &parent_intercept);
    let resolve = |key: &KeyId| RealmKey::new(*key, realm_in(&realms, *key));
    let deps: Vec<RealmKey> = descriptor.inject.iter().map(resolve).collect();
    let provisions: Vec<RealmKey> = descriptor.provide.iter().map(resolve).collect();

    // O-Insert: provisions are disjoint within a realm over every fiber present,
    // including inactive ones.
    for pair in &provisions {
      if let Some(existing) = self.reservations.get(pair) {
        return Err(RuntimeError::DuplicateProvision {
          key: pair.key,
          existing: *existing,
        });
      }
    }

    let id = FiberId(self.next_fiber);
    self.next_fiber += 1;
    let entry = FiberEntry {
      id,
      parent,
      plugin,
      name: descriptor.name,
      inject: descriptor.inject.to_vec(),
      provide: descriptor.provide.to_vec(),
      deps,
      provisions,
      realms,
      intercept,
      retired: false,
      state: Lifecycle::Inactive,
      committed: None,
      table: BTreeMap::new(),
      iter: None,
      accumulator: Vec::new(),
      failure: None,
    };
    for pair in &entry.provisions {
      self.reservations.insert(*pair, id);
    }
    self.fibers.insert(id, entry);
    self.record(Action::Inserted { fiber: id, parent });
    self.detect_cycles(id);
    Ok(Fiber::from_id(id))
  }

  fn detect_cycles(&mut self, start: FiberId) {
    let mut adjacency: BTreeMap<FiberId, Vec<(FiberId, KeyId)>> = BTreeMap::new();
    for (consumer, entry) in &self.fibers {
      for pair in &entry.deps {
        if let Some(provider) = self.reservations.get(pair) {
          adjacency
            .entry(*provider)
            .or_default()
            .push((*consumer, pair.key));
        }
      }
    }
    let mut stack: Vec<(FiberId, Vec<(FiberId, KeyId)>)> = vec![(start, Vec::new())];
    let mut visited: BTreeSet<FiberId> = BTreeSet::new();
    visited.insert(start);
    while let Some((node, path)) = stack.pop() {
      let Some(edges) = adjacency.get(&node) else {
        continue;
      };
      for (next, key) in edges {
        let mut extended = path.clone();
        extended.push((*next, *key));
        if *next == start {
          let mut message = format!("dependency cycle: {start}");
          for (fiber, key) in &extended {
            message.push_str(&format!(" --{}--> {fiber}", key.name()));
          }
          self.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Cycle,
            fiber: Some(start),
            message,
          });
          return;
        }
        if visited.insert(*next) {
          stack.push((*next, extended));
        }
      }
    }
  }

  fn remove(&mut self, id: FiberId) -> Action {
    if let Some(entry) = self.fibers.remove(&id) {
      for pair in &entry.provisions {
        self.reservations.remove(pair);
      }
    }
    Action::Removed { fiber: id }
  }

  fn can_remove(&self, id: FiberId) -> bool {
    let Some(entry) = self.fibers.get(&id) else {
      return false;
    };
    entry.retired
      && entry.state.is_removable()
      && entry.table.is_empty()
      && entry.accumulator.is_empty()
      && !self.fibers.values().any(|other| other.parent == Some(id))
  }

  // ---------------------------------------------------------------------
  // Derived views
  // ---------------------------------------------------------------------

  /// The target view of a fiber: each declared key mapped to its provider, or
  /// `None` when the fiber must not be running.
  fn target_view(&self, id: FiberId) -> Option<CommittedView> {
    let entry = self.fibers.get(&id)?;
    if entry.retired {
      return None;
    }
    let mut view = CommittedView::new();
    for pair in &entry.deps {
      let provider_id = *self.reservations.get(pair)?;
      let provider = self.fibers.get(&provider_id)?;
      if !provider.state.is_active() || !provider.table.contains_key(pair) {
        return None;
      }
      view.insert(pair.key, provider_id);
    }
    Some(view)
  }

  /// Whether some installed fiber's committed view names `id`.
  fn relied(&self, id: FiberId) -> bool {
    self.fibers.values().any(|other| {
      other.id != id
        && other.state.is_installed()
        && other
          .committed
          .as_ref()
          .is_some_and(|view| view.values().any(|provider| *provider == id))
    })
  }

  fn draining_tasks(&self) -> usize {
    self
      .tasks
      .values()
      .filter(|task| {
        self
          .fibers
          .get(&task.owner)
          .map(|entry| !entry.state.is_active())
          .unwrap_or(true)
      })
      .count()
  }

  fn request_cancel(&mut self, id: FiberId) {
    let task = self
      .fibers
      .get(&id)
      .and_then(|entry| entry.accumulator.last())
      .and_then(|frame| match frame {
        Frame::Task { task } => Some(*task),
        Frame::Inverse { .. } => None,
      });
    let Some(task) = task else {
      return;
    };
    let handle = match self.tasks.get_mut(&task) {
      Some(record) if !record.cancel_requested => {
        record.cancel_requested = true;
        Some(&record.handle)
      }
      _ => None,
    };
    if let Some(handle) = handle {
      let _ = invoke(|| handle.cancel());
    }
  }

  // ---------------------------------------------------------------------
  // Lifecycle rules
  // ---------------------------------------------------------------------

  fn try_lifecycle(&mut self, id: FiberId) -> Rule {
    let Some((state, retired)) = self
      .fibers
      .get(&id)
      .map(|entry| (entry.state, entry.retired))
    else {
      return Rule::None;
    };
    match state {
      Lifecycle::Failed => Rule::None,
      Lifecycle::Inactive => {
        if retired || self.fibers.get(&id).is_some_and(|e| e.failure.is_some()) {
          return Rule::None;
        }
        let Some(target) = self.target_view(id) else {
          return Rule::None;
        };
        let Some(plugin) = self.fibers.get(&id).map(|entry| Arc::clone(&entry.plugin)) else {
          return Rule::None;
        };
        match invoke(move || plugin.effect_iter()) {
          Ok(iter) => {
            if let Some(entry) = self.fibers.get_mut(&id) {
              entry.state = Lifecycle::Reloading;
              entry.committed = Some(target);
              entry.iter = Some(iter);
              entry.accumulator.clear();
            }
            Rule::Applied(Action::Begin { fiber: id })
          }
          Err(payload) => {
            let message = panic_message(&*payload);
            self.diagnose(
              DiagnosticKind::PanicCaught,
              Some(id),
              format!("plugin panicked creating the activation iterator: {message}"),
            );
            if let Some(entry) = self.fibers.get_mut(&id) {
              entry.state = Lifecycle::Unloading;
              entry.committed = Some(target);
              entry.failure = Some(Failure::panic(message));
            }
            Rule::Applied(Action::ActivationFailed { fiber: id })
          }
        }
      }
      Lifecycle::Reloading => self.step_reloading(id),
      Lifecycle::Active => {
        let committed = self
          .fibers
          .get(&id)
          .and_then(|entry| entry.committed.clone());
        let target = self.target_view(id);
        if committed.is_some() && target != committed {
          if let Some(entry) = self.fibers.get_mut(&id) {
            entry.state = Lifecycle::Unloading;
          }
          Rule::Applied(Action::Left { fiber: id })
        } else {
          Rule::None
        }
      }
      Lifecycle::Unloading => self.step_unloading(id),
    }
  }

  fn step_reloading(&mut self, id: FiberId) -> Rule {
    let Some(committed) = self
      .fibers
      .get(&id)
      .and_then(|entry| entry.committed.clone())
    else {
      return Rule::None;
    };
    if self.target_view(id).as_ref() != Some(&committed) {
      if let Some(entry) = self.fibers.get_mut(&id) {
        entry.state = Lifecycle::Unloading;
        entry.iter = None;
      }
      return Rule::Applied(Action::Diverted { fiber: id });
    }
    let Some(mut iter) = self.fibers.get_mut(&id).and_then(|entry| entry.iter.take()) else {
      return Rule::None;
    };
    let result = {
      let mut ctx = Context {
        runtime: self,
        fiber: id,
      };
      invoke(|| iter.next(&mut ctx))
    };
    match result {
      Err(payload) => {
        let message = panic_message(&*payload);
        self.diagnose(
          DiagnosticKind::PanicCaught,
          Some(id),
          format!("plugin panicked during activation: {message}"),
        );
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.iter = None;
          entry.state = Lifecycle::Unloading;
          entry.failure = Some(Failure::panic(message));
        }
        Rule::Applied(Action::ActivationFailed { fiber: id })
      }
      Ok(Err(PluginError::Diverted)) => {
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.iter = None;
          entry.state = Lifecycle::Unloading;
        }
        Rule::Applied(Action::Diverted { fiber: id })
      }
      Ok(Err(error)) => {
        let message = error.to_string();
        self.diagnose(DiagnosticKind::ActivationFailed, Some(id), message.clone());
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.iter = None;
          entry.state = Lifecycle::Unloading;
          entry.failure = Some(Failure::activation(message));
        }
        Rule::Applied(Action::ActivationFailed { fiber: id })
      }
      Ok(Ok(Progress::Continue)) => {
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.iter = Some(iter);
        }
        Rule::Applied(Action::Iterated { fiber: id })
      }
      Ok(Ok(Progress::Done)) => {
        let target = self.target_view(id);
        if target.as_ref() != Some(&committed) {
          // The iteration landed, but the target view turned while it ran. The
          // landing alternative of L-Divert applies: route to Unloading with the
          // accumulator the iteration produced.
          if let Some(entry) = self.fibers.get_mut(&id) {
            entry.iter = None;
            entry.state = Lifecycle::Unloading;
          }
          return Rule::Applied(Action::Diverted { fiber: id });
        }
        let missing = self.fibers.get(&id).and_then(|entry| {
          entry
            .provisions
            .iter()
            .find(|pair| !entry.table.contains_key(pair))
            .copied()
        });
        if let Some(pair) = missing {
          let message = format!(
            "declared provision {} was not installed by activation",
            pair.key.name()
          );
          self.diagnose(DiagnosticKind::MissingProvision, Some(id), message.clone());
          if let Some(entry) = self.fibers.get_mut(&id) {
            entry.iter = None;
            entry.state = Lifecycle::Unloading;
            entry.failure = Some(Failure::activation(message));
          }
          return Rule::Applied(Action::ActivationFailed { fiber: id });
        }
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.iter = None;
          entry.state = Lifecycle::Active;
        }
        Rule::Applied(Action::Activated { fiber: id })
      }
    }
  }

  fn step_unloading(&mut self, id: FiberId) -> Rule {
    if self.relied(id) {
      return Rule::None;
    }
    let top_task = self
      .fibers
      .get(&id)
      .and_then(|entry| entry.accumulator.last())
      .and_then(|frame| match frame {
        Frame::Task { task } => Some(*task),
        Frame::Inverse { .. } => None,
      });
    if let Some(task) = top_task {
      let finished = self
        .tasks
        .get(&task)
        .map(|record| invoke(|| record.handle.is_finished()).unwrap_or(false))
        .unwrap_or(true);
      if !finished {
        return Rule::Waiting;
      }
      self.tasks.remove(&task);
      if let Some(entry) = self.fibers.get_mut(&id) {
        entry.accumulator.pop();
      }
      return Rule::Applied(Action::UnloadStep { fiber: id });
    }

    let frame = self
      .fibers
      .get_mut(&id)
      .and_then(|entry| entry.accumulator.pop());
    match frame {
      Some(Frame::Inverse { label, inverse }) => {
        let result = {
          let mut ctx = InvCtx { runtime: self };
          invoke(move || inverse(&mut ctx))
        };
        match result {
          Ok(Ok(())) => {}
          Ok(Err(error)) => {
            let message = format!("inverse '{label}' failed: {error}");
            self.diagnose(DiagnosticKind::InverseFailed, Some(id), message.clone());
            if let Some(entry) = self.fibers.get_mut(&id)
              && entry.failure.is_none()
            {
              entry.failure = Some(Failure::inverse_failed(message));
            }
          }
          Err(payload) => {
            let detail = panic_message(&*payload);
            let message = format!("inverse '{label}' panicked: {detail}");
            self.diagnose(DiagnosticKind::PanicCaught, Some(id), message.clone());
            if let Some(entry) = self.fibers.get_mut(&id)
              && entry.failure.is_none()
            {
              entry.failure = Some(Failure::inverse_failed(message));
            }
          }
        }
        Rule::Applied(Action::UnloadStep { fiber: id })
      }
      Some(Frame::Task { .. }) => Rule::Waiting,
      None => {
        // The accumulator is exhausted: L-Unload completes.
        let leftover = self
          .fibers
          .get(&id)
          .map(|entry| entry.table.len())
          .unwrap_or(0);
        if leftover > 0 {
          let message = format!("{leftover} binding(s) remained after the accumulator ran");
          self.diagnose(
            DiagnosticKind::InverseLeftBindings,
            Some(id),
            message.clone(),
          );
          if let Some(entry) = self.fibers.get_mut(&id) {
            entry.table.clear();
            if entry.failure.is_none() {
              entry.failure = Some(Failure::inverse_left_bindings(message));
            }
          }
        }
        let failed = self
          .fibers
          .get(&id)
          .map(|entry| entry.failure.is_some())
          .unwrap_or(false);
        if let Some(entry) = self.fibers.get_mut(&id) {
          entry.state = if failed {
            Lifecycle::Failed
          } else {
            Lifecycle::Inactive
          };
          entry.committed = None;
          entry.iter = None;
        }
        Rule::Applied(if failed {
          Action::UnloadFailed { fiber: id }
        } else {
          Action::Unloaded { fiber: id }
        })
      }
    }
  }

  // ---------------------------------------------------------------------
  // Mediated operations used by Context and InvCtx
  // ---------------------------------------------------------------------

  pub(crate) fn require_typed<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    fiber: FiberId,
    key: &Key<T, M>,
  ) -> Result<ServiceRef<T>, PluginError> {
    let (value, _meta) = self.resolve(fiber, key, false)?;
    Ok(value)
  }

  pub(crate) fn require_typed_meta<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    fiber: FiberId,
    key: &Key<T, M>,
  ) -> Result<(ServiceRef<T>, M), PluginError> {
    let (value, meta) = self.resolve(fiber, key, true)?;
    match meta {
      Some(meta) => Ok((value, meta)),
      None => Err(PluginError::MetadataTypeMismatch(key.id())),
    }
  }

  fn resolve<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &self,
    fiber: FiberId,
    key: &Key<T, M>,
    want_meta: bool,
  ) -> Result<(ServiceRef<T>, Option<M>), PluginError> {
    let entry = self
      .fibers
      .get(&fiber)
      .ok_or(PluginError::Runtime(RuntimeError::UnknownFiber(fiber)))?;
    let pair = RealmKey::new(key.id(), realm_in(&entry.realms, key.id()));
    if !entry.deps.contains(&pair) {
      return Err(PluginError::UndeclaredDependency(key.id()));
    }
    let provider_id = entry
      .committed
      .as_ref()
      .and_then(|view| view.get(&key.id()).copied())
      .ok_or(PluginError::ServiceUnavailable(key.id()))?;
    let provider = self
      .fibers
      .get(&provider_id)
      .ok_or(PluginError::ServiceUnavailable(key.id()))?;
    let binding = provider
      .table
      .get(&pair)
      .ok_or(PluginError::ServiceUnavailable(key.id()))?;
    let value = binding
      .value
      .downcast_ref::<ServiceRef<T>>()
      .ok_or(PluginError::ValueTypeMismatch(key.id()))?
      .clone();
    if !want_meta {
      return Ok((value, None));
    }
    let base = binding
      .meta
      .downcast_ref::<M>()
      .ok_or(PluginError::MetadataTypeMismatch(key.id()))?
      .clone();
    let override_ = entry
      .intercept
      .get(&key.id())
      .and_then(|meta| meta.downcast_ref::<M>())
      .cloned()
      .unwrap_or(M::EMPTY);
    Ok((value, Some(base.merge(override_))))
  }

  pub(crate) fn provide_typed<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    fiber: FiberId,
    key: &Key<T, M>,
    value: Arc<T>,
    meta: M,
  ) -> Result<(), PluginError> {
    let (pair, state) = {
      let entry = self
        .fibers
        .get(&fiber)
        .ok_or(PluginError::Runtime(RuntimeError::UnknownFiber(fiber)))?;
      (
        RealmKey::new(key.id(), realm_in(&entry.realms, key.id())),
        entry.state,
      )
    };
    if state != Lifecycle::Reloading {
      return Err(PluginError::Runtime(RuntimeError::NotActivating(fiber)));
    }
    let entry = self
      .fibers
      .get(&fiber)
      .ok_or(PluginError::Runtime(RuntimeError::UnknownFiber(fiber)))?;
    if !entry.provisions.contains(&pair) {
      return Err(PluginError::UndeclaredProvision(key.id()));
    }
    if entry.table.contains_key(&pair) {
      return Err(PluginError::DuplicateBinding(key.id()));
    }
    let token = Registration::new(self.next_token);
    self.next_token += 1;
    let erased_value: Arc<dyn Any + Send + Sync> = Arc::new(ServiceRef::from_arc(value));
    let erased_meta: Arc<dyn Any + Send + Sync> = Arc::new(meta);
    let binding = Binding {
      id: token,
      provider: fiber,
      value: erased_value,
      meta: erased_meta,
    };
    if let Some(entry) = self.fibers.get_mut(&fiber) {
      entry.table.insert(pair, binding);
    }
    self.push_inverse(
      fiber,
      "provide",
      Box::new(move |ctx| ctx.remove_binding(fiber, pair, token)),
    );
    Ok(())
  }

  pub(crate) fn push_inverse(&mut self, fiber: FiberId, label: &'static str, inverse: Inverse) {
    if let Some(entry) = self.fibers.get_mut(&fiber) {
      entry.accumulator.push(Frame::Inverse { label, inverse });
    }
  }

  pub(crate) fn insert_child(
    &mut self,
    parent: FiberId,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, PluginError> {
    self
      .insert(Some(parent), plugin, options)
      .map_err(PluginError::from)
  }

  pub(crate) fn subscribe<T: Send + Sync + 'static>(
    &mut self,
    fiber: FiberId,
    event: &EventKey<T>,
    handler: impl Fn(&T) + Send + Sync + 'static,
  ) -> Registration {
    let id = Registration::new(self.next_token);
    self.next_token += 1;
    let erased: Handler = Arc::new(move |any: &dyn Any| {
      if let Some(value) = any.downcast_ref::<T>() {
        handler(value);
      }
    });
    self
      .subscribers
      .entry(event.id())
      .or_default()
      .push(Subscriber {
        id,
        owner: fiber,
        handler: erased,
      });
    id
  }

  pub(crate) fn emit<T: Send + Sync + 'static>(&mut self, event: &EventKey<T>, value: &T) {
    let handlers: Vec<(FiberId, Handler)> = self
      .subscribers
      .get(&event.id())
      .map(|list| {
        list
          .iter()
          .map(|subscriber| (subscriber.owner, Arc::clone(&subscriber.handler)))
          .collect()
      })
      .unwrap_or_default();
    for (owner, handler) in handlers {
      let any: &dyn Any = value;
      if invoke(|| handler(any)).is_err() {
        self.diagnose(
          DiagnosticKind::PanicCaught,
          Some(owner),
          format!("event subscriber for {} panicked", event.id().name()),
        );
      }
    }
  }

  pub(crate) fn spawn_task(
    &mut self,
    fiber: FiberId,
    name: &'static str,
    task: Box<dyn FnOnce() + Send + 'static>,
  ) -> Result<Registration, PluginError> {
    let executor = self
      .executor
      .clone()
      .ok_or(PluginError::Runtime(RuntimeError::NoExecutor))?;
    let token = Registration::new(self.next_token);
    let handle = invoke(move || executor.spawn(name, task))
      .map_err(|payload| PluginError::Panicked(panic_message(&*payload)))?;
    self.next_token += 1;
    self.tasks.insert(
      token,
      TaskRecord {
        handle,
        owner: fiber,
        cancel_requested: false,
      },
    );
    if let Some(entry) = self.fibers.get_mut(&fiber) {
      entry.accumulator.push(Frame::Task { task: token });
    }
    Ok(token)
  }

  /// The realm a key resolves to for a fiber.
  pub fn realm_of(&self, fiber: FiberId, key: KeyId) -> Realm {
    self
      .fibers
      .get(&fiber)
      .map(|entry| realm_in(&entry.realms, key))
      .unwrap_or(Realm::DIAGONAL)
  }

  pub(crate) fn mount_options(&self, fiber: FiberId) -> MountOptions {
    self
      .fibers
      .get(&fiber)
      .map(|entry| MountOptions {
        realms: entry.realms.clone(),
        intercept: entry.intercept.clone(),
      })
      .unwrap_or_default()
  }

  pub(crate) fn diagnose(
    &mut self,
    kind: DiagnosticKind,
    fiber: Option<FiberId>,
    message: impl Into<String>,
  ) {
    self.diagnostics.push(Diagnostic {
      kind,
      fiber,
      message: message.into(),
    });
  }

  pub(crate) fn remove_binding_for_inverse(
    &mut self,
    fiber: FiberId,
    pair: RealmKey,
    binding_id: Registration,
  ) -> Result<(), EffectError> {
    let Some(entry) = self.fibers.get_mut(&fiber) else {
      return Err(EffectError::Invariant(format!("unknown fiber {fiber}")));
    };
    match entry.table.get(&pair) {
      None => Ok(()),
      Some(binding) if binding.id == binding_id => {
        entry.table.remove(&pair);
        Ok(())
      }
      Some(binding) => Err(EffectError::Invariant(format!(
        "binding mismatch for {}: expected {}, found {}",
        pair.key.name(),
        binding_id.id(),
        binding.id.id()
      ))),
    }
  }

  pub(crate) fn retire_fiber_for_inverse(&mut self, fiber: FiberId) {
    let _ = self.retire(Fiber::from_id(fiber));
  }

  pub(crate) fn unsubscribe(&mut self, id: Registration) {
    for list in self.subscribers.values_mut() {
      list.retain(|subscriber| subscriber.id != id);
    }
    self.subscribers.retain(|_, list| !list.is_empty());
  }

  pub(crate) fn cancel_task(&mut self, task: Registration) {
    let handle = match self.tasks.get_mut(&task) {
      Some(record) if !record.cancel_requested => {
        record.cancel_requested = true;
        Some(&record.handle)
      }
      _ => None,
    };
    if let Some(handle) = handle {
      let _ = invoke(|| handle.cancel());
    }
  }

  fn record(&mut self, action: Action) {
    self.trace.push(action);
  }

  fn record_step(&mut self, action: Action) -> StepOutcome {
    self.trace.push(action);
    StepOutcome {
      action: Some(action),
      pending_tasks: self.draining_tasks(),
    }
  }
}

/// Resolve a key against a realm map; keys outside the map use the diagonal.
fn realm_in(realms: &RealmMap, key: KeyId) -> Realm {
  realms.get(&key).copied().unwrap_or(Realm::DIAGONAL)
}

// -------------------------------------------------------------------------
// Re-entrancy guard
// -------------------------------------------------------------------------

thread_local! {
  static IN_PLUGIN: Cell<bool> = const { Cell::new(false) };
}

struct PluginScope {
  previous: bool,
}

impl PluginScope {
  fn enter() -> Self {
    let previous = IN_PLUGIN.with(|flag| flag.replace(true));
    Self { previous }
  }
}

impl Drop for PluginScope {
  fn drop(&mut self) {
    IN_PLUGIN.with(|flag| flag.set(self.previous));
  }
}

fn in_plugin() -> bool {
  IN_PLUGIN.with(|flag| flag.get())
}

/// Run a plugin callback with the re-entrancy marker set, catching unwinds.
fn invoke<R>(callback: impl FnOnce() -> R) -> Result<R, Box<dyn Any + Send>> {
  let _scope = PluginScope::enter();
  catch_unwind(AssertUnwindSafe(callback))
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
  if let Some(message) = payload.downcast_ref::<&'static str>() {
    (*message).to_owned()
  } else if let Some(message) = payload.downcast_ref::<String>() {
    message.clone()
  } else {
    "non-string panic payload".to_owned()
  }
}

// -------------------------------------------------------------------------
// Cross-thread handle
// -------------------------------------------------------------------------

enum Command {
  Mount {
    plugin: PluginRef,
    parent: Option<Fiber>,
    options: MountOptions,
    reply: mpsc::SyncSender<Result<Fiber, RuntimeError>>,
  },
  Retire {
    fiber: Fiber,
    reply: mpsc::SyncSender<Result<(), RuntimeError>>,
  },
  Snapshot {
    reply: mpsc::SyncSender<Snapshot>,
  },
  Flush {
    step_limit: usize,
    reply: mpsc::SyncSender<FlushReport>,
  },
  Shutdown {
    step_limit: usize,
    reply: mpsc::SyncSender<ShutdownReport>,
  },
}

/// A cloneable command handle to a running driver.
///
/// The handle is the only cross-thread API. Every command is delivered to the
/// driver thread, which applies it and replies; the driver drains the lifecycle
/// to quiescence between commands, so a snapshot observes a settled state.
/// Calls made from inside a plugin callback on the driver thread return
/// [RuntimeError::Reentrant].
#[derive(Clone)]
pub struct RuntimeHandle {
  sender: mpsc::Sender<Command>,
  running: Arc<AtomicBool>,
}

impl RuntimeHandle {
  /// Mount a root fiber with default mount options.
  pub fn mount(&self, plugin: PluginRef) -> Result<Fiber, RuntimeError> {
    self.mount_with(plugin, MountOptions::new())
  }

  /// Mount a root fiber with derived mount options.
  pub fn mount_with(
    &self,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, RuntimeError> {
    self.call(|reply| Command::Mount {
      plugin,
      parent: None,
      options,
      reply,
    })?
  }

  /// Mount a child fiber, inheriting the parent's realm and metadata maps.
  pub fn mount_child(&self, parent: Fiber, plugin: PluginRef) -> Result<Fiber, RuntimeError> {
    self.mount_child_with(parent, plugin, MountOptions::new())
  }

  /// Mount a child fiber with mount options derived over the parent's.
  pub fn mount_child_with(
    &self,
    parent: Fiber,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, RuntimeError> {
    self.call(|reply| Command::Mount {
      plugin,
      parent: Some(parent),
      options,
      reply,
    })?
  }

  /// Retire a fiber.
  pub fn retire(&self, fiber: Fiber) -> Result<(), RuntimeError> {
    self.call(|reply| Command::Retire { fiber, reply })?
  }

  /// Take a snapshot.
  pub fn snapshot(&self) -> Result<Snapshot, RuntimeError> {
    self.call(|reply| Command::Snapshot { reply })
  }

  /// Drain toward quiescence and report what happened.
  pub fn flush(&self, step_limit: usize) -> Result<FlushReport, RuntimeError> {
    self.call(|reply| Command::Flush { step_limit, reply })
  }

  /// Retire every fiber and drain. The driver stops when the report is
  /// quiescent; if a background task is still draining, the driver stays
  /// running and the call can be retried once the task finishes.
  pub fn shutdown(&self, step_limit: usize) -> Result<ShutdownReport, RuntimeError> {
    self.call(|reply| Command::Shutdown { step_limit, reply })
  }

  /// Whether the driver thread is still running.
  pub fn is_running(&self) -> bool {
    self.running.load(Ordering::SeqCst)
  }

  fn call<R>(&self, build: impl FnOnce(mpsc::SyncSender<R>) -> Command) -> Result<R, RuntimeError> {
    if in_plugin() {
      return Err(RuntimeError::Reentrant);
    }
    let (reply_sender, reply_receiver) = mpsc::sync_channel(1);
    self
      .sender
      .send(build(reply_sender))
      .map_err(|_| RuntimeError::ChannelClosed)?;
    reply_receiver
      .recv()
      .map_err(|_| RuntimeError::ChannelClosed)
  }
}

impl fmt::Debug for RuntimeHandle {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RuntimeHandle")
      .field("running", &self.is_running())
      .finish()
  }
}

fn driver_loop(mut runtime: Runtime, receiver: mpsc::Receiver<Command>, running: Arc<AtomicBool>) {
  loop {
    let command = match receiver.recv() {
      Ok(command) => command,
      Err(_) => {
        running.store(false, Ordering::SeqCst);
        return;
      }
    };
    let mut exit = false;
    match command {
      Command::Mount {
        plugin,
        parent,
        options,
        reply,
      } => {
        let result = match parent {
          Some(parent) => runtime.mount_child_with(parent, plugin, options),
          None => runtime.mount_with(plugin, options),
        };
        let _ = reply.send(result);
      }
      Command::Retire { fiber, reply } => {
        let _ = reply.send(runtime.retire(fiber));
      }
      Command::Snapshot { reply } => {
        let _ = reply.send(runtime.snapshot());
      }
      Command::Flush { step_limit, reply } => {
        let report = runtime.flush(step_limit);
        let _ = reply.send(report);
      }
      Command::Shutdown { step_limit, reply } => {
        let report = runtime.shutdown(step_limit);
        if report.quiescent {
          running.store(false, Ordering::SeqCst);
          exit = true;
        }
        let _ = reply.send(report);
      }
    }
    if exit {
      return;
    }
    if let Err(error) = runtime.run_until_quiescent(DRIVER_STEP_LIMIT) {
      match error {
        RunError::WaitingOnTasks => {}
        other => runtime.diagnose(
          DiagnosticKind::Other,
          None,
          format!("driver could not reach quiescence: {other}"),
        ),
      }
    }
  }
}
