//! Executable reference model of the paper's calculus and differential tests.
//!
//! The model is an independent, deliberately small implementation of the rules
//! in ADR-0007 / the formal digest: one shared realm, a finite catalog of
//! scripted components, and a deterministic rule order (fiber identity order).
//! It shares no code with the runtime; the differential tests drive both with
//! the same operation sequence and compare traces and snapshots step by step.
//!
//! Scope of the model: root insertions only (no instantiation), no events, no
//! tasks, no realms, no interception. Those are covered by the conformance
//! tests; the model exists to check the lifecycle core.

#![expect(
  clippy::expect_used,
  reason = "differential tests assert on model/runtime agreement; a panic is the failure report"
)]

mod support;

use std::collections::BTreeMap;

use around_runtime::{Action, Lifecycle, Runtime, RuntimeError};
use support::{Comp, Log, Rng, Scripted};

const KEYS: [around_runtime::KeyId; 3] = [
  support::THING.id(),
  support::OTHER.id(),
  support::TERTIARY.id(),
];

fn key_index(key: around_runtime::KeyId) -> u8 {
  KEYS
    .iter()
    .position(|candidate| *candidate == key)
    .expect("known key") as u8
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelState {
  Inactive,
  Reloading,
  Active,
  Unloading,
  Failed,
}

impl ModelState {
  fn is_installed(&self) -> bool {
    !matches!(self, Self::Inactive)
  }

  fn is_removable(&self) -> bool {
    matches!(self, Self::Inactive | Self::Failed)
  }

  fn to_runtime(&self) -> Lifecycle {
    match self {
      Self::Inactive => Lifecycle::Inactive,
      Self::Reloading => Lifecycle::Reloading,
      Self::Active => Lifecycle::Active,
      Self::Unloading => Lifecycle::Unloading,
      Self::Failed => Lifecycle::Failed,
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Acc {
  Provide(u8),
  Effect,
}

#[derive(Clone, Debug)]
struct ModelFiber {
  id: u64,
  parent: Option<u64>,
  comp: Comp,
  retired: bool,
  state: ModelState,
  committed: Option<BTreeMap<u8, u64>>,
  table: BTreeMap<u8, ()>,
  pos: usize,
  acc: Vec<Acc>,
  failure: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelAction {
  Inserted(u64, Option<u64>),
  Retired(u64),
  Begin(u64),
  Iterated(u64),
  Activated(u64),
  ActivationFailed(u64),
  Diverted(u64),
  Left(u64),
  Unloaded(u64),
  UnloadStep(u64),
  UnloadFailed(u64),
  Removed(u64),
}

impl ModelAction {
  fn canonical(&self) -> String {
    format!("{self:?}")
  }
}

fn runtime_action(action: Action) -> String {
  match action {
    Action::Inserted { fiber, parent } => {
      format!(
        "Inserted({}, {:?})",
        fiber.get(),
        parent.map(|parent| parent.get())
      )
    }
    Action::Retired { fiber } => format!("Retired({})", fiber.get()),
    Action::Begin { fiber } => format!("Begin({})", fiber.get()),
    Action::Iterated { fiber } => format!("Iterated({})", fiber.get()),
    Action::Activated { fiber } => format!("Activated({})", fiber.get()),
    Action::ActivationFailed { fiber } => format!("ActivationFailed({})", fiber.get()),
    Action::Diverted { fiber } => format!("Diverted({})", fiber.get()),
    Action::Left { fiber } => format!("Left({})", fiber.get()),
    Action::Unloaded { fiber } => format!("Unloaded({})", fiber.get()),
    Action::UnloadStep { fiber } => format!("UnloadStep({})", fiber.get()),
    Action::UnloadWaiting { fiber } => format!("UnloadWaiting({})", fiber.get()),
    Action::UnloadFailed { fiber } => format!("UnloadFailed({})", fiber.get()),
    Action::Removed { fiber } => format!("Removed({})", fiber.get()),
  }
}

struct Model {
  fibers: BTreeMap<u64, ModelFiber>,
  reservations: BTreeMap<u8, u64>,
  trace: Vec<ModelAction>,
  next_id: u64,
}

impl Model {
  fn new() -> Self {
    Self {
      fibers: BTreeMap::new(),
      reservations: BTreeMap::new(),
      trace: Vec::new(),
      next_id: 0,
    }
  }

  fn insert(&mut self, comp: Comp) -> Result<u64, ()> {
    for key in comp.provide() {
      if self.reservations.contains_key(key) {
        return Err(());
      }
    }
    let id = self.next_id;
    self.next_id += 1;
    for key in comp.provide() {
      self.reservations.insert(*key, id);
    }
    self.fibers.insert(
      id,
      ModelFiber {
        id,
        parent: None,
        comp,
        retired: false,
        state: ModelState::Inactive,
        committed: None,
        table: BTreeMap::new(),
        pos: 0,
        acc: Vec::new(),
        failure: None,
      },
    );
    self.trace.push(ModelAction::Inserted(id, None));
    Ok(id)
  }

  fn retire(&mut self, id: u64) -> Result<(), ()> {
    let Some(fiber) = self.fibers.get_mut(&id) else {
      return Err(());
    };
    if !fiber.retired {
      fiber.retired = true;
      self.trace.push(ModelAction::Retired(id));
    }
    Ok(())
  }

  fn target(&self, id: u64) -> Option<BTreeMap<u8, u64>> {
    let fiber = self.fibers.get(&id)?;
    if fiber.retired {
      return None;
    }
    let mut view = BTreeMap::new();
    for key in fiber.comp.inject() {
      let provider = *self.reservations.get(key)?;
      let entry = self.fibers.get(&provider)?;
      if entry.state != ModelState::Active || !entry.table.contains_key(key) {
        return None;
      }
      view.insert(*key, provider);
    }
    Some(view)
  }

  fn relied(&self, id: u64) -> bool {
    self.fibers.values().any(|other| {
      other.id != id
        && other.state.is_installed()
        && other
          .committed
          .as_ref()
          .is_some_and(|view| view.values().any(|provider| *provider == id))
    })
  }

  fn can_remove(&self, id: u64) -> bool {
    let Some(fiber) = self.fibers.get(&id) else {
      return false;
    };
    fiber.retired
      && fiber.state.is_removable()
      && fiber.table.is_empty()
      && fiber.acc.is_empty()
      && !self.fibers.values().any(|other| other.parent == Some(id))
  }

  fn step(&mut self) -> Option<ModelAction> {
    let ids: Vec<u64> = self.fibers.keys().copied().collect();
    for id in &ids {
      if let Some(action) = self.try_lifecycle(*id) {
        self.trace.push(action.clone());
        return Some(action);
      }
    }
    for id in &ids {
      if self.can_remove(*id) {
        if let Some(fiber) = self.fibers.remove(id) {
          for key in fiber.comp.provide() {
            self.reservations.remove(key);
          }
        }
        let action = ModelAction::Removed(*id);
        self.trace.push(action.clone());
        return Some(action);
      }
    }
    None
  }

  fn try_lifecycle(&mut self, id: u64) -> Option<ModelAction> {
    let state = self.fibers.get(&id)?.state.clone();
    match state {
      ModelState::Failed => None,
      ModelState::Inactive => {
        let fiber = self.fibers.get(&id)?;
        if fiber.retired || fiber.failure.is_some() {
          return None;
        }
        let target = self.target(id)?;
        let fiber = self.fibers.get_mut(&id)?;
        fiber.state = ModelState::Reloading;
        fiber.committed = Some(target);
        fiber.pos = 0;
        fiber.acc.clear();
        Some(ModelAction::Begin(id))
      }
      ModelState::Reloading => {
        let committed = self.fibers.get(&id)?.committed.clone()?;
        if self.target(id).as_ref() != Some(&committed) {
          let fiber = self.fibers.get_mut(&id)?;
          fiber.state = ModelState::Unloading;
          Some(ModelAction::Diverted(id))
        } else {
          let script = self.fibers.get(&id)?.comp.script();
          let pos = self.fibers.get(&id)?.pos;
          let iteration = script.get(pos).cloned().unwrap_or(support::Iteration {
            provide: Vec::new(),
            raise: false,
          });
          for key in &iteration.provide {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.table.insert(*key, ());
            fiber.acc.push(Acc::Provide(*key));
          }
          {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.acc.push(Acc::Effect);
          }
          if iteration.raise {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.state = ModelState::Unloading;
            fiber.failure = Some("raise".to_owned());
            return Some(ModelAction::ActivationFailed(id));
          }
          if pos + 1 < script.len() {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.pos = pos + 1;
            return Some(ModelAction::Iterated(id));
          }
          if self.target(id).as_ref() != Some(&committed) {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.state = ModelState::Unloading;
            return Some(ModelAction::Diverted(id));
          }
          let fiber = self.fibers.get(&id)?;
          if fiber
            .comp
            .provide()
            .iter()
            .any(|key| !fiber.table.contains_key(key))
          {
            let fiber = self.fibers.get_mut(&id)?;
            fiber.state = ModelState::Unloading;
            fiber.failure = Some("missing provision".to_owned());
            return Some(ModelAction::ActivationFailed(id));
          }
          let fiber = self.fibers.get_mut(&id)?;
          fiber.state = ModelState::Active;
          Some(ModelAction::Activated(id))
        }
      }
      ModelState::Active => {
        let fiber = self.fibers.get(&id)?;
        let committed = fiber.committed.clone();
        if committed.is_some() && self.target(id) != committed {
          let fiber = self.fibers.get_mut(&id)?;
          fiber.state = ModelState::Unloading;
          Some(ModelAction::Left(id))
        } else {
          None
        }
      }
      ModelState::Unloading => {
        if self.relied(id) {
          return None;
        }
        let frame = self.fibers.get_mut(&id)?.acc.pop();
        match frame {
          Some(Acc::Provide(key)) => {
            self.fibers.get_mut(&id)?.table.remove(&key);
            Some(ModelAction::UnloadStep(id))
          }
          Some(Acc::Effect) => Some(ModelAction::UnloadStep(id)),
          None => {
            let fiber = self.fibers.get_mut(&id)?;
            let failed = fiber.failure.is_some();
            if !fiber.table.is_empty() {
              fiber.table.clear();
              if fiber.failure.is_none() {
                fiber.failure = Some("inverse left bindings".to_owned());
              }
            }
            let failed = failed || fiber.failure.is_some();
            fiber.state = if failed {
              ModelState::Failed
            } else {
              ModelState::Inactive
            };
            fiber.committed = None;
            Some(if failed {
              ModelAction::UnloadFailed(id)
            } else {
              ModelAction::Unloaded(id)
            })
          }
        }
      }
    }
  }

  fn quiescent(&self) -> bool {
    if self.fibers.keys().any(|id| self.can_remove(*id)) {
      return false;
    }
    for (id, fiber) in &self.fibers {
      match fiber.state {
        ModelState::Failed => {}
        ModelState::Inactive => {
          if self.target(*id).is_some() {
            return false;
          }
        }
        ModelState::Active => {
          if self.target(*id).as_ref() != fiber.committed.as_ref() {
            return false;
          }
        }
        ModelState::Reloading | ModelState::Unloading => return false,
      }
    }
    true
  }
}

// -------------------------------------------------------------------------
// Comparison helpers
// -------------------------------------------------------------------------

fn compare(runtime: &Runtime, model: &Model, context: &str) {
  let runtime_trace: Vec<String> = runtime
    .trace()
    .iter()
    .copied()
    .map(runtime_action)
    .collect();
  let model_trace: Vec<String> = model.trace.iter().map(ModelAction::canonical).collect();
  assert_eq!(runtime_trace, model_trace, "trace mismatch after {context}");
  let snapshot = runtime.snapshot();
  assert_eq!(
    snapshot.quiescent,
    model.quiescent(),
    "quiescence mismatch after {context}"
  );
  assert_eq!(
    snapshot.fibers.len(),
    model.fibers.len(),
    "fiber count mismatch after {context}"
  );
  for fiber in &snapshot.fibers {
    let id = fiber.id.get();
    let model_fiber = model
      .fibers
      .get(&id)
      .unwrap_or_else(|| panic!("runtime fiber {id} missing from model after {context}"));
    assert_eq!(
      fiber.state,
      model_fiber.state.to_runtime(),
      "state mismatch for fiber {id} after {context}"
    );
    assert_eq!(
      fiber.retired, model_fiber.retired,
      "retired mismatch for fiber {id} after {context}"
    );
    let runtime_committed: Option<BTreeMap<u8, u64>> = fiber.committed.as_ref().map(|view| {
      view
        .iter()
        .map(|(key, provider)| (key_index(*key), provider.get()))
        .collect()
    });
    assert_eq!(
      runtime_committed, model_fiber.committed,
      "committed view mismatch for fiber {id} after {context}"
    );
    let runtime_target: Option<BTreeMap<u8, u64>> = fiber.target.as_ref().map(|view| {
      view
        .iter()
        .map(|(key, provider)| (key_index(*key), provider.get()))
        .collect()
    });
    assert_eq!(
      runtime_target,
      model.target(id),
      "target view mismatch for fiber {id} after {context}"
    );
    let runtime_bindings: Vec<u8> = fiber
      .bindings
      .iter()
      .map(|pair| key_index(pair.key))
      .collect();
    let model_bindings: Vec<u8> = model_fiber.table.keys().copied().collect();
    assert_eq!(
      runtime_bindings, model_bindings,
      "binding table mismatch for fiber {id} after {context}"
    );
    assert_eq!(
      fiber.failure.is_some(),
      model_fiber.failure.is_some(),
      "failure presence mismatch for fiber {id} after {context}"
    );
  }
  let mut runtime_providers: Vec<(u8, u64)> = snapshot
    .providers
    .iter()
    .map(|provider| (key_index(provider.key), provider.provider.get()))
    .collect();
  runtime_providers.sort_unstable();
  let mut model_providers: Vec<(u8, u64)> = model
    .fibers
    .values()
    .filter(|fiber| fiber.state == ModelState::Active)
    .flat_map(|fiber| {
      fiber
        .table
        .keys()
        .map(|key| (*key, fiber.id))
        .collect::<Vec<_>>()
    })
    .collect();
  model_providers.sort_unstable();
  assert_eq!(
    runtime_providers, model_providers,
    "providers mismatch after {context}"
  );
}

fn drive_one(runtime: &mut Runtime, model: &mut Model, seed: u64) {
  let log = Log::new();
  let mut rng = Rng::new(seed);
  let mut handles: BTreeMap<u64, around_runtime::Fiber> = BTreeMap::new();
  for step in 0..240 {
    let choice = rng.below(10);
    let context = format!("seed {seed} step {step}");
    if choice < 4 {
      let comp = Comp::ALL[(rng.below(Comp::ALL.len() as u64)) as usize];
      let runtime_result = runtime.mount(Scripted::new(comp, log.clone()));
      let model_result = model.insert(comp);
      match (runtime_result, model_result) {
        (Ok(fiber), Ok(id)) => {
          assert_eq!(fiber.id().get(), id, "id mismatch after {context}");
          handles.insert(id, fiber);
        }
        (Err(RuntimeError::DuplicateProvision { .. }), Err(())) => {}
        (runtime_result, model_result) => {
          panic!("insert mismatch after {context}: {runtime_result:?} vs {model_result:?}");
        }
      }
    } else if choice < 6 {
      let ids: Vec<u64> = model.fibers.keys().copied().collect();
      if !ids.is_empty() {
        let id = ids[(rng.below(ids.len() as u64)) as usize];
        if let Some(handle) = handles.get(&id) {
          runtime.retire(*handle).expect("runtime retire");
        }
        model.retire(id).expect("model retire");
      }
    } else {
      let outcome = runtime.step();
      let action = model.step();
      let runtime_action = outcome.action.map(runtime_action);
      assert_eq!(
        runtime_action,
        action.as_ref().map(ModelAction::canonical),
        "step mismatch after {context}"
      );
    }
    compare(runtime, model, &context);
  }
  // Drain both to quiescence and compare the final state.
  let runtime_result = runtime.run_until_quiescent(10_000);
  let mut model_steps = 0;
  while model.step().is_some() {
    model_steps += 1;
    assert!(
      model_steps < 10_000,
      "model did not quiesce for seed {seed}"
    );
  }
  assert!(
    runtime_result.is_ok(),
    "runtime did not quiesce for seed {seed}: {runtime_result:?}"
  );
  compare(runtime, model, &format!("final drain for seed {seed}"));
  assert!(runtime.is_quiescent());
  assert!(model.quiescent());
}

#[test]
fn differential_runtime_matches_reference_model() {
  for seed in 0..64 {
    let mut runtime = Runtime::new(None);
    let mut model = Model::new();
    drive_one(&mut runtime, &mut model, seed);
  }
}

#[test]
fn reference_model_reaches_quiescence_on_every_scripted_component() {
  for comp in Comp::ALL {
    let log = Log::new();
    let mut runtime = Runtime::new(None);
    let mut model = Model::new();
    runtime
      .mount(Scripted::new(comp, log.clone()))
      .expect("mount scripted component");
    model.insert(comp).expect("model insert");
    let result = runtime.run_until_quiescent(1_000);
    while model.step().is_some() {}
    assert!(result.is_ok(), "{comp:?} did not quiesce: {result:?}");
    assert!(model.quiescent(), "{comp:?} model did not quiesce");
    compare(&runtime, &model, &format!("single component {comp:?}"));
  }
}

#[test]
fn failed_component_matches_model() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let mut model = Model::new();
  runtime
    .mount(Scripted::new(Comp::FailProvider, log.clone()))
    .expect("mount");
  model.insert(Comp::FailProvider).expect("insert");
  runtime.run_until_quiescent(1_000).expect("quiesce");
  while model.step().is_some() {}
  compare(&runtime, &model, "failed component");
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.fibers[0].state, Lifecycle::Failed);
  assert!(snapshot.providers.is_empty());
}
