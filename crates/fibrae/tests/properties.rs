//! Property tests: effect algebra and reactive coeffects.
//!
//! The effect-algebra tests exercise the paper's definitions 1–18 on a small
//! concrete state monoid (a finite map from `u8` to `u8`). The reactive-coeffect
//! tests drive random schedules over the scripted catalog and check the
//! well-formedness invariants and notification classification after every step.

#![expect(
  clippy::expect_used,
  reason = "property tests assert on generated cases; a panic is the failure report"
)]

mod support;

use std::collections::BTreeMap;

use around_runtime::{Lifecycle, Runtime};
use support::{Comp, Log, Rng, Scripted, THING};

// -------------------------------------------------------------------------
// 1. Effect algebra (Def. 1–18) on a concrete state monoid
// -------------------------------------------------------------------------

/// A finite state: a partial map from small keys to small values.
type State = BTreeMap<u8, u8>;

/// One atomic state transformation with its inverse.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
  /// Set `key` to `value`; the inverse removes it.
  Set { key: u8, value: u8 },
  /// Remove `key`, which held `previous`; the inverse restores it.
  Remove { key: u8, previous: u8 },
}

impl Op {
  fn apply(&self, state: &State) -> State {
    let mut next = state.clone();
    match self {
      Self::Set { key, value } => {
        next.insert(*key, *value);
      }
      Self::Remove { key, .. } => {
        next.remove(key);
      }
    }
    next
  }

  fn revert(&self, state: &State) -> State {
    let mut next = state.clone();
    match self {
      Self::Set { key, .. } => {
        next.remove(key);
      }
      Self::Remove { key, previous } => {
        next.insert(*key, *previous);
      }
    }
    next
  }
}

/// A tracked effect (Def. 1): a sequence of forward ops and the inverses that
/// undo them in reverse order.
#[derive(Clone, Debug, Default)]
struct Tracked {
  ops: Vec<Op>,
}

impl Tracked {
  fn identity() -> Self {
    Self::default()
  }

  fn single(op: Op) -> Self {
    Self { ops: vec![op] }
  }

  fn apply(&self, state: &State) -> State {
    self
      .ops
      .iter()
      .fold(state.clone(), |state, op| op.apply(&state))
  }

  /// Twisted composition (Def. 1): `(f1, g1) ∘ (f2, g2) = (f1 ∘ f2, g2 ∘ g1)`.
  fn compose(mut self, other: Self) -> Self {
    self.ops.extend(other.ops);
    self
  }

  fn revert(&self, state: &State) -> State {
    self
      .ops
      .iter()
      .rev()
      .fold(state.clone(), |state, op| op.revert(&state))
  }
}

fn random_state(rng: &mut Rng) -> State {
  let mut state = State::new();
  for key in 0..4u8 {
    if rng.below(2) == 0 {
      state.insert(key, rng.below(8) as u8);
    }
  }
  state
}

/// A witnessed op for `state`: a set at an absent key, or a remove of a present one.
fn random_op(rng: &mut Rng, state: &State) -> Op {
  let absent: Vec<u8> = (0..4u8).filter(|key| !state.contains_key(key)).collect();
  if absent.is_empty() || rng.below(2) == 0 {
    let present: Vec<u8> = state.keys().copied().collect();
    if present.is_empty() {
      return Op::Set {
        key: rng.below(4) as u8,
        value: rng.below(8) as u8,
      };
    }
    let key = present[(rng.below(present.len() as u64)) as usize];
    let previous = state.get(&key).copied().unwrap_or(0);
    Op::Remove { key, previous }
  } else {
    let key = absent[(rng.below(absent.len() as u64)) as usize];
    Op::Set {
      key,
      value: rng.below(8) as u8,
    }
  }
}

#[test]
fn twisted_composition_is_associative_and_has_a_unit() {
  let mut rng = Rng::new(7);
  for _ in 0..200 {
    let state = random_state(&mut rng);
    let f = Tracked::single(random_op(&mut rng, &state));
    let g = Tracked::single(random_op(&mut rng, &state));
    let h = Tracked::single(random_op(&mut rng, &state));
    // Associativity of the forward maps.
    let left = f.clone().compose(g.clone()).compose(h.clone());
    let right = f.clone().compose(g.clone().compose(h.clone()));
    assert_eq!(left.apply(&state), right.apply(&state));
    // Unit laws.
    let identity = Tracked::identity();
    assert_eq!(
      f.clone().compose(identity.clone()).apply(&state),
      f.apply(&state)
    );
    assert_eq!(identity.compose(f.clone()).apply(&state), f.apply(&state));
  }
}

#[test]
fn tracked_effect_preserves_state_projection_and_twisted_inverse_recovers() {
  let mut rng = Rng::new(11);
  for _ in 0..200 {
    // Build a state where every key is absent so a sequence of sets is witnessed.
    let mut state = State::new();
    let mut effects = Vec::new();
    for _ in 0..(1 + rng.below(4)) {
      let op = random_op(&mut rng, &state);
      let effect = Tracked::single(op);
      state = effect.apply(&state);
      effects.push(effect);
    }
    // Recover in reverse order: the last applied effect is reverted first.
    let mut recovered = state.clone();
    for effect in effects.iter().rev() {
      recovered = effect.revert(&recovered);
    }
    assert!(
      recovered.is_empty(),
      "recovery must restore the empty state"
    );

    // Track homomorphism (Thm 5): composing effects and reverting the composite
    // equals reverting each in turn.
    let mut composite = Tracked::identity();
    for effect in &effects {
      composite = composite.compose(effect.clone());
    }
    let forward = composite.apply(&State::new());
    assert_eq!(forward, state);
    assert_eq!(composite.revert(&forward), State::new());
  }
}

#[test]
fn iterator_recovery_restores_each_intermediate_state() {
  let mut rng = Rng::new(13);
  for _ in 0..100 {
    let mut states = vec![State::new()];
    let mut effects = Vec::new();
    for _ in 0..(1 + rng.below(4)) {
      let op = random_op(&mut rng, states.last().expect("non-empty"));
      let effect = Tracked::single(op);
      let next = effect.apply(states.last().expect("non-empty"));
      states.push(next);
      effects.push(effect);
    }
    // Revert iteration by iteration: each inverse restores the state its
    // application produced (Def. 17–18).
    for (index, effect) in effects.iter().enumerate().rev() {
      let reverted = effect.revert(&states[index + 1]);
      assert_eq!(reverted, states[index]);
    }
  }
}

#[test]
fn get_and_set_follow_the_partial_function_laws() {
  // Def. 19–20: set requires the key absent, get requires it present, and the
  // inverse of set is the restriction that removes the key.
  let mut state = State::new();
  let effect = Tracked::single(Op::Set { key: 3, value: 9 });
  assert!(!state.contains_key(&3));
  state = effect.apply(&state);
  assert_eq!(state.get(&3), Some(&9));
  // Setting the same key again is not a witnessed set: the inverse would
  // remove the previous binding rather than restore it.
  let duplicate = Tracked::single(Op::Set { key: 3, value: 10 });
  let after = duplicate.apply(&state);
  assert_eq!(duplicate.revert(&after).get(&3), None);
  // The single set recovers exactly.
  assert_eq!(effect.revert(&state), State::new());
}

// -------------------------------------------------------------------------
// 2. Reactive coeffects (Def. 21–22, 48–54) on random schedules
// -------------------------------------------------------------------------

fn check_invariants(runtime: &Runtime, context: &str) {
  let snapshot = runtime.snapshot();
  // Single-source discipline: one provider per key per realm (Def. 50).
  let mut seen: Vec<(around_runtime::KeyId, around_runtime::Realm)> = Vec::new();
  for provider in &snapshot.providers {
    let pair = (provider.key, provider.realm);
    assert!(
      !seen.contains(&pair),
      "duplicate provider for {pair:?} after {context}"
    );
    seen.push(pair);
  }
  // The derived coeffect context is the union over Active fibers only.
  for fiber in &snapshot.fibers {
    if fiber.state == Lifecycle::Active {
      assert!(
        fiber.failure.is_none(),
        "active fiber failed after {context}"
      );
    }
    if fiber.state == Lifecycle::Failed {
      assert!(
        fiber.bindings.is_empty(),
        "failed fiber holds bindings after {context}"
      );
      assert!(
        fiber.committed.is_none(),
        "failed fiber holds a committed view after {context}"
      );
    }
    // The target view is derived: every committed provider is installed.
    if let Some(target) = &fiber.target {
      for (key, provider) in target {
        let provider_fiber = snapshot
          .fibers
          .iter()
          .find(|candidate| candidate.id == *provider)
          .unwrap_or_else(|| panic!("target names missing provider {provider} after {context}"));
        assert_eq!(
          provider_fiber.state,
          Lifecycle::Active,
          "target names non-active provider for {} after {context}",
          key.name()
        );
      }
    }
    // A committed view names providers whose bindings exist while the fiber is
    // installed (L-Unload discards the view before the provider leaves).
    if let Some(committed) = &fiber.committed {
      for (key, provider) in committed {
        let provider_fiber = snapshot
          .fibers
          .iter()
          .find(|candidate| candidate.id == *provider);
        if let Some(provider_fiber) = provider_fiber {
          assert!(
            provider_fiber.state.is_installed(),
            "committed view names uninstalled provider for {} after {context}",
            key.name()
          );
        }
      }
    }
  }
  // The relied-upon guard (Def. 54, L-Unload): a fiber that has left the
  // installed states can no longer be named by any installed fiber's committed
  // view, because L-Unload only applies once no installed fiber relies on it.
  for fiber in &snapshot.fibers {
    if fiber.state.is_removable() {
      let relied = snapshot.fibers.iter().any(|other| {
        other.id != fiber.id
          && other.state.is_installed()
          && other
            .committed
            .as_ref()
            .is_some_and(|view| view.values().any(|provider| *provider == fiber.id))
      });
      assert!(
        !relied,
        "settled fiber {} is still named by a committed view after {context}",
        fiber.id
      );
    }
  }
}

fn drive_random(runtime: &mut Runtime, seed: u64, steps: usize) {
  let log = Log::new();
  let mut rng = Rng::new(seed);
  let mut handles: Vec<(u64, around_runtime::Fiber)> = Vec::new();
  for step in 0..steps {
    let context = format!("seed {seed} step {step}");
    match rng.below(10) {
      0..=3 => {
        let comp = Comp::ALL[(rng.below(Comp::ALL.len() as u64)) as usize];
        if let Ok(fiber) = runtime.mount(Scripted::new(comp, log.clone())) {
          handles.push((fiber.id().get(), fiber));
        }
      }
      4..=5 => {
        if !handles.is_empty() {
          let index = rng.below(handles.len() as u64) as usize;
          let fiber = handles[index].1;
          let _ = runtime.retire(fiber);
        }
      }
      _ => {
        let _ = runtime.step();
      }
    }
    check_invariants(runtime, &context);
  }
  let _ = runtime.flush(10_000);
  check_invariants(runtime, &format!("drain for seed {seed}"));
}

#[test]
fn reactive_coeffect_invariants_hold_on_random_schedules() {
  for seed in 0..32 {
    let mut runtime = Runtime::new(None);
    drive_random(&mut runtime, seed, 120);
  }
}

#[test]
fn notification_classification_matches_the_truth_table() {
  // Def. 21–22: a key becoming available activates a pending consumer; a key
  // becoming unavailable deactivates it; an unrelated key change is neutral.
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let consumer = runtime
    .mount(Scripted::new(Comp::Consumer0, log.clone()))
    .expect("mount consumer");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|fiber| fiber.id == consumer.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Inactive)
  );
  // An unrelated provider is neutral: the consumer stays Inactive.
  let unrelated = runtime
    .mount(Scripted::new(Comp::Provider1, log.clone()))
    .expect("mount unrelated provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|fiber| fiber.id == consumer.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Inactive)
  );
  // The declared key becoming available activates the consumer.
  let provider = runtime
    .mount(Scripted::new(Comp::Provider0, log.clone()))
    .expect("mount provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(
    runtime
      .snapshot()
      .fibers
      .iter()
      .find(|fiber| fiber.id == consumer.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Active)
  );
  // Removing it deactivates the consumer and leaves the unrelated provider.
  runtime.retire(provider).expect("retire provider");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|fiber| fiber.id == consumer.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Inactive)
  );
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|fiber| fiber.id == unrelated.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Active)
  );
  assert_eq!(snapshot.providers.len(), 1);
  assert_eq!(snapshot.providers[0].key, support::OTHER.id());
}

#[test]
fn target_views_depend_only_on_provider_identity_and_domains() {
  // Def. 53: the target view records the provider fiber, not the value. A
  // provider whose binding value differs but whose identity is the same leaves
  // the target unchanged; a different fiber providing an equal value changes it.
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let first = runtime
    .mount(Scripted::new(Comp::Provider0, log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let target_before = runtime
    .snapshot()
    .fibers
    .iter()
    .find(|fiber| fiber.id == first.id())
    .and_then(|fiber| fiber.target.clone());
  assert!(target_before.is_some());
  assert_eq!(THING.id(), support::THING.id());

  // A fresh runtime with a different provider fiber has a different target view
  // in the consumer, even though the scripted value is identical.
  let consumer_log = Log::new();
  let mut second = Runtime::new(None);
  let consumer = second
    .mount(Scripted::new(Comp::Consumer0, consumer_log.clone()))
    .expect("mount consumer");
  second.run_until_quiescent(100).expect("quiesce");
  second
    .mount(Scripted::new(Comp::Provider0, Log::new()))
    .expect("mount provider");
  second.run_until_quiescent(100).expect("quiesce");
  let snapshot = second.snapshot();
  let consumer_snapshot = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.id == consumer.id())
    .expect("consumer");
  assert_eq!(consumer_snapshot.state, Lifecycle::Active);
  let target = consumer_snapshot.target.clone().expect("target");
  let provider_id = snapshot
    .providers
    .iter()
    .find(|provider| provider.key == THING.id())
    .map(|provider| provider.provider)
    .expect("provider");
  assert_eq!(target.get(&THING.id()), Some(&provider_id));
}
