//! Driver, handle, executor, and no-lock-across-plugin-code tests.

#![expect(
  clippy::expect_used,
  reason = "integration tests assert on kernel results; a panic is the failure report"
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use around_runtime::{
  Action, DiagnosticKind, Lifecycle, Plugin, PluginDescriptor, PluginError, Runtime, RuntimeError,
};
use support::{Consumer, Log, ManualExecutor, Provider, THING};

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
  let deadline = Instant::now() + Duration::from_secs(10);
  while Instant::now() < deadline {
    if condition() {
      return true;
    }
    std::thread::sleep(Duration::from_millis(2));
  }
  condition()
}

#[test]
fn step_matches_run_until_quiescent() {
  let log = Log::new();
  let mut stepped = Runtime::new(None);
  let mut driven = Runtime::new(None);

  stepped
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount");
  stepped
    .mount(Consumer::new("consumer", log.clone()))
    .expect("mount");
  let mut manual = Vec::new();
  for _ in 0..100 {
    let outcome = stepped.step();
    let Some(action) = outcome.action else {
      break;
    };
    manual.push(action);
  }
  assert!(stepped.is_quiescent());
  let stepped_lifecycle: Vec<Action> = stepped
    .trace()
    .iter()
    .copied()
    .filter(|action| !matches!(action, Action::Inserted { .. } | Action::Retired { .. }))
    .collect();
  assert_eq!(manual, stepped_lifecycle);

  driven
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount");
  driven
    .mount(Consumer::new("consumer", log.clone()))
    .expect("mount");
  driven.run_until_quiescent(100).expect("quiesce");

  let driven_lifecycle: Vec<Action> = driven
    .trace()
    .iter()
    .copied()
    .filter(|action| !matches!(action, Action::Inserted { .. } | Action::Retired { .. }))
    .collect();
  assert_eq!(manual, driven_lifecycle);
  assert_eq!(stepped.trace(), driven.trace());
  assert_eq!(stepped.snapshot().providers, driven.snapshot().providers);
}

#[test]
fn mount_drains_through_the_driver() {
  let log = Log::new();
  let runtime = Runtime::new(None);
  let handle = runtime.start().expect("start driver");
  let provider = handle
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount provider");
  let consumer = handle
    .mount(Consumer::new("consumer", log.clone()))
    .expect("mount consumer");
  let snapshot = handle.snapshot().expect("snapshot");
  assert!(snapshot.quiescent);
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|fiber| fiber.id == consumer.id())
      .map(|fiber| fiber.state),
    Some(Lifecycle::Active)
  );
  assert!(
    snapshot
      .providers
      .iter()
      .any(|provider_info| provider_info.provider == provider.id())
  );
  let report = handle.shutdown(1_000).expect("shutdown");
  assert!(report.quiescent);
  assert_eq!(report.removed, 2);
  assert!(wait_until(|| !handle.is_running()));
}

#[test]
fn reentrant_handle_call_returns_structured_error() {
  struct Reentrant {
    handle: std::sync::Mutex<Option<around_runtime::RuntimeHandle>>,
    observed: Arc<std::sync::Mutex<Option<RuntimeError>>>,
  }
  impl Plugin for Reentrant {
    fn descriptor(&self) -> PluginDescriptor {
      PluginDescriptor::new("reentrant", &[], &[])
    }

    fn apply(&self, _ctx: &mut around_runtime::Context<'_>) -> Result<(), PluginError> {
      let guard = self.handle.lock().expect("lock");
      let handle = guard.as_ref().expect("handle installed");
      let error = handle.snapshot().expect_err("re-entrant call must fail");
      *self.observed.lock().expect("lock") = Some(error);
      Ok(())
    }
  }

  let observed = Arc::new(std::sync::Mutex::new(None));
  let plugin = Arc::new(Reentrant {
    handle: std::sync::Mutex::new(None),
    observed: Arc::clone(&observed),
  });
  let runtime = Runtime::new(None);
  let handle = runtime.start().expect("start driver");
  *plugin.handle.lock().expect("lock") = Some(handle.clone());
  let fiber = handle.mount(plugin).expect("mount");
  let snapshot = handle.snapshot().expect("snapshot");
  assert_eq!(
    snapshot
      .fibers
      .iter()
      .find(|entry| entry.id == fiber.id())
      .map(|entry| entry.state),
    Some(Lifecycle::Active)
  );
  assert_eq!(
    *observed.lock().expect("lock"),
    Some(RuntimeError::Reentrant)
  );
  handle.shutdown(1_000).expect("shutdown");
}

#[test]
fn plugin_callback_runs_without_a_kernel_lock() {
  struct Probe {
    ran: Arc<AtomicBool>,
  }
  impl Plugin for Probe {
    fn descriptor(&self) -> PluginDescriptor {
      PluginDescriptor::new("probe", &[], &[])
    }
    fn apply(&self, _ctx: &mut around_runtime::Context<'_>) -> Result<(), PluginError> {
      self.ran.store(true, Ordering::SeqCst);
      Ok(())
    }
  }
  let ran = Arc::new(AtomicBool::new(false));
  let runtime = Runtime::new(None);
  let handle = runtime.start().expect("start");
  let probe = handle
    .mount(Arc::new(Probe {
      ran: Arc::clone(&ran),
    }))
    .expect("mount");
  let snapshot = handle.snapshot().expect("snapshot");
  assert!(ran.load(Ordering::SeqCst));
  assert!(snapshot.quiescent);
  assert_eq!(snapshot.fibers.len(), 1);
  assert_eq!(snapshot.fibers[0].id, probe.id());
  handle.shutdown(1_000).expect("shutdown");
}

#[test]
fn shutdown_removes_children_before_parents() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount provider");
  let parent = runtime
    .mount(support::ChildSpawner::new(log.clone()))
    .expect("mount parent");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.fibers.len(), 3);
  let child = snapshot
    .fibers
    .iter()
    .find(|fiber| fiber.parent == Some(parent.id()))
    .expect("child mounted");
  assert_eq!(child.state, Lifecycle::Active);

  let report = runtime.shutdown(1_000);
  assert!(report.quiescent);
  assert_eq!(report.removed, 3);
  let trace = runtime.trace();
  let retired_parent = trace
    .iter()
    .position(|action| *action == Action::Retired { fiber: parent.id() })
    .expect("parent retired");
  let retired_child = trace
    .iter()
    .position(|action| *action == Action::Retired { fiber: child.id })
    .expect("child retired");
  let removed_parent = trace
    .iter()
    .position(|action| *action == Action::Removed { fiber: parent.id() })
    .expect("parent removed");
  let removed_child = trace
    .iter()
    .position(|action| *action == Action::Removed { fiber: child.id })
    .expect("child removed");
  assert!(retired_parent < retired_child);
  assert!(removed_child < removed_parent);
}

#[test]
fn child_retirement_follows_parent_unload() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount provider");
  let parent = runtime
    .mount(support::ChildSpawner::new(log.clone()))
    .expect("mount parent");
  runtime.run_until_quiescent(100).expect("quiesce");
  let child = runtime
    .snapshot()
    .fibers
    .iter()
    .find(|fiber| fiber.parent == Some(parent.id()))
    .map(|fiber| fiber.id)
    .expect("child");
  runtime.retire(parent).expect("retire parent");
  runtime.run_until_quiescent(1_000).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert!(snapshot.fibers.iter().all(|fiber| fiber.id != child));
  assert!(snapshot.fibers.iter().all(|fiber| fiber.id != parent.id()));
  assert!(snapshot.quiescent);
}

#[test]
fn events_are_delivered_and_unsubscribed_on_unload() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let receiver = runtime
    .mount(support::Receiver::new(log.clone()))
    .expect("mount receiver");
  runtime.run_until_quiescent(100).expect("quiesce");
  let emitter = runtime
    .mount(support::Emitter::new(log.clone()))
    .expect("mount emitter");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(log.entries().contains(&"receiver:got:1".to_owned()));

  runtime.retire(receiver).expect("retire receiver");
  runtime.run_until_quiescent(100).expect("quiesce");
  let second = runtime
    .mount(support::Emitter::new(log.clone()))
    .expect("mount second emitter");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(!log.entries().contains(&"receiver:got:2".to_owned()));

  runtime.retire(emitter).expect("retire emitter");
  runtime.retire(second).expect("retire second emitter");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(runtime.snapshot().fibers.is_empty());
}

#[test]
fn task_effect_drains_after_cancel() {
  let executor = ManualExecutor::new();
  let log = Log::new();
  let mut runtime = Runtime::new(Some(executor.clone()));
  let fiber = runtime
    .mount(support::TaskPlugin::new(log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert_eq!(runtime.snapshot().fibers[0].state, Lifecycle::Active);
  assert_eq!(runtime.snapshot().fibers[0].pending_tasks, 1);

  runtime.retire(fiber).expect("retire");
  let error = runtime
    .run_until_quiescent(100)
    .expect_err("unfinished task blocks quiescence");
  assert_eq!(error, around_runtime::RunError::WaitingOnTasks);
  assert!(!runtime.is_quiescent());
  assert!(
    runtime
      .diagnostics()
      .iter()
      .all(|diagnostic| diagnostic.kind != DiagnosticKind::Other)
  );

  executor.run_all();
  runtime.run_until_quiescent(100).expect("task drained");
  assert!(runtime.snapshot().fibers.is_empty());
  assert!(log.entries().contains(&"task:ran".to_owned()));
}

#[test]
fn spawn_without_executor_is_an_error() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(support::TaskPlugin::new(log.clone()))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  let snapshot = runtime.snapshot();
  assert_eq!(snapshot.fibers[0].state, Lifecycle::Failed);
  assert!(
    snapshot.fibers[0]
      .failure
      .as_ref()
      .is_some_and(|failure| failure.message.contains("no executor"))
  );
}

#[test]
fn flush_reports_progress() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  runtime
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount");
  let report = runtime.flush(100);
  assert!(report.quiescent);
  assert_eq!(report.pending_tasks, 0);
  assert!(report.steps >= 2);
  assert_eq!(
    runtime.step(),
    around_runtime::StepOutcome {
      action: None,
      pending_tasks: 0,
    }
  );
}

#[test]
fn trace_marks_iteration_boundaries() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(support::TwoStep::new(log.clone()))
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
      Action::Iterated { fiber: fiber.id() },
      Action::Activated { fiber: fiber.id() },
    ]
  );
  assert!(log.entries().contains(&"two-step:step-2".to_owned()));
}

#[test]
fn diversion_at_iteration_boundary_does_not_park() {
  let log = Log::new();
  let mut runtime = Runtime::new(None);
  let fiber = runtime
    .mount(support::TwoStep::new(log.clone()))
    .expect("mount");
  // Step once: L-Begin; once: L-Iter lands the first iteration.
  let first = runtime.step();
  assert!(matches!(first.action, Some(Action::Begin { .. })));
  let second = runtime.step();
  assert!(matches!(second.action, Some(Action::Iterated { .. })));
  // Retire between iterations: the next step diverts without applying a failure.
  runtime.retire(fiber).expect("retire");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(runtime.snapshot().fibers.is_empty());
  assert!(
    runtime
      .diagnostics()
      .iter()
      .all(|diagnostic| diagnostic.kind != DiagnosticKind::ActivationFailed)
  );
  assert!(log.entries().contains(&"two-step:inverse-1".to_owned()));
  assert!(!log.entries().contains(&"two-step:step-2".to_owned()));
}

#[test]
fn no_plugin_callback_runs_under_a_kernel_lock() {
  // The kernel holds no lock at all; the probe proves a plugin callback can
  // call the handle-free public API (its own context) without deadlocking.
  struct Probe {
    done: Arc<AtomicBool>,
  }
  impl Plugin for Probe {
    fn descriptor(&self) -> PluginDescriptor {
      PluginDescriptor::new("probe", &[], &[])
    }
    fn apply(&self, ctx: &mut around_runtime::Context<'_>) -> Result<(), PluginError> {
      let _ = ctx.realm_of(THING.id());
      ctx.diagnose("probe ran");
      self.done.store(true, Ordering::SeqCst);
      Ok(())
    }
  }
  let done = Arc::new(AtomicBool::new(false));
  let mut runtime = Runtime::new(None);
  runtime
    .mount(Arc::new(Probe {
      done: Arc::clone(&done),
    }))
    .expect("mount");
  runtime.run_until_quiescent(100).expect("quiesce");
  assert!(done.load(Ordering::SeqCst));
  assert!(
    runtime
      .diagnostics()
      .iter()
      .any(|diagnostic| diagnostic.message == "probe ran")
  );
}

#[test]
fn step_matches_the_driver_on_bounded_traces() {
  // The driver loop calls the same step function as a LocalRuntime. Build the
  // same scenario through each and compare the recorded traces exactly.
  let log = Log::new();
  let mut local = Runtime::new(None);
  local
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount provider");
  local.run_until_quiescent(100).expect("quiesce");
  local
    .mount(Consumer::new("consumer", log.clone()))
    .expect("mount consumer");
  local.run_until_quiescent(100).expect("quiesce");
  local
    .retire(
      local
        .snapshot()
        .fibers
        .iter()
        .find(|fiber| fiber.plugin == "provider")
        .map(|fiber| around_runtime::Fiber::from_id(fiber.id))
        .expect("provider present"),
    )
    .expect("retire provider");
  local.run_until_quiescent(100).expect("quiesce");

  let runtime = Runtime::new(None);
  let handle = runtime.start().expect("start driver");
  let provider = handle
    .mount(Provider::thing("provider", "alpha", log.clone()))
    .expect("mount provider");
  handle
    .mount(Consumer::new("consumer", log.clone()))
    .expect("mount consumer");
  handle.retire(provider).expect("retire provider");
  handle.flush(1_000).expect("flush");
  let driven = handle.snapshot().expect("snapshot");
  assert!(driven.quiescent);
  assert_eq!(local.trace(), driven.trace.as_slice());
  handle.shutdown(1_000).expect("shutdown");
}
