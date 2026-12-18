//! Executor seam for asynchronous and background work.

/// A service that can run background tasks.
///
/// The kernel never depends on an async runtime. A built-in plugin provides a
/// Tokio-backed executor; tests use a manual executor. A task is started as an
/// effect: its inverse requests cancellation, and the runtime waits for the
/// handle to report completion before the fiber finishes unloading.
pub trait Executor: Send + Sync + 'static {
  /// Start a task. The executor must eventually drop `task` and report
  /// completion through the returned handle.
  fn spawn(
    &self,
    name: &'static str,
    task: Box<dyn FnOnce() + Send + 'static>,
  ) -> Box<dyn TaskHandle>;
}

/// A handle to a spawned task.
///
/// `cancel` requests cancellation and must not block. `is_finished` is polled by
/// the runtime and must not block either; the kernel never blocks its driver on
/// a task join.
pub trait TaskHandle: Send + Sync + 'static {
  /// Request cancellation of the task.
  fn cancel(&self);
  /// Whether the task has finished and released its resources.
  fn is_finished(&self) -> bool;
}
