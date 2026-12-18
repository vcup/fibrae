//! Read-only snapshots, diagnostics, and runtime reports.

use std::fmt;

use crate::fiber::{CommittedView, Failure, FiberId, Lifecycle};
use crate::key::KeyId;
use crate::provider::Provider;
use crate::realm::RealmMap;

/// A read-only view of one fiber.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiberSnapshot {
  /// The fiber's identity.
  pub id: FiberId,
  /// The parent fiber, if any.
  pub parent: Option<FiberId>,
  /// The plugin's stable name.
  pub plugin: String,
  /// The lifecycle state.
  pub state: Lifecycle,
  /// Whether the fiber has been retired.
  pub retired: bool,
  /// Declared dependencies.
  pub inject: Vec<KeyId>,
  /// Declared provisions.
  pub provide: Vec<KeyId>,
  /// The provider view the fiber activated against (or is activating against).
  pub committed: Option<CommittedView>,
  /// The view the fiber should currently run against, derived from the registry.
  pub target: Option<CommittedView>,
  /// The recorded failure outcome, if any.
  pub failure: Option<Failure>,
  /// Bindings currently held in the fiber's own table.
  pub bindings: Vec<crate::realm::RealmKey>,
  /// Declared dependencies that currently have no active provider.
  pub pending: Vec<KeyId>,
  /// The effective realm map fixed at insertion, inherited from the parent and
  /// overridden by the mount options.
  pub realms: RealmMap,
  /// Background tasks owned by this fiber that have not been reaped yet,
  /// whether or not the fiber is `Active`.
  pub pending_tasks: usize,
}

/// A read-only view of the whole runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeSnapshot {
  /// Fibers in identity order.
  pub fibers: Vec<FiberSnapshot>,
  /// Bindings visible in the active coeffect context, sorted by key and realm.
  pub providers: Vec<Provider>,
  /// Diagnostics recorded so far.
  pub diagnostics: Vec<Diagnostic>,
  /// Unfinished background tasks whose owning fiber is not `Active`.
  pub pending_tasks: usize,
  /// Whether no lifecycle rule and no removal is enabled and no draining task
  /// remains.
  pub quiescent: bool,
  /// The runtime trace, oldest action first.
  pub trace: Vec<Action>,
}

/// A snapshot of the runtime.
pub type Snapshot = RuntimeSnapshot;

/// The category of a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticKind {
  /// A message emitted by plugin code.
  Plugin,
  /// A fiber's activation returned an error or failed validation.
  ActivationFailed,
  /// An inverse returned an error.
  InverseFailed,
  /// An inverse left bindings in the fiber's table; the runtime cleared them.
  InverseLeftBindings,
  /// A declared provision was not installed by activation.
  MissingProvision,
  /// A plugin callback panicked and the runtime caught the unwind.
  PanicCaught,
  /// A dependency cycle was detected among declared provisions.
  Cycle,
  /// A runtime or plugin structural error.
  Other,
}

/// One recorded diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
  /// The category.
  pub kind: DiagnosticKind,
  /// The fiber the diagnostic belongs to, if any.
  pub fiber: Option<FiberId>,
  /// A human-readable message.
  pub message: String,
}

/// One runtime action recorded in the trace.
///
/// Orchestration actions (`Inserted`, `Retired`) are recorded when they happen,
/// including instantiation and retirement performed by an inverse. Lifecycle
/// actions correspond to the paper's rules and are the value returned by
/// [`crate::Runtime::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
  /// O-Insert: a fiber was inserted.
  Inserted {
    /// The inserted fiber.
    fiber: FiberId,
    /// Its parent, or `None` for a root insertion.
    parent: Option<FiberId>,
  },
  /// O-Retire: a fiber was retired.
  Retired {
    /// The retired fiber.
    fiber: FiberId,
  },
  /// L-Begin: the fiber started activating.
  Begin {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Iter: one activation iteration landed and the fiber is still
  /// `Reloading`.
  Iterated {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Finish: the fiber finished activating and is now Active.
  Activated {
    /// The fiber.
    fiber: FiberId,
  },
  /// Activation failed; the fiber is being rolled back.
  ActivationFailed {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Divert: a Reloading fiber's target changed and it is unloading.
  Diverted {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Leave: an Active fiber's target changed and it is unloading.
  Left {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Unload finished and the fiber is now Inactive.
  Unloaded {
    /// The fiber.
    fiber: FiberId,
  },
  /// One accumulator frame was applied (an inverse ran, or a finished task
  /// was reaped) and the fiber is still `Unloading`.
  UnloadStep {
    /// The fiber.
    fiber: FiberId,
  },
  /// The accumulator was applied, but the fiber is still waiting for tasks.
  UnloadWaiting {
    /// The fiber.
    fiber: FiberId,
  },
  /// L-Unload finished with a failure outcome; the fiber is parked as Failed.
  UnloadFailed {
    /// The fiber.
    fiber: FiberId,
  },
  /// O-Remove: a retired, settled, childless fiber was removed.
  Removed {
    /// The fiber.
    fiber: FiberId,
  },
}

/// The result of one [`crate::Runtime::step`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepOutcome {
  /// The action applied, or `None` when no lifecycle rule is enabled.
  pub action: Option<Action>,
  /// Background tasks still owned by fibers that are not `Active`.
  pub pending_tasks: usize,
}

/// Why a run to quiescence did not complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunError {
  /// The step bound was reached.
  StepLimit(usize),
  /// The runtime is waiting for a background task to be reaped.
  WaitingOnTasks,
  /// No rule is enabled, no task is draining, yet the runtime is not quiescent.
  Stalled,
}

impl fmt::Display for RunError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::StepLimit(limit) => write!(f, "step limit {limit} reached before quiescence"),
      Self::WaitingOnTasks => f.write_str("waiting on background tasks to finish"),
      Self::Stalled => f.write_str("runtime stalled with no enabled rule"),
    }
  }
}

impl std::error::Error for RunError {}

/// The result of a local or driver shutdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownReport {
  /// Lifecycle steps taken while draining.
  pub steps: usize,
  /// Fibers removed after draining.
  pub removed: usize,
  /// Whether the runtime reached quiescence before the report was produced.
  pub quiescent: bool,
}

/// The result of flushing a driver to its current quiescent point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushReport {
  /// Lifecycle steps taken while draining.
  pub steps: usize,
  /// Whether the runtime is quiescent.
  pub quiescent: bool,
  /// Background tasks still owned by fibers that are not `Active`.
  pub pending_tasks: usize,
}
