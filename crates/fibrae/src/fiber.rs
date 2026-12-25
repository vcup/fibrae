//! Fiber identity, lifecycle, committed views, and failure outcomes.

use std::collections::BTreeMap;
use std::fmt;

use crate::key::KeyId;

/// Identity of a fiber. IDs are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FiberId(pub(crate) u64);

impl FiberId {
  /// The numeric identifier.
  pub const fn get(self) -> u64 {
    self.0
  }
}

impl fmt::Display for FiberId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "fiber#{}", self.0)
  }
}

/// A handle to one inserted fiber.
///
/// A `Fiber` names an entry in the runtime; `FiberId` is the identity carried
/// by views and snapshots. Handles are cheap to copy and never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fiber {
  id: FiberId,
}

impl Fiber {
  /// Build a handle from an identity.
  pub const fn from_id(id: FiberId) -> Self {
    Self { id }
  }

  /// The fiber's identity.
  pub const fn id(self) -> FiberId {
    self.id
  }
}

impl From<FiberId> for Fiber {
  fn from(id: FiberId) -> Self {
    Self { id }
  }
}

impl fmt::Display for Fiber {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&self.id, f)
  }
}

/// The lifecycle state of a fiber.
///
/// `Inactive` and `Active` are settled states; `Reloading` and `Unloading` are
/// transitions during which the fiber provides nothing and reads through its
/// committed view. `Failed` is a host outcome attached to an inactive fiber:
/// it never activates again and must be retired and reinserted. Only `Active`
/// fibers participate in the active coeffect context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lifecycle {
  /// Settled and providing nothing.
  Inactive,
  /// Activation in progress.
  Reloading,
  /// Settled and providing its bindings.
  Active,
  /// Deactivation in progress.
  Unloading,
  /// Activation failed; the fiber is parked until removed.
  Failed,
}

impl Lifecycle {
  /// Whether the fiber is installed in the paper's sense: any state other than
  /// `Inactive`.
  ///
  /// `Failed` is the host state for an inactive fiber that carries a failure
  /// outcome, so it counts as installed for the reliance guard and quiescence
  /// reading; it holds no committed view and no bindings, so it never relies
  /// on another fiber and never provides one.
  pub const fn is_installed(self) -> bool {
    !matches!(self, Self::Inactive)
  }

  /// Whether the fiber's bindings participate in the active coeffect context.
  pub const fn is_active(self) -> bool {
    matches!(self, Self::Active)
  }

  /// Whether the fiber may be removed when retired.
  pub const fn is_removable(self) -> bool {
    matches!(self, Self::Inactive | Self::Failed)
  }

  /// Whether the fiber rests at a settled state.
  pub const fn is_settled(self) -> bool {
    matches!(self, Self::Inactive | Self::Active | Self::Failed)
  }
}

impl From<Fiber> for FiberId {
  fn from(fiber: Fiber) -> Self {
    fiber.id
  }
}

/// The provider identity each declared dependency resolved to when a fiber
/// activated (or began activating).
pub type CommittedView = BTreeMap<KeyId, FiberId>;

/// Why a fiber failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
  /// The plugin's activation returned an error or omitted a declared provision.
  Activation,
  /// The plugin panicked and the runtime caught the unwind.
  Panic,
  /// An inverse returned an error; the remaining inverses were still attempted.
  InverseFailed,
  /// An inverse left a binding in the fiber's table; the runtime cleared it.
  InverseLeftBindings,
}

/// A recorded failure outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
  /// The kind of failure.
  pub kind: FailureKind,
  /// A human-readable description.
  pub message: String,
}

impl Failure {
  /// Create an activation failure.
  pub fn activation(message: impl Into<String>) -> Self {
    Self {
      kind: FailureKind::Activation,
      message: message.into(),
    }
  }

  /// Create a panic failure.
  pub fn panic(message: impl Into<String>) -> Self {
    Self {
      kind: FailureKind::Panic,
      message: message.into(),
    }
  }

  /// Create an inverse-failed failure.
  pub fn inverse_failed(message: impl Into<String>) -> Self {
    Self {
      kind: FailureKind::InverseFailed,
      message: message.into(),
    }
  }

  /// Create an inverse-left-bindings failure.
  pub fn inverse_left_bindings(message: impl Into<String>) -> Self {
    Self {
      kind: FailureKind::InverseLeftBindings,
      message: message.into(),
    }
  }
}

impl fmt::Display for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{:?}: {}", self.kind, self.message)
  }
}
