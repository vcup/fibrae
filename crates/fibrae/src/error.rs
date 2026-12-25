//! Error types for the generic plugin runtime.

use std::fmt;

use crate::fiber::FiberId;
use crate::key::KeyId;

/// An error returned by a plugin's activation or effect body.
///
/// Plugin errors are recorded as the fiber's failure outcome. The runtime does
/// not retry a failed fiber against an unchanged environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError {
  /// A human-readable plugin error.
  Message(String),
  /// The plugin read a key it did not declare as a dependency.
  UndeclaredDependency(KeyId),
  /// The plugin provided a key it did not declare as a provision.
  UndeclaredProvision(KeyId),
  /// A declared dependency has no active provider.
  ServiceUnavailable(KeyId),
  /// The plugin tried to provide a key that is already bound in its table.
  DuplicateBinding(KeyId),
  /// The stored metadata did not have the key's declared metadata type.
  MetadataTypeMismatch(KeyId),
  /// The stored service value did not have the key's declared value type.
  ValueTypeMismatch(KeyId),
  /// A structural runtime error occurred while the plugin was running.
  Runtime(RuntimeError),
  /// The plugin panicked; the runtime caught the unwind at the plugin boundary.
  Panicked(String),
  /// Activation was diverted at an iteration boundary because the fiber's
  /// target view changed. Plugins must propagate this error; it is not a
  /// failure and does not park the fiber.
  Diverted,
}

impl PluginError {
  /// Create a plugin error with a human-readable message.
  pub fn new(message: impl Into<String>) -> Self {
    Self::Message(message.into())
  }

  /// The human-readable message.
  pub fn message(&self) -> String {
    self.to_string()
  }
}

impl fmt::Display for PluginError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Message(message) => f.write_str(message),
      Self::UndeclaredDependency(key) => {
        write!(f, "key {} is not a declared dependency", key.name())
      }
      Self::UndeclaredProvision(key) => write!(f, "key {} is not a declared provision", key.name()),
      Self::ServiceUnavailable(key) => write!(f, "no active provider for key {}", key.name()),
      Self::DuplicateBinding(key) => write!(f, "key {} is already bound by this fiber", key.name()),
      Self::MetadataTypeMismatch(key) => write!(f, "metadata type mismatch for key {}", key.name()),
      Self::ValueTypeMismatch(key) => write!(f, "value type mismatch for key {}", key.name()),
      Self::Runtime(error) => write!(f, "runtime error: {error}"),
      Self::Panicked(message) => write!(f, "plugin panicked: {message}"),
      Self::Diverted => f.write_str("activation diverted at an iteration boundary"),
    }
  }
}

impl std::error::Error for PluginError {}

impl From<RuntimeError> for PluginError {
  fn from(error: RuntimeError) -> Self {
    Self::Runtime(error)
  }
}

/// An error returned by an inverse when the runtime applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectError {
  /// The inverse failed; the runtime records it and continues applying the
  /// remaining inverses.
  Message(String),
  /// The inverse observed an invariant violation (for example, removing a
  /// binding it does not own).
  Invariant(String),
  /// The inverse panicked; the runtime caught the unwind.
  Panicked(String),
}

impl EffectError {
  /// Create a generic inverse error.
  pub fn new(message: impl Into<String>) -> Self {
    Self::Message(message.into())
  }
}

impl fmt::Display for EffectError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Message(message) => f.write_str(message),
      Self::Invariant(message) => write!(f, "invariant violation: {message}"),
      Self::Panicked(message) => write!(f, "inverse panicked: {message}"),
    }
  }
}

impl std::error::Error for EffectError {}

/// A structural error detected by the runtime itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
  /// The requested fiber does not exist.
  UnknownFiber(FiberId),
  /// A plugin declared the same key twice in its dependencies or provisions.
  DuplicateDeclaration(KeyId),
  /// A second fiber declares a provision that is already reserved by another
  /// fiber. The single-source discipline admits one provider per key and realm.
  DuplicateProvision {
    /// The contested key.
    key: KeyId,
    /// The fiber that already reserves the key in the realm.
    existing: FiberId,
  },
  /// The requested parent fiber does not exist.
  ParentNotFound(FiberId),
  /// A plugin attempted to call the runtime from the driver thread.
  Reentrant,
  /// The runtime command channel is closed.
  ChannelClosed,
  /// The driver loop is not running, so the handle cannot deliver commands.
  DriverNotRunning,
  /// A plugin callback panicked during an orchestration operation.
  PluginPanicked(String),
  /// A plugin descriptor was structurally invalid.
  InvalidDescriptor(String),
  /// No executor is installed, so the component cannot spawn background work.
  NoExecutor,
  /// A component tried to mutate the runtime outside activation.
  NotActivating(FiberId),
  /// An internal kernel invariant was violated.
  Invariant(String),
}

impl fmt::Display for RuntimeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::UnknownFiber(id) => write!(f, "unknown fiber {id:?}"),
      Self::DuplicateDeclaration(key) => {
        write!(f, "key {} is declared more than once", key.name())
      }
      Self::DuplicateProvision { key, existing } => write!(
        f,
        "key {} is already reserved by fiber {existing:?}",
        key.name()
      ),
      Self::ParentNotFound(id) => write!(f, "parent fiber {id:?} does not exist"),
      Self::Reentrant => write!(f, "re-entrant call into the runtime from the driver thread"),
      Self::ChannelClosed => f.write_str("runtime command channel is closed"),
      Self::DriverNotRunning => f.write_str("the runtime driver loop is not running"),
      Self::PluginPanicked(message) => write!(f, "plugin callback panicked: {message}"),
      Self::InvalidDescriptor(message) => write!(f, "invalid plugin descriptor: {message}"),
      Self::NoExecutor => f.write_str("no executor is installed in this runtime"),
      Self::NotActivating(id) => write!(f, "fiber {id:?} is not activating"),
      Self::Invariant(message) => write!(f, "kernel invariant violated: {message}"),
    }
  }
}

impl std::error::Error for RuntimeError {}
