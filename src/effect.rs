//! Reversible effects, inverses, and the inverse context.

use crate::error::EffectError;
use crate::fiber::FiberId;
use crate::realm::RealmKey;
use crate::registration::Registration;
use crate::runtime::Runtime;

/// An owned continuation that undoes one effect.
///
/// Inverses are applied in last-in-first-out order on deactivation or rollback.
/// The runtime does not verify that an inverse actually restores the prior
/// state; that is an author witness obligation (ADR-0007).
pub type Inverse = Box<dyn FnOnce(&mut InvCtx<'_>) -> Result<(), EffectError> + Send>;

/// One reversible effect: a value returned to the caller and the inverse that
/// undoes the effect.
pub struct Effect<R> {
  /// The value produced by the forward action.
  pub value: R,
  /// The inverse that undoes the forward action.
  pub inverse: Inverse,
}

impl<R> Effect<R> {
  /// Pair a forward value with its inverse.
  pub fn new(value: R, inverse: Inverse) -> Self {
    Self { value, inverse }
  }
}

/// The context in which an inverse runs.
///
/// It exposes the host-owned cleanup operations that runtime-generated inverses
/// need. Domain inverses should capture the domain objects they own (for
/// example a broker entry token) and perform their own removal.
pub struct InvCtx<'a> {
  pub(crate) runtime: &'a mut Runtime,
}

impl InvCtx<'_> {
  /// Remove the binding identified by `binding_id` from `fiber`'s table.
  ///
  /// The inverse removes exactly the installation it created; a mismatch is an
  /// invariant violation. Removing an already absent binding is a no-op.
  pub fn remove_binding(
    &mut self,
    fiber: FiberId,
    key: RealmKey,
    binding_id: Registration,
  ) -> Result<(), EffectError> {
    self
      .runtime
      .remove_binding_for_inverse(fiber, key, binding_id)
  }

  /// Retire a fiber that was instantiated by this fiber.
  ///
  /// Retirement is idempotent: if the fiber is already gone, this succeeds.
  pub fn retire_fiber(&mut self, fiber: FiberId) -> Result<(), EffectError> {
    self.runtime.retire_fiber_for_inverse(fiber);
    Ok(())
  }

  /// Remove an event subscription. Idempotent.
  pub fn unsubscribe(&mut self, subscription: Registration) -> Result<(), EffectError> {
    self.runtime.unsubscribe(subscription);
    Ok(())
  }

  /// Request cancellation of a spawned task. Idempotent.
  pub fn cancel_task(&mut self, task: Registration) -> Result<(), EffectError> {
    self.runtime.cancel_task(task);
    Ok(())
  }
}

/// One recorded frame in a fiber's accumulator.
///
/// Most frames are inverses. A spawned task is a frame of its own so that the
/// runtime can wait for the task to finish before continuing to apply the
/// remaining inverses, without blocking the driver on a join.
pub(crate) enum Frame {
  /// A recorded inverse.
  Inverse {
    /// A label used in diagnostics when the inverse fails or panics.
    label: &'static str,
    /// The inverse continuation.
    inverse: Inverse,
  },
  /// A spawned background task whose handle must be joined before the
  /// accumulator finishes.
  Task {
    /// The task's registration token.
    task: Registration,
  },
}
