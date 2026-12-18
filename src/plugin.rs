//! Plugin and component declarations.

use std::sync::Arc;

use crate::context::Context;
use crate::error::PluginError;
use crate::key::KeyId;

/// The declaration of the component a plugin supplies.
///
/// A component is the paper's triple `(d, p, e)`: declared dependencies
/// (`inject`), declared provisions (`provide`), and an effect function (the
/// activation). The descriptor carries the first two; the activation is the
/// plugin's [`Plugin::apply`] or [`Plugin::effect_iter`] implementation.
///
/// The runtime copies the declaration at insertion, so the slices must live
/// for `'static`. Build them as `const` items rather than temporaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginDescriptor {
  /// Stable plugin name used in diagnostics and snapshots.
  pub name: &'static str,
  /// Keys this component reads. Each must have an active provider before
  /// activation.
  pub inject: &'static [KeyId],
  /// Keys this component provides. The component must install each one while
  /// activating and must not install any other key.
  pub provide: &'static [KeyId],
}

impl PluginDescriptor {
  /// Build a descriptor.
  pub const fn new(
    name: &'static str,
    inject: &'static [KeyId],
    provide: &'static [KeyId],
  ) -> Self {
    Self {
      name,
      inject,
      provide,
    }
  }
}

/// Whether an activation iteration has more work to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
  /// The activation has more iterations; the driver calls [`EffectIter::next`]
  /// again on a later lifecycle step.
  Continue,
  /// The activation is complete; the fiber becomes `Active`.
  Done,
}

/// An explicit, resumable activation.
///
/// The trait is the Rust realization of the paper's effect iterator: one call
/// to [`EffectIter::next`] is one iteration, and the driver checks the fiber's
/// target view at every boundary between calls. A synchronous iteration is
/// atomic; asynchronous work started inside it is an inertial effect whose
/// completion is awaited during unload, never mid-iteration.
///
/// Most plugins implement [`Plugin::apply`] instead, which is wrapped as a
/// single-iteration activation. Implement this trait directly when the
/// activation should yield between stages so that a target-view change can
/// divert it at a boundary.
pub trait EffectIter: Send {
  /// Perform the next iteration against `ctx`.
  ///
  /// Every context mutation must go through `ctx`; each records its inverse in
  /// the fiber's accumulator. Return [`Progress::Continue`] to yield at a
  /// boundary or [`Progress::Done`] when the activation is complete. Returning
  /// [`PluginError::Diverted`] aborts the activation at the boundary without
  /// recording a failure.
  fn next(&mut self, ctx: &mut Context<'_>) -> Result<Progress, PluginError>;
}

/// A plugin: the packaging unit that supplies one component.
///
/// Implementations must declare every key they read and every key they
/// provide. The runtime enforces both declarations.
pub trait Plugin: Send + Sync + 'static {
  /// The component's declaration.
  fn descriptor(&self) -> PluginDescriptor;

  /// Activate the component against `ctx`.
  ///
  /// This is the single-iteration form: the driver calls it once and the
  /// fiber becomes `Active` if it returns `Ok`. Every mutation must go through
  /// `ctx`; each one records an inverse in the fiber's accumulator. Returning
  /// an error triggers rollback through the recorded inverses and parks the
  /// fiber as failed.
  fn apply(&self, _ctx: &mut Context<'_>) -> Result<(), PluginError> {
    Err(PluginError::new(format!(
      "plugin {} does not implement apply or effect_iter",
      self.descriptor().name
    )))
  }

  /// Build the activation iterator for a new fiber.
  ///
  /// The default wraps [`Plugin::apply`] as a single iteration. Override it to
  /// return an [`EffectIter`] with more than one iteration.
  fn effect_iter(self: Arc<Self>) -> Box<dyn EffectIter> {
    Box::new(ApplyEffect { plugin: self })
  }
}

/// The single-iteration activation that wraps [`Plugin::apply`].
struct ApplyEffect<P: Plugin + ?Sized> {
  plugin: Arc<P>,
}

impl<P: Plugin + ?Sized> EffectIter for ApplyEffect<P> {
  fn next(&mut self, ctx: &mut Context<'_>) -> Result<Progress, PluginError> {
    self.plugin.apply(ctx)?;
    Ok(Progress::Done)
  }
}

/// A shared, owned plugin.
pub type PluginRef = Arc<dyn Plugin>;
