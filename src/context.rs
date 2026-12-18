//! The mediated context plugin code uses to access the runtime.

use std::sync::Arc;

use crate::effect::Effect;
use crate::error::PluginError;
use crate::event::EventKey;
use crate::fiber::{Fiber, FiberId};
use crate::key::{InterceptMeta, Key, ServiceRef};
use crate::plugin::PluginRef;
use crate::realm::Realm;
use crate::registration::Registration;
use crate::runtime::{MountOptions, Runtime};
use crate::snapshot::DiagnosticKind;

/// A borrowed, mediated view of the runtime for one fiber.
///
/// Plugin code runs on the driver thread with `&mut Context`. The context
/// enforces the fiber's declared dependencies and provisions: `require` accepts
/// only declared dependencies, `provide` accepts only declared provisions.
/// Every mutation is an effect that records an inverse in the fiber's
/// accumulator.
///
/// A context is only handed to plugin code. It is never stored, is not `Send`,
/// and cannot be used after the callback that received it returns.
pub struct Context<'a> {
  pub(crate) runtime: &'a mut Runtime,
  pub(crate) fiber: FiberId,
}

impl<'a> Context<'a> {
  /// The fiber this context belongs to.
  pub fn fiber_id(&self) -> FiberId {
    self.fiber
  }

  /// The handle to the fiber this context belongs to.
  pub fn fiber(&self) -> Fiber {
    Fiber::from_id(self.fiber)
  }

  /// Resolve a declared dependency through the committed view and return the
  /// typed service reference.
  ///
  /// During activation the value is read through the committed view: the
  /// provider is the fiber that was providing the key when this fiber's
  /// transition began. An inverse that needs a service during teardown
  /// captures the `ServiceRef` it obtained here; the relied-upon guard keeps
  /// the provider's binding alive until every consumer's accumulator has run.
  pub fn require<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    key: &Key<T, M>,
  ) -> Result<ServiceRef<T>, PluginError> {
    self.runtime.require_typed(self.fiber, key)
  }

  /// Resolve a declared dependency and return its merged metadata.
  ///
  /// The context's metadata overrides the provider's metadata (right-biased).
  /// Changing metadata does not reload dependents.
  pub fn require_meta<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    key: &Key<T, M>,
  ) -> Result<(ServiceRef<T>, M), PluginError> {
    self.runtime.require_typed_meta(self.fiber, key)
  }

  /// Install a binding for a declared provision.
  ///
  /// The binding is visible to dependents only once this fiber is `Active`.
  /// The recorded inverse removes exactly this binding.
  pub fn provide<T: ?Sized + Send + Sync + 'static, M: InterceptMeta>(
    &mut self,
    key: &Key<T, M>,
    value: Arc<T>,
    meta: M,
  ) -> Result<(), PluginError> {
    self.runtime.provide_typed(self.fiber, key, value, meta)
  }

  /// Run a reversible effect.
  ///
  /// `body` performs the forward action and returns the value and the inverse
  /// that undoes it. Inverses recorded by mediated operations the body performs
  /// (such as `provide`) are kept in the order they were recorded; the inverse
  /// `body` returns is recorded after them, so it runs first during rollback.
  ///
  /// The runtime does not verify that an inverse restores the prior state; that
  /// is the plugin's witness obligation.
  pub fn effect<R>(
    &mut self,
    label: &'static str,
    body: impl FnOnce(&mut Context<'a>) -> Result<Effect<R>, PluginError>,
  ) -> Result<R, PluginError> {
    let effect = body(&mut *self)?;
    self.runtime.push_inverse(self.fiber, label, effect.inverse);
    Ok(effect.value)
  }

  /// Instantiate a child component and record its retirement as the inverse.
  ///
  /// The child is inserted immediately with this fiber as its parent and
  /// activates on a later lifecycle step. The parent does not wait for the
  /// child's lifecycle; retiring the parent retires the child.
  pub fn use_plugin(&mut self, plugin: PluginRef) -> Result<Fiber, PluginError> {
    self.use_plugin_with(plugin, MountOptions::new())
  }

  /// Instantiate a child component with derived mount options.
  ///
  /// The child inherits this fiber's realm and interception maps; `options`
  /// overrides entries. Realms are fixed at insertion, so this is the derived
  /// realization of isolation and interception: a child mounted with
  /// `options.isolate(key, realm)` resolves `key` in `realm` for its whole
  /// existence. Reassigning a realm on a running fiber is a configuration
  /// revision (retire and reinsert), not a context operation.
  pub fn use_plugin_with(
    &mut self,
    plugin: PluginRef,
    options: MountOptions,
  ) -> Result<Fiber, PluginError> {
    let child = self.runtime.insert_child(self.fiber, plugin, options)?;
    let id = child.id();
    self.runtime.push_inverse(
      self.fiber,
      "instantiate",
      Box::new(move |ctx| ctx.retire_fiber(id)),
    );
    Ok(child)
  }

  /// The mount options this fiber currently runs with.
  ///
  /// The returned options can be overridden and passed to
  /// [`Context::use_plugin_with`] to mount a child with a derived realm or
  /// interception map.
  pub fn options(&self) -> MountOptions {
    self.runtime.mount_options(self.fiber)
  }

  /// Subscribe to a typed event.
  ///
  /// The subscription is a reversible effect; the recorded inverse removes it.
  pub fn subscribe<T: Send + Sync + 'static>(
    &mut self,
    event: &EventKey<T>,
    handler: impl Fn(&T) + Send + Sync + 'static,
  ) -> Result<Registration, PluginError> {
    let id = self.runtime.subscribe(self.fiber, event, handler);
    self.runtime.push_inverse(
      self.fiber,
      "subscribe",
      Box::new(move |ctx| ctx.unsubscribe(id)),
    );
    Ok(id)
  }

  /// Emit a typed event to current subscribers.
  ///
  /// Emission is an observation, not a reversible context mutation. A panicking
  /// subscriber is caught and recorded; other subscribers still run.
  pub fn emit<T: Send + Sync + 'static>(&mut self, event: &EventKey<T>, value: &T) {
    self.runtime.emit(event, value);
  }

  /// Start a background task through the executor service.
  ///
  /// The task is an effect: when the fiber unloads, the runtime requests
  /// cancellation and waits for the task to report completion before the
  /// remaining inverses run. The driver is never blocked on the join. Returns
  /// the task's registration token.
  pub fn spawn(
    &mut self,
    name: &'static str,
    task: impl FnOnce() + Send + 'static,
  ) -> Result<Registration, PluginError> {
    self.runtime.spawn_task(self.fiber, name, Box::new(task))
  }

  /// The realm a key resolves to for this fiber.
  pub fn realm_of(&self, key: crate::key::KeyId) -> Realm {
    self.runtime.realm_of(self.fiber, key)
  }

  /// Record a diagnostic without failing the activation.
  pub fn diagnose(&mut self, message: impl Into<String>) {
    self
      .runtime
      .diagnose(DiagnosticKind::Plugin, Some(self.fiber), message);
  }
}
