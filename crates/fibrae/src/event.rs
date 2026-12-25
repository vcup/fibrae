//! Typed events.

use std::any::TypeId;
use std::fmt;
use std::marker::PhantomData;

/// Stable identity of an event key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventKeyId {
  name: &'static str,
  value_type: TypeId,
}

impl EventKeyId {
  /// Create an event identity for value type `T`.
  pub const fn new<T: 'static>(name: &'static str) -> Self {
    Self {
      name,
      value_type: TypeId::of::<T>(),
    }
  }

  /// The stable, namespaced name of the event.
  pub const fn name(self) -> &'static str {
    self.name
  }
}

impl fmt::Debug for EventKeyId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "EventKeyId({})", self.name)
  }
}

/// A typed event key.
///
/// Subscriptions are reversible effects; emission is an observation and is not
/// reverted by fiber unload.
pub struct EventKey<T: Send + Sync + 'static> {
  id: EventKeyId,
  _marker: PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> EventKey<T> {
  /// Define an event key with a stable namespaced name.
  pub const fn new(name: &'static str) -> Self {
    Self {
      id: EventKeyId::new::<T>(name),
      _marker: PhantomData,
    }
  }

  /// The event's stable identity.
  pub const fn id(&self) -> EventKeyId {
    self.id
  }
}

impl<T: Send + Sync + 'static> Clone for EventKey<T> {
  fn clone(&self) -> Self {
    *self
  }
}

impl<T: Send + Sync + 'static> Copy for EventKey<T> {}

impl<T: Send + Sync + 'static> fmt::Debug for EventKey<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("EventKey").field(&self.id).finish()
  }
}
