//! Typed dependency keys and stable key identity.

use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::Arc;

/// Stable identity of a dependency key: a namespaced name plus the Rust types
/// that define its value and interception metadata.
///
/// `KeyId` is used for equality, diagnostics, configuration, and ABI identity.
/// It is not a substitute for Rust's type system: a `Key<T, M>` carries the
/// type and operations of its value, while the kernel sees only the ID, the
/// realm, the provider, and the metadata cell.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId {
  name: &'static str,
  value_type: TypeId,
  meta_type: TypeId,
}

impl KeyId {
  /// Create a key identity for value type `T` and metadata type `M`.
  pub const fn new<T: ?Sized + 'static, M: 'static>(name: &'static str) -> Self {
    Self {
      name,
      value_type: TypeId::of::<T>(),
      meta_type: TypeId::of::<M>(),
    }
  }

  /// The stable, namespaced name of the key (for example `around.example.service`).
  pub const fn name(self) -> &'static str {
    self.name
  }
}

impl fmt::Debug for KeyId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "KeyId({})", self.name)
  }
}

/// Metadata carried by a context for a key, used by interception.
///
/// The context's metadata is right-biased: it overrides the component's
/// declared metadata when the provider is accessed.
pub trait InterceptMeta: Clone + Send + Sync + 'static {
  /// The metadata value used when nothing is declared.
  const EMPTY: Self;

  /// Merge a context-level override into this (component-declared) value.
  /// The override wins.
  fn merge(self, override_: Self) -> Self;
}

impl InterceptMeta for () {
  const EMPTY: Self = ();

  fn merge(self, _override_: Self) -> Self {}
}

/// A typed dependency key owned by a domain API crate.
///
/// `T` is the service value type (a trait object or a concrete type). `M` is
/// the interception metadata type; `()` means no metadata.
pub struct Key<T: ?Sized + Send + Sync + 'static, M: InterceptMeta = ()> {
  id: KeyId,
  _marker: PhantomData<fn() -> (*const T, M)>,
}

impl<T: ?Sized + Send + Sync + 'static, M: InterceptMeta> Key<T, M> {
  /// Define a key with a stable namespaced name.
  pub const fn new(name: &'static str) -> Self {
    Self {
      id: KeyId::new::<T, M>(name),
      _marker: PhantomData,
    }
  }

  /// The key's stable identity.
  pub const fn id(&self) -> KeyId {
    self.id
  }
}

impl<T: ?Sized + Send + Sync + 'static, M: InterceptMeta> Clone for Key<T, M> {
  fn clone(&self) -> Self {
    *self
  }
}

impl<T: ?Sized + Send + Sync + 'static, M: InterceptMeta> Copy for Key<T, M> {}

impl<T: ?Sized + Send + Sync + 'static, M: InterceptMeta> fmt::Debug for Key<T, M> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("Key").field(&self.id).finish()
  }
}

/// A shared reference to a provided service.
///
/// A `ServiceRef` is appropriate for a stateless or internally synchronized
/// service. Resources that must not outlive their provider (stream handles,
/// output bindings, artifact generations, database transactions) must be
/// leased through a catalog or broker instead.
pub struct ServiceRef<T: ?Sized + Send + Sync + 'static> {
  inner: Arc<T>,
}

impl<T: ?Sized + Send + Sync + 'static> ServiceRef<T> {
  /// Wrap an owned shared reference.
  pub fn from_arc(inner: Arc<T>) -> Self {
    Self { inner }
  }

  /// Consume the reference and return the underlying `Arc`.
  pub fn into_arc(self) -> Arc<T> {
    self.inner
  }

  /// Borrow the underlying `Arc`.
  pub fn arc(&self) -> &Arc<T> {
    &self.inner
  }
}

impl<T: ?Sized + Send + Sync + 'static> From<Arc<T>> for ServiceRef<T> {
  fn from(inner: Arc<T>) -> Self {
    Self { inner }
  }
}

impl<T: ?Sized + Send + Sync + 'static> Deref for ServiceRef<T> {
  type Target = T;

  fn deref(&self) -> &Self::Target {
    &self.inner
  }
}

impl<T: ?Sized + Send + Sync + 'static> Clone for ServiceRef<T> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl<T: ?Sized + fmt::Debug + Send + Sync + 'static> fmt::Debug for ServiceRef<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(&*self.inner, f)
  }
}

/// Context-carried metadata overrides, keyed by logical key.
///
/// The values are type-erased because each key owns its metadata type. The
/// kernel never inspects them; it only hands them to the key's typed accessor.
pub(crate) type InterceptMap = BTreeMap<KeyId, Arc<dyn Any + Send + Sync>>;
