//! Binding records and provider descriptions.

use std::any::Any;
use std::sync::Arc;

use crate::fiber::FiberId;
use crate::key::KeyId;
use crate::realm::Realm;
use crate::registration::Registration;

/// One binding installed in a fiber's own table.
///
/// The kernel stores the value and metadata type-erased. A typed view is
/// reconstructed by the domain accessor through `ServiceRef<T>`; the kernel
/// keeps only the provider identity, the binding token, and the metadata cell.
pub(crate) struct Binding {
  pub(crate) id: Registration,
  pub(crate) provider: FiberId,
  pub(crate) value: Arc<dyn Any + Send + Sync>,
  pub(crate) meta: Arc<dyn Any + Send + Sync>,
}

/// A public description of a currently provided binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
  /// The provided key.
  pub key: KeyId,
  /// The realm the binding lives in.
  pub realm: Realm,
  /// The fiber that provides the binding.
  pub provider: FiberId,
  /// The unique token of this binding installation.
  pub binding_id: Registration,
}
