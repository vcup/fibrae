//! Realms: per-key binding scopes.

use std::collections::BTreeMap;

use crate::key::KeyId;

/// A binding scope for one key.
///
/// The diagonal realm is the default: a provider and a consumer of the same key
/// meet there unless a fiber's realm map maps the key elsewhere. `isolate`
/// derives a child context that maps a key to a generated realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Realm(u64);

impl Realm {
  /// The default, diagonal realm.
  pub const DIAGONAL: Self = Self(0);

  /// A named realm. Realm 0 is reserved for the diagonal.
  pub const fn named(id: u64) -> Self {
    Self(id)
  }

  /// The numeric identifier.
  pub const fn id(self) -> u64 {
    self.0
  }
}

/// The store address of a binding: a key in a realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RealmKey {
  /// The key.
  pub key: KeyId,
  /// The realm the binding lives in.
  pub realm: Realm,
}

impl RealmKey {
  /// Create a store address.
  pub const fn new(key: KeyId, realm: Realm) -> Self {
    Self { key, realm }
  }
}

/// A fiber's realm overrides: logical key to realm.
///
/// Keys absent from the map resolve in the diagonal realm.
pub type RealmMap = BTreeMap<KeyId, Realm>;
