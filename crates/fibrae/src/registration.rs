//! Owning registration tokens.

/// An owning token for one installed effect or catalog entry.
///
/// The token names exactly the installation that produced it: removing the
/// entry removes that entry, never a value or a position. The kernel issues
/// tokens for bindings, subscriptions, and tasks; domain brokers issue them for
/// catalog entries. The token does not itself perform removal; the owning
/// effect's inverse does, and the token lets callers name the installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Registration(u64);

impl Registration {
  /// Create a registration token from a unique identifier.
  pub const fn new(id: u64) -> Self {
    Self(id)
  }

  /// The unique identifier of the installation.
  pub const fn id(self) -> u64 {
    self.0
  }
}
