//! Secret views: masked reads with explicit reveal.

use std::fmt;

use crate::{PluginSchema, Value};

/// A configuration value read through the secret boundary.
///
/// A view carries the masked value for ordinary reads and, only when the
/// caller asked to reveal, the raw value. `Debug` and `Display` always show
/// the masked form, so logging a view never exposes secret text.
#[derive(Clone, PartialEq)]
pub struct SecretView {
  masked: Value,
  revealed: Option<Value>,
}

impl SecretView {
  /// A masked view that carries no raw value.
  pub fn masked(value: Value) -> Self {
    Self {
      masked: value,
      revealed: None,
    }
  }

  /// A revealed view that carries both the masked and the raw value.
  pub fn revealed(masked: Value, raw: Value) -> Self {
    Self {
      masked,
      revealed: Some(raw),
    }
  }

  /// The masked value.
  pub fn masked_value(&self) -> &Value {
    &self.masked
  }

  /// The raw value, only when the view was constructed with reveal.
  pub fn revealed_value(&self) -> Option<&Value> {
    self.revealed.as_ref()
  }

  /// Whether the view carries the raw value.
  pub fn is_revealed(&self) -> bool {
    self.revealed.is_some()
  }

  /// Consume the view and return the masked value.
  pub fn into_masked(self) -> Value {
    self.masked
  }

  /// Consume the view and return the raw value when revealed.
  pub fn into_revealed(self) -> Option<Value> {
    self.revealed
  }
}

impl PluginSchema {
  /// Read a value as a secret view: masked by default, raw when `reveal`.
  pub fn view(&self, value: &Value, reveal: bool) -> SecretView {
    let masked = self.mask(value);
    if reveal {
      SecretView::revealed(masked, value.clone())
    } else {
      SecretView::masked(masked)
    }
  }
}

impl fmt::Debug for SecretView {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("SecretView")
      .field("masked", &self.masked)
      .field("revealed", &self.revealed.is_some())
      .finish()
  }
}

impl fmt::Display for SecretView {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(formatter, "{:?}", self.masked)
  }
}
