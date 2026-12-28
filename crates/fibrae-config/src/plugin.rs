//! Plugin identity, node kinds, registrations, and the plugin registry.

use std::fmt;
use std::str::FromStr;

use crate::schema::PluginSchema;

/// A plugin ID: a dot-separated path of lowercase segments.
///
/// The last segment is the plugin type; preceding segments are its namespace.
/// A KDL node name is one segment, so a node name containing a dot never
/// matches a plugin ID.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PluginId(String);

impl PluginId {
  /// Parse a plugin ID, rejecting invalid and reserved segments.
  pub fn parse(input: &str) -> Result<Self, PluginIdError> {
    if input.is_empty() {
      return Err(PluginIdError::Empty);
    }
    for segment in input.split('.') {
      validate_segment(segment)?;
    }
    Ok(Self(input.to_owned()))
  }

  /// Build a plugin ID from already-split path segments.
  ///
  /// A segment containing a dot is rejected: a dotted node name is one opaque
  /// segment and never a plugin ID.
  pub fn from_segments<S: AsRef<str>>(segments: &[S]) -> Result<Self, PluginIdError> {
    if segments.is_empty() {
      return Err(PluginIdError::Empty);
    }
    let mut parts = Vec::with_capacity(segments.len());
    for segment in segments {
      let segment = segment.as_ref();
      if segment.contains('.') {
        return Err(PluginIdError::InvalidSegment(segment.to_owned()));
      }
      validate_segment(segment)?;
      parts.push(segment);
    }
    Self::parse(&parts.join("."))
  }

  /// The full ID text.
  pub fn as_str(&self) -> &str {
    &self.0
  }

  /// The path segments in order.
  pub fn segments(&self) -> impl Iterator<Item = &str> {
    self.0.split('.')
  }

  /// The final segment, which names the plugin node.
  pub fn node_name(&self) -> &str {
    self.0.rsplit('.').next().unwrap_or(self.0.as_str())
  }

  /// The namespace segments, which are all segments before the node name.
  pub fn namespace_segments(&self) -> impl Iterator<Item = &str> {
    let (namespace, _) = self.0.rsplit_once('.').unwrap_or(("", self.0.as_str()));
    namespace.split('.').filter(|segment| !segment.is_empty())
  }

  /// Whether `self` is a strict segment-prefix of `other`.
  pub fn is_strict_prefix_of(&self, other: &Self) -> bool {
    let own: Vec<&str> = self.segments().collect();
    let other_segments: Vec<&str> = other.segments().collect();
    own.len() < other_segments.len() && other_segments[..own.len()] == own[..]
  }

  /// Whether the two IDs are equal or one is a segment-prefix of the other.
  pub fn shares_prefix_with(&self, other: &Self) -> bool {
    self == other || self.is_strict_prefix_of(other) || other.is_strict_prefix_of(self)
  }
}

fn validate_segment(segment: &str) -> Result<(), PluginIdError> {
  if segment.is_empty() {
    return Err(PluginIdError::EmptySegment);
  }
  if segment == "version" || segment == "include" {
    return Err(PluginIdError::ReservedSegment(segment.to_owned()));
  }
  let mut bytes = segment.bytes();
  let first_is_valid = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
  let rest_is_valid = bytes
    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_');
  if first_is_valid && rest_is_valid {
    Ok(())
  } else {
    Err(PluginIdError::InvalidSegment(segment.to_owned()))
  }
}

impl fmt::Display for PluginId {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.0)
  }
}

impl FromStr for PluginId {
  type Err = PluginIdError;

  fn from_str(input: &str) -> Result<Self, Self::Err> {
    Self::parse(input)
  }
}

impl TryFrom<&str> for PluginId {
  type Error = PluginIdError;

  fn try_from(input: &str) -> Result<Self, Self::Error> {
    Self::parse(input)
  }
}

impl AsRef<str> for PluginId {
  fn as_ref(&self) -> &str {
    &self.0
  }
}

/// Why a plugin ID was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginIdError {
  /// The ID was empty.
  Empty,
  /// A dot-separated segment was empty.
  EmptySegment,
  /// A segment used a reserved name (`version` or `include`).
  ReservedSegment(String),
  /// A segment did not match the lowercase segment grammar.
  InvalidSegment(String),
}

impl PluginIdError {
  /// Stable machine-readable code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Empty => "empty",
      Self::EmptySegment => "empty_segment",
      Self::ReservedSegment(_) => "reserved_segment",
      Self::InvalidSegment(_) => "invalid_segment",
    }
  }
}

impl fmt::Display for PluginIdError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => formatter.write_str("plugin ID is empty"),
      Self::EmptySegment => formatter.write_str("plugin ID has an empty segment"),
      Self::ReservedSegment(segment) => {
        write!(formatter, "plugin ID segment `{segment}` is reserved")
      }
      Self::InvalidSegment(segment) => write!(
        formatter,
        "plugin ID segment `{segment}` must start with a lowercase ASCII letter and use lowercase ASCII letters, digits, `-`, and `_`"
      ),
    }
  }
}

impl std::error::Error for PluginIdError {}

/// How a plugin node declares instances in configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum NodeKind {
  /// One implicit instance with no instance ID.
  Singleton,
  /// Several named instances; the first positional argument is the instance ID.
  Dictionary,
  /// An ordered list of instances with no instance ID.
  Array,
}

/// How a provider applies a configuration change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum UpdateMode {
  /// Apply the configuration in place through the provider's configuration operation.
  InPlace,
  /// Apply the configuration through the provider's reload boundary.
  #[default]
  Reload,
}

/// A required plugin dependency.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PluginDependency {
  /// Required plugin ID.
  pub id: PluginId,
  /// Version requirement satisfied by the effective provider's artifact version.
  pub requirement: String,
}

/// One plugin's descriptor as supplied to configuration composition.
#[derive(Clone, Debug, PartialEq)]
pub struct PluginRegistration {
  /// Plugin ID.
  pub id: PluginId,
  /// Node kind, when a provider candidate supplies one.
  pub node_kind: Option<NodeKind>,
  /// Configuration schema, when a provider candidate supplies one.
  pub schema: Option<PluginSchema>,
  /// Required plugin dependencies.
  pub dependencies: Vec<PluginDependency>,
  /// Conflicting plugin IDs.
  pub conflicts: Vec<PluginId>,
}

impl PluginRegistration {
  /// Start a registration for a plugin ID.
  pub fn new(id: impl AsRef<str>) -> Result<Self, PluginIdError> {
    Ok(Self {
      id: PluginId::parse(id.as_ref())?,
      node_kind: None,
      schema: None,
      dependencies: Vec::new(),
      conflicts: Vec::new(),
    })
  }
}

#[cfg(feature = "serde")]
mod serde_impls {
  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  use super::PluginId;

  impl Serialize for PluginId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.serialize_str(self.as_str())
    }
  }

  impl<'de> Deserialize<'de> for PluginId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      let text = String::deserialize(deserializer)?;
      Self::parse(&text).map_err(serde::de::Error::custom)
    }
  }
}
