//! Plugin registry: which paths are instances, namespaces, or opaque nodes.

use std::collections::BTreeMap;
use std::fmt;

use crate::plugin::{NodeKind, PluginId, PluginRegistration};
use crate::schema::{PluginSchema, SchemaError};

/// How a configuration path is classified against the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeClass {
  /// The path names a registered plugin ID.
  Instance {
    /// Registered plugin ID.
    plugin_id: PluginId,
    /// Node kind, when a provider candidate supplies one.
    node_kind: Option<NodeKind>,
  },
  /// The path is a segment-prefix of at least one registered plugin ID.
  Namespace,
  /// The path is neither a plugin ID nor a namespace; its subtree is opaque.
  Opaque,
}

/// Why a registration was rejected.
#[derive(Clone, Debug, PartialEq)]
pub enum RegistryError {
  /// An ID was invalid.
  InvalidId {
    /// Offending ID text.
    id: String,
    /// Parse error.
    error: crate::PluginIdError,
  },
  /// Two registrations declare the same ID with different node kinds.
  NodeKindConflict {
    /// Plugin ID.
    id: PluginId,
    /// Already registered kind.
    existing: NodeKind,
    /// Newly declared kind.
    conflicting: NodeKind,
  },
  /// One plugin ID is a segment-prefix of another.
  PrefixConflict {
    /// Shorter ID.
    shorter: PluginId,
    /// Longer ID.
    longer: PluginId,
  },
  /// A schema is invalid.
  InvalidSchema(SchemaError),
}

impl RegistryError {
  /// Stable machine-readable code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::InvalidId { .. } => "invalid_id",
      Self::NodeKindConflict { .. } => "node_kind_conflict",
      Self::PrefixConflict { .. } => "prefix_conflict",
      Self::InvalidSchema(_) => "invalid_schema",
    }
  }
}

impl fmt::Display for RegistryError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidId { id, error } => write!(formatter, "invalid plugin ID `{id}`: {error}"),
      Self::NodeKindConflict {
        id,
        existing,
        conflicting,
      } => write!(
        formatter,
        "plugin `{id}` was declared as both {existing:?} and {conflicting:?}"
      ),
      Self::PrefixConflict { shorter, longer } => write!(
        formatter,
        "plugin ID `{shorter}` is a namespace prefix of `{longer}`"
      ),
      Self::InvalidSchema(error) => write!(formatter, "invalid plugin schema: {error}"),
    }
  }
}

impl std::error::Error for RegistryError {}

impl From<SchemaError> for RegistryError {
  fn from(error: SchemaError) -> Self {
    Self::InvalidSchema(error)
  }
}

/// What the registry knows about one plugin ID.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
  node_kind: Option<NodeKind>,
  schema: Option<PluginSchema>,
}

/// The set of registered plugin IDs and their schemas.
///
/// The registry is the format-neutral input to configuration composition: it
/// classifies paths, validates schemas, and reports missing plugin IDs. It
/// does not depend on a loader, artifacts, or any format parser.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PluginRegistry {
  entries: BTreeMap<PluginId, Entry>,
}

impl PluginRegistry {
  /// Build a registry from registrations, rejecting conflicts and invalid schemas.
  pub fn new(
    registrations: impl IntoIterator<Item = PluginRegistration>,
  ) -> Result<Self, RegistryError> {
    let mut registry = Self::default();
    for registration in registrations {
      registry.register(registration)?;
    }
    Ok(registry)
  }

  /// Add one registration, rejecting conflicts and invalid schemas.
  ///
  /// Dependency IDs are registered too, with no node kind or schema when no
  /// provider candidate supplies them. They follow the same prefix and
  /// node-kind rules as any other ID. A rejected registration leaves the
  /// registry unchanged.
  pub fn register(&mut self, registration: PluginRegistration) -> Result<(), RegistryError> {
    let PluginRegistration {
      id,
      node_kind,
      schema,
      dependencies,
      conflicts: _,
    } = registration;
    if let Some(schema) = &schema {
      schema.validate_structure()?;
    }
    let mut next = self.clone();
    for dependency in &dependencies {
      if dependency.id != id {
        next.register_entry(dependency.id.clone(), None, None)?;
      }
    }
    next.register_entry(id, node_kind, schema)?;
    *self = next;
    Ok(())
  }

  fn register_entry(
    &mut self,
    id: PluginId,
    node_kind: Option<NodeKind>,
    schema: Option<PluginSchema>,
  ) -> Result<(), RegistryError> {
    if let Some(existing) = self.entries.get_mut(&id) {
      if let (Some(existing_kind), Some(kind)) = (existing.node_kind, node_kind)
        && existing_kind != kind
      {
        return Err(RegistryError::NodeKindConflict {
          id,
          existing: existing_kind,
          conflicting: kind,
        });
      }
      if existing.node_kind.is_none() {
        existing.node_kind = node_kind;
      }
      if schema.is_some() {
        existing.schema = schema;
      }
      return Ok(());
    }
    for other in self.entries.keys() {
      if id.is_strict_prefix_of(other) {
        return Err(RegistryError::PrefixConflict {
          shorter: id,
          longer: other.clone(),
        });
      }
      if other.is_strict_prefix_of(&id) {
        return Err(RegistryError::PrefixConflict {
          shorter: other.clone(),
          longer: id,
        });
      }
    }
    self.entries.insert(id, Entry { node_kind, schema });
    Ok(())
  }

  /// Classify a node path as an instance, a namespace, or opaque.
  ///
  /// A path segment containing a dot is one opaque segment and matches no
  /// plugin ID. An empty path is the root namespace.
  pub fn classify<S: AsRef<str>>(&self, segments: &[S]) -> NodeClass {
    if segments.is_empty() {
      return NodeClass::Namespace;
    }
    if segments
      .iter()
      .any(|segment| segment.as_ref().contains('.'))
    {
      return NodeClass::Opaque;
    }
    let Ok(id) = PluginId::from_segments(segments) else {
      return NodeClass::Opaque;
    };
    if let Some(entry) = self.entries.get(&id) {
      return NodeClass::Instance {
        plugin_id: id,
        node_kind: entry.node_kind,
      };
    }
    if self
      .entries
      .keys()
      .any(|registered| id.is_strict_prefix_of(registered))
    {
      return NodeClass::Namespace;
    }
    NodeClass::Opaque
  }

  /// The schema for a registered plugin ID, if one is registered.
  pub fn schema(&self, id: &PluginId) -> Option<&PluginSchema> {
    self.entries.get(id).and_then(|entry| entry.schema.as_ref())
  }

  /// The node kind for a registered plugin ID, if one is declared.
  pub fn node_kind(&self, id: &PluginId) -> Option<NodeKind> {
    self.entries.get(id).and_then(|entry| entry.node_kind)
  }

  /// Whether the ID is registered, either as a plugin or as a dependency.
  pub fn contains(&self, id: &PluginId) -> bool {
    self.entries.contains_key(id)
  }

  /// All registered IDs in sorted order.
  pub fn ids(&self) -> impl Iterator<Item = &PluginId> {
    self.entries.keys()
  }

  /// The missing plugin ID named by a topmost opaque path, when the path is a
  /// syntactically valid plugin ID. A path with an invalid segment, such as a
  /// node name containing a dot, names no plugin.
  pub fn missing_plugin_path<S: AsRef<str>>(&self, segments: &[S]) -> Option<PluginId> {
    if segments.is_empty() {
      return None;
    }
    if segments
      .iter()
      .any(|segment| segment.as_ref().contains('.'))
    {
      return None;
    }
    let id = PluginId::from_segments(segments).ok()?;
    if self.entries.contains_key(&id) {
      return None;
    }
    if self
      .entries
      .keys()
      .any(|registered| id.is_strict_prefix_of(registered))
    {
      return None;
    }
    Some(id)
  }
}
