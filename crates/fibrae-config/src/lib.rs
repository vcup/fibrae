//! Format-neutral configuration values, plugin schemas, registry, secrets,
//! hashes, origins, diagnostics, and edit contracts.
//!
//! The core abstraction is deliberately independent of any configuration file
//! format. Format adapters (KDL, YAML, or a host-supplied store) implement
//! [`ConfigDocument`] and [`ConfigStore`] while preserving their own syntax and
//! whitespace.
//!
//! The crate also owns the configuration-side plugin model: [`PluginId`],
//! [`PluginRegistry`], [`PluginSchema`], [`SecretView`], and [`struct@Hash`]. It takes
//! plugin descriptors and schemas as input, so schema validation and registry
//! classification work without loading artifacts or depending on a loader.
//!
//! [`compose`] turns a flat, format-neutral node list plus a [`SourceSet`] and a
//! [`PluginRegistry`] into a [`Composition`]: declaration chains, diagnostics,
//! effective configuration with schema defaults, the source-set and semantic
//! hashes, and semantic diff. [`ConfigurationFormat`] and
//! [`ConfigurationCandidate`] are the seam format adapters implement for
//! structured and raw edits.

use std::fmt;

mod composition;
mod diff;
mod edits;
mod hash;
mod plugin;
mod registry;
mod schema;
mod secret;

pub use composition::{
  Composition, Declaration, DeclarationChain, EffectiveConfiguration, IncludeSite, InstanceValue,
  ParsedNode, ParsedProperty, SourceFile, SourceSet, compose, compose_with_diagnostics,
};
pub use diff::{ChangeKind, SemanticChange, SemanticDiff};
pub use edits::{
  ConfigurationCandidate, ConfigurationFormat, EditChange, EditTarget, FieldAssignment, RawEdit,
  ResolvedEditTarget, SecretEdit, StructuredEdit,
};
pub use hash::{
  Hash, HashError, SECRET_DOMAIN, SEMANTIC_DOMAIN, SOURCE_SET_DOMAIN, SemanticHasher, hash_secret,
  hash_value,
};
pub use plugin::{
  NodeKind, PluginDependency, PluginId, PluginIdError, PluginRegistration, UpdateMode,
};
pub use registry::{NodeClass, PluginRegistry, RegistryError};
pub use schema::{
  AdditionalFields, FieldPlacement, FieldSchema, FormMeta, PluginSchema, SchemaError, SecretMask,
  ValueSchema,
};
pub use secret::SecretView;

/// Byte range in a source document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Span {
  /// First byte offset, inclusive.
  pub start: usize,
  /// Last byte offset, exclusive.
  pub end: usize,
}

/// Where a value came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Origin {
  /// Source name, such as a file path.
  pub source: Option<String>,
  /// Source byte range, when the format can report one.
  pub span: Option<Span>,
}

/// One ordered mapping key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PathSegment {
  /// A mapping key.
  Key(String),
  /// A sequence index.
  Index(usize),
}

/// A path into a generic configuration value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ConfigPath {
  segments: Vec<PathSegment>,
}

impl ConfigPath {
  /// The root path.
  pub fn empty() -> Self {
    Self::default()
  }

  /// Build a path from key segments.
  pub fn keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Self {
    Self {
      segments: keys
        .into_iter()
        .map(|key| PathSegment::Key(key.to_owned()))
        .collect(),
    }
  }

  /// A single-key path.
  pub fn key(key: impl Into<String>) -> Self {
    Self {
      segments: vec![PathSegment::Key(key.into())],
    }
  }

  /// A single-index path.
  pub fn index(index: usize) -> Self {
    Self {
      segments: vec![PathSegment::Index(index)],
    }
  }

  /// Append a key segment.
  pub fn then_key(mut self, key: impl Into<String>) -> Self {
    self.segments.push(PathSegment::Key(key.into()));
    self
  }

  /// Append an index segment.
  pub fn then_index(mut self, index: usize) -> Self {
    self.segments.push(PathSegment::Index(index));
    self
  }

  /// Append every segment of another path.
  pub fn then_path(mut self, other: &Self) -> Self {
    self.segments.extend(other.segments.iter().cloned());
    self
  }

  /// The path segments.
  pub fn segments(&self) -> &[PathSegment] {
    &self.segments
  }

  /// Whether this is the root path.
  pub fn is_empty(&self) -> bool {
    self.segments.is_empty()
  }

  /// The parent path, or `None` for the root.
  pub fn parent(&self) -> Option<Self> {
    (!self.segments.is_empty()).then(|| Self {
      segments: self.segments[..self.segments.len() - 1].to_vec(),
    })
  }

  /// The final segment, if any.
  pub fn last(&self) -> Option<&PathSegment> {
    self.segments.last()
  }
}

impl fmt::Display for ConfigPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if self.segments.is_empty() {
      return f.write_str("<root>");
    }
    for (index, segment) in self.segments.iter().enumerate() {
      match segment {
        PathSegment::Key(key) => {
          if index > 0 {
            f.write_str(".")?;
          }
          f.write_str(key)?;
        }
        PathSegment::Index(position) => write!(f, "[{position}]")?,
      }
    }
    Ok(())
  }
}

/// An ordered generic mapping.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mapping {
  entries: Vec<(String, Value)>,
}

impl Mapping {
  /// An empty mapping.
  pub fn new() -> Self {
    Self::default()
  }

  /// Build a mapping from ordered pairs. Later duplicate keys replace earlier
  /// values in place.
  pub fn from_pairs(pairs: impl IntoIterator<Item = (impl Into<String>, Value)>) -> Self {
    let mut mapping = Self::new();
    for (key, value) in pairs {
      mapping.insert(key, value);
    }
    mapping
  }

  /// Look up a key.
  pub fn get(&self, key: &str) -> Option<&Value> {
    self
      .entries
      .iter()
      .find(|(name, _)| name == key)
      .map(|(_, value)| value)
  }

  /// Look up a key mutably.
  pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
    self
      .entries
      .iter_mut()
      .find(|(name, _)| name == key)
      .map(|(_, value)| value)
  }

  /// Insert or replace a key, preserving the position of an existing key.
  pub fn insert(&mut self, key: impl Into<String>, value: Value) -> Option<Value> {
    let key = key.into();
    if let Some((_, existing)) = self.entries.iter_mut().find(|(name, _)| *name == key) {
      return Some(std::mem::replace(existing, value));
    }
    self.entries.push((key, value));
    None
  }

  /// Remove a key.
  pub fn remove(&mut self, key: &str) -> Option<Value> {
    let position = self.entries.iter().position(|(name, _)| name == key)?;
    Some(self.entries.remove(position).1)
  }

  /// Whether a key exists.
  pub fn contains_key(&self, key: &str) -> bool {
    self.entries.iter().any(|(name, _)| name == key)
  }

  /// Iterate entries in order.
  pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
    self
      .entries
      .iter()
      .map(|(key, value)| (key.as_str(), value))
  }

  /// Iterate entries mutably in order.
  pub fn iter_mut(&mut self) -> impl Iterator<Item = (&str, &mut Value)> {
    self
      .entries
      .iter_mut()
      .map(|(key, value)| (key.as_str(), value))
  }

  /// Number of entries.
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Whether the mapping is empty.
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
}

/// A generic, format-neutral configuration value.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Value {
  /// No value.
  #[default]
  Null,
  /// Boolean.
  Bool(bool),
  /// Signed integer.
  Integer(i64),
  /// Floating-point number.
  Float(f64),
  /// String.
  String(String),
  /// Ordered sequence.
  Sequence(Vec<Value>),
  /// Ordered mapping with string keys.
  Mapping(Mapping),
}

impl Value {
  /// A mapping value.
  pub fn mapping(mapping: Mapping) -> Self {
    Self::Mapping(mapping)
  }

  /// A string value.
  pub fn string(value: impl Into<String>) -> Self {
    Self::String(value.into())
  }

  /// Read a value at a path.
  pub fn get(&self, path: &ConfigPath) -> Result<&Value, ConfigError> {
    let mut current = self;
    for segment in path.segments() {
      current = match (current, segment) {
        (Self::Mapping(mapping), PathSegment::Key(key)) => mapping
          .get(key)
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
        (Self::Sequence(values), PathSegment::Index(index)) => values
          .get(*index)
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
        _ => return Err(ConfigError::NotFound(path.clone())),
      };
    }
    Ok(current)
  }
}

/// Severity of a configuration diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Severity {
  /// The value is invalid.
  Error,
  /// The value is valid but noteworthy.
  Warning,
}

/// Stable diagnostic codes used by configuration, schema, and adapter layers.
pub mod codes {
  /// A required value is missing.
  pub const REQUIRED: &str = "required";
  /// A value has the wrong type.
  pub const TYPE: &str = "type";
  /// A mapping contains an unknown key.
  pub const UNKNOWN_FIELD: &str = "unknown_field";
  /// A numeric or string length constraint failed.
  pub const RANGE: &str = "range";
  /// A sequence length constraint failed.
  pub const LENGTH: &str = "length";
  /// A file header version is missing or unsupported.
  pub const VERSION: &str = "version";
  /// An include path, placement, or target is invalid.
  pub const INCLUDE: &str = "include";
  /// An include cycle was skipped.
  pub const CYCLE: &str = "cycle";
  /// Namespace structure or a namespace marker is invalid.
  pub const NAMESPACE: &str = "namespace";
  /// A node kind or its positional arguments are invalid.
  pub const NODE_KIND: &str = "node_kind";
  /// A dictionary instance ID is invalid.
  pub const INSTANCE: &str = "instance";
  /// A configuration field is invalid.
  pub const FIELD: &str = "field";
  /// One field was written as both a property and a child node.
  pub const BOTH_FORMS: &str = "both_forms";
  /// A secret placeholder or secret edit is invalid.
  pub const SECRET: &str = "secret";
  /// An explicit include path does not exist or is not a file.
  pub const MISSING_FILE: &str = "missing_file";
  /// The include depth limit was exceeded.
  pub const DEPTH: &str = "depth";
  /// A raw secret placeholder was changed without reveal.
  pub const PLACEHOLDER: &str = "placeholder";
  /// A structured edit is invalid for its target.
  pub const INVALID_EDIT: &str = "invalid_edit";
}

/// A format-neutral configuration diagnostic.
///
/// Diagnostics never contain secret values or complete configuration values.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Diagnostic {
  /// Stable machine-readable code.
  pub code: String,
  /// Human-readable explanation.
  pub message: String,
  /// File the diagnostic refers to, when known.
  #[cfg_attr(feature = "serde", serde(default))]
  pub file: Option<std::path::PathBuf>,
  /// Source range, when available.
  #[cfg_attr(feature = "serde", serde(default))]
  pub span: Option<Span>,
  /// Path of the offending value.
  pub path: ConfigPath,
  /// Plugin ID the diagnostic belongs to, when known.
  #[cfg_attr(feature = "serde", serde(default))]
  pub plugin_id: Option<PluginId>,
  /// Severity.
  pub severity: Severity,
}

impl Diagnostic {
  /// Create an error diagnostic.
  pub fn error(code: impl Into<String>, path: ConfigPath, message: impl Into<String>) -> Self {
    Self {
      code: code.into(),
      message: message.into(),
      file: None,
      span: None,
      path,
      plugin_id: None,
      severity: Severity::Error,
    }
  }

  /// Create a warning diagnostic.
  pub fn warning(code: impl Into<String>, path: ConfigPath, message: impl Into<String>) -> Self {
    Self {
      severity: Severity::Warning,
      ..Self::error(code, path, message)
    }
  }

  /// Attach the file the diagnostic refers to.
  pub fn with_file(mut self, file: impl Into<std::path::PathBuf>) -> Self {
    self.file = Some(file.into());
    self
  }

  /// Attach a source span.
  pub fn with_span(mut self, span: Span) -> Self {
    self.span = Some(span);
    self
  }

  /// Attach the plugin ID the diagnostic belongs to.
  pub fn with_plugin_id(mut self, plugin_id: PluginId) -> Self {
    self.plugin_id = Some(plugin_id);
    self
  }
}

/// Generic configuration errors with stable categories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
  /// The source could not be parsed.
  Parse(String),
  /// A path does not exist.
  NotFound(ConfigPath),
  /// The format cannot represent the requested generic operation.
  Unsupported(String),
  /// An edit is invalid for the current value.
  InvalidEdit(String),
  /// An operation failed at the store boundary.
  Io(String),
  /// A schema rejected the value.
  Validation(Vec<Diagnostic>),
}

impl ConfigError {
  /// Stable error code for machine consumers.
  pub fn code(&self) -> &'static str {
    match self {
      Self::Parse(_) => "parse",
      Self::NotFound(_) => "not_found",
      Self::Unsupported(_) => "unsupported",
      Self::InvalidEdit(_) => "invalid_edit",
      Self::Io(_) => "io",
      Self::Validation(_) => "validation",
    }
  }
}

impl fmt::Display for ConfigError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Parse(message) => write!(f, "configuration parse error: {message}"),
      Self::NotFound(path) => write!(f, "configuration path `{path}` was not found"),
      Self::Unsupported(message) => write!(f, "unsupported configuration operation: {message}"),
      Self::InvalidEdit(message) => write!(f, "invalid configuration edit: {message}"),
      Self::Io(message) => write!(f, "configuration I/O error: {message}"),
      Self::Validation(diagnostics) => {
        write!(
          f,
          "configuration validation failed ({} diagnostics)",
          diagnostics.len()
        )
      }
    }
  }
}

impl std::error::Error for ConfigError {}

/// One edit against a generic configuration document.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "edit", rename_all = "snake_case"))]
pub enum ConfigEdit {
  /// Replace a value, creating a missing mapping key.
  Set {
    /// Target path.
    path: ConfigPath,
    /// New value.
    value: Value,
  },
  /// Insert a new mapping key or sequence element.
  Insert {
    /// Target path.
    path: ConfigPath,
    /// New value.
    value: Value,
  },
  /// Remove a mapping key or sequence element.
  Remove {
    /// Target path.
    path: ConfigPath,
  },
  /// Append a value to a sequence.
  Append {
    /// Target path of the sequence.
    path: ConfigPath,
    /// Appended value.
    value: Value,
  },
}

impl ConfigEdit {
  /// A set edit.
  pub fn set(path: ConfigPath, value: Value) -> Self {
    Self::Set { path, value }
  }

  /// An insert edit.
  pub fn insert(path: ConfigPath, value: Value) -> Self {
    Self::Insert { path, value }
  }

  /// A remove edit.
  pub fn remove(path: ConfigPath) -> Self {
    Self::Remove { path }
  }

  /// An append edit.
  pub fn append(path: ConfigPath, value: Value) -> Self {
    Self::Append { path, value }
  }
}

/// Apply generic edits to an in-memory value transactionally.
///
/// The returned value is the edited clone. On error the caller's value is not
/// changed.
pub fn apply_edits(root: &Value, edits: &[ConfigEdit]) -> Result<Value, ConfigError> {
  let mut next = root.clone();
  for edit in edits {
    apply_one(&mut next, edit)?;
  }
  Ok(next)
}

fn apply_one(root: &mut Value, edit: &ConfigEdit) -> Result<(), ConfigError> {
  match edit {
    ConfigEdit::Set { path, value } => {
      if path.is_empty() {
        *root = value.clone();
        return Ok(());
      }
      let parent = path
        .parent()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
      let target = value_at_mut(root, &parent)?;
      let segment = path
        .last()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no final segment".into()))?;
      match (target, segment) {
        (Value::Mapping(mapping), PathSegment::Key(key)) => {
          mapping.insert(key.clone(), value.clone());
          Ok(())
        }
        (Value::Sequence(values), PathSegment::Index(index)) => {
          let Some(slot) = values.get_mut(*index) else {
            return Err(ConfigError::InvalidEdit(format!(
              "sequence index {index} is out of bounds"
            )));
          };
          *slot = value.clone();
          Ok(())
        }
        _ => Err(ConfigError::InvalidEdit(format!(
          "path `{path}` does not identify a mapping key or sequence index"
        ))),
      }
    }
    ConfigEdit::Insert { path, value } => {
      let parent = path
        .parent()
        .ok_or_else(|| ConfigError::InvalidEdit("cannot insert at the root path".into()))?;
      let target = value_at_mut(root, &parent)?;
      let segment = path
        .last()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no final segment".into()))?;
      match (target, segment) {
        (Value::Mapping(mapping), PathSegment::Key(key)) => {
          if mapping.contains_key(key) {
            return Err(ConfigError::InvalidEdit(format!(
              "key `{key}` already exists"
            )));
          }
          mapping.insert(key.clone(), value.clone());
          Ok(())
        }
        (Value::Sequence(values), PathSegment::Index(index)) => {
          if *index > values.len() {
            return Err(ConfigError::InvalidEdit(format!(
              "sequence index {index} is out of bounds"
            )));
          }
          values.insert(*index, value.clone());
          Ok(())
        }
        _ => Err(ConfigError::InvalidEdit(format!(
          "path `{path}` does not identify a mapping key or sequence index"
        ))),
      }
    }
    ConfigEdit::Remove { path } => {
      let parent = path
        .parent()
        .ok_or_else(|| ConfigError::InvalidEdit("cannot remove the root path".into()))?;
      let target = value_at_mut(root, &parent)?;
      let segment = path
        .last()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no final segment".into()))?;
      match (target, segment) {
        (Value::Mapping(mapping), PathSegment::Key(key)) => {
          mapping
            .remove(key)
            .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
          Ok(())
        }
        (Value::Sequence(values), PathSegment::Index(index)) => {
          if *index >= values.len() {
            return Err(ConfigError::NotFound(path.clone()));
          }
          values.remove(*index);
          Ok(())
        }
        _ => Err(ConfigError::NotFound(path.clone())),
      }
    }
    ConfigEdit::Append { path, value } => {
      let target = value_at_mut(root, path)?;
      let Value::Sequence(values) = target else {
        return Err(ConfigError::InvalidEdit(format!(
          "path `{path}` is not a sequence"
        )));
      };
      values.push(value.clone());
      Ok(())
    }
  }
}

fn value_at_mut<'a>(root: &'a mut Value, path: &ConfigPath) -> Result<&'a mut Value, ConfigError> {
  let mut current = root;
  for segment in path.segments() {
    current = match (current, segment) {
      (Value::Mapping(mapping), PathSegment::Key(key)) => mapping
        .get_mut(key)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
      (Value::Sequence(values), PathSegment::Index(index)) => values
        .get_mut(*index)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
      _ => return Err(ConfigError::NotFound(path.clone())),
    };
  }
  Ok(current)
}

/// Identifies the document a format store should open for one owner.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigBinding {
  /// Stable owner identity, usually an artifact ID.
  pub owner: String,
}

impl ConfigBinding {
  /// Bind to an owner.
  pub fn new(owner: impl Into<String>) -> Self {
    Self {
      owner: owner.into(),
    }
  }
}

/// A parsed configuration document with format-preserving edits.
pub trait ConfigDocument {
  /// Read a generic value at a path.
  fn read(&self, path: &ConfigPath) -> Result<Value, ConfigError>;
  /// Source origin for a path, when the format can report one.
  fn origin(&self, path: &ConfigPath) -> Option<Origin>;
  /// Apply edits transactionally. On error the document is unchanged.
  fn apply(&mut self, edits: &[ConfigEdit]) -> Result<(), ConfigError>;
  /// Render the current document.
  fn render(&self) -> String;
}

/// A format-owned configuration store.
pub trait ConfigStore: Send + Sync {
  /// Open the document bound to an owner. A missing document opens as an
  /// empty document; saving creates it.
  fn open(&self, binding: &ConfigBinding) -> Result<Box<dyn ConfigDocument>, ConfigError>;
  /// Atomically save the document bound to an owner.
  fn save(&self, binding: &ConfigBinding, document: &dyn ConfigDocument)
  -> Result<(), ConfigError>;
}

#[cfg(feature = "serde")]
mod serde_impls {
  use serde::de::{MapAccess, Visitor};
  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  use super::{Mapping, Value};

  impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      match self {
        Self::Null => serializer.serialize_unit(),
        Self::Bool(value) => serializer.serialize_bool(*value),
        Self::Integer(value) => serializer.serialize_i64(*value),
        Self::Float(value) => serializer.serialize_f64(*value),
        Self::String(value) => serializer.serialize_str(value),
        Self::Sequence(values) => values.serialize(serializer),
        Self::Mapping(mapping) => mapping.serialize(serializer),
      }
    }
  }

  impl Serialize for Mapping {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeMap;
      let mut map = serializer.serialize_map(Some(self.len()))?;
      for (key, value) in self.iter() {
        map.serialize_entry(key, value)?;
      }
      map.end()
    }
  }

  impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct ValueVisitor;
      impl<'de> Visitor<'de> for ValueVisitor {
        type Value = Value;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          formatter.write_str("a generic configuration value")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
          Ok(Value::Null)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
          Ok(Value::Null)
        }
        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
          Ok(Value::Bool(value))
        }
        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
          Ok(Value::Integer(value))
        }
        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
          Ok(Value::Integer(value as i64))
        }
        fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> {
          Ok(Value::Float(value))
        }
        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
          Ok(Value::String(value.to_owned()))
        }
        fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
          Ok(Value::String(value))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
          self,
          mut access: A,
        ) -> Result<Self::Value, A::Error> {
          let mut values = Vec::new();
          while let Some(value) = access.next_element()? {
            values.push(value);
          }
          Ok(Value::Sequence(values))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
          let mut mapping = Mapping::new();
          while let Some((key, value)) = access.next_entry::<String, Value>()? {
            mapping.insert(key, value);
          }
          Ok(Value::Mapping(mapping))
        }
      }
      deserializer.deserialize_any(ValueVisitor)
    }
  }

  impl<'de> Deserialize<'de> for Mapping {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      let value = Value::deserialize(deserializer)?;
      match value {
        Value::Mapping(mapping) => Ok(mapping),
        _ => Err(serde::de::Error::custom("expected a mapping")),
      }
    }
  }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert on fixture data")]
mod tests {
  use super::*;

  fn mapping(pairs: Vec<(&str, Value)>) -> Value {
    Value::Mapping(Mapping::from_pairs(pairs))
  }

  #[test]
  fn edits_set_insert_append_remove_and_roll_back() {
    let root = mapping(vec![
      ("name", Value::String("demo".into())),
      ("items", Value::Sequence(vec![Value::Integer(1)])),
    ]);
    let edited = apply_edits(
      &root,
      &[
        ConfigEdit::set(ConfigPath::keys(["name"]), Value::String("changed".into())),
        ConfigEdit::set(ConfigPath::keys(["new"]), Value::Bool(true)),
        ConfigEdit::insert(ConfigPath::keys(["items"]).then_index(0), Value::Integer(0)),
        ConfigEdit::append(ConfigPath::keys(["items"]), Value::Integer(2)),
        ConfigEdit::remove(ConfigPath::keys(["items"]).then_index(1)),
      ],
    )
    .expect("valid edits");
    assert_eq!(
      edited.get(&ConfigPath::key("name")),
      Ok(&Value::String("changed".into()))
    );
    assert_eq!(edited.get(&ConfigPath::key("new")), Ok(&Value::Bool(true)));
    assert_eq!(
      edited.get(&ConfigPath::keys(["items"]).then_index(0)),
      Ok(&Value::Integer(0))
    );
    assert_eq!(
      edited.get(&ConfigPath::keys(["items"]).then_index(1)),
      Ok(&Value::Integer(2))
    );

    let original = root.clone();
    assert!(
      apply_edits(
        &root,
        &[
          ConfigEdit::set(ConfigPath::key("name"), Value::Bool(false)),
          ConfigEdit::remove(ConfigPath::key("missing")),
        ],
      )
      .is_err()
    );
    assert_eq!(
      root, original,
      "failed transactions must not mutate the input"
    );
  }

  #[test]
  fn insert_rejects_existing_keys_and_remove_missing_paths() {
    let root = mapping(vec![("a", Value::Integer(1))]);
    assert!(matches!(
      apply_edits(
        &root,
        &[ConfigEdit::insert(ConfigPath::key("a"), Value::Integer(2))]
      ),
      Err(ConfigError::InvalidEdit(_))
    ));
    assert!(matches!(
      apply_edits(&root, &[ConfigEdit::remove(ConfigPath::key("missing"))]),
      Err(ConfigError::NotFound(_))
    ));
  }

  #[test]
  fn paths_display_and_parents_are_stable() {
    let path = ConfigPath::key("servers").then_index(2).then_key("host");
    assert_eq!(path.to_string(), "servers[2].host");
    assert_eq!(
      path.parent().map(|path| path.to_string()),
      Some("servers[2]".into())
    );
    assert!(ConfigPath::empty().parent().is_none());
  }

  #[cfg(feature = "serde")]
  #[test]
  fn values_and_edits_round_trip_through_serde_json() {
    let value = mapping(vec![("port", Value::Integer(8080))]);
    let json = serde_json::to_string(&value).expect("value serializes");
    let decoded: Value = serde_json::from_str(&json).expect("value deserializes");
    assert_eq!(decoded, value);

    let edit = ConfigEdit::set(ConfigPath::keys(["nested", "port"]), Value::Integer(8080));
    let json = serde_json::to_string(&edit).expect("edit serializes");
    assert!(json.contains("\"edit\":\"set\""), "{json}");
    let decoded: ConfigEdit = serde_json::from_str(&json).expect("edit deserializes");
    assert_eq!(decoded, edit);
  }
}
