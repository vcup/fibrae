//! Format-neutral configuration values, schemas, origins, diagnostics, and edit contracts.
//!
//! The core abstraction is deliberately independent of any configuration file
//! format. Format adapters (KDL, YAML, or a host-supplied store) implement
//! [`ConfigDocument`] and [`ConfigStore`] while preserving their own syntax and
//! whitespace.

use std::fmt;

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
  /// A secret value replaced for display. It carries no original text and
  /// cannot be written back; a document read returns the real value.
  Redacted,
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

  /// Whether this value or any descendant is a display-only redacted scalar.
  pub fn contains_redacted(&self) -> bool {
    match self {
      Self::Redacted => true,
      Self::Sequence(values) => values.iter().any(Self::contains_redacted),
      Self::Mapping(mapping) => mapping.iter().any(|(_, value)| value.contains_redacted()),
      _ => false,
    }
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

/// Stable diagnostic codes used by the generic schema layer.
pub mod codes {
  /// A required field is missing.
  pub const REQUIRED: &str = "required";
  /// A value has the wrong type.
  pub const TYPE: &str = "type";
  /// A mapping contains an unknown key.
  pub const UNKNOWN_FIELD: &str = "unknown_field";
  /// A numeric or string length constraint failed.
  pub const RANGE: &str = "range";
  /// A sequence length constraint failed.
  pub const LENGTH: &str = "length";
}

/// A format-neutral validation diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Diagnostic {
  /// Stable machine-readable code.
  pub code: String,
  /// Human-readable explanation.
  pub message: String,
  /// Path of the offending value.
  pub path: ConfigPath,
  /// Source range, when available.
  pub span: Option<Span>,
  /// Severity.
  pub severity: Severity,
}

impl Diagnostic {
  /// Create an error diagnostic.
  pub fn error(code: impl Into<String>, path: ConfigPath, message: impl Into<String>) -> Self {
    Self {
      code: code.into(),
      message: message.into(),
      path,
      span: None,
      severity: Severity::Error,
    }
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

/// A schema for generic configuration values.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", rename_all = "snake_case"))]
pub enum Schema {
  /// Any value is accepted.
  Any,
  /// Only null is accepted.
  Null,
  /// Only a boolean is accepted.
  Bool,
  /// An integer, optionally bounded.
  Integer {
    /// Inclusive minimum.
    #[cfg_attr(feature = "serde", serde(default))]
    min: Option<i64>,
    /// Inclusive maximum.
    #[cfg_attr(feature = "serde", serde(default))]
    max: Option<i64>,
  },
  /// A float, optionally bounded.
  Float {
    /// Inclusive minimum.
    #[cfg_attr(feature = "serde", serde(default))]
    min: Option<f64>,
    /// Inclusive maximum.
    #[cfg_attr(feature = "serde", serde(default))]
    max: Option<f64>,
  },
  /// A string, optionally bounded by byte length.
  String {
    /// Minimum byte length.
    #[cfg_attr(feature = "serde", serde(default))]
    min_len: Option<usize>,
    /// Maximum byte length.
    #[cfg_attr(feature = "serde", serde(default))]
    max_len: Option<usize>,
  },
  /// A sequence with an item schema and optional length bounds.
  Sequence {
    /// Schema for every item.
    items: Box<Schema>,
    /// Minimum length.
    #[cfg_attr(feature = "serde", serde(default))]
    min_len: Option<usize>,
    /// Maximum length.
    #[cfg_attr(feature = "serde", serde(default))]
    max_len: Option<usize>,
  },
  /// A mapping with declared fields and an unknown-field policy.
  Mapping {
    /// Declared fields.
    #[cfg_attr(feature = "serde", serde(default))]
    fields: Vec<Field>,
    /// Unknown-field policy.
    #[cfg_attr(feature = "serde", serde(default))]
    additional: AdditionalFields,
  },
  /// A value whose shape is intentionally unspecified.
  Opaque,
}

/// A declared mapping field.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Field {
  /// Field name.
  pub name: String,
  /// Field schema.
  pub schema: Schema,
  /// Whether the field must be present.
  #[cfg_attr(feature = "serde", serde(default))]
  pub required: bool,
  /// Whether the value must be redacted in reads and reports.
  #[cfg_attr(feature = "serde", serde(default))]
  pub secret: bool,
  /// Whether lower-priority writers, such as user or environment layers,
  /// must not change this field. Informational for hosts; validation does
  /// not enforce precedence.
  #[cfg_attr(feature = "serde", serde(default))]
  pub protected: bool,
  /// Default value, informational for hosts.
  #[cfg_attr(feature = "serde", serde(default))]
  pub default: Option<Value>,
  /// Human-readable description.
  #[cfg_attr(feature = "serde", serde(default))]
  pub description: Option<String>,
}

impl Field {
  /// A field with no constraints beyond its schema.
  pub fn new(name: impl Into<String>, schema: Schema) -> Self {
    Self {
      name: name.into(),
      schema,
      required: false,
      secret: false,
      protected: false,
      default: None,
      description: None,
    }
  }

  /// Mark the field required.
  pub fn required(mut self) -> Self {
    self.required = true;
    self
  }

  /// Mark the field secret.
  pub fn secret(mut self) -> Self {
    self.secret = true;
    self
  }

  /// Mark the field protected from lower-priority writers.
  pub fn protected(mut self) -> Self {
    self.protected = true;
    self
  }
}

/// Policy for mapping keys that are not declared as fields.
#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum AdditionalFields {
  /// Accept and ignore unknown keys.
  #[default]
  Allow,
  /// Report unknown keys.
  Deny,
  /// Validate unknown values against a schema.
  Schema(Box<Schema>),
}

impl Schema {
  /// Validate a value, returning generic diagnostics.
  pub fn validate(&self, value: &Value) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    validate_at(self, value, &ConfigPath::empty(), &mut diagnostics);
    diagnostics
  }

  /// Redact values declared secret by this schema.
  pub fn redact(&self, value: &Value) -> Value {
    match (self, value) {
      (Self::Mapping { fields, .. }, Value::Mapping(mapping)) => {
        let mut redacted = Mapping::new();
        for (key, value) in mapping.iter() {
          if let Some(field) = fields.iter().find(|field| field.name == key) {
            if field.secret {
              redacted.insert(key, Value::Redacted);
            } else {
              redacted.insert(key, field.schema.redact(value));
            }
          } else {
            redacted.insert(key, value.clone());
          }
        }
        Value::Mapping(redacted)
      }
      (Self::Sequence { items, .. }, Value::Sequence(values)) => {
        Value::Sequence(values.iter().map(|value| items.redact(value)).collect())
      }
      _ => value.clone(),
    }
  }
}

fn validate_at(
  schema: &Schema,
  value: &Value,
  path: &ConfigPath,
  diagnostics: &mut Vec<Diagnostic>,
) {
  if matches!(value, Value::Redacted) {
    // A redacted scalar stands for a value the schema already accepted.
    // It carries no text to validate and is never written back.
    return;
  }
  match schema {
    Schema::Any | Schema::Opaque => {}
    Schema::Null => {
      if !matches!(value, Value::Null) {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected null",
        ));
      }
    }
    Schema::Bool => {
      if !matches!(value, Value::Bool(_)) {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected boolean",
        ));
      }
    }
    Schema::Integer { min, max } => {
      let Value::Integer(number) = value else {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected integer",
        ));
        return;
      };
      if min.is_some_and(|min| *number < min) || max.is_some_and(|max| *number > max) {
        diagnostics.push(Diagnostic::error(
          codes::RANGE,
          path.clone(),
          "integer is outside the allowed range",
        ));
      }
    }
    Schema::Float { min, max } => {
      let number = match value {
        Value::Float(number) => *number,
        Value::Integer(number) => *number as f64,
        _ => {
          diagnostics.push(Diagnostic::error(
            codes::TYPE,
            path.clone(),
            "expected number",
          ));
          return;
        }
      };
      if min.is_some_and(|min| number < min) || max.is_some_and(|max| number > max) {
        diagnostics.push(Diagnostic::error(
          codes::RANGE,
          path.clone(),
          "number is outside the allowed range",
        ));
      }
    }
    Schema::String { min_len, max_len } => {
      let Value::String(text) = value else {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected string",
        ));
        return;
      };
      if min_len.is_some_and(|min| text.len() < min) || max_len.is_some_and(|max| text.len() > max)
      {
        diagnostics.push(Diagnostic::error(
          codes::RANGE,
          path.clone(),
          "string length is outside the allowed range",
        ));
      }
    }
    Schema::Sequence {
      items,
      min_len,
      max_len,
    } => {
      let Value::Sequence(values) = value else {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected sequence",
        ));
        return;
      };
      if min_len.is_some_and(|min| values.len() < min)
        || max_len.is_some_and(|max| values.len() > max)
      {
        diagnostics.push(Diagnostic::error(
          codes::LENGTH,
          path.clone(),
          "sequence length is outside the allowed range",
        ));
      }
      for (index, item) in values.iter().enumerate() {
        validate_at(items, item, &path.clone().then_index(index), diagnostics);
      }
    }
    Schema::Mapping { fields, additional } => {
      let Value::Mapping(mapping) = value else {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected mapping",
        ));
        return;
      };
      for field in fields {
        match mapping.get(&field.name) {
          Some(field_value) => {
            validate_at(
              &field.schema,
              field_value,
              &path.clone().then_key(&field.name),
              diagnostics,
            );
          }
          None if field.required => diagnostics.push(Diagnostic::error(
            codes::REQUIRED,
            path.clone().then_key(&field.name),
            format!("required field `{}` is missing", field.name),
          )),
          None => {}
        }
      }
      for (key, unknown) in mapping.iter() {
        if fields.iter().any(|field| field.name == key) {
          continue;
        }
        match additional {
          AdditionalFields::Allow => {}
          AdditionalFields::Deny => diagnostics.push(Diagnostic::error(
            codes::UNKNOWN_FIELD,
            path.clone().then_key(key),
            format!("unknown field `{key}`"),
          )),
          AdditionalFields::Schema(schema) => {
            validate_at(schema, unknown, &path.clone().then_key(key), diagnostics);
          }
        }
      }
    }
  }
}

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
        // A redacted scalar is display-only. It serializes as the marker
        // string so reports and diagnostics never expose a secret, and a
        // deserializer produces a plain string (see `Schema::redact`).
        Self::Redacted => serializer.serialize_str("<redacted>"),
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
  fn validation_reports_required_unknown_and_type_errors() {
    let schema = Schema::Mapping {
      fields: vec![
        Field::new(
          "name",
          Schema::String {
            min_len: None,
            max_len: None,
          },
        )
        .required(),
        Field::new(
          "count",
          Schema::Integer {
            min: Some(0),
            max: None,
          },
        ),
      ],
      additional: AdditionalFields::Deny,
    };
    let value = mapping(vec![
      ("count", Value::String("not an integer".into())),
      ("extra", Value::Null),
    ]);
    let diagnostics = schema.validate(&value);
    assert!(
      diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == codes::REQUIRED)
    );
    assert!(
      diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == codes::TYPE)
    );
    assert!(
      diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == codes::UNKNOWN_FIELD)
    );
  }

  #[test]
  fn secrets_are_redacted_recursively() {
    let schema = Schema::Mapping {
      fields: vec![
        Field::new(
          "token",
          Schema::String {
            min_len: None,
            max_len: None,
          },
        )
        .secret(),
        Field::new(
          "nested",
          Schema::Mapping {
            fields: vec![
              Field::new(
                "password",
                Schema::String {
                  min_len: None,
                  max_len: None,
                },
              )
              .secret(),
            ],
            additional: AdditionalFields::Allow,
          },
        ),
      ],
      additional: AdditionalFields::Allow,
    };
    let value = mapping(vec![
      ("token", Value::String("hunter2".into())),
      (
        "nested",
        mapping(vec![("password", Value::String("also-secret".into()))]),
      ),
    ]);
    let redacted = schema.redact(&value);
    assert_eq!(
      redacted.get(&ConfigPath::key("token")),
      Ok(&Value::Redacted)
    );
    assert_eq!(
      redacted.get(&ConfigPath::keys(["nested", "password"])),
      Ok(&Value::Redacted)
    );
    assert!(redacted.contains_redacted());
    assert!(!value.contains_redacted());
    // A redacted scalar stands for a value the schema already accepted, so a
    // report can be validated again without a false type error.
    assert!(schema.validate(&redacted).is_empty());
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
  fn schema_and_values_round_trip_through_serde_json() {
    let schema = Schema::Mapping {
      fields: vec![
        Field::new(
          "port",
          Schema::Integer {
            min: Some(1),
            max: Some(65535),
          },
        )
        .required(),
      ],
      additional: AdditionalFields::Deny,
    };
    let json = serde_json::to_string(&schema).expect("schema serializes");
    let decoded: Schema = serde_json::from_str(&json).expect("schema deserializes");
    assert_eq!(decoded, schema);

    let value = mapping(vec![("port", Value::Integer(8080))]);
    let json = serde_json::to_string(&value).expect("value serializes");
    let decoded: Value = serde_json::from_str(&json).expect("value deserializes");
    assert_eq!(decoded, value);

    // A redacted scalar serializes as the marker string and deserializes as a
    // plain string; it never round-trips back into a secret value.
    assert_eq!(
      serde_json::to_string(&Value::Redacted).expect("redacted serializes"),
      "\"<redacted>\""
    );
    assert_eq!(
      serde_json::from_str::<Value>("\"<redacted>\"").expect("marker deserializes"),
      Value::String("<redacted>".into())
    );

    let edit = ConfigEdit::set(ConfigPath::keys(["nested", "port"]), Value::Integer(8080));
    let json = serde_json::to_string(&edit).expect("edit serializes");
    assert!(json.contains("\"edit\":\"set\""), "{json}");
    let decoded: ConfigEdit = serde_json::from_str(&json).expect("edit deserializes");
    assert_eq!(decoded, edit);

    // Protected is informational and optional in serialized schemas. Older
    // manifests without the flag still deserialize, and a protected field
    // round-trips without changing validation.
    let legacy: Field =
      serde_json::from_str("{\"name\":\"port\",\"schema\":{\"type\":\"integer\"}}")
        .expect("legacy field deserializes");
    assert!(!legacy.protected);
    let protected = Field::new(
      "name",
      Schema::String {
        min_len: None,
        max_len: None,
      },
    )
    .protected();
    let json = serde_json::to_string(&protected).expect("protected field serializes");
    assert!(json.contains("\"protected\":true"), "{json}");
    let decoded: Field = serde_json::from_str(&json).expect("protected field deserializes");
    assert_eq!(decoded, protected);
  }
}
