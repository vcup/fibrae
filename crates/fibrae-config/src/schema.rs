//! Plugin configuration schemas, defaults, validation, and secret masking.

use std::fmt;

use crate::{ConfigPath, Diagnostic, Mapping, Value, codes};

/// A plugin's configuration schema: the fields of one plugin node's mapping.
#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PluginSchema {
  /// Declared fields in display order.
  #[cfg_attr(feature = "serde", serde(default))]
  pub fields: Vec<FieldSchema>,
  /// Policy for keys that are not declared fields.
  #[cfg_attr(feature = "serde", serde(default))]
  pub additional: AdditionalFields,
}

impl PluginSchema {
  /// A schema with declared fields and an unknown-field policy.
  pub fn new(fields: Vec<FieldSchema>, additional: AdditionalFields) -> Self {
    Self { fields, additional }
  }

  /// The field with the given name, if declared.
  pub fn field(&self, name: &str) -> Option<&FieldSchema> {
    self.fields.iter().find(|field| field.name == name)
  }

  /// The effective value of a mapping: explicit values overlaid on defaults.
  ///
  /// Missing fields take their schema default; explicit mapping values are
  /// merged into mapping defaults key-wise recursively; sequences and scalars
  /// replace defaults. Unknown explicit keys are preserved.
  pub fn apply_defaults(&self, value: &Value) -> Value {
    match value {
      Value::Mapping(mapping) => self.apply_mapping_defaults(mapping),
      _ => value.clone(),
    }
  }

  fn apply_mapping_defaults(&self, explicit: &Mapping) -> Value {
    let mut mapping = Mapping::new();
    for field in &self.fields {
      let value = match explicit.get(&field.name) {
        Some(value) => match (&field.schema, value) {
          (ValueSchema::Mapping { fields, additional }, Value::Mapping(nested)) => PluginSchema {
            fields: fields.clone(),
            additional: additional.clone(),
          }
          .apply_mapping_defaults(nested),
          _ => value.clone(),
        },
        None => default_for_field(field),
      };
      mapping.insert(field.name.clone(), value);
    }
    for (key, value) in explicit.iter() {
      if !self.fields.iter().any(|field| field.name == key) {
        mapping.insert(key.to_owned(), value.clone());
      }
    }
    Value::Mapping(mapping)
  }

  /// The schema defaults as a mapping, with nested mapping defaults filled in.
  pub fn default_value(&self) -> Value {
    let mut mapping = Mapping::new();
    for field in &self.fields {
      mapping.insert(field.name.clone(), default_for_field(field));
    }
    Value::Mapping(mapping)
  }

  /// Validate a value against this schema without filling defaults.
  ///
  /// Diagnostics carry paths and stable codes, never values.
  pub fn validate(&self, value: &Value) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    validate_mapping(self, value, &ConfigPath::empty(), &mut diagnostics);
    diagnostics
  }

  /// Return a masked copy of a value, replacing secret fields with their
  /// configured mask. Non-secret fields are unchanged.
  pub fn mask(&self, value: &Value) -> Value {
    match value {
      Value::Mapping(mapping) => {
        let mut masked = Mapping::new();
        for (key, value) in mapping.iter() {
          match self.field(key) {
            Some(field) if field.secret => {
              masked.insert(key, mask_secret_value(value, &field.mask));
            }
            Some(field) => {
              masked.insert(key, mask_against(&field.schema, value));
            }
            None => {
              masked.insert(key, value.clone());
            }
          }
        }
        Value::Mapping(masked)
      }
      _ => value.clone(),
    }
  }

  /// Check that the schema is well formed: unique field names, valid
  /// placements, valid masks, and defaults that match their schemas.
  pub fn validate_structure(&self) -> Result<(), SchemaError> {
    let mut seen = Vec::with_capacity(self.fields.len());
    for field in &self.fields {
      if field.name.is_empty() {
        return Err(SchemaError::InvalidField {
          field: field.name.clone(),
          message: "field name must not be empty".into(),
        });
      }
      if seen.contains(&field.name.as_str()) {
        return Err(SchemaError::DuplicateField {
          field: field.name.clone(),
        });
      }
      seen.push(field.name.as_str());
      field.validate_structure()?;
    }
    validate_additional(&self.additional)?;
    Ok(())
  }
}

fn default_for_field(field: &FieldSchema) -> Value {
  match (&field.schema, &field.default) {
    (ValueSchema::Mapping { fields, additional }, Value::Mapping(defaults)) => PluginSchema {
      fields: fields.clone(),
      additional: additional.clone(),
    }
    .apply_mapping_defaults(defaults),
    _ => field.default.clone(),
  }
}

/// A declared field of a plugin configuration mapping.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct FieldSchema {
  /// Field name.
  pub name: String,
  /// Value schema.
  pub schema: ValueSchema,
  /// Default value; every field has one.
  pub default: Value,
  /// Human-readable documentation.
  pub documentation: Option<String>,
  /// Whether reads mask the value unless explicitly revealed.
  pub secret: bool,
  /// How a secret value is masked.
  pub mask: SecretMask,
  /// Whether lower-priority writers must not change the field. Informational
  /// for hosts; validation does not enforce precedence.
  pub protected: bool,
  /// Whether the field may be written as a property, a child node, or either.
  pub placement: FieldPlacement,
  /// Form metadata for hosts that render the field.
  pub form: FormMeta,
}

impl FieldSchema {
  /// Start a field with its name and value schema. Scalars default to either
  /// form; mappings, sequences, and opaque values default to child-node only.
  pub fn new(name: impl Into<String>, schema: ValueSchema) -> Self {
    let placement = FieldPlacement::default_for(&schema);
    Self {
      name: name.into(),
      schema,
      default: Value::Null,
      documentation: None,
      secret: false,
      mask: SecretMask::default(),
      protected: false,
      placement,
      form: FormMeta::default(),
    }
  }

  /// Set the required default value.
  pub fn with_default(mut self, default: Value) -> Self {
    self.default = default;
    self
  }

  /// Attach documentation.
  pub fn with_documentation(mut self, documentation: impl Into<String>) -> Self {
    self.documentation = Some(documentation.into());
    self
  }

  /// Mark the field secret with the default mask.
  pub fn secret(mut self) -> Self {
    self.secret = true;
    self
  }

  /// Mark the field secret with an explicit mask.
  pub fn secret_with(mut self, mask: SecretMask) -> Self {
    self.secret = true;
    self.mask = mask;
    self
  }

  /// Mark the field protected from lower-priority writers.
  pub fn protected(mut self) -> Self {
    self.protected = true;
    self
  }

  /// Allow only the property form.
  pub fn property_only(mut self) -> Self {
    self.placement = FieldPlacement::Property;
    self
  }

  /// Allow only the child-node form.
  pub fn child_only(mut self) -> Self {
    self.placement = FieldPlacement::Child;
    self
  }

  /// Allow either the property or the child-node form.
  pub fn either_form(mut self) -> Self {
    self.placement = FieldPlacement::Either;
    self
  }

  /// Attach form metadata.
  pub fn with_form(mut self, form: FormMeta) -> Self {
    self.form = form;
    self
  }

  /// Validate this field's placement, mask, and default.
  pub fn validate_structure(&self) -> Result<(), SchemaError> {
    if self.secret {
      // Only strings have a maskable representation: an integer, boolean,
      // sequence, or mapping secret would be exposed verbatim by masked
      // reads and raw reads, and would not be domain-separated in the
      // semantic hash.
      if !matches!(self.schema, ValueSchema::String { .. }) {
        return Err(SchemaError::InvalidField {
          field: self.name.clone(),
          message: "a secret field must have a string schema".into(),
        });
      }
      self
        .mask
        .validate()
        .map_err(|message| SchemaError::InvalidMask {
          field: self.name.clone(),
          message,
        })?;
    }
    if self.placement != FieldPlacement::Child && !self.schema.is_scalar() {
      return Err(SchemaError::InvalidPlacement {
        field: self.name.clone(),
        message: "only scalar fields may be written as a property".into(),
      });
    }
    validate_value_schema_structure(&self.schema, &self.name)?;
    let diagnostics = self.schema.validate(&self.default);
    if let Some(diagnostic) = diagnostics.first() {
      return Err(SchemaError::InvalidDefault {
        field: self.name.clone(),
        message: diagnostic.message.clone(),
      });
    }
    Ok(())
  }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for FieldSchema {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    #[derive(serde::Deserialize)]
    struct Raw {
      name: String,
      schema: ValueSchema,
      default: Value,
      #[serde(default)]
      documentation: Option<String>,
      #[serde(default)]
      secret: bool,
      #[serde(default)]
      mask: SecretMask,
      #[serde(default)]
      protected: bool,
      #[serde(default)]
      placement: Option<FieldPlacement>,
      #[serde(default)]
      form: FormMeta,
    }
    let raw = Raw::deserialize(deserializer)?;
    let placement = raw
      .placement
      .unwrap_or_else(|| FieldPlacement::default_for(&raw.schema));
    Ok(Self {
      name: raw.name,
      schema: raw.schema,
      default: raw.default,
      documentation: raw.documentation,
      secret: raw.secret,
      mask: raw.mask,
      protected: raw.protected,
      placement,
      form: raw.form,
    })
  }
}

/// The value schema of a field or sequence item.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", rename_all = "snake_case"))]
pub enum ValueSchema {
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
    items: Box<ValueSchema>,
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
    fields: Vec<FieldSchema>,
    /// Unknown-field policy.
    #[cfg_attr(feature = "serde", serde(default))]
    additional: AdditionalFields,
  },
  /// A value whose shape is intentionally unspecified.
  Opaque,
}

impl ValueSchema {
  /// Whether this schema describes a scalar that may be written as a property.
  pub fn is_scalar(&self) -> bool {
    matches!(
      self,
      Self::Any
        | Self::Null
        | Self::Bool
        | Self::Integer { .. }
        | Self::Float { .. }
        | Self::String { .. }
    )
  }

  /// Validate a value against this schema.
  pub fn validate(&self, value: &Value) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    validate_value(self, value, &ConfigPath::empty(), &mut diagnostics);
    diagnostics
  }
}

/// How a field may be written in configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum FieldPlacement {
  /// Written as a property of the plugin node.
  Property,
  /// Written as a child node of the plugin node.
  Child,
  /// Written either way; scalars only.
  Either,
}

impl FieldPlacement {
  /// The default placement for a value schema.
  pub fn default_for(schema: &ValueSchema) -> Self {
    if schema.is_scalar() {
      Self::Either
    } else {
      Self::Child
    }
  }
}

/// Form metadata for hosts that render fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FormMeta {
  /// Display label.
  #[cfg_attr(feature = "serde", serde(default))]
  pub label: Option<String>,
  /// Short help text.
  #[cfg_attr(feature = "serde", serde(default))]
  pub help: Option<String>,
  /// Widget hint, such as `text`, `number`, or `toggle`.
  #[cfg_attr(feature = "serde", serde(default))]
  pub widget: Option<String>,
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
  Schema(Box<ValueSchema>),
}

/// How a secret value is masked for ordinary reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SecretMask {
  /// Leading characters retained.
  #[cfg_attr(feature = "serde", serde(default = "default_keep_prefix"))]
  pub keep_prefix: usize,
  /// Trailing characters retained.
  #[cfg_attr(feature = "serde", serde(default = "default_keep_suffix"))]
  pub keep_suffix: usize,
  /// Number of `*` characters in the mask.
  #[cfg_attr(feature = "serde", serde(default = "default_mask_len"))]
  pub mask_len: usize,
}

const fn default_keep_prefix() -> usize {
  2
}

const fn default_keep_suffix() -> usize {
  2
}

const fn default_mask_len() -> usize {
  3
}

impl Default for SecretMask {
  fn default() -> Self {
    Self {
      keep_prefix: default_keep_prefix(),
      keep_suffix: default_keep_suffix(),
      mask_len: default_mask_len(),
    }
  }
}

impl SecretMask {
  /// Mask a secret string using Unicode scalar values.
  ///
  /// When the value has fewer than `keep_prefix + keep_suffix + 1` characters,
  /// the whole value becomes `mask_len` asterisks; otherwise the retained
  /// prefix and suffix are kept around the fixed-length mask.
  pub fn mask(&self, value: &str) -> String {
    let characters: Vec<char> = value.chars().collect();
    let Some(threshold) = self
      .keep_prefix
      .checked_add(self.keep_suffix)
      .and_then(|total| total.checked_add(1))
    else {
      return "*".repeat(self.mask_len);
    };
    if characters.len() < threshold {
      return "*".repeat(self.mask_len);
    }
    let mut masked = String::new();
    masked.extend(&characters[..self.keep_prefix]);
    masked.push_str(&"*".repeat(self.mask_len));
    masked.extend(&characters[characters.len() - self.keep_suffix..]);
    masked
  }

  /// Check that the mask bounds are representable.
  pub fn validate(&self) -> Result<(), String> {
    if self.keep_prefix.checked_add(self.keep_suffix).is_none() {
      return Err("keep_prefix and keep_suffix overflow".into());
    }
    if self.mask_len == 0 {
      return Err("mask_len must be at least one".into());
    }
    Ok(())
  }
}

/// Why a plugin schema is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaError {
  /// A field has an invalid name or shape.
  InvalidField {
    /// Field name.
    field: String,
    /// Explanation.
    message: String,
  },
  /// Two fields share a name.
  DuplicateField {
    /// Duplicated field name.
    field: String,
  },
  /// A field default does not match its schema.
  InvalidDefault {
    /// Field name.
    field: String,
    /// Explanation.
    message: String,
  },
  /// A field placement is not allowed for its value schema.
  InvalidPlacement {
    /// Field name.
    field: String,
    /// Explanation.
    message: String,
  },
  /// A secret mask is invalid.
  InvalidMask {
    /// Field name.
    field: String,
    /// Explanation.
    message: String,
  },
}

impl SchemaError {
  /// Stable machine-readable code.
  pub fn code(&self) -> &'static str {
    match self {
      Self::InvalidField { .. } => "invalid_field",
      Self::DuplicateField { .. } => "duplicate_field",
      Self::InvalidDefault { .. } => "invalid_default",
      Self::InvalidPlacement { .. } => "invalid_placement",
      Self::InvalidMask { .. } => "invalid_mask",
    }
  }
}

impl fmt::Display for SchemaError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidField { field, message } => {
        write!(formatter, "invalid field `{field}`: {message}")
      }
      Self::DuplicateField { field } => write!(formatter, "duplicate field `{field}`"),
      Self::InvalidDefault { field, message } => {
        write!(formatter, "invalid default for field `{field}`: {message}")
      }
      Self::InvalidPlacement { field, message } => {
        write!(
          formatter,
          "invalid placement for field `{field}`: {message}"
        )
      }
      Self::InvalidMask { field, message } => {
        write!(
          formatter,
          "invalid secret mask for field `{field}`: {message}"
        )
      }
    }
  }
}

impl std::error::Error for SchemaError {}

fn validate_value_schema_structure(schema: &ValueSchema, field: &str) -> Result<(), SchemaError> {
  match schema {
    ValueSchema::Mapping { fields, additional } => {
      let nested = PluginSchema {
        fields: fields.clone(),
        additional: additional.clone(),
      };
      nested.validate_structure().map_err(|error| match error {
        SchemaError::InvalidField {
          field: nested,
          message,
        } => SchemaError::InvalidField {
          field: format!("{field}.{nested}"),
          message,
        },
        SchemaError::DuplicateField { field: nested } => SchemaError::DuplicateField {
          field: format!("{field}.{nested}"),
        },
        SchemaError::InvalidDefault {
          field: nested,
          message,
        } => SchemaError::InvalidDefault {
          field: format!("{field}.{nested}"),
          message,
        },
        SchemaError::InvalidPlacement {
          field: nested,
          message,
        } => SchemaError::InvalidPlacement {
          field: format!("{field}.{nested}"),
          message,
        },
        SchemaError::InvalidMask {
          field: nested,
          message,
        } => SchemaError::InvalidMask {
          field: format!("{field}.{nested}"),
          message,
        },
      })
    }
    ValueSchema::Sequence { items, .. } => validate_value_schema_structure(items, field),
    _ => Ok(()),
  }
}

fn validate_additional(additional: &AdditionalFields) -> Result<(), SchemaError> {
  if let AdditionalFields::Schema(schema) = additional {
    validate_value_schema_structure(schema, "<additional>")?;
  }
  Ok(())
}

fn validate_mapping(
  schema: &PluginSchema,
  value: &Value,
  path: &ConfigPath,
  diagnostics: &mut Vec<Diagnostic>,
) {
  let Value::Mapping(mapping) = value else {
    diagnostics.push(Diagnostic::error(
      codes::TYPE,
      path.clone(),
      "expected mapping",
    ));
    return;
  };
  for field in &schema.fields {
    if let Some(field_value) = mapping.get(&field.name) {
      validate_value(
        &field.schema,
        field_value,
        &path.clone().then_key(&field.name),
        diagnostics,
      );
    }
  }
  for (key, unknown) in mapping.iter() {
    if schema.fields.iter().any(|field| field.name == key) {
      continue;
    }
    match &schema.additional {
      AdditionalFields::Allow => {}
      AdditionalFields::Deny => diagnostics.push(Diagnostic::error(
        codes::UNKNOWN_FIELD,
        path.clone().then_key(key),
        format!("unknown field `{key}`"),
      )),
      AdditionalFields::Schema(schema) => {
        validate_value(schema, unknown, &path.clone().then_key(key), diagnostics);
      }
    }
  }
}

fn validate_value(
  schema: &ValueSchema,
  value: &Value,
  path: &ConfigPath,
  diagnostics: &mut Vec<Diagnostic>,
) {
  match schema {
    ValueSchema::Any | ValueSchema::Opaque => {}
    ValueSchema::Null => {
      if !matches!(value, Value::Null) {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected null",
        ));
      }
    }
    ValueSchema::Bool => {
      if !matches!(value, Value::Bool(_)) {
        diagnostics.push(Diagnostic::error(
          codes::TYPE,
          path.clone(),
          "expected boolean",
        ));
      }
    }
    ValueSchema::Integer { min, max } => {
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
    ValueSchema::Float { min, max } => {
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
    ValueSchema::String { min_len, max_len } => {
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
    ValueSchema::Sequence {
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
        validate_value(items, item, &path.clone().then_index(index), diagnostics);
      }
    }
    ValueSchema::Mapping { fields, additional } => {
      let nested = PluginSchema {
        fields: fields.clone(),
        additional: additional.clone(),
      };
      validate_mapping(&nested, value, path, diagnostics);
    }
  }
}

fn mask_secret_value(value: &Value, mask: &SecretMask) -> Value {
  match value {
    Value::String(text) => Value::String(mask.mask(text)),
    Value::Null => Value::Null,
    Value::Sequence(values) => Value::Sequence(
      values
        .iter()
        .map(|value| mask_secret_value(value, mask))
        .collect(),
    ),
    Value::Mapping(mapping) => {
      let mut masked = Mapping::new();
      for (key, value) in mapping.iter() {
        masked.insert(key, mask_secret_value(value, mask));
      }
      Value::Mapping(masked)
    }
    other => other.clone(),
  }
}

fn mask_against(schema: &ValueSchema, value: &Value) -> Value {
  match (schema, value) {
    (ValueSchema::Mapping { fields, additional }, Value::Mapping(_)) => {
      let nested = PluginSchema {
        fields: fields.clone(),
        additional: additional.clone(),
      };
      nested.mask(value)
    }
    (ValueSchema::Sequence { items, .. }, Value::Sequence(values)) => Value::Sequence(
      values
        .iter()
        .map(|value| mask_against(items, value))
        .collect(),
    ),
    _ => value.clone(),
  }
}
