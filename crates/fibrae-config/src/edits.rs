//! Structured and raw edit types, and candidate/format traits.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::composition::{Composition, Declaration};
use crate::diff::SemanticDiff;
use crate::plugin::{NodeKind, PluginId};
use crate::registry::PluginRegistry;
use crate::schema::{AdditionalFields, FieldPlacement, FieldSchema, PluginSchema};
use crate::{ConfigError, ConfigPath, Diagnostic, Value, codes};

/// The target of a structured edit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
pub enum EditTarget {
  /// An existing declaration. Without `declaration_order` the effective
  /// declaration is targeted; with it, the declaration with that order is
  /// targeted even when it is overridden.
  Existing {
    /// Plugin ID.
    plugin_id: PluginId,
    /// Dictionary instance ID, when the node is a dictionary instance.
    #[cfg_attr(feature = "serde", serde(default))]
    instance: Option<String>,
    /// Array item position, for an array node.
    #[cfg_attr(feature = "serde", serde(default))]
    array_index: Option<usize>,
    /// Declaration order that selects a specific declaration in the chain.
    #[cfg_attr(feature = "serde", serde(default))]
    declaration_order: Option<usize>,
  },
  /// A new declaration created in `StructuredEdit::file`.
  New {
    /// Plugin ID.
    plugin_id: PluginId,
    /// Dictionary instance ID, when the node is a dictionary instance.
    #[cfg_attr(feature = "serde", serde(default))]
    instance: Option<String>,
  },
}

/// One field assignment in a create edit.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldAssignment {
  /// Field name.
  pub name: String,
  /// Assigned value.
  pub value: Value,
}

/// A secret edit: keep the current secret, set a new one, or clear it.
///
/// `Debug` never prints a value supplied through `Set`.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "action", rename_all = "snake_case"))]
pub enum SecretEdit {
  /// Preserve the current secret; a no-op.
  Keep,
  /// Replace the secret with the given value.
  Set(String),
  /// Remove the explicit field assignment, revealing the previous
  /// declaration or the schema default.
  Clear,
}

impl fmt::Debug for SecretEdit {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Keep => formatter.write_str("Keep"),
      Self::Set(_) => formatter.write_str("Set(<redacted>)"),
      Self::Clear => formatter.write_str("Clear"),
    }
  }
}

impl SecretEdit {
  /// Whether this edit leaves the secret unchanged.
  pub fn is_keep(&self) -> bool {
    matches!(self, Self::Keep)
  }
}

/// The change a structured edit makes.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "change", rename_all = "snake_case"))]
pub enum EditChange {
  /// Create a new declaration with initial fields.
  ///
  /// Secret fields are not accepted here; create the declaration and then
  /// use [`EditChange::SetSecret`].
  Create {
    /// Initial field assignments.
    #[cfg_attr(feature = "serde", serde(default))]
    fields: Vec<FieldAssignment>,
  },
  /// Set a non-secret field value.
  SetField {
    /// Field name.
    field: String,
    /// New value.
    value: Value,
    /// Explicit placement, or `None` to use the field's declared placement.
    #[cfg_attr(feature = "serde", serde(default))]
    placement: Option<FieldPlacement>,
  },
  /// Apply a Keep, Set, or Clear edit to a secret field.
  SetSecret {
    /// Field name.
    field: String,
    /// Secret edit.
    edit: SecretEdit,
  },
  /// Remove an explicit non-secret field assignment.
  RemoveField {
    /// Field name.
    field: String,
  },
  /// Delete the targeted declaration.
  Delete,
}

/// A format-neutral structured edit against an explicit file.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StructuredEdit {
  /// File the edit targets. For `Existing` it must equal the targeted
  /// declaration's file; for `New` it must be a file in the source set.
  pub file: PathBuf,
  /// What the edit targets.
  pub target: EditTarget,
  /// What the edit changes.
  pub change: EditChange,
}

/// A resolved target for a structured edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEditTarget {
  /// File the format adapter must write.
  pub file: PathBuf,
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Node kind declared by the registry, when one is known.
  pub node_kind: Option<NodeKind>,
  /// Dictionary instance ID, when applicable.
  pub instance: Option<String>,
  /// Array item position, when applicable.
  pub array_index: Option<usize>,
  /// The targeted declaration for `Existing`; `None` for `New`.
  pub declaration: Option<Declaration>,
}

/// A raw edit: full caller-supplied text for one file.
///
/// `Debug` never prints the replacement text, which may contain secrets.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawEdit {
  /// File being replaced.
  pub file: PathBuf,
  /// Full replacement text.
  pub text: String,
  /// Whether the caller revealed secrets and may change secret values.
  pub revealed: bool,
}

impl fmt::Debug for RawEdit {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("RawEdit")
      .field("file", &self.file)
      .field("text_bytes", &self.text.len())
      .field("revealed", &self.revealed)
      .finish()
  }
}

impl StructuredEdit {
  /// Resolve the target against a composition, validating the file, the
  /// target kind, the node kind, and any field values.
  ///
  /// Errors are validation diagnostics with file, path, and plugin ID; they
  /// never contain values or secrets.
  pub fn resolve(&self, composition: &Composition) -> Result<ResolvedEditTarget, ConfigError> {
    let registry = composition.registry();
    match &self.target {
      EditTarget::Existing {
        plugin_id,
        instance,
        array_index,
        declaration_order,
      } => {
        let plugin_id = plugin_id.clone();
        let Some(declaration) = find_existing(
          composition,
          &plugin_id,
          instance.as_deref(),
          *array_index,
          *declaration_order,
        ) else {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(plugin_id.as_str()),
            format!("no declaration matches the edit target for `{plugin_id}`"),
            Some(plugin_id),
          )]));
        };
        let file = declaration.file.clone();
        let node_kind = declaration
          .node_kind
          .or_else(|| registry.node_kind(&plugin_id));
        let resolved = ResolvedEditTarget {
          file: file.clone(),
          plugin_id: plugin_id.clone(),
          node_kind,
          instance: declaration.instance.clone(),
          array_index: declaration.array_index,
          declaration: Some(declaration),
        };
        if self.file != file {
          return Err(ConfigError::Validation(vec![
            self
              .diagnostic(
                codes::INVALID_EDIT,
                ConfigPath::key(plugin_id.as_str()),
                format!(
                  "edit targets `{}` but the declaration is in `{}`",
                  self.file.display(),
                  file.display()
                ),
                Some(plugin_id),
              )
              .with_file(self.file.clone()),
          ]));
        }
        self.validate_change(&resolved, registry)?;
        Ok(resolved)
      }
      EditTarget::New {
        plugin_id,
        instance,
      } => {
        let plugin_id = plugin_id.clone();
        if !composition.source_set().contains_file(&self.file) {
          return Err(ConfigError::Validation(vec![
            self
              .diagnostic(
                codes::INVALID_EDIT,
                ConfigPath::key(plugin_id.as_str()),
                format!("`{}` is not a file in the source set", self.file.display()),
                Some(plugin_id),
              )
              .with_file(self.file.clone()),
          ]));
        }
        if !registry.contains(&plugin_id) {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(plugin_id.as_str()),
            format!("plugin `{plugin_id}` is not registered"),
            Some(plugin_id),
          )]));
        }
        let node_kind = registry.node_kind(&plugin_id);
        let instance = match node_kind {
          Some(NodeKind::Dictionary) => match instance.as_deref() {
            Some(instance) if !instance.is_empty() => Some(instance.to_owned()),
            _ => {
              return Err(ConfigError::Validation(vec![self.diagnostic(
                codes::INVALID_EDIT,
                ConfigPath::key(plugin_id.as_str()),
                "a new dictionary declaration requires a non-empty instance ID",
                Some(plugin_id),
              )]));
            }
          },
          Some(NodeKind::Singleton | NodeKind::Array) | None => {
            if instance.is_some() {
              return Err(ConfigError::Validation(vec![self.diagnostic(
                codes::INVALID_EDIT,
                ConfigPath::key(plugin_id.as_str()),
                "a singleton or array declaration takes no instance ID",
                Some(plugin_id),
              )]));
            }
            None
          }
        };
        let resolved = ResolvedEditTarget {
          file: self.file.clone(),
          plugin_id: plugin_id.clone(),
          node_kind,
          instance,
          array_index: None,
          declaration: None,
        };
        self.validate_change(&resolved, registry)?;
        Ok(resolved)
      }
    }
  }

  fn validate_change(
    &self,
    resolved: &ResolvedEditTarget,
    registry: &PluginRegistry,
  ) -> Result<(), ConfigError> {
    let plugin_id = resolved.plugin_id.clone();
    let schema = registry.schema(&plugin_id);
    match &self.change {
      EditChange::Create { fields } => {
        if resolved.declaration.is_some() {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(plugin_id.as_str()),
            "a create edit requires a new target",
            Some(plugin_id),
          )]));
        }
        let Some(schema) = schema else {
          if fields.is_empty() {
            return Ok(());
          }
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(plugin_id.as_str()),
            "plugin has no schema to validate field assignments",
            Some(plugin_id),
          )]));
        };
        let mut diagnostics = Vec::new();
        let mut seen: Vec<&str> = Vec::with_capacity(fields.len());
        for assignment in fields {
          let path = ConfigPath::key(&assignment.name);
          if seen.contains(&assignment.name.as_str()) {
            diagnostics.push(self.diagnostic(
              codes::FIELD,
              path,
              format!("field `{}` is assigned more than once", assignment.name),
              Some(plugin_id.clone()),
            ));
            continue;
          }
          seen.push(assignment.name.as_str());
          match schema.field(&assignment.name) {
            Some(field) => {
              if field.secret {
                diagnostics.push(self.diagnostic(
                  codes::SECRET,
                  path,
                  format!(
                    "secret field `{}` cannot be assigned through a create edit; use SetSecret",
                    assignment.name
                  ),
                  Some(plugin_id.clone()),
                ));
                continue;
              }
              diagnostics.extend(
                validate_field_value(field, &assignment.value, &path)
                  .into_iter()
                  .map(|mut item| {
                    item.plugin_id = Some(plugin_id.clone());
                    item.file = Some(self.file.clone());
                    item
                  }),
              );
            }
            None => {
              if let Some(item) =
                validate_unknown_field(schema, &assignment.name, &assignment.value, &path)
              {
                let mut item = item;
                item.plugin_id = Some(plugin_id.clone());
                item.file = Some(self.file.clone());
                diagnostics.push(item);
              }
            }
          }
        }
        finish(diagnostics)
      }
      EditChange::SetField {
        field,
        value,
        placement,
      } => {
        let Some(declaration) = &resolved.declaration else {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(field.clone()),
            "a field edit requires an existing declaration",
            Some(plugin_id),
          )]));
        };
        let path = ConfigPath::key(field.clone());
        let Some(schema) = schema else {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            path,
            "plugin has no schema to validate field edits",
            Some(plugin_id),
          )]));
        };
        let mut diagnostics = Vec::new();
        match schema.field(field) {
          Some(field_schema) => {
            if field_schema.secret {
              diagnostics.push(self.diagnostic(
                codes::SECRET,
                path,
                format!("secret field `{field}` must be edited with SetSecret"),
                Some(plugin_id.clone()),
              ));
            } else {
              if let Some(placement) = placement
                && !placement_allowed(field_schema.placement, *placement)
              {
                diagnostics.push(self.diagnostic(
                  codes::FIELD,
                  path.clone(),
                  format!("field `{field}` cannot be written with the requested placement"),
                  Some(plugin_id.clone()),
                ));
              }
              diagnostics.extend(
                validate_field_value(field_schema, value, &path)
                  .into_iter()
                  .map(|mut item| {
                    item.plugin_id = Some(plugin_id.clone());
                    item.file = Some(self.file.clone());
                    item.span = Some(declaration.span);
                    item
                  }),
              );
            }
          }
          None => {
            if let Some(mut item) = validate_unknown_field(schema, field, value, &path) {
              item.plugin_id = Some(plugin_id.clone());
              item.file = Some(self.file.clone());
              item.span = Some(declaration.span);
              diagnostics.push(item);
            }
          }
        }
        finish(diagnostics)
      }
      EditChange::SetSecret { field, edit } => {
        if resolved.declaration.is_none() {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(field.clone()),
            "a secret edit requires an existing declaration",
            Some(plugin_id),
          )]));
        }
        let path = ConfigPath::key(field.clone());
        let Some(schema) = schema else {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::SECRET,
            path,
            "plugin has no schema for secret fields",
            Some(plugin_id),
          )]));
        };
        let Some(field_schema) = schema.field(field) else {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::SECRET,
            path,
            format!("field `{field}` is not a declared secret field"),
            Some(plugin_id),
          )]));
        };
        if !field_schema.secret {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::SECRET,
            path,
            format!("field `{field}` is not a secret field"),
            Some(plugin_id),
          )]));
        }
        let mut diagnostics = Vec::new();
        if let SecretEdit::Set(value) = edit {
          let value = Value::String(value.clone());
          diagnostics.extend(
            validate_field_value(field_schema, &value, &path)
              .into_iter()
              .map(|mut item| {
                item.plugin_id = Some(plugin_id.clone());
                item.file = Some(self.file.clone());
                item
              }),
          );
        }
        finish(diagnostics)
      }
      EditChange::RemoveField { field } => {
        if resolved.declaration.is_none() {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(field.clone()),
            "a field removal requires an existing declaration",
            Some(plugin_id),
          )]));
        }
        if let Some(field_schema) = schema.and_then(|schema| schema.field(field))
          && field_schema.secret
        {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::SECRET,
            ConfigPath::key(field.clone()),
            format!("secret field `{field}` must be cleared with SetSecret"),
            Some(plugin_id),
          )]));
        }
        Ok(())
      }
      EditChange::Delete => {
        if resolved.declaration.is_none() {
          return Err(ConfigError::Validation(vec![self.diagnostic(
            codes::INVALID_EDIT,
            ConfigPath::key(plugin_id.as_str()),
            "a delete edit requires an existing declaration",
            Some(plugin_id),
          )]));
        }
        Ok(())
      }
    }
  }

  fn diagnostic(
    &self,
    code: &str,
    path: ConfigPath,
    message: impl Into<String>,
    plugin_id: Option<PluginId>,
  ) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(code, path, message).with_file(self.file.clone());
    if let Some(plugin_id) = plugin_id {
      diagnostic = diagnostic.with_plugin_id(plugin_id);
    }
    diagnostic
  }
}

fn finish(diagnostics: Vec<Diagnostic>) -> Result<(), ConfigError> {
  if diagnostics.is_empty() {
    Ok(())
  } else {
    Err(ConfigError::Validation(diagnostics))
  }
}

fn placement_allowed(declared: FieldPlacement, requested: FieldPlacement) -> bool {
  declared == FieldPlacement::Either || declared == requested
}

fn validate_field_value(field: &FieldSchema, value: &Value, path: &ConfigPath) -> Vec<Diagnostic> {
  field
    .schema
    .validate(value)
    .into_iter()
    .map(|mut diagnostic| {
      diagnostic.path = path.clone().then_path(&diagnostic.path);
      diagnostic
    })
    .collect()
}

fn validate_unknown_field(
  schema: &PluginSchema,
  name: &str,
  value: &Value,
  path: &ConfigPath,
) -> Option<Diagnostic> {
  match &schema.additional {
    AdditionalFields::Allow => None,
    AdditionalFields::Deny => Some(Diagnostic::error(
      codes::UNKNOWN_FIELD,
      path.clone(),
      format!("unknown field `{name}`"),
    )),
    AdditionalFields::Schema(additional) => {
      additional
        .validate(value)
        .into_iter()
        .next()
        .map(|mut diagnostic| {
          diagnostic.path = path.clone().then_path(&diagnostic.path);
          diagnostic
        })
    }
  }
}

fn find_existing(
  composition: &Composition,
  plugin_id: &PluginId,
  instance: Option<&str>,
  array_index: Option<usize>,
  declaration_order: Option<usize>,
) -> Option<Declaration> {
  let chains = composition.declaration_chains();
  for chain in chains {
    if &chain.plugin_id != plugin_id {
      continue;
    }
    let kind = chain.node_kind.unwrap_or(NodeKind::Singleton);
    match kind {
      NodeKind::Singleton => {
        if instance.is_some() || array_index.is_some() {
          continue;
        }
        if let Some(order) = declaration_order {
          if let Some(declaration) = chain
            .declarations
            .iter()
            .find(|declaration| declaration.order == order)
          {
            return Some(declaration.clone());
          }
        } else if let Some(declaration) = chain
          .declarations
          .iter()
          .rev()
          .find(|declaration| declaration.effective)
        {
          return Some(declaration.clone());
        }
      }
      NodeKind::Dictionary => {
        if chain.instance.as_deref() != instance || array_index.is_some() {
          continue;
        }
        if let Some(order) = declaration_order {
          if let Some(declaration) = chain
            .declarations
            .iter()
            .find(|declaration| declaration.order == order)
          {
            return Some(declaration.clone());
          }
        } else if let Some(declaration) = chain
          .declarations
          .iter()
          .rev()
          .find(|declaration| declaration.effective)
        {
          return Some(declaration.clone());
        }
      }
      NodeKind::Array => {
        if instance.is_some() {
          continue;
        }
        if let Some(order) = declaration_order {
          if let Some(declaration) = chain
            .declarations
            .iter()
            .find(|declaration| declaration.order == order)
          {
            return Some(declaration.clone());
          }
        } else if let Some(index) = array_index
          && let Some(declaration) = chain
            .declarations
            .iter()
            .find(|declaration| declaration.array_index == Some(index))
        {
          return Some(declaration.clone());
        }
      }
    }
  }
  None
}

/// A configuration format that composes ordered root files into a candidate.
pub trait ConfigurationFormat: Send + Sync {
  /// Read the root files, expand includes, and compose against the registry.
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError>;
}

/// A composed configuration candidate held by the consumer.
///
/// `validate`, `apply`, and `save` are separate operations: the candidate
/// never saves on its own, and a failed edit leaves the candidate unchanged.
pub trait ConfigurationCandidate: Send {
  /// The current composition.
  fn composition(&self) -> &Composition;
  /// The ordered root files.
  fn roots(&self) -> &[PathBuf];
  /// Re-read the root files and recompose. Transactional: on error the
  /// candidate is unchanged.
  fn recompose(&mut self) -> Result<(), ConfigError>;
  /// Apply a format-preserving structured edit and return the semantic diff.
  /// On error the candidate is unchanged.
  fn apply_structured(&mut self, edit: StructuredEdit) -> Result<SemanticDiff, ConfigError>;
  /// Replace one file with caller-supplied text and return the semantic diff.
  /// On error the candidate is unchanged.
  fn apply_raw(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError>;
  /// Read a file as raw text, with secret fields replaced by the reserved
  /// placeholder unless `reveal` is true.
  fn read_raw(&self, file: &Path, reveal: bool) -> Result<String, ConfigError>;
  /// Write files edited through the structured API, correcting their
  /// namespace markers. Unedited files are never rewritten.
  fn save(&mut self) -> Result<(), ConfigError>;
}

impl fmt::Debug for dyn ConfigurationCandidate {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ConfigurationCandidate")
      .field("roots", &self.roots())
      .field("composition", &self.composition())
      .finish()
  }
}
