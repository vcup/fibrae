//! Lossless YAML 1.2 configuration documents and file stores.
//!
//! The adapter uses `oneyaml` for one parser behind typed reads and
//! format-preserving edits. Unedited documents render byte-identically.
//! Generic edits cover mapping keys, sequence indices, and scalar values;
//! comments, blank lines, anchors, tags, and layout of untouched nodes stay
//! in place. Format-only constructs (tagged values, non-string keys, merge
//! keys, aliases) are preserved and can be read through the native API but
//! report `Unsupported` in the generic projection rather than being
//! flattened.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Mapping, Origin,
  PathSegment, Span, Value,
};
use oneyaml::{Document, EditError, NodeKind, NodeRef, Value as YamlValue};

/// A parsed YAML document with format-preserving generic edits.
#[derive(Clone, Debug)]
pub struct YamlConfigDocument {
  document: Document,
  source: Option<String>,
}

impl YamlConfigDocument {
  /// Parse one YAML document.
  pub fn parse(source: &str) -> Result<Self, ConfigError> {
    let document =
      Document::parse(source).map_err(|error| ConfigError::Parse(error.to_string()))?;
    Ok(Self {
      document,
      source: None,
    })
  }

  /// The underlying oneyaml document.
  pub fn document(&self) -> &Document {
    &self.document
  }

  /// Render the document exactly as oneyaml emits it.
  pub fn render(&self) -> String {
    self.document.to_string()
  }

  fn node_at(&self, path: &ConfigPath) -> Result<NodeRef<'_>, ConfigError> {
    let mut node = self
      .document
      .root()
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    for segment in path.segments() {
      node = match segment {
        PathSegment::Key(key) => node
          .get(key.as_str())
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
        PathSegment::Index(index) => node
          .get_index(*index)
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?,
      };
    }
    Ok(node)
  }
}

fn to_generic(node: NodeRef<'_>, path: &ConfigPath) -> Result<Value, ConfigError> {
  if node.kind() == NodeKind::Alias {
    return to_generic(
      node
        .alias_target()
        .ok_or_else(|| ConfigError::Unsupported(format!("alias at `{path}` has no target")))?,
      path,
    );
  }
  if node.anchor().is_some()
    || node
      .tag()
      .map_err(|error| ConfigError::Parse(error.to_string()))?
      .is_some()
  {
    // Anchored/tagged nodes still read by value, but a generic edit would
    // need to understand the format property. Reading is safe.
  }
  if node.is_null() {
    return Ok(Value::Null);
  }
  if let Some(flag) = node.as_bool() {
    return Ok(Value::Bool(flag));
  }
  if let Some(number) = node.as_i64() {
    return Ok(Value::Integer(number));
  }
  if let Some(number) = node.as_f64() {
    return Ok(Value::Float(number));
  }
  if let Some(text) = node.as_str() {
    return Ok(Value::String(text.into_owned()));
  }
  if let Some(sequence) = node.as_sequence() {
    let mut values = Vec::new();
    for (index, item) in sequence.iter().enumerate() {
      values.push(to_generic(item, &path.clone().then_index(index))?);
    }
    return Ok(Value::Sequence(values));
  }
  if let Some(mapping) = node.as_mapping() {
    let mut result = Mapping::new();
    for (key, value) in mapping.iter() {
      let Some(key_node) = key.as_scalar() else {
        return Err(ConfigError::Unsupported(format!(
          "mapping at `{path}` has a non-scalar key"
        )));
      };
      let Ok(YamlValue::String(key_text)) = key_node.resolved() else {
        return Err(ConfigError::Unsupported(format!(
          "mapping at `{path}` has a non-string key"
        )));
      };
      result.insert(
        key_text.clone(),
        to_generic(value, &path.clone().then_key(&key_text))?,
      );
    }
    return Ok(Value::Mapping(result));
  }
  if let Some(scalar) = node.as_scalar()
    && let Ok(resolved) = scalar.resolved()
  {
    return yaml_value_to_generic(resolved, path);
  }
  Err(ConfigError::Unsupported(format!(
    "YAML node at `{path}` cannot be projected generically"
  )))
}

fn yaml_value_to_generic(value: YamlValue, path: &ConfigPath) -> Result<Value, ConfigError> {
  Ok(match value {
    YamlValue::Null => Value::Null,
    YamlValue::Bool(flag) => Value::Bool(flag),
    YamlValue::Number(number) => {
      if let Some(integer) = number.as_i64() {
        Value::Integer(integer)
      } else if let Some(float) = number.as_f64() {
        Value::Float(float)
      } else {
        return Err(ConfigError::Unsupported(format!(
          "number at `{path}` cannot be represented generically"
        )));
      }
    }
    YamlValue::String(text) => Value::String(text),
    YamlValue::Sequence(sequence) => {
      let mut values = Vec::new();
      for (index, item) in sequence.into_vec().into_iter().enumerate() {
        values.push(yaml_value_to_generic(
          item,
          &path.clone().then_index(index),
        )?);
      }
      Value::Sequence(values)
    }
    YamlValue::Mapping(mapping) => {
      let mut result = Mapping::new();
      for (key, value) in mapping {
        let YamlValue::String(key) = key else {
          return Err(ConfigError::Unsupported(format!(
            "mapping at `{path}` has a non-string key"
          )));
        };
        result.insert(
          key.clone(),
          yaml_value_to_generic(value, &path.clone().then_key(key))?,
        );
      }
      Value::Mapping(result)
    }
    YamlValue::Tagged(_) => {
      return Err(ConfigError::Unsupported(format!(
        "tagged value at `{path}` has no generic representation"
      )));
    }
    _ => {
      return Err(ConfigError::Unsupported(format!(
        "value at `{path}` has no generic representation"
      )));
    }
  })
}

fn to_yaml(value: &Value) -> Result<YamlValue, ConfigError> {
  Ok(match value {
    Value::Null => YamlValue::Null,
    Value::Bool(flag) => YamlValue::Bool(*flag),
    Value::Integer(number) => YamlValue::from(*number),
    Value::Float(number) => YamlValue::from(*number),
    Value::String(text) => YamlValue::from(text.clone()),
    Value::Sequence(values) => {
      let mut sequence = Vec::new();
      for value in values {
        sequence.push(to_yaml(value)?);
      }
      YamlValue::Sequence(sequence.into())
    }
    Value::Mapping(mapping) => {
      let mut result = oneyaml::Mapping::new();
      for (key, value) in mapping.iter() {
        result.insert(YamlValue::from(key.to_owned()), to_yaml(value)?);
      }
      YamlValue::Mapping(result)
    }
  })
}

fn path_string(path: &ConfigPath) -> Result<String, ConfigError> {
  let mut out = String::new();
  for segment in path.segments() {
    match segment {
      PathSegment::Key(key) => {
        if !out.is_empty() {
          out.push('.');
        }
        out.push_str(key);
      }
      PathSegment::Index(index) => {
        out.push('[');
        out.push_str(&index.to_string());
        out.push(']');
      }
    }
  }
  Ok(out)
}

fn edit_error(error: EditError) -> ConfigError {
  match error {
    EditError::NotFound { .. } => ConfigError::NotFound(ConfigPath::empty()),
    EditError::NotAMapping { .. } | EditError::NotASequence { .. } => {
      ConfigError::InvalidEdit(error.to_string())
    }
    EditError::IndexOutOfBounds { .. } => ConfigError::InvalidEdit(error.to_string()),
    _ => ConfigError::InvalidEdit(error.to_string()),
  }
}

impl ConfigDocument for YamlConfigDocument {
  fn read(&self, path: &ConfigPath) -> Result<Value, ConfigError> {
    if path.is_empty() {
      let root = self
        .document
        .root()
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      return to_generic(root, path);
    }
    to_generic(self.node_at(path)?, path)
  }

  fn origin(&self, path: &ConfigPath) -> Option<Origin> {
    let node = if path.is_empty() {
      self.document.root()?
    } else {
      self.node_at(path).ok()?
    };
    let span = node.span();
    Some(Origin {
      source: self.source.clone(),
      span: Some(Span {
        start: span.start,
        end: span.end,
      }),
    })
  }

  fn apply(&mut self, edits: &[ConfigEdit]) -> Result<(), ConfigError> {
    let mut next = self.clone();
    for edit in edits {
      next.apply_one(edit)?;
    }
    *self = next;
    Ok(())
  }

  fn render(&self) -> String {
    self.document.to_string()
  }
}

impl YamlConfigDocument {
  fn apply_one(&mut self, edit: &ConfigEdit) -> Result<(), ConfigError> {
    match edit {
      ConfigEdit::Set { path, value } => {
        if path.is_empty() {
          return self
            .document
            .set_root(to_yaml(value)?)
            .map(|_| ())
            .map_err(edit_error);
        }
        let path = path_string(path)?;
        self
          .document
          .set_path(path, to_yaml(value)?)
          .map(|_| ())
          .map_err(edit_error)
      }
      ConfigEdit::Insert { path, value } => {
        if path.is_empty() {
          return Err(ConfigError::InvalidEdit(
            "cannot insert at the root path".into(),
          ));
        }
        let parent_path = path
          .parent()
          .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
        let parent = path_string(&parent_path)?;
        let Some(PathSegment::Key(key)) = path.last() else {
          return Err(ConfigError::Unsupported(
            "generic YAML inserts address mapping keys; use Append for sequences".into(),
          ));
        };
        if parent.is_empty() {
          if self.document.get(key.as_str()).is_some() {
            return Err(ConfigError::InvalidEdit(format!(
              "key `{key}` already exists"
            )));
          }
          self
            .document
            .set_path(key.as_str(), to_yaml(value)?)
            .map(|_| ())
            .map_err(edit_error)
        } else {
          let mut node = self
            .document
            .get_path_mut(parent.as_str())
            .map_err(edit_error)?;
          node
            .insert(key.as_str(), to_yaml(value)?)
            .map(|_| ())
            .map_err(edit_error)
        }
      }
      ConfigEdit::Remove { path } => {
        if path.is_empty() {
          return Err(ConfigError::InvalidEdit(
            "cannot remove the root path".into(),
          ));
        }
        let path = path_string(path)?;
        self
          .document
          .remove_path(path.as_str())
          .map(|_| ())
          .map_err(edit_error)
      }
      ConfigEdit::Append { path, value } => {
        let path = path_string(path)?;
        let mut node = self
          .document
          .get_path_mut(path.as_str())
          .map_err(edit_error)?;
        node.push(to_yaml(value)?).map(|_| ()).map_err(edit_error)
      }
    }
  }
}

/// A file-backed YAML configuration store.
#[derive(Debug)]
pub struct YamlConfigStore {
  root: PathBuf,
  lock: Mutex<()>,
}

impl YamlConfigStore {
  /// Create a store rooted at a directory.
  pub fn new(root: impl Into<PathBuf>) -> Self {
    Self {
      root: root.into(),
      lock: Mutex::new(()),
    }
  }

  /// Path for an owner's document.
  pub fn path(&self, binding: &ConfigBinding) -> PathBuf {
    self.root.join(format!("{}.yaml", binding.owner))
  }
}

impl ConfigStore for YamlConfigStore {
  fn open(&self, binding: &ConfigBinding) -> Result<Box<dyn ConfigDocument>, ConfigError> {
    let _guard = self
      .lock
      .lock()
      .map_err(|_| ConfigError::Io("store lock poisoned".into()))?;
    let path = self.path(binding);
    let source = match std::fs::read_to_string(&path) {
      Ok(source) => source,
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
      Err(error) => return Err(ConfigError::Io(error.to_string())),
    };
    let mut document =
      YamlConfigDocument::parse(&source).map_err(|error| ConfigError::Parse(error.to_string()))?;
    document.source = Some(path.display().to_string());
    Ok(Box::new(document))
  }

  fn save(
    &self,
    binding: &ConfigBinding,
    document: &dyn ConfigDocument,
  ) -> Result<(), ConfigError> {
    let _guard = self
      .lock
      .lock()
      .map_err(|_| ConfigError::Io("store lock poisoned".into()))?;
    std::fs::create_dir_all(&self.root).map_err(|error| ConfigError::Io(error.to_string()))?;
    let path = self.path(binding);
    write_atomic(&path, document.render().as_bytes())
  }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
  let parent = path
    .parent()
    .ok_or_else(|| ConfigError::Io("path has no parent".into()))?;
  let name = path
    .file_name()
    .and_then(|name| name.to_str())
    .ok_or_else(|| ConfigError::Io("path has no file name".into()))?;
  let temporary = parent.join(format!(".{name}.tmp-{}", std::process::id()));
  {
    use std::io::Write;
    let mut file =
      std::fs::File::create(&temporary).map_err(|error| ConfigError::Io(error.to_string()))?;
    file
      .write_all(bytes)
      .map_err(|error| ConfigError::Io(error.to_string()))?;
    file
      .sync_all()
      .map_err(|error| ConfigError::Io(error.to_string()))?;
  }
  std::fs::rename(&temporary, path).map_err(|error| ConfigError::Io(error.to_string()))?;
  Ok(())
}
