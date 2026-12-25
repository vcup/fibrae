//! Lossless KDL v2 configuration documents and file stores.
//!
//! The adapter uses the `kdl` crate's formatting-preserving AST. Unedited
//! documents render byte-identically; edits are transactional and preserve
//! comments and whitespace that are not part of the edited entry or node.
//! The generic projection is the structural subset: a node with one positional
//! argument is a scalar, a node with properties or children is a mapping, and
//! a node with neither is null. Other KDL shapes are reported as unsupported
//! rather than flattened lossily.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Mapping, Origin,
  PathSegment, Span, Value,
};
use kdl::{KdlDocument, KdlEntry, KdlEntryFormat, KdlNode, KdlValue};

/// A parsed KDL document with format-preserving generic edits.
#[derive(Clone, Debug)]
pub struct KdlConfigDocument {
  document: KdlDocument,
  source: Option<String>,
}

impl KdlConfigDocument {
  /// Parse a KDL v2 document.
  pub fn parse(source: &str) -> Result<Self, ConfigError> {
    let document =
      KdlDocument::parse_v2(source).map_err(|error| ConfigError::Parse(error.to_string()))?;
    Ok(Self {
      document,
      source: None,
    })
  }

  /// The underlying KDL document.
  pub fn document(&self) -> &KdlDocument {
    &self.document
  }

  /// Render the document exactly as the AST formats it.
  pub fn render(&self) -> String {
    self.document.to_string()
  }

  /// The line ending used by the document; defaults to `\n`.
  pub fn line_ending(&self) -> &'static str {
    if self.document.to_string().contains("\r\n") {
      "\r\n"
    } else {
      "\n"
    }
  }

  /// Resolve a path to the node and optional entry that carry it.
  fn locate<'a>(
    &'a self,
    path: &ConfigPath,
  ) -> Result<(&'a KdlNode, Option<&'a KdlEntry>), ConfigError> {
    let Some(PathSegment::Key(root)) = path.segments().first() else {
      return Err(ConfigError::Unsupported(
        "KDL configuration roots are named nodes".into(),
      ));
    };
    let mut node = self
      .document
      .get(root)
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    let rest = &path.segments()[1..];
    for (index, segment) in rest.iter().enumerate() {
      let PathSegment::Key(key) = segment else {
        return Err(ConfigError::Unsupported(
          "KDL positional arguments are not indexed paths".into(),
        ));
      };
      if let Some(entry) = node.entry(key.as_str()) {
        if index + 1 == rest.len() {
          return Ok((node, Some(entry)));
        }
        return Err(ConfigError::NotFound(path.clone()));
      }
      let child = node
        .children()
        .and_then(|children| children.get(key))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      if index + 1 == rest.len() {
        return Ok((child, None));
      }
      node = child;
    }
    Ok((node, None))
  }
}

fn value_to_generic(value: &KdlValue) -> Result<Value, ConfigError> {
  Ok(match value {
    KdlValue::String(text) => Value::String(text.clone()),
    KdlValue::Integer(number) => i64::try_from(*number)
      .map(Value::Integer)
      .map_err(|_| ConfigError::Unsupported("integer is outside the generic i64 range".into()))?,
    KdlValue::Float(number) => Value::Float(*number),
    KdlValue::Bool(flag) => Value::Bool(*flag),
    KdlValue::Null => Value::Null,
  })
}

fn generic_to_kdl(value: &Value) -> Result<KdlValue, ConfigError> {
  Ok(match value {
    Value::Null => KdlValue::Null,
    Value::Bool(flag) => KdlValue::Bool(*flag),
    Value::Integer(number) => KdlValue::Integer(i128::from(*number)),
    Value::Float(number) => KdlValue::Float(*number),
    Value::String(text) => KdlValue::String(text.clone()),
    Value::Sequence(_) | Value::Mapping(_) => {
      return Err(ConfigError::Unsupported(
        "KDL scalar edits accept scalar values; edit structure through node operations".into(),
      ));
    }
  })
}

fn read_node(node: &KdlNode, path: &ConfigPath) -> Result<Value, ConfigError> {
  if node.entries().is_empty() {
    let Some(children) = node.children() else {
      return Ok(Value::Null);
    };
    let mut mapping = Mapping::new();
    for child in children.nodes() {
      mapping.insert(
        child.name().value(),
        read_node(child, &path.clone().then_key(child.name().value()))?,
      );
    }
    return Ok(Value::Mapping(mapping));
  }
  if node.entries().len() == 1 && node.entries()[0].name().is_none() {
    return value_to_generic(node.entries()[0].value());
  }
  if node.entries().iter().all(|entry| entry.name().is_some()) {
    let mut mapping = Mapping::new();
    for entry in node.entries() {
      let Some(name) = entry.name() else {
        return Err(ConfigError::Unsupported("KDL entry has no name".into()));
      };
      let key = name.value();
      mapping.insert(key, value_to_generic(entry.value())?);
    }
    if let Some(children) = node.children() {
      for child in children.nodes() {
        mapping.insert(child.name().value(), read_node(child, path)?);
      }
    }
    return Ok(Value::Mapping(mapping));
  }
  Err(ConfigError::Unsupported(format!(
    "KDL node `{}` mixes positional arguments and properties",
    node.name()
  )))
}

fn entry_format_for(value: &KdlValue, leading: String, trailing: String) -> KdlEntryFormat {
  KdlEntryFormat {
    value_repr: value.to_string(),
    leading,
    trailing,
    ..KdlEntryFormat::default()
  }
}

fn new_entry(value: &KdlValue, leading: &str) -> KdlEntry {
  let mut entry = KdlEntry::new(value.clone());
  entry.set_format(entry_format_for(value, leading.to_owned(), String::new()));
  entry
}

fn replace_entry_value(entry: &mut KdlEntry, value: KdlValue) {
  let repr = value.to_string();
  entry.set_value(value);
  if let Some(format) = entry.format_mut() {
    format.value_repr = repr;
  }
}

impl ConfigDocument for KdlConfigDocument {
  fn read(&self, path: &ConfigPath) -> Result<Value, ConfigError> {
    if path.is_empty() {
      let mut mapping = Mapping::new();
      for node in self.document.nodes() {
        mapping.insert(node.name().value(), read_node(node, path)?);
      }
      return Ok(Value::Mapping(mapping));
    }
    let (node, entry) = self.locate(path)?;
    match entry {
      Some(entry) => value_to_generic(entry.value()),
      None => read_node(node, path),
    }
  }

  fn origin(&self, path: &ConfigPath) -> Option<Origin> {
    let (node, entry) = self.locate(path).ok()?;
    let span = entry.map_or_else(|| node.span(), KdlEntry::span);
    Some(Origin {
      source: self.source.clone(),
      span: Some(Span {
        start: span.offset(),
        end: span.offset() + span.len(),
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

impl KdlConfigDocument {
  fn apply_one(&mut self, edit: &ConfigEdit) -> Result<(), ConfigError> {
    match edit {
      ConfigEdit::Set { path, value } => self.set(path, value),
      ConfigEdit::Insert { path, value } => self.insert(path, value),
      ConfigEdit::Remove { path } => self.remove(path),
      ConfigEdit::Append { .. } => Err(ConfigError::Unsupported(
        "KDL nodes are named; use Insert with a named path".into(),
      )),
    }
  }

  fn set(&mut self, path: &ConfigPath, value: &Value) -> Result<(), ConfigError> {
    let Some(PathSegment::Key(root)) = path.segments().first() else {
      return Err(ConfigError::Unsupported(
        "KDL configuration roots are named nodes".into(),
      ));
    };
    let kdl_value = generic_to_kdl(value)?;
    if path.segments().len() == 1 {
      let node = self
        .document
        .get_mut(root)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      if node.entries().is_empty() && node.children().is_none() {
        node.entries_mut().push(new_entry(&kdl_value, " "));
        return Ok(());
      }
      if node.entries().len() == 1 && node.entries()[0].name().is_none() {
        let Some(entry) = node.entries_mut().first_mut() else {
          return Err(ConfigError::NotFound(path.clone()));
        };
        replace_entry_value(entry, kdl_value);
        return Ok(());
      }
      return Err(ConfigError::Unsupported(format!(
        "node `{root}` is a mapping; set a property or child instead"
      )));
    }
    let (node, entry) = self.locate(path)?;
    let node_key = node.name().value().to_owned();
    let entry_key = entry.and_then(|entry| entry.name().map(|name| name.value().to_owned()));
    if entry_key.is_none() {
      let parent_path = path
        .parent()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
      let Some(PathSegment::Key(last_key)) = path.segments().last() else {
        return Err(ConfigError::Unsupported(
          "KDL positional arguments are not indexed paths".into(),
        ));
      };
      let parent = self
        .document
        .get_mut(match parent_path.segments().first() {
          Some(PathSegment::Key(root)) => root,
          _ => return Err(ConfigError::NotFound(path.clone())),
        })
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      let mut current = parent;
      for segment in &parent_path.segments()[1..] {
        let PathSegment::Key(key) = segment else {
          return Err(ConfigError::Unsupported(
            "KDL positional arguments are not indexed paths".into(),
          ));
        };
        current = current
          .children_mut()
          .as_mut()
          .and_then(|children| children.get_mut(key))
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      }
      let target = current
        .children_mut()
        .as_mut()
        .and_then(|children| children.get_mut(last_key))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      if target.entries().len() == 1 && target.entries()[0].name().is_none() {
        let Some(entry) = target.entries_mut().first_mut() else {
          return Err(ConfigError::NotFound(path.clone()));
        };
        replace_entry_value(entry, kdl_value);
        return Ok(());
      }
      if target.entries().is_empty() && target.children().is_none() {
        target.entries_mut().push(new_entry(&kdl_value, " "));
        return Ok(());
      }
      return Err(ConfigError::Unsupported(format!(
        "node `{node_key}` is a mapping; set a property or child instead"
      )));
    }
    let Some(entry_key) = entry_key else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    let rest = path.segments();
    let root = match &rest[0] {
      PathSegment::Key(root) => root,
      _ => unreachable!("checked above"),
    };
    let node = self
      .document
      .get_mut(root)
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    let mut current = node;
    for segment in &rest[1..rest.len() - 1] {
      let PathSegment::Key(key) = segment else {
        return Err(ConfigError::Unsupported(
          "KDL positional arguments are not indexed paths".into(),
        ));
      };
      current = current
        .children_mut()
        .as_mut()
        .and_then(|children| children.get_mut(key))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    }
    let entry = current
      .entry_mut(entry_key.as_str())
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    replace_entry_value(entry, kdl_value);
    Ok(())
  }

  fn insert(&mut self, path: &ConfigPath, value: &Value) -> Result<(), ConfigError> {
    let Some(PathSegment::Key(root)) = path.segments().first() else {
      return Err(ConfigError::Unsupported(
        "KDL configuration roots are named nodes".into(),
      ));
    };
    let kdl_value = generic_to_kdl(value)?;
    let line_ending = self.line_ending();
    if path.segments().len() == 1 {
      if self.document.get(root).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{root}` already exists"
        )));
      }
      let mut node = KdlNode::new(root.as_str());
      node.entries_mut().push(new_entry(&kdl_value, " "));
      if let Some(format) = node.format_mut() {
        format.leading = String::new();
        format.terminator = String::new();
        format.trailing = line_ending.to_owned();
      }
      self.document.nodes_mut().push(node);
      return Ok(());
    }
    let parent_path = path
      .parent()
      .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
    let Some(PathSegment::Key(new_key)) = path.segments().last() else {
      return Err(ConfigError::Unsupported(
        "KDL positional arguments are not indexed paths".into(),
      ));
    };
    let parent = self
      .document
      .get_mut(match parent_path.segments().first() {
        Some(PathSegment::Key(root)) => root,
        _ => return Err(ConfigError::NotFound(path.clone())),
      })
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    let mut current = parent;
    for segment in &parent_path.segments()[1..] {
      let PathSegment::Key(key) = segment else {
        return Err(ConfigError::Unsupported(
          "KDL positional arguments are not indexed paths".into(),
        ));
      };
      current = current
        .children_mut()
        .as_mut()
        .and_then(|children| children.get_mut(key))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    }
    let children = current.ensure_children();
    if children.get(new_key).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "node `{new_key}` already exists"
      )));
    }
    let last = children.nodes().last();
    let last_leading = last.and_then(|node| node.format().map(|format| format.leading.clone()));
    let indent = last_leading
      .as_deref()
      .and_then(|leading| {
        leading
          .rsplit_once('\n')
          .map(|(_, indent)| indent.to_owned())
      })
      .unwrap_or_else(|| "  ".to_owned());
    let mut node = KdlNode::new(new_key.as_str());
    node.entries_mut().push(new_entry(&kdl_value, " "));
    if let Some(format) = node.format_mut() {
      // A trailing newline on the previous node is its own separator. When
      // that node already ends the line, the new node starts directly with
      // its indentation; otherwise the new node brings the line ending.
      if last_leading.is_some() {
        format.leading = indent;
      } else {
        format.leading = format!("{line_ending}{indent}");
      }
      format.terminator = String::new();
      format.trailing = line_ending.to_owned();
    }
    if last_leading.is_none()
      && let Some(children_format) = children.format_mut()
    {
      children_format.trailing = line_ending.to_owned();
    }
    children.nodes_mut().push(node);
    Ok(())
  }

  fn remove(&mut self, path: &ConfigPath) -> Result<(), ConfigError> {
    let Some(PathSegment::Key(root)) = path.segments().first() else {
      return Err(ConfigError::Unsupported(
        "KDL configuration roots are named nodes".into(),
      ));
    };
    if path.segments().len() == 1 {
      let position = self
        .document
        .nodes()
        .iter()
        .position(|node| node.name().value() == root)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      self.document.nodes_mut().remove(position);
      return Ok(());
    }
    let (node, entry) = self.locate(path)?;
    let entry_name = entry.and_then(|entry| entry.name().map(|name| name.value().to_owned()));
    let _ = node;
    let parent_path = path
      .parent()
      .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
    let Some(PathSegment::Key(parent_key)) = parent_path.segments().last() else {
      return Err(ConfigError::Unsupported(
        "KDL positional arguments are not indexed paths".into(),
      ));
    };
    let parent = self
      .document
      .get_mut(match parent_path.segments().first() {
        Some(PathSegment::Key(root)) => root,
        _ => return Err(ConfigError::NotFound(path.clone())),
      })
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    let mut current = parent;
    for segment in &parent_path.segments()[1..] {
      let PathSegment::Key(key) = segment else {
        return Err(ConfigError::Unsupported(
          "KDL positional arguments are not indexed paths".into(),
        ));
      };
      current = current
        .children_mut()
        .as_mut()
        .and_then(|children| children.get_mut(key))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    }
    if let Some(entry_name) = entry_name {
      current
        .remove(entry_name.as_str())
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      return Ok(());
    }
    let Some(children) = current.children_mut().as_mut() else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    let position = children
      .nodes()
      .iter()
      .position(|node| node.name().value() == parent_key)
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    children.nodes_mut().remove(position);
    Ok(())
  }
}

/// A file-backed KDL configuration store.
#[derive(Debug)]
pub struct KdlConfigStore {
  root: PathBuf,
  lock: Mutex<()>,
}

impl KdlConfigStore {
  /// Create a store rooted at a directory.
  pub fn new(root: impl Into<PathBuf>) -> Self {
    Self {
      root: root.into(),
      lock: Mutex::new(()),
    }
  }

  /// Path for an owner's document.
  pub fn path(&self, binding: &ConfigBinding) -> PathBuf {
    self.root.join(format!("{}.kdl", binding.owner))
  }
}

impl ConfigStore for KdlConfigStore {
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
      KdlConfigDocument::parse(&source).map_err(|error| ConfigError::Parse(error.to_string()))?;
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
