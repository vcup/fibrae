//! Lossless YAML 1.2.2 configuration documents, streams, and file stores.
//!
//! The adapter uses `oneyaml` 1.4 for one parser behind typed reads and
//! format-preserving edits, with the YAML 1.2.2 Core schema by default.
//! YAML 1.1 behaviours are off: `yes`/`no`/`on`/`off` stay strings, merge
//! keys (`<<`) are not merged, and a `%YAML 1.1` directive does not switch
//! the reader to YAML 1.1. Unedited documents render byte-identically,
//! including comments, blank lines, CRLF or LF line endings, a trailing
//! newline or its absence, quoting and block scalars, flow collections,
//! anchors and aliases, tags, directives, and document separators.
//!
//! Generic edits cover mapping keys, sequence indices, and scalar values;
//! comments, blank lines, anchors, tags, directives, and layout of untouched
//! nodes stay in place. The generic projection is the portable structural
//! subset: aliases and anchored nodes remain readable, while explicit tags,
//! merge keys (`<<`), and non-string mapping keys are preserved for the
//! native API and report `Unsupported` rather than being flattened. All
//! edits in one [`ConfigDocument::apply`] call are transactional: a failed
//! edit leaves the document byte-identical.
//!
//! Multi-document inputs are read and edited through [`YamlStream`];
//! [`YamlConfigDocument`] accepts one document and rejects a stream with a
//! typed [`ConfigError::Parse`] error. Malformed input likewise produces a
//! [`ConfigError::Parse`] error and no document. A missing store file opens
//! as an empty document; edits then create it.
//!
//! [`YamlConfigStore`] and [`YamlStreamStore`] write files atomically: the
//! rendered bytes go to a process-unique temporary file, are fsynced, and
//! replace the target with a rename. Concurrent saves never expose a partial
//! file; the last completed save wins.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Mapping, Origin,
  PathSegment, Span, Value,
};
use oneyaml::{
  Document, DocumentMut, EditError, NodeKind, NodeMut, NodeRef, Path as YamlPath, ScalarStyle,
  Settings, Stream, Value as YamlValue,
};

/// YAML 1.2.2 Core settings with every YAML 1.1 behaviour off.
const SETTINGS: Settings = Settings::new();

/// A parsed YAML document with format-preserving generic edits.
#[derive(Clone, Debug)]
pub struct YamlConfigDocument {
  document: Document,
  source: Option<String>,
}

/// A readable alias for [`YamlConfigDocument`].
pub type YamlDocument = YamlConfigDocument;

impl YamlConfigDocument {
  /// Parse one YAML document with YAML 1.2.2 Core settings.
  ///
  /// Malformed input and input holding more than one document return
  /// [`ConfigError::Parse`] and no document is produced; use [`YamlStream`]
  /// for multi-document input.
  pub fn parse(source: &str) -> Result<Self, ConfigError> {
    let document = Document::parse_with(source, &SETTINGS)
      .map_err(|error| ConfigError::Parse(error.to_string()))?;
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
}

fn node_at<'a>(document: &'a Document, path: &ConfigPath) -> Result<NodeRef<'a>, ConfigError> {
  // A oneyaml `Path` carries segments as text, so keys containing dots or
  // brackets never pass through a string path syntax.
  document
    .get_path(to_yaml_path(path))
    .ok_or_else(|| ConfigError::NotFound(path.clone()))
}

fn read_document(document: &Document, path: &ConfigPath) -> Result<Value, ConfigError> {
  to_generic(node_at(document, path)?, path)
}

fn origin_document(
  document: &Document,
  source: &Option<String>,
  path: &ConfigPath,
) -> Option<Origin> {
  let node = node_at(document, path).ok()?;
  let span = node.span();
  Some(Origin {
    source: source.clone(),
    span: Some(Span {
      start: span.start,
      end: span.end,
    }),
  })
}

fn to_generic(node: NodeRef<'_>, path: &ConfigPath) -> Result<Value, ConfigError> {
  if node.kind() == NodeKind::Alias {
    let target = node
      .alias_target()
      .ok_or_else(|| ConfigError::Unsupported(format!("alias at `{path}` has no target")))?;
    return to_generic(target, path);
  }
  if let Some(tag) = node
    .tag()
    .map_err(|error| ConfigError::Parse(error.to_string()))?
  {
    // A tagged node has no generic representation: its tag may change the
    // meaning of the value, so the projection reports it instead of
    // flattening it. The native API still exposes the tag. The non-specific
    // `!` tag is reported the same way: it says the node's shape is not the
    // resolved one.
    return Err(ConfigError::Unsupported(format!(
      "node at `{path}` has explicit tag `{tag}`"
    )));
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
      let key_text = mapping_key(key, path)?;
      result.insert(
        key_text.clone(),
        to_generic(value, &path.clone().then_key(&key_text))?,
      );
    }
    return Ok(Value::Mapping(result));
  }
  if let Some(scalar) = node.as_scalar() {
    let resolved = scalar
      .resolved()
      .map_err(|error| ConfigError::Parse(error.to_string()))?;
    return yaml_value_to_generic(resolved, path);
  }
  Err(ConfigError::Unsupported(format!(
    "YAML node at `{path}` cannot be projected generically"
  )))
}

fn mapping_key(key: NodeRef<'_>, path: &ConfigPath) -> Result<String, ConfigError> {
  // Follow an alias key to its anchored node so its tag and style are read
  // from the node that defines the key.
  let key = key.resolved();
  if let Some(tag) = key
    .tag()
    .map_err(|error| ConfigError::Parse(error.to_string()))?
  {
    return Err(ConfigError::Unsupported(format!(
      "mapping at `{path}` has a key with explicit tag `{tag}`"
    )));
  }
  let Some(scalar) = key.as_scalar() else {
    return Err(ConfigError::Unsupported(format!(
      "mapping at `{path}` has a non-scalar key"
    )));
  };
  if scalar.style() == ScalarStyle::Plain && scalar.value() == "<<" {
    // A plain `<<` key is a YAML 1.1 merge key; merging would flatten it.
    return Err(ConfigError::Unsupported(format!(
      "mapping at `{path}` uses a merge key (`<<`)"
    )));
  }
  match scalar
    .resolved()
    .map_err(|error| ConfigError::Parse(error.to_string()))?
  {
    YamlValue::String(text) => Ok(text),
    _ => Err(ConfigError::Unsupported(format!(
      "mapping at `{path}` has a non-string key"
    ))),
  }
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
    Value::Redacted => {
      return Err(ConfigError::Unsupported(
        "redacted values are display-only and cannot be written".into(),
      ));
    }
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
        if key == "<<" {
          // A plain `<<` key would be read as a YAML 1.1 merge key and the
          // generic projection refuses merge keys. Writing one would create
          // a document this adapter cannot read back generically.
          return Err(ConfigError::Unsupported(
            "cannot write a mapping key `<<`; the generic projection rejects merge keys".into(),
          ));
        }
        result.insert(YamlValue::from(key.to_owned()), to_yaml(value)?);
      }
      YamlValue::Mapping(result)
    }
  })
}

fn to_yaml_path(path: &ConfigPath) -> YamlPath {
  let mut out = YamlPath::new();
  for segment in path.segments() {
    match segment {
      PathSegment::Key(key) => out.push_key(key.clone()),
      PathSegment::Index(index) => out.push_index(*index),
    }
  }
  out
}

/// Whether the key at `path` is a YAML 1.1 merge key (`<<`) written as a
/// plain scalar. `Some(false)` is a quoted `'<<'` string key, which is an
/// ordinary key; `None` when no such key exists or the path is not a key.
fn merge_key_at<D: EditableDocument>(
  document: &D,
  path: &ConfigPath,
) -> Result<Option<bool>, ConfigError> {
  let Some(PathSegment::Key(key)) = path.last() else {
    return Ok(None);
  };
  if key != "<<" {
    return Ok(None);
  }
  let Some(node) = document.lookup(&to_yaml_path(path)) else {
    return Ok(None);
  };
  let parent_path = path.parent().unwrap_or_default();
  let Some(parent) = document.lookup(&to_yaml_path(&parent_path)) else {
    return Ok(None);
  };
  let Some(mapping) = parent.as_mapping() else {
    return Ok(None);
  };
  for (entry_key, value) in mapping.iter() {
    if value.id() != node.id() {
      continue;
    }
    if let Some(scalar) = entry_key.as_scalar()
      && scalar.value() == "<<"
    {
      return Ok(Some(scalar.style() == ScalarStyle::Plain));
    }
  }
  Ok(None)
}

fn reject_merge_key_write<D: EditableDocument>(
  document: &D,
  path: &ConfigPath,
  exists_is_error: bool,
) -> Result<(), ConfigError> {
  if !matches!(path.last(), Some(PathSegment::Key(key)) if key == "<<") {
    return Ok(());
  }
  match merge_key_at(document, path)? {
    Some(true) => Err(ConfigError::Unsupported(format!(
      "path `{path}` names a merge key (`<<`); the generic projection rejects merge keys"
    ))),
    Some(false) if exists_is_error => {
      Err(ConfigError::InvalidEdit("key `<<` already exists".into()))
    }
    Some(false) => Ok(()),
    None => Err(ConfigError::Unsupported(format!(
      "writing a plain `<<` key at `{path}` would create a merge key; the generic projection rejects merge keys"
    ))),
  }
}

fn edit_error(error: EditError, path: &ConfigPath) -> ConfigError {
  match error {
    EditError::NotFound { .. } => ConfigError::NotFound(path.clone()),
    EditError::Unsupported { .. } => ConfigError::Unsupported(error.to_string()),
    _ => ConfigError::InvalidEdit(error.to_string()),
  }
}

/// The document surface shared by [`YamlConfigDocument`] and an in-place
/// [`oneyaml::DocumentMut`], so the edit logic is written once.
trait EditableDocument {
  fn lookup(&self, path: &YamlPath) -> Option<NodeRef<'_>>;
  fn lookup_mut(&mut self, path: &YamlPath) -> Result<NodeMut<'_>, EditError>;
  fn write_path(&mut self, path: &YamlPath, value: YamlValue) -> Result<(), EditError>;
  fn write_root(&mut self, value: YamlValue) -> Result<(), EditError>;
  fn remove_path_at(&mut self, path: &YamlPath) -> Result<(), EditError>;
}

impl EditableDocument for Document {
  fn lookup(&self, path: &YamlPath) -> Option<NodeRef<'_>> {
    Document::get_path(self, path)
  }

  fn lookup_mut(&mut self, path: &YamlPath) -> Result<NodeMut<'_>, EditError> {
    Document::get_path_mut(self, path)
  }

  fn write_path(&mut self, path: &YamlPath, value: YamlValue) -> Result<(), EditError> {
    Document::set_path(self, path, value).map(|_| ())
  }

  fn write_root(&mut self, value: YamlValue) -> Result<(), EditError> {
    Document::set_root(self, value).map(|_| ())
  }

  fn remove_path_at(&mut self, path: &YamlPath) -> Result<(), EditError> {
    Document::remove_path(self, path).map(|_| ())
  }
}

impl EditableDocument for DocumentMut<'_> {
  fn lookup(&self, path: &YamlPath) -> Option<NodeRef<'_>> {
    Document::get_path(self, path)
  }

  fn lookup_mut(&mut self, path: &YamlPath) -> Result<NodeMut<'_>, EditError> {
    DocumentMut::get_path_mut(self, path)
  }

  fn write_path(&mut self, path: &YamlPath, value: YamlValue) -> Result<(), EditError> {
    DocumentMut::set_path(self, path, value).map(|_| ())
  }

  fn write_root(&mut self, value: YamlValue) -> Result<(), EditError> {
    DocumentMut::set_root(self, value).map(|_| ())
  }

  fn remove_path_at(&mut self, path: &YamlPath) -> Result<(), EditError> {
    DocumentMut::remove_path(self, path).map(|_| ())
  }
}

fn apply_document<D: EditableDocument>(
  document: &mut D,
  edits: &[ConfigEdit],
) -> Result<(), ConfigError> {
  for edit in edits {
    apply_edit(document, edit)?;
  }
  Ok(())
}

fn apply_edit<D: EditableDocument>(document: &mut D, edit: &ConfigEdit) -> Result<(), ConfigError> {
  match edit {
    ConfigEdit::Set { path, value } => {
      let yaml_value = to_yaml(value)?;
      reject_merge_key_write(document, path, false)?;
      if path.is_empty() {
        return document
          .write_root(yaml_value)
          .map_err(|error| edit_error(error, path));
      }
      let target = to_yaml_path(path);
      if let Some(PathSegment::Index(index)) = path.last() {
        // `Set` replaces an existing sequence element; `Append` appends.
        let parent_path = path.parent().unwrap_or_default();
        let parent = document
          .lookup(&to_yaml_path(&parent_path))
          .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
        let Some(sequence) = parent.as_sequence() else {
          return Err(ConfigError::InvalidEdit(format!(
            "path `{path}` does not identify a sequence element"
          )));
        };
        if *index >= sequence.len() {
          return Err(ConfigError::InvalidEdit(format!(
            "sequence index {index} is out of bounds"
          )));
        }
      }
      document
        .write_path(&target, yaml_value)
        .map_err(|error| edit_error(error, path))
    }
    ConfigEdit::Insert { path, value } => {
      if path.is_empty() {
        return Err(ConfigError::InvalidEdit(
          "cannot insert at the root path".into(),
        ));
      }
      let parent = path
        .parent()
        .ok_or_else(|| ConfigError::InvalidEdit("path has no parent".into()))?;
      let yaml_value = to_yaml(value)?;
      let target = to_yaml_path(path);
      match path.last() {
        Some(PathSegment::Key(key)) => {
          reject_merge_key_write(document, path, true)?;
          if document.lookup(&target).is_some() {
            return Err(ConfigError::InvalidEdit(format!(
              "key `{key}` already exists"
            )));
          }
          if parent.is_empty() {
            document
              .write_path(&target, yaml_value)
              .map_err(|error| edit_error(error, path))
          } else {
            let mut node = document
              .lookup_mut(&to_yaml_path(&parent))
              .map_err(|error| edit_error(error, path))?;
            node
              .insert(key.as_str(), yaml_value)
              .map(|_| ())
              .map_err(|error| edit_error(error, path))
          }
        }
        Some(PathSegment::Index(index)) => {
          let mut node = document
            .lookup_mut(&to_yaml_path(&parent))
            .map_err(|error| edit_error(error, path))?;
          node
            .insert_at(*index, yaml_value)
            .map(|_| ())
            .map_err(|error| edit_error(error, path))
        }
        None => Err(ConfigError::InvalidEdit("path has no final segment".into())),
      }
    }
    ConfigEdit::Remove { path } => {
      if path.is_empty() {
        return Err(ConfigError::InvalidEdit(
          "cannot remove the root path".into(),
        ));
      }
      if merge_key_at(document, path)? == Some(true) {
        return Err(ConfigError::Unsupported(format!(
          "path `{path}` names a merge key (`<<`); the generic projection rejects merge keys"
        )));
      }
      document
        .remove_path_at(&to_yaml_path(path))
        .map_err(|error| edit_error(error, path))
    }
    ConfigEdit::Append { path, value } => {
      let yaml_value = to_yaml(value)?;
      let mut node = document
        .lookup_mut(&to_yaml_path(path))
        .map_err(|error| edit_error(error, path))?;
      node
        .push(yaml_value)
        .map(|_| ())
        .map_err(|error| edit_error(error, path))
    }
  }
}

impl ConfigDocument for YamlConfigDocument {
  fn read(&self, path: &ConfigPath) -> Result<Value, ConfigError> {
    read_document(&self.document, path)
  }

  fn origin(&self, path: &ConfigPath) -> Option<Origin> {
    origin_document(&self.document, &self.source, path)
  }

  fn apply(&mut self, edits: &[ConfigEdit]) -> Result<(), ConfigError> {
    let mut next = self.clone();
    apply_document(&mut next.document, edits)?;
    *self = next;
    Ok(())
  }

  fn render(&self) -> String {
    self.document.to_string()
  }
}

/// A multi-document YAML stream with format-preserving generic edits.
#[derive(Clone, Debug)]
pub struct YamlStream {
  stream: Stream,
  source: Option<String>,
}

impl YamlStream {
  /// Parse every document of a YAML stream with YAML 1.2.2 Core settings.
  ///
  /// Any malformed document rejects the whole stream with
  /// [`ConfigError::Parse`] and no stream is produced.
  pub fn parse(source: &str) -> Result<Self, ConfigError> {
    let stream = Stream::parse_with(source, &SETTINGS)
      .map_err(|error| ConfigError::Parse(error.to_string()))?;
    Ok(Self {
      stream,
      source: None,
    })
  }

  /// The underlying oneyaml stream.
  pub fn stream(&self) -> &Stream {
    &self.stream
  }

  /// Render the stream exactly as oneyaml emits it.
  pub fn render(&self) -> String {
    self.stream.to_string()
  }

  /// Number of documents.
  pub fn len(&self) -> usize {
    self.stream.len()
  }

  /// Whether the stream has no documents.
  pub fn is_empty(&self) -> bool {
    self.stream.is_empty()
  }

  /// A snapshot of document `index`, or `None` when it does not exist.
  pub fn document(&self, index: usize) -> Option<Document> {
    self.stream.document(index)
  }

  /// Read a generic value at `path` in document `index`.
  pub fn read(&self, index: usize, path: &ConfigPath) -> Result<Value, ConfigError> {
    let document = self
      .document(index)
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    read_document(&document, path)
  }

  /// Source origin for `path` in document `index`. Spans are byte offsets
  /// into the whole stream.
  pub fn origin(&self, index: usize, path: &ConfigPath) -> Option<Origin> {
    let document = self.document(index)?;
    origin_document(&document, &self.source, path)
  }

  /// Apply generic edits to document `index` transactionally. On error the
  /// whole stream is unchanged.
  pub fn apply(&mut self, index: usize, edits: &[ConfigEdit]) -> Result<(), ConfigError> {
    let mut next = self.clone();
    let len = next.stream.len();
    {
      let mut document = next.stream.document_mut(index).ok_or_else(|| {
        ConfigError::InvalidEdit(format!("stream has no document {index} (it has {len})"))
      })?;
      apply_document(&mut document, edits)?;
    }
    *self = next;
    Ok(())
  }
}

/// A file-backed YAML configuration store with atomic writes.
///
/// Saves write a process-unique temporary file, fsync it, and rename it over
/// the target, so readers see either the old or the new complete file.
/// Concurrent saves are safe; the last completed save wins. A missing file
/// opens as an empty document; saving creates it.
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
    let mut document = YamlConfigDocument::parse(&source)?;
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

/// A file-backed store for multi-document YAML streams with atomic writes.
///
/// Saves use the same process-unique temporary file, fsync, and rename path
/// as [`YamlConfigStore`], so concurrent saves never expose a partial stream.
#[derive(Debug)]
pub struct YamlStreamStore {
  root: PathBuf,
  lock: Mutex<()>,
}

impl YamlStreamStore {
  /// Create a store rooted at a directory.
  pub fn new(root: impl Into<PathBuf>) -> Self {
    Self {
      root: root.into(),
      lock: Mutex::new(()),
    }
  }

  /// Path for an owner's stream.
  pub fn path(&self, binding: &ConfigBinding) -> PathBuf {
    self.root.join(format!("{}.yaml", binding.owner))
  }

  /// Open a stream bound to an owner. A missing file opens as an empty
  /// stream; saving creates it.
  pub fn open_stream(&self, binding: &ConfigBinding) -> Result<YamlStream, ConfigError> {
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
    let mut stream = YamlStream::parse(&source)?;
    stream.source = Some(path.display().to_string());
    Ok(stream)
  }

  /// Atomically save a stream bound to an owner.
  pub fn save_stream(
    &self,
    binding: &ConfigBinding,
    stream: &YamlStream,
  ) -> Result<(), ConfigError> {
    let _guard = self
      .lock
      .lock()
      .map_err(|_| ConfigError::Io("store lock poisoned".into()))?;
    std::fs::create_dir_all(&self.root).map_err(|error| ConfigError::Io(error.to_string()))?;
    let path = self.path(binding);
    write_atomic(&path, stream.render().as_bytes())
  }
}

/// A process-unique temporary path next to the target, hidden from normal
/// directory listings. The counter keeps two threads in one process from
/// choosing the same name; the process id separates processes.
fn temporary_path(parent: &Path, name: &str, sequence: u64) -> PathBuf {
  parent.join(format!(".{name}.tmp-{}-{sequence}", std::process::id()))
}

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

const TEMPORARY_NAME_ATTEMPTS: u64 = 16;

/// Write `bytes` atomically: create a hidden, process-unique temporary file
/// next to `path` without truncating an existing one, fsync it, and rename it
/// over `path`. A failed write or rename removes the temporary file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
  let parent = path
    .parent()
    .ok_or_else(|| ConfigError::Io("path has no parent".into()))?;
  let name = path
    .file_name()
    .and_then(|name| name.to_str())
    .ok_or_else(|| ConfigError::Io("path has no file name".into()))?;
  let mut last_error: Option<std::io::Error> = None;
  for _ in 0..TEMPORARY_NAME_ATTEMPTS {
    let sequence = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = temporary_path(parent, name, sequence);
    let mut file = match OpenOptions::new()
      .write(true)
      .create_new(true)
      .open(&temporary)
    {
      Ok(file) => file,
      Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
        last_error = Some(error);
        continue;
      }
      Err(error) => return Err(ConfigError::Io(error.to_string())),
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let written = written.and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = written {
      let _ = std::fs::remove_file(&temporary);
      return Err(ConfigError::Io(error.to_string()));
    }
    return Ok(());
  }
  Err(ConfigError::Io(last_error.map_or_else(
    || "could not create a temporary file".to_owned(),
    |error| error.to_string(),
  )))
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  use super::temporary_path;

  #[test]
  fn temporary_paths_are_hidden_and_unique() {
    let first = temporary_path(Path::new("/tmp"), "demo.yaml", 0);
    let second = temporary_path(Path::new("/tmp"), "demo.yaml", 1);
    assert_ne!(first, second);
    let name = first
      .file_name()
      .and_then(|name| name.to_str())
      .unwrap_or_default();
    assert!(name.starts_with(".demo.yaml.tmp-"), "{name}");
    assert!(name.contains(&std::process::id().to_string()), "{name}");
  }
}
