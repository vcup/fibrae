//! Lossless KDL v2 configuration documents and file stores.
//!
//! The adapter uses the `kdl` crate's formatting-preserving AST with strict
//! KDL v2 parsing (`parse_v2`, no v1 fallback). Unedited documents render
//! byte-identically, including comments, block comments, blank lines, line
//! endings, a trailing newline or its absence, quoted identifiers, and escape
//! lines. Edits are transactional and preserve comments and whitespace that
//! are not part of the edited entry or node.
//!
//! A document whose source the AST cannot render byte-identically (for example
//! a trailing comment after a child block, or `(type) node` spacing) still
//! parses and reads, but [`KdlConfigDocument::render`] returns the original
//! bytes and edits are refused rather than silently reformatting. Every
//! accepted edit is verified by rendering, reparsing, and comparing semantic
//! content before it is committed.
//!
//! The generic projection is the structural subset: a node with one positional
//! argument is a scalar, a node with properties or children is a mapping, and
//! a node with neither is null. Other KDL shapes are reported as unsupported
//! rather than flattened lossily. [`KdlAddress`] is a typed KDL address that
//! keeps node and property paths distinct; [`KdlConfigDocument::rename`] and
//! [`KdlConfigDocument::append_child`] are KDL-specific helpers outside the
//! generic edit contract because nodes are named.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fibrae_config::{
  ConfigBinding, ConfigDocument, ConfigEdit, ConfigError, ConfigPath, ConfigStore, Mapping, Origin,
  PathSegment, Span, Value,
};
use kdl::{
  KdlDocument, KdlDocumentFormat, KdlEntry, KdlEntryFormat, KdlIdentifier, KdlNode, KdlNodeFormat,
  KdlValue,
};

mod configuration;

pub use configuration::{KdlConfiguration, KdlConfigurationFormat, SECRET_PLACEHOLDER};

/// A parsed KDL document with format-preserving generic edits.
#[derive(Clone, Debug)]
pub struct KdlConfigDocument {
  document: KdlDocument,
  /// File path for origins; set by [`KdlConfigStore::open`].
  source: Option<String>,
  /// Whether the AST renders the parsed source byte-identically.
  lossless: bool,
  /// The parsed source when the AST cannot render it back. `render` returns
  /// these bytes and edits are refused.
  original: Option<String>,
}

impl KdlConfigDocument {
  /// Parse a KDL v2 document.
  pub fn parse(source: &str) -> Result<Self, ConfigError> {
    let document =
      KdlDocument::parse_v2(source).map_err(|error| ConfigError::Parse(error.to_string()))?;
    let lossless = document.to_string() == source;
    Ok(Self {
      document,
      source: None,
      lossless,
      original: (!lossless).then(|| source.to_owned()),
    })
  }

  /// The underlying KDL document.
  pub fn document(&self) -> &KdlDocument {
    &self.document
  }

  /// Render the document.
  ///
  /// An unedited lossless document renders exactly as its source. A document
  /// whose source the AST cannot reproduce renders its original bytes, and
  /// edits on it are refused; see [`KdlConfigDocument::is_lossless`].
  pub fn render(&self) -> String {
    match &self.original {
      Some(original) => original.clone(),
      None => self.document.to_string(),
    }
  }

  /// Whether the parsed source round-trips through the AST byte-identically.
  ///
  /// A lossy document can be read and rendered, but editing it is refused with
  /// [`ConfigError::Unsupported`] rather than reformatting user text.
  pub fn is_lossless(&self) -> bool {
    self.lossless
  }

  /// The line ending used by the document; defaults to `\n`.
  pub fn line_ending(&self) -> &'static str {
    if self.render().contains("\r\n") {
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

  /// Read a value at a typed address. A property address reads the property
  /// on the named node; a node address reads the node as a generic value.
  pub fn read_address(&self, address: &KdlAddress) -> Result<Value, ConfigError> {
    let path = address.to_config_path();
    let mut node = self
      .document
      .get(
        address
          .nodes()
          .first()
          .map(String::as_str)
          .unwrap_or_default(),
      )
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    for name in address.nodes().iter().skip(1) {
      node = node
        .children()
        .and_then(|children| children.get(name.as_str()))
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    }
    let Some(property) = address.property_name() else {
      return read_node(node, &path);
    };
    let entry = node
      .entry(property.to_owned())
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    value_to_generic(entry.value())
  }

  /// Source origin for a typed address.
  pub fn origin_address(&self, address: &KdlAddress) -> Option<Origin> {
    self.origin(&address.to_config_path())
  }

  /// Rename the node or property a typed address names.
  pub fn rename_address(
    &mut self,
    address: &KdlAddress,
    new_name: &str,
  ) -> Result<(), ConfigError> {
    validate_name(new_name)?;
    let address = address.clone();
    let new_name = new_name.to_owned();
    self.edit(|next| next.rename_address_in_place(&address, &new_name))
  }

  /// Append a named child to the node a typed address names.
  pub fn append_child_address(
    &mut self,
    parent: &KdlAddress,
    name: &str,
    value: &Value,
  ) -> Result<(), ConfigError> {
    if parent.is_property() {
      return Err(ConfigError::InvalidEdit(
        "a property address cannot have child nodes".into(),
      ));
    }
    let path = parent.to_config_path().then_key(name);
    let value = value.clone();
    self.edit(|next| next.insert(&path, &value))
  }
}

/// Split a path into KDL node/property key segments.
fn key_segments(path: &ConfigPath) -> Result<Vec<&str>, ConfigError> {
  path
    .segments()
    .iter()
    .map(|segment| match segment {
      PathSegment::Key(key) => Ok(key.as_str()),
      PathSegment::Index(_) => Err(ConfigError::Unsupported(
        "KDL positional arguments are not indexed paths".into(),
      )),
    })
    .collect()
}

/// A typed KDL address.
///
/// KDL has two namespaces: named nodes (and their children) and properties on
/// a node. A generic [`ConfigPath`] cannot say which one the last segment
/// names, so a property and a child with the same name are ambiguous there.
/// `KdlAddress` keeps them distinct: `node` segments name nodes and an optional
/// final property names a property on the last node. It converts to and from a
/// [`ConfigPath`] when the distinction is not needed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KdlAddress {
  nodes: Vec<String>,
  property: Option<String>,
}

impl KdlAddress {
  /// An address to a top-level node.
  pub fn node(name: impl Into<String>) -> Self {
    Self {
      nodes: vec![name.into()],
      property: None,
    }
  }

  /// An address to a property on a node.
  pub fn property(
    nodes: impl IntoIterator<Item = impl Into<String>>,
    property: impl Into<String>,
  ) -> Self {
    Self {
      nodes: nodes.into_iter().map(Into::into).collect(),
      property: Some(property.into()),
    }
  }

  /// Append a child node segment.
  pub fn then_node(mut self, name: impl Into<String>) -> Self {
    self.property = None;
    self.nodes.push(name.into());
    self
  }

  /// Address a property on the current node.
  pub fn then_property(mut self, name: impl Into<String>) -> Self {
    self.property = Some(name.into());
    self
  }

  /// The node segments, outermost first.
  pub fn nodes(&self) -> &[String] {
    &self.nodes
  }

  /// The property segment, when the address names a property.
  pub fn property_name(&self) -> Option<&str> {
    self.property.as_deref()
  }

  /// Whether the address names a property rather than a node.
  pub fn is_property(&self) -> bool {
    self.property.is_some()
  }

  /// Convert to the generic path. A property and a child with the same name
  /// share one generic path; use the typed address to tell them apart.
  pub fn to_config_path(&self) -> ConfigPath {
    let mut path = ConfigPath::empty();
    for node in &self.nodes {
      path = path.then_key(node.clone());
    }
    match &self.property {
      Some(property) => path.then_key(property.clone()),
      None => path,
    }
  }
}

impl From<KdlAddress> for ConfigPath {
  fn from(address: KdlAddress) -> Self {
    address.to_config_path()
  }
}

impl std::fmt::Display for KdlAddress {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str(&self.nodes.join("."))?;
    if let Some(property) = &self.property {
      write!(formatter, ".{property}=")?;
    }
    Ok(())
  }
}

/// Compare two documents by content: formatting and identifier spelling are
/// ignored, and floats compare by bits with NaN equal to itself so a value
/// change cannot hide behind the crate's numeric normalization.
pub(crate) fn semantic_eq(left: &KdlDocument, right: &KdlDocument) -> bool {
  let mut left = left.clone();
  let mut right = right.clone();
  left.clear_format_recursive();
  right.clear_format_recursive();
  semantic_document_eq(&left, &right)
}

fn semantic_document_eq(left: &KdlDocument, right: &KdlDocument) -> bool {
  left.nodes().len() == right.nodes().len()
    && left
      .nodes()
      .iter()
      .zip(right.nodes())
      .all(|(left, right)| semantic_node_eq(left, right))
}

fn semantic_node_eq(left: &KdlNode, right: &KdlNode) -> bool {
  semantic_identifier_eq(left.name(), right.name())
    && match (left.ty(), right.ty()) {
      (Some(left), Some(right)) => semantic_identifier_eq(left, right),
      (None, None) => true,
      _ => false,
    }
    && left.entries().len() == right.entries().len()
    && left
      .entries()
      .iter()
      .zip(right.entries())
      .all(|(left, right)| semantic_entry_eq(left, right))
    && match (left.children(), right.children()) {
      (Some(left), Some(right)) => semantic_document_eq(left, right),
      (None, None) => true,
      _ => false,
    }
}

fn semantic_entry_eq(left: &KdlEntry, right: &KdlEntry) -> bool {
  match (left.name(), right.name()) {
    (Some(left), Some(right)) if !semantic_identifier_eq(left, right) => return false,
    (None, None) | (Some(_), Some(_)) => {}
    _ => return false,
  }
  match (left.ty(), right.ty()) {
    (Some(left), Some(right)) if !semantic_identifier_eq(left, right) => return false,
    (None, None) | (Some(_), Some(_)) => {}
    _ => return false,
  }
  semantic_value_eq(left.value(), right.value())
}

fn semantic_identifier_eq(left: &KdlIdentifier, right: &KdlIdentifier) -> bool {
  left.value() == right.value()
}

fn semantic_value_eq(left: &KdlValue, right: &KdlValue) -> bool {
  match (left, right) {
    (KdlValue::Float(left), KdlValue::Float(right)) => left.to_bits() == right.to_bits(),
    (KdlValue::Float(_), _) | (_, KdlValue::Float(_)) => false,
    _ => left == right,
  }
}

/// Resolve mutable node keys from the document root.
fn node_at_mut<'a>(
  document: &'a mut KdlDocument,
  keys: &[impl AsRef<str>],
  path: &ConfigPath,
) -> Result<&'a mut KdlNode, ConfigError> {
  let Some((first, rest)) = keys.split_first() else {
    return Err(ConfigError::NotFound(path.clone()));
  };
  let node = document
    .get_mut(first.as_ref())
    .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
  if rest.is_empty() {
    Ok(node)
  } else {
    let children = node
      .children_mut()
      .as_mut()
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    node_at_mut(children, rest, path)
  }
}

/// Reject names that would not round-trip as a KDL identifier.
pub(crate) fn validate_name(name: &str) -> Result<(), ConfigError> {
  if name.is_empty() {
    return Err(ConfigError::InvalidEdit(
      "KDL names must not be empty".into(),
    ));
  }
  if name.chars().any(is_kdl_newline) {
    return Err(ConfigError::InvalidEdit(format!(
      "KDL name `{name}` contains a line break"
    )));
  }
  if name.chars().any(is_disallowed_literal) {
    return Err(ConfigError::InvalidEdit(format!(
      "KDL name `{name}` contains a character that KDL cannot represent"
    )));
  }
  let identifier = KdlIdentifier::from(name);
  match KdlIdentifier::parse(&identifier.to_string()) {
    Ok(parsed) if parsed.value() == name => Ok(()),
    _ => Err(ConfigError::InvalidEdit(format!(
      "KDL name `{name}` is not a valid KDL identifier"
    ))),
  }
}

fn is_kdl_newline(character: char) -> bool {
  matches!(
    character,
    '\r' | '\n' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
  )
}

fn is_disallowed_literal(character: char) -> bool {
  matches!(
    character,
    '\u{0000}'..='\u{0008}'
      | '\u{000E}'..='\u{001F}'
      | '\u{007F}'
      | '\u{200E}'..='\u{200F}'
      | '\u{202A}'..='\u{202E}'
      | '\u{2066}'..='\u{2069}'
      | '\u{FEFF}'
  )
}

pub(crate) fn ends_with_line_break(text: &str) -> bool {
  text.chars().last().is_some_and(is_kdl_newline)
}

/// Whether a node's terminator or trailing text already ends its line.
pub(crate) fn node_ends_line(node: &KdlNode) -> bool {
  node.format().is_some_and(|format| {
    ends_with_line_break(&format.terminator) || ends_with_line_break(&format.trailing)
  })
}

/// The indentation suffix of a leading-whitespace string, if it is whitespace.
pub(crate) fn indent_of(leading: &str) -> String {
  // Leading text without a line break is the indentation itself (for example
  // the leading of a node inserted at the start of a line); only the suffix
  // after the last line break is indentation when comments precede it.
  let suffix = leading
    .rsplit_once('\n')
    .map_or(leading, |(_, suffix)| suffix);
  if suffix
    .chars()
    .all(|character| character == ' ' || character == '\t')
  {
    suffix.to_owned()
  } else {
    String::new()
  }
}

/// Remove indentation after the last line break, keeping comments and blank
/// lines that precede a removed node.
fn trim_indent_tail(text: &str) -> String {
  match text.rfind('\n') {
    Some(index)
      if text[index + 1..]
        .chars()
        .all(|character| character == ' ' || character == '\t') =>
    {
      text[..=index].to_owned()
    }
    Some(_) => text.to_owned(),
    None
      if text
        .chars()
        .all(|character| character == ' ' || character == '\t') =>
    {
      String::new()
    }
    _ => text.to_owned(),
  }
}

/// The part of a removed node's leading text that carries user comments or
/// blank lines, excluding its own indentation.
fn preserved_leading(leading: &str) -> String {
  let has_comment = leading.contains("//") || leading.contains("/*");
  if has_comment {
    match leading.rfind('\n') {
      Some(index) => leading[..=index].to_owned(),
      None => leading.to_owned(),
    }
  } else {
    String::new()
  }
}

pub(crate) fn set_node_leading(node: &mut KdlNode, leading: String) {
  if let Some(format) = node.format_mut() {
    format.leading = leading;
  } else {
    node.set_format(KdlNodeFormat {
      leading,
      ..KdlNodeFormat::default()
    });
  }
}

pub(crate) fn set_document_leading(document: &mut KdlDocument, leading: String) {
  if let Some(format) = document.format_mut() {
    format.leading = leading;
  } else {
    document.set_format(KdlDocumentFormat {
      leading,
      trailing: String::new(),
    });
  }
}

pub(crate) fn set_document_trailing(document: &mut KdlDocument, trailing: String) {
  if let Some(format) = document.format_mut() {
    format.trailing = trailing;
  } else {
    document.set_format(KdlDocumentFormat {
      leading: String::new(),
      trailing,
    });
  }
}

fn starts_with_line_break(text: &str) -> bool {
  text.chars().next().is_some_and(is_kdl_newline)
}

fn is_comment(text: &str) -> bool {
  text.contains("//") || text.contains("/*")
}

/// Comment text carried by a node's formatting fields, excluding plain
/// whitespace and terminators.
fn node_comments(node: &KdlNode) -> String {
  let Some(format) = node.format() else {
    return String::new();
  };
  let mut comments = preserved_leading(&format.leading);
  comments.push_str(&node_inline_comments(node));
  comments
}

/// Comment text on a node's terminator or trailing fields.
fn node_inline_comments(node: &KdlNode) -> String {
  let Some(format) = node.format() else {
    return String::new();
  };
  let mut comments = String::new();
  for text in [
    &format.before_terminator,
    &format.terminator,
    &format.trailing,
  ] {
    if is_comment(text) {
      comments.push_str(text);
      if !ends_with_line_break(&comments) {
        comments.push('\n');
      }
    }
  }
  comments
}

fn entry_comments(entry: &KdlEntry) -> String {
  let Some(format) = entry.format() else {
    return String::new();
  };
  let mut comments = preserved_leading(&format.leading);
  if is_comment(&format.trailing) {
    comments.push_str(&format.trailing);
    if !ends_with_line_break(&comments) {
      comments.push('\n');
    }
  }
  comments
}

/// Remove a node at `position`, preserving comments and block layout.
pub(crate) fn remove_node_at(document: &mut KdlDocument, position: usize) {
  if position >= document.nodes().len() {
    return;
  }
  let removed = document.nodes_mut().remove(position);
  let removed_leading = removed
    .format()
    .map(|format| format.leading.clone())
    .unwrap_or_default();
  let comments = node_comments(&removed);
  if document.nodes().is_empty() {
    let mut leading = document
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    leading.push_str(&trim_indent_tail(&removed_leading));
    set_document_leading(document, leading);
    // Leading comments already moved into the document's leading text; only
    // inline comments still need a home so they are not duplicated.
    let inline = node_inline_comments(&removed);
    if !inline.is_empty() {
      let trailing = document
        .format()
        .map(|format| format.trailing.clone())
        .unwrap_or_default();
      set_document_trailing(document, format!("{trailing}{inline}"));
    }
    return;
  }
  if position < document.nodes().len() {
    let next = &mut document.nodes_mut()[position];
    let next_leading = next
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    let mut leading = String::new();
    if !comments.is_empty() {
      leading.push_str(&comments);
      if !ends_with_line_break(&leading) {
        leading.push('\n');
      }
    } else if ends_with_line_break(&removed_leading) && !starts_with_line_break(&next_leading) {
      leading.push('\n');
    }
    if !leading.is_empty() {
      set_node_leading(next, format!("{leading}{next_leading}"));
    }
  } else if !comments.is_empty() {
    let trailing = document
      .format()
      .map(|format| format.trailing.clone())
      .unwrap_or_default();
    set_document_trailing(document, format!("{comments}{trailing}"));
  }
}

/// Remove a named property entry, preserving any comments attached to it.
pub(crate) fn remove_property(
  node: &mut KdlNode,
  key: &str,
  path: &ConfigPath,
) -> Result<(), ConfigError> {
  let position = node
    .entries()
    .iter()
    .position(|entry| entry.name().is_some_and(|name| name.value() == key))
    .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
  let removed = node.entries_mut().remove(position);
  let comments = entry_comments(&removed);
  if comments.is_empty() {
    return Ok(());
  }
  if position < node.entries().len() {
    let next = &mut node.entries_mut()[position];
    let existing = next
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    let leading = format!("{comments}{existing}");
    if let Some(format) = next.format_mut() {
      format.leading = leading;
    } else {
      next.set_format(KdlEntryFormat {
        leading,
        ..KdlEntryFormat::default()
      });
    }
    return Ok(());
  }
  if let Some(children) = node.children_mut().as_mut()
    && let Some(first) = children.nodes_mut().first_mut()
  {
    let existing = first
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    set_node_leading(first, format!("{comments}{existing}"));
    return Ok(());
  }
  if let Some(format) = node.format_mut() {
    format.before_terminator = format!("{}{comments}", format.before_terminator);
  }
  Ok(())
}

pub(crate) fn node_indent(node: &KdlNode) -> String {
  node
    .format()
    .map(|format| indent_of(&format.leading))
    .unwrap_or_default()
}

/// Set a node's scalar value, rejecting mapping-shaped nodes.
fn set_scalar_node(
  node: &mut KdlNode,
  value: KdlValue,
  path: &ConfigPath,
) -> Result<(), ConfigError> {
  let positional = node
    .entries()
    .iter()
    .filter(|entry| entry.name().is_none())
    .count();
  if positional == 1 && node.entries().len() == 1 && node.children().is_none() {
    let Some(entry) = node.entries_mut().first_mut() else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    replace_entry_value(entry, value);
    return Ok(());
  }
  if node.entries().is_empty() && node.children().is_none() {
    node.entries_mut().push(new_entry(&value, " "));
    return Ok(());
  }
  if positional > 0 {
    return Err(ConfigError::Unsupported(format!(
      "KDL node `{}` at `{path}` mixes positional arguments with properties or children",
      node.name()
    )));
  }
  Err(ConfigError::Unsupported(format!(
    "node `{}` at `{path}` is a mapping; set a property or child instead",
    node.name()
  )))
}

pub(crate) fn value_to_generic(value: &KdlValue) -> Result<Value, ConfigError> {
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

pub(crate) fn generic_to_kdl(value: &Value) -> Result<KdlValue, ConfigError> {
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
  let positional = node
    .entries()
    .iter()
    .filter(|entry| entry.name().is_none())
    .count();
  if positional > 0 {
    // A positional argument is a scalar only when nothing else qualifies the
    // node. A positional argument beside properties or children is a shape
    // outside the generic subset; returning the argument would silently drop
    // the rest of the node.
    if positional == 1 && node.entries().len() == 1 && node.children().is_none() {
      let Some(entry) = node.entries().first() else {
        return Err(ConfigError::NotFound(path.clone()));
      };
      return value_to_generic(entry.value());
    }
    return Err(ConfigError::Unsupported(format!(
      "KDL node `{}` at `{path}` mixes positional arguments with properties or children",
      node.name()
    )));
  }
  let mut mapping = Mapping::new();
  for entry in node.entries() {
    let Some(name) = entry.name() else {
      return Err(ConfigError::Unsupported(format!(
        "KDL entry at `{path}` has no name"
      )));
    };
    let key = name.value();
    if mapping.contains_key(key) {
      return Err(ConfigError::Unsupported(format!(
        "KDL node `{}` at `{path}` has duplicate key `{key}`",
        node.name()
      )));
    }
    mapping.insert(key, value_to_generic(entry.value())?);
  }
  if let Some(children) = node.children() {
    for child in children.nodes() {
      let key = child.name().value();
      if mapping.contains_key(key) {
        return Err(ConfigError::Unsupported(format!(
          "KDL node `{}` at `{path}` has duplicate key `{key}`",
          node.name()
        )));
      }
      mapping.insert(key, read_node(child, &path.clone().then_key(key))?);
    }
  }
  if node.entries().is_empty() && node.children().is_none() {
    return Ok(Value::Null);
  }
  Ok(Value::Mapping(mapping))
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

pub(crate) fn replace_entry_value(entry: &mut KdlEntry, value: KdlValue) {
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
        let key = node.name().value();
        if mapping.contains_key(key) {
          return Err(ConfigError::Unsupported(format!(
            "KDL document has duplicate top-level node `{key}`"
          )));
        }
        mapping.insert(key, read_node(node, &path.clone().then_key(key))?);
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
    if path.is_empty() {
      let span = self.document.span();
      return Some(Origin {
        source: self.source.clone(),
        span: Some(Span {
          start: span.offset(),
          end: span.offset() + span.len(),
        }),
      });
    }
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
    self.edit(|next| {
      for edit in edits {
        next.apply_one(edit)?;
      }
      Ok(())
    })
  }

  fn render(&self) -> String {
    self.render()
  }
}

impl KdlConfigDocument {
  /// Run one edit against a clone and commit it only when the result is
  /// verified.
  ///
  /// A document whose source the AST cannot render byte-identically is never
  /// edited: returning an error leaves the original bytes untouched instead of
  /// reformatting user text. An accepted edit is rendered, reparsed, and
  /// compared semantically with the edited AST; the commit happens only when
  /// the render is idempotent and the content matches.
  fn edit(
    &mut self,
    change: impl FnOnce(&mut Self) -> Result<(), ConfigError>,
  ) -> Result<(), ConfigError> {
    if !self.lossless {
      return Err(ConfigError::Unsupported(
        "this KDL document cannot be rendered byte-identically; edits are refused rather than reformatting user text".into(),
      ));
    }
    let mut next = self.clone();
    change(&mut next)?;
    next.verify()?;
    next.lossless = true;
    next.original = None;
    *self = next;
    Ok(())
  }

  /// Verify that the edited AST renders to parseable, idempotent KDL whose
  /// semantic content is the edited document.
  fn verify(&self) -> Result<(), ConfigError> {
    let rendered = self.document.to_string();
    let reparsed = KdlDocument::parse_v2(&rendered).map_err(|error| {
      ConfigError::InvalidEdit(format!(
        "the edit would produce KDL that does not parse: {error}"
      ))
    })?;
    if reparsed.to_string() != rendered {
      return Err(ConfigError::InvalidEdit(
        "the edit would produce KDL that does not render idempotently".into(),
      ));
    }
    if !semantic_eq(&self.document, &reparsed) {
      return Err(ConfigError::InvalidEdit(
        "the edit would change unrelated document content".into(),
      ));
    }
    Ok(())
  }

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
    let keys = key_segments(path)?;
    let Some((last_key, parent_keys)) = keys.split_last() else {
      return Err(ConfigError::InvalidEdit(
        "cannot set the root path of a KDL document".into(),
      ));
    };
    let kdl_value = generic_to_kdl(value)?;
    if parent_keys.is_empty() {
      let node = self
        .document
        .get_mut(last_key)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      return set_scalar_node(node, kdl_value, path);
    }
    let parent = node_at_mut(&mut self.document, parent_keys, path)?;
    if let Some(entry) = parent.entry_mut(*last_key) {
      replace_entry_value(entry, kdl_value);
      return Ok(());
    }
    let target = parent
      .children_mut()
      .as_mut()
      .and_then(|children| children.get_mut(last_key))
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    set_scalar_node(target, kdl_value, path)
  }

  fn insert(&mut self, path: &ConfigPath, value: &Value) -> Result<(), ConfigError> {
    let keys = key_segments(path)?;
    let Some((new_key, parent_keys)) = keys.split_last() else {
      return Err(ConfigError::InvalidEdit(
        "cannot insert at the root path of a KDL document".into(),
      ));
    };
    validate_name(new_key)?;
    let kdl_value = generic_to_kdl(value)?;
    let line_ending = self.line_ending();
    if parent_keys.is_empty() {
      if self.document.get(new_key).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{new_key}` already exists"
        )));
      }
      let needs_newline = self
        .document
        .nodes()
        .last()
        .is_some_and(|last| !node_ends_line(last));
      let mut node = KdlNode::new(*new_key);
      node.entries_mut().push(new_entry(&kdl_value, " "));
      if let Some(format) = node.format_mut() {
        format.leading = if needs_newline {
          line_ending.to_owned()
        } else {
          String::new()
        };
        format.terminator = String::new();
        format.trailing = line_ending.to_owned();
      }
      self.document.nodes_mut().push(node);
      return Ok(());
    }
    let parent = node_at_mut(&mut self.document, parent_keys, path)?;
    let positional = parent
      .entries()
      .iter()
      .filter(|entry| entry.name().is_none())
      .count();
    if positional > 0 {
      return Err(ConfigError::Unsupported(format!(
        "KDL node `{}` at `{path}` is a scalar; cannot add a child",
        parent.name()
      )));
    }
    let parent_indent = node_indent(parent);
    let child_indent = format!("{parent_indent}  ");
    // Properties and children share one mapping namespace in the generic
    // projection, so an insert must not create a second key with the same
    // name as an existing property.
    if parent.entry(*new_key).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "property `{new_key}` already exists"
      )));
    }
    let children = parent.ensure_children();
    if children.get(new_key).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "node `{new_key}` already exists"
      )));
    }
    let empty_children = children.nodes().is_empty();
    let mut node = KdlNode::new(*new_key);
    node.entries_mut().push(new_entry(&kdl_value, " "));
    let existing_leading = children
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    let existing_trailing = children
      .format()
      .map(|format| format.trailing.clone())
      .unwrap_or_default();
    if empty_children {
      // The new node is the only child. Keep comments and blank lines that
      // were already inside the block, and use the block's own line ending.
      let leading = if ends_with_line_break(&existing_leading) {
        child_indent
      } else {
        format!("{line_ending}{child_indent}")
      };
      if let Some(format) = node.format_mut() {
        format.leading = leading;
        format.terminator = String::new();
        format.trailing = line_ending.to_owned();
      }
      children.nodes_mut().push(node);
      if existing_trailing.trim().is_empty() {
        set_document_trailing(children, String::new());
      }
    } else {
      let last_index = children.nodes().len() - 1;
      let last = &children.nodes()[last_index];
      let last_indent = last
        .format()
        .filter(|format| format.leading.contains('\n'))
        .map(|_| node_indent(last))
        .unwrap_or_else(|| child_indent.clone());
      let last_ends_line = node_ends_line(last);
      // A trailing newline on the previous node is its own separator. When
      // that node already ends the line, the new node starts directly with
      // its indentation; otherwise the new node brings the line ending.
      if let Some(format) = node.format_mut() {
        format.leading = if last_ends_line {
          last_indent
        } else {
          format!("{line_ending}{last_indent}")
        };
        format.terminator = String::new();
        format.trailing = line_ending.to_owned();
      }
      children.nodes_mut().push(node);
      if !last_ends_line && existing_trailing.trim().is_empty() {
        set_document_trailing(children, String::new());
      }
    }
    if let Some(format) = parent.format_mut()
      && format.before_children.is_empty()
    {
      format.before_children = " ".to_owned();
    }
    Ok(())
  }

  fn remove(&mut self, path: &ConfigPath) -> Result<(), ConfigError> {
    let keys = key_segments(path)?;
    let Some((last_key, parent_keys)) = keys.split_last() else {
      return Err(ConfigError::InvalidEdit(
        "cannot remove the root path of a KDL document".into(),
      ));
    };
    if parent_keys.is_empty() {
      let position = self
        .document
        .nodes()
        .iter()
        .position(|node| node.name().value() == *last_key)
        .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
      remove_node_at(&mut self.document, position);
      return Ok(());
    }
    let parent = node_at_mut(&mut self.document, parent_keys, path)?;
    if parent.entry(*last_key).is_some() {
      remove_property(parent, last_key, path)?;
      return Ok(());
    }
    let Some(children) = parent.children_mut().as_mut() else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    let position = children
      .nodes()
      .iter()
      .position(|node| node.name().value() == *last_key)
      .ok_or_else(|| ConfigError::NotFound(path.clone()))?;
    remove_node_at(children, position);
    Ok(())
  }

  /// Rename a node or property entry in place.
  ///
  /// This is a KDL-specific operation, not part of the generic edit contract:
  /// generic mappings are renamed by inserting a new key and removing the old
  /// one. Duplicate sibling names and empty or unrepresentable names are
  /// rejected. The edit is applied to a clone and committed only on success.
  pub fn rename(&mut self, path: &ConfigPath, new_name: &str) -> Result<(), ConfigError> {
    validate_name(new_name)?;
    let path = path.clone();
    let new_name = new_name.to_owned();
    self.edit(|next| next.rename_in_place(&path, &new_name))
  }

  /// Append a named child node to `parent`, transactionally.
  ///
  /// An empty `parent` appends a top-level node. The child is created through
  /// the same path as `ConfigEdit::Insert` on `parent.then_key(name)`.
  pub fn append_child(
    &mut self,
    parent: &ConfigPath,
    name: &str,
    value: &Value,
  ) -> Result<(), ConfigError> {
    let path = parent.clone().then_key(name);
    let value = value.clone();
    self.edit(|next| next.insert(&path, &value))
  }

  fn rename_in_place(&mut self, path: &ConfigPath, new_name: &str) -> Result<(), ConfigError> {
    let keys = key_segments(path)?;
    let Some((old_key, parent_keys)) = keys.split_last() else {
      return Err(ConfigError::InvalidEdit(
        "cannot rename the root path of a KDL document".into(),
      ));
    };
    if parent_keys.is_empty() {
      let exists = self.document.get(old_key).is_some();
      if !exists {
        return Err(ConfigError::NotFound(path.clone()));
      }
      if *old_key == new_name {
        return Ok(());
      }
      if *old_key != new_name && self.document.get(new_name).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{new_name}` already exists"
        )));
      }
      let Some(node) = self.document.get_mut(old_key) else {
        return Err(ConfigError::NotFound(path.clone()));
      };
      node.set_name(new_name);
      return Ok(());
    }
    let parent = node_at_mut(&mut self.document, parent_keys, path)?;
    if parent.entry(*old_key).is_some() {
      if *old_key == new_name {
        return Ok(());
      }
      if parent.entry(new_name).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "property `{new_name}` already exists"
        )));
      }
      if parent
        .children()
        .and_then(|children| children.get(new_name))
        .is_some()
      {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{new_name}` already exists"
        )));
      }
      let Some(entry) = parent.entry_mut(*old_key) else {
        return Err(ConfigError::NotFound(path.clone()));
      };
      entry.set_name(Some(new_name));
      return Ok(());
    }
    let property_conflict = parent.entry(new_name).is_some();
    let Some(children) = parent.children_mut().as_mut() else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    if children.get(old_key).is_none() {
      return Err(ConfigError::NotFound(path.clone()));
    }
    if *old_key == new_name {
      return Ok(());
    }
    if property_conflict || children.get(new_name).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "node `{new_name}` already exists"
      )));
    }
    let Some(node) = children.get_mut(old_key) else {
      return Err(ConfigError::NotFound(path.clone()));
    };
    node.set_name(new_name);
    Ok(())
  }

  fn rename_address_in_place(
    &mut self,
    address: &KdlAddress,
    new_name: &str,
  ) -> Result<(), ConfigError> {
    let path = address.to_config_path();
    if address.nodes().is_empty() {
      return Err(ConfigError::InvalidEdit(
        "cannot rename the empty KDL address".into(),
      ));
    }
    if let Some(property) = address.property_name() {
      let parent = node_at_mut(&mut self.document, address.nodes(), &path)?;
      if parent.entry(property).is_none() {
        return Err(ConfigError::NotFound(path.clone()));
      }
      if property != new_name && parent.entry(new_name).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "property `{new_name}` already exists"
        )));
      }
      if property != new_name
        && parent
          .children()
          .and_then(|children| children.get(new_name))
          .is_some()
      {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{new_name}` already exists"
        )));
      }
      let Some(entry) = parent.entry_mut(property) else {
        return Err(ConfigError::NotFound(path));
      };
      entry.set_name(Some(new_name));
      return Ok(());
    }
    let Some((last, parent_names)) = address.nodes().split_last() else {
      return Err(ConfigError::InvalidEdit(
        "cannot rename the empty KDL address".into(),
      ));
    };
    if parent_names.is_empty() {
      if self.document.get(last.as_str()).is_none() {
        return Err(ConfigError::NotFound(path));
      }
      if last == new_name {
        return Ok(());
      }
      if self.document.get(new_name).is_some() {
        return Err(ConfigError::InvalidEdit(format!(
          "node `{new_name}` already exists"
        )));
      }
      let Some(node) = self.document.get_mut(last.as_str()) else {
        return Err(ConfigError::NotFound(path));
      };
      node.set_name(new_name);
      return Ok(());
    }
    let parent = node_at_mut(&mut self.document, parent_names, &path)?;
    if parent.entry(new_name).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "property `{new_name}` already exists"
      )));
    }
    let Some(children) = parent.children_mut().as_mut() else {
      return Err(ConfigError::NotFound(path));
    };
    if children.get(last.as_str()).is_none() {
      return Err(ConfigError::NotFound(path));
    }
    if last == new_name {
      return Ok(());
    }
    if children.get(new_name).is_some() {
      return Err(ConfigError::InvalidEdit(format!(
        "node `{new_name}` already exists"
      )));
    }
    let Some(node) = children.get_mut(last.as_str()) else {
      return Err(ConfigError::NotFound(path));
    };
    node.set_name(new_name);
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
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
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
    let first = temporary_path(Path::new("/tmp"), "demo.kdl", 0);
    let second = temporary_path(Path::new("/tmp"), "demo.kdl", 1);
    assert_ne!(first, second);
    let name = first
      .file_name()
      .and_then(|name| name.to_str())
      .unwrap_or_default();
    assert!(name.starts_with(".demo.kdl.tmp-"), "{name}");
    assert!(name.contains(&std::process::id().to_string()), "{name}");
  }
}
