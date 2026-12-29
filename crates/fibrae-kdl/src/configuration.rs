//! KDL configuration adapter: grammar, includes, namespaces, markers,
//! structured format-preserving edits, raw edits, and secret placeholders.
//!
//! KdlConfigurationFormat composes ordered root files into a KdlConfiguration
//! candidate. The candidate expands include directives, resolves namespace
//! blocks against a PluginRegistry, and composes the flattened declaration
//! list through fibrae-config. Structured edits mutate the lossless KDL AST
//! and correct namespace markers in the edited file; raw edits accept caller
//! text, apply placeholder rules, and never rewrite comments.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use fibrae_config::{
  Composition, ConfigError, ConfigPath, ConfigurationCandidate, ConfigurationFormat, Diagnostic,
  EditChange, FieldAssignment, FieldPlacement, FieldSchema, IncludeSite, Mapping, NodeClass,
  NodeKind, ParsedNode, ParsedProperty, PluginId, PluginRegistry, RawEdit, ResolvedEditTarget,
  SecretEdit, SemanticDiff, SourceFile, SourceSet, Span, StructuredEdit, Value, ValueSchema, codes,
  compose_with_diagnostics,
};
use kdl::{
  KdlDocument, KdlDocumentFormat, KdlEntry, KdlEntryFormat, KdlIdentifier, KdlNode, KdlNodeFormat,
  KdlValue,
};

use crate::{
  KdlConfigDocument, ends_with_line_break, generic_to_kdl, node_ends_line, node_indent,
  remove_node_at, remove_property, replace_entry_value, semantic_eq, set_node_leading,
  value_to_generic, write_atomic,
};

/// The reserved raw-read placeholder for secret values.
pub const SECRET_PLACEHOLDER: &str = "<fibrae:secret>";

/// Diagnostic code for a file that does not parse.
const PARSE_CODE: &str = "parse";

/// Maximum include depth, counting the root as one.
const MAX_INCLUDE_DEPTH: usize = 64;

/// Prefix of a namespace marker line comment.
const MARKER_PREFIX: &str = "// namespace: ";

/// Separator used to build internal secret-leaf keys.
const KEY_SEPARATOR: char = '\u{1f}';

/// KDL configuration format: composes ordered root files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KdlConfigurationFormat;

impl KdlConfigurationFormat {
  /// A KDL configuration format.
  pub fn new() -> Self {
    Self
  }
}

impl ConfigurationFormat for KdlConfigurationFormat {
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError> {
    Ok(Box::new(KdlConfiguration::load(roots, registry)?))
  }
}

/// A composed KDL configuration candidate.
pub struct KdlConfiguration {
  roots: Vec<PathBuf>,
  registry: PluginRegistry,
  composition: Composition,
  files: BTreeMap<PathBuf, FileState>,
  dirty: BTreeMap<PathBuf, DirtyKind>,
  contexts: BTreeMap<PathBuf, Vec<Vec<String>>>,
}

impl fmt::Debug for KdlConfiguration {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("KdlConfiguration")
      .field("roots", &self.roots)
      .field("composition", &self.composition)
      .finish()
  }
}

/// In-memory state for one loaded file.
#[derive(Clone, Debug)]
struct FileState {
  text: String,
  document: Option<KdlConfigDocument>,
}

/// How an edited file became dirty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirtyKind {
  Structured,
  Raw,
}

/// The result of one build: composition, file states, and file contexts.
struct Loaded {
  composition: Composition,
  files: BTreeMap<PathBuf, FileState>,
  contexts: BTreeMap<PathBuf, Vec<Vec<String>>>,
}

/// Where a file expansion sits in the include tree.
struct FileSite<'a> {
  root_index: usize,
  depth: usize,
  include_site: Option<IncludeSite>,
  is_root: bool,
  prefix: &'a [String],
}

/// Where nodes are being walked inside one file.
struct WalkSite<'a> {
  prefix: &'a [String],
  depth: usize,
  is_root: bool,
}

/// One include directive being expanded.
struct IncludeRequest<'a> {
  written: &'a str,
  including_file: &'a Path,
  span: Span,
  prefix: &'a [String],
  depth: usize,
}

/// The loader state for one build.
struct Loader<'a> {
  registry: &'a PluginRegistry,
  base_files: &'a BTreeMap<PathBuf, FileState>,
  overrides: &'a BTreeMap<PathBuf, String>,
  root_index: usize,
  files: BTreeMap<PathBuf, FileState>,
  contexts: BTreeMap<PathBuf, Vec<Vec<String>>>,
  source_files: Vec<SourceFile>,
  nodes: Vec<ParsedNode>,
  diagnostics: Vec<Diagnostic>,
  order: usize,
}

impl KdlConfiguration {
  fn load(roots: &[PathBuf], registry: &PluginRegistry) -> Result<Self, ConfigError> {
    let base_files = BTreeMap::new();
    let overrides = BTreeMap::new();
    let loaded = build(roots, registry, &base_files, &overrides)?;
    Ok(Self {
      roots: roots.to_vec(),
      registry: registry.clone(),
      composition: loaded.composition,
      files: loaded.files,
      dirty: BTreeMap::new(),
      contexts: loaded.contexts,
    })
  }

  /// The in-memory state for a file, matching by path or canonical identity.
  fn state_for(&self, file: &Path) -> Option<(&PathBuf, &FileState)> {
    if let Some(entry) = self.files.get_key_value(file) {
      return Some(entry);
    }
    let identity = file_identity(file);
    self
      .files
      .iter()
      .find(|(path, _)| file_identity(path) == identity)
  }
}

impl ConfigurationCandidate for KdlConfiguration {
  fn composition(&self) -> &Composition {
    &self.composition
  }

  fn roots(&self) -> &[PathBuf] {
    &self.roots
  }

  fn recompose(&mut self) -> Result<(), ConfigError> {
    let fresh = Self::load(&self.roots, &self.registry)?;
    *self = fresh;
    Ok(())
  }

  fn apply_structured(&mut self, edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    self.apply_structured_edit(edit)
  }

  fn apply_raw(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    self.apply_raw_edit(edit)
  }

  fn read_raw(&self, file: &Path, reveal: bool) -> Result<String, ConfigError> {
    self.read_raw_file(file, reveal)
  }

  fn save(&mut self) -> Result<(), ConfigError> {
    let dirty: Vec<PathBuf> = self.dirty.keys().cloned().collect();
    for path in dirty {
      let Some(state) = self.files.get(&path) else {
        self.dirty.remove(&path);
        continue;
      };
      write_atomic(&path, state.text.as_bytes())?;
      self.dirty.remove(&path);
    }
    Ok(())
  }
}

// --------------------------------------------------------------------- loading

fn build(
  roots: &[PathBuf],
  registry: &PluginRegistry,
  base_files: &BTreeMap<PathBuf, FileState>,
  overrides: &BTreeMap<PathBuf, String>,
) -> Result<Loaded, ConfigError> {
  let mut loader = Loader {
    registry,
    base_files,
    overrides,
    root_index: 0,
    files: BTreeMap::new(),
    contexts: BTreeMap::new(),
    source_files: Vec::new(),
    nodes: Vec::new(),
    diagnostics: Vec::new(),
    order: 0,
  };
  let empty: Vec<String> = Vec::new();
  for (root_index, root) in roots.iter().enumerate() {
    loader.root_index = root_index;
    let text = match lookup_text(root, base_files, overrides) {
      Some(text) => text,
      None => std::fs::read_to_string(root).map_err(|error| {
        ConfigError::Io(format!(
          "could not read root file {}: {error}",
          root.display()
        ))
      })?,
    };
    let mut stack = vec![file_identity(root)];
    let site = FileSite {
      root_index,
      depth: 1,
      include_site: None,
      is_root: true,
      prefix: &empty,
    };
    loader.load_file(root, &text, &site, &mut stack);
  }
  let source_set = SourceSet {
    roots: roots.to_vec(),
    files: loader.source_files,
  };
  let composition =
    compose_with_diagnostics(registry, source_set, loader.nodes, loader.diagnostics);
  Ok(Loaded {
    composition,
    files: loader.files,
    contexts: loader.contexts,
  })
}

fn file_identity(path: &Path) -> PathBuf {
  std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn lookup_text(
  path: &Path,
  base_files: &BTreeMap<PathBuf, FileState>,
  overrides: &BTreeMap<PathBuf, String>,
) -> Option<String> {
  if let Some(text) = overrides.get(path) {
    return Some(text.clone());
  }
  if let Some(state) = base_files.get(path) {
    return Some(state.text.clone());
  }
  let identity = file_identity(path);
  for (key, text) in overrides {
    if file_identity(key) == identity {
      return Some(text.clone());
    }
  }
  for (key, state) in base_files {
    if file_identity(key) == identity {
      return Some(state.text.clone());
    }
  }
  None
}

impl Loader<'_> {
  fn load_file(&mut self, path: &Path, text: &str, site: &FileSite<'_>, stack: &mut Vec<PathBuf>) {
    let parsed = KdlDocument::parse_v2(text);
    let state = match &parsed {
      Ok(document) => {
        let lossless = document.to_string() == text;
        FileState {
          text: text.to_owned(),
          document: Some(KdlConfigDocument {
            document: document.clone(),
            source: Some(path.display().to_string()),
            lossless,
            original: (!lossless).then(|| text.to_owned()),
          }),
        }
      }
      Err(error) => {
        self.diagnostics.extend(parse_diagnostics(error, path));
        FileState {
          text: text.to_owned(),
          document: None,
        }
      }
    };
    self.files.insert(path.to_path_buf(), state);
    self.source_files.push(SourceFile {
      path: path.to_path_buf(),
      content: text.to_owned(),
      root_index: site.root_index,
      include_site: site.include_site.clone(),
    });
    let contexts = self.contexts.entry(path.to_path_buf()).or_default();
    if !contexts.iter().any(|existing| existing == site.prefix) {
      contexts.push(site.prefix.to_vec());
    }
    if let Ok(document) = parsed {
      let walk = WalkSite {
        prefix: site.prefix,
        depth: site.depth,
        is_root: site.is_root,
      };
      self.walk_nodes(document.nodes(), path, &walk, stack);
    }
  }

  fn walk_nodes(
    &mut self,
    nodes: &[KdlNode],
    file: &Path,
    site: &WalkSite<'_>,
    stack: &mut Vec<PathBuf>,
  ) {
    let mut header_seen = false;
    for (index, node) in nodes.iter().enumerate() {
      let name = node.name().value();
      if name == "version" {
        if index == 0 {
          header_seen = true;
          if !version_is_valid(node) {
            self.diagnostics.push(error_diagnostic(
              codes::VERSION,
              version_path(site.prefix),
              "version header must be exactly version 1",
              file,
              Some(span_of_node(node)),
            ));
          }
        } else {
          self.diagnostics.push(error_diagnostic(
            codes::VERSION,
            version_path(site.prefix),
            "version is only allowed as the first node of a file",
            file,
            Some(span_of_node(node)),
          ));
        }
        continue;
      }
      if name == "include" {
        self.expand_include(node, site, file, stack);
        continue;
      }
      let mut full_path = site.prefix.to_vec();
      full_path.push(name.to_owned());
      match self.registry.classify(&full_path) {
        NodeClass::Namespace => {
          if !node.entries().is_empty() {
            self.diagnostics.push(error_diagnostic(
              codes::NAMESPACE,
              ConfigPath::keys(full_path.iter().map(String::as_str)),
              "namespace block takes no arguments or properties",
              file,
              Some(span_of_node(node)),
            ));
          }
          if let Some(children) = node.children() {
            let child_site = WalkSite {
              prefix: &full_path,
              depth: site.depth,
              is_root: false,
            };
            self.walk_nodes(children.nodes(), file, &child_site, stack);
          }
        }
        NodeClass::Instance { .. } | NodeClass::Opaque => {
          let parsed = self.build_declaration(node, &full_path, file);
          self.nodes.push(parsed);
        }
      }
    }
    if site.is_root && !header_seen {
      self.diagnostics.push(error_diagnostic(
        codes::VERSION,
        version_path(site.prefix),
        "root file must start with version 1",
        file,
        None,
      ));
    }
  }

  fn build_declaration(&mut self, node: &KdlNode, full_path: &[String], file: &Path) -> ParsedNode {
    let order = self.order;
    self.order += 1;
    self.build_raw_node(node, full_path, file, order)
  }

  fn build_raw_node(
    &mut self,
    node: &KdlNode,
    path: &[String],
    file: &Path,
    order: usize,
  ) -> ParsedNode {
    let mut args = Vec::new();
    let mut properties = Vec::new();
    for entry in node.entries() {
      let value = match value_to_generic(entry.value()) {
        Ok(value) => value,
        Err(_) => {
          self.diagnostics.push(error_diagnostic(
            codes::FIELD,
            ConfigPath::keys(path.iter().map(String::as_str)),
            "value is outside the supported range",
            file,
            Some(span_of_entry(entry)),
          ));
          continue;
        }
      };
      match entry.name() {
        Some(name) => properties.push(ParsedProperty {
          name: name.value().to_owned(),
          value,
          file: file.to_path_buf(),
          span: span_of_entry(entry),
        }),
        None => args.push(value),
      }
    }
    let children = self.build_children(node, path, file);
    ParsedNode {
      name: path.last().cloned().unwrap_or_default(),
      path: path.to_vec(),
      args,
      properties,
      children,
      file: file.to_path_buf(),
      span: span_of_node(node),
      order,
    }
  }

  fn build_children(&mut self, node: &KdlNode, path: &[String], file: &Path) -> Vec<ParsedNode> {
    let Some(children) = node.children() else {
      return Vec::new();
    };
    let mut parsed = Vec::new();
    for child in children.nodes() {
      let name = child.name().value();
      let mut child_path = path.to_vec();
      child_path.push(name.to_owned());
      if name == "include" {
        self.diagnostics.push(error_diagnostic(
          codes::INCLUDE,
          ConfigPath::keys(child_path.iter().map(String::as_str)),
          "include is only allowed at the top level or inside a namespace block",
          file,
          Some(span_of_node(child)),
        ));
        continue;
      }
      if name == "version" {
        self.diagnostics.push(error_diagnostic(
          codes::VERSION,
          ConfigPath::keys(child_path.iter().map(String::as_str)),
          "version is only allowed as a file header",
          file,
          Some(span_of_node(child)),
        ));
        continue;
      }
      parsed.push(self.build_raw_node(child, &child_path, file, 0));
    }
    parsed
  }

  fn expand_include(
    &mut self,
    node: &KdlNode,
    site: &WalkSite<'_>,
    file: &Path,
    stack: &mut Vec<PathBuf>,
  ) {
    let path = include_path(site.prefix);
    let span = span_of_node(node);
    let Some(text) = include_text(node) else {
      self.diagnostics.push(error_diagnostic(
        codes::INCLUDE,
        path,
        "include takes exactly one string path and no properties or children",
        file,
        Some(span),
      ));
      return;
    };
    let base_dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    if let Some(base) = wildcard_base(&text) {
      let directory = if base.is_absolute() {
        base
      } else {
        base_dir.join(base)
      };
      let mut matches: Vec<(Vec<u8>, PathBuf)> = Vec::new();
      match std::fs::read_dir(&directory) {
        Ok(entries) => {
          for entry in entries.flatten() {
            matches.push((entry.file_name().as_encoded_bytes().to_vec(), entry.path()));
          }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
          self.diagnostics.push(error_diagnostic(
            codes::MISSING_FILE,
            path,
            "included directory could not be read",
            file,
            Some(span),
          ));
          return;
        }
      }
      matches.sort_by(|left, right| left.0.cmp(&right.0));
      for (_, target) in matches {
        match std::fs::metadata(&target) {
          Ok(metadata) if metadata.is_file() => {
            let request = IncludeRequest {
              written: &text,
              including_file: file,
              span,
              prefix: site.prefix,
              depth: site.depth,
            };
            self.expand_file(&target, &request, stack);
          }
          _ => self.diagnostics.push(error_diagnostic(
            codes::MISSING_FILE,
            include_path(site.prefix),
            "wildcard include matched an entry that is not a file",
            file,
            Some(span),
          )),
        }
      }
      return;
    }
    let target = resolve_include(&base_dir, &text);
    match std::fs::metadata(&target) {
      Ok(metadata) if metadata.is_file() => {
        let request = IncludeRequest {
          written: &text,
          including_file: file,
          span,
          prefix: site.prefix,
          depth: site.depth,
        };
        self.expand_file(&target, &request, stack);
      }
      _ => self.diagnostics.push(error_diagnostic(
        codes::MISSING_FILE,
        path,
        "included file does not exist or is not a file",
        file,
        Some(span),
      )),
    }
  }

  fn expand_file(&mut self, path: &Path, request: &IncludeRequest<'_>, stack: &mut Vec<PathBuf>) {
    let IncludeRequest {
      written,
      including_file,
      span,
      prefix,
      depth,
    } = *request;
    let identity = file_identity(path);
    if stack.contains(&identity) {
      self.diagnostics.push(warning_diagnostic(
        codes::CYCLE,
        include_path(prefix),
        "include cycle skipped",
        including_file,
        Some(span),
      ));
      return;
    }
    if depth + 1 > MAX_INCLUDE_DEPTH {
      self.diagnostics.push(error_diagnostic(
        codes::DEPTH,
        include_path(prefix),
        "include depth limit of 64 exceeded",
        including_file,
        Some(span),
      ));
      return;
    }
    let Some(text) = lookup_text(path, self.base_files, self.overrides)
      .or_else(|| std::fs::read_to_string(path).ok())
    else {
      self.diagnostics.push(error_diagnostic(
        codes::MISSING_FILE,
        include_path(prefix),
        "included file could not be read",
        including_file,
        Some(span),
      ));
      return;
    };
    stack.push(identity);
    let site = FileSite {
      root_index: self.root_index,
      depth: depth + 1,
      include_site: Some(IncludeSite {
        file: including_file.to_path_buf(),
        span,
        path: written.to_owned(),
      }),
      is_root: false,
      prefix,
    };
    self.load_file(path, &text, &site, stack);
    stack.pop();
  }
}

fn include_text(node: &KdlNode) -> Option<String> {
  if node.children().is_some() {
    return None;
  }
  let mut entries = node.entries().iter();
  let first = entries.next()?;
  if first.name().is_some() || entries.next().is_some() {
    return None;
  }
  first.value().as_string().map(str::to_owned)
}

fn version_is_valid(node: &KdlNode) -> bool {
  if node.children().is_some() {
    return false;
  }
  let mut positional = 0usize;
  let mut value_ok = false;
  for entry in node.entries() {
    if entry.name().is_some() {
      return false;
    }
    positional += 1;
    value_ok = entry.value().as_integer() == Some(1);
  }
  positional == 1 && value_ok
}

fn wildcard_base(text: &str) -> Option<PathBuf> {
  let trimmed = text.trim_end_matches('/');
  if Path::new(trimmed)
    .file_name()
    .and_then(|name| name.to_str())
    != Some("*")
  {
    return None;
  }
  let parent = trimmed.strip_suffix('*')?;
  Some(PathBuf::from(parent))
}

fn resolve_include(base_dir: &Path, text: &str) -> PathBuf {
  let path = Path::new(text);
  if path.is_absolute() {
    path.to_path_buf()
  } else {
    base_dir.join(path)
  }
}

fn version_path(prefix: &[String]) -> ConfigPath {
  ConfigPath::keys(prefix.iter().map(String::as_str).chain(["version"]))
}

fn include_path(prefix: &[String]) -> ConfigPath {
  ConfigPath::keys(prefix.iter().map(String::as_str).chain(["include"]))
}

fn span_of_node(node: &KdlNode) -> Span {
  let span = node.span();
  Span {
    start: span.offset(),
    end: span.offset() + span.len(),
  }
}

fn span_of_entry(entry: &KdlEntry) -> Span {
  let span = entry.span();
  Span {
    start: span.offset(),
    end: span.offset() + span.len(),
  }
}

fn error_diagnostic(
  code: &str,
  path: ConfigPath,
  message: impl Into<String>,
  file: &Path,
  span: Option<Span>,
) -> Diagnostic {
  let mut diagnostic = Diagnostic::error(code, path, message).with_file(file.to_path_buf());
  if let Some(span) = span {
    diagnostic = diagnostic.with_span(span);
  }
  diagnostic
}

fn warning_diagnostic(
  code: &str,
  path: ConfigPath,
  message: impl Into<String>,
  file: &Path,
  span: Option<Span>,
) -> Diagnostic {
  let mut diagnostic = Diagnostic::warning(code, path, message).with_file(file.to_path_buf());
  if let Some(span) = span {
    diagnostic = diagnostic.with_span(span);
  }
  diagnostic
}

fn parse_diagnostics(error: &kdl::KdlError, file: &Path) -> Vec<Diagnostic> {
  let mut diagnostics = Vec::new();
  for item in &error.diagnostics {
    let span = item.span;
    diagnostics.push(
      Diagnostic::error(
        PARSE_CODE,
        ConfigPath::empty(),
        "KDL document does not parse",
      )
      .with_file(file.to_path_buf())
      .with_span(Span {
        start: span.offset(),
        end: span.offset() + span.len(),
      }),
    );
  }
  if diagnostics.is_empty() {
    diagnostics.push(
      Diagnostic::error(
        PARSE_CODE,
        ConfigPath::empty(),
        "KDL document does not parse",
      )
      .with_file(file.to_path_buf()),
    );
  }
  diagnostics
}

// ------------------------------------------------------------------- editing

impl KdlConfiguration {
  fn apply_structured_edit(&mut self, edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    let resolved = edit.resolve(&self.composition)?;
    let Some((key, state)) = self
      .state_for(&resolved.file)
      .map(|(path, state)| (path.clone(), state.clone()))
    else {
      return Err(ConfigError::InvalidEdit(
        "edit targets a file that is not loaded".into(),
      ));
    };
    let Some(document) = state.document.as_ref() else {
      return Err(ConfigError::Parse("KDL document does not parse".into()));
    };
    if !document.is_lossless() {
      return Err(ConfigError::Unsupported(
        "file cannot be edited without reformatting".into(),
      ));
    }
    let mut working = document.document().clone();
    let line_ending = if state.text.contains("\r\n") {
      "\r\n"
    } else {
      "\n"
    };
    let mut marker_context = self
      .contexts
      .get(&key)
      .and_then(|contexts| contexts.first())
      .cloned()
      .unwrap_or_default();
    match &edit.change {
      EditChange::Create { fields } => {
        let full: Vec<String> = resolved.plugin_id.segments().map(str::to_owned).collect();
        let (context, local) = self.context_for_new(&key, &full)?;
        marker_context = context;
        let indent = "  ".repeat(local.len().saturating_sub(1));
        let node = build_plugin_node(&resolved, &self.registry, fields, line_ending, &indent)?;
        insert_declaration(
          &mut working,
          &local,
          &marker_context,
          &self.registry,
          node,
          line_ending,
        )?;
      }
      EditChange::SetField {
        field,
        value,
        placement,
      } => {
        let indices = declaration_indices(&working, &resolved)?;
        let field_edit = FieldEdit {
          registry: &self.registry,
          plugin_id: &resolved.plugin_id,
          field,
          value,
          explicit: *placement,
          line_ending,
        };
        set_field_value(&mut working, &indices, &field_edit)?;
      }
      EditChange::SetSecret {
        field,
        edit: secret,
      } => {
        let indices = declaration_indices(&working, &resolved)?;
        match secret {
          SecretEdit::Keep => {}
          SecretEdit::Set(value) => {
            let value = Value::String(value.clone());
            let field_edit = FieldEdit {
              registry: &self.registry,
              plugin_id: &resolved.plugin_id,
              field,
              value: &value,
              explicit: None,
              line_ending,
            };
            set_field_value(&mut working, &indices, &field_edit)?;
          }
          SecretEdit::Clear => remove_field_node(&mut working, &indices, field),
        }
      }
      EditChange::RemoveField { field } => {
        let indices = declaration_indices(&working, &resolved)?;
        remove_field_node(&mut working, &indices, field);
      }
      EditChange::Delete => {
        let indices = declaration_indices(&working, &resolved)?;
        remove_node_by_indices(&mut working, &indices);
      }
    }
    correct_markers(&mut working, &marker_context, &self.registry);
    let rendered = working.to_string();
    let reparsed = KdlDocument::parse_v2(&rendered)
      .map_err(|_| ConfigError::InvalidEdit("edited document does not parse".into()))?;
    if !semantic_eq(&working, &reparsed) {
      return Err(ConfigError::InvalidEdit(
        "edited document does not round-trip".into(),
      ));
    }
    let loaded = self.rebuild(&key, &rendered)?;
    let diff = self.composition.semantic_diff(&loaded.composition);
    self.commit_loaded(loaded, &key, &rendered, DirtyKind::Structured);
    Ok(diff)
  }

  fn apply_raw_edit(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    let Some((key, state)) = self
      .state_for(&edit.file)
      .map(|(path, state)| (path.clone(), state.clone()))
    else {
      return Err(raw_target_error());
    };
    if !self.composition.source_set().contains_file(&key) {
      return Err(raw_target_error());
    }
    let candidate = match KdlDocument::parse_v2(&edit.text) {
      Ok(document) => document,
      Err(error) => {
        return Err(ConfigError::Validation(parse_diagnostics(&error, &key)));
      }
    };
    let contexts = self.contexts.get(&key).cloned().unwrap_or_default();
    let text = if edit.revealed {
      edit.text.clone()
    } else {
      match KdlDocument::parse_v2(&state.text) {
        Ok(original) => restore_placeholders(
          &original,
          &state.text,
          &candidate,
          &edit.text,
          &contexts,
          &self.registry,
        )?,
        Err(_) => {
          let leaves = collect_secret_leaves(&candidate, &contexts, &self.registry);
          if leaves
            .iter()
            .any(|leaf| leaf.value.as_string() == Some(SECRET_PLACEHOLDER))
          {
            return Err(ConfigError::Validation(vec![Diagnostic::error(
              codes::PLACEHOLDER,
              ConfigPath::empty(),
              "a secret placeholder was introduced for a field that has no secret value",
            )]));
          }
          edit.text.clone()
        }
      }
    };
    let loaded = self.rebuild(&key, &text)?;
    let diff = self.composition.semantic_diff(&loaded.composition);
    self.commit_loaded(loaded, &key, &text, DirtyKind::Raw);
    Ok(diff)
  }

  fn read_raw_file(&self, file: &Path, reveal: bool) -> Result<String, ConfigError> {
    let Some((key, state)) = self.state_for(file) else {
      return Err(ConfigError::NotFound(ConfigPath::empty()));
    };
    if reveal {
      return Ok(state.text.clone());
    }
    let Ok(document) = KdlDocument::parse_v2(&state.text) else {
      return Err(ConfigError::Parse("KDL document does not parse".into()));
    };
    let contexts = self.contexts.get(key).cloned().unwrap_or_default();
    let leaves = collect_secret_leaves(&document, &contexts, &self.registry);
    let mut ranges: Vec<(usize, usize)> = leaves.iter().map(|leaf| leaf.range).collect();
    ranges.sort_by_key(|left| std::cmp::Reverse(left.0));
    ranges.dedup();
    if ranges.is_empty() {
      return Ok(state.text.clone());
    }
    // Use the quoted string literal so the placeholder is unambiguous in raw
    // text and is always parsed back as a string value.
    let placeholder = format!("\"{SECRET_PLACEHOLDER}\"");
    let mut text = state.text.clone();
    for (start, end) in &ranges {
      if *start > *end
        || *end > text.len()
        || !text.is_char_boundary(*start)
        || !text.is_char_boundary(*end)
      {
        return Err(ConfigError::Unsupported(
          "secrets cannot be masked in this document".into(),
        ));
      }
      text.replace_range(*start..*end, &placeholder);
    }
    let Ok(reparsed) = KdlDocument::parse_v2(&text) else {
      return Err(ConfigError::Unsupported(
        "secrets cannot be masked in this document".into(),
      ));
    };
    for leaf in collect_secret_leaves(&reparsed, &contexts, &self.registry) {
      if leaf.value.as_string() != Some(SECRET_PLACEHOLDER) {
        return Err(ConfigError::Unsupported(
          "secrets cannot be masked in this document".into(),
        ));
      }
    }
    Ok(text)
  }

  fn context_for_new(
    &self,
    key: &Path,
    full: &[String],
  ) -> Result<(Vec<String>, Vec<String>), ConfigError> {
    let contexts = self.contexts.get(key).cloned().unwrap_or_default();
    if contexts.is_empty() {
      return Ok((Vec::new(), full.to_vec()));
    }
    for context in contexts {
      if context.is_empty() || (full.len() > context.len() && full.starts_with(&context)) {
        let local = full[context.len()..].to_vec();
        return Ok((context, local));
      }
    }
    Err(ConfigError::InvalidEdit(
      "file is not inside a namespace that contains the plugin".into(),
    ))
  }

  fn rebuild(&self, target: &Path, text: &str) -> Result<Loaded, ConfigError> {
    let mut overrides = BTreeMap::new();
    overrides.insert(target.to_path_buf(), text.to_owned());
    let loaded = build(&self.roots, &self.registry, &self.files, &overrides)?;
    if loaded.composition.has_errors() {
      return Err(ConfigError::Validation(
        loaded.composition.diagnostics().to_vec(),
      ));
    }
    Ok(loaded)
  }

  fn commit_loaded(&mut self, mut loaded: Loaded, target: &Path, text: &str, kind: DirtyKind) {
    let previous = self.files.get(target).map(|state| state.text.clone());
    let dirty_paths: Vec<PathBuf> = self.dirty.keys().cloned().collect();
    for path in dirty_paths {
      if loaded.files.contains_key(&path) {
        continue;
      }
      if let Some(state) = self.files.get(&path) {
        loaded.files.insert(path.clone(), state.clone());
      }
      if let Some(contexts) = self.contexts.get(&path) {
        loaded
          .contexts
          .entry(path)
          .or_insert_with(|| contexts.clone());
      }
    }
    if !loaded.files.contains_key(target) {
      loaded
        .files
        .insert(target.to_path_buf(), file_state_from_text(text, target));
    }
    if previous.as_deref() != Some(text) {
      self.dirty.insert(target.to_path_buf(), kind);
    }
    self.composition = loaded.composition;
    self.files = loaded.files;
    self.contexts = loaded.contexts;
  }
}

fn raw_target_error() -> ConfigError {
  ConfigError::Validation(vec![Diagnostic::error(
    codes::INVALID_EDIT,
    ConfigPath::empty(),
    "raw edit targets a file that is not in the source set",
  )])
}

fn file_state_from_text(text: &str, path: &Path) -> FileState {
  match KdlDocument::parse_v2(text) {
    Ok(document) => {
      let lossless = document.to_string() == text;
      FileState {
        text: text.to_owned(),
        document: Some(KdlConfigDocument {
          document,
          source: Some(path.display().to_string()),
          lossless,
          original: (!lossless).then(|| text.to_owned()),
        }),
      }
    }
    Err(_) => FileState {
      text: text.to_owned(),
      document: None,
    },
  }
}

/// A field value edit against one declaration node.
struct FieldEdit<'a> {
  registry: &'a PluginRegistry,
  plugin_id: &'a PluginId,
  field: &'a str,
  value: &'a Value,
  explicit: Option<FieldPlacement>,
  line_ending: &'a str,
}

fn declaration_indices(
  document: &KdlDocument,
  resolved: &ResolvedEditTarget,
) -> Result<Vec<usize>, ConfigError> {
  let Some(declaration) = &resolved.declaration else {
    return Err(ConfigError::InvalidEdit(
      "edit requires an existing declaration".into(),
    ));
  };
  find_node_indices(document, declaration.span)
    .ok_or_else(|| ConfigError::InvalidEdit("target declaration is not in the document".into()))
}

fn find_node_indices(document: &KdlDocument, target: Span) -> Option<Vec<usize>> {
  fn search(nodes: &[KdlNode], target: Span, prefix: &mut Vec<usize>) -> Option<Vec<usize>> {
    for (index, node) in nodes.iter().enumerate() {
      prefix.push(index);
      if span_of_node(node) == target {
        return Some(prefix.clone());
      }
      if let Some(children) = node.children()
        && let Some(found) = search(children.nodes(), target, prefix)
      {
        return Some(found);
      }
      prefix.pop();
    }
    None
  }
  search(document.nodes(), target, &mut Vec::new())
}

fn node_at_indices<'a>(document: &'a KdlDocument, indices: &[usize]) -> Option<&'a KdlNode> {
  let (last, parents) = indices.split_last()?;
  let mut nodes = document.nodes();
  for index in parents {
    nodes = nodes.get(*index)?.children()?.nodes();
  }
  nodes.get(*last)
}

fn node_at_indices_mut<'a>(nodes: &'a mut [KdlNode], indices: &[usize]) -> Option<&'a mut KdlNode> {
  let (first, rest) = indices.split_first()?;
  let node = nodes.get_mut(*first)?;
  if rest.is_empty() {
    Some(node)
  } else {
    let children = node.children_mut().as_mut()?;
    node_at_indices_mut(children.nodes_mut(), rest)
  }
}

fn remove_node_by_indices(document: &mut KdlDocument, indices: &[usize]) {
  let Some((last, parents)) = indices.split_last() else {
    return;
  };
  if parents.is_empty() {
    remove_node_at(document, *last);
    return;
  }
  if let Some(parent) = node_at_indices_mut(document.nodes_mut(), parents)
    && let Some(children) = parent.children_mut().as_mut()
  {
    remove_node_at(children, *last);
  }
}

fn is_scalar_value(value: &Value) -> bool {
  matches!(
    value,
    Value::Null | Value::Bool(_) | Value::Integer(_) | Value::Float(_) | Value::String(_)
  )
}

fn property_entry(field: &str, value: &KdlValue) -> KdlEntry {
  let mut entry = KdlEntry::new_prop(KdlIdentifier::from(field), value.clone());
  entry.set_format(KdlEntryFormat {
    leading: " ".into(),
    value_repr: value.to_string(),
    ..KdlEntryFormat::default()
  });
  entry
}

fn positional_entry(value: &KdlValue) -> KdlEntry {
  let mut entry = KdlEntry::new(value.clone());
  entry.set_format(KdlEntryFormat {
    leading: " ".into(),
    value_repr: value.to_string(),
    ..KdlEntryFormat::default()
  });
  entry
}

fn append_top_level(document: &mut KdlDocument, mut node: KdlNode, line_ending: &str) {
  let document_leading = document
    .format()
    .map(|format| format.leading.clone())
    .unwrap_or_default();
  let needs_newline = document
    .nodes()
    .last()
    .is_some_and(|last| !node_ends_line(last));
  let leading = if document.nodes().is_empty() {
    if document_leading.is_empty() || ends_with_line_break(&document_leading) {
      String::new()
    } else {
      line_ending.to_owned()
    }
  } else if needs_newline {
    line_ending.to_owned()
  } else {
    String::new()
  };
  if let Some(format) = node.format_mut() {
    format.leading = leading;
    format.terminator = String::new();
    format.trailing = line_ending.to_owned();
  } else {
    node.set_format(KdlNodeFormat {
      leading,
      terminator: String::new(),
      trailing: line_ending.to_owned(),
      ..KdlNodeFormat::default()
    });
  }
  document.nodes_mut().push(node);
}

fn append_child(children: &mut KdlDocument, mut node: KdlNode, line_ending: &str, indent: &str) {
  let needs_newline = children
    .nodes()
    .last()
    .is_some_and(|last| !node_ends_line(last));
  let leading = if needs_newline {
    format!("{line_ending}{indent}")
  } else {
    indent.to_owned()
  };
  if let Some(format) = node.format_mut() {
    format.leading = leading;
    format.terminator = String::new();
    format.trailing = line_ending.to_owned();
  } else {
    node.set_format(KdlNodeFormat {
      leading,
      terminator: String::new(),
      trailing: line_ending.to_owned(),
      ..KdlNodeFormat::default()
    });
  }
  children.nodes_mut().push(node);
}

/// Prepare a node's children block for a new child and return the child indent.
fn ensure_children(parent: &mut KdlNode, line_ending: &str) -> String {
  let indent = format!("{}  ", node_indent(parent));
  if parent
    .format()
    .is_none_or(|format| format.before_children.is_empty())
  {
    if let Some(format) = parent.format_mut() {
      format.before_children = " ".into();
    } else {
      parent.set_format(KdlNodeFormat {
        before_children: " ".into(),
        ..KdlNodeFormat::default()
      });
    }
  }
  match parent.children_mut() {
    Some(children) => {
      if children.nodes().is_empty() {
        let current = children.format().cloned().unwrap_or_default();
        let mut leading = current.leading;
        let mut trailing = current.trailing;
        if leading.contains('\n') {
          if let Some((head, suffix)) = leading.rsplit_once('\n')
            && !suffix.is_empty()
            && suffix
              .chars()
              .all(|character| character == ' ' || character == '\t')
          {
            trailing = format!("{suffix}{trailing}");
            leading = format!("{head}\n");
          }
        } else if leading.trim().is_empty() {
          leading = line_ending.to_owned();
        } else {
          leading = format!("{leading}{line_ending}");
        }
        children.set_format(KdlDocumentFormat { leading, trailing });
      }
    }
    None => {
      let mut children = KdlDocument::new();
      // The closing brace sits at the parent's own indentation.
      children.set_format(KdlDocumentFormat {
        leading: line_ending.to_owned(),
        trailing: node_indent(parent),
      });
      *parent.children_mut() = Some(children);
    }
  }
  indent
}

fn append_child_to_node(parent: &mut KdlNode, child: KdlNode, line_ending: &str) {
  let indent = ensure_children(parent, line_ending);
  if let Some(children) = parent.children_mut().as_mut() {
    append_child(children, child, line_ending, &indent);
  }
}

fn build_namespace_block(
  name: &str,
  marker: &str,
  mut child: KdlNode,
  indent: &str,
  line_ending: &str,
) -> KdlNode {
  let child_indent = format!("{indent}  ");
  set_node_leading(
    &mut child,
    format!("{line_ending}{child_indent}{MARKER_PREFIX}{marker}{line_ending}{child_indent}"),
  );
  let mut block = KdlNode::new(name);
  block.set_format(KdlNodeFormat {
    leading: indent.to_owned(),
    before_children: " ".into(),
    before_terminator: String::new(),
    terminator: String::new(),
    trailing: line_ending.to_owned(),
    ..KdlNodeFormat::default()
  });
  let mut children = KdlDocument::new();
  children.set_format(KdlDocumentFormat {
    leading: String::new(),
    trailing: indent.to_owned(),
  });
  children.nodes_mut().push(child);
  block.set_children(children);
  block
}

fn find_namespace_chain(
  document: &KdlDocument,
  context: &[String],
  local: &[String],
  registry: &PluginRegistry,
) -> Vec<usize> {
  let mut chain = Vec::new();
  let mut nodes = document.nodes();
  for (level, segment) in local[..local.len().saturating_sub(1)].iter().enumerate() {
    let mut found = None;
    for (index, candidate) in nodes.iter().enumerate().rev() {
      if candidate.name().value() != segment {
        continue;
      }
      let mut path = context.to_vec();
      path.extend(local[..=level].iter().cloned());
      if matches!(registry.classify(&path), NodeClass::Namespace) {
        found = Some(index);
        break;
      }
    }
    let Some(index) = found else {
      break;
    };
    chain.push(index);
    nodes = match nodes[index].children() {
      Some(children) => children.nodes(),
      None => break,
    };
  }
  chain
}

fn insert_declaration(
  document: &mut KdlDocument,
  local: &[String],
  context: &[String],
  registry: &PluginRegistry,
  node: KdlNode,
  line_ending: &str,
) -> Result<(), ConfigError> {
  let namespaces = &local[..local.len().saturating_sub(1)];
  let chain = find_namespace_chain(document, context, local, registry);
  if chain.len() == namespaces.len() {
    if namespaces.is_empty() {
      append_top_level(document, node, line_ending);
    } else {
      let Some(parent) = node_at_indices_mut(document.nodes_mut(), &chain) else {
        return Err(ConfigError::InvalidEdit(
          "namespace block is not in the document".into(),
        ));
      };
      append_child_to_node(parent, node, line_ending);
    }
    return Ok(());
  }
  let mut current = node;
  for level in (chain.len()..namespaces.len()).rev() {
    let indent = "  ".repeat(level);
    let child_indent = format!("{indent}  ");
    set_node_leading(&mut current, child_indent);
    let mut full_path = context.to_vec();
    full_path.extend(local[..=level].iter().cloned());
    let marker = full_path.join(".");
    current = build_namespace_block(&namespaces[level], &marker, current, &indent, line_ending);
  }
  if chain.is_empty() {
    append_top_level(document, current, line_ending);
  } else {
    let Some(parent) = node_at_indices_mut(document.nodes_mut(), &chain) else {
      return Err(ConfigError::InvalidEdit(
        "namespace block is not in the document".into(),
      ));
    };
    append_child_to_node(parent, current, line_ending);
  }
  Ok(())
}

fn build_plugin_node(
  resolved: &ResolvedEditTarget,
  registry: &PluginRegistry,
  fields: &[FieldAssignment],
  line_ending: &str,
  indent: &str,
) -> Result<KdlNode, ConfigError> {
  let mut node = KdlNode::new(resolved.plugin_id.node_name());
  node.set_format(KdlNodeFormat {
    leading: indent.to_owned(),
    before_children: " ".into(),
    before_terminator: String::new(),
    terminator: String::new(),
    trailing: line_ending.to_owned(),
    ..KdlNodeFormat::default()
  });
  if resolved.node_kind == Some(NodeKind::Dictionary)
    && let Some(instance) = &resolved.instance
  {
    let value = KdlValue::String(instance.clone());
    node.entries_mut().push(positional_entry(&value));
  }
  let schema = registry.schema(&resolved.plugin_id);
  for assignment in fields {
    let field_schema = schema.and_then(|schema| schema.field(&assignment.name));
    let placement = placement_for(field_schema, &assignment.value);
    match placement {
      FieldPlacement::Property => {
        let kdl = generic_to_kdl(&assignment.value).map_err(|_| {
          ConfigError::InvalidEdit(format!(
            "field {} cannot be written as a property",
            assignment.name
          ))
        })?;
        node
          .entries_mut()
          .push(property_entry(&assignment.name, &kdl));
      }
      _ => {
        let child = build_child_node(
          &assignment.name,
          &assignment.value,
          field_schema.map(|field| &field.schema),
          line_ending,
          &format!("{indent}  "),
        )?;
        append_child_to_node(&mut node, child, line_ending);
      }
    }
  }
  Ok(node)
}

fn placement_for(field: Option<&FieldSchema>, value: &Value) -> FieldPlacement {
  match field.map(|field| field.placement) {
    Some(FieldPlacement::Property) => FieldPlacement::Property,
    Some(FieldPlacement::Child) => FieldPlacement::Child,
    Some(FieldPlacement::Either) | None => {
      if is_scalar_value(value) {
        FieldPlacement::Property
      } else {
        FieldPlacement::Child
      }
    }
  }
}

fn build_child_node(
  name: &str,
  value: &Value,
  schema: Option<&ValueSchema>,
  line_ending: &str,
  indent: &str,
) -> Result<KdlNode, ConfigError> {
  let mut node = KdlNode::new(name);
  node.set_format(KdlNodeFormat {
    leading: indent.to_owned(),
    before_children: " ".into(),
    before_terminator: String::new(),
    terminator: String::new(),
    trailing: line_ending.to_owned(),
    ..KdlNodeFormat::default()
  });
  match schema {
    Some(ValueSchema::Mapping { fields, .. }) => {
      let Value::Mapping(mapping) = value else {
        return Err(ConfigError::InvalidEdit(format!(
          "field {name} expects a mapping value"
        )));
      };
      fill_mapping_node(&mut node, mapping, fields, line_ending, indent)?;
    }
    Some(ValueSchema::Sequence { items, .. }) => {
      let Value::Sequence(values) = value else {
        return Err(ConfigError::InvalidEdit(format!(
          "field {name} expects a sequence value"
        )));
      };
      for item in values {
        let child = build_child_node(
          "item",
          item,
          Some(items.as_ref()),
          line_ending,
          &format!("{indent}  "),
        )?;
        append_child_to_node(&mut node, child, line_ending);
      }
    }
    Some(ValueSchema::Any | ValueSchema::Opaque) | None => {
      fill_generic_node(&mut node, value, line_ending, indent)?;
    }
    Some(_) => {
      if !is_scalar_value(value) {
        return Err(ConfigError::InvalidEdit(format!(
          "field {name} expects a scalar value"
        )));
      }
      let kdl = generic_to_kdl(value)
        .map_err(|_| ConfigError::InvalidEdit(format!("field {name} cannot be written in KDL")))?;
      node.entries_mut().push(positional_entry(&kdl));
    }
  }
  Ok(node)
}

fn fill_mapping_node(
  node: &mut KdlNode,
  mapping: &Mapping,
  fields: &[FieldSchema],
  line_ending: &str,
  indent: &str,
) -> Result<(), ConfigError> {
  for (key, value) in mapping.iter() {
    let field = fields.iter().find(|field| field.name == key);
    match placement_for(field, value) {
      FieldPlacement::Property => {
        let kdl = generic_to_kdl(value).map_err(|_| {
          ConfigError::InvalidEdit(format!("field {key} cannot be written as a property"))
        })?;
        node.entries_mut().push(property_entry(key, &kdl));
      }
      _ => {
        let child = build_child_node(
          key,
          value,
          field.map(|field| &field.schema),
          line_ending,
          &format!("{indent}  "),
        )?;
        append_child_to_node(node, child, line_ending);
      }
    }
  }
  Ok(())
}

fn fill_generic_node(
  node: &mut KdlNode,
  value: &Value,
  line_ending: &str,
  indent: &str,
) -> Result<(), ConfigError> {
  match value {
    Value::Null => {}
    Value::Bool(_) | Value::Integer(_) | Value::Float(_) | Value::String(_) => {
      let kdl = generic_to_kdl(value)
        .map_err(|_| ConfigError::InvalidEdit("value cannot be written in KDL".into()))?;
      node.entries_mut().push(positional_entry(&kdl));
    }
    Value::Sequence(values) => {
      for item in values {
        if !is_scalar_value(item) {
          return Err(ConfigError::InvalidEdit(
            "a generic sequence cannot contain a non-scalar value".into(),
          ));
        }
        let kdl = generic_to_kdl(item)
          .map_err(|_| ConfigError::InvalidEdit("value cannot be written in KDL".into()))?;
        node.entries_mut().push(positional_entry(&kdl));
      }
    }
    Value::Mapping(mapping) => {
      for (key, item) in mapping.iter() {
        if is_scalar_value(item) {
          let kdl = generic_to_kdl(item).map_err(|_| {
            ConfigError::InvalidEdit(format!("field {key} cannot be written in KDL"))
          })?;
          node.entries_mut().push(property_entry(key, &kdl));
        } else {
          let child = build_child_node(key, item, None, line_ending, &format!("{indent}  "))?;
          append_child_to_node(node, child, line_ending);
        }
      }
    }
  }
  Ok(())
}

fn resolve_target_placement(
  field: Option<&FieldSchema>,
  value: &Value,
  explicit: Option<FieldPlacement>,
  has_property: bool,
  has_child: bool,
) -> FieldPlacement {
  if let Some(placement) = explicit {
    return placement;
  }
  if has_property && !has_child {
    return FieldPlacement::Property;
  }
  if has_child && !has_property {
    return FieldPlacement::Child;
  }
  placement_for(field, value)
}

fn set_field_value(
  document: &mut KdlDocument,
  indices: &[usize],
  edit: &FieldEdit<'_>,
) -> Result<(), ConfigError> {
  let field = edit.field;
  let field_schema = edit
    .registry
    .schema(edit.plugin_id)
    .and_then(|schema| schema.field(field));
  let has_property = node_at_indices(document, indices).is_some_and(|node| {
    node
      .entries()
      .iter()
      .any(|entry| entry.name().is_some_and(|name| name.value() == field))
  });
  let has_child = node_at_indices(document, indices).is_some_and(|node| {
    node.children().is_some_and(|children| {
      children
        .nodes()
        .iter()
        .any(|child| child.name().value() == field)
    })
  });
  let target = resolve_target_placement(
    field_schema,
    edit.value,
    edit.explicit,
    has_property,
    has_child,
  );
  match target {
    FieldPlacement::Property => {
      let kdl = generic_to_kdl(edit.value).map_err(|_| {
        ConfigError::InvalidEdit(format!("field {field} cannot be written as a property"))
      })?;
      if has_child
        && let Some(children) = node_at_indices_mut(document.nodes_mut(), indices)
          .and_then(|node| node.children_mut().as_mut())
        && let Some(position) = children
          .nodes()
          .iter()
          .position(|child| child.name().value() == field)
      {
        remove_node_at(children, position);
      }
      let Some(node) = node_at_indices_mut(document.nodes_mut(), indices) else {
        return Err(ConfigError::InvalidEdit(
          "target declaration is not in the document".into(),
        ));
      };
      if let Some(position) = node
        .entries()
        .iter()
        .position(|entry| entry.name().is_some_and(|name| name.value() == field))
      {
        let unchanged = value_to_generic(node.entries()[position].value())
          .ok()
          .as_ref()
          == Some(edit.value);
        if !unchanged {
          replace_entry_value(&mut node.entries_mut()[position], kdl);
        }
      } else {
        node.entries_mut().push(property_entry(field, &kdl));
      }
    }
    _ => {
      if has_property && let Some(node) = node_at_indices_mut(document.nodes_mut(), indices) {
        remove_property(node, field, &ConfigPath::key(field))?;
      }
      let Some(node) = node_at_indices_mut(document.nodes_mut(), indices) else {
        return Err(ConfigError::InvalidEdit(
          "target declaration is not in the document".into(),
        ));
      };
      let indent = format!("{}  ", node_indent(node));
      let child_position = node.children().and_then(|children| {
        children
          .nodes()
          .iter()
          .position(|child| child.name().value() == field)
      });
      match child_position {
        Some(position) => {
          let children = node
            .children_mut()
            .as_mut()
            .ok_or_else(|| ConfigError::InvalidEdit("child block is missing".into()))?;
          let scalar_shape = {
            let child = &children.nodes()[position];
            child.entries().len() == 1
              && child.entries()[0].name().is_none()
              && child.children().is_none()
          };
          if scalar_shape && is_scalar_value(edit.value) {
            let kdl = generic_to_kdl(edit.value).map_err(|_| {
              ConfigError::InvalidEdit(format!("field {field} cannot be written in KDL"))
            })?;
            let child = &mut children.nodes_mut()[position];
            let unchanged =
              value_to_generic(child.entries()[0].value()).ok().as_ref() == Some(edit.value);
            if !unchanged {
              replace_entry_value(&mut child.entries_mut()[0], kdl);
            }
          } else {
            let mut replacement = build_child_node(
              field,
              edit.value,
              field_schema.map(|field| &field.schema),
              edit.line_ending,
              &indent,
            )?;
            let old = children.nodes()[position].clone();
            if let Some(old_format) = old.format()
              && let Some(format) = replacement.format_mut()
            {
              format.leading = old_format.leading.clone();
              format.terminator = old_format.terminator.clone();
              format.trailing = old_format.trailing.clone();
              format.before_terminator = old_format.before_terminator.clone();
            }
            children.nodes_mut()[position] = replacement;
          }
        }
        None => {
          let child = build_child_node(
            field,
            edit.value,
            field_schema.map(|field| &field.schema),
            edit.line_ending,
            &indent,
          )?;
          append_child_to_node(node, child, edit.line_ending);
        }
      }
    }
  }
  Ok(())
}

fn remove_field_node(document: &mut KdlDocument, indices: &[usize], field: &str) {
  let has_property = node_at_indices(document, indices).is_some_and(|node| {
    node
      .entries()
      .iter()
      .any(|entry| entry.name().is_some_and(|name| name.value() == field))
  });
  if has_property && let Some(node) = node_at_indices_mut(document.nodes_mut(), indices) {
    let _ = remove_property(node, field, &ConfigPath::key(field));
  }
  let child_position = node_at_indices(document, indices).and_then(|node| {
    node.children().and_then(|children| {
      children
        .nodes()
        .iter()
        .position(|child| child.name().value() == field)
    })
  });
  if let Some(position) = child_position
    && let Some(node) = node_at_indices_mut(document.nodes_mut(), indices)
    && let Some(children) = node.children_mut().as_mut()
  {
    remove_node_at(children, position);
  }
}

// ------------------------------------------------------------- marker repair

fn correct_markers(document: &mut KdlDocument, context: &[String], registry: &PluginRegistry) {
  let mut local = Vec::new();
  correct_markers_nodes(document.nodes_mut(), context, &mut local, registry);
}

fn correct_markers_nodes(
  nodes: &mut [KdlNode],
  context: &[String],
  local: &mut Vec<String>,
  registry: &PluginRegistry,
) {
  for node in nodes.iter_mut() {
    local.push(node.name().value().to_owned());
    let mut full = context.to_vec();
    full.extend(local.iter().cloned());
    if matches!(registry.classify(&full), NodeClass::Namespace) {
      let marker = full.join(".");
      correct_block_marker(node, &marker);
      if let Some(children) = node.children_mut().as_mut() {
        correct_markers_nodes(children.nodes_mut(), context, local, registry);
      }
    }
    local.pop();
  }
}

fn correct_block_marker(node: &mut KdlNode, marker: &str) {
  let expected = format!("{MARKER_PREFIX}{marker}");
  let Some(children) = node.children_mut().as_mut() else {
    return;
  };
  if children.nodes().is_empty() {
    let current = children.format().cloned().unwrap_or_default();
    if let Some(leading) = fix_marker_text(&current.leading, &expected) {
      children.set_format(KdlDocumentFormat {
        leading,
        trailing: current.trailing,
      });
    }
  } else {
    let children_leading = children
      .format()
      .map(|format| format.leading.clone())
      .unwrap_or_default();
    if !children_leading.trim().is_empty() {
      if let Some(leading) = fix_marker_text(&children_leading, &expected) {
        let trailing = children
          .format()
          .map(|format| format.trailing.clone())
          .unwrap_or_default();
        children.set_format(KdlDocumentFormat { leading, trailing });
      }
    } else {
      let first = &mut children.nodes_mut()[0];
      let current = first
        .format()
        .map(|format| format.leading.clone())
        .unwrap_or_default();
      if let Some(leading) = fix_marker_text(&current, &expected) {
        set_node_leading(first, leading);
      }
    }
  }
}

/// Return corrected leading text when a namespace marker is missing or wrong.
fn fix_marker_text(text: &str, expected: &str) -> Option<String> {
  let bytes = text.as_bytes();
  let mut position = 0;
  while position < bytes.len() && matches!(bytes[position], b' ' | b'\t') {
    position += 1;
  }
  if position == bytes.len() {
    return Some(insert_marker_in_whitespace(text, expected));
  }
  if bytes[position] == b'\n' || bytes[position] == b'\r' {
    let mut after = position;
    if bytes[after] == b'\r' {
      after += 1;
      if after < bytes.len() && bytes[after] == b'\n' {
        after += 1;
      }
    } else {
      after += 1;
    }
    while after < bytes.len() && matches!(bytes[after], b' ' | b'\t') {
      after += 1;
    }
    if after == bytes.len() {
      return Some(insert_marker_in_whitespace(text, expected));
    }
    if bytes[after] == b'\n' || bytes[after] == b'\r' {
      let indent = marker_indent(text);
      let line_ending = line_break_at(text, after);
      return Some(format!(
        "{}{indent}{expected}{line_ending}{}",
        &text[..after],
        &text[after..]
      ));
    }
    return Some(fix_content_at(text, after, expected));
  }
  Some(fix_content_at(text, position, expected))
}

fn line_break_at(text: &str, position: usize) -> &'static str {
  if text[position..].starts_with("\r\n") {
    "\r\n"
  } else if text[position..].starts_with('\n') {
    "\n"
  } else {
    "\r"
  }
}

fn fix_content_at(text: &str, position: usize, expected: &str) -> String {
  let rest = &text[position..];
  if let Some(comment_end) = comment_line_end(rest) {
    let comment = &rest[..comment_end];
    let trimmed = comment.trim_end();
    if trimmed.starts_with("// namespace:") {
      if trimmed == expected {
        return text.to_owned();
      }
      let trailing = &comment[trimmed.len()..];
      return format!(
        "{}{expected}{trailing}{}",
        &text[..position],
        &rest[comment_end..]
      );
    }
  }
  insert_marker_line_before(text, position, expected)
}

fn insert_marker_line_before(text: &str, position: usize, expected: &str) -> String {
  let prefix = &text[..position];
  if let Some(newline) = prefix.rfind('\n') {
    let line_start = newline + 1;
    let indent = &text[line_start..position];
    let line_ending = line_ending_of(text);
    return format!(
      "{}{indent}{expected}{line_ending}{}",
      &text[..line_start],
      &text[line_start..]
    );
  }
  let indent = marker_indent(text);
  format!(
    " {expected}{}{indent}{}",
    line_ending_of(text),
    &text[position..]
  )
}

fn comment_line_end(text: &str) -> Option<usize> {
  if !text.starts_with("//") {
    return None;
  }
  Some(text.find(['\n', '\r']).unwrap_or(text.len()))
}

fn line_ending_of(text: &str) -> &'static str {
  if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn insert_marker_in_whitespace(text: &str, expected: &str) -> String {
  if let Some(index) = text.find('\n') {
    let indent = marker_indent(text);
    let line_ending = if text[index..].starts_with("\r\n") {
      "\r\n"
    } else {
      "\n"
    };
    let after = if line_ending == "\r\n" {
      index + 2
    } else {
      index + 1
    };
    return format!(
      "{}{indent}{expected}{line_ending}{}",
      &text[..after],
      &text[after..]
    );
  }
  format!(" {expected}\n{text}")
}

/// The indentation of the first content line, or of the closing indent.
fn marker_indent(text: &str) -> String {
  for line in text.split('\n').skip(1) {
    let line = line.trim_end_matches('\r');
    if line.trim().is_empty() {
      continue;
    }
    return line
      .chars()
      .take_while(|character| *character == ' ' || *character == '\t')
      .collect();
  }
  let suffix = text.rsplit_once('\n').map_or("", |(_, suffix)| suffix);
  if suffix
    .chars()
    .all(|character| character == ' ' || character == '\t')
  {
    return suffix.to_owned();
  }
  "  ".to_owned()
}

// ----------------------------------------------------------------- secrets

/// One secret string leaf found by schema-aware traversal.
struct SecretLeaf {
  key: String,
  value: KdlValue,
  range: (usize, usize),
}

fn collect_secret_leaves(
  document: &KdlDocument,
  contexts: &[Vec<String>],
  registry: &PluginRegistry,
) -> Vec<SecretLeaf> {
  let mut leaves = Vec::new();
  for context in contexts {
    collect_secret_nodes(
      document.nodes(),
      context,
      registry,
      &mut Vec::new(),
      &mut leaves,
    );
  }
  leaves
}

fn collect_secret_nodes(
  nodes: &[KdlNode],
  context: &[String],
  registry: &PluginRegistry,
  local: &mut Vec<String>,
  leaves: &mut Vec<SecretLeaf>,
) {
  let mut occurrences: BTreeMap<String, usize> = BTreeMap::new();
  for node in nodes {
    let name = node.name().value();
    local.push(name.to_owned());
    let mut full = context.to_vec();
    full.extend(local.iter().cloned());
    match registry.classify(&full) {
      NodeClass::Namespace => {
        if let Some(children) = node.children() {
          collect_secret_nodes(children.nodes(), context, registry, local, leaves);
        }
      }
      NodeClass::Instance { plugin_id, .. } => {
        let mut identity = local.join(".");
        for entry in node.entries().iter().filter(|entry| entry.name().is_none()) {
          identity.push(KEY_SEPARATOR);
          identity.push_str(&value_key(entry.value()));
        }
        let occurrence = occurrences.entry(identity.clone()).or_insert(0);
        let index = *occurrence;
        *occurrence += 1;
        let identity = format!("{identity}{KEY_SEPARATOR}{index}");
        if let Some(schema) = registry.schema(&plugin_id) {
          let mut path = Vec::new();
          collect_from_schema(&schema.fields, node, &identity, &mut path, leaves);
        }
      }
      NodeClass::Opaque => {}
    }
    local.pop();
  }
}

fn value_key(value: &KdlValue) -> String {
  match value {
    KdlValue::String(text) => format!("s{text}"),
    KdlValue::Integer(number) => format!("i{number}"),
    KdlValue::Float(number) => format!("f{}", number.to_bits()),
    KdlValue::Bool(flag) => format!("b{flag}"),
    KdlValue::Null => "n".to_owned(),
  }
}

fn collect_from_schema(
  fields: &[FieldSchema],
  node: &KdlNode,
  identity: &str,
  path: &mut Vec<String>,
  leaves: &mut Vec<SecretLeaf>,
) {
  for field in fields {
    path.push(field.name.clone());
    let key = format!("{identity}{KEY_SEPARATOR}{}", path.join("."));
    if field.secret {
      collect_secret_field(node, &field.name, &key, leaves);
    } else {
      for (index, child) in field_children(node, &field.name).into_iter().enumerate() {
        collect_from_schema_value(
          &field.schema,
          child,
          &format!("{key}{KEY_SEPARATOR}{index}"),
          path,
          leaves,
        );
      }
    }
    path.pop();
  }
}

/// Collect a secret field written either as a property or as a child node.
fn collect_secret_field(node: &KdlNode, name: &str, key: &str, leaves: &mut Vec<SecretLeaf>) {
  for entry in field_entries(node, name) {
    if entry.value().is_string() {
      leaves.push(SecretLeaf {
        key: key.to_owned(),
        value: entry.value().clone(),
        range: entry_value_range(entry),
      });
    }
  }
  for child in field_children(node, name) {
    for entry in child
      .entries()
      .iter()
      .filter(|entry| entry.name().is_none())
    {
      if entry.value().is_string() {
        leaves.push(SecretLeaf {
          key: key.to_owned(),
          value: entry.value().clone(),
          range: entry_value_range(entry),
        });
      }
    }
  }
}

fn collect_from_schema_value(
  schema: &ValueSchema,
  node: &KdlNode,
  key: &str,
  path: &mut Vec<String>,
  leaves: &mut Vec<SecretLeaf>,
) {
  match schema {
    ValueSchema::Mapping { fields, .. } => {
      for field in fields {
        path.push(field.name.clone());
        let key = format!("{key}{KEY_SEPARATOR}{}", path.join("."));
        if field.secret {
          collect_secret_field(node, &field.name, &key, leaves);
        } else {
          for (index, child) in field_children(node, &field.name).into_iter().enumerate() {
            collect_from_schema_value(
              &field.schema,
              child,
              &format!("{key}{KEY_SEPARATOR}{index}"),
              path,
              leaves,
            );
          }
        }
        path.pop();
      }
    }
    ValueSchema::Sequence { items, .. } => {
      let mut index = 0usize;
      let empty: &[KdlNode] = &[];
      let children = node
        .children()
        .map(|children| children.nodes())
        .unwrap_or(empty);
      for child in children {
        if child.name().value() != "item" {
          continue;
        }
        collect_from_schema_value(
          items,
          child,
          &format!("{key}{KEY_SEPARATOR}{index}"),
          path,
          leaves,
        );
        index += 1;
      }
    }
    _ => {}
  }
}

fn field_entries<'a>(node: &'a KdlNode, name: &str) -> Vec<&'a KdlEntry> {
  node
    .entries()
    .iter()
    .filter(|entry| entry.name().is_some_and(|key| key.value() == name))
    .collect()
}

fn field_children<'a>(node: &'a KdlNode, name: &str) -> Vec<&'a KdlNode> {
  node
    .children()
    .map(|children| {
      children
        .nodes()
        .iter()
        .filter(|child| child.name().value() == name)
        .collect()
    })
    .unwrap_or_default()
}

fn entry_value_range(entry: &KdlEntry) -> (usize, usize) {
  let span = entry.span();
  let end = span.offset() + span.len();
  let repr = entry
    .format()
    .map(|format| format.value_repr.clone())
    .unwrap_or_else(|| entry.value().to_string());
  (end.saturating_sub(repr.len()), end)
}

fn placeholder_error(message: &str) -> ConfigError {
  ConfigError::Validation(vec![Diagnostic::error(
    codes::PLACEHOLDER,
    ConfigPath::empty(),
    message,
  )])
}

/// Apply raw-edit placeholder rules and return the text to compose.
///
/// An unmodified placeholder keeps the original secret literal; a changed,
/// removed, or newly introduced placeholder is rejected. Non-secret positions
/// are ordinary strings and are never interpreted.
fn restore_placeholders(
  original: &KdlDocument,
  original_text: &str,
  candidate: &KdlDocument,
  candidate_text: &str,
  contexts: &[Vec<String>],
  registry: &PluginRegistry,
) -> Result<String, ConfigError> {
  let originals = collect_secret_leaves(original, contexts, registry);
  let updates = collect_secret_leaves(candidate, contexts, registry);
  let mut original_by_key: BTreeMap<&str, &SecretLeaf> = BTreeMap::new();
  for leaf in &originals {
    original_by_key.insert(leaf.key.as_str(), leaf);
  }
  let mut updates_by_key: BTreeMap<&str, &SecretLeaf> = BTreeMap::new();
  for leaf in &updates {
    updates_by_key.insert(leaf.key.as_str(), leaf);
  }
  for leaf in original_by_key.values() {
    let Some(update) = updates_by_key.get(leaf.key.as_str()) else {
      return Err(placeholder_error(
        "a secret placeholder was removed without revealing the secret",
      ));
    };
    if update.value.as_string() == Some(SECRET_PLACEHOLDER) {
      continue;
    }
    let original_value = value_to_generic(&leaf.value).ok();
    let update_value = value_to_generic(&update.value).ok();
    if original_value.is_none() || update_value != original_value {
      return Err(placeholder_error(
        "a secret placeholder was changed without revealing the secret",
      ));
    }
  }
  for leaf in &updates {
    if !original_by_key.contains_key(leaf.key.as_str())
      && leaf.value.as_string() == Some(SECRET_PLACEHOLDER)
    {
      return Err(placeholder_error(
        "a secret placeholder was introduced for a field that has no secret value",
      ));
    }
  }
  let mut replacements: Vec<(usize, usize, String)> = Vec::new();
  for (key, original_leaf) in &original_by_key {
    let Some(update) = updates_by_key.get(key) else {
      continue;
    };
    if update.value.as_string() != Some(SECRET_PLACEHOLDER) {
      continue;
    }
    let Some(literal) = slice_literal(original_text, original_leaf.range) else {
      return Err(placeholder_error(
        "a secret placeholder cannot be restored in this document",
      ));
    };
    replacements.push((update.range.0, update.range.1, literal));
  }
  replacements.sort_by_key(|left| std::cmp::Reverse(left.0));
  let mut text = candidate_text.to_owned();
  for (start, end, literal) in replacements {
    if start > end
      || end > text.len()
      || !text.is_char_boundary(start)
      || !text.is_char_boundary(end)
    {
      return Err(placeholder_error(
        "a secret placeholder cannot be restored in this document",
      ));
    }
    text.replace_range(start..end, &literal);
  }
  let Ok(reparsed) = KdlDocument::parse_v2(&text) else {
    return Err(placeholder_error(
      "a secret placeholder cannot be restored in this document",
    ));
  };
  for leaf in collect_secret_leaves(&reparsed, contexts, registry) {
    if leaf.value.as_string() != Some(SECRET_PLACEHOLDER) {
      continue;
    }
    let allowed = original_by_key
      .get(leaf.key.as_str())
      .is_some_and(|original| original.value.as_string() != Some(SECRET_PLACEHOLDER));
    if !allowed {
      return Err(placeholder_error(
        "a secret placeholder was introduced for a field that has no secret value",
      ));
    }
  }
  Ok(text)
}

fn slice_literal(text: &str, range: (usize, usize)) -> Option<String> {
  let (start, end) = range;
  if start > end || end > text.len() || !text.is_char_boundary(start) || !text.is_char_boundary(end)
  {
    return None;
  }
  Some(text[start..end].to_owned())
}
