//! Format-neutral configuration composition.
//!
//! A format adapter parses files and includes into a flat list of
//! [`ParsedNode`]s with provenance and declaration order, together with a
//! [`SourceSet`] describing the files it read. [`compose`] turns that input
//! and a [`PluginRegistry`] into a [`Composition`]: declaration chains,
//! diagnostics, effective configuration with schema defaults, and the
//! source-set and semantic hashes.
//!
//! Defaults are computed on read and never materialized as nodes. A singleton
//! with no declaration has an implicit instance whose values are the schema
//! defaults; a dictionary or array with no declarations has no instances.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use crate::hash::{Hash, SOURCE_SET_DOMAIN, SemanticHasher};
use crate::plugin::{NodeKind, PluginId};
use crate::registry::{NodeClass, PluginRegistry};
use crate::schema::{AdditionalFields, FieldPlacement, FieldSchema, PluginSchema, ValueSchema};
use crate::{ConfigError, ConfigPath, Diagnostic, Mapping, Span, Value, codes};

/// One property of a parsed node, with its source location.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ParsedProperty {
  /// Property name.
  pub name: String,
  /// Property value.
  pub value: Value,
  /// File the property was written in.
  pub file: PathBuf,
  /// Source range of the property.
  pub span: Span,
}

/// One plugin or namespace node as produced by a format adapter.
///
/// `path` is the full node path including the node name, so
/// `path.last() == Some(&name)`. Adapters flatten namespace blocks into a
/// flat declaration list in composition order.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ParsedNode {
  /// Node name: the final path segment.
  pub name: String,
  /// Full node path: namespace segments followed by the node name.
  pub path: Vec<String>,
  /// Positional arguments. A dictionary node's first argument is its instance ID.
  pub args: Vec<Value>,
  /// Property entries.
  pub properties: Vec<ParsedProperty>,
  /// Child nodes.
  pub children: Vec<ParsedNode>,
  /// File the node was written in.
  pub file: PathBuf,
  /// Source range of the node.
  pub span: Span,
  /// Global declaration order assigned by the adapter: root order plus include
  /// expansion order.
  pub order: usize,
}

/// Where an included file was expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct IncludeSite {
  /// Including file.
  pub file: PathBuf,
  /// Source range of the include node in the including file.
  pub span: Span,
  /// Include path text as written.
  pub path: String,
}

/// One file that contributed to a composition, in expansion order.
///
/// A source file carries the raw file contents, which may include secret
/// values, so it is not a transport view and is neither serializable nor
/// printed by `Debug`: its `Debug` output names the path, root index, and
/// include site only.
#[derive(Clone, PartialEq, Eq)]
pub struct SourceFile {
  /// File path.
  pub path: PathBuf,
  /// File contents exactly as read.
  pub content: String,
  /// Index of the root file this expansion belongs to.
  pub root_index: usize,
  /// Include site that expanded this file, or `None` for a root file.
  pub include_site: Option<IncludeSite>,
}

impl fmt::Debug for SourceFile {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("SourceFile")
      .field("path", &self.path)
      .field("content_len", &self.content.len())
      .field("root_index", &self.root_index)
      .field("include_site", &self.include_site)
      .finish()
  }
}

/// The ordered root files and their actual include expansion.
///
/// The source set carries raw file contents through its files, so it is not a
/// transport view and has no serde implementation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSet {
  /// Ordered root files.
  pub roots: Vec<PathBuf>,
  /// Files in expansion order. A repeated non-cyclic include appears once per
  /// expansion.
  pub files: Vec<SourceFile>,
}

impl SourceSet {
  /// Whether the source set contains the file.
  pub fn contains_file(&self, path: &Path) -> bool {
    self.files.iter().any(|file| file.path == path)
  }

  /// The first expansion of the file, if present.
  pub fn file(&self, path: &Path) -> Option<&SourceFile> {
    self.files.iter().find(|file| file.path == path)
  }
}

/// One declaration of a plugin node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Declaration {
  /// Declared plugin ID.
  pub plugin_id: PluginId,
  /// Node kind declared by the registry, when one is known.
  pub node_kind: Option<NodeKind>,
  /// Dictionary instance ID, when the node is a dictionary instance.
  pub instance: Option<String>,
  /// Position in the effective array, when the node is an array item.
  pub array_index: Option<usize>,
  /// File containing the declaration.
  pub file: PathBuf,
  /// Source range of the declaration.
  pub span: Span,
  /// Global declaration order.
  pub order: usize,
  /// Whether this declaration is the effective one for its instance or item.
  pub effective: bool,
}

/// All declarations of one plugin ID instance, in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DeclarationChain {
  /// Plugin ID.
  pub plugin_id: PluginId,
  /// Instance ID for a dictionary instance; `None` for singletons and arrays.
  pub instance: Option<String>,
  /// Node kind declared by the registry, when one is known.
  pub node_kind: Option<NodeKind>,
  /// Declarations in composition order. For a singleton or dictionary
  /// instance only the last declaration is effective; every array item is
  /// effective.
  pub declarations: Vec<Declaration>,
}

/// One dictionary instance and its effective value.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct InstanceValue {
  /// Instance ID.
  pub instance: String,
  /// Effective value for the instance, including schema defaults.
  pub value: Value,
}

/// The effective configuration of one plugin ID.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum EffectiveConfiguration {
  /// One value for a singleton.
  Singleton(Value),
  /// Instance ID to value for a dictionary, sorted by instance ID.
  Dictionary(Vec<InstanceValue>),
  /// Ordered items for an array.
  Array(Vec<Value>),
}

#[derive(Clone, Debug)]
struct DeclData {
  instance: Option<String>,
  array_index: Option<usize>,
  file: PathBuf,
  span: Span,
  order: usize,
  input_index: usize,
  explicit: Mapping,
  effective: bool,
}

#[derive(Clone, Debug)]
struct PluginState {
  node_kind: Option<NodeKind>,
  schema: Option<PluginSchema>,
  declarations: Vec<DeclData>,
}

/// A topmost opaque node declaration.
#[derive(Clone, Debug)]
pub(crate) struct OpaqueDeclaration {
  pub(crate) path: Vec<String>,
  pub(crate) value: Value,
}

/// The result of composing parsed nodes against a plugin registry.
///
/// `Debug` never prints configuration values, file contents, or secrets.
#[derive(Clone)]
pub struct Composition {
  registry: PluginRegistry,
  source_set: SourceSet,
  source_set_hash: Hash,
  semantic_hash: Hash,
  diagnostics: Vec<Diagnostic>,
  plugin_diagnostics: BTreeMap<PluginId, Vec<Diagnostic>>,
  plugins: BTreeMap<PluginId, PluginState>,
  chains: Vec<DeclarationChain>,
  missing_plugins: Vec<PluginId>,
  opaque: Vec<OpaqueDeclaration>,
}

impl fmt::Debug for Composition {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("Composition")
      .field("roots", &self.source_set.roots)
      .field("files", &self.source_set.files.len())
      .field("source_set_hash", &self.source_set_hash)
      .field("semantic_hash", &self.semantic_hash)
      .field("diagnostics", &self.diagnostics)
      .field("declaration_chains", &self.chains)
      .field("missing_plugins", &self.missing_plugins)
      .finish()
  }
}

impl Composition {
  /// Compose parsed nodes against the registry.
  ///
  /// Equivalent to [`compose_with_diagnostics`] with no adapter diagnostics.
  pub fn compose(registry: &PluginRegistry, source_set: SourceSet, nodes: Vec<ParsedNode>) -> Self {
    compose_with_diagnostics(registry, source_set, nodes, Vec::new())
  }

  /// Attach adapter-produced diagnostics, such as an include-cycle warning.
  ///
  /// Adapter diagnostics are appended after composition diagnostics and count
  /// toward [`Composition::has_errors`] when they are errors.
  pub fn with_diagnostics(mut self, diagnostics: Vec<Diagnostic>) -> Self {
    self.diagnostics.extend(diagnostics);
    self
  }

  /// All diagnostics, in composition order.
  pub fn diagnostics(&self) -> &[Diagnostic] {
    &self.diagnostics
  }

  /// Whether any diagnostic is an error.
  pub fn has_errors(&self) -> bool {
    self
      .diagnostics
      .iter()
      .any(|diagnostic| diagnostic.severity == crate::Severity::Error)
  }

  /// The source set that produced this composition.
  pub fn source_set(&self) -> &SourceSet {
    &self.source_set
  }

  /// Hash of the ordered root files and their actual include expansion.
  pub fn source_set_hash(&self) -> Hash {
    self.source_set_hash
  }

  /// Hash of the effective configuration, plugin IDs, instance IDs, array
  /// order, and opaque node declarations. Comments, whitespace, and
  /// namespace-marker text are excluded; secrets are hashed as
  /// domain-separated digests.
  pub fn semantic_hash(&self) -> Hash {
    self.semantic_hash
  }

  /// Declaration chains sorted by plugin ID and instance.
  pub fn declaration_chains(&self) -> &[DeclarationChain] {
    &self.chains
  }

  /// Topmost opaque nodes whose paths name syntactically valid plugin IDs that
  /// are not registered.
  pub fn missing_plugins(&self) -> &[PluginId] {
    &self.missing_plugins
  }

  /// The registry used for this composition.
  pub fn registry(&self) -> &PluginRegistry {
    &self.registry
  }

  /// Effective configuration for a plugin ID.
  ///
  /// Values are masked unless `reveal` is true. A registered plugin with no
  /// declaration has its schema defaults (singleton) or no instances
  /// (dictionary or array). A plugin with error diagnostics yields
  /// `ConfigError::Validation`; an unregistered plugin yields
  /// `ConfigError::NotFound`.
  pub fn effective_configuration(
    &self,
    plugin_id: &PluginId,
    reveal: bool,
  ) -> Result<EffectiveConfiguration, ConfigError> {
    if !self.registry.contains(plugin_id) {
      return Err(ConfigError::NotFound(ConfigPath::key(plugin_id.as_str())));
    }
    if let Some(diagnostics) = self.plugin_diagnostics.get(plugin_id)
      && diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::Severity::Error)
    {
      return Err(ConfigError::Validation(diagnostics.clone()));
    }
    let state = self.plugins.get(plugin_id);
    let Some(raw) = raw_effective_for(plugin_id, state, &self.registry) else {
      return Err(ConfigError::NotFound(ConfigPath::key(plugin_id.as_str())));
    };
    if reveal {
      return Ok(raw);
    }
    let schema = state
      .and_then(|state| state.schema.as_ref())
      .or_else(|| self.registry.schema(plugin_id));
    Ok(mask_effective(schema, raw))
  }

  /// One effective value: the singleton value, one dictionary instance, or one
  /// array item.
  pub fn effective_value(
    &self,
    plugin_id: &PluginId,
    instance: Option<&str>,
    array_index: Option<usize>,
    reveal: bool,
  ) -> Result<Value, ConfigError> {
    match self.effective_configuration(plugin_id, reveal)? {
      EffectiveConfiguration::Singleton(value) => {
        if instance.is_none() && array_index.is_none() {
          Ok(value)
        } else {
          Err(ConfigError::NotFound(ConfigPath::empty()))
        }
      }
      EffectiveConfiguration::Dictionary(instances) => {
        let Some(instance) = instance else {
          return Err(ConfigError::NotFound(ConfigPath::empty()));
        };
        if array_index.is_some() {
          return Err(ConfigError::NotFound(ConfigPath::empty()));
        }
        instances
          .into_iter()
          .find(|item| item.instance == instance)
          .map(|item| item.value)
          .ok_or_else(|| ConfigError::NotFound(ConfigPath::key(instance)))
      }
      EffectiveConfiguration::Array(items) => {
        let Some(index) = array_index else {
          return Err(ConfigError::NotFound(ConfigPath::empty()));
        };
        if instance.is_some() {
          return Err(ConfigError::NotFound(ConfigPath::empty()));
        }
        items
          .get(index)
          .cloned()
          .ok_or_else(|| ConfigError::NotFound(ConfigPath::index(index)))
      }
    }
  }

  /// Semantic differences from `self` to `other`.
  ///
  /// Only plugin IDs, instances, paths, and change kinds are reported; values
  /// and secrets are never included.
  pub fn semantic_diff(&self, other: &Composition) -> crate::SemanticDiff {
    crate::diff::semantic_diff(self, other)
  }

  /// Resolve a structured edit target against this composition.
  pub fn resolve_structured_edit(
    &self,
    edit: &crate::StructuredEdit,
  ) -> Result<crate::ResolvedEditTarget, ConfigError> {
    edit.resolve(self)
  }

  pub(crate) fn raw_effective(&self, plugin_id: &PluginId) -> Option<EffectiveConfiguration> {
    raw_effective_for(plugin_id, self.plugins.get(plugin_id), &self.registry)
  }

  pub(crate) fn plugin_ids(&self) -> Vec<PluginId> {
    self.registry.ids().cloned().collect()
  }

  pub(crate) fn opaque_declarations(&self) -> &[OpaqueDeclaration] {
    &self.opaque
  }
}

/// Compose parsed nodes against the registry.
pub fn compose(
  registry: &PluginRegistry,
  source_set: SourceSet,
  nodes: Vec<ParsedNode>,
) -> Composition {
  compose_with_diagnostics(registry, source_set, nodes, Vec::new())
}

/// Compose parsed nodes against the registry with adapter-produced
/// diagnostics, such as include-cycle warnings or parse errors.
pub fn compose_with_diagnostics(
  registry: &PluginRegistry,
  source_set: SourceSet,
  nodes: Vec<ParsedNode>,
  adapter_diagnostics: Vec<Diagnostic>,
) -> Composition {
  let source_set_hash = hash_source_set(&source_set);
  let mut diagnostics: Vec<Diagnostic> = Vec::new();
  let mut plugin_diagnostics: BTreeMap<PluginId, Vec<Diagnostic>> = BTreeMap::new();
  let mut plugins: BTreeMap<PluginId, PluginState> = BTreeMap::new();
  let mut missing: BTreeSet<PluginId> = BTreeSet::new();
  let mut opaque: Vec<OpaqueDeclaration> = Vec::new();

  let mut ordered: Vec<(usize, ParsedNode)> = nodes.into_iter().enumerate().collect();
  ordered.sort_by_key(|(input_index, node)| (node.order, *input_index));

  for (input_index, node) in ordered {
    if node.path.is_empty() || node.path.last() != Some(&node.name) {
      diagnostics.push(diagnostic(
        codes::NODE_KIND,
        "node name must be the final segment of its path",
        ConfigPath::keys(node.path.iter().map(String::as_str)),
        &node.file,
        node.span,
        None,
      ));
      continue;
    }
    match registry.classify(&node.path) {
      NodeClass::Namespace => {
        diagnostics.push(diagnostic(
          codes::NAMESPACE,
          "namespace nodes cannot be declared directly",
          ConfigPath::keys(node.path.iter().map(String::as_str)),
          &node.file,
          node.span,
          None,
        ));
        continue;
      }
      NodeClass::Opaque => {
        if let Some(plugin_id) = registry.missing_plugin_path(&node.path) {
          missing.insert(plugin_id);
        }
        opaque.push(OpaqueDeclaration {
          path: node.path.clone(),
          value: opaque_value(&node),
        });
        continue;
      }
      NodeClass::Instance {
        plugin_id,
        node_kind,
      } => {
        let mut arg_diagnostics = Vec::new();
        let Some(resolved) = resolve_node_args(&node, node_kind, &plugin_id, &mut arg_diagnostics)
        else {
          record_plugin_diagnostics(
            &mut diagnostics,
            &mut plugin_diagnostics,
            &plugin_id,
            arg_diagnostics,
          );
          continue;
        };
        let schema = registry.schema(&plugin_id).cloned();
        let mut encoding_diagnostics = Vec::new();
        let explicit = match &schema {
          Some(schema) => encode_mapping_fields(
            &schema.fields,
            &schema.additional,
            &node.properties,
            &node.children,
            &ConfigPath::empty(),
            &plugin_id,
            &mut encoding_diagnostics,
          ),
          None => encode_unvalidated(&node),
        };
        record_plugin_diagnostics(
          &mut diagnostics,
          &mut plugin_diagnostics,
          &plugin_id,
          encoding_diagnostics,
        );
        let instance = match resolved {
          ResolvedKind::Singleton | ResolvedKind::Array => None,
          ResolvedKind::Dictionary(instance) => Some(instance),
        };
        let state = plugins.entry(plugin_id).or_insert_with(|| PluginState {
          node_kind,
          schema,
          declarations: Vec::new(),
        });
        state.declarations.push(DeclData {
          instance,
          array_index: None,
          file: node.file,
          span: node.span,
          order: node.order,
          input_index,
          explicit,
          effective: false,
        });
      }
    }
  }

  let mut chains: Vec<DeclarationChain> = Vec::new();
  for (plugin_id, state) in &mut plugins {
    let kind = state.node_kind.unwrap_or(NodeKind::Singleton);
    match kind {
      NodeKind::Array => {
        let mut indices: Vec<usize> = (0..state.declarations.len()).collect();
        indices.sort_by_key(|index| {
          let declaration = &state.declarations[*index];
          (declaration.order, declaration.input_index)
        });
        for (array_index, index) in indices.into_iter().enumerate() {
          let declaration = &mut state.declarations[index];
          declaration.array_index = Some(array_index);
          declaration.effective = true;
        }
        let mut declarations: Vec<Declaration> = state
          .declarations
          .iter()
          .map(|declaration| declaration_from(plugin_id, state.node_kind, declaration))
          .collect();
        declarations.sort_by_key(|declaration| declaration.array_index.unwrap_or(usize::MAX));
        chains.push(DeclarationChain {
          plugin_id: plugin_id.clone(),
          instance: None,
          node_kind: state.node_kind,
          declarations,
        });
      }
      NodeKind::Singleton => {
        let mut indices: Vec<usize> = (0..state.declarations.len()).collect();
        indices.sort_by_key(|index| {
          let declaration = &state.declarations[*index];
          (declaration.order, declaration.input_index)
        });
        if let Some(last) = indices.last() {
          state.declarations[*last].effective = true;
        }
        let declarations = indices
          .into_iter()
          .map(|index| declaration_from(plugin_id, state.node_kind, &state.declarations[index]))
          .collect();
        chains.push(DeclarationChain {
          plugin_id: plugin_id.clone(),
          instance: None,
          node_kind: state.node_kind,
          declarations,
        });
      }
      NodeKind::Dictionary => {
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, declaration) in state.declarations.iter().enumerate() {
          if let Some(instance) = &declaration.instance {
            groups.entry(instance.clone()).or_default().push(index);
          }
        }
        for (instance, mut indices) in groups {
          indices.sort_by_key(|index| {
            let declaration = &state.declarations[*index];
            (declaration.order, declaration.input_index)
          });
          if let Some(last) = indices.last() {
            state.declarations[*last].effective = true;
          }
          let declarations = indices
            .into_iter()
            .map(|index| declaration_from(plugin_id, state.node_kind, &state.declarations[index]))
            .collect();
          chains.push(DeclarationChain {
            plugin_id: plugin_id.clone(),
            instance: Some(instance),
            node_kind: state.node_kind,
            declarations,
          });
        }
      }
    }
  }

  // Schema validation runs against effective values, so it sees defaults.
  let mut validation_diagnostics: Vec<(PluginId, Diagnostic)> = Vec::new();
  for (plugin_id, state) in &plugins {
    let Some(schema) = &state.schema else {
      continue;
    };
    for (declaration, value) in effective_targets(state, schema) {
      for mut item in schema.validate(&value) {
        item.plugin_id = Some(plugin_id.clone());
        if let Some(declaration) = declaration {
          item.file = Some(declaration.file.clone());
          item.span = Some(declaration.span);
        }
        validation_diagnostics.push((plugin_id.clone(), item));
      }
    }
  }
  for (plugin_id, item) in validation_diagnostics {
    plugin_diagnostics
      .entry(plugin_id)
      .or_default()
      .push(item.clone());
    diagnostics.push(item);
  }

  let semantic_hash = compute_semantic_hash(registry, &plugins, &opaque);
  let mut composition = Composition {
    registry: registry.clone(),
    source_set,
    source_set_hash,
    semantic_hash,
    diagnostics,
    plugin_diagnostics,
    plugins,
    chains,
    missing_plugins: missing.into_iter().collect(),
    opaque,
  };
  if !adapter_diagnostics.is_empty() {
    composition = composition.with_diagnostics(adapter_diagnostics);
  }
  composition
}

fn declaration_from(
  plugin_id: &PluginId,
  node_kind: Option<NodeKind>,
  declaration: &DeclData,
) -> Declaration {
  Declaration {
    plugin_id: plugin_id.clone(),
    node_kind,
    instance: declaration.instance.clone(),
    array_index: declaration.array_index,
    file: declaration.file.clone(),
    span: declaration.span,
    order: declaration.order,
    effective: declaration.effective,
  }
}

fn effective_targets<'a>(
  state: &'a PluginState,
  schema: &PluginSchema,
) -> Vec<(Option<&'a DeclData>, Value)> {
  let kind = state.node_kind.unwrap_or(NodeKind::Singleton);
  let apply =
    |declaration: &DeclData| schema.apply_defaults(&Value::Mapping(declaration.explicit.clone()));
  match kind {
    NodeKind::Singleton => {
      let last = state.declarations.iter().rfind(|item| item.effective);
      let value = match last {
        Some(declaration) => apply(declaration),
        None => apply_schema_defaults(schema, &schema.default_value()),
      };
      vec![(last, value)]
    }
    NodeKind::Dictionary => {
      let mut by_instance: BTreeMap<&str, &DeclData> = BTreeMap::new();
      for declaration in &state.declarations {
        if declaration.effective
          && let Some(instance) = declaration.instance.as_deref()
        {
          by_instance.insert(instance, declaration);
        }
      }
      by_instance
        .into_values()
        .map(|declaration| (Some(declaration), apply(declaration)))
        .collect()
    }
    NodeKind::Array => {
      let mut items: Vec<&DeclData> = state
        .declarations
        .iter()
        .filter(|item| item.effective)
        .collect();
      items.sort_by_key(|declaration| declaration.array_index.unwrap_or(usize::MAX));
      items
        .into_iter()
        .map(|declaration| (Some(declaration), apply(declaration)))
        .collect()
    }
  }
}

enum ResolvedKind {
  Singleton,
  Dictionary(String),
  Array,
}

fn resolve_node_args(
  node: &ParsedNode,
  node_kind: Option<NodeKind>,
  plugin_id: &PluginId,
  diagnostics: &mut Vec<Diagnostic>,
) -> Option<ResolvedKind> {
  let kind = node_kind.unwrap_or(NodeKind::Singleton);
  let node_path = ConfigPath::keys(node.path.iter().map(String::as_str));
  match kind {
    NodeKind::Dictionary => {
      if node.args.len() > 1 {
        diagnostics.push(diagnostic(
          codes::NODE_KIND,
          "dictionary node takes exactly one instance ID argument",
          node_path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      let Some(argument) = node.args.first() else {
        diagnostics.push(diagnostic(
          codes::INSTANCE,
          "dictionary node requires an instance ID argument",
          node_path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      };
      match argument {
        Value::String(instance) if !instance.is_empty() => {
          Some(ResolvedKind::Dictionary(instance.clone()))
        }
        Value::String(_) => {
          diagnostics.push(diagnostic(
            codes::INSTANCE,
            "dictionary node instance ID must not be empty",
            node_path.clone(),
            &node.file,
            node.span,
            Some(plugin_id),
          ));
          None
        }
        _ => {
          diagnostics.push(diagnostic(
            codes::INSTANCE,
            "dictionary node instance ID must be a string",
            node_path.clone(),
            &node.file,
            node.span,
            Some(plugin_id),
          ));
          None
        }
      }
    }
    NodeKind::Singleton => {
      if !node.args.is_empty() {
        diagnostics.push(diagnostic(
          codes::NODE_KIND,
          "singleton node takes no positional arguments",
          node_path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      Some(ResolvedKind::Singleton)
    }
    NodeKind::Array => {
      if !node.args.is_empty() {
        diagnostics.push(diagnostic(
          codes::NODE_KIND,
          "array node takes no positional arguments",
          node_path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      Some(ResolvedKind::Array)
    }
  }
}

fn record_plugin_diagnostics(
  diagnostics: &mut Vec<Diagnostic>,
  plugin_diagnostics: &mut BTreeMap<PluginId, Vec<Diagnostic>>,
  plugin_id: &PluginId,
  items: Vec<Diagnostic>,
) {
  if items.is_empty() {
    return;
  }
  plugin_diagnostics
    .entry(plugin_id.clone())
    .or_default()
    .extend(items.iter().cloned());
  diagnostics.extend(items);
}

fn diagnostic(
  code: &str,
  message: impl Into<String>,
  path: ConfigPath,
  file: &Path,
  span: Span,
  plugin_id: Option<&PluginId>,
) -> Diagnostic {
  let mut diagnostic = Diagnostic::error(code, path, message)
    .with_file(file.to_path_buf())
    .with_span(span);
  if let Some(plugin_id) = plugin_id {
    diagnostic = diagnostic.with_plugin_id(plugin_id.clone());
  }
  diagnostic
}

fn encode_unvalidated(node: &ParsedNode) -> Mapping {
  let mut mapping = Mapping::new();
  for property in &node.properties {
    mapping.insert(property.name.clone(), property.value.clone());
  }
  for child in &node.children {
    mapping.insert(child.name.clone(), encode_generic_node(child));
  }
  mapping
}

/// Encode the properties and child nodes of a mapping-shaped node.
fn encode_mapping_fields(
  fields: &[FieldSchema],
  additional: &AdditionalFields,
  properties: &[ParsedProperty],
  children: &[ParsedNode],
  path: &ConfigPath,
  plugin_id: &PluginId,
  diagnostics: &mut Vec<Diagnostic>,
) -> Mapping {
  let mut mapping = Mapping::new();
  let mut property_names: Vec<String> = Vec::with_capacity(properties.len());
  for property in properties {
    let field_path = path.clone().then_key(&property.name);
    if property_names.iter().any(|name| name == &property.name) {
      diagnostics.push(diagnostic(
        codes::FIELD,
        format!("field `{}` is written more than once", property.name),
        field_path.clone(),
        &property.file,
        property.span,
        Some(plugin_id),
      ));
    }
    property_names.push(property.name.clone());
    match fields.iter().find(|field| field.name == property.name) {
      Some(field) => {
        if field.placement == FieldPlacement::Child {
          diagnostics.push(diagnostic(
            codes::FIELD,
            format!("field `{}` must be written as a child node", property.name),
            field_path,
            &property.file,
            property.span,
            Some(plugin_id),
          ));
          continue;
        }
        mapping.insert(property.name.clone(), property.value.clone());
      }
      None => match additional {
        AdditionalFields::Allow | AdditionalFields::Deny | AdditionalFields::Schema(_) => {
          // Unknown values are included so the schema's unknown-field policy
          // reports or accepts them during validation.
          mapping.insert(property.name.clone(), property.value.clone());
        }
      },
    }
  }

  let mut child_names: Vec<String> = Vec::with_capacity(children.len());
  for child in children {
    let field_path = path.clone().then_key(&child.name);
    if property_names.iter().any(|name| name == &child.name) {
      diagnostics.push(diagnostic(
        codes::BOTH_FORMS,
        format!(
          "field `{}` is written as both a property and a child node",
          child.name
        ),
        field_path,
        &child.file,
        child.span,
        Some(plugin_id),
      ));
      continue;
    }
    if child_names.iter().any(|name| name == &child.name) {
      diagnostics.push(diagnostic(
        codes::FIELD,
        format!("field `{}` is written more than once", child.name),
        field_path.clone(),
        &child.file,
        child.span,
        Some(plugin_id),
      ));
    }
    child_names.push(child.name.clone());
    match fields.iter().find(|field| field.name == child.name) {
      Some(field) => {
        if field.placement == FieldPlacement::Property {
          diagnostics.push(diagnostic(
            codes::FIELD,
            format!("field `{}` must be written as a property", child.name),
            field_path,
            &child.file,
            child.span,
            Some(plugin_id),
          ));
          continue;
        }
        if let Some(value) =
          encode_child_for_schema(&field.schema, child, &field_path, plugin_id, diagnostics)
        {
          mapping.insert(child.name.clone(), value);
        }
      }
      None => {
        mapping.insert(child.name.clone(), encode_generic_node(child));
      }
    }
  }
  mapping
}

fn encode_child_for_schema(
  schema: &ValueSchema,
  node: &ParsedNode,
  path: &ConfigPath,
  plugin_id: &PluginId,
  diagnostics: &mut Vec<Diagnostic>,
) -> Option<Value> {
  match schema {
    ValueSchema::Mapping { fields, additional } => {
      if !node.args.is_empty() {
        diagnostics.push(diagnostic(
          codes::FIELD,
          format!(
            "mapping field `{}` takes no positional arguments",
            node.name
          ),
          path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      Some(Value::Mapping(encode_mapping_fields(
        fields,
        additional,
        &node.properties,
        &node.children,
        path,
        plugin_id,
        diagnostics,
      )))
    }
    ValueSchema::Sequence { items, .. } => {
      if !node.args.is_empty() || !node.properties.is_empty() {
        diagnostics.push(diagnostic(
          codes::FIELD,
          format!(
            "sequence field `{}` contains only `item` child nodes",
            node.name
          ),
          path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      let mut values = Vec::with_capacity(node.children.len());
      for child in &node.children {
        if child.name != "item" {
          diagnostics.push(diagnostic(
            codes::FIELD,
            format!(
              "sequence field `{}` expects `item` child nodes, found `{}`",
              node.name, child.name
            ),
            path.clone().then_key(&child.name),
            &child.file,
            child.span,
            Some(plugin_id),
          ));
          continue;
        }
        if let Some(value) = encode_child_for_schema(items, child, path, plugin_id, diagnostics) {
          values.push(value);
        }
      }
      Some(Value::Sequence(values))
    }
    ValueSchema::Any | ValueSchema::Opaque => Some(encode_generic_node(node)),
    _ => {
      if node.args.len() != 1 || !node.properties.is_empty() || !node.children.is_empty() {
        diagnostics.push(diagnostic(
          codes::FIELD,
          format!(
            "scalar field `{}` child node needs exactly one positional argument and no properties or children",
            node.name
          ),
          path.clone(),
          &node.file,
          node.span,
          Some(plugin_id),
        ));
        return None;
      }
      Some(node.args[0].clone())
    }
  }
}

fn encode_generic_node(node: &ParsedNode) -> Value {
  if node.properties.is_empty() && node.children.is_empty() {
    return match node.args.as_slice() {
      [] => Value::Null,
      [single] => single.clone(),
      many => Value::Sequence(many.to_vec()),
    };
  }
  let mut mapping = Mapping::new();
  for property in &node.properties {
    mapping.insert(property.name.clone(), property.value.clone());
  }
  for child in &node.children {
    mapping.insert(child.name.clone(), encode_generic_node(child));
  }
  Value::Mapping(mapping)
}

fn opaque_value(node: &ParsedNode) -> Value {
  let mut mapping = Mapping::new();
  mapping.insert("args", Value::Sequence(node.args.clone()));
  let mut properties = Mapping::new();
  for property in &node.properties {
    properties.insert(property.name.clone(), property.value.clone());
  }
  mapping.insert("properties", Value::Mapping(properties));
  let mut children = Mapping::new();
  for child in &node.children {
    children.insert(child.name.clone(), opaque_value(child));
  }
  mapping.insert("children", Value::Mapping(children));
  Value::Mapping(mapping)
}

fn raw_effective_for(
  plugin_id: &PluginId,
  state: Option<&PluginState>,
  registry: &PluginRegistry,
) -> Option<EffectiveConfiguration> {
  if state.is_none() && !registry.contains(plugin_id) {
    return None;
  }
  let kind = state
    .map(|state| state.node_kind)
    .unwrap_or_else(|| registry.node_kind(plugin_id))
    .unwrap_or(NodeKind::Singleton);
  let schema = state
    .and_then(|state| state.schema.as_ref())
    .or_else(|| registry.schema(plugin_id));
  let declarations: &[DeclData] = state
    .map(|state| state.declarations.as_slice())
    .unwrap_or(&[]);
  let apply = |explicit: &Mapping| -> Value {
    let value = Value::Mapping(explicit.clone());
    match schema {
      Some(schema) => apply_schema_defaults(schema, &value),
      None => value,
    }
  };
  match kind {
    NodeKind::Singleton => {
      let last = declarations.iter().rfind(|item| item.effective);
      let value = match last {
        Some(declaration) => apply(&declaration.explicit),
        None => match schema {
          Some(schema) => apply_schema_defaults(schema, &schema.default_value()),
          None => Value::Mapping(Mapping::new()),
        },
      };
      Some(EffectiveConfiguration::Singleton(value))
    }
    NodeKind::Dictionary => {
      let mut by_instance: BTreeMap<&str, &DeclData> = BTreeMap::new();
      for declaration in declarations {
        if declaration.effective
          && let Some(instance) = declaration.instance.as_deref()
        {
          by_instance.insert(instance, declaration);
        }
      }
      Some(EffectiveConfiguration::Dictionary(
        by_instance
          .into_iter()
          .map(|(instance, declaration)| InstanceValue {
            instance: instance.to_owned(),
            value: apply(&declaration.explicit),
          })
          .collect(),
      ))
    }
    NodeKind::Array => {
      let mut items: Vec<&DeclData> = declarations.iter().filter(|item| item.effective).collect();
      items.sort_by_key(|declaration| declaration.array_index.unwrap_or(usize::MAX));
      Some(EffectiveConfiguration::Array(
        items
          .into_iter()
          .map(|declaration| apply(&declaration.explicit))
          .collect(),
      ))
    }
  }
}

/// Apply schema defaults to a mapping, including nested mapping defaults in
/// sequence items.
fn apply_schema_defaults(schema: &PluginSchema, value: &Value) -> Value {
  let applied = schema.apply_defaults(value);
  let Value::Mapping(mapping) = applied else {
    return applied;
  };
  let mut mapping = mapping;
  for field in &schema.fields {
    if let Some(field_value) = mapping.get_mut(&field.name) {
      *field_value = apply_value_defaults(&field.schema, field_value.clone());
    }
  }
  Value::Mapping(mapping)
}

fn apply_value_defaults(schema: &ValueSchema, value: Value) -> Value {
  match (schema, value) {
    (ValueSchema::Mapping { fields, additional }, Value::Mapping(mapping)) => {
      apply_schema_defaults(
        &PluginSchema {
          fields: fields.clone(),
          additional: additional.clone(),
        },
        &Value::Mapping(mapping),
      )
    }
    (ValueSchema::Sequence { items, .. }, Value::Sequence(values)) => Value::Sequence(
      values
        .into_iter()
        .map(|item| apply_value_defaults(items, item))
        .collect(),
    ),
    (_, value) => value,
  }
}

fn mask_effective(
  schema: Option<&PluginSchema>,
  configuration: EffectiveConfiguration,
) -> EffectiveConfiguration {
  let mask = |value: Value| match schema {
    Some(schema) => schema.mask(&value),
    None => value,
  };
  match configuration {
    EffectiveConfiguration::Singleton(value) => EffectiveConfiguration::Singleton(mask(value)),
    EffectiveConfiguration::Dictionary(instances) => EffectiveConfiguration::Dictionary(
      instances
        .into_iter()
        .map(|item| InstanceValue {
          instance: item.instance,
          value: mask(item.value),
        })
        .collect(),
    ),
    EffectiveConfiguration::Array(items) => {
      EffectiveConfiguration::Array(items.into_iter().map(mask).collect())
    }
  }
}

fn hash_source_set(source_set: &SourceSet) -> Hash {
  let mut hasher = blake3::Hasher::new_derive_key(SOURCE_SET_DOMAIN);
  update_bytes(&mut hasher, b"roots");
  update_u64(&mut hasher, source_set.roots.len() as u64);
  for root in &source_set.roots {
    update_path(&mut hasher, root);
  }
  update_bytes(&mut hasher, b"files");
  update_u64(&mut hasher, source_set.files.len() as u64);
  for file in &source_set.files {
    update_path(&mut hasher, &file.path);
    update_bytes(&mut hasher, file.content.as_bytes());
    update_u64(&mut hasher, file.root_index as u64);
    match &file.include_site {
      None => {
        hasher.update(&[0]);
      }
      Some(site) => {
        hasher.update(&[1]);
        update_path(&mut hasher, &site.file);
        update_u64(&mut hasher, site.span.start as u64);
        update_u64(&mut hasher, site.span.end as u64);
        update_bytes(&mut hasher, site.path.as_bytes());
      }
    }
  }
  Hash::from_bytes(*hasher.finalize().as_bytes())
}

fn update_u64(hasher: &mut blake3::Hasher, value: u64) {
  hasher.update(&value.to_le_bytes());
}

fn update_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
  update_u64(hasher, bytes.len() as u64);
  hasher.update(bytes);
}

fn update_path(hasher: &mut blake3::Hasher, path: &Path) {
  update_bytes(hasher, path.as_os_str().as_encoded_bytes());
}

fn compute_semantic_hash(
  registry: &PluginRegistry,
  plugins: &BTreeMap<PluginId, PluginState>,
  opaque: &[OpaqueDeclaration],
) -> Hash {
  let mut hasher = SemanticHasher::new();
  hasher.string("composition");
  for plugin_id in registry.ids() {
    let state = plugins.get(plugin_id);
    let kind = state
      .map(|state| state.node_kind)
      .unwrap_or_else(|| registry.node_kind(plugin_id))
      .unwrap_or(NodeKind::Singleton);
    let schema = state
      .and_then(|state| state.schema.as_ref())
      .or_else(|| registry.schema(plugin_id));
    hasher.string("plugin");
    hasher.string(plugin_id.as_str());
    hasher.string(node_kind_tag(kind));
    let Some(configuration) = raw_effective_for(plugin_id, state, registry) else {
      continue;
    };
    match configuration {
      EffectiveConfiguration::Singleton(value) => {
        hash_effective_value(&mut hasher, schema, &value);
      }
      EffectiveConfiguration::Dictionary(instances) => {
        for item in instances {
          hasher.string("instance");
          hasher.string(&item.instance);
          hash_effective_value(&mut hasher, schema, &item.value);
        }
      }
      EffectiveConfiguration::Array(items) => {
        for item in items {
          hasher.string("item");
          hash_effective_value(&mut hasher, schema, &item);
        }
      }
    }
  }
  for declaration in opaque {
    hasher.string("opaque");
    for segment in &declaration.path {
      hasher.string(segment);
    }
    hasher.value(&declaration.value);
  }
  hasher.finish()
}

fn node_kind_tag(kind: NodeKind) -> &'static str {
  match kind {
    NodeKind::Singleton => "singleton",
    NodeKind::Dictionary => "dictionary",
    NodeKind::Array => "array",
  }
}

fn hash_effective_value(hasher: &mut SemanticHasher, schema: Option<&PluginSchema>, value: &Value) {
  match (schema, value) {
    (Some(schema), Value::Mapping(mapping)) => {
      hash_mapping_fields(hasher, &schema.fields, mapping);
    }
    _ => {
      hasher.value(value);
    }
  }
}

fn hash_mapping_fields(hasher: &mut SemanticHasher, fields: &[FieldSchema], mapping: &Mapping) {
  let mut entries: Vec<(&str, &Value)> = mapping.iter().collect();
  entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
  hasher.string("mapping");
  hasher.integer(entries.len() as u64);
  for (key, value) in entries {
    hasher.string(key);
    match fields.iter().find(|field| field.name == key) {
      Some(field) if field.secret => hash_secret_value(hasher, value),
      Some(field) => hash_against_value_schema(hasher, &field.schema, value),
      None => {
        hasher.value(value);
      }
    }
  }
}

fn hash_against_value_schema(hasher: &mut SemanticHasher, schema: &ValueSchema, value: &Value) {
  match (schema, value) {
    (ValueSchema::Mapping { fields, .. }, Value::Mapping(mapping)) => {
      hash_mapping_fields(hasher, fields, mapping);
    }
    (ValueSchema::Sequence { items, .. }, Value::Sequence(values)) => {
      hasher.string("sequence");
      hasher.integer(values.len() as u64);
      for item in values {
        hash_against_value_schema(hasher, items, item);
      }
    }
    _ => {
      hasher.value(value);
    }
  }
}

fn hash_secret_value(hasher: &mut SemanticHasher, value: &Value) {
  match value {
    Value::String(text) => {
      hasher.string("secret");
      hasher.secret(text);
    }
    Value::Sequence(items) => {
      hasher.string("secret-sequence");
      hasher.integer(items.len() as u64);
      for item in items {
        hash_secret_value(hasher, item);
      }
    }
    Value::Mapping(mapping) => {
      hasher.string("secret-mapping");
      let mut entries: Vec<(&str, &Value)> = mapping.iter().collect();
      entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
      hasher.integer(entries.len() as u64);
      for (key, value) in entries {
        hasher.string(key);
        hash_secret_value(hasher, value);
      }
    }
    other => {
      hasher.string("secret-scalar");
      hasher.value(other);
    }
  }
}
