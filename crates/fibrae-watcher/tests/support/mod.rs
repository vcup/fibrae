//! Shared support for watcher and session tests: a minimal line-based
//! configuration format over the real composition pipeline.

#![allow(dead_code)]
#![expect(clippy::expect_used, reason = "test support asserts on fixture data")]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fibrae_config::{
  AdditionalFields, Composition, ConfigError, ConfigPath, ConfigurationCandidate,
  ConfigurationFormat, Diagnostic, EffectiveConfiguration, FieldSchema, Hash, IncludeSite,
  NodeKind, ParsedNode, ParsedProperty, PluginId, PluginRegistration, PluginRegistry, PluginSchema,
  RawEdit, SemanticDiff, SourceFile, SourceSet, Span, StructuredEdit, Value, ValueSchema, codes,
  compose_with_diagnostics,
};
use fibrae_watcher::ApplyError;

/// The plugin ID every stub file configures.
pub const PLUGIN: &str = "demo";

/// The stub plugin ID as a parsed value.
pub fn id() -> PluginId {
  PluginId::parse(PLUGIN).expect("valid plugin ID")
}

/// A registry with one singleton plugin: `name` (string, default "default")
/// and `port` (integer, default 8080), unknown fields denied.
pub fn registry() -> PluginRegistry {
  let schema = PluginSchema::new(
    vec![
      FieldSchema::new(
        "name",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default".into())),
      FieldSchema::new(
        "port",
        ValueSchema::Integer {
          min: None,
          max: None,
        },
      )
      .with_default(Value::Integer(8080)),
    ],
    AdditionalFields::Deny,
  );
  let registration = PluginRegistration {
    id: id(),
    node_kind: Some(NodeKind::Singleton),
    schema: Some(schema),
    dependencies: Vec::new(),
    conflicts: Vec::new(),
  };
  PluginRegistry::new([registration]).expect("valid registry")
}

/// Write a test file.
pub fn write(path: &Path, contents: &str) {
  std::fs::write(path, contents).expect("write test file");
}

/// The effective `name` and `port` of the stub plugin.
pub fn effective(composition: &Composition) -> (String, i64) {
  let configuration = composition
    .effective_configuration(&id(), false)
    .expect("demo has an effective configuration");
  let EffectiveConfiguration::Singleton(Value::Mapping(mapping)) = configuration else {
    panic!("demo is a singleton");
  };
  let name = match mapping.get("name") {
    Some(Value::String(name)) => name.clone(),
    other => panic!("name is a string: {other:?}"),
  };
  let port = match mapping.get("port") {
    Some(Value::Integer(port)) => *port,
    other => panic!("port is an integer: {other:?}"),
  };
  (name, port)
}

/// One recorded apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
  /// Semantic hash of the applied composition.
  pub hash: Hash,
  /// Effective `name` at apply time.
  pub name: String,
  /// Effective `port` at apply time.
  pub port: i64,
}

/// A log of applied configurations.
pub type AppliedLog = Rc<RefCell<Vec<Applied>>>;

/// An applier that records every configuration it accepts.
pub fn recorder(log: &AppliedLog) -> impl FnMut(&Composition) -> Result<(), ApplyError> + 'static {
  let log = Rc::clone(log);
  move |composition| {
    let (name, port) = effective(composition);
    log.borrow_mut().push(Applied {
      hash: composition.semantic_hash(),
      name,
      port,
    });
    Ok(())
  }
}

/// A minimal configuration format: one `demo` node per file with properties.
#[derive(Clone, Copy, Debug, Default)]
pub struct StubFormat;

impl ConfigurationFormat for StubFormat {
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError> {
    Ok(Box::new(StubCandidate::load(roots, registry)?))
  }
}

struct StubCandidate {
  composition: Composition,
  roots: Vec<PathBuf>,
  registry: PluginRegistry,
}

impl StubCandidate {
  fn load(roots: &[PathBuf], registry: &PluginRegistry) -> Result<Self, ConfigError> {
    let mut loader = Loader::default();
    for (root_index, root) in roots.iter().enumerate() {
      let mut stack = vec![root.clone()];
      loader.load_file(root, root_index, None, &mut stack)?;
    }
    let source_set = SourceSet {
      roots: roots.to_vec(),
      files: loader.files,
    };
    let composition =
      compose_with_diagnostics(registry, source_set, loader.nodes, loader.diagnostics);
    Ok(Self {
      composition,
      roots: roots.to_vec(),
      registry: registry.clone(),
    })
  }
}

impl ConfigurationCandidate for StubCandidate {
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

  fn apply_structured(&mut self, _edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported(
      "the test format has no structured edits".into(),
    ))
  }

  fn apply_raw(&mut self, _edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported(
      "the test format has no raw edits".into(),
    ))
  }

  fn read_raw(&self, _file: &Path, _reveal: bool) -> Result<String, ConfigError> {
    Err(ConfigError::Unsupported(
      "the test format has no raw reads".into(),
    ))
  }

  fn save(&mut self) -> Result<(), ConfigError> {
    Ok(())
  }
}

#[derive(Default)]
struct Loader {
  files: Vec<SourceFile>,
  nodes: Vec<ParsedNode>,
  diagnostics: Vec<Diagnostic>,
  order: usize,
}

impl Loader {
  fn load_file(
    &mut self,
    path: &Path,
    root_index: usize,
    include_site: Option<IncludeSite>,
    stack: &mut Vec<PathBuf>,
  ) -> Result<(), ConfigError> {
    let content = std::fs::read_to_string(path)
      .map_err(|error| ConfigError::Io(format!("could not read `{}`: {error}", path.display())))?;
    self.files.push(SourceFile {
      path: path.to_path_buf(),
      content: content.clone(),
      root_index,
      include_site,
    });
    let mut properties: Vec<ParsedProperty> = Vec::new();
    let mut offset = 0usize;
    for line in content.split_inclusive('\n') {
      let start = offset;
      offset += line.len();
      let trimmed = line.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        continue;
      }
      let span = Span { start, end: offset };
      if let Some(rest) = trimmed.strip_prefix("include")
        && rest.chars().next().is_some_and(char::is_whitespace)
      {
        self.flush(path, &mut properties);
        let path_text = rest.trim();
        let Some(path_text) = path_text
          .strip_prefix('"')
          .and_then(|text| text.strip_suffix('"'))
        else {
          return Err(ConfigError::Parse(format!(
            "invalid include in `{}`: expected a quoted path",
            path.display()
          )));
        };
        let site = IncludeSite {
          file: path.to_path_buf(),
          span,
          path: path_text.to_owned(),
        };
        self.expand_include(path, path_text, root_index, &site, stack)?;
        continue;
      }
      let Some((key, value)) = trimmed.split_once('=') else {
        return Err(ConfigError::Parse(format!(
          "invalid line in `{}`: {trimmed}",
          path.display()
        )));
      };
      let key = key.trim();
      let value = value.trim();
      if key.is_empty() || value.is_empty() {
        return Err(ConfigError::Parse(format!(
          "invalid assignment in `{}`",
          path.display()
        )));
      }
      let parsed = if key == "port" {
        Value::Integer(value.parse::<i64>().map_err(|_| {
          ConfigError::Parse(format!("port must be an integer in `{}`", path.display()))
        })?)
      } else {
        Value::String(value.to_owned())
      };
      match properties.iter_mut().find(|property| property.name == key) {
        Some(property) => {
          property.value = parsed;
          property.span = span;
        }
        None => properties.push(ParsedProperty {
          name: key.to_owned(),
          value: parsed,
          file: path.to_path_buf(),
          span,
        }),
      }
    }
    self.flush(path, &mut properties);
    Ok(())
  }

  fn flush(&mut self, path: &Path, properties: &mut Vec<ParsedProperty>) {
    if properties.is_empty() {
      return;
    }
    let start = properties.first().map_or(0, |property| property.span.start);
    let end = properties
      .last()
      .map_or(start, |property| property.span.end);
    self.nodes.push(ParsedNode {
      name: PLUGIN.to_owned(),
      path: vec![PLUGIN.to_owned()],
      args: Vec::new(),
      properties: std::mem::take(properties),
      children: Vec::new(),
      file: path.to_path_buf(),
      span: Span { start, end },
      order: self.order,
    });
    self.order += 1;
  }

  fn expand_include(
    &mut self,
    including: &Path,
    text: &str,
    root_index: usize,
    site: &IncludeSite,
    stack: &mut Vec<PathBuf>,
  ) -> Result<(), ConfigError> {
    let base = including.parent().unwrap_or_else(|| Path::new(""));
    let wildcard = text.rsplit('/').next() == Some("*");
    if wildcard {
      let directory = match text.strip_suffix('*') {
        Some(prefix) => base.join(prefix),
        None => base.to_path_buf(),
      };
      let mut entries: Vec<PathBuf> = Vec::new();
      match std::fs::read_dir(&directory) {
        Ok(read_dir) => {
          for entry in read_dir {
            let entry = entry.map_err(|error| {
              ConfigError::Parse(format!("could not read `{}`: {error}", directory.display()))
            })?;
            let path = entry.path();
            if path.is_file() {
              entries.push(path);
            }
          }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
          return Err(ConfigError::Parse(format!(
            "could not read `{}`: {error}",
            directory.display()
          )));
        }
      }
      entries.sort();
      for entry in entries {
        self.load_included(&entry, root_index, site, stack)?;
      }
      return Ok(());
    }
    let target = if Path::new(text).is_absolute() {
      PathBuf::from(text)
    } else {
      base.join(text)
    };
    self.load_included(&target, root_index, site, stack)
  }

  fn load_included(
    &mut self,
    target: &Path,
    root_index: usize,
    site: &IncludeSite,
    stack: &mut Vec<PathBuf>,
  ) -> Result<(), ConfigError> {
    if stack.iter().any(|seen| seen == target) {
      self.diagnostics.push(
        Diagnostic::warning(codes::CYCLE, ConfigPath::empty(), "include cycle skipped")
          .with_file(target.to_path_buf()),
      );
      return Ok(());
    }
    if !target.is_file() {
      return Err(ConfigError::Parse(format!(
        "include `{}` is not a file",
        target.display()
      )));
    }
    stack.push(target.to_path_buf());
    let result = self.load_file(target, root_index, Some(site.clone()), stack);
    stack.pop();
    result
  }
}
