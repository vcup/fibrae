//! Headless manager example.
//!
//! The example builds signed local packages from the artifact fixture, opens
//! the manager with a small JSON configuration format, and drives the full
//! lifecycle: preview with a transient fingerprint, direct execute with
//! polling, provider selection, plugin enablement, configuration apply/save,
//! update, rollback, and uninstall. It prints a serializable view model showing
//! how a future UI would consume snapshots, previews, results, and events. It
//! uses no UI toolkit.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fibrae_abi::{AbiDescriptor, ArtifactId, GenericValue};
use fibrae_artifacts::{ArtifactHost, TrustPolicy as HostTrustPolicy};
use fibrae_config::{
  AdditionalFields, Composition, ConfigError, ConfigurationCandidate, ConfigurationFormat,
  FieldSchema, NodeKind, PluginId, PluginRegistry, PluginSchema, RawEdit, SemanticDiff, SourceSet,
  StructuredEdit, UpdateMode, Value, ValueSchema, compose,
};
use fibrae_distribution::{
  Dependency, Manifest, Metadata, Payload, PluginManifest, SCHEMA_VERSION, Sources, TrustPolicy,
  digest_bytes, generate_signing_key, sign_manifest, trusted_key_from_pkcs8,
};
use fibrae_loader::{
  BuiltinArtifact, BuiltinPlugin, Provider, ProviderError, ProviderHost, ProviderId,
  ProviderInstance, ProviderObservation,
};
use fibrae_manager::{
  ConfigSetup, Event, EventSink, Manager, ManagerConfig, OperationOutcome, OperationState,
  PluginView, Request,
};
use serde::Serialize;

fn main() {
  if let Err(error) = run() {
    eprintln!("example failed: {error}");
    std::process::exit(1);
  }
}

/// A serializable view of one run, as a future UI would consume it.
#[derive(Serialize)]
struct ViewModel {
  previews: Vec<fibrae_manager::PreviewSummary>,
  results: Vec<fibrae_manager::OperationResult>,
  plugins: Vec<PluginView>,
  artifacts: Vec<fibrae_manager::ArtifactView>,
  packages: Vec<fibrae_manager::PackageView>,
  chains: Vec<fibrae_config::DeclarationChain>,
  diagnostics: Vec<fibrae_config::Diagnostic>,
  history: Vec<fibrae_manager::HistoryEntry>,
  configuration: fibrae_manager::ConfigurationView,
  configuration_status: fibrae_manager::ConfigurationStatus,
  events: Vec<Event>,
}

#[derive(Default)]
struct RecordingSink {
  events: Mutex<Vec<Event>>,
}

impl EventSink for RecordingSink {
  fn emit(&self, event: &Event) {
    if let Ok(mut events) = self.events.lock() {
      events.push(event.clone());
    }
  }
}

impl RecordingSink {
  fn events(&self) -> Vec<Event> {
    self
      .events
      .lock()
      .map(|events| events.clone())
      .unwrap_or_default()
  }
}

fn run() -> Result<(), Box<dyn Error>> {
  let directory = tempfile::tempdir()?;
  let root = directory.path();
  let available = root.join("available");
  let key = generate_signing_key()?;
  write_package(
    &available.join("base"),
    manifest("base", "1.0.0", None)?,
    &key,
  )?;
  write_package(
    &available.join("demo1"),
    manifest("demo", "1.0.0", Some(dependency_on_base()))?,
    &key,
  )?;
  write_package(
    &available.join("demo2"),
    manifest("demo", "2.0.0", Some(dependency_on_base()))?,
    &key,
  )?;
  let config_root = root.join("config.json");
  fs::write(&config_root, r#"{"demo.alpha": {"label": "demo"}}"#)?;
  let host = Arc::new(ArtifactHost::new(HostTrustPolicy::local_same_user()));
  let sink = Arc::new(RecordingSink::default());
  let mut manager = Manager::open(ManagerConfig {
    root: root.join("state"),
    host,
    trust: TrustPolicy::signed(vec![trusted_key_from_pkcs8(&key, Some("example".into()))?]),
    sources: Sources {
      directories: vec![
        available.join("base"),
        available.join("demo1"),
        available.join("demo2"),
      ],
      registries: Vec::new(),
      fetcher: None,
    },
    config: Some(ConfigSetup {
      format: Arc::new(JsonFormat),
      roots: vec![config_root.clone()],
    }),
    builtins: vec![builtin_alpha()?],
    kernel: None,
    events: Some(Arc::clone(&sink) as Arc<dyn EventSink>),
  })?;
  let mut view = ViewModel {
    previews: Vec::new(),
    results: Vec::new(),
    plugins: Vec::new(),
    artifacts: Vec::new(),
    packages: Vec::new(),
    chains: Vec::new(),
    diagnostics: Vec::new(),
    history: Vec::new(),
    configuration: manager.configuration_view(),
    configuration_status: manager.configuration_status(),
    events: Vec::new(),
  };

  println!("== preview and direct execute ==");
  let request = Request::Install {
    id: "demo".into(),
    version: Some("1.0.0".into()),
  };
  let preview = manager.preview(&request)?;
  println!(
    "preview revision {} fingerprint {}",
    preview.revision, preview.fingerprint
  );
  for artifact in &preview.artifacts {
    println!(
      "artifact {} {} action {:?} allowed {} abi_ok {}",
      artifact.id, artifact.version, artifact.action, artifact.allowed, artifact.abi_ok
    );
  }
  for package in &preview.packages {
    println!(
      "package {} {} signature {} signer {:?} allowed {}",
      package.id, package.version, package.signature, package.signer, package.allowed
    );
  }
  println!(
    "configuration impact: {} declaration(s), {} affected plugin(s), missing {:?}",
    preview.configuration.declarations,
    preview.configuration.affected_plugins.len(),
    preview.configuration.missing_plugins
  );
  let fingerprint = preview.fingerprint.clone();
  view.previews.push(preview);
  let handle = manager.execute(request, Some(fingerprint))?;
  let result = poll(&handle)?;
  println!(
    "install outcome {:?} revision {}",
    result.outcome, result.revision
  );
  for outcome in &result.plugin_outcomes {
    println!(
      "  plugin {} {:?} {:?}",
      outcome.plugin_id, outcome.action, outcome.status
    );
  }
  view.results.push(result);

  println!("== provider selection and enablement ==");
  // The builtin provider is effective after install; switch to the dynamic
  // provider supplied by the installed package.
  let dynamic = ProviderId::dynamic(ArtifactId::new("demo")?, PluginId::parse("demo.alpha")?);
  let result = poll(&manager.execute(
    Request::SelectProvider {
      plugin_id: PluginId::parse("demo.alpha")?,
      provider: dynamic.clone(),
    },
    None,
  )?)?;
  println!("select provider outcome {:?}", result.outcome);
  view.results.push(result);
  let result = poll(&manager.execute(
    Request::DisablePlugin {
      plugin_id: PluginId::parse("demo.alpha")?,
    },
    None,
  )?)?;
  println!("disable outcome {:?}", result.outcome);
  view.results.push(result);
  let result = poll(&manager.execute(
    Request::EnablePlugin {
      plugin_id: PluginId::parse("demo.alpha")?,
    },
    None,
  )?)?;
  println!("enable outcome {:?}", result.outcome);
  view.results.push(result);

  println!("== configuration apply and save ==");
  let mut candidate = manager.compose_configuration()?;
  let diff = candidate.apply_raw(RawEdit {
    file: config_root.clone(),
    text: r#"{"demo.alpha": {"label": "demo-edited"}}"#.into(),
    revealed: false,
  })?;
  println!(
    "configuration diff changed={} changes={}",
    diff.changed,
    diff.changes.len()
  );
  println!(
    "validation diagnostics: {:?}",
    manager.validate_configuration(&candidate)
  );
  let handle = manager.apply_configuration(&candidate)?;
  let result = poll(&handle)?;
  println!("apply outcome {:?}", result.outcome);
  view.results.push(result);
  println!("status before save: {:?}", manager.configuration_status());
  manager.save_configuration(&mut candidate)?;
  println!("status after save: {:?}", manager.configuration_status());

  println!("== update, rollback, and uninstall ==");
  let result = poll(&manager.execute(Request::Update { id: "demo".into() }, None)?)?;
  println!(
    "update outcome {:?} revision {}",
    result.outcome, result.revision
  );
  view.results.push(result);
  let result = poll(&manager.execute(Request::Rollback { id: "demo".into() }, None)?)?;
  println!(
    "rollback outcome {:?} revision {}",
    result.outcome, result.revision
  );
  view.results.push(result);
  let result = poll(&manager.execute(
    Request::Uninstall {
      id: "demo".into(),
      cascade: true,
    },
    None,
  )?)?;
  println!(
    "uninstall outcome {:?} revision {}",
    result.outcome, result.revision
  );
  view.results.push(result);

  println!("== views ==");
  view.plugins = manager.plugin_views();
  view.artifacts = manager.artifact_views();
  view.packages = manager.package_views()?;
  view.chains = manager.declaration_chains();
  view.diagnostics = manager.diagnostics();
  view.history = manager.history();
  view.configuration = manager.configuration_view();
  view.configuration_status = manager.configuration_status();
  view.events = sink.events();
  println!("plugins: {}", serde_json::to_string(&view.plugins)?);
  println!("artifacts: {}", serde_json::to_string(&view.artifacts)?);
  println!("packages: {}", serde_json::to_string(&view.packages)?);
  println!("history: {}", serde_json::to_string(&view.history)?);
  println!("events: {}", serde_json::to_string(&view.events)?);
  println!("serializable view model:");
  println!("{}", serde_json::to_string_pretty(&view)?);
  Ok(())
}

/// Poll an operation handle until it completes and return its final result.
fn poll(
  handle: &fibrae_manager::OperationHandle,
) -> Result<fibrae_manager::OperationResult, Box<dyn Error>> {
  let mut result = handle.result();
  while handle.state() == OperationState::InProgress {
    result = handle.poll()?;
  }
  assert_eq!(result.outcome, OperationOutcome::Applied);
  Ok(result)
}

fn dependency_on_base() -> Vec<Dependency> {
  vec![Dependency {
    id: "base".into(),
    requirement: "^1".into(),
  }]
}

fn plugin_id(id: &str) -> Result<PluginId, Box<dyn Error>> {
  Ok(PluginId::parse(id)?)
}

fn behavior_schema() -> PluginSchema {
  PluginSchema::new(
    vec![
      FieldSchema::new(
        "label",
        ValueSchema::String {
          min_len: None,
          max_len: None,
        },
      )
      .with_default(Value::String("default".into())),
    ],
    AdditionalFields::Allow,
  )
}

fn manifest(
  id: &str,
  version: &str,
  dependencies: Option<Vec<Dependency>>,
) -> Result<Manifest, Box<dyn Error>> {
  Ok(Manifest {
    schema_version: SCHEMA_VERSION,
    id: id.into(),
    version: version.parse()?,
    abi: AbiDescriptor {
      version: AbiDescriptor::CURRENT,
      interface: "fibrae.fixture".into(),
      target: std::env::consts::ARCH.into(),
      pointer_width: usize::BITS as u16,
    },
    dependencies: dependencies.unwrap_or_default(),
    conflicts: Vec::new(),
    payload: Payload {
      file: "payload.so".into(),
      digest: String::new(),
      size: 0,
    },
    metadata: Metadata {
      display_name: Some(format!("Example {id}")),
      description: Some("Headless manager example".into()),
    },
    plugins: vec![PluginManifest {
      id: plugin_id(&format!("{id}.alpha"))?,
      node_kind: NodeKind::Singleton,
      provider_entry: "fibrae_provider_v1_alpha".into(),
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::Reload,
    }],
  })
}

fn write_package(
  directory: &Path,
  mut manifest: Manifest,
  key: &[u8],
) -> Result<(), Box<dyn Error>> {
  fs::create_dir_all(directory)?;
  let payload = fs::read(fixture_path())?;
  manifest.payload.digest = digest_bytes(&payload);
  manifest.payload.size = payload.len() as u64;
  fs::write(directory.join("payload.so"), &payload)?;
  let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
  fs::write(directory.join("manifest.json"), &manifest_bytes)?;
  fs::write(
    directory.join("manifest.sig"),
    sign_manifest(&manifest_bytes, key)?,
  )?;
  Ok(())
}

fn fixture_path() -> PathBuf {
  let Ok(mut target_dir) = std::env::current_exe() else {
    panic!("current executable is available");
  };
  assert!(target_dir.pop(), "examples dir");
  if target_dir
    .file_name()
    .is_some_and(|name| name == "examples")
  {
    assert!(target_dir.pop(), "profile dir");
  }
  let profile = target_dir
    .file_name()
    .map(|name| name.to_os_string())
    .unwrap_or_default();
  assert!(target_dir.pop(), "profile dir");
  let candidates = [
    target_dir
      .join(&profile)
      .join("libfibrae_artifacts_test_fixture.so"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("libfibrae_artifacts_test_fixture.so"),
    target_dir
      .join(&profile)
      .join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir
      .join(&profile)
      .join("fibrae_artifacts_test_fixture.dll"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("fibrae_artifacts_test_fixture.dll"),
  ];
  candidates
    .into_iter()
    .find(|path| path.exists())
    .unwrap_or_else(|| {
      panic!("artifact fixture not built; run cargo build -p fibrae-artifacts-test-fixture")
    })
}

// --- built-in provider --------------------------------------------------

struct DemoProvider;

struct DemoInstance;

impl Provider for DemoProvider {
  fn load(
    &self,
    _config: GenericValue,
    _host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    Ok(Box::new(DemoInstance))
  }
}

impl ProviderInstance for DemoInstance {
  fn configure(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn reload(&mut self, _config: GenericValue) -> Result<(), ProviderError> {
    Ok(())
  }

  fn observe(&mut self) -> ProviderObservation {
    ProviderObservation::idle("ready")
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    Ok(())
  }
}

fn builtin_alpha() -> Result<BuiltinArtifact, Box<dyn Error>> {
  Ok(BuiltinArtifact {
    id: ArtifactId::new("builtin-demo")?,
    version: "1.0.0".parse()?,
    plugins: vec![BuiltinPlugin {
      id: plugin_id("demo.alpha")?,
      node_kind: NodeKind::Singleton,
      schema: behavior_schema(),
      dependencies: Vec::new(),
      conflicts: Vec::new(),
      update_mode: UpdateMode::InPlace,
      provider: Arc::new(DemoProvider),
    }],
  })
}

// --- a minimal JSON configuration format --------------------------------

/// A tiny JSON configuration format for the example: a top-level object whose
/// keys are plugin IDs and whose values are field maps for singleton nodes.
struct JsonFormat;

struct JsonCandidate {
  roots: Vec<PathBuf>,
  registry: PluginRegistry,
  composition: Composition,
  files: std::collections::BTreeMap<PathBuf, String>,
}

impl ConfigurationFormat for JsonFormat {
  fn compose(
    &self,
    roots: &[PathBuf],
    registry: &PluginRegistry,
  ) -> Result<Box<dyn ConfigurationCandidate>, ConfigError> {
    let mut files = std::collections::BTreeMap::new();
    let mut source_files = Vec::new();
    let mut nodes = Vec::new();
    let mut order = 0usize;
    for (root_index, root) in roots.iter().enumerate() {
      let text = fs::read_to_string(root).map_err(|error| ConfigError::Io(error.to_string()))?;
      source_files.push(fibrae_config::SourceFile {
        path: root.clone(),
        content: text.clone(),
        root_index,
        include_site: None,
      });
      parse_nodes(&text, root, &mut nodes, &mut order)?;
      files.insert(root.clone(), text);
    }
    let composition = compose(
      registry,
      SourceSet {
        roots: roots.to_vec(),
        files: source_files,
      },
      nodes,
    );
    Ok(Box::new(JsonCandidate {
      roots: roots.to_vec(),
      registry: registry.clone(),
      composition,
      files,
    }))
  }
}

impl ConfigurationCandidate for JsonCandidate {
  fn composition(&self) -> &Composition {
    &self.composition
  }

  fn roots(&self) -> &[PathBuf] {
    &self.roots
  }

  fn recompose(&mut self) -> Result<(), ConfigError> {
    let mut nodes = Vec::new();
    let mut order = 0usize;
    let mut source_files = Vec::new();
    for (root_index, root) in self.roots.iter().enumerate() {
      let text = self
        .files
        .get(root)
        .cloned()
        .ok_or_else(|| ConfigError::NotFound(fibrae_config::ConfigPath::empty()))?;
      source_files.push(fibrae_config::SourceFile {
        path: root.clone(),
        content: text.clone(),
        root_index,
        include_site: None,
      });
      parse_nodes(&text, root, &mut nodes, &mut order)?;
    }
    self.composition = compose(
      &self.registry,
      SourceSet {
        roots: self.roots.clone(),
        files: source_files,
      },
      nodes,
    );
    Ok(())
  }

  fn apply_structured(&mut self, _edit: StructuredEdit) -> Result<SemanticDiff, ConfigError> {
    Err(ConfigError::Unsupported(
      "the example JSON format supports raw edits only".into(),
    ))
  }

  fn apply_raw(&mut self, edit: RawEdit) -> Result<SemanticDiff, ConfigError> {
    let previous = self.composition.clone();
    let mut files = self.files.clone();
    files.insert(edit.file.clone(), edit.text.clone());
    let mut nodes = Vec::new();
    let mut order = 0usize;
    let mut source_files = Vec::new();
    for (root_index, root) in self.roots.iter().enumerate() {
      let text = files
        .get(root)
        .cloned()
        .ok_or_else(|| ConfigError::NotFound(fibrae_config::ConfigPath::empty()))?;
      source_files.push(fibrae_config::SourceFile {
        path: root.clone(),
        content: text.clone(),
        root_index,
        include_site: None,
      });
      parse_nodes(&text, root, &mut nodes, &mut order)?;
    }
    let composition = compose(
      &self.registry,
      SourceSet {
        roots: self.roots.clone(),
        files: source_files,
      },
      nodes,
    );
    let diff = previous.semantic_diff(&composition);
    self.composition = composition;
    self.files = files;
    Ok(diff)
  }

  fn read_raw(&self, file: &Path, _reveal: bool) -> Result<String, ConfigError> {
    self
      .files
      .get(file)
      .cloned()
      .ok_or_else(|| ConfigError::NotFound(fibrae_config::ConfigPath::empty()))
  }

  fn save(&mut self) -> Result<(), ConfigError> {
    for (root, text) in &self.files {
      fs::write(root, text).map_err(|error| ConfigError::Io(error.to_string()))?;
    }
    Ok(())
  }
}

fn parse_nodes(
  text: &str,
  file: &Path,
  nodes: &mut Vec<fibrae_config::ParsedNode>,
  order: &mut usize,
) -> Result<(), ConfigError> {
  let value: serde_json::Value =
    serde_json::from_str(text).map_err(|error| ConfigError::Parse(error.to_string()))?;
  let Some(object) = value.as_object() else {
    return Err(ConfigError::Parse("configuration must be an object".into()));
  };
  for (name, value) in object {
    let segments: Vec<String> = name.split('.').map(str::to_owned).collect();
    let Some(node_name) = segments.last().cloned() else {
      continue;
    };
    let properties = match value {
      serde_json::Value::Object(fields) => fields
        .iter()
        .map(|(key, value)| fibrae_config::ParsedProperty {
          name: key.clone(),
          value: json_value(value),
          file: file.to_path_buf(),
          span: fibrae_config::Span { start: 0, end: 0 },
        })
        .collect(),
      other => vec![fibrae_config::ParsedProperty {
        name: "value".into(),
        value: json_value(other),
        file: file.to_path_buf(),
        span: fibrae_config::Span { start: 0, end: 0 },
      }],
    };
    nodes.push(fibrae_config::ParsedNode {
      name: node_name,
      path: segments,
      args: Vec::new(),
      properties,
      children: Vec::new(),
      file: file.to_path_buf(),
      span: fibrae_config::Span { start: 0, end: 0 },
      order: *order,
    });
    *order += 1;
  }
  Ok(())
}

fn json_value(value: &serde_json::Value) -> Value {
  match value {
    serde_json::Value::Null => Value::Null,
    serde_json::Value::Bool(flag) => Value::Bool(*flag),
    serde_json::Value::Number(number) => number.as_i64().map_or(Value::Null, Value::Integer),
    serde_json::Value::String(text) => Value::String(text.clone()),
    serde_json::Value::Array(items) => Value::Sequence(items.iter().map(json_value).collect()),
    serde_json::Value::Object(fields) => Value::Mapping(fibrae_config::Mapping::from_pairs(
      fields
        .iter()
        .map(|(key, value)| (key.clone(), json_value(value))),
    )),
  }
}
